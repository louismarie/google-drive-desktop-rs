use crate::cdc::{is_valid_sha256_hex, CdcChunkManifest, CdcChunkStore, FastCdcConfig};
use crate::checksum::Sha256Hasher;
use crate::crypt::{
    constant_time_eq, hex_decode, hex_encode, hkdf_sha256_expand_32, hkdf_sha256_extract,
    hmac_sha256,
};
use crate::error::GDriveError;
use crate::http_drive::write_bytes_atomically;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt;
use std::fs::File;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// 6-byte protocol magic for `google-drive-desktop-rs` authenticated LAN FastCDC block sync.
pub const LAN_PROTOCOL_MAGIC: &str = "GDLAN1";

/// Current wire protocol version for LAN FastCDC block sync.
pub const LAN_PROTOCOL_VERSION: u8 = 1;

/// Maximum allowed wire frame payload size (32 MiB) to bound memory allocations against adversarial peers.
pub const MAX_LAN_FRAME_LEN: usize = 32 * 1024 * 1024;

/// Maximum number of digests permitted in a single `HAVE`/`WANT` manifest request.
pub const MAX_LAN_WANT_DIGESTS: usize = 200_000;

/// Challenge nonce length in bytes (256 bits).
pub const LAN_NONCE_LEN: usize = 32;

/// Default per-socket read/write timeout in seconds for LAN peer transfers.
pub const DEFAULT_LAN_TIMEOUT_SECS: u64 = 15;

/// Default TCP listen port for `lan-serve`.
pub const DEFAULT_LAN_PORT: u16 = 9442;

const MAX_PEER_ID_LEN: usize = 128;
const MAX_WORKSPACE_ID_LEN: usize = 128;
const MAX_CONCURRENT_CONNECTIONS: usize = 64;

static LAN_NONCE_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Wire frame discriminator byte for the `GDLAN1` protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum LanFrameType {
    ClientHello = 0x01,
    ServerChallenge = 0x02,
    ClientAuth = 0x03,
    AuthOk = 0x04,
    ListManifestsReq = 0x10,
    ListManifestsResp = 0x11,
    HaveWantReq = 0x20,
    HaveWantSummary = 0x21,
    ChunkData = 0x22,
    TransferComplete = 0x23,
    Bye = 0x30,
    Error = 0x7F,
}

impl LanFrameType {
    fn from_u8(raw: u8) -> Result<Self, GDriveError> {
        match raw {
            0x01 => Ok(Self::ClientHello),
            0x02 => Ok(Self::ServerChallenge),
            0x03 => Ok(Self::ClientAuth),
            0x04 => Ok(Self::AuthOk),
            0x10 => Ok(Self::ListManifestsReq),
            0x11 => Ok(Self::ListManifestsResp),
            0x20 => Ok(Self::HaveWantReq),
            0x21 => Ok(Self::HaveWantSummary),
            0x22 => Ok(Self::ChunkData),
            0x23 => Ok(Self::TransferComplete),
            0x30 => Ok(Self::Bye),
            0x7F => Ok(Self::Error),
            other => Err(GDriveError::Protocol(format!(
                "unknown GDLAN1 frame type byte 0x{other:02x}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct ClientHelloPayload {
    magic: String,
    version: u8,
    peer_id: String,
    workspace_id: String,
    client_nonce_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct ServerChallengePayload {
    peer_id: String,
    workspace_id: String,
    server_nonce_hex: String,
    server_mac_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct ClientAuthPayload {
    client_mac_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct AuthOkPayload {
    server_peer_id: String,
    available_chunks: usize,
    available_manifests: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct ListManifestsReqPayload {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    file_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct ListManifestsRespPayload {
    manifests: Vec<CdcChunkManifest>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct HaveWantReqPayload {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    file_id: Option<String>,
    have_digests: BTreeSet<String>,
    want_digests: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct HaveWantSummaryPayload {
    available_digests: Vec<String>,
    missing_digests: Vec<String>,
    total_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct TransferCompletePayload {
    chunks_sent: usize,
    bytes_sent: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct ErrorPayload {
    code: String,
    message: String,
}

// ============================================================================
// Wire Framing & Mutual HMAC-SHA256 Challenge-Response Cryptography
// ============================================================================

/// Encodes a length-prefixed `GDLAN1` wire frame (`1-byte type || 4-byte BE length || payload`).
pub fn encode_lan_frame(frame_type: LanFrameType, payload: &[u8]) -> Result<Vec<u8>, GDriveError> {
    if payload.len() > MAX_LAN_FRAME_LEN {
        return Err(GDriveError::Protocol(format!(
            "GDLAN1 outgoing frame payload {} exceeds maximum {} bytes",
            payload.len(),
            MAX_LAN_FRAME_LEN
        )));
    }
    let len_u32 = u32::try_from(payload.len()).map_err(|_| {
        GDriveError::Protocol("GDLAN1 outgoing frame payload length overflow".to_string())
    })?;
    let mut out = Vec::with_capacity(5usize.saturating_add(payload.len()));
    out.push(frame_type as u8);
    out.extend_from_slice(&len_u32.to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// Writes a single length-prefixed `GDLAN1` wire frame and flushes the stream.
pub fn write_lan_frame<W: Write>(
    writer: &mut W,
    frame_type: LanFrameType,
    payload: &[u8],
) -> Result<(), GDriveError> {
    let encoded = encode_lan_frame(frame_type, payload)?;
    writer.write_all(&encoded)?;
    writer.flush()?;
    Ok(())
}

/// Reads a single length-prefixed `GDLAN1` wire frame while strictly enforcing `MAX_LAN_FRAME_LEN`
/// before allocating memory for the payload.
pub fn read_lan_frame<R: Read>(reader: &mut R) -> Result<(LanFrameType, Vec<u8>), GDriveError> {
    let mut header = [0u8; 5];
    reader.read_exact(&mut header)?;
    let frame_type_byte = header.first().copied().unwrap_or(0);
    let frame_type = LanFrameType::from_u8(frame_type_byte)?;
    let len_bytes: [u8; 4] = [
        header.get(1).copied().unwrap_or(0),
        header.get(2).copied().unwrap_or(0),
        header.get(3).copied().unwrap_or(0),
        header.get(4).copied().unwrap_or(0),
    ];
    let payload_len = usize::try_from(u32::from_be_bytes(len_bytes))
        .map_err(|_| GDriveError::Protocol("GDLAN1 frame length exceeds platform usize".into()))?;
    if payload_len > MAX_LAN_FRAME_LEN {
        return Err(GDriveError::Protocol(format!(
            "GDLAN1 incoming frame payload {payload_len} exceeds maximum {MAX_LAN_FRAME_LEN} bytes"
        )));
    }
    let mut payload = vec![0u8; payload_len];
    if payload_len > 0 {
        reader.read_exact(&mut payload)?;
    }
    Ok((frame_type, payload))
}

fn write_json_frame<W: Write, T: Serialize>(
    writer: &mut W,
    frame_type: LanFrameType,
    value: &T,
) -> Result<(), GDriveError> {
    let bytes = serde_json::to_vec(value)?;
    write_lan_frame(writer, frame_type, &bytes)
}

fn send_error_frame<W: Write>(writer: &mut W, code: &str, message: &str) {
    let err = ErrorPayload {
        code: code.to_string(),
        message: message.to_string(),
    };
    let _ = write_json_frame(writer, LanFrameType::Error, &err);
}

/// Derives a workspace-scoped 32-byte HMAC authentication subkey from a shared pre-shared key
/// using RFC 5869 HKDF-SHA256 (`Extract` + `Expand`).
pub fn derive_workspace_auth_key(workspace_id: &str, psk: &str) -> [u8; 32] {
    let prk = hkdf_sha256_extract(b"google-drive-desktop-rs-lan-sync-v1", psk.as_bytes());
    let mut info = Vec::with_capacity(16usize.saturating_add(workspace_id.len()));
    info.extend_from_slice(b"gdlan1:workspace:");
    info.extend_from_slice(workspace_id.as_bytes());
    hkdf_sha256_expand_32(&prk, &info)
}

fn append_len_prefixed(buf: &mut Vec<u8>, bytes: &[u8]) {
    buf.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    buf.extend_from_slice(bytes);
}

/// Computes the server's mutual authentication HMAC-SHA256 challenge tag binding both nonces,
/// peer identifiers, and the workspace identifier.
pub fn compute_server_challenge_mac(
    auth_key: &[u8; 32],
    workspace_id: &str,
    server_peer_id: &str,
    client_peer_id: &str,
    client_nonce: &[u8; LAN_NONCE_LEN],
    server_nonce: &[u8; LAN_NONCE_LEN],
) -> [u8; 32] {
    let mut msg = Vec::with_capacity(
        64 + workspace_id.len() + server_peer_id.len() + client_peer_id.len() + LAN_NONCE_LEN * 2,
    );
    msg.extend_from_slice(b"gdlan1:server-auth:v1\0");
    append_len_prefixed(&mut msg, workspace_id.as_bytes());
    append_len_prefixed(&mut msg, server_peer_id.as_bytes());
    append_len_prefixed(&mut msg, client_peer_id.as_bytes());
    append_len_prefixed(&mut msg, client_nonce);
    append_len_prefixed(&mut msg, server_nonce);
    hmac_sha256(auth_key, &msg)
}

/// Computes the client's HMAC-SHA256 challenge-response authentication tag using a domain tag
/// distinct from server auth so reflection attacks are cryptographically impossible.
pub fn compute_client_response_mac(
    auth_key: &[u8; 32],
    workspace_id: &str,
    client_peer_id: &str,
    server_peer_id: &str,
    server_nonce: &[u8; LAN_NONCE_LEN],
    client_nonce: &[u8; LAN_NONCE_LEN],
) -> [u8; 32] {
    let mut msg = Vec::with_capacity(
        64 + workspace_id.len() + client_peer_id.len() + server_peer_id.len() + LAN_NONCE_LEN * 2,
    );
    msg.extend_from_slice(b"gdlan1:client-auth:v1\0");
    append_len_prefixed(&mut msg, workspace_id.as_bytes());
    append_len_prefixed(&mut msg, client_peer_id.as_bytes());
    append_len_prefixed(&mut msg, server_peer_id.as_bytes());
    append_len_prefixed(&mut msg, server_nonce);
    append_len_prefixed(&mut msg, client_nonce);
    hmac_sha256(auth_key, &msg)
}

/// Generates a fresh 32-byte connection challenge nonce using OS randomness (`/dev/urandom` when
/// available) mixed with wall-clock nanoseconds, PID, and a monotonic atomic counter via SHA-256.
pub fn generate_lan_nonce() -> [u8; LAN_NONCE_LEN] {
    let mut hasher = Sha256Hasher::new();
    hasher.update(b"gdlan1-nonce-v1\0");
    let seq = LAN_NONCE_COUNTER.fetch_add(1, Ordering::Relaxed);
    hasher.update(&seq.to_le_bytes());
    hasher.update(&std::process::id().to_le_bytes());
    let now_nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    hasher.update(&now_nanos.to_le_bytes());

    let mut os_entropy = [0u8; 32];
    if let Ok(mut f) = File::open("/dev/urandom") {
        let _ = f.read_exact(&mut os_entropy);
    }
    hasher.update(&os_entropy);
    hasher.finalize()
}

fn decode_exact_32_hex(hex_str: &str, label: &str) -> Result<[u8; 32], GDriveError> {
    let raw = hex_decode(hex_str).map_err(|e| GDriveError::Auth {
        status: None,
        message: format!("invalid {label} hex: {e}"),
    })?;
    if raw.len() != 32 {
        return Err(GDriveError::Auth {
            status: None,
            message: format!("invalid {label} length {}: expected 32 bytes", raw.len()),
        });
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw);
    Ok(out)
}

fn validate_peer_and_workspace(
    peer_id: &str,
    workspace_id: &str,
    psk: &str,
) -> Result<(), GDriveError> {
    if peer_id.trim().is_empty() || peer_id.len() > MAX_PEER_ID_LEN {
        return Err(GDriveError::InvalidConfig(format!(
            "LAN peer_id must be 1..={MAX_PEER_ID_LEN} bytes"
        )));
    }
    if workspace_id.trim().is_empty() || workspace_id.len() > MAX_WORKSPACE_ID_LEN {
        return Err(GDriveError::InvalidConfig(format!(
            "LAN workspace_id must be 1..={MAX_WORKSPACE_ID_LEN} bytes"
        )));
    }
    if psk.is_empty() {
        return Err(GDriveError::InvalidConfig(
            "LAN workspace pre-shared key (PSK) must not be empty".to_string(),
        ));
    }
    Ok(())
}

// ============================================================================
// Public Configuration, Server Handle, Client, and Deterministic Reports
// ============================================================================

/// Configuration for a serving authenticated LAN FastCDC peer node.
///
/// Custom `Debug` always redacts `psk` so pre-shared secrets never leak to logs or errors.
#[derive(Clone)]
pub struct LanPeerConfig {
    pub peer_id: String,
    pub workspace_id: String,
    pub psk: String,
    pub bind_addr: String,
    pub timeout_secs: u64,
    /// Optional cap on total accepted TCP connections before the server exits cleanly.
    pub max_connections: Option<usize>,
    /// Optional test/chaos fault injector: flips a bit on the wire for this chunk SHA-256 digest
    /// without mutating the server's on-disk CAS store.
    pub inject_corrupt_chunk: Option<String>,
    /// Optional test/chaos fault injector: forces the server to authenticate with this wrong PSK
    /// to verify client-side mutual HMAC challenge rejection.
    pub inject_wrong_server_psk: Option<String>,
}

impl fmt::Debug for LanPeerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LanPeerConfig")
            .field("peer_id", &self.peer_id)
            .field("workspace_id", &self.workspace_id)
            .field("psk", &"[REDACTED]")
            .field("bind_addr", &self.bind_addr)
            .field("timeout_secs", &self.timeout_secs)
            .field("max_connections", &self.max_connections)
            .field("inject_corrupt_chunk", &self.inject_corrupt_chunk)
            .field(
                "inject_wrong_server_psk",
                &self.inject_wrong_server_psk.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

impl LanPeerConfig {
    /// Creates a loopback LAN server config bound to an ephemeral port (`127.0.0.1:0`).
    pub fn loopback(
        peer_id: impl Into<String>,
        workspace_id: impl Into<String>,
        psk: impl Into<String>,
    ) -> Self {
        Self {
            peer_id: peer_id.into(),
            workspace_id: workspace_id.into(),
            psk: psk.into(),
            bind_addr: "127.0.0.1:0".to_string(),
            timeout_secs: DEFAULT_LAN_TIMEOUT_SECS,
            max_connections: None,
            inject_corrupt_chunk: None,
            inject_wrong_server_psk: None,
        }
    }

    /// Validates peer identity, workspace identifier, PSK, and timeout bounds.
    pub fn validate(&self) -> Result<(), GDriveError> {
        validate_peer_and_workspace(&self.peer_id, &self.workspace_id, &self.psk)?;
        if self.timeout_secs == 0 {
            return Err(GDriveError::InvalidConfig(
                "LAN timeout_secs must be >= 1".to_string(),
            ));
        }
        Ok(())
    }
}

/// Live atomic statistics exported by [`LanSyncServerHandle`].
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct LanServerStats {
    pub connections_accepted: usize,
    pub auth_successes: usize,
    pub auth_failures: usize,
    pub manifests_listed: usize,
    pub chunks_served: usize,
    pub bytes_served: u64,
    pub protocol_errors: usize,
}

#[derive(Default)]
struct LanServerCounters {
    connections_accepted: AtomicUsize,
    auth_successes: AtomicUsize,
    auth_failures: AtomicUsize,
    manifests_listed: AtomicUsize,
    chunks_served: AtomicUsize,
    bytes_served: AtomicU64,
    protocol_errors: AtomicUsize,
}

impl LanServerCounters {
    fn snapshot(&self) -> LanServerStats {
        LanServerStats {
            connections_accepted: self.connections_accepted.load(Ordering::SeqCst),
            auth_successes: self.auth_successes.load(Ordering::SeqCst),
            auth_failures: self.auth_failures.load(Ordering::SeqCst),
            manifests_listed: self.manifests_listed.load(Ordering::SeqCst),
            chunks_served: self.chunks_served.load(Ordering::SeqCst),
            bytes_served: self.bytes_served.load(Ordering::SeqCst),
            protocol_errors: self.protocol_errors.load(Ordering::SeqCst),
        }
    }
}

struct SharedServerState {
    store: Mutex<CdcChunkStore>,
    config: LanPeerConfig,
    auth_key: [u8; 32],
    counters: LanServerCounters,
    active_workers: AtomicUsize,
}

/// Running handle for a background authenticated LAN FastCDC block server.
///
/// Automatically stops the accept loop and joins worker threads cleanly on [`Self::shutdown`] or `Drop`.
pub struct LanSyncServerHandle {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    state: Arc<SharedServerState>,
    join_handle: Option<JoinHandle<()>>,
}

impl LanSyncServerHandle {
    /// Returns the bound local TCP socket address (`ip:port`).
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Returns a consistent snapshot of server connection, authentication, and chunk counters.
    pub fn stats(&self) -> LanServerStats {
        self.state.counters.snapshot()
    }

    /// Refreshes the in-memory CDC store view from `cas_root` (e.g. after new files are added).
    pub fn reload_store(
        &self,
        cas_root: &Path,
        cdc_config: FastCdcConfig,
    ) -> Result<(), GDriveError> {
        let reopened = CdcChunkStore::open(cas_root, cdc_config)?;
        let mut guard = self
            .state
            .store
            .lock()
            .map_err(|_| GDriveError::LanSync("LAN server CAS lock poisoned".to_string()))?;
        *guard = reopened;
        Ok(())
    }

    /// Signals the accept loop to stop, joins all active connection workers, and returns final stats.
    pub fn shutdown(mut self) -> LanServerStats {
        self.stop_inner();
        self.state.counters.snapshot()
    }

    fn stop_inner(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.join_handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for LanSyncServerHandle {
    fn drop(&mut self) {
        self.stop_inner();
    }
}

/// Authenticated LAN peer-to-peer FastCDC chunk server.
pub struct LanSyncServer;

impl LanSyncServer {
    /// Starts a background TCP listener serving verified FastCDC chunks from `cas_root`.
    pub fn start(
        cas_root: &Path,
        cdc_config: FastCdcConfig,
        config: LanPeerConfig,
    ) -> Result<LanSyncServerHandle, GDriveError> {
        config.validate()?;
        let store = CdcChunkStore::open(cas_root, cdc_config)?;
        let listener = TcpListener::bind(&config.bind_addr)?;
        listener.set_nonblocking(true)?;
        let addr = listener.local_addr()?;

        let effective_psk = config
            .inject_wrong_server_psk
            .as_deref()
            .unwrap_or(config.psk.as_str());
        let auth_key = derive_workspace_auth_key(&config.workspace_id, effective_psk);

        let state = Arc::new(SharedServerState {
            store: Mutex::new(store),
            config,
            auth_key,
            counters: LanServerCounters::default(),
            active_workers: AtomicUsize::new(0),
        });
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let state_bg = Arc::clone(&state);

        let join_handle = thread::spawn(move || {
            run_accept_loop(listener, state_bg, stop_bg);
        });

        Ok(LanSyncServerHandle {
            addr,
            stop,
            state,
            join_handle: Some(join_handle),
        })
    }

    /// Runs the LAN server synchronously on the current thread until `stop` becomes `true`
    /// or `config.max_connections` is reached.
    pub fn serve_blocking(
        cas_root: &Path,
        cdc_config: FastCdcConfig,
        config: LanPeerConfig,
        stop: Arc<AtomicBool>,
    ) -> Result<(SocketAddr, LanServerStats), GDriveError> {
        config.validate()?;
        let store = CdcChunkStore::open(cas_root, cdc_config)?;
        let listener = TcpListener::bind(&config.bind_addr)?;
        listener.set_nonblocking(true)?;
        let addr = listener.local_addr()?;

        let effective_psk = config
            .inject_wrong_server_psk
            .as_deref()
            .unwrap_or(config.psk.as_str());
        let auth_key = derive_workspace_auth_key(&config.workspace_id, effective_psk);

        let state = Arc::new(SharedServerState {
            store: Mutex::new(store),
            config,
            auth_key,
            counters: LanServerCounters::default(),
            active_workers: AtomicUsize::new(0),
        });
        run_accept_loop(listener, Arc::clone(&state), stop);
        Ok((addr, state.counters.snapshot()))
    }
}

fn run_accept_loop(listener: TcpListener, state: Arc<SharedServerState>, stop: Arc<AtomicBool>) {
    let mut workers: Vec<JoinHandle<()>> = Vec::new();
    let max_conns = state.config.max_connections;
    let mut accepted = 0usize;

    while !stop.load(Ordering::SeqCst) {
        if let Some(limit) = max_conns {
            if accepted >= limit {
                break;
            }
        }
        // Reap finished worker handles periodically so memory stays bounded.
        workers.retain(|h| !h.is_finished());

        match listener.accept() {
            Ok((stream, _peer_addr)) => {
                if state.active_workers.load(Ordering::SeqCst) >= MAX_CONCURRENT_CONNECTIONS {
                    drop(stream);
                    thread::sleep(Duration::from_millis(5));
                    continue;
                }
                accepted = accepted.saturating_add(1);
                state
                    .counters
                    .connections_accepted
                    .fetch_add(1, Ordering::SeqCst);
                state.active_workers.fetch_add(1, Ordering::SeqCst);

                let st = Arc::clone(&state);
                let worker = thread::spawn(move || {
                    handle_server_connection(stream, &st);
                    st.active_workers.fetch_sub(1, Ordering::SeqCst);
                });
                workers.push(worker);
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(5));
            }
            Err(_) => {
                thread::sleep(Duration::from_millis(5));
            }
        }
    }

    for worker in workers {
        let _ = worker.join();
    }
}

fn handle_server_connection(mut stream: TcpStream, state: &SharedServerState) {
    let timeout = Duration::from_secs(state.config.timeout_secs);
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    let _ = stream.set_nodelay(true);

    // Phase 1: STRICT mandatory mutual HMAC-SHA256 challenge-response handshake.
    // Any unauthenticated frame (such as jumping straight to HaveWantReq) is rejected immediately.
    let (frame_type, payload) = match read_lan_frame(&mut stream) {
        Ok(f) => f,
        Err(_) => {
            state
                .counters
                .protocol_errors
                .fetch_add(1, Ordering::SeqCst);
            return;
        }
    };
    if frame_type != LanFrameType::ClientHello {
        state.counters.auth_failures.fetch_add(1, Ordering::SeqCst);
        send_error_frame(
            &mut stream,
            "unauthenticated",
            "GDLAN1 requires ClientHello HMAC-SHA256 authentication before any request",
        );
        return;
    }
    let hello: ClientHelloPayload = match serde_json::from_slice(&payload) {
        Ok(h) => h,
        Err(e) => {
            state.counters.auth_failures.fetch_add(1, Ordering::SeqCst);
            send_error_frame(&mut stream, "bad_hello", &format!("malformed hello: {e}"));
            return;
        }
    };
    if hello.magic != LAN_PROTOCOL_MAGIC || hello.version != LAN_PROTOCOL_VERSION {
        state.counters.auth_failures.fetch_add(1, Ordering::SeqCst);
        send_error_frame(
            &mut stream,
            "protocol_mismatch",
            "unsupported GDLAN1 magic or version",
        );
        return;
    }
    if hello.peer_id.trim().is_empty() || hello.peer_id.len() > MAX_PEER_ID_LEN {
        state.counters.auth_failures.fetch_add(1, Ordering::SeqCst);
        send_error_frame(&mut stream, "invalid_peer_id", "invalid client peer_id");
        return;
    }
    if hello.workspace_id != state.config.workspace_id {
        state.counters.auth_failures.fetch_add(1, Ordering::SeqCst);
        send_error_frame(
            &mut stream,
            "workspace_mismatch",
            "peer workspace_id does not match serving workspace",
        );
        return;
    }
    let client_nonce = match decode_exact_32_hex(&hello.client_nonce_hex, "client_nonce") {
        Ok(n) => n,
        Err(e) => {
            state.counters.auth_failures.fetch_add(1, Ordering::SeqCst);
            send_error_frame(&mut stream, "invalid_nonce", &e.to_string());
            return;
        }
    };

    let server_nonce = generate_lan_nonce();
    let server_mac = compute_server_challenge_mac(
        &state.auth_key,
        &state.config.workspace_id,
        &state.config.peer_id,
        &hello.peer_id,
        &client_nonce,
        &server_nonce,
    );
    let challenge = ServerChallengePayload {
        peer_id: state.config.peer_id.clone(),
        workspace_id: state.config.workspace_id.clone(),
        server_nonce_hex: hex_encode(&server_nonce),
        server_mac_hex: hex_encode(&server_mac),
    };
    if write_json_frame(&mut stream, LanFrameType::ServerChallenge, &challenge).is_err() {
        return;
    }

    let (auth_type, auth_payload) = match read_lan_frame(&mut stream) {
        Ok(f) => f,
        Err(_) => {
            state.counters.auth_failures.fetch_add(1, Ordering::SeqCst);
            return;
        }
    };
    if auth_type != LanFrameType::ClientAuth {
        state.counters.auth_failures.fetch_add(1, Ordering::SeqCst);
        send_error_frame(
            &mut stream,
            "auth_required",
            "expected ClientAuth HMAC response",
        );
        return;
    }
    let client_auth: ClientAuthPayload = match serde_json::from_slice(&auth_payload) {
        Ok(a) => a,
        Err(e) => {
            state.counters.auth_failures.fetch_add(1, Ordering::SeqCst);
            send_error_frame(&mut stream, "bad_auth", &format!("malformed auth: {e}"));
            return;
        }
    };
    let provided_mac = match decode_exact_32_hex(&client_auth.client_mac_hex, "client_mac") {
        Ok(m) => m,
        Err(_) => {
            state.counters.auth_failures.fetch_add(1, Ordering::SeqCst);
            send_error_frame(&mut stream, "auth_failed", "invalid client HMAC encoding");
            return;
        }
    };
    let expected_mac = compute_client_response_mac(
        &state.auth_key,
        &state.config.workspace_id,
        &hello.peer_id,
        &state.config.peer_id,
        &server_nonce,
        &client_nonce,
    );
    if !constant_time_eq(&provided_mac, &expected_mac) {
        state.counters.auth_failures.fetch_add(1, Ordering::SeqCst);
        send_error_frame(
            &mut stream,
            "auth_failed",
            "HMAC-SHA256 challenge-response verification failed",
        );
        return;
    }

    state.counters.auth_successes.fetch_add(1, Ordering::SeqCst);

    let (available_chunks, available_manifests) = match state.store.lock() {
        Ok(guard) => {
            let st = guard.stats();
            (st.unique_chunks, st.total_manifests)
        }
        Err(_) => {
            send_error_frame(&mut stream, "internal_error", "CAS store unavailable");
            return;
        }
    };
    let auth_ok = AuthOkPayload {
        server_peer_id: state.config.peer_id.clone(),
        available_chunks,
        available_manifests,
    };
    if write_json_frame(&mut stream, LanFrameType::AuthOk, &auth_ok).is_err() {
        return;
    }

    // Phase 2: Authenticated session command loop (`ListManifestsReq`, `HaveWantReq`, `Bye`).
    loop {
        let (req_type, req_payload) = match read_lan_frame(&mut stream) {
            Ok(f) => f,
            Err(_) => break,
        };
        match req_type {
            LanFrameType::Bye => break,
            LanFrameType::ListManifestsReq => {
                let req: ListManifestsReqPayload = match serde_json::from_slice(&req_payload) {
                    Ok(r) => r,
                    Err(e) => {
                        state
                            .counters
                            .protocol_errors
                            .fetch_add(1, Ordering::SeqCst);
                        send_error_frame(&mut stream, "bad_request", &e.to_string());
                        break;
                    }
                };
                let manifests = match state.store.lock() {
                    Ok(guard) => {
                        if let Some(ref fid) = req.file_id {
                            guard.manifest(fid).cloned().into_iter().collect()
                        } else {
                            guard.list_manifests()
                        }
                    }
                    Err(_) => {
                        send_error_frame(&mut stream, "internal_error", "CAS store unavailable");
                        break;
                    }
                };
                state
                    .counters
                    .manifests_listed
                    .fetch_add(1, Ordering::SeqCst);
                let resp = ListManifestsRespPayload { manifests };
                if write_json_frame(&mut stream, LanFrameType::ListManifestsResp, &resp).is_err() {
                    break;
                }
            }
            LanFrameType::HaveWantReq => {
                let req: HaveWantReqPayload = match serde_json::from_slice(&req_payload) {
                    Ok(r) => r,
                    Err(e) => {
                        state
                            .counters
                            .protocol_errors
                            .fetch_add(1, Ordering::SeqCst);
                        send_error_frame(&mut stream, "bad_request", &e.to_string());
                        break;
                    }
                };
                if req.want_digests.len() > MAX_LAN_WANT_DIGESTS
                    || req.have_digests.len() > MAX_LAN_WANT_DIGESTS
                {
                    state
                        .counters
                        .protocol_errors
                        .fetch_add(1, Ordering::SeqCst);
                    send_error_frame(
                        &mut stream,
                        "too_many_digests",
                        "HAVE/WANT digest count exceeds protocol limit",
                    );
                    break;
                }
                // Validate every digest strictly before touching disk paths (anti-traversal).
                let invalid_want = req
                    .want_digests
                    .iter()
                    .find(|d| !is_valid_sha256_hex(d))
                    .cloned();
                if let Some(bad) = invalid_want {
                    state
                        .counters
                        .protocol_errors
                        .fetch_add(1, Ordering::SeqCst);
                    send_error_frame(
                        &mut stream,
                        "invalid_digest",
                        &format!("rejected non-canonical SHA-256 digest: {bad:?}"),
                    );
                    break;
                }
                if !handle_have_want(&mut stream, state, &req) {
                    break;
                }
            }
            _ => {
                state
                    .counters
                    .protocol_errors
                    .fetch_add(1, Ordering::SeqCst);
                send_error_frame(
                    &mut stream,
                    "unexpected_frame",
                    "unexpected GDLAN1 frame type after authentication",
                );
                break;
            }
        }
    }
}

fn handle_have_want(
    stream: &mut TcpStream,
    state: &SharedServerState,
    req: &HaveWantReqPayload,
) -> bool {
    // Deduplicate wanted digests while preserving deterministic caller order and skipping HAVE.
    let mut seen = BTreeSet::new();
    let mut effective_wants = Vec::new();
    for digest in &req.want_digests {
        if req.have_digests.contains(digest) {
            continue;
        }
        if seen.insert(digest.clone()) {
            effective_wants.push(digest.clone());
        }
    }

    // Collect verified chunk payloads under lock so we never hold the mutex across slow TCP writes.
    let mut available_digests = Vec::new();
    let mut missing_digests = Vec::new();
    let mut chunks_to_send: Vec<(String, Vec<u8>)> = Vec::new();
    let mut total_bytes = 0u64;

    {
        let Ok(guard) = state.store.lock() else {
            send_error_frame(stream, "internal_error", "CAS store unavailable");
            return false;
        };
        for digest in effective_wants {
            match guard.read_verified_chunk(&digest) {
                Ok(Some(mut bytes)) => {
                    if state.config.inject_corrupt_chunk.as_deref() == Some(digest.as_str()) {
                        if let Some(first) = bytes.first_mut() {
                            *first ^= 0x01;
                        } else {
                            bytes.push(0xFF);
                        }
                    }
                    total_bytes = total_bytes.saturating_add(bytes.len() as u64);
                    available_digests.push(digest.clone());
                    chunks_to_send.push((digest, bytes));
                }
                Ok(None) => {
                    missing_digests.push(digest);
                }
                Err(err) => {
                    // Server refuses to serve bit-rotted chunks from its own CAS.
                    missing_digests.push(digest);
                    let _ = err;
                }
            }
        }
    }

    let summary = HaveWantSummaryPayload {
        available_digests,
        missing_digests,
        total_bytes,
    };
    if write_json_frame(stream, LanFrameType::HaveWantSummary, &summary).is_err() {
        return false;
    }

    let mut chunks_sent = 0usize;
    let mut bytes_sent = 0u64;
    for (digest, bytes) in chunks_to_send {
        let mut frame_payload = Vec::with_capacity(64usize.saturating_add(bytes.len()));
        frame_payload.extend_from_slice(digest.as_bytes());
        frame_payload.extend_from_slice(&bytes);
        if write_lan_frame(stream, LanFrameType::ChunkData, &frame_payload).is_err() {
            return false;
        }
        chunks_sent = chunks_sent.saturating_add(1);
        bytes_sent = bytes_sent.saturating_add(bytes.len() as u64);
        state.counters.chunks_served.fetch_add(1, Ordering::SeqCst);
        state
            .counters
            .bytes_served
            .fetch_add(bytes.len() as u64, Ordering::SeqCst);
    }

    let complete = TransferCompletePayload {
        chunks_sent,
        bytes_sent,
    };
    write_json_frame(stream, LanFrameType::TransferComplete, &complete).is_ok()
}

/// Result of pulling raw FastCDC chunks by SHA-256 digest from an authenticated LAN peer.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LanChunkPullReport {
    pub peer_addr: String,
    pub server_peer_id: String,
    pub requested_unique_chunks: usize,
    pub local_have_chunks: usize,
    pub lan_pulled_chunks: usize,
    pub missing_on_peer_digests: Vec<String>,
    pub lan_bytes_received: u64,
}

/// Audit metadata passed to [`LanSyncClient::pull_file_by_id_audited`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LanPullAuditContext<'a> {
    pub actor: &'a str,
    pub logical_path: &'a str,
}

/// Combined outcome returned by [`LanSyncClient::pull_file_by_id_audited`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LanAuditedPullResult {
    pub report: LanPullReport,
    pub reconstructed_bytes: Option<Vec<u8>>,
    pub audit_entry: Option<crate::audit_log::ComplianceAuditEntry>,
}

/// Deterministic report produced when pulling and reconstructing a FastCDC file from a LAN peer.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LanPullReport {
    pub file_id: String,
    pub peer_addr: String,
    pub server_peer_id: String,
    pub total_chunks: usize,
    pub unique_chunks: usize,
    pub local_have_chunks: usize,
    pub lan_pulled_chunks: usize,
    pub missing_on_peer_chunks: usize,
    pub missing_on_peer_digests: Vec<String>,
    pub local_reused_bytes: u64,
    pub lan_bytes_received: u64,
    /// Bytes downloaded from Google Drive WAN API (`0` when 100% satisfied via local CAS + LAN peer).
    pub drive_api_bytes_downloaded: u64,
    /// WAN bandwidth offload ratio in basis points (`10_000` = `100.00%` WAN offload).
    pub wan_offload_bps: u64,
    pub reconstructed_size: u64,
    pub file_md5_hex: String,
    pub file_sha256_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_path: Option<String>,
    pub fully_reconstructed: bool,
}

/// Authenticated LAN peer-to-peer FastCDC pull client.
///
/// Custom `Debug` always redacts `psk`.
#[derive(Clone)]
pub struct LanSyncClient {
    peer_id: String,
    workspace_id: String,
    psk: String,
    timeout: Duration,
}

impl fmt::Debug for LanSyncClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LanSyncClient")
            .field("peer_id", &self.peer_id)
            .field("workspace_id", &self.workspace_id)
            .field("psk", &"[REDACTED]")
            .field("timeout", &self.timeout)
            .finish()
    }
}

impl LanSyncClient {
    /// Creates and validates an authenticated LAN pull client.
    pub fn new(
        peer_id: impl Into<String>,
        workspace_id: impl Into<String>,
        psk: impl Into<String>,
        timeout_secs: u64,
    ) -> Result<Self, GDriveError> {
        let peer_id = peer_id.into();
        let workspace_id = workspace_id.into();
        let psk = psk.into();
        validate_peer_and_workspace(&peer_id, &workspace_id, &psk)?;
        if timeout_secs == 0 {
            return Err(GDriveError::InvalidConfig(
                "LAN client timeout_secs must be >= 1".to_string(),
            ));
        }
        Ok(Self {
            peer_id,
            workspace_id,
            psk,
            timeout: Duration::from_secs(timeout_secs),
        })
    }

    fn connect_and_authenticate(
        &self,
        peer_addr: SocketAddr,
    ) -> Result<(TcpStream, AuthOkPayload), GDriveError> {
        let mut stream = TcpStream::connect_timeout(&peer_addr, self.timeout)?;
        stream.set_read_timeout(Some(self.timeout))?;
        stream.set_write_timeout(Some(self.timeout))?;
        let _ = stream.set_nodelay(true);

        let auth_key = derive_workspace_auth_key(&self.workspace_id, &self.psk);
        let client_nonce = generate_lan_nonce();

        let hello = ClientHelloPayload {
            magic: LAN_PROTOCOL_MAGIC.to_string(),
            version: LAN_PROTOCOL_VERSION,
            peer_id: self.peer_id.clone(),
            workspace_id: self.workspace_id.clone(),
            client_nonce_hex: hex_encode(&client_nonce),
        };
        write_json_frame(&mut stream, LanFrameType::ClientHello, &hello)?;

        let (resp_type, resp_payload) = read_lan_frame(&mut stream)?;
        if resp_type == LanFrameType::Error {
            let err: ErrorPayload = serde_json::from_slice(&resp_payload)?;
            return Err(GDriveError::Auth {
                status: None,
                message: format!("LAN peer rejected hello ({}): {}", err.code, err.message),
            });
        }
        if resp_type != LanFrameType::ServerChallenge {
            return Err(GDriveError::Protocol(format!(
                "expected ServerChallenge frame, got {resp_type:?}"
            )));
        }
        let challenge: ServerChallengePayload = serde_json::from_slice(&resp_payload)?;
        if challenge.workspace_id != self.workspace_id {
            return Err(GDriveError::Auth {
                status: None,
                message: format!(
                    "LAN server workspace mismatch: expected {:?}, got {:?}",
                    self.workspace_id, challenge.workspace_id
                ),
            });
        }
        let server_nonce = decode_exact_32_hex(&challenge.server_nonce_hex, "server_nonce")?;
        let server_mac = decode_exact_32_hex(&challenge.server_mac_hex, "server_mac")?;

        // Mutual authentication: verify the serving peer ALSO possesses the shared workspace PSK!
        let expected_server_mac = compute_server_challenge_mac(
            &auth_key,
            &self.workspace_id,
            &challenge.peer_id,
            &self.peer_id,
            &client_nonce,
            &server_nonce,
        );
        if !constant_time_eq(&server_mac, &expected_server_mac) {
            return Err(GDriveError::Auth {
                status: None,
                message: "LAN server mutual HMAC-SHA256 verification failed (wrong peer PSK)"
                    .to_string(),
            });
        }

        let client_mac = compute_client_response_mac(
            &auth_key,
            &self.workspace_id,
            &self.peer_id,
            &challenge.peer_id,
            &server_nonce,
            &client_nonce,
        );
        let auth = ClientAuthPayload {
            client_mac_hex: hex_encode(&client_mac),
        };
        write_json_frame(&mut stream, LanFrameType::ClientAuth, &auth)?;

        let (ok_type, ok_payload) = read_lan_frame(&mut stream)?;
        if ok_type == LanFrameType::Error {
            let err: ErrorPayload = serde_json::from_slice(&ok_payload)?;
            return Err(GDriveError::Auth {
                status: None,
                message: format!("LAN peer rejected auth ({}): {}", err.code, err.message),
            });
        }
        if ok_type != LanFrameType::AuthOk {
            return Err(GDriveError::Protocol(format!(
                "expected AuthOk frame, got {ok_type:?}"
            )));
        }
        let auth_ok: AuthOkPayload = serde_json::from_slice(&ok_payload)?;
        Ok((stream, auth_ok))
    }

    /// Queries the authenticated LAN peer for available FastCDC manifests (optionally filtered by `file_id`).
    pub fn list_manifests(
        &self,
        peer_addr: SocketAddr,
        file_id: Option<&str>,
    ) -> Result<Vec<CdcChunkManifest>, GDriveError> {
        let (mut stream, _auth_ok) = self.connect_and_authenticate(peer_addr)?;
        let req = ListManifestsReqPayload {
            file_id: file_id.map(str::to_string),
        };
        write_json_frame(&mut stream, LanFrameType::ListManifestsReq, &req)?;

        let (resp_type, resp_payload) = read_lan_frame(&mut stream)?;
        let _ = write_lan_frame(&mut stream, LanFrameType::Bye, &[]);

        if resp_type == LanFrameType::Error {
            let err: ErrorPayload = serde_json::from_slice(&resp_payload)?;
            return Err(GDriveError::LanSync(format!(
                "LAN peer error ({}): {}",
                err.code, err.message
            )));
        }
        if resp_type != LanFrameType::ListManifestsResp {
            return Err(GDriveError::Protocol(format!(
                "expected ListManifestsResp, got {resp_type:?}"
            )));
        }
        let resp: ListManifestsRespPayload = serde_json::from_slice(&resp_payload)?;
        Ok(resp.manifests)
    }

    /// Pulls only missing FastCDC chunks for `want_digests` from `peer_addr`, strictly verifying
    /// every chunk's SHA-256 BEFORE persisting it into `local_store`.
    pub fn pull_chunks(
        &self,
        peer_addr: SocketAddr,
        local_store: &mut CdcChunkStore,
        want_digests: &[String],
    ) -> Result<LanChunkPullReport, GDriveError> {
        let (mut stream, auth_ok) = self.connect_and_authenticate(peer_addr)?;
        let report = self.pull_chunks_on_stream(
            &mut stream,
            peer_addr,
            &auth_ok,
            local_store,
            want_digests,
        )?;
        let _ = write_lan_frame(&mut stream, LanFrameType::Bye, &[]);
        Ok(report)
    }

    fn pull_chunks_on_stream(
        &self,
        stream: &mut TcpStream,
        peer_addr: SocketAddr,
        auth_ok: &AuthOkPayload,
        local_store: &mut CdcChunkStore,
        want_digests: &[String],
    ) -> Result<LanChunkPullReport, GDriveError> {
        let mut unique_wants = Vec::new();
        let mut seen = BTreeSet::new();
        for d in want_digests {
            if !is_valid_sha256_hex(d) {
                return Err(GDriveError::PathTraversal {
                    path: format!("invalid desired chunk SHA-256 digest: {d:?}"),
                });
            }
            if seen.insert(d.clone()) {
                unique_wants.push(d.clone());
            }
        }

        let mut have_digests = BTreeSet::new();
        let mut missing_locally = Vec::new();
        for digest in &unique_wants {
            if local_store.has_chunk(digest) {
                have_digests.insert(digest.clone());
            } else {
                missing_locally.push(digest.clone());
            }
        }

        let local_have_chunks = have_digests.len();
        if missing_locally.is_empty() {
            return Ok(LanChunkPullReport {
                peer_addr: peer_addr.to_string(),
                server_peer_id: auth_ok.server_peer_id.clone(),
                requested_unique_chunks: unique_wants.len(),
                local_have_chunks,
                lan_pulled_chunks: 0,
                missing_on_peer_digests: Vec::new(),
                lan_bytes_received: 0,
            });
        }

        let req = HaveWantReqPayload {
            file_id: None,
            have_digests,
            want_digests: missing_locally,
        };
        write_json_frame(stream, LanFrameType::HaveWantReq, &req)?;

        let (sum_type, sum_payload) = read_lan_frame(stream)?;
        if sum_type == LanFrameType::Error {
            let err: ErrorPayload = serde_json::from_slice(&sum_payload)?;
            return Err(GDriveError::LanSync(format!(
                "LAN peer rejected HAVE/WANT ({}): {}",
                err.code, err.message
            )));
        }
        if sum_type != LanFrameType::HaveWantSummary {
            return Err(GDriveError::Protocol(format!(
                "expected HaveWantSummary, got {sum_type:?}"
            )));
        }
        let summary: HaveWantSummaryPayload = serde_json::from_slice(&sum_payload)?;
        let expected_set: BTreeSet<&str> = summary
            .available_digests
            .iter()
            .map(String::as_str)
            .collect();

        let mut received_digests = BTreeSet::new();
        let mut lan_pulled_chunks = 0usize;
        let mut lan_bytes_received = 0u64;

        loop {
            let (ft, payload) = read_lan_frame(stream)?;
            match ft {
                LanFrameType::ChunkData => {
                    let Some((digest_raw, chunk_bytes)) = payload.split_at_checked(64) else {
                        return Err(GDriveError::Protocol(
                            "malformed ChunkData frame shorter than 64-byte SHA-256 prefix"
                                .to_string(),
                        ));
                    };
                    let digest = std::str::from_utf8(digest_raw).map_err(|_| {
                        GDriveError::Protocol(
                            "ChunkData frame contains non-UTF-8 SHA-256 digest".to_string(),
                        )
                    })?;
                    if !expected_set.contains(digest) {
                        return Err(GDriveError::Protocol(format!(
                            "LAN peer sent unsolicited chunk digest {digest:?}"
                        )));
                    }
                    // Strictly verify SHA-256 BEFORE writing anything to local CAS!
                    local_store.put_verified_chunk(digest, chunk_bytes)?;
                    received_digests.insert(digest.to_string());
                    lan_pulled_chunks = lan_pulled_chunks.saturating_add(1);
                    lan_bytes_received =
                        lan_bytes_received.saturating_add(chunk_bytes.len() as u64);
                }
                LanFrameType::TransferComplete => {
                    let complete: TransferCompletePayload = serde_json::from_slice(&payload)?;
                    if received_digests.len() != summary.available_digests.len()
                        || complete.chunks_sent != lan_pulled_chunks
                    {
                        return Err(GDriveError::Protocol(format!(
                            "incomplete LAN transfer: expected {} chunks, received {} (server reported {})",
                            summary.available_digests.len(),
                            received_digests.len(),
                            complete.chunks_sent
                        )));
                    }
                    break;
                }
                LanFrameType::Error => {
                    let err: ErrorPayload = serde_json::from_slice(&payload)?;
                    return Err(GDriveError::LanSync(format!(
                        "LAN peer transfer error ({}): {}",
                        err.code, err.message
                    )));
                }
                other => {
                    return Err(GDriveError::Protocol(format!(
                        "unexpected frame {other:?} during LAN chunk transfer"
                    )));
                }
            }
        }

        local_store.save_index()?;

        Ok(LanChunkPullReport {
            peer_addr: peer_addr.to_string(),
            server_peer_id: auth_ok.server_peer_id.clone(),
            requested_unique_chunks: unique_wants.len(),
            local_have_chunks,
            lan_pulled_chunks,
            missing_on_peer_digests: summary.missing_digests,
            lan_bytes_received,
        })
    }

    /// Pulls missing chunks for `manifest` over authenticated LAN TCP, verifies every chunk's
    /// SHA-256 before writing to `local_store`, reconstructs the verified file with **0 Drive API
    /// bytes downloaded**, and optionally writes it atomically to `output_path`.
    pub fn pull_manifest_file(
        &self,
        peer_addr: SocketAddr,
        local_store: &mut CdcChunkStore,
        manifest: &CdcChunkManifest,
        output_path: Option<&Path>,
    ) -> Result<(LanPullReport, Option<Vec<u8>>), GDriveError> {
        let (mut stream, auth_ok) = self.connect_and_authenticate(peer_addr)?;
        let res = self.pull_manifest_on_stream(
            &mut stream,
            peer_addr,
            &auth_ok,
            local_store,
            manifest,
            output_path,
        )?;
        let _ = write_lan_frame(&mut stream, LanFrameType::Bye, &[]);
        Ok(res)
    }

    /// Discovers `file_id`'s manifest from the authenticated LAN peer, pulls only missing FastCDC
    /// chunks, verifies SHA-256/MD5 integrity, reconstructs the file with 0 Drive API bytes, and
    /// optionally writes it atomically to `output_path`.
    pub fn pull_file_by_id(
        &self,
        peer_addr: SocketAddr,
        local_store: &mut CdcChunkStore,
        file_id: &str,
        output_path: Option<&Path>,
    ) -> Result<(LanPullReport, Option<Vec<u8>>), GDriveError> {
        if file_id.trim().is_empty() {
            return Err(GDriveError::InvalidFileId(file_id.to_string()));
        }
        let (mut stream, auth_ok) = self.connect_and_authenticate(peer_addr)?;
        let req = ListManifestsReqPayload {
            file_id: Some(file_id.to_string()),
        };
        write_json_frame(&mut stream, LanFrameType::ListManifestsReq, &req)?;

        let (resp_type, resp_payload) = read_lan_frame(&mut stream)?;
        if resp_type == LanFrameType::Error {
            let err: ErrorPayload = serde_json::from_slice(&resp_payload)?;
            let _ = write_lan_frame(&mut stream, LanFrameType::Bye, &[]);
            return Err(GDriveError::LanSync(format!(
                "LAN peer error ({}): {}",
                err.code, err.message
            )));
        }
        if resp_type != LanFrameType::ListManifestsResp {
            let _ = write_lan_frame(&mut stream, LanFrameType::Bye, &[]);
            return Err(GDriveError::Protocol(format!(
                "expected ListManifestsResp, got {resp_type:?}"
            )));
        }
        let resp: ListManifestsRespPayload = serde_json::from_slice(&resp_payload)?;
        let manifest = resp.manifests.into_iter().next().ok_or_else(|| {
            let _ = write_lan_frame(&mut stream, LanFrameType::Bye, &[]);
            GDriveError::NotFound(format!(
                "LAN peer has no CDC manifest for file_id {file_id:?}"
            ))
        })?;

        let res = self.pull_manifest_on_stream(
            &mut stream,
            peer_addr,
            &auth_ok,
            local_store,
            &manifest,
            output_path,
        )?;
        let _ = write_lan_frame(&mut stream, LanFrameType::Bye, &[]);
        Ok(res)
    }

    /// Pulls `file_id` over authenticated LAN TCP and records a tamper-evident `lan_peer_pull`
    /// entry in `db`'s hash-chained compliance audit log when reconstruction completes.
    pub fn pull_file_by_id_audited(
        &self,
        peer_addr: SocketAddr,
        local_store: &mut CdcChunkStore,
        db: &mut crate::db::SyncDb,
        file_id: &str,
        audit: &LanPullAuditContext<'_>,
        output_path: Option<&Path>,
    ) -> Result<LanAuditedPullResult, GDriveError> {
        let (report, bytes) = self.pull_file_by_id(peer_addr, local_store, file_id, output_path)?;
        let audit_entry = if report.fully_reconstructed {
            let detail = format!(
                "peer={} server_peer_id={} lan_chunks={} local_have={} lan_bytes={} drive_api_bytes={} wan_offload_bps={}",
                report.peer_addr,
                report.server_peer_id,
                report.lan_pulled_chunks,
                report.local_have_chunks,
                report.lan_bytes_received,
                report.drive_api_bytes_downloaded,
                report.wan_offload_bps,
            );
            Some(db.record_compliance_event(
                audit.actor,
                crate::audit_log::AuditAction::LanPeerPull,
                audit.logical_path,
                &report.file_sha256_hex,
                &detail,
            )?)
        } else {
            None
        };
        Ok(LanAuditedPullResult {
            report,
            reconstructed_bytes: bytes,
            audit_entry,
        })
    }

    fn pull_manifest_on_stream(
        &self,
        stream: &mut TcpStream,
        peer_addr: SocketAddr,
        auth_ok: &AuthOkPayload,
        local_store: &mut CdcChunkStore,
        manifest: &CdcChunkManifest,
        output_path: Option<&Path>,
    ) -> Result<(LanPullReport, Option<Vec<u8>>), GDriveError> {
        let want_digests: Vec<String> = manifest
            .chunks
            .iter()
            .map(|c| c.sha256_hex.clone())
            .collect();

        // Track locally reused bytes BEFORE pulling missing chunks.
        let mut local_reused_bytes = 0u64;
        for span in &manifest.chunks {
            if local_store.has_chunk(&span.sha256_hex) {
                local_reused_bytes = local_reused_bytes.saturating_add(span.length as u64);
            }
        }

        let chunk_report =
            self.pull_chunks_on_stream(stream, peer_addr, auth_ok, local_store, &want_digests)?;

        let missing_count = chunk_report.missing_on_peer_digests.len();
        let missing_set: BTreeSet<&str> = chunk_report
            .missing_on_peer_digests
            .iter()
            .map(String::as_str)
            .collect();
        let missing_bytes: u64 = manifest
            .chunks
            .iter()
            .filter(|c| missing_set.contains(c.sha256_hex.as_str()))
            .map(|c| c.length as u64)
            .sum();

        let satisfied_bytes = manifest.total_size.saturating_sub(missing_bytes);
        let wan_offload_bps = if manifest.total_size == 0 {
            10_000
        } else {
            let num = (satisfied_bytes as u128).saturating_mul(10_000);
            u64::try_from(num / (manifest.total_size as u128)).unwrap_or(10_000)
        };

        if missing_count > 0 {
            let report = LanPullReport {
                file_id: manifest.file_id.clone(),
                peer_addr: peer_addr.to_string(),
                server_peer_id: auth_ok.server_peer_id.clone(),
                total_chunks: manifest.chunks.len(),
                unique_chunks: chunk_report.requested_unique_chunks,
                local_have_chunks: chunk_report.local_have_chunks,
                lan_pulled_chunks: chunk_report.lan_pulled_chunks,
                missing_on_peer_chunks: missing_count,
                missing_on_peer_digests: chunk_report.missing_on_peer_digests,
                local_reused_bytes,
                lan_bytes_received: chunk_report.lan_bytes_received,
                drive_api_bytes_downloaded: 0,
                wan_offload_bps,
                reconstructed_size: 0,
                file_md5_hex: manifest.file_md5_hex.clone(),
                file_sha256_hex: manifest.file_sha256_hex.clone(),
                output_path: output_path.map(|p| p.to_string_lossy().to_string()),
                fully_reconstructed: false,
            };
            return Ok((report, None));
        }

        local_store.register_manifest(manifest.clone())?;
        local_store.save_index()?;
        let reconstructed = local_store.reconstruct_file(&manifest.file_id)?;

        if let Some(out) = output_path {
            write_bytes_atomically(out, &reconstructed)?;
        }

        let report = LanPullReport {
            file_id: manifest.file_id.clone(),
            peer_addr: peer_addr.to_string(),
            server_peer_id: auth_ok.server_peer_id.clone(),
            total_chunks: manifest.chunks.len(),
            unique_chunks: chunk_report.requested_unique_chunks,
            local_have_chunks: chunk_report.local_have_chunks,
            lan_pulled_chunks: chunk_report.lan_pulled_chunks,
            missing_on_peer_chunks: 0,
            missing_on_peer_digests: Vec::new(),
            local_reused_bytes,
            lan_bytes_received: chunk_report.lan_bytes_received,
            drive_api_bytes_downloaded: 0,
            wan_offload_bps: 10_000,
            reconstructed_size: reconstructed.len() as u64,
            file_md5_hex: manifest.file_md5_hex.clone(),
            file_sha256_hex: manifest.file_sha256_hex.clone(),
            output_path: output_path.map(|p| p.to_string_lossy().to_string()),
            fully_reconstructed: true,
        };
        Ok((report, Some(reconstructed)))
    }
}

/// Helper to seed a local directory or single file into `<cas_root>/cdc/` so it can be served via `lan-serve`.
pub fn index_file_for_lan_serve(
    cas_root: &Path,
    cdc_config: FastCdcConfig,
    file_id: &str,
    bytes: &[u8],
) -> Result<CdcChunkManifest, GDriveError> {
    let mut store = CdcChunkStore::open(cas_root, cdc_config)?;
    store.put_file(file_id, bytes)?;
    store.save_index()?;
    store
        .manifest(file_id)
        .cloned()
        .ok_or_else(|| GDriveError::NotFound(format!("indexed manifest {file_id}")))
}

/// Resolves a LAN peer CAS directory (`--cas-dir` if explicit, otherwise `<local>/.gdrive-cas`).
pub fn resolve_lan_cas_dir(local_root: &Path, explicit_cas_dir: Option<&Path>) -> PathBuf {
    explicit_cas_dir
        .map(Path::to_path_buf)
        .unwrap_or_else(|| local_root.join(crate::migrate_mode::CAS_DIR_NAME))
}
