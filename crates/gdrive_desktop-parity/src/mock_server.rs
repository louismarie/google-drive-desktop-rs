use gdrive_desktop_core::{
    effective_capabilities, eval_query_on_file, md5_hex, parse_drive_query, sha256_hex, AboutInfo,
    AboutUser, ChangeListPage, CommentAuthor, DriveChange, DriveComment, DriveFile, DriveLabel,
    DriveLabelInfo, DrivePermission, DriveRevision, FileCapabilities, LabelModification,
    PermissionGrantRequest, PermissionRole, PermissionType, QuotedFileContent, SharedDrive,
    SharedDriveRole, ShortcutDetails, StorageQuota, MIME_OCTET_STREAM,
};
use serde::Deserialize;
use std::collections::{BTreeMap, VecDeque};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

#[derive(Debug, Clone)]
struct InjectedFault {
    status: u16,
    body: String,
    retry_after: Option<u64>,
}

#[derive(Debug, Clone)]
struct ServerUploadSession {
    file_id: Option<String>,
    name: String,
    mime_type: String,
    parents: Vec<String>,
    drive_id: Option<String>,
    expected_size: Option<u64>,
    buffer: Vec<u8>,
    completed_file: Option<DriveFile>,
}

#[derive(Debug, Clone)]
struct ServerRevision {
    meta: DriveRevision,
    bytes: Vec<u8>,
}

#[derive(Debug, Default)]
struct MockServerState {
    files: BTreeMap<String, DriveFile>,
    contents: BTreeMap<String, Vec<u8>>,
    revisions: BTreeMap<String, Vec<ServerRevision>>,
    comments: BTreeMap<String, Vec<DriveComment>>,
    permissions: BTreeMap<String, Vec<DrivePermission>>,
    export_payloads: BTreeMap<(String, String), Vec<u8>>,
    shared_drives: BTreeMap<String, SharedDrive>,
    change_log: Vec<DriveChange>,
    sessions: BTreeMap<String, ServerUploadSession>,
    next_file_seq: u64,
    next_session_seq: u64,
    next_comment_seq: u64,
    next_perm_seq: u64,
    forced_page_size: Option<usize>,
    corrupt_download_id: Option<String>,
    fault_queue: VecDeque<InjectedFault>,
    /// Per-scope `(drive_key -> (min_valid_token_1based, http_status))` for expired token simulation.
    min_valid_tokens: BTreeMap<String, (usize, u16)>,
    /// Optional finite byte quota for My Drive (`403 storageQuotaExceeded`).
    storage_quota_limit: Option<u64>,
    /// Optional per-Shared-Drive active file count cap (`403 teamDriveFileLimitExceeded`).
    shared_drive_file_limits: BTreeMap<String, usize>,
    about_user: Option<AboutUser>,
    status_probe_count: usize,
    resumable_308_count: usize,
    faults_served_count: usize,
    permission_denied_count: usize,
    quota_exceeded_count: usize,
    expired_token_rejections: usize,
    range_requests_served: usize,
    convert_uploads_served: usize,
    oauth_refreshes_served: usize,
    unauthorized_401_count: usize,
    revisions_served_count: usize,
    about_requests_served: usize,
    comments_served_count: usize,
    permissions_served_count: usize,
    labels_modified_count: usize,
    metadata_creates_served: usize,
    /// When `Some(tok)`, all `/drive/v3/*` and `/upload/*` endpoints require `Authorization: Bearer <tok>`.
    required_bearer_token: Option<String>,
    /// Optional OAuth2 refresh rule: `(expected_refresh_token, new_access_token, rotated_refresh_token)`.
    oauth_refresh_rule: Option<(String, String, Option<String>)>,
}

impl MockServerState {
    fn compute_storage_quota(&self) -> StorageQuota {
        let mut usage_in_drive: u64 = 0;
        let mut usage_in_drive_trash: u64 = 0;
        for f in self.files.values() {
            if f.drive_id.is_some() || f.is_folder() || f.is_shortcut() {
                continue;
            }
            if f.trashed {
                usage_in_drive_trash = usage_in_drive_trash.saturating_add(f.size);
            } else {
                usage_in_drive = usage_in_drive.saturating_add(f.size);
            }
        }
        StorageQuota {
            limit: self.storage_quota_limit,
            usage: usage_in_drive,
            usage_in_drive,
            usage_in_drive_trash,
        }
    }

    fn check_quota_for_upload(
        &self,
        existing_file_id: Option<&str>,
        drive_id: Option<&str>,
        incoming_size: u64,
    ) -> Option<(&'static str, String)> {
        if let Some(did) = drive_id {
            if let Some(&max_files) = self.shared_drive_file_limits.get(did) {
                let is_new_file = existing_file_id
                    .and_then(|fid| self.files.get(fid))
                    .is_none_or(|f| f.trashed);
                if is_new_file {
                    let current_active = self
                        .files
                        .values()
                        .filter(|f| {
                            !f.trashed && !f.is_folder() && f.drive_id.as_deref() == Some(did)
                        })
                        .count();
                    if current_active >= max_files {
                        return Some((
                            "teamDriveFileLimitExceeded",
                            format!(
                                "Shared Drive {did} file limit exceeded ({current_active}/{max_files})"
                            ),
                        ));
                    }
                }
            }
            return None;
        }

        if let Some(limit) = self.storage_quota_limit {
            let quota = self.compute_storage_quota();
            let replaced_size = existing_file_id
                .and_then(|fid| self.files.get(fid))
                .filter(|f| !f.trashed && f.drive_id.is_none())
                .map(|f| f.size)
                .unwrap_or(0);
            let projected = quota
                .usage_in_drive
                .saturating_sub(replaced_size)
                .saturating_add(incoming_size);
            if projected > limit {
                return Some((
                    "storageQuotaExceeded",
                    format!(
                        "The user's Drive storage quota has been exceeded (projected={projected}, limit={limit})."
                    ),
                ));
            }
        }
        None
    }

    fn upsert_file_and_content(&mut self, mut file: DriveFile, content: Vec<u8>) -> DriveFile {
        let prev_version = self
            .files
            .get(&file.id)
            .and_then(|f| f.version)
            .unwrap_or(0);
        if file.version.is_none() {
            file.version = Some(prev_version.saturating_add(1));
        }
        let prev_md5 = self
            .files
            .get(&file.id)
            .and_then(|f| f.md5_checksum.clone());
        let is_binary_content = !file.is_folder()
            && !file.is_shortcut()
            && !file.mime_type.starts_with("application/vnd.google-apps.");
        if is_binary_content {
            let new_md5 = md5_hex(&content);
            file.size = content.len() as u64;
            file.md5_checksum = Some(new_md5.clone());
            file.sha256_checksum = Some(sha256_hex(&content));
            let content_changed = prev_md5.as_deref() != Some(new_md5.as_str())
                || !self.revisions.contains_key(&file.id);
            if content_changed {
                let rev_list = self.revisions.entry(file.id.clone()).or_default();
                let rev_num = rev_list.len() + 1;
                let modified_time = if file.modified_time.is_empty() {
                    format!("2026-01-01T00:00:{:02}Z", (rev_num % 60))
                } else {
                    file.modified_time.clone()
                };
                rev_list.push(ServerRevision {
                    meta: DriveRevision {
                        id: format!("rev_{rev_num}"),
                        mime_type: file.mime_type.clone(),
                        modified_time,
                        keep_forever: false,
                        md5_checksum: Some(new_md5),
                        size: content.len() as u64,
                        original_filename: Some(file.name.clone()),
                    },
                    bytes: content.clone(),
                });
            }
            self.contents.insert(file.id.clone(), content);
        } else if !content.is_empty() {
            self.contents.insert(file.id.clone(), content);
        }
        let change = DriveChange {
            file_id: file.id.clone(),
            removed: false,
            drive_id: file.drive_id.clone(),
            time: if file.modified_time.is_empty() {
                None
            } else {
                Some(file.modified_time.clone())
            },
            file: Some(file.clone()),
        };
        self.files.insert(file.id.clone(), file.clone());
        self.change_log.push(change);
        file
    }

    fn trash_file(&mut self, file_id: &str) -> Option<DriveFile> {
        let mut file = self.files.get(file_id)?.clone();
        file.trashed = true;
        self.files.insert(file_id.to_string(), file.clone());
        self.change_log.push(DriveChange {
            file_id: file_id.to_string(),
            removed: false,
            drive_id: file.drive_id.clone(),
            time: None,
            file: Some(file.clone()),
        });
        Some(file)
    }

    fn untrash_file(&mut self, file_id: &str) -> Option<DriveFile> {
        let mut file = self.files.get(file_id)?.clone();
        file.trashed = false;
        self.files.insert(file_id.to_string(), file.clone());
        self.change_log.push(DriveChange {
            file_id: file_id.to_string(),
            removed: false,
            drive_id: file.drive_id.clone(),
            time: None,
            file: Some(file.clone()),
        });
        Some(file)
    }

    fn remove_file(&mut self, file_id: &str) {
        let drive_id = self.files.remove(file_id).and_then(|f| f.drive_id);
        self.contents.remove(file_id);
        self.revisions.remove(file_id);
        self.change_log.push(DriveChange {
            file_id: file_id.to_string(),
            removed: true,
            drive_id,
            time: None,
            file: None,
        });
    }
}

/// Real stateful in-process HTTP Google Drive API v3 mock server.
///
/// Supports:
/// - `GET /drive/v3/drives`
/// - `GET /drive/v3/files` (paginated listing)
/// - `GET /drive/v3/files/{fileId}` & `GET /drive/v3/files/{fileId}?alt=media`
/// - `GET /drive/v3/files/{fileId}/export?mimeType=...`
/// - `GET /drive/v3/changes/startPageToken` & `GET /drive/v3/changes?pageToken=...`
/// - `POST /upload/drive/v3/files?uploadType=resumable` & `PATCH /upload/drive/v3/files/{fileId}?uploadType=resumable`
/// - `PUT /upload/session/{sid}` with `308 Resume Incomplete`, `Range: bytes=0-N`, and `Content-Range: bytes */total` status probes
/// - `PATCH /drive/v3/files/{fileId}` (rename, `addParents`/`removeParents`, `trashed`)
/// - Deterministic fault injection (`403 userRateLimitExceeded`, `429`, `5xx`)
pub struct LiveMockDriveServer {
    addr: SocketAddr,
    state: Arc<Mutex<MockServerState>>,
    shutdown: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl LiveMockDriveServer {
    /// Starts a fresh in-process HTTP Drive v3 server bound to `127.0.0.1:0`.
    pub fn start() -> Result<Self, std::io::Error> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        let state = Arc::new(Mutex::new(MockServerState::default()));
        let shutdown = Arc::new(AtomicBool::new(false));

        let thread_state = Arc::clone(&state);
        let thread_shutdown = Arc::clone(&shutdown);
        let base_url = format!("http://{addr}");

        let handle = thread::spawn(move || {
            for incoming in listener.incoming() {
                if thread_shutdown.load(Ordering::SeqCst) {
                    break;
                }
                if let Ok(stream) = incoming {
                    if thread_shutdown.load(Ordering::SeqCst) {
                        break;
                    }
                    let _ = handle_connection(stream, &thread_state, &base_url);
                }
            }
        });

        Ok(Self {
            addr,
            state,
            shutdown,
            handle: Some(handle),
        })
    }

    /// Returns the server's HTTP base URL (`http://127.0.0.1:<port>`).
    pub fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// Registers a Shared Drive on the mock server.
    pub fn register_shared_drive(&self, drive: SharedDrive) {
        if let Ok(mut st) = self.state.lock() {
            st.shared_drives.insert(drive.id.clone(), drive);
        }
    }

    /// Updates the membership role (and derived capabilities) of a Shared Drive dynamically.
    pub fn set_shared_drive_role(&self, drive_id: &str, role: SharedDriveRole) {
        if let Ok(mut st) = self.state.lock() {
            if let Some(sd) = st.shared_drives.get_mut(drive_id) {
                sd.role = Some(role);
                sd.capabilities = Some(role.capabilities());
            }
        }
    }

    /// Overrides explicit Drive v3 `capabilities` on a specific file dynamically.
    pub fn set_file_capabilities(&self, file_id: &str, caps: FileCapabilities) {
        if let Ok(mut st) = self.state.lock() {
            if let Some(f) = st.files.get_mut(file_id) {
                f.capabilities = Some(caps);
            }
        }
    }

    /// Invalidates all `changes.list` page tokens strictly smaller than `min_valid_token`
    /// for My Drive (`None`) or a specific Shared Drive (`Some(drive_id)`), returning `status`
    /// (`410` Gone or `400` invalidPageToken).
    pub fn expire_tokens_before(
        &self,
        drive_id: Option<&str>,
        min_valid_token: usize,
        status: u16,
    ) {
        if let Ok(mut st) = self.state.lock() {
            let key = drive_id.unwrap_or("my_drive").to_string();
            st.min_valid_tokens.insert(key, (min_valid_token, status));
        }
    }

    /// Returns the next `startPageToken` integer that would be issued right now.
    pub fn current_head_token(&self) -> usize {
        self.state
            .lock()
            .map(|st| st.change_log.len() + 1)
            .unwrap_or(1)
    }

    /// Returns how many `403 insufficientFilePermissions` rejections the server emitted.
    pub fn permission_denied_count(&self) -> usize {
        self.state
            .lock()
            .map(|st| st.permission_denied_count)
            .unwrap_or(0)
    }

    /// Returns how many expired/invalid `pageToken` rejections (`410`/`400`) the server emitted.
    pub fn expired_token_rejections(&self) -> usize {
        self.state
            .lock()
            .map(|st| st.expired_token_rejections)
            .unwrap_or(0)
    }

    /// Seeds a file (metadata + optional content bytes) and appends a `DriveChange`.
    pub fn seed_file(&self, file: DriveFile, content: Vec<u8>) -> DriveFile {
        match self.state.lock() {
            Ok(mut st) => st.upsert_file_and_content(file, content),
            Err(_) => file,
        }
    }

    /// Registers custom exported bytes for a Workspace document + target export MIME type.
    pub fn seed_workspace_export(
        &self,
        file_id: impl Into<String>,
        export_mime: impl Into<String>,
        bytes: Vec<u8>,
    ) {
        if let Ok(mut st) = self.state.lock() {
            st.export_payloads
                .insert((file_id.into(), export_mime.into()), bytes);
        }
    }

    /// Marks `file_id` as trashed on the server and records a `DriveChange`.
    pub fn trash_file(&self, file_id: &str) -> Option<DriveFile> {
        self.state
            .lock()
            .ok()
            .and_then(|mut st| st.trash_file(file_id))
    }

    /// Restores (un-trashes) `file_id` on the server and records a `DriveChange`.
    pub fn untrash_file(&self, file_id: &str) -> Option<DriveFile> {
        self.state
            .lock()
            .ok()
            .and_then(|mut st| st.untrash_file(file_id))
    }

    /// Configures a finite My Drive storage quota byte limit (`403 storageQuotaExceeded`).
    pub fn set_storage_quota_limit(&self, limit_bytes: Option<u64>) {
        if let Ok(mut st) = self.state.lock() {
            st.storage_quota_limit = limit_bytes;
        }
    }

    /// Configures a per-Shared-Drive active file count limit (`403 teamDriveFileLimitExceeded`).
    pub fn set_shared_drive_file_limit(&self, drive_id: impl Into<String>, limit: Option<usize>) {
        if let Ok(mut st) = self.state.lock() {
            let key = drive_id.into();
            match limit {
                Some(n) => {
                    st.shared_drive_file_limits.insert(key, n);
                }
                None => {
                    st.shared_drive_file_limits.remove(&key);
                }
            }
        }
    }

    /// Sets the `about.user` metadata returned by `GET /drive/v3/about`.
    pub fn set_about_user(&self, display_name: Option<String>, email_address: Option<String>) {
        if let Ok(mut st) = self.state.lock() {
            st.about_user = Some(AboutUser {
                display_name,
                email_address,
            });
        }
    }

    /// Returns how many `403 storageQuotaExceeded` / `teamDriveFileLimitExceeded` responses were served.
    pub fn quota_exceeded_count(&self) -> usize {
        self.state
            .lock()
            .map(|st| st.quota_exceeded_count)
            .unwrap_or(0)
    }

    /// Returns how many revision API calls were served.
    pub fn revisions_served_count(&self) -> usize {
        self.state
            .lock()
            .map(|st| st.revisions_served_count)
            .unwrap_or(0)
    }

    /// Returns how many `GET /drive/v3/about` calls were served.
    pub fn about_requests_served(&self) -> usize {
        self.state
            .lock()
            .map(|st| st.about_requests_served)
            .unwrap_or(0)
    }

    /// Lists revisions recorded on the server for `file_id`.
    pub fn list_server_revisions(&self, file_id: &str) -> Vec<DriveRevision> {
        self.state
            .lock()
            .ok()
            .and_then(|st| {
                st.revisions
                    .get(file_id)
                    .map(|v| v.iter().map(|r| r.meta.clone()).collect())
            })
            .unwrap_or_default()
    }

    /// Permanently removes `file_id` on the server (`removed: true` in `changes.list`).
    pub fn remove_file(&self, file_id: &str) {
        if let Ok(mut st) = self.state.lock() {
            st.remove_file(file_id);
        }
    }

    /// Forces a maximum `changes.list` page size to test multi-page token loops.
    pub fn set_forced_page_size(&self, page_size: Option<usize>) {
        if let Ok(mut st) = self.state.lock() {
            st.forced_page_size = page_size;
        }
    }

    /// Causes `?alt=media` downloads for `file_id` to emit corrupted bytes (for MD5 rejection tests).
    pub fn set_corrupt_download(&self, file_id: Option<String>) {
        if let Ok(mut st) = self.state.lock() {
            st.corrupt_download_id = file_id;
        }
    }

    /// Queues a transient HTTP error to be returned on the next request.
    pub fn inject_fault(&self, status: u16, body: impl Into<String>, retry_after: Option<u64>) {
        if let Ok(mut st) = self.state.lock() {
            st.fault_queue.push_back(InjectedFault {
                status,
                body: body.into(),
                retry_after,
            });
        }
    }

    /// Returns a deterministic snapshot of all files currently stored on the server.
    pub fn snapshot_files(&self) -> BTreeMap<String, DriveFile> {
        self.state
            .lock()
            .map(|st| st.files.clone())
            .unwrap_or_default()
    }

    /// Returns raw stored bytes for `file_id`, if present.
    pub fn get_content(&self, file_id: &str) -> Option<Vec<u8>> {
        self.state
            .lock()
            .ok()
            .and_then(|st| st.contents.get(file_id).cloned())
    }

    /// Returns how many `Content-Range: bytes */total` status probes the server handled.
    pub fn status_probe_count(&self) -> usize {
        self.state
            .lock()
            .map(|st| st.status_probe_count)
            .unwrap_or(0)
    }

    /// Returns how many `308 Resume Incomplete` responses the server emitted.
    pub fn resumable_308_count(&self) -> usize {
        self.state
            .lock()
            .map(|st| st.resumable_308_count)
            .unwrap_or(0)
    }

    /// Returns how many injected transient faults were served.
    pub fn faults_served_count(&self) -> usize {
        self.state
            .lock()
            .map(|st| st.faults_served_count)
            .unwrap_or(0)
    }

    /// Configures Bearer token enforcement on all Drive API endpoints and an OAuth2 refresh rule
    /// for `POST /oauth2/v4/token` (and `POST /token`).
    pub fn configure_oauth(
        &self,
        required_bearer_token: Option<String>,
        refresh_rule: Option<(String, String, Option<String>)>,
    ) {
        if let Ok(mut st) = self.state.lock() {
            st.required_bearer_token = required_bearer_token;
            st.oauth_refresh_rule = refresh_rule;
        }
    }

    /// Returns how many HTTP `Range:` download requests (`206 Partial Content`) were served.
    pub fn range_requests_served(&self) -> usize {
        self.state
            .lock()
            .map(|st| st.range_requests_served)
            .unwrap_or(0)
    }

    /// Returns how many `convert=true` Workspace conversion uploads were served.
    pub fn convert_uploads_served(&self) -> usize {
        self.state
            .lock()
            .map(|st| st.convert_uploads_served)
            .unwrap_or(0)
    }

    /// Returns how many OAuth2 token refreshes were served.
    pub fn oauth_refreshes_served(&self) -> usize {
        self.state
            .lock()
            .map(|st| st.oauth_refreshes_served)
            .unwrap_or(0)
    }

    /// Returns how many `401 Unauthorized` rejections were emitted.
    pub fn unauthorized_401_count(&self) -> usize {
        self.state
            .lock()
            .map(|st| st.unauthorized_401_count)
            .unwrap_or(0)
    }

    /// Seeds a Drive v3 comment (with optional replies) onto `file_id`.
    pub fn seed_comment(&self, file_id: &str, comment: DriveComment) {
        if let Ok(mut st) = self.state.lock() {
            st.comments
                .entry(file_id.to_string())
                .or_default()
                .push(comment);
        }
    }

    /// Returns how many `comments.list` / `comments.create` calls were served.
    pub fn comments_served_count(&self) -> usize {
        self.state
            .lock()
            .map(|st| st.comments_served_count)
            .unwrap_or(0)
    }

    /// Returns how many `modifyLabels` calls were served.
    pub fn labels_modified_count(&self) -> usize {
        self.state
            .lock()
            .map(|st| st.labels_modified_count)
            .unwrap_or(0)
    }

    /// Returns how many metadata-only `POST /drive/v3/files` calls were served.
    pub fn metadata_creates_served(&self) -> usize {
        self.state
            .lock()
            .map(|st| st.metadata_creates_served)
            .unwrap_or(0)
    }

    /// Seeds a Drive v3 [`DrivePermission`] onto `file_id`.
    pub fn seed_permission(&self, file_id: &str, permission: DrivePermission) {
        if let Ok(mut st) = self.state.lock() {
            st.permissions
                .entry(file_id.to_string())
                .or_default()
                .push(permission);
        }
    }

    /// Returns how many `/permissions` API calls were served.
    pub fn permissions_served_count(&self) -> usize {
        self.state
            .lock()
            .map(|st| st.permissions_served_count)
            .unwrap_or(0)
    }
}

impl Drop for LiveMockDriveServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.addr);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

struct HttpRequest {
    method: String,
    path: String,
    query: BTreeMap<String, String>,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

struct HttpResponse {
    status: u16,
    reason: &'static str,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl HttpResponse {
    fn json(status: u16, value: &serde_json::Value) -> Self {
        let body = serde_json::to_vec(value).unwrap_or_default();
        Self {
            status,
            reason: status_reason(status),
            headers: vec![("Content-Type".to_string(), "application/json".to_string())],
            body,
        }
    }

    fn bytes(status: u16, content_type: &str, body: Vec<u8>) -> Self {
        Self {
            status,
            reason: status_reason(status),
            headers: vec![("Content-Type".to_string(), content_type.to_string())],
            body,
        }
    }

    fn empty(status: u16) -> Self {
        Self {
            status,
            reason: status_reason(status),
            headers: Vec::new(),
            body: Vec::new(),
        }
    }

    fn with_header(mut self, k: impl Into<String>, v: impl Into<String>) -> Self {
        self.headers.push((k.into(), v.into()));
        self
    }
}

fn status_reason(code: u16) -> &'static str {
    match code {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        206 => "Partial Content",
        308 => "Resume Incomplete",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        410 => "Gone",
        416 => "Range Not Satisfiable",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "Status",
    }
}

fn handle_connection(
    mut stream: TcpStream,
    state: &Arc<Mutex<MockServerState>>,
    base_url: &str,
) -> std::io::Result<()> {
    let req = match read_http_request(&mut stream)? {
        Some(r) => r,
        None => return Ok(()),
    };
    let resp = route_request(&req, state, base_url);
    write_http_response(&mut stream, &resp)
}

fn read_http_request(stream: &mut TcpStream) -> std::io::Result<Option<HttpRequest>> {
    let mut reader = BufReader::new(stream);
    let mut request_line = String::new();
    let n = reader.read_line(&mut request_line)?;
    if n == 0 {
        return Ok(None);
    }

    let mut parts = request_line.split_whitespace();
    let Some(method) = parts.next() else {
        return Ok(None);
    };
    let Some(raw_target) = parts.next() else {
        return Ok(None);
    };

    let (raw_path, raw_query) = match raw_target.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (raw_target, None),
    };

    let path = percent_decode(raw_path);
    let mut query = BTreeMap::new();
    if let Some(q) = raw_query {
        for pair in q.split('&') {
            if pair.is_empty() {
                continue;
            }
            let (k, v) = match pair.split_once('=') {
                Some((k, v)) => (percent_decode(k), percent_decode(v)),
                None => (percent_decode(pair), String::new()),
            };
            query.insert(k, v);
        }
    }

    let mut headers = BTreeMap::new();
    loop {
        let mut line = String::new();
        let read = reader.read_line(&mut line)?;
        if read == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let body = if headers
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
    {
        read_chunked_body(&mut reader)?
    } else if let Some(len) = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok())
    {
        let mut buf = vec![0u8; len];
        reader.read_exact(&mut buf)?;
        buf
    } else {
        Vec::new()
    };

    Ok(Some(HttpRequest {
        method: method.to_string(),
        path,
        query,
        headers,
        body,
    }))
}

fn read_chunked_body<R: BufRead>(reader: &mut R) -> std::io::Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let mut size_line = String::new();
        reader.read_line(&mut size_line)?;
        let hex = size_line.trim().split(';').next().unwrap_or("0");
        let chunk_len = usize::from_str_radix(hex, 16).unwrap_or(0);
        if chunk_len == 0 {
            let mut trailer = String::new();
            let _ = reader.read_line(&mut trailer);
            break;
        }
        let mut chunk = vec![0u8; chunk_len];
        reader.read_exact(&mut chunk)?;
        out.extend_from_slice(&chunk);
        let mut crlf = [0u8; 2];
        let _ = reader.read_exact(&mut crlf);
    }
    Ok(out)
}

fn write_http_response(stream: &mut TcpStream, resp: &HttpResponse) -> std::io::Result<()> {
    write!(
        stream,
        "HTTP/1.1 {} {}\r\nContent-Length: {}\r\nConnection: close\r\n",
        resp.status,
        resp.reason,
        resp.body.len()
    )?;
    for (k, v) in &resp.headers {
        write!(stream, "{k}: {v}\r\n")?;
    }
    stream.write_all(b"\r\n")?;
    stream.write_all(&resp.body)?;
    stream.flush()
}

fn route_request(
    req: &HttpRequest,
    state_lock: &Arc<Mutex<MockServerState>>,
    base_url: &str,
) -> HttpResponse {
    let Ok(mut st) = state_lock.lock() else {
        return HttpResponse::empty(500);
    };

    // OAuth2 token refresh endpoint (never gated by existing Bearer token).
    if req.method == "POST" && (req.path == "/oauth2/v4/token" || req.path == "/token") {
        return handle_oauth_token_refresh(req, &mut st);
    }

    // Optional Bearer token authentication check for Drive API endpoints.
    if let Some(ref required) = st.required_bearer_token {
        let expected_hdr = format!("Bearer {required}");
        let actual_hdr = req.headers.get("authorization").map(String::as_str);
        if actual_hdr != Some(expected_hdr.as_str()) {
            st.unauthorized_401_count += 1;
            return HttpResponse::json(
                401,
                &serde_json::json!({
                    "error": {
                        "code": 401,
                        "message": "Invalid Credentials",
                        "errors": [{ "reason": "authError", "message": "Invalid Credentials" }]
                    }
                }),
            );
        }
    }

    if let Some(fault) = st.fault_queue.pop_front() {
        st.faults_served_count += 1;
        let mut resp =
            HttpResponse::bytes(fault.status, "application/json", fault.body.into_bytes());
        if let Some(secs) = fault.retry_after {
            resp = resp.with_header("Retry-After", secs.to_string());
        }
        return resp;
    }

    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/drive/v3/about") => {
            st.about_requests_served += 1;
            let info = AboutInfo {
                storage_quota: st.compute_storage_quota(),
                user: st.about_user.clone(),
            };
            let val = serde_json::to_value(&info).unwrap_or_default();
            HttpResponse::json(200, &val)
        }
        ("GET", "/drive/v3/drives") => {
            let drives: Vec<SharedDrive> = st.shared_drives.values().cloned().collect();
            HttpResponse::json(200, &serde_json::json!({ "drives": drives }))
        }
        ("GET", "/drive/v3/changes/startPageToken") => {
            let token = (st.change_log.len() + 1).to_string();
            HttpResponse::json(200, &serde_json::json!({ "startPageToken": token }))
        }
        ("GET", "/drive/v3/changes") => handle_changes_list(req, &mut st),
        ("GET", "/drive/v3/files") => handle_files_list(req, &st),
        ("POST", "/drive/v3/files") => handle_file_create_metadata(req, &mut st),
        ("POST", "/upload/drive/v3/files") => handle_upload_init(req, None, &mut st, base_url),
        _ => {
            if let Some(file_id) = req.path.strip_prefix("/upload/drive/v3/files/") {
                if req.method == "PATCH" {
                    return handle_upload_init(req, Some(file_id.to_string()), &mut st, base_url);
                }
            }
            if let Some(sess_id) = req.path.strip_prefix("/upload/session/") {
                if req.method == "PUT" {
                    return handle_upload_put(req, sess_id, &mut st);
                }
            }
            if let Some(rest) = req.path.strip_prefix("/drive/v3/files/") {
                if let Some((file_id, rev_tail)) = rest.split_once("/revisions") {
                    if rev_tail.is_empty() && req.method == "GET" {
                        return handle_revisions_list(req, file_id, &mut st);
                    }
                    if let Some(rev_id) = rev_tail.strip_prefix('/') {
                        if req.method == "GET" {
                            return handle_revision_get(req, file_id, rev_id, &mut st);
                        } else if req.method == "PATCH" {
                            return handle_revision_patch(req, file_id, rev_id, &mut st);
                        }
                    }
                }
                if let Some((file_id, perm_tail)) = rest.split_once("/permissions") {
                    if perm_tail.is_empty() {
                        if req.method == "GET" {
                            return handle_permissions_list(req, file_id, &mut st);
                        } else if req.method == "POST" {
                            return handle_permission_grant(req, file_id, &mut st);
                        }
                    } else if let Some(perm_id) = perm_tail.strip_prefix('/') {
                        if req.method == "DELETE" {
                            return handle_permission_revoke(file_id, perm_id, &mut st);
                        }
                    }
                }
                if let Some(file_id) = rest.strip_suffix("/comments") {
                    if req.method == "GET" {
                        return handle_comments_list(req, file_id, &mut st);
                    } else if req.method == "POST" {
                        return handle_comment_create(req, file_id, &mut st);
                    }
                }
                if let Some(file_id) = rest.strip_suffix("/modifyLabels") {
                    if req.method == "POST" {
                        return handle_modify_labels(req, file_id, &mut st);
                    }
                }
                if let Some(file_id) = rest.strip_suffix("/export") {
                    if req.method == "GET" {
                        return handle_export(req, file_id, &st);
                    }
                } else if req.method == "GET" {
                    return handle_file_get(req, rest, &mut st);
                } else if req.method == "PATCH" {
                    return handle_file_patch(req, rest, &mut st);
                } else if req.method == "DELETE" {
                    return handle_file_delete(rest, &mut st);
                }
            }
            HttpResponse::json(
                404,
                &serde_json::json!({ "error": { "code": 404, "message": format!("unknown route {} {}", req.method, req.path) } }),
            )
        }
    }
}

fn handle_changes_list(req: &HttpRequest, st: &mut MockServerState) -> HttpResponse {
    let Some(token_str) = req.query.get("pageToken") else {
        return HttpResponse::json(400, &serde_json::json!({ "error": "missing pageToken" }));
    };
    let Ok(token_1based) = token_str.parse::<usize>() else {
        st.expired_token_rejections += 1;
        return HttpResponse::json(
            400,
            &serde_json::json!({
                "error": {
                    "code": 400,
                    "message": "Invalid Value",
                    "errors": [{ "reason": "invalidPageToken", "message": "Invalid pageToken" }]
                }
            }),
        );
    };
    let drive_filter = req.query.get("driveId").map(String::as_str);
    let scope_key = drive_filter.unwrap_or("my_drive");
    if let Some(&(min_valid, status)) = st.min_valid_tokens.get(scope_key) {
        if token_1based < min_valid {
            st.expired_token_rejections += 1;
            let body = if status == 410 {
                serde_json::json!({
                    "error": {
                        "code": 410,
                        "message": "Change token expired; full resync required",
                        "errors": [{ "reason": "gone", "message": "pageToken expired" }]
                    }
                })
            } else {
                serde_json::json!({
                    "error": {
                        "code": 400,
                        "message": "Invalid Value",
                        "errors": [{ "reason": "invalidPageToken", "message": "Invalid pageToken" }]
                    }
                })
            };
            return HttpResponse::json(status, &body);
        }
    }
    let start_idx = token_1based.saturating_sub(1);

    let req_page_size = req
        .query
        .get("pageSize")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(100)
        .max(1);
    let effective_page_size = match st.forced_page_size {
        Some(forced) => req_page_size.min(forced.max(1)),
        None => req_page_size,
    };

    let total = st.change_log.len();
    let clamped_start = start_idx.min(total);
    let end = clamped_start.saturating_add(effective_page_size).min(total);

    let changes: Vec<DriveChange> = st
        .change_log
        .get(clamped_start..end)
        .unwrap_or(&[])
        .iter()
        .filter(|ch| match drive_filter {
            Some(sd) => {
                ch.drive_id.as_deref() == Some(sd)
                    || ch.file.as_ref().and_then(|f| f.drive_id.as_deref()) == Some(sd)
            }
            None => true,
        })
        .cloned()
        .collect();

    let page = if end < total {
        ChangeListPage {
            start_page_token: None,
            next_page_token: Some((end + 1).to_string()),
            new_start_page_token: None,
            changes,
        }
    } else {
        ChangeListPage {
            start_page_token: None,
            next_page_token: None,
            new_start_page_token: Some((total + 1).to_string()),
            changes,
        }
    };

    let val = serde_json::to_value(&page).unwrap_or_default();
    HttpResponse::json(200, &val)
}

fn handle_files_list(req: &HttpRequest, st: &MockServerState) -> HttpResponse {
    let active: Vec<DriveFile> = if let Some(raw_q) = req.query.get("q") {
        let parsed = match parse_drive_query(raw_q) {
            Ok(expr) => expr,
            Err(err) => {
                return HttpResponse::json(
                    400,
                    &serde_json::json!({
                        "error": {
                            "code": 400,
                            "message": format!("Invalid Value: {err}"),
                            "errors": [{ "reason": "invalid", "message": err.to_string() }]
                        }
                    }),
                );
            }
        };
        st.files
            .values()
            .filter(|f| eval_query_on_file(&parsed, f))
            .cloned()
            .collect()
    } else {
        st.files.values().filter(|f| !f.trashed).cloned().collect()
    };
    let start = req
        .query
        .get("pageToken")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(0);
    let page_size = req
        .query
        .get("pageSize")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(100)
        .max(1);
    let effective = match st.forced_page_size {
        Some(forced) => page_size.min(forced.max(1)),
        None => page_size,
    };
    let clamped = start.min(active.len());
    let end = clamped.saturating_add(effective).min(active.len());
    let slice = active.get(clamped..end).unwrap_or(&[]);
    let next_token = if end < active.len() {
        Some(end.to_string())
    } else {
        None
    };

    let mut map = serde_json::Map::new();
    map.insert(
        "files".to_string(),
        serde_json::to_value(slice).unwrap_or_default(),
    );
    if let Some(tok) = next_token {
        map.insert("nextPageToken".to_string(), serde_json::Value::String(tok));
    }
    HttpResponse::json(200, &serde_json::Value::Object(map))
}

fn handle_oauth_token_refresh(req: &HttpRequest, st: &mut MockServerState) -> HttpResponse {
    let body_str = String::from_utf8_lossy(&req.body);
    let mut form = BTreeMap::new();
    for pair in body_str.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            form.insert(percent_decode(k), percent_decode(v));
        }
    }
    if form.get("grant_type").map(String::as_str) != Some("refresh_token") {
        return HttpResponse::json(
            400,
            &serde_json::json!({ "error": "unsupported_grant_type" }),
        );
    }
    let supplied_rt = form.get("refresh_token").cloned().unwrap_or_default();
    let Some((expected_rt, next_access, rotated_rt)) = st.oauth_refresh_rule.clone() else {
        return HttpResponse::json(400, &serde_json::json!({ "error": "invalid_grant" }));
    };
    if supplied_rt != expected_rt {
        return HttpResponse::json(401, &serde_json::json!({ "error": "invalid_grant" }));
    }

    st.required_bearer_token = Some(next_access.clone());
    st.oauth_refreshes_served += 1;
    let mut out = serde_json::json!({
        "access_token": next_access,
        "expires_in": 3600,
        "token_type": "Bearer",
        "scope": "https://www.googleapis.com/auth/drive"
    });
    if let Some(rot) = rotated_rt {
        if let Some(obj) = out.as_object_mut() {
            obj.insert("refresh_token".to_string(), serde_json::Value::String(rot));
        }
    }
    HttpResponse::json(200, &out)
}

fn handle_file_get(req: &HttpRequest, file_id: &str, st: &mut MockServerState) -> HttpResponse {
    let Some(file) = st.files.get(file_id).cloned() else {
        return HttpResponse::json(404, &serde_json::json!({ "error": "file not found" }));
    };

    if req.query.get("alt").map(String::as_str) == Some("media") {
        let mut bytes = st.contents.get(file_id).cloned().unwrap_or_default();
        if st.corrupt_download_id.as_deref() == Some(file_id) {
            bytes.extend_from_slice(b"__CORRUPTED__");
        }
        let total = bytes.len();
        let version_hdr = file.version.map(|v| v.to_string());

        if let Some(range_raw) = req.headers.get("range") {
            if let Some(spec) = range_raw.trim().strip_prefix("bytes=") {
                if let Some((start_s, end_s)) = spec.split_once('-') {
                    if let Ok(start) = start_s.trim().parse::<usize>() {
                        if start >= total {
                            return HttpResponse::empty(416)
                                .with_header("Content-Range", format!("bytes */{total}"));
                        }
                        let end = if end_s.trim().is_empty() {
                            total - 1
                        } else {
                            end_s
                                .trim()
                                .parse::<usize>()
                                .unwrap_or(total - 1)
                                .min(total - 1)
                        };
                        if end < start {
                            return HttpResponse::empty(416)
                                .with_header("Content-Range", format!("bytes */{total}"));
                        }
                        st.range_requests_served += 1;
                        let slice = bytes[start..=end].to_vec();
                        let mut resp = HttpResponse::bytes(206, &file.mime_type, slice)
                            .with_header("Accept-Ranges", "bytes")
                            .with_header("Content-Range", format!("bytes {start}-{end}/{total}"));
                        if let Some(ver) = version_hdr {
                            resp = resp.with_header("X-Drive-Version", ver);
                        }
                        return resp;
                    }
                }
            }
        }

        let mut resp =
            HttpResponse::bytes(200, &file.mime_type, bytes).with_header("Accept-Ranges", "bytes");
        if let Some(ver) = version_hdr {
            resp = resp.with_header("X-Drive-Version", ver);
        }
        return resp;
    }

    let val = serde_json::to_value(&file).unwrap_or_default();
    HttpResponse::json(200, &val)
}

fn handle_export(req: &HttpRequest, file_id: &str, st: &MockServerState) -> HttpResponse {
    let Some(file) = st.files.get(file_id) else {
        return HttpResponse::json(404, &serde_json::json!({ "error": "file not found" }));
    };
    let Some(target_mime) = req.query.get("mimeType") else {
        return HttpResponse::json(400, &serde_json::json!({ "error": "missing mimeType" }));
    };

    if let Some(custom) = st
        .export_payloads
        .get(&(file_id.to_string(), target_mime.clone()))
    {
        return HttpResponse::bytes(200, target_mime, custom.clone());
    }

    let raw_content = st
        .contents
        .get(file_id)
        .map(|b| String::from_utf8_lossy(b).to_string())
        .unwrap_or_default();
    let exported = format!(
        "GDRIVE_EXPORT|mime={target_mime}|id={}|name={}|body={raw_content}",
        file.id, file.name
    );
    HttpResponse::bytes(200, target_mime, exported.into_bytes())
}

#[derive(Debug, Deserialize, Default)]
struct UploadInitBody {
    #[serde(default)]
    name: Option<String>,
    #[serde(rename = "mimeType", default)]
    mime_type: Option<String>,
    #[serde(default)]
    parents: Option<Vec<String>>,
    #[serde(rename = "driveId", default)]
    drive_id: Option<String>,
}

fn handle_upload_init(
    req: &HttpRequest,
    existing_file_id: Option<String>,
    st: &mut MockServerState,
    base_url: &str,
) -> HttpResponse {
    if req.query.get("uploadType").map(String::as_str) != Some("resumable") {
        return HttpResponse::json(
            400,
            &serde_json::json!({ "error": "uploadType=resumable required" }),
        );
    }

    let parsed: UploadInitBody = if req.body.is_empty() {
        UploadInitBody::default()
    } else {
        serde_json::from_slice(&req.body).unwrap_or_default()
    };

    let existing = existing_file_id
        .as_deref()
        .and_then(|id| st.files.get(id).cloned());

    let drive_id = parsed
        .drive_id
        .or_else(|| existing.as_ref().and_then(|f| f.drive_id.clone()));
    let parents = parsed
        .parents
        .or_else(|| existing.as_ref().map(|f| f.parents.clone()))
        .unwrap_or_default();

    // Enforce Drive API v3 capabilities on update (`canEdit`) and creation (`canAddChildren`).
    if let Some(ref existing_file) = existing {
        let caps = effective_capabilities(existing_file, &st.shared_drives);
        if !caps.can_edit {
            st.permission_denied_count += 1;
            return permission_denied_response(
                "User does not have canEdit capability on this file",
            );
        }
    } else {
        let can_add = if let Some(first_parent) = parents.first() {
            if let Some(pf) = st.files.get(first_parent) {
                effective_capabilities(pf, &st.shared_drives).can_add_children
            } else if let Some(ref did) = drive_id {
                st.shared_drives
                    .get(did)
                    .map(SharedDrive::effective_capabilities)
                    .map(|c| c.can_add_children)
                    .unwrap_or(true)
            } else {
                true
            }
        } else if let Some(ref did) = drive_id {
            st.shared_drives
                .get(did)
                .map(SharedDrive::effective_capabilities)
                .map(|c| c.can_add_children)
                .unwrap_or(true)
        } else {
            true
        };
        if !can_add {
            st.permission_denied_count += 1;
            return permission_denied_response(
                "User does not have canAddChildren capability in target folder or Shared Drive",
            );
        }
    }

    let name = parsed
        .name
        .or_else(|| existing.as_ref().map(|f| f.name.clone()))
        .unwrap_or_else(|| "Untitled".to_string());
    let mime_type = parsed
        .mime_type
        .or_else(|| req.headers.get("x-upload-content-type").cloned())
        .or_else(|| existing.as_ref().map(|f| f.mime_type.clone()))
        .unwrap_or_else(|| MIME_OCTET_STREAM.to_string());
    let expected_size = req
        .headers
        .get("x-upload-content-length")
        .and_then(|s| s.parse::<u64>().ok());

    if let Some((q_reason, q_msg)) = st.check_quota_for_upload(
        existing_file_id.as_deref(),
        drive_id.as_deref(),
        expected_size.unwrap_or(0),
    ) {
        st.quota_exceeded_count += 1;
        return quota_exceeded_response(q_reason, &q_msg);
    }

    if req.query.get("convert").map(String::as_str) == Some("true") {
        st.convert_uploads_served += 1;
    }

    st.next_session_seq += 1;
    let sess_id = format!("sess_{}", st.next_session_seq);
    st.sessions.insert(
        sess_id.clone(),
        ServerUploadSession {
            file_id: existing_file_id,
            name,
            mime_type,
            parents,
            drive_id,
            expected_size,
            buffer: Vec::new(),
            completed_file: None,
        },
    );

    let location = format!("{base_url}/upload/session/{sess_id}");
    HttpResponse::empty(200).with_header("Location", location)
}

fn handle_upload_put(req: &HttpRequest, sess_id: &str, st: &mut MockServerState) -> HttpResponse {
    let Some(session_snapshot) = st.sessions.get(sess_id).cloned() else {
        return HttpResponse::json(
            404,
            &serde_json::json!({ "error": "upload session not found" }),
        );
    };

    if let Some(done) = session_snapshot.completed_file {
        let val = serde_json::to_value(&done).unwrap_or_default();
        return HttpResponse::json(200, &val);
    }

    let range_hdr = req
        .headers
        .get("content-range")
        .map(String::as_str)
        .unwrap_or("");

    // Status probe (`Content-Range: bytes */<total>`) or empty-file finalization (`bytes */0`).
    if let Some(total_str) = range_hdr.strip_prefix("bytes */") {
        let total = total_str.trim().parse::<u64>().unwrap_or(0);
        if total == 0 && req.body.is_empty() {
            return finalize_upload_session(sess_id, st);
        }
        st.status_probe_count += 1;
        st.resumable_308_count += 1;
        let received = st
            .sessions
            .get(sess_id)
            .map(|s| s.buffer.len())
            .unwrap_or(0);
        let mut resp = HttpResponse::empty(308);
        if received > 0 {
            resp = resp.with_header("Range", format!("bytes=0-{}", received - 1));
        }
        return resp;
    }

    // Standard chunk upload (`Content-Range: bytes <start>-<end>/<total>`).
    let Some(spec) = range_hdr.strip_prefix("bytes ") else {
        return HttpResponse::json(
            400,
            &serde_json::json!({ "error": "missing or invalid Content-Range header" }),
        );
    };
    let Some((span, total_str)) = spec.split_once('/') else {
        return HttpResponse::json(
            400,
            &serde_json::json!({ "error": "invalid Content-Range" }),
        );
    };
    let Some((start_str, end_str)) = span.split_once('-') else {
        return HttpResponse::json(
            400,
            &serde_json::json!({ "error": "invalid Content-Range span" }),
        );
    };
    let (Ok(start), Ok(end), Ok(total)) = (
        start_str.trim().parse::<usize>(),
        end_str.trim().parse::<usize>(),
        total_str.trim().parse::<usize>(),
    ) else {
        return HttpResponse::json(
            400,
            &serde_json::json!({ "error": "non-numeric Content-Range" }),
        );
    };

    let expected_chunk_len = end.saturating_sub(start).saturating_add(1);
    if end < start || req.body.len() != expected_chunk_len {
        return HttpResponse::json(
            400,
            &serde_json::json!({ "error": "chunk length mismatch against Content-Range" }),
        );
    }

    let current_len = st
        .sessions
        .get(sess_id)
        .map(|s| s.buffer.len())
        .unwrap_or(0);
    if start > current_len {
        // Out-of-order gap: respond 308 with actual committed range so client can resync.
        st.resumable_308_count += 1;
        let mut resp = HttpResponse::empty(308);
        if current_len > 0 {
            resp = resp.with_header("Range", format!("bytes=0-{}", current_len - 1));
        }
        return resp;
    }

    if let Some(sess) = st.sessions.get_mut(sess_id) {
        let overlap = current_len.saturating_sub(start);
        if overlap < req.body.len() {
            sess.buffer.extend_from_slice(&req.body[overlap..]);
        }
        let target_total = sess
            .expected_size
            .map(|e| usize::try_from(e).unwrap_or(total))
            .unwrap_or(total)
            .max(total);
        if sess.buffer.len() < target_total {
            let received = sess.buffer.len();
            st.resumable_308_count += 1;
            return HttpResponse::empty(308)
                .with_header("Range", format!("bytes=0-{}", received.saturating_sub(1)));
        }
    }

    finalize_upload_session(sess_id, st)
}

fn finalize_upload_session(sess_id: &str, st: &mut MockServerState) -> HttpResponse {
    let Some(sess) = st.sessions.get(sess_id).cloned() else {
        return HttpResponse::empty(404);
    };

    if let Some((q_reason, q_msg)) = st.check_quota_for_upload(
        sess.file_id.as_deref(),
        sess.drive_id.as_deref(),
        sess.buffer.len() as u64,
    ) {
        st.quota_exceeded_count += 1;
        return quota_exceeded_response(q_reason, &q_msg);
    }

    let file_id = match sess.file_id {
        Some(id) => id,
        None => {
            st.next_file_seq += 1;
            format!("srv_file_{:04}", st.next_file_seq)
        }
    };

    let inherited_caps = st
        .files
        .get(&file_id)
        .and_then(|f| f.capabilities)
        .or_else(|| {
            sess.drive_id
                .as_deref()
                .and_then(|did| st.shared_drives.get(did))
                .and_then(|sd| {
                    sd.capabilities
                        .or_else(|| sd.role.map(|r| r.capabilities()))
                })
        });

    let existing_meta = st.files.get(&file_id).cloned();
    let file = DriveFile {
        id: file_id,
        name: sess.name,
        mime_type: sess.mime_type,
        parents: sess.parents,
        md5_checksum: Some(md5_hex(&sess.buffer)),
        sha256_checksum: Some(sha256_hex(&sess.buffer)),
        size: sess.buffer.len() as u64,
        modified_time: String::new(),
        version: None,
        trashed: false,
        starred: existing_meta.as_ref().is_some_and(|f| f.starred),
        shared_with_me: existing_meta.as_ref().is_some_and(|f| f.shared_with_me),
        owners: existing_meta
            .as_ref()
            .map(|f| f.owners.clone())
            .unwrap_or_default(),
        full_text: existing_meta.as_ref().and_then(|f| f.full_text.clone()),
        drive_id: sess.drive_id,
        shortcut_details: None,
        capabilities: inherited_caps,
        app_properties: existing_meta
            .as_ref()
            .map(|f| f.app_properties.clone())
            .unwrap_or_default(),
        properties: existing_meta
            .as_ref()
            .map(|f| f.properties.clone())
            .unwrap_or_default(),
        label_info: existing_meta.and_then(|f| f.label_info),
    };

    let saved = st.upsert_file_and_content(file, sess.buffer);
    if let Some(live_sess) = st.sessions.get_mut(sess_id) {
        live_sess.completed_file = Some(saved.clone());
    }

    let val = serde_json::to_value(&saved).unwrap_or_default();
    HttpResponse::json(200, &val)
}

#[derive(Debug, Deserialize, Default)]
struct PatchMetadataBody {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    trashed: Option<bool>,
    #[serde(rename = "mimeType", default)]
    mime_type: Option<String>,
    #[serde(rename = "appProperties", default)]
    app_properties: Option<BTreeMap<String, serde_json::Value>>,
    #[serde(default)]
    properties: Option<BTreeMap<String, serde_json::Value>>,
}

fn handle_file_patch(req: &HttpRequest, file_id: &str, st: &mut MockServerState) -> HttpResponse {
    let Some(mut file) = st.files.get(file_id).cloned() else {
        return HttpResponse::json(404, &serde_json::json!({ "error": "file not found" }));
    };

    let body: PatchMetadataBody = if req.body.is_empty() {
        PatchMetadataBody::default()
    } else {
        serde_json::from_slice(&req.body).unwrap_or_default()
    };

    let caps = effective_capabilities(&file, &st.shared_drives);
    if body.name.is_some() && !caps.can_rename {
        st.permission_denied_count += 1;
        return permission_denied_response("User does not have canRename capability");
    }
    if body.trashed == Some(true) && !caps.can_trash_or_delete() {
        st.permission_denied_count += 1;
        return permission_denied_response("User does not have canTrash/canDelete capability");
    }
    if (body.app_properties.is_some() || body.properties.is_some()) && !caps.can_edit {
        st.permission_denied_count += 1;
        return permission_denied_response("User does not have canEdit capability for properties");
    }
    if (req.query.contains_key("addParents") || req.query.contains_key("removeParents"))
        && !caps.can_move_item_within_drive
    {
        st.permission_denied_count += 1;
        return permission_denied_response("User does not have canMoveItemWithinDrive capability");
    }

    if let Some(name) = body.name {
        file.name = name;
    }
    if let Some(trashed) = body.trashed {
        file.trashed = trashed;
    }
    if let Some(mime) = body.mime_type {
        file.mime_type = mime;
    }
    if let Some(ap) = body.app_properties {
        for (k, v) in ap {
            if v.is_null() {
                file.app_properties.remove(&k);
            } else if let Some(s) = v.as_str() {
                file.app_properties.insert(k, s.to_string());
            }
        }
    }
    if let Some(pr) = body.properties {
        for (k, v) in pr {
            if v.is_null() {
                file.properties.remove(&k);
            } else if let Some(s) = v.as_str() {
                file.properties.insert(k, s.to_string());
            }
        }
    }

    if let Some(remove_raw) = req.query.get("removeParents") {
        let to_remove: Vec<&str> = remove_raw.split(',').filter(|s| !s.is_empty()).collect();
        file.parents.retain(|p| !to_remove.contains(&p.as_str()));
    }
    if let Some(add_raw) = req.query.get("addParents") {
        for p in add_raw.split(',').filter(|s| !s.is_empty()) {
            if !file.parents.iter().any(|existing| existing == p) {
                file.parents.push(p.to_string());
            }
        }
    }

    let content = st.contents.get(file_id).cloned().unwrap_or_default();
    let saved = st.upsert_file_and_content(file, content);
    let val = serde_json::to_value(&saved).unwrap_or_default();
    HttpResponse::json(200, &val)
}

fn permission_denied_response(message: &str) -> HttpResponse {
    HttpResponse::json(
        403,
        &serde_json::json!({
            "error": {
                "code": 403,
                "message": message,
                "errors": [{
                    "domain": "global",
                    "reason": "insufficientFilePermissions",
                    "message": message
                }]
            }
        }),
    )
}

fn quota_exceeded_response(reason: &str, message: &str) -> HttpResponse {
    HttpResponse::json(
        403,
        &serde_json::json!({
            "error": {
                "code": 403,
                "message": message,
                "errors": [{
                    "domain": "usageLimits",
                    "reason": reason,
                    "message": message
                }]
            }
        }),
    )
}

fn handle_file_delete(file_id: &str, st: &mut MockServerState) -> HttpResponse {
    let Some(file) = st.files.get(file_id).cloned() else {
        return HttpResponse::json(404, &serde_json::json!({ "error": "file not found" }));
    };
    let caps = effective_capabilities(&file, &st.shared_drives);
    if !caps.can_delete {
        st.permission_denied_count += 1;
        return permission_denied_response("User does not have canDelete capability");
    }
    st.remove_file(file_id);
    HttpResponse::empty(200)
}

fn handle_revisions_list(
    req: &HttpRequest,
    file_id: &str,
    st: &mut MockServerState,
) -> HttpResponse {
    if !st.files.contains_key(file_id) {
        return HttpResponse::json(404, &serde_json::json!({ "error": "file not found" }));
    }
    st.revisions_served_count += 1;
    let all_revs: Vec<DriveRevision> = st
        .revisions
        .get(file_id)
        .map(|list| list.iter().map(|r| r.meta.clone()).collect())
        .unwrap_or_default();

    let start = req
        .query
        .get("pageToken")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(0);
    let page_size = req
        .query
        .get("pageSize")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(100)
        .max(1);
    let effective = match st.forced_page_size {
        Some(forced) => page_size.min(forced.max(1)),
        None => page_size,
    };
    let clamped = start.min(all_revs.len());
    let end = clamped.saturating_add(effective).min(all_revs.len());
    let slice = all_revs.get(clamped..end).unwrap_or(&[]);
    let next_token = if end < all_revs.len() {
        Some(end.to_string())
    } else {
        None
    };

    let mut map = serde_json::Map::new();
    map.insert(
        "revisions".to_string(),
        serde_json::to_value(slice).unwrap_or_default(),
    );
    if let Some(tok) = next_token {
        map.insert("nextPageToken".to_string(), serde_json::Value::String(tok));
    }
    HttpResponse::json(200, &serde_json::Value::Object(map))
}

fn handle_revision_get(
    req: &HttpRequest,
    file_id: &str,
    rev_id: &str,
    st: &mut MockServerState,
) -> HttpResponse {
    let Some(rev) = st
        .revisions
        .get(file_id)
        .and_then(|list| list.iter().find(|r| r.meta.id == rev_id))
        .cloned()
    else {
        return HttpResponse::json(404, &serde_json::json!({ "error": "revision not found" }));
    };
    st.revisions_served_count += 1;

    if req.query.get("alt").map(String::as_str) == Some("media") {
        return HttpResponse::bytes(200, &rev.meta.mime_type, rev.bytes);
    }

    let val = serde_json::to_value(&rev.meta).unwrap_or_default();
    HttpResponse::json(200, &val)
}

#[derive(Debug, Deserialize, Default)]
struct PatchRevisionBody {
    #[serde(rename = "keepForever", default)]
    keep_forever: Option<bool>,
}

fn handle_revision_patch(
    req: &HttpRequest,
    file_id: &str,
    rev_id: &str,
    st: &mut MockServerState,
) -> HttpResponse {
    let body: PatchRevisionBody = if req.body.is_empty() {
        PatchRevisionBody::default()
    } else {
        serde_json::from_slice(&req.body).unwrap_or_default()
    };
    let Some(list) = st.revisions.get_mut(file_id) else {
        return HttpResponse::json(404, &serde_json::json!({ "error": "file not found" }));
    };
    let Some(rev) = list.iter_mut().find(|r| r.meta.id == rev_id) else {
        return HttpResponse::json(404, &serde_json::json!({ "error": "revision not found" }));
    };
    st.revisions_served_count += 1;
    if let Some(kf) = body.keep_forever {
        rev.meta.keep_forever = kf;
    }
    let val = serde_json::to_value(&rev.meta).unwrap_or_default();
    HttpResponse::json(200, &val)
}

#[derive(Debug, Deserialize, Default)]
struct CreateMetadataBody {
    #[serde(default)]
    name: Option<String>,
    #[serde(rename = "mimeType", default)]
    mime_type: Option<String>,
    #[serde(default)]
    parents: Option<Vec<String>>,
    #[serde(rename = "driveId", default)]
    drive_id: Option<String>,
    #[serde(rename = "shortcutDetails", default)]
    shortcut_details: Option<ShortcutDetails>,
    #[serde(rename = "appProperties", default)]
    app_properties: BTreeMap<String, String>,
    #[serde(default)]
    properties: BTreeMap<String, String>,
}

fn handle_file_create_metadata(req: &HttpRequest, st: &mut MockServerState) -> HttpResponse {
    let parsed: CreateMetadataBody = if req.body.is_empty() {
        CreateMetadataBody::default()
    } else {
        serde_json::from_slice(&req.body).unwrap_or_default()
    };
    let parents = parsed.parents.unwrap_or_default();
    let drive_id = parsed.drive_id;

    let can_add = if let Some(first_parent) = parents.first() {
        if let Some(pf) = st.files.get(first_parent) {
            effective_capabilities(pf, &st.shared_drives).can_add_children
        } else if let Some(ref did) = drive_id {
            st.shared_drives
                .get(did)
                .map(SharedDrive::effective_capabilities)
                .map(|c| c.can_add_children)
                .unwrap_or(true)
        } else {
            true
        }
    } else if let Some(ref did) = drive_id {
        st.shared_drives
            .get(did)
            .map(SharedDrive::effective_capabilities)
            .map(|c| c.can_add_children)
            .unwrap_or(true)
    } else {
        true
    };
    if !can_add {
        st.permission_denied_count += 1;
        return permission_denied_response(
            "User does not have canAddChildren capability in target folder or Shared Drive",
        );
    }

    st.next_file_seq += 1;
    st.metadata_creates_served += 1;
    let file_id = format!("srv_meta_{:04}", st.next_file_seq);
    let inherited_caps = drive_id
        .as_deref()
        .and_then(|did| st.shared_drives.get(did))
        .and_then(|sd| {
            sd.capabilities
                .or_else(|| sd.role.map(|r| r.capabilities()))
        });
    let file = DriveFile {
        id: file_id,
        name: parsed.name.unwrap_or_else(|| "Untitled".to_string()),
        mime_type: parsed
            .mime_type
            .unwrap_or_else(|| MIME_OCTET_STREAM.to_string()),
        parents,
        md5_checksum: None,
        sha256_checksum: None,
        size: 0,
        modified_time: String::new(),
        version: Some(1),
        trashed: false,
        starred: false,
        shared_with_me: false,
        owners: Vec::new(),
        full_text: None,
        drive_id,
        shortcut_details: parsed.shortcut_details,
        capabilities: inherited_caps,
        app_properties: parsed.app_properties,
        properties: parsed.properties,
        label_info: None,
    };
    let saved = st.upsert_file_and_content(file, Vec::new());
    let val = serde_json::to_value(&saved).unwrap_or_default();
    HttpResponse::json(200, &val)
}

fn handle_comments_list(
    req: &HttpRequest,
    file_id: &str,
    st: &mut MockServerState,
) -> HttpResponse {
    if !st.files.contains_key(file_id) {
        return HttpResponse::json(404, &serde_json::json!({ "error": "file not found" }));
    }
    st.comments_served_count += 1;
    let include_deleted = req
        .query
        .get("includeDeleted")
        .is_some_and(|v| v.eq_ignore_ascii_case("true"));
    let all_comments: Vec<DriveComment> = st
        .comments
        .get(file_id)
        .map(|list| {
            list.iter()
                .filter(|c| include_deleted || !c.deleted)
                .cloned()
                .collect()
        })
        .unwrap_or_default();

    let start = req
        .query
        .get("pageToken")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(0);
    let page_size = req
        .query
        .get("pageSize")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(100)
        .max(1);
    let effective = match st.forced_page_size {
        Some(forced) => page_size.min(forced.max(1)),
        None => page_size,
    };
    let clamped = start.min(all_comments.len());
    let end = clamped.saturating_add(effective).min(all_comments.len());
    let slice = all_comments.get(clamped..end).unwrap_or(&[]);
    let next_token = if end < all_comments.len() {
        Some(end.to_string())
    } else {
        None
    };

    let mut map = serde_json::Map::new();
    map.insert(
        "comments".to_string(),
        serde_json::to_value(slice).unwrap_or_default(),
    );
    if let Some(tok) = next_token {
        map.insert("nextPageToken".to_string(), serde_json::Value::String(tok));
    }
    HttpResponse::json(200, &serde_json::Value::Object(map))
}

#[derive(Debug, Deserialize, Default)]
struct CreateCommentBody {
    #[serde(default)]
    content: String,
    #[serde(rename = "quotedFileContent", default)]
    quoted_file_content: Option<QuotedFileContent>,
}

fn handle_comment_create(
    req: &HttpRequest,
    file_id: &str,
    st: &mut MockServerState,
) -> HttpResponse {
    if !st.files.contains_key(file_id) {
        return HttpResponse::json(404, &serde_json::json!({ "error": "file not found" }));
    }
    let body: CreateCommentBody = serde_json::from_slice(&req.body).unwrap_or_default();
    st.next_comment_seq += 1;
    st.comments_served_count += 1;
    let seq = st.next_comment_seq;
    let comment = DriveComment {
        id: format!("cmt_{seq:04}"),
        created_time: format!("2026-06-01T12:00:{:02}Z", seq % 60),
        modified_time: format!("2026-06-01T12:00:{:02}Z", seq % 60),
        author: CommentAuthor {
            display_name: st
                .about_user
                .as_ref()
                .and_then(|u| u.display_name.clone())
                .unwrap_or_else(|| "Drive User".to_string()),
            email_address: st.about_user.as_ref().and_then(|u| u.email_address.clone()),
            me: true,
        },
        content: body.content,
        html_content: None,
        resolved: false,
        deleted: false,
        quoted_file_content: body.quoted_file_content,
        anchor: None,
        replies: Vec::new(),
    };
    st.comments
        .entry(file_id.to_string())
        .or_default()
        .push(comment.clone());
    let val = serde_json::to_value(&comment).unwrap_or_default();
    HttpResponse::json(200, &val)
}

#[derive(Debug, Deserialize, Default)]
struct ModifyLabelsBody {
    #[serde(rename = "labelModifications", default)]
    label_modifications: Vec<LabelModification>,
}

fn handle_modify_labels(
    req: &HttpRequest,
    file_id: &str,
    st: &mut MockServerState,
) -> HttpResponse {
    let Some(mut file) = st.files.get(file_id).cloned() else {
        return HttpResponse::json(404, &serde_json::json!({ "error": "file not found" }));
    };
    let caps = effective_capabilities(&file, &st.shared_drives);
    if !caps.can_edit {
        st.permission_denied_count += 1;
        return permission_denied_response("User does not have canEdit capability for labels");
    }
    let body: ModifyLabelsBody = serde_json::from_slice(&req.body).unwrap_or_default();
    let mut labels_map: BTreeMap<String, DriveLabel> = file
        .label_info
        .take()
        .map(|info| info.labels.into_iter().map(|l| (l.id.clone(), l)).collect())
        .unwrap_or_default();

    for m in body.label_modifications {
        if m.remove_label {
            labels_map.remove(&m.label_id);
        } else {
            let entry = labels_map
                .entry(m.label_id.clone())
                .or_insert_with(|| DriveLabel {
                    id: m.label_id.clone(),
                    revision_id: Some("1".to_string()),
                    fields: BTreeMap::new(),
                });
            for (fk, fv) in m.field_modifications {
                entry.fields.insert(fk, fv);
            }
        }
    }

    let final_labels: Vec<DriveLabel> = labels_map.into_values().collect();
    file.label_info = if final_labels.is_empty() {
        None
    } else {
        Some(DriveLabelInfo {
            labels: final_labels.clone(),
        })
    };
    let content = st.contents.get(file_id).cloned().unwrap_or_default();
    let _ = st.upsert_file_and_content(file, content);
    st.labels_modified_count += 1;
    HttpResponse::json(200, &serde_json::json!({ "modifiedLabels": final_labels }))
}

fn handle_permissions_list(
    req: &HttpRequest,
    file_id: &str,
    st: &mut MockServerState,
) -> HttpResponse {
    if !st.files.contains_key(file_id) {
        return HttpResponse::json(404, &serde_json::json!({ "error": "file not found" }));
    }
    st.permissions_served_count += 1;
    let mut perms = st.permissions.get(file_id).cloned().unwrap_or_default();
    perms.sort_by(|a, b| a.id.cmp(&b.id));

    let start = req
        .query
        .get("pageToken")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(0);
    let page_size = req
        .query
        .get("pageSize")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(100)
        .max(1);
    let effective = match st.forced_page_size {
        Some(forced) => page_size.min(forced.max(1)),
        None => page_size,
    };
    let clamped = start.min(perms.len());
    let end = clamped.saturating_add(effective).min(perms.len());
    let slice = perms.get(clamped..end).unwrap_or(&[]);
    let next_token = if end < perms.len() {
        Some(end.to_string())
    } else {
        None
    };

    let mut map = serde_json::Map::new();
    map.insert(
        "permissions".to_string(),
        serde_json::to_value(slice).unwrap_or_default(),
    );
    if let Some(tok) = next_token {
        map.insert("nextPageToken".to_string(), serde_json::Value::String(tok));
    }
    HttpResponse::json(200, &serde_json::Value::Object(map))
}

fn handle_permission_grant(
    req: &HttpRequest,
    file_id: &str,
    st: &mut MockServerState,
) -> HttpResponse {
    let Some(file) = st.files.get(file_id).cloned() else {
        return HttpResponse::json(404, &serde_json::json!({ "error": "file not found" }));
    };
    let caps = effective_capabilities(&file, &st.shared_drives);
    if !caps.can_edit {
        st.permission_denied_count += 1;
        return HttpResponse::json(
            403,
            &serde_json::json!({
                "error": {
                    "code": 403,
                    "message": format!("Insufficient permissions to share fileId {file_id}"),
                    "errors": [{ "reason": "insufficientFilePermissions", "message": "cannot modify permissions on read-only file" }]
                }
            }),
        );
    }

    let parsed: PermissionGrantRequest = match serde_json::from_slice(&req.body) {
        Ok(r) => r,
        Err(err) => {
            return HttpResponse::json(
                400,
                &serde_json::json!({ "error": { "code": 400, "message": format!("invalid permission JSON: {err}") } }),
            );
        }
    };
    if let Err(err) = parsed.validate() {
        return HttpResponse::json(
            400,
            &serde_json::json!({ "error": { "code": 400, "message": err.to_string() } }),
        );
    }

    st.next_perm_seq += 1;
    st.permissions_served_count += 1;
    let perm_id = format!("perm_{:04}", st.next_perm_seq);
    let display_name = match parsed.permission_type {
        PermissionType::User | PermissionType::Group => parsed.email_address.clone(),
        PermissionType::Domain => parsed.domain.clone(),
        PermissionType::Anyone => Some("Anyone with the link".to_string()),
    };
    let perm = DrivePermission {
        id: perm_id,
        permission_type: parsed.permission_type,
        role: parsed.role,
        email_address: parsed.email_address,
        domain: parsed.domain,
        display_name,
        allow_file_discovery: parsed.allow_file_discovery,
    };
    st.permissions
        .entry(file_id.to_string())
        .or_default()
        .push(perm.clone());

    let val = serde_json::to_value(&perm).unwrap_or_default();
    HttpResponse::json(200, &val)
}

fn handle_permission_revoke(
    file_id: &str,
    permission_id: &str,
    st: &mut MockServerState,
) -> HttpResponse {
    let Some(file) = st.files.get(file_id).cloned() else {
        return HttpResponse::json(404, &serde_json::json!({ "error": "file not found" }));
    };
    let caps = effective_capabilities(&file, &st.shared_drives);
    if !caps.can_edit {
        st.permission_denied_count += 1;
        return HttpResponse::json(
            403,
            &serde_json::json!({
                "error": {
                    "code": 403,
                    "message": format!("Insufficient permissions to revoke ACL on fileId {file_id}"),
                    "errors": [{ "reason": "insufficientFilePermissions", "message": "cannot revoke permissions on read-only file" }]
                }
            }),
        );
    }

    st.permissions_served_count += 1;
    let Some(list) = st.permissions.get_mut(file_id) else {
        return HttpResponse::json(
            404,
            &serde_json::json!({ "error": { "code": 404, "message": "permission not found" } }),
        );
    };

    if let Some(pos) = list.iter().position(|p| p.id == permission_id) {
        if list[pos].role == PermissionRole::Owner {
            st.permission_denied_count += 1;
            return HttpResponse::json(
                403,
                &serde_json::json!({
                    "error": {
                        "code": 403,
                        "message": "Cannot revoke owner permission",
                        "errors": [{ "reason": "cannotDeleteOwner", "message": "cannot revoke file owner" }]
                    }
                }),
            );
        }
        list.remove(pos);
        HttpResponse::empty(204)
    } else {
        HttpResponse::json(
            404,
            &serde_json::json!({ "error": { "code": 404, "message": format!("permission {permission_id} not found") } }),
        )
    }
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
