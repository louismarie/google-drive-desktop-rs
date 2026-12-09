use crate::checksum::Md5Hasher;
use crate::db::{ResumableUploadSession, SyncDb};
use crate::error::GDriveError;
use crate::model::{ChangeListPage, DriveChange, DriveFile, SharedDrive};
use crate::sync::{DEFAULT_CHUNK_SIZE, MIN_CHUNK_GRANULARITY};
use crate::workspace::{render_workspace_stub, WorkspaceKind};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

static TMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Configuration for [`DriveHttpClient`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DriveHttpConfig {
    /// Base URL for Google Drive API v3 (default: `https://www.googleapis.com`).
    pub drive_base_url: String,
    /// Optional OAuth2 Bearer access token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_token: Option<String>,
    /// Resumable upload chunk size in bytes (must be a positive multiple of 256 KiB).
    pub chunk_size: u64,
    /// Maximum retry attempts for `403 userRateLimitExceeded`, `429`, and `5xx` responses.
    pub max_retries: usize,
    /// Initial exponential backoff delay in milliseconds.
    pub initial_backoff_ms: u64,
    /// Maximum backoff delay cap in milliseconds.
    pub max_backoff_ms: u64,
    /// HTTP request timeout in seconds.
    pub timeout_secs: u64,
}

impl Default for DriveHttpConfig {
    fn default() -> Self {
        Self {
            drive_base_url: "https://www.googleapis.com".to_string(),
            access_token: None,
            chunk_size: DEFAULT_CHUNK_SIZE,
            max_retries: 5,
            initial_backoff_ms: 100,
            max_backoff_ms: 4_000,
            timeout_secs: 60,
        }
    }
}

impl DriveHttpConfig {
    /// Creates a config targeting a custom Drive API v3 base URL (e.g. a local mock server).
    pub fn with_base_url(base_url: impl Into<String>) -> Self {
        Self {
            drive_base_url: base_url.into(),
            ..Self::default()
        }
    }
}

/// Result of a full `changes.list` pagination loop.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChangesFetchResult {
    pub changes: Vec<DriveChange>,
    pub new_start_page_token: String,
    pub pages_fetched: usize,
}

/// Result of streaming a file download or Workspace export/stub to disk.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DownloadedFile {
    pub path: PathBuf,
    pub bytes_written: u64,
    pub md5_hex: String,
}

/// Request payload for initiating a Drive v3 resumable upload session.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UploadInitRequest {
    /// Existing Drive `fileId` when updating content via `PATCH`; `None` for new `POST` upload.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_id: Option<String>,
    pub name: String,
    pub mime_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drive_id: Option<String>,
    pub total_size: u64,
}

/// Parsed response from a Drive v3 resumable upload `PUT` or status probe (`308` vs `200/201`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResumableStatus {
    /// Server responded `308 Resume Incomplete` and expects the next chunk at `next_offset`.
    Incomplete { next_offset: u64 },
    /// Server responded `200`/`201` with the finalized Drive [`DriveFile`] resource.
    Complete(Box<DriveFile>),
}

/// Metadata patch payload for `PATCH /drive/v3/files/{fileId}`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileMetadataPatch {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trashed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub add_parents: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remove_parents: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct StartPageTokenResponse {
    #[serde(rename = "startPageToken")]
    start_page_token: String,
}

#[derive(Debug, Deserialize)]
struct DrivesListResponse {
    #[serde(default)]
    drives: Vec<SharedDrive>,
}

#[derive(Debug, Deserialize)]
struct FilesListResponse {
    #[serde(default)]
    files: Vec<DriveFile>,
    #[serde(rename = "nextPageToken", default)]
    next_page_token: Option<String>,
}

/// Real Google Drive API v3 HTTP client (zero `unsafe`, zero panics).
pub struct DriveHttpClient {
    config: DriveHttpConfig,
    agent: ureq::Agent,
    retries_performed: AtomicUsize,
}

impl DriveHttpClient {
    /// Validates configuration and constructs a Drive v3 HTTP client.
    pub fn new(mut config: DriveHttpConfig) -> Result<Self, GDriveError> {
        let trimmed = config
            .drive_base_url
            .trim()
            .trim_end_matches('/')
            .to_string();
        if trimmed.is_empty() {
            return Err(GDriveError::InvalidConfig(
                "drive_base_url must not be empty".to_string(),
            ));
        }
        if config.chunk_size == 0 || !config.chunk_size.is_multiple_of(MIN_CHUNK_GRANULARITY) {
            return Err(GDriveError::InvalidChunkSize(config.chunk_size));
        }
        config.drive_base_url = trimmed;
        let agent = ureq::AgentBuilder::new()
            .redirects(0)
            .timeout(Duration::from_secs(config.timeout_secs.max(1)))
            .build();
        Ok(Self {
            config,
            agent,
            retries_performed: AtomicUsize::new(0),
        })
    }

    /// Returns a reference to the active configuration.
    pub fn config(&self) -> &DriveHttpConfig {
        &self.config
    }

    /// Returns the total number of transient HTTP retries performed by this client instance.
    pub fn retries_performed(&self) -> usize {
        self.retries_performed.load(Ordering::SeqCst)
    }

    /// `GET /drive/v3/changes/startPageToken` (optionally scoped to a Shared Drive `driveId`).
    pub fn get_start_page_token(&self, drive_id: Option<&str>) -> Result<String, GDriveError> {
        let mut url = format!(
            "{}/drive/v3/changes/startPageToken?supportsAllDrives=true",
            self.config.drive_base_url
        );
        if let Some(sd) = drive_id {
            if !sd.is_empty() {
                url.push_str("&driveId=");
                url.push_str(&percent_encode(sd));
            }
        }
        let resp = self.send_with_retry(|| {
            let req = self.with_auth(self.agent.get(&url));
            req.call().map_err(Box::new)
        })?;
        let parsed: StartPageTokenResponse = read_json_response(resp)?;
        if parsed.start_page_token.trim().is_empty() {
            return Err(GDriveError::InvalidChangeToken);
        }
        Ok(parsed.start_page_token)
    }

    /// `GET /drive/v3/changes?pageToken=...&includeItemsFromAllDrives=true&supportsAllDrives=true`.
    pub fn list_changes_page(
        &self,
        page_token: &str,
        drive_id: Option<&str>,
        page_size: Option<usize>,
    ) -> Result<ChangeListPage, GDriveError> {
        if page_token.trim().is_empty() {
            return Err(GDriveError::InvalidChangeToken);
        }
        let mut url = format!(
            "{}/drive/v3/changes?pageToken={}&includeItemsFromAllDrives=true&supportsAllDrives=true",
            self.config.drive_base_url,
            percent_encode(page_token)
        );
        if let Some(sd) = drive_id {
            if !sd.is_empty() {
                url.push_str("&driveId=");
                url.push_str(&percent_encode(sd));
            }
        }
        if let Some(ps) = page_size {
            url.push_str(&format!("&pageSize={}", ps.max(1)));
        }

        let resp = match self.send_with_retry(|| {
            let req = self.with_auth(self.agent.get(&url));
            req.call().map_err(Box::new)
        }) {
            Ok(resp) => resp,
            Err(GDriveError::Http {
                status: Some(code),
                message,
            }) if is_expired_page_token_error(code, &message) => {
                return Err(GDriveError::PageTokenExpired {
                    drive_id: drive_id.map(str::to_string),
                    status: code,
                    message,
                });
            }
            Err(e) => return Err(e),
        };
        read_json_response(resp)
    }

    /// Executes the full Drive v3 `changes.list` pagination loop until `newStartPageToken` is returned.
    pub fn list_all_changes(
        &self,
        start_page_token: &str,
        drive_id: Option<&str>,
        page_size: Option<usize>,
    ) -> Result<ChangesFetchResult, GDriveError> {
        if start_page_token.trim().is_empty() {
            return Err(GDriveError::InvalidChangeToken);
        }

        let mut token = start_page_token.to_string();
        let mut seen_tokens: BTreeSet<String> = BTreeSet::new();
        let mut all_changes = Vec::new();
        let mut pages_fetched = 0usize;

        loop {
            if !seen_tokens.insert(token.clone()) {
                return Err(GDriveError::Protocol(format!(
                    "changes.list pagination loop detected repeated pageToken: {token}"
                )));
            }
            let page = self.list_changes_page(&token, drive_id, page_size)?;
            pages_fetched += 1;
            all_changes.extend(page.changes);

            if let Some(next_tok) = page.next_page_token {
                if next_tok.trim().is_empty() {
                    return Err(GDriveError::InvalidChangeToken);
                }
                token = next_tok;
            } else if let Some(new_start) = page.new_start_page_token {
                if new_start.trim().is_empty() {
                    return Err(GDriveError::InvalidChangeToken);
                }
                return Ok(ChangesFetchResult {
                    changes: all_changes,
                    new_start_page_token: new_start,
                    pages_fetched,
                });
            } else {
                return Err(GDriveError::Protocol(
                    "changes.list response contained neither nextPageToken nor newStartPageToken"
                        .to_string(),
                ));
            }
        }
    }

    /// `GET /drive/v3/drives` — lists Shared Drives accessible to this client.
    pub fn list_shared_drives(&self) -> Result<Vec<SharedDrive>, GDriveError> {
        let url = format!("{}/drive/v3/drives", self.config.drive_base_url);
        let resp = self.send_with_retry(|| {
            let req = self.with_auth(self.agent.get(&url));
            req.call().map_err(Box::new)
        })?;
        let parsed: DrivesListResponse = read_json_response(resp)?;
        Ok(parsed.drives)
    }

    /// `GET /drive/v3/files?includeItemsFromAllDrives=true&supportsAllDrives=true` (full pagination).
    pub fn list_all_files(&self, page_size: Option<usize>) -> Result<Vec<DriveFile>, GDriveError> {
        let mut files = Vec::new();
        let mut page_token: Option<String> = None;
        let mut seen_tokens: BTreeSet<String> = BTreeSet::new();

        loop {
            let mut url = format!(
                "{}/drive/v3/files?includeItemsFromAllDrives=true&supportsAllDrives=true",
                self.config.drive_base_url
            );
            if let Some(ps) = page_size {
                url.push_str(&format!("&pageSize={}", ps.max(1)));
            }
            if let Some(ref tok) = page_token {
                if !seen_tokens.insert(tok.clone()) {
                    return Err(GDriveError::Protocol(format!(
                        "files.list repeated nextPageToken: {tok}"
                    )));
                }
                url.push_str("&pageToken=");
                url.push_str(&percent_encode(tok));
            }

            let resp = self.send_with_retry(|| {
                let req = self.with_auth(self.agent.get(&url));
                req.call().map_err(Box::new)
            })?;
            let page: FilesListResponse = read_json_response(resp)?;
            files.extend(page.files);

            match page.next_page_token {
                Some(tok) if !tok.trim().is_empty() => page_token = Some(tok),
                _ => break,
            }
        }
        Ok(files)
    }

    /// `GET /drive/v3/files/{fileId}?supportsAllDrives=true` — fetches file metadata.
    pub fn get_file_metadata(&self, file_id: &str) -> Result<DriveFile, GDriveError> {
        validate_file_id(file_id)?;
        let url = format!(
            "{}/drive/v3/files/{}?supportsAllDrives=true",
            self.config.drive_base_url,
            percent_encode(file_id)
        );
        let resp = self.send_with_retry(|| {
            let req = self.with_auth(self.agent.get(&url));
            req.call().map_err(Box::new)
        })?;
        read_json_response(resp)
    }

    /// `GET /drive/v3/files/{fileId}?alt=media&supportsAllDrives=true`.
    ///
    /// Streams response bytes directly to a sibling temp file while computing RFC 1321 MD5 in O(1)
    /// memory, verifies `expected_md5` if provided, and atomically renames into `dest_path`.
    pub fn download_file_to_path(
        &self,
        file_id: &str,
        dest_path: &Path,
        expected_md5: Option<&str>,
    ) -> Result<DownloadedFile, GDriveError> {
        validate_file_id(file_id)?;
        let url = format!(
            "{}/drive/v3/files/{}?alt=media&supportsAllDrives=true",
            self.config.drive_base_url,
            percent_encode(file_id)
        );
        let resp = self.send_with_retry(|| {
            let req = self.with_auth(self.agent.get(&url));
            req.call().map_err(Box::new)
        })?;
        stream_response_to_atomic_file(file_id, resp, dest_path, expected_md5)
    }

    /// `GET /drive/v3/files/{fileId}/export?mimeType=...` OR deterministic `.gdoc`/`.gsheet` JSON stub.
    pub fn export_workspace_file_to_path(
        &self,
        file_id: &str,
        workspace_mime_type: &str,
        export_mime_type: Option<&str>,
        dest_path: &Path,
    ) -> Result<DownloadedFile, GDriveError> {
        validate_file_id(file_id)?;

        if let Some(target_mime) = export_mime_type {
            let url = format!(
                "{}/drive/v3/files/{}/export?mimeType={}",
                self.config.drive_base_url,
                percent_encode(file_id),
                percent_encode(target_mime)
            );
            let resp = self.send_with_retry(|| {
                let req = self.with_auth(self.agent.get(&url));
                req.call().map_err(Box::new)
            })?;
            return stream_response_to_atomic_file(file_id, resp, dest_path, None);
        }

        let kind = WorkspaceKind::from_mime(workspace_mime_type).ok_or_else(|| {
            GDriveError::Protocol(format!(
                "fileId {file_id} is not a supported Google Workspace MIME type: {workspace_mime_type}"
            ))
        })?;
        let stub = render_workspace_stub(file_id, kind)?;
        write_bytes_atomically(dest_path, stub.as_bytes())
    }

    /// Initiates a Drive API v3 resumable upload session (`POST` for new file, `PATCH` for update).
    pub fn initiate_resumable_upload(
        &self,
        req: &UploadInitRequest,
    ) -> Result<String, GDriveError> {
        let mut meta = serde_json::Map::new();
        meta.insert(
            "name".to_string(),
            serde_json::Value::String(req.name.clone()),
        );
        meta.insert(
            "mimeType".to_string(),
            serde_json::Value::String(req.mime_type.clone()),
        );
        if let Some(ref pid) = req.parent_id {
            meta.insert(
                "parents".to_string(),
                serde_json::Value::Array(vec![serde_json::Value::String(pid.clone())]),
            );
        }
        if let Some(ref did) = req.drive_id {
            meta.insert(
                "driveId".to_string(),
                serde_json::Value::String(did.clone()),
            );
        }
        let body = serde_json::to_string(&serde_json::Value::Object(meta))?;

        let (is_patch, url) = match &req.file_id {
            Some(fid) if !fid.trim().is_empty() => (
                true,
                format!(
                    "{}/upload/drive/v3/files/{}?uploadType=resumable&supportsAllDrives=true",
                    self.config.drive_base_url,
                    percent_encode(fid)
                ),
            ),
            _ => (
                false,
                format!(
                    "{}/upload/drive/v3/files?uploadType=resumable&supportsAllDrives=true",
                    self.config.drive_base_url
                ),
            ),
        };

        let total_len_str = req.total_size.to_string();
        let resp = self.send_with_retry(|| {
            let builder = if is_patch {
                self.agent.request("PATCH", &url)
            } else {
                self.agent.post(&url)
            };
            self.with_auth(builder)
                .set("Content-Type", "application/json; charset=UTF-8")
                .set("X-Upload-Content-Type", &req.mime_type)
                .set("X-Upload-Content-Length", &total_len_str)
                .send_string(&body)
                .map_err(Box::new)
        })?;

        let raw_location = resp.header("Location").ok_or_else(|| {
            GDriveError::Protocol(
                "resumable upload initiation response missing Location header".to_string(),
            )
        })?;
        Ok(resolve_session_uri(
            &self.config.drive_base_url,
            raw_location,
        ))
    }

    /// Sends a Drive API v3 resumable upload status probe (`PUT` with `Content-Range: bytes */{total}`).
    pub fn query_resumable_upload_status(
        &self,
        session_uri: &str,
        total_size: u64,
    ) -> Result<ResumableStatus, GDriveError> {
        let range_hdr = format!("bytes */{total_size}");
        let resp = self.send_with_retry(|| {
            self.with_auth(self.agent.put(session_uri))
                .set("Content-Range", &range_hdr)
                .set("Content-Length", "0")
                .send_bytes(&[])
                .map_err(Box::new)
        })?;
        parse_resumable_response(resp)
    }

    /// Uploads a single chunk to `session_uri` with Drive v3 `Content-Range` framing.
    pub fn upload_chunk(
        &self,
        session_uri: &str,
        offset: u64,
        total_size: u64,
        data: &[u8],
    ) -> Result<ResumableStatus, GDriveError> {
        let content_range = if total_size == 0 {
            "bytes */0".to_string()
        } else {
            let len = data.len() as u64;
            if len == 0 {
                return Err(GDriveError::Protocol(
                    "cannot upload empty chunk for non-empty file".to_string(),
                ));
            }
            let end_inclusive = offset.saturating_add(len).saturating_sub(1);
            format!("bytes {offset}-{end_inclusive}/{total_size}")
        };
        let resp = self.send_with_retry(|| {
            self.with_auth(self.agent.put(session_uri))
                .set("Content-Range", &content_range)
                .set("Content-Type", "application/octet-stream")
                .send_bytes(data)
                .map_err(Box::new)
        })?;
        parse_resumable_response(resp)
    }

    /// Crash-safe resumable file upload backed by [`SyncDb`].
    ///
    /// - Reuses any matching pending session in SQLite, querying the server with
    ///   `Content-Range: bytes */total` (`308` offset probe) to resume cleanly after a crash.
    /// - Streams 256 KiB-aligned chunks from disk, persisting `uploaded_bytes` after each `308`.
    /// - Optional `crash_after_chunks` hook lets tests simulate a hard process crash mid-upload
    ///   without deleting the persisted session row.
    /// - Verifies server-returned `md5Checksum` against the local file MD5 on completion.
    pub fn upload_file_resumable(
        &self,
        db: &mut SyncDb,
        req: &UploadInitRequest,
        local_file_path: &Path,
        crash_after_chunks: Option<usize>,
    ) -> Result<DriveFile, GDriveError> {
        let (total_size, local_md5) = hash_file_streaming(local_file_path)?;
        let mut init = req.clone();
        init.total_size = total_size;

        let local_key = local_file_path.to_string_lossy().to_string();

        // 1. Check SQLite for an interrupted resumable upload session for this file.
        let mut session_uri: Option<String> = None;
        let mut offset: u64 = 0;

        if let Some(existing) = db.find_upload_session_by_local_path(&local_key)? {
            if existing.total_size == total_size
                && existing.md5_checksum.as_deref() == Some(local_md5.as_str())
                && existing.file_id == init.file_id
            {
                match self.query_resumable_upload_status(&existing.session_uri, total_size) {
                    Ok(ResumableStatus::Complete(file)) => {
                        verify_uploaded_md5(&file, &local_md5)?;
                        db.delete_upload_session(&existing.session_uri)?;
                        return Ok(*file);
                    }
                    Ok(ResumableStatus::Incomplete { next_offset }) => {
                        db.update_upload_progress(&existing.session_uri, next_offset)?;
                        session_uri = Some(existing.session_uri);
                        offset = next_offset;
                    }
                    Err(GDriveError::Http {
                        status: Some(404 | 410),
                        ..
                    }) => {
                        // Expired session URI on server; drop stale row and start fresh.
                        db.delete_upload_session(&existing.session_uri)?;
                    }
                    Err(e) => return Err(e),
                }
            } else {
                // Local file changed since crash; discard stale session.
                db.delete_upload_session(&existing.session_uri)?;
            }
        }

        // 2. Initiate a fresh resumable upload session if none was active, and persist it first.
        let active_uri = match session_uri {
            Some(uri) => uri,
            None => {
                let uri = self.initiate_resumable_upload(&init)?;
                db.upsert_upload_session(&ResumableUploadSession {
                    session_uri: uri.clone(),
                    file_id: init.file_id.clone(),
                    local_path: local_key,
                    remote_name: init.name.clone(),
                    parent_id: init.parent_id.clone(),
                    drive_id: init.drive_id.clone(),
                    mime_type: init.mime_type.clone(),
                    total_size,
                    uploaded_bytes: 0,
                    md5_checksum: Some(local_md5.clone()),
                })?;
                uri
            }
        };

        // 3. Handle empty (0-byte) files in a single finalizing PUT.
        if total_size == 0 {
            let status = self.upload_chunk(&active_uri, 0, 0, &[])?;
            match status {
                ResumableStatus::Complete(file) => {
                    verify_uploaded_md5(&file, &local_md5)?;
                    db.delete_upload_session(&active_uri)?;
                    return Ok(*file);
                }
                ResumableStatus::Incomplete { .. } => {
                    return Err(GDriveError::Protocol(
                        "server returned 308 for 0-byte finalizing upload".to_string(),
                    ));
                }
            }
        }

        // 4. Stream remaining chunks from disk starting at `offset`.
        let mut file = File::open(local_file_path)?;
        file.seek(SeekFrom::Start(offset))?;

        let chunk_size_usize = usize::try_from(self.config.chunk_size)
            .map_err(|_| GDriveError::InvalidChunkSize(self.config.chunk_size))?;
        let mut buf = vec![0u8; chunk_size_usize];
        let mut chunks_sent_this_run = 0usize;

        while offset < total_size {
            if let Some(limit) = crash_after_chunks {
                if chunks_sent_this_run >= limit {
                    return Err(GDriveError::SimulatedCrash {
                        chunks_uploaded: chunks_sent_this_run,
                    });
                }
            }

            let remaining = usize::try_from(total_size - offset).unwrap_or(chunk_size_usize);
            let want = remaining.min(chunk_size_usize);
            let target = buf.get_mut(..want).ok_or_else(|| {
                GDriveError::Protocol("internal chunk buffer sizing error".to_string())
            })?;
            read_exact_or_eof(&mut file, target)?;

            let status = self.upload_chunk(&active_uri, offset, total_size, target)?;
            chunks_sent_this_run += 1;

            match status {
                ResumableStatus::Incomplete { next_offset } => {
                    if next_offset <= offset {
                        return Err(GDriveError::Protocol(format!(
                            "resumable upload did not advance offset (stuck at {offset}, server reported {next_offset})"
                        )));
                    }
                    offset = next_offset;
                    db.update_upload_progress(&active_uri, offset)?;
                    file.seek(SeekFrom::Start(offset))?;
                }
                ResumableStatus::Complete(uploaded_file) => {
                    verify_uploaded_md5(&uploaded_file, &local_md5)?;
                    db.delete_upload_session(&active_uri)?;
                    return Ok(*uploaded_file);
                }
            }
        }

        // If loop reached `total_size` after a 308 at boundary, probe final completion status.
        match self.query_resumable_upload_status(&active_uri, total_size)? {
            ResumableStatus::Complete(uploaded_file) => {
                verify_uploaded_md5(&uploaded_file, &local_md5)?;
                db.delete_upload_session(&active_uri)?;
                Ok(*uploaded_file)
            }
            ResumableStatus::Incomplete { next_offset } => Err(GDriveError::Protocol(format!(
                "resumable upload remained incomplete at offset {next_offset}/{total_size}"
            ))),
        }
    }

    /// `PATCH /drive/v3/files/{fileId}` — rename, `addParents`/`removeParents` move, or `trashed`.
    pub fn patch_file_metadata(
        &self,
        file_id: &str,
        patch: &FileMetadataPatch,
    ) -> Result<DriveFile, GDriveError> {
        validate_file_id(file_id)?;
        let mut url = format!(
            "{}/drive/v3/files/{}?supportsAllDrives=true",
            self.config.drive_base_url,
            percent_encode(file_id)
        );
        if !patch.add_parents.is_empty() {
            url.push_str("&addParents=");
            url.push_str(&percent_encode(&patch.add_parents.join(",")));
        }
        if !patch.remove_parents.is_empty() {
            url.push_str("&removeParents=");
            url.push_str(&percent_encode(&patch.remove_parents.join(",")));
        }

        let mut body_map = serde_json::Map::new();
        if let Some(ref name) = patch.name {
            body_map.insert("name".to_string(), serde_json::Value::String(name.clone()));
        }
        if let Some(trashed) = patch.trashed {
            body_map.insert("trashed".to_string(), serde_json::Value::Bool(trashed));
        }
        if let Some(ref mime) = patch.mime_type {
            body_map.insert(
                "mimeType".to_string(),
                serde_json::Value::String(mime.clone()),
            );
        }
        let body = serde_json::to_string(&serde_json::Value::Object(body_map))?;

        let resp = self.send_with_retry(|| {
            self.with_auth(self.agent.request("PATCH", &url))
                .set("Content-Type", "application/json; charset=UTF-8")
                .send_string(&body)
                .map_err(Box::new)
        })?;
        read_json_response(resp)
    }

    fn with_auth(&self, req: ureq::Request) -> ureq::Request {
        if let Some(ref token) = self.config.access_token {
            req.set("Authorization", &format!("Bearer {token}"))
        } else {
            req
        }
    }

    /// Executes an HTTP call with automatic exponential backoff on:
    /// - `403` with `userRateLimitExceeded` / `rateLimitExceeded`
    /// - `429 Too Many Requests`
    /// - `5xx` transient server errors
    fn send_with_retry<F>(&self, mut make_call: F) -> Result<ureq::Response, GDriveError>
    where
        F: FnMut() -> Result<ureq::Response, Box<ureq::Error>>,
    {
        let mut attempt = 0usize;
        loop {
            match make_call() {
                Ok(resp) => return Ok(resp),
                Err(boxed_err) => match *boxed_err {
                    ureq::Error::Status(code, resp) => {
                        let retry_after_secs = resp
                            .header("Retry-After")
                            .and_then(|v| v.trim().parse::<u64>().ok());
                        let body = resp.into_string().unwrap_or_default();

                        if is_retryable_status(code, &body) {
                            if attempt >= self.config.max_retries {
                                return Err(GDriveError::RateLimited {
                                    status: code,
                                    attempts: attempt + 1,
                                    message: body,
                                });
                            }
                            let delay = compute_backoff_duration(
                                attempt,
                                self.config.initial_backoff_ms,
                                self.config.max_backoff_ms,
                                retry_after_secs,
                            );
                            self.retries_performed.fetch_add(1, Ordering::SeqCst);
                            std::thread::sleep(delay);
                            attempt += 1;
                            continue;
                        }

                        return Err(GDriveError::Http {
                            status: Some(code),
                            message: body,
                        });
                    }
                    ureq::Error::Transport(err) => {
                        if attempt >= self.config.max_retries {
                            return Err(GDriveError::Http {
                                status: None,
                                message: err.to_string(),
                            });
                        }
                        let delay = compute_backoff_duration(
                            attempt,
                            self.config.initial_backoff_ms,
                            self.config.max_backoff_ms,
                            None,
                        );
                        self.retries_performed.fetch_add(1, Ordering::SeqCst);
                        std::thread::sleep(delay);
                        attempt += 1;
                    }
                },
            }
        }
    }
}

/// Returns `true` for Drive API v3 retryable statuses: `403 userRateLimitExceeded`/`rateLimitExceeded`,
/// `429`, and `500..=599`.
///
/// Crucially returns `false` for `403 insufficientFilePermissions` / `forbidden` and `410`/`400`
/// so permission errors and expired tokens NEVER enter an infinite retry loop.
pub fn is_retryable_status(status: u16, body: &str) -> bool {
    if status == 429 || (500..=599).contains(&status) {
        return true;
    }
    if status == 403 {
        return body.contains("userRateLimitExceeded") || body.contains("rateLimitExceeded");
    }
    false
}

/// Returns `true` when Drive API v3 rejects a `changes.list` `pageToken` as expired or invalid
/// (`410 Gone`, or `400 Bad Request` with `invalidPageToken` / `Invalid Value` / `pageToken`).
pub fn is_expired_page_token_error(status: u16, body: &str) -> bool {
    if status == 410 {
        return true;
    }
    if status == 400 {
        let lower = body.to_ascii_lowercase();
        return lower.contains("invalidpagetoken")
            || lower.contains("invalid pagetoken")
            || lower.contains("pagetoken")
            || lower.contains("invalid value")
            || lower.contains("expired");
    }
    false
}

/// Returns `true` when an HTTP error represents a non-retryable Drive v3 permission denial (`403`).
pub fn is_permission_denied_error(err: &GDriveError) -> bool {
    match err {
        GDriveError::PermissionDenied { .. } => true,
        GDriveError::Http {
            status: Some(403),
            message,
        } => !is_retryable_status(403, message),
        _ => false,
    }
}

/// Computes bounded exponential backoff (`initial_ms * 2^attempt`, capped by `max_ms`).
pub fn compute_backoff_duration(
    attempt: usize,
    initial_ms: u64,
    max_ms: u64,
    retry_after_secs: Option<u64>,
) -> Duration {
    if let Some(secs) = retry_after_secs {
        let retry_ms = secs.saturating_mul(1000).min(max_ms.max(1));
        return Duration::from_millis(retry_ms);
    }
    let shift = u32::try_from(attempt).unwrap_or(20).min(20);
    let factor = 1u64.checked_shl(shift).unwrap_or(u64::MAX);
    let ms = initial_ms
        .saturating_mul(factor)
        .min(max_ms.max(initial_ms));
    Duration::from_millis(ms)
}

/// Parses a Drive v3 `Range: bytes=0-{last_byte}` header into the next byte offset (`last_byte + 1`).
pub fn parse_range_next_offset(range_header: Option<&str>) -> Result<u64, GDriveError> {
    let Some(raw) = range_header else {
        return Ok(0);
    };
    let trimmed = raw.trim();
    let rest = trimmed.strip_prefix("bytes=").ok_or_else(|| {
        GDriveError::Protocol(format!("malformed resumable Range header: {trimmed:?}"))
    })?;
    let (_, end_str) = rest.split_once('-').ok_or_else(|| {
        GDriveError::Protocol(format!("malformed resumable Range header: {trimmed:?}"))
    })?;
    let end_inclusive = end_str.trim().parse::<u64>().map_err(|_| {
        GDriveError::Protocol(format!(
            "invalid integer in resumable Range header: {trimmed:?}"
        ))
    })?;
    Ok(end_inclusive.saturating_add(1))
}

/// Computes `(size, md5_hex)` of a file on disk using streaming O(1)-RAM hashing.
pub fn hash_file_streaming(path: &Path) -> Result<(u64, String), GDriveError> {
    let mut file = File::open(path)?;
    let mut hasher = Md5Hasher::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        if let Some(slice) = buf.get(..n) {
            hasher.update(slice);
        }
        total = total.saturating_add(n as u64);
    }
    Ok((total, hasher.finalize_hex()))
}

fn parse_resumable_response(resp: ureq::Response) -> Result<ResumableStatus, GDriveError> {
    let status = resp.status();
    if status == 308 {
        let next_offset = parse_range_next_offset(resp.header("Range"))?;
        Ok(ResumableStatus::Incomplete { next_offset })
    } else if status == 200 || status == 201 {
        let file: DriveFile = read_json_response(resp)?;
        Ok(ResumableStatus::Complete(Box::new(file)))
    } else {
        let body = resp.into_string().unwrap_or_default();
        Err(GDriveError::Http {
            status: Some(status),
            message: body,
        })
    }
}

fn verify_uploaded_md5(file: &DriveFile, expected_local_md5: &str) -> Result<(), GDriveError> {
    if let Some(ref remote_md5) = file.md5_checksum {
        if !remote_md5.eq_ignore_ascii_case(expected_local_md5) {
            return Err(GDriveError::ChecksumMismatch {
                file_id: file.id.clone(),
                expected: expected_local_md5.to_string(),
                actual: remote_md5.clone(),
            });
        }
    }
    Ok(())
}

fn read_json_response<T: serde::de::DeserializeOwned>(
    resp: ureq::Response,
) -> Result<T, GDriveError> {
    let body = resp.into_string().map_err(|e| GDriveError::Http {
        status: None,
        message: e.to_string(),
    })?;
    Ok(serde_json::from_str(&body)?)
}

fn stream_response_to_atomic_file(
    file_id: &str,
    resp: ureq::Response,
    dest_path: &Path,
    expected_md5: Option<&str>,
) -> Result<DownloadedFile, GDriveError> {
    if let Some(parent) = dest_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    let tmp_path = sibling_temp_path(dest_path);
    let mut reader = resp.into_reader();
    let result = (|| -> Result<DownloadedFile, GDriveError> {
        let mut out = File::create(&tmp_path)?;
        let mut hasher = Md5Hasher::new();
        let mut buf = [0u8; 64 * 1024];
        let mut bytes_written: u64 = 0;

        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            if let Some(slice) = buf.get(..n) {
                out.write_all(slice)?;
                hasher.update(slice);
            }
            bytes_written = bytes_written.saturating_add(n as u64);
        }
        out.sync_all()?;
        drop(out);

        let actual_md5 = hasher.finalize_hex();
        if let Some(expected) = expected_md5 {
            if !actual_md5.eq_ignore_ascii_case(expected) {
                return Err(GDriveError::ChecksumMismatch {
                    file_id: file_id.to_string(),
                    expected: expected.to_string(),
                    actual: actual_md5,
                });
            }
        }

        fs::rename(&tmp_path, dest_path)?;
        Ok(DownloadedFile {
            path: dest_path.to_path_buf(),
            bytes_written,
            md5_hex: actual_md5,
        })
    })();

    if result.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    result
}

/// Atomically writes `bytes` to `dest_path` via a sibling temp file + rename.
pub fn write_bytes_atomically(
    dest_path: &Path,
    bytes: &[u8],
) -> Result<DownloadedFile, GDriveError> {
    if let Some(parent) = dest_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let tmp_path = sibling_temp_path(dest_path);
    let res = (|| -> Result<DownloadedFile, GDriveError> {
        let mut out = File::create(&tmp_path)?;
        out.write_all(bytes)?;
        out.sync_all()?;
        drop(out);
        fs::rename(&tmp_path, dest_path)?;
        let mut hasher = Md5Hasher::new();
        hasher.update(bytes);
        Ok(DownloadedFile {
            path: dest_path.to_path_buf(),
            bytes_written: bytes.len() as u64,
            md5_hex: hasher.finalize_hex(),
        })
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    res
}

fn sibling_temp_path(dest_path: &Path) -> PathBuf {
    let seq = TMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let tmp_name = format!(".gdrive-dl-{pid}-{seq}.tmp");
    match dest_path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(tmp_name),
        _ => PathBuf::from(tmp_name),
    }
}

fn resolve_session_uri(base_url: &str, location: &str) -> String {
    let trimmed = location.trim();
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        trimmed.to_string()
    } else if trimmed.starts_with('/') {
        format!("{base_url}{trimmed}")
    } else {
        format!("{base_url}/{trimmed}")
    }
}

fn read_exact_or_eof(file: &mut File, buf: &mut [u8]) -> Result<(), GDriveError> {
    let mut filled = 0usize;
    while filled < buf.len() {
        let dst = buf
            .get_mut(filled..)
            .ok_or_else(|| GDriveError::Protocol("internal read buffer slice error".to_string()))?;
        let n = file.read(dst)?;
        if n == 0 {
            return Err(GDriveError::Io(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "local file truncated during resumable upload",
            )));
        }
        filled += n;
    }
    Ok(())
}

fn validate_file_id(file_id: &str) -> Result<(), GDriveError> {
    if file_id.trim().is_empty() {
        return Err(GDriveError::InvalidFileId(file_id.to_string()));
    }
    Ok(())
}

/// RFC 3986 percent-encoding for URL path segments and query parameter values.
pub fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.as_bytes() {
        let unreserved = byte.is_ascii_alphanumeric() || matches!(*byte, b'-' | b'_' | b'.' | b'~');
        if unreserved {
            out.push(*byte as char);
        } else {
            use std::fmt::Write;
            let _ = write!(&mut out, "%{byte:02X}");
        }
    }
    out
}
