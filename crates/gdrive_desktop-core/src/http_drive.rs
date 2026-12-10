use crate::auth::{
    now_epoch_secs, redact_secrets, OAuthRefreshConfig, OAuthTokenSet, TokenStore, REDACTED_SECRET,
};
use crate::checksum::{Md5Hasher, Sha256Hasher};
use crate::db::{ResumableDownloadSession, ResumableUploadSession, SyncDb};
use crate::error::GDriveError;
use crate::model::{
    AboutInfo, ChangeListPage, DriveChange, DriveComment, DriveFile, DriveLabelInfo,
    DrivePermission, DriveRevision, LabelModification, PermissionGrantRequest, SharedDrive,
};
use crate::sync::{DEFAULT_CHUNK_SIZE, MIN_CHUNK_GRANULARITY};
use crate::transfer::{
    compute_backoff_duration_with_jitter, BoundedTransferPool, PoolExecutionReport, TokenBucket,
};
use crate::workspace::{
    comments_sidecar_path, render_comments_json, render_comments_markdown, render_workspace_stub,
    resolve_upload_conversion, CommentExportFormat, CommentExportOptions, WorkspaceKind,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Mutex, RwLock};
use std::time::Duration;

static TMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(1);

fn default_max_concurrent_transfers() -> usize {
    4
}

fn default_jitter_seed() -> u64 {
    0x5eed_cafe_1234_5678
}

/// Configuration for [`DriveHttpClient`] with strict secret redaction in `Debug`.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DriveHttpConfig {
    /// Base URL for Google Drive API v3 (default: `https://www.googleapis.com`).
    pub drive_base_url: String,
    /// Optional OAuth2 Bearer access token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_token: Option<String>,
    /// Optional OAuth2 token refresh lifecycle configuration (`401` auto-refresh + `0600` persistence).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oauth_refresh: Option<OAuthRefreshConfig>,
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
    /// Optional token-bucket upload bandwidth cap in bytes/sec (`--max-upload-bps`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_upload_bps: Option<u64>,
    /// Optional token-bucket download bandwidth cap in bytes/sec (`--max-download-bps`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_download_bps: Option<u64>,
    /// Maximum concurrent workers in the bounded transfer pool.
    #[serde(default = "default_max_concurrent_transfers")]
    pub max_concurrent_transfers: usize,
    /// Deterministic jitter seed for exponential backoff.
    #[serde(default = "default_jitter_seed")]
    pub jitter_seed: u64,
}

impl fmt::Debug for DriveHttpConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DriveHttpConfig")
            .field("drive_base_url", &self.drive_base_url)
            .field(
                "access_token",
                &self.access_token.as_ref().map(|_| REDACTED_SECRET),
            )
            .field("oauth_refresh", &self.oauth_refresh)
            .field("chunk_size", &self.chunk_size)
            .field("max_retries", &self.max_retries)
            .field("initial_backoff_ms", &self.initial_backoff_ms)
            .field("max_backoff_ms", &self.max_backoff_ms)
            .field("timeout_secs", &self.timeout_secs)
            .field("max_upload_bps", &self.max_upload_bps)
            .field("max_download_bps", &self.max_download_bps)
            .field("max_concurrent_transfers", &self.max_concurrent_transfers)
            .field("jitter_seed", &self.jitter_seed)
            .finish()
    }
}

impl Default for DriveHttpConfig {
    fn default() -> Self {
        Self {
            drive_base_url: "https://www.googleapis.com".to_string(),
            access_token: None,
            oauth_refresh: None,
            chunk_size: DEFAULT_CHUNK_SIZE,
            max_retries: 5,
            initial_backoff_ms: 100,
            max_backoff_ms: 4_000,
            timeout_secs: 60,
            max_upload_bps: None,
            max_download_bps: None,
            max_concurrent_transfers: default_max_concurrent_transfers(),
            jitter_seed: default_jitter_seed(),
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
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sha256_hex: String,
    #[serde(default)]
    pub resumed_from_offset: u64,
    #[serde(default)]
    pub restarted_due_to_version_change: bool,
}

/// Parameters for a crash-safe resumable `.part` download via HTTP `Range: bytes=<offset>-`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownloadResumeRequest {
    pub file_id: String,
    pub dest_path: PathBuf,
    pub part_path: Option<PathBuf>,
    pub expected_size: Option<u64>,
    pub expected_version: Option<u64>,
    pub expected_md5: Option<String>,
    pub expected_sha256: Option<String>,
    /// Optional test hook simulating a hard mid-download crash after `N` bytes are written to `.part`.
    pub crash_after_bytes: Option<u64>,
}

impl DownloadResumeRequest {
    /// Creates a resumable download request for `file_id` targeting `dest_path`.
    pub fn new(file_id: impl Into<String>, dest_path: impl Into<PathBuf>) -> Self {
        Self {
            file_id: file_id.into(),
            dest_path: dest_path.into(),
            part_path: None,
            expected_size: None,
            expected_version: None,
            expected_md5: None,
            expected_sha256: None,
            crash_after_bytes: None,
        }
    }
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
    /// When `true`, maps Office/Markdown/CSV/SVG uploads to native Google Workspace MIME types.
    #[serde(default)]
    pub convert: bool,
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
    /// Private per-app metadata updates (`None` deletes the key via JSON `null`).
    #[serde(
        rename = "appProperties",
        alias = "app_properties",
        default,
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub app_properties: BTreeMap<String, Option<String>>,
    /// Public metadata updates (`None` deletes the key via JSON `null`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub properties: BTreeMap<String, Option<String>>,
}

#[derive(Debug, Deserialize)]
struct CommentsListResponse {
    #[serde(default)]
    comments: Vec<DriveComment>,
    #[serde(rename = "nextPageToken", default)]
    next_page_token: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ModifyLabelsResponse {
    #[serde(rename = "modifiedLabels", default)]
    modified_labels: Vec<crate::model::DriveLabel>,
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

#[derive(Debug, Deserialize)]
struct RevisionsListResponse {
    #[serde(default)]
    revisions: Vec<DriveRevision>,
    #[serde(rename = "nextPageToken", default)]
    next_page_token: Option<String>,
}

#[derive(Debug, Deserialize)]
struct PermissionsListResponse {
    #[serde(default)]
    permissions: Vec<DrivePermission>,
    #[serde(rename = "nextPageToken", default)]
    next_page_token: Option<String>,
}

#[derive(Debug, Deserialize)]
struct OAuthTokenResponse {
    access_token: String,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    expires_in: Option<u64>,
    #[serde(default)]
    token_type: Option<String>,
    #[serde(default)]
    scope: Option<String>,
}

/// Real Google Drive API v3 HTTP client (zero `unsafe`, zero panics).
pub struct DriveHttpClient {
    config: DriveHttpConfig,
    agent: ureq::Agent,
    active_access_token: RwLock<Option<String>>,
    oauth_refresh: Mutex<Option<OAuthRefreshConfig>>,
    upload_bucket: TokenBucket,
    download_bucket: TokenBucket,
    retries_performed: AtomicUsize,
    token_refreshes_performed: AtomicUsize,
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
        config.max_concurrent_transfers = config.max_concurrent_transfers.max(1);
        let agent = ureq::AgentBuilder::new()
            .redirects(0)
            .timeout(Duration::from_secs(config.timeout_secs.max(1)))
            .build();
        let active_access_token = RwLock::new(config.access_token.clone());
        let oauth_refresh = Mutex::new(config.oauth_refresh.clone());
        let upload_bucket = TokenBucket::new(config.max_upload_bps);
        let download_bucket = TokenBucket::new(config.max_download_bps);
        Ok(Self {
            config,
            agent,
            active_access_token,
            oauth_refresh,
            upload_bucket,
            download_bucket,
            retries_performed: AtomicUsize::new(0),
            token_refreshes_performed: AtomicUsize::new(0),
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

    /// Returns how many OAuth2 `401` token refreshes this client instance has completed.
    pub fn token_refreshes_performed(&self) -> usize {
        self.token_refreshes_performed.load(Ordering::SeqCst)
    }

    /// Returns the active upload token-bucket bandwidth throttler.
    pub fn upload_bucket(&self) -> &TokenBucket {
        &self.upload_bucket
    }

    /// Returns the active download token-bucket bandwidth throttler.
    pub fn download_bucket(&self) -> &TokenBucket {
        &self.download_bucket
    }

    /// Returns the currently active Bearer access token (if any) without logging it.
    pub fn current_access_token(&self) -> Option<String> {
        self.active_access_token.read().ok().and_then(|g| g.clone())
    }

    /// Redacts all secrets held by this client (access token, refresh token, client secret)
    /// plus standard OAuth/Bearer token patterns from `text`.
    pub fn redact_text(&self, text: &str) -> String {
        let mut owned = Vec::new();
        if let Ok(tok) = self.active_access_token.read() {
            if let Some(ref s) = *tok {
                owned.push(s.clone());
            }
        }
        if let Some(ref s) = self.config.access_token {
            owned.push(s.clone());
        }
        if let Ok(oauth) = self.oauth_refresh.lock() {
            if let Some(ref cfg) = *oauth {
                if let Some(ref s) = cfg.client_secret {
                    owned.push(s.clone());
                }
                if let Some(ref s) = cfg.refresh_token {
                    owned.push(s.clone());
                }
            }
        }
        let refs: Vec<&str> = owned.iter().map(String::as_str).collect();
        redact_secrets(text, &refs)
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
    /// Streams response bytes directly to a sibling temp file while computing RFC 1321 MD5 and
    /// SHA-256 in O(1) memory, verifies `expected_md5` if provided, and atomically renames into `dest_path`.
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
        stream_response_to_atomic_file(
            file_id,
            resp,
            dest_path,
            expected_md5,
            None,
            &self.download_bucket,
        )
    }

    /// Crash-safe resumable `.part` download via HTTP `Range: bytes=<offset>-` with remote
    /// `version`/`md5Checksum` consistency checks, streaming MD5 + SHA-256 integrity verification,
    /// bandwidth throttling, and atomic rename into `req.dest_path`.
    ///
    /// If the remote file's `version`, `md5Checksum`, or `sha256Checksum` changed since `.part` was
    /// started (or if the server returns `416` / mismatched `X-Drive-Version`), the stale `.part`
    /// file is cleanly discarded and the download restarts from byte `0`.
    pub fn download_file_resumable(
        &self,
        mut db: Option<&mut SyncDb>,
        req: &DownloadResumeRequest,
    ) -> Result<DownloadedFile, GDriveError> {
        validate_file_id(&req.file_id)?;
        if let Some(parent) = req.dest_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }

        let part_path = req
            .part_path
            .clone()
            .unwrap_or_else(|| default_part_path(&req.dest_path));
        if let Some(parent) = part_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }

        let existing_session = match db.as_deref() {
            Some(database) => database.get_download_session(&req.file_id)?,
            None => None,
        };

        let mut restarted_due_to_version_change = false;
        let mut resume_offset: u64 = 0;

        if part_path.exists() {
            let disk_len = fs::symlink_metadata(&part_path)
                .map(|m| m.len())
                .unwrap_or(0);
            let mut version_mismatch = false;

            if let Some(ref sess) = existing_session {
                if sess.expected_version.is_some()
                    && req.expected_version.is_some()
                    && sess.expected_version != req.expected_version
                {
                    version_mismatch = true;
                }
                if let (Some(prev_md5), Some(cur_md5)) =
                    (sess.expected_md5.as_deref(), req.expected_md5.as_deref())
                {
                    if !prev_md5.eq_ignore_ascii_case(cur_md5) {
                        version_mismatch = true;
                    }
                }
                if let (Some(prev_sha), Some(cur_sha)) = (
                    sess.expected_sha256.as_deref(),
                    req.expected_sha256.as_deref(),
                ) {
                    if !prev_sha.eq_ignore_ascii_case(cur_sha) {
                        version_mismatch = true;
                    }
                }
            }

            if version_mismatch {
                let _ = fs::remove_file(&part_path);
                if let Some(database) = db.as_deref_mut() {
                    let _ = database.delete_download_session(&req.file_id);
                }
                restarted_due_to_version_change = true;
                resume_offset = 0;
            } else if let Some(exp_size) = req.expected_size {
                if disk_len > exp_size {
                    let _ = fs::remove_file(&part_path);
                    restarted_due_to_version_change = true;
                    resume_offset = 0;
                } else {
                    resume_offset = disk_len;
                }
            } else {
                resume_offset = disk_len;
            }
        }

        let url = format!(
            "{}/drive/v3/files/{}?alt=media&supportsAllDrives=true",
            self.config.drive_base_url,
            percent_encode(&req.file_id)
        );

        // If `.part` already holds `expected_size` bytes cleanly, skip HTTP transfer and verify hashes.
        let need_fetch = req
            .expected_size
            .map(|exp| resume_offset < exp || exp == 0 && !part_path.exists())
            .unwrap_or(true);

        if need_fetch {
            let mut attempt_offset = resume_offset;
            for pass in 0..2usize {
                let range_hdr = if attempt_offset > 0 {
                    Some(format!("bytes={attempt_offset}-"))
                } else {
                    None
                };

                let call_res = self.send_with_retry(|| {
                    let mut builder = self.with_auth(self.agent.get(&url));
                    if let Some(ref rh) = range_hdr {
                        builder = builder.set("Range", rh);
                    }
                    builder.call().map_err(Box::new)
                });

                let resp = match call_res {
                    Ok(r) => r,
                    Err(GDriveError::Http {
                        status: Some(416), ..
                    }) if attempt_offset > 0 && pass == 0 => {
                        // Server rejected Range (e.g., remote shrank/changed): restart cleanly from 0.
                        let _ = fs::remove_file(&part_path);
                        attempt_offset = 0;
                        resume_offset = 0;
                        restarted_due_to_version_change = true;
                        continue;
                    }
                    Err(e) => return Err(e),
                };

                let status = resp.status();
                let header_version = resp
                    .header("X-Drive-Version")
                    .and_then(|v| v.trim().parse::<u64>().ok());

                if attempt_offset > 0 {
                    // Check if remote version changed on the wire between `.part` creation and resume.
                    let wire_version_mismatch = match (header_version, req.expected_version) {
                        (Some(hv), Some(ev)) => hv != ev,
                        _ => false,
                    };
                    let session_version_mismatch = match (
                        header_version,
                        existing_session.as_ref().and_then(|s| s.expected_version),
                    ) {
                        (Some(hv), Some(sv)) => hv != sv,
                        _ => false,
                    };
                    if (wire_version_mismatch || session_version_mismatch) && pass == 0 {
                        let _ = fs::remove_file(&part_path);
                        attempt_offset = 0;
                        resume_offset = 0;
                        restarted_due_to_version_change = true;
                        continue;
                    }

                    if status == 206 {
                        if let Some(cr) = resp.header("Content-Range") {
                            let (start, _, _) = parse_content_range_header(cr)?;
                            if start != attempt_offset {
                                if pass == 0 {
                                    let _ = fs::remove_file(&part_path);
                                    attempt_offset = 0;
                                    resume_offset = 0;
                                    restarted_due_to_version_change = true;
                                    continue;
                                }
                                return Err(GDriveError::Protocol(format!(
                                    "server Content-Range start {start} != requested offset {attempt_offset}"
                                )));
                            }
                        }
                    } else if status == 200 {
                        // Server ignored Range and returned full payload from byte 0.
                        let _ = fs::remove_file(&part_path);
                        attempt_offset = 0;
                        resume_offset = 0;
                    }
                }

                let mut file = if attempt_offset > 0 && status == 206 {
                    let mut f = OpenOptions::new().append(true).open(&part_path)?;
                    f.seek(SeekFrom::End(0))?;
                    f
                } else {
                    File::create(&part_path)?
                };

                let mut reader = resp.into_reader();
                let mut buf = [0u8; 32 * 1024];
                let mut written_this_pass: u64 = 0;
                let mut total_in_part: u64 = attempt_offset;

                loop {
                    let max_read = if let Some(limit) = req.crash_after_bytes {
                        let remaining_before_crash = limit.saturating_sub(written_this_pass);
                        if remaining_before_crash == 0 {
                            file.sync_all()?;
                            if let Some(database) = db.as_deref_mut() {
                                database.upsert_download_session(&ResumableDownloadSession {
                                    file_id: req.file_id.clone(),
                                    part_path: part_path.to_string_lossy().to_string(),
                                    dest_path: req.dest_path.to_string_lossy().to_string(),
                                    expected_size: req.expected_size.unwrap_or(total_in_part),
                                    downloaded_bytes: total_in_part,
                                    expected_version: header_version.or(req.expected_version),
                                    expected_md5: req.expected_md5.clone(),
                                    expected_sha256: req.expected_sha256.clone(),
                                })?;
                            }
                            return Err(GDriveError::SimulatedDownloadCrash {
                                bytes_downloaded: total_in_part,
                            });
                        }
                        usize::try_from(remaining_before_crash)
                            .unwrap_or(buf.len())
                            .min(buf.len())
                    } else {
                        buf.len()
                    };

                    let dst = buf.get_mut(..max_read).ok_or_else(|| {
                        GDriveError::Protocol("internal download buffer slice error".to_string())
                    })?;
                    let n = reader.read(dst)?;
                    if n == 0 {
                        break;
                    }
                    if let Some(slice) = buf.get(..n) {
                        self.download_bucket.consume(n as u64);
                        file.write_all(slice)?;
                    }
                    written_this_pass = written_this_pass.saturating_add(n as u64);
                    total_in_part = total_in_part.saturating_add(n as u64);
                }
                file.sync_all()?;
                break;
            }
        }

        // Full O(1)-RAM streaming MD5 + SHA-256 verification of the completed `.part` file.
        let (final_size, actual_md5, actual_sha256) = hash_file_md5_and_sha256(&part_path)?;
        if let Some(ref exp_md5) = req.expected_md5 {
            if !actual_md5.eq_ignore_ascii_case(exp_md5) {
                let _ = fs::remove_file(&part_path);
                if let Some(database) = db.as_deref_mut() {
                    let _ = database.delete_download_session(&req.file_id);
                }
                return Err(GDriveError::ChecksumMismatch {
                    file_id: req.file_id.clone(),
                    expected: exp_md5.clone(),
                    actual: actual_md5,
                });
            }
        }
        if let Some(ref exp_sha) = req.expected_sha256 {
            if !actual_sha256.eq_ignore_ascii_case(exp_sha) {
                let _ = fs::remove_file(&part_path);
                if let Some(database) = db.as_deref_mut() {
                    let _ = database.delete_download_session(&req.file_id);
                }
                return Err(GDriveError::ChecksumMismatch {
                    file_id: req.file_id.clone(),
                    expected: exp_sha.clone(),
                    actual: actual_sha256,
                });
            }
        }

        fs::rename(&part_path, &req.dest_path)?;
        if let Some(database) = db {
            let _ = database.delete_download_session(&req.file_id);
        }

        Ok(DownloadedFile {
            path: req.dest_path.clone(),
            bytes_written: final_size,
            md5_hex: actual_md5,
            sha256_hex: actual_sha256,
            resumed_from_offset: resume_offset,
            restarted_due_to_version_change,
        })
    }

    /// Executes a batch of file downloads concurrently through the bounded transfer pool
    /// (`config.max_concurrent_transfers`) and returns results in deterministic `fileId` order.
    pub fn download_batch_bounded(
        &self,
        requests: Vec<DownloadResumeRequest>,
    ) -> PoolExecutionReport<Result<DownloadedFile, GDriveError>> {
        let pool = BoundedTransferPool::new(self.config.max_concurrent_transfers);
        let keyed: Vec<(String, DownloadResumeRequest)> = requests
            .into_iter()
            .map(|r| (r.file_id.clone(), r))
            .collect();
        pool.execute_keyed(keyed, |_key, req| self.download_file_resumable(None, &req))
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
            return stream_response_to_atomic_file(
                file_id,
                resp,
                dest_path,
                None,
                None,
                &self.download_bucket,
            );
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
    /// Supports `req.convert == true` for bidirectional Office/Markdown/CSV -> Google Workspace conversion.
    pub fn initiate_resumable_upload(
        &self,
        req: &UploadInitRequest,
    ) -> Result<String, GDriveError> {
        let conversion = resolve_upload_conversion(&req.name, req.convert);
        let (remote_name, target_mime, upload_content_mime) = match conversion {
            Some(hint) => (
                hint.stripped_remote_name,
                hint.target_mime_type,
                hint.source_mime_type,
            ),
            None => (
                req.name.clone(),
                req.mime_type.clone(),
                req.mime_type.clone(),
            ),
        };

        let mut meta = serde_json::Map::new();
        meta.insert("name".to_string(), serde_json::Value::String(remote_name));
        meta.insert(
            "mimeType".to_string(),
            serde_json::Value::String(target_mime),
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

        let convert_query = if req.convert { "&convert=true" } else { "" };
        let (is_patch, url) = match &req.file_id {
            Some(fid) if !fid.trim().is_empty() => (
                true,
                format!(
                    "{}/upload/drive/v3/files/{}?uploadType=resumable&supportsAllDrives=true{convert_query}",
                    self.config.drive_base_url,
                    percent_encode(fid)
                ),
            ),
            _ => (
                false,
                format!(
                    "{}/upload/drive/v3/files?uploadType=resumable&supportsAllDrives=true{convert_query}",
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
                .set("X-Upload-Content-Type", &upload_content_mime)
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
        self.upload_bucket.consume(data.len() as u64);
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
        if !patch.app_properties.is_empty() {
            let mut ap = serde_json::Map::new();
            for (k, v) in &patch.app_properties {
                match v {
                    Some(val) => {
                        ap.insert(k.clone(), serde_json::Value::String(val.clone()));
                    }
                    None => {
                        ap.insert(k.clone(), serde_json::Value::Null);
                    }
                }
            }
            body_map.insert("appProperties".to_string(), serde_json::Value::Object(ap));
        }
        if !patch.properties.is_empty() {
            let mut pr = serde_json::Map::new();
            for (k, v) in &patch.properties {
                match v {
                    Some(val) => {
                        pr.insert(k.clone(), serde_json::Value::String(val.clone()));
                    }
                    None => {
                        pr.insert(k.clone(), serde_json::Value::Null);
                    }
                }
            }
            body_map.insert("properties".to_string(), serde_json::Value::Object(pr));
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

    /// `POST /drive/v3/files?supportsAllDrives=true` — creates a metadata-only Drive resource
    /// (folder, shortcut, or empty file with `appProperties`/`properties`).
    pub fn create_file_metadata(&self, file: &DriveFile) -> Result<DriveFile, GDriveError> {
        let url = format!(
            "{}/drive/v3/files?supportsAllDrives=true",
            self.config.drive_base_url
        );
        let mut body_map = serde_json::Map::new();
        body_map.insert(
            "name".to_string(),
            serde_json::Value::String(file.name.clone()),
        );
        body_map.insert(
            "mimeType".to_string(),
            serde_json::Value::String(file.mime_type.clone()),
        );
        if !file.parents.is_empty() {
            body_map.insert(
                "parents".to_string(),
                serde_json::Value::Array(
                    file.parents
                        .iter()
                        .cloned()
                        .map(serde_json::Value::String)
                        .collect(),
                ),
            );
        }
        if let Some(ref did) = file.drive_id {
            body_map.insert(
                "driveId".to_string(),
                serde_json::Value::String(did.clone()),
            );
        }
        if let Some(ref sc) = file.shortcut_details {
            body_map.insert("shortcutDetails".to_string(), serde_json::to_value(sc)?);
        }
        if !file.app_properties.is_empty() {
            body_map.insert(
                "appProperties".to_string(),
                serde_json::to_value(&file.app_properties)?,
            );
        }
        if !file.properties.is_empty() {
            body_map.insert(
                "properties".to_string(),
                serde_json::to_value(&file.properties)?,
            );
        }
        let body = serde_json::to_string(&serde_json::Value::Object(body_map))?;
        let resp = self.send_with_retry(|| {
            self.with_auth(self.agent.post(&url))
                .set("Content-Type", "application/json; charset=UTF-8")
                .send_string(&body)
                .map_err(Box::new)
        })?;
        read_json_response(resp)
    }

    /// Downloads a Drive file's full media bytes into memory with streaming MD5 + SHA-256 verification.
    pub fn download_bytes(
        &self,
        file_id: &str,
        expected_md5: Option<&str>,
        expected_sha256: Option<&str>,
    ) -> Result<(Vec<u8>, String, String), GDriveError> {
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

        let mut reader = resp.into_reader();
        let mut out = Vec::new();
        let mut md5 = Md5Hasher::new();
        let mut sha256 = Sha256Hasher::new();
        let mut buf = [0u8; 32 * 1024];
        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            if let Some(slice) = buf.get(..n) {
                self.download_bucket.consume(n as u64);
                out.extend_from_slice(slice);
                md5.update(slice);
                sha256.update(slice);
            }
        }
        let actual_md5 = md5.finalize_hex();
        let actual_sha256 = sha256.finalize_hex();
        if let Some(exp) = expected_md5 {
            if !actual_md5.eq_ignore_ascii_case(exp) {
                return Err(GDriveError::ChecksumMismatch {
                    file_id: file_id.to_string(),
                    expected: exp.to_string(),
                    actual: actual_md5,
                });
            }
        }
        if let Some(exp) = expected_sha256 {
            if !actual_sha256.eq_ignore_ascii_case(exp) {
                return Err(GDriveError::ChecksumMismatch {
                    file_id: file_id.to_string(),
                    expected: exp.to_string(),
                    actual: actual_sha256,
                });
            }
        }
        Ok((out, actual_md5, actual_sha256))
    }

    /// Reads an exact byte range `[offset, offset + length)` via HTTP `Range: bytes=start-end`
    /// (`206 Partial Content`, with `416` EOF and `200 OK` fallback slicing).
    pub fn download_range_bytes(
        &self,
        file_id: &str,
        offset: u64,
        length: usize,
    ) -> Result<Vec<u8>, GDriveError> {
        validate_file_id(file_id)?;
        if length == 0 {
            return Ok(Vec::new());
        }
        let end_inclusive = offset.saturating_add((length as u64).saturating_sub(1));
        let range_hdr = format!("bytes={offset}-{end_inclusive}");
        let url = format!(
            "{}/drive/v3/files/{}?alt=media&supportsAllDrives=true",
            self.config.drive_base_url,
            percent_encode(file_id)
        );
        let call_res = self.send_with_retry(|| {
            self.with_auth(self.agent.get(&url))
                .set("Range", &range_hdr)
                .call()
                .map_err(Box::new)
        });

        let resp = match call_res {
            Ok(r) => r,
            Err(GDriveError::Http {
                status: Some(416), ..
            }) => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };
        let status = resp.status();
        let mut reader = resp.into_reader();
        let mut out = Vec::new();
        let mut buf = [0u8; 16 * 1024];
        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            if let Some(slice) = buf.get(..n) {
                self.download_bucket.consume(n as u64);
                out.extend_from_slice(slice);
            }
        }

        if status == 206 {
            Ok(out)
        } else {
            let start = usize::try_from(offset).unwrap_or(out.len()).min(out.len());
            let end = start.saturating_add(length).min(out.len());
            Ok(out.get(start..end).unwrap_or(&[]).to_vec())
        }
    }

    /// Uploads an in-memory byte buffer using Drive v3 resumable upload (`POST` or `PATCH`),
    /// verifying returned MD5 against the local buffer.
    pub fn upload_bytes_resumable(
        &self,
        req: &UploadInitRequest,
        bytes: &[u8],
    ) -> Result<DriveFile, GDriveError> {
        let mut init = req.clone();
        init.total_size = bytes.len() as u64;
        let session_uri = self.initiate_resumable_upload(&init)?;
        let mut md5 = Md5Hasher::new();
        md5.update(bytes);
        let expected_md5 = md5.finalize_hex();

        if bytes.is_empty() {
            let status = self.upload_chunk(&session_uri, 0, 0, &[])?;
            return match status {
                ResumableStatus::Complete(file) => {
                    verify_uploaded_md5(&file, &expected_md5)?;
                    Ok(*file)
                }
                ResumableStatus::Incomplete { next_offset } => Err(GDriveError::Protocol(format!(
                    "empty upload remained incomplete at offset {next_offset}"
                ))),
            };
        }

        let chunk_sz = usize::try_from(self.config.chunk_size).unwrap_or(262_144);
        let mut offset: usize = 0;
        let total = bytes.len();
        while offset < total {
            let end = offset.saturating_add(chunk_sz).min(total);
            let slice = bytes
                .get(offset..end)
                .ok_or_else(|| GDriveError::Protocol("internal upload slice error".to_string()))?;
            match self.upload_chunk(&session_uri, offset as u64, total as u64, slice)? {
                ResumableStatus::Incomplete { next_offset } => {
                    let next_usize = usize::try_from(next_offset).unwrap_or(end);
                    if next_usize <= offset {
                        return Err(GDriveError::Protocol(format!(
                            "upload did not advance offset from {offset}"
                        )));
                    }
                    offset = next_usize;
                }
                ResumableStatus::Complete(file) => {
                    verify_uploaded_md5(&file, &expected_md5)?;
                    return Ok(*file);
                }
            }
        }

        match self.query_resumable_upload_status(&session_uri, total as u64)? {
            ResumableStatus::Complete(file) => {
                verify_uploaded_md5(&file, &expected_md5)?;
                Ok(*file)
            }
            ResumableStatus::Incomplete { next_offset } => Err(GDriveError::Protocol(format!(
                "upload remained incomplete at offset {next_offset}/{total}"
            ))),
        }
    }

    /// `GET /drive/v3/files/{fileId}/comments` — lists all comments + replies with full pagination.
    pub fn list_comments(
        &self,
        file_id: &str,
        include_deleted: bool,
        page_size: Option<usize>,
    ) -> Result<Vec<DriveComment>, GDriveError> {
        validate_file_id(file_id)?;
        let mut out = Vec::new();
        let mut page_token: Option<String> = None;
        let mut seen_tokens: BTreeSet<String> = BTreeSet::new();

        loop {
            let mut url = format!(
                "{}/drive/v3/files/{}/comments?includeDeleted={}&fields=comments(id,createdTime,modifiedTime,author,content,htmlContent,resolved,deleted,quotedFileContent,anchor,replies),nextPageToken",
                self.config.drive_base_url,
                percent_encode(file_id),
                include_deleted
            );
            if let Some(ps) = page_size {
                url.push_str(&format!("&pageSize={}", ps.max(1)));
            }
            if let Some(ref tok) = page_token {
                if !seen_tokens.insert(tok.clone()) {
                    return Err(GDriveError::Protocol(format!(
                        "comments.list repeated nextPageToken: {tok}"
                    )));
                }
                url.push_str("&pageToken=");
                url.push_str(&percent_encode(tok));
            }

            let resp = self.send_with_retry(|| {
                let req = self.with_auth(self.agent.get(&url));
                req.call().map_err(Box::new)
            })?;
            let page: CommentsListResponse = read_json_response(resp)?;
            out.extend(page.comments);

            match page.next_page_token {
                Some(tok) if !tok.trim().is_empty() => page_token = Some(tok),
                _ => break,
            }
        }
        Ok(out)
    }

    /// `POST /drive/v3/files/{fileId}/comments` — creates a new comment on `file_id`.
    pub fn create_comment(
        &self,
        file_id: &str,
        content: &str,
        quoted_text: Option<&str>,
    ) -> Result<DriveComment, GDriveError> {
        validate_file_id(file_id)?;
        let url = format!(
            "{}/drive/v3/files/{}/comments?fields=*",
            self.config.drive_base_url,
            percent_encode(file_id)
        );
        let mut body_map = serde_json::Map::new();
        body_map.insert(
            "content".to_string(),
            serde_json::Value::String(content.to_string()),
        );
        if let Some(qt) = quoted_text {
            body_map.insert(
                "quotedFileContent".to_string(),
                serde_json::json!({ "mimeType": "text/plain", "value": qt }),
            );
        }
        let body = serde_json::to_string(&serde_json::Value::Object(body_map))?;
        let resp = self.send_with_retry(|| {
            self.with_auth(self.agent.post(&url))
                .set("Content-Type", "application/json; charset=UTF-8")
                .send_string(&body)
                .map_err(Box::new)
        })?;
        read_json_response(resp)
    }

    /// `POST /drive/v3/files/{fileId}/modifyLabels` — adds, updates, or removes Drive Labels.
    pub fn modify_labels(
        &self,
        file_id: &str,
        modifications: &[LabelModification],
    ) -> Result<DriveLabelInfo, GDriveError> {
        validate_file_id(file_id)?;
        let url = format!(
            "{}/drive/v3/files/{}/modifyLabels",
            self.config.drive_base_url,
            percent_encode(file_id)
        );
        let body = serde_json::to_string(&serde_json::json!({
            "labelModifications": modifications
        }))?;
        let resp = self.send_with_retry(|| {
            self.with_auth(self.agent.post(&url))
                .set("Content-Type", "application/json; charset=UTF-8")
                .send_string(&body)
                .map_err(Box::new)
        })?;
        let parsed: ModifyLabelsResponse = read_json_response(resp)?;
        Ok(DriveLabelInfo {
            labels: parsed.modified_labels,
        })
    }

    /// Exports a Google Workspace document AND fetches Drive v3 `comments.list` to write a
    /// deterministic sidecar file (`.comments.md` or `.comments.json`) alongside the document.
    #[allow(clippy::too_many_arguments)]
    pub fn export_workspace_with_comments(
        &self,
        file_id: &str,
        doc_name: &str,
        workspace_mime_type: &str,
        export_mime_type: Option<&str>,
        dest_path: &Path,
        comment_format: CommentExportFormat,
        comment_opts: &CommentExportOptions,
    ) -> Result<(DownloadedFile, Option<PathBuf>, usize), GDriveError> {
        let doc_dl = self.export_workspace_file_to_path(
            file_id,
            workspace_mime_type,
            export_mime_type,
            dest_path,
        )?;
        let comments = self.list_comments(file_id, comment_opts.include_deleted, None)?;
        if comments.is_empty() {
            return Ok((doc_dl, None, 0));
        }

        let sidecar_rel = comments_sidecar_path(&dest_path.to_string_lossy(), comment_format);
        let sidecar_path = PathBuf::from(sidecar_rel);
        let payload = match comment_format {
            CommentExportFormat::Markdown => {
                render_comments_markdown(doc_name, file_id, &comments, comment_opts)
            }
            CommentExportFormat::Json => render_comments_json(file_id, &comments, comment_opts)?,
        };
        let filtered_count =
            crate::workspace::filter_and_sort_comments(&comments, comment_opts).len();
        if filtered_count == 0 {
            return Ok((doc_dl, None, 0));
        }
        write_bytes_atomically(&sidecar_path, payload.as_bytes())?;
        Ok((doc_dl, Some(sidecar_path), filtered_count))
    }

    /// `DELETE /drive/v3/files/{fileId}?supportsAllDrives=true` — permanently deletes a file to free quota.
    pub fn delete_file_permanent(&self, file_id: &str) -> Result<(), GDriveError> {
        validate_file_id(file_id)?;
        let url = format!(
            "{}/drive/v3/files/{}?supportsAllDrives=true",
            self.config.drive_base_url,
            percent_encode(file_id)
        );
        let _resp = self.send_with_retry(|| {
            self.with_auth(self.agent.delete(&url))
                .call()
                .map_err(Box::new)
        })?;
        Ok(())
    }

    /// `GET /drive/v3/files?q=...` — lists files matching a Drive API v3 `q=` expression (paginated).
    pub fn list_files_with_query(
        &self,
        q: &str,
        page_size: Option<usize>,
    ) -> Result<Vec<DriveFile>, GDriveError> {
        let mut out = Vec::new();
        let mut page_token: Option<String> = None;
        let mut seen_tokens: BTreeSet<String> = BTreeSet::new();

        loop {
            let mut url = format!(
                "{}/drive/v3/files?supportsAllDrives=true&includeItemsFromAllDrives=true&q={}",
                self.config.drive_base_url,
                percent_encode(q)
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
            out.extend(page.files);

            match page.next_page_token {
                Some(tok) if !tok.trim().is_empty() => page_token = Some(tok),
                _ => break,
            }
        }
        Ok(out)
    }

    /// `GET /drive/v3/files?q=trashed%20%3D%20true` — lists all trashed files across My Drive & Shared Drives.
    pub fn list_trashed_files(&self) -> Result<Vec<DriveFile>, GDriveError> {
        self.list_files_with_query("trashed = true", Some(100))
    }

    /// `GET /drive/v3/files/{fileId}/permissions?supportsAllDrives=true` — lists permissions (paginated).
    pub fn list_permissions(
        &self,
        file_id: &str,
        page_size: Option<usize>,
    ) -> Result<Vec<DrivePermission>, GDriveError> {
        validate_file_id(file_id)?;
        let mut out = Vec::new();
        let mut page_token: Option<String> = None;
        let mut seen_tokens: BTreeSet<String> = BTreeSet::new();

        loop {
            let mut url = format!(
                "{}/drive/v3/files/{}/permissions?supportsAllDrives=true&fields=permissions(id,type,role,emailAddress,domain,displayName,allowFileDiscovery),nextPageToken",
                self.config.drive_base_url,
                percent_encode(file_id)
            );
            if let Some(ps) = page_size {
                url.push_str(&format!("&pageSize={}", ps.max(1)));
            }
            if let Some(ref tok) = page_token {
                if !seen_tokens.insert(tok.clone()) {
                    return Err(GDriveError::Protocol(format!(
                        "permissions.list repeated nextPageToken: {tok}"
                    )));
                }
                url.push_str("&pageToken=");
                url.push_str(&percent_encode(tok));
            }

            let resp = self.send_with_retry(|| {
                let req = self.with_auth(self.agent.get(&url));
                req.call().map_err(Box::new)
            })?;
            let page: PermissionsListResponse = read_json_response(resp)?;
            out.extend(page.permissions);

            match page.next_page_token {
                Some(tok) if !tok.trim().is_empty() => page_token = Some(tok),
                _ => break,
            }
        }
        out.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(out)
    }

    /// `POST /drive/v3/files/{fileId}/permissions?supportsAllDrives=true` — grants a Drive v3 permission.
    pub fn grant_permission(
        &self,
        file_id: &str,
        req: &PermissionGrantRequest,
    ) -> Result<DrivePermission, GDriveError> {
        validate_file_id(file_id)?;
        req.validate()?;
        let url = format!(
            "{}/drive/v3/files/{}/permissions?supportsAllDrives=true&fields=id,type,role,emailAddress,domain,displayName,allowFileDiscovery",
            self.config.drive_base_url,
            percent_encode(file_id)
        );
        let body = serde_json::to_string(req)?;
        let resp = self.send_with_retry(|| {
            self.with_auth(self.agent.post(&url))
                .set("Content-Type", "application/json; charset=UTF-8")
                .send_string(&body)
                .map_err(Box::new)
        })?;
        read_json_response(resp)
    }

    /// `DELETE /drive/v3/files/{fileId}/permissions/{permissionId}?supportsAllDrives=true` — revokes a permission.
    pub fn revoke_permission(&self, file_id: &str, permission_id: &str) -> Result<(), GDriveError> {
        validate_file_id(file_id)?;
        if permission_id.trim().is_empty() {
            return Err(GDriveError::InvalidPermission(
                "permissionId cannot be empty".to_string(),
            ));
        }
        let url = format!(
            "{}/drive/v3/files/{}/permissions/{}?supportsAllDrives=true",
            self.config.drive_base_url,
            percent_encode(file_id),
            percent_encode(permission_id)
        );
        let _resp = self.send_with_retry(|| {
            self.with_auth(self.agent.delete(&url))
                .call()
                .map_err(Box::new)
        })?;
        Ok(())
    }

    /// `GET /drive/v3/about?fields=storageQuota,user` — fetches Drive storage quota and user metadata.
    pub fn get_about(&self) -> Result<AboutInfo, GDriveError> {
        let url = format!(
            "{}/drive/v3/about?fields=storageQuota,user",
            self.config.drive_base_url
        );
        let resp = self.send_with_retry(|| {
            let req = self.with_auth(self.agent.get(&url));
            req.call().map_err(Box::new)
        })?;
        read_json_response(resp)
    }

    /// `GET /drive/v3/files/{fileId}/revisions` — lists all historical revisions (full pagination).
    pub fn list_revisions(
        &self,
        file_id: &str,
        page_size: Option<usize>,
    ) -> Result<Vec<DriveRevision>, GDriveError> {
        validate_file_id(file_id)?;
        let mut out = Vec::new();
        let mut page_token: Option<String> = None;
        let mut seen_tokens: BTreeSet<String> = BTreeSet::new();

        loop {
            let mut url = format!(
                "{}/drive/v3/files/{}/revisions?fields=revisions(id,mimeType,modifiedTime,keepForever,md5Checksum,size,originalFilename),nextPageToken",
                self.config.drive_base_url,
                percent_encode(file_id)
            );
            if let Some(ps) = page_size {
                url.push_str(&format!("&pageSize={}", ps.max(1)));
            }
            if let Some(ref tok) = page_token {
                if !seen_tokens.insert(tok.clone()) {
                    return Err(GDriveError::Protocol(format!(
                        "revisions.list repeated nextPageToken: {tok}"
                    )));
                }
                url.push_str("&pageToken=");
                url.push_str(&percent_encode(tok));
            }

            let resp = self.send_with_retry(|| {
                let req = self.with_auth(self.agent.get(&url));
                req.call().map_err(Box::new)
            })?;
            let page: RevisionsListResponse = read_json_response(resp)?;
            out.extend(page.revisions);

            match page.next_page_token {
                Some(tok) if !tok.trim().is_empty() => page_token = Some(tok),
                _ => break,
            }
        }
        Ok(out)
    }

    /// `GET /drive/v3/files/{fileId}/revisions/{revId}` — fetches metadata for a single revision.
    pub fn get_revision_metadata(
        &self,
        file_id: &str,
        revision_id: &str,
    ) -> Result<DriveRevision, GDriveError> {
        validate_file_id(file_id)?;
        validate_file_id(revision_id)?;
        let url = format!(
            "{}/drive/v3/files/{}/revisions/{}?fields=id,mimeType,modifiedTime,keepForever,md5Checksum,size,originalFilename",
            self.config.drive_base_url,
            percent_encode(file_id),
            percent_encode(revision_id)
        );
        let resp = self.send_with_retry(|| {
            let req = self.with_auth(self.agent.get(&url));
            req.call().map_err(Box::new)
        })?;
        read_json_response(resp)
    }

    /// `GET /drive/v3/files/{fileId}/revisions/{revId}?alt=media` — streams a historical revision
    /// payload to `dest_path` atomically with O(1)-RAM MD5 + SHA-256 verification.
    pub fn download_revision_to_path(
        &self,
        file_id: &str,
        revision_id: &str,
        dest_path: &Path,
        expected_md5: Option<&str>,
    ) -> Result<DownloadedFile, GDriveError> {
        validate_file_id(file_id)?;
        validate_file_id(revision_id)?;
        let url = format!(
            "{}/drive/v3/files/{}/revisions/{}?alt=media",
            self.config.drive_base_url,
            percent_encode(file_id),
            percent_encode(revision_id)
        );
        let resp = self.send_with_retry(|| {
            let req = self.with_auth(self.agent.get(&url));
            req.call().map_err(Box::new)
        })?;
        stream_response_to_atomic_file(
            file_id,
            resp,
            dest_path,
            expected_md5,
            None,
            &self.download_bucket,
        )
    }

    /// `PATCH /drive/v3/files/{fileId}/revisions/{revId}` — updates the `keepForever` pin flag.
    pub fn update_revision_keep_forever(
        &self,
        file_id: &str,
        revision_id: &str,
        keep_forever: bool,
    ) -> Result<DriveRevision, GDriveError> {
        validate_file_id(file_id)?;
        validate_file_id(revision_id)?;
        let url = format!(
            "{}/drive/v3/files/{}/revisions/{}",
            self.config.drive_base_url,
            percent_encode(file_id),
            percent_encode(revision_id)
        );
        let body = serde_json::to_string(&serde_json::json!({ "keepForever": keep_forever }))?;
        let resp = self.send_with_retry(|| {
            self.with_auth(self.agent.request("PATCH", &url))
                .set("Content-Type", "application/json; charset=UTF-8")
                .send_string(&body)
                .map_err(Box::new)
        })?;
        read_json_response(resp)
    }

    fn with_auth(&self, req: ureq::Request) -> ureq::Request {
        let token = self.active_access_token.read().ok().and_then(|g| g.clone());
        if let Some(token) = token {
            req.set("Authorization", &format!("Bearer {token}"))
        } else {
            req
        }
    }

    /// Executes an OAuth2 `grant_type=refresh_token` exchange, updates the in-memory Bearer token,
    /// and atomically persists the refreshed token bundle with `0600` permissions if a
    /// `token_store_path` is configured.
    pub fn refresh_access_token(&self) -> Result<OAuthTokenSet, GDriveError> {
        let cfg = {
            let guard = self.oauth_refresh.lock().map_err(|_| GDriveError::Auth {
                status: None,
                message: "oauth refresh state lock poisoned".to_string(),
            })?;
            guard.clone().ok_or_else(|| GDriveError::Auth {
                status: Some(401),
                message: "no OAuth2 refresh configuration available".to_string(),
            })?
        };

        let refresh_token = cfg
            .refresh_token
            .clone()
            .filter(|t| !t.trim().is_empty())
            .ok_or_else(|| GDriveError::Auth {
                status: Some(401),
                message: "OAuth2 refresh_token is missing".to_string(),
            })?;

        let mut form = format!(
            "grant_type=refresh_token&client_id={}&refresh_token={}",
            percent_encode(&cfg.client_id),
            percent_encode(&refresh_token),
        );
        if let Some(ref secret) = cfg.client_secret {
            if !secret.is_empty() {
                form.push_str("&client_secret=");
                form.push_str(&percent_encode(secret));
            }
        }

        let resp = self
            .agent
            .post(&cfg.token_endpoint)
            .set("Content-Type", "application/x-www-form-urlencoded")
            .send_string(&form)
            .map_err(|err| match err {
                ureq::Error::Status(code, r) => {
                    let body = r.into_string().unwrap_or_default();
                    GDriveError::Auth {
                        status: Some(code),
                        message: self.redact_text(&body),
                    }
                }
                ureq::Error::Transport(t) => GDriveError::Auth {
                    status: None,
                    message: self.redact_text(&t.to_string()),
                },
            })?;

        let parsed: OAuthTokenResponse = read_json_response(resp)?;
        if parsed.access_token.trim().is_empty() {
            return Err(GDriveError::Auth {
                status: Some(401),
                message: "OAuth2 token endpoint returned empty access_token".to_string(),
            });
        }

        let expires_at = parsed
            .expires_in
            .map(|secs| now_epoch_secs().saturating_add(secs))
            .unwrap_or(0);
        let next_refresh = parsed.refresh_token.unwrap_or(refresh_token);
        let token_set = OAuthTokenSet {
            access_token: parsed.access_token.clone(),
            refresh_token: Some(next_refresh.clone()),
            token_type: parsed.token_type.unwrap_or_else(|| "Bearer".to_string()),
            expires_at_epoch_secs: expires_at,
            scope: parsed.scope,
            account_id: cfg.account_id.clone(),
        };

        if let Ok(mut guard) = self.active_access_token.write() {
            *guard = Some(token_set.access_token.clone());
        }
        if let Ok(mut guard) = self.oauth_refresh.lock() {
            if let Some(ref mut stored_cfg) = *guard {
                stored_cfg.refresh_token = Some(next_refresh);
            }
        }
        if let Some(ref store_path) = cfg.token_store_path {
            TokenStore::new(store_path).save(&token_set)?;
        }

        self.token_refreshes_performed
            .fetch_add(1, Ordering::SeqCst);
        Ok(token_set)
    }

    /// Executes an HTTP call with:
    /// - Automatic OAuth2 `401 Unauthorized` refresh + transparent retry (once per request)
    /// - Automatic exponential backoff with deterministic jitter on `403 userRateLimitExceeded` /
    ///   `rateLimitExceeded`, `429 Too Many Requests`, and `5xx` transient errors
    /// - Strict zero-secret-leak redaction on all returned error messages
    fn send_with_retry<F>(&self, mut make_call: F) -> Result<ureq::Response, GDriveError>
    where
        F: FnMut() -> Result<ureq::Response, Box<ureq::Error>>,
    {
        let mut attempt = 0usize;
        let mut refreshed_on_401 = false;
        loop {
            match make_call() {
                Ok(resp) => return Ok(resp),
                Err(boxed_err) => match *boxed_err {
                    ureq::Error::Status(code, resp) => {
                        let retry_after_secs = resp
                            .header("Retry-After")
                            .and_then(|v| v.trim().parse::<u64>().ok());
                        let raw_body = resp.into_string().unwrap_or_default();
                        let safe_body = self.redact_text(&raw_body);

                        if code == 401 && !refreshed_on_401 && self.has_oauth_refresh() {
                            refreshed_on_401 = true;
                            self.refresh_access_token()?;
                            continue;
                        }

                        if is_retryable_status(code, &raw_body) {
                            if attempt >= self.config.max_retries {
                                return Err(GDriveError::RateLimited {
                                    status: code,
                                    attempts: attempt + 1,
                                    message: safe_body,
                                });
                            }
                            let delay = compute_backoff_duration_with_jitter(
                                attempt,
                                self.config.initial_backoff_ms,
                                self.config.max_backoff_ms,
                                retry_after_secs,
                                self.config.jitter_seed,
                            );
                            self.retries_performed.fetch_add(1, Ordering::SeqCst);
                            std::thread::sleep(delay);
                            attempt += 1;
                            continue;
                        }

                        if let Some(quota_reason) = classify_quota_exceeded_error(code, &raw_body) {
                            return Err(GDriveError::QuotaExceeded {
                                drive_id: None,
                                reason: quota_reason.to_string(),
                                message: safe_body,
                            });
                        }

                        return Err(GDriveError::Http {
                            status: Some(code),
                            message: safe_body,
                        });
                    }
                    ureq::Error::Transport(err) => {
                        if attempt >= self.config.max_retries {
                            return Err(GDriveError::Http {
                                status: None,
                                message: self.redact_text(&err.to_string()),
                            });
                        }
                        let delay = compute_backoff_duration_with_jitter(
                            attempt,
                            self.config.initial_backoff_ms,
                            self.config.max_backoff_ms,
                            None,
                            self.config.jitter_seed,
                        );
                        self.retries_performed.fetch_add(1, Ordering::SeqCst);
                        std::thread::sleep(delay);
                        attempt += 1;
                    }
                },
            }
        }
    }

    fn has_oauth_refresh(&self) -> bool {
        self.oauth_refresh
            .lock()
            .ok()
            .and_then(|g| g.as_ref().and_then(|c| c.refresh_token.clone()))
            .is_some_and(|t| !t.trim().is_empty())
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

/// Classifies Drive API v3 `403 storageQuotaExceeded` and `403 teamDriveFileLimitExceeded`
/// responses so uploads can pause cleanly without retry loops or misclassifying as read-only.
pub fn classify_quota_exceeded_error(status: u16, body: &str) -> Option<&'static str> {
    if status != 403 {
        return None;
    }
    if body.contains("teamDriveFileLimitExceeded") {
        Some("teamDriveFileLimitExceeded")
    } else if body.contains("storageQuotaExceeded") {
        Some("storageQuotaExceeded")
    } else {
        None
    }
}

/// Returns `true` when an error represents a Drive v3 quota/file-limit exhaustion (`403`).
pub fn is_quota_exceeded_error(err: &GDriveError) -> bool {
    match err {
        GDriveError::QuotaExceeded { .. } => true,
        GDriveError::Http {
            status: Some(403),
            message,
        } => classify_quota_exceeded_error(403, message).is_some(),
        _ => false,
    }
}

/// Returns `true` when an HTTP error represents a non-retryable Drive v3 permission denial (`403`),
/// explicitly excluding rate limits and storage quota errors.
pub fn is_permission_denied_error(err: &GDriveError) -> bool {
    match err {
        GDriveError::PermissionDenied { .. } => true,
        GDriveError::QuotaExceeded { .. } => false,
        GDriveError::Http {
            status: Some(403),
            message,
        } => {
            !is_retryable_status(403, message)
                && classify_quota_exceeded_error(403, message).is_none()
        }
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

/// Parses an HTTP `Content-Range: bytes <start>-<end>/<total>` header into `(start, end, total)`.
pub fn parse_content_range_header(header: &str) -> Result<(u64, u64, u64), GDriveError> {
    let trimmed = header.trim();
    let rest = trimmed.strip_prefix("bytes ").ok_or_else(|| {
        GDriveError::Protocol(format!("malformed Content-Range header: {trimmed:?}"))
    })?;
    let (range_part, total_part) = rest.split_once('/').ok_or_else(|| {
        GDriveError::Protocol(format!("malformed Content-Range header: {trimmed:?}"))
    })?;
    let (start_str, end_str) = range_part.split_once('-').ok_or_else(|| {
        GDriveError::Protocol(format!("malformed Content-Range range span: {trimmed:?}"))
    })?;
    let start = start_str.trim().parse::<u64>().map_err(|_| {
        GDriveError::Protocol(format!("invalid start byte in Content-Range: {trimmed:?}"))
    })?;
    let end = end_str.trim().parse::<u64>().map_err(|_| {
        GDriveError::Protocol(format!("invalid end byte in Content-Range: {trimmed:?}"))
    })?;
    let total = total_part.trim().parse::<u64>().map_err(|_| {
        GDriveError::Protocol(format!("invalid total byte in Content-Range: {trimmed:?}"))
    })?;
    if start > end || end >= total {
        return Err(GDriveError::Protocol(format!(
            "inconsistent Content-Range bounds: {trimmed:?}"
        )));
    }
    Ok((start, end, total))
}

/// Computes `(size, md5_hex)` of a file on disk using streaming O(1)-RAM hashing.
pub fn hash_file_streaming(path: &Path) -> Result<(u64, String), GDriveError> {
    let (total, md5, _) = hash_file_md5_and_sha256(path)?;
    Ok((total, md5))
}

/// Computes `(size, md5_hex, sha256_hex)` of a file on disk in a single O(1)-RAM streaming pass.
pub fn hash_file_md5_and_sha256(path: &Path) -> Result<(u64, String, String), GDriveError> {
    let mut file = File::open(path)?;
    let mut md5 = Md5Hasher::new();
    let mut sha256 = Sha256Hasher::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        if let Some(slice) = buf.get(..n) {
            md5.update(slice);
            sha256.update(slice);
        }
        total = total.saturating_add(n as u64);
    }
    Ok((total, md5.finalize_hex(), sha256.finalize_hex()))
}

fn default_part_path(dest_path: &Path) -> PathBuf {
    let file_name = dest_path
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "download".to_string());
    let part_name = format!(".{file_name}.gdrive.part");
    match dest_path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(part_name),
        _ => PathBuf::from(part_name),
    }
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
    expected_sha256: Option<&str>,
    download_bucket: &TokenBucket,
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
        let mut md5 = Md5Hasher::new();
        let mut sha256 = Sha256Hasher::new();
        let mut buf = [0u8; 64 * 1024];
        let mut bytes_written: u64 = 0;

        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            if let Some(slice) = buf.get(..n) {
                download_bucket.consume(n as u64);
                out.write_all(slice)?;
                md5.update(slice);
                sha256.update(slice);
            }
            bytes_written = bytes_written.saturating_add(n as u64);
        }
        out.sync_all()?;
        drop(out);

        let actual_md5 = md5.finalize_hex();
        let actual_sha256 = sha256.finalize_hex();
        if let Some(expected) = expected_md5 {
            if !actual_md5.eq_ignore_ascii_case(expected) {
                return Err(GDriveError::ChecksumMismatch {
                    file_id: file_id.to_string(),
                    expected: expected.to_string(),
                    actual: actual_md5,
                });
            }
        }
        if let Some(expected_sha) = expected_sha256 {
            if !actual_sha256.eq_ignore_ascii_case(expected_sha) {
                return Err(GDriveError::ChecksumMismatch {
                    file_id: file_id.to_string(),
                    expected: expected_sha.to_string(),
                    actual: actual_sha256,
                });
            }
        }

        fs::rename(&tmp_path, dest_path)?;
        Ok(DownloadedFile {
            path: dest_path.to_path_buf(),
            bytes_written,
            md5_hex: actual_md5,
            sha256_hex: actual_sha256,
            resumed_from_offset: 0,
            restarted_due_to_version_change: false,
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
        let mut md5 = Md5Hasher::new();
        let mut sha256 = Sha256Hasher::new();
        md5.update(bytes);
        sha256.update(bytes);
        Ok(DownloadedFile {
            path: dest_path.to_path_buf(),
            bytes_written: bytes.len() as u64,
            md5_hex: md5.finalize_hex(),
            sha256_hex: sha256.finalize_hex(),
            resumed_from_offset: 0,
            restarted_due_to_version_change: false,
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
