use thiserror::Error;

/// Typed error surface for `gdrive_desktop-core`.
#[derive(Debug, Error)]
pub enum GDriveError {
    #[error("invalid or empty fileId: {0:?}")]
    InvalidFileId(String),

    #[error("invalid or empty change page token")]
    InvalidChangeToken,

    #[error(
        "change page token expired or invalid (status={status}, drive={drive_id:?}): {message}"
    )]
    PageTokenExpired {
        drive_id: Option<String>,
        status: u16,
        message: String,
    },

    #[error("permission denied for {operation} on fileId {file_id}: {message}")]
    PermissionDenied {
        file_id: String,
        operation: String,
        message: String,
    },

    #[error(
        "storage quota or drive limit exceeded (drive={drive_id:?}, reason={reason}): {message}"
    )]
    QuotaExceeded {
        drive_id: Option<String>,
        reason: String,
        message: String,
    },

    #[error("path traversal or unsafe path rejected: {path:?}")]
    PathTraversal { path: String },

    #[error("filesystem watcher error: {0}")]
    Watch(String),

    #[error(
        "invalid resumable upload chunk size {0}: must be a positive multiple of 262144 bytes"
    )]
    InvalidChunkSize(u64),

    #[error("invalid configuration: {0}")]
    InvalidConfig(String),

    #[error("checksum mismatch for fileId {file_id}: expected {expected}, got {actual}")]
    ChecksumMismatch {
        file_id: String,
        expected: String,
        actual: String,
    },

    #[error("simulation failed to converge after {rounds} rounds")]
    ConvergenceFailed { rounds: usize },

    #[error("client {0} not found in simulation")]
    UnknownClient(String),

    #[error("SQLite database error: {0}")]
    Database(#[from] rusqlite::Error),

    #[error("HTTP error (status={status:?}): {message}")]
    Http {
        status: Option<u16>,
        message: String,
    },

    #[error("HTTP rate limit / transient error persisted after {attempts} attempts (status={status}): {message}")]
    RateLimited {
        status: u16,
        attempts: usize,
        message: String,
    },

    #[error("Drive API v3 protocol error: {0}")]
    Protocol(String),

    #[error("simulated mid-upload crash after {chunks_uploaded} chunk(s)")]
    SimulatedCrash { chunks_uploaded: usize },

    #[error("simulated mid-download crash after {bytes_downloaded} byte(s)")]
    SimulatedDownloadCrash { bytes_downloaded: u64 },

    #[error("simulated mid-migration crash after {files_migrated} file(s)")]
    SimulatedMigrationCrash { files_migrated: usize },

    #[error("authentication error (status={status:?}): {message}")]
    Auth {
        status: Option<u16>,
        message: String,
    },

    #[error("item not found: {0}")]
    NotFound(String),

    #[error("invalid Drive v3 query expression: {0}")]
    InvalidQuery(String),

    #[error("invalid Drive v3 permission request: {0}")]
    InvalidPermission(String),

    #[error("cryptographic vault error: {0}")]
    Crypto(String),

    #[error("bandwidth throttler paused: {0}")]
    TransferPaused(String),

    #[error("LAN peer sync error: {0}")]
    LanSync(String),

    #[error("compliance audit chain integrity error: {0}")]
    AuditChain(String),

    #[error(
        "mass-delete safety circuit breaker tripped: {total_deletes}/{baseline_active} ({delete_percent_x100} bps) exceeds --max-delete-percent {max_delete_percent}% (pass --allow-mass-delete to confirm)"
    )]
    MassDeleteCircuitBreaker {
        max_delete_percent: u8,
        baseline_active: usize,
        trash_local_count: usize,
        trash_remote_count: usize,
        total_deletes: usize,
        delete_percent_x100: u64,
    },

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
