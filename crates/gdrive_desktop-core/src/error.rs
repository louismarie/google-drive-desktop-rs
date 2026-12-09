use thiserror::Error;

/// Typed error surface for `gdrive_desktop-core`.
#[derive(Debug, Error)]
pub enum GDriveError {
    #[error("invalid or empty fileId: {0:?}")]
    InvalidFileId(String),

    #[error("invalid or empty change page token")]
    InvalidChangeToken,

    #[error(
        "invalid resumable upload chunk size {0}: must be a positive multiple of 262144 bytes"
    )]
    InvalidChunkSize(u64),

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

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
