#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)
)]

//! Production-grade Google Drive API v3 ID-addressed sync engine.
//!
//! Core guarantees:
//! - `#![forbid(unsafe_code)]` and zero panics in library code.
//! - Deterministic `BTreeMap`/`BTreeSet` outputs across re-scans and platforms.
//! - Bijective local-path uniqueness via deterministic sibling disambiguation and OS-safe escaping.
//! - Google Workspace virtual file placeholder & configurable export MIME policy.
//! - Shared Drive isolation, shortcut graph resolution, and cycle breaking.
//! - Three-way sync engine with zero silent data loss and crash-safe multi-client simulator.
//! - Persistent SQLite WAL sync database + live Google Drive API v3 HTTP client with `308`
//!   resumable uploads, streaming MD5 verification, and automatic rate-limit backoff.

pub mod checksum;
pub mod db;
pub mod error;
pub mod http_drive;
pub mod live_sync;
pub mod model;
pub mod security;
pub mod simulator;
pub mod sync;
pub mod tree;
pub mod watch;
pub mod workspace;

pub use checksum::{md5_digest, md5_hex, Md5Hasher};
pub use db::{
    drive_token_key, AuditLogEntry, DbItemRecord, ResumableUploadSession, SyncDb,
    MY_DRIVE_TOKEN_KEY,
};
pub use error::GDriveError;
pub use http_drive::{
    compute_backoff_duration, hash_file_streaming, is_expired_page_token_error,
    is_permission_denied_error, is_retryable_status, parse_range_next_offset, percent_encode,
    write_bytes_atomically, ChangesFetchResult, DownloadedFile, DriveHttpClient, DriveHttpConfig,
    FileMetadataPatch, ResumableStatus, UploadInitRequest,
};
pub use live_sync::{DiskSyncClient, LiveSyncReport, LOCAL_COPIES_DIR_NAME, TRASH_DIR_NAME};
pub use model::{
    can_add_child_in_parent, effective_capabilities, ChangeListPage, DriveChange, DriveFile,
    DriveItem, FileCapabilities, SharedDrive, SharedDriveRole, ShortcutDetails, MIME_FOLDER,
    MIME_GOOGLE_DOC, MIME_GOOGLE_DRAWING, MIME_GOOGLE_FORM, MIME_GOOGLE_SHEET, MIME_GOOGLE_SLIDES,
    MIME_OCTET_STREAM, MIME_SHORTCUT,
};
pub use security::{
    confine_relative_path, is_internal_or_transient_entry, is_safe_relative_posix_path,
    is_transient_editor_filename, is_windows_reserved_device_name, safe_walk_disk_entries,
    DiskScanEntries,
};
pub use simulator::{
    ConvergenceReport, MockDriveServer, SimClient, SimOp, SyncRoundResult, SyncSimulator,
};
pub use sync::{
    conflict_copy_name, disambiguate_local_names, plan_drive_sync, plan_resumable_upload,
    plan_sync_v3, ConflictReason, SyncAction, SyncPlan, SyncPlanConfig, SyncSnapshot, UploadChunk,
    DEFAULT_CHUNK_SIZE, MIN_CHUNK_GRANULARITY,
};
pub use tree::{
    disambiguate_with_id, sanitize_filename, split_stem_ext, BrokenShortcutReason,
    ChangeApplySummary, DriveTree, MaterializedEntry, MaterializedTree, RootMode,
    ShortcutResolution, TreeConfig,
};
pub use watch::{
    CoalescedBatch, CoalescedOp, CoalescerConfig, EventCoalescer, FsEvent, FsEventKind,
    WatchConfig, WatchDaemon, WatchDaemonReport,
};
pub use workspace::{
    apply_workspace_extension, build_workspace_placeholder, render_workspace_stub, ExportFormat,
    WorkspaceKind, WorkspacePlaceholder, WorkspacePolicy, WorkspaceStub,
};
