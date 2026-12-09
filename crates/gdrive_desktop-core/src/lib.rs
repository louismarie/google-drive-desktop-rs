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

pub mod checksum;
pub mod error;
pub mod model;
pub mod simulator;
pub mod sync;
pub mod tree;
pub mod workspace;

pub use checksum::{md5_digest, md5_hex};
pub use error::GDriveError;
pub use model::{
    ChangeListPage, DriveChange, DriveFile, DriveItem, SharedDrive, ShortcutDetails, MIME_FOLDER,
    MIME_GOOGLE_DOC, MIME_GOOGLE_DRAWING, MIME_GOOGLE_FORM, MIME_GOOGLE_SHEET, MIME_GOOGLE_SLIDES,
    MIME_OCTET_STREAM, MIME_SHORTCUT,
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
pub use workspace::{
    apply_workspace_extension, build_workspace_placeholder, render_workspace_stub, ExportFormat,
    WorkspaceKind, WorkspacePlaceholder, WorkspacePolicy, WorkspaceStub,
};
