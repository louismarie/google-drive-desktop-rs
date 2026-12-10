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
//! - Stream Files LRU cache budget, on-demand hydration, offline pinning, and dirty-file protection.
//! - Bidirectional Google Workspace export matrix + `.gdoc`/`.gsheet`/`.gslides` stub round-trip.
//! - Shared Drive isolation, shortcut graph resolution, and cycle breaking.
//! - Three-way sync engine with zero silent data loss and crash-safe multi-client simulator.
//! - Persistent SQLite WAL sync database + live Google Drive API v3 HTTP client with `308`
//!   resumable uploads, HTTP `Range` resumable `.part` downloads, streaming MD5 + SHA-256
//!   verification, token-bucket throttling, bounded concurrency pool, OAuth2 `401` refresh with
//!   `0600` token storage, zero-secret-leak redaction, and deterministic-jitter rate-limit backoff.

pub mod audit_log;
pub mod auth;
pub mod cache;
pub mod cas;
pub mod cdc;
pub mod checksum;
pub mod conflict_merge;
pub mod convergence;
pub mod crypt;
pub mod db;
pub mod error;
pub mod forensics;
pub mod http_drive;
pub mod ignore;
pub mod lan_sync;
pub mod live_sync;
pub mod metrics;
pub mod migrate_mode;
pub mod model;
pub mod multi_account;
pub mod observability;
pub mod query;
pub mod scrub;
pub mod security;
pub mod shared_drive_acl;
pub mod simulator;
pub mod sync;
pub mod throttle;
pub mod transfer;
pub mod tree;
pub mod unicode_norm;
mod unicode_tables;
pub mod vfs;
pub mod watch;
pub mod workspace;

pub use audit_log::{
    compute_audit_entry_hash, export_audit_entries, format_utc_iso8601,
    is_rendered_csv_cell_formula_safe, needs_csv_formula_neutralization, parse_utc_iso8601,
    sanitize_csv_formula_cell, verify_audit_chain_entries, verify_raw_audit_rows, AuditAction,
    AuditChainAnchor, AuditChainVerificationReport, AuditChainViolation, AuditExportFormat,
    AuditQueryFilter, ComplianceAuditEntry, ComplianceAuditInput, ComplianceAuditLog,
    RawComplianceAuditRow, AUDIT_GENESIS_PREV_HASH, COMPLIANCE_AUDIT_SCHEMA_SQL,
};
pub use auth::{
    now_epoch_secs, redact_auth_patterns, redact_secrets, OAuthRefreshConfig, OAuthTokenSet,
    TokenStore, REDACTED_SECRET,
};
pub use cache::{
    parse_cloud_stub, plan_lru_eviction, render_cloud_stub, CacheEvictionReport, CloudStubMarker,
    HydrationReport,
};
pub use cas::{
    CasAttachResult, CasBlobEntry, CasFileBinding, CasGcReport, CasKey, CasStats, CasStore,
};
pub use cdc::{
    fastcdc_chunk_bytes, fastcdc_chunk_reader, fastcdc_compare_chunks, fastcdc_cut_boundaries,
    fastcdc_next_cut, is_valid_sha256_hex, CdcChunkEntry, CdcChunkManifest, CdcChunkSpan,
    CdcChunkStore, CdcDeltaReport, CdcGcReport, CdcPutReport, CdcStoreStats, FastCdcConfig,
    DEFAULT_CDC_AVG_SIZE, DEFAULT_CDC_MAX_SIZE, DEFAULT_CDC_MIN_SIZE,
    DEFAULT_CDC_NORMALIZATION_LEVEL, MIN_CDC_CHUNK_SIZE,
};
pub use checksum::{md5_digest, md5_hex, sha256_digest, sha256_hex, Md5Hasher, Sha256Hasher};
pub use conflict_merge::{
    merge_csv_3way, merge_json_3way, merge_text_3way, semantic_merge_3way, ConflictFallbackPolicy,
    CsvMergeConfig, MergeFormat, MergeOutcome, SemanticConflict, SemanticMergeConfig,
    SemanticMergeResult,
};
pub use convergence::{
    default_five_device_profiles, generate_chaos_schedule, run_seeded_five_device_chaos,
    ChaosDevice, ChaosDriveServer, ChaosLocalFile, ChaosOp, ChaosPreservedCopy, ChaosRemoteFile,
    ChaosScheduleConfig, ConvergedFileFingerprint, DeterministicRng, DeviceConvergenceSummary,
    DeviceOs, DeviceProfile, LinearizabilitySummary, LinearizableCommit, MultiDeviceChaosHarness,
    MultiDeviceConvergenceReport, DEFAULT_CHAOS_BASE_EPOCH_SECS,
};
pub use crypt::{
    aead_chacha20_poly1305_open, aead_chacha20_poly1305_seal, base32_decode_nopad,
    base32_encode_nopad, chacha20_block, chacha20_xor_in_place, constant_time_eq, hex_decode,
    hex_encode, hkdf_sha256_expand_32, hkdf_sha256_extract, hmac_sha256, inspect_encrypted_header,
    pbkdf2_hmac_sha256, poly1305_mac, vault_init, vault_verify, verify_zero_knowledge_no_leak,
    DecryptedLocalObject, EncryptedDriveObject, EncryptedFolderOverlay, EncryptedStreamHeader,
    EncryptedVault, FilenameEncoding, StreamCryptoStats, VaultChunkingMode, VaultInitOptions,
    VaultInitReport, VaultManifest, VaultVerifiedFile, VaultVerifyReport, AEAD_TAG_LEN,
    DEFAULT_VAULT_CHUNK_SIZE, DEFAULT_VAULT_KDF_ITERATIONS, ENCRYPTED_NAME_PREFIX,
    MAX_VAULT_CHUNK_SIZE, MIN_VAULT_CHUNK_SIZE, MIN_VAULT_KDF_ITERATIONS, VAULT_HEADER_LEN,
    VAULT_MANIFEST_FILENAME, VAULT_STREAM_MAGIC, VAULT_STREAM_VERSION,
};
pub use db::{
    drive_token_key, AuditLogEntry, CacheUsageSummary, ConflictRecord, DbItemRecord,
    ModeMigrationJournal, QuotaPauseRecord, ResumableDownloadSession, ResumableUploadSession,
    SyncDb, MY_DRIVE_TOKEN_KEY,
};
pub use error::GDriveError;
pub use forensics::{
    analyze_fastcdc_near_duplicates, analyze_storage_forensics,
    analyze_storage_forensics_with_manifests, bulk_seed_items_for_forensics, is_conflict_copy_name,
    render_forensics_summary_text, render_reclaim_plan_csv, DuplicateFileMember,
    ExactDuplicateCluster, FolderSizeEntry, ForensicsOptions, LargestFileEntry,
    NearDuplicateCluster, NearDuplicateMember, OrphanConflictEntry, OrphanConflictReason,
    ReclaimAction, ReclaimActionKind, ReclaimPlan, StaleFileEntry, StorageForensicsReport,
    DEFAULT_FORENSICS_TOP_N, DEFAULT_MAX_RECLAIM_ACTIONS, DEFAULT_NEAR_DUP_MIN_OVERLAP_BPS,
};
pub use http_drive::{
    classify_quota_exceeded_error, compute_backoff_duration, hash_file_md5_and_sha256,
    hash_file_streaming, is_expired_page_token_error, is_permission_denied_error,
    is_quota_exceeded_error, is_retryable_status, parse_content_range_header,
    parse_range_next_offset, percent_encode, write_bytes_atomically, ChangesFetchResult,
    DownloadResumeRequest, DownloadedFile, DriveHttpClient, DriveHttpConfig, FileMetadataPatch,
    ResumableStatus, UploadInitRequest,
};
pub use ignore::{
    glob_match_segment, glob_match_segments, parse_size_limit, IgnoreDecision, IgnoreMatcher,
    IgnoreReason, IgnoreRule, GDRIVEIGNORE_FILENAME,
};
pub use lan_sync::{
    compute_client_response_mac, compute_server_challenge_mac, derive_workspace_auth_key,
    encode_lan_frame, generate_lan_nonce, index_file_for_lan_serve, read_lan_frame,
    resolve_lan_cas_dir, write_lan_frame, LanAuditedPullResult, LanChunkPullReport, LanFrameType,
    LanPeerConfig, LanPullAuditContext, LanPullReport, LanServerStats, LanSyncClient,
    LanSyncServer, LanSyncServerHandle, DEFAULT_LAN_PORT, DEFAULT_LAN_TIMEOUT_SECS, LAN_NONCE_LEN,
    LAN_PROTOCOL_MAGIC, LAN_PROTOCOL_VERSION, MAX_LAN_FRAME_LEN, MAX_LAN_WANT_DIGESTS,
};
pub use live_sync::{
    ConflictResolutionReport, DiskSyncClient, LiveSyncReport, RevisionRestoreReport,
    TrashRestoreReport, LOCAL_COPIES_DIR_NAME, TRASH_DIR_NAME,
};
pub use metrics::{
    collect_sync_telemetry, compute_cas_dedup_ratio, render_full_prometheus_metrics,
    render_sync_prometheus_metrics, validate_prometheus_text_format, PrometheusMetricsExporter,
    SyncMetricsRegistry, SyncTelemetryState,
};
pub use migrate_mode::{
    migrate_sync_mode, path_matches_any_pin, MigrateModeOptions, ModeMigrationReport, CAS_DIR_NAME,
};
pub use model::{
    can_add_child_in_parent, diff_properties, effective_capabilities, validate_drive_properties,
    AboutInfo, AboutUser, ChangeListPage, CommentAuthor, ConflictResolutionStrategy, DriveChange,
    DriveComment, DriveFile, DriveItem, DriveLabel, DriveLabelField, DriveLabelInfo,
    DrivePermission, DriveReply, DriveRevision, FileCapabilities, FileResidency, LabelModification,
    PermissionGrantRequest, PermissionRole, PermissionType, QuotedFileContent, SharedDrive,
    SharedDriveRole, ShortcutDetails, StorageQuota, SyncMode, MAX_DRIVE_APP_PROPERTIES,
    MAX_DRIVE_PROPERTY_BYTES, MAX_DRIVE_PUBLIC_PROPERTIES, MAX_DRIVE_TOTAL_PROPERTIES, MIME_FOLDER,
    MIME_GOOGLE_DOC, MIME_GOOGLE_DRAWING, MIME_GOOGLE_FORM, MIME_GOOGLE_SHEET, MIME_GOOGLE_SLIDES,
    MIME_OCTET_STREAM, MIME_SHORTCUT,
};
pub use multi_account::{
    collect_all_accounts_status, is_valid_account_id, load_accounts_toml, parse_accounts_toml,
    render_accounts_toml, sync_all_accounts, validate_multi_account_isolation, AccountConfig,
    AccountKind, AccountStatusEntry, AccountSyncOutcome, MultiAccountConfig,
    MultiAccountStatusReport, MultiAccountSyncReport, OrchestratorConfig, ResolvedAccountPaths,
    StatusAllOptions, SyncAllOptions,
};
pub use observability::{
    collect_sync_status, escape_prometheus_label, render_prometheus_metrics, run_doctor,
    BrokenShortcutFinding, DoctorCheck, DoctorReport, DriveScopeStatus, DuplicateNameGroup,
    MetricsCounters, MetricsHttpServer, SharedDriveStatus, ShortcutCycleFinding, SyncStatusReport,
};
pub use query::{
    compile_query_to_sql, escape_like_pattern, eval_query_on_file, eval_query_on_record,
    parse_and_compile_query, parse_drive_query, CollectionField, CompareOp, CompiledSqlQuery,
    MapField, QueryExpr, QueryValue, ScalarField, SqlParam, MAX_QUERY_DEPTH, MAX_QUERY_LEN,
    MAX_QUERY_TOKENS,
};
pub use scrub::{run_scrub, ScrubDefectKind, ScrubFinding, ScrubOptions, ScrubReport};
pub use security::{
    confine_relative_path, is_internal_or_transient_entry, is_safe_relative_posix_path,
    is_transient_editor_filename, is_windows_reserved_device_name, safe_walk_disk_entries,
    DiskScanEntries,
};
pub use shared_drive_acl::{
    apply_readonly_preservation_on_disk, capability_allows_op, infer_role_from_capabilities,
    intersect_capabilities, readonly_preserved_copy_rel_path, resolve_item_acl, AclGuardDecision,
    AclSuppressionTracker, PermissionDeniedReadOnly, ResolvedItemAcl, SharedDriveAclGuard,
    SharedDriveOperation, SuppressedAclEntry, WorkspaceSharedDriveRole,
};
pub use simulator::{
    ConvergenceReport, MockDriveServer, SimClient, SimOp, SyncRoundResult, SyncSimulator,
};
pub use sync::{
    conflict_copy_name, disambiguate_local_names, evaluate_mass_delete_breaker, plan_drive_sync,
    plan_resumable_upload, plan_sync_v3, ConflictReason, MassDeleteBreakerReport, SyncAction,
    SyncPlan, SyncPlanConfig, SyncSnapshot, UploadChunk, DEFAULT_CHUNK_SIZE, MIN_CHUNK_GRANULARITY,
};
pub use throttle::{
    format_hhmm, parse_hhmm, utc_epoch_to_local_weekday_minute, EffectiveBandwidthLimits,
    PersistedThrottleState, ScheduleWindow, ScheduledThrottler, ThrottleDecision,
    ThrottlePauseState, ThrottleScheduleConfig, ThrottleStatusSnapshot, TransferDirection, Weekday,
    DEFAULT_THROTTLE_BURST_MS, MIN_THROTTLE_BURST_BYTES, MIN_THROTTLE_BURST_MS,
};
pub use transfer::{
    compute_backoff_duration_with_jitter, BoundedTransferPool, PoolExecutionReport, TokenBucket,
};
pub use tree::{
    disambiguate_with_id, sanitize_filename, split_stem_ext, BrokenShortcutReason,
    ChangeApplySummary, CrossDriveShortcutInfo, CrossDriveShortcutResolution, DriveTree,
    MaterializedEntry, MaterializedTree, RootMode, ShortcutResolution, TreeConfig,
};
pub use unicode_norm::{
    canonical_collision_key, canonical_combining_class, detect_normalization_form, is_nfc, is_nfd,
    to_nfc, to_nfd, unicode_canonical_eq, UnicodeCollisionRecord, UnicodeNormalizationForm,
};
pub use vfs::{
    DriveVfs, VfsAttr, VfsConfig, VfsDirEntry, VfsErrno, VfsError, VfsFlushReport,
    VfsHydrationMode, VfsNodeKind, VfsOpenFlags, VfsStats, ROOT_INODE,
};
pub use watch::{
    CoalescedBatch, CoalescedOp, CoalescerConfig, EventCoalescer, FsEvent, FsEventKind,
    WatchConfig, WatchDaemon, WatchDaemonReport,
};
pub use workspace::{
    apply_workspace_extension, build_workspace_placeholder, comments_sidecar_path,
    export_format_for_extension, filter_and_sort_comments, is_supported_export_mime,
    parse_workspace_stub, render_comments_json, render_comments_markdown, render_workspace_stub,
    render_workspace_stub_with_meta, resolve_upload_conversion, supported_export_formats,
    workspace_kind_from_stub_extension, CommentExportFormat, CommentExportOptions,
    CommentsExportBundle, ExportFormat, ExportFormatSpec, UploadConversionHint, WorkspaceKind,
    WorkspacePlaceholder, WorkspacePolicy, WorkspaceStub,
};
