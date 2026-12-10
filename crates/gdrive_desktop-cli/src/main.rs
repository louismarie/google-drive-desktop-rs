#![forbid(unsafe_code)]

use clap::{Parser, Subcommand, ValueEnum};
use gdrive_desktop_core::{
    analyze_storage_forensics, collect_all_accounts_status, collect_sync_status,
    collect_sync_telemetry, load_accounts_toml, md5_hex, migrate_sync_mode, parse_utc_iso8601,
    plan_sync_v3, render_forensics_summary_text, render_full_prometheus_metrics,
    render_reclaim_plan_csv, resolve_lan_cas_dir, run_doctor, run_scrub, safe_walk_disk_entries,
    semantic_merge_3way, sync_all_accounts, vault_init, vault_verify, AuditAction,
    AuditChainAnchor, AuditExportFormat, AuditQueryFilter, CasStore, CdcChunkStore, ChangeListPage,
    ComplianceAuditLog, ConflictFallbackPolicy, ConflictResolutionStrategy, CsvMergeConfig,
    DiskSyncClient, DriveFile, DriveHttpClient, DriveHttpConfig, DriveTree, FastCdcConfig,
    FilenameEncoding, ForensicsOptions, LanPeerConfig, LanPullAuditContext, LanSyncClient,
    LanSyncServer, MaterializedTree, MergeFormat, MergeOutcome, MetricsCounters, MetricsHttpServer,
    MigrateModeOptions, PermissionGrantRequest, PermissionRole, PermissionType, RootMode,
    ScheduledThrottler, ScrubOptions, SemanticMergeConfig, SharedDrive, ShortcutResolution,
    StatusAllOptions, SyncAction, SyncAllOptions, SyncDb, SyncMode, SyncPlan, SyncPlanConfig,
    SyncSnapshot, ThrottleScheduleConfig, TransferDirection, TreeConfig, VaultChunkingMode,
    VaultInitOptions, WatchConfig, WatchDaemon, WorkspacePolicy, CAS_DIR_NAME,
    DEFAULT_FORENSICS_TOP_N, DEFAULT_LAN_TIMEOUT_SECS, DEFAULT_MAX_RECLAIM_ACTIONS,
    DEFAULT_VAULT_CHUNK_SIZE, DEFAULT_VAULT_KDF_ITERATIONS, MIME_OCTET_STREAM,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

const STATE_FILE: &str = ".gdrive-state.json";
const REMOTE_META_FILE: &str = ".gdrive-remote-meta.json";
const TRASH_DIR: &str = ".gdrive-trash";

#[derive(Debug, Parser)]
#[command(
    name = "google-drive-desktop-rs",
    version,
    about = "Low-RAM native Rust Google Drive desktop sync engine built around Drive API v3 changes and a verified state machine."
)]
struct Cli {
    /// Print target upstream compatibility info
    #[arg(long)]
    info: bool,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Compute a deterministic three-way Drive v3 sync plan from a state JSON file
    Plan {
        /// Path to sync state JSON (`baseline`, `local`, `remote`, optional `shared_drives`)
        #[arg(long)]
        state: PathBuf,
        /// Optional mass-delete safety circuit breaker threshold (`0..=100` percent)
        #[arg(long)]
        max_delete_percent: Option<u8>,
        /// Explicitly confirm mass deletions exceeding `--max-delete-percent`
        #[arg(long)]
        allow_mass_delete: bool,
        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },
    /// Materialize and display the disambiguated virtual filesystem tree from Drive v3 changes
    Tree {
        /// Path to changes JSON (single page, array of pages, or bundle with shared_drives)
        #[arg(long)]
        changes: PathBuf,
        /// Export Google Workspace files as Office/PDF extensions instead of .gdoc/.gsheet stubs
        #[arg(long)]
        export_office: bool,
        /// Treat ASCII case-equivalent sibling names as collisions (macOS/Windows mode)
        #[arg(long)]
        case_insensitive: bool,
        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },
    /// Synchronize a local directory against a mock directory OR a live Drive v3 HTTP endpoint
    Sync {
        /// Local sync root directory
        #[arg(long)]
        local: PathBuf,
        /// Mock remote directory representing Drive storage (offline directory mode)
        #[arg(long, conflicts_with = "drive_url")]
        mock_remote: Option<PathBuf>,
        /// Live Google Drive API v3 base URL (e.g. https://www.googleapis.com or http://127.0.0.1:PORT)
        #[arg(long, conflicts_with = "mock_remote")]
        drive_url: Option<String>,
        /// SQLite WAL sync database path (defaults to `<local>/.gdrive-sync.db` in live HTTP mode)
        #[arg(long)]
        db: Option<PathBuf>,
        /// Optional OAuth2 Bearer access token for live HTTP mode
        #[arg(long)]
        bearer_token: Option<String>,
        /// Export Google Workspace files as Office/PDF extensions instead of .gdoc/.gsheet stubs
        #[arg(long)]
        export_office: bool,
        /// Use Stream Files mode (materialize lightweight CloudStub placeholders and hydrate on demand)
        #[arg(long)]
        stream_files: bool,
        /// Optional token-bucket upload bandwidth cap in bytes/sec
        #[arg(long)]
        max_upload_bps: Option<u64>,
        /// Optional token-bucket download bandwidth cap in bytes/sec
        #[arg(long)]
        max_download_bps: Option<u64>,
        /// Maximum concurrent transfers in the bounded worker pool
        #[arg(long, default_value_t = 4)]
        max_concurrent_transfers: usize,
        /// Safety circuit breaker: halt destructive deletions exceeding this percent (`0..=100`) of active baseline items
        #[arg(long)]
        max_delete_percent: Option<u8>,
        /// Explicitly confirm destructive deletions exceeding `--max-delete-percent`
        #[arg(long)]
        allow_mass_delete: bool,
        /// Automatically merge concurrent JSON/CSV/Markdown edits against common base revision before emitting .conflict copies
        #[arg(long)]
        auto_merge_conflicts: bool,
        /// Plan actions without modifying files on disk (mock-remote mode)
        #[arg(long)]
        dry_run: bool,
        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },
    /// Hydrate a Stream Files cloud stub by fileId or local relative path with MD5 + SHA-256 verification
    Hydrate {
        /// Drive fileId or local relative path to hydrate
        target: String,
        /// Local sync root directory
        #[arg(long)]
        local: PathBuf,
        /// Live Google Drive API v3 base URL
        #[arg(long)]
        drive_url: String,
        /// SQLite WAL sync database path (defaults to `<local>/.gdrive-sync.db`)
        #[arg(long)]
        db: Option<PathBuf>,
        /// Optional OAuth2 Bearer access token
        #[arg(long)]
        bearer_token: Option<String>,
        /// Also pin the hydrated file offline so LRU cache eviction never dehydrates it
        #[arg(long)]
        pin: bool,
        /// Optional token-bucket download bandwidth cap in bytes/sec
        #[arg(long)]
        max_download_bps: Option<u64>,
        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },
    /// Evict oldest-LRU clean cached files back to cloud stubs while strictly protecting PinnedOffline and dirty files
    EvictCache {
        /// Local sync root directory
        #[arg(long)]
        local: PathBuf,
        /// SQLite WAL sync database path (defaults to `<local>/.gdrive-sync.db`)
        #[arg(long)]
        db: Option<PathBuf>,
        /// Maximum resident cache budget in bytes
        #[arg(long)]
        limit_bytes: u64,
        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },
    /// Run a continuous filesystem watch + remote poll sync daemon against Drive API v3
    Watch {
        /// Local sync root directory to watch recursively
        #[arg(long)]
        local: PathBuf,
        /// Live Google Drive API v3 base URL (e.g. https://www.googleapis.com or http://127.0.0.1:PORT)
        #[arg(long)]
        drive_url: String,
        /// SQLite WAL sync database path (defaults to `<local>/.gdrive-sync.db`)
        #[arg(long)]
        db: Option<PathBuf>,
        /// Optional OAuth2 Bearer access token
        #[arg(long)]
        bearer_token: Option<String>,
        /// Export Google Workspace files as Office/PDF extensions instead of .gdoc/.gsheet stubs
        #[arg(long)]
        export_office: bool,
        /// Use Stream Files mode (lightweight cloud stubs + on-demand hydration)
        #[arg(long)]
        stream_files: bool,
        /// Optional token-bucket upload bandwidth cap in bytes/sec
        #[arg(long)]
        max_upload_bps: Option<u64>,
        /// Optional token-bucket download bandwidth cap in bytes/sec
        #[arg(long)]
        max_download_bps: Option<u64>,
        /// Burst debounce delay in milliseconds before syncing local edits
        #[arg(long, default_value_t = 200)]
        debounce_ms: u64,
        /// Maximum batch wait in milliseconds under continuous local writes
        #[arg(long, default_value_t = 1500)]
        max_batch_wait_ms: u64,
        /// Remote Drive changes.list poll interval in milliseconds
        #[arg(long, default_value_t = 5000)]
        poll_interval_ms: u64,
        /// Force deterministic PollWatcher fallback instead of OS native watcher
        #[arg(long)]
        poll_fallback: bool,
        /// Optional maximum number of sync cycles before graceful shutdown
        #[arg(long)]
        max_cycles: Option<usize>,
        /// Optional maximum runtime in milliseconds before graceful shutdown
        #[arg(long)]
        max_duration_ms: Option<u64>,
        /// Safety circuit breaker: halt destructive deletions exceeding this percent (`0..=100`)
        #[arg(long)]
        max_delete_percent: Option<u8>,
        /// Explicitly confirm destructive deletions exceeding `--max-delete-percent`
        #[arg(long)]
        allow_mass_delete: bool,
        /// Emit machine-readable JSON summary report on exit
        #[arg(long)]
        json: bool,
    },
    /// List sync conflicts recorded in SQLite WAL
    Conflicts {
        /// Local sync root directory
        #[arg(long)]
        local: PathBuf,
        /// SQLite WAL sync database path (defaults to `<local>/.gdrive-sync.db`)
        #[arg(long)]
        db: Option<PathBuf>,
        /// Include already-resolved historical conflicts
        #[arg(long)]
        include_resolved: bool,
        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },
    /// Resolve a tracked sync conflict cleanly across SQLite WAL, disk, and Drive v3
    Resolve {
        /// Conflict ID, Drive fileId, or local relative path
        target: String,
        /// Conflict resolution strategy (`keep-local`, `keep-remote`, or `keep-both`)
        #[arg(long, value_enum)]
        strategy: CliResolveStrategy,
        /// Local sync root directory
        #[arg(long)]
        local: PathBuf,
        /// Live Google Drive API v3 base URL
        #[arg(long)]
        drive_url: String,
        /// SQLite WAL sync database path (defaults to `<local>/.gdrive-sync.db`)
        #[arg(long)]
        db: Option<PathBuf>,
        /// Optional OAuth2 Bearer access token
        #[arg(long)]
        bearer_token: Option<String>,
        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },
    /// Inspect Drive v3 revision history, toggle keepForever, and perform point-in-time restores
    Revisions {
        #[command(subcommand)]
        action: RevisionsCommand,
    },
    /// Query Drive API v3 `about` storageQuota and account metadata
    About {
        /// Live Google Drive API v3 base URL
        #[arg(long)]
        drive_url: String,
        /// Optional OAuth2 Bearer access token
        #[arg(long)]
        bearer_token: Option<String>,
        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },
    /// Display production sync status (single account via `--local` OR unified multi-account via `--all --config`)
    Status {
        /// Local sync root directory (required unless `--all` is passed)
        #[arg(long)]
        local: Option<PathBuf>,
        /// SQLite WAL sync database path (defaults to `<local>/.gdrive-sync.db`)
        #[arg(long)]
        db: Option<PathBuf>,
        /// Optional live Google Drive API v3 base URL to refresh storageQuota
        #[arg(long)]
        drive_url: Option<String>,
        /// Optional OAuth2 Bearer access token
        #[arg(long)]
        bearer_token: Option<String>,
        /// Query unified status across ALL accounts configured in `--config <accounts.toml>`
        #[arg(long)]
        all: bool,
        /// Path to multi-account TOML config (`accounts.toml`) used with `--all`
        #[arg(long)]
        config: Option<PathBuf>,
        /// Refresh live `about` storageQuota for each account when using `--all`
        #[arg(long)]
        refresh_quota: bool,
        /// Optional filter for specific account IDs when using `--all`
        #[arg(long = "account")]
        accounts: Vec<String>,
        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },
    /// Synchronize multiple Google Workspace & Personal Drive accounts concurrently from `accounts.toml`
    SyncAll {
        /// Path to multi-account TOML config (`accounts.toml`)
        #[arg(long)]
        config: PathBuf,
        /// Override maximum concurrently syncing accounts
        #[arg(long)]
        max_concurrency: Option<usize>,
        /// Optional filter for specific account IDs (repeatable)
        #[arg(long = "account")]
        accounts: Vec<String>,
        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },
    /// Run health & integrity diagnostics (SQLite integrity, orphan .part recovery, shortcut cycles, duplicate-name audit)
    Doctor {
        /// Local sync root directory
        #[arg(long)]
        local: PathBuf,
        /// SQLite WAL sync database path (defaults to `<local>/.gdrive-sync.db`)
        #[arg(long)]
        db: Option<PathBuf>,
        /// Repair safe recoverable issues (remove orphan `.part` files and stale download sessions)
        #[arg(long)]
        repair: bool,
        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },
    /// Export Prometheus 0.0.4 metrics (stdout or live HTTP `/metrics` server)
    Metrics {
        /// Local sync root directory
        #[arg(long)]
        local: PathBuf,
        /// SQLite WAL sync database path (defaults to `<local>/.gdrive-sync.db`)
        #[arg(long)]
        db: Option<PathBuf>,
        /// Optional live Google Drive API v3 base URL to refresh storageQuota
        #[arg(long)]
        drive_url: Option<String>,
        /// Optional OAuth2 Bearer access token
        #[arg(long)]
        bearer_token: Option<String>,
        /// Optional TCP listen address to serve HTTP `/metrics` & `/healthz` (e.g. `127.0.0.1:9108`)
        #[arg(long)]
        listen: Option<String>,
        /// Optional maximum HTTP requests to serve before graceful exit (with `--listen`)
        #[arg(long)]
        max_requests: Option<usize>,
    },
    /// Execute a Google Drive v3 `q=` search expression locally against SQLite WAL (zero network round-trips)
    Search {
        /// Drive API v3 `q=` query string (e.g. `'folderId' in parents and mimeType = 'application/pdf' and trashed = false`)
        query: String,
        /// Local sync root directory
        #[arg(long)]
        local: PathBuf,
        /// SQLite WAL sync database path (defaults to `<local>/.gdrive-sync.db`)
        #[arg(long)]
        db: Option<PathBuf>,
        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },
    /// List trashed Drive items or restore a trashed file cleanly with duplicate-name disambiguation
    Trash {
        #[command(subcommand)]
        action: TrashCommand,
    },
    /// Manage Google Drive v3 file sharing & ACL permissions (`list`, `grant`, `revoke`)
    Share {
        #[command(subcommand)]
        action: ShareCommand,
    },
    /// Verify hydrated local files and CAS blobs against MD5/SHA-256 checksums to detect and repair bit-rot
    Scrub {
        /// Local sync root directory
        #[arg(long)]
        local: PathBuf,
        /// SQLite WAL sync database path (defaults to `<local>/.gdrive-sync.db`)
        #[arg(long)]
        db: Option<PathBuf>,
        /// Optional CAS store directory (defaults to `<local>/.gdrive-cas` if present)
        #[arg(long)]
        cas_dir: Option<PathBuf>,
        /// Optional live Google Drive API v3 base URL (used by `--rehydrate` to re-download corrupt files)
        #[arg(long)]
        drive_url: Option<String>,
        /// Optional OAuth2 Bearer access token
        #[arg(long)]
        bearer_token: Option<String>,
        /// Quarantine corrupt CAS blobs and replace corrupt local files with clean CloudStubs queued for re-hydration
        #[arg(long)]
        repair: bool,
        /// Immediately re-download and verify corrupt/truncated files from Drive v3 (preserving PinnedOffline)
        #[arg(long)]
        rehydrate: bool,
        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },
    /// Atomically and crash-safely migrate an active synced account between Mirror and CAS-backed Stream Files mode
    MigrateMode {
        /// Target sync mode (`stream` or `mirror`)
        #[arg(long = "to", value_enum)]
        target: CliTargetSyncMode,
        /// Local sync root directory
        #[arg(long)]
        local: PathBuf,
        /// SQLite WAL sync database path (defaults to `<local>/.gdrive-sync.db`)
        #[arg(long)]
        db: Option<PathBuf>,
        /// Optional live Google Drive API v3 base URL (used for hydrating missing stubs in Stream -> Mirror)
        #[arg(long)]
        drive_url: Option<String>,
        /// Optional OAuth2 Bearer access token
        #[arg(long)]
        bearer_token: Option<String>,
        /// Optional CAS store directory (defaults to `<local>/.gdrive-cas`)
        #[arg(long)]
        cas_dir: Option<PathBuf>,
        /// Relative file or subtree path(s) to keep pinned offline (`PinnedOffline`) in Stream mode
        #[arg(long = "pin")]
        pin_paths: Vec<String>,
        /// Enforce an LRU cache budget after ingesting into Stream mode instead of dehydrating all unpinned files
        #[arg(long)]
        evict_lru: bool,
        /// Maximum resident cache budget in MiB when `--evict-lru` is set
        #[arg(long)]
        max_cache_mb: Option<u64>,
        /// Optional exact cache budget in bytes (overrides `--max-cache-mb` when provided)
        #[arg(long)]
        max_cache_bytes: Option<u64>,
        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },
    /// Run pure-Rust 3-way semantic structured conflict auto-merge on JSON, CSV, or Markdown/text files
    Merge {
        /// Common base revision file path
        #[arg(long)]
        base: PathBuf,
        /// Local edited file path
        #[arg(long)]
        local: PathBuf,
        /// Remote edited file path
        #[arg(long)]
        remote: PathBuf,
        /// Optional output file path for cleanly merged (or marker-annotated) content
        #[arg(long)]
        out: Option<PathBuf>,
        /// Explicit format override (`auto`, `json`, `csv`, `markdown`, `plain-text`)
        #[arg(long, value_enum, default_value_t = CliMergeFormat::Auto)]
        format: CliMergeFormat,
        /// CSV primary-key column header name (defaults to column 0)
        #[arg(long)]
        primary_key: Option<String>,
        /// Emit standard `<<<<<<< LOCAL / ======= / >>>>>>> REMOTE` markers on overlapping Markdown/text hunks
        #[arg(long)]
        inline_markers: bool,
        /// Emit machine-readable JSON report
        #[arg(long)]
        json: bool,
    },
    /// Initialize a zero-knowledge client-side encrypted Drive subfolder overlay (.gdrive-vault.json)
    VaultInit {
        /// Local sync root directory
        #[arg(long)]
        local: PathBuf,
        /// Designated subfolder relative to `--local` (e.g. `Secrets` or `My Drive/Finance/Vault`)
        #[arg(long)]
        folder: String,
        /// Vault passphrase (or supply via `--passphrase-env`)
        #[arg(long)]
        passphrase: Option<String>,
        /// Environment variable containing the vault passphrase
        #[arg(long)]
        passphrase_env: Option<String>,
        /// Deterministic encrypted filename encoding (`base32` or `hex`)
        #[arg(long, default_value = "base32")]
        encoding: String,
        /// Chunking mode (`fastcdc` or `fixed`)
        #[arg(long, default_value = "fastcdc")]
        chunking: String,
        /// Fixed chunk size in bytes (when `--chunking fixed`)
        #[arg(long, default_value_t = DEFAULT_VAULT_CHUNK_SIZE)]
        chunk_size: usize,
        /// PBKDF2-HMAC-SHA256 iteration count (default 100000)
        #[arg(long, default_value_t = DEFAULT_VAULT_KDF_ITERATIONS)]
        kdf_iterations: u32,
        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },
    /// Verify a zero-knowledge encrypted Drive vault passphrase and optionally decrypt-verify all ciphertext files
    VaultVerify {
        /// Local sync root directory
        #[arg(long)]
        local: PathBuf,
        /// Designated encrypted subfolder relative to `--local`
        #[arg(long)]
        folder: String,
        /// Vault passphrase (or supply via `--passphrase-env`)
        #[arg(long)]
        passphrase: Option<String>,
        /// Environment variable containing the vault passphrase
        #[arg(long)]
        passphrase_env: Option<String>,
        /// Optional directory of encrypted Drive ciphertext files to decrypt-verify for zero tampering
        #[arg(long)]
        encrypted_dir: Option<PathBuf>,
        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },
    /// Manage scheduled token-bucket bandwidth throttling windows and persistent pause/resume state
    Throttle {
        #[command(subcommand)]
        action: ThrottleCommand,
    },
    /// Serve local FastCDC CAS chunks over authenticated LAN peer-to-peer TCP (HMAC-SHA256 challenge-response)
    LanServe {
        /// Local sync root directory (CAS defaults to `<local>/.gdrive-cas`)
        #[arg(long)]
        local: Option<PathBuf>,
        /// Explicit CAS directory override containing `cdc/` chunks
        #[arg(long)]
        cas_dir: Option<PathBuf>,
        /// TCP address to bind (e.g. `127.0.0.1:9442` or `0.0.0.0:9442`)
        #[arg(long, default_value = "127.0.0.1:9442")]
        listen: String,
        /// Shared workspace identifier bound into the HMAC-SHA256 handshake
        #[arg(long, default_value = "default")]
        workspace_id: String,
        /// Unique peer identifier advertised to authenticated peers
        #[arg(long, default_value = "lan-server")]
        peer_id: String,
        /// Workspace pre-shared key (or supply via `--psk-env`)
        #[arg(long)]
        psk: Option<String>,
        /// Environment variable containing the workspace pre-shared key
        #[arg(long)]
        psk_env: Option<String>,
        /// Optional maximum accepted peer connections before graceful exit
        #[arg(long)]
        max_requests: Option<usize>,
        /// Per-socket read/write timeout in seconds
        #[arg(long, default_value_t = DEFAULT_LAN_TIMEOUT_SECS)]
        timeout_secs: u64,
        /// Emit machine-readable JSON output on exit
        #[arg(long)]
        json: bool,
    },
    /// Pull missing FastCDC blocks from an authenticated LAN peer over TCP (0 Drive WAN bytes downloaded)
    LanPull {
        /// Serving LAN peer socket address (e.g. `127.0.0.1:9442`)
        #[arg(long)]
        peer: String,
        /// Drive fileId whose FastCDC manifest and missing chunks to pull
        #[arg(long)]
        file_id: String,
        /// Local sync root directory (CAS defaults to `<local>/.gdrive-cas`)
        #[arg(long)]
        local: Option<PathBuf>,
        /// Explicit CAS directory override
        #[arg(long)]
        cas_dir: Option<PathBuf>,
        /// Optional SQLite WAL sync database path to record a tamper-evident `lan_peer_pull` audit entry
        #[arg(long)]
        db: Option<PathBuf>,
        /// Optional output path to write the SHA-256 verified reconstructed file
        #[arg(long)]
        out: Option<PathBuf>,
        /// Shared workspace identifier bound into the HMAC-SHA256 handshake
        #[arg(long, default_value = "default")]
        workspace_id: String,
        /// Local peer identifier
        #[arg(long, default_value = "lan-client")]
        peer_id: String,
        /// Workspace pre-shared key (or supply via `--psk-env`)
        #[arg(long)]
        psk: Option<String>,
        /// Environment variable containing the workspace pre-shared key
        #[arg(long)]
        psk_env: Option<String>,
        /// Per-socket read/write timeout in seconds
        #[arg(long, default_value_t = DEFAULT_LAN_TIMEOUT_SECS)]
        timeout_secs: u64,
        /// Actor identity recorded in the compliance audit log
        #[arg(long, default_value = "lan-pull")]
        actor: String,
        /// Force recording `lan_peer_pull` into the compliance audit log (creating the DB if needed)
        #[arg(long)]
        record_audit: bool,
        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },
    /// Query and export the tamper-evident hash-chained SQLite compliance audit log
    AuditLog {
        /// Local sync root directory (defaults DB to `<local>/.gdrive-sync.db`)
        #[arg(long)]
        local: Option<PathBuf>,
        /// Explicit SQLite WAL sync/audit database path
        #[arg(long)]
        db: Option<PathBuf>,
        /// Inclusive lower-bound timestamp filter (ISO-8601 UTC, `YYYY-MM-DD`, or Unix epoch seconds)
        #[arg(long)]
        since: Option<String>,
        /// Optional inclusive upper-bound timestamp filter
        #[arg(long)]
        until: Option<String>,
        /// Filter by security-relevant action (repeatable or comma-separated: upload, download, delete, trash, semantic_merge, conflict_copy, acl_denied, mass_delete_tripped, vault_encrypt, lan_peer_pull)
        #[arg(long = "action")]
        actions: Vec<String>,
        /// Optional exact actor filter
        #[arg(long)]
        actor: Option<String>,
        /// Optional path prefix filter
        #[arg(long)]
        path_prefix: Option<String>,
        /// Optional maximum number of rows to return
        #[arg(long)]
        limit: Option<usize>,
        /// Structured export format (`json`, `jsonl`, or formula-injection-safe `csv`)
        #[arg(long)]
        export: Option<String>,
        /// Optional output file path for exported audit log
        #[arg(long)]
        out: Option<PathBuf>,
        /// Emit machine-readable JSON output (when `--export` is omitted)
        #[arg(long)]
        json: bool,
    },
    /// Cryptographically verify continuity of the hash-chained compliance audit log and detect ANY tampering, reordering, or deleted rows
    VerifyChain {
        /// Local sync root directory (defaults DB to `<local>/.gdrive-sync.db`)
        #[arg(long)]
        local: Option<PathBuf>,
        /// Explicit SQLite WAL sync/audit database path
        #[arg(long)]
        db: Option<PathBuf>,
        /// Optional external anchor sequence number to detect tail truncation
        #[arg(long)]
        expected_head_seq: Option<u64>,
        /// Optional external anchor SHA-256 head hash (used with `--expected-head-seq`)
        #[arg(long)]
        expected_head_hash: Option<String>,
        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },
    /// Fast Drive storage forensics: per-folder recursive sizes, top-N largest files, exact MD5/SHA-256 & FastCDC duplicate clusters, stale files, orphaned .conflict copies, and JSON/CSV reclaim plan
    Du {
        /// Local sync root directory (defaults DB to `<local>/.gdrive-sync.db` and CAS to `<local>/.gdrive-cas`)
        #[arg(long)]
        local: Option<PathBuf>,
        /// Explicit SQLite WAL sync database path
        #[arg(long)]
        db: Option<PathBuf>,
        /// Optional FastCDC CAS directory override for near-duplicate chunk-overlap clustering
        #[arg(long)]
        cas_dir: Option<PathBuf>,
        /// Optional Drive relative path prefix filter (e.g. `Shared Drives/TeamEng`)
        #[arg(long)]
        path_prefix: Option<String>,
        /// Maximum number of top largest files, folders, and clusters to display
        #[arg(long, default_value_t = DEFAULT_FORENSICS_TOP_N)]
        top: usize,
        /// Compute exact MD5/SHA-256 duplicate clusters and FastCDC near-duplicate chunk-overlap clusters
        #[arg(long)]
        duplicates: bool,
        /// Flag untouched files older than this many days (e.g. `--stale-days 90`)
        #[arg(long)]
        stale_days: Option<u64>,
        /// Detect orphaned `.conflict` copies (enabled automatically with `--reclaim-plan` or `--duplicates`)
        #[arg(long)]
        conflicts: bool,
        /// Minimum FastCDC Jaccard chunk-overlap percentage (`1..=99`) for near-duplicate clusters
        #[arg(long, default_value_t = 50)]
        min_overlap_pct: u8,
        /// Emit an actionable deduplicated cleanup/reclaim plan with zero double-counting
        #[arg(long)]
        reclaim_plan: bool,
        /// Optional deterministic reference UTC timestamp (ISO-8601 or Unix epoch seconds) for stale-file cutoffs
        #[arg(long)]
        now: Option<String>,
        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
        /// Emit OWASP CWE-1236 formula-injection-safe CSV cleanup plan output
        #[arg(long)]
        csv: bool,
        /// Optional output file path for JSON or CSV output
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
enum ThrottleCommand {
    /// Inspect effective bandwidth limits, active schedule window, and persistent pause state
    Status {
        /// Local sync root directory
        #[arg(long)]
        local: PathBuf,
        /// SQLite WAL sync database path (defaults to `<local>/.gdrive-sync.db`)
        #[arg(long)]
        db: Option<PathBuf>,
        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },
    /// Persist a global or directional transfer pause surviving daemon restarts
    Pause {
        /// Local sync root directory
        #[arg(long)]
        local: PathBuf,
        /// SQLite WAL sync database path (defaults to `<local>/.gdrive-sync.db`)
        #[arg(long)]
        db: Option<PathBuf>,
        /// Transfer direction to pause (`all`, `upload`, or `download`)
        #[arg(long, default_value = "all")]
        direction: String,
        /// Optional human-readable pause reason
        #[arg(long)]
        reason: Option<String>,
        /// Optional timed auto-resume duration in seconds
        #[arg(long)]
        duration_secs: Option<u64>,
        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },
    /// Resume all paused transfers persistently in SQLite WAL
    Resume {
        /// Local sync root directory
        #[arg(long)]
        local: PathBuf,
        /// SQLite WAL sync database path (defaults to `<local>/.gdrive-sync.db`)
        #[arg(long)]
        db: Option<PathBuf>,
        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },
    /// Configure daytime (Mon-Fri 09:00-18:00) and off-peak bandwidth caps persistently in SQLite WAL
    SetSchedule {
        /// Local sync root directory
        #[arg(long)]
        local: PathBuf,
        /// SQLite WAL sync database path (defaults to `<local>/.gdrive-sync.db`)
        #[arg(long)]
        db: Option<PathBuf>,
        /// Daytime upload cap in bytes/sec (0 or omitted = unlimited)
        #[arg(long)]
        daytime_upload_bps: Option<u64>,
        /// Daytime download cap in bytes/sec (0 or omitted = unlimited)
        #[arg(long)]
        daytime_download_bps: Option<u64>,
        /// Off-peak upload cap in bytes/sec (0 or omitted = unlimited)
        #[arg(long)]
        offpeak_upload_bps: Option<u64>,
        /// Off-peak download cap in bytes/sec (0 or omitted = unlimited)
        #[arg(long)]
        offpeak_download_bps: Option<u64>,
        /// Local UTC offset in minutes (-720..=+840, default 0 = UTC)
        #[arg(long, default_value_t = 0)]
        utc_offset_minutes: i16,
        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum TrashCommand {
    /// List trashed Drive items from SQLite WAL (and optional live Drive v3 endpoint)
    List {
        /// Local sync root directory
        #[arg(long)]
        local: PathBuf,
        /// SQLite WAL sync database path (defaults to `<local>/.gdrive-sync.db`)
        #[arg(long)]
        db: Option<PathBuf>,
        /// Optional live Google Drive API v3 base URL
        #[arg(long)]
        drive_url: Option<String>,
        /// Optional OAuth2 Bearer access token
        #[arg(long)]
        bearer_token: Option<String>,
        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },
    /// Restore a trashed file (`trashed=false`) with duplicate-name disambiguation
    Restore {
        /// Drive fileId to restore from trash
        file_id: String,
        /// Local sync root directory
        #[arg(long)]
        local: PathBuf,
        /// Live Google Drive API v3 base URL
        #[arg(long)]
        drive_url: String,
        /// SQLite WAL sync database path (defaults to `<local>/.gdrive-sync.db`)
        #[arg(long)]
        db: Option<PathBuf>,
        /// Optional OAuth2 Bearer access token
        #[arg(long)]
        bearer_token: Option<String>,
        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum ShareCommand {
    /// List Drive v3 permissions on a fileId or local relative path
    List {
        /// Drive fileId or local relative path
        target: String,
        /// Local sync root directory
        #[arg(long)]
        local: PathBuf,
        /// Live Google Drive API v3 base URL
        #[arg(long)]
        drive_url: String,
        /// SQLite WAL sync database path (defaults to `<local>/.gdrive-sync.db`)
        #[arg(long)]
        db: Option<PathBuf>,
        /// Optional OAuth2 Bearer access token
        #[arg(long)]
        bearer_token: Option<String>,
        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },
    /// Grant a Drive v3 permission (`user`/`group`/`domain`/`anyone`) with role (`reader`/`commenter`/`writer`/`organizer`)
    Grant {
        /// Drive fileId or local relative path
        target: String,
        /// Grantee type (`user`, `group`, `domain`, or `anyone`)
        #[arg(long = "type")]
        perm_type: String,
        /// Permission role (`reader`, `commenter`, `writer`, `fileOrganizer`, `organizer`)
        #[arg(long)]
        role: String,
        /// Email address (required for `user` and `group`)
        #[arg(long)]
        email: Option<String>,
        /// Domain name (required for `domain`)
        #[arg(long)]
        domain: Option<String>,
        /// Allow file discovery in search results (optional for `domain` / `anyone`)
        #[arg(long)]
        allow_file_discovery: Option<bool>,
        /// Local sync root directory
        #[arg(long)]
        local: PathBuf,
        /// Live Google Drive API v3 base URL
        #[arg(long)]
        drive_url: String,
        /// SQLite WAL sync database path (defaults to `<local>/.gdrive-sync.db`)
        #[arg(long)]
        db: Option<PathBuf>,
        /// Optional OAuth2 Bearer access token
        #[arg(long)]
        bearer_token: Option<String>,
        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },
    /// Revoke an existing Drive v3 permission by permissionId
    Revoke {
        /// Drive fileId or local relative path
        target: String,
        /// Permission ID to revoke (e.g. `perm_0001`)
        #[arg(long)]
        permission_id: String,
        /// Local sync root directory
        #[arg(long)]
        local: PathBuf,
        /// Live Google Drive API v3 base URL
        #[arg(long)]
        drive_url: String,
        /// SQLite WAL sync database path (defaults to `<local>/.gdrive-sync.db`)
        #[arg(long)]
        db: Option<PathBuf>,
        /// Optional OAuth2 Bearer access token
        #[arg(long)]
        bearer_token: Option<String>,
        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliTargetSyncMode {
    Stream,
    Mirror,
}

impl From<CliTargetSyncMode> for SyncMode {
    fn from(m: CliTargetSyncMode) -> Self {
        match m {
            CliTargetSyncMode::Stream => Self::StreamFiles,
            CliTargetSyncMode::Mirror => Self::Mirror,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliMergeFormat {
    Auto,
    Json,
    Csv,
    Markdown,
    PlainText,
}

impl From<CliMergeFormat> for MergeFormat {
    fn from(f: CliMergeFormat) -> Self {
        match f {
            CliMergeFormat::Auto => Self::Auto,
            CliMergeFormat::Json => Self::Json,
            CliMergeFormat::Csv => Self::Csv,
            CliMergeFormat::Markdown => Self::Markdown,
            CliMergeFormat::PlainText => Self::PlainText,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
#[allow(clippy::enum_variant_names)]
enum CliResolveStrategy {
    KeepLocal,
    KeepRemote,
    KeepBoth,
}

impl From<CliResolveStrategy> for ConflictResolutionStrategy {
    fn from(s: CliResolveStrategy) -> Self {
        match s {
            CliResolveStrategy::KeepLocal => Self::KeepLocal,
            CliResolveStrategy::KeepRemote => Self::KeepRemote,
            CliResolveStrategy::KeepBoth => Self::KeepBoth,
        }
    }
}

#[derive(Debug, Subcommand)]
enum RevisionsCommand {
    /// List historical Drive v3 revisions for a fileId or local relative path
    List {
        /// Drive fileId or local relative path
        target: String,
        /// Local sync root directory
        #[arg(long)]
        local: PathBuf,
        /// Live Google Drive API v3 base URL
        #[arg(long)]
        drive_url: String,
        /// SQLite WAL sync database path (defaults to `<local>/.gdrive-sync.db`)
        #[arg(long)]
        db: Option<PathBuf>,
        /// Optional OAuth2 Bearer access token
        #[arg(long)]
        bearer_token: Option<String>,
        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },
    /// Restore a prior Drive v3 revision safely (backing up dirty local edits before overwriting)
    Restore {
        /// Drive fileId or local relative path
        target: String,
        /// Revision ID to restore (e.g. `rev_1`)
        #[arg(long)]
        revision: String,
        /// Local sync root directory
        #[arg(long)]
        local: PathBuf,
        /// Live Google Drive API v3 base URL
        #[arg(long)]
        drive_url: String,
        /// SQLite WAL sync database path (defaults to `<local>/.gdrive-sync.db`)
        #[arg(long)]
        db: Option<PathBuf>,
        /// Optional OAuth2 Bearer access token
        #[arg(long)]
        bearer_token: Option<String>,
        /// Restore locally without uploading as the new Drive v3 head revision
        #[arg(long)]
        local_only: bool,
        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },
    /// Toggle Drive v3 `keepForever` flag on a file revision
    KeepForever {
        /// Drive fileId or local relative path
        target: String,
        /// Revision ID to update
        #[arg(long)]
        revision: String,
        /// Set `keepForever=false` instead of `true`
        #[arg(long)]
        unset: bool,
        /// Local sync root directory
        #[arg(long)]
        local: PathBuf,
        /// Live Google Drive API v3 base URL
        #[arg(long)]
        drive_url: String,
        /// SQLite WAL sync database path (defaults to `<local>/.gdrive-sync.db`)
        #[arg(long)]
        db: Option<PathBuf>,
        /// Optional OAuth2 Bearer access token
        #[arg(long)]
        bearer_token: Option<String>,
        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Deserialize)]
struct ChangesBundle {
    #[serde(default)]
    shared_drives: Vec<SharedDrive>,
    #[serde(default)]
    pages: Vec<ChangeListPage>,
    #[serde(default)]
    remote_files: Vec<DriveFile>,
    #[serde(default)]
    files: Vec<DriveFile>,
}

#[derive(Debug, Serialize, Deserialize, Default)]
struct LocalSyncState {
    baseline: Vec<DriveFile>,
    #[serde(default)]
    path_to_id: BTreeMap<String, String>,
}

#[derive(Debug, Serialize, Deserialize, Default)]
struct RemoteMetaFile {
    #[serde(default)]
    shared_drives: Vec<SharedDrive>,
    #[serde(default)]
    files: Vec<DriveFile>,
}

#[derive(Debug, Serialize)]
struct TreeOutput {
    page_token: Option<String>,
    total_entries: usize,
    bijective: bool,
    tree: MaterializedTree,
}

#[derive(Debug, Serialize)]
struct SyncCommandReport {
    dry_run: bool,
    action_count: usize,
    actions: Vec<SyncAction>,
}

fn main() {
    if let Err(err) = run() {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    if cli.info {
        println!(
            "google-drive-desktop-rs v{} targeting compatibility with Google Drive for Desktop (Drive API v3)",
            env!("CARGO_PKG_VERSION")
        );
        return Ok(());
    }

    match cli.command {
        Some(Command::Plan {
            state,
            max_delete_percent,
            allow_mass_delete,
            json,
        }) => cmd_plan(&state, max_delete_percent, allow_mass_delete, json),
        Some(Command::Tree {
            changes,
            export_office,
            case_insensitive,
            json,
        }) => cmd_tree(&changes, export_office, case_insensitive, json),
        Some(Command::Sync {
            local,
            mock_remote,
            drive_url,
            db,
            bearer_token,
            export_office,
            stream_files,
            max_upload_bps,
            max_download_bps,
            max_concurrent_transfers,
            max_delete_percent,
            allow_mass_delete,
            auto_merge_conflicts,
            dry_run,
            json,
        }) => {
            if let Some(url) = drive_url {
                cmd_sync_http(SyncHttpArgs {
                    local_dir: &local,
                    drive_url: &url,
                    db_path: db.as_deref(),
                    bearer_token,
                    export_office,
                    stream_files,
                    max_upload_bps,
                    max_download_bps,
                    max_concurrent_transfers,
                    max_delete_percent,
                    allow_mass_delete,
                    auto_merge_conflicts,
                    json_out: json,
                })
            } else if let Some(remote) = mock_remote {
                cmd_sync(&local, &remote, dry_run, json)
            } else {
                Err("specify either `--mock-remote <DIR>` or `--drive-url <URL>`".into())
            }
        }
        Some(Command::Hydrate {
            target,
            local,
            drive_url,
            db,
            bearer_token,
            pin,
            max_download_bps,
            json,
        }) => cmd_hydrate(
            &target,
            &local,
            &drive_url,
            db.as_deref(),
            bearer_token,
            pin,
            max_download_bps,
            json,
        ),
        Some(Command::EvictCache {
            local,
            db,
            limit_bytes,
            json,
        }) => cmd_evict_cache(&local, db.as_deref(), limit_bytes, json),
        Some(Command::Watch {
            local,
            drive_url,
            db,
            bearer_token,
            export_office,
            stream_files,
            max_upload_bps,
            max_download_bps,
            debounce_ms,
            max_batch_wait_ms,
            poll_interval_ms,
            poll_fallback,
            max_cycles,
            max_duration_ms,
            max_delete_percent,
            allow_mass_delete,
            json,
        }) => cmd_watch(WatchCmdArgs {
            local,
            drive_url,
            db,
            bearer_token,
            export_office,
            stream_files,
            max_upload_bps,
            max_download_bps,
            debounce_ms,
            max_batch_wait_ms,
            poll_interval_ms,
            poll_fallback,
            max_cycles,
            max_duration_ms,
            max_delete_percent,
            allow_mass_delete,
            json,
        }),
        Some(Command::Conflicts {
            local,
            db,
            include_resolved,
            json,
        }) => cmd_conflicts(&local, db.as_deref(), include_resolved, json),
        Some(Command::Resolve {
            target,
            strategy,
            local,
            drive_url,
            db,
            bearer_token,
            json,
        }) => cmd_resolve(
            &target,
            strategy.into(),
            &local,
            &drive_url,
            db.as_deref(),
            bearer_token,
            json,
        ),
        Some(Command::Revisions { action }) => cmd_revisions(action),
        Some(Command::About {
            drive_url,
            bearer_token,
            json,
        }) => cmd_about(&drive_url, bearer_token, json),
        Some(Command::Status {
            local,
            db,
            drive_url,
            bearer_token,
            all,
            config,
            refresh_quota,
            accounts,
            json,
        }) => {
            if all {
                let cfg_path =
                    config.ok_or("`status --all` requires `--config <accounts.toml>`")?;
                cmd_status_all(&cfg_path, refresh_quota, &accounts, json)
            } else {
                let local_dir = local.ok_or(
                    "specify `--local <DIR>` for single-account status or `--all --config <accounts.toml>` for multi-account status",
                )?;
                cmd_status(
                    &local_dir,
                    db.as_deref(),
                    drive_url.as_deref(),
                    bearer_token,
                    json,
                )
            }
        }
        Some(Command::SyncAll {
            config,
            max_concurrency,
            accounts,
            json,
        }) => cmd_sync_all(&config, max_concurrency, &accounts, json),
        Some(Command::Doctor {
            local,
            db,
            repair,
            json,
        }) => cmd_doctor(&local, db.as_deref(), repair, json),
        Some(Command::Metrics {
            local,
            db,
            drive_url,
            bearer_token,
            listen,
            max_requests,
        }) => cmd_metrics(
            &local,
            db.as_deref(),
            drive_url.as_deref(),
            bearer_token,
            listen.as_deref(),
            max_requests,
        ),
        Some(Command::Search {
            query,
            local,
            db,
            json,
        }) => cmd_search(&query, &local, db.as_deref(), json),
        Some(Command::Trash { action }) => cmd_trash(action),
        Some(Command::Share { action }) => cmd_share(action),
        Some(Command::Scrub {
            local,
            db,
            cas_dir,
            drive_url,
            bearer_token,
            repair,
            rehydrate,
            json,
        }) => cmd_scrub(
            &local,
            db.as_deref(),
            cas_dir,
            drive_url.as_deref(),
            bearer_token,
            repair,
            rehydrate,
            json,
        ),
        Some(Command::MigrateMode {
            target,
            local,
            db,
            drive_url,
            bearer_token,
            cas_dir,
            pin_paths,
            evict_lru,
            max_cache_mb,
            max_cache_bytes,
            json,
        }) => cmd_migrate_mode(
            target.into(),
            &local,
            db.as_deref(),
            drive_url.as_deref(),
            bearer_token,
            cas_dir,
            pin_paths,
            evict_lru,
            max_cache_mb,
            max_cache_bytes,
            json,
        ),
        Some(Command::Merge {
            base,
            local,
            remote,
            out,
            format,
            primary_key,
            inline_markers,
            json,
        }) => cmd_merge(
            &base,
            &local,
            &remote,
            out.as_deref(),
            format.into(),
            primary_key,
            inline_markers,
            json,
        ),
        Some(Command::VaultInit {
            local,
            folder,
            passphrase,
            passphrase_env,
            encoding,
            chunking,
            chunk_size,
            kdf_iterations,
            json,
        }) => cmd_vault_init(
            &local,
            &folder,
            passphrase,
            passphrase_env,
            &encoding,
            &chunking,
            chunk_size,
            kdf_iterations,
            json,
        ),
        Some(Command::VaultVerify {
            local,
            folder,
            passphrase,
            passphrase_env,
            encrypted_dir,
            json,
        }) => cmd_vault_verify(
            &local,
            &folder,
            passphrase,
            passphrase_env,
            encrypted_dir.as_deref(),
            json,
        ),
        Some(Command::Throttle { action }) => cmd_throttle(action),
        Some(Command::LanServe {
            local,
            cas_dir,
            listen,
            workspace_id,
            peer_id,
            psk,
            psk_env,
            max_requests,
            timeout_secs,
            json,
        }) => cmd_lan_serve(
            local.as_deref(),
            cas_dir.as_deref(),
            &listen,
            &workspace_id,
            &peer_id,
            psk,
            psk_env,
            max_requests,
            timeout_secs,
            json,
        ),
        Some(Command::LanPull {
            peer,
            file_id,
            local,
            cas_dir,
            db,
            out,
            workspace_id,
            peer_id,
            psk,
            psk_env,
            timeout_secs,
            actor,
            record_audit,
            json,
        }) => cmd_lan_pull(
            &peer,
            &file_id,
            local.as_deref(),
            cas_dir.as_deref(),
            db.as_deref(),
            out.as_deref(),
            &workspace_id,
            &peer_id,
            psk,
            psk_env,
            timeout_secs,
            &actor,
            record_audit,
            json,
        ),
        Some(Command::AuditLog {
            local,
            db,
            since,
            until,
            actions,
            actor,
            path_prefix,
            limit,
            export,
            out,
            json,
        }) => cmd_audit_log(
            local.as_deref(),
            db.as_deref(),
            since,
            until,
            actions,
            actor,
            path_prefix,
            limit,
            export,
            out.as_deref(),
            json,
        ),
        Some(Command::VerifyChain {
            local,
            db,
            expected_head_seq,
            expected_head_hash,
            json,
        }) => cmd_verify_chain(
            local.as_deref(),
            db.as_deref(),
            expected_head_seq,
            expected_head_hash,
            json,
        ),
        Some(Command::Du {
            local,
            db,
            cas_dir,
            path_prefix,
            top,
            duplicates,
            stale_days,
            conflicts,
            min_overlap_pct,
            reclaim_plan,
            now,
            json,
            csv,
            out,
        }) => cmd_du(
            local.as_deref(),
            db.as_deref(),
            cas_dir.as_deref(),
            path_prefix,
            top,
            duplicates,
            stale_days,
            conflicts,
            min_overlap_pct,
            reclaim_plan,
            now,
            json,
            csv,
            out.as_deref(),
        ),
        None => {
            println!(
                "google-drive-desktop-rs v{} — use `plan`, `tree`, `sync`, `sync-all`, `migrate-mode`, `merge`, `vault-init`, `vault-verify`, `throttle`, `lan-serve`, `lan-pull`, `audit-log`, `verify-chain`, `du`, `search`, `trash`, `share`, `scrub`, `hydrate`, `evict-cache`, `watch`, `conflicts`, `resolve`, `revisions`, `about`, `status`, `doctor`, or `metrics` (run `--help` for usage).",
                env!("CARGO_PKG_VERSION")
            );
            Ok(())
        }
    }
}

fn cmd_plan(
    state_path: &Path,
    max_delete_percent: Option<u8>,
    allow_mass_delete: bool,
    json_out: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let raw = fs::read_to_string(state_path)?;
    let mut snapshot: SyncSnapshot = serde_json::from_str(&raw)?;
    if let Some(pct) = max_delete_percent {
        snapshot.config.max_delete_percent = Some(pct);
    }
    if allow_mass_delete {
        snapshot.config.allow_mass_delete = true;
    }
    let plan = plan_sync_v3(&snapshot)?;
    if json_out {
        println!("{}", serde_json::to_string_pretty(&plan)?);
    } else {
        print_human_plan(&plan);
    }
    Ok(())
}

fn cmd_tree(
    changes_path: &Path,
    export_office: bool,
    case_insensitive: bool,
    json_out: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let raw = fs::read_to_string(changes_path)?;
    let val: serde_json::Value = serde_json::from_str(&raw)?;
    let mut tree = DriveTree::new();

    if val.is_array() {
        let pages: Vec<ChangeListPage> = serde_json::from_value(val)?;
        tree.apply_change_pages(&pages)?;
    } else if val.get("changes").is_some() {
        let page: ChangeListPage = serde_json::from_value(val)?;
        tree.apply_change_page(&page)?;
    } else {
        let bundle: ChangesBundle = serde_json::from_value(val)?;
        for sd in bundle.shared_drives {
            tree.register_shared_drive(sd);
        }
        for f in bundle.remote_files.into_iter().chain(bundle.files) {
            tree.upsert_file(f)?;
        }
        if !bundle.pages.is_empty() {
            tree.apply_change_pages(&bundle.pages)?;
        }
    }

    let cfg = TreeConfig {
        workspace_policy: if export_office {
            WorkspacePolicy::office_export()
        } else {
            WorkspacePolicy::StubLink
        },
        root_mode: RootMode::Auto,
        case_insensitive,
        unicode_normalization_guard: true,
    };
    let materialized = tree.materialize(&cfg)?;

    if json_out {
        let report = TreeOutput {
            page_token: tree.page_token.clone(),
            total_entries: materialized.entries.len(),
            bijective: materialized.is_bijective(),
            tree: materialized,
        };
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "Drive Tree (entries={}, bijective={}, page_token={})",
            materialized.entries.len(),
            materialized.is_bijective(),
            tree.page_token.as_deref().unwrap_or("<none>")
        );
        for (path, file_id) in &materialized.path_to_id {
            if let Some(entry) = materialized.entries.get(file_id) {
                let kind = if entry.is_folder {
                    "[dir]"
                } else if let Some(ws) = &entry.workspace {
                    if let Some(exp) = &ws.export_mime_type {
                        &format!("[workspace:export->{exp}]")
                    } else {
                        &format!("[workspace:.{}]", ws.extension)
                    }
                } else if let Some(sc) = &entry.shortcut {
                    match sc {
                        ShortcutResolution::Resolved {
                            target_id,
                            target_path,
                            hops,
                            ..
                        } => &format!("[shortcut->{target_id} ({target_path}, hops={hops})]"),
                        ShortcutResolution::Broken { target_id, reason } => {
                            &format!("[shortcut:broken->{target_id} ({reason:?})]")
                        }
                        ShortcutResolution::Cycle { chain } => {
                            &format!("[shortcut:cycle={}]", chain.join(" -> "))
                        }
                    }
                } else {
                    "[file]"
                };
                println!(
                    "  {path}  (id={file_id}, remote={:?}) {kind}",
                    entry.remote_name
                );
            }
        }
        if !materialized.parent_cycles.is_empty() {
            println!("Parent cycles broken: {:?}", materialized.parent_cycles);
        }
        if !materialized.orphaned_ids.is_empty() {
            println!("Orphaned fileIds: {:?}", materialized.orphaned_ids);
        }
    }
    Ok(())
}

struct RemoteScan {
    files: Vec<DriveFile>,
    shared_drives: Vec<SharedDrive>,
    id_to_rel: BTreeMap<String, String>,
}

struct LocalScan {
    files: Vec<DriveFile>,
    id_to_rel: BTreeMap<String, String>,
}

struct WatchCmdArgs {
    local: PathBuf,
    drive_url: String,
    db: Option<PathBuf>,
    bearer_token: Option<String>,
    export_office: bool,
    stream_files: bool,
    max_upload_bps: Option<u64>,
    max_download_bps: Option<u64>,
    debounce_ms: u64,
    max_batch_wait_ms: u64,
    poll_interval_ms: u64,
    poll_fallback: bool,
    max_cycles: Option<usize>,
    max_duration_ms: Option<u64>,
    max_delete_percent: Option<u8>,
    allow_mass_delete: bool,
    json: bool,
}

struct SyncHttpArgs<'a> {
    local_dir: &'a Path,
    drive_url: &'a str,
    db_path: Option<&'a Path>,
    bearer_token: Option<String>,
    export_office: bool,
    stream_files: bool,
    max_upload_bps: Option<u64>,
    max_download_bps: Option<u64>,
    max_concurrent_transfers: usize,
    max_delete_percent: Option<u8>,
    allow_mass_delete: bool,
    auto_merge_conflicts: bool,
    json_out: bool,
}

fn cmd_watch(args: WatchCmdArgs) -> Result<(), Box<dyn std::error::Error>> {
    let mut http_cfg = DriveHttpConfig::with_base_url(args.drive_url);
    http_cfg.access_token = args.bearer_token;
    http_cfg.max_upload_bps = args.max_upload_bps;
    http_cfg.max_download_bps = args.max_download_bps;
    let http = DriveHttpClient::new(http_cfg)?;

    let mut plan_cfg = SyncPlanConfig::default();
    if args.export_office {
        plan_cfg.tree_config.workspace_policy = WorkspacePolicy::office_export();
    }
    if args.stream_files {
        plan_cfg.sync_mode = SyncMode::StreamFiles;
    }
    plan_cfg.max_delete_percent = args.max_delete_percent;
    plan_cfg.allow_mass_delete = args.allow_mass_delete;

    let resolved_db = args
        .db
        .unwrap_or_else(|| args.local.join(".gdrive-sync.db"));
    let client = DiskSyncClient::open(&args.local, &resolved_db, http, plan_cfg)?;
    let watch_cfg = WatchConfig {
        debounce_ms: args.debounce_ms,
        max_batch_wait_ms: args.max_batch_wait_ms,
        remote_poll_interval_ms: args.poll_interval_ms,
        use_poll_fallback: args.poll_fallback,
        max_sync_cycles: args.max_cycles,
        max_duration_ms: args.max_duration_ms,
        ..WatchConfig::default()
    };

    let stop_flag = Arc::new(AtomicBool::new(false));
    let mut daemon = WatchDaemon::new(client, watch_cfg);
    let report = daemon.run_until(stop_flag)?;

    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "Watch daemon exited cleanly (backend={}, reason={}, cycles={}, local_batches={}, remote_polls={}, uploads={}, downloads={}, conflicts={}, readonly={}, resyncs={})",
            report.watcher_backend,
            report.shutdown_reason,
            report.sync_cycles,
            report.local_batches_processed,
            report.remote_polls_processed,
            report.total_uploads,
            report.total_downloads,
            report.total_conflicts_preserved,
            report.total_readonly_violations,
            report.total_resyncs_recovered
        );
    }
    Ok(())
}

fn cmd_sync_http(args: SyncHttpArgs<'_>) -> Result<(), Box<dyn std::error::Error>> {
    let mut http_cfg = DriveHttpConfig::with_base_url(args.drive_url);
    http_cfg.access_token = args.bearer_token;
    http_cfg.max_upload_bps = args.max_upload_bps;
    http_cfg.max_download_bps = args.max_download_bps;
    http_cfg.max_concurrent_transfers = args.max_concurrent_transfers;
    let http = DriveHttpClient::new(http_cfg)?;

    let mut plan_cfg = SyncPlanConfig::default();
    if args.export_office {
        plan_cfg.tree_config.workspace_policy = WorkspacePolicy::office_export();
    }
    if args.stream_files {
        plan_cfg.sync_mode = SyncMode::StreamFiles;
    }
    plan_cfg.max_delete_percent = args.max_delete_percent;
    plan_cfg.allow_mass_delete = args.allow_mass_delete;
    plan_cfg.semantic_auto_merge = args.auto_merge_conflicts;

    let resolved_db = args
        .db_path
        .map(PathBuf::from)
        .unwrap_or_else(|| args.local_dir.join(".gdrive-sync.db"));
    let mut client = DiskSyncClient::open(args.local_dir, &resolved_db, http, plan_cfg)?;
    let report = client.sync_once()?;

    if args.json_out {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "Live HTTP sync completed (planned={}, executed={}, downloads={}, uploads={}, conflicts={}, pages={})",
            report.actions_planned,
            report.actions_executed,
            report.downloads,
            report.uploads,
            report.conflicts_preserved,
            report.pages_fetched
        );
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn cmd_hydrate(
    target: &str,
    local_dir: &Path,
    drive_url: &str,
    db_path: Option<&Path>,
    bearer_token: Option<String>,
    pin: bool,
    max_download_bps: Option<u64>,
    json_out: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut http_cfg = DriveHttpConfig::with_base_url(drive_url);
    http_cfg.access_token = bearer_token;
    http_cfg.max_download_bps = max_download_bps;
    let http = DriveHttpClient::new(http_cfg)?;

    let plan_cfg = SyncPlanConfig {
        sync_mode: SyncMode::StreamFiles,
        ..SyncPlanConfig::default()
    };

    let resolved_db = db_path
        .map(PathBuf::from)
        .unwrap_or_else(|| local_dir.join(".gdrive-sync.db"));
    let mut client = DiskSyncClient::open(local_dir, &resolved_db, http, plan_cfg)?;
    let report = if pin {
        client.pin_offline(target)?
    } else {
        client.hydrate(target, None)?
    };

    if json_out {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "Hydrated {} -> {} ({} bytes, residency={}, md5={}, sha256={})",
            report.file_id,
            report.local_rel_path,
            report.bytes_written,
            report.residency.as_str(),
            report.md5_hex,
            report.sha256_hex
        );
    }
    Ok(())
}

fn cmd_evict_cache(
    local_dir: &Path,
    db_path: Option<&Path>,
    limit_bytes: u64,
    json_out: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let http = DriveHttpClient::new(DriveHttpConfig::default())?;
    let plan_cfg = SyncPlanConfig {
        sync_mode: SyncMode::StreamFiles,
        ..SyncPlanConfig::default()
    };
    let resolved_db = db_path
        .map(PathBuf::from)
        .unwrap_or_else(|| local_dir.join(".gdrive-sync.db"));
    let mut client = DiskSyncClient::open(local_dir, &resolved_db, http, plan_cfg)?;
    let report = client.evict_cache(limit_bytes)?;

    if json_out {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "Evicted {} file(s), freed {} bytes (resident={} -> {}, limit={}, protected_pinned={}, protected_dirty={})",
            report.evicted_file_ids.len(),
            report.bytes_freed,
            report.initial_resident_bytes,
            report.final_resident_bytes,
            report.limit_bytes,
            report.protected_pinned_ids.len(),
            report.protected_dirty_ids.len()
        );
    }
    Ok(())
}

fn cmd_conflicts(
    local_dir: &Path,
    db_path: Option<&Path>,
    include_resolved: bool,
    json_out: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let resolved_db = db_path
        .map(PathBuf::from)
        .unwrap_or_else(|| local_dir.join(".gdrive-sync.db"));
    let db = SyncDb::open(&resolved_db)?;
    let conflicts = db.list_conflicts(include_resolved)?;
    if json_out {
        println!("{}", serde_json::to_string_pretty(&conflicts)?);
    } else if conflicts.is_empty() {
        println!("No conflicts found.");
    } else {
        println!("Conflicts ({}):", conflicts.len());
        for c in &conflicts {
            let status = if c.resolved {
                format!(
                    "resolved({})",
                    c.resolution_strategy.as_deref().unwrap_or("unknown")
                )
            } else {
                "unresolved".to_string()
            };
            println!(
                "  {}  file={}  path={:?}  copy={:?}  reason={}  [{}]",
                c.conflict_id,
                c.file_id,
                c.local_rel_path,
                c.conflict_copy_rel_path,
                c.reason,
                status
            );
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn cmd_resolve(
    target: &str,
    strategy: ConflictResolutionStrategy,
    local_dir: &Path,
    drive_url: &str,
    db_path: Option<&Path>,
    bearer_token: Option<String>,
    json_out: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut http_cfg = DriveHttpConfig::with_base_url(drive_url);
    http_cfg.access_token = bearer_token;
    let http = DriveHttpClient::new(http_cfg)?;
    let resolved_db = db_path
        .map(PathBuf::from)
        .unwrap_or_else(|| local_dir.join(".gdrive-sync.db"));
    let mut client =
        DiskSyncClient::open(local_dir, &resolved_db, http, SyncPlanConfig::default())?;
    let report = client.resolve_conflict(target, strategy)?;
    if json_out {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "Resolved {} (file={}) with strategy={} (uploaded={}, removed_local_copy={}, trashed_remote_copy={})",
            report.conflict_id,
            report.file_id,
            report.strategy.as_str(),
            report.uploaded_to_remote,
            report.removed_local_conflict_copy,
            report.trashed_remote_conflict_copy
        );
    }
    Ok(())
}

fn cmd_revisions(action: RevisionsCommand) -> Result<(), Box<dyn std::error::Error>> {
    match action {
        RevisionsCommand::List {
            target,
            local,
            drive_url,
            db,
            bearer_token,
            json,
        } => {
            let mut http_cfg = DriveHttpConfig::with_base_url(drive_url);
            http_cfg.access_token = bearer_token;
            let http = DriveHttpClient::new(http_cfg)?;
            let resolved_db = db.unwrap_or_else(|| local.join(".gdrive-sync.db"));
            let client =
                DiskSyncClient::open(&local, &resolved_db, http, SyncPlanConfig::default())?;
            let revs = client.list_revisions(&target)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&revs)?);
            } else {
                println!("Revisions for {target} ({}):", revs.len());
                for r in &revs {
                    println!(
                        "  {}  size={}  modified={}  keepForever={}  md5={}",
                        r.id,
                        r.size,
                        r.modified_time,
                        r.keep_forever,
                        r.md5_checksum.as_deref().unwrap_or("-")
                    );
                }
            }
            Ok(())
        }
        RevisionsCommand::Restore {
            target,
            revision,
            local,
            drive_url,
            db,
            bearer_token,
            local_only,
            json,
        } => {
            let mut http_cfg = DriveHttpConfig::with_base_url(drive_url);
            http_cfg.access_token = bearer_token;
            let http = DriveHttpClient::new(http_cfg)?;
            let resolved_db = db.unwrap_or_else(|| local.join(".gdrive-sync.db"));
            let mut client =
                DiskSyncClient::open(&local, &resolved_db, http, SyncPlanConfig::default())?;
            let report = client.restore_revision(&target, &revision, !local_only)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "Restored {} revision {} -> {} ({} bytes, pushed_to_remote={}, backup={:?})",
                    report.file_id,
                    report.revision_id,
                    report.local_rel_path,
                    report.bytes_restored,
                    report.pushed_to_remote,
                    report.dirty_backup_rel_path
                );
            }
            Ok(())
        }
        RevisionsCommand::KeepForever {
            target,
            revision,
            unset,
            local,
            drive_url,
            db,
            bearer_token,
            json,
        } => {
            let mut http_cfg = DriveHttpConfig::with_base_url(drive_url);
            http_cfg.access_token = bearer_token;
            let http = DriveHttpClient::new(http_cfg)?;
            let resolved_db = db.unwrap_or_else(|| local.join(".gdrive-sync.db"));
            let mut client =
                DiskSyncClient::open(&local, &resolved_db, http, SyncPlanConfig::default())?;
            let rev = client.set_revision_keep_forever(&target, &revision, !unset)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&rev)?);
            } else {
                println!(
                    "Updated revision {} keepForever={}",
                    rev.id, rev.keep_forever
                );
            }
            Ok(())
        }
    }
}

fn cmd_about(
    drive_url: &str,
    bearer_token: Option<String>,
    json_out: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut http_cfg = DriveHttpConfig::with_base_url(drive_url);
    http_cfg.access_token = bearer_token;
    let http = DriveHttpClient::new(http_cfg)?;
    let about = http.get_about()?;
    if json_out {
        println!("{}", serde_json::to_string_pretty(&about)?);
    } else {
        let limit_str = about
            .storage_quota
            .limit
            .map(|l| l.to_string())
            .unwrap_or_else(|| "unlimited".to_string());
        println!(
            "Drive Storage Quota: usage={} / limit={} (in_drive={}, in_trash={})",
            about.storage_quota.usage,
            limit_str,
            about.storage_quota.usage_in_drive,
            about.storage_quota.usage_in_drive_trash
        );
    }
    Ok(())
}

fn cmd_status(
    local_dir: &Path,
    db_path: Option<&Path>,
    drive_url: Option<&str>,
    bearer_token: Option<String>,
    json_out: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let resolved_db = db_path
        .map(PathBuf::from)
        .unwrap_or_else(|| local_dir.join(".gdrive-sync.db"));
    let mut db = SyncDb::open(&resolved_db)?;
    let http = match drive_url {
        Some(url) => {
            let mut cfg = DriveHttpConfig::with_base_url(url);
            cfg.access_token = bearer_token;
            Some(DriveHttpClient::new(cfg)?)
        }
        None => None,
    };
    let report = collect_sync_status(local_dir, &resolved_db, &mut db, http.as_ref())?;
    if json_out {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "Status (account={:?}, journal={}, active_files={}, folders={}, trashed={}, shared_drives={}, conflicts={}, pending_uploads={}, pending_downloads={}, cached_bytes={}, pinned_bytes={})",
            report.account_id,
            report.journal_mode,
            report.active_files,
            report.active_folders,
            report.trashed_items,
            report.shared_drives.len(),
            report.unresolved_conflicts,
            report.pending_uploads,
            report.pending_downloads,
            report.cache_residency.cached_bytes,
            report.cache_residency.pinned_bytes
        );
    }
    Ok(())
}

fn cmd_doctor(
    local_dir: &Path,
    db_path: Option<&Path>,
    repair: bool,
    json_out: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let resolved_db = db_path
        .map(PathBuf::from)
        .unwrap_or_else(|| local_dir.join(".gdrive-sync.db"));
    let db_file_name = resolved_db
        .file_name()
        .map(|s| s.to_string_lossy().to_string());
    let mut db = SyncDb::open(&resolved_db)?;
    let report = run_doctor(local_dir, db_file_name.as_deref(), &mut db, repair)?;
    if json_out {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "Doctor (healthy={}, sqlite={}, bijective={}, orphan_parts={}, repaired_parts={}, shortcut_cycles={}, duplicate_groups={}, conflicts={})",
            report.healthy,
            report.sqlite_integrity,
            report.tree_bijective,
            report.orphan_part_files.len(),
            report.orphan_parts_repaired.len(),
            report.shortcut_cycles.len(),
            report.duplicate_name_groups.len(),
            report.unresolved_conflicts
        );
        for chk in &report.checks {
            println!("  [{}] {}: {}", chk.status, chk.name, chk.detail);
        }
    }
    Ok(())
}

fn cmd_metrics(
    local_dir: &Path,
    db_path: Option<&Path>,
    drive_url: Option<&str>,
    bearer_token: Option<String>,
    listen_addr: Option<&str>,
    max_requests: Option<usize>,
) -> Result<(), Box<dyn std::error::Error>> {
    let resolved_db = db_path
        .map(PathBuf::from)
        .unwrap_or_else(|| local_dir.join(".gdrive-sync.db"));
    let mut db = SyncDb::open(&resolved_db)?;
    let http = match drive_url {
        Some(url) => {
            let mut cfg = DriveHttpConfig::with_base_url(url);
            cfg.access_token = bearer_token;
            Some(DriveHttpClient::new(cfg)?)
        }
        None => None,
    };
    let status = collect_sync_status(local_dir, &resolved_db, &mut db, http.as_ref())?;
    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let throttle_snap = db
        .load_throttle_state()
        .ok()
        .and_then(|st| ScheduledThrottler::from_persisted(st, now_secs).ok())
        .map(|t| t.status_at(now_secs));
    let cas_dir = local_dir.join(CAS_DIR_NAME);
    let cas_stats = if cas_dir.is_dir() {
        CasStore::open(&cas_dir).ok().map(|s| s.stats())
    } else {
        None
    };
    let telemetry = collect_sync_telemetry(&db, throttle_snap.as_ref(), cas_stats.as_ref(), None)?;
    let body = render_full_prometheus_metrics(&status, &MetricsCounters::default(), &telemetry);
    if let Some(addr) = listen_addr {
        let server = MetricsHttpServer::start(addr, body, max_requests)?;
        eprintln!("Serving Prometheus metrics at {}", server.metrics_url());
        server.wait();
    } else {
        print!("{body}");
    }
    Ok(())
}

fn cmd_sync(
    local_dir: &Path,
    remote_dir: &Path,
    dry_run: bool,
    json_out: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    if !dry_run {
        fs::create_dir_all(local_dir)?;
        fs::create_dir_all(remote_dir)?;
    }

    let state_path = local_dir.join(STATE_FILE);
    let prev_state: LocalSyncState = if state_path.exists() {
        serde_json::from_str(&fs::read_to_string(&state_path)?)?
    } else {
        LocalSyncState::default()
    };

    let remote_scan = scan_remote_dir(remote_dir, &prev_state.path_to_id)?;
    let local_scan = scan_local_dir(local_dir, &prev_state.path_to_id, &remote_scan.id_to_rel)?;

    let snapshot = SyncSnapshot {
        baseline: prev_state.baseline.clone(),
        local: local_scan.files,
        remote: remote_scan.files.clone(),
        shared_drives: remote_scan.shared_drives,
        config: SyncPlanConfig::default(),
    };
    let plan = plan_sync_v3(&snapshot)?;

    if !dry_run {
        apply_sync_plan_to_dirs(
            local_dir,
            remote_dir,
            &plan,
            &local_scan.id_to_rel,
            &remote_scan.id_to_rel,
        )?;

        // Re-scan remote after applying mutations and persist fresh baseline.
        let final_remote = scan_remote_dir(remote_dir, &prev_state.path_to_id)?;
        let mut path_to_id = BTreeMap::new();
        for (id, rel) in final_remote.id_to_rel {
            path_to_id.insert(rel, id);
        }
        let next_state = LocalSyncState {
            baseline: final_remote.files,
            path_to_id,
        };
        let tmp = local_dir.join(".gdrive-state.json.tmp");
        fs::write(&tmp, serde_json::to_string_pretty(&next_state)?)?;
        fs::rename(&tmp, &state_path)?;
    }

    if json_out {
        let report = SyncCommandReport {
            dry_run,
            action_count: plan.actions.len(),
            actions: plan.actions,
        };
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "Sync {} ({} action(s)):",
            if dry_run { "dry-run" } else { "completed" },
            plan.actions.len()
        );
        print_human_plan(&plan);
    }
    Ok(())
}

fn scan_remote_dir(
    remote_dir: &Path,
    known_path_to_id: &BTreeMap<String, String>,
) -> Result<RemoteScan, Box<dyn std::error::Error>> {
    let meta_path = remote_dir.join(REMOTE_META_FILE);
    let mut files = Vec::new();
    let mut shared_drives = Vec::new();
    let mut id_to_rel = BTreeMap::new();

    if meta_path.exists() {
        let meta: RemoteMetaFile = serde_json::from_str(&fs::read_to_string(&meta_path)?)?;
        shared_drives = meta.shared_drives;
        for f in meta.files {
            id_to_rel.insert(f.id.clone(), f.name.clone());
            files.push(f);
        }
        return Ok(RemoteScan {
            files,
            shared_drives,
            id_to_rel,
        });
    }

    if !remote_dir.exists() {
        return Ok(RemoteScan {
            files,
            shared_drives,
            id_to_rel,
        });
    }

    let disk_entries = walk_files_sorted(remote_dir)?;
    for rel in disk_entries {
        let full = remote_dir.join(&rel);
        let bytes = fs::read(&full)?;
        let id = known_path_to_id
            .get(&rel)
            .cloned()
            .unwrap_or_else(|| deterministic_file_id(&rel));
        let md5 = md5_hex(&bytes);
        let name = rel.clone();
        id_to_rel.insert(id.clone(), rel);
        files.push(DriveFile {
            id,
            name,
            mime_type: MIME_OCTET_STREAM.to_string(),
            parents: Vec::new(),
            md5_checksum: Some(md5),
            sha256_checksum: None,
            size: bytes.len() as u64,
            modified_time: String::new(),
            version: None,
            trashed: false,
            starred: false,
            shared_with_me: false,
            owners: Vec::new(),
            full_text: None,
            drive_id: None,
            shortcut_details: None,
            capabilities: None,
            app_properties: BTreeMap::new(),
            properties: BTreeMap::new(),
            label_info: None,
        });
    }
    Ok(RemoteScan {
        files,
        shared_drives,
        id_to_rel,
    })
}

fn scan_local_dir(
    local_dir: &Path,
    known_path_to_id: &BTreeMap<String, String>,
    remote_id_to_rel: &BTreeMap<String, String>,
) -> Result<LocalScan, Box<dyn std::error::Error>> {
    let mut files = Vec::new();
    let mut id_to_rel = BTreeMap::new();
    if !local_dir.exists() {
        return Ok(LocalScan { files, id_to_rel });
    }

    let mut rel_to_remote_id: BTreeMap<String, String> = BTreeMap::new();
    for (id, rel) in remote_id_to_rel {
        rel_to_remote_id.insert(rel.clone(), id.clone());
    }

    let disk_entries = walk_files_sorted(local_dir)?;
    for rel in disk_entries {
        let full = local_dir.join(&rel);
        let bytes = fs::read(&full)?;
        let id = known_path_to_id
            .get(&rel)
            .or_else(|| rel_to_remote_id.get(&rel))
            .cloned()
            .unwrap_or_else(|| deterministic_file_id(&rel));
        let md5 = md5_hex(&bytes);
        id_to_rel.insert(id.clone(), rel.clone());
        files.push(DriveFile {
            id,
            name: rel,
            mime_type: MIME_OCTET_STREAM.to_string(),
            parents: Vec::new(),
            md5_checksum: Some(md5),
            sha256_checksum: None,
            size: bytes.len() as u64,
            modified_time: String::new(),
            version: None,
            trashed: false,
            starred: false,
            shared_with_me: false,
            owners: Vec::new(),
            full_text: None,
            drive_id: None,
            shortcut_details: None,
            capabilities: None,
            app_properties: BTreeMap::new(),
            properties: BTreeMap::new(),
            label_info: None,
        });
    }
    Ok(LocalScan { files, id_to_rel })
}

fn walk_files_sorted(root: &Path) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let scanned = safe_walk_disk_entries(
        root,
        None,
        &[
            TRASH_DIR,
            STATE_FILE,
            REMOTE_META_FILE,
            ".gdrive-local-copies",
        ],
    )?;
    Ok(scanned.files.into_iter().collect())
}

fn deterministic_file_id(rel_path: &str) -> String {
    let hash = md5_hex(rel_path.as_bytes());
    let short = hash.get(..12).unwrap_or(hash.as_str());
    format!("fid_{short}")
}

fn apply_sync_plan_to_dirs(
    local_dir: &Path,
    remote_dir: &Path,
    plan: &SyncPlan,
    local_id_to_rel: &BTreeMap<String, String>,
    remote_id_to_rel: &BTreeMap<String, String>,
) -> Result<(), Box<dyn std::error::Error>> {
    for action in &plan.actions {
        match action {
            SyncAction::Download {
                file_id,
                local_path,
                remote_name,
                workspace,
                ..
            }
            | SyncAction::UpdateLocal {
                file_id,
                local_path,
                remote_name,
                workspace,
                ..
            } => {
                let dst = local_dir.join(local_path);
                if let Some(parent) = dst.parent() {
                    fs::create_dir_all(parent)?;
                }
                if let Some(stub) = workspace.as_ref().and_then(|w| w.stub_json.as_ref()) {
                    fs::write(&dst, stub.as_bytes())?;
                } else {
                    let src_rel = remote_id_to_rel
                        .get(file_id)
                        .map(String::as_str)
                        .unwrap_or(remote_name.as_str());
                    let src = remote_dir.join(src_rel);
                    if src.exists() {
                        fs::copy(&src, &dst)?;
                    }
                }
            }
            SyncAction::Upload {
                file_id,
                local_path,
                name,
                ..
            } => {
                let src_rel = local_id_to_rel
                    .get(file_id)
                    .map(String::as_str)
                    .unwrap_or(local_path.as_str());
                let src = local_dir.join(src_rel);
                let dst = remote_dir.join(name);
                if let Some(parent) = dst.parent() {
                    fs::create_dir_all(parent)?;
                }
                if src.exists() {
                    fs::copy(&src, &dst)?;
                }
            }
            SyncAction::UpdateRemote {
                file_id,
                local_path,
                ..
            } => {
                let src_rel = local_id_to_rel
                    .get(file_id)
                    .map(String::as_str)
                    .unwrap_or(local_path.as_str());
                let dst_rel = remote_id_to_rel
                    .get(file_id)
                    .map(String::as_str)
                    .unwrap_or(src_rel);
                let src = local_dir.join(src_rel);
                let dst = remote_dir.join(dst_rel);
                if let Some(parent) = dst.parent() {
                    fs::create_dir_all(parent)?;
                }
                if src.exists() {
                    fs::copy(&src, &dst)?;
                }
            }
            SyncAction::PreserveConflictCopy {
                file_id,
                original_name,
                conflict_copy_name,
                ..
            } => {
                let src_rel = local_id_to_rel
                    .get(file_id)
                    .map(String::as_str)
                    .unwrap_or(original_name.as_str());
                let src = local_dir.join(src_rel);
                let dst_local = local_dir.join(conflict_copy_name);
                let dst_remote = remote_dir.join(conflict_copy_name);
                if src.exists() {
                    if let Some(p) = dst_local.parent() {
                        fs::create_dir_all(p)?;
                    }
                    fs::copy(&src, &dst_local)?;
                    if let Some(p) = dst_remote.parent() {
                        fs::create_dir_all(p)?;
                    }
                    fs::copy(&src, &dst_remote)?;
                }
            }
            SyncAction::TrashLocal {
                file_id,
                local_path,
                ..
            } => {
                let rel = local_id_to_rel
                    .get(file_id)
                    .map(String::as_str)
                    .unwrap_or(local_path.as_str());
                let src = local_dir.join(rel);
                if src.exists() {
                    let trash_dst = local_dir.join(TRASH_DIR).join(rel);
                    if let Some(p) = trash_dst.parent() {
                        fs::create_dir_all(p)?;
                    }
                    fs::rename(&src, &trash_dst)?;
                }
            }
            SyncAction::TrashRemote { file_id, name } => {
                let rel = remote_id_to_rel
                    .get(file_id)
                    .map(String::as_str)
                    .unwrap_or(name.as_str());
                let src = remote_dir.join(rel);
                if src.exists() {
                    let trash_dst = remote_dir.join(TRASH_DIR).join(rel);
                    if let Some(p) = trash_dst.parent() {
                        fs::create_dir_all(p)?;
                    }
                    fs::rename(&src, &trash_dst)?;
                }
            }
            SyncAction::RenameLocal {
                file_id,
                from_name,
                local_path,
                ..
            } => {
                let src_rel = local_id_to_rel
                    .get(file_id)
                    .map(String::as_str)
                    .unwrap_or(from_name.as_str());
                let src = local_dir.join(src_rel);
                let dst = local_dir.join(local_path);
                if src.exists() {
                    if let Some(p) = dst.parent() {
                        fs::create_dir_all(p)?;
                    }
                    fs::rename(&src, &dst)?;
                }
            }
            SyncAction::RenameRemote {
                file_id,
                from_name,
                to_name,
            } => {
                let src_rel = remote_id_to_rel
                    .get(file_id)
                    .map(String::as_str)
                    .unwrap_or(from_name.as_str());
                let src = remote_dir.join(src_rel);
                let dst = remote_dir.join(to_name);
                if src.exists() {
                    if let Some(p) = dst.parent() {
                        fs::create_dir_all(p)?;
                    }
                    fs::rename(&src, &dst)?;
                }
            }
            SyncAction::MoveLocal {
                file_id,
                local_path,
                ..
            } => {
                if let Some(src_rel) = local_id_to_rel.get(file_id) {
                    let src = local_dir.join(src_rel);
                    let dst = local_dir.join(local_path);
                    if src.exists() {
                        if let Some(p) = dst.parent() {
                            fs::create_dir_all(p)?;
                        }
                        fs::rename(&src, &dst)?;
                    }
                }
            }
            SyncAction::MoveRemote { .. }
            | SyncAction::ResolveShortcut { .. }
            | SyncAction::AuditReadOnly { .. } => {}
        }
    }
    Ok(())
}

fn print_human_plan(plan: &SyncPlan) {
    if plan.actions.is_empty() {
        println!("  (up to date — 0 actions)");
        return;
    }
    for action in &plan.actions {
        match action {
            SyncAction::Upload {
                file_id,
                local_path,
                size,
                chunks,
                ..
            } => println!(
                "  UPLOAD       {file_id}  {local_path}  ({size} bytes, {} chunk(s))",
                chunks.len()
            ),
            SyncAction::Download {
                file_id,
                local_path,
                mime_type,
                ..
            } => println!("  DOWNLOAD     {file_id}  {local_path}  [{mime_type}]"),
            SyncAction::UpdateRemote {
                file_id,
                local_path,
                size,
                chunks,
            } => println!(
                "  UPDATE_REM   {file_id}  {local_path}  ({size} bytes, {} chunk(s))",
                chunks.len()
            ),
            SyncAction::UpdateLocal {
                file_id,
                local_path,
                ..
            } => println!("  UPDATE_LOC   {file_id}  {local_path}"),
            SyncAction::RenameLocal {
                file_id,
                from_name,
                to_name,
                local_path,
            } => println!("  RENAME_LOC   {file_id}  {from_name:?} -> {to_name:?} ({local_path})"),
            SyncAction::RenameRemote {
                file_id,
                from_name,
                to_name,
            } => println!("  RENAME_REM   {file_id}  {from_name:?} -> {to_name:?}"),
            SyncAction::MoveLocal {
                file_id,
                from_parent,
                to_parent,
                local_path,
                ..
            } => println!(
                "  MOVE_LOC     {file_id}  {from_parent:?} -> {to_parent:?} ({local_path})"
            ),
            SyncAction::MoveRemote {
                file_id,
                from_parent,
                to_parent,
                ..
            } => println!("  MOVE_REM     {file_id}  {from_parent:?} -> {to_parent:?}"),
            SyncAction::TrashLocal {
                file_id,
                local_path,
                ..
            } => println!("  TRASH_LOC    {file_id}  {local_path}"),
            SyncAction::TrashRemote { file_id, name } => {
                println!("  TRASH_REM    {file_id}  {name}")
            }
            SyncAction::PreserveConflictCopy {
                file_id,
                conflict_copy_name,
                reason,
                ..
            } => println!(
                "  CONFLICT     {file_id}  preserve -> {conflict_copy_name:?} ({reason:?})"
            ),
            SyncAction::ResolveShortcut {
                file_id,
                local_path,
                resolution,
            } => println!("  SHORTCUT     {file_id}  {local_path} -> {resolution:?}"),
            SyncAction::AuditReadOnly {
                file_id,
                local_path,
                attempted_operation,
                required_capability,
                detail,
                ..
            } => println!(
                "  READONLY     {file_id}  {local_path}  op={attempted_operation} missing={required_capability} ({detail})"
            ),
        }
    }
}

fn cmd_search(
    query: &str,
    local_dir: &Path,
    db_path: Option<&Path>,
    json_out: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let resolved_db = db_path
        .map(PathBuf::from)
        .unwrap_or_else(|| local_dir.join(".gdrive-sync.db"));
    let db = SyncDb::open(&resolved_db)?;
    let results = db.search_query(query)?;
    if json_out {
        println!("{}", serde_json::to_string_pretty(&results)?);
    } else {
        println!(
            "Search matched {} item(s) for query: {query}",
            results.len()
        );
        for rec in &results {
            println!(
                "  {}  {:?}  path={}  mime={}  trashed={}  starred={}",
                rec.file_id,
                rec.remote_name,
                rec.local_rel_path.as_deref().unwrap_or("<none>"),
                rec.mime_type,
                rec.trashed,
                rec.starred
            );
        }
    }
    Ok(())
}

fn cmd_trash(action: TrashCommand) -> Result<(), Box<dyn std::error::Error>> {
    match action {
        TrashCommand::List {
            local,
            db,
            drive_url,
            bearer_token,
            json,
        } => {
            let resolved_db = db.unwrap_or_else(|| local.join(".gdrive-sync.db"));
            let items = if let Some(url) = drive_url {
                let mut http_cfg = DriveHttpConfig::with_base_url(url);
                http_cfg.access_token = bearer_token;
                let http = DriveHttpClient::new(http_cfg)?;
                let client =
                    DiskSyncClient::open(&local, &resolved_db, http, SyncPlanConfig::default())?;
                client.list_trash()?
            } else {
                let sync_db = SyncDb::open(&resolved_db)?;
                sync_db.list_trashed_items()?
            };
            if json {
                println!("{}", serde_json::to_string_pretty(&items)?);
            } else {
                println!("Trash ({} item(s)):", items.len());
                for item in &items {
                    println!(
                        "  {}  {:?}  size={}  mime={}",
                        item.file_id, item.remote_name, item.size, item.mime_type
                    );
                }
            }
            Ok(())
        }
        TrashCommand::Restore {
            file_id,
            local,
            drive_url,
            db,
            bearer_token,
            json,
        } => {
            let mut http_cfg = DriveHttpConfig::with_base_url(drive_url);
            http_cfg.access_token = bearer_token;
            let http = DriveHttpClient::new(http_cfg)?;
            let resolved_db = db.unwrap_or_else(|| local.join(".gdrive-sync.db"));
            let mut client =
                DiskSyncClient::open(&local, &resolved_db, http, SyncPlanConfig::default())?;
            let report = client.restore_from_trash(&file_id)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "Restored {} ({:?}) -> {} (disambiguated={}, bytes={})",
                    report.file_id,
                    report.remote_name,
                    report.restored_rel_path,
                    report.disambiguated,
                    report.bytes_restored
                );
            }
            Ok(())
        }
    }
}

fn cmd_share(action: ShareCommand) -> Result<(), Box<dyn std::error::Error>> {
    match action {
        ShareCommand::List {
            target,
            local,
            drive_url,
            db,
            bearer_token,
            json,
        } => {
            let mut http_cfg = DriveHttpConfig::with_base_url(drive_url);
            http_cfg.access_token = bearer_token;
            let http = DriveHttpClient::new(http_cfg)?;
            let resolved_db = db.unwrap_or_else(|| local.join(".gdrive-sync.db"));
            let client =
                DiskSyncClient::open(&local, &resolved_db, http, SyncPlanConfig::default())?;
            let perms = client.list_permissions(&target)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&perms)?);
            } else {
                println!("Permissions for {target} ({} entry/entries):", perms.len());
                for p in &perms {
                    println!(
                        "  {}  type={}  role={}  email={:?}  domain={:?}",
                        p.id,
                        p.permission_type.as_str(),
                        p.role.as_str(),
                        p.email_address,
                        p.domain
                    );
                }
            }
            Ok(())
        }
        ShareCommand::Grant {
            target,
            perm_type,
            role,
            email,
            domain,
            allow_file_discovery,
            local,
            drive_url,
            db,
            bearer_token,
            json,
        } => {
            let req = PermissionGrantRequest {
                permission_type: PermissionType::parse_str(&perm_type)?,
                role: PermissionRole::parse_str(&role)?,
                email_address: email,
                domain,
                allow_file_discovery,
            };
            let mut http_cfg = DriveHttpConfig::with_base_url(drive_url);
            http_cfg.access_token = bearer_token;
            let http = DriveHttpClient::new(http_cfg)?;
            let resolved_db = db.unwrap_or_else(|| local.join(".gdrive-sync.db"));
            let mut client =
                DiskSyncClient::open(&local, &resolved_db, http, SyncPlanConfig::default())?;
            let granted = client.grant_permission(&target, &req)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&granted)?);
            } else {
                println!(
                    "Granted permission {} on {} (type={}, role={})",
                    granted.id,
                    target,
                    granted.permission_type.as_str(),
                    granted.role.as_str()
                );
            }
            Ok(())
        }
        ShareCommand::Revoke {
            target,
            permission_id,
            local,
            drive_url,
            db,
            bearer_token,
            json,
        } => {
            let mut http_cfg = DriveHttpConfig::with_base_url(drive_url);
            http_cfg.access_token = bearer_token;
            let http = DriveHttpClient::new(http_cfg)?;
            let resolved_db = db.unwrap_or_else(|| local.join(".gdrive-sync.db"));
            let mut client =
                DiskSyncClient::open(&local, &resolved_db, http, SyncPlanConfig::default())?;
            client.revoke_permission(&target, &permission_id)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "target": target,
                        "permission_id": permission_id,
                        "revoked": true
                    }))?
                );
            } else {
                println!("Revoked permission {permission_id} on {target}");
            }
            Ok(())
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn cmd_scrub(
    local_dir: &Path,
    db_path: Option<&Path>,
    cas_dir: Option<PathBuf>,
    drive_url: Option<&str>,
    bearer_token: Option<String>,
    repair: bool,
    rehydrate: bool,
    json_out: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let resolved_db = db_path
        .map(PathBuf::from)
        .unwrap_or_else(|| local_dir.join(".gdrive-sync.db"));
    let mut db = SyncDb::open(&resolved_db)?;
    let live_http = match drive_url {
        Some(url) => {
            let mut cfg = DriveHttpConfig::with_base_url(url);
            cfg.access_token = bearer_token;
            Some(DriveHttpClient::new(cfg)?)
        }
        None => None,
    };
    let opts = ScrubOptions {
        cas_dir,
        repair,
        rehydrate,
    };
    let report = run_scrub(local_dir, &mut db, live_http.as_ref(), &opts)?;
    if json_out {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "Scrub (healthy={}, scanned={}, ok={}, findings={}, cas_scanned={}, cas_corrupt={}, queued={}, rehydrated={})",
            report.healthy,
            report.files_scanned,
            report.files_verified_ok,
            report.findings.len(),
            report.cas_blobs_scanned,
            report.cas_blobs_corrupt.len(),
            report.queued_rehydration_ids.len(),
            report.rehydrated_ids.len()
        );
    }
    Ok(())
}

fn cmd_sync_all(
    config_path: &Path,
    max_concurrency: Option<usize>,
    accounts: &[String],
    json_out: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let cfg = load_accounts_toml(config_path)?;
    let opts = SyncAllOptions {
        max_concurrency,
        account_filter: accounts.iter().cloned().collect::<BTreeSet<_>>(),
        ..SyncAllOptions::default()
    };
    let report = sync_all_accounts(&cfg, &opts)?;
    if json_out {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "SyncAll (configured={}, attempted={}, succeeded={}, failed={}, skipped={}, peak_concurrency={}/{})",
            report.total_configured,
            report.attempted,
            report.succeeded,
            report.failed,
            report.skipped_disabled,
            report.peak_concurrency_observed,
            report.max_concurrent_accounts
        );
        for acct in &report.accounts {
            if acct.ok {
                let actions = acct
                    .report
                    .as_ref()
                    .map(|r| r.actions_executed)
                    .unwrap_or(0);
                println!(
                    "  [OK] {} ({}) actions_executed={}",
                    acct.account_id,
                    acct.kind.as_str(),
                    actions
                );
            } else {
                println!(
                    "  [ERR] {} ({}) {}",
                    acct.account_id,
                    acct.kind.as_str(),
                    acct.error.as_deref().unwrap_or("unknown error")
                );
            }
        }
    }
    Ok(())
}

fn cmd_status_all(
    config_path: &Path,
    refresh_quota: bool,
    accounts: &[String],
    json_out: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let cfg = load_accounts_toml(config_path)?;
    let opts = StatusAllOptions {
        refresh_quota,
        account_filter: accounts.iter().cloned().collect::<BTreeSet<_>>(),
    };
    let report = collect_all_accounts_status(&cfg, &opts)?;
    if json_out {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "StatusAll (accounts={}, enabled={}, healthy={}, errored={}, total_items={}, conflicts={}, cache_bytes={})",
            report.total_accounts,
            report.enabled_accounts,
            report.healthy_accounts,
            report.errored_accounts,
            report.total_items,
            report.total_unresolved_conflicts,
            report.total_cache_resident_bytes
        );
        for entry in &report.accounts {
            if let Some(ref st) = entry.status {
                println!(
                    "  [OK] {} ({}) items={} active_files={} shared_drives={} conflicts={}",
                    entry.account_id,
                    entry.kind.as_str(),
                    st.total_items,
                    st.active_files,
                    st.shared_drives.len(),
                    st.unresolved_conflicts
                );
            } else {
                println!(
                    "  [ERR] {} ({}) {}",
                    entry.account_id,
                    entry.kind.as_str(),
                    entry.error.as_deref().unwrap_or("unavailable")
                );
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn cmd_migrate_mode(
    target_mode: SyncMode,
    local_dir: &Path,
    db_path: Option<&Path>,
    drive_url: Option<&str>,
    bearer_token: Option<String>,
    cas_dir: Option<PathBuf>,
    pin_paths: Vec<String>,
    evict_lru: bool,
    max_cache_mb: Option<u64>,
    max_cache_bytes: Option<u64>,
    json_out: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let resolved_db = db_path
        .map(PathBuf::from)
        .unwrap_or_else(|| local_dir.join(".gdrive-sync.db"));
    let mut db = SyncDb::open(&resolved_db)?;
    let live_http = match drive_url {
        Some(url) => {
            let mut cfg = DriveHttpConfig::with_base_url(url);
            cfg.access_token = bearer_token;
            Some(DriveHttpClient::new(cfg)?)
        }
        None => None,
    };
    let effective_budget =
        max_cache_bytes.or_else(|| max_cache_mb.map(|mb| mb.saturating_mul(1024 * 1024)));
    let opts = MigrateModeOptions {
        target_mode,
        pin_paths,
        evict_lru,
        max_cache_bytes: effective_budget,
        cas_dir,
        strict_integrity: true,
        crash_after_files: None,
    };
    let report = migrate_sync_mode(local_dir, &mut db, live_http.as_ref(), &opts)?;
    if json_out {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "MigrateMode ({:?} -> {:?}, completed={}, resumed={}, noop={}, verified={}, cas_ingested={}, dehydrated={}, hydrated_cas={}, hydrated_http={}, pinned={}, dirty_preserved={}, integrity_failed={})",
            report.from_mode,
            report.to_mode,
            report.completed,
            report.resumed_from_crash,
            report.noop_already_in_target,
            report.files_verified_sha256_md5,
            report.files_ingested_to_cas,
            report.files_dehydrated_to_stub,
            report.files_hydrated_from_cas,
            report.files_hydrated_from_http,
            report.files_pinned_offline,
            report.dirty_preserved_ids.len(),
            report.integrity_failed_ids.len()
        );
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn cmd_merge(
    base_path: &Path,
    local_path: &Path,
    remote_path: &Path,
    out_path: Option<&Path>,
    format: MergeFormat,
    primary_key: Option<String>,
    inline_markers: bool,
    json_out: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let base_bytes = fs::read(base_path)?;
    let local_bytes = fs::read(local_path)?;
    let remote_bytes = fs::read(remote_path)?;
    let file_name = local_path
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "file".to_string());
    let cfg = SemanticMergeConfig {
        format,
        text_fallback: if inline_markers {
            ConflictFallbackPolicy::InlineMarkers
        } else {
            ConflictFallbackPolicy::ConflictCopy
        },
        csv: CsvMergeConfig {
            primary_key_column: primary_key,
            ..CsvMergeConfig::default()
        },
    };
    let result = semantic_merge_3way(
        &file_name,
        MIME_OCTET_STREAM,
        &base_bytes,
        &local_bytes,
        &remote_bytes,
        &cfg,
    );
    if let (Some(dest), Some(bytes)) = (out_path, result.merged_bytes.as_ref()) {
        if let Some(parent) = dest.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        fs::write(dest, bytes)?;
    }
    if json_out {
        println!("{}", serde_json::to_string_pretty(&result)?);
    } else {
        println!(
            "Merge (format={:?}, outcome={:?}, local_edits={}, remote_edits={}, conflicts={})",
            result.format,
            result.outcome,
            result.changes_from_local,
            result.changes_from_remote,
            result.conflicts.len()
        );
    }
    if result.outcome == MergeOutcome::Conflict {
        return Err(format!(
            "semantic merge detected {} conflict(s)",
            result.conflicts.len()
        )
        .into());
    }
    Ok(())
}

fn resolve_vault_passphrase(
    passphrase: Option<String>,
    passphrase_env: Option<String>,
) -> Result<String, Box<dyn std::error::Error>> {
    if let Some(p) = passphrase {
        if p.is_empty() {
            return Err("vault passphrase must not be empty".into());
        }
        return Ok(p);
    }
    if let Some(var) = passphrase_env {
        let val = std::env::var(&var)
            .map_err(|_| format!("environment variable {var:?} for vault passphrase is not set"))?;
        if val.is_empty() {
            return Err(format!("environment variable {var:?} is empty").into());
        }
        return Ok(val);
    }
    Err("provide either `--passphrase <SECRET>` or `--passphrase-env <ENV_VAR>`".into())
}

#[allow(clippy::too_many_arguments)]
fn cmd_vault_init(
    local_dir: &Path,
    folder: &str,
    passphrase: Option<String>,
    passphrase_env: Option<String>,
    encoding_str: &str,
    chunking_str: &str,
    chunk_size: usize,
    kdf_iterations: u32,
    json_out: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let secret = resolve_vault_passphrase(passphrase, passphrase_env)?;
    let opts = VaultInitOptions {
        filename_encoding: FilenameEncoding::parse_str(encoding_str)?,
        chunking_mode: VaultChunkingMode::parse_str(chunking_str)?,
        chunk_size_bytes: chunk_size,
        kdf_iterations,
        ..VaultInitOptions::default()
    };
    let report = vault_init(local_dir, folder, &secret, &opts)?;
    if json_out {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "VaultInit (vault_id={}, prefix={}, encoding={}, chunking={}, kdf_iterations={}, manifest={})",
            report.vault_id,
            report.encrypted_prefix,
            report.filename_encoding.as_str(),
            report.chunking_mode.as_str(),
            report.kdf_iterations,
            report.manifest_path
        );
    }
    Ok(())
}

fn cmd_vault_verify(
    local_dir: &Path,
    folder: &str,
    passphrase: Option<String>,
    passphrase_env: Option<String>,
    encrypted_dir: Option<&Path>,
    json_out: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let secret = resolve_vault_passphrase(passphrase, passphrase_env)?;
    let report = vault_verify(local_dir, folder, &secret, encrypted_dir)?;
    if json_out {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "VaultVerify (valid={}, vault_id={}, passphrase_verified={}, files_checked={}, files_valid={}, files_failed={}, chunks={}, plaintext_bytes={})",
            report.valid,
            report.vault_id,
            report.passphrase_verified,
            report.files_checked,
            report.files_valid,
            report.files_failed,
            report.total_chunks_verified,
            report.total_plaintext_bytes
        );
    }
    if !report.valid {
        return Err(report
            .error
            .unwrap_or_else(|| "vault verification failed".to_string())
            .into());
    }
    Ok(())
}

fn cmd_throttle(action: ThrottleCommand) -> Result<(), Box<dyn std::error::Error>> {
    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    match action {
        ThrottleCommand::Status {
            local,
            db: db_path,
            json,
        } => {
            let resolved_db = db_path.unwrap_or_else(|| local.join(".gdrive-sync.db"));
            let db = SyncDb::open(&resolved_db)?;
            let persisted = db.load_throttle_state()?;
            let throttler = ScheduledThrottler::from_persisted(persisted, now_secs)?;
            let snap = throttler.status_at(now_secs);
            if json {
                println!("{}", serde_json::to_string_pretty(&snap)?);
            } else {
                println!(
                    "ThrottleStatus (paused={}, upload_paused={}, download_paused={}, window={:?}, upload_bps={:?}, download_bps={:?}, local_time={} {}, windows={})",
                    snap.paused,
                    snap.upload_paused,
                    snap.download_paused,
                    snap.active_window,
                    snap.effective_upload_bps,
                    snap.effective_download_bps,
                    snap.weekday.as_str(),
                    snap.local_hhmm,
                    snap.window_count
                );
            }
            Ok(())
        }
        ThrottleCommand::Pause {
            local,
            db: db_path,
            direction,
            reason,
            duration_secs,
            json,
        } => {
            let resolved_db = db_path.unwrap_or_else(|| local.join(".gdrive-sync.db"));
            let mut db = SyncDb::open(&resolved_db)?;
            let persisted = db.load_throttle_state()?;
            let throttler = ScheduledThrottler::from_persisted(persisted, now_secs)?;
            let resume_at = duration_secs.map(|d| now_secs.saturating_add(d));
            let next_state = match direction.trim().to_ascii_lowercase().as_str() {
                "all" | "both" => throttler.pause_all(reason, now_secs, resume_at),
                "upload" | "up" => throttler.pause_direction(
                    TransferDirection::Upload,
                    reason,
                    now_secs,
                    resume_at,
                ),
                "download" | "down" => throttler.pause_direction(
                    TransferDirection::Download,
                    reason,
                    now_secs,
                    resume_at,
                ),
                other => {
                    return Err(format!(
                        "invalid direction {other:?} (expected all, upload, or download)"
                    )
                    .into());
                }
            };
            db.save_throttle_state(&next_state)?;
            let snap = throttler.status_at(now_secs);
            if json {
                println!("{}", serde_json::to_string_pretty(&snap)?);
            } else {
                println!(
                    "ThrottlePause (paused={}, upload_paused={}, download_paused={}, resume_at={:?})",
                    snap.paused, snap.upload_paused, snap.download_paused, snap.resume_at_epoch_secs
                );
            }
            Ok(())
        }
        ThrottleCommand::Resume {
            local,
            db: db_path,
            json,
        } => {
            let resolved_db = db_path.unwrap_or_else(|| local.join(".gdrive-sync.db"));
            let mut db = SyncDb::open(&resolved_db)?;
            let persisted = db.load_throttle_state()?;
            let throttler = ScheduledThrottler::from_persisted(persisted, now_secs)?;
            let next_state = throttler.resume_all(now_secs);
            db.save_throttle_state(&next_state)?;
            let snap = throttler.status_at(now_secs);
            if json {
                println!("{}", serde_json::to_string_pretty(&snap)?);
            } else {
                println!(
                    "ThrottleResume (paused={}, upload_bps={:?}, download_bps={:?})",
                    snap.paused, snap.effective_upload_bps, snap.effective_download_bps
                );
            }
            Ok(())
        }
        ThrottleCommand::SetSchedule {
            local,
            db: db_path,
            daytime_upload_bps,
            daytime_download_bps,
            offpeak_upload_bps,
            offpeak_download_bps,
            utc_offset_minutes,
            json,
        } => {
            let resolved_db = db_path.unwrap_or_else(|| local.join(".gdrive-sync.db"));
            let mut db = SyncDb::open(&resolved_db)?;
            let persisted = db.load_throttle_state()?;
            let throttler = ScheduledThrottler::from_persisted(persisted, now_secs)?;
            let schedule = ThrottleScheduleConfig::daytime_workhours_preset(
                daytime_upload_bps.filter(|&v| v > 0),
                daytime_download_bps.filter(|&v| v > 0),
                offpeak_upload_bps.filter(|&v| v > 0),
                offpeak_download_bps.filter(|&v| v > 0),
                utc_offset_minutes,
            )?;
            let next_state = throttler.set_schedule(schedule, now_secs)?;
            db.save_throttle_state(&next_state)?;
            let snap = throttler.status_at(now_secs);
            if json {
                println!("{}", serde_json::to_string_pretty(&snap)?);
            } else {
                println!(
                    "ThrottleScheduleUpdated (windows={}, active_window={:?}, upload_bps={:?}, download_bps={:?})",
                    snap.window_count,
                    snap.active_window,
                    snap.effective_upload_bps,
                    snap.effective_download_bps
                );
            }
            Ok(())
        }
    }
}

fn resolve_lan_psk(
    psk: Option<String>,
    psk_env: Option<String>,
) -> Result<String, Box<dyn std::error::Error>> {
    if let Some(val) = psk {
        if val.is_empty() {
            return Err("--psk must not be empty".into());
        }
        return Ok(val);
    }
    if let Some(env_name) = psk_env {
        let val = std::env::var(&env_name)
            .map_err(|_| format!("environment variable {env_name:?} is not set"))?;
        if val.is_empty() {
            return Err(format!("environment variable {env_name:?} is empty").into());
        }
        return Ok(val);
    }
    Err("must supply --psk or --psk-env for authenticated LAN peer sync".into())
}

fn resolve_db_from_args(
    local: Option<&Path>,
    db: Option<&Path>,
) -> Result<PathBuf, Box<dyn std::error::Error>> {
    if let Some(p) = db {
        return Ok(p.to_path_buf());
    }
    if let Some(root) = local {
        return Ok(root.join(".gdrive-sync.db"));
    }
    Err("must supply either --db <PATH> or --local <DIR>".into())
}

#[allow(clippy::too_many_arguments)]
fn cmd_lan_serve(
    local: Option<&Path>,
    cas_dir: Option<&Path>,
    listen: &str,
    workspace_id: &str,
    peer_id: &str,
    psk: Option<String>,
    psk_env: Option<String>,
    max_requests: Option<usize>,
    timeout_secs: u64,
    json_out: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let secret = resolve_lan_psk(psk, psk_env)?;
    let cas_root = match (local, cas_dir) {
        (_, Some(explicit)) => explicit.to_path_buf(),
        (Some(root), None) => resolve_lan_cas_dir(root, None),
        (None, None) => return Err("lan-serve requires --local <DIR> or --cas-dir <DIR>".into()),
    };
    let config = LanPeerConfig {
        peer_id: peer_id.to_string(),
        workspace_id: workspace_id.to_string(),
        psk: secret,
        bind_addr: listen.to_string(),
        timeout_secs,
        max_connections: max_requests,
        inject_corrupt_chunk: None,
        inject_wrong_server_psk: None,
    };
    let stop = Arc::new(AtomicBool::new(false));
    let (bound_addr, stats) =
        LanSyncServer::serve_blocking(&cas_root, FastCdcConfig::default(), config, stop)?;
    if json_out {
        let out = serde_json::json!({
            "bound_addr": bound_addr.to_string(),
            "peer_id": peer_id,
            "workspace_id": workspace_id,
            "stats": stats,
        });
        println!("{}", serde_json::to_string_pretty(&out)?);
    } else {
        println!(
            "LanServeFinished (addr={}, connections={}, auth_ok={}, auth_fail={}, chunks_served={}, bytes_served={})",
            bound_addr,
            stats.connections_accepted,
            stats.auth_successes,
            stats.auth_failures,
            stats.chunks_served,
            stats.bytes_served
        );
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn cmd_lan_pull(
    peer: &str,
    file_id: &str,
    local: Option<&Path>,
    cas_dir: Option<&Path>,
    db_path: Option<&Path>,
    out_path: Option<&Path>,
    workspace_id: &str,
    peer_id: &str,
    psk: Option<String>,
    psk_env: Option<String>,
    timeout_secs: u64,
    actor: &str,
    record_audit: bool,
    json_out: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let secret = resolve_lan_psk(psk, psk_env)?;
    let peer_addr: std::net::SocketAddr = peer
        .parse()
        .map_err(|e| format!("invalid --peer socket address {peer:?}: {e}"))?;
    let cas_root = match (local, cas_dir) {
        (_, Some(explicit)) => explicit.to_path_buf(),
        (Some(root), None) => resolve_lan_cas_dir(root, None),
        (None, None) => return Err("lan-pull requires --local <DIR> or --cas-dir <DIR>".into()),
    };

    let mut local_store = CdcChunkStore::open(&cas_root, FastCdcConfig::default())?;
    let client = LanSyncClient::new(peer_id, workspace_id, secret, timeout_secs)?;

    let resolved_db = db_path
        .map(Path::to_path_buf)
        .or_else(|| local.map(|root| root.join(".gdrive-sync.db")));
    let should_audit = record_audit || resolved_db.as_ref().is_some_and(|p| p.exists());

    let report = if should_audit {
        if let Some(ref db_file) = resolved_db {
            let mut db = SyncDb::open(db_file)?;
            let logical_path = out_path
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_else(|| file_id.to_string());
            let audit_ctx = LanPullAuditContext {
                actor,
                logical_path: &logical_path,
            };
            let res = client.pull_file_by_id_audited(
                peer_addr,
                &mut local_store,
                &mut db,
                file_id,
                &audit_ctx,
                out_path,
            )?;
            res.report
        } else {
            let (rep, _) =
                client.pull_file_by_id(peer_addr, &mut local_store, file_id, out_path)?;
            rep
        }
    } else {
        let (rep, _) = client.pull_file_by_id(peer_addr, &mut local_store, file_id, out_path)?;
        rep
    };

    if json_out {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "LanPull (file_id={}, peer={}, reconstructed={}, chunks={}/{}, local_have={}, lan_pulled={}, lan_bytes={}, drive_api_bytes={}, wan_offload={:.2}%)",
            report.file_id,
            report.peer_addr,
            report.fully_reconstructed,
            report.local_have_chunks + report.lan_pulled_chunks,
            report.unique_chunks,
            report.local_have_chunks,
            report.lan_pulled_chunks,
            report.lan_bytes_received,
            report.drive_api_bytes_downloaded,
            report.wan_offload_bps as f64 / 100.0
        );
    }
    if !report.fully_reconstructed {
        return Err(format!(
            "LAN peer {} missing {} chunk(s) for file_id {:?}",
            report.peer_addr, report.missing_on_peer_chunks, report.file_id
        )
        .into());
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn cmd_audit_log(
    local: Option<&Path>,
    db_path: Option<&Path>,
    since: Option<String>,
    until: Option<String>,
    raw_actions: Vec<String>,
    actor: Option<String>,
    path_prefix: Option<String>,
    limit: Option<usize>,
    export: Option<String>,
    out_path: Option<&Path>,
    json_out: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let resolved_db = resolve_db_from_args(local, db_path)?;
    let mut parsed_actions = Vec::new();
    for raw in raw_actions {
        for part in raw.split(',') {
            let trimmed = part.trim();
            if !trimmed.is_empty() {
                parsed_actions.push(AuditAction::parse(trimmed)?);
            }
        }
    }

    let filter = AuditQueryFilter {
        since,
        until,
        actions: parsed_actions,
        actor,
        path_prefix,
        limit,
    };

    let log = ComplianceAuditLog::open(&resolved_db)?;
    let rendered = if let Some(fmt_raw) = export {
        let fmt = AuditExportFormat::parse(&fmt_raw)?;
        log.export(&filter, fmt)?
    } else if json_out {
        log.export(&filter, AuditExportFormat::Json)?
    } else {
        let entries = log.query(&filter)?;
        let mut lines = Vec::with_capacity(entries.len());
        for e in &entries {
            lines.push(format!(
                "#{} [{}] {} {} {} hash={} entry={}",
                e.seq,
                e.timestamp,
                e.actor,
                e.action,
                e.path,
                e.content_hash,
                e.entry_hash.get(..16).unwrap_or(&e.entry_hash)
            ));
        }
        lines.join("\n")
    };

    if let Some(out) = out_path {
        if let Some(parent) = out.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        fs::write(out, rendered.as_bytes())?;
    } else if !rendered.is_empty() {
        if rendered.ends_with('\n') {
            print!("{rendered}");
        } else {
            println!("{rendered}");
        }
    }
    Ok(())
}

fn cmd_verify_chain(
    local: Option<&Path>,
    db_path: Option<&Path>,
    expected_head_seq: Option<u64>,
    expected_head_hash: Option<String>,
    json_out: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let resolved_db = resolve_db_from_args(local, db_path)?;
    let anchor = match (expected_head_seq, expected_head_hash) {
        (Some(seq), Some(head_hash)) => Some(AuditChainAnchor { seq, head_hash }),
        (None, None) => None,
        _ => {
            return Err(
                "must provide both --expected-head-seq and --expected-head-hash together".into(),
            );
        }
    };

    let log = ComplianceAuditLog::open(&resolved_db)?;
    let report = log.verify_chain(anchor.as_ref())?;
    if json_out {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "VerifyChain (valid={}, entries={}, first_seq={:?}, last_seq={:?}, head_hash={}, violations={})",
            report.valid,
            report.total_entries,
            report.first_seq,
            report.last_seq,
            report.head_hash,
            report.violations.len()
        );
    }
    if !report.valid {
        return Err(format!(
            "compliance audit chain verification FAILED with {} violation(s)",
            report.violations.len()
        )
        .into());
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn cmd_du(
    local: Option<&Path>,
    db_path: Option<&Path>,
    cas_dir: Option<&Path>,
    path_prefix: Option<String>,
    top: usize,
    duplicates: bool,
    stale_days: Option<u64>,
    conflicts: bool,
    min_overlap_pct: u8,
    reclaim_plan: bool,
    now_raw: Option<String>,
    json_out: bool,
    csv_out: bool,
    out_path: Option<&Path>,
) -> Result<(), Box<dyn std::error::Error>> {
    if min_overlap_pct == 0 || min_overlap_pct >= 100 {
        return Err(format!("--min-overlap-pct must be in 1..=99, got {min_overlap_pct}").into());
    }
    if json_out && csv_out {
        return Err("cannot specify both --json and --csv at the same time".into());
    }

    let resolved_db = resolve_db_from_args(local, db_path)?;
    let db = SyncDb::open(&resolved_db)?;

    let cdc_store = match (cas_dir, local) {
        (Some(explicit), _) => Some(CdcChunkStore::open(explicit, FastCdcConfig::default())?),
        (None, Some(root)) => {
            let candidate = resolve_lan_cas_dir(root, None);
            if candidate.join("cdc").join("cdc-index.json").exists() {
                Some(CdcChunkStore::open(&candidate, FastCdcConfig::default())?)
            } else {
                None
            }
        }
        (None, None) => None,
    };

    let now_epoch_secs = match now_raw {
        Some(raw) => Some(parse_utc_iso8601(&raw)?),
        None => None,
    };

    let opts = ForensicsOptions {
        top_n: top,
        include_duplicates: duplicates || reclaim_plan || csv_out,
        include_near_duplicates: duplicates || reclaim_plan || csv_out,
        stale_days,
        include_conflicts: conflicts || duplicates || reclaim_plan || csv_out,
        build_reclaim_plan: reclaim_plan || csv_out,
        near_duplicate_min_overlap_bps: u64::from(min_overlap_pct) * 100,
        path_prefix,
        now_epoch_secs,
        max_reclaim_actions: DEFAULT_MAX_RECLAIM_ACTIONS,
    };

    let report = analyze_storage_forensics(&db, cdc_store.as_ref(), &opts)?;

    let rendered = if csv_out {
        let plan = report
            .reclaim_plan
            .as_ref()
            .ok_or("reclaim plan was not generated")?;
        render_reclaim_plan_csv(plan)
    } else if json_out {
        serde_json::to_string_pretty(&report)?
    } else {
        render_forensics_summary_text(&report)
    };

    if let Some(out) = out_path {
        if let Some(parent) = out.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        fs::write(out, rendered.as_bytes())?;
    } else if rendered.ends_with('\n') {
        print!("{rendered}");
    } else {
        println!("{rendered}");
    }
    Ok(())
}
