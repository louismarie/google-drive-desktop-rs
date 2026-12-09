#![forbid(unsafe_code)]

use clap::{Parser, Subcommand};
use gdrive_desktop_core::{
    md5_hex, plan_sync_v3, safe_walk_disk_entries, ChangeListPage, DiskSyncClient, DriveFile,
    DriveHttpClient, DriveHttpConfig, DriveTree, MaterializedTree, RootMode, SharedDrive,
    ShortcutResolution, SyncAction, SyncMode, SyncPlan, SyncPlanConfig, SyncSnapshot, TreeConfig,
    WatchConfig, WatchDaemon, WorkspacePolicy, MIME_OCTET_STREAM,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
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
        /// Emit machine-readable JSON summary report on exit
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
        Some(Command::Plan { state, json }) => cmd_plan(&state, json),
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
            json,
        }),
        None => {
            println!(
                "google-drive-desktop-rs v{} — use `plan`, `tree`, `sync`, `hydrate`, `evict-cache`, or `watch` (run `--help` for usage).",
                env!("CARGO_PKG_VERSION")
            );
            Ok(())
        }
    }
}

fn cmd_plan(state_path: &Path, json_out: bool) -> Result<(), Box<dyn std::error::Error>> {
    let raw = fs::read_to_string(state_path)?;
    let snapshot: SyncSnapshot = serde_json::from_str(&raw)?;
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
            drive_id: None,
            shortcut_details: None,
            capabilities: None,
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
            drive_id: None,
            shortcut_details: None,
            capabilities: None,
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
