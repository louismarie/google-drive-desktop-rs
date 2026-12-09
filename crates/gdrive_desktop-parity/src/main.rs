#![forbid(unsafe_code)]

use clap::{Parser, Subcommand};
use gdrive_desktop_core::{
    disambiguate_local_names, is_safe_relative_posix_path, md5_hex, plan_drive_sync,
    plan_resumable_upload, plan_sync_v3, ChangeListPage, CoalescedOp, CoalescerConfig,
    DbItemRecord, DiskSyncClient, DriveFile, DriveHttpClient, DriveHttpConfig, DriveItem,
    DriveTree, EventCoalescer, FileCapabilities, FileMetadataPatch, FsEvent, GDriveError,
    ResumableUploadSession, RootMode, SharedDrive, SharedDriveRole, ShortcutResolution, SimOp,
    SyncAction, SyncDb, SyncPlanConfig, SyncSimulator, SyncSnapshot, TreeConfig, UploadChunk,
    UploadInitRequest, WatchConfig, WatchDaemon, WorkspacePolicy, WorkspaceStub,
    LOCAL_COPIES_DIR_NAME, MIME_GOOGLE_DOC, MIME_GOOGLE_SHEET, MIME_GOOGLE_SLIDES,
    MIME_OCTET_STREAM, MIN_CHUNK_GRANULARITY, MY_DRIVE_TOKEN_KEY,
};
use gdrive_desktop_parity::LiveMockDriveServer;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};
use tempfile::TempDir;

#[derive(Debug, Parser)]
#[command(name = "gdrive_desktop-parity")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    Verify {
        #[arg(long)]
        strict: bool,
        #[arg(long)]
        live_oracle: bool,
    },
    Bench,
}

#[derive(Debug, Deserialize)]
struct Manifest {
    repo: String,
    upstream: String,
    cases: Vec<ManifestCase>,
}

#[derive(Debug, Deserialize)]
struct ManifestCase {
    id: String,
    description: String,
    fixture: String,
}

#[derive(Debug, Serialize)]
struct CaseReport {
    id: String,
    description: String,
    passed: bool,
    elapsed_us: u128,
    detail: String,
}

#[derive(Debug, Serialize)]
struct ParityReport {
    repo: String,
    upstream: String,
    passed: usize,
    total: usize,
    pass_rate_pct: f64,
    live_oracle: bool,
    cases: Vec<CaseReport>,
}

#[derive(Debug, Deserialize)]
struct TreeMaterializeFixture {
    #[serde(default)]
    shared_drives: Vec<SharedDrive>,
    files: Vec<DriveFile>,
    #[serde(default)]
    config: TreeConfig,
    expected_paths: BTreeMap<String, String>,
    #[serde(default)]
    expected_shortcuts: Option<BTreeMap<String, ShortcutResolution>>,
    #[serde(default)]
    expected_stubs: Option<BTreeMap<String, WorkspaceStub>>,
    #[serde(default)]
    expected_export_mimes: Option<BTreeMap<String, String>>,
    #[serde(default)]
    expected_parent_cycles: Option<Vec<Vec<String>>>,
    #[serde(default)]
    expected_orphans: Option<Vec<String>>,
    #[serde(default)]
    expected_remote_names: Option<BTreeMap<String, String>>,
}

#[derive(Debug, Deserialize)]
struct SyncV3Fixture {
    snapshot: SyncSnapshot,
    expected_actions: Vec<SyncAction>,
}

#[derive(Debug, Deserialize)]
struct ChangeStreamFixture {
    #[serde(default)]
    shared_drives: Vec<SharedDrive>,
    pages: Vec<ChangeListPage>,
    #[serde(default)]
    config: TreeConfig,
    expected_final_token: String,
    expected_paths: BTreeMap<String, String>,
    #[serde(default)]
    expected_absent_ids: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct ResumableChunkCase {
    total_bytes: u64,
    chunk_size: u64,
    expected_chunks: Vec<UploadChunk>,
}

#[derive(Debug, Deserialize)]
struct ResumableChunksFixture {
    cases: Vec<ResumableChunkCase>,
}

#[derive(Debug, Deserialize)]
struct SimCrashFixture {
    clients: Vec<String>,
    #[serde(default = "default_page_size")]
    page_size: usize,
    ops: Vec<SimOp>,
    expected_min_crashes_recovered: usize,
    expected_surviving_hashes: Vec<String>,
}

fn default_page_size() -> usize {
    2
}

#[derive(Debug, Deserialize)]
struct ScaleTreeFixture {
    folder_count: usize,
    file_count: usize,
    expected_total_entries: usize,
}

#[derive(Debug, Deserialize)]
struct SqliteWalFixture {
    #[serde(default)]
    page_tokens: BTreeMap<String, String>,
    #[serde(default)]
    items: Vec<DbItemRecord>,
    #[serde(default)]
    resumable_sessions: Vec<ResumableUploadSession>,
    #[serde(default)]
    test_atomic_rollback: bool,
    #[serde(default)]
    progress_updates: BTreeMap<String, u64>,
}

#[derive(Debug, Deserialize)]
struct SeededFileSpec {
    file: DriveFile,
    #[serde(default)]
    content: String,
}

#[derive(Debug, Deserialize)]
struct HttpLiveChangesFixture {
    #[serde(default)]
    shared_drives: Vec<SharedDrive>,
    seeded_files: Vec<SeededFileSpec>,
    forced_page_size: usize,
    expected_min_pages: usize,
    expected_total_changes: usize,
    #[serde(default)]
    shared_drive_filter: Option<String>,
    #[serde(default)]
    expected_filtered_changes: Option<usize>,
}

#[derive(Debug, Deserialize)]
struct HttpResumableCrashFixture {
    file_name: String,
    payload_bytes: usize,
    chunk_size: u64,
    crash_after_chunks: usize,
    expected_min_308: usize,
}

#[derive(Debug, Deserialize)]
struct FaultSpec {
    status: u16,
    body: String,
}

#[derive(Debug, Deserialize)]
struct HttpBackoffFixture {
    faults: Vec<FaultSpec>,
    expected_retries: usize,
}

#[derive(Debug, Deserialize)]
struct HttpDownloadMd5Fixture {
    clean_content: String,
    corrupt_content: String,
}

#[derive(Debug, Deserialize)]
struct HttpWorkspaceExportFixture {
    docs: Vec<SeededFileSpec>,
    expected_stub_extensions: BTreeMap<String, String>,
    expected_export_mimes: BTreeMap<String, String>,
}

#[derive(Debug, Deserialize)]
struct HttpPatchOpsFixture {
    initial_name: String,
    renamed_to: String,
    from_folder_id: String,
    to_folder_id: String,
    trash_after_move: bool,
}

#[derive(Debug, Deserialize)]
struct LiveTwoClientDiskFixture {
    scenario: String,
}

#[derive(Debug, Deserialize)]
struct ExpectedBatchSpec {
    ops: BTreeMap<String, CoalescedOp>,
    transient_ignored: usize,
    ephemeral_cancelled: usize,
}

#[derive(Debug, Deserialize)]
struct WatchCoalescerFixture {
    config: CoalescerConfig,
    events: Vec<FsEvent>,
    expected_batches: Vec<ExpectedBatchSpec>,
}

#[derive(Debug, Deserialize)]
struct LiveWatchDaemonFixture {
    scenario: String,
}

#[derive(Debug, Deserialize)]
struct RoleMatrixEntry {
    role: SharedDriveRole,
    can_edit: bool,
    can_delete: bool,
    can_trash: bool,
    can_rename: bool,
    can_add_children: bool,
    can_move_item_within_drive: bool,
}

#[derive(Debug, Deserialize)]
struct SharedDriveRoleMatrixFixture {
    roles: Vec<RoleMatrixEntry>,
}

#[derive(Debug, Deserialize)]
struct LiveHttpReadOnlySharedDriveFixture {
    test_dynamic_403_downgrade: bool,
}

#[derive(Debug, Deserialize)]
struct HttpExpiredTokenResyncFixture {
    status: u16,
    scope: String,
    protect_dirty_local_edit: bool,
}

#[derive(Debug, Deserialize)]
struct MaliciousFileEntry {
    id: String,
    name: String,
    content: String,
}

#[derive(Debug, Deserialize)]
struct SecurityMaliciousApiFixture {
    malicious_files: Vec<MaliciousFileEntry>,
}

fn build_scale_tree(folder_count: usize, file_count: usize) -> DriveTree {
    let sds = vec![
        SharedDrive::new("sd_eng", "Engineering"),
        SharedDrive::new("sd_ops", "Operations"),
    ];
    let mut files = Vec::with_capacity(folder_count + file_count);
    for d in 0..folder_count {
        let drive = match d % 3 {
            1 => Some("sd_eng"),
            2 => Some("sd_ops"),
            _ => None,
        };
        let mut folder = DriveFile::folder(format!("dir_{d:04}"), format!("Project_{}", d % 12));
        if let Some(sd) = drive {
            folder.drive_id = Some(sd.into());
            folder.parents = vec![sd.into()];
        }
        files.push(folder);
    }

    for i in 0..file_count {
        let dir_idx = i % folder_count.max(1);
        let drive = match dir_idx % 3 {
            1 => Some("sd_eng"),
            2 => Some("sd_ops"),
            _ => None,
        };
        let mut file = match i % 20 {
            0 => DriveFile::regular(
                format!("f_{i:05}"),
                format!("Spec_{}", i % 25),
                format!("md5_{i}"),
            )
            .with_mime_type(MIME_GOOGLE_DOC),
            1 => DriveFile::regular(
                format!("f_{i:05}"),
                format!("Budget_{}", i % 25),
                format!("md5_{i}"),
            )
            .with_mime_type(MIME_GOOGLE_SHEET),
            2 => DriveFile::regular(
                format!("f_{i:05}"),
                format!("Deck_{}", i % 25),
                format!("md5_{i}"),
            )
            .with_mime_type(MIME_GOOGLE_SLIDES),
            3 if i > 0 => DriveFile::shortcut(
                format!("f_{i:05}"),
                format!("Shortcut_{}", i % 15),
                format!("f_{:05}", i - 1),
                None,
            ),
            _ => DriveFile::regular(
                format!("f_{i:05}"),
                format!("Report_{}.pdf", i % 18),
                format!("md5_{i}"),
            )
            .with_size(4096 + (i as u64)),
        };
        if folder_count > 0 {
            file.parents = vec![format!("dir_{dir_idx:04}")];
        }
        if let Some(sd) = drive {
            file.drive_id = Some(sd.into());
        }
        files.push(file);
    }

    DriveTree::from_files(&files, &sds)
}

fn eval_fixture(fixture: serde_json::Value) -> Result<(bool, String), Box<dyn std::error::Error>> {
    if let Some(kind) = fixture.get("kind").and_then(|v| v.as_str()) {
        return match kind {
            "tree_materialize" => eval_tree_materialize(fixture),
            "sync_v3" => eval_sync_v3(fixture),
            "change_stream" => eval_change_stream(fixture),
            "resumable_chunks" => eval_resumable_chunks(fixture),
            "sim_crash" => eval_sim_crash(fixture),
            "scale_tree" => eval_scale_tree(fixture),
            "sqlite_wal" => eval_sqlite_wal(fixture),
            "http_live_changes" => eval_http_live_changes(fixture),
            "http_resumable_crash" => eval_http_resumable_crash(fixture),
            "http_backoff" => eval_http_backoff(fixture),
            "http_download_md5" => eval_http_download_md5(fixture),
            "http_workspace_export" => eval_http_workspace_export(fixture),
            "http_patch_ops" => eval_http_patch_ops(fixture),
            "live_two_client_disk" => eval_live_two_client_disk(fixture),
            "watch_coalescer" => eval_watch_coalescer(fixture),
            "live_watch_daemon" => eval_live_watch_daemon(fixture),
            "shared_drive_role_matrix" => eval_shared_drive_role_matrix(fixture),
            "live_http_readonly_shared_drive" => eval_live_http_readonly_shared_drive(fixture),
            "http_expired_token_resync" => eval_http_expired_token_resync(fixture),
            "security_malicious_api_confinement" => eval_security_malicious_api(fixture),
            "security_local_symlink_fifo" => eval_security_local_symlink_fifo(),
            "scale_tree_and_sqlite" => eval_scale_tree_and_sqlite(fixture),
            other => Err(format!("unknown fixture kind: {other}").into()),
        };
    }

    // Backward-compatible v0.1 fixture formats (01 & 02).
    if let Some(rf) = fixture.get("remote_files") {
        let items: Vec<DriveItem> = serde_json::from_value(rf.clone())?;
        let names = disambiguate_local_names(&items);
        let expected: Vec<String> =
            serde_json::from_value(fixture["expected_local_paths"].clone())?;
        Ok((names == expected, format!("names={names:?}")))
    } else {
        let b: Vec<DriveItem> = serde_json::from_value(fixture["baseline"].clone())?;
        let l: Vec<DriveItem> = serde_json::from_value(fixture["local"].clone())?;
        let r: Vec<DriveItem> = serde_json::from_value(fixture["remote"].clone())?;
        let acts = plan_drive_sync(&b, &l, &r);
        let expected: Vec<String> = serde_json::from_value(fixture["expected_actions"].clone())?;
        Ok((acts == expected, format!("actions={acts:?}")))
    }
}

fn eval_tree_materialize(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: TreeMaterializeFixture = serde_json::from_value(fixture)?;
    let tree = DriveTree::from_files(&f.files, &f.shared_drives);
    let mat = tree.materialize(&f.config)?;
    let mat_rescan = tree.materialize(&f.config)?;

    let actual_paths: BTreeMap<String, String> = mat
        .entries
        .iter()
        .map(|(id, e)| (id.clone(), e.local_path.clone()))
        .collect();

    let mut ok = mat.is_bijective() && mat == mat_rescan && actual_paths == f.expected_paths;

    if let Some(exp_sc) = &f.expected_shortcuts {
        if &mat.shortcuts != exp_sc {
            ok = false;
        }
    }
    if let Some(exp_stubs) = &f.expected_stubs {
        for (id, expected_stub) in exp_stubs {
            let actual_stub = mat
                .entries
                .get(id)
                .and_then(|e| e.workspace.as_ref())
                .and_then(|w| w.stub_json.as_deref())
                .and_then(|raw| serde_json::from_str::<WorkspaceStub>(raw).ok());
            if actual_stub.as_ref() != Some(expected_stub) {
                ok = false;
            }
        }
    }
    if let Some(exp_mimes) = &f.expected_export_mimes {
        for (id, expected_mime) in exp_mimes {
            let actual_mime = mat
                .entries
                .get(id)
                .and_then(|e| e.workspace.as_ref())
                .and_then(|w| w.export_mime_type.as_deref());
            if actual_mime != Some(expected_mime.as_str()) {
                ok = false;
            }
        }
    }
    if let Some(exp_cycles) = &f.expected_parent_cycles {
        if &mat.parent_cycles != exp_cycles {
            ok = false;
        }
    }
    if let Some(exp_orphans) = &f.expected_orphans {
        let actual_orphans: Vec<String> = mat.orphaned_ids.iter().cloned().collect();
        if &actual_orphans != exp_orphans {
            ok = false;
        }
    }
    if let Some(exp_remote_names) = &f.expected_remote_names {
        for (id, expected_remote) in exp_remote_names {
            let actual_remote = mat.entries.get(id).map(|e| e.remote_name.as_str());
            if actual_remote != Some(expected_remote.as_str()) {
                ok = false;
            }
        }
    }

    let detail = format!(
        "entries={}, bijective={}, shortcuts={}, cycles={}",
        mat.entries.len(),
        mat.is_bijective(),
        mat.shortcuts.len(),
        mat.parent_cycles.len()
    );
    Ok((ok, detail))
}

fn eval_sync_v3(fixture: serde_json::Value) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: SyncV3Fixture = serde_json::from_value(fixture)?;
    let plan = plan_sync_v3(&f.snapshot)?;
    let ok = plan.actions == f.expected_actions
        && plan.remote_tree.is_bijective()
        && plan.local_tree.is_bijective();
    let names: Vec<String> = plan.actions.iter().map(short_action_label).collect();
    Ok((ok, format!("actions={names:?}")))
}

fn short_action_label(a: &SyncAction) -> String {
    match a {
        SyncAction::Upload { file_id, .. } => format!("upload:{file_id}"),
        SyncAction::Download { file_id, .. } => format!("download:{file_id}"),
        SyncAction::UpdateRemote { file_id, .. } => format!("update_remote:{file_id}"),
        SyncAction::UpdateLocal { file_id, .. } => format!("update_local:{file_id}"),
        SyncAction::RenameLocal { file_id, .. } => format!("rename_local:{file_id}"),
        SyncAction::RenameRemote { file_id, .. } => format!("rename_remote:{file_id}"),
        SyncAction::MoveLocal { file_id, .. } => format!("move_local:{file_id}"),
        SyncAction::MoveRemote { file_id, .. } => format!("move_remote:{file_id}"),
        SyncAction::TrashLocal { file_id, .. } => format!("trash_local:{file_id}"),
        SyncAction::TrashRemote { file_id, .. } => format!("trash_remote:{file_id}"),
        SyncAction::PreserveConflictCopy {
            file_id, reason, ..
        } => format!("conflict:{file_id}:{reason:?}"),
        SyncAction::ResolveShortcut { file_id, .. } => format!("shortcut:{file_id}"),
        SyncAction::AuditReadOnly {
            file_id,
            attempted_operation,
            ..
        } => format!("audit_readonly:{file_id}:{attempted_operation}"),
    }
}

fn eval_change_stream(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: ChangeStreamFixture = serde_json::from_value(fixture)?;
    let mut tree = DriveTree::new();
    for sd in f.shared_drives {
        tree.register_shared_drive(sd);
    }
    let summaries = tree.apply_change_pages(&f.pages)?;
    let mat = tree.materialize(&f.config)?;
    let actual_paths: BTreeMap<String, String> = mat
        .entries
        .iter()
        .map(|(id, e)| (id.clone(), e.local_path.clone()))
        .collect();
    let absent_ok = f
        .expected_absent_ids
        .iter()
        .all(|id| !mat.entries.contains_key(id));
    let ok = tree.page_token.as_deref() == Some(f.expected_final_token.as_str())
        && actual_paths == f.expected_paths
        && absent_ok
        && mat.is_bijective();
    Ok((
        ok,
        format!(
            "pages={}, final_token={:?}, active={}",
            summaries.len(),
            tree.page_token,
            mat.entries.len()
        ),
    ))
}

fn eval_resumable_chunks(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: ResumableChunksFixture = serde_json::from_value(fixture)?;
    let mut ok = true;
    let mut total_chunks = 0usize;
    for case in &f.cases {
        let actual = plan_resumable_upload(case.total_bytes, case.chunk_size)?;
        total_chunks += actual.len();
        if actual != case.expected_chunks {
            ok = false;
        }
    }
    Ok((
        ok,
        format!("cases={}, total_chunks={total_chunks}", f.cases.len()),
    ))
}

fn eval_sim_crash(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: SimCrashFixture = serde_json::from_value(fixture)?;
    let client_refs: Vec<&str> = f.clients.iter().map(String::as_str).collect();
    let mut sim =
        SyncSimulator::new(&client_refs, SyncPlanConfig::default()).with_page_size(f.page_size);
    for op in &f.ops {
        sim.apply_op(op)?;
    }
    let report = sim.run_to_convergence(16)?;
    let final_hashes: std::collections::BTreeSet<String> = sim
        .server
        .files
        .values()
        .filter(|file| !file.trashed)
        .filter_map(|file| file.md5_checksum.clone())
        .collect();
    let hashes_ok = f
        .expected_surviving_hashes
        .iter()
        .all(|h| final_hashes.contains(h));
    let ok = report.converged
        && report.all_paths_unique
        && report.zero_silent_data_loss
        && report.total_crashes_recovered >= f.expected_min_crashes_recovered
        && hashes_ok;
    Ok((
        ok,
        format!(
            "converged={}, crashes_recovered={}, active={}, conflicts={}",
            report.converged,
            report.total_crashes_recovered,
            report.active_file_count,
            report.conflict_copy_count
        ),
    ))
}

fn eval_scale_tree(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: ScaleTreeFixture = serde_json::from_value(fixture)?;
    let tree = build_scale_tree(f.folder_count, f.file_count);
    let cfg = TreeConfig {
        root_mode: RootMode::Auto,
        ..TreeConfig::default()
    };
    let t0 = Instant::now();
    let mat1 = tree.materialize(&cfg)?;
    let mat_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let mat2 = tree.materialize(&cfg)?;
    let ok = mat1.entries.len() == f.expected_total_entries && mat1.is_bijective() && mat1 == mat2;
    Ok((
        ok,
        format!(
            "items={}, bijective={}, materialize={mat_ms:.2} ms",
            mat1.entries.len(),
            mat1.is_bijective()
        ),
    ))
}

fn fast_parity_http(base_url: &str, chunk_size: u64) -> Result<DriveHttpClient, GDriveError> {
    let mut cfg = DriveHttpConfig::with_base_url(base_url);
    cfg.chunk_size = chunk_size;
    cfg.initial_backoff_ms = 1;
    cfg.max_backoff_ms = 8;
    cfg.max_retries = 6;
    DriveHttpClient::new(cfg)
}

fn eval_sqlite_wal(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: SqliteWalFixture = serde_json::from_value(fixture)?;
    let tmp = TempDir::new()?;
    let db_path = tmp.path().join("state.db");
    let (wal_ok, rollback_ok) = {
        let mut db = SyncDb::open(&db_path)?;
        let wal_ok = db.journal_mode()?.eq_ignore_ascii_case("wal");

        for (drive_key, tok) in &f.page_tokens {
            let scope = if drive_key == MY_DRIVE_TOKEN_KEY {
                None
            } else {
                Some(drive_key.as_str())
            };
            db.set_page_token(scope, tok)?;
        }
        db.upsert_items_tx(&f.items)?;
        for sess in &f.resumable_sessions {
            db.upsert_upload_session(sess)?;
        }
        for (uri, bytes) in &f.progress_updates {
            db.update_upload_progress(uri, *bytes)?;
        }

        let rollback_ok = if f.test_atomic_rollback {
            let mut bad_tokens = BTreeMap::new();
            bad_tokens.insert(
                MY_DRIVE_TOKEN_KEY.to_string(),
                "rolled_back_999".to_string(),
            );
            let bad_item = DbItemRecord {
                file_id: String::new(),
                parent_id: None,
                drive_id: None,
                remote_name: "invalid".into(),
                local_rel_path: None,
                mime_type: MIME_OCTET_STREAM.into(),
                md5_checksum: None,
                size: 0,
                mtime_ns: 0,
                trashed: false,
                shortcut_target_id: None,
                shortcut_target_mime: None,
                placeholder_mode: None,
                capabilities: None,
            };
            let err = db.commit_sync_state_tx(&[bad_item], &[], &bad_tokens);
            matches!(err, Err(GDriveError::InvalidFileId(_)))
        } else {
            true
        };
        (wal_ok, rollback_ok)
    };

    // Reopen from disk to prove WAL durability across process restart.
    let reopened = SyncDb::open(&db_path)?;
    let tokens_after = reopened.list_page_tokens()?;
    let items_after = reopened.list_items()?;
    let sessions_after = reopened.list_upload_sessions()?;

    let mut expected_sessions = f.resumable_sessions.clone();
    for s in &mut expected_sessions {
        if let Some(&updated) = f.progress_updates.get(&s.session_uri) {
            s.uploaded_bytes = updated;
        }
    }
    expected_sessions.sort_by(|a, b| a.session_uri.cmp(&b.session_uri));
    let mut expected_items = f.items.clone();
    expected_items.sort_by(|a, b| a.file_id.cmp(&b.file_id));

    let ok = wal_ok
        && rollback_ok
        && tokens_after == f.page_tokens
        && items_after == expected_items
        && sessions_after == expected_sessions;
    Ok((
        ok,
        format!(
            "wal={wal_ok}, tokens={}, items={}, sessions={}, rollback_ok={rollback_ok}",
            tokens_after.len(),
            items_after.len(),
            sessions_after.len()
        ),
    ))
}

fn eval_http_live_changes(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: HttpLiveChangesFixture = serde_json::from_value(fixture)?;
    let server = LiveMockDriveServer::start()?;
    server.set_forced_page_size(Some(f.forced_page_size));
    for sd in &f.shared_drives {
        server.register_shared_drive(sd.clone());
    }

    let http = fast_parity_http(&server.base_url(), MIN_CHUNK_GRANULARITY)?;
    let initial_token = http.get_start_page_token(None)?;

    for spec in &f.seeded_files {
        server.seed_file(spec.file.clone(), spec.content.as_bytes().to_vec());
    }

    let all = http.list_all_changes(&initial_token, None, Some(f.forced_page_size))?;
    let mut filtered_ok = true;
    if let (Some(sd), Some(expected_n)) = (&f.shared_drive_filter, f.expected_filtered_changes) {
        let filtered = http.list_all_changes(&initial_token, Some(sd), Some(f.forced_page_size))?;
        filtered_ok = filtered.changes.len() == expected_n;
    }

    let ok = all.pages_fetched >= f.expected_min_pages
        && all.changes.len() == f.expected_total_changes
        && !all.new_start_page_token.is_empty()
        && filtered_ok;
    Ok((
        ok,
        format!(
            "pages={}, changes={}, new_token={}, filtered_ok={filtered_ok}",
            all.pages_fetched,
            all.changes.len(),
            all.new_start_page_token
        ),
    ))
}

fn eval_http_resumable_crash(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: HttpResumableCrashFixture = serde_json::from_value(fixture)?;
    let server = LiveMockDriveServer::start()?;
    let tmp = TempDir::new()?;
    let db_path = tmp.path().join("upload.db");
    let file_path = tmp.path().join(&f.file_name);

    let payload: Vec<u8> = (0..f.payload_bytes)
        .map(|i| ((i * 29 + 7) % 251) as u8)
        .collect();
    let expected_md5 = md5_hex(&payload);
    fs::write(&file_path, &payload)?;

    let req = UploadInitRequest {
        file_id: None,
        name: f.file_name.clone(),
        mime_type: MIME_OCTET_STREAM.into(),
        parent_id: None,
        drive_id: None,
        total_size: payload.len() as u64,
    };

    let http = fast_parity_http(&server.base_url(), f.chunk_size)?;

    let crashed_ok = {
        let mut db = SyncDb::open(&db_path)?;
        let res = http.upload_file_resumable(&mut db, &req, &file_path, Some(f.crash_after_chunks));
        matches!(res, Err(GDriveError::SimulatedCrash { chunks_uploaded }) if chunks_uploaded == f.crash_after_chunks)
            && db.list_upload_sessions()?.len() == 1
    };

    let mut db_restarted = SyncDb::open(&db_path)?;
    let uploaded = http.upload_file_resumable(&mut db_restarted, &req, &file_path, None)?;
    let server_bytes = server.get_content(&uploaded.id).unwrap_or_default();

    let ok = crashed_ok
        && server.status_probe_count() >= 1
        && server.resumable_308_count() >= f.expected_min_308
        && uploaded.md5_checksum.as_deref() == Some(expected_md5.as_str())
        && server_bytes == payload
        && db_restarted.list_upload_sessions()?.is_empty();
    Ok((
        ok,
        format!(
            "crashed_ok={crashed_ok}, probes={}, 308s={}, md5_match={}",
            server.status_probe_count(),
            server.resumable_308_count(),
            uploaded.md5_checksum.as_deref() == Some(expected_md5.as_str())
        ),
    ))
}

fn eval_http_backoff(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: HttpBackoffFixture = serde_json::from_value(fixture)?;
    let server = LiveMockDriveServer::start()?;
    server.seed_file(DriveFile::regular("f_rl", "Quota.txt", ""), b"ok".to_vec());
    for fault in &f.faults {
        server.inject_fault(fault.status, fault.body.clone(), None);
    }

    let http = fast_parity_http(&server.base_url(), MIN_CHUNK_GRANULARITY)?;
    let meta = http.get_file_metadata("f_rl")?;
    let ok = meta.name == "Quota.txt"
        && http.retries_performed() == f.expected_retries
        && server.faults_served_count() == f.expected_retries;
    Ok((
        ok,
        format!(
            "retries={}, faults_served={}",
            http.retries_performed(),
            server.faults_served_count()
        ),
    ))
}

fn eval_http_download_md5(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: HttpDownloadMd5Fixture = serde_json::from_value(fixture)?;
    let server = LiveMockDriveServer::start()?;
    let clean = server.seed_file(
        DriveFile::regular("f_clean", "Clean.bin", ""),
        f.clean_content.as_bytes().to_vec(),
    );
    let bad = server.seed_file(
        DriveFile::regular("f_corrupt", "Corrupt.bin", ""),
        f.corrupt_content.as_bytes().to_vec(),
    );
    server.set_corrupt_download(Some("f_corrupt".to_string()));

    let http = fast_parity_http(&server.base_url(), MIN_CHUNK_GRANULARITY)?;
    let tmp = TempDir::new()?;
    let clean_dest = tmp.path().join("Clean.bin");
    let bad_dest = tmp.path().join("Corrupt.bin");

    let dl = http.download_file_to_path("f_clean", &clean_dest, clean.md5_checksum.as_deref())?;
    let bad_err = http.download_file_to_path("f_corrupt", &bad_dest, bad.md5_checksum.as_deref());

    let ok = fs::read_to_string(&clean_dest)? == f.clean_content
        && Some(dl.md5_hex.as_str()) == clean.md5_checksum.as_deref()
        && matches!(bad_err, Err(GDriveError::ChecksumMismatch { .. }))
        && !bad_dest.exists();
    Ok((
        ok,
        format!(
            "clean_bytes={}, corrupt_rejected={}",
            dl.bytes_written,
            !bad_dest.exists()
        ),
    ))
}

fn eval_http_workspace_export(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: HttpWorkspaceExportFixture = serde_json::from_value(fixture)?;
    let server = LiveMockDriveServer::start()?;
    for spec in &f.docs {
        server.seed_file(spec.file.clone(), spec.content.as_bytes().to_vec());
    }

    let http = fast_parity_http(&server.base_url(), MIN_CHUNK_GRANULARITY)?;
    let tmp = TempDir::new()?;
    let mut ok = true;

    for spec in &f.docs {
        let id = &spec.file.id;
        // 1. Stub mode verification.
        if let Some(ext) = f.expected_stub_extensions.get(id) {
            let stub_path = tmp.path().join(format!("{}.{ext}", spec.file.name));
            http.export_workspace_file_to_path(id, &spec.file.mime_type, None, &stub_path)?;
            let parsed: WorkspaceStub = serde_json::from_str(&fs::read_to_string(&stub_path)?)?;
            if parsed.doc_id != *id || parsed.mime_type != spec.file.mime_type {
                ok = false;
            }
        }
        // 2. Export mode verification.
        if let Some(target_mime) = f.expected_export_mimes.get(id) {
            let export_path = tmp.path().join(format!("{id}_export.bin"));
            http.export_workspace_file_to_path(
                id,
                &spec.file.mime_type,
                Some(target_mime.as_str()),
                &export_path,
            )?;
            let raw = fs::read_to_string(&export_path)?;
            if !raw.contains(target_mime) || !raw.contains(&spec.content) {
                ok = false;
            }
        }
    }

    Ok((ok, format!("workspace_docs_verified={}", f.docs.len())))
}

fn eval_http_patch_ops(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: HttpPatchOpsFixture = serde_json::from_value(fixture)?;
    let server = LiveMockDriveServer::start()?;
    server.seed_file(DriveFile::folder(&f.from_folder_id, "FromDir"), Vec::new());
    server.seed_file(DriveFile::folder(&f.to_folder_id, "ToDir"), Vec::new());
    server.seed_file(
        DriveFile::regular("f_patch", &f.initial_name, "").with_parent(&f.from_folder_id),
        b"patchable".to_vec(),
    );

    let http = fast_parity_http(&server.base_url(), MIN_CHUNK_GRANULARITY)?;
    let tok = http.get_start_page_token(None)?;

    let moved = http.patch_file_metadata(
        "f_patch",
        &FileMetadataPatch {
            name: Some(f.renamed_to.clone()),
            add_parents: vec![f.to_folder_id.clone()],
            remove_parents: vec![f.from_folder_id.clone()],
            ..FileMetadataPatch::default()
        },
    )?;

    let mut trashed_ok = true;
    let mut expected_changes = 1usize;
    if f.trash_after_move {
        let trashed = http.patch_file_metadata(
            "f_patch",
            &FileMetadataPatch {
                trashed: Some(true),
                ..FileMetadataPatch::default()
            },
        )?;
        trashed_ok = trashed.trashed;
        expected_changes += 1;
    }

    let delta = http.list_all_changes(&tok, None, Some(10))?;
    let ok = moved.name == f.renamed_to
        && moved.parents == vec![f.to_folder_id]
        && trashed_ok
        && delta.changes.len() == expected_changes;
    Ok((
        ok,
        format!(
            "renamed={}, trashed_ok={trashed_ok}, changes={}",
            moved.name,
            delta.changes.len()
        ),
    ))
}

fn eval_live_two_client_disk(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: LiveTwoClientDiskFixture = serde_json::from_value(fixture)?;
    let server = LiveMockDriveServer::start()?;
    let tmp = TempDir::new()?;
    let dir_a = tmp.path().join("client_a");
    let dir_b = tmp.path().join("client_b");
    let db_a = tmp.path().join("client_a.db");
    let db_b = tmp.path().join("client_b.db");

    match f.scenario.as_str() {
        "duplicate_siblings" => {
            server.seed_file(DriveFile::folder("dir_r", "Reports"), Vec::new());
            server.seed_file(
                DriveFile::regular("f1", "Report.pdf", "").with_parent("dir_r"),
                b"alpha-content".to_vec(),
            );
            server.seed_file(
                DriveFile::regular("f2", "Report.pdf", "").with_parent("dir_r"),
                b"beta-content".to_vec(),
            );

            let mut a = DiskSyncClient::open(
                &dir_a,
                &db_a,
                fast_parity_http(&server.base_url(), MIN_CHUNK_GRANULARITY)?,
                SyncPlanConfig::default(),
            )?;
            let mut b = DiskSyncClient::open(
                &dir_b,
                &db_b,
                fast_parity_http(&server.base_url(), MIN_CHUNK_GRANULARITY)?,
                SyncPlanConfig::default(),
            )?;
            a.sync_once()?;
            b.sync_once()?;

            let ok = fs::read(dir_a.join("Reports/Report.pdf"))? == b"alpha-content"
                && fs::read(dir_a.join("Reports/Report (f2).pdf"))? == b"beta-content"
                && fs::read(dir_b.join("Reports/Report.pdf"))? == b"alpha-content"
                && fs::read(dir_b.join("Reports/Report (f2).pdf"))? == b"beta-content"
                && a.sync_once()?.actions_planned == 0
                && b.sync_once()?.actions_planned == 0;
            Ok((
                ok,
                "2 clients materialized Report.pdf + Report (f2).pdf cleanly".into(),
            ))
        }
        "remote_trash_vs_local_edit" => {
            server.seed_file(
                DriveFile::regular("f_note", "Notes.txt", ""),
                b"v1-synced".to_vec(),
            );
            let mut a = DiskSyncClient::open(
                &dir_a,
                &db_a,
                fast_parity_http(&server.base_url(), MIN_CHUNK_GRANULARITY)?,
                SyncPlanConfig::default(),
            )?;
            let mut b = DiskSyncClient::open(
                &dir_b,
                &db_b,
                fast_parity_http(&server.base_url(), MIN_CHUNK_GRANULARITY)?,
                SyncPlanConfig::default(),
            )?;
            a.sync_once()?;
            b.sync_once()?;

            // Client B deletes -> remote trash; Client A edits locally.
            fs::remove_file(dir_b.join("Notes.txt"))?;
            b.sync_once()?;
            fs::write(dir_a.join("Notes.txt"), b"preserved-local-edit")?;

            let rep_a = a.sync_once()?;
            let rep_b = b.sync_once()?;
            let conflict = "Notes (conflict copy f_note).txt";
            let ok = rep_a.conflicts_preserved == 1
                && rep_b.downloads == 1
                && fs::read(dir_a.join(conflict))? == b"preserved-local-edit"
                && fs::read(dir_b.join(conflict))? == b"preserved-local-edit"
                && a.sync_once()?.actions_planned == 0
                && b.sync_once()?.actions_planned == 0;
            Ok((
                ok,
                "remote trash vs local edit preserved on both disks".into(),
            ))
        }
        "shared_drives_and_shortcut_cycles" => {
            server.register_shared_drive(SharedDrive::new("sd_eng", "Engineering"));
            server.seed_file(
                DriveFile::regular("ws1", "Runbook", "")
                    .with_mime_type(MIME_GOOGLE_DOC)
                    .with_drive("sd_eng")
                    .with_parent("sd_eng"),
                b"runbook-v1".to_vec(),
            );
            server.seed_file(DriveFile::shortcut("sc1", "Loop1", "sc2", None), Vec::new());
            server.seed_file(DriveFile::shortcut("sc2", "Loop2", "sc1", None), Vec::new());

            let mut stub_client = DiskSyncClient::open(
                &dir_a,
                &db_a,
                fast_parity_http(&server.base_url(), MIN_CHUNK_GRANULARITY)?,
                SyncPlanConfig::default(),
            )?;
            let mut export_client = DiskSyncClient::open(
                &dir_b,
                &db_b,
                fast_parity_http(&server.base_url(), MIN_CHUNK_GRANULARITY)?,
                SyncPlanConfig {
                    tree_config: TreeConfig {
                        workspace_policy: WorkspacePolicy::office_export(),
                        ..TreeConfig::default()
                    },
                    ..SyncPlanConfig::default()
                },
            )?;
            stub_client.sync_once()?;
            export_client.sync_once()?;

            let stub_ok = dir_a
                .join("Shared Drives/Engineering/Runbook.gdoc")
                .is_file();
            let export_txt =
                fs::read_to_string(dir_b.join("Shared Drives/Engineering/Runbook.docx"))?;
            let sc_res: ShortcutResolution =
                serde_json::from_str(&fs::read_to_string(dir_a.join("My Drive/Loop1"))?)?;
            let cycle_ok =
                matches!(sc_res, ShortcutResolution::Cycle { ref chain } if chain.len() == 3);
            let tokens_ok = stub_client.db().get_page_token(Some("sd_eng"))?.is_some();

            let ok = stub_ok && export_txt.contains("runbook-v1") && cycle_ok && tokens_ok;
            Ok((
                ok,
                format!("stub_ok={stub_ok}, cycle_ok={cycle_ok}, sd_token={tokens_ok}"),
            ))
        }
        other => Err(format!("unknown live_two_client_disk scenario: {other}").into()),
    }
}

fn eval_watch_coalescer(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: WatchCoalescerFixture = serde_json::from_value(fixture)?;
    let batches = EventCoalescer::replay_events(f.config, &f.events);
    let mut ok = batches.len() == f.expected_batches.len();
    for (actual, exp) in batches.iter().zip(f.expected_batches.iter()) {
        if actual.ops != exp.ops
            || actual.transient_ignored != exp.transient_ignored
            || actual.ephemeral_cancelled != exp.ephemeral_cancelled
        {
            ok = false;
        }
    }
    Ok((
        ok,
        format!(
            "batches={}, total_ops={}",
            batches.len(),
            batches.iter().map(|b| b.ops.len()).sum::<usize>()
        ),
    ))
}

fn eval_live_watch_daemon(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: LiveWatchDaemonFixture = serde_json::from_value(fixture)?;
    let server = LiveMockDriveServer::start()?;
    let tmp = TempDir::new()?;
    let dir_a = tmp.path().join("watched_a");
    let db_a = tmp.path().join("watched_a.db");
    let dir_b = tmp.path().join("client_b");
    let db_b = tmp.path().join("client_b.db");

    match f.scenario.as_str() {
        "atomic_editor_save" => {
            let client_a = DiskSyncClient::open(
                &dir_a,
                &db_a,
                fast_parity_http(&server.base_url(), MIN_CHUNK_GRANULARITY)?,
                SyncPlanConfig::default(),
            )?;
            let stop = Arc::new(AtomicBool::new(false));
            let stop_bg = Arc::clone(&stop);
            let cfg = WatchConfig {
                debounce_ms: 60,
                max_batch_wait_ms: 300,
                remote_poll_interval_ms: 4_000,
                poll_fallback_interval_ms: 50,
                use_poll_fallback: false,
                sync_on_start: true,
                flush_on_shutdown: true,
                max_sync_cycles: None,
                max_duration_ms: Some(4_000),
            };
            let handle = thread::spawn(move || {
                let mut d = WatchDaemon::new(client_a, cfg);
                d.run_until(stop_bg)
            });

            thread::sleep(Duration::from_millis(90));
            fs::write(dir_a.join(".Article.md.swp"), b"swap-temp")?;
            fs::write(dir_a.join("Article.md.tmp"), b"atomic-body-v1")?;
            fs::rename(dir_a.join("Article.md.tmp"), dir_a.join("Article.md"))?;

            let mut uploaded = false;
            for _ in 0..50 {
                if server
                    .snapshot_files()
                    .values()
                    .any(|file| file.name == "Article.md")
                {
                    uploaded = true;
                    break;
                }
                thread::sleep(Duration::from_millis(40));
            }
            stop.store(true, Ordering::SeqCst);
            let rep = handle.join().map_err(|_| "watch thread panic")??;

            let mut client_b = DiskSyncClient::open(
                &dir_b,
                &db_b,
                fast_parity_http(&server.base_url(), MIN_CHUNK_GRANULARITY)?,
                SyncPlanConfig::default(),
            )?;
            client_b.sync_once()?;

            let srv_names: Vec<String> = server
                .snapshot_files()
                .values()
                .map(|file| file.name.clone())
                .collect();
            let ok = uploaded
                && srv_names == vec!["Article.md".to_string()]
                && fs::read_to_string(dir_b.join("Article.md"))? == "atomic-body-v1"
                && rep.shutdown_reason == "graceful_signal";
            Ok((
                ok,
                format!(
                    "backend={}, uploads={}, reason={}",
                    rep.watcher_backend, rep.total_uploads, rep.shutdown_reason
                ),
            ))
        }
        "remote_poll_graceful_shutdown" | "poll_fallback_e2e" => {
            let use_poll = f.scenario == "poll_fallback_e2e";
            let client_a = DiskSyncClient::open(
                &dir_a,
                &db_a,
                fast_parity_http(&server.base_url(), MIN_CHUNK_GRANULARITY)?,
                SyncPlanConfig::default(),
            )?;
            let stop = Arc::new(AtomicBool::new(false));
            let stop_bg = Arc::clone(&stop);
            let cfg = WatchConfig {
                debounce_ms: 60,
                max_batch_wait_ms: 250,
                remote_poll_interval_ms: 80,
                poll_fallback_interval_ms: 50,
                use_poll_fallback: use_poll,
                sync_on_start: true,
                flush_on_shutdown: true,
                max_sync_cycles: None,
                max_duration_ms: Some(4_000),
            };
            let handle = thread::spawn(move || {
                let mut d = WatchDaemon::new(client_a, cfg);
                d.run_until(stop_bg)
            });

            thread::sleep(Duration::from_millis(80));
            server.seed_file(
                DriveFile::regular("f_cloud", "CloudNote.txt", ""),
                b"from-remote-poll".to_vec(),
            );
            if use_poll {
                fs::write(dir_a.join("LocalPoll.txt"), b"from-local-poll")?;
            }

            let target = dir_a.join("CloudNote.txt");
            let mut ready = false;
            for _ in 0..50 {
                let dl_ok = target.is_file();
                let ul_ok = !use_poll
                    || server
                        .snapshot_files()
                        .values()
                        .any(|file| file.name == "LocalPoll.txt");
                if dl_ok && ul_ok {
                    ready = true;
                    break;
                }
                thread::sleep(Duration::from_millis(40));
            }
            stop.store(true, Ordering::SeqCst);
            let rep = handle.join().map_err(|_| "watch thread panic")??;
            let expected_ul = usize::from(use_poll);
            let ok = ready
                && fs::read_to_string(&target)? == "from-remote-poll"
                && rep.total_downloads == 1
                && rep.total_uploads == expected_ul
                && (!use_poll || rep.watcher_backend == "poll_fallback")
                && rep.shutdown_reason == "graceful_signal";
            Ok((
                ok,
                format!(
                    "backend={}, downloads={}, uploads={}, polls={}",
                    rep.watcher_backend,
                    rep.total_downloads,
                    rep.total_uploads,
                    rep.remote_polls_processed
                ),
            ))
        }
        other => Err(format!("unknown live_watch_daemon scenario: {other}").into()),
    }
}

fn eval_shared_drive_role_matrix(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: SharedDriveRoleMatrixFixture = serde_json::from_value(fixture)?;
    let mut ok = true;
    for entry in &f.roles {
        let caps = entry.role.capabilities();
        let expected = FileCapabilities {
            can_edit: entry.can_edit,
            can_delete: entry.can_delete,
            can_trash: entry.can_trash,
            can_rename: entry.can_rename,
            can_add_children: entry.can_add_children,
            can_move_item_within_drive: entry.can_move_item_within_drive,
        };
        if caps != expected {
            ok = false;
        }
        // Verify planner respects every single flag of this role!
        let sd = SharedDrive::new("sd_m", "Matrix").with_role(entry.role);
        let dir_a = DriveFile::folder("da", "A")
            .with_drive("sd_m")
            .with_parent("sd_m");
        let dir_b = DriveFile::folder("db", "B")
            .with_drive("sd_m")
            .with_parent("sd_m");
        let f_edit = DriveFile::regular("fe", "Edit.txt", "v1")
            .with_drive("sd_m")
            .with_parent("da");
        let f_del = DriveFile::regular("fd", "Del.txt", "v1")
            .with_drive("sd_m")
            .with_parent("da");
        let f_mov = DriveFile::regular("fm", "Move.txt", "v1")
            .with_drive("sd_m")
            .with_parent("da");
        let baseline = vec![
            dir_a.clone(),
            dir_b.clone(),
            f_edit.clone(),
            f_del.clone(),
            f_mov.clone(),
        ];
        let mut l_edit = f_edit;
        l_edit.md5_checksum = Some("v2".into());
        let mut l_mov = f_mov;
        l_mov.parents = vec!["db".into()];
        let l_new = DriveFile::regular("fn", "New.txt", "vn")
            .with_drive("sd_m")
            .with_parent("da");
        let plan = plan_sync_v3(&SyncSnapshot {
            baseline: baseline.clone(),
            local: vec![dir_a, dir_b, l_edit, l_mov, l_new],
            remote: baseline,
            shared_drives: vec![sd],
            config: SyncPlanConfig::default(),
        })?;
        let did_edit = plan
            .actions
            .iter()
            .any(|a| matches!(a, SyncAction::UpdateRemote { file_id, .. } if file_id == "fe"));
        let did_trash = plan
            .actions
            .iter()
            .any(|a| matches!(a, SyncAction::TrashRemote { file_id, .. } if file_id == "fd"));
        let did_move = plan
            .actions
            .iter()
            .any(|a| matches!(a, SyncAction::MoveRemote { file_id, .. } if file_id == "fm"));
        let did_add = plan
            .actions
            .iter()
            .any(|a| matches!(a, SyncAction::Upload { file_id, .. } if file_id == "fn"));

        if did_edit != entry.can_edit
            || did_trash != (entry.can_trash || entry.can_delete)
            || did_move != (entry.can_move_item_within_drive && entry.can_add_children)
            || did_add != entry.can_add_children
        {
            ok = false;
        }
    }
    Ok((ok, format!("roles_verified={}", f.roles.len())))
}

fn eval_live_http_readonly_shared_drive(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: LiveHttpReadOnlySharedDriveFixture = serde_json::from_value(fixture)?;
    let server = LiveMockDriveServer::start()?;
    server.register_shared_drive(
        SharedDrive::new("sd_ro", "Policies").with_role(SharedDriveRole::Reader),
    );
    server.seed_file(
        DriveFile::regular("f_pol", "Policy.txt", "")
            .with_drive("sd_ro")
            .with_parent("sd_ro")
            .with_role(SharedDriveRole::Reader),
        b"canonical-policy".to_vec(),
    );
    server.register_shared_drive(
        SharedDrive::new("sd_dyn", "Dynamic").with_role(SharedDriveRole::Writer),
    );
    server.seed_file(
        DriveFile::regular("f_dyn", "Spec.txt", "")
            .with_drive("sd_dyn")
            .with_parent("sd_dyn")
            .with_role(SharedDriveRole::Writer),
        b"canonical-spec".to_vec(),
    );

    let tmp = TempDir::new()?;
    let dir = tmp.path().join("client");
    let db = tmp.path().join("client.db");
    let mut client = DiskSyncClient::open(
        &dir,
        &db,
        fast_parity_http(&server.base_url(), MIN_CHUNK_GRANULARITY)?,
        SyncPlanConfig::default(),
    )?;
    client.sync_once()?;

    // 1. Proactive Reader edit protection (0 HTTP 403s!).
    let pol_path = dir.join("Shared Drives/Policies/Policy.txt");
    fs::write(&pol_path, b"user-local-edit")?;
    let rep1 = client.sync_once()?;

    let preserved_pol = dir.join(format!(
        "{LOCAL_COPIES_DIR_NAME}/Shared Drives/Policies/Policy (conflict copy f_pol).txt"
    ));
    let mut ok = server.permission_denied_count() == 0
        && rep1.readonly_violations == 1
        && fs::read_to_string(&pol_path)? == "canonical-policy"
        && fs::read_to_string(&preserved_pol)? == "user-local-edit"
        && client.sync_once()?.actions_planned == 0;

    // 2. Dynamic server-side 403 downgrade recovery (1 HTTP 403, 0 retries, 0 data loss!).
    if f.test_dynamic_403_downgrade {
        server.set_shared_drive_role("sd_dyn", SharedDriveRole::Reader);
        server.set_file_capabilities("f_dyn", FileCapabilities::read_only());
        let spec_path = dir.join("Shared Drives/Dynamic/Spec.txt");
        fs::write(&spec_path, b"downgraded-edit")?;
        let rep2 = client.sync_once()?;
        let preserved_spec = dir.join(format!(
            "{LOCAL_COPIES_DIR_NAME}/Shared Drives/Dynamic/Spec (conflict copy f_dyn).txt"
        ));
        if server.permission_denied_count() != 1
            || client.http().retries_performed() != 0
            || rep2.readonly_violations != 1
            || fs::read_to_string(&spec_path)? != "canonical-spec"
            || fs::read_to_string(&preserved_spec)? != "downgraded-edit"
            || client.sync_once()?.actions_planned != 0
        {
            ok = false;
        }
    }

    let audit_count = client.db().list_audit_events()?.len();
    Ok((
        ok && audit_count >= 2,
        format!(
            "http_403s={}, retries={}, audits={audit_count}",
            server.permission_denied_count(),
            client.http().retries_performed()
        ),
    ))
}

fn eval_http_expired_token_resync(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: HttpExpiredTokenResyncFixture = serde_json::from_value(fixture)?;
    let server = LiveMockDriveServer::start()?;
    server.register_shared_drive(SharedDrive::new("sd_ops", "Ops"));
    server.seed_file(
        DriveFile::regular("f_doc", "Work.txt", ""),
        b"v1-baseline".to_vec(),
    );
    server.seed_file(
        DriveFile::regular("f_ops", "Ops.txt", "")
            .with_drive("sd_ops")
            .with_parent("sd_ops"),
        b"ops-v1".to_vec(),
    );

    let tmp = TempDir::new()?;
    let dir = tmp.path().join("client");
    let db = tmp.path().join("client.db");
    let mut client = DiskSyncClient::open(
        &dir,
        &db,
        fast_parity_http(&server.base_url(), MIN_CHUNK_GRANULARITY)?,
        SyncPlanConfig::default(),
    )?;
    client.sync_once()?;

    // Mutate remote + expire token for configured scope (`my_drive` or `sd_ops`).
    server.seed_file(
        DriveFile::regular("f_added", "Fresh.txt", "")
            .with_drive("sd_ops")
            .with_parent("sd_ops"),
        b"added-during-expiry".to_vec(),
    );
    server.seed_file(
        DriveFile::regular("f_doc", "Work.txt", ""),
        b"v2-remote".to_vec(),
    );
    let head = server.current_head_token();
    let scope_opt = if f.scope == MY_DRIVE_TOKEN_KEY {
        None
    } else {
        Some(f.scope.as_str())
    };
    server.expire_tokens_before(scope_opt, head, f.status);

    if f.protect_dirty_local_edit {
        fs::write(dir.join("My Drive/Work.txt"), b"v2-local-dirty")?;
    }

    let rep = client.sync_once()?;
    let next_rep = client.sync_once()?;
    let dirty_preserved = !f.protect_dirty_local_edit
        || fs::read_to_string(dir.join("My Drive/Work (conflict copy f_doc).txt"))?
            == "v2-local-dirty";

    let ok = rep.full_resync_triggered
        && server.expired_token_rejections() == 1
        && fs::read_to_string(dir.join("Shared Drives/Ops/Fresh.txt"))? == "added-during-expiry"
        && fs::read_to_string(dir.join("My Drive/Work.txt"))? == "v2-remote"
        && dirty_preserved
        && !next_rep.full_resync_triggered
        && next_rep.actions_planned == 0;
    Ok((
        ok,
        format!(
            "status={}, scope={}, resync={}, next_actions={}",
            f.status, f.scope, rep.full_resync_triggered, next_rep.actions_planned
        ),
    ))
}

fn eval_security_malicious_api(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: SecurityMaliciousApiFixture = serde_json::from_value(fixture)?;
    let server = LiveMockDriveServer::start()?;
    for item in &f.malicious_files {
        server.seed_file(
            DriveFile::regular(&item.id, &item.name, ""),
            item.content.as_bytes().to_vec(),
        );
    }

    let tmp = TempDir::new()?;
    let dir = tmp.path().join("confined_root");
    let db = tmp.path().join("confined.db");
    let mut client = DiskSyncClient::open(
        &dir,
        &db,
        fast_parity_http(&server.base_url(), MIN_CHUNK_GRANULARITY)?,
        SyncPlanConfig::default(),
    )?;
    let rep = client.sync_once()?;

    let canon_root = fs::canonicalize(&dir)?;
    let mut all_confined = rep.downloads == f.malicious_files.len();
    for (id, rel) in &rep.materialized_paths {
        if !is_safe_relative_posix_path(rel) {
            all_confined = false;
        }
        let full = dir.join(rel);
        let canon = fs::canonicalize(&full)?;
        if !canon.starts_with(&canon_root) {
            all_confined = false;
        }
        if let Some(spec) = f.malicious_files.iter().find(|m| &m.id == id) {
            if fs::read_to_string(&full)? != spec.content {
                all_confined = false;
            }
        }
    }
    Ok((
        all_confined,
        format!(
            "malicious_files={}, all_confined={all_confined}",
            f.malicious_files.len()
        ),
    ))
}

fn eval_security_local_symlink_fifo() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let server = LiveMockDriveServer::start()?;
    let tmp = TempDir::new()?;
    let dir = tmp.path().join("sync_root");
    let db = tmp.path().join("sync.db");
    let outside = tmp.path().join("secret_outside.txt");
    fs::create_dir_all(&dir)?;
    fs::write(&outside, b"TOP_SECRET_OUTSIDE")?;
    fs::write(dir.join("Safe.txt"), b"safe-local-file")?;

    let mut special_created = 0usize;
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&outside, dir.join("escape_link.txt"))?;
        special_created += 1;
        std::os::unix::fs::symlink(&dir, dir.join("loop_dir"))?;
        special_created += 1;
        if let Ok(st) = std::process::Command::new("mkfifo")
            .arg(dir.join("test_fifo"))
            .status()
        {
            if st.success() {
                special_created += 1;
            }
        }
    }

    let mut client = DiskSyncClient::open(
        &dir,
        &db,
        fast_parity_http(&server.base_url(), MIN_CHUNK_GRANULARITY)?,
        SyncPlanConfig::default(),
    )?;
    let rep = client.sync_once()?;

    let srv_names: Vec<String> = server
        .snapshot_files()
        .values()
        .map(|file| file.name.clone())
        .collect();
    let ok = rep.uploads == 1
        && srv_names == vec!["Safe.txt".to_string()]
        && rep.skipped_special_entries.len() == special_created;
    Ok((
        ok,
        format!(
            "uploads={}, skipped_special={}",
            rep.uploads,
            rep.skipped_special_entries.len()
        ),
    ))
}

fn eval_scale_tree_and_sqlite(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: ScaleTreeFixture = serde_json::from_value(fixture)?;
    let tree = build_scale_tree(f.folder_count, f.file_count);
    let cfg = TreeConfig {
        root_mode: RootMode::Auto,
        ..TreeConfig::default()
    };

    let t0 = Instant::now();
    let mat1 = tree.materialize(&cfg)?;
    let mat_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let mat2 = tree.materialize(&cfg)?;

    let records: Vec<DbItemRecord> = tree
        .files
        .values()
        .map(|file| {
            let rel = mat1.entries.get(&file.id).map(|e| e.local_path.clone());
            DbItemRecord::from_drive_file(file, rel, 1_700_000_000, None)
        })
        .collect();
    let sds: Vec<SharedDrive> = tree.shared_drives.values().cloned().collect();
    let mut tokens = BTreeMap::new();
    tokens.insert(MY_DRIVE_TOKEN_KEY.to_string(), "10001".to_string());

    let tmp = TempDir::new()?;
    let db_path = tmp.path().join("scale_10k.db");
    let t_db = Instant::now();
    {
        let mut db = SyncDb::open(&db_path)?;
        db.commit_sync_state_tx(&records, &sds, &tokens)?;
    }
    let db_commit_ms = t_db.elapsed().as_secs_f64() * 1000.0;

    let t_read = Instant::now();
    let reopened = SyncDb::open(&db_path)?;
    let loaded_items = reopened.list_items()?;
    let db_read_ms = t_read.elapsed().as_secs_f64() * 1000.0;

    let ok = mat1.entries.len() == f.expected_total_entries
        && mat1.is_bijective()
        && mat1 == mat2
        && loaded_items.len() == f.expected_total_entries;
    Ok((
        ok,
        format!(
            "items={}, materialize={mat_ms:.2} ms, sqlite_commit={db_commit_ms:.2} ms, sqlite_read={db_read_ms:.2} ms",
            mat1.entries.len()
        ),
    ))
}

fn run_verify(strict: bool, live_oracle: bool) -> Result<(), Box<dyn std::error::Error>> {
    let manifest_path = PathBuf::from("parity/manifest.json");
    let manifest: Manifest = serde_json::from_str(&fs::read_to_string(&manifest_path)?)?;
    let mut results = Vec::new();
    let mut passed = 0usize;

    for c in &manifest.cases {
        let fixture_str = fs::read_to_string(PathBuf::from("parity").join(&c.fixture))?;
        let fixture: serde_json::Value = serde_json::from_str(&fixture_str)?;
        let t0 = Instant::now();
        let (ok, detail) = eval_fixture(fixture)?;
        let elapsed_us = t0.elapsed().as_micros();
        if ok {
            passed += 1;
        }
        results.push(CaseReport {
            id: c.id.clone(),
            description: c.description.clone(),
            passed: ok,
            elapsed_us,
            detail,
        });
    }

    let total = results.len();
    let pass_rate_pct = if total == 0 {
        100.0
    } else {
        (passed as f64) * 100.0 / (total as f64)
    };
    let report = ParityReport {
        repo: manifest.repo.clone(),
        upstream: manifest.upstream.clone(),
        passed,
        total,
        pass_rate_pct,
        live_oracle,
        cases: results,
    };

    fs::write(
        "parity/parity-report.json",
        serde_json::to_string_pretty(&report)?,
    )?;

    let mut md = format!(
        "# Parity Scoreboard — {}\n\nUpstream target: `{}`\n\n**Recorded Corpus Score:** `{}/{}` ({:.1}%)\n\n| Case | Status | Time (us) | Detail |\n|---|---|---:|---|\n",
        report.repo, report.upstream, report.passed, report.total, report.pass_rate_pct
    );
    for c in &report.cases {
        let icon = if c.passed { "PASS" } else { "FAIL" };
        md.push_str(&format!(
            "| `{}` | {icon} | {} | {} |\n",
            c.id,
            c.elapsed_us,
            c.detail.replace('|', "\\|")
        ));
    }
    fs::write("PARITY.md", md)?;
    println!(
        "Parity: {}/{} ({:.1}%)",
        report.passed, report.total, report.pass_rate_pct
    );

    if strict && passed != total {
        return Err(format!("parity gate failed: {}/{}", passed, total).into());
    }
    Ok(())
}

fn read_peak_rss_mb() -> Option<f64> {
    let status = fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmHWM:") {
            let kb: f64 = rest.split_whitespace().next()?.parse().ok()?;
            return Some(kb / 1024.0);
        }
    }
    None
}

fn run_bench() -> Result<(), Box<dyn std::error::Error>> {
    let cfg = TreeConfig {
        root_mode: RootMode::Auto,
        ..TreeConfig::default()
    };

    // 1. Dedicated 5,000-item Drive tree materialization benchmark (10 iterations).
    let scale_tree_5k = build_scale_tree(50, 4950);
    let mut scale_5k_total_ms = 0.0f64;
    let iters = 10usize;
    for _ in 0..iters {
        let t0 = Instant::now();
        let mat = scale_tree_5k.materialize(&cfg)?;
        assert_eq!(mat.entries.len(), 5000);
        assert!(mat.is_bijective());
        scale_5k_total_ms += t0.elapsed().as_secs_f64() * 1000.0;
    }
    let scale_5k_avg_ms = scale_5k_total_ms / (iters as f64);
    let items_5k_per_sec = 5000.0 / (scale_5k_avg_ms / 1000.0);
    println!(
        "5,000-item Drive tree materialization: avg {:.2} ms/run ({:.0} items/sec over {} runs)",
        scale_5k_avg_ms, items_5k_per_sec, iters
    );

    // 2. Dedicated 10,000-item Drive tree materialization + SQLite WAL commit/read benchmark!
    let scale_tree_10k = build_scale_tree(100, 9900);
    let mut scale_10k_total_ms = 0.0f64;
    let mut last_mat = None;
    for _ in 0..iters {
        let t0 = Instant::now();
        let mat = scale_tree_10k.materialize(&cfg)?;
        assert_eq!(mat.entries.len(), 10_000);
        assert!(mat.is_bijective());
        scale_10k_total_ms += t0.elapsed().as_secs_f64() * 1000.0;
        last_mat = Some(mat);
    }
    let scale_10k_avg_ms = scale_10k_total_ms / (iters as f64);
    let items_10k_per_sec = 10_000.0 / (scale_10k_avg_ms / 1000.0);
    println!(
        "10,000-item Drive tree materialization: avg {:.2} ms/run ({:.0} items/sec over {} runs)",
        scale_10k_avg_ms, items_10k_per_sec, iters
    );

    if let Some(mat_10k) = last_mat {
        let records: Vec<DbItemRecord> = scale_tree_10k
            .files
            .values()
            .map(|file| {
                let rel = mat_10k.entries.get(&file.id).map(|e| e.local_path.clone());
                DbItemRecord::from_drive_file(file, rel, 1_700_000_000, None)
            })
            .collect();
        let sds: Vec<SharedDrive> = scale_tree_10k.shared_drives.values().cloned().collect();
        let mut tokens = BTreeMap::new();
        tokens.insert(MY_DRIVE_TOKEN_KEY.to_string(), "10001".to_string());

        let tmp = TempDir::new()?;
        let db_path = tmp.path().join("bench_10k.db");
        let t_commit = Instant::now();
        {
            let mut db = SyncDb::open(&db_path)?;
            db.commit_sync_state_tx(&records, &sds, &tokens)?;
        }
        let commit_ms = t_commit.elapsed().as_secs_f64() * 1000.0;

        let t_read = Instant::now();
        let reopened = SyncDb::open(&db_path)?;
        let loaded = reopened.list_items()?;
        assert_eq!(loaded.len(), 10_000);
        let read_ms = t_read.elapsed().as_secs_f64() * 1000.0;
        println!(
            "10,000-row SQLite WAL bulk commit: {:.2} ms | full reload: {:.2} ms",
            commit_ms, read_ms
        );
    }

    // 3. Full parity corpus benchmark across all recorded fixtures!
    let manifest: Manifest = serde_json::from_str(&fs::read_to_string("parity/manifest.json")?)?;
    let loaded: Vec<serde_json::Value> = manifest
        .cases
        .iter()
        .map(|c| {
            let raw = fs::read_to_string(PathBuf::from("parity").join(&c.fixture))?;
            Ok::<_, Box<dyn std::error::Error>>(serde_json::from_str(&raw)?)
        })
        .collect::<Result<_, _>>()?;

    let t0 = Instant::now();
    let corpus_iters = 5usize;
    for _ in 0..corpus_iters {
        for fixture in &loaded {
            let (ok, detail) = eval_fixture(fixture.clone())?;
            if !ok {
                return Err(format!("bench parity failure: {detail}").into());
            }
        }
    }
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    println!(
        "{} full parity corpus iterations ({} fixtures each) completed in {:.2} ms ({:.2} ms/iter)",
        corpus_iters,
        loaded.len(),
        elapsed_ms,
        elapsed_ms / (corpus_iters as f64)
    );

    if let Some(rss_mb) = read_peak_rss_mb() {
        println!("Peak RSS (VmHWM): {:.2} MiB", rss_mb);
    }
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    match cli.command {
        Command::Verify {
            strict,
            live_oracle,
        } => run_verify(strict, live_oracle),
        Command::Bench => run_bench(),
    }
}
