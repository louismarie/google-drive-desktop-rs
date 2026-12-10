#![forbid(unsafe_code)]

mod pass10_eval;
mod pass11_eval;
mod pass12_eval;
mod pass6_eval;
mod pass7_eval;
mod pass8_eval;
mod pass9_eval;

use clap::{Parser, Subcommand};
use gdrive_desktop_core::{
    collect_sync_status, compute_backoff_duration_with_jitter, disambiguate_local_names,
    export_format_for_extension, hash_file_streaming, is_safe_relative_posix_path, md5_hex,
    parse_cloud_stub, parse_workspace_stub, plan_drive_sync, plan_resumable_upload, plan_sync_v3,
    redact_secrets, render_prometheus_metrics, render_workspace_stub_with_meta,
    resolve_upload_conversion, run_doctor, sha256_hex, workspace_kind_from_stub_extension,
    ChangeListPage, CoalescedOp, CoalescerConfig, ConflictResolutionStrategy, DbItemRecord,
    DiskSyncClient, DownloadResumeRequest, DriveFile, DriveHttpClient, DriveHttpConfig, DriveItem,
    DriveTree, EventCoalescer, FileCapabilities, FileMetadataPatch, FileResidency, FsEvent,
    GDriveError, MetricsCounters, MetricsHttpServer, OAuthRefreshConfig, OAuthTokenSet,
    ResumableDownloadSession, ResumableUploadSession, RootMode, SharedDrive, SharedDriveRole,
    ShortcutResolution, SimOp, SyncAction, SyncDb, SyncMode, SyncPlanConfig, SyncSimulator,
    SyncSnapshot, TokenBucket, TokenStore, TreeConfig, UploadChunk, UploadInitRequest, WatchConfig,
    WatchDaemon, WorkspaceKind, WorkspacePolicy, WorkspaceStub, LOCAL_COPIES_DIR_NAME,
    MIME_GOOGLE_DOC, MIME_GOOGLE_SHEET, MIME_GOOGLE_SLIDES, MIME_OCTET_STREAM,
    MIN_CHUNK_GRANULARITY, MY_DRIVE_TOKEN_KEY,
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

#[derive(Debug, Deserialize)]
struct StreamLruEvictionFixture {
    file_size_bytes: usize,
    limit_bytes: u64,
    expected_evicted: Vec<String>,
    expected_protected_pinned: Vec<String>,
    expected_protected_dirty: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct StreamHydrateIntegrityFixture {
    payload_by_id: String,
    payload_by_path: String,
}

#[derive(Debug, Deserialize)]
struct StreamDirtyZeroLossFixture {
    clean_payload: String,
    dirty_initial_payload: String,
    dirty_edited_payload: String,
    pinned_payload: String,
}

#[derive(Debug, Deserialize)]
struct WorkspaceMatrixRow {
    kind: WorkspaceKind,
    extensions: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct WorkspaceExportMatrixFixture {
    matrix: Vec<WorkspaceMatrixRow>,
}

#[derive(Debug, Deserialize)]
struct WorkspaceStaleResyncFixture {
    doc_v1_body: String,
    doc_v2_body: String,
    sheet_v1_body: String,
    sheet_v2_body: String,
}

#[derive(Debug, Deserialize)]
struct ConvertUploadCase {
    local_name: String,
    expected_target_mime: String,
    expected_remote_name: String,
}

#[derive(Debug, Deserialize)]
struct WorkspaceStubAndConvertFixture {
    account_email: String,
    convert_uploads: Vec<ConvertUploadCase>,
}

#[derive(Debug, Deserialize)]
struct HttpRangeDownloadResumeFixture {
    payload_bytes: usize,
    crash_after_bytes: u64,
}

#[derive(Debug, Deserialize)]
struct HttpRangeVersionRestartFixture {
    v1_bytes: usize,
    v2_bytes: usize,
    crash_after_bytes: u64,
}

#[derive(Debug, Deserialize)]
struct TransferThrottleAndPoolFixture {
    file_count: usize,
    max_concurrency: usize,
    file_size_bytes: usize,
    max_download_bps: u64,
    max_upload_bps: u64,
}

#[derive(Debug, Deserialize)]
struct HttpJitterBackoffFixture {
    jitter_seed: u64,
    faults: Vec<FaultSpec>,
    expected_retries: usize,
}

#[derive(Debug, Deserialize)]
struct OAuth401RefreshFixture {
    expired_access_token: String,
    refresh_token: String,
    fresh_access_token: String,
    rotated_refresh_token: String,
    client_id: String,
    client_secret: String,
}

#[derive(Debug, Deserialize)]
struct OAuthSecretRedactionFixture {
    access_token: String,
    refresh_token: String,
    client_secret: String,
}

#[derive(Debug, Deserialize)]
struct MultiAccountIsolationFixture {
    account_a: String,
    account_b: String,
    shared_drive_name: String,
    overlapping_file_name: String,
}

#[derive(Debug, Deserialize)]
struct StreamFilesCliE2eFixture {
    file_count: usize,
    file_size_bytes: usize,
}

#[derive(Debug, Deserialize)]
struct HttpRangeSha256GuardFixture {
    existing_clean_content: String,
    remote_content: String,
}

#[derive(Debug, Deserialize)]
struct LiveThreeClientChaosFixture {
    shared_drive_name: String,
    upload_crash_payload_bytes: usize,
    crash_after_chunks: usize,
    trigger_410_resync: bool,
}

#[derive(Debug, Deserialize)]
struct ConflictResolverStrategyFixture {
    strategy: String,
    file_name: String,
    initial_content: String,
    local_content: String,
    remote_content: String,
    remote_trash: bool,
}

#[derive(Debug, Deserialize)]
struct RevisionsListHistoryFixture {
    file_name: String,
    versions: Vec<String>,
    forced_page_size: usize,
}

#[derive(Debug, Deserialize)]
struct RevisionsRestoreFixture {
    file_name: String,
    versions: Vec<String>,
    restore_revision_id: String,
    #[serde(default)]
    dirty_local_edit: Option<String>,
    push_to_remote: bool,
}

#[derive(Debug, Deserialize)]
struct RevisionsKeepForeverFixture {
    file_name: String,
    versions: Vec<String>,
    target_revision_id: String,
}

#[derive(Debug, Deserialize)]
struct QuotaStorageExceededFixture {
    quota_limit_bytes: u64,
    existing_file_bytes: usize,
    pending_upload_bytes: usize,
    remote_download_payload: String,
}

#[derive(Debug, Deserialize)]
struct QuotaTeamDriveLimitFixture {
    shared_drive_id: String,
    shared_drive_name: String,
    max_files: usize,
    my_drive_upload_payload: String,
}

#[derive(Debug, Deserialize)]
struct AboutAndStatusFixture {
    account_id: String,
    quota_limit_bytes: u64,
    shared_drive_name: String,
    file_payload_bytes: usize,
}

#[derive(Debug, Deserialize)]
struct DoctorOrphanPartsFixture {
    orphan_part_names: Vec<String>,
    include_stale_download_session: bool,
}

#[derive(Debug, Deserialize)]
struct DoctorShortcutsAndDupsFixture {
    duplicate_count: usize,
    shortcut_cycle_len: usize,
    include_broken_shortcut: bool,
    include_parent_cycle: bool,
}

#[derive(Debug, Deserialize)]
struct PrometheusMetricsFixture {
    account_id: String,
    quota_limit_bytes: u64,
    active_file_count: usize,
    sync_cycles_total: u64,
    uploads_total: u64,
    downloads_total: u64,
}

#[derive(Debug, Deserialize)]
struct Pass5EnterpriseWorkflowFixture {
    account_id: String,
    quota_limit_bytes: u64,
    shared_drive_name: String,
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
            "stream_files_lru_eviction" => eval_stream_files_lru_eviction(fixture),
            "stream_files_hydrate_integrity" => eval_stream_files_hydrate_integrity(fixture),
            "stream_files_dirty_zero_loss" => eval_stream_files_dirty_zero_loss(fixture),
            "workspace_export_matrix" => eval_workspace_export_matrix(fixture),
            "workspace_stale_resync" => eval_workspace_stale_resync(fixture),
            "workspace_stub_and_convert" => eval_workspace_stub_and_convert(fixture),
            "http_range_download_resume" => eval_http_range_download_resume(fixture),
            "http_range_version_restart" => eval_http_range_version_restart(fixture),
            "transfer_throttle_and_pool" => eval_transfer_throttle_and_pool(fixture),
            "http_jitter_backoff" => eval_http_jitter_backoff(fixture),
            "oauth2_401_refresh" => eval_oauth2_401_refresh(fixture),
            "oauth2_secret_redaction" => eval_oauth2_secret_redaction(fixture),
            "multi_account_isolation" => eval_multi_account_isolation(fixture),
            "stream_files_cli_e2e" => eval_stream_files_cli_e2e(fixture),
            "http_range_sha256_guard" => eval_http_range_sha256_guard(fixture),
            "live_three_client_chaos" => eval_live_three_client_chaos(fixture),
            "conflict_resolver_strategy" => eval_conflict_resolver_strategy(fixture),
            "revisions_list_history" => eval_revisions_list_history(fixture),
            "revisions_point_in_time_restore" => eval_revisions_point_in_time_restore(fixture),
            "revisions_keep_forever" => eval_revisions_keep_forever(fixture),
            "quota_storage_exceeded_pause_resume" => eval_quota_storage_exceeded(fixture),
            "quota_team_drive_file_limit_isolation" => eval_quota_team_drive_limit(fixture),
            "about_and_status_json" => eval_about_and_status_json(fixture),
            "doctor_integrity_and_orphan_parts" => eval_doctor_orphan_parts(fixture),
            "doctor_shortcut_cycles_and_duplicates" => eval_doctor_shortcuts_and_dups(fixture),
            "prometheus_metrics_exporter" => eval_prometheus_metrics_exporter(fixture),
            "pass5_enterprise_workflow_e2e" => eval_pass5_enterprise_workflow_e2e(fixture),
            other => {
                let kind_owned = other.to_string();
                match pass6_eval::eval_pass6_fixture(&kind_owned, fixture.clone()) {
                    Some(res) => res,
                    None => match pass7_eval::eval_pass7_fixture(&kind_owned, fixture.clone()) {
                        Some(res) => res,
                        None => {
                            match pass8_eval::eval_pass8_fixture(&kind_owned, fixture.clone()) {
                                Some(res) => res,
                                None => {
                                    match pass9_eval::eval_pass9_fixture(
                                        &kind_owned,
                                        fixture.clone(),
                                    ) {
                                        Some(res) => res,
                                        None => match pass10_eval::eval_pass10_fixture(
                                            &kind_owned,
                                            fixture.clone(),
                                        ) {
                                            Some(res) => res,
                                            None => match pass11_eval::eval_pass11_fixture(
                                                &kind_owned,
                                                fixture.clone(),
                                            ) {
                                                Some(res) => res,
                                                None => match pass12_eval::eval_pass12_fixture(
                                                    &kind_owned,
                                                    fixture,
                                                ) {
                                                    Some(res) => res,
                                                    None => Err(format!(
                                                        "unknown fixture kind: {kind_owned}"
                                                    )
                                                    .into()),
                                                },
                                            },
                                        },
                                    }
                                }
                            }
                        }
                    },
                }
            }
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
                sha256_checksum: None,
                size: 0,
                mtime_ns: 0,
                modified_time: String::new(),
                version: None,
                trashed: false,
                shortcut_target_id: None,
                shortcut_target_mime: None,
                placeholder_mode: None,
                capabilities: None,
                residency: gdrive_desktop_core::FileResidency::Cached,
                last_accessed_ns: 0,
                cached_bytes: 0,
                locally_dirty: false,
                app_properties: BTreeMap::new(),
                properties: BTreeMap::new(),
                label_info: None,
                extra_parents: Vec::new(),
                starred: false,
                shared_with_me: false,
                owners: Vec::new(),
                full_text: None,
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
        convert: false,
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

fn stream_plan_config() -> SyncPlanConfig {
    SyncPlanConfig {
        sync_mode: SyncMode::StreamFiles,
        ..SyncPlanConfig::default()
    }
}

fn eval_stream_files_lru_eviction(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: StreamLruEvictionFixture = serde_json::from_value(fixture)?;
    let server = LiveMockDriveServer::start()?;
    let tmp = TempDir::new()?;
    let root = tmp.path().join("stream_lru");
    let db_path = tmp.path().join("stream_lru.db");

    for (id, name, seed) in [
        ("f_pinned", "Handbook.bin", 1u8),
        ("f_dirty", "Draft.bin", 2u8),
        ("f_clean_old", "Archive.bin", 3u8),
        ("f_clean_new", "Recent.bin", 4u8),
    ] {
        let payload = vec![seed; f.file_size_bytes];
        server.seed_file(DriveFile::regular(id, name, ""), payload);
    }

    let report = {
        let mut client = DiskSyncClient::open(
            &root,
            &db_path,
            fast_parity_http(&server.base_url(), MIN_CHUNK_GRANULARITY)?,
            stream_plan_config(),
        )?;
        client.sync_once()?;
        // Hydrate all 4 files, pin f_pinned, mark f_dirty dirty, set deterministic LRU timestamps.
        client.pin_offline("f_pinned")?;
        client.hydrate("f_dirty", None)?;
        client.hydrate("f_clean_old", None)?;
        client.hydrate("f_clean_new", None)?;

        client.db_mut().touch_item_access("f_pinned", Some(10))?;
        client.db_mut().touch_item_access("f_dirty", Some(20))?;
        client.db_mut().touch_item_access("f_clean_old", Some(30))?;
        client.db_mut().touch_item_access("f_clean_new", Some(40))?;
        client.db_mut().set_item_locally_dirty("f_dirty", true)?;

        client.evict_cache(f.limit_bytes)?
    };

    // Reopen SQLite WAL to verify residency persisted durably.
    let reopened = SyncDb::open(&db_path)?;
    let r_pinned = reopened.get_item("f_pinned")?.map(|r| r.residency);
    let r_dirty = reopened.get_item("f_dirty")?.map(|r| r.residency);
    let r_old = reopened.get_item("f_clean_old")?.map(|r| r.residency);
    let r_new = reopened.get_item("f_clean_new")?.map(|r| r.residency);

    // Evicted file on disk must now be a valid CloudStubMarker; protected files keep exact bytes.
    let old_is_stub = parse_cloud_stub(&fs::read(root.join("Archive.bin"))?)
        .is_some_and(|m| m.file_id == "f_clean_old");
    let pinned_bytes_ok = fs::read(root.join("Handbook.bin"))? == vec![1u8; f.file_size_bytes];
    let dirty_bytes_ok = fs::read(root.join("Draft.bin"))? == vec![2u8; f.file_size_bytes];
    let new_bytes_ok = fs::read(root.join("Recent.bin"))? == vec![4u8; f.file_size_bytes];

    let ok = report.evicted_file_ids == f.expected_evicted
        && report.protected_pinned_ids == f.expected_protected_pinned
        && report.protected_dirty_ids == f.expected_protected_dirty
        && r_pinned == Some(FileResidency::PinnedOffline)
        && r_dirty == Some(FileResidency::Cached)
        && r_old == Some(FileResidency::CloudStub)
        && r_new == Some(FileResidency::Cached)
        && old_is_stub
        && pinned_bytes_ok
        && dirty_bytes_ok
        && new_bytes_ok;

    Ok((
        ok,
        format!(
            "evicted={:?}, pinned={:?}, dirty={:?}, freed={}",
            report.evicted_file_ids,
            report.protected_pinned_ids,
            report.protected_dirty_ids,
            report.bytes_freed
        ),
    ))
}

fn eval_stream_files_hydrate_integrity(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: StreamHydrateIntegrityFixture = serde_json::from_value(fixture)?;
    let server = LiveMockDriveServer::start()?;
    let tmp = TempDir::new()?;
    let root = tmp.path().join("hydrate_root");
    let db_path = tmp.path().join("hydrate.db");

    let b1 = f.payload_by_id.as_bytes().to_vec();
    let b2 = f.payload_by_path.as_bytes().to_vec();
    let b3 = b"corrupt target clean payload".to_vec();
    server.seed_file(DriveFile::regular("f_by_id", "Alpha.txt", ""), b1.clone());
    server.seed_file(DriveFile::regular("f_by_path", "Beta.txt", ""), b2.clone());
    server.seed_file(DriveFile::regular("f_corrupt", "Gamma.txt", ""), b3);

    let (h1, h2, corrupt_rejected, gamma_still_stub) = {
        let mut client = DiskSyncClient::open(
            &root,
            &db_path,
            fast_parity_http(&server.base_url(), MIN_CHUNK_GRANULARITY)?,
            stream_plan_config(),
        )?;
        client.sync_once()?;

        let h1 = client.hydrate("f_by_id", None)?;
        let h2 = client.hydrate("Beta.txt", None)?;

        server.set_corrupt_download(Some("f_corrupt".to_string()));
        let err = client.hydrate("f_corrupt", None);
        let corrupt_rejected = matches!(err, Err(GDriveError::ChecksumMismatch { .. }));
        let gamma_still_stub = parse_cloud_stub(&fs::read(root.join("Gamma.txt"))?)
            .is_some_and(|m| m.file_id == "f_corrupt");
        (h1, h2, corrupt_rejected, gamma_still_stub)
    };

    let reopened = SyncDb::open(&db_path)?;
    let wal_ok = reopened.get_item("f_by_id")?.map(|r| r.residency) == Some(FileResidency::Cached)
        && reopened.get_item("f_by_path")?.map(|r| r.residency) == Some(FileResidency::Cached)
        && reopened.get_item("f_corrupt")?.map(|r| r.residency) == Some(FileResidency::CloudStub);

    let ok = h1.md5_hex == md5_hex(&b1)
        && h1.sha256_hex == sha256_hex(&b1)
        && h2.md5_hex == md5_hex(&b2)
        && h2.sha256_hex == sha256_hex(&b2)
        && fs::read(root.join("Alpha.txt"))? == b1
        && fs::read(root.join("Beta.txt"))? == b2
        && corrupt_rejected
        && gamma_still_stub
        && wal_ok;

    Ok((
        ok,
        format!(
            "h1_sha256_ok={}, h2_sha256_ok={}, corrupt_rejected={corrupt_rejected}, wal_ok={wal_ok}",
            h1.sha256_hex == sha256_hex(&b1),
            h2.sha256_hex == sha256_hex(&b2)
        ),
    ))
}

fn eval_stream_files_dirty_zero_loss(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: StreamDirtyZeroLossFixture = serde_json::from_value(fixture)?;
    let server = LiveMockDriveServer::start()?;
    let tmp = TempDir::new()?;
    let root = tmp.path().join("dirty_zero");
    let db_path = tmp.path().join("dirty_zero.db");

    server.seed_file(
        DriveFile::regular("f_clean", "Clean.txt", ""),
        f.clean_payload.as_bytes().to_vec(),
    );
    server.seed_file(
        DriveFile::regular("f_dirty", "Dirty.txt", ""),
        f.dirty_initial_payload.as_bytes().to_vec(),
    );
    server.seed_file(
        DriveFile::regular("f_pin", "Pinned.txt", ""),
        f.pinned_payload.as_bytes().to_vec(),
    );

    let mut client = DiskSyncClient::open(
        &root,
        &db_path,
        fast_parity_http(&server.base_url(), MIN_CHUNK_GRANULARITY)?,
        stream_plan_config(),
    )?;
    client.sync_once()?;
    client.hydrate("f_clean", None)?;
    client.hydrate("f_dirty", None)?;
    client.pin_offline("f_pin")?;

    // Mutate `Dirty.txt` directly on disk WITHOUT flipping SQLite locally_dirty manually!
    fs::write(root.join("Dirty.txt"), f.dirty_edited_payload.as_bytes())?;

    // Run zero-byte budget eviction: MUST detect MD5 drift on disk and NEVER evict Dirty.txt or Pinned.txt!
    let evict = client.evict_cache(0)?;
    let dirty_survived = fs::read_to_string(root.join("Dirty.txt"))? == f.dirty_edited_payload;
    let pinned_survived = fs::read_to_string(root.join("Pinned.txt"))? == f.pinned_payload;
    let clean_dehydrated = parse_cloud_stub(&fs::read(root.join("Clean.txt"))?)
        .is_some_and(|m| m.file_id == "f_clean");
    let dirty_flagged_in_db = client
        .db()
        .get_item("f_dirty")?
        .is_some_and(|r| r.locally_dirty);

    let ok = evict.evicted_file_ids == vec!["f_clean".to_string()]
        && evict.protected_dirty_ids == vec!["f_dirty".to_string()]
        && evict.protected_pinned_ids == vec!["f_pin".to_string()]
        && dirty_survived
        && pinned_survived
        && clean_dehydrated
        && dirty_flagged_in_db;

    Ok((
        ok,
        format!(
            "evicted={:?}, dirty_survived={dirty_survived}, pinned_survived={pinned_survived}, db_flagged={dirty_flagged_in_db}",
            evict.evicted_file_ids
        ),
    ))
}

fn eval_workspace_export_matrix(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: WorkspaceExportMatrixFixture = serde_json::from_value(fixture)?;
    let server = LiveMockDriveServer::start()?;
    let http = fast_parity_http(&server.base_url(), MIN_CHUNK_GRANULARITY)?;
    let tmp = TempDir::new()?;

    let mut verified_pairs = 0usize;
    let mut ok = true;

    for row in &f.matrix {
        let fid = format!("ws_{:?}", row.kind).to_ascii_lowercase();
        let file = DriveFile::regular(&fid, format!("Sample_{fid}"), "")
            .with_mime_type(row.kind.mime_type())
            .with_version(1);
        server.seed_file(file, format!("body for {fid}").into_bytes());

        for ext in &row.extensions {
            let Some(fmt) = export_format_for_extension(row.kind, ext) else {
                ok = false;
                continue;
            };
            let dest = tmp.path().join(format!("{fid}.{ext}"));
            let dl = http.export_workspace_file_to_path(
                &fid,
                row.kind.mime_type(),
                Some(&fmt.mime_type),
                &dest,
            )?;
            let content = fs::read_to_string(&dest)?;
            if content.contains(&format!("mime={}", fmt.mime_type))
                && content.contains(&format!("id={fid}"))
                && dl.bytes_written > 0
                && !dl.sha256_hex.is_empty()
            {
                verified_pairs += 1;
            } else {
                ok = false;
            }
        }
    }

    Ok((ok, format!("matrix_exports_verified={verified_pairs}")))
}

fn eval_workspace_stale_resync(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: WorkspaceStaleResyncFixture = serde_json::from_value(fixture)?;
    let server = LiveMockDriveServer::start()?;
    let tmp = TempDir::new()?;
    let root = tmp.path().join("ws_stale");
    let db_path = tmp.path().join("ws_stale.db");

    let doc_v1 = DriveFile::regular("ws_doc", "Architecture", "")
        .with_mime_type(MIME_GOOGLE_DOC)
        .with_modified_time("2026-01-01T00:00:00Z")
        .with_version(1);
    let mut doc_v1 = doc_v1;
    doc_v1.md5_checksum = None;

    let mut sheet_v1 = DriveFile::regular("ws_sheet", "Metrics", "")
        .with_mime_type(MIME_GOOGLE_SHEET)
        .with_modified_time("2026-01-01T00:00:00Z")
        .with_version(1);
    sheet_v1.md5_checksum = None;

    server.seed_file(doc_v1, f.doc_v1_body.as_bytes().to_vec());
    server.seed_file(sheet_v1, f.sheet_v1_body.as_bytes().to_vec());

    let mut plan_cfg = SyncPlanConfig::default();
    plan_cfg.tree_config.workspace_policy = WorkspacePolicy::office_export();

    let mut client = DiskSyncClient::open(
        &root,
        &db_path,
        fast_parity_http(&server.base_url(), MIN_CHUNK_GRANULARITY)?,
        plan_cfg,
    )?;

    let r1 = client.sync_once()?;
    let doc_disk_v1 = fs::read_to_string(root.join("Architecture.docx"))?;
    let sheet_disk_v1 = fs::read_to_string(root.join("Metrics.xlsx"))?;

    // Bump Doc via `version` (1 -> 2) and Sheet via `modifiedTime` change (both with md5_checksum = None!).
    let mut doc_v2 = DriveFile::regular("ws_doc", "Architecture", "")
        .with_mime_type(MIME_GOOGLE_DOC)
        .with_modified_time("2026-01-01T00:00:00Z")
        .with_version(2);
    doc_v2.md5_checksum = None;
    let mut sheet_v2 = DriveFile::regular("ws_sheet", "Metrics", "")
        .with_mime_type(MIME_GOOGLE_SHEET)
        .with_modified_time("2026-01-02T12:30:00Z")
        .with_version(1);
    sheet_v2.md5_checksum = None;

    server.seed_file(doc_v2, f.doc_v2_body.as_bytes().to_vec());
    server.seed_file(sheet_v2, f.sheet_v2_body.as_bytes().to_vec());

    let r2 = client.sync_once()?;
    let doc_disk_v2 = fs::read_to_string(root.join("Architecture.docx"))?;
    let sheet_disk_v2 = fs::read_to_string(root.join("Metrics.xlsx"))?;

    // Third sync must be a clean no-op!
    let r3 = client.sync_once()?;

    let ok = r1.downloads == 2
        && doc_disk_v1.contains(&f.doc_v1_body)
        && sheet_disk_v1.contains(&f.sheet_v1_body)
        && r2.downloads == 2
        && doc_disk_v2.contains(&f.doc_v2_body)
        && sheet_disk_v2.contains(&f.sheet_v2_body)
        && r3.actions_planned == 0;

    Ok((
        ok,
        format!(
            "r1_dl={}, r2_resync_dl={}, r3_noop={}",
            r1.downloads, r2.downloads, r3.actions_planned
        ),
    ))
}

fn eval_workspace_stub_and_convert(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: WorkspaceStubAndConvertFixture = serde_json::from_value(fixture)?;
    let server = LiveMockDriveServer::start()?;
    let http = fast_parity_http(&server.base_url(), MIN_CHUNK_GRANULARITY)?;
    let tmp = TempDir::new()?;
    let db_path = tmp.path().join("convert.db");
    let mut db = SyncDb::open(&db_path)?;

    // 1. Exact `.gdoc`/`.gsheet`/`.gslides` stub JSON round-trip verification.
    let mut stubs_ok = true;
    for (fid, kind, ext) in [
        ("doc_rt_1", WorkspaceKind::Document, "gdoc"),
        ("sheet_rt_1", WorkspaceKind::Spreadsheet, "gsheet"),
        ("slides_rt_1", WorkspaceKind::Presentation, "gslides"),
    ] {
        let rendered = render_workspace_stub_with_meta(
            fid,
            kind,
            Some(f.account_email.clone()),
            Some("rk_abc".into()),
        )?;
        let parsed = parse_workspace_stub(&rendered)?;
        if parsed.doc_id != fid
            || parsed.mime_type != kind.mime_type()
            || parsed.email.as_deref() != Some(f.account_email.as_str())
            || workspace_kind_from_stub_extension(ext) != Some(kind)
        {
            stubs_ok = false;
        }
    }

    // 2. Bidirectional upload conversion hints (`convert: true`) over live HTTP.
    let mut conversions_ok = 0usize;
    for case in &f.convert_uploads {
        let Some(hint) = resolve_upload_conversion(&case.local_name, true) else {
            return Ok((
                false,
                format!("missing conversion hint for {}", case.local_name),
            ));
        };
        let local_path = tmp.path().join(&case.local_name);
        let body = format!("source bytes for {}", case.local_name);
        fs::write(&local_path, body.as_bytes())?;

        let req = UploadInitRequest {
            file_id: None,
            name: case.local_name.clone(),
            mime_type: hint.source_mime_type.clone(),
            parent_id: None,
            drive_id: None,
            total_size: body.len() as u64,
            convert: true,
        };
        let uploaded = http.upload_file_resumable(&mut db, &req, &local_path, None)?;
        if uploaded.mime_type == case.expected_target_mime
            && uploaded.name == case.expected_remote_name
        {
            conversions_ok += 1;
        }
    }

    let ok = stubs_ok
        && conversions_ok == f.convert_uploads.len()
        && server.convert_uploads_served() == f.convert_uploads.len();
    Ok((
        ok,
        format!(
            "stubs_ok={stubs_ok}, conversions={conversions_ok}/{}, server_convert={}",
            f.convert_uploads.len(),
            server.convert_uploads_served()
        ),
    ))
}

fn eval_http_range_download_resume(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: HttpRangeDownloadResumeFixture = serde_json::from_value(fixture)?;
    let server = LiveMockDriveServer::start()?;
    let http = fast_parity_http(&server.base_url(), MIN_CHUNK_GRANULARITY)?;
    let tmp = TempDir::new()?;
    let db_path = tmp.path().join("dl_resume.db");
    let dest = tmp.path().join("BigArchive.bin");
    let part = tmp.path().join(".BigArchive.bin.gdrive.part");

    let payload: Vec<u8> = (0..f.payload_bytes)
        .map(|i| ((i * 37 + 13) % 251) as u8)
        .collect();
    let expected_md5 = md5_hex(&payload);
    let expected_sha256 = sha256_hex(&payload);
    let seeded = server.seed_file(
        DriveFile::regular("f_range_1", "BigArchive.bin", "").with_version(1),
        payload.clone(),
    );

    // 1. Crash mid-download after `crash_after_bytes`.
    let crashed_ok = {
        let mut db = SyncDb::open(&db_path)?;
        let req = DownloadResumeRequest {
            file_id: "f_range_1".into(),
            dest_path: dest.clone(),
            part_path: Some(part.clone()),
            expected_size: Some(seeded.size),
            expected_version: seeded.version,
            expected_md5: seeded.md5_checksum.clone(),
            expected_sha256: seeded.sha256_checksum.clone(),
            crash_after_bytes: Some(f.crash_after_bytes),
        };
        let err = http.download_file_resumable(Some(&mut db), &req);
        let sess = db.get_download_session("f_range_1")?;
        matches!(err, Err(GDriveError::SimulatedDownloadCrash { bytes_downloaded }) if bytes_downloaded == f.crash_after_bytes)
            && part.exists()
            && fs::metadata(&part)?.len() == f.crash_after_bytes
            && !dest.exists()
            && sess.is_some_and(|s| s.downloaded_bytes == f.crash_after_bytes)
    };

    // 2. Reopen SQLite WAL and resume via `Range: bytes=<offset>-` (`206 Partial Content`).
    let mut db2 = SyncDb::open(&db_path)?;
    let req2 = DownloadResumeRequest {
        file_id: "f_range_1".into(),
        dest_path: dest.clone(),
        part_path: Some(part.clone()),
        expected_size: Some(seeded.size),
        expected_version: seeded.version,
        expected_md5: seeded.md5_checksum.clone(),
        expected_sha256: seeded.sha256_checksum.clone(),
        crash_after_bytes: None,
    };
    let dl = http.download_file_resumable(Some(&mut db2), &req2)?;
    let final_bytes = fs::read(&dest)?;

    let ok = crashed_ok
        && dl.resumed_from_offset == f.crash_after_bytes
        && !dl.restarted_due_to_version_change
        && dl.md5_hex == expected_md5
        && dl.sha256_hex == expected_sha256
        && final_bytes == payload
        && !part.exists()
        && db2.get_download_session("f_range_1")?.is_none()
        && server.range_requests_served() >= 1;

    Ok((
        ok,
        format!(
            "crashed_ok={crashed_ok}, resumed_from={}, range_206={}, sha256_ok={}",
            dl.resumed_from_offset,
            server.range_requests_served(),
            dl.sha256_hex == expected_sha256
        ),
    ))
}

fn eval_http_range_version_restart(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: HttpRangeVersionRestartFixture = serde_json::from_value(fixture)?;
    let server = LiveMockDriveServer::start()?;
    let http = fast_parity_http(&server.base_url(), MIN_CHUNK_GRANULARITY)?;
    let tmp = TempDir::new()?;
    let db_path = tmp.path().join("dl_ver.db");
    let dest = tmp.path().join("Dataset.bin");
    let part = tmp.path().join(".Dataset.bin.gdrive.part");

    let v1_payload: Vec<u8> = (0..f.v1_bytes)
        .map(|i| ((i * 11 + 3) % 251) as u8)
        .collect();
    let v2_payload: Vec<u8> = (0..f.v2_bytes)
        .map(|i| ((i * 53 + 19) % 251) as u8)
        .collect();
    let v1 = server.seed_file(
        DriveFile::regular("f_ver", "Dataset.bin", "").with_version(1),
        v1_payload,
    );

    let mut db = SyncDb::open(&db_path)?;
    let req1 = DownloadResumeRequest {
        file_id: "f_ver".into(),
        dest_path: dest.clone(),
        part_path: Some(part.clone()),
        expected_size: Some(v1.size),
        expected_version: v1.version,
        expected_md5: v1.md5_checksum.clone(),
        expected_sha256: v1.sha256_checksum.clone(),
        crash_after_bytes: Some(f.crash_after_bytes),
    };
    let crashed = matches!(
        http.download_file_resumable(Some(&mut db), &req1),
        Err(GDriveError::SimulatedDownloadCrash { .. })
    );

    // Mutate remote file to version 2 mid-download!
    let v2 = server.seed_file(
        DriveFile::regular("f_ver", "Dataset.bin", "").with_version(2),
        v2_payload.clone(),
    );

    let req2 = DownloadResumeRequest {
        file_id: "f_ver".into(),
        dest_path: dest.clone(),
        part_path: Some(part.clone()),
        expected_size: Some(v2.size),
        expected_version: v2.version,
        expected_md5: v2.md5_checksum.clone(),
        expected_sha256: v2.sha256_checksum.clone(),
        crash_after_bytes: None,
    };
    let dl = http.download_file_resumable(Some(&mut db), &req2)?;
    let final_bytes = fs::read(&dest)?;

    let ok = crashed
        && dl.restarted_due_to_version_change
        && dl.resumed_from_offset == 0
        && final_bytes == v2_payload
        && dl.md5_hex == md5_hex(&v2_payload)
        && dl.sha256_hex == sha256_hex(&v2_payload)
        && !part.exists();

    Ok((
        ok,
        format!(
            "restarted_on_v2={}, resumed_from={}, bytes={}, sha256_ok={}",
            dl.restarted_due_to_version_change,
            dl.resumed_from_offset,
            dl.bytes_written,
            dl.sha256_hex == sha256_hex(&v2_payload)
        ),
    ))
}

fn eval_transfer_throttle_and_pool(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: TransferThrottleAndPoolFixture = serde_json::from_value(fixture)?;
    let server = LiveMockDriveServer::start()?;
    let tmp = TempDir::new()?;

    // 1. Deterministic TokenBucket math verification (small burst triggers non-zero delay).
    let bucket = TokenBucket::with_burst(100_000, 1024);
    let w1 = bucket.reserve(1024);
    let w2 = bucket.reserve(5000);
    let bucket_ok = w1.is_zero() && w2 >= Duration::from_millis(40);

    // 2. Bounded concurrent transfer pool over live HTTP with configured upload/download bps.
    let mut cfg = DriveHttpConfig::with_base_url(server.base_url());
    cfg.chunk_size = MIN_CHUNK_GRANULARITY;
    cfg.max_download_bps = Some(f.max_download_bps);
    cfg.max_upload_bps = Some(f.max_upload_bps);
    cfg.max_concurrent_transfers = f.max_concurrency;
    let http = DriveHttpClient::new(cfg)?;

    let mut requests = Vec::new();
    let mut expected_hashes = BTreeMap::new();
    for i in 0..f.file_count {
        let fid = format!("pool_f_{i:02}");
        let payload: Vec<u8> = (0..f.file_size_bytes)
            .map(|b| ((b + i * 17) % 251) as u8)
            .collect();
        let seeded = server.seed_file(
            DriveFile::regular(&fid, format!("Item_{i}.bin"), ""),
            payload.clone(),
        );
        expected_hashes.insert(fid.clone(), (md5_hex(&payload), sha256_hex(&payload)));
        requests.push(DownloadResumeRequest {
            file_id: fid,
            dest_path: tmp.path().join(format!("Item_{i}.bin")),
            part_path: None,
            expected_size: Some(seeded.size),
            expected_version: seeded.version,
            expected_md5: seeded.md5_checksum,
            expected_sha256: seeded.sha256_checksum,
            crash_after_bytes: None,
        });
    }

    let pool_report = http.download_batch_bounded(requests);
    let mut all_verified = pool_report.results.len() == f.file_count;
    for (fid, res) in &pool_report.results {
        match (res, expected_hashes.get(fid)) {
            (Ok(dl), Some((exp_md5, exp_sha))) => {
                if &dl.md5_hex != exp_md5 || &dl.sha256_hex != exp_sha {
                    all_verified = false;
                }
            }
            _ => all_verified = false,
        }
    }

    let expected_total_bytes = (f.file_count * f.file_size_bytes) as u64;
    let ok = bucket_ok
        && all_verified
        && pool_report.total_tasks == f.file_count
        && pool_report.peak_concurrency >= 1
        && pool_report.peak_concurrency <= f.max_concurrency
        && http.download_bucket().total_bytes_consumed() == expected_total_bytes;

    Ok((
        ok,
        format!(
            "bucket_ok={bucket_ok}, tasks={}, peak_concurrency={}/{}, bytes={}",
            pool_report.total_tasks,
            pool_report.peak_concurrency,
            f.max_concurrency,
            http.download_bucket().total_bytes_consumed()
        ),
    ))
}

fn eval_http_jitter_backoff(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: HttpJitterBackoffFixture = serde_json::from_value(fixture)?;

    // 1. Verify deterministic jitter reproducibility and [base/2, base] cap bounds.
    let d_a = compute_backoff_duration_with_jitter(2, 100, 1000, None, f.jitter_seed);
    let d_b = compute_backoff_duration_with_jitter(2, 100, 1000, None, f.jitter_seed);
    let d_retry_after = compute_backoff_duration_with_jitter(0, 100, 500, Some(5), f.jitter_seed);
    let jitter_ok = d_a == d_b
        && d_a >= Duration::from_millis(200)
        && d_a <= Duration::from_millis(400)
        && d_retry_after == Duration::from_millis(500);

    // 2. Live HTTP 403 userRateLimitExceeded + 429 + 503 recovery.
    let server = LiveMockDriveServer::start()?;
    for fault in &f.faults {
        server.inject_fault(fault.status, fault.body.clone(), None);
    }
    let mut cfg = DriveHttpConfig::with_base_url(server.base_url());
    cfg.chunk_size = MIN_CHUNK_GRANULARITY;
    cfg.initial_backoff_ms = 1;
    cfg.max_backoff_ms = 8;
    cfg.max_retries = 6;
    cfg.jitter_seed = f.jitter_seed;
    let http = DriveHttpClient::new(cfg)?;
    let tok = http.get_start_page_token(None)?;

    let ok = jitter_ok
        && !tok.is_empty()
        && http.retries_performed() == f.expected_retries
        && server.faults_served_count() == f.faults.len();
    Ok((
        ok,
        format!(
            "jitter_ok={jitter_ok}, d_a={}ms, retries={}, faults={}",
            d_a.as_millis(),
            http.retries_performed(),
            server.faults_served_count()
        ),
    ))
}

fn eval_oauth2_401_refresh(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: OAuth401RefreshFixture = serde_json::from_value(fixture)?;
    let server = LiveMockDriveServer::start()?;
    server.configure_oauth(
        Some(f.fresh_access_token.clone()),
        Some((
            f.refresh_token.clone(),
            f.fresh_access_token.clone(),
            Some(f.rotated_refresh_token.clone()),
        )),
    );
    server.seed_file(
        DriveFile::regular("f_auth_1", "SecretReport.pdf", ""),
        b"authenticated payload".to_vec(),
    );

    let tmp = TempDir::new()?;
    let store_path = tmp.path().join("tokens/oauth.json");

    let mut cfg = DriveHttpConfig::with_base_url(server.base_url());
    cfg.chunk_size = MIN_CHUNK_GRANULARITY;
    cfg.access_token = Some(f.expired_access_token.clone());
    cfg.oauth_refresh = Some(OAuthRefreshConfig {
        token_endpoint: format!("{}/oauth2/v4/token", server.base_url()),
        client_id: f.client_id.clone(),
        client_secret: Some(f.client_secret.clone()),
        refresh_token: Some(f.refresh_token.clone()),
        token_store_path: Some(store_path.clone()),
        account_id: Some("alice@example.com".into()),
    });
    let http = DriveHttpClient::new(cfg)?;

    // First API call receives 401 -> refreshes token -> writes 0600 file -> retries & succeeds!
    let files = http.list_all_files(Some(10))?;
    let store = TokenStore::new(&store_path);
    let persisted = store.load()?;

    #[cfg(unix)]
    let mode_0600_ok = {
        use std::os::unix::fs::PermissionsExt;
        let is_0600 = store.file_mode()? == 0o600;
        // Also prove insecure 0644 token file is rejected by `TokenStore::load()`!
        let bad_path = tmp.path().join("insecure_oauth.json");
        let bad_store = TokenStore::new(&bad_path);
        bad_store.save(&persisted)?;
        fs::set_permissions(&bad_path, fs::Permissions::from_mode(0o644))?;
        let insecure_rejected = matches!(bad_store.load(), Err(GDriveError::Auth { .. }));
        is_0600 && insecure_rejected
    };
    #[cfg(not(unix))]
    let mode_0600_ok = true;

    let ok = files.len() == 1
        && http.token_refreshes_performed() == 1
        && server.unauthorized_401_count() == 1
        && server.oauth_refreshes_served() == 1
        && http.current_access_token().as_deref() == Some(f.fresh_access_token.as_str())
        && persisted.access_token == f.fresh_access_token
        && persisted.refresh_token.as_deref() == Some(f.rotated_refresh_token.as_str())
        && mode_0600_ok;

    Ok((
        ok,
        format!(
            "refreshes={}, 401s={}, mode_0600_ok={mode_0600_ok}, files={}",
            http.token_refreshes_performed(),
            server.unauthorized_401_count(),
            files.len()
        ),
    ))
}

fn eval_oauth2_secret_redaction(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: OAuthSecretRedactionFixture = serde_json::from_value(fixture)?;
    let server = LiveMockDriveServer::start()?;

    let token_set = OAuthTokenSet::new(
        f.access_token.clone(),
        Some(f.refresh_token.clone()),
        1_900_000_000,
    );
    let refresh_cfg = OAuthRefreshConfig {
        token_endpoint: format!("{}/oauth2/v4/token", server.base_url()),
        client_id: "desktop-app".into(),
        client_secret: Some(f.client_secret.clone()),
        refresh_token: Some(f.refresh_token.clone()),
        token_store_path: None,
        account_id: Some("sec@example.com".into()),
    };
    let mut http_cfg = DriveHttpConfig::with_base_url(server.base_url());
    http_cfg.access_token = Some(f.access_token.clone());
    http_cfg.oauth_refresh = Some(refresh_cfg.clone());

    let dbg_all = format!("{token_set:?} | {refresh_cfg:?} | {http_cfg:?}");
    let debug_clean = !dbg_all.contains(&f.access_token)
        && !dbg_all.contains(&f.refresh_token)
        && !dbg_all.contains(&f.client_secret);

    // Inject an HTTP error echoing all secrets; verify `DriveHttpClient` redacts them before returning Err!
    server.inject_fault(
        400,
        format!(
            "bad request Authorization: Bearer {} access_token={} refresh_token=\"{}\" client_secret={}",
            f.access_token, f.access_token, f.refresh_token, f.client_secret
        ),
        None,
    );
    let http = DriveHttpClient::new(http_cfg)?;
    let err_str = match http.get_start_page_token(None) {
        Err(e) => e.to_string(),
        Ok(_) => String::new(),
    };
    let err_clean = !err_str.is_empty()
        && !err_str.contains(&f.access_token)
        && !err_str.contains(&f.refresh_token)
        && !err_str.contains(&f.client_secret);

    // Also verify SQLite WAL audit_log redacts secrets automatically!
    let mut db = SyncDb::open_in_memory()?;
    let raw_audit = format!(
        "sync failed Authorization: Bearer {} \"refresh_token\":\"{}\"",
        f.access_token, f.refresh_token
    );
    db.append_audit_event("auth_failure", None, None, &raw_audit)?;
    let stored = db.list_audit_events()?;
    let sqlite_clean = stored.len() == 1
        && !stored[0].detail.contains(&f.access_token)
        && !stored[0].detail.contains(&f.refresh_token);

    let redacted_direct = redact_secrets(
        &raw_audit,
        &[&f.access_token, &f.refresh_token, &f.client_secret],
    );
    let direct_clean = !redacted_direct.contains(&f.access_token)
        && !redacted_direct.contains(&f.refresh_token)
        && !redacted_direct.contains(&f.client_secret);

    let ok = debug_clean && err_clean && sqlite_clean && direct_clean;
    Ok((
        ok,
        format!("debug_clean={debug_clean}, err_clean={err_clean}, sqlite_clean={sqlite_clean}"),
    ))
}

fn eval_multi_account_isolation(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: MultiAccountIsolationFixture = serde_json::from_value(fixture)?;
    let srv_a = LiveMockDriveServer::start()?;
    let srv_b = LiveMockDriveServer::start()?;

    srv_a.configure_oauth(Some("tok_alice_secret".into()), None);
    srv_b.configure_oauth(Some("tok_bob_secret".into()), None);

    srv_a.register_shared_drive(SharedDrive::new("sd_fin_a", &f.shared_drive_name));
    srv_b.register_shared_drive(SharedDrive::new("sd_fin_b", &f.shared_drive_name));

    let body_a = b"Alice Confidential Q4 Numbers".to_vec();
    let body_b = b"Bob Independent Q4 Numbers".to_vec();
    srv_a.seed_file(
        DriveFile::regular("fa_1", &f.overlapping_file_name, "")
            .with_drive("sd_fin_a")
            .with_parent("sd_fin_a"),
        body_a.clone(),
    );
    srv_b.seed_file(
        DriveFile::regular("fb_1", &f.overlapping_file_name, "")
            .with_drive("sd_fin_b")
            .with_parent("sd_fin_b"),
        body_b.clone(),
    );

    let tmp = TempDir::new()?;
    let store_a = TokenStore::for_account(tmp.path(), &f.account_a)?;
    let store_b = TokenStore::for_account(tmp.path(), &f.account_b)?;
    store_a.save(&OAuthTokenSet::new("tok_alice_secret", None, 0))?;
    store_b.save(&OAuthTokenSet::new("tok_bob_secret", None, 0))?;

    let mut cfg_a = DriveHttpConfig::with_base_url(srv_a.base_url());
    cfg_a.access_token = Some(store_a.load()?.access_token);
    let mut cfg_b = DriveHttpConfig::with_base_url(srv_b.base_url());
    cfg_b.access_token = Some(store_b.load()?.access_token);

    let root_a = tmp.path().join("sync_alice");
    let root_b = tmp.path().join("sync_bob");
    let db_a = tmp.path().join("alice.db");
    let db_b = tmp.path().join("bob.db");

    let mut client_a = DiskSyncClient::open(
        &root_a,
        &db_a,
        DriveHttpClient::new(cfg_a)?,
        SyncPlanConfig::default(),
    )?;
    client_a.db_mut().set_account_id(&f.account_a)?;

    let mut client_b = DiskSyncClient::open(
        &root_b,
        &db_b,
        DriveHttpClient::new(cfg_b)?,
        SyncPlanConfig::default(),
    )?;
    client_b.db_mut().set_account_id(&f.account_b)?;

    client_a.sync_once()?;
    client_b.sync_once()?;

    let rel = format!(
        "Shared Drives/{}/{}",
        f.shared_drive_name, f.overlapping_file_name
    );
    let disk_a = fs::read(root_a.join(&rel))?;
    let disk_b = fs::read(root_b.join(&rel))?;

    let ok = store_a.path() != store_b.path()
        && client_a.db().get_account_id()?.as_deref() == Some(f.account_a.as_str())
        && client_b.db().get_account_id()?.as_deref() == Some(f.account_b.as_str())
        && disk_a == body_a
        && disk_b == body_b
        && disk_a != disk_b
        && client_a.db().get_item("fb_1")?.is_none()
        && client_b.db().get_item("fa_1")?.is_none();

    Ok((
        ok,
        format!(
            "accounts_isolated={ok}, alice_items={}, bob_items={}",
            client_a.db().list_items()?.len(),
            client_b.db().list_items()?.len()
        ),
    ))
}

fn eval_stream_files_cli_e2e(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: StreamFilesCliE2eFixture = serde_json::from_value(fixture)?;
    let server = LiveMockDriveServer::start()?;
    let tmp = TempDir::new()?;
    let root = tmp.path().join("stream_e2e");
    let db_path = tmp.path().join("stream_e2e.db");

    for i in 0..f.file_count {
        let payload = vec![(i as u8).wrapping_add(10); f.file_size_bytes];
        server.seed_file(
            DriveFile::regular(format!("sf_{i}"), format!("Media_{i}.bin"), ""),
            payload,
        );
    }

    let mut client = DiskSyncClient::open(
        &root,
        &db_path,
        fast_parity_http(&server.base_url(), MIN_CHUNK_GRANULARITY)?,
        stream_plan_config(),
    )?;

    let r1 = client.sync_once()?;
    let summary_after_init = client.db().cache_usage_summary()?;

    // Second sync MUST NOT treat lightweight CloudStub files on disk as local edits!
    let r2 = client.sync_once()?;

    // Hydrate sf_0, pin sf_1, then evict with budget 0 -> sf_0 dehydrates, sf_1 stays pinned!
    client.hydrate("sf_0", None)?;
    client.pin_offline("Media_1.bin")?;
    let evict = client.evict_cache(0)?;
    let summary_after_evict = client.db().cache_usage_summary()?;

    let ok = r1.downloads == f.file_count
        && summary_after_init.stub_count == f.file_count
        && summary_after_init.cached_bytes == 0
        && r2.uploads == 0
        && r2.actions_planned == 0
        && evict.evicted_file_ids == vec!["sf_0".to_string()]
        && evict.protected_pinned_ids == vec!["sf_1".to_string()]
        && summary_after_evict.pinned_count == 1
        && summary_after_evict.stub_count == f.file_count.saturating_sub(1);

    Ok((
        ok,
        format!(
            "init_stubs={}, noop_uploads={}, evicted={:?}, pinned={}",
            summary_after_init.stub_count,
            r2.uploads,
            evict.evicted_file_ids,
            summary_after_evict.pinned_count
        ),
    ))
}

fn eval_http_range_sha256_guard(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: HttpRangeSha256GuardFixture = serde_json::from_value(fixture)?;
    let server = LiveMockDriveServer::start()?;
    let http = fast_parity_http(&server.base_url(), MIN_CHUNK_GRANULARITY)?;
    let tmp = TempDir::new()?;
    let db_path = tmp.path().join("sha_guard.db");
    let dest = tmp.path().join("Important.dat");
    let part = tmp.path().join(".Important.dat.gdrive.part");

    fs::write(&dest, f.existing_clean_content.as_bytes())?;
    let seeded = server.seed_file(
        DriveFile::regular("f_sha_guard", "Important.dat", "").with_version(2),
        f.remote_content.as_bytes().to_vec(),
    );
    server.set_corrupt_download(Some("f_sha_guard".into()));

    let mut db = SyncDb::open(&db_path)?;
    let req = DownloadResumeRequest {
        file_id: "f_sha_guard".into(),
        dest_path: dest.clone(),
        part_path: Some(part.clone()),
        expected_size: Some(seeded.size),
        expected_version: seeded.version,
        expected_md5: None, // Force SHA-256 verification path directly!
        expected_sha256: seeded.sha256_checksum.clone(),
        crash_after_bytes: None,
    };
    let err = http.download_file_resumable(Some(&mut db), &req);
    let rejected = matches!(err, Err(GDriveError::ChecksumMismatch { .. }));
    let clean_untouched = fs::read_to_string(&dest)? == f.existing_clean_content;
    let no_part_left = !part.exists();
    let db_cleaned = db.get_download_session("f_sha_guard")?.is_none();

    let ok = rejected && clean_untouched && no_part_left && db_cleaned;
    Ok((
        ok,
        format!(
            "sha256_rejected={rejected}, clean_untouched={clean_untouched}, no_part_left={no_part_left}"
        ),
    ))
}

fn eval_live_three_client_chaos(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    use std::collections::BTreeSet;

    let f: LiveThreeClientChaosFixture = serde_json::from_value(fixture)?;
    let server = LiveMockDriveServer::start()?;
    server.register_shared_drive(
        SharedDrive::new("sd_chaos", &f.shared_drive_name).with_role(SharedDriveRole::Organizer),
    );
    server.seed_file(
        DriveFile::folder("dir_1", "Src")
            .with_drive("sd_chaos")
            .with_parent("sd_chaos"),
        vec![],
    );
    server.seed_file(
        DriveFile::folder("dir_2", "Dst")
            .with_drive("sd_chaos")
            .with_parent("sd_chaos"),
        vec![],
    );
    server.seed_file(
        DriveFile::regular("f_sd_doc", "Plan.md", "")
            .with_drive("sd_chaos")
            .with_parent("dir_1"),
        b"plan v1".to_vec(),
    );
    server.seed_file(
        DriveFile::regular("f_tr", "RestoreMe.txt", ""),
        b"restore-me-payload".to_vec(),
    );

    let tmp = TempDir::new()?;
    let dir_a = tmp.path().join("a");
    let dir_b = tmp.path().join("b");
    let dir_c = tmp.path().join("c");
    let mut ca = DiskSyncClient::open(
        &dir_a,
        tmp.path().join("a.db"),
        fast_parity_http(&server.base_url(), MIN_CHUNK_GRANULARITY)?,
        SyncPlanConfig::default(),
    )?;
    let mut cb = DiskSyncClient::open(
        &dir_b,
        tmp.path().join("b.db"),
        fast_parity_http(&server.base_url(), MIN_CHUNK_GRANULARITY)?,
        SyncPlanConfig::default(),
    )?;
    let mut cc = DiskSyncClient::open(
        &dir_c,
        tmp.path().join("c.db"),
        fast_parity_http(&server.base_url(), MIN_CHUNK_GRANULARITY)?,
        SyncPlanConfig::default(),
    )?;

    ca.sync_once()?;
    cb.sync_once()?;
    cc.sync_once()?;

    // Duplicate creations by A and B + concurrent Shared Drive edit + large crash upload by C.
    let dup_a = b"CHAOS_DUP_A".to_vec();
    let dup_b = b"CHAOS_DUP_B".to_vec();
    let sd_a = b"CHAOS_SD_A".to_vec();
    let sd_b = b"CHAOS_SD_B".to_vec();
    let big_c: Vec<u8> = (0..f.upload_crash_payload_bytes)
        .map(|i| ((i * 19 + 7) % 251) as u8)
        .collect();
    let sd_rel = format!("Shared Drives/{}/Src/Plan.md", f.shared_drive_name);

    fs::write(dir_a.join("My Drive/Dup.pdf"), &dup_a)?;
    fs::write(dir_b.join("My Drive/Dup.pdf"), &dup_b)?;
    fs::write(dir_a.join(&sd_rel), &sd_a)?;
    fs::write(dir_b.join(&sd_rel), &sd_b)?;
    fs::write(dir_c.join("My Drive/CrashUpload.bin"), &big_c)?;

    ca.sync_once()?;
    let crashed = matches!(
        cc.sync_once_with_crash(Some(f.crash_after_chunks)),
        Err(GDriveError::SimulatedCrash { .. })
    );
    let rb = cb.sync_once()?;

    // Move Plan.md Src -> Dst, trash & restore RestoreMe.txt, expire 410 pageToken!
    let _ = ca.http().patch_file_metadata(
        "f_sd_doc",
        &FileMetadataPatch {
            add_parents: vec!["dir_2".into()],
            remove_parents: vec!["dir_1".into()],
            ..FileMetadataPatch::default()
        },
    )?;
    server.trash_file("f_tr");
    cb.sync_once()?;
    server.untrash_file("f_tr");
    if f.trigger_410_resync {
        let head = server.current_head_token();
        server.expire_tokens_before(None, head, 410);
    }

    cc.sync_once()?;
    let ra_resync = ca.sync_once()?;

    for _ in 0..3 {
        ca.sync_once()?;
        cb.sync_once()?;
        cc.sync_once()?;
    }
    let fa = ca.sync_once()?;
    let fb = cb.sync_once()?;
    let fc = cc.sync_once()?;

    let collect_hashes = |root: &std::path::Path, paths: &BTreeMap<String, String>| {
        let mut out = BTreeMap::new();
        for (fid, rel) in paths {
            let full = root.join(rel);
            if full.is_file() {
                if let Ok((_, md5)) = hash_file_streaming(&full) {
                    out.insert(fid.clone(), (rel.clone(), md5));
                }
            }
        }
        out
    };
    let ha = collect_hashes(&dir_a, &fa.materialized_paths);
    let hb = collect_hashes(&dir_b, &fb.materialized_paths);
    let hc = collect_hashes(&dir_c, &fc.materialized_paths);

    let surviving: BTreeSet<String> = ha.values().map(|(_, m)| m.clone()).collect();
    let zero_loss = [
        &dup_a,
        &dup_b,
        &sd_a,
        &sd_b,
        &big_c,
        &b"restore-me-payload".to_vec(),
    ]
    .iter()
    .all(|bytes| surviving.contains(&md5_hex(bytes)));

    let ok = crashed
        && rb.conflicts_preserved >= 1
        && (!f.trigger_410_resync || ra_resync.full_resync_triggered)
        && server.status_probe_count() >= 1
        && fa.actions_planned == 0
        && fb.actions_planned == 0
        && fc.actions_planned == 0
        && ha == hb
        && hb == hc
        && zero_loss;

    Ok((
        ok,
        format!(
            "converged_3way={}, zero_loss={}, 410_resync={}, probes={}, files={}",
            ha == hb && hb == hc,
            zero_loss,
            ra_resync.full_resync_triggered,
            server.status_probe_count(),
            ha.len()
        ),
    ))
}

fn eval_conflict_resolver_strategy(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: ConflictResolverStrategyFixture = serde_json::from_value(fixture)?;
    let strategy = ConflictResolutionStrategy::parse_str(&f.strategy)
        .ok_or_else(|| format!("invalid strategy: {}", f.strategy))?;
    let server = LiveMockDriveServer::start()?;
    server.seed_file(
        DriveFile::regular("f_conf", &f.file_name, ""),
        f.initial_content.as_bytes().to_vec(),
    );

    let tmp = TempDir::new()?;
    let root = tmp.path().join("root");
    let mut client = DiskSyncClient::open(
        &root,
        tmp.path().join("sync.db"),
        fast_parity_http(&server.base_url(), MIN_CHUNK_GRANULARITY)?,
        SyncPlanConfig::default(),
    )?;
    client.sync_once()?;

    // Trigger conflict!
    fs::write(root.join(&f.file_name), f.local_content.as_bytes())?;
    if f.remote_trash {
        server.trash_file("f_conf");
    } else {
        server.seed_file(
            DriveFile::regular("f_conf", &f.file_name, ""),
            f.remote_content.as_bytes().to_vec(),
        );
    }
    let sync_rep = client.sync_once()?;
    let unresolved_before = client.list_conflicts(false)?.len();
    let res = client.resolve_conflict(&f.file_name, strategy)?;
    let unresolved_after = client.list_conflicts(false)?.len();

    let strategy_ok = match strategy {
        ConflictResolutionStrategy::KeepLocal => {
            res.uploaded_to_remote
                && res.removed_local_conflict_copy
                && fs::read_to_string(root.join(&f.file_name))? == f.local_content
                && server.get_content("f_conf").as_deref() == Some(f.local_content.as_bytes())
                && !server.snapshot_files()["f_conf"].trashed
        }
        ConflictResolutionStrategy::KeepRemote => {
            res.removed_local_conflict_copy
                && fs::read_to_string(root.join(&f.file_name))? == f.remote_content
                && server.get_content("f_conf").as_deref() == Some(f.remote_content.as_bytes())
        }
        ConflictResolutionStrategy::KeepBoth => {
            !res.removed_local_conflict_copy
                && root.join(&res.local_rel_path).is_file()
                && root.join(&res.conflict_copy_rel_path).is_file()
                && fs::read_to_string(root.join(&res.local_rel_path))? == f.remote_content
                && fs::read_to_string(root.join(&res.conflict_copy_rel_path))? == f.local_content
        }
    };

    let ok = sync_rep.conflicts_preserved == 1
        && unresolved_before == 1
        && unresolved_after == 0
        && strategy_ok;
    Ok((
        ok,
        format!(
            "strategy={}, before={}, after={}, uploaded={}, removed_copy={}",
            strategy.as_str(),
            unresolved_before,
            unresolved_after,
            res.uploaded_to_remote,
            res.removed_local_conflict_copy
        ),
    ))
}

fn eval_revisions_list_history(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: RevisionsListHistoryFixture = serde_json::from_value(fixture)?;
    let server = LiveMockDriveServer::start()?;
    server.set_forced_page_size(Some(f.forced_page_size));
    for v in &f.versions {
        server.seed_file(
            DriveFile::regular("f_rev_hist", &f.file_name, ""),
            v.as_bytes().to_vec(),
        );
    }

    let http = fast_parity_http(&server.base_url(), MIN_CHUNK_GRANULARITY)?;
    let revs = http.list_revisions("f_rev_hist", Some(f.forced_page_size))?;
    let all_match = revs.len() == f.versions.len()
        && revs.iter().enumerate().all(|(idx, r)| {
            let expected_bytes = f.versions[idx].as_bytes();
            r.id == format!("rev_{}", idx + 1)
                && r.size == expected_bytes.len() as u64
                && r.md5_checksum.as_deref() == Some(md5_hex(expected_bytes).as_str())
        });

    Ok((
        all_match && server.revisions_served_count() >= 2,
        format!(
            "revisions={}, pages_served={}",
            revs.len(),
            server.revisions_served_count()
        ),
    ))
}

fn eval_revisions_point_in_time_restore(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: RevisionsRestoreFixture = serde_json::from_value(fixture)?;
    let server = LiveMockDriveServer::start()?;
    for v in &f.versions {
        server.seed_file(
            DriveFile::regular("f_pit", &f.file_name, ""),
            v.as_bytes().to_vec(),
        );
    }

    let tmp = TempDir::new()?;
    let root_a = tmp.path().join("a");
    let root_b = tmp.path().join("b");
    let mut client_a = DiskSyncClient::open(
        &root_a,
        tmp.path().join("a.db"),
        fast_parity_http(&server.base_url(), MIN_CHUNK_GRANULARITY)?,
        SyncPlanConfig::default(),
    )?;
    let mut client_b = DiskSyncClient::open(
        &root_b,
        tmp.path().join("b.db"),
        fast_parity_http(&server.base_url(), MIN_CHUNK_GRANULARITY)?,
        SyncPlanConfig::default(),
    )?;
    client_a.sync_once()?;
    client_b.sync_once()?;

    if let Some(ref dirty) = f.dirty_local_edit {
        fs::write(root_a.join(&f.file_name), dirty.as_bytes())?;
    }

    let report =
        client_a.restore_revision(&f.file_name, &f.restore_revision_id, f.push_to_remote)?;
    let target_idx = f
        .restore_revision_id
        .strip_prefix("rev_")
        .and_then(|n| n.parse::<usize>().ok())
        .unwrap_or(1)
        .saturating_sub(1);
    let expected_body = &f.versions[target_idx];

    let disk_matches = fs::read_to_string(root_a.join(&f.file_name))? == *expected_body;
    let backup_ok = match (&f.dirty_local_edit, &report.dirty_backup_rel_path) {
        (Some(dirty), Some(rel)) => fs::read_to_string(root_a.join(rel))? == *dirty,
        (None, None) => true,
        _ => false,
    };

    let peer_ok = if f.push_to_remote {
        client_b.sync_once()?;
        fs::read_to_string(root_b.join(&f.file_name))? == *expected_body
    } else {
        true
    };

    let ok = disk_matches && backup_ok && peer_ok && report.revision_id == f.restore_revision_id;
    Ok((
        ok,
        format!(
            "restored={}, bytes={}, backup={:?}, peer_synced={peer_ok}",
            report.revision_id, report.bytes_restored, report.dirty_backup_rel_path
        ),
    ))
}

fn eval_revisions_keep_forever(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: RevisionsKeepForeverFixture = serde_json::from_value(fixture)?;
    let server = LiveMockDriveServer::start()?;
    for v in &f.versions {
        server.seed_file(
            DriveFile::regular("f_kf", &f.file_name, ""),
            v.as_bytes().to_vec(),
        );
    }

    let tmp = TempDir::new()?;
    let mut client = DiskSyncClient::open(
        tmp.path().join("root"),
        tmp.path().join("kf.db"),
        fast_parity_http(&server.base_url(), MIN_CHUNK_GRANULARITY)?,
        SyncPlanConfig::default(),
    )?;
    client.sync_once()?;

    let pinned = client.set_revision_keep_forever(&f.file_name, &f.target_revision_id, true)?;
    let after_true = client.list_revisions("f_kf")?;
    let unpinned = client.set_revision_keep_forever("f_kf", &f.target_revision_id, false)?;
    let after_false = client.list_revisions("f_kf")?;

    let true_persisted = after_true
        .iter()
        .find(|r| r.id == f.target_revision_id)
        .is_some_and(|r| r.keep_forever);
    let false_persisted = after_false
        .iter()
        .find(|r| r.id == f.target_revision_id)
        .is_some_and(|r| !r.keep_forever);

    let ok = pinned.keep_forever && true_persisted && !unpinned.keep_forever && false_persisted;
    Ok((
        ok,
        format!(
            "rev={}, toggled_true={true_persisted}, toggled_false={false_persisted}",
            f.target_revision_id
        ),
    ))
}

fn eval_quota_storage_exceeded(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: QuotaStorageExceededFixture = serde_json::from_value(fixture)?;
    let server = LiveMockDriveServer::start()?;
    server.set_storage_quota_limit(Some(f.quota_limit_bytes));
    server.seed_file(
        DriveFile::regular("f_old", "OldLarge.bin", ""),
        vec![b'X'; f.existing_file_bytes],
    );

    let tmp = TempDir::new()?;
    let root = tmp.path().join("qroot");
    let mut client = DiskSyncClient::open(
        &root,
        tmp.path().join("q.db"),
        fast_parity_http(&server.base_url(), MIN_CHUNK_GRANULARITY)?,
        SyncPlanConfig::default(),
    )?;
    client.sync_once()?;

    // Exceeds quota -> pauses My Drive uploads cleanly without touching local file!
    let pending = vec![b'U'; f.pending_upload_bytes];
    fs::write(root.join("Pending.bin"), &pending)?;
    let r1 = client.sync_once()?;

    // Downloads still work while paused!
    server.seed_file(
        DriveFile::regular("f_dl_ok", "Notice.txt", ""),
        f.remote_download_payload.as_bytes().to_vec(),
    );
    let r2 = client.sync_once()?;

    // Deleting OldLarge.bin locally frees space -> Pending.bin auto-resumes in the same sync!
    fs::remove_file(root.join("OldLarge.bin"))?;
    let r3 = client.sync_once()?;
    let r4 = client.sync_once()?;

    let ok = r1.quota_paused_uploads == 1
        && r1.quota_paused_drives == vec!["my_drive"]
        && fs::read(root.join("Pending.bin"))? == pending
        && r2.downloads == 1
        && fs::read_to_string(root.join("Notice.txt"))? == f.remote_download_payload
        && r3.quota_resumed_drives == vec!["my_drive"]
        && r3.uploads == 1
        && !client.db().is_drive_quota_paused(None)?
        && r4.actions_planned == 0;

    Ok((
        ok,
        format!(
            "paused_uploads={}, dl_while_paused={}, resumed={}, final_noop={}",
            r1.quota_paused_uploads,
            r2.downloads,
            r3.uploads,
            r4.actions_planned == 0
        ),
    ))
}

fn eval_quota_team_drive_limit(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: QuotaTeamDriveLimitFixture = serde_json::from_value(fixture)?;
    let server = LiveMockDriveServer::start()?;
    server.register_shared_drive(
        SharedDrive::new(&f.shared_drive_id, &f.shared_drive_name)
            .with_role(SharedDriveRole::Organizer),
    );
    server.set_shared_drive_file_limit(&f.shared_drive_id, Some(f.max_files));
    server.seed_file(
        DriveFile::regular("f_sd_1", "ExistingSD.txt", "")
            .with_drive(&f.shared_drive_id)
            .with_parent(&f.shared_drive_id),
        b"occupies-slot-1".to_vec(),
    );

    let tmp = TempDir::new()?;
    let root = tmp.path().join("td_root");
    let mut client = DiskSyncClient::open(
        &root,
        tmp.path().join("td.db"),
        fast_parity_http(&server.base_url(), MIN_CHUNK_GRANULARITY)?,
        SyncPlanConfig::default(),
    )?;
    client.sync_once()?;

    // Add blocked file in Shared Drive AND a normal file in My Drive simultaneously!
    let sd_dir = root.join("Shared Drives").join(&f.shared_drive_name);
    fs::create_dir_all(root.join("My Drive"))?;
    fs::write(sd_dir.join("BlockedSD.txt"), b"blocked-by-team-limit")?;
    fs::write(
        root.join("My Drive/MyDriveOk.txt"),
        f.my_drive_upload_payload.as_bytes(),
    )?;

    let r1 = client.sync_once()?;
    // Shared Drive paused, My Drive STILL succeeded!
    let sd_paused = client
        .db()
        .is_drive_quota_paused(Some(&f.shared_drive_id))?;
    let my_paused = client.db().is_drive_quota_paused(None)?;

    // Free slot in Shared Drive by deleting ExistingSD.txt -> BlockedSD.txt auto-resumes!
    fs::remove_file(sd_dir.join("ExistingSD.txt"))?;
    let r2 = client.sync_once()?;
    let sd_resumed = !client
        .db()
        .is_drive_quota_paused(Some(&f.shared_drive_id))?;

    let ok = r1.quota_paused_uploads == 1
        && r1.uploads == 1
        && sd_paused
        && !my_paused
        && r2.uploads == 1
        && sd_resumed;
    Ok((
        ok,
        format!(
            "sd_paused={sd_paused}, my_drive_unaffected={}, resumed_uploads={}",
            !my_paused && r1.uploads == 1,
            r2.uploads
        ),
    ))
}

fn eval_about_and_status_json(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: AboutAndStatusFixture = serde_json::from_value(fixture)?;
    let server = LiveMockDriveServer::start()?;
    server.set_storage_quota_limit(Some(f.quota_limit_bytes));
    server.set_about_user(Some("Test User".into()), Some(f.account_id.clone()));
    server.register_shared_drive(
        SharedDrive::new("sd_plat", &f.shared_drive_name).with_role(SharedDriveRole::Organizer),
    );
    server.seed_file(
        DriveFile::regular("f_my", "MyFile.bin", ""),
        vec![b'M'; f.file_payload_bytes],
    );
    server.seed_file(
        DriveFile::regular("f_sd", "TeamFile.bin", "")
            .with_drive("sd_plat")
            .with_parent("sd_plat"),
        vec![b'T'; f.file_payload_bytes / 2],
    );

    let tmp = TempDir::new()?;
    let root = tmp.path().join("st_root");
    let db_path = tmp.path().join("st.db");
    let mut client = DiskSyncClient::open(
        &root,
        &db_path,
        fast_parity_http(&server.base_url(), MIN_CHUNK_GRANULARITY)?,
        SyncPlanConfig::default(),
    )?;
    client.db_mut().set_account_id(&f.account_id)?;
    client.sync_once()?;

    let mut db = SyncDb::open(&db_path)?;
    let status = collect_sync_status(&root, &db_path, &mut db, Some(client.http()))?;
    let json = serde_json::to_string(&status)?;
    let roundtrip: gdrive_desktop_core::SyncStatusReport = serde_json::from_str(&json)?;

    let ok = roundtrip == status
        && status.account_id.as_deref() == Some(f.account_id.as_str())
        && status.active_files == 2
        && status.shared_drives.len() == 1
        && status.shared_drives[0].active_items == 1
        && status.my_drive.active_items == 1
        && status.storage_quota.as_ref().is_some_and(|q| {
            q.limit == Some(f.quota_limit_bytes) && q.usage == f.file_payload_bytes as u64
        })
        && status.cache_residency.cached_bytes
            == (f.file_payload_bytes + f.file_payload_bytes / 2) as u64;

    Ok((
        ok,
        format!(
            "active={}, shared_drives={}, quota_usage={}, cached_bytes={}",
            status.active_files,
            status.shared_drives.len(),
            status.storage_quota.as_ref().map(|q| q.usage).unwrap_or(0),
            status.cache_residency.cached_bytes
        ),
    ))
}

fn eval_doctor_orphan_parts(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: DoctorOrphanPartsFixture = serde_json::from_value(fixture)?;
    let tmp = TempDir::new()?;
    let root = tmp.path().join("doc_root");
    fs::create_dir_all(root.join("sub"))?;
    let db_path = root.join(".gdrive-sync.db");
    let mut db = SyncDb::open(&db_path)?;

    for part in &f.orphan_part_names {
        let full = root.join(part);
        if let Some(p) = full.parent() {
            fs::create_dir_all(p)?;
        }
        fs::write(&full, b"partial-orphan-bytes")?;
    }
    if f.include_stale_download_session {
        db.upsert_download_session(&ResumableDownloadSession {
            file_id: "f_stale_dl".into(),
            part_path: root
                .join(".missing.gdrive.part")
                .to_string_lossy()
                .to_string(),
            dest_path: root.join("missing.bin").to_string_lossy().to_string(),
            expected_size: 2048,
            downloaded_bytes: 512,
            expected_version: Some(1),
            expected_md5: None,
            expected_sha256: None,
        })?;
    }

    let before = run_doctor(&root, Some(".gdrive-sync.db"), &mut db, false)?;
    let after = run_doctor(&root, Some(".gdrive-sync.db"), &mut db, true)?;

    let ok = before.sqlite_integrity == "ok"
        && !before.healthy
        && before.orphan_part_files.len() == f.orphan_part_names.len()
        && after.healthy
        && after.orphan_part_files.is_empty()
        && after.orphan_parts_repaired.len() == f.orphan_part_names.len()
        && (!f.include_stale_download_session
            || after.stale_download_sessions_repaired == vec!["f_stale_dl"]);
    Ok((
        ok,
        format!(
            "sqlite={}, found_parts={}, repaired_parts={}, healthy_after={}",
            after.sqlite_integrity,
            before.orphan_part_files.len(),
            after.orphan_parts_repaired.len(),
            after.healthy
        ),
    ))
}

fn eval_doctor_shortcuts_and_dups(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: DoctorShortcutsAndDupsFixture = serde_json::from_value(fixture)?;
    let tmp = TempDir::new()?;
    let root = tmp.path().join("doc_graph");
    fs::create_dir_all(&root)?;
    let db_path = root.join(".gdrive-sync.db");
    let mut db = SyncDb::open(&db_path)?;

    let mut records = Vec::new();
    for i in 0..f.duplicate_count {
        let fid = format!("dup_{i}");
        records.push(DbItemRecord::from_drive_file(
            &DriveFile::regular(&fid, "SharedName.pdf", format!("m_{i}")).with_size(128),
            Some(format!("SharedName_{i}.pdf")),
            10,
            None,
        ));
    }
    for i in 0..f.shortcut_cycle_len {
        let fid = format!("sc_{i}");
        let next = format!("sc_{}", (i + 1) % f.shortcut_cycle_len);
        records.push(DbItemRecord::from_drive_file(
            &DriveFile::shortcut(&fid, format!("Link_{i}"), next, None),
            Some(format!("Link_{i}")),
            10,
            None,
        ));
    }
    if f.include_broken_shortcut {
        records.push(DbItemRecord::from_drive_file(
            &DriveFile::shortcut("sc_broken", "DeadLink", "missing_target", None),
            Some("DeadLink".into()),
            10,
            None,
        ));
    }
    if f.include_parent_cycle {
        records.push(DbItemRecord::from_drive_file(
            &DriveFile::folder("pc_a", "DirA").with_parent("pc_b"),
            Some("DirA".into()),
            10,
            None,
        ));
        records.push(DbItemRecord::from_drive_file(
            &DriveFile::folder("pc_b", "DirB").with_parent("pc_a"),
            Some("DirB".into()),
            10,
            None,
        ));
    }
    db.upsert_items_tx(&records)?;

    let report = run_doctor(&root, Some(".gdrive-sync.db"), &mut db, false)?;
    let ok = report.sqlite_integrity == "ok"
        && report.tree_bijective
        && report.duplicate_name_groups.len() == 1
        && report.duplicate_name_groups[0].file_ids.len() == f.duplicate_count
        && report.shortcut_cycles.len() == f.shortcut_cycle_len
        && (!f.include_broken_shortcut || report.broken_shortcuts.len() == 1)
        && (!f.include_parent_cycle || !report.parent_cycles.is_empty());

    Ok((
        ok,
        format!(
            "bijective={}, dup_groups={}, sc_cycles={}, broken={}, parent_cycles={}",
            report.tree_bijective,
            report.duplicate_name_groups.len(),
            report.shortcut_cycles.len(),
            report.broken_shortcuts.len(),
            report.parent_cycles.len()
        ),
    ))
}

fn http_get_raw(addr: std::net::SocketAddr, path: &str) -> Result<String, std::io::Error> {
    use std::io::{Read, Write};
    let mut stream = std::net::TcpStream::connect(addr)?;
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
    )?;
    stream.flush()?;
    let mut buf = String::new();
    stream.read_to_string(&mut buf)?;
    Ok(buf)
}

fn eval_prometheus_metrics_exporter(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: PrometheusMetricsFixture = serde_json::from_value(fixture)?;
    let tmp = TempDir::new()?;
    let root = tmp.path().join("prom_root");
    fs::create_dir_all(&root)?;
    let db_path = root.join(".gdrive-sync.db");
    let mut db = SyncDb::open(&db_path)?;
    db.set_account_id(&f.account_id)?;
    db.set_cached_storage_quota(&gdrive_desktop_core::StorageQuota {
        limit: Some(f.quota_limit_bytes),
        usage: 1024,
        usage_in_drive: 1024,
        usage_in_drive_trash: 0,
    })?;
    for i in 0..f.active_file_count {
        let mut rec = DbItemRecord::from_drive_file(
            &DriveFile::regular(format!("pf_{i}"), format!("File_{i}.bin"), format!("m_{i}"))
                .with_size(256),
            Some(format!("File_{i}.bin")),
            100,
            None,
        );
        rec.cached_bytes = 256;
        db.upsert_item(&rec)?;
    }

    let status = collect_sync_status(&root, &db_path, &mut db, None)?;
    let body = render_prometheus_metrics(
        &status,
        &MetricsCounters {
            sync_cycles_total: f.sync_cycles_total,
            uploads_total: f.uploads_total,
            downloads_total: f.downloads_total,
            retries_total: 2,
            token_refreshes_total: 1,
            quota_pauses_total: 0,
        },
    );

    let server = MetricsHttpServer::start("127.0.0.1:0", body.clone(), Some(2))?;
    let metrics_resp = http_get_raw(server.local_addr(), "/metrics")?;
    let health_resp = http_get_raw(server.local_addr(), "/healthz")?;
    server.wait();

    let ok = metrics_resp.starts_with("HTTP/1.1 200 OK")
        && metrics_resp.contains("text/plain; version=0.0.4")
        && metrics_resp.contains(&format!(
            "gdrive_desktop_items_total{{state=\"active_files\"}} {}",
            f.active_file_count
        ))
        && metrics_resp.contains(&format!(
            "gdrive_desktop_quota_bytes{{kind=\"limit\"}} {}",
            f.quota_limit_bytes
        ))
        && metrics_resp.contains(&format!(
            "gdrive_desktop_sync_cycles_total {}",
            f.sync_cycles_total
        ))
        && health_resp.starts_with("HTTP/1.1 200 OK")
        && health_resp.contains("\"status\":\"ok\"");

    Ok((
        ok,
        format!(
            "metrics_bytes={}, active_files={}, healthz_ok={}",
            body.len(),
            f.active_file_count,
            health_resp.contains("\"status\":\"ok\"")
        ),
    ))
}

fn eval_pass5_enterprise_workflow_e2e(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: Pass5EnterpriseWorkflowFixture = serde_json::from_value(fixture)?;
    let server = LiveMockDriveServer::start()?;
    server.set_storage_quota_limit(Some(f.quota_limit_bytes));
    server.set_about_user(Some("Enterprise Ops".into()), Some(f.account_id.clone()));
    server.register_shared_drive(
        SharedDrive::new("sd_ops", &f.shared_drive_name).with_role(SharedDriveRole::Organizer),
    );
    server.seed_file(
        DriveFile::regular("f_doc", "Policy.txt", ""),
        b"policy-v1".to_vec(),
    );
    server.seed_file(
        DriveFile::regular("f_doc", "Policy.txt", ""),
        b"policy-v2".to_vec(),
    );

    let tmp = TempDir::new()?;
    let root = tmp.path().join("ent_root");
    let db_path = root.join(".gdrive-sync.db");
    let mut client = DiskSyncClient::open(
        &root,
        &db_path,
        fast_parity_http(&server.base_url(), MIN_CHUNK_GRANULARITY)?,
        SyncPlanConfig::default(),
    )?;
    client.db_mut().set_account_id(&f.account_id)?;
    client.sync_once()?;

    // 1. Trigger conflict on Policy.txt and resolve with keep-local.
    fs::write(root.join("My Drive/Policy.txt"), b"policy-v3-local")?;
    server.seed_file(
        DriveFile::regular("f_doc", "Policy.txt", ""),
        b"policy-v3-remote".to_vec(),
    );
    client.sync_once()?;
    client.resolve_conflict("My Drive/Policy.txt", ConflictResolutionStrategy::KeepLocal)?;

    // 2. Restore rev_1 via Revisions API + toggle keepForever.
    let revs = client.list_revisions("f_doc")?;
    let pinned = client.set_revision_keep_forever("f_doc", "rev_1", true)?;
    let restored = client.restore_revision("f_doc", "rev_1", true)?;

    // 3. Verify doctor + status --json + Prometheus metrics.
    let mut db = SyncDb::open(&db_path)?;
    let doc = run_doctor(&root, Some(".gdrive-sync.db"), &mut db, true)?;
    let status = collect_sync_status(&root, &db_path, &mut db, Some(client.http()))?;
    let prom = render_prometheus_metrics(&status, &MetricsCounters::default());

    let ok = revs.len() >= 3
        && pinned.keep_forever
        && restored.bytes_restored == 9
        && fs::read_to_string(root.join("My Drive/Policy.txt"))? == "policy-v1"
        && doc.healthy
        && status.unresolved_conflicts == 0
        && prom.contains("gdrive_desktop_conflicts_unresolved 0");

    Ok((
        ok,
        format!(
            "revs={}, restored_rev={}, doctor_healthy={}, conflicts={}",
            revs.len(),
            restored.revision_id,
            doc.healthy,
            status.unresolved_conflicts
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
        let (ok, detail) =
            eval_fixture(fixture).map_err(|e| format!("case {} failed: {e}", c.id))?;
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

    // 2b. Dedicated 20,000-item Drive tree materialization + SQLite WAL bulk commit/reload benchmark!
    let scale_tree_20k = build_scale_tree(200, 19_800);
    let mut scale_20k_total_ms = 0.0f64;
    let mut last_mat_20k = None;
    for _ in 0..iters {
        let t0 = Instant::now();
        let mat = scale_tree_20k.materialize(&cfg)?;
        assert_eq!(mat.entries.len(), 20_000);
        assert!(mat.is_bijective());
        scale_20k_total_ms += t0.elapsed().as_secs_f64() * 1000.0;
        last_mat_20k = Some(mat);
    }
    let scale_20k_avg_ms = scale_20k_total_ms / (iters as f64);
    let items_20k_per_sec = 20_000.0 / (scale_20k_avg_ms / 1000.0);
    println!(
        "20,000-item Drive tree materialization: avg {:.2} ms/run ({:.0} items/sec over {} runs)",
        scale_20k_avg_ms, items_20k_per_sec, iters
    );

    if let Some(mat_20k) = last_mat_20k {
        let records: Vec<DbItemRecord> = scale_tree_20k
            .files
            .values()
            .map(|file| {
                let rel = mat_20k.entries.get(&file.id).map(|e| e.local_path.clone());
                DbItemRecord::from_drive_file(file, rel, 1_700_000_000, None)
            })
            .collect();
        let sds: Vec<SharedDrive> = scale_tree_20k.shared_drives.values().cloned().collect();
        let mut tokens = BTreeMap::new();
        tokens.insert(MY_DRIVE_TOKEN_KEY.to_string(), "20001".to_string());

        let tmp = TempDir::new()?;
        let db_path = tmp.path().join("bench_20k.db");
        let t_commit = Instant::now();
        {
            let mut db = SyncDb::open(&db_path)?;
            db.commit_sync_state_tx(&records, &sds, &tokens)?;
        }
        let commit_ms = t_commit.elapsed().as_secs_f64() * 1000.0;

        let t_read = Instant::now();
        let reopened = SyncDb::open(&db_path)?;
        let loaded = reopened.list_items()?;
        assert_eq!(loaded.len(), 20_000);
        let read_ms = t_read.elapsed().as_secs_f64() * 1000.0;
        println!(
            "20,000-row SQLite WAL bulk commit: {:.2} ms | full reload: {:.2} ms",
            commit_ms, read_ms
        );
    }

    // 2c. Dedicated 50,000-item Drive tree materialization + SQLite WAL + sub-ms `q=` local search benchmark!
    let mut scale_tree_50k = build_scale_tree(500, 49_500);
    for (idx, file) in scale_tree_50k.files.values_mut().enumerate() {
        file.modified_time = format!("2026-{:02}-{:02}T10:00:00Z", (idx % 12) + 1, (idx % 28) + 1);
        if idx % 500 == 0 {
            file.starred = true;
            file.app_properties.insert("env".into(), "prod".into());
        }
    }
    let scale_50k_iters = 5usize;
    let mut scale_50k_total_ms = 0.0f64;
    let mut last_mat_50k = None;
    for _ in 0..scale_50k_iters {
        let t0 = Instant::now();
        let mat = scale_tree_50k.materialize(&cfg)?;
        assert_eq!(mat.entries.len(), 50_000);
        assert!(mat.is_bijective());
        scale_50k_total_ms += t0.elapsed().as_secs_f64() * 1000.0;
        last_mat_50k = Some(mat);
    }
    let scale_50k_avg_ms = scale_50k_total_ms / (scale_50k_iters as f64);
    let items_50k_per_sec = 50_000.0 / (scale_50k_avg_ms / 1000.0);
    println!(
        "50,000-item Drive tree materialization: avg {:.2} ms/run ({:.0} items/sec over {} runs)",
        scale_50k_avg_ms, items_50k_per_sec, scale_50k_iters
    );

    if let Some(mat_50k) = last_mat_50k {
        let records: Vec<DbItemRecord> = scale_tree_50k
            .files
            .values()
            .map(|file| {
                let rel = mat_50k.entries.get(&file.id).map(|e| e.local_path.clone());
                DbItemRecord::from_drive_file(file, rel, 1_700_000_000, None)
            })
            .collect();
        let sds: Vec<SharedDrive> = scale_tree_50k.shared_drives.values().cloned().collect();
        let mut tokens = BTreeMap::new();
        tokens.insert(MY_DRIVE_TOKEN_KEY.to_string(), "50001".to_string());

        let tmp = TempDir::new()?;
        let db_path = tmp.path().join("bench_50k.db");
        let t_commit = Instant::now();
        {
            let mut db = SyncDb::open(&db_path)?;
            db.commit_sync_state_tx(&records, &sds, &tokens)?;
        }
        let commit_ms = t_commit.elapsed().as_secs_f64() * 1000.0;

        let t_read = Instant::now();
        let reopened = SyncDb::open(&db_path)?;
        let loaded = reopened.list_items()?;
        assert_eq!(loaded.len(), 50_000);
        let read_ms = t_read.elapsed().as_secs_f64() * 1000.0;
        println!(
            "50,000-row SQLite WAL bulk commit: {:.2} ms | full reload: {:.2} ms",
            commit_ms, read_ms
        );

        let q_iters = 100usize;
        let q_parent = "'dir_0010' in parents and trashed = false";
        let t_qp = Instant::now();
        let mut qp_hits = 0usize;
        for _ in 0..q_iters {
            qp_hits = reopened.search_query(q_parent)?.len();
        }
        let qp_avg_us = (t_qp.elapsed().as_secs_f64() * 1_000_000.0) / (q_iters as f64);

        let q_prop = "appProperties has { key='env' and value='prod' } and starred = true";
        let t_qprop = Instant::now();
        let mut qprop_hits = 0usize;
        for _ in 0..q_iters {
            qprop_hits = reopened.search_query(q_prop)?.len();
        }
        let qprop_avg_us = (t_qprop.elapsed().as_secs_f64() * 1_000_000.0) / (q_iters as f64);

        println!(
            "50,000-row local `q=` search: `in parents` avg {:.1} us ({} hits) | `appProperties has` avg {:.1} us ({} hits) over {} runs",
            qp_avg_us, qp_hits, qprop_avg_us, qprop_hits, q_iters
        );
    }

    // 2d. Dedicated 100,000-item Drive tree materialization + SQLite WAL + indexed `q=` local search benchmark!
    let mut scale_tree_100k = build_scale_tree(1_000, 99_000);
    for (idx, file) in scale_tree_100k.files.values_mut().enumerate() {
        file.modified_time = format!("2026-{:02}-{:02}T10:00:00Z", (idx % 12) + 1, (idx % 28) + 1);
        if idx % 1_000 == 0 {
            file.starred = true;
            file.app_properties.insert("env".into(), "prod".into());
        }
    }
    let scale_100k_iters = 5usize;
    let mut scale_100k_total_ms = 0.0f64;
    let mut last_mat_100k = None;
    for _ in 0..scale_100k_iters {
        let t0 = Instant::now();
        let mat = scale_tree_100k.materialize(&cfg)?;
        assert_eq!(mat.entries.len(), 100_000);
        assert!(mat.is_bijective());
        scale_100k_total_ms += t0.elapsed().as_secs_f64() * 1000.0;
        last_mat_100k = Some(mat);
    }
    let scale_100k_avg_ms = scale_100k_total_ms / (scale_100k_iters as f64);
    let items_100k_per_sec = 100_000.0 / (scale_100k_avg_ms / 1000.0);
    println!(
        "100,000-item Drive tree materialization: avg {:.2} ms/run ({:.0} items/sec over {} runs)",
        scale_100k_avg_ms, items_100k_per_sec, scale_100k_iters
    );

    if let Some(mat_100k) = last_mat_100k {
        let records: Vec<DbItemRecord> = scale_tree_100k
            .files
            .values()
            .map(|file| {
                let rel = mat_100k.entries.get(&file.id).map(|e| e.local_path.clone());
                DbItemRecord::from_drive_file(file, rel, 1_700_000_000, None)
            })
            .collect();
        let sds: Vec<SharedDrive> = scale_tree_100k.shared_drives.values().cloned().collect();
        let mut tokens = BTreeMap::new();
        tokens.insert(MY_DRIVE_TOKEN_KEY.to_string(), "100001".to_string());

        let tmp = TempDir::new()?;
        let db_path = tmp.path().join("bench_100k.db");
        let t_commit = Instant::now();
        {
            let mut db = SyncDb::open(&db_path)?;
            db.commit_sync_state_tx(&records, &sds, &tokens)?;
        }
        let commit_ms = t_commit.elapsed().as_secs_f64() * 1000.0;

        let t_read = Instant::now();
        let reopened = SyncDb::open(&db_path)?;
        let loaded = reopened.list_items()?;
        assert_eq!(loaded.len(), 100_000);
        let read_ms = t_read.elapsed().as_secs_f64() * 1000.0;
        println!(
            "100,000-row SQLite WAL bulk commit: {:.2} ms | full reload: {:.2} ms",
            commit_ms, read_ms
        );

        let q_iters = 100usize;
        let q_parent = "'dir_0010' in parents and trashed = false";
        let t_qp = Instant::now();
        let mut qp_hits = 0usize;
        for _ in 0..q_iters {
            qp_hits = reopened.search_query(q_parent)?.len();
        }
        let qp_avg_us = (t_qp.elapsed().as_secs_f64() * 1_000_000.0) / (q_iters as f64);

        let q_prop = "appProperties has { key='env' and value='prod' } and starred = true";
        let t_qprop = Instant::now();
        let mut qprop_hits = 0usize;
        for _ in 0..q_iters {
            qprop_hits = reopened.search_query(q_prop)?.len();
        }
        let qprop_avg_us = (t_qprop.elapsed().as_secs_f64() * 1_000_000.0) / (q_iters as f64);

        println!(
            "100,000-row local `q=` search: `in parents` avg {:.1} us ({} hits) | `appProperties has` avg {:.1} us ({} hits) over {} runs",
            qp_avg_us, qp_hits, qprop_avg_us, qprop_hits, q_iters
        );

        // 2d-ii. 100,000-row Drive storage forensics (`du --duplicates --stale-days 90 --reclaim-plan`) benchmark!
        let du_opts = gdrive_desktop_core::ForensicsOptions {
            top_n: 20,
            include_duplicates: true,
            include_near_duplicates: false,
            stale_days: Some(90),
            include_conflicts: true,
            build_reclaim_plan: true,
            now_epoch_secs: Some(1_796_860_800),
            ..gdrive_desktop_core::ForensicsOptions::default()
        };
        let _warm_du = gdrive_desktop_core::analyze_storage_forensics(&reopened, None, &du_opts)?;
        let du_iters = 10usize;
        let t_du = Instant::now();
        let mut last_du_items = 0usize;
        let mut last_du_stale = 0usize;
        for _ in 0..du_iters {
            let rep = gdrive_desktop_core::analyze_storage_forensics(&reopened, None, &du_opts)?;
            last_du_items = rep.total_items_scanned;
            last_du_stale = rep.stale_file_count;
        }
        let du_avg_ms = (t_du.elapsed().as_secs_f64() * 1000.0) / (du_iters as f64);
        assert_eq!(last_du_items, 100_000);
        println!(
            "100,000-row Drive storage forensics (`du --duplicates --stale-days 90 --reclaim-plan`): avg {:.2} ms ({} items, {} stale) over {} runs",
            du_avg_ms, last_du_items, last_du_stale, du_iters
        );
    }

    // 2e. Dedicated FastCDC 10 MiB content-defined chunking + 4 KiB insert dedup benchmark!
    {
        let ten_mib = 10 * 1024 * 1024usize;
        let mut payload = Vec::with_capacity(ten_mib);
        let mut state: u64 = 0xfeed_face_cafe_beef;
        while payload.len() < ten_mib {
            state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^= z >> 31;
            payload.extend_from_slice(&z.to_le_bytes());
        }
        let mut edited = Vec::with_capacity(ten_mib + 4096);
        edited.extend_from_slice(&payload[..5 * 1024 * 1024]);
        edited.extend_from_slice(&vec![0x5Au8; 4096]);
        edited.extend_from_slice(&payload[5 * 1024 * 1024..]);

        let cdc_cfg = gdrive_desktop_core::FastCdcConfig::default();
        let cdc_iters = 10usize;
        let t_cut = Instant::now();
        let mut chunk_count = 0usize;
        for _ in 0..cdc_iters {
            chunk_count = gdrive_desktop_core::fastcdc_cut_boundaries(&payload, &cdc_cfg)?.len();
        }
        let cut_avg_ms = (t_cut.elapsed().as_secs_f64() * 1000.0) / (cdc_iters as f64);
        let mb_per_sec = 10.0 / (cut_avg_ms / 1000.0);

        let s_orig = gdrive_desktop_core::fastcdc_chunk_bytes(&payload, &cdc_cfg)?;
        let s_edit = gdrive_desktop_core::fastcdc_chunk_bytes(&edited, &cdc_cfg)?;
        let delta = gdrive_desktop_core::fastcdc_compare_chunks(&s_orig, &s_edit);
        println!(
            "FastCDC 10 MiB boundary scan: avg {:.2} ms ({:.0} MiB/sec, {} chunks) | +4 KiB insert dedup: {:.2}% chunks / {:.2}% bytes",
            cut_avg_ms,
            mb_per_sec,
            chunk_count,
            delta.chunk_reuse_bps as f64 / 100.0,
            delta.byte_reuse_bps as f64 / 100.0
        );

        // 2f. Zero-Knowledge ChaCha20-Poly1305 FastCDC 10 MiB encrypt + decrypt throughput benchmark!
        let vault_opts = gdrive_desktop_core::VaultInitOptions {
            kdf_iterations: 1_000,
            explicit_salt: Some([0x5Au8; 32]),
            ..gdrive_desktop_core::VaultInitOptions::default()
        };
        let (vault, _) =
            gdrive_desktop_core::EncryptedVault::init_new("BenchVault", "bench-pass", &vault_opts)?;
        let crypt_iters = 5usize;
        let t_enc = Instant::now();
        let mut last_ct = Vec::new();
        for _ in 0..crypt_iters {
            let (ct, _) = vault.encrypt_bytes(&payload)?;
            last_ct = ct;
        }
        let enc_avg_ms = (t_enc.elapsed().as_secs_f64() * 1000.0) / (crypt_iters as f64);
        let enc_mib_s = 10.0 / (enc_avg_ms / 1000.0);

        let t_dec = Instant::now();
        for _ in 0..crypt_iters {
            let (pt, _) = vault.decrypt_bytes(&last_ct)?;
            assert_eq!(pt.len(), ten_mib);
        }
        let dec_avg_ms = (t_dec.elapsed().as_secs_f64() * 1000.0) / (crypt_iters as f64);
        let dec_mib_s = 10.0 / (dec_avg_ms / 1000.0);
        println!(
            "Zero-Knowledge ChaCha20-Poly1305 FastCDC 10 MiB: encrypt avg {:.2} ms ({:.0} MiB/sec) | decrypt avg {:.2} ms ({:.0} MiB/sec)",
            enc_avg_ms, enc_mib_s, dec_avg_ms, dec_mib_s
        );

        // 2g. Authenticated LAN Peer-to-Peer FastCDC 10 MiB TCP transfer (0 Drive WAN bytes) benchmark!
        let lan_tmp = TempDir::new()?;
        let cas_srv = lan_tmp.path().join("cas_srv");
        gdrive_desktop_core::index_file_for_lan_serve(&cas_srv, cdc_cfg, "bench_10m", &payload)?;
        let lan_srv = gdrive_desktop_core::LanSyncServer::start(
            &cas_srv,
            cdc_cfg,
            gdrive_desktop_core::LanPeerConfig::loopback("bench-srv", "bench-ws", "bench-psk"),
        )?;
        let lan_cli =
            gdrive_desktop_core::LanSyncClient::new("bench-cli", "bench-ws", "bench-psk", 30)?;
        let lan_iters = 5usize;
        let mut lan_total_ms = 0.0f64;
        for iter_idx in 0..lan_iters {
            let cas_cli = lan_tmp.path().join(format!("cas_cli_{iter_idx}"));
            let mut st_cli = gdrive_desktop_core::CdcChunkStore::open(&cas_cli, cdc_cfg)?;
            let t_lan = Instant::now();
            let (rep, bytes) =
                lan_cli.pull_file_by_id(lan_srv.addr(), &mut st_cli, "bench_10m", None)?;
            assert!(rep.fully_reconstructed && rep.drive_api_bytes_downloaded == 0);
            assert_eq!(bytes.as_deref().map(<[u8]>::len), Some(ten_mib));
            lan_total_ms += t_lan.elapsed().as_secs_f64() * 1000.0;
        }
        lan_srv.shutdown();
        let lan_avg_ms = lan_total_ms / (lan_iters as f64);
        let lan_mib_s = 10.0 / (lan_avg_ms / 1000.0);
        println!(
            "Authenticated LAN FastCDC 10 MiB TCP pull (HMAC-SHA256 + SHA-256 verify, 0 WAN bytes): avg {:.2} ms ({:.0} MiB/sec over {} runs)",
            lan_avg_ms, lan_mib_s, lan_iters
        );

        // 2h. Tamper-evident hash-chained compliance audit log 5,000-entry append + verify benchmark!
        let audit_tmp = TempDir::new()?;
        let audit_db_path = audit_tmp.path().join("bench_audit.db");
        let mut audit_log = gdrive_desktop_core::ComplianceAuditLog::open(&audit_db_path)?;
        let all_actions = gdrive_desktop_core::AuditAction::all();
        let audit_inputs: Vec<gdrive_desktop_core::ComplianceAuditInput> = (0..5_000usize)
            .map(|i| {
                gdrive_desktop_core::ComplianceAuditInput::new(
                    "bench@example.com",
                    all_actions[i % all_actions.len()],
                    format!("My Drive/doc_{i:05}.bin"),
                    format!("{i:064x}"),
                    "",
                )
                .with_timestamp_secs(1_760_000_000 + i as i64)
            })
            .collect();
        let t_a_app = Instant::now();
        audit_log.append_batch(&audit_inputs)?;
        let audit_append_ms = t_a_app.elapsed().as_secs_f64() * 1000.0;
        let t_a_ver = Instant::now();
        let ver = audit_log.verify_chain(None)?;
        let audit_verify_ms = t_a_ver.elapsed().as_secs_f64() * 1000.0;
        assert!(ver.valid && ver.total_entries == 5_000);
        println!(
            "Tamper-evident hash-chained compliance audit log (5,000 entries): batch append {:.2} ms | full verify-chain {:.2} ms",
            audit_append_ms, audit_verify_ms
        );

        // 2i. 5-Device Cross-OS Chaos Convergence & Linearizability (120 ops) benchmark!
        let chaos_cfg = gdrive_desktop_core::ChaosScheduleConfig {
            op_count: 120,
            ..gdrive_desktop_core::ChaosScheduleConfig::default()
        };
        let chaos_iters = 5usize;
        let t_chaos = Instant::now();
        let mut last_commits = 0usize;
        let mut last_merges = 0usize;
        for run_idx in 0..chaos_iters {
            let (_h, crep) =
                gdrive_desktop_core::run_seeded_five_device_chaos(42 + run_idx as u64, &chaos_cfg)?;
            assert!(
                crep.converged
                    && !crep.rename_ping_pong_detected
                    && crep.zero_silent_data_loss
                    && crep.all_audit_chains_valid
                    && crep.linearizability.linearizable
            );
            last_commits = crep.linearizability.total_server_commits;
            last_merges = crep.total_semantic_merges;
        }
        let chaos_avg_ms = (t_chaos.elapsed().as_secs_f64() * 1000.0) / (chaos_iters as f64);
        println!(
            "5-Device Cross-OS Chaos Convergence (120 ops, 5 OSes, linearizability + 5/5 audit chains): avg {:.2} ms/run (commits={}, semantic_merges={}) over {} runs",
            chaos_avg_ms, last_commits, last_merges, chaos_iters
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
