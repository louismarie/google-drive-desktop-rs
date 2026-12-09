use crate::db::{
    drive_token_key, CacheUsageSummary, ConflictRecord, QuotaPauseRecord, SyncDb,
    MY_DRIVE_TOKEN_KEY,
};
use crate::error::GDriveError;
use crate::http_drive::DriveHttpClient;
use crate::live_sync::{LOCAL_COPIES_DIR_NAME, TRASH_DIR_NAME};
use crate::model::{DriveFile, SharedDriveRole, StorageQuota, MIME_FOLDER};
use crate::security::safe_walk_disk_entries;
use crate::tree::{BrokenShortcutReason, DriveTree, RootMode, ShortcutResolution, TreeConfig};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as FmtWrite;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::thread::{self, JoinHandle};

/// Per-drive scope status (My Drive).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DriveScopeStatus {
    pub drive_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page_token: Option<String>,
    pub active_items: usize,
    pub quota_paused: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quota_pause_reason: Option<String>,
}

/// Per-Shared-Drive status reported in `status --json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SharedDriveStatus {
    pub drive_id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<SharedDriveRole>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page_token: Option<String>,
    pub active_items: usize,
    pub quota_paused: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quota_pause_reason: Option<String>,
}

/// Machine-readable production status report emitted by `google-drive-desktop-rs status --json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SyncStatusReport {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_id: Option<String>,
    pub local_root: String,
    pub db_path: String,
    pub journal_mode: String,
    pub total_items: usize,
    pub active_files: usize,
    pub active_folders: usize,
    pub trashed_items: usize,
    pub my_drive: DriveScopeStatus,
    pub shared_drives: Vec<SharedDriveStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_quota: Option<StorageQuota>,
    pub cache_residency: CacheUsageSummary,
    pub pending_uploads: usize,
    pub pending_upload_sessions: usize,
    pub pending_downloads: usize,
    pub unresolved_conflicts: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conflicts: Vec<ConflictRecord>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub quota_pauses: Vec<QuotaPauseRecord>,
    pub audit_events_count: usize,
}

/// Collects a full deterministic status snapshot from SQLite WAL (plus optional live `about` quota).
pub fn collect_sync_status(
    local_root: &Path,
    db_path: &Path,
    db: &mut SyncDb,
    live_http: Option<&DriveHttpClient>,
) -> Result<SyncStatusReport, GDriveError> {
    let account_id = db.get_account_id()?;
    let journal_mode = db.journal_mode()?;
    let items = db.list_items()?;
    let shared_drives = db.list_shared_drives()?;
    let page_tokens = db.list_page_tokens()?;
    let cache_residency = db.cache_usage_summary()?;
    let upload_sessions = db.list_upload_sessions()?;
    let download_sessions = db.list_download_sessions()?;
    let conflicts = db.list_conflicts(false)?;
    let quota_pauses = db.list_quota_pauses()?;
    let audit_events_count = db.list_audit_events()?.len();

    let storage_quota = match live_http {
        Some(http) => match http.get_about() {
            Ok(about) => {
                let _ = db.set_cached_storage_quota(&about.storage_quota);
                Some(about.storage_quota)
            }
            Err(_) => db.get_cached_storage_quota()?,
        },
        None => db.get_cached_storage_quota()?,
    };

    let pause_by_key: BTreeMap<String, &QuotaPauseRecord> = quota_pauses
        .iter()
        .map(|p| (p.drive_key.clone(), p))
        .collect();

    let mut active_files = 0usize;
    let mut active_folders = 0usize;
    let mut trashed_items = 0usize;
    let mut active_by_drive: BTreeMap<String, usize> = BTreeMap::new();
    let mut dirty_items = 0usize;

    for item in &items {
        if item.trashed {
            trashed_items += 1;
            continue;
        }
        if item.mime_type == MIME_FOLDER {
            active_folders += 1;
        } else {
            active_files += 1;
        }
        if item.locally_dirty {
            dirty_items += 1;
        }
        let dkey = drive_token_key(item.drive_id.as_deref()).to_string();
        *active_by_drive.entry(dkey).or_insert(0) += 1;
    }

    let my_pause = pause_by_key.get(MY_DRIVE_TOKEN_KEY).copied();
    let my_drive = DriveScopeStatus {
        drive_key: MY_DRIVE_TOKEN_KEY.to_string(),
        page_token: page_tokens.get(MY_DRIVE_TOKEN_KEY).cloned(),
        active_items: active_by_drive
            .get(MY_DRIVE_TOKEN_KEY)
            .copied()
            .unwrap_or(0),
        quota_paused: my_pause.is_some(),
        quota_pause_reason: my_pause.map(|p| p.reason.clone()),
    };

    let mut shared_drive_statuses = Vec::with_capacity(shared_drives.len());
    for sd in &shared_drives {
        let key = drive_token_key(Some(&sd.id)).to_string();
        let pause = pause_by_key.get(&key).copied();
        shared_drive_statuses.push(SharedDriveStatus {
            drive_id: sd.id.clone(),
            name: sd.name.clone(),
            role: sd.role,
            page_token: page_tokens.get(&key).cloned(),
            active_items: active_by_drive.get(&key).copied().unwrap_or(0),
            quota_paused: pause.is_some(),
            quota_pause_reason: pause.map(|p| p.reason.clone()),
        });
    }

    let pending_upload_sessions = upload_sessions.len();
    let pending_uploads = pending_upload_sessions.saturating_add(dirty_items);

    Ok(SyncStatusReport {
        account_id,
        local_root: local_root.to_string_lossy().to_string(),
        db_path: db_path.to_string_lossy().to_string(),
        journal_mode,
        total_items: items.len(),
        active_files,
        active_folders,
        trashed_items,
        my_drive,
        shared_drives: shared_drive_statuses,
        storage_quota,
        cache_residency,
        pending_uploads,
        pending_upload_sessions,
        pending_downloads: download_sessions.len(),
        unresolved_conflicts: conflicts.len(),
        conflicts,
        quota_pauses,
        audit_events_count,
    })
}

/// Individual check row inside [`DoctorReport`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DoctorCheck {
    pub name: String,
    pub status: String,
    pub detail: String,
}

/// Circular shortcut chain detected by `doctor`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ShortcutCycleFinding {
    pub shortcut_id: String,
    pub local_path: String,
    pub chain: Vec<String>,
}

/// Broken shortcut target detected by `doctor`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BrokenShortcutFinding {
    pub shortcut_id: String,
    pub local_path: String,
    pub target_id: String,
    pub reason: BrokenShortcutReason,
}

/// Sibling duplicate-name group audited by `doctor`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DuplicateNameGroup {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drive_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<String>,
    pub remote_name: String,
    pub file_ids: Vec<String>,
    pub disambiguated_paths: Vec<String>,
}

/// Comprehensive diagnostic & self-healing report produced by `google-drive-desktop-rs doctor`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DoctorReport {
    pub healthy: bool,
    pub sqlite_integrity: String,
    pub journal_mode: String,
    pub tree_bijective: bool,
    pub total_active_items: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub orphan_part_files: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub orphan_parts_repaired: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stale_download_sessions_repaired: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub shortcut_cycles: Vec<ShortcutCycleFinding>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub broken_shortcuts: Vec<BrokenShortcutFinding>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parent_cycles: Vec<Vec<String>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub duplicate_name_groups: Vec<DuplicateNameGroup>,
    pub unresolved_conflicts: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub quota_paused_drives: Vec<QuotaPauseRecord>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skipped_special_entries: Vec<String>,
    pub checks: Vec<DoctorCheck>,
}

/// Runs all local diagnostic audits (`PRAGMA integrity_check`, orphan `.part` recovery,
/// shortcut cycle & broken shortcut audit, parent cycle & duplicate-name audit, conflict &
/// quota checks, and symlink/FIFO check). When `repair == true`, cleans orphan `.part` files
/// and stale resumable download sessions safely.
pub fn run_doctor(
    local_root: &Path,
    db_file_name: Option<&str>,
    db: &mut SyncDb,
    repair: bool,
) -> Result<DoctorReport, GDriveError> {
    let mut checks = Vec::new();

    // 1. SQLite WAL integrity check.
    let sqlite_integrity = db.integrity_check()?;
    let journal_mode = db.journal_mode()?;
    let sqlite_ok = sqlite_integrity.eq_ignore_ascii_case("ok");
    checks.push(DoctorCheck {
        name: "sqlite_integrity".to_string(),
        status: if sqlite_ok { "ok" } else { "error" }.to_string(),
        detail: format!("integrity={sqlite_integrity}, journal_mode={journal_mode}"),
    });

    // 2. Orphan `.part` file scan & optional repair.
    let download_sessions = db.list_download_sessions()?;
    let mut active_part_paths: BTreeSet<PathBuf> = BTreeSet::new();
    let mut stale_download_sessions_repaired = Vec::new();
    for sess in &download_sessions {
        let p = PathBuf::from(&sess.part_path);
        if p.is_file() {
            active_part_paths.insert(fs::canonicalize(&p).unwrap_or(p));
        } else if repair && db.delete_download_session(&sess.file_id)? {
            stale_download_sessions_repaired.push(sess.file_id.clone());
        }
    }

    let mut discovered_parts = BTreeSet::new();
    collect_part_files_no_symlinks(local_root, local_root, &mut discovered_parts)?;

    let mut orphan_part_files = Vec::new();
    let mut orphan_parts_repaired = Vec::new();
    for rel_part in discovered_parts {
        let full = local_root.join(&rel_part);
        let canon = fs::canonicalize(&full).unwrap_or_else(|_| full.clone());
        if !active_part_paths.contains(&canon) {
            if repair {
                if fs::remove_file(&full).is_ok() {
                    orphan_parts_repaired.push(rel_part.clone());
                    db.append_audit_event(
                        "doctor_orphan_part_repaired",
                        None,
                        Some(&rel_part),
                        "removed orphan .part download artifact",
                    )?;
                } else {
                    orphan_part_files.push(rel_part);
                }
            } else {
                orphan_part_files.push(rel_part);
            }
        }
    }

    checks.push(DoctorCheck {
        name: "orphan_part_files".to_string(),
        status: if orphan_part_files.is_empty() {
            "ok"
        } else {
            "warn"
        }
        .to_string(),
        detail: format!(
            "remaining={}, repaired={}, stale_sessions_repaired={}",
            orphan_part_files.len(),
            orphan_parts_repaired.len(),
            stale_download_sessions_repaired.len()
        ),
    });

    // 3. Tree materialization audit: shortcut cycles, broken shortcuts, parent cycles, duplicate names.
    let items = db.list_items()?;
    let shared_drives = db.list_shared_drives()?;
    let drive_files: Vec<DriveFile> = items.iter().map(|r| r.to_drive_file()).collect();
    let tree = DriveTree::from_files(&drive_files, &shared_drives);
    let cfg = TreeConfig {
        root_mode: RootMode::Auto,
        ..TreeConfig::default()
    };
    let materialized = tree.materialize(&cfg)?;
    let tree_bijective = materialized.is_bijective();

    let mut shortcut_cycles = Vec::new();
    let mut broken_shortcuts = Vec::new();
    for (sc_id, res) in &materialized.shortcuts {
        let local_path = materialized
            .entries
            .get(sc_id)
            .map(|e| e.local_path.clone())
            .unwrap_or_default();
        match res {
            ShortcutResolution::Cycle { chain } => {
                shortcut_cycles.push(ShortcutCycleFinding {
                    shortcut_id: sc_id.clone(),
                    local_path,
                    chain: chain.clone(),
                });
            }
            ShortcutResolution::Broken { target_id, reason } => {
                broken_shortcuts.push(BrokenShortcutFinding {
                    shortcut_id: sc_id.clone(),
                    local_path,
                    target_id: target_id.clone(),
                    reason: reason.clone(),
                });
            }
            ShortcutResolution::Resolved { .. } => {}
        }
    }

    checks.push(DoctorCheck {
        name: "shortcut_graph".to_string(),
        status: if shortcut_cycles.is_empty() && broken_shortcuts.is_empty() {
            "ok"
        } else {
            "warn"
        }
        .to_string(),
        detail: format!(
            "cycles={}, broken={}",
            shortcut_cycles.len(),
            broken_shortcuts.len()
        ),
    });

    checks.push(DoctorCheck {
        name: "folder_graph".to_string(),
        status: if materialized.parent_cycles.is_empty() && tree_bijective {
            "ok"
        } else {
            "error"
        }
        .to_string(),
        detail: format!(
            "parent_cycles={}, bijective={}",
            materialized.parent_cycles.len(),
            tree_bijective
        ),
    });

    // 4. Duplicate sibling filename audit (keyed by (drive_id, parent_id, remote_name)).
    let mut sibling_buckets: BTreeMap<(Option<String>, Option<String>, String), Vec<String>> =
        BTreeMap::new();
    for item in &items {
        if item.trashed {
            continue;
        }
        sibling_buckets
            .entry((
                item.drive_id.clone(),
                item.parent_id.clone(),
                item.remote_name.clone(),
            ))
            .or_default()
            .push(item.file_id.clone());
    }

    let mut duplicate_name_groups = Vec::new();
    for ((drive_id, parent_id, remote_name), mut ids) in sibling_buckets {
        if ids.len() > 1 {
            ids.sort();
            let disambiguated_paths = ids
                .iter()
                .map(|fid| {
                    materialized
                        .entries
                        .get(fid)
                        .map(|e| e.local_path.clone())
                        .unwrap_or_default()
                })
                .collect();
            duplicate_name_groups.push(DuplicateNameGroup {
                drive_id,
                parent_id,
                remote_name,
                file_ids: ids,
                disambiguated_paths,
            });
        }
    }

    checks.push(DoctorCheck {
        name: "duplicate_names".to_string(),
        status: if tree_bijective { "ok" } else { "error" }.to_string(),
        detail: format!(
            "duplicate_groups={}, all_disambiguated_bijective={}",
            duplicate_name_groups.len(),
            tree_bijective
        ),
    });

    // 5. Unresolved conflicts & quota pauses audit.
    let unresolved_conflicts = db.list_conflicts(false)?.len();
    let quota_paused_drives = db.list_quota_pauses()?;
    checks.push(DoctorCheck {
        name: "conflicts_and_quota".to_string(),
        status: if unresolved_conflicts == 0 && quota_paused_drives.is_empty() {
            "ok"
        } else {
            "warn"
        }
        .to_string(),
        detail: format!(
            "unresolved_conflicts={}, quota_paused_drives={}",
            unresolved_conflicts,
            quota_paused_drives.len()
        ),
    });

    // 6. Local disk special-entry safety scan (symlinks/FIFOs).
    let scanned = safe_walk_disk_entries(
        local_root,
        db_file_name,
        &[TRASH_DIR_NAME, LOCAL_COPIES_DIR_NAME],
    )?;
    let skipped_special_entries: Vec<String> = scanned.skipped_special.into_iter().collect();
    checks.push(DoctorCheck {
        name: "filesystem_safety".to_string(),
        status: if skipped_special_entries.is_empty() {
            "ok"
        } else {
            "warn"
        }
        .to_string(),
        detail: format!("skipped_special_entries={}", skipped_special_entries.len()),
    });

    let healthy = sqlite_ok
        && tree_bijective
        && orphan_part_files.is_empty()
        && shortcut_cycles.is_empty()
        && materialized.parent_cycles.is_empty()
        && unresolved_conflicts == 0
        && quota_paused_drives.is_empty();

    Ok(DoctorReport {
        healthy,
        sqlite_integrity,
        journal_mode,
        tree_bijective,
        total_active_items: materialized.entries.len(),
        orphan_part_files,
        orphan_parts_repaired,
        stale_download_sessions_repaired,
        shortcut_cycles,
        broken_shortcuts,
        parent_cycles: materialized.parent_cycles,
        duplicate_name_groups,
        unresolved_conflicts,
        quota_paused_drives,
        skipped_special_entries,
        checks,
    })
}

fn collect_part_files_no_symlinks(
    root: &Path,
    dir: &Path,
    out: &mut BTreeSet<String>,
) -> Result<(), GDriveError> {
    if !dir.exists() {
        return Ok(());
    }
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str == TRASH_DIR_NAME || name_str == LOCAL_COPIES_DIR_NAME {
            continue;
        }
        let path = entry.path();
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(_) => continue,
        };
        let ft = meta.file_type();
        if ft.is_symlink() {
            continue;
        }
        if ft.is_dir() {
            collect_part_files_no_symlinks(root, &path, out)?;
        } else if ft.is_file()
            && (name_str.ends_with(".gdrive.part") || name_str.ends_with(".part"))
        {
            if let Ok(rel) = path.strip_prefix(root) {
                let posix = rel
                    .components()
                    .map(|c| c.as_os_str().to_string_lossy())
                    .collect::<Vec<_>>()
                    .join("/");
                out.insert(posix);
            }
        }
    }
    Ok(())
}

/// Optional cumulative runtime counters exported alongside SQLite gauges in Prometheus `/metrics`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct MetricsCounters {
    pub sync_cycles_total: u64,
    pub uploads_total: u64,
    pub downloads_total: u64,
    pub retries_total: u64,
    pub token_refreshes_total: u64,
    pub quota_pauses_total: u64,
}

/// Escapes a Prometheus label value per the OpenMetrics / Prometheus text format 0.0.4 spec.
pub fn escape_prometheus_label(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            _ => out.push(ch),
        }
    }
    out
}

/// Renders deterministic Prometheus 0.0.4 text exposition metrics from a [`SyncStatusReport`]
/// and optional runtime [`MetricsCounters`].
pub fn render_prometheus_metrics(status: &SyncStatusReport, counters: &MetricsCounters) -> String {
    let mut out = String::with_capacity(2048);

    let _ = writeln!(
        out,
        "# HELP gdrive_desktop_items_total Tracked Google Drive items in SQLite WAL by state."
    );
    let _ = writeln!(out, "# TYPE gdrive_desktop_items_total gauge");
    let _ = writeln!(
        out,
        "gdrive_desktop_items_total{{state=\"active_files\"}} {}",
        status.active_files
    );
    let _ = writeln!(
        out,
        "gdrive_desktop_items_total{{state=\"active_folders\"}} {}",
        status.active_folders
    );
    let _ = writeln!(
        out,
        "gdrive_desktop_items_total{{state=\"trashed\"}} {}",
        status.trashed_items
    );

    let _ = writeln!(
        out,
        "# HELP gdrive_desktop_cache_residency_files Number of local files by Stream Files residency state."
    );
    let _ = writeln!(out, "# TYPE gdrive_desktop_cache_residency_files gauge");
    let _ = writeln!(
        out,
        "gdrive_desktop_cache_residency_files{{residency=\"cloud_stub\"}} {}",
        status.cache_residency.stub_count
    );
    let _ = writeln!(
        out,
        "gdrive_desktop_cache_residency_files{{residency=\"cached\"}} {}",
        status.cache_residency.cached_count
    );
    let _ = writeln!(
        out,
        "gdrive_desktop_cache_residency_files{{residency=\"pinned_offline\"}} {}",
        status.cache_residency.pinned_count
    );
    let _ = writeln!(
        out,
        "gdrive_desktop_cache_residency_files{{residency=\"dirty\"}} {}",
        status.cache_residency.dirty_count
    );

    let _ = writeln!(
        out,
        "# HELP gdrive_desktop_cache_residency_bytes Resident local cache bytes by state."
    );
    let _ = writeln!(out, "# TYPE gdrive_desktop_cache_residency_bytes gauge");
    let _ = writeln!(
        out,
        "gdrive_desktop_cache_residency_bytes{{residency=\"cached\"}} {}",
        status.cache_residency.cached_bytes
    );
    let _ = writeln!(
        out,
        "gdrive_desktop_cache_residency_bytes{{residency=\"pinned_offline\"}} {}",
        status.cache_residency.pinned_bytes
    );
    let _ = writeln!(
        out,
        "gdrive_desktop_cache_residency_bytes{{residency=\"dirty\"}} {}",
        status.cache_residency.dirty_bytes
    );

    let _ = writeln!(
        out,
        "# HELP gdrive_desktop_pending_transfers Pending resumable/dirty transfers by direction."
    );
    let _ = writeln!(out, "# TYPE gdrive_desktop_pending_transfers gauge");
    let _ = writeln!(
        out,
        "gdrive_desktop_pending_transfers{{direction=\"upload\"}} {}",
        status.pending_uploads
    );
    let _ = writeln!(
        out,
        "gdrive_desktop_pending_transfers{{direction=\"download\"}} {}",
        status.pending_downloads
    );

    let _ = writeln!(
        out,
        "# HELP gdrive_desktop_conflicts_unresolved Number of unresolved sync conflicts in SQLite WAL."
    );
    let _ = writeln!(out, "# TYPE gdrive_desktop_conflicts_unresolved gauge");
    let _ = writeln!(
        out,
        "gdrive_desktop_conflicts_unresolved {}",
        status.unresolved_conflicts
    );

    let _ = writeln!(
        out,
        "# HELP gdrive_desktop_shared_drives_total Number of tracked Shared Drives."
    );
    let _ = writeln!(out, "# TYPE gdrive_desktop_shared_drives_total gauge");
    let _ = writeln!(
        out,
        "gdrive_desktop_shared_drives_total {}",
        status.shared_drives.len()
    );

    if let Some(ref quota) = status.storage_quota {
        let _ = writeln!(
            out,
            "# HELP gdrive_desktop_quota_bytes Google Drive storage quota metrics in bytes."
        );
        let _ = writeln!(out, "# TYPE gdrive_desktop_quota_bytes gauge");
        if let Some(limit) = quota.limit {
            let _ = writeln!(out, "gdrive_desktop_quota_bytes{{kind=\"limit\"}} {limit}");
        }
        let _ = writeln!(
            out,
            "gdrive_desktop_quota_bytes{{kind=\"usage\"}} {}",
            quota.usage
        );
        let _ = writeln!(
            out,
            "gdrive_desktop_quota_bytes{{kind=\"usage_in_drive\"}} {}",
            quota.usage_in_drive
        );
        let _ = writeln!(
            out,
            "gdrive_desktop_quota_bytes{{kind=\"usage_in_drive_trash\"}} {}",
            quota.usage_in_drive_trash
        );
    }

    let _ = writeln!(
        out,
        "# HELP gdrive_desktop_drive_quota_paused Whether uploads for a drive are paused due to quota (1=paused, 0=active)."
    );
    let _ = writeln!(out, "# TYPE gdrive_desktop_drive_quota_paused gauge");
    let _ = writeln!(
        out,
        "gdrive_desktop_drive_quota_paused{{drive=\"{}\"}} {}",
        escape_prometheus_label(&status.my_drive.drive_key),
        u8::from(status.my_drive.quota_paused)
    );
    for sd in &status.shared_drives {
        let _ = writeln!(
            out,
            "gdrive_desktop_drive_quota_paused{{drive=\"{}\"}} {}",
            escape_prometheus_label(&sd.drive_id),
            u8::from(sd.quota_paused)
        );
    }

    let _ = writeln!(
        out,
        "# HELP gdrive_desktop_audit_events_total Total structured audit events recorded in SQLite WAL."
    );
    let _ = writeln!(out, "# TYPE gdrive_desktop_audit_events_total counter");
    let _ = writeln!(
        out,
        "gdrive_desktop_audit_events_total {}",
        status.audit_events_count
    );

    let _ = writeln!(
        out,
        "# HELP gdrive_desktop_sync_cycles_total Total completed sync cycles."
    );
    let _ = writeln!(out, "# TYPE gdrive_desktop_sync_cycles_total counter");
    let _ = writeln!(
        out,
        "gdrive_desktop_sync_cycles_total {}",
        counters.sync_cycles_total
    );

    let _ = writeln!(
        out,
        "# HELP gdrive_desktop_uploads_total Total completed file uploads."
    );
    let _ = writeln!(out, "# TYPE gdrive_desktop_uploads_total counter");
    let _ = writeln!(
        out,
        "gdrive_desktop_uploads_total {}",
        counters.uploads_total
    );

    let _ = writeln!(
        out,
        "# HELP gdrive_desktop_downloads_total Total completed file downloads."
    );
    let _ = writeln!(out, "# TYPE gdrive_desktop_downloads_total counter");
    let _ = writeln!(
        out,
        "gdrive_desktop_downloads_total {}",
        counters.downloads_total
    );

    let _ = writeln!(
        out,
        "# HELP gdrive_desktop_retries_total Total transient HTTP retries performed."
    );
    let _ = writeln!(out, "# TYPE gdrive_desktop_retries_total counter");
    let _ = writeln!(
        out,
        "gdrive_desktop_retries_total {}",
        counters.retries_total
    );

    let _ = writeln!(
        out,
        "# HELP gdrive_desktop_token_refreshes_total Total OAuth2 token refreshes performed."
    );
    let _ = writeln!(out, "# TYPE gdrive_desktop_token_refreshes_total counter");
    let _ = writeln!(
        out,
        "gdrive_desktop_token_refreshes_total {}",
        counters.token_refreshes_total
    );

    let _ = writeln!(
        out,
        "# HELP gdrive_desktop_quota_pauses_total Total quota-pause events triggered."
    );
    let _ = writeln!(out, "# TYPE gdrive_desktop_quota_pauses_total counter");
    let _ = writeln!(
        out,
        "gdrive_desktop_quota_pauses_total {}",
        counters.quota_pauses_total
    );

    out
}

/// Lightweight zero-`unsafe` HTTP Prometheus `/metrics` & `/healthz` exporter server.
pub struct MetricsHttpServer {
    addr: SocketAddr,
    payload: Arc<RwLock<String>>,
    shutdown: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl MetricsHttpServer {
    /// Starts an HTTP metrics exporter bound to `bind_addr` (e.g. `"127.0.0.1:0"` or `"127.0.0.1:9108"`).
    /// When `max_requests` is `Some(n)`, the server stops cleanly after serving `n` HTTP requests.
    pub fn start(
        bind_addr: &str,
        initial_metrics: String,
        max_requests: Option<usize>,
    ) -> Result<Self, GDriveError> {
        let listener = TcpListener::bind(bind_addr)?;
        let addr = listener.local_addr()?;
        let payload = Arc::new(RwLock::new(initial_metrics));
        let shutdown = Arc::new(AtomicBool::new(false));

        let thread_payload = Arc::clone(&payload);
        let thread_shutdown = Arc::clone(&shutdown);
        let handle = thread::spawn(move || {
            let mut served = 0usize;
            for incoming in listener.incoming() {
                if thread_shutdown.load(Ordering::SeqCst) {
                    break;
                }
                if let Ok(stream) = incoming {
                    if thread_shutdown.load(Ordering::SeqCst) {
                        break;
                    }
                    if handle_metrics_conn(stream, &thread_payload).is_ok() {
                        served += 1;
                        if let Some(limit) = max_requests {
                            if served >= limit {
                                break;
                            }
                        }
                    }
                }
            }
        });

        Ok(Self {
            addr,
            payload,
            shutdown,
            handle: Some(handle),
        })
    }

    /// Returns the bound local socket address.
    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    /// Returns the `http://<addr>/metrics` URL.
    pub fn metrics_url(&self) -> String {
        format!("http://{}/metrics", self.addr)
    }

    /// Atomically updates the rendered Prometheus exposition payload served at `/metrics`.
    pub fn update_metrics(&self, new_metrics: String) {
        if let Ok(mut guard) = self.payload.write() {
            *guard = new_metrics;
        }
    }

    /// Waits for the server thread to finish (useful when `max_requests` is set).
    pub fn wait(mut self) {
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for MetricsHttpServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.addr);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn handle_metrics_conn(
    mut stream: TcpStream,
    payload: &Arc<RwLock<String>>,
) -> std::io::Result<()> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut request_line = String::new();
    let n = reader.read_line(&mut request_line)?;
    if n == 0 {
        return Ok(());
    }
    // Drain request headers cleanly before replying.
    loop {
        let mut line = String::new();
        let read = reader.read_line(&mut line)?;
        if read == 0 || line == "\r\n" || line == "\n" {
            break;
        }
    }

    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let raw_target = parts.next().unwrap_or("/");
    let path = raw_target.split('?').next().unwrap_or("/");

    match (method, path) {
        ("GET", "/metrics") => {
            let body = payload.read().map(|g| g.clone()).unwrap_or_default();
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            )?;
            stream.write_all(body.as_bytes())?;
            stream.flush()
        }
        ("GET", "/healthz") => {
            let body = "{\"status\":\"ok\"}\n";
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            )?;
            stream.write_all(body.as_bytes())?;
            stream.flush()
        }
        _ => {
            let body = "not found\n";
            write!(
                stream,
                "HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            )?;
            stream.write_all(body.as_bytes())?;
            stream.flush()
        }
    }
}
