use crate::error::GDriveError;
use crate::ignore::IgnoreMatcher;
use crate::model::{
    can_add_child_in_parent, effective_capabilities, DriveFile, DriveItem, SharedDrive, SyncMode,
    MIME_SHORTCUT,
};
use crate::tree::{
    disambiguate_with_id, sanitize_filename, split_stem_ext, DriveTree, MaterializedTree,
    ShortcutResolution, TreeConfig,
};
use crate::unicode_norm::unicode_canonical_eq;
use crate::workspace::{build_workspace_placeholder, WorkspaceKind, WorkspacePlaceholder};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Google Drive API v3 resumable upload chunk granularity (256 KiB).
pub const MIN_CHUNK_GRANULARITY: u64 = 256 * 1024;
/// Default resumable upload chunk size (8 MiB).
pub const DEFAULT_CHUNK_SIZE: u64 = 8 * 1024 * 1024;

/// A single resumable upload chunk descriptor with its HTTP `Content-Range` header value.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UploadChunk {
    pub index: usize,
    pub offset: u64,
    pub length: u64,
    pub content_range: String,
    pub is_final: bool,
}

/// Plans Drive API v3 resumable upload chunks for a payload of `total_bytes`.
///
/// Enforces Drive's requirement that `chunk_size` be a positive multiple of 256 KiB.
pub fn plan_resumable_upload(
    total_bytes: u64,
    chunk_size: u64,
) -> Result<Vec<UploadChunk>, GDriveError> {
    if chunk_size == 0 || !chunk_size.is_multiple_of(MIN_CHUNK_GRANULARITY) {
        return Err(GDriveError::InvalidChunkSize(chunk_size));
    }

    if total_bytes == 0 {
        return Ok(vec![UploadChunk {
            index: 0,
            offset: 0,
            length: 0,
            content_range: "bytes */0".to_string(),
            is_final: true,
        }]);
    }

    let mut chunks = Vec::new();
    let mut offset: u64 = 0;
    let mut index: usize = 0;

    while offset < total_bytes {
        let remaining = total_bytes - offset;
        let length = remaining.min(chunk_size);
        let end_inclusive = offset + length - 1;
        let is_final = offset + length == total_bytes;
        chunks.push(UploadChunk {
            index,
            offset,
            length,
            content_range: format!("bytes {offset}-{end_inclusive}/{total_bytes}"),
            is_final,
        });
        offset += length;
        index += 1;
    }

    Ok(chunks)
}

/// Reason a conflict copy was emitted to preserve user data without silent loss.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum ConflictReason {
    RemoteTrashedVsLocalEdit,
    LocalTrashedVsRemoteEdit,
    EditEdit,
    RenameRename,
    MoveMove,
    ReadOnlyLocalEdit,
    ReadOnlyLocalRename,
    ReadOnlyLocalMove,
    ReadOnlyLocalTrash,
    ReadOnlyLocalCreate,
}

/// Configuration for the three-way sync planner.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SyncPlanConfig {
    #[serde(default)]
    pub tree_config: TreeConfig,
    #[serde(default = "default_chunk_size")]
    pub chunk_size_bytes: u64,
    #[serde(default)]
    pub sync_mode: SyncMode,
    /// Optional mass-delete safety circuit breaker threshold (`0..=100` percent).
    /// When set and `allow_mass_delete` is `false`, any sync plan whose destructive deletions
    /// exceed this percentage of active baseline items halts cleanly before mutating data.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_delete_percent: Option<u8>,
    /// Explicit confirmation flag (`--allow-mass-delete`) overriding the circuit breaker.
    #[serde(default)]
    pub allow_mass_delete: bool,
    /// Automatically perform 3-way semantic structured conflict merging (JSON/CSV/Markdown)
    /// when both local and remote edit the same file since a common base revision.
    #[serde(default)]
    pub semantic_auto_merge: bool,
    /// Optional inline `.gdriveignore` rule text evaluated during local scan & sync planning.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ignore_rules_text: Option<String>,
    /// Optional maximum file size policy in bytes (files strictly larger than this are ignored).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_file_size_bytes: Option<u64>,
}

fn default_chunk_size() -> u64 {
    DEFAULT_CHUNK_SIZE
}

impl Default for SyncPlanConfig {
    fn default() -> Self {
        Self {
            tree_config: TreeConfig::default(),
            chunk_size_bytes: DEFAULT_CHUNK_SIZE,
            sync_mode: SyncMode::Mirror,
            max_delete_percent: None,
            allow_mass_delete: false,
            semantic_auto_merge: false,
            ignore_rules_text: None,
            max_file_size_bytes: None,
        }
    }
}

/// Deterministic evaluation result for the mass-delete safety circuit breaker.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MassDeleteBreakerReport {
    pub tripped: bool,
    pub allowed_override: bool,
    pub max_delete_percent: u8,
    pub baseline_active_count: usize,
    pub trash_local_count: usize,
    pub trash_remote_count: usize,
    pub total_delete_count: usize,
    /// Exact deletion ratio in basis points (`0..=10000`, where `5000` = `50.00%`).
    pub delete_percent_x100: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub halted_file_ids: Vec<String>,
}

/// Evaluates the mass-delete safety circuit breaker for a computed list of [`SyncAction`]s.
///
/// Returns `None` if `max_delete_percent` is `None`.
/// Uses exact integer cross-multiplication (`total_deletes * 100 > max_pct * baseline_active`)
/// to avoid floating-point rounding drift.
pub fn evaluate_mass_delete_breaker(
    baseline: &[DriveFile],
    actions: &[SyncAction],
    max_delete_percent: Option<u8>,
    allow_mass_delete: bool,
) -> Result<Option<MassDeleteBreakerReport>, GDriveError> {
    let Some(max_pct) = max_delete_percent else {
        return Ok(None);
    };
    if max_pct > 100 {
        return Err(GDriveError::InvalidConfig(format!(
            "max_delete_percent must be in 0..=100, got {max_pct}"
        )));
    }

    let baseline_active_count = baseline.iter().filter(|f| !f.trashed).count();
    let mut trash_local_count = 0usize;
    let mut trash_remote_count = 0usize;
    let mut halted_ids: BTreeSet<String> = BTreeSet::new();

    for action in actions {
        match action {
            SyncAction::TrashLocal { file_id, .. } => {
                trash_local_count += 1;
                halted_ids.insert(file_id.clone());
            }
            SyncAction::TrashRemote { file_id, .. } => {
                trash_remote_count += 1;
                halted_ids.insert(file_id.clone());
            }
            _ => {}
        }
    }

    let total_delete_count = trash_local_count.saturating_add(trash_remote_count);
    let delete_percent_x100 = if baseline_active_count == 0 {
        0
    } else {
        let num = (total_delete_count as u128).saturating_mul(10_000);
        let den = baseline_active_count as u128;
        u64::try_from(num / den).unwrap_or(u64::MAX)
    };

    let exceeds_limit = total_delete_count > 0
        && baseline_active_count > 0
        && (total_delete_count as u128).saturating_mul(100)
            > u128::from(max_pct).saturating_mul(baseline_active_count as u128);

    let tripped = exceeds_limit && !allow_mass_delete;
    let allowed_override = exceeds_limit && allow_mass_delete;

    Ok(Some(MassDeleteBreakerReport {
        tripped,
        allowed_override,
        max_delete_percent: max_pct,
        baseline_active_count,
        trash_local_count,
        trash_remote_count,
        total_delete_count,
        delete_percent_x100,
        halted_file_ids: if tripped {
            halted_ids.into_iter().collect()
        } else {
            Vec::new()
        },
    }))
}

/// Serializable input bundle for `plan_sync_v3` and `google-drive-desktop-rs plan`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct SyncSnapshot {
    #[serde(default)]
    pub baseline: Vec<DriveFile>,
    #[serde(default)]
    pub local: Vec<DriveFile>,
    #[serde(default)]
    pub remote: Vec<DriveFile>,
    #[serde(default)]
    pub shared_drives: Vec<SharedDrive>,
    #[serde(default)]
    pub config: SyncPlanConfig,
}

/// Deterministic sync action emitted by the three-way Drive v3 sync engine.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum SyncAction {
    Upload {
        file_id: String,
        local_path: String,
        name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        parent_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        drive_id: Option<String>,
        size: u64,
        chunks: Vec<UploadChunk>,
    },
    Download {
        file_id: String,
        local_path: String,
        remote_name: String,
        mime_type: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        workspace: Option<WorkspacePlaceholder>,
    },
    UpdateRemote {
        file_id: String,
        local_path: String,
        size: u64,
        chunks: Vec<UploadChunk>,
    },
    UpdateLocal {
        file_id: String,
        local_path: String,
        remote_name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        workspace: Option<WorkspacePlaceholder>,
    },
    RenameLocal {
        file_id: String,
        from_name: String,
        to_name: String,
        local_path: String,
    },
    RenameRemote {
        file_id: String,
        from_name: String,
        to_name: String,
    },
    MoveLocal {
        file_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        from_parent: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        to_parent: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        from_drive: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        to_drive: Option<String>,
        local_path: String,
    },
    MoveRemote {
        file_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        from_parent: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        to_parent: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        from_drive: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        to_drive: Option<String>,
    },
    TrashLocal {
        file_id: String,
        local_path: String,
        name: String,
    },
    TrashRemote {
        file_id: String,
        name: String,
    },
    PreserveConflictCopy {
        file_id: String,
        original_name: String,
        conflict_copy_name: String,
        reason: ConflictReason,
    },
    ResolveShortcut {
        file_id: String,
        local_path: String,
        resolution: ShortcutResolution,
    },
    AuditReadOnly {
        file_id: String,
        local_path: String,
        attempted_operation: String,
        required_capability: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        preserved_copy_name: Option<String>,
        detail: String,
    },
}

/// Full output of the three-way sync planner.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SyncPlan {
    pub actions: Vec<SyncAction>,
    pub remote_tree: MaterializedTree,
    pub local_tree: MaterializedTree,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mass_delete_breaker: Option<MassDeleteBreakerReport>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ignored_paths: Vec<String>,
}

/// Formats a deterministic conflict-copy filename that preserves the original extension.
pub fn conflict_copy_name(name: &str, file_id: &str) -> String {
    let safe = sanitize_filename(name);
    let safe_id = sanitize_filename(file_id);
    match split_stem_ext(&safe) {
        Some((stem, ext)) => format!("{stem} (conflict copy {safe_id}).{ext}"),
        None => format!("{safe} (conflict copy {safe_id})"),
    }
}

/// Executes the full Google Drive API v3 three-way sync planner.
///
/// Guarantees:
/// - Deterministic ordering keyed by `fileId` (`BTreeMap`/`BTreeSet`).
/// - Zero silent data loss: locally edited files are never silently deleted when trashed remotely,
///   and concurrent edit-edit conflicts always preserve a conflict copy.
/// - Renames and moves (including cross-Shared-Drive moves) are tracked by `fileId`.
/// - Shortcuts are resolved with cycle detection and Workspace files receive placeholders/export metadata.
pub fn plan_sync_v3(snapshot: &SyncSnapshot) -> Result<SyncPlan, GDriveError> {
    let chunk_size = snapshot.config.chunk_size_bytes;
    if chunk_size == 0 || !chunk_size.is_multiple_of(MIN_CHUNK_GRANULARITY) {
        return Err(GDriveError::InvalidChunkSize(chunk_size));
    }

    let remote_drive_tree = DriveTree::from_files(&snapshot.remote, &snapshot.shared_drives);
    let local_drive_tree = DriveTree::from_files(&snapshot.local, &snapshot.shared_drives);
    let remote_tree = remote_drive_tree.materialize(&snapshot.config.tree_config)?;
    let local_tree = local_drive_tree.materialize(&snapshot.config.tree_config)?;

    let shared_drive_map: BTreeMap<String, SharedDrive> = snapshot
        .shared_drives
        .iter()
        .map(|sd| (sd.id.clone(), sd.clone()))
        .collect();

    let bmap: BTreeMap<&str, &DriveFile> = snapshot
        .baseline
        .iter()
        .map(|f| (f.id.as_str(), f))
        .collect();
    let lmap: BTreeMap<&str, &DriveFile> =
        snapshot.local.iter().map(|f| (f.id.as_str(), f)).collect();
    let rmap: BTreeMap<&str, &DriveFile> =
        snapshot.remote.iter().map(|f| (f.id.as_str(), f)).collect();

    let mut all_ids: BTreeSet<&str> = BTreeSet::new();
    all_ids.extend(bmap.keys().copied());
    all_ids.extend(lmap.keys().copied());
    all_ids.extend(rmap.keys().copied());

    let mut ignore_matcher = match snapshot.config.ignore_rules_text.as_deref() {
        Some(raw) => IgnoreMatcher::parse(raw)?,
        None => IgnoreMatcher::empty(),
    };
    if let Some(max_sz) = snapshot.config.max_file_size_bytes {
        ignore_matcher.set_max_size_bytes(Some(max_sz));
    }

    let mut actions = Vec::new();
    let mut ignored_paths_set: BTreeSet<String> = BTreeSet::new();

    for id in all_ids {
        let base = bmap.get(id).copied();
        let local = lmap.get(id).copied();
        let remote = rmap.get(id).copied();

        match (base, local, remote) {
            // New remote item (file, folder, Workspace doc, or shortcut).
            (None, None, Some(r)) if !r.trashed => {
                let local_path = materialized_path_for(&remote_tree, id, &r.name);
                if r.mime_type == MIME_SHORTCUT {
                    if let Some(res) = remote_tree.shortcuts.get(id) {
                        actions.push(SyncAction::ResolveShortcut {
                            file_id: id.to_string(),
                            local_path,
                            resolution: res.clone(),
                        });
                    }
                } else {
                    let workspace = build_workspace_placeholder(
                        id,
                        &r.mime_type,
                        &snapshot.config.tree_config.workspace_policy,
                    )?;
                    actions.push(SyncAction::Download {
                        file_id: id.to_string(),
                        local_path,
                        remote_name: r.name.clone(),
                        mime_type: r.mime_type.clone(),
                        workspace,
                    });
                }
            }

            // New local item not yet on remote.
            (None, Some(l), None) if !l.trashed => {
                let local_path = materialized_path_for(&local_tree, id, &l.name);
                if !ignore_matcher.is_empty()
                    && ignore_matcher.is_ignored(&local_path, l.is_folder(), Some(l.size))
                {
                    ignored_paths_set.insert(local_path);
                    continue;
                }
                if !can_add_child_in_parent(
                    l.primary_parent(),
                    l.drive_id.as_deref(),
                    &rmap,
                    &shared_drive_map,
                ) {
                    let copy_name = conflict_copy_name(&l.name, id);
                    actions.push(SyncAction::PreserveConflictCopy {
                        file_id: id.to_string(),
                        original_name: l.name.clone(),
                        conflict_copy_name: copy_name.clone(),
                        reason: ConflictReason::ReadOnlyLocalCreate,
                    });
                    actions.push(SyncAction::AuditReadOnly {
                        file_id: id.to_string(),
                        local_path,
                        attempted_operation: "create".to_string(),
                        required_capability: "canAddChildren".to_string(),
                        preserved_copy_name: Some(copy_name),
                        detail: "cannot create file in read-only parent; preserved locally"
                            .to_string(),
                    });
                } else {
                    let chunks = if l.is_folder() {
                        Vec::new()
                    } else {
                        plan_resumable_upload(l.size, chunk_size)?
                    };
                    actions.push(SyncAction::Upload {
                        file_id: id.to_string(),
                        local_path,
                        name: l.name.clone(),
                        parent_id: l.primary_parent().map(str::to_string),
                        drive_id: l.drive_id.clone(),
                        size: l.size,
                        chunks,
                    });
                }
            }

            // Both sides have an entry for the same fileId without a prior baseline.
            (None, Some(l), Some(r)) => {
                if r.trashed && !l.trashed {
                    actions.push(SyncAction::PreserveConflictCopy {
                        file_id: id.to_string(),
                        original_name: l.name.clone(),
                        conflict_copy_name: conflict_copy_name(&l.name, id),
                        reason: ConflictReason::RemoteTrashedVsLocalEdit,
                    });
                } else if l.trashed && !r.trashed {
                    // Local never synced `r` into its baseline; never silently trash an unseen remote file.
                    let local_path = materialized_path_for(&remote_tree, id, &r.name);
                    let workspace = build_workspace_placeholder(
                        id,
                        &r.mime_type,
                        &snapshot.config.tree_config.workspace_policy,
                    )?;
                    actions.push(SyncAction::Download {
                        file_id: id.to_string(),
                        local_path,
                        remote_name: r.name.clone(),
                        mime_type: r.mime_type.clone(),
                        workspace,
                    });
                } else if !r.trashed && !l.trashed && content_differs(l, r) {
                    let local_path = materialized_path_for(&remote_tree, id, &r.name);
                    let workspace = build_workspace_placeholder(
                        id,
                        &r.mime_type,
                        &snapshot.config.tree_config.workspace_policy,
                    )?;
                    actions.push(SyncAction::PreserveConflictCopy {
                        file_id: id.to_string(),
                        original_name: l.name.clone(),
                        conflict_copy_name: conflict_copy_name(&l.name, id),
                        reason: ConflictReason::EditEdit,
                    });
                    actions.push(SyncAction::UpdateLocal {
                        file_id: id.to_string(),
                        local_path,
                        remote_name: r.name.clone(),
                        workspace,
                    });
                } else if !r.trashed
                    && !l.trashed
                    && (names_differ(
                        &l.name,
                        &r.name,
                        snapshot.config.tree_config.unicode_normalization_guard,
                    ) || l.primary_parent() != r.primary_parent()
                        || l.drive_id != r.drive_id)
                {
                    // Same content without baseline, but metadata diverged: converge deterministically to remote.
                    let local_path = materialized_path_for(&remote_tree, id, &r.name);
                    let workspace = build_workspace_placeholder(
                        id,
                        &r.mime_type,
                        &snapshot.config.tree_config.workspace_policy,
                    )?;
                    actions.push(SyncAction::UpdateLocal {
                        file_id: id.to_string(),
                        local_path,
                        remote_name: r.name.clone(),
                        workspace,
                    });
                }
            }

            // Previously synced item deleted permanently from remote (`changes.list` removed=true).
            (Some(b), Some(l), None) => {
                if !l.trashed {
                    if content_differs(l, b) {
                        actions.push(SyncAction::PreserveConflictCopy {
                            file_id: id.to_string(),
                            original_name: l.name.clone(),
                            conflict_copy_name: conflict_copy_name(&l.name, id),
                            reason: ConflictReason::RemoteTrashedVsLocalEdit,
                        });
                    } else {
                        let local_path = materialized_path_for(&local_tree, id, &l.name);
                        actions.push(SyncAction::TrashLocal {
                            file_id: id.to_string(),
                            local_path,
                            name: l.name.clone(),
                        });
                    }
                }
            }

            // Previously synced item missing locally (either deleted locally OR previously trashed and now restored remotely).
            (Some(b), None, Some(r)) => {
                if !r.trashed {
                    if b.trashed {
                        // Item was previously trashed in baseline and has now been restored remotely -> download!
                        let local_path = materialized_path_for(&remote_tree, id, &r.name);
                        if r.mime_type == MIME_SHORTCUT {
                            if let Some(res) = remote_tree.shortcuts.get(id) {
                                actions.push(SyncAction::ResolveShortcut {
                                    file_id: id.to_string(),
                                    local_path,
                                    resolution: res.clone(),
                                });
                            }
                        } else {
                            let workspace = build_workspace_placeholder(
                                id,
                                &r.mime_type,
                                &snapshot.config.tree_config.workspace_policy,
                            )?;
                            actions.push(SyncAction::Download {
                                file_id: id.to_string(),
                                local_path,
                                remote_name: r.name.clone(),
                                mime_type: r.mime_type.clone(),
                                workspace,
                            });
                        }
                    } else {
                        let caps = effective_capabilities(r, &shared_drive_map);
                        if content_differs(r, b) {
                            let local_path = materialized_path_for(&remote_tree, id, &r.name);
                            let workspace = build_workspace_placeholder(
                                id,
                                &r.mime_type,
                                &snapshot.config.tree_config.workspace_policy,
                            )?;
                            actions.push(SyncAction::PreserveConflictCopy {
                                file_id: id.to_string(),
                                original_name: r.name.clone(),
                                conflict_copy_name: conflict_copy_name(&r.name, id),
                                reason: ConflictReason::LocalTrashedVsRemoteEdit,
                            });
                            actions.push(SyncAction::Download {
                                file_id: id.to_string(),
                                local_path,
                                remote_name: r.name.clone(),
                                mime_type: r.mime_type.clone(),
                                workspace,
                            });
                        } else if !caps.can_trash_or_delete() {
                            let local_path = materialized_path_for(&remote_tree, id, &r.name);
                            let workspace = build_workspace_placeholder(
                                id,
                                &r.mime_type,
                                &snapshot.config.tree_config.workspace_policy,
                            )?;
                            actions.push(SyncAction::AuditReadOnly {
                                file_id: id.to_string(),
                                local_path: local_path.clone(),
                                attempted_operation: "trash".to_string(),
                                required_capability: "canTrash".to_string(),
                                preserved_copy_name: None,
                                detail: "cannot trash read-only item; restored canonical file"
                                    .to_string(),
                            });
                            actions.push(SyncAction::Download {
                                file_id: id.to_string(),
                                local_path,
                                remote_name: r.name.clone(),
                                mime_type: r.mime_type.clone(),
                                workspace,
                            });
                        } else {
                            actions.push(SyncAction::TrashRemote {
                                file_id: id.to_string(),
                                name: r.name.clone(),
                            });
                        }
                    }
                }
            }

            // Full three-way comparison: baseline, local, and remote all present.
            (Some(b), Some(l), Some(r)) => {
                plan_three_way_item(
                    id,
                    b,
                    l,
                    r,
                    &local_tree,
                    &remote_tree,
                    &rmap,
                    &shared_drive_map,
                    snapshot,
                    chunk_size,
                    &mut actions,
                )?;
            }

            _ => {}
        }
    }

    let mass_delete_breaker = evaluate_mass_delete_breaker(
        &snapshot.baseline,
        &actions,
        snapshot.config.max_delete_percent,
        snapshot.config.allow_mass_delete,
    )?;

    Ok(SyncPlan {
        actions,
        remote_tree,
        local_tree,
        mass_delete_breaker,
        ignored_paths: ignored_paths_set.into_iter().collect(),
    })
}

#[allow(clippy::too_many_arguments)]
fn plan_three_way_item(
    id: &str,
    base: &DriveFile,
    local: &DriveFile,
    remote: &DriveFile,
    local_tree: &MaterializedTree,
    remote_tree: &MaterializedTree,
    remote_by_id: &BTreeMap<&str, &DriveFile>,
    shared_drives: &BTreeMap<String, SharedDrive>,
    snapshot: &SyncSnapshot,
    chunk_size: u64,
    actions: &mut Vec<SyncAction>,
) -> Result<(), GDriveError> {
    let caps = effective_capabilities(remote, shared_drives);
    let unicode_guard = snapshot.config.tree_config.unicode_normalization_guard;
    let local_edited = content_differs(local, base);
    let remote_edited = content_differs(remote, base);
    let local_renamed = names_differ(&local.name, &base.name, unicode_guard);
    let remote_renamed = names_differ(&remote.name, &base.name, unicode_guard);
    let local_moved =
        local.primary_parent() != base.primary_parent() || local.drive_id != base.drive_id;
    let remote_moved =
        remote.primary_parent() != base.primary_parent() || remote.drive_id != base.drive_id;

    // 1. Handle trash transitions first (protecting any unsynced edits on the opposite side).
    if remote.trashed && !local.trashed {
        if local_edited {
            actions.push(SyncAction::PreserveConflictCopy {
                file_id: id.to_string(),
                original_name: local.name.clone(),
                conflict_copy_name: conflict_copy_name(&local.name, id),
                reason: ConflictReason::RemoteTrashedVsLocalEdit,
            });
        } else {
            let local_path = materialized_path_for(local_tree, id, &local.name);
            actions.push(SyncAction::TrashLocal {
                file_id: id.to_string(),
                local_path,
                name: local.name.clone(),
            });
        }
        return Ok(());
    }

    if local.trashed && !remote.trashed {
        if remote_edited {
            let local_path = materialized_path_for(remote_tree, id, &remote.name);
            let workspace = build_workspace_placeholder(
                id,
                &remote.mime_type,
                &snapshot.config.tree_config.workspace_policy,
            )?;
            actions.push(SyncAction::PreserveConflictCopy {
                file_id: id.to_string(),
                original_name: remote.name.clone(),
                conflict_copy_name: conflict_copy_name(&remote.name, id),
                reason: ConflictReason::LocalTrashedVsRemoteEdit,
            });
            actions.push(SyncAction::Download {
                file_id: id.to_string(),
                local_path,
                remote_name: remote.name.clone(),
                mime_type: remote.mime_type.clone(),
                workspace,
            });
        } else if !caps.can_trash_or_delete() {
            let local_path = materialized_path_for(remote_tree, id, &remote.name);
            let workspace = build_workspace_placeholder(
                id,
                &remote.mime_type,
                &snapshot.config.tree_config.workspace_policy,
            )?;
            actions.push(SyncAction::AuditReadOnly {
                file_id: id.to_string(),
                local_path: local_path.clone(),
                attempted_operation: "trash".to_string(),
                required_capability: "canTrash".to_string(),
                preserved_copy_name: None,
                detail: "cannot trash read-only item; restored canonical file".to_string(),
            });
            actions.push(SyncAction::Download {
                file_id: id.to_string(),
                local_path,
                remote_name: remote.name.clone(),
                mime_type: remote.mime_type.clone(),
                workspace,
            });
        } else {
            actions.push(SyncAction::TrashRemote {
                file_id: id.to_string(),
                name: remote.name.clone(),
            });
        }
        return Ok(());
    }

    if local.trashed && remote.trashed {
        return Ok(());
    }

    // 2. Shortcut update resolution.
    if remote.mime_type == MIME_SHORTCUT && remote.shortcut_details != base.shortcut_details {
        let local_path = materialized_path_for(remote_tree, id, &remote.name);
        if let Some(res) = remote_tree.shortcuts.get(id) {
            actions.push(SyncAction::ResolveShortcut {
                file_id: id.to_string(),
                local_path,
                resolution: res.clone(),
            });
        }
    }

    // 3. Moves (parent folder and/or Shared Drive changes tracked by fileId).
    match (local_moved, remote_moved) {
        (false, true) => {
            let local_path = materialized_path_for(remote_tree, id, &remote.name);
            actions.push(SyncAction::MoveLocal {
                file_id: id.to_string(),
                from_parent: local.primary_parent().map(str::to_string),
                to_parent: remote.primary_parent().map(str::to_string),
                from_drive: local.drive_id.clone(),
                to_drive: remote.drive_id.clone(),
                local_path,
            });
        }
        (true, false) => {
            let target_writable = can_add_child_in_parent(
                local.primary_parent(),
                local.drive_id.as_deref(),
                remote_by_id,
                shared_drives,
            );
            if !caps.can_move_item_within_drive || !target_writable {
                let local_path = materialized_path_for(remote_tree, id, &remote.name);
                let req_cap = if !caps.can_move_item_within_drive {
                    "canMoveItemWithinDrive"
                } else {
                    "canAddChildren"
                };
                actions.push(SyncAction::AuditReadOnly {
                    file_id: id.to_string(),
                    local_path: local_path.clone(),
                    attempted_operation: "move".to_string(),
                    required_capability: req_cap.to_string(),
                    preserved_copy_name: None,
                    detail: "cannot move item without permission; restored canonical location"
                        .to_string(),
                });
                actions.push(SyncAction::MoveLocal {
                    file_id: id.to_string(),
                    from_parent: local.primary_parent().map(str::to_string),
                    to_parent: remote.primary_parent().map(str::to_string),
                    from_drive: local.drive_id.clone(),
                    to_drive: remote.drive_id.clone(),
                    local_path,
                });
            } else {
                actions.push(SyncAction::MoveRemote {
                    file_id: id.to_string(),
                    from_parent: remote.primary_parent().map(str::to_string),
                    to_parent: local.primary_parent().map(str::to_string),
                    from_drive: remote.drive_id.clone(),
                    to_drive: local.drive_id.clone(),
                });
            }
        }
        (true, true)
            if local.primary_parent() != remote.primary_parent()
                || local.drive_id != remote.drive_id =>
        {
            let local_path = materialized_path_for(remote_tree, id, &remote.name);
            actions.push(SyncAction::PreserveConflictCopy {
                file_id: id.to_string(),
                original_name: local.name.clone(),
                conflict_copy_name: conflict_copy_name(&local.name, id),
                reason: ConflictReason::MoveMove,
            });
            actions.push(SyncAction::MoveLocal {
                file_id: id.to_string(),
                from_parent: local.primary_parent().map(str::to_string),
                to_parent: remote.primary_parent().map(str::to_string),
                from_drive: local.drive_id.clone(),
                to_drive: remote.drive_id.clone(),
                local_path,
            });
        }
        _ => {}
    }

    // 4. Renames (tracked by fileId without delete+reupload).
    match (local_renamed, remote_renamed) {
        (false, true) => {
            let local_path = materialized_path_for(remote_tree, id, &remote.name);
            actions.push(SyncAction::RenameLocal {
                file_id: id.to_string(),
                from_name: local.name.clone(),
                to_name: remote.name.clone(),
                local_path,
            });
        }
        (true, false) => {
            if !caps.can_rename {
                let local_path = materialized_path_for(remote_tree, id, &remote.name);
                actions.push(SyncAction::AuditReadOnly {
                    file_id: id.to_string(),
                    local_path: local_path.clone(),
                    attempted_operation: "rename".to_string(),
                    required_capability: "canRename".to_string(),
                    preserved_copy_name: None,
                    detail: "cannot rename read-only item; restored canonical name".to_string(),
                });
                actions.push(SyncAction::RenameLocal {
                    file_id: id.to_string(),
                    from_name: local.name.clone(),
                    to_name: remote.name.clone(),
                    local_path,
                });
            } else {
                actions.push(SyncAction::RenameRemote {
                    file_id: id.to_string(),
                    from_name: remote.name.clone(),
                    to_name: local.name.clone(),
                });
            }
        }
        (true, true) if names_differ(&local.name, &remote.name, unicode_guard) => {
            let local_path = materialized_path_for(remote_tree, id, &remote.name);
            actions.push(SyncAction::PreserveConflictCopy {
                file_id: id.to_string(),
                original_name: local.name.clone(),
                conflict_copy_name: conflict_copy_name(&local.name, id),
                reason: ConflictReason::RenameRename,
            });
            actions.push(SyncAction::RenameLocal {
                file_id: id.to_string(),
                from_name: local.name.clone(),
                to_name: remote.name.clone(),
                local_path,
            });
        }
        _ => {}
    }

    // 5. Content changes (with edit-edit conflict copy preservation and capability enforcement).
    match (local_edited, remote_edited) {
        (true, false) => {
            if !caps.can_edit {
                let local_path = materialized_path_for(remote_tree, id, &remote.name);
                let copy_name = conflict_copy_name(&local.name, id);
                let workspace = build_workspace_placeholder(
                    id,
                    &remote.mime_type,
                    &snapshot.config.tree_config.workspace_policy,
                )?;
                actions.push(SyncAction::PreserveConflictCopy {
                    file_id: id.to_string(),
                    original_name: local.name.clone(),
                    conflict_copy_name: copy_name.clone(),
                    reason: ConflictReason::ReadOnlyLocalEdit,
                });
                actions.push(SyncAction::AuditReadOnly {
                    file_id: id.to_string(),
                    local_path: local_path.clone(),
                    attempted_operation: "edit".to_string(),
                    required_capability: "canEdit".to_string(),
                    preserved_copy_name: Some(copy_name),
                    detail: "cannot edit read-only item; preserved local copy and restored canonical file"
                        .to_string(),
                });
                actions.push(SyncAction::UpdateLocal {
                    file_id: id.to_string(),
                    local_path,
                    remote_name: remote.name.clone(),
                    workspace,
                });
            } else {
                let local_path = materialized_path_for(local_tree, id, &local.name);
                let chunks = plan_resumable_upload(local.size, chunk_size)?;
                actions.push(SyncAction::UpdateRemote {
                    file_id: id.to_string(),
                    local_path,
                    size: local.size,
                    chunks,
                });
            }
        }
        (false, true) => {
            let local_path = materialized_path_for(remote_tree, id, &remote.name);
            let workspace = build_workspace_placeholder(
                id,
                &remote.mime_type,
                &snapshot.config.tree_config.workspace_policy,
            )?;
            actions.push(SyncAction::UpdateLocal {
                file_id: id.to_string(),
                local_path,
                remote_name: remote.name.clone(),
                workspace,
            });
        }
        (true, true) if content_differs(local, remote) => {
            let local_path = materialized_path_for(remote_tree, id, &remote.name);
            let workspace = build_workspace_placeholder(
                id,
                &remote.mime_type,
                &snapshot.config.tree_config.workspace_policy,
            )?;
            let reason = if !caps.can_edit {
                ConflictReason::ReadOnlyLocalEdit
            } else {
                ConflictReason::EditEdit
            };
            let copy_name = conflict_copy_name(&local.name, id);
            actions.push(SyncAction::PreserveConflictCopy {
                file_id: id.to_string(),
                original_name: local.name.clone(),
                conflict_copy_name: copy_name.clone(),
                reason,
            });
            if !caps.can_edit {
                actions.push(SyncAction::AuditReadOnly {
                    file_id: id.to_string(),
                    local_path: local_path.clone(),
                    attempted_operation: "edit".to_string(),
                    required_capability: "canEdit".to_string(),
                    preserved_copy_name: Some(copy_name),
                    detail: "cannot edit read-only item during remote update; preserved local copy"
                        .to_string(),
                });
            }
            actions.push(SyncAction::UpdateLocal {
                file_id: id.to_string(),
                local_path,
                remote_name: remote.name.clone(),
                workspace,
            });
        }
        _ => {}
    }

    Ok(())
}

#[inline]
fn names_differ(a: &str, b: &str, unicode_normalization_guard: bool) -> bool {
    if unicode_normalization_guard {
        !unicode_canonical_eq(a, b)
    } else {
        a != b
    }
}

fn content_differs(a: &DriveFile, b: &DriveFile) -> bool {
    if a.is_folder() && b.is_folder() {
        return false;
    }
    if WorkspaceKind::from_mime(&a.mime_type).is_some()
        || WorkspaceKind::from_mime(&b.mime_type).is_some()
    {
        // Google Workspace docs have no binary MD5 on Drive API v3; detect stale exports via
        // `version` bump, `modifiedTime` change, or explicit checksum/mime change.
        if (a.version.is_some() || b.version.is_some()) && a.version != b.version {
            return true;
        }
        if (!a.modified_time.is_empty() || !b.modified_time.is_empty())
            && a.modified_time != b.modified_time
        {
            return true;
        }
        return a.md5_checksum != b.md5_checksum;
    }
    if a.md5_checksum.is_some() || b.md5_checksum.is_some() {
        return a.md5_checksum != b.md5_checksum;
    }
    if (a.sha256_checksum.is_some() || b.sha256_checksum.is_some())
        && a.sha256_checksum != b.sha256_checksum
    {
        return true;
    }
    if (a.version.is_some() || b.version.is_some()) && a.version != b.version {
        return true;
    }
    false
}

fn materialized_path_for(tree: &MaterializedTree, id: &str, fallback_name: &str) -> String {
    tree.entries
        .get(id)
        .map(|e| e.local_path.clone())
        .unwrap_or_else(|| sanitize_filename(fallback_name))
}

/// Legacy v0.1 deterministic sibling filename disambiguator kept for full backward compatibility.
pub fn disambiguate_local_names(items: &[DriveItem]) -> Vec<String> {
    let mut sorted: Vec<&DriveItem> = items.iter().filter(|i| !i.trashed).collect();
    sorted.sort_by(|a, b| a.name.cmp(&b.name).then(a.id.cmp(&b.id)));
    let mut used: BTreeSet<String> = BTreeSet::new();
    let mut out = Vec::with_capacity(sorted.len());
    for item in sorted {
        let safe_name = sanitize_filename(&item.name);
        if used.insert(safe_name.clone()) {
            out.push(safe_name);
        } else {
            let mut candidate = disambiguate_with_id(&safe_name, &item.id, None);
            let mut seq = 2usize;
            while !used.insert(candidate.clone()) {
                candidate = disambiguate_with_id(&safe_name, &item.id, Some(seq));
                seq += 1;
            }
            out.push(candidate);
        }
    }
    out
}

/// Legacy v0.1 compact three-way sync planner kept for full backward compatibility.
pub fn plan_drive_sync(
    baseline: &[DriveItem],
    local: &[DriveItem],
    remote: &[DriveItem],
) -> Vec<String> {
    let bmap: BTreeMap<&str, &DriveItem> = baseline.iter().map(|i| (i.id.as_str(), i)).collect();
    let lmap: BTreeMap<&str, &DriveItem> = local.iter().map(|i| (i.id.as_str(), i)).collect();
    let rmap: BTreeMap<&str, &DriveItem> = remote.iter().map(|i| (i.id.as_str(), i)).collect();
    let mut ids: BTreeSet<&str> = BTreeSet::new();
    ids.extend(bmap.keys());
    ids.extend(lmap.keys());
    ids.extend(rmap.keys());

    let mut actions = Vec::new();
    for id in ids {
        match (bmap.get(id), lmap.get(id), rmap.get(id)) {
            (Some(b), Some(l), Some(r)) if r.trashed && l.md5 != b.md5 => {
                actions.push(format!("restore_or_conflict:{}", l.name));
            }
            (Some(b), Some(l), Some(r)) if r.trashed && l.md5 == b.md5 => {
                actions.push(format!("trash_local:{}", l.name));
            }
            (None, None, Some(r)) if !r.trashed => actions.push(format!("download:{}", r.name)),
            (None, Some(l), None) => actions.push(format!("upload:{}", l.name)),
            _ => {}
        }
    }
    actions
}
