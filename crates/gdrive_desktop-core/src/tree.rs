use crate::checksum::md5_hex;
use crate::error::GDriveError;
use crate::model::{
    effective_capabilities, ChangeListPage, DriveFile, FileCapabilities, SharedDrive, MIME_SHORTCUT,
};
use crate::security::is_windows_reserved_device_name;
use crate::unicode_norm::{
    canonical_collision_key, is_nfc, to_nfc, unicode_canonical_eq, UnicodeCollisionRecord,
};
use crate::workspace::{
    apply_workspace_extension, build_workspace_placeholder, WorkspacePlaceholder, WorkspacePolicy,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// Controls how Drive root folders (`My Drive`, `Shared Drives/<name>`) appear in materialized paths.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum RootMode {
    /// Omit root prefixes for pure My Drive trees; automatically prefix `My Drive/` and
    /// `Shared Drives/<name>/` whenever Shared Drives are present.
    #[default]
    Auto,
    /// Always prefix paths with `My Drive/` or `Shared Drives/<name>/`.
    AlwaysPrefixed,
    /// Never add drive root prefixes (single flat root namespace).
    Flat,
}

fn default_true() -> bool {
    true
}

/// Configuration for materializing a Drive v3 ID-addressed tree onto a local virtual filesystem.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TreeConfig {
    #[serde(default)]
    pub workspace_policy: WorkspacePolicy,
    #[serde(default)]
    pub root_mode: RootMode,
    /// When `true`, duplicate detection treats case-equivalent filenames as collisions
    /// (matches macOS APFS/HFS+ and Windows NTFS behavior).
    #[serde(default)]
    pub case_insensitive: bool,
    /// When `true` (default), detects and deterministically disambiguates canonical Unicode
    /// NFC (`\u{00e9}`) vs NFD (`e\u{0301}`) filename collisions across Drive folders so macOS
    /// and Linux/Windows clients never silently overwrite distinct Drive IDs or enter rename
    /// ping-pong loops.
    #[serde(default = "default_true")]
    pub unicode_normalization_guard: bool,
}

impl Default for TreeConfig {
    fn default() -> Self {
        Self {
            workspace_policy: WorkspacePolicy::default(),
            root_mode: RootMode::default(),
            case_insensitive: false,
            unicode_normalization_guard: true,
        }
    }
}

/// Why a Drive shortcut could not be resolved to an active target.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum BrokenShortcutReason {
    MissingDetails,
    MissingTarget,
    TargetTrashed,
}

/// Result of resolving a Google Drive shortcut (`application/vnd.google-apps.shortcut`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ShortcutResolution {
    Resolved {
        target_id: String,
        target_path: String,
        target_mime_type: String,
        hops: usize,
    },
    Broken {
        target_id: String,
        reason: BrokenShortcutReason,
    },
    Cycle {
        chain: Vec<String>,
    },
}

/// Rich cross-drive shortcut resolution including source/target Drive scopes and inherited
/// target capabilities (e.g. a My Drive shortcut pointing into a read-only Shared Drive).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CrossDriveShortcutInfo {
    pub shortcut_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_drive_id: Option<String>,
    pub target_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_drive_id: Option<String>,
    pub target_path: String,
    pub target_mime_type: String,
    pub target_is_folder: bool,
    pub is_cross_drive: bool,
    pub hops: usize,
    /// Capabilities on the shortcut node itself (e.g. full access in My Drive -> can unlink/rename shortcut).
    pub shortcut_capabilities: FileCapabilities,
    /// Effective capabilities inherited from the resolved target file/folder & its Shared Drive.
    pub target_capabilities: FileCapabilities,
}

/// Full resolution outcome for a same-drive or cross-drive shortcut including capability inheritance.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum CrossDriveShortcutResolution {
    Resolved(CrossDriveShortcutInfo),
    Broken {
        shortcut_id: String,
        target_id: String,
        reason: BrokenShortcutReason,
    },
    Cycle {
        shortcut_id: String,
        chain: Vec<String>,
    },
}

/// A single materialized item in the local virtual filesystem.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MaterializedEntry {
    pub file_id: String,
    pub remote_name: String,
    pub local_name: String,
    pub local_path: String,
    pub mime_type: String,
    pub is_folder: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drive_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub md5_checksum: Option<String>,
    pub size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace: Option<WorkspacePlaceholder>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shortcut: Option<ShortcutResolution>,
}

/// Fully materialized deterministic local tree snapshot.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct MaterializedTree {
    /// Materialized entries keyed by Drive `fileId`.
    pub entries: BTreeMap<String, MaterializedEntry>,
    /// Bijective reverse index from unique `local_path` to Drive `fileId`.
    pub path_to_id: BTreeMap<String, String>,
    /// Resolved status of every active shortcut keyed by shortcut `fileId`.
    pub shortcuts: BTreeMap<String, ShortcutResolution>,
    /// Any parent-folder cycles detected and deterministically broken.
    pub parent_cycles: Vec<Vec<String>>,
    /// Active files whose declared parent was missing or belonged to a different Shared Drive.
    pub orphaned_ids: BTreeSet<String>,
    /// Canonical Unicode NFC vs NFD sibling collisions detected and disambiguated safely.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unicode_collisions: Vec<UnicodeCollisionRecord>,
}

impl MaterializedTree {
    /// Returns all materialized local paths in deterministic sorted order.
    pub fn sorted_paths(&self) -> Vec<String> {
        self.path_to_id.keys().cloned().collect()
    }

    /// Returns `true` iff every materialized entry maps to a strictly unique local path.
    pub fn is_bijective(&self) -> bool {
        self.entries.len() == self.path_to_id.len()
    }
}

/// Summary returned after applying one `changes.list` page to a [`DriveTree`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct ChangeApplySummary {
    pub upserted: usize,
    pub removed: usize,
    pub trashed: usize,
    pub page_token: Option<String>,
    pub has_more_pages: bool,
}

/// ID-addressed Google Drive API v3 tree state maintained across `changes.list` pages.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct DriveTree {
    pub files: BTreeMap<String, DriveFile>,
    pub shared_drives: BTreeMap<String, SharedDrive>,
    pub page_token: Option<String>,
}

impl DriveTree {
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a tree initialized from a slice of files and optional Shared Drives.
    pub fn from_files(files: &[DriveFile], shared_drives: &[SharedDrive]) -> Self {
        let mut tree = Self::new();
        for sd in shared_drives {
            tree.shared_drives.insert(sd.id.clone(), sd.clone());
        }
        for file in files {
            tree.files.insert(file.id.clone(), file.clone());
        }
        tree
    }

    /// Registers a Shared Drive metadata record.
    pub fn register_shared_drive(&mut self, drive: SharedDrive) {
        self.shared_drives.insert(drive.id.clone(), drive);
    }

    /// Inserts or updates a Drive file by `fileId`.
    pub fn upsert_file(&mut self, file: DriveFile) -> Result<(), GDriveError> {
        if file.id.trim().is_empty() {
            return Err(GDriveError::InvalidFileId(file.id));
        }
        self.files.insert(file.id.clone(), file);
        Ok(())
    }

    /// Applies a Drive API v3 `changes.list` page, advancing `page_token` deterministically.
    pub fn apply_change_page(
        &mut self,
        page: &ChangeListPage,
    ) -> Result<ChangeApplySummary, GDriveError> {
        if let Some(tok) = &page.start_page_token {
            if tok.trim().is_empty() {
                return Err(GDriveError::InvalidChangeToken);
            }
            if self.page_token.is_none() {
                self.page_token = Some(tok.clone());
            }
        }

        let mut summary = ChangeApplySummary::default();
        for change in &page.changes {
            if change.file_id.trim().is_empty() {
                return Err(GDriveError::InvalidFileId(change.file_id.clone()));
            }
            if change.removed {
                self.files.remove(&change.file_id);
                summary.removed += 1;
            } else if let Some(mut file) = change.file.clone() {
                if file.id.trim().is_empty() {
                    file.id = change.file_id.clone();
                }
                if file.drive_id.is_none() {
                    file.drive_id = change.drive_id.clone();
                }
                if file.trashed {
                    summary.trashed += 1;
                } else {
                    summary.upserted += 1;
                }
                self.files.insert(file.id.clone(), file);
            } else if let Some(existing) = self.files.get_mut(&change.file_id) {
                existing.trashed = true;
                summary.trashed += 1;
            }
        }

        if let Some(next_tok) = &page.next_page_token {
            if next_tok.trim().is_empty() {
                return Err(GDriveError::InvalidChangeToken);
            }
            self.page_token = Some(next_tok.clone());
            summary.has_more_pages = true;
        } else if let Some(new_start) = &page.new_start_page_token {
            if new_start.trim().is_empty() {
                return Err(GDriveError::InvalidChangeToken);
            }
            self.page_token = Some(new_start.clone());
            summary.has_more_pages = false;
        }

        summary.page_token = self.page_token.clone();
        Ok(summary)
    }

    /// Applies an ordered slice of `changes.list` pages.
    pub fn apply_change_pages(
        &mut self,
        pages: &[ChangeListPage],
    ) -> Result<Vec<ChangeApplySummary>, GDriveError> {
        let mut summaries = Vec::with_capacity(pages.len());
        for page in pages {
            summaries.push(self.apply_change_page(page)?);
        }
        Ok(summaries)
    }

    /// Materializes all active (non-trashed) items into a bijective, deterministic local path tree.
    pub fn materialize(&self, config: &TreeConfig) -> Result<MaterializedTree, GDriveError> {
        // 1. Identify directly active (non-trashed) files.
        let mut candidate_active: BTreeMap<&str, &DriveFile> = BTreeMap::new();
        for (id, file) in &self.files {
            if !file.trashed {
                candidate_active.insert(id.as_str(), file);
            }
        }

        // 2. Exclude items whose ancestor folder is explicitly trashed, detect parent cycles,
        //    and determine each node's effective resolved parent within its drive scope.
        let mut resolved_parent: BTreeMap<&str, Option<&str>> = BTreeMap::new();
        let mut orphaned_ids: BTreeSet<String> = BTreeSet::new();
        let mut raw_cycles: BTreeSet<Vec<String>> = BTreeSet::new();

        // First pass: resolve direct parent pointers (handling "root", Shared Drive root ID,
        // cross-drive isolation, missing parents, and trashed parents).
        let mut trashed_by_ancestor: BTreeSet<&str> = BTreeSet::new();
        let mut memo_trashed: BTreeMap<&str, bool> = BTreeMap::new();

        for &id in candidate_active.keys() {
            if is_ancestor_trashed(id, &self.files, &mut memo_trashed) {
                trashed_by_ancestor.insert(id);
            }
        }

        let active_files: BTreeMap<&str, &DriveFile> = candidate_active
            .into_iter()
            .filter(|(id, _)| !trashed_by_ancestor.contains(id))
            .collect();

        for (&id, &file) in &active_files {
            if file.parents.is_empty() {
                resolved_parent.insert(id, None);
                continue;
            }
            let mut chosen: Option<Option<&str>> = None;
            let mut saw_self_cycle = false;
            for candidate_parent in &file.parents {
                let parent_id = candidate_parent.as_str();
                if parent_id == "root" || file.drive_id.as_deref() == Some(parent_id) {
                    chosen = Some(None);
                    break;
                }
                if parent_id == id {
                    saw_self_cycle = true;
                    continue;
                }
                if let Some(parent_file) = active_files.get(parent_id) {
                    if parent_file.is_folder() && parent_file.drive_id == file.drive_id {
                        chosen = Some(Some(parent_id));
                        break;
                    }
                }
            }
            match chosen {
                Some(parent_opt) => {
                    resolved_parent.insert(id, parent_opt);
                }
                None if saw_self_cycle => {
                    raw_cycles.insert(vec![id.to_string(), id.to_string()]);
                    resolved_parent.insert(id, None);
                }
                None => {
                    // Missing parent, non-folder parent, or cross-drive parent -> isolate at drive root.
                    orphaned_ids.insert(id.to_string());
                    resolved_parent.insert(id, None);
                }
            }
        }

        // Second pass: detect and deterministically break any multi-node parent cycles.
        // Memoize confirmed acyclic nodes so total time stays O(N).
        let mut state: BTreeMap<&str, u8> = BTreeMap::new(); // 0 = unvisited, 1 = visiting, 2 = clean

        for &start_id in active_files.keys() {
            if state.get(start_id).copied().unwrap_or(0) == 2 {
                continue;
            }
            let mut path: Vec<&str> = Vec::new();
            let mut path_pos: BTreeMap<&str, usize> = BTreeMap::new();
            let mut cur = Some(start_id);

            while let Some(node) = cur {
                if state.get(node).copied().unwrap_or(0) == 2 {
                    break;
                }
                if let Some(&cycle_start) = path_pos.get(node) {
                    let mut cycle_nodes: Vec<String> = path
                        .get(cycle_start..)
                        .unwrap_or(&[])
                        .iter()
                        .map(|s| (*s).to_string())
                        .collect();
                    if let Some(min_id) = cycle_nodes.iter().min().cloned() {
                        // Detach the lexicographically smallest node in the cycle to break it deterministically.
                        resolved_parent.insert(min_id_str(&active_files, &min_id), None);
                        // Rotate cycle representation to start at `min_id`.
                        if let Some(pos) = cycle_nodes.iter().position(|x| x == &min_id) {
                            cycle_nodes.rotate_left(pos);
                        }
                        cycle_nodes.push(min_id);
                        raw_cycles.insert(cycle_nodes);
                    }
                    break;
                }
                path_pos.insert(node, path.len());
                path.push(node);
                state.insert(node, 1);
                cur = resolved_parent.get(node).copied().flatten();
            }

            for node in path {
                state.insert(node, 2);
            }
        }

        // 3. Determine drive root prefixes.
        let use_drive_roots = match config.root_mode {
            RootMode::AlwaysPrefixed => true,
            RootMode::Flat => false,
            RootMode::Auto => {
                !self.shared_drives.is_empty()
                    || active_files.values().any(|f| f.drive_id.is_some())
            }
        };

        let drive_root_paths =
            build_drive_root_paths(&active_files, &self.shared_drives, use_drive_roots, config);

        // 4. Bucket children by `(drive_id, resolved_parent_id)` for BFS level-order materialization.
        type BucketKey<'a> = (Option<&'a str>, Option<&'a str>);
        let mut children_by_parent: BTreeMap<BucketKey<'_>, Vec<&DriveFile>> = BTreeMap::new();
        for (&id, &file) in &active_files {
            let parent = resolved_parent.get(id).copied().flatten();
            children_by_parent
                .entry((file.drive_id.as_deref(), parent))
                .or_default()
                .push(file);
        }

        let mut entries: BTreeMap<String, MaterializedEntry> = BTreeMap::new();
        let mut path_to_id: BTreeMap<String, String> = BTreeMap::new();
        let mut global_used_keys: BTreeSet<String> = BTreeSet::new();
        let mut unicode_collisions: Vec<UnicodeCollisionRecord> = Vec::new();
        let track_global_normalized = config.case_insensitive || config.unicode_normalization_guard;

        // Enqueue every drive root bucket first.
        let mut drive_scopes: BTreeSet<Option<&str>> = BTreeSet::new();
        for file in active_files.values() {
            drive_scopes.insert(file.drive_id.as_deref());
        }

        let mut queue: VecDeque<(Option<&str>, Option<&str>, String)> = VecDeque::new();
        for scope in drive_scopes {
            let root_prefix = drive_root_paths
                .get(&scope.map(str::to_string))
                .cloned()
                .unwrap_or_default();
            queue.push_back((scope, None, root_prefix));
        }

        while let Some((drive_scope, parent_id, parent_path)) = queue.pop_front() {
            let Some(mut siblings) = children_by_parent.remove(&(drive_scope, parent_id)) else {
                continue;
            };

            // Precompute effective sanitized + Workspace-extended names for deterministic sorting.
            // When `unicode_normalization_guard` is active, normalize materialized base names to
            // canonical NFC so macOS APFS/HFS+ and Linux/Windows agree on exact collision keys.
            let mut keyed: Vec<(String, String, bool, &DriveFile)> = siblings
                .drain(..)
                .map(|file| {
                    let sanitized = sanitize_filename(&file.name);
                    let effective = apply_workspace_extension(
                        &sanitized,
                        &file.mime_type,
                        &config.workspace_policy,
                    );
                    if config.unicode_normalization_guard && !effective.is_ascii() {
                        let already_nfc = is_nfc(&effective);
                        let nfc = if already_nfc {
                            effective.clone()
                        } else {
                            to_nfc(&effective)
                        };
                        (nfc, effective, !already_nfc, file)
                    } else {
                        (effective.clone(), effective, false, file)
                    }
                })
                .collect();

            keyed.sort_by(
                |(nfc_a, raw_a, non_nfc_a, a), (nfc_b, raw_b, non_nfc_b, b)| {
                    nfc_a
                        .cmp(nfc_b)
                        .then_with(|| non_nfc_a.cmp(non_nfc_b))
                        .then_with(|| raw_a.cmp(raw_b))
                        .then_with(|| a.id.cmp(&b.id))
                },
            );

            let mut used_in_dir: BTreeSet<String> = BTreeSet::new();
            let mut dir_winners: BTreeMap<String, (String, String)> = BTreeMap::new();

            for (canonical_base, _raw_effective, _was_non_nfc, file) in keyed {
                let base_key = canonical_collision_key(
                    &canonical_base,
                    config.case_insensitive,
                    config.unicode_normalization_guard,
                );
                let existing_winner = dir_winners.get(&base_key).cloned();

                let mut local_name = pick_unique_sibling_name(
                    &canonical_base,
                    &file.id,
                    &mut used_in_dir,
                    config.case_insensitive,
                    config.unicode_normalization_guard,
                );

                // Record Unicode NFC/NFD collision whenever two distinct Drive IDs map to the
                // same canonical non-ASCII key with different raw UTF-8 normalization forms.
                if config.unicode_normalization_guard {
                    if let Some((winner_id, winner_remote)) = existing_winner {
                        let involves_unicode = !file.name.is_ascii() || !winner_remote.is_ascii();
                        let nfc_nfd_diff = involves_unicode
                            && winner_remote != file.name
                            && (unicode_canonical_eq(&winner_remote, &file.name)
                                || (config.case_insensitive
                                    && canonical_collision_key(&winner_remote, true, true)
                                        == canonical_collision_key(&file.name, true, true)));
                        if nfc_nfd_diff {
                            unicode_collisions.push(UnicodeCollisionRecord {
                                canonical_nfc_name: canonical_base.clone(),
                                winner_file_id: winner_id,
                                winner_remote_name: winner_remote,
                                disambiguated_file_id: file.id.clone(),
                                disambiguated_remote_name: file.name.clone(),
                                disambiguated_local_name: local_name.clone(),
                            });
                        }
                    } else {
                        dir_winners.insert(base_key, (file.id.clone(), file.name.clone()));
                    }
                }

                // Combine with parent path and enforce global uniqueness (relevant in Flat mode
                // when multiple drives share a root).
                let mut local_path = join_posix_path(&parent_path, &local_name);
                let mut extra_attempt: usize = 2;
                let mut is_collision = if track_global_normalized {
                    let gkey = canonical_collision_key(
                        &local_path,
                        config.case_insensitive,
                        config.unicode_normalization_guard,
                    );
                    !global_used_keys.insert(gkey)
                } else {
                    path_to_id.contains_key(&local_path)
                };
                while is_collision {
                    local_name =
                        disambiguate_with_id(&canonical_base, &file.id, Some(extra_attempt));
                    local_path = join_posix_path(&parent_path, &local_name);
                    extra_attempt += 1;
                    is_collision = if track_global_normalized {
                        let gkey = canonical_collision_key(
                            &local_path,
                            config.case_insensitive,
                            config.unicode_normalization_guard,
                        );
                        !global_used_keys.insert(gkey)
                    } else {
                        path_to_id.contains_key(&local_path)
                    };
                }

                let workspace = build_workspace_placeholder(
                    &file.id,
                    &file.mime_type,
                    &config.workspace_policy,
                )?;

                let entry = MaterializedEntry {
                    file_id: file.id.clone(),
                    remote_name: file.name.clone(),
                    local_name,
                    local_path: local_path.clone(),
                    mime_type: file.mime_type.clone(),
                    is_folder: file.is_folder(),
                    drive_id: file.drive_id.clone(),
                    parent_id: resolved_parent
                        .get(file.id.as_str())
                        .copied()
                        .flatten()
                        .map(str::to_string),
                    md5_checksum: file.md5_checksum.clone(),
                    size: file.size,
                    workspace,
                    shortcut: None,
                };

                path_to_id.insert(local_path.clone(), file.id.clone());
                entries.insert(file.id.clone(), entry);

                if file.is_folder() {
                    queue.push_back((drive_scope, Some(file.id.as_str()), local_path));
                }
            }
        }

        // 5. Resolve all active shortcuts with cycle detection.
        let mut shortcuts: BTreeMap<String, ShortcutResolution> = BTreeMap::new();
        for (&id, &file) in &active_files {
            if file.mime_type == MIME_SHORTCUT {
                let res = resolve_shortcut(id, &self.files, &entries);
                if let Some(entry) = entries.get_mut(id) {
                    entry.shortcut = Some(res.clone());
                }
                shortcuts.insert(id.to_string(), res);
            }
        }

        unicode_collisions.sort();

        Ok(MaterializedTree {
            entries,
            path_to_id,
            shortcuts,
            parent_cycles: raw_cycles.into_iter().collect(),
            orphaned_ids,
            unicode_collisions,
        })
    }

    /// Resolves a shortcut (including cross-drive My Drive <-> Shared Drive and multi-hop chains)
    /// together with both the shortcut node's own capabilities and the resolved target's inherited
    /// capabilities (`target_capabilities`), while safely detecting cycles and dangling/trashed targets.
    pub fn resolve_cross_drive_shortcut(
        &self,
        shortcut_id: &str,
        materialized: &MaterializedTree,
    ) -> CrossDriveShortcutResolution {
        let Some(shortcut_file) = self.files.get(shortcut_id) else {
            return CrossDriveShortcutResolution::Broken {
                shortcut_id: shortcut_id.to_string(),
                target_id: shortcut_id.to_string(),
                reason: BrokenShortcutReason::MissingTarget,
            };
        };

        let shortcut_caps = effective_capabilities(shortcut_file, &self.shared_drives);
        let base_res = resolve_shortcut(shortcut_id, &self.files, &materialized.entries);
        match base_res {
            ShortcutResolution::Resolved {
                target_id,
                target_path,
                target_mime_type,
                hops,
            } => {
                let Some(target_file) = self.files.get(&target_id) else {
                    return CrossDriveShortcutResolution::Broken {
                        shortcut_id: shortcut_id.to_string(),
                        target_id,
                        reason: BrokenShortcutReason::MissingTarget,
                    };
                };
                let target_caps = effective_capabilities(target_file, &self.shared_drives);
                let is_cross_drive = shortcut_file.drive_id != target_file.drive_id;
                CrossDriveShortcutResolution::Resolved(CrossDriveShortcutInfo {
                    shortcut_id: shortcut_id.to_string(),
                    source_drive_id: shortcut_file.drive_id.clone(),
                    target_id,
                    target_drive_id: target_file.drive_id.clone(),
                    target_path,
                    target_mime_type,
                    target_is_folder: target_file.is_folder(),
                    is_cross_drive,
                    hops,
                    shortcut_capabilities: shortcut_caps,
                    target_capabilities: target_caps,
                })
            }
            ShortcutResolution::Broken { target_id, reason } => {
                CrossDriveShortcutResolution::Broken {
                    shortcut_id: shortcut_id.to_string(),
                    target_id,
                    reason,
                }
            }
            ShortcutResolution::Cycle { chain } => CrossDriveShortcutResolution::Cycle {
                shortcut_id: shortcut_id.to_string(),
                chain,
            },
        }
    }

    /// Resolves all active shortcuts in `materialized` with full cross-drive capability inheritance.
    pub fn resolve_all_cross_drive_shortcuts(
        &self,
        materialized: &MaterializedTree,
    ) -> BTreeMap<String, CrossDriveShortcutResolution> {
        let mut out = BTreeMap::new();
        for shortcut_id in materialized.shortcuts.keys() {
            let res = self.resolve_cross_drive_shortcut(shortcut_id, materialized);
            out.insert(shortcut_id.clone(), res);
        }
        out
    }
}

/// Sanitizes a Google Drive filename for cross-platform OS safety (POSIX + Windows + macOS)
/// while keeping the mapping deterministic, non-empty, confined, and within OS `NAME_MAX`.
pub fn sanitize_filename(raw: &str) -> String {
    if raw == "." {
        return "_".to_string();
    }
    if raw == ".." {
        return "__".to_string();
    }

    let mut cleaned = String::with_capacity(raw.len());
    for ch in raw.chars() {
        let is_bidi = matches!(ch, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}');
        let illegal = matches!(
            ch,
            '/' | '\\' | '\0' | ':' | '*' | '?' | '"' | '<' | '>' | '|'
        ) || (ch as u32) < 0x20
            || ch == '\u{7f}'
            || is_bidi;
        if illegal {
            cleaned.push('_');
        } else {
            cleaned.push(ch);
        }
    }

    // Trim trailing spaces and dots (illegal on Windows NTFS/FAT).
    let trimmed = cleaned.trim_end_matches([' ', '.']);
    let mut out = if trimmed.is_empty() || trimmed == "." {
        "_".to_string()
    } else if trimmed == ".." {
        "__".to_string()
    } else {
        trimmed.to_string()
    };

    // Guard Windows reserved device names (CON, PRN, AUX, NUL, COM1..9, LPT1..9),
    // whether bare or followed by spaces/extension (e.g., `CON.txt`, `CON .txt`).
    let stem = out.split('.').next().unwrap_or("");
    if is_windows_reserved_device_name(stem) {
        out.insert(0, '_');
    }

    // Enforce safe OS filename byte budget (leaving room for disambiguation/conflict suffixes
    // under POSIX/macOS/Windows 255-byte `NAME_MAX`).
    const MAX_SANITIZED_BYTES: usize = 200;
    if out.len() > MAX_SANITIZED_BYTES {
        let hash = md5_hex(raw.as_bytes());
        let short_hash = hash.get(..8).unwrap_or(hash.as_str());
        if let Some((stem_part, ext_part)) = split_stem_ext(&out) {
            if ext_part.len() <= 20 {
                let budget =
                    MAX_SANITIZED_BYTES.saturating_sub(ext_part.len() + short_hash.len() + 2);
                let trunc_stem =
                    truncate_utf8_prefix(stem_part, budget).trim_end_matches([' ', '.']);
                let safe_stem = if trunc_stem.is_empty() {
                    "_"
                } else {
                    trunc_stem
                };
                out = format!("{safe_stem}_{short_hash}.{ext_part}");
            } else {
                let budget = MAX_SANITIZED_BYTES.saturating_sub(short_hash.len() + 1);
                let trunc = truncate_utf8_prefix(&out, budget).trim_end_matches([' ', '.']);
                let safe_prefix = if trunc.is_empty() { "_" } else { trunc };
                out = format!("{safe_prefix}_{short_hash}");
            }
        } else {
            let budget = MAX_SANITIZED_BYTES.saturating_sub(short_hash.len() + 1);
            let trunc = truncate_utf8_prefix(&out, budget).trim_end_matches([' ', '.']);
            let safe_prefix = if trunc.is_empty() { "_" } else { trunc };
            out = format!("{safe_prefix}_{short_hash}");
        }
    }

    out
}

fn truncate_utf8_prefix(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s.get(..end).unwrap_or("")
}

/// Formats a disambiguated filename inserting `(<file_id>)` before the extension (if any).
pub fn disambiguate_with_id(name: &str, file_id: &str, collision_seq: Option<usize>) -> String {
    let safe_id = sanitize_filename(file_id);
    let tag = match collision_seq {
        Some(n) => format!("({safe_id})_{n}"),
        None => format!("({safe_id})"),
    };
    match split_stem_ext(name) {
        Some((stem, ext)) => format!("{stem} {tag}.{ext}"),
        None => format!("{name} {tag}"),
    }
}

/// Splits `filename` into `(stem, ext)` only when both stem and extension are non-empty.
/// Dotfiles like `.gitignore` have no extension (`None`).
pub fn split_stem_ext(name: &str) -> Option<(&str, &str)> {
    let (stem, ext) = name.rsplit_once('.')?;
    if stem.is_empty() || ext.is_empty() {
        None
    } else {
        Some((stem, ext))
    }
}

fn pick_unique_sibling_name(
    effective_name: &str,
    file_id: &str,
    used: &mut BTreeSet<String>,
    case_insensitive: bool,
    unicode_normalization_guard: bool,
) -> String {
    if insert_unique_key(
        used,
        effective_name,
        case_insensitive,
        unicode_normalization_guard,
    ) {
        return effective_name.to_string();
    }
    let first = disambiguate_with_id(effective_name, file_id, None);
    if insert_unique_key(used, &first, case_insensitive, unicode_normalization_guard) {
        return first;
    }
    let mut seq = 2usize;
    loop {
        let candidate = disambiguate_with_id(effective_name, file_id, Some(seq));
        if insert_unique_key(
            used,
            &candidate,
            case_insensitive,
            unicode_normalization_guard,
        ) {
            return candidate;
        }
        seq += 1;
    }
}

fn insert_unique_key(
    used: &mut BTreeSet<String>,
    value: &str,
    case_insensitive: bool,
    unicode_normalization_guard: bool,
) -> bool {
    let key = canonical_collision_key(value, case_insensitive, unicode_normalization_guard);
    used.insert(key)
}

fn join_posix_path(parent: &str, child: &str) -> String {
    if parent.is_empty() {
        child.to_string()
    } else {
        format!("{parent}/{child}")
    }
}

fn min_id_str<'a>(active_files: &BTreeMap<&'a str, &'a DriveFile>, id: &str) -> &'a str {
    active_files
        .get_key_value(id)
        .map(|(&k, _)| k)
        .unwrap_or("")
}

fn is_ancestor_trashed<'a>(
    id: &'a str,
    all_files: &'a BTreeMap<String, DriveFile>,
    memo: &mut BTreeMap<&'a str, bool>,
) -> bool {
    let mut visiting: BTreeSet<&'a str> = BTreeSet::new();
    is_ancestor_trashed_rec(id, all_files, &mut visiting, memo)
}

fn is_ancestor_trashed_rec<'a>(
    id: &'a str,
    all_files: &'a BTreeMap<String, DriveFile>,
    visiting: &mut BTreeSet<&'a str>,
    memo: &mut BTreeMap<&'a str, bool>,
) -> bool {
    if let Some(&cached) = memo.get(id) {
        return cached;
    }
    let Some((key, file)) = all_files.get_key_value(id) else {
        return false;
    };
    let cur_key = key.as_str();
    if file.trashed {
        memo.insert(cur_key, true);
        return true;
    }
    if !visiting.insert(cur_key) {
        // Cycle of non-trashed nodes -> not trashed.
        return false;
    }

    let result = if file.parents.is_empty() {
        false
    } else {
        // A multi-parent item is only hidden if EVERY declared parent leads to a trashed ancestor.
        let mut any_live_parent = false;
        let mut saw_in_drive_parent = false;
        for parent in &file.parents {
            let p = parent.as_str();
            if p == "root" || file.drive_id.as_deref() == Some(p) {
                any_live_parent = true;
                break;
            }
            match all_files.get_key_value(p) {
                Some((pk, pf)) if pf.drive_id == file.drive_id => {
                    saw_in_drive_parent = true;
                    if !is_ancestor_trashed_rec(pk.as_str(), all_files, visiting, memo) {
                        any_live_parent = true;
                        break;
                    }
                }
                _ => {
                    // Missing or cross-drive parent -> orphaned at root (not trashed).
                    any_live_parent = true;
                    break;
                }
            }
        }
        saw_in_drive_parent && !any_live_parent
    };

    visiting.remove(cur_key);
    memo.insert(cur_key, result);
    result
}

fn build_drive_root_paths(
    active_files: &BTreeMap<&str, &DriveFile>,
    shared_drives: &BTreeMap<String, SharedDrive>,
    use_drive_roots: bool,
    config: &TreeConfig,
) -> BTreeMap<Option<String>, String> {
    let mut out = BTreeMap::new();
    if !use_drive_roots {
        out.insert(None, String::new());
        return out;
    }

    out.insert(None, "My Drive".to_string());

    // Collect all Shared Drive IDs present in either registry or files.
    let mut sd_ids: BTreeSet<String> = shared_drives.keys().cloned().collect();
    for file in active_files.values() {
        if let Some(sd) = &file.drive_id {
            sd_ids.insert(sd.clone());
        }
    }

    // Disambiguate Shared Drive folder names deterministically in case two Shared Drives share a name
    // (including canonical Unicode NFC vs NFD equivalents such as "Équipe" vs "E\u{0301}quipe").
    let mut keyed: Vec<(String, bool, String, String)> = sd_ids
        .into_iter()
        .map(|id| {
            let raw_name = shared_drives
                .get(&id)
                .map(|sd| sd.name.as_str())
                .unwrap_or(id.as_str());
            let sanitized = sanitize_filename(raw_name);
            if config.unicode_normalization_guard && !sanitized.is_ascii() {
                let already_nfc = is_nfc(&sanitized);
                let nfc = if already_nfc {
                    sanitized.clone()
                } else {
                    to_nfc(&sanitized)
                };
                (nfc, !already_nfc, sanitized, id)
            } else {
                (sanitized.clone(), false, sanitized, id)
            }
        })
        .collect();
    keyed.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.2.cmp(&b.2))
            .then_with(|| a.3.cmp(&b.3))
    });

    let mut used_sd_names: BTreeSet<String> = BTreeSet::new();
    for (sd_name, _non_nfc, _raw_sd, sd_id) in keyed {
        let unique_name = pick_unique_sibling_name(
            &sd_name,
            &sd_id,
            &mut used_sd_names,
            config.case_insensitive,
            config.unicode_normalization_guard,
        );
        out.insert(Some(sd_id), format!("Shared Drives/{unique_name}"));
    }

    out
}

fn resolve_shortcut(
    shortcut_id: &str,
    all_files: &BTreeMap<String, DriveFile>,
    materialized: &BTreeMap<String, MaterializedEntry>,
) -> ShortcutResolution {
    let mut visited: BTreeSet<String> = BTreeSet::new();
    let mut chain: Vec<String> = Vec::new();
    let mut current_id = shortcut_id.to_string();
    let mut hops: usize = 0;

    loop {
        visited.insert(current_id.clone());
        chain.push(current_id.clone());

        let Some(current_file) = all_files.get(&current_id) else {
            return ShortcutResolution::Broken {
                target_id: current_id,
                reason: BrokenShortcutReason::MissingTarget,
            };
        };

        let Some(details) = &current_file.shortcut_details else {
            return ShortcutResolution::Broken {
                target_id: String::new(),
                reason: BrokenShortcutReason::MissingDetails,
            };
        };

        let target_id = details.target_id.clone();
        if visited.contains(&target_id) {
            chain.push(target_id);
            return ShortcutResolution::Cycle { chain };
        }

        hops += 1;
        let Some(target_file) = all_files.get(&target_id) else {
            return ShortcutResolution::Broken {
                target_id,
                reason: BrokenShortcutReason::MissingTarget,
            };
        };

        if target_file.trashed {
            return ShortcutResolution::Broken {
                target_id,
                reason: BrokenShortcutReason::TargetTrashed,
            };
        }

        if target_file.mime_type == MIME_SHORTCUT {
            current_id = target_id;
            continue;
        }

        if let Some(entry) = materialized.get(&target_id) {
            return ShortcutResolution::Resolved {
                target_id,
                target_path: entry.local_path.clone(),
                target_mime_type: entry.mime_type.clone(),
                hops,
            };
        }

        return ShortcutResolution::Broken {
            target_id,
            reason: BrokenShortcutReason::TargetTrashed,
        };
    }
}
