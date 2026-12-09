use crate::checksum::md5_hex;
use crate::db::{drive_token_key, DbItemRecord, SyncDb, MY_DRIVE_TOKEN_KEY};
use crate::error::GDriveError;
use crate::http_drive::{
    hash_file_streaming, write_bytes_atomically, DriveHttpClient, FileMetadataPatch,
    UploadInitRequest,
};
use crate::model::{
    DriveChange, DriveFile, SharedDrive, MIME_FOLDER, MIME_OCTET_STREAM, MIME_SHORTCUT,
};
use crate::sync::{plan_sync_v3, ConflictReason, SyncAction, SyncPlanConfig, SyncSnapshot};
use crate::tree::{DriveTree, MaterializedTree};
use crate::workspace::WorkspaceKind;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

const TRASH_DIR_NAME: &str = ".gdrive-trash";

/// Summary report returned after one live HTTP + SQLite on-disk sync round.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LiveSyncReport {
    pub actions_planned: usize,
    pub actions_executed: usize,
    pub downloads: usize,
    pub uploads: usize,
    pub conflicts_preserved: usize,
    pub pages_fetched: usize,
    pub page_tokens: BTreeMap<String, String>,
    pub materialized_paths: BTreeMap<String, String>,
    pub actions: Vec<SyncAction>,
}

/// Real on-disk Google Drive API v3 sync client backed by a SQLite WAL database
/// ([`SyncDb`]) and live HTTP transport ([`DriveHttpClient`]).
pub struct DiskSyncClient {
    local_root: PathBuf,
    db_file_name: Option<String>,
    db: SyncDb,
    http: DriveHttpClient,
    config: SyncPlanConfig,
}

impl DiskSyncClient {
    /// Opens (or initializes) a live on-disk sync client with its own SQLite WAL database.
    pub fn open(
        local_root: impl Into<PathBuf>,
        db_path: impl AsRef<Path>,
        http: DriveHttpClient,
        config: SyncPlanConfig,
    ) -> Result<Self, GDriveError> {
        let local_root = local_root.into();
        fs::create_dir_all(&local_root)?;
        let db = SyncDb::open(db_path.as_ref())?;
        let db_file_name = db_path
            .as_ref()
            .file_name()
            .map(|s| s.to_string_lossy().to_string());
        Ok(Self {
            local_root,
            db_file_name,
            db,
            http,
            config,
        })
    }

    /// Returns the local sync root directory path.
    pub fn local_root(&self) -> &Path {
        &self.local_root
    }

    /// Returns an immutable reference to the persistent SQLite sync database.
    pub fn db(&self) -> &SyncDb {
        &self.db
    }

    /// Returns a mutable reference to the persistent SQLite sync database.
    pub fn db_mut(&mut self) -> &mut SyncDb {
        &mut self.db
    }

    /// Returns a reference to the live Drive v3 HTTP client.
    pub fn http(&self) -> &DriveHttpClient {
        &self.http
    }

    /// Runs a full three-way sync cycle against the live Drive v3 HTTP server.
    pub fn sync_once(&mut self) -> Result<LiveSyncReport, GDriveError> {
        self.sync_once_with_crash(None)
    }

    /// Runs a full three-way sync cycle with an optional deterministic crash injection hook
    /// (`crash_after_upload_chunks`) for resumable-upload crash-recovery testing.
    pub fn sync_once_with_crash(
        &mut self,
        crash_after_upload_chunks: Option<usize>,
    ) -> Result<LiveSyncReport, GDriveError> {
        // 1. Discover Shared Drives and pull remote state / incremental changes via live HTTP.
        let shared_drives = match self.http.list_shared_drives() {
            Ok(sds) => sds,
            Err(GDriveError::Http {
                status: Some(404), ..
            }) => self.db.list_shared_drives()?,
            Err(e) => return Err(e),
        };

        let baseline_items = self.db.list_items()?;
        let mut next_tokens = self.db.list_page_tokens()?;
        let mut remote_files_map: BTreeMap<String, DriveFile> = BTreeMap::new();
        let mut pages_fetched: usize = 0;

        if let Some(existing_token) = self.db.get_page_token(None)? {
            // Incremental sync: start from persisted baseline and replay changes.list pages.
            for item in &baseline_items {
                remote_files_map.insert(item.file_id.clone(), item.to_drive_file());
            }
            let fetched = self
                .http
                .list_all_changes(&existing_token, None, Some(100))?;
            pages_fetched += fetched.pages_fetched;
            apply_changes_to_map(&mut remote_files_map, &fetched.changes);
            next_tokens.insert(MY_DRIVE_TOKEN_KEY.to_string(), fetched.new_start_page_token);

            // Advance per-Shared-Drive startPageTokens as well.
            for sd in &shared_drives {
                let key = drive_token_key(Some(&sd.id)).to_string();
                if let Some(sd_tok) = next_tokens.get(&key).cloned() {
                    let sd_fetched =
                        self.http
                            .list_all_changes(&sd_tok, Some(&sd.id), Some(100))?;
                    pages_fetched += sd_fetched.pages_fetched;
                    apply_changes_to_map(&mut remote_files_map, &sd_fetched.changes);
                    next_tokens.insert(key, sd_fetched.new_start_page_token);
                } else {
                    let sd_start = self.http.get_start_page_token(Some(&sd.id))?;
                    next_tokens.insert(key, sd_start);
                }
            }
        } else {
            // Bootstrap sync: capture startPageToken(s) first, list all files, then drain any delta.
            let head_token = self.http.get_start_page_token(None)?;
            for sd in &shared_drives {
                let sd_tok = self.http.get_start_page_token(Some(&sd.id))?;
                next_tokens.insert(drive_token_key(Some(&sd.id)).to_string(), sd_tok);
            }
            let all_files = self.http.list_all_files(Some(100))?;
            for file in all_files {
                remote_files_map.insert(file.id.clone(), file);
            }
            let delta = self.http.list_all_changes(&head_token, None, Some(100))?;
            pages_fetched += delta.pages_fetched;
            apply_changes_to_map(&mut remote_files_map, &delta.changes);
            next_tokens.insert(MY_DRIVE_TOKEN_KEY.to_string(), delta.new_start_page_token);
        }

        // 2. Scan real local disk against persisted baseline metadata.
        let (local_files, local_id_to_rel) =
            self.scan_local_disk(&baseline_items, &shared_drives)?;

        // 3. Plan deterministic three-way sync actions.
        let baseline_drive_files: Vec<DriveFile> = baseline_items
            .iter()
            .map(DbItemRecord::to_drive_file)
            .collect();
        let snapshot = SyncSnapshot {
            baseline: baseline_drive_files,
            local: local_files,
            remote: remote_files_map.values().cloned().collect(),
            shared_drives: shared_drives.clone(),
            config: self.config.clone(),
        };
        let plan = plan_sync_v3(&snapshot)?;
        let actions_planned = plan.actions.len();

        let baseline_by_id: BTreeMap<String, DbItemRecord> = baseline_items
            .into_iter()
            .map(|r| (r.file_id.clone(), r))
            .collect();

        let mut actions_executed = 0usize;
        let mut downloads = 0usize;
        let mut uploads = 0usize;
        let mut conflicts_preserved = 0usize;
        let mut uploaded_disk_paths: BTreeMap<String, String> = BTreeMap::new();

        // 4a. First pass: PreserveConflictCopy actions BEFORE any UpdateLocal / TrashLocal.
        for action in &plan.actions {
            if let SyncAction::PreserveConflictCopy {
                file_id,
                original_name,
                conflict_copy_name,
                reason,
            } = action
            {
                let src_rel = local_id_to_rel
                    .get(file_id)
                    .cloned()
                    .or_else(|| {
                        baseline_by_id
                            .get(file_id)
                            .and_then(|r| r.local_rel_path.clone())
                    })
                    .unwrap_or_else(|| original_name.clone());
                let src_disk = self.local_root.join(&src_rel);

                if src_disk.is_file() {
                    let conflict_rel = sibling_rel_path(&src_rel, conflict_copy_name);
                    let conflict_disk = self.local_root.join(&conflict_rel);
                    let bytes = fs::read(&src_disk)?;
                    write_bytes_atomically(&conflict_disk, &bytes)?;

                    let base_meta = baseline_by_id.get(file_id);
                    let init_req = UploadInitRequest {
                        file_id: None,
                        name: conflict_copy_name.clone(),
                        mime_type: base_meta
                            .map(|b| b.mime_type.clone())
                            .unwrap_or_else(|| MIME_OCTET_STREAM.to_string()),
                        parent_id: base_meta.and_then(|b| b.parent_id.clone()),
                        drive_id: base_meta.and_then(|b| b.drive_id.clone()),
                        total_size: bytes.len() as u64,
                    };
                    let uploaded = self.http.upload_file_resumable(
                        &mut self.db,
                        &init_req,
                        &conflict_disk,
                        None,
                    )?;
                    uploaded_disk_paths.insert(uploaded.id.clone(), conflict_rel);
                    remote_files_map.insert(uploaded.id.clone(), uploaded);
                    uploads += 1;

                    // For RemoteTrashedVsLocalEdit, once local edits are safely preserved in
                    // the conflict copy & uploaded, move the trashed original path into local trash.
                    if *reason == ConflictReason::RemoteTrashedVsLocalEdit {
                        move_to_local_trash(&self.local_root, &src_rel)?;
                    }
                }
                conflicts_preserved += 1;
                actions_executed += 1;
            }
        }

        // 4b. Second pass: create remote directories before files.
        let mut folder_downloads: Vec<&SyncAction> = plan
            .actions
            .iter()
            .filter(
                |a| matches!(a, SyncAction::Download { mime_type, .. } if mime_type == MIME_FOLDER),
            )
            .collect();
        folder_downloads.sort_by(|a, b| match (a, b) {
            (
                SyncAction::Download { local_path: pa, .. },
                SyncAction::Download { local_path: pb, .. },
            ) => pa.len().cmp(&pb.len()).then_with(|| pa.cmp(pb)),
            _ => std::cmp::Ordering::Equal,
        });
        for action in folder_downloads {
            if let SyncAction::Download { local_path, .. } = action {
                fs::create_dir_all(self.local_root.join(local_path))?;
                actions_executed += 1;
            }
        }

        // 4c. Third pass: all remaining actions (downloads, shortcuts, renames, moves, trash, uploads).
        for action in &plan.actions {
            match action {
                SyncAction::PreserveConflictCopy { .. } => {
                    // Already executed in pass 4a.
                }
                SyncAction::Download { mime_type, .. } if mime_type == MIME_FOLDER => {
                    // Already executed in pass 4b.
                }
                SyncAction::Download {
                    file_id,
                    local_path,
                    mime_type,
                    workspace,
                    ..
                } => {
                    let dest = self.local_root.join(local_path);
                    if let Some(ws) = workspace {
                        self.http.export_workspace_file_to_path(
                            file_id,
                            mime_type,
                            ws.export_mime_type.as_deref(),
                            &dest,
                        )?;
                    } else {
                        let expected_md5 = remote_files_map
                            .get(file_id)
                            .and_then(|f| f.md5_checksum.as_deref());
                        self.http
                            .download_file_to_path(file_id, &dest, expected_md5)?;
                    }
                    downloads += 1;
                    actions_executed += 1;
                }
                SyncAction::UpdateLocal {
                    file_id,
                    local_path,
                    workspace,
                    ..
                } => {
                    let dest = self.local_root.join(local_path);
                    let mime_type = remote_files_map
                        .get(file_id)
                        .map(|f| f.mime_type.as_str())
                        .unwrap_or(MIME_OCTET_STREAM);
                    if mime_type == MIME_FOLDER {
                        fs::create_dir_all(&dest)?;
                    } else if let Some(ws) = workspace {
                        self.http.export_workspace_file_to_path(
                            file_id,
                            mime_type,
                            ws.export_mime_type.as_deref(),
                            &dest,
                        )?;
                        downloads += 1;
                    } else {
                        let expected_md5 = remote_files_map
                            .get(file_id)
                            .and_then(|f| f.md5_checksum.as_deref());
                        self.http
                            .download_file_to_path(file_id, &dest, expected_md5)?;
                        downloads += 1;
                    }
                    actions_executed += 1;
                }
                SyncAction::ResolveShortcut {
                    local_path,
                    resolution,
                    ..
                } => {
                    let dest = self.local_root.join(local_path);
                    let payload = serde_json::to_vec_pretty(resolution)?;
                    write_bytes_atomically(&dest, &payload)?;
                    downloads += 1;
                    actions_executed += 1;
                }
                SyncAction::RenameLocal {
                    file_id,
                    local_path,
                    ..
                }
                | SyncAction::MoveLocal {
                    file_id,
                    local_path,
                    ..
                } => {
                    if let Some(old_rel) = local_id_to_rel.get(file_id).or_else(|| {
                        baseline_by_id
                            .get(file_id)
                            .and_then(|r| r.local_rel_path.as_ref())
                    }) {
                        let src = self.local_root.join(old_rel);
                        let dst = self.local_root.join(local_path);
                        if src.exists() && src != dst {
                            if let Some(parent) = dst.parent() {
                                fs::create_dir_all(parent)?;
                            }
                            fs::rename(&src, &dst)?;
                        }
                    }
                    actions_executed += 1;
                }
                SyncAction::TrashLocal {
                    file_id,
                    local_path,
                    ..
                } => {
                    let rel = local_id_to_rel
                        .get(file_id)
                        .map(String::as_str)
                        .or_else(|| {
                            baseline_by_id
                                .get(file_id)
                                .and_then(|r| r.local_rel_path.as_deref())
                        })
                        .unwrap_or(local_path.as_str());
                    move_to_local_trash(&self.local_root, rel)?;
                    actions_executed += 1;
                }
                SyncAction::Upload {
                    file_id,
                    local_path,
                    name,
                    parent_id,
                    drive_id,
                    size,
                    ..
                } => {
                    let src_rel = local_id_to_rel
                        .get(file_id)
                        .map(String::as_str)
                        .unwrap_or(local_path.as_str());
                    let disk_path = self.local_root.join(src_rel);
                    let init_req = UploadInitRequest {
                        file_id: None,
                        name: name.clone(),
                        mime_type: MIME_OCTET_STREAM.to_string(),
                        parent_id: parent_id.clone(),
                        drive_id: drive_id.clone(),
                        total_size: *size,
                    };
                    let uploaded = self.http.upload_file_resumable(
                        &mut self.db,
                        &init_req,
                        &disk_path,
                        crash_after_upload_chunks,
                    )?;
                    uploaded_disk_paths.insert(uploaded.id.clone(), src_rel.to_string());
                    remote_files_map.insert(uploaded.id.clone(), uploaded);
                    uploads += 1;
                    actions_executed += 1;
                }
                SyncAction::UpdateRemote {
                    file_id,
                    local_path,
                    size,
                    ..
                } => {
                    let src_rel = local_id_to_rel
                        .get(file_id)
                        .map(String::as_str)
                        .unwrap_or(local_path.as_str());
                    let disk_path = self.local_root.join(src_rel);
                    let remote_meta = remote_files_map.get(file_id);
                    let init_req = UploadInitRequest {
                        file_id: Some(file_id.clone()),
                        name: remote_meta
                            .map(|f| f.name.clone())
                            .unwrap_or_else(|| file_id.clone()),
                        mime_type: remote_meta
                            .map(|f| f.mime_type.clone())
                            .unwrap_or_else(|| MIME_OCTET_STREAM.to_string()),
                        parent_id: remote_meta.and_then(|f| f.primary_parent().map(str::to_string)),
                        drive_id: remote_meta.and_then(|f| f.drive_id.clone()),
                        total_size: *size,
                    };
                    let updated = self.http.upload_file_resumable(
                        &mut self.db,
                        &init_req,
                        &disk_path,
                        crash_after_upload_chunks,
                    )?;
                    remote_files_map.insert(updated.id.clone(), updated);
                    uploads += 1;
                    actions_executed += 1;
                }
                SyncAction::RenameRemote {
                    file_id, to_name, ..
                } => {
                    let updated = self.http.patch_file_metadata(
                        file_id,
                        &FileMetadataPatch {
                            name: Some(to_name.clone()),
                            ..FileMetadataPatch::default()
                        },
                    )?;
                    remote_files_map.insert(updated.id.clone(), updated);
                    actions_executed += 1;
                }
                SyncAction::MoveRemote {
                    file_id,
                    from_parent,
                    to_parent,
                    ..
                } => {
                    let updated = self.http.patch_file_metadata(
                        file_id,
                        &FileMetadataPatch {
                            add_parents: to_parent.clone().into_iter().collect(),
                            remove_parents: from_parent.clone().into_iter().collect(),
                            ..FileMetadataPatch::default()
                        },
                    )?;
                    remote_files_map.insert(updated.id.clone(), updated);
                    actions_executed += 1;
                }
                SyncAction::TrashRemote { file_id, .. } => {
                    let updated = self.http.patch_file_metadata(
                        file_id,
                        &FileMetadataPatch {
                            trashed: Some(true),
                            ..FileMetadataPatch::default()
                        },
                    )?;
                    remote_files_map.insert(updated.id.clone(), updated);
                    actions_executed += 1;
                }
            }
        }

        // 5. Re-pull our own changes so page tokens reflect our committed uploads/patches.
        if let Some(tok) = next_tokens.get(MY_DRIVE_TOKEN_KEY).cloned() {
            let delta = self.http.list_all_changes(&tok, None, Some(100))?;
            pages_fetched += delta.pages_fetched;
            apply_changes_to_map(&mut remote_files_map, &delta.changes);
            next_tokens.insert(MY_DRIVE_TOKEN_KEY.to_string(), delta.new_start_page_token);
        }
        for sd in &shared_drives {
            let key = drive_token_key(Some(&sd.id)).to_string();
            if let Some(sd_tok) = next_tokens.get(&key).cloned() {
                let sd_delta = self
                    .http
                    .list_all_changes(&sd_tok, Some(&sd.id), Some(100))?;
                pages_fetched += sd_delta.pages_fetched;
                apply_changes_to_map(&mut remote_files_map, &sd_delta.changes);
                next_tokens.insert(key, sd_delta.new_start_page_token);
            }
        }

        // 6. Re-materialize canonical tree and align any newly-uploaded disambiguated paths on disk.
        let final_files: Vec<DriveFile> = remote_files_map.values().cloned().collect();
        let final_tree: MaterializedTree = DriveTree::from_files(&final_files, &shared_drives)
            .materialize(&self.config.tree_config)?;

        for (file_id, prev_rel) in &uploaded_disk_paths {
            if let Some(entry) = final_tree.entries.get(file_id) {
                if &entry.local_path != prev_rel {
                    let src = self.local_root.join(prev_rel);
                    let dst = self.local_root.join(&entry.local_path);
                    if src.exists() && !dst.exists() {
                        if let Some(p) = dst.parent() {
                            fs::create_dir_all(p)?;
                        }
                        fs::rename(&src, &dst)?;
                    }
                }
            }
        }

        // 7. Atomically persist final items + shared drives + page tokens into SQLite WAL!
        let mut records = Vec::with_capacity(final_files.len());
        let mut materialized_paths = BTreeMap::new();
        for file in &final_files {
            let entry = final_tree.entries.get(&file.id);
            let local_rel_path = entry.map(|e| e.local_path.clone());
            if let Some(ref lp) = local_rel_path {
                materialized_paths.insert(file.id.clone(), lp.clone());
            }
            let mtime_ns = local_rel_path
                .as_deref()
                .map(|rel| read_mtime_ns(&self.local_root.join(rel)))
                .unwrap_or(0);
            let placeholder_mode = entry.and_then(|e| {
                e.workspace.as_ref().map(|ws| match &ws.export_mime_type {
                    Some(mime) => format!("export:{mime}"),
                    None => "stub".to_string(),
                })
            });
            records.push(DbItemRecord::from_drive_file(
                file,
                local_rel_path,
                mtime_ns,
                placeholder_mode,
            ));
        }

        self.db
            .commit_sync_state_tx(&records, &shared_drives, &next_tokens)?;

        Ok(LiveSyncReport {
            actions_planned,
            actions_executed,
            downloads,
            uploads,
            conflicts_preserved,
            pages_fetched,
            page_tokens: next_tokens,
            materialized_paths,
            actions: plan.actions,
        })
    }

    fn scan_local_disk(
        &self,
        baseline_items: &[DbItemRecord],
        shared_drives: &[SharedDrive],
    ) -> Result<(Vec<DriveFile>, BTreeMap<String, String>), GDriveError> {
        let mut disk_files: BTreeSet<String> = BTreeSet::new();
        let mut disk_dirs: BTreeSet<String> = BTreeSet::new();
        walk_disk_entries(
            &self.local_root,
            &self.local_root,
            self.db_file_name.as_deref(),
            &mut disk_files,
            &mut disk_dirs,
        )?;

        let mut baseline_by_path: BTreeMap<String, &DbItemRecord> = BTreeMap::new();
        let mut folder_path_to_meta: BTreeMap<String, (Option<String>, Option<String>)> =
            BTreeMap::new();

        if !shared_drives.is_empty() {
            folder_path_to_meta.insert("My Drive".to_string(), (None, None));
            for sd in shared_drives {
                let sd_root = format!("Shared Drives/{}", crate::tree::sanitize_filename(&sd.name));
                folder_path_to_meta.insert(sd_root, (Some(sd.id.clone()), Some(sd.id.clone())));
            }
        }

        for item in baseline_items {
            if !item.trashed {
                if let Some(ref rel) = item.local_rel_path {
                    baseline_by_path.insert(rel.clone(), item);
                    if item.mime_type == MIME_FOLDER {
                        folder_path_to_meta.insert(
                            rel.clone(),
                            (Some(item.file_id.clone()), item.drive_id.clone()),
                        );
                    }
                }
            }
        }

        let mut local_files = Vec::new();
        let mut local_id_to_rel = BTreeMap::new();

        // 1. Inspect every previously synced (non-trashed) baseline item on disk.
        for item in baseline_items {
            if item.trashed {
                continue;
            }
            let Some(ref rel) = item.local_rel_path else {
                continue;
            };
            if item.mime_type == MIME_FOLDER {
                if disk_dirs.contains(rel) {
                    local_id_to_rel.insert(item.file_id.clone(), rel.clone());
                    local_files.push(item.to_drive_file());
                }
                continue;
            }
            if !disk_files.contains(rel) {
                // File was removed locally -> omit from `local_files`.
                continue;
            }

            local_id_to_rel.insert(item.file_id.clone(), rel.clone());
            if WorkspaceKind::from_mime(&item.mime_type).is_some()
                || item.mime_type == MIME_SHORTCUT
            {
                // Virtual Workspace files and shortcuts preserve their remote metadata.
                local_files.push(item.to_drive_file());
            } else {
                let full_path = self.local_root.join(rel);
                let (disk_size, disk_md5) = hash_file_streaming(&full_path)?;
                let mut df = item.to_drive_file();
                df.md5_checksum = Some(disk_md5);
                df.size = disk_size;
                local_files.push(df);
            }
        }

        // 2. Discover brand-new local files not yet tracked in SQLite baseline.
        for rel in &disk_files {
            if baseline_by_path.contains_key(rel) {
                continue;
            }
            let full_path = self.local_root.join(rel);
            let (disk_size, disk_md5) = hash_file_streaming(&full_path)?;
            let (parent_dir, file_name) = match rel.rsplit_once('/') {
                Some((dir, name)) => (Some(dir), name),
                None => (None, rel.as_str()),
            };
            let (parent_id, drive_id) = parent_dir
                .and_then(|dir| folder_path_to_meta.get(dir).cloned())
                .unwrap_or((None, None));

            let hash = md5_hex(rel.as_bytes());
            let short = hash.get(..12).unwrap_or(hash.as_str());
            let temp_id = format!("local_{short}");
            local_id_to_rel.insert(temp_id.clone(), rel.clone());
            local_files.push(DriveFile {
                id: temp_id,
                name: file_name.to_string(),
                mime_type: MIME_OCTET_STREAM.to_string(),
                parents: parent_id.into_iter().collect(),
                md5_checksum: Some(disk_md5),
                size: disk_size,
                modified_time: String::new(),
                trashed: false,
                drive_id,
                shortcut_details: None,
            });
        }

        Ok((local_files, local_id_to_rel))
    }
}

fn apply_changes_to_map(map: &mut BTreeMap<String, DriveFile>, changes: &[DriveChange]) {
    for change in changes {
        if change.removed {
            map.remove(&change.file_id);
        } else if let Some(mut file) = change.file.clone() {
            if file.id.trim().is_empty() {
                file.id = change.file_id.clone();
            }
            if file.drive_id.is_none() {
                file.drive_id = change.drive_id.clone();
            }
            map.insert(file.id.clone(), file);
        } else if let Some(existing) = map.get_mut(&change.file_id) {
            existing.trashed = true;
        }
    }
}

fn sibling_rel_path(original_rel: &str, sibling_name: &str) -> String {
    match original_rel.rsplit_once('/') {
        Some((dir, _)) if !dir.is_empty() => format!("{dir}/{sibling_name}"),
        _ => sibling_name.to_string(),
    }
}

fn move_to_local_trash(local_root: &Path, rel: &str) -> Result<(), GDriveError> {
    let src = local_root.join(rel);
    if !src.exists() {
        return Ok(());
    }
    let dst = local_root.join(TRASH_DIR_NAME).join(rel);
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::rename(&src, &dst)?;
    Ok(())
}

fn read_mtime_ns(path: &Path) -> i64 {
    fs::metadata(path)
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

fn walk_disk_entries(
    root: &Path,
    dir: &Path,
    db_file_name: Option<&str>,
    files_out: &mut BTreeSet<String>,
    dirs_out: &mut BTreeSet<String>,
) -> Result<(), GDriveError> {
    if !dir.exists() {
        return Ok(());
    }
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if is_internal_entry(&name_str, db_file_name) {
            continue;
        }
        let path = entry.path();
        let Ok(rel) = path.strip_prefix(root) else {
            continue;
        };
        let posix = rel
            .components()
            .map(|c| c.as_os_str().to_string_lossy())
            .collect::<Vec<_>>()
            .join("/");
        if path.is_dir() {
            dirs_out.insert(posix);
            walk_disk_entries(root, &path, db_file_name, files_out, dirs_out)?;
        } else if path.is_file() {
            files_out.insert(posix);
        }
    }
    Ok(())
}

fn is_internal_entry(name: &str, db_file_name: Option<&str>) -> bool {
    if name == TRASH_DIR_NAME
        || name.starts_with(".gdrive-dl-")
        || name.starts_with(".gdrive-state.json")
        || name.ends_with(".tmp")
    {
        return true;
    }
    if let Some(db_name) = db_file_name {
        if name == db_name || name == format!("{db_name}-wal") || name == format!("{db_name}-shm") {
            return true;
        }
    }
    false
}
