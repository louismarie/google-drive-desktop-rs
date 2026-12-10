use crate::audit_log::AuditAction;
use crate::cache::{
    parse_cloud_stub, plan_lru_eviction, render_cloud_stub, CacheEvictionReport, HydrationReport,
};
use crate::checksum::{md5_hex, sha256_hex};
use crate::conflict_merge::{semantic_merge_3way, MergeOutcome, SemanticMergeConfig};
use crate::db::{
    drive_token_key, AuditLogEntry, ConflictRecord, DbItemRecord, SyncDb, MY_DRIVE_TOKEN_KEY,
};
use crate::error::GDriveError;
use crate::http_drive::{
    hash_file_md5_and_sha256, hash_file_streaming, is_permission_denied_error,
    write_bytes_atomically, DownloadResumeRequest, DriveHttpClient, FileMetadataPatch,
    UploadInitRequest,
};
use crate::ignore::IgnoreMatcher;
use crate::migrate_mode::{migrate_sync_mode, MigrateModeOptions, ModeMigrationReport};
use crate::model::{
    ConflictResolutionStrategy, DriveChange, DriveFile, DrivePermission, DriveRevision,
    FileResidency, PermissionGrantRequest, SharedDrive, StorageQuota, SyncMode, MIME_FOLDER,
    MIME_OCTET_STREAM, MIME_SHORTCUT,
};
use crate::scrub::{run_scrub, ScrubOptions, ScrubReport};
use crate::security::{confine_relative_path, safe_walk_disk_entries};
use crate::shared_drive_acl::{
    intersect_capabilities, PermissionDeniedReadOnly, SharedDriveAclGuard, SharedDriveOperation,
};
use crate::sync::{plan_sync_v3, ConflictReason, SyncAction, SyncPlanConfig, SyncSnapshot};
use crate::tree::{sanitize_filename, split_stem_ext, DriveTree, MaterializedTree};
use crate::unicode_norm::to_nfc;
use crate::workspace::WorkspaceKind;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static STAGE_FILE_COUNTER: AtomicU64 = AtomicU64::new(1);

pub const TRASH_DIR_NAME: &str = ".gdrive-trash";
pub const LOCAL_COPIES_DIR_NAME: &str = ".gdrive-local-copies";

/// Summary report returned after one live HTTP + SQLite on-disk sync round.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LiveSyncReport {
    pub actions_planned: usize,
    pub actions_executed: usize,
    pub downloads: usize,
    pub uploads: usize,
    pub conflicts_preserved: usize,
    pub readonly_violations: usize,
    pub full_resync_triggered: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resync_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skipped_special_entries: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub audit_events: Vec<AuditLogEntry>,
    pub pages_fetched: usize,
    pub page_tokens: BTreeMap<String, String>,
    pub materialized_paths: BTreeMap<String, String>,
    pub actions: Vec<SyncAction>,
    #[serde(default)]
    pub quota_paused_uploads: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub quota_paused_drives: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub quota_resumed_drives: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_quota: Option<StorageQuota>,
    #[serde(default)]
    pub conflicts_auto_merged: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub auto_merged_file_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ignored_local_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub permission_denied_actions: Vec<PermissionDeniedReadOnly>,
}

/// Result returned by [`DiskSyncClient::resolve_conflict`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConflictResolutionReport {
    pub conflict_id: String,
    pub file_id: String,
    pub strategy: ConflictResolutionStrategy,
    pub local_rel_path: String,
    pub conflict_copy_rel_path: String,
    pub uploaded_to_remote: bool,
    pub removed_local_conflict_copy: bool,
    pub trashed_remote_conflict_copy: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub final_md5: Option<String>,
}

/// Result returned by [`DiskSyncClient::restore_revision`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RevisionRestoreReport {
    pub file_id: String,
    pub revision_id: String,
    pub local_rel_path: String,
    pub bytes_restored: u64,
    pub md5_hex: String,
    pub sha256_hex: String,
    pub pushed_to_remote: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_remote_version: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dirty_backup_rel_path: Option<String>,
}

/// Result returned by [`DiskSyncClient::restore_from_trash`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrashRestoreReport {
    pub file_id: String,
    pub remote_name: String,
    pub restored_rel_path: String,
    pub disambiguated: bool,
    pub bytes_restored: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub md5_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256_hex: Option<String>,
}

/// Real on-disk Google Drive API v3 sync client backed by a SQLite WAL database
/// ([`SyncDb`]) and live HTTP transport ([`DriveHttpClient`]).
pub struct DiskSyncClient {
    local_root: PathBuf,
    db_file_name: Option<String>,
    db: SyncDb,
    http: DriveHttpClient,
    config: SyncPlanConfig,
    semantic_merge_config: SemanticMergeConfig,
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
        let mut db = SyncDb::open(db_path.as_ref())?;
        if db.get_sync_mode()?.is_none() {
            db.set_sync_mode(config.sync_mode)?;
        }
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
            semantic_merge_config: SemanticMergeConfig::default(),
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

    /// Returns the database filename (used by the watch daemon to ignore SQLite WAL files).
    pub fn db_file_name(&self) -> Option<&str> {
        self.db_file_name.as_deref()
    }

    /// Returns a reference to the live Drive v3 HTTP client.
    pub fn http(&self) -> &DriveHttpClient {
        &self.http
    }

    /// Updates the mass-delete safety circuit breaker threshold (`0..=100` percent, or `None`).
    pub fn set_max_delete_percent(&mut self, max_delete_percent: Option<u8>) {
        self.config.max_delete_percent = max_delete_percent;
    }

    /// Sets explicit mass-delete override confirmation (`--allow-mass-delete`).
    pub fn set_allow_mass_delete(&mut self, allow: bool) {
        self.config.allow_mass_delete = allow;
    }

    /// Enables or disables automatic 3-way semantic conflict merging (JSON/CSV/Markdown) on
    /// concurrent local + remote edits.
    pub fn set_semantic_auto_merge(&mut self, enabled: bool) {
        self.config.semantic_auto_merge = enabled;
    }

    /// Sets custom semantic merge options (CSV primary key, Markdown fallback policy, etc.).
    pub fn set_semantic_merge_config(&mut self, cfg: SemanticMergeConfig) {
        self.semantic_merge_config = cfg;
    }

    /// Returns the currently configured sync mode (`Mirror` vs `StreamFiles`).
    pub fn sync_mode(&self) -> SyncMode {
        self.config.sync_mode
    }

    /// Atomically and crash-safely migrates this synced account between Mirror and Stream Files
    /// mode (with SHA-256/MD5 verification, CAS ingestion, `--pin` preservation, and optional
    /// LRU budget eviction).
    pub fn migrate_mode(
        &mut self,
        opts: &MigrateModeOptions,
    ) -> Result<ModeMigrationReport, GDriveError> {
        let report = migrate_sync_mode(&self.local_root, &mut self.db, Some(&self.http), opts)?;
        if report.completed {
            self.config.sync_mode = opts.target_mode;
        }
        Ok(report)
    }

    /// Executes a Google Drive API v3 `q=` search expression locally against SQLite WAL
    /// (zero network round-trips, strictly parameterized SQL).
    pub fn search_local(&self, q: &str) -> Result<Vec<DbItemRecord>, GDriveError> {
        self.db.search_query(q)
    }

    /// Runs the bit-rot integrity scrubber across hydrated local files and optional CAS blobs.
    pub fn scrub(&mut self, opts: &ScrubOptions) -> Result<ScrubReport, GDriveError> {
        run_scrub(&self.local_root, &mut self.db, Some(&self.http), opts)
    }

    /// Lists trashed Drive items from SQLite WAL (and merges any live remote trashed items
    /// when available on Drive v3).
    pub fn list_trash(&self) -> Result<Vec<DbItemRecord>, GDriveError> {
        let mut by_id: BTreeMap<String, DbItemRecord> = self
            .db
            .list_trashed_items()?
            .into_iter()
            .map(|r| (r.file_id.clone(), r))
            .collect();
        if let Ok(remote_trashed) = self.http.list_trashed_files() {
            for f in remote_trashed {
                if f.trashed {
                    by_id
                        .entry(f.id.clone())
                        .or_insert_with(|| DbItemRecord::from_drive_file(&f, None, 0, None));
                }
            }
        }
        Ok(by_id.into_values().collect())
    }

    /// Restores a trashed file (`trashed = false`) via Drive v3 and materializes it safely on disk
    /// with deterministic duplicate-sibling disambiguation so active files are NEVER overwritten.
    pub fn restore_from_trash(&mut self, file_id: &str) -> Result<TrashRestoreReport, GDriveError> {
        if file_id.trim().is_empty() {
            return Err(GDriveError::InvalidFileId(file_id.to_string()));
        }
        let restored_remote = self.http.patch_file_metadata(
            file_id,
            &FileMetadataPatch {
                trashed: Some(false),
                ..FileMetadataPatch::default()
            },
        )?;

        // Compute deterministic disambiguated path against all active items in the tree so that
        // restoring a file whose name collides with a newer active sibling NEVER overwrites it.
        let shared_drives = self.db.list_shared_drives()?;
        let mut active_files: BTreeMap<String, DriveFile> = self
            .db
            .list_items()?
            .into_iter()
            .filter(|r| !r.trashed)
            .map(|r| (r.file_id.clone(), r.to_drive_file()))
            .collect();
        active_files.insert(restored_remote.id.clone(), restored_remote.clone());
        let all_files: Vec<DriveFile> = active_files.into_values().collect();
        let tree = DriveTree::from_files(&all_files, &shared_drives);
        let materialized = tree.materialize(&self.config.tree_config)?;
        let mat_entry = materialized.entries.get(file_id).ok_or_else(|| {
            GDriveError::NotFound(format!(
                "restored item {file_id} missing from materialized tree"
            ))
        })?;
        let mut restored_rel_path = mat_entry.local_path.clone();
        let mut disambiguated = mat_entry.local_name != sanitize_filename(&restored_remote.name);

        // Extra safety guard: if another active item already occupies `restored_rel_path` on disk
        // (e.g. when the restored fileId sorts before the existing active sibling's fileId),
        // disambiguate the restored file with its own `file_id` so active files are NEVER overwritten!
        if let Some(occupant) = self.db.get_item_by_local_path(&restored_rel_path)? {
            if occupant.file_id != file_id {
                let disamb_name =
                    crate::tree::disambiguate_with_id(&restored_remote.name, file_id, None);
                restored_rel_path = sibling_rel_path(&restored_rel_path, &disamb_name);
                disambiguated = true;
            }
        }

        let dest = confine_relative_path(&self.local_root, &restored_rel_path)?;
        let mut bytes_restored = 0u64;
        let mut md5_out = restored_remote.md5_checksum.clone();
        let mut sha256_out = restored_remote.sha256_checksum.clone();
        let residency;

        if restored_remote.is_folder() {
            fs::create_dir_all(&dest)?;
            residency = FileResidency::Cached;
        } else if self.config.sync_mode == SyncMode::StreamFiles {
            let stub_json = render_cloud_stub(&restored_remote)?;
            write_bytes_atomically(&dest, stub_json.as_bytes())?;
            residency = FileResidency::CloudStub;
        } else {
            let dl = self.http.download_file_to_path(
                file_id,
                &dest,
                restored_remote.md5_checksum.as_deref(),
            )?;
            bytes_restored = dl.bytes_written;
            md5_out = Some(dl.md5_hex);
            sha256_out = Some(dl.sha256_hex);
            residency = FileResidency::Cached;
        }

        let mut rec = DbItemRecord::from_drive_file(
            &restored_remote,
            Some(restored_rel_path.clone()),
            read_mtime_ns(&dest),
            None,
        );
        rec.trashed = false;
        rec.residency = residency;
        rec.cached_bytes = if residency == FileResidency::CloudStub {
            0
        } else {
            bytes_restored
        };
        rec.last_accessed_ns = current_wall_ns();
        rec.locally_dirty = false;
        self.db.upsert_item(&rec)?;

        self.db.append_audit_event(
            "trash_restored",
            Some(file_id),
            Some(&restored_rel_path),
            &format!(
                "restored trashed item {:?} to {restored_rel_path} (disambiguated={disambiguated}, bytes={bytes_restored})",
                restored_remote.name
            ),
        )?;

        Ok(TrashRestoreReport {
            file_id: file_id.to_string(),
            remote_name: restored_remote.name,
            restored_rel_path,
            disambiguated,
            bytes_restored,
            md5_hex: md5_out,
            sha256_hex: sha256_out,
        })
    }

    /// Lists Drive v3 permissions for `id_or_path`.
    pub fn list_permissions(&self, id_or_path: &str) -> Result<Vec<DrivePermission>, GDriveError> {
        let fid = self.resolve_file_id_or_literal(id_or_path)?;
        self.http.list_permissions(&fid, None)
    }

    /// Grants a Drive v3 permission on `id_or_path` and records an audit event.
    pub fn grant_permission(
        &mut self,
        id_or_path: &str,
        req: &PermissionGrantRequest,
    ) -> Result<DrivePermission, GDriveError> {
        let fid = self.resolve_file_id_or_literal(id_or_path)?;
        let perm = self.http.grant_permission(&fid, req)?;
        self.db.append_audit_event(
            "permission_granted",
            Some(&fid),
            None,
            &format!(
                "granted permission {} (type={}, role={}, email={:?}, domain={:?})",
                perm.id,
                perm.permission_type.as_str(),
                perm.role.as_str(),
                perm.email_address,
                perm.domain
            ),
        )?;
        Ok(perm)
    }

    /// Revokes a Drive v3 permission on `id_or_path` and records an audit event.
    pub fn revoke_permission(
        &mut self,
        id_or_path: &str,
        permission_id: &str,
    ) -> Result<(), GDriveError> {
        let fid = self.resolve_file_id_or_literal(id_or_path)?;
        self.http.revoke_permission(&fid, permission_id)?;
        self.db.append_audit_event(
            "permission_revoked",
            Some(&fid),
            None,
            &format!("revoked permission {permission_id}"),
        )?;
        Ok(())
    }

    fn resolve_file_id_or_literal(&self, id_or_path: &str) -> Result<String, GDriveError> {
        if let Some(rec) = self.db.resolve_item_by_id_or_path(id_or_path)? {
            return Ok(rec.file_id);
        }
        let trimmed = id_or_path.trim();
        if trimmed.is_empty() {
            return Err(GDriveError::InvalidFileId(id_or_path.to_string()));
        }
        Ok(trimmed.to_string())
    }

    /// Lists sync conflicts persisted in SQLite WAL.
    pub fn list_conflicts(
        &self,
        include_resolved: bool,
    ) -> Result<Vec<ConflictRecord>, GDriveError> {
        self.db.list_conflicts(include_resolved)
    }

    /// Resolves a tracked sync conflict cleanly across SQLite WAL, local disk, and Drive v3.
    pub fn resolve_conflict(
        &mut self,
        id_or_path: &str,
        strategy: ConflictResolutionStrategy,
    ) -> Result<ConflictResolutionReport, GDriveError> {
        let conflict = self
            .db
            .resolve_conflict_by_id_or_path(id_or_path)?
            .ok_or_else(|| GDriveError::NotFound(format!("conflict not found: {id_or_path}")))?;

        let canonical_disk = confine_relative_path(&self.local_root, &conflict.local_rel_path)?;
        let copy_disk = confine_relative_path(&self.local_root, &conflict.conflict_copy_rel_path)?;

        let mut uploaded_to_remote = false;
        let mut removed_local_conflict_copy = false;
        let mut trashed_remote_conflict_copy = false;
        let mut final_md5: Option<String> = None;

        match strategy {
            ConflictResolutionStrategy::KeepLocal => {
                let local_bytes = if copy_disk.is_file() {
                    fs::read(&copy_disk)?
                } else if canonical_disk.is_file() {
                    fs::read(&canonical_disk)?
                } else {
                    return Err(GDriveError::NotFound(format!(
                        "conflict copy missing on disk: {}",
                        conflict.conflict_copy_rel_path
                    )));
                };

                write_bytes_atomically(&canonical_disk, &local_bytes)?;

                // If canonical file was trashed remotely, untrash it before uploading restored bytes.
                let existing_meta =
                    self.http
                        .get_file_metadata(&conflict.file_id)
                        .ok()
                        .or_else(|| {
                            self.db
                                .get_item(&conflict.file_id)
                                .ok()
                                .flatten()
                                .map(|r| r.to_drive_file())
                        });

                if existing_meta.as_ref().is_some_and(|m| m.trashed) {
                    let _ = self.http.patch_file_metadata(
                        &conflict.file_id,
                        &FileMetadataPatch {
                            trashed: Some(false),
                            ..FileMetadataPatch::default()
                        },
                    )?;
                }

                let init_req = UploadInitRequest {
                    file_id: Some(conflict.file_id.clone()),
                    name: existing_meta
                        .as_ref()
                        .map(|m| m.name.clone())
                        .unwrap_or_else(|| conflict.original_name.clone()),
                    mime_type: existing_meta
                        .as_ref()
                        .map(|m| m.mime_type.clone())
                        .unwrap_or_else(|| MIME_OCTET_STREAM.to_string()),
                    parent_id: existing_meta
                        .as_ref()
                        .and_then(|m| m.primary_parent().map(str::to_string)),
                    drive_id: existing_meta.as_ref().and_then(|m| m.drive_id.clone()),
                    total_size: local_bytes.len() as u64,
                    convert: false,
                };
                let uploaded = self.http.upload_file_resumable(
                    &mut self.db,
                    &init_req,
                    &canonical_disk,
                    None,
                )?;
                uploaded_to_remote = true;
                final_md5 = uploaded.md5_checksum.clone();

                let now = current_wall_ns();
                let mut rec = DbItemRecord::from_drive_file(
                    &uploaded,
                    Some(conflict.local_rel_path.clone()),
                    read_mtime_ns(&canonical_disk),
                    None,
                );
                rec.residency = FileResidency::Cached;
                rec.cached_bytes = uploaded.size;
                rec.last_accessed_ns = now;
                rec.locally_dirty = false;
                self.db.upsert_item(&rec)?;

                if copy_disk.is_file() && copy_disk != canonical_disk {
                    fs::remove_file(&copy_disk)?;
                    removed_local_conflict_copy = true;
                }
                if let Some(ref copy_fid) = conflict.conflict_copy_file_id {
                    let _ = self.http.patch_file_metadata(
                        copy_fid,
                        &FileMetadataPatch {
                            trashed: Some(true),
                            ..FileMetadataPatch::default()
                        },
                    )?;
                    if let Some(mut copy_rec) = self.db.get_item(copy_fid)? {
                        copy_rec.trashed = true;
                        copy_rec.local_rel_path = None;
                        self.db.upsert_item(&copy_rec)?;
                    }
                    trashed_remote_conflict_copy = true;
                }
            }
            ConflictResolutionStrategy::KeepRemote => {
                let remote_meta = self.http.get_file_metadata(&conflict.file_id)?;
                if !remote_meta.trashed {
                    let need_dl = if canonical_disk.is_file() {
                        match hash_file_streaming(&canonical_disk) {
                            Ok((_, disk_md5)) => remote_meta
                                .md5_checksum
                                .as_deref()
                                .is_some_and(|exp| !exp.eq_ignore_ascii_case(&disk_md5)),
                            Err(_) => true,
                        }
                    } else {
                        true
                    };
                    if need_dl {
                        self.http.download_file_to_path(
                            &conflict.file_id,
                            &canonical_disk,
                            remote_meta.md5_checksum.as_deref(),
                        )?;
                    }
                    let mut rec = DbItemRecord::from_drive_file(
                        &remote_meta,
                        Some(conflict.local_rel_path.clone()),
                        read_mtime_ns(&canonical_disk),
                        None,
                    );
                    rec.residency = FileResidency::Cached;
                    rec.cached_bytes = remote_meta.size;
                    rec.last_accessed_ns = current_wall_ns();
                    rec.locally_dirty = false;
                    self.db.upsert_item(&rec)?;
                }
                final_md5 = remote_meta.md5_checksum.clone();

                if copy_disk.is_file() && copy_disk != canonical_disk {
                    fs::remove_file(&copy_disk)?;
                    removed_local_conflict_copy = true;
                }
                if let Some(ref copy_fid) = conflict.conflict_copy_file_id {
                    let _ = self.http.patch_file_metadata(
                        copy_fid,
                        &FileMetadataPatch {
                            trashed: Some(true),
                            ..FileMetadataPatch::default()
                        },
                    )?;
                    if let Some(mut copy_rec) = self.db.get_item(copy_fid)? {
                        copy_rec.trashed = true;
                        copy_rec.local_rel_path = None;
                        self.db.upsert_item(&copy_rec)?;
                    }
                    trashed_remote_conflict_copy = true;
                }
            }
            ConflictResolutionStrategy::KeepBoth => {
                if canonical_disk.is_file() {
                    if let Ok((_, md5)) = hash_file_streaming(&canonical_disk) {
                        final_md5 = Some(md5);
                    }
                }
                // If conflict copy is a sibling file not yet uploaded (and not quarantined in
                // `.gdrive-local-copies/`), upload it so both files exist cleanly in Drive v3.
                if conflict.conflict_copy_file_id.is_none()
                    && !conflict
                        .conflict_copy_rel_path
                        .starts_with(LOCAL_COPIES_DIR_NAME)
                    && copy_disk.is_file()
                {
                    let base_rec = self.db.get_item(&conflict.file_id)?;
                    let copy_name = copy_disk
                        .file_name()
                        .map(|n| n.to_string_lossy().to_string())
                        .unwrap_or_else(|| conflict.conflict_copy_rel_path.clone());
                    let copy_size = fs::symlink_metadata(&copy_disk)
                        .map(|m| m.len())
                        .unwrap_or(0);
                    let init_req = UploadInitRequest {
                        file_id: None,
                        name: copy_name,
                        mime_type: base_rec
                            .as_ref()
                            .map(|b| b.mime_type.clone())
                            .unwrap_or_else(|| MIME_OCTET_STREAM.to_string()),
                        parent_id: base_rec.as_ref().and_then(|b| b.parent_id.clone()),
                        drive_id: base_rec.as_ref().and_then(|b| b.drive_id.clone()),
                        total_size: copy_size,
                        convert: false,
                    };
                    if let Ok(uploaded) =
                        self.http
                            .upload_file_resumable(&mut self.db, &init_req, &copy_disk, None)
                    {
                        let mut rec = DbItemRecord::from_drive_file(
                            &uploaded,
                            Some(conflict.conflict_copy_rel_path.clone()),
                            read_mtime_ns(&copy_disk),
                            None,
                        );
                        rec.residency = FileResidency::Cached;
                        rec.cached_bytes = uploaded.size;
                        rec.last_accessed_ns = current_wall_ns();
                        self.db.upsert_item(&rec)?;
                        uploaded_to_remote = true;
                    }
                }
            }
        }

        self.db
            .mark_conflict_resolved(&conflict.conflict_id, strategy.as_str())?;
        if let Ok(mut telem) = self.db.load_sync_telemetry() {
            telem.conflicts_resolved_total = telem.conflicts_resolved_total.saturating_add(1);
            let entry = telem
                .conflicts_resolved_by_strategy
                .entry(strategy.as_str().to_string())
                .or_insert(0);
            *entry = entry.saturating_add(1);
            let _ = self.db.save_sync_telemetry(&telem);
        }
        self.db.append_audit_event(
            "conflict_resolved",
            Some(&conflict.file_id),
            Some(&conflict.local_rel_path),
            &format!(
                "resolved conflict {} with strategy={} (uploaded={}, removed_local_copy={}, trashed_remote_copy={})",
                conflict.conflict_id,
                strategy.as_str(),
                uploaded_to_remote,
                removed_local_conflict_copy,
                trashed_remote_conflict_copy
            ),
        )?;

        Ok(ConflictResolutionReport {
            conflict_id: conflict.conflict_id,
            file_id: conflict.file_id,
            strategy,
            local_rel_path: conflict.local_rel_path,
            conflict_copy_rel_path: conflict.conflict_copy_rel_path,
            uploaded_to_remote,
            removed_local_conflict_copy,
            trashed_remote_conflict_copy,
            final_md5,
        })
    }

    /// Lists historical Drive v3 revisions for a file identified by `fileId` or `local_rel_path`.
    pub fn list_revisions(&self, id_or_path: &str) -> Result<Vec<DriveRevision>, GDriveError> {
        let file_id = match self.db.resolve_item_by_id_or_path(id_or_path)? {
            Some(item) => item.file_id,
            None => id_or_path.trim().to_string(),
        };
        self.http.list_revisions(&file_id, Some(100))
    }

    /// Updates the `keepForever` flag on a Drive v3 file revision.
    pub fn set_revision_keep_forever(
        &mut self,
        id_or_path: &str,
        revision_id: &str,
        keep_forever: bool,
    ) -> Result<DriveRevision, GDriveError> {
        let (file_id, local_rel) = match self.db.resolve_item_by_id_or_path(id_or_path)? {
            Some(item) => (item.file_id, item.local_rel_path),
            None => (id_or_path.trim().to_string(), None),
        };
        let rev = self
            .http
            .update_revision_keep_forever(&file_id, revision_id, keep_forever)?;
        self.db.append_audit_event(
            "revision_keep_forever_updated",
            Some(&file_id),
            local_rel.as_deref(),
            &format!("revision {revision_id} keepForever={keep_forever}"),
        )?;
        Ok(rev)
    }

    /// Point-in-time restore of a prior Drive v3 revision (`GET /drive/v3/files/{id}/revisions/{revId}?alt=media`).
    ///
    /// **Zero-data-loss guarantee:** If the local file currently has unsynced/dirty edits (on-disk
    /// MD5 differs from baseline or `locally_dirty == true`), the current local copy is safely
    /// preserved under `.gdrive-local-copies/` before writing the restored revision!
    pub fn restore_revision(
        &mut self,
        id_or_path: &str,
        revision_id: &str,
        push_to_remote: bool,
    ) -> Result<RevisionRestoreReport, GDriveError> {
        let existing_db = self.db.resolve_item_by_id_or_path(id_or_path)?;
        let (file_id, local_rel_path, remote_meta) = match existing_db.clone() {
            Some(item) => {
                let rel = item
                    .local_rel_path
                    .clone()
                    .unwrap_or_else(|| sanitize_filename(&item.remote_name));
                let meta = self
                    .http
                    .get_file_metadata(&item.file_id)
                    .unwrap_or_else(|_| item.to_drive_file());
                (item.file_id, rel, meta)
            }
            None => {
                let fid = id_or_path.trim().to_string();
                let meta = self.http.get_file_metadata(&fid)?;
                let rel = sanitize_filename(&meta.name);
                (fid, rel, meta)
            }
        };

        let dest = confine_relative_path(&self.local_root, &local_rel_path)?;
        let rev_meta = self.http.get_revision_metadata(&file_id, revision_id)?;

        // Check whether current local copy is dirty; if so, back it up before overwriting!
        let mut dirty_backup_rel_path: Option<String> = None;
        if dest.is_file() {
            let baseline_md5 = existing_db
                .as_ref()
                .and_then(|r| r.md5_checksum.as_deref())
                .or(remote_meta.md5_checksum.as_deref());
            let flagged_dirty = existing_db.as_ref().is_some_and(|r| r.locally_dirty);
            let disk_differs = match (hash_file_streaming(&dest), baseline_md5) {
                (Ok((_, disk_md5)), Some(expected)) => !expected.eq_ignore_ascii_case(&disk_md5),
                _ => false,
            };
            if flagged_dirty || disk_differs {
                let current_bytes = fs::read(&dest)?;
                let backup_name = pre_restore_backup_name(&remote_meta.name, revision_id);
                let backup_rel = preserve_in_local_copies_dir(
                    &self.local_root,
                    &local_rel_path,
                    &backup_name,
                    &current_bytes,
                )?;
                self.db.append_audit_event(
                    "revision_restore_dirty_backup",
                    Some(&file_id),
                    Some(&backup_rel),
                    &format!(
                        "backed up dirty local file before restoring revision {revision_id} -> {backup_rel}"
                    ),
                )?;
                dirty_backup_rel_path = Some(backup_rel);
            }
        }

        let dl = self.http.download_revision_to_path(
            &file_id,
            revision_id,
            &dest,
            rev_meta.md5_checksum.as_deref(),
        )?;

        let mut new_remote_version = remote_meta.version;
        let now = current_wall_ns();
        if push_to_remote {
            let init_req = UploadInitRequest {
                file_id: Some(file_id.clone()),
                name: remote_meta.name.clone(),
                mime_type: remote_meta.mime_type.clone(),
                parent_id: remote_meta.primary_parent().map(str::to_string),
                drive_id: remote_meta.drive_id.clone(),
                total_size: dl.bytes_written,
                convert: false,
            };
            let uploaded = self
                .http
                .upload_file_resumable(&mut self.db, &init_req, &dest, None)?;
            new_remote_version = uploaded.version;
            let mut rec = DbItemRecord::from_drive_file(
                &uploaded,
                Some(local_rel_path.clone()),
                read_mtime_ns(&dest),
                None,
            );
            rec.residency = FileResidency::Cached;
            rec.cached_bytes = dl.bytes_written;
            rec.last_accessed_ns = now;
            rec.locally_dirty = false;
            self.db.upsert_item(&rec)?;
        } else if let Some(mut rec) = existing_db {
            rec.residency = FileResidency::Cached;
            rec.cached_bytes = dl.bytes_written;
            rec.last_accessed_ns = now;
            rec.locally_dirty = true;
            self.db.upsert_item(&rec)?;
        }

        self.db.append_audit_event(
            "revision_restored",
            Some(&file_id),
            Some(&local_rel_path),
            &format!(
                "restored revision {revision_id} ({} bytes, pushed_to_remote={}, backup={:?})",
                dl.bytes_written, push_to_remote, dirty_backup_rel_path
            ),
        )?;

        Ok(RevisionRestoreReport {
            file_id,
            revision_id: revision_id.to_string(),
            local_rel_path,
            bytes_restored: dl.bytes_written,
            md5_hex: dl.md5_hex,
            sha256_hex: dl.sha256_hex,
            pushed_to_remote: push_to_remote,
            new_remote_version,
            dirty_backup_rel_path,
        })
    }

    /// Hydrates a `CloudStub` (or refreshes a cached file) by `fileId` or `local_rel_path` using
    /// crash-safe HTTP `Range` download resume, MD5 + SHA-256 verification, and atomic swap.
    pub fn hydrate(
        &mut self,
        id_or_path: &str,
        crash_after_bytes: Option<u64>,
    ) -> Result<HydrationReport, GDriveError> {
        let item = self
            .db
            .resolve_item_by_id_or_path(id_or_path)?
            .ok_or_else(|| GDriveError::NotFound(id_or_path.to_string()))?;
        let rel = item
            .local_rel_path
            .clone()
            .ok_or_else(|| GDriveError::NotFound(format!("{} has no local path", item.file_id)))?;
        let dest = confine_relative_path(&self.local_root, &rel)?;

        // Fetch fresh remote metadata so `version`, `md5Checksum`, and `sha256Checksum` are current.
        let remote_meta = self
            .http
            .get_file_metadata(&item.file_id)
            .unwrap_or_else(|_| item.to_drive_file());

        // Fast-path: if already hydrated cleanly on disk matching remote MD5, just touch LRU clock.
        if item.residency != FileResidency::CloudStub
            && dest.is_file()
            && crash_after_bytes.is_none()
        {
            if let Ok((disk_size, disk_md5, disk_sha)) = hash_file_md5_and_sha256(&dest) {
                let md5_matches = remote_meta
                    .md5_checksum
                    .as_deref()
                    .is_some_and(|exp| exp.eq_ignore_ascii_case(&disk_md5));
                if md5_matches {
                    let now = current_wall_ns();
                    self.db.update_item_residency(
                        &item.file_id,
                        item.residency,
                        disk_size,
                        now,
                        false,
                    )?;
                    return Ok(HydrationReport {
                        file_id: item.file_id,
                        local_rel_path: rel,
                        bytes_written: disk_size,
                        md5_hex: disk_md5,
                        sha256_hex: disk_sha,
                        residency: item.residency,
                        resumed_from_offset: 0,
                        restarted_due_to_version_change: false,
                        already_hydrated: true,
                    });
                }
            }
        }

        let req = DownloadResumeRequest {
            file_id: item.file_id.clone(),
            dest_path: dest.clone(),
            part_path: None,
            expected_size: Some(remote_meta.size),
            expected_version: remote_meta.version,
            expected_md5: remote_meta.md5_checksum.clone(),
            expected_sha256: remote_meta.sha256_checksum.clone(),
            crash_after_bytes,
        };
        let dl = self
            .http
            .download_file_resumable(Some(&mut self.db), &req)?;

        let next_residency = if item.residency == FileResidency::PinnedOffline {
            FileResidency::PinnedOffline
        } else {
            FileResidency::Cached
        };
        let now = current_wall_ns();
        let mut updated = item;
        updated.md5_checksum = Some(dl.md5_hex.clone());
        updated.sha256_checksum = Some(dl.sha256_hex.clone());
        updated.size = dl.bytes_written;
        updated.version = remote_meta.version.or(updated.version);
        updated.modified_time = if remote_meta.modified_time.is_empty() {
            updated.modified_time
        } else {
            remote_meta.modified_time
        };
        updated.mtime_ns = read_mtime_ns(&dest);
        updated.residency = next_residency;
        updated.cached_bytes = dl.bytes_written;
        updated.last_accessed_ns = now;
        updated.locally_dirty = false;
        self.db.upsert_item(&updated)?;
        self.db.append_audit_event(
            "stream_file_hydrated",
            Some(&updated.file_id),
            Some(&rel),
            &format!(
                "hydrated {} bytes (resumed_from={}, restarted={}, residency={})",
                dl.bytes_written,
                dl.resumed_from_offset,
                dl.restarted_due_to_version_change,
                next_residency.as_str()
            ),
        )?;

        Ok(HydrationReport {
            file_id: updated.file_id,
            local_rel_path: rel,
            bytes_written: dl.bytes_written,
            md5_hex: dl.md5_hex,
            sha256_hex: dl.sha256_hex,
            residency: next_residency,
            resumed_from_offset: dl.resumed_from_offset,
            restarted_due_to_version_change: dl.restarted_due_to_version_change,
            already_hydrated: false,
        })
    }

    /// Pins a file offline (`PinnedOffline`), hydrating it first if currently a `CloudStub`.
    /// Pinned files are strictly exempt from LRU cache eviction.
    pub fn pin_offline(&mut self, id_or_path: &str) -> Result<HydrationReport, GDriveError> {
        let mut report = self.hydrate(id_or_path, None)?;
        let now = current_wall_ns();
        self.db.update_item_residency(
            &report.file_id,
            FileResidency::PinnedOffline,
            report.bytes_written,
            now,
            false,
        )?;
        report.residency = FileResidency::PinnedOffline;
        self.db.append_audit_event(
            "stream_file_pinned",
            Some(&report.file_id),
            Some(&report.local_rel_path),
            "pinned file offline (protected from LRU cache eviction)",
        )?;
        Ok(report)
    }

    /// Unpins an offline-pinned file back to `Cached` so it may participate in future LRU eviction.
    pub fn unpin_offline(&mut self, id_or_path: &str) -> Result<bool, GDriveError> {
        let Some(item) = self.db.resolve_item_by_id_or_path(id_or_path)? else {
            return Err(GDriveError::NotFound(id_or_path.to_string()));
        };
        if item.residency != FileResidency::PinnedOffline {
            return Ok(false);
        }
        let now = current_wall_ns();
        self.db.update_item_residency(
            &item.file_id,
            FileResidency::Cached,
            item.cached_bytes,
            now,
            item.locally_dirty,
        )?;
        Ok(true)
    }

    /// Evicts oldest-accessed clean `Cached` files back to `CloudStub` placeholders until resident
    /// cache usage is at or below `limit_bytes`.
    ///
    /// **Zero-data-loss guarantee:**
    /// - `PinnedOffline` files are NEVER evicted.
    /// - `locally_dirty` files AND any cached file whose on-disk MD5 differs from SQLite baseline
    ///   (un-synced local edit!) are marked dirty and NEVER evicted.
    pub fn evict_cache(&mut self, limit_bytes: u64) -> Result<CacheEvictionReport, GDriveError> {
        let mut items = self.db.list_items()?;

        // Live on-disk dirty check before computing the eviction plan!
        for item in &mut items {
            if item.trashed
                || item.residency == FileResidency::CloudStub
                || item.mime_type == MIME_FOLDER
                || item.mime_type == MIME_SHORTCUT
                || WorkspaceKind::from_mime(&item.mime_type).is_some()
            {
                continue;
            }
            if let Some(ref rel) = item.local_rel_path {
                if let Ok(full_path) = confine_relative_path(&self.local_root, rel) {
                    if full_path.is_file() {
                        if let Ok((disk_size, disk_md5)) = hash_file_streaming(&full_path) {
                            item.cached_bytes = disk_size;
                            if let Some(ref expected_md5) = item.md5_checksum {
                                if !expected_md5.eq_ignore_ascii_case(&disk_md5) {
                                    item.locally_dirty = true;
                                    self.db.set_item_locally_dirty(&item.file_id, true)?;
                                }
                            }
                        }
                    }
                }
            }
        }

        let report = plan_lru_eviction(&items, limit_bytes);
        let items_by_id: BTreeMap<String, DbItemRecord> =
            items.into_iter().map(|r| (r.file_id.clone(), r)).collect();

        for file_id in &report.evicted_file_ids {
            if let Some(item) = items_by_id.get(file_id) {
                if let Some(ref rel) = item.local_rel_path {
                    let dest = confine_relative_path(&self.local_root, rel)?;
                    let stub_json = render_cloud_stub(&item.to_drive_file())?;
                    write_bytes_atomically(&dest, stub_json.as_bytes())?;
                    self.db.update_item_residency(
                        file_id,
                        FileResidency::CloudStub,
                        0,
                        item.last_accessed_ns,
                        false,
                    )?;
                    self.db.append_audit_event(
                        "stream_cache_evicted",
                        Some(file_id),
                        Some(rel),
                        &format!(
                            "dehydrated clean cached file ({} bytes freed) under budget {}",
                            item.cached_bytes.max(item.size),
                            limit_bytes
                        ),
                    )?;
                }
            }
        }

        Ok(report)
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
        let audit_start_count = self.db.list_audit_events()?.len();
        let prev_cached_quota = self.db.get_cached_storage_quota()?;
        let mut quota_paused_uploads = 0usize;
        let mut quota_paused_drives_set: BTreeSet<String> = BTreeSet::new();
        let mut quota_resumed_drives_set: BTreeSet<String> = BTreeSet::new();

        // 0. Check Drive API v3 `about` storageQuota (gracefully ignored if endpoint unsupported).
        let mut latest_storage_quota: Option<StorageQuota> = match self.http.get_about() {
            Ok(about) => {
                let q = about.storage_quota;
                self.db.set_cached_storage_quota(&q)?;
                let quota_freed = match &prev_cached_quota {
                    Some(prev) => {
                        q.usage < prev.usage
                            || q.limit.is_none()
                            || matches!((q.limit, prev.limit), (Some(cur), Some(old)) if cur > old)
                    }
                    None => !q.is_exhausted(),
                };
                if quota_freed && self.db.clear_drive_quota_paused(None)? {
                    quota_resumed_drives_set.insert(MY_DRIVE_TOKEN_KEY.to_string());
                    self.db.append_audit_event(
                        "quota_uploads_resumed",
                        None,
                        None,
                        &format!(
                            "storageQuota freed (usage={}, limit={:?}); resumed My Drive uploads",
                            q.usage, q.limit
                        ),
                    )?;
                }
                Some(q)
            }
            Err(_) => prev_cached_quota,
        };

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
        let mut full_resync_triggered = false;
        let mut resync_reason: Option<String> = None;
        let mut drives_with_remote_deletions: BTreeSet<Option<String>> = BTreeSet::new();

        if let Some(existing_token) = self.db.get_page_token(None)? {
            // Incremental sync: start from persisted baseline and replay changes.list pages.
            for item in &baseline_items {
                remote_files_map.insert(item.file_id.clone(), item.to_drive_file());
            }

            let mut expired_info: Option<(Option<String>, u16, String)> = None;

            match self.http.list_all_changes(&existing_token, None, Some(100)) {
                Ok(fetched) => {
                    pages_fetched += fetched.pages_fetched;
                    collect_deleted_drives(&fetched.changes, &mut drives_with_remote_deletions);
                    apply_changes_to_map(&mut remote_files_map, &fetched.changes);
                    next_tokens
                        .insert(MY_DRIVE_TOKEN_KEY.to_string(), fetched.new_start_page_token);
                }
                Err(GDriveError::PageTokenExpired {
                    drive_id,
                    status,
                    message,
                }) => {
                    expired_info = Some((drive_id, status, message));
                }
                Err(e) => return Err(e),
            }

            if expired_info.is_none() {
                // Advance per-Shared-Drive startPageTokens as well.
                for sd in &shared_drives {
                    let key = drive_token_key(Some(&sd.id)).to_string();
                    if let Some(sd_tok) = next_tokens.get(&key).cloned() {
                        match self.http.list_all_changes(&sd_tok, Some(&sd.id), Some(100)) {
                            Ok(sd_fetched) => {
                                pages_fetched += sd_fetched.pages_fetched;
                                collect_deleted_drives(
                                    &sd_fetched.changes,
                                    &mut drives_with_remote_deletions,
                                );
                                apply_changes_to_map(&mut remote_files_map, &sd_fetched.changes);
                                next_tokens.insert(key, sd_fetched.new_start_page_token);
                            }
                            Err(GDriveError::PageTokenExpired {
                                drive_id,
                                status,
                                message,
                            }) => {
                                expired_info = Some((drive_id, status, message));
                                break;
                            }
                            Err(e) => return Err(e),
                        }
                    } else {
                        let sd_start = self.http.get_start_page_token(Some(&sd.id))?;
                        next_tokens.insert(key, sd_start);
                    }
                }
            }

            // Expired/invalid pageToken (`410 Gone` / `400 invalidPageToken`): full resync recovery
            // while preserving the existing SQLite WAL baseline so dirty local edits are protected!
            if let Some((expired_drive, status, message)) = expired_info {
                full_resync_triggered = true;
                let reason_text = format!(
                    "pageToken expired (status={status}, drive={expired_drive:?}): {message}"
                );
                resync_reason = Some(reason_text.clone());
                self.db.append_audit_event(
                    "page_token_expired_resync",
                    None,
                    None,
                    &reason_text,
                )?;

                let full = self.full_enumerate_remote(&shared_drives)?;
                remote_files_map = full.files;
                next_tokens = full.tokens;
                pages_fetched += full.pages_fetched;
            }
        } else {
            // Bootstrap sync: capture startPageToken(s) first, list all files, then drain any delta.
            let full = self.full_enumerate_remote(&shared_drives)?;
            remote_files_map = full.files;
            next_tokens = full.tokens;
            pages_fetched += full.pages_fetched;
        }

        // If remote deletions/trashes occurred on a quota-paused drive, clear its pause to retry.
        for freed_drive in drives_with_remote_deletions {
            if self.db.clear_drive_quota_paused(freed_drive.as_deref())? {
                let key = drive_token_key(freed_drive.as_deref()).to_string();
                quota_resumed_drives_set.insert(key.clone());
                self.db.append_audit_event(
                    "quota_uploads_resumed",
                    None,
                    None,
                    &format!("remote deletion freed space on drive {key}; resumed pending uploads"),
                )?;
            }
        }

        // 2. Safely scan real local disk against persisted baseline metadata (no symlink escape, no FIFO hang).
        let local_scan = self.scan_local_disk(&baseline_items, &shared_drives)?;
        let local_files = local_scan.files;
        let local_id_to_rel = local_scan.id_to_rel;
        let skipped_special_entries = local_scan.skipped_special;
        let ignored_local_paths = local_scan.ignored_paths;
        for skipped in &skipped_special_entries {
            self.db.append_audit_event(
                "skipped_special_entry",
                None,
                Some(skipped),
                "safely skipped non-regular filesystem entry (symlink, FIFO, socket, or device)",
            )?;
        }
        for ignored in &ignored_local_paths {
            self.db.append_audit_event(
                "gdriveignore_skipped",
                None,
                Some(ignored),
                "skipped local path matching .gdriveignore rule or max-size policy",
            )?;
        }

        // 3. Plan deterministic three-way sync actions (with Shared Drive capability & 403 suppression enforcement).
        let mut acl_tracker = self.db.load_acl_suppression_tracker()?;
        for file in remote_files_map.values_mut() {
            if let Some(down) = acl_tracker.downgraded_capabilities(&file.id) {
                if let Some(explicit) = file.capabilities {
                    // If server explicitly delivered upgraded capabilities, clear lifted suppressions;
                    // otherwise keep narrowed capabilities to guarantee zero infinite 403 retry loops.
                    let lifted = acl_tracker.reconcile_with_fresh_capabilities(&file.id, explicit);
                    if !lifted {
                        file.capabilities = Some(intersect_capabilities(explicit, down));
                    }
                } else {
                    file.capabilities = Some(down);
                }
            }
        }
        let mut acl_guard = SharedDriveAclGuard::new(&shared_drives, acl_tracker);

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
        let mut permission_denied_actions = acl_guard.evaluate_snapshot(&snapshot)?;
        let sync_actor = self
            .db
            .get_account_id()
            .ok()
            .flatten()
            .unwrap_or_else(|| "local-sync".to_string());
        let plan = plan_sync_v3(&snapshot)?;
        if let Some(ref breaker) = plan.mass_delete_breaker {
            if breaker.tripped {
                let breaker_msg = format!(
                    "halted sync: {}/{} deletions ({} bps; local={}, remote={}) exceeded max_delete_percent={}%",
                    breaker.total_delete_count,
                    breaker.baseline_active_count,
                    breaker.delete_percent_x100,
                    breaker.trash_local_count,
                    breaker.trash_remote_count,
                    breaker.max_delete_percent
                );
                self.db.append_audit_event(
                    "mass_delete_circuit_breaker_tripped",
                    None,
                    None,
                    &breaker_msg,
                )?;
                self.db.record_compliance_event(
                    &sync_actor,
                    AuditAction::MassDeleteTripped,
                    "*",
                    "",
                    &breaker_msg,
                )?;
                return Err(GDriveError::MassDeleteCircuitBreaker {
                    max_delete_percent: breaker.max_delete_percent,
                    baseline_active: breaker.baseline_active_count,
                    trash_local_count: breaker.trash_local_count,
                    trash_remote_count: breaker.trash_remote_count,
                    total_deletes: breaker.total_delete_count,
                    delete_percent_x100: breaker.delete_percent_x100,
                });
            }
            if breaker.allowed_override {
                self.db.append_audit_event(
                    "mass_delete_override_confirmed",
                    None,
                    None,
                    &format!(
                        "proceeding with {}/{} deletions ({} bps) under explicit --allow-mass-delete override (limit={}%)",
                        breaker.total_delete_count,
                        breaker.baseline_active_count,
                        breaker.delete_percent_x100,
                        breaker.max_delete_percent
                    ),
                )?;
            }
        }
        let actions_planned = plan.actions.len();

        let baseline_by_id: BTreeMap<String, DbItemRecord> = baseline_items
            .into_iter()
            .map(|r| (r.file_id.clone(), r))
            .collect();

        let mut actions_executed = 0usize;
        let mut downloads = 0usize;
        let mut uploads = 0usize;
        let mut bytes_uploaded_round = 0u64;
        let mut bytes_downloaded_round = 0u64;
        let mut sync_errors_round: BTreeMap<String, u64> = BTreeMap::new();
        let mut conflicts_preserved = 0usize;
        let mut conflicts_auto_merged = 0usize;
        let mut auto_merged_ids: BTreeSet<String> = BTreeSet::new();
        let mut readonly_violations = 0usize;
        let mut disk_path_by_id: BTreeMap<String, PathBuf> = BTreeMap::new();
        let mut next_residency_map: BTreeMap<String, (FileResidency, u64, i64, bool)> =
            BTreeMap::new();
        let planned_write_paths: BTreeSet<String> = plan
            .actions
            .iter()
            .filter_map(|a| match a {
                SyncAction::Download {
                    local_path,
                    mime_type,
                    ..
                } if mime_type != MIME_FOLDER => Some(local_path.clone()),
                SyncAction::UpdateLocal { local_path, .. }
                | SyncAction::RenameLocal { local_path, .. }
                | SyncAction::MoveLocal { local_path, .. }
                | SyncAction::ResolveShortcut { local_path, .. } => Some(local_path.clone()),
                _ => None,
            })
            .collect();
        for (fid, rec) in &baseline_by_id {
            next_residency_map.insert(
                fid.clone(),
                (
                    rec.residency,
                    rec.cached_bytes,
                    rec.last_accessed_ns,
                    rec.locally_dirty,
                ),
            );
        }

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
                    .unwrap_or_else(|| sanitize_filename(original_name));
                let src_disk = confine_relative_path(&self.local_root, &src_rel)?;

                if src_disk.is_file() {
                    let is_readonly_reason = matches!(
                        reason,
                        ConflictReason::ReadOnlyLocalEdit
                            | ConflictReason::ReadOnlyLocalCreate
                            | ConflictReason::ReadOnlyLocalRename
                            | ConflictReason::ReadOnlyLocalMove
                            | ConflictReason::ReadOnlyLocalTrash
                    );

                    let bytes = fs::read(&src_disk)?;

                    // Attempt 3-way semantic structured conflict auto-merge (JSON/CSV/Markdown)
                    // on concurrent EditEdit conflicts when enabled.
                    if self.config.semantic_auto_merge && *reason == ConflictReason::EditEdit {
                        if let Some(merged_uploaded) = self.try_semantic_auto_merge(
                            file_id,
                            original_name,
                            &src_rel,
                            &src_disk,
                            &bytes,
                            baseline_by_id.get(file_id),
                            remote_files_map.get(file_id),
                        )? {
                            let merged_sz = merged_uploaded.size;
                            let merged_hash = merged_uploaded
                                .sha256_checksum
                                .clone()
                                .or_else(|| merged_uploaded.md5_checksum.clone())
                                .unwrap_or_default();
                            self.db.record_compliance_event(
                                &sync_actor,
                                AuditAction::SemanticMerge,
                                &src_rel,
                                &merged_hash,
                                &format!(
                                    "3-way semantic auto-merge uploaded for file_id={file_id}"
                                ),
                            )?;
                            disk_path_by_id.insert(file_id.clone(), src_disk.clone());
                            remote_files_map.insert(merged_uploaded.id.clone(), merged_uploaded);
                            let keep_residency = baseline_by_id
                                .get(file_id)
                                .map(|b| {
                                    if b.residency == FileResidency::PinnedOffline {
                                        FileResidency::PinnedOffline
                                    } else {
                                        FileResidency::Cached
                                    }
                                })
                                .unwrap_or(FileResidency::Cached);
                            next_residency_map.insert(
                                file_id.clone(),
                                (keep_residency, merged_sz, current_wall_ns(), false),
                            );
                            auto_merged_ids.insert(file_id.clone());
                            conflicts_auto_merged += 1;
                            bytes_uploaded_round = bytes_uploaded_round.saturating_add(merged_sz);
                            uploads += 1;
                            actions_executed += 1;
                            continue;
                        }
                    }

                    if is_readonly_reason {
                        // Preserve user's edit safely inside `.gdrive-local-copies/` without ever
                        // attempting an unauthorized upload into a read-only Shared Drive!
                        let copy_rel = preserve_in_local_copies_dir(
                            &self.local_root,
                            &src_rel,
                            conflict_copy_name,
                            &bytes,
                        )?;
                        if *reason == ConflictReason::ReadOnlyLocalCreate {
                            // Remove the un-uploadable file from the read-only Shared Drive dir
                            // now that its exact bytes are safely preserved in `.gdrive-local-copies/`.
                            let _ = fs::remove_file(&src_disk);
                        }
                        self.db.upsert_conflict(&ConflictRecord {
                            conflict_id: format!("conflict:{file_id}"),
                            file_id: file_id.clone(),
                            conflict_copy_file_id: None,
                            original_name: original_name.clone(),
                            local_rel_path: src_rel.clone(),
                            conflict_copy_rel_path: copy_rel.clone(),
                            reason: format!("{reason:?}"),
                            local_md5: Some(md5_hex(&bytes)),
                            remote_md5: remote_files_map
                                .get(file_id)
                                .and_then(|f| f.md5_checksum.clone()),
                            detected_at_ns: current_wall_ns(),
                            resolved: false,
                            resolution_strategy: None,
                            resolved_at_ns: None,
                        })?;
                        self.db.append_audit_event(
                            "readonly_local_copy_preserved",
                            Some(file_id),
                            Some(&copy_rel),
                            &format!(
                                "preserved user edit for {original_name:?} locally at {copy_rel} (reason={reason:?})"
                            ),
                        )?;
                        self.db.record_compliance_event(
                            &sync_actor,
                            AuditAction::AclDenied,
                            &src_rel,
                            &sha256_hex(&bytes),
                            &format!("read-only edit preserved at {copy_rel} (reason={reason:?})"),
                        )?;
                    } else {
                        let conflict_rel = sibling_rel_path(&src_rel, conflict_copy_name);
                        let conflict_disk = confine_relative_path(&self.local_root, &conflict_rel)?;
                        write_bytes_atomically(&conflict_disk, &bytes)?;

                        let base_meta = baseline_by_id.get(file_id);
                        let target_drive_id = base_meta.and_then(|b| b.drive_id.clone());
                        let init_req = UploadInitRequest {
                            file_id: None,
                            name: conflict_copy_name.clone(),
                            mime_type: base_meta
                                .map(|b| b.mime_type.clone())
                                .unwrap_or_else(|| MIME_OCTET_STREAM.to_string()),
                            parent_id: base_meta.and_then(|b| b.parent_id.clone()),
                            drive_id: target_drive_id.clone(),
                            total_size: bytes.len() as u64,
                            convert: false,
                        };
                        let mut tracked_copy_id: Option<String> = None;
                        let mut tracked_copy_rel = conflict_rel.clone();
                        match self.http.upload_file_resumable(
                            &mut self.db,
                            &init_req,
                            &conflict_disk,
                            None,
                        ) {
                            Ok(uploaded) => {
                                bytes_uploaded_round =
                                    bytes_uploaded_round.saturating_add(uploaded.size);
                                tracked_copy_id = Some(uploaded.id.clone());
                                disk_path_by_id.insert(uploaded.id.clone(), conflict_disk.clone());
                                remote_files_map.insert(uploaded.id.clone(), uploaded);
                                uploads += 1;
                            }
                            Err(err) if is_permission_denied_error(&err) => {
                                // Server denied uploading conflict copy (dynamic 403 downgrade):
                                // keep user's data safely inside `.gdrive-local-copies/` without failing!
                                let copy_rel = preserve_in_local_copies_dir(
                                    &self.local_root,
                                    &src_rel,
                                    conflict_copy_name,
                                    &bytes,
                                )?;
                                let _ = fs::remove_file(&conflict_disk);
                                tracked_copy_rel = copy_rel.clone();
                                readonly_violations += 1;
                                self.db.append_audit_event(
                                    "server_403_readonly_fallback",
                                    Some(file_id),
                                    Some(&copy_rel),
                                    &format!("server returned 403 uploading conflict copy; preserved at {copy_rel}: {err}"),
                                )?;
                            }
                            Err(GDriveError::QuotaExceeded {
                                reason: q_reason,
                                message: q_msg,
                                ..
                            }) => {
                                let dkey = drive_token_key(target_drive_id.as_deref()).to_string();
                                self.db.set_drive_quota_paused(
                                    target_drive_id.as_deref(),
                                    &q_reason,
                                    &q_msg,
                                )?;
                                quota_paused_uploads += 1;
                                quota_paused_drives_set.insert(dkey);
                                self.db.append_audit_event(
                                    "quota_exceeded_upload_paused",
                                    Some(file_id),
                                    Some(&tracked_copy_rel),
                                    &format!(
                                        "paused conflict copy upload due to {q_reason}; local copy preserved at {tracked_copy_rel}"
                                    ),
                                )?;
                            }
                            Err(err) => return Err(err),
                        }

                        self.db.upsert_conflict(&ConflictRecord {
                            conflict_id: format!("conflict:{file_id}"),
                            file_id: file_id.clone(),
                            conflict_copy_file_id: tracked_copy_id,
                            original_name: original_name.clone(),
                            local_rel_path: src_rel.clone(),
                            conflict_copy_rel_path: tracked_copy_rel.clone(),
                            reason: format!("{reason:?}"),
                            local_md5: Some(md5_hex(&bytes)),
                            remote_md5: remote_files_map
                                .get(file_id)
                                .and_then(|f| f.md5_checksum.clone()),
                            detected_at_ns: current_wall_ns(),
                            resolved: false,
                            resolution_strategy: None,
                            resolved_at_ns: None,
                        })?;
                        self.db.record_compliance_event(
                            &sync_actor,
                            AuditAction::ConflictCopy,
                            &tracked_copy_rel,
                            &sha256_hex(&bytes),
                            &format!(
                                "preserved conflict copy for file_id={file_id} (reason={reason:?})"
                            ),
                        )?;

                        // For RemoteTrashedVsLocalEdit, once local edits are safely preserved in
                        // the conflict copy & uploaded, move the trashed original path into local trash.
                        if *reason == ConflictReason::RemoteTrashedVsLocalEdit {
                            move_to_local_trash(&self.local_root, &src_rel)?;
                        }
                    }
                }
                conflicts_preserved += 1;
                actions_executed += 1;
            }
        }

        // 4a.5. Move remotely trashed files (`TrashLocal`) to `.gdrive-trash/` BEFORE any
        // `Download` / `RenameLocal` / `MoveLocal` writes a replacement file at the same path!
        for action in &plan.actions {
            if let SyncAction::TrashLocal {
                file_id,
                local_path,
                ..
            } = action
            {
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
                let trashed_hash = baseline_by_id
                    .get(file_id)
                    .and_then(|r| r.sha256_checksum.clone().or_else(|| r.md5_checksum.clone()))
                    .unwrap_or_default();
                self.db.record_compliance_event(
                    &sync_actor,
                    AuditAction::Trash,
                    rel,
                    &trashed_hash,
                    &format!("moved remotely trashed file_id={file_id} to local trash"),
                )?;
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
                let dest = confine_relative_path(&self.local_root, local_path)?;
                fs::create_dir_all(&dest)?;
                actions_executed += 1;
            }
        }

        // 4b.5. Execute remote deletions (`TrashRemote`) BEFORE uploads so freeing space
        // automatically unblocks pending uploads on a quota-exhausted drive in the same cycle!
        for action in &plan.actions {
            if let SyncAction::TrashRemote { file_id, .. } = action {
                let trashed_drive_id = remote_files_map
                    .get(file_id)
                    .and_then(|f| f.drive_id.clone())
                    .or_else(|| baseline_by_id.get(file_id).and_then(|b| b.drive_id.clone()));
                match self.http.patch_file_metadata(
                    file_id,
                    &FileMetadataPatch {
                        trashed: Some(true),
                        ..FileMetadataPatch::default()
                    },
                ) {
                    Ok(updated) => {
                        let d_opt = updated.drive_id.clone().or(trashed_drive_id);
                        let rel_label = baseline_by_id
                            .get(file_id)
                            .and_then(|r| r.local_rel_path.clone())
                            .unwrap_or_else(|| updated.name.clone());
                        let trashed_hash = updated
                            .sha256_checksum
                            .clone()
                            .or_else(|| updated.md5_checksum.clone())
                            .unwrap_or_default();
                        self.db.record_compliance_event(
                            &sync_actor,
                            AuditAction::Trash,
                            &rel_label,
                            &trashed_hash,
                            &format!("trashed remote file_id={file_id}"),
                        )?;
                        remote_files_map.insert(updated.id.clone(), updated);
                        if self.db.clear_drive_quota_paused(d_opt.as_deref())? {
                            let dkey = drive_token_key(d_opt.as_deref()).to_string();
                            quota_resumed_drives_set.insert(dkey.clone());
                            self.db.append_audit_event(
                                "quota_uploads_resumed",
                                Some(file_id),
                                None,
                                &format!(
                                    "trashed remote file {file_id} on drive {dkey}; resumed pending uploads"
                                ),
                            )?;
                        }
                    }
                    Err(err) if is_permission_denied_error(&err) => {
                        // Server refused trash (403): record in persistent ACL suppression tracker
                        // to prevent infinite 403 retry loops, and restore canonical remote file!
                        let rel_opt = baseline_by_id
                            .get(file_id)
                            .and_then(|r| r.local_rel_path.clone());
                        let fallback_file =
                            remote_files_map.get(file_id).cloned().unwrap_or_else(|| {
                                DriveFile::regular(file_id.clone(), file_id.clone(), "")
                            });
                        let act = acl_guard.handle_reactive_403(
                            &fallback_file,
                            rel_opt.as_deref().unwrap_or(file_id.as_str()),
                            SharedDriveOperation::Trash,
                            &err.to_string(),
                            current_epoch_secs(),
                        );
                        permission_denied_actions.push(act);
                        *sync_errors_round
                            .entry("permission_denied".to_string())
                            .or_insert(0) += 1;
                        if let Ok(mut fresh_meta) = self.http.get_file_metadata(file_id) {
                            if let Some(down) = acl_guard.tracker().downgraded_capabilities(file_id)
                            {
                                fresh_meta.capabilities = Some(match fresh_meta.capabilities {
                                    Some(c) => intersect_capabilities(c, down),
                                    None => down,
                                });
                            }
                            if let Some(ref rel) = rel_opt {
                                let dest = confine_relative_path(&self.local_root, rel)?;
                                let dl = self.http.download_file_to_path(
                                    file_id,
                                    &dest,
                                    fresh_meta.md5_checksum.as_deref(),
                                )?;
                                bytes_downloaded_round =
                                    bytes_downloaded_round.saturating_add(dl.bytes_written);
                                next_residency_map.insert(
                                    file_id.clone(),
                                    (
                                        FileResidency::Cached,
                                        dl.bytes_written,
                                        current_wall_ns(),
                                        false,
                                    ),
                                );
                                downloads += 1;
                            }
                            remote_files_map.insert(fresh_meta.id.clone(), fresh_meta);
                        }
                        readonly_violations += 1;
                        self.db.append_audit_event(
                            "server_403_readonly_fallback",
                            Some(file_id),
                            rel_opt.as_deref(),
                            &format!(
                                "server rejected trash with 403; suppressed retry loop and restored canonical file: {err}"
                            ),
                        )?;
                        self.db.record_compliance_event(
                            &sync_actor,
                            AuditAction::AclDenied,
                            rel_opt.as_deref().unwrap_or(file_id.as_str()),
                            "",
                            &format!("server rejected remote trash with 403 for file_id={file_id}"),
                        )?;
                    }
                    Err(err) => return Err(err),
                }
                actions_executed += 1;
            }
        }

        // 4b.6. Execute brand-new local `Upload`s BEFORE `Download`s so colliding sibling names
        // (two clients creating `Report.pdf` concurrently) never overwrite an unsynced local file!
        for action in &plan.actions {
            if let SyncAction::Upload {
                file_id,
                local_path,
                name,
                parent_id,
                drive_id,
                size,
                ..
            } = action
            {
                let src_rel = local_id_to_rel
                    .get(file_id)
                    .map(String::as_str)
                    .unwrap_or(local_path.as_str());
                let disk_path = confine_relative_path(&self.local_root, src_rel)?;
                let dkey = drive_token_key(drive_id.as_deref()).to_string();
                if self.db.is_drive_quota_paused(drive_id.as_deref())? {
                    quota_paused_uploads += 1;
                    quota_paused_drives_set.insert(dkey);
                    actions_executed += 1;
                    continue;
                }
                let init_req = UploadInitRequest {
                    file_id: None,
                    name: name.clone(),
                    mime_type: MIME_OCTET_STREAM.to_string(),
                    parent_id: parent_id.clone(),
                    drive_id: drive_id.clone(),
                    total_size: *size,
                    convert: false,
                };
                match self.http.upload_file_resumable(
                    &mut self.db,
                    &init_req,
                    &disk_path,
                    crash_after_upload_chunks,
                ) {
                    Ok(uploaded) => {
                        bytes_uploaded_round = bytes_uploaded_round.saturating_add(uploaded.size);
                        let up_hash = uploaded
                            .sha256_checksum
                            .clone()
                            .or_else(|| uploaded.md5_checksum.clone())
                            .unwrap_or_default();
                        self.db.record_compliance_event(
                            &sync_actor,
                            AuditAction::Upload,
                            src_rel,
                            &up_hash,
                            &format!("uploaded file_id={} ({} bytes)", uploaded.id, uploaded.size),
                        )?;
                        let tracked_path =
                            if planned_write_paths.contains(src_rel) && disk_path.exists() {
                                // Free `src_rel` cleanly for incoming remote download at the same name;
                                // Step 6 will rename this staged file to its canonical disambiguated path.
                                let staged = sibling_stage_path(&disk_path);
                                fs::rename(&disk_path, &staged)?;
                                staged
                            } else {
                                disk_path
                            };
                        disk_path_by_id.insert(uploaded.id.clone(), tracked_path);
                        remote_files_map.insert(uploaded.id.clone(), uploaded);
                        uploads += 1;
                    }
                    Err(GDriveError::QuotaExceeded {
                        reason, message, ..
                    }) => {
                        let local_key = disk_path.to_string_lossy().to_string();
                        if let Some(sess) = self.db.find_upload_session_by_local_path(&local_key)? {
                            let _ = self.db.delete_upload_session(&sess.session_uri);
                        }
                        self.db
                            .set_drive_quota_paused(drive_id.as_deref(), &reason, &message)?;
                        quota_paused_uploads += 1;
                        quota_paused_drives_set.insert(dkey.clone());
                        self.db.append_audit_event(
                            "quota_exceeded_upload_paused",
                            Some(file_id),
                            Some(src_rel),
                            &format!(
                                "paused upload on drive {dkey} ({reason}); local file preserved untouched at {src_rel}"
                            ),
                        )?;
                    }
                    Err(err) if is_permission_denied_error(&err) => {
                        // Server dynamically rejected creation with 403: quarantine locally
                        // with zero data loss and zero 403 retry loop!
                        let bytes = fs::read(&disk_path)?;
                        let copy_name = crate::sync::conflict_copy_name(name, file_id);
                        let copy_rel = preserve_in_local_copies_dir(
                            &self.local_root,
                            src_rel,
                            &copy_name,
                            &bytes,
                        )?;
                        let _ = fs::remove_file(&disk_path);
                        let pseudo = DriveFile {
                            drive_id: drive_id.clone(),
                            ..DriveFile::regular(file_id.clone(), name.clone(), "")
                        };
                        let mut act = acl_guard.handle_reactive_403(
                            &pseudo,
                            src_rel,
                            SharedDriveOperation::CreateChild,
                            &err.to_string(),
                            current_epoch_secs(),
                        );
                        act.preserved_local_copy_path = Some(copy_rel.clone());
                        permission_denied_actions.push(act);
                        *sync_errors_round
                            .entry("permission_denied".to_string())
                            .or_insert(0) += 1;
                        conflicts_preserved += 1;
                        readonly_violations += 1;
                        self.db.append_audit_event(
                            "server_403_readonly_fallback",
                            Some(file_id),
                            Some(&copy_rel),
                            &format!(
                                "server rejected upload with 403; preserved locally at {copy_rel}: {err}"
                            ),
                        )?;
                        self.db.record_compliance_event(
                            &sync_actor,
                            AuditAction::AclDenied,
                            src_rel,
                            &sha256_hex(&bytes),
                            &format!("server rejected upload with 403; preserved at {copy_rel}"),
                        )?;
                    }
                    Err(err) => return Err(err),
                }
                actions_executed += 1;
            }
        }

        // 4c. Third pass: all remaining actions (downloads, shortcuts, renames, moves, trash, updates, audits).
        for action in &plan.actions {
            match action {
                SyncAction::PreserveConflictCopy { .. } => {
                    // Already executed in pass 4a.
                }
                SyncAction::Download { mime_type, .. } if mime_type == MIME_FOLDER => {
                    // Already executed in pass 4b.
                }
                SyncAction::AuditReadOnly {
                    file_id,
                    local_path,
                    attempted_operation,
                    required_capability,
                    preserved_copy_name,
                    detail,
                } => {
                    let msg = format!(
                        "op={attempted_operation} required={required_capability} copy={preserved_copy_name:?}: {detail}"
                    );
                    self.db.append_audit_event(
                        "read_only_enforced",
                        Some(file_id),
                        Some(local_path),
                        &msg,
                    )?;
                    self.db.record_compliance_event(
                        &sync_actor,
                        AuditAction::AclDenied,
                        local_path,
                        "",
                        &msg,
                    )?;
                    readonly_violations += 1;
                    actions_executed += 1;
                }
                SyncAction::Download {
                    file_id,
                    local_path,
                    mime_type,
                    workspace,
                    ..
                } => {
                    let dest = confine_relative_path(&self.local_root, local_path)?;
                    if let Some(ws) = workspace {
                        let dl = self.http.export_workspace_file_to_path(
                            file_id,
                            mime_type,
                            ws.export_mime_type.as_deref(),
                            &dest,
                        )?;
                        bytes_downloaded_round =
                            bytes_downloaded_round.saturating_add(dl.bytes_written);
                        next_residency_map.insert(
                            file_id.clone(),
                            (
                                FileResidency::Cached,
                                dl.bytes_written,
                                current_wall_ns(),
                                false,
                            ),
                        );
                    } else if self.config.sync_mode == SyncMode::StreamFiles {
                        let existing_pinned = baseline_by_id
                            .get(file_id)
                            .is_some_and(|b| b.residency == FileResidency::PinnedOffline);
                        if existing_pinned {
                            let expected_md5 = remote_files_map
                                .get(file_id)
                                .and_then(|f| f.md5_checksum.as_deref());
                            let dl =
                                self.http
                                    .download_file_to_path(file_id, &dest, expected_md5)?;
                            bytes_downloaded_round =
                                bytes_downloaded_round.saturating_add(dl.bytes_written);
                            next_residency_map.insert(
                                file_id.clone(),
                                (
                                    FileResidency::PinnedOffline,
                                    dl.bytes_written,
                                    current_wall_ns(),
                                    false,
                                ),
                            );
                        } else if let Some(rf) = remote_files_map.get(file_id) {
                            let stub_json = render_cloud_stub(rf)?;
                            write_bytes_atomically(&dest, stub_json.as_bytes())?;
                            next_residency_map.insert(
                                file_id.clone(),
                                (FileResidency::CloudStub, 0, current_wall_ns(), false),
                            );
                        }
                    } else {
                        let expected_md5 = remote_files_map
                            .get(file_id)
                            .and_then(|f| f.md5_checksum.as_deref());
                        let dl = self
                            .http
                            .download_file_to_path(file_id, &dest, expected_md5)?;
                        bytes_downloaded_round =
                            bytes_downloaded_round.saturating_add(dl.bytes_written);
                        next_residency_map.insert(
                            file_id.clone(),
                            (
                                FileResidency::Cached,
                                dl.bytes_written,
                                current_wall_ns(),
                                false,
                            ),
                        );
                    }
                    disk_path_by_id.insert(file_id.clone(), dest);
                    let dl_hash = remote_files_map
                        .get(file_id)
                        .and_then(|f| f.sha256_checksum.clone().or_else(|| f.md5_checksum.clone()))
                        .unwrap_or_default();
                    self.db.record_compliance_event(
                        &sync_actor,
                        AuditAction::Download,
                        local_path,
                        &dl_hash,
                        &format!("downloaded file_id={file_id}"),
                    )?;
                    downloads += 1;
                    actions_executed += 1;
                }
                SyncAction::UpdateLocal {
                    file_id,
                    local_path,
                    workspace,
                    ..
                } => {
                    if auto_merged_ids.contains(file_id) {
                        // Already cleanly auto-merged & uploaded in pass 4a; skip remote overwrite!
                        actions_executed += 1;
                        continue;
                    }
                    let dest = confine_relative_path(&self.local_root, local_path)?;
                    let mime_type = remote_files_map
                        .get(file_id)
                        .map(|f| f.mime_type.as_str())
                        .unwrap_or(MIME_OCTET_STREAM);
                    if mime_type == MIME_FOLDER {
                        fs::create_dir_all(&dest)?;
                    } else if let Some(ws) = workspace {
                        let dl = self.http.export_workspace_file_to_path(
                            file_id,
                            mime_type,
                            ws.export_mime_type.as_deref(),
                            &dest,
                        )?;
                        bytes_downloaded_round =
                            bytes_downloaded_round.saturating_add(dl.bytes_written);
                        next_residency_map.insert(
                            file_id.clone(),
                            (
                                FileResidency::Cached,
                                dl.bytes_written,
                                current_wall_ns(),
                                false,
                            ),
                        );
                        downloads += 1;
                    } else if self.config.sync_mode == SyncMode::StreamFiles
                        && baseline_by_id
                            .get(file_id)
                            .is_some_and(|b| b.residency == FileResidency::CloudStub)
                    {
                        if let Some(rf) = remote_files_map.get(file_id) {
                            let stub_json = render_cloud_stub(rf)?;
                            write_bytes_atomically(&dest, stub_json.as_bytes())?;
                            next_residency_map.insert(
                                file_id.clone(),
                                (FileResidency::CloudStub, 0, current_wall_ns(), false),
                            );
                        }
                        downloads += 1;
                    } else {
                        let expected_md5 = remote_files_map
                            .get(file_id)
                            .and_then(|f| f.md5_checksum.as_deref());
                        let dl = self
                            .http
                            .download_file_to_path(file_id, &dest, expected_md5)?;
                        bytes_downloaded_round =
                            bytes_downloaded_round.saturating_add(dl.bytes_written);
                        let keep_residency = baseline_by_id
                            .get(file_id)
                            .map(|b| {
                                if b.residency == FileResidency::PinnedOffline {
                                    FileResidency::PinnedOffline
                                } else {
                                    FileResidency::Cached
                                }
                            })
                            .unwrap_or(FileResidency::Cached);
                        next_residency_map.insert(
                            file_id.clone(),
                            (keep_residency, dl.bytes_written, current_wall_ns(), false),
                        );
                        downloads += 1;
                    }
                    if mime_type != MIME_FOLDER {
                        let dl_hash = remote_files_map
                            .get(file_id)
                            .and_then(|f| {
                                f.sha256_checksum.clone().or_else(|| f.md5_checksum.clone())
                            })
                            .unwrap_or_default();
                        self.db.record_compliance_event(
                            &sync_actor,
                            AuditAction::Download,
                            local_path,
                            &dl_hash,
                            &format!("updated local file_id={file_id}"),
                        )?;
                    }
                    actions_executed += 1;
                }
                SyncAction::ResolveShortcut {
                    file_id,
                    local_path,
                    resolution,
                } => {
                    let dest = confine_relative_path(&self.local_root, local_path)?;
                    let payload = serde_json::to_vec_pretty(resolution)?;
                    write_bytes_atomically(&dest, &payload)?;
                    disk_path_by_id.insert(file_id.clone(), dest);
                    let dl_hash = remote_files_map
                        .get(file_id)
                        .and_then(|f| f.sha256_checksum.clone().or_else(|| f.md5_checksum.clone()))
                        .unwrap_or_default();
                    self.db.record_compliance_event(
                        &sync_actor,
                        AuditAction::Download,
                        local_path,
                        &dl_hash,
                        &format!("downloaded file_id={file_id}"),
                    )?;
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
                        let src = confine_relative_path(&self.local_root, old_rel)?;
                        let dst = confine_relative_path(&self.local_root, local_path)?;
                        if src.exists() && src != dst {
                            if let Some(parent) = dst.parent() {
                                fs::create_dir_all(parent)?;
                            }
                            fs::rename(&src, &dst)?;
                        }
                        disk_path_by_id.insert(file_id.clone(), dst);
                    }
                    actions_executed += 1;
                }
                SyncAction::TrashLocal { .. } => {
                    // Already executed in pass 4a.5 before downloads/renames to prevent clobbering replacements.
                }
                SyncAction::Upload { .. } => {
                    // Already executed in pass 4b.6 before downloads to prevent duplicate-name clobbering.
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
                    let disk_path = confine_relative_path(&self.local_root, src_rel)?;
                    let remote_meta = remote_files_map.get(file_id).cloned();
                    let target_drive_id = remote_meta.as_ref().and_then(|f| f.drive_id.clone());
                    let dkey = drive_token_key(target_drive_id.as_deref()).to_string();
                    if self.db.is_drive_quota_paused(target_drive_id.as_deref())? {
                        quota_paused_uploads += 1;
                        quota_paused_drives_set.insert(dkey);
                        if let Some(entry) = next_residency_map.get_mut(file_id) {
                            entry.3 = true;
                        }
                        actions_executed += 1;
                        continue;
                    }
                    let init_req = UploadInitRequest {
                        file_id: Some(file_id.clone()),
                        name: remote_meta
                            .as_ref()
                            .map(|f| f.name.clone())
                            .unwrap_or_else(|| file_id.clone()),
                        mime_type: remote_meta
                            .as_ref()
                            .map(|f| f.mime_type.clone())
                            .unwrap_or_else(|| MIME_OCTET_STREAM.to_string()),
                        parent_id: remote_meta
                            .as_ref()
                            .and_then(|f| f.primary_parent().map(str::to_string)),
                        drive_id: target_drive_id.clone(),
                        total_size: *size,
                        convert: false,
                    };
                    match self.http.upload_file_resumable(
                        &mut self.db,
                        &init_req,
                        &disk_path,
                        crash_after_upload_chunks,
                    ) {
                        Ok(updated) => {
                            bytes_uploaded_round =
                                bytes_uploaded_round.saturating_add(updated.size);
                            let upd_hash = updated
                                .sha256_checksum
                                .clone()
                                .or_else(|| updated.md5_checksum.clone())
                                .unwrap_or_default();
                            self.db.record_compliance_event(
                                &sync_actor,
                                AuditAction::Upload,
                                src_rel,
                                &upd_hash,
                                &format!(
                                    "updated remote file_id={} ({} bytes)",
                                    updated.id, updated.size
                                ),
                            )?;
                            if let Some(entry) = next_residency_map.get_mut(file_id) {
                                entry.3 = false;
                            }
                            remote_files_map.insert(updated.id.clone(), updated);
                            uploads += 1;
                        }
                        Err(GDriveError::QuotaExceeded {
                            reason, message, ..
                        }) => {
                            let local_key = disk_path.to_string_lossy().to_string();
                            if let Some(sess) =
                                self.db.find_upload_session_by_local_path(&local_key)?
                            {
                                let _ = self.db.delete_upload_session(&sess.session_uri);
                            }
                            self.db.set_drive_quota_paused(
                                target_drive_id.as_deref(),
                                &reason,
                                &message,
                            )?;
                            quota_paused_uploads += 1;
                            quota_paused_drives_set.insert(dkey.clone());
                            if let Some(entry) = next_residency_map.get_mut(file_id) {
                                entry.3 = true;
                            }
                            self.db.append_audit_event(
                                "quota_exceeded_upload_paused",
                                Some(file_id),
                                Some(src_rel),
                                &format!(
                                    "paused update on drive {dkey} ({reason}); local edits preserved untouched at {src_rel}"
                                ),
                            )?;
                        }
                        Err(err) if is_permission_denied_error(&err) => {
                            // Server dynamically revoked edit permission (403): preserve user edit
                            // safely in `.gdrive-local-copies/`, restore canonical remote file,
                            // record in ACL suppression tracker so future syncs NEVER loop on 403!
                            let bytes = fs::read(&disk_path)?;
                            let orig_name = remote_meta
                                .as_ref()
                                .map(|f| f.name.as_str())
                                .unwrap_or(file_id.as_str());
                            let copy_name = crate::sync::conflict_copy_name(orig_name, file_id);
                            let copy_rel = preserve_in_local_copies_dir(
                                &self.local_root,
                                src_rel,
                                &copy_name,
                                &bytes,
                            )?;
                            let fallback_file = remote_meta.clone().unwrap_or_else(|| {
                                DriveFile::regular(file_id.clone(), orig_name.to_string(), "")
                            });
                            let mut act = acl_guard.handle_reactive_403(
                                &fallback_file,
                                src_rel,
                                SharedDriveOperation::EditContent,
                                &err.to_string(),
                                current_epoch_secs(),
                            );
                            act.preserved_local_copy_path = Some(copy_rel.clone());
                            permission_denied_actions.push(act);
                            *sync_errors_round
                                .entry("permission_denied".to_string())
                                .or_insert(0) += 1;
                            if let Ok(mut fresh_meta) = self.http.get_file_metadata(file_id) {
                                if let Some(down) =
                                    acl_guard.tracker().downgraded_capabilities(file_id)
                                {
                                    fresh_meta.capabilities = Some(match fresh_meta.capabilities {
                                        Some(c) => intersect_capabilities(c, down),
                                        None => down,
                                    });
                                }
                                let expected = fresh_meta.md5_checksum.as_deref();
                                let dl = self
                                    .http
                                    .download_file_to_path(file_id, &disk_path, expected)?;
                                bytes_downloaded_round =
                                    bytes_downloaded_round.saturating_add(dl.bytes_written);
                                next_residency_map.insert(
                                    file_id.clone(),
                                    (
                                        FileResidency::Cached,
                                        dl.bytes_written,
                                        current_wall_ns(),
                                        false,
                                    ),
                                );
                                remote_files_map.insert(fresh_meta.id.clone(), fresh_meta);
                                downloads += 1;
                            }
                            conflicts_preserved += 1;
                            readonly_violations += 1;
                            self.db.append_audit_event(
                                "server_403_readonly_fallback",
                                Some(file_id),
                                Some(&copy_rel),
                                &format!("server rejected update with 403; preserved edit at {copy_rel} and restored canonical file: {err}"),
                            )?;
                            self.db.record_compliance_event(
                                &sync_actor,
                                AuditAction::AclDenied,
                                src_rel,
                                &sha256_hex(&bytes),
                                &format!(
                                    "server rejected update with 403; preserved edit at {copy_rel}"
                                ),
                            )?;
                        }
                        Err(err) => return Err(err),
                    }
                    actions_executed += 1;
                }
                SyncAction::RenameRemote {
                    file_id, to_name, ..
                } => {
                    match self.http.patch_file_metadata(
                        file_id,
                        &FileMetadataPatch {
                            name: Some(to_name.clone()),
                            ..FileMetadataPatch::default()
                        },
                    ) {
                        Ok(updated) => {
                            remote_files_map.insert(updated.id.clone(), updated);
                        }
                        Err(err) if is_permission_denied_error(&err) => {
                            let cur_rel = local_id_to_rel
                                .get(file_id)
                                .cloned()
                                .or_else(|| {
                                    baseline_by_id
                                        .get(file_id)
                                        .and_then(|r| r.local_rel_path.clone())
                                })
                                .unwrap_or_else(|| file_id.clone());
                            let fallback_file =
                                remote_files_map.get(file_id).cloned().unwrap_or_else(|| {
                                    DriveFile::regular(file_id.clone(), to_name.clone(), "")
                                });
                            let act = acl_guard.handle_reactive_403(
                                &fallback_file,
                                &cur_rel,
                                SharedDriveOperation::Rename,
                                &err.to_string(),
                                current_epoch_secs(),
                            );
                            permission_denied_actions.push(act);
                            *sync_errors_round
                                .entry("permission_denied".to_string())
                                .or_insert(0) += 1;
                            if let Ok(cur_disk) = confine_relative_path(&self.local_root, &cur_rel)
                            {
                                if cur_disk.exists() {
                                    disk_path_by_id.insert(file_id.clone(), cur_disk);
                                }
                            }
                            if let Ok(mut fresh_meta) = self.http.get_file_metadata(file_id) {
                                if let Some(down) =
                                    acl_guard.tracker().downgraded_capabilities(file_id)
                                {
                                    fresh_meta.capabilities = Some(match fresh_meta.capabilities {
                                        Some(c) => intersect_capabilities(c, down),
                                        None => down,
                                    });
                                }
                                remote_files_map.insert(fresh_meta.id.clone(), fresh_meta);
                            }
                            readonly_violations += 1;
                            self.db.append_audit_event(
                                "server_403_readonly_fallback",
                                Some(file_id),
                                Some(&cur_rel),
                                &format!("server rejected rename with 403: {err}"),
                            )?;
                        }
                        Err(err) => return Err(err),
                    }
                    actions_executed += 1;
                }
                SyncAction::MoveRemote {
                    file_id,
                    from_parent,
                    to_parent,
                    ..
                } => {
                    match self.http.patch_file_metadata(
                        file_id,
                        &FileMetadataPatch {
                            add_parents: to_parent.clone().into_iter().collect(),
                            remove_parents: from_parent.clone().into_iter().collect(),
                            ..FileMetadataPatch::default()
                        },
                    ) {
                        Ok(updated) => {
                            remote_files_map.insert(updated.id.clone(), updated);
                        }
                        Err(err) if is_permission_denied_error(&err) => {
                            let cur_rel = local_id_to_rel
                                .get(file_id)
                                .cloned()
                                .or_else(|| {
                                    baseline_by_id
                                        .get(file_id)
                                        .and_then(|r| r.local_rel_path.clone())
                                })
                                .unwrap_or_else(|| file_id.clone());
                            let fallback_file =
                                remote_files_map.get(file_id).cloned().unwrap_or_else(|| {
                                    DriveFile::regular(file_id.clone(), file_id.clone(), "")
                                });
                            let act = acl_guard.handle_reactive_403(
                                &fallback_file,
                                &cur_rel,
                                SharedDriveOperation::MoveWithinDrive,
                                &err.to_string(),
                                current_epoch_secs(),
                            );
                            permission_denied_actions.push(act);
                            *sync_errors_round
                                .entry("permission_denied".to_string())
                                .or_insert(0) += 1;
                            if let Ok(cur_disk) = confine_relative_path(&self.local_root, &cur_rel)
                            {
                                if cur_disk.exists() {
                                    disk_path_by_id.insert(file_id.clone(), cur_disk);
                                }
                            }
                            if let Ok(mut fresh_meta) = self.http.get_file_metadata(file_id) {
                                if let Some(down) =
                                    acl_guard.tracker().downgraded_capabilities(file_id)
                                {
                                    fresh_meta.capabilities = Some(match fresh_meta.capabilities {
                                        Some(c) => intersect_capabilities(c, down),
                                        None => down,
                                    });
                                }
                                remote_files_map.insert(fresh_meta.id.clone(), fresh_meta);
                            }
                            readonly_violations += 1;
                            self.db.append_audit_event(
                                "server_403_readonly_fallback",
                                Some(file_id),
                                Some(&cur_rel),
                                &format!("server rejected move with 403: {err}"),
                            )?;
                        }
                        Err(err) => return Err(err),
                    }
                    actions_executed += 1;
                }
                SyncAction::TrashRemote { .. } => {
                    // Already executed in pass 4b.5 before uploads so deletions free quota first.
                }
            }
        }

        // 5. Re-pull our own changes so page tokens reflect our committed uploads/patches.
        if let Some(tok) = next_tokens.get(MY_DRIVE_TOKEN_KEY).cloned() {
            if let Ok(delta) = self.http.list_all_changes(&tok, None, Some(100)) {
                pages_fetched += delta.pages_fetched;
                apply_changes_to_map(&mut remote_files_map, &delta.changes);
                next_tokens.insert(MY_DRIVE_TOKEN_KEY.to_string(), delta.new_start_page_token);
            }
        }
        for sd in &shared_drives {
            let key = drive_token_key(Some(&sd.id)).to_string();
            if let Some(sd_tok) = next_tokens.get(&key).cloned() {
                if let Ok(sd_delta) = self.http.list_all_changes(&sd_tok, Some(&sd.id), Some(100)) {
                    pages_fetched += sd_delta.pages_fetched;
                    apply_changes_to_map(&mut remote_files_map, &sd_delta.changes);
                    next_tokens.insert(key, sd_delta.new_start_page_token);
                }
            }
        }

        // 6. Re-materialize canonical tree and align any staged/disambiguated paths on disk
        // using a two-phase collision-free rename so swaps and duplicate creates never clobber!
        let final_files: Vec<DriveFile> = remote_files_map.values().cloned().collect();
        let final_tree: MaterializedTree = DriveTree::from_files(&final_files, &shared_drives)
            .materialize(&self.config.tree_config)?;

        let mut pending_renames: Vec<(PathBuf, PathBuf)> = Vec::new();
        for (file_id, current_path) in &disk_path_by_id {
            if let Some(entry) = final_tree.entries.get(file_id) {
                let target_path = confine_relative_path(&self.local_root, &entry.local_path)?;
                if current_path != &target_path && current_path.exists() {
                    pending_renames.push((current_path.clone(), target_path));
                }
            }
        }
        let mut staged_renames: Vec<(PathBuf, PathBuf)> = Vec::with_capacity(pending_renames.len());
        for (src, dst) in pending_renames {
            let tmp_stage = sibling_stage_path(&src);
            fs::rename(&src, &tmp_stage)?;
            staged_renames.push((tmp_stage, dst));
        }
        for (staged, dst) in staged_renames {
            if let Some(p) = dst.parent() {
                fs::create_dir_all(p)?;
            }
            fs::rename(&staged, &dst)?;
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
                .and_then(|rel| confine_relative_path(&self.local_root, rel).ok())
                .map(|p| read_mtime_ns(&p))
                .unwrap_or(0);
            let placeholder_mode = entry.and_then(|e| {
                e.workspace.as_ref().map(|ws| match &ws.export_mime_type {
                    Some(mime) => format!("export:{mime}"),
                    None => "stub".to_string(),
                })
            });
            let mut rec =
                DbItemRecord::from_drive_file(file, local_rel_path, mtime_ns, placeholder_mode);
            if let Some(&(residency, cached_bytes, last_accessed_ns, locally_dirty)) =
                next_residency_map.get(&file.id)
            {
                rec.residency = residency;
                rec.cached_bytes = cached_bytes;
                rec.last_accessed_ns = last_accessed_ns;
                rec.locally_dirty = locally_dirty;
            } else if !file.is_folder() && !file.is_shortcut() {
                rec.residency = FileResidency::Cached;
                rec.cached_bytes = file.size;
                rec.last_accessed_ns = mtime_ns;
            }
            records.push(rec);
        }

        self.db
            .commit_sync_state_tx(&records, &shared_drives, &next_tokens)?;
        self.db.save_acl_suppression_tracker(acl_guard.tracker())?;

        // Persist cumulative Prometheus sync telemetry counters atomically in SQLite WAL.
        if let Ok(mut telem) = self.db.load_sync_telemetry() {
            telem.bytes_uploaded_total = telem
                .bytes_uploaded_total
                .saturating_add(bytes_uploaded_round);
            telem.bytes_downloaded_total = telem
                .bytes_downloaded_total
                .saturating_add(bytes_downloaded_round);
            if conflicts_auto_merged > 0 {
                let merged_u64 = conflicts_auto_merged as u64;
                telem.conflicts_resolved_total =
                    telem.conflicts_resolved_total.saturating_add(merged_u64);
                let e = telem
                    .conflicts_resolved_by_strategy
                    .entry("semantic_auto_merge".to_string())
                    .or_insert(0);
                *e = e.saturating_add(merged_u64);
            }
            if !permission_denied_actions.is_empty() {
                telem.shared_drive_acl_denied_total = telem
                    .shared_drive_acl_denied_total
                    .saturating_add(permission_denied_actions.len() as u64);
            }
            for (kind, cnt) in &sync_errors_round {
                telem.sync_errors_total = telem.sync_errors_total.saturating_add(*cnt);
                let e = telem.sync_errors_by_kind.entry(kind.clone()).or_insert(0);
                *e = e.saturating_add(*cnt);
            }
            let _ = self.db.save_sync_telemetry(&telem);
        }

        // Refresh cached storageQuota after mutations (best-effort).
        if let Ok(about) = self.http.get_about() {
            let _ = self.db.set_cached_storage_quota(&about.storage_quota);
            latest_storage_quota = Some(about.storage_quota);
        }

        let all_audit = self.db.list_audit_events()?;
        let new_audit_events = all_audit.get(audit_start_count..).unwrap_or(&[]).to_vec();

        Ok(LiveSyncReport {
            actions_planned,
            actions_executed,
            downloads,
            uploads,
            conflicts_preserved,
            readonly_violations,
            full_resync_triggered,
            resync_reason,
            skipped_special_entries,
            audit_events: new_audit_events,
            pages_fetched,
            page_tokens: next_tokens,
            materialized_paths,
            actions: plan.actions,
            quota_paused_uploads,
            quota_paused_drives: quota_paused_drives_set.into_iter().collect(),
            quota_resumed_drives: quota_resumed_drives_set.into_iter().collect(),
            storage_quota: latest_storage_quota,
            conflicts_auto_merged,
            auto_merged_file_ids: auto_merged_ids.into_iter().collect(),
            ignored_local_paths,
            permission_denied_actions,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn try_semantic_auto_merge(
        &mut self,
        file_id: &str,
        original_name: &str,
        src_rel: &str,
        src_disk: &Path,
        local_bytes: &[u8],
        base_meta: Option<&DbItemRecord>,
        remote_meta: Option<&DriveFile>,
    ) -> Result<Option<DriveFile>, GDriveError> {
        let Some(base_rec) = base_meta else {
            return Ok(None);
        };
        let Some(remote_file) = remote_meta else {
            return Ok(None);
        };
        let mime_type = remote_file.mime_type.as_str();
        // Quick format applicability check before doing any network revision fetches.
        if self.semantic_merge_config.format == crate::conflict_merge::MergeFormat::Auto
            && crate::conflict_merge::MergeFormat::detect(original_name, mime_type).is_none()
        {
            return Ok(None);
        }

        // 1. Fetch common base revision from Drive v3 revisions API.
        let revisions = match self.http.list_revisions(file_id, Some(100)) {
            Ok(r) => r,
            Err(_) => return Ok(None),
        };
        if revisions.is_empty() {
            return Ok(None);
        }

        let base_rev = base_rec
            .md5_checksum
            .as_deref()
            .and_then(|exp_md5| {
                revisions.iter().rev().find(|rev| {
                    rev.md5_checksum
                        .as_deref()
                        .is_some_and(|m| m.eq_ignore_ascii_case(exp_md5))
                })
            })
            .or_else(|| {
                if revisions.len() >= 2 {
                    revisions.get(revisions.len().saturating_sub(2))
                } else {
                    revisions.first()
                }
            });
        let Some(base_rev) = base_rev else {
            return Ok(None);
        };

        let base_stage = sibling_stage_path(src_disk);
        let remote_stage = sibling_stage_path(src_disk);

        let base_bytes = match self.http.download_revision_to_path(
            file_id,
            &base_rev.id,
            &base_stage,
            base_rev.md5_checksum.as_deref(),
        ) {
            Ok(_) => {
                let b = fs::read(&base_stage);
                let _ = fs::remove_file(&base_stage);
                match b {
                    Ok(bytes) => bytes,
                    Err(_) => return Ok(None),
                }
            }
            Err(_) => {
                let _ = fs::remove_file(&base_stage);
                return Ok(None);
            }
        };

        // 2. Fetch remote head bytes into a temporary stage file.
        let remote_bytes = match self.http.download_file_to_path(
            file_id,
            &remote_stage,
            remote_file.md5_checksum.as_deref(),
        ) {
            Ok(_) => {
                let b = fs::read(&remote_stage);
                let _ = fs::remove_file(&remote_stage);
                match b {
                    Ok(bytes) => bytes,
                    Err(_) => return Ok(None),
                }
            }
            Err(_) => {
                let _ = fs::remove_file(&remote_stage);
                return Ok(None);
            }
        };

        // 3. Execute 3-way semantic structured auto-merge.
        let merge_res = semantic_merge_3way(
            original_name,
            mime_type,
            &base_bytes,
            local_bytes,
            &remote_bytes,
            &self.semantic_merge_config,
        );

        if merge_res.outcome != MergeOutcome::CleanMerge {
            self.db.append_audit_event(
                "semantic_conflict_fallback",
                Some(file_id),
                Some(src_rel),
                &format!(
                    "3-way {:?} merge had {:?} ({} conflict(s)); falling back to .conflict copy",
                    merge_res.format,
                    merge_res.outcome,
                    merge_res.conflicts.len()
                ),
            )?;
            return Ok(None);
        }

        let Some(merged_bytes) = merge_res.merged_bytes else {
            return Ok(None);
        };

        // 4. Write merged content atomically and upload back to Drive v3 so both sides converge.
        write_bytes_atomically(src_disk, &merged_bytes)?;
        let init_req = UploadInitRequest {
            file_id: Some(file_id.to_string()),
            name: remote_file.name.clone(),
            mime_type: remote_file.mime_type.clone(),
            parent_id: remote_file.primary_parent().map(str::to_string),
            drive_id: remote_file.drive_id.clone(),
            total_size: merged_bytes.len() as u64,
            convert: false,
        };
        let uploaded = self
            .http
            .upload_file_resumable(&mut self.db, &init_req, src_disk, None)?;

        self.db.append_audit_event(
            "semantic_conflict_auto_merged",
            Some(file_id),
            Some(src_rel),
            &format!(
                "cleanly auto-merged {:?} conflict (local_edits={}, remote_edits={}, merged_md5={:?})",
                merge_res.format,
                merge_res.changes_from_local,
                merge_res.changes_from_remote,
                merge_res.merged_md5
            ),
        )?;

        Ok(Some(uploaded))
    }

    fn full_enumerate_remote(
        &self,
        shared_drives: &[SharedDrive],
    ) -> Result<FullRemoteState, GDriveError> {
        let mut tokens = BTreeMap::new();
        let mut pages_fetched = 0usize;
        let head_token = self.http.get_start_page_token(None)?;
        for sd in shared_drives {
            let sd_tok = self.http.get_start_page_token(Some(&sd.id))?;
            tokens.insert(drive_token_key(Some(&sd.id)).to_string(), sd_tok);
        }

        let mut remote_files_map: BTreeMap<String, DriveFile> = BTreeMap::new();
        let all_files = self.http.list_all_files(Some(100))?;
        for file in all_files {
            remote_files_map.insert(file.id.clone(), file);
        }

        // Drain any concurrent delta changes since capturing `head_token`.
        let delta = self.http.list_all_changes(&head_token, None, Some(100))?;
        pages_fetched += delta.pages_fetched;
        apply_changes_to_map(&mut remote_files_map, &delta.changes);
        tokens.insert(MY_DRIVE_TOKEN_KEY.to_string(), delta.new_start_page_token);

        for sd in shared_drives {
            let key = drive_token_key(Some(&sd.id)).to_string();
            if let Some(sd_tok) = tokens.get(&key).cloned() {
                let sd_delta = self
                    .http
                    .list_all_changes(&sd_tok, Some(&sd.id), Some(100))?;
                pages_fetched += sd_delta.pages_fetched;
                apply_changes_to_map(&mut remote_files_map, &sd_delta.changes);
                tokens.insert(key, sd_delta.new_start_page_token);
            }
        }

        Ok(FullRemoteState {
            files: remote_files_map,
            tokens,
            pages_fetched,
        })
    }

    fn scan_local_disk(
        &self,
        baseline_items: &[DbItemRecord],
        shared_drives: &[SharedDrive],
    ) -> Result<LocalDiskScan, GDriveError> {
        let scanned = safe_walk_disk_entries(
            &self.local_root,
            self.db_file_name.as_deref(),
            &[TRASH_DIR_NAME, LOCAL_COPIES_DIR_NAME],
        )?;
        let disk_files = scanned.files;
        let disk_dirs = scanned.dirs;
        let skipped_special: Vec<String> = scanned.skipped_special.into_iter().collect();
        let unicode_guard = self.config.tree_config.unicode_normalization_guard;

        // Load `.gdriveignore` rules from disk + inline config + `max_file_size_bytes`.
        let mut ignore_matcher = IgnoreMatcher::load_from_root(&self.local_root)?;
        if let Some(ref inline_rules) = self.config.ignore_rules_text {
            ignore_matcher.add_rules_from_str("", inline_rules)?;
        }
        if let Some(max_sz) = self.config.max_file_size_bytes {
            ignore_matcher.set_max_size_bytes(Some(max_sz));
        }
        let mut ignored_paths_set: BTreeSet<String> = BTreeSet::new();

        // Canonical NFC lookup maps so macOS APFS/HFS+ NFD directory listings match NFC SQLite
        // baseline paths without triggering delete + re-upload or rename ping-pong loops.
        let mut disk_files_by_nfc: BTreeMap<String, &String> = BTreeMap::new();
        let mut disk_dirs_by_nfc: BTreeMap<String, &String> = BTreeMap::new();
        if unicode_guard {
            for rel in &disk_files {
                if !rel.is_ascii() {
                    disk_files_by_nfc.entry(to_nfc(rel)).or_insert(rel);
                }
            }
            for rel in &disk_dirs {
                if !rel.is_ascii() {
                    disk_dirs_by_nfc.entry(to_nfc(rel)).or_insert(rel);
                }
            }
        }

        let mut baseline_by_path: BTreeMap<String, &DbItemRecord> = BTreeMap::new();
        let mut folder_path_to_meta: BTreeMap<String, (Option<String>, Option<String>)> =
            BTreeMap::new();

        if !shared_drives.is_empty() {
            folder_path_to_meta.insert("My Drive".to_string(), (None, None));
            for sd in shared_drives {
                let sd_name = sanitize_filename(&sd.name);
                let sd_root = format!("Shared Drives/{sd_name}");
                folder_path_to_meta
                    .insert(sd_root.clone(), (Some(sd.id.clone()), Some(sd.id.clone())));
                if unicode_guard && !sd_root.is_ascii() {
                    folder_path_to_meta
                        .entry(to_nfc(&sd_root))
                        .or_insert((Some(sd.id.clone()), Some(sd.id.clone())));
                }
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
                        if unicode_guard && !rel.is_ascii() {
                            folder_path_to_meta
                                .entry(to_nfc(rel))
                                .or_insert((Some(item.file_id.clone()), item.drive_id.clone()));
                        }
                    }
                }
            }
        }

        let mut local_files = Vec::new();
        let mut local_id_to_rel = BTreeMap::new();
        let mut matched_disk_files: BTreeSet<String> = BTreeSet::new();

        // 1. Inspect every previously synced (non-trashed) baseline item on disk.
        for item in baseline_items {
            if item.trashed {
                continue;
            }
            let Some(ref rel) = item.local_rel_path else {
                continue;
            };
            if item.mime_type == MIME_FOLDER {
                let matched_dir = if disk_dirs.contains(rel) {
                    Some(rel.as_str())
                } else if unicode_guard && !rel.is_ascii() {
                    disk_dirs_by_nfc.get(&to_nfc(rel)).map(|s| s.as_str())
                } else {
                    None
                };
                if let Some(actual_dir_rel) = matched_dir {
                    local_id_to_rel.insert(item.file_id.clone(), actual_dir_rel.to_string());
                    local_files.push(item.to_drive_file());
                }
                continue;
            }
            let matched_file = if disk_files.contains(rel) {
                Some(rel.as_str())
            } else if unicode_guard && !rel.is_ascii() {
                disk_files_by_nfc.get(&to_nfc(rel)).map(|s| s.as_str())
            } else {
                None
            };
            let Some(actual_file_rel) = matched_file else {
                // File was removed locally -> omit from `local_files`.
                continue;
            };

            matched_disk_files.insert(actual_file_rel.to_string());
            local_id_to_rel.insert(item.file_id.clone(), actual_file_rel.to_string());
            if WorkspaceKind::from_mime(&item.mime_type).is_some()
                || item.mime_type == MIME_SHORTCUT
            {
                // Virtual Workspace files and shortcuts preserve their remote metadata.
                local_files.push(item.to_drive_file());
            } else {
                let full_path = confine_relative_path(&self.local_root, actual_file_rel)?;
                if item.residency == FileResidency::CloudStub {
                    // Check whether the file is still an unmodified Stream Files cloud stub.
                    let is_unchanged_stub = fs::read(&full_path)
                        .ok()
                        .and_then(|b| parse_cloud_stub(&b))
                        .is_some_and(|m| m.file_id == item.file_id);
                    if is_unchanged_stub {
                        local_files.push(item.to_drive_file());
                        continue;
                    }
                }
                let (disk_size, disk_md5) = hash_file_streaming(&full_path)?;
                if !ignore_matcher.is_empty()
                    && ignore_matcher.is_ignored(actual_file_rel, false, Some(disk_size))
                {
                    // Previously synced baseline item now matches `.gdriveignore` / `max-size`:
                    // preserve baseline metadata so remote is NEVER accidentally trashed while
                    // skipping local edit upload.
                    ignored_paths_set.insert(actual_file_rel.to_string());
                    local_files.push(item.to_drive_file());
                    continue;
                }
                let mut df = item.to_drive_file();
                df.md5_checksum = Some(disk_md5);
                df.size = disk_size;
                local_files.push(df);
            }
        }

        // 2. Discover brand-new local files not yet tracked in SQLite baseline.
        for rel in &disk_files {
            if baseline_by_path.contains_key(rel) || matched_disk_files.contains(rel) {
                continue;
            }
            let full_path = confine_relative_path(&self.local_root, rel)?;
            let (disk_size, disk_md5) = hash_file_streaming(&full_path)?;
            if !ignore_matcher.is_empty() && ignore_matcher.is_ignored(rel, false, Some(disk_size))
            {
                ignored_paths_set.insert(rel.clone());
                continue;
            }
            let (parent_dir, file_name) = match rel.rsplit_once('/') {
                Some((dir, name)) => (Some(dir), name),
                None => (None, rel.as_str()),
            };
            let (parent_id, drive_id) = parent_dir
                .and_then(|dir| {
                    folder_path_to_meta.get(dir).cloned().or_else(|| {
                        if unicode_guard && !dir.is_ascii() {
                            folder_path_to_meta.get(&to_nfc(dir)).cloned()
                        } else {
                            None
                        }
                    })
                })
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
                sha256_checksum: None,
                size: disk_size,
                modified_time: String::new(),
                version: None,
                trashed: false,
                starred: false,
                shared_with_me: false,
                owners: Vec::new(),
                full_text: None,
                drive_id,
                shortcut_details: None,
                capabilities: None,
                app_properties: BTreeMap::new(),
                properties: BTreeMap::new(),
                label_info: None,
            });
        }

        Ok(LocalDiskScan {
            files: local_files,
            id_to_rel: local_id_to_rel,
            skipped_special,
            ignored_paths: ignored_paths_set.into_iter().collect(),
        })
    }
}

struct FullRemoteState {
    files: BTreeMap<String, DriveFile>,
    tokens: BTreeMap<String, String>,
    pages_fetched: usize,
}

struct LocalDiskScan {
    files: Vec<DriveFile>,
    id_to_rel: BTreeMap<String, String>,
    skipped_special: Vec<String>,
    ignored_paths: Vec<String>,
}

fn collect_deleted_drives(changes: &[DriveChange], freed_drives: &mut BTreeSet<Option<String>>) {
    for change in changes {
        let is_deleted = change.removed || change.file.as_ref().is_none_or(|f| f.trashed);
        if is_deleted {
            let did = change
                .drive_id
                .clone()
                .or_else(|| change.file.as_ref().and_then(|f| f.drive_id.clone()));
            freed_drives.insert(did);
        }
    }
}

fn pre_restore_backup_name(original_name: &str, revision_id: &str) -> String {
    let safe_name = sanitize_filename(original_name);
    let safe_rev = sanitize_filename(revision_id);
    match split_stem_ext(&safe_name) {
        Some((stem, ext)) => format!("{stem} (pre-restore {safe_rev}).{ext}"),
        None => format!("{safe_name} (pre-restore {safe_rev})"),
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

fn preserve_in_local_copies_dir(
    local_root: &Path,
    src_rel: &str,
    copy_name: &str,
    bytes: &[u8],
) -> Result<String, GDriveError> {
    let sibling_rel = sibling_rel_path(src_rel, copy_name);
    let dest_rel = format!("{LOCAL_COPIES_DIR_NAME}/{sibling_rel}");
    let dest_disk = confine_relative_path(local_root, &dest_rel)?;
    write_bytes_atomically(&dest_disk, bytes)?;
    Ok(dest_rel)
}

fn move_to_local_trash(local_root: &Path, rel: &str) -> Result<(), GDriveError> {
    let src = confine_relative_path(local_root, rel)?;
    if !src.exists() {
        return Ok(());
    }
    let trash_rel = format!("{TRASH_DIR_NAME}/{rel}");
    let dst = confine_relative_path(local_root, &trash_rel)?;
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::rename(&src, &dst)?;
    Ok(())
}

fn read_mtime_ns(path: &Path) -> i64 {
    fs::symlink_metadata(path)
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

fn sibling_stage_path(path: &Path) -> PathBuf {
    let seq = STAGE_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let stage_name = format!(".gdrive-stage-{pid}-{seq}");
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(stage_name),
        _ => PathBuf::from(stage_name),
    }
}

fn current_wall_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

fn current_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
