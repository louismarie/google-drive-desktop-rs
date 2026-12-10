use crate::cache::{parse_cloud_stub, plan_lru_eviction, render_cloud_stub, CacheEvictionReport};
use crate::cas::{CasKey, CasStore};
use crate::db::{DbItemRecord, ModeMigrationJournal, SyncDb};
use crate::error::GDriveError;
use crate::http_drive::{hash_file_md5_and_sha256, write_bytes_atomically, DriveHttpClient};
use crate::model::{FileResidency, SyncMode, MIME_FOLDER, MIME_SHORTCUT};
use crate::security::confine_relative_path;
use crate::workspace::WorkspaceKind;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// Canonical CAS directory name nested inside a local sync root.
pub const CAS_DIR_NAME: &str = ".gdrive-cas";

static MIGRATION_SEQ: AtomicU64 = AtomicU64::new(1);

/// Configuration options controlling online crash-safe Mirror <-> Stream mode migration.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MigrateModeOptions {
    /// Target sync mode (`SyncMode::StreamFiles` or `SyncMode::Mirror`).
    pub target_mode: SyncMode,
    /// Relative paths or subtree prefixes to keep materialized offline (`PinnedOffline`)
    /// when migrating to Stream Files mode.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pin_paths: Vec<String>,
    /// When migrating to Stream Files mode, retain clean files hydrated up to `max_cache_bytes`
    /// and evict oldest-LRU clean files to `CloudStub`s instead of dehydrating every unpinned file.
    #[serde(default)]
    pub evict_lru: bool,
    /// Disk cache budget in bytes enforced when `evict_lru == true` (e.g. from `--max-cache-mb`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_cache_bytes: Option<u64>,
    /// Optional explicit CAS directory (defaults to `<local_root>/.gdrive-cas`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cas_dir: Option<PathBuf>,
    /// Require 100% SHA-256 + MD5 verification before removing any materialized local bytes.
    #[serde(default = "default_true")]
    pub strict_integrity: bool,
    /// Deterministic test-only hook to simulate a mid-migration crash after `N` files processed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crash_after_files: Option<usize>,
}

fn default_true() -> bool {
    true
}

impl MigrateModeOptions {
    /// Creates default options for migrating an account into CAS-backed Stream Files mode.
    pub fn to_stream() -> Self {
        Self {
            target_mode: SyncMode::StreamFiles,
            pin_paths: Vec::new(),
            evict_lru: false,
            max_cache_bytes: None,
            cas_dir: None,
            strict_integrity: true,
            crash_after_files: None,
        }
    }

    /// Creates default options for migrating an account into full local Mirror mode.
    pub fn to_mirror() -> Self {
        Self {
            target_mode: SyncMode::Mirror,
            pin_paths: Vec::new(),
            evict_lru: false,
            max_cache_bytes: None,
            cas_dir: None,
            strict_integrity: true,
            crash_after_files: None,
        }
    }

    /// Appends a file or directory subtree prefix to keep pinned offline.
    pub fn with_pin(mut self, rel_path: impl Into<String>) -> Self {
        self.pin_paths.push(rel_path.into());
        self
    }

    /// Enables LRU cache eviction with an exact byte budget.
    pub fn with_evict_lru_bytes(mut self, max_cache_bytes: u64) -> Self {
        self.evict_lru = true;
        self.max_cache_bytes = Some(max_cache_bytes);
        self
    }

    /// Enables LRU cache eviction with a megabyte budget (`MiB`).
    pub fn with_evict_lru_mb(mut self, max_cache_mb: u64) -> Self {
        self.evict_lru = true;
        self.max_cache_bytes = Some(max_cache_mb.saturating_mul(1024 * 1024));
        self
    }
}

/// Complete deterministic report returned by [`migrate_sync_mode`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ModeMigrationReport {
    pub migration_id: String,
    pub from_mode: SyncMode,
    pub to_mode: SyncMode,
    pub completed: bool,
    pub resumed_from_crash: bool,
    pub noop_already_in_target: bool,
    pub files_inspected: usize,
    pub files_verified_sha256_md5: usize,
    pub files_ingested_to_cas: usize,
    pub files_deduplicated_in_cas: usize,
    pub files_dehydrated_to_stub: usize,
    pub files_hydrated_from_cas: usize,
    pub files_hydrated_from_http: usize,
    pub files_pinned_offline: usize,
    pub files_already_in_target_state: usize,
    pub bytes_freed_local: u64,
    pub bytes_materialized_local: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pinned_file_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dehydrated_file_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dirty_preserved_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub integrity_failed_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lru_eviction: Option<CacheEvictionReport>,
}

/// Atomically and crash-safely migrates an active synced account between full local **Mirror**
/// mode and CAS-backed **Stream Files** mode.
///
/// Safety guarantees:
/// - **100% SHA-256 + MD5 verification** before any materialized local bytes are removed.
/// - **CAS durability barrier:** verified content is written to `.gdrive-cas`, re-hashed on disk,
///   and `cas-index.json` persisted BEFORE replacing local working-tree bytes with a `CloudStub`.
/// - **Pinned & dirty protection:** `--pin <path>` subtrees become `PinnedOffline`, and dirty
///   unsynced local files are NEVER dehydrated or overwritten.
/// - **WAL crash recovery:** an `in_progress` row in `mode_migration_journal` allows clean,
///   idempotent resumption after a simulated or real mid-migration crash.
pub fn migrate_sync_mode(
    local_root: &Path,
    db: &mut SyncDb,
    live_http: Option<&DriveHttpClient>,
    opts: &MigrateModeOptions,
) -> Result<ModeMigrationReport, GDriveError> {
    fs::create_dir_all(local_root)?;
    let cas_dir = opts
        .cas_dir
        .clone()
        .unwrap_or_else(|| local_root.join(CAS_DIR_NAME));
    let mut cas = CasStore::open(&cas_dir)?;

    let now = current_wall_ns();
    let persisted_mode = db.get_sync_mode()?.unwrap_or(SyncMode::Mirror);
    let active_journal = db.get_active_migration_journal()?;

    let (mut journal, resumed_from_crash) = match active_journal {
        Some(prev) if prev.to_mode == opts.target_mode => {
            db.append_audit_event(
                "mode_migration_resumed",
                None,
                None,
                &format!(
                    "resuming interrupted migration {} ({:?} -> {:?}, {} files previously completed)",
                    prev.migration_id,
                    prev.from_mode,
                    prev.to_mode,
                    prev.completed_file_ids.len()
                ),
            )?;
            (prev, true)
        }
        Some(mut prev) => {
            prev.phase = "rolled_back".to_string();
            prev.updated_at_ns = now;
            db.upsert_migration_journal(&prev)?;
            db.append_audit_event(
                "mode_migration_rolled_back",
                None,
                None,
                &format!(
                    "rolled back interrupted migration {} before starting new target {:?}",
                    prev.migration_id, opts.target_mode
                ),
            )?;
            (new_journal(persisted_mode, opts, &cas_dir, now), false)
        }
        None => (new_journal(persisted_mode, opts, &cas_dir, now), false),
    };

    // Merge any new pin prefixes or eviction settings onto the active journal.
    if !opts.pin_paths.is_empty() {
        journal.pinned_prefixes = normalize_pin_list(&opts.pin_paths);
    }
    if opts.evict_lru {
        journal.evict_lru = true;
        if opts.max_cache_bytes.is_some() {
            journal.max_cache_bytes = opts.max_cache_bytes;
        }
    }

    // Collect regular active files in deterministic `(file_id ASC)` order.
    let all_items = db.list_items()?;
    let regular_items: Vec<DbItemRecord> = all_items
        .into_iter()
        .filter(is_migratable_regular_file)
        .collect();

    // Check idempotent no-op when already in target mode with no interrupted journal and no
    // pending pin/evict work.
    if !resumed_from_crash
        && persisted_mode == opts.target_mode
        && opts.pin_paths.is_empty()
        && !opts.evict_lru
        && all_items_satisfy_mode(local_root, &regular_items, opts.target_mode)
    {
        db.append_audit_event(
            "mode_migration_noop",
            None,
            None,
            &format!(
                "account already in {:?} mode ({} regular files verified)",
                opts.target_mode,
                regular_items.len()
            ),
        )?;
        return Ok(ModeMigrationReport {
            migration_id: journal.migration_id,
            from_mode: persisted_mode,
            to_mode: opts.target_mode,
            completed: true,
            resumed_from_crash: false,
            noop_already_in_target: true,
            files_inspected: regular_items.len(),
            files_verified_sha256_md5: 0,
            files_ingested_to_cas: 0,
            files_deduplicated_in_cas: 0,
            files_dehydrated_to_stub: 0,
            files_hydrated_from_cas: 0,
            files_hydrated_from_http: 0,
            files_pinned_offline: regular_items
                .iter()
                .filter(|it| it.residency == FileResidency::PinnedOffline)
                .count(),
            files_already_in_target_state: regular_items.len(),
            bytes_freed_local: 0,
            bytes_materialized_local: 0,
            pinned_file_ids: regular_items
                .iter()
                .filter(|it| it.residency == FileResidency::PinnedOffline)
                .map(|it| it.file_id.clone())
                .collect(),
            dehydrated_file_ids: Vec::new(),
            dirty_preserved_ids: regular_items
                .iter()
                .filter(|it| it.locally_dirty)
                .map(|it| it.file_id.clone())
                .collect(),
            integrity_failed_ids: Vec::new(),
            lru_eviction: None,
        });
    }

    // Persist `in_progress` WAL journal before touching any working-tree files.
    journal.phase = "in_progress".to_string();
    journal.updated_at_ns = now;
    db.upsert_migration_journal(&journal)?;
    db.append_audit_event(
        "mode_migration_started",
        None,
        None,
        &format!(
            "starting migration {} ({:?} -> {:?}, files={}, evict_lru={}, max_cache_bytes={:?})",
            journal.migration_id,
            journal.from_mode,
            journal.to_mode,
            regular_items.len(),
            journal.evict_lru,
            journal.max_cache_bytes
        ),
    )?;

    let mut report = ModeMigrationReport {
        migration_id: journal.migration_id.clone(),
        from_mode: journal.from_mode,
        to_mode: journal.to_mode,
        completed: false,
        resumed_from_crash,
        noop_already_in_target: false,
        files_inspected: 0,
        files_verified_sha256_md5: 0,
        files_ingested_to_cas: 0,
        files_deduplicated_in_cas: 0,
        files_dehydrated_to_stub: 0,
        files_hydrated_from_cas: 0,
        files_hydrated_from_http: 0,
        files_pinned_offline: 0,
        files_already_in_target_state: 0,
        bytes_freed_local: 0,
        bytes_materialized_local: 0,
        pinned_file_ids: Vec::new(),
        dehydrated_file_ids: Vec::new(),
        dirty_preserved_ids: Vec::new(),
        integrity_failed_ids: Vec::new(),
        lru_eviction: None,
    };

    let mut completed_set: BTreeSet<String> = journal.completed_file_ids.iter().cloned().collect();
    let mut pinned_set: BTreeSet<String> = BTreeSet::new();
    let mut dehydrated_set: BTreeSet<String> = BTreeSet::new();
    let mut dirty_set: BTreeSet<String> = BTreeSet::new();
    let mut integrity_failed_set: BTreeSet<String> = BTreeSet::new();
    let mut processed_this_run: usize = 0;

    match opts.target_mode {
        SyncMode::StreamFiles => {
            for item in &regular_items {
                report.files_inspected += 1;
                let Some(ref rel) = item.local_rel_path else {
                    continue;
                };
                let full_path = confine_relative_path(local_root, rel)?;
                let should_pin = item.residency == FileResidency::PinnedOffline
                    || path_matches_any_pin(rel, &journal.pinned_prefixes);

                // Check if on-disk file is already a valid CloudStub for this file_id.
                let is_existing_stub = full_path.is_file()
                    && fs::read(&full_path)
                        .ok()
                        .and_then(|b| parse_cloud_stub(&b))
                        .is_some_and(|m| m.file_id == item.file_id);

                if is_existing_stub {
                    if should_pin {
                        // Hydrate from CAS or HTTP so the pinned file is available offline!
                        match hydrate_single_for_migration(
                            &full_path,
                            item,
                            &mut cas,
                            live_http,
                            FileResidency::PinnedOffline,
                            now,
                        )? {
                            HydrateOutcome::FromCas { bytes, sha256 } => {
                                report.files_hydrated_from_cas += 1;
                                report.files_verified_sha256_md5 += 1;
                                report.bytes_materialized_local =
                                    report.bytes_materialized_local.saturating_add(bytes);
                                db.update_item_migration_state(
                                    &item.file_id,
                                    Some(&sha256),
                                    FileResidency::PinnedOffline,
                                    bytes,
                                    item.last_accessed_ns.max(now),
                                    false,
                                )?;
                                pinned_set.insert(item.file_id.clone());
                            }
                            HydrateOutcome::FromHttp { bytes, sha256 } => {
                                report.files_hydrated_from_http += 1;
                                report.files_verified_sha256_md5 += 1;
                                report.bytes_materialized_local =
                                    report.bytes_materialized_local.saturating_add(bytes);
                                db.update_item_migration_state(
                                    &item.file_id,
                                    Some(&sha256),
                                    FileResidency::PinnedOffline,
                                    bytes,
                                    item.last_accessed_ns.max(now),
                                    false,
                                )?;
                                pinned_set.insert(item.file_id.clone());
                            }
                            HydrateOutcome::Unavailable => {
                                integrity_failed_set.insert(item.file_id.clone());
                            }
                        }
                    } else {
                        db.update_item_migration_state(
                            &item.file_id,
                            None,
                            FileResidency::CloudStub,
                            0,
                            item.last_accessed_ns,
                            false,
                        )?;
                        report.files_already_in_target_state += 1;
                    }
                    completed_set.insert(item.file_id.clone());
                    continue;
                }

                // Protect explicitly marked dirty local files from dehydration.
                if item.locally_dirty {
                    dirty_set.insert(item.file_id.clone());
                    completed_set.insert(item.file_id.clone());
                    continue;
                }

                if !full_path.is_file() {
                    // Missing local file cannot be verified before dehydrating; flag integrity failure.
                    integrity_failed_set.insert(item.file_id.clone());
                    db.append_audit_event(
                        "migration_integrity_refusal",
                        Some(&item.file_id),
                        Some(rel),
                        "refused Mirror->Stream dehydration: materialized file missing on disk",
                    )?;
                    continue;
                }

                // 100% streaming MD5 + SHA-256 verification BEFORE removing any materialized bytes!
                let (disk_size, disk_md5, disk_sha256) = hash_file_md5_and_sha256(&full_path)?;
                let md5_ok = item
                    .md5_checksum
                    .as_deref()
                    .is_none_or(|exp| exp.eq_ignore_ascii_case(&disk_md5));
                let sha256_ok = item
                    .sha256_checksum
                    .as_deref()
                    .is_none_or(|exp| exp.eq_ignore_ascii_case(&disk_sha256));

                if !md5_ok || !sha256_ok {
                    // Never delete or overwrite unverified/corrupt local bytes!
                    integrity_failed_set.insert(item.file_id.clone());
                    db.append_audit_event(
                        "migration_integrity_refusal",
                        Some(&item.file_id),
                        Some(rel),
                        &format!(
                            "refused dehydration due to checksum mismatch (md5_ok={md5_ok}, sha256_ok={sha256_ok}, actual_md5={disk_md5}, actual_sha256={disk_sha256})"
                        ),
                    )?;
                    continue;
                }
                report.files_verified_sha256_md5 += 1;

                // Ingest verified content into CAS and re-verify the CAS blob on disk!
                let bytes = fs::read(&full_path)?;
                let target_residency = if should_pin {
                    FileResidency::PinnedOffline
                } else if journal.evict_lru {
                    FileResidency::Cached
                } else {
                    FileResidency::CloudStub
                };
                let cas_residency = if should_pin {
                    FileResidency::PinnedOffline
                } else {
                    FileResidency::Cached
                };
                let attach = cas.put_and_attach(
                    &item.file_id,
                    &bytes,
                    cas_residency,
                    item.last_accessed_ns.max(item.mtime_ns),
                )?;
                let blob_path = cas.blob_path(&attach.key);
                let (_, blob_md5, blob_sha256) = hash_file_md5_and_sha256(&blob_path)?;
                if !blob_md5.eq_ignore_ascii_case(&disk_md5)
                    || !blob_sha256.eq_ignore_ascii_case(&disk_sha256)
                {
                    integrity_failed_set.insert(item.file_id.clone());
                    db.append_audit_event(
                        "migration_cas_verify_failed",
                        Some(&item.file_id),
                        Some(rel),
                        "CAS blob read-back SHA-256/MD5 mismatch; local bytes preserved untouched",
                    )?;
                    continue;
                }
                report.files_ingested_to_cas += 1;
                if attach.deduplicated {
                    report.files_deduplicated_in_cas += 1;
                }

                // Now transition local working-tree file according to pin / LRU policy.
                match target_residency {
                    FileResidency::PinnedOffline => {
                        db.update_item_migration_state(
                            &item.file_id,
                            Some(&disk_sha256),
                            FileResidency::PinnedOffline,
                            disk_size,
                            item.last_accessed_ns.max(item.mtime_ns),
                            false,
                        )?;
                        pinned_set.insert(item.file_id.clone());
                    }
                    FileResidency::Cached => {
                        // Retained temporarily until the LRU eviction pass below runs.
                        db.update_item_migration_state(
                            &item.file_id,
                            Some(&disk_sha256),
                            FileResidency::Cached,
                            disk_size,
                            item.last_accessed_ns.max(item.mtime_ns),
                            false,
                        )?;
                    }
                    FileResidency::CloudStub => {
                        // Durability barrier: persist CAS index BEFORE replacing local bytes with stub.
                        cas.save_index()?;
                        let stub_json = render_cloud_stub(&item.to_drive_file())?;
                        write_bytes_atomically(&full_path, stub_json.as_bytes())?;
                        db.update_item_migration_state(
                            &item.file_id,
                            Some(&disk_sha256),
                            FileResidency::CloudStub,
                            0,
                            item.last_accessed_ns.max(item.mtime_ns),
                            false,
                        )?;
                        report.files_dehydrated_to_stub += 1;
                        report.bytes_freed_local =
                            report.bytes_freed_local.saturating_add(disk_size);
                        dehydrated_set.insert(item.file_id.clone());
                    }
                }

                completed_set.insert(item.file_id.clone());
                journal.completed_file_ids = completed_set.iter().cloned().collect();
                journal.updated_at_ns = current_wall_ns();
                db.upsert_migration_journal(&journal)?;

                processed_this_run += 1;
                if opts.crash_after_files == Some(processed_this_run) {
                    return Err(GDriveError::SimulatedMigrationCrash {
                        files_migrated: processed_this_run,
                    });
                }
            }

            // Optional LRU budget eviction pass (`--evict-lru --max-cache-mb N`).
            if journal.evict_lru {
                // Durability barrier: persist CAS index BEFORE any LRU eviction removes local bytes.
                cas.save_index()?;
                let budget = journal.max_cache_bytes.unwrap_or(0);
                let refreshed = db.list_items()?;
                let evict_plan = plan_lru_eviction(&refreshed, budget);
                let by_id: BTreeMap<String, DbItemRecord> = refreshed
                    .into_iter()
                    .map(|r| (r.file_id.clone(), r))
                    .collect();

                for fid in &evict_plan.evicted_file_ids {
                    if integrity_failed_set.contains(fid) || dirty_set.contains(fid) {
                        continue;
                    }
                    if let Some(item) = by_id.get(fid) {
                        if let Some(ref rel) = item.local_rel_path {
                            let dest = confine_relative_path(local_root, rel)?;
                            let sz = item.cached_bytes.max(item.size);
                            // Confirm CAS blob exists and verifies before dehydrating!
                            if verify_cas_backing(&cas, item)? {
                                let stub_json = render_cloud_stub(&item.to_drive_file())?;
                                write_bytes_atomically(&dest, stub_json.as_bytes())?;
                                db.update_item_migration_state(
                                    fid,
                                    item.sha256_checksum.as_deref(),
                                    FileResidency::CloudStub,
                                    0,
                                    item.last_accessed_ns,
                                    false,
                                )?;
                                report.files_dehydrated_to_stub += 1;
                                report.bytes_freed_local =
                                    report.bytes_freed_local.saturating_add(sz);
                                dehydrated_set.insert(fid.clone());
                            }
                        }
                    }
                }
                report.lru_eviction = Some(evict_plan);
            }
        }
        SyncMode::Mirror => {
            for item in &regular_items {
                report.files_inspected += 1;
                let Some(ref rel) = item.local_rel_path else {
                    continue;
                };
                let full_path = confine_relative_path(local_root, rel)?;

                if item.locally_dirty {
                    dirty_set.insert(item.file_id.clone());
                    completed_set.insert(item.file_id.clone());
                    continue;
                }

                let is_stub = full_path.is_file()
                    && fs::read(&full_path)
                        .ok()
                        .and_then(|b| parse_cloud_stub(&b))
                        .is_some_and(|m| m.file_id == item.file_id);

                if full_path.is_file() && !is_stub {
                    let (disk_size, disk_md5, disk_sha256) = hash_file_md5_and_sha256(&full_path)?;
                    let md5_ok = item
                        .md5_checksum
                        .as_deref()
                        .is_none_or(|exp| exp.eq_ignore_ascii_case(&disk_md5));
                    let sha256_ok = item
                        .sha256_checksum
                        .as_deref()
                        .is_none_or(|exp| exp.eq_ignore_ascii_case(&disk_sha256));
                    if md5_ok && sha256_ok {
                        db.update_item_migration_state(
                            &item.file_id,
                            Some(&disk_sha256),
                            FileResidency::Cached,
                            disk_size,
                            item.last_accessed_ns.max(item.mtime_ns),
                            false,
                        )?;
                        report.files_verified_sha256_md5 += 1;
                        report.files_already_in_target_state += 1;
                        completed_set.insert(item.file_id.clone());
                        continue;
                    }
                    // On-disk file doesn't match baseline; try re-hydrating cleanly only if stub,
                    // otherwise refuse to clobber unverified local bytes!
                    integrity_failed_set.insert(item.file_id.clone());
                    db.append_audit_event(
                        "migration_integrity_refusal",
                        Some(&item.file_id),
                        Some(rel),
                        "refused Stream->Mirror overwrite: existing non-stub local file failed checksum",
                    )?;
                    continue;
                }

                // Hydrate stub (or missing file) from verified CAS first, then live Drive v3 HTTP.
                match hydrate_single_for_migration(
                    &full_path,
                    item,
                    &mut cas,
                    live_http,
                    FileResidency::Cached,
                    now,
                )? {
                    HydrateOutcome::FromCas { bytes, sha256 } => {
                        db.update_item_migration_state(
                            &item.file_id,
                            Some(&sha256),
                            FileResidency::Cached,
                            bytes,
                            item.last_accessed_ns.max(now),
                            false,
                        )?;
                        report.files_hydrated_from_cas += 1;
                        report.files_verified_sha256_md5 += 1;
                        report.bytes_materialized_local =
                            report.bytes_materialized_local.saturating_add(bytes);
                    }
                    HydrateOutcome::FromHttp { bytes, sha256 } => {
                        db.update_item_migration_state(
                            &item.file_id,
                            Some(&sha256),
                            FileResidency::Cached,
                            bytes,
                            item.last_accessed_ns.max(now),
                            false,
                        )?;
                        report.files_hydrated_from_http += 1;
                        report.files_verified_sha256_md5 += 1;
                        report.bytes_materialized_local =
                            report.bytes_materialized_local.saturating_add(bytes);
                    }
                    HydrateOutcome::Unavailable => {
                        integrity_failed_set.insert(item.file_id.clone());
                        db.append_audit_event(
                            "migration_hydration_unavailable",
                            Some(&item.file_id),
                            Some(rel),
                            "could not materialize CloudStub: missing verified CAS blob and no live HTTP client",
                        )?;
                        continue;
                    }
                }

                completed_set.insert(item.file_id.clone());
                journal.completed_file_ids = completed_set.iter().cloned().collect();
                journal.updated_at_ns = current_wall_ns();
                db.upsert_migration_journal(&journal)?;

                processed_this_run += 1;
                if opts.crash_after_files == Some(processed_this_run) {
                    return Err(GDriveError::SimulatedMigrationCrash {
                        files_migrated: processed_this_run,
                    });
                }
            }
        }
    }

    report.pinned_file_ids = pinned_set.into_iter().collect();
    report.files_pinned_offline = report.pinned_file_ids.len();
    report.dehydrated_file_ids = dehydrated_set.into_iter().collect();
    report.dirty_preserved_ids = dirty_set.into_iter().collect();
    report.integrity_failed_ids = integrity_failed_set.into_iter().collect();

    if report.integrity_failed_ids.is_empty() || !opts.strict_integrity {
        report.completed = true;
        journal.phase = "completed".to_string();
        journal.completed_file_ids = completed_set.into_iter().collect();
        journal.updated_at_ns = current_wall_ns();
        db.upsert_migration_journal(&journal)?;
        db.set_sync_mode(opts.target_mode)?;
        db.append_audit_event(
            "mode_migration_completed",
            None,
            None,
            &format!(
                "completed migration {} ({:?} -> {:?}, verified={}, dehydrated={}, hydrated_cas={}, hydrated_http={}, pinned={})",
                report.migration_id,
                report.from_mode,
                report.to_mode,
                report.files_verified_sha256_md5,
                report.files_dehydrated_to_stub,
                report.files_hydrated_from_cas,
                report.files_hydrated_from_http,
                report.files_pinned_offline
            ),
        )?;
    } else {
        // Keep journal active / mode unchanged when strict integrity checks refused files.
        report.completed = false;
        journal.completed_file_ids = completed_set.into_iter().collect();
        journal.updated_at_ns = current_wall_ns();
        db.upsert_migration_journal(&journal)?;
    }

    cas.save_index()?;
    Ok(report)
}

enum HydrateOutcome {
    FromCas { bytes: u64, sha256: String },
    FromHttp { bytes: u64, sha256: String },
    Unavailable,
}

fn hydrate_single_for_migration(
    dest: &Path,
    item: &DbItemRecord,
    cas: &mut CasStore,
    live_http: Option<&DriveHttpClient>,
    target_residency: FileResidency,
    now_ns: i64,
) -> Result<HydrateOutcome, GDriveError> {
    // 1. Try local verified CAS blob first (zero network round-trips!).
    let candidate_key = cas
        .binding(&item.file_id)
        .and_then(|b| b.key.clone())
        .or_else(|| {
            if let (Some(md5), Some(sha256)) =
                (item.md5_checksum.as_ref(), item.sha256_checksum.as_ref())
            {
                let k = CasKey {
                    md5_hex: md5.clone(),
                    sha256_hex: sha256.clone(),
                };
                if cas.blob_path(&k).is_file() {
                    return Some(k);
                }
            }
            None
        });

    if let Some(key) = candidate_key {
        let blob_path = cas.blob_path(&key);
        if blob_path.is_file() {
            let (sz, actual_md5, actual_sha256) = hash_file_md5_and_sha256(&blob_path)?;
            let matches_key = actual_md5.eq_ignore_ascii_case(&key.md5_hex)
                && actual_sha256.eq_ignore_ascii_case(&key.sha256_hex);
            let matches_item_md5 = item
                .md5_checksum
                .as_deref()
                .is_none_or(|exp| exp.eq_ignore_ascii_case(&actual_md5));
            let matches_item_sha = item
                .sha256_checksum
                .as_deref()
                .is_none_or(|exp| exp.eq_ignore_ascii_case(&actual_sha256));
            if matches_key && matches_item_md5 && matches_item_sha {
                let bytes = fs::read(&blob_path)?;
                write_bytes_atomically(dest, &bytes)?;
                let _ = cas.set_residency(&item.file_id, target_residency);
                return Ok(HydrateOutcome::FromCas {
                    bytes: sz,
                    sha256: actual_sha256,
                });
            }
        }
    }

    // 2. Fallback to live Drive v3 HTTP download with streaming MD5 + SHA-256 verification.
    if let Some(http) = live_http {
        let dl = http.download_file_to_path(&item.file_id, dest, item.md5_checksum.as_deref())?;
        if let Some(ref exp_sha) = item.sha256_checksum {
            if !exp_sha.eq_ignore_ascii_case(&dl.sha256_hex) {
                return Err(GDriveError::ChecksumMismatch {
                    file_id: item.file_id.clone(),
                    expected: exp_sha.clone(),
                    actual: dl.sha256_hex,
                });
            }
        }
        // Also populate CAS so future migrations/hydration hit local dedup cache.
        if let Ok(bytes) = fs::read(dest) {
            let _ = cas.put_and_attach(&item.file_id, &bytes, target_residency, now_ns);
        }
        return Ok(HydrateOutcome::FromHttp {
            bytes: dl.bytes_written,
            sha256: dl.sha256_hex,
        });
    }

    Ok(HydrateOutcome::Unavailable)
}

fn verify_cas_backing(cas: &CasStore, item: &DbItemRecord) -> Result<bool, GDriveError> {
    let Some(key) = cas.binding(&item.file_id).and_then(|b| b.key.as_ref()) else {
        return Ok(false);
    };
    let blob_path = cas.blob_path(key);
    if !blob_path.is_file() {
        return Ok(false);
    }
    let (_, md5, sha256) = hash_file_md5_and_sha256(&blob_path)?;
    Ok(md5.eq_ignore_ascii_case(&key.md5_hex) && sha256.eq_ignore_ascii_case(&key.sha256_hex))
}

fn is_migratable_regular_file(item: &DbItemRecord) -> bool {
    !item.trashed
        && item.local_rel_path.is_some()
        && item.mime_type != MIME_FOLDER
        && item.mime_type != MIME_SHORTCUT
        && WorkspaceKind::from_mime(&item.mime_type).is_none()
}

fn all_items_satisfy_mode(
    local_root: &Path,
    items: &[DbItemRecord],
    target_mode: SyncMode,
) -> bool {
    for item in items {
        let Some(ref rel) = item.local_rel_path else {
            continue;
        };
        let Ok(full) = confine_relative_path(local_root, rel) else {
            return false;
        };
        match target_mode {
            SyncMode::Mirror => {
                if item.residency == FileResidency::CloudStub || !full.is_file() {
                    return false;
                }
                if let Ok(bytes) = fs::read(&full) {
                    if parse_cloud_stub(&bytes).is_some() {
                        return false;
                    }
                }
            }
            SyncMode::StreamFiles => {
                if !full.is_file() {
                    return false;
                }
            }
        }
    }
    true
}

fn normalize_pin_list(pins: &[String]) -> Vec<String> {
    let mut out = BTreeSet::new();
    for raw in pins {
        let norm = raw
            .replace('\\', "/")
            .split('/')
            .filter(|s| !s.is_empty() && *s != ".")
            .collect::<Vec<_>>()
            .join("/");
        if !norm.is_empty() {
            out.insert(norm);
        }
    }
    out.into_iter().collect()
}

/// Returns `true` when `local_rel` equals any normalized pin path or lies inside a pinned subtree.
pub fn path_matches_any_pin(local_rel: &str, pin_prefixes: &[String]) -> bool {
    let norm_rel = local_rel
        .replace('\\', "/")
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect::<Vec<_>>()
        .join("/");
    let stripped_my_drive = norm_rel.strip_prefix("My Drive/");

    for pin in pin_prefixes {
        let norm_pin = pin
            .replace('\\', "/")
            .split('/')
            .filter(|s| !s.is_empty() && *s != ".")
            .collect::<Vec<_>>()
            .join("/");
        if norm_pin.is_empty() {
            continue;
        }
        if norm_rel == norm_pin || norm_rel.starts_with(&format!("{norm_pin}/")) {
            return true;
        }
        if let Some(sub) = stripped_my_drive {
            if sub == norm_pin || sub.starts_with(&format!("{norm_pin}/")) {
                return true;
            }
        }
    }
    false
}

fn new_journal(
    from_mode: SyncMode,
    opts: &MigrateModeOptions,
    cas_dir: &Path,
    now_ns: i64,
) -> ModeMigrationJournal {
    let seq = MIGRATION_SEQ.fetch_add(1, Ordering::Relaxed);
    ModeMigrationJournal {
        migration_id: format!("mig-{now_ns}-{seq}"),
        from_mode,
        to_mode: opts.target_mode,
        phase: "in_progress".to_string(),
        started_at_ns: now_ns,
        updated_at_ns: now_ns,
        completed_file_ids: Vec::new(),
        pinned_prefixes: normalize_pin_list(&opts.pin_paths),
        evict_lru: opts.evict_lru,
        max_cache_bytes: opts.max_cache_bytes,
        cas_dir: cas_dir.to_string_lossy().to_string(),
    }
}

fn current_wall_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}
