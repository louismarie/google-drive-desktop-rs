use crate::checksum::{md5_hex, sha256_hex};
use crate::error::GDriveError;
use crate::http_drive::write_bytes_atomically;
use crate::model::FileResidency;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

/// Content-addressed key combining RFC 1321 MD5 (`md5Checksum`) and FIPS 180-4 SHA-256.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CasKey {
    pub md5_hex: String,
    pub sha256_hex: String,
}

impl CasKey {
    /// Computes the canonical `(md5_hex, sha256_hex)` key for `bytes`.
    pub fn from_bytes(bytes: &[u8]) -> Self {
        Self {
            md5_hex: md5_hex(bytes),
            sha256_hex: sha256_hex(bytes),
        }
    }

    /// Canonical deterministic string identifier `<sha256>_<md5>`.
    pub fn object_id(&self) -> String {
        format!("{}_{}", self.sha256_hex, self.md5_hex)
    }

    /// Two-hex-char shard directory prefix derived safely from `sha256_hex`.
    fn shard_prefix(&self) -> &str {
        self.sha256_hex.get(..2).unwrap_or("00")
    }
}

/// Metadata tracked for a unique physical blob stored in the content-addressed cache.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CasBlobEntry {
    pub key: CasKey,
    pub size: u64,
    pub ref_count: usize,
    pub created_ns: i64,
}

/// Per-`file_id` binding pointing into a deduplicated CAS blob with residency & LRU tracking.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CasFileBinding {
    pub file_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<CasKey>,
    pub residency: FileResidency,
    pub locally_dirty: bool,
    pub last_accessed_ns: i64,
}

/// Outcome returned when attaching or committing a file's bytes into [`CasStore`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CasAttachResult {
    pub file_id: String,
    pub key: CasKey,
    pub size: u64,
    pub deduplicated: bool,
    pub blob_ref_count: usize,
    pub residency: FileResidency,
}

/// Aggregate deduplication and cache residency statistics for [`CasStore`].
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct CasStats {
    pub unique_blobs: usize,
    pub total_file_refs: usize,
    pub physical_bytes: u64,
    pub logical_bytes: u64,
    pub dedup_saved_bytes: u64,
    pub dirty_files: usize,
    pub pinned_files: usize,
    pub dedup_hits: u64,
    pub cow_splits: u64,
}

/// Deterministic report produced by [`CasStore::gc`].
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct CasGcReport {
    pub limit_bytes: Option<u64>,
    pub initial_physical_bytes: u64,
    pub final_physical_bytes: u64,
    pub bytes_freed: u64,
    pub unreferenced_blobs_reclaimed: usize,
    pub blobs_deleted: usize,
    pub evicted_file_ids: Vec<String>,
    pub protected_pinned_ids: Vec<String>,
    pub protected_dirty_ids: Vec<String>,
    pub shared_blobs_retained: usize,
    pub budget_satisfied: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct CasIndexSnapshot {
    blobs: BTreeMap<String, CasBlobEntry>,
    bindings: BTreeMap<String, CasFileBinding>,
    dedup_hits: u64,
    cow_splits: u64,
}

/// Content-addressed deduplicated stream cache with copy-on-write edit isolation and
/// reference-counted garbage collection respecting `PinnedOffline` and dirty writeback entries.
pub struct CasStore {
    root_dir: PathBuf,
    blobs: BTreeMap<String, CasBlobEntry>,
    bindings: BTreeMap<String, CasFileBinding>,
    /// Private copy-on-write dirty writeback buffers keyed by `file_id`.
    /// Never mutates shared physical CAS blobs on disk!
    dirty_staging: BTreeMap<String, Vec<u8>>,
    dedup_hits: u64,
    cow_splits: u64,
}

impl CasStore {
    /// Opens (or initializes) a content-addressed cache store rooted at `root_dir`.
    pub fn open(root_dir: &Path) -> Result<Self, GDriveError> {
        let objects_dir = root_dir.join("objects");
        fs::create_dir_all(&objects_dir)?;

        let index_path = root_dir.join("cas-index.json");
        let snapshot: CasIndexSnapshot = if index_path.exists() {
            let raw = fs::read_to_string(&index_path)?;
            serde_json::from_str(&raw)?
        } else {
            CasIndexSnapshot::default()
        };

        let mut store = Self {
            root_dir: root_dir.to_path_buf(),
            blobs: snapshot.blobs,
            bindings: snapshot.bindings,
            dirty_staging: BTreeMap::new(),
            dedup_hits: snapshot.dedup_hits,
            cow_splits: snapshot.cow_splits,
        };
        store.recompute_ref_counts();
        Ok(store)
    }

    /// Returns the root directory of this CAS store.
    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    /// Opens the FastCDC block-level deduplication layer rooted inside this CAS store.
    pub fn open_cdc_store(
        &self,
        config: crate::cdc::FastCdcConfig,
    ) -> Result<crate::cdc::CdcChunkStore, GDriveError> {
        crate::cdc::CdcChunkStore::open(&self.root_dir, config)
    }

    /// Atomically persists the CAS metadata index manifest (`cas-index.json`) to disk.
    pub fn save_index(&self) -> Result<(), GDriveError> {
        let snapshot = CasIndexSnapshot {
            blobs: self.blobs.clone(),
            bindings: self.bindings.clone(),
            dedup_hits: self.dedup_hits,
            cow_splits: self.cow_splits,
        };
        let json = serde_json::to_string_pretty(&snapshot)?;
        let index_path = self.root_dir.join("cas-index.json");
        write_bytes_atomically(&index_path, json.as_bytes())?;
        Ok(())
    }

    /// Returns the physical disk path for `key`.
    pub fn blob_path(&self, key: &CasKey) -> PathBuf {
        self.root_dir
            .join("objects")
            .join(key.shard_prefix())
            .join(format!("{}.blob", key.object_id()))
    }

    /// Stores `bytes` content-addressed by `(md5Checksum, sha256)`.
    ///
    /// Returns `(key, was_deduplicated)`. If an identical blob already exists on disk,
    /// zero extra physical bytes are written.
    pub fn put_bytes(&mut self, bytes: &[u8], now_ns: i64) -> Result<(CasKey, bool), GDriveError> {
        let key = CasKey::from_bytes(bytes);
        let obj_id = key.object_id();
        let path = self.blob_path(&key);

        if self.blobs.contains_key(&obj_id) && path.exists() {
            self.dedup_hits = self.dedup_hits.saturating_add(1);
            return Ok((key, true));
        }

        write_bytes_atomically(&path, bytes)?;
        self.blobs.entry(obj_id).or_insert(CasBlobEntry {
            key: key.clone(),
            size: bytes.len() as u64,
            ref_count: 0,
            created_ns: now_ns,
        });
        Ok((key, false))
    }

    /// Attaches `file_id` to an already-stored `key`, updating reference counts cleanly.
    pub fn attach_file(
        &mut self,
        file_id: &str,
        key: &CasKey,
        residency: FileResidency,
        last_accessed_ns: i64,
    ) -> Result<CasAttachResult, GDriveError> {
        if file_id.trim().is_empty() {
            return Err(GDriveError::InvalidFileId(file_id.to_string()));
        }
        let obj_id = key.object_id();
        let blob_size = self
            .blobs
            .get(&obj_id)
            .map(|b| b.size)
            .ok_or_else(|| GDriveError::NotFound(format!("CAS blob {obj_id}")))?;

        let prev_key = self
            .bindings
            .get(file_id)
            .and_then(|b| b.key.as_ref().map(CasKey::object_id));
        let was_already_shared = self
            .blobs
            .get(&obj_id)
            .map(|b| b.ref_count > 0 && prev_key.as_deref() != Some(obj_id.as_str()))
            .unwrap_or(false);

        let is_dirty = self.dirty_staging.contains_key(file_id);
        self.bindings.insert(
            file_id.to_string(),
            CasFileBinding {
                file_id: file_id.to_string(),
                key: Some(key.clone()),
                residency,
                locally_dirty: is_dirty,
                last_accessed_ns,
            },
        );
        self.recompute_ref_counts();
        let ref_count = self.blobs.get(&obj_id).map(|b| b.ref_count).unwrap_or(0);

        Ok(CasAttachResult {
            file_id: file_id.to_string(),
            key: key.clone(),
            size: blob_size,
            deduplicated: was_already_shared,
            blob_ref_count: ref_count,
            residency,
        })
    }

    /// Stores `bytes` into the CAS (deduplicating automatically) and attaches `file_id` to it.
    pub fn put_and_attach(
        &mut self,
        file_id: &str,
        bytes: &[u8],
        residency: FileResidency,
        now_ns: i64,
    ) -> Result<CasAttachResult, GDriveError> {
        let (key, dedup_on_put) = self.put_bytes(bytes, now_ns)?;
        let mut res = self.attach_file(file_id, &key, residency, now_ns)?;
        res.deduplicated = res.deduplicated || dedup_on_put;
        Ok(res)
    }

    /// Updates residency (`Cached` vs `PinnedOffline`) for a bound `file_id`.
    pub fn set_residency(
        &mut self,
        file_id: &str,
        residency: FileResidency,
    ) -> Result<(), GDriveError> {
        if let Some(binding) = self.bindings.get_mut(file_id) {
            binding.residency = residency;
            Ok(())
        } else {
            Err(GDriveError::NotFound(format!(
                "file_id {file_id} has no CAS binding"
            )))
        }
    }

    /// Detaches `file_id` from the CAS (decrements its blob's reference count and drops any
    /// dirty staging buffer for `file_id`). Physical blobs with `ref_count == 0` are reclaimed
    /// on the next [`CasStore::gc`].
    pub fn detach_file(&mut self, file_id: &str) -> bool {
        let removed_binding = self.bindings.remove(file_id).is_some();
        let removed_dirty = self.dirty_staging.remove(file_id).is_some();
        if removed_binding {
            self.recompute_ref_counts();
        }
        removed_binding || removed_dirty
    }

    /// Returns the current [`CasFileBinding`] for `file_id`, if present.
    pub fn binding(&self, file_id: &str) -> Option<&CasFileBinding> {
        self.bindings.get(file_id)
    }

    /// Returns the blob metadata for `key`, if stored.
    pub fn blob_meta(&self, key: &CasKey) -> Option<&CasBlobEntry> {
        self.blobs.get(&key.object_id())
    }

    /// Returns `true` if `file_id` currently has an uncommitted copy-on-write dirty staging buffer.
    pub fn is_dirty(&self, file_id: &str) -> bool {
        self.dirty_staging.contains_key(file_id)
    }

    /// Returns a slice of the uncommitted dirty staging bytes for `file_id`, if dirty.
    pub fn dirty_bytes(&self, file_id: &str) -> Option<&[u8]> {
        self.dirty_staging.get(file_id).map(Vec::as_slice)
    }

    /// Returns `true` if `file_id` can be served locally (either via dirty staging or a resident CAS blob).
    pub fn is_resident(&self, file_id: &str) -> bool {
        if self.dirty_staging.contains_key(file_id) {
            return true;
        }
        if let Some(binding) = self.bindings.get(file_id) {
            if let Some(ref key) = binding.key {
                return self.blob_path(key).exists();
            }
        }
        false
    }

    /// Reads the full logical bytes for `file_id` (dirty COW buffer if modified, else CAS blob)
    /// and updates `last_accessed_ns`.
    pub fn read_bytes(
        &mut self,
        file_id: &str,
        now_ns: i64,
    ) -> Result<Option<Vec<u8>>, GDriveError> {
        if let Some(binding) = self.bindings.get_mut(file_id) {
            binding.last_accessed_ns = now_ns;
        }
        if let Some(dirty) = self.dirty_staging.get(file_id) {
            return Ok(Some(dirty.clone()));
        }
        let Some(key) = self.bindings.get(file_id).and_then(|b| b.key.clone()) else {
            return Ok(None);
        };
        let path = self.blob_path(&key);
        if !path.exists() {
            return Ok(None);
        }
        let bytes = fs::read(&path)?;
        Ok(Some(bytes))
    }

    /// Reads a byte range `[offset, offset + len)` for `file_id` from dirty staging or CAS blob.
    pub fn read_range(
        &mut self,
        file_id: &str,
        offset: u64,
        len: usize,
        now_ns: i64,
    ) -> Result<Option<Vec<u8>>, GDriveError> {
        let Some(full) = self.read_bytes(file_id, now_ns)? else {
            return Ok(None);
        };
        if len == 0 {
            return Ok(Some(Vec::new()));
        }
        let start = usize::try_from(offset)
            .unwrap_or(full.len())
            .min(full.len());
        let end = start.saturating_add(len).min(full.len());
        Ok(Some(full.get(start..end).unwrap_or(&[]).to_vec()))
    }

    /// Stages a brand-new dirty file buffer (e.g. from VFS `create`) before first commit/upload.
    pub fn stage_new_dirty(
        &mut self,
        file_id: &str,
        initial_bytes: Vec<u8>,
        residency: FileResidency,
        now_ns: i64,
    ) -> Result<(), GDriveError> {
        if file_id.trim().is_empty() {
            return Err(GDriveError::InvalidFileId(file_id.to_string()));
        }
        self.dirty_staging
            .insert(file_id.to_string(), initial_bytes);
        self.bindings.insert(
            file_id.to_string(),
            CasFileBinding {
                file_id: file_id.to_string(),
                key: None,
                residency,
                locally_dirty: true,
                last_accessed_ns: now_ns,
            },
        );
        Ok(())
    }

    /// Initiates a copy-on-write edit for `file_id`, cloning its shared CAS blob (if any) into
    /// a private per-file staging buffer so sibling files sharing the same `CasKey` are untouched.
    pub fn begin_cow_edit(&mut self, file_id: &str, now_ns: i64) -> Result<(), GDriveError> {
        if self.dirty_staging.contains_key(file_id) {
            if let Some(binding) = self.bindings.get_mut(file_id) {
                binding.last_accessed_ns = now_ns;
                binding.locally_dirty = true;
            }
            return Ok(());
        }

        let base_bytes = if let Some(key) = self.bindings.get(file_id).and_then(|b| b.key.clone()) {
            let obj_id = key.object_id();
            if self
                .blobs
                .get(&obj_id)
                .map(|b| b.ref_count > 1)
                .unwrap_or(false)
            {
                self.cow_splits = self.cow_splits.saturating_add(1);
            }
            let path = self.blob_path(&key);
            if path.exists() {
                fs::read(&path)?
            } else {
                Vec::new()
            }
        } else {
            Vec::new()
        };

        self.dirty_staging.insert(file_id.to_string(), base_bytes);
        let entry = self
            .bindings
            .entry(file_id.to_string())
            .or_insert_with(|| CasFileBinding {
                file_id: file_id.to_string(),
                key: None,
                residency: FileResidency::Cached,
                locally_dirty: true,
                last_accessed_ns: now_ns,
            });
        entry.locally_dirty = true;
        entry.last_accessed_ns = now_ns;
        Ok(())
    }

    /// Writes `data` at byte `offset` into `file_id`'s private copy-on-write staging buffer,
    /// zero-extending gaps if `offset` exceeds the current length.
    ///
    /// Guarantees complete COW isolation: shared physical CAS blobs are NEVER modified in place.
    pub fn write_cow_at(
        &mut self,
        file_id: &str,
        offset: u64,
        data: &[u8],
        now_ns: i64,
    ) -> Result<usize, GDriveError> {
        self.begin_cow_edit(file_id, now_ns)?;
        let buf = self
            .dirty_staging
            .get_mut(file_id)
            .ok_or_else(|| GDriveError::NotFound(format!("dirty buffer for {file_id}")))?;

        let start = usize::try_from(offset).map_err(|_| {
            GDriveError::InvalidConfig("write offset exceeds addressable memory".to_string())
        })?;
        let end = start.checked_add(data.len()).ok_or_else(|| {
            GDriveError::InvalidConfig("write offset + length overflow".to_string())
        })?;
        if end > buf.len() {
            buf.resize(end, 0);
        }
        if let Some(dst) = buf.get_mut(start..end) {
            dst.copy_from_slice(data);
        }
        if let Some(binding) = self.bindings.get_mut(file_id) {
            binding.last_accessed_ns = now_ns;
            binding.locally_dirty = true;
        }
        Ok(data.len())
    }

    /// Truncates or zero-extends `file_id`'s private copy-on-write staging buffer to `new_size`.
    pub fn truncate_cow(
        &mut self,
        file_id: &str,
        new_size: u64,
        now_ns: i64,
    ) -> Result<(), GDriveError> {
        self.begin_cow_edit(file_id, now_ns)?;
        let target_len = usize::try_from(new_size).map_err(|_| {
            GDriveError::InvalidConfig("truncate size exceeds addressable memory".to_string())
        })?;
        let buf = self
            .dirty_staging
            .get_mut(file_id)
            .ok_or_else(|| GDriveError::NotFound(format!("dirty buffer for {file_id}")))?;
        buf.resize(target_len, 0);
        if let Some(binding) = self.bindings.get_mut(file_id) {
            binding.last_accessed_ns = now_ns;
            binding.locally_dirty = true;
        }
        Ok(())
    }

    /// Commits `file_id`'s dirty staging buffer into the deduplicated CAS, re-pointing `file_id`
    /// to its new `CasKey`, decrementing the previous blob's refcount, and clearing `locally_dirty`.
    pub fn commit_cow(
        &mut self,
        file_id: &str,
        now_ns: i64,
    ) -> Result<CasAttachResult, GDriveError> {
        let bytes = self
            .dirty_staging
            .remove(file_id)
            .ok_or_else(|| GDriveError::NotFound(format!("no dirty buffer for {file_id}")))?;
        let residency = self
            .bindings
            .get(file_id)
            .map(|b| b.residency)
            .unwrap_or(FileResidency::Cached);
        let res = self.put_and_attach(file_id, &bytes, residency, now_ns)?;
        if let Some(binding) = self.bindings.get_mut(file_id) {
            binding.locally_dirty = false;
            binding.last_accessed_ns = now_ns;
        }
        Ok(res)
    }

    /// Re-keys a file binding (and any dirty staging buffer) from `old_file_id` to `new_file_id`
    /// (used when a locally created VFS file receives its permanent Drive v3 `fileId` on flush).
    pub fn rekey_file_id(&mut self, old_file_id: &str, new_file_id: &str) {
        if old_file_id == new_file_id {
            return;
        }
        if let Some(mut binding) = self.bindings.remove(old_file_id) {
            binding.file_id = new_file_id.to_string();
            self.bindings.insert(new_file_id.to_string(), binding);
        }
        if let Some(buf) = self.dirty_staging.remove(old_file_id) {
            self.dirty_staging.insert(new_file_id.to_string(), buf);
        }
        self.recompute_ref_counts();
    }

    /// Aborts a copy-on-write dirty edit, discarding uncommitted bytes and restoring clean state.
    pub fn abort_cow(&mut self, file_id: &str) -> bool {
        let had_dirty = self.dirty_staging.remove(file_id).is_some();
        if let Some(binding) = self.bindings.get_mut(file_id) {
            binding.locally_dirty = false;
            if binding.key.is_none() {
                self.bindings.remove(file_id);
            }
        }
        had_dirty
    }

    /// Runs deterministic reference-counted garbage collection and optional LRU budget enforcement.
    ///
    /// Guarantees:
    /// 1. Any blob with `ref_count == 0` is deleted from disk immediately.
    /// 2. If `max_bytes` is `Some(limit)`, clean `Cached` file bindings are detached in strict
    ///    `(last_accessed_ns ASC, file_id ASC)` order until `physical_bytes <= limit`.
    /// 3. `PinnedOffline` and `locally_dirty` files are NEVER evicted.
    /// 4. A physical CAS blob is ONLY deleted from disk when its `ref_count` drops to `0`
    ///    (so if a shared blob is referenced by one clean `Cached` file and one `PinnedOffline`
    ///    or `locally_dirty` file, detaching the clean file leaves the physical blob intact!).
    pub fn gc(&mut self, max_bytes: Option<u64>) -> Result<CasGcReport, GDriveError> {
        self.recompute_ref_counts();
        let initial_physical_bytes = self.physical_bytes();
        let mut bytes_freed: u64 = 0;
        let mut unreferenced_blobs_reclaimed: usize = 0;
        let mut blobs_deleted: usize = 0;
        let mut evicted_file_ids: Vec<String> = Vec::new();
        let mut shared_blobs_retained: usize = 0;

        // Phase 1: Reclaim any already-unreferenced physical blobs (`ref_count == 0`).
        let zero_ref_ids: Vec<String> = self
            .blobs
            .iter()
            .filter(|(_, meta)| meta.ref_count == 0)
            .map(|(id, _)| id.clone())
            .collect();
        for obj_id in zero_ref_ids {
            if let Some(meta) = self.blobs.remove(&obj_id) {
                let path = self.blob_path(&meta.key);
                if path.exists() {
                    let _ = fs::remove_file(&path);
                }
                bytes_freed = bytes_freed.saturating_add(meta.size);
                unreferenced_blobs_reclaimed += 1;
                blobs_deleted += 1;
            }
        }

        // Identify strictly protected files (`PinnedOffline` or `locally_dirty`).
        let mut protected_pinned_ids: Vec<String> = Vec::new();
        let mut protected_dirty_ids: Vec<String> = Vec::new();
        let mut evictable: Vec<(i64, String)> = Vec::new();

        for (fid, binding) in &self.bindings {
            let is_dirty = binding.locally_dirty || self.dirty_staging.contains_key(fid);
            if binding.residency == FileResidency::PinnedOffline {
                protected_pinned_ids.push(fid.clone());
                if is_dirty {
                    protected_dirty_ids.push(fid.clone());
                }
                continue;
            }
            if is_dirty {
                protected_dirty_ids.push(fid.clone());
                continue;
            }
            if binding.residency == FileResidency::Cached && binding.key.is_some() {
                evictable.push((binding.last_accessed_ns, fid.clone()));
            }
        }
        protected_pinned_ids.sort();
        protected_dirty_ids.sort();
        evictable.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

        // Phase 2: Enforce `max_bytes` physical budget in strict deterministic LRU order.
        if let Some(limit) = max_bytes {
            let mut current_physical = self.physical_bytes();
            let mut retained_shared_seen: BTreeSet<String> = BTreeSet::new();

            for (_, fid) in evictable {
                if current_physical <= limit {
                    break;
                }
                let Some(binding) = self.bindings.remove(&fid) else {
                    continue;
                };
                evicted_file_ids.push(fid);
                if let Some(ref key) = binding.key {
                    let obj_id = key.object_id();
                    if let Some(meta) = self.blobs.get_mut(&obj_id) {
                        meta.ref_count = meta.ref_count.saturating_sub(1);
                        if meta.ref_count == 0 {
                            let sz = meta.size;
                            let path = self.blob_path(key);
                            if path.exists() {
                                let _ = fs::remove_file(&path);
                            }
                            self.blobs.remove(&obj_id);
                            current_physical = current_physical.saturating_sub(sz);
                            bytes_freed = bytes_freed.saturating_add(sz);
                            blobs_deleted += 1;
                        } else {
                            retained_shared_seen.insert(obj_id);
                        }
                    }
                }
            }
            shared_blobs_retained = retained_shared_seen.len();
        }

        self.recompute_ref_counts();
        let final_physical_bytes = self.physical_bytes();
        let budget_satisfied = max_bytes.is_none_or(|limit| final_physical_bytes <= limit);

        Ok(CasGcReport {
            limit_bytes: max_bytes,
            initial_physical_bytes,
            final_physical_bytes,
            bytes_freed,
            unreferenced_blobs_reclaimed,
            blobs_deleted,
            evicted_file_ids,
            protected_pinned_ids,
            protected_dirty_ids,
            shared_blobs_retained,
            budget_satisfied,
        })
    }

    /// Re-hashes every physical CAS blob on disk and verifies both MD5 and SHA-256 against its key.
    /// Returns the number of verified physical blobs.
    pub fn verify_integrity(&self) -> Result<usize, GDriveError> {
        let mut verified = 0usize;
        for meta in self.blobs.values() {
            let path = self.blob_path(&meta.key);
            if !path.exists() {
                return Err(GDriveError::NotFound(format!(
                    "missing CAS blob on disk: {}",
                    meta.key.object_id()
                )));
            }
            let bytes = fs::read(&path)?;
            let actual = CasKey::from_bytes(&bytes);
            if actual.md5_hex != meta.key.md5_hex {
                return Err(GDriveError::ChecksumMismatch {
                    file_id: meta.key.object_id(),
                    expected: meta.key.md5_hex.clone(),
                    actual: actual.md5_hex,
                });
            }
            if actual.sha256_hex != meta.key.sha256_hex {
                return Err(GDriveError::ChecksumMismatch {
                    file_id: meta.key.object_id(),
                    expected: meta.key.sha256_hex.clone(),
                    actual: actual.sha256_hex,
                });
            }
            verified += 1;
        }
        Ok(verified)
    }

    /// Scans all physical CAS blobs on disk for bit-rot, truncation, or missing objects.
    ///
    /// Returns `(blobs_scanned, corrupt_object_ids, affected_clean_file_ids)`.
    /// When `repair == true`, removes corrupt physical blobs from disk and dehydrates clean
    /// bindings referencing them to `CloudStub` while strictly protecting dirty staged files.
    pub fn scrub_blobs(
        &mut self,
        repair: bool,
    ) -> Result<(usize, Vec<String>, Vec<String>), GDriveError> {
        let mut scanned = 0usize;
        let mut corrupt_ids: BTreeSet<String> = BTreeSet::new();

        for (obj_id, meta) in &self.blobs {
            scanned += 1;
            let path = self.blob_path(&meta.key);
            if !path.exists() {
                corrupt_ids.insert(obj_id.clone());
                continue;
            }
            match fs::read(&path) {
                Ok(bytes) => {
                    let actual = CasKey::from_bytes(&bytes);
                    if (bytes.len() as u64) != meta.size
                        || actual.md5_hex != meta.key.md5_hex
                        || actual.sha256_hex != meta.key.sha256_hex
                    {
                        corrupt_ids.insert(obj_id.clone());
                    }
                }
                Err(_) => {
                    corrupt_ids.insert(obj_id.clone());
                }
            }
        }

        let mut affected_clean_file_ids: BTreeSet<String> = BTreeSet::new();
        for (fid, binding) in &mut self.bindings {
            let Some(ref key) = binding.key else {
                continue;
            };
            if corrupt_ids.contains(&key.object_id()) {
                let is_dirty = binding.locally_dirty || self.dirty_staging.contains_key(fid);
                if !is_dirty {
                    affected_clean_file_ids.insert(fid.clone());
                    if repair {
                        binding.key = None;
                        if binding.residency == FileResidency::Cached {
                            binding.residency = FileResidency::CloudStub;
                        }
                    }
                }
            }
        }

        if repair && !corrupt_ids.is_empty() {
            for obj_id in &corrupt_ids {
                if let Some(meta) = self.blobs.remove(obj_id) {
                    let path = self.blob_path(&meta.key);
                    if path.exists() {
                        let _ = fs::remove_file(&path);
                    }
                }
            }
            self.recompute_ref_counts();
            self.save_index()?;
        }

        Ok((
            scanned,
            corrupt_ids.into_iter().collect(),
            affected_clean_file_ids.into_iter().collect(),
        ))
    }

    /// Returns aggregate deduplication and residency statistics.
    pub fn stats(&self) -> CasStats {
        let physical_bytes = self.physical_bytes();
        let mut logical_bytes: u64 = 0;
        let mut total_file_refs: usize = 0;
        let mut dirty_files: usize = 0;
        let mut pinned_files: usize = 0;

        for (fid, binding) in &self.bindings {
            if binding.residency == FileResidency::PinnedOffline {
                pinned_files += 1;
            }
            if binding.locally_dirty || self.dirty_staging.contains_key(fid) {
                dirty_files += 1;
            }
            if let Some(dirty) = self.dirty_staging.get(fid) {
                logical_bytes = logical_bytes.saturating_add(dirty.len() as u64);
                total_file_refs += 1;
            } else if let Some(ref key) = binding.key {
                if let Some(meta) = self.blobs.get(&key.object_id()) {
                    logical_bytes = logical_bytes.saturating_add(meta.size);
                    total_file_refs += 1;
                }
            }
        }

        let dedup_saved_bytes = logical_bytes.saturating_sub(physical_bytes);
        CasStats {
            unique_blobs: self.blobs.len(),
            total_file_refs,
            physical_bytes,
            logical_bytes,
            dedup_saved_bytes,
            dirty_files,
            pinned_files,
            dedup_hits: self.dedup_hits,
            cow_splits: self.cow_splits,
        }
    }

    fn physical_bytes(&self) -> u64 {
        self.blobs
            .values()
            .map(|b| b.size)
            .fold(0u64, u64::saturating_add)
    }

    fn recompute_ref_counts(&mut self) {
        for meta in self.blobs.values_mut() {
            meta.ref_count = 0;
        }
        for binding in self.bindings.values() {
            if let Some(ref key) = binding.key {
                if let Some(meta) = self.blobs.get_mut(&key.object_id()) {
                    meta.ref_count += 1;
                }
            }
        }
    }
}
