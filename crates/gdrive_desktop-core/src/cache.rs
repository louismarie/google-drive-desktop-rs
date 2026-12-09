use crate::db::DbItemRecord;
use crate::error::GDriveError;
use crate::model::{DriveFile, FileResidency, MIME_FOLDER, MIME_SHORTCUT};
use crate::workspace::WorkspaceKind;
use serde::{Deserialize, Serialize};

/// On-disk lightweight placeholder written for dehydrated `CloudStub` entries in Stream Files mode.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CloudStubMarker {
    pub gdrive_stream_stub: bool,
    pub file_id: String,
    pub remote_name: String,
    pub size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub md5_checksum: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<u64>,
}

/// Renders a deterministic JSON cloud-stub placeholder for a dehydrated remote file.
pub fn render_cloud_stub(file: &DriveFile) -> Result<String, GDriveError> {
    let marker = CloudStubMarker {
        gdrive_stream_stub: true,
        file_id: file.id.clone(),
        remote_name: file.name.clone(),
        size: file.size,
        md5_checksum: file.md5_checksum.clone(),
        version: file.version,
    };
    Ok(serde_json::to_string(&marker)?)
}

/// Attempts to parse `bytes` as a Stream Files [`CloudStubMarker`].
/// Returns `None` for any real user file content.
pub fn parse_cloud_stub(bytes: &[u8]) -> Option<CloudStubMarker> {
    // Cloud stubs are tiny metadata markers; avoid parsing large binary payloads.
    if bytes.is_empty() || bytes.len() > 8 * 1024 {
        return None;
    }
    let marker: CloudStubMarker = serde_json::from_slice(bytes).ok()?;
    if marker.gdrive_stream_stub && !marker.file_id.trim().is_empty() {
        Some(marker)
    } else {
        None
    }
}

/// Result returned after hydrating (or pinning) a file in Stream Files mode.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HydrationReport {
    pub file_id: String,
    pub local_rel_path: String,
    pub bytes_written: u64,
    pub md5_hex: String,
    pub sha256_hex: String,
    pub residency: FileResidency,
    pub resumed_from_offset: u64,
    pub restarted_due_to_version_change: bool,
    pub already_hydrated: bool,
}

/// Deterministic LRU eviction plan computed over persisted SQLite item rows.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CacheEvictionReport {
    pub limit_bytes: u64,
    pub initial_resident_bytes: u64,
    pub final_resident_bytes: u64,
    pub final_evictable_cached_bytes: u64,
    pub protected_bytes: u64,
    pub bytes_freed: u64,
    pub evicted_file_ids: Vec<String>,
    pub protected_pinned_ids: Vec<String>,
    pub protected_dirty_ids: Vec<String>,
    pub budget_satisfied: bool,
}

/// Computes a strictly deterministic LRU cache eviction plan under `limit_bytes`.
///
/// Safety guarantees:
/// - `PinnedOffline` items are NEVER evicted.
/// - `locally_dirty == true` items are NEVER evicted (zero data loss!).
/// - `CloudStub`, trashed items, folders, Workspace docs, and shortcuts are skipped.
/// - Clean `Cached` items are evicted in strict `(last_accessed_ns ASC, file_id ASC)` order
///   until `final_resident_bytes <= limit_bytes` or no clean cached candidates remain.
pub fn plan_lru_eviction(items: &[DbItemRecord], limit_bytes: u64) -> CacheEvictionReport {
    let mut protected_pinned_ids = Vec::new();
    let mut protected_dirty_ids = Vec::new();
    let mut protected_bytes: u64 = 0;
    let mut candidates: Vec<&DbItemRecord> = Vec::new();

    for item in items {
        if item.trashed
            || item.mime_type == MIME_FOLDER
            || item.mime_type == MIME_SHORTCUT
            || WorkspaceKind::from_mime(&item.mime_type).is_some()
        {
            continue;
        }
        let resident_sz = item
            .cached_bytes
            .max(if item.residency == FileResidency::CloudStub {
                0
            } else {
                item.size
            });

        if item.residency == FileResidency::PinnedOffline {
            protected_pinned_ids.push(item.file_id.clone());
            protected_bytes = protected_bytes.saturating_add(resident_sz);
            if item.locally_dirty {
                protected_dirty_ids.push(item.file_id.clone());
            }
            continue;
        }

        if item.locally_dirty {
            protected_dirty_ids.push(item.file_id.clone());
            protected_bytes = protected_bytes.saturating_add(resident_sz);
            continue;
        }

        if item.residency == FileResidency::Cached {
            candidates.push(item);
        }
    }

    protected_pinned_ids.sort();
    protected_dirty_ids.sort();

    // Strict deterministic LRU order: oldest `last_accessed_ns` first, tie-break by `file_id ASC`.
    candidates.sort_by(|a, b| {
        a.last_accessed_ns
            .cmp(&b.last_accessed_ns)
            .then_with(|| a.file_id.cmp(&b.file_id))
    });

    let evictable_initial: u64 = candidates
        .iter()
        .map(|c| c.cached_bytes.max(c.size))
        .fold(0u64, u64::saturating_add);
    let initial_resident_bytes = protected_bytes.saturating_add(evictable_initial);

    let mut current_resident = initial_resident_bytes;
    let mut remaining_evictable = evictable_initial;
    let mut bytes_freed: u64 = 0;
    let mut evicted_file_ids = Vec::new();

    for cand in candidates {
        if current_resident <= limit_bytes {
            break;
        }
        let sz = cand.cached_bytes.max(cand.size);
        evicted_file_ids.push(cand.file_id.clone());
        current_resident = current_resident.saturating_sub(sz);
        remaining_evictable = remaining_evictable.saturating_sub(sz);
        bytes_freed = bytes_freed.saturating_add(sz);
    }

    CacheEvictionReport {
        limit_bytes,
        initial_resident_bytes,
        final_resident_bytes: current_resident,
        final_evictable_cached_bytes: remaining_evictable,
        protected_bytes,
        bytes_freed,
        evicted_file_ids,
        protected_pinned_ids,
        protected_dirty_ids,
        budget_satisfied: current_resident <= limit_bytes,
    }
}
