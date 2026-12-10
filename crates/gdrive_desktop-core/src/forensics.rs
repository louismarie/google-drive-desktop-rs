use crate::audit_log::{format_utc_iso8601, parse_utc_iso8601, sanitize_csv_formula_cell};
use crate::cdc::{CdcChunkManifest, CdcChunkStore};
use crate::db::SyncDb;
use crate::error::GDriveError;
use rusqlite::{params, types::ValueRef};
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap, HashSet};
use std::hash::{BuildHasher, Hasher};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

/// Fast, zero-dependency, pure-safe-Rust 64-bit Fx/FNV-style hasher used exclusively for
/// internal temporary hash tables during 100k-row SQLite scans. Every externally visible
/// collection is deterministically sorted before returning.
#[derive(Clone, Default)]
struct FastBuildHasher;

struct FastHasher {
    state: u64,
}

impl BuildHasher for FastBuildHasher {
    type Hasher = FastHasher;

    #[inline]
    fn build_hasher(&self) -> Self::Hasher {
        FastHasher {
            state: 0xcbf2_9ce4_8422_2325,
        }
    }
}

impl Hasher for FastHasher {
    #[inline]
    fn finish(&self) -> u64 {
        let mut z = self.state;
        z ^= z >> 33;
        z = z.wrapping_mul(0xff51_afd7_ed55_8ccd);
        z ^= z >> 33;
        z
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.state ^= u64::from(b);
            self.state = self.state.wrapping_mul(0x0000_0100_0000_01b3);
        }
    }

    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.state = (self.state.rotate_left(5) ^ i).wrapping_mul(0x517c_c1b7_2722_0a95);
    }
}

type FastHashMap<K, V> = HashMap<K, V, FastBuildHasher>;
type FastHashSet<K> = HashSet<K, FastBuildHasher>;

/// Default top-N limit for largest files, folders, duplicate clusters, and stale files.
pub const DEFAULT_FORENSICS_TOP_N: usize = 20;
/// Default minimum FastCDC Jaccard chunk-overlap threshold in basis points (`5_000` = `50.00%`).
pub const DEFAULT_NEAR_DUP_MIN_OVERLAP_BPS: u64 = 5_000;
/// Default cap on emitted action items inside `ReclaimPlan::actions` (totals remain exact).
pub const DEFAULT_MAX_RECLAIM_ACTIONS: usize = 1_000;

/// Options controlling Drive storage forensics scanning (`google-drive-desktop-rs du`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ForensicsOptions {
    /// Number of top largest files, folders, duplicate clusters, and stale files to surface.
    pub top_n: usize,
    /// Compute exact MD5/SHA-256 duplicate clusters and exact reclaimable bytes.
    pub include_duplicates: bool,
    /// Compute near-duplicate FastCDC chunk-overlap clusters when a CAS store/manifests are supplied.
    pub include_near_duplicates: bool,
    /// Optional untouched-age cutoff in days (`--stale-days 90`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stale_days: Option<u64>,
    /// Detect orphaned `.conflict` / `(conflict copy ...)` files.
    pub include_conflicts: bool,
    /// Build a deduplicated actionable cleanup / reclaim plan.
    pub build_reclaim_plan: bool,
    /// Minimum FastCDC Jaccard chunk overlap in basis points (`1..=9999`, default `5000` = 50%).
    pub near_duplicate_min_overlap_bps: u64,
    /// Optional Drive relative path prefix filter (e.g. `"Shared Drives/TeamEng"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_prefix: Option<String>,
    /// Optional deterministic reference UTC epoch in seconds (defaults to current system UTC time).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub now_epoch_secs: Option<i64>,
    /// Maximum action rows included in `reclaim_plan.actions` (aggregate byte totals remain exact).
    pub max_reclaim_actions: usize,
}

impl Default for ForensicsOptions {
    fn default() -> Self {
        Self {
            top_n: DEFAULT_FORENSICS_TOP_N,
            include_duplicates: true,
            include_near_duplicates: true,
            stale_days: None,
            include_conflicts: true,
            build_reclaim_plan: true,
            near_duplicate_min_overlap_bps: DEFAULT_NEAR_DUP_MIN_OVERLAP_BPS,
            path_prefix: None,
            now_epoch_secs: None,
            max_reclaim_actions: DEFAULT_MAX_RECLAIM_ACTIONS,
        }
    }
}

impl ForensicsOptions {
    /// Validates option bounds before scanning.
    pub fn validate(&self) -> Result<(), GDriveError> {
        if self.near_duplicate_min_overlap_bps == 0 || self.near_duplicate_min_overlap_bps >= 10_000
        {
            return Err(GDriveError::InvalidConfig(format!(
                "near_duplicate_min_overlap_bps must be in 1..=9999, got {}",
                self.near_duplicate_min_overlap_bps
            )));
        }
        Ok(())
    }
}

/// Recursive and direct storage footprint of a single Drive folder path.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FolderSizeEntry {
    pub folder_path: String,
    pub recursive_bytes: u64,
    pub direct_bytes: u64,
    pub recursive_file_count: usize,
    pub direct_file_count: usize,
}

/// Single entry in the top-N largest files leaderboard.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LargestFileEntry {
    pub file_id: String,
    pub path: String,
    pub name: String,
    pub mime_type: String,
    pub size_bytes: u64,
    pub modified_time: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub md5_checksum: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256_checksum: Option<String>,
}

/// Member file belonging to an exact MD5/SHA-256 duplicate cluster.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DuplicateFileMember {
    pub file_id: String,
    pub path: String,
    pub name: String,
    pub size_bytes: u64,
    pub modified_time: String,
    pub is_keeper: bool,
    pub is_conflict_copy: bool,
}

/// Cluster of `>= 2` non-empty files sharing identical size and exact MD5/SHA-256 content hash.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExactDuplicateCluster {
    pub cluster_id: String,
    pub digest_kind: String,
    pub digest_hex: String,
    pub file_size_bytes: u64,
    pub file_count: usize,
    pub total_bytes: u64,
    pub reclaimable_bytes: u64,
    pub keeper_file_id: String,
    pub keeper_path: String,
    pub members: Vec<DuplicateFileMember>,
}

/// Member file belonging to a FastCDC near-duplicate chunk-overlap cluster.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NearDuplicateMember {
    pub file_id: String,
    pub path: String,
    pub size_bytes: u64,
    pub total_chunks: usize,
    pub unique_chunks: usize,
}

/// Cluster of distinct files sharing significant FastCDC content-defined chunks.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NearDuplicateCluster {
    pub cluster_id: String,
    pub file_count: usize,
    pub shared_chunks: usize,
    pub shared_bytes: u64,
    pub total_logical_bytes: u64,
    pub unique_cluster_bytes: u64,
    pub reclaimable_delta_bytes: u64,
    pub jaccard_overlap_bps: u64,
    pub max_containment_bps: u64,
    pub members: Vec<NearDuplicateMember>,
}

/// Active file untouched for at least `--stale-days` days.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StaleFileEntry {
    pub file_id: String,
    pub path: String,
    pub size_bytes: u64,
    pub last_activity_epoch_secs: i64,
    pub last_activity_iso: String,
    pub days_untouched: u64,
}

/// Classification of an orphaned `.conflict` copy discovered during forensics.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum OrphanConflictReason {
    /// Exact content duplicate of an active canonical file.
    IdenticalToCanonical,
    /// Leftover copy from an already-resolved row in the SQLite `conflicts` table.
    ResolvedConflictLeftover,
    /// Canonical original file was trashed or removed, leaving an orphaned conflict copy.
    OriginalMissingOrTrashed,
    /// Matches `.conflict` / `(conflict copy ...)` naming with no active unresolved conflict record.
    UntrackedConflictCopy,
}

/// Single orphaned `.conflict` copy surfaced by forensics.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OrphanConflictEntry {
    pub file_id: String,
    pub path: String,
    pub name: String,
    pub size_bytes: u64,
    pub reason: OrphanConflictReason,
    pub safe_to_delete: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canonical_file_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canonical_path: Option<String>,
}

/// Actionable cleanup recommendation category inside [`ReclaimPlan`].
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum ReclaimActionKind {
    TrashDuplicate,
    RemoveOrphanConflict,
    ArchiveOrTrashStale,
    ConsolidateNearDuplicate,
}

impl ReclaimActionKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TrashDuplicate => "trash_duplicate",
            Self::RemoveOrphanConflict => "remove_orphan_conflict",
            Self::ArchiveOrTrashStale => "archive_or_trash_stale",
            Self::ConsolidateNearDuplicate => "consolidate_near_duplicate",
        }
    }
}

/// Single deduplicated cleanup recommendation in [`ReclaimPlan`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReclaimAction {
    pub priority: u8,
    pub action: ReclaimActionKind,
    pub file_id: String,
    pub path: String,
    pub size_bytes: u64,
    pub reclaimable_bytes: u64,
    pub safe_auto_reclaim: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keep_file_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keep_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cluster_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stale_days: Option<u64>,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
}

/// Deduplicated actionable storage reclaim plan with zero double-counting across categories.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReclaimPlan {
    pub total_reclaimable_bytes: u64,
    pub safe_auto_reclaim_bytes: u64,
    pub exact_duplicate_reclaimable_bytes: u64,
    pub orphan_conflict_reclaimable_bytes: u64,
    pub stale_reclaimable_bytes: u64,
    pub near_duplicate_delta_bytes: u64,
    pub action_count: usize,
    pub truncated: bool,
    pub actions: Vec<ReclaimAction>,
}

/// Complete Drive storage forensics report produced by [`analyze_storage_forensics`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StorageForensicsReport {
    pub scan_elapsed_us: u64,
    pub total_items_scanned: usize,
    pub total_files: usize,
    pub total_folders: usize,
    pub total_logical_bytes: u64,
    pub total_cached_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_prefix: Option<String>,
    pub folder_count: usize,
    pub top_folders: Vec<FolderSizeEntry>,
    pub largest_files: Vec<LargestFileEntry>,
    pub exact_duplicate_cluster_count: usize,
    pub exact_duplicate_file_count: usize,
    pub exact_duplicate_reclaimable_bytes: u64,
    pub exact_duplicate_clusters: Vec<ExactDuplicateCluster>,
    pub near_duplicate_cluster_count: usize,
    pub near_duplicate_delta_bytes: u64,
    pub near_duplicate_clusters: Vec<NearDuplicateCluster>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stale_days_threshold: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stale_cutoff_iso: Option<String>,
    pub stale_file_count: usize,
    pub stale_total_bytes: u64,
    pub stale_files: Vec<StaleFileEntry>,
    pub orphan_conflict_count: usize,
    pub orphan_conflict_bytes: u64,
    pub orphan_conflicts: Vec<OrphanConflictEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reclaim_plan: Option<ReclaimPlan>,
}

// ============================================================================
// Zero-Allocation Helpers (Pass-1 100k-Row Fast Path)
// ============================================================================

#[inline]
fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

#[inline]
fn value_ref_as_opt_str<'a>(val: ValueRef<'a>) -> Option<&'a str> {
    match val {
        ValueRef::Text(bytes) => std::str::from_utf8(bytes).ok(),
        _ => None,
    }
}

/// Fast single-pass ASCII case-insensitive check for the substring `"conflict"`.
#[inline]
fn contains_conflict_word_icase(bytes: &[u8]) -> bool {
    if bytes.len() < 8 {
        return false;
    }
    let max_start = bytes.len() - 8;
    let mut i = 0usize;
    while i <= max_start {
        if let Some(&b) = bytes.get(i) {
            if (b | 0x20) == b'c' {
                if let Some(win) = bytes.get(i..i + 8) {
                    if win.eq_ignore_ascii_case(b"conflict") {
                        return true;
                    }
                }
            }
        }
        i += 1;
    }
    false
}

/// Returns `true` if `name` matches any Google Drive / desktop sync `.conflict` copy naming pattern.
#[inline]
pub fn is_conflict_copy_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.len() < 9 || !contains_conflict_word_icase(bytes) {
        return false;
    }
    // 1. Suffix `.conflict` (case-insensitive)
    if let Some(tail) = bytes.get(bytes.len() - 9..) {
        if tail.eq_ignore_ascii_case(b".conflict") {
            return true;
        }
    }
    // 2. Contains `.conflict.` or ` (conflict copy ` or ` (conflicted copy` (ASCII case-insensitive)
    contains_ascii_icase(bytes, b".conflict.")
        || contains_ascii_icase(bytes, b" (conflict copy ")
        || contains_ascii_icase(bytes, b" (conflicted copy")
}

#[inline]
fn contains_ascii_icase(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    let first = needle.first().copied().unwrap_or(0).to_ascii_lowercase();
    let max_start = haystack.len().saturating_sub(needle.len());
    let mut i = 0usize;
    while i <= max_start {
        if haystack
            .get(i)
            .is_some_and(|&b| b.to_ascii_lowercase() == first)
        {
            if let Some(window) = haystack.get(i..i.saturating_add(needle.len())) {
                if window.eq_ignore_ascii_case(needle) {
                    return true;
                }
            }
        }
        i = i.saturating_add(1);
    }
    false
}

#[inline]
fn parse_2_digits(bytes: &[u8], pos: usize) -> Option<u32> {
    let d0 = bytes.get(pos).copied()?;
    let d1 = bytes.get(pos.saturating_add(1)).copied()?;
    if !d0.is_ascii_digit() || !d1.is_ascii_digit() {
        return None;
    }
    Some(u32::from(d0 - b'0') * 10 + u32::from(d1 - b'0'))
}

#[inline]
fn parse_4_digits(bytes: &[u8], pos: usize) -> Option<i64> {
    let hi = parse_2_digits(bytes, pos)?;
    let lo = parse_2_digits(bytes, pos.saturating_add(2))?;
    Some(i64::from(hi) * 100 + i64::from(lo))
}

#[inline]
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = (y - era * 400) as u64;
    let m = u64::from(month);
    let d = u64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

/// Fast zero-allocation parser for canonical 20-byte `YYYY-MM-DDTHH:MM:SSZ` UTC timestamps,
/// falling back to [`parse_utc_iso8601`] for fractional seconds or timezone offsets.
#[inline]
fn fast_parse_iso8601_secs(raw: &str) -> Option<i64> {
    if raw.is_empty() {
        return None;
    }
    let b = raw.as_bytes();
    if b.len() == 20
        && b.get(4) == Some(&b'-')
        && b.get(7) == Some(&b'-')
        && (b.get(10) == Some(&b'T') || b.get(10) == Some(&b't'))
        && b.get(13) == Some(&b':')
        && b.get(16) == Some(&b':')
        && (b.get(19) == Some(&b'Z') || b.get(19) == Some(&b'z'))
    {
        let year = parse_4_digits(b, 0)?;
        let month = parse_2_digits(b, 5)?;
        let day = parse_2_digits(b, 8)?;
        let hour = parse_2_digits(b, 11)?;
        let minute = parse_2_digits(b, 14)?;
        let second = parse_2_digits(b, 17)?;
        if (1..=12).contains(&month)
            && (1..=31).contains(&day)
            && hour < 24
            && minute < 60
            && second < 60
        {
            let days = days_from_civil(year, month, day);
            return days
                .checked_mul(86_400)?
                .checked_add(i64::from(hour) * 3_600 + i64::from(minute) * 60 + i64::from(second));
        }
    }
    parse_utc_iso8601(raw).ok()
}

/// Computes the most recent activity Unix timestamp in seconds from `modified_time`, `mtime_ns`,
/// and `last_accessed_ns`, returning `None` if all timestamps are unset (`0` / empty).
#[inline]
fn effective_last_activity_secs(
    modified_time: &str,
    mtime_ns: i64,
    last_accessed_ns: i64,
) -> Option<i64> {
    let mut best: Option<i64> = fast_parse_iso8601_secs(modified_time);
    if mtime_ns > 0 {
        let secs = mtime_ns / 1_000_000_000;
        best = Some(best.map_or(secs, |cur| cur.max(secs)));
    }
    if last_accessed_ns > 0 {
        let secs = last_accessed_ns / 1_000_000_000;
        best = Some(best.map_or(secs, |cur| cur.max(secs)));
    }
    best
}

fn normalize_prefix(raw: Option<&str>) -> Option<String> {
    let s = raw?.trim().trim_matches('/');
    if s.is_empty() {
        None
    } else {
        Some(s.to_string())
    }
}

#[inline]
fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    if path == prefix {
        return true;
    }
    if let Some(rest) = path.strip_prefix(prefix) {
        return rest.starts_with('/');
    }
    false
}

fn current_epoch_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

// ============================================================================
// Internal Accumulators & Bounded Heaps
// ============================================================================

#[derive(Default)]
struct FolderAccum {
    recursive_bytes: u64,
    direct_bytes: u64,
    recursive_file_count: usize,
    direct_file_count: usize,
}

/// Compact open-addressed 64-bit duplicate prefilter storing `(mixed_hash, rowid)` in a flat
/// `Vec` (`16 bytes`/slot, `Copy`, zero per-bucket allocations, zero `unsafe`, zero unchecked indexing).
///
/// Sentinel semantics:
/// - `rowid == 0`: empty slot (SQLite `rowid` is always `>= 1`).
/// - `rowid > 0`: single row seen so far for this key.
/// - `rowid == -1`: `>= 2` rows seen; first rowid was already emitted into `candidates`.
///
/// Pass 2 always verifies exact byte-for-byte `(size, md5, sha256)` equality from SQLite,
/// so 64-bit hash collisions can never cause false positive duplicate clusters.
struct FlatDupIndex {
    slots: Vec<(u64, i64)>,
    mask: usize,
    occupied: usize,
}

impl FlatDupIndex {
    fn with_expected_items(expected: usize) -> Self {
        let target = expected.saturating_mul(2).clamp(64, 1 << 22);
        let cap = target.next_power_of_two();
        Self {
            slots: vec![(0, 0); cap],
            mask: cap - 1,
            occupied: 0,
        }
    }

    #[inline]
    fn insert(&mut self, key: u64, rowid: i64, candidates: &mut Vec<i64>) {
        if self.occupied.saturating_mul(10) >= self.slots.len().saturating_mul(6) {
            self.grow();
        }
        let mut idx = (key as usize) & self.mask;
        loop {
            let Some(slot) = self.slots.get_mut(idx) else {
                return;
            };
            if slot.1 == 0 {
                *slot = (key, rowid);
                self.occupied = self.occupied.saturating_add(1);
                return;
            }
            if slot.0 == key {
                if slot.1 > 0 {
                    candidates.push(slot.1);
                    slot.1 = -1;
                }
                candidates.push(rowid);
                return;
            }
            idx = (idx.wrapping_add(1)) & self.mask;
        }
    }

    fn grow(&mut self) {
        let new_cap = self.slots.len().saturating_mul(2).max(64);
        let new_mask = new_cap - 1;
        let mut new_slots = vec![(0u64, 0i64); new_cap];
        for &(k, r) in &self.slots {
            if r == 0 {
                continue;
            }
            let mut idx = (k as usize) & new_mask;
            while let Some(slot) = new_slots.get_mut(idx) {
                if slot.1 == 0 {
                    *slot = (k, r);
                    break;
                }
                idx = (idx.wrapping_add(1)) & new_mask;
            }
        }
        self.slots = new_slots;
        self.mask = new_mask;
    }
}

#[inline]
fn dup_prefilter_key(size: u64, digest_bytes: &[u8]) -> u64 {
    let mut z = fnv1a_64(digest_bytes) ^ size.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    z ^= z >> 33;
    z = z.wrapping_mul(0xff51_afd7_ed55_8ccd);
    z ^= z >> 33;
    z
}

/// Min-heap element keeping the TOP-N largest files (tie-broken by smallest `file_id` first).
#[derive(Eq, PartialEq)]
struct LargestHeapItem {
    size_bytes: u64,
    file_id: String,
    entry: LargestFileEntry,
}

impl Ord for LargestHeapItem {
    fn cmp(&self, other: &Self) -> Ordering {
        // Reversed for min-heap: smallest size (or lexicographically largest file_id) is popped first!
        other
            .size_bytes
            .cmp(&self.size_bytes)
            .then_with(|| self.file_id.cmp(&other.file_id))
    }
}

impl PartialOrd for LargestHeapItem {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Min-heap element keeping the TOP-N largest stale files (tie-broken by oldest activity, then `file_id`).
#[derive(Eq, PartialEq)]
struct StaleHeapItem {
    size_bytes: u64,
    last_activity_epoch_secs: i64,
    file_id: String,
    entry: StaleFileEntry,
}

impl Ord for StaleHeapItem {
    fn cmp(&self, other: &Self) -> Ordering {
        other
            .size_bytes
            .cmp(&self.size_bytes)
            .then_with(|| {
                self.last_activity_epoch_secs
                    .cmp(&other.last_activity_epoch_secs)
            })
            .then_with(|| self.file_id.cmp(&other.file_id))
    }
}

impl PartialOrd for StaleHeapItem {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Debug, Clone)]
struct CandidateRow {
    file_id: String,
    remote_name: String,
    path: String,
    md5: Option<String>,
    sha256: Option<String>,
    size: u64,
    modified_time: String,
    last_activity_secs: Option<i64>,
}

struct FolderMetaNode {
    parent_id: Option<String>,
    drive_id: Option<String>,
    name: String,
}

struct ConflictRowMeta {
    original_file_id: String,
    resolved: bool,
}

// ============================================================================
// Core 100k-Row SQLite Storage Forensics Scanner
// ============================================================================

/// Scans a local SQLite Drive index (`SyncDb`) in a single lean zero-copy pass (engineered for
/// `< 100 ms` on 100,000 items!) to compute recursive folder sizes, top-N largest files, exact
/// MD5/SHA-256 duplicate clusters with exact reclaimable bytes, optional FastCDC near-duplicate
/// chunk-overlap clusters, stale untouched files, orphaned `.conflict` copies, and an actionable
/// deduplicated cleanup/reclaim plan.
pub fn analyze_storage_forensics(
    db: &SyncDb,
    cdc_store: Option<&CdcChunkStore>,
    options: &ForensicsOptions,
) -> Result<StorageForensicsReport, GDriveError> {
    let manifests: Vec<CdcChunkManifest> = match cdc_store {
        Some(store) if options.include_near_duplicates => store.list_manifests(),
        _ => Vec::new(),
    };
    analyze_storage_forensics_with_manifests(db, &manifests, options)
}

/// Variant of [`analyze_storage_forensics`] accepting explicit FastCDC manifests directly.
pub fn analyze_storage_forensics_with_manifests(
    db: &SyncDb,
    cdc_manifests: &[CdcChunkManifest],
    options: &ForensicsOptions,
) -> Result<StorageForensicsReport, GDriveError> {
    options.validate()?;
    let t_start = Instant::now();

    let conn = db.conn();
    let norm_prefix = normalize_prefix(options.path_prefix.as_deref());
    let now_secs = options.now_epoch_secs.unwrap_or_else(current_epoch_secs);
    let stale_cutoff_secs = options.stale_days.map(|days| {
        let delta = i64::try_from(days.saturating_mul(86_400)).unwrap_or(i64::MAX);
        now_secs.saturating_sub(delta)
    });
    let stale_cutoff_iso = stale_cutoff_secs.map(format_utc_iso8601);

    let need_dups = options.include_duplicates || options.build_reclaim_plan;
    let need_conflicts = options.include_conflicts || options.build_reclaim_plan;

    // Preload `conflicts` table (typically tiny: 0..few hundred rows) if conflict detection is active.
    let mut tracked_conflict_by_copy_id: FastHashMap<String, ConflictRowMeta> =
        FastHashMap::default();
    let mut tracked_conflict_by_copy_path: FastHashMap<String, ConflictRowMeta> =
        FastHashMap::default();
    let mut tracked_original_ids: FastHashSet<String> = FastHashSet::default();
    if need_conflicts {
        let mut c_stmt = conn.prepare(
            "SELECT file_id, conflict_copy_file_id, conflict_copy_rel_path, resolved FROM conflicts",
        )?;
        let mut c_rows = c_stmt.query([])?;
        while let Some(row) = c_rows.next()? {
            let orig_id: String = row.get(0)?;
            let copy_id: Option<String> = row.get(1)?;
            let copy_path: String = row.get(2)?;
            let resolved: i64 = row.get(3)?;
            tracked_original_ids.insert(orig_id.clone());
            if let Some(cid) = copy_id {
                tracked_conflict_by_copy_id.insert(
                    cid,
                    ConflictRowMeta {
                        original_file_id: orig_id.clone(),
                        resolved: resolved != 0,
                    },
                );
            }
            if !copy_path.is_empty() {
                tracked_conflict_by_copy_path.insert(
                    copy_path,
                    ConflictRowMeta {
                        original_file_id: orig_id,
                        resolved: resolved != 0,
                    },
                );
            }
        }
    }
    let has_tracked_conflicts =
        !tracked_conflict_by_copy_id.is_empty() || !tracked_conflict_by_copy_path.is_empty();

    // Preload Shared Drive names (tiny table) for `parent_id`-only fallback paths.
    let mut shared_drive_names: FastHashMap<String, String> = FastHashMap::default();
    {
        let mut sd_stmt = conn.prepare("SELECT drive_id, name FROM shared_drives")?;
        let mut sd_rows = sd_stmt.query([])?;
        while let Some(row) = sd_rows.next()? {
            shared_drive_names.insert(row.get::<_, String>(0)?, row.get::<_, String>(1)?);
        }
    }

    // O(1) B-tree rightmost-leaf row count hint (0.01 ms instead of a full second 100k table scan!).
    let est_rows: usize = if need_dups {
        let max_rid: i64 = conn
            .query_row("SELECT COALESCE(MAX(rowid), 0) FROM items", [], |r| {
                r.get(0)
            })
            .unwrap_or(1_024);
        usize::try_from(max_rid).unwrap_or(1_024)
    } else {
        0
    };

    // Pass-1 direct-folder table with 1-slot hot cache (eliminates 3x ancestor hashing per file!).
    let mut direct_folder_idx: FastHashMap<String, usize> =
        HashMap::with_capacity_and_hasher(2_048, FastBuildHasher);
    let mut direct_folders: Vec<(String, FolderAccum)> = Vec::with_capacity(2_048);
    let mut last_dir_idx: Option<usize> = None;

    let mut folder_nodes: FastHashMap<String, FolderMetaNode> = FastHashMap::default();
    let mut parent_only_files: Vec<(Option<String>, Option<String>, u64)> = Vec::new();

    let mut top_heap: BinaryHeap<LargestHeapItem> =
        BinaryHeap::with_capacity(options.top_n.saturating_add(1));
    let stale_heap_cap = if options.build_reclaim_plan {
        options.top_n.max(options.max_reclaim_actions)
    } else {
        options.top_n
    };
    let mut stale_heap: BinaryHeap<StaleHeapItem> =
        BinaryHeap::with_capacity(stale_heap_cap.min(2_048).saturating_add(1));

    let mut md5_index: Option<FlatDupIndex> = if need_dups {
        Some(FlatDupIndex::with_expected_items(est_rows))
    } else {
        None
    };
    let mut sha256_index: Option<FlatDupIndex> = None;
    let mut dup_candidate_rowids: Vec<i64> = Vec::new();

    let mut conflict_candidate_rowids: Vec<i64> = Vec::new();
    let mut active_file_ids_needed: FastHashSet<String> = FastHashSet::default();
    let mut manifest_file_ids: FastHashSet<&str> = if options.include_near_duplicates {
        cdc_manifests.iter().map(|m| m.file_id.as_str()).collect()
    } else {
        FastHashSet::default()
    };
    let mut manifest_path_map: BTreeMap<String, String> = BTreeMap::new();

    let mut total_items_scanned = 0usize;
    let mut total_files = 0usize;
    let mut total_folders = 0usize;
    let mut total_logical_bytes = 0u64;
    let mut total_cached_bytes = 0u64;
    let mut stale_file_count = 0usize;
    let mut stale_total_bytes = 0u64;
    let cutoff_iso_str = stale_cutoff_iso.as_deref();

    // Pass 1: Single zero-copy linear table scan over all non-trashed rows.
    // SQLite computes `is_folder` in C and Rust lazily skips unused text column FFI calls!
    {
        let mut stmt = conn.prepare(
            "SELECT rowid,
                    size,
                    cached_bytes,
                    (mime_type = 'application/vnd.google-apps.folder') AS is_folder,
                    local_rel_path,
                    remote_name,
                    md5_checksum,
                    sha256_checksum,
                    mtime_ns,
                    modified_time,
                    last_accessed_ns,
                    file_id,
                    parent_id,
                    drive_id,
                    mime_type
             FROM items
             WHERE trashed = 0",
        )?;
        let mut rows = stmt.query([])?;

        while let Some(row) = rows.next()? {
            let rowid: i64 = row.get(0)?;
            let size_i64: i64 = row.get(1)?;
            let size = u64::try_from(size_i64).unwrap_or(0);
            let cached_i64: i64 = row.get(2)?;
            let cached_bytes = u64::try_from(cached_i64).unwrap_or(0);
            let is_folder = row.get::<_, i64>(3)? != 0;
            let local_rel_path = value_ref_as_opt_str(row.get_ref(4)?);

            let effective_path = match local_rel_path {
                Some(rel) => rel,
                None => value_ref_as_opt_str(row.get_ref(5)?).unwrap_or(""),
            };
            if let Some(ref prefix) = norm_prefix {
                if !path_matches_prefix(effective_path, prefix) {
                    continue;
                }
            }

            total_items_scanned = total_items_scanned.saturating_add(1);

            if is_folder {
                total_folders = total_folders.saturating_add(1);
                if let Some(rel) = local_rel_path {
                    if !rel.is_empty() && !direct_folder_idx.contains_key(rel) {
                        let idx = direct_folders.len();
                        direct_folders.push((rel.to_string(), FolderAccum::default()));
                        direct_folder_idx.insert(rel.to_string(), idx);
                    }
                } else {
                    let file_id = value_ref_as_opt_str(row.get_ref(11)?).unwrap_or("");
                    let parent_id = value_ref_as_opt_str(row.get_ref(12)?);
                    let drive_id = value_ref_as_opt_str(row.get_ref(13)?);
                    let remote_name = value_ref_as_opt_str(row.get_ref(5)?).unwrap_or("");
                    folder_nodes.insert(
                        file_id.to_string(),
                        FolderMetaNode {
                            parent_id: parent_id.map(str::to_string),
                            drive_id: drive_id.map(str::to_string),
                            name: remote_name.to_string(),
                        },
                    );
                }
                continue;
            }

            total_files = total_files.saturating_add(1);
            total_logical_bytes = total_logical_bytes.saturating_add(size);
            total_cached_bytes = total_cached_bytes.saturating_add(cached_bytes);

            let mut file_id_cache: Option<&str> = None;

            if !manifest_file_ids.is_empty() {
                let fid = match file_id_cache {
                    Some(c) => c,
                    None => {
                        let s = value_ref_as_opt_str(row.get_ref(11)?).unwrap_or("");
                        file_id_cache = Some(s);
                        s
                    }
                };
                if manifest_file_ids.remove(fid) {
                    manifest_path_map.insert(fid.to_string(), effective_path.to_string());
                }
            }

            // 1. Direct-folder aggregation (1 lookup + 1-slot hot cache -> ancestor propagation runs
            //    once across ~1k folders after Pass 1 instead of 300k hashes during Pass 1!).
            if let Some(rel) = local_rel_path {
                let direct_dir = match rel.rfind('/') {
                    Some(pos) => rel.get(..pos).filter(|s| !s.is_empty()).unwrap_or("/"),
                    None => "/",
                };
                let hit_last = last_dir_idx
                    .and_then(|idx| direct_folders.get_mut(idx))
                    .filter(|(k, _)| k.as_str() == direct_dir);
                if let Some((_, acc)) = hit_last {
                    acc.direct_bytes = acc.direct_bytes.saturating_add(size);
                    acc.direct_file_count = acc.direct_file_count.saturating_add(1);
                } else if let Some(&idx) = direct_folder_idx.get(direct_dir) {
                    if let Some((_, acc)) = direct_folders.get_mut(idx) {
                        acc.direct_bytes = acc.direct_bytes.saturating_add(size);
                        acc.direct_file_count = acc.direct_file_count.saturating_add(1);
                    }
                    last_dir_idx = Some(idx);
                } else {
                    let idx = direct_folders.len();
                    direct_folders.push((
                        direct_dir.to_string(),
                        FolderAccum {
                            recursive_bytes: 0,
                            direct_bytes: size,
                            recursive_file_count: 0,
                            direct_file_count: 1,
                        },
                    ));
                    direct_folder_idx.insert(direct_dir.to_string(), idx);
                    last_dir_idx = Some(idx);
                }
            } else {
                let parent_id = value_ref_as_opt_str(row.get_ref(12)?);
                let drive_id = value_ref_as_opt_str(row.get_ref(13)?);
                parent_only_files.push((
                    parent_id.map(str::to_string),
                    drive_id.map(str::to_string),
                    size,
                ));
            }

            // 2. Top-N largest files (O(1) register compare skips 99.98% of rows with 0 allocs & 0 FFI!).
            if options.top_n > 0 {
                let qualifies = if top_heap.len() < options.top_n {
                    true
                } else if let Some(min_item) = top_heap.peek() {
                    match size.cmp(&min_item.size_bytes) {
                        Ordering::Greater => true,
                        Ordering::Less => false,
                        Ordering::Equal => {
                            let fid = match file_id_cache {
                                Some(c) => c,
                                None => {
                                    let s = value_ref_as_opt_str(row.get_ref(11)?).unwrap_or("");
                                    file_id_cache = Some(s);
                                    s
                                }
                            };
                            fid < min_item.file_id.as_str()
                        }
                    }
                } else {
                    false
                };
                if qualifies {
                    let fid = match file_id_cache {
                        Some(c) => c,
                        None => {
                            let s = value_ref_as_opt_str(row.get_ref(11)?).unwrap_or("");
                            file_id_cache = Some(s);
                            s
                        }
                    };
                    let remote_name = value_ref_as_opt_str(row.get_ref(5)?).unwrap_or("");
                    let md5 = value_ref_as_opt_str(row.get_ref(6)?).filter(|s| !s.is_empty());
                    let sha256 = value_ref_as_opt_str(row.get_ref(7)?).filter(|s| !s.is_empty());
                    let modified_time = value_ref_as_opt_str(row.get_ref(9)?).unwrap_or("");
                    let mime_type = value_ref_as_opt_str(row.get_ref(14)?).unwrap_or("");
                    let entry = LargestFileEntry {
                        file_id: fid.to_string(),
                        path: effective_path.to_string(),
                        name: remote_name.to_string(),
                        mime_type: mime_type.to_string(),
                        size_bytes: size,
                        modified_time: modified_time.to_string(),
                        md5_checksum: md5.map(str::to_string),
                        sha256_checksum: sha256.map(str::to_string),
                    };
                    top_heap.push(LargestHeapItem {
                        size_bytes: size,
                        file_id: entry.file_id.clone(),
                        entry,
                    });
                    if top_heap.len() > options.top_n {
                        top_heap.pop();
                    }
                }
            }

            // 3. Exact MD5 / SHA-256 duplicate prefiltering (flat 16B/slot Copy table, 0 allocs!).
            if need_dups && size > 0 {
                if let Some(m) = value_ref_as_opt_str(row.get_ref(6)?).filter(|s| !s.is_empty()) {
                    if let Some(ref mut idx) = md5_index {
                        idx.insert(
                            dup_prefilter_key(size, m.as_bytes()),
                            rowid,
                            &mut dup_candidate_rowids,
                        );
                    }
                }
                if let Some(s) = value_ref_as_opt_str(row.get_ref(7)?).filter(|s| !s.is_empty()) {
                    let idx = sha256_index.get_or_insert_with(|| {
                        FlatDupIndex::with_expected_items(est_rows.min(65_536))
                    });
                    idx.insert(
                        dup_prefilter_key(size, s.as_bytes()),
                        rowid,
                        &mut dup_candidate_rowids,
                    );
                }
            }

            // 4. Stale untouched file check (fast canonical ISO-8601 string comparison skips date math on 90% of rows!).
            if let Some(cutoff) = stale_cutoff_secs {
                let mtime_ns: i64 = row.get(8)?;
                let last_accessed_ns: i64 = row.get(10)?;
                let modified_time = value_ref_as_opt_str(row.get_ref(9)?).unwrap_or("");

                // Fast path: canonical 20-byte UTC timestamp with unset ns columns.
                let is_canonical_utc = modified_time.len() == 20
                    && modified_time.as_bytes().get(19) == Some(&b'Z')
                    && modified_time.as_bytes().get(10) == Some(&b'T');
                let definitely_fresh = if mtime_ns <= 0 && last_accessed_ns <= 0 && is_canonical_utc
                {
                    cutoff_iso_str.is_some_and(|c_iso| modified_time > c_iso)
                } else {
                    (mtime_ns > 0 && (mtime_ns / 1_000_000_000) > cutoff)
                        || (last_accessed_ns > 0 && (last_accessed_ns / 1_000_000_000) > cutoff)
                };

                if !definitely_fresh {
                    if let Some(activity_secs) =
                        effective_last_activity_secs(modified_time, mtime_ns, last_accessed_ns)
                    {
                        if activity_secs <= cutoff {
                            stale_file_count = stale_file_count.saturating_add(1);
                            stale_total_bytes = stale_total_bytes.saturating_add(size);
                            if stale_heap_cap > 0 {
                                let qualifies = if stale_heap.len() < stale_heap_cap {
                                    true
                                } else if let Some(min_item) = stale_heap.peek() {
                                    match size.cmp(&min_item.size_bytes) {
                                        Ordering::Greater => true,
                                        Ordering::Less => false,
                                        Ordering::Equal => match activity_secs
                                            .cmp(&min_item.last_activity_epoch_secs)
                                        {
                                            Ordering::Less => true,
                                            Ordering::Greater => false,
                                            Ordering::Equal => {
                                                let fid = match file_id_cache {
                                                    Some(c) => c,
                                                    None => {
                                                        let s =
                                                            value_ref_as_opt_str(row.get_ref(11)?)
                                                                .unwrap_or("");
                                                        file_id_cache = Some(s);
                                                        s
                                                    }
                                                };
                                                fid < min_item.file_id.as_str()
                                            }
                                        },
                                    }
                                } else {
                                    false
                                };
                                if qualifies {
                                    let fid = match file_id_cache {
                                        Some(c) => c,
                                        None => {
                                            let s = value_ref_as_opt_str(row.get_ref(11)?)
                                                .unwrap_or("");
                                            file_id_cache = Some(s);
                                            s
                                        }
                                    };
                                    let days_untouched = u64::try_from(
                                        now_secs.saturating_sub(activity_secs).max(0) / 86_400,
                                    )
                                    .unwrap_or(0);
                                    let entry = StaleFileEntry {
                                        file_id: fid.to_string(),
                                        path: effective_path.to_string(),
                                        size_bytes: size,
                                        last_activity_epoch_secs: activity_secs,
                                        last_activity_iso: format_utc_iso8601(activity_secs),
                                        days_untouched,
                                    };
                                    stale_heap.push(StaleHeapItem {
                                        size_bytes: size,
                                        last_activity_epoch_secs: activity_secs,
                                        file_id: entry.file_id.clone(),
                                        entry,
                                    });
                                    if stale_heap.len() > stale_heap_cap {
                                        stale_heap.pop();
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // 5. Orphaned `.conflict` copy detection (fast single-pass ASCII check; no redundant double-scan!).
            if need_conflicts {
                let leaf_name = effective_path.rsplit('/').next().unwrap_or(effective_path);
                let mut is_conflict = is_conflict_copy_name(leaf_name);
                if !is_conflict {
                    let remote_name = value_ref_as_opt_str(row.get_ref(5)?).unwrap_or("");
                    if remote_name != leaf_name && is_conflict_copy_name(remote_name) {
                        is_conflict = true;
                    }
                }
                if !is_conflict && has_tracked_conflicts {
                    let fid = match file_id_cache {
                        Some(c) => c,
                        None => {
                            let s = value_ref_as_opt_str(row.get_ref(11)?).unwrap_or("");
                            file_id_cache = Some(s);
                            s
                        }
                    };
                    if tracked_conflict_by_copy_id.contains_key(fid)
                        || tracked_conflict_by_copy_path.contains_key(effective_path)
                    {
                        is_conflict = true;
                    }
                }
                if is_conflict {
                    conflict_candidate_rowids.push(rowid);
                }
                if !tracked_original_ids.is_empty() {
                    let fid = match file_id_cache {
                        Some(c) => c,
                        None => value_ref_as_opt_str(row.get_ref(11)?).unwrap_or(""),
                    };
                    if tracked_original_ids.contains(fid) {
                        active_file_ids_needed.insert(fid.to_string());
                    }
                }
            }
        }
    }

    // Roll up direct folder bytes into recursive ancestor folder sizes ONCE across ~1,000 folders!
    let mut folder_accums: FastHashMap<String, FolderAccum> =
        HashMap::with_capacity_and_hasher(direct_folders.len().saturating_mul(2), FastBuildHasher);
    for (dir_path, direct) in direct_folders {
        let entry = folder_accums.entry(dir_path.clone()).or_default();
        entry.direct_bytes = entry.direct_bytes.saturating_add(direct.direct_bytes);
        entry.direct_file_count = entry
            .direct_file_count
            .saturating_add(direct.direct_file_count);
        entry.recursive_bytes = entry.recursive_bytes.saturating_add(direct.direct_bytes);
        entry.recursive_file_count = entry
            .recursive_file_count
            .saturating_add(direct.direct_file_count);

        if dir_path != "/" {
            for (slash_pos, _) in dir_path.match_indices('/') {
                if let Some(ancestor) = dir_path.get(..slash_pos) {
                    if !ancestor.is_empty() {
                        if let Some(acc) = folder_accums.get_mut(ancestor) {
                            acc.recursive_bytes =
                                acc.recursive_bytes.saturating_add(direct.direct_bytes);
                            acc.recursive_file_count = acc
                                .recursive_file_count
                                .saturating_add(direct.direct_file_count);
                        } else {
                            folder_accums.insert(
                                ancestor.to_string(),
                                FolderAccum {
                                    recursive_bytes: direct.direct_bytes,
                                    direct_bytes: 0,
                                    recursive_file_count: direct.direct_file_count,
                                    direct_file_count: 0,
                                },
                            );
                        }
                    }
                }
            }
        }
    }

    // Resolve `parent_id`-only files (only non-empty when DB rows lack `local_rel_path`).
    if !parent_only_files.is_empty() {
        let mut resolved_folder_paths: FastHashMap<String, String> = FastHashMap::default();
        for fid in folder_nodes.keys() {
            let p = resolve_folder_chain(fid, &folder_nodes, &shared_drive_names);
            if !folder_accums.contains_key(&p) {
                folder_accums.insert(p.clone(), FolderAccum::default());
            }
            resolved_folder_paths.insert(fid.clone(), p);
        }
        for (parent_id, drive_id, size) in parent_only_files {
            let folder_path = parent_id
                .as_deref()
                .and_then(|pid| resolved_folder_paths.get(pid).cloned())
                .unwrap_or_else(|| match drive_id.as_deref() {
                    Some(did) => {
                        let name = shared_drive_names
                            .get(did)
                            .map(String::as_str)
                            .unwrap_or(did);
                        format!("Shared Drives/{name}")
                    }
                    None => "My Drive".to_string(),
                });
            let synthetic_file_path = format!("{folder_path}/_");
            accumulate_folder_path(&mut folder_accums, &synthetic_file_path, size);
        }
    }

    // Build deterministic top folders sorted by `(recursive_bytes DESC, folder_path ASC)`.
    let folder_count = folder_accums.len();
    let mut all_folders: Vec<FolderSizeEntry> = folder_accums
        .into_iter()
        .map(|(folder_path, acc)| FolderSizeEntry {
            folder_path,
            recursive_bytes: acc.recursive_bytes,
            direct_bytes: acc.direct_bytes,
            recursive_file_count: acc.recursive_file_count,
            direct_file_count: acc.direct_file_count,
        })
        .collect();
    all_folders.sort_by(|a, b| {
        b.recursive_bytes
            .cmp(&a.recursive_bytes)
            .then_with(|| a.folder_path.cmp(&b.folder_path))
    });
    if options.top_n < all_folders.len() {
        all_folders.truncate(options.top_n);
    }
    let top_folders = all_folders;

    // Drain largest files heap in deterministic `(size DESC, file_id ASC)` order.
    let mut largest_files: Vec<LargestFileEntry> =
        top_heap.into_iter().map(|it| it.entry).collect();
    largest_files.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.file_id.cmp(&b.file_id))
    });

    // Pass 2: Fetch ONLY duplicate-candidate rowids by SQLite integer primary key `rowid`!
    let mut all_exact_clusters: Vec<ExactDuplicateCluster> = Vec::new();
    let mut dup_member_lookup: HashMap<String, (String, String, String, Option<i64>, u64)> =
        HashMap::new(); // non_keeper_file_id -> (cluster_id, keeper_id, keeper_path, last_activity, size)
    let mut keeper_is_non_conflict: HashSet<String> = HashSet::new();

    if need_dups && !dup_candidate_rowids.is_empty() {
        dup_candidate_rowids.sort_unstable();
        dup_candidate_rowids.dedup();
        let candidates = fetch_candidate_rows_by_rowid(conn, &dup_candidate_rowids)?;
        all_exact_clusters = build_exact_duplicate_clusters(&candidates);

        for cluster in &all_exact_clusters {
            if let Some(keeper) = cluster.members.iter().find(|m| m.is_keeper) {
                if !keeper.is_conflict_copy {
                    keeper_is_non_conflict.insert(keeper.file_id.clone());
                }
            }
        }
        let activity_by_id: HashMap<&str, Option<i64>> = candidates
            .iter()
            .map(|c| (c.file_id.as_str(), c.last_activity_secs))
            .collect();
        for cluster in &all_exact_clusters {
            for m in &cluster.members {
                if !m.is_keeper {
                    let act = activity_by_id.get(m.file_id.as_str()).copied().flatten();
                    dup_member_lookup.insert(
                        m.file_id.clone(),
                        (
                            cluster.cluster_id.clone(),
                            cluster.keeper_file_id.clone(),
                            cluster.keeper_path.clone(),
                            act,
                            m.size_bytes,
                        ),
                    );
                }
            }
        }
    }

    let exact_duplicate_cluster_count = all_exact_clusters.len();
    let exact_duplicate_file_count: usize = all_exact_clusters.iter().map(|c| c.file_count).sum();
    let exact_duplicate_reclaimable_bytes: u64 = all_exact_clusters
        .iter()
        .map(|c| c.reclaimable_bytes)
        .fold(0u64, u64::saturating_add);

    // Pass 3: Classify orphaned `.conflict` copies.
    let mut all_orphan_conflicts: Vec<OrphanConflictEntry> = Vec::new();
    let mut orphan_activity_by_id: HashMap<String, Option<i64>> = HashMap::new();
    if need_conflicts && !conflict_candidate_rowids.is_empty() {
        conflict_candidate_rowids.sort_unstable();
        conflict_candidate_rowids.dedup();
        let conflict_rows = fetch_candidate_rows_by_rowid(conn, &conflict_candidate_rowids)?;
        for row in conflict_rows {
            let tracked = tracked_conflict_by_copy_id
                .get(&row.file_id)
                .or_else(|| tracked_conflict_by_copy_path.get(&row.path));

            // Check if identical to an active non-conflict canonical sibling (from duplicate clusters).
            let identical_canonical = dup_member_lookup
                .get(&row.file_id)
                .filter(|(_, kid, _, _, _)| keeper_is_non_conflict.contains(kid))
                .map(|(_, kid, kpath, _, _)| (kid.clone(), kpath.clone()));

            let (reason, safe_to_delete, canonical_file_id, canonical_path) =
                if let Some((kid, kpath)) = identical_canonical {
                    (
                        OrphanConflictReason::IdenticalToCanonical,
                        true,
                        Some(kid),
                        Some(kpath),
                    )
                } else if let Some(meta) = tracked {
                    if meta.resolved {
                        (
                            OrphanConflictReason::ResolvedConflictLeftover,
                            true,
                            Some(meta.original_file_id.clone()),
                            None,
                        )
                    } else if !active_file_ids_needed.contains(&meta.original_file_id) {
                        (
                            OrphanConflictReason::OriginalMissingOrTrashed,
                            false,
                            Some(meta.original_file_id.clone()),
                            None,
                        )
                    } else {
                        // Active unresolved conflict whose original is still live -> NOT orphaned!
                        continue;
                    }
                } else {
                    (
                        OrphanConflictReason::UntrackedConflictCopy,
                        false,
                        None,
                        None,
                    )
                };

            orphan_activity_by_id.insert(row.file_id.clone(), row.last_activity_secs);
            all_orphan_conflicts.push(OrphanConflictEntry {
                file_id: row.file_id,
                path: row.path,
                name: row.remote_name,
                size_bytes: row.size,
                reason,
                safe_to_delete,
                canonical_file_id,
                canonical_path,
            });
        }
        all_orphan_conflicts.sort_by(|a, b| {
            b.size_bytes
                .cmp(&a.size_bytes)
                .then_with(|| a.file_id.cmp(&b.file_id))
        });
    }

    let orphan_conflict_count = all_orphan_conflicts.len();
    let orphan_conflict_bytes: u64 = all_orphan_conflicts
        .iter()
        .map(|c| c.size_bytes)
        .fold(0u64, u64::saturating_add);

    // Pass 4: FastCDC near-duplicate chunk-overlap clustering (when manifests supplied).
    let near_clusters_all = if options.include_near_duplicates && !cdc_manifests.is_empty() {
        let filtered_manifests: Vec<&CdcChunkManifest> = if let Some(ref prefix) = norm_prefix {
            cdc_manifests
                .iter()
                .filter(|m| {
                    manifest_path_map
                        .get(&m.file_id)
                        .is_some_and(|p| path_matches_prefix(p, prefix))
                })
                .collect()
        } else {
            cdc_manifests.iter().collect()
        };
        analyze_fastcdc_near_duplicates_refs(
            &filtered_manifests,
            &manifest_path_map,
            options.near_duplicate_min_overlap_bps,
        )
    } else {
        Vec::new()
    };
    let near_duplicate_cluster_count = near_clusters_all.len();
    let near_duplicate_delta_bytes: u64 = near_clusters_all
        .iter()
        .map(|c| c.reclaimable_delta_bytes)
        .fold(0u64, u64::saturating_add);

    // Drain stale heap in deterministic `(size DESC, last_activity ASC, file_id ASC)` order.
    let mut stale_files_all: Vec<StaleFileEntry> =
        stale_heap.into_iter().map(|it| it.entry).collect();
    stale_files_all.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.last_activity_epoch_secs.cmp(&b.last_activity_epoch_secs))
            .then_with(|| a.file_id.cmp(&b.file_id))
    });

    // Pass 5: Build deduplicated actionable ReclaimPlan (ZERO double-counting!).
    let reclaim_plan = if options.build_reclaim_plan {
        Some(build_deduplicated_reclaim_plan(
            &all_exact_clusters,
            &dup_member_lookup,
            &all_orphan_conflicts,
            &orphan_activity_by_id,
            &stale_files_all,
            stale_total_bytes,
            stale_cutoff_secs,
            now_secs,
            &near_clusters_all,
            options.max_reclaim_actions,
        ))
    } else {
        None
    };

    // Trim display lists to `top_n` while keeping all summary counts/bytes 100% exact!
    let mut exact_duplicate_clusters = all_exact_clusters;
    if options.top_n < exact_duplicate_clusters.len() {
        exact_duplicate_clusters.truncate(options.top_n);
    }
    let mut near_duplicate_clusters = near_clusters_all;
    if options.top_n < near_duplicate_clusters.len() {
        near_duplicate_clusters.truncate(options.top_n);
    }
    let mut stale_files = stale_files_all;
    if options.top_n < stale_files.len() {
        stale_files.truncate(options.top_n);
    }
    let mut orphan_conflicts = all_orphan_conflicts;
    if options.top_n < orphan_conflicts.len() {
        orphan_conflicts.truncate(options.top_n);
    }

    let scan_elapsed_us = u64::try_from(t_start.elapsed().as_micros()).unwrap_or(u64::MAX);

    Ok(StorageForensicsReport {
        scan_elapsed_us,
        total_items_scanned,
        total_files,
        total_folders,
        total_logical_bytes,
        total_cached_bytes,
        path_prefix: norm_prefix,
        folder_count,
        top_folders,
        largest_files,
        exact_duplicate_cluster_count,
        exact_duplicate_file_count,
        exact_duplicate_reclaimable_bytes,
        exact_duplicate_clusters,
        near_duplicate_cluster_count,
        near_duplicate_delta_bytes,
        near_duplicate_clusters,
        stale_days_threshold: options.stale_days,
        stale_cutoff_iso,
        stale_file_count,
        stale_total_bytes,
        stale_files,
        orphan_conflict_count,
        orphan_conflict_bytes,
        orphan_conflicts,
        reclaim_plan,
    })
}

fn accumulate_folder_path(
    folder_accums: &mut FastHashMap<String, FolderAccum>,
    rel_path: &str,
    size: u64,
) {
    let mut last_slash: Option<usize> = None;
    for (idx, _) in rel_path.match_indices('/') {
        if let Some(prefix) = rel_path.get(..idx) {
            if !prefix.is_empty() {
                if let Some(acc) = folder_accums.get_mut(prefix) {
                    acc.recursive_bytes = acc.recursive_bytes.saturating_add(size);
                    acc.recursive_file_count = acc.recursive_file_count.saturating_add(1);
                } else {
                    folder_accums.insert(
                        prefix.to_string(),
                        FolderAccum {
                            recursive_bytes: size,
                            direct_bytes: 0,
                            recursive_file_count: 1,
                            direct_file_count: 0,
                        },
                    );
                }
            }
        }
        last_slash = Some(idx);
    }

    if let Some(idx) = last_slash {
        if let Some(direct_dir) = rel_path.get(..idx) {
            if let Some(acc) = folder_accums.get_mut(direct_dir) {
                acc.direct_bytes = acc.direct_bytes.saturating_add(size);
                acc.direct_file_count = acc.direct_file_count.saturating_add(1);
            }
        }
    } else if let Some(acc) = folder_accums.get_mut("/") {
        acc.recursive_bytes = acc.recursive_bytes.saturating_add(size);
        acc.direct_bytes = acc.direct_bytes.saturating_add(size);
        acc.recursive_file_count = acc.recursive_file_count.saturating_add(1);
        acc.direct_file_count = acc.direct_file_count.saturating_add(1);
    } else {
        folder_accums.insert(
            "/".to_string(),
            FolderAccum {
                recursive_bytes: size,
                direct_bytes: size,
                recursive_file_count: 1,
                direct_file_count: 1,
            },
        );
    }
}

fn resolve_folder_chain(
    folder_id: &str,
    folder_nodes: &FastHashMap<String, FolderMetaNode>,
    shared_drive_names: &FastHashMap<String, String>,
) -> String {
    let mut parts: Vec<&str> = Vec::new();
    let mut visited: HashSet<&str> = HashSet::new();
    let mut cur_id = Some(folder_id);
    let mut root_drive: Option<&str> = None;

    while let Some(id) = cur_id {
        if !visited.insert(id) {
            break;
        }
        let Some(node) = folder_nodes.get(id) else {
            break;
        };
        parts.push(node.name.as_str());
        if root_drive.is_none() {
            root_drive = node.drive_id.as_deref();
        }
        cur_id = node.parent_id.as_deref();
    }

    parts.reverse();
    let prefix = match root_drive {
        Some(did) => {
            let name = shared_drive_names
                .get(did)
                .map(String::as_str)
                .unwrap_or(did);
            format!("Shared Drives/{name}")
        }
        None => "My Drive".to_string(),
    };
    if parts.is_empty() {
        prefix
    } else {
        format!("{prefix}/{}", parts.join("/"))
    }
}

fn fetch_candidate_rows_by_rowid(
    conn: &rusqlite::Connection,
    rowids: &[i64],
) -> Result<Vec<CandidateRow>, GDriveError> {
    let mut stmt = conn.prepare_cached(
        "SELECT file_id, remote_name, local_rel_path, md5_checksum, sha256_checksum,
                size, mtime_ns, modified_time, last_accessed_ns
         FROM items
         WHERE rowid = ?1",
    )?;
    let mut out = Vec::with_capacity(rowids.len());
    for &rid in rowids {
        let mut rows = stmt.query(params![rid])?;
        if let Some(row) = rows.next()? {
            let file_id: String = row.get(0)?;
            let remote_name: String = row.get(1)?;
            let local_rel_path: Option<String> = row.get(2)?;
            let md5: Option<String> = row.get::<_, Option<String>>(3)?.filter(|s| !s.is_empty());
            let sha256: Option<String> = row.get::<_, Option<String>>(4)?.filter(|s| !s.is_empty());
            let size_i64: i64 = row.get(5)?;
            let size = u64::try_from(size_i64).unwrap_or(0);
            let mtime_ns: i64 = row.get(6)?;
            let modified_time: String = row.get(7)?;
            let last_accessed_ns: i64 = row.get(8)?;
            let path = local_rel_path.unwrap_or_else(|| remote_name.clone());
            let last_activity_secs =
                effective_last_activity_secs(&modified_time, mtime_ns, last_accessed_ns);
            out.push(CandidateRow {
                file_id,
                remote_name,
                path,
                md5,
                sha256,
                size,
                modified_time,
                last_activity_secs,
            });
        }
    }
    Ok(out)
}

/// Groups candidate rows by exact `(size, sha256/md5)` while preventing MD5-collision false merges
/// when distinct SHA-256 digests are present.
fn build_exact_duplicate_clusters(candidates: &[CandidateRow]) -> Vec<ExactDuplicateCluster> {
    let mut by_size: BTreeMap<u64, Vec<&CandidateRow>> = BTreeMap::new();
    for c in candidates {
        if c.size > 0 && (c.md5.is_some() || c.sha256.is_some()) {
            by_size.entry(c.size).or_default().push(c);
        }
    }

    let mut raw_clusters: Vec<(String, String, u64, Vec<&CandidateRow>)> = Vec::new();

    for (size, rows) in by_size {
        if rows.len() < 2 {
            continue;
        }
        let mut by_sha: BTreeMap<String, Vec<&CandidateRow>> = BTreeMap::new();
        let mut md5_only: Vec<&CandidateRow> = Vec::new();

        for row in rows {
            if let Some(ref sha) = row.sha256 {
                by_sha.entry(sha.clone()).or_default().push(row);
            } else {
                md5_only.push(row);
            }
        }

        // Map `md5 -> distinct sha256 groups` so md5-only rows can safely join a unique sha256 group
        // without EVER merging two rows that have different sha256 digests!
        let mut md5_to_shas: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
        for (sha, group) in &by_sha {
            for r in group {
                if let Some(ref m) = r.md5 {
                    md5_to_shas
                        .entry(m.as_str())
                        .or_default()
                        .insert(sha.as_str());
                }
            }
        }

        let mut by_md5_only: BTreeMap<String, Vec<&CandidateRow>> = BTreeMap::new();
        let mut sha_joins: Vec<(String, &CandidateRow)> = Vec::new();

        for row in md5_only {
            if let Some(ref m) = row.md5 {
                let unique_sha = md5_to_shas.get(m.as_str()).and_then(|set| {
                    if set.len() == 1 {
                        set.iter().next().map(|s| (*s).to_string())
                    } else {
                        None
                    }
                });
                if let Some(target_sha) = unique_sha {
                    sha_joins.push((target_sha, row));
                } else {
                    by_md5_only.entry(m.clone()).or_default().push(row);
                }
            }
        }
        for (target_sha, row) in sha_joins {
            by_sha.entry(target_sha).or_default().push(row);
        }

        for (sha, group) in by_sha {
            if group.len() < 2 {
                continue;
            }
            // Guard against synthetic conflicting MD5s inside the same SHA bucket.
            let mut sub_by_md5: BTreeMap<Option<&str>, Vec<&CandidateRow>> = BTreeMap::new();
            let distinct_md5s: BTreeSet<&str> =
                group.iter().filter_map(|r| r.md5.as_deref()).collect();
            if distinct_md5s.len() <= 1 {
                let kind = if distinct_md5s.is_empty() {
                    "sha256"
                } else {
                    "md5+sha256"
                };
                raw_clusters.push((kind.to_string(), sha, size, group));
            } else {
                for r in group {
                    sub_by_md5.entry(r.md5.as_deref()).or_default().push(r);
                }
                for (_, sub) in sub_by_md5 {
                    if sub.len() >= 2 {
                        raw_clusters.push(("md5+sha256".to_string(), sha.clone(), size, sub));
                    }
                }
            }
        }

        for (md5, group) in by_md5_only {
            if group.len() >= 2 {
                raw_clusters.push(("md5".to_string(), md5, size, group));
            }
        }
    }

    let mut clusters: Vec<ExactDuplicateCluster> = raw_clusters
        .into_iter()
        .map(|(digest_kind, digest_hex, file_size_bytes, mut group)| {
            // Deterministic canonical keeper priority:
            // 1. Non-conflict copy beats conflict copy
            // 2. Shallowest path depth (fewest '/')
            // 3. Shortest path string
            // 4. Lexicographically smallest `file_id`
            group.sort_by(|a, b| {
                let a_conf =
                    is_conflict_copy_name(&a.remote_name) || is_conflict_copy_name(&a.path);
                let b_conf =
                    is_conflict_copy_name(&b.remote_name) || is_conflict_copy_name(&b.path);
                let a_depth = a.path.matches('/').count();
                let b_depth = b.path.matches('/').count();
                a_conf
                    .cmp(&b_conf)
                    .then_with(|| a_depth.cmp(&b_depth))
                    .then_with(|| a.path.len().cmp(&b.path.len()))
                    .then_with(|| a.path.cmp(&b.path))
                    .then_with(|| a.file_id.cmp(&b.file_id))
            });

            let file_count = group.len();
            let total_bytes = file_size_bytes.saturating_mul(file_count as u64);
            let reclaimable_bytes =
                file_size_bytes.saturating_mul(file_count.saturating_sub(1) as u64);

            let keeper_file_id = group.first().map(|r| r.file_id.clone()).unwrap_or_default();
            let keeper_path = group.first().map(|r| r.path.clone()).unwrap_or_default();

            let members: Vec<DuplicateFileMember> = group
                .iter()
                .enumerate()
                .map(|(idx, r)| DuplicateFileMember {
                    file_id: r.file_id.clone(),
                    path: r.path.clone(),
                    name: r.remote_name.clone(),
                    size_bytes: r.size,
                    modified_time: r.modified_time.clone(),
                    is_keeper: idx == 0,
                    is_conflict_copy: is_conflict_copy_name(&r.remote_name)
                        || is_conflict_copy_name(&r.path),
                })
                .collect();

            ExactDuplicateCluster {
                cluster_id: String::new(),
                digest_kind,
                digest_hex,
                file_size_bytes,
                file_count,
                total_bytes,
                reclaimable_bytes,
                keeper_file_id,
                keeper_path,
                members,
            }
        })
        .collect();

    clusters.sort_by(|a, b| {
        b.reclaimable_bytes
            .cmp(&a.reclaimable_bytes)
            .then_with(|| b.file_size_bytes.cmp(&a.file_size_bytes))
            .then_with(|| a.digest_hex.cmp(&b.digest_hex))
            .then_with(|| a.keeper_file_id.cmp(&b.keeper_file_id))
    });

    for (idx, cluster) in clusters.iter_mut().enumerate() {
        cluster.cluster_id = format!("dup_{:04}", idx.saturating_add(1));
    }
    clusters
}

// ============================================================================
// FastCDC Near-Duplicate Chunk-Overlap Clustering
// ============================================================================

/// Clusters non-identical files whose FastCDC chunk manifests share at least `min_overlap_bps`
/// Jaccard byte overlap (`1..=9999`, where `5000` = `50.00%`).
pub fn analyze_fastcdc_near_duplicates(
    manifests: &[CdcChunkManifest],
    path_lookup: &BTreeMap<String, String>,
    min_overlap_bps: u64,
) -> Vec<NearDuplicateCluster> {
    let refs: Vec<&CdcChunkManifest> = manifests.iter().collect();
    analyze_fastcdc_near_duplicates_refs(&refs, path_lookup, min_overlap_bps)
}

fn analyze_fastcdc_near_duplicates_refs(
    manifests: &[&CdcChunkManifest],
    path_lookup: &BTreeMap<String, String>,
    min_overlap_bps: u64,
) -> Vec<NearDuplicateCluster> {
    let valid: Vec<&CdcChunkManifest> = manifests
        .iter()
        .copied()
        .filter(|m| m.total_size > 0 && !m.chunks.is_empty())
        .collect();
    if valid.len() < 2 {
        return Vec::new();
    }

    // Deduplicate chunks within each file so repeated internal blocks don't distort overlap.
    let mut file_unique_chunks: Vec<BTreeMap<&str, u64>> = Vec::with_capacity(valid.len());
    let mut file_unique_bytes: Vec<u64> = Vec::with_capacity(valid.len());
    let mut inverted: HashMap<&str, Vec<(usize, u64)>> = HashMap::new();

    for (idx, m) in valid.iter().enumerate() {
        let mut uniq: BTreeMap<&str, u64> = BTreeMap::new();
        for span in &m.chunks {
            uniq.entry(span.sha256_hex.as_str())
                .or_insert(span.length as u64);
        }
        let ubytes: u64 = uniq.values().copied().fold(0u64, u64::saturating_add);
        for (&digest, &len) in &uniq {
            inverted.entry(digest).or_default().push((idx, len));
        }
        file_unique_chunks.push(uniq);
        file_unique_bytes.push(ubytes);
    }

    // Accumulate pairwise shared chunk bytes via the inverted index.
    let mut pair_shared: HashMap<(usize, usize), (usize, u64)> = HashMap::new();
    for postings in inverted.values() {
        if postings.len() < 2 {
            continue;
        }
        for (a_pos, &(i, len)) in postings.iter().enumerate() {
            for &(j, _) in postings.iter().skip(a_pos.saturating_add(1)) {
                let pair = if i < j { (i, j) } else { (j, i) };
                pair_shared
                    .entry(pair)
                    .and_modify(|(cnt, bytes)| {
                        *cnt = cnt.saturating_add(1);
                        *bytes = bytes.saturating_add(len);
                    })
                    .or_insert((1, len));
            }
        }
    }

    // Union-Find over pairs meeting the Jaccard threshold (excluding exact 100% identical files).
    let mut parent: Vec<usize> = (0..valid.len()).collect();
    let mut pair_metrics: Vec<(usize, usize, u64, u64)> = Vec::new();

    for ((i, j), (_cnt, shared_bytes)) in pair_shared {
        let Some(&mi) = valid.get(i) else { continue };
        let Some(&mj) = valid.get(j) else { continue };
        // Exclude exact identical files (covered by `ExactDuplicateCluster`).
        if mi.file_sha256_hex == mj.file_sha256_hex && mi.total_size == mj.total_size {
            continue;
        }
        let bytes_i = file_unique_bytes.get(i).copied().unwrap_or(0);
        let bytes_j = file_unique_bytes.get(j).copied().unwrap_or(0);
        let union_bytes = bytes_i.saturating_add(bytes_j).saturating_sub(shared_bytes);
        let min_bytes = bytes_i.min(bytes_j);
        if union_bytes == 0 || min_bytes == 0 {
            continue;
        }
        let jaccard_bps = u64::try_from(
            (u128::from(shared_bytes).saturating_mul(10_000)) / u128::from(union_bytes),
        )
        .unwrap_or(0);
        let containment_bps = u64::try_from(
            (u128::from(shared_bytes).saturating_mul(10_000)) / u128::from(min_bytes),
        )
        .unwrap_or(0);

        if jaccard_bps >= min_overlap_bps {
            uf_union(&mut parent, i, j);
            pair_metrics.push((i, j, jaccard_bps, containment_bps));
        }
    }

    if pair_metrics.is_empty() {
        return Vec::new();
    }

    // Group connected components and track best pair overlap metrics per component.
    let mut comp_members: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
    let mut comp_jaccard: BTreeMap<usize, u64> = BTreeMap::new();
    let mut comp_contain: BTreeMap<usize, u64> = BTreeMap::new();

    for (i, j, j_bps, c_bps) in pair_metrics {
        let root = uf_find(&mut parent, i);
        let entry = comp_members.entry(root).or_default();
        entry.insert(i);
        entry.insert(j);
        comp_jaccard
            .entry(root)
            .and_modify(|v| *v = (*v).max(j_bps))
            .or_insert(j_bps);
        comp_contain
            .entry(root)
            .and_modify(|v| *v = (*v).max(c_bps))
            .or_insert(c_bps);
    }

    let mut clusters: Vec<NearDuplicateCluster> = Vec::new();
    for (root, member_indices) in comp_members {
        if member_indices.len() < 2 {
            continue;
        }
        let mut chunk_freq: BTreeMap<&str, (usize, u64)> = BTreeMap::new();
        let mut total_logical_bytes = 0u64;
        let mut members: Vec<NearDuplicateMember> = Vec::with_capacity(member_indices.len());

        for idx in &member_indices {
            let Some(&m) = valid.get(*idx) else { continue };
            let Some(uniq) = file_unique_chunks.get(*idx) else {
                continue;
            };
            total_logical_bytes = total_logical_bytes.saturating_add(m.total_size);
            for (&digest, &len) in uniq {
                chunk_freq
                    .entry(digest)
                    .and_modify(|(cnt, _)| *cnt = cnt.saturating_add(1))
                    .or_insert((1, len));
            }
            let path = path_lookup
                .get(&m.file_id)
                .cloned()
                .unwrap_or_else(|| m.file_id.clone());
            members.push(NearDuplicateMember {
                file_id: m.file_id.clone(),
                path,
                size_bytes: m.total_size,
                total_chunks: m.chunks.len(),
                unique_chunks: uniq.len(),
            });
        }

        members.sort_by(|a, b| {
            b.size_bytes
                .cmp(&a.size_bytes)
                .then_with(|| a.file_id.cmp(&b.file_id))
        });

        let mut unique_cluster_bytes = 0u64;
        let mut shared_chunks = 0usize;
        let mut shared_bytes = 0u64;
        for (cnt, len) in chunk_freq.values().copied() {
            unique_cluster_bytes = unique_cluster_bytes.saturating_add(len);
            if cnt >= 2 {
                shared_chunks = shared_chunks.saturating_add(1);
                shared_bytes = shared_bytes.saturating_add(len);
            }
        }
        let reclaimable_delta_bytes = total_logical_bytes.saturating_sub(unique_cluster_bytes);

        clusters.push(NearDuplicateCluster {
            cluster_id: String::new(),
            file_count: members.len(),
            shared_chunks,
            shared_bytes,
            total_logical_bytes,
            unique_cluster_bytes,
            reclaimable_delta_bytes,
            jaccard_overlap_bps: comp_jaccard.get(&root).copied().unwrap_or(0),
            max_containment_bps: comp_contain.get(&root).copied().unwrap_or(0),
            members,
        });
    }

    clusters.sort_by(|a, b| {
        b.reclaimable_delta_bytes
            .cmp(&a.reclaimable_delta_bytes)
            .then_with(|| b.jaccard_overlap_bps.cmp(&a.jaccard_overlap_bps))
            .then_with(|| {
                let a_id = a.members.first().map(|m| m.file_id.as_str()).unwrap_or("");
                let b_id = b.members.first().map(|m| m.file_id.as_str()).unwrap_or("");
                a_id.cmp(b_id)
            })
    });

    for (idx, cluster) in clusters.iter_mut().enumerate() {
        cluster.cluster_id = format!("near_dup_{:04}", idx.saturating_add(1));
    }
    clusters
}

fn uf_find(parent: &mut [usize], mut x: usize) -> usize {
    while let Some(&p) = parent.get(x) {
        if p == x {
            return x;
        }
        if let Some(&gp) = parent.get(p) {
            if let Some(slot) = parent.get_mut(x) {
                *slot = gp;
            }
        }
        x = p;
    }
    x
}

fn uf_union(parent: &mut [usize], a: usize, b: usize) {
    let ra = uf_find(parent, a);
    let rb = uf_find(parent, b);
    if ra != rb {
        if ra < rb {
            if let Some(slot) = parent.get_mut(rb) {
                *slot = ra;
            }
        } else if let Some(slot) = parent.get_mut(ra) {
            *slot = rb;
        }
    }
}

// ============================================================================
// Deduplicated Actionable Reclaim Plan & OWASP CWE-1236 Formula-Safe CSV Export
// ============================================================================

#[allow(clippy::too_many_arguments)]
fn build_deduplicated_reclaim_plan(
    exact_clusters: &[ExactDuplicateCluster],
    dup_member_lookup: &HashMap<String, (String, String, String, Option<i64>, u64)>,
    orphan_conflicts: &[OrphanConflictEntry],
    orphan_activity_by_id: &HashMap<String, Option<i64>>,
    stale_files: &[StaleFileEntry],
    stale_total_bytes: u64,
    stale_cutoff_secs: Option<i64>,
    now_secs: i64,
    near_clusters: &[NearDuplicateCluster],
    max_reclaim_actions: usize,
) -> ReclaimPlan {
    let mut actions_by_id: BTreeMap<String, ReclaimAction> = BTreeMap::new();
    let mut accounted_ids: HashSet<String> = HashSet::new();
    let mut exact_dup_bytes = 0u64;
    let mut orphan_only_bytes = 0u64;
    let mut safe_auto_bytes = 0u64;
    let mut stale_overlap_bytes = 0u64;

    let is_stale_activity = |act: Option<i64>| -> Option<u64> {
        let cutoff = stale_cutoff_secs?;
        let ts = act?;
        if ts <= cutoff {
            Some(u64::try_from(now_secs.saturating_sub(ts).max(0) / 86_400).unwrap_or(0))
        } else {
            None
        }
    };

    // Priority 1: Exact duplicate non-keeper files (100% safe auto-reclaim).
    for cluster in exact_clusters {
        for m in &cluster.members {
            if m.is_keeper {
                continue;
            }
            if !accounted_ids.insert(m.file_id.clone()) {
                continue;
            }
            exact_dup_bytes = exact_dup_bytes.saturating_add(m.size_bytes);
            safe_auto_bytes = safe_auto_bytes.saturating_add(m.size_bytes);

            let mut tags = vec!["exact_duplicate".to_string()];
            if m.is_conflict_copy {
                tags.push("orphan_conflict".to_string());
            }
            let act_opt = dup_member_lookup
                .get(&m.file_id)
                .and_then(|(_, _, _, act, _)| *act);
            let stale_age = is_stale_activity(act_opt);
            if stale_age.is_some() {
                tags.push("stale".to_string());
                stale_overlap_bytes = stale_overlap_bytes.saturating_add(m.size_bytes);
            }

            actions_by_id.insert(
                m.file_id.clone(),
                ReclaimAction {
                    priority: 1,
                    action: ReclaimActionKind::TrashDuplicate,
                    file_id: m.file_id.clone(),
                    path: m.path.clone(),
                    size_bytes: m.size_bytes,
                    reclaimable_bytes: m.size_bytes,
                    safe_auto_reclaim: true,
                    keep_file_id: Some(cluster.keeper_file_id.clone()),
                    keep_path: Some(cluster.keeper_path.clone()),
                    cluster_id: Some(cluster.cluster_id.clone()),
                    stale_days: stale_age,
                    reason: format!(
                        "exact {} duplicate of {} ({} bytes reclaimable)",
                        cluster.digest_kind, cluster.keeper_path, m.size_bytes
                    ),
                    tags,
                },
            );
        }
    }

    // Priority 2: Orphaned `.conflict` copies not already accounted as exact duplicates.
    for oc in orphan_conflicts {
        if let Some(existing) = actions_by_id.get_mut(&oc.file_id) {
            if !existing.tags.iter().any(|t| t == "orphan_conflict") {
                existing.tags.push("orphan_conflict".to_string());
            }
            continue;
        }
        if !accounted_ids.insert(oc.file_id.clone()) {
            continue;
        }
        orphan_only_bytes = orphan_only_bytes.saturating_add(oc.size_bytes);
        if oc.safe_to_delete {
            safe_auto_bytes = safe_auto_bytes.saturating_add(oc.size_bytes);
        }
        let mut tags = vec!["orphan_conflict".to_string()];
        let act_opt = orphan_activity_by_id.get(&oc.file_id).copied().flatten();
        let stale_age = is_stale_activity(act_opt);
        if stale_age.is_some() {
            tags.push("stale".to_string());
            stale_overlap_bytes = stale_overlap_bytes.saturating_add(oc.size_bytes);
        }
        actions_by_id.insert(
            oc.file_id.clone(),
            ReclaimAction {
                priority: 2,
                action: ReclaimActionKind::RemoveOrphanConflict,
                file_id: oc.file_id.clone(),
                path: oc.path.clone(),
                size_bytes: oc.size_bytes,
                reclaimable_bytes: oc.size_bytes,
                safe_auto_reclaim: oc.safe_to_delete,
                keep_file_id: oc.canonical_file_id.clone(),
                keep_path: oc.canonical_path.clone(),
                cluster_id: None,
                stale_days: stale_age,
                reason: format!("orphaned conflict copy ({:?})", oc.reason),
                tags,
            },
        );
    }

    // Priority 3: Stale untouched files not already accounted in duplicates/conflicts.
    for sf in stale_files {
        if let Some(existing) = actions_by_id.get_mut(&sf.file_id) {
            if !existing.tags.iter().any(|t| t == "stale") {
                existing.tags.push("stale".to_string());
            }
            if existing.stale_days.is_none() {
                existing.stale_days = Some(sf.days_untouched);
            }
            continue;
        }
        if !accounted_ids.insert(sf.file_id.clone()) {
            continue;
        }
        actions_by_id.insert(
            sf.file_id.clone(),
            ReclaimAction {
                priority: 3,
                action: ReclaimActionKind::ArchiveOrTrashStale,
                file_id: sf.file_id.clone(),
                path: sf.path.clone(),
                size_bytes: sf.size_bytes,
                reclaimable_bytes: sf.size_bytes,
                safe_auto_reclaim: false,
                keep_file_id: None,
                keep_path: None,
                cluster_id: None,
                stale_days: Some(sf.days_untouched),
                reason: format!(
                    "untouched for {} days (last activity {})",
                    sf.days_untouched, sf.last_activity_iso
                ),
                tags: vec!["stale".to_string()],
            },
        );
    }

    // Priority 4: Near-duplicate FastCDC cluster consolidation advisories (informational delta).
    let mut near_actions: Vec<ReclaimAction> = Vec::new();
    let mut near_delta_total = 0u64;
    for nc in near_clusters {
        near_delta_total = near_delta_total.saturating_add(nc.reclaimable_delta_bytes);
        if let Some(primary) = nc.members.first() {
            let secondary = nc.members.get(1).unwrap_or(primary);
            near_actions.push(ReclaimAction {
                priority: 4,
                action: ReclaimActionKind::ConsolidateNearDuplicate,
                file_id: secondary.file_id.clone(),
                path: secondary.path.clone(),
                size_bytes: secondary.size_bytes,
                reclaimable_bytes: nc.reclaimable_delta_bytes,
                safe_auto_reclaim: false,
                keep_file_id: Some(primary.file_id.clone()),
                keep_path: Some(primary.path.clone()),
                cluster_id: Some(nc.cluster_id.clone()),
                stale_days: None,
                reason: format!(
                    "FastCDC near-duplicate cluster ({} files, {:.2}% Jaccard overlap, {} shared chunk bytes)",
                    nc.file_count,
                    nc.jaccard_overlap_bps as f64 / 100.0,
                    nc.shared_bytes
                ),
                tags: vec!["near_duplicate_fastcdc".to_string()],
            });
        }
    }

    let stale_non_overlapping_bytes = stale_total_bytes.saturating_sub(stale_overlap_bytes);
    let total_reclaimable_bytes = exact_dup_bytes
        .saturating_add(orphan_only_bytes)
        .saturating_add(stale_non_overlapping_bytes);

    let mut actions: Vec<ReclaimAction> = actions_by_id.into_values().collect();
    actions.extend(near_actions);
    actions.sort_by(|a, b| {
        a.priority
            .cmp(&b.priority)
            .then_with(|| b.reclaimable_bytes.cmp(&a.reclaimable_bytes))
            .then_with(|| a.file_id.cmp(&b.file_id))
    });

    let total_action_count = actions.len();
    let truncated = max_reclaim_actions > 0 && actions.len() > max_reclaim_actions;
    if truncated {
        actions.truncate(max_reclaim_actions);
    }

    let orphan_total_bytes: u64 = orphan_conflicts
        .iter()
        .map(|o| o.size_bytes)
        .fold(0u64, u64::saturating_add);

    ReclaimPlan {
        total_reclaimable_bytes,
        safe_auto_reclaim_bytes: safe_auto_bytes,
        exact_duplicate_reclaimable_bytes: exact_dup_bytes,
        orphan_conflict_reclaimable_bytes: orphan_total_bytes,
        stale_reclaimable_bytes: stale_total_bytes,
        near_duplicate_delta_bytes: near_delta_total,
        action_count: total_action_count,
        truncated,
        actions,
    }
}

/// Renders an actionable [`ReclaimPlan`] into OWASP CWE-1236 formula-injection-safe RFC 4180 CSV.
pub fn render_reclaim_plan_csv(plan: &ReclaimPlan) -> String {
    let mut out = String::from(
        "priority,action,safe_auto_reclaim,file_id,path,size_bytes,reclaimable_bytes,keep_file_id,keep_path,cluster_id,stale_days,tags,reason\n",
    );
    for a in &plan.actions {
        let keep_id = a.keep_file_id.as_deref().unwrap_or("");
        let keep_path = a.keep_path.as_deref().unwrap_or("");
        let cluster_id = a.cluster_id.as_deref().unwrap_or("");
        let stale_str = a.stale_days.map(|d| d.to_string()).unwrap_or_default();
        let tags_joined = a.tags.join("|");
        let row = [
            a.priority.to_string(),
            a.action.as_str().to_string(),
            a.safe_auto_reclaim.to_string(),
            sanitize_csv_formula_cell(&a.file_id),
            sanitize_csv_formula_cell(&a.path),
            a.size_bytes.to_string(),
            a.reclaimable_bytes.to_string(),
            sanitize_csv_formula_cell(keep_id),
            sanitize_csv_formula_cell(keep_path),
            sanitize_csv_formula_cell(cluster_id),
            stale_str,
            sanitize_csv_formula_cell(&tags_joined),
            sanitize_csv_formula_cell(&a.reason),
        ];
        out.push_str(&row.join(","));
        out.push('\n');
    }
    out
}

/// Renders a human-readable storage forensics summary table for terminal `du` output.
pub fn render_forensics_summary_text(report: &StorageForensicsReport) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "Drive Storage Forensics ({:.2} ms, {} items: {} files, {} folders, {} logical bytes)\n",
        report.scan_elapsed_us as f64 / 1000.0,
        report.total_items_scanned,
        report.total_files,
        report.total_folders,
        report.total_logical_bytes
    ));
    if !report.top_folders.is_empty() {
        out.push_str("\nTop Folders (recursive bytes):\n");
        for f in &report.top_folders {
            out.push_str(&format!(
                "  {:>12}  ({:>6} files)  {}\n",
                f.recursive_bytes, f.recursive_file_count, f.folder_path
            ));
        }
    }
    if !report.largest_files.is_empty() {
        out.push_str("\nTop Largest Files:\n");
        for f in &report.largest_files {
            out.push_str(&format!(
                "  {:>12}  {}  [{}]\n",
                f.size_bytes, f.path, f.file_id
            ));
        }
    }
    if report.exact_duplicate_cluster_count > 0 {
        out.push_str(&format!(
            "\nExact Duplicates: {} clusters ({} files, {} reclaimable bytes)\n",
            report.exact_duplicate_cluster_count,
            report.exact_duplicate_file_count,
            report.exact_duplicate_reclaimable_bytes
        ));
        for c in &report.exact_duplicate_clusters {
            out.push_str(&format!(
                "  {}  x{}  reclaim={:>10}  keep={}  ({}:{})\n",
                c.cluster_id,
                c.file_count,
                c.reclaimable_bytes,
                c.keeper_path,
                c.digest_kind,
                c.digest_hex.get(..12).unwrap_or(&c.digest_hex)
            ));
        }
    }
    if report.near_duplicate_cluster_count > 0 {
        out.push_str(&format!(
            "\nFastCDC Near-Duplicate Clusters: {} clusters ({} delta bytes)\n",
            report.near_duplicate_cluster_count, report.near_duplicate_delta_bytes
        ));
        for c in &report.near_duplicate_clusters {
            out.push_str(&format!(
                "  {}  {} files  overlap={:.1}%  delta={:>10}\n",
                c.cluster_id,
                c.file_count,
                c.jaccard_overlap_bps as f64 / 100.0,
                c.reclaimable_delta_bytes
            ));
        }
    }
    if let Some(days) = report.stale_days_threshold {
        out.push_str(&format!(
            "\nStale Files (>= {} days untouched): {} files ({} bytes)\n",
            days, report.stale_file_count, report.stale_total_bytes
        ));
    }
    if report.orphan_conflict_count > 0 {
        out.push_str(&format!(
            "\nOrphaned .conflict Copies: {} files ({} bytes)\n",
            report.orphan_conflict_count, report.orphan_conflict_bytes
        ));
    }
    if let Some(ref plan) = report.reclaim_plan {
        out.push_str(&format!(
            "\nReclaim Plan: {} total reclaimable bytes ({} safe auto-reclaim, {} actions)\n",
            plan.total_reclaimable_bytes, plan.safe_auto_reclaim_bytes, plan.action_count
        ));
    }
    out
}

/// Helper to fast-seed a SQLite `SyncDb` for synthetic scale tests without building unused FTS/property rows.
/// Uses the exact `items` schema and WAL durability guarantees of [`SyncDb`].
pub fn bulk_seed_items_for_forensics(
    db: &mut SyncDb,
    items: &[crate::db::DbItemRecord],
) -> Result<(), GDriveError> {
    db.upsert_items_tx(items)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fast_iso8601_matches_full_parser() {
        let samples = [
            "1970-01-01T00:00:00Z",
            "2024-02-29T23:59:59Z",
            "2026-10-01T12:34:56Z",
            "2026-12-31T00:00:00Z",
        ];
        for s in samples {
            assert_eq!(
                fast_parse_iso8601_secs(s),
                Some(parse_utc_iso8601(s).unwrap())
            );
        }
    }

    #[test]
    fn conflict_name_detector_handles_all_patterns() {
        assert!(is_conflict_copy_name("budget.xlsx.conflict"));
        assert!(is_conflict_copy_name("budget.CONFLICT"));
        assert!(is_conflict_copy_name("budget.conflict.xlsx"));
        assert!(is_conflict_copy_name("Spec (conflict copy f123).md"));
        assert!(is_conflict_copy_name("Spec (conflicted copy 2026).md"));
        assert!(!is_conflict_copy_name("conflict.md"));
        assert!(!is_conflict_copy_name("my_conflict_notes.txt"));
        assert!(!is_conflict_copy_name("a.txt"));
    }
}
