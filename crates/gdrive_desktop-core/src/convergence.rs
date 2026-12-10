use crate::audit_log::{
    AuditAction, AuditChainVerificationReport, ComplianceAuditEntry, ComplianceAuditInput,
    ComplianceAuditLog,
};
use crate::checksum::{md5_hex, sha256_hex};
use crate::conflict_merge::{semantic_merge_3way, MergeOutcome, SemanticMergeConfig};
use crate::db::{DbItemRecord, SyncDb, MY_DRIVE_TOKEN_KEY};
use crate::error::GDriveError;
use crate::migrate_mode::path_matches_any_pin;
use crate::model::{
    ChangeListPage, DriveChange, DriveFile, FileCapabilities, FileResidency, SharedDrive, SyncMode,
};
use crate::shared_drive_acl::{
    intersect_capabilities, readonly_preserved_copy_rel_path, AclSuppressionTracker,
    SharedDriveAclGuard, SharedDriveOperation, WorkspaceSharedDriveRole,
};
use crate::sync::{plan_sync_v3, ConflictReason, SyncAction, SyncPlanConfig, SyncSnapshot};
use crate::tree::{DriveTree, MaterializedTree, RootMode, TreeConfig};
use crate::unicode_norm::{to_nfc, to_nfd, unicode_canonical_eq};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Default base UTC epoch timestamp for deterministic chaos simulation audit logs
/// (`2026-10-01T00:00:00Z`).
pub const DEFAULT_CHAOS_BASE_EPOCH_SECS: i64 = 1_790_812_800;

/// Heterogeneous OS / sync-mode device archetype modeled in the 5-device chaos harness.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "snake_case")]
pub enum DeviceOs {
    /// macOS APFS/HFS+ client that decomposes filenames into Unicode NFD and is case-insensitive.
    MacOsNfd,
    /// Windows NTFS client that is case-insensitive and enforces Windows filename sanitization.
    WindowsNtfs,
    /// Linux ext4/btrfs UTF-8 NFC case-sensitive Mirror client.
    LinuxUtf8Mirror,
    /// Stream-mode client keeping pinned folders hydrated offline and unpinned clean files as stubs.
    StreamPinned,
    /// Read-only Shared Drive viewer client (`viewer` ACL role) subject to intermittent partitions.
    ReadOnlyViewer,
}

/// Complete behavioral profile for a single device participating in multi-device chaos testing.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeviceProfile {
    pub device_id: String,
    pub os: DeviceOs,
    pub sync_mode: SyncMode,
    pub case_insensitive: bool,
    pub decomposes_nfd: bool,
    pub unicode_normalization_guard: bool,
    pub my_drive_writable: bool,
    /// Effective Workspace Shared Drive membership role per `drive_id`.
    #[serde(default)]
    pub shared_drive_roles: BTreeMap<String, WorkspaceSharedDriveRole>,
    /// Offline-pinned relative path prefixes (used when `sync_mode == SyncMode::StreamFiles`).
    #[serde(default)]
    pub pinned_prefixes: Vec<String>,
    /// Enable 3-way semantic JSON/CSV/Markdown auto-merging on concurrent edits.
    #[serde(default = "default_true")]
    pub semantic_auto_merge: bool,
}

fn default_true() -> bool {
    true
}

impl DeviceProfile {
    /// Builds the `TreeConfig` representing this device's local filesystem semantics.
    pub fn tree_config(&self) -> TreeConfig {
        TreeConfig {
            root_mode: RootMode::Auto,
            case_insensitive: self.case_insensitive,
            unicode_normalization_guard: self.unicode_normalization_guard,
            ..TreeConfig::default()
        }
    }

    /// Transforms a filename into this device's local disk representation (NFD on macOS, NFC elsewhere).
    pub fn disk_name(&self, name: &str) -> String {
        if self.decomposes_nfd {
            to_nfd(name)
        } else {
            to_nfc(name)
        }
    }

    /// Returns the effective Workspace role for `drive_id` (or `None` for My Drive).
    pub fn role_for_drive(&self, drive_id: Option<&str>) -> Option<WorkspaceSharedDriveRole> {
        drive_id.map(|did| {
            self.shared_drive_roles
                .get(did)
                .copied()
                .unwrap_or(WorkspaceSharedDriveRole::Viewer)
        })
    }

    /// Returns `true` if this device can write to at least one Drive scope.
    pub fn is_writable_anywhere(&self) -> bool {
        self.my_drive_writable
            || self
                .shared_drive_roles
                .values()
                .any(|role| !role.is_read_only())
    }

    /// Returns `true` if `drive_id` permits content edits on this device.
    pub fn is_writable_on_drive(&self, drive_id: Option<&str>) -> bool {
        match drive_id {
            None => self.my_drive_writable,
            Some(did) => self
                .shared_drive_roles
                .get(did)
                .is_some_and(|r| !r.is_read_only()),
        }
    }
}

/// Returns the canonical 5 heterogeneous device profiles:
/// 1. `macos_nfd`: macOS NFD case-insensitive Mirror client (Organizer)
/// 2. `windows_ntfs`: Windows NTFS case-insensitive Mirror client (ContentManager)
/// 3. `linux_utf8`: Linux UTF-8 NFC case-sensitive Mirror client (Organizer)
/// 4. `stream_pinned`: Stream-mode client with offline-pinned folders (ContentManager)
/// 5. `readonly_viewer`: Read-only Shared Drive viewer (Viewer on Shared Drive + read-only My Drive)
pub fn default_five_device_profiles(
    shared_drive_id: &str,
    shared_drive_name: &str,
) -> Vec<DeviceProfile> {
    let mut org_roles = BTreeMap::new();
    org_roles.insert(
        shared_drive_id.to_string(),
        WorkspaceSharedDriveRole::Organizer,
    );

    let mut cm_roles = BTreeMap::new();
    cm_roles.insert(
        shared_drive_id.to_string(),
        WorkspaceSharedDriveRole::ContentManager,
    );

    let mut viewer_roles = BTreeMap::new();
    viewer_roles.insert(
        shared_drive_id.to_string(),
        WorkspaceSharedDriveRole::Viewer,
    );

    vec![
        DeviceProfile {
            device_id: "macos_nfd".to_string(),
            os: DeviceOs::MacOsNfd,
            sync_mode: SyncMode::Mirror,
            case_insensitive: true,
            decomposes_nfd: true,
            unicode_normalization_guard: true,
            my_drive_writable: true,
            shared_drive_roles: org_roles.clone(),
            pinned_prefixes: Vec::new(),
            semantic_auto_merge: true,
        },
        DeviceProfile {
            device_id: "windows_ntfs".to_string(),
            os: DeviceOs::WindowsNtfs,
            sync_mode: SyncMode::Mirror,
            case_insensitive: true,
            decomposes_nfd: false,
            unicode_normalization_guard: true,
            my_drive_writable: true,
            shared_drive_roles: cm_roles.clone(),
            pinned_prefixes: Vec::new(),
            semantic_auto_merge: true,
        },
        DeviceProfile {
            device_id: "linux_utf8".to_string(),
            os: DeviceOs::LinuxUtf8Mirror,
            sync_mode: SyncMode::Mirror,
            case_insensitive: false,
            decomposes_nfd: false,
            unicode_normalization_guard: true,
            my_drive_writable: true,
            shared_drive_roles: org_roles,
            pinned_prefixes: Vec::new(),
            semantic_auto_merge: true,
        },
        DeviceProfile {
            device_id: "stream_pinned".to_string(),
            os: DeviceOs::StreamPinned,
            sync_mode: SyncMode::StreamFiles,
            case_insensitive: false,
            decomposes_nfd: false,
            unicode_normalization_guard: true,
            my_drive_writable: true,
            shared_drive_roles: cm_roles,
            pinned_prefixes: vec![
                "My Drive/Pinned".to_string(),
                format!("Shared Drives/{shared_drive_name}/Pinned"),
                "Pinned".to_string(),
            ],
            semantic_auto_merge: true,
        },
        DeviceProfile {
            device_id: "readonly_viewer".to_string(),
            os: DeviceOs::ReadOnlyViewer,
            sync_mode: SyncMode::Mirror,
            case_insensitive: false,
            decomposes_nfd: false,
            unicode_normalization_guard: true,
            my_drive_writable: false,
            shared_drive_roles: viewer_roles,
            pinned_prefixes: Vec::new(),
            semantic_auto_merge: true,
        },
    ]
}

/// Authoritative server-side file object with full revision history for 3-way semantic merges.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChaosRemoteFile {
    pub meta: DriveFile,
    pub content: Vec<u8>,
    pub revisions: BTreeMap<u64, Vec<u8>>,
}

/// Single linearizable commit recorded on the authoritative Drive server.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LinearizableCommit {
    pub commit_seq: u64,
    pub actor_device: String,
    pub op_kind: String,
    pub file_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drive_id: Option<String>,
    pub version: u64,
    pub trashed: bool,
    pub content_sha256: String,
}

/// Authoritative simulated Drive v3 server backing the 5-device chaos harness.
#[derive(Debug, Clone, Default)]
pub struct ChaosDriveServer {
    pub files: BTreeMap<String, ChaosRemoteFile>,
    pub shared_drives: BTreeMap<String, SharedDrive>,
    pub change_log: Vec<DriveChange>,
    pub linearizable_history: Vec<LinearizableCommit>,
    next_commit_seq: u64,
}

impl ChaosDriveServer {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register_shared_drive(&mut self, drive: SharedDrive) {
        self.shared_drives.insert(drive.id.clone(), drive);
    }

    /// Commits a file upsert with strictly monotonic per-file version and linearizable commit log.
    pub fn commit_upsert(
        &mut self,
        actor_device: &str,
        op_kind: &str,
        mut meta: DriveFile,
        content: Vec<u8>,
        epoch_secs: i64,
    ) -> u64 {
        let prev_version = self
            .files
            .get(&meta.id)
            .and_then(|f| f.meta.version)
            .unwrap_or(0);
        let next_version = prev_version.saturating_add(1);
        meta.version = Some(next_version);
        meta.modified_time = crate::audit_log::format_utc_iso8601(epoch_secs);
        if meta.is_folder() {
            meta.md5_checksum = None;
            meta.sha256_checksum = None;
            meta.size = 0;
        } else {
            meta.md5_checksum = Some(md5_hex(&content));
            meta.sha256_checksum = Some(sha256_hex(&content));
            meta.size = content.len() as u64;
        }

        let content_sha256 = meta
            .sha256_checksum
            .clone()
            .unwrap_or_else(|| sha256_hex(b""));

        let mut revisions = self
            .files
            .get(&meta.id)
            .map(|f| f.revisions.clone())
            .unwrap_or_default();
        if !meta.is_folder() {
            revisions.insert(next_version, content.clone());
        }

        let change = DriveChange {
            file_id: meta.id.clone(),
            removed: false,
            drive_id: meta.drive_id.clone(),
            time: Some(meta.modified_time.clone()),
            file: Some(meta.clone()),
        };

        self.next_commit_seq = self.next_commit_seq.saturating_add(1);
        self.linearizable_history.push(LinearizableCommit {
            commit_seq: self.next_commit_seq,
            actor_device: actor_device.to_string(),
            op_kind: op_kind.to_string(),
            file_id: meta.id.clone(),
            drive_id: meta.drive_id.clone(),
            version: next_version,
            trashed: meta.trashed,
            content_sha256,
        });

        self.files.insert(
            meta.id.clone(),
            ChaosRemoteFile {
                meta,
                content,
                revisions,
            },
        );
        self.change_log.push(change);
        next_version
    }

    /// Returns a paginated `changes.list` page starting at `start_token`.
    pub fn list_changes(&self, start_token: usize, page_size: usize) -> ChangeListPage {
        let effective = page_size.max(1);
        let total = self.change_log.len();
        let clamped_start = start_token.min(total);
        let end = clamped_start.saturating_add(effective).min(total);
        let slice = self
            .change_log
            .get(clamped_start..end)
            .map(<[DriveChange]>::to_vec)
            .unwrap_or_default();

        if end < total {
            ChangeListPage {
                start_page_token: Some(clamped_start.to_string()),
                next_page_token: Some(end.to_string()),
                new_start_page_token: None,
                changes: slice,
            }
        } else {
            ChangeListPage {
                start_page_token: Some(clamped_start.to_string()),
                next_page_token: None,
                new_start_page_token: Some(total.to_string()),
                changes: slice,
            }
        }
    }
}

/// Local file state on one simulated heterogeneous device.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChaosLocalFile {
    pub meta: DriveFile,
    /// Hydrated local bytes (`None` when residency is `CloudStub` and clean).
    pub hydrated_content: Option<Vec<u8>>,
    pub residency: FileResidency,
    pub locally_dirty: bool,
    pub base_version: u64,
}

/// Preserved local conflict or read-only draft copy stored safely outside remote overwrite paths.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChaosPreservedCopy {
    pub preserved_path: String,
    pub original_file_id: String,
    pub reason: String,
    pub content_sha256: String,
    pub size: u64,
}

/// Full runtime state of one simulated device including its own SQLite hash-chained audit log.
pub struct ChaosDevice {
    pub profile: DeviceProfile,
    pub online: bool,
    pub local_files: BTreeMap<String, ChaosLocalFile>,
    pub baseline: BTreeMap<String, DriveFile>,
    pub baseline_contents: BTreeMap<String, Vec<u8>>,
    pub remote_cache: DriveTree,
    pub next_change_token: usize,
    pub preserved_copies: BTreeMap<String, ChaosPreservedCopy>,
    pub acl_tracker: AclSuppressionTracker,
    pub audit_log: ComplianceAuditLog,
    pub sync_rounds: usize,
    pub rename_ops_sent: usize,
    pub semantic_merges_applied: usize,
    pub conflict_copies_created: usize,
    pub acl_denials_recorded: usize,
    pub network_drops_encountered: usize,
    pub partition_events: usize,
    pub hydrations: usize,
    pub dehydrations: usize,
}

impl ChaosDevice {
    pub fn new(profile: DeviceProfile) -> Result<Self, GDriveError> {
        let audit_log = ComplianceAuditLog::open_in_memory()?;
        Ok(Self {
            profile,
            online: true,
            local_files: BTreeMap::new(),
            baseline: BTreeMap::new(),
            baseline_contents: BTreeMap::new(),
            remote_cache: DriveTree::new(),
            next_change_token: 0,
            preserved_copies: BTreeMap::new(),
            acl_tracker: AclSuppressionTracker::new(),
            audit_log,
            sync_rounds: 0,
            rename_ops_sent: 0,
            semantic_merges_applied: 0,
            conflict_copies_created: 0,
            acl_denials_recorded: 0,
            network_drops_encountered: 0,
            partition_events: 0,
            hydrations: 0,
            dehydrations: 0,
        })
    }

    fn record_audit(
        &mut self,
        action: AuditAction,
        path: &str,
        content_hash: &str,
        detail: &str,
        epoch_secs: i64,
    ) -> Result<ComplianceAuditEntry, GDriveError> {
        let input = ComplianceAuditInput::new(
            self.profile.device_id.clone(),
            action,
            path,
            content_hash,
            detail,
        )
        .with_timestamp_secs(epoch_secs);
        self.audit_log.append(&input)
    }

    /// Materializes this device's current local tree using its OS-specific `TreeConfig`.
    pub fn materialize_local_tree(
        &self,
        shared_drives: &[SharedDrive],
    ) -> Result<MaterializedTree, GDriveError> {
        let files: Vec<DriveFile> = self.local_files.values().map(|f| f.meta.clone()).collect();
        let tree = DriveTree::from_files(&files, shared_drives);
        tree.materialize(&self.profile.tree_config())
    }
}

/// Deterministic operation applied to the 5-device cross-OS chaos harness.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum ChaosOp {
    CreateFolder {
        device_id: String,
        folder_id: String,
        name: String,
        #[serde(default)]
        parent_id: Option<String>,
        #[serde(default)]
        drive_id: Option<String>,
    },
    CreateFile {
        device_id: String,
        file_id: String,
        name: String,
        #[serde(default)]
        parent_id: Option<String>,
        #[serde(default)]
        drive_id: Option<String>,
        mime_type: String,
        content: Vec<u8>,
    },
    EditFile {
        device_id: String,
        file_id: String,
        new_content: Vec<u8>,
    },
    EditJsonKey {
        device_id: String,
        file_id: String,
        key: String,
        value: String,
    },
    EditCsvRow {
        device_id: String,
        file_id: String,
        row_key: String,
        column_index: usize,
        new_value: String,
    },
    EditMarkdownLine {
        device_id: String,
        file_id: String,
        line_index: usize,
        new_line: String,
    },
    RenameItem {
        device_id: String,
        file_id: String,
        new_name: String,
    },
    MoveItem {
        device_id: String,
        file_id: String,
        #[serde(default)]
        new_parent_id: Option<String>,
    },
    DeleteItem {
        device_id: String,
        file_id: String,
    },
    SetNetworkOnline {
        device_id: String,
        online: bool,
    },
    SyncDevice {
        device_id: String,
        #[serde(default)]
        drop_after_actions: Option<usize>,
    },
    EvictStreamCache {
        device_id: String,
    },
}

/// Canonical converged state fingerprint of a single active Drive item.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConvergedFileFingerprint {
    pub file_id: String,
    pub canonical_nfc_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_parent: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drive_id: Option<String>,
    pub is_folder: bool,
    pub size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub md5_checksum: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256_checksum: Option<String>,
}

/// Per-device verification metrics included in [`MultiDeviceConvergenceReport`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeviceConvergenceSummary {
    pub device_id: String,
    pub os: DeviceOs,
    pub sync_mode: SyncMode,
    pub is_writable_anywhere: bool,
    pub bijective_tree: bool,
    pub active_item_count: usize,
    pub pinned_hydrated_count: usize,
    pub stub_count: usize,
    pub preserved_local_copy_count: usize,
    pub sync_rounds: usize,
    pub rename_ops_sent: usize,
    pub semantic_merges_applied: usize,
    pub conflict_copies_created: usize,
    pub acl_denials_recorded: usize,
    pub network_drops_encountered: usize,
    pub partition_events: usize,
    pub hydrations: usize,
    pub dehydrations: usize,
    pub audit_chain_valid: bool,
    pub audit_entries_count: usize,
    pub audit_head_hash: String,
    pub unicode_collisions_disambiguated: usize,
    pub parent_cycles_broken: usize,
}

/// Linearizability proof summary over the server's committed write log.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LinearizabilitySummary {
    pub linearizable: bool,
    pub total_server_commits: usize,
    pub contiguous_commit_seqs: bool,
    pub monotonic_file_versions: bool,
    pub final_state_matches_latest_commits: bool,
    pub unauthorized_readonly_commits: usize,
}

/// Complete deterministic verification report emitted by [`MultiDeviceChaosHarness::verify_convergence`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MultiDeviceConvergenceReport {
    pub converged: bool,
    pub rounds_to_converge: usize,
    pub quiescent_rounds_checked: usize,
    pub quiescent_actions_emitted: usize,
    pub rename_ping_pong_detected: bool,
    pub all_writable_hashes_identical: bool,
    pub readonly_viewer_hashes_identical: bool,
    pub all_trees_bijective: bool,
    pub stream_pinned_invariants_ok: bool,
    pub zero_silent_data_loss: bool,
    pub missing_protected_hashes: Vec<String>,
    pub missing_readonly_draft_hashes: Vec<String>,
    pub all_audit_chains_valid: bool,
    pub total_semantic_merges: usize,
    pub total_conflict_copies: usize,
    pub total_acl_denials: usize,
    pub total_network_drops_recovered: usize,
    pub active_server_files: usize,
    pub server_unicode_collisions_disambiguated: usize,
    pub linearizability: LinearizabilitySummary,
    pub devices: BTreeMap<String, DeviceConvergenceSummary>,
    pub converged_fingerprints: BTreeMap<String, ConvergedFileFingerprint>,
}

/// Parameters controlling deterministic seeded 5-device chaos schedule generation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChaosScheduleConfig {
    pub shared_drive_id: String,
    pub shared_drive_name: String,
    pub op_count: usize,
    pub partition_probability_pct: u8,
    pub midsync_drop_probability_pct: u8,
    pub readonly_attempt_probability_pct: u8,
    pub semantic_edit_probability_pct: u8,
    pub unicode_rename_probability_pct: u8,
    pub max_convergence_rounds: usize,
}

impl Default for ChaosScheduleConfig {
    fn default() -> Self {
        Self {
            shared_drive_id: "sd_team".to_string(),
            shared_drive_name: "TeamEng".to_string(),
            op_count: 100,
            partition_probability_pct: 15,
            midsync_drop_probability_pct: 20,
            readonly_attempt_probability_pct: 15,
            semantic_edit_probability_pct: 25,
            unicode_rename_probability_pct: 15,
            max_convergence_rounds: 24,
        }
    }
}

/// Pure-Rust deterministic SplitMix64 PRNG for bit-exact reproducible chaos schedules.
#[derive(Debug, Clone)]
pub struct DeterministicRng {
    state: u64,
}

impl DeterministicRng {
    pub fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    pub fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            return 0;
        }
        (self.next_u64() as usize) % bound
    }

    pub fn chance_pct(&mut self, pct: u8) -> bool {
        if pct == 0 {
            return false;
        }
        if pct >= 100 {
            return true;
        }
        (self.next_u64() % 100) < u64::from(pct)
    }
}

/// 5-Device Cross-OS Chaos Convergence & Linearizability Harness.
pub struct MultiDeviceChaosHarness {
    pub server: ChaosDriveServer,
    pub devices: BTreeMap<String, ChaosDevice>,
    pub page_size: usize,
    sim_epoch_secs: i64,
    /// All content SHA-256 hashes authored by writable devices.
    authored_writable_hashes: BTreeSet<String>,
    /// Content SHA-256 hashes intentionally superseded by a subsequent same-device edit/delete.
    superseded_hashes: BTreeSet<String>,
    /// Semantic merge provenance: `input_sha256 -> set of merged_output_sha256` values.
    merged_into: BTreeMap<String, BTreeSet<String>>,
    /// Content SHA-256 hashes authored by read-only devices (must be preserved in `.gdrive-local-copies`).
    readonly_draft_hashes: BTreeSet<String>,
}

impl MultiDeviceChaosHarness {
    /// Creates a new chaos harness initialized with `profiles` and `shared_drives`.
    pub fn new(
        profiles: Vec<DeviceProfile>,
        shared_drives: Vec<SharedDrive>,
    ) -> Result<Self, GDriveError> {
        let mut server = ChaosDriveServer::new();
        for sd in &shared_drives {
            server.register_shared_drive(sd.clone());
        }
        let mut devices = BTreeMap::new();
        for profile in profiles {
            let mut dev = ChaosDevice::new(profile)?;
            for sd in &shared_drives {
                dev.remote_cache.register_shared_drive(sd.clone());
            }
            devices.insert(dev.profile.device_id.clone(), dev);
        }
        Ok(Self {
            server,
            devices,
            page_size: 4,
            sim_epoch_secs: DEFAULT_CHAOS_BASE_EPOCH_SECS,
            authored_writable_hashes: BTreeSet::new(),
            superseded_hashes: BTreeSet::new(),
            merged_into: BTreeMap::new(),
            readonly_draft_hashes: BTreeSet::new(),
        })
    }

    /// Creates the default 5-device heterogeneous harness (macOS NFD, Windows NTFS, Linux UTF-8,
    /// Stream pinned, Read-only Shared Drive viewer) with one Shared Drive.
    pub fn default_five_devices(
        shared_drive_id: &str,
        shared_drive_name: &str,
    ) -> Result<Self, GDriveError> {
        let sd = SharedDrive::new(shared_drive_id, shared_drive_name);
        let profiles = default_five_device_profiles(shared_drive_id, shared_drive_name);
        Self::new(profiles, vec![sd])
    }

    pub fn with_page_size(mut self, page_size: usize) -> Self {
        self.page_size = page_size.max(1);
        self
    }

    fn tick_epoch(&mut self) -> i64 {
        let ts = self.sim_epoch_secs;
        self.sim_epoch_secs = self.sim_epoch_secs.saturating_add(1);
        ts
    }

    /// Seeds an initial folder or file directly on the server (representing pre-existing Drive state).
    pub fn seed_server_file(&mut self, meta: DriveFile, content: Vec<u8>) -> u64 {
        let ts = self.tick_epoch();
        if !meta.is_folder() && !meta.trashed {
            self.authored_writable_hashes.insert(sha256_hex(&content));
        }
        self.server
            .commit_upsert("seed", "seed_upsert", meta, content, ts)
    }

    /// Runs a single clean initial sync across all devices so everyone starts from the seeded state.
    pub fn initial_sync_all(&mut self) -> Result<(), GDriveError> {
        let ids: Vec<String> = self.devices.keys().cloned().collect();
        for id in ids {
            let _ = self.sync_device(&id, None)?;
        }
        Ok(())
    }

    /// Executes a single [`ChaosOp`] on the harness.
    pub fn apply_op(&mut self, op: &ChaosOp) -> Result<(), GDriveError> {
        match op {
            ChaosOp::CreateFolder {
                device_id,
                folder_id,
                name,
                parent_id,
                drive_id,
            } => {
                let dev = self
                    .devices
                    .get_mut(device_id)
                    .ok_or_else(|| GDriveError::UnknownClient(device_id.clone()))?;
                let disk_name = dev.profile.disk_name(name);
                let mut folder = DriveFile::folder(folder_id.clone(), disk_name);
                if let Some(pid) = parent_id {
                    folder.parents = vec![pid.clone()];
                }
                folder.drive_id = drive_id.clone();
                dev.local_files.insert(
                    folder_id.clone(),
                    ChaosLocalFile {
                        meta: folder,
                        hydrated_content: None,
                        residency: FileResidency::Cached,
                        locally_dirty: true,
                        base_version: 0,
                    },
                );
                Ok(())
            }
            ChaosOp::CreateFile {
                device_id,
                file_id,
                name,
                parent_id,
                drive_id,
                mime_type,
                content,
            } => {
                let dev = self
                    .devices
                    .get_mut(device_id)
                    .ok_or_else(|| GDriveError::UnknownClient(device_id.clone()))?;
                let md5 = md5_hex(content);
                let sha = sha256_hex(content);
                let is_writable_target = dev.profile.is_writable_on_drive(drive_id.as_deref());
                if let Some(prev) = dev.local_files.get(file_id) {
                    if let Some(ref prev_sha) = prev.meta.sha256_checksum {
                        if is_writable_target {
                            self.superseded_hashes.insert(prev_sha.clone());
                        } else if prev.locally_dirty {
                            self.readonly_draft_hashes.remove(prev_sha);
                        }
                    }
                }
                if is_writable_target {
                    self.authored_writable_hashes.insert(sha.clone());
                } else {
                    self.readonly_draft_hashes.insert(sha.clone());
                }
                let disk_name = dev.profile.disk_name(name);
                let mut file = DriveFile::regular(file_id.clone(), disk_name, md5)
                    .with_sha256(sha)
                    .with_mime_type(mime_type.clone())
                    .with_size(content.len() as u64);
                if let Some(pid) = parent_id {
                    file.parents = vec![pid.clone()];
                }
                file.drive_id = drive_id.clone();
                dev.local_files.insert(
                    file_id.clone(),
                    ChaosLocalFile {
                        meta: file,
                        hydrated_content: Some(content.clone()),
                        residency: FileResidency::Cached,
                        locally_dirty: true,
                        base_version: 0,
                    },
                );
                Ok(())
            }
            ChaosOp::EditFile {
                device_id,
                file_id,
                new_content,
            } => self.apply_local_content_edit(device_id, file_id, new_content.clone()),
            ChaosOp::EditJsonKey {
                device_id,
                file_id,
                key,
                value,
            } => {
                let current = self.read_or_hydrate_local_bytes(device_id, file_id)?;
                let Some(bytes) = current else {
                    return Ok(());
                };
                let mut parsed: serde_json::Value =
                    match serde_json::from_slice::<serde_json::Value>(&bytes) {
                        Ok(v) if v.is_object() => v,
                        _ => serde_json::json!({}),
                    };
                if let Some(obj) = parsed.as_object_mut() {
                    obj.insert(key.clone(), serde_json::Value::String(value.clone()));
                }
                let next_bytes = serde_json::to_vec_pretty(&parsed)?;
                self.apply_local_content_edit(device_id, file_id, next_bytes)
            }
            ChaosOp::EditCsvRow {
                device_id,
                file_id,
                row_key,
                column_index,
                new_value,
            } => {
                let current = self.read_or_hydrate_local_bytes(device_id, file_id)?;
                let Some(bytes) = current else {
                    return Ok(());
                };
                let text = String::from_utf8_lossy(&bytes);
                let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
                let mut updated = false;
                for line in lines.iter_mut().skip(1) {
                    let mut cols: Vec<String> = line.split(',').map(str::to_string).collect();
                    if cols.first().map(String::as_str) == Some(row_key.as_str()) {
                        while cols.len() <= *column_index {
                            cols.push(String::new());
                        }
                        if let Some(slot) = cols.get_mut(*column_index) {
                            *slot = new_value.clone();
                        }
                        *line = cols.join(",");
                        updated = true;
                        break;
                    }
                }
                if !updated && !lines.is_empty() {
                    let col_count = lines
                        .first()
                        .map(|h| h.split(',').count())
                        .unwrap_or(2)
                        .max(column_index.saturating_add(1));
                    let mut cols = vec![String::new(); col_count];
                    if let Some(first) = cols.get_mut(0) {
                        *first = row_key.clone();
                    }
                    if let Some(slot) = cols.get_mut(*column_index) {
                        *slot = new_value.clone();
                    }
                    lines.push(cols.join(","));
                }
                let mut out = lines.join("\n");
                out.push('\n');
                self.apply_local_content_edit(device_id, file_id, out.into_bytes())
            }
            ChaosOp::EditMarkdownLine {
                device_id,
                file_id,
                line_index,
                new_line,
            } => {
                let current = self.read_or_hydrate_local_bytes(device_id, file_id)?;
                let Some(bytes) = current else {
                    return Ok(());
                };
                let text = String::from_utf8_lossy(&bytes);
                let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
                while lines.len() <= *line_index {
                    lines.push(String::new());
                }
                if let Some(slot) = lines.get_mut(*line_index) {
                    *slot = new_line.clone();
                }
                let mut out = lines.join("\n");
                out.push('\n');
                self.apply_local_content_edit(device_id, file_id, out.into_bytes())
            }
            ChaosOp::RenameItem {
                device_id,
                file_id,
                new_name,
            } => {
                let dev = self
                    .devices
                    .get_mut(device_id)
                    .ok_or_else(|| GDriveError::UnknownClient(device_id.clone()))?;
                let disk_name = dev.profile.disk_name(new_name);
                if let Some(local) = dev.local_files.get_mut(file_id) {
                    if !local.meta.trashed {
                        local.meta.name = disk_name;
                    }
                }
                Ok(())
            }
            ChaosOp::MoveItem {
                device_id,
                file_id,
                new_parent_id,
            } => {
                let dev = self
                    .devices
                    .get_mut(device_id)
                    .ok_or_else(|| GDriveError::UnknownClient(device_id.clone()))?;
                // Avoid trivial self-parenting; cross-device 2-node cycles are allowed to test cycle breaking!
                if new_parent_id.as_deref() == Some(file_id.as_str()) {
                    return Ok(());
                }
                let dest_drive = new_parent_id
                    .as_deref()
                    .and_then(|pid| dev.local_files.get(pid))
                    .map(|p| p.meta.drive_id.clone());
                if let Some(local) = dev.local_files.get_mut(file_id) {
                    if !local.meta.trashed {
                        // Only allow moves within the same Drive scope unless explicitly targeting valid folder.
                        if let Some(Some(dd)) = dest_drive.as_ref() {
                            if local.meta.drive_id.as_deref() != Some(dd.as_str()) {
                                return Ok(());
                            }
                        } else if dest_drive.is_some() && local.meta.drive_id.is_some() {
                            return Ok(());
                        }
                        local.meta.parents = new_parent_id.clone().into_iter().collect();
                    }
                }
                Ok(())
            }
            ChaosOp::DeleteItem { device_id, file_id } => {
                let dev = self
                    .devices
                    .get_mut(device_id)
                    .ok_or_else(|| GDriveError::UnknownClient(device_id.clone()))?;
                if let Some(local) = dev.local_files.get_mut(file_id) {
                    if !local.meta.trashed {
                        let is_writable = dev
                            .profile
                            .is_writable_on_drive(local.meta.drive_id.as_deref());
                        let can_trash_role =
                            match dev.profile.role_for_drive(local.meta.drive_id.as_deref()) {
                                Some(role) => role.capabilities().can_trash_or_delete(),
                                None => dev.profile.my_drive_writable,
                            };
                        if is_writable && can_trash_role {
                            if let Some(ref sha) = local.meta.sha256_checksum {
                                self.superseded_hashes.insert(sha.clone());
                            }
                        } else if !is_writable && local.locally_dirty {
                            if let Some(ref sha) = local.meta.sha256_checksum {
                                self.readonly_draft_hashes.remove(sha);
                            }
                        }
                        local.meta.trashed = true;
                        local.locally_dirty = false;
                    }
                }
                Ok(())
            }
            ChaosOp::SetNetworkOnline { device_id, online } => {
                let dev = self
                    .devices
                    .get_mut(device_id)
                    .ok_or_else(|| GDriveError::UnknownClient(device_id.clone()))?;
                if dev.online && !*online {
                    dev.partition_events = dev.partition_events.saturating_add(1);
                }
                dev.online = *online;
                Ok(())
            }
            ChaosOp::SyncDevice {
                device_id,
                drop_after_actions,
            } => {
                let _ = self.sync_device(device_id, *drop_after_actions)?;
                Ok(())
            }
            ChaosOp::EvictStreamCache { device_id } => {
                let dev = self
                    .devices
                    .get_mut(device_id)
                    .ok_or_else(|| GDriveError::UnknownClient(device_id.clone()))?;
                if dev.profile.sync_mode != SyncMode::StreamFiles {
                    return Ok(());
                }
                for local in dev.local_files.values_mut() {
                    if local.meta.is_folder() || local.meta.trashed {
                        continue;
                    }
                    // Strictly protect PinnedOffline and locally_dirty edits from dehydration!
                    if local.residency == FileResidency::Cached && !local.locally_dirty {
                        local.hydrated_content = None;
                        local.residency = FileResidency::CloudStub;
                        dev.dehydrations = dev.dehydrations.saturating_add(1);
                    }
                }
                Ok(())
            }
        }
    }

    fn read_or_hydrate_local_bytes(
        &mut self,
        device_id: &str,
        file_id: &str,
    ) -> Result<Option<Vec<u8>>, GDriveError> {
        let dev = self
            .devices
            .get_mut(device_id)
            .ok_or_else(|| GDriveError::UnknownClient(device_id.to_string()))?;
        let Some(local) = dev.local_files.get_mut(file_id) else {
            return Ok(None);
        };
        if local.meta.is_folder() || local.meta.trashed {
            return Ok(None);
        }
        if let Some(ref bytes) = local.hydrated_content {
            return Ok(Some(bytes.clone()));
        }
        // Transparent on-demand hydration for Stream CloudStub if online (otherwise fall back to baseline).
        if dev.online {
            if let Some(remote) = self.server.files.get(file_id) {
                local.hydrated_content = Some(remote.content.clone());
                local.residency = FileResidency::Cached;
                dev.hydrations = dev.hydrations.saturating_add(1);
                return Ok(Some(remote.content.clone()));
            }
        }
        if let Some(base_bytes) = dev.baseline_contents.get(file_id) {
            local.hydrated_content = Some(base_bytes.clone());
            local.residency = FileResidency::Cached;
            return Ok(Some(base_bytes.clone()));
        }
        Ok(None)
    }

    fn apply_local_content_edit(
        &mut self,
        device_id: &str,
        file_id: &str,
        new_content: Vec<u8>,
    ) -> Result<(), GDriveError> {
        let dev = self
            .devices
            .get_mut(device_id)
            .ok_or_else(|| GDriveError::UnknownClient(device_id.to_string()))?;
        let Some(local) = dev.local_files.get_mut(file_id) else {
            return Ok(());
        };
        if local.meta.trashed || local.meta.is_folder() {
            return Ok(());
        }
        let new_md5 = md5_hex(&new_content);
        let new_sha = sha256_hex(&new_content);
        if local.meta.sha256_checksum.as_deref() == Some(new_sha.as_str()) {
            return Ok(());
        }
        let is_writable = dev
            .profile
            .is_writable_on_drive(local.meta.drive_id.as_deref());
        if is_writable {
            if let Some(ref old_sha) = local.meta.sha256_checksum {
                self.superseded_hashes.insert(old_sha.clone());
            }
            self.authored_writable_hashes.insert(new_sha.clone());
        } else {
            if local.locally_dirty {
                if let Some(ref old_sha) = local.meta.sha256_checksum {
                    self.readonly_draft_hashes.remove(old_sha);
                }
            }
            self.readonly_draft_hashes.insert(new_sha.clone());
        }

        local.meta.md5_checksum = Some(new_md5);
        local.meta.sha256_checksum = Some(new_sha);
        local.meta.size = new_content.len() as u64;
        local.hydrated_content = Some(new_content);
        if local.residency == FileResidency::CloudStub {
            local.residency = FileResidency::Cached;
        }
        local.locally_dirty = true;
        Ok(())
    }

    /// Projects the server's Shared Drives with the exact effective Workspace ACL roles for `profile`.
    fn projected_shared_drives_for(&self, profile: &DeviceProfile) -> Vec<SharedDrive> {
        self.server
            .shared_drives
            .values()
            .map(|sd| {
                let role = profile
                    .shared_drive_roles
                    .get(&sd.id)
                    .copied()
                    .unwrap_or(WorkspaceSharedDriveRole::Viewer);
                SharedDrive {
                    id: sd.id.clone(),
                    name: sd.name.clone(),
                    role: Some(role.to_shared_drive_role()),
                    capabilities: Some(role.capabilities()),
                }
            })
            .collect()
    }

    /// Projects a remote `DriveFile` with the effective per-device capabilities.
    fn project_remote_file_for(profile: &DeviceProfile, file: &DriveFile) -> DriveFile {
        let mut projected = file.clone();
        let role_caps = match file.drive_id.as_deref() {
            Some(did) => profile
                .shared_drive_roles
                .get(did)
                .copied()
                .unwrap_or(WorkspaceSharedDriveRole::Viewer)
                .capabilities(),
            None => {
                if profile.my_drive_writable {
                    FileCapabilities::full_access()
                } else {
                    WorkspaceSharedDriveRole::Viewer.capabilities()
                }
            }
        };
        projected.capabilities = Some(match projected.capabilities {
            Some(existing) => intersect_capabilities(existing, role_caps),
            None => role_caps,
        });
        projected
    }

    /// Runs one sync cycle for `device_id`, optionally injecting a mid-sync network drop after
    /// `drop_after_actions` executed actions BEFORE committing baseline or change token.
    ///
    /// Returns `(planned_actions, executed_actions, dropped)`.
    pub fn sync_device(
        &mut self,
        device_id: &str,
        drop_after_actions: Option<usize>,
    ) -> Result<(usize, usize, bool), GDriveError> {
        let (is_online, profile) = {
            let dev = self
                .devices
                .get(device_id)
                .ok_or_else(|| GDriveError::UnknownClient(device_id.to_string()))?;
            (dev.online, dev.profile.clone())
        };

        if !is_online {
            if let Some(dev) = self.devices.get_mut(device_id) {
                dev.network_drops_encountered = dev.network_drops_encountered.saturating_add(1);
            }
            return Ok((0, 0, true));
        }

        let projected_sds = self.projected_shared_drives_for(&profile);

        // 1. Pull paginated `changes.list` into a working copy of `remote_cache`.
        let (mut working_cache, mut token) = {
            let dev = self
                .devices
                .get(device_id)
                .ok_or_else(|| GDriveError::UnknownClient(device_id.to_string()))?;
            let mut cache = dev.remote_cache.clone();
            for sd in &projected_sds {
                cache.register_shared_drive(sd.clone());
            }
            let mut tok = dev.next_change_token;
            loop {
                let mut page = self.server.list_changes(tok, self.page_size);
                for ch in &mut page.changes {
                    if let Some(ref mut f) = ch.file {
                        *f = Self::project_remote_file_for(&profile, f);
                    }
                }
                let summary = cache.apply_change_page(&page)?;
                if let Some(next_str) = &summary.page_token {
                    if let Ok(parsed) = next_str.parse::<usize>() {
                        tok = parsed;
                    }
                }
                if !summary.has_more_pages {
                    break;
                }
            }
            (cache, tok)
        };

        // 2. Build three-way snapshot and invoke the core `plan_sync_v3` planner.
        let snapshot = {
            let dev = self
                .devices
                .get(device_id)
                .ok_or_else(|| GDriveError::UnknownClient(device_id.to_string()))?;
            SyncSnapshot {
                baseline: dev.baseline.values().cloned().collect(),
                local: dev.local_files.values().map(|f| f.meta.clone()).collect(),
                remote: working_cache.files.values().cloned().collect(),
                shared_drives: projected_sds.clone(),
                config: SyncPlanConfig {
                    tree_config: profile.tree_config(),
                    sync_mode: profile.sync_mode,
                    semantic_auto_merge: profile.semantic_auto_merge,
                    ..SyncPlanConfig::default()
                },
            }
        };

        let plan = plan_sync_v3(&snapshot)?;
        let planned_actions = plan.actions.len();
        let mut executed_actions = 0usize;
        let mut semantically_merged_ids: BTreeSet<String> = BTreeSet::new();

        // 3. Execute planned actions with ACL guard, semantic 3-way merge, Stream pinning,
        //    compliance audit logging, and optional mid-sync network drop injection.
        for action in &plan.actions {
            if let Some(limit) = drop_after_actions {
                if executed_actions >= limit {
                    if let Some(dev) = self.devices.get_mut(device_id) {
                        dev.network_drops_encountered =
                            dev.network_drops_encountered.saturating_add(1);
                        dev.sync_rounds = dev.sync_rounds.saturating_add(1);
                    }
                    return Ok((planned_actions, executed_actions, true));
                }
            }

            self.execute_device_action(
                device_id,
                &profile,
                &projected_sds,
                action,
                &mut working_cache,
                &plan.remote_tree,
                &mut semantically_merged_ids,
            )?;
            executed_actions = executed_actions.saturating_add(1);
        }

        // If `drop_after_actions` was reached on the final action, simulate dropping right before
        // baseline & change-token commit so crash-before-commit recovery is always exercised!
        if let Some(limit) = drop_after_actions {
            if executed_actions >= limit && planned_actions > 0 {
                if let Some(dev) = self.devices.get_mut(device_id) {
                    dev.network_drops_encountered = dev.network_drops_encountered.saturating_add(1);
                    dev.sync_rounds = dev.sync_rounds.saturating_add(1);
                }
                return Ok((planned_actions, executed_actions, true));
            }
        }

        // 4. Re-pull server changes we just pushed so `working_cache` and `token` reflect
        //    the latest committed server state, then commit baseline + token atomically.
        loop {
            let mut page = self.server.list_changes(token, self.page_size);
            for ch in &mut page.changes {
                if let Some(ref mut f) = ch.file {
                    *f = Self::project_remote_file_for(&profile, f);
                }
            }
            let summary = working_cache.apply_change_page(&page)?;
            if let Some(next_str) = &summary.page_token {
                if let Ok(parsed) = next_str.parse::<usize>() {
                    token = parsed;
                }
            }
            if !summary.has_more_pages {
                break;
            }
        }

        // Enforce Stream pinned hydration policy after sync so newly pinned or moved files
        // inside pinned folders are automatically hydrated as `PinnedOffline`.
        let final_remote_mat = working_cache.materialize(&profile.tree_config())?;
        let mut server_contents_for_baseline: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        for (fid, rf) in &self.server.files {
            if !rf.meta.is_folder() && !rf.meta.trashed {
                server_contents_for_baseline.insert(fid.clone(), rf.content.clone());
            }
        }

        if let Some(dev) = self.devices.get_mut(device_id) {
            dev.baseline = working_cache.files.clone();
            for (fid, file) in &working_cache.files {
                if file.trashed {
                    if let Some(local) = dev.local_files.get_mut(fid) {
                        if local.meta.trashed {
                            local.meta = file.clone();
                            local.meta.name = profile.disk_name(&file.name);
                            local.hydrated_content = None;
                            local.locally_dirty = false;
                        }
                    }
                    dev.baseline_contents.remove(fid);
                } else {
                    if let Some(bytes) = server_contents_for_baseline.get(fid) {
                        dev.baseline_contents.insert(fid.clone(), bytes.clone());
                    }
                    if let Some(local) = dev.local_files.get_mut(fid) {
                        local.base_version = file.version.unwrap_or(0);
                        local.locally_dirty = false;
                        if profile.sync_mode == SyncMode::StreamFiles && !file.is_folder() {
                            let rel_path = final_remote_mat
                                .entries
                                .get(fid)
                                .map(|e| e.local_path.as_str())
                                .unwrap_or(file.name.as_str());
                            if path_matches_any_pin(rel_path, &profile.pinned_prefixes) {
                                if local.residency != FileResidency::PinnedOffline
                                    || local.hydrated_content.is_none()
                                {
                                    if let Some(bytes) = server_contents_for_baseline.get(fid) {
                                        local.hydrated_content = Some(bytes.clone());
                                        local.residency = FileResidency::PinnedOffline;
                                        dev.hydrations = dev.hydrations.saturating_add(1);
                                    }
                                }
                            } else if local.residency == FileResidency::PinnedOffline {
                                // File was moved out of a pinned subtree -> downgrade to clean Cached.
                                local.residency = FileResidency::Cached;
                            }
                        }
                    }
                }
            }
            dev.remote_cache = working_cache;
            dev.next_change_token = token;
            dev.sync_rounds = dev.sync_rounds.saturating_add(1);
        }

        Ok((planned_actions, executed_actions, false))
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_device_action(
        &mut self,
        device_id: &str,
        profile: &DeviceProfile,
        projected_sds: &[SharedDrive],
        action: &SyncAction,
        working_cache: &mut DriveTree,
        remote_mat: &MaterializedTree,
        semantically_merged_ids: &mut BTreeSet<String>,
    ) -> Result<(), GDriveError> {
        match action {
            SyncAction::Upload {
                file_id,
                local_path,
                ..
            } => {
                let local_opt = self
                    .devices
                    .get(device_id)
                    .and_then(|d| d.local_files.get(file_id))
                    .cloned();
                let Some(local) = local_opt else {
                    return Ok(());
                };
                // Enforce ACL guard (covers both Shared Drive roles & read-only My Drive).
                let allowed = {
                    let remote_by_id: BTreeMap<&str, &DriveFile> = working_cache
                        .files
                        .iter()
                        .map(|(k, v)| (k.as_str(), v))
                        .collect();
                    self.check_acl_create(
                        device_id,
                        profile,
                        projected_sds,
                        file_id,
                        local_path,
                        local.meta.primary_parent(),
                        local.meta.drive_id.as_deref(),
                        &remote_by_id,
                    )
                };
                if !allowed {
                    let ts = self.tick_epoch();
                    self.preserve_readonly_draft_and_audit(
                        device_id,
                        file_id,
                        local_path,
                        &local,
                        "read-only create denied; preserved in .gdrive-local-copies",
                        true,
                        ts,
                    )?;
                    return Ok(());
                }

                let mut upload_meta = local.meta.clone();
                upload_meta.capabilities = None;
                let bytes = local.hydrated_content.unwrap_or_default();
                let ts = self.tick_epoch();
                let ver = self.server.commit_upsert(
                    device_id,
                    "upload",
                    upload_meta.clone(),
                    bytes.clone(),
                    ts,
                );
                if let Some(rf) = self.server.files.get(file_id) {
                    let proj = Self::project_remote_file_for(profile, &rf.meta);
                    working_cache.files.insert(file_id.clone(), proj.clone());
                    if let Some(dev) = self.devices.get_mut(device_id) {
                        if let Some(loc) = dev.local_files.get_mut(file_id) {
                            loc.meta = proj;
                            loc.meta.name = profile.disk_name(&rf.meta.name);
                            loc.base_version = ver;
                            loc.locally_dirty = false;
                        }
                        let hash = rf
                            .meta
                            .sha256_checksum
                            .clone()
                            .unwrap_or_else(|| sha256_hex(b""));
                        dev.record_audit(
                            AuditAction::Upload,
                            local_path,
                            &hash,
                            &format!("uploaded file_id={file_id} v{ver}"),
                            ts,
                        )?;
                    }
                }
            }
            SyncAction::UpdateRemote {
                file_id,
                local_path,
                ..
            } => {
                let local_opt = self
                    .devices
                    .get(device_id)
                    .and_then(|d| d.local_files.get(file_id))
                    .cloned();
                let Some(local) = local_opt else {
                    return Ok(());
                };
                let allowed = {
                    let remote_by_id: BTreeMap<&str, &DriveFile> = working_cache
                        .files
                        .iter()
                        .map(|(k, v)| (k.as_str(), v))
                        .collect();
                    self.check_acl_file_op(
                        device_id,
                        profile,
                        projected_sds,
                        &local.meta,
                        local_path,
                        SharedDriveOperation::EditContent,
                        &remote_by_id,
                        None,
                        None,
                    )
                };
                if !allowed {
                    let ts = self.tick_epoch();
                    self.preserve_readonly_draft_and_audit(
                        device_id,
                        file_id,
                        local_path,
                        &local,
                        "read-only edit denied; preserved draft and restored canonical remote",
                        false,
                        ts,
                    )?;
                    self.restore_local_from_server(device_id, profile, file_id, remote_mat);
                    return Ok(());
                }

                let mut upload_meta = self
                    .server
                    .files
                    .get(file_id)
                    .map(|rf| rf.meta.clone())
                    .unwrap_or_else(|| local.meta.clone());
                upload_meta.trashed = false;
                upload_meta.capabilities = None;
                let bytes = local.hydrated_content.unwrap_or_default();
                let ts = self.tick_epoch();
                let ver =
                    self.server
                        .commit_upsert(device_id, "update_remote", upload_meta, bytes, ts);
                if let Some(rf) = self.server.files.get(file_id) {
                    let proj = Self::project_remote_file_for(profile, &rf.meta);
                    working_cache.files.insert(file_id.clone(), proj.clone());
                    if let Some(dev) = self.devices.get_mut(device_id) {
                        if let Some(loc) = dev.local_files.get_mut(file_id) {
                            loc.meta = proj;
                            loc.meta.name = profile.disk_name(&rf.meta.name);
                            loc.base_version = ver;
                            loc.locally_dirty = false;
                        }
                        let hash = rf
                            .meta
                            .sha256_checksum
                            .clone()
                            .unwrap_or_else(|| sha256_hex(b""));
                        dev.record_audit(
                            AuditAction::Upload,
                            local_path,
                            &hash,
                            &format!("updated remote file_id={file_id} v{ver}"),
                            ts,
                        )?;
                    }
                }
            }
            SyncAction::Download {
                file_id,
                local_path,
                ..
            }
            | SyncAction::UpdateLocal {
                file_id,
                local_path,
                ..
            } => {
                if semantically_merged_ids.contains(file_id) {
                    return Ok(());
                }
                let Some(remote_obj) = self.server.files.get(file_id).cloned() else {
                    return Ok(());
                };
                let proj = Self::project_remote_file_for(profile, &remote_obj.meta);
                let mut local_meta = proj;
                local_meta.name = profile.disk_name(&remote_obj.meta.name);
                let (hydrated_content, residency, did_hydrate) = if remote_obj.meta.is_folder() {
                    (None, FileResidency::Cached, false)
                } else if profile.sync_mode == SyncMode::StreamFiles {
                    if path_matches_any_pin(local_path, &profile.pinned_prefixes) {
                        (
                            Some(remote_obj.content.clone()),
                            FileResidency::PinnedOffline,
                            true,
                        )
                    } else {
                        (None, FileResidency::CloudStub, false)
                    }
                } else {
                    (
                        Some(remote_obj.content.clone()),
                        FileResidency::Cached,
                        true,
                    )
                };
                let ts = self.tick_epoch();
                if let Some(dev) = self.devices.get_mut(device_id) {
                    dev.local_files.insert(
                        file_id.clone(),
                        ChaosLocalFile {
                            meta: local_meta,
                            hydrated_content,
                            residency,
                            locally_dirty: false,
                            base_version: remote_obj.meta.version.unwrap_or(0),
                        },
                    );
                    if did_hydrate {
                        dev.hydrations = dev.hydrations.saturating_add(1);
                    }
                    let hash = remote_obj
                        .meta
                        .sha256_checksum
                        .clone()
                        .unwrap_or_else(|| sha256_hex(b""));
                    dev.record_audit(
                        AuditAction::Download,
                        local_path,
                        &hash,
                        &format!(
                            "synced down file_id={file_id} v{} residency={}",
                            remote_obj.meta.version.unwrap_or(0),
                            residency.as_str()
                        ),
                        ts,
                    )?;
                }
            }
            SyncAction::RenameLocal {
                file_id, to_name, ..
            } => {
                if let Some(dev) = self.devices.get_mut(device_id) {
                    if let Some(local) = dev.local_files.get_mut(file_id) {
                        local.meta.name = profile.disk_name(to_name);
                    }
                }
            }
            SyncAction::RenameRemote {
                file_id, to_name, ..
            } => {
                let remote_meta_opt = self.server.files.get(file_id).cloned();
                let Some(mut remote_obj) = remote_meta_opt else {
                    return Ok(());
                };
                let local_path = remote_mat
                    .entries
                    .get(file_id)
                    .map(|e| e.local_path.clone())
                    .unwrap_or_else(|| remote_obj.meta.name.clone());
                let proj_remote = Self::project_remote_file_for(profile, &remote_obj.meta);
                let allowed = {
                    let remote_by_id: BTreeMap<&str, &DriveFile> = working_cache
                        .files
                        .iter()
                        .map(|(k, v)| (k.as_str(), v))
                        .collect();
                    self.check_acl_file_op(
                        device_id,
                        profile,
                        projected_sds,
                        &proj_remote,
                        &local_path,
                        SharedDriveOperation::Rename,
                        &remote_by_id,
                        None,
                        None,
                    )
                };
                if !allowed {
                    let ts = self.tick_epoch();
                    if let Some(dev) = self.devices.get_mut(device_id) {
                        dev.acl_denials_recorded = dev.acl_denials_recorded.saturating_add(1);
                        let hash = remote_obj
                            .meta
                            .sha256_checksum
                            .clone()
                            .unwrap_or_else(|| sha256_hex(b""));
                        dev.record_audit(
                            AuditAction::AclDenied,
                            &local_path,
                            &hash,
                            &format!("rename denied on read-only file_id={file_id}"),
                            ts,
                        )?;
                    }
                    self.restore_local_from_server(device_id, profile, file_id, remote_mat);
                    return Ok(());
                }

                // Preserve the exact UTF-8 bytes sent by the client (just like Google Drive API v3,
                // where macOS sends NFD and Linux/Windows send NFC); UAX #15 canonical equality in
                // `plan_sync_v3` guarantees zero cross-OS rename ping-pong!
                remote_obj.meta.name = to_name.clone();
                remote_obj.meta.capabilities = None;
                let ts = self.tick_epoch();
                let ver = self.server.commit_upsert(
                    device_id,
                    "rename_remote",
                    remote_obj.meta,
                    remote_obj.content,
                    ts,
                );
                if let Some(rf) = self.server.files.get(file_id) {
                    let proj = Self::project_remote_file_for(profile, &rf.meta);
                    working_cache.files.insert(file_id.clone(), proj);
                    if let Some(dev) = self.devices.get_mut(device_id) {
                        dev.rename_ops_sent = dev.rename_ops_sent.saturating_add(1);
                        let hash = rf
                            .meta
                            .sha256_checksum
                            .clone()
                            .unwrap_or_else(|| sha256_hex(b""));
                        dev.record_audit(
                            AuditAction::Upload,
                            &local_path,
                            &hash,
                            &format!("renamed file_id={file_id} to {} v{ver}", rf.meta.name),
                            ts,
                        )?;
                    }
                }
            }
            SyncAction::MoveLocal {
                file_id,
                to_parent,
                to_drive,
                ..
            } => {
                if let Some(dev) = self.devices.get_mut(device_id) {
                    if let Some(local) = dev.local_files.get_mut(file_id) {
                        local.meta.parents = to_parent.clone().into_iter().collect();
                        local.meta.drive_id = to_drive.clone();
                    }
                }
            }
            SyncAction::MoveRemote {
                file_id,
                to_parent,
                to_drive,
                ..
            } => {
                let Some(mut remote_obj) = self.server.files.get(file_id).cloned() else {
                    return Ok(());
                };
                let local_path = remote_mat
                    .entries
                    .get(file_id)
                    .map(|e| e.local_path.clone())
                    .unwrap_or_else(|| remote_obj.meta.name.clone());
                let proj_remote = Self::project_remote_file_for(profile, &remote_obj.meta);
                let op = if remote_obj.meta.drive_id != *to_drive {
                    SharedDriveOperation::MoveCrossDrive
                } else {
                    SharedDriveOperation::MoveWithinDrive
                };
                let allowed = {
                    let remote_by_id: BTreeMap<&str, &DriveFile> = working_cache
                        .files
                        .iter()
                        .map(|(k, v)| (k.as_str(), v))
                        .collect();
                    self.check_acl_file_op(
                        device_id,
                        profile,
                        projected_sds,
                        &proj_remote,
                        &local_path,
                        op,
                        &remote_by_id,
                        to_parent.as_deref(),
                        to_drive.as_deref(),
                    )
                };
                if !allowed {
                    let ts = self.tick_epoch();
                    if let Some(dev) = self.devices.get_mut(device_id) {
                        dev.acl_denials_recorded = dev.acl_denials_recorded.saturating_add(1);
                        let hash = remote_obj
                            .meta
                            .sha256_checksum
                            .clone()
                            .unwrap_or_else(|| sha256_hex(b""));
                        dev.record_audit(
                            AuditAction::AclDenied,
                            &local_path,
                            &hash,
                            &format!("move denied on restricted file_id={file_id}"),
                            ts,
                        )?;
                    }
                    self.restore_local_from_server(device_id, profile, file_id, remote_mat);
                    return Ok(());
                }

                remote_obj.meta.parents = to_parent.clone().into_iter().collect();
                remote_obj.meta.drive_id = to_drive.clone();
                remote_obj.meta.capabilities = None;
                let ts = self.tick_epoch();
                let ver = self.server.commit_upsert(
                    device_id,
                    "move_remote",
                    remote_obj.meta,
                    remote_obj.content,
                    ts,
                );
                if let Some(rf) = self.server.files.get(file_id) {
                    let proj = Self::project_remote_file_for(profile, &rf.meta);
                    working_cache.files.insert(file_id.clone(), proj);
                    if let Some(dev) = self.devices.get_mut(device_id) {
                        let hash = rf
                            .meta
                            .sha256_checksum
                            .clone()
                            .unwrap_or_else(|| sha256_hex(b""));
                        dev.record_audit(
                            AuditAction::Upload,
                            &local_path,
                            &hash,
                            &format!("moved file_id={file_id} v{ver}"),
                            ts,
                        )?;
                    }
                }
            }
            SyncAction::TrashLocal {
                file_id,
                local_path,
                ..
            } => {
                let ts = self.tick_epoch();
                if let Some(dev) = self.devices.get_mut(device_id) {
                    let hash = dev
                        .local_files
                        .get(file_id)
                        .and_then(|l| l.meta.sha256_checksum.clone())
                        .unwrap_or_else(|| sha256_hex(b""));
                    if let Some(local) = dev.local_files.get_mut(file_id) {
                        local.meta.trashed = true;
                        local.hydrated_content = None;
                        local.locally_dirty = false;
                    }
                    dev.record_audit(
                        AuditAction::Trash,
                        local_path,
                        &hash,
                        &format!("trashed local file_id={file_id}"),
                        ts,
                    )?;
                }
            }
            SyncAction::TrashRemote { file_id, name } => {
                let Some(mut remote_obj) = self.server.files.get(file_id).cloned() else {
                    return Ok(());
                };
                let local_path = remote_mat
                    .entries
                    .get(file_id)
                    .map(|e| e.local_path.clone())
                    .unwrap_or_else(|| name.clone());
                let proj_remote = Self::project_remote_file_for(profile, &remote_obj.meta);
                let allowed = {
                    let remote_by_id: BTreeMap<&str, &DriveFile> = working_cache
                        .files
                        .iter()
                        .map(|(k, v)| (k.as_str(), v))
                        .collect();
                    self.check_acl_file_op(
                        device_id,
                        profile,
                        projected_sds,
                        &proj_remote,
                        &local_path,
                        SharedDriveOperation::Trash,
                        &remote_by_id,
                        None,
                        None,
                    )
                };
                if !allowed {
                    let ts = self.tick_epoch();
                    if let Some(dev) = self.devices.get_mut(device_id) {
                        dev.acl_denials_recorded = dev.acl_denials_recorded.saturating_add(1);
                        let hash = remote_obj
                            .meta
                            .sha256_checksum
                            .clone()
                            .unwrap_or_else(|| sha256_hex(b""));
                        dev.record_audit(
                            AuditAction::AclDenied,
                            &local_path,
                            &hash,
                            &format!("trash denied on restricted file_id={file_id}"),
                            ts,
                        )?;
                    }
                    self.restore_local_from_server(device_id, profile, file_id, remote_mat);
                    return Ok(());
                }

                remote_obj.meta.trashed = true;
                remote_obj.meta.capabilities = None;
                let ts = self.tick_epoch();
                let ver = self.server.commit_upsert(
                    device_id,
                    "trash_remote",
                    remote_obj.meta,
                    remote_obj.content,
                    ts,
                );
                if let Some(rf) = self.server.files.get(file_id) {
                    let proj = Self::project_remote_file_for(profile, &rf.meta);
                    working_cache.files.insert(file_id.clone(), proj);
                    if let Some(dev) = self.devices.get_mut(device_id) {
                        let hash = rf
                            .meta
                            .sha256_checksum
                            .clone()
                            .unwrap_or_else(|| sha256_hex(b""));
                        dev.record_audit(
                            AuditAction::Trash,
                            &local_path,
                            &hash,
                            &format!("trashed remote file_id={file_id} v{ver}"),
                            ts,
                        )?;
                    }
                }
            }
            SyncAction::PreserveConflictCopy {
                file_id,
                conflict_copy_name,
                reason,
                ..
            } => {
                self.execute_conflict_or_semantic_merge(
                    device_id,
                    profile,
                    projected_sds,
                    file_id,
                    conflict_copy_name,
                    reason,
                    working_cache,
                    remote_mat,
                    semantically_merged_ids,
                )?;
            }
            SyncAction::AuditReadOnly {
                file_id,
                local_path,
                attempted_operation,
                detail,
                ..
            } => {
                let ts = self.tick_epoch();
                let hash = self
                    .server
                    .files
                    .get(file_id)
                    .and_then(|rf| rf.meta.sha256_checksum.clone())
                    .or_else(|| {
                        self.devices
                            .get(device_id)
                            .and_then(|d| d.local_files.get(file_id))
                            .and_then(|l| l.meta.sha256_checksum.clone())
                    })
                    .unwrap_or_else(|| sha256_hex(b""));
                if let Some(dev) = self.devices.get_mut(device_id) {
                    dev.acl_denials_recorded = dev.acl_denials_recorded.saturating_add(1);
                    dev.acl_tracker.record_proactive_block();
                    dev.record_audit(
                        AuditAction::AclDenied,
                        local_path,
                        &hash,
                        &format!("{attempted_operation}: {detail}"),
                        ts,
                    )?;
                }
            }
            SyncAction::ResolveShortcut { file_id, .. } => {
                if let Some(rf) = self.server.files.get(file_id) {
                    let mut proj = Self::project_remote_file_for(profile, &rf.meta);
                    proj.name = profile.disk_name(&rf.meta.name);
                    if let Some(dev) = self.devices.get_mut(device_id) {
                        dev.local_files.insert(
                            file_id.clone(),
                            ChaosLocalFile {
                                meta: proj,
                                hydrated_content: None,
                                residency: FileResidency::Cached,
                                locally_dirty: false,
                                base_version: rf.meta.version.unwrap_or(0),
                            },
                        );
                    }
                }
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_conflict_or_semantic_merge(
        &mut self,
        device_id: &str,
        profile: &DeviceProfile,
        projected_sds: &[SharedDrive],
        file_id: &str,
        conflict_copy_name: &str,
        reason: &ConflictReason,
        working_cache: &mut DriveTree,
        remote_mat: &MaterializedTree,
        semantically_merged_ids: &mut BTreeSet<String>,
    ) -> Result<(), GDriveError> {
        let local_opt = self
            .devices
            .get(device_id)
            .and_then(|d| d.local_files.get(file_id))
            .cloned();
        let Some(local) = local_opt else {
            return Ok(());
        };
        let local_path = remote_mat
            .entries
            .get(file_id)
            .map(|e| e.local_path.clone())
            .unwrap_or_else(|| local.meta.name.clone());

        // Read-only violations: NEVER upload to server! Preserve draft under `.gdrive-local-copies/`.
        if matches!(
            reason,
            ConflictReason::ReadOnlyLocalCreate
                | ConflictReason::ReadOnlyLocalEdit
                | ConflictReason::ReadOnlyLocalRename
                | ConflictReason::ReadOnlyLocalMove
                | ConflictReason::ReadOnlyLocalTrash
        ) {
            let remove_from_synced = *reason == ConflictReason::ReadOnlyLocalCreate;
            let ts = self.tick_epoch();
            self.preserve_readonly_draft_and_audit(
                device_id,
                file_id,
                &local_path,
                &local,
                &format!("read-only ACL guard ({reason:?}): draft preserved locally"),
                remove_from_synced,
                ts,
            )?;
            if !remove_from_synced {
                self.restore_local_from_server(device_id, profile, file_id, remote_mat);
            }
            return Ok(());
        }

        // Folder metadata conflicts (`RenameRename` / `MoveMove` on folders) converge cleanly to remote
        // without creating bogus duplicate folders.
        if local.meta.is_folder() {
            return Ok(());
        }

        // `LocalTrashedVsRemoteEdit`: the subsequent `Download` restores remote's live edit so zero
        // remote data is lost; no duplicate copy of the already-trashed old local baseline is needed.
        if *reason == ConflictReason::LocalTrashedVsRemoteEdit {
            return Ok(());
        }

        // Attempt 3-way semantic structured auto-merge (JSON/CSV/Markdown) on concurrent EditEdit!
        if *reason == ConflictReason::EditEdit && profile.semantic_auto_merge {
            if let Some(remote_obj) = self.server.files.get(file_id).cloned() {
                let proj_remote = Self::project_remote_file_for(profile, &remote_obj.meta);
                let can_write_merged = {
                    let remote_by_id: BTreeMap<&str, &DriveFile> = working_cache
                        .files
                        .iter()
                        .map(|(k, v)| (k.as_str(), v))
                        .collect();
                    self.check_acl_file_op(
                        device_id,
                        profile,
                        projected_sds,
                        &proj_remote,
                        &local_path,
                        SharedDriveOperation::EditContent,
                        &remote_by_id,
                        None,
                        None,
                    )
                };
                if can_write_merged {
                    let base_bytes_opt = self
                        .devices
                        .get(device_id)
                        .and_then(|d| d.baseline_contents.get(file_id).cloned())
                        .or_else(|| remote_obj.revisions.get(&local.base_version).cloned());
                    if let (Some(base_bytes), Some(local_bytes)) =
                        (base_bytes_opt, local.hydrated_content.as_ref())
                    {
                        let merge_res = semantic_merge_3way(
                            &remote_obj.meta.name,
                            &remote_obj.meta.mime_type,
                            &base_bytes,
                            local_bytes,
                            &remote_obj.content,
                            &SemanticMergeConfig::default(),
                        );
                        if merge_res.outcome == MergeOutcome::CleanMerge {
                            if let Some(merged_bytes) = merge_res.merged_bytes {
                                let local_sha = sha256_hex(local_bytes);
                                let remote_sha = sha256_hex(&remote_obj.content);
                                let merged_sha = sha256_hex(&merged_bytes);

                                // Record semantic merge provenance so zero-data-loss proves both
                                // competing edits were faithfully folded into `merged_sha`!
                                self.merged_into
                                    .entry(local_sha)
                                    .or_default()
                                    .insert(merged_sha.clone());
                                self.merged_into
                                    .entry(remote_sha)
                                    .or_default()
                                    .insert(merged_sha.clone());
                                self.authored_writable_hashes.insert(merged_sha.clone());

                                let mut merged_meta = remote_obj.meta.clone();
                                merged_meta.capabilities = None;
                                let ts = self.tick_epoch();
                                let ver = self.server.commit_upsert(
                                    device_id,
                                    "semantic_merge",
                                    merged_meta,
                                    merged_bytes.clone(),
                                    ts,
                                );
                                if let Some(rf) = self.server.files.get(file_id) {
                                    let proj = Self::project_remote_file_for(profile, &rf.meta);
                                    working_cache
                                        .files
                                        .insert(file_id.to_string(), proj.clone());
                                    if let Some(dev) = self.devices.get_mut(device_id) {
                                        let mut loc_meta = proj;
                                        loc_meta.name = profile.disk_name(&rf.meta.name);
                                        dev.local_files.insert(
                                            file_id.to_string(),
                                            ChaosLocalFile {
                                                meta: loc_meta,
                                                hydrated_content: Some(merged_bytes),
                                                residency: if profile.sync_mode
                                                    == SyncMode::StreamFiles
                                                    && path_matches_any_pin(
                                                        &local_path,
                                                        &profile.pinned_prefixes,
                                                    ) {
                                                    FileResidency::PinnedOffline
                                                } else {
                                                    FileResidency::Cached
                                                },
                                                locally_dirty: false,
                                                base_version: ver,
                                            },
                                        );
                                        dev.semantic_merges_applied =
                                            dev.semantic_merges_applied.saturating_add(1);
                                        dev.record_audit(
                                            AuditAction::SemanticMerge,
                                            &local_path,
                                            &merged_sha,
                                            &format!(
                                                "3-way {:?} semantic merge file_id={file_id} v{ver} (local={}, remote={})",
                                                merge_res.format,
                                                merge_res.changes_from_local,
                                                merge_res.changes_from_remote
                                            ),
                                            ts,
                                        )?;
                                    }
                                }
                                semantically_merged_ids.insert(file_id.to_string());
                                return Ok(());
                            }
                        }
                    }
                }
            }
        }

        // Metadata-only rename/move conflicts where content is already identical to remote:
        // no need to proliferate duplicate content copies; the following RenameLocal/MoveLocal converges cleanly.
        if matches!(
            reason,
            ConflictReason::RenameRename | ConflictReason::MoveMove
        ) {
            if let Some(remote_obj) = self.server.files.get(file_id) {
                if local.meta.sha256_checksum == remote_obj.meta.sha256_checksum {
                    return Ok(());
                }
            }
        }

        // Fallback: preserve deterministic idempotent `.conflict` copy with zero silent data loss!
        let local_bytes = local
            .hydrated_content
            .clone()
            .or_else(|| {
                self.devices
                    .get(device_id)
                    .and_then(|d| d.baseline_contents.get(file_id).cloned())
            })
            .unwrap_or_default();
        let sha = sha256_hex(&local_bytes);
        let md5 = md5_hex(&local_bytes);
        let hash_prefix = sha.get(..10).unwrap_or("0000000000");
        let conflict_id = format!("conflict_{device_id}_{file_id}_{hash_prefix}");
        let canonical_copy_name = to_nfc(conflict_copy_name);

        let can_upload_copy = {
            let remote_by_id: BTreeMap<&str, &DriveFile> = working_cache
                .files
                .iter()
                .map(|(k, v)| (k.as_str(), v))
                .collect();
            self.check_acl_create(
                device_id,
                profile,
                projected_sds,
                &conflict_id,
                &canonical_copy_name,
                local.meta.primary_parent(),
                local.meta.drive_id.as_deref(),
                &remote_by_id,
            )
        };

        let ts = self.tick_epoch();
        if !can_upload_copy {
            self.preserve_readonly_draft_and_audit(
                device_id,
                file_id,
                &local_path,
                &local,
                "conflict copy preserved locally (parent folder read-only)",
                false,
                ts,
            )?;
            if *reason == ConflictReason::RemoteTrashedVsLocalEdit {
                if let Some(dev) = self.devices.get_mut(device_id) {
                    if let Some(orig) = dev.local_files.get_mut(file_id) {
                        orig.meta.trashed = true;
                        orig.hydrated_content = None;
                        orig.locally_dirty = false;
                    }
                }
            }
            return Ok(());
        }

        let mut copy_meta = local.meta.clone();
        copy_meta.id = conflict_id.clone();
        copy_meta.name = canonical_copy_name.clone();
        copy_meta.trashed = false;
        copy_meta.md5_checksum = Some(md5);
        copy_meta.sha256_checksum = Some(sha.clone());
        copy_meta.size = local_bytes.len() as u64;
        copy_meta.capabilities = None;

        // Idempotent upload: if this exact conflict copy already exists after a mid-sync drop, don't duplicate!
        if !self.server.files.contains_key(&conflict_id) {
            self.server.commit_upsert(
                device_id,
                "conflict_copy",
                copy_meta.clone(),
                local_bytes.clone(),
                ts,
            );
        }

        if let Some(rf) = self.server.files.get(&conflict_id) {
            let proj = Self::project_remote_file_for(profile, &rf.meta);
            working_cache
                .files
                .insert(conflict_id.clone(), proj.clone());
            if let Some(dev) = self.devices.get_mut(device_id) {
                let mut loc_meta = proj;
                loc_meta.name = profile.disk_name(&rf.meta.name);
                dev.local_files.insert(
                    conflict_id.clone(),
                    ChaosLocalFile {
                        meta: loc_meta,
                        hydrated_content: Some(local_bytes),
                        residency: FileResidency::Cached,
                        locally_dirty: false,
                        base_version: rf.meta.version.unwrap_or(0),
                    },
                );
                dev.preserved_copies.insert(
                    conflict_id.clone(),
                    ChaosPreservedCopy {
                        preserved_path: canonical_copy_name.clone(),
                        original_file_id: file_id.to_string(),
                        reason: format!("{reason:?}"),
                        content_sha256: sha.clone(),
                        size: rf.meta.size,
                    },
                );
                // On RemoteTrashedVsLocalEdit, once local edit is safely uploaded into conflict copy,
                // mark the original trashed file_id as trashed locally so convergence completes cleanly.
                if *reason == ConflictReason::RemoteTrashedVsLocalEdit {
                    if let Some(orig) = dev.local_files.get_mut(file_id) {
                        orig.meta.trashed = true;
                        orig.hydrated_content = None;
                        orig.locally_dirty = false;
                    }
                }
                dev.conflict_copies_created = dev.conflict_copies_created.saturating_add(1);
                dev.record_audit(
                    AuditAction::ConflictCopy,
                    &canonical_copy_name,
                    &sha,
                    &format!("preserved conflict copy {conflict_id} ({reason:?})"),
                    ts,
                )?;
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn check_acl_create(
        &mut self,
        device_id: &str,
        profile: &DeviceProfile,
        projected_sds: &[SharedDrive],
        file_id: &str,
        local_path: &str,
        parent_id: Option<&str>,
        drive_id: Option<&str>,
        remote_by_id: &BTreeMap<&str, &DriveFile>,
    ) -> bool {
        if drive_id.is_none() && !profile.my_drive_writable {
            return false;
        }
        let tracker = self
            .devices
            .get(device_id)
            .map(|d| d.acl_tracker.clone())
            .unwrap_or_default();
        let mut guard = SharedDriveAclGuard::new(projected_sds, tracker);
        let decision =
            guard.check_create_child(file_id, local_path, parent_id, drive_id, remote_by_id);
        let allowed = decision.is_allowed();
        if let Some(dev) = self.devices.get_mut(device_id) {
            dev.acl_tracker = guard.tracker().clone();
        }
        allowed
    }

    #[allow(clippy::too_many_arguments)]
    fn check_acl_file_op(
        &mut self,
        device_id: &str,
        profile: &DeviceProfile,
        projected_sds: &[SharedDrive],
        file: &DriveFile,
        local_path: &str,
        op: SharedDriveOperation,
        remote_by_id: &BTreeMap<&str, &DriveFile>,
        dest_parent_id: Option<&str>,
        dest_drive_id: Option<&str>,
    ) -> bool {
        if file.drive_id.is_none() && !profile.my_drive_writable {
            return false;
        }
        let tracker = self
            .devices
            .get(device_id)
            .map(|d| d.acl_tracker.clone())
            .unwrap_or_default();
        let mut guard = SharedDriveAclGuard::new(projected_sds, tracker);
        let decision = guard.check_file_operation(
            file,
            local_path,
            op,
            remote_by_id,
            dest_parent_id,
            dest_drive_id,
        );
        let allowed = decision.is_allowed();
        if let Some(dev) = self.devices.get_mut(device_id) {
            dev.acl_tracker = guard.tracker().clone();
        }
        allowed
    }

    #[allow(clippy::too_many_arguments)]
    fn preserve_readonly_draft_and_audit(
        &mut self,
        device_id: &str,
        file_id: &str,
        local_path: &str,
        local: &ChaosLocalFile,
        detail: &str,
        remove_from_synced: bool,
        epoch_secs: i64,
    ) -> Result<(), GDriveError> {
        let preserved_path = readonly_preserved_copy_rel_path(local_path, file_id);
        let bytes = local.hydrated_content.clone().unwrap_or_default();
        let sha = local
            .meta
            .sha256_checksum
            .clone()
            .unwrap_or_else(|| sha256_hex(&bytes));
        if let Some(dev) = self.devices.get_mut(device_id) {
            if !local.meta.is_folder() {
                dev.preserved_copies.insert(
                    format!("{preserved_path}#{sha}"),
                    ChaosPreservedCopy {
                        preserved_path: preserved_path.clone(),
                        original_file_id: file_id.to_string(),
                        reason: "permission_denied_read_only".to_string(),
                        content_sha256: sha.clone(),
                        size: local.meta.size,
                    },
                );
            }
            if remove_from_synced {
                dev.local_files.remove(file_id);
            }
            dev.acl_denials_recorded = dev.acl_denials_recorded.saturating_add(1);
            dev.record_audit(AuditAction::AclDenied, local_path, &sha, detail, epoch_secs)?;
        }
        Ok(())
    }

    fn restore_local_from_server(
        &mut self,
        device_id: &str,
        profile: &DeviceProfile,
        file_id: &str,
        remote_mat: &MaterializedTree,
    ) {
        let Some(remote_obj) = self.server.files.get(file_id).cloned() else {
            return;
        };
        let mut proj = Self::project_remote_file_for(profile, &remote_obj.meta);
        proj.name = profile.disk_name(&remote_obj.meta.name);
        let local_path = remote_mat
            .entries
            .get(file_id)
            .map(|e| e.local_path.as_str())
            .unwrap_or(remote_obj.meta.name.as_str());
        let (hydrated_content, residency) = if remote_obj.meta.is_folder() {
            (None, FileResidency::Cached)
        } else if profile.sync_mode == SyncMode::StreamFiles {
            if path_matches_any_pin(local_path, &profile.pinned_prefixes) {
                (
                    Some(remote_obj.content.clone()),
                    FileResidency::PinnedOffline,
                )
            } else {
                (None, FileResidency::CloudStub)
            }
        } else {
            (Some(remote_obj.content.clone()), FileResidency::Cached)
        };
        if let Some(dev) = self.devices.get_mut(device_id) {
            dev.local_files.insert(
                file_id.to_string(),
                ChaosLocalFile {
                    meta: proj,
                    hydrated_content,
                    residency,
                    locally_dirty: false,
                    base_version: remote_obj.meta.version.unwrap_or(0),
                },
            );
        }
    }

    /// Brings all devices online, runs sync rounds to convergence, executes 3 quiescent stability
    /// rounds proving zero infinite rename ping-pong, and verifies content convergence, bijective
    /// cross-OS materialization, zero silent data loss, linearizability, and 5/5 valid hash-chained
    /// compliance audit logs!
    pub fn verify_convergence(
        &mut self,
        max_rounds: usize,
    ) -> Result<MultiDeviceConvergenceReport, GDriveError> {
        let device_ids: Vec<String> = self.devices.keys().cloned().collect();
        for id in &device_ids {
            if let Some(dev) = self.devices.get_mut(id) {
                dev.online = true;
            }
        }

        let mut rounds_to_converge = 0usize;
        let mut converged = false;
        let effective_max = max_rounds.max(2);

        for r in 1..=effective_max {
            rounds_to_converge = r;
            let mut round_actions = 0usize;
            for id in &device_ids {
                let (planned, _, _) = self.sync_device(id, None)?;
                round_actions = round_actions.saturating_add(planned);
            }
            if round_actions == 0 && self.all_devices_match_server_fingerprints() {
                converged = true;
                break;
            }
        }

        if !converged {
            return Err(GDriveError::ConvergenceFailed {
                rounds: rounds_to_converge,
            });
        }

        // Quiescent stability check: 3 extra full sync rounds across all devices MUST emit 0 actions
        // and 0 rename operations (proving zero infinite macOS NFD <-> Linux NFC / Windows ping-pong!).
        let quiescent_rounds = 3usize;
        let renames_before: usize = self.devices.values().map(|d| d.rename_ops_sent).sum();
        let mut quiescent_actions = 0usize;
        for _ in 0..quiescent_rounds {
            for id in &device_ids {
                let (planned, _, _) = self.sync_device(id, None)?;
                quiescent_actions = quiescent_actions.saturating_add(planned);
            }
        }
        let renames_after: usize = self.devices.values().map(|d| d.rename_ops_sent).sum();
        let rename_ping_pong_detected = quiescent_actions > 0 || renames_after > renames_before;

        // Build authoritative server fingerprints & verify server tree Unicode collision audit.
        let server_fps = self.server_active_fingerprints();
        let shared_drives: Vec<SharedDrive> = self.server.shared_drives.values().cloned().collect();
        let server_files_vec: Vec<DriveFile> = self
            .server
            .files
            .values()
            .map(|rf| rf.meta.clone())
            .collect();
        let server_mat =
            DriveTree::from_files(&server_files_vec, &shared_drives).materialize(&TreeConfig {
                root_mode: RootMode::Auto,
                case_insensitive: false,
                unicode_normalization_guard: true,
                ..TreeConfig::default()
            })?;
        let server_unicode_collisions_disambiguated = server_mat.unicode_collisions.len();

        let mut all_writable_hashes_identical = true;
        let mut readonly_viewer_hashes_identical = true;
        let mut all_trees_bijective = true;
        let mut stream_pinned_invariants_ok = true;
        let mut all_audit_chains_valid = true;

        let mut total_semantic_merges = 0usize;
        let mut total_conflict_copies = 0usize;
        let mut total_acl_denials = 0usize;
        let mut total_network_drops_recovered = 0usize;

        let mut surviving_hashes: BTreeSet<String> = BTreeSet::new();
        let mut readonly_preserved_hashes: BTreeSet<String> = BTreeSet::new();
        let mut device_summaries = BTreeMap::new();

        for rf in self.server.files.values() {
            if !rf.meta.trashed && !rf.meta.is_folder() {
                if let Some(ref sha) = rf.meta.sha256_checksum {
                    surviving_hashes.insert(sha.clone());
                }
            }
        }

        for (did, dev) in &self.devices {
            let dev_fps = Self::device_active_fingerprints(dev);
            let matches_server = dev_fps == server_fps;
            if dev.profile.is_writable_anywhere() {
                if !matches_server {
                    all_writable_hashes_identical = false;
                }
            } else if !matches_server {
                readonly_viewer_hashes_identical = false;
            }

            let mat = dev.materialize_local_tree(&shared_drives)?;
            let bijective = mat.is_bijective();
            if !bijective {
                all_trees_bijective = false;
            }

            // Verify hydrated bytes match server bytes on Mirror devices and Pinned files on Stream devices.
            let mut pinned_hydrated_count = 0usize;
            let mut stub_count = 0usize;
            for (fid, loc) in &dev.local_files {
                if loc.meta.trashed || loc.meta.is_folder() {
                    continue;
                }
                let server_bytes = self.server.files.get(fid).map(|rf| rf.content.as_slice());
                let rel_path = mat
                    .entries
                    .get(fid)
                    .map(|e| e.local_path.as_str())
                    .unwrap_or(loc.meta.name.as_str());
                if dev.profile.sync_mode == SyncMode::StreamFiles {
                    let should_be_pinned =
                        path_matches_any_pin(rel_path, &dev.profile.pinned_prefixes);
                    match loc.residency {
                        FileResidency::PinnedOffline => {
                            pinned_hydrated_count = pinned_hydrated_count.saturating_add(1);
                            if loc.hydrated_content.as_deref() != server_bytes {
                                stream_pinned_invariants_ok = false;
                            }
                        }
                        FileResidency::CloudStub => {
                            stub_count = stub_count.saturating_add(1);
                            if should_be_pinned {
                                stream_pinned_invariants_ok = false;
                            }
                        }
                        FileResidency::Cached => {
                            if should_be_pinned || loc.hydrated_content.as_deref() != server_bytes {
                                stream_pinned_invariants_ok = false;
                            }
                        }
                    }
                } else if loc.hydrated_content.as_deref() != server_bytes {
                    if dev.profile.is_writable_anywhere() {
                        all_writable_hashes_identical = false;
                    } else {
                        readonly_viewer_hashes_identical = false;
                    }
                }
            }

            for pc in dev.preserved_copies.values() {
                surviving_hashes.insert(pc.content_sha256.clone());
                if !dev.profile.is_writable_anywhere() {
                    readonly_preserved_hashes.insert(pc.content_sha256.clone());
                }
            }

            let audit_ver: AuditChainVerificationReport = dev.audit_log.verify_chain(None)?;
            if !audit_ver.valid || !audit_ver.violations.is_empty() {
                all_audit_chains_valid = false;
            }

            total_semantic_merges =
                total_semantic_merges.saturating_add(dev.semantic_merges_applied);
            total_conflict_copies =
                total_conflict_copies.saturating_add(dev.conflict_copies_created);
            total_acl_denials = total_acl_denials.saturating_add(dev.acl_denials_recorded);
            total_network_drops_recovered =
                total_network_drops_recovered.saturating_add(dev.network_drops_encountered);

            device_summaries.insert(
                did.clone(),
                DeviceConvergenceSummary {
                    device_id: did.clone(),
                    os: dev.profile.os,
                    sync_mode: dev.profile.sync_mode,
                    is_writable_anywhere: dev.profile.is_writable_anywhere(),
                    bijective_tree: bijective,
                    active_item_count: dev_fps.len(),
                    pinned_hydrated_count,
                    stub_count,
                    preserved_local_copy_count: dev.preserved_copies.len(),
                    sync_rounds: dev.sync_rounds,
                    rename_ops_sent: dev.rename_ops_sent,
                    semantic_merges_applied: dev.semantic_merges_applied,
                    conflict_copies_created: dev.conflict_copies_created,
                    acl_denials_recorded: dev.acl_denials_recorded,
                    network_drops_encountered: dev.network_drops_encountered,
                    partition_events: dev.partition_events,
                    hydrations: dev.hydrations,
                    dehydrations: dev.dehydrations,
                    audit_chain_valid: audit_ver.valid,
                    audit_entries_count: audit_ver.total_entries,
                    audit_head_hash: audit_ver.head_hash,
                    unicode_collisions_disambiguated: mat.unicode_collisions.len(),
                    parent_cycles_broken: mat.parent_cycles.len(),
                },
            );
        }

        // Zero silent data loss check (tracing transitive semantic merge lineage!).
        let missing_protected_hashes: Vec<String> = self
            .authored_writable_hashes
            .iter()
            .filter(|h| !self.is_hash_preserved_or_accounted(h, &surviving_hashes))
            .cloned()
            .collect();
        let missing_readonly_draft_hashes: Vec<String> = self
            .readonly_draft_hashes
            .iter()
            .filter(|h| !readonly_preserved_hashes.contains(*h) && !surviving_hashes.contains(*h))
            .cloned()
            .collect();
        let zero_silent_data_loss =
            missing_protected_hashes.is_empty() && missing_readonly_draft_hashes.is_empty();

        // Linearizability check over `server.linearizable_history`.
        let linearizability = self.verify_linearizability();

        let final_converged = converged
            && !rename_ping_pong_detected
            && all_writable_hashes_identical
            && readonly_viewer_hashes_identical
            && all_trees_bijective
            && stream_pinned_invariants_ok
            && zero_silent_data_loss
            && all_audit_chains_valid
            && linearizability.linearizable;

        Ok(MultiDeviceConvergenceReport {
            converged: final_converged,
            rounds_to_converge,
            quiescent_rounds_checked: quiescent_rounds,
            quiescent_actions_emitted: quiescent_actions,
            rename_ping_pong_detected,
            all_writable_hashes_identical,
            readonly_viewer_hashes_identical,
            all_trees_bijective,
            stream_pinned_invariants_ok,
            zero_silent_data_loss,
            missing_protected_hashes,
            missing_readonly_draft_hashes,
            all_audit_chains_valid,
            total_semantic_merges,
            total_conflict_copies,
            total_acl_denials,
            total_network_drops_recovered,
            active_server_files: server_fps.len(),
            server_unicode_collisions_disambiguated,
            linearizability,
            devices: device_summaries,
            converged_fingerprints: server_fps,
        })
    }

    fn is_hash_preserved_or_accounted(&self, hash: &str, surviving: &BTreeSet<String>) -> bool {
        let mut stack = vec![hash];
        let mut visited: BTreeSet<&str> = BTreeSet::new();
        while let Some(cur) = stack.pop() {
            if !visited.insert(cur) {
                continue;
            }
            if surviving.contains(cur) || self.superseded_hashes.contains(cur) {
                return true;
            }
            if let Some(targets) = self.merged_into.get(cur) {
                for next in targets {
                    stack.push(next.as_str());
                }
            }
        }
        false
    }

    fn verify_linearizability(&self) -> LinearizabilitySummary {
        let mut contiguous = true;
        let mut monotonic = true;
        let mut unauthorized = 0usize;
        let mut last_version_by_file: BTreeMap<&str, u64> = BTreeMap::new();
        let mut last_commit_by_file: BTreeMap<&str, &LinearizableCommit> = BTreeMap::new();

        for (idx, commit) in self.server.linearizable_history.iter().enumerate() {
            if commit.commit_seq != (idx as u64).saturating_add(1) {
                contiguous = false;
            }
            if let Some(&prev_v) = last_version_by_file.get(commit.file_id.as_str()) {
                if commit.version <= prev_v {
                    monotonic = false;
                }
            }
            last_version_by_file.insert(commit.file_id.as_str(), commit.version);
            last_commit_by_file.insert(commit.file_id.as_str(), commit);

            if let Some(dev) = self.devices.get(&commit.actor_device) {
                if !dev.profile.is_writable_on_drive(commit.drive_id.as_deref()) {
                    unauthorized = unauthorized.saturating_add(1);
                }
            }
        }

        let mut matches_latest = true;
        for (fid, rf) in &self.server.files {
            if let Some(latest) = last_commit_by_file.get(fid.as_str()) {
                let server_sha = rf
                    .meta
                    .sha256_checksum
                    .clone()
                    .unwrap_or_else(|| sha256_hex(b""));
                if rf.meta.version != Some(latest.version)
                    || rf.meta.trashed != latest.trashed
                    || server_sha != latest.content_sha256
                {
                    matches_latest = false;
                }
            } else {
                matches_latest = false;
            }
        }

        LinearizabilitySummary {
            linearizable: contiguous && monotonic && matches_latest && unauthorized == 0,
            total_server_commits: self.server.linearizable_history.len(),
            contiguous_commit_seqs: contiguous,
            monotonic_file_versions: monotonic,
            final_state_matches_latest_commits: matches_latest,
            unauthorized_readonly_commits: unauthorized,
        }
    }

    fn server_active_fingerprints(&self) -> BTreeMap<String, ConvergedFileFingerprint> {
        let mut out = BTreeMap::new();
        for (fid, rf) in &self.server.files {
            if rf.meta.trashed {
                continue;
            }
            out.insert(
                fid.clone(),
                ConvergedFileFingerprint {
                    file_id: fid.clone(),
                    canonical_nfc_name: to_nfc(&rf.meta.name),
                    primary_parent: rf.meta.primary_parent().map(str::to_string),
                    drive_id: rf.meta.drive_id.clone(),
                    is_folder: rf.meta.is_folder(),
                    size: rf.meta.size,
                    md5_checksum: rf.meta.md5_checksum.clone(),
                    sha256_checksum: rf.meta.sha256_checksum.clone(),
                },
            );
        }
        out
    }

    fn device_active_fingerprints(dev: &ChaosDevice) -> BTreeMap<String, ConvergedFileFingerprint> {
        let mut out = BTreeMap::new();
        for (fid, loc) in &dev.local_files {
            if loc.meta.trashed {
                continue;
            }
            out.insert(
                fid.clone(),
                ConvergedFileFingerprint {
                    file_id: fid.clone(),
                    canonical_nfc_name: to_nfc(&loc.meta.name),
                    primary_parent: loc.meta.primary_parent().map(str::to_string),
                    drive_id: loc.meta.drive_id.clone(),
                    is_folder: loc.meta.is_folder(),
                    size: loc.meta.size,
                    md5_checksum: loc.meta.md5_checksum.clone(),
                    sha256_checksum: loc.meta.sha256_checksum.clone(),
                },
            );
        }
        out
    }

    fn all_devices_match_server_fingerprints(&self) -> bool {
        let server_fps = self.server_active_fingerprints();
        for dev in self.devices.values() {
            let dev_fps = Self::device_active_fingerprints(dev);
            if dev_fps != server_fps {
                return false;
            }
            // Check canonical Unicode name alignment on every active file too.
            for (fid, rf) in &self.server.files {
                if rf.meta.trashed {
                    continue;
                }
                let Some(loc) = dev.local_files.get(fid) else {
                    return false;
                };
                if !unicode_canonical_eq(&loc.meta.name, &rf.meta.name) {
                    return false;
                }
            }
        }
        true
    }

    /// Exports the converged authoritative Drive state into a SQLite WAL [`SyncDb`] for storage
    /// forensics (`forensics.rs` / `du`) integration testing and audits.
    pub fn export_converged_state_to_sync_db(&self, db: &mut SyncDb) -> Result<usize, GDriveError> {
        let sds: Vec<SharedDrive> = self.server.shared_drives.values().cloned().collect();
        let files: Vec<DriveFile> = self
            .server
            .files
            .values()
            .map(|rf| rf.meta.clone())
            .collect();
        let tree = DriveTree::from_files(&files, &sds);
        let mat = tree.materialize(&TreeConfig {
            root_mode: RootMode::Auto,
            ..TreeConfig::default()
        })?;
        let mut records = Vec::with_capacity(self.server.files.len());
        for rf in self.server.files.values() {
            let rel = mat.entries.get(&rf.meta.id).map(|e| e.local_path.clone());
            let mut rec = DbItemRecord::from_drive_file(
                &rf.meta,
                rel,
                self.sim_epoch_secs.saturating_mul(1_000_000_000),
                None,
            );
            rec.cached_bytes = rf.meta.size;
            records.push(rec);
        }
        let mut tokens = BTreeMap::new();
        tokens.insert(
            MY_DRIVE_TOKEN_KEY.to_string(),
            self.server.change_log.len().max(1).to_string(),
        );
        let count = records.len();
        db.commit_sync_state_tx(&records, &sds, &tokens)?;
        Ok(count)
    }
}

/// Generates a deterministic, seeded 5-device cross-OS chaos schedule exercising creates, edits,
/// JSON/CSV/Markdown concurrent edits, NFC/NFD & case renames, folder moves, deletes, intermittent
/// offline partitions, mid-sync drops, Stream LRU cache evictions, and read-only viewer attempts.
pub fn generate_chaos_schedule(seed: u64, cfg: &ChaosScheduleConfig) -> Vec<ChaosOp> {
    let mut rng = DeterministicRng::new(seed);
    let writable_devices = ["macos_nfd", "windows_ntfs", "linux_utf8", "stream_pinned"];
    let all_devices = [
        "macos_nfd",
        "windows_ntfs",
        "linux_utf8",
        "stream_pinned",
        "readonly_viewer",
    ];

    let mut ops = Vec::with_capacity(cfg.op_count.saturating_add(16));
    let mut created_files: Vec<String> = vec![
        "f_cfg".to_string(),
        "f_ledger".to_string(),
        "f_readme".to_string(),
        "f_pinned".to_string(),
        "f_shared".to_string(),
    ];
    let folders = ["dir_pinned", "dir_work", "dir_sd_pinned", "dir_sd_docs"];
    let unicode_names = [
        "caf\u{00e9}_notes.txt",
        "cafe\u{0301}_notes.txt",
        "r\u{00e9}sum\u{00e9}.md",
        "re\u{0301}sume\u{0301}.md",
        "Report.txt",
        "report.txt",
        "REPORT.txt",
        "vi\u{1ec7}t_plan.txt",
        "vie\u{0302}\u{0323}t_plan.txt",
        "\u{d55c}\u{ae00}.txt",
    ];

    let mut next_file_seq = 1usize;

    for step in 0..cfg.op_count {
        // 1. Occasionally inject a read-only viewer local mutation attempt inside the Shared Drive.
        if rng.chance_pct(cfg.readonly_attempt_probability_pct) {
            let pick = rng.next_usize(4);
            match pick {
                0 => ops.push(ChaosOp::CreateFile {
                    device_id: "readonly_viewer".to_string(),
                    file_id: format!("f_ro_draft_{step}"),
                    name: format!("ViewerDraft_{step}.txt"),
                    parent_id: Some("dir_sd_docs".to_string()),
                    drive_id: Some(cfg.shared_drive_id.clone()),
                    mime_type: "text/plain".to_string(),
                    content: format!("viewer-local-draft-seed-{seed}-step-{step}").into_bytes(),
                }),
                1 => ops.push(ChaosOp::EditFile {
                    device_id: "readonly_viewer".to_string(),
                    file_id: "f_shared".to_string(),
                    new_content: format!("viewer-edit-attempt-{seed}-{step}").into_bytes(),
                }),
                2 => ops.push(ChaosOp::RenameItem {
                    device_id: "readonly_viewer".to_string(),
                    file_id: "f_shared".to_string(),
                    new_name: format!("ViewerRenamed_{step}.txt"),
                }),
                _ => ops.push(ChaosOp::DeleteItem {
                    device_id: "readonly_viewer".to_string(),
                    file_id: "f_shared".to_string(),
                }),
            }
            continue;
        }

        // 2. Intermittent offline partition toggle.
        if rng.chance_pct(cfg.partition_probability_pct) {
            let dev = all_devices
                .get(rng.next_usize(all_devices.len()))
                .copied()
                .unwrap_or("macos_nfd");
            let online = rng.next_usize(2) == 0;
            ops.push(ChaosOp::SetNetworkOnline {
                device_id: dev.to_string(),
                online,
            });
            continue;
        }

        // 3. Semantic structured JSON / CSV / Markdown edits across writable devices.
        if rng.chance_pct(cfg.semantic_edit_probability_pct) {
            let dev = writable_devices
                .get(rng.next_usize(writable_devices.len()))
                .copied()
                .unwrap_or("linux_utf8");
            match rng.next_usize(3) {
                0 => {
                    // Use device-scoped keys 75% of the time (clean 3-way merge) and shared key 25% (conflict).
                    let key = if rng.next_usize(4) == 0 {
                        "shared_setting".to_string()
                    } else {
                        format!("{dev}_key_{}", rng.next_usize(3))
                    };
                    ops.push(ChaosOp::EditJsonKey {
                        device_id: dev.to_string(),
                        file_id: "f_cfg".to_string(),
                        key,
                        value: format!("v_{seed}_{step}"),
                    });
                }
                1 => {
                    let row_key = match rng.next_usize(4) {
                        0 => "row_mac".to_string(),
                        1 => "row_win".to_string(),
                        2 => "row_lin".to_string(),
                        _ => "row_str".to_string(),
                    };
                    let col = 1 + rng.next_usize(2);
                    ops.push(ChaosOp::EditCsvRow {
                        device_id: dev.to_string(),
                        file_id: "f_ledger".to_string(),
                        row_key,
                        column_index: col,
                        new_value: format!("{dev}_{step}"),
                    });
                }
                _ => {
                    // Disjoint line sections per device most of the time, occasional collision on line 2.
                    let line_idx = match dev {
                        "macos_nfd" => 1,
                        "windows_ntfs" => 3,
                        "linux_utf8" => 5,
                        _ => 7,
                    };
                    let target_line = if rng.next_usize(5) == 0 { 2 } else { line_idx };
                    ops.push(ChaosOp::EditMarkdownLine {
                        device_id: dev.to_string(),
                        file_id: "f_readme".to_string(),
                        line_index: target_line,
                        new_line: format!("- {dev} update step {step} (seed {seed})"),
                    });
                }
            }
            continue;
        }

        // 4. Unicode NFC/NFD or case-variant rename on a writable device.
        if rng.chance_pct(cfg.unicode_rename_probability_pct) && created_files.len() > 5 {
            let dev = writable_devices
                .get(rng.next_usize(writable_devices.len()))
                .copied()
                .unwrap_or("macos_nfd");
            let idx = 5 + rng.next_usize(created_files.len() - 5);
            if let Some(fid) = created_files.get(idx) {
                let new_name = unicode_names
                    .get(rng.next_usize(unicode_names.len()))
                    .copied()
                    .unwrap_or("renamed.txt");
                ops.push(ChaosOp::RenameItem {
                    device_id: dev.to_string(),
                    file_id: fid.clone(),
                    new_name: new_name.to_string(),
                });
                continue;
            }
        }

        // 5. General interleaved create / edit / move / delete / Stream evict / sync (with optional drop).
        let dev = writable_devices
            .get(rng.next_usize(writable_devices.len()))
            .copied()
            .unwrap_or("linux_utf8");
        match rng.next_usize(7) {
            0 => {
                let fid = format!("f_gen_{next_file_seq:03}");
                next_file_seq = next_file_seq.saturating_add(1);
                let in_shared = rng.next_usize(2) == 0;
                let (parent_id, drive_id) = if in_shared {
                    let p = if rng.next_usize(2) == 0 {
                        "dir_sd_pinned"
                    } else {
                        "dir_sd_docs"
                    };
                    (Some(p.to_string()), Some(cfg.shared_drive_id.clone()))
                } else {
                    let p = if rng.next_usize(2) == 0 {
                        "dir_pinned"
                    } else {
                        "dir_work"
                    };
                    (Some(p.to_string()), None)
                };
                let name = unicode_names
                    .get(rng.next_usize(unicode_names.len()))
                    .copied()
                    .unwrap_or("item.txt");
                created_files.push(fid.clone());
                ops.push(ChaosOp::CreateFile {
                    device_id: dev.to_string(),
                    file_id: fid,
                    name: name.to_string(),
                    parent_id,
                    drive_id,
                    mime_type: "text/plain".to_string(),
                    content: format!("created-by-{dev}-seed-{seed}-step-{step}").into_bytes(),
                });
            }
            1 => {
                if let Some(fid) = created_files
                    .get(3 + rng.next_usize(created_files.len().saturating_sub(3).max(1)))
                    .cloned()
                {
                    ops.push(ChaosOp::EditFile {
                        device_id: dev.to_string(),
                        file_id: fid,
                        new_content: format!("edited-by-{dev}-seed-{seed}-step-{step}")
                            .into_bytes(),
                    });
                }
            }
            2 => {
                if created_files.len() > 5 {
                    let idx = 5 + rng.next_usize(created_files.len() - 5);
                    if let Some(fid) = created_files.get(idx).cloned() {
                        let parent = folders
                            .get(rng.next_usize(folders.len()))
                            .copied()
                            .unwrap_or("dir_work");
                        ops.push(ChaosOp::MoveItem {
                            device_id: dev.to_string(),
                            file_id: fid,
                            new_parent_id: Some(parent.to_string()),
                        });
                    }
                }
            }
            3 => {
                if created_files.len() > 6 {
                    let idx = 5 + rng.next_usize(created_files.len() - 5);
                    if let Some(fid) = created_files.get(idx).cloned() {
                        ops.push(ChaosOp::DeleteItem {
                            device_id: dev.to_string(),
                            file_id: fid,
                        });
                    }
                }
            }
            4 => {
                ops.push(ChaosOp::EvictStreamCache {
                    device_id: "stream_pinned".to_string(),
                });
            }
            _ => {
                let target_dev = all_devices
                    .get(rng.next_usize(all_devices.len()))
                    .copied()
                    .unwrap_or("linux_utf8");
                let drop = if rng.chance_pct(cfg.midsync_drop_probability_pct) {
                    Some(1 + rng.next_usize(2))
                } else {
                    None
                };
                ops.push(ChaosOp::SyncDevice {
                    device_id: target_dev.to_string(),
                    drop_after_actions: drop,
                });
            }
        }
    }

    ops
}

/// Seeds the standard 5-device workspace (My Drive + Shared Drive with pinned folders and
/// structured JSON/CSV/Markdown/regular files), applies the seeded chaos schedule, and proves
/// 100% deterministic convergence, linearizability, zero silent data loss, and 5/5 valid audit chains!
pub fn run_seeded_five_device_chaos(
    seed: u64,
    cfg: &ChaosScheduleConfig,
) -> Result<(MultiDeviceChaosHarness, MultiDeviceConvergenceReport), GDriveError> {
    let mut harness = MultiDeviceChaosHarness::default_five_devices(
        &cfg.shared_drive_id,
        &cfg.shared_drive_name,
    )?;

    // Seed My Drive & Shared Drive folder hierarchy (including pinned subtrees for `stream_pinned`).
    harness.seed_server_file(DriveFile::folder("dir_pinned", "Pinned"), Vec::new());
    harness.seed_server_file(DriveFile::folder("dir_work", "Work"), Vec::new());

    let mut sd_pinned = DriveFile::folder("dir_sd_pinned", "Pinned");
    sd_pinned.drive_id = Some(cfg.shared_drive_id.clone());
    sd_pinned.parents = vec![cfg.shared_drive_id.clone()];
    harness.seed_server_file(sd_pinned, Vec::new());

    let mut sd_docs = DriveFile::folder("dir_sd_docs", "Docs");
    sd_docs.drive_id = Some(cfg.shared_drive_id.clone());
    sd_docs.parents = vec![cfg.shared_drive_id.clone()];
    harness.seed_server_file(sd_docs, Vec::new());

    // Seed JSON, CSV, Markdown, pinned, and Shared Drive files.
    let cfg_json = br#"{"shared_setting":"base","version":"1"}"#.to_vec();
    harness.seed_server_file(
        DriveFile::regular("f_cfg", "config.json", "")
            .with_mime_type("application/json")
            .with_parent("dir_work"),
        cfg_json,
    );

    let ledger_csv =
        b"id,owner,status\nrow_mac,alice,open\nrow_win,bob,open\nrow_lin,carol,open\nrow_str,dave,open\n"
            .to_vec();
    harness.seed_server_file(
        DriveFile::regular("f_ledger", "ledger.csv", "")
            .with_mime_type("text/csv")
            .with_parent("dir_work"),
        ledger_csv,
    );

    let readme_md = b"# Project Notes\n- mac section\n- shared header\n- win section\n- spacer 1\n- linux section\n- spacer 2\n- stream section\n".to_vec();
    harness.seed_server_file(
        DriveFile::regular("f_readme", "README.md", "")
            .with_mime_type("text/markdown")
            .with_parent("dir_work"),
        readme_md,
    );

    harness.seed_server_file(
        DriveFile::regular("f_pinned", "OfflineManual.txt", "")
            .with_mime_type("text/plain")
            .with_parent("dir_pinned"),
        b"critical-offline-manual-v1".to_vec(),
    );

    let mut shared_file = DriveFile::regular("f_shared", "TeamPolicy.txt", "")
        .with_mime_type("text/plain")
        .with_parent("dir_sd_docs");
    shared_file.drive_id = Some(cfg.shared_drive_id.clone());
    harness.seed_server_file(shared_file, b"shared-team-policy-v1".to_vec());

    // Initial baseline sync across all 5 heterogeneous devices.
    harness.initial_sync_all()?;

    // Execute deterministic seeded chaos schedule.
    let schedule = generate_chaos_schedule(seed, cfg);
    for op in &schedule {
        harness.apply_op(op)?;
    }

    let report = harness.verify_convergence(cfg.max_convergence_rounds)?;
    Ok((harness, report))
}
