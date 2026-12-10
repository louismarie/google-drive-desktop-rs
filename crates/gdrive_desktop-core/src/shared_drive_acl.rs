use crate::error::GDriveError;
use crate::http_drive::write_bytes_atomically;
use crate::live_sync::LOCAL_COPIES_DIR_NAME;
use crate::model::{DriveFile, FileCapabilities, SharedDrive, SharedDriveRole};
use crate::security::confine_relative_path;
use crate::sync::{conflict_copy_name, SyncSnapshot};
use crate::tree::DriveTree;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

/// Google Workspace Shared Drive membership roles using Workspace UI canonical names
/// (`viewer`, `commenter`, `contributor`, `contentManager`, `organizer`) with lossless
/// mapping to Google Drive API v3 `SharedDriveRole` (`reader`, `commenter`, `writer`,
/// `fileOrganizer`, `organizer`).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "camelCase")]
pub enum WorkspaceSharedDriveRole {
    /// Viewer (`reader`): strictly read-only; no edits, creates, renames, moves, or deletes.
    #[serde(alias = "reader")]
    Viewer,
    /// Commenter (`commenter`): read + comment only; no content or structural mutations.
    Commenter,
    /// Contributor (`writer`): can create (`canAddChildren`), edit (`canEdit`), and rename
    /// (`canRename`), but CANNOT move (`canMoveItemWithinDrive=false`), trash (`canTrash=false`),
    /// or permanently delete (`canDelete=false`).
    #[serde(alias = "writer")]
    Contributor,
    /// Content Manager (`fileOrganizer`): can create, edit, rename, move within drive, and trash,
    /// but CANNOT permanently delete (`canDelete=false`).
    #[serde(
        alias = "fileOrganizer",
        alias = "file_organizer",
        alias = "content_manager"
    )]
    ContentManager,
    /// Manager (`organizer`): full access including permanent delete and cross-drive move.
    #[serde(alias = "manager")]
    Organizer,
}

impl WorkspaceSharedDriveRole {
    /// Parses either a Workspace UI role name or a Drive API v3 role identifier case-insensitively.
    pub fn parse_str(raw: &str) -> Result<Self, GDriveError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "viewer" | "reader" => Ok(Self::Viewer),
            "commenter" => Ok(Self::Commenter),
            "contributor" | "writer" => Ok(Self::Contributor),
            "contentmanager" | "content_manager" | "content-manager" | "fileorganizer"
            | "file_organizer" | "file-organizer" => Ok(Self::ContentManager),
            "organizer" | "manager" => Ok(Self::Organizer),
            other => Err(GDriveError::InvalidPermission(format!(
                "unsupported Workspace Shared Drive role {other:?} (expected viewer, commenter, contributor, contentManager, or organizer)"
            ))),
        }
    }

    /// Returns the Google Workspace UI role string.
    pub const fn as_workspace_str(self) -> &'static str {
        match self {
            Self::Viewer => "viewer",
            Self::Commenter => "commenter",
            Self::Contributor => "contributor",
            Self::ContentManager => "contentManager",
            Self::Organizer => "organizer",
        }
    }

    /// Returns the Google Drive API v3 canonical role string.
    pub const fn as_drive_api_str(self) -> &'static str {
        self.to_shared_drive_role().as_str()
    }

    /// Converts to the Drive API v3 [`SharedDriveRole`] enum.
    pub const fn to_shared_drive_role(self) -> SharedDriveRole {
        match self {
            Self::Viewer => SharedDriveRole::Reader,
            Self::Commenter => SharedDriveRole::Commenter,
            Self::Contributor => SharedDriveRole::Writer,
            Self::ContentManager => SharedDriveRole::FileOrganizer,
            Self::Organizer => SharedDriveRole::Organizer,
        }
    }

    /// Converts from the Drive API v3 [`SharedDriveRole`] enum.
    pub const fn from_shared_drive_role(role: SharedDriveRole) -> Self {
        match role {
            SharedDriveRole::Reader => Self::Viewer,
            SharedDriveRole::Commenter => Self::Commenter,
            SharedDriveRole::Writer => Self::Contributor,
            SharedDriveRole::FileOrganizer => Self::ContentManager,
            SharedDriveRole::Organizer => Self::Organizer,
        }
    }

    /// Returns the exact Google Workspace Shared Drive capability matrix for this role.
    pub const fn capabilities(self) -> FileCapabilities {
        FileCapabilities::from_role(self.to_shared_drive_role())
    }

    /// Returns `true` for read-only roles (`viewer` and `commenter`).
    pub const fn is_read_only(self) -> bool {
        matches!(self, Self::Viewer | Self::Commenter)
    }

    /// Lists all five Workspace Shared Drive roles in ascending privilege order.
    pub const fn all() -> [Self; 5] {
        [
            Self::Viewer,
            Self::Commenter,
            Self::Contributor,
            Self::ContentManager,
            Self::Organizer,
        ]
    }
}

impl From<SharedDriveRole> for WorkspaceSharedDriveRole {
    fn from(role: SharedDriveRole) -> Self {
        Self::from_shared_drive_role(role)
    }
}

impl From<WorkspaceSharedDriveRole> for SharedDriveRole {
    fn from(role: WorkspaceSharedDriveRole) -> Self {
        role.to_shared_drive_role()
    }
}

/// Local mutation operations guarded by Workspace Shared Drives ACL capabilities.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "snake_case")]
pub enum SharedDriveOperation {
    /// Modifying existing file bytes (`PUT` / resumable media update).
    EditContent,
    /// Creating a new child file or subfolder inside a Shared Drive folder (`POST` upload/mkdir).
    CreateChild,
    /// Renaming a file or folder (`PATCH { name }`).
    Rename,
    /// Moving an item between folders inside the same Shared Drive (`PATCH addParents/removeParents`).
    MoveWithinDrive,
    /// Moving an item out of a Shared Drive into another Drive (requires `Organizer`/`canDelete`).
    MoveCrossDrive,
    /// Moving an item to Shared Drive trash (`PATCH { trashed: true }`).
    Trash,
    /// Permanently deleting an item (`DELETE /drive/v3/files/{fileId}`).
    PermanentDelete,
}

impl SharedDriveOperation {
    /// Canonical lowercase operation identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EditContent => "edit",
            Self::CreateChild => "create",
            Self::Rename => "rename",
            Self::MoveWithinDrive => "move_within_drive",
            Self::MoveCrossDrive => "move_cross_drive",
            Self::Trash => "trash",
            Self::PermanentDelete => "delete",
        }
    }

    /// Primary Google Drive API v3 capability name required for this operation.
    pub const fn required_capability(self) -> &'static str {
        match self {
            Self::EditContent => "canEdit",
            Self::CreateChild => "canAddChildren",
            Self::Rename => "canRename",
            Self::MoveWithinDrive => "canMoveItemWithinDrive",
            Self::MoveCrossDrive => "canDelete",
            Self::Trash => "canTrash",
            Self::PermanentDelete => "canDelete",
        }
    }
}

/// Deterministic action emitted whenever a local mutation violates Workspace Shared Drive ACLs.
///
/// Guarantees:
/// - **Zero infinite 403 retry loops**: `suppress_retry_loop` is always `true` and recorded in the
///   suppression tracker so subsequent sync cycles never re-issue doomed upload/delete HTTP calls.
/// - **Zero local data loss**: user drafts/creates are preserved safely under `.gdrive-local-copies/`.
/// - **Remote integrity preserved**: unauthorized edits/deletes never mutate Drive and restore
///   canonical remote state locally.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct PermissionDeniedReadOnly {
    pub file_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drive_id: Option<String>,
    pub local_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_role: Option<WorkspaceSharedDriveRole>,
    pub attempted_operation: SharedDriveOperation,
    pub required_capability: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preserved_local_copy_path: Option<String>,
    pub restore_remote_integrity: bool,
    pub suppress_retry_loop: bool,
    pub reason: String,
}

/// Result of evaluating a proposed local mutation against Workspace Shared Drive ACLs.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum AclGuardDecision {
    Allowed,
    PermissionDeniedReadOnly(PermissionDeniedReadOnly),
}

impl AclGuardDecision {
    pub fn is_allowed(&self) -> bool {
        matches!(self, Self::Allowed)
    }

    pub fn denied(&self) -> Option<&PermissionDeniedReadOnly> {
        match self {
            Self::Allowed => None,
            Self::PermissionDeniedReadOnly(action) => Some(action),
        }
    }
}

/// Effective ACL resolution summary for a file or folder inside a Shared Drive.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct ResolvedItemAcl {
    pub capabilities: FileCapabilities,
    pub role: Option<WorkspaceSharedDriveRole>,
    pub inherited_from_ancestor: bool,
    pub suppressed_by_403: bool,
}

/// Persistent suppression record created when Drive v3 dynamically responds with HTTP `403`
/// (e.g. an admin downgraded the user from `contributor` to `viewer` mid-session).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SuppressedAclEntry {
    pub file_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drive_id: Option<String>,
    pub denied_ops: BTreeSet<SharedDriveOperation>,
    pub downgraded_caps: FileCapabilities,
    pub hit_count: u64,
    pub last_403_epoch_secs: u64,
    pub last_error: String,
}

/// Persistent circuit-breaker preventing infinite HTTP `403` upload/delete retry loops across
/// sync cycles and daemon restarts.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct AclSuppressionTracker {
    entries: BTreeMap<String, SuppressedAclEntry>,
    total_403_events: u64,
    total_proactive_blocks: u64,
}

impl AclSuppressionTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Records a reactive Drive API `403` rejection for `(file_id, op)` and tightens cached
    /// capabilities so future sync cycles emit `PermissionDeniedReadOnly` proactively with zero
    /// additional HTTP `403` round-trips.
    pub fn record_http_403(
        &mut self,
        file_id: &str,
        drive_id: Option<&str>,
        op: SharedDriveOperation,
        base_caps: FileCapabilities,
        error_msg: &str,
        now_epoch_secs: u64,
    ) {
        self.total_403_events = self.total_403_events.saturating_add(1);
        let entry = self
            .entries
            .entry(file_id.to_string())
            .or_insert_with(|| SuppressedAclEntry {
                file_id: file_id.to_string(),
                drive_id: drive_id.map(str::to_string),
                denied_ops: BTreeSet::new(),
                downgraded_caps: base_caps,
                hit_count: 0,
                last_403_epoch_secs: now_epoch_secs,
                last_error: String::new(),
            });
        entry.denied_ops.insert(op);
        apply_op_denial_to_caps(&mut entry.downgraded_caps, op);
        entry.hit_count = entry.hit_count.saturating_add(1);
        entry.last_403_epoch_secs = now_epoch_secs;
        entry.last_error = error_msg.to_string();
    }

    /// Records a proactive block (no HTTP request issued).
    pub fn record_proactive_block(&mut self) {
        self.total_proactive_blocks = self.total_proactive_blocks.saturating_add(1);
    }

    /// Returns `true` if `(file_id, op)` is already suppressed due to an earlier `403`.
    pub fn is_suppressed(&self, file_id: &str, op: SharedDriveOperation) -> bool {
        self.entries
            .get(file_id)
            .is_some_and(|e| e.denied_ops.contains(&op))
    }

    /// Returns the downgraded capability mask learned from earlier `403` events, if any.
    pub fn downgraded_capabilities(&self, file_id: &str) -> Option<FileCapabilities> {
        self.entries.get(file_id).map(|e| e.downgraded_caps)
    }

    /// Reconciles suppression entries against freshly fetched remote capabilities (e.g. if an
    /// admin re-promoted a user from `viewer` back to `contributor` or `organizer`).
    pub fn reconcile_with_fresh_capabilities(
        &mut self,
        file_id: &str,
        fresh_caps: FileCapabilities,
    ) -> bool {
        let Some(entry) = self.entries.get_mut(file_id) else {
            return false;
        };
        let before = entry.denied_ops.len();
        entry
            .denied_ops
            .retain(|op| !capability_allows_op(fresh_caps, *op));
        entry.downgraded_caps = intersect_capabilities(entry.downgraded_caps, fresh_caps);
        if entry.denied_ops.is_empty() {
            self.entries.remove(file_id);
            return before > 0;
        }
        entry.denied_ops.len() < before
    }

    /// Returns all currently suppressed entries in deterministic `file_id` order.
    pub fn entries(&self) -> &BTreeMap<String, SuppressedAclEntry> {
        &self.entries
    }

    /// Total reactive HTTP 403 events observed.
    pub fn total_403_events(&self) -> u64 {
        self.total_403_events
    }

    /// Total proactive ACL blocks that prevented doomed HTTP 403 calls.
    pub fn total_proactive_blocks(&self) -> u64 {
        self.total_proactive_blocks
    }
}

/// Computes the conservative intersection (logical AND) of two [`FileCapabilities`] masks.
pub const fn intersect_capabilities(a: FileCapabilities, b: FileCapabilities) -> FileCapabilities {
    FileCapabilities {
        can_edit: a.can_edit && b.can_edit,
        can_delete: a.can_delete && b.can_delete,
        can_trash: a.can_trash && b.can_trash,
        can_rename: a.can_rename && b.can_rename,
        can_add_children: a.can_add_children && b.can_add_children,
        can_move_item_within_drive: a.can_move_item_within_drive && b.can_move_item_within_drive,
    }
}

/// Evaluates whether `caps` permits `op`.
pub const fn capability_allows_op(caps: FileCapabilities, op: SharedDriveOperation) -> bool {
    match op {
        SharedDriveOperation::EditContent => caps.can_edit,
        SharedDriveOperation::CreateChild => caps.can_add_children,
        SharedDriveOperation::Rename => caps.can_rename,
        SharedDriveOperation::MoveWithinDrive => caps.can_move_item_within_drive,
        SharedDriveOperation::MoveCrossDrive => caps.can_delete && caps.can_move_item_within_drive,
        SharedDriveOperation::Trash => caps.can_trash || caps.can_delete,
        SharedDriveOperation::PermanentDelete => caps.can_delete,
    }
}

fn apply_op_denial_to_caps(caps: &mut FileCapabilities, op: SharedDriveOperation) {
    match op {
        SharedDriveOperation::EditContent => caps.can_edit = false,
        SharedDriveOperation::CreateChild => caps.can_add_children = false,
        SharedDriveOperation::Rename => caps.can_rename = false,
        SharedDriveOperation::MoveWithinDrive => caps.can_move_item_within_drive = false,
        SharedDriveOperation::MoveCrossDrive => {
            caps.can_move_item_within_drive = false;
            caps.can_delete = false;
        }
        SharedDriveOperation::Trash => {
            caps.can_trash = false;
            caps.can_delete = false;
        }
        SharedDriveOperation::PermanentDelete => caps.can_delete = false,
    }
}

/// Infers the most specific [`WorkspaceSharedDriveRole`] matching a [`FileCapabilities`] mask.
pub const fn infer_role_from_capabilities(caps: FileCapabilities) -> WorkspaceSharedDriveRole {
    if caps.can_delete
        && caps.can_trash
        && caps.can_edit
        && caps.can_move_item_within_drive
        && caps.can_add_children
    {
        WorkspaceSharedDriveRole::Organizer
    } else if caps.can_trash && caps.can_move_item_within_drive && caps.can_edit {
        WorkspaceSharedDriveRole::ContentManager
    } else if caps.can_edit || caps.can_add_children || caps.can_rename {
        WorkspaceSharedDriveRole::Contributor
    } else {
        WorkspaceSharedDriveRole::Viewer
    }
}

/// Resolves effective capabilities and role for `file`, walking ancestor folders safely
/// (cycle-safe via `BTreeSet`) and applying any learned reactive 403 downgrades from `tracker`.
pub fn resolve_item_acl(
    file: &DriveFile,
    remote_by_id: &BTreeMap<&str, &DriveFile>,
    shared_drives: &BTreeMap<String, SharedDrive>,
    tracker: Option<&AclSuppressionTracker>,
) -> ResolvedItemAcl {
    let drive_meta = file
        .drive_id
        .as_deref()
        .and_then(|did| shared_drives.get(did));
    let drive_role = drive_meta
        .and_then(|sd| sd.role)
        .map(WorkspaceSharedDriveRole::from_shared_drive_role);

    let base_drive_caps = drive_meta
        .map(SharedDrive::effective_capabilities)
        .unwrap_or_else(FileCapabilities::full_access);

    let mut caps = match file.capabilities {
        Some(explicit) => explicit,
        None => base_drive_caps,
    };

    // Walk ancestor folders inside the same drive to honor restricted read-only subfolders
    // (cycle-safe via `visited`).
    let mut inherited_from_ancestor = false;
    if file.capabilities.is_none() {
        let mut visited = BTreeSet::new();
        visited.insert(file.id.as_str());
        let mut cur_parent = file.primary_parent();
        while let Some(pid) = cur_parent {
            if !visited.insert(pid) {
                break;
            }
            if let Some(parent_file) = remote_by_id.get(pid) {
                if let Some(pcaps) = parent_file.capabilities {
                    let narrowed = intersect_capabilities(caps, pcaps);
                    if narrowed != caps {
                        caps = narrowed;
                        inherited_from_ancestor = true;
                    }
                }
                cur_parent = parent_file.primary_parent();
            } else {
                break;
            }
        }
    }

    let mut suppressed_by_403 = false;
    if let Some(tr) = tracker {
        if let Some(down) = tr.downgraded_capabilities(&file.id) {
            caps = intersect_capabilities(caps, down);
            suppressed_by_403 = true;
        }
    }

    let role = if file.drive_id.is_some() {
        Some(
            match (
                drive_role,
                file.capabilities,
                inherited_from_ancestor,
                suppressed_by_403,
            ) {
                (Some(r), None, false, false) => r,
                _ => infer_role_from_capabilities(caps),
            },
        )
    } else {
        None
    };

    ResolvedItemAcl {
        capabilities: caps,
        role,
        inherited_from_ancestor,
        suppressed_by_403,
    }
}

/// Computes the deterministic safe path inside `.gdrive-local-copies/` where a user's unuploaded
/// local draft is preserved without ever losing data or colliding with canonical files.
pub fn readonly_preserved_copy_rel_path(local_rel_path: &str, file_id: &str) -> String {
    let trimmed = local_rel_path.trim().trim_start_matches("./");
    let (dir, fname) = match trimmed.rsplit_once('/') {
        Some((d, f)) => (Some(d), f),
        None => (None, trimmed),
    };
    let copy_name = conflict_copy_name(fname, file_id);
    match dir {
        Some(d) if !d.is_empty() => format!("{LOCAL_COPIES_DIR_NAME}/{d}/{copy_name}"),
        _ => format!("{LOCAL_COPIES_DIR_NAME}/{copy_name}"),
    }
}

/// Stateful Google Workspace Shared Drives ACL guard used proactively before HTTP mutations and
/// reactively on dynamic `403` responses.
#[derive(Debug, Clone, Default)]
pub struct SharedDriveAclGuard {
    shared_drives: BTreeMap<String, SharedDrive>,
    tracker: AclSuppressionTracker,
}

impl SharedDriveAclGuard {
    /// Creates a new ACL guard seeded with the known Shared Drives and optional persistent tracker.
    pub fn new(shared_drives: &[SharedDrive], tracker: AclSuppressionTracker) -> Self {
        let map = shared_drives
            .iter()
            .map(|sd| (sd.id.clone(), sd.clone()))
            .collect();
        Self {
            shared_drives: map,
            tracker,
        }
    }

    /// Returns a reference to the underlying 403 suppression tracker.
    pub fn tracker(&self) -> &AclSuppressionTracker {
        &self.tracker
    }

    /// Returns a mutable reference to the underlying 403 suppression tracker.
    pub fn tracker_mut(&mut self) -> &mut AclSuppressionTracker {
        &mut self.tracker
    }

    /// Evaluates whether `op` on `file` (located at `local_path`) is permitted under Google Workspace
    /// Shared Drive capabilities, returning `AclGuardDecision::PermissionDeniedReadOnly` when denied.
    pub fn check_file_operation(
        &mut self,
        file: &DriveFile,
        local_path: &str,
        op: SharedDriveOperation,
        remote_by_id: &BTreeMap<&str, &DriveFile>,
        dest_parent_id: Option<&str>,
        dest_drive_id: Option<&str>,
    ) -> AclGuardDecision {
        let resolved =
            resolve_item_acl(file, remote_by_id, &self.shared_drives, Some(&self.tracker));

        let suppressed = self.tracker.is_suppressed(&file.id, op);
        let source_ok = !suppressed && capability_allows_op(resolved.capabilities, op);

        if !source_ok {
            self.tracker.record_proactive_block();
            return AclGuardDecision::PermissionDeniedReadOnly(build_denied_action(
                &file.id,
                file.drive_id.clone(),
                local_path,
                resolved.role,
                op,
                op.required_capability(),
                suppressed,
            ));
        }

        // For MoveWithinDrive / MoveCrossDrive, also verify destination parent allows `canAddChildren`.
        if matches!(
            op,
            SharedDriveOperation::MoveWithinDrive | SharedDriveOperation::MoveCrossDrive
        ) && !self.can_add_child_in_destination(dest_parent_id, dest_drive_id, remote_by_id)
        {
            self.tracker.record_proactive_block();
            let dest_role = dest_drive_id
                .and_then(|did| self.shared_drives.get(did))
                .and_then(|sd| sd.role)
                .map(WorkspaceSharedDriveRole::from_shared_drive_role);
            return AclGuardDecision::PermissionDeniedReadOnly(build_denied_action(
                &file.id,
                dest_drive_id
                    .map(str::to_string)
                    .or_else(|| file.drive_id.clone()),
                local_path,
                dest_role.or(resolved.role),
                op,
                "canAddChildren",
                false,
            ));
        }

        AclGuardDecision::Allowed
    }

    /// Evaluates whether creating a new child (`file_id`, `local_path`) inside `(parent_id, drive_id)`
    /// is permitted by `canAddChildren`.
    pub fn check_create_child(
        &mut self,
        file_id: &str,
        local_path: &str,
        parent_id: Option<&str>,
        drive_id: Option<&str>,
        remote_by_id: &BTreeMap<&str, &DriveFile>,
    ) -> AclGuardDecision {
        if !self.can_add_child_in_destination(parent_id, drive_id, remote_by_id)
            || self
                .tracker
                .is_suppressed(file_id, SharedDriveOperation::CreateChild)
        {
            self.tracker.record_proactive_block();
            let role = parent_id
                .and_then(|pid| remote_by_id.get(pid))
                .map(|pf| {
                    resolve_item_acl(pf, remote_by_id, &self.shared_drives, Some(&self.tracker))
                })
                .and_then(|r| r.role)
                .or_else(|| {
                    drive_id
                        .and_then(|did| self.shared_drives.get(did))
                        .and_then(|sd| sd.role)
                        .map(WorkspaceSharedDriveRole::from_shared_drive_role)
                });
            return AclGuardDecision::PermissionDeniedReadOnly(build_denied_action(
                file_id,
                drive_id.map(str::to_string),
                local_path,
                role,
                SharedDriveOperation::CreateChild,
                "canAddChildren",
                self.tracker
                    .is_suppressed(file_id, SharedDriveOperation::CreateChild),
            ));
        }
        AclGuardDecision::Allowed
    }

    /// Records a dynamic Drive v3 HTTP `403` rejection and immediately constructs the matching
    /// deterministic `PermissionDeniedReadOnly` action (with `suppress_retry_loop = true`).
    pub fn handle_reactive_403(
        &mut self,
        file: &DriveFile,
        local_path: &str,
        op: SharedDriveOperation,
        error_msg: &str,
        now_epoch_secs: u64,
    ) -> PermissionDeniedReadOnly {
        let base_caps = file.capabilities.unwrap_or_else(|| {
            file.drive_id
                .as_deref()
                .and_then(|did| self.shared_drives.get(did))
                .map(SharedDrive::effective_capabilities)
                .unwrap_or_else(FileCapabilities::full_access)
        });
        self.tracker.record_http_403(
            &file.id,
            file.drive_id.as_deref(),
            op,
            base_caps,
            error_msg,
            now_epoch_secs,
        );
        let downgraded = self
            .tracker
            .downgraded_capabilities(&file.id)
            .unwrap_or(base_caps);
        let role = Some(infer_role_from_capabilities(downgraded));
        build_denied_action(
            &file.id,
            file.drive_id.clone(),
            local_path,
            role,
            op,
            op.required_capability(),
            true,
        )
    }

    /// Evaluates every local mutation present in a three-way [`SyncSnapshot`] against Workspace
    /// Shared Drive ACLs and returns all deterministic [`PermissionDeniedReadOnly`] actions.
    pub fn evaluate_snapshot(
        &mut self,
        snapshot: &SyncSnapshot,
    ) -> Result<Vec<PermissionDeniedReadOnly>, GDriveError> {
        for sd in &snapshot.shared_drives {
            self.shared_drives.insert(sd.id.clone(), sd.clone());
        }

        let remote_tree = DriveTree::from_files(&snapshot.remote, &snapshot.shared_drives)
            .materialize(&snapshot.config.tree_config)?;
        let local_tree = DriveTree::from_files(&snapshot.local, &snapshot.shared_drives)
            .materialize(&snapshot.config.tree_config)?;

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

        let mut denied = Vec::new();

        for id in all_ids {
            let base = bmap.get(id).copied();
            let local = lmap.get(id).copied();
            let remote = rmap.get(id).copied();

            match (base, local, remote) {
                // Brand new local file created inside a Shared Drive folder.
                (None, Some(l), None) if !l.trashed => {
                    let local_path = local_tree
                        .entries
                        .get(id)
                        .map(|e| e.local_path.clone())
                        .unwrap_or_else(|| l.name.clone());
                    if let AclGuardDecision::PermissionDeniedReadOnly(act) = self
                        .check_create_child(
                            id,
                            &local_path,
                            l.primary_parent(),
                            l.drive_id.as_deref(),
                            &rmap,
                        )
                    {
                        denied.push(act);
                    }
                }
                // Local deletion of a previously synced file.
                (Some(b), None, Some(r)) if !b.trashed && !r.trashed => {
                    let local_path = remote_tree
                        .entries
                        .get(id)
                        .map(|e| e.local_path.clone())
                        .unwrap_or_else(|| r.name.clone());
                    if let AclGuardDecision::PermissionDeniedReadOnly(act) = self
                        .check_file_operation(
                            r,
                            &local_path,
                            SharedDriveOperation::Trash,
                            &rmap,
                            None,
                            None,
                        )
                    {
                        denied.push(act);
                    }
                }
                // Full three-way comparison.
                (Some(b), Some(l), Some(r)) if !r.trashed => {
                    let local_path = remote_tree
                        .entries
                        .get(id)
                        .or_else(|| local_tree.entries.get(id))
                        .map(|e| e.local_path.clone())
                        .unwrap_or_else(|| r.name.clone());

                    // Local trash.
                    if l.trashed && !b.trashed {
                        if let AclGuardDecision::PermissionDeniedReadOnly(act) = self
                            .check_file_operation(
                                r,
                                &local_path,
                                SharedDriveOperation::Trash,
                                &rmap,
                                None,
                                None,
                            )
                        {
                            denied.push(act);
                        }
                        continue;
                    }

                    // Local edit.
                    if l.md5_checksum != b.md5_checksum || l.size != b.size {
                        if let AclGuardDecision::PermissionDeniedReadOnly(act) = self
                            .check_file_operation(
                                r,
                                &local_path,
                                SharedDriveOperation::EditContent,
                                &rmap,
                                None,
                                None,
                            )
                        {
                            denied.push(act);
                        }
                    }

                    // Local rename.
                    if l.name != b.name {
                        if let AclGuardDecision::PermissionDeniedReadOnly(act) = self
                            .check_file_operation(
                                r,
                                &local_path,
                                SharedDriveOperation::Rename,
                                &rmap,
                                None,
                                None,
                            )
                        {
                            denied.push(act);
                        }
                    }

                    // Local move (within-drive or cross-drive).
                    if l.primary_parent() != b.primary_parent() || l.drive_id != b.drive_id {
                        let op = if l.drive_id != b.drive_id {
                            SharedDriveOperation::MoveCrossDrive
                        } else {
                            SharedDriveOperation::MoveWithinDrive
                        };
                        if let AclGuardDecision::PermissionDeniedReadOnly(act) = self
                            .check_file_operation(
                                r,
                                &local_path,
                                op,
                                &rmap,
                                l.primary_parent(),
                                l.drive_id.as_deref(),
                            )
                        {
                            denied.push(act);
                        }
                    }
                }
                _ => {}
            }
        }

        denied.sort();
        Ok(denied)
    }

    fn can_add_child_in_destination(
        &self,
        parent_id: Option<&str>,
        drive_id: Option<&str>,
        remote_by_id: &BTreeMap<&str, &DriveFile>,
    ) -> bool {
        if let Some(pid) = parent_id {
            if let Some(parent_file) = remote_by_id.get(pid) {
                let resolved = resolve_item_acl(
                    parent_file,
                    remote_by_id,
                    &self.shared_drives,
                    Some(&self.tracker),
                );
                return resolved.capabilities.can_add_children;
            }
        }
        if let Some(did) = drive_id {
            if let Some(sd) = self.shared_drives.get(did) {
                return sd.effective_capabilities().can_add_children;
            }
        }
        true
    }
}

/// Applies a [`PermissionDeniedReadOnly`] action safely on disk:
/// 1. Preserves any unuploaded local draft bytes atomically inside `.gdrive-local-copies/`
///    so the user NEVER loses edits or newly created files.
/// 2. Restores canonical remote bytes at `action.local_path` (when `restore_remote_integrity` is
///    true and `canonical_remote_bytes` is provided), or removes an unauthorized local create
///    ONLY AFTER the draft copy is durably saved.
pub fn apply_readonly_preservation_on_disk(
    local_root: &Path,
    action: &PermissionDeniedReadOnly,
    local_draft_bytes: Option<&[u8]>,
    canonical_remote_bytes: Option<&[u8]>,
) -> Result<Option<String>, GDriveError> {
    let mut saved_copy_rel = None;

    if let (Some(copy_rel), Some(draft)) = (
        action.preserved_local_copy_path.as_deref(),
        local_draft_bytes,
    ) {
        let dest_copy = confine_relative_path(local_root, copy_rel)?;
        write_bytes_atomically(&dest_copy, draft)?;
        saved_copy_rel = Some(copy_rel.to_string());
    }

    if action.restore_remote_integrity {
        if let Some(remote_bytes) = canonical_remote_bytes {
            let canonical_path = confine_relative_path(local_root, &action.local_path)?;
            write_bytes_atomically(&canonical_path, remote_bytes)?;
        } else if action.attempted_operation == SharedDriveOperation::CreateChild {
            // Only remove the unauthorized local file from the read-only folder after draft copy succeeded.
            let unauthorized_path = confine_relative_path(local_root, &action.local_path)?;
            if unauthorized_path.is_file() {
                fs::remove_file(&unauthorized_path)?;
            }
        }
    }

    Ok(saved_copy_rel)
}

fn build_denied_action(
    file_id: &str,
    drive_id: Option<String>,
    local_path: &str,
    role: Option<WorkspaceSharedDriveRole>,
    op: SharedDriveOperation,
    required_capability: &str,
    reactive_403: bool,
) -> PermissionDeniedReadOnly {
    let needs_draft_copy = matches!(
        op,
        SharedDriveOperation::EditContent | SharedDriveOperation::CreateChild
    );
    let preserved_local_copy_path = if needs_draft_copy {
        Some(readonly_preserved_copy_rel_path(local_path, file_id))
    } else {
        None
    };

    let role_label = role
        .map(WorkspaceSharedDriveRole::as_workspace_str)
        .unwrap_or("restricted");
    let mode_tag = if reactive_403 {
        "reactive 403 downgrade suppressed (zero retry loop)"
    } else {
        "proactive Shared Drive ACL guard (zero 403 sent)"
    };
    let reason = format!(
        "Shared Drive role {role_label:?} lacks {required_capability} for {:?}; {mode_tag}",
        op.as_str()
    );

    PermissionDeniedReadOnly {
        file_id: file_id.to_string(),
        drive_id,
        local_path: local_path.to_string(),
        effective_role: role,
        attempted_operation: op,
        required_capability: required_capability.to_string(),
        preserved_local_copy_path,
        restore_remote_integrity: true,
        suppress_retry_loop: true,
        reason,
    }
}
