use crate::error::GDriveError;
use crate::model::{ChangeListPage, DriveChange, DriveFile, SharedDrive};
use crate::sync::{plan_sync_v3, ConflictReason, SyncAction, SyncPlanConfig, SyncSnapshot};
use crate::tree::{DriveTree, MaterializedTree};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Simulated Google Drive API v3 server with a monotonically growing `changes.list` stream.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct MockDriveServer {
    pub files: BTreeMap<String, DriveFile>,
    pub shared_drives: BTreeMap<String, SharedDrive>,
    pub change_log: Vec<DriveChange>,
}

impl MockDriveServer {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register_shared_drive(&mut self, drive: SharedDrive) {
        self.shared_drives.insert(drive.id.clone(), drive);
    }

    /// Upserts a file on the server and appends a `DriveChange` to the change stream.
    pub fn upsert_file(&mut self, file: DriveFile) {
        let change = DriveChange {
            file_id: file.id.clone(),
            removed: false,
            drive_id: file.drive_id.clone(),
            time: if file.modified_time.is_empty() {
                None
            } else {
                Some(file.modified_time.clone())
            },
            file: Some(file.clone()),
        };
        self.files.insert(file.id.clone(), file);
        self.change_log.push(change);
    }

    /// Permanently removes a file on the server (`removed: true` in `changes.list`).
    pub fn remove_file(&mut self, file_id: &str) {
        let drive_id = self.files.remove(file_id).and_then(|f| f.drive_id);
        self.change_log.push(DriveChange {
            file_id: file_id.to_string(),
            removed: true,
            drive_id,
            time: None,
            file: None,
        });
    }

    /// Returns a paginated `changes.list` response starting from `page_token` (0-based index).
    pub fn list_changes(&self, start_token: usize, page_size: usize) -> ChangeListPage {
        let effective_size = page_size.max(1);
        let total = self.change_log.len();
        let clamped_start = start_token.min(total);
        let end = clamped_start.saturating_add(effective_size).min(total);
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

/// Simulated desktop sync client holding local filesystem state, last-synced baseline,
/// remote change-stream cache, and preserved conflict copies.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimClient {
    pub id: String,
    pub local_files: BTreeMap<String, DriveFile>,
    pub baseline: BTreeMap<String, DriveFile>,
    pub remote_cache: DriveTree,
    pub next_change_token: usize,
    pub conflict_copies: BTreeMap<String, DriveFile>,
    pub crashes_injected: usize,
    pub sync_rounds: usize,
}

impl SimClient {
    pub fn new(id: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            local_files: BTreeMap::new(),
            baseline: BTreeMap::new(),
            remote_cache: DriveTree::new(),
            next_change_token: 0,
            conflict_copies: BTreeMap::new(),
            crashes_injected: 0,
            sync_rounds: 0,
        }
    }
}

/// Deterministic operation in a multi-client crash-safe sync scenario.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum SimOp {
    RegisterSharedDrive {
        drive: SharedDrive,
    },
    LocalCreate {
        client_id: String,
        file: DriveFile,
    },
    LocalEdit {
        client_id: String,
        file_id: String,
        new_md5: String,
        new_size: u64,
    },
    LocalRename {
        client_id: String,
        file_id: String,
        new_name: String,
    },
    LocalMove {
        client_id: String,
        file_id: String,
        new_parent: Option<String>,
        new_drive_id: Option<String>,
    },
    LocalTrash {
        client_id: String,
        file_id: String,
    },
    RemoteUpsert {
        file: DriveFile,
    },
    RemoteRemove {
        file_id: String,
    },
    SyncClient {
        client_id: String,
        #[serde(default)]
        crash_after_actions: Option<usize>,
    },
}

/// Outcome of a single client sync round.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SyncRoundResult {
    pub client_id: String,
    pub planned_actions: usize,
    pub executed_actions: usize,
    pub crashed: bool,
    pub pages_fetched: usize,
}

/// Final proof report produced by [`SyncSimulator::run_to_convergence`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConvergenceReport {
    pub converged: bool,
    pub rounds_to_converge: usize,
    pub all_paths_unique: bool,
    pub zero_silent_data_loss: bool,
    pub missing_protected_hashes: Vec<String>,
    pub total_crashes_recovered: usize,
    pub active_file_count: usize,
    pub conflict_copy_count: usize,
    pub client_materialized_paths: BTreeMap<String, Vec<String>>,
}

/// Multi-client crash-safe Google Drive API v3 sync simulator.
#[derive(Debug, Clone)]
pub struct SyncSimulator {
    pub server: MockDriveServer,
    pub clients: BTreeMap<String, SimClient>,
    pub config: SyncPlanConfig,
    pub page_size: usize,
    /// Hashes that entered a concurrent conflict or delete-vs-edit race and MUST NEVER be lost.
    protected_hashes: BTreeSet<String>,
    /// Hashes that a client intentionally replaced or trashed AFTER syncing them into its baseline.
    superseded_hashes: BTreeSet<String>,
}

impl SyncSimulator {
    pub fn new(client_ids: &[&str], config: SyncPlanConfig) -> Self {
        let mut clients = BTreeMap::new();
        for &cid in client_ids {
            clients.insert(cid.to_string(), SimClient::new(cid));
        }
        Self {
            server: MockDriveServer::new(),
            clients,
            config,
            page_size: 4,
            protected_hashes: BTreeSet::new(),
            superseded_hashes: BTreeSet::new(),
        }
    }

    pub fn with_page_size(mut self, page_size: usize) -> Self {
        self.page_size = page_size.max(1);
        self
    }

    /// Executes a single simulation step.
    pub fn apply_op(&mut self, op: &SimOp) -> Result<Option<SyncRoundResult>, GDriveError> {
        match op {
            SimOp::RegisterSharedDrive { drive } => {
                self.server.register_shared_drive(drive.clone());
                for client in self.clients.values_mut() {
                    client.remote_cache.register_shared_drive(drive.clone());
                }
                Ok(None)
            }
            SimOp::LocalCreate { client_id, file } => {
                let client = self
                    .clients
                    .get_mut(client_id)
                    .ok_or_else(|| GDriveError::UnknownClient(client_id.clone()))?;
                if let Some(prev) = client.local_files.get(&file.id) {
                    let prev_synced = client
                        .baseline
                        .get(&file.id)
                        .is_some_and(|b| b.md5_checksum == prev.md5_checksum);
                    if prev_synced {
                        if let Some(ref old_md5) = prev.md5_checksum {
                            self.superseded_hashes.insert(old_md5.clone());
                        }
                    }
                }
                client.local_files.insert(file.id.clone(), file.clone());
                Ok(None)
            }
            SimOp::LocalEdit {
                client_id,
                file_id,
                new_md5,
                new_size,
            } => {
                let client = self
                    .clients
                    .get_mut(client_id)
                    .ok_or_else(|| GDriveError::UnknownClient(client_id.clone()))?;
                let prev_synced_md5 = client.local_files.get(file_id).and_then(|f| {
                    let synced = client
                        .baseline
                        .get(file_id)
                        .is_some_and(|b| b.md5_checksum == f.md5_checksum);
                    if synced && !f.trashed && !f.is_folder() {
                        f.md5_checksum.clone()
                    } else {
                        None
                    }
                });
                if let Some(old_md5) = prev_synced_md5 {
                    self.superseded_hashes.insert(old_md5);
                }
                if let Some(file) = client.local_files.get_mut(file_id) {
                    if !file.trashed && !file.is_folder() {
                        file.md5_checksum = Some(new_md5.clone());
                        file.size = *new_size;
                    }
                }
                Ok(None)
            }
            SimOp::LocalRename {
                client_id,
                file_id,
                new_name,
            } => {
                let client = self
                    .clients
                    .get_mut(client_id)
                    .ok_or_else(|| GDriveError::UnknownClient(client_id.clone()))?;
                if let Some(file) = client.local_files.get_mut(file_id) {
                    if !file.trashed {
                        file.name = new_name.clone();
                    }
                }
                Ok(None)
            }
            SimOp::LocalMove {
                client_id,
                file_id,
                new_parent,
                new_drive_id,
            } => {
                let client = self
                    .clients
                    .get_mut(client_id)
                    .ok_or_else(|| GDriveError::UnknownClient(client_id.clone()))?;
                if let Some(file) = client.local_files.get_mut(file_id) {
                    if !file.trashed {
                        file.parents = new_parent.clone().into_iter().collect();
                        file.drive_id = new_drive_id.clone();
                    }
                }
                Ok(None)
            }
            SimOp::LocalTrash { client_id, file_id } => {
                let client = self
                    .clients
                    .get_mut(client_id)
                    .ok_or_else(|| GDriveError::UnknownClient(client_id.clone()))?;
                let prev_synced_md5 = client.local_files.get(file_id).and_then(|f| {
                    let synced = client
                        .baseline
                        .get(file_id)
                        .is_some_and(|b| b.md5_checksum == f.md5_checksum);
                    if synced && !f.trashed {
                        f.md5_checksum.clone()
                    } else {
                        None
                    }
                });
                if let Some(old_md5) = prev_synced_md5 {
                    self.superseded_hashes.insert(old_md5);
                }
                if let Some(file) = client.local_files.get_mut(file_id) {
                    file.trashed = true;
                }
                Ok(None)
            }
            SimOp::RemoteUpsert { file } => {
                self.server.upsert_file(file.clone());
                Ok(None)
            }
            SimOp::RemoteRemove { file_id } => {
                self.server.remove_file(file_id);
                Ok(None)
            }
            SimOp::SyncClient {
                client_id,
                crash_after_actions,
            } => {
                let res = self.sync_client(client_id, *crash_after_actions)?;
                Ok(Some(res))
            }
        }
    }

    /// Runs one sync cycle for `client_id`, pulling Drive v3 `changes.list` pages, planning via
    /// [`plan_sync_v3`], and optionally crashing mid-execution after `crash_after_actions` actions
    /// BEFORE baseline/page-token commit.
    pub fn sync_client(
        &mut self,
        client_id: &str,
        crash_after_actions: Option<usize>,
    ) -> Result<SyncRoundResult, GDriveError> {
        // 1. Pull paginated changes into a working copy of the client's remote cache.
        //    We only persist `next_change_token` and `baseline` if the round finishes without crashing!
        let (mut working_cache, mut token, pages_fetched) = {
            let client = self
                .clients
                .get(client_id)
                .ok_or_else(|| GDriveError::UnknownClient(client_id.to_string()))?;
            let mut cache = client.remote_cache.clone();
            for sd in self.server.shared_drives.values() {
                cache.register_shared_drive(sd.clone());
            }
            let mut tok = client.next_change_token;
            let mut pages = 0usize;
            loop {
                let page = self.server.list_changes(tok, self.page_size);
                let summary = cache.apply_change_page(&page)?;
                pages += 1;
                if let Some(next_str) = &summary.page_token {
                    if let Ok(parsed) = next_str.parse::<usize>() {
                        tok = parsed;
                    }
                }
                if !summary.has_more_pages {
                    break;
                }
            }
            (cache, tok, pages)
        };

        // 2. Build three-way snapshot and plan actions.
        let snapshot = {
            let client = self
                .clients
                .get(client_id)
                .ok_or_else(|| GDriveError::UnknownClient(client_id.to_string()))?;
            SyncSnapshot {
                baseline: client.baseline.values().cloned().collect(),
                local: client.local_files.values().cloned().collect(),
                remote: working_cache.files.values().cloned().collect(),
                shared_drives: self.server.shared_drives.values().cloned().collect(),
                config: self.config.clone(),
            }
        };

        let plan = plan_sync_v3(&snapshot)?;
        let planned_actions = plan.actions.len();
        let mut executed_actions = 0usize;

        // 3. Execute actions one-by-one, respecting crash injection.
        for action in &plan.actions {
            if let Some(limit) = crash_after_actions {
                if executed_actions >= limit {
                    if let Some(client) = self.clients.get_mut(client_id) {
                        client.crashes_injected += 1;
                        client.sync_rounds += 1;
                    }
                    return Ok(SyncRoundResult {
                        client_id: client_id.to_string(),
                        planned_actions,
                        executed_actions,
                        crashed: true,
                        pages_fetched,
                    });
                }
            }

            self.execute_action(client_id, action, &mut working_cache)?;
            executed_actions += 1;
        }

        // 4. Re-pull any server changes we just pushed so `working_cache` and `token` reflect
        //    the latest committed server state, then atomically commit client baseline + token.
        loop {
            let page = self.server.list_changes(token, self.page_size);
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

        if let Some(client) = self.clients.get_mut(client_id) {
            // Reconcile baseline to match converged server items now mirrored locally.
            client.baseline = working_cache.files.clone();
            // Ensure trashed/removed items without conflicts stay synchronized in baseline.
            for (id, file) in &working_cache.files {
                if file.trashed {
                    if let Some(local) = client.local_files.get_mut(id) {
                        if local.trashed {
                            *local = file.clone();
                        }
                    }
                }
            }
            client.remote_cache = working_cache;
            client.next_change_token = token;
            client.sync_rounds += 1;
        }

        Ok(SyncRoundResult {
            client_id: client_id.to_string(),
            planned_actions,
            executed_actions,
            crashed: false,
            pages_fetched,
        })
    }

    fn execute_action(
        &mut self,
        client_id: &str,
        action: &SyncAction,
        working_cache: &mut DriveTree,
    ) -> Result<(), GDriveError> {
        match action {
            SyncAction::Upload { file_id, .. } | SyncAction::UpdateRemote { file_id, .. } => {
                let local_file = self
                    .clients
                    .get(client_id)
                    .and_then(|c| c.local_files.get(file_id))
                    .cloned();
                if let Some(file) = local_file {
                    self.server.upsert_file(file.clone());
                    working_cache.files.insert(file.id.clone(), file);
                }
            }
            SyncAction::Download { file_id, .. } | SyncAction::UpdateLocal { file_id, .. } => {
                let remote_file = working_cache.files.get(file_id).cloned();
                if let (Some(client), Some(file)) = (self.clients.get_mut(client_id), remote_file) {
                    client.local_files.insert(file.id.clone(), file);
                }
            }
            SyncAction::RenameLocal {
                file_id, to_name, ..
            } => {
                if let Some(client) = self.clients.get_mut(client_id) {
                    if let Some(local) = client.local_files.get_mut(file_id) {
                        local.name = to_name.clone();
                    }
                }
            }
            SyncAction::RenameRemote {
                file_id, to_name, ..
            } => {
                if let Some(mut remote) = self.server.files.get(file_id).cloned() {
                    remote.name = to_name.clone();
                    self.server.upsert_file(remote.clone());
                    working_cache.files.insert(remote.id.clone(), remote);
                }
            }
            SyncAction::MoveLocal {
                file_id,
                to_parent,
                to_drive,
                ..
            } => {
                if let Some(client) = self.clients.get_mut(client_id) {
                    if let Some(local) = client.local_files.get_mut(file_id) {
                        local.parents = to_parent.clone().into_iter().collect();
                        local.drive_id = to_drive.clone();
                    }
                }
            }
            SyncAction::MoveRemote {
                file_id,
                to_parent,
                to_drive,
                ..
            } => {
                if let Some(mut remote) = self.server.files.get(file_id).cloned() {
                    remote.parents = to_parent.clone().into_iter().collect();
                    remote.drive_id = to_drive.clone();
                    self.server.upsert_file(remote.clone());
                    working_cache.files.insert(remote.id.clone(), remote);
                }
            }
            SyncAction::TrashLocal { file_id, .. } => {
                if let Some(client) = self.clients.get_mut(client_id) {
                    if let Some(local) = client.local_files.get_mut(file_id) {
                        local.trashed = true;
                    }
                }
            }
            SyncAction::TrashRemote { file_id, .. } => {
                if let Some(mut remote) = self.server.files.get(file_id).cloned() {
                    remote.trashed = true;
                    self.server.upsert_file(remote.clone());
                    working_cache.files.insert(remote.id.clone(), remote);
                }
            }
            SyncAction::PreserveConflictCopy {
                file_id,
                conflict_copy_name,
                reason,
                ..
            } => {
                let local_snapshot = self
                    .clients
                    .get(client_id)
                    .and_then(|c| c.local_files.get(file_id))
                    .cloned();
                let remote_snapshot = working_cache.files.get(file_id).cloned();

                // Record competing content hashes as protected so our zero-data-loss
                // verifier asserts no active conflicting version ever vanishes silently.
                if let Some(ref l) = local_snapshot {
                    if !l.trashed {
                        if let Some(ref md5) = l.md5_checksum {
                            self.protected_hashes.insert(md5.clone());
                        }
                    }
                }
                if matches!(
                    reason,
                    ConflictReason::EditEdit | ConflictReason::LocalTrashedVsRemoteEdit
                ) {
                    if let Some(ref r) = remote_snapshot {
                        if !r.trashed {
                            if let Some(ref md5) = r.md5_checksum {
                                self.protected_hashes.insert(md5.clone());
                            }
                        }
                    }
                }

                // Preserve the local version as a deterministic conflict copy file (idempotent across crashes).
                if let Some(mut copy) = local_snapshot {
                    let hash_tag = copy
                        .md5_checksum
                        .clone()
                        .unwrap_or_else(|| "meta".to_string());
                    let conflict_id = format!("conflict_{client_id}_{file_id}_{hash_tag}");
                    copy.id = conflict_id.clone();
                    copy.name = conflict_copy_name.clone();
                    copy.trashed = false;

                    if let Some(client) = self.clients.get_mut(client_id) {
                        client
                            .conflict_copies
                            .insert(conflict_id.clone(), copy.clone());
                        client.local_files.insert(conflict_id.clone(), copy.clone());
                        // For RemoteTrashedVsLocalEdit, once the local edit is safely saved into
                        // the conflict copy, mark the original trashed fileId trashed locally so
                        // the client converges cleanly with the server while keeping the edit alive.
                        if *reason == ConflictReason::RemoteTrashedVsLocalEdit {
                            if let Some(orig) = client.local_files.get_mut(file_id) {
                                orig.trashed = true;
                            }
                        }
                    }

                    // Upload conflict copy to server if not already present (idempotent).
                    if !self.server.files.contains_key(&conflict_id) {
                        self.server.upsert_file(copy.clone());
                        working_cache.files.insert(conflict_id, copy);
                    }
                }
            }
            SyncAction::ResolveShortcut { file_id, .. } => {
                if let (Some(client), Some(remote)) = (
                    self.clients.get_mut(client_id),
                    working_cache.files.get(file_id).cloned(),
                ) {
                    client.local_files.insert(remote.id.clone(), remote);
                }
            }
            SyncAction::AuditReadOnly { .. } => {
                // Read-only audit action is non-mutating on remote state.
            }
        }
        Ok(())
    }

    /// Runs clean recovery rounds across all clients until every client converges with zero
    /// pending actions, verifying bijective path uniqueness and zero silent data loss.
    pub fn run_to_convergence(
        &mut self,
        max_rounds: usize,
    ) -> Result<ConvergenceReport, GDriveError> {
        let client_ids: Vec<String> = self.clients.keys().cloned().collect();
        let mut rounds = 0usize;
        let mut converged = false;

        for r in 1..=max_rounds {
            rounds = r;
            let mut total_actions = 0usize;
            for cid in &client_ids {
                let res = self.sync_client(cid, None)?;
                total_actions += res.planned_actions;
            }
            if total_actions == 0 && self.clients_match_server() {
                converged = true;
                break;
            }
        }

        if !converged {
            return Err(GDriveError::ConvergenceFailed { rounds });
        }

        let mut all_paths_unique = true;
        let mut client_materialized_paths: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut surviving_hashes: BTreeSet<String> = BTreeSet::new();

        for (cid, client) in &self.clients {
            let tree = DriveTree::from_files(
                &client.local_files.values().cloned().collect::<Vec<_>>(),
                &self
                    .server
                    .shared_drives
                    .values()
                    .cloned()
                    .collect::<Vec<_>>(),
            );
            let mat: MaterializedTree = tree.materialize(&self.config.tree_config)?;
            if !mat.is_bijective() {
                all_paths_unique = false;
            }
            client_materialized_paths.insert(cid.clone(), mat.sorted_paths());

            for file in client.local_files.values() {
                if !file.trashed {
                    if let Some(md5) = &file.md5_checksum {
                        surviving_hashes.insert(md5.clone());
                    }
                }
            }
            for file in client.conflict_copies.values() {
                if let Some(md5) = &file.md5_checksum {
                    surviving_hashes.insert(md5.clone());
                }
            }
        }

        let missing_protected_hashes: Vec<String> = self
            .protected_hashes
            .iter()
            .filter(|h| !surviving_hashes.contains(*h) && !self.superseded_hashes.contains(*h))
            .cloned()
            .collect();
        let zero_silent_data_loss = missing_protected_hashes.is_empty();

        let total_crashes_recovered: usize =
            self.clients.values().map(|c| c.crashes_injected).sum();
        let active_file_count = self.server.files.values().filter(|f| !f.trashed).count();
        let conflict_copy_count = self
            .server
            .files
            .keys()
            .filter(|k| k.starts_with("conflict_"))
            .count();

        Ok(ConvergenceReport {
            converged,
            rounds_to_converge: rounds,
            all_paths_unique,
            zero_silent_data_loss,
            missing_protected_hashes,
            total_crashes_recovered,
            active_file_count,
            conflict_copy_count,
            client_materialized_paths,
        })
    }

    fn clients_match_server(&self) -> bool {
        let active_server: BTreeMap<&str, &DriveFile> = self
            .server
            .files
            .iter()
            .filter(|(_, f)| !f.trashed)
            .map(|(k, v)| (k.as_str(), v))
            .collect();

        for client in self.clients.values() {
            let active_local: BTreeMap<&str, &DriveFile> = client
                .local_files
                .iter()
                .filter(|(_, f)| !f.trashed)
                .map(|(k, v)| (k.as_str(), v))
                .collect();
            if active_local != active_server {
                return false;
            }
        }
        true
    }
}
