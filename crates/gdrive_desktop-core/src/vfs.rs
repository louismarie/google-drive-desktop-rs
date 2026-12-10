use crate::cas::{CasGcReport, CasKey, CasStats, CasStore};
use crate::error::GDriveError;
use crate::http_drive::{
    is_permission_denied_error, DriveHttpClient, FileMetadataPatch, UploadInitRequest,
};
use crate::model::{
    effective_capabilities, DriveFile, DriveLabelInfo, FileCapabilities, FileResidency,
    MIME_FOLDER, MIME_OCTET_STREAM, MIME_SHORTCUT,
};
use crate::tree::{CrossDriveShortcutResolution, DriveTree, MaterializedTree, TreeConfig};
use crate::workspace::WorkspaceKind;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

/// Canonical POSIX inode number for the VFS mount root `/`.
pub const ROOT_INODE: u64 = 1;

/// Maximum nested shortcut-folder hops permitted during path resolution before returning `ELOOP`.
const MAX_SHORTCUT_HOPS: usize = 32;

/// Deterministic POSIX errno codes returned by [`DriveVfs`].
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum VfsErrno {
    Enoent,
    Eacces,
    Eexist,
    Enotdir,
    Eisdir,
    Enotempty,
    Einval,
    Erofs,
    Eio,
    Eloop,
    Enosys,
}

impl VfsErrno {
    /// Standard Linux/POSIX numeric errno value.
    pub const fn code(self) -> i32 {
        match self {
            Self::Enoent => 2,
            Self::Eio => 5,
            Self::Eacces => 13,
            Self::Eexist => 17,
            Self::Enotdir => 20,
            Self::Eisdir => 21,
            Self::Einval => 22,
            Self::Erofs => 30,
            Self::Enosys => 38,
            Self::Enotempty => 39,
            Self::Eloop => 40,
        }
    }
}

/// Typed POSIX error returned by [`DriveVfs`] operations.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[error("{errno:?} (errno={}): {message}", errno.code())]
pub struct VfsError {
    pub errno: VfsErrno,
    pub message: String,
}

impl VfsError {
    pub fn new(errno: VfsErrno, message: impl Into<String>) -> Self {
        Self {
            errno,
            message: message.into(),
        }
    }
}

impl From<GDriveError> for VfsError {
    fn from(err: GDriveError) -> Self {
        if is_permission_denied_error(&err) {
            return Self::new(VfsErrno::Eacces, err.to_string());
        }
        match err {
            GDriveError::NotFound(msg) => Self::new(VfsErrno::Enoent, msg),
            GDriveError::InvalidConfig(msg) | GDriveError::InvalidFileId(msg) => {
                Self::new(VfsErrno::Einval, msg)
            }
            other => Self::new(VfsErrno::Eio, other.to_string()),
        }
    }
}

/// POSIX node kind projected by [`DriveVfs`].
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum VfsNodeKind {
    Directory,
    RegularFile,
    WorkspaceStub,
    Shortcut,
}

/// Controls how [`DriveVfs::read`] hydrates uncached remote files over HTTP.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum VfsHydrationMode {
    /// Download full blob on first miss into [`CasStore`] (deduplicated; subsequent reads hit CAS).
    #[default]
    FullToCas,
    /// Fetch exact requested `[offset, offset+size)` via HTTP `Range: bytes=start-end` without
    /// downloading the full object.
    RangeHttp,
}

/// Configuration for [`DriveVfs`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VfsConfig {
    #[serde(default)]
    pub tree_config: TreeConfig,
    #[serde(default)]
    pub hydration_mode: VfsHydrationMode,
}

impl Default for VfsConfig {
    fn default() -> Self {
        Self {
            tree_config: TreeConfig::default(),
            hydration_mode: VfsHydrationMode::FullToCas,
        }
    }
}

/// POSIX `open(2)` access flags for [`DriveVfs::open`].
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct VfsOpenFlags {
    pub read: bool,
    pub write: bool,
    pub append: bool,
    pub truncate: bool,
}

impl VfsOpenFlags {
    pub const fn read_only() -> Self {
        Self {
            read: true,
            write: false,
            append: false,
            truncate: false,
        }
    }

    pub const fn read_write() -> Self {
        Self {
            read: true,
            write: true,
            append: false,
            truncate: false,
        }
    }

    pub const fn write_truncate() -> Self {
        Self {
            read: false,
            write: true,
            append: false,
            truncate: true,
        }
    }

    pub const fn append_only() -> Self {
        Self {
            read: false,
            write: true,
            append: true,
            truncate: false,
        }
    }

    pub const fn wants_write(self) -> bool {
        self.write || self.append || self.truncate
    }
}

/// POSIX inode attributes returned by `getattr`, `lookup`, `create`, `mkdir`, and `rename`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VfsAttr {
    pub ino: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_id: Option<String>,
    pub name: String,
    pub local_path: String,
    pub kind: VfsNodeKind,
    pub size: u64,
    pub mode: u32,
    pub nlink: u32,
    pub readable: bool,
    pub writable: bool,
    pub residency: FileResidency,
    pub locally_dirty: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drive_id: Option<String>,
    pub mime_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub md5_checksum: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256_checksum: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<u64>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub app_properties: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub properties: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label_info: Option<DriveLabelInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shortcut_target_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shortcut_target_drive_id: Option<String>,
    #[serde(default)]
    pub shortcut_is_cross_drive: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shortcut_target_capabilities: Option<FileCapabilities>,
}

/// Single deterministic entry returned by [`DriveVfs::readdir`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VfsDirEntry {
    pub ino: u64,
    pub name: String,
    pub kind: VfsNodeKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_name: Option<String>,
}

/// Result returned by [`DriveVfs::flush`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VfsFlushReport {
    pub ino: u64,
    pub file_id: String,
    pub flushed: bool,
    pub uploaded_to_remote: bool,
    pub bytes_flushed: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cas_key: Option<CasKey>,
    #[serde(default)]
    pub deduplicated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_version: Option<u64>,
}

/// Runtime telemetry counters for [`DriveVfs`].
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct VfsStats {
    pub total_inodes: usize,
    pub open_handles: usize,
    pub http_hydrations: u64,
    pub range_http_reads: u64,
    pub cas_cache_hits: u64,
    pub remote_flushes: u64,
    pub eacces_denials: u64,
}

#[derive(Debug, Clone)]
enum VfsNode {
    VirtualRoot,
    VirtualSharedDrivesRoot,
    VirtualDriveRoot {
        drive_id: Option<String>,
        name: String,
        local_path: String,
    },
    DriveEntry {
        file_id: String,
    },
}

#[derive(Debug, Clone)]
struct VfsFileHandle {
    ino: u64,
    flags: VfsOpenFlags,
}

/// Pure-Rust POSIX Virtual Filesystem projection engine directly over Google Drive's
/// ID-addressed graph (`DriveTree`), backed by a content-addressed deduplicated stream cache
/// ([`CasStore`]) and optional live Drive v3 HTTP client ([`DriveHttpClient`]).
pub struct DriveVfs {
    tree: DriveTree,
    materialized: MaterializedTree,
    config: VfsConfig,
    cas: CasStore,
    http: Option<DriveHttpClient>,
    next_ino: u64,
    next_fh: u64,
    next_local_id_seq: u64,
    logical_clock_ns: i64,
    ino_to_node: BTreeMap<u64, VfsNode>,
    file_id_to_ino: BTreeMap<String, u64>,
    virtual_key_to_ino: BTreeMap<String, u64>,
    children_by_ino: BTreeMap<u64, BTreeMap<String, u64>>,
    parent_of_ino: BTreeMap<u64, u64>,
    open_handles: BTreeMap<u64, VfsFileHandle>,
    staged_new_files: BTreeSet<String>,
    http_hydrations: u64,
    range_http_reads: u64,
    cas_cache_hits: u64,
    remote_flushes: u64,
    eacces_denials: u64,
}

impl DriveVfs {
    /// Mounts a deterministic POSIX VFS projection over an offline `DriveTree` and [`CasStore`].
    pub fn new(tree: DriveTree, config: VfsConfig, cas: CasStore) -> Result<Self, VfsError> {
        let mut vfs = Self {
            tree,
            materialized: MaterializedTree::default(),
            config,
            cas,
            http: None,
            next_ino: ROOT_INODE + 1,
            next_fh: 1,
            next_local_id_seq: 1,
            logical_clock_ns: 1_700_000_000_000_000_000,
            ino_to_node: BTreeMap::new(),
            file_id_to_ino: BTreeMap::new(),
            virtual_key_to_ino: BTreeMap::new(),
            children_by_ino: BTreeMap::new(),
            parent_of_ino: BTreeMap::new(),
            open_handles: BTreeMap::new(),
            staged_new_files: BTreeSet::new(),
            http_hydrations: 0,
            range_http_reads: 0,
            cas_cache_hits: 0,
            remote_flushes: 0,
            eacces_denials: 0,
        };
        vfs.rebuild_projection()?;
        Ok(vfs)
    }

    /// Mounts a POSIX VFS projection wired to a live [`DriveHttpClient`] for on-demand
    /// Stream Files hydration, range reads, metadata patches, and writeback flushes.
    pub fn with_http(
        tree: DriveTree,
        config: VfsConfig,
        cas: CasStore,
        http: DriveHttpClient,
    ) -> Result<Self, VfsError> {
        let mut vfs = Self::new(tree, config, cas)?;
        vfs.http = Some(http);
        Ok(vfs)
    }

    /// Bootstraps a live POSIX VFS directly by enumerating Shared Drives and files from Drive v3.
    pub fn mount_live(
        http: DriveHttpClient,
        config: VfsConfig,
        cas: CasStore,
    ) -> Result<Self, VfsError> {
        let shared_drives = http.list_shared_drives()?;
        let files = http.list_all_files(None)?;
        let tree = DriveTree::from_files(&files, &shared_drives);
        Self::with_http(tree, config, cas, http)
    }

    /// Refreshes the ID-addressed graph from the attached Drive v3 HTTP endpoint while preserving
    /// stable inode assignments and any uncommitted local dirty staging buffers.
    pub fn refresh_from_remote(&mut self) -> Result<(), VfsError> {
        let Some(ref http) = self.http else {
            return Err(VfsError::new(
                VfsErrno::Enosys,
                "cannot refresh offline VFS without HTTP client",
            ));
        };
        let shared_drives = http.list_shared_drives()?;
        let files = http.list_all_files(None)?;
        let mut next_tree = DriveTree::from_files(&files, &shared_drives);
        // Preserve locally staged-but-unflushed files and dirty file size overrides.
        for staged_id in &self.staged_new_files {
            if let Some(staged_file) = self.tree.files.get(staged_id) {
                next_tree
                    .files
                    .insert(staged_id.clone(), staged_file.clone());
            }
        }
        for (fid, f) in next_tree.files.iter_mut() {
            if let Some(dirty) = self.cas.dirty_bytes(fid) {
                f.size = dirty.len() as u64;
            }
        }
        self.tree = next_tree;
        self.rebuild_projection()
    }

    /// Returns a reference to the underlying ID-addressed [`DriveTree`].
    pub fn tree(&self) -> &DriveTree {
        &self.tree
    }

    /// Returns a reference to the current bijective [`MaterializedTree`].
    pub fn materialized(&self) -> &MaterializedTree {
        &self.materialized
    }

    /// Returns a reference to the backing content-addressed [`CasStore`].
    pub fn cas(&self) -> &CasStore {
        &self.cas
    }

    /// Returns a mutable reference to the backing [`CasStore`].
    pub fn cas_mut(&mut self) -> &mut CasStore {
        &mut self.cas
    }

    /// Returns aggregate [`CasStats`].
    pub fn cas_stats(&self) -> CasStats {
        self.cas.stats()
    }

    /// Returns runtime VFS statistics.
    pub fn stats(&self) -> VfsStats {
        VfsStats {
            total_inodes: self.ino_to_node.len(),
            open_handles: self.open_handles.len(),
            http_hydrations: self.http_hydrations,
            range_http_reads: self.range_http_reads,
            cas_cache_hits: self.cas_cache_hits,
            remote_flushes: self.remote_flushes,
            eacces_denials: self.eacces_denials,
        }
    }

    /// Resolves a POSIX path (e.g. `"/My Drive/Report (f2).pdf"` or `"Docs/Spec.gdoc"`) to its inode.
    pub fn resolve_path(&self, path: &str) -> Result<u64, VfsError> {
        let trimmed = path.trim();
        if trimmed.is_empty() || trimmed == "/" {
            return Ok(ROOT_INODE);
        }
        let mut cur = ROOT_INODE;
        let mut hops = 0usize;
        for segment in trimmed.split('/') {
            if segment.is_empty() || segment == "." {
                continue;
            }
            if segment == ".." {
                cur = self.parent_of_ino.get(&cur).copied().unwrap_or(ROOT_INODE);
                continue;
            }
            let attr = self.lookup_with_hops(cur, segment, &mut hops)?;
            cur = attr.ino;
        }
        Ok(cur)
    }

    /// POSIX `lookup(parent_ino, name)` preserving exact bijective sibling disambiguation
    /// (`Report.pdf` / `Report (f2).pdf`) and cross-drive folder shortcut traversal.
    pub fn lookup(&self, parent_ino: u64, name: &str) -> Result<VfsAttr, VfsError> {
        let mut hops = 0usize;
        self.lookup_with_hops(parent_ino, name, &mut hops)
    }

    fn lookup_with_hops(
        &self,
        parent_ino: u64,
        name: &str,
        hops: &mut usize,
    ) -> Result<VfsAttr, VfsError> {
        if name.is_empty() || name.contains('/') || name.contains('\0') {
            return Err(VfsError::new(
                VfsErrno::Einval,
                format!("invalid lookup segment: {name:?}"),
            ));
        }
        if name == "." {
            return self.getattr(parent_ino);
        }
        if name == ".." {
            let parent = self
                .parent_of_ino
                .get(&parent_ino)
                .copied()
                .unwrap_or(ROOT_INODE);
            return self.getattr(parent);
        }

        let effective_dir = self.resolve_dir_ino(parent_ino, hops)?;
        let child_ino = self
            .children_by_ino
            .get(&effective_dir)
            .and_then(|children| children.get(name))
            .copied()
            .ok_or_else(|| {
                VfsError::new(
                    VfsErrno::Enoent,
                    format!("no entry {name:?} under inode {parent_ino}"),
                )
            })?;
        self.getattr(child_ino)
    }

    /// POSIX `getattr(ino)` returning full deterministic attributes, permissions, residency,
    /// custom `appProperties`/`properties`, labels, and cross-drive shortcut resolution metadata.
    pub fn getattr(&self, ino: u64) -> Result<VfsAttr, VfsError> {
        let node = self
            .ino_to_node
            .get(&ino)
            .ok_or_else(|| VfsError::new(VfsErrno::Enoent, format!("unknown inode {ino}")))?;

        match node {
            VfsNode::VirtualRoot => Ok(VfsAttr {
                ino,
                file_id: None,
                name: "/".to_string(),
                local_path: "/".to_string(),
                kind: VfsNodeKind::Directory,
                size: 0,
                mode: 0o555,
                nlink: 2,
                readable: true,
                writable: false,
                residency: FileResidency::Cached,
                locally_dirty: false,
                drive_id: None,
                mime_type: MIME_FOLDER.to_string(),
                md5_checksum: None,
                sha256_checksum: None,
                version: None,
                app_properties: BTreeMap::new(),
                properties: BTreeMap::new(),
                label_info: None,
                shortcut_target_id: None,
                shortcut_target_drive_id: None,
                shortcut_is_cross_drive: false,
                shortcut_target_capabilities: None,
            }),
            VfsNode::VirtualSharedDrivesRoot => Ok(VfsAttr {
                ino,
                file_id: None,
                name: "Shared Drives".to_string(),
                local_path: "Shared Drives".to_string(),
                kind: VfsNodeKind::Directory,
                size: 0,
                mode: 0o555,
                nlink: 2,
                readable: true,
                writable: false,
                residency: FileResidency::Cached,
                locally_dirty: false,
                drive_id: None,
                mime_type: MIME_FOLDER.to_string(),
                md5_checksum: None,
                sha256_checksum: None,
                version: None,
                app_properties: BTreeMap::new(),
                properties: BTreeMap::new(),
                label_info: None,
                shortcut_target_id: None,
                shortcut_target_drive_id: None,
                shortcut_is_cross_drive: false,
                shortcut_target_capabilities: None,
            }),
            VfsNode::VirtualDriveRoot {
                drive_id,
                name,
                local_path,
            } => {
                let writable = match drive_id {
                    None => true,
                    Some(did) => self
                        .tree
                        .shared_drives
                        .get(did)
                        .map(|sd| sd.effective_capabilities().can_add_children)
                        .unwrap_or(true),
                };
                Ok(VfsAttr {
                    ino,
                    file_id: None,
                    name: name.clone(),
                    local_path: local_path.clone(),
                    kind: VfsNodeKind::Directory,
                    size: 0,
                    mode: if writable { 0o755 } else { 0o555 },
                    nlink: 2,
                    readable: true,
                    writable,
                    residency: FileResidency::Cached,
                    locally_dirty: false,
                    drive_id: drive_id.clone(),
                    mime_type: MIME_FOLDER.to_string(),
                    md5_checksum: None,
                    sha256_checksum: None,
                    version: None,
                    app_properties: BTreeMap::new(),
                    properties: BTreeMap::new(),
                    label_info: None,
                    shortcut_target_id: None,
                    shortcut_target_drive_id: None,
                    shortcut_is_cross_drive: false,
                    shortcut_target_capabilities: None,
                })
            }
            VfsNode::DriveEntry { file_id } => {
                let file = self.tree.files.get(file_id).ok_or_else(|| {
                    VfsError::new(VfsErrno::Enoent, format!("missing fileId {file_id}"))
                })?;
                let mat = self.materialized.entries.get(file_id).ok_or_else(|| {
                    VfsError::new(VfsErrno::Enoent, format!("unmaterialized fileId {file_id}"))
                })?;

                let caps = effective_capabilities(file, &self.tree.shared_drives);
                let is_workspace_stub = WorkspaceKind::from_mime(&file.mime_type).is_some()
                    && mat
                        .workspace
                        .as_ref()
                        .and_then(|w| w.stub_json.as_ref())
                        .is_some();

                let kind = if file.is_folder() {
                    VfsNodeKind::Directory
                } else if file.is_shortcut() {
                    VfsNodeKind::Shortcut
                } else if is_workspace_stub {
                    VfsNodeKind::WorkspaceStub
                } else {
                    VfsNodeKind::RegularFile
                };

                let (
                    shortcut_target_id,
                    shortcut_target_drive_id,
                    shortcut_is_cross_drive,
                    shortcut_target_capabilities,
                ) = if file.is_shortcut() {
                    match self
                        .tree
                        .resolve_cross_drive_shortcut(file_id, &self.materialized)
                    {
                        CrossDriveShortcutResolution::Resolved(info) => (
                            Some(info.target_id),
                            info.target_drive_id,
                            info.is_cross_drive,
                            Some(info.target_capabilities),
                        ),
                        _ => (
                            file.shortcut_details.as_ref().map(|s| s.target_id.clone()),
                            None,
                            false,
                            None,
                        ),
                    }
                } else {
                    (None, None, false, None)
                };

                let writable = match kind {
                    VfsNodeKind::Directory => caps.can_add_children,
                    VfsNodeKind::WorkspaceStub => false,
                    VfsNodeKind::RegularFile => caps.can_edit,
                    VfsNodeKind::Shortcut => shortcut_target_capabilities
                        .map(|tc| tc.can_edit)
                        .unwrap_or(false),
                };

                let mode = match kind {
                    VfsNodeKind::Directory => {
                        if writable {
                            0o755
                        } else {
                            0o555
                        }
                    }
                    VfsNodeKind::WorkspaceStub => 0o444,
                    VfsNodeKind::RegularFile => {
                        if writable {
                            0o644
                        } else {
                            0o444
                        }
                    }
                    VfsNodeKind::Shortcut => {
                        if writable {
                            0o644
                        } else {
                            0o444
                        }
                    }
                };

                let dirty = self.cas.is_dirty(file_id);
                let residency = if kind == VfsNodeKind::Directory
                    || kind == VfsNodeKind::WorkspaceStub
                    || kind == VfsNodeKind::Shortcut
                {
                    FileResidency::Cached
                } else if let Some(binding) = self.cas.binding(file_id) {
                    if self.cas.is_resident(file_id) {
                        binding.residency
                    } else {
                        FileResidency::CloudStub
                    }
                } else {
                    FileResidency::CloudStub
                };

                let size = if let Some(buf) = self.cas.dirty_bytes(file_id) {
                    buf.len() as u64
                } else if let Some(stub_json) =
                    mat.workspace.as_ref().and_then(|w| w.stub_json.as_ref())
                {
                    stub_json.len() as u64
                } else {
                    file.size
                };

                Ok(VfsAttr {
                    ino,
                    file_id: Some(file_id.clone()),
                    name: mat.local_name.clone(),
                    local_path: mat.local_path.clone(),
                    kind,
                    size,
                    mode,
                    nlink: if kind == VfsNodeKind::Directory { 2 } else { 1 },
                    readable: true,
                    writable,
                    residency,
                    locally_dirty: dirty,
                    drive_id: file.drive_id.clone(),
                    mime_type: file.mime_type.clone(),
                    md5_checksum: file.md5_checksum.clone(),
                    sha256_checksum: file.sha256_checksum.clone(),
                    version: file.version,
                    app_properties: file.app_properties.clone(),
                    properties: file.properties.clone(),
                    label_info: file.label_info.clone(),
                    shortcut_target_id,
                    shortcut_target_drive_id,
                    shortcut_is_cross_drive,
                    shortcut_target_capabilities,
                })
            }
        }
    }

    /// POSIX `readdir(dir_ino)` returning deterministic sorted child entries (including
    /// disambiguated sibling filenames and transparent cross-drive folder shortcut listing).
    pub fn readdir(&self, dir_ino: u64) -> Result<Vec<VfsDirEntry>, VfsError> {
        let mut hops = 0usize;
        let effective_dir = self.resolve_dir_ino(dir_ino, &mut hops)?;
        let mut entries = Vec::new();
        if let Some(children) = self.children_by_ino.get(&effective_dir) {
            for (name, &child_ino) in children {
                let attr = self.getattr(child_ino)?;
                let remote_name = attr
                    .file_id
                    .as_deref()
                    .and_then(|fid| self.tree.files.get(fid))
                    .map(|f| f.name.clone());
                entries.push(VfsDirEntry {
                    ino: child_ino,
                    name: name.clone(),
                    kind: attr.kind,
                    file_id: attr.file_id,
                    remote_name,
                });
            }
        }
        Ok(entries)
    }

    /// POSIX `open(ino, flags)` enforcing `EISDIR`, `ELOOP`, `ENOENT`, Workspace stub immutability,
    /// and Shared Drive / cross-drive shortcut `canEdit` capability checks (`EACCES`).
    pub fn open(&mut self, ino: u64, flags: VfsOpenFlags) -> Result<u64, VfsError> {
        let target_ino = self.resolve_file_target_ino(ino)?;
        let attr = self.getattr(target_ino)?;
        if attr.kind == VfsNodeKind::Directory {
            return Err(VfsError::new(
                VfsErrno::Eisdir,
                format!("cannot open directory inode {target_ino} as file"),
            ));
        }

        if flags.wants_write() {
            if attr.kind == VfsNodeKind::WorkspaceStub {
                self.eacces_denials += 1;
                return Err(VfsError::new(
                    VfsErrno::Eacces,
                    format!(
                        "Workspace stub {} is immutable and cannot be opened for writing",
                        attr.local_path
                    ),
                ));
            }
            if !attr.writable {
                self.eacces_denials += 1;
                return Err(VfsError::new(
                    VfsErrno::Eacces,
                    format!(
                        "permission denied (canEdit=false) opening {} for write",
                        attr.local_path
                    ),
                ));
            }
            if flags.truncate {
                self.truncate(target_ino, 0)?;
            }
        }

        let fh = self.next_fh;
        self.next_fh = self.next_fh.saturating_add(1);
        self.open_handles.insert(
            fh,
            VfsFileHandle {
                ino: target_ino,
                flags,
            },
        );
        Ok(fh)
    }

    /// Releases an open file handle obtained from [`DriveVfs::open`].
    pub fn release(&mut self, fh: u64) -> Result<(), VfsError> {
        self.open_handles
            .remove(&fh)
            .map(|_| ())
            .ok_or_else(|| VfsError::new(VfsErrno::Einval, format!("invalid file handle {fh}")))
    }

    /// Reads `[offset, offset + size)` through an open file handle.
    pub fn read_fh(&mut self, fh: u64, offset: u64, size: usize) -> Result<Vec<u8>, VfsError> {
        let handle =
            self.open_handles.get(&fh).cloned().ok_or_else(|| {
                VfsError::new(VfsErrno::Einval, format!("invalid file handle {fh}"))
            })?;
        if !handle.flags.read {
            self.eacces_denials += 1;
            return Err(VfsError::new(
                VfsErrno::Eacces,
                format!("file handle {fh} was not opened for reading"),
            ));
        }
        self.read(handle.ino, offset, size)
    }

    /// Writes `data` at `offset` through an open file handle.
    pub fn write_fh(&mut self, fh: u64, offset: u64, data: &[u8]) -> Result<usize, VfsError> {
        let handle =
            self.open_handles.get(&fh).cloned().ok_or_else(|| {
                VfsError::new(VfsErrno::Einval, format!("invalid file handle {fh}"))
            })?;
        if !handle.flags.wants_write() {
            self.eacces_denials += 1;
            return Err(VfsError::new(
                VfsErrno::Eacces,
                format!("file handle {fh} was not opened for writing"),
            ));
        }
        let effective_offset = if handle.flags.append {
            self.getattr(handle.ino)?.size
        } else {
            offset
        };
        self.write(handle.ino, effective_offset, data)
    }

    /// POSIX `read(ino, offset, size)` with transparent on-demand Stream Files HTTP hydration,
    /// HTTP `Range` partial reads, CAS deduplication, COW dirty buffer reads, Workspace stub reads,
    /// and cross-drive shortcut following.
    pub fn read(&mut self, ino: u64, offset: u64, size: usize) -> Result<Vec<u8>, VfsError> {
        let target_ino = self.resolve_file_target_ino(ino)?;
        let attr = self.getattr(target_ino)?;
        if attr.kind == VfsNodeKind::Directory {
            return Err(VfsError::new(
                VfsErrno::Eisdir,
                format!("cannot read directory inode {target_ino}"),
            ));
        }
        let file_id = attr.file_id.clone().ok_or_else(|| {
            VfsError::new(
                VfsErrno::Eio,
                format!("missing fileId for inode {target_ino}"),
            )
        })?;

        if size == 0 {
            return Ok(Vec::new());
        }

        // Workspace stubs serve deterministic JSON directly without binary hydration.
        if attr.kind == VfsNodeKind::WorkspaceStub {
            let stub_bytes = self
                .materialized
                .entries
                .get(&file_id)
                .and_then(|e| e.workspace.as_ref())
                .and_then(|w| w.stub_json.as_ref())
                .map(|s| s.as_bytes())
                .unwrap_or(&[]);
            let start = usize::try_from(offset)
                .unwrap_or(stub_bytes.len())
                .min(stub_bytes.len());
            let end = start.saturating_add(size).min(stub_bytes.len());
            return Ok(stub_bytes.get(start..end).unwrap_or(&[]).to_vec());
        }

        let now = self.tick_ns();

        // 1. Dirty COW buffer or resident CAS hit -> zero HTTP!
        if self.cas.is_resident(&file_id) {
            self.cas_cache_hits += 1;
            return Ok(self
                .cas
                .read_range(&file_id, offset, size, now)?
                .unwrap_or_default());
        }

        // 2. Dehydrated CloudStub -> transparent on-demand Stream Files HTTP hydration!
        let http = self.http.as_ref().ok_or_else(|| {
            VfsError::new(
                VfsErrno::Eio,
                format!("fileId {file_id} is dehydrated CloudStub and no HTTP client is attached"),
            )
        })?;

        match self.config.hydration_mode {
            VfsHydrationMode::RangeHttp => {
                let bytes = http.download_range_bytes(&file_id, offset, size)?;
                self.range_http_reads += 1;
                Ok(bytes)
            }
            VfsHydrationMode::FullToCas => {
                let file_meta = self.tree.files.get(&file_id).cloned();
                let exp_md5 = file_meta
                    .as_ref()
                    .and_then(|f| f.md5_checksum.as_deref())
                    .filter(|s| !s.is_empty());
                let exp_sha = file_meta
                    .as_ref()
                    .and_then(|f| f.sha256_checksum.as_deref())
                    .filter(|s| !s.is_empty());
                let (full_bytes, actual_md5, actual_sha) =
                    http.download_bytes(&file_id, exp_md5, exp_sha)?;
                self.http_hydrations += 1;

                self.cas
                    .put_and_attach(&file_id, &full_bytes, FileResidency::Cached, now)?;
                if let Some(f) = self.tree.files.get_mut(&file_id) {
                    f.size = full_bytes.len() as u64;
                    f.md5_checksum = Some(actual_md5);
                    f.sha256_checksum = Some(actual_sha);
                }

                let start = usize::try_from(offset)
                    .unwrap_or(full_bytes.len())
                    .min(full_bytes.len());
                let end = start.saturating_add(size).min(full_bytes.len());
                Ok(full_bytes.get(start..end).unwrap_or(&[]).to_vec())
            }
        }
    }

    /// POSIX `create(parent_ino, name)` staging a new writable file in dirty COW storage.
    pub fn create(
        &mut self,
        parent_ino: u64,
        name: &str,
        mime_type: Option<&str>,
    ) -> Result<VfsAttr, VfsError> {
        validate_posix_name(name)?;
        let mut hops = 0usize;
        let effective_parent = self.resolve_dir_ino(parent_ino, &mut hops)?;

        let (parent_drive_id, parent_file_id) =
            self.writable_parent_scope(effective_parent, "create")?;

        if self
            .children_by_ino
            .get(&effective_parent)
            .is_some_and(|m| m.contains_key(name))
        {
            return Err(VfsError::new(
                VfsErrno::Eexist,
                format!("entry {name:?} already exists in inode {effective_parent}"),
            ));
        }

        let staged_id = format!("__vfs_local_{:06}", self.next_local_id_seq);
        self.next_local_id_seq = self.next_local_id_seq.saturating_add(1);

        let mut file = DriveFile::regular(&staged_id, name, crate::checksum::md5_hex(&[]));
        if let Some(mt) = mime_type {
            file.mime_type = mt.to_string();
        }
        file.drive_id = parent_drive_id;
        if let Some(pid) = parent_file_id {
            file.parents = vec![pid];
        }
        file.size = 0;

        let now = self.tick_ns();
        self.tree.files.insert(staged_id.clone(), file);
        self.staged_new_files.insert(staged_id.clone());
        self.cas
            .stage_new_dirty(&staged_id, Vec::new(), FileResidency::Cached, now)?;
        self.rebuild_projection()?;

        let ino = self
            .file_id_to_ino
            .get(&staged_id)
            .copied()
            .ok_or_else(|| {
                VfsError::new(VfsErrno::Eio, "newly created file missing from inode map")
            })?;
        self.getattr(ino)
    }

    /// POSIX `write(ino, offset, data)` into private copy-on-write dirty staging.
    ///
    /// Enforces `EACCES` on read-only Shared Drive files (`canEdit=false`), cross-drive shortcuts
    /// pointing to read-only targets, and immutable Workspace stubs.
    pub fn write(&mut self, ino: u64, offset: u64, data: &[u8]) -> Result<usize, VfsError> {
        let target_ino = self.resolve_file_target_ino(ino)?;
        let attr = self.getattr(target_ino)?;
        if attr.kind == VfsNodeKind::Directory {
            return Err(VfsError::new(
                VfsErrno::Eisdir,
                format!("cannot write to directory inode {target_ino}"),
            ));
        }
        if attr.kind == VfsNodeKind::WorkspaceStub {
            self.eacces_denials += 1;
            return Err(VfsError::new(
                VfsErrno::Eacces,
                format!("Workspace stub {} is immutable", attr.local_path),
            ));
        }
        if !attr.writable {
            self.eacces_denials += 1;
            return Err(VfsError::new(
                VfsErrno::Eacces,
                format!(
                    "permission denied (canEdit=false) writing to {}",
                    attr.local_path
                ),
            ));
        }
        let file_id = attr.file_id.ok_or_else(|| {
            VfsError::new(
                VfsErrno::Eio,
                format!("missing fileId for inode {target_ino}"),
            )
        })?;

        // Ensure existing remote bytes are hydrated before partial/offset write so untouched
        // regions are preserved cleanly in COW staging.
        if !self.cas.is_resident(&file_id) && (offset > 0 || (data.len() as u64) < attr.size) {
            if let Some(ref http) = self.http {
                let (full_bytes, _, _) = http.download_bytes(&file_id, None, None)?;
                self.http_hydrations += 1;
                let now_h = self.tick_ns();
                self.cas
                    .put_and_attach(&file_id, &full_bytes, FileResidency::Cached, now_h)?;
            }
        }

        let now = self.tick_ns();
        let written = self.cas.write_cow_at(&file_id, offset, data, now)?;
        if let Some(buf) = self.cas.dirty_bytes(&file_id) {
            if let Some(f) = self.tree.files.get_mut(&file_id) {
                f.size = buf.len() as u64;
            }
        }
        Ok(written)
    }

    /// POSIX `truncate(ino, new_size)` in copy-on-write dirty staging.
    pub fn truncate(&mut self, ino: u64, new_size: u64) -> Result<(), VfsError> {
        let target_ino = self.resolve_file_target_ino(ino)?;
        let attr = self.getattr(target_ino)?;
        if attr.kind == VfsNodeKind::Directory {
            return Err(VfsError::new(
                VfsErrno::Eisdir,
                format!("cannot truncate directory inode {target_ino}"),
            ));
        }
        if attr.kind == VfsNodeKind::WorkspaceStub {
            self.eacces_denials += 1;
            return Err(VfsError::new(
                VfsErrno::Eacces,
                format!("Workspace stub {} is immutable", attr.local_path),
            ));
        }
        if !attr.writable {
            self.eacces_denials += 1;
            return Err(VfsError::new(
                VfsErrno::Eacces,
                format!(
                    "permission denied (canEdit=false) truncating {}",
                    attr.local_path
                ),
            ));
        }
        let file_id = attr.file_id.ok_or_else(|| {
            VfsError::new(
                VfsErrno::Eio,
                format!("missing fileId for inode {target_ino}"),
            )
        })?;

        if new_size > 0 && !self.cas.is_resident(&file_id) {
            if let Some(ref http) = self.http {
                let (full_bytes, _, _) = http.download_bytes(&file_id, None, None)?;
                self.http_hydrations += 1;
                let now_h = self.tick_ns();
                self.cas
                    .put_and_attach(&file_id, &full_bytes, FileResidency::Cached, now_h)?;
            }
        }

        let now = self.tick_ns();
        self.cas.truncate_cow(&file_id, new_size, now)?;
        if let Some(f) = self.tree.files.get_mut(&file_id) {
            f.size = new_size;
        }
        Ok(())
    }

    /// POSIX `rename(old_parent, old_name, new_parent, new_name)` preserving exact `fileId`,
    /// stable inode number, capability checks (`canRename`, `canMoveItemWithinDrive`, `canAddChildren`),
    /// and deterministic bijective sibling disambiguation.
    pub fn rename(
        &mut self,
        old_parent_ino: u64,
        old_name: &str,
        new_parent_ino: u64,
        new_name: &str,
    ) -> Result<VfsAttr, VfsError> {
        validate_posix_name(old_name)?;
        validate_posix_name(new_name)?;

        let mut hops_old = 0usize;
        let eff_old_parent = self.resolve_dir_ino(old_parent_ino, &mut hops_old)?;
        let mut hops_new = 0usize;
        let eff_new_parent = self.resolve_dir_ino(new_parent_ino, &mut hops_new)?;

        let src_ino = self
            .children_by_ino
            .get(&eff_old_parent)
            .and_then(|m| m.get(old_name))
            .copied()
            .ok_or_else(|| {
                VfsError::new(
                    VfsErrno::Enoent,
                    format!("source entry {old_name:?} not found in inode {old_parent_ino}"),
                )
            })?;

        let src_file_id = match self.ino_to_node.get(&src_ino) {
            Some(VfsNode::DriveEntry { file_id }) => file_id.clone(),
            _ => {
                self.eacces_denials += 1;
                return Err(VfsError::new(
                    VfsErrno::Eacces,
                    "cannot rename virtual Drive mount roots",
                ));
            }
        };

        let src_file = self.tree.files.get(&src_file_id).cloned().ok_or_else(|| {
            VfsError::new(VfsErrno::Enoent, format!("missing fileId {src_file_id}"))
        })?;
        let src_caps = effective_capabilities(&src_file, &self.tree.shared_drives);

        let (dest_drive_id, dest_parent_file_id) =
            self.writable_parent_scope(eff_new_parent, "rename destination")?;

        if src_file.drive_id != dest_drive_id {
            self.eacces_denials += 1;
            return Err(VfsError::new(
                VfsErrno::Eacces,
                "cross-drive rename/move between My Drive and Shared Drives is not permitted",
            ));
        }

        // Prevent moving a folder into itself or one of its descendants.
        if src_file.is_folder() && self.is_ancestor_ino(src_ino, eff_new_parent) {
            return Err(VfsError::new(
                VfsErrno::Einval,
                "cannot move directory into itself or its descendant",
            ));
        }

        let parent_changed = eff_old_parent != eff_new_parent;
        let name_changed = src_file.name != new_name;

        if name_changed && !src_caps.can_rename {
            self.eacces_denials += 1;
            return Err(VfsError::new(
                VfsErrno::Eacces,
                format!("permission denied (canRename=false) renaming {src_file_id}"),
            ));
        }
        if parent_changed && !src_caps.can_move_item_within_drive {
            self.eacces_denials += 1;
            return Err(VfsError::new(
                VfsErrno::Eacces,
                format!("permission denied (canMoveItemWithinDrive=false) moving {src_file_id}"),
            ));
        }

        // Prevent POSIX directory/file kind mismatch if target name already exists in dest.
        if let Some(&existing_ino) = self
            .children_by_ino
            .get(&eff_new_parent)
            .and_then(|m| m.get(new_name))
        {
            if existing_ino != src_ino {
                let existing_attr = self.getattr(existing_ino)?;
                if existing_attr.kind == VfsNodeKind::Directory && !src_file.is_folder() {
                    return Err(VfsError::new(
                        VfsErrno::Eisdir,
                        format!("cannot rename file onto directory {new_name:?}"),
                    ));
                }
                if existing_attr.kind != VfsNodeKind::Directory && src_file.is_folder() {
                    return Err(VfsError::new(
                        VfsErrno::Enotdir,
                        format!("cannot rename directory onto non-directory {new_name:?}"),
                    ));
                }
            }
        }

        // Propagate metadata patch to live Drive v3 server if attached and already remotely created.
        if let Some(ref http) = self.http {
            if !self.staged_new_files.contains(&src_file_id) {
                let mut patch = FileMetadataPatch::default();
                if name_changed {
                    patch.name = Some(new_name.to_string());
                }
                if parent_changed {
                    let old_parent_id = src_file
                        .primary_parent()
                        .map(str::to_string)
                        .or_else(|| src_file.drive_id.clone())
                        .unwrap_or_else(|| "root".to_string());
                    let new_parent_id = dest_parent_file_id
                        .clone()
                        .or_else(|| dest_drive_id.clone())
                        .unwrap_or_else(|| "root".to_string());
                    if old_parent_id != new_parent_id {
                        patch.remove_parents = vec![old_parent_id];
                        patch.add_parents = vec![new_parent_id];
                    }
                }
                if patch.name.is_some()
                    || !patch.add_parents.is_empty()
                    || !patch.remove_parents.is_empty()
                {
                    let updated = http.patch_file_metadata(&src_file_id, &patch)?;
                    self.tree.files.insert(src_file_id.clone(), updated);
                }
            }
        }

        // Apply local graph update (covers both offline mode and staged-new files).
        if let Some(f) = self.tree.files.get_mut(&src_file_id) {
            f.name = new_name.to_string();
            if parent_changed {
                f.parents = dest_parent_file_id.into_iter().collect();
            }
        }

        self.rebuild_projection()?;
        self.getattr(src_ino)
    }

    /// POSIX `unlink(parent_ino, name)` trashing a file or shortcut (never deleting the target of
    /// a shortcut!) while enforcing `canTrash`/`canDelete` (`EACCES`) and releasing its CAS ref.
    pub fn unlink(&mut self, parent_ino: u64, name: &str) -> Result<(), VfsError> {
        validate_posix_name(name)?;
        let mut hops = 0usize;
        let eff_parent = self.resolve_dir_ino(parent_ino, &mut hops)?;
        let target_ino = self
            .children_by_ino
            .get(&eff_parent)
            .and_then(|m| m.get(name))
            .copied()
            .ok_or_else(|| {
                VfsError::new(
                    VfsErrno::Enoent,
                    format!("entry {name:?} not found in inode {parent_ino}"),
                )
            })?;

        let file_id = match self.ino_to_node.get(&target_ino) {
            Some(VfsNode::DriveEntry { file_id }) => file_id.clone(),
            _ => {
                self.eacces_denials += 1;
                return Err(VfsError::new(
                    VfsErrno::Eacces,
                    "cannot unlink virtual mount directory",
                ));
            }
        };

        let file =
            self.tree.files.get(&file_id).cloned().ok_or_else(|| {
                VfsError::new(VfsErrno::Enoent, format!("missing fileId {file_id}"))
            })?;
        if file.is_folder() {
            return Err(VfsError::new(
                VfsErrno::Eisdir,
                format!("cannot unlink directory {name:?}; use rmdir"),
            ));
        }

        let caps = effective_capabilities(&file, &self.tree.shared_drives);
        if !caps.can_trash_or_delete() {
            self.eacces_denials += 1;
            return Err(VfsError::new(
                VfsErrno::Eacces,
                format!("permission denied (canTrash=false, canDelete=false) unlinking {file_id}"),
            ));
        }

        let was_staged = self.staged_new_files.remove(&file_id);
        if let Some(ref http) = self.http {
            if !was_staged {
                let patch = FileMetadataPatch {
                    trashed: Some(true),
                    ..FileMetadataPatch::default()
                };
                let _ = http.patch_file_metadata(&file_id, &patch)?;
            }
        }

        if was_staged {
            self.tree.files.remove(&file_id);
        } else if let Some(f) = self.tree.files.get_mut(&file_id) {
            f.trashed = true;
        }
        self.cas.detach_file(&file_id);
        self.rebuild_projection()
    }

    /// POSIX `mkdir(parent_ino, name)` creating a folder locally and on Drive v3 (if live HTTP attached).
    pub fn mkdir(&mut self, parent_ino: u64, name: &str) -> Result<VfsAttr, VfsError> {
        validate_posix_name(name)?;
        let mut hops = 0usize;
        let eff_parent = self.resolve_dir_ino(parent_ino, &mut hops)?;
        let (parent_drive_id, parent_file_id) = self.writable_parent_scope(eff_parent, "mkdir")?;

        if self
            .children_by_ino
            .get(&eff_parent)
            .is_some_and(|m| m.contains_key(name))
        {
            return Err(VfsError::new(
                VfsErrno::Eexist,
                format!("entry {name:?} already exists in inode {eff_parent}"),
            ));
        }

        let local_id = format!("__vfs_dir_{:06}", self.next_local_id_seq);
        self.next_local_id_seq = self.next_local_id_seq.saturating_add(1);

        let mut folder = DriveFile::folder(&local_id, name);
        folder.drive_id = parent_drive_id;
        if let Some(pid) = parent_file_id {
            folder.parents = vec![pid];
        }

        let final_folder = if let Some(ref http) = self.http {
            http.create_file_metadata(&folder)?
        } else {
            folder
        };
        let final_id = final_folder.id.clone();
        self.tree.files.insert(final_id.clone(), final_folder);
        self.rebuild_projection()?;

        let ino = self.file_id_to_ino.get(&final_id).copied().ok_or_else(|| {
            VfsError::new(
                VfsErrno::Eio,
                "newly created directory missing from inode map",
            )
        })?;
        self.getattr(ino)
    }

    /// POSIX `rmdir(parent_ino, name)` enforcing `ENOTDIR`, `ENOTEMPTY`, and `canTrash`/`canDelete`.
    pub fn rmdir(&mut self, parent_ino: u64, name: &str) -> Result<(), VfsError> {
        validate_posix_name(name)?;
        let mut hops = 0usize;
        let eff_parent = self.resolve_dir_ino(parent_ino, &mut hops)?;
        let target_ino = self
            .children_by_ino
            .get(&eff_parent)
            .and_then(|m| m.get(name))
            .copied()
            .ok_or_else(|| {
                VfsError::new(
                    VfsErrno::Enoent,
                    format!("directory {name:?} not found in inode {parent_ino}"),
                )
            })?;

        let file_id = match self.ino_to_node.get(&target_ino) {
            Some(VfsNode::DriveEntry { file_id }) => file_id.clone(),
            _ => {
                self.eacces_denials += 1;
                return Err(VfsError::new(
                    VfsErrno::Eacces,
                    "cannot remove virtual Drive mount directory",
                ));
            }
        };

        let file =
            self.tree.files.get(&file_id).cloned().ok_or_else(|| {
                VfsError::new(VfsErrno::Enoent, format!("missing fileId {file_id}"))
            })?;
        if !file.is_folder() {
            return Err(VfsError::new(
                VfsErrno::Enotdir,
                format!("{name:?} is not a directory"),
            ));
        }

        if self
            .children_by_ino
            .get(&target_ino)
            .is_some_and(|children| !children.is_empty())
        {
            return Err(VfsError::new(
                VfsErrno::Enotempty,
                format!("directory {name:?} is not empty"),
            ));
        }

        let caps = effective_capabilities(&file, &self.tree.shared_drives);
        if !caps.can_trash_or_delete() {
            self.eacces_denials += 1;
            return Err(VfsError::new(
                VfsErrno::Eacces,
                format!("permission denied (canTrash=false) removing directory {file_id}"),
            ));
        }

        if let Some(ref http) = self.http {
            let patch = FileMetadataPatch {
                trashed: Some(true),
                ..FileMetadataPatch::default()
            };
            let _ = http.patch_file_metadata(&file_id, &patch)?;
        }

        if let Some(f) = self.tree.files.get_mut(&file_id) {
            f.trashed = true;
        }
        self.rebuild_projection()
    }

    /// POSIX `flush(ino)` committing dirty copy-on-write edits to the CAS and pushing writeback
    /// content to Google Drive v3 (when connected to a live [`DriveHttpClient`]).
    pub fn flush(&mut self, ino: u64) -> Result<VfsFlushReport, VfsError> {
        let target_ino = self.resolve_file_target_ino(ino)?;
        let attr = self.getattr(target_ino)?;
        if attr.kind == VfsNodeKind::Directory {
            return Ok(VfsFlushReport {
                ino: target_ino,
                file_id: attr.file_id.unwrap_or_default(),
                flushed: false,
                uploaded_to_remote: false,
                bytes_flushed: 0,
                cas_key: None,
                deduplicated: false,
                remote_version: None,
            });
        }
        let file_id = attr.file_id.ok_or_else(|| {
            VfsError::new(
                VfsErrno::Eio,
                format!("missing fileId for inode {target_ino}"),
            )
        })?;

        let is_staged_new = self.staged_new_files.contains(&file_id);
        let Some(dirty_bytes) = self.cas.dirty_bytes(&file_id).map(|b| b.to_vec()) else {
            return Ok(VfsFlushReport {
                ino: target_ino,
                file_id,
                flushed: false,
                uploaded_to_remote: false,
                bytes_flushed: 0,
                cas_key: None,
                deduplicated: false,
                remote_version: attr.version,
            });
        };

        let bytes_flushed = dirty_bytes.len() as u64;
        let now = self.tick_ns();
        let mut final_file_id = file_id.clone();
        let mut uploaded_to_remote = false;
        let mut remote_version = attr.version;

        if let Some(ref http) = self.http {
            let file_meta = self.tree.files.get(&file_id).cloned().ok_or_else(|| {
                VfsError::new(VfsErrno::Enoent, format!("missing fileId {file_id}"))
            })?;
            let init_req = UploadInitRequest {
                file_id: if is_staged_new {
                    None
                } else {
                    Some(file_id.clone())
                },
                name: file_meta.name.clone(),
                mime_type: if file_meta.mime_type.is_empty() {
                    MIME_OCTET_STREAM.to_string()
                } else {
                    file_meta.mime_type.clone()
                },
                parent_id: file_meta.primary_parent().map(str::to_string),
                drive_id: file_meta.drive_id.clone(),
                total_size: bytes_flushed,
                convert: false,
            };
            let uploaded = http.upload_bytes_resumable(&init_req, &dirty_bytes)?;
            uploaded_to_remote = true;
            remote_version = uploaded.version;
            self.remote_flushes += 1;

            if is_staged_new && uploaded.id != file_id {
                let new_id = uploaded.id.clone();
                self.tree.files.remove(&file_id);
                self.tree.files.insert(new_id.clone(), uploaded);
                self.staged_new_files.remove(&file_id);
                self.cas.rekey_file_id(&file_id, &new_id);
                self.file_id_to_ino.remove(&file_id);
                self.file_id_to_ino.insert(new_id.clone(), target_ino);
                self.ino_to_node.insert(
                    target_ino,
                    VfsNode::DriveEntry {
                        file_id: new_id.clone(),
                    },
                );
                final_file_id = new_id;
            } else {
                self.staged_new_files.remove(&file_id);
                self.tree.files.insert(file_id.clone(), uploaded);
            }
        } else {
            self.staged_new_files.remove(&file_id);
        }

        let attach = self.cas.commit_cow(&final_file_id, now)?;
        if !uploaded_to_remote {
            if let Some(f) = self.tree.files.get_mut(&final_file_id) {
                f.size = bytes_flushed;
                f.md5_checksum = Some(attach.key.md5_hex.clone());
                f.sha256_checksum = Some(attach.key.sha256_hex.clone());
                let next_ver = f.version.unwrap_or(0).saturating_add(1);
                f.version = Some(next_ver);
                remote_version = Some(next_ver);
            }
        }

        self.rebuild_projection()?;

        Ok(VfsFlushReport {
            ino: target_ino,
            file_id: final_file_id,
            flushed: true,
            uploaded_to_remote,
            bytes_flushed,
            cas_key: Some(attach.key),
            deduplicated: attach.deduplicated,
            remote_version,
        })
    }

    /// Pins `ino` offline in the backing [`CasStore`] (hydrating first if needed).
    pub fn pin_offline(&mut self, ino: u64) -> Result<(), VfsError> {
        let target_ino = self.resolve_file_target_ino(ino)?;
        let attr = self.getattr(target_ino)?;
        let file_id = attr.file_id.ok_or_else(|| {
            VfsError::new(
                VfsErrno::Einval,
                format!("inode {target_ino} is not a Drive file"),
            )
        })?;
        if !self.cas.is_resident(&file_id) {
            let _ = self.read(target_ino, 0, 1)?;
        }
        self.cas
            .set_residency(&file_id, FileResidency::PinnedOffline)?;
        Ok(())
    }

    /// Unpins `ino` back to normal LRU-evictable `Cached` residency.
    pub fn unpin_offline(&mut self, ino: u64) -> Result<(), VfsError> {
        let target_ino = self.resolve_file_target_ino(ino)?;
        let attr = self.getattr(target_ino)?;
        let file_id = attr.file_id.ok_or_else(|| {
            VfsError::new(
                VfsErrno::Einval,
                format!("inode {target_ino} is not a Drive file"),
            )
        })?;
        self.cas.set_residency(&file_id, FileResidency::Cached)?;
        Ok(())
    }

    /// Runs reference-counted garbage collection on the backing [`CasStore`].
    pub fn gc_cache(&mut self, max_bytes: Option<u64>) -> Result<CasGcReport, VfsError> {
        Ok(self.cas.gc(max_bytes)?)
    }

    fn tick_ns(&mut self) -> i64 {
        self.logical_clock_ns = self.logical_clock_ns.saturating_add(1_000);
        self.logical_clock_ns
    }

    fn alloc_virtual_ino(&mut self, virtual_key: &str) -> u64 {
        if let Some(&existing) = self.virtual_key_to_ino.get(virtual_key) {
            return existing;
        }
        let ino = self.next_ino;
        self.next_ino = self.next_ino.saturating_add(1);
        self.virtual_key_to_ino.insert(virtual_key.to_string(), ino);
        ino
    }

    fn alloc_file_ino(&mut self, file_id: &str) -> u64 {
        if let Some(&existing) = self.file_id_to_ino.get(file_id) {
            return existing;
        }
        let ino = self.next_ino;
        self.next_ino = self.next_ino.saturating_add(1);
        self.file_id_to_ino.insert(file_id.to_string(), ino);
        ino
    }

    fn rebuild_projection(&mut self) -> Result<(), VfsError> {
        let mat = self.tree.materialize(&self.config.tree_config)?;

        let mut ino_to_node: BTreeMap<u64, VfsNode> = BTreeMap::new();
        let mut children_by_ino: BTreeMap<u64, BTreeMap<String, u64>> = BTreeMap::new();
        let mut parent_of_ino: BTreeMap<u64, u64> = BTreeMap::new();

        self.virtual_key_to_ino.insert("/".to_string(), ROOT_INODE);
        ino_to_node.insert(ROOT_INODE, VfsNode::VirtualRoot);
        parent_of_ino.insert(ROOT_INODE, ROOT_INODE);
        children_by_ino.insert(ROOT_INODE, BTreeMap::new());

        // Pre-register empty Shared Drives / My Drive virtual roots when prefixes are active.
        let has_shared_drives = !self.tree.shared_drives.is_empty()
            || mat.entries.values().any(|e| e.drive_id.is_some());
        let use_prefixes = match self.config.tree_config.root_mode {
            crate::tree::RootMode::AlwaysPrefixed => true,
            crate::tree::RootMode::Flat => false,
            crate::tree::RootMode::Auto => has_shared_drives,
        };

        if use_prefixes {
            let my_drive_ino = self.alloc_virtual_ino("My Drive");
            ino_to_node.insert(
                my_drive_ino,
                VfsNode::VirtualDriveRoot {
                    drive_id: None,
                    name: "My Drive".to_string(),
                    local_path: "My Drive".to_string(),
                },
            );
            parent_of_ino.insert(my_drive_ino, ROOT_INODE);
            children_by_ino.entry(my_drive_ino).or_default();
            if let Some(root_children) = children_by_ino.get_mut(&ROOT_INODE) {
                root_children.insert("My Drive".to_string(), my_drive_ino);
            }

            if !self.tree.shared_drives.is_empty() || has_shared_drives {
                let sd_root_ino = self.alloc_virtual_ino("Shared Drives");
                ino_to_node.insert(sd_root_ino, VfsNode::VirtualSharedDrivesRoot);
                parent_of_ino.insert(sd_root_ino, ROOT_INODE);
                children_by_ino.entry(sd_root_ino).or_default();
                if let Some(root_children) = children_by_ino.get_mut(&ROOT_INODE) {
                    root_children.insert("Shared Drives".to_string(), sd_root_ino);
                }

                // Register every known Shared Drive root directory even if empty.
                let sd_list: Vec<(String, String)> = self
                    .tree
                    .shared_drives
                    .values()
                    .map(|sd| (sd.id.clone(), crate::tree::sanitize_filename(&sd.name)))
                    .collect();
                for (sd_id, sd_name) in sd_list {
                    let sd_path = format!("Shared Drives/{sd_name}");
                    let sd_ino = self.alloc_virtual_ino(&sd_path);
                    ino_to_node.insert(
                        sd_ino,
                        VfsNode::VirtualDriveRoot {
                            drive_id: Some(sd_id),
                            name: sd_name.clone(),
                            local_path: sd_path,
                        },
                    );
                    parent_of_ino.insert(sd_ino, sd_root_ino);
                    children_by_ino.entry(sd_ino).or_default();
                    if let Some(sd_children) = children_by_ino.get_mut(&sd_root_ino) {
                        sd_children.insert(sd_name, sd_ino);
                    }
                }
            }
        }

        // Insert materialized Drive entries ordered by path depth (parents before children).
        let mut ordered_paths: Vec<(&String, &String)> = mat.path_to_id.iter().collect();
        ordered_paths.sort_by(|(p_a, id_a), (p_b, id_b)| {
            let depth_a = p_a.bytes().filter(|&b| b == b'/').count();
            let depth_b = p_b.bytes().filter(|&b| b == b'/').count();
            depth_a
                .cmp(&depth_b)
                .then_with(|| p_a.cmp(p_b))
                .then_with(|| id_a.cmp(id_b))
        });

        // Build path -> ino index for fast parent wiring.
        let mut path_to_ino: BTreeMap<String, u64> = BTreeMap::new();
        path_to_ino.insert(String::new(), ROOT_INODE);
        for (vkey, &vino) in &self.virtual_key_to_ino {
            if ino_to_node.contains_key(&vino) && vkey != "/" {
                path_to_ino.insert(vkey.clone(), vino);
            }
        }

        for (local_path, file_id) in ordered_paths {
            let Some(entry) = mat.entries.get(file_id) else {
                continue;
            };
            let segments: Vec<&str> = local_path.split('/').filter(|s| !s.is_empty()).collect();
            if segments.is_empty() {
                continue;
            }

            // Ensure any intermediate virtual directory prefix exists (e.g. disambiguated Shared Drive root).
            let mut cur_parent_ino = ROOT_INODE;
            let mut prefix = String::new();
            let dir_count = segments.len().saturating_sub(1);
            for (idx, seg) in segments.iter().take(dir_count).enumerate() {
                if !prefix.is_empty() {
                    prefix.push('/');
                }
                prefix.push_str(seg);
                if let Some(&existing) = path_to_ino.get(&prefix) {
                    cur_parent_ino = existing;
                } else {
                    let vino = self.alloc_virtual_ino(&prefix);
                    let vnode = if prefix == "Shared Drives" {
                        VfsNode::VirtualSharedDrivesRoot
                    } else if idx == 0 && *seg == "My Drive" {
                        VfsNode::VirtualDriveRoot {
                            drive_id: None,
                            name: (*seg).to_string(),
                            local_path: prefix.clone(),
                        }
                    } else {
                        VfsNode::VirtualDriveRoot {
                            drive_id: entry.drive_id.clone(),
                            name: (*seg).to_string(),
                            local_path: prefix.clone(),
                        }
                    };
                    ino_to_node.insert(vino, vnode);
                    parent_of_ino.insert(vino, cur_parent_ino);
                    children_by_ino.entry(vino).or_default();
                    if let Some(p_children) = children_by_ino.get_mut(&cur_parent_ino) {
                        p_children.insert((*seg).to_string(), vino);
                    }
                    path_to_ino.insert(prefix.clone(), vino);
                    cur_parent_ino = vino;
                }
            }

            let leaf_name = entry.local_name.clone();
            let ino = self.alloc_file_ino(file_id);
            ino_to_node.insert(
                ino,
                VfsNode::DriveEntry {
                    file_id: file_id.clone(),
                },
            );
            parent_of_ino.insert(ino, cur_parent_ino);
            if entry.is_folder {
                children_by_ino.entry(ino).or_default();
            }
            if let Some(p_children) = children_by_ino.get_mut(&cur_parent_ino) {
                p_children.insert(leaf_name, ino);
            }
            path_to_ino.insert(local_path.clone(), ino);
        }

        self.materialized = mat;
        self.ino_to_node = ino_to_node;
        self.children_by_ino = children_by_ino;
        self.parent_of_ino = parent_of_ino;
        Ok(())
    }

    fn resolve_dir_ino(&self, dir_ino: u64, hops: &mut usize) -> Result<u64, VfsError> {
        let mut current = dir_ino;
        let mut visited: BTreeSet<u64> = BTreeSet::new();
        loop {
            if !visited.insert(current) || *hops >= MAX_SHORTCUT_HOPS {
                return Err(VfsError::new(
                    VfsErrno::Eloop,
                    format!("shortcut folder cycle detected at inode {current}"),
                ));
            }
            let node = self.ino_to_node.get(&current).ok_or_else(|| {
                VfsError::new(VfsErrno::Enoent, format!("unknown inode {current}"))
            })?;
            match node {
                VfsNode::VirtualRoot
                | VfsNode::VirtualSharedDrivesRoot
                | VfsNode::VirtualDriveRoot { .. } => return Ok(current),
                VfsNode::DriveEntry { file_id } => {
                    let file = self.tree.files.get(file_id).ok_or_else(|| {
                        VfsError::new(VfsErrno::Enoent, format!("missing fileId {file_id}"))
                    })?;
                    if file.is_folder() {
                        return Ok(current);
                    }
                    if file.mime_type == MIME_SHORTCUT {
                        *hops += 1;
                        match self
                            .tree
                            .resolve_cross_drive_shortcut(file_id, &self.materialized)
                        {
                            CrossDriveShortcutResolution::Resolved(info) => {
                                if !info.target_is_folder {
                                    return Err(VfsError::new(
                                        VfsErrno::Enotdir,
                                        format!(
                                            "shortcut {file_id} points to non-directory target {}",
                                            info.target_id
                                        ),
                                    ));
                                }
                                current = self
                                    .file_id_to_ino
                                    .get(&info.target_id)
                                    .copied()
                                    .ok_or_else(|| {
                                        VfsError::new(
                                            VfsErrno::Enoent,
                                            format!(
                                                "shortcut target {} has no inode",
                                                info.target_id
                                            ),
                                        )
                                    })?;
                                continue;
                            }
                            CrossDriveShortcutResolution::Cycle { chain, .. } => {
                                return Err(VfsError::new(
                                    VfsErrno::Eloop,
                                    format!("shortcut cycle detected: {}", chain.join(" -> ")),
                                ));
                            }
                            CrossDriveShortcutResolution::Broken {
                                target_id, reason, ..
                            } => {
                                return Err(VfsError::new(
                                    VfsErrno::Enoent,
                                    format!("dangling shortcut target {target_id} ({reason:?})"),
                                ));
                            }
                        }
                    }
                    return Err(VfsError::new(
                        VfsErrno::Enotdir,
                        format!("inode {current} ({file_id}) is not a directory"),
                    ));
                }
            }
        }
    }

    fn resolve_file_target_ino(&self, ino: u64) -> Result<u64, VfsError> {
        let node = self
            .ino_to_node
            .get(&ino)
            .ok_or_else(|| VfsError::new(VfsErrno::Enoent, format!("unknown inode {ino}")))?;
        let VfsNode::DriveEntry { file_id } = node else {
            return Ok(ino);
        };
        let file =
            self.tree.files.get(file_id).ok_or_else(|| {
                VfsError::new(VfsErrno::Enoent, format!("missing fileId {file_id}"))
            })?;
        if file.mime_type != MIME_SHORTCUT {
            return Ok(ino);
        }
        match self
            .tree
            .resolve_cross_drive_shortcut(file_id, &self.materialized)
        {
            CrossDriveShortcutResolution::Resolved(info) => self
                .file_id_to_ino
                .get(&info.target_id)
                .copied()
                .ok_or_else(|| {
                    VfsError::new(
                        VfsErrno::Enoent,
                        format!("shortcut target {} has no inode", info.target_id),
                    )
                }),
            CrossDriveShortcutResolution::Cycle { chain, .. } => Err(VfsError::new(
                VfsErrno::Eloop,
                format!("shortcut cycle detected: {}", chain.join(" -> ")),
            )),
            CrossDriveShortcutResolution::Broken {
                target_id, reason, ..
            } => Err(VfsError::new(
                VfsErrno::Enoent,
                format!("dangling shortcut target {target_id} ({reason:?})"),
            )),
        }
    }

    fn writable_parent_scope(
        &mut self,
        parent_ino: u64,
        op: &str,
    ) -> Result<(Option<String>, Option<String>), VfsError> {
        let node = self.ino_to_node.get(&parent_ino).cloned().ok_or_else(|| {
            VfsError::new(VfsErrno::Enoent, format!("unknown inode {parent_ino}"))
        })?;

        match node {
            VfsNode::VirtualRoot => {
                // In Flat mode (no My Drive prefix), ROOT_INODE is writable My Drive root.
                let use_prefixes = match self.config.tree_config.root_mode {
                    crate::tree::RootMode::AlwaysPrefixed => true,
                    crate::tree::RootMode::Flat => false,
                    crate::tree::RootMode::Auto => {
                        !self.tree.shared_drives.is_empty()
                            || self
                                .materialized
                                .entries
                                .values()
                                .any(|e| e.drive_id.is_some())
                    }
                };
                if !use_prefixes {
                    Ok((None, None))
                } else {
                    self.eacces_denials += 1;
                    Err(VfsError::new(
                        VfsErrno::Eacces,
                        format!(
                            "cannot {op} directly in virtual root / when drive prefixes are active"
                        ),
                    ))
                }
            }
            VfsNode::VirtualSharedDrivesRoot => {
                self.eacces_denials += 1;
                Err(VfsError::new(
                    VfsErrno::Eacces,
                    format!("cannot {op} directly under virtual Shared Drives container"),
                ))
            }
            VfsNode::VirtualDriveRoot { drive_id, .. } => {
                if let Some(ref did) = drive_id {
                    let can_add = self
                        .tree
                        .shared_drives
                        .get(did)
                        .map(|sd| sd.effective_capabilities().can_add_children)
                        .unwrap_or(true);
                    if !can_add {
                        self.eacces_denials += 1;
                        return Err(VfsError::new(
                            VfsErrno::Eacces,
                            format!(
                                "permission denied (canAddChildren=false) on Shared Drive {did} during {op}"
                            ),
                        ));
                    }
                }
                Ok((drive_id, None))
            }
            VfsNode::DriveEntry { file_id } => {
                let file = self.tree.files.get(&file_id).cloned().ok_or_else(|| {
                    VfsError::new(VfsErrno::Enoent, format!("missing fileId {file_id}"))
                })?;
                if !file.is_folder() {
                    return Err(VfsError::new(
                        VfsErrno::Enotdir,
                        format!("inode {parent_ino} ({file_id}) is not a directory"),
                    ));
                }
                let caps = effective_capabilities(&file, &self.tree.shared_drives);
                if !caps.can_add_children {
                    self.eacces_denials += 1;
                    return Err(VfsError::new(
                        VfsErrno::Eacces,
                        format!(
                            "permission denied (canAddChildren=false) in folder {file_id} during {op}"
                        ),
                    ));
                }
                Ok((file.drive_id, Some(file_id)))
            }
        }
    }

    fn is_ancestor_ino(&self, ancestor: u64, mut node: u64) -> bool {
        let mut seen = BTreeSet::new();
        while seen.insert(node) {
            if node == ancestor {
                return true;
            }
            match self.parent_of_ino.get(&node).copied() {
                Some(p) if p != node => node = p,
                _ => break,
            }
        }
        false
    }
}

fn validate_posix_name(name: &str) -> Result<(), VfsError> {
    if name.is_empty() || name == "." || name == ".." || name.contains('/') || name.contains('\0') {
        return Err(VfsError::new(
            VfsErrno::Einval,
            format!("invalid POSIX entry name: {name:?}"),
        ));
    }
    Ok(())
}
