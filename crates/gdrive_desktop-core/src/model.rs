use crate::error::GDriveError;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const MIME_FOLDER: &str = "application/vnd.google-apps.folder";
pub const MIME_SHORTCUT: &str = "application/vnd.google-apps.shortcut";
pub const MIME_GOOGLE_DOC: &str = "application/vnd.google-apps.document";
pub const MIME_GOOGLE_SHEET: &str = "application/vnd.google-apps.spreadsheet";
pub const MIME_GOOGLE_SLIDES: &str = "application/vnd.google-apps.presentation";
pub const MIME_GOOGLE_DRAWING: &str = "application/vnd.google-apps.drawing";
pub const MIME_GOOGLE_FORM: &str = "application/vnd.google-apps.form";
pub const MIME_OCTET_STREAM: &str = "application/octet-stream";

fn default_mime_type() -> String {
    MIME_OCTET_STREAM.to_string()
}

/// Legacy v0.1 compact item model kept for backward compatibility with existing fixtures.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DriveItem {
    pub id: String,
    pub name: String,
    pub md5: String,
    #[serde(default)]
    pub trashed: bool,
}

/// Google Drive API v3 `shortcutDetails` object.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct ShortcutDetails {
    #[serde(rename = "targetId", alias = "target_id")]
    pub target_id: String,
    #[serde(
        rename = "targetMimeType",
        alias = "target_mime_type",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub target_mime_type: Option<String>,
}

/// Google Drive API v3 Shared Drive membership roles.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "camelCase")]
pub enum SharedDriveRole {
    /// Viewer: read-only access to files in the Shared Drive.
    #[serde(alias = "viewer")]
    Reader,
    /// Commenter: read + comment only; cannot mutate file content or structure.
    Commenter,
    /// Contributor (`writer`): can create/add, edit, and rename files, but cannot move or trash/delete.
    #[serde(alias = "contributor")]
    Writer,
    /// Content manager (`fileOrganizer`): can create, edit, rename, move within drive, and trash.
    #[serde(alias = "contentManager", alias = "content_manager")]
    FileOrganizer,
    /// Manager (`organizer`): full permissions including permanent delete and drive management.
    #[serde(alias = "manager")]
    Organizer,
}

impl SharedDriveRole {
    /// Returns the exact Google Drive API v3 `capabilities` matrix for this Shared Drive role.
    pub fn capabilities(self) -> FileCapabilities {
        FileCapabilities::from_role(self)
    }

    /// Returns the Drive API v3 canonical string identifier for this role.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Reader => "reader",
            Self::Commenter => "commenter",
            Self::Writer => "writer",
            Self::FileOrganizer => "fileOrganizer",
            Self::Organizer => "organizer",
        }
    }
}

/// Google Drive API v3 `File.capabilities` / `Drive.capabilities` permission flags.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct FileCapabilities {
    #[serde(rename = "canEdit", alias = "can_edit", default)]
    pub can_edit: bool,
    #[serde(rename = "canDelete", alias = "can_delete", default)]
    pub can_delete: bool,
    #[serde(rename = "canTrash", alias = "can_trash", default)]
    pub can_trash: bool,
    #[serde(rename = "canRename", alias = "can_rename", default)]
    pub can_rename: bool,
    #[serde(rename = "canAddChildren", alias = "can_add_children", default)]
    pub can_add_children: bool,
    #[serde(
        rename = "canMoveItemWithinDrive",
        alias = "can_move_item_within_drive",
        default
    )]
    pub can_move_item_within_drive: bool,
}

impl FileCapabilities {
    /// Full owner/organizer capabilities (default for My Drive owned items).
    pub const fn full_access() -> Self {
        Self {
            can_edit: true,
            can_delete: true,
            can_trash: true,
            can_rename: true,
            can_add_children: true,
            can_move_item_within_drive: true,
        }
    }

    /// Strict read-only capabilities (viewer/commenter).
    pub const fn read_only() -> Self {
        Self {
            can_edit: false,
            can_delete: false,
            can_trash: false,
            can_rename: false,
            can_add_children: false,
            can_move_item_within_drive: false,
        }
    }

    /// Maps a Google Drive v3 [`SharedDriveRole`] to its official `capabilities` flags.
    pub const fn from_role(role: SharedDriveRole) -> Self {
        match role {
            SharedDriveRole::Reader | SharedDriveRole::Commenter => Self::read_only(),
            SharedDriveRole::Writer => Self {
                can_edit: true,
                can_delete: false,
                can_trash: false,
                can_rename: true,
                can_add_children: true,
                can_move_item_within_drive: false,
            },
            SharedDriveRole::FileOrganizer => Self {
                can_edit: true,
                can_delete: false,
                can_trash: true,
                can_rename: true,
                can_add_children: true,
                can_move_item_within_drive: true,
            },
            SharedDriveRole::Organizer => Self::full_access(),
        }
    }

    /// Returns `true` if the user is allowed to trash OR permanently delete the item.
    pub const fn can_trash_or_delete(&self) -> bool {
        self.can_trash || self.can_delete
    }
}

impl Default for FileCapabilities {
    fn default() -> Self {
        Self::full_access()
    }
}

/// Google Drive API v3 Shared Drive metadata.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct SharedDrive {
    pub id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<SharedDriveRole>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capabilities: Option<FileCapabilities>,
}

impl SharedDrive {
    /// Creates a Shared Drive record with default (unrestricted) role metadata.
    pub fn new(id: impl Into<String>, name: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            role: None,
            capabilities: None,
        }
    }

    /// Builder helper to assign a Shared Drive membership role and derived capabilities.
    pub fn with_role(mut self, role: SharedDriveRole) -> Self {
        self.role = Some(role);
        self.capabilities = Some(role.capabilities());
        self
    }

    /// Builder helper to assign explicit capabilities overrides.
    pub fn with_capabilities(mut self, capabilities: FileCapabilities) -> Self {
        self.capabilities = Some(capabilities);
        self
    }

    /// Returns the effective [`FileCapabilities`] for this Shared Drive.
    pub fn effective_capabilities(&self) -> FileCapabilities {
        if let Some(caps) = self.capabilities {
            caps
        } else if let Some(role) = self.role {
            role.capabilities()
        } else {
            FileCapabilities::full_access()
        }
    }
}

/// Local disk residency state for Google Drive Stream Files mode.
#[derive(
    Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash,
)]
#[serde(rename_all = "snake_case")]
pub enum FileResidency {
    /// Dehydrated cloud stub on disk (0 cached payload bytes; hydrated on demand).
    CloudStub,
    /// Full file payload hydrated in the local LRU cache (evictable when clean).
    #[default]
    Cached,
    /// Explicitly pinned for offline availability (NEVER evicted by LRU cache budget).
    PinnedOffline,
}

impl FileResidency {
    /// Canonical SQLite storage string for this residency state.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CloudStub => "cloud_stub",
            Self::Cached => "cached",
            Self::PinnedOffline => "pinned_offline",
        }
    }

    /// Parses a SQLite residency string back into [`FileResidency`].
    pub fn from_db_str(raw: &str) -> Self {
        match raw {
            "cloud_stub" => Self::CloudStub,
            "pinned_offline" => Self::PinnedOffline,
            _ => Self::Cached,
        }
    }
}

/// Sync materialization strategy matching Google Drive for Desktop's two primary modes.
#[derive(
    Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash,
)]
#[serde(rename_all = "snake_case")]
pub enum SyncMode {
    /// Mirror Files: all remote files are downloaded locally immediately.
    #[default]
    Mirror,
    /// Stream Files: remote files materialize as lightweight `CloudStub` entries and hydrate
    /// on demand into an LRU-bounded local cache with offline pinning protection.
    StreamFiles,
}

fn is_false_ref(b: &bool) -> bool {
    !*b
}

fn deserialize_owners<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OwnerEntry {
        Email(String),
        UserObj {
            #[serde(rename = "emailAddress", alias = "email_address", default)]
            email_address: Option<String>,
            #[serde(rename = "displayName", alias = "display_name", default)]
            display_name: Option<String>,
        },
    }

    let entries = Option::<Vec<OwnerEntry>>::deserialize(deserializer)?.unwrap_or_default();
    let mut out = Vec::with_capacity(entries.len());
    for entry in entries {
        match entry {
            OwnerEntry::Email(s) => {
                let trimmed = s.trim();
                if !trimmed.is_empty() {
                    out.push(trimmed.to_string());
                }
            }
            OwnerEntry::UserObj {
                email_address,
                display_name,
            } => {
                if let Some(email) = email_address.filter(|s| !s.trim().is_empty()) {
                    out.push(email.trim().to_string());
                } else if let Some(name) = display_name.filter(|s| !s.trim().is_empty()) {
                    out.push(name.trim().to_string());
                }
            }
        }
    }
    Ok(out)
}

/// Google Drive API v3 `File` resource model (ID-addressed).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DriveFile {
    #[serde(alias = "fileId")]
    pub id: String,
    pub name: String,
    #[serde(
        rename = "mimeType",
        alias = "mime_type",
        default = "default_mime_type"
    )]
    pub mime_type: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parents: Vec<String>,
    #[serde(
        rename = "md5Checksum",
        alias = "md5_checksum",
        alias = "md5",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub md5_checksum: Option<String>,
    #[serde(
        rename = "sha256Checksum",
        alias = "sha256_checksum",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub sha256_checksum: Option<String>,
    #[serde(default)]
    pub size: u64,
    #[serde(
        rename = "modifiedTime",
        alias = "modified_time",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub modified_time: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<u64>,
    #[serde(default)]
    pub trashed: bool,
    #[serde(default, skip_serializing_if = "is_false_ref")]
    pub starred: bool,
    #[serde(
        rename = "sharedWithMe",
        alias = "shared_with_me",
        default,
        skip_serializing_if = "is_false_ref"
    )]
    pub shared_with_me: bool,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deserialize_owners"
    )]
    pub owners: Vec<String>,
    #[serde(
        rename = "fullText",
        alias = "full_text",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub full_text: Option<String>,
    #[serde(
        rename = "driveId",
        alias = "drive_id",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub drive_id: Option<String>,
    #[serde(
        rename = "shortcutDetails",
        alias = "shortcut_details",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub shortcut_details: Option<ShortcutDetails>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capabilities: Option<FileCapabilities>,
    #[serde(
        rename = "appProperties",
        alias = "app_properties",
        default,
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub app_properties: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub properties: BTreeMap<String, String>,
    #[serde(
        rename = "labelInfo",
        alias = "label_info",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub label_info: Option<DriveLabelInfo>,
}

impl DriveFile {
    /// Creates a regular binary/blob Drive file with sensible defaults.
    pub fn regular(id: impl Into<String>, name: impl Into<String>, md5: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            mime_type: MIME_OCTET_STREAM.to_string(),
            parents: Vec::new(),
            md5_checksum: Some(md5.into()),
            sha256_checksum: None,
            size: 0,
            modified_time: String::new(),
            version: None,
            trashed: false,
            starred: false,
            shared_with_me: false,
            owners: Vec::new(),
            full_text: None,
            drive_id: None,
            shortcut_details: None,
            capabilities: None,
            app_properties: BTreeMap::new(),
            properties: BTreeMap::new(),
            label_info: None,
        }
    }

    /// Creates a Google Drive folder node.
    pub fn folder(id: impl Into<String>, name: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            mime_type: MIME_FOLDER.to_string(),
            parents: Vec::new(),
            md5_checksum: None,
            sha256_checksum: None,
            size: 0,
            modified_time: String::new(),
            version: None,
            trashed: false,
            starred: false,
            shared_with_me: false,
            owners: Vec::new(),
            full_text: None,
            drive_id: None,
            shortcut_details: None,
            capabilities: None,
            app_properties: BTreeMap::new(),
            properties: BTreeMap::new(),
            label_info: None,
        }
    }

    /// Creates a Google Drive shortcut node pointing at `target_id`.
    pub fn shortcut(
        id: impl Into<String>,
        name: impl Into<String>,
        target_id: impl Into<String>,
        target_mime_type: Option<String>,
    ) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            mime_type: MIME_SHORTCUT.to_string(),
            parents: Vec::new(),
            md5_checksum: None,
            sha256_checksum: None,
            size: 0,
            modified_time: String::new(),
            version: None,
            trashed: false,
            starred: false,
            shared_with_me: false,
            owners: Vec::new(),
            full_text: None,
            drive_id: None,
            shortcut_details: Some(ShortcutDetails {
                target_id: target_id.into(),
                target_mime_type,
            }),
            capabilities: None,
            app_properties: BTreeMap::new(),
            properties: BTreeMap::new(),
            label_info: None,
        }
    }

    /// Returns `true` if this resource is a folder.
    pub fn is_folder(&self) -> bool {
        self.mime_type == MIME_FOLDER
    }

    /// Returns `true` if this resource is a Drive shortcut.
    pub fn is_shortcut(&self) -> bool {
        self.mime_type == MIME_SHORTCUT
    }

    /// Returns the primary parent folder ID (Drive API v3 single-parent model).
    pub fn primary_parent(&self) -> Option<&str> {
        self.parents.first().map(String::as_str)
    }

    /// Builder helper to set parents.
    pub fn with_parent(mut self, parent_id: impl Into<String>) -> Self {
        self.parents = vec![parent_id.into()];
        self
    }

    /// Builder helper to set multiple parent folder IDs.
    pub fn with_parents(mut self, parents: Vec<String>) -> Self {
        self.parents = parents;
        self
    }

    /// Builder helper to set `starred` flag.
    pub fn with_starred(mut self, starred: bool) -> Self {
        self.starred = starred;
        self
    }

    /// Builder helper to set `sharedWithMe` flag.
    pub fn with_shared_with_me(mut self, shared_with_me: bool) -> Self {
        self.shared_with_me = shared_with_me;
        self
    }

    /// Builder helper to set `owners` email list.
    pub fn with_owners(mut self, owners: Vec<String>) -> Self {
        self.owners = owners;
        self
    }

    /// Builder helper to set locally indexed `fullText` content snippet.
    pub fn with_full_text(mut self, full_text: impl Into<String>) -> Self {
        self.full_text = Some(full_text.into());
        self
    }

    /// Builder helper to set Shared Drive ID.
    pub fn with_drive(mut self, drive_id: impl Into<String>) -> Self {
        self.drive_id = Some(drive_id.into());
        self
    }

    /// Builder helper to set MIME type.
    pub fn with_mime_type(mut self, mime_type: impl Into<String>) -> Self {
        self.mime_type = mime_type.into();
        self
    }

    /// Builder helper to set size in bytes.
    pub fn with_size(mut self, size: u64) -> Self {
        self.size = size;
        self
    }

    /// Builder helper to set modified timestamp.
    pub fn with_modified_time(mut self, modified_time: impl Into<String>) -> Self {
        self.modified_time = modified_time.into();
        self
    }

    /// Builder helper to set Drive API v3 monotonically increasing `version`.
    pub fn with_version(mut self, version: u64) -> Self {
        self.version = Some(version);
        self
    }

    /// Builder helper to set Drive API v3 `sha256Checksum`.
    pub fn with_sha256(mut self, sha256: impl Into<String>) -> Self {
        self.sha256_checksum = Some(sha256.into());
        self
    }

    /// Builder helper to set trashed flag.
    pub fn with_trashed(mut self, trashed: bool) -> Self {
        self.trashed = trashed;
        self
    }

    /// Builder helper to attach explicit Drive v3 `capabilities`.
    pub fn with_capabilities(mut self, capabilities: FileCapabilities) -> Self {
        self.capabilities = Some(capabilities);
        self
    }

    /// Builder helper to attach capabilities derived from a [`SharedDriveRole`].
    pub fn with_role(mut self, role: SharedDriveRole) -> Self {
        self.capabilities = Some(role.capabilities());
        self
    }

    /// Builder helper to insert a private `appProperties` key/value pair.
    pub fn with_app_property(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.app_properties.insert(key.into(), value.into());
        self
    }

    /// Builder helper to set the full `appProperties` map.
    pub fn with_app_properties(mut self, props: BTreeMap<String, String>) -> Self {
        self.app_properties = props;
        self
    }

    /// Builder helper to insert a public `properties` key/value pair.
    pub fn with_property(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.properties.insert(key.into(), value.into());
        self
    }

    /// Builder helper to set the full public `properties` map.
    pub fn with_properties(mut self, props: BTreeMap<String, String>) -> Self {
        self.properties = props;
        self
    }

    /// Builder helper to attach Drive v3 `labelInfo`.
    pub fn with_label_info(mut self, label_info: DriveLabelInfo) -> Self {
        self.label_info = Some(label_info);
        self
    }
}

/// Resolves effective Drive v3 [`FileCapabilities`] for `file`, falling back to its Shared Drive
/// capabilities/role when the file itself omits `capabilities`, or full access for My Drive files.
pub fn effective_capabilities(
    file: &DriveFile,
    shared_drives: &BTreeMap<String, SharedDrive>,
) -> FileCapabilities {
    if let Some(caps) = file.capabilities {
        return caps;
    }
    if let Some(ref drive_id) = file.drive_id {
        if let Some(sd) = shared_drives.get(drive_id) {
            return sd.effective_capabilities();
        }
    }
    FileCapabilities::full_access()
}

/// Resolves whether a new child can be added into `parent_id` / `drive_id`.
pub fn can_add_child_in_parent(
    parent_id: Option<&str>,
    drive_id: Option<&str>,
    remote_by_id: &BTreeMap<&str, &DriveFile>,
    shared_drives: &BTreeMap<String, SharedDrive>,
) -> bool {
    if let Some(pid) = parent_id {
        if let Some(parent_file) = remote_by_id.get(pid) {
            return effective_capabilities(parent_file, shared_drives).can_add_children;
        }
    }
    if let Some(did) = drive_id {
        if let Some(sd) = shared_drives.get(did) {
            return sd.effective_capabilities().can_add_children;
        }
    }
    true
}

impl From<&DriveItem> for DriveFile {
    fn from(item: &DriveItem) -> Self {
        Self {
            id: item.id.clone(),
            name: item.name.clone(),
            mime_type: MIME_OCTET_STREAM.to_string(),
            parents: Vec::new(),
            md5_checksum: Some(item.md5.clone()),
            sha256_checksum: None,
            size: 0,
            modified_time: String::new(),
            version: None,
            trashed: item.trashed,
            starred: false,
            shared_with_me: false,
            owners: Vec::new(),
            full_text: None,
            drive_id: None,
            shortcut_details: None,
            capabilities: None,
            app_properties: BTreeMap::new(),
            properties: BTreeMap::new(),
            label_info: None,
        }
    }
}

/// Google Drive API v3 `Change` resource in `changes.list`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DriveChange {
    #[serde(rename = "fileId", alias = "file_id")]
    pub file_id: String,
    #[serde(default)]
    pub removed: bool,
    #[serde(
        rename = "driveId",
        alias = "drive_id",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub drive_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<DriveFile>,
}

/// Google Drive API v3 `changes.list` response page.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct ChangeListPage {
    #[serde(
        rename = "startPageToken",
        alias = "start_page_token",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub start_page_token: Option<String>,
    #[serde(
        rename = "nextPageToken",
        alias = "next_page_token",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub next_page_token: Option<String>,
    #[serde(
        rename = "newStartPageToken",
        alias = "new_start_page_token",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub new_start_page_token: Option<String>,
    #[serde(default)]
    pub changes: Vec<DriveChange>,
}

fn deserialize_u64_or_string<'de, D>(deserializer: D) -> Result<u64, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum NumOrStr {
        Num(u64),
        Str(String),
    }

    match Option::<NumOrStr>::deserialize(deserializer)? {
        None => Ok(0),
        Some(NumOrStr::Num(v)) => Ok(v),
        Some(NumOrStr::Str(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                Ok(0)
            } else {
                trimmed.parse::<u64>().map_err(serde::de::Error::custom)
            }
        }
    }
}

fn deserialize_opt_u64_or_string<'de, D>(deserializer: D) -> Result<Option<u64>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum NumOrStr {
        Num(u64),
        Str(String),
    }

    match Option::<NumOrStr>::deserialize(deserializer)? {
        None => Ok(None),
        Some(NumOrStr::Num(v)) => Ok(Some(v)),
        Some(NumOrStr::Str(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                Ok(None)
            } else {
                trimmed
                    .parse::<u64>()
                    .map(Some)
                    .map_err(serde::de::Error::custom)
            }
        }
    }
}

/// Google Drive API v3 `Revision` resource returned by `revisions.list` / `revisions.get`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DriveRevision {
    pub id: String,
    #[serde(rename = "mimeType", alias = "mime_type", default)]
    pub mime_type: String,
    #[serde(rename = "modifiedTime", alias = "modified_time", default)]
    pub modified_time: String,
    #[serde(rename = "keepForever", alias = "keep_forever", default)]
    pub keep_forever: bool,
    #[serde(
        rename = "md5Checksum",
        alias = "md5_checksum",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub md5_checksum: Option<String>,
    #[serde(default, deserialize_with = "deserialize_u64_or_string")]
    pub size: u64,
    #[serde(
        rename = "originalFilename",
        alias = "original_filename",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub original_filename: Option<String>,
}

/// Google Drive API v3 `about.storageQuota` resource.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct StorageQuota {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_opt_u64_or_string"
    )]
    pub limit: Option<u64>,
    #[serde(default, deserialize_with = "deserialize_u64_or_string")]
    pub usage: u64,
    #[serde(
        rename = "usageInDrive",
        alias = "usage_in_drive",
        default,
        deserialize_with = "deserialize_u64_or_string"
    )]
    pub usage_in_drive: u64,
    #[serde(
        rename = "usageInDriveTrash",
        alias = "usage_in_drive_trash",
        default,
        deserialize_with = "deserialize_u64_or_string"
    )]
    pub usage_in_drive_trash: u64,
}

impl StorageQuota {
    /// Returns remaining bytes under `limit`, or `None` for unlimited accounts.
    pub fn available_bytes(&self) -> Option<u64> {
        self.limit.map(|l| l.saturating_sub(self.usage))
    }

    /// Returns `true` when `limit` is finite and `usage >= limit`.
    pub fn is_exhausted(&self) -> bool {
        self.limit.is_some_and(|l| self.usage >= l)
    }

    /// Returns quota utilization percentage (`0.0..=100.0+`), or `None` if unlimited or limit is 0.
    pub fn usage_pct(&self) -> Option<f64> {
        self.limit.and_then(|l| {
            if l == 0 {
                None
            } else {
                Some((self.usage as f64) * 100.0 / (l as f64))
            }
        })
    }
}

/// Google Drive API v3 `about.user` summary.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct AboutUser {
    #[serde(
        rename = "displayName",
        alias = "display_name",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub display_name: Option<String>,
    #[serde(
        rename = "emailAddress",
        alias = "email_address",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub email_address: Option<String>,
}

/// Google Drive API v3 `GET /drive/v3/about?fields=storageQuota,user` response.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct AboutInfo {
    #[serde(rename = "storageQuota", alias = "storage_quota", default)]
    pub storage_quota: StorageQuota,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<AboutUser>,
}

/// Strategy for resolving a tracked sync conflict via `google-drive-desktop-rs resolve`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case")]
pub enum ConflictResolutionStrategy {
    /// Promote the preserved local conflict copy to the canonical path & Drive v3 file.
    KeepLocal,
    /// Keep the canonical remote file and remove the preserved local conflict copy.
    KeepRemote,
    /// Keep both files cleanly tracked on disk and Drive v3 and clear the conflict flag.
    KeepBoth,
}

impl ConflictResolutionStrategy {
    /// Canonical kebab-case CLI/storage name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::KeepLocal => "keep-local",
            Self::KeepRemote => "keep-remote",
            Self::KeepBoth => "keep-both",
        }
    }

    /// Parses a strategy string (`keep-local`, `keep-remote`, `keep-both`, or snake_case aliases).
    pub fn parse_str(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "keep-local" | "keep_local" | "local" => Some(Self::KeepLocal),
            "keep-remote" | "keep_remote" | "remote" => Some(Self::KeepRemote),
            "keep-both" | "keep_both" | "both" => Some(Self::KeepBoth),
            _ => None,
        }
    }
}

/// Maximum UTF-8 byte length of `key + value` for a Google Drive v3 `appProperties` or `properties` entry.
pub const MAX_DRIVE_PROPERTY_BYTES: usize = 124;
/// Maximum number of private `appProperties` keys per file per app in Drive API v3.
pub const MAX_DRIVE_APP_PROPERTIES: usize = 30;
/// Maximum number of public `properties` keys per file in Drive API v3.
pub const MAX_DRIVE_PUBLIC_PROPERTIES: usize = 30;
/// Maximum combined custom properties per file in Drive API v3.
pub const MAX_DRIVE_TOTAL_PROPERTIES: usize = 100;

/// Google Drive API v3 `User` / author object embedded in comments and replies.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct CommentAuthor {
    #[serde(
        rename = "displayName",
        alias = "display_name",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub display_name: String,
    #[serde(
        rename = "emailAddress",
        alias = "email_address",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub email_address: Option<String>,
    #[serde(default)]
    pub me: bool,
}

/// Google Drive API v3 `Comment.quotedFileContent` snippet anchored inside a Workspace document.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct QuotedFileContent {
    #[serde(
        rename = "mimeType",
        alias = "mime_type",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub mime_type: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub value: String,
}

/// Google Drive API v3 `Reply` resource nested inside a [`DriveComment`].
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct DriveReply {
    pub id: String,
    #[serde(
        rename = "createdTime",
        alias = "created_time",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub created_time: String,
    #[serde(
        rename = "modifiedTime",
        alias = "modified_time",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub modified_time: String,
    #[serde(default)]
    pub author: CommentAuthor,
    #[serde(default)]
    pub content: String,
    #[serde(
        rename = "htmlContent",
        alias = "html_content",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub html_content: Option<String>,
    #[serde(default)]
    pub deleted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
}

/// Google Drive API v3 `Comment` resource returned by `comments.list`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct DriveComment {
    pub id: String,
    #[serde(
        rename = "createdTime",
        alias = "created_time",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub created_time: String,
    #[serde(
        rename = "modifiedTime",
        alias = "modified_time",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub modified_time: String,
    #[serde(default)]
    pub author: CommentAuthor,
    #[serde(default)]
    pub content: String,
    #[serde(
        rename = "htmlContent",
        alias = "html_content",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub html_content: Option<String>,
    #[serde(default)]
    pub resolved: bool,
    #[serde(default)]
    pub deleted: bool,
    #[serde(
        rename = "quotedFileContent",
        alias = "quoted_file_content",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub quoted_file_content: Option<QuotedFileContent>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub replies: Vec<DriveReply>,
}

/// Google Drive API v3 `LabelField` value inside `File.labelInfo`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct DriveLabelField {
    pub id: String,
    #[serde(
        rename = "valueType",
        alias = "value_type",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub value_type: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub values: Vec<String>,
}

/// Google Drive API v3 `Label` attached to a file.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct DriveLabel {
    pub id: String,
    #[serde(
        rename = "revisionId",
        alias = "revision_id",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub revision_id: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub fields: BTreeMap<String, DriveLabelField>,
}

/// Google Drive API v3 `File.labelInfo` container.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct DriveLabelInfo {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub labels: Vec<DriveLabel>,
}

/// Request item for `POST /drive/v3/files/{fileId}/modifyLabels`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct LabelModification {
    #[serde(rename = "labelId", alias = "label_id")]
    pub label_id: String,
    #[serde(rename = "removeLabel", alias = "remove_label", default)]
    pub remove_label: bool,
    #[serde(
        rename = "fieldModifications",
        alias = "field_modifications",
        default,
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub field_modifications: BTreeMap<String, DriveLabelField>,
}

/// Validates Google Drive API v3 custom property limits for `appProperties` and `properties`.
///
/// Enforces:
/// - Non-empty keys
/// - `key.len() + value.len() <= 124` UTF-8 bytes per entry
/// - At most 30 `appProperties`, 30 `properties`, and 100 combined entries
pub fn validate_drive_properties(
    app_properties: &BTreeMap<String, String>,
    properties: &BTreeMap<String, String>,
) -> Result<(), GDriveError> {
    if app_properties.len() > MAX_DRIVE_APP_PROPERTIES {
        return Err(GDriveError::InvalidConfig(format!(
            "appProperties count {} exceeds Drive v3 limit of {MAX_DRIVE_APP_PROPERTIES}",
            app_properties.len()
        )));
    }
    if properties.len() > MAX_DRIVE_PUBLIC_PROPERTIES {
        return Err(GDriveError::InvalidConfig(format!(
            "properties count {} exceeds Drive v3 limit of {MAX_DRIVE_PUBLIC_PROPERTIES}",
            properties.len()
        )));
    }
    let combined = app_properties.len().saturating_add(properties.len());
    if combined > MAX_DRIVE_TOTAL_PROPERTIES {
        return Err(GDriveError::InvalidConfig(format!(
            "combined properties count {combined} exceeds Drive v3 limit of {MAX_DRIVE_TOTAL_PROPERTIES}"
        )));
    }
    for (scope, map) in [
        ("appProperties", app_properties),
        ("properties", properties),
    ] {
        for (k, v) in map {
            if k.is_empty() {
                return Err(GDriveError::InvalidConfig(format!(
                    "{scope} contains an empty key"
                )));
            }
            let total_bytes = k.len().saturating_add(v.len());
            if total_bytes > MAX_DRIVE_PROPERTY_BYTES {
                return Err(GDriveError::InvalidConfig(format!(
                    "{scope} entry {k:?} is {total_bytes} UTF-8 bytes (max {MAX_DRIVE_PROPERTY_BYTES})"
                )));
            }
        }
    }
    Ok(())
}

/// Computes a deterministic Drive API v3 property patch map transitioning `current` to `desired`.
///
/// Keys present in `desired` with a new or changed value map to `Some(val)`.
/// Keys present in `current` but absent from `desired` map to `None` (serialized as JSON `null`
/// to delete the property on Drive v3).
pub fn diff_properties(
    current: &BTreeMap<String, String>,
    desired: &BTreeMap<String, String>,
) -> BTreeMap<String, Option<String>> {
    let mut patch = BTreeMap::new();
    for (k, v) in desired {
        if current.get(k) != Some(v) {
            patch.insert(k.clone(), Some(v.clone()));
        }
    }
    for k in current.keys() {
        if !desired.contains_key(k) {
            patch.insert(k.clone(), None);
        }
    }
    patch
}

/// Google Drive API v3 Permission grantee type (`/drive/v3/files/{fileId}/permissions`).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "camelCase")]
pub enum PermissionType {
    User,
    Group,
    Domain,
    Anyone,
}

impl PermissionType {
    /// Canonical Drive API v3 string representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Group => "group",
            Self::Domain => "domain",
            Self::Anyone => "anyone",
        }
    }

    /// Parses a Drive v3 permission type string case-insensitively.
    pub fn parse_str(raw: &str) -> Result<Self, GDriveError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "user" => Ok(Self::User),
            "group" => Ok(Self::Group),
            "domain" => Ok(Self::Domain),
            "anyone" => Ok(Self::Anyone),
            other => Err(GDriveError::InvalidPermission(format!(
                "unsupported permission type {other:?} (expected user, group, domain, or anyone)"
            ))),
        }
    }
}

/// Google Drive API v3 Permission role (`/drive/v3/files/{fileId}/permissions`).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "camelCase")]
pub enum PermissionRole {
    Reader,
    Commenter,
    Writer,
    FileOrganizer,
    Organizer,
    Owner,
}

impl PermissionRole {
    /// Canonical Drive API v3 string representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Reader => "reader",
            Self::Commenter => "commenter",
            Self::Writer => "writer",
            Self::FileOrganizer => "fileOrganizer",
            Self::Organizer => "organizer",
            Self::Owner => "owner",
        }
    }

    /// Parses a Drive v3 permission role string (camelCase or kebab-case).
    pub fn parse_str(raw: &str) -> Result<Self, GDriveError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "reader" => Ok(Self::Reader),
            "commenter" => Ok(Self::Commenter),
            "writer" => Ok(Self::Writer),
            "fileorganizer" | "file-organizer" | "file_organizer" => Ok(Self::FileOrganizer),
            "organizer" => Ok(Self::Organizer),
            "owner" => Ok(Self::Owner),
            other => Err(GDriveError::InvalidPermission(format!(
                "unsupported permission role {other:?} (expected reader, commenter, writer, fileOrganizer, organizer, or owner)"
            ))),
        }
    }
}

/// Google Drive API v3 `Permission` resource returned by `permissions.list` / `permissions.create`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct DrivePermission {
    pub id: String,
    #[serde(rename = "type", alias = "permission_type")]
    pub permission_type: PermissionType,
    pub role: PermissionRole,
    #[serde(
        rename = "emailAddress",
        alias = "email_address",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub email_address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    #[serde(
        rename = "displayName",
        alias = "display_name",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub display_name: Option<String>,
    #[serde(
        rename = "allowFileDiscovery",
        alias = "allow_file_discovery",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub allow_file_discovery: Option<bool>,
}

/// Request payload for `POST /drive/v3/files/{fileId}/permissions`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PermissionGrantRequest {
    #[serde(rename = "type", alias = "permission_type")]
    pub permission_type: PermissionType,
    pub role: PermissionRole,
    #[serde(
        rename = "emailAddress",
        alias = "email_address",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub email_address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    #[serde(
        rename = "allowFileDiscovery",
        alias = "allow_file_discovery",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub allow_file_discovery: Option<bool>,
}

impl PermissionGrantRequest {
    /// Validates Drive API v3 permission invariants prior to sending over HTTP.
    pub fn validate(&self) -> Result<(), GDriveError> {
        match self.permission_type {
            PermissionType::User | PermissionType::Group => {
                let email = self
                    .email_address
                    .as_deref()
                    .map(str::trim)
                    .unwrap_or_default();
                if email.is_empty() || !email.contains('@') {
                    return Err(GDriveError::InvalidPermission(format!(
                        "permission type {:?} requires a valid emailAddress",
                        self.permission_type.as_str()
                    )));
                }
            }
            PermissionType::Domain => {
                let dom = self.domain.as_deref().map(str::trim).unwrap_or_default();
                if dom.is_empty() || !dom.contains('.') {
                    return Err(GDriveError::InvalidPermission(
                        "permission type \"domain\" requires a valid domain (e.g. example.com)"
                            .to_string(),
                    ));
                }
                if self.role == PermissionRole::Owner {
                    return Err(GDriveError::InvalidPermission(
                        "cannot grant owner role to a domain".to_string(),
                    ));
                }
            }
            PermissionType::Anyone => {
                if matches!(
                    self.role,
                    PermissionRole::Owner
                        | PermissionRole::Organizer
                        | PermissionRole::FileOrganizer
                ) {
                    return Err(GDriveError::InvalidPermission(format!(
                        "cannot grant {:?} role to \"anyone\"",
                        self.role.as_str()
                    )));
                }
            }
        }
        Ok(())
    }
}
