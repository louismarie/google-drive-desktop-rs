use serde::{Deserialize, Serialize};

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

/// Google Drive API v3 Shared Drive metadata.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct SharedDrive {
    pub id: String,
    pub name: String,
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
    #[serde(default)]
    pub size: u64,
    #[serde(
        rename = "modifiedTime",
        alias = "modified_time",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub modified_time: String,
    #[serde(default)]
    pub trashed: bool,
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
            size: 0,
            modified_time: String::new(),
            trashed: false,
            drive_id: None,
            shortcut_details: None,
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
            size: 0,
            modified_time: String::new(),
            trashed: false,
            drive_id: None,
            shortcut_details: None,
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
            size: 0,
            modified_time: String::new(),
            trashed: false,
            drive_id: None,
            shortcut_details: Some(ShortcutDetails {
                target_id: target_id.into(),
                target_mime_type,
            }),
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

    /// Builder helper to set trashed flag.
    pub fn with_trashed(mut self, trashed: bool) -> Self {
        self.trashed = trashed;
        self
    }
}

impl From<&DriveItem> for DriveFile {
    fn from(item: &DriveItem) -> Self {
        Self {
            id: item.id.clone(),
            name: item.name.clone(),
            mime_type: MIME_OCTET_STREAM.to_string(),
            parents: Vec::new(),
            md5_checksum: Some(item.md5.clone()),
            size: 0,
            modified_time: String::new(),
            trashed: item.trashed,
            drive_id: None,
            shortcut_details: None,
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
