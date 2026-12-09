use crate::error::GDriveError;
use crate::model::{
    MIME_GOOGLE_DOC, MIME_GOOGLE_DRAWING, MIME_GOOGLE_FORM, MIME_GOOGLE_SHEET, MIME_GOOGLE_SLIDES,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Supported Google Workspace native virtual document kinds.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "snake_case")]
pub enum WorkspaceKind {
    Document,
    Spreadsheet,
    Presentation,
    Drawing,
    Form,
}

impl WorkspaceKind {
    /// Classifies a Google Drive MIME type into a `WorkspaceKind`, if applicable.
    pub fn from_mime(mime_type: &str) -> Option<Self> {
        match mime_type {
            MIME_GOOGLE_DOC => Some(Self::Document),
            MIME_GOOGLE_SHEET => Some(Self::Spreadsheet),
            MIME_GOOGLE_SLIDES => Some(Self::Presentation),
            MIME_GOOGLE_DRAWING => Some(Self::Drawing),
            MIME_GOOGLE_FORM => Some(Self::Form),
            _ => None,
        }
    }

    /// Canonical Google Drive MIME type for this Workspace kind.
    pub fn mime_type(self) -> &'static str {
        match self {
            Self::Document => MIME_GOOGLE_DOC,
            Self::Spreadsheet => MIME_GOOGLE_SHEET,
            Self::Presentation => MIME_GOOGLE_SLIDES,
            Self::Drawing => MIME_GOOGLE_DRAWING,
            Self::Form => MIME_GOOGLE_FORM,
        }
    }

    /// Native Drive for Desktop stub extension.
    pub fn stub_extension(self) -> &'static str {
        match self {
            Self::Document => "gdoc",
            Self::Spreadsheet => "gsheet",
            Self::Presentation => "gslides",
            Self::Drawing => "gdraw",
            Self::Form => "gform",
        }
    }

    /// Canonical browser URL for opening this Google Workspace file by `fileId`.
    pub fn web_url(self, file_id: &str) -> String {
        match self {
            Self::Document => format!("https://docs.google.com/document/d/{file_id}/edit"),
            Self::Spreadsheet => format!("https://docs.google.com/spreadsheets/d/{file_id}/edit"),
            Self::Presentation => format!("https://docs.google.com/presentation/d/{file_id}/edit"),
            Self::Drawing => format!("https://docs.google.com/drawings/d/{file_id}/edit"),
            Self::Form => format!("https://docs.google.com/forms/d/{file_id}/edit"),
        }
    }
}

/// Target export format for Google Workspace files when export mode is enabled.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct ExportFormat {
    pub extension: String,
    #[serde(rename = "mimeType", alias = "mime_type")]
    pub mime_type: String,
}

/// Controls how Google Workspace native documents materialize on the local filesystem.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum WorkspacePolicy {
    /// Google Drive for Desktop default: `.gdoc`/`.gsheet`/`.gslides`/`.gdraw`/`.gform` JSON stubs.
    #[default]
    StubLink,
    /// Export Workspace docs into portable Office/PDF/SVG files via configurable MIME map.
    Export {
        #[serde(default)]
        formats: BTreeMap<WorkspaceKind, ExportFormat>,
    },
}

impl WorkspacePolicy {
    /// Standard Office/PDF export preset (`.docx`, `.xlsx`, `.pptx`, `.svg`, `.pdf`).
    pub fn office_export() -> Self {
        let mut formats = BTreeMap::new();
        formats.insert(
            WorkspaceKind::Document,
            ExportFormat {
                extension: "docx".to_string(),
                mime_type:
                    "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
                        .to_string(),
            },
        );
        formats.insert(
            WorkspaceKind::Spreadsheet,
            ExportFormat {
                extension: "xlsx".to_string(),
                mime_type: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
                    .to_string(),
            },
        );
        formats.insert(
            WorkspaceKind::Presentation,
            ExportFormat {
                extension: "pptx".to_string(),
                mime_type:
                    "application/vnd.openxmlformats-officedocument.presentationml.presentation"
                        .to_string(),
            },
        );
        formats.insert(
            WorkspaceKind::Drawing,
            ExportFormat {
                extension: "svg".to_string(),
                mime_type: "image/svg+xml".to_string(),
            },
        );
        formats.insert(
            WorkspaceKind::Form,
            ExportFormat {
                extension: "pdf".to_string(),
                mime_type: "application/pdf".to_string(),
            },
        );
        Self::Export { formats }
    }

    /// Resolves the local extension and optional export MIME for a given `WorkspaceKind`.
    pub fn resolve_extension_and_mime(&self, kind: WorkspaceKind) -> (String, Option<String>) {
        match self {
            Self::StubLink => (kind.stub_extension().to_string(), None),
            Self::Export { formats } => {
                if let Some(fmt) = formats.get(&kind) {
                    (
                        fmt.extension.trim_start_matches('.').to_string(),
                        Some(fmt.mime_type.clone()),
                    )
                } else {
                    (kind.stub_extension().to_string(), None)
                }
            }
        }
    }
}

/// JSON content written inside `.gdoc`/`.gsheet`/`.gslides`/`.gdraw`/`.gform` stub files.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WorkspaceStub {
    pub doc_id: String,
    pub url: String,
    pub mime_type: String,
}

/// Materialized metadata for a Google Workspace virtual file.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct WorkspacePlaceholder {
    pub kind: WorkspaceKind,
    pub extension: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub export_mime_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stub_json: Option<String>,
}

/// Builds the deterministic JSON stub payload for a Workspace document.
pub fn render_workspace_stub(file_id: &str, kind: WorkspaceKind) -> Result<String, GDriveError> {
    let stub = WorkspaceStub {
        doc_id: file_id.to_string(),
        url: kind.web_url(file_id),
        mime_type: kind.mime_type().to_string(),
    };
    Ok(serde_json::to_string(&stub)?)
}

/// Builds a `WorkspacePlaceholder` if `mime_type` is a Google Workspace virtual file.
pub fn build_workspace_placeholder(
    file_id: &str,
    mime_type: &str,
    policy: &WorkspacePolicy,
) -> Result<Option<WorkspacePlaceholder>, GDriveError> {
    let Some(kind) = WorkspaceKind::from_mime(mime_type) else {
        return Ok(None);
    };
    let (extension, export_mime_type) = policy.resolve_extension_and_mime(kind);
    let stub_json = if export_mime_type.is_none() {
        Some(render_workspace_stub(file_id, kind)?)
    } else {
        None
    };
    Ok(Some(WorkspacePlaceholder {
        kind,
        extension,
        export_mime_type,
        stub_json,
    }))
}

/// Appends the Workspace file extension to a sanitized base filename if not already present.
pub fn apply_workspace_extension(
    sanitized_name: &str,
    mime_type: &str,
    policy: &WorkspacePolicy,
) -> String {
    let Some(kind) = WorkspaceKind::from_mime(mime_type) else {
        return sanitized_name.to_string();
    };
    let (ext, _) = policy.resolve_extension_and_mime(kind);
    let suffix = format!(".{ext}");
    if sanitized_name
        .to_ascii_lowercase()
        .ends_with(&suffix.to_ascii_lowercase())
    {
        sanitized_name.to_string()
    } else {
        format!("{sanitized_name}{suffix}")
    }
}
