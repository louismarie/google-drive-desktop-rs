use crate::error::GDriveError;
use crate::model::{
    DriveComment, MIME_GOOGLE_DOC, MIME_GOOGLE_DRAWING, MIME_GOOGLE_FORM, MIME_GOOGLE_SHEET,
    MIME_GOOGLE_SLIDES,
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

/// Static specification of a supported Google Workspace export target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExportFormatSpec {
    pub extension: &'static str,
    pub mime_type: &'static str,
}

const DOC_EXPORTS: &[ExportFormatSpec] = &[
    ExportFormatSpec {
        extension: "docx",
        mime_type: "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    },
    ExportFormatSpec {
        extension: "pdf",
        mime_type: "application/pdf",
    },
    ExportFormatSpec {
        extension: "md",
        mime_type: "text/markdown",
    },
    ExportFormatSpec {
        extension: "txt",
        mime_type: "text/plain",
    },
    ExportFormatSpec {
        extension: "odt",
        mime_type: "application/vnd.oasis.opendocument.text",
    },
    ExportFormatSpec {
        extension: "rtf",
        mime_type: "application/rtf",
    },
    ExportFormatSpec {
        extension: "html",
        mime_type: "text/html",
    },
];

const SHEET_EXPORTS: &[ExportFormatSpec] = &[
    ExportFormatSpec {
        extension: "xlsx",
        mime_type: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    },
    ExportFormatSpec {
        extension: "csv",
        mime_type: "text/csv",
    },
    ExportFormatSpec {
        extension: "ods",
        mime_type: "application/vnd.oasis.opendocument.spreadsheet",
    },
    ExportFormatSpec {
        extension: "pdf",
        mime_type: "application/pdf",
    },
    ExportFormatSpec {
        extension: "tsv",
        mime_type: "text/tab-separated-values",
    },
];

const SLIDES_EXPORTS: &[ExportFormatSpec] = &[
    ExportFormatSpec {
        extension: "pptx",
        mime_type: "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    },
    ExportFormatSpec {
        extension: "pdf",
        mime_type: "application/pdf",
    },
    ExportFormatSpec {
        extension: "odp",
        mime_type: "application/vnd.oasis.opendocument.presentation",
    },
    ExportFormatSpec {
        extension: "txt",
        mime_type: "text/plain",
    },
];

const DRAWING_EXPORTS: &[ExportFormatSpec] = &[
    ExportFormatSpec {
        extension: "svg",
        mime_type: "image/svg+xml",
    },
    ExportFormatSpec {
        extension: "png",
        mime_type: "image/png",
    },
    ExportFormatSpec {
        extension: "jpg",
        mime_type: "image/jpeg",
    },
    ExportFormatSpec {
        extension: "pdf",
        mime_type: "application/pdf",
    },
];

const FORM_EXPORTS: &[ExportFormatSpec] = &[ExportFormatSpec {
    extension: "pdf",
    mime_type: "application/pdf",
}];

/// Returns the complete supported Google Drive API v3 export matrix for `kind`.
pub fn supported_export_formats(kind: WorkspaceKind) -> &'static [ExportFormatSpec] {
    match kind {
        WorkspaceKind::Document => DOC_EXPORTS,
        WorkspaceKind::Spreadsheet => SHEET_EXPORTS,
        WorkspaceKind::Presentation => SLIDES_EXPORTS,
        WorkspaceKind::Drawing => DRAWING_EXPORTS,
        WorkspaceKind::Form => FORM_EXPORTS,
    }
}

/// Resolves an [`ExportFormat`] from the official matrix for `(kind, extension)` (e.g. `md`, `csv`, `ods`, `png`).
pub fn export_format_for_extension(kind: WorkspaceKind, extension: &str) -> Option<ExportFormat> {
    let clean = extension.trim().trim_start_matches('.');
    supported_export_formats(kind)
        .iter()
        .find(|spec| spec.extension.eq_ignore_ascii_case(clean))
        .map(|spec| ExportFormat {
            extension: spec.extension.to_string(),
            mime_type: spec.mime_type.to_string(),
        })
}

/// Returns `true` if `export_mime` is a supported export target for `kind`.
pub fn is_supported_export_mime(kind: WorkspaceKind, export_mime: &str) -> bool {
    supported_export_formats(kind)
        .iter()
        .any(|spec| spec.mime_type.eq_ignore_ascii_case(export_mime))
}

/// Maps a native Drive for Desktop stub extension (`gdoc`, `gsheet`, `gslides`, `gdraw`, `gform`)
/// back to its [`WorkspaceKind`].
pub fn workspace_kind_from_stub_extension(ext: &str) -> Option<WorkspaceKind> {
    match ext
        .trim()
        .trim_start_matches('.')
        .to_ascii_lowercase()
        .as_str()
    {
        "gdoc" => Some(WorkspaceKind::Document),
        "gsheet" => Some(WorkspaceKind::Spreadsheet),
        "gslides" => Some(WorkspaceKind::Presentation),
        "gdraw" => Some(WorkspaceKind::Drawing),
        "gform" => Some(WorkspaceKind::Form),
        _ => None,
    }
}

/// Bidirectional upload conversion hint (`convert: true` MIME mapping for local files uploaded into
/// Google Drive as native Workspace documents).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UploadConversionHint {
    pub source_extension: String,
    pub source_mime_type: String,
    pub target_workspace_kind: WorkspaceKind,
    pub target_mime_type: String,
    pub stripped_remote_name: String,
    pub convert: bool,
}

/// Resolves Google Drive upload conversion hints when `convert == true` for a local filename.
///
/// Maps Office/Markdown/CSV/ODS/SVG/PNG files into their native Google Workspace target MIME types
/// (`Docs`, `Sheets`, `Slides`, `Drawings`) while preserving the exact source upload MIME type for
/// `X-Upload-Content-Type`.
pub fn resolve_upload_conversion(
    local_file_name: &str,
    convert: bool,
) -> Option<UploadConversionHint> {
    if !convert {
        return None;
    }
    let (stem, ext) = local_file_name.rsplit_once('.')?;
    let ext_lower = ext.to_ascii_lowercase();
    let (source_mime, kind) = match ext_lower.as_str() {
        "docx" => (
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            WorkspaceKind::Document,
        ),
        "doc" => ("application/msword", WorkspaceKind::Document),
        "odt" => (
            "application/vnd.oasis.opendocument.text",
            WorkspaceKind::Document,
        ),
        "rtf" => ("application/rtf", WorkspaceKind::Document),
        "md" | "markdown" => ("text/markdown", WorkspaceKind::Document),
        "txt" => ("text/plain", WorkspaceKind::Document),
        "html" | "htm" => ("text/html", WorkspaceKind::Document),
        "xlsx" => (
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            WorkspaceKind::Spreadsheet,
        ),
        "xls" => ("application/vnd.ms-excel", WorkspaceKind::Spreadsheet),
        "csv" => ("text/csv", WorkspaceKind::Spreadsheet),
        "ods" => (
            "application/vnd.oasis.opendocument.spreadsheet",
            WorkspaceKind::Spreadsheet,
        ),
        "tsv" => ("text/tab-separated-values", WorkspaceKind::Spreadsheet),
        "pptx" => (
            "application/vnd.openxmlformats-officedocument.presentationml.presentation",
            WorkspaceKind::Presentation,
        ),
        "ppt" => ("application/vnd.ms-powerpoint", WorkspaceKind::Presentation),
        "odp" => (
            "application/vnd.oasis.opendocument.presentation",
            WorkspaceKind::Presentation,
        ),
        "svg" => ("image/svg+xml", WorkspaceKind::Drawing),
        "png" => ("image/png", WorkspaceKind::Drawing),
        "jpg" | "jpeg" => ("image/jpeg", WorkspaceKind::Drawing),
        _ => return None,
    };

    let stripped = if stem.is_empty() {
        local_file_name.to_string()
    } else {
        stem.to_string()
    };

    Some(UploadConversionHint {
        source_extension: ext_lower,
        source_mime_type: source_mime.to_string(),
        target_workspace_kind: kind,
        target_mime_type: kind.mime_type().to_string(),
        stripped_remote_name: stripped,
        convert: true,
    })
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

    /// Portable text/open-format preset (`Docs -> md`, `Sheets -> csv`, `Slides -> pdf`, `Drawings -> png`, `Forms -> pdf`).
    pub fn portable_export() -> Self {
        let mut formats = BTreeMap::new();
        for (kind, ext) in [
            (WorkspaceKind::Document, "md"),
            (WorkspaceKind::Spreadsheet, "csv"),
            (WorkspaceKind::Presentation, "pdf"),
            (WorkspaceKind::Drawing, "png"),
            (WorkspaceKind::Form, "pdf"),
        ] {
            if let Some(fmt) = export_format_for_extension(kind, ext) {
                formats.insert(kind, fmt);
            }
        }
        Self::Export { formats }
    }

    /// OpenDocument/PDF preset (`Docs -> pdf`, `Sheets -> ods`, `Slides -> pdf`, `Drawings -> svg`, `Forms -> pdf`).
    pub fn open_format_export() -> Self {
        let mut formats = BTreeMap::new();
        for (kind, ext) in [
            (WorkspaceKind::Document, "pdf"),
            (WorkspaceKind::Spreadsheet, "ods"),
            (WorkspaceKind::Presentation, "pdf"),
            (WorkspaceKind::Drawing, "svg"),
            (WorkspaceKind::Form, "pdf"),
        ] {
            if let Some(fmt) = export_format_for_extension(kind, ext) {
                formats.insert(kind, fmt);
            }
        }
        Self::Export { formats }
    }

    /// Builder helper to override the target export extension for a single [`WorkspaceKind`].
    pub fn with_extension_override(
        self,
        kind: WorkspaceKind,
        extension: &str,
    ) -> Result<Self, GDriveError> {
        let fmt = export_format_for_extension(kind, extension).ok_or_else(|| {
            GDriveError::InvalidConfig(format!(
                "unsupported export extension {extension:?} for workspace kind {kind:?}"
            ))
        })?;
        let mut formats = match self {
            Self::Export { formats } => formats,
            Self::StubLink => BTreeMap::new(),
        };
        formats.insert(kind, fmt);
        Ok(Self::Export { formats })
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_key: Option<String>,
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
    render_workspace_stub_with_meta(file_id, kind, None, None)
}

/// Builds a deterministic `.gdoc`/`.gsheet`/`.gslides` JSON stub including optional account email
/// and Drive `resource_key` (Google Drive for Desktop parity).
pub fn render_workspace_stub_with_meta(
    file_id: &str,
    kind: WorkspaceKind,
    email: Option<String>,
    resource_key: Option<String>,
) -> Result<String, GDriveError> {
    if file_id.trim().is_empty() {
        return Err(GDriveError::InvalidFileId(file_id.to_string()));
    }
    let stub = WorkspaceStub {
        doc_id: file_id.to_string(),
        url: kind.web_url(file_id),
        mime_type: kind.mime_type().to_string(),
        email,
        resource_key,
    };
    Ok(serde_json::to_string(&stub)?)
}

/// Parses and validates a `.gdoc`/`.gsheet`/`.gslides`/`.gdraw`/`.gform` JSON stub file.
pub fn parse_workspace_stub(raw: &str) -> Result<WorkspaceStub, GDriveError> {
    let stub: WorkspaceStub = serde_json::from_str(raw)?;
    if stub.doc_id.trim().is_empty() {
        return Err(GDriveError::InvalidFileId(stub.doc_id));
    }
    if WorkspaceKind::from_mime(&stub.mime_type).is_none() {
        return Err(GDriveError::Protocol(format!(
            "workspace stub has unsupported mime_type: {}",
            stub.mime_type
        )));
    }
    Ok(stub)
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

/// Output format for exporting Drive v3 comments alongside Workspace documents.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CommentExportFormat {
    /// Human-readable Markdown sidecar (`<doc>.comments.md`).
    #[default]
    Markdown,
    /// Structured JSON sidecar (`<doc>.comments.json`).
    Json,
}

impl CommentExportFormat {
    /// Sidecar filename suffix for this comment export format.
    pub const fn sidecar_suffix(self) -> &'static str {
        match self {
            Self::Markdown => ".comments.md",
            Self::Json => ".comments.json",
        }
    }
}

/// Filter options for Drive v3 comments export.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct CommentExportOptions {
    /// Include resolved comments in the exported sidecar (default `true`).
    #[serde(default = "default_true")]
    pub include_resolved: bool,
    /// Include deleted comments/replies in the exported sidecar (default `false`).
    #[serde(default)]
    pub include_deleted: bool,
}

fn default_true() -> bool {
    true
}

impl Default for CommentExportOptions {
    fn default() -> Self {
        Self {
            include_resolved: true,
            include_deleted: false,
        }
    }
}

/// Structured JSON sidecar bundle for exported Drive v3 document comments.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CommentsExportBundle {
    pub file_id: String,
    pub total_comments: usize,
    pub unresolved_count: usize,
    pub resolved_count: usize,
    pub total_replies: usize,
    pub comments: Vec<DriveComment>,
}

/// Computes the deterministic sidecar path for comments exported alongside `doc_local_path`.
///
/// Examples:
/// - `My Drive/Spec.docx` + `Markdown` -> `My Drive/Spec.comments.md`
/// - `My Drive/Spec.gdoc` + `Json` -> `My Drive/Spec.comments.json`
/// - `Notes` + `Markdown` -> `Notes.comments.md`
pub fn comments_sidecar_path(doc_local_path: &str, format: CommentExportFormat) -> String {
    let suffix = format.sidecar_suffix();
    let (dir_prefix, file_name) = match doc_local_path.rsplit_once('/') {
        Some((dir, name)) => (Some(dir), name),
        None => (None, doc_local_path),
    };
    let stem = match file_name.rsplit_once('.') {
        Some((s, _)) if !s.is_empty() => s,
        _ => file_name,
    };
    let sidecar_name = format!("{stem}{suffix}");
    match dir_prefix {
        Some(dir) if !dir.is_empty() => format!("{dir}/{sidecar_name}"),
        _ => sidecar_name,
    }
}

/// Filters and deterministically sorts Drive v3 comments + nested replies according to `opts`.
pub fn filter_and_sort_comments(
    comments: &[DriveComment],
    opts: &CommentExportOptions,
) -> Vec<DriveComment> {
    let mut filtered: Vec<DriveComment> = comments
        .iter()
        .filter(|c| {
            if !opts.include_deleted && c.deleted {
                return false;
            }
            if !opts.include_resolved && c.resolved {
                return false;
            }
            true
        })
        .cloned()
        .map(|mut c| {
            if !opts.include_deleted {
                c.replies.retain(|r| !r.deleted);
            }
            c.replies.sort_by(|a, b| {
                a.created_time
                    .cmp(&b.created_time)
                    .then_with(|| a.id.cmp(&b.id))
            });
            c
        })
        .collect();

    filtered.sort_by(|a, b| {
        a.created_time
            .cmp(&b.created_time)
            .then_with(|| a.id.cmp(&b.id))
    });
    filtered
}

/// Renders a deterministic Markdown comments sidecar preserving unresolved/resolved state,
/// quoted passages, authors, timestamps, and nested replies.
pub fn render_comments_markdown(
    doc_name: &str,
    file_id: &str,
    comments: &[DriveComment],
    opts: &CommentExportOptions,
) -> String {
    let sorted = filter_and_sort_comments(comments, opts);
    let unresolved = sorted.iter().filter(|c| !c.resolved).count();
    let resolved = sorted.iter().filter(|c| c.resolved).count();

    let mut out = String::new();
    out.push_str(&format!("# Comments — {doc_name}\n\n"));
    out.push_str(&format!(
        "- File ID: `{file_id}`\n- Unresolved: `{unresolved}`\n- Resolved: `{resolved}`\n\n"
    ));

    for c in &sorted {
        let badge = if c.resolved { "RESOLVED" } else { "OPEN" };
        let author = if c.author.display_name.is_empty() {
            "Unknown"
        } else {
            c.author.display_name.as_str()
        };
        out.push_str(&format!(
            "## [{badge}] {} — {author} ({})\n\n",
            c.id, c.created_time
        ));
        if let Some(ref quoted) = c.quoted_file_content {
            if !quoted.value.is_empty() {
                out.push_str(&format!("> {}\n\n", quoted.value));
            }
        }
        out.push_str(&c.content);
        out.push_str("\n\n");
        for r in &c.replies {
            let r_author = if r.author.display_name.is_empty() {
                "Unknown"
            } else {
                r.author.display_name.as_str()
            };
            let action_tag = r
                .action
                .as_deref()
                .map(|a| format!(" [{a}]"))
                .unwrap_or_default();
            out.push_str(&format!(
                "- **{r_author}** ({}){action_tag}: {}\n",
                r.created_time, r.content
            ));
        }
        if !c.replies.is_empty() {
            out.push('\n');
        }
    }
    out
}

/// Renders a deterministic JSON comments sidecar bundle (`CommentsExportBundle`).
pub fn render_comments_json(
    file_id: &str,
    comments: &[DriveComment],
    opts: &CommentExportOptions,
) -> Result<String, GDriveError> {
    let sorted = filter_and_sort_comments(comments, opts);
    let unresolved_count = sorted.iter().filter(|c| !c.resolved).count();
    let resolved_count = sorted.iter().filter(|c| c.resolved).count();
    let total_replies = sorted.iter().map(|c| c.replies.len()).sum();
    let bundle = CommentsExportBundle {
        file_id: file_id.to_string(),
        total_comments: sorted.len(),
        unresolved_count,
        resolved_count,
        total_replies,
        comments: sorted,
    };
    Ok(serde_json::to_string_pretty(&bundle)?)
}
