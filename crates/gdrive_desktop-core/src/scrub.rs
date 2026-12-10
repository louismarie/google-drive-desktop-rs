use crate::cache::render_cloud_stub;
use crate::cas::CasStore;
use crate::db::SyncDb;
use crate::error::GDriveError;
use crate::http_drive::{
    hash_file_md5_and_sha256, write_bytes_atomically, DownloadResumeRequest, DriveHttpClient,
};
use crate::model::{FileResidency, MIME_FOLDER, MIME_SHORTCUT};
use crate::security::confine_relative_path;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// Classification of an on-disk or CAS integrity defect detected by [`run_scrub`].
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum ScrubDefectKind {
    MissingOnDisk,
    Truncated,
    Md5Mismatch,
    Sha256Mismatch,
    CasBlobCorrupt,
}

/// Detailed integrity finding emitted for a corrupt, truncated, or missing file.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScrubFinding {
    pub file_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_rel_path: Option<String>,
    pub kind: ScrubDefectKind,
    pub expected_size: u64,
    pub actual_size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_md5: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actual_md5: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actual_sha256: Option<String>,
    pub queued_for_rehydration: bool,
    pub rehydrated: bool,
}

/// Configuration options controlling [`run_scrub`].
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScrubOptions {
    /// Optional explicit CAS directory path (defaults to `<local_root>/.gdrive-cas` if present).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cas_dir: Option<PathBuf>,
    /// When `true`, quarantines corrupt CAS blobs and queues corrupt hydrated files for clean
    /// re-hydration (replacing corrupt payloads with clean `CloudStub` markers).
    #[serde(default)]
    pub repair: bool,
    /// When `true` and a live [`DriveHttpClient`] is supplied, immediately re-downloads and
    /// verifies corrupt/truncated/missing files from Drive v3 atomically (preserving `PinnedOffline`).
    #[serde(default)]
    pub rehydrate: bool,
}

/// Comprehensive bit-rot integrity scrubber report emitted by `google-drive-desktop-rs scrub`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScrubReport {
    pub healthy: bool,
    pub files_scanned: usize,
    pub files_verified_ok: usize,
    pub stubs_skipped: usize,
    pub dirty_skipped: usize,
    pub cas_blobs_scanned: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cas_blobs_corrupt: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub findings: Vec<ScrubFinding>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub queued_rehydration_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rehydrated_ids: Vec<String>,
}

/// Verifies every clean hydrated local file against SQLite WAL MD5/SHA-256 checksums and
/// optional [`CasStore`] physical blobs, flagging bit-rot/truncation and optionally queueing
/// or executing clean re-hydration from Drive v3.
///
/// Strictly protects `locally_dirty` files (never silently overwrites unsynced user edits).
pub fn run_scrub(
    local_root: &Path,
    db: &mut SyncDb,
    live_http: Option<&DriveHttpClient>,
    opts: &ScrubOptions,
) -> Result<ScrubReport, GDriveError> {
    let items = db.list_items()?;
    let mut files_scanned = 0usize;
    let mut files_verified_ok = 0usize;
    let mut stubs_skipped = 0usize;
    let mut dirty_skipped = 0usize;
    let mut findings: Vec<ScrubFinding> = Vec::new();
    let mut queued_set: BTreeSet<String> = BTreeSet::new();
    let mut rehydrated_set: BTreeSet<String> = BTreeSet::new();

    // 1. Optional CAS blob integrity verification & repair.
    let cas_path = opts.cas_dir.clone().or_else(|| {
        let candidate = local_root.join(".gdrive-cas");
        if candidate.is_dir() {
            Some(candidate)
        } else {
            None
        }
    });
    let mut cas_blobs_scanned = 0usize;
    let mut cas_blobs_corrupt: Vec<String> = Vec::new();
    let mut cas_affected_files: BTreeSet<String> = BTreeSet::new();

    if let Some(ref cdir) = cas_path {
        if cdir.is_dir() {
            let mut cas = CasStore::open(cdir)?;
            let (scanned, corrupt, affected) = cas.scrub_blobs(opts.repair || opts.rehydrate)?;
            cas_blobs_scanned = scanned;
            for obj_id in &corrupt {
                db.append_audit_event(
                    "scrub_cas_blob_corrupt",
                    None,
                    None,
                    &format!("CAS blob {obj_id} failed MD5/SHA-256 verification"),
                )?;
            }
            cas_blobs_corrupt = corrupt;
            for fid in affected {
                cas_affected_files.insert(fid);
            }
        }
    }

    // 2. Scan all hydrated local files in deterministic `file_id ASC` order.
    for item in items {
        if item.trashed
            || item.mime_type == MIME_FOLDER
            || item.mime_type == MIME_SHORTCUT
            || item.mime_type.starts_with("application/vnd.google-apps.")
        {
            continue;
        }
        if item.locally_dirty {
            dirty_skipped += 1;
            continue;
        }
        if item.residency == FileResidency::CloudStub {
            stubs_skipped += 1;
            continue;
        }
        let Some(ref rel_path) = item.local_rel_path else {
            continue;
        };

        files_scanned += 1;
        let full_path = confine_relative_path(local_root, rel_path)?;
        let expected_size = if item.cached_bytes > 0 {
            item.cached_bytes
        } else {
            item.size
        };

        let mut defect: Option<(ScrubDefectKind, u64, Option<String>, Option<String>)> = None;

        if !full_path.is_file() {
            defect = Some((ScrubDefectKind::MissingOnDisk, 0, None, None));
        } else {
            let (actual_size, actual_md5, actual_sha256) = hash_file_md5_and_sha256(&full_path)?;
            let md5_bad = item
                .md5_checksum
                .as_deref()
                .filter(|s| !s.is_empty())
                .is_some_and(|exp| !exp.eq_ignore_ascii_case(&actual_md5));
            let sha256_bad = item
                .sha256_checksum
                .as_deref()
                .filter(|s| !s.is_empty())
                .is_some_and(|exp| !exp.eq_ignore_ascii_case(&actual_sha256));
            let truncated = expected_size > 0 && actual_size < expected_size;

            if truncated {
                defect = Some((
                    ScrubDefectKind::Truncated,
                    actual_size,
                    Some(actual_md5),
                    Some(actual_sha256),
                ));
            } else if sha256_bad {
                defect = Some((
                    ScrubDefectKind::Sha256Mismatch,
                    actual_size,
                    Some(actual_md5),
                    Some(actual_sha256),
                ));
            } else if md5_bad {
                defect = Some((
                    ScrubDefectKind::Md5Mismatch,
                    actual_size,
                    Some(actual_md5),
                    Some(actual_sha256),
                ));
            } else if cas_affected_files.contains(&item.file_id) {
                defect = Some((
                    ScrubDefectKind::CasBlobCorrupt,
                    actual_size,
                    Some(actual_md5),
                    Some(actual_sha256),
                ));
            }
        }

        let Some((kind, actual_size, actual_md5, actual_sha256)) = defect else {
            files_verified_ok += 1;
            continue;
        };

        db.append_audit_event(
            "scrub_corruption_detected",
            Some(&item.file_id),
            Some(rel_path),
            &format!(
                "defect={kind:?}, expected_size={expected_size}, actual_size={actual_size}, expected_md5={:?}, actual_md5={actual_md5:?}",
                item.md5_checksum
            ),
        )?;

        let mut queued_for_rehydration = false;
        let mut rehydrated = false;

        if opts.rehydrate {
            if let Some(http) = live_http {
                let mut dl_req = DownloadResumeRequest::new(&item.file_id, &full_path);
                dl_req.expected_size = Some(item.size);
                dl_req.expected_version = item.version;
                dl_req.expected_md5 = item.md5_checksum.clone();
                dl_req.expected_sha256 = item.sha256_checksum.clone();
                let downloaded = http.download_file_resumable(Some(db), &dl_req)?;
                let restored_residency = if item.residency == FileResidency::PinnedOffline {
                    FileResidency::PinnedOffline
                } else {
                    FileResidency::Cached
                };
                db.update_item_residency(
                    &item.file_id,
                    restored_residency,
                    downloaded.bytes_written,
                    item.last_accessed_ns,
                    false,
                )?;
                db.append_audit_event(
                    "scrub_rehydrated",
                    Some(&item.file_id),
                    Some(rel_path),
                    &format!(
                        "cleanly re-hydrated {} bytes (md5={}, sha256={}) preserving residency={}",
                        downloaded.bytes_written,
                        downloaded.md5_hex,
                        downloaded.sha256_hex,
                        restored_residency.as_str()
                    ),
                )?;
                rehydrated = true;
                rehydrated_set.insert(item.file_id.clone());
            } else {
                // No HTTP transport provided: fall back to queueing for clean re-hydration.
                let stub_json = render_cloud_stub(&item.to_drive_file())?;
                write_bytes_atomically(&full_path, stub_json.as_bytes())?;
                db.update_item_residency(
                    &item.file_id,
                    FileResidency::CloudStub,
                    0,
                    item.last_accessed_ns,
                    false,
                )?;
                queued_for_rehydration = true;
                queued_set.insert(item.file_id.clone());
            }
        } else if opts.repair {
            let stub_json = render_cloud_stub(&item.to_drive_file())?;
            write_bytes_atomically(&full_path, stub_json.as_bytes())?;
            db.update_item_residency(
                &item.file_id,
                FileResidency::CloudStub,
                0,
                item.last_accessed_ns,
                false,
            )?;
            db.append_audit_event(
                "scrub_queued_rehydration",
                Some(&item.file_id),
                Some(rel_path),
                "replaced corrupt local file with clean CloudStub and queued for re-hydration",
            )?;
            queued_for_rehydration = true;
            queued_set.insert(item.file_id.clone());
        }

        findings.push(ScrubFinding {
            file_id: item.file_id.clone(),
            local_rel_path: Some(rel_path.clone()),
            kind,
            expected_size,
            actual_size,
            expected_md5: item.md5_checksum.clone(),
            actual_md5,
            expected_sha256: item.sha256_checksum.clone(),
            actual_sha256,
            queued_for_rehydration,
            rehydrated,
        });
    }

    // Record any CAS-only findings where the blob was corrupt even if no active local disk file existed.
    for fid in cas_affected_files {
        if !findings.iter().any(|f| f.file_id == fid) {
            findings.push(ScrubFinding {
                file_id: fid.clone(),
                local_rel_path: None,
                kind: ScrubDefectKind::CasBlobCorrupt,
                expected_size: 0,
                actual_size: 0,
                expected_md5: None,
                actual_md5: None,
                expected_sha256: None,
                actual_sha256: None,
                queued_for_rehydration: opts.repair || opts.rehydrate,
                rehydrated: false,
            });
            if opts.repair || opts.rehydrate {
                queued_set.insert(fid);
            }
        }
    }

    let healthy = findings.is_empty() && cas_blobs_corrupt.is_empty();

    Ok(ScrubReport {
        healthy,
        files_scanned,
        files_verified_ok,
        stubs_skipped,
        dirty_skipped,
        cas_blobs_scanned,
        cas_blobs_corrupt,
        findings,
        queued_rehydration_ids: queued_set.into_iter().collect(),
        rehydrated_ids: rehydrated_set.into_iter().collect(),
    })
}
