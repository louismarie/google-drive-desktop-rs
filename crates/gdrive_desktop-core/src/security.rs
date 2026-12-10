use crate::error::GDriveError;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Component, Path, PathBuf};

/// Summary of entries discovered by a safe non-following local disk scan.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DiskScanEntries {
    /// Regular files (`S_ISREG`) relative to the sync root in POSIX `/` format.
    pub files: BTreeSet<String>,
    /// Real directories (`S_ISDIR`, non-symlink) relative to the sync root in POSIX `/` format.
    pub dirs: BTreeSet<String>,
    /// Symlinks, FIFOs, Unix sockets, or device nodes safely skipped without following or opening.
    pub skipped_special: BTreeSet<String>,
}

/// Returns `true` if `stem` (case-insensitively, ignoring trailing whitespace) matches a
/// Windows/DOS reserved device filename (`CON`, `PRN`, `AUX`, `NUL`, `COM1..9`, `LPT1..9`).
pub fn is_windows_reserved_device_name(stem: &str) -> bool {
    let upper = stem.trim_end().to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

/// Validates that `rel_posix` is a strictly confined relative POSIX path with no traversal,
/// NUL/control bytes, backslashes, Windows drive prefixes, or reserved device components.
pub fn is_safe_relative_posix_path(rel_posix: &str) -> bool {
    if rel_posix.is_empty()
        || rel_posix.starts_with('/')
        || rel_posix.ends_with('/')
        || rel_posix.contains('\\')
        || rel_posix.contains('\0')
    {
        return false;
    }

    for segment in rel_posix.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return false;
        }
        if segment.ends_with(' ') || segment.ends_with('.') {
            return false;
        }
        for ch in segment.chars() {
            if matches!(ch, ':' | '*' | '?' | '"' | '<' | '>' | '|')
                || (ch as u32) < 0x20
                || ch == '\u{7f}'
            {
                return false;
            }
        }
        let stem = segment.split('.').next().unwrap_or("");
        if is_windows_reserved_device_name(stem) {
            return false;
        }
    }

    let as_path = Path::new(rel_posix);
    for comp in as_path.components() {
        if !matches!(comp, Component::Normal(_)) {
            return false;
        }
    }

    true
}

/// Resolves `rel_posix` strictly beneath `root`, rejecting any path traversal, illegal
/// components, or intermediate/target symlinks that could escape `root`.
pub fn confine_relative_path(root: &Path, rel_posix: &str) -> Result<PathBuf, GDriveError> {
    if !is_safe_relative_posix_path(rel_posix) {
        return Err(GDriveError::PathTraversal {
            path: rel_posix.to_string(),
        });
    }

    let canonical_root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let mut current = root.to_path_buf();

    for segment in rel_posix.split('/') {
        current.push(segment);
        match fs::symlink_metadata(&current) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(GDriveError::PathTraversal {
                        path: format!("{rel_posix} (symlink component rejected: {segment})"),
                    });
                }
                if let Ok(canon) = fs::canonicalize(&current) {
                    if !canon.starts_with(&canonical_root) {
                        return Err(GDriveError::PathTraversal {
                            path: format!("{rel_posix} (escaped root)"),
                        });
                    }
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                // Non-existent suffix components are safe once lexical validation passed.
            }
            Err(err) => return Err(GDriveError::Io(err)),
        }
    }

    Ok(current)
}

/// Safely walks `root` using `symlink_metadata` (`lstat`) so symlinks are NEVER followed and
/// special non-regular files (FIFOs, Unix sockets, device nodes) are NEVER opened or blocked on.
pub fn safe_walk_disk_entries(
    root: &Path,
    db_file_name: Option<&str>,
    extra_ignore_dirs: &[&str],
) -> Result<DiskScanEntries, GDriveError> {
    let mut out = DiskScanEntries::default();
    if !root.exists() {
        return Ok(out);
    }
    walk_dir_no_symlinks(root, root, db_file_name, extra_ignore_dirs, &mut out)?;
    Ok(out)
}

fn walk_dir_no_symlinks(
    root: &Path,
    dir: &Path,
    db_file_name: Option<&str>,
    extra_ignore_dirs: &[&str],
    out: &mut DiskScanEntries,
) -> Result<(), GDriveError> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if is_internal_or_transient_entry(&name_str, db_file_name, extra_ignore_dirs) {
            continue;
        }
        let path = entry.path();
        let Ok(rel) = path.strip_prefix(root) else {
            continue;
        };
        let posix = rel
            .components()
            .map(|c| c.as_os_str().to_string_lossy())
            .collect::<Vec<_>>()
            .join("/");

        // Use lstat (`symlink_metadata`) exclusively so we never follow symlinks or open FIFOs.
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(_) => continue,
        };
        let ft = meta.file_type();
        if ft.is_symlink() {
            out.skipped_special.insert(posix);
            continue;
        }
        if ft.is_dir() {
            out.dirs.insert(posix);
            walk_dir_no_symlinks(root, &path, db_file_name, extra_ignore_dirs, out)?;
        } else if ft.is_file() {
            out.files.insert(posix);
        } else {
            // FIFO (named pipe), socket, char/block device: skip safely without ever opening!
            out.skipped_special.insert(posix);
        }
    }
    Ok(())
}

/// Returns `true` for internal sync engine files/dirs or transient editor temp/swap files.
pub fn is_internal_or_transient_entry(
    name: &str,
    db_file_name: Option<&str>,
    extra_ignore_dirs: &[&str],
) -> bool {
    if extra_ignore_dirs.contains(&name)
        || name == ".gdrive-cas"
        || name == ".gdriveignore"
        || name == ".gdrive-vault.json"
        || name == ".gdrive-throttle.json"
        || name.starts_with(".gdrive-dl-")
        || name.starts_with(".gdrive-stage-")
        || name.starts_with(".gdrive-state.json")
        || name == ".gdrive-audit.jsonl"
    {
        return true;
    }
    if let Some(db_name) = db_file_name {
        if name == db_name || name == format!("{db_name}-wal") || name == format!("{db_name}-shm") {
            return true;
        }
    }
    is_transient_editor_filename(name)
}

/// Returns `true` for common transient editor swap/lock/atomic-save temp filenames that should
/// never be uploaded mid-save (e.g. Vim `.swp`, Emacs `#file#`, JetBrains `___jb_tmp___`,
/// Office `~$doc.docx`, LibreOffice `.~lock.*`, GNOME `.goutputstream-*`, `*.tmp`, `*.part`).
pub fn is_transient_editor_filename(name: &str) -> bool {
    if name.is_empty() {
        return true;
    }
    if name == "4913" {
        // Vim temporary write-test file.
        return true;
    }
    if name.ends_with(".tmp")
        || name.ends_with(".part")
        || name.ends_with(".crdownload")
        || name.ends_with(".swp")
        || name.ends_with(".swo")
        || name.ends_with(".swx")
        || name.ends_with(".swn")
        || name.ends_with('~')
        || name.ends_with("___jb_tmp___")
        || name.ends_with("___jb_old___")
        || name.ends_with("___jb_bak___")
    {
        return true;
    }
    if name.starts_with(".#")
        || name.starts_with("~$")
        || name.starts_with(".~lock.")
        || name.starts_with(".goutputstream-")
    {
        return true;
    }
    if name.len() >= 2 && name.starts_with('#') && name.ends_with('#') {
        return true;
    }
    false
}
