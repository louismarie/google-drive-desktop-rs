use crate::error::GDriveError;
use crate::model::{DriveFile, FileCapabilities, SharedDrive, SharedDriveRole, ShortcutDetails};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

/// Canonical key used in `page_tokens` for the user's primary "My Drive" scope.
pub const MY_DRIVE_TOKEN_KEY: &str = "my_drive";

/// Persistent ID-indexed Drive item metadata row stored in SQLite.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DbItemRecord {
    pub file_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drive_id: Option<String>,
    pub remote_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_rel_path: Option<String>,
    pub mime_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub md5_checksum: Option<String>,
    pub size: u64,
    pub mtime_ns: i64,
    pub trashed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shortcut_target_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shortcut_target_mime: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub placeholder_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capabilities: Option<FileCapabilities>,
}

/// Structured audit event persisted in SQLite WAL (read-only Shared Drive violations,
/// expired `pageToken` full resync recoveries, skipped symlinks/FIFOs).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditLogEntry {
    pub id: i64,
    pub timestamp_ns: i64,
    pub event_kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_path: Option<String>,
    pub detail: String,
}

impl DbItemRecord {
    /// Builds a database record from a [`DriveFile`] plus local materialization metadata.
    pub fn from_drive_file(
        file: &DriveFile,
        local_rel_path: Option<String>,
        mtime_ns: i64,
        placeholder_mode: Option<String>,
    ) -> Self {
        Self {
            file_id: file.id.clone(),
            parent_id: file.primary_parent().map(str::to_string),
            drive_id: file.drive_id.clone(),
            remote_name: file.name.clone(),
            local_rel_path,
            mime_type: file.mime_type.clone(),
            md5_checksum: file.md5_checksum.clone(),
            size: file.size,
            mtime_ns,
            trashed: file.trashed,
            shortcut_target_id: file.shortcut_details.as_ref().map(|s| s.target_id.clone()),
            shortcut_target_mime: file
                .shortcut_details
                .as_ref()
                .and_then(|s| s.target_mime_type.clone()),
            placeholder_mode,
            capabilities: file.capabilities,
        }
    }

    /// Converts this database row back into a Drive API v3 [`DriveFile`].
    pub fn to_drive_file(&self) -> DriveFile {
        let shortcut_details = self.shortcut_target_id.as_ref().map(|tid| ShortcutDetails {
            target_id: tid.clone(),
            target_mime_type: self.shortcut_target_mime.clone(),
        });
        DriveFile {
            id: self.file_id.clone(),
            name: self.remote_name.clone(),
            mime_type: self.mime_type.clone(),
            parents: self.parent_id.clone().into_iter().collect(),
            md5_checksum: self.md5_checksum.clone(),
            size: self.size,
            modified_time: String::new(),
            trashed: self.trashed,
            drive_id: self.drive_id.clone(),
            shortcut_details,
            capabilities: self.capabilities,
        }
    }
}

/// Persistent resumable upload session surviving process crashes.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ResumableUploadSession {
    pub session_uri: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_id: Option<String>,
    pub local_path: String,
    pub remote_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drive_id: Option<String>,
    pub mime_type: String,
    pub total_size: u64,
    pub uploaded_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub md5_checksum: Option<String>,
}

/// Persistent SQLite WAL-backed sync state database.
///
/// Guarantees crash-safe atomic transactions for:
/// - `startPageToken` per My Drive and per Shared Drive (`driveId`)
/// - ID-indexed Drive metadata (`file_id`, `parent_id`, `drive_id`, `remote_name`,
///   `local_rel_path`, `mime_type`, `md5_checksum`, `size`, `mtime_ns`, `trashed`,
///   `shortcut_target_id`, `placeholder_mode`)
/// - Pending resumable upload sessions (`session_uri`, `file_id`, `local_path`,
///   `total_size`, `uploaded_bytes`)
pub struct SyncDb {
    conn: Connection,
}

impl SyncDb {
    /// Opens (or creates) a SQLite sync database on disk with WAL mode enabled.
    pub fn open(path: &Path) -> Result<Self, GDriveError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let conn = Connection::open(path)?;
        let db = Self { conn };
        db.configure_and_migrate(true)?;
        Ok(db)
    }

    /// Opens an in-memory SQLite database (useful for fast unit tests).
    pub fn open_in_memory() -> Result<Self, GDriveError> {
        let conn = Connection::open_in_memory()?;
        let db = Self { conn };
        db.configure_and_migrate(false)?;
        Ok(db)
    }

    fn configure_and_migrate(&self, enable_wal: bool) -> Result<(), GDriveError> {
        self.conn.busy_timeout(std::time::Duration::from_secs(5))?;
        if enable_wal {
            let _: String = self
                .conn
                .query_row("PRAGMA journal_mode = WAL;", [], |row| row.get(0))?;
        }
        self.conn.execute_batch(
            "
            PRAGMA synchronous = NORMAL;
            PRAGMA foreign_keys = ON;

            CREATE TABLE IF NOT EXISTS page_tokens (
                drive_key TEXT PRIMARY KEY,
                start_page_token TEXT NOT NULL,
                updated_at_ns INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS shared_drives (
                drive_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                role TEXT,
                capabilities_json TEXT
            );

            CREATE TABLE IF NOT EXISTS items (
                file_id TEXT PRIMARY KEY,
                parent_id TEXT,
                drive_id TEXT,
                remote_name TEXT NOT NULL,
                local_rel_path TEXT,
                mime_type TEXT NOT NULL,
                md5_checksum TEXT,
                size INTEGER NOT NULL DEFAULT 0,
                mtime_ns INTEGER NOT NULL DEFAULT 0,
                trashed INTEGER NOT NULL DEFAULT 0,
                shortcut_target_id TEXT,
                shortcut_target_mime TEXT,
                placeholder_mode TEXT,
                capabilities_json TEXT
            );

            CREATE INDEX IF NOT EXISTS idx_items_parent
                ON items (drive_id, parent_id);
            CREATE INDEX IF NOT EXISTS idx_items_local_path
                ON items (local_rel_path);

            CREATE TABLE IF NOT EXISTS resumable_uploads (
                session_uri TEXT PRIMARY KEY,
                file_id TEXT,
                local_path TEXT NOT NULL,
                remote_name TEXT NOT NULL,
                parent_id TEXT,
                drive_id TEXT,
                mime_type TEXT NOT NULL,
                total_size INTEGER NOT NULL,
                uploaded_bytes INTEGER NOT NULL DEFAULT 0,
                md5_checksum TEXT,
                updated_at_ns INTEGER NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_resumable_local_path
                ON resumable_uploads (local_path);

            CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp_ns INTEGER NOT NULL,
                event_kind TEXT NOT NULL,
                file_id TEXT,
                local_path TEXT,
                detail TEXT NOT NULL
            );
            ",
        )?;
        // Non-destructive migrations for pre-v0.3 SQLite DBs.
        ensure_column(&self.conn, "items", "capabilities_json", "TEXT")?;
        ensure_column(&self.conn, "shared_drives", "role", "TEXT")?;
        ensure_column(&self.conn, "shared_drives", "capabilities_json", "TEXT")?;
        Ok(())
    }

    /// Returns the active SQLite `journal_mode` (e.g. `"wal"` for file-backed DBs).
    pub fn journal_mode(&self) -> Result<String, GDriveError> {
        let mode: String = self
            .conn
            .query_row("PRAGMA journal_mode;", [], |row| row.get(0))?;
        Ok(mode)
    }

    /// Reads `startPageToken` for My Drive (`None`) or a specific Shared Drive (`Some(drive_id)`).
    pub fn get_page_token(&self, drive_id: Option<&str>) -> Result<Option<String>, GDriveError> {
        let key = drive_token_key(drive_id);
        let token = self
            .conn
            .query_row(
                "SELECT start_page_token FROM page_tokens WHERE drive_key = ?1",
                params![key],
                |row| row.get(0),
            )
            .optional()?;
        Ok(token)
    }

    /// Persists `startPageToken` for My Drive (`None`) or a Shared Drive (`Some(drive_id)`).
    pub fn set_page_token(
        &mut self,
        drive_id: Option<&str>,
        token: &str,
    ) -> Result<(), GDriveError> {
        if token.trim().is_empty() {
            return Err(GDriveError::InvalidChangeToken);
        }
        let key = drive_token_key(drive_id);
        let now = now_ns();
        self.conn.execute(
            "INSERT INTO page_tokens (drive_key, start_page_token, updated_at_ns)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(drive_key) DO UPDATE SET
                start_page_token = excluded.start_page_token,
                updated_at_ns = excluded.updated_at_ns",
            params![key, token, now],
        )?;
        Ok(())
    }

    /// Lists all persisted `startPageToken` entries in deterministic key order.
    pub fn list_page_tokens(&self) -> Result<BTreeMap<String, String>, GDriveError> {
        let mut stmt = self.conn.prepare(
            "SELECT drive_key, start_page_token FROM page_tokens ORDER BY drive_key ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        let mut out = BTreeMap::new();
        for row in rows {
            let (k, v) = row?;
            out.insert(k, v);
        }
        Ok(out)
    }

    /// Inserts or updates a Shared Drive record.
    pub fn upsert_shared_drive(&mut self, drive: &SharedDrive) -> Result<(), GDriveError> {
        let role_str = drive.role.map(SharedDriveRole::as_str);
        let caps_json = drive
            .capabilities
            .map(|c| serde_json::to_string(&c))
            .transpose()?;
        self.conn.execute(
            "INSERT INTO shared_drives (drive_id, name, role, capabilities_json)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(drive_id) DO UPDATE SET
                name = excluded.name,
                role = excluded.role,
                capabilities_json = excluded.capabilities_json",
            params![drive.id, drive.name, role_str, caps_json],
        )?;
        Ok(())
    }

    /// Lists all persisted Shared Drives in deterministic `drive_id` order.
    pub fn list_shared_drives(&self) -> Result<Vec<SharedDrive>, GDriveError> {
        let mut stmt = self.conn.prepare(
            "SELECT drive_id, name, role, capabilities_json FROM shared_drives ORDER BY drive_id ASC",
        )?;
        let rows = stmt.query_map([], row_to_shared_drive)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Appends a structured audit log entry (read-only violation, 410 resync recovery, etc.).
    pub fn append_audit_event(
        &mut self,
        event_kind: &str,
        file_id: Option<&str>,
        local_path: Option<&str>,
        detail: &str,
    ) -> Result<i64, GDriveError> {
        let now = now_ns();
        self.conn.execute(
            "INSERT INTO audit_log (timestamp_ns, event_kind, file_id, local_path, detail)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![now, event_kind, file_id, local_path, detail],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    /// Lists persisted audit log entries in chronological insertion order (`id ASC`).
    pub fn list_audit_events(&self) -> Result<Vec<AuditLogEntry>, GDriveError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, timestamp_ns, event_kind, file_id, local_path, detail
             FROM audit_log ORDER BY id ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(AuditLogEntry {
                id: row.get(0)?,
                timestamp_ns: row.get(1)?,
                event_kind: row.get(2)?,
                file_id: row.get(3)?,
                local_path: row.get(4)?,
                detail: row.get(5)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Inserts or updates a single Drive item record by `file_id`.
    pub fn upsert_item(&mut self, item: &DbItemRecord) -> Result<(), GDriveError> {
        if item.file_id.trim().is_empty() {
            return Err(GDriveError::InvalidFileId(item.file_id.clone()));
        }
        upsert_item_with_conn(&self.conn, item)
    }

    /// Atomically upserts a batch of Drive item records inside one SQLite transaction.
    pub fn upsert_items_tx(&mut self, items: &[DbItemRecord]) -> Result<(), GDriveError> {
        let tx = self.conn.transaction()?;
        for item in items {
            if item.file_id.trim().is_empty() {
                return Err(GDriveError::InvalidFileId(item.file_id.clone()));
            }
            upsert_item_with_conn(&tx, item)?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Atomically replaces the synced snapshot (items + shared drives + page tokens) in one transaction.
    ///
    /// If any validation or SQL operation fails, SQLite rolls back the entire transaction so the
    /// persisted state remains strictly consistent across crashes.
    pub fn commit_sync_state_tx(
        &mut self,
        items: &[DbItemRecord],
        shared_drives: &[SharedDrive],
        page_tokens: &BTreeMap<String, String>,
    ) -> Result<(), GDriveError> {
        let tx = self.conn.transaction()?;

        tx.execute("DELETE FROM items", [])?;
        for item in items {
            if item.file_id.trim().is_empty() {
                return Err(GDriveError::InvalidFileId(item.file_id.clone()));
            }
            upsert_item_with_conn(&tx, item)?;
        }

        tx.execute("DELETE FROM shared_drives", [])?;
        for sd in shared_drives {
            let role_str = sd.role.map(SharedDriveRole::as_str);
            let caps_json = sd
                .capabilities
                .map(|c| serde_json::to_string(&c))
                .transpose()?;
            tx.execute(
                "INSERT INTO shared_drives (drive_id, name, role, capabilities_json)
                 VALUES (?1, ?2, ?3, ?4)",
                params![sd.id, sd.name, role_str, caps_json],
            )?;
        }

        let now = now_ns();
        for (drive_key, token) in page_tokens {
            if token.trim().is_empty() {
                return Err(GDriveError::InvalidChangeToken);
            }
            tx.execute(
                "INSERT INTO page_tokens (drive_key, start_page_token, updated_at_ns)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(drive_key) DO UPDATE SET
                    start_page_token = excluded.start_page_token,
                    updated_at_ns = excluded.updated_at_ns",
                params![drive_key, token, now],
            )?;
        }

        tx.commit()?;
        Ok(())
    }

    /// Fetches an item by `file_id`.
    pub fn get_item(&self, file_id: &str) -> Result<Option<DbItemRecord>, GDriveError> {
        let row = self
            .conn
            .query_row(
                "SELECT file_id, parent_id, drive_id, remote_name, local_rel_path,
                        mime_type, md5_checksum, size, mtime_ns, trashed,
                        shortcut_target_id, shortcut_target_mime, placeholder_mode,
                        capabilities_json
                 FROM items WHERE file_id = ?1",
                params![file_id],
                row_to_item,
            )
            .optional()?;
        Ok(row)
    }

    /// Fetches an item by its materialized `local_rel_path`.
    pub fn get_item_by_local_path(
        &self,
        local_rel_path: &str,
    ) -> Result<Option<DbItemRecord>, GDriveError> {
        let row = self
            .conn
            .query_row(
                "SELECT file_id, parent_id, drive_id, remote_name, local_rel_path,
                        mime_type, md5_checksum, size, mtime_ns, trashed,
                        shortcut_target_id, shortcut_target_mime, placeholder_mode,
                        capabilities_json
                 FROM items WHERE local_rel_path = ?1 AND trashed = 0
                 ORDER BY file_id ASC LIMIT 1",
                params![local_rel_path],
                row_to_item,
            )
            .optional()?;
        Ok(row)
    }

    /// Deletes an item by `file_id`.
    pub fn delete_item(&mut self, file_id: &str) -> Result<bool, GDriveError> {
        let n = self
            .conn
            .execute("DELETE FROM items WHERE file_id = ?1", params![file_id])?;
        Ok(n > 0)
    }

    /// Lists all items in deterministic `file_id ASC` order.
    pub fn list_items(&self) -> Result<Vec<DbItemRecord>, GDriveError> {
        let mut stmt = self.conn.prepare(
            "SELECT file_id, parent_id, drive_id, remote_name, local_rel_path,
                    mime_type, md5_checksum, size, mtime_ns, trashed,
                    shortcut_target_id, shortcut_target_mime, placeholder_mode,
                    capabilities_json
             FROM items ORDER BY file_id ASC",
        )?;
        let rows = stmt.query_map([], row_to_item)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Inserts or updates a pending resumable upload session so it survives process crashes.
    pub fn upsert_upload_session(
        &mut self,
        session: &ResumableUploadSession,
    ) -> Result<(), GDriveError> {
        let now = now_ns();
        let total_size_i64 = i64::try_from(session.total_size).unwrap_or(i64::MAX);
        let uploaded_i64 = i64::try_from(session.uploaded_bytes).unwrap_or(i64::MAX);
        self.conn.execute(
            "INSERT INTO resumable_uploads (
                session_uri, file_id, local_path, remote_name, parent_id, drive_id,
                mime_type, total_size, uploaded_bytes, md5_checksum, updated_at_ns
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
             ON CONFLICT(session_uri) DO UPDATE SET
                file_id = excluded.file_id,
                local_path = excluded.local_path,
                remote_name = excluded.remote_name,
                parent_id = excluded.parent_id,
                drive_id = excluded.drive_id,
                mime_type = excluded.mime_type,
                total_size = excluded.total_size,
                uploaded_bytes = excluded.uploaded_bytes,
                md5_checksum = excluded.md5_checksum,
                updated_at_ns = excluded.updated_at_ns",
            params![
                session.session_uri,
                session.file_id,
                session.local_path,
                session.remote_name,
                session.parent_id,
                session.drive_id,
                session.mime_type,
                total_size_i64,
                uploaded_i64,
                session.md5_checksum,
                now
            ],
        )?;
        Ok(())
    }

    /// Updates `uploaded_bytes` for an in-flight resumable upload session.
    pub fn update_upload_progress(
        &mut self,
        session_uri: &str,
        uploaded_bytes: u64,
    ) -> Result<bool, GDriveError> {
        let now = now_ns();
        let uploaded_i64 = i64::try_from(uploaded_bytes).unwrap_or(i64::MAX);
        let n = self.conn.execute(
            "UPDATE resumable_uploads SET uploaded_bytes = ?1, updated_at_ns = ?2
             WHERE session_uri = ?3",
            params![uploaded_i64, now, session_uri],
        )?;
        Ok(n > 0)
    }

    /// Fetches a pending resumable upload session by `session_uri`.
    pub fn get_upload_session(
        &self,
        session_uri: &str,
    ) -> Result<Option<ResumableUploadSession>, GDriveError> {
        let row = self
            .conn
            .query_row(
                "SELECT session_uri, file_id, local_path, remote_name, parent_id, drive_id,
                        mime_type, total_size, uploaded_bytes, md5_checksum
                 FROM resumable_uploads WHERE session_uri = ?1",
                params![session_uri],
                row_to_upload_session,
            )
            .optional()?;
        Ok(row)
    }

    /// Finds the most recent pending resumable upload session for `local_path`.
    pub fn find_upload_session_by_local_path(
        &self,
        local_path: &str,
    ) -> Result<Option<ResumableUploadSession>, GDriveError> {
        let row = self
            .conn
            .query_row(
                "SELECT session_uri, file_id, local_path, remote_name, parent_id, drive_id,
                        mime_type, total_size, uploaded_bytes, md5_checksum
                 FROM resumable_uploads WHERE local_path = ?1
                 ORDER BY updated_at_ns DESC, session_uri ASC LIMIT 1",
                params![local_path],
                row_to_upload_session,
            )
            .optional()?;
        Ok(row)
    }

    /// Deletes a completed or expired resumable upload session.
    pub fn delete_upload_session(&mut self, session_uri: &str) -> Result<bool, GDriveError> {
        let n = self.conn.execute(
            "DELETE FROM resumable_uploads WHERE session_uri = ?1",
            params![session_uri],
        )?;
        Ok(n > 0)
    }

    /// Lists all pending resumable upload sessions in deterministic `session_uri ASC` order.
    pub fn list_upload_sessions(&self) -> Result<Vec<ResumableUploadSession>, GDriveError> {
        let mut stmt = self.conn.prepare(
            "SELECT session_uri, file_id, local_path, remote_name, parent_id, drive_id,
                    mime_type, total_size, uploaded_bytes, md5_checksum
             FROM resumable_uploads ORDER BY session_uri ASC",
        )?;
        let rows = stmt.query_map([], row_to_upload_session)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }
}

/// Converts an optional Shared Drive ID into the `page_tokens.drive_key` string.
pub fn drive_token_key(drive_id: Option<&str>) -> &str {
    match drive_id {
        Some(id) if !id.is_empty() => id,
        _ => MY_DRIVE_TOKEN_KEY,
    }
}

fn ensure_column(
    conn: &Connection,
    table: &str,
    column: &str,
    col_type: &str,
) -> Result<(), GDriveError> {
    let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
    let cols = stmt.query_map([], |row| row.get::<_, String>(1))?;
    for col in cols {
        if col? == column {
            return Ok(());
        }
    }
    conn.execute(
        &format!("ALTER TABLE {table} ADD COLUMN {column} {col_type}"),
        [],
    )?;
    Ok(())
}

fn upsert_item_with_conn(conn: &Connection, item: &DbItemRecord) -> Result<(), GDriveError> {
    let size_i64 = i64::try_from(item.size).unwrap_or(i64::MAX);
    let trashed_i64 = i64::from(item.trashed);
    let caps_json = item
        .capabilities
        .map(|c| serde_json::to_string(&c))
        .transpose()?;
    let mut stmt = conn.prepare_cached(
        "INSERT INTO items (
            file_id, parent_id, drive_id, remote_name, local_rel_path,
            mime_type, md5_checksum, size, mtime_ns, trashed,
            shortcut_target_id, shortcut_target_mime, placeholder_mode,
            capabilities_json
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)
         ON CONFLICT(file_id) DO UPDATE SET
            parent_id = excluded.parent_id,
            drive_id = excluded.drive_id,
            remote_name = excluded.remote_name,
            local_rel_path = excluded.local_rel_path,
            mime_type = excluded.mime_type,
            md5_checksum = excluded.md5_checksum,
            size = excluded.size,
            mtime_ns = excluded.mtime_ns,
            trashed = excluded.trashed,
            shortcut_target_id = excluded.shortcut_target_id,
            shortcut_target_mime = excluded.shortcut_target_mime,
            placeholder_mode = excluded.placeholder_mode,
            capabilities_json = excluded.capabilities_json",
    )?;
    stmt.execute(params![
        item.file_id,
        item.parent_id,
        item.drive_id,
        item.remote_name,
        item.local_rel_path,
        item.mime_type,
        item.md5_checksum,
        size_i64,
        item.mtime_ns,
        trashed_i64,
        item.shortcut_target_id,
        item.shortcut_target_mime,
        item.placeholder_mode,
        caps_json
    ])?;
    Ok(())
}

fn row_to_shared_drive(row: &rusqlite::Row<'_>) -> rusqlite::Result<SharedDrive> {
    let role_raw: Option<String> = row.get(2)?;
    let caps_raw: Option<String> = row.get(3)?;
    let role = role_raw.and_then(|s| match s.as_str() {
        "reader" => Some(SharedDriveRole::Reader),
        "commenter" => Some(SharedDriveRole::Commenter),
        "writer" => Some(SharedDriveRole::Writer),
        "fileOrganizer" => Some(SharedDriveRole::FileOrganizer),
        "organizer" => Some(SharedDriveRole::Organizer),
        _ => None,
    });
    let capabilities = caps_raw.and_then(|raw| serde_json::from_str::<FileCapabilities>(&raw).ok());
    Ok(SharedDrive {
        id: row.get(0)?,
        name: row.get(1)?,
        role,
        capabilities,
    })
}

fn row_to_item(row: &rusqlite::Row<'_>) -> rusqlite::Result<DbItemRecord> {
    let size_i64: i64 = row.get(7)?;
    let trashed_i64: i64 = row.get(9)?;
    let caps_raw: Option<String> = row.get(13)?;
    let capabilities = caps_raw.and_then(|raw| serde_json::from_str::<FileCapabilities>(&raw).ok());
    Ok(DbItemRecord {
        file_id: row.get(0)?,
        parent_id: row.get(1)?,
        drive_id: row.get(2)?,
        remote_name: row.get(3)?,
        local_rel_path: row.get(4)?,
        mime_type: row.get(5)?,
        md5_checksum: row.get(6)?,
        size: u64::try_from(size_i64).unwrap_or(0),
        mtime_ns: row.get(8)?,
        trashed: trashed_i64 != 0,
        shortcut_target_id: row.get(10)?,
        shortcut_target_mime: row.get(11)?,
        placeholder_mode: row.get(12)?,
        capabilities,
    })
}

fn row_to_upload_session(row: &rusqlite::Row<'_>) -> rusqlite::Result<ResumableUploadSession> {
    let total_i64: i64 = row.get(7)?;
    let uploaded_i64: i64 = row.get(8)?;
    Ok(ResumableUploadSession {
        session_uri: row.get(0)?,
        file_id: row.get(1)?,
        local_path: row.get(2)?,
        remote_name: row.get(3)?,
        parent_id: row.get(4)?,
        drive_id: row.get(5)?,
        mime_type: row.get(6)?,
        total_size: u64::try_from(total_i64).unwrap_or(0),
        uploaded_bytes: u64::try_from(uploaded_i64).unwrap_or(0),
        md5_checksum: row.get(9)?,
    })
}

fn now_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}
