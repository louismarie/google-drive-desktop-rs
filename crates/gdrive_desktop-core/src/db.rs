use crate::audit_log::{
    append_compliance_audit_batch_conn, append_compliance_audit_conn, current_chain_anchor_conn,
    ensure_compliance_audit_schema, export_audit_entries, query_compliance_audit_conn,
    verify_compliance_audit_chain_conn, AuditAction, AuditChainAnchor,
    AuditChainVerificationReport, AuditExportFormat, AuditQueryFilter, ComplianceAuditEntry,
    ComplianceAuditInput,
};
use crate::auth::redact_auth_patterns;
use crate::error::GDriveError;
use crate::metrics::SyncTelemetryState;
use crate::model::{
    DriveFile, DriveLabelInfo, FileCapabilities, FileResidency, SharedDrive, SharedDriveRole,
    ShortcutDetails, StorageQuota, SyncMode,
};
use crate::query::{parse_and_compile_query, SqlParam};
use crate::shared_drive_acl::AclSuppressionTracker;
use crate::throttle::PersistedThrottleState;
use rusqlite::{
    params, params_from_iter, types::Value as SqliteValue, Connection, OptionalExtension,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

const ITEMS_SELECT_COLUMNS: &str = "file_id, parent_id, drive_id, remote_name, local_rel_path,
    mime_type, md5_checksum, sha256_checksum, size, mtime_ns,
    modified_time, version, trashed,
    shortcut_target_id, shortcut_target_mime, placeholder_mode,
    capabilities_json, residency, last_accessed_ns, cached_bytes, locally_dirty,
    app_properties_json, properties_json, label_info_json,
    extra_parents_json, starred, shared_with_me, owners_json, full_text";

/// Canonical key used in `page_tokens` for the user's primary "My Drive" scope.
pub const MY_DRIVE_TOKEN_KEY: &str = "my_drive";

fn is_default_residency(r: &FileResidency) -> bool {
    *r == FileResidency::Cached
}

fn is_false(b: &bool) -> bool {
    !*b
}

fn is_zero_i64(v: &i64) -> bool {
    *v == 0
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256_checksum: Option<String>,
    pub size: u64,
    pub mtime_ns: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub modified_time: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<u64>,
    pub trashed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shortcut_target_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shortcut_target_mime: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub placeholder_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capabilities: Option<FileCapabilities>,
    #[serde(default, skip_serializing_if = "is_default_residency")]
    pub residency: FileResidency,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub last_accessed_ns: i64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub cached_bytes: u64,
    #[serde(default, skip_serializing_if = "is_false")]
    pub locally_dirty: bool,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub app_properties: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub properties: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label_info: Option<DriveLabelInfo>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_parents: Vec<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub starred: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub shared_with_me: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub owners: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub full_text: Option<String>,
}

/// Persistent resumable HTTP `Range` download session surviving crashes.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ResumableDownloadSession {
    pub file_id: String,
    pub part_path: String,
    pub dest_path: String,
    pub expected_size: u64,
    pub downloaded_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_version: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_md5: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_sha256: Option<String>,
}

/// Summary of Stream Files cache residency and byte usage stored in SQLite WAL.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct CacheUsageSummary {
    pub stub_count: usize,
    pub cached_count: usize,
    pub pinned_count: usize,
    pub dirty_count: usize,
    pub cached_bytes: u64,
    pub pinned_bytes: u64,
    pub dirty_bytes: u64,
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

/// Persistent sync conflict record tracked in SQLite WAL until resolved via `resolve`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConflictRecord {
    pub conflict_id: String,
    pub file_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conflict_copy_file_id: Option<String>,
    pub original_name: String,
    pub local_rel_path: String,
    pub conflict_copy_rel_path: String,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_md5: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_md5: Option<String>,
    pub detected_at_ns: i64,
    #[serde(default)]
    pub resolved: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolution_strategy: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_at_ns: Option<i64>,
}

/// Persistent crash-recovery journal for online Mirror <-> Stream mode migrations.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ModeMigrationJournal {
    pub migration_id: String,
    pub from_mode: SyncMode,
    pub to_mode: SyncMode,
    /// `"in_progress"`, `"completed"`, or `"rolled_back"`.
    pub phase: String,
    pub started_at_ns: i64,
    pub updated_at_ns: i64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub completed_file_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pinned_prefixes: Vec<String>,
    #[serde(default)]
    pub evict_lru: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_cache_bytes: Option<u64>,
    pub cas_dir: String,
}

/// Persistent per-drive upload pause triggered by `403 storageQuotaExceeded` or
/// `403 teamDriveFileLimitExceeded`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct QuotaPauseRecord {
    pub drive_key: String,
    pub reason: String,
    pub message: String,
    pub paused_at_ns: i64,
}

impl DbItemRecord {
    /// Builds a database record from a [`DriveFile`] plus local materialization metadata.
    pub fn from_drive_file(
        file: &DriveFile,
        local_rel_path: Option<String>,
        mtime_ns: i64,
        placeholder_mode: Option<String>,
    ) -> Self {
        let extra_parents: Vec<String> = file.parents.iter().skip(1).cloned().collect();
        Self {
            file_id: file.id.clone(),
            parent_id: file.primary_parent().map(str::to_string),
            drive_id: file.drive_id.clone(),
            remote_name: file.name.clone(),
            local_rel_path,
            mime_type: file.mime_type.clone(),
            md5_checksum: file.md5_checksum.clone(),
            sha256_checksum: file.sha256_checksum.clone(),
            size: file.size,
            mtime_ns,
            modified_time: file.modified_time.clone(),
            version: file.version,
            trashed: file.trashed,
            shortcut_target_id: file.shortcut_details.as_ref().map(|s| s.target_id.clone()),
            shortcut_target_mime: file
                .shortcut_details
                .as_ref()
                .and_then(|s| s.target_mime_type.clone()),
            placeholder_mode,
            capabilities: file.capabilities,
            residency: FileResidency::Cached,
            last_accessed_ns: 0,
            cached_bytes: 0,
            locally_dirty: false,
            app_properties: file.app_properties.clone(),
            properties: file.properties.clone(),
            label_info: file.label_info.clone(),
            extra_parents,
            starred: file.starred,
            shared_with_me: file.shared_with_me,
            owners: file.owners.clone(),
            full_text: file.full_text.clone(),
        }
    }

    /// Converts this database row back into a Drive API v3 [`DriveFile`].
    pub fn to_drive_file(&self) -> DriveFile {
        let shortcut_details = self.shortcut_target_id.as_ref().map(|tid| ShortcutDetails {
            target_id: tid.clone(),
            target_mime_type: self.shortcut_target_mime.clone(),
        });
        let mut parents: Vec<String> = self.parent_id.clone().into_iter().collect();
        parents.extend(self.extra_parents.iter().cloned());
        DriveFile {
            id: self.file_id.clone(),
            name: self.remote_name.clone(),
            mime_type: self.mime_type.clone(),
            parents,
            md5_checksum: self.md5_checksum.clone(),
            sha256_checksum: self.sha256_checksum.clone(),
            size: self.size,
            modified_time: self.modified_time.clone(),
            version: self.version,
            trashed: self.trashed,
            starred: self.starred,
            shared_with_me: self.shared_with_me,
            owners: self.owners.clone(),
            full_text: self.full_text.clone(),
            drive_id: self.drive_id.clone(),
            shortcut_details,
            capabilities: self.capabilities,
            app_properties: self.app_properties.clone(),
            properties: self.properties.clone(),
            label_info: self.label_info.clone(),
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
                sha256_checksum TEXT,
                size INTEGER NOT NULL DEFAULT 0,
                mtime_ns INTEGER NOT NULL DEFAULT 0,
                modified_time TEXT NOT NULL DEFAULT '',
                version INTEGER,
                trashed INTEGER NOT NULL DEFAULT 0,
                shortcut_target_id TEXT,
                shortcut_target_mime TEXT,
                placeholder_mode TEXT,
                capabilities_json TEXT,
                residency TEXT NOT NULL DEFAULT 'cached',
                last_accessed_ns INTEGER NOT NULL DEFAULT 0,
                cached_bytes INTEGER NOT NULL DEFAULT 0,
                locally_dirty INTEGER NOT NULL DEFAULT 0,
                app_properties_json TEXT,
                properties_json TEXT,
                label_info_json TEXT,
                extra_parents_json TEXT,
                starred INTEGER NOT NULL DEFAULT 0,
                shared_with_me INTEGER NOT NULL DEFAULT 0,
                owners_json TEXT,
                full_text TEXT
            );

            CREATE INDEX IF NOT EXISTS idx_items_parent
                ON items (drive_id, parent_id);
            CREATE INDEX IF NOT EXISTS idx_items_parent_id
                ON items (parent_id);
            CREATE INDEX IF NOT EXISTS idx_items_local_path
                ON items (local_rel_path);
            CREATE INDEX IF NOT EXISTS idx_items_residency_lru
                ON items (residency, locally_dirty, last_accessed_ns);
            CREATE INDEX IF NOT EXISTS idx_items_remote_name
                ON items (remote_name);
            CREATE INDEX IF NOT EXISTS idx_items_mime_type
                ON items (mime_type);
            CREATE INDEX IF NOT EXISTS idx_items_modified_time
                ON items (modified_time);
            DROP INDEX IF EXISTS idx_items_flags;
            CREATE INDEX IF NOT EXISTS idx_items_trashed_true
                ON items (file_id) WHERE trashed = 1;
            CREATE INDEX IF NOT EXISTS idx_items_starred_true
                ON items (file_id) WHERE starred = 1;
            CREATE INDEX IF NOT EXISTS idx_items_shared_true
                ON items (file_id) WHERE shared_with_me = 1;

            CREATE TABLE IF NOT EXISTS item_parents (
                parent_id TEXT NOT NULL,
                file_id TEXT NOT NULL,
                PRIMARY KEY (parent_id, file_id)
            );
            CREATE INDEX IF NOT EXISTS idx_item_parents_file
                ON item_parents (file_id);

            CREATE TABLE IF NOT EXISTS item_owners (
                owner_email TEXT NOT NULL,
                file_id TEXT NOT NULL,
                PRIMARY KEY (owner_email, file_id)
            );
            CREATE INDEX IF NOT EXISTS idx_item_owners_file
                ON item_owners (file_id);

            CREATE TABLE IF NOT EXISTS item_app_properties (
                prop_key TEXT NOT NULL,
                prop_value TEXT NOT NULL,
                file_id TEXT NOT NULL,
                PRIMARY KEY (prop_key, prop_value, file_id)
            );
            CREATE INDEX IF NOT EXISTS idx_item_app_props_file
                ON item_app_properties (file_id);

            CREATE TABLE IF NOT EXISTS item_properties (
                prop_key TEXT NOT NULL,
                prop_value TEXT NOT NULL,
                file_id TEXT NOT NULL,
                PRIMARY KEY (prop_key, prop_value, file_id)
            );
            CREATE INDEX IF NOT EXISTS idx_item_props_file
                ON item_properties (file_id);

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

            CREATE TABLE IF NOT EXISTS resumable_downloads (
                file_id TEXT PRIMARY KEY,
                part_path TEXT NOT NULL,
                dest_path TEXT NOT NULL,
                expected_size INTEGER NOT NULL DEFAULT 0,
                downloaded_bytes INTEGER NOT NULL DEFAULT 0,
                expected_version INTEGER,
                expected_md5 TEXT,
                expected_sha256 TEXT,
                updated_at_ns INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS account_meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp_ns INTEGER NOT NULL,
                event_kind TEXT NOT NULL,
                file_id TEXT,
                local_path TEXT,
                detail TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS conflicts (
                conflict_id TEXT PRIMARY KEY,
                file_id TEXT NOT NULL,
                conflict_copy_file_id TEXT,
                original_name TEXT NOT NULL,
                local_rel_path TEXT NOT NULL,
                conflict_copy_rel_path TEXT NOT NULL,
                reason TEXT NOT NULL,
                local_md5 TEXT,
                remote_md5 TEXT,
                detected_at_ns INTEGER NOT NULL,
                resolved INTEGER NOT NULL DEFAULT 0,
                resolution_strategy TEXT,
                resolved_at_ns INTEGER
            );

            CREATE INDEX IF NOT EXISTS idx_conflicts_file_id
                ON conflicts (file_id);
            CREATE INDEX IF NOT EXISTS idx_conflicts_resolved
                ON conflicts (resolved);

            CREATE TABLE IF NOT EXISTS quota_pauses (
                drive_key TEXT PRIMARY KEY,
                reason TEXT NOT NULL,
                message TEXT NOT NULL,
                paused_at_ns INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS mode_migration_journal (
                migration_id TEXT PRIMARY KEY,
                from_mode TEXT NOT NULL,
                to_mode TEXT NOT NULL,
                phase TEXT NOT NULL,
                started_at_ns INTEGER NOT NULL,
                updated_at_ns INTEGER NOT NULL,
                completed_files_json TEXT NOT NULL DEFAULT '[]',
                pinned_prefixes_json TEXT NOT NULL DEFAULT '[]',
                evict_lru INTEGER NOT NULL DEFAULT 0,
                max_cache_bytes INTEGER,
                cas_dir TEXT NOT NULL
            );
            ",
        )?;
        // Non-destructive migrations for pre-v0.4 SQLite DBs.
        ensure_column(&self.conn, "items", "capabilities_json", "TEXT")?;
        ensure_column(&self.conn, "items", "sha256_checksum", "TEXT")?;
        ensure_column(
            &self.conn,
            "items",
            "modified_time",
            "TEXT NOT NULL DEFAULT ''",
        )?;
        ensure_column(&self.conn, "items", "version", "INTEGER")?;
        ensure_column(
            &self.conn,
            "items",
            "residency",
            "TEXT NOT NULL DEFAULT 'cached'",
        )?;
        ensure_column(
            &self.conn,
            "items",
            "last_accessed_ns",
            "INTEGER NOT NULL DEFAULT 0",
        )?;
        ensure_column(
            &self.conn,
            "items",
            "cached_bytes",
            "INTEGER NOT NULL DEFAULT 0",
        )?;
        ensure_column(
            &self.conn,
            "items",
            "locally_dirty",
            "INTEGER NOT NULL DEFAULT 0",
        )?;
        ensure_column(&self.conn, "shared_drives", "role", "TEXT")?;
        ensure_column(&self.conn, "shared_drives", "capabilities_json", "TEXT")?;
        ensure_column(&self.conn, "items", "app_properties_json", "TEXT")?;
        ensure_column(&self.conn, "items", "properties_json", "TEXT")?;
        ensure_column(&self.conn, "items", "label_info_json", "TEXT")?;
        ensure_column(&self.conn, "items", "extra_parents_json", "TEXT")?;
        ensure_column(&self.conn, "items", "starred", "INTEGER NOT NULL DEFAULT 0")?;
        ensure_column(
            &self.conn,
            "items",
            "shared_with_me",
            "INTEGER NOT NULL DEFAULT 0",
        )?;
        ensure_column(&self.conn, "items", "owners_json", "TEXT")?;
        ensure_column(&self.conn, "items", "full_text", "TEXT")?;
        // Backfill `item_parents` for any legacy rows migrated from pre-v0.7 databases.
        self.conn.execute(
            "INSERT OR IGNORE INTO item_parents (parent_id, file_id)
             SELECT parent_id, file_id FROM items WHERE parent_id IS NOT NULL",
            [],
        )?;
        // Ensure tamper-evident hash-chained compliance audit table & append-only triggers exist.
        ensure_compliance_audit_schema(&self.conn)?;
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
    /// Automatically redacts any OAuth/Bearer token patterns before writing to SQLite.
    pub fn append_audit_event(
        &mut self,
        event_kind: &str,
        file_id: Option<&str>,
        local_path: Option<&str>,
        detail: &str,
    ) -> Result<i64, GDriveError> {
        let now = now_ns();
        let safe_detail = redact_auth_patterns(detail);
        self.conn.execute(
            "INSERT INTO audit_log (timestamp_ns, event_kind, file_id, local_path, detail)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![now, event_kind, file_id, local_path, safe_detail],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    /// Associates this SQLite database with a specific account identifier for multi-account isolation.
    pub fn set_account_id(&mut self, account_id: &str) -> Result<(), GDriveError> {
        self.conn.execute(
            "INSERT INTO account_meta (key, value) VALUES ('account_id', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![account_id],
        )?;
        Ok(())
    }

    /// Returns the account identifier associated with this SQLite database, if set.
    pub fn get_account_id(&self) -> Result<Option<String>, GDriveError> {
        let val = self
            .conn
            .query_row(
                "SELECT value FROM account_meta WHERE key = 'account_id'",
                [],
                |row| row.get(0),
            )
            .optional()?;
        Ok(val)
    }

    /// Persists the active sync mode (`Mirror` vs `StreamFiles`) in `account_meta`.
    pub fn set_sync_mode(&mut self, mode: SyncMode) -> Result<(), GDriveError> {
        let val = match mode {
            SyncMode::Mirror => "mirror",
            SyncMode::StreamFiles => "stream_files",
        };
        self.conn.execute(
            "INSERT INTO account_meta (key, value) VALUES ('sync_mode', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![val],
        )?;
        Ok(())
    }

    /// Reads the persisted sync mode from `account_meta`, if explicitly stored.
    pub fn get_sync_mode(&self) -> Result<Option<SyncMode>, GDriveError> {
        let raw: Option<String> = self
            .conn
            .query_row(
                "SELECT value FROM account_meta WHERE key = 'sync_mode'",
                [],
                |row| row.get(0),
            )
            .optional()?;
        Ok(raw.map(|s| match s.as_str() {
            "stream_files" | "stream" => SyncMode::StreamFiles,
            _ => SyncMode::Mirror,
        }))
    }

    /// Atomically inserts or updates a crash-safe Mirror <-> Stream migration journal row.
    pub fn upsert_migration_journal(
        &mut self,
        journal: &ModeMigrationJournal,
    ) -> Result<(), GDriveError> {
        let from_str = match journal.from_mode {
            SyncMode::Mirror => "mirror",
            SyncMode::StreamFiles => "stream_files",
        };
        let to_str = match journal.to_mode {
            SyncMode::Mirror => "mirror",
            SyncMode::StreamFiles => "stream_files",
        };
        let completed_json = serde_json::to_string(&journal.completed_file_ids)?;
        let pinned_json = serde_json::to_string(&journal.pinned_prefixes)?;
        let max_cache_i64 = journal
            .max_cache_bytes
            .map(|b| i64::try_from(b).unwrap_or(i64::MAX));
        self.conn.execute(
            "INSERT INTO mode_migration_journal (
                migration_id, from_mode, to_mode, phase, started_at_ns, updated_at_ns,
                completed_files_json, pinned_prefixes_json, evict_lru, max_cache_bytes, cas_dir
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
             ON CONFLICT(migration_id) DO UPDATE SET
                from_mode = excluded.from_mode,
                to_mode = excluded.to_mode,
                phase = excluded.phase,
                updated_at_ns = excluded.updated_at_ns,
                completed_files_json = excluded.completed_files_json,
                pinned_prefixes_json = excluded.pinned_prefixes_json,
                evict_lru = excluded.evict_lru,
                max_cache_bytes = excluded.max_cache_bytes,
                cas_dir = excluded.cas_dir",
            params![
                journal.migration_id,
                from_str,
                to_str,
                journal.phase,
                journal.started_at_ns,
                journal.updated_at_ns,
                completed_json,
                pinned_json,
                if journal.evict_lru { 1i64 } else { 0i64 },
                max_cache_i64,
                journal.cas_dir,
            ],
        )?;
        Ok(())
    }

    /// Returns the active `'in_progress'` mode migration journal if a previous migration
    /// was interrupted mid-flight (crash recovery).
    pub fn get_active_migration_journal(
        &self,
    ) -> Result<Option<ModeMigrationJournal>, GDriveError> {
        let row = self
            .conn
            .query_row(
                "SELECT migration_id, from_mode, to_mode, phase, started_at_ns, updated_at_ns,
                        completed_files_json, pinned_prefixes_json, evict_lru, max_cache_bytes, cas_dir
                 FROM mode_migration_journal
                 WHERE phase = 'in_progress'
                 ORDER BY updated_at_ns DESC
                 LIMIT 1",
                [],
                row_to_migration_journal,
            )
            .optional()?;
        Ok(row)
    }

    /// Lists all mode migration journal entries in chronological order (`started_at_ns ASC`).
    pub fn list_migration_journals(&self) -> Result<Vec<ModeMigrationJournal>, GDriveError> {
        let mut stmt = self.conn.prepare(
            "SELECT migration_id, from_mode, to_mode, phase, started_at_ns, updated_at_ns,
                    completed_files_json, pinned_prefixes_json, evict_lru, max_cache_bytes, cas_dir
             FROM mode_migration_journal
             ORDER BY started_at_ns ASC, migration_id ASC",
        )?;
        let rows = stmt.query_map([], row_to_migration_journal)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Updates an item's SHA-256 checksum, residency, cached bytes, access timestamp, and dirty bit.
    pub fn update_item_migration_state(
        &mut self,
        file_id: &str,
        sha256_checksum: Option<&str>,
        residency: FileResidency,
        cached_bytes: u64,
        last_accessed_ns: i64,
        locally_dirty: bool,
    ) -> Result<(), GDriveError> {
        let cached_i64 = i64::try_from(cached_bytes).unwrap_or(i64::MAX);
        self.conn.execute(
            "UPDATE items
             SET sha256_checksum = COALESCE(?2, sha256_checksum),
                 residency = ?3,
                 cached_bytes = ?4,
                 last_accessed_ns = ?5,
                 locally_dirty = ?6
             WHERE file_id = ?1",
            params![
                file_id,
                sha256_checksum,
                residency.as_str(),
                cached_i64,
                last_accessed_ns,
                if locally_dirty { 1i64 } else { 0i64 },
            ],
        )?;
        Ok(())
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

    /// Appends a tamper-evident hash-chained compliance audit entry into `compliance_audit_log`.
    pub fn append_compliance_audit(
        &mut self,
        input: &ComplianceAuditInput,
    ) -> Result<ComplianceAuditEntry, GDriveError> {
        append_compliance_audit_conn(&mut self.conn, input)
    }

    /// Convenience helper to record one security-relevant compliance audit event using current UTC time.
    pub fn record_compliance_event(
        &mut self,
        actor: &str,
        action: AuditAction,
        path: &str,
        content_hash: &str,
        detail: &str,
    ) -> Result<ComplianceAuditEntry, GDriveError> {
        let input = ComplianceAuditInput::new(actor, action, path, content_hash, detail);
        self.append_compliance_audit(&input)
    }

    /// Atomically appends a batch of hash-chained compliance audit entries inside one transaction.
    pub fn append_compliance_audit_batch(
        &mut self,
        inputs: &[ComplianceAuditInput],
    ) -> Result<Vec<ComplianceAuditEntry>, GDriveError> {
        append_compliance_audit_batch_conn(&mut self.conn, inputs)
    }

    /// Queries filtered hash-chained compliance audit entries in deterministic `seq ASC` order.
    pub fn query_compliance_audit(
        &self,
        filter: &AuditQueryFilter,
    ) -> Result<Vec<ComplianceAuditEntry>, GDriveError> {
        query_compliance_audit_conn(&self.conn, filter)
    }

    /// Exports filtered compliance audit entries as `json`, `jsonl`, or formula-injection-safe `csv`.
    pub fn export_compliance_audit(
        &self,
        filter: &AuditQueryFilter,
        format: AuditExportFormat,
    ) -> Result<String, GDriveError> {
        let entries = self.query_compliance_audit(filter)?;
        export_audit_entries(&entries, format)
    }

    /// Verifies cryptographic continuity of the entire `compliance_audit_log` hash chain.
    pub fn verify_compliance_audit_chain(
        &self,
        expected_anchor: Option<&AuditChainAnchor>,
    ) -> Result<AuditChainVerificationReport, GDriveError> {
        verify_compliance_audit_chain_conn(&self.conn, expected_anchor)
    }

    /// Returns the current compliance audit chain head anchor `(seq, head_hash)`.
    pub fn compliance_audit_head_anchor(&self) -> Result<AuditChainAnchor, GDriveError> {
        current_chain_anchor_conn(&self.conn)
    }

    /// Inserts or updates a single Drive item record by `file_id`.
    pub fn upsert_item(&mut self, item: &DbItemRecord) -> Result<(), GDriveError> {
        if item.file_id.trim().is_empty() {
            return Err(GDriveError::InvalidFileId(item.file_id.clone()));
        }
        upsert_item_with_conn(&self.conn, item, false)
    }

    /// Atomically upserts a batch of Drive item records inside one SQLite transaction.
    pub fn upsert_items_tx(&mut self, items: &[DbItemRecord]) -> Result<(), GDriveError> {
        let tx = self.conn.transaction()?;
        for item in items {
            if item.file_id.trim().is_empty() {
                return Err(GDriveError::InvalidFileId(item.file_id.clone()));
            }
            upsert_item_with_conn(&tx, item, false)?;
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
        tx.execute("DELETE FROM item_parents", [])?;
        tx.execute("DELETE FROM item_owners", [])?;
        tx.execute("DELETE FROM item_app_properties", [])?;
        tx.execute("DELETE FROM item_properties", [])?;
        for item in items {
            if item.file_id.trim().is_empty() {
                return Err(GDriveError::InvalidFileId(item.file_id.clone()));
            }
            upsert_item_with_conn(&tx, item, true)?;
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
        let sql = format!("SELECT {ITEMS_SELECT_COLUMNS} FROM items WHERE file_id = ?1");
        let row = self
            .conn
            .query_row(&sql, params![file_id], row_to_item)
            .optional()?;
        Ok(row)
    }

    /// Fetches an item by its materialized `local_rel_path`.
    pub fn get_item_by_local_path(
        &self,
        local_rel_path: &str,
    ) -> Result<Option<DbItemRecord>, GDriveError> {
        let sql = format!(
            "SELECT {ITEMS_SELECT_COLUMNS} FROM items WHERE local_rel_path = ?1 AND trashed = 0
             ORDER BY file_id ASC LIMIT 1"
        );
        let row = self
            .conn
            .query_row(&sql, params![local_rel_path], row_to_item)
            .optional()?;
        Ok(row)
    }

    /// Resolves an item by exact `file_id` first, falling back to `local_rel_path`.
    pub fn resolve_item_by_id_or_path(
        &self,
        id_or_path: &str,
    ) -> Result<Option<DbItemRecord>, GDriveError> {
        if let Some(by_id) = self.get_item(id_or_path)? {
            return Ok(Some(by_id));
        }
        let normalized = id_or_path.trim().trim_start_matches("./");
        self.get_item_by_local_path(normalized)
    }

    /// Updates residency state, LRU access timestamp, cached byte size, and dirty flag for `file_id`.
    pub fn update_item_residency(
        &mut self,
        file_id: &str,
        residency: FileResidency,
        cached_bytes: u64,
        last_accessed_ns: i64,
        locally_dirty: bool,
    ) -> Result<bool, GDriveError> {
        let bytes_i64 = i64::try_from(cached_bytes).unwrap_or(i64::MAX);
        let dirty_i64 = i64::from(locally_dirty);
        let n = self.conn.execute(
            "UPDATE items
             SET residency = ?1, cached_bytes = ?2, last_accessed_ns = ?3, locally_dirty = ?4
             WHERE file_id = ?5",
            params![
                residency.as_str(),
                bytes_i64,
                last_accessed_ns,
                dirty_i64,
                file_id
            ],
        )?;
        Ok(n > 0)
    }

    /// Marks `file_id` as recently accessed at `accessed_ns` (or current wall clock if `None`).
    pub fn touch_item_access(
        &mut self,
        file_id: &str,
        accessed_ns: Option<i64>,
    ) -> Result<bool, GDriveError> {
        let ts = accessed_ns.unwrap_or_else(now_ns);
        let n = self.conn.execute(
            "UPDATE items SET last_accessed_ns = ?1 WHERE file_id = ?2",
            params![ts, file_id],
        )?;
        Ok(n > 0)
    }

    /// Marks `file_id` dirty or clean (dirty items are strictly protected from LRU eviction).
    pub fn set_item_locally_dirty(
        &mut self,
        file_id: &str,
        locally_dirty: bool,
    ) -> Result<bool, GDriveError> {
        let n = self.conn.execute(
            "UPDATE items SET locally_dirty = ?1 WHERE file_id = ?2",
            params![i64::from(locally_dirty), file_id],
        )?;
        Ok(n > 0)
    }

    /// Lists clean `Cached` non-trashed items in strict deterministic LRU order
    /// (`last_accessed_ns ASC, file_id ASC`). `PinnedOffline`, `CloudStub`, and dirty items are excluded.
    pub fn list_lru_evictable_items(&self) -> Result<Vec<DbItemRecord>, GDriveError> {
        let sql = format!(
            "SELECT {ITEMS_SELECT_COLUMNS}
             FROM items
             WHERE trashed = 0 AND residency = 'cached' AND locally_dirty = 0
             ORDER BY last_accessed_ns ASC, file_id ASC"
        );
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map([], row_to_item)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Computes Stream Files residency and byte usage statistics across all active items.
    pub fn cache_usage_summary(&self) -> Result<CacheUsageSummary, GDriveError> {
        let items = self.list_items()?;
        let mut summary = CacheUsageSummary::default();
        for item in items {
            if item.trashed || item.mime_type == crate::model::MIME_FOLDER {
                continue;
            }
            if item.locally_dirty {
                summary.dirty_count += 1;
                summary.dirty_bytes = summary
                    .dirty_bytes
                    .saturating_add(item.cached_bytes.max(item.size));
            }
            match item.residency {
                FileResidency::CloudStub => summary.stub_count += 1,
                FileResidency::Cached => {
                    summary.cached_count += 1;
                    summary.cached_bytes = summary.cached_bytes.saturating_add(item.cached_bytes);
                }
                FileResidency::PinnedOffline => {
                    summary.pinned_count += 1;
                    summary.pinned_bytes = summary.pinned_bytes.saturating_add(item.cached_bytes);
                }
            }
        }
        Ok(summary)
    }

    /// Deletes an item by `file_id` and cleans up auxiliary search index rows.
    pub fn delete_item(&mut self, file_id: &str) -> Result<bool, GDriveError> {
        let n = self
            .conn
            .execute("DELETE FROM items WHERE file_id = ?1", params![file_id])?;
        let _ = self.conn.execute(
            "DELETE FROM item_parents WHERE file_id = ?1",
            params![file_id],
        )?;
        let _ = self.conn.execute(
            "DELETE FROM item_owners WHERE file_id = ?1",
            params![file_id],
        )?;
        let _ = self.conn.execute(
            "DELETE FROM item_app_properties WHERE file_id = ?1",
            params![file_id],
        )?;
        let _ = self.conn.execute(
            "DELETE FROM item_properties WHERE file_id = ?1",
            params![file_id],
        )?;
        Ok(n > 0)
    }

    /// Updates locally indexed `full_text` content for `file_id` (used by `fullText contains`).
    pub fn set_item_full_text(
        &mut self,
        file_id: &str,
        full_text: Option<&str>,
    ) -> Result<bool, GDriveError> {
        let n = self.conn.execute(
            "UPDATE items SET full_text = ?1 WHERE file_id = ?2",
            params![full_text, file_id],
        )?;
        Ok(n > 0)
    }

    /// Lists all items in deterministic `file_id ASC` order.
    pub fn list_items(&self) -> Result<Vec<DbItemRecord>, GDriveError> {
        let sql = format!("SELECT {ITEMS_SELECT_COLUMNS} FROM items ORDER BY file_id ASC");
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map([], row_to_item)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Lists all trashed items in deterministic `file_id ASC` order.
    pub fn list_trashed_items(&self) -> Result<Vec<DbItemRecord>, GDriveError> {
        let sql = format!(
            "SELECT {ITEMS_SELECT_COLUMNS} FROM items WHERE trashed = 1 ORDER BY file_id ASC"
        );
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map([], row_to_item)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Parses and executes a Google Drive API v3 `q=` search expression locally against SQLite WAL
    /// using strictly parameterized SQL (zero SQL injection, zero network round-trips).
    pub fn search_query(&self, q: &str) -> Result<Vec<DbItemRecord>, GDriveError> {
        let (_, compiled) = parse_and_compile_query(q)?;
        let sql = format!(
            "SELECT {ITEMS_SELECT_COLUMNS} FROM items WHERE {} ORDER BY items.file_id ASC",
            compiled.where_clause
        );
        let sql_values: Vec<SqliteValue> = compiled
            .params
            .into_iter()
            .map(|p| match p {
                SqlParam::Text(s) => SqliteValue::Text(s),
                SqlParam::Int(i) => SqliteValue::Integer(i),
            })
            .collect();
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(params_from_iter(sql_values), row_to_item)?;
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

    /// Inserts or updates a pending resumable `.part` download session.
    pub fn upsert_download_session(
        &mut self,
        session: &ResumableDownloadSession,
    ) -> Result<(), GDriveError> {
        let now = now_ns();
        let expected_i64 = i64::try_from(session.expected_size).unwrap_or(i64::MAX);
        let downloaded_i64 = i64::try_from(session.downloaded_bytes).unwrap_or(i64::MAX);
        let version_i64 = session
            .expected_version
            .map(|v| i64::try_from(v).unwrap_or(i64::MAX));
        self.conn.execute(
            "INSERT INTO resumable_downloads (
                file_id, part_path, dest_path, expected_size, downloaded_bytes,
                expected_version, expected_md5, expected_sha256, updated_at_ns
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(file_id) DO UPDATE SET
                part_path = excluded.part_path,
                dest_path = excluded.dest_path,
                expected_size = excluded.expected_size,
                downloaded_bytes = excluded.downloaded_bytes,
                expected_version = excluded.expected_version,
                expected_md5 = excluded.expected_md5,
                expected_sha256 = excluded.expected_sha256,
                updated_at_ns = excluded.updated_at_ns",
            params![
                session.file_id,
                session.part_path,
                session.dest_path,
                expected_i64,
                downloaded_i64,
                version_i64,
                session.expected_md5,
                session.expected_sha256,
                now
            ],
        )?;
        Ok(())
    }

    /// Fetches a pending resumable download session by `file_id`.
    pub fn get_download_session(
        &self,
        file_id: &str,
    ) -> Result<Option<ResumableDownloadSession>, GDriveError> {
        let row = self
            .conn
            .query_row(
                "SELECT file_id, part_path, dest_path, expected_size, downloaded_bytes,
                        expected_version, expected_md5, expected_sha256
                 FROM resumable_downloads WHERE file_id = ?1",
                params![file_id],
                row_to_download_session,
            )
            .optional()?;
        Ok(row)
    }

    /// Deletes a completed or invalidated resumable download session.
    pub fn delete_download_session(&mut self, file_id: &str) -> Result<bool, GDriveError> {
        let n = self.conn.execute(
            "DELETE FROM resumable_downloads WHERE file_id = ?1",
            params![file_id],
        )?;
        Ok(n > 0)
    }

    /// Lists all pending resumable download sessions in deterministic `file_id ASC` order.
    pub fn list_download_sessions(&self) -> Result<Vec<ResumableDownloadSession>, GDriveError> {
        let mut stmt = self.conn.prepare(
            "SELECT file_id, part_path, dest_path, expected_size, downloaded_bytes,
                    expected_version, expected_md5, expected_sha256
             FROM resumable_downloads ORDER BY file_id ASC",
        )?;
        let rows = stmt.query_map([], row_to_download_session)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Runs `PRAGMA integrity_check;` on the SQLite WAL database and returns `"ok"` when healthy.
    pub fn integrity_check(&self) -> Result<String, GDriveError> {
        let mut stmt = self.conn.prepare("PRAGMA integrity_check;")?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        let mut results = Vec::new();
        for row in rows {
            results.push(row?);
        }
        if results.is_empty() {
            Ok("unknown".to_string())
        } else {
            Ok(results.join("; "))
        }
    }

    /// Inserts or updates a sync conflict record in SQLite WAL.
    pub fn upsert_conflict(&mut self, record: &ConflictRecord) -> Result<(), GDriveError> {
        let resolved_i64 = i64::from(record.resolved);
        self.conn.execute(
            "INSERT INTO conflicts (
                conflict_id, file_id, conflict_copy_file_id, original_name,
                local_rel_path, conflict_copy_rel_path, reason, local_md5, remote_md5,
                detected_at_ns, resolved, resolution_strategy, resolved_at_ns
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
             ON CONFLICT(conflict_id) DO UPDATE SET
                file_id = excluded.file_id,
                conflict_copy_file_id = excluded.conflict_copy_file_id,
                original_name = excluded.original_name,
                local_rel_path = excluded.local_rel_path,
                conflict_copy_rel_path = excluded.conflict_copy_rel_path,
                reason = excluded.reason,
                local_md5 = excluded.local_md5,
                remote_md5 = excluded.remote_md5,
                detected_at_ns = excluded.detected_at_ns,
                resolved = excluded.resolved,
                resolution_strategy = excluded.resolution_strategy,
                resolved_at_ns = excluded.resolved_at_ns",
            params![
                record.conflict_id,
                record.file_id,
                record.conflict_copy_file_id,
                record.original_name,
                record.local_rel_path,
                record.conflict_copy_rel_path,
                record.reason,
                record.local_md5,
                record.remote_md5,
                record.detected_at_ns,
                resolved_i64,
                record.resolution_strategy,
                record.resolved_at_ns
            ],
        )?;
        Ok(())
    }

    /// Fetches a conflict record by exact `conflict_id`.
    pub fn get_conflict(&self, conflict_id: &str) -> Result<Option<ConflictRecord>, GDriveError> {
        let row = self
            .conn
            .query_row(
                "SELECT conflict_id, file_id, conflict_copy_file_id, original_name,
                        local_rel_path, conflict_copy_rel_path, reason, local_md5, remote_md5,
                        detected_at_ns, resolved, resolution_strategy, resolved_at_ns
                 FROM conflicts WHERE conflict_id = ?1",
                params![conflict_id],
                row_to_conflict,
            )
            .optional()?;
        Ok(row)
    }

    /// Resolves a conflict record by `conflict_id`, canonical `file_id`, `conflict_copy_file_id`,
    /// `local_rel_path`, or `conflict_copy_rel_path`, prioritizing unresolved conflicts first.
    pub fn resolve_conflict_by_id_or_path(
        &self,
        id_or_path: &str,
    ) -> Result<Option<ConflictRecord>, GDriveError> {
        let normalized = id_or_path.trim().trim_start_matches("./");
        let row = self
            .conn
            .query_row(
                "SELECT conflict_id, file_id, conflict_copy_file_id, original_name,
                        local_rel_path, conflict_copy_rel_path, reason, local_md5, remote_md5,
                        detected_at_ns, resolved, resolution_strategy, resolved_at_ns
                 FROM conflicts
                 WHERE conflict_id = ?1
                    OR file_id = ?1
                    OR conflict_copy_file_id = ?1
                    OR local_rel_path = ?2
                    OR conflict_copy_rel_path = ?2
                 ORDER BY resolved ASC, detected_at_ns DESC, conflict_id ASC
                 LIMIT 1",
                params![id_or_path.trim(), normalized],
                row_to_conflict,
            )
            .optional()?;
        Ok(row)
    }

    /// Marks `conflict_id` resolved with the chosen strategy (`keep-local`, `keep-remote`, `keep-both`).
    pub fn mark_conflict_resolved(
        &mut self,
        conflict_id: &str,
        strategy: &str,
    ) -> Result<bool, GDriveError> {
        let now = now_ns();
        let n = self.conn.execute(
            "UPDATE conflicts
             SET resolved = 1, resolution_strategy = ?1, resolved_at_ns = ?2
             WHERE conflict_id = ?3",
            params![strategy, now, conflict_id],
        )?;
        Ok(n > 0)
    }

    /// Lists conflicts in deterministic `conflict_id ASC` order.
    pub fn list_conflicts(
        &self,
        include_resolved: bool,
    ) -> Result<Vec<ConflictRecord>, GDriveError> {
        let sql = if include_resolved {
            "SELECT conflict_id, file_id, conflict_copy_file_id, original_name,
                    local_rel_path, conflict_copy_rel_path, reason, local_md5, remote_md5,
                    detected_at_ns, resolved, resolution_strategy, resolved_at_ns
             FROM conflicts ORDER BY resolved ASC, conflict_id ASC"
        } else {
            "SELECT conflict_id, file_id, conflict_copy_file_id, original_name,
                    local_rel_path, conflict_copy_rel_path, reason, local_md5, remote_md5,
                    detected_at_ns, resolved, resolution_strategy, resolved_at_ns
             FROM conflicts WHERE resolved = 0 ORDER BY conflict_id ASC"
        };
        let mut stmt = self.conn.prepare(sql)?;
        let rows = stmt.query_map([], row_to_conflict)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Pauses uploads for My Drive (`None`) or a specific Shared Drive (`Some(drive_id)`) after
    /// `403 storageQuotaExceeded` / `403 teamDriveFileLimitExceeded`.
    pub fn set_drive_quota_paused(
        &mut self,
        drive_id: Option<&str>,
        reason: &str,
        message: &str,
    ) -> Result<(), GDriveError> {
        let key = drive_token_key(drive_id);
        let now = now_ns();
        let safe_msg = redact_auth_patterns(message);
        self.conn.execute(
            "INSERT INTO quota_pauses (drive_key, reason, message, paused_at_ns)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(drive_key) DO UPDATE SET
                reason = excluded.reason,
                message = excluded.message,
                paused_at_ns = excluded.paused_at_ns",
            params![key, reason, safe_msg, now],
        )?;
        Ok(())
    }

    /// Clears a quota upload pause for My Drive (`None`) or a Shared Drive (`Some(drive_id)`).
    pub fn clear_drive_quota_paused(
        &mut self,
        drive_id: Option<&str>,
    ) -> Result<bool, GDriveError> {
        let key = drive_token_key(drive_id);
        let n = self.conn.execute(
            "DELETE FROM quota_pauses WHERE drive_key = ?1",
            params![key],
        )?;
        Ok(n > 0)
    }

    /// Returns `true` if uploads for `drive_id` (or My Drive if `None`) are paused due to quota.
    pub fn is_drive_quota_paused(&self, drive_id: Option<&str>) -> Result<bool, GDriveError> {
        let key = drive_token_key(drive_id);
        let exists = self
            .conn
            .query_row(
                "SELECT 1 FROM quota_pauses WHERE drive_key = ?1",
                params![key],
                |row| row.get::<_, i64>(0),
            )
            .optional()?;
        Ok(exists.is_some())
    }

    /// Lists all drives currently paused due to storage quota or Shared Drive file limits.
    pub fn list_quota_pauses(&self) -> Result<Vec<QuotaPauseRecord>, GDriveError> {
        let mut stmt = self.conn.prepare(
            "SELECT drive_key, reason, message, paused_at_ns
             FROM quota_pauses ORDER BY drive_key ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(QuotaPauseRecord {
                drive_key: row.get(0)?,
                reason: row.get(1)?,
                message: row.get(2)?,
                paused_at_ns: row.get(3)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Caches the most recently observed Drive API v3 `storageQuota` in SQLite WAL.
    pub fn set_cached_storage_quota(&mut self, quota: &StorageQuota) -> Result<(), GDriveError> {
        let json = serde_json::to_string(quota)?;
        self.conn.execute(
            "INSERT INTO account_meta (key, value) VALUES ('storage_quota_json', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![json],
        )?;
        Ok(())
    }

    /// Reads the cached Drive API v3 `storageQuota` from SQLite WAL, if present.
    pub fn get_cached_storage_quota(&self) -> Result<Option<StorageQuota>, GDriveError> {
        let raw: Option<String> = self
            .conn
            .query_row(
                "SELECT value FROM account_meta WHERE key = 'storage_quota_json'",
                [],
                |row| row.get(0),
            )
            .optional()?;
        match raw {
            Some(s) => Ok(Some(serde_json::from_str(&s)?)),
            None => Ok(None),
        }
    }

    /// Persists scheduled bandwidth throttler configuration and pause/resume state in SQLite WAL
    /// so paused/scheduled state survives daemon restarts atomically.
    pub fn save_throttle_state(
        &mut self,
        state: &PersistedThrottleState,
    ) -> Result<(), GDriveError> {
        state.schedule.validate()?;
        let json = serde_json::to_string(state)?;
        self.conn.execute(
            "INSERT INTO account_meta (key, value) VALUES ('throttle_state_json', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![json],
        )?;
        Ok(())
    }

    /// Loads persisted scheduled bandwidth throttler state from SQLite WAL (defaults if unset).
    pub fn load_throttle_state(&self) -> Result<PersistedThrottleState, GDriveError> {
        let raw: Option<String> = self
            .conn
            .query_row(
                "SELECT value FROM account_meta WHERE key = 'throttle_state_json'",
                [],
                |row| row.get(0),
            )
            .optional()?;
        match raw {
            Some(s) => {
                let st: PersistedThrottleState = serde_json::from_str(&s)?;
                st.schedule.validate()?;
                Ok(st)
            }
            None => Ok(PersistedThrottleState::default()),
        }
    }

    /// Persists cumulative Prometheus sync telemetry counters/gauges in SQLite WAL.
    pub fn save_sync_telemetry(&mut self, state: &SyncTelemetryState) -> Result<(), GDriveError> {
        let json = serde_json::to_string(state)?;
        self.conn.execute(
            "INSERT INTO account_meta (key, value) VALUES ('sync_telemetry_json', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![json],
        )?;
        Ok(())
    }

    /// Loads persisted cumulative Prometheus sync telemetry from SQLite WAL (defaults if unset).
    pub fn load_sync_telemetry(&self) -> Result<SyncTelemetryState, GDriveError> {
        let raw: Option<String> = self
            .conn
            .query_row(
                "SELECT value FROM account_meta WHERE key = 'sync_telemetry_json'",
                [],
                |row| row.get(0),
            )
            .optional()?;
        match raw {
            Some(s) => Ok(serde_json::from_str(&s)?),
            None => Ok(SyncTelemetryState::default()),
        }
    }

    /// Persists the Shared Drives ACL 403-suppression tracker in SQLite WAL so reactive 403
    /// downgrades survive daemon restarts without re-entering 403 retry loops.
    pub fn save_acl_suppression_tracker(
        &mut self,
        tracker: &AclSuppressionTracker,
    ) -> Result<(), GDriveError> {
        let json = serde_json::to_string(tracker)?;
        self.conn.execute(
            "INSERT INTO account_meta (key, value) VALUES ('acl_suppression_json', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![json],
        )?;
        Ok(())
    }

    /// Exposes the underlying SQLite connection within the crate for zero-copy streaming scans
    /// (such as sub-100ms 100k-row storage forensics).
    pub(crate) fn conn(&self) -> &Connection {
        &self.conn
    }

    /// Loads the persisted Shared Drives ACL 403-suppression tracker from SQLite WAL.
    pub fn load_acl_suppression_tracker(&self) -> Result<AclSuppressionTracker, GDriveError> {
        let raw: Option<String> = self
            .conn
            .query_row(
                "SELECT value FROM account_meta WHERE key = 'acl_suppression_json'",
                [],
                |row| row.get(0),
            )
            .optional()?;
        match raw {
            Some(s) => Ok(serde_json::from_str(&s)?),
            None => Ok(AclSuppressionTracker::default()),
        }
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

fn upsert_item_with_conn(
    conn: &Connection,
    item: &DbItemRecord,
    is_fresh_bulk: bool,
) -> Result<(), GDriveError> {
    let size_i64 = i64::try_from(item.size).unwrap_or(i64::MAX);
    let version_i64 = item.version.map(|v| i64::try_from(v).unwrap_or(i64::MAX));
    let trashed_i64 = i64::from(item.trashed);
    let starred_i64 = i64::from(item.starred);
    let shared_with_me_i64 = i64::from(item.shared_with_me);
    let cached_bytes_i64 = i64::try_from(item.cached_bytes).unwrap_or(i64::MAX);
    let dirty_i64 = i64::from(item.locally_dirty);
    let caps_json = item
        .capabilities
        .map(|c| serde_json::to_string(&c))
        .transpose()?;
    let app_props_json = if item.app_properties.is_empty() {
        None
    } else {
        Some(serde_json::to_string(&item.app_properties)?)
    };
    let props_json = if item.properties.is_empty() {
        None
    } else {
        Some(serde_json::to_string(&item.properties)?)
    };
    let label_info_json = item
        .label_info
        .as_ref()
        .map(serde_json::to_string)
        .transpose()?;
    let extra_parents_json = if item.extra_parents.is_empty() {
        None
    } else {
        Some(serde_json::to_string(&item.extra_parents)?)
    };
    let owners_json = if item.owners.is_empty() {
        None
    } else {
        Some(serde_json::to_string(&item.owners)?)
    };
    let mut stmt = conn.prepare_cached(
        "INSERT INTO items (
            file_id, parent_id, drive_id, remote_name, local_rel_path,
            mime_type, md5_checksum, sha256_checksum, size, mtime_ns,
            modified_time, version, trashed,
            shortcut_target_id, shortcut_target_mime, placeholder_mode,
            capabilities_json, residency, last_accessed_ns, cached_bytes, locally_dirty,
            app_properties_json, properties_json, label_info_json,
            extra_parents_json, starred, shared_with_me, owners_json, full_text
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28, ?29)
         ON CONFLICT(file_id) DO UPDATE SET
            parent_id = excluded.parent_id,
            drive_id = excluded.drive_id,
            remote_name = excluded.remote_name,
            local_rel_path = excluded.local_rel_path,
            mime_type = excluded.mime_type,
            md5_checksum = excluded.md5_checksum,
            sha256_checksum = excluded.sha256_checksum,
            size = excluded.size,
            mtime_ns = excluded.mtime_ns,
            modified_time = excluded.modified_time,
            version = excluded.version,
            trashed = excluded.trashed,
            shortcut_target_id = excluded.shortcut_target_id,
            shortcut_target_mime = excluded.shortcut_target_mime,
            placeholder_mode = excluded.placeholder_mode,
            capabilities_json = excluded.capabilities_json,
            residency = excluded.residency,
            last_accessed_ns = excluded.last_accessed_ns,
            cached_bytes = excluded.cached_bytes,
            locally_dirty = excluded.locally_dirty,
            app_properties_json = excluded.app_properties_json,
            properties_json = excluded.properties_json,
            label_info_json = excluded.label_info_json,
            extra_parents_json = excluded.extra_parents_json,
            starred = excluded.starred,
            shared_with_me = excluded.shared_with_me,
            owners_json = excluded.owners_json,
            full_text = excluded.full_text",
    )?;
    stmt.execute(params![
        item.file_id,
        item.parent_id,
        item.drive_id,
        item.remote_name,
        item.local_rel_path,
        item.mime_type,
        item.md5_checksum,
        item.sha256_checksum,
        size_i64,
        item.mtime_ns,
        item.modified_time,
        version_i64,
        trashed_i64,
        item.shortcut_target_id,
        item.shortcut_target_mime,
        item.placeholder_mode,
        caps_json,
        item.residency.as_str(),
        item.last_accessed_ns,
        cached_bytes_i64,
        dirty_i64,
        app_props_json,
        props_json,
        label_info_json,
        extra_parents_json,
        starred_i64,
        shared_with_me_i64,
        owners_json,
        item.full_text
    ])?;

    // Maintain normalized auxiliary tables for sub-millisecond `in parents`, `in owners`,
    // `appProperties has`, and `properties has` queries.
    if !is_fresh_bulk {
        let mut del_p = conn.prepare_cached("DELETE FROM item_parents WHERE file_id = ?1")?;
        del_p.execute(params![item.file_id])?;
        let mut del_o = conn.prepare_cached("DELETE FROM item_owners WHERE file_id = ?1")?;
        del_o.execute(params![item.file_id])?;
        let mut del_ap =
            conn.prepare_cached("DELETE FROM item_app_properties WHERE file_id = ?1")?;
        del_ap.execute(params![item.file_id])?;
        let mut del_pr = conn.prepare_cached("DELETE FROM item_properties WHERE file_id = ?1")?;
        del_pr.execute(params![item.file_id])?;
    }

    if item.parent_id.is_some() || !item.extra_parents.is_empty() {
        let mut ins_p = conn.prepare_cached(
            "INSERT OR IGNORE INTO item_parents (parent_id, file_id) VALUES (?1, ?2)",
        )?;
        if let Some(ref pid) = item.parent_id {
            ins_p.execute(params![pid, item.file_id])?;
        }
        for pid in &item.extra_parents {
            ins_p.execute(params![pid, item.file_id])?;
        }
    }
    if !item.owners.is_empty() {
        let mut ins_o = conn.prepare_cached(
            "INSERT OR IGNORE INTO item_owners (owner_email, file_id) VALUES (?1, ?2)",
        )?;
        for owner in &item.owners {
            ins_o.execute(params![owner.to_ascii_lowercase(), item.file_id])?;
        }
    }
    if !item.app_properties.is_empty() {
        let mut ins_ap = conn.prepare_cached(
            "INSERT OR IGNORE INTO item_app_properties (prop_key, prop_value, file_id) VALUES (?1, ?2, ?3)",
        )?;
        for (k, v) in &item.app_properties {
            ins_ap.execute(params![k, v, item.file_id])?;
        }
    }
    if !item.properties.is_empty() {
        let mut ins_pr = conn.prepare_cached(
            "INSERT OR IGNORE INTO item_properties (prop_key, prop_value, file_id) VALUES (?1, ?2, ?3)",
        )?;
        for (k, v) in &item.properties {
            ins_pr.execute(params![k, v, item.file_id])?;
        }
    }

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
    let size_i64: i64 = row.get(8)?;
    let version_opt: Option<i64> = row.get(11)?;
    let trashed_i64: i64 = row.get(12)?;
    let caps_raw: Option<String> = row.get(16)?;
    let residency_raw: String = row.get(17)?;
    let cached_bytes_i64: i64 = row.get(19)?;
    let dirty_i64: i64 = row.get(20)?;
    let app_props_raw: Option<String> = row.get(21)?;
    let props_raw: Option<String> = row.get(22)?;
    let label_info_raw: Option<String> = row.get(23)?;
    let extra_parents_raw: Option<String> = row.get(24)?;
    let starred_i64: i64 = row.get(25)?;
    let shared_with_me_i64: i64 = row.get(26)?;
    let owners_raw: Option<String> = row.get(27)?;
    let full_text: Option<String> = row.get(28)?;
    let capabilities = caps_raw.and_then(|raw| serde_json::from_str::<FileCapabilities>(&raw).ok());
    let app_properties = app_props_raw
        .and_then(|raw| serde_json::from_str::<BTreeMap<String, String>>(&raw).ok())
        .unwrap_or_default();
    let properties = props_raw
        .and_then(|raw| serde_json::from_str::<BTreeMap<String, String>>(&raw).ok())
        .unwrap_or_default();
    let label_info =
        label_info_raw.and_then(|raw| serde_json::from_str::<DriveLabelInfo>(&raw).ok());
    let extra_parents = extra_parents_raw
        .and_then(|raw| serde_json::from_str::<Vec<String>>(&raw).ok())
        .unwrap_or_default();
    let owners = owners_raw
        .and_then(|raw| serde_json::from_str::<Vec<String>>(&raw).ok())
        .unwrap_or_default();
    Ok(DbItemRecord {
        file_id: row.get(0)?,
        parent_id: row.get(1)?,
        drive_id: row.get(2)?,
        remote_name: row.get(3)?,
        local_rel_path: row.get(4)?,
        mime_type: row.get(5)?,
        md5_checksum: row.get(6)?,
        sha256_checksum: row.get(7)?,
        size: u64::try_from(size_i64).unwrap_or(0),
        mtime_ns: row.get(9)?,
        modified_time: row.get(10)?,
        version: version_opt.and_then(|v| u64::try_from(v).ok()),
        trashed: trashed_i64 != 0,
        shortcut_target_id: row.get(13)?,
        shortcut_target_mime: row.get(14)?,
        placeholder_mode: row.get(15)?,
        capabilities,
        residency: FileResidency::from_db_str(&residency_raw),
        last_accessed_ns: row.get(18)?,
        cached_bytes: u64::try_from(cached_bytes_i64).unwrap_or(0),
        locally_dirty: dirty_i64 != 0,
        app_properties,
        properties,
        label_info,
        extra_parents,
        starred: starred_i64 != 0,
        shared_with_me: shared_with_me_i64 != 0,
        owners,
        full_text,
    })
}

fn row_to_download_session(row: &rusqlite::Row<'_>) -> rusqlite::Result<ResumableDownloadSession> {
    let expected_i64: i64 = row.get(3)?;
    let downloaded_i64: i64 = row.get(4)?;
    let version_opt: Option<i64> = row.get(5)?;
    Ok(ResumableDownloadSession {
        file_id: row.get(0)?,
        part_path: row.get(1)?,
        dest_path: row.get(2)?,
        expected_size: u64::try_from(expected_i64).unwrap_or(0),
        downloaded_bytes: u64::try_from(downloaded_i64).unwrap_or(0),
        expected_version: version_opt.and_then(|v| u64::try_from(v).ok()),
        expected_md5: row.get(6)?,
        expected_sha256: row.get(7)?,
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

fn row_to_conflict(row: &rusqlite::Row<'_>) -> rusqlite::Result<ConflictRecord> {
    let resolved_i64: i64 = row.get(10)?;
    Ok(ConflictRecord {
        conflict_id: row.get(0)?,
        file_id: row.get(1)?,
        conflict_copy_file_id: row.get(2)?,
        original_name: row.get(3)?,
        local_rel_path: row.get(4)?,
        conflict_copy_rel_path: row.get(5)?,
        reason: row.get(6)?,
        local_md5: row.get(7)?,
        remote_md5: row.get(8)?,
        detected_at_ns: row.get(9)?,
        resolved: resolved_i64 != 0,
        resolution_strategy: row.get(11)?,
        resolved_at_ns: row.get(12)?,
    })
}

fn row_to_migration_journal(row: &rusqlite::Row<'_>) -> rusqlite::Result<ModeMigrationJournal> {
    let from_raw: String = row.get(1)?;
    let to_raw: String = row.get(2)?;
    let completed_raw: String = row.get(6)?;
    let pinned_raw: String = row.get(7)?;
    let evict_i64: i64 = row.get(8)?;
    let max_cache_opt: Option<i64> = row.get(9)?;
    let from_mode = match from_raw.as_str() {
        "stream_files" | "stream" => SyncMode::StreamFiles,
        _ => SyncMode::Mirror,
    };
    let to_mode = match to_raw.as_str() {
        "stream_files" | "stream" => SyncMode::StreamFiles,
        _ => SyncMode::Mirror,
    };
    let completed_file_ids =
        serde_json::from_str::<Vec<String>>(&completed_raw).unwrap_or_default();
    let pinned_prefixes = serde_json::from_str::<Vec<String>>(&pinned_raw).unwrap_or_default();
    Ok(ModeMigrationJournal {
        migration_id: row.get(0)?,
        from_mode,
        to_mode,
        phase: row.get(3)?,
        started_at_ns: row.get(4)?,
        updated_at_ns: row.get(5)?,
        completed_file_ids,
        pinned_prefixes,
        evict_lru: evict_i64 != 0,
        max_cache_bytes: max_cache_opt.and_then(|v| u64::try_from(v).ok()),
        cas_dir: row.get(10)?,
    })
}

fn now_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}
