use crate::auth::redact_auth_patterns;
use crate::checksum::Sha256Hasher;
use crate::crypt::constant_time_eq;
use crate::error::GDriveError;
use rusqlite::{
    params, params_from_iter, types::Value as SqliteValue, Connection, OptionalExtension,
};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

/// Canonical 64-hex-zero genesis `prev_hash` anchoring sequence entry `seq = 1`.
pub const AUDIT_GENESIS_PREV_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// SQLite schema + append-only triggers for the cryptographic hash-chained compliance journal.
pub const COMPLIANCE_AUDIT_SCHEMA_SQL: &str = "
CREATE TABLE IF NOT EXISTS compliance_audit_log (
    seq INTEGER PRIMARY KEY,
    timestamp TEXT NOT NULL,
    timestamp_epoch_secs INTEGER NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    path TEXT NOT NULL,
    content_hash TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '',
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_compliance_audit_ts
    ON compliance_audit_log (timestamp_epoch_secs, seq);

CREATE INDEX IF NOT EXISTS idx_compliance_audit_action
    ON compliance_audit_log (action, seq);

CREATE TRIGGER IF NOT EXISTS trg_compliance_audit_no_update
BEFORE UPDATE ON compliance_audit_log
BEGIN
    SELECT RAISE(ABORT, 'compliance_audit_log is append-only: UPDATE forbidden');
END;

CREATE TRIGGER IF NOT EXISTS trg_compliance_audit_no_delete
BEFORE DELETE ON compliance_audit_log
BEGIN
    SELECT RAISE(ABORT, 'compliance_audit_log is append-only: DELETE forbidden');
END;
";

/// Security-relevant sync action recorded in the tamper-evident compliance audit log.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "snake_case")]
pub enum AuditAction {
    Upload,
    Download,
    Delete,
    Trash,
    SemanticMerge,
    ConflictCopy,
    AclDenied,
    MassDeleteTripped,
    VaultEncrypt,
    LanPeerPull,
}

impl AuditAction {
    /// Returns all canonical security-relevant audit action variants in deterministic order.
    pub const fn all() -> &'static [Self] {
        &[
            Self::Upload,
            Self::Download,
            Self::Delete,
            Self::Trash,
            Self::SemanticMerge,
            Self::ConflictCopy,
            Self::AclDenied,
            Self::MassDeleteTripped,
            Self::VaultEncrypt,
            Self::LanPeerPull,
        ]
    }

    /// Returns the canonical lowercase `snake_case` identifier persisted in SQLite and exports.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Upload => "upload",
            Self::Download => "download",
            Self::Delete => "delete",
            Self::Trash => "trash",
            Self::SemanticMerge => "semantic_merge",
            Self::ConflictCopy => "conflict_copy",
            Self::AclDenied => "acl_denied",
            Self::MassDeleteTripped => "mass_delete_tripped",
            Self::VaultEncrypt => "vault_encrypt",
            Self::LanPeerPull => "lan_peer_pull",
        }
    }

    /// Parses an action name (`snake_case` or kebab-case) into [`AuditAction`].
    pub fn parse(raw: &str) -> Result<Self, GDriveError> {
        let normalized = raw.trim().to_ascii_lowercase().replace('-', "_");
        match normalized.as_str() {
            "upload" => Ok(Self::Upload),
            "download" => Ok(Self::Download),
            "delete" => Ok(Self::Delete),
            "trash" => Ok(Self::Trash),
            "semantic_merge" => Ok(Self::SemanticMerge),
            "conflict_copy" => Ok(Self::ConflictCopy),
            "acl_denied" => Ok(Self::AclDenied),
            "mass_delete_tripped" => Ok(Self::MassDeleteTripped),
            "vault_encrypt" => Ok(Self::VaultEncrypt),
            "lan_peer_pull" => Ok(Self::LanPeerPull),
            _ => Err(GDriveError::InvalidConfig(format!(
                "unknown compliance audit action {raw:?}; expected one of: upload, download, delete, trash, semantic_merge, conflict_copy, acl_denied, mass_delete_tripped, vault_encrypt, lan_peer_pull"
            ))),
        }
    }
}

impl fmt::Display for AuditAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Supported compliance audit export formats for `audit-log --export`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum AuditExportFormat {
    Json,
    Jsonl,
    Csv,
}

impl AuditExportFormat {
    /// Parses `"json"`, `"jsonl"`, or `"csv"` (case-insensitive).
    pub fn parse(raw: &str) -> Result<Self, GDriveError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "json" => Ok(Self::Json),
            "jsonl" | "ndjson" => Ok(Self::Jsonl),
            "csv" => Ok(Self::Csv),
            _ => Err(GDriveError::InvalidConfig(format!(
                "unsupported audit export format {raw:?}; expected json, jsonl, or csv"
            ))),
        }
    }
}

/// Input payload for appending a new compliance audit event.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ComplianceAuditInput {
    /// Optional explicit UTC Unix epoch timestamp in seconds (defaults to current system time).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp_epoch_secs: Option<i64>,
    pub actor: String,
    pub action: AuditAction,
    pub path: String,
    pub content_hash: String,
    #[serde(default)]
    pub detail: String,
}

impl ComplianceAuditInput {
    /// Constructs a new compliance audit event input using the current UTC wall clock.
    pub fn new(
        actor: impl Into<String>,
        action: AuditAction,
        path: impl Into<String>,
        content_hash: impl Into<String>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            timestamp_epoch_secs: None,
            actor: actor.into(),
            action,
            path: path.into(),
            content_hash: content_hash.into(),
            detail: detail.into(),
        }
    }

    /// Sets an explicit deterministic UTC epoch timestamp in seconds.
    pub fn with_timestamp_secs(mut self, epoch_secs: i64) -> Self {
        self.timestamp_epoch_secs = Some(epoch_secs);
        self
    }
}

/// Persisted hash-chained compliance audit entry.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ComplianceAuditEntry {
    pub seq: u64,
    pub timestamp: String,
    pub timestamp_epoch_secs: i64,
    pub actor: String,
    pub action: AuditAction,
    pub path: String,
    pub content_hash: String,
    #[serde(default)]
    pub detail: String,
    pub prev_hash: String,
    pub entry_hash: String,
}

/// External checkpoint anchor used to detect tail-truncation or chain forks.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditChainAnchor {
    pub seq: u64,
    pub head_hash: String,
}

/// Filter parameters for querying `compliance_audit_log`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditQueryFilter {
    /// Inclusive lower bound timestamp (ISO-8601 UTC, `YYYY-MM-DD`, or Unix epoch seconds).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since: Option<String>,
    /// Optional inclusive upper bound timestamp.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<String>,
    /// Optional whitelist of actions (empty = match all actions).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub actions: Vec<AuditAction>,
    /// Optional exact actor filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<String>,
    /// Optional path prefix filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_prefix: Option<String>,
    /// Optional maximum number of returned entries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
}

/// Classification of a cryptographic or structural chain defect detected by `verify-chain`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AuditChainViolation {
    SequenceGap {
        expected_seq: u64,
        actual_seq: u64,
    },
    GenesisPrevHashMismatch {
        expected: String,
        actual: String,
    },
    BrokenPrevHashLink {
        seq: u64,
        expected_prev_hash: String,
        actual_prev_hash: String,
    },
    EntryHashMismatch {
        seq: u64,
        expected_hash: String,
        actual_hash: String,
    },
    TimestampMismatch {
        seq: u64,
        timestamp: String,
        timestamp_epoch_secs: i64,
    },
    InvalidAction {
        seq: u64,
        action: String,
    },
    AnchorMismatch {
        expected_seq: u64,
        expected_hash: String,
        actual_seq: u64,
        actual_hash: String,
    },
}

/// Structured cryptographic verification result produced by `verify-chain`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditChainVerificationReport {
    pub valid: bool,
    pub total_entries: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_seq: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_seq: Option<u64>,
    pub head_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor_verified: Option<bool>,
    pub violations: Vec<AuditChainViolation>,
}

/// Raw SQLite row read before action-enum conversion so tampering with the `action` column
/// is reported cleanly as a verification violation rather than a query parse error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawComplianceAuditRow {
    pub seq: i64,
    pub timestamp: String,
    pub timestamp_epoch_secs: i64,
    pub actor: String,
    pub action: String,
    pub path: String,
    pub content_hash: String,
    pub detail: String,
    pub prev_hash: String,
    pub entry_hash: String,
}

// ============================================================================
// Canonical Hash Formula & Pure-Rust UTC ISO-8601 Codec
// ============================================================================

fn update_len_prefixed(hasher: &mut Sha256Hasher, bytes: &[u8]) {
    hasher.update(&(bytes.len() as u64).to_be_bytes());
    hasher.update(bytes);
}

/// Computes the canonical tamper-evident SHA-256 chain hash:
/// `SHA256(prev_hash || seq || timestamp || actor || action || path || content_hash || detail)`
/// with unambiguous length-prefixed domain framing preventing field-boundary collision attacks.
#[allow(clippy::too_many_arguments)]
pub fn compute_audit_entry_hash(
    prev_hash: &str,
    seq: u64,
    timestamp: &str,
    actor: &str,
    action: &str,
    path: &str,
    content_hash: &str,
    detail: &str,
) -> String {
    let mut hasher = Sha256Hasher::new();
    hasher.update(b"gd-compliance-audit-v1\0");
    update_len_prefixed(&mut hasher, prev_hash.as_bytes());
    hasher.update(&seq.to_be_bytes());
    update_len_prefixed(&mut hasher, timestamp.as_bytes());
    update_len_prefixed(&mut hasher, actor.as_bytes());
    update_len_prefixed(&mut hasher, action.as_bytes());
    update_len_prefixed(&mut hasher, path.as_bytes());
    update_len_prefixed(&mut hasher, content_hash.as_bytes());
    update_len_prefixed(&mut hasher, detail.as_bytes());
    hasher.finalize_hex()
}

/// Formats UTC Unix epoch seconds as canonical ISO-8601 `YYYY-MM-DDTHH:MM:SSZ` (pure Rust, exact leap years).
pub fn format_utc_iso8601(epoch_secs: i64) -> String {
    let days = epoch_secs.div_euclid(86_400);
    let secs_of_day = epoch_secs.rem_euclid(86_400);
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;
    let (year, month, day) = civil_from_days(days);
    if year >= 0 {
        format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
    } else {
        let abs_y = year.unsigned_abs();
        format!("-{abs_y:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
    }
}

/// Parses an ISO-8601 / RFC 3339 timestamp (`YYYY-MM-DDTHH:MM:SSZ`, `YYYY-MM-DDTHH:MM:SS.fffZ`,
/// `YYYY-MM-DDTHH:MM:SS+HH:MM`, `YYYY-MM-DD`) OR raw Unix epoch seconds into UTC Unix epoch seconds.
pub fn parse_utc_iso8601(raw: &str) -> Result<i64, GDriveError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(GDriveError::InvalidConfig(
            "empty timestamp string".to_string(),
        ));
    }
    // Raw signed Unix epoch seconds (e.g. "1700000000").
    if let Ok(epoch) = trimmed.parse::<i64>() {
        return Ok(epoch);
    }

    // Date-only `YYYY-MM-DD`.
    if trimmed.len() == 10 {
        let (y, m, d) = parse_ymd(trimmed)?;
        let days = days_from_civil(y, m, d);
        return days
            .checked_mul(86_400)
            .ok_or_else(|| GDriveError::InvalidConfig(format!("timestamp out of range: {raw:?}")));
    }

    // Full datetime: `YYYY-MM-DD[T| ]HH:MM:SS[.frac](Z|+HH:MM|-HH:MM)`.
    let bytes = trimmed.as_bytes();
    if bytes.len() < 20 {
        return Err(GDriveError::InvalidConfig(format!(
            "invalid ISO-8601 timestamp {raw:?}"
        )));
    }
    let sep = bytes.get(10).copied().unwrap_or(0);
    if sep != b'T' && sep != b't' && sep != b' ' {
        return Err(GDriveError::InvalidConfig(format!(
            "invalid ISO-8601 date/time separator in {raw:?}"
        )));
    }
    let date_part = trimmed.get(..10).ok_or_else(|| {
        GDriveError::InvalidConfig(format!("invalid ISO-8601 date prefix in {raw:?}"))
    })?;
    let (y, m, d) = parse_ymd(date_part)?;

    let time_part = trimmed.get(11..19).ok_or_else(|| {
        GDriveError::InvalidConfig(format!("invalid ISO-8601 time segment in {raw:?}"))
    })?;
    let (hour, minute, second) = parse_hms(time_part)?;

    let mut rest = trimmed.get(19..).unwrap_or("");
    // Skip optional fractional seconds `.123456789`.
    if let Some(after_dot) = rest.strip_prefix('.') {
        let frac_len = after_dot.bytes().take_while(|b| b.is_ascii_digit()).count();
        if frac_len == 0 {
            return Err(GDriveError::InvalidConfig(format!(
                "invalid fractional seconds in {raw:?}"
            )));
        }
        rest = after_dot.get(frac_len..).unwrap_or("");
    }

    let tz_offset_secs: i64 = if rest == "Z" || rest == "z" {
        0
    } else if rest.len() == 6
        && (rest.starts_with('+') || rest.starts_with('-'))
        && rest.as_bytes().get(3) == Some(&b':')
    {
        let sign: i64 = if rest.starts_with('-') { -1 } else { 1 };
        let tz_h = parse_two_digits(rest.get(1..3).unwrap_or(""))?;
        let tz_m = parse_two_digits(rest.get(4..6).unwrap_or(""))?;
        if tz_h > 23 || tz_m > 59 {
            return Err(GDriveError::InvalidConfig(format!(
                "invalid timezone offset in {raw:?}"
            )));
        }
        sign * (i64::from(tz_h) * 3_600 + i64::from(tz_m) * 60)
    } else {
        return Err(GDriveError::InvalidConfig(format!(
            "missing or invalid timezone suffix in {raw:?}"
        )));
    };

    let days = days_from_civil(y, m, d);
    let base = days
        .checked_mul(86_400)
        .and_then(|s| s.checked_add(i64::from(hour) * 3_600))
        .and_then(|s| s.checked_add(i64::from(minute) * 60))
        .and_then(|s| s.checked_add(i64::from(second)))
        .and_then(|s| s.checked_sub(tz_offset_secs))
        .ok_or_else(|| GDriveError::InvalidConfig(format!("timestamp overflow in {raw:?}")))?;
    Ok(base)
}

fn parse_two_digits(s: &str) -> Result<u32, GDriveError> {
    if s.len() != 2 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(GDriveError::InvalidConfig(format!(
            "expected 2 ASCII digits, got {s:?}"
        )));
    }
    s.parse::<u32>()
        .map_err(|_| GDriveError::InvalidConfig(format!("invalid numeric component {s:?}")))
}

fn parse_ymd(s: &str) -> Result<(i64, u32, u32), GDriveError> {
    let b = s.as_bytes();
    if b.len() != 10 || b.get(4) != Some(&b'-') || b.get(7) != Some(&b'-') {
        return Err(GDriveError::InvalidConfig(format!(
            "invalid YYYY-MM-DD date {s:?}"
        )));
    }
    let y_str = s.get(0..4).unwrap_or("");
    if !y_str.bytes().all(|ch| ch.is_ascii_digit()) {
        return Err(GDriveError::InvalidConfig(format!("invalid year in {s:?}")));
    }
    let year = y_str
        .parse::<i64>()
        .map_err(|_| GDriveError::InvalidConfig(format!("invalid year in {s:?}")))?;
    let month = parse_two_digits(s.get(5..7).unwrap_or(""))?;
    let day = parse_two_digits(s.get(8..10).unwrap_or(""))?;
    if !(1..=12).contains(&month) {
        return Err(GDriveError::InvalidConfig(format!(
            "month {month} out of range 1..=12 in {s:?}"
        )));
    }
    let max_day = days_in_month(year, month);
    if day < 1 || day > max_day {
        return Err(GDriveError::InvalidConfig(format!(
            "day {day} out of range 1..={max_day} for {year:04}-{month:02}"
        )));
    }
    Ok((year, month, day))
}

fn parse_hms(s: &str) -> Result<(u32, u32, u32), GDriveError> {
    let b = s.as_bytes();
    if b.len() != 8 || b.get(2) != Some(&b':') || b.get(5) != Some(&b':') {
        return Err(GDriveError::InvalidConfig(format!(
            "invalid HH:MM:SS time {s:?}"
        )));
    }
    let hour = parse_two_digits(s.get(0..2).unwrap_or(""))?;
    let minute = parse_two_digits(s.get(3..5).unwrap_or(""))?;
    let second = parse_two_digits(s.get(6..8).unwrap_or(""))?;
    if hour > 23 || minute > 59 || second > 59 {
        return Err(GDriveError::InvalidConfig(format!(
            "time out of range in {s:?}"
        )));
    }
    Ok((hour, minute, second))
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Howard Hinnant's civil-from-days algorithm (proleptic Gregorian calendar, days since 1970-01-01).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    (year, m as u32, d as u32)
}

/// Howard Hinnant's days-from-civil algorithm (inverse of [`civil_from_days`]).
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = u64::from(month);
    let d = u64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

fn current_utc_epoch_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

// ============================================================================
// Pure Chain Verification & Formula-Injection-Safe Exports
// ============================================================================

/// Verifies cryptographic continuity over an in-memory sequence of raw compliance audit rows.
///
/// Detects:
/// - Missing/deleted first or middle rows (sequence gaps & genesis/link breaks)
/// - Reordered or swapped rows
/// - Modified payload columns (`actor`, `action`, `path`, `content_hash`, `timestamp`, `timestamp_epoch_secs`, `detail`)
/// - Modified `prev_hash` or `entry_hash`
/// - Tail truncation / fork when `expected_anchor` is supplied
pub fn verify_raw_audit_rows(
    rows: &[RawComplianceAuditRow],
    expected_anchor: Option<&AuditChainAnchor>,
) -> AuditChainVerificationReport {
    let mut violations = Vec::new();
    let mut expected_seq: u64 = 1;
    let mut expected_prev_hash = AUDIT_GENESIS_PREV_HASH.to_string();
    let mut first_seq: Option<u64> = None;
    let mut last_seq: Option<u64> = None;

    for row in rows {
        let actual_seq = u64::try_from(row.seq).unwrap_or(0);
        if first_seq.is_none() {
            first_seq = Some(actual_seq);
        }
        last_seq = Some(actual_seq);

        if actual_seq != expected_seq {
            violations.push(AuditChainViolation::SequenceGap {
                expected_seq,
                actual_seq,
            });
        }

        if expected_seq == 1 {
            if !constant_time_eq(row.prev_hash.as_bytes(), AUDIT_GENESIS_PREV_HASH.as_bytes()) {
                violations.push(AuditChainViolation::GenesisPrevHashMismatch {
                    expected: AUDIT_GENESIS_PREV_HASH.to_string(),
                    actual: row.prev_hash.clone(),
                });
            }
        } else if !constant_time_eq(row.prev_hash.as_bytes(), expected_prev_hash.as_bytes()) {
            violations.push(AuditChainViolation::BrokenPrevHashLink {
                seq: actual_seq,
                expected_prev_hash: expected_prev_hash.clone(),
                actual_prev_hash: row.prev_hash.clone(),
            });
        }

        if AuditAction::parse(&row.action).is_err() {
            violations.push(AuditChainViolation::InvalidAction {
                seq: actual_seq,
                action: row.action.clone(),
            });
        }

        match parse_utc_iso8601(&row.timestamp) {
            Ok(parsed_epoch) if parsed_epoch == row.timestamp_epoch_secs => {}
            _ => {
                violations.push(AuditChainViolation::TimestampMismatch {
                    seq: actual_seq,
                    timestamp: row.timestamp.clone(),
                    timestamp_epoch_secs: row.timestamp_epoch_secs,
                });
            }
        }

        let recomputed = compute_audit_entry_hash(
            &row.prev_hash,
            actual_seq,
            &row.timestamp,
            &row.actor,
            &row.action,
            &row.path,
            &row.content_hash,
            &row.detail,
        );
        if !constant_time_eq(recomputed.as_bytes(), row.entry_hash.as_bytes()) {
            violations.push(AuditChainViolation::EntryHashMismatch {
                seq: actual_seq,
                expected_hash: recomputed,
                actual_hash: row.entry_hash.clone(),
            });
        }

        expected_prev_hash = row.entry_hash.clone();
        expected_seq = actual_seq.saturating_add(1);
    }

    let head_hash = rows
        .last()
        .map(|r| r.entry_hash.clone())
        .unwrap_or_else(|| AUDIT_GENESIS_PREV_HASH.to_string());
    let actual_last_seq = last_seq.unwrap_or(0);

    let anchor_verified = expected_anchor.map(|anchor| {
        let matched = actual_last_seq == anchor.seq
            && constant_time_eq(head_hash.as_bytes(), anchor.head_hash.as_bytes());
        if !matched {
            violations.push(AuditChainViolation::AnchorMismatch {
                expected_seq: anchor.seq,
                expected_hash: anchor.head_hash.clone(),
                actual_seq: actual_last_seq,
                actual_hash: head_hash.clone(),
            });
        }
        matched
    });

    AuditChainVerificationReport {
        valid: violations.is_empty(),
        total_entries: rows.len(),
        first_seq,
        last_seq,
        head_hash,
        anchor_verified,
        violations,
    }
}

/// Verifies cryptographic continuity over typed [`ComplianceAuditEntry`] slices.
pub fn verify_audit_chain_entries(
    entries: &[ComplianceAuditEntry],
    expected_anchor: Option<&AuditChainAnchor>,
) -> AuditChainVerificationReport {
    let raw_rows: Vec<RawComplianceAuditRow> = entries
        .iter()
        .map(|e| RawComplianceAuditRow {
            seq: i64::try_from(e.seq).unwrap_or(i64::MAX),
            timestamp: e.timestamp.clone(),
            timestamp_epoch_secs: e.timestamp_epoch_secs,
            actor: e.actor.clone(),
            action: e.action.as_str().to_string(),
            path: e.path.clone(),
            content_hash: e.content_hash.clone(),
            detail: e.detail.clone(),
            prev_hash: e.prev_hash.clone(),
            entry_hash: e.entry_hash.clone(),
        })
        .collect();
    verify_raw_audit_rows(&raw_rows, expected_anchor)
}

/// Returns `true` if `value` could be interpreted as a spreadsheet formula (OWASP CWE-1236)
/// in Excel, LibreOffice Calc, or Google Sheets.
pub fn needs_csv_formula_neutralization(value: &str) -> bool {
    let Some(first) = value.chars().next() else {
        return false;
    };
    if matches!(first, '=' | '+' | '-' | '@' | '\t' | '\r') {
        return true;
    }
    // Also neutralize whitespace/control-prefixed formulas such as `"  =CMD|..."` or `"\n=1+1"`.
    let trimmed = value.trim_start_matches(|c: char| c.is_ascii_whitespace() || c.is_control());
    matches!(trimmed.chars().next(), Some('=' | '+' | '-' | '@'))
}

/// Neutralizes CSV formula-injection payloads (OWASP CWE-1236) by prefixing `'` to dangerous
/// cells and applies strict RFC 4180 quoting.
pub fn sanitize_csv_formula_cell(value: &str) -> String {
    let neutralized = if needs_csv_formula_neutralization(value) {
        format!("'{value}")
    } else {
        value.to_string()
    };

    let needs_quotes = neutralized.contains(',')
        || neutralized.contains('"')
        || neutralized.contains('\n')
        || neutralized.contains('\r')
        || neutralized.starts_with('\'');

    if needs_quotes {
        let escaped = neutralized.replace('"', "\"\"");
        format!("\"{escaped}\"")
    } else {
        neutralized
    }
}

/// Verifies that a rendered RFC 4180 CSV cell (after unquoting) cannot execute as a spreadsheet
/// formula in Excel/Calc/Sheets.
pub fn is_rendered_csv_cell_formula_safe(rendered_cell: &str) -> bool {
    let unquoted = if rendered_cell.starts_with('"')
        && rendered_cell.ends_with('"')
        && rendered_cell.len() >= 2
    {
        rendered_cell
            .get(1..rendered_cell.len().saturating_sub(1))
            .unwrap_or("")
            .replace("\"\"", "\"")
    } else {
        rendered_cell.to_string()
    };
    !needs_csv_formula_neutralization(&unquoted)
}

/// Exports compliance audit entries as deterministic `json`, `jsonl`, or formula-injection-safe `csv`.
pub fn export_audit_entries(
    entries: &[ComplianceAuditEntry],
    format: AuditExportFormat,
) -> Result<String, GDriveError> {
    match format {
        AuditExportFormat::Json => Ok(serde_json::to_string_pretty(entries)?),
        AuditExportFormat::Jsonl => {
            let mut out = String::new();
            for entry in entries {
                let line = serde_json::to_string(entry)?;
                out.push_str(&line);
                out.push('\n');
            }
            Ok(out)
        }
        AuditExportFormat::Csv => {
            let mut out = String::from(
                "seq,timestamp,actor,action,path,content_hash,detail,prev_hash,entry_hash\n",
            );
            for entry in entries {
                let row = [
                    entry.seq.to_string(),
                    sanitize_csv_formula_cell(&entry.timestamp),
                    sanitize_csv_formula_cell(&entry.actor),
                    sanitize_csv_formula_cell(entry.action.as_str()),
                    sanitize_csv_formula_cell(&entry.path),
                    sanitize_csv_formula_cell(&entry.content_hash),
                    sanitize_csv_formula_cell(&entry.detail),
                    sanitize_csv_formula_cell(&entry.prev_hash),
                    sanitize_csv_formula_cell(&entry.entry_hash),
                ]
                .join(",");
                out.push_str(&row);
                out.push('\n');
            }
            Ok(out)
        }
    }
}

// ============================================================================
// SQLite WAL Persistence Engine (Shared by `SyncDb` & Standalone `ComplianceAuditLog`)
// ============================================================================

/// Ensures the `compliance_audit_log` table, indexes, and append-only triggers exist on `conn`.
pub(crate) fn ensure_compliance_audit_schema(conn: &Connection) -> Result<(), GDriveError> {
    conn.execute_batch(COMPLIANCE_AUDIT_SCHEMA_SQL)?;
    Ok(())
}

/// Atomically appends a single hash-chained compliance audit entry using a SQLite `SAVEPOINT`
/// (safe both standalone and inside an outer transaction). Automatically redacts OAuth secrets.
pub(crate) fn append_compliance_audit_conn(
    conn: &mut Connection,
    input: &ComplianceAuditInput,
) -> Result<ComplianceAuditEntry, GDriveError> {
    let sp = conn.savepoint()?;
    let (prev_seq, prev_hash): (u64, String) = sp
        .query_row(
            "SELECT seq, entry_hash FROM compliance_audit_log ORDER BY seq DESC LIMIT 1",
            [],
            |row| {
                let seq_i64: i64 = row.get(0)?;
                let hash: String = row.get(1)?;
                Ok((u64::try_from(seq_i64).unwrap_or(0), hash))
            },
        )
        .optional()?
        .unwrap_or_else(|| (0, AUDIT_GENESIS_PREV_HASH.to_string()));

    let seq = prev_seq.saturating_add(1);
    let epoch_secs = input
        .timestamp_epoch_secs
        .unwrap_or_else(current_utc_epoch_secs);
    let timestamp = format_utc_iso8601(epoch_secs);
    let safe_actor = redact_auth_patterns(&input.actor);
    let safe_path = redact_auth_patterns(&input.path);
    let safe_content_hash = redact_auth_patterns(&input.content_hash);
    let safe_detail = redact_auth_patterns(&input.detail);

    let entry_hash = compute_audit_entry_hash(
        &prev_hash,
        seq,
        &timestamp,
        &safe_actor,
        input.action.as_str(),
        &safe_path,
        &safe_content_hash,
        &safe_detail,
    );

    let seq_i64 = i64::try_from(seq)
        .map_err(|_| GDriveError::AuditChain("compliance audit seq overflow".to_string()))?;
    sp.execute(
        "INSERT INTO compliance_audit_log (
            seq, timestamp, timestamp_epoch_secs, actor, action, path,
            content_hash, detail, prev_hash, entry_hash
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        params![
            seq_i64,
            timestamp,
            epoch_secs,
            safe_actor,
            input.action.as_str(),
            safe_path,
            safe_content_hash,
            safe_detail,
            prev_hash,
            entry_hash,
        ],
    )?;
    sp.commit()?;

    Ok(ComplianceAuditEntry {
        seq,
        timestamp,
        timestamp_epoch_secs: epoch_secs,
        actor: safe_actor,
        action: input.action,
        path: safe_path,
        content_hash: safe_content_hash,
        detail: safe_detail,
        prev_hash,
        entry_hash,
    })
}

/// Atomically appends a batch of hash-chained compliance audit entries inside a single SQLite
/// transaction (ideal for high-throughput bulk ingestion).
pub(crate) fn append_compliance_audit_batch_conn(
    conn: &mut Connection,
    inputs: &[ComplianceAuditInput],
) -> Result<Vec<ComplianceAuditEntry>, GDriveError> {
    if inputs.is_empty() {
        return Ok(Vec::new());
    }
    let tx = conn.transaction()?;
    let (mut prev_seq, mut prev_hash): (u64, String) = tx
        .query_row(
            "SELECT seq, entry_hash FROM compliance_audit_log ORDER BY seq DESC LIMIT 1",
            [],
            |row| {
                let seq_i64: i64 = row.get(0)?;
                let hash: String = row.get(1)?;
                Ok((u64::try_from(seq_i64).unwrap_or(0), hash))
            },
        )
        .optional()?
        .unwrap_or_else(|| (0, AUDIT_GENESIS_PREV_HASH.to_string()));

    let mut out = Vec::with_capacity(inputs.len());
    {
        let mut stmt = tx.prepare(
            "INSERT INTO compliance_audit_log (
                seq, timestamp, timestamp_epoch_secs, actor, action, path,
                content_hash, detail, prev_hash, entry_hash
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        )?;

        for input in inputs {
            let seq = prev_seq.saturating_add(1);
            let epoch_secs = input
                .timestamp_epoch_secs
                .unwrap_or_else(current_utc_epoch_secs);
            let timestamp = format_utc_iso8601(epoch_secs);
            let safe_actor = redact_auth_patterns(&input.actor);
            let safe_path = redact_auth_patterns(&input.path);
            let safe_content_hash = redact_auth_patterns(&input.content_hash);
            let safe_detail = redact_auth_patterns(&input.detail);

            let entry_hash = compute_audit_entry_hash(
                &prev_hash,
                seq,
                &timestamp,
                &safe_actor,
                input.action.as_str(),
                &safe_path,
                &safe_content_hash,
                &safe_detail,
            );
            let seq_i64 = i64::try_from(seq).map_err(|_| {
                GDriveError::AuditChain("compliance audit seq overflow".to_string())
            })?;
            stmt.execute(params![
                seq_i64,
                timestamp,
                epoch_secs,
                safe_actor,
                input.action.as_str(),
                safe_path,
                safe_content_hash,
                safe_detail,
                prev_hash,
                entry_hash,
            ])?;

            out.push(ComplianceAuditEntry {
                seq,
                timestamp,
                timestamp_epoch_secs: epoch_secs,
                actor: safe_actor,
                action: input.action,
                path: safe_path,
                content_hash: safe_content_hash,
                detail: safe_detail,
                prev_hash: prev_hash.clone(),
                entry_hash: entry_hash.clone(),
            });
            prev_seq = seq;
            prev_hash = entry_hash;
        }
    }
    tx.commit()?;
    Ok(out)
}

/// Queries filtered compliance audit entries in deterministic `seq ASC` order.
pub(crate) fn query_compliance_audit_conn(
    conn: &Connection,
    filter: &AuditQueryFilter,
) -> Result<Vec<ComplianceAuditEntry>, GDriveError> {
    let mut clauses: Vec<String> = Vec::new();
    let mut sql_params: Vec<SqliteValue> = Vec::new();

    if let Some(ref since_raw) = filter.since {
        let since_epoch = parse_utc_iso8601(since_raw)?;
        clauses.push("timestamp_epoch_secs >= ?".to_string());
        sql_params.push(SqliteValue::Integer(since_epoch));
    }
    if let Some(ref until_raw) = filter.until {
        let until_epoch = parse_utc_iso8601(until_raw)?;
        clauses.push("timestamp_epoch_secs <= ?".to_string());
        sql_params.push(SqliteValue::Integer(until_epoch));
    }
    if !filter.actions.is_empty() {
        let placeholders = vec!["?"; filter.actions.len()].join(", ");
        clauses.push(format!("action IN ({placeholders})"));
        for act in &filter.actions {
            sql_params.push(SqliteValue::Text(act.as_str().to_string()));
        }
    }
    if let Some(ref actor) = filter.actor {
        clauses.push("actor = ?".to_string());
        sql_params.push(SqliteValue::Text(actor.clone()));
    }
    if let Some(ref prefix) = filter.path_prefix {
        let escaped = prefix
            .replace('\\', "\\\\")
            .replace('%', "\\%")
            .replace('_', "\\_");
        clauses.push("path LIKE ? ESCAPE '\\'".to_string());
        sql_params.push(SqliteValue::Text(format!("{escaped}%")));
    }

    let mut sql = String::from(
        "SELECT seq, timestamp, timestamp_epoch_secs, actor, action, path,
                content_hash, detail, prev_hash, entry_hash
         FROM compliance_audit_log",
    );
    if !clauses.is_empty() {
        sql.push_str(" WHERE ");
        sql.push_str(&clauses.join(" AND "));
    }
    sql.push_str(" ORDER BY seq ASC");
    if let Some(limit) = filter.limit {
        let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
        sql.push_str(" LIMIT ?");
        sql_params.push(SqliteValue::Integer(limit_i64));
    }

    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(params_from_iter(sql_params), |row| {
        Ok(RawComplianceAuditRow {
            seq: row.get(0)?,
            timestamp: row.get(1)?,
            timestamp_epoch_secs: row.get(2)?,
            actor: row.get(3)?,
            action: row.get(4)?,
            path: row.get(5)?,
            content_hash: row.get(6)?,
            detail: row.get(7)?,
            prev_hash: row.get(8)?,
            entry_hash: row.get(9)?,
        })
    })?;

    let mut out = Vec::new();
    for row_res in rows {
        let raw = row_res?;
        let action = AuditAction::parse(&raw.action).map_err(|_| {
            GDriveError::AuditChain(format!(
                "corrupted or unknown audit action {:?} at seq {}",
                raw.action, raw.seq
            ))
        })?;
        let seq = u64::try_from(raw.seq).map_err(|_| {
            GDriveError::AuditChain(format!("negative compliance audit seq {}", raw.seq))
        })?;
        out.push(ComplianceAuditEntry {
            seq,
            timestamp: raw.timestamp,
            timestamp_epoch_secs: raw.timestamp_epoch_secs,
            actor: raw.actor,
            action,
            path: raw.path,
            content_hash: raw.content_hash,
            detail: raw.detail,
            prev_hash: raw.prev_hash,
            entry_hash: raw.entry_hash,
        });
    }
    Ok(out)
}

/// Loads all raw rows in `seq ASC` order and performs full cryptographic chain verification.
pub(crate) fn verify_compliance_audit_chain_conn(
    conn: &Connection,
    expected_anchor: Option<&AuditChainAnchor>,
) -> Result<AuditChainVerificationReport, GDriveError> {
    let mut stmt = conn.prepare(
        "SELECT seq, timestamp, timestamp_epoch_secs, actor, action, path,
                content_hash, detail, prev_hash, entry_hash
         FROM compliance_audit_log
         ORDER BY seq ASC",
    )?;
    let rows_iter = stmt.query_map([], |row| {
        Ok(RawComplianceAuditRow {
            seq: row.get(0)?,
            timestamp: row.get(1)?,
            timestamp_epoch_secs: row.get(2)?,
            actor: row.get(3)?,
            action: row.get(4)?,
            path: row.get(5)?,
            content_hash: row.get(6)?,
            detail: row.get(7)?,
            prev_hash: row.get(8)?,
            entry_hash: row.get(9)?,
        })
    })?;
    let mut raw_rows = Vec::new();
    for r in rows_iter {
        raw_rows.push(r?);
    }
    Ok(verify_raw_audit_rows(&raw_rows, expected_anchor))
}

/// Returns the current head anchor `(seq, head_hash)` of the compliance audit chain.
pub(crate) fn current_chain_anchor_conn(
    conn: &Connection,
) -> Result<AuditChainAnchor, GDriveError> {
    let head = conn
        .query_row(
            "SELECT seq, entry_hash FROM compliance_audit_log ORDER BY seq DESC LIMIT 1",
            [],
            |row| {
                let seq_i64: i64 = row.get(0)?;
                let hash: String = row.get(1)?;
                Ok(AuditChainAnchor {
                    seq: u64::try_from(seq_i64).unwrap_or(0),
                    head_hash: hash,
                })
            },
        )
        .optional()?;
    Ok(head.unwrap_or_else(|| AuditChainAnchor {
        seq: 0,
        head_hash: AUDIT_GENESIS_PREV_HASH.to_string(),
    }))
}

/// Standalone handle to the append-only hash-chained SQLite compliance audit journal.
///
/// Shares the exact `compliance_audit_log` schema with [`crate::SyncDb`], so any `.gdrive-sync.db`
/// database can be opened directly via [`ComplianceAuditLog::open`].
pub struct ComplianceAuditLog {
    conn: Connection,
}

impl ComplianceAuditLog {
    /// Opens (or initializes) a SQLite WAL compliance audit log at `path`.
    pub fn open(path: &Path) -> Result<Self, GDriveError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let conn = Connection::open(path)?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        let _: String = conn.query_row("PRAGMA journal_mode = WAL;", [], |row| row.get(0))?;
        conn.execute_batch("PRAGMA synchronous = NORMAL;")?;
        ensure_compliance_audit_schema(&conn)?;
        Ok(Self { conn })
    }

    /// Opens an in-memory SQLite compliance audit log (for unit tests and benchmarks).
    pub fn open_in_memory() -> Result<Self, GDriveError> {
        let conn = Connection::open_in_memory()?;
        ensure_compliance_audit_schema(&conn)?;
        Ok(Self { conn })
    }

    /// Appends one cryptographically chained compliance audit event.
    pub fn append(
        &mut self,
        input: &ComplianceAuditInput,
    ) -> Result<ComplianceAuditEntry, GDriveError> {
        append_compliance_audit_conn(&mut self.conn, input)
    }

    /// Atomically appends a batch of cryptographically chained compliance audit events.
    pub fn append_batch(
        &mut self,
        inputs: &[ComplianceAuditInput],
    ) -> Result<Vec<ComplianceAuditEntry>, GDriveError> {
        append_compliance_audit_batch_conn(&mut self.conn, inputs)
    }

    /// Queries compliance audit entries matching `filter` in deterministic `seq ASC` order.
    pub fn query(
        &self,
        filter: &AuditQueryFilter,
    ) -> Result<Vec<ComplianceAuditEntry>, GDriveError> {
        query_compliance_audit_conn(&self.conn, filter)
    }

    /// Exports filtered compliance audit entries as `json`, `jsonl`, or formula-safe `csv`.
    pub fn export(
        &self,
        filter: &AuditQueryFilter,
        format: AuditExportFormat,
    ) -> Result<String, GDriveError> {
        let entries = self.query(filter)?;
        export_audit_entries(&entries, format)
    }

    /// Verifies cryptographic continuity of the entire hash chain (and optional external anchor).
    pub fn verify_chain(
        &self,
        expected_anchor: Option<&AuditChainAnchor>,
    ) -> Result<AuditChainVerificationReport, GDriveError> {
        verify_compliance_audit_chain_conn(&self.conn, expected_anchor)
    }

    /// Returns the current head checkpoint anchor `(seq, head_hash)` of the chain.
    pub fn head_anchor(&self) -> Result<AuditChainAnchor, GDriveError> {
        current_chain_anchor_conn(&self.conn)
    }
}
