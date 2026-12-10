use crate::auth::{
    redact_auth_patterns, redact_secrets, OAuthRefreshConfig, OAuthTokenSet, TokenStore,
    REDACTED_SECRET,
};
use crate::db::SyncDb;
use crate::error::GDriveError;
use crate::http_drive::{DriveHttpClient, DriveHttpConfig};
use crate::live_sync::{DiskSyncClient, LiveSyncReport};
use crate::model::SyncMode;
use crate::observability::{collect_sync_status, SyncStatusReport};
use crate::sync::{SyncPlanConfig, DEFAULT_CHUNK_SIZE};
use crate::tree::{RootMode, TreeConfig};
use crate::workspace::WorkspacePolicy;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};

const DEFAULT_DRIVE_URL: &str = "https://www.googleapis.com";
const DEFAULT_MAX_CONCURRENT_ACCOUNTS: usize = 4;
const DEFAULT_MAX_CONCURRENT_TRANSFERS: usize = 4;

/// Google Drive account classification (Google Workspace org account vs Personal account).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Default)]
#[serde(rename_all = "snake_case")]
pub enum AccountKind {
    Workspace,
    #[default]
    Personal,
}

impl AccountKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Workspace => "workspace",
            Self::Personal => "personal",
        }
    }
}

/// Global settings section (`[orchestrator]`) in `accounts.toml`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OrchestratorConfig {
    #[serde(default = "default_max_concurrent_accounts")]
    pub max_concurrent_accounts: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_dir: Option<PathBuf>,
}

fn default_max_concurrent_accounts() -> usize {
    DEFAULT_MAX_CONCURRENT_ACCOUNTS
}

impl Default for OrchestratorConfig {
    fn default() -> Self {
        Self {
            max_concurrent_accounts: DEFAULT_MAX_CONCURRENT_ACCOUNTS,
            state_dir: None,
        }
    }
}

/// Per-account configuration entry (`[[accounts]]`) in `accounts.toml`.
///
/// Strict zero-secret-leak `Debug` implementation redacts `oauth_client_secret`.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccountConfig {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(default)]
    pub kind: AccountKind,
    #[serde(default = "default_drive_url")]
    pub drive_url: String,
    pub local_root: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub db_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_path: Option<PathBuf>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub stream_files: bool,
    #[serde(default)]
    pub export_office: bool,
    #[serde(default)]
    pub case_insensitive: bool,
    #[serde(default = "default_true")]
    pub unicode_normalization_guard: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_delete_percent: Option<u8>,
    #[serde(default)]
    pub allow_mass_delete: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_upload_bps: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_download_bps: Option<u64>,
    #[serde(default = "default_max_concurrent_transfers")]
    pub max_concurrent_transfers: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oauth_token_endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oauth_client_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oauth_client_secret: Option<String>,
}

fn default_drive_url() -> String {
    DEFAULT_DRIVE_URL.to_string()
}

fn default_true() -> bool {
    true
}

fn default_max_concurrent_transfers() -> usize {
    DEFAULT_MAX_CONCURRENT_TRANSFERS
}

impl fmt::Debug for AccountConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccountConfig")
            .field("id", &self.id)
            .field("email", &self.email)
            .field("kind", &self.kind)
            .field("drive_url", &self.drive_url)
            .field("local_root", &self.local_root)
            .field("db_path", &self.db_path)
            .field("token_path", &self.token_path)
            .field("enabled", &self.enabled)
            .field("stream_files", &self.stream_files)
            .field("export_office", &self.export_office)
            .field("case_insensitive", &self.case_insensitive)
            .field(
                "unicode_normalization_guard",
                &self.unicode_normalization_guard,
            )
            .field("max_delete_percent", &self.max_delete_percent)
            .field("allow_mass_delete", &self.allow_mass_delete)
            .field("max_upload_bps", &self.max_upload_bps)
            .field("max_download_bps", &self.max_download_bps)
            .field("max_concurrent_transfers", &self.max_concurrent_transfers)
            .field("oauth_token_endpoint", &self.oauth_token_endpoint)
            .field("oauth_client_id", &self.oauth_client_id)
            .field(
                "oauth_client_secret",
                &self.oauth_client_secret.as_ref().map(|_| REDACTED_SECRET),
            )
            .finish()
    }
}

impl AccountConfig {
    /// Creates a minimal valid account entry targeting `drive_url` and `local_root`.
    pub fn new(
        id: impl Into<String>,
        kind: AccountKind,
        drive_url: impl Into<String>,
        local_root: impl Into<PathBuf>,
    ) -> Self {
        Self {
            id: id.into(),
            email: None,
            kind,
            drive_url: drive_url.into(),
            local_root: local_root.into(),
            db_path: None,
            token_path: None,
            enabled: true,
            stream_files: false,
            export_office: false,
            case_insensitive: false,
            unicode_normalization_guard: true,
            max_delete_percent: None,
            allow_mass_delete: false,
            max_upload_bps: None,
            max_download_bps: None,
            max_concurrent_transfers: DEFAULT_MAX_CONCURRENT_TRANSFERS,
            oauth_token_endpoint: None,
            oauth_client_id: None,
            oauth_client_secret: None,
        }
    }

    /// Resolves this account's isolated SQLite WAL database path.
    pub fn resolved_db_path(&self, state_dir: Option<&Path>) -> PathBuf {
        if let Some(ref p) = self.db_path {
            return p.clone();
        }
        if let Some(base) = state_dir {
            return base.join("accounts").join(&self.id).join("sync.db");
        }
        self.local_root.join(".gdrive-sync.db")
    }

    /// Resolves this account's isolated `0600` OAuth2 token store path.
    pub fn resolved_token_path(&self, state_dir: Option<&Path>) -> PathBuf {
        if let Some(ref p) = self.token_path {
            return p.clone();
        }
        if let Some(base) = state_dir {
            return base
                .join("accounts")
                .join(&self.id)
                .join("oauth_tokens.json");
        }
        self.local_root.join(".gdrive-oauth-tokens.json")
    }
}

/// Parsed representation of `accounts.toml` managing multiple isolated Drive accounts.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct MultiAccountConfig {
    #[serde(default)]
    pub orchestrator: OrchestratorConfig,
    #[serde(default)]
    pub accounts: Vec<AccountConfig>,
}

/// Validated, strictly isolated filesystem paths for one account.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ResolvedAccountPaths {
    pub account_id: String,
    pub local_root: PathBuf,
    pub db_path: PathBuf,
    pub token_path: PathBuf,
}

/// Runtime options for [`sync_all_accounts`].
#[derive(Debug, Clone, Default)]
pub struct SyncAllOptions {
    /// Optional override for maximum concurrently syncing accounts (`>= 1`).
    pub max_concurrency: Option<usize>,
    /// Optional subset of account IDs to sync; empty means all enabled accounts.
    pub account_filter: BTreeSet<String>,
    /// Optional override for HTTP retry backoff (milliseconds) used in fast local tests.
    pub initial_backoff_ms: Option<u64>,
    pub max_backoff_ms: Option<u64>,
    pub max_retries: Option<usize>,
    pub chunk_size: Option<u64>,
}

/// Per-account result inside [`MultiAccountSyncReport`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccountSyncOutcome {
    pub account_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    pub kind: AccountKind,
    pub local_root: String,
    pub db_path: String,
    pub token_path: String,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report: Option<LiveSyncReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Deterministic summary emitted by [`sync_all_accounts`] and `sync-all --json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MultiAccountSyncReport {
    pub total_configured: usize,
    pub attempted: usize,
    pub succeeded: usize,
    pub failed: usize,
    pub skipped_disabled: usize,
    pub max_concurrent_accounts: usize,
    pub peak_concurrency_observed: usize,
    pub accounts: Vec<AccountSyncOutcome>,
}

/// Runtime options for [`collect_all_accounts_status`].
#[derive(Debug, Clone, Default)]
pub struct StatusAllOptions {
    /// When `true`, query each account's live `about` endpoint using its own isolated token.
    pub refresh_quota: bool,
    /// Optional subset of account IDs; empty means all configured accounts.
    pub account_filter: BTreeSet<String>,
}

/// Per-account status entry inside [`MultiAccountStatusReport`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccountStatusEntry {
    pub account_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    pub kind: AccountKind,
    pub enabled: bool,
    pub local_root: String,
    pub db_path: String,
    pub token_path: String,
    pub token_present: bool,
    pub token_permissions_ok: bool,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<SyncStatusReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Unified multi-account status report emitted by `status --all --json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MultiAccountStatusReport {
    pub total_accounts: usize,
    pub enabled_accounts: usize,
    pub healthy_accounts: usize,
    pub errored_accounts: usize,
    pub total_items: usize,
    pub total_active_files: usize,
    pub total_active_folders: usize,
    pub total_trashed_items: usize,
    pub total_shared_drives: usize,
    pub total_unresolved_conflicts: usize,
    pub total_pending_uploads: usize,
    pub total_pending_downloads: usize,
    pub total_cache_resident_bytes: u64,
    pub accounts: Vec<AccountStatusEntry>,
}

/// Validates an account identifier (safe non-empty slug with zero path traversal components).
pub fn is_valid_account_id(id: &str) -> bool {
    if id.is_empty() || id.len() > 64 {
        return false;
    }
    if id == "." || id == ".." {
        return false;
    }
    id.chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '@'))
        && !id.contains("..")
}

/// Lexical path normalization resolving `.` and `..` without touching the filesystem.
fn normalize_lexical_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push(comp.as_os_str());
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn paths_overlap(a: &Path, b: &Path) -> bool {
    a == b || a.starts_with(b) || b.starts_with(a)
}

/// Strictly validates multi-account configuration isolation BEFORE any network or DB access:
/// - Unique, traversal-free `account.id` values.
/// - Non-overlapping (neither identical nor nested) `local_root` directories.
/// - Strictly distinct SQLite WAL `db_path` files.
/// - Strictly distinct `0600` OAuth2 `token_path` files.
/// - Valid `max_concurrent_accounts >= 1` and `max_delete_percent <= 100`.
pub fn validate_multi_account_isolation(
    config: &MultiAccountConfig,
) -> Result<Vec<ResolvedAccountPaths>, GDriveError> {
    if config.orchestrator.max_concurrent_accounts == 0 {
        return Err(GDriveError::InvalidConfig(
            "orchestrator.max_concurrent_accounts must be >= 1".to_string(),
        ));
    }

    let mut seen_ids: BTreeSet<String> = BTreeSet::new();
    let mut seen_roots: Vec<(String, PathBuf)> = Vec::new();
    let mut seen_dbs: BTreeMap<PathBuf, String> = BTreeMap::new();
    let mut seen_tokens: BTreeMap<PathBuf, String> = BTreeMap::new();
    let mut resolved = Vec::with_capacity(config.accounts.len());

    let state_dir = config.orchestrator.state_dir.as_deref();

    for acct in &config.accounts {
        if !is_valid_account_id(&acct.id) {
            return Err(GDriveError::InvalidConfig(format!(
                "invalid account id {:?}: must be 1..=64 safe characters without path traversal",
                acct.id
            )));
        }
        if !seen_ids.insert(acct.id.clone()) {
            return Err(GDriveError::InvalidConfig(format!(
                "duplicate account id {:?}",
                acct.id
            )));
        }
        if acct.local_root.as_os_str().is_empty() {
            return Err(GDriveError::InvalidConfig(format!(
                "account {:?} has empty local_root",
                acct.id
            )));
        }
        if acct.drive_url.trim().is_empty() {
            return Err(GDriveError::InvalidConfig(format!(
                "account {:?} has empty drive_url",
                acct.id
            )));
        }
        if let Some(pct) = acct.max_delete_percent {
            if pct > 100 {
                return Err(GDriveError::InvalidConfig(format!(
                    "account {:?} max_delete_percent {} must be in 0..=100",
                    acct.id, pct
                )));
            }
        }

        let norm_root = normalize_lexical_path(&acct.local_root);
        let norm_db = normalize_lexical_path(&acct.resolved_db_path(state_dir));
        let norm_token = normalize_lexical_path(&acct.resolved_token_path(state_dir));

        for (other_id, other_root) in &seen_roots {
            if paths_overlap(&norm_root, other_root) {
                return Err(GDriveError::InvalidConfig(format!(
                    "cross-account local_root isolation violation: account {:?} ({}) overlaps with account {:?} ({})",
                    acct.id,
                    norm_root.display(),
                    other_id,
                    other_root.display()
                )));
            }
        }
        seen_roots.push((acct.id.clone(), norm_root.clone()));

        if let Some(other_id) = seen_dbs.insert(norm_db.clone(), acct.id.clone()) {
            return Err(GDriveError::InvalidConfig(format!(
                "cross-account SQLite DB isolation violation: accounts {:?} and {:?} share db_path {}",
                other_id,
                acct.id,
                norm_db.display()
            )));
        }

        if let Some(other_id) = seen_tokens.insert(norm_token.clone(), acct.id.clone()) {
            return Err(GDriveError::InvalidConfig(format!(
                "cross-account OAuth2 token isolation violation: accounts {:?} and {:?} share token_path {}",
                other_id,
                acct.id,
                norm_token.display()
            )));
        }

        if norm_db == norm_token {
            return Err(GDriveError::InvalidConfig(format!(
                "account {:?} db_path and token_path must be distinct files",
                acct.id
            )));
        }

        resolved.push(ResolvedAccountPaths {
            account_id: acct.id.clone(),
            local_root: norm_root,
            db_path: norm_db,
            token_path: norm_token,
        });
    }

    Ok(resolved)
}

/// Loads and parses a multi-account TOML config file from disk.
pub fn load_accounts_toml(path: &Path) -> Result<MultiAccountConfig, GDriveError> {
    let raw = fs::read_to_string(path)?;
    parse_accounts_toml(&raw)
}

/// Pure-Rust strict TOML parser for `accounts.toml` supporting `[orchestrator]` and `[[accounts]]`.
pub fn parse_accounts_toml(raw: &str) -> Result<MultiAccountConfig, GDriveError> {
    enum Section {
        Root,
        Orchestrator,
        Account,
    }

    let mut cfg = MultiAccountConfig::default();
    let mut section = Section::Root;
    let mut current_account: Option<BTreeMap<String, TomlValue>> = None;

    for (line_idx, raw_line) in raw.lines().enumerate() {
        let line_no = line_idx + 1;
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }

        if line.starts_with("[[") && line.ends_with("]]") {
            let header = line
                .get(2..line.len().saturating_sub(2))
                .unwrap_or("")
                .trim();
            if header != "accounts" {
                return Err(GDriveError::InvalidConfig(format!(
                    "accounts.toml line {line_no}: unsupported array-table [[{header}]]"
                )));
            }
            if let Some(prev) = current_account.take() {
                cfg.accounts.push(build_account_from_map(prev, line_no)?);
            }
            current_account = Some(BTreeMap::new());
            section = Section::Account;
            continue;
        }

        if line.starts_with('[') && line.ends_with(']') {
            let header = line
                .get(1..line.len().saturating_sub(1))
                .unwrap_or("")
                .trim();
            if let Some(prev) = current_account.take() {
                cfg.accounts.push(build_account_from_map(prev, line_no)?);
            }
            if header == "orchestrator" {
                section = Section::Orchestrator;
                continue;
            }
            return Err(GDriveError::InvalidConfig(format!(
                "accounts.toml line {line_no}: unsupported table [{header}]"
            )));
        }

        let Some((key_raw, val_raw)) = line.split_once('=') else {
            return Err(GDriveError::InvalidConfig(format!(
                "accounts.toml line {line_no}: expected `key = value`"
            )));
        };
        let key = key_raw.trim();
        let val = parse_toml_value(val_raw.trim(), line_no)?;

        match section {
            Section::Root | Section::Orchestrator => match key {
                "max_concurrent_accounts" => {
                    let n = val.as_u64(key, line_no)?;
                    cfg.orchestrator.max_concurrent_accounts =
                        usize::try_from(n).map_err(|_| {
                            GDriveError::InvalidConfig(format!(
                                "accounts.toml line {line_no}: max_concurrent_accounts out of range"
                            ))
                        })?;
                }
                "state_dir" => {
                    cfg.orchestrator.state_dir = Some(PathBuf::from(val.as_str(key, line_no)?));
                }
                _ => {
                    return Err(GDriveError::InvalidConfig(format!(
                        "accounts.toml line {line_no}: unknown orchestrator key {key:?}"
                    )));
                }
            },
            Section::Account => {
                if let Some(ref mut map) = current_account {
                    if map.insert(key.to_string(), val).is_some() {
                        return Err(GDriveError::InvalidConfig(format!(
                            "accounts.toml line {line_no}: duplicate key {key:?} in [[accounts]]"
                        )));
                    }
                }
            }
        }
    }

    if let Some(last) = current_account.take() {
        cfg.accounts.push(build_account_from_map(last, 0)?);
    }

    validate_multi_account_isolation(&cfg)?;
    Ok(cfg)
}

/// Renders a [`MultiAccountConfig`] deterministically into valid `accounts.toml` text.
pub fn render_accounts_toml(cfg: &MultiAccountConfig) -> String {
    let mut out = String::new();
    out.push_str("[orchestrator]\n");
    out.push_str(&format!(
        "max_concurrent_accounts = {}\n",
        cfg.orchestrator.max_concurrent_accounts
    ));
    if let Some(ref sd) = cfg.orchestrator.state_dir {
        out.push_str(&format!(
            "state_dir = {}\n",
            quote_toml_string(&sd.to_string_lossy())
        ));
    }

    for acct in &cfg.accounts {
        out.push_str("\n[[accounts]]\n");
        out.push_str(&format!("id = {}\n", quote_toml_string(&acct.id)));
        if let Some(ref email) = acct.email {
            out.push_str(&format!("email = {}\n", quote_toml_string(email)));
        }
        out.push_str(&format!(
            "kind = {}\n",
            quote_toml_string(acct.kind.as_str())
        ));
        out.push_str(&format!(
            "drive_url = {}\n",
            quote_toml_string(&acct.drive_url)
        ));
        out.push_str(&format!(
            "local_root = {}\n",
            quote_toml_string(&acct.local_root.to_string_lossy())
        ));
        if let Some(ref db) = acct.db_path {
            out.push_str(&format!(
                "db_path = {}\n",
                quote_toml_string(&db.to_string_lossy())
            ));
        }
        if let Some(ref tok) = acct.token_path {
            out.push_str(&format!(
                "token_path = {}\n",
                quote_toml_string(&tok.to_string_lossy())
            ));
        }
        out.push_str(&format!("enabled = {}\n", acct.enabled));
        out.push_str(&format!("stream_files = {}\n", acct.stream_files));
        out.push_str(&format!("export_office = {}\n", acct.export_office));
        out.push_str(&format!("case_insensitive = {}\n", acct.case_insensitive));
        out.push_str(&format!(
            "unicode_normalization_guard = {}\n",
            acct.unicode_normalization_guard
        ));
        if let Some(pct) = acct.max_delete_percent {
            out.push_str(&format!("max_delete_percent = {pct}\n"));
        }
        if acct.allow_mass_delete {
            out.push_str("allow_mass_delete = true\n");
        }
        if let Some(bps) = acct.max_upload_bps {
            out.push_str(&format!("max_upload_bps = {bps}\n"));
        }
        if let Some(bps) = acct.max_download_bps {
            out.push_str(&format!("max_download_bps = {bps}\n"));
        }
        out.push_str(&format!(
            "max_concurrent_transfers = {}\n",
            acct.max_concurrent_transfers
        ));
        if let Some(ref ep) = acct.oauth_token_endpoint {
            out.push_str(&format!(
                "oauth_token_endpoint = {}\n",
                quote_toml_string(ep)
            ));
        }
        if let Some(ref cid) = acct.oauth_client_id {
            out.push_str(&format!("oauth_client_id = {}\n", quote_toml_string(cid)));
        }
        if let Some(ref csec) = acct.oauth_client_secret {
            out.push_str(&format!(
                "oauth_client_secret = {}\n",
                quote_toml_string(csec)
            ));
        }
    }
    out
}

#[derive(Debug, Clone)]
enum TomlValue {
    Str(String),
    Int(u64),
    Bool(bool),
}

impl TomlValue {
    fn as_str(&self, key: &str, line_no: usize) -> Result<String, GDriveError> {
        match self {
            Self::Str(s) => Ok(s.clone()),
            _ => Err(GDriveError::InvalidConfig(format!(
                "accounts.toml line {line_no}: key {key:?} must be a string"
            ))),
        }
    }

    fn as_u64(&self, key: &str, line_no: usize) -> Result<u64, GDriveError> {
        match self {
            Self::Int(n) => Ok(*n),
            _ => Err(GDriveError::InvalidConfig(format!(
                "accounts.toml line {line_no}: key {key:?} must be a non-negative integer"
            ))),
        }
    }

    fn as_bool(&self, key: &str, line_no: usize) -> Result<bool, GDriveError> {
        match self {
            Self::Bool(b) => Ok(*b),
            _ => Err(GDriveError::InvalidConfig(format!(
                "accounts.toml line {line_no}: key {key:?} must be a boolean"
            ))),
        }
    }
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_double {
            if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            continue;
        }
        match ch {
            '"' => in_double = true,
            '\'' => in_single = true,
            '#' => return line.get(..idx).unwrap_or(line),
            _ => {}
        }
    }
    line
}

fn parse_toml_value(raw: &str, line_no: usize) -> Result<TomlValue, GDriveError> {
    if raw == "true" {
        return Ok(TomlValue::Bool(true));
    }
    if raw == "false" {
        return Ok(TomlValue::Bool(false));
    }
    if raw.starts_with('"') && raw.ends_with('"') && raw.len() >= 2 {
        let inner = raw.get(1..raw.len().saturating_sub(1)).unwrap_or("");
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                match chars.next() {
                    Some('n') => out.push('\n'),
                    Some('r') => out.push('\r'),
                    Some('t') => out.push('\t'),
                    Some('\\') => out.push('\\'),
                    Some('"') => out.push('"'),
                    Some(other) => {
                        return Err(GDriveError::InvalidConfig(format!(
                            "accounts.toml line {line_no}: unsupported escape \\{other}"
                        )));
                    }
                    None => {
                        return Err(GDriveError::InvalidConfig(format!(
                            "accounts.toml line {line_no}: trailing backslash in string"
                        )));
                    }
                }
            } else {
                out.push(ch);
            }
        }
        return Ok(TomlValue::Str(out));
    }
    if raw.starts_with('\'') && raw.ends_with('\'') && raw.len() >= 2 {
        let inner = raw.get(1..raw.len().saturating_sub(1)).unwrap_or("");
        return Ok(TomlValue::Str(inner.to_string()));
    }
    let clean_int = raw.replace('_', "");
    if let Ok(v) = clean_int.parse::<u64>() {
        return Ok(TomlValue::Int(v));
    }
    Err(GDriveError::InvalidConfig(format!(
        "accounts.toml line {line_no}: invalid TOML value {raw:?}"
    )))
}

fn quote_toml_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

fn build_account_from_map(
    mut map: BTreeMap<String, TomlValue>,
    line_no: usize,
) -> Result<AccountConfig, GDriveError> {
    let id = map
        .remove("id")
        .ok_or_else(|| {
            GDriveError::InvalidConfig(format!(
                "accounts.toml line {line_no}: [[accounts]] entry missing required `id`"
            ))
        })?
        .as_str("id", line_no)?;
    let local_root_str = map
        .remove("local_root")
        .ok_or_else(|| {
            GDriveError::InvalidConfig(format!(
                "accounts.toml line {line_no}: account {id:?} missing required `local_root`"
            ))
        })?
        .as_str("local_root", line_no)?;

    let kind = match map.remove("kind") {
        Some(v) => match v.as_str("kind", line_no)?.as_str() {
            "workspace" => AccountKind::Workspace,
            "personal" => AccountKind::Personal,
            other => {
                return Err(GDriveError::InvalidConfig(format!(
                    "accounts.toml line {line_no}: invalid account kind {other:?} (expected \"workspace\" or \"personal\")"
                )));
            }
        },
        None => AccountKind::Personal,
    };

    let drive_url = match map.remove("drive_url") {
        Some(v) => v.as_str("drive_url", line_no)?,
        None => default_drive_url(),
    };

    let mut acct = AccountConfig::new(id, kind, drive_url, PathBuf::from(local_root_str));

    for (k, v) in map {
        match k.as_str() {
            "email" => acct.email = Some(v.as_str("email", line_no)?),
            "db_path" => acct.db_path = Some(PathBuf::from(v.as_str("db_path", line_no)?)),
            "token_path" => acct.token_path = Some(PathBuf::from(v.as_str("token_path", line_no)?)),
            "enabled" => acct.enabled = v.as_bool("enabled", line_no)?,
            "stream_files" => acct.stream_files = v.as_bool("stream_files", line_no)?,
            "export_office" => acct.export_office = v.as_bool("export_office", line_no)?,
            "case_insensitive" => acct.case_insensitive = v.as_bool("case_insensitive", line_no)?,
            "unicode_normalization_guard" => {
                acct.unicode_normalization_guard =
                    v.as_bool("unicode_normalization_guard", line_no)?;
            }
            "max_delete_percent" => {
                let raw_pct = v.as_u64("max_delete_percent", line_no)?;
                let pct = u8::try_from(raw_pct).map_err(|_| {
                    GDriveError::InvalidConfig(format!(
                        "accounts.toml line {line_no}: max_delete_percent {raw_pct} must be in 0..=100"
                    ))
                })?;
                acct.max_delete_percent = Some(pct);
            }
            "allow_mass_delete" => {
                acct.allow_mass_delete = v.as_bool("allow_mass_delete", line_no)?;
            }
            "max_upload_bps" => acct.max_upload_bps = Some(v.as_u64("max_upload_bps", line_no)?),
            "max_download_bps" => {
                acct.max_download_bps = Some(v.as_u64("max_download_bps", line_no)?);
            }
            "max_concurrent_transfers" => {
                let n = v.as_u64("max_concurrent_transfers", line_no)?;
                acct.max_concurrent_transfers = usize::try_from(n).unwrap_or(4).max(1);
            }
            "oauth_token_endpoint" => {
                acct.oauth_token_endpoint = Some(v.as_str("oauth_token_endpoint", line_no)?);
            }
            "oauth_client_id" => {
                acct.oauth_client_id = Some(v.as_str("oauth_client_id", line_no)?);
            }
            "oauth_client_secret" => {
                acct.oauth_client_secret = Some(v.as_str("oauth_client_secret", line_no)?);
            }
            other => {
                return Err(GDriveError::InvalidConfig(format!(
                    "accounts.toml line {line_no}: unknown account key {other:?}"
                )));
            }
        }
    }

    Ok(acct)
}

/// Simple pure-Rust counting semaphore for bounding concurrent account workers.
struct BoundedSemaphore {
    state: Mutex<usize>,
    cv: Condvar,
}

impl BoundedSemaphore {
    fn new(permits: usize) -> Self {
        Self {
            state: Mutex::new(permits.max(1)),
            cv: Condvar::new(),
        }
    }

    fn acquire(&self) -> Result<(), GDriveError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| GDriveError::Protocol("semaphore mutex poisoned".to_string()))?;
        while *guard == 0 {
            guard = self
                .cv
                .wait(guard)
                .map_err(|_| GDriveError::Protocol("semaphore condvar poisoned".to_string()))?;
        }
        *guard -= 1;
        Ok(())
    }

    fn release(&self) {
        if let Ok(mut guard) = self.state.lock() {
            *guard += 1;
            self.cv.notify_one();
        }
    }
}

/// Loads an account's isolated `0600` OAuth2 token store (if present) and enforces strict
/// `account_id` ownership so a token from Account A can NEVER be used for Account B.
fn load_verified_account_token(
    account_id: &str,
    token_path: &Path,
) -> Result<Option<OAuthTokenSet>, GDriveError> {
    if !token_path.exists() {
        return Ok(None);
    }
    let store = TokenStore::new(token_path);
    let tok = store.load()?;
    if let Some(ref bound_acct) = tok.account_id {
        if bound_acct != account_id {
            return Err(GDriveError::Auth {
                status: None,
                message: format!(
                    "cross-account token isolation violation: token file belongs to account {bound_acct:?}, refusing use by {account_id:?}"
                ),
            });
        }
    }
    Ok(Some(tok))
}

/// Opens an account's isolated SQLite WAL database and verifies `account_id` ownership so
/// Account A can NEVER read or write Account B's SQLite sync state.
fn open_verified_account_db(account_id: &str, db_path: &Path) -> Result<SyncDb, GDriveError> {
    if let Some(parent) = db_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let mut db = SyncDb::open(db_path)?;
    match db.get_account_id()? {
        Some(existing) if existing != account_id => {
            return Err(GDriveError::InvalidConfig(format!(
                "cross-account SQLite DB isolation violation: database belongs to account {existing:?}, refusing access by {account_id:?}"
            )));
        }
        None => {
            db.set_account_id(account_id)?;
        }
        Some(_) => {}
    }
    Ok(db)
}

fn build_account_http_client(
    acct: &AccountConfig,
    token_path: &Path,
    token_opt: Option<&OAuthTokenSet>,
    options: &SyncAllOptions,
) -> Result<DriveHttpClient, GDriveError> {
    let mut http_cfg = DriveHttpConfig::with_base_url(&acct.drive_url);
    http_cfg.max_upload_bps = acct.max_upload_bps;
    http_cfg.max_download_bps = acct.max_download_bps;
    http_cfg.max_concurrent_transfers = acct.max_concurrent_transfers.max(1);
    if let Some(ms) = options.initial_backoff_ms {
        http_cfg.initial_backoff_ms = ms;
    }
    if let Some(ms) = options.max_backoff_ms {
        http_cfg.max_backoff_ms = ms;
    }
    if let Some(r) = options.max_retries {
        http_cfg.max_retries = r;
    }
    if let Some(cs) = options.chunk_size {
        http_cfg.chunk_size = cs;
    }
    if let Some(tok) = token_opt {
        http_cfg.access_token = Some(tok.access_token.clone());
    }
    if let (Some(endpoint), Some(client_id)) = (&acct.oauth_token_endpoint, &acct.oauth_client_id) {
        let refresh_tok = token_opt.and_then(|t| t.refresh_token.clone());
        http_cfg.oauth_refresh = Some(OAuthRefreshConfig {
            token_endpoint: endpoint.clone(),
            client_id: client_id.clone(),
            client_secret: acct.oauth_client_secret.clone(),
            refresh_token: refresh_tok,
            token_store_path: Some(token_path.to_path_buf()),
            account_id: Some(acct.id.clone()),
        });
    }
    DriveHttpClient::new(http_cfg)
}

fn collect_account_secrets(acct: &AccountConfig, token_opt: Option<&OAuthTokenSet>) -> Vec<String> {
    let mut secrets = Vec::new();
    if let Some(ref csec) = acct.oauth_client_secret {
        if !csec.is_empty() {
            secrets.push(csec.clone());
        }
    }
    if let Some(tok) = token_opt {
        for s in tok.secret_values() {
            secrets.push(s.to_string());
        }
    }
    secrets
}

fn redact_error_message(msg: &str, secrets: &[String]) -> String {
    let refs: Vec<&str> = secrets.iter().map(String::as_str).collect();
    redact_auth_patterns(&redact_secrets(msg, &refs))
}

fn sync_single_account(
    acct: &AccountConfig,
    resolved: &ResolvedAccountPaths,
    options: &SyncAllOptions,
) -> AccountSyncOutcome {
    let mut secrets = collect_account_secrets(acct, None);

    let mut run = || -> Result<LiveSyncReport, GDriveError> {
        let token_opt = load_verified_account_token(&acct.id, &resolved.token_path)?;
        if let Some(ref tok) = token_opt {
            secrets = collect_account_secrets(acct, Some(tok));
        }
        // Verify and stamp SQLite WAL DB ownership BEFORE creating DiskSyncClient.
        let verified_db = open_verified_account_db(&acct.id, &resolved.db_path)?;
        drop(verified_db);

        let http =
            build_account_http_client(acct, &resolved.token_path, token_opt.as_ref(), options)?;
        let plan_cfg = SyncPlanConfig {
            tree_config: TreeConfig {
                workspace_policy: if acct.export_office {
                    WorkspacePolicy::office_export()
                } else {
                    WorkspacePolicy::StubLink
                },
                root_mode: RootMode::Auto,
                case_insensitive: acct.case_insensitive,
                unicode_normalization_guard: acct.unicode_normalization_guard,
            },
            chunk_size_bytes: options.chunk_size.unwrap_or(DEFAULT_CHUNK_SIZE),
            sync_mode: if acct.stream_files {
                SyncMode::StreamFiles
            } else {
                SyncMode::Mirror
            },
            max_delete_percent: acct.max_delete_percent,
            allow_mass_delete: acct.allow_mass_delete,
            ..SyncPlanConfig::default()
        };

        let mut client =
            DiskSyncClient::open(&resolved.local_root, &resolved.db_path, http, plan_cfg)?;
        client.sync_once()
    };

    match run() {
        Ok(report) => AccountSyncOutcome {
            account_id: acct.id.clone(),
            email: acct.email.clone(),
            kind: acct.kind,
            local_root: resolved.local_root.to_string_lossy().to_string(),
            db_path: resolved.db_path.to_string_lossy().to_string(),
            token_path: resolved.token_path.to_string_lossy().to_string(),
            ok: true,
            report: Some(report),
            error: None,
        },
        Err(err) => {
            let safe_err = redact_error_message(&err.to_string(), &secrets);
            AccountSyncOutcome {
                account_id: acct.id.clone(),
                email: acct.email.clone(),
                kind: acct.kind,
                local_root: resolved.local_root.to_string_lossy().to_string(),
                db_path: resolved.db_path.to_string_lossy().to_string(),
                token_path: resolved.token_path.to_string_lossy().to_string(),
                ok: false,
                report: None,
                error: Some(safe_err),
            }
        }
    }
}

/// Synchronizes all enabled (and optionally filtered) Google Workspace + Personal Drive accounts
/// concurrently with bounded concurrency, strict SQLite WAL / `0600` OAuth2 token / local-root
/// isolation, per-account failure containment, and zero secret leakage.
pub fn sync_all_accounts(
    config: &MultiAccountConfig,
    options: &SyncAllOptions,
) -> Result<MultiAccountSyncReport, GDriveError> {
    let resolved_all = validate_multi_account_isolation(config)?;
    let max_concurrency = options
        .max_concurrency
        .unwrap_or(config.orchestrator.max_concurrent_accounts)
        .max(1);

    let resolved_by_id: BTreeMap<String, ResolvedAccountPaths> = resolved_all
        .into_iter()
        .map(|r| (r.account_id.clone(), r))
        .collect();

    let mut targets: Vec<(&AccountConfig, &ResolvedAccountPaths)> = Vec::new();
    let mut skipped_disabled = 0usize;

    for acct in &config.accounts {
        if !options.account_filter.is_empty() && !options.account_filter.contains(&acct.id) {
            continue;
        }
        if !acct.enabled {
            skipped_disabled += 1;
            continue;
        }
        if let Some(res) = resolved_by_id.get(&acct.id) {
            targets.push((acct, res));
        }
    }

    let sem = Arc::new(BoundedSemaphore::new(max_concurrency));
    let active_now = Arc::new(AtomicUsize::new(0));
    let peak_concurrency = Arc::new(AtomicUsize::new(0));
    let outcomes_map: Mutex<BTreeMap<String, AccountSyncOutcome>> = Mutex::new(BTreeMap::new());

    std::thread::scope(|scope| {
        for (acct, resolved) in &targets {
            let sem_ref = Arc::clone(&sem);
            let active_ref = Arc::clone(&active_now);
            let peak_ref = Arc::clone(&peak_concurrency);
            let out_ref = &outcomes_map;
            let acct_ref = *acct;
            let resolved_ref = *resolved;

            scope.spawn(move || {
                if sem_ref.acquire().is_err() {
                    return;
                }
                let cur = active_ref.fetch_add(1, Ordering::SeqCst) + 1;
                peak_ref.fetch_max(cur, Ordering::SeqCst);

                let outcome = sync_single_account(acct_ref, resolved_ref, options);

                active_ref.fetch_sub(1, Ordering::SeqCst);
                sem_ref.release();

                if let Ok(mut map) = out_ref.lock() {
                    map.insert(outcome.account_id.clone(), outcome);
                }
            });
        }
    });

    let accounts: Vec<AccountSyncOutcome> = outcomes_map
        .into_inner()
        .map_err(|_| GDriveError::Protocol("outcomes mutex poisoned".to_string()))?
        .into_values()
        .collect();

    let attempted = accounts.len();
    let succeeded = accounts.iter().filter(|a| a.ok).count();
    let failed = attempted.saturating_sub(succeeded);

    Ok(MultiAccountSyncReport {
        total_configured: config.accounts.len(),
        attempted,
        succeeded,
        failed,
        skipped_disabled,
        max_concurrent_accounts: max_concurrency,
        peak_concurrency_observed: peak_concurrency.load(Ordering::SeqCst),
        accounts,
    })
}

/// Collects unified production status across all configured Drive accounts (`status --all --json`)
/// while strictly verifying per-account SQLite DB & `0600` OAuth2 token isolation.
pub fn collect_all_accounts_status(
    config: &MultiAccountConfig,
    options: &StatusAllOptions,
) -> Result<MultiAccountStatusReport, GDriveError> {
    let resolved_all = validate_multi_account_isolation(config)?;
    let resolved_by_id: BTreeMap<String, ResolvedAccountPaths> = resolved_all
        .into_iter()
        .map(|r| (r.account_id.clone(), r))
        .collect();

    let mut ordered: Vec<&AccountConfig> = config
        .accounts
        .iter()
        .filter(|a| options.account_filter.is_empty() || options.account_filter.contains(&a.id))
        .collect();
    ordered.sort_by(|a, b| a.id.cmp(&b.id));

    let mut entries = Vec::with_capacity(ordered.len());
    let mut enabled_accounts = 0usize;
    let mut healthy_accounts = 0usize;
    let mut errored_accounts = 0usize;
    let mut total_items = 0usize;
    let mut total_active_files = 0usize;
    let mut total_active_folders = 0usize;
    let mut total_trashed_items = 0usize;
    let mut total_shared_drives = 0usize;
    let mut total_unresolved_conflicts = 0usize;
    let mut total_pending_uploads = 0usize;
    let mut total_pending_downloads = 0usize;
    let mut total_cache_resident_bytes = 0u64;

    let sync_opts = SyncAllOptions::default();

    for acct in ordered {
        let Some(resolved) = resolved_by_id.get(&acct.id) else {
            continue;
        };
        if acct.enabled {
            enabled_accounts += 1;
        }

        let token_present = resolved.token_path.exists();
        let mut secrets = collect_account_secrets(acct, None);

        let token_check = load_verified_account_token(&acct.id, &resolved.token_path);
        let (token_permissions_ok, token_opt, token_err) = match token_check {
            Ok(Some(tok)) => {
                secrets = collect_account_secrets(acct, Some(&tok));
                (true, Some(tok), None)
            }
            Ok(None) => (true, None, None),
            Err(e) => (
                false,
                None,
                Some(redact_error_message(&e.to_string(), &secrets)),
            ),
        };

        let status_res: Result<SyncStatusReport, String> = if let Some(err) = token_err {
            Err(err)
        } else {
            match open_verified_account_db(&acct.id, &resolved.db_path) {
                Ok(mut db) => {
                    let live_http = if options.refresh_quota {
                        build_account_http_client(
                            acct,
                            &resolved.token_path,
                            token_opt.as_ref(),
                            &sync_opts,
                        )
                        .ok()
                    } else {
                        None
                    };
                    collect_sync_status(
                        &resolved.local_root,
                        &resolved.db_path,
                        &mut db,
                        live_http.as_ref(),
                    )
                    .map_err(|e| redact_error_message(&e.to_string(), &secrets))
                }
                Err(e) => Err(redact_error_message(&e.to_string(), &secrets)),
            }
        };

        match status_res {
            Ok(report) => {
                healthy_accounts += 1;
                total_items = total_items.saturating_add(report.total_items);
                total_active_files = total_active_files.saturating_add(report.active_files);
                total_active_folders = total_active_folders.saturating_add(report.active_folders);
                total_trashed_items = total_trashed_items.saturating_add(report.trashed_items);
                total_shared_drives =
                    total_shared_drives.saturating_add(report.shared_drives.len());
                total_unresolved_conflicts =
                    total_unresolved_conflicts.saturating_add(report.unresolved_conflicts);
                total_pending_uploads =
                    total_pending_uploads.saturating_add(report.pending_uploads);
                total_pending_downloads =
                    total_pending_downloads.saturating_add(report.pending_downloads);
                let acct_resident = report
                    .cache_residency
                    .cached_bytes
                    .saturating_add(report.cache_residency.pinned_bytes);
                total_cache_resident_bytes =
                    total_cache_resident_bytes.saturating_add(acct_resident);

                entries.push(AccountStatusEntry {
                    account_id: acct.id.clone(),
                    email: acct.email.clone(),
                    kind: acct.kind,
                    enabled: acct.enabled,
                    local_root: resolved.local_root.to_string_lossy().to_string(),
                    db_path: resolved.db_path.to_string_lossy().to_string(),
                    token_path: resolved.token_path.to_string_lossy().to_string(),
                    token_present,
                    token_permissions_ok,
                    ok: true,
                    status: Some(report),
                    error: None,
                });
            }
            Err(err_msg) => {
                errored_accounts += 1;
                entries.push(AccountStatusEntry {
                    account_id: acct.id.clone(),
                    email: acct.email.clone(),
                    kind: acct.kind,
                    enabled: acct.enabled,
                    local_root: resolved.local_root.to_string_lossy().to_string(),
                    db_path: resolved.db_path.to_string_lossy().to_string(),
                    token_path: resolved.token_path.to_string_lossy().to_string(),
                    token_present,
                    token_permissions_ok,
                    ok: false,
                    status: None,
                    error: Some(err_msg),
                });
            }
        }
    }

    Ok(MultiAccountStatusReport {
        total_accounts: entries.len(),
        enabled_accounts,
        healthy_accounts,
        errored_accounts,
        total_items,
        total_active_files,
        total_active_folders,
        total_trashed_items,
        total_shared_drives,
        total_unresolved_conflicts,
        total_pending_uploads,
        total_pending_downloads,
        total_cache_resident_bytes,
        accounts: entries,
    })
}
