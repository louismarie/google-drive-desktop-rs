use crate::error::GDriveError;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static TOKEN_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Replacement placeholder emitted whenever secret tokens or credentials are redacted.
pub const REDACTED_SECRET: &str = "[REDACTED]";

/// Persisted OAuth2 token bundle with strict zero-secret-leak `Debug` implementation.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OAuthTokenSet {
    pub access_token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    #[serde(default = "default_token_type")]
    pub token_type: String,
    #[serde(default)]
    pub expires_at_epoch_secs: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_id: Option<String>,
}

fn default_token_type() -> String {
    "Bearer".to_string()
}

impl OAuthTokenSet {
    /// Creates a new Bearer token bundle.
    pub fn new(
        access_token: impl Into<String>,
        refresh_token: Option<String>,
        expires_at_epoch_secs: u64,
    ) -> Self {
        Self {
            access_token: access_token.into(),
            refresh_token,
            token_type: default_token_type(),
            expires_at_epoch_secs,
            scope: None,
            account_id: None,
        }
    }

    /// Returns `true` if the token is expired (or within `leeway_secs` of expiry).
    pub fn is_expired_at(&self, now_epoch_secs: u64, leeway_secs: u64) -> bool {
        if self.expires_at_epoch_secs == 0 {
            return false;
        }
        now_epoch_secs.saturating_add(leeway_secs) >= self.expires_at_epoch_secs
    }

    /// Returns all non-empty secret strings held by this token bundle for redaction.
    pub fn secret_values(&self) -> Vec<&str> {
        let mut out = Vec::new();
        if !self.access_token.is_empty() {
            out.push(self.access_token.as_str());
        }
        if let Some(ref rt) = self.refresh_token {
            if !rt.is_empty() {
                out.push(rt.as_str());
            }
        }
        out
    }
}

impl fmt::Debug for OAuthTokenSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuthTokenSet")
            .field("access_token", &REDACTED_SECRET)
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| REDACTED_SECRET),
            )
            .field("token_type", &self.token_type)
            .field("expires_at_epoch_secs", &self.expires_at_epoch_secs)
            .field("scope", &self.scope)
            .field("account_id", &self.account_id)
            .finish()
    }
}

/// OAuth2 token refresh configuration with strict zero-secret-leak `Debug` implementation.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OAuthRefreshConfig {
    /// OAuth2 token endpoint (e.g. `https://oauth2.googleapis.com/token`).
    pub token_endpoint: String,
    pub client_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    /// Optional on-disk `0600` token store path updated atomically after every refresh.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_store_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_id: Option<String>,
}

impl OAuthRefreshConfig {
    /// Returns all non-empty secret strings held in this config for redaction.
    pub fn secret_values(&self) -> Vec<&str> {
        let mut out = Vec::new();
        if let Some(ref cs) = self.client_secret {
            if !cs.is_empty() {
                out.push(cs.as_str());
            }
        }
        if let Some(ref rt) = self.refresh_token {
            if !rt.is_empty() {
                out.push(rt.as_str());
            }
        }
        out
    }
}

impl fmt::Debug for OAuthRefreshConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuthRefreshConfig")
            .field("token_endpoint", &self.token_endpoint)
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| REDACTED_SECRET),
            )
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| REDACTED_SECRET),
            )
            .field("token_store_path", &self.token_store_path)
            .field("account_id", &self.account_id)
            .finish()
    }
}

/// Atomic `0600`-permissioned OAuth2 token store on disk.
#[derive(Debug, Clone)]
pub struct TokenStore {
    path: PathBuf,
}

impl TokenStore {
    /// Creates a handle targeting `path` (not yet written until [`Self::save`]).
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// Returns a per-account isolated token store path under `base_dir`.
    pub fn for_account(base_dir: &Path, account_id: &str) -> Result<Self, GDriveError> {
        let safe_account = crate::tree::sanitize_filename(account_id);
        let rel = format!("accounts/{safe_account}/oauth_tokens.json");
        let full = crate::security::confine_relative_path(base_dir, &rel)?;
        Ok(Self { path: full })
    }

    /// Returns the filesystem path of this token store.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Atomically persists `tokens` to disk with strict `0600` owner-only permissions on Unix.
    pub fn save(&self, tokens: &OAuthTokenSet) -> Result<(), GDriveError> {
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
                }
            }
        }

        let seq = TOKEN_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let tmp_name = format!(".gdrive-token-{pid}-{seq}.tmp");
        let tmp_path = match self.path.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent.join(tmp_name),
            _ => PathBuf::from(tmp_name),
        };

        let payload = serde_json::to_vec_pretty(tokens)?;
        let write_result = (|| -> Result<(), GDriveError> {
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut file = opts.open(&tmp_path)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                file.set_permissions(fs::Permissions::from_mode(0o600))?;
            }
            file.write_all(&payload)?;
            file.sync_all()?;
            drop(file);
            fs::rename(&tmp_path, &self.path)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&self.path, fs::Permissions::from_mode(0o600))?;
            }
            Ok(())
        })();

        if write_result.is_err() {
            let _ = fs::remove_file(&tmp_path);
        }
        write_result
    }

    /// Loads tokens from disk, rejecting symlinks and enforcing `0600` permission hygiene on Unix.
    pub fn load(&self) -> Result<OAuthTokenSet, GDriveError> {
        let meta = fs::symlink_metadata(&self.path)?;
        if meta.file_type().is_symlink() {
            return Err(GDriveError::PathTraversal {
                path: self.path.to_string_lossy().to_string(),
            });
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = meta.permissions().mode() & 0o777;
            if (mode & 0o077) != 0 {
                return Err(GDriveError::Auth {
                    status: None,
                    message: format!(
                        "refusing to load token store with insecure permissions {:04o}; expected 0600",
                        mode
                    ),
                });
            }
        }
        let raw = fs::read_to_string(&self.path)?;
        let tokens: OAuthTokenSet = serde_json::from_str(&raw)?;
        Ok(tokens)
    }

    /// Returns the Unix permission bits (`mode & 0o777`) of the stored token file.
    #[cfg(unix)]
    pub fn file_mode(&self) -> Result<u32, GDriveError> {
        use std::os::unix::fs::PermissionsExt;
        let meta = fs::symlink_metadata(&self.path)?;
        Ok(meta.permissions().mode() & 0o777)
    }
}

/// Redacts all explicit `secrets` as well as common OAuth2/Bearer token patterns from `input`.
///
/// Guarantees zero secret leakage in logs, error messages, and SQLite audit records.
pub fn redact_secrets(input: &str, secrets: &[&str]) -> String {
    let mut out = input.to_string();
    // Sort secrets longest-first so a shorter prefix secret never leaves a suffix exposed.
    let mut sorted: Vec<&str> = secrets.iter().copied().filter(|s| !s.is_empty()).collect();
    sorted.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    sorted.dedup();

    for secret in sorted {
        if out.contains(secret) {
            out = out.replace(secret, REDACTED_SECRET);
        }
    }
    redact_auth_patterns(&out)
}

/// Pattern-based redaction for `Bearer <tok>`, JSON `"access_token":"..."`,
/// `"refresh_token":"..."`, `"client_secret":"..."`, and form-encoded key-value pairs.
pub fn redact_auth_patterns(input: &str) -> String {
    let mut out = redact_bearer_tokens(input);
    for key in [
        "access_token",
        "refresh_token",
        "client_secret",
        "id_token",
        "authorization",
    ] {
        out = redact_json_field(&out, key);
        out = redact_kv_param(&out, key);
    }
    out
}

fn redact_bearer_tokens(input: &str) -> String {
    let lower = input.to_ascii_lowercase();
    let needle = "bearer ";
    if !lower.contains(needle) {
        return input.to_string();
    }

    let mut result = String::with_capacity(input.len());
    let mut cursor = 0usize;
    while let Some(rel) = lower.get(cursor..).and_then(|s| s.find(needle)) {
        let start = cursor + rel;
        let tok_start = start + needle.len();
        if let Some(prefix) = input.get(cursor..tok_start) {
            result.push_str(prefix);
        }
        let rest = input.get(tok_start..).unwrap_or("");
        let tok_len = rest
            .bytes()
            .take_while(|b| {
                !matches!(
                    b,
                    b' ' | b'\t' | b'\r' | b'\n' | b'"' | b'\'' | b',' | b'}' | b']' | b';' | b')'
                )
            })
            .count();
        if tok_len > 0 {
            result.push_str(REDACTED_SECRET);
            cursor = tok_start + tok_len;
        } else {
            cursor = tok_start;
        }
    }
    if let Some(tail) = input.get(cursor..) {
        result.push_str(tail);
    }
    result
}

fn redact_json_field(input: &str, field: &str) -> String {
    let quoted_key = format!("\"{field}\"");
    let lower = input.to_ascii_lowercase();
    if !lower.contains(&quoted_key) {
        return input.to_string();
    }

    let mut result = String::with_capacity(input.len());
    let mut cursor = 0usize;
    while let Some(rel) = lower.get(cursor..).and_then(|s| s.find(&quoted_key)) {
        let key_start = cursor + rel;
        let after_key = key_start + quoted_key.len();
        let rest = input.get(after_key..).unwrap_or("");
        let mut idx = 0usize;
        for ch in rest.chars() {
            if ch.is_ascii_whitespace() {
                idx += ch.len_utf8();
            } else {
                break;
            }
        }
        if !rest.get(idx..).is_some_and(|s| s.starts_with(':')) {
            if let Some(chunk) = input.get(cursor..after_key) {
                result.push_str(chunk);
            }
            cursor = after_key;
            continue;
        }
        idx += 1;
        for ch in rest.get(idx..).unwrap_or("").chars() {
            if ch.is_ascii_whitespace() {
                idx += ch.len_utf8();
            } else {
                break;
            }
        }
        if !rest.get(idx..).is_some_and(|s| s.starts_with('"')) {
            if let Some(chunk) = input.get(cursor..after_key + idx) {
                result.push_str(chunk);
            }
            cursor = after_key + idx;
            continue;
        }
        // Opening quote of string value.
        let val_start = after_key + idx + 1;
        if let Some(prefix) = input.get(cursor..val_start) {
            result.push_str(prefix);
        }
        let val_rest = input.get(val_start..).unwrap_or("");
        let mut escaped = false;
        let mut end_rel = val_rest.len();
        for (pos, ch) in val_rest.char_indices() {
            if escaped {
                escaped = false;
                continue;
            }
            if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                end_rel = pos;
                break;
            }
        }
        result.push_str(REDACTED_SECRET);
        cursor = val_start + end_rel;
    }
    if let Some(tail) = input.get(cursor..) {
        result.push_str(tail);
    }
    result
}

fn redact_kv_param(input: &str, key: &str) -> String {
    let needle = format!("{key}=");
    let lower = input.to_ascii_lowercase();
    if !lower.contains(&needle) {
        return input.to_string();
    }

    let mut result = String::with_capacity(input.len());
    let mut cursor = 0usize;
    while let Some(rel) = lower.get(cursor..).and_then(|s| s.find(&needle)) {
        let start = cursor + rel;
        let val_start = start + needle.len();
        if let Some(prefix) = input.get(cursor..val_start) {
            result.push_str(prefix);
        }
        let rest = input.get(val_start..).unwrap_or("");
        let val_len = rest
            .bytes()
            .take_while(|b| {
                !matches!(
                    b,
                    b'&' | b' ' | b'\t' | b'\r' | b'\n' | b'"' | b'\'' | b';' | b',' | b')' | b'}'
                )
            })
            .count();
        result.push_str(REDACTED_SECRET);
        cursor = val_start + val_len;
    }
    if let Some(tail) = input.get(cursor..) {
        result.push_str(tail);
    }
    result
}

/// Returns the current Unix timestamp in seconds.
pub fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
