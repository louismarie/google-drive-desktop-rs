use crate::cas::CasStats;
use crate::cdc::CdcStoreStats;
use crate::db::SyncDb;
use crate::error::GDriveError;
use crate::observability::{
    escape_prometheus_label, render_prometheus_metrics, MetricsCounters, MetricsHttpServer,
    SyncStatusReport,
};
use crate::throttle::ThrottleStatusSnapshot;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as FmtWrite;
use std::sync::{Arc, Mutex};

/// Computes the deterministic CAS deduplication savings ratio in `[0.0, 1.0]`.
///
/// Formula: `(logical_bytes - physical_bytes) / logical_bytes` when `logical_bytes > physical_bytes`,
/// or `0.0` when empty or un-deduplicated (never `NaN` or `Inf`).
pub fn compute_cas_dedup_ratio(logical_bytes: u64, physical_bytes: u64) -> f64 {
    if logical_bytes == 0 || physical_bytes >= logical_bytes {
        return 0.0;
    }
    let saved = logical_bytes.saturating_sub(physical_bytes);
    let ratio = (saved as f64) / (logical_bytes as f64);
    if ratio.is_finite() {
        ratio.clamp(0.0, 1.0)
    } else {
        0.0
    }
}

/// Persistent cumulative sync & observability telemetry stored in SQLite WAL and exported to Prometheus.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SyncTelemetryState {
    #[serde(default)]
    pub bytes_uploaded_total: u64,
    #[serde(default)]
    pub bytes_downloaded_total: u64,
    #[serde(default)]
    pub conflicts_resolved_total: u64,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub conflicts_resolved_by_strategy: BTreeMap<String, u64>,
    #[serde(default)]
    pub sync_errors_total: u64,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub sync_errors_by_kind: BTreeMap<String, u64>,
    #[serde(default)]
    pub cas_logical_bytes: u64,
    #[serde(default)]
    pub cas_physical_bytes: u64,
    #[serde(default)]
    pub throttle_paused: bool,
    #[serde(default)]
    pub throttle_upload_limit_bps: u64,
    #[serde(default)]
    pub throttle_download_limit_bps: u64,
    #[serde(default)]
    pub throttle_upload_wait_ms_total: u64,
    #[serde(default)]
    pub throttle_download_wait_ms_total: u64,
    #[serde(default)]
    pub shared_drive_acl_denied_total: u64,
    #[serde(default)]
    pub vault_encrypted_files_total: u64,
    #[serde(default)]
    pub vault_decrypt_failures_total: u64,
}

impl SyncTelemetryState {
    /// Returns the deterministic CAS deduplication ratio in `[0.0, 1.0]`.
    pub fn cas_dedup_ratio(&self) -> f64 {
        compute_cas_dedup_ratio(self.cas_logical_bytes, self.cas_physical_bytes)
    }

    /// Returns bytes saved via CAS/FastCDC deduplication.
    pub fn cas_saved_bytes(&self) -> u64 {
        self.cas_logical_bytes
            .saturating_sub(self.cas_physical_bytes)
    }

    /// Applies [`CasStats`] metrics to this telemetry state.
    pub fn apply_cas_stats(&mut self, stats: &CasStats) {
        self.cas_logical_bytes = stats.logical_bytes;
        self.cas_physical_bytes = stats.physical_bytes;
    }

    /// Applies [`CdcStoreStats`] metrics to this telemetry state.
    pub fn apply_cdc_stats(&mut self, stats: &CdcStoreStats) {
        self.cas_logical_bytes = stats.logical_bytes;
        self.cas_physical_bytes = stats.physical_chunk_bytes;
    }

    /// Applies a [`ThrottleStatusSnapshot`] to this telemetry state.
    pub fn apply_throttle_snapshot(&mut self, snap: &ThrottleStatusSnapshot) {
        self.throttle_paused = snap.paused || snap.upload_paused || snap.download_paused;
        self.throttle_upload_limit_bps = snap.effective_upload_bps.unwrap_or(0);
        self.throttle_download_limit_bps = snap.effective_download_bps.unwrap_or(0);
        self.throttle_upload_wait_ms_total = snap.total_upload_wait_ms;
        self.throttle_download_wait_ms_total = snap.total_download_wait_ms;
    }
}

/// Thread-safe enterprise Prometheus metrics registry tracking sync throughput, conflicts resolved,
/// CAS dedup ratio, sync errors, throttling, Shared Drive ACL denials, and encrypted vault state.
#[derive(Debug, Clone, Default)]
pub struct SyncMetricsRegistry {
    state: Arc<Mutex<SyncTelemetryState>>,
}

impl SyncMetricsRegistry {
    /// Creates a fresh zeroed registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Restores a registry from a persisted [`SyncTelemetryState`].
    pub fn from_state(state: SyncTelemetryState) -> Self {
        Self {
            state: Arc::new(Mutex::new(state)),
        }
    }

    /// Returns a consistent point-in-time snapshot of all counters and gauges.
    pub fn snapshot(&self) -> SyncTelemetryState {
        self.state.lock().map(|g| g.clone()).unwrap_or_default()
    }

    /// Increments `gdrive_sync_bytes_uploaded_total` by `bytes`.
    pub fn record_bytes_uploaded(&self, bytes: u64) {
        if let Ok(mut st) = self.state.lock() {
            st.bytes_uploaded_total = st.bytes_uploaded_total.saturating_add(bytes);
        }
    }

    /// Increments `gdrive_sync_bytes_downloaded_total` by `bytes`.
    pub fn record_bytes_downloaded(&self, bytes: u64) {
        if let Ok(mut st) = self.state.lock() {
            st.bytes_downloaded_total = st.bytes_downloaded_total.saturating_add(bytes);
        }
    }

    /// Increments `gdrive_sync_conflicts_resolved_total` and its per-strategy counter.
    pub fn record_conflict_resolved(&self, strategy: &str) {
        if let Ok(mut st) = self.state.lock() {
            st.conflicts_resolved_total = st.conflicts_resolved_total.saturating_add(1);
            let key = normalize_label_key(strategy, "unknown");
            let entry = st.conflicts_resolved_by_strategy.entry(key).or_insert(0);
            *entry = entry.saturating_add(1);
        }
    }

    /// Increments `gdrive_sync_errors_total` and its per-kind counter.
    pub fn record_sync_error(&self, kind: &str) {
        if let Ok(mut st) = self.state.lock() {
            st.sync_errors_total = st.sync_errors_total.saturating_add(1);
            let key = normalize_label_key(kind, "other");
            let entry = st.sync_errors_by_kind.entry(key).or_insert(0);
            *entry = entry.saturating_add(1);
        }
    }

    /// Increments `gdrive_shared_drive_acl_denied_total`.
    pub fn record_acl_denied(&self, count: u64) {
        if let Ok(mut st) = self.state.lock() {
            st.shared_drive_acl_denied_total =
                st.shared_drive_acl_denied_total.saturating_add(count);
        }
    }

    /// Sets `gdrive_vault_encrypted_files_total`.
    pub fn set_vault_encrypted_files(&self, count: u64) {
        if let Ok(mut st) = self.state.lock() {
            st.vault_encrypted_files_total = count;
        }
    }

    /// Increments `gdrive_vault_decrypt_failures_total`.
    pub fn record_vault_decrypt_failure(&self) {
        if let Ok(mut st) = self.state.lock() {
            st.vault_decrypt_failures_total = st.vault_decrypt_failures_total.saturating_add(1);
        }
    }

    /// Updates `gdrive_cas_dedup_ratio` inputs directly from logical & physical byte totals.
    pub fn set_cas_bytes(&self, logical_bytes: u64, physical_bytes: u64) {
        if let Ok(mut st) = self.state.lock() {
            st.cas_logical_bytes = logical_bytes;
            st.cas_physical_bytes = physical_bytes;
        }
    }

    /// Updates CAS metrics from [`CasStats`].
    pub fn update_from_cas_stats(&self, stats: &CasStats) {
        if let Ok(mut st) = self.state.lock() {
            st.apply_cas_stats(stats);
        }
    }

    /// Updates CAS metrics from [`CdcStoreStats`].
    pub fn update_from_cdc_stats(&self, stats: &CdcStoreStats) {
        if let Ok(mut st) = self.state.lock() {
            st.apply_cdc_stats(stats);
        }
    }

    /// Updates throttle gauges/counters from [`ThrottleStatusSnapshot`].
    pub fn update_from_throttle(&self, snap: &ThrottleStatusSnapshot) {
        if let Ok(mut st) = self.state.lock() {
            st.apply_throttle_snapshot(snap);
        }
    }

    /// Renders deterministic Prometheus 0.0.4 text exposition for this registry's telemetry.
    pub fn render_prometheus(&self) -> String {
        render_sync_prometheus_metrics(&self.snapshot())
    }
}

/// Renders deterministic Prometheus 0.0.4 text-format metrics for [`SyncTelemetryState`].
///
/// Always includes:
/// - `gdrive_sync_bytes_uploaded_total`
/// - `gdrive_sync_bytes_downloaded_total`
/// - `gdrive_sync_conflicts_resolved_total`
/// - `gdrive_cas_dedup_ratio`
/// - `gdrive_sync_errors_total`
///
/// Plus throttling, Shared Drive ACL, and encrypted vault observability series.
pub fn render_sync_prometheus_metrics(state: &SyncTelemetryState) -> String {
    let mut out = String::with_capacity(2048);

    let _ = writeln!(
        out,
        "# HELP gdrive_sync_bytes_uploaded_total Total payload bytes uploaded to Google Drive."
    );
    let _ = writeln!(out, "# TYPE gdrive_sync_bytes_uploaded_total counter");
    let _ = writeln!(
        out,
        "gdrive_sync_bytes_uploaded_total {}",
        state.bytes_uploaded_total
    );

    let _ = writeln!(
        out,
        "# HELP gdrive_sync_bytes_downloaded_total Total payload bytes downloaded from Google Drive."
    );
    let _ = writeln!(out, "# TYPE gdrive_sync_bytes_downloaded_total counter");
    let _ = writeln!(
        out,
        "gdrive_sync_bytes_downloaded_total {}",
        state.bytes_downloaded_total
    );

    let _ = writeln!(
        out,
        "# HELP gdrive_sync_conflicts_resolved_total Total sync conflicts resolved (semantic auto-merge or operator strategy)."
    );
    let _ = writeln!(out, "# TYPE gdrive_sync_conflicts_resolved_total counter");
    let _ = writeln!(
        out,
        "gdrive_sync_conflicts_resolved_total {}",
        state.conflicts_resolved_total
    );

    if !state.conflicts_resolved_by_strategy.is_empty() {
        let _ = writeln!(
            out,
            "# HELP gdrive_sync_conflicts_resolved_by_strategy_total Resolved conflicts broken down by resolution strategy."
        );
        let _ = writeln!(
            out,
            "# TYPE gdrive_sync_conflicts_resolved_by_strategy_total counter"
        );
        for (strategy, count) in &state.conflicts_resolved_by_strategy {
            let _ = writeln!(
                out,
                "gdrive_sync_conflicts_resolved_by_strategy_total{{strategy=\"{}\"}} {count}",
                escape_prometheus_label(strategy)
            );
        }
    }

    let dedup_ratio = state.cas_dedup_ratio();
    let _ = writeln!(
        out,
        "# HELP gdrive_cas_dedup_ratio Fraction of logical CAS/FastCDC bytes saved via deduplication (0.0 to 1.0)."
    );
    let _ = writeln!(out, "# TYPE gdrive_cas_dedup_ratio gauge");
    let _ = writeln!(out, "gdrive_cas_dedup_ratio {dedup_ratio:.6}");

    let _ = writeln!(
        out,
        "# HELP gdrive_cas_logical_bytes Total logical bytes referenced across CAS/FastCDC store."
    );
    let _ = writeln!(out, "# TYPE gdrive_cas_logical_bytes gauge");
    let _ = writeln!(out, "gdrive_cas_logical_bytes {}", state.cas_logical_bytes);

    let _ = writeln!(
        out,
        "# HELP gdrive_cas_physical_bytes Total unique physical bytes stored on disk in CAS/FastCDC store."
    );
    let _ = writeln!(out, "# TYPE gdrive_cas_physical_bytes gauge");
    let _ = writeln!(
        out,
        "gdrive_cas_physical_bytes {}",
        state.cas_physical_bytes
    );

    let _ = writeln!(
        out,
        "# HELP gdrive_sync_errors_total Total sync errors encountered across HTTP, ACL, crypto, and filesystem layers."
    );
    let _ = writeln!(out, "# TYPE gdrive_sync_errors_total counter");
    let _ = writeln!(out, "gdrive_sync_errors_total {}", state.sync_errors_total);

    if !state.sync_errors_by_kind.is_empty() {
        let _ = writeln!(
            out,
            "# HELP gdrive_sync_errors_by_kind_total Sync errors broken down by error classification."
        );
        let _ = writeln!(out, "# TYPE gdrive_sync_errors_by_kind_total counter");
        for (kind, count) in &state.sync_errors_by_kind {
            let _ = writeln!(
                out,
                "gdrive_sync_errors_by_kind_total{{kind=\"{}\"}} {count}",
                escape_prometheus_label(kind)
            );
        }
    }

    let _ = writeln!(
        out,
        "# HELP gdrive_throttle_paused Whether scheduled bandwidth transfers are currently paused (1=paused, 0=active)."
    );
    let _ = writeln!(out, "# TYPE gdrive_throttle_paused gauge");
    let _ = writeln!(
        out,
        "gdrive_throttle_paused {}",
        u8::from(state.throttle_paused)
    );

    let _ = writeln!(
        out,
        "# HELP gdrive_throttle_upload_limit_bytes_per_sec Active upload bandwidth limit in bytes/sec (0=unlimited)."
    );
    let _ = writeln!(
        out,
        "# TYPE gdrive_throttle_upload_limit_bytes_per_sec gauge"
    );
    let _ = writeln!(
        out,
        "gdrive_throttle_upload_limit_bytes_per_sec {}",
        state.throttle_upload_limit_bps
    );

    let _ = writeln!(
        out,
        "# HELP gdrive_throttle_download_limit_bytes_per_sec Active download bandwidth limit in bytes/sec (0=unlimited)."
    );
    let _ = writeln!(
        out,
        "# TYPE gdrive_throttle_download_limit_bytes_per_sec gauge"
    );
    let _ = writeln!(
        out,
        "gdrive_throttle_download_limit_bytes_per_sec {}",
        state.throttle_download_limit_bps
    );

    let _ = writeln!(
        out,
        "# HELP gdrive_throttle_wait_milliseconds_total Cumulative token-bucket throttling wait time in milliseconds."
    );
    let _ = writeln!(
        out,
        "# TYPE gdrive_throttle_wait_milliseconds_total counter"
    );
    let _ = writeln!(
        out,
        "gdrive_throttle_wait_milliseconds_total{{direction=\"upload\"}} {}",
        state.throttle_upload_wait_ms_total
    );
    let _ = writeln!(
        out,
        "gdrive_throttle_wait_milliseconds_total{{direction=\"download\"}} {}",
        state.throttle_download_wait_ms_total
    );

    let _ = writeln!(
        out,
        "# HELP gdrive_shared_drive_acl_denied_total Total local mutations blocked by Workspace Shared Drive ACL role guards."
    );
    let _ = writeln!(out, "# TYPE gdrive_shared_drive_acl_denied_total counter");
    let _ = writeln!(
        out,
        "gdrive_shared_drive_acl_denied_total {}",
        state.shared_drive_acl_denied_total
    );

    let _ = writeln!(
        out,
        "# HELP gdrive_vault_encrypted_files_total Number of zero-knowledge client-side encrypted files tracked."
    );
    let _ = writeln!(out, "# TYPE gdrive_vault_encrypted_files_total gauge");
    let _ = writeln!(
        out,
        "gdrive_vault_encrypted_files_total {}",
        state.vault_encrypted_files_total
    );

    let _ = writeln!(
        out,
        "# HELP gdrive_vault_decrypt_failures_total Total rejected vault decryption/authentication attempts (wrong key or tampering)."
    );
    let _ = writeln!(out, "# TYPE gdrive_vault_decrypt_failures_total counter");
    let _ = writeln!(
        out,
        "gdrive_vault_decrypt_failures_total {}",
        state.vault_decrypt_failures_total
    );

    out
}

/// Renders the complete unified Prometheus 0.0.4 exposition combining both SQLite status gauges
/// (`gdrive_desktop_*`) and Pass 10 sync/CAS/throttle/ACL/vault metrics (`gdrive_sync_*`, `gdrive_cas_*`, etc.).
pub fn render_full_prometheus_metrics(
    status: &SyncStatusReport,
    counters: &MetricsCounters,
    telemetry: &SyncTelemetryState,
) -> String {
    let mut combined = render_prometheus_metrics(status, counters);
    combined.push_str(&render_sync_prometheus_metrics(telemetry));
    combined
}

/// Collects persisted [`SyncTelemetryState`] from `db` enriched with any resolved conflicts recorded
/// in SQLite WAL plus optional throttle snapshot and CAS/CDC stats.
pub fn collect_sync_telemetry(
    db: &SyncDb,
    throttle_snapshot: Option<&ThrottleStatusSnapshot>,
    cas_stats: Option<&CasStats>,
    cdc_stats: Option<&CdcStoreStats>,
) -> Result<SyncTelemetryState, GDriveError> {
    let mut state = db.load_sync_telemetry()?;
    // Ensure resolved conflict count from SQLite WAL is reflected even if resolved via CLI.
    let all_conflicts = db.list_conflicts(true)?;
    let db_resolved = all_conflicts.iter().filter(|c| c.resolved).count() as u64;
    if db_resolved > state.conflicts_resolved_total {
        state.conflicts_resolved_total = db_resolved;
    }
    if let Some(snap) = throttle_snapshot {
        state.apply_throttle_snapshot(snap);
    }
    if let Some(cas) = cas_stats {
        state.apply_cas_stats(cas);
    } else if let Some(cdc) = cdc_stats {
        state.apply_cdc_stats(cdc);
    }
    Ok(state)
}

/// High-level Prometheus `/metrics` HTTP exporter wrapping [`MetricsHttpServer`] and [`SyncMetricsRegistry`].
pub struct PrometheusMetricsExporter {
    server: MetricsHttpServer,
}

impl PrometheusMetricsExporter {
    /// Starts a Prometheus HTTP `/metrics` & `/healthz` server bound to `bind_addr`.
    pub fn start(
        bind_addr: &str,
        initial_body: String,
        max_requests: Option<usize>,
    ) -> Result<Self, GDriveError> {
        let server = MetricsHttpServer::start(bind_addr, initial_body, max_requests)?;
        Ok(Self { server })
    }

    /// Starts an HTTP `/metrics` server seeded from a [`SyncMetricsRegistry`].
    pub fn start_from_registry(
        bind_addr: &str,
        registry: &SyncMetricsRegistry,
        max_requests: Option<usize>,
    ) -> Result<Self, GDriveError> {
        Self::start(bind_addr, registry.render_prometheus(), max_requests)
    }

    /// Refreshes the exposed `/metrics` body atomically from `registry`.
    pub fn refresh_from_registry(&self, registry: &SyncMetricsRegistry) {
        self.server.update_metrics(registry.render_prometheus());
    }

    /// Refreshes the exposed `/metrics` body atomically from a custom rendered string.
    pub fn update_body(&self, body: String) {
        self.server.update_metrics(body);
    }

    /// Returns the bound local socket address.
    pub fn local_addr(&self) -> std::net::SocketAddr {
        self.server.local_addr()
    }

    /// Returns the `http://<addr>/metrics` URL.
    pub fn metrics_url(&self) -> String {
        self.server.metrics_url()
    }

    /// Waits for the exporter thread to finish (when `max_requests` was configured).
    pub fn wait(self) {
        self.server.wait();
    }
}

/// Validates a Prometheus text-format 0.0.4 exposition string and returns the total number of
/// valid metric sample lines parsed.
pub fn validate_prometheus_text_format(exposition: &str) -> Result<usize, GDriveError> {
    let mut declared_types: BTreeSet<String> = BTreeSet::new();
    let mut sample_count = 0usize;

    for (line_no, raw_line) in exposition.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix("# TYPE ") {
            let mut parts = rest.split_whitespace();
            let metric_name = parts.next().unwrap_or("");
            let metric_type = parts.next().unwrap_or("");
            if !is_valid_prometheus_metric_name(metric_name) {
                return Err(GDriveError::Protocol(format!(
                    "line {}: invalid metric name in # TYPE: {metric_name:?}",
                    line_no + 1
                )));
            }
            if !matches!(
                metric_type,
                "counter" | "gauge" | "histogram" | "summary" | "untyped"
            ) {
                return Err(GDriveError::Protocol(format!(
                    "line {}: invalid metric type {metric_type:?}",
                    line_no + 1
                )));
            }
            if !declared_types.insert(metric_name.to_string()) {
                return Err(GDriveError::Protocol(format!(
                    "line {}: duplicate # TYPE declaration for {metric_name:?}",
                    line_no + 1
                )));
            }
            continue;
        }
        if line.starts_with('#') {
            continue;
        }

        // Parse sample: `metric_name[{label="val",...}] <value>`
        let (head, val_str) = split_metric_and_value(line).ok_or_else(|| {
            GDriveError::Protocol(format!(
                "line {}: malformed Prometheus sample line {line:?}",
                line_no + 1
            ))
        })?;

        let metric_name = if let Some((name, labels_rest)) = head.split_once('{') {
            if !labels_rest.ends_with('}') {
                return Err(GDriveError::Protocol(format!(
                    "line {}: unclosed label brace in {line:?}",
                    line_no + 1
                )));
            }
            name
        } else {
            head
        };

        if !is_valid_prometheus_metric_name(metric_name) {
            return Err(GDriveError::Protocol(format!(
                "line {}: invalid sample metric name {metric_name:?}",
                line_no + 1
            )));
        }

        let parsed: f64 = val_str.parse().map_err(|_| {
            GDriveError::Protocol(format!(
                "line {}: invalid numeric metric value {val_str:?}",
                line_no + 1
            ))
        })?;
        if !parsed.is_finite() {
            return Err(GDriveError::Protocol(format!(
                "line {}: non-finite metric value {val_str:?}",
                line_no + 1
            )));
        }
        sample_count += 1;
    }

    Ok(sample_count)
}

fn is_valid_prometheus_metric_name(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_' || first == ':') {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == ':')
}

fn split_metric_and_value(line: &str) -> Option<(&str, &str)> {
    // Find the whitespace separator AFTER any `{...}` label block (labels may contain spaces!).
    let mut in_quotes = false;
    let mut escaped = false;
    let mut brace_depth = 0usize;
    let mut split_idx = None;

    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_quotes {
            match ch {
                '\\' => escaped = true,
                '"' => in_quotes = false,
                _ => {}
            }
            continue;
        }
        match ch {
            '"' => in_quotes = true,
            '{' => brace_depth = brace_depth.saturating_add(1),
            '}' => brace_depth = brace_depth.saturating_sub(1),
            ' ' | '\t' if brace_depth == 0 => {
                split_idx = Some(idx);
                break;
            }
            _ => {}
        }
    }

    let idx = split_idx?;
    let head = line.get(..idx)?;
    let tail = line.get(idx..)?.trim();
    let val = tail.split_whitespace().next()?;
    Some((head, val))
}

fn normalize_label_key(raw: &str, fallback: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        fallback.to_string()
    } else {
        trimmed.to_string()
    }
}
