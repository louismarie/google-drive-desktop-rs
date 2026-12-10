use crate::error::GDriveError;
use crate::http_drive::write_bytes_atomically;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Default burst capacity expressed as milliseconds of line-rate credit (1 second).
pub const DEFAULT_THROTTLE_BURST_MS: u64 = 1_000;

/// Minimum burst window in milliseconds.
pub const MIN_THROTTLE_BURST_MS: u64 = 50;

/// Minimum allowed burst floor in bytes when a positive rate limit is configured.
pub const MIN_THROTTLE_BURST_BYTES: u64 = 1_024;

/// Transfer direction tracked independently by [`ScheduledThrottler`].
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "snake_case")]
pub enum TransferDirection {
    Upload,
    Download,
}

impl TransferDirection {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Upload => "upload",
            Self::Download => "download",
        }
    }
}

/// Day of week in ISO order (`Mon..Sun`) used for daytime/off-peak bandwidth schedules.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "snake_case")]
pub enum Weekday {
    Mon,
    Tue,
    Wed,
    Thu,
    Fri,
    Sat,
    Sun,
}

impl Weekday {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Mon => "mon",
            Self::Tue => "tue",
            Self::Wed => "wed",
            Self::Thu => "thu",
            Self::Fri => "fri",
            Self::Sat => "sat",
            Self::Sun => "sun",
        }
    }

    pub fn parse_str(raw: &str) -> Result<Self, GDriveError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "mon" | "monday" => Ok(Self::Mon),
            "tue" | "tues" | "tuesday" => Ok(Self::Tue),
            "wed" | "wednesday" => Ok(Self::Wed),
            "thu" | "thur" | "thurs" | "thursday" => Ok(Self::Thu),
            "fri" | "friday" => Ok(Self::Fri),
            "sat" | "saturday" => Ok(Self::Sat),
            "sun" | "sunday" => Ok(Self::Sun),
            other => Err(GDriveError::InvalidConfig(format!(
                "invalid weekday {other:?} (expected mon..sun)"
            ))),
        }
    }

    /// Returns the immediately preceding weekday (used for post-midnight wrap-around windows).
    pub const fn prev(self) -> Self {
        match self {
            Self::Mon => Self::Sun,
            Self::Tue => Self::Mon,
            Self::Wed => Self::Tue,
            Self::Thu => Self::Wed,
            Self::Fri => Self::Thu,
            Self::Sat => Self::Fri,
            Self::Sun => Self::Sat,
        }
    }

    /// Monday through Friday set.
    pub fn workdays() -> BTreeSet<Self> {
        [Self::Mon, Self::Tue, Self::Wed, Self::Thu, Self::Fri]
            .into_iter()
            .collect()
    }

    /// Saturday and Sunday set.
    pub fn weekend() -> BTreeSet<Self> {
        [Self::Sat, Self::Sun].into_iter().collect()
    }

    /// All seven days of the week.
    pub fn all_days() -> BTreeSet<Self> {
        [
            Self::Mon,
            Self::Tue,
            Self::Wed,
            Self::Thu,
            Self::Fri,
            Self::Sat,
            Self::Sun,
        ]
        .into_iter()
        .collect()
    }

    const fn from_mon_index(idx: u8) -> Self {
        match idx % 7 {
            0 => Self::Mon,
            1 => Self::Tue,
            2 => Self::Wed,
            3 => Self::Thu,
            4 => Self::Fri,
            5 => Self::Sat,
            _ => Self::Sun,
        }
    }
}

/// Converts a Unix timestamp (`epoch_secs` UTC) plus signed `utc_offset_minutes` into
/// `(Weekday, minute_of_day)` where `minute_of_day` is strictly in `0..1440`.
pub fn utc_epoch_to_local_weekday_minute(
    epoch_secs: u64,
    utc_offset_minutes: i16,
) -> (Weekday, u16) {
    let adjusted = i128::from(epoch_secs) + i128::from(utc_offset_minutes) * 60;
    let days = adjusted.div_euclid(86_400);
    let secs_in_day = adjusted.rem_euclid(86_400);
    let minute = u16::try_from(secs_in_day / 60).unwrap_or(0).min(1_439);
    // 1970-01-01 was Thursday (Mon=0, Tue=1, Wed=2, Thu=3).
    let wd_idx = u8::try_from((days + 3).rem_euclid(7)).unwrap_or(0);
    (Weekday::from_mon_index(wd_idx), minute)
}

/// Parses an `"HH:MM"` wall-clock time string into minutes since midnight (`0..=1440`).
pub fn parse_hhmm(raw: &str) -> Result<u16, GDriveError> {
    let trimmed = raw.trim();
    let Some((h_str, m_str)) = trimmed.split_once(':') else {
        return Err(GDriveError::InvalidConfig(format!(
            "invalid HH:MM time {raw:?}"
        )));
    };
    let hours: u16 = h_str
        .parse()
        .map_err(|_| GDriveError::InvalidConfig(format!("invalid hour in {raw:?}")))?;
    let mins: u16 = m_str
        .parse()
        .map_err(|_| GDriveError::InvalidConfig(format!("invalid minute in {raw:?}")))?;
    if hours == 24 && mins == 0 {
        return Ok(1_440);
    }
    if hours > 23 || mins > 59 {
        return Err(GDriveError::InvalidConfig(format!(
            "time out of range in {raw:?} (expected 00:00..23:59 or 24:00)"
        )));
    }
    Ok(hours.saturating_mul(60).saturating_add(mins))
}

/// Formats minutes since midnight (`0..=1440`) as `"HH:MM"`.
pub fn format_hhmm(minute: u16) -> String {
    let clamped = minute.min(1_440);
    format!("{:02}:{:02}", clamped / 60, clamped % 60)
}

/// A daytime or off-peak bandwidth rate-limit window.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScheduleWindow {
    pub name: String,
    /// Days when this window applies (empty = every day of the week).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub days: BTreeSet<Weekday>,
    /// Start time in minutes since midnight (`0..1440`).
    pub start_minute: u16,
    /// End time in minutes since midnight (`0..=1440`).
    /// - `start < end`: standard daytime window `[start, end)` on `days`.
    /// - `start > end`: overnight wrap-around window (`[start, 24:00)` on `days` plus `[00:00, end)` on the next day).
    /// - `start == end`: full 24-hour window on `days`.
    pub end_minute: u16,
    /// Upload cap in bytes/sec (`None` = unlimited).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_upload_bps: Option<u64>,
    /// Download cap in bytes/sec (`None` = unlimited).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_download_bps: Option<u64>,
}

impl ScheduleWindow {
    /// Parses a window specification from `"HH:MM"` start/end times.
    pub fn from_hhmm(
        name: impl Into<String>,
        days: BTreeSet<Weekday>,
        start_hhmm: &str,
        end_hhmm: &str,
        max_upload_bps: Option<u64>,
        max_download_bps: Option<u64>,
    ) -> Result<Self, GDriveError> {
        let start_minute = parse_hhmm(start_hhmm)?;
        let end_minute = parse_hhmm(end_hhmm)?;
        let w = Self {
            name: name.into(),
            days,
            start_minute,
            end_minute,
            max_upload_bps: max_upload_bps.filter(|&v| v > 0),
            max_download_bps: max_download_bps.filter(|&v| v > 0),
        };
        w.validate()?;
        Ok(w)
    }

    /// Validates schedule window invariants.
    pub fn validate(&self) -> Result<(), GDriveError> {
        if self.name.trim().is_empty() {
            return Err(GDriveError::InvalidConfig(
                "schedule window name must not be empty".to_string(),
            ));
        }
        if self.start_minute >= 1_440 {
            return Err(GDriveError::InvalidConfig(format!(
                "schedule window {:?} start_minute {} must be < 1440",
                self.name, self.start_minute
            )));
        }
        if self.end_minute > 1_440 {
            return Err(GDriveError::InvalidConfig(format!(
                "schedule window {:?} end_minute {} must be <= 1440",
                self.name, self.end_minute
            )));
        }
        Ok(())
    }

    /// Returns `true` when `(weekday, minute_of_day)` falls within this window.
    pub fn matches(&self, weekday: Weekday, minute_of_day: u16) -> bool {
        let m = minute_of_day.min(1_439);
        let day_ok = |d: Weekday| self.days.is_empty() || self.days.contains(&d);
        if self.start_minute == self.end_minute {
            // Full 24-hour window on matching days.
            day_ok(weekday)
        } else if self.start_minute < self.end_minute {
            // Same-day half-open interval [start, end).
            day_ok(weekday) && m >= self.start_minute && m < self.end_minute
        } else {
            // Midnight wrap-around: [start, 24:00) on `weekday` OR [00:00, end) following `weekday.prev()`.
            (day_ok(weekday) && m >= self.start_minute)
                || (day_ok(weekday.prev()) && m < self.end_minute)
        }
    }
}

/// Complete bandwidth throttle schedule configuration supporting daytime/off-peak windows.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ThrottleScheduleConfig {
    /// Fallback upload rate limit in bytes/sec when no window matches (`None` = unlimited).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_upload_bps: Option<u64>,
    /// Fallback download rate limit in bytes/sec when no window matches (`None` = unlimited).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_download_bps: Option<u64>,
    /// Token bucket burst window in milliseconds (default `1000` ms = 1 second of burst credit).
    #[serde(default = "default_burst_ms")]
    pub burst_ms: u64,
    /// Fixed UTC offset in minutes (`-720..=+840`, default `0` = UTC) for local daytime schedules.
    #[serde(default)]
    pub utc_offset_minutes: i16,
    /// Ordered schedule windows evaluated top-to-bottom (first match wins).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub windows: Vec<ScheduleWindow>,
}

fn default_burst_ms() -> u64 {
    DEFAULT_THROTTLE_BURST_MS
}

impl Default for ThrottleScheduleConfig {
    fn default() -> Self {
        Self {
            default_upload_bps: None,
            default_download_bps: None,
            burst_ms: DEFAULT_THROTTLE_BURST_MS,
            utc_offset_minutes: 0,
            windows: Vec::new(),
        }
    }
}

/// Resolved effective bandwidth limits at a specific instant.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EffectiveBandwidthLimits {
    pub upload_bps: Option<u64>,
    pub download_bps: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_window: Option<String>,
    pub weekday: Weekday,
    pub minute_of_day: u16,
}

impl ThrottleScheduleConfig {
    /// Builds a standard enterprise daytime/off-peak schedule:
    /// - Mon–Fri `09:00–18:00`: constrained `daytime_upload_bps` / `daytime_download_bps`
    /// - Mon–Fri `18:00–09:00` + Weekends: higher/unlimited `offpeak_upload_bps` / `offpeak_download_bps`.
    pub fn daytime_workhours_preset(
        daytime_upload_bps: Option<u64>,
        daytime_download_bps: Option<u64>,
        offpeak_upload_bps: Option<u64>,
        offpeak_download_bps: Option<u64>,
        utc_offset_minutes: i16,
    ) -> Result<Self, GDriveError> {
        let peak = ScheduleWindow::from_hhmm(
            "workday_peak",
            Weekday::workdays(),
            "09:00",
            "18:00",
            daytime_upload_bps,
            daytime_download_bps,
        )?;
        let weekend = ScheduleWindow::from_hhmm(
            "weekend_offpeak",
            Weekday::weekend(),
            "00:00",
            "00:00",
            offpeak_upload_bps,
            offpeak_download_bps,
        )?;
        let offpeak_night = ScheduleWindow::from_hhmm(
            "offpeak_night",
            Weekday::all_days(),
            "18:00",
            "09:00",
            offpeak_upload_bps,
            offpeak_download_bps,
        )?;
        let cfg = Self {
            default_upload_bps: offpeak_upload_bps.filter(|&v| v > 0),
            default_download_bps: offpeak_download_bps.filter(|&v| v > 0),
            burst_ms: DEFAULT_THROTTLE_BURST_MS,
            utc_offset_minutes,
            windows: vec![peak, weekend, offpeak_night],
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validates all schedule configuration parameters.
    pub fn validate(&self) -> Result<(), GDriveError> {
        if self.burst_ms < MIN_THROTTLE_BURST_MS {
            return Err(GDriveError::InvalidConfig(format!(
                "throttle burst_ms {} must be >= {MIN_THROTTLE_BURST_MS}",
                self.burst_ms
            )));
        }
        if !(-720..=840).contains(&self.utc_offset_minutes) {
            return Err(GDriveError::InvalidConfig(format!(
                "utc_offset_minutes {} out of valid range -720..=840",
                self.utc_offset_minutes
            )));
        }
        for w in &self.windows {
            w.validate()?;
        }
        Ok(())
    }

    /// Resolves the active rate limits and matching window at `wall_epoch_secs` (UTC).
    pub fn effective_limits_at(&self, wall_epoch_secs: u64) -> EffectiveBandwidthLimits {
        let (weekday, minute_of_day) =
            utc_epoch_to_local_weekday_minute(wall_epoch_secs, self.utc_offset_minutes);
        for w in &self.windows {
            if w.matches(weekday, minute_of_day) {
                return EffectiveBandwidthLimits {
                    upload_bps: w.max_upload_bps.filter(|&v| v > 0),
                    download_bps: w.max_download_bps.filter(|&v| v > 0),
                    active_window: Some(w.name.clone()),
                    weekday,
                    minute_of_day,
                };
            }
        }
        EffectiveBandwidthLimits {
            upload_bps: self.default_upload_bps.filter(|&v| v > 0),
            download_bps: self.default_download_bps.filter(|&v| v > 0),
            active_window: None,
            weekday,
            minute_of_day,
        }
    }
}

/// Persistent pause/resume state surviving daemon restarts.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ThrottlePauseState {
    /// Global transfer pause (halts both uploads and downloads).
    #[serde(default)]
    pub paused: bool,
    /// Directional upload pause.
    #[serde(default)]
    pub upload_paused: bool,
    /// Directional download pause.
    #[serde(default)]
    pub download_paused: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paused_at_epoch_secs: Option<u64>,
    /// Optional automatic resume deadline (Unix epoch seconds UTC).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resume_at_epoch_secs: Option<u64>,
}

impl ThrottlePauseState {
    /// Returns `true` if `direction` is paused at `now_epoch_secs` (accounting for timed auto-resume).
    pub fn is_direction_paused_at(
        &self,
        direction: TransferDirection,
        now_epoch_secs: u64,
    ) -> bool {
        if let Some(resume_at) = self.resume_at_epoch_secs {
            if now_epoch_secs >= resume_at {
                return false;
            }
        }
        if self.paused {
            return true;
        }
        match direction {
            TransferDirection::Upload => self.upload_paused,
            TransferDirection::Download => self.download_paused,
        }
    }

    /// Returns `true` if any transfer direction is currently paused at `now_epoch_secs`.
    pub fn is_any_paused_at(&self, now_epoch_secs: u64) -> bool {
        self.is_direction_paused_at(TransferDirection::Upload, now_epoch_secs)
            || self.is_direction_paused_at(TransferDirection::Download, now_epoch_secs)
    }

    /// Automatically clears expired timed pauses when `now_epoch_secs >= resume_at_epoch_secs`.
    /// Returns `true` if a pause was automatically lifted.
    pub fn auto_resume_if_due(&mut self, now_epoch_secs: u64) -> bool {
        if (self.paused || self.upload_paused || self.download_paused)
            && self
                .resume_at_epoch_secs
                .is_some_and(|deadline| now_epoch_secs >= deadline)
        {
            *self = Self::default();
            return true;
        }
        false
    }
}

/// Complete serializable throttler state persisted across daemon restarts (SQLite WAL or JSON).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PersistedThrottleState {
    #[serde(default)]
    pub schedule: ThrottleScheduleConfig,
    #[serde(default)]
    pub pause: ThrottlePauseState,
    #[serde(default)]
    pub total_bytes_uploaded: u64,
    #[serde(default)]
    pub total_bytes_downloaded: u64,
    #[serde(default)]
    pub total_upload_wait_ms: u64,
    #[serde(default)]
    pub total_download_wait_ms: u64,
    #[serde(default)]
    pub paused_rejections_total: u64,
    #[serde(default)]
    pub updated_at_epoch_secs: u64,
}

impl PersistedThrottleState {
    /// Atomically persists this throttle state as pretty JSON to `path`.
    pub fn save_to_file(&self, path: &Path) -> Result<(), GDriveError> {
        self.schedule.validate()?;
        let json = serde_json::to_vec_pretty(self)?;
        write_bytes_atomically(path, &json)?;
        Ok(())
    }

    /// Loads persisted throttle state from `path` (returning `Default` if the file does not exist).
    pub fn load_from_file(path: &Path) -> Result<Self, GDriveError> {
        if !path.is_file() {
            return Ok(Self::default());
        }
        let raw = fs::read_to_string(path)?;
        let st: Self = serde_json::from_str(&raw)?;
        st.schedule.validate()?;
        Ok(st)
    }
}

/// Decision emitted by [`ScheduledThrottler::reserve_at`] / [`ScheduledThrottler::reserve`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ThrottleDecision {
    Allowed {
        wait: Duration,
        effective_bps: Option<u64>,
        active_window: Option<String>,
    },
    Paused {
        reason: Option<String>,
        resume_at_epoch_secs: Option<u64>,
    },
}

impl ThrottleDecision {
    pub fn is_paused(&self) -> bool {
        matches!(self, Self::Paused { .. })
    }

    pub fn wait_duration(&self) -> Option<Duration> {
        match self {
            Self::Allowed { wait, .. } => Some(*wait),
            Self::Paused { .. } => None,
        }
    }
}

/// Read-only status snapshot exported to CLI `throttle status` and Prometheus `/metrics`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ThrottleStatusSnapshot {
    pub paused: bool,
    pub upload_paused: bool,
    pub download_paused: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pause_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resume_at_epoch_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_window: Option<String>,
    pub effective_upload_bps: Option<u64>,
    pub effective_download_bps: Option<u64>,
    pub weekday: Weekday,
    pub local_hhmm: String,
    pub total_bytes_uploaded: u64,
    pub total_bytes_downloaded: u64,
    pub total_upload_wait_ms: u64,
    pub total_download_wait_ms: u64,
    pub paused_rejections_total: u64,
    pub window_count: usize,
}

#[derive(Debug, Clone)]
struct DirectionalBucket {
    available_tokens: f64,
    last_refill_ms: Option<u64>,
    last_bps: Option<u64>,
    total_bytes: u64,
    total_wait_ms: u64,
}

impl DirectionalBucket {
    fn new(total_bytes: u64, total_wait_ms: u64) -> Self {
        Self {
            available_tokens: 0.0,
            last_refill_ms: None,
            last_bps: None,
            total_bytes,
            total_wait_ms,
        }
    }

    fn reserve_at(
        &mut self,
        bytes: u64,
        effective_bps: Option<u64>,
        burst_ms: u64,
        monotonic_ms: u64,
    ) -> Duration {
        self.total_bytes = self.total_bytes.saturating_add(bytes);
        let Some(bps) = effective_bps.filter(|&v| v > 0) else {
            self.last_bps = None;
            self.last_refill_ms = Some(monotonic_ms);
            return Duration::ZERO;
        };

        let burst_bytes = compute_burst_bytes(bps, burst_ms) as f64;
        match self.last_refill_ms {
            None => {
                // Fresh bucket starts full up to its burst budget.
                self.available_tokens = burst_bytes;
                self.last_refill_ms = Some(monotonic_ms);
                self.last_bps = Some(bps);
            }
            Some(prev_ms) => {
                let elapsed_ms = monotonic_ms.saturating_sub(prev_ms);
                let refill_rate = self.last_bps.unwrap_or(bps) as f64;
                let added = (elapsed_ms as f64 / 1_000.0) * refill_rate;
                // Cap available credit to the new window's burst ceiling when transitioning
                // between off-peak and peak windows.
                self.available_tokens = (self.available_tokens + added).min(burst_bytes);
                self.last_refill_ms = Some(monotonic_ms);
                self.last_bps = Some(bps);
            }
        }

        if bytes == 0 {
            return Duration::ZERO;
        }

        let need = bytes as f64;
        if self.available_tokens >= need {
            self.available_tokens -= need;
            Duration::ZERO
        } else {
            let deficit = need - self.available_tokens;
            self.available_tokens = 0.0;
            let wait_secs = (deficit / (bps as f64)).max(0.0);
            let wait = Duration::from_secs_f64(wait_secs);
            let wait_ms = u64::try_from(wait.as_millis()).unwrap_or(u64::MAX);
            self.total_wait_ms = self.total_wait_ms.saturating_add(wait_ms);
            wait
        }
    }
}

fn compute_burst_bytes(bps: u64, burst_ms: u64) -> u64 {
    let scaled =
        u128::from(bps).saturating_mul(u128::from(burst_ms.max(MIN_THROTTLE_BURST_MS))) / 1_000;
    let clamped = u64::try_from(scaled).unwrap_or(u64::MAX);
    clamped.max(bps.min(MIN_THROTTLE_BURST_BYTES)).max(1)
}

#[derive(Debug)]
struct ScheduledThrottlerInner {
    schedule: ThrottleScheduleConfig,
    pause: ThrottlePauseState,
    upload: DirectionalBucket,
    download: DirectionalBucket,
    paused_rejections_total: u64,
    origin: Instant,
}

/// Thread-safe scheduled token-bucket bandwidth throttler with daytime/off-peak windows and
/// persistent pause/resume state across daemon restarts.
#[derive(Debug, Clone)]
pub struct ScheduledThrottler {
    inner: Arc<Mutex<ScheduledThrottlerInner>>,
}

impl ScheduledThrottler {
    /// Creates a new throttler from a [`ThrottleScheduleConfig`].
    pub fn new(schedule: ThrottleScheduleConfig) -> Result<Self, GDriveError> {
        schedule.validate()?;
        Ok(Self {
            inner: Arc::new(Mutex::new(ScheduledThrottlerInner {
                schedule,
                pause: ThrottlePauseState::default(),
                upload: DirectionalBucket::new(0, 0),
                download: DirectionalBucket::new(0, 0),
                paused_rejections_total: 0,
                origin: Instant::now(),
            })),
        })
    }

    /// Reconstructs a throttler from persisted state (e.g. loaded from SQLite WAL or JSON on daemon restart),
    /// automatically lifting any expired timed pause as of `now_epoch_secs`.
    pub fn from_persisted(
        mut persisted: PersistedThrottleState,
        now_epoch_secs: u64,
    ) -> Result<Self, GDriveError> {
        persisted.schedule.validate()?;
        persisted.pause.auto_resume_if_due(now_epoch_secs);
        Ok(Self {
            inner: Arc::new(Mutex::new(ScheduledThrottlerInner {
                schedule: persisted.schedule,
                pause: persisted.pause,
                upload: DirectionalBucket::new(
                    persisted.total_bytes_uploaded,
                    persisted.total_upload_wait_ms,
                ),
                download: DirectionalBucket::new(
                    persisted.total_bytes_downloaded,
                    persisted.total_download_wait_ms,
                ),
                paused_rejections_total: persisted.paused_rejections_total,
                origin: Instant::now(),
            })),
        })
    }

    /// Exports the current configuration, pause state, and cumulative byte/wait counters for persistence.
    pub fn to_persisted(&self, now_epoch_secs: u64) -> PersistedThrottleState {
        let Ok(mut st) = self.inner.lock() else {
            return PersistedThrottleState::default();
        };
        st.pause.auto_resume_if_due(now_epoch_secs);
        PersistedThrottleState {
            schedule: st.schedule.clone(),
            pause: st.pause.clone(),
            total_bytes_uploaded: st.upload.total_bytes,
            total_bytes_downloaded: st.download.total_bytes,
            total_upload_wait_ms: st.upload.total_wait_ms,
            total_download_wait_ms: st.download.total_wait_ms,
            paused_rejections_total: st.paused_rejections_total,
            updated_at_epoch_secs: now_epoch_secs,
        }
    }

    /// Pauses all transfers globally (with optional reason and optional automatic resume timestamp).
    pub fn pause_all(
        &self,
        reason: Option<String>,
        now_epoch_secs: u64,
        resume_at_epoch_secs: Option<u64>,
    ) -> PersistedThrottleState {
        if let Ok(mut st) = self.inner.lock() {
            st.pause = ThrottlePauseState {
                paused: true,
                upload_paused: true,
                download_paused: true,
                reason,
                paused_at_epoch_secs: Some(now_epoch_secs),
                resume_at_epoch_secs,
            };
        }
        self.to_persisted(now_epoch_secs)
    }

    /// Pauses a single transfer direction (`Upload` or `Download`) while keeping the other active.
    pub fn pause_direction(
        &self,
        direction: TransferDirection,
        reason: Option<String>,
        now_epoch_secs: u64,
        resume_at_epoch_secs: Option<u64>,
    ) -> PersistedThrottleState {
        if let Ok(mut st) = self.inner.lock() {
            match direction {
                TransferDirection::Upload => st.pause.upload_paused = true,
                TransferDirection::Download => st.pause.download_paused = true,
            }
            if st.pause.upload_paused && st.pause.download_paused {
                st.pause.paused = true;
            }
            st.pause.reason = reason;
            st.pause.paused_at_epoch_secs = Some(now_epoch_secs);
            st.pause.resume_at_epoch_secs = resume_at_epoch_secs;
        }
        self.to_persisted(now_epoch_secs)
    }

    /// Resumes all paused transfers immediately.
    pub fn resume_all(&self, now_epoch_secs: u64) -> PersistedThrottleState {
        if let Ok(mut st) = self.inner.lock() {
            st.pause = ThrottlePauseState::default();
        }
        self.to_persisted(now_epoch_secs)
    }

    /// Replaces the active bandwidth schedule dynamically without resetting cumulative counters.
    pub fn set_schedule(
        &self,
        schedule: ThrottleScheduleConfig,
        now_epoch_secs: u64,
    ) -> Result<PersistedThrottleState, GDriveError> {
        schedule.validate()?;
        if let Ok(mut st) = self.inner.lock() {
            st.schedule = schedule;
        }
        Ok(self.to_persisted(now_epoch_secs))
    }

    /// Deterministic virtual-clock reservation for zero-sleep unit tests, proptests, and simulators.
    pub fn reserve_at(
        &self,
        direction: TransferDirection,
        bytes: u64,
        monotonic_ms: u64,
        wall_epoch_secs: u64,
    ) -> ThrottleDecision {
        let Ok(mut st) = self.inner.lock() else {
            return ThrottleDecision::Allowed {
                wait: Duration::ZERO,
                effective_bps: None,
                active_window: None,
            };
        };

        st.pause.auto_resume_if_due(wall_epoch_secs);
        if st.pause.is_direction_paused_at(direction, wall_epoch_secs) {
            st.paused_rejections_total = st.paused_rejections_total.saturating_add(1);
            return ThrottleDecision::Paused {
                reason: st.pause.reason.clone(),
                resume_at_epoch_secs: st.pause.resume_at_epoch_secs,
            };
        }

        let limits = st.schedule.effective_limits_at(wall_epoch_secs);
        let burst_ms = st.schedule.burst_ms;
        let (effective_bps, wait) = match direction {
            TransferDirection::Upload => (
                limits.upload_bps,
                st.upload
                    .reserve_at(bytes, limits.upload_bps, burst_ms, monotonic_ms),
            ),
            TransferDirection::Download => (
                limits.download_bps,
                st.download
                    .reserve_at(bytes, limits.download_bps, burst_ms, monotonic_ms),
            ),
        };

        ThrottleDecision::Allowed {
            wait,
            effective_bps,
            active_window: limits.active_window,
        }
    }

    /// Wall-clock reservation returning either `Allowed { wait, .. }` or `Paused { .. }`.
    pub fn reserve(&self, direction: TransferDirection, bytes: u64) -> ThrottleDecision {
        let monotonic_ms = self
            .inner
            .lock()
            .map(|st| u64::try_from(st.origin.elapsed().as_millis()).unwrap_or(u64::MAX))
            .unwrap_or(0);
        let wall_epoch_secs = current_epoch_secs();
        self.reserve_at(direction, bytes, monotonic_ms, wall_epoch_secs)
    }

    /// Consumes `bytes` using the wall clock, sleeping for the required throttle delay or
    /// returning `Err(GDriveError::TransferPaused)` when paused.
    pub fn consume(
        &self,
        direction: TransferDirection,
        bytes: u64,
    ) -> Result<Duration, GDriveError> {
        match self.reserve(direction, bytes) {
            ThrottleDecision::Allowed { wait, .. } => {
                if !wait.is_zero() {
                    std::thread::sleep(wait);
                }
                Ok(wait)
            }
            ThrottleDecision::Paused {
                reason,
                resume_at_epoch_secs,
            } => Err(GDriveError::TransferPaused(format!(
                "{} transfers paused (reason={reason:?}, resume_at={resume_at_epoch_secs:?})",
                direction.as_str()
            ))),
        }
    }

    /// Captures a deterministic status snapshot as of `wall_epoch_secs`.
    pub fn status_at(&self, wall_epoch_secs: u64) -> ThrottleStatusSnapshot {
        let Ok(mut st) = self.inner.lock() else {
            return ThrottleStatusSnapshot {
                paused: false,
                upload_paused: false,
                download_paused: false,
                pause_reason: None,
                resume_at_epoch_secs: None,
                active_window: None,
                effective_upload_bps: None,
                effective_download_bps: None,
                weekday: Weekday::Thu,
                local_hhmm: "00:00".to_string(),
                total_bytes_uploaded: 0,
                total_bytes_downloaded: 0,
                total_upload_wait_ms: 0,
                total_download_wait_ms: 0,
                paused_rejections_total: 0,
                window_count: 0,
            };
        };

        st.pause.auto_resume_if_due(wall_epoch_secs);
        let limits = st.schedule.effective_limits_at(wall_epoch_secs);
        let up_paused = st
            .pause
            .is_direction_paused_at(TransferDirection::Upload, wall_epoch_secs);
        let dn_paused = st
            .pause
            .is_direction_paused_at(TransferDirection::Download, wall_epoch_secs);
        ThrottleStatusSnapshot {
            paused: up_paused && dn_paused,
            upload_paused: up_paused,
            download_paused: dn_paused,
            pause_reason: if up_paused || dn_paused {
                st.pause.reason.clone()
            } else {
                None
            },
            resume_at_epoch_secs: if up_paused || dn_paused {
                st.pause.resume_at_epoch_secs
            } else {
                None
            },
            active_window: limits.active_window,
            effective_upload_bps: limits.upload_bps,
            effective_download_bps: limits.download_bps,
            weekday: limits.weekday,
            local_hhmm: format_hhmm(limits.minute_of_day),
            total_bytes_uploaded: st.upload.total_bytes,
            total_bytes_downloaded: st.download.total_bytes,
            total_upload_wait_ms: st.upload.total_wait_ms,
            total_download_wait_ms: st.download.total_wait_ms,
            paused_rejections_total: st.paused_rejections_total,
            window_count: st.schedule.windows.len(),
        }
    }
}

fn current_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
