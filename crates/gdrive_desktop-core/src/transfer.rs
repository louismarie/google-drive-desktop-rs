use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Thread-safe token-bucket bandwidth rate limiter (bytes/sec) with zero `unsafe` and zero panics.
#[derive(Debug, Clone)]
pub struct TokenBucket {
    state: Arc<Mutex<BucketInner>>,
}

#[derive(Debug)]
struct BucketInner {
    max_bytes_per_sec: Option<u64>,
    burst_bytes: f64,
    available_tokens: f64,
    last_refill: Instant,
    total_bytes_consumed: u64,
    total_wait_ms: u64,
}

impl TokenBucket {
    /// Creates an unlimited token bucket (zero throttling overhead).
    pub fn unlimited() -> Self {
        Self::new(None)
    }

    /// Creates a token bucket capped at `max_bytes_per_sec` (if `Some(bps)` with `bps > 0`).
    pub fn new(max_bytes_per_sec: Option<u64>) -> Self {
        let rate = max_bytes_per_sec.filter(|&bps| bps > 0);
        let burst = rate.map(|bps| bps.max(16 * 1024) as f64).unwrap_or(0.0);
        Self {
            state: Arc::new(Mutex::new(BucketInner {
                max_bytes_per_sec: rate,
                burst_bytes: burst,
                available_tokens: burst,
                last_refill: Instant::now(),
                total_bytes_consumed: 0,
                total_wait_ms: 0,
            })),
        }
    }

    /// Creates a token bucket with explicit burst capacity (useful for deterministic unit tests).
    pub fn with_burst(max_bytes_per_sec: u64, burst_bytes: u64) -> Self {
        let rate = if max_bytes_per_sec > 0 {
            Some(max_bytes_per_sec)
        } else {
            None
        };
        let burst = burst_bytes.max(1) as f64;
        Self {
            state: Arc::new(Mutex::new(BucketInner {
                max_bytes_per_sec: rate,
                burst_bytes: burst,
                available_tokens: burst,
                last_refill: Instant::now(),
                total_bytes_consumed: 0,
                total_wait_ms: 0,
            })),
        }
    }

    /// Returns the configured bandwidth cap in bytes/sec, if enabled.
    pub fn limit_bps(&self) -> Option<u64> {
        self.state.lock().ok().and_then(|s| s.max_bytes_per_sec)
    }

    /// Computes how long to wait to consume `bytes`, deducting them from the bucket.
    /// Does NOT sleep; callers may sleep or inspect the delay directly.
    pub fn reserve(&self, bytes: u64) -> Duration {
        let Ok(mut st) = self.state.lock() else {
            return Duration::ZERO;
        };
        st.total_bytes_consumed = st.total_bytes_consumed.saturating_add(bytes);
        let Some(bps) = st.max_bytes_per_sec else {
            return Duration::ZERO;
        };
        if bytes == 0 || bps == 0 {
            return Duration::ZERO;
        }

        let now = Instant::now();
        let elapsed = now.saturating_duration_since(st.last_refill).as_secs_f64();
        st.last_refill = now;
        st.available_tokens = (st.available_tokens + elapsed * (bps as f64)).min(st.burst_bytes);

        let need = bytes as f64;
        if st.available_tokens >= need {
            st.available_tokens -= need;
            Duration::ZERO
        } else {
            let deficit = need - st.available_tokens;
            st.available_tokens = 0.0;
            let wait_secs = deficit / (bps as f64);
            let wait = Duration::from_secs_f64(wait_secs.max(0.0));
            st.total_wait_ms = st
                .total_wait_ms
                .saturating_add(u64::try_from(wait.as_millis()).unwrap_or(u64::MAX));
            wait
        }
    }

    /// Consumes `bytes` and sleeps if needed to respect the configured bandwidth budget.
    pub fn consume(&self, bytes: u64) -> Duration {
        let wait = self.reserve(bytes);
        if !wait.is_zero() {
            std::thread::sleep(wait);
        }
        wait
    }

    /// Total bytes accounted through this bucket.
    pub fn total_bytes_consumed(&self) -> u64 {
        self.state
            .lock()
            .map(|s| s.total_bytes_consumed)
            .unwrap_or(0)
    }

    /// Total throttling wait duration in milliseconds computed by this bucket.
    pub fn total_wait_ms(&self) -> u64 {
        self.state.lock().map(|s| s.total_wait_ms).unwrap_or(0)
    }
}

/// Computes bounded exponential backoff with deterministic jitter (zero external RNG).
///
/// - When `retry_after_secs` is present, honors `Retry-After` capped by `max_ms`.
/// - Otherwise computes `base = min(initial_ms * 2^attempt, max_ms)` and applies deterministic
///   full-band jitter in `[base / 2, base]` (always `>= 1 ms` when `base > 0`) derived via a
///   SplitMix64 mixing function over `(jitter_seed, attempt)`.
pub fn compute_backoff_duration_with_jitter(
    attempt: usize,
    initial_ms: u64,
    max_ms: u64,
    retry_after_secs: Option<u64>,
    jitter_seed: u64,
) -> Duration {
    let cap = max_ms.max(initial_ms).max(1);
    if let Some(secs) = retry_after_secs {
        let retry_ms = secs.saturating_mul(1000).min(cap);
        return Duration::from_millis(retry_ms);
    }
    let shift = u32::try_from(attempt).unwrap_or(20).min(20);
    let factor = 1u64.checked_shl(shift).unwrap_or(u64::MAX);
    let base = initial_ms.saturating_mul(factor).min(cap);
    if base <= 1 {
        return Duration::from_millis(base);
    }
    let half = base / 2;
    let span = base.saturating_sub(half).saturating_add(1);
    let mixed =
        splitmix64(jitter_seed.wrapping_add((attempt as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15)));
    let jittered = half.saturating_add(mixed % span).min(cap);
    Duration::from_millis(jittered)
}

fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = x;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// Bounded concurrent transfer worker pool that guarantees at most `max_concurrency` tasks
/// execute simultaneously and collects outputs in deterministic key order (`BTreeMap`).
#[derive(Debug, Clone)]
pub struct BoundedTransferPool {
    max_concurrency: usize,
}

/// Execution telemetry returned by [`BoundedTransferPool::execute_keyed`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoolExecutionReport<T> {
    pub results: BTreeMap<String, T>,
    pub peak_concurrency: usize,
    pub total_tasks: usize,
}

impl BoundedTransferPool {
    /// Creates a bounded transfer pool allowing at most `max_concurrency.max(1)` active workers.
    pub fn new(max_concurrency: usize) -> Self {
        Self {
            max_concurrency: max_concurrency.max(1),
        }
    }

    /// Configured maximum worker concurrency.
    pub fn max_concurrency(&self) -> usize {
        self.max_concurrency
    }

    /// Executes keyed `tasks` across at most `max_concurrency` scoped worker threads and returns
    /// results deterministically ordered by key along with the observed peak concurrency.
    pub fn execute_keyed<K, T, F>(
        &self,
        tasks: Vec<(String, K)>,
        worker_fn: F,
    ) -> PoolExecutionReport<T>
    where
        K: Send,
        T: Send,
        F: Fn(&str, K) -> T + Sync,
    {
        let total_tasks = tasks.len();
        if total_tasks == 0 {
            return PoolExecutionReport {
                results: BTreeMap::new(),
                peak_concurrency: 0,
                total_tasks: 0,
            };
        }

        let worker_count = self.max_concurrency.min(total_tasks);
        let queue = Mutex::new(std::collections::VecDeque::from(tasks));
        let results: Mutex<BTreeMap<String, T>> = Mutex::new(BTreeMap::new());
        let active = std::sync::atomic::AtomicUsize::new(0);
        let peak = std::sync::atomic::AtomicUsize::new(0);

        std::thread::scope(|scope| {
            for _ in 0..worker_count {
                scope.spawn(|| loop {
                    let next_item = match queue.lock() {
                        Ok(mut q) => q.pop_front(),
                        Err(_) => None,
                    };
                    let Some((key, payload)) = next_item else {
                        break;
                    };
                    let cur = active.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
                    let mut prev_peak = peak.load(std::sync::atomic::Ordering::SeqCst);
                    while cur > prev_peak {
                        match peak.compare_exchange_weak(
                            prev_peak,
                            cur,
                            std::sync::atomic::Ordering::SeqCst,
                            std::sync::atomic::Ordering::SeqCst,
                        ) {
                            Ok(_) => break,
                            Err(actual) => prev_peak = actual,
                        }
                    }
                    let outcome = worker_fn(&key, payload);
                    active.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
                    if let Ok(mut map) = results.lock() {
                        map.insert(key, outcome);
                    }
                });
            }
        });

        let final_results = results.into_inner().unwrap_or_default();
        PoolExecutionReport {
            results: final_results,
            peak_concurrency: peak.load(std::sync::atomic::Ordering::SeqCst),
            total_tasks,
        }
    }
}
