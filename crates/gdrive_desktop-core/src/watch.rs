use crate::error::GDriveError;
use crate::live_sync::{DiskSyncClient, LOCAL_COPIES_DIR_NAME, TRASH_DIR_NAME};
use crate::security::{is_internal_or_transient_entry, is_transient_editor_filename};
use notify::event::{ModifyKind, RenameMode};
use notify::{
    Config as NotifyConfig, Event, EventKind, PollWatcher, RecommendedWatcher, RecursiveMode,
    Watcher,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

/// Normalized filesystem event fed into [`EventCoalescer`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FsEventKind {
    Create,
    Modify,
    Remove,
    Rename { from: String, to: String },
}

/// Timestamped relative-path filesystem event.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FsEvent {
    pub timestamp_ms: u64,
    pub rel_path: String,
    pub kind: FsEventKind,
}

/// Coalesced deterministic filesystem operation ready to trigger a sync cycle.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CoalescedOp {
    Upsert,
    Remove,
}

/// Configuration for [`EventCoalescer`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CoalescerConfig {
    /// Quiet period after the last event before flushing a burst.
    pub debounce_ms: u64,
    /// Maximum wait from the first event in a burst before forcing a flush (anti-starvation).
    pub max_batch_wait_ms: u64,
    /// Optional SQLite database filename to ignore alongside `-wal` and `-shm` files.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub db_file_name: Option<String>,
}

impl Default for CoalescerConfig {
    fn default() -> Self {
        Self {
            debounce_ms: 250,
            max_batch_wait_ms: 2_000,
            db_file_name: None,
        }
    }
}

/// Deterministic coalesced batch emitted by [`EventCoalescer`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct CoalescedBatch {
    pub ops: BTreeMap<String, CoalescedOp>,
    pub raw_events_received: usize,
    pub transient_ignored: usize,
    pub ephemeral_cancelled: usize,
}

#[derive(Debug, Clone, Copy)]
struct PendingPathState {
    op: CoalescedOp,
    created_in_batch: bool,
}

/// Pure, deterministic burst debouncer & atomic editor-save coalescer.
///
/// Guarantees:
/// - Transient editor swap/lock/tmp files (`.swp`, `~`, `.tmp`, `___jb_tmp___`, `.#lock`,
///   `~$doc.docx`, `.goutputstream-*`, `4913`) are ignored until renamed into place.
/// - Atomic editor saves (`Create(foo.txt.tmp)` -> `Modify(foo.txt.tmp)` ->
///   `Rename(foo.txt.tmp -> foo.txt)`) coalesce into a single `Upsert("foo.txt")`.
/// - Ephemeral files created and deleted within the same debounce window cancel out cleanly.
/// - Outputs are stored in a `BTreeMap` for 100% deterministic ordering.
#[derive(Debug, Clone)]
pub struct EventCoalescer {
    config: CoalescerConfig,
    pending: BTreeMap<String, PendingPathState>,
    first_event_ms: Option<u64>,
    last_event_ms: Option<u64>,
    raw_events_received: usize,
    transient_ignored: usize,
    ephemeral_cancelled: usize,
}

impl EventCoalescer {
    pub fn new(config: CoalescerConfig) -> Self {
        Self {
            config,
            pending: BTreeMap::new(),
            first_event_ms: None,
            last_event_ms: None,
            raw_events_received: 0,
            transient_ignored: 0,
            ephemeral_cancelled: 0,
        }
    }

    /// Returns `true` if there are coalesced non-transient events awaiting flush.
    pub fn has_pending(&self) -> bool {
        !self.pending.is_empty()
    }

    /// Returns total raw events pushed since the last flush.
    pub fn pending_raw_count(&self) -> usize {
        self.raw_events_received
    }

    /// Ingests a single filesystem event into the coalescer window.
    pub fn push(&mut self, event: FsEvent) {
        self.raw_events_received += 1;

        match event.kind {
            FsEventKind::Rename { from, to } => {
                let from_ignored = self.is_ignored_rel_path(&from);
                let to_ignored = self.is_ignored_rel_path(&to);

                if from_ignored && to_ignored {
                    self.transient_ignored += 1;
                    return;
                }

                if from_ignored && !to_ignored {
                    // Classic atomic editor save: temp file renamed into final target!
                    self.record_upsert(&to, false, event.timestamp_ms);
                    return;
                }

                if !from_ignored && to_ignored {
                    // Original moved to backup/temp (e.g. JetBrains `___jb_old___` or `file~`).
                    self.record_remove(&from, event.timestamp_ms);
                    return;
                }

                // Real file renamed to another real file.
                self.record_remove(&from, event.timestamp_ms);
                self.record_upsert(&to, false, event.timestamp_ms);
            }
            FsEventKind::Create => {
                if self.is_ignored_rel_path(&event.rel_path) {
                    self.transient_ignored += 1;
                    return;
                }
                self.record_upsert(&event.rel_path, true, event.timestamp_ms);
            }
            FsEventKind::Modify => {
                if self.is_ignored_rel_path(&event.rel_path) {
                    self.transient_ignored += 1;
                    return;
                }
                self.record_upsert(&event.rel_path, false, event.timestamp_ms);
            }
            FsEventKind::Remove => {
                if self.is_ignored_rel_path(&event.rel_path) {
                    self.transient_ignored += 1;
                    return;
                }
                self.record_remove(&event.rel_path, event.timestamp_ms);
            }
        }
    }

    /// Returns `true` when the debounce quiet window OR max batch wait has elapsed.
    pub fn is_ready(&self, now_ms: u64) -> bool {
        if self.pending.is_empty() {
            return false;
        }
        let debounce_elapsed = self
            .last_event_ms
            .is_some_and(|last| now_ms >= last.saturating_add(self.config.debounce_ms));
        let max_wait_elapsed = self
            .first_event_ms
            .is_some_and(|first| now_ms >= first.saturating_add(self.config.max_batch_wait_ms));
        debounce_elapsed || max_wait_elapsed
    }

    /// Flushes and returns the coalesced batch if the debounce window is ready at `now_ms`.
    pub fn flush_if_ready(&mut self, now_ms: u64) -> Option<CoalescedBatch> {
        if !self.is_ready(now_ms) {
            return None;
        }
        self.force_flush()
    }

    /// Immediately flushes any pending coalesced operations and resets batch counters.
    pub fn force_flush(&mut self) -> Option<CoalescedBatch> {
        if self.pending.is_empty() {
            self.first_event_ms = None;
            self.last_event_ms = None;
            return None;
        }
        let ops: BTreeMap<String, CoalescedOp> = std::mem::take(&mut self.pending)
            .into_iter()
            .map(|(path, st)| (path, st.op))
            .collect();
        let batch = CoalescedBatch {
            ops,
            raw_events_received: self.raw_events_received,
            transient_ignored: self.transient_ignored,
            ephemeral_cancelled: self.ephemeral_cancelled,
        };
        self.first_event_ms = None;
        self.last_event_ms = None;
        self.raw_events_received = 0;
        self.transient_ignored = 0;
        self.ephemeral_cancelled = 0;
        Some(batch)
    }

    /// Replays an entire ordered slice of [`FsEvent`]s deterministically, returning all
    /// emitted batches as timestamps advance (plus a final flush at end-of-stream).
    pub fn replay_events(config: CoalescerConfig, events: &[FsEvent]) -> Vec<CoalescedBatch> {
        let mut coalescer = Self::new(config);
        let mut out = Vec::new();
        for ev in events {
            if let Some(batch) = coalescer.flush_if_ready(ev.timestamp_ms) {
                out.push(batch);
            }
            coalescer.push(ev.clone());
        }
        if let Some(last) = coalescer.force_flush() {
            out.push(last);
        }
        out
    }

    fn is_ignored_rel_path(&self, rel_path: &str) -> bool {
        if rel_path.trim().is_empty() {
            return true;
        }
        let ignore_dirs = [TRASH_DIR_NAME, LOCAL_COPIES_DIR_NAME];
        for segment in rel_path.split('/') {
            if is_internal_or_transient_entry(
                segment,
                self.config.db_file_name.as_deref(),
                &ignore_dirs,
            ) {
                return true;
            }
        }
        let file_name = rel_path.rsplit('/').next().unwrap_or(rel_path);
        is_transient_editor_filename(file_name)
    }

    fn touch_window(&mut self, ts_ms: u64) {
        if self.first_event_ms.is_none() {
            self.first_event_ms = Some(ts_ms);
        }
        self.last_event_ms = Some(match self.last_event_ms {
            Some(prev) => prev.max(ts_ms),
            None => ts_ms,
        });
    }

    fn record_upsert(&mut self, rel_path: &str, is_create: bool, ts_ms: u64) {
        self.touch_window(ts_ms);
        match self.pending.get_mut(rel_path) {
            Some(existing) => {
                // If previously removed in this same burst (e.g. editor atomic replace
                // delete+create), treat the net result as Upsert (not created_in_batch).
                if existing.op == CoalescedOp::Remove {
                    existing.op = CoalescedOp::Upsert;
                    existing.created_in_batch = false;
                } else {
                    existing.op = CoalescedOp::Upsert;
                }
            }
            None => {
                self.pending.insert(
                    rel_path.to_string(),
                    PendingPathState {
                        op: CoalescedOp::Upsert,
                        created_in_batch: is_create,
                    },
                );
            }
        }
    }

    fn record_remove(&mut self, rel_path: &str, ts_ms: u64) {
        if let Some(existing) = self.pending.get(rel_path) {
            if existing.created_in_batch {
                // Created and removed within the same debounce window -> cancel out cleanly!
                self.pending.remove(rel_path);
                self.ephemeral_cancelled += 1;
                if self.pending.is_empty() {
                    self.first_event_ms = None;
                    self.last_event_ms = None;
                }
                return;
            }
        }
        self.touch_window(ts_ms);
        self.pending.insert(
            rel_path.to_string(),
            PendingPathState {
                op: CoalescedOp::Remove,
                created_in_batch: false,
            },
        );
    }
}

/// Configuration for [`WatchDaemon`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WatchConfig {
    /// Burst debounce delay in milliseconds before flushing local filesystem changes.
    pub debounce_ms: u64,
    /// Maximum wait in milliseconds before flushing continuous local write bursts.
    pub max_batch_wait_ms: u64,
    /// Interval in milliseconds between incremental remote Drive `changes.list` polls.
    pub remote_poll_interval_ms: u64,
    /// Polling interval in milliseconds when using the deterministic `PollWatcher` fallback.
    pub poll_fallback_interval_ms: u64,
    /// Force deterministic `PollWatcher` fallback instead of OS native watcher.
    pub use_poll_fallback: bool,
    /// Run an initial sync cycle immediately on daemon startup.
    pub sync_on_start: bool,
    /// Flush any pending local coalesced changes once before shutting down cleanly.
    pub flush_on_shutdown: bool,
    /// Optional hard cap on total sync cycles (useful for deterministic testing & CLI `--max-cycles`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_sync_cycles: Option<usize>,
    /// Optional hard cap on daemon runtime in milliseconds (`--max-duration-ms`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_duration_ms: Option<u64>,
}

impl Default for WatchConfig {
    fn default() -> Self {
        Self {
            debounce_ms: 200,
            max_batch_wait_ms: 1_500,
            remote_poll_interval_ms: 5_000,
            poll_fallback_interval_ms: 150,
            use_poll_fallback: false,
            sync_on_start: true,
            flush_on_shutdown: true,
            max_sync_cycles: None,
            max_duration_ms: None,
        }
    }
}

/// Summary report returned after [`WatchDaemon`] exits cleanly.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WatchDaemonReport {
    pub watcher_backend: String,
    pub shutdown_reason: String,
    pub sync_cycles: usize,
    pub local_batches_processed: usize,
    pub remote_polls_processed: usize,
    pub raw_fs_events: usize,
    pub transient_events_ignored: usize,
    pub total_uploads: usize,
    pub total_downloads: usize,
    pub total_conflicts_preserved: usize,
    pub total_readonly_violations: usize,
    pub total_resyncs_recovered: usize,
}

#[allow(dead_code)]
enum ActiveWatcher {
    Native(RecommendedWatcher),
    Poll(PollWatcher),
}

impl ActiveWatcher {
    fn backend_name(&self) -> &'static str {
        match self {
            Self::Native(_) => "os_native",
            Self::Poll(_) => "poll_fallback",
        }
    }
}

/// Continuous filesystem watch daemon driving a live [`DiskSyncClient`].
pub struct WatchDaemon {
    client: DiskSyncClient,
    config: WatchConfig,
}

impl WatchDaemon {
    pub fn new(client: DiskSyncClient, config: WatchConfig) -> Self {
        Self { client, config }
    }

    /// Consumes the daemon, returning the underlying [`DiskSyncClient`].
    pub fn into_client(self) -> DiskSyncClient {
        self.client
    }

    /// Runs the continuous watch + remote poll loop until `stop_flag` is signaled,
    /// `max_sync_cycles` is reached, or `max_duration_ms` elapses.
    pub fn run_until(
        &mut self,
        stop_flag: Arc<AtomicBool>,
    ) -> Result<WatchDaemonReport, GDriveError> {
        let root = self.client.local_root().to_path_buf();
        let canonical_root = std::fs::canonicalize(&root).unwrap_or_else(|_| root.clone());
        let (tx, rx) = mpsc::channel::<notify::Result<Event>>();

        let watcher = start_watcher(&root, &self.config, tx)?;
        let watcher_backend = watcher.backend_name().to_string();

        let mut report = WatchDaemonReport {
            watcher_backend,
            shutdown_reason: "running".to_string(),
            sync_cycles: 0,
            local_batches_processed: 0,
            remote_polls_processed: 0,
            raw_fs_events: 0,
            transient_events_ignored: 0,
            total_uploads: 0,
            total_downloads: 0,
            total_conflicts_preserved: 0,
            total_readonly_violations: 0,
            total_resyncs_recovered: 0,
        };

        let mut coalescer = EventCoalescer::new(CoalescerConfig {
            debounce_ms: self.config.debounce_ms,
            max_batch_wait_ms: self.config.max_batch_wait_ms,
            db_file_name: self.client.db_file_name().map(str::to_string),
        });

        let started_at = Instant::now();
        let mut last_remote_poll = Instant::now();
        let mut pending_rename_from: Option<String> = None;

        // 1. Optional initial sync on startup.
        if self.config.sync_on_start {
            self.execute_sync_cycle(&mut report)?;
            drain_self_echo_events(&rx);
            last_remote_poll = Instant::now();
        }

        // 2. Main continuous event + poll loop.
        loop {
            if let Some(max_cycles) = self.config.max_sync_cycles {
                if report.sync_cycles >= max_cycles {
                    report.shutdown_reason = "max_sync_cycles_reached".to_string();
                    break;
                }
            }
            if let Some(max_ms) = self.config.max_duration_ms {
                if elapsed_ms(started_at) >= max_ms {
                    report.shutdown_reason = "max_duration_elapsed".to_string();
                    break;
                }
            }
            if stop_flag.load(Ordering::SeqCst) {
                report.shutdown_reason = "graceful_signal".to_string();
                break;
            }

            // Wait briefly for OS/poll filesystem events without spinning CPU.
            match rx.recv_timeout(Duration::from_millis(25)) {
                Ok(Ok(ev)) => {
                    let ts = elapsed_ms(started_at);
                    ingest_notify_event(
                        &root,
                        &canonical_root,
                        ev,
                        ts,
                        &mut pending_rename_from,
                        &mut coalescer,
                        &mut report,
                    );
                    // Drain any immediately available burst events in the same tick.
                    while let Ok(Ok(more)) = rx.try_recv() {
                        let ts_more = elapsed_ms(started_at);
                        ingest_notify_event(
                            &root,
                            &canonical_root,
                            more,
                            ts_more,
                            &mut pending_rename_from,
                            &mut coalescer,
                            &mut report,
                        );
                    }
                }
                Ok(Err(_)) => {
                    // Non-fatal notify backend glitch; remote poll + next event keeps state consistent.
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    report.shutdown_reason = "watcher_channel_closed".to_string();
                    break;
                }
            }

            let now_ms = elapsed_ms(started_at);

            // Flush debounced local batch when quiet window or max_batch_wait elapses.
            if let Some(batch) = coalescer.flush_if_ready(now_ms) {
                report.transient_events_ignored += batch.transient_ignored;
                if !batch.ops.is_empty() {
                    report.local_batches_processed += 1;
                    self.execute_sync_cycle(&mut report)?;
                    drain_self_echo_events(&rx);
                    last_remote_poll = Instant::now();
                    continue;
                }
            }

            // Periodic remote Drive v3 incremental changes.list poll.
            if elapsed_ms(last_remote_poll) >= self.config.remote_poll_interval_ms {
                report.remote_polls_processed += 1;
                self.execute_sync_cycle(&mut report)?;
                drain_self_echo_events(&rx);
                last_remote_poll = Instant::now();
            }
        }

        // 3. Graceful shutdown: flush any pending local coalesced edits before closing SQLite WAL.
        if self.config.flush_on_shutdown {
            // Drain any trailing events already queued in channel before final flush.
            while let Ok(Ok(more)) = rx.try_recv() {
                let ts_more = elapsed_ms(started_at);
                ingest_notify_event(
                    &root,
                    &canonical_root,
                    more,
                    ts_more,
                    &mut pending_rename_from,
                    &mut coalescer,
                    &mut report,
                );
            }
            if let Some(batch) = coalescer.force_flush() {
                report.transient_events_ignored += batch.transient_ignored;
                if !batch.ops.is_empty() {
                    report.local_batches_processed += 1;
                    self.execute_sync_cycle(&mut report)?;
                }
            }
        }

        drop(watcher);
        Ok(report)
    }

    fn execute_sync_cycle(&mut self, report: &mut WatchDaemonReport) -> Result<(), GDriveError> {
        let sync_rep = self.client.sync_once()?;
        report.sync_cycles += 1;
        report.total_uploads += sync_rep.uploads;
        report.total_downloads += sync_rep.downloads;
        report.total_conflicts_preserved += sync_rep.conflicts_preserved;
        report.total_readonly_violations += sync_rep.readonly_violations;
        if sync_rep.full_resync_triggered {
            report.total_resyncs_recovered += 1;
        }
        Ok(())
    }
}

fn start_watcher(
    root: &Path,
    config: &WatchConfig,
    tx: mpsc::Sender<notify::Result<Event>>,
) -> Result<ActiveWatcher, GDriveError> {
    if !config.use_poll_fallback {
        let tx_native = tx.clone();
        if let Ok(mut native) = RecommendedWatcher::new(
            move |res| {
                let _ = tx_native.send(res);
            },
            NotifyConfig::default(),
        ) {
            if native.watch(root, RecursiveMode::Recursive).is_ok() {
                return Ok(ActiveWatcher::Native(native));
            }
        }
    }

    let poll_cfg = NotifyConfig::default().with_poll_interval(Duration::from_millis(
        config.poll_fallback_interval_ms.max(25),
    ));
    let mut poll = PollWatcher::new(
        move |res| {
            let _ = tx.send(res);
        },
        poll_cfg,
    )
    .map_err(|e| GDriveError::Watch(e.to_string()))?;
    poll.watch(root, RecursiveMode::Recursive)
        .map_err(|e| GDriveError::Watch(e.to_string()))?;
    Ok(ActiveWatcher::Poll(poll))
}

fn ingest_notify_event(
    root: &Path,
    canonical_root: &Path,
    event: Event,
    ts_ms: u64,
    pending_rename_from: &mut Option<String>,
    coalescer: &mut EventCoalescer,
    report: &mut WatchDaemonReport,
) {
    let rel_paths: Vec<String> = event
        .paths
        .iter()
        .filter_map(|p| path_to_rel_posix(p, root, canonical_root))
        .collect();

    if rel_paths.is_empty() {
        return;
    }

    match event.kind {
        EventKind::Modify(ModifyKind::Name(RenameMode::Both)) if rel_paths.len() >= 2 => {
            if let (Some(from), Some(to)) = (rel_paths.first(), rel_paths.get(1)) {
                report.raw_fs_events += 1;
                coalescer.push(FsEvent {
                    timestamp_ms: ts_ms,
                    rel_path: to.clone(),
                    kind: FsEventKind::Rename {
                        from: from.clone(),
                        to: to.clone(),
                    },
                });
            }
            *pending_rename_from = None;
        }
        EventKind::Modify(ModifyKind::Name(RenameMode::From)) => {
            if let Some(from) = rel_paths.first() {
                *pending_rename_from = Some(from.clone());
            }
        }
        EventKind::Modify(ModifyKind::Name(RenameMode::To)) => {
            if let Some(to) = rel_paths.first() {
                report.raw_fs_events += 1;
                if let Some(from) = pending_rename_from.take() {
                    coalescer.push(FsEvent {
                        timestamp_ms: ts_ms,
                        rel_path: to.clone(),
                        kind: FsEventKind::Rename {
                            from,
                            to: to.clone(),
                        },
                    });
                } else {
                    coalescer.push(FsEvent {
                        timestamp_ms: ts_ms,
                        rel_path: to.clone(),
                        kind: FsEventKind::Create,
                    });
                }
            }
        }
        EventKind::Create(_) => {
            flush_dangling_rename(pending_rename_from, ts_ms, coalescer, report);
            for rel in rel_paths {
                report.raw_fs_events += 1;
                coalescer.push(FsEvent {
                    timestamp_ms: ts_ms,
                    rel_path: rel,
                    kind: FsEventKind::Create,
                });
            }
        }
        EventKind::Modify(_) => {
            flush_dangling_rename(pending_rename_from, ts_ms, coalescer, report);
            for rel in rel_paths {
                report.raw_fs_events += 1;
                coalescer.push(FsEvent {
                    timestamp_ms: ts_ms,
                    rel_path: rel,
                    kind: FsEventKind::Modify,
                });
            }
        }
        EventKind::Remove(_) => {
            flush_dangling_rename(pending_rename_from, ts_ms, coalescer, report);
            for rel in rel_paths {
                report.raw_fs_events += 1;
                coalescer.push(FsEvent {
                    timestamp_ms: ts_ms,
                    rel_path: rel,
                    kind: FsEventKind::Remove,
                });
            }
        }
        _ => {}
    }
}

fn flush_dangling_rename(
    pending_rename_from: &mut Option<String>,
    ts_ms: u64,
    coalescer: &mut EventCoalescer,
    report: &mut WatchDaemonReport,
) {
    if let Some(from) = pending_rename_from.take() {
        report.raw_fs_events += 1;
        coalescer.push(FsEvent {
            timestamp_ms: ts_ms,
            rel_path: from,
            kind: FsEventKind::Remove,
        });
    }
}

fn drain_self_echo_events(rx: &mpsc::Receiver<notify::Result<Event>>) {
    // Brief settle so in-flight OS notifications from our own atomic renames land before draining.
    std::thread::sleep(Duration::from_millis(15));
    while rx.try_recv().is_ok() {}
}

fn path_to_rel_posix(path: &Path, root: &Path, canonical_root: &Path) -> Option<String> {
    let rel = path
        .strip_prefix(root)
        .or_else(|_| path.strip_prefix(canonical_root))
        .ok()?;
    let posix = rel
        .components()
        .map(|c| c.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/");
    if posix.is_empty() {
        None
    } else {
        Some(posix)
    }
}

fn elapsed_ms(since: Instant) -> u64 {
    u64::try_from(since.elapsed().as_millis()).unwrap_or(u64::MAX)
}
