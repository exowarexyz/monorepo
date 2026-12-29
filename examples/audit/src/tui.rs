//! Interactive TUI state machines and async event loop.
//!
//! Coordinates the non-blocking [crate::layer::AuditLayer] receiver, the
//! background [crate::store::StoreActor] channels, simulated agent event
//! emission, dedicated keyboard polling, and 20 FPS `ratatui` rendering.

use crate::{
    agent::AgentSimulator,
    event::{AuditDigest, AuditEvent, AuditLevel, SignedCheckpoint},
    layer::AuditLayer,
    store::{
        AuditError, CommitReceipt, StoreCommand, StoreMetadata, StoreUpdate, TamperAction,
        TamperKind, VerificationReport, VerifyAfter,
    },
    ui::Dashboard,
};
use commonware_macros::select;
use commonware_runtime::{Clock, Spawner};
use commonware_utils::channel::mpsc;
use crossterm::{
    event::{self, Event as CEvent, KeyCode, KeyEvent, KeyEventKind, KeyModifiers},
    execute,
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use ratatui::{backend::CrosstermBackend, Terminal};
use std::{
    collections::VecDeque,
    io::{self, stdout, Stdout},
    time::Duration,
};

/// Target frame interval (20 FPS) for smooth updates and responsive input.
const UI_TICK: Duration = Duration::from_millis(50);

/// Number of rolling 500ms throughput buckets rendered in the header sparkline.
const SPARKLINE_BUCKETS: usize = 36;

/// Maximum audit events retained in the TUI scrollback buffer.
const MAX_DISPLAY_ENTRIES: usize = 500;

/// Maximum checkpoints retained in the TUI root-chain history.
const MAX_CHECKPOINT_HISTORY: usize = 64;

/// Maximum batch size permitted by CLI configuration.
const MAX_BATCH_SIZE: usize = 1024;

/// Number of 20 FPS frames to highlight a manual verification check (~2s).
const VERIFY_PULSE_FRAMES: u8 = 40;

/// Number of 20 FPS frames to display a temporary user-action status banner (~3s).
const ACTION_BANNER_FRAMES: u8 = 60;

/// Maximum deferred user actions queued while a store command is in flight.
const MAX_PENDING_ACTIONS: usize = 16;

/// Fixed-capacity ring buffer with O(1) push and `const fn` length queries.
pub struct RingBuffer<T> {
    buf: Vec<T>,
    head: usize,
    capacity: usize,
}

impl<T> RingBuffer<T> {
    /// Allocate a ring buffer retaining at most `capacity` items.
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            buf: Vec::with_capacity(capacity),
            head: 0,
            capacity: capacity.max(1),
        }
    }

    /// Append `item`, overwriting the oldest entry when full. Returns `true` if evicted.
    pub fn push(&mut self, item: T) -> bool {
        if self.buf.len() < self.capacity {
            self.buf.push(item);
            false
        } else {
            self.buf[self.head] = item;
            self.head = (self.head + 1) % self.capacity;
            true
        }
    }

    /// Number of items currently stored.
    pub const fn len(&self) -> usize {
        self.buf.len()
    }

    /// True when no items are stored.
    pub const fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// Borrow the item at logical index `idx` (0 = oldest, `len - 1` = newest).
    pub fn get(&self, idx: usize) -> Option<&T> {
        if idx >= self.buf.len() {
            return None;
        }
        Some(&self.buf[(self.head + idx) % self.buf.len()])
    }

    /// Borrow the newest item, if any.
    pub fn back(&self) -> Option<&T> {
        self.buf.len().checked_sub(1).and_then(|idx| self.get(idx))
    }

    /// Iterate over retained items from newest to oldest.
    pub fn iter_rev(&self) -> impl Iterator<Item = &T> {
        let len = self.buf.len();
        (0..len).rev().filter_map(move |idx| self.get(idx))
    }

    /// Return up to `count` newest items in chronological order (oldest to newest).
    pub fn tail(&self, count: usize) -> Vec<&T> {
        let len = self.buf.len();
        let start = len.saturating_sub(count);
        (start..len).filter_map(|idx| self.get(idx)).collect()
    }

    /// Find the newest item matching `pred` and pass a mutable reference to `update`.
    pub fn update_newest_matching(
        &mut self,
        pred: impl Fn(&T) -> bool,
        update: impl FnOnce(&mut T),
    ) {
        let len = self.buf.len();
        for logical in (0..len).rev() {
            let physical = (self.head + logical) % len;
            if pred(&self.buf[physical]) {
                update(&mut self.buf[physical]);
                return;
            }
        }
    }
}

/// Configuration for the interactive TUI session.
#[derive(Clone, Debug)]
pub struct TuiConfig {
    /// Maximum events accumulated before triggering a QMDB + Exoware flush.
    pub batch_size: usize,
    /// Maximum delay before flushing a partial batch.
    pub flush_interval: Duration,
    /// Interval between simulated agent tracing events.
    pub emit_interval: Duration,
}

impl TuiConfig {
    /// Normalize CLI parameters into safe bounded values.
    pub fn clamped(batch_size: usize, flush_ms: u64, emit_ms: u64) -> Self {
        Self {
            batch_size: batch_size.clamp(1, MAX_BATCH_SIZE),
            flush_interval: Duration::from_millis(flush_ms.max(25)),
            emit_interval: Duration::from_millis(emit_ms.max(50)),
        }
    }
}

/// One row displayed in the audit feed.
#[derive(Clone, Debug)]
pub struct DisplayEntry {
    /// Captured structured tracing event.
    pub event: AuditEvent,
    /// Assigned QMDB operation location once committed.
    pub location: Option<u64>,
    /// Checkpoint height containing this entry once committed.
    pub batch_height: Option<u64>,
}

/// Encapsulated scrollback, selection, and tail-follow state machine for the audit feed.
pub struct FeedState {
    entries: RingBuffer<DisplayEntry>,
    selected: usize,
    auto_follow: bool,
}

impl Default for FeedState {
    fn default() -> Self {
        Self {
            entries: RingBuffer::with_capacity(MAX_DISPLAY_ENTRIES),
            selected: 0,
            auto_follow: true,
        }
    }
}

impl FeedState {
    /// Append a newly captured, not-yet-committed event to the feed.
    pub fn push_pending(&mut self, event: AuditEvent) {
        if self.entries.push(DisplayEntry {
            event,
            location: None,
            batch_height: None,
        }) {
            self.selected = self.selected.saturating_sub(1);
        }
        if self.auto_follow && !self.entries.is_empty() {
            self.selected = self.entries.len() - 1;
        }
    }

    /// Annotate feed rows with their committed QMDB locations and batch height.
    pub fn mark_committed(&mut self, receipt: &CommitReceipt) {
        let height = receipt.checkpoint.payload.batch_height;
        for (loc, ev) in &receipt.committed_events {
            let seq = ev.seq;
            self.entries.update_newest_matching(
                |item| item.event.seq == seq,
                |entry| {
                    entry.location = Some(*loc);
                    entry.batch_height = Some(height);
                },
            );
        }
    }

    /// Move selection relative to the current index and update tail-follow mode.
    pub fn move_selection(&mut self, delta: isize) {
        if self.entries.is_empty() {
            return;
        }
        let max_idx = self.entries.len() - 1;
        let next = if delta < 0 {
            self.selected.saturating_sub(delta.unsigned_abs())
        } else {
            (self.selected + delta as usize).min(max_idx)
        };
        self.selected = next;
        self.auto_follow = next == max_idx;
    }

    /// Jump to the newest event and re-enable live tail-follow.
    pub const fn jump_to_latest(&mut self) {
        if !self.entries.is_empty() {
            self.selected = self.entries.len() - 1;
            self.auto_follow = true;
        }
    }

    /// Total retained feed rows.
    pub const fn len(&self) -> usize {
        self.entries.len()
    }

    /// Borrow a single retained row by index.
    pub fn get(&self, index: usize) -> Option<&DisplayEntry> {
        self.entries.get(index)
    }

    /// Currently highlighted row index, if the feed is non-empty.
    pub fn selected_index(&self) -> Option<usize> {
        (!self.entries.is_empty()).then(|| self.selected.min(self.entries.len() - 1))
    }

    /// True when the feed automatically tracks newly arriving events.
    pub const fn is_following(&self) -> bool {
        self.auto_follow
    }

    /// Location of the selected committed entry, falling back to the newest committed entry.
    pub fn selected_committed_location(&self) -> Option<u64> {
        self.entries
            .get(self.selected)
            .and_then(|e| e.location)
            .or_else(|| self.entries.iter_rev().find_map(|e| e.location))
    }

    /// Select a committed target for storage tamper actions, preferring high-severity events
    /// when tail-following or honoring an explicit manual selection.
    fn pick_tamper_target(&mut self) -> Option<(u64, bool)> {
        if !self.auto_follow {
            if let Some(loc) = self.entries.get(self.selected).and_then(|e| e.location) {
                return Some((loc, false));
            }
        }
        let len = self.entries.len();
        let target = (0..len)
            .rev()
            .find_map(|idx| {
                let entry = self.entries.get(idx)?;
                let loc = entry.location?;
                matches!(entry.event.level, AuditLevel::Error | AuditLevel::Warn)
                    .then_some((idx, loc))
            })
            .or_else(|| {
                (0..len)
                    .rev()
                    .find_map(|idx| self.entries.get(idx)?.location.map(|loc| (idx, loc)))
            })?;
        let (idx, loc) = target;
        let moved = idx != self.selected || self.auto_follow;
        self.selected = idx;
        self.auto_follow = false;
        Some((loc, moved))
    }
}

/// Encapsulated rolling throughput, commit telemetry, and pulse animation state.
pub struct TelemetryState {
    throughput: [u64; SPARKLINE_BUCKETS],
    current_bucket_events: u64,
    committed_events: u64,
    dropped_events: u64,
    total_exoware_rows: u64,
    total_exoware_bytes: u64,
    last_commit_ms: f64,
    last_exoware_seq: u64,
    manual_checks: u64,
    commit_pulse_frames: u8,
    verify_pulse_frames: u8,
    tick: u64,
}

impl Default for TelemetryState {
    fn default() -> Self {
        Self {
            throughput: [0; SPARKLINE_BUCKETS],
            current_bucket_events: 0,
            committed_events: 0,
            dropped_events: 0,
            total_exoware_rows: 0,
            total_exoware_bytes: 0,
            last_commit_ms: 0.0,
            last_exoware_seq: 0,
            manual_checks: 0,
            commit_pulse_frames: 0,
            verify_pulse_frames: 0,
            tick: 0,
        }
    }
}

impl TelemetryState {
    /// Record one newly ingested event in the active 500ms throughput bucket.
    pub const fn record_event(&mut self) {
        self.current_bucket_events += 1;
    }

    /// Record statistics from a completed QMDB + Exoware commit batch.
    pub fn record_commit(&mut self, receipt: &CommitReceipt) {
        self.committed_events = receipt.checkpoint.payload.event_count;
        self.total_exoware_rows += receipt.exoware_rows as u64;
        self.total_exoware_bytes += receipt.exoware_bytes as u64;
        self.last_commit_ms = receipt.commit_latency.as_secs_f64() * 1000.0;
        self.last_exoware_seq = receipt.exoware_sequence;
        self.commit_pulse_frames = 12;
    }

    /// Record an explicit manual verification triggered by `[v]`.
    pub const fn record_manual_check(&mut self) {
        self.manual_checks += 1;
        self.verify_pulse_frames = VERIFY_PULSE_FRAMES;
    }

    /// Advance the 20 FPS UI clock and roll the throughput sparkline every 500ms.
    pub const fn advance_tick(&mut self, dropped_events: u64) {
        self.tick = self.tick.wrapping_add(1);
        self.dropped_events = dropped_events;
        self.commit_pulse_frames = self.commit_pulse_frames.saturating_sub(1);
        self.verify_pulse_frames = self.verify_pulse_frames.saturating_sub(1);
        if self.tick.is_multiple_of(10) {
            self.throughput.rotate_left(1);
            self.throughput[SPARKLINE_BUCKETS - 1] = self.current_bucket_events;
            self.current_bucket_events = 0;
        }
    }

    /// Cumulative committed events across all batches.
    pub const fn committed_events(&self) -> u64 {
        self.committed_events
    }

    /// Cumulative events dropped by the non-blocking tracing channel.
    pub const fn dropped_events(&self) -> u64 {
        self.dropped_events
    }

    /// Cumulative Exoware rows written across all batches.
    pub const fn total_exoware_rows(&self) -> u64 {
        self.total_exoware_rows
    }

    /// Cumulative Exoware payload bytes written across all batches.
    pub const fn total_exoware_bytes(&self) -> u64 {
        self.total_exoware_bytes
    }

    /// Most recent batch commit latency in milliseconds.
    pub const fn last_commit_ms(&self) -> f64 {
        self.last_commit_ms
    }

    /// Most recent Exoware ingest sequence number.
    pub const fn last_exoware_seq(&self) -> u64 {
        self.last_exoware_seq
    }

    /// Count of explicit user-triggered `[v]` verifications.
    pub const fn manual_checks(&self) -> u64 {
        self.manual_checks
    }

    /// Remaining commit-pulse animation frames.
    pub const fn commit_pulse_frames(&self) -> u8 {
        self.commit_pulse_frames
    }

    /// True while a manual verification highlight pulse is active.
    pub const fn is_verify_highlighted(&self) -> bool {
        self.verify_pulse_frames > 0
    }

    /// Monotonic 20 FPS tick counter.
    pub const fn tick(&self) -> u64 {
        self.tick
    }

    /// Contiguous slice of rolling throughput buckets for the header sparkline.
    pub const fn sparkline_data(&self) -> &[u64] {
        &self.throughput
    }
}

/// Timed footer message shown briefly after explicit user actions.
struct ActionBanner {
    text: String,
    remaining_frames: u8,
}

/// Encapsulated view model rendered by [Dashboard].
pub struct AppState {
    mode_label: String,
    endpoint_url: String,
    signer_fingerprint: AuditDigest,
    feed: FeedState,
    telemetry: TelemetryState,
    checkpoints: RingBuffer<SignedCheckpoint>,
    report: Option<VerificationReport>,
    tamper: TamperKind,
    paused: bool,
    status_note: String,
    alert_note: Option<String>,
    action_banner: Option<ActionBanner>,
}

impl AppState {
    /// Initialize a fresh TUI view model from [StoreMetadata].
    pub fn new(metadata: StoreMetadata) -> Self {
        Self {
            mode_label: metadata.mode_label,
            endpoint_url: metadata.endpoint_url,
            signer_fingerprint: metadata.signer_fingerprint,
            feed: FeedState::default(),
            telemetry: TelemetryState::default(),
            checkpoints: RingBuffer::with_capacity(MAX_CHECKPOINT_HISTORY),
            report: None,
            tamper: TamperKind::None,
            paused: false,
            status_note: "Streaming tracing events into QMDB + Exoware...".to_string(),
            alert_note: None,
            action_banner: None,
        }
    }

    /// Human-readable backend mode label.
    pub fn mode_label(&self) -> &str {
        &self.mode_label
    }

    /// Active Exoware Store URL.
    pub fn endpoint_url(&self) -> &str {
        &self.endpoint_url
    }

    /// BLAKE3 fingerprint of the ML-DSA-65 trust-anchor public key.
    pub const fn signer_fingerprint(&self) -> AuditDigest {
        self.signer_fingerprint
    }

    /// Scrollback and selection state for the audit feed.
    pub const fn feed(&self) -> &FeedState {
        &self.feed
    }

    /// Rolling throughput, verification count, and commit telemetry.
    pub const fn telemetry(&self) -> &TelemetryState {
        &self.telemetry
    }

    /// Recent pinned checkpoints for the root-chain ticker.
    pub const fn checkpoints(&self) -> &RingBuffer<SignedCheckpoint> {
        &self.checkpoints
    }

    /// Most recent cryptographic verification report.
    pub const fn report(&self) -> Option<&VerificationReport> {
        self.report.as_ref()
    }

    /// Currently active tamper scenario.
    pub const fn tamper(&self) -> &TamperKind {
        &self.tamper
    }

    /// True when simulated agent event emission is paused.
    pub const fn is_paused(&self) -> bool {
        self.paused
    }

    /// Footer status text, prioritizing timed user actions, then active alerts, then commit notes.
    pub fn footer_status(&self) -> &str {
        if let Some(banner) = &self.action_banner {
            return &banner.text;
        }
        self.alert_note.as_deref().unwrap_or(&self.status_note)
    }

    /// True when the latest cryptographic audit report detected tampering or an attack is active.
    pub fn is_tamper_detected(&self) -> bool {
        self.report.as_ref().is_some_and(|r| !r.is_verified()) || self.tamper.is_active()
    }

    /// Record a newly arrived tracing event in the feed and throughput tracker.
    pub fn record_pending(&mut self, event: AuditEvent) {
        self.feed.push_pending(event);
        self.telemetry.record_event();
    }

    /// Record a completed QMDB + Exoware commit batch.
    pub fn apply_commit(&mut self, receipt: &CommitReceipt) {
        self.feed.mark_committed(receipt);
        self.telemetry.record_commit(receipt);
        self.checkpoints.push(receipt.checkpoint.clone());
        self.status_note = format!(
            "Committed batch #{} ({} events, {} Exoware rows) in {:.1}ms",
            receipt.checkpoint.payload.batch_height,
            receipt.committed_events.len(),
            receipt.exoware_rows,
            self.telemetry.last_commit_ms(),
        );
    }

    /// Store a verification report and update banner/alert state accordingly.
    pub fn apply_report(&mut self, report: VerificationReport, manual: bool) {
        let latency_us = report.latency().as_micros();
        if report.is_verified() {
            if !self.tamper.is_active() {
                self.alert_note = None;
            }
        } else {
            self.alert_note = Some(format!(
                "ALERT: {} at loc={} ({latency_us}us)",
                report.headline(),
                report.target_location(),
            ));
        }
        if manual {
            self.telemetry.record_manual_check();
            let check_num = self.telemetry.manual_checks();
            let msg = if report.is_verified() {
                format!(
                    "Manual verify #{check_num}: loc={} VERIFIED against height #{} ({latency_us}us)",
                    report.target_location(),
                    report.batch_height(),
                )
            } else {
                format!(
                    "Manual verify #{check_num}: ALERT {} at loc={} ({latency_us}us)",
                    report.headline(),
                    report.target_location(),
                )
            };
            self.set_action_note(msg);
        }
        self.report = Some(report);
    }

    /// Update the synchronized tamper state.
    pub fn set_tamper(&mut self, tamper: TamperKind) {
        if !tamper.is_active() {
            self.alert_note = None;
        }
        self.tamper = tamper;
    }

    /// Show a timed user-visible action or error banner in the footer.
    pub fn set_action_note(&mut self, note: impl Into<String>) {
        self.action_banner = Some(ActionBanner {
            text: note.into(),
            remaining_frames: ACTION_BANNER_FRAMES,
        });
    }

    /// Toggle simulated agent event emission.
    fn toggle_pause(&mut self) {
        self.paused = !self.paused;
        self.set_action_note(if self.paused {
            "Agent event stream paused (press [p] to resume)"
        } else {
            "Agent event stream resumed"
        });
    }

    /// Advance frame tick and expire finished action banners back to live status.
    fn advance_tick(&mut self, dropped_events: u64) {
        self.telemetry.advance_tick(dropped_events);
        if let Some(banner) = &mut self.action_banner {
            banner.remaining_frames = banner.remaining_frames.saturating_sub(1);
            if banner.remaining_frames == 0 {
                self.action_banner = None;
            }
        }
    }
}

/// RAII guard that restores terminal raw mode and alternate screen even on partial setup failure.
struct TerminalGuard {
    terminal: Option<Terminal<CrosstermBackend<Stdout>>>,
    raw_mode: bool,
    alt_screen: bool,
}

impl TerminalGuard {
    /// Enter raw mode and switch stdout to the alternate screen buffer.
    fn enter() -> io::Result<Self> {
        let mut guard = Self {
            terminal: None,
            raw_mode: false,
            alt_screen: false,
        };
        enable_raw_mode()?;
        guard.raw_mode = true;

        let mut out = stdout();
        execute!(out, EnterAlternateScreen)?;
        guard.alt_screen = true;

        let backend = CrosstermBackend::new(out);
        guard.terminal = Some(Terminal::new(backend)?);
        Ok(guard)
    }

    /// Borrow the initialized ratatui terminal.
    const fn terminal_mut(&mut self) -> &mut Terminal<CrosstermBackend<Stdout>> {
        self.terminal
            .as_mut()
            .expect("terminal initialized during TerminalGuard::enter")
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        if let Some(terminal) = &mut self.terminal {
            if self.alt_screen {
                let _ = execute!(terminal.backend_mut(), LeaveAlternateScreen);
            }
            let _ = terminal.show_cursor();
        } else if self.alt_screen {
            let _ = execute!(stdout(), LeaveAlternateScreen);
        }
        if self.raw_mode {
            let _ = disable_raw_mode();
        }
    }
}

/// Deferred user action waiting for any in-flight or pending batch commit to finish first.
#[derive(Clone, Copy)]
enum PendingAction {
    ManualVerify,
    Tamper(TamperKey),
    Restore,
}

/// Interactive audit TUI controller communicating asynchronously with [crate::store::StoreActor].
///
/// Enforces a single-command-in-flight protocol so bounded actor channels can never deadlock
/// and user actions (`[v]`, `[1]`, `[2]`, `[3]`, `[r]`) always pick targets after pending
/// commits have updated [FeedState].
pub struct AuditApp {
    cmd_tx: mpsc::Sender<StoreCommand>,
    layer: AuditLayer,
    agent: AgentSimulator,
    pending_batch: Vec<AuditEvent>,
    in_flight: bool,
    flush_requested: bool,
    verify_requested: bool,
    pending_actions: VecDeque<PendingAction>,
    state: AppState,
    cfg: TuiConfig,
}

impl AuditApp {
    /// Construct a new interactive TUI controller wired to a spawned [crate::store::StoreActor].
    pub fn new(
        metadata: StoreMetadata,
        cmd_tx: mpsc::Sender<StoreCommand>,
        layer: AuditLayer,
        cfg: TuiConfig,
    ) -> Self {
        Self {
            cmd_tx,
            layer,
            agent: AgentSimulator::default(),
            pending_batch: Vec::with_capacity(cfg.batch_size),
            in_flight: false,
            flush_requested: false,
            verify_requested: false,
            pending_actions: VecDeque::with_capacity(MAX_PENDING_ACTIONS),
            state: AppState::new(metadata),
            cfg,
        }
    }

    /// Spawn a dedicated OS thread for blocking crossterm key polling so worker threads
    /// stay responsive and shutdown exits cleanly once `key_rx` is dropped.
    fn spawn_keyboard_reader<E: Spawner>(context: &E) -> mpsc::Receiver<KeyEvent> {
        let (key_tx, key_rx) = mpsc::channel::<KeyEvent>(64);
        context.child("keyboard").dedicated().spawn(|_| async move {
            while !key_tx.is_closed() {
                match event::poll(Duration::from_millis(50)) {
                    Ok(true) => match event::read() {
                        Ok(CEvent::Key(key)) if key.kind == KeyEventKind::Press => {
                            if key_tx.send(key).await.is_err() {
                                break;
                            }
                        }
                        Ok(_) => {}
                        Err(_) => break,
                    },
                    Ok(false) => {}
                    Err(_) => break,
                }
            }
        });
        key_rx
    }

    /// Run the interactive 20 FPS TUI loop until the user presses `q` or `Ctrl-C`,
    /// or the storage actor reports a fatal error.
    pub async fn run<E: Clock + Spawner>(
        mut self,
        context: E,
        mut audit_rx: mpsc::Receiver<AuditEvent>,
        mut update_rx: mpsc::Receiver<StoreUpdate>,
    ) -> Result<(), AuditError> {
        let mut guard = TerminalGuard::enter()?;
        let mut key_rx = Self::spawn_keyboard_reader(&context);

        // Seed an initial burst so the screen opens populated with a verified QMDB batch.
        self.agent.emit_burst(8);

        let mut next_tick = context.current() + UI_TICK;
        let mut next_flush = context.current() + self.cfg.flush_interval;
        let mut next_emit = context.current() + self.cfg.emit_interval;

        loop {
            let _ = guard
                .terminal_mut()
                .draw(|frame| Dashboard::new(&self.state).render(frame));

            select! {
                maybe_event = audit_rx.recv() => {
                    let Some(ev) = maybe_event else {
                        break;
                    };
                    self.state.record_pending(ev.clone());
                    self.pending_batch.push(ev);
                    if self.pending_batch.len() >= self.cfg.batch_size {
                        self.flush_requested = true;
                        self.drive_store();
                        next_flush = context.current() + self.cfg.flush_interval;
                    }
                },
                maybe_update = update_rx.recv() => {
                    let Some(update) = maybe_update else {
                        break;
                    };
                    self.apply_store_update(update)?;
                },
                maybe_key = key_rx.recv() => {
                    let Some(key) = maybe_key else {
                        break;
                    };
                    if self.handle_key(key) {
                        break;
                    }
                },
                _ = context.sleep_until(next_flush) => {
                    next_flush = context.current() + self.cfg.flush_interval;
                    if !self.pending_batch.is_empty() {
                        self.flush_requested = true;
                        self.drive_store();
                    }
                },
                _ = context.sleep_until(next_emit) => {
                    next_emit = context.current() + self.cfg.emit_interval;
                    if !self.state.is_paused() {
                        self.agent.emit_next();
                    }
                },
                _ = context.sleep_until(next_tick) => {
                    next_tick = context.current() + UI_TICK;
                    self.state.advance_tick(self.layer.dropped_count());
                },
            }
        }

        Ok(())
    }

    /// Apply a [StoreUpdate] emitted by the background storage actor.
    fn apply_store_update(&mut self, update: StoreUpdate) -> Result<(), AuditError> {
        match update {
            StoreUpdate::Committed(receipt) => self.state.apply_commit(&receipt),
            StoreUpdate::Verified { report, manual } => self.state.apply_report(*report, manual),
            StoreUpdate::TamperChanged(tamper) => self.state.set_tamper(tamper),
            StoreUpdate::ActionNote(note) => self.state.set_action_note(note),
            StoreUpdate::CommandDone => {
                self.in_flight = false;
                self.drive_store();
            }
            StoreUpdate::Fatal(err) => return Err(err),
        }
        Ok(())
    }

    /// Non-blocking single-command-in-flight dispatcher.
    ///
    /// Flushes pending batches before executing deferred user actions so `[v]` and tamper
    /// commands always select against freshly committed feed locations, and never blocks on
    /// `cmd_tx`.
    fn drive_store(&mut self) {
        if self.in_flight {
            return;
        }

        let needs_flush = self.flush_requested
            || (!self.pending_batch.is_empty()
                && matches!(
                    self.pending_actions.front(),
                    Some(PendingAction::ManualVerify | PendingAction::Tamper(_))
                ));
        if needs_flush && !self.pending_batch.is_empty() {
            self.flush_requested = false;
            let events = std::mem::take(&mut self.pending_batch);
            let verify_after = if !self.pending_actions.is_empty() {
                VerifyAfter::Skip
            } else if self.state.feed.is_following() {
                VerifyAfter::Latest
            } else {
                self.state
                    .feed
                    .selected_committed_location()
                    .map_or(VerifyAfter::Latest, VerifyAfter::Location)
            };
            self.dispatch(StoreCommand::CommitBatch {
                events,
                verify_after,
            });
            return;
        }
        self.flush_requested = false;

        while let Some(action) = self.pending_actions.pop_front() {
            self.verify_requested = false;
            match action {
                PendingAction::ManualVerify => {
                    if let Some(location) = self.state.feed.selected_committed_location() {
                        self.dispatch(StoreCommand::Verify {
                            location,
                            manual: true,
                        });
                    } else {
                        self.state
                            .set_action_note("No committed entries to verify yet");
                    }
                }
                PendingAction::Tamper(kind) => self.dispatch_tamper(kind),
                PendingAction::Restore => {
                    let verify_location = self.state.feed.selected_committed_location();
                    self.dispatch(StoreCommand::Restore { verify_location });
                }
            }
            if self.in_flight {
                return;
            }
        }

        if self.verify_requested {
            self.verify_requested = false;
            if let Some(location) = self.state.feed.selected_committed_location() {
                self.dispatch(StoreCommand::Verify {
                    location,
                    manual: false,
                });
            }
        }
    }

    /// Enqueue a deferred user action in FIFO order up to [MAX_PENDING_ACTIONS].
    fn enqueue_action(&mut self, action: PendingAction) {
        if self.pending_actions.len() >= MAX_PENDING_ACTIONS {
            self.state
                .set_action_note("Action queue full; wait for pending operations to finish");
            return;
        }
        self.pending_actions.push_back(action);
        self.drive_store();
    }

    /// Send one command non-blockingly under the single-in-flight invariant.
    fn dispatch(&mut self, cmd: StoreCommand) {
        if self.cmd_tx.try_send(cmd).is_ok() {
            self.in_flight = true;
        }
    }

    /// Handle one keypress synchronously. Returns `true` when the application should exit.
    fn handle_key(&mut self, key: KeyEvent) -> bool {
        if key.code == KeyCode::Char('q')
            || (key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL))
        {
            return true;
        }

        match key.code {
            KeyCode::Char('j') | KeyCode::Down => {
                self.state.feed.move_selection(1);
                self.verify_requested = true;
                self.drive_store();
            }
            KeyCode::Char('k') | KeyCode::Up => {
                self.state.feed.move_selection(-1);
                self.verify_requested = true;
                self.drive_store();
            }
            KeyCode::Char('G') | KeyCode::End => {
                self.state.feed.jump_to_latest();
                self.verify_requested = true;
                self.drive_store();
            }
            KeyCode::Char('v') => self.enqueue_action(PendingAction::ManualVerify),
            KeyCode::Char('b') => {
                self.agent.emit_burst(12);
                self.state
                    .set_action_note("Emitted 12-event agent burst via tracing");
            }
            KeyCode::Char('p') => self.state.toggle_pause(),
            KeyCode::Char('1') => self.enqueue_action(PendingAction::Tamper(TamperKey::Mutate)),
            KeyCode::Char('2') => self.enqueue_action(PendingAction::Tamper(TamperKey::Erase)),
            KeyCode::Char('3') => self.enqueue_action(PendingAction::Tamper(TamperKey::ForgeRoot)),
            KeyCode::Char('r') => self.enqueue_action(PendingAction::Restore),
            _ => {}
        }

        false
    }

    /// Pick a committed target from the up-to-date feed and dispatch a tamper command.
    fn dispatch_tamper(&mut self, kind: TamperKey) {
        let (action, verify_location, note) = match kind {
            TamperKey::Mutate => {
                let Some((loc, moved)) = self.state.feed.pick_tamper_target() else {
                    self.state
                        .set_action_note("No committed entries available to mutate");
                    return;
                };
                let suffix = if moved {
                    " (selected high-severity row)"
                } else {
                    ""
                };
                (
                    TamperAction::MutatePayload(loc),
                    Some(loc),
                    format!("TAMPER [1]: Mutated Exoware row at loc={loc}{suffix}"),
                )
            }
            TamperKey::Erase => {
                let Some((loc, moved)) = self.state.feed.pick_tamper_target() else {
                    self.state
                        .set_action_note("No committed entries available to erase");
                    return;
                };
                let suffix = if moved {
                    " (selected high-severity row)"
                } else {
                    ""
                };
                (
                    TamperAction::EraseEntry(loc),
                    Some(loc),
                    format!("TAMPER [2]: Pruned Exoware row at loc={loc}{suffix}"),
                )
            }
            TamperKey::ForgeRoot => (
                TamperAction::ForgeRoot,
                self.state.feed.selected_committed_location(),
                "TAMPER [3]: Injected forged root + rogue ML-DSA-65 signature".to_string(),
            ),
        };
        self.dispatch(StoreCommand::InjectTamper {
            action,
            verify_location,
            note,
        });
    }
}

/// Interactive tamper hotkeys mapped to [TamperAction].
#[derive(Clone, Copy)]
enum TamperKey {
    Mutate,
    Erase,
    ForgeRoot,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        event::{AuditPrivateKey, BoundedText, CheckpointPayload, SignedCheckpoint, ZERO_DIGEST},
        store::{VerificationOutcome, VerificationStep},
    };
    use commonware_cryptography::blake3;
    use commonware_math::algebra::Random as _;
    use commonware_utils::test_rng;

    fn dummy_event(seq: u64, level: AuditLevel) -> AuditEvent {
        AuditEvent {
            seq,
            timestamp_ms: 1_766_900_000_000,
            level,
            target: BoundedText::from("audit::tool"),
            agent: BoundedText::from("agent-01"),
            action: BoundedText::from("tool.run"),
            message: BoundedText::from("event"),
            fields: Vec::new(),
        }
    }

    fn test_metadata() -> StoreMetadata {
        StoreMetadata {
            mode_label: "Exoware Simulator (RocksDB)".to_string(),
            endpoint_url: "http://127.0.0.1:8080".to_string(),
            signer_fingerprint: ZERO_DIGEST,
        }
    }

    #[test]
    fn feed_state_ring_and_selection_invariants() {
        let mut feed = FeedState::default();
        for seq in 1..=(MAX_DISPLAY_ENTRIES as u64 + 5) {
            feed.push_pending(dummy_event(seq, AuditLevel::Info));
        }
        assert_eq!(feed.len(), MAX_DISPLAY_ENTRIES);
        assert_eq!(feed.get(0).map(|e| e.event.seq), Some(6));
        assert_eq!(feed.selected_index(), Some(MAX_DISPLAY_ENTRIES - 1));
        assert!(feed.is_following());

        feed.move_selection(-3);
        assert!(!feed.is_following());
        assert_eq!(feed.selected_index(), Some(MAX_DISPLAY_ENTRIES - 4));

        feed.jump_to_latest();
        assert!(feed.is_following());
        assert_eq!(feed.selected_index(), Some(MAX_DISPLAY_ENTRIES - 1));
    }

    #[test]
    fn telemetry_tracks_manual_checks_and_rolls_sparkline() {
        let mut telemetry = TelemetryState::default();
        telemetry.record_event();
        telemetry.record_event();
        for _ in 0..10 {
            telemetry.advance_tick(0);
        }
        assert_eq!(telemetry.sparkline_data()[SPARKLINE_BUCKETS - 1], 2);

        telemetry.record_manual_check();
        assert_eq!(telemetry.manual_checks(), 1);
        assert!(telemetry.is_verify_highlighted());
    }

    #[test]
    fn footer_banner_expires_and_clears_stale_alert() {
        let mut state = AppState::new(test_metadata());

        // Timed action banner displays immediately, then expires back to routine status_note.
        state.set_action_note("Manual verify #1: ok");
        assert_eq!(state.footer_status(), "Manual verify #1: ok");
        for _ in 0..ACTION_BANNER_FRAMES {
            state.advance_tick(0);
        }
        assert_eq!(
            state.footer_status(),
            "Streaming tracing events into QMDB + Exoware..."
        );

        // A failing automatic verification sets an alert.
        let root = blake3::Digest([0x11; 32]);
        let failed = VerificationReport::for_test(
            VerificationOutcome::EntryErased {
                error: "missing row".to_string(),
            },
            3,
            3,
            1,
            5,
            6,
            2,
            ZERO_DIGEST,
            root,
            Duration::from_micros(500),
            None,
            None,
            vec![VerificationStep::fail("check", "missing")],
        );
        state.apply_report(failed, false);
        assert!(state.footer_status().starts_with("ALERT:"));

        let passed = VerificationReport::for_test(
            VerificationOutcome::Verified {
                computed_root: root,
            },
            3,
            3,
            1,
            5,
            6,
            2,
            ZERO_DIGEST,
            root,
            Duration::from_micros(500),
            None,
            None,
            vec![VerificationStep::pass("check", "ok")],
        );
        // While a tamper remains active, a passing check on another honest row must keep ALERT.
        state.set_tamper(TamperKind::EntryErased {
            location: 3,
            erased: dummy_event(3, AuditLevel::Error),
        });
        state.apply_report(passed.clone(), false);
        assert!(state.footer_status().starts_with("ALERT:"));

        // Clearing the tamper and re-verifying clears the alert cleanly.
        state.set_tamper(TamperKind::None);
        state.apply_report(passed, false);
        assert_eq!(
            state.footer_status(),
            "Streaming tracing events into QMDB + Exoware..."
        );
    }

    #[test]
    fn deferred_manual_verify_and_tamper_pick_targets_after_commit() {
        let (cmd_tx, mut cmd_rx) = mpsc::channel(8);
        let (layer, _rx) = AuditLayer::new(16);
        let cfg = TuiConfig::clamped(8, 200, 450);
        let mut app = AuditApp::new(test_metadata(), cmd_tx, layer, cfg);

        // Buffer an uncommitted critical event and press [v].
        let ev1 = dummy_event(1, AuditLevel::Error);
        app.state.record_pending(ev1.clone());
        app.pending_batch.push(ev1.clone());
        assert!(!app.handle_key(KeyEvent::from(KeyCode::Char('v'))));

        // First command must flush the pending batch (not verify stale empty state).
        let first = cmd_rx.try_recv().expect("commit command dispatched");
        assert!(matches!(
            first,
            StoreCommand::CommitBatch {
                verify_after: VerifyAfter::Skip,
                ..
            }
        ));
        assert!(cmd_rx.try_recv().is_err(), "single command in flight");

        let mut rng = test_rng();
        let key = AuditPrivateKey::random(&mut rng);
        let receipt = CommitReceipt {
            checkpoint: SignedCheckpoint::sign(
                &key,
                CheckpointPayload {
                    batch_height: 1,
                    start_location: 1,
                    tip: 2,
                    event_count: 1,
                    root: blake3::Digest([0xAA; 32]),
                    prev_root: ZERO_DIGEST,
                    timestamp_ms: 1_766_900_000_000,
                },
            ),
            committed_events: vec![(1, ev1)],
            exoware_rows: 4,
            exoware_bytes: 256,
            exoware_sequence: 1,
            commit_latency: Duration::from_millis(2),
        };
        app.apply_store_update(StoreUpdate::Committed(receipt))
            .expect("apply committed");
        app.apply_store_update(StoreUpdate::CommandDone)
            .expect("apply done");

        // After CommitBatch finishes, [v] immediately dispatches manual Verify for loc=1.
        let second = cmd_rx.try_recv().expect("manual verify dispatched");
        assert!(matches!(
            second,
            StoreCommand::Verify {
                location: 1,
                manual: true
            }
        ));
        app.apply_store_update(StoreUpdate::CommandDone)
            .expect("finish verify");

        // Buffer a newer high-severity event and press [1]; tamper must land on newly committed loc=3.
        let ev2 = dummy_event(2, AuditLevel::Error);
        app.state.record_pending(ev2.clone());
        app.pending_batch.push(ev2.clone());
        assert!(!app.handle_key(KeyEvent::from(KeyCode::Char('1'))));

        let flush_cmd = cmd_rx.try_recv().expect("flush before tamper");
        assert!(matches!(flush_cmd, StoreCommand::CommitBatch { .. }));
        let receipt2 = CommitReceipt {
            checkpoint: SignedCheckpoint::sign(
                &key,
                CheckpointPayload {
                    batch_height: 2,
                    start_location: 3,
                    tip: 4,
                    event_count: 2,
                    root: blake3::Digest([0xBB; 32]),
                    prev_root: blake3::Digest([0xAA; 32]),
                    timestamp_ms: 1_766_900_000_500,
                },
            ),
            committed_events: vec![(3, ev2)],
            exoware_rows: 4,
            exoware_bytes: 256,
            exoware_sequence: 2,
            commit_latency: Duration::from_millis(2),
        };
        app.apply_store_update(StoreUpdate::Committed(receipt2))
            .expect("apply receipt 2");
        app.apply_store_update(StoreUpdate::CommandDone)
            .expect("done flushing");

        let tamper_cmd = cmd_rx.try_recv().expect("tamper dispatched");
        assert!(matches!(
            tamper_cmd,
            StoreCommand::InjectTamper {
                action: TamperAction::MutatePayload(3),
                verify_location: Some(3),
                ..
            }
        ));

        // While the tamper command is still in flight, queueing [v] then [r] must execute both in FIFO order.
        assert!(!app.handle_key(KeyEvent::from(KeyCode::Char('v'))));
        assert!(!app.handle_key(KeyEvent::from(KeyCode::Char('r'))));
        assert!(
            cmd_rx.try_recv().is_err(),
            "still waiting on in-flight tamper"
        );

        app.apply_store_update(StoreUpdate::CommandDone)
            .expect("finish tamper");
        assert!(matches!(
            cmd_rx.try_recv().expect("manual verify dispatched next"),
            StoreCommand::Verify {
                location: 3,
                manual: true
            }
        ));

        app.apply_store_update(StoreUpdate::CommandDone)
            .expect("finish manual verify");
        assert!(matches!(
            cmd_rx.try_recv().expect("restore dispatched last"),
            StoreCommand::Restore {
                verify_location: Some(3)
            }
        ));
    }
}
