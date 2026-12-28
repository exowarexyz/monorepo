//! Interactive TUI state machine and async event loop.
//!
//! Coordinates the non-blocking [crate::layer::AuditLayer] receiver, periodic
//! QMDB + Exoware batch flushes, simulated agent tracing emission, keyboard
//! input, and 20fps ratatui rendering.

use crate::{
    agent::AgentSimulator,
    event::{AuditEvent, AuditLevel, SignedCheckpoint},
    layer::AuditLayer,
    store::{AuditError, AuditStore, CommitReceipt, TamperKind, VerificationReport},
    ui,
};
use commonware_macros::select;
use commonware_runtime::{Clock, Metrics, Spawner, Storage};
use commonware_utils::channel::mpsc;
use crossterm::{
    event::{self, Event as CEvent, KeyCode, KeyEvent, KeyModifiers},
    execute,
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use ratatui::{backend::CrosstermBackend, Terminal};
use std::{
    collections::VecDeque,
    io::{self, stdout, Stdout},
    time::Duration,
};

/// Target frame interval (~20 FPS) for smooth animations and responsive input.
const UI_TICK: Duration = Duration::from_millis(50);

/// Number of rolling throughput buckets rendered in the header sparkline.
const SPARKLINE_BUCKETS: usize = 36;

/// Maximum audit events retained in the TUI scrollback buffer.
const MAX_DISPLAY_ENTRIES: usize = 500;

/// Configuration for the interactive TUI session.
#[derive(Clone, Debug)]
pub struct TuiConfig {
    pub batch_size: usize,
    pub flush_interval: Duration,
    pub emit_interval: Duration,
}

/// One row displayed in the left-hand audit feed.
#[derive(Clone, Debug)]
pub struct DisplayEntry {
    pub event: AuditEvent,
    pub location: Option<u64>,
    pub batch_height: Option<u64>,
}

/// Full view model rendered by [crate::ui::render].
pub struct AppState {
    pub mode_label: String,
    pub endpoint_url: String,
    pub signer_hex: String,
    pub entries: Vec<DisplayEntry>,
    pub selected: usize,
    pub auto_follow: bool,
    pub checkpoints: Vec<SignedCheckpoint>,
    pub report: Option<VerificationReport>,
    pub tamper: TamperKind,
    pub throughput: VecDeque<u64>,
    pub current_bucket_events: u64,
    pub committed_events: u64,
    pub pending_events: usize,
    pub dropped_events: u64,
    pub total_exoware_rows: u64,
    pub total_exoware_bytes: u64,
    pub last_commit_ms: f64,
    pub last_exoware_seq: u64,
    pub pulse_frames: u8,
    pub tick: u64,
    pub paused: bool,
    pub status_note: String,
}

impl AppState {
    pub fn new(mode_label: String, endpoint_url: String, signer_hex: String) -> Self {
        let mut throughput = VecDeque::with_capacity(SPARKLINE_BUCKETS);
        throughput.resize(SPARKLINE_BUCKETS, 0);
        Self {
            mode_label,
            endpoint_url,
            signer_hex,
            entries: Vec::new(),
            selected: 0,
            auto_follow: true,
            checkpoints: Vec::new(),
            report: None,
            tamper: TamperKind::None,
            throughput,
            current_bucket_events: 0,
            committed_events: 0,
            pending_events: 0,
            dropped_events: 0,
            total_exoware_rows: 0,
            total_exoware_bytes: 0,
            last_commit_ms: 0.0,
            last_exoware_seq: 0,
            pulse_frames: 0,
            tick: 0,
            paused: false,
            status_note: "Streaming tracing events into QMDB + Exoware...".to_string(),
        }
    }

    fn record_pending(&mut self, event: AuditEvent) {
        self.entries.push(DisplayEntry {
            event,
            location: None,
            batch_height: None,
        });
        if self.entries.len() > MAX_DISPLAY_ENTRIES {
            let overflow = self.entries.len() - MAX_DISPLAY_ENTRIES;
            self.entries.drain(0..overflow);
            self.selected = self.selected.saturating_sub(overflow);
        }
        if self.auto_follow && !self.entries.is_empty() {
            self.selected = self.entries.len() - 1;
        }
        self.pending_events += 1;
        self.current_bucket_events += 1;
    }

    fn apply_commit(&mut self, receipt: &CommitReceipt) {
        let height = receipt.checkpoint.payload.batch_height;
        for (loc, ev) in &receipt.committed_events {
            if let Some(entry) = self
                .entries
                .iter_mut()
                .rev()
                .find(|item| item.event.seq == ev.seq)
            {
                entry.location = Some(*loc);
                entry.batch_height = Some(height);
            }
        }
        self.checkpoints.push(receipt.checkpoint.clone());
        if self.checkpoints.len() > 64 {
            self.checkpoints.remove(0);
        }
        self.committed_events = receipt.checkpoint.payload.event_count;
        self.pending_events = self
            .pending_events
            .saturating_sub(receipt.committed_events.len());
        self.total_exoware_rows += receipt.exoware_rows as u64;
        self.total_exoware_bytes += receipt.exoware_bytes as u64;
        self.last_commit_ms = receipt.commit_latency.as_secs_f64() * 1000.0;
        self.last_exoware_seq = receipt.exoware_sequence;
        self.pulse_frames = 12;
        if self.tamper == TamperKind::None {
            self.status_note = format!(
                "Committed batch #{height} ({} events, {} Exoware rows) in {:.1}ms",
                receipt.committed_events.len(),
                receipt.exoware_rows,
                self.last_commit_ms
            );
        }
    }

    fn advance_tick(&mut self, dropped_events: u64) {
        self.tick = self.tick.wrapping_add(1);
        self.dropped_events = dropped_events;
        if self.pulse_frames > 0 {
            self.pulse_frames -= 1;
        }
        if self.tick.is_multiple_of(10) {
            self.throughput.pop_front();
            self.throughput.push_back(self.current_bucket_events);
            self.current_bucket_events = 0;
        }
    }

    fn move_selection(&mut self, delta: isize) {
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

    /// Location of the currently selected committed entry, falling back to the newest committed entry.
    pub fn selected_committed_location(&self) -> Option<u64> {
        self.entries
            .get(self.selected)
            .and_then(|e| e.location)
            .or_else(|| self.entries.iter().rev().find_map(|e| e.location))
    }

    /// Prefer a high-severity committed entry when auto-following so tamper demos highlight
    /// a dramatic command/policy rewrite, or respect an explicit manual selection.
    fn pick_tamper_target(&mut self) -> Option<u64> {
        if !self.auto_follow {
            if let Some(loc) = self.entries.get(self.selected).and_then(|e| e.location) {
                return Some(loc);
            }
        }
        if let Some((idx, entry)) = self.entries.iter().enumerate().rev().find(|(_, e)| {
            e.location.is_some() && matches!(e.event.level, AuditLevel::Error | AuditLevel::Warn)
        }) {
            self.selected = idx;
            self.auto_follow = false;
            return entry.location;
        }
        let (idx, entry) = self
            .entries
            .iter()
            .enumerate()
            .rev()
            .find(|(_, e)| e.location.is_some())?;
        self.selected = idx;
        self.auto_follow = false;
        entry.location
    }

    /// Currently active location under tamper, if any.
    pub const fn tampered_location(&self) -> Option<u64> {
        match &self.tamper {
            TamperKind::PayloadMutated { location, .. }
            | TamperKind::EntryErased { location, .. } => Some(*location),
            TamperKind::None | TamperKind::RootForged { .. } => None,
        }
    }

    /// True when the latest cryptographic audit report detected tampering.
    pub fn is_tamper_detected(&self) -> bool {
        self.report.as_ref().is_some_and(|r| !r.verified)
            || !matches!(self.tamper, TamperKind::None)
    }
}

/// RAII guard that restores terminal state even on error or early return.
struct TerminalGuard {
    terminal: Terminal<CrosstermBackend<Stdout>>,
}

impl TerminalGuard {
    fn enter() -> io::Result<Self> {
        enable_raw_mode()?;
        let mut out = stdout();
        execute!(out, EnterAlternateScreen)?;
        let backend = CrosstermBackend::new(out);
        let terminal = Terminal::new(backend)?;
        Ok(Self { terminal })
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(self.terminal.backend_mut(), LeaveAlternateScreen);
        let _ = self.terminal.show_cursor();
    }
}

/// Run the interactive TUI until the user presses q or Ctrl-C.
pub async fn run_tui<E>(
    context: E,
    mut store: AuditStore<E>,
    layer: AuditLayer,
    mut audit_rx: mpsc::Receiver<AuditEvent>,
    cfg: TuiConfig,
) -> Result<(), AuditError>
where
    E: Storage + Metrics + Spawner + Clock + rand::CryptoRng + Send + Sync + 'static,
{
    let mut guard = TerminalGuard::enter().map_err(|e| AuditError::Simulator(e.to_string()))?;

    let (key_tx, mut key_rx) = mpsc::channel::<KeyEvent>(64);
    context.child("keyboard").spawn(|_| async move {
        loop {
            match event::poll(Duration::from_millis(50)) {
                Ok(true) => match event::read() {
                    Ok(CEvent::Key(key)) => {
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

    let signer_hex = hex::encode(store.public_key().as_ref());
    let mut state = AppState::new(
        store.backend().mode_label().to_string(),
        store.backend().url().to_string(),
        signer_hex,
    );
    let mut agent = AgentSimulator::default();
    let mut pending_batch: Vec<AuditEvent> = Vec::with_capacity(cfg.batch_size);

    // Seed an initial burst so the screen opens populated with a verified QMDB batch.
    agent.emit_burst(8);

    let mut next_tick = context.current() + UI_TICK;
    let mut next_flush = context.current() + cfg.flush_interval;
    let mut next_emit = context.current() + cfg.emit_interval;

    loop {
        let _ = guard.terminal.draw(|frame| ui::render(frame, &state));

        select! {
            maybe_event = audit_rx.recv() => {
                let Some(ev) = maybe_event else {
                    break;
                };
                state.record_pending(ev.clone());
                pending_batch.push(ev);
                if pending_batch.len() >= cfg.batch_size {
                    flush_batch(&mut store, &mut pending_batch, &mut state).await;
                    next_flush = context.current() + cfg.flush_interval;
                }
            },
            maybe_key = key_rx.recv() => {
                let Some(key) = maybe_key else {
                    break;
                };
                if handle_key(key, &mut store, &mut agent, &mut pending_batch, &mut state).await {
                    break;
                }
            },
            _ = context.sleep_until(next_flush) => {
                next_flush = context.current() + cfg.flush_interval;
                if !pending_batch.is_empty() {
                    flush_batch(&mut store, &mut pending_batch, &mut state).await;
                }
            },
            _ = context.sleep_until(next_emit) => {
                next_emit = context.current() + cfg.emit_interval;
                if !state.paused {
                    agent.emit_next();
                }
            },
            _ = context.sleep_until(next_tick) => {
                next_tick = context.current() + UI_TICK;
                state.advance_tick(layer.dropped_count());
            },
        }
    }

    Ok(())
}

async fn flush_batch<E>(
    store: &mut AuditStore<E>,
    pending_batch: &mut Vec<AuditEvent>,
    state: &mut AppState,
) where
    E: Storage + Metrics + Spawner + Clock + rand::CryptoRng + Send + Sync + 'static,
{
    if pending_batch.is_empty() {
        return;
    }
    let batch = std::mem::take(pending_batch);
    match store.commit_batch(batch).await {
        Ok(receipt) => {
            state.apply_commit(&receipt);
            let verify_loc = state
                .tampered_location()
                .or_else(|| state.selected_committed_location());
            if let Some(loc) = verify_loc {
                if let Ok(report) = store.verify_entry(loc).await {
                    state.report = Some(report);
                }
            }
        }
        Err(err) => {
            state.status_note = format!("Commit error: {err}");
        }
    }
}

/// Handle one keypress. Returns true when the application should exit.
async fn handle_key<E>(
    key: KeyEvent,
    store: &mut AuditStore<E>,
    agent: &mut AgentSimulator,
    pending_batch: &mut Vec<AuditEvent>,
    state: &mut AppState,
) -> bool
where
    E: Storage + Metrics + Spawner + Clock + rand::CryptoRng + Send + Sync + 'static,
{
    if key.code == KeyCode::Char('q')
        || (key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL))
    {
        return true;
    }

    match key.code {
        KeyCode::Char('j') | KeyCode::Down => {
            state.move_selection(1);
            verify_selected(store, state).await;
        }
        KeyCode::Char('k') | KeyCode::Up => {
            state.move_selection(-1);
            verify_selected(store, state).await;
        }
        KeyCode::Char('G') | KeyCode::End => {
            if !state.entries.is_empty() {
                state.selected = state.entries.len() - 1;
                state.auto_follow = true;
                verify_selected(store, state).await;
            }
        }
        KeyCode::Char('v') => {
            flush_batch(store, pending_batch, state).await;
            verify_selected(store, state).await;
        }
        KeyCode::Char('b') => {
            agent.emit_burst(12);
            state.status_note = "Emitted 12-event agent burst via tracing!".to_string();
        }
        KeyCode::Char('p') => {
            state.paused = !state.paused;
            state.status_note = if state.paused {
                "Agent event stream paused (press [p] to resume)".to_string()
            } else {
                "Agent event stream resumed".to_string()
            };
        }
        KeyCode::Char('1') => {
            flush_batch(store, pending_batch, state).await;
            if let Err(err) = store.restore_honest_store().await {
                state.status_note = format!("Reset failed: {err}");
                return false;
            }
            if let Some(loc) = state.pick_tamper_target() {
                match store.inject_payload_tamper(loc).await {
                    Ok(()) => {
                        state.tamper = store.tamper_state().clone();
                        state.status_note = format!(
                            "TAMPER [1]: Mutated Exoware row at loc={loc} -> running QMDB verifier..."
                        );
                        if let Ok(report) = store.verify_entry(loc).await {
                            state.report = Some(report);
                        }
                    }
                    Err(err) => state.status_note = format!("Tamper [1] failed: {err}"),
                }
            }
        }
        KeyCode::Char('2') => {
            flush_batch(store, pending_batch, state).await;
            if let Err(err) = store.restore_honest_store().await {
                state.status_note = format!("Reset failed: {err}");
                return false;
            }
            if let Some(loc) = state.pick_tamper_target() {
                match store.inject_erase_tamper(loc).await {
                    Ok(()) => {
                        state.tamper = store.tamper_state().clone();
                        state.status_note = format!(
                            "TAMPER [2]: Pruned Exoware row at loc={loc} -> running QMDB verifier..."
                        );
                        if let Ok(report) = store.verify_entry(loc).await {
                            state.report = Some(report);
                        }
                    }
                    Err(err) => state.status_note = format!("Tamper [2] failed: {err}"),
                }
            }
        }
        KeyCode::Char('3') => {
            flush_batch(store, pending_batch, state).await;
            if let Err(err) = store.restore_honest_store().await {
                state.status_note = format!("Reset failed: {err}");
                return false;
            }
            match store.inject_forged_root() {
                Ok(()) => {
                    state.tamper = store.tamper_state().clone();
                    state.status_note =
                        "TAMPER [3]: Injected forged root + rogue signature -> running verifier..."
                            .to_string();
                    if let Some(loc) = state.selected_committed_location() {
                        if let Ok(report) = store.verify_entry(loc).await {
                            state.report = Some(report);
                        }
                    }
                }
                Err(err) => state.status_note = format!("Tamper [3] failed: {err}"),
            }
        }
        KeyCode::Char('r') => match store.restore_honest_store().await {
            Ok(()) => {
                state.tamper = TamperKind::None;
                state.status_note =
                    "Restored honest Exoware store rows -> re-verifying QMDB proofs...".to_string();
                verify_selected(store, state).await;
            }
            Err(err) => state.status_note = format!("Restore failed: {err}"),
        },
        _ => {}
    }

    false
}

async fn verify_selected<E>(store: &AuditStore<E>, state: &mut AppState)
where
    E: Storage + Metrics + Spawner + Clock + rand::CryptoRng + Send + Sync + 'static,
{
    let Some(loc) = state
        .tampered_location()
        .or_else(|| state.selected_committed_location())
    else {
        return;
    };
    match store.verify_entry(loc).await {
        Ok(report) => {
            let latency_us = report.latency.as_micros();
            if report.verified {
                state.status_note = format!(
                    "Verified loc={loc} against pinned root (height #{}, {latency_us}us)",
                    report.batch_height
                );
            } else {
                state.status_note =
                    format!("ALERT: {} at loc={loc} ({latency_us}us)", report.headline);
            }
            state.report = Some(report);
        }
        Err(err) => {
            state.status_note = format!("Verification error: {err}");
        }
    }
}
