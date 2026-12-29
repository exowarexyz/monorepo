//! Terminal UI renderer for the QMDB + Exoware audit dashboard.

use crate::{
    event::{AuditLevel, HexBytes},
    store::{TamperKind, VerificationReport},
    tui::{AppState, DisplayEntry},
};
use ratatui::{
    layout::{Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, BorderType, Borders, List, ListItem, ListState, Paragraph, Sparkline, Wrap},
    Frame,
};

const BORDER_MUTED: Color = Color::Rgb(68, 76, 86);
const BORDER_ACCENT: Color = Color::Rgb(79, 195, 247);
const BORDER_ALERT: Color = Color::Rgb(239, 83, 80);
const TEXT_MUTED: Color = Color::Rgb(139, 148, 158);
const TEXT_BRIGHT: Color = Color::Rgb(230, 237, 243);
const GREEN: Color = Color::Rgb(63, 185, 80);
const RED: Color = Color::Rgb(248, 81, 73);
const AMBER: Color = Color::Rgb(210, 153, 34);
const CYAN: Color = Color::Rgb(88, 166, 255);
const SELECTION_BG: Color = Color::Rgb(33, 41, 54);

/// Stateless renderer over an [AppState] snapshot.
pub struct Dashboard<'a> {
    state: &'a AppState,
}

impl<'a> Dashboard<'a> {
    /// Create a dashboard renderer for `state`.
    pub const fn new(state: &'a AppState) -> Self {
        Self { state }
    }

    /// Render the full application layout into `frame`.
    pub fn render(&self, frame: &mut Frame<'_>) {
        let root_chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(5),
                Constraint::Min(12),
                Constraint::Length(2),
            ])
            .split(frame.area());

        self.render_header(frame, root_chunks[0]);

        let body_chunks = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
            .split(root_chunks[1]);

        self.render_audit_feed(frame, body_chunks[0]);

        let right_chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Percentage(48), Constraint::Percentage(52)])
            .split(body_chunks[1]);

        self.render_proof_inspector(frame, right_chunks[0]);
        self.render_tamper_lab(frame, right_chunks[1]);
        self.render_keybar(frame, root_chunks[2]);
    }

    /// Construct a rounded bordered panel block with styled title.
    fn panel_block(title: String, border: Color, title_color: Color) -> Block<'static> {
        Block::default()
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .border_style(Style::default().fg(border))
            .title(Span::styled(
                title,
                Style::default()
                    .fg(title_color)
                    .add_modifier(Modifier::BOLD),
            ))
    }

    /// Format a muted label paired with a colored value on a single line.
    fn kv_line(label: &'static str, value: impl Into<String>, color: Color) -> Line<'static> {
        Line::from(vec![
            Span::styled(label, Style::default().fg(TEXT_MUTED)),
            Span::styled(value.into(), Style::default().fg(color)),
        ])
    }

    /// Format a single keybinding hint for the footer bar.
    fn key_hint(key: &str, label: &str, color: Color) -> Span<'static> {
        Span::styled(format!("[{key}] {label}  "), Style::default().fg(color))
    }

    /// Render the header frame, status summary, and rolling throughput sparkline.
    fn render_header(&self, frame: &mut Frame<'_>, area: Rect) {
        let alert = self.state.is_tamper_detected();
        let outer = Block::default()
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .border_style(Style::default().fg(if alert { BORDER_ALERT } else { BORDER_ACCENT }));
        let inner = outer.inner(area);
        frame.render_widget(outer, area);

        let cols = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Min(50), Constraint::Length(38)])
            .split(inner);

        self.render_header_summary(frame, cols[0], alert);
        self.render_sparkline(frame, cols[1], alert);
    }

    /// Render the live commit pulse glyph.
    fn pulse_glyph(&self) -> Span<'static> {
        match self.state.telemetry().commit_pulse_frames() {
            9..=12 => Span::styled(
                "● ",
                Style::default().fg(GREEN).add_modifier(Modifier::BOLD),
            ),
            5..=8 => Span::styled("◉ ", Style::default().fg(CYAN)),
            1..=4 => Span::styled("◎ ", Style::default().fg(TEXT_MUTED)),
            _ => Span::styled("○ ", Style::default().fg(BORDER_MUTED)),
        }
    }

    /// Render the top-bar status pill.
    fn status_badge(&self, alert: bool) -> Span<'static> {
        if alert {
            let blink = (self.state.telemetry().tick() / 6).is_multiple_of(2);
            let bg = if blink { RED } else { Color::Rgb(165, 36, 36) };
            Span::styled(
                "  TAMPER DETECTED  ",
                Style::default()
                    .fg(Color::White)
                    .bg(bg)
                    .add_modifier(Modifier::BOLD),
            )
        } else if self.state.checkpoints().is_empty() {
            Span::styled(
                "  INITIALIZING  ",
                Style::default()
                    .fg(Color::Black)
                    .bg(AMBER)
                    .add_modifier(Modifier::BOLD),
            )
        } else {
            Span::styled(
                "  VERIFIED  ",
                Style::default()
                    .fg(Color::Black)
                    .bg(GREEN)
                    .add_modifier(Modifier::BOLD),
            )
        }
    }

    /// Render header title, batch counters, pinned root, and Exoware stats.
    fn render_header_summary(&self, frame: &mut Frame<'_>, area: Rect, alert: bool) {
        let latest = self.state.checkpoints().back();
        let latest_root = latest.map_or_else(
            || "pending".to_string(),
            |cp| HexBytes::new(cp.payload.root.as_ref()).head_tail(4, 3),
        );
        let height = latest.map_or(0, |cp| cp.payload.batch_height);
        let leaves = latest.map_or(1, |cp| cp.payload.tip + 1);
        let telemetry = self.state.telemetry();

        let pause_tag = if self.state.is_paused() {
            Span::styled(
                " [PAUSED]",
                Style::default().fg(AMBER).add_modifier(Modifier::BOLD),
            )
        } else {
            Span::raw("")
        };

        let lines = vec![
            Line::from(vec![
                self.pulse_glyph(),
                Span::styled(
                    "EXOWARE AUDIT",
                    Style::default()
                        .fg(TEXT_BRIGHT)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled("  │  ", Style::default().fg(BORDER_MUTED)),
                Span::styled(self.state.mode_label(), Style::default().fg(CYAN)),
                Span::raw("  "),
                self.status_badge(alert),
                pause_tag,
            ]),
            Line::from(vec![
                Span::styled("Events ", Style::default().fg(TEXT_MUTED)),
                Span::styled(
                    telemetry.committed_events().to_string(),
                    Style::default()
                        .fg(TEXT_BRIGHT)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled("  Batch ", Style::default().fg(TEXT_MUTED)),
                Span::styled(format!("#{height}"), Style::default().fg(CYAN)),
                Span::styled("  QMDB Leaves ", Style::default().fg(TEXT_MUTED)),
                Span::styled(leaves.to_string(), Style::default().fg(TEXT_BRIGHT)),
                Span::styled("  Pinned Root ", Style::default().fg(TEXT_MUTED)),
                Span::styled(
                    latest_root,
                    Style::default()
                        .fg(if alert { RED } else { GREEN })
                        .add_modifier(Modifier::BOLD),
                ),
            ]),
            Self::kv_line(
                "Exoware ",
                format!(
                    "{} · {} rows ({:.1} KiB) · seq #{} · {:.1}ms/batch · dropped {}",
                    self.state.endpoint_url(),
                    telemetry.total_exoware_rows(),
                    telemetry.total_exoware_bytes() as f64 / 1024.0,
                    telemetry.last_exoware_seq(),
                    telemetry.last_commit_ms(),
                    telemetry.dropped_events(),
                ),
                TEXT_MUTED,
            ),
        ];
        frame.render_widget(Paragraph::new(lines), area);
    }

    /// Render the rolling 500ms event-throughput sparkline.
    fn render_sparkline(&self, frame: &mut Frame<'_>, area: Rect, alert: bool) {
        let data = self.state.telemetry().sparkline_data();
        let peak = data.iter().copied().max().unwrap_or(1).max(1);
        let spark = Sparkline::default()
            .block(
                Block::default()
                    .borders(Borders::LEFT)
                    .border_style(Style::default().fg(BORDER_MUTED))
                    .title(Span::styled(
                        format!(" Throughput (peak {peak}/500ms) "),
                        Style::default().fg(TEXT_MUTED),
                    )),
            )
            .data(data)
            .style(Style::default().fg(if alert { AMBER } else { CYAN }));
        frame.render_widget(spark, area);
    }

    /// Format one visible audit feed row.
    fn feed_row(entry: &'a DisplayEntry, tampered_loc: Option<u64>) -> ListItem<'a> {
        let is_tampered = entry.location.is_some() && entry.location == tampered_loc;
        let glyph = if is_tampered {
            Span::styled("✗ ", Style::default().fg(RED).add_modifier(Modifier::BOLD))
        } else if entry.location.is_some() {
            Span::styled("✓ ", Style::default().fg(GREEN))
        } else {
            Span::styled("⋯ ", Style::default().fg(AMBER))
        };
        let lvl_style = match entry.event.level {
            AuditLevel::Error => Style::default().fg(RED).add_modifier(Modifier::BOLD),
            AuditLevel::Warn => Style::default().fg(AMBER).add_modifier(Modifier::BOLD),
            AuditLevel::Info => Style::default().fg(CYAN),
            AuditLevel::Debug | AuditLevel::Trace => Style::default().fg(TEXT_MUTED),
        };
        let msg_style = if is_tampered {
            Style::default().fg(RED).add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(TEXT_BRIGHT)
        };

        let fields = entry.event.fields_summary();
        let mut spans = vec![
            glyph,
            Span::styled(
                format!("#{:03} ", entry.event.seq),
                Style::default().fg(TEXT_MUTED),
            ),
            Span::styled(
                format!("{} ", entry.event.formatted_time()),
                Style::default().fg(TEXT_MUTED),
            ),
            Span::styled(format!("{:<5} ", entry.event.level.as_str()), lvl_style),
            Span::styled(
                format!("{} ", entry.event.action),
                Style::default().fg(Color::Rgb(165, 214, 255)),
            ),
            Span::styled(&*entry.event.message, msg_style),
        ];
        if !fields.is_empty() {
            spans.push(Span::styled(
                format!("  {fields}"),
                Style::default().fg(TEXT_MUTED),
            ));
        }
        ListItem::new(Line::from(spans))
    }

    /// Render only the visible window of the scrollable structured audit feed.
    fn render_audit_feed(&self, frame: &mut Frame<'_>, area: Rect) {
        let feed = self.state.feed();
        let total = feed.len();
        let visible_rows = usize::from(area.height.saturating_sub(2)).max(1);
        let selected = feed.selected_index();
        let start = selected.map_or(0, |sel| {
            let half = visible_rows / 2;
            let ideal = sel.saturating_sub(half);
            ideal.min(total.saturating_sub(visible_rows))
        });
        let end = (start + visible_rows).min(total);

        let tampered_loc = self.state.tamper().target_location();
        let items: Vec<ListItem<'_>> = (start..end)
            .filter_map(|idx| feed.get(idx))
            .map(|entry| Self::feed_row(entry, tampered_loc))
            .collect();

        let mut list_state = ListState::default();
        if let Some(sel) = selected {
            list_state.select(Some(sel.saturating_sub(start)));
        }

        let follow = if feed.is_following() {
            "LIVE"
        } else {
            "SCROLL"
        };
        let title = format!(" Structured tracing Audit Feed ({total} events · {follow}) ");
        let list = List::new(items)
            .block(Self::panel_block(title, BORDER_MUTED, TEXT_BRIGHT))
            .highlight_style(
                Style::default()
                    .bg(SELECTION_BG)
                    .add_modifier(Modifier::BOLD),
            );
        frame.render_stateful_widget(list, area, &mut list_state);
    }

    /// Build trust-anchor and recent root-chain header lines for the Proof Inspector.
    fn proof_header_lines(&self) -> Vec<Line<'a>> {
        let key_preview = HexBytes::new(self.state.signer_fingerprint().as_ref()).prefix(8);
        let chain_str = self
            .state
            .checkpoints()
            .tail(3)
            .into_iter()
            .map(|cp| {
                format!(
                    "#{} {}",
                    cp.payload.batch_height,
                    HexBytes::new(cp.payload.root.as_ref()).head_tail(4, 3),
                )
            })
            .collect::<Vec<_>>()
            .join(" -> ");

        vec![
            Line::from(vec![
                Span::styled("Trust Anchor  ", Style::default().fg(TEXT_MUTED)),
                Span::styled(
                    format!("ml-dsa-65:{key_preview}.."),
                    Style::default().fg(CYAN).add_modifier(Modifier::BOLD),
                ),
            ]),
            Self::kv_line(
                "Root Chain    ",
                if chain_str.is_empty() {
                    "awaiting first batch commit...".to_string()
                } else {
                    chain_str
                },
                TEXT_BRIGHT,
            ),
        ]
    }

    /// Build proof inspection lines for a completed [VerificationReport].
    fn proof_detail_lines(&self, report: &VerificationReport) -> Vec<Line<'static>> {
        let computed = report.computed_root().map_or_else(
            || "<unprovable: row missing in Exoware>".to_string(),
            |r| HexBytes::new(r.as_ref()).head_tail(8, 6),
        );
        let verified = report.is_verified();
        let manual = self.state.telemetry().manual_checks();
        let manual_tag = if manual > 0 {
            format!(" · manual #{manual}")
        } else {
            String::new()
        };

        vec![
            Self::kv_line(
                "Inspected     ",
                format!(
                    "seq #{}  loc={}  tip={}  ({} MMR leaves)",
                    report.target_seq(),
                    report.target_location(),
                    report.tip(),
                    report.leaf_count(),
                ),
                TEXT_BRIGHT,
            ),
            Self::kv_line(
                "Leaf BLAKE3   ",
                HexBytes::new(report.leaf_digest().as_ref()).head_tail(8, 6),
                CYAN,
            ),
            Self::kv_line(
                "Pinned Root   ",
                HexBytes::new(report.expected_root().as_ref()).head_tail(8, 6),
                GREEN,
            ),
            Self::kv_line(
                "Computed Root ",
                computed,
                if verified { GREEN } else { RED },
            ),
            Self::kv_line(
                "Proof Stats   ",
                format!(
                    "{} sibling hashes · {}us{manual_tag}",
                    report.proof_siblings(),
                    report.latency().as_micros(),
                ),
                TEXT_BRIGHT,
            ),
            Line::from(vec![
                Span::styled("Proof Check   ", Style::default().fg(TEXT_MUTED)),
                Span::styled(
                    if verified {
                        "MATCH (Computed Root == Pinned Root)"
                    } else {
                        "FAILED (Computed != Pinned Root)"
                    },
                    Style::default()
                        .fg(if verified { GREEN } else { RED })
                        .add_modifier(Modifier::BOLD),
                ),
            ]),
        ]
    }

    /// Render the Cryptographic Commit & QMDB Merkle Proof Inspector panel.
    fn render_proof_inspector(&self, frame: &mut Frame<'_>, area: Rect) {
        let mut lines = self.proof_header_lines();
        if let Some(report) = self.state.report() {
            lines.extend(self.proof_detail_lines(report));
        } else {
            lines.push(Line::styled(
                "Waiting for first QMDB commit and Exoware proof verification...",
                Style::default().fg(TEXT_MUTED),
            ));
        }

        let border = if self.state.telemetry().is_verify_highlighted() {
            if self.state.is_tamper_detected() {
                BORDER_ALERT
            } else {
                GREEN
            }
        } else {
            BORDER_MUTED
        };
        let block = Self::panel_block(
            " Cryptographic Commit & QMDB Merkle Proof Inspector ".to_string(),
            border,
            TEXT_BRIGHT,
        );
        frame.render_widget(
            Paragraph::new(lines)
                .block(block)
                .wrap(Wrap { trim: false }),
            area,
        );
    }

    /// Append forensic diff lines matching the inspected location, or note an active tamper elsewhere.
    fn push_forensics(&self, report: &VerificationReport, lines: &mut Vec<Line<'a>>) {
        match self.state.tamper() {
            TamperKind::PayloadMutated {
                location,
                original,
                forged,
            } if report.target_location() == *location => {
                let expected = report.expected_event().unwrap_or(original);
                let received = report.observed_event().unwrap_or(forged);
                lines.extend([
                    Line::styled(
                        format!("Forensic Diff at Exoware loc={location} (row overwritten):"),
                        Style::default().fg(AMBER).add_modifier(Modifier::BOLD),
                    ),
                    Line::from(vec![
                        Span::styled("  Original: ", Style::default().fg(GREEN)),
                        Span::styled(expected.summary_line(), Style::default().fg(TEXT_BRIGHT)),
                    ]),
                    Line::from(vec![
                        Span::styled("  Exoware:  ", Style::default().fg(RED)),
                        Span::styled(received.summary_line(), Style::default().fg(RED)),
                    ]),
                    Line::raw(""),
                ]);
            }
            TamperKind::EntryErased { location, erased }
                if report.target_location() == *location =>
            {
                lines.extend([
                    Line::styled(
                        format!("Forensic Evidence at Exoware loc={location} (row pruned):"),
                        Style::default().fg(AMBER).add_modifier(Modifier::BOLD),
                    ),
                    Line::from(vec![
                        Span::styled("  Erased:   ", Style::default().fg(RED)),
                        Span::styled(
                            format!("seq #{} {}", erased.seq, erased.summary_line()),
                            Style::default().fg(RED),
                        ),
                    ]),
                    Line::raw(""),
                ]);
            }
            TamperKind::PayloadMutated { location, .. }
            | TamperKind::EntryErased { location, .. } => {
                lines.extend([
                    Line::styled(
                        format!(
                            "Active tamper elsewhere at loc={location} (select it or press [r] to restore)"
                        ),
                        Style::default().fg(AMBER).add_modifier(Modifier::BOLD),
                    ),
                    Line::raw(""),
                ]);
            }
            TamperKind::RootForged { forged_checkpoint } => {
                lines.extend([
                    Self::kv_line(
                        "  Forged Root: ",
                        HexBytes::new(forged_checkpoint.payload.root.as_ref()).head_tail(8, 6),
                        RED,
                    ),
                    Self::kv_line(
                        "  Rogue Sig:   ",
                        format!(
                            "{}.. (rejected by pinned ML-DSA-65 pubkey)",
                            HexBytes::new(forged_checkpoint.signature.as_ref().as_ref()).prefix(8),
                        ),
                        RED,
                    ),
                    Line::raw(""),
                ]);
            }
            TamperKind::None => {}
        }
    }

    /// Render the Tamper Lab verdict, forensic diff, and verification step trace.
    fn render_tamper_lab(&self, frame: &mut Frame<'_>, area: Rect) {
        let alert = self.state.is_tamper_detected();
        let mut lines: Vec<Line<'_>> = Vec::new();

        if let Some(report) = self.state.report() {
            let verified = report.is_verified();
            lines.push(Line::styled(
                report.headline(),
                Style::default()
                    .fg(if verified { GREEN } else { RED })
                    .add_modifier(Modifier::BOLD),
            ));
            if let Some(reason) = report.failure_reason() {
                lines.push(Line::from(vec![
                    Span::styled("Verifier: ", Style::default().fg(AMBER)),
                    Span::styled(reason, Style::default().fg(RED)),
                ]));
            }

            self.push_forensics(report, &mut lines);

            for step in report.steps() {
                let (tag, color) = if step.passed() {
                    ("[PASS] ", GREEN)
                } else {
                    ("[FAIL] ", RED)
                };
                lines.push(Line::from(vec![
                    Span::styled(tag, Style::default().fg(color).add_modifier(Modifier::BOLD)),
                    Span::styled(
                        format!("{}: ", step.label()),
                        Style::default().fg(TEXT_BRIGHT),
                    ),
                    Span::styled(
                        step.detail(),
                        Style::default().fg(if step.passed() { TEXT_MUTED } else { RED }),
                    ),
                ]));
            }

            if !self.state.tamper().is_active() {
                lines.push(Line::raw(""));
                lines.push(Line::styled(
                    "Press [1] Mutate Log, [2] Erase Log, or [3] Forge Root to attack the live Exoware store.",
                    Style::default().fg(TEXT_MUTED),
                ));
            }
        } else {
            lines.push(Line::styled(
                "Awaiting initial Exoware proof check...",
                Style::default().fg(TEXT_MUTED),
            ));
        }

        let block = Self::panel_block(
            " Tamper Lab & Cryptographic Verdict ".to_string(),
            if alert { BORDER_ALERT } else { BORDER_MUTED },
            if alert { RED } else { TEXT_BRIGHT },
        );
        frame.render_widget(
            Paragraph::new(lines)
                .block(block)
                .wrap(Wrap { trim: false }),
            area,
        );
    }

    /// Render the footer keybinding legend and status message.
    fn render_keybar(&self, frame: &mut Frame<'_>, area: Rect) {
        let lines = vec![
            Line::from(vec![
                Span::raw(" "),
                Self::key_hint("j/k", "Select", TEXT_BRIGHT),
                Self::key_hint("v", "Verify", TEXT_BRIGHT),
                Self::key_hint("b", "Burst", TEXT_BRIGHT),
                Self::key_hint("1", "Mutate Log", AMBER),
                Self::key_hint("2", "Erase Log", AMBER),
                Self::key_hint("3", "Forge Root", AMBER),
                Self::key_hint("r", "Restore", GREEN),
                Self::key_hint("p", "Pause", TEXT_BRIGHT),
                Self::key_hint("q", "Quit", TEXT_BRIGHT),
            ]),
            Line::from(vec![
                Span::styled(" Status: ", Style::default().fg(TEXT_MUTED)),
                Span::styled(
                    self.state.footer_status(),
                    Style::default().fg(if self.state.is_tamper_detected() {
                        RED
                    } else {
                        TEXT_MUTED
                    }),
                ),
            ]),
        ];
        frame.render_widget(Paragraph::new(lines), area);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        event::{
            AuditEvent, AuditField, AuditPrivateKey, BoundedText, CheckpointPayload,
            SignedCheckpoint, ZERO_DIGEST,
        },
        store::{CommitReceipt, StoreMetadata, VerificationOutcome, VerificationStep},
    };
    use commonware_cryptography::blake3;
    use commonware_math::algebra::Random as _;
    use commonware_utils::test_rng;
    use ratatui::{backend::TestBackend, Terminal};
    use std::time::Duration;

    fn sample_event(seq: u64, message: &str) -> AuditEvent {
        AuditEvent {
            seq,
            timestamp_ms: 1_766_900_000_000,
            level: AuditLevel::Error,
            target: BoundedText::from("audit::shell"),
            agent: BoundedText::from("agent-sec-03"),
            action: BoundedText::from("shell.exec"),
            message: BoundedText::from(message),
            fields: vec![AuditField::new(
                "cmd",
                "rm -rf /var/log/audit/agent-history.log",
            )],
        }
    }

    fn buffer_text(terminal: &Terminal<TestBackend>) -> String {
        let buf = terminal.backend().buffer();
        let mut out = String::new();
        for y in 0..buf.area.height {
            for x in 0..buf.area.width {
                out.push_str(buf[(x, y)].symbol());
            }
            out.push('\n');
        }
        out
    }

    #[test]
    fn renders_verified_tampered_and_cross_row_frames_cleanly() {
        let mut rng = test_rng();
        let key = AuditPrivateKey::random(&mut rng);
        let root = blake3::Digest([0x12; 32]);
        let cp = SignedCheckpoint::sign(
            &key,
            CheckpointPayload {
                batch_height: 1,
                start_location: 1,
                tip: 9,
                event_count: 8,
                root,
                prev_root: ZERO_DIGEST,
                timestamp_ms: 1_766_900_000_000,
            },
        );
        let event = sample_event(7, "Blocked destructive attempt to wipe local audit trail");
        let other = sample_event(8, "Unrelated honest entry");
        let mut state = AppState::new(StoreMetadata {
            mode_label: "Exoware Simulator (RocksDB)".to_string(),
            endpoint_url: "http://127.0.0.1:8080".to_string(),
            signer_fingerprint: blake3::Digest([0xDE; 32]),
        });
        state.record_pending(event.clone());
        let receipt = CommitReceipt {
            checkpoint: cp,
            committed_events: vec![(7, event.clone())],
            exoware_rows: 12,
            exoware_bytes: 2048,
            exoware_sequence: 1,
            commit_latency: Duration::from_millis(5),
        };
        state.apply_commit(&receipt);
        state.apply_report(
            VerificationReport::for_test(
                VerificationOutcome::Verified {
                    computed_root: root,
                },
                7,
                7,
                1,
                9,
                10,
                4,
                blake3::Digest([0x34; 32]),
                root,
                Duration::from_micros(950),
                Some(event.clone()),
                Some(event.clone()),
                vec![VerificationStep::pass(
                    "Computed Root == Pinned Root",
                    "MATCH 121212..",
                )],
            ),
            true,
        );

        let mut terminal = Terminal::new(TestBackend::new(140, 40)).expect("test terminal");
        terminal
            .draw(|f| Dashboard::new(&state).render(f))
            .expect("draw verified");
        let rendered_ok = buffer_text(&terminal);
        assert!(rendered_ok.contains("EXOWARE AUDIT"));
        assert!(rendered_ok.contains("VERIFIED"));
        assert!(rendered_ok.contains("ml-dsa-65:"));
        assert!(rendered_ok.contains("Leaf BLAKE3"));
        assert!(rendered_ok.contains("manual #1"));
        assert!(rendered_ok.contains("MATCH (Computed Root == Pinned Root)"));

        // Tampered row displays forensic diff for loc=7.
        let forged = event.forge_benign();
        state.set_tamper(TamperKind::PayloadMutated {
            location: 7,
            original: event.clone(),
            forged: forged.clone(),
        });
        state.apply_report(
            VerificationReport::for_test(
                VerificationOutcome::PayloadTampered {
                    computed_root: Some(blake3::Digest([0xFF; 32])),
                    error: "operation range proof failed verification".to_string(),
                },
                7,
                7,
                1,
                9,
                10,
                4,
                blake3::Digest([0x34; 32]),
                root,
                Duration::from_micros(950),
                Some(event),
                Some(forged),
                vec![VerificationStep::fail(
                    "QMDB range & multi-proof check",
                    "REJECTED by exoware-qmdb",
                )],
            ),
            false,
        );
        terminal
            .draw(|f| Dashboard::new(&state).render(f))
            .expect("draw tampered");
        let rendered_bad = buffer_text(&terminal);
        assert!(rendered_bad.contains("TAMPER DETECTED"));
        assert!(rendered_bad.contains("Forensic Diff at Exoware loc=7"));
        assert!(rendered_bad.contains("Routine healthcheck completed"));

        // Inspecting another row (loc=8) must not mix loc=8's payload into loc=7's forensic diff.
        state.apply_report(
            VerificationReport::for_test(
                VerificationOutcome::Verified {
                    computed_root: root,
                },
                8,
                8,
                1,
                9,
                10,
                4,
                blake3::Digest([0x55; 32]),
                root,
                Duration::from_micros(800),
                Some(other.clone()),
                Some(other),
                vec![VerificationStep::pass(
                    "Computed Root == Pinned Root",
                    "MATCH 121212..",
                )],
            ),
            false,
        );
        terminal
            .draw(|f| Dashboard::new(&state).render(f))
            .expect("draw other row while tampered elsewhere");
        let rendered_other = buffer_text(&terminal);
        assert!(rendered_other.contains("Active tamper elsewhere at loc=7"));
        assert!(!rendered_other.contains("Forensic Diff at Exoware loc=7"));
    }
}
