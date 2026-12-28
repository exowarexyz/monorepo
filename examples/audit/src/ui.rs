//! Crisp, high-craft ratatui renderer for the tamper-evident QMDB + Exoware audit log.

use crate::{event::AuditLevel, store::TamperKind, tui::AppState};
use chrono::{DateTime, Local};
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

/// Render the full application frame.
pub fn render(frame: &mut Frame<'_>, state: &AppState) {
    let root_chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(5),
            Constraint::Min(12),
            Constraint::Length(2),
        ])
        .split(frame.area());

    render_header(frame, root_chunks[0], state);

    let body_chunks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
        .split(root_chunks[1]);

    render_audit_feed(frame, body_chunks[0], state);

    let right_chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Percentage(48), Constraint::Percentage(52)])
        .split(body_chunks[1]);

    render_proof_inspector(frame, right_chunks[0], state);
    render_tamper_lab(frame, right_chunks[1], state);
    render_keybar(frame, root_chunks[2], state);
}

fn render_header(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    let alert = state.is_tamper_detected();
    let border_color = if alert { BORDER_ALERT } else { BORDER_ACCENT };

    let outer = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(border_color));
    let inner = outer.inner(area);
    frame.render_widget(outer, area);

    let header_cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Min(50), Constraint::Length(38)])
        .split(inner);

    let pulse_glyph = match state.pulse_frames {
        9..=12 => Span::styled(
            "● ",
            Style::default().fg(GREEN).add_modifier(Modifier::BOLD),
        ),
        5..=8 => Span::styled("◉ ", Style::default().fg(CYAN)),
        1..=4 => Span::styled("◎ ", Style::default().fg(TEXT_MUTED)),
        _ => Span::styled("○ ", Style::default().fg(BORDER_MUTED)),
    };

    let status_badge = if alert {
        let blink = (state.tick / 6).is_multiple_of(2);
        let bg = if blink { RED } else { Color::Rgb(165, 36, 36) };
        Span::styled(
            "  TAMPER DETECTED  ",
            Style::default()
                .fg(Color::White)
                .bg(bg)
                .add_modifier(Modifier::BOLD),
        )
    } else if state.checkpoints.is_empty() {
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
    };

    let pause_tag = if state.paused {
        Span::styled(
            " [PAUSED]",
            Style::default().fg(AMBER).add_modifier(Modifier::BOLD),
        )
    } else {
        Span::raw("")
    };

    let latest_root = state
        .checkpoints
        .last()
        .map_or_else(|| "pending".to_string(), |cp| short_root(&cp.payload.root));
    let height = state
        .checkpoints
        .last()
        .map_or(0, |cp| cp.payload.batch_height);
    let leaves = state.checkpoints.last().map_or(1, |cp| cp.payload.tip + 1);

    let lines = vec![
        Line::from(vec![
            pulse_glyph,
            Span::styled(
                "EXOWARE AUDIT",
                Style::default()
                    .fg(TEXT_BRIGHT)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled("  │  ", Style::default().fg(BORDER_MUTED)),
            Span::styled(&state.mode_label, Style::default().fg(CYAN)),
            Span::raw("  "),
            status_badge,
            pause_tag,
        ]),
        Line::from(vec![
            Span::styled("Events ", Style::default().fg(TEXT_MUTED)),
            Span::styled(
                format!("{}", state.committed_events),
                Style::default()
                    .fg(TEXT_BRIGHT)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled("  Batch ", Style::default().fg(TEXT_MUTED)),
            Span::styled(format!("#{height}"), Style::default().fg(CYAN)),
            Span::styled("  QMDB Leaves ", Style::default().fg(TEXT_MUTED)),
            Span::styled(format!("{leaves}"), Style::default().fg(TEXT_BRIGHT)),
            Span::styled("  Pinned Root ", Style::default().fg(TEXT_MUTED)),
            Span::styled(
                latest_root,
                Style::default()
                    .fg(if alert { RED } else { GREEN })
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(vec![
            Span::styled("Exoware ", Style::default().fg(TEXT_MUTED)),
            Span::styled(
                format!(
                    "{} rows ({:.1} KiB) · seq #{} · {:.1}ms/batch · dropped {}",
                    state.total_exoware_rows,
                    state.total_exoware_bytes as f64 / 1024.0,
                    state.last_exoware_seq,
                    state.last_commit_ms,
                    state.dropped_events,
                ),
                Style::default().fg(TEXT_MUTED),
            ),
        ]),
    ];

    frame.render_widget(Paragraph::new(lines), header_cols[0]);

    let spark_data: Vec<u64> = state.throughput.iter().copied().collect();
    let peak = spark_data.iter().copied().max().unwrap_or(1).max(1);
    let spark_block = Block::default()
        .borders(Borders::LEFT)
        .border_style(Style::default().fg(BORDER_MUTED))
        .title(Span::styled(
            format!(" Throughput (peak {peak}/500ms) "),
            Style::default().fg(TEXT_MUTED),
        ));
    let spark = Sparkline::default()
        .block(spark_block)
        .data(&spark_data)
        .style(Style::default().fg(if alert { AMBER } else { CYAN }));
    frame.render_widget(spark, header_cols[1]);
}

fn render_audit_feed(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    let tampered_loc = state.tampered_location();
    let follow_label = if state.auto_follow { "LIVE" } else { "SCROLL" };
    let title = format!(
        " Structured tracing Audit Feed ({} events · {follow_label}) ",
        state.entries.len()
    );

    let items: Vec<ListItem<'_>> = state
        .entries
        .iter()
        .map(|entry| {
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

            let ts = format_time(entry.event.timestamp_ms);
            let fields = entry.event.fields_summary();
            let msg_style = if is_tampered {
                Style::default().fg(RED).add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(TEXT_BRIGHT)
            };

            let mut spans = vec![
                glyph,
                Span::styled(
                    format!("#{:03} ", entry.event.seq),
                    Style::default().fg(TEXT_MUTED),
                ),
                Span::styled(format!("{ts} "), Style::default().fg(TEXT_MUTED)),
                Span::styled(format!("{:<5} ", entry.event.level.as_str()), lvl_style),
                Span::styled(
                    format!("{} ", entry.event.action),
                    Style::default().fg(Color::Rgb(165, 214, 255)),
                ),
                Span::styled(entry.event.message.clone(), msg_style),
            ];
            if !fields.is_empty() {
                spans.push(Span::styled(
                    format!("  {fields}"),
                    Style::default().fg(TEXT_MUTED),
                ));
            }
            ListItem::new(Line::from(spans))
        })
        .collect();

    let mut list_state = ListState::default();
    if !state.entries.is_empty() {
        list_state.select(Some(state.selected.min(state.entries.len() - 1)));
    }

    let list = List::new(items)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_type(BorderType::Rounded)
                .border_style(Style::default().fg(BORDER_MUTED))
                .title(Span::styled(
                    title,
                    Style::default()
                        .fg(TEXT_BRIGHT)
                        .add_modifier(Modifier::BOLD),
                )),
        )
        .highlight_style(
            Style::default()
                .bg(SELECTION_BG)
                .add_modifier(Modifier::BOLD),
        );

    frame.render_stateful_widget(list, area, &mut list_state);
}

fn render_proof_inspector(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    let mut lines: Vec<Line<'_>> = Vec::new();

    let key_preview = &state.signer_hex[..state.signer_hex.len().min(16)];
    lines.push(Line::from(vec![
        Span::styled("Trust Anchor  ", Style::default().fg(TEXT_MUTED)),
        Span::styled(
            format!("ed25519:{key_preview}.."),
            Style::default().fg(CYAN).add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!("  ({})", state.endpoint_url),
            Style::default().fg(TEXT_MUTED),
        ),
    ]));

    let chain_str = state
        .checkpoints
        .iter()
        .rev()
        .take(3)
        .rev()
        .map(|cp| {
            format!(
                "#{} {}",
                cp.payload.batch_height,
                short_root(&cp.payload.root)
            )
        })
        .collect::<Vec<_>>()
        .join(" -> ");
    lines.push(Line::from(vec![
        Span::styled("Root Chain    ", Style::default().fg(TEXT_MUTED)),
        Span::styled(
            if chain_str.is_empty() {
                "awaiting first batch commit...".to_string()
            } else {
                chain_str
            },
            Style::default().fg(TEXT_BRIGHT),
        ),
    ]));
    lines.push(Line::raw(""));

    if let Some(report) = &state.report {
        let eq_span = if report.verified {
            Span::styled(
                "MATCH (Computed Root == Pinned Root)",
                Style::default().fg(GREEN).add_modifier(Modifier::BOLD),
            )
        } else {
            Span::styled(
                "FAILED (Computed != Pinned Root)",
                Style::default().fg(RED).add_modifier(Modifier::BOLD),
            )
        };

        lines.push(Line::from(vec![
            Span::styled("Inspected     ", Style::default().fg(TEXT_MUTED)),
            Span::styled(
                format!(
                    "seq #{}  loc={}  tip={}  ({} MMR leaves)",
                    report.target_seq, report.target_location, report.tip, report.leaf_count
                ),
                Style::default().fg(TEXT_BRIGHT),
            ),
        ]));
        lines.push(Line::from(vec![
            Span::styled("Leaf SHA-256  ", Style::default().fg(TEXT_MUTED)),
            Span::styled(
                full_hex_prefix(&report.leaf_digest),
                Style::default().fg(CYAN),
            ),
        ]));
        lines.push(Line::from(vec![
            Span::styled("Pinned Root   ", Style::default().fg(TEXT_MUTED)),
            Span::styled(
                full_hex_prefix(&report.expected_root),
                Style::default().fg(GREEN),
            ),
        ]));
        let computed_str = report.computed_root.map_or_else(
            || "<unprovable: row missing in Exoware>".to_string(),
            |r| full_hex_prefix(&r),
        );
        lines.push(Line::from(vec![
            Span::styled("Computed Root ", Style::default().fg(TEXT_MUTED)),
            Span::styled(
                computed_str,
                Style::default().fg(if report.verified { GREEN } else { RED }),
            ),
        ]));
        lines.push(Line::from(vec![
            Span::styled("Proof Stats   ", Style::default().fg(TEXT_MUTED)),
            Span::styled(
                format!(
                    "{} sibling hashes · verified in {}us",
                    report.proof_siblings,
                    report.latency.as_micros()
                ),
                Style::default().fg(TEXT_BRIGHT),
            ),
        ]));
        lines.push(Line::from(vec![
            Span::styled("Proof Check   ", Style::default().fg(TEXT_MUTED)),
            eq_span,
        ]));
    } else {
        lines.push(Line::styled(
            "Waiting for first QMDB commit and Exoware proof verification...",
            Style::default().fg(TEXT_MUTED),
        ));
    }

    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(BORDER_MUTED))
        .title(Span::styled(
            " Cryptographic Commit & QMDB Merkle Proof Inspector ",
            Style::default()
                .fg(TEXT_BRIGHT)
                .add_modifier(Modifier::BOLD),
        ));

    frame.render_widget(
        Paragraph::new(lines).block(block).wrap(Wrap { trim: true }),
        area,
    );
}

fn render_tamper_lab(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    let alert = state.is_tamper_detected();
    let border_color = if alert { BORDER_ALERT } else { BORDER_MUTED };
    let mut lines: Vec<Line<'_>> = Vec::new();

    if let Some(report) = &state.report {
        let header_style = if report.verified {
            Style::default().fg(GREEN).add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(RED).add_modifier(Modifier::BOLD)
        };
        lines.push(Line::styled(report.headline.clone(), header_style));

        if let Some(reason) = &report.failure_reason {
            lines.push(Line::from(vec![
                Span::styled("Verifier: ", Style::default().fg(AMBER)),
                Span::styled(reason.clone(), Style::default().fg(RED)),
            ]));
        }

        // Show forensic diff immediately under the verdict so it stays visible on compact terminals.
        match &state.tamper {
            TamperKind::PayloadMutated {
                location,
                original,
                forged,
                ..
            } => {
                let expected = report.expected_event.as_ref().unwrap_or(original);
                let received = report.observed_event.as_ref().unwrap_or(forged);
                lines.push(Line::styled(
                    format!("Forensic Diff at Exoware loc={location} (row overwritten):"),
                    Style::default().fg(AMBER).add_modifier(Modifier::BOLD),
                ));
                lines.push(Line::from(vec![
                    Span::styled("  Original: ", Style::default().fg(GREEN)),
                    Span::styled(
                        format!(
                            "[{}] {} ({})",
                            expected.level.as_str(),
                            expected.message,
                            expected.fields_summary()
                        ),
                        Style::default().fg(TEXT_BRIGHT),
                    ),
                ]));
                lines.push(Line::from(vec![
                    Span::styled("  Exoware:  ", Style::default().fg(RED)),
                    Span::styled(
                        format!(
                            "[{}] {} ({})",
                            received.level.as_str(),
                            received.message,
                            received.fields_summary()
                        ),
                        Style::default().fg(RED),
                    ),
                ]));
                lines.push(Line::raw(""));
            }
            TamperKind::EntryErased {
                location, erased, ..
            } => {
                lines.push(Line::styled(
                    format!("Forensic Evidence at Exoware loc={location} (row pruned):"),
                    Style::default().fg(AMBER).add_modifier(Modifier::BOLD),
                ));
                lines.push(Line::from(vec![
                    Span::styled("  Erased:   ", Style::default().fg(RED)),
                    Span::styled(
                        format!(
                            "seq #{} [{}] {} ({})",
                            erased.seq,
                            erased.level.as_str(),
                            erased.message,
                            erased.fields_summary()
                        ),
                        Style::default().fg(RED),
                    ),
                ]));
                lines.push(Line::raw(""));
            }
            TamperKind::RootForged { forged_checkpoint } => {
                lines.push(Line::from(vec![
                    Span::styled("  Forged Root: ", Style::default().fg(RED)),
                    Span::styled(
                        full_hex_prefix(&forged_checkpoint.payload.root),
                        Style::default().fg(RED),
                    ),
                ]));
                lines.push(Line::from(vec![
                    Span::styled("  Rogue Sig:   ", Style::default().fg(RED)),
                    Span::styled(
                        format!(
                            "{}.. (rejected by pinned Ed25519 pubkey)",
                            hex::encode(&forged_checkpoint.signature.as_ref()[..8])
                        ),
                        Style::default().fg(RED),
                    ),
                ]));
                lines.push(Line::raw(""));
            }
            TamperKind::None => {}
        }

        for step in &report.steps {
            let badge = if step.passed {
                Span::styled(
                    "[PASS] ",
                    Style::default().fg(GREEN).add_modifier(Modifier::BOLD),
                )
            } else {
                Span::styled(
                    "[FAIL] ",
                    Style::default().fg(RED).add_modifier(Modifier::BOLD),
                )
            };
            lines.push(Line::from(vec![
                badge,
                Span::styled(
                    format!("{}: ", step.label),
                    Style::default().fg(TEXT_BRIGHT),
                ),
                Span::styled(
                    step.detail.clone(),
                    Style::default().fg(if step.passed { TEXT_MUTED } else { RED }),
                ),
            ]));
        }

        if matches!(state.tamper, TamperKind::None) {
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

    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(border_color))
        .title(Span::styled(
            " Tamper Lab & Cryptographic Verdict ",
            Style::default()
                .fg(if alert { RED } else { TEXT_BRIGHT })
                .add_modifier(Modifier::BOLD),
        ));

    frame.render_widget(
        Paragraph::new(lines).block(block).wrap(Wrap { trim: true }),
        area,
    );
}

fn render_keybar(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    let lines = vec![
        Line::from(vec![
            Span::styled(" ", Style::default()),
            key_hint("j/k", "Select"),
            key_hint("v", "Verify"),
            key_hint("b", "Burst"),
            key_hint_alert("1", "Mutate Log"),
            key_hint_alert("2", "Erase Log"),
            key_hint_alert("3", "Forge Root"),
            key_hint_ok("r", "Restore"),
            key_hint("p", "Pause"),
            key_hint("q", "Quit"),
        ]),
        Line::from(vec![
            Span::styled(" Status: ", Style::default().fg(TEXT_MUTED)),
            Span::styled(
                &state.status_note,
                Style::default().fg(if state.is_tamper_detected() {
                    RED
                } else {
                    TEXT_MUTED
                }),
            ),
        ]),
    ];
    frame.render_widget(Paragraph::new(lines), area);
}

fn key_hint<'a>(key: &'a str, label: &'a str) -> Span<'a> {
    Span::styled(
        format!("[{key}] {label}  "),
        Style::default().fg(TEXT_BRIGHT),
    )
}

fn key_hint_alert<'a>(key: &'a str, label: &'a str) -> Span<'a> {
    Span::styled(format!("[{key}] {label}  "), Style::default().fg(AMBER))
}

fn key_hint_ok<'a>(key: &'a str, label: &'a str) -> Span<'a> {
    Span::styled(format!("[{key}] {label}  "), Style::default().fg(GREEN))
}

fn short_root(root: &[u8; 32]) -> String {
    let hex_str = hex::encode(root);
    format!("0x{}..{}", &hex_str[..8], &hex_str[hex_str.len() - 6..])
}

fn full_hex_prefix(bytes: &[u8; 32]) -> String {
    let hex_str = hex::encode(bytes);
    format!("0x{}..{}", &hex_str[..16], &hex_str[hex_str.len() - 12..])
}

fn format_time(timestamp_ms: i64) -> String {
    DateTime::from_timestamp_millis(timestamp_ms)
        .map(|dt| dt.with_timezone(&Local).format("%H:%M:%S%.3f").to_string())
        .unwrap_or_else(|| "00:00:00.000".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        event::{AuditEvent, AuditField, CheckpointPayload, SignedCheckpoint},
        store::{VerificationReport, VerificationStep},
        tui::DisplayEntry,
    };
    use commonware_cryptography::ed25519::PrivateKey;
    use commonware_math::algebra::Random as _;
    use commonware_utils::test_rng;
    use ratatui::{backend::TestBackend, Terminal};
    use std::time::Duration;

    fn sample_event() -> AuditEvent {
        AuditEvent {
            seq: 7,
            timestamp_ms: 1_766_900_000_000,
            level: AuditLevel::Error,
            target: "audit::shell".to_string(),
            agent: "agent-sec-03".to_string(),
            action: "shell.exec".to_string(),
            message: "Blocked destructive attempt to wipe local audit trail".to_string(),
            fields: vec![AuditField {
                key: "cmd".to_string(),
                value: "rm -rf /var/log/audit/agent-history.log".to_string(),
            }],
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
    fn renders_verified_and_tampered_frames_cleanly() {
        let mut rng = test_rng();
        let key = PrivateKey::random(&mut rng);
        let cp = SignedCheckpoint::sign(
            &key,
            CheckpointPayload {
                batch_height: 1,
                start_location: 1,
                tip: 9,
                event_count: 8,
                root: [0x12; 32],
                prev_root: [0x00; 32],
                timestamp_ms: 1_766_900_000_000,
            },
        );
        let event = sample_event();
        let mut state = AppState::new(
            "Exoware Simulator (RocksDB)".to_string(),
            "http://127.0.0.1:8080".to_string(),
            "deadbeef0123456789abcdef".to_string(),
        );
        state.checkpoints.push(cp);
        state.committed_events = 8;
        state.entries.push(DisplayEntry {
            event: event.clone(),
            location: Some(7),
            batch_height: Some(1),
        });
        state.report = Some(VerificationReport {
            verified: true,
            target_location: 7,
            target_seq: 7,
            batch_height: 1,
            tip: 9,
            leaf_count: 10,
            proof_siblings: 4,
            leaf_digest: [0x34; 32],
            expected_root: [0x12; 32],
            computed_root: Some([0x12; 32]),
            latency: Duration::from_micros(950),
            headline: "CRYPTOGRAPHICALLY VERIFIED".to_string(),
            failure_reason: None,
            expected_event: Some(event.clone()),
            observed_event: Some(event.clone()),
            steps: vec![VerificationStep {
                label: "Computed Root == Pinned Root".to_string(),
                passed: true,
                detail: "MATCH 121212..".to_string(),
            }],
        });

        let mut terminal = Terminal::new(TestBackend::new(140, 40)).expect("test terminal");
        terminal.draw(|f| render(f, &state)).expect("draw verified");
        let rendered_ok = buffer_text(&terminal);
        assert!(rendered_ok.contains("EXOWARE AUDIT"));
        assert!(rendered_ok.contains("VERIFIED"));
        assert!(rendered_ok.contains("MATCH (Computed Root == Pinned Root)"));

        // Switch to tampered state and ensure alert badge + forensic diff render.
        let forged = event.forge_benign();
        state.tamper = TamperKind::PayloadMutated {
            location: 7,
            seq: 7,
            original: event,
            forged: forged.clone(),
        };
        if let Some(report) = &mut state.report {
            report.verified = false;
            report.computed_root = Some([0xFF; 32]);
            report.headline = "PAYLOAD TAMPERING DETECTED (DIGEST/ROOT MISMATCH)".to_string();
            report.failure_reason = Some("operation range proof failed verification".to_string());
            report.observed_event = Some(forged);
        }
        terminal.draw(|f| render(f, &state)).expect("draw tampered");
        let rendered_bad = buffer_text(&terminal);
        assert!(rendered_bad.contains("TAMPER DETECTED"));
        assert!(rendered_bad.contains("Forensic Diff"));
        assert!(rendered_bad.contains("Routine healthcheck completed"));
        assert!(rendered_bad.contains("healthcheck ok"));
    }
}
