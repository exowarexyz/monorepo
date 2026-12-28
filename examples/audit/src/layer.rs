//! Non-blocking tracing Layer that captures structured audit events.
//!
//! Only events whose target begins with [AUDIT_TARGET_PREFIX] are recorded so
//! internal runtime, HTTP, and simulator diagnostics never recurse into the
//! audit log.

use crate::event::{AuditEvent, AuditField, AuditLevel, MAX_FIELDS, MAX_STRING_BYTES};
use chrono::Utc;
use commonware_utils::channel::mpsc;
use std::{
    fmt,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
};
use tracing::{
    field::{Field, Visit},
    span::{Attributes, Id},
    Event, Subscriber,
};
use tracing_subscriber::{layer::Context, registry::LookupSpan, Layer};

/// Target prefix captured by [AuditLayer].
pub const AUDIT_TARGET_PREFIX: &str = "audit";

/// Span metadata stored in tracing_subscriber span extensions.
#[derive(Clone, Debug, Default)]
struct SpanMetadata {
    agent: Option<String>,
}

/// Non-blocking tracing layer forwarding structured audit events over a bounded channel.
#[derive(Clone)]
pub struct AuditLayer {
    sender: mpsc::Sender<AuditEvent>,
    next_seq: Arc<AtomicU64>,
    dropped: Arc<AtomicU64>,
}

impl AuditLayer {
    /// Create a new [AuditLayer] backed by a bounded channel of the given capacity.
    pub fn new(capacity: usize) -> (Self, mpsc::Receiver<AuditEvent>) {
        let (sender, receiver) = mpsc::channel(capacity);
        let layer = Self {
            sender,
            next_seq: Arc::new(AtomicU64::new(1)),
            dropped: Arc::new(AtomicU64::new(0)),
        };
        (layer, receiver)
    }

    /// Number of events dropped due to a full channel buffer.
    pub fn dropped_count(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
}

impl<S> Layer<S> for AuditLayer
where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    fn on_new_span(&self, attrs: &Attributes<'_>, id: &Id, ctx: Context<'_, S>) {
        if let Some(span) = ctx.span(id) {
            let mut visitor = SpanVisitor::default();
            attrs.record(&mut visitor);
            if visitor.agent.is_some() {
                span.extensions_mut().insert(SpanMetadata {
                    agent: visitor.agent,
                });
            }
        }
    }

    fn on_event(&self, event: &Event<'_>, ctx: Context<'_, S>) {
        let meta = event.metadata();
        let target = meta.target();
        if !target.starts_with(AUDIT_TARGET_PREFIX) {
            return;
        }

        let mut visitor = EventVisitor::default();
        event.record(&mut visitor);

        // Inherit agent from the nearest enclosing span if not explicitly set on the event.
        if visitor.agent.is_none() {
            if let Some(scope) = ctx.event_scope(event) {
                for span in scope {
                    if let Some(ext) = span.extensions().get::<SpanMetadata>() {
                        if let Some(agent) = &ext.agent {
                            visitor.agent = Some(agent.clone());
                            break;
                        }
                    }
                }
            }
        }

        visitor.fields.sort_by(|a, b| a.key.cmp(&b.key));
        visitor.fields.truncate(MAX_FIELDS);

        let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
        let record = AuditEvent {
            seq,
            timestamp_ms: Utc::now().timestamp_millis(),
            level: AuditLevel::from(meta.level()),
            target: truncate_str(target, MAX_STRING_BYTES),
            agent: truncate_str(
                visitor.agent.as_deref().unwrap_or("system"),
                MAX_STRING_BYTES,
            ),
            action: truncate_str(
                visitor
                    .action
                    .as_deref()
                    .unwrap_or_else(|| target.strip_prefix("audit::").unwrap_or("event")),
                MAX_STRING_BYTES,
            ),
            message: truncate_str(&visitor.message, MAX_STRING_BYTES),
            fields: visitor.fields,
        };

        // Never block the thread emitting a tracing event.
        if self.sender.try_send(record).is_err() {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
}

#[derive(Default)]
struct SpanVisitor {
    agent: Option<String>,
}

impl Visit for SpanVisitor {
    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "agent" {
            self.agent = Some(value.to_string());
        }
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        if field.name() == "agent" {
            self.agent = Some(trim_debug_quotes(&format!("{value:?}")));
        }
    }
}

#[derive(Default)]
struct EventVisitor {
    agent: Option<String>,
    action: Option<String>,
    message: String,
    fields: Vec<AuditField>,
}

impl EventVisitor {
    fn push_value(&mut self, name: &str, value: String) {
        match name {
            "message" => self.message = value,
            "agent" => self.agent = Some(value),
            "action" => self.action = Some(value),
            _ => {
                if self.fields.len() < MAX_FIELDS {
                    self.fields.push(AuditField {
                        key: truncate_str(name, MAX_STRING_BYTES),
                        value: truncate_str(&value, MAX_STRING_BYTES),
                    });
                }
            }
        }
    }
}

impl Visit for EventVisitor {
    fn record_str(&mut self, field: &Field, value: &str) {
        self.push_value(field.name(), value.to_string());
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.push_value(field.name(), value.to_string());
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        self.push_value(field.name(), value.to_string());
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.push_value(field.name(), value.to_string());
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        self.push_value(field.name(), trim_debug_quotes(&format!("{value:?}")));
    }
}

fn trim_debug_quotes(s: &str) -> String {
    s.strip_prefix('"')
        .and_then(|inner| inner.strip_suffix('"'))
        .unwrap_or(s)
        .to_string()
}

fn truncate_str(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tracing::subscriber::with_default;
    use tracing_subscriber::prelude::*;

    #[test]
    fn captures_structured_audit_events_and_filters_other_targets() {
        let (layer, mut rx) = AuditLayer::new(16);
        let subscriber = tracing_subscriber::registry().with(layer.clone());

        with_default(subscriber, || {
            tracing::info!(target: "hyper::client", "ignored internal http trace");

            let span = tracing::info_span!("session", agent = "ops-bot-7");
            let _entered = span.enter();
            tracing::warn!(
                target: "audit::shell",
                action = "shell.exec",
                cmd = "cat /etc/shadow",
                policy = "DENY",
                "Blocked privileged shell command"
            );
        });

        let captured = rx.try_recv().expect("captured audit event");
        assert_eq!(captured.seq, 1);
        assert_eq!(captured.level, AuditLevel::Warn);
        assert_eq!(captured.agent, "ops-bot-7");
        assert_eq!(captured.action, "shell.exec");
        assert_eq!(captured.message, "Blocked privileged shell command");
        assert_eq!(captured.fields.len(), 2);
        assert_eq!(captured.fields[0].key, "cmd");
        assert_eq!(captured.fields[1].key, "policy");
        assert!(rx.try_recv().is_err(), "non-audit target must be filtered");
        assert_eq!(layer.dropped_count(), 0);
    }

    #[test]
    fn bounded_channel_counts_drops_without_blocking() {
        let (layer, _rx) = AuditLayer::new(1);
        let subscriber = tracing_subscriber::registry().with(layer.clone());

        with_default(subscriber, || {
            for idx in 0..4 {
                tracing::info!(target: "audit::tool", idx, "burst event");
            }
        });

        assert!(layer.dropped_count() >= 2);
    }
}
