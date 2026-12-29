//! Non-blocking tracing layer that captures structured audit events.
//!
//! Only events whose target begins with [AUDIT_TARGET_PREFIX] are recorded so
//! internal runtime, HTTP, and simulator diagnostics never recurse into the
//! audit log.

use crate::event::{AuditEvent, AuditField, AuditLevel, BoundedText, MAX_FIELDS};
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
    span::{Attributes, Id, Record},
    Event, Subscriber,
};
use tracing_subscriber::{layer::Context, registry::LookupSpan, Layer};

/// Target prefix captured by [AuditLayer].
pub const AUDIT_TARGET_PREFIX: &str = "audit";

/// Span metadata stored in `tracing_subscriber` span extensions.
#[derive(Clone, Debug, Default)]
struct SpanMetadata {
    agent: Option<BoundedText>,
}

/// Non-blocking tracing layer forwarding structured audit events over a bounded channel.
#[derive(Clone)]
pub struct AuditLayer {
    sender: mpsc::Sender<AuditEvent>,
    next_seq: Arc<AtomicU64>,
    dropped: Arc<AtomicU64>,
}

impl AuditLayer {
    /// Create a new [AuditLayer] backed by a bounded channel of `capacity` events.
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

    /// Resolve the nearest enclosing span's `agent` attribute, if any.
    fn enclosing_agent<S>(event: &Event<'_>, ctx: &Context<'_, S>) -> Option<BoundedText>
    where
        S: Subscriber + for<'a> LookupSpan<'a>,
    {
        ctx.event_scope(event)?.find_map(|span| {
            span.extensions()
                .get::<SpanMetadata>()
                .and_then(|ext| ext.agent.clone())
        })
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
            if let Some(agent) = visitor.agent {
                span.extensions_mut()
                    .replace(SpanMetadata { agent: Some(agent) });
            }
        }
    }

    fn on_record(&self, id: &Id, values: &Record<'_>, ctx: Context<'_, S>) {
        if let Some(span) = ctx.span(id) {
            let mut visitor = SpanVisitor::default();
            values.record(&mut visitor);
            if let Some(agent) = visitor.agent {
                span.extensions_mut()
                    .replace(SpanMetadata { agent: Some(agent) });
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

        let agent = visitor
            .agent
            .or_else(|| Self::enclosing_agent(event, &ctx))
            .unwrap_or_else(|| BoundedText::from("system"));
        let action = visitor.action.unwrap_or_else(|| {
            BoundedText::from(target.strip_prefix("audit::").unwrap_or("event"))
        });

        visitor.fields.sort_by(|a, b| a.key.cmp(&b.key));
        visitor.fields.truncate(MAX_FIELDS);

        let record = AuditEvent {
            seq: self.next_seq.fetch_add(1, Ordering::Relaxed),
            timestamp_ms: Utc::now().timestamp_millis(),
            level: AuditLevel::from(meta.level()),
            target: BoundedText::from(target),
            agent,
            action,
            message: visitor.message,
            fields: visitor.fields,
        };

        // Never block the thread emitting a tracing event.
        if self.sender.try_send(record).is_err() {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Visitor extracting the `agent` attribute from tracing spans.
#[derive(Default)]
struct SpanVisitor {
    agent: Option<BoundedText>,
}

impl Visit for SpanVisitor {
    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "agent" {
            self.agent = Some(BoundedText::from(value));
        }
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        if field.name() == "agent" {
            self.agent = Some(BoundedText::from_debug(value));
        }
    }
}

/// Visitor extracting structured fields from a tracing event.
#[derive(Default)]
struct EventVisitor {
    agent: Option<BoundedText>,
    action: Option<BoundedText>,
    message: BoundedText,
    fields: Vec<AuditField>,
}

impl EventVisitor {
    /// Route a visited tracing attribute into either a dedicated field or sorted metadata.
    fn record_field(&mut self, name: &str, value: BoundedText) {
        match name {
            "message" => self.message = value,
            "agent" => self.agent = Some(value),
            "action" => self.action = Some(value),
            _ if self.fields.len() < MAX_FIELDS => {
                self.fields.push(AuditField::new(name, value));
            }
            _ => {}
        }
    }
}

impl Visit for EventVisitor {
    fn record_str(&mut self, field: &Field, value: &str) {
        self.record_field(field.name(), BoundedText::from(value));
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.record_field(field.name(), BoundedText::new(value.to_string()));
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        self.record_field(field.name(), BoundedText::new(value.to_string()));
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.record_field(field.name(), BoundedText::new(value.to_string()));
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        self.record_field(field.name(), BoundedText::from_debug(value));
    }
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
        assert_eq!(&*captured.agent, "ops-bot-7");
        assert_eq!(&*captured.action, "shell.exec");
        assert_eq!(&*captured.message, "Blocked privileged shell command");
        assert_eq!(captured.fields.len(), 2);
        assert_eq!(&*captured.fields[0].key, "cmd");
        assert_eq!(&*captured.fields[1].key, "policy");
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

    #[test]
    fn captures_late_recorded_span_agent() {
        let (layer, mut rx) = AuditLayer::new(16);
        let subscriber = tracing_subscriber::registry().with(layer);

        with_default(subscriber, || {
            let span = tracing::info_span!("turn", agent = tracing::field::Empty);
            let _entered = span.enter();
            span.record("agent", "late-bot-9");
            tracing::info!(target: "audit::tool", action = "tool.run", "ran after record");
        });

        let captured = rx.try_recv().expect("captured audit event");
        assert_eq!(&*captured.agent, "late-bot-9");
    }
}
