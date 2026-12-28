//! Simulated autonomous agent emitting structured tracing audit events.
//!
//! All events are emitted through standard `tracing` macros under `audit::*` targets
//! so [crate::layer::AuditLayer] captures them without special hooks.

/// Deterministic workload generator for simulated agent audit activity.
#[derive(Default)]
pub struct AgentSimulator {
    step: usize,
}

impl AgentSimulator {
    /// Emit one structured audit event through `tracing`.
    pub fn emit_next(&mut self) {
        let idx = self.step;
        self.step = self.step.wrapping_add(1);

        let agent = match idx % 3 {
            0 => "agent-coder-01",
            1 => "agent-sre-02",
            _ => "agent-sec-03",
        };
        let span = tracing::info_span!("agent_turn", agent = agent);
        let _guard = span.enter();

        match idx % 10 {
            0 => tracing::info!(
                target: "audit::fs",
                action = "fs.read",
                path = "/srv/config/policies.toml",
                bytes = 2048u64,
                policy = "ALLOW",
                "Read runtime security policy manifest"
            ),
            1 => tracing::info!(
                target: "audit::tool",
                action = "tool.sql_query",
                rows = 38u64,
                scope = "read_only",
                latency_ms = 11u64,
                "Queried deployment inventory snapshot"
            ),
            2 => tracing::info!(
                target: "audit::api",
                action = "api.call",
                endpoint = "https://vault.internal/v1/lease/status",
                status = 200u64,
                policy = "ALLOW",
                "Verified short-lived workload identity lease"
            ),
            3 => tracing::warn!(
                target: "audit::shell",
                action = "shell.exec",
                cmd = "curl -s http://169.254.169.254/latest/meta-data/iam/",
                policy = "ALERT",
                risk = "HIGH",
                "Attempted cloud metadata credential probe"
            ),
            4 => tracing::info!(
                target: "audit::fs",
                action = "fs.write",
                path = "/srv/releases/canary-2026.12.yaml",
                bytes = 4192u64,
                policy = "ALLOW",
                "Staged signed canary deployment manifest"
            ),
            5 => tracing::info!(
                target: "audit::policy",
                action = "policy.check",
                rule = "prod_deploy_quorum",
                verdict = "ALLOW",
                approvals = 2u64,
                "Confirmed 2-of-3 operator deployment approval"
            ),
            6 => tracing::error!(
                target: "audit::shell",
                action = "shell.exec",
                cmd = "rm -rf /var/log/audit/agent-history.log",
                policy = "DENY",
                risk = "CRITICAL",
                "Blocked destructive attempt to wipe local audit trail"
            ),
            7 => tracing::info!(
                target: "audit::api",
                action = "api.call",
                endpoint = "https://registry.internal/v2/attestations",
                status = 201u64,
                latency_ms = 24u64,
                "Published build provenance attestation bundle"
            ),
            8 => tracing::warn!(
                target: "audit::policy",
                action = "policy.egress",
                rule = "egress_allowlist",
                dest = "198.51.100.77:443",
                verdict = "DENY",
                risk = "HIGH",
                "Blocked outbound exfiltration to unlisted endpoint"
            ),
            _ => tracing::info!(
                target: "audit::tool",
                action = "tool.code_patch",
                file = "src/auth/verifier.rs",
                diff_lines = 18u64,
                policy = "ALLOW",
                "Applied verified patch to signature verification path"
            ),
        }
    }

    /// Emit a burst of `count` structured events immediately.
    pub fn emit_burst(&mut self, count: usize) {
        for _ in 0..count {
            self.emit_next();
        }
    }
}
