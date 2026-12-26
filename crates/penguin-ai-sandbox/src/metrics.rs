//! Prometheus/OTel metrics for `penguin-ai-sandbox`, registered through
//! [`penguin_sdk::Metrics`].

use prometheus::{Histogram, HistogramOpts, IntCounter, IntCounterVec, IntGauge, Opts};

use penguin_sdk::Metrics;

/// Collectors owned by the AI sandbox module.
pub struct AiSandboxMetrics {
    /// `1` when the module is running and healthy/enrolled, `0` otherwise.
    pub up: IntGauge,
    /// Sync attempts partitioned by outcome (`ok`, `not_modified`, `error`, `revoked`).
    pub sync_total: IntCounterVec,
    /// Sync request latency in seconds.
    pub sync_latency_seconds: Histogram,
    /// Current number of running sandboxes tracked by the module.
    pub running_sandboxes: IntGauge,
    /// Egress decisions partitioned by `decision` (`allowed`, `denied`).
    pub egress_decisions_total: IntCounterVec,
    /// Current number of queued audit events waiting for upload.
    pub audit_queue_depth: IntGauge,
    /// Total number of audit events dropped due to queue overflow.
    pub audit_dropped_total: IntCounter,
}

impl AiSandboxMetrics {
    /// Creates and registers all collectors with `sink`.
    ///
    /// Duplicate-registration errors are ignored so repeated test setups
    /// against a shared registry do not panic.
    pub fn register(sink: &dyn Metrics) -> Self {
        let up = IntGauge::with_opts(Opts::new(
            "penguin_ai_sandbox_up",
            "1 when the AI sandbox module is running",
        ))
        .expect("valid gauge");

        let sync_total = IntCounterVec::new(
            Opts::new(
                "penguin_ai_sandbox_sync_total",
                "Total WaddleAI policy sync attempts by outcome",
            ),
            &["outcome"],
        )
        .expect("valid counter vec");

        let sync_latency_seconds = Histogram::with_opts(HistogramOpts::new(
            "penguin_ai_sandbox_sync_latency_seconds",
            "WaddleAI policy sync round-trip latency in seconds",
        ))
        .expect("valid histogram");

        let running_sandboxes = IntGauge::with_opts(Opts::new(
            "penguin_ai_sandbox_running_sandboxes",
            "Currently running sandboxes tracked by the module",
        ))
        .expect("valid gauge");

        let egress_decisions_total = IntCounterVec::new(
            Opts::new(
                "penguin_ai_sandbox_egress_decisions_total",
                "Total sandbox egress decisions by outcome",
            ),
            &["decision"],
        )
        .expect("valid counter vec");

        let audit_queue_depth = IntGauge::with_opts(Opts::new(
            "penguin_ai_sandbox_audit_queue_depth",
            "Queued audit events awaiting upload",
        ))
        .expect("valid gauge");

        let audit_dropped_total = IntCounter::with_opts(Opts::new(
            "penguin_ai_sandbox_audit_dropped_total",
            "Audit events dropped due to bounded queue overflow",
        ))
        .expect("valid counter");

        let _ = sink.register(Box::new(up.clone()));
        let _ = sink.register(Box::new(sync_total.clone()));
        let _ = sink.register(Box::new(sync_latency_seconds.clone()));
        let _ = sink.register(Box::new(running_sandboxes.clone()));
        let _ = sink.register(Box::new(egress_decisions_total.clone()));
        let _ = sink.register(Box::new(audit_queue_depth.clone()));
        let _ = sink.register(Box::new(audit_dropped_total.clone()));

        Self {
            up,
            sync_total,
            sync_latency_seconds,
            running_sandboxes,
            egress_decisions_total,
            audit_queue_depth,
            audit_dropped_total,
        }
    }
}
