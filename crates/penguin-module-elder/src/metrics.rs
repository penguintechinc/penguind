//! Prometheus collectors for the `elder` module:
//! - `elder_api_requests_total`
//! - `elder_api_errors_total`
//! - `elder_up`

use penguin_sdk::{Metrics, MetricsError};
use prometheus::{Counter, Gauge, Opts};

const NAMESPACE: &str = "elder";

/// Prometheus collectors registered by [`crate::ElderModule::init`].
pub struct ElderMetrics {
    /// Incremented on every Elder API request issued by this module.
    pub api_requests_total: Counter,
    /// Incremented whenever an Elder API request fails.
    pub api_errors_total: Counter,
    /// Running state of the `elder` module (1 = running, 0 = stopped).
    pub up: Gauge,
}

/// Builds and registers one collector, mapping failures to [`MetricsError`].
fn register_counter(
    registerer: &dyn Metrics,
    name: &str,
    help: &str,
) -> Result<Counter, MetricsError> {
    let counter = Counter::with_opts(Opts::new(name, help).namespace(NAMESPACE))
        .map_err(|err| MetricsError(err.to_string()))?;
    registerer.register(Box::new(counter.clone()))?;
    Ok(counter)
}

impl ElderMetrics {
    /// Registers all collectors with `registerer`.
    pub fn register(registerer: &dyn Metrics) -> Result<Self, MetricsError> {
        let api_requests_total = register_counter(
            registerer,
            "api_requests_total",
            "Total number of requests sent by elder to the Elder API",
        )?;
        let api_errors_total = register_counter(
            registerer,
            "api_errors_total",
            "Total number of failed elder requests to the Elder API",
        )?;
        let up = Gauge::with_opts(
            Opts::new(
                "up",
                "Whether the elder module is running (1 = running, 0 = stopped)",
            )
            .namespace(NAMESPACE),
        )
        .map_err(|err| MetricsError(err.to_string()))?;
        registerer.register(Box::new(up.clone()))?;
        Ok(Self {
            api_requests_total,
            api_errors_total,
            up,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    struct RecordingRegisterer {
        registry: prometheus::Registry,
        names: Mutex<Vec<String>>,
    }

    impl Metrics for RecordingRegisterer {
        /// Test double: registers into a private registry and records the name.
        fn register(
            &self,
            collector: Box<dyn prometheus::core::Collector>,
        ) -> Result<(), MetricsError> {
            let desc = collector.desc()[0].fq_name.clone();
            self.registry
                .register(collector)
                .map_err(|err| MetricsError(err.to_string()))?;
            self.names.lock().unwrap().push(desc);
            Ok(())
        }
    }

    /// The three expected series are registered and usable.
    #[test]
    fn registers_expected_prometheus_metric_names() {
        let reg = RecordingRegisterer {
            registry: prometheus::Registry::new(),
            names: Mutex::new(Vec::new()),
        };
        let metrics = ElderMetrics::register(&reg).expect("register succeeds");
        let names = reg.names.lock().unwrap().clone();
        for want in [
            "elder_api_requests_total",
            "elder_api_errors_total",
            "elder_up",
        ] {
            assert!(names.contains(&want.to_string()), "{want}");
        }
        metrics.api_requests_total.inc();
        metrics.api_errors_total.inc();
        metrics.up.set(1.0);
        assert_eq!(metrics.api_requests_total.get(), 1.0);
        assert_eq!(metrics.up.get(), 1.0);
    }
}
