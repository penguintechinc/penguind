//! Shared test doubles for `penguin-module-aa` unit tests.
#![allow(dead_code)]

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use penguin_sdk::{
    Event, EventSink, HostServices, LicenseChecker, LogLevel, Logger, Metrics, MetricsError,
    SecretError, SecretStore,
};

/// In-memory [`SecretStore`] for hermetic tests.
#[derive(Default)]
pub struct InMemorySecretStore {
    values: Mutex<HashMap<String, Vec<u8>>>,
}

#[async_trait]
impl SecretStore for InMemorySecretStore {
    async fn get(&self, key: &str) -> Result<Vec<u8>, SecretError> {
        self.values
            .lock()
            .unwrap()
            .get(key)
            .cloned()
            .ok_or(SecretError::NotFound)
    }

    async fn set(&self, key: &str, value: &[u8]) -> Result<(), SecretError> {
        self.values
            .lock()
            .unwrap()
            .insert(key.to_string(), value.to_vec());
        Ok(())
    }

    async fn delete(&self, key: &str) -> Result<(), SecretError> {
        self.values
            .lock()
            .unwrap()
            .remove(key)
            .map(|_| ())
            .ok_or(SecretError::NotFound)
    }
}

/// No-op [`Logger`] for tests.
#[derive(Default)]
pub struct NoopLogger;

impl Logger for NoopLogger {
    fn log(&self, _level: LogLevel, _message: &str, _fields: &[(&str, &str)]) {}
}

/// Toggleable [`LicenseChecker`] for testing flag-off refusal and flag-on behavior.
pub struct ToggleLicenseChecker {
    enabled: AtomicBool,
}

impl ToggleLicenseChecker {
    /// Constructs a checker with initial flag state `enabled`.
    pub fn new(enabled: bool) -> Self {
        Self {
            enabled: AtomicBool::new(enabled),
        }
    }

    /// Updates the feature-flag state dynamically.
    pub fn set_enabled(&self, enabled: bool) {
        self.enabled.store(enabled, Ordering::SeqCst);
    }
}

impl LicenseChecker for ToggleLicenseChecker {
    fn feature_enabled(&self, key: &str) -> bool {
        key == crate::core::AA_FEATURE_FLAG && self.enabled.load(Ordering::SeqCst)
    }

    fn tier(&self) -> String {
        "enterprise".to_string()
    }
}

/// In-memory [`EventSink`] for tests.
#[derive(Default)]
pub struct FakeEventSink {
    events: Mutex<Vec<Event>>,
}

impl EventSink for FakeEventSink {
    fn publish(&self, event: Event) {
        self.events.lock().unwrap().push(event);
    }
}

/// Per-test Prometheus [`Metrics`] registerer.
pub struct RecordingMetrics {
    registry: prometheus::Registry,
}

impl Default for RecordingMetrics {
    fn default() -> Self {
        Self {
            registry: prometheus::Registry::new(),
        }
    }
}

impl Metrics for RecordingMetrics {
    fn register(
        &self,
        collector: Box<dyn prometheus::core::Collector>,
    ) -> Result<(), MetricsError> {
        self.registry
            .register(collector)
            .map_err(|err| MetricsError(err.to_string()))
    }
}

/// Minimal [`HostServices`] test double.
pub struct FakeHost {
    pub config: Vec<u8>,
    pub secrets: Arc<InMemorySecretStore>,
    pub logger: Arc<dyn Logger>,
    pub license: Arc<ToggleLicenseChecker>,
    pub metrics: Arc<RecordingMetrics>,
    pub data_dir: PathBuf,
    pub events: Arc<FakeEventSink>,
}

impl FakeHost {
    /// Builds a fake host with `penguind.aa` set to `flag_enabled`.
    pub fn new(data_dir: PathBuf, flag_enabled: bool) -> Self {
        Self {
            config: Vec::new(),
            secrets: Arc::new(InMemorySecretStore::default()),
            logger: Arc::new(NoopLogger),
            license: Arc::new(ToggleLicenseChecker::new(flag_enabled)),
            metrics: Arc::new(RecordingMetrics::default()),
            data_dir,
            events: Arc::new(FakeEventSink::default()),
        }
    }
}

impl HostServices for FakeHost {
    fn logger(&self) -> Arc<dyn Logger> {
        self.logger.clone()
    }

    fn secrets(&self) -> Arc<dyn SecretStore> {
        self.secrets.clone()
    }

    fn license(&self) -> Arc<dyn LicenseChecker> {
        self.license.clone()
    }

    fn metrics(&self) -> Arc<dyn Metrics> {
        self.metrics.clone()
    }

    fn config(&self) -> Vec<u8> {
        self.config.clone()
    }

    fn data_dir(&self) -> PathBuf {
        self.data_dir.clone()
    }

    fn events(&self) -> Arc<dyn EventSink> {
        self.events.clone()
    }
}
