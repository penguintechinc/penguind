//! Sends a plugin process's `tracing` events to the host's logger. A plugin
//! has no other place to write them: nothing reads its own output.

use std::fmt::Write as _;
use std::sync::Arc;

use tracing::field::{Field, Visit};
use tracing::{Level, Subscriber};
use tracing_subscriber::Layer;
use tracing_subscriber::layer::{Context, SubscriberExt};
use tracing_subscriber::util::SubscriberInitExt;

use crate::host::{LogLevel, Logger};

/// Crates that carry the log requests themselves; forwarding their events
/// would make each request cause another.
const TRANSPORT: &[&str] = &["h2", "hyper", "hyper_util", "tonic", "tower"];

/// The message and fields of one event.
#[derive(Default)]
struct Fields {
    message: String,
    rest: Vec<(&'static str, String)>,
}

impl Visit for Fields {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            // Writing to a string cannot fail.
            let _ = write!(self.message, "{value:?}");
        } else {
            self.rest.push((field.name(), format!("{value:?}")));
        }
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            self.message.push_str(value);
        } else {
            self.rest.push((field.name(), value.to_string()));
        }
    }
}

/// Forwards `INFO` and above to the host.
struct HostLog {
    logger: Arc<dyn Logger>,
}

impl<S: Subscriber> Layer<S> for HostLog {
    fn on_event(&self, event: &tracing::Event<'_>, _ctx: Context<'_, S>) {
        let meta = event.metadata();
        let origin = meta.target().split("::").next().unwrap_or_default();
        if *meta.level() > Level::INFO || TRANSPORT.contains(&origin) {
            return;
        }
        let level = match *meta.level() {
            Level::ERROR => LogLevel::Error,
            Level::WARN => LogLevel::Warn,
            _ => LogLevel::Info,
        };
        let mut fields = Fields::default();
        event.record(&mut fields);
        let rest: Vec<(&str, &str)> = fields.rest.iter().map(|(k, v)| (*k, v.as_str())).collect();
        self.logger.log(level, &fields.message, &rest);
    }
}

/// Makes `logger` the destination of this process's `tracing` events, unless
/// the plugin has already chosen one.
pub(crate) fn install(logger: Arc<dyn Logger>) {
    if tracing_subscriber::registry()
        .with(HostLog { logger })
        .try_init()
        .is_err()
    {
        tracing::debug!("the plugin set up its own logging");
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    type Line = (LogLevel, String, Vec<(String, String)>);

    #[derive(Default)]
    struct Recorder(Mutex<Vec<Line>>);

    impl Logger for Recorder {
        fn log(&self, level: LogLevel, message: &str, fields: &[(&str, &str)]) {
            let fields = fields
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect();
            let line = (level, message.to_string(), fields);
            self.0.lock().unwrap().push(line);
        }
    }

    #[test]
    fn events_reach_the_host_logger_with_their_fields() {
        let recorder = Arc::new(Recorder::default());
        let layer = HostLog {
            logger: recorder.clone(),
        };
        let subscriber = tracing_subscriber::registry().with(layer);
        tracing::subscriber::with_default(subscriber, || {
            tracing::warn!(error = "disk full", count = 2, "cannot save");
            tracing::debug!("too detailed");
            tracing::error!(target: "h2::codec", "transport noise");
        });
        let lines = recorder.0.lock().unwrap();
        let fields = vec![
            ("error".to_string(), "disk full".to_string()),
            ("count".to_string(), "2".to_string()),
        ];
        assert_eq!(
            *lines,
            [(LogLevel::Warn, "cannot save".to_string(), fields)]
        );
    }
}
