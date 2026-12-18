use anyhow::Context;
use serde::Serialize;
use tokio::sync::mpsc;

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) struct LogEntry {
    level: LogLevel,
    message: String,
}

#[derive(Serialize)]
pub(crate) struct LogNotification<'a> {
    jsonrpc: &'static str,
    method: &'static str,
    params: &'a LogEntry,
}

impl<'a> LogNotification<'a> {
    pub(crate) fn new(params: &'a LogEntry) -> Self {
        Self {
            jsonrpc: "2.0",
            method: "log",
            params,
        }
    }
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "lowercase")]
enum LogLevel {
    Debug,
    Info,
    Warn,
    Error,
    Trace,
}

impl From<log::Level> for LogLevel {
    fn from(lvl: log::Level) -> Self {
        match lvl {
            log::Level::Error => LogLevel::Error,
            log::Level::Warn => LogLevel::Warn,
            log::Level::Info => LogLevel::Info,
            log::Level::Debug => LogLevel::Debug,
            log::Level::Trace => LogLevel::Trace,
        }
    }
}

/// Initialize the logger forwarding log events to the plugin's writer task.
pub async fn init(sender: mpsc::UnboundedSender<LogEntry>) -> Result<(), anyhow::Error> {
    trace::init(sender).context("initializing tracing logger")
}

#[cfg(test)]
pub(crate) fn test_layer<S>(
    sender: mpsc::UnboundedSender<LogEntry>,
) -> impl tracing_subscriber::Layer<S>
where
    S: tracing::Subscriber,
{
    trace::test_layer(sender)
}

mod trace {
    use super::*;
    use tracing::Level;
    use tracing_subscriber::Layer;
    use tracing_subscriber::prelude::*;

    /// Initialize the logger forwarding log events to the passed-in channel.
    pub fn init(
        sender: mpsc::UnboundedSender<LogEntry>,
    ) -> Result<(), tracing_subscriber::util::TryInitError> {
        let filter = tracing_subscriber::filter::EnvFilter::builder()
            .with_default_directive(tracing_subscriber::filter::LevelFilter::INFO.into())
            .with_env_var("CLN_PLUGIN_LOG")
            .from_env_lossy();

        tracing_subscriber::registry()
            .with(filter)
            .with(LoggingLayer::new(sender))
            .try_init()?;

        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn test_layer<S>(
        sender: mpsc::UnboundedSender<LogEntry>,
    ) -> impl tracing_subscriber::Layer<S>
    where
        S: tracing::Subscriber,
    {
        LoggingLayer::new(sender)
    }

    struct LoggingLayer {
        sender: mpsc::UnboundedSender<LogEntry>,
    }
    impl LoggingLayer {
        fn new(sender: mpsc::UnboundedSender<LogEntry>) -> Self {
            LoggingLayer { sender }
        }
    }

    impl<S> Layer<S> for LoggingLayer
    where
        S: tracing::Subscriber,
    {
        fn on_event(
            &self,
            event: &tracing::Event<'_>,
            _ctx: tracing_subscriber::layer::Context<'_, S>,
        ) {
            let mut extractor = LogExtract::default();
            event.record(&mut extractor);

            let message = match (extractor.msg, extractor.fields.is_empty()) {
                (Some(msg), false) => format!("{msg} [{}]", extractor.fields.join(", ")),
                (Some(msg), true) => msg,
                (None, false) => format!("[{}]", extractor.fields.join(", ")),
                (None, true) => return,
            };

            let level = event.metadata().level().into();
            if let Err(err) = self.sender.send(LogEntry { level, message }) {
                // The writer task is gone, most likely because the
                // runtime is shutting down. We must not panic, and we
                // must not silently drop the message, so write it to
                // stderr: stdout is the JSON-RPC channel to
                // lightningd.
                let entry = err.0;
                eprintln!("{:?}: {}", entry.level, entry.message);
            }
        }
    }

    impl From<&Level> for LogLevel {
        fn from(l: &Level) -> LogLevel {
            match l {
                &Level::DEBUG => LogLevel::Debug,
                &Level::ERROR => LogLevel::Error,
                &Level::INFO => LogLevel::Info,
                &Level::WARN => LogLevel::Warn,
                &Level::TRACE => LogLevel::Trace,
            }
        }
    }

    /// Extracts the message from the visitor
    #[derive(Default)]
    struct LogExtract {
        msg: Option<String>,
        fields: Vec<String>,
    }

    impl LogExtract {
        fn record_quoted(&mut self, field_name: &str, value: String) {
            if field_name == "message" {
                self.msg = Some(value);
            } else if !is_log_metadata_field(field_name) {
                self.fields.push(format!("{field_name}=\"{value}\""));
            }
        }

        fn record_unquoted(&mut self, field_name: &str, value: impl std::fmt::Display) {
            if field_name == "message" {
                self.msg = Some(value.to_string());
            } else if !is_log_metadata_field(field_name) {
                self.fields.push(format!("{field_name}={value}"));
            }
        }
    }

    impl tracing::field::Visit for LogExtract {
        fn record_f64(&mut self, field: &tracing::field::Field, value: f64) {
            self.record_unquoted(field.name(), value);
        }

        fn record_i64(&mut self, field: &tracing::field::Field, value: i64) {
            self.record_unquoted(field.name(), value);
        }

        fn record_u64(&mut self, field: &tracing::field::Field, value: u64) {
            self.record_unquoted(field.name(), value);
        }

        fn record_i128(&mut self, field: &tracing::field::Field, value: i128) {
            self.record_unquoted(field.name(), value);
        }

        fn record_u128(&mut self, field: &tracing::field::Field, value: u128) {
            self.record_unquoted(field.name(), value);
        }

        fn record_bool(&mut self, field: &tracing::field::Field, value: bool) {
            self.record_unquoted(field.name(), value);
        }

        fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
            self.record_quoted(field.name(), value.to_owned());
        }

        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            self.record_quoted(field.name(), format!("{value:?}"));
        }
    }

    fn is_log_metadata_field(name: &str) -> bool {
        matches!(
            name,
            "log.target" | "log.module_path" | "log.file" | "log.line"
        )
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// The writer task may be gone by the time an event is
        /// emitted, e.g., during shutdown. The `send` then fails with
        /// a `SendError`, but logging must never panic: the entry
        /// must be written to stderr instead.
        #[test]
        fn test_logging_layer_with_dropped_writer() {
            let (sender, receiver) = mpsc::unbounded_channel::<LogEntry>();
            drop(receiver); // Simulate the writer task having exited.

            let subscriber = tracing_subscriber::registry().with(LoggingLayer::new(sender));
            tracing::subscriber::with_default(subscriber, || {
                tracing::info!("this must not panic");
            });
        }

        #[test]
        fn test_logging_layer_structured_event_without_message() {
            let (sender, mut receiver) = mpsc::unbounded_channel::<LogEntry>();
            let subscriber = tracing_subscriber::registry().with(LoggingLayer::new(sender));

            tracing::subscriber::with_default(subscriber, || {
                tracing::info!(peer_id = "alice", amount = 1000);
            });

            let entry = receiver
                .try_recv()
                .expect("structured tracing event without message field was dropped");
            assert_eq!(entry.message, r#"[peer_id="alice", amount=1000]"#);
        }

        #[test]
        fn test_logging_layer_field_quoting() {
            let (sender, mut receiver) = mpsc::unbounded_channel::<LogEntry>();
            let subscriber = tracing_subscriber::registry().with(LoggingLayer::new(sender));

            let url = "ws://127.0.0.1:37473";
            tracing::subscriber::with_default(subscriber, || {
                tracing::info!(
                    peer = "alice",
                    url = %url,
                    count = 3,
                    ratio = 1.5,
                    ok = true,
                    "hello"
                );
            });

            let entry = receiver.try_recv().unwrap();
            assert_eq!(
                entry.message,
                r#"hello [peer="alice", url="ws://127.0.0.1:37473", count=3, ratio=1.5, ok=true]"#
            );
        }

        #[tokio::test]
        async fn test_logging_init_twice_returns_err_instead_of_panicking() {
            let (tx1, _rx1) = mpsc::unbounded_channel::<LogEntry>();
            let (tx2, _rx2) = mpsc::unbounded_channel::<LogEntry>();

            crate::logging::init(tx1).await.unwrap();
            assert!(crate::logging::init(tx2).await.is_err());
        }
    }
}
