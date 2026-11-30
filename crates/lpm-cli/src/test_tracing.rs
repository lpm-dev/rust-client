/// Run `f` with `subscriber` as this thread's default dispatcher.
///
/// While only one dispatcher exists, tracing registers a callsite through the
/// registering thread's own dispatcher, so a callsite first reached by a
/// concurrent test without a subscriber stays disabled for this one. A second
/// live dispatcher makes registration consult every subscriber.
pub(crate) fn with_default<S, T>(subscriber: S, f: impl FnOnce() -> T) -> T
where
    S: tracing::Subscriber + Send + Sync + 'static,
{
    let _registration = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());
    tracing::subscriber::with_default(subscriber, f)
}

/// What `f` returns, and every event this crate logs while it runs, at any
/// level, as plain text.
pub(crate) fn captured_logs<T>(f: impl FnOnce() -> T) -> (T, String) {
    use tracing_subscriber::Layer as _;
    use tracing_subscriber::layer::SubscriberExt as _;

    let buffer = CapturedLogs::default();
    let layer = tracing_subscriber::fmt::layer()
        .with_ansi(false)
        .without_time()
        .with_writer(buffer.clone())
        .with_filter(
            tracing_subscriber::filter::Targets::new()
                .with_target(env!("CARGO_CRATE_NAME"), tracing::Level::TRACE),
        );
    let value = with_default(tracing_subscriber::registry().with(layer), f);
    let logs = String::from_utf8(buffer.0.lock().expect("log buffer poisoned").clone())
        .expect("logs are UTF-8");
    (value, logs)
}

#[derive(Clone, Default)]
struct CapturedLogs(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for CapturedLogs {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .expect("log buffer poisoned")
            .extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'writer> tracing_subscriber::fmt::MakeWriter<'writer> for CapturedLogs {
    type Writer = Self;

    fn make_writer(&'writer self) -> Self::Writer {
        self.clone()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tracing_subscriber::layer::SubscriberExt as _;

    struct CountEvents(Arc<AtomicUsize>);

    impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for CountEvents {
        fn on_event(&self, _: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn shared_event() {
        tracing::info!(target: "lpm_test_tracing", "shared");
    }

    #[test]
    fn subscriber_sees_callsites_first_reached_on_another_thread() {
        let events = Arc::new(AtomicUsize::new(0));
        let subscriber = tracing_subscriber::registry().with(CountEvents(Arc::clone(&events)));
        super::with_default(subscriber, || {
            std::thread::spawn(shared_event).join().unwrap();
            shared_event();
        });
        assert_eq!(events.load(Ordering::Relaxed), 1);
    }
}
