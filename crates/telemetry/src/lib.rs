//! JSON logs with secret-looking fields redacted (docs/THREAT_MODEL.md,
//! "Secrets in our own logs"). Only event fields are written; span fields
//! (request URIs and the like) are left out.

use std::fmt;

use serde_json::{Map, Value};
use tracing::{
    Event, Subscriber,
    field::{Field, Visit},
};
use tracing_subscriber::{
    EnvFilter,
    fmt::{FmtContext, FormatEvent, FormatFields, format::Writer},
    registry::LookupSpan,
};

const SENSITIVE: [&str; 15] = [
    "authorization",
    // x-api-key, x-goog-api-key and similar provider headers (M4).
    "api-key",
    "master",
    "cookie",
    "api_key",
    "apikey",
    "password",
    "token",
    "secret",
    "set-cookie",
    "code",
    "verifier",
    "state",
    "totp",
    "recovery",
];

pub fn is_sensitive(field: &str) -> bool {
    let f = field.to_ascii_lowercase();
    SENSITIVE.iter().any(|s| f.contains(s))
}

struct Fields(Map<String, Value>);

impl Fields {
    fn put(&mut self, field: &Field, value: Value) {
        let v = if is_sensitive(field.name()) {
            Value::from("[redacted]")
        } else {
            value
        };
        self.0.insert(field.name().to_owned(), v);
    }
}

impl Visit for Fields {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        self.put(field, Value::from(format!("{value:?}")));
    }
    fn record_str(&mut self, field: &Field, value: &str) {
        self.put(field, Value::from(value));
    }
    fn record_i64(&mut self, field: &Field, value: i64) {
        self.put(field, Value::from(value));
    }
    fn record_u64(&mut self, field: &Field, value: u64) {
        self.put(field, Value::from(value));
    }
    fn record_bool(&mut self, field: &Field, value: bool) {
        self.put(field, Value::from(value));
    }
}

pub struct RedactingJson;

impl<S, N> FormatEvent<S, N> for RedactingJson
where
    S: Subscriber + for<'a> LookupSpan<'a>,
    N: for<'a> FormatFields<'a> + 'static,
{
    fn format_event(&self, _ctx: &FmtContext<'_, S, N>, mut w: Writer<'_>, event: &Event<'_>) -> fmt::Result {
        let mut f = Fields(Map::new());
        event.record(&mut f);
        let meta = event.metadata();
        let line = serde_json::json!({
            "ts_ms": now_ms(),
            "level": meta.level().as_str(),
            "target": meta.target(),
            "fields": f.0,
        });
        writeln!(w, "{line}")
    }
}

fn now_ms() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

/// Installs the global subscriber. Filter from RUST_LOG, default `info`.
pub fn init() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .event_format(RedactingJson)
        .init();
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use tracing_subscriber::fmt::MakeWriter;

    use super::*;

    #[derive(Clone, Default)]
    struct Buf(Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for Buf {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0
                .lock()
                .map_err(|_| std::io::Error::other("poisoned"))?
                .extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl<'a> MakeWriter<'a> for Buf {
        type Writer = Buf;
        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    #[test]
    fn sensitive_fields_are_redacted() {
        let buf = Buf::default();
        let sub = tracing_subscriber::fmt()
            .event_format(RedactingJson)
            .with_writer(buf.clone())
            .finish();
        tracing::subscriber::with_default(sub, || {
            tracing::info!(
                authorization = "Bearer sk-live-1",
                api_key = "sk-ant-x",
                session_token = "t",
                password = "hunter2",
                cookie = "sid=1",
                host = "example.com",
                "scan started"
            );
        });
        let out = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
        for secret in ["sk-live-1", "sk-ant-x", "hunter2", "sid=1", "\"t\""] {
            assert!(!out.contains(secret), "{secret} leaked: {out}");
        }
        assert!(out.contains("example.com") && out.contains("scan started"));
    }
}
