//! In-memory fixed-window limits for sign-in, sign-up, email links and
//! second factors, per IP prefix and per email address (docs/THREAT_MODEL.md
//! "Account takeover"). Per process: a restart resets them, which is fine for
//! brute-force throttling. Shared limits that must survive live in Postgres.

use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};

pub struct Window {
    max: u32,
    every: Duration,
    hits: Mutex<HashMap<String, (Instant, u32)>>,
}

impl Window {
    pub fn new(max: u32, every: Duration) -> Self {
        Self {
            max,
            every,
            hits: Mutex::new(HashMap::new()),
        }
    }

    /// Counts one attempt; false when `key` is over its limit.
    pub fn allow(&self, key: &str) -> bool {
        let Ok(mut m) = self.hits.lock() else {
            return false;
        };
        let now = Instant::now();
        if m.len() > 100_000 {
            m.retain(|_, (start, _)| now.duration_since(*start) < self.every);
        }
        let e = m.entry(key.to_owned()).or_insert((now, 0));
        if now.duration_since(e.0) >= self.every {
            *e = (now, 0);
        }
        e.1 += 1;
        e.1 <= self.max
    }
}

pub struct Limits {
    /// Password and email-link sign-ins per address: 10 an hour.
    pub per_email: Window,
    /// Any auth request per IP prefix: 30 per 10 minutes.
    pub per_ip: Window,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            per_email: Window::new(10, Duration::from_secs(3600)),
            per_ip: Window::new(30, Duration::from_secs(600)),
        }
    }
}

pub const SLOW_DOWN: &str = "Too many attempts. Wait a few minutes and try again.";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn window_allows_up_to_max_then_refuses() {
        let w = Window::new(2, Duration::from_secs(60));
        assert!(w.allow("a"));
        assert!(w.allow("a"));
        assert!(!w.allow("a"));
        assert!(w.allow("b"));
    }
}
