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
        self.hit(key);
        !self.blocked(key)
    }

    /// True when `key` is over its limit, without counting an attempt.
    pub fn blocked(&self, key: &str) -> bool {
        let Ok(m) = self.hits.lock() else {
            return true;
        };
        m.get(key)
            .is_some_and(|(start, n)| start.elapsed() < self.every && *n > self.max)
    }

    /// Counts one attempt (for example a failed password).
    pub fn hit(&self, key: &str) {
        let Ok(mut m) = self.hits.lock() else {
            return;
        };
        let now = Instant::now();
        if m.len() >= MAX_KEYS {
            m.retain(|_, (start, _)| now.duration_since(*start) < self.every);
            // Still full of live keys: start over rather than grow without bound.
            if m.len() >= MAX_KEYS {
                m.clear();
            }
        }
        let e = m.entry(key.to_owned()).or_insert((now, 0));
        if now.duration_since(e.0) >= self.every {
            *e = (now, 0);
        }
        e.1 += 1;
    }
}

/// Most keys a window tracks before it evicts.
const MAX_KEYS: usize = 100_000;

pub struct Limits {
    /// Failed password sign-ins per (address, network): 10 an hour. Keyed on
    /// both, so nobody can lock an address out from their own network
    /// (security review M3, finding 9).
    pub failed_logins: Window,
    /// Emails sent per (address, network): 5 an hour.
    pub sends: Window,
    /// Emails sent to one address from anywhere: 20 a day, against mail bombing.
    pub sends_per_address: Window,
    /// Any auth request per IP prefix: 30 per 10 minutes.
    pub per_ip: Window,
    /// "Ask about this report" and key tests, per user: 30 an hour.
    pub ask: Window,
    /// Re-running a report's AI pass, per user or guest: 5 an hour.
    pub rerun: Window,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            failed_logins: Window::new(10, Duration::from_secs(3600)),
            sends: Window::new(5, Duration::from_secs(3600)),
            sends_per_address: Window::new(20, Duration::from_secs(86_400)),
            per_ip: Window::new(30, Duration::from_secs(600)),
            ask: Window::new(30, Duration::from_secs(3600)),
            rerun: Window::new(5, Duration::from_secs(3600)),
        }
    }
}

impl Limits {
    /// Everything generous, so tests exercise logic rather than throttling.
    #[cfg(test)]
    pub fn relaxed() -> Self {
        let w = || Window::new(10_000, Duration::from_secs(60));
        Self {
            failed_logins: w(),
            sends: w(),
            sends_per_address: w(),
            per_ip: w(),
            ask: w(),
            rerun: w(),
        }
    }
}

pub const SLOW_DOWN: &str = "Too many attempts. Wait a few minutes and try again.";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failures_block_without_counting_the_check() {
        let w = Window::new(2, Duration::from_secs(60));
        assert!(!w.blocked("k"));
        w.hit("k");
        w.hit("k");
        assert!(!w.blocked("k"), "two failures are allowed");
        w.hit("k");
        assert!(w.blocked("k"));
        assert!(!w.blocked("other"));
    }

    #[test]
    fn window_allows_up_to_max_then_refuses() {
        let w = Window::new(2, Duration::from_secs(60));
        assert!(w.allow("a"));
        assert!(w.allow("a"));
        assert!(!w.allow("a"));
        assert!(w.allow("b"));
    }
}
