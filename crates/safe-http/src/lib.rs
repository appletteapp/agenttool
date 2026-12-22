//! SSRF-safe outbound HTTP. Every outbound request in Sealant goes through here
//! (CLAUDE.md). Threat model: docs/THREAT_MODEL.md, "SSRF".
//!
//! - http and https only; ports 80, 443, 8080, 8443
//! - names resolved by us; every answer checked against private and reserved
//!   ranges inside reqwest's resolver hook, so the address checked is the
//!   address connected to (no DNS-rebinding window)
//! - IP-literal hosts checked before the request (they skip the resolver)
//! - redirects followed by hand, each hop re-checked, 5 at most
//! - 10 s connect, 30 s total, body caps per request

#[cfg(all(feature = "vuln-lab", not(debug_assertions)))]
compile_error!("the `vuln-lab` feature is for tests only; release builds must not enable it");

mod client;
mod dns;
mod ip;
mod policy;
pub mod proxy;

pub use client::{Client, ClientBuilder, Error, Hop, Pace, Request, Response, connect_tcp};
pub use dns::{Dns, DnsError, HickoryDns, OverlayDns, RecordKind, StaticDns};
pub use ip::is_public;
pub use policy::{Blocked, Policy, normalise_url, same_site};
pub use reqwest::{
    Method, StatusCode,
    header::{self, HeaderMap, HeaderName, HeaderValue},
};
pub use url::Url;

/// Default caps from the threat model.
pub const PAGE_CAP: usize = 10 * 1024 * 1024;
pub const ASSET_CAP: usize = 5 * 1024 * 1024;
