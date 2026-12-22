//! Check trait, scan context, findings model, scheduler and scoring.
//! See docs/SPEC.md "Scan pipeline".

mod client;
mod context;
mod finding;
mod pipeline;
mod preset;
mod recon;
mod score;

/// True when the host, or any parent domain above it, publishes DNS TXT
/// `sealant-optout` (docs/THREAT_MODEL.md). An opt-out on example.com covers
/// www.example.com and every other subdomain.
pub async fn opted_out(dns: &dyn safe_http::Dns, host: &str) -> bool {
    let host = host.trim_end_matches('.');
    if host.parse::<std::net::IpAddr>().is_ok() {
        return false;
    }
    let labels: Vec<&str> = host.split('.').collect();
    for i in 0..labels.len().saturating_sub(1) {
        let name = labels[i..].join(".");
        let opted = dns
            .records(&name, safe_http::RecordKind::Txt)
            .await
            .unwrap_or_default()
            .iter()
            .any(|t| t.trim().eq_ignore_ascii_case("sealant-optout"));
        if opted {
            return true;
        }
    }
    false
}

/// Same site, or the same site with or without a leading "www.".
pub fn same_site(a: &str, b: &str) -> bool {
    let strip = |h: &str| {
        h.trim_end_matches('.')
            .to_ascii_lowercase()
            .trim_start_matches("www.")
            .to_owned()
    };
    strip(a) == strip(b)
}

pub use client::{
    ClientSide, FirebaseConfig, FoundJwt, FoundSecret, Script, SourceMapFile, Stack, StackItem,
    SupabaseConfig, client_side,
};
pub use context::{Http, Intensity, ScanContext};
pub use finding::{
    Check, CheckError, Confidence, Family, Finding, Mode, Needs, Severity, Status, strip_query,
};
pub use pipeline::{Event, Outcome, Progress, Skip, gate, run, summary};
pub use preset::{Preset, PresetError};
pub use recon::{Page, recon};
pub use score::{Grade, grade, ship_readiness};

#[cfg(test)]
mod tests {
    use safe_http::{RecordKind, StaticDns};

    use super::*;

    #[tokio::test]
    async fn opt_out_on_a_parent_covers_subdomains() {
        let dns = StaticDns::new().record("example.com", RecordKind::Txt, "sealant-optout");
        assert!(opted_out(&dns, "example.com").await);
        assert!(opted_out(&dns, "app.www.example.com.").await);
        assert!(!opted_out(&dns, "example.org").await);
        assert!(!opted_out(&dns, "1.2.3.4").await);
        // Never asks the TLD.
        let tld = StaticDns::new().record("com", RecordKind::Txt, "sealant-optout");
        assert!(!opted_out(&tld, "example.com").await);
    }

    #[test]
    fn same_site_allows_only_www_differences() {
        assert!(same_site("example.com", "www.example.com"));
        assert!(same_site("WWW.example.com.", "example.com"));
        assert!(!same_site("attacker.example", "victim.example"));
        assert!(!same_site("example.com", "app.example.com"));
    }
}
