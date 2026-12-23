//! What may be fetched. Messages are shown to users as-is.

use std::{
    collections::{HashMap, HashSet},
    net::IpAddr,
};

use url::{Host, Url};

use crate::ip::is_public;

pub const ALLOWED_PORTS: [u16; 4] = [80, 443, 8080, 8443];

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Blocked {
    #[error("That isn't a valid web address.")]
    Invalid,
    #[error("Only http and https addresses can be scanned.")]
    Scheme,
    #[error("That port can't be scanned. Use 80, 443, 8080 or 8443.")]
    Port,
    #[error("Addresses with a user name or password can't be scanned.")]
    Credentials,
    #[error("That name is reserved for local networks.")]
    LocalName,
    #[error("That address points to a private network.")]
    PrivateAddress,
    #[error("We couldn't find that domain.")]
    NoSuchHost,
}

/// Parse and normalise user input: add a scheme if missing, IDN to punycode and
/// numeric IPv4 forms to dotted quads (both by the WHATWG parser), drop the
/// fragment and a trailing dot.
pub fn normalise_url(input: &str) -> Result<Url, Blocked> {
    let input = input.trim();
    if input.is_empty() || input.len() > 2048 {
        return Err(Blocked::Invalid);
    }
    let with_scheme = if input.contains("://") {
        input.to_owned()
    } else {
        format!("https://{input}")
    };
    let mut url = Url::parse(&with_scheme).map_err(|_| Blocked::Invalid)?;
    url.set_fragment(None);
    if let Some(Host::Domain(d)) = url.host()
        && let Some(stripped) = d.strip_suffix('.')
    {
        let stripped = stripped.to_owned();
        url.set_host(Some(&stripped)).map_err(|_| Blocked::Invalid)?;
    }
    Ok(url)
}

fn local_name(host: &str) -> bool {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    if !h.contains('.') {
        return true; // single label: intranet or container names like "postgres"
    }
    [
        "localhost",
        "local",
        "internal",
        "home.arpa",
        "lan",
        "intranet",
        "corp",
        "localdomain",
    ]
    .iter()
    .any(|tld| h == *tld || h.ends_with(&format!(".{tld}")))
        || h == "metadata.google.internal"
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

#[derive(Debug, Clone, Default)]
pub struct Policy {
    /// Exact vuln-lab host -> ports that may reach loopback. Tests only.
    #[cfg(feature = "vuln-lab")]
    lab: HashMap<String, HashSet<u16>>,
    /// Exact operator-configured internal services (a self-hosted Ollama):
    /// host -> ports that may reach private addresses. Set from server config
    /// only, never from user input, and only on that service's own client.
    internal: HashMap<String, HashSet<u16>>,
}

impl Policy {
    /// Lets this one host and port reach a private address. For a client that
    /// talks only to an internal service the operator configured.
    pub fn allow_internal_service(&mut self, host: &str, port: u16) {
        self.internal
            .entry(host.to_ascii_lowercase())
            .or_default()
            .insert(port);
    }

    #[cfg(feature = "vuln-lab")]
    pub fn allow_lab_target(&mut self, host: &str, port: u16) {
        self.lab
            .entry(host.to_ascii_lowercase())
            .or_default()
            .insert(port);
    }

    #[cfg(feature = "vuln-lab")]
    fn lab_ports(&self, host: &str) -> Option<&HashSet<u16>> {
        self.lab.get(&host.to_ascii_lowercase())
    }

    #[cfg(not(feature = "vuln-lab"))]
    fn lab_ports(&self, _host: &str) -> Option<&std::collections::HashSet<u16>> {
        None
    }

    /// Checks scheme, credentials, host name and port. IP-literal hosts are
    /// checked here too, because they never reach the resolver.
    pub fn check_url(&self, url: &Url) -> Result<(), Blocked> {
        if !matches!(url.scheme(), "http" | "https") {
            return Err(Blocked::Scheme);
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err(Blocked::Credentials);
        }
        let port = url.port_or_known_default().ok_or(Blocked::Port)?;
        let host = url.host_str().ok_or(Blocked::Invalid)?;
        if let Some(ports) = self.internal.get(&host.to_ascii_lowercase()) {
            return if ports.contains(&port) {
                Ok(())
            } else {
                Err(Blocked::Port)
            };
        }
        if let Some(ports) = self.lab_ports(host) {
            return if ports.contains(&port) {
                Ok(())
            } else {
                Err(Blocked::Port)
            };
        }
        if !ALLOWED_PORTS.contains(&port) {
            return Err(Blocked::Port);
        }
        match url.host() {
            Some(Host::Ipv4(ip)) => self.check_ip(host, IpAddr::V4(ip)),
            Some(Host::Ipv6(ip)) => self.check_ip(host, IpAddr::V6(ip)),
            Some(Host::Domain(d)) if local_name(d) => Err(Blocked::LocalName),
            Some(Host::Domain(_)) => Ok(()),
            None => Err(Blocked::Invalid),
        }
    }

    /// Checks one resolved (or literal) address for `host`.
    pub fn check_ip(&self, host: &str, ip: IpAddr) -> Result<(), Blocked> {
        if self.lab_ports(host).is_some() && ip.is_loopback() {
            return Ok(());
        }
        // Private is the point of an internal service; link-local never is
        // (cloud metadata lives there).
        if self.internal.contains_key(&host.to_ascii_lowercase()) && !link_local(ip) {
            return Ok(());
        }
        if is_public(ip) {
            Ok(())
        } else {
            Err(Blocked::PrivateAddress)
        }
    }
}

fn link_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_link_local(),
        IpAddr::V6(v6) => {
            (v6.segments()[0] & 0xffc0) == 0xfe80 || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_link_local())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The brief's SSRF list (docs/THREAT_MODEL.md), minus the redirect and
    /// rebinding cases, which need a client and live in tests/ssrf.rs.
    const MUST_BLOCK: &[&str] = &[
        "http://127.0.0.1",
        "http://127.1",
        "http://2130706433",
        "http://0x7f000001",
        "http://0177.0.0.1",
        "http://[::1]",
        "http://[::ffff:127.0.0.1]",
        "http://[64:ff9b::7f00:1]",
        "http://localhost.",
        "http://169.254.169.254/latest/meta-data/",
        "http://metadata.google.internal",
        "http://10.0.0.1",
        "http://172.16.0.1",
        "http://192.168.1.1",
        "http://100.64.0.1",
        "file:///etc/passwd",
        "gopher://example.com",
        "ftp://example.com",
        "ws://10.0.0.1",
    ];

    fn check(input: &str) -> Result<(), Blocked> {
        Policy::default().check_url(&normalise_url(input)?)
    }

    #[test]
    fn brief_ssrf_list_is_blocked() {
        for u in MUST_BLOCK {
            assert!(check(u).is_err(), "{u} must be blocked");
        }
    }

    #[test]
    fn numeric_ipv4_forms_normalise_to_loopback() {
        for u in [
            "http://127.1",
            "http://2130706433",
            "http://0x7f000001",
            "http://0177.0.0.1",
        ] {
            let url = normalise_url(u).unwrap();
            assert_eq!(url.host_str(), Some("127.0.0.1"), "{u}");
            assert_eq!(check(u), Err(Blocked::PrivateAddress), "{u}");
        }
    }

    #[test]
    fn specific_messages() {
        assert_eq!(check("http://10.0.0.1"), Err(Blocked::PrivateAddress));
        assert_eq!(check("file:///etc/passwd"), Err(Blocked::Scheme));
        assert_eq!(check("http://localhost."), Err(Blocked::LocalName));
        assert_eq!(check("http://metadata.google.internal"), Err(Blocked::LocalName));
        assert_eq!(check("http://example.com:22"), Err(Blocked::Port));
        assert_eq!(check("http://user:pw@example.com"), Err(Blocked::Credentials));
        assert_eq!(
            Blocked::PrivateAddress.to_string(),
            "That address points to a private network."
        );
    }

    #[test]
    fn public_addresses_pass_and_normalise() {
        assert_eq!(check("example.com"), Ok(()));
        assert_eq!(check("https://example.com:8443/app#frag"), Ok(()));
        let url = normalise_url("HTTPS://Bücher.Example/path#x").unwrap();
        assert_eq!(url.as_str(), "https://xn--bcher-kva.example/path");
        assert_eq!(
            normalise_url("https://example.com./").unwrap().host_str(),
            Some("example.com")
        );
    }

    #[cfg(feature = "vuln-lab")]
    #[test]
    fn lab_opt_in_is_exact_host_and_port() {
        let mut p = Policy::default();
        p.allow_lab_target("express.vuln-lab.test", 4101);
        let ok = normalise_url("http://express.vuln-lab.test:4101/").unwrap();
        assert_eq!(p.check_url(&ok), Ok(()));
        assert_eq!(
            p.check_ip("express.vuln-lab.test", "127.0.0.1".parse().unwrap()),
            Ok(())
        );
        // Other ports, other hosts and raw loopback stay blocked.
        assert!(
            p.check_url(&normalise_url("http://express.vuln-lab.test:80/").unwrap())
                .is_err()
        );
        assert!(
            p.check_url(&normalise_url("http://127.0.0.1:4101/").unwrap())
                .is_err()
        );
        assert!(p.check_ip("other.example", "127.0.0.1".parse().unwrap()).is_err());
        // A lab name resolving somewhere private but not loopback is still blocked.
        assert!(
            p.check_ip("express.vuln-lab.test", "169.254.169.254".parse().unwrap())
                .is_err()
        );
    }

    #[test]
    fn internal_service_is_exact_host_and_port() {
        let mut p = Policy::default();
        p.allow_internal_service("ollama", 11434);
        let ok = normalise_url("http://ollama:11434/api/chat").unwrap();
        assert_eq!(p.check_url(&ok), Ok(()));
        assert_eq!(p.check_ip("ollama", "172.18.0.5".parse().unwrap()), Ok(()));
        assert_eq!(p.check_ip("ollama", "127.0.0.1".parse().unwrap()), Ok(()));
        assert!(p.check_ip("ollama", "169.254.169.254".parse().unwrap()).is_err());
        // Other ports and hosts stay blocked, including the usual AI dev ports.
        for u in [
            "http://ollama:80/",
            "http://127.0.0.1:11434/",
            "http://localhost:1234/v1",
            "http://other:11434/",
        ] {
            assert!(p.check_url(&normalise_url(u).unwrap()).is_err(), "{u}");
        }
        assert!(
            p.check_ip("other.example", "172.18.0.5".parse().unwrap())
                .is_err()
        );
        // A default policy (any user-facing client) refuses all of them.
        assert!(check("http://ollama:11434/").is_err());
    }
}
