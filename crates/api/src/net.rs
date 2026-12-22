//! Client addresses. X-Forwarded-For is trusted only from the configured
//! proxy, and only its last entry (the one the proxy itself added).

use std::net::{IpAddr, SocketAddr};

use axum::http::HeaderMap;

pub fn client_ip(peer: SocketAddr, headers: &HeaderMap, trusted_proxy: Option<IpAddr>) -> IpAddr {
    let peer_ip = canonical(peer.ip());
    if Some(peer_ip) != trusted_proxy.map(canonical) {
        return peer_ip;
    }
    // The literal last entry: if the proxy's own entry doesn't parse, fall
    // back to the peer rather than an earlier, client-supplied one.
    let last = headers
        .get_all("x-forwarded-for")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .next_back();
    last.and_then(|s| s.trim().parse::<IpAddr>().ok())
        .map(canonical)
        .unwrap_or(peer_ip)
}

fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    }
}

/// /32 for IPv4, /64 for IPv6 (docs/SPEC.md "Guest mode").
pub fn prefix(ip: IpAddr) -> String {
    match canonical(ip) {
        IpAddr::V4(v4) => format!("{v4}/32"),
        IpAddr::V6(v6) => {
            let masked = u128::from(v6) & (u128::MAX << 64);
            format!("{}/64", std::net::Ipv6Addr::from(masked))
        }
    }
}

#[cfg(test)]
mod tests {
    use axum::http::HeaderValue;

    use super::*;

    #[test]
    fn prefixes() {
        assert_eq!(prefix("203.0.113.7".parse().unwrap()), "203.0.113.7/32");
        assert_eq!(
            prefix("2001:db8:1:2:3:4:5:6".parse().unwrap()),
            "2001:db8:1:2::/64"
        );
        assert_eq!(prefix("::ffff:203.0.113.7".parse().unwrap()), "203.0.113.7/32");
    }

    #[test]
    fn forwarded_for_only_from_the_proxy() {
        let mut h = HeaderMap::new();
        h.insert(
            "x-forwarded-for",
            HeaderValue::from_static("6.6.6.6, 198.51.100.9"),
        );
        let proxy: IpAddr = "10.0.0.2".parse().unwrap();
        let from_proxy = SocketAddr::new(proxy, 1234);
        let from_client = SocketAddr::new("198.51.100.20".parse().unwrap(), 1234);
        assert_eq!(
            client_ip(from_proxy, &h, Some(proxy)),
            "198.51.100.9".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            client_ip(from_client, &h, Some(proxy)),
            "198.51.100.20".parse::<IpAddr>().unwrap()
        );
        assert_eq!(client_ip(from_proxy, &h, None), proxy);
        let mut junk = HeaderMap::new();
        junk.insert("x-forwarded-for", HeaderValue::from_static("6.6.6.6, not-an-ip"));
        assert_eq!(client_ip(from_proxy, &junk, Some(proxy)), proxy);
    }
}
