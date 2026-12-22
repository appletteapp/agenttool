//! vuln-lab mode: with the `vuln-lab` feature (debug builds only) and
//! SEALANT_VULN_LAB=1, the worker may reach the lab fixtures on 127.0.0.1.
//! Without the feature this is a no-op.

use std::{collections::HashMap, sync::Arc};

use safe_http::{Client, ClientBuilder, Dns, Url};

/// Lab hosts' base URLs (they listen on fixed ports), for domain verification.
pub type Bases = HashMap<String, Vec<Url>>;

/// A client builder for the worker. `tolerate_bad_certs` only for scan
/// content fetches; verification and anything carrying credentials is strict.
pub fn configure(
    dns: Arc<dyn Dns>,
    user_agent: &str,
    tolerate_bad_certs: bool,
) -> anyhow::Result<(ClientBuilder, checks::Config, HashMap<u16, u16>, Bases)> {
    #[cfg(feature = "vuln-lab")]
    if std::env::var("SEALANT_VULN_LAB").as_deref() == Ok("1") {
        let base = std::env::var("VULN_LAB_BASE_PORT")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(4101);
        let (b, ca, ports) = vuln_lab::scanner_client(base, dns, tolerate_bad_certs)?;
        tracing::warn!(base, "vuln-lab mode: lab fixtures on 127.0.0.1 are reachable");
        return Ok((
            b,
            checks::Config {
                extra_roots_pem: Some(ca),
                osv_url: vuln_lab::osv_url(base),
            },
            ports,
            vuln_lab::bases(&vuln_lab::layout(base)),
        ));
    }
    let mut b = Client::builder(dns).user_agent(user_agent);
    if tolerate_bad_certs {
        b = b.tolerate_bad_certs();
    }
    Ok((b, checks::Config::default(), HashMap::new(), HashMap::new()))
}
