//! vuln-lab mode: with the `vuln-lab` feature (debug builds only) and
//! SEALANT_VULN_LAB=1, the worker may reach the lab fixtures on 127.0.0.1.
//! Without the feature this is a no-op.

use std::{collections::HashMap, sync::Arc};

use safe_http::{ClientBuilder, Dns};

pub fn configure(
    builder: ClientBuilder,
    system_dns: Arc<dyn Dns>,
) -> anyhow::Result<(ClientBuilder, checks::Config, HashMap<u16, u16>)> {
    #[cfg(feature = "vuln-lab")]
    if std::env::var("SEALANT_VULN_LAB").as_deref() == Ok("1") {
        let base = std::env::var("VULN_LAB_BASE_PORT")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(4101);
        let (b, ca, ports) = vuln_lab::scanner_client(base, system_dns)?;
        tracing::warn!(base, "vuln-lab mode: lab fixtures on 127.0.0.1 are reachable");
        return Ok((
            b,
            checks::Config {
                extra_roots_pem: Some(ca),
                osv_url: vuln_lab::osv_url(base),
            },
            ports,
        ));
    }
    let _ = system_dns;
    Ok((builder, checks::Config::default(), HashMap::new()))
}
