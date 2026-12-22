//! TLS certificate: trusted chain, name match and expiry within 14 days
//! (docs/CHECKS.md, family E). Our own handshake through safe-http's TCP path,
//! with a verifier that records the verdict instead of failing, so a bad
//! certificate becomes a finding rather than an error.
//! Legacy TLS 1.0/1.1 detection is deferred (needs OpenSSL; see docs/PLAN.md).

use std::{
    net::IpAddr,
    sync::{Arc, Mutex},
};

use rustls::{
    ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme,
    client::{
        WebPkiServerVerifier,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    },
    crypto::{CryptoProvider, aws_lc_rs},
    pki_types::{CertificateDer, ServerName, UnixTime, pem::PemObject},
};
use scanner_core::{CheckError, Finding, ScanContext, Severity};
use tokio_rustls::TlsConnector;
use x509_parser::{extensions::GeneralName, prelude::parse_x509_certificate};

use crate::util::{A02_CRYPTO, passive_check};

pub struct Certificate {
    extra_roots_pem: Option<String>,
}

impl Certificate {
    pub fn new(extra_roots_pem: Option<String>) -> Self {
        Self { extra_roots_pem }
    }
}

passive_check!(@impl Certificate, "web.tls_certificate", Web, Medium);

const EXPIRY_WARN_DAYS: i64 = 14;

#[derive(Debug)]
struct Recording {
    inner: Arc<WebPkiServerVerifier>,
    verdict: Arc<Mutex<Option<rustls::Error>>>,
}

impl ServerCertVerifier for Recording {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let result = self
            .inner
            .verify_server_cert(end_entity, intermediates, server_name, ocsp, now);
        if let Ok(mut v) = self.verdict.lock() {
            *v = result.err();
        }
        // Only for this check's own handshake, which sends nothing but the ClientHello.
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// Does a certificate name (possibly `*.example.com`) cover `host`?
fn name_matches(pattern: &str, host: &str) -> bool {
    let (p, h) = (pattern.to_ascii_lowercase(), host.to_ascii_lowercase());
    match p.strip_prefix("*.") {
        Some(rest) => h
            .split_once('.')
            .is_some_and(|(label, tail)| !label.is_empty() && tail == rest),
        None => p == h,
    }
}

struct Leaf {
    names: Vec<String>,
    ips: Vec<IpAddr>,
    not_after: i64,
}

fn parse_leaf(der: &[u8]) -> Option<Leaf> {
    let (_, cert) = parse_x509_certificate(der).ok()?;
    let mut names = Vec::new();
    let mut ips = Vec::new();
    if let Ok(Some(san)) = cert.subject_alternative_name() {
        for n in &san.value.general_names {
            match n {
                GeneralName::DNSName(d) => names.push((*d).to_owned()),
                GeneralName::IPAddress(b) => match b.len() {
                    4 => ips.push(IpAddr::from(<[u8; 4]>::try_from(*b).ok()?)),
                    16 => ips.push(IpAddr::from(<[u8; 16]>::try_from(*b).ok()?)),
                    _ => {}
                },
                _ => {}
            }
        }
    }
    Some(Leaf {
        names,
        ips,
        not_after: cert.validity().not_after.timestamp(),
    })
}

impl Certificate {
    fn roots(&self) -> RootCertStore {
        let mut roots = RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        if let Some(pem) = &self.extra_roots_pem {
            for cert in CertificateDer::pem_slice_iter(pem.as_bytes()).flatten() {
                let _ = roots.add(cert);
            }
        }
        roots
    }

    async fn scan(&self, ctx: &ScanContext) -> Result<Vec<Finding>, CheckError> {
        let url = &ctx.home.url;
        if url.scheme() != "https" {
            return Ok(vec![]);
        }
        let host = url.host_str().unwrap_or_default().to_owned();
        let port = url.port_or_known_default().unwrap_or(443);
        let loc = format!("{host}:{port}");

        let provider: Arc<CryptoProvider> = Arc::new(aws_lc_rs::default_provider());
        let inner = WebPkiServerVerifier::builder_with_provider(Arc::new(self.roots()), provider.clone())
            .build()
            .map_err(|e| CheckError::Other(e.to_string()))?;
        let verdict = Arc::new(Mutex::new(None));
        let config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| CheckError::Other(e.to_string()))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(Recording {
                inner,
                verdict: verdict.clone(),
            }))
            .with_no_client_auth();
        let server_name = ServerName::try_from(host.clone()).map_err(|e| CheckError::Other(e.to_string()))?;

        let (tcp, _) = ctx.http.connect_tcp(&host, port).await?;
        let tls = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            TlsConnector::from(Arc::new(config)).connect(server_name, tcp),
        )
        .await
        .map_err(|_| CheckError::Other("TLS handshake timed out".into()))?
        .map_err(|e| CheckError::Other(format!("TLS handshake failed: {e}")))?;
        let Some(leaf_der) = tls
            .get_ref()
            .1
            .peer_certificates()
            .and_then(|c| c.first())
            .map(|c| c.to_vec())
        else {
            return Ok(vec![]);
        };
        let leaf = parse_leaf(&leaf_der).ok_or_else(|| CheckError::Other("unreadable certificate".into()))?;
        let verdict = verdict.lock().ok().and_then(|mut v| v.take());

        let base = || Finding::new(self, "", loc.clone()).cwe(295).owasp(A02_CRYPTO);
        let mut out = Vec::new();

        // Chain: anything webpki rejected other than name and dates, which are judged below.
        if let Some(err) = &verdict {
            use rustls::{CertificateError as CE, Error as E};
            let chain_problem = !matches!(
                err,
                E::InvalidCertificate(CE::NotValidForName | CE::NotValidForNameContext { .. })
                    | E::InvalidCertificate(CE::Expired | CE::ExpiredContext { .. })
            );
            if chain_problem {
                out.push(Finding {
                    title: "TLS certificate isn't trusted by browsers".into(),
                    ..base()
                        .evidence(format!("Certificate for {loc} failed verification: {err}"))
                        .impact("Browsers show a full-page warning. Visitors who click through can't tell your site from an impostor.")
                        .fix("Use a certificate from a public authority (your host or Let's Encrypt can issue one for free) and serve the full chain.")
                });
            }
        }

        let covers = match host.parse::<IpAddr>() {
            Ok(ip) => leaf.ips.contains(&ip),
            Err(_) => leaf.names.iter().any(|n| name_matches(n, &host)),
        };
        if !covers {
            out.push(Finding {
                title: "TLS certificate is for a different name".into(),
                ..base()
                    .evidence(format!(
                        "Certificate names: {}\nSite: {host}",
                        leaf.names.join(", ")
                    ))
                    .impact("Browsers refuse the connection with a security warning.")
                    .fix(format!("Get a certificate that lists {host}."))
            });
        }

        let days_left = (leaf.not_after - time::OffsetDateTime::now_utc().unix_timestamp()) / 86_400;
        if days_left < 0 {
            out.push(Finding {
                title: "TLS certificate has expired".into(),
                ..base()
                    .severity(Severity::High)
                    .cwe(298)
                    .evidence(format!("Certificate expired {} days ago.", -days_left))
                    .impact("Every visitor sees a security warning and most will leave.")
                    .fix("Renew the certificate now and turn on automatic renewal.")
            });
        } else if days_left < EXPIRY_WARN_DAYS {
            out.push(Finding {
                title: format!("TLS certificate expires in {days_left} days"),
                ..base()
                    .cwe(298)
                    .evidence(format!("Certificate for {loc} expires in {days_left} days."))
                    .impact("When it expires, every visitor sees a security warning.")
                    .fix("Renew the certificate and turn on automatic renewal.")
            });
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::name_matches;

    #[test]
    fn wildcard_names_cover_one_label() {
        assert!(name_matches("example.com", "EXAMPLE.com"));
        assert!(name_matches("*.example.com", "app.example.com"));
        assert!(!name_matches("*.example.com", "example.com"));
        assert!(!name_matches("*.example.com", "a.b.example.com"));
        assert!(!name_matches("wrong.example", "express.vuln-lab.test"));
    }
}
