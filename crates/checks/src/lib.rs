//! One module per check family area. Each check: implement `Check`, register
//! it in `all()`, plant it in fixtures/vuln-lab with a clean twin, and add a
//! row to docs/CHECKS.md (CLAUDE.md).

mod client;
mod cookies;
mod cors;
mod disclosure;
mod dns_email;
mod errors;
mod exposed;
mod headers;
mod tls;
mod transport;
mod util;

use scanner_core::Check;

/// Settings checks need from outside the scan.
#[derive(Debug, Clone)]
pub struct Config {
    /// Extra trusted root certificates in PEM, for vuln-lab only. Production
    /// uses the Mozilla roots from webpki-roots.
    pub extra_roots_pem: Option<String>,
    /// OSV.dev API base. vuln-lab points this at its fake.
    pub osv_url: String,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            extra_roots_pem: None,
            osv_url: "https://api.osv.dev".into(),
        }
    }
}

pub fn all(config: &Config) -> Vec<Box<dyn Check>> {
    vec![
        // Family A. Most specific first: one secret, one finding.
        Box::new(client::SupabaseServiceRole),
        Box::new(client::ClientSecrets),
        Box::new(client::BrowserLlmCalls),
        Box::new(client::PublicEnvPrefix),
        Box::new(client::SourceMaps),
        Box::new(client::StorageTokens),
        Box::new(client::TokensInUrls),
        Box::new(exposed::ExposedFiles),
        // Family B (passive part)
        Box::new(client::SupabaseDetected),
        Box::new(client::SupabaseAuthSettings),
        Box::new(client::FirebaseDetected),
        // Family D (passive part)
        Box::new(client::VectorDbCredentials),
        // Family C (passive part)
        Box::new(cookies::SessionCookieFlags),
        // Family E
        Box::new(transport::HttpsRedirect),
        Box::new(transport::Hsts),
        Box::new(transport::MixedContent),
        Box::new(tls::Certificate::new(config.extra_roots_pem.clone())),
        Box::new(cors::Cors),
        Box::new(headers::Csp),
        Box::new(headers::FrameProtection),
        Box::new(headers::ContentTypeOptions),
        Box::new(headers::ReferrerPolicy),
        Box::new(headers::PermissionsPolicy),
        Box::new(errors::VerboseErrors),
        // Family F
        Box::new(dns_email::EmailSpoofing),
        Box::new(dns_email::Caa),
        Box::new(dns_email::Dnssec),
        Box::new(disclosure::SecurityTxt),
        Box::new(disclosure::PrivacyPolicy),
        Box::new(client::VulnerableLibraries {
            osv_url: config.osv_url.clone(),
        }),
    ]
}
