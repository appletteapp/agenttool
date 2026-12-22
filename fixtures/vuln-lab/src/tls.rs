//! Lab certificates. The clean twin gets a 90-day certificate for its own name
//! from the lab CA. The vulnerable twin gets a self-signed certificate for the
//! wrong name that expires in 5 days: untrusted chain, name mismatch and
//! expiry, all at once.

use std::sync::Arc;

use anyhow::Context;
use axum::Router;
use hyper_util::{
    rt::{TokioExecutor, TokioIo},
    server::conn::auto,
    service::TowerToHyperService,
};
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, DnType, IsCa, KeyPair};
use rustls::{
    ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
};
use time::{Duration, OffsetDateTime};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

use crate::Twin;

pub struct LabCerts {
    /// The lab CA, for scanners that should trust the clean twin.
    pub ca_pem: String,
    issuer: CertifiedIssuer<'static, KeyPair>,
}

impl LabCerts {
    pub fn generate() -> anyhow::Result<Self> {
        let mut params = CertificateParams::new(Vec::<String>::new())?;
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params
            .distinguished_name
            .push(DnType::CommonName, "Sealant vuln-lab test CA");
        let issuer = CertifiedIssuer::self_signed(params, KeyPair::generate()?)?;
        Ok(Self {
            ca_pem: issuer.pem(),
            issuer,
        })
    }

    pub fn server_config(&self, host: &str, twin: Twin) -> anyhow::Result<Arc<ServerConfig>> {
        let key = KeyPair::generate()?;
        let now = OffsetDateTime::now_utc();
        let cert = match twin {
            Twin::Clean => {
                let mut p = CertificateParams::new(vec![host.to_owned()])?;
                p.not_before = now - Duration::days(1);
                p.not_after = now + Duration::days(90);
                p.signed_by(&key, &self.issuer)?
            }
            Twin::Vulnerable => {
                let mut p = CertificateParams::new(vec!["wrong.example".to_owned()])?;
                p.not_before = now - Duration::days(85);
                p.not_after = now + Duration::days(5);
                p.self_signed(&key)?
            }
        };
        let chain = vec![CertificateDer::from(cert.der().to_vec())];
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let cfg = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .context("tls config")?;
        Ok(Arc::new(cfg))
    }
}

/// Serves `router` over TLS until the listener fails.
pub async fn serve(listener: TcpListener, router: Router, cfg: Arc<ServerConfig>) {
    let acceptor = TlsAcceptor::from(cfg);
    loop {
        let Ok((tcp, _)) = listener.accept().await else {
            return;
        };
        let acceptor = acceptor.clone();
        let router = router.clone();
        tokio::spawn(async move {
            let Ok(tls) = acceptor.accept(tcp).await else {
                return;
            };
            let _ = auto::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(tls), TowerToHyperService::new(router))
                .await;
        });
    }
}
