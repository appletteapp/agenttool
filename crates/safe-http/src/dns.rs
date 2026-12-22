//! DNS behind a trait, so tests and vuln-lab use fixed answers while production
//! uses hickory. Resolution here never decides safety; `Policy` does.

use std::{collections::HashMap, net::IpAddr, sync::Arc};

use async_trait::async_trait;
use hickory_resolver::{
    TokioResolver,
    net::{DnsError as HDnsError, NetError},
    proto::rr::RecordType,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RecordKind {
    Txt,
    Mx,
    Caa,
    Cname,
    Soa,
    Ds,
}

#[derive(Debug, thiserror::Error)]
pub enum DnsError {
    #[error("DNS lookup failed: {0}")]
    Failed(String),
}

#[async_trait]
pub trait Dns: Send + Sync {
    /// A and AAAA answers. An unknown name is `Ok(vec![])`.
    async fn ips(&self, host: &str) -> Result<Vec<IpAddr>, DnsError>;
    /// Other record types, each rendered as presentation text (TXT strings joined).
    async fn records(&self, name: &str, kind: RecordKind) -> Result<Vec<String>, DnsError>;
}

/// Production resolver, configured from the system.
#[derive(Clone)]
pub struct HickoryDns(TokioResolver);

impl HickoryDns {
    pub fn from_system() -> Result<Self, DnsError> {
        let resolver = TokioResolver::builder_tokio()
            .and_then(|b| b.build())
            .map_err(|e| DnsError::Failed(e.to_string()))?;
        Ok(Self(resolver))
    }
}

fn empty_on_no_records<T>(r: Result<Vec<T>, NetError>) -> Result<Vec<T>, DnsError> {
    match r {
        Ok(v) => Ok(v),
        Err(NetError::Dns(HDnsError::NoRecordsFound(_))) => Ok(vec![]),
        Err(e) => Err(DnsError::Failed(e.to_string())),
    }
}

#[async_trait]
impl Dns for HickoryDns {
    async fn ips(&self, host: &str) -> Result<Vec<IpAddr>, DnsError> {
        empty_on_no_records(self.0.lookup_ip(host).await.map(|l| l.iter().collect()))
    }

    async fn records(&self, name: &str, kind: RecordKind) -> Result<Vec<String>, DnsError> {
        let rt = match kind {
            RecordKind::Txt => RecordType::TXT,
            RecordKind::Mx => RecordType::MX,
            RecordKind::Caa => RecordType::CAA,
            RecordKind::Cname => RecordType::CNAME,
            RecordKind::Soa => RecordType::SOA,
            RecordKind::Ds => RecordType::DS,
        };
        let res = self.0.lookup(name, rt).await.map(|l| {
            l.answers()
                .iter()
                .filter(|r| r.record_type() == rt)
                .map(|r| match &r.data {
                    hickory_resolver::proto::rr::RData::TXT(txt) => txt
                        .txt_data
                        .iter()
                        .map(|b| String::from_utf8_lossy(b).into_owned())
                        .collect::<String>(),
                    other => other.to_string(),
                })
                .collect()
        });
        empty_on_no_records(res)
    }
}

/// Fixed answers. Names are matched case-insensitively without a trailing dot.
#[derive(Debug, Clone, Default)]
pub struct StaticDns {
    ips: HashMap<String, Vec<IpAddr>>,
    records: HashMap<(String, RecordKind), Vec<String>>,
}

fn key(name: &str) -> String {
    name.trim_end_matches('.').to_ascii_lowercase()
}

impl StaticDns {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn ip(mut self, host: &str, ip: IpAddr) -> Self {
        self.ips.entry(key(host)).or_default().push(ip);
        self
    }

    pub fn record(mut self, name: &str, kind: RecordKind, value: &str) -> Self {
        self.records
            .entry((key(name), kind))
            .or_default()
            .push(value.to_owned());
        self
    }

    fn knows(&self, name: &str) -> bool {
        let k = key(name);
        self.ips.contains_key(&k) || self.records.keys().any(|(n, _)| *n == k)
    }
}

#[async_trait]
impl Dns for StaticDns {
    async fn ips(&self, host: &str) -> Result<Vec<IpAddr>, DnsError> {
        Ok(self.ips.get(&key(host)).cloned().unwrap_or_default())
    }

    async fn records(&self, name: &str, kind: RecordKind) -> Result<Vec<String>, DnsError> {
        Ok(self.records.get(&(key(name), kind)).cloned().unwrap_or_default())
    }
}

/// Static names answered locally (vuln-lab), everything else from `fallback`.
pub struct OverlayDns {
    pub local: StaticDns,
    pub fallback: Arc<dyn Dns>,
}

fn is_under(name: &str, local: &StaticDns) -> bool {
    let k = key(name);
    // _dmarc.express.vuln-lab.test and similar belong to the overlay too.
    local.knows(&k) || local.ips.keys().any(|h| k.ends_with(&format!(".{h}")))
}

#[async_trait]
impl Dns for OverlayDns {
    async fn ips(&self, host: &str) -> Result<Vec<IpAddr>, DnsError> {
        if is_under(host, &self.local) {
            self.local.ips(host).await
        } else {
            self.fallback.ips(host).await
        }
    }

    async fn records(&self, name: &str, kind: RecordKind) -> Result<Vec<String>, DnsError> {
        if is_under(name, &self.local) {
            self.local.records(name, kind).await
        } else {
            self.fallback.records(name, kind).await
        }
    }
}
