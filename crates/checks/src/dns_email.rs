//! Email spoofing (SPF, DMARC, MTA-STS), CAA and DNSSEC (docs/CHECKS.md, family F).
//! Only for a zone apex or a host that receives mail: on hosted subdomains such
//! as *.lovable.app these records belong to the platform, not the builder.

use safe_http::RecordKind;
use scanner_core::{CheckError, Finding, ScanContext, Severity};

use crate::util::passive_check;

passive_check!(EmailSpoofing, "infra.email_spoofing", Infra, Medium);
passive_check!(Caa, "infra.caa", Infra, Info);
passive_check!(Dnssec, "infra.dnssec", Infra, Info);

async fn txt(ctx: &ScanContext, name: &str) -> Vec<String> {
    ctx.http
        .dns()
        .records(name, RecordKind::Txt)
        .await
        .unwrap_or_default()
}

/// The host as a domain name if it is a zone apex (has an SOA) or has MX.
async fn mail_domain(ctx: &ScanContext) -> Option<(String, bool)> {
    let host = ctx.home.url.domain()?.to_owned();
    let dns = ctx.http.dns();
    let soa = !dns
        .records(&host, RecordKind::Soa)
        .await
        .unwrap_or_default()
        .is_empty();
    let mx = !dns
        .records(&host, RecordKind::Mx)
        .await
        .unwrap_or_default()
        .is_empty();
    (soa || mx).then_some((host, mx))
}

impl EmailSpoofing {
    async fn scan(&self, ctx: &ScanContext) -> Result<Vec<Finding>, CheckError> {
        let Some((host, has_mx)) = mail_domain(ctx).await else {
            return Ok(vec![]);
        };
        let mut out = Vec::new();
        let base = |title: &str, loc: String| Finding::new(self, title, loc).cwe(290);

        if !txt(ctx, &host)
            .await
            .iter()
            .any(|t| t.to_ascii_lowercase().starts_with("v=spf1"))
        {
            out.push(
                base("No SPF record", host.clone())
                    .evidence(format!("No TXT record starting with v=spf1 at {host}."))
                    .impact("Anyone can send email that claims to come from your domain, and more of it reaches inboxes.")
                    .fix(format!("Add a TXT record at {host}: \"v=spf1 include:<your mail provider> -all\", or \"v=spf1 -all\" if the domain sends no mail.")),
            );
        }
        let dmarc_name = format!("_dmarc.{host}");
        let dmarc = txt(ctx, &dmarc_name)
            .await
            .into_iter()
            .find(|t| t.to_ascii_lowercase().starts_with("v=dmarc1"));
        match dmarc {
            None => out.push(
                base("No DMARC record", dmarc_name.clone())
                    .evidence(format!("No TXT record starting with v=DMARC1 at {dmarc_name}."))
                    .impact("Mail providers have no instruction to reject fake email that uses your domain.")
                    .fix(format!("Add a TXT record at {dmarc_name}: \"v=DMARC1; p=quarantine; rua=mailto:<you>\". Move to p=reject once reports look clean.")),
            ),
            Some(rec) if rec.to_ascii_lowercase().replace(' ', "").contains("p=none") => out.push(
                base("DMARC only monitors, it doesn't block", dmarc_name.clone())
                    .severity(Severity::Low)
                    .evidence(format!("{dmarc_name} TXT \"{rec}\""))
                    .impact("Fake email using your domain is reported but still delivered.")
                    .fix("Change p=none to p=quarantine, then p=reject once your reports show only your own mail."),
            ),
            Some(_) => {}
        }
        if has_mx {
            let sts_name = format!("_mta-sts.{host}");
            if !txt(ctx, &sts_name)
                .await
                .iter()
                .any(|t| t.to_ascii_lowercase().starts_with("v=stsv1"))
            {
                out.push(
                    base("No MTA-STS policy", sts_name.clone())
                        .severity(Severity::Low)
                        .evidence(format!("No TXT record starting with v=STSv1 at {sts_name}."))
                        .impact("Mail sent to your domain can be downgraded to an unencrypted connection by an attacker on the path.")
                        .fix("Publish an MTA-STS policy at https://mta-sts.<domain>/.well-known/mta-sts.txt and a TXT record at _mta-sts.<domain>."),
                );
            }
        }
        Ok(out)
    }
}

impl Caa {
    async fn scan(&self, ctx: &ScanContext) -> Result<Vec<Finding>, CheckError> {
        let Some((host, _)) = mail_domain(ctx).await else {
            return Ok(vec![]);
        };
        if !ctx
            .http
            .dns()
            .records(&host, RecordKind::Caa)
            .await
            .unwrap_or_default()
            .is_empty()
        {
            return Ok(vec![]);
        }
        Ok(vec![
            Finding::new(self, "No CAA record", host.clone())
                .evidence(format!("No CAA record at {host}."))
                .impact("Any certificate authority may issue certificates for your domain.")
                .fix(format!("Add a CAA record at {host} naming the authority you use, for example: 0 issue \"letsencrypt.org\".")),
        ])
    }
}

impl Dnssec {
    async fn scan(&self, ctx: &ScanContext) -> Result<Vec<Finding>, CheckError> {
        let Some((host, _)) = mail_domain(ctx).await else {
            return Ok(vec![]);
        };
        if !ctx
            .http
            .dns()
            .records(&host, RecordKind::Ds)
            .await
            .unwrap_or_default()
            .is_empty()
        {
            return Ok(vec![]);
        }
        Ok(vec![
            Finding::new(self, "DNSSEC is off", host.clone())
                .evidence(format!("No DS record for {host}."))
                .impact("DNS answers for your domain aren't signed, so a network attacker can forge them.")
                .fix("Turn on DNSSEC at your DNS provider and add the DS record at your registrar."),
        ])
    }
}
