//! security.txt and a privacy policy (docs/CHECKS.md, family F, info).

use scanner_core::{CheckError, Finding, ScanContext};

use crate::util::passive_check;

passive_check!(SecurityTxt, "infra.security_txt", Infra, Info);
passive_check!(PrivacyPolicy, "infra.privacy_policy", Infra, Info);

impl SecurityTxt {
    async fn scan(&self, ctx: &ScanContext) -> Result<Vec<Finding>, CheckError> {
        let ok = ctx
            .security_txt
            .as_ref()
            .is_some_and(|p| !p.is_html() && p.body.to_ascii_lowercase().contains("contact:"));
        if ok {
            return Ok(vec![]);
        }
        let loc = ctx
            .home
            .url
            .join("/.well-known/security.txt")
            .map(|u| u.to_string())
            .unwrap_or_default();
        Ok(vec![
            Finding::new(self, "No security.txt", loc)
                .evidence("No /.well-known/security.txt with a Contact: line.")
                .impact("People who find a problem in your app have no clear way to tell you.")
                .fix("Publish /.well-known/security.txt with Contact: and Expires: lines (see securitytxt.org)."),
        ])
    }
}

impl PrivacyPolicy {
    async fn scan(&self, ctx: &ScanContext) -> Result<Vec<Finding>, CheckError> {
        let linked = ctx.pages.iter().any(|p| {
            let b = p.body.to_ascii_lowercase();
            b.contains("privacy")
                && (b.contains("href=\"/privacy")
                    || b.contains("privacy policy")
                    || b.contains("href=\"privacy"))
        });
        if linked {
            return Ok(vec![]);
        }
        Ok(vec![
            Finding::new(self, "No privacy policy found", ctx.home.url.to_string())
                .evidence("No link to a privacy policy on the pages scanned.")
                .impact("Ghana's Data Protection Act 2012 and the GDPR expect a privacy notice wherever you collect personal data.")
                .fix("Add a privacy policy page and link it from your footer."),
        ])
    }
}
