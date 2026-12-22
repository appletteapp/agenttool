/// Implements `Check` for a passive check whose logic lives in an inherent
/// `async fn scan(&self, ctx) -> Result<Vec<Finding>, CheckError>`.
macro_rules! passive_check {
    ($ty:ident, $id:literal, $family:ident, $severity:ident) => {
        pub struct $ty;
        passive_check!(@impl $ty, $id, $family, $severity);
    };
    (@impl $ty:ident, $id:literal, $family:ident, $severity:ident) => {
        #[async_trait::async_trait]
        impl scanner_core::Check for $ty {
            fn id(&self) -> &'static str {
                $id
            }
            fn family(&self) -> scanner_core::Family {
                scanner_core::Family::$family
            }
            fn mode(&self) -> scanner_core::Mode {
                scanner_core::Mode::Passive
            }
            fn needs(&self) -> scanner_core::Needs {
                scanner_core::Needs::default()
            }
            fn default_severity(&self) -> scanner_core::Severity {
                scanner_core::Severity::$severity
            }
            async fn run(
                &self,
                ctx: &scanner_core::ScanContext,
            ) -> Result<Vec<scanner_core::Finding>, scanner_core::CheckError> {
                self.scan(ctx).await
            }
        }
    };
}
pub(crate) use passive_check;

/// OWASP Top 10:2021 categories used by these checks.
pub const A02_CRYPTO: &str = "A02:2021 Cryptographic Failures";
pub const A05_MISCONFIG: &str = "A05:2021 Security Misconfiguration";
pub const A07_AUTH: &str = "A07:2021 Identification and Authentication Failures";

/// The value of a Set-Cookie header with the cookie's value masked.
pub fn mask_cookie(set_cookie: &str) -> String {
    let mut parts = set_cookie.splitn(2, ';');
    let pair = parts.next().unwrap_or_default();
    let name = pair.split('=').next().unwrap_or_default().trim();
    match parts.next() {
        Some(rest) => format!("{name}=[redacted];{rest}"),
        None => format!("{name}=[redacted]"),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn mask_cookie_hides_only_the_value() {
        assert_eq!(
            super::mask_cookie("sid=abc123; Path=/; HttpOnly"),
            "sid=[redacted]; Path=/; HttpOnly"
        );
        assert_eq!(super::mask_cookie("sid=abc"), "sid=[redacted]");
    }
}
