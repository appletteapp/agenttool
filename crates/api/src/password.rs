//! Passwords: Argon2id with the threat model's parameters (19 MiB, 2
//! iterations, 1 lane, which are argon2 0.6's defaults), and a breached-
//! password check against Have I Been Pwned's range API.
//!
//! HIBP: https://haveibeenpwned.com/API/v3#SearchingPwnedPasswordsByRange.
//! `GET https://api.pwnedpasswords.com/range/{first 5 SHA-1 hex chars}` returns
//! `SUFFIX:COUNT` lines; `Add-Padding: true` adds decoy lines with count 0.
//! Only the 5-character prefix leaves the server. No key is needed.

use argon2::{
    Argon2,
    password_hash::{PasswordHasher, PasswordVerifier, phc::PasswordHash},
};
use async_trait::async_trait;
use safe_http::{Client, HeaderValue, Request, Url};
use sha1::{Digest, Sha1};

pub const MIN_LEN: usize = 10;
pub const MAX_LEN: usize = 128;

pub fn hash(password: &str) -> Result<String, argon2::password_hash::Error> {
    Ok(Argon2::default().hash_password(password.as_bytes())?.to_string())
}

pub fn verify(password: &str, phc: &str) -> bool {
    PasswordHash::new(phc)
        .map(|h| Argon2::default().verify_password(password.as_bytes(), &h).is_ok())
        .unwrap_or(false)
}

/// A real hash of a random value, so logins for unknown addresses take as
/// long as real ones and timing doesn't reveal which addresses exist.
pub fn dummy_hash() -> String {
    let random = crypto::random_hex(16).unwrap_or_else(|_| "fallback-dummy".into());
    hash(&random).unwrap_or_default()
}

/// A reason the password can't be used, shown to the user.
pub async fn check_new(password: &str, breached: &dyn Breached) -> Result<(), &'static str> {
    let n = password.chars().count();
    if n < MIN_LEN {
        return Err("Use at least 10 characters.");
    }
    if n > MAX_LEN {
        return Err("Use at most 128 characters.");
    }
    match breached.times_seen(password).await {
        Some(c) if c > 0 => Err("This password has appeared in a data breach. Choose a different one."),
        Some(_) => Ok(()),
        None => {
            // Availability over strictness: HIBP being down shouldn't block sign-ups.
            tracing::warn!("breached-password check unavailable; password accepted");
            Ok(())
        }
    }
}

#[async_trait]
pub trait Breached: Send + Sync {
    /// How often the password appears in known breaches; None if the check
    /// couldn't run.
    async fn times_seen(&self, password: &str) -> Option<u64>;
}

pub struct Hibp {
    pub client: Client,
}

#[async_trait]
impl Breached for Hibp {
    async fn times_seen(&self, password: &str) -> Option<u64> {
        let digest = hex::encode_upper(Sha1::digest(password.as_bytes()));
        let (prefix, suffix) = digest.split_at(5);
        let url = Url::parse(&format!("https://api.pwnedpasswords.com/range/{prefix}")).ok()?;
        let mut req = Request::get(url);
        req.headers
            .insert("add-padding", HeaderValue::from_static("true"));
        req.max_body = 1024 * 1024;
        let res = self.client.send(req).await.ok()?;
        if res.status.as_u16() != 200 {
            return None;
        }
        Some(count_in(&String::from_utf8_lossy(&res.body), suffix))
    }
}

/// The count for `suffix` in a range response (0 if absent or padding).
fn count_in(body: &str, suffix: &str) -> u64 {
    body.lines()
        .filter_map(|l| l.trim().split_once(':'))
        .find(|(s, _)| s.eq_ignore_ascii_case(suffix))
        .and_then(|(_, n)| n.trim().parse().ok())
        .unwrap_or(0)
}

#[cfg(test)]
pub struct NeverBreached;

#[cfg(test)]
#[async_trait]
impl Breached for NeverBreached {
    async fn times_seen(&self, password: &str) -> Option<u64> {
        Some(u64::from(password == "password123456"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_verify_and_are_argon2id() {
        let h = hash("correct horse battery").unwrap();
        assert!(h.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"), "{h}");
        assert!(verify("correct horse battery", &h));
        assert!(!verify("wrong", &h));
        assert!(!verify("x", "not a hash"));
    }

    #[test]
    fn range_response_parsing() {
        let body = "0018A45C4D1DEF81644B54AB7F969B88D65:12\r\n00D4F6E8FA6EECAD2A3AA415EEC418D38EC:0\r\n";
        assert_eq!(count_in(body, "0018A45C4D1DEF81644B54AB7F969B88D65"), 12);
        assert_eq!(count_in(body, "0018a45c4d1def81644b54ab7f969b88d65"), 12);
        assert_eq!(
            count_in(body, "00D4F6E8FA6EECAD2A3AA415EEC418D38EC"),
            0,
            "padding"
        );
        assert_eq!(count_in(body, "FFFF"), 0);
    }

    #[tokio::test]
    async fn new_password_rules() {
        assert!(check_new("short", &NeverBreached).await.is_err());
        assert!(check_new(&"x".repeat(129), &NeverBreached).await.is_err());
        assert!(check_new("password123456", &NeverBreached).await.is_err());
        assert!(
            check_new("a long unbreached phrase", &NeverBreached)
                .await
                .is_ok()
        );
    }
}
