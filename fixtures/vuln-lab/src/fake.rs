//! Fake secrets, assembled at runtime so no secret-shaped literal sits in the
//! repo (keeps secret scanners and push protection quiet). None are real.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};

const FILLER: &str = "SEALANTxFIXTURExNOTxREAL";

fn join(prefix: &[&str], len: usize) -> String {
    let mut s: String = prefix.concat();
    while s.len() < len {
        s.push_str(FILLER);
    }
    s.truncate(len);
    s
}

/// Mixed filler for formats that need it, from a fixed seed. Not random:
/// fixtures stay identical run to run.
pub fn noise(n: usize, seed: u64) -> String {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let mut x = seed;
    (0..n)
        .map(|_| {
            x = x
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            A[usize::try_from((x >> 33) % 62).unwrap_or(0)] as char
        })
        .collect()
}

fn hex(n: usize, seed: u64) -> String {
    noise(n * 2, seed)
        .bytes()
        .map(|b| char::from(b"0123456789abcdef"[usize::from(b % 16)]))
        .take(n)
        .collect()
}

/// The project-key shape: sk-proj-, 58 chars, the T3BlbkFJ marker, 58 chars.
pub fn openai_key() -> String {
    format!(
        "{}{}-{}{}{}",
        "sk-",
        "proj",
        noise(58, 11),
        ["T3Blbk", "FJ"].concat(),
        noise(58, 12)
    )
}

pub fn anthropic_key() -> String {
    format!("{}{}{}", "sk-ant-", "api03-", noise(93, 21)) + "AA"
}

/// A high-entropy value with no provider shape, for env-prefix leaks.
pub fn generic_secret() -> String {
    noise(40, 31)
}

pub fn pinecone_key() -> String {
    format!("{}{}", "pcsk_", noise(48, 41))
}

pub fn stripe_publishable_key() -> String {
    format!("{}{}", "pk_live_", noise(40, 51))
}

pub fn firebase_web_api_key() -> String {
    format!("{}{}", "AI", "za") + &noise(35, 61)
}

pub fn service_account_key_id() -> String {
    hex(40, 71)
}

pub fn stripe_live_key() -> String {
    format!("{}{}", "sk_live_", noise(32, 81))
}

pub fn database_url() -> String {
    format!(
        "postgres://shop:{}@db.internal:5432/shop",
        join(&["fixture-", "pw-"], 24)
    )
}

pub fn aws_access_key_id() -> String {
    join(&["AK", "IA"], 20).to_uppercase()
}

/// A Supabase-style JWT with the given role. The signature is junk.
pub fn supabase_jwt(role: &str) -> String {
    let header = URL_SAFE_NO_PAD.encode(r#"{"alg":"HS256","typ":"JWT"}"#);
    let payload = URL_SAFE_NO_PAD.encode(format!(
        r#"{{"iss":"supabase","ref":"vulnlabfixture","role":"{role}","iat":1766000000,"exp":2081360000}}"#
    ));
    format!("{header}.{payload}.{}", URL_SAFE_NO_PAD.encode(FILLER))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_have_their_provider_shapes() {
        assert!(openai_key().starts_with("sk-proj-") && openai_key().len() == 8 + 58 + 8 + 58);
        assert!(anthropic_key().starts_with("sk-ant-api03-") && anthropic_key().ends_with("AA"));
        assert_eq!(service_account_key_id().len(), 40);
        assert!(stripe_live_key().starts_with("sk_live_"));
        assert!(aws_access_key_id().starts_with("AKIA") && aws_access_key_id().len() == 20);
    }

    #[test]
    fn jwt_role_claim_decodes() {
        let jwt = supabase_jwt("service_role");
        let payload = jwt.split('.').nth(1).unwrap();
        let claims: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap();
        assert_eq!(claims["role"], "service_role");
    }
}
