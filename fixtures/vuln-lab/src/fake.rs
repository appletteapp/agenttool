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

pub fn openai_key() -> String {
    join(&["sk-", "proj-"], 56)
}

pub fn stripe_live_key() -> String {
    join(&["sk_", "live_"], 40)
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
        assert!(openai_key().starts_with("sk-proj-") && openai_key().len() == 56);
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
