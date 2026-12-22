//! Transactional email. Resend in production
//! (https://resend.com/docs/api-reference/emails/send-email): `POST
//! https://api.resend.com/emails` with `Authorization: Bearer`, a required
//! `User-Agent`, and an `Idempotency-Key`. Plain text only, so the provider has
//! no HTML links to rewrite for click tracking (keep tracking off for the
//! sending domain in the Resend dashboard too).
//!
//! Without `RESEND_API_KEY`, mail goes to the `outbox` table: development and
//! tests read it there and nothing leaves the machine.

use async_trait::async_trait;
use bytes::Bytes;
use safe_http::{Client, HeaderValue, Method, Request, Url, header};

#[async_trait]
pub trait Mailer: Send + Sync {
    async fn send(&self, to: &str, subject: &str, text: &str) -> Result<(), String>;
}

pub struct Resend {
    pub client: Client,
    pub api_key: String,
    /// e.g. "Sealant <hello@mail.example>" on a domain verified in Resend.
    pub from: String,
}

#[async_trait]
impl Mailer for Resend {
    async fn send(&self, to: &str, subject: &str, text: &str) -> Result<(), String> {
        let url = Url::parse("https://api.resend.com/emails").map_err(|e| e.to_string())?;
        let body = serde_json::json!({ "from": self.from, "to": [to], "subject": subject, "text": text });
        let mut req = Request::get(url);
        req.method = Method::POST;
        req.body = Some(Bytes::from(body.to_string()));
        req.max_body = 64 * 1024;
        req.follow_redirects = false;
        let h = &mut req.headers;
        h.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
        h.insert(header::USER_AGENT, HeaderValue::from_static("Sealant/1.0"));
        h.insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {}", self.api_key))
                .map_err(|_| "bad API key".to_owned())?,
        );
        let key = crypto::random_hex(16).map_err(|e| e.to_string())?;
        h.insert(
            "idempotency-key",
            HeaderValue::from_str(&key).map_err(|e| e.to_string())?,
        );
        let res = self.client.send(req).await.map_err(|e| e.to_string())?;
        if res.status.is_success() {
            Ok(())
        } else {
            // The body has an error type but never our key; log only the status.
            Err(format!("Resend answered {}", res.status.as_u16()))
        }
    }
}

/// Keeps mail in the database instead of sending it.
pub struct Outbox {
    pub pool: db::PgPool,
}

#[async_trait]
impl Mailer for Outbox {
    async fn send(&self, to: &str, subject: &str, text: &str) -> Result<(), String> {
        let mut c = self.pool.acquire().await.map_err(|e| e.to_string())?;
        db::auth::outbox_push(&mut c, to, subject, text)
            .await
            .map_err(|e| e.to_string())
    }
}

/// Sends, logging failures without the message (it can hold a sign-in link).
pub async fn send(m: &dyn Mailer, to: &str, subject: &str, text: &str) {
    if let Err(e) = m.send(to, subject, text).await {
        tracing::warn!(error = %e, "email not sent");
    }
}
