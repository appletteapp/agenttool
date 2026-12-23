#![allow(clippy::unwrap_used, clippy::expect_used)] // test code

//! Provider contract tests (docs/MILESTONES.md M4): each client against a
//! local fake server that replays responses written from the provider's docs
//! (tests/recorded). The request each client sends is checked too: path,
//! auth header, and body shape.

use std::{
    net::{IpAddr, Ipv4Addr},
    sync::{Arc, Mutex},
    time::Duration,
};

use ai::{
    AiError, Anthropic, CompletionRequest, Gemini, LlmProvider, Message, Ollama, OpenAi, OpenAiFlavour, Role,
};
use axum::{
    Router,
    body::Bytes,
    extract::State,
    http::{HeaderMap, Uri},
    response::IntoResponse,
};
use safe_http::{Client, StaticDns};
use serde_json::{Value, json};

#[derive(Clone, Default)]
struct Fake {
    reply: Arc<Mutex<(u16, String)>>,
    seen: Arc<Mutex<Vec<(String, HeaderMap, Value)>>>,
}

impl Fake {
    fn reply(&self, file: &str) {
        let body =
            std::fs::read_to_string(format!("{}/tests/recorded/{file}", env!("CARGO_MANIFEST_DIR"))).unwrap();
        *self.reply.lock().unwrap() = (200, body);
    }
    fn status(&self, code: u16, body: &str) {
        *self.reply.lock().unwrap() = (code, body.to_owned());
    }
    fn last(&self) -> (String, HeaderMap, Value) {
        self.seen.lock().unwrap().last().cloned().unwrap()
    }
}

async fn handle(State(f): State<Fake>, uri: Uri, headers: HeaderMap, body: Bytes) -> impl IntoResponse {
    let v = serde_json::from_slice(&body).unwrap_or(Value::Null);
    f.seen.lock().unwrap().push((uri.to_string(), headers, v));
    let (code, body) = f.reply.lock().unwrap().clone();
    (
        axum::http::StatusCode::from_u16(code).unwrap(),
        [("content-type", "application/json")],
        body,
    )
}

async fn start() -> (Fake, Client, String) {
    let fake = Fake::default();
    let app = Router::new().fallback(handle).with_state(fake.clone());
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    let dns = StaticDns::new().ip("provider.test", IpAddr::V4(Ipv4Addr::LOCALHOST));
    let client = Client::builder(Arc::new(dns))
        .allow_lab_target("provider.test", port)
        .build()
        .unwrap();
    (fake, client, format!("http://provider.test:{port}/v1/"))
}

fn req(model: &str) -> CompletionRequest {
    CompletionRequest {
        model: model.into(),
        system: "system text".into(),
        messages: vec![Message {
            role: Role::User,
            content: "hello".into(),
        }],
        schema: Some(
            json!({"type": "object", "additionalProperties": false, "required": ["a"], "properties": {"a": {"type": "string"}}}),
        ),
        schema_name: "summary".into(),
        max_tokens: 1234,
        timeout: Duration::from_secs(10),
    }
}

#[tokio::test]
async fn anthropic_messages_contract() {
    let (fake, client, base) = start().await;
    let p = Anthropic::with_base(client, "sk-ant-test".into(), &base).unwrap();
    fake.reply("anthropic_messages.json");
    let c = p.complete(req("claude-haiku-5-5")).await.unwrap();
    assert!(
        c.text.contains("Content-Security-Policy"),
        "only text blocks are read"
    );
    assert!(!c.text.contains("sig"));
    assert_eq!((c.usage.input_tokens, c.usage.output_tokens), (812, 64));

    let (uri, h, body) = fake.last();
    assert_eq!(uri, "/v1/messages");
    assert_eq!(h["x-api-key"], "sk-ant-test");
    assert_eq!(h["anthropic-version"], "2026-10-21");
    assert_eq!(body["model"], "claude-haiku-5-5");
    assert_eq!(body["max_tokens"], 1234);
    assert_eq!(body["system"], "system text");
    assert_eq!(body["messages"][0], json!({"role": "user", "content": "hello"}));
    assert_eq!(body["output_config"]["format"]["type"], "json_schema");
    assert!(
        body.get("temperature").is_none(),
        "2026-10-21 rejects temperature"
    );

    fake.reply("anthropic_refusal.json");
    assert!(matches!(
        p.complete(req("claude-haiku-5-5")).await,
        Err(AiError::Refused)
    ));

    fake.reply("anthropic_models.json");
    let models = p.list_models().await.unwrap();
    assert_eq!(models[0].id, "claude-sonnet-5-5");
    assert_eq!(models[0].name, "Claude Sonnet 5.5");
    assert!(fake.last().0.starts_with("/v1/models"));
}

#[tokio::test]
async fn openai_first_party_and_compatible_contracts() {
    let (fake, client, base) = start().await;
    let first = OpenAi::with_base(client.clone(), "sk-test".into(), &base, OpenAiFlavour::First).unwrap();
    fake.reply("openai_chat.json");
    let c = first.complete(req("test-model")).await.unwrap();
    assert_eq!(c.text, r#"{"headline": "h", "body": "b"}"#);
    assert_eq!((c.usage.input_tokens, c.usage.output_tokens), (500, 40));
    let (uri, h, body) = fake.last();
    assert_eq!(uri, "/v1/chat/completions");
    assert_eq!(h["authorization"], "Bearer sk-test");
    assert_eq!(body["messages"][0]["role"], "developer");
    assert_eq!(body["max_completion_tokens"], 1234);
    assert_eq!(body["response_format"]["type"], "json_schema");
    assert_eq!(body["response_format"]["json_schema"]["name"], "summary");
    assert_eq!(body["response_format"]["json_schema"]["strict"], true);

    let compat = OpenAi::with_base(client, "or-test".into(), &base, OpenAiFlavour::Compatible).unwrap();
    compat.complete(req("vendor/model")).await.unwrap();
    let (_, _, body) = fake.last();
    assert_eq!(body["messages"][0]["role"], "system");
    assert_eq!(body["max_tokens"], 1234);
    assert!(body.get("max_completion_tokens").is_none());

    fake.reply("openai_refusal.json");
    assert!(matches!(
        first.complete(req("test-model")).await,
        Err(AiError::Refused)
    ));

    fake.reply("openai_models.json");
    assert_eq!(first.list_models().await.unwrap()[0].id, "test-model");
}

#[tokio::test]
async fn gemini_generate_content_contract() {
    let (fake, client, base) = start().await;
    let p = Gemini::with_base(client, "g-test".into(), &base).unwrap();
    fake.reply("gemini_generate.json");
    let c = p.complete(req("test-gemini")).await.unwrap();
    assert_eq!(
        c.text, r#"{"headline": "h", "body": "b"}"#,
        "thought parts are skipped"
    );
    assert_eq!((c.usage.input_tokens, c.usage.output_tokens), (300, 42));
    let (uri, h, body) = fake.last();
    assert_eq!(uri, "/v1/models/test-gemini:generateContent", "no key in the URL");
    assert_eq!(h["x-goog-api-key"], "g-test");
    assert_eq!(body["systemInstruction"]["parts"][0]["text"], "system text");
    assert_eq!(body["contents"][0]["parts"][0]["text"], "hello");
    assert_eq!(body["generationConfig"]["maxOutputTokens"], 1234);
    assert_eq!(body["generationConfig"]["responseMimeType"], "application/json");
    assert!(body["generationConfig"]["responseJsonSchema"].is_object());

    fake.reply("gemini_truncated.json");
    assert!(matches!(
        p.complete(req("test-gemini")).await,
        Err(AiError::Truncated)
    ));

    fake.reply("gemini_models.json");
    let models = p.list_models().await.unwrap();
    assert_eq!(models.len(), 1, "embedding-only models are left out");
    assert_eq!(models[0].id, "test-gemini");
}

#[tokio::test]
async fn ollama_chat_contract() {
    let (fake, client, base) = start().await;
    let p = Ollama::new(client, base.trim_end_matches("v1/")).unwrap();
    fake.reply("ollama_chat.json");
    let c = p.complete(req("qwen3:14b")).await.unwrap();
    assert_eq!((c.usage.input_tokens, c.usage.output_tokens), (200, 20));
    let (uri, _, body) = fake.last();
    assert_eq!(uri, "/api/chat");
    assert_eq!(body["stream"], false);
    assert_eq!(body["messages"][0]["role"], "system");
    assert_eq!(body["options"]["num_predict"], 1234);
    assert!(body["format"].is_object(), "schema goes in `format`");

    fake.reply("ollama_tags.json");
    assert_eq!(p.list_models().await.unwrap()[0].id, "qwen3:14b");
}

#[tokio::test]
async fn errors_are_redacted_and_bad_models_refused() {
    let (fake, client, base) = start().await;
    let p = OpenAi::with_base(client, "sk-test".into(), &base, OpenAiFlavour::First).unwrap();
    let key = ["sk-proj-", "Ab3dEf6hIj9kLm2nOp5qRs8tUv1wXy4zAb7cDe0fGh3iJk"].concat();
    fake.status(
        401,
        &json!({"error": {"message": format!("Incorrect API key provided: {key}")}}).to_string(),
    );
    let err = p.complete(req("test-model")).await.unwrap_err().to_string();
    assert!(err.contains("401"), "{err}");
    assert!(!err.contains(&key), "{err}");
    let n = fake.seen.lock().unwrap().len();
    assert!(p.complete(req("../files")).await.is_err());
    assert_eq!(
        fake.seen.lock().unwrap().len(),
        n,
        "an invalid model name is never sent"
    );
}

#[tokio::test]
async fn compatible_base_urls_must_be_public() {
    let client = Client::builder(Arc::new(StaticDns::new())).build().unwrap();
    for bad in [
        "http://127.0.0.1:11434/v1",
        "http://localhost:1234/v1",
        "http://ollama:11434",
        "http://10.0.0.5/v1",
        "http://169.254.169.254/",
    ] {
        assert!(
            OpenAi::with_base(client.clone(), "k".into(), bad, OpenAiFlavour::Compatible).is_err(),
            "{bad} must be refused"
        );
    }
    assert!(
        ai::providers::check_base_url(&client, "http://api.example.com/v1").is_err(),
        "https only"
    );
    assert!(ai::providers::check_base_url(&client, "https://openrouter.ai/api/v1").is_ok());
}
