#![allow(clippy::unwrap_used, clippy::expect_used)] // test code

//! Live smoke tests, one per provider, behind SEALANT_LIVE_AI=1. Each runs
//! only when its key (or OLLAMA_URL) is set, lists models, and asks for one
//! schema-valid summary. Never part of CI: they spend money and need network.
//!
//!   SEALANT_LIVE_AI=1 ANTHROPIC_API_KEY=... cargo test -p ai --test live -- --nocapture
//!
//! Models: SEALANT_LIVE_<PROVIDER>_MODEL (Anthropic defaults to the seed
//! triage model claude-haiku-5-5; the others have no default, per docs/AI.md
//! "never hardcode names").

use std::{sync::Arc, time::Duration};

use ai::{
    Anthropic, CompletionRequest, Gemini, LlmProvider, Message, Ollama, OpenAi, OpenAiFlavour, Role, Task,
    prompts, schema,
};
use safe_http::{Client, HickoryDns};

fn enabled() -> bool {
    std::env::var("SEALANT_LIVE_AI").as_deref() == Ok("1")
}

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

fn client() -> Client {
    Client::builder(Arc::new(HickoryDns::from_system().unwrap()))
        .user_agent("Sealant/1.0 (live smoke test)")
        .build()
        .unwrap()
}

async fn smoke(p: &dyn LlmProvider, model: &str) {
    let models = p.list_models().await.unwrap();
    assert!(!models.is_empty(), "{:?}: no models listed", p.id());
    let prompt = prompts::get(Task::Summary);
    let schema_v = prompt.schema().unwrap();
    let c = p
        .complete(CompletionRequest {
            model: model.into(),
            system: prompt.system(),
            messages: vec![Message {
                role: Role::User,
                content: "Site: app.example\nGrade C (61/100)\n<untrusted-abc>F1 | web.headers.csp | severity medium\nTitle: No Content-Security-Policy header</untrusted-abc>".into(),
            }],
            schema: Some(schema_v.clone()),
            schema_name: "summary".into(),
            max_tokens: 2000,
            timeout: Duration::from_secs(180),
        })
        .await
        .unwrap();
    let start = c.text.find('{').unwrap();
    let v: serde_json::Value = serde_json::from_str(&c.text[start..=c.text.rfind('}').unwrap()]).unwrap();
    schema::validate(&schema_v, &v).unwrap();
    assert!(c.usage.output_tokens > 0);
    eprintln!(
        "{:?} {model}: ok, {} in / {} out",
        p.id(),
        c.usage.input_tokens,
        c.usage.output_tokens
    );
}

#[tokio::test]
async fn anthropic_live() {
    let (true, Some(key)) = (enabled(), env("ANTHROPIC_API_KEY")) else {
        return;
    };
    let model = env("SEALANT_LIVE_ANTHROPIC_MODEL").unwrap_or_else(|| "claude-haiku-5-5".into());
    smoke(&Anthropic::new(client(), key).unwrap(), &model).await;
}

#[tokio::test]
async fn openai_live() {
    let (true, Some(key), Some(model)) = (enabled(), env("OPENAI_API_KEY"), env("SEALANT_LIVE_OPENAI_MODEL"))
    else {
        return;
    };
    smoke(&OpenAi::new(client(), key).unwrap(), &model).await;
}

#[tokio::test]
async fn gemini_live() {
    let (true, Some(key), Some(model)) = (enabled(), env("GEMINI_API_KEY"), env("SEALANT_LIVE_GEMINI_MODEL"))
    else {
        return;
    };
    smoke(&Gemini::new(client(), key).unwrap(), &model).await;
}

#[tokio::test]
async fn openai_compatible_live() {
    let (true, Some(base), Some(key), Some(model)) = (
        enabled(),
        env("SEALANT_LIVE_COMPATIBLE_BASE_URL"),
        env("SEALANT_LIVE_COMPATIBLE_KEY"),
        env("SEALANT_LIVE_COMPATIBLE_MODEL"),
    ) else {
        return;
    };
    let p = OpenAi::with_base(client(), key, &base, OpenAiFlavour::Compatible).unwrap();
    smoke(&p, &model).await;
}

#[tokio::test]
async fn ollama_live() {
    let (true, Some(base), Some(model)) = (enabled(), env("OLLAMA_URL"), env("SEALANT_LIVE_OLLAMA_MODEL"))
    else {
        return;
    };
    let url = safe_http::Url::parse(&base).unwrap();
    let c = Client::builder(Arc::new(HickoryDns::from_system().unwrap()))
        .allow_internal_service(url.host_str().unwrap(), url.port_or_known_default().unwrap())
        .build()
        .unwrap();
    smoke(&Ollama::new(c, &base).unwrap(), &model).await;
}
