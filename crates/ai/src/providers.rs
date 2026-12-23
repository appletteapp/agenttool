//! Provider clients. All requests go through safe-http (CLAUDE.md), never
//! follow redirects (a redirect must not carry our key elsewhere) and never
//! log keys. Each client's docs are linked above it; shapes come from those
//! pages, not from memory.

use std::time::Duration;

use async_trait::async_trait;
use safe_http::{Client, HeaderMap, HeaderValue, Method, Request, Url, header};
use serde_json::{Value, json};

use crate::{AiError, Completion, CompletionRequest, LlmProvider, ModelInfo, ProviderId, Role, Usage};

/// Largest provider response we read.
const RESPONSE_CAP: usize = 4 * 1024 * 1024;
const LIST_TIMEOUT: Duration = Duration::from_secs(20);

/// A model name we will put in a URL or body: letters, digits and `.-_:/@`,
/// as model IDs and Ollama tags use, and nothing that could change a path.
pub fn valid_model(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 200
        && !id.contains("..")
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || ".-_:/@".contains(c))
}

/// A user-supplied OpenAI-compatible base URL: public https only (docs/AI.md:
/// "custom base URLs must be public HTTPS and pass safe-http").
pub fn check_base_url(client: &Client, input: &str) -> Result<Url, String> {
    let url = client.check(input).map_err(|e| e.to_string())?;
    if url.scheme() != "https" {
        return Err("The base URL must use https.".into());
    }
    if url.query().is_some() {
        return Err("The base URL can't have a query string.".into());
    }
    Ok(url)
}

fn check_model(id: &str) -> Result<(), AiError> {
    if valid_model(id) {
        Ok(())
    } else {
        Err(AiError::Config("That model name isn't valid.".into()))
    }
}

fn hv(v: &str) -> Result<HeaderValue, AiError> {
    let mut h = HeaderValue::from_str(v)
        .map_err(|_| AiError::Config("That key has characters a header can't carry.".into()))?;
    h.set_sensitive(true);
    Ok(h)
}

/// Joins `path` onto `base`, keeping the base's own path (`/v1` and similar).
fn join(base: &Url, path: &str) -> Result<Url, AiError> {
    let mut b = base.clone();
    if !b.path().ends_with('/') {
        b.set_path(&format!("{}/", b.path()));
    }
    b.join(path.trim_start_matches('/'))
        .map_err(|_| AiError::Config("That base URL isn't valid.".into()))
}

async fn send(
    client: &Client,
    method: Method,
    url: Url,
    mut headers: HeaderMap,
    body: Option<&Value>,
    timeout: Duration,
) -> Result<Value, AiError> {
    let mut req = Request::get(url);
    req.method = method;
    req.follow_redirects = false;
    req.max_body = RESPONSE_CAP;
    req.timeout = Some(timeout);
    if let Some(b) = body {
        headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
        req.body = Some(
            serde_json::to_vec(b)
                .map_err(|e| AiError::Shape(e.to_string()))?
                .into(),
        );
    }
    req.headers = headers;
    let res = client.send(req).await?;
    let json: Value = serde_json::from_slice(&res.body).unwrap_or(Value::Null);
    if !res.status.is_success() {
        // Provider error text can echo part of a key: redact it, keep it short.
        let raw = json
            .pointer("/error/message")
            .or_else(|| json.pointer("/error"))
            .and_then(Value::as_str)
            .map(str::to_owned)
            .unwrap_or_else(|| res.status.canonical_reason().unwrap_or("error").to_owned());
        return Err(AiError::Status {
            status: res.status.as_u16(),
            message: crate::redact::redact(&raw, 300),
        });
    }
    if res.truncated {
        return Err(AiError::Shape("response too large".into()));
    }
    if json.is_null() {
        return Err(AiError::Shape("not JSON".into()));
    }
    Ok(json)
}

/// Most tokens one reply may claim. Bridge replies come from the user's
/// browser, so their counts are bounded before anything adds them up.
pub const MAX_REPORTED_TOKENS: u64 = 10_000_000;

fn tokens(v: &Value, ptr: &str) -> u64 {
    v.pointer(ptr)
        .and_then(Value::as_u64)
        .unwrap_or(0)
        .min(MAX_REPORTED_TOKENS)
}

fn role(r: Role) -> &'static str {
    match r {
        Role::User => "user",
        Role::Assistant => "assistant",
    }
}

/// Anthropic Messages API.
/// Docs: https://platform.claude.com/docs/en/api/messages
/// Structured outputs (`output_config.format`): https://platform.claude.com/docs/en/build-with-claude/structured-outputs
/// Models list: https://platform.claude.com/docs/en/api/models/list
/// API version 2026-10-21 rejects `temperature`, `top_p` and `top_k`, so none
/// are sent. Thinking may be on by default; only `text` blocks are read.
pub struct Anthropic {
    client: Client,
    base: Url,
    key: String,
}

pub const ANTHROPIC_BASE: &str = "https://api.anthropic.com/v1/";
const ANTHROPIC_VERSION: &str = "2026-10-21";

impl Anthropic {
    pub fn new(client: Client, key: String) -> Result<Self, AiError> {
        Self::with_base(client, key, ANTHROPIC_BASE)
    }

    pub fn with_base(client: Client, key: String, base: &str) -> Result<Self, AiError> {
        let base = Url::parse(base).map_err(|_| AiError::Config("bad base URL".into()))?;
        Ok(Self { client, base, key })
    }

    fn headers(&self) -> Result<HeaderMap, AiError> {
        let mut h = HeaderMap::new();
        h.insert("x-api-key", hv(&self.key)?);
        h.insert("anthropic-version", HeaderValue::from_static(ANTHROPIC_VERSION));
        Ok(h)
    }

    pub fn body(req: &CompletionRequest) -> Value {
        let messages: Vec<Value> = req
            .messages
            .iter()
            .map(|m| json!({"role": role(m.role), "content": m.content}))
            .collect();
        let mut body = json!({
            "model": req.model,
            "max_tokens": req.max_tokens,
            "system": req.system,
            "messages": messages,
        });
        if let Some(s) = &req.schema {
            body["output_config"] = json!({"format": {"type": "json_schema", "schema": s}});
        }
        body
    }

    pub fn parse(v: &Value) -> Result<Completion, AiError> {
        match v.get("stop_reason").and_then(Value::as_str) {
            Some("refusal") => return Err(AiError::Refused),
            Some("max_tokens") => return Err(AiError::Truncated),
            _ => {}
        }
        let blocks = v
            .get("content")
            .and_then(Value::as_array)
            .ok_or_else(|| AiError::Shape("no content".into()))?;
        let text: String = blocks
            .iter()
            .filter(|b| b.get("type").and_then(Value::as_str) == Some("text"))
            .filter_map(|b| b.get("text").and_then(Value::as_str))
            .collect();
        Ok(Completion {
            text,
            usage: Usage {
                input_tokens: tokens(v, "/usage/input_tokens"),
                output_tokens: tokens(v, "/usage/output_tokens"),
            },
        })
    }
}

#[async_trait]
impl LlmProvider for Anthropic {
    fn id(&self) -> ProviderId {
        ProviderId::Anthropic
    }

    async fn list_models(&self) -> Result<Vec<ModelInfo>, AiError> {
        let url = join(&self.base, "models?limit=1000")?;
        let v = send(
            &self.client,
            Method::GET,
            url,
            self.headers()?,
            None,
            LIST_TIMEOUT,
        )
        .await?;
        Ok(v.get("data")
            .and_then(Value::as_array)
            .map(|d| {
                d.iter()
                    .filter_map(|m| {
                        let id = m.get("id")?.as_str()?.to_owned();
                        let name = m
                            .get("display_name")
                            .and_then(Value::as_str)
                            .unwrap_or(&id)
                            .to_owned();
                        Some(ModelInfo { id, name })
                    })
                    .collect()
            })
            .unwrap_or_default())
    }

    async fn complete(&self, req: CompletionRequest) -> Result<Completion, AiError> {
        check_model(&req.model)?;
        let url = join(&self.base, "messages")?;
        let v = send(
            &self.client,
            Method::POST,
            url,
            self.headers()?,
            Some(&Self::body(&req)),
            req.timeout,
        )
        .await?;
        Self::parse(&v)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenAiFlavour {
    /// api.openai.com: `developer` role and `max_completion_tokens`.
    First,
    /// OpenAI-compatible servers (OpenRouter, Groq, Mistral, LM Studio...):
    /// the older `system` role and `max_tokens`, which they accept widely.
    Compatible,
}

/// OpenAI Chat Completions, and OpenAI-compatible APIs.
/// Docs: https://developers.openai.com/api/reference/resources/chat
/// Models list: https://developers.openai.com/api/reference/resources/models
/// Structured outputs: `response_format: {type: "json_schema", json_schema:
/// {name, schema, strict: true}}`; `message.refusal` is set when it declines.
pub struct OpenAi {
    client: Client,
    base: Url,
    key: String,
    flavour: OpenAiFlavour,
}

pub const OPENAI_BASE: &str = "https://api.openai.com/v1/";

impl OpenAi {
    pub fn new(client: Client, key: String) -> Result<Self, AiError> {
        Self::with_base(client, key, OPENAI_BASE, OpenAiFlavour::First)
    }

    /// For compatible APIs, `base` is user-supplied: the client's SSRF
    /// policy refuses private and reserved addresses here and on every
    /// request. Saving a key also requires https (`check_base_url`).
    pub fn with_base(
        client: Client,
        key: String,
        base: &str,
        flavour: OpenAiFlavour,
    ) -> Result<Self, AiError> {
        let base = client.check(base).map_err(|e| AiError::Config(e.to_string()))?;
        Ok(Self {
            client,
            base,
            key,
            flavour,
        })
    }

    fn headers(&self) -> Result<HeaderMap, AiError> {
        let mut h = HeaderMap::new();
        if !self.key.is_empty() {
            h.insert(header::AUTHORIZATION, hv(&format!("Bearer {}", self.key))?);
        }
        Ok(h)
    }

    pub fn body(req: &CompletionRequest, flavour: OpenAiFlavour) -> Value {
        let (sys_role, max_field) = match flavour {
            OpenAiFlavour::First => ("developer", "max_completion_tokens"),
            OpenAiFlavour::Compatible => ("system", "max_tokens"),
        };
        let mut messages = vec![json!({"role": sys_role, "content": req.system})];
        messages.extend(
            req.messages
                .iter()
                .map(|m| json!({"role": role(m.role), "content": m.content})),
        );
        let mut body = json!({"model": req.model, "messages": messages});
        body[max_field] = json!(req.max_tokens);
        if let Some(s) = &req.schema {
            body["response_format"] = json!({
                "type": "json_schema",
                "json_schema": {"name": req.schema_name, "schema": s, "strict": true}
            });
        }
        body
    }

    pub fn parse(v: &Value) -> Result<Completion, AiError> {
        let choice = v
            .pointer("/choices/0")
            .ok_or_else(|| AiError::Shape("no choices".into()))?;
        if choice.pointer("/message/refusal").is_some_and(|r| !r.is_null()) {
            return Err(AiError::Refused);
        }
        match choice.get("finish_reason").and_then(Value::as_str) {
            Some("length") => return Err(AiError::Truncated),
            Some("content_filter") => return Err(AiError::Refused),
            _ => {}
        }
        let text = choice
            .pointer("/message/content")
            .and_then(Value::as_str)
            .ok_or_else(|| AiError::Shape("no message content".into()))?
            .to_owned();
        Ok(Completion {
            text,
            usage: Usage {
                input_tokens: tokens(v, "/usage/prompt_tokens"),
                output_tokens: tokens(v, "/usage/completion_tokens"),
            },
        })
    }
}

#[async_trait]
impl LlmProvider for OpenAi {
    fn id(&self) -> ProviderId {
        match self.flavour {
            OpenAiFlavour::First => ProviderId::Openai,
            OpenAiFlavour::Compatible => ProviderId::OpenaiCompatible,
        }
    }

    async fn list_models(&self) -> Result<Vec<ModelInfo>, AiError> {
        let url = join(&self.base, "models")?;
        let v = send(
            &self.client,
            Method::GET,
            url,
            self.headers()?,
            None,
            LIST_TIMEOUT,
        )
        .await?;
        Ok(v.get("data")
            .and_then(Value::as_array)
            .map(|d| {
                d.iter()
                    .filter_map(|m| {
                        let id = m.get("id")?.as_str()?.to_owned();
                        Some(ModelInfo { name: id.clone(), id })
                    })
                    .collect()
            })
            .unwrap_or_default())
    }

    async fn complete(&self, req: CompletionRequest) -> Result<Completion, AiError> {
        check_model(&req.model)?;
        let url = join(&self.base, "chat/completions")?;
        let body = Self::body(&req, self.flavour);
        let v = send(
            &self.client,
            Method::POST,
            url,
            self.headers()?,
            Some(&body),
            req.timeout,
        )
        .await?;
        Self::parse(&v)
    }
}

/// Google Gemini `generateContent`.
/// Docs: https://aistudio.google.com/api-reference/generate-content
/// (endpoint `POST /v1beta/models/{model}:generateContent`; `systemInstruction`;
/// `generationConfig.maxOutputTokens`, `responseMimeType`, `responseJsonSchema`;
/// response `candidates[].content.parts[].text`, `finishReason`,
/// `usageMetadata.promptTokenCount`, `candidatesTokenCount`, `thoughtsTokenCount`).
/// Host and the `x-goog-api-key` header: https://aistudio.google.com/docs/text-generation
/// Request fields confirmed at https://aistudio.google.com/api-reference/generate-content/generate-content:
/// `contents` (required, `Content` = `role` + `parts`), `systemInstruction`, `generationConfig`.
/// TODO(docs): the reference pages read so far don't show the `models.list`
/// response wrapper (`models`, `nextPageToken`, `supportedGenerationMethods`)
/// or say plainly that `responseJsonSchema` pairs with `responseMimeType`.
/// Both follow the long-standing shape; confirm with the smoke test
/// (SEALANT_LIVE_AI=1) before relying on Gemini.
pub struct Gemini {
    client: Client,
    base: Url,
    key: String,
}

pub const GEMINI_BASE: &str = "https://generativelanguage.googleapis.com/v1beta/";

impl Gemini {
    pub fn new(client: Client, key: String) -> Result<Self, AiError> {
        Self::with_base(client, key, GEMINI_BASE)
    }

    pub fn with_base(client: Client, key: String, base: &str) -> Result<Self, AiError> {
        let base = Url::parse(base).map_err(|_| AiError::Config("bad base URL".into()))?;
        Ok(Self { client, base, key })
    }

    fn headers(&self) -> Result<HeaderMap, AiError> {
        let mut h = HeaderMap::new();
        // Header only: a `?key=` query would land in logs.
        h.insert("x-goog-api-key", hv(&self.key)?);
        Ok(h)
    }

    pub fn body(req: &CompletionRequest) -> Value {
        let contents: Vec<Value> = req
            .messages
            .iter()
            .map(|m| {
                let r = match m.role {
                    Role::User => "user",
                    Role::Assistant => "model",
                };
                json!({"role": r, "parts": [{"text": m.content}]})
            })
            .collect();
        let mut config = json!({"maxOutputTokens": req.max_tokens});
        if let Some(s) = &req.schema {
            config["responseMimeType"] = json!("application/json");
            config["responseJsonSchema"] = s.clone();
        }
        json!({
            "systemInstruction": {"parts": [{"text": req.system}]},
            "contents": contents,
            "generationConfig": config,
        })
    }

    pub fn parse(v: &Value) -> Result<Completion, AiError> {
        if v.pointer("/promptFeedback/blockReason").is_some() {
            return Err(AiError::Refused);
        }
        let cand = v
            .pointer("/candidates/0")
            .ok_or_else(|| AiError::Shape("no candidates".into()))?;
        match cand.get("finishReason").and_then(Value::as_str) {
            Some("MAX_TOKENS") => return Err(AiError::Truncated),
            Some("SAFETY" | "RECITATION" | "BLOCKLIST" | "PROHIBITED_CONTENT" | "SPII" | "LANGUAGE") => {
                return Err(AiError::Refused);
            }
            _ => {}
        }
        let text: String = cand
            .pointer("/content/parts")
            .and_then(Value::as_array)
            .map(|parts| {
                parts
                    .iter()
                    .filter(|p| p.get("thought").and_then(Value::as_bool) != Some(true))
                    .filter_map(|p| p.get("text").and_then(Value::as_str))
                    .collect()
            })
            .unwrap_or_default();
        Ok(Completion {
            text,
            usage: Usage {
                input_tokens: tokens(v, "/usageMetadata/promptTokenCount"),
                // Thinking tokens are billed as output.
                output_tokens: tokens(v, "/usageMetadata/candidatesTokenCount")
                    .saturating_add(tokens(v, "/usageMetadata/thoughtsTokenCount")),
            },
        })
    }
}

#[async_trait]
impl LlmProvider for Gemini {
    fn id(&self) -> ProviderId {
        ProviderId::Gemini
    }

    async fn list_models(&self) -> Result<Vec<ModelInfo>, AiError> {
        let url = join(&self.base, "models?pageSize=1000")?;
        let v = send(
            &self.client,
            Method::GET,
            url,
            self.headers()?,
            None,
            LIST_TIMEOUT,
        )
        .await?;
        Ok(v.get("models")
            .and_then(Value::as_array)
            .map(|d| {
                d.iter()
                    .filter(|m| {
                        m.get("supportedGenerationMethods")
                            .and_then(Value::as_array)
                            .is_none_or(|ms| ms.iter().any(|x| x == "generateContent"))
                    })
                    .filter_map(|m| {
                        let id = m.get("name")?.as_str()?.trim_start_matches("models/").to_owned();
                        let name = m
                            .get("displayName")
                            .and_then(Value::as_str)
                            .unwrap_or(&id)
                            .to_owned();
                        Some(ModelInfo { id, name })
                    })
                    .collect()
            })
            .unwrap_or_default())
    }

    async fn complete(&self, req: CompletionRequest) -> Result<Completion, AiError> {
        check_model(&req.model)?;
        let model = req.model.trim_start_matches("models/");
        let url = join(&self.base, &format!("models/{model}:generateContent"))?;
        let v = send(
            &self.client,
            Method::POST,
            url,
            self.headers()?,
            Some(&Self::body(&req)),
            req.timeout,
        )
        .await?;
        Self::parse(&v)
    }
}

/// Ollama `/api/chat` and `/api/tags`.
/// Docs: https://docs.ollama.com/api/chat and https://docs.ollama.com/api/tags
/// `format` takes a JSON schema; `options.num_predict` caps output; with
/// `stream: false` the reply is one object with `message.content`,
/// `done_reason`, `prompt_eval_count` and `eval_count`.
pub struct Ollama {
    client: Client,
    base: Url,
}

impl Ollama {
    /// `client` must be the dedicated Ollama client with the operator's one
    /// internal-service exception (see `safe_http::ClientBuilder::allow_internal_service`).
    pub fn new(client: Client, base: &str) -> Result<Self, AiError> {
        let base = Url::parse(base).map_err(|_| AiError::Config("bad OLLAMA_URL".into()))?;
        Ok(Self { client, base })
    }

    /// The `/api/chat` body. The browser bridge sends this same body.
    pub fn body(req: &CompletionRequest) -> Value {
        let mut messages = vec![json!({"role": "system", "content": req.system})];
        messages.extend(
            req.messages
                .iter()
                .map(|m| json!({"role": role(m.role), "content": m.content})),
        );
        let mut body = json!({
            "model": req.model,
            "messages": messages,
            "stream": false,
            "options": {"num_predict": req.max_tokens},
        });
        if let Some(s) = &req.schema {
            body["format"] = s.clone();
        }
        body
    }

    pub fn parse(v: &Value) -> Result<Completion, AiError> {
        if v.get("done_reason").and_then(Value::as_str) == Some("length") {
            return Err(AiError::Truncated);
        }
        let text = v
            .pointer("/message/content")
            .and_then(Value::as_str)
            .ok_or_else(|| AiError::Shape("no message content".into()))?
            .to_owned();
        Ok(Completion {
            text,
            usage: Usage {
                input_tokens: tokens(v, "/prompt_eval_count"),
                output_tokens: tokens(v, "/eval_count"),
            },
        })
    }
}

#[async_trait]
impl LlmProvider for Ollama {
    fn id(&self) -> ProviderId {
        ProviderId::Ollama
    }

    async fn list_models(&self) -> Result<Vec<ModelInfo>, AiError> {
        let url = join(&self.base, "api/tags")?;
        let v = send(
            &self.client,
            Method::GET,
            url,
            HeaderMap::new(),
            None,
            LIST_TIMEOUT,
        )
        .await?;
        Ok(v.get("models")
            .and_then(Value::as_array)
            .map(|d| {
                d.iter()
                    .filter_map(|m| {
                        let id = m.get("name")?.as_str()?.to_owned();
                        Some(ModelInfo { name: id.clone(), id })
                    })
                    .collect()
            })
            .unwrap_or_default())
    }

    async fn complete(&self, req: CompletionRequest) -> Result<Completion, AiError> {
        check_model(&req.model)?;
        let url = join(&self.base, "api/chat")?;
        let v = send(
            &self.client,
            Method::POST,
            url,
            HeaderMap::new(),
            Some(&Self::body(&req)),
            req.timeout,
        )
        .await?;
        Self::parse(&v)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn model_names_cannot_change_the_path() {
        assert!(valid_model("claude-sonnet-5-5"));
        assert!(valid_model("qwen3:14b"));
        assert!(valid_model("meta-llama/llama-4"));
        assert!(!valid_model("../../v1/files"));
        assert!(!valid_model("a?b"));
        assert!(!valid_model("a b"));
        assert!(!valid_model(""));
    }
}
