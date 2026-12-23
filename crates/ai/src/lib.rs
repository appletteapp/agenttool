//! The AI layer (docs/AI.md): one `LlmProvider` trait, five backends, versioned
//! prompts with JSON schemas, redaction, fencing and rule-based fallbacks.
//!
//! The AI explains, prioritises and writes fixes. It never decides whether a
//! deterministic finding exists: everything here produces text stored beside
//! findings, never changes to them.

pub mod config;
pub mod engine;
pub mod fence;
pub mod prices;
pub mod prompts;
pub mod providers;
pub mod redact;
pub mod schema;
pub mod templates;

use std::time::Duration;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

pub use engine::{Engine, FindingInput, Outputs, Route, Routes, ScanInput, Source, Task};
pub use providers::{Anthropic, Gemini, Ollama, OpenAi, OpenAiFlavour};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderId {
    Anthropic,
    Openai,
    Gemini,
    OpenaiCompatible,
    Ollama,
    /// Ollama on the user's machine, reached through their open browser tab.
    OllamaBridge,
}

impl ProviderId {
    pub fn as_str(self) -> &'static str {
        match self {
            ProviderId::Anthropic => "anthropic",
            ProviderId::Openai => "openai",
            ProviderId::Gemini => "gemini",
            ProviderId::OpenaiCompatible => "openai_compatible",
            ProviderId::Ollama => "ollama",
            ProviderId::OllamaBridge => "ollama_bridge",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "anthropic" => ProviderId::Anthropic,
            "openai" => ProviderId::Openai,
            "gemini" => ProviderId::Gemini,
            "openai_compatible" => ProviderId::OpenaiCompatible,
            "ollama" => ProviderId::Ollama,
            "ollama_bridge" => ProviderId::OllamaBridge,
            _ => return None,
        })
    }

    /// Runs on hardware the user or operator controls: allowed when a
    /// workspace keeps scan data off cloud AI.
    pub fn is_local(self) -> bool {
        matches!(self, ProviderId::Ollama | ProviderId::OllamaBridge)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelInfo {
    pub id: String,
    pub name: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    User,
    Assistant,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Message {
    pub role: Role,
    pub content: String,
}

/// One completion. `schema` asks the provider for JSON matching it; the
/// engine validates the answer itself either way.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompletionRequest {
    pub model: String,
    pub system: String,
    pub messages: Vec<Message>,
    pub schema: Option<serde_json::Value>,
    /// Name for the schema, where the provider wants one (OpenAI).
    pub schema_name: String,
    pub max_tokens: u32,
    #[serde(with = "secs")]
    pub timeout: Duration,
}

mod secs {
    use std::time::Duration;

    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(d: &Duration, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_u64(d.as_secs())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Duration, D::Error> {
        Ok(Duration::from_secs(u64::deserialize(d)?))
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Usage {
    pub input_tokens: u64,
    pub output_tokens: u64,
}

#[derive(Debug, Clone)]
pub struct Completion {
    pub text: String,
    pub usage: Usage,
}

#[derive(Debug, thiserror::Error)]
pub enum AiError {
    #[error(transparent)]
    Http(#[from] safe_http::Error),
    /// The provider answered with an error status. The message is the
    /// provider's own error text, cut short; it never contains our key.
    #[error("the provider answered {status}: {message}")]
    Status { status: u16, message: String },
    #[error("the provider's answer wasn't in the expected shape: {0}")]
    Shape(String),
    #[error("the model declined to answer")]
    Refused,
    #[error("the answer was cut off at the token limit")]
    Truncated,
    #[error("{0}")]
    Config(String),
    #[error("no answer from the local model in time")]
    Waiting,
}

impl AiError {
    /// Worth trying the fallback model.
    pub fn is_transient(&self) -> bool {
        !matches!(self, AiError::Config(_))
    }
}

#[async_trait]
pub trait LlmProvider: Send + Sync {
    fn id(&self) -> ProviderId;
    async fn list_models(&self) -> Result<Vec<ModelInfo>, AiError>;
    async fn complete(&self, req: CompletionRequest) -> Result<Completion, AiError>;
}
