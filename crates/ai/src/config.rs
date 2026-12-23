//! Turns a workspace's AI settings, its decrypted keys and the server's own
//! configuration into routes (docs/AI.md "Three ways to pay for AI").
//! Database-free: the API and worker load and decrypt, then call `routes`.

use std::sync::Arc;

use safe_http::Client;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{
    Anthropic, Gemini, LlmProvider, Ollama, OpenAi, OpenAiFlavour, ProviderId, Route, Routes, Source, Task,
    providers::valid_model,
};

/// One decrypted workspace key. Lives in memory for one AI pass only.
pub struct KeyMaterial {
    pub id: String,
    pub provider: ProviderId,
    pub base_url: Option<String>,
    pub secret: String,
}

impl std::fmt::Debug for KeyMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "KeyMaterial({}, {:?}, [hidden])", self.id, self.provider)
    }
}

/// What the server itself offers.
#[derive(Clone, Default)]
pub struct ServerAi {
    /// Strict, certificate-checking client for cloud providers.
    pub client: Option<Client>,
    /// The self-hosted Ollama and its default model.
    pub ollama: Option<(Arc<Ollama>, String)>,
    /// Sealant's own Anthropic key, when SEALANT_PLATFORM_AI=on.
    pub platform_anthropic: Option<String>,
    /// Platform AI tokens one workspace may use per month
    /// (SEALANT_PLATFORM_MONTHLY_TOKENS, default 1,000,000) until M6 credits.
    pub platform_monthly_tokens: i64,
}

impl ServerAi {
    /// From the environment: OLLAMA_URL + OLLAMA_MODEL for a self-hosted
    /// Ollama, and ANTHROPIC_API_KEY as Sealant's platform key, used only
    /// with SEALANT_PLATFORM_AI=on (plans and credits arrive in M6).
    pub fn from_env(dns: Arc<dyn safe_http::Dns>, user_agent: &str) -> Result<Self, crate::AiError> {
        let env = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
        let build_err = |e: safe_http::Error| crate::AiError::Config(e.to_string());
        // Strict: checks certificates, no lab targets, no pacer.
        let client = Client::builder(dns.clone())
            .user_agent(user_agent)
            .build()
            .map_err(build_err)?;
        let ollama = match (env("OLLAMA_URL"), env("OLLAMA_MODEL")) {
            (Some(url), Some(model)) => {
                let u = safe_http::Url::parse(&url)
                    .map_err(|_| crate::AiError::Config("bad OLLAMA_URL".into()))?;
                let host = u.host_str().unwrap_or_default().to_owned();
                let port = u.port_or_known_default().unwrap_or(11434);
                // Its own client: the one internal exception never reaches
                // the client that takes user-supplied base URLs.
                let oc = Client::builder(dns)
                    .user_agent(user_agent)
                    .allow_internal_service(&host, port)
                    .build()
                    .map_err(build_err)?;
                Some((Arc::new(Ollama::new(oc, &url)?), model))
            }
            _ => None,
        };
        let platform_anthropic = if env("SEALANT_PLATFORM_AI").as_deref() == Some("on") {
            env("ANTHROPIC_API_KEY")
        } else {
            None
        };
        let platform_monthly_tokens = env("SEALANT_PLATFORM_MONTHLY_TOKENS")
            .and_then(|v| v.parse().ok())
            .unwrap_or(1_000_000);
        Ok(Self {
            client: Some(client),
            ollama,
            platform_anthropic,
            platform_monthly_tokens,
        })
    }

    /// The provider for one workspace key, for "Test connection".
    pub fn provider(&self, key: &KeyMaterial) -> Option<Arc<dyn LlmProvider>> {
        provider_for(key, self.client.as_ref()?)
    }
}

/// A route as stored in settings: which key (an `ai_keys` id, "platform" or
/// "ollama") and which model.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteSpec {
    pub key: String,
    pub model: String,
}

/// docs/AI.md seed defaults for Anthropic: Haiku for triage, Sonnet for
/// explanations and fixes, Opus for attack paths; the next tier down as fallback.
pub fn anthropic_defaults(task: Task) -> [&'static str; 2] {
    match task {
        Task::Triage => ["claude-haiku-5-5", "claude-sonnet-5-5"],
        Task::AttackPaths => ["claude-opus-5-5", "claude-sonnet-5-5"],
        _ => ["claude-sonnet-5-5", "claude-haiku-5-5"],
    }
}

/// Parses stored routes, keeping only well-formed entries (at most two per task).
pub fn parse_specs(v: &Value) -> Vec<(Task, Vec<RouteSpec>)> {
    Task::ALL
        .into_iter()
        .filter_map(|t| {
            let list: Vec<RouteSpec> = v
                .get(t.as_str())
                .and_then(|l| serde_json::from_value::<Vec<RouteSpec>>(l.clone()).ok())?
                .into_iter()
                .filter(|s| valid_model(&s.model))
                .take(2)
                .collect();
            Some((t, list))
        })
        .collect()
}

fn provider_for(key: &KeyMaterial, client: &Client) -> Option<Arc<dyn LlmProvider>> {
    let secret = key.secret.clone();
    let p: Arc<dyn LlmProvider> = match key.provider {
        ProviderId::Anthropic => Arc::new(Anthropic::new(client.clone(), secret).ok()?),
        ProviderId::Openai => Arc::new(OpenAi::new(client.clone(), secret).ok()?),
        ProviderId::Gemini => Arc::new(Gemini::new(client.clone(), secret).ok()?),
        ProviderId::OpenaiCompatible => Arc::new(
            OpenAi::with_base(
                client.clone(),
                secret,
                key.base_url.as_deref()?,
                OpenAiFlavour::Compatible,
            )
            .ok()?,
        ),
        ProviderId::Ollama | ProviderId::OllamaBridge => return None,
    };
    Some(p)
}

/// Routes for one AI pass. Stored routes win; tasks without them use the
/// first workspace Anthropic key, then the self-hosted Ollama, then the
/// platform key. `off_cloud` keeps only local models.
pub fn routes(settings: &Value, off_cloud: bool, keys: &[KeyMaterial], server: &ServerAi) -> Routes {
    let make = |spec: &RouteSpec| -> Option<Route> {
        let (provider, source, key_id): (Arc<dyn LlmProvider>, Source, Option<String>) =
            match spec.key.as_str() {
                "ollama" => (server.ollama.as_ref()?.0.clone(), Source::Ollama, None),
                "platform" => {
                    let k = server.platform_anthropic.clone()?;
                    (
                        Arc::new(Anthropic::new(server.client.clone()?, k).ok()?),
                        Source::Platform,
                        None,
                    )
                }
                id => {
                    let key = keys.iter().find(|k| k.id == id)?;
                    (
                        provider_for(key, server.client.as_ref()?)?,
                        Source::Byok,
                        Some(key.id.clone()),
                    )
                }
            };
        if off_cloud && !provider.id().is_local() {
            return None;
        }
        Some(Route {
            provider,
            model: spec.model.clone(),
            source,
            key_id,
        })
    };
    let stored = parse_specs(settings);
    let default_key = keys
        .iter()
        .find(|k| k.provider == ProviderId::Anthropic)
        .map(|k| k.id.clone());
    let mut out = Routes::default();
    for task in Task::ALL {
        let specs: Vec<RouteSpec> = match stored.iter().find(|(t, _)| *t == task) {
            Some((_, s)) if !s.is_empty() => s.clone(),
            _ => {
                let anthropic = |key: String| {
                    anthropic_defaults(task)
                        .iter()
                        .map(|m| RouteSpec {
                            key: key.clone(),
                            model: (*m).to_owned(),
                        })
                        .collect::<Vec<_>>()
                };
                if let Some(k) = &default_key {
                    anthropic(k.clone())
                } else if let Some((_, model)) = &server.ollama {
                    vec![RouteSpec {
                        key: "ollama".into(),
                        model: model.clone(),
                    }]
                } else if server.platform_anthropic.is_some() {
                    anthropic("platform".into())
                } else {
                    vec![]
                }
            }
        };
        let routes: Vec<Route> = specs.iter().filter_map(make).collect();
        if !routes.is_empty() {
            out.0.insert(task, routes);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn client() -> Client {
        Client::builder(Arc::new(safe_http::StaticDns::new()))
            .build()
            .unwrap_or_else(|_| unreachable!())
    }

    fn key(id: &str, p: ProviderId) -> KeyMaterial {
        KeyMaterial {
            id: id.into(),
            provider: p,
            base_url: None,
            secret: "s".into(),
        }
    }

    #[test]
    fn defaults_stored_routes_and_off_cloud() {
        let server = ServerAi {
            client: Some(client()),
            ..Default::default()
        };
        // Nothing configured: rules only.
        assert!(routes(&json!({}), false, &[], &server).is_empty());
        // An Anthropic key gets the seed defaults.
        let r = routes(&json!({}), false, &[key("k1", ProviderId::Anthropic)], &server);
        let triage = &r.0[&Task::Triage];
        assert_eq!(triage[0].model, "claude-haiku-5-5");
        assert_eq!(triage[0].source, Source::Byok);
        assert_eq!(triage[0].key_id.as_deref(), Some("k1"));
        assert_eq!(r.0[&Task::AttackPaths][0].model, "claude-opus-5-5");
        // Stored routes win; unknown keys and bad model names are dropped.
        let stored = json!({"summary": [{"key": "k2", "model": "gpt-x"}, {"key": "nope", "model": "m"}],
                            "explain": [{"key": "k2", "model": "../x"}]});
        let keys = [key("k1", ProviderId::Anthropic), key("k2", ProviderId::Openai)];
        let r = routes(&stored, false, &keys, &server);
        assert_eq!(r.0[&Task::Summary].len(), 1);
        assert_eq!(r.0[&Task::Summary][0].model, "gpt-x");
        assert_eq!(
            r.0[&Task::Explain][0].model,
            "claude-sonnet-5-5",
            "invalid stored list falls back to defaults"
        );
        // Off cloud: no cloud routes survive.
        assert!(routes(&stored, true, &keys, &server).is_empty());
    }
}
