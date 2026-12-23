//! Cost estimates from `prices.toml` (list prices with their sources).

use std::sync::LazyLock;

use serde::Deserialize;

use crate::{ProviderId, Usage};

#[derive(Deserialize)]
struct Entry {
    provider: String,
    id: String,
    /// US dollars per million input tokens.
    input: f64,
    output: f64,
}

#[derive(Deserialize)]
struct File {
    model: Vec<Entry>,
}

static PRICES: LazyLock<Vec<Entry>> = LazyLock::new(|| {
    toml::from_str::<File>(include_str!("../prices.toml"))
        .map(|f| f.model)
        .unwrap_or_default()
});

/// Estimated cost in millionths of a US dollar, when the model's price is known.
/// Local models cost nothing.
pub fn cost_micros(provider: ProviderId, model: &str, usage: Usage) -> Option<i64> {
    if provider.is_local() {
        return Some(0);
    }
    let e = PRICES
        .iter()
        .find(|e| e.provider == provider.as_str() && e.id == model)?;
    // $X per million tokens is X micro-dollars per token.
    let micros = usage.input_tokens as f64 * e.input + usage.output_tokens as f64 * e.output;
    Some(micros.round() as i64)
}

/// Worst-case cost of a request before it's sent: its estimated input and
/// all the output it may produce. `None` when the model's price isn't known.
pub fn estimate_micros(provider: ProviderId, req: &crate::CompletionRequest) -> Option<i64> {
    let total = crate::engine::estimate_tokens(req);
    let output = u64::from(req.max_tokens);
    cost_micros(
        provider,
        &req.model,
        Usage {
            input_tokens: total.saturating_sub(output),
            output_tokens: output,
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_unknown_and_local() {
        let u = Usage {
            input_tokens: 1_000_000,
            output_tokens: 100_000,
        };
        assert_eq!(
            cost_micros(ProviderId::Anthropic, "claude-sonnet-5-5", u),
            Some(3_000_000)
        );
        assert_eq!(cost_micros(ProviderId::Openai, "anything", u), None);
        assert_eq!(cost_micros(ProviderId::Ollama, "qwen3:14b", u), Some(0));
        assert!(!PRICES.is_empty(), "prices.toml failed to parse");
    }
}
