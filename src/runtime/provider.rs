use std::sync::Arc;

use strands::models::anthropic::AnthropicModel;
use strands::models::openai::OpenAIModel;
use strands::models::{CacheConfig, Model};

pub const DEFAULT_MODEL: &str = "claude-haiku-5-5";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderKind {
    Anthropic,
    OpenAI,
}

impl ProviderKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Anthropic => "anthropic",
            Self::OpenAI => "openai",
        }
    }

    pub fn key_env(self) -> &'static str {
        match self {
            Self::Anthropic => "ANTHROPIC_API_KEY",
            Self::OpenAI => "OPENAI_API_KEY",
        }
    }
}

/// Infers the provider directly from the model name without silent fallback.
pub fn provider_for_model(model: &str) -> Result<ProviderKind, String> {
    let lower = model.trim().to_ascii_lowercase();
    if lower.starts_with("claude") {
        Ok(ProviderKind::Anthropic)
    } else if lower.starts_with("gpt")
        || lower.starts_with("o1")
        || lower.starts_with("o3")
        || lower.starts_with("o4")
    {
        Ok(ProviderKind::OpenAI)
    } else {
        Err(format!(
            "unknown provider for model '{model}': use a claude-* or gpt-*/o* model name"
        ))
    }
}

/// Formats an actionable missing-key error, appending a model flag hint if the
/// other provider's API key is already set (without ever falling back silently).
fn missing_key_error(kind: ProviderKind, model_id: &str, other_key_set: bool) -> String {
    let env_name = kind.key_env();
    let mut msg = format!(
        "missing {env_name} for model '{model_id}': export {env_name}=<your-key> and retry"
    );
    if other_key_set {
        match kind {
            ProviderKind::Anthropic => {
                msg.push_str(" (OPENAI_API_KEY is set; pass --model gpt-5.4)");
            }
            ProviderKind::OpenAI => {
                msg.push_str(&format!(
                    " (ANTHROPIC_API_KEY is set; pass --model {DEFAULT_MODEL})"
                ));
            }
        }
    }
    msg
}

/// Validates the required API key upfront and constructs the configured model.
/// Never falls back to a different provider or model.
pub fn build_live_model(model_id: &str) -> Result<(ProviderKind, Arc<dyn Model>), String> {
    let kind = provider_for_model(model_id)?;
    let env_name = kind.key_env();
    let other_kind = match kind {
        ProviderKind::Anthropic => ProviderKind::OpenAI,
        ProviderKind::OpenAI => ProviderKind::Anthropic,
    };
    let other_key_set = std::env::var(other_kind.key_env())
        .ok()
        .is_some_and(|s| !s.trim().is_empty());
    let api_key = std::env::var(env_name)
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| missing_key_error(kind, model_id, other_key_set))?;

    let model: Arc<dyn Model> = match kind {
        ProviderKind::Anthropic => Arc::new(
            AnthropicModel::builder()
                .model_id(model_id)
                .max_tokens(16384)
                .cache_config(CacheConfig::default())
                .api_key(api_key)
                .build()
                .map_err(|e| format!("cannot initialize Anthropic model '{model_id}': {e}"))?,
        ),
        ProviderKind::OpenAI => Arc::new(
            OpenAIModel::builder()
                .model_id(model_id)
                .api_key(api_key)
                .build()
                .map_err(|e| format!("cannot initialize OpenAI model '{model_id}': {e}"))?,
        ),
    };
    Ok((kind, model))
}
