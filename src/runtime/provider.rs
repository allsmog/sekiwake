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

/// Validates the required API key upfront and constructs the configured model.
/// Never falls back to a different provider or model.
pub fn build_live_model(model_id: &str) -> Result<(ProviderKind, Arc<dyn Model>), String> {
    let kind = provider_for_model(model_id)?;
    let env_name = kind.key_env();
    let api_key = std::env::var(env_name)
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            format!(
                "missing {env_name} for model '{model_id}': export {env_name}=<your-key> and retry"
            )
        })?;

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
