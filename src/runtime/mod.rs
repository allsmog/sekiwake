mod fake_model;
mod provider;

pub use fake_model::{fake_model, fake_model_with_log};
pub use provider::{DEFAULT_MODEL, ProviderKind, build_live_model, provider_for_model};
