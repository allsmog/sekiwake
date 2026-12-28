use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex, PoisonError, Weak};

use serde::Serialize;
use strands::hooks::{AfterModelCallEvent, BeforeModelCallEvent, HookCallbackOptions, HookOrder};
use strands::models::anthropic::{AnthropicClientConfig, AnthropicModel, AnthropicModelOptions};
use strands::models::openai::{
    ApiKey, OpenAIApi, OpenAIClientConfig, OpenAIModel, OpenAIModelOptions,
};
use strands::models::{BaseModelConfig, BoxStream, CacheConfig, Model, ModelInfo, ModelRequest};
use strands::{Agent, ModelStreamEvent};

use crate::runtime::config::{CustomPrice, SekiwakeConfig, missing_profile};

pub const DEFAULT_MODEL: &str = "claude-haiku-5-5";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum ProviderKind {
    Anthropic,
    OpenAI,
    OpenAICompatible,
}

impl ProviderKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Anthropic => "anthropic",
            Self::OpenAI => "openai",
            Self::OpenAICompatible => "openai-compatible",
        }
    }

    pub fn key_env(self) -> &'static str {
        match self {
            Self::Anthropic => "ANTHROPIC_API_KEY",
            Self::OpenAI | Self::OpenAICompatible => "OPENAI_API_KEY",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "anthropic" => Ok(Self::Anthropic),
            "openai" => Ok(Self::OpenAI),
            "openai-compatible" => Ok(Self::OpenAICompatible),
            other => Err(format!("unsupported provider '{other}'")),
        }
    }
}

/// Infers the provider directly from the model name without silent fallback.
pub fn provider_for_model(model: &str) -> Result<ProviderKind, String> {
    let lower = model.trim().to_ascii_lowercase();
    if lower.starts_with("claude") {
        Ok(ProviderKind::Anthropic)
    } else if ["gpt", "o1", "o3", "o4"]
        .iter()
        .any(|p| lower.starts_with(p))
    {
        Ok(ProviderKind::OpenAI)
    } else {
        Err(format!(
            "unknown provider for model '{model}': use a claude-* or gpt-*/o* model name"
        ))
    }
}

/// True when `base_url` points to a loopback address (`127.0.0.1`, `localhost`, `[::1]`).
pub fn is_loopback_base_url(base_url: &str) -> bool {
    let t = base_url.trim();
    let rest = t
        .strip_prefix("http://")
        .or_else(|| t.strip_prefix("https://"))
        .unwrap_or("");
    let auth = rest.split(['/', '?', '#']).next().unwrap_or("");
    let hp = auth.rsplit_once('@').map_or(auth, |(_, hp)| hp);
    let host = hp
        .strip_prefix('[')
        .and_then(|s| s.split(']').next())
        .unwrap_or_else(|| hp.split(':').next().unwrap_or(""));
    host.eq_ignore_ascii_case("localhost")
        || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

fn read_env(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

fn missing_key_err(env: &str, model: &str) -> String {
    format!("missing {env} for model '{model}': export {env}=<your-key> and retry")
}

/// Validates the required API key upfront and constructs the configured model.
/// Never falls back to a different provider or model.
pub fn build_live_model(model_id: &str) -> Result<(ProviderKind, Arc<dyn Model>), String> {
    let kind = provider_for_model(model_id)?;
    Ok((
        kind,
        build_model_with_base_url(kind, model_id, None, None, None)?,
    ))
}

/// Constructs a model with optional `base_url`, `api_key_env`, and `max_tokens`.
/// Loopback `OpenAICompatible` endpoints without `api_key_env` pass `"local"` so Ollama works keyless.
pub fn build_model_with_base_url(
    kind: ProviderKind,
    model_id: &str,
    base_url: Option<&str>,
    api_key_env: Option<&str>,
    max_tokens: Option<u32>,
) -> Result<Arc<dyn Model>, String> {
    let url = base_url.map(str::trim).filter(|s| !s.is_empty());
    let custom_env = api_key_env.map(str::trim).filter(|s| !s.is_empty());
    let api_key = resolve_api_key(kind, model_id, url, custom_env)?;
    match kind {
        ProviderKind::Anthropic => AnthropicModel::new(AnthropicModelOptions {
            model_id: Some(model_id.to_owned()),
            max_tokens: Some(u64::from(max_tokens.unwrap_or(16384))),
            cache_config: Some(CacheConfig::default()),
            api_key: Some(api_key),
            client_config: url.map(|u| AnthropicClientConfig {
                base_url: Some(u.to_owned()),
                ..Default::default()
            }),
            ..Default::default()
        })
        .map(|m| Arc::new(m) as Arc<dyn Model>)
        .map_err(|e| format!("cannot initialize Anthropic model '{model_id}': {e}")),
        ProviderKind::OpenAI | ProviderKind::OpenAICompatible => {
            OpenAIModel::new(OpenAIModelOptions {
                api: if kind == ProviderKind::OpenAICompatible {
                    OpenAIApi::Chat
                } else {
                    OpenAIApi::Responses
                },
                model_id: Some(model_id.to_owned()),
                max_tokens: max_tokens.map(u64::from),
                api_key: Some(ApiKey::Key(api_key)),
                client_config: url.map(|u| OpenAIClientConfig {
                    base_url: Some(u.to_owned()),
                    ..Default::default()
                }),
                ..Default::default()
            })
            .map(|m| Arc::new(m) as Arc<dyn Model>)
            .map_err(|e| format!("cannot initialize OpenAI model '{model_id}': {e}"))
        }
    }
}

fn resolve_api_key(
    kind: ProviderKind,
    model: &str,
    url: Option<&str>,
    custom_env: Option<&str>,
) -> Result<String, String> {
    if kind == ProviderKind::OpenAICompatible {
        let u =
            url.ok_or_else(|| format!("openai-compatible model '{model}' requires base_url"))?;
        if let Some(env) = custom_env {
            return read_env(env).ok_or_else(|| missing_key_err(env, model));
        }
        if is_loopback_base_url(u) {
            return Ok(read_env("OPENAI_API_KEY").unwrap_or_else(|| "local".to_owned()));
        }
        return read_env(kind.key_env()).ok_or_else(|| missing_key_err(kind.key_env(), model));
    }
    let env = custom_env.unwrap_or_else(|| kind.key_env());
    if let Some(key) = read_env(env) {
        return Ok(key);
    }
    let mut msg = missing_key_err(env, model);
    if custom_env.is_none() {
        match kind {
            ProviderKind::Anthropic if read_env("OPENAI_API_KEY").is_some() => {
                msg.push_str(" (OPENAI_API_KEY is set; pass --model gpt-5.4)");
            }
            ProviderKind::OpenAI if read_env("ANTHROPIC_API_KEY").is_some() => {
                msg.push_str(&format!(
                    " (ANTHROPIC_API_KEY is set; pass --model {DEFAULT_MODEL})"
                ));
            }
            _ => {}
        }
    }
    Err(msg)
}

#[derive(Clone)]
pub struct ResolvedModel {
    pub profile_name: String,
    pub provider: ProviderKind,
    pub model_id: String,
    pub model: Arc<dyn Model>,
    pub fallback_models: Vec<String>,
    pub custom_prices: BTreeMap<String, CustomPrice>,
}

/// Builds the primary model and any operator-configured `fallback` chain for `profile_name`.
pub fn build_model_from_profile(
    cfg: &SekiwakeConfig,
    profile_name: &str,
) -> Result<ResolvedModel, String> {
    let chain = cfg.fallback_chain(profile_name)?;
    let primary = chain
        .first()
        .copied()
        .ok_or_else(|| missing_profile(cfg, profile_name))?;
    let provider = ProviderKind::parse(&primary.provider)?;
    let (mut built, mut custom_prices) = (Vec::with_capacity(chain.len()), BTreeMap::new());
    for (idx, p) in chain.iter().enumerate() {
        let k = ProviderKind::parse(&p.provider)?;
        let m = build_model_with_base_url(
            k,
            &p.model,
            p.base_url.as_deref(),
            p.api_key_env.as_deref(),
            p.max_tokens,
        )
        .map_err(|e| {
            format!(
                "{} '{}': {e}",
                if idx == 0 { "profile" } else { "fallback" },
                p.name
            )
        })?;
        if let Some(price) = p.custom_price() {
            custom_prices.insert(p.model.to_ascii_lowercase(), price);
        }
        built.push((p.model.clone(), m));
    }
    let fallback_models: Vec<String> = built.iter().skip(1).map(|(id, _)| id.clone()).collect();
    let model: Arc<dyn Model> = if built.len() == 1 {
        built
            .into_iter()
            .next()
            .map(|(_, m)| m)
            .ok_or_else(|| missing_profile(cfg, profile_name))?
    } else {
        FailoverModel::new(built)?
    };
    Ok(ResolvedModel {
        profile_name: primary.name.clone(),
        provider,
        model_id: primary.model.clone(),
        model,
        fallback_models,
        custom_prices,
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProfileStatus {
    pub name: String,
    pub is_default: bool,
    pub provider: String,
    pub model: String,
    pub base_url: Option<String>,
    pub key_env: Option<String>,
    pub key_present: bool,
    pub fallback: Vec<String>,
    pub ready: bool,
    pub note: String,
}

/// Summarizes key and endpoint readiness for every configured profile without exposing secrets.
pub fn profile_health_summary(cfg: &SekiwakeConfig) -> Vec<ProfileStatus> {
    cfg.profiles
        .values()
        .map(|p| {
            let (key_env, key_present, ready, note) = match ProviderKind::parse(&p.provider).ok() {
                None => (
                    p.api_key_env.clone(),
                    false,
                    false,
                    format!("unsupported provider '{}'", p.provider),
                ),
                Some(ProviderKind::OpenAICompatible)
                    if p.api_key_env.is_none()
                        && p.base_url.as_deref().is_some_and(is_loopback_base_url) =>
                {
                    (
                        None,
                        true,
                        true,
                        "ready (local loopback; no API key required)".to_owned(),
                    )
                }
                Some(k) => {
                    let env = p
                        .api_key_env
                        .clone()
                        .unwrap_or_else(|| k.key_env().to_owned());
                    let ok = read_env(&env).is_some();
                    let note = if ok {
                        format!("ready ({env} set)")
                    } else {
                        format!("missing {env}")
                    };
                    (Some(env), ok, ok, note)
                }
            };
            ProfileStatus {
                name: p.name.clone(),
                is_default: cfg.default_profile.as_deref() == Some(p.name.as_str()),
                provider: p.provider.clone(),
                model: p.model.clone(),
                base_url: p.base_url.clone(),
                key_env,
                key_present,
                fallback: p.fallback.clone(),
                ready,
                note,
            }
        })
        .collect()
}

type Candidates = Arc<[(String, Arc<dyn Model>)]>;
type FailoverEntry = (usize, Weak<FailoverModel>);
static FAILOVER_REGISTRY: LazyLock<Mutex<Vec<FailoverEntry>>> = LazyLock::new(Mutex::default);

pub(crate) fn lookup_failover(model: &Arc<dyn Model>) -> Option<Arc<FailoverModel>> {
    let ptr = Arc::as_ptr(model).cast::<()>() as usize;
    let mut reg = FAILOVER_REGISTRY
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    reg.retain(|(_, w)| w.strong_count() > 0);
    reg.iter()
        .find(|(a, _)| *a == ptr)
        .and_then(|(_, w)| w.upgrade())
}

/// Advances ONLY along operator-configured `fallback` profiles on transient errors.
pub struct FailoverModel {
    candidates: Candidates,
    active: Arc<AtomicUsize>,
    dispatched: Option<Arc<AtomicUsize>>, // Per agent only. Root callers share the chain.
}

impl FailoverModel {
    pub fn new(candidates: Vec<(String, Arc<dyn Model>)>) -> Result<Arc<Self>, String> {
        if candidates.is_empty() {
            return Err("FailoverModel requires at least one candidate".to_owned());
        }
        Ok(Self::register(candidates.into(), None))
    }

    pub(crate) fn for_agent(&self) -> Arc<Self> {
        Self::register(self.candidates.clone(), Some(self.active.clone()))
    }

    fn register(candidates: Candidates, shared: Option<Arc<AtomicUsize>>) -> Arc<Self> {
        let arc = Arc::new(Self {
            candidates,
            dispatched: shared.is_some().then(Arc::default),
            active: shared.unwrap_or_default(),
        });
        let ptr = Arc::as_ptr(&arc).cast::<()>() as usize;
        let mut reg = FAILOVER_REGISTRY
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        reg.retain(|(_, w)| w.strong_count() > 0);
        reg.push((ptr, Arc::downgrade(&arc)));
        arc
    }

    pub(crate) fn stream_model_id(&self) -> &str {
        let index = self.dispatched.as_ref().unwrap_or(&self.active);
        &self.candidates[index.load(Ordering::Acquire)].0
    }

    pub fn active_index(&self) -> usize {
        self.active.load(Ordering::Acquire)
    }

    pub fn active_model_id(&self) -> &str {
        &self.candidates[self.active_index()].0
    }

    pub fn candidates(&self) -> &[(String, Arc<dyn Model>)] {
        &self.candidates
    }

    pub fn is_transient_error(err: &strands::Error) -> bool {
        match err {
            strands::Error::ModelThrottled(_) | strands::Error::ModelNetwork(_) => true,
            strands::Error::ContextWindowOverflow(_) | strands::Error::MaxTokens(_) => false,
            _ => is_transient_message(&err.to_string()),
        }
    }

    pub fn try_failover(&self, err: &strands::Error) -> bool {
        self.try_failover_from(self.active_index(), err)
    }

    pub(crate) fn try_failover_from(&self, failed_idx: usize, err: &strands::Error) -> bool {
        if !Self::is_transient_error(err) || failed_idx + 1 >= self.candidates.len() {
            return false;
        }
        let next = failed_idx + 1;
        match self
            .active
            .compare_exchange(failed_idx, next, Ordering::AcqRel, Ordering::Acquire)
        {
            Ok(_) => {
                eprintln!(
                    "sekiwake: failover: '{}' transient error ({err}); switching to '{}'",
                    self.candidates[failed_idx].0, self.candidates[next].0
                );
                true
            }
            Err(current) => current > failed_idx,
        }
    }

    pub fn attach_to_agent(self: &Arc<Self>, agent: &mut Agent) {
        let started = self.dispatched.clone().unwrap_or_default();
        if self.dispatched.is_none() {
            let (b_fo, b_idx) = (Arc::clone(self), Arc::clone(&started));
            agent.add_hook(move |_: &mut BeforeModelCallEvent<'_>| {
                b_idx.store(b_fo.active_index(), Ordering::Release);
            });
        }
        let a_fo = Arc::clone(self);
        agent.add_hook_with(
            move |ev: &mut AfterModelCallEvent<'_>| {
                if !ev.retry()
                    && let Some(err) = ev.error()
                    && a_fo.try_failover_from(started.load(Ordering::Acquire), err)
                {
                    ev.set_retry(true);
                }
            },
            HookCallbackOptions {
                order: HookOrder::MODEL_ROUTING,
            },
        );
    }
}

#[strands::async_trait]
impl Model for FailoverModel {
    fn stream(
        &self,
        request: ModelRequest,
    ) -> BoxStream<'static, strands::Result<ModelStreamEvent>> {
        let index = self.active_index();
        if let Some(slot) = &self.dispatched {
            slot.store(index, Ordering::Release);
        }
        self.candidates[index].1.stream(request)
    }

    fn get_config(&self) -> BaseModelConfig {
        let mut cfg = self.candidates[self.active_index()].1.get_config();
        cfg.model_id = Some(self.active_model_id().to_owned());
        cfg
    }

    fn update_config(&self, config: BaseModelConfig) -> strands::Result<()> {
        self.candidates[self.active_index()].1.update_config(config)
    }

    fn model_info(&self) -> ModelInfo {
        self.candidates[self.active_index()].1.model_info()
    }

    fn stateful(&self) -> bool {
        self.candidates[self.active_index()].1.stateful()
    }
}

fn is_transient_message(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    const NON_TRANSIENT: &[&str] = &[
        "unauthorized",
        "forbidden",
        "invalid_api_key",
        "invalid api key",
        "authentication",
        "permission denied",
        "bad request",
    ];
    if ["400", "401", "403", "404", "422"]
        .iter()
        .any(|c| contains_code(&lower, c))
        || NON_TRANSIENT.iter().any(|p| lower.contains(p))
    {
        return false;
    }
    const TRANSIENT: &[&str] = &[
        "rate limit",
        "rate_limit",
        "too many requests",
        "overloaded",
        "timeout",
        "timed out",
        "connection reset",
        "connection refused",
        "service unavailable",
        "bad gateway",
        "gateway timeout",
    ];
    ["429", "500", "502", "503", "504", "529"]
        .iter()
        .any(|c| contains_code(&lower, c))
        || TRANSIENT.iter().any(|p| lower.contains(p))
}

fn contains_code(haystack: &str, code: &str) -> bool {
    let bytes = haystack.as_bytes();
    let mut start = 0;
    while let Some(pos) = haystack[start..].find(code) {
        let (abs, end) = (start + pos, start + pos + code.len());
        if (abs == 0 || !bytes[abs - 1].is_ascii_digit())
            && (end == bytes.len() || !bytes[end].is_ascii_digit())
        {
            return true;
        }
        start = abs + 1;
    }
    false
}
