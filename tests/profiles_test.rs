use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use sekiwake::investigation::{
    BudgetTracker, RunBudget, RunConfig, ThreatModelMode, TokenUsage, estimate_usage_cost_usd,
    run_review,
};
use sekiwake::platform::Store;
use sekiwake::runtime::{
    CustomPrice, FailoverModel, ProviderKind, build_model_from_profile, build_model_with_base_url,
    default_config_path, fake_model, is_loopback_base_url, load_config, parse_config,
    profile_health_summary,
};
use strands::Agent;
use strands::error::ModelError;
use strands::models::Model;
use strands::testing::MockTurn;

static ENV_LOCK: Mutex<()> = Mutex::new(());
static COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let id = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "sekiwake-profiles-test-{label}-{}-{id}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn parse_valid_multi_profile_and_ollama_config() {
    let toml = r#"
# Sekiwake profiles config
[defaults]
profile = "claude-primary" # default profile

[profiles.claude-primary]
provider = "anthropic"
model = "claude-sonnet-5-6"
max_tokens = 16_384
fallback = ["openai-backup", "local-ollama"]

[profiles.openai-backup]
provider = 'openai'
model = 'gpt-5.4'
api_key_env = "OPENAI_API_KEY"
price_input_per_mtok = 2.50
price_output_per_mtok = 15.0
price_cache_read_per_mtok = 0.25

[profiles.local-ollama]
provider = "openai-compatible"
model = "qwen2.5-coder:32b"
base_url = "http://127.0.0.1:11434/v1" # loopback needs no API key
price_input_per_mtok = 0.0
price_output_per_mtok = 0.0
price_cache_read_per_mtok = 0.0
"#;
    let cfg = parse_config(toml).expect("valid config parses");
    assert_eq!(cfg.default_profile.as_deref(), Some("claude-primary"));
    assert_eq!(cfg.profiles.len(), 3);

    let primary = &cfg.profiles["claude-primary"];
    assert_eq!(primary.provider, "anthropic");
    assert_eq!(primary.model, "claude-sonnet-5-6");
    assert_eq!(primary.max_tokens, Some(16384));
    assert_eq!(primary.fallback, vec!["openai-backup", "local-ollama"]);

    let ollama = &cfg.profiles["local-ollama"];
    assert_eq!(ollama.provider, "openai-compatible");
    assert_eq!(
        ollama.base_url.as_deref(),
        Some("http://127.0.0.1:11434/v1")
    );
    assert_eq!(
        ollama.custom_price(),
        Some(CustomPrice {
            input_per_mtok: 0.0,
            output_per_mtok: 0.0,
            cache_read_per_mtok: 0.0,
        })
    );

    let chain: Vec<&str> = cfg
        .fallback_chain("claude-primary")
        .unwrap()
        .into_iter()
        .map(|p| p.name.as_str())
        .collect();
    assert_eq!(
        chain,
        vec!["claude-primary", "openai-backup", "local-ollama"]
    );
}

#[test]
fn parse_config_rejects_malformed_circular_and_unknown_fallbacks() {
    // Missing fallback target
    let err = parse_config(
        r#"
[profiles.a]
provider = "anthropic"
model = "claude-haiku-5-5"
fallback = ["does-not-exist"]
"#,
    )
    .unwrap_err();
    assert!(err.contains("does-not-exist"), "{err}");

    // Direct self-cycle
    let err = parse_config(
        r#"
[profiles.a]
provider = "anthropic"
model = "claude-haiku-5-5"
fallback = ["a"]
"#,
    )
    .unwrap_err();
    assert!(err.contains("circular fallback"), "{err}");

    // Multi-hop cycle a -> b -> c -> a
    let err = parse_config(
        r#"
[profiles.a]
provider = "anthropic"
model = "claude-haiku-5-5"
fallback = ["b"]

[profiles.b]
provider = "openai"
model = "gpt-5.4"
fallback = ["c"]

[profiles.c]
provider = "openai"
model = "gpt-5-mini"
fallback = ["a"]
"#,
    )
    .unwrap_err();
    assert!(err.contains("circular fallback"), "{err}");

    // Unknown [defaults] profile
    let err = parse_config(
        r#"
[defaults]
profile = "ghost"
"#,
    )
    .unwrap_err();
    assert!(err.contains("ghost"), "{err}");

    // Malformed syntax, literal secret in api_key_env, missing base_url for openai-compatible
    for (bad, expected) in [
        ("not_a_key_value", "key = value"),
        ("[unknown]\nx = \"1\"", "unsupported section"),
        ("[profiles.a]\nmodel = \"unterminated", "quoted string"),
        (
            "[profiles.a]\nprovider = \"openai-compatible\"\nmodel = \"llama3\"",
            "requires base_url",
        ),
        (
            "[profiles.a]\nprovider = \"openai\"\nmodel = \"gpt-5\"\napi_key_env = \"sk-literal-bad\"",
            "env var name",
        ),
    ] {
        let err = parse_config(bad).unwrap_err();
        assert!(err.contains(expected), "{bad:?} -> {err}");
    }
}

#[test]
fn load_config_missing_default_returns_empty_and_honors_override() {
    let _guard = ENV_LOCK.lock().unwrap();
    let root = temp_dir("load-cfg");
    let cfg_path = root.join("custom.toml");

    // SAFETY: serialized by ENV_LOCK across tests in this integration test binary.
    unsafe { std::env::set_var("SEKIWAKE_CONFIG", &cfg_path) };
    assert_eq!(default_config_path().as_deref(), Some(cfg_path.as_path()));
    let empty = load_config(None).expect("missing default file returns empty config");
    assert!(empty.profiles.is_empty() && empty.default_profile.is_none());

    fs::write(
        &cfg_path,
        "[profiles.local]\nprovider = \"openai-compatible\"\nmodel = \"llama3\"\nbase_url = \"http://localhost:11434/v1\"\n",
    )
    .unwrap();
    let loaded = load_config(None).expect("load existing override config");
    assert!(loaded.profiles.contains_key("local"));

    // Explicit path with malformed TOML fails with filename context
    let bad_path = root.join("broken.toml");
    fs::write(&bad_path, "[profiles.x]\nmax_tokens = \"not-a-number\"\n").unwrap();
    let err = load_config(Some(&bad_path)).unwrap_err();
    assert!(err.contains("broken.toml"), "{err}");

    unsafe { std::env::remove_var("SEKIWAKE_CONFIG") };
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn ollama_loopback_profile_builds_without_key_and_remote_requires_key() {
    let _guard = ENV_LOCK.lock().unwrap();
    let prev = std::env::var_os("OPENAI_API_KEY");
    unsafe { std::env::remove_var("OPENAI_API_KEY") };

    assert!(is_loopback_base_url("http://127.0.0.1:11434/v1"));
    assert!(is_loopback_base_url("http://localhost:11434/v1"));
    assert!(is_loopback_base_url("http://[::1]:11434/v1"));
    assert!(!is_loopback_base_url("https://api.example.com/v1"));

    let cfg = parse_config(
        r#"
[defaults]
profile = "ollama"

[profiles.ollama]
provider = "openai-compatible"
model = "qwen2.5-coder:32b"
base_url = "http://127.0.0.1:11434/v1"
price_input_per_mtok = 0.0
price_output_per_mtok = 0.0

[profiles.remote-vllm]
provider = "openai-compatible"
model = "qwen2.5-coder:32b"
base_url = "https://vllm.example.com/v1"

[profiles.middle]
provider = "openai-compatible"
model = "middle"
base_url = "http://127.0.0.1:1/v1"
fallback = ["remote-vllm"]

[profiles.primary]
provider = "openai-compatible"
model = "primary"
base_url = "http://127.0.0.1:1/v1"
fallback = ["middle"]
"#,
    )
    .unwrap();

    let resolved = build_model_from_profile(&cfg, "ollama").expect("loopback works without key");
    assert_eq!(resolved.provider, ProviderKind::OpenAICompatible);
    assert_eq!(
        resolved.model.model_id().as_deref(),
        Some("qwen2.5-coder:32b")
    );
    assert!(resolved.fallback_models.is_empty());
    assert!(resolved.custom_prices.contains_key("qwen2.5-coder:32b"));

    let err = match build_model_from_profile(&cfg, "remote-vllm") {
        Ok(_) => panic!("non-loopback endpoint without API key must fail"),
        Err(e) => e,
    };
    assert!(err.contains("OPENAI_API_KEY"), "{err}");

    let health = profile_health_summary(&cfg);
    let ollama_status = health.iter().find(|s| s.name == "ollama").unwrap();
    assert!(ollama_status.ready && ollama_status.is_default && ollama_status.key_env.is_none());
    let remote_status = health.iter().find(|s| s.name == "remote-vllm").unwrap();
    assert!(!remote_status.ready && remote_status.key_env.as_deref() == Some("OPENAI_API_KEY"));
    let primary = health.iter().find(|s| s.name == "primary").unwrap();
    assert!(primary.key_present && primary.key_env.is_none() && !primary.ready);
    let err = build_model_from_profile(&cfg, "primary").err().unwrap();
    assert!(
        err.contains("fallback 'remote-vllm': missing OPENAI_API_KEY"),
        "{err}"
    );
    assert_eq!(primary.note, err);

    // Direct helper check with custom env var
    let err = match build_model_with_base_url(
        ProviderKind::OpenAICompatible,
        "local-model",
        Some("http://127.0.0.1:11434/v1"),
        Some("SEKIWAKE_MISSING_CUSTOM_KEY"),
        None,
    ) {
        Ok(_) => panic!("explicit missing api_key_env must fail"),
        Err(e) => e,
    };
    assert!(err.contains("SEKIWAKE_MISSING_CUSTOM_KEY"), "{err}");

    if let Some(val) = prev {
        unsafe { std::env::set_var("OPENAI_API_KEY", val) };
    }
}

#[test]
fn openai_pricing_and_custom_zero_local_pricing() {
    let usage = TokenUsage {
        input_tokens: 1_000_000,
        output_tokens: 1_000_000,
        cache_read_tokens: 1_000_000,
        cache_write_tokens: 0,
    };
    let expected = [
        ("gpt-5", 1.25 + 10.0 + 0.125),
        ("gpt-5-mini", 0.25 + 2.0 + 0.025),
        ("gpt-5.4", 2.50 + 15.0 + 0.25),
        ("gpt-5.5", 5.0 + 30.0 + 0.50),
        ("gpt-4.1", 2.0 + 8.0 + 0.50),
        ("gpt-4o", 2.50 + 10.0 + 1.25),
        ("gpt-4o-2024-11-20", 2.50 + 10.0 + 1.25),
        ("o3", 2.0 + 8.0 + 0.50),
        ("o4-mini", 1.10 + 4.40 + 0.275),
    ];
    let budget = RunBudget {
        max_cost_usd: Some(5.0),
        ..RunBudget::default()
    };
    for (model, want) in expected {
        let got = estimate_usage_cost_usd(model, usage).expect(model);
        assert!((got - want).abs() < 1e-9, "{model}: got {got}, want {want}");
        budget.validate(&[model]).expect(model);
    }

    // Local unpriced model rejected by default, accepted with custom $0 price
    assert!(estimate_usage_cost_usd("qwen2.5-coder:32b", usage).is_none());
    assert!(budget.validate(&["qwen2.5-coder:32b"]).is_err());

    let mut custom = BTreeMap::new();
    custom.insert(
        "qwen2.5-coder:32b".to_owned(),
        CustomPrice {
            input_per_mtok: 0.0,
            output_per_mtok: 0.0,
            cache_read_per_mtok: 0.0,
        },
    );
    budget
        .validate_with_prices(&["qwen2.5-coder:32b"], &custom)
        .expect("$0 custom price passes --max-cost");

    let tracker = BudgetTracker::new("qwen2.5-coder:32b", budget).with_custom_price(
        "qwen2.5-coder:32b",
        0.0,
        0.0,
        0.0,
    );
    tracker.validate(&["qwen2.5-coder:32b"]).unwrap();
    tracker.record(usage);
    let spend = tracker.spend();
    assert_eq!(spend.cost_usd, Some(0.0));
    assert!(spend.unpriced_models.is_empty());
}

#[tokio::test]
async fn failover_switches_on_transient_only_and_never_on_401_or_unconfigured() {
    // 1. Transient 503 switches to configured fallback and tracks active_model_id
    let primary_503 = fake_model([MockTurn::error(|| {
        ModelError::new("HTTP 503 Service Unavailable").into()
    })]);
    let backup_ok = fake_model([MockTurn::text("backup handled 503")]);
    let failover = FailoverModel::new(vec![
        ("claude-sonnet-5-6".to_owned(), primary_503.clone()),
        ("gpt-5.4".to_owned(), backup_ok.clone()),
    ])
    .unwrap();
    assert_eq!(failover.active_model_id(), "claude-sonnet-5-6");
    assert_eq!(failover.model_id().as_deref(), Some("claude-sonnet-5-6"));

    let mut agent = Agent::builder()
        .model(failover.clone() as Arc<dyn Model>)
        .retry_strategy(Vec::new())
        .printer(false)
        .build()
        .unwrap();
    failover.attach_to_agent(&mut agent);
    let reply = agent.invoke("hello").await.expect("failover recovers 503");
    assert_eq!(reply.to_string(), "backup handled 503");
    assert_eq!(failover.active_model_id(), "gpt-5.4");
    assert_eq!(failover.model_id().as_deref(), Some("gpt-5.4"));
    assert_eq!(primary_503.requests().len(), 1);
    assert_eq!(backup_ok.requests().len(), 1);

    // 2. Transient 429 rate-limit switches to configured fallback
    let primary_429 = fake_model([MockTurn::throttled("HTTP 429 rate limit exceeded")]);
    let backup_429 = fake_model([MockTurn::text("backup handled 429")]);
    let failover_429 = FailoverModel::new(vec![
        ("claude-haiku-5-5".to_owned(), primary_429),
        ("gpt-5-mini".to_owned(), backup_429),
    ])
    .unwrap();
    let mut agent = Agent::builder()
        .model(failover_429.clone() as Arc<dyn Model>)
        .retry_strategy(Vec::new())
        .printer(false)
        .build()
        .unwrap();
    failover_429.attach_to_agent(&mut agent);
    let reply = agent.invoke("hello").await.expect("failover recovers 429");
    assert_eq!(reply.to_string(), "backup handled 429");
    assert_eq!(failover_429.active_model_id(), "gpt-5-mini");

    // 3. 401 auth error MUST NOT fail over
    let primary_401 = fake_model([MockTurn::error(|| {
        ModelError::new("HTTP 401 Unauthorized: invalid_api_key").into()
    })]);
    let backup_unused = fake_model([MockTurn::text("must never run")]);
    let failover_401 = FailoverModel::new(vec![
        ("claude-sonnet-5-6".to_owned(), primary_401),
        ("gpt-5.4".to_owned(), backup_unused.clone()),
    ])
    .unwrap();
    let mut agent = Agent::builder()
        .model(failover_401.clone() as Arc<dyn Model>)
        .retry_strategy(Vec::new())
        .printer(false)
        .build()
        .unwrap();
    failover_401.attach_to_agent(&mut agent);
    let err = agent
        .invoke("hello")
        .await
        .expect_err("401 must never trigger failover");
    assert!(err.to_string().contains("401"), "{err}");
    assert_eq!(failover_401.active_model_id(), "claude-sonnet-5-6");
    assert!(backup_unused.requests().is_empty());

    // 4. Single candidate (no fallback configured) does not switch on 503
    let only_primary = fake_model([MockTurn::error(|| {
        ModelError::new("HTTP 503 Service Unavailable").into()
    })]);
    let single = FailoverModel::new(vec![("claude-haiku-5-5".to_owned(), only_primary)]).unwrap();
    let mut agent = Agent::builder()
        .model(single.clone() as Arc<dyn Model>)
        .retry_strategy(Vec::new())
        .printer(false)
        .build()
        .unwrap();
    single.attach_to_agent(&mut agent);
    assert!(agent.invoke("hello").await.is_err());
    assert_eq!(single.active_model_id(), "claude-haiku-5-5");
}

#[tokio::test]
async fn metered_investigation_auto_attaches_failover_and_prices_active_fallback() {
    let root = temp_dir("failover-e2e");
    fs::write(
        root.join("app.js"),
        "export function ping() { return 1; }\n",
    )
    .unwrap();

    let primary = fake_model([MockTurn::error(|| {
        ModelError::new("HTTP 503 Service Unavailable").into()
    })]);
    let usage = strands::Usage::new(100_000, 10_000, 110_000);
    let backup = fake_model([MockTurn::text("Nothing to report.").with_usage(usage)]);
    let failover = FailoverModel::new(vec![
        ("claude-haiku-5-5".to_owned(), primary.clone()),
        ("gpt-5.4".to_owned(), backup.clone()),
    ])
    .unwrap();

    let store = Store::open(&root.join(".sekiwake").join("sekiwake.db")).unwrap();
    let cfg = RunConfig {
        repo_root: root.clone(),
        goal: "Check app.js".to_owned(),
        model_id: "claude-haiku-5-5".to_owned(),
        provider_name: "anthropic".to_owned(),
        model: failover.clone(),
        planner_model: None,
        threat_model: ThreatModelMode::None,
        enable_sweep: false,
        enable_variant_analysis: false,
        max_parallel_workers: 1,
        limit_turns: 20,
        budget: RunBudget::default(),
        live_url: None,
        twin: None,
        live: None,
    };
    let summary = run_review(&store, cfg)
        .await
        .expect("run completes via configured failover");
    assert_eq!(failover.active_model_id(), "gpt-5.4");
    assert_eq!(primary.requests().len(), 1);
    assert!(!backup.requests().is_empty());
    // Priced at gpt-5.4 ($2.50/1M in + $15.00/1M out => $0.25 + $0.15 = $0.40 per call)
    let cost = summary.spend.cost_usd.expect("cost priced for gpt-5.4");
    assert!(cost >= 0.39, "expected gpt-5.4 pricing, got {cost}");
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn selected_chain_prices_must_match_the_meter_for_each_profile() {
    let _guard = ENV_LOCK.lock().unwrap();
    let mut cfg = parse_config(
        r#"
[profiles.local]
provider = "openai-compatible"
model = "private"
base_url = "http://127.0.0.1:1/v1"
price_input_per_mtok = 0
price_output_per_mtok = 0
fallback = ["backup"]

[profiles.backup]
provider = "openai-compatible"
model = "PRIVATE"
base_url = "http://127.0.0.1:2/v1"
price_input_per_mtok = 3
price_output_per_mtok = 4
"#,
    )
    .unwrap();
    assert!(build_model_from_profile(&cfg, "backup").is_ok());
    let conflict = |cfg: &_| {
        let error = build_model_from_profile(cfg, "local").err().unwrap();
        assert!(error.contains("conflicting prices"), "{error}");
    };
    conflict(&cfg);
    let status = |cfg: &_| {
        profile_health_summary(cfg)
            .into_iter()
            .find(|p| p.name == "local")
            .unwrap()
    };
    assert!(!status(&cfg).ready && status(&cfg).note.contains("conflicting prices"));
    for profile in ["local", "backup"] {
        for (input, output, cache) in [
            (Some(1.0), None, None),
            (None, Some(1.0), None),
            (None, None, Some(1.0)),
        ] {
            let mut bad = cfg.clone();
            let p = bad.profiles.get_mut(profile).unwrap();
            p.price_input_per_mtok = input;
            p.price_output_per_mtok = output;
            p.price_cache_read_per_mtok = cache;
            assert!(p.custom_price().is_none());
            let error = build_model_from_profile(&bad, "local").err().unwrap();
            assert!(
                error.contains(profile)
                    && error.contains("price_input_per_mtok")
                    && error.contains("price_output_per_mtok"),
                "{error}"
            );
            assert!(!status(&bad).ready && status(&bad).note == error);
            if profile == "local" {
                assert!(build_model_from_profile(&bad, "backup").is_ok());
            }
        }
    }
    let backup = cfg.profiles.get_mut("backup").unwrap();
    backup.price_input_per_mtok = Some(0.);
    backup.price_output_per_mtok = Some(0.);
    assert!(build_model_from_profile(&cfg, "local").is_ok());
    assert!(status(&cfg).ready);
    for alias in ["PRIVATE", "private-20260101", "private-2026-01-01"] {
        let backup = cfg.profiles.get_mut("backup").unwrap();
        backup.model = alias.into();
        backup.price_input_per_mtok = None;
        backup.price_output_per_mtok = None;
        conflict(&cfg);
    }
}
