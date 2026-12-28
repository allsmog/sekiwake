use std::fs;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use sekiwake::governance::{CredentialVault, load_auth_profile, load_profile_into_vault};
use sekiwake::interface::resolve_cli_model;

static SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_dir(prefix: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "sekiwake-cli-v040-{prefix}-{}-{nanos}-{seq}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn cli_cmd() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_sekiwake"));
    cmd.env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default());
    cmd
}

#[test]
fn auth_profile_cli_set_list_delete_encrypts_secrets_and_never_leaks_them() {
    let root = temp_dir("auth-profile");
    let data = root.join("data");
    let data_str = data.to_str().expect("utf8 data dir");
    let bearer_secret = "skw-secret-bearer-token-9876543210";
    let cookie_secret = "skw-secret-cookie-value-1122334455";
    let admin_secret = "skw-secret-admin-key-5566778899";

    // 1. Set initial role user_a with header and cookie.
    let set1 = cli_cmd()
        .args([
            "auth-profile",
            "set",
            "staging",
            "--role",
            "user_a",
            "--header",
            &format!("Authorization: Bearer {bearer_secret}"),
            "--cookie",
            &format!("session={cookie_secret}"),
            "--data-dir",
            data_str,
        ])
        .output()
        .expect("run auth-profile set user_a");
    assert!(
        set1.status.success(),
        "set1 failed: {}",
        String::from_utf8_lossy(&set1.stderr)
    );
    let out1 = String::from_utf8_lossy(&set1.stdout);
    let err1 = String::from_utf8_lossy(&set1.stderr);
    assert!(out1.contains("saved auth profile 'staging'"), "{out1}");
    assert!(out1.contains("1 role(s) total"), "{out1}");
    for secret in [bearer_secret, cookie_secret] {
        assert!(!out1.contains(secret), "stdout leaked secret: {out1}");
        assert!(!err1.contains(secret), "stderr leaked secret: {err1}");
    }

    // 2. Ciphertext file on disk must not contain raw secret values.
    let enc_path = data.join("auth_profiles").join("staging.enc");
    assert!(enc_path.is_file(), "expected {}", enc_path.display());
    let disk_raw = fs::read_to_string(&enc_path).expect("read ciphertext envelope");
    assert!(
        !disk_raw.contains(bearer_secret) && !disk_raw.contains(cookie_secret),
        "ciphertext file leaked raw secret!"
    );

    // 3. Upsert second role admin into the same profile.
    let set2 = cli_cmd()
        .args([
            "auth-profile",
            "set",
            "staging",
            "--role",
            "admin",
            "--header",
            &format!("X-Api-Key: {admin_secret}"),
            "--data-dir",
            data_str,
        ])
        .output()
        .expect("run auth-profile set admin");
    assert!(
        set2.status.success(),
        "set2 failed: {}",
        String::from_utf8_lossy(&set2.stderr)
    );
    let out2 = String::from_utf8_lossy(&set2.stdout);
    assert!(out2.contains("2 role(s) total"), "{out2}");
    assert!(!out2.contains(admin_secret), "stdout leaked admin secret");

    // 4. Verify decrypted profile loads both roles into CredentialVault cleanly.
    let loaded = load_auth_profile(&data, "staging").expect("decrypt staging profile");
    let mut vault = CredentialVault::default();
    let count = load_profile_into_vault(&loaded, &mut vault).expect("load into vault");
    assert_eq!(count, 2);
    assert!(vault.get("user_a").is_some());
    assert!(vault.get("admin").is_some());

    // 5. List prints profile name and role count without secrets.
    let list = cli_cmd()
        .args(["auth-profile", "list", "--data-dir", data_str])
        .output()
        .expect("run auth-profile list");
    assert!(list.status.success());
    let list_out = String::from_utf8_lossy(&list.stdout);
    assert!(list_out.contains("staging (2 role(s))"), "{list_out}");
    for secret in [bearer_secret, cookie_secret, admin_secret] {
        assert!(!list_out.contains(secret));
    }

    // 6. Malformed or forbidden headers fail without echoing secret material.
    let bad_secret = "do-not-echo-this-secret-value";
    let bad = cli_cmd()
        .args([
            "auth-profile",
            "set",
            "staging",
            "--role",
            "bad",
            "--header",
            bad_secret,
            "--data-dir",
            data_str,
        ])
        .output()
        .expect("run malformed header");
    assert!(!bad.status.success());
    let bad_err = String::from_utf8_lossy(&bad.stderr);
    assert!(bad_err.contains("NAME:VALUE"), "{bad_err}");
    assert!(
        !bad_err.contains(bad_secret),
        "stderr leaked malformed secret"
    );

    let forbidden = cli_cmd()
        .args([
            "auth-profile",
            "set",
            "staging",
            "--role",
            "badhost",
            "--header",
            "Host: evil.example",
            "--data-dir",
            data_str,
        ])
        .output()
        .expect("run forbidden header");
    assert!(!forbidden.status.success());

    // 7. Delete removes the encrypted profile and subsequent list is empty.
    let del = cli_cmd()
        .args(["auth-profile", "delete", "staging", "--data-dir", data_str])
        .output()
        .expect("run auth-profile delete");
    assert!(del.status.success());
    assert!(!enc_path.exists());

    let list_after = cli_cmd()
        .args(["auth-profile", "list", "--data-dir", data_str])
        .output()
        .expect("run auth-profile list after delete");
    assert!(list_after.status.success());
    assert!(
        String::from_utf8_lossy(&list_after.stdout).contains("No saved auth profiles."),
        "{}",
        String::from_utf8_lossy(&list_after.stdout)
    );

    let del_missing = cli_cmd()
        .args(["auth-profile", "delete", "staging", "--data-dir", data_str])
        .output()
        .expect("run delete on missing profile");
    assert!(!del_missing.status.success());

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn fail_on_invalid_fails_at_zero_dollars_before_api_key_check() {
    let root = temp_dir("fail-on");
    let repo = root.join("repo");
    fs::create_dir_all(&repo).expect("create repo");

    // Review command rejects invalid --fail-on upfront without creating state or checking keys.
    let rev = cli_cmd()
        .args([
            repo.to_str().expect("utf8 repo"),
            "--plain",
            "--fail-on",
            "invalid",
        ])
        .env("HOME", &root)
        .output()
        .expect("run review with invalid --fail-on");
    assert!(!rev.status.success());
    let rev_err = String::from_utf8_lossy(&rev.stderr);
    assert!(
        rev_err.contains("invalid --fail-on severity 'invalid'"),
        "{rev_err}"
    );
    assert!(!root.join(".sekiwake").exists());

    // Verify command also rejects invalid --fail-on upfront.
    let ver = cli_cmd()
        .args([
            "verify",
            "1",
            "--url",
            "http://127.0.0.1:3000",
            "--fail-on",
            "severe",
        ])
        .env("HOME", &root)
        .output()
        .expect("run verify with invalid --fail-on");
    assert!(!ver.status.success());
    let ver_err = String::from_utf8_lossy(&ver.stderr);
    assert!(
        ver_err.contains("invalid --fail-on severity 'severe'"),
        "{ver_err}"
    );

    // Missing --auth-profile also fails upfront before API key check.
    let missing_auth = cli_cmd()
        .args([
            repo.to_str().expect("utf8 repo"),
            "--plain",
            "--auth-profile",
            "does-not-exist",
            "--data-dir",
            root.join("data").to_str().expect("utf8 data"),
        ])
        .env("HOME", &root)
        .output()
        .expect("run review with missing --auth-profile");
    assert!(!missing_auth.status.success());
    let auth_err = String::from_utf8_lossy(&missing_auth.stderr);
    assert!(auth_err.contains("does-not-exist"), "{auth_err}");
    assert!(!auth_err.contains("ANTHROPIC_API_KEY"), "{auth_err}");

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn allow_host_enforces_url_admission_at_cli_boundary() {
    let root = temp_dir("allow-host");
    let data = root.join("data");
    let data_str = data.to_str().expect("utf8 data");

    // 1. HTTPS without --allow-host is rejected at CLI boundary before binding UI.
    let denied = cli_cmd()
        .args([
            "ui",
            "--url",
            "https://127.0.0.1:8443",
            "--data-dir",
            data_str,
        ])
        .output()
        .expect("run sekiwake ui https without allow-host");
    assert!(!denied.status.success());
    let denied_err = String::from_utf8_lossy(&denied.stderr);
    assert!(denied_err.contains("--allow-host"), "{denied_err}");

    // 2. Wildcard --allow-host is rejected at CLI boundary.
    let wildcard = cli_cmd()
        .args([
            "ui",
            "--url",
            "https://127.0.0.1:8443",
            "--allow-host",
            "*.example.com",
            "--data-dir",
            data_str,
        ])
        .output()
        .expect("run sekiwake ui wildcard allow-host");
    assert!(!wildcard.status.success());
    assert!(
        String::from_utf8_lossy(&wildcard.stderr).contains("wildcard"),
        "{}",
        String::from_utf8_lossy(&wildcard.stderr)
    );

    // 3. HTTPS WITH --allow-host passes URL admission (occupy port so UI exits cleanly right after).
    let occupied = TcpListener::bind("127.0.0.1:0").expect("bind occupied port");
    let port = occupied.local_addr().expect("local addr").port();
    let admitted = cli_cmd()
        .args([
            "ui",
            "--port",
            &port.to_string(),
            "--url",
            "https://127.0.0.1:8443",
            "--allow-host",
            "127.0.0.1",
            "--data-dir",
            data_str,
        ])
        .output()
        .expect("run sekiwake ui https with allow-host");
    let admitted_err = String::from_utf8_lossy(&admitted.stderr);
    assert!(
        admitted_err.contains("allowlisted target https://127.0.0.1:8443"),
        "expected URL admission warning, got: {admitted_err}"
    );
    assert!(
        admitted_err.contains("cannot bind UI server"),
        "expected UI bind phase after URL admission, got: {admitted_err}"
    );
    drop(occupied);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn check_prints_model_profiles_and_auth_profile_count_without_leaking_secrets() {
    let root = temp_dir("check-profiles");
    let data = root.join("data");
    let cfg_path = root.join("config.toml");
    let anth_secret = "sk-ant-test-never-print-this-1234";
    let custom_secret = "sk-custom-test-never-print-5678";
    let auth_secret = "bearer-secret-never-print-9012";

    fs::write(
        &cfg_path,
        r#"
[defaults]
default_profile = "work"

[profiles.work]
provider = "anthropic"
model = "claude-haiku-5-5"
fallback = ["local"]

[profiles.local]
provider = "openai-compatible"
model = "qwen2.5-coder:32b"
base_url = "http://127.0.0.1:11434/v1"
price_input_per_mtok = 0.0
price_output_per_mtok = 0.0

[profiles.custom]
provider = "openai"
model = "gpt-5.4"
api_key_env = "SEKIWAKE_CUSTOM_TEST_KEY"
"#,
    )
    .expect("write config.toml");

    // Seed one encrypted auth profile under SEKIWAKE_HOME so `sekiwake check` counts it.
    let set = cli_cmd()
        .args([
            "auth-profile",
            "set",
            "staging",
            "--role",
            "user_a",
            "--header",
            &format!("Authorization: Bearer {auth_secret}"),
            "--data-dir",
            data.to_str().expect("utf8 data"),
        ])
        .output()
        .expect("seed auth profile");
    assert!(set.status.success());

    let out = cli_cmd()
        .arg("check")
        .env("SEKIWAKE_CONFIG", &cfg_path)
        .env("SEKIWAKE_HOME", &data)
        .env("ANTHROPIC_API_KEY", anth_secret)
        .env("SEKIWAKE_CUSTOM_TEST_KEY", custom_secret)
        .output()
        .expect("run sekiwake check");
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);

    for expected in [
        env!("CARGO_PKG_VERSION"),
        "ANTHROPIC_API_KEY: set",
        "OPENAI_API_KEY:    unset",
        "ghcr.io/allsmog/sekiwake-c-asan:latest",
        "ghcr.io/allsmog/sekiwake-foundry:latest",
        "node:24-alpine",
        "Model profiles:",
        "work (default): anthropic/claude-haiku-5-5 (ready (ANTHROPIC_API_KEY set)) [fallback: local]",
        "local: openai-compatible/qwen2.5-coder:32b (ready (local loopback; no API key required))",
        "custom: openai/gpt-5.4 (ready (SEKIWAKE_CUSTOM_TEST_KEY set))",
        "Saved auth profiles: 1 (staging)",
        "codeql:",
    ] {
        assert!(
            stdout.contains(expected),
            "check output missing '{expected}':\n{stdout}"
        );
    }
    for secret in [anth_secret, custom_secret, auth_secret] {
        assert!(!stdout.contains(secret), "check stdout leaked secret");
        assert!(!stderr.contains(secret), "check stderr leaked secret");
    }

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn profile_errors_and_custom_price_budget_work_at_zero_dollars() {
    let root = temp_dir("profile-cli");
    let repo = root.join("repo");
    fs::create_dir_all(&repo).expect("create repo");
    let cfg_path = root.join("config.toml");

    // 1. Unknown profile with no config file fails cleanly at $0.
    let no_cfg = cli_cmd()
        .args([
            repo.to_str().expect("utf8 repo"),
            "--plain",
            "--profile",
            "missing",
        ])
        .env("HOME", &root)
        .output()
        .expect("run with missing profile");
    assert!(!no_cfg.status.success());
    let no_cfg_err = String::from_utf8_lossy(&no_cfg.stderr);
    assert!(
        no_cfg_err.contains("profile 'missing' not found"),
        "{no_cfg_err}"
    );
    assert!(!root.join(".sekiwake").exists());

    // 2. Write config with local Ollama + remote priced profile.
    fs::write(
        &cfg_path,
        r#"
[profiles.ollama]
provider = "openai-compatible"
model = "qwen2.5-coder:32b"
base_url = "http://127.0.0.1:11434/v1"
price_input_per_mtok = 0.0
price_output_per_mtok = 0.0

[profiles.remote-priced]
provider = "openai-compatible"
model = "custom-hosted-model"
base_url = "https://models.example.invalid/v1"
api_key_env = "REMOTE_MODEL_KEY"
price_input_per_mtok = 1.5
price_output_per_mtok = 6.0

[profiles.needs-key]
provider = "openai-compatible"
model = "local"
base_url = "http://127.0.0.1:1/v1"
fallback = ["remote-priced"]

[profiles.priced-then-unpriced]
provider = "openai-compatible"
model = "custom-hosted-model"
base_url = "http://127.0.0.1:11434/v1"
price_input_per_mtok = 1.5
price_output_per_mtok = 6.0
fallback = ["unpriced"]

[profiles.unpriced]
provider = "openai-compatible"
model = "model-without-a-price"
base_url = "http://127.0.0.1:11434/v1"
"#,
    )
    .expect("write config.toml");

    let check = cli_cmd()
        .arg("check")
        .env("PATH", root.join("no-tools"))
        .env("HOME", &root)
        .env("SEKIWAKE_CONFIG", &cfg_path)
        .output()
        .unwrap();
    assert!(check.status.success());
    let stdout = String::from_utf8_lossy(&check.stdout);
    assert!(
        stdout.contains(
            "needs-key: openai-compatible/local (fallback 'remote-priced': missing REMOTE_MODEL_KEY"
        ),
        "{stdout}"
    );

    // Unknown profile lists available profiles.
    let bad_prof = cli_cmd()
        .args([
            repo.to_str().expect("utf8 repo"),
            "--plain",
            "--profile",
            "nope",
        ])
        .env("HOME", &root)
        .env("SEKIWAKE_CONFIG", &cfg_path)
        .output()
        .expect("run with unknown profile");
    assert!(!bad_prof.status.success());
    let bad_err = String::from_utf8_lossy(&bad_prof.stderr);
    assert!(
        bad_err.contains("profile 'nope' not found") && bad_err.contains("ollama"),
        "{bad_err}"
    );

    // A fallback can take over mid-run, so --max-cost needs a price for it as well.
    let unpriced = cli_cmd()
        .args([
            repo.to_str().expect("utf8 repo"),
            "--plain",
            "--profile",
            "priced-then-unpriced",
            "--max-cost",
            "1",
        ])
        .env("HOME", &root)
        .env("SEKIWAKE_CONFIG", &cfg_path)
        .output()
        .expect("run with unpriced fallback");
    assert!(!unpriced.status.success());
    let unpriced_err = String::from_utf8_lossy(&unpriced.stderr);
    assert!(
        unpriced_err.contains("--max-cost cannot be enforced for 'model-without-a-price'"),
        "{unpriced_err}"
    );

    // 3. Passing both --model and --profile is rejected upfront.
    let both = cli_cmd()
        .args([
            repo.to_str().expect("utf8 repo"),
            "--plain",
            "--model",
            "gpt-5.4",
            "--profile",
            "ollama",
        ])
        .env("HOME", &root)
        .env("SEKIWAKE_CONFIG", &cfg_path)
        .output()
        .expect("run with both --model and --profile");
    assert!(!both.status.success());
    assert!(
        String::from_utf8_lossy(&both.stderr).contains("--model and --profile cannot be combined"),
        "{}",
        String::from_utf8_lossy(&both.stderr)
    );

    // 4. Custom-priced profile passes --max-cost validation and fails only at missing key.
    let priced = cli_cmd()
        .args([
            repo.to_str().expect("utf8 repo"),
            "--plain",
            "--profile",
            "remote-priced",
            "--max-cost",
            "1.50",
        ])
        .env("HOME", &root)
        .env("SEKIWAKE_CONFIG", &cfg_path)
        .output()
        .expect("run custom-priced profile with --max-cost");
    assert!(!priced.status.success());
    let priced_err = String::from_utf8_lossy(&priced.stderr);
    assert!(
        priced_err.contains("missing REMOTE_MODEL_KEY"),
        "expected --max-cost to pass via custom prices and fail on missing key, got: {priced_err}"
    );

    // 5. Public helper resolve_cli_model enforces conflict cleanly.
    let conflict = resolve_cli_model(Some("gpt-5.4"), Some("ollama"));
    assert!(conflict.is_err());

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn standalone_planner_cannot_inherit_a_profile_price() {
    let root = temp_dir("planner-prices");
    let cfg_path = root.join("config.toml");
    fs::write(
        &cfg_path,
        r#"
[profiles.local]
provider = "openai-compatible"
model = "gpt-5.4"
base_url = "http://127.0.0.1:1/v1"
price_input_per_mtok = 0
price_output_per_mtok = 0
fallback = ["backup"]

[profiles.backup]
provider = "openai-compatible"
model = "gpt-5-mini"
base_url = "http://127.0.0.1:2/v1"
price_input_per_mtok = 0
price_output_per_mtok = 0
"#,
    )
    .unwrap();

    // The invalid range stops even a valid configuration before Git or the database.
    let error = |planner: &str, limits: &[&str]| {
        let out = cli_cmd()
            .arg(&root)
            .args(["--plain", "--profile", "local", "--planner-model", planner])
            .args(limits)
            .args(["--diff", "bad range"])
            .env("HOME", &root)
            .env("SEKIWAKE_CONFIG", &cfg_path)
            .output()
            .unwrap();
        assert!(!out.status.success());
        String::from_utf8(out.stderr).unwrap()
    };
    for limits in [&[][..], &["--max-cost", "1"][..]] {
        for planner in [
            "GPT-5.4",
            "gpt-5.4-20260101",
            "gpt-5-mini",
            "gpt-5-mini-2026-01-01",
        ] {
            let err = error(planner, limits);
            assert!(
                err.contains(&format!(
                    "--planner-model '{planner}' conflicts with a custom profile price"
                )),
                "{err}"
            );
        }
        let same = error(" gpt-5.4 ", limits);
        assert!(same.contains("invalid git diff range"), "{same}");
        let distinct = error("gpt-5", limits);
        assert!(distinct.contains("missing OPENAI_API_KEY"), "{distinct}");
    }
    assert!(!root.join(".sekiwake").exists());
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn docs_and_cli_have_no_em_dashes_or_offensive_wording() {
    let repo = Path::new(env!("CARGO_MANIFEST_DIR"));
    for rel in [
        "README.md",
        "CHANGELOG.md",
        "ROADMAP.md",
        "src/interface/mod.rs",
    ] {
        let text = fs::read_to_string(repo.join(rel)).expect("read tracked file");
        assert!(!text.contains('\u{2014}'), "em dash found in {rel}");
    }
    let readme = fs::read_to_string(repo.join("README.md"))
        .expect("read README.md")
        .to_ascii_lowercase();
    for banned in ["pentest", "exploit", "attack"] {
        assert!(
            !readme.contains(banned),
            "README.md must use defensive wording (found '{banned}')"
        );
    }
}

#[test]
fn continue_checks_the_key_first_and_then_says_which_run_it_misses() {
    let root = temp_dir("continue");
    let repo = root.join("repo");
    fs::create_dir_all(&repo).unwrap();
    fs::write(repo.join("app.js"), "eval(process.argv[2]);\n").unwrap();
    let run = |flag: &str, key: Option<&str>| {
        let mut cmd = cli_cmd();
        cmd.arg(flag).arg(&repo).arg("--json");
        cmd.arg("--data-dir").arg(root.join("data"));
        if let Some(key) = key {
            cmd.env("ANTHROPIC_API_KEY", key);
        }
        let out = cmd.output().unwrap();
        assert!(!out.status.success());
        assert!(out.stdout.is_empty());
        String::from_utf8(out.stderr).unwrap()
    };
    let err = run("--continue", None);
    assert!(err.contains("ANTHROPIC_API_KEY"), "{err}");
    assert!(!root.join("data").exists());
    let err = run("--continue", Some("not-a-real-key"));
    assert!(err.contains("there is no saved run of"), "{err}");
    let err = run("--continue=99", Some("not-a-real-key"));
    assert!(err.contains("run #99 not found"), "{err}");

    let _ = fs::remove_dir_all(&root);
}
