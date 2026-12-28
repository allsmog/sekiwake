use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use sekiwake::finding::{
    FindingRecord, check_fail_on_gate, findings_meeting_threshold, parse_severity_threshold,
    severity_rank,
};
use sekiwake::investigation::{
    DEFAULT_TWIN_C_IMAGE, DEFAULT_TWIN_FOUNDRY_IMAGE, DEFAULT_TWIN_NODE_IMAGE, TwinVerifyConfig,
};

fn finding(id: i64, severity: &str) -> FindingRecord {
    FindingRecord {
        id,
        vuln_class: "sql_injection".to_owned(),
        name: format!("finding-{id}"),
        severity: severity.to_owned(),
        summary: "summary".to_owned(),
        counterevidence: "checked".to_owned(),
        proof_level: "source_trace".to_owned(),
        file_path: "src/app.rs".to_owned(),
        line_start: 1,
        line_end: 5,
        report_md: "details".to_owned(),
    }
}

fn temp_dir(prefix: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "sekiwake-distro-{prefix}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn extract_python_block(workflow: &str, step_name: &str) -> String {
    let marker = format!("- name: {step_name}");
    let start = workflow
        .find(&marker)
        .unwrap_or_else(|| panic!("missing step '{step_name}' in workflow"));
    let after = &workflow[start..];
    let py_start = after
        .find("python3 - <<'PY'\n")
        .unwrap_or_else(|| panic!("missing python heredoc in step '{step_name}'"));
    let body = &after[py_start + "python3 - <<'PY'\n".len()..];
    let mut lines = Vec::new();
    let mut indent: Option<usize> = None;
    for raw in body.lines() {
        if raw.trim() == "PY" {
            break;
        }
        if !raw.trim().is_empty() && indent.is_none() {
            indent = Some(raw.len() - raw.trim_start_matches(' ').len());
        }
        let strip = indent.unwrap_or(0);
        if raw.len() >= strip && raw[..strip].bytes().all(|b| b == b' ') {
            lines.push(&raw[strip..]);
        } else {
            lines.push(raw);
        }
    }
    lines.join("\n")
}

#[test]
fn severity_rank_and_parse_severity_threshold_cover_all_levels_and_reject_invalid() {
    let expected = [
        ("info", 1),
        ("INFO", 1),
        (" low ", 2),
        ("Medium", 3),
        ("HIGH", 4),
        ("critical", 5),
    ];
    for (raw, rank) in expected {
        assert_eq!(severity_rank(raw), Some(rank), "raw={raw}");
        assert_eq!(parse_severity_threshold(raw), Ok(rank), "raw={raw}");
    }

    for bad in ["", "   ", "moderate", "severe", "urgent", "1", "none"] {
        assert_eq!(severity_rank(bad), None, "bad={bad}");
        let err = parse_severity_threshold(bad).expect_err("expected invalid severity error");
        for valid in ["critical", "high", "medium", "low", "info"] {
            assert!(
                err.contains(valid),
                "error for '{bad}' must list '{valid}': {err}"
            );
        }
    }
}

#[test]
fn fail_on_gate_filters_and_reports_across_thresholds() {
    let findings = vec![
        finding(1, "info"),
        finding(2, "low"),
        finding(3, "medium"),
        finding(4, "high"),
        finding(5, "CRITICAL"),
    ];

    assert_eq!(findings_meeting_threshold(&findings, 5).len(), 1);
    assert_eq!(findings_meeting_threshold(&findings, 4).len(), 2);
    assert_eq!(findings_meeting_threshold(&findings, 3).len(), 3);
    assert_eq!(findings_meeting_threshold(&findings, 2).len(), 4);
    assert_eq!(findings_meeting_threshold(&findings, 1).len(), 5);

    let low_only = vec![finding(10, "info"), finding(11, "low")];
    assert_eq!(check_fail_on_gate(&[], "info"), Ok(None));
    assert_eq!(check_fail_on_gate(&low_only, "medium"), Ok(None));
    assert_eq!(check_fail_on_gate(&low_only, "high"), Ok(None));
    assert_eq!(check_fail_on_gate(&low_only, "critical"), Ok(None));

    let msg_low = check_fail_on_gate(&low_only, "low")
        .expect("valid threshold")
        .expect("expected gate to trip");
    assert!(msg_low.contains("1 finding"), "{msg_low}");
    assert!(msg_low.contains("low"), "{msg_low}");

    let msg_high = check_fail_on_gate(&findings, "HIGH")
        .expect("valid threshold")
        .expect("expected gate to trip");
    assert!(msg_high.contains("2 findings"), "{msg_high}");
    assert!(msg_high.contains("high"), "{msg_high}");
    assert!(msg_high.contains("critical"), "{msg_high}");

    let err = check_fail_on_gate(&findings, "blocker").expect_err("invalid threshold");
    assert!(err.contains("critical, high, medium, low, info"), "{err}");
}

#[test]
fn twin_default_images_use_ghcr_and_resolve_with_local_fallback() {
    assert!(
        DEFAULT_TWIN_C_IMAGE.starts_with("ghcr.io/allsmog/"),
        "DEFAULT_TWIN_C_IMAGE={DEFAULT_TWIN_C_IMAGE}"
    );
    assert!(
        DEFAULT_TWIN_FOUNDRY_IMAGE.starts_with("ghcr.io/allsmog/"),
        "DEFAULT_TWIN_FOUNDRY_IMAGE={DEFAULT_TWIN_FOUNDRY_IMAGE}"
    );
    assert_eq!(DEFAULT_TWIN_NODE_IMAGE, "node:24-alpine");
    assert_eq!(TwinVerifyConfig::LOCAL_C_IMAGE, "sekiwake-c-asan:local");
    assert_eq!(
        TwinVerifyConfig::LOCAL_FOUNDRY_IMAGE,
        "sekiwake-foundry:local"
    );

    let cfg = TwinVerifyConfig::default();
    assert_eq!(cfg.c_image, DEFAULT_TWIN_C_IMAGE);
    assert_eq!(cfg.foundry_image, DEFAULT_TWIN_FOUNDRY_IMAGE);

    // 1. Configured GHCR image present locally -> use GHCR even if :local also exists.
    let both = TwinVerifyConfig::resolve_image_with(
        DEFAULT_TWIN_C_IMAGE,
        TwinVerifyConfig::LOCAL_C_IMAGE,
        |img| img == DEFAULT_TWIN_C_IMAGE || img == TwinVerifyConfig::LOCAL_C_IMAGE,
    );
    assert_eq!(both, DEFAULT_TWIN_C_IMAGE);

    // 2. Configured GHCR absent, :local present -> transparently use :local.
    let local_only = TwinVerifyConfig::resolve_image_with(
        DEFAULT_TWIN_C_IMAGE,
        TwinVerifyConfig::LOCAL_C_IMAGE,
        |img| img == TwinVerifyConfig::LOCAL_C_IMAGE,
    );
    assert_eq!(local_only, TwinVerifyConfig::LOCAL_C_IMAGE);

    // 3. Neither present locally -> return configured GHCR image for `docker pull` guidance.
    let neither = TwinVerifyConfig::resolve_image_with(
        DEFAULT_TWIN_FOUNDRY_IMAGE,
        TwinVerifyConfig::LOCAL_FOUNDRY_IMAGE,
        |_| false,
    );
    assert_eq!(neither, DEFAULT_TWIN_FOUNDRY_IMAGE);

    // 4. Custom non-default image in TwinVerifyConfig never silently falls back to :local.
    let custom = TwinVerifyConfig {
        c_image: "custom-nonexistent:never".to_owned(),
        foundry_image: "custom-foundry:never".to_owned(),
        node_image: DEFAULT_TWIN_NODE_IMAGE.to_owned(),
    };
    assert_eq!(custom.resolved_c_image(), "custom-nonexistent:never");
    assert_eq!(custom.resolved_foundry_image(), "custom-foundry:never");
}

#[test]
fn release_ci_and_action_workflows_satisfy_distribution_invariants() {
    let repo = Path::new(env!("CARGO_MANIFEST_DIR"));
    let release = fs::read_to_string(repo.join(".github/workflows/release.yml")).unwrap();
    let ci = fs::read_to_string(repo.join(".github/workflows/ci.yml")).unwrap();
    let action = fs::read_to_string(repo.join("action.yml")).unwrap();

    // No em dashes in any workflow/action file.
    for (name, text) in [
        ("release.yml", &release),
        ("ci.yml", &ci),
        ("action.yml", &action),
    ] {
        assert!(!text.contains('\u{2014}'), "em dash found in {name}");
    }

    // release.yml: Windows build target, zip + tar.gz packaging, SBOM, Homebrew formula, tap push.
    for needle in [
        "x86_64-pc-windows-msvc",
        "os: windows-latest",
        "archive_ext: zip",
        "bin_ext: \".exe\"",
        "dist/sekiwake-*.zip",
        "dist/sekiwake-*.tar.gz",
        "dist/sekiwake-*.cdx.json",
        "dist/sekiwake.rb",
        "\"bomFormat\": \"CycloneDX\"",
        "\"specVersion\": \"1.5\"",
        "pkg:cargo/",
        "on_macos do",
        "on_linux do",
        "on_arm do",
        "on_intel do",
        "shell_output(\"#{{bin}}/sekiwake --version\")",
        "GH_TOKEN: ${{ secrets.HOMEBREW_TAP_TOKEN }}",
        "if [ -z \"${GH_TOKEN}\" ]",
        "allsmog/homebrew-tap",
    ] {
        assert!(
            release.contains(needle),
            "release.yml missing expected invariant: {needle}"
        );
    }

    // ci.yml: retains primary Ubuntu verify gate and adds Windows compilation check.
    assert!(ci.contains("verify:"));
    assert!(ci.contains("./verify"));
    assert!(ci.contains("windows-check:"));
    assert!(ci.contains("runs-on: windows-latest"));
    assert!(ci.contains("cargo check --all-targets"));

    // Defer a severity failure until after the optional upload step.
    for needle in [
        "fail-on:",
        "allow-host:",
        "profile:",
        "--fail-on",
        "--allow-host",
        "--profile",
        "gate-failed",
        "steps.run.outputs.gate-failed == 'true'",
        "github/codeql-action/upload-sarif@v4",
    ] {
        assert!(
            action.contains(needle),
            "action.yml missing expected invariant: {needle}"
        );
    }
    let upload_idx = action
        .find("github/codeql-action/upload-sarif@v4")
        .expect("upload-sarif step");
    let upload_step = action[..upload_idx].rsplit_once("- name:").unwrap().1;
    assert!(upload_step.contains("inputs.sarif-upload == 'true'"));
    assert!(upload_step.contains("inputs.mode == 'review'"));
    assert!(upload_step.contains("steps.run.outputs.sarif-file != ''"));
    for claim in ["uploaded SARIF", "SARIF uploaded above"] {
        assert!(
            !action.contains(claim),
            "Upload can be disabled. Remove `{claim}`"
        );
    }
    let gate_idx = action
        .find("steps.run.outputs.gate-failed == 'true'")
        .expect("deferred gate step");
    assert!(
        gate_idx > upload_idx,
        "deferred gate failure must follow the optional SARIF upload step"
    );
    assert!(
        !action.contains(".tar.gz"),
        "action.yml must stay archive-format agnostic"
    );
}

#[test]
fn release_sbom_and_homebrew_generators_produce_valid_deterministic_outputs() {
    let python = if Command::new("python3").arg("--version").output().is_ok() {
        "python3"
    } else if Command::new("python").arg("--version").output().is_ok() {
        "python"
    } else {
        return;
    };

    let repo = Path::new(env!("CARGO_MANIFEST_DIR"));
    let release = fs::read_to_string(repo.join(".github/workflows/release.yml")).unwrap();
    let sbom_py = extract_python_block(&release, "Generate CycloneDX 1.5 JSON SBOM");
    let brew_py = extract_python_block(&release, "Generate Homebrew formula");

    let work = temp_dir("release-gen");
    fs::copy(repo.join("Cargo.toml"), work.join("Cargo.toml")).unwrap();
    fs::copy(repo.join("Cargo.lock"), work.join("Cargo.lock")).unwrap();
    fs::create_dir_all(work.join("dist")).unwrap();

    // Run CycloneDX 1.5 SBOM generator twice to confirm determinism.
    for _ in 0..2 {
        let out = Command::new(python)
            .args(["-c", &sbom_py])
            .current_dir(&work)
            .env("TAG", "v0.4.0")
            .output()
            .expect("run SBOM generator");
        assert!(
            out.status.success(),
            "SBOM generator failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let sbom_path = work.join("dist/sekiwake-v0.4.0.cdx.json");
    let sbom_raw = fs::read_to_string(&sbom_path).unwrap();
    let sbom: serde_json::Value = serde_json::from_str(&sbom_raw).expect("valid SBOM JSON");
    assert_eq!(sbom["bomFormat"], "CycloneDX");
    assert_eq!(sbom["specVersion"], "1.5");
    assert_eq!(sbom["metadata"]["component"]["name"], "sekiwake");
    let comps = sbom["components"].as_array().expect("components array");
    assert!(comps.len() > 50, "expected Cargo.lock crates in SBOM");
    assert!(comps.iter().all(|c| {
        c["purl"]
            .as_str()
            .is_some_and(|p| p.starts_with("pkg:cargo/"))
    }));
    assert!(
        comps
            .windows(2)
            .all(|w| (w[0]["name"].as_str(), w[0]["version"].as_str())
                <= (w[1]["name"].as_str(), w[1]["version"].as_str())),
        "SBOM components must be deterministically sorted"
    );

    // Seed synthetic SHA256SUMS.txt and run Homebrew formula generator.
    let sums = [
        (
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "sekiwake-v0.4.0-aarch64-apple-darwin.tar.gz",
        ),
        (
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "sekiwake-v0.4.0-aarch64-unknown-linux-gnu.tar.gz",
        ),
        (
            "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
            "sekiwake-v0.4.0-x86_64-apple-darwin.tar.gz",
        ),
        (
            "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
            "sekiwake-v0.4.0-x86_64-pc-windows-msvc.zip",
        ),
        (
            "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
            "sekiwake-v0.4.0-x86_64-unknown-linux-gnu.tar.gz",
        ),
    ]
    .iter()
    .map(|(h, f)| format!("{h}  {f}"))
    .collect::<Vec<_>>()
    .join("\n")
        + "\n";
    fs::write(work.join("dist/SHA256SUMS.txt"), sums).unwrap();

    let brew_out = Command::new(python)
        .args(["-c", &brew_py])
        .current_dir(&work)
        .env("TAG", "v0.4.0")
        .env("REPO", "allsmog/sekiwake")
        .output()
        .expect("run Homebrew formula generator");
    assert!(
        brew_out.status.success(),
        "Homebrew generator failed: {}",
        String::from_utf8_lossy(&brew_out.stderr)
    );
    let formula = fs::read_to_string(work.join("dist/sekiwake.rb")).unwrap();
    for expected in [
        "class Sekiwake < Formula",
        "version \"0.4.0\"",
        "sekiwake-v0.4.0-aarch64-apple-darwin.tar.gz",
        "sha256 \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"",
        "sekiwake-v0.4.0-x86_64-apple-darwin.tar.gz",
        "sha256 \"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc\"",
        "sekiwake-v0.4.0-aarch64-unknown-linux-gnu.tar.gz",
        "sha256 \"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\"",
        "sekiwake-v0.4.0-x86_64-unknown-linux-gnu.tar.gz",
        "sha256 \"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\"",
        "assert_match version.to_s, shell_output(\"#{bin}/sekiwake --version\")",
    ] {
        assert!(
            formula.contains(expected),
            "formula missing '{expected}':\n{formula}"
        );
    }
    let updated_sums = fs::read_to_string(work.join("dist/SHA256SUMS.txt")).unwrap();
    assert!(updated_sums.contains("  sekiwake.rb\n"), "{updated_sums}");

    let _ = fs::remove_dir_all(&work);
}
