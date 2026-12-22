mod mcp;
mod tui;
mod web;

use std::fmt::Write as _;
use std::fs;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use clap::Parser;
use rusqlite::params;
use serde_json::json;

use crate::finding::{
    NewFinding, ProofBaseline, ProofOracle, ProofRunResult, ProofSpec, assert_fixed_proofs,
    commit_http_proof, format_quality_badge, list_findings, list_findings_detailed,
    load_saved_proof, record_finding, replay_saved_proof, to_html_report,
    to_judge_findings_with_store, to_markdown_report, to_sarif_json,
};
use crate::governance::{
    ProbeRequest, RawExchange, ScopedTarget, TwinOutput, admit_url, git_diff_changed_files,
    has_local_image,
};
use crate::investigation::{
    DEFAULT_LIMIT_TURNS, DEFAULT_TWIN_C_IMAGE, DEFAULT_TWIN_FOUNDRY_IMAGE, DEFAULT_TWIN_NODE_IMAGE,
    LiveHandle, LiveState, RunBudget, RunConfig, RunSummary, ThreatModelMode, TwinVerifyConfig,
    assert_fixed_twins, commit_twin_proof, default_goal, replay_run_twins, run_review_with_diff,
    stop_run, verify_existing_run_live, verify_existing_run_twin,
};
use crate::platform::{Store, default_data_dir};
use crate::runtime::{DEFAULT_MODEL, build_live_model};
use crate::surface::{index_repo, mark_lines_read};

pub use mcp::{handle_mcp_request, serve_mcp};
pub use tui::run_tui;
pub use web::{HttpResponse, handle_api_request, serve_ui, validate_ui_request_headers};

#[derive(Parser)]
#[command(
    name = "sekiwake",
    version,
    about = "Security review for authorized repositories."
)]
struct Cli {
    /// Path to the repository to review (optional when launching --ui on existing runs).
    repo: Option<PathBuf>,

    /// Launch the local Sekiwake web workbench UI on 127.0.0.1:<port>.
    #[arg(long)]
    ui: bool,

    /// Port for the local --ui web workbench (defaults to 7777).
    #[arg(long, default_value_t = 7777)]
    port: u16,

    /// Model name (Anthropic claude-* or OpenAI gpt-*/o*).
    #[arg(long, default_value = DEFAULT_MODEL)]
    model: String,

    /// Optional stronger model for threat modeling and planning (defaults to --model).
    #[arg(long)]
    planner_model: Option<String>,

    /// Pre-planning threat model mode: pasta (default) or none.
    #[arg(long, default_value = "pasta")]
    threat_model: String,

    /// Disable the single-shot file extract sweep, missing-guard outlier matrix, and fresh verifier.
    #[arg(long)]
    no_sweep: bool,

    /// Disable repo-wide ast-grep variant analysis from confirmed findings.
    #[arg(long)]
    no_variant_analysis: bool,

    /// Maximum parallel workers (1 to 8). A planning round has at most 4 investigations,
    /// so values above 4 only speed up the sweep and verification passes.
    #[arg(long, default_value_t = 4)]
    workers: usize,

    /// Maximum model turns for the whole run, shared by every phase.
    #[arg(long, default_value_t = DEFAULT_LIMIT_TURNS)]
    limit: u64,

    /// Optional hard token budget across the run (holds a 5% wrap-up reserve).
    #[arg(long)]
    max_tokens: Option<u64>,

    /// Optional hard estimated USD spend cap across the run (holds a 5% wrap-up reserve).
    #[arg(long, allow_negative_numbers = true)]
    max_cost: Option<f64>,

    /// Optional loopback target URL (e.g. http://127.0.0.1:3000) for Phase-1 executed-proof verification.
    #[arg(long)]
    url: Option<String>,

    /// Run Phase-1 live --url verification over an existing run's static findings without re-scanning.
    #[arg(long)]
    verify_run: Option<i64>,

    /// Replay saved ProofSpecs from an existing run deterministically at $0 LLM cost (requires --url).
    #[arg(long)]
    replay_run: Option<i64>,

    /// Replay saved proofs from an existing run at $0 and exit 0 only if all replayed proofs are verified_fixed.
    #[arg(long)]
    assert_fixed: Option<i64>,

    /// Start the native MCP stdio JSON-RPC 2.0 server over stdin/stdout (zero API keys required).
    #[arg(long)]
    mcp: bool,

    /// Check local environment readiness: version, API key presence, Digital Twin images, and CodeQL.
    #[arg(long)]
    check: bool,

    /// Seed a realistic zero-key local demo repository and SQLite run (combine with --ui to open workbench).
    #[arg(long)]
    demo: bool,

    /// Enable Phase-2 offline Digital Twin verification on eligible findings (--network none).
    #[arg(long)]
    twin: bool,

    /// Run Phase-2 offline Digital Twin verification over an existing run's findings without re-scanning.
    #[arg(long)]
    twin_run: Option<i64>,

    /// Local Docker image for offline C/C++ ASan/UBSan Digital Twin verification.
    #[arg(long, default_value = DEFAULT_TWIN_C_IMAGE)]
    twin_c_image: String,

    /// Local Docker image for offline Solidity Foundry Digital Twin verification.
    #[arg(long, default_value = DEFAULT_TWIN_FOUNDRY_IMAGE)]
    twin_foundry_image: String,

    /// Custom security review goal.
    #[arg(long)]
    goal: Option<String>,

    /// Scope review focus to files changed in a git diff range (for example main..HEAD), while keeping full-repo symbol resolution.
    #[arg(long)]
    diff: Option<String>,

    /// Scope review focus to currently staged git changes, while keeping full-repo symbol resolution.
    #[arg(long)]
    staged: bool,

    /// Emit findings in structured benchmark JSON format.
    #[arg(long)]
    json: bool,

    /// Emit findings in SARIF 2.1.0 JSON format to stdout.
    #[arg(long)]
    sarif: bool,

    /// Export an existing run's findings as SARIF 2.1.0 JSON to stdout at $0 LLM cost.
    #[arg(long)]
    sarif_run: Option<i64>,

    /// Export an existing run as a shareable Markdown report to stdout at $0 LLM cost.
    #[arg(long)]
    markdown_run: Option<i64>,

    /// Export an existing run as a standalone print-to-PDF HTML report to stdout at $0 LLM cost.
    #[arg(long)]
    report_run: Option<i64>,

    /// Force line-oriented plain CLI output instead of the terminal UI.
    #[arg(long)]
    plain: bool,

    /// Override the data directory (defaults to ~/.sekiwake).
    #[arg(long)]
    data_dir: Option<PathBuf>,
}

/// Thin CLI adapter: parses arguments, delegates all decisions to core contexts,
/// and formats output for TUI, plain CLI, or structured JSON.
pub async fn run_cli() -> Result<(), String> {
    let cli = Cli::parse();
    if cli.check {
        print!("{}", format_environment_check());
        return Ok(());
    }

    let data_dir = match cli.data_dir {
        Some(dir) => dir,
        None => default_data_dir()?,
    };

    if cli.json && cli.sarif {
        return Err("--json and --sarif cannot be combined; choose one output format".to_owned());
    }

    if cli.mcp {
        let store = Store::open(&data_dir)?;
        return serve_mcp(store).await;
    }

    if cli.demo {
        let seeded = seed_demo_run(&data_dir)?;
        let store = Store::open(&data_dir)?;
        let detailed = list_findings_detailed(&store, seeded.run_id)?;
        println!(
            "Sekiwake demo seeded (run #{}, $0 API keys) -> {}",
            seeded.run_id,
            seeded.repo_dir.display()
        );
        for f in &detailed {
            println!(
                "- [#{} {}] {} ({}:{}-{}) [{}]",
                f.id,
                f.severity,
                f.name,
                f.file_path,
                f.line_start,
                f.line_end,
                format_quality_badge(&f.quality)
            );
        }
        println!();
        println!("Next steps:");
        println!(
            "  sekiwake --markdown-run {} --data-dir {}",
            seeded.run_id,
            data_dir.display()
        );
        println!(
            "  sekiwake --report-run {} --data-dir {} > report.html",
            seeded.run_id,
            data_dir.display()
        );
        println!(
            "  sekiwake --sarif-run {} --data-dir {}",
            seeded.run_id,
            data_dir.display()
        );
        println!(
            "  sekiwake --ui --port {} --data-dir {}",
            cli.port,
            data_dir.display()
        );
        if cli.ui {
            return serve_ui(store, cli.port).await;
        }
        return Ok(());
    }

    if let Some(sarif_id) = cli.sarif_run {
        let store = Store::open(&data_dir)?;
        let exists = store.with_conn(|conn| {
            conn.query_row("SELECT id FROM runs WHERE id = ?1", [sarif_id], |r| {
                r.get::<_, i64>(0)
            })
            .map_err(|_| format!("run #{sarif_id} not found"))
        })?;
        let detailed = list_findings_detailed(&store, exists)?;
        let sarif = to_sarif_json(&store, exists, &detailed);
        let text = serde_json::to_string_pretty(&sarif)
            .map_err(|e| format!("cannot serialize SARIF findings: {e}"))?;
        println!("{text}");
        return Ok(());
    }

    if let Some(md_id) = cli.markdown_run {
        let store = Store::open(&data_dir)?;
        let md = to_markdown_report(&store, md_id)?;
        print!("{md}");
        return Ok(());
    }

    if let Some(report_id) = cli.report_run {
        let store = Store::open(&data_dir)?;
        let html = to_html_report(&store, report_id)?;
        print!("{html}");
        return Ok(());
    }

    let budget = RunBudget {
        max_turns: Some(cli.limit),
        max_tokens: cli.max_tokens,
        max_cost_usd: cli.max_cost,
    };
    budget.validate(&[
        &cli.model,
        cli.planner_model.as_deref().unwrap_or(&cli.model),
    ])?;

    let twin_cfg = TwinVerifyConfig {
        c_image: cli.twin_c_image,
        foundry_image: cli.twin_foundry_image,
        ..TwinVerifyConfig::default()
    };
    let twin = cli.twin.then(|| twin_cfg.clone());

    // Admit --url BEFORE any API key check or DB work so invalid/non-loopback URLs fail at $0.
    let live_url = match cli.url.as_deref() {
        Some(raw) => {
            let admitted = admit_url(raw, &[])?;
            eprintln!(
                "warning: --url sends verification probes to {}; run the target inside Docker/OrbStack if testing code/command injection.",
                admitted.origin()
            );
            Some(admitted)
        }
        None => None,
    };

    if let Some(assert_id) = cli.assert_fixed {
        let store = Store::open(&data_dir)?;
        let repo_path: PathBuf = match cli.repo {
            Some(r) => r,
            None => store.with_conn(|conn| {
                conn.query_row(
                    "SELECT t.repo_path FROM runs r JOIN targets t ON t.id = r.target_id WHERE r.id = ?1",
                    [assert_id],
                    |r| r.get::<_, String>(0),
                )
                .map(PathBuf::from)
                .map_err(|_| format!("run #{assert_id} not found"))
            })?,
        };
        let findings = list_findings(&store, assert_id)?;
        let mut replayed = 0usize;
        let mut fixed_count = 0usize;
        let run_twins = cli.twin || live_url.is_none();
        for f in &findings {
            let results =
                assert_fixed_proofs(&store, f, live_url.as_ref(), &repo_path, run_twins).await?;
            for res in results {
                let (label, reason) = match res {
                    Ok(res) if res.verified_fixed => {
                        fixed_count += 1;
                        ("VERIFIED_FIXED", res.reason)
                    }
                    Ok(res) if res.reproduced => ("STILL_VULNERABLE", res.reason),
                    Ok(res) => ("INCONCLUSIVE", res.reason),
                    Err(e) => ("ERROR", e),
                };
                replayed += 1;
                println!(
                    "assert-fixed finding #{} ({}): {label} ({reason})",
                    f.id, f.name
                );
            }
        }
        if run_twins {
            let outcomes = assert_fixed_twins(&store, assert_id, &repo_path, &twin_cfg).await?;
            for res in outcomes {
                replayed += 1;
                let label = if res.verified_fixed {
                    fixed_count += 1;
                    "VERIFIED_FIXED"
                } else if res.reproduced {
                    "STILL_VULNERABLE"
                } else {
                    "INCONCLUSIVE"
                };
                let fname = findings
                    .iter()
                    .find(|f| f.id == res.finding_id)
                    .map(|f| f.name.as_str())
                    .unwrap_or("finding");
                println!(
                    "assert-fixed twin finding #{} [{}] ({}): {} ({})",
                    res.finding_id, res.recipe, fname, label, res.reason
                );
            }
        }
        println!(
            "assert-fixed run #{assert_id}: {fixed_count}/{replayed} VERIFIED_FIXED ($0 LLM cost)"
        );
        if replayed == 0 {
            return Err(format!(
                "assert-fixed failed for run #{assert_id}: 0 saved proofs were replayed"
            ));
        }
        if fixed_count < replayed {
            return Err(format!(
                "assert-fixed failed for run #{assert_id}: {fixed_count}/{replayed} proofs verified_fixed"
            ));
        }
        return Ok(());
    }

    if let Some(replay_id) = cli.replay_run {
        let store = Store::open(&data_dir)?;
        let repo_path: PathBuf = match cli.repo {
            Some(r) => r,
            None => store.with_conn(|conn| {
                conn.query_row(
                    "SELECT t.repo_path FROM runs r JOIN targets t ON t.id = r.target_id WHERE r.id = ?1",
                    [replay_id],
                    |r| r.get::<_, String>(0),
                )
                .map(PathBuf::from)
                .map_err(|_| format!("run #{replay_id} not found"))
            })?,
        };
        let findings = list_findings(&store, replay_id)?;
        let mut replayed = 0usize;
        let mut passed = 0usize;
        let mut fixed = 0usize;
        let mut errors = 0usize;
        for f in &findings {
            let (label, reason) =
                match replay_http_proof(&store, f.id, live_url.as_ref(), &repo_path).await {
                    None => continue,
                    Some(Err(e)) => {
                        errors += 1;
                        ("ERROR", e)
                    }
                    Some(Ok(res)) => {
                        replayed += 1;
                        let label = if res.reproduced {
                            passed += 1;
                            "REPRODUCED"
                        } else if res.verified_fixed {
                            fixed += 1;
                            "VERIFIED_FIXED"
                        } else {
                            "INCONCLUSIVE"
                        };
                        (label, res.reason)
                    }
                };
            println!("replay finding #{} ({}): {label} ({reason})", f.id, f.name);
        }
        if cli.twin || live_url.is_none() {
            let outcomes = replay_run_twins(&store, replay_id, &repo_path, &twin_cfg).await?;
            for res in outcomes {
                replayed += 1;
                if res.reproduced {
                    passed += 1;
                } else if res.verified_fixed {
                    fixed += 1;
                }
                let fname = findings
                    .iter()
                    .find(|f| f.id == res.finding_id)
                    .map(|f| f.name.as_str())
                    .unwrap_or("finding");
                let label = if res.reproduced {
                    "EXECUTED"
                } else if res.verified_fixed {
                    "VERIFIED_FIXED"
                } else {
                    "INCONCLUSIVE"
                };
                println!(
                    "replay twin finding #{} [{}] ({}): {} ({})",
                    res.finding_id, res.recipe, fname, label, res.reason
                );
            }
        }
        println!(
            "replayed {replayed} saved proof(s): {passed} still vulnerable, {fixed} verified_fixed ($0 LLM cost)"
        );
        if errors > 0 {
            eprintln!("warning: {errors} saved HTTP proof(s) could not be replayed");
        }
        if errors > 0 && replayed == 0 {
            return Err(format!(
                "no saved proof of run #{replay_id} could be replayed"
            ));
        }
        return Ok(());
    }

    if let Some(verify_id) = cli.verify_run {
        let Some(target_url) = &live_url else {
            return Err(
                "--verify-run requires --url (e.g. --url http://127.0.0.1:3000)".to_owned(),
            );
        };
        let (_, model) = build_live_model(&cli.model)?;
        let store = Store::open(&data_dir)?;
        let repo_path: PathBuf = match cli.repo {
            Some(r) => r,
            None => store.with_conn(|conn| {
                conn.query_row(
                    "SELECT t.repo_path FROM runs r JOIN targets t ON t.id = r.target_id WHERE r.id = ?1",
                    [verify_id],
                    |r| r.get::<_, String>(0),
                )
                .map(PathBuf::from)
                .map_err(|_| format!("run #{verify_id} not found"))
            })?,
        };
        let lv = verify_existing_run_live(
            &store, verify_id, &repo_path, &cli.model, model, target_url, budget,
        )
        .await?;
        let findings = list_findings(&store, verify_id)?;
        eprintln!(
            "live verify run #{verify_id} | attempted: {} | executed_proofs: {} | skipped_static_only: {} | tokens: {} in / {} out (cache: {}r / {}w)",
            lv.attempted,
            lv.executed_proofs,
            lv.skipped_static_only,
            lv.usage.input_tokens,
            lv.usage.output_tokens,
            lv.usage.cache_read_tokens,
            lv.usage.cache_write_tokens
        );
        if cli.sarif {
            let detailed = list_findings_detailed(&store, verify_id)?;
            let sarif = to_sarif_json(&store, verify_id, &detailed);
            let text = serde_json::to_string_pretty(&sarif)
                .map_err(|e| format!("cannot serialize SARIF findings: {e}"))?;
            println!("{text}");
        } else if cli.json {
            let judge_rows = to_judge_findings_with_store(&store, &findings);
            let text = serde_json::to_string_pretty(&judge_rows)
                .map_err(|e| format!("cannot serialize findings: {e}"))?;
            println!("{text}");
        }
        return Ok(());
    }

    if let Some(twin_id) = cli.twin_run {
        let (_, model) = build_live_model(&cli.model)?;
        let store = Store::open(&data_dir)?;
        let repo_path: PathBuf = match cli.repo {
            Some(r) => r,
            None => store.with_conn(|conn| {
                conn.query_row(
                    "SELECT t.repo_path FROM runs r JOIN targets t ON t.id = r.target_id WHERE r.id = ?1",
                    [twin_id],
                    |r| r.get::<_, String>(0),
                )
                .map(PathBuf::from)
                .map_err(|_| format!("run #{twin_id} not found"))
            })?,
        };
        let tv = verify_existing_run_twin(
            &store, twin_id, &repo_path, &cli.model, model, &twin_cfg, budget,
        )
        .await?;
        let findings = list_findings(&store, twin_id)?;
        eprintln!(
            "digital twin run #{twin_id} | attempted: {} | executed_proofs: {} | blocked: {} | skipped_static_only: {} | tokens: {} in / {} out (cache: {}r / {}w)",
            tv.attempted,
            tv.executed_proofs,
            tv.blocked,
            tv.skipped_static_only,
            tv.usage.input_tokens,
            tv.usage.output_tokens,
            tv.usage.cache_read_tokens,
            tv.usage.cache_write_tokens
        );
        if cli.sarif {
            let detailed = list_findings_detailed(&store, twin_id)?;
            let sarif = to_sarif_json(&store, twin_id, &detailed);
            let text = serde_json::to_string_pretty(&sarif)
                .map_err(|e| format!("cannot serialize SARIF: {e}"))?;
            println!("{text}");
        } else if cli.json {
            let judge_rows = to_judge_findings_with_store(&store, &findings);
            let text = serde_json::to_string_pretty(&judge_rows)
                .map_err(|e| format!("cannot serialize findings: {e}"))?;
            println!("{text}");
        }
        return Ok(());
    }

    if cli.ui {
        let store = Store::open(&data_dir)?;
        if let Some(repo) = cli.repo {
            if !repo.is_dir() {
                return Err(format!("target repository not found: {}", repo.display()));
            }
            let threat_model = ThreatModelMode::parse(&cli.threat_model)?;
            let (provider, model) = build_live_model(&cli.model)?;
            let planner_model = match cli.planner_model.as_deref() {
                Some(pm) if pm.trim() != cli.model.trim() => Some(build_live_model(pm)?.1),
                _ => None,
            };
            let diff_scope = if cli.diff.is_some() || cli.staged {
                Some(git_diff_changed_files(
                    &repo,
                    cli.diff.as_deref(),
                    cli.staged,
                )?)
            } else {
                None
            };
            let goal = cli.goal.unwrap_or_else(|| default_goal(&repo));
            let bg_store = store.clone();
            let cfg = RunConfig {
                repo_root: repo,
                goal,
                model_id: cli.model,
                provider_name: provider.as_str().to_owned(),
                model,
                planner_model,
                threat_model,
                enable_sweep: !cli.no_sweep,
                enable_variant_analysis: !cli.no_variant_analysis,
                max_parallel_workers: cli.workers,
                limit_turns: cli.limit,
                budget,
                live_url: live_url.clone(),
                twin: twin.clone(),
                live: None,
            };
            tokio::spawn(async move {
                match run_review_with_diff(&bg_store, cfg, diff_scope).await {
                    Ok(summary) => print_warning(&summary),
                    Err(e) => eprintln!("background review error: {e}"),
                }
            });
        }
        return serve_ui(store, cli.port).await;
    }

    let Some(repo) = cli.repo else {
        return Err(
            "provide a repository path (sekiwake <repo>), pass --demo for a zero-key walkthrough, --check to inspect local readiness, --ui to browse existing runs, or --mcp to start the MCP server"
                .to_owned(),
        );
    };
    if !repo.is_dir() {
        return Err(format!("target repository not found: {}", repo.display()));
    }

    let threat_model = ThreatModelMode::parse(&cli.threat_model)?;

    // Check provider key(s) before opening DB or starting any work.
    let (provider, model) = build_live_model(&cli.model)?;
    let planner_model = match cli.planner_model.as_deref() {
        Some(pm) if pm.trim() != cli.model.trim() => Some(build_live_model(pm)?.1),
        _ => None,
    };

    let diff_scope = if cli.diff.is_some() || cli.staged {
        Some(git_diff_changed_files(
            &repo,
            cli.diff.as_deref(),
            cli.staged,
        )?)
    } else {
        None
    };

    let store = Store::open(&data_dir)?;
    let goal = cli.goal.unwrap_or_else(|| default_goal(&repo));
    let use_tui = !cli.json && !cli.sarif && !cli.plain && std::io::stdout().is_terminal();

    if use_tui {
        let live = Arc::new(Mutex::new(LiveState {
            status: "starting".to_owned(),
            ..Default::default()
        }));
        let target_name = repo
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_else(|| repo.display().to_string());
        let model_id = cli.model.clone();
        let cfg = RunConfig {
            repo_root: repo,
            goal,
            model_id: cli.model,
            provider_name: provider.as_str().to_owned(),
            model,
            planner_model,
            threat_model,
            enable_sweep: !cli.no_sweep,
            enable_variant_analysis: !cli.no_variant_analysis,
            max_parallel_workers: cli.workers,
            limit_turns: cli.limit,
            budget,
            live_url: live_url.clone(),
            twin: twin.clone(),
            live: Some(live.clone()),
        };
        let run_store = store.clone();
        let review =
            tokio::spawn(async move { run_review_with_diff(&run_store, cfg, diff_scope).await });
        let tui_live = live.clone();
        let tui_res =
            tokio::task::spawn_blocking(move || run_tui(&target_name, &model_id, tui_live))
                .await
                .map_err(|e| format!("tui task failed: {e}"));
        let closing = close_tui_run(&store, &live, review, &data_dir).await?;
        println!("{closing}");
        return tui_res?;
    }

    let summary = run_until_ctrl_c(
        &store,
        RunConfig {
            repo_root: repo,
            goal,
            model_id: cli.model,
            provider_name: provider.as_str().to_owned(),
            model,
            planner_model,
            threat_model,
            enable_sweep: !cli.no_sweep,
            enable_variant_analysis: !cli.no_variant_analysis,
            max_parallel_workers: cli.workers,
            limit_turns: cli.limit,
            budget,
            live_url,
            twin,
            live: None,
        },
        diff_scope,
    )
    .await?;
    print_warning(&summary);

    if !summary.skipped.is_empty() {
        eprintln!("not reviewed: {}", summary.skipped.join("; "));
    }
    if cli.sarif {
        eprintln!(
            "run #{} | files: {} | {} | findings: {} | tokens: {} in / {} out (cache: {}r / {}w) | {} | stop: {}",
            summary.run_id,
            summary.indexed_files,
            summary.coverage,
            summary.findings.len(),
            summary.usage.input_tokens,
            summary.usage.output_tokens,
            summary.usage.cache_read_tokens,
            summary.usage.cache_write_tokens,
            summary.spend,
            summary.stop_reason
        );
        let detailed = list_findings_detailed(&store, summary.run_id)?;
        let sarif = to_sarif_json(&store, summary.run_id, &detailed);
        let text = serde_json::to_string_pretty(&sarif)
            .map_err(|e| format!("cannot serialize SARIF findings: {e}"))?;
        println!("{text}");
        return Ok(());
    }

    if cli.json {
        eprintln!(
            "run #{} | files: {} | {} | findings: {} | tokens: {} in / {} out (cache: {}r / {}w) | {} | stop: {}",
            summary.run_id,
            summary.indexed_files,
            summary.coverage,
            summary.findings.len(),
            summary.usage.input_tokens,
            summary.usage.output_tokens,
            summary.usage.cache_read_tokens,
            summary.usage.cache_write_tokens,
            summary.spend,
            summary.stop_reason
        );
        let judge_rows = to_judge_findings_with_store(&store, &summary.findings);
        let text = serde_json::to_string_pretty(&judge_rows)
            .map_err(|e| format!("cannot serialize findings: {e}"))?;
        println!("{text}");
        return Ok(());
    }

    println!(
        "run #{} | files: {} | {} | findings: {} | tokens: {} in / {} out (cache: {}r / {}w) | {} | stop: {}",
        summary.run_id,
        summary.indexed_files,
        summary.coverage,
        summary.findings.len(),
        summary.usage.input_tokens,
        summary.usage.output_tokens,
        summary.usage.cache_read_tokens,
        summary.usage.cache_write_tokens,
        summary.spend,
        summary.stop_reason
    );
    let detailed = list_findings_detailed(&store, summary.run_id)?;
    for f in &detailed {
        println!(
            "- [#{} {}] {} ({}:{}-{}) [{}]{}\n  {}",
            f.id,
            f.severity,
            f.name,
            f.file_path,
            f.line_start,
            f.line_end,
            format_quality_badge(&f.quality),
            f.possible_duplicate_of
                .map(|id| format!(" [possible duplicate of #{id}]"))
                .unwrap_or_default(),
            f.summary
        );
    }
    Ok(())
}

/// Runs a review without a live view. Ctrl-C ends the run now: dropping the review settles
/// its record, so the next command does not find a run that looks alive.
pub async fn run_until_ctrl_c(
    store: &Store,
    cfg: RunConfig,
    diff_scope: Option<Vec<String>>,
) -> Result<RunSummary, String> {
    tokio::select! {
        res = run_review_with_diff(store, cfg, diff_scope) => res,
        Ok(()) = tokio::signal::ctrl_c() => Err(
            "stopped by Ctrl-C. Findings recorded so far are kept; open them with --ui".to_owned(),
        ),
    }
}

fn print_warning(summary: &RunSummary) {
    if let Some(warning) = &summary.warning {
        eprintln!("warning: {warning}");
    }
}

/// Ends the review once the terminal UI has closed. Returns the closing message, or
/// the error that failed the run. A run that was still going is recorded as stopped.
pub async fn close_tui_run(
    store: &Store,
    live: &LiveHandle,
    review: tokio::task::JoinHandle<Result<RunSummary, String>>,
    data_dir: &Path,
) -> Result<String, String> {
    review.abort();
    let (run_id, ending, warning) = match review.await {
        Ok(res) => {
            let summary = res?;
            (summary.run_id, summary.status, summary.warning)
        }
        Err(join) => {
            if join.is_panic() {
                let msg = format!("the review crashed: {join}. Run the same command again.");
                stop_run(store, live, Some(&msg))?;
                return Err(msg);
            }
            match stop_run(store, live, None)? {
                Some(id) => (id, "stopped".to_owned(), None),
                None => return Ok("Stopped before the run started. Nothing was saved.".to_owned()),
            }
        }
    };
    let mut out = String::new();
    if let Some(warning) = warning {
        let _ = writeln!(out, "warning: {warning}");
    }
    let count = list_findings(store, run_id)?.len();
    let _ = write!(
        out,
        "Run #{run_id} {ending}, {count} finding(s) recorded. View them with:\n  sekiwake --markdown-run {run_id} --data-dir {}",
        data_dir.display()
    );
    Ok(out)
}

/// Result returned by `seed_demo_run` for CLI and integration tests.
#[derive(Debug, Clone)]
pub struct DemoSeedResult {
    pub run_id: i64,
    pub repo_dir: PathBuf,
    pub finding_ids: Vec<i64>,
}

/// Detects local CodeQL CLI availability via `CODEQL_HOME` / `PATH` and checks
/// cached `$HOME/.codeql/packages/codeql` language packs without spawning processes.
pub fn detect_codeql() -> Option<(PathBuf, Vec<String>)> {
    let mut bin_path = None;
    if let Some(home) = std::env::var_os("CODEQL_HOME") {
        let cand = PathBuf::from(home).join("codeql");
        if cand.is_file() {
            bin_path = Some(cand);
        }
    }
    if bin_path.is_none()
        && let Some(path_var) = std::env::var_os("PATH")
    {
        for dir in std::env::split_paths(&path_var) {
            let cand = dir.join("codeql");
            if cand.is_file() {
                bin_path = Some(cand);
                break;
            }
        }
    }
    let bin = bin_path?;
    let mut packs = Vec::new();
    if let Some(home) = std::env::var_os("HOME") {
        let pkg_dir = PathBuf::from(home).join(".codeql/packages/codeql");
        for lang in ["javascript", "python"] {
            let pack_name = format!("{lang}-all");
            if pkg_dir.join(&pack_name).is_dir() {
                packs.push(pack_name);
            }
        }
    }
    Some((bin, packs))
}

fn env_key_present(name: &str) -> bool {
    std::env::var(name)
        .ok()
        .is_some_and(|v| !v.trim().is_empty())
}

/// Formats the zero-key `--check` environment readiness report.
/// Reports ONLY `set`/`unset` for API keys (never key values).
pub fn format_environment_check() -> String {
    let mut out = String::new();
    let _ = writeln!(out, "sekiwake {}", env!("CARGO_PKG_VERSION"));
    let _ = writeln!(out);

    let anth_set = env_key_present("ANTHROPIC_API_KEY");
    let oai_set = env_key_present("OPENAI_API_KEY");
    let _ = writeln!(out, "Provider API keys:");
    let _ = writeln!(
        out,
        "  ANTHROPIC_API_KEY: {}",
        if anth_set { "set" } else { "unset" }
    );
    let _ = writeln!(
        out,
        "  OPENAI_API_KEY:    {}",
        if oai_set { "set" } else { "unset" }
    );
    let _ = writeln!(out);

    let _ = writeln!(out, "Offline Digital Twin images (local Docker):");
    for img in [
        DEFAULT_TWIN_C_IMAGE,
        DEFAULT_TWIN_FOUNDRY_IMAGE,
        DEFAULT_TWIN_NODE_IMAGE,
    ] {
        let status = if has_local_image(img) {
            "available"
        } else {
            "not found"
        };
        let _ = writeln!(out, "  {img}: {status}");
    }
    let _ = writeln!(out);

    let _ = writeln!(out, "Optional static analyzers:");
    match detect_codeql() {
        Some((path, packs)) => {
            let pack_info = if packs.is_empty() {
                "no cached packs".to_owned()
            } else {
                format!("packs: {}", packs.join(", "))
            };
            let _ = writeln!(out, "  codeql: available ({}, {pack_info})", path.display());
        }
        None => {
            let _ = writeln!(
                out,
                "  codeql: not found (optional; tree-sitter and ast-grep variant analysis work without it)"
            );
        }
    }

    if !anth_set && !oai_set {
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "Tip: run `sekiwake --demo` (or `sekiwake --demo --ui`) for a zero-key local walkthrough."
        );
    }
    out
}

/// Replays the saved HTTP proof of one finding. `None` means it never had one; a
/// proof that exists but cannot be replayed is an error, so no caller loses count of it.
async fn replay_http_proof(
    store: &Store,
    finding_id: i64,
    target: Option<&ScopedTarget>,
    repo_root: &Path,
) -> Option<Result<ProofRunResult, String>> {
    match (load_saved_proof(store, finding_id), target) {
        (Ok(None), _) => None,
        (Err(e), _) => Some(Err(e)),
        (Ok(Some(_)), Some(t)) => Some(replay_saved_proof(store, finding_id, t, repo_root).await),
        (Ok(Some(_)), None) => Some(Err(
            "this HTTP proof needs --url, for example --url http://127.0.0.1:3000".to_owned(),
        )),
    }
}

/// Seeds a realistic, self-contained local demo repository and SQLite run
/// inside `data_dir` with zero API keys, zero network traffic, and zero Docker calls.
pub fn seed_demo_run(data_dir: &Path) -> Result<DemoSeedResult, String> {
    let repo_dir = data_dir.join("demo-repo");
    fs::create_dir_all(repo_dir.join("routes"))
        .map_err(|e| format!("cannot create demo routes dir: {e}"))?;
    fs::create_dir_all(repo_dir.join("src"))
        .map_err(|e| format!("cannot create demo src dir: {e}"))?;
    fs::create_dir_all(repo_dir.join("lib"))
        .map_err(|e| format!("cannot create demo lib dir: {e}"))?;

    fs::write(
        repo_dir.join("routes/search.js"),
        "export async function searchCatalog(req, res, db) {\n  const term = req.query.q || '';\n  const sql = \"SELECT id, title FROM items WHERE title LIKE '%\" + term + \"%'\";\n  const rows = await db.query(sql);\n  return res.json({ items: rows });\n}\n",
    )
    .map_err(|e| format!("cannot write demo routes/search.js: {e}"))?;
    fs::write(
        repo_dir.join("routes/eval.js"),
        "export function calcPreview(req, res) {\n  const expr = String(req.query.expr || '0');\n  const value = Function('return (' + expr + ')')();\n  return res.json({ result: value });\n}\n",
    )
    .map_err(|e| format!("cannot write demo routes/eval.js: {e}"))?;
    fs::write(
        repo_dir.join("src/parser.c"),
        "#include <string.h>\n\nint parse_header_tag(const char *input) {\n    char tag[16];\n    strcpy(tag, input);\n    return (int)strlen(tag);\n}\n",
    )
    .map_err(|e| format!("cannot write demo src/parser.c: {e}"))?;
    fs::write(
        repo_dir.join("lib/auth.js"),
        "import crypto from 'node:crypto';\n\nexport function verifySessionMac(expected, provided) {\n  const a = Buffer.from(String(expected));\n  const b = Buffer.from(String(provided));\n  if (a.length !== b.length) return false;\n  return crypto.timingSafeEqual(a, b);\n}\n",
    )
    .map_err(|e| format!("cannot write demo lib/auth.js: {e}"))?;

    let store = Store::open(data_dir)?;
    let indexed = index_repo(&store, &repo_dir)?;

    let (run_id, goal_id, intent_http_id, intent_c_id): (i64, i64, i64, i64) =
        store.with_conn(|conn| {
            conn.execute(
                "INSERT INTO runs(
                    target_id, commit_sha, goal, model, provider, limit_turns,
                    input_tokens, output_tokens, cache_read_tokens, cache_write_tokens,
                    status, stop_reason, finished_at
                 ) VALUES (
                    ?1, 'demo-local-0001',
                    'Zero-key local security review demonstration across HTTP, JS, and C trust boundaries',
                    'demo-offline', 'demo', 24, 0, 0, 0, 0,
                    'completed', 'demo_seeded', strftime('%Y-%m-%dT%H:%M:%fZ','now')
                 )",
                params![indexed.target_id],
            )
            .map_err(|e| format!("insert demo run failed: {e}"))?;
            let rid = conn.last_insert_rowid();

            conn.execute(
                "INSERT INTO exploration_nodes(run_id, kind, state, owner, payload)
                 VALUES (?1, 'begin', 'open', 'core', '{\"demo\":true}')",
                params![rid],
            )
            .map_err(|e| format!("insert demo begin node failed: {e}"))?;
            let begin_id = conn.last_insert_rowid();

            conn.execute(
                "INSERT INTO exploration_nodes(run_id, kind, state, owner, payload)
                 VALUES (?1, 'goal', 'met', 'planner', '{\"summary\":\"Review demo API routes and native parser\"}')",
                params![rid],
            )
            .map_err(|e| format!("insert demo goal node failed: {e}"))?;
            let gid = conn.last_insert_rowid();

            conn.execute(
                "INSERT INTO exploration_edges(run_id, src_id, dst_id, rel) VALUES (?1, ?2, ?3, 'spawns')",
                params![rid, begin_id, gid],
            )
            .map_err(|e| format!("insert demo begin->goal edge failed: {e}"))?;

            let digest_payload = json!({
                "content": "Demo threat model: untrusted query parameters enter routes/search.js and routes/eval.js; untrusted header strings enter src/parser.c; lib/auth.js uses constant-time MAC comparison."
            })
            .to_string();
            conn.execute(
                "INSERT INTO exploration_nodes(run_id, kind, state, owner, payload)
                 VALUES (?1, 'digest', 'active', 'threat-model', ?2)",
                params![rid, digest_payload],
            )
            .map_err(|e| format!("insert demo digest node failed: {e}"))?;
            let digest_id = conn.last_insert_rowid();
            conn.execute(
                "INSERT INTO exploration_edges(run_id, src_id, dst_id, rel) VALUES (?1, ?2, ?3, 'derived_from')",
                params![rid, gid, digest_id],
            )
            .map_err(|e| format!("insert demo digest edge failed: {e}"))?;

            let intent_http_payload = json!({
                "summary": "Audit SQL and dynamic expression sinks in routes/search.js and routes/eval.js",
                "scope_paths": "routes/search.js, routes/eval.js",
                "rationale": "HTTP query inputs flow directly into database and evaluator calls."
            })
            .to_string();
            conn.execute(
                "INSERT INTO exploration_nodes(run_id, kind, state, owner, payload)
                 VALUES (?1, 'intent', 'done', 'worker-1', ?2)",
                params![rid, intent_http_payload],
            )
            .map_err(|e| format!("insert demo http intent failed: {e}"))?;
            let i_http = conn.last_insert_rowid();

            let intent_c_payload = json!({
                "summary": "Audit stack buffer bounds in src/parser.c",
                "scope_paths": "src/parser.c",
                "rationale": "Fixed stack buffer receives unbounded header string."
            })
            .to_string();
            conn.execute(
                "INSERT INTO exploration_nodes(run_id, kind, state, owner, payload)
                 VALUES (?1, 'intent', 'done', 'worker-2', ?2)",
                params![rid, intent_c_payload],
            )
            .map_err(|e| format!("insert demo c intent failed: {e}"))?;
            let i_c = conn.last_insert_rowid();

            conn.execute(
                "INSERT INTO exploration_edges(run_id, src_id, dst_id, rel) VALUES (?1, ?2, ?3, 'spawns')",
                params![rid, gid, i_http],
            )
            .map_err(|e| format!("insert demo intent edge failed: {e}"))?;
            conn.execute(
                "INSERT INTO exploration_edges(run_id, src_id, dst_id, rel) VALUES (?1, ?2, ?3, 'spawns')",
                params![rid, gid, i_c],
            )
            .map_err(|e| format!("insert demo intent edge failed: {e}"))?;

            let fact_payload = json!({
                "summary": "verifySessionMac uses crypto.timingSafeEqual after length check",
                "file_path": "lib/auth.js",
                "untested_dimensions": "key_rotation"
            })
            .to_string();
            conn.execute(
                "INSERT INTO exploration_nodes(run_id, kind, state, owner, payload)
                 VALUES (?1, 'fact', 'guard_verified', 'worker-1', ?2)",
                params![rid, fact_payload],
            )
            .map_err(|e| format!("insert demo fact failed: {e}"))?;
            let fact_id = conn.last_insert_rowid();
            conn.execute(
                "INSERT INTO exploration_edges(run_id, src_id, dst_id, rel) VALUES (?1, ?2, ?3, 'yields')",
                params![rid, i_http, fact_id],
            )
            .map_err(|e| format!("insert demo fact edge failed: {e}"))?;

            conn.execute(
                "INSERT INTO activity(run_id, node_id, worker, kind, tool, is_error, summary)
                 VALUES (?1, ?2, 'demo-seeder', 'tool_use', 'demo_seed', 0, 'Seeded local demo repository and verified proof artifacts at $0')",
                params![rid, gid],
            )
            .map_err(|e| format!("insert demo activity failed: {e}"))?;

            Ok((rid, gid, i_http, i_c))
        })?;

    mark_lines_read(
        &store,
        indexed.target_id,
        goal_id,
        "lib/auth.js",
        1,
        i64::MAX,
    )?;

    // Finding 1: Critical SQLi with executed HTTP proof + redacted http_exchange + replayable ProofSpec.
    let f1 = record_finding(
        &store,
        NewFinding {
            run_id,
            target_id: indexed.target_id,
            parent_node_id: intent_http_id,
            worker: "worker-1",
            repo_root: &repo_dir,
            vuln_class: "sql_injection",
            name: "Unsanitized SQL interpolation in catalog search",
            severity: "critical",
            summary: "req.query.q is concatenated directly into a raw SQL LIKE statement.",
            counterevidence: "Checked routes/search.js lines 1-6; no parameterized query or escaping is applied.",
            file_path: "routes/search.js",
            line_start: 2,
            line_end: 4,
            report_md: "User input from `req.query.q` is concatenated directly into `db.query(sql)` without bound parameters. Replace string concatenation with parameterized placeholders.",
            force_register: true,
        },
    )?;

    let demo_http_spec = ProofSpec {
        oracle: ProofOracle::Computed,
        auth_sessions: vec![],
        jwt_sessions: vec![],
        setup: None,
        control: ProbeRequest {
            method: "GET".to_owned(),
            path: "/api/search?q=widgets".to_owned(),
            headers: vec![("Accept".to_owned(), "application/json".to_owned())],
            body: String::new(),
            cred_ref: None,
        },
        probe: ProbeRequest {
            method: "GET".to_owned(),
            path: "/api/search?q=%27%20UNION%20SELECT%20{{A}}*{{B}},%27x%27--".to_owned(),
            headers: vec![("Accept".to_owned(), "application/json".to_owned())],
            body: String::new(),
            cred_ref: None,
        },
        witness: None,
        rationale: "Differential negative-control query returns normal catalog items while the UNION probe returns a product that only the database computed.".to_owned(),
    };
    let probe_ex = RawExchange {
        method: "GET".to_owned(),
        path: "/api/search?q=%27%20UNION%20SELECT%201009*1013,%27x%27--".to_owned(),
        url: "http://127.0.0.1:3000/api/search?q=%27%20UNION%20SELECT%201009*1013,%27x%27--".to_owned(),
        peer_addr: "127.0.0.1:3000".to_owned(),
        status: 200,
        location: String::new(),
        req_head_redacted: "GET /api/search?q=%27%20UNION%20SELECT%201009*1013,%27x%27-- HTTP/1.1\r\nHost: 127.0.0.1:3000\r\nAuthorization: [REDACTED]\r\nAccept: application/json\r\n".to_owned(),
        resp_head_redacted: "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nSet-Cookie: [REDACTED]\r\n".to_owned(),
        req_body_bytes: Vec::new(),
        resp_body: "{\"items\":[{\"id\":1,\"title\":\"widgets\"},{\"id\":1022117,\"title\":\"x\"}]}".to_owned(),
        resp_body_bytes: b"{\"items\":[{\"id\":1,\"title\":\"widgets\"},{\"id\":1022117,\"title\":\"x\"}]}".to_vec(),
        set_cookies: Vec::new(),
    };
    let ctrl_ex = RawExchange {
        method: "GET".to_owned(),
        path: "/api/search?q=widgets".to_owned(),
        url: "http://127.0.0.1:3000/api/search?q=widgets".to_owned(),
        peer_addr: "127.0.0.1:3000".to_owned(),
        status: 200,
        location: String::new(),
        req_head_redacted: "GET /api/search?q=widgets HTTP/1.1\r\nHost: 127.0.0.1:3000\r\nAuthorization: [REDACTED]\r\nAccept: application/json\r\n".to_owned(),
        resp_head_redacted: "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n".to_owned(),
        req_body_bytes: Vec::new(),
        resp_body: "{\"items\":[{\"id\":1,\"title\":\"widgets\"}]}".to_owned(),
        resp_body_bytes: b"{\"items\":[{\"id\":1,\"title\":\"widgets\"}]}".to_vec(),
        set_cookies: Vec::new(),
    };
    let baseline = ProofBaseline::of(None, &ctrl_ex);
    commit_http_proof(
        &store,
        f1.id,
        &demo_http_spec,
        &ProofRunResult {
            reproduced: true,
            verified_fixed: false,
            passed_replays: 3,
            total_replays: 3,
            reason: "executed proof verified (3/3 fresh-nonce replays passed)".to_owned(),
            audit_log: vec![
                "trial 1/3: computed 1019*1031=1050589: probe_hit=true (status 200), ctrl_hit=false (status 200)".to_owned(),
                "trial 2/3: computed 1021*1033=1054693: probe_hit=true (status 200), ctrl_hit=false (status 200)".to_owned(),
                "trial 3/3: computed 1009*1013=1022117: probe_hit=true (status 200), ctrl_hit=false (status 200)".to_owned(),
            ],
            last_probe: Some(probe_ex),
            last_control: Some(ctrl_ex),
            baseline: Some(baseline),
        },
    )?;

    // Finding 2: High C stack buffer overflow with offline Digital Twin ASan log + replayable twin_spec.
    let f2 = record_finding(
        &store,
        NewFinding {
            run_id,
            target_id: indexed.target_id,
            parent_node_id: intent_c_id,
            worker: "worker-2",
            repo_root: &repo_dir,
            vuln_class: "buffer_overflow",
            name: "Unbounded strcpy into 16-byte stack buffer in parse_header_tag",
            severity: "high",
            summary: "strcpy copies caller-supplied header input into a fixed 16-byte stack array without length validation.",
            counterevidence: "Checked src/parser.c lines 3-7; no bounds check or strnlen guard before strcpy.",
            file_path: "src/parser.c",
            line_start: 3,
            line_end: 6,
            report_md: "Replacing `strcpy(tag, input)` with bounded `snprintf(tag, sizeof(tag), \"%s\", input)` or explicit length validation eliminates the stack buffer overflow.",
            force_register: true,
        },
    )?;

    let twin_spec = json!({
        "recipe": "c_harness",
        "image": DEFAULT_TWIN_C_IMAGE,
        "target_files": ["src/parser.c"],
        "harness_c": "#include <stdio.h>\nint parse_header_tag(const char *input);\nint main(int argc, char **argv) {\n  FILE *f = fopen(argv[1], \"rb\");\n  if (!f) return 2;\n  char buf[128] = {0};\n  size_t n = fread(buf, 1, sizeof(buf) - 1, f);\n  buf[n] = '\\0';\n  fclose(f);\n  return parse_header_tag(buf) < 0;\n}\n",
        "probe_input": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "control_input": "demo-tag",
        "rationale": "32-byte input overflows 16-byte stack buffer in src/parser.c while 8-byte control exits 0 cleanly.",
        "reproduced": true,
        "reason": "ASan/UBSan reproduced defect in parser.c (control clean)"
    })
    .to_string();
    let twin_probe_out = TwinOutput {
        exit_code: 1,
        timed_out: false,
        stdout: String::new(),
        stderr: "ERROR: AddressSanitizer: stack-buffer-overflow on address 0x7fff00001010\nWRITE of size 33 at 0x7fff00001010 thread T0\n    #0 parse_header_tag /work/src/parser.c:5\n".to_owned(),
    };
    let twin_ctrl_out = TwinOutput {
        exit_code: 0,
        timed_out: false,
        stdout: String::new(),
        stderr: String::new(),
    };
    commit_twin_proof(
        &store,
        f2.id,
        "c_harness",
        &twin_spec,
        &twin_probe_out,
        &twin_ctrl_out,
        true,
        "ASan/UBSan reproduced defect in parser.c (control clean)",
    )?;

    // Finding 3: Medium static source_trace finding in routes/eval.js.
    let f3 = record_finding(
        &store,
        NewFinding {
            run_id,
            target_id: indexed.target_id,
            parent_node_id: intent_http_id,
            worker: "worker-1",
            repo_root: &repo_dir,
            vuln_class: "code_injection",
            name: "Dynamic Function evaluation on query parameter expr",
            severity: "medium",
            summary: "req.query.expr is evaluated dynamically via the Function constructor.",
            counterevidence: "Checked routes/eval.js lines 1-5; no allowlist parser restricts expression syntax.",
            file_path: "routes/eval.js",
            line_start: 2,
            line_end: 4,
            report_md: "Replace dynamic `Function(...)` evaluation with a strict numeric arithmetic parser.",
            force_register: true,
        },
    )?;

    Ok(DemoSeedResult {
        run_id,
        repo_dir,
        finding_ids: vec![f1.id, f2.id, f3.id],
    })
}
