mod tui;
mod web;

use std::io::IsTerminal;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use clap::Parser;

use crate::finding::{
    format_quality_badge, list_findings, list_findings_detailed, replay_saved_proof,
    to_judge_findings_with_store, to_sarif_json,
};
use crate::governance::admit_url;
use crate::investigation::{
    DEFAULT_TWIN_C_IMAGE, DEFAULT_TWIN_FOUNDRY_IMAGE, LiveState, RunBudget, RunConfig,
    ThreatModelMode, TwinVerifyConfig, default_goal, replay_run_twins, run_review,
    verify_existing_run_live, verify_existing_run_twin,
};
use crate::platform::{Store, default_data_dir};
use crate::runtime::{DEFAULT_MODEL, build_live_model};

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

    /// Maximum parallel workers per round (1 to 8).
    #[arg(long, default_value_t = 4)]
    workers: usize,

    /// Maximum total turns across planner and workers for this run.
    #[arg(long, default_value_t = 60)]
    limit: u64,

    /// Optional hard token budget across the run (holds a 5% wrap-up reserve).
    #[arg(long)]
    max_tokens: Option<u64>,

    /// Optional hard estimated USD spend cap across the run (holds a 5% wrap-up reserve).
    #[arg(long)]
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

    /// Emit findings in structured benchmark JSON format.
    #[arg(long)]
    json: bool,

    /// Emit findings in SARIF 2.1.0 JSON format to stdout.
    #[arg(long)]
    sarif: bool,

    /// Export an existing run's findings as SARIF 2.1.0 JSON to stdout at $0 LLM cost.
    #[arg(long)]
    sarif_run: Option<i64>,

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
    let data_dir = match cli.data_dir {
        Some(dir) => dir,
        None => default_data_dir()?,
    };

    if cli.json && cli.sarif {
        return Err("--json and --sarif cannot be combined; choose one output format".to_owned());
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

    let budget = RunBudget {
        max_tokens: cli.max_tokens,
        max_cost_usd: cli.max_cost,
    };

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
        if let Some(target_url) = &live_url {
            for f in &findings {
                if let Ok(res) = replay_saved_proof(&store, f.id, target_url, &repo_path).await {
                    replayed += 1;
                    if res.reproduced {
                        passed += 1;
                    }
                    println!(
                        "replay finding #{} ({}): {} ({})",
                        f.id,
                        f.name,
                        if res.reproduced {
                            "EXECUTED"
                        } else {
                            "INCONCLUSIVE"
                        },
                        res.reason
                    );
                }
            }
        }
        if cli.twin || live_url.is_none() {
            let outcomes = replay_run_twins(&store, replay_id, &repo_path, &twin_cfg).await?;
            for res in outcomes {
                replayed += 1;
                if res.reproduced {
                    passed += 1;
                }
                let fname = findings
                    .iter()
                    .find(|f| f.id == res.finding_id)
                    .map(|f| f.name.as_str())
                    .unwrap_or("finding");
                println!(
                    "replay twin finding #{} [{}] ({}): {} ({})",
                    res.finding_id,
                    res.recipe,
                    fname,
                    if res.reproduced {
                        "EXECUTED"
                    } else {
                        "INCONCLUSIVE"
                    },
                    res.reason
                );
            }
        }
        println!("replayed {replayed} saved proof(s): {passed} passed ($0 LLM cost)");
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
                if let Err(e) = run_review(&bg_store, cfg).await {
                    eprintln!("background review error: {e}");
                }
            });
        }
        return serve_ui(store, cli.port).await;
    }

    let Some(repo) = cli.repo else {
        return Err(
            "provide a repository path (sekiwake <repo>), pass --ui to browse existing runs, or pass --sarif-run <id> to export SARIF"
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
        let worker = tokio::spawn(async move { run_review(&store, cfg).await });
        let tui_res = tokio::task::spawn_blocking(move || run_tui(&target_name, &model_id, live))
            .await
            .map_err(|e| format!("tui task failed: {e}"))?;
        worker.abort();
        return tui_res;
    }

    let summary = run_review(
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
    )
    .await?;

    if cli.sarif {
        eprintln!(
            "run #{} | files: {} | surfaces: {}/{} | findings: {} | tokens: {} in / {} out (cache: {}r / {}w) | stop: {}",
            summary.run_id,
            summary.indexed_files,
            summary.coverage.entry_points_audited,
            summary.coverage.entry_points_total,
            summary.findings.len(),
            summary.usage.input_tokens,
            summary.usage.output_tokens,
            summary.usage.cache_read_tokens,
            summary.usage.cache_write_tokens,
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
            "run #{} | files: {} | surfaces: {}/{} | findings: {} | tokens: {} in / {} out (cache: {}r / {}w) | stop: {}",
            summary.run_id,
            summary.indexed_files,
            summary.coverage.entry_points_audited,
            summary.coverage.entry_points_total,
            summary.findings.len(),
            summary.usage.input_tokens,
            summary.usage.output_tokens,
            summary.usage.cache_read_tokens,
            summary.usage.cache_write_tokens,
            summary.stop_reason
        );
        let judge_rows = to_judge_findings_with_store(&store, &summary.findings);
        let text = serde_json::to_string_pretty(&judge_rows)
            .map_err(|e| format!("cannot serialize findings: {e}"))?;
        println!("{text}");
        return Ok(());
    }

    println!(
        "run #{} | files: {} | surfaces: {}/{} | findings: {} | tokens: {} in / {} out (cache: {}r / {}w) | stop: {}",
        summary.run_id,
        summary.indexed_files,
        summary.coverage.entry_points_audited,
        summary.coverage.entry_points_total,
        summary.findings.len(),
        summary.usage.input_tokens,
        summary.usage.output_tokens,
        summary.usage.cache_read_tokens,
        summary.usage.cache_write_tokens,
        summary.stop_reason
    );
    let detailed = list_findings_detailed(&store, summary.run_id)?;
    for f in &detailed {
        println!(
            "- [#{} {}] {} ({}:{}-{}) [{}]\n  {}",
            f.id,
            f.severity,
            f.name,
            f.file_path,
            f.line_start,
            f.line_end,
            format_quality_badge(&f.quality),
            f.summary
        );
    }
    Ok(())
}
