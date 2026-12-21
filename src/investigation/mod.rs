mod budget;
mod live_verifier;
mod planner;
pub mod prompts;
mod proof_router;
mod repo;
mod sweep;
mod threat_model;
mod tools_common;
mod twin_verifier;
mod variant;
mod verifier;
mod worker;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;
use strands::models::Model;
use tokio::sync::Semaphore;

use crate::finding::{FindingRecord, list_findings};
use crate::governance::ScopedTarget;
use crate::investigation::live_verifier::run_live_url_verification;
use crate::investigation::planner::run_planner_round;
use crate::investigation::repo::{finish_run, init_run_graph};
use crate::investigation::sweep::run_extract_sweep;
use crate::investigation::threat_model::run_threat_model;
use crate::investigation::variant::run_variant_analysis;
use crate::investigation::verifier::verify_candidates;
use crate::investigation::worker::run_worker;
use crate::platform::{Store, hex_sha256};
use crate::surface::{CoverageCounts, SymbolIndex, coverage_counts, index_repo};

pub use budget::{BudgetTracker, RunBudget, estimate_cost_usd_parts, estimate_usage_cost_usd};
pub use live_verifier::LiveVerifySummary;
pub use proof_router::{ProofLane, classify_finding_lane};
pub use repo::find_semantic_duplicate_intent;
pub use threat_model::ThreatModelMode;
pub use twin_verifier::{
    DEFAULT_TWIN_C_IMAGE, DEFAULT_TWIN_FOUNDRY_IMAGE, DEFAULT_TWIN_NODE_IMAGE, TwinReplayOutcome,
    TwinVerifyConfig, TwinVerifySummary, commit_twin_proof, compute_local_closure,
    judge_c_sanitizer_twin, judge_foundry_twin, replay_run_twins, replay_saved_twin_proof,
    run_digital_twin_verification, run_offline_node_module_twin, verify_existing_run_twin,
};

pub const DEFAULT_PARALLEL_WORKERS: usize = 2;

#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct TokenUsage {
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_read_tokens: u64,
    pub cache_write_tokens: u64,
}

impl TokenUsage {
    pub fn add(&mut self, other: Self) {
        self.input_tokens = self.input_tokens.saturating_add(other.input_tokens);
        self.output_tokens = self.output_tokens.saturating_add(other.output_tokens);
        self.cache_read_tokens = self
            .cache_read_tokens
            .saturating_add(other.cache_read_tokens);
        self.cache_write_tokens = self
            .cache_write_tokens
            .saturating_add(other.cache_write_tokens);
    }
}

#[derive(Debug, Clone, Default)]
pub struct LiveState {
    pub status: String,
    pub tool_calls: usize,
    pub coverage: CoverageCounts,
    pub recent_activity: Vec<String>,
    pub findings: Vec<FindingRecord>,
    pub usage: TokenUsage,
    pub stop_reason: String,
    pub error: Option<String>,
    pub done: bool,
}

pub type LiveHandle = Arc<Mutex<LiveState>>;

pub struct RunConfig {
    pub repo_root: PathBuf,
    pub goal: String,
    pub model_id: String,
    pub provider_name: String,
    pub model: Arc<dyn Model>,
    /// Optional stronger model for threat modeling & planning; defaults to `model`.
    pub planner_model: Option<Arc<dyn Model>>,
    pub threat_model: ThreatModelMode,
    pub enable_sweep: bool,
    pub enable_variant_analysis: bool,
    pub max_parallel_workers: usize,
    pub limit_turns: u64,
    /// Optional hierarchical token/cost budget with 5% wrap-up reserve.
    pub budget: RunBudget,
    /// Optional admitted loopback `--url` target for Phase-1 executed-proof verification.
    pub live_url: Option<ScopedTarget>,
    /// Optional Phase-2 offline Digital Twin verification configuration.
    pub twin: Option<TwinVerifyConfig>,
    pub live: Option<LiveHandle>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RunSummary {
    pub run_id: i64,
    pub indexed_files: usize,
    pub coverage: CoverageCounts,
    pub usage: TokenUsage,
    pub stop_reason: String,
    pub findings: Vec<FindingRecord>,
}

#[derive(Debug, Clone)]
pub(crate) struct IntentTask {
    pub node_id: i64,
    pub summary: String,
    pub scope_paths: String,
    pub rationale: String,
}

/// Runs the domain-agnostic Planner + Parallel Workers security review loop
/// on Strands, persisting all intents, facts, findings, anchors, and activity.
pub async fn run_review(store: &Store, cfg: RunConfig) -> Result<RunSummary, String> {
    update_live(&cfg.live, |s| s.status = "indexing repository".to_owned());
    let indexed = index_repo(store, &cfg.repo_root)?;
    let (run_id, goal_node_id) = init_run_graph(
        store,
        indexed.target_id,
        indexed.repo_asset_id,
        &cfg.goal,
        &cfg.model_id,
        &cfg.provider_name,
        cfg.limit_turns,
    )?;

    let initial_cov = coverage_counts(store, indexed.target_id, run_id)?;
    update_live(&cfg.live, |s| {
        s.status = "planning round 1".to_owned();
        s.coverage = initial_cov;
    });

    static NONCE_SEQ: AtomicU64 = AtomicU64::new(1);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let seq = NONCE_SEQ.fetch_add(1, Ordering::Relaxed);
    let nonce = hex_sha256(
        format!("sekiwake-run-{run_id}-{}-{nanos}-{seq}", std::process::id()).as_bytes(),
    )[..16]
        .to_owned();
    let (base_rounds, planner_turns, worker_turns) = derive_schedule(cfg.limit_turns);
    // When --sweep is enabled, keep Round 1 planning and spend remaining budget on
    // the single-shot extract sweep + missing-guard matrix + fresh verifier.
    let max_rounds = if cfg.enable_sweep {
        base_rounds.min(2)
    } else {
        base_rounds
    };
    let planner_model = cfg
        .planner_model
        .clone()
        .unwrap_or_else(|| cfg.model.clone());
    let max_workers = cfg.max_parallel_workers.clamp(1, 8);

    let mut total_usage = TokenUsage::default();
    let mut budget_tracker = BudgetTracker::new(&cfg.model_id, cfg.budget);
    let mut stop_reason = "completed".to_owned();
    let files = Arc::new(indexed.files);
    let submodules = Arc::new(indexed.submodules);
    let symbols = Arc::new(SymbolIndex::build_with_submodules(
        &cfg.repo_root,
        &files,
        &submodules,
    ));

    if cfg.threat_model != ThreatModelMode::None {
        update_live(&cfg.live, |s| {
            s.status = format!("building {} threat model", cfg.threat_model.as_str());
        });
        match run_threat_model(
            store,
            &cfg.repo_root,
            planner_model.clone(),
            &files,
            &symbols,
            &submodules,
            &nonce,
            &cfg.live,
            run_id,
            indexed.target_id,
            goal_node_id,
            &cfg.goal,
            cfg.threat_model,
        )
        .await
        {
            Ok(tm_usage) => {
                total_usage.add(tm_usage);
                budget_tracker.record(tm_usage);
                update_live(&cfg.live, |s| s.usage = total_usage);
            }
            Err(err) => {
                eprintln!("warning: threat-model pass failed (continuing): {err}");
            }
        }
    }

    for round in 1..=max_rounds {
        if let Err(reason) = budget_tracker.can_dispatch_work() {
            let _ = crate::investigation::repo::log_activity(
                store,
                run_id,
                goal_node_id,
                "core",
                "budget_stop",
                "budget",
                "",
                false,
                &reason,
            );
            stop_reason = "budget_exhausted".to_owned();
            break;
        }
        update_live(&cfg.live, |s| {
            s.status = format!("planning round {round}/{max_rounds}");
        });

        let outcome = match run_planner_round(
            store,
            &cfg.repo_root,
            planner_model.clone(),
            &files,
            &symbols,
            &submodules,
            &nonce,
            &cfg.live,
            run_id,
            indexed.target_id,
            goal_node_id,
            &cfg.goal,
            round,
            max_rounds,
            planner_turns,
        )
        .await
        {
            Ok(out) => out,
            Err(msg) => {
                if round > 1 {
                    eprintln!(
                        "warning: round {round} planner failed (keeping earlier findings): {msg}"
                    );
                    stop_reason = "planner_error_partial".to_owned();
                    break;
                }
                finish_run(store, run_id, goal_node_id, "failed", &msg, total_usage)?;
                update_live(&cfg.live, |s| {
                    s.status = "failed".to_owned();
                    s.error = Some(msg.clone());
                    s.done = true;
                });
                return Err(msg);
            }
        };

        total_usage.add(outcome.usage);
        budget_tracker.record(outcome.usage);
        update_live(&cfg.live, |s| {
            s.usage = total_usage;
        });

        if outcome.intents.is_empty() {
            stop_reason = if outcome.finished {
                "planner_finished".to_owned()
            } else {
                "no_new_intents".to_owned()
            };
            break;
        }

        if let Err(reason) = budget_tracker.can_dispatch_work() {
            let _ = crate::investigation::repo::log_activity(
                store,
                run_id,
                goal_node_id,
                "core",
                "budget_stop",
                "budget",
                "",
                false,
                &reason,
            );
            stop_reason = "budget_exhausted".to_owned();
            break;
        }

        let eff_worker_turns = budget_tracker.effective_worker_turns(worker_turns);
        update_live(&cfg.live, |s| {
            s.status = format!(
                "round {round}/{max_rounds}: running {} workers",
                outcome.intents.len()
            );
        });

        let sem = Arc::new(Semaphore::new(max_workers));
        let mut handles = Vec::with_capacity(outcome.intents.len());
        for (idx, intent) in outcome.intents.into_iter().enumerate() {
            let permit_sem = sem.clone();
            let w_store = store.clone();
            let w_repo = cfg.repo_root.clone();
            let w_model = cfg.model.clone();
            let w_files = files.clone();
            let w_symbols = symbols.clone();
            let w_nonce = nonce.clone();
            let w_live = cfg.live.clone();
            let w_name = format!("worker-r{round}-{}", idx + 1);
            let target_id = indexed.target_id;
            handles.push(tokio::spawn(async move {
                let _permit = permit_sem.acquire_owned().await;
                run_worker(
                    &w_store,
                    &w_repo,
                    w_model,
                    &w_files,
                    w_symbols,
                    &w_nonce,
                    &w_live,
                    run_id,
                    target_id,
                    intent,
                    &w_name,
                    eff_worker_turns,
                )
                .await
            }));
        }

        for h in handles {
            match h.await {
                Ok(Ok(u)) => {
                    total_usage.add(u);
                    budget_tracker.record(u);
                }
                Ok(Err(err)) => {
                    eprintln!("warning: worker error: {err}");
                }
                Err(err) => {
                    eprintln!("warning: worker task panicked: {err}");
                }
            }
        }
        update_live(&cfg.live, |s| {
            s.usage = total_usage;
        });

        if outcome.finished {
            stop_reason = "planner_finished".to_owned();
            break;
        }
    }

    if cfg.enable_sweep && budget_tracker.can_dispatch_work().is_ok() {
        match run_extract_sweep(
            store,
            &cfg.repo_root,
            cfg.model.clone(),
            &symbols,
            &submodules,
            &nonce,
            &cfg.live,
            run_id,
            indexed.target_id,
            goal_node_id,
            max_workers,
        )
        .await
        {
            Ok(sw) => {
                total_usage.add(sw.usage);
                budget_tracker.record(sw.usage);
                update_live(&cfg.live, |s| {
                    s.usage = total_usage;
                    s.status = format!(
                        "sweep finished {} files ({} candidates)",
                        sw.files_swept,
                        sw.candidates.len()
                    );
                });
                // Always verify extracted candidates within the 5% wrap-up reserve so
                // sweep spend is never stranded unverified.
                if !sw.candidates.is_empty() {
                    match verify_candidates(
                        store,
                        &cfg.repo_root,
                        cfg.model.clone(),
                        &files,
                        symbols.clone(),
                        &nonce,
                        &cfg.live,
                        run_id,
                        indexed.target_id,
                        goal_node_id,
                        sw.candidates,
                        max_workers,
                        "sweep",
                    )
                    .await
                    {
                        Ok(vu) => {
                            total_usage.add(vu);
                            budget_tracker.record(vu);
                            update_live(&cfg.live, |s| s.usage = total_usage);
                        }
                        Err(err) => eprintln!("warning: sweep verifier failed: {err}"),
                    }
                }
            }
            Err(err) => eprintln!("warning: extract sweep failed: {err}"),
        }
    }

    if cfg.enable_variant_analysis && budget_tracker.can_dispatch_work().is_ok() {
        match run_variant_analysis(
            store,
            &cfg.repo_root,
            cfg.model.clone(),
            &files,
            symbols.clone(),
            &nonce,
            &cfg.live,
            run_id,
            indexed.target_id,
            goal_node_id,
            max_workers,
        )
        .await
        {
            Ok(vu) => {
                total_usage.add(vu);
                budget_tracker.record(vu);
                update_live(&cfg.live, |s| s.usage = total_usage);
            }
            Err(err) => eprintln!("warning: variant analysis failed: {err}"),
        }
    }

    if let Some(target_url) = &cfg.live_url
        && budget_tracker.can_dispatch_work().is_ok()
    {
        let current_findings = list_findings(store, run_id)?;
        let _ = store.with_conn(|conn| {
            let _ = conn.execute(
                "UPDATE targets SET live_url = ?1 WHERE id = ?2",
                rusqlite::params![target_url.origin(), indexed.target_id],
            );
            Ok(())
        });
        match run_live_url_verification(
            store,
            &cfg.repo_root,
            cfg.model.clone(),
            &files,
            symbols.clone(),
            &nonce,
            &cfg.live,
            run_id,
            goal_node_id,
            target_url,
            &current_findings,
            &mut budget_tracker,
        )
        .await
        {
            Ok(lv) => {
                total_usage.add(lv.usage);
                update_live(&cfg.live, |s| s.usage = total_usage);
            }
            Err(err) => eprintln!("warning: live URL verification failed: {err}"),
        }
    }

    if let Some(twin_cfg) = &cfg.twin
        && budget_tracker.can_dispatch_work().is_ok()
    {
        let current_findings = list_findings(store, run_id)?;
        match run_digital_twin_verification(
            store,
            &cfg.repo_root,
            cfg.model.clone(),
            &files,
            symbols.clone(),
            &nonce,
            &cfg.live,
            run_id,
            goal_node_id,
            twin_cfg,
            cfg.live_url.is_none(),
            &current_findings,
            &mut budget_tracker,
        )
        .await
        {
            Ok(tv) => {
                total_usage.add(tv.usage);
                update_live(&cfg.live, |s| s.usage = total_usage);
            }
            Err(err) => eprintln!("warning: digital twin verification failed: {err}"),
        }
    }

    finish_run(
        store,
        run_id,
        goal_node_id,
        "completed",
        &stop_reason,
        total_usage,
    )?;
    let findings = list_findings(store, run_id)?;
    let coverage = coverage_counts(store, indexed.target_id, run_id)?;
    update_live(&cfg.live, |s| {
        s.status = "completed".to_owned();
        s.coverage = coverage.clone();
        s.findings = findings.clone();
        s.usage = total_usage;
        s.stop_reason = stop_reason.clone();
        s.done = true;
    });

    Ok(RunSummary {
        run_id,
        indexed_files: files.len(),
        coverage,
        usage: total_usage,
        stop_reason,
        findings,
    })
}

pub(crate) fn update_live(live: &Option<LiveHandle>, f: impl FnOnce(&mut LiveState)) {
    if let Some(handle) = live
        && let Ok(mut guard) = handle.lock()
    {
        f(&mut guard);
    }
}

fn derive_schedule(limit_turns: u64) -> (usize, u64, u64) {
    let limit = limit_turns.max(8);
    if limit <= 20 {
        (1, 5, (limit / 2).max(6))
    } else if limit <= 45 {
        (2, 6, 10)
    } else if limit <= 80 {
        (3, 6, 10)
    } else if limit <= 110 {
        (5, 6, 10)
    } else {
        (7, 6, 10)
    }
}

pub fn default_goal(repo_root: &Path) -> String {
    let name = repo_root
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "target repository".to_owned());
    format!(
        "Perform a security review of {name} across its real trust boundaries and report concrete source-to-sink vulnerabilities with exact file and line proof."
    )
}

/// Runs Phase-1 loopback `--url` executed-proof verification over an existing
/// run's findings without re-running static analysis.
pub async fn verify_existing_run_live(
    store: &Store,
    run_id: i64,
    repo_root: &Path,
    model_id: &str,
    model: Arc<dyn Model>,
    target: &ScopedTarget,
    budget: RunBudget,
) -> Result<LiveVerifySummary, String> {
    let indexed = index_repo(store, repo_root)?;
    let goal_node_id: i64 = store.with_conn(|conn| {
        let _ = conn.execute(
            "UPDATE targets SET live_url = ?1 WHERE id = ?2",
            rusqlite::params![target.origin(), indexed.target_id],
        );
        conn.query_row(
            "SELECT id FROM exploration_nodes WHERE run_id = ?1 AND kind = 'goal' LIMIT 1",
            [run_id],
            |r| r.get(0),
        )
        .map_err(|_| format!("run #{run_id} goal node not found"))
    })?;
    let files = Arc::new(indexed.files);
    let submodules = Arc::new(indexed.submodules);
    let symbols = Arc::new(SymbolIndex::build_with_submodules(
        repo_root,
        &files,
        &submodules,
    ));
    let findings = list_findings(store, run_id)?;
    let nonce = hex_sha256(format!("sekiwake-live-{run_id}-{}", std::process::id()).as_bytes())
        [..16]
        .to_owned();
    let mut tracker = BudgetTracker::new(model_id, budget);
    run_live_url_verification(
        store,
        repo_root,
        model,
        &files,
        symbols,
        &nonce,
        &None,
        run_id,
        goal_node_id,
        target,
        &findings,
        &mut tracker,
    )
    .await
}
