mod budget;
mod followup;
mod live_verifier;
mod planner;
pub mod playbooks;
pub mod prompts;
mod proof_router;
mod ranking;
mod repo;
mod sweep;
mod threat_model;
mod tools_common;
mod twin_verifier;
mod variant;
mod verifier;
mod worker;

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt::Write as _;
use std::fs::TryLockError;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;
use strands::models::Model;
use tokio::sync::Semaphore;

use crate::finding::{FindingRecord, list_findings};
use crate::governance::{CredentialVault, ScopedTarget};
use crate::investigation::live_verifier::run_live_url_verification;
use crate::investigation::planner::{PlannerOutcome, run_planner_round, worker_progress};
use crate::investigation::repo::{
    KEPT_HINT, RETRY_HINT, RunHeartbeat, RunOutcome, SavedRun, close_open_run, find_saved_run,
    finish_run, init_run_graph, log_activity, log_skipped, log_step_error, reopen_run, settle_run,
    skipped_work, untried_findings,
};
use crate::investigation::sweep::run_extract_sweep;
use crate::investigation::threat_model::run_threat_model;
use crate::investigation::twin_verifier::run_digital_twin_verification;
use crate::investigation::variant::run_variant_analysis;
use crate::investigation::verifier::verify_candidates;
use crate::investigation::worker::run_worker;
use crate::platform::{RunLock, Store, hex_sha256};
use crate::runtime::CustomPrice;
use crate::surface::{
    CoverageCounts, SymbolIndex, coverage_counts, index_repo, save_module_features,
};

pub use budget::{
    BudgetTracker, DEFAULT_LIMIT_TURNS, RunBudget, SpendSummary, estimate_usage_cost_usd,
};
pub(crate) use followup::rounded_cost_usd;
pub use followup::{
    ActivityRow, ReplayOutcome, RunRow, finding_status, list_runs, load_run, recent_activity,
    replay_finding, retest_with_model, start_file_audit,
};
pub use live_verifier::LiveVerifySummary;
use playbooks::REPO_RULES_PATH;
pub use playbooks::{MAX_REPO_RULES_BYTES, PLAYBOOK_INDEX, get_playbook, load_repo_rules};
pub use proof_router::{ProofLane, classify_finding_lane};
pub use repo::find_semantic_duplicate_intent;
pub use threat_model::ThreatModelMode;
pub use twin_verifier::{
    DEFAULT_TWIN_C_IMAGE, DEFAULT_TWIN_FOUNDRY_IMAGE, DEFAULT_TWIN_NODE_IMAGE, LOCAL_TWIN_C_IMAGE,
    LOCAL_TWIN_FOUNDRY_IMAGE, TwinReplayOutcome, TwinVerifyConfig, TwinVerifySummary,
    assert_fixed_twins, collect_c_project_files, commit_twin_proof, compute_local_closure,
    judge_c_sanitizer_twin, judge_foundry_twin, replay_run_twins, replay_saved_twin_proof,
    resolve_twin_image, run_offline_node_module_twin, verify_existing_run_twin,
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
    pub fn total(&self) -> u64 {
        self.input_tokens
            .saturating_add(self.output_tokens)
            .saturating_add(self.cache_read_tokens)
            .saturating_add(self.cache_write_tokens)
    }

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

#[derive(Debug, Clone, Serialize)]
pub struct ActiveWorker {
    pub name: String,
    pub intent_id: i64,
    pub summary: String,
    pub state: String,
}

#[derive(Debug, Clone, Default)]
pub struct LiveState {
    /// Set once the run is recorded.
    pub run_id: Option<i64>,
    pub status: String,
    pub tool_calls: usize,
    pub coverage: CoverageCounts,
    pub recent_activity: Vec<String>,
    pub findings: Vec<FindingRecord>,
    pub usage: TokenUsage,
    pub spend: Option<SpendSummary>,
    pub stop_reason: String,
    pub error: Option<String>,
    /// What an incomplete run lost, in plain words.
    pub warning: Option<String>,
    pub done: bool,
    pub active_workers: Vec<ActiveWorker>,
    pub paused: bool,
    pub cancel_run: bool,
    pub cancelled_workers: Vec<String>,
    pub steering_notes: Vec<String>,
    pub pending_steering: Vec<String>,
}

pub type LiveHandle = Arc<Mutex<LiveState>>;

pub fn pause_live(live: &LiveHandle) {
    if let Ok(mut s) = live.lock() {
        s.paused = true;
    }
}

pub fn resume_live(live: &LiveHandle) {
    if let Ok(mut s) = live.lock() {
        s.paused = false;
    }
}

pub fn push_live_steering(live: &LiveHandle, note: &str) {
    let n = note.trim();
    if !n.is_empty()
        && let Ok(mut s) = live.lock()
    {
        s.steering_notes.push(n.to_owned());
        s.pending_steering.push(n.to_owned());
    }
}

pub fn cancel_live_worker(live: &LiveHandle, worker: &str) {
    let name = worker.trim();
    if !name.is_empty()
        && let Ok(mut s) = live.lock()
    {
        if !s.cancelled_workers.iter().any(|w| w == name) {
            s.cancelled_workers.push(name.to_owned());
        }
        for w in s.active_workers.iter_mut().filter(|w| w.name == name) {
            w.state = "cancelling".to_owned();
        }
    }
}

pub fn cancel_live_run(live: &LiveHandle) {
    if let Ok(mut s) = live.lock() {
        (s.cancel_run, s.paused) = (true, false);
    }
}

pub fn take_pending_steering(live: &Option<LiveHandle>) -> Vec<String> {
    let Some(h) = live else { return Vec::new() };
    h.lock().map_or_else(
        |_| Vec::new(),
        |mut s| std::mem::take(&mut s.pending_steering),
    )
}

pub fn is_worker_cancelled(live: &Option<LiveHandle>, worker: &str) -> bool {
    let Some(h) = live else { return false };
    h.lock()
        .is_ok_and(|s| s.cancel_run || s.cancelled_workers.iter().any(|w| w == worker))
}

pub async fn wait_if_paused(live: &Option<LiveHandle>, worker: Option<&str>) -> bool {
    let Some(h) = live else { return true };
    while let Some((paused, cancelled)) = h.lock().ok().map(|s| {
        let c = s.cancel_run || worker.is_some_and(|w| s.cancelled_workers.iter().any(|x| x == w));
        (s.paused, c)
    }) {
        if cancelled || !paused {
            return !cancelled;
        }
        tokio::time::sleep(std::time::Duration::from_millis(80)).await;
    }
    false
}

struct WorkerGuard(Option<LiveHandle>, String);
impl Drop for WorkerGuard {
    fn drop(&mut self) {
        update_live(&self.0, |s| s.active_workers.retain(|w| w.name != self.1));
    }
}

fn enter_worker(live: &Option<LiveHandle>, name: &str, intent: &IntentTask) -> WorkerGuard {
    update_live(live, |s| {
        s.active_workers.retain(|w| w.name != name);
        s.active_workers.push(ActiveWorker {
            name: name.to_owned(),
            intent_id: intent.node_id,
            summary: intent.summary.chars().take(80).collect(),
            state: ["running", "paused"][usize::from(s.paused)].to_owned(),
        });
    });
    WorkerGuard(live.clone(), name.to_owned())
}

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
    /// Optional token and cost caps. `limit_turns` always sets the turn cap.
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
    /// `completed` or `partial`. A failed run is returned as an error.
    pub status: String,
    pub spend: SpendSummary,
    pub stop_reason: String,
    /// What an incomplete run lost, in plain words. Show it to the user once.
    pub warning: Option<String>,
    pub findings: Vec<FindingRecord>,
    /// One line per kind of work a cap or the diff scope left out.
    pub skipped: Vec<String>,
}

#[derive(Debug, Clone)]
pub(crate) struct IntentTask {
    pub node_id: i64,
    pub summary: String,
    pub scope_paths: String,
    pub rationale: String,
}

/// Extra review options that extend `RunConfig` without breaking existing callers.
#[derive(Debug, Clone, Default)]
pub struct ReviewOptions {
    /// Go on with a run that did not finish: the one with this number, or the newest one of the
    /// repository with the same options.
    pub continue_run: Option<Option<i64>>,
    pub diff_scope: Option<Vec<String>>,
    /// How the diff was named, such as `--diff main`. A run goes on only with the same one.
    pub diff_name: Option<String>,
    pub initial_vault: Option<CredentialVault>,
    pub custom_prices: BTreeMap<String, CustomPrice>,
}

/// Runs the domain-agnostic Planner + Parallel Workers security review loop
/// on Strands, persisting all intents, facts, findings, anchors, and activity.
pub async fn run_review(store: &Store, cfg: RunConfig) -> Result<RunSummary, String> {
    run_review_with_options(store, cfg, ReviewOptions::default()).await
}

/// Runs the security review loop with an optional PR-diff / commit-range file scope.
/// With a scope, full-repository indexing and `SymbolIndex` remain intact (so
/// `find_definition` and `find_callers` resolve across unchanged files), the changed files
/// lead the planner context, and the sweep and variant passes cover only the changed files
/// and their direct callers and callees. An empty scope means nothing changed, so nothing runs.
pub async fn run_review_with_diff(
    store: &Store,
    cfg: RunConfig,
    diff_scope: Option<Vec<String>>,
) -> Result<RunSummary, String> {
    run_review_with_options(
        store,
        cfg,
        ReviewOptions {
            diff_scope,
            ..ReviewOptions::default()
        },
    )
    .await
}

/// Runs the security review loop with diff scope, optional preloaded credentials,
/// and optional operator-configured custom model prices.
pub async fn run_review_with_options(
    store: &Store,
    cfg: RunConfig,
    opts: ReviewOptions,
) -> Result<RunSummary, String> {
    let live = cfg.live.clone();
    let mut started = None;
    let res = review(store, cfg, opts, &mut started).await;
    if let Err(msg) = &res {
        if let Some((run_id, _)) = &started {
            let _ = close_open_run(store, *run_id, "failed", msg, TokenUsage::default());
        }
        update_live(&live, |s| {
            s.status = "failed".to_owned();
            s.error = Some(msg.clone());
            s.done = true;
        });
    }
    res
}

/// Records the run behind `live` as stopped by the user, or as failed when it
/// crashed. Returns its id, or `None` when no run had started. A run that already
/// ended keeps its status.
pub fn stop_run(
    store: &Store,
    live: &LiveHandle,
    crash: Option<&str>,
) -> Result<Option<i64>, String> {
    let (run_id, usage) = live
        .lock()
        .map(|s| (s.run_id, s.usage))
        .map_err(|_| "live state lock poisoned".to_owned())?;
    if let Some(id) = run_id {
        let (status, reason) = match crash {
            Some(msg) => ("failed", msg),
            None => ("stopped", "stopped by the user"),
        };
        close_open_run(store, id, status, reason, usage)?;
    }
    Ok(run_id)
}

/// The options that shape a run, as typed. A run goes on only with the same ones, because its
/// two parts would not add up to one review otherwise.
fn method(cfg: &RunConfig, opts: &ReviewOptions) -> String {
    let mut line = format!("--model {} ({})", cfg.model_id, cfg.provider_name);
    if let Some(id) = cfg.planner_model.as_ref().map(|m| m.model_id()) {
        let _ = write!(line, " --planner-model {}", id.unwrap_or_default());
    }
    let _ = write!(line, " --threat-model {}", cfg.threat_model.as_str());
    let diff = opts.diff_name.as_deref().unwrap_or("with a diff");
    for (left_out, flag) in [
        (!cfg.enable_sweep, " --no-sweep"),
        (!cfg.enable_variant_analysis, " --no-variant-analysis"),
        (opts.diff_scope.is_some(), &format!(" {diff}")),
    ] {
        if left_out {
            line.push_str(flag);
        }
    }
    line
}

/// The number of the run that `opts.continue_run` goes on with, or why there is none. Changes
/// and spends nothing.
pub fn run_to_continue(
    store: &Store,
    cfg: &RunConfig,
    opts: &ReviewOptions,
) -> Result<i64, String> {
    claim_saved_run(store, cfg, opts).map(|(run, _)| run.id)
}

const START_NEW: &str = "leave out --continue to start a new run";

fn claim_saved_run(
    store: &Store,
    cfg: &RunConfig,
    opts: &ReviewOptions,
) -> Result<(SavedRun, RunLock), String> {
    let folder = cfg.repo_root.canonicalize();
    let folder = folder.map_err(|e| format!("cannot open {}: {e}", cfg.repo_root.display()))?;
    let folder = folder.to_string_lossy();
    let method = method(cfg, opts);
    let named = opts.continue_run.flatten();
    let typed_goal = (cfg.goal != default_goal(&cfg.repo_root)).then_some(cfg.goal.as_str());
    let Some(run) = find_saved_run(store, named, &folder, &method, typed_goal)? else {
        return Err(match named {
            Some(id) => format!("run #{id} not found. `sekiwake runs` lists the saved runs"),
            None => format!("there is no saved run of {folder}, so {START_NEW}"),
        });
    };
    let id = run.id;
    if run.repo_path != folder {
        let theirs = &run.repo_path;
        return Err(format!(
            "run #{id} reviewed {theirs}, not {folder}. Name that folder to continue it"
        ));
    }
    // A previous owner can finish after selection. Read status under the lock,
    // keeping completion and older-run diagnostics even if locking failed.
    let lock = store.lock_run(id);
    store.with_conn(|conn| repo::ensure_unfinished(conn, id))?;
    let Some(before) = &run.method else {
        return Err(format!(
            "run #{id} is from an older sekiwake that did not save what is needed to go on, so {START_NEW}"
        ));
    };
    let lock = lock.map_err(|e| match e {
        TryLockError::WouldBlock => format!(
            "run #{id} is still going in another process, maybe a paused one. Wait for it or stop it first"
        ),
        TryLockError::Error(e) => {
            format!("cannot tell whether run #{id} is still going ({e}), so {START_NEW}")
        }
    })?;
    if *before != method {
        return Err(format!(
            "run #{id} was started with `{before}`, and this command means `{method}`. Use the same options, name another run with --continue=RUN, or {START_NEW}"
        ));
    }
    // The default goal names the folder as it was typed.
    if typed_goal.is_some_and(|goal| goal != run.goal) {
        let goal = &run.goal;
        return Err(format!(
            "run #{id} has another goal: \"{goal}\". Leave out --goal to continue it, or {START_NEW}"
        ));
    }
    let diff = opts.diff_scope.as_deref().map(normalize_diff_scope);
    if diff.is_some_and(|files| files.is_empty()) {
        return Err(format!(
            "the diff names no files now, so run #{id} cannot go on with it. Name one with files, or {START_NEW}"
        ));
    }
    Ok((run, lock))
}

async fn review(
    store: &Store,
    mut cfg: RunConfig,
    opts: ReviewOptions,
    started: &mut Option<(i64, Option<RunLock>)>,
) -> Result<RunSummary, String> {
    let method = method(&cfg, &opts);
    let saved = match opts.continue_run {
        Some(_) => Some(claim_saved_run(store, &cfg, &opts)?),
        None => None,
    };
    let diff_scope = opts.diff_scope;
    let planner_id = match &cfg.planner_model {
        Some(planner) => planner.model_id().unwrap_or_else(|| "unknown".to_owned()),
        None => cfg.model_id.clone(),
    };
    let run_budget = RunBudget {
        max_turns: Some(cfg.limit_turns),
        ..cfg.budget
    };
    run_budget.validate_with_prices(&[&cfg.model_id, &planner_id], &opts.custom_prices)?;
    let budget = BudgetTracker::new(&cfg.model_id, run_budget)
        .with_custom_prices(opts.custom_prices)
        .with_live(cfg.live.clone());
    let worker_model = budget.meter(cfg.model.clone(), &cfg.model_id);
    let planner_model = budget.meter(
        cfg.planner_model.as_ref().unwrap_or(&cfg.model).clone(),
        &planner_id,
    );
    update_live(&cfg.live, |s| s.status = "indexing repository".to_owned());
    let indexed = index_repo(store, &cfg.repo_root)?;
    let normalized_diff_scope = normalize_diff_scope(diff_scope.as_deref().unwrap_or_default());
    let repo_rules = load_repo_rules(&cfg.repo_root);
    let begin = serde_json::json!({ "method": method, "files": indexed.hashes }).to_string();
    let mut start = match saved {
        Some((run, lock)) => {
            cfg.goal = run.goal;
            let limit = cfg.limit_turns;
            reopen_run(store, run.id, lock, &indexed.hashes, limit, &begin)?
        }
        None => init_run_graph(
            store,
            indexed.target_id,
            indexed.repo_asset_id,
            &cfg.goal,
            &cfg.model_id,
            &cfg.provider_name,
            cfg.limit_turns,
            &begin,
        )?,
    };
    let (run_id, goal_node_id) = (start.run_id, start.goal_node_id);
    // Keep the lock through heartbeat shutdown and the caller's final error update.
    *started = Some((run_id, start.lock.take()));
    let _heartbeat = RunHeartbeat::start(store, run_id, goal_node_id);
    budget.carry_on(start.usage, start.cost_usd);
    budget.save_to(store, run_id);
    update_live(&cfg.live, |s| s.run_id = Some(run_id));
    if start.changed_files > 0 {
        let notice = format!(
            "{} file(s) changed since run #{run_id} last started, so they count as unread again. Findings already recorded in them stay as they are",
            start.changed_files
        );
        tell_user(&cfg.live, &notice);
    }

    for what in &indexed.skipped {
        log_skipped(store, run_id, goal_node_id, what);
    }
    // The rules come from the repository under review, so their use is never silent.
    if repo_rules.is_some() {
        let notice = format!(
            "{REPO_RULES_PATH} from the target repository is in use as planning hints; read it if you did not write it"
        );
        tell_user(&cfg.live, &notice);
        crate::investigation::repo::log_activity(
            store,
            run_id,
            goal_node_id,
            "core",
            "repo_rules",
            "",
            "",
            false,
            &notice,
        )?;
    }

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
    let (max_rounds, planner_turns, worker_turns) =
        derive_schedule(cfg.limit_turns, cfg.enable_sweep);
    let max_workers = cfg.max_parallel_workers.clamp(1, 8);

    let mut stop_reason = "completed".to_owned();
    let mut max_rounds = max_rounds;
    if diff_scope.is_some() && normalized_diff_scope.is_empty() {
        let what = "everything: the diff adds or modifies no files";
        log_skipped(store, run_id, goal_node_id, what);
        stop_reason = "no_changed_files".to_owned();
        max_rounds = 0;
        cfg.threat_model = ThreatModelMode::None;
        cfg.enable_sweep = false;
        cfg.enable_variant_analysis = false;
        cfg.live_url = None;
        cfg.twin = None;
    }
    let files = Arc::new(prioritize_diff_files(indexed.files, &normalized_diff_scope));
    let submodules = Arc::new(indexed.submodules);
    let symbols = Arc::new(SymbolIndex::build_with_submodules(
        &cfg.repo_root,
        &files,
        &submodules,
    ));
    let _ = save_module_features(store, indexed.target_id, &symbols, &files);

    let scope = diff_scope.map(|_| symbols.diff_scope(&normalized_diff_scope));
    if let Some(s) = &scope
        && (cfg.enable_sweep || cfg.enable_variant_analysis)
    {
        let what = format!(
            "files outside the diff, except {} direct caller or callee file(s) of {} changed file(s)",
            s.neighbors.len(),
            s.changed.len()
        );
        log_skipped(store, run_id, goal_node_id, &what);
    }

    if cfg.threat_model != ThreatModelMode::None
        && !start.has_threat_model
        && wait_if_paused(&cfg.live, None).await
    {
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
            Ok(_) => {}
            Err(err) => log_step_error(store, run_id, goal_node_id, "threat model", &err),
        }
    }

    let round_log = Some((store, run_id, goal_node_id));
    // A run that goes on first repeats the checks that did not finish, as part of their round.
    let first_round = start.rounds + usize::from(start.unfinished.is_empty());
    if start.planning_done {
        max_rounds = start.rounds;
    }
    let max_rounds = max_rounds.max(start.rounds);
    for round in first_round..=max_rounds {
        if !step_ok(true, &budget, &cfg.live, &mut stop_reason, round_log).await {
            break;
        }
        update_live(&cfg.live, |s| {
            s.status = format!("planning round {round}/{max_rounds}");
        });
        let repeated = std::mem::take(&mut start.unfinished);
        let is_repeat = !repeated.is_empty();
        let steering_notes = match is_repeat {
            true => Vec::new(),
            false => take_pending_steering(&cfg.live),
        };
        let plan = run_planner_round(
            store,
            &cfg.repo_root,
            planner_model.clone(),
            &files,
            &symbols,
            &submodules,
            &normalized_diff_scope,
            repo_rules.as_deref(),
            &steering_notes,
            &nonce,
            &cfg.live,
            run_id,
            indexed.target_id,
            goal_node_id,
            &cfg.goal,
            round,
            max_rounds,
            planner_turns,
        );
        let repeat = PlannerOutcome {
            intents: repeated,
            finished: start.planning_done,
        };
        let outcome = match if is_repeat { Ok(repeat) } else { plan.await } {
            Ok(out) => out,
            Err(msg) => {
                if round > 1 {
                    log_step_error(store, run_id, goal_node_id, "planning", &msg);
                    stop_reason = "planner_error_partial".to_owned();
                    break;
                }
                let msg = format!("{msg}. {RETRY_HINT}");
                finish_run(store, run_id, goal_node_id, "failed", &msg, budget.usage())?;
                return Err(msg);
            }
        };

        if outcome.intents.is_empty() {
            let ended = if outcome.finished {
                "planner_finished"
            } else {
                "no_new_intents"
            };
            stop_reason = if wait_if_paused(&cfg.live, None).await {
                ended
            } else {
                "stopped_by_user"
            }
            .to_owned();
            break;
        }
        if !step_ok(true, &budget, &cfg.live, &mut stop_reason, round_log).await {
            break;
        }

        let eff_worker_turns = budget.effective_worker_turns(worker_turns);
        let progress_before = worker_progress(store, indexed.target_id, run_id).ok();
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
            let w_model = worker_model.clone();
            let w_files = files.clone();
            let w_symbols = symbols.clone();
            let w_nonce = nonce.clone();
            let w_live = cfg.live.clone();
            let w_name = format!("worker-r{round}-{}", idx + 1);
            let target_id = indexed.target_id;
            handles.push(tokio::spawn(async move {
                let _permit = permit_sem.acquire_owned().await;
                if w_model.budget().can_dispatch_work().is_err() {
                    return Ok(TokenUsage::default());
                }
                let _guard = enter_worker(&w_live, &w_name, &intent);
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
            // A failed worker marks its own intent blocked, and `settle_run` counts it.
            let _ = h.await;
        }

        if !wait_if_paused(&cfg.live, None).await {
            stop_reason = "stopped_by_user".to_owned();
            break;
        }
        if outcome.finished {
            stop_reason = "planner_finished".to_owned();
            break;
        }
        // Another plan over unchanged results would only repeat this round.
        if round < max_rounds
            && !is_repeat
            && progress_before.is_some()
            && worker_progress(store, indexed.target_id, run_id).ok() == progress_before
        {
            tell_user(
                &cfg.live,
                &format!(
                    "round {round} read no new lines and settled no new question; skipping the remaining rounds"
                ),
            );
            stop_reason = "no_progress".to_owned();
            break;
        }
    }

    // An outage or a limit can look like a round without progress or new checks.
    let cut_off = match stop_reason.as_str() {
        "budget_exhausted" | "stopped_by_user" | "planner_error_partial" | "no_progress" => true,
        "no_new_intents" => budget.spend().stopped.is_some(),
        _ => false,
    };
    if !cut_off {
        let (worker, kind) = ("core", "planning_done");
        let _ = log_activity(
            store,
            run_id,
            goal_node_id,
            worker,
            kind,
            "",
            "",
            false,
            &stop_reason,
        );
    }

    if step_ok(cfg.enable_sweep, &budget, &cfg.live, &mut stop_reason, None).await {
        match run_extract_sweep(
            store,
            &cfg.repo_root,
            worker_model.clone(),
            &symbols,
            &submodules,
            &nonce,
            &cfg.live,
            run_id,
            indexed.target_id,
            goal_node_id,
            max_workers,
            scope.as_ref(),
        )
        .await
        {
            Ok(sw) => {
                update_live(&cfg.live, |s| {
                    s.status = format!(
                        "sweep finished {} files ({} candidates)",
                        sw.files_swept, sw.candidates
                    );
                });
            }
            Err(err) => log_step_error(store, run_id, goal_node_id, "sweep", &err),
        }
        if wait_if_paused(&cfg.live, None).await {
            verify_candidates(
                store,
                &cfg.repo_root,
                worker_model.clone(),
                &files,
                symbols.clone(),
                &nonce,
                &cfg.live,
                run_id,
                indexed.target_id,
                goal_node_id,
                max_workers,
                "sweep",
            )
            .await;
        }
    }

    if step_ok(
        cfg.enable_variant_analysis,
        &budget,
        &cfg.live,
        &mut stop_reason,
        None,
    )
    .await
    {
        match run_variant_analysis(
            store,
            &cfg.repo_root,
            worker_model.clone(),
            &files,
            symbols.clone(),
            &nonce,
            &cfg.live,
            run_id,
            indexed.target_id,
            goal_node_id,
            max_workers,
            scope.as_ref(),
        )
        .await
        {
            Ok(_) => {}
            Err(err) => log_step_error(store, run_id, goal_node_id, "variant analysis", &err),
        }
    }

    if let Some(target_url) = &cfg.live_url
        && step_ok(true, &budget, &cfg.live, &mut stop_reason, None).await
    {
        let current_findings = untried_findings(store, run_id, "live", &cfg.live)?;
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
            worker_model.clone(),
            &files,
            symbols.clone(),
            &nonce,
            &cfg.live,
            run_id,
            goal_node_id,
            target_url,
            &current_findings,
            opts.initial_vault.as_ref(),
        )
        .await
        {
            Ok(_) => {}
            Err(err) => log_step_error(store, run_id, goal_node_id, "live verification", &err),
        }
    }

    if let Some(twin_cfg) = &cfg.twin
        && step_ok(true, &budget, &cfg.live, &mut stop_reason, None).await
    {
        let current_findings = untried_findings(store, run_id, "twin", &cfg.live)?;
        match run_digital_twin_verification(
            store,
            &cfg.repo_root,
            worker_model.clone(),
            &files,
            symbols.clone(),
            &nonce,
            &cfg.live,
            run_id,
            goal_node_id,
            twin_cfg,
            cfg.live_url.is_none(),
            &current_findings,
        )
        .await
        {
            Ok(_) => {}
            Err(err) => log_step_error(store, run_id, goal_node_id, "twin verification", &err),
        }
    }

    if !wait_if_paused(&cfg.live, None).await {
        stop_reason = "stopped_by_user".to_owned();
    }
    let spend = budget.spend();
    let total_usage = budget.usage();
    if spend.stopped.is_some() && stop_reason != "stopped_by_user" {
        stop_reason = "budget_exhausted".to_owned();
    }
    let outcome = if stop_reason == "stopped_by_user" {
        finish_run(
            store,
            run_id,
            goal_node_id,
            "stopped",
            "stopped_by_user",
            total_usage,
        )?;
        let message = Some(format!(
            "run #{run_id} was stopped by the user. {KEPT_HINT}"
        ));
        RunOutcome {
            status: "stopped",
            message,
        }
    } else {
        settle_run(
            store,
            run_id,
            goal_node_id,
            &stop_reason,
            spend.stopped.as_deref(),
            total_usage,
        )?
    };
    if outcome.status == "failed" {
        return Err(outcome.message.unwrap_or(stop_reason));
    }
    let findings = list_findings(store, run_id)?;
    let coverage = coverage_counts(store, indexed.target_id, run_id)?;
    let mut skipped = skipped_work(store, run_id)?;
    if cfg.live_url.is_some() || cfg.twin.is_some() {
        let (url, twin) = (cfg.live_url.is_some(), cfg.twin.is_some());
        skipped.extend(proof_router::checks_not_made(&findings, url, twin));
    }
    update_live(&cfg.live, |s| {
        s.status = outcome.status.to_owned();
        s.warning = outcome.message.clone();
        s.coverage = coverage.clone();
        s.findings = findings.clone();
        s.usage = total_usage;
        s.stop_reason = stop_reason.clone();
        s.active_workers.clear();
        if !skipped.is_empty() {
            s.recent_activity
                .push(format!("[core] not reviewed: {}", skipped.join("; ")));
        }
        s.done = true;
    });

    Ok(RunSummary {
        run_id,
        indexed_files: files.len(),
        coverage,
        usage: total_usage,
        status: outcome.status.to_owned(),
        spend,
        stop_reason,
        warning: outcome.message,
        findings,
        skipped,
    })
}

pub(crate) fn update_live(live: &Option<LiveHandle>, f: impl FnOnce(&mut LiveState)) {
    if let Some(handle) = live
        && let Ok(mut guard) = handle.lock()
    {
        f(&mut guard);
    }
}

/// Tells the user about a change of plan. The live views own the terminal, so they show it
/// as their status.
pub(crate) fn tell_user(live: &Option<LiveHandle>, msg: &str) {
    if live.is_none() {
        eprintln!("warning: {msg}");
    }
    update_live(live, |s| {
        s.status = msg.to_owned();
        // The next step replaces the status, so the message also stays in the list.
        s.recent_activity.push(msg.to_owned());
    });
}

async fn step_ok(
    wanted: bool,
    budget: &BudgetTracker,
    live: &Option<LiveHandle>,
    stop: &mut String,
    log: Option<(&Store, i64, i64)>,
) -> bool {
    if !wanted || stop == "stopped_by_user" {
        return false;
    }
    if !wait_if_paused(live, None).await {
        *stop = "stopped_by_user".to_owned();
        return false;
    }
    let Err(r) = budget.can_dispatch_work() else {
        return true;
    };
    if let Some((s, rid, gid)) = log {
        let _ = log_activity(s, rid, gid, "core", "budget_stop", "budget", "", false, &r);
    }
    *stop = "budget_exhausted".to_owned();
    false
}

/// Picks (planning rounds, planner turns, worker turns). The turn cap itself is enforced on
/// every model call by `BudgetTracker`; this only shapes the work inside it. The sweep and
/// its verifiers replace the third round, and a round takes about 60 turns at most.
fn derive_schedule(limit_turns: u64, sweep: bool) -> (usize, u64, u64) {
    if limit_turns <= 20 {
        return (1, 5, (limit_turns / 2).max(6));
    }
    let base = if sweep || limit_turns <= 45 { 2 } else { 3 };
    let extra = limit_turns.saturating_sub(DEFAULT_LIMIT_TURNS) / 60;
    ((base + extra).min(7) as usize, 6, 10)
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

/// Runs Phase-1 live `--url` executed-proof verification over an existing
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
    verify_existing_run_live_with_options(
        store,
        run_id,
        repo_root,
        model_id,
        model,
        target,
        budget,
        None,
        &BTreeMap::new(),
    )
    .await
}

/// Runs live `--url` verification with optional preloaded credentials and custom model prices.
#[allow(clippy::too_many_arguments)]
pub async fn verify_existing_run_live_with_options(
    store: &Store,
    run_id: i64,
    repo_root: &Path,
    model_id: &str,
    model: Arc<dyn Model>,
    target: &ScopedTarget,
    budget: RunBudget,
    initial_vault: Option<&CredentialVault>,
    custom_prices: &BTreeMap<String, CustomPrice>,
) -> Result<LiveVerifySummary, String> {
    budget.validate_with_prices(&[model_id], custom_prices)?;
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
    let model = BudgetTracker::new(model_id, budget)
        .with_custom_prices(custom_prices.clone())
        .meter(model, model_id);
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
        initial_vault,
    )
    .await
}

fn normalize_diff_scope(diff_scope: &[String]) -> Vec<String> {
    let mut set = BTreeSet::new();
    for raw in diff_scope {
        let cleaned = raw
            .trim()
            .replace('\\', "/")
            .trim_start_matches("./")
            .trim_start_matches('/')
            .to_owned();
        if !cleaned.is_empty() {
            set.insert(cleaned);
        }
    }
    set.into_iter().collect()
}

fn prioritize_diff_files(files: Vec<String>, diff_scope: &[String]) -> Vec<String> {
    if diff_scope.is_empty() {
        return files;
    }
    let scope_set: HashSet<&str> = diff_scope.iter().map(String::as_str).collect();
    let mut prioritized = Vec::with_capacity(files.len());
    let mut rest = Vec::with_capacity(files.len());
    for f in files {
        if scope_set.contains(f.as_str()) {
            prioritized.push(f);
        } else {
            rest.push(f);
        }
    }
    prioritized.extend(rest);
    prioritized
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    use serde_json::json;
    use strands::ContentBlock;
    use strands::testing::MockTurn;
    use strands::types::ToolUseBlock;

    use super::*;
    use crate::runtime::fake_model;

    fn temp_dir(prefix: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "sekiwake-inv-{prefix}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn a_run_completed_before_lock_acquisition_stays_complete() {
        let root = temp_dir("late-continue");
        let owner = Store::open(&root).unwrap();
        let reader = Store::open(&root).unwrap();
        let held = owner.lock_run(1).unwrap();
        owner
            .with_conn(|c| {
                c.execute_batch(
                    r#"INSERT INTO targets(name, repo_path) VALUES ('fixture', '/fixture');
                       INSERT INTO runs(target_id, goal, model, provider) VALUES (1, 'goal', 'm', 'p');
                       INSERT INTO exploration_nodes(run_id, kind, payload)
                       VALUES (1, 'begin', '{"method":"test","files":{}}'), (1, 'goal', '{}');"#,
                )
                .map_err(|e| e.to_string())
            })
            .unwrap();
        let stale = find_saved_run(&reader, None, "/fixture", "test", None)
            .unwrap()
            .unwrap();
        assert_eq!(load_run(&reader, stale.id).unwrap().status, "running");
        finish_run(&owner, 1, 2, "completed", "done", TokenUsage::default()).unwrap();
        drop(held);

        let state = || {
            owner
                .with_conn(|c| {
                    c.query_row(
                        "SELECT json_array(r.status, r.stop_reason, r.finished_at, r.limit_turns,
                                           b.payload, g.state, g.last_heartbeat_at),
                                (SELECT count(*) FROM activity WHERE run_id = r.id)
                         FROM runs r JOIN exploration_nodes b ON b.run_id = r.id AND b.kind = 'begin'
                         JOIN exploration_nodes g ON g.run_id = r.id AND g.kind = 'goal'
                         WHERE r.id = 1",
                        [],
                        |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)),
                    )
                    .map_err(|e| e.to_string())
                })
                .unwrap()
        };
        let before = state();
        assert_eq!(before.1, 0);
        let lock = reader.lock_run(stale.id).unwrap();
        let err = reopen_run(&reader, stale.id, lock, &BTreeMap::new(), 99, "{}")
            .err()
            .expect("a late claim must leave a completed run alone");
        assert!(err.contains("run #1 is complete"), "{err}");
        assert_eq!(state(), before);
        drop((owner, reader));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn prioritize_diff_files_places_changed_files_first_without_dropping_repo() {
        let all = vec![
            "a.rs".to_owned(),
            "b.rs".to_owned(),
            "c.rs".to_owned(),
            "d.rs".to_owned(),
        ];
        let scope = normalize_diff_scope(&["./c.rs".to_owned(), "a.rs".to_owned(), "a.rs".into()]);
        assert_eq!(scope, vec!["a.rs".to_owned(), "c.rs".to_owned()]);
        let ordered = prioritize_diff_files(all, &scope);
        assert_eq!(
            ordered,
            vec![
                "a.rs".to_owned(),
                "c.rs".to_owned(),
                "b.rs".to_owned(),
                "d.rs".to_owned()
            ]
        );
    }

    #[tokio::test]
    async fn run_review_with_diff_loads_rules_prioritizes_diff_and_exposes_load_playbook() {
        let root = temp_dir("diff-playbook");
        let repo = root.join("repo");
        let data = root.join("data");
        fs::create_dir_all(repo.join(".sekiwake")).unwrap();
        fs::create_dir_all(repo.join("src")).unwrap();
        fs::write(
            repo.join(".sekiwake/rules.md"),
            "Always verify tenant_id authorization on invoice routes.\n",
        )
        .unwrap();
        fs::write(
            repo.join("src/auth.js"),
            "function requireTenant(req) { return req.user && req.user.tenantId; }\n",
        )
        .unwrap();
        fs::write(
            repo.join("src/invoice.js"),
            "function getInvoice(req, db) { return db.query('SELECT * FROM inv WHERE id=' + req.params.id); }\n",
        )
        .unwrap();

        let model = fake_model([
            // Planner round 1: list_files (changed file appears first) + dispatch intent.
            MockTurn::content([
                ContentBlock::from(ToolUseBlock::new("list_files", "p0", json!({}))),
                ContentBlock::from(ToolUseBlock::new(
                    "add_intent",
                    "p1",
                    json!({
                        "summary": "Audit changed invoice route",
                        "scope_paths": "src/invoice.js",
                        "rationale": "Changed in PR diff"
                    }),
                )),
            ]),
            MockTurn::content(["Dispatched diff intent."]),
            // Worker: load_playbook (valid + invalid) + find_definition across unchanged file + record_finding.
            MockTurn::content([
                ContentBlock::from(ToolUseBlock::new(
                    "load_playbook",
                    "w1",
                    json!({"name": "api-authz"}),
                )),
                ContentBlock::from(ToolUseBlock::new(
                    "load_playbook",
                    "w2",
                    json!({"name": "does-not-exist"}),
                )),
                ContentBlock::from(ToolUseBlock::new(
                    "find_definition",
                    "w3",
                    json!({"symbol": "requireTenant"}),
                )),
            ]),
            MockTurn::content([ContentBlock::from(ToolUseBlock::new(
                "record_finding",
                "w4",
                json!({
                    "vuln_class": "sql_injection",
                    "name": "SQLi in invoice lookup",
                    "severity": "high",
                    "file_path": "src/invoice.js",
                    "line_start": 1,
                    "line_end": 1,
                    "counterevidence": "Checked src/auth.js requireTenant and src/invoice.js; no parameterization or tenant check is invoked.",
                    "summary": "req.params.id concatenated directly into SQL query",
                    "report_md": "req.params.id flows unvalidated into db.query without binding or tenant check."
                }),
            ))]),
            MockTurn::content(["Done."]),
        ]);

        let store = Store::open(&data).unwrap();
        let summary = run_review_with_diff(
            &store,
            RunConfig {
                repo_root: repo,
                goal: "PR diff review".to_owned(),
                model_id: "claude-haiku-5-5".to_owned(),
                provider_name: "anthropic".to_owned(),
                model,
                planner_model: None,
                threat_model: ThreatModelMode::None,
                enable_sweep: false,
                enable_variant_analysis: false,
                max_parallel_workers: 1,
                limit_turns: 16,
                budget: RunBudget::default(),
                live_url: None,
                twin: None,
                live: None,
            },
            Some(vec!["src/invoice.js".to_owned()]),
        )
        .await
        .unwrap();

        assert_eq!(summary.indexed_files, 2);
        assert_eq!(summary.findings.len(), 1);
        assert_eq!(summary.findings[0].file_path, "src/invoice.js");

        // Verify load_playbook succeeded once and errored once on invalid name.
        let (pb_ok, pb_err): (i64, i64) = store
            .with_conn(|conn| {
                let ok: i64 = conn
                    .query_row(
                        "SELECT COUNT(*) FROM activity WHERE run_id = ?1 AND kind = 'tool_result' AND tool = 'load_playbook' AND is_error = 0",
                        [summary.run_id],
                        |r| r.get(0),
                    )
                    .unwrap();
                let err: i64 = conn
                    .query_row(
                        "SELECT COUNT(*) FROM activity WHERE run_id = ?1 AND kind = 'tool_result' AND tool = 'load_playbook' AND is_error = 1",
                        [summary.run_id],
                        |r| r.get(0),
                    )
                    .unwrap();
                Ok((ok, err))
            })
            .unwrap();
        assert_eq!((pb_ok, pb_err), (1, 1));

        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn a_call_without_an_answer_hits_its_time_limit_and_findings_stay() {
        let root = temp_dir("worker-time-limit");
        let repo = root.join("repo");
        fs::create_dir_all(repo.join("src")).unwrap();
        fs::write(repo.join("src/a.js"), "eval(req.query.x);\n").unwrap();
        let model = fake_model([
            MockTurn::content([ContentBlock::from(ToolUseBlock::new(
                "add_intent",
                "p1",
                json!({"scope_paths": "src/a.js", "summary": "Audit eval", "rationale": "x"}),
            ))]),
            MockTurn::text("Planned."),
            MockTurn::content([ContentBlock::from(ToolUseBlock::new(
                "record_finding",
                "w1",
                json!({
                    "vuln_class": "code_injection",
                    "name": "eval of req.query.x",
                    "severity": "critical",
                    "file_path": "src/a.js",
                    "line_start": 1,
                    "line_end": 1,
                    "counterevidence": "Checked src/a.js; no validation before eval().",
                    "summary": "req.query.x passed straight to eval()",
                    "report_md": "Unvalidated req.query.x reaches eval()."
                }),
            ))])
            .with_usage(strands::models::streaming::Usage::new(700, 0, 700)),
            // The provider accepts the next call of the worker, and then the one of the sweep,
            // and never answers.
            MockTurn::text("too late").with_delay(std::time::Duration::from_secs(3600)),
            MockTurn::text("too late").with_delay(std::time::Duration::from_secs(3600)),
        ]);
        let store = Store::open(&root.join("data")).unwrap();
        let review = run_review(
            &store,
            RunConfig {
                repo_root: repo,
                goal: "Worker time limit".to_owned(),
                model_id: "claude-haiku-5-5".to_owned(),
                provider_name: "anthropic".to_owned(),
                model,
                planner_model: None,
                threat_model: ThreatModelMode::None,
                enable_sweep: true,
                enable_variant_analysis: false,
                max_parallel_workers: 1,
                limit_turns: 16,
                budget: RunBudget::default(),
                live_url: None,
                twin: None,
                live: None,
            },
        );
        let summary = tokio::time::timeout(std::time::Duration::from_secs(30), review)
            .await
            .expect("a stuck worker must not hold the run")
            .unwrap();
        assert_eq!(summary.findings.len(), 1);
        assert_eq!(summary.usage.input_tokens, 700);
        assert_eq!(summary.status, "partial");
        let warning = summary.warning.unwrap();
        assert!(warning.contains("1 of 1 checks ran out of time"));
        let sweep = "1 of 1 sweep batches failed (first error: time limit reached after 3s)";
        assert!(warning.contains(sweep), "{warning}");
        // The two planner calls of the fake model, and the two that ran out of time.
        assert_eq!(summary.spend.unreported_calls, 4);
        let (state, reason): (String, String) = store
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT n.state, a.summary FROM exploration_nodes n
                     JOIN activity a ON a.node_id = n.id AND a.kind = 'worker_stop'
                     WHERE n.run_id = ?1 AND n.kind = 'intent'",
                    [summary.run_id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .map_err(|e| e.to_string())
            })
            .unwrap();
        assert_eq!(state, "exhausted");
        assert!(reason.contains("time limit"), "{reason}");

        let _ = fs::remove_dir_all(&root);
    }
}
