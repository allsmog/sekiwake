use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use tokio::sync::Semaphore;

use crate::finding::class_key;
use crate::governance::frame_untrusted;
use crate::investigation::budget::MeteredModel;
use crate::investigation::repo::{insert_intent, log_skipped, log_step_error};
use crate::investigation::sweep::CandidateBug;
use crate::investigation::worker::run_worker;
use crate::investigation::{IntentTask, LiveHandle, TokenUsage, update_live};
use crate::platform::Store;
use crate::surface::SymbolIndex;

const MAX_CANDIDATES_PER_VERIFIER: usize = 4;
const MAX_VERIFIER_BATCHES: usize = 10;

/// Fresh-context adversarial Verifier/Falsifier: takes candidate bugs from sweep,
/// outlier matrix, or variant analysis and dispatches independent verifier workers
/// with repo read/search tools to confirm (with counterevidence) or disprove each one.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn verify_candidates(
    store: &Store,
    repo_root: &Path,
    model: MeteredModel,
    files: &[String],
    symbols: Arc<SymbolIndex>,
    nonce: &str,
    live: &Option<LiveHandle>,
    run_id: i64,
    target_id: i64,
    goal_node_id: i64,
    candidates: Vec<CandidateBug>,
    max_workers: usize,
    batch_prefix: &str,
) -> Result<TokenUsage, String> {
    if candidates.is_empty() {
        return Ok(TokenUsage::default());
    }

    // Drop repeats of the same class on the same line (neighboring lines can hold separate
    // bugs, so they all reach a verifier), then sort by
    // severity descending (critical > high > medium > low) so low-severity CI/config
    // notes never crowd out critical/high code candidates.
    let mut deduped: BTreeMap<(String, u32, String), CandidateBug> = BTreeMap::new();
    for c in candidates {
        let key = (c.file_path.clone(), c.line_start, class_key(&c.vuln_class));
        deduped.entry(key).or_insert(c);
    }
    let mut ordered: Vec<CandidateBug> = deduped.into_values().collect();
    ordered.sort_by(|a, b| {
        severity_rank(&b.severity)
            .cmp(&severity_rank(&a.severity))
            .then_with(|| a.file_path.cmp(&b.file_path))
            .then_with(|| a.line_start.cmp(&b.line_start))
    });
    let limit = MAX_CANDIDATES_PER_VERIFIER * MAX_VERIFIER_BATCHES;
    if ordered.len() > limit {
        let what = format!(
            "{} candidate(s) from the {batch_prefix} pass past the {limit}-candidate limit, lowest severity first",
            ordered.len() - limit
        );
        log_skipped(store, run_id, goal_node_id, &what);
    }
    let chunks: Vec<Vec<CandidateBug>> = ordered
        .chunks(MAX_CANDIDATES_PER_VERIFIER)
        .take(MAX_VERIFIER_BATCHES)
        .map(|s| s.to_vec())
        .collect();

    update_live(live, |s| {
        s.status = format!(
            "verifying {} candidates in {} fresh workers",
            ordered
                .len()
                .min(MAX_CANDIDATES_PER_VERIFIER * MAX_VERIFIER_BATCHES),
            chunks.len()
        );
    });

    let sem = Arc::new(Semaphore::new(max_workers.clamp(1, 8)));
    let mut handles = Vec::with_capacity(chunks.len());
    for (idx, group) in chunks.into_iter().enumerate() {
        let scopes: Vec<String> = group
            .iter()
            .map(|c| c.file_path.clone())
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect();
        let scope_paths = scopes.join(", ");
        let mut listing = String::new();
        for (i, c) in group.iter().enumerate() {
            use std::fmt::Write as _;
            let _ = writeln!(
                &mut listing,
                "{}. [{} {} {}] {} at {}:{}-{}: {} (suspected guard gap: {})",
                i + 1,
                c.source_tag,
                c.severity,
                c.vuln_class,
                c.name,
                c.file_path,
                c.line_start,
                c.line_end,
                c.summary,
                c.guard_gap
            );
        }
        let brief = |candidates: &str| {
            format!(
                "ADVERSARIAL VERIFICATION TASK (fresh context - assume candidates may be FALSE POSITIVES or already PATCHED/PARAMETERIZED until proven in code):\n{candidates}\n\
             For EACH candidate: read the exact lines AND inspect callers/middleware/sanitizers/parameterization. \
             Only call record_finding if the flaw is genuinely unmitigated in the actual code on disk right now. \
             If the code is parameterized, sanitized, guarded, or patched, call record_fact(..., guard_verified=true) and DO NOT report it.",
            )
        };

        let norm_key = format!("verify:{batch_prefix}:{idx}:{scope_paths}");
        let payload = serde_json::json!({
            "summary": format!("Verify {} candidate(s) in {scope_paths}", group.len()),
            "scope_paths": scope_paths,
            "rationale": brief(&listing),
            "norm_key": norm_key,
        })
        .to_string();
        let node_id =
            match insert_intent(store, run_id, goal_node_id, "spawns", &norm_key, &payload) {
                Ok(id) => id,
                Err(err) => {
                    log_step_error(store, run_id, goal_node_id, "verification", &err);
                    continue;
                }
            };

        let intent = IntentTask {
            node_id,
            summary: format!("Verify {} candidate(s) in {scope_paths}", group.len()),
            scope_paths,
            rationale: brief(&frame_untrusted(nonce, "candidates", &listing)),
        };
        let permit_sem = sem.clone();
        let w_store = store.clone();
        let w_repo = repo_root.to_path_buf();
        let w_model = model.clone();
        let w_files = files.to_vec();
        let w_symbols = symbols.clone();
        let w_nonce = nonce.to_owned();
        let w_live = live.clone();
        let w_name = format!("verify-{batch_prefix}-{}", idx + 1);
        handles.push(tokio::spawn(async move {
            let _permit = permit_sem.acquire_owned().await;
            w_model.budget().can_dispatch_work()?;
            run_worker(
                &w_store, &w_repo, w_model, &w_files, w_symbols, &w_nonce, &w_live, run_id,
                target_id, intent, &w_name, 7,
            )
            .await
        }));
    }

    let mut usage = TokenUsage::default();
    for h in handles {
        // A failed worker marks its own intent blocked, and `settle_run` counts it.
        if let Ok(Ok(u)) = h.await {
            usage.add(u);
        }
    }
    Ok(usage)
}

fn severity_rank(sev: &str) -> u8 {
    match sev.trim().to_ascii_lowercase().as_str() {
        "critical" => 4,
        "high" => 3,
        "medium" => 2,
        "low" => 1,
        _ => 0,
    }
}
