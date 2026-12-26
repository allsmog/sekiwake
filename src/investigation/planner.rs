use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use strands::{
    Agent, BeforeModelCallEvent, BeforeToolCallEvent, Error, InvokeLimits, InvokeOptions,
    ToolError, tools,
};

use crate::governance::frame_untrusted;
use crate::investigation::budget::MeteredModel;
use crate::investigation::playbooks::format_repo_rules_block;
use crate::investigation::prompts::PLANNER_SYSTEM_PROMPT;
use crate::investigation::repo::{
    build_graph_overview, find_semantic_duplicate_intent, insert_intent, insert_planner_intent,
    log_activity, log_activity_with_usage,
};
use crate::investigation::tools_common::{
    attach_activity_hooks, attach_fail_loop_guard, read_repo_slice, read_spill_slice,
    run_ast_search, run_text_search,
};
use crate::investigation::{IntentTask, LiveHandle, tell_user, wait_if_paused};
use crate::platform::Store;
use crate::surface::{SymbolIndex, lines_read_total};

pub(crate) const MAX_INTENTS_PER_ROUND: usize = 4;

pub(crate) struct PlannerOutcome {
    pub intents: Vec<IntentTask>,
    pub finished: bool,
}

struct PlannerTools {
    store: Store,
    repo_root: PathBuf,
    run_id: i64,
    goal_node_id: i64,
    round: usize,
    max_rounds: usize,
    files: Vec<String>,
    nonce: String,
    added_this_round: Arc<Mutex<Vec<IntentTask>>>,
    finished: Arc<AtomicBool>,
    round_yielded: Arc<AtomicBool>,
}

#[tools]
impl PlannerTools {
    /// List repository files, optionally filtered by a path substring and paginated via `offset`.
    #[tool]
    async fn list_files(
        &self,
        prefix: Option<String>,
        offset: Option<u32>,
    ) -> Result<String, ToolError> {
        let filter = prefix.unwrap_or_default();
        let skip = offset.unwrap_or(0) as usize;
        let all: Vec<&str> = self
            .files
            .iter()
            .filter(|f| filter.is_empty() || f.contains(&filter))
            .map(String::as_str)
            .collect();
        let total = all.len();
        let page: Vec<&str> = all.into_iter().skip(skip).take(200).collect();
        let body = if total > skip + page.len() {
            format!(
                "showing {}..{} of {total} (pass offset={} for more)\n{}",
                skip + 1,
                skip + page.len(),
                skip + page.len(),
                page.join("\n")
            )
        } else {
            page.join("\n")
        };
        Ok(frame_untrusted(&self.nonce, "list_files", &body))
    }

    /// Read a range of lines (1-indexed, inclusive) from a repository file to understand architecture.
    #[tool]
    async fn read_file(
        &self,
        file_path: String,
        line_start: Option<u32>,
        line_end: Option<u32>,
    ) -> Result<String, ToolError> {
        read_repo_slice(
            &self.repo_root,
            &self.files,
            &file_path,
            line_start,
            line_end,
            &self.nonce,
        )
        .map_err(ToolError::msg)
    }

    /// Search structurally with tree-sitter AST patterns (use $VAR / $$$ARGS; pass path_prefix to scope).
    #[tool]
    async fn ast_search(
        &self,
        lang: String,
        pattern: String,
        path_prefix: Option<String>,
        limit: Option<u32>,
    ) -> Result<String, ToolError> {
        run_ast_search(
            &self.repo_root,
            &self.files,
            &lang,
            &pattern,
            path_prefix.as_deref(),
            limit,
            &self.nonce,
            Some((&self.store, self.run_id)),
        )
        .map_err(ToolError::msg)
    }

    /// Search for a case-insensitive text needle across indexed repository files.
    /// Pass path_prefix (for example "routes/" or "src/") to scope the search.
    #[tool]
    async fn search_code(
        &self,
        needle: String,
        path_prefix: Option<String>,
    ) -> Result<String, ToolError> {
        run_text_search(
            &self.repo_root,
            &self.files,
            &needle,
            path_prefix.as_deref(),
            &self.nonce,
            Some((&self.store, self.run_id)),
        )
        .map_err(ToolError::msg)
    }

    /// Read a line range from an oversized search output persisted to a spill file.
    #[tool]
    async fn read_spill(
        &self,
        name: String,
        line_start: Option<u32>,
        line_end: Option<u32>,
    ) -> Result<String, ToolError> {
        read_spill_slice(
            &self.store,
            self.run_id,
            &name,
            line_start,
            line_end,
            &self.nonce,
        )
        .map_err(ToolError::msg)
    }

    /// Dispatch one concrete, non-overlapping investigation intent for a parallel worker.
    /// Rejects duplicate intents and caps each planning round at 4 intents.
    #[tool]
    async fn add_intent(
        &self,
        scope_paths: String,
        summary: String,
        rationale: String,
        derived_from_node_id: Option<i64>,
    ) -> Result<String, ToolError> {
        let summary_clean = summary.trim().to_owned();
        let scope_clean = scope_paths.trim().to_owned();
        if summary_clean.is_empty() {
            return Err(ToolError::msg("summary must not be empty"));
        }
        {
            let guard = self
                .added_this_round
                .lock()
                .map_err(|_| ToolError::msg("planner lock poisoned"))?;
            if guard.len() >= MAX_INTENTS_PER_ROUND {
                return Err(ToolError::msg(format!(
                    "round cap reached ({MAX_INTENTS_PER_ROUND} intents); let workers run first"
                )));
            }
        }

        let norm_key = format!(
            "{}|{}",
            summary_clean.to_ascii_lowercase(),
            scope_clean.to_ascii_lowercase()
        );
        let payload = serde_json::json!({
            "summary": summary_clean,
            "scope_paths": scope_clean,
            "rationale": rationale.trim(),
            "norm_key": norm_key,
            "round": self.round,
        })
        .to_string();

        let (src_id, rel) = match derived_from_node_id {
            Some(id) if id > 0 => (id, "derived_from"),
            _ => (self.goal_node_id, "spawns"),
        };

        let node_id =
            insert_planner_intent(&self.store, self.run_id, src_id, rel, &norm_key, &payload)
                .map_err(ToolError::msg)?;

        if let Ok(mut guard) = self.added_this_round.lock() {
            guard.push(IntentTask {
                node_id,
                summary: summary_clean,
                scope_paths: scope_clean,
                rationale: rationale.trim().to_owned(),
            });
            if guard.len() >= MAX_INTENTS_PER_ROUND {
                self.round_yielded.store(true, Ordering::SeqCst);
            }
        }
        Ok(format!("dispatched intent #{node_id}"))
    }

    /// Signal that no further high-value trust boundaries remain to investigate.
    #[tool]
    async fn finish_review(&self, reason: String) -> Result<String, ToolError> {
        let dispatched = self.added_this_round.lock().map(|g| g.len()).unwrap_or(0);
        if self.round == 1 && dispatched == 0 {
            return Err(ToolError::msg(
                "Cannot call finish_review before any work: nothing has been reviewed yet. \
                 Dispatch at least one intent with add_intent.",
            ));
        }
        if self.round < self.max_rounds && dispatched > 0 {
            // Soft-yield the current planning round instead of returning a ToolError:
            // open-weight models often call finish_review to end a dispatch round, and
            // rejecting it triggers multi-turn retry churn while workers wait to start.
            self.round_yielded.store(true, Ordering::SeqCst);
            return Ok(format!(
                "planning round {}/{} complete ({dispatched} intent(s) queued); workers will run now; stop without calling more tools",
                self.round, self.max_rounds
            ));
        }
        self.finished.store(true, Ordering::SeqCst);
        Ok(format!("review marked complete: {}", reason.trim()))
    }
}

fn format_diff_scope_block(nonce: &str, diff_scope: &[String]) -> String {
    if diff_scope.is_empty() {
        return String::new();
    }
    const MAX_SHOWN: usize = 80;
    let shown: Vec<String> = diff_scope
        .iter()
        .take(MAX_SHOWN)
        .map(|p| format!("- {p}"))
        .collect();
    let overflow = if diff_scope.len() > MAX_SHOWN {
        format!(
            "\n- ... and {} more changed file(s)",
            diff_scope.len() - MAX_SHOWN
        )
    } else {
        String::new()
    };
    let list_body = format!("{}{overflow}", shown.join("\n"));
    let framed = frame_untrusted(nonce, "pr_diff_scope", &list_body);
    format!(
        "\n\n## PR-Diff Focus Scope ({} changed file(s))\n\
         Concentrate this review on the changed files listed below and their immediate callers, callees, and trust boundaries.\n\
         Full-repository symbol lookup (`find_definition` and `find_callers`) remains enabled so workers can verify upstream guards and downstream sinks across unchanged files.\n\
         {framed}",
        diff_scope.len()
    )
}

/// What workers have produced so far: findings, distinct file lines read, and
/// distinct questions settled. A round that leaves this unchanged made no progress.
/// The planner's own intents and reads are left out, and so is a settled question
/// that repeats an earlier one, so a planner cannot count its own output as progress.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct WorkerProgress {
    findings: i64,
    lines_read: i64,
    questions_settled: usize,
}

pub(crate) fn worker_progress(
    store: &Store,
    target_id: i64,
    run_id: i64,
) -> Result<WorkerProgress, String> {
    let lines_read = lines_read_total(store, target_id, run_id)?;
    store.with_conn(|conn| {
        let query = || -> rusqlite::Result<WorkerProgress> {
            let findings = conn.query_row(
                "SELECT COUNT(*) FROM findings WHERE run_id = ?1",
                [run_id],
                |r| r.get(0),
            )?;

            let mut intents = conn.prepare(
                "SELECT n.id, COALESCE(json_extract(n.payload, '$.summary'), ''),
                            COALESCE(json_extract(n.payload, '$.scope_paths'), '')
                     FROM exploration_nodes n
                     WHERE n.run_id = ?1 AND n.kind = 'intent'
                       AND (n.state = 'done' OR EXISTS (
                            SELECT 1 FROM exploration_edges e
                            JOIN exploration_nodes f ON f.id = e.dst_id AND f.kind = 'fact'
                            WHERE e.src_id = n.id AND e.rel = 'yields'))
                     ORDER BY n.id",
            )?;
            let mut settled: Vec<(i64, String, String)> = Vec::new();
            for row in intents.query_map([run_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))? {
                let (id, summary, scope): (i64, String, String) = row?;
                if find_semantic_duplicate_intent(&summary, &scope, &settled).is_none() {
                    settled.push((id, summary, scope));
                }
            }
            Ok(WorkerProgress {
                findings,
                lines_read,
                questions_settled: settled.len(),
            })
        };
        query().map_err(|e| format!("cannot measure round progress: {e}"))
    })
}

/// Lists the directions that stopped before they were answered, with the reason, so
/// the next plan does not read them as covered. Empty when every direction finished.
fn unfinished_directions(store: &Store, run_id: i64) -> Result<String, String> {
    let rows: Vec<(i64, String, String, String, String)> = store.with_conn(|conn| {
        conn.prepare(
            "SELECT n.id, n.state, COALESCE(json_extract(n.payload, '$.summary'), ''),
                    COALESCE(json_extract(n.payload, '$.scope_paths'), ''),
                    COALESCE(NULLIF(n.blocked_reason, ''),
                             (SELECT a.summary FROM activity a
                              WHERE a.run_id = n.run_id AND a.node_id = n.id
                                AND a.kind IN ('worker_stop', 'worker_error')
                              ORDER BY a.id DESC LIMIT 1), 'no reason recorded')
             FROM exploration_nodes n
             WHERE n.run_id = ?1 AND n.kind = 'intent'
               AND n.state IN ('exhausted', 'blocked', 'stopped')
             ORDER BY n.id DESC LIMIT 12",
        )
        .and_then(|mut st| {
            st.query_map([run_id], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
            })?
            .collect()
        })
        .map_err(|e| format!("query unfinished directions failed: {e}"))
    })?;
    if rows.is_empty() {
        return Ok(String::new());
    }
    let lines: Vec<String> = rows
        .iter()
        .rev()
        .map(|(id, state, summary, scope, reason)| {
            let reason = if reason == "LimitTurns" {
                "ran out of turns before finishing".to_owned()
            } else {
                let one_line = reason.split_whitespace().collect::<Vec<_>>().join(" ");
                one_line.chars().take(160).collect()
            };
            format!("- intent #{id} [{state}] {summary} (scope: {scope}): {reason}")
        })
        .collect();
    Ok(format!(
        "\n\n## Directions not finished (these areas are not covered; to continue one, dispatch a narrower scope)\n{}",
        lines.join("\n")
    ))
}

/// Whether the model's reply was unusable (cut off, too long, or not parseable)
/// while the provider itself works, so a retry or the fallback plan can still run.
fn is_bad_reply(err: &Error) -> bool {
    matches!(
        err,
        Error::MaxTokens(_)
            | Error::ContextWindowOverflow(_)
            | Error::JsonValidation(_)
            | Error::ToolValidation(_)
            | Error::ToolNotFound(_)
            | Error::StructuredOutput(_)
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_planner_round(
    store: &Store,
    repo_root: &Path,
    model: MeteredModel,
    files: &[String],
    symbols: &SymbolIndex,
    submodules: &[String],
    diff_scope: &[String],
    repo_rules: Option<&str>,
    steering_notes: &[String],
    nonce: &str,
    live: &Option<LiveHandle>,
    run_id: i64,
    target_id: i64,
    goal_node_id: i64,
    goal: &str,
    round: usize,
    max_rounds: usize,
    planner_turns: u64,
) -> Result<PlannerOutcome, String> {
    let added = Arc::new(Mutex::new(Vec::<IntentTask>::new()));
    let finished = Arc::new(AtomicBool::new(false));
    let round_yielded = Arc::new(AtomicBool::new(false));
    let planner_tools = Arc::new(PlannerTools {
        store: store.clone(),
        repo_root: repo_root.to_path_buf(),
        run_id,
        goal_node_id,
        round,
        max_rounds,
        files: files.to_vec(),
        nonce: nonce.to_owned(),
        added_this_round: added.clone(),
        finished: finished.clone(),
        round_yielded: round_yielded.clone(),
    });

    let mut overview = build_graph_overview(store, target_id, run_id, symbols, submodules)?;
    overview.push_str(&unfinished_directions(store, run_id)?);
    let overview = frame_untrusted(nonce, "graph_overview", &overview);
    let diff_block = format_diff_scope_block(nonce, diff_scope);
    let rules_block = format_repo_rules_block(nonce, repo_rules);
    let steering_block = if steering_notes.is_empty() {
        String::new()
    } else {
        format!(
            "## Operator Steering Guidance\n- {}\n\n",
            steering_notes.join("\n- ")
        )
    };
    let round_hint = if round == 1 {
        "After dispatching intents, stop immediately so workers can run first."
    } else if round < max_rounds {
        "After dispatching intents, stop WITHOUT calling `finish_review` so workers can run first."
    } else {
        "This is the final planning round; dispatch up to 4 intents or call `finish_review` if done."
    };
    let finish_clause = if round == 1 {
        ""
    } else {
        ", or call `finish_review` if no high-value surfaces remain"
    };
    let first_prompt = format!(
        "{steering_block}Planning round {round} of {max_rounds}.\nGoal: {goal}{diff_block}{rules_block}\n\n{overview}\n\nYou MUST call the `add_intent` tool (up to {MAX_INTENTS_PER_ROUND} disjoint, concrete calls) to dispatch workers{finish_clause}. Writing intents as plain text without tool calls dispatches nothing. {round_hint}"
    );
    let opts = InvokeOptions {
        limits: Some(InvokeLimits {
            turns: Some(planner_turns),
            ..Default::default()
        }),
        ..Default::default()
    };
    let or_finish = if round > 1 {
        " (or call `finish_review` if finished)"
    } else {
        ""
    };
    let retry_prompt = format!(
        "{steering_block}Planning round {round} of {max_rounds} (RETRY: previous attempt dispatched 0 tool calls).\nGoal: {goal}{diff_block}{rules_block}\n\n{overview}\n\nEmit 2 to {MAX_INTENTS_PER_ROUND} `add_intent(scope_paths, summary, rationale)` tool calls immediately{or_finish}. Do NOT write a prose plan without calling `add_intent`."
    );

    // If the first session dispatched nothing and did not finish (prose, a refusal, a cut-off
    // or malformed reply, the turn limit), start one FRESH session, so orphaned tool_use blocks
    // can never trigger a 400.
    let mut intents = Vec::new();
    for (label, prompt) in [
        (format!("r{round}"), first_prompt),
        (format!("r{round}-retry"), retry_prompt),
    ] {
        if !wait_if_paused(live, None).await {
            break;
        }
        round_yielded.store(false, Ordering::SeqCst);
        let post_yield_attempts = Arc::new(AtomicUsize::new(0));
        let mut planner = Agent::builder()
            .model(model.model())
            .printer(false)
            .system_prompt(PLANNER_SYSTEM_PROMPT)
            .tools(planner_tools.tools())
            .build()
            .map_err(|e| format!("cannot build planner agent: {e}"))?;
        let yielded_tool = round_yielded.clone();
        let attempts_tool = post_yield_attempts.clone();
        planner.add_hook(move |ev: &mut BeforeToolCallEvent| {
            if yielded_tool.load(Ordering::SeqCst) {
                attempts_tool.fetch_add(1, Ordering::SeqCst);
                ev.set_cancel(
                    "Planning round already complete; stop calling tools so workers can execute.",
                );
            }
        });
        let attempts_model = post_yield_attempts.clone();
        planner.add_hook(move |ev: &mut BeforeModelCallEvent| {
            if attempts_model.load(Ordering::SeqCst) > 0 {
                ev.set_cancel("Planning round complete; launching workers.");
            }
        });
        let meter = model.attach(&mut planner);
        attach_activity_hooks(&mut planner, store, live, run_id, goal_node_id, "planner");
        attach_fail_loop_guard(&mut planner);
        let res = planner.invoke_with(prompt, opts.clone()).await;
        let _ = planner.shutdown().await;
        intents = added.lock().map(|g| g.clone()).unwrap_or_default();
        let stopped_by_guard = post_yield_attempts.load(Ordering::SeqCst) > 0;
        let (kind, is_err, detail) = match &res {
            Ok(r) => (
                "planner_stop",
                false,
                format!(
                    "{label} {:?} intents={} text={}",
                    r.stop_reason(),
                    intents.len(),
                    r.to_string().chars().take(200).collect::<String>()
                ),
            ),
            Err(_) if stopped_by_guard => (
                "planner_stop",
                false,
                format!("{label} RoundYielded intents={}", intents.len()),
            ),
            Err(e) => ("planner_error", true, format!("{label} err={e}")),
        };
        let _ = log_activity_with_usage(
            store,
            run_id,
            goal_node_id,
            "planner",
            kind,
            "",
            "",
            is_err,
            &detail,
            meter.usage(),
        );
        if !intents.is_empty() || finished.load(Ordering::SeqCst) {
            break;
        }
        // Workers would fail on a failing provider too, so do not plan around it.
        if let Err(e) = res
            && !is_bad_reply(&e)
        {
            return Err(format!("planner failed: {e}"));
        }
    }

    // Unloseable Round 1: if Haiku still returned 0 intents without calling finish_review
    // (for example, an empty completion), deterministically seed disjoint intents from
    // the top symbol-ranked primary code files so workers always run.
    if round == 1
        && intents.is_empty()
        && !finished.load(Ordering::SeqCst)
        && wait_if_paused(live, None).await
    {
        let top = if !diff_scope.is_empty() {
            let mut prioritized: Vec<String> = diff_scope
                .iter()
                .filter(|p| files.iter().any(|f| f == *p))
                .take(12)
                .cloned()
                .collect();
            if prioritized.is_empty() {
                prioritized = diff_scope.iter().take(12).cloned().collect();
            }
            prioritized
        } else {
            let ranked = symbols.top_ranked_files(files, submodules, 12);
            if ranked.is_empty() {
                files.iter().take(12).cloned().collect()
            } else {
                ranked
            }
        };
        for (idx, chunk) in top.chunks(3).take(MAX_INTENTS_PER_ROUND).enumerate() {
            let scope_clean = chunk.join(", ");
            let summary = format!("Audit top-ranked code slice #{}", idx + 1);
            let summary_clean = format!(
                "{summary}: {}",
                chunk.first().map(String::as_str).unwrap_or("")
            );
            let rationale = "Deterministic structural-rank fallback after empty Round-1 planner output; inspect untrusted inputs, guards, state transitions, and dangerous sinks.";
            let norm_key = format!(
                "{}|{}",
                summary_clean.to_ascii_lowercase(),
                scope_clean.to_ascii_lowercase()
            );
            let payload = serde_json::json!({
                // Without the path, because this text goes into the prompt as it is.
                "summary": summary,
                "scope_paths": scope_clean,
                "rationale": rationale,
                "norm_key": norm_key,
                "round": round,
            })
            .to_string();
            if let Ok(node_id) =
                insert_intent(store, run_id, goal_node_id, "spawns", &norm_key, &payload)
            {
                intents.push(IntentTask {
                    node_id,
                    summary,
                    scope_paths: scope_clean,
                    rationale: rationale.to_owned(),
                });
            }
        }
        if !intents.is_empty() {
            tell_user(
                live,
                &format!(
                    "the planner returned no plan; reviewing the {} highest-ranked files instead",
                    top.len()
                ),
            );
            let _ = log_activity(
                store,
                run_id,
                goal_node_id,
                "planner",
                "planner_stop",
                "",
                "",
                false,
                &format!("r1-fallback seeded intents={}", intents.len()),
            );
        }
    }

    Ok(PlannerOutcome {
        intents,
        finished: finished.load(Ordering::SeqCst),
    })
}
