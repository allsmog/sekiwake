use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use strands::models::Model;
use strands::{Agent, InvokeLimits, InvokeOptions, ToolError, tools};

use crate::governance::frame_untrusted;
use crate::investigation::playbooks::format_repo_rules_block;
use crate::investigation::prompts::PLANNER_SYSTEM_PROMPT;
use crate::investigation::repo::{
    build_graph_overview, insert_intent, insert_planner_intent, log_activity,
    log_activity_with_usage,
};
use crate::investigation::tools_common::{
    attach_activity_hooks, attach_fail_loop_guard, extract_usage, read_repo_slice,
    read_spill_slice, run_ast_search, run_text_search,
};
use crate::investigation::{IntentTask, LiveHandle, TokenUsage};
use crate::platform::Store;
use crate::surface::SymbolIndex;

pub(crate) const MAX_INTENTS_PER_ROUND: usize = 4;

pub(crate) struct PlannerOutcome {
    pub intents: Vec<IntentTask>,
    pub finished: bool,
    pub usage: TokenUsage,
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
        }
        Ok(format!("dispatched intent #{node_id}"))
    }

    /// Signal that no further high-value trust boundaries remain to investigate.
    #[tool]
    async fn finish_review(&self, reason: String) -> Result<String, ToolError> {
        let dispatched = self.added_this_round.lock().map(|g| g.len()).unwrap_or(0);
        if self.round < self.max_rounds && dispatched > 0 {
            return Err(ToolError::msg(format!(
                "Cannot call finish_review in round {}/{} after dispatching {dispatched} intent(s): \
                 stop now without calling finish_review so workers execute them and report before the next round.",
                self.round, self.max_rounds
            )));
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

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_planner_round(
    store: &Store,
    repo_root: &Path,
    model: Arc<dyn Model>,
    files: &[String],
    symbols: &SymbolIndex,
    submodules: &[String],
    diff_scope: &[String],
    repo_rules: Option<&str>,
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
    });

    let mut planner = Agent::builder()
        .model(model.clone())
        .printer(false)
        .system_prompt(PLANNER_SYSTEM_PROMPT)
        .tools(planner_tools.tools())
        .build()
        .map_err(|e| format!("cannot build planner agent: {e}"))?;
    attach_activity_hooks(&mut planner, store, live, run_id, goal_node_id, "planner");
    attach_fail_loop_guard(&mut planner);

    let overview = build_graph_overview(store, target_id, run_id, symbols, submodules)?;
    let diff_block = format_diff_scope_block(nonce, diff_scope);
    let rules_block = format_repo_rules_block(nonce, repo_rules);
    let round_hint = if round < max_rounds {
        "After dispatching intents, stop WITHOUT calling `finish_review` so workers can run first."
    } else {
        "This is the final planning round; dispatch up to 4 intents or call `finish_review` if done."
    };
    let prompt = format!(
        "Planning round {round} of {max_rounds}.\nGoal: {goal}{diff_block}{rules_block}\n\n{overview}\n\nYou MUST call the `add_intent` tool (up to {MAX_INTENTS_PER_ROUND} disjoint, concrete calls) to dispatch workers, or call `finish_review` if no high-value surfaces remain. Writing intents as plain text without tool calls dispatches nothing. {round_hint}"
    );
    let opts = InvokeOptions {
        limits: Some(InvokeLimits {
            turns: Some(planner_turns),
            ..Default::default()
        }),
        ..Default::default()
    };
    let res = planner.invoke_with(prompt, opts.clone()).await;
    let _ = planner.shutdown().await;
    let agent_res = match res {
        Ok(r) => r,
        Err(e) => {
            return Err(format!("planner failed: {e}"));
        }
    };
    let first_usage = extract_usage(&agent_res);
    let mut usage = first_usage;
    let mut intents = added.lock().map(|g| g.clone()).unwrap_or_default();
    let _ = log_activity_with_usage(
        store,
        run_id,
        goal_node_id,
        "planner",
        "planner_stop",
        "",
        "",
        false,
        &format!(
            "r{round} {:?} intents={} text={}",
            agent_res.stop_reason(),
            intents.len(),
            agent_res.to_string().chars().take(200).collect::<String>()
        ),
        first_usage,
    );

    // If the model replied in prose without calling add_intent or finish_review (or hit turn limit
    // mid-tool-call), start a FRESH Agent session so orphaned tool_use blocks can never trigger 400.
    if intents.is_empty() && !finished.load(Ordering::SeqCst) {
        let mut retry_agent = Agent::builder()
            .model(model)
            .printer(false)
            .system_prompt(PLANNER_SYSTEM_PROMPT)
            .tools(planner_tools.tools())
            .build()
            .map_err(|e| format!("cannot build retry planner agent: {e}"))?;
        attach_activity_hooks(
            &mut retry_agent,
            store,
            live,
            run_id,
            goal_node_id,
            "planner",
        );
        attach_fail_loop_guard(&mut retry_agent);
        let retry_prompt = format!(
            "Planning round {round} of {max_rounds} (RETRY: previous attempt dispatched 0 tool calls).\nGoal: {goal}{diff_block}{rules_block}\n\n{overview}\n\nEmit 2 to {MAX_INTENTS_PER_ROUND} `add_intent(scope_paths, summary, rationale)` tool calls immediately (or call `finish_review` if finished). Do NOT write a prose plan without calling `add_intent`."
        );
        match retry_agent.invoke_with(retry_prompt, opts).await {
            Ok(r2) => {
                let retry_usage = extract_usage(&r2);
                usage.add(retry_usage);
                intents = added.lock().map(|g| g.clone()).unwrap_or_default();
                let _ = log_activity_with_usage(
                    store,
                    run_id,
                    goal_node_id,
                    "planner",
                    "planner_stop",
                    "",
                    "",
                    false,
                    &format!(
                        "r{round}-retry {:?} intents={} text={}",
                        r2.stop_reason(),
                        intents.len(),
                        r2.to_string().chars().take(200).collect::<String>()
                    ),
                    retry_usage,
                );
            }
            Err(e) => {
                let _ = log_activity(
                    store,
                    run_id,
                    goal_node_id,
                    "planner",
                    "planner_error",
                    "",
                    "",
                    true,
                    &format!("r{round}-retry err={e}"),
                );
            }
        }
        let _ = retry_agent.shutdown().await;
    }

    // Unloseable Round 1: if Haiku still returned 0 intents without calling finish_review
    // (for example, an empty completion), deterministically seed disjoint intents from
    // the top symbol-ranked primary code files so workers always run.
    if round == 1 && intents.is_empty() && !finished.load(Ordering::SeqCst) {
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
            symbols.top_ranked_files(files, submodules, 12)
        };
        for (idx, chunk) in top.chunks(3).take(MAX_INTENTS_PER_ROUND).enumerate() {
            let scope_clean = chunk.join(", ");
            let summary_clean = format!(
                "Audit top-ranked code slice #{}: {}",
                idx + 1,
                chunk.first().map(String::as_str).unwrap_or("")
            );
            let rationale = "Deterministic structural-rank fallback after empty Round-1 planner output; inspect untrusted inputs, guards, state transitions, and dangerous sinks.";
            let norm_key = format!(
                "{}|{}",
                summary_clean.to_ascii_lowercase(),
                scope_clean.to_ascii_lowercase()
            );
            let payload = serde_json::json!({
                "summary": summary_clean,
                "scope_paths": scope_clean,
                "rationale": rationale,
                "norm_key": norm_key,
            })
            .to_string();
            if let Ok(node_id) =
                insert_intent(store, run_id, goal_node_id, "spawns", &norm_key, &payload)
            {
                intents.push(IntentTask {
                    node_id,
                    summary: summary_clean,
                    scope_paths: scope_clean,
                    rationale: rationale.to_owned(),
                });
            }
        }
        if !intents.is_empty() {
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
        usage,
    })
}
