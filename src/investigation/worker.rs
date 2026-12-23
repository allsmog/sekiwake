use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use strands::hooks::{AfterToolCallEvent, BeforeModelCallEvent, BeforeToolCallEvent};
use strands::types::ToolResultContent;
use strands::{Agent, InvokeLimits, InvokeOptions, StopReason, ToolError, tools};

use crate::finding::{NewFinding, list_findings, record_finding};
use crate::governance::frame_untrusted;
use crate::investigation::budget::MeteredModel;
use crate::investigation::playbooks::get_playbook;
use crate::investigation::prompts::{SETTLEMENT_WRAPUP_PROMPT, WORKER_SYSTEM_PROMPT};
use crate::investigation::repo::{
    build_worker_projection, insert_fact, log_activity_with_usage, set_intent_state,
};
use crate::investigation::tools_common::{
    attach_activity_hooks, attach_fail_loop_guard, indexed_path, read_repo_lines, read_spill_slice,
    run_ast_search, run_text_search,
};
use crate::investigation::{
    IntentTask, LiveHandle, TokenUsage, is_worker_cancelled, wait_if_paused,
};
use crate::platform::Store;
use crate::surface::{
    AssetObservation, SymbolIndex, coverage_counts, mark_lines_read, record_asset, untested_assets,
};

/// Wall-clock limit for one worker, so a stuck provider call cannot hold back the
/// rest of the run. Unit tests use a short one.
const WORKER_TIME_LIMIT: Duration = Duration::from_secs(if cfg!(test) { 3 } else { 600 });

struct WorkerTools {
    store: Store,
    repo_root: PathBuf,
    run_id: i64,
    target_id: i64,
    intent_node_id: i64,
    worker_name: String,
    files: Vec<String>,
    symbols: Arc<SymbolIndex>,
    nonce: String,
    live: Option<LiveHandle>,
}

#[tools]
impl WorkerTools {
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

    /// List surface assets not yet audited in this run (kind: entry_point, module, guard, or sink).
    #[tool]
    async fn list_untested_assets(
        &self,
        kind: Option<String>,
        limit: Option<u32>,
    ) -> Result<String, ToolError> {
        let k = kind.as_deref().unwrap_or("entry_point");
        let lim = limit.unwrap_or(50).min(150) as usize;
        let items = untested_assets(&self.store, self.target_id, self.run_id, k, lim)
            .map_err(ToolError::msg)?;
        let counts =
            coverage_counts(&self.store, self.target_id, self.run_id).map_err(ToolError::msg)?;
        let mut lines = vec![format!(
            "coverage: surfaces {}/{}, modules {}/{}",
            counts.entry_points_audited,
            counts.entry_points_total,
            counts.modules_audited,
            counts.modules_total
        )];
        for item in items {
            lines.push(format!(
                "- [{}] {} ({}:{})",
                item.kind, item.name, item.file_path, item.line_start
            ));
        }
        Ok(frame_untrusted(
            &self.nonce,
            "list_untested_assets",
            &lines.join("\n"),
        ))
    }

    /// Read a range of lines (1-indexed, inclusive) from a repository file.
    #[tool]
    async fn read_file(
        &self,
        file_path: String,
        line_start: Option<u32>,
        line_end: Option<u32>,
    ) -> Result<String, ToolError> {
        let (out, read) = read_repo_lines(
            &self.repo_root,
            &self.files,
            &file_path,
            line_start,
            line_end,
            &self.nonce,
        )
        .map_err(ToolError::msg)?;
        if let Some((path, first, last)) = read {
            let _ = mark_lines_read(
                &self.store,
                self.target_id,
                self.intent_node_id,
                &path,
                first,
                last,
            );
        }
        self.sync_live_coverage();
        Ok(out)
    }

    /// Search structurally with tree-sitter AST patterns (use $VAR for one node, $$$ARGS for variadic).
    /// Supported lang values: ts, tsx, js, py, go, rs, java, php, rb, c, cpp, sol, cs, kt, swift, zig.
    /// Pass path_prefix (for example "routes/" or "src/") to scope the scan and keep it fast.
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

    /// Look up the tree-sitter AST definition(s) and source body of a function, method, class, or export across the repository.
    /// Ideal for jumping straight to a helper, middleware, sanitizer, or auth guard implementation.
    #[tool]
    async fn find_definition(
        &self,
        symbol: String,
        path_prefix: Option<String>,
    ) -> Result<String, ToolError> {
        let body =
            self.symbols
                .format_definitions(&self.repo_root, &symbol, path_prefix.as_deref());
        Ok(frame_untrusted(&self.nonce, "find_definition", &body))
    }

    /// Find AST call sites invoking a function or method (for example "verify" or "sequelize.query"), ignoring comments and strings.
    /// Ideal for tracing callers of a sink or verifying where a security guard is actually enforced.
    #[tool]
    async fn find_callers(
        &self,
        symbol: String,
        path_prefix: Option<String>,
    ) -> Result<String, ToolError> {
        let body = self.symbols.format_callers(&symbol, path_prefix.as_deref());
        Ok(frame_untrusted(&self.nonce, "find_callers", &body))
    }

    /// Load an on-demand defensive security review playbook by name
    /// (api-authz, smart-contract, c-memory, web-injection, or ai-app).
    #[tool]
    async fn load_playbook(&self, name: String) -> Result<String, ToolError> {
        match get_playbook(&name) {
            Some(body) => Ok(body.to_owned()),
            None => Err(ToolError::msg(format!(
                "unknown playbook '{}'; available playbooks: api-authz, smart-contract, c-memory, web-injection, ai-app",
                name.trim()
            ))),
        }
    }

    /// Register a discovered code surface asset (entry_point, guard, sink, or infra_module).
    #[tool]
    async fn record_asset(
        &self,
        kind: String,
        name: String,
        file_path: String,
        line_start: Option<u32>,
        method: Option<String>,
        url: Option<String>,
    ) -> Result<String, ToolError> {
        let id = record_asset(
            &self.store,
            AssetObservation {
                target_id: self.target_id,
                run_id: self.run_id,
                kind: &kind,
                name: &name,
                file_path: &file_path,
                line_start: line_start.map(i64::from),
                method: method.as_deref().unwrap_or(""),
                url: url.as_deref().unwrap_or(""),
            },
        )
        .map_err(ToolError::msg)?;
        self.sync_live_coverage();
        Ok(format!("recorded {kind} asset #{id}"))
    }

    /// Record a technical observation or lead into the exploration graph.
    /// Set guard_verified=true when a security defense was checked and holds.
    /// Pass untested_dimensions (for example "authz, ownership, rate_limit") when a safe
    /// check only covered one dimension so the planner does not treat the file as fully closed.
    #[tool]
    async fn record_fact(
        &self,
        summary: String,
        file_path: Option<String>,
        guard_verified: Option<bool>,
        untested_dimensions: Option<String>,
    ) -> Result<String, ToolError> {
        let state = if guard_verified.unwrap_or(false) {
            "guard_verified"
        } else {
            "confirmed"
        };
        let payload = serde_json::json!({
            "summary": summary,
            "file_path": file_path.clone().unwrap_or_default(),
            "untested_dimensions": untested_dimensions.unwrap_or_default().trim(),
        })
        .to_string();
        let node_id = insert_fact(
            &self.store,
            self.run_id,
            self.intent_node_id,
            &self.worker_name,
            state,
            &payload,
        )
        .map_err(ToolError::msg)?;
        Ok(format!("recorded {state} fact #{node_id}"))
    }

    /// Record a concrete security finding with exact file, line evidence, and mandatory
    /// `counterevidence` naming which guard, sanitizer, or caller check was inspected and why it failed.
    /// Set `force_register=true` only if a duplicate suppression wrongly matched a genuinely distinct defect.
    #[tool]
    #[allow(clippy::too_many_arguments)]
    async fn record_finding(
        &self,
        vuln_class: String,
        name: String,
        severity: String,
        file_path: String,
        line_start: u32,
        line_end: u32,
        counterevidence: String,
        summary: String,
        report_md: String,
        force_register: Option<bool>,
    ) -> Result<String, ToolError> {
        // The finding snapshots its lines into the evidence store.
        indexed_path(&self.repo_root, &self.files, &file_path).map_err(ToolError::msg)?;
        let saved = record_finding(
            &self.store,
            NewFinding {
                run_id: self.run_id,
                target_id: self.target_id,
                parent_node_id: self.intent_node_id,
                worker: &self.worker_name,
                repo_root: &self.repo_root,
                vuln_class: &vuln_class,
                name: &name,
                severity: &severity,
                summary: &summary,
                counterevidence: &counterevidence,
                file_path: &file_path,
                line_start: i64::from(line_start),
                line_end: i64::from(line_end),
                report_md: &report_md,
                force_register: force_register.unwrap_or(false),
            },
        )
        .map_err(ToolError::msg)?;
        if let Some(live) = &self.live
            && let Ok(findings) = list_findings(&self.store, self.run_id)
            && let Ok(mut guard) = live.lock()
        {
            guard.findings = findings;
        }
        if saved.duplicate {
            Ok(format!(
                "duplicate finding already recorded (#{}); pass force_register=true only if this is a genuinely distinct defect",
                saved.id
            ))
        } else {
            Ok(format!("recorded finding #{}", saved.id))
        }
    }
}

impl WorkerTools {
    fn sync_live_coverage(&self) {
        if let Some(live) = &self.live
            && let Ok(counts) = coverage_counts(&self.store, self.target_id, self.run_id)
            && let Ok(mut guard) = live.lock()
        {
            guard.coverage = counts;
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_worker(
    store: &Store,
    repo_root: &Path,
    model: MeteredModel,
    files: &[String],
    symbols: Arc<SymbolIndex>,
    nonce: &str,
    live: &Option<LiveHandle>,
    run_id: i64,
    target_id: i64,
    intent: IntentTask,
    worker_name: &str,
    max_turns: u64,
) -> Result<TokenUsage, String> {
    set_intent_state(store, intent.node_id, "running", worker_name)?;

    let worker_tools = Arc::new(WorkerTools {
        store: store.clone(),
        repo_root: repo_root.to_path_buf(),
        run_id,
        target_id,
        intent_node_id: intent.node_id,
        worker_name: worker_name.to_owned(),
        files: files.to_vec(),
        symbols,
        nonce: nonce.to_owned(),
        live: live.clone(),
    });

    let mut agent = Agent::builder()
        .model(model.model())
        .printer(false)
        .system_prompt(WORKER_SYSTEM_PROMPT)
        .tools(worker_tools.tools())
        .build()
        .map_err(|e| format!("cannot build worker agent: {e}"))?;
    let meter = model.attach(&mut agent);
    attach_activity_hooks(&mut agent, store, live, run_id, intent.node_id, worker_name);
    attach_fail_loop_guard(&mut agent);
    if let Some(handle) = live {
        let (l1, w1) = (live.clone(), worker_name.to_owned());
        agent.add_async_hook::<BeforeToolCallEvent>(move |ev| {
            let (l, w) = (l1.clone(), w1.clone());
            Box::pin(async move {
                if !wait_if_paused(&l, Some(&w)).await {
                    ev.set_cancel("Worker cancelled by operator.");
                }
            })
        });
        let (l2, w2) = (live.clone(), worker_name.to_owned());
        agent.add_async_hook::<BeforeModelCallEvent<'_>>(move |ev| {
            let (l, w) = (l2.clone(), w2.clone());
            Box::pin(async move {
                if !wait_if_paused(&l, Some(&w)).await {
                    ev.set_cancel("Worker cancelled by operator.");
                }
            })
        });
        let init = handle.lock().map_or(0, |s| s.steering_notes.len());
        let (seen, live_after) = (Arc::new(AtomicUsize::new(init)), handle.clone());
        agent.add_hook(move |ev: &mut AfterToolCallEvent| {
            if let Ok(s) = live_after.lock() {
                let prev = seen.swap(s.steering_notes.len(), Ordering::SeqCst);
                if s.steering_notes.len() > prev {
                    let notes = s.steering_notes[prev..].join("; ");
                    let msg = format!("[Operator guidance]: {notes}");
                    ev.result_mut().content.push(ToolResultContent::text(msg));
                }
            }
        });
    }

    // In-loop read/search budget: keep strictly below Strands turn limit (max_turns + 4)
    // so single-call-per-turn workers always receive SETTLEMENT_WRAPUP_PROMPT with turns
    // remaining to write back confirmed findings and facts.
    let max_read_calls = max_turns.clamp(4, 12) as usize;
    let read_calls = Arc::new(AtomicUsize::new(0));
    let read_calls_hook = read_calls.clone();
    agent.add_hook(move |ev: &mut BeforeToolCallEvent| {
        let name = ev.tool_use().name.as_str();
        if !matches!(name, "record_finding" | "record_fact" | "record_asset") {
            let count = read_calls_hook.fetch_add(1, Ordering::SeqCst) + 1;
            if count > max_read_calls {
                ev.set_cancel(SETTLEMENT_WRAPUP_PROMPT);
            }
        }
    });

    let projection =
        build_worker_projection(store, run_id, &intent.scope_paths).unwrap_or_default();
    let proj_block = if projection.is_empty() {
        String::new()
    } else {
        format!(
            "\n\nDo not duplicate the findings recorded below or re-test verified guards.\n{}",
            frame_untrusted(nonce, "prior_context", &projection)
        )
    };
    let scope = frame_untrusted(nonce, "scope_paths", &intent.scope_paths);
    let prompt = format!(
        "Intent #{}: {}\nScope paths:\n{scope}\nRationale: {}{proj_block}\n\nInvestigate this intent thoroughly (you have {max_read_calls} read/search calls before write-back), falsify before reporting, record each verified finding (with counterevidence) immediately as you confirm it, and record guard_verified facts (naming any untested_dimensions) for defenses that hold.",
        intent.node_id, intent.summary, intent.rationale
    );
    let opts = InvokeOptions {
        limits: Some(InvokeLimits {
            turns: Some(max_turns + 4),
            ..Default::default()
        }),
        ..Default::default()
    };
    let res = tokio::time::timeout(WORKER_TIME_LIMIT, agent.invoke_with(prompt, opts)).await;
    let _ = agent.shutdown().await;
    // Findings and facts are written as they are recorded, so stopping here keeps them.
    let Ok(res) = res else {
        model.give_up(&meter);
        let usage = meter.usage();
        let msg = format!("time limit reached after {}s", WORKER_TIME_LIMIT.as_secs());
        let _ = log_activity_with_usage(
            store,
            run_id,
            intent.node_id,
            worker_name,
            "worker_stop",
            "time_limit",
            "",
            true,
            &msg,
            usage,
        );
        let _ = set_intent_state(store, intent.node_id, "exhausted", worker_name);
        return Ok(usage);
    };

    match res {
        Ok(r) => {
            let usage = meter.usage();
            let reason = r.stop_reason();
            let cancelled = is_worker_cancelled(live, worker_name);
            let final_state = match reason {
                _ if cancelled => "stopped",
                _ if meter.cut_off() => "exhausted",
                StopReason::EndTurn | StopReason::StopSequence => "done",
                StopReason::Refusal
                | StopReason::ContentFiltered
                | StopReason::GuardrailIntervened => "blocked",
                _ => "exhausted",
            };
            // A worker that ended with the run did not finish its check.
            let ended_by = match live.as_ref().map(|l| l.lock().is_ok_and(|s| s.cancel_run)) {
                Some(true) => "run_stopped",
                _ if meter.cut_off() && !cancelled => "run_limit",
                _ => "",
            };
            let _ = log_activity_with_usage(
                store,
                run_id,
                intent.node_id,
                worker_name,
                "worker_stop",
                ended_by,
                "",
                final_state == "blocked",
                &if cancelled {
                    "cancelled_by_user".to_owned()
                } else {
                    format!("{reason:?}")
                },
                usage,
            );
            let _ = set_intent_state(store, intent.node_id, final_state, worker_name);
            Ok(usage)
        }
        Err(err) => {
            let msg = err.to_string();
            let _ = log_activity_with_usage(
                store,
                run_id,
                intent.node_id,
                worker_name,
                "worker_error",
                "",
                "",
                true,
                &msg,
                meter.usage(),
            );
            let _ = set_intent_state(store, intent.node_id, "blocked", worker_name);
            Err(format!("{worker_name} (intent #{}): {msg}", intent.node_id))
        }
    }
}
