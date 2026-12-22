use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use strands::hooks::BeforeToolCallEvent;
use strands::{Agent, InvokeLimits, InvokeOptions, ToolError, tools};

use crate::governance::frame_untrusted;
use crate::investigation::budget::MeteredModel;
use crate::investigation::prompts::PASTA_THREAT_MODEL_PROMPT;
use crate::investigation::repo::{build_graph_overview, insert_digest, log_activity_with_usage};
use crate::investigation::tools_common::{
    attach_activity_hooks, extract_usage, read_repo_slice, run_ast_search, run_text_search,
};
use crate::investigation::{LiveHandle, TokenUsage};
use crate::platform::Store;
use crate::surface::SymbolIndex;

const MAX_THREAT_MODEL_CHARS: usize = 4500;
const MAX_THREAT_MODEL_READS: usize = 6;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ThreatModelMode {
    #[default]
    None,
    Pasta,
}

impl ThreatModelMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Pasta => "pasta",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "none" | "off" => Ok(Self::None),
            "pasta" => Ok(Self::Pasta),
            other => Err(format!(
                "unknown --threat-model '{other}': expected pasta or none"
            )),
        }
    }
}

struct ThreatModelTools {
    repo_root: PathBuf,
    files: Vec<String>,
    nonce: String,
    saved: Arc<Mutex<Option<String>>>,
}

#[tools]
impl ThreatModelTools {
    /// List repository files, optionally filtered by a path substring.
    #[tool]
    async fn list_files(&self, prefix: Option<String>) -> Result<String, ToolError> {
        let filter = prefix.unwrap_or_default();
        let matched: Vec<&str> = self
            .files
            .iter()
            .filter(|f| filter.is_empty() || f.contains(&filter))
            .take(200)
            .map(String::as_str)
            .collect();
        Ok(frame_untrusted(
            &self.nonce,
            "list_files",
            &matched.join("\n"),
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

    /// Search structurally with tree-sitter AST patterns (pass path_prefix to scope).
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
            None,
        )
        .map_err(ToolError::msg)
    }

    /// Search for a case-insensitive text needle across indexed repository files.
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
            None,
        )
        .map_err(ToolError::msg)
    }

    /// Save the compact, code-grounded threat model digest for the Planner.
    #[tool]
    async fn save_threat_model(&self, content: String) -> Result<String, ToolError> {
        let trimmed = content.trim();
        if trimmed.is_empty() {
            return Err(ToolError::msg("threat model content must not be empty"));
        }
        let capped: String = trimmed.chars().take(MAX_THREAT_MODEL_CHARS).collect();
        if let Ok(mut guard) = self.saved.lock() {
            *guard = Some(capped);
        }
        Ok("saved threat model digest".to_owned())
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_threat_model(
    store: &Store,
    repo_root: &Path,
    model: MeteredModel,
    files: &[String],
    symbols: &SymbolIndex,
    submodules: &[String],
    nonce: &str,
    live: &Option<LiveHandle>,
    run_id: i64,
    target_id: i64,
    goal_node_id: i64,
    goal: &str,
    mode: ThreatModelMode,
) -> Result<TokenUsage, String> {
    let sys_prompt = match mode {
        ThreatModelMode::None => return Ok(TokenUsage::default()),
        ThreatModelMode::Pasta => PASTA_THREAT_MODEL_PROMPT,
    };

    let saved = Arc::new(Mutex::new(None::<String>));
    let tools = Arc::new(ThreatModelTools {
        repo_root: repo_root.to_path_buf(),
        files: files.to_vec(),
        nonce: nonce.to_owned(),
        saved: saved.clone(),
    });

    let mut agent = Agent::builder()
        .model(model.model())
        .printer(false)
        .system_prompt(sys_prompt)
        .tools(tools.tools())
        .build()
        .map_err(|e| format!("cannot build threat-model agent: {e}"))?;
    model.attach(&mut agent);
    attach_activity_hooks(
        &mut agent,
        store,
        live,
        run_id,
        goal_node_id,
        "threat-model",
    );

    let read_calls = Arc::new(AtomicUsize::new(0));
    let read_calls_hook = read_calls.clone();
    agent.add_hook(move |ev: &mut BeforeToolCallEvent| {
        if ev.tool_use().name.as_str() != "save_threat_model" {
            let count = read_calls_hook.fetch_add(1, Ordering::SeqCst) + 1;
            if count > MAX_THREAT_MODEL_READS {
                ev.set_cancel(
                    "Read budget reached for threat modeling. Immediately call save_threat_model with your compact, code-grounded threat model.",
                );
            }
        }
    });

    let overview = build_graph_overview(store, target_id, run_id, symbols, submodules)?;
    let overview = frame_untrusted(nonce, "graph_overview", &overview);
    let prompt = format!(
        "Goal: {goal}\n\n{overview}\n\nInspect at most {MAX_THREAT_MODEL_READS} key files/patterns, then call save_threat_model with a compact (under 600 words), code-grounded threat model."
    );
    let opts = InvokeOptions {
        limits: Some(InvokeLimits {
            turns: Some(MAX_THREAT_MODEL_READS as u64 + 4),
            ..Default::default()
        }),
        ..Default::default()
    };
    let res = agent.invoke_with(prompt, opts).await;
    let _ = agent.shutdown().await;

    let agent_res = res.map_err(|e| format!("threat-model pass failed: {e}"))?;
    let usage = extract_usage(&agent_res);
    let _ = log_activity_with_usage(
        store,
        run_id,
        goal_node_id,
        "threat_model",
        "threat_model_stop",
        "",
        "",
        false,
        &format!("{} {:?}", mode.as_str(), agent_res.stop_reason()),
        usage,
    );

    let text = saved.lock().ok().and_then(|g| g.clone()).or_else(|| {
        let fallback = agent_res.to_string().trim().to_owned();
        if fallback.is_empty() {
            None
        } else {
            Some(fallback.chars().take(MAX_THREAT_MODEL_CHARS).collect())
        }
    });
    if let Some(body) = text {
        let payload = serde_json::json!({
            "mode": mode.as_str(),
            "content": body,
        })
        .to_string();
        let _ = insert_digest(store, run_id, goal_node_id, mode.as_str(), &payload)?;
    }

    Ok(usage)
}
