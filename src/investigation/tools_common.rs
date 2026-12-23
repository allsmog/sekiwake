use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::Deserialize;
use strands::hooks::{AfterToolCallEvent, BeforeToolCallEvent};
use strands::types::ToolResultContent;
use strands::{Agent, AgentResult, InvokeLimits, InvokeOptions, StopReason};

use crate::finding::FindingRecord;
use crate::governance::{
    confine_indexed, confine_path, frame_untrusted, redact_json, redact_secrets,
};
use crate::investigation::budget::{AgentMeter, MeteredModel, split_usage};
use crate::investigation::repo::log_activity;
use crate::investigation::{LiveHandle, TokenUsage, update_live};
use crate::platform::Store;
use crate::surface::ast_search;

const MAX_READ_BYTES: usize = 16 * 1024;
const MAX_SEARCH_BYTES: usize = 16 * 1024;
const MAX_SEARCH_HITS: usize = 50;
const MAX_SPILL_HITS: usize = 400;
const MAX_SPILL_BYTES: usize = 256 * 1024;
const MAX_SEARCH_LINE_CHARS: usize = 240;
const MAX_SEARCH_FILE_BYTES: u64 = 1024 * 1024;

pub(crate) fn extract_usage(res: &AgentResult) -> TokenUsage {
    res.metrics()
        .map(|m| split_usage(&m.accumulated_usage))
        .unwrap_or_default()
}

/// Wall-clock limit for one question, so a call that never answers cannot hold back the rest of
/// the run. A slow local model can need many minutes. Unit tests use a short one.
const ANSWER_TIME_LIMIT: Duration = Duration::from_secs(if cfg!(test) { 3 } else { 1800 });

/// Sends one prompt without tools and parses the JSON reply. The meter holds what the provider
/// reported, for a failed call too, and whether the run limit refused the call.
pub(crate) async fn ask_json<T: for<'de> Deserialize<'de>>(
    model: &MeteredModel,
    system_prompt: &str,
    prompt: String,
) -> (Result<T, String>, AgentMeter) {
    let built = Agent::builder()
        .model(model.model())
        .printer(false)
        .system_prompt(system_prompt)
        .build();
    let mut agent = match built {
        Ok(agent) => agent,
        Err(e) => return (Err(format!("could not start: {e}")), AgentMeter::default()),
    };
    let meter = model.attach(&mut agent);
    let opts = InvokeOptions {
        limits: Some(InvokeLimits {
            turns: Some(1),
            ..Default::default()
        }),
        ..Default::default()
    };
    let res = tokio::time::timeout(ANSWER_TIME_LIMIT, agent.invoke_with(prompt, opts)).await;
    let _ = agent.shutdown().await;
    if res.is_err() {
        model.give_up(&meter);
    }
    let reply = match res {
        _ if meter.cut_off() => Err("was refused at the run limit".to_owned()),
        Ok(Ok(res)) => parse_json_loose(&res.to_string()).ok_or_else(|| match res.stop_reason() {
            StopReason::EndTurn => "returned unparseable JSON".to_owned(),
            other => format!("ended without a usable answer ({other:?})"),
        }),
        Ok(Err(e)) => Err(format!("failed: {e}")),
        Err(_) => Err(format!(
            "got no full answer in {}s",
            ANSWER_TIME_LIMIT.as_secs()
        )),
    };
    (reply, meter)
}

pub(crate) fn parse_json_loose<T: for<'de> Deserialize<'de>>(raw: &str) -> Option<T> {
    let trimmed = raw.trim();
    if let Ok(v) = serde_json::from_str::<T>(trimmed) {
        return Some(v);
    }
    // Try extracting outermost `{ ... }` or `[ ... ]` block.
    for (open, close) in [('{', '}'), ('[', ']')] {
        if let (Some(s), Some(e)) = (trimmed.find(open), trimmed.rfind(close))
            && e > s
            && let Ok(v) = serde_json::from_str::<T>(&trimmed[s..=e])
        {
            return Some(v);
        }
    }
    None
}

pub(crate) fn attach_activity_hooks(
    agent: &mut Agent,
    store: &Store,
    live: &Option<LiveHandle>,
    run_id: i64,
    node_id: i64,
    worker: &str,
) {
    let store_before = store.clone();
    let live_before = live.clone();
    let worker_before = worker.to_owned();
    agent.add_hook(move |ev: &mut BeforeToolCallEvent| {
        let tu = ev.tool_use();
        let detail = redact_json(&tu.input).to_string();
        let _ = log_activity(
            &store_before,
            run_id,
            node_id,
            &worker_before,
            "tool_use",
            &tu.name,
            &tu.tool_use_id,
            false,
            &detail,
        );
        update_live(&live_before, |s| {
            s.tool_calls += 1;
            let short: String = detail.chars().take(90).collect();
            s.recent_activity
                .push(format!("[{worker_before}] {} {short}", tu.name));
            if s.recent_activity.len() > 40 {
                s.recent_activity.remove(0);
            }
        });
    });

    let store_after = store.clone();
    let worker_after = worker.to_owned();
    agent.add_hook(move |ev: &mut AfterToolCallEvent| {
        let tu = ev.tool_use();
        let res = ev.result();
        let is_err = format!("{:?}", res.status)
            .to_ascii_lowercase()
            .contains("error");
        let err_detail = if is_err {
            res.content
                .iter()
                .find_map(|c| match c {
                    ToolResultContent::Text(tb) => {
                        Some(tb.text.chars().take(240).collect::<String>())
                    }
                    _ => None,
                })
                .unwrap_or_default()
        } else {
            String::new()
        };
        let _ = log_activity(
            &store_after,
            run_id,
            node_id,
            &worker_after,
            "tool_result",
            &tu.name,
            &tu.tool_use_id,
            is_err,
            &redact_secrets(&err_detail),
        );
    });
}

const FAIL_LOOP_THRESHOLD: usize = 3;

/// Deterministic fail-loop guard: tracks repeated
/// identical `(tool, input)` error failures (ignoring read-budget wrap-up refusals)
/// and blocks further identical retries once the threshold is reached.
pub(crate) fn attach_fail_loop_guard(agent: &mut Agent) {
    let counts: Arc<Mutex<HashMap<(String, String), usize>>> = Arc::new(Mutex::new(HashMap::new()));
    let pending_inputs: Arc<Mutex<HashMap<String, (String, String)>>> =
        Arc::new(Mutex::new(HashMap::new()));

    let counts_before = counts.clone();
    let pending_before = pending_inputs.clone();
    agent.add_hook(move |ev: &mut BeforeToolCallEvent| {
        let tu = ev.tool_use();
        let key = (tu.name.clone(), tu.input.to_string());
        if let Ok(mut p) = pending_before.lock() {
            p.insert(tu.tool_use_id.clone(), key.clone());
        }
        if let Ok(map) = counts_before.lock()
            && map.get(&key).copied().unwrap_or(0) >= FAIL_LOOP_THRESHOLD
        {
            ev.set_cancel(format!(
                "Fail-loop guard: tool '{}' already failed {FAIL_LOOP_THRESHOLD} times with identical arguments. Stop repeating this call and change arguments or move on.",
                tu.name
            ));
        }
    });

    agent.add_hook(move |ev: &mut AfterToolCallEvent| {
        let tu = ev.tool_use();
        let key = pending_inputs
            .lock()
            .ok()
            .and_then(|mut p| p.remove(&tu.tool_use_id))
            .unwrap_or_else(|| (tu.name.clone(), tu.input.to_string()));
        let res = ev.result();
        let is_err = format!("{:?}", res.status)
            .to_ascii_lowercase()
            .contains("error");
        let err_text = res
            .content
            .iter()
            .find_map(|c| match c {
                ToolResultContent::Text(tb) => Some(tb.text.as_str()),
                _ => None,
            })
            .unwrap_or("");
        // Never count budget wrap-up or fail-loop refusals as repeated tool errors.
        if err_text.contains("Read/search budget reached") || err_text.contains("Fail-loop guard:")
        {
            return;
        }
        if let Ok(mut map) = counts.lock() {
            if is_err {
                *map.entry(key).or_insert(0) += 1;
            } else {
                map.remove(&key);
            }
        }
    });
}

/// Resolves a repository path only when this run indexed it. Ignored and hidden
/// files (`.env`, `.git/config`, private keys) must never reach the model
/// provider or the database, however the model spells the path.
pub(crate) fn indexed_path(
    repo_root: &Path,
    files: &[String],
    file_path: &str,
) -> Result<PathBuf, String> {
    let abs = confine_path(repo_root, file_path)?;
    let root = confine_path(repo_root, "")?;
    let rel = abs.strip_prefix(&root).unwrap_or(&abs).to_string_lossy();
    if files.iter().any(|f| *f == rel) {
        return Ok(abs);
    }
    Err(format!(
        "'{file_path}' is not in the file index for this run (ignored by .gitignore, in a hidden directory, or not a regular file). \
         It may hold local secrets, so it stays on this machine. Use a path shown by a file listing or a search."
    ))
}

/// A finding as prompt text. Its words and its path come from the repository or from
/// a model that read it, so all of them stay inside one frame.
pub(crate) fn frame_finding(nonce: &str, f: &FindingRecord) -> String {
    let body = format!(
        "Class: {}\nTitle: {}\nLocation: {}:{}-{}\nSummary: {}\nCounterevidence: {}",
        f.vuln_class, f.name, f.file_path, f.line_start, f.line_end, f.summary, f.counterevidence
    );
    let framed = frame_untrusted(nonce, "finding", &body);
    format!("Finding #{} [{}]\n{framed}", f.id, f.severity)
}

pub(crate) fn read_repo_slice(
    repo_root: &Path,
    files: &[String],
    file_path: &str,
    line_start: Option<u32>,
    line_end: Option<u32>,
    nonce: &str,
) -> Result<String, String> {
    read_repo_lines(repo_root, files, file_path, line_start, line_end, nonce).map(|(text, _)| text)
}

/// `read_repo_slice`, plus the lines it returned after truncation as `(path, first, last)`.
#[allow(clippy::type_complexity)]
pub(crate) fn read_repo_lines(
    repo_root: &Path,
    files: &[String],
    file_path: &str,
    line_start: Option<u32>,
    line_end: Option<u32>,
    nonce: &str,
) -> Result<(String, Option<(String, i64, i64)>), String> {
    let abs = indexed_path(repo_root, files, file_path)?;
    let content = fs::read_to_string(&abs).map_err(|e| format!("cannot read {file_path}: {e}"))?;
    let lines: Vec<&str> = content.lines().collect();
    let start = line_start.unwrap_or(1).max(1) as usize;
    let end = line_end
        .map(|e| e as usize)
        .unwrap_or(start + 199)
        .max(start)
        .min(lines.len());
    let mut out = String::new();
    let mut last = 0;
    if start <= lines.len() && start <= end {
        for (idx, line) in lines[start - 1..end].iter().enumerate() {
            use std::fmt::Write as _;
            let _ = writeln!(&mut out, "{}: {line}", start + idx);
            last = start + idx;
            if out.len() >= MAX_READ_BYTES {
                out.push_str("\n[truncated]");
                break;
            }
        }
    }
    let rel = repo_root
        .canonicalize()
        .ok()
        .and_then(|root| Some(abs.strip_prefix(root).ok()?.to_string_lossy().into_owned()));
    let read = rel
        .filter(|_| last > 0)
        .map(|rel| (rel.replace('\\', "/"), start as i64, last as i64));
    Ok((frame_untrusted(nonce, file_path, &out), read))
}

pub(crate) fn read_spill_slice(
    store: &Store,
    run_id: i64,
    spill_name: &str,
    line_start: Option<u32>,
    line_end: Option<u32>,
    nonce: &str,
) -> Result<String, String> {
    let content = store.read_spill(run_id, spill_name)?;
    let lines: Vec<&str> = content.lines().collect();
    let start = line_start.unwrap_or(1).max(1) as usize;
    let end = line_end
        .map(|e| e as usize)
        .unwrap_or(start + 149)
        .max(start)
        .min(lines.len());
    let mut out = format!("spill:{spill_name} (total {} lines)\n", lines.len());
    if start <= lines.len() && start <= end {
        for (idx, line) in lines[start - 1..end].iter().enumerate() {
            use std::fmt::Write as _;
            let _ = writeln!(&mut out, "{}: {line}", start + idx);
            if out.len() >= MAX_READ_BYTES {
                out.push_str("\n[truncated; pass a narrower line_start..line_end]");
                break;
            }
        }
    }
    Ok(frame_untrusted(nonce, "read_spill", out.trim_end()))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn run_ast_search(
    repo_root: &Path,
    files: &[String],
    lang: &str,
    pattern: &str,
    path_prefix: Option<&str>,
    limit: Option<u32>,
    nonce: &str,
    spill: Option<(&Store, i64)>,
) -> Result<String, String> {
    let inline_lim = limit
        .unwrap_or(MAX_SEARCH_HITS as u32)
        .min(MAX_SEARCH_HITS as u32) as usize;
    let fetch_lim = if spill.is_some() {
        MAX_SPILL_HITS.max(inline_lim)
    } else {
        inline_lim
    };
    let hits = ast_search(repo_root, files, lang, pattern, path_prefix, fetch_lim)?;
    let mut inline_out = String::new();
    let mut full_out = String::new();
    let mut overflowed = false;
    let mut total_lines = 0usize;
    for (idx, h) in hits.into_iter().enumerate() {
        let line = format!(
            "{}:{}-{}: {}\n",
            h.file_path,
            h.line_start,
            h.line_end,
            truncate_chars(&h.snippet, MAX_SEARCH_LINE_CHARS)
        );
        if full_out.len() + line.len() <= MAX_SPILL_BYTES {
            full_out.push_str(&line);
            total_lines += 1;
        }
        if !overflowed && idx < inline_lim && inline_out.len() + line.len() <= MAX_SEARCH_BYTES {
            inline_out.push_str(&line);
        } else {
            overflowed = true;
        }
    }
    if overflowed {
        if let Some((store, run_id)) = spill
            && let Ok(name) = store.write_spill(run_id, "ast_search", full_out.trim_end())
        {
            inline_out.push_str(&format!(
                "[persisted-output: full {total_lines} matches saved to spill '{name}'; call read_spill(name=\"{name}\", line_start=..., line_end=...) or narrow path_prefix]"
            ));
        } else {
            inline_out.push_str("[truncated]");
        }
    }
    Ok(frame_untrusted(nonce, "ast_search", inline_out.trim_end()))
}

pub(crate) fn run_text_search(
    repo_root: &Path,
    files: &[String],
    needle: &str,
    path_prefix: Option<&str>,
    nonce: &str,
    spill: Option<(&Store, i64)>,
) -> Result<String, String> {
    let query = needle.to_ascii_lowercase();
    if query.is_empty() {
        return Err("needle must not be empty".to_owned());
    }
    let prefix = path_prefix.unwrap_or("").trim().trim_start_matches('/');
    let mut inline_out = String::new();
    let mut full_out = String::new();
    let mut hit_count = 0usize;
    let mut files_scanned = 0usize;
    let mut overflowed = false;
    let max_collect = if spill.is_some() {
        MAX_SPILL_HITS
    } else {
        MAX_SEARCH_HITS
    };
    'files: for rel in files {
        if hit_count >= max_collect {
            break;
        }
        if !prefix.is_empty() && !rel.starts_with(prefix) && !rel.contains(prefix) {
            continue;
        }
        files_scanned += 1;
        let Ok(abs) = confine_indexed(repo_root, rel) else {
            continue;
        };
        let Ok(meta) = fs::metadata(&abs) else {
            continue;
        };
        if meta.len() > MAX_SEARCH_FILE_BYTES {
            continue;
        }
        let Ok(text) = fs::read_to_string(&abs) else {
            continue;
        };
        for (i, line) in text.lines().enumerate() {
            if line.to_ascii_lowercase().contains(&query) {
                let preview = truncate_chars(line.trim(), MAX_SEARCH_LINE_CHARS);
                let formatted = format!("{rel}:{}: {preview}\n", i + 1);
                if full_out.len() + formatted.len() <= MAX_SPILL_BYTES {
                    full_out.push_str(&formatted);
                }
                if !overflowed
                    && hit_count < MAX_SEARCH_HITS
                    && inline_out.len() + formatted.len() <= MAX_SEARCH_BYTES
                {
                    inline_out.push_str(&formatted);
                } else {
                    overflowed = true;
                }
                hit_count += 1;
                if hit_count >= max_collect {
                    break 'files;
                }
            }
        }
    }
    if overflowed {
        if let Some((store, run_id)) = spill
            && let Ok(name) = store.write_spill(run_id, "search_code", full_out.trim_end())
        {
            let total_lines = full_out.lines().count();
            inline_out.push_str(&format!(
                "[persisted-output: full {total_lines} matches saved to spill '{name}'; call read_spill(name=\"{name}\", line_start=..., line_end=...) or narrow path_prefix]"
            ));
        } else {
            inline_out.push_str("[truncated]");
        }
    } else if inline_out.is_empty() && !prefix.is_empty() && files_scanned == 0 {
        inline_out.push_str(&format!("No indexed files matched path_prefix '{prefix}'."));
    }
    Ok(frame_untrusted(nonce, "search_code", inline_out.trim_end()))
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    let mut chars = s.chars();
    let taken: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{taken}...")
    } else {
        taken
    }
}
