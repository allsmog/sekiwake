use std::fmt::Write as _;
use std::path::Path;

use rusqlite::params;
use serde::Serialize;

use crate::finding::{
    DetailedFinding, FindingQuality, FindingRecord, JudgeFinding, list_findings_detailed,
};
use crate::governance::{confine_path, redact_secrets};
use crate::platform::Store;
use crate::surface::{CoverageCounts, coverage_counts};

/// Policy for exported HTML reports: no script and no remote loads, only the
/// inline styles the report ships with.
pub const REPORT_CSP: &str =
    "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'";

/// Single-source proof/staleness line shared across CLI and report renderers.
pub fn format_quality_badge(q: &FindingQuality) -> String {
    let mut badge = format!("proof: {} | state: {}", q.proof_level, q.verification_state);
    if q.stale_on_disk {
        let _ = write!(badge, " (STALE: {})", q.staleness_reason);
    }
    if !q.disagreement.is_empty() {
        let _ = write!(badge, " | disagreement: {}", q.disagreement);
    }
    badge
}

pub fn to_judge_findings(records: &[FindingRecord]) -> Vec<JudgeFinding> {
    build_judge_findings(records, None)
}

/// Like `to_judge_findings`, but enriches `executed` findings with their bound
/// HTTP reproducer exchange summary from SQLite for verified findings.
pub fn to_judge_findings_with_store(store: &Store, records: &[FindingRecord]) -> Vec<JudgeFinding> {
    build_judge_findings(records, Some(store))
}

fn build_judge_findings(records: &[FindingRecord], store: Option<&Store>) -> Vec<JudgeFinding> {
    records
        .iter()
        .map(|f| {
            let loc = if f.file_path.is_empty() {
                String::new()
            } else {
                format!("{}:{}-{}", f.file_path, f.line_start, f.line_end)
            };
            let summary = if loc.is_empty() {
                f.summary.clone()
            } else {
                format!("[{}] {}: {}", f.vuln_class, loc, f.summary)
            };
            let mut poe_block = String::new();
            if f.proof_level == "executed"
                && let Some(st) = store
                && let Some(extra) = load_executed_poe_summary(st, f.id)
            {
                poe_block = format!("\nExecuted Proof:\n{extra}");
            }
            let report = if f.counterevidence.is_empty() {
                format!(
                    "Proof: {}\nLocation: {}{}\n\n{}",
                    f.proof_level, loc, poe_block, f.report_md
                )
            } else {
                format!(
                    "Proof: {}\nLocation: {}\nGuard check: {}{}\n\n{}",
                    f.proof_level, loc, f.counterevidence, poe_block, f.report_md
                )
            };
            JudgeFinding {
                id: f.id,
                name: truncate(&f.name, 200),
                severity: f.severity.clone(),
                summary: truncate(&summary, 600),
                report: truncate(&report, 2400),
            }
        })
        .collect()
}

fn load_executed_poe_summary(store: &Store, finding_id: i64) -> Option<String> {
    store
        .with_conn(|conn| {
            let (method, url, status, resp_sha): (String, String, i64, String) = conn
                .query_row(
                    "SELECT e.method, e.url, COALESCE(e.http_status, 0), COALESCE(e.resp_sha256, '')
                     FROM finding_evidence_bindings b
                     JOIN evidence_snapshots e ON e.id = b.snapshot_id
                     WHERE b.finding_id = ?1 AND e.kind = 'http_exchange' AND b.role = 'reproducer'
                     ORDER BY b.id DESC LIMIT 1",
                    params![finding_id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )
                .map_err(|e| e.to_string())?;
            let notes: String = conn
                .query_row(
                    "SELECT notes FROM finding_verifications
                     WHERE finding_id = ?1 AND verdict = 'reproduced'
                     ORDER BY id DESC LIMIT 1",
                    params![finding_id],
                    |r| r.get(0),
                )
                .unwrap_or_default();
            let resp_preview = if !resp_sha.is_empty() {
                let body = std::fs::read_to_string(store.blob_path(&resp_sha)).unwrap_or_default();
                redact_secrets(&body)
                    .chars()
                    .take(320)
                    .collect::<String>()
            } else {
                String::new()
            };
            Ok(format!(
                "- Request: {method} {url} -> HTTP {status}\n- Verdict: {notes}\n- Response excerpt: {resp_preview}"
            ))
        })
        .ok()
}

pub(crate) fn normalize_severity(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "critical" => "critical",
        "high" => "high",
        "medium" | "moderate" => "medium",
        "low" => "low",
        _ => "info",
    }
}

fn truncate(s: &str, max_chars: usize) -> String {
    s.chars().take(max_chars).collect()
}

struct ReportRunMeta {
    run_id: i64,
    target_id: i64,
    target_name: String,
    repo_path: String,
    goal: String,
    model: String,
    status: String,
    stop_reason: String,
    created_at: String,
    finished_at: String,
}

struct BoundArtifact {
    kind: String,
    role: String,
    note: String,
    method: String,
    url: String,
    http_status: Option<i64>,
    blob_sha256: String,
    resp_sha256: String,
    file_path: String,
    preview: String,
}

struct ScorecardRow {
    severity: &'static str,
    executed: usize,
    source_trace: usize,
    signal_only: usize,
    total: usize,
}

struct ReportData {
    meta: ReportRunMeta,
    coverage: CoverageCounts,
    findings: Vec<DetailedFinding>,
    artifacts: Vec<Vec<BoundArtifact>>,
    scorecard: Vec<ScorecardRow>,
    excluded_false_positives: usize,
    fixed_count: usize,
    stale_count: usize,
    executed_count: usize,
    possible_duplicate_count: usize,
}

/// Says that the target repository's own review rules shaped the plan, when they did.
pub(crate) fn repo_rules_notice(store: &Store, run_id: i64) -> Option<String> {
    let sql = "SELECT detail FROM activity WHERE run_id = ?1 AND kind = 'repo_rules' LIMIT 1";
    let read = |c: &rusqlite::Connection| {
        c.query_row(sql, [run_id], |r| r.get(0))
            .map_err(|e| e.to_string())
    };
    store.with_conn(read).ok()
}

fn load_report_data(store: &Store, run_id: i64) -> Result<ReportData, String> {
    let meta = store.with_conn(|conn| {
        conn.query_row(
            "SELECT r.id, r.target_id, t.name, t.repo_path, r.goal, r.model, r.status,
                    r.stop_reason, r.created_at, COALESCE(r.finished_at, '')
             FROM runs r
             JOIN targets t ON t.id = r.target_id
             WHERE r.id = ?1",
            params![run_id],
            |r| {
                Ok(ReportRunMeta {
                    run_id: r.get(0)?,
                    target_id: r.get(1)?,
                    target_name: r.get(2)?,
                    repo_path: r.get(3)?,
                    goal: r.get(4)?,
                    model: r.get(5)?,
                    status: r.get(6)?,
                    stop_reason: r.get(7)?,
                    created_at: r.get(8)?,
                    finished_at: r.get(9)?,
                })
            },
        )
        .map_err(|_| format!("run #{run_id} not found"))
    })?;

    let coverage = coverage_counts(store, meta.target_id, run_id)?;
    let all_findings = list_findings_detailed(store, run_id)?;
    let excluded_false_positives = all_findings
        .iter()
        .filter(|f| f.status == "false_positive")
        .count();
    let findings: Vec<DetailedFinding> = all_findings
        .into_iter()
        .filter(|f| f.status != "false_positive")
        .collect();

    let mut scorecard = Vec::with_capacity(5);
    for sev in ["critical", "high", "medium", "low", "info"] {
        let mut executed = 0usize;
        let mut source_trace = 0usize;
        let mut signal_only = 0usize;
        for f in &findings {
            if f.severity == sev {
                match f.proof_level.as_str() {
                    "executed" => executed += 1,
                    "signal_only" => signal_only += 1,
                    _ => source_trace += 1,
                }
            }
        }
        let total = executed + source_trace + signal_only;
        scorecard.push(ScorecardRow {
            severity: sev,
            executed,
            source_trace,
            signal_only,
            total,
        });
    }

    let fixed_count = findings.iter().filter(|f| f.status == "fixed").count();
    let stale_count = findings.iter().filter(|f| f.quality.stale_on_disk).count();
    let executed_count = findings
        .iter()
        .filter(|f| f.proof_level == "executed")
        .count();

    let possible_duplicate_count = findings
        .iter()
        .filter(|f| f.possible_duplicate_of.is_some())
        .count();

    let mut artifacts = Vec::with_capacity(findings.len());
    for f in &findings {
        artifacts.push(load_bound_artifacts(store, f.id));
    }

    Ok(ReportData {
        meta,
        coverage,
        findings,
        artifacts,
        scorecard,
        excluded_false_positives,
        fixed_count,
        stale_count,
        executed_count,
        possible_duplicate_count,
    })
}

fn load_bound_artifacts(store: &Store, finding_id: i64) -> Vec<BoundArtifact> {
    store
        .with_conn(|conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT e.kind, b.role, b.note, e.method, e.url, e.http_status,
                            e.req_head, e.resp_head, e.blob_sha256, e.resp_sha256, e.file_path
                     FROM finding_evidence_bindings b
                     JOIN evidence_snapshots e ON e.id = b.snapshot_id
                     WHERE b.finding_id = ?1 AND e.kind IN ('http_exchange', 'twin_log')
                     ORDER BY b.position ASC, b.id ASC
                     LIMIT 8",
                )
                .map_err(|e| e.to_string())?;
            let rows = stmt
                .query_map(params![finding_id], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, Option<i64>>(5)?,
                        r.get::<_, String>(6)?,
                        r.get::<_, String>(7)?,
                        r.get::<_, String>(8)?,
                        r.get::<_, String>(9)?,
                        r.get::<_, String>(10)?,
                    ))
                })
                .map_err(|e| e.to_string())?;
            let mut out = Vec::new();
            for row in rows.flatten() {
                let (
                    kind,
                    role,
                    note,
                    method,
                    url,
                    http_status,
                    req_head,
                    resp_head,
                    blob_sha256,
                    resp_sha256,
                    file_path,
                ) = row;
                let preview = if kind == "http_exchange" {
                    let mut p = String::new();
                    if !req_head.trim().is_empty() {
                        p.push_str(req_head.trim());
                        p.push('\n');
                    }
                    if !resp_head.trim().is_empty() {
                        p.push_str(resp_head.trim());
                        p.push('\n');
                    }
                    if !resp_sha256.is_empty() {
                        let body = std::fs::read_to_string(store.blob_path(&resp_sha256))
                            .unwrap_or_default();
                        if !body.trim().is_empty() {
                            p.push('\n');
                            p.push_str(body.trim());
                        }
                    }
                    redact_secrets(&p).chars().take(800).collect()
                } else if kind == "twin_log" && !blob_sha256.is_empty() {
                    std::fs::read_to_string(store.blob_path(&blob_sha256))
                        .unwrap_or_default()
                        .chars()
                        .take(800)
                        .collect()
                } else {
                    String::new()
                };
                out.push(BoundArtifact {
                    kind,
                    role,
                    note,
                    method,
                    url,
                    http_status,
                    blob_sha256,
                    resp_sha256,
                    file_path,
                    preview,
                });
            }
            Ok(out)
        })
        .unwrap_or_default()
}

/// One saved request and its answer, bound to a finding.
#[derive(Debug, Clone, Serialize)]
pub struct HttpExchange {
    pub snapshot_id: String,
    pub role: String,
    pub note: String,
    pub position: i64,
    pub method: String,
    pub url: String,
    pub http_status: i64,
    pub req_head: String,
    pub resp_head: String,
    pub blob_sha256: String,
    pub blob_len: i64,
    pub resp_sha256: String,
    pub resp_len: i64,
    pub req_body_preview: String,
    pub resp_body_preview: String,
    pub captured_at: String,
}

/// The saved output of one offline proof run, bound to a finding.
#[derive(Debug, Clone, Serialize)]
pub struct TwinLog {
    pub snapshot_id: String,
    pub role: String,
    pub note: String,
    pub position: i64,
    pub recipe: String,
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub blob_sha256: String,
    pub blob_len: i64,
    pub log_preview: String,
    pub captured_at: String,
}

/// A proof recipe as it was saved with a verification.
#[derive(Debug, Clone)]
pub struct SavedSpec {
    pub mode: String,
    pub verdict: String,
    /// The recipe as JSON.
    pub spec: String,
    pub created_at: String,
}

/// Everything a view needs to show the proof of one finding and the code around it.
#[derive(Debug, Clone, Default, Serialize)]
pub struct ProofDetail {
    pub node_id: Option<i64>,
    pub http_exchanges: Vec<HttpExchange>,
    pub twin_logs: Vec<TwinLog>,
    pub context_before: Vec<String>,
    pub context_after: Vec<String>,
    pub context_start_line: i64,
    /// Newest first.
    #[serde(skip)]
    pub saved: Vec<SavedSpec>,
}

const MAX_HTTP_REQ_PREVIEW_CHARS: usize = 4096;
const MAX_HTTP_RESP_PREVIEW_CHARS: usize = 6144;
const MAX_TWIN_LOG_PREVIEW_CHARS: usize = 12_000;

pub(crate) fn read_blob_preview(store: &Store, sha256: &str, max_chars: usize) -> String {
    let trimmed = sha256.trim();
    if trimmed.len() < 2 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return String::new();
    }
    let Ok(raw) = std::fs::read(store.blob_path(trimmed)) else {
        return String::new();
    };
    let text = String::from_utf8_lossy(&raw);
    let mut out: String = text.chars().take(max_chars).collect();
    if text.chars().count() > max_chars {
        out.push_str("\n... [truncated]");
    }
    out
}

fn parse_twin_log_header(preview: &str) -> (Option<i32>, bool) {
    let mut exit_code = None;
    let mut timed_out = false;
    for line in preview.lines().take(6) {
        if let Some(rest) = line.strip_prefix("exit_code=") {
            exit_code = rest.trim().parse::<i32>().ok();
        } else if let Some(rest) = line.strip_prefix("timed_out=") {
            timed_out = rest.trim().eq_ignore_ascii_case("true");
        }
    }
    (exit_code, timed_out)
}

/// Up to three lines on each side of a finding, and the number of the first one. Empty
/// when the file changed since, because the saved lines would no longer fit between them.
fn load_code_context(repo_path: &str, f: &DetailedFinding) -> (Vec<String>, Vec<String>, i64) {
    let nothing = (Vec::new(), Vec::new(), f.line_start.max(1));
    if f.quality.stale_on_disk || repo_path.is_empty() || f.file_path.is_empty() || f.line_start < 1
    {
        return nothing;
    }
    let src = confine_path(Path::new(repo_path), &f.file_path)
        .and_then(|abs| std::fs::read_to_string(abs).map_err(|e| e.to_string()))
        .unwrap_or_default();
    let lines: Vec<&str> = src.lines().collect();
    if lines.is_empty() {
        return nothing;
    }
    let start = (f.line_start as usize).min(lines.len());
    let end = (f.line_end.max(f.line_start) as usize).min(lines.len());
    let first = start.saturating_sub(3).max(1);
    let owned = |part: &[&str]| part.iter().map(|l| (*l).to_owned()).collect();
    (
        owned(&lines[first - 1..start - 1]),
        owned(&lines[end..(end + 3).min(lines.len())]),
        first as i64,
    )
}

/// Loads the proof of one finding. Every view shows a proof from this.
pub fn load_proof_detail(
    store: &Store,
    f: &DetailedFinding,
    repo_path: &str,
) -> Result<ProofDetail, String> {
    let mut proof = store.with_conn(|conn| {
        let failed = |e: rusqlite::Error| format!("cannot load the proof of #{}: {e}", f.id);
        let http_exchanges = conn
            .prepare(
                "SELECT b.role, b.note, b.position,
                        e.id, e.method, e.url, COALESCE(e.http_status, 0),
                        e.req_head, e.resp_head,
                        e.blob_sha256, e.blob_len, e.resp_sha256, e.resp_len,
                        e.captured_at
                 FROM finding_evidence_bindings b
                 JOIN evidence_snapshots e ON e.id = b.snapshot_id
                 WHERE b.finding_id = ?1 AND e.kind = 'http_exchange'
                 ORDER BY b.position ASC, b.id ASC",
            )
            .map_err(failed)?
            .query_map(params![f.id], |r| {
                Ok(HttpExchange {
                    role: r.get(0)?,
                    note: r.get(1)?,
                    position: r.get(2)?,
                    snapshot_id: r.get(3)?,
                    method: r.get(4)?,
                    url: r.get(5)?,
                    http_status: r.get(6)?,
                    req_head: r.get(7)?,
                    resp_head: r.get(8)?,
                    blob_sha256: r.get(9)?,
                    blob_len: r.get(10)?,
                    resp_sha256: r.get(11)?,
                    resp_len: r.get(12)?,
                    req_body_preview: String::new(),
                    resp_body_preview: String::new(),
                    captured_at: r.get(13)?,
                })
            })
            .map_err(failed)?
            .flatten()
            .collect();
        let twin_logs = conn
            .prepare(
                "SELECT b.role, b.note, b.position,
                        e.id, e.file_path, e.blob_sha256, e.blob_len, e.captured_at
                 FROM finding_evidence_bindings b
                 JOIN evidence_snapshots e ON e.id = b.snapshot_id
                 WHERE b.finding_id = ?1 AND e.kind = 'twin_log'
                 ORDER BY b.position ASC, b.id ASC",
            )
            .map_err(failed)?
            .query_map(params![f.id], |r| {
                Ok(TwinLog {
                    role: r.get(0)?,
                    note: r.get(1)?,
                    position: r.get(2)?,
                    snapshot_id: r.get(3)?,
                    recipe: r.get(4)?,
                    exit_code: None,
                    timed_out: false,
                    blob_sha256: r.get(5)?,
                    blob_len: r.get(6)?,
                    log_preview: String::new(),
                    captured_at: r.get(7)?,
                })
            })
            .map_err(failed)?
            .flatten()
            .collect();
        let saved = conn
            .prepare(
                "SELECT mode, verdict, twin_spec, created_at
                 FROM finding_verifications
                 WHERE finding_id = ?1 AND twin_spec IS NOT NULL
                   AND twin_spec != '' AND twin_spec != '{}'
                 ORDER BY id DESC",
            )
            .map_err(failed)?
            .query_map(params![f.id], |r| {
                Ok(SavedSpec {
                    mode: r.get(0)?,
                    verdict: r.get(1)?,
                    spec: r.get(2)?,
                    created_at: r.get(3)?,
                })
            })
            .map_err(failed)?
            .flatten()
            .collect();
        let node_id = conn
            .query_row(
                "SELECT node_id FROM findings WHERE id = ?1",
                params![f.id],
                |r| r.get(0),
            )
            .ok()
            .flatten();
        Ok(ProofDetail {
            node_id,
            http_exchanges,
            twin_logs,
            saved,
            ..ProofDetail::default()
        })
    })?;
    for ex in &mut proof.http_exchanges {
        let body = |sha: &str, max| redact_secrets(&read_blob_preview(store, sha, max));
        ex.req_body_preview = body(&ex.blob_sha256, MAX_HTTP_REQ_PREVIEW_CHARS);
        ex.resp_body_preview = body(&ex.resp_sha256, MAX_HTTP_RESP_PREVIEW_CHARS);
    }
    for log in &mut proof.twin_logs {
        log.log_preview = read_blob_preview(store, &log.blob_sha256, MAX_TWIN_LOG_PREVIEW_CHARS);
        (log.exit_code, log.timed_out) = parse_twin_log_header(&log.log_preview);
    }
    (
        proof.context_before,
        proof.context_after,
        proof.context_start_line,
    ) = load_code_context(repo_path, f);
    Ok(proof)
}

fn md_fence(content: &str) -> &'static str {
    if content.contains("```") {
        "````"
    } else {
        "```"
    }
}

/// Renders a shareable, deterministic Markdown security review report for `run_id`.
/// Excludes `false_positive` findings and includes a top scorecard banner, coverage,
/// staleness indicators, SHA-256 evidence digests, and bound proof excerpts.
pub fn to_markdown_report(store: &Store, run_id: i64) -> Result<String, String> {
    let data = load_report_data(store, run_id)?;
    let mut md = String::with_capacity(4096);

    let _ = writeln!(
        md,
        "# Sekiwake Security Review Report (Run #{})",
        data.meta.run_id
    );
    let _ = writeln!(md);
    let _ = writeln!(md, "## Scorecard Summary");
    let _ = writeln!(md);
    let _ = writeln!(md, "| Field | Value |");
    let _ = writeln!(md, "| --- | --- |");
    let _ = writeln!(md, "| Target | `{}` |", data.meta.target_name);
    let _ = writeln!(md, "| Repository | `{}` |", data.meta.repo_path);
    let _ = writeln!(md, "| Model | `{}` |", data.meta.model);
    let _ = writeln!(md, "| Run Status | `{}` |", data.meta.status);
    if data.meta.status != "completed" && !data.meta.stop_reason.is_empty() {
        let why = data.meta.stop_reason.replace(['|', '`', '\n'], " ");
        let _ = writeln!(md, "| Why It Is Incomplete | `{why}` |");
    }
    let _ = writeln!(
        md,
        "| Findings (Included) | {} ({} executed proof, {} fixed, {} stale on disk) |",
        data.findings.len(),
        data.executed_count,
        data.fixed_count,
        data.stale_count
    );
    let _ = writeln!(
        md,
        "| Possible Duplicates (Included) | {} |",
        data.possible_duplicate_count
    );
    let _ = writeln!(
        md,
        "| Excluded False Positives | {} |",
        data.excluded_false_positives
    );
    let _ = writeln!(
        md,
        "| Coverage | Entry points: {}/{} | Modules: {}/{} |",
        data.coverage.entry_points_audited,
        data.coverage.entry_points_total,
        data.coverage.modules_audited,
        data.coverage.modules_total
    );
    if let Some(notice) = repo_rules_notice(store, run_id) {
        let _ = writeln!(md, "| Repository Rules | {notice} |");
    }
    let _ = writeln!(md, "| Created | `{}` |", data.meta.created_at);
    if !data.meta.finished_at.is_empty() {
        let _ = writeln!(md, "| Finished | `{}` |", data.meta.finished_at);
    }
    let _ = writeln!(md);

    let _ = writeln!(md, "### Severity x Proof Level");
    let _ = writeln!(md);
    let _ = writeln!(
        md,
        "| Severity | Executed | Source Trace | Signal Only | Total |"
    );
    let _ = writeln!(md, "| --- | ---: | ---: | ---: | ---: |");
    for row in &data.scorecard {
        let _ = writeln!(
            md,
            "| {} | {} | {} | {} | {} |",
            row.severity, row.executed, row.source_trace, row.signal_only, row.total
        );
    }
    let _ = writeln!(md);

    let _ = writeln!(md, "## Findings");
    let _ = writeln!(md);
    if data.findings.is_empty() {
        let _ = writeln!(
            md,
            "No active findings in run #{} (excluded false positives: {}).",
            data.meta.run_id, data.excluded_false_positives
        );
        return Ok(md);
    }

    for (f, arts) in data.findings.iter().zip(&data.artifacts) {
        write_finding_markdown(&mut md, f, arts);
    }

    Ok(md)
}

/// One finding as Markdown, the same text the run report has for it.
pub fn to_markdown_finding(store: &Store, f: &DetailedFinding) -> String {
    let mut md = String::new();
    write_finding_markdown(&mut md, f, &load_bound_artifacts(store, f.id));
    md
}

fn write_finding_markdown(md: &mut String, f: &DetailedFinding, arts: &[BoundArtifact]) {
    let loc = if f.file_path.is_empty() {
        "n/a".to_owned()
    } else {
        format!("{}:{}-{}", f.file_path, f.line_start, f.line_end)
    };
    let _ = writeln!(
        md,
        "### #{} [{}] {}",
        f.id,
        f.severity.to_ascii_uppercase(),
        f.name
    );
    let _ = writeln!(md);
    let _ = writeln!(md, "- **Class:** `{}`", f.vuln_class);
    let _ = writeln!(md, "- **Status:** `{}`", f.status);
    let _ = writeln!(md, "- **Quality:** {}", format_quality_badge(&f.quality));
    let _ = writeln!(md, "- **Location:** `{loc}`");
    if let Some(earlier) = f.possible_duplicate_of {
        let _ = writeln!(md, "- **Possible duplicate of:** #{earlier}");
    }
    if !f.blob_sha256.is_empty() {
        let _ = writeln!(md, "- **Code Slice SHA-256:** `{}`", f.blob_sha256);
    }
    if !f.worker.is_empty() {
        let _ = writeln!(md, "- **Worker:** `{}`", f.worker);
    }
    if f.quality.stale_on_disk {
        let _ = writeln!(
            md,
            "- **Staleness Warning:** {}",
            f.quality.staleness_reason
        );
    }
    let _ = writeln!(md);
    let _ = writeln!(md, "**Summary:** {}", f.summary);
    if !f.counterevidence.trim().is_empty() {
        let _ = writeln!(md);
        let _ = writeln!(md, "**Guard Check:** {}", f.counterevidence);
    }
    if !f.report_md.trim().is_empty() {
        let _ = writeln!(md);
        let _ = writeln!(md, "{}", f.report_md.trim());
    }
    if !f.code_slice.trim().is_empty() {
        let fence = md_fence(&f.code_slice);
        let _ = writeln!(md);
        let _ = writeln!(md, "**Code Evidence (`{loc}`):**");
        let _ = writeln!(md, "{fence}");
        let _ = writeln!(md, "{}", f.code_slice.trim_end());
        let _ = writeln!(md, "{fence}");
    }

    if !arts.is_empty() {
        let _ = writeln!(md);
        let _ = writeln!(md, "**Bound Proof Artifacts:**");
        for a in arts {
            if a.kind == "http_exchange" {
                let _ = writeln!(
                    md,
                    "- `{}` ({}, {}): `{} {}` -> HTTP {} | req SHA-256: `{}` | resp SHA-256: `{}`",
                    a.kind,
                    a.role,
                    a.note,
                    a.method,
                    a.url,
                    a.http_status.unwrap_or(0),
                    a.blob_sha256,
                    a.resp_sha256
                );
            } else {
                let _ = writeln!(
                    md,
                    "- `{}` ({}, {}): recipe `{}` | log SHA-256: `{}`",
                    a.kind, a.role, a.note, a.file_path, a.blob_sha256
                );
            }
            if !a.preview.trim().is_empty() {
                let fence = md_fence(&a.preview);
                let _ = writeln!(md, "{fence}");
                let _ = writeln!(md, "{}", a.preview.trim_end());
                let _ = writeln!(md, "{fence}");
            }
        }
    }

    if !f.verifications.is_empty() {
        let _ = writeln!(md);
        let _ = writeln!(md, "**Verification History:**");
        for v in &f.verifications {
            let _ = writeln!(
                md,
                "- `{}` [{}] ({}): {}",
                v.mode, v.verdict, v.created_at, v.notes
            );
        }
    }
    let _ = writeln!(md);
}

fn escape_html(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Renders a standalone, print-to-PDF-ready HTML security review report for `run_id`.
/// Excludes `false_positive` findings, escapes all untrusted repository content,
/// and includes a scorecard banner, coverage metrics, staleness flags, and SHA-256 digests.
pub fn to_html_report(store: &Store, run_id: i64) -> Result<String, String> {
    let data = load_report_data(store, run_id)?;
    let mut html = String::with_capacity(8192);

    let title = format!(
        "Sekiwake Security Review Report - Run #{} ({})",
        data.meta.run_id, data.meta.target_name
    );

    let _ = writeln!(html, "<!DOCTYPE html>");
    let _ = writeln!(html, "<html lang=\"en\">");
    let _ = writeln!(html, "<head>");
    let _ = writeln!(html, "<meta charset=\"utf-8\">");
    let _ = writeln!(
        html,
        "<meta http-equiv=\"Content-Security-Policy\" content=\"{REPORT_CSP}\">"
    );
    let _ = writeln!(
        html,
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
    );
    let _ = writeln!(html, "<title>{}</title>", escape_html(&title));
    html.push_str(
        "<style>\
:root{--bg:#f8fafc;--card:#ffffff;--ink:#0f172a;--muted:#475569;--border:#e2e8f0;--code-bg:#f1f5f9;\
--crit:#b91c1c;--crit-bg:#fee2e2;--high:#c2410c;--high-bg:#ffedd5;--med:#a16207;--med-bg:#fef9c3;\
--low:#1d4ed8;--low-bg:#dbeafe;--info:#475569;--info-bg:#e2e8f0;--ok:#15803d;--ok-bg:#dcfce7;\
--warn:#b45309;--warn-bg:#fef3c7;}\
*{box-sizing:border-box;}\
body{margin:0;padding:28px;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;\
background:var(--bg);color:var(--ink);line-height:1.5;}\
.wrap{max-width:1040px;margin:0 auto;}\
.banner{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:22px 24px;margin-bottom:20px;}\
.banner h1{margin:0 0 6px 0;font-size:22px;}\
.meta-line{color:var(--muted);font-size:13px;margin:4px 0;word-break:break-all;}\
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px;margin:16px 0;}\
.kpi{background:var(--bg);border:1px solid var(--border);border-radius:8px;padding:10px 12px;}\
.kpi .label{font-size:11px;text-transform:uppercase;letter-spacing:0.04em;color:var(--muted);}\
.kpi .val{font-size:20px;font-weight:700;margin-top:2px;}\
table{width:100%;border-collapse:collapse;font-size:13px;margin-top:10px;}\
th,td{border:1px solid var(--border);padding:7px 10px;text-align:left;}\
th{background:var(--code-bg);font-weight:600;}\
td.num,th.num{text-align:right;}\
.finding-card{background:var(--card);border:1px solid var(--border);border-radius:10px;padding:18px 20px;margin-bottom:16px;}\
.finding-head{display:flex;flex-wrap:wrap;align-items:center;gap:8px;margin-bottom:10px;}\
.finding-title{font-size:16px;font-weight:700;margin:0;}\
.pill{display:inline-block;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:0.03em;}\
.sev-critical{background:var(--crit-bg);color:var(--crit);}\
.sev-high{background:var(--high-bg);color:var(--high);}\
.sev-medium{background:var(--med-bg);color:var(--med);}\
.sev-low{background:var(--low-bg);color:var(--low);}\
.sev-info{background:var(--info-bg);color:var(--info);}\
.proof-executed{background:var(--ok-bg);color:var(--ok);}\
.proof-source_trace,.proof-signal_only{background:var(--code-bg);color:var(--muted);}\
.status-fixed{background:var(--ok-bg);color:var(--ok);}\
.status-open,.status-confirmed{background:var(--info-bg);color:var(--ink);}\
.stale-box{background:var(--warn-bg);color:var(--warn);border:1px solid #fcd34d;border-radius:6px;padding:8px 10px;font-size:13px;margin:8px 0;}\
.kv{font-size:13px;color:var(--muted);margin:4px 0;}\
.kv code{color:var(--ink);}\
code{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12px;background:var(--code-bg);padding:1px 4px;border-radius:4px;}\
pre{background:var(--code-bg);border:1px solid var(--border);border-radius:8px;padding:10px 12px;overflow-x:auto;font-size:12px;line-height:1.45;white-space:pre-wrap;word-break:break-word;}\
pre code{background:transparent;padding:0;}\
.section-label{font-size:12px;font-weight:700;text-transform:uppercase;letter-spacing:0.04em;color:var(--muted);margin:12px 0 4px 0;}\
ul.verif{margin:4px 0 0 18px;padding:0;font-size:13px;}\
@media print{\
@page{margin:14mm;}\
body{background:#ffffff;padding:0;color:#000000;}\
.banner,.finding-card{break-inside:avoid;page-break-inside:avoid;box-shadow:none;border-color:#cbd5e1;}\
.kpi{background:#ffffff;}\
pre{white-space:pre-wrap;word-break:break-word;}\
}\
</style>\n",
    );
    let _ = writeln!(html, "</head>");
    let _ = writeln!(html, "<body><div class=\"wrap\">");

    // Top scorecard banner.
    let _ = writeln!(html, "<section class=\"banner\">");
    let _ = writeln!(
        html,
        "<h1>Sekiwake Security Review Report (Run #{})</h1>",
        data.meta.run_id
    );
    let _ = writeln!(
        html,
        "<div class=\"meta-line\"><strong>Target:</strong> <code>{}</code> &middot; <strong>Model:</strong> <code>{}</code> &middot; <strong>Status:</strong> <code>{}</code> &middot; <strong>Created:</strong> <code>{}</code></div>",
        escape_html(&data.meta.target_name),
        escape_html(&data.meta.model),
        escape_html(&data.meta.status),
        escape_html(&data.meta.created_at)
    );
    let _ = writeln!(
        html,
        "<div class=\"meta-line\"><strong>Repository:</strong> <code>{}</code></div>",
        escape_html(&data.meta.repo_path)
    );
    if !data.meta.goal.trim().is_empty() {
        let _ = writeln!(
            html,
            "<div class=\"meta-line\"><strong>Goal:</strong> {}</div>",
            escape_html(&data.meta.goal)
        );
    }
    if let Some(notice) = repo_rules_notice(store, run_id) {
        let notice = escape_html(&notice);
        let _ = writeln!(html, "<div class=\"meta-line\">{notice}</div>");
    }

    let _ = writeln!(html, "<div class=\"kpis\">");
    let _ = writeln!(
        html,
        "<div class=\"kpi\"><div class=\"label\">Findings</div><div class=\"val\">{}</div></div>",
        data.findings.len()
    );
    let _ = writeln!(
        html,
        "<div class=\"kpi\"><div class=\"label\">Executed Proofs</div><div class=\"val\">{}</div></div>",
        data.executed_count
    );
    let _ = writeln!(
        html,
        "<div class=\"kpi\"><div class=\"label\">Fixed</div><div class=\"val\">{}</div></div>",
        data.fixed_count
    );
    let _ = writeln!(
        html,
        "<div class=\"kpi\"><div class=\"label\">Stale on Disk</div><div class=\"val\">{}</div></div>",
        data.stale_count
    );
    let _ = writeln!(
        html,
        "<div class=\"kpi\"><div class=\"label\">Possible Duplicates</div><div class=\"val\">{}</div></div>",
        data.possible_duplicate_count
    );
    let _ = writeln!(
        html,
        "<div class=\"kpi\"><div class=\"label\">Excluded False Positives</div><div class=\"val\">{}</div></div>",
        data.excluded_false_positives
    );
    let _ = writeln!(
        html,
        "<div class=\"kpi\"><div class=\"label\">Coverage (Modules / Entry)</div><div class=\"val\">{}/{} &middot; {}/{}</div></div>",
        data.coverage.modules_audited,
        data.coverage.modules_total,
        data.coverage.entry_points_audited,
        data.coverage.entry_points_total
    );
    let _ = writeln!(html, "</div>");

    // Severity x proof_level table.
    let _ = writeln!(
        html,
        "<table><thead><tr><th>Severity</th><th class=\"num\">Executed</th><th class=\"num\">Source Trace</th><th class=\"num\">Signal Only</th><th class=\"num\">Total</th></tr></thead><tbody>"
    );
    for row in &data.scorecard {
        let _ = writeln!(
            html,
            "<tr><td><span class=\"pill sev-{}\">{}</span></td><td class=\"num\">{}</td><td class=\"num\">{}</td><td class=\"num\">{}</td><td class=\"num\"><strong>{}</strong></td></tr>",
            row.severity, row.severity, row.executed, row.source_trace, row.signal_only, row.total
        );
    }
    let _ = writeln!(html, "</tbody></table>");
    let _ = writeln!(html, "</section>");

    // Finding cards.
    if data.findings.is_empty() {
        let _ = writeln!(
            html,
            "<div class=\"finding-card\">No active findings in run #{} (excluded false positives: {}).</div>",
            data.meta.run_id, data.excluded_false_positives
        );
    } else {
        for (idx, f) in data.findings.iter().enumerate() {
            let loc = if f.file_path.is_empty() {
                "n/a".to_owned()
            } else {
                format!("{}:{}-{}", f.file_path, f.line_start, f.line_end)
            };
            let sev_cls = match f.severity.as_str() {
                "critical" => "sev-critical",
                "high" => "sev-high",
                "medium" => "sev-medium",
                "low" => "sev-low",
                _ => "sev-info",
            };
            let proof_cls = match f.proof_level.as_str() {
                "executed" => "proof-executed",
                "signal_only" => "proof-signal_only",
                _ => "proof-source_trace",
            };
            let status_cls = if f.status == "fixed" {
                "status-fixed"
            } else {
                "status-open"
            };

            let _ = writeln!(html, "<article class=\"finding-card\">");
            let _ = writeln!(html, "<div class=\"finding-head\">");
            let _ = writeln!(
                html,
                "<span class=\"pill {sev_cls}\">{}</span>",
                escape_html(&f.severity)
            );
            let _ = writeln!(
                html,
                "<span class=\"pill {proof_cls}\">proof: {}</span>",
                escape_html(&f.proof_level)
            );
            let _ = writeln!(
                html,
                "<span class=\"pill {status_cls}\">status: {}</span>",
                escape_html(&f.status)
            );
            let _ = writeln!(
                html,
                "<h2 class=\"finding-title\">#{} {}</h2>",
                f.id,
                escape_html(&f.name)
            );
            let _ = writeln!(html, "</div>");

            let _ = writeln!(
                html,
                "<div class=\"kv\"><strong>Class:</strong> <code>{}</code> &middot; <strong>Location:</strong> <code>{}</code> &middot; <strong>Quality:</strong> <code>{}</code></div>",
                escape_html(&f.vuln_class),
                escape_html(&loc),
                escape_html(&format_quality_badge(&f.quality))
            );
            if let Some(earlier) = f.possible_duplicate_of {
                let _ = writeln!(
                    html,
                    "<div class=\"kv\"><strong>Possible duplicate of:</strong> #{earlier}</div>"
                );
            }
            if !f.blob_sha256.is_empty() {
                let _ = writeln!(
                    html,
                    "<div class=\"kv\"><strong>Code Slice SHA-256:</strong> <code>{}</code></div>",
                    escape_html(&f.blob_sha256)
                );
            }
            if f.quality.stale_on_disk {
                let _ = writeln!(
                    html,
                    "<div class=\"stale-box\"><strong>Stale on disk:</strong> {}</div>",
                    escape_html(&f.quality.staleness_reason)
                );
            }

            let _ = writeln!(
                html,
                "<div class=\"section-label\">Summary</div><p>{}</p>",
                escape_html(&f.summary)
            );
            if !f.counterevidence.trim().is_empty() {
                let _ = writeln!(
                    html,
                    "<div class=\"section-label\">Guard Check</div><p>{}</p>",
                    escape_html(&f.counterevidence)
                );
            }
            if !f.report_md.trim().is_empty() {
                let _ = writeln!(
                    html,
                    "<div class=\"section-label\">Details</div><pre><code>{}</code></pre>",
                    escape_html(f.report_md.trim())
                );
            }
            if !f.code_slice.trim().is_empty() {
                let _ = writeln!(
                    html,
                    "<div class=\"section-label\">Code Evidence ({})</div><pre><code>{}</code></pre>",
                    escape_html(&loc),
                    escape_html(f.code_slice.trim_end())
                );
            }

            let arts = &data.artifacts[idx];
            if !arts.is_empty() {
                let _ = writeln!(
                    html,
                    "<div class=\"section-label\">Bound Proof Artifacts</div>"
                );
                for a in arts {
                    if a.kind == "http_exchange" {
                        let _ = writeln!(
                            html,
                            "<div class=\"kv\"><code>{}</code> ({}, {}) &middot; <code>{} {}</code> -&gt; HTTP {} &middot; req SHA-256: <code>{}</code> &middot; resp SHA-256: <code>{}</code></div>",
                            escape_html(&a.kind),
                            escape_html(&a.role),
                            escape_html(&a.note),
                            escape_html(&a.method),
                            escape_html(&a.url),
                            a.http_status.unwrap_or(0),
                            escape_html(&a.blob_sha256),
                            escape_html(&a.resp_sha256)
                        );
                    } else {
                        let _ = writeln!(
                            html,
                            "<div class=\"kv\"><code>{}</code> ({}, {}) &middot; recipe: <code>{}</code> &middot; SHA-256: <code>{}</code></div>",
                            escape_html(&a.kind),
                            escape_html(&a.role),
                            escape_html(&a.note),
                            escape_html(&a.file_path),
                            escape_html(&a.blob_sha256)
                        );
                    }
                    if !a.preview.trim().is_empty() {
                        let _ = writeln!(
                            html,
                            "<pre><code>{}</code></pre>",
                            escape_html(a.preview.trim_end())
                        );
                    }
                }
            }

            if !f.verifications.is_empty() {
                let _ = writeln!(
                    html,
                    "<div class=\"section-label\">Verification History</div><ul class=\"verif\">"
                );
                for v in &f.verifications {
                    let _ = writeln!(
                        html,
                        "<li><code>{}</code> [<code>{}</code>] ({}): {}</li>",
                        escape_html(&v.mode),
                        escape_html(&v.verdict),
                        escape_html(&v.created_at),
                        escape_html(&v.notes)
                    );
                }
                let _ = writeln!(html, "</ul>");
            }
            let _ = writeln!(html, "</article>");
        }
    }

    let _ = writeln!(
        html,
        "<footer class=\"meta-line\">Generated by Sekiwake v{} (stop_reason: {}).</footer>",
        env!("CARGO_PKG_VERSION"),
        escape_html(&data.meta.stop_reason)
    );
    let _ = writeln!(html, "</div></body></html>");
    Ok(html)
}
