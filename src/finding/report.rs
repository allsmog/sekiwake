use rusqlite::params;

use crate::finding::{FindingQuality, FindingRecord, JudgeFinding};
use crate::platform::Store;

/// Single-source proof/staleness line shared across CLI and report renderers.
pub fn format_quality_badge(q: &FindingQuality) -> String {
    if q.stale_on_disk {
        format!(
            "proof: {} | state: {} (STALE: {})",
            q.proof_level, q.verification_state, q.staleness_reason
        )
    } else {
        format!("proof: {} | state: {}", q.proof_level, q.verification_state)
    }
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
                std::fs::read_to_string(store.blob_path(&resp_sha))
                    .unwrap_or_default()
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
