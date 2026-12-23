mod evidence;
mod identity;
mod proof;
mod quality;
mod repo;
mod report;
mod sarif;

use std::path::Path;

use serde::Serialize;

pub(crate) use identity::{GENERAL_CLASS, class_key, classify};
pub use proof::{
    DEFAULT_PROOF_REPLAYS, JwtTokenStep, ProofBaseline, ProofOracle, ProofRunResult, ProofSpec,
    SessionStep, assert_fixed_proofs, commit_http_proof, execute_and_judge_proof,
    extract_session_credentials, load_saved_proof, populate_jwt_session, replay_saved_proof,
};
pub(crate) use proof::{base_handle, load_saved_twin_proofs, worst_replay};
pub use quality::{FindingQuality, evaluate_finding_quality};
pub use repo::{
    VerificationInput, apply_verification, list_findings, list_findings_detailed, record_finding,
    record_verification, update_finding_status,
};
pub(crate) use report::read_blob_preview;
pub use report::{
    HttpExchange, ProofDetail, REPORT_CSP, SavedSpec, TwinLog, format_quality_badge,
    load_proof_detail, to_html_report, to_judge_findings, to_judge_findings_with_store,
    to_markdown_finding, to_markdown_report,
};
pub use sarif::to_sarif_json;

#[derive(Debug, Clone, Serialize)]
pub struct VerificationRecord {
    pub id: i64,
    pub mode: String,
    pub verdict: String,
    pub notes: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DetailedFinding {
    pub id: i64,
    pub run_id: i64,
    pub vuln_class: String,
    pub name: String,
    pub severity: String,
    pub status: String,
    pub verification_status: String,
    pub proof_level: String,
    pub worker: String,
    pub summary: String,
    pub counterevidence: String,
    pub file_path: String,
    pub line_start: i64,
    pub line_end: i64,
    pub blob_sha256: String,
    /// Enclosing function or route of the evidence, empty when unknown.
    pub scope: String,
    /// Earlier finding in this run that looks like the same root cause.
    pub possible_duplicate_of: Option<i64>,
    pub code_slice: String,
    pub report_md: String,
    pub created_at: String,
    pub quality: FindingQuality,
    pub verifications: Vec<VerificationRecord>,
}

#[derive(Debug, Clone, Serialize)]
pub struct FindingRecord {
    pub id: i64,
    pub vuln_class: String,
    pub name: String,
    pub severity: String,
    pub summary: String,
    pub counterevidence: String,
    pub proof_level: String,
    pub file_path: String,
    pub line_start: i64,
    pub line_end: i64,
    pub report_md: String,
}

/// Structured 5-field JSON shape for external benchmark judges.
#[derive(Debug, Clone, Serialize)]
pub struct JudgeFinding {
    pub id: i64,
    pub name: String,
    pub severity: String,
    pub summary: String,
    pub report: String,
}

pub struct NewFinding<'a> {
    pub run_id: i64,
    pub target_id: i64,
    pub parent_node_id: i64,
    pub worker: &'a str,
    pub repo_root: &'a Path,
    pub vuln_class: &'a str,
    pub name: &'a str,
    pub severity: &'a str,
    pub summary: &'a str,
    pub counterevidence: &'a str,
    pub file_path: &'a str,
    pub line_start: i64,
    pub line_end: i64,
    pub report_md: &'a str,
    pub force_register: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct SavedFinding {
    pub id: i64,
    pub duplicate: bool,
}

/// Maps `info..critical` to `1..=5` (case-insensitive).
pub fn severity_rank(severity: &str) -> Option<u8> {
    match severity.trim().to_ascii_lowercase().as_str() {
        "info" => Some(1),
        "low" => Some(2),
        "medium" => Some(3),
        "high" => Some(4),
        "critical" => Some(5),
        _ => None,
    }
}

/// Parses a `--fail-on` severity threshold into its rank (`1..=5`).
pub fn parse_severity_threshold(raw: &str) -> Result<u8, String> {
    severity_rank(raw).ok_or_else(|| {
        format!(
            "invalid --fail-on severity '{}'; expected one of: critical, high, medium, low, info",
            raw.trim()
        )
    })
}

/// Returns findings whose severity meets or exceeds `threshold_rank`.
pub fn findings_meeting_threshold(
    findings: &[FindingRecord],
    threshold_rank: u8,
) -> Vec<&FindingRecord> {
    findings
        .iter()
        .filter(|f| severity_rank(&f.severity).is_some_and(|r| r >= threshold_rank))
        .collect()
}

/// Evaluates a `--fail-on` gate: `Ok(None)` when clean, `Ok(Some(msg))` when tripped,
/// and `Err(msg)` for an invalid threshold.
pub fn check_fail_on_gate(
    findings: &[FindingRecord],
    fail_on: &str,
) -> Result<Option<String>, String> {
    let rank = parse_severity_threshold(fail_on)?;
    let matched = findings_meeting_threshold(findings, rank);
    if matched.is_empty() {
        return Ok(None);
    }
    let labels = ["info", "low", "medium", "high", "critical"];
    let label = labels[(rank as usize) - 1];
    let highest = matched
        .iter()
        .filter_map(|f| severity_rank(&f.severity))
        .max()
        .map_or(label, |r| labels[(r as usize) - 1]);
    let noun = if matched.len() == 1 {
        "finding"
    } else {
        "findings"
    };
    Ok(Some(format!(
        "fail-on gate ({label}): {} {noun} met or exceeded '{label}' (highest: {highest})",
        matched.len()
    )))
}
