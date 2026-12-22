use std::fs;
use std::path::Path;

use serde::Serialize;

use crate::finding::VerificationRecord;
use crate::governance::{confine_path, redact_file_lines};
use crate::platform::hex_sha256;

/// Single-source proof-strength and on-disk staleness descriptor shared across
/// CLI reports, JSON/judge exports, and the `--ui` workbench.
#[derive(Debug, Clone, Serialize)]
pub struct FindingQuality {
    pub proof_level: String,
    pub verification_state: String,
    pub evidence_bound: bool,
    pub stale_on_disk: bool,
    pub staleness_reason: String,
    /// Set when a later model verdict contradicts an executed proof.
    pub disagreement: String,
}

/// Computes the honest verification state and live on-disk evidence staleness
/// for one finding so every output surface agrees.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_finding_quality(
    repo_root: Option<&Path>,
    file_path: &str,
    line_start: i64,
    line_end: i64,
    blob_sha256: &str,
    proof_level: &str,
    verification_status: &str,
    verifications: &[VerificationRecord],
) -> FindingQuality {
    let evidence_bound = !blob_sha256.trim().is_empty();
    let (stale_on_disk, staleness_reason) = if !evidence_bound {
        (false, "no evidence snapshot bound".to_owned())
    } else if let Some(root) = repo_root
        && root.is_dir()
        && !file_path.trim().is_empty()
    {
        check_slice_staleness(root, file_path, line_start, line_end, blob_sha256)
    } else {
        (false, String::new())
    };

    // A model's opinion never outranks a proof that ran, but the reader sees both.
    let executed = proof_level == "executed";
    let disagreement = verifications
        .iter()
        .take_while(|v| v.verdict != "reproduced")
        .find(|v| executed && v.verdict == "disproved")
        .map(|v| format!("{} later said disproved, against an executed proof", v.mode))
        .unwrap_or_default();

    let latest_verdict = verifications.first().map(|v| v.verdict.as_str());
    let verification_state = if !evidence_bound {
        "missing_evidence"
    } else if !executed
        && (latest_verdict == Some("disproved") || verification_status == "disproved")
    {
        "disproved"
    } else if stale_on_disk {
        "stale"
    } else if executed || latest_verdict == Some("reproduced") || verification_status == "verified"
    {
        "verified"
    } else if latest_verdict == Some("blocked") || verification_status == "blocked" {
        "blocked"
    } else {
        "unverified"
    };

    FindingQuality {
        proof_level: proof_level.to_owned(),
        verification_state: verification_state.to_owned(),
        evidence_bound,
        stale_on_disk,
        staleness_reason,
        disagreement,
    }
}

fn check_slice_staleness(
    repo_root: &Path,
    file_path: &str,
    line_start: i64,
    line_end: i64,
    expected_sha256: &str,
) -> (bool, String) {
    let Ok(abs) = confine_path(repo_root, file_path) else {
        return (true, "source file missing or outside repo root".to_owned());
    };
    let Ok(content) = fs::read_to_string(&abs) else {
        return (true, "source file removed or unreadable on disk".to_owned());
    };
    let lines: Vec<&str> = content.lines().collect();
    let start = line_start.max(1) as usize;
    let end = line_end.max(line_start).max(1) as usize;
    if start > lines.len() || end > lines.len() {
        return (
            true,
            format!(
                "source file shrunk ({} lines; finding anchored at {start}-{end})",
                lines.len()
            ),
        );
    }
    let slice = lines[start - 1..end].join("\n");
    // Evidence from an env file is stored with its values masked.
    let stored = redact_file_lines(file_path, &slice);
    if ![slice, stored]
        .iter()
        .any(|s| hex_sha256(s.as_bytes()) == expected_sha256)
    {
        (
            true,
            "source lines changed on disk since evidence was captured".to_owned(),
        )
    } else {
        (false, String::new())
    }
}
