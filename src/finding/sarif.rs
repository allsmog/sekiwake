use std::collections::BTreeMap;

use rusqlite::params;
use serde_json::{Map, Value, json};

use crate::finding::DetailedFinding;
use crate::platform::{Store, hex_sha256};

const SARIF_SCHEMA_URL: &str = "https://json.schemastore.org/sarif-2.1.0.json";
const MAX_SNIPPET_CHARS: usize = 2000;
const MAX_MESSAGE_CHARS: usize = 1200;

/// Serializes a run's detailed findings into a SARIF 2.1.0 JSON document suitable
/// for GitHub Code Scanning and CI security gates.
///
/// All findings are emitted; findings triaged as `false_positive` carry an accepted
/// SARIF suppression so downstream scanners respect operator triage.
pub fn to_sarif_json(store: &Store, run_id: i64, findings: &[DetailedFinding]) -> Value {
    let mut rule_indices: BTreeMap<String, usize> = BTreeMap::new();
    let mut rules: Vec<Value> = Vec::new();

    for f in findings {
        let rule_id = normalize_rule_id(&f.vuln_class);
        if !rule_indices.contains_key(&rule_id) {
            let idx = rules.len();
            rule_indices.insert(rule_id.clone(), idx);
            let rule_name = to_pascal_case(&rule_id);
            let desc = format!("Security review rule for {}", humanize_rule_id(&rule_id));
            rules.push(json!({
                "id": rule_id,
                "name": rule_name,
                "shortDescription": {
                    "text": desc,
                },
            }));
        }
    }

    let results: Vec<Value> = findings
        .iter()
        .map(|f| build_result(store, run_id, f, &rule_indices))
        .collect();

    let mut run_props = Map::new();
    run_props.insert("run_id".to_owned(), json!(run_id));
    if let Some((target_name, model, status)) = load_run_meta(store, run_id) {
        run_props.insert("target".to_owned(), json!(target_name));
        run_props.insert("model".to_owned(), json!(model));
        run_props.insert("status".to_owned(), json!(status));
    }

    json!({
        "$schema": SARIF_SCHEMA_URL,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Sekiwake",
                        "version": env!("CARGO_PKG_VERSION"),
                        "rules": rules,
                    }
                },
                "results": results,
                "properties": Value::Object(run_props),
            }
        ]
    })
}

fn build_result(
    store: &Store,
    run_id: i64,
    f: &DetailedFinding,
    rule_indices: &BTreeMap<String, usize>,
) -> Value {
    let rule_id = normalize_rule_id(&f.vuln_class);
    let rule_index = rule_indices.get(&rule_id).copied().unwrap_or(0);
    let level = map_severity_to_sarif_level(&f.severity);

    let msg_text = if f.summary.trim().is_empty() {
        truncate_chars(&f.name, MAX_MESSAGE_CHARS)
    } else {
        truncate_chars(&format!("{}: {}", f.name, f.summary), MAX_MESSAGE_CHARS)
    };
    let mut message = Map::new();
    message.insert("text".to_owned(), json!(msg_text));
    if !f.report_md.trim().is_empty() {
        message.insert(
            "markdown".to_owned(),
            json!(truncate_chars(&f.report_md, MAX_SNIPPET_CHARS)),
        );
    }

    let uri = normalize_artifact_uri(&f.file_path);
    let locations = if uri.is_empty() {
        Vec::new()
    } else {
        let start_line = f.line_start.max(1);
        let end_line = f.line_end.max(start_line);
        let mut region = Map::new();
        region.insert("startLine".to_owned(), json!(start_line));
        region.insert("endLine".to_owned(), json!(end_line));
        if !f.code_slice.is_empty() {
            region.insert(
                "snippet".to_owned(),
                json!({ "text": truncate_chars(&f.code_slice, MAX_SNIPPET_CHARS) }),
            );
        }
        vec![json!({
            "physicalLocation": {
                "artifactLocation": { "uri": uri },
                "region": Value::Object(region),
            }
        })]
    };

    let fingerprint = if !f.blob_sha256.trim().is_empty() {
        f.blob_sha256.clone()
    } else {
        hex_sha256(
            format!(
                "{}:{}:{}:{}:{}",
                rule_id, f.file_path, f.line_start, f.line_end, f.name
            )
            .as_bytes(),
        )
    };

    let mut props = Map::new();
    props.insert("finding_id".to_owned(), json!(f.id));
    props.insert("run_id".to_owned(), json!(run_id));
    props.insert("proof_level".to_owned(), json!(f.proof_level));
    props.insert(
        "verification_status".to_owned(),
        json!(f.verification_status),
    );
    props.insert(
        "verification_state".to_owned(),
        json!(f.quality.verification_state),
    );
    props.insert("stale_on_disk".to_owned(), json!(f.quality.stale_on_disk));
    if f.quality.stale_on_disk && !f.quality.staleness_reason.is_empty() {
        props.insert(
            "staleness_reason".to_owned(),
            json!(f.quality.staleness_reason),
        );
    }
    props.insert("counterevidence".to_owned(), json!(f.counterevidence));
    props.insert("severity".to_owned(), json!(f.severity));
    props.insert("status".to_owned(), json!(f.status));
    props.insert("worker".to_owned(), json!(f.worker));
    if f.proof_level == "executed"
        && let Some(proof_summary) = load_executed_proof_summary(store, f.id)
    {
        props.insert("executed_proof".to_owned(), json!(proof_summary));
    }

    let mut result = Map::new();
    result.insert("ruleId".to_owned(), json!(rule_id));
    result.insert("ruleIndex".to_owned(), json!(rule_index));
    result.insert("level".to_owned(), json!(level));
    result.insert("message".to_owned(), Value::Object(message));
    result.insert("locations".to_owned(), Value::Array(locations));
    result.insert(
        "partialFingerprints".to_owned(),
        json!({ "primaryLocationLineHash": fingerprint }),
    );
    if f.status == "false_positive" {
        result.insert(
            "suppressions".to_owned(),
            json!([
                {
                    "kind": "inSource",
                    "status": "accepted",
                    "justification": "Triaged false_positive in Sekiwake",
                }
            ]),
        );
    }
    result.insert("properties".to_owned(), Value::Object(props));
    Value::Object(result)
}

fn map_severity_to_sarif_level(severity: &str) -> &'static str {
    match severity.trim().to_ascii_lowercase().as_str() {
        "critical" | "high" => "error",
        "medium" | "moderate" => "warning",
        _ => "note",
    }
}

fn normalize_rule_id(vuln_class: &str) -> String {
    let mut out = String::new();
    let mut prev_sep = true;
    for ch in vuln_class.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_sep = false;
        } else if !prev_sep {
            out.push('_');
            prev_sep = true;
        }
    }
    let cleaned = out.trim_matches('_');
    if cleaned.is_empty() {
        "security_finding".to_owned()
    } else {
        cleaned.to_owned()
    }
}

fn to_pascal_case(rule_id: &str) -> String {
    rule_id
        .split('_')
        .filter(|s| !s.is_empty())
        .map(|part| {
            let mut chars = part.chars();
            match chars.next() {
                Some(first) => {
                    let mut s = first.to_uppercase().to_string();
                    s.push_str(chars.as_str());
                    s
                }
                None => String::new(),
            }
        })
        .collect()
}

fn humanize_rule_id(rule_id: &str) -> String {
    rule_id.replace('_', " ")
}

fn normalize_artifact_uri(file_path: &str) -> String {
    let norm = file_path.trim().replace('\\', "/");
    norm.trim_start_matches("./")
        .trim_start_matches('/')
        .to_owned()
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_owned()
    } else {
        let mut out: String = s.chars().take(max_chars).collect();
        out.push_str("...");
        out
    }
}

fn load_run_meta(store: &Store, run_id: i64) -> Option<(String, String, String)> {
    store
        .with_conn(|conn| {
            conn.query_row(
                "SELECT t.name, r.model, r.status
                 FROM runs r
                 JOIN targets t ON t.id = r.target_id
                 WHERE r.id = ?1",
                params![run_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .map_err(|e| e.to_string())
        })
        .ok()
}

fn load_executed_proof_summary(store: &Store, finding_id: i64) -> Option<String> {
    store
        .with_conn(|conn| {
            conn.query_row(
                "SELECT mode, notes
                 FROM finding_verifications
                 WHERE finding_id = ?1 AND verdict = 'reproduced'
                 ORDER BY id DESC LIMIT 1",
                params![finding_id],
                |r| {
                    let mode: String = r.get(0)?;
                    let notes: String = r.get(1)?;
                    Ok(format!("{mode}: {notes}"))
                },
            )
            .map_err(|e| e.to_string())
        })
        .ok()
}
