use std::collections::{BTreeMap, HashMap};

use rusqlite::params;
use serde_json::{Map, Value, json};

use crate::finding::DetailedFinding;
use crate::finding::identity::{classify, fingerprint};
use crate::finding::report::repo_rules_notice;
use crate::platform::Store;

const SARIF_SCHEMA_URL: &str = "https://json.schemastore.org/sarif-2.1.0.json";
const MAX_SNIPPET_CHARS: usize = 2000;
const MAX_MESSAGE_CHARS: usize = 1200;

/// Serializes a run's detailed findings into a SARIF 2.1.0 JSON document suitable
/// for GitHub Code Scanning and CI security gates.
///
/// All findings are emitted; findings triaged as `false_positive` carry an accepted
/// SARIF suppression so downstream scanners respect operator triage.
pub fn to_sarif_json(store: &Store, run_id: i64, findings: &[DetailedFinding]) -> Value {
    let mut rule_indices: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut rules: Vec<Value> = Vec::new();

    for f in findings {
        let (rule_id, cwe) = classify(&f.vuln_class);
        if !rule_indices.contains_key(rule_id) {
            rule_indices.insert(rule_id, rules.len());
            let desc = format!("Security review rule for {}", humanize_rule_id(rule_id));
            let mut tags = vec!["security".to_owned()];
            tags.extend(cwe.map(|n| format!("external/cwe/cwe-{n:03}")));
            rules.push(json!({
                "id": rule_id,
                "name": to_pascal_case(rule_id),
                "shortDescription": {
                    "text": desc,
                },
                "properties": { "tags": tags },
            }));
        }
    }

    // Two findings on identical code in one function get `:1` and `:2` in line order,
    // so code scanning does not fold them into one alert.
    let mut by_line: Vec<&DetailedFinding> = findings.iter().collect();
    by_line.sort_by_key(|f| (f.line_start, f.id));
    let mut seen: HashMap<String, usize> = HashMap::new();
    let mut fingerprints: HashMap<i64, String> = HashMap::new();
    for f in by_line {
        let base = fingerprint(f);
        let nth = seen.entry(base.clone()).or_insert(0);
        *nth += 1;
        fingerprints.insert(f.id, format!("{base}:{nth}"));
    }

    let results: Vec<Value> = findings
        .iter()
        .map(|f| build_result(store, run_id, f, &rule_indices, &fingerprints[&f.id]))
        .collect();

    let mut run_props = Map::new();
    run_props.insert("run_id".to_owned(), json!(run_id));
    if let Some((target_name, model, status)) = load_run_meta(store, run_id) {
        run_props.insert("target".to_owned(), json!(target_name));
        run_props.insert("model".to_owned(), json!(model));
        run_props.insert("status".to_owned(), json!(status));
    }

    if let Some(notice) = repo_rules_notice(store, run_id) {
        run_props.insert("repository_rules".to_owned(), json!(notice));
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
    rule_indices: &BTreeMap<&'static str, usize>,
    fingerprint: &str,
) -> Value {
    let rule_id = classify(&f.vuln_class).0;
    let rule_index = rule_indices.get(rule_id).copied().unwrap_or(0);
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

    let mut props = Map::new();
    props.insert("finding_id".to_owned(), json!(f.id));
    props.insert("run_id".to_owned(), json!(run_id));
    props.insert("vuln_class".to_owned(), json!(f.vuln_class));
    if let Some(earlier) = f.possible_duplicate_of {
        props.insert("possible_duplicate_of".to_owned(), json!(earlier));
    }
    if !f.quality.disagreement.is_empty() {
        props.insert("disagreement".to_owned(), json!(f.quality.disagreement));
    }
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
                    "kind": "external",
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
    let rel = norm.trim_start_matches("./").trim_start_matches('/');
    let mut uri = String::with_capacity(rel.len());
    for byte in rel.bytes() {
        // Characters RFC 3986 allows in a path segment, without ':' because a first
        // segment such as `a:b` would read as a scheme.
        if byte.is_ascii_alphanumeric() || b"/-._~!$&'()*+,;=@".contains(&byte) {
            uri.push(char::from(byte));
        } else {
            uri.push_str(&format!("%{byte:02X}"));
        }
    }
    uri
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
