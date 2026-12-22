use std::io::{BufRead, Write};
use std::path::PathBuf;

use rusqlite::params;
use serde_json::{Value, json};

use crate::finding::{
    list_findings_detailed, replay_saved_proof, to_markdown_report, to_sarif_json,
    update_finding_status,
};
use crate::governance::{admit_url, redact_secrets};
use crate::investigation::{TwinVerifyConfig, replay_saved_twin_proof};
use crate::platform::Store;

const DEFAULT_PROTOCOL_VERSION: &str = "2025-03-26";
const MAX_EVIDENCE_PREVIEW_CHARS: usize = 16_384;

/// Serves newline-delimited JSON-RPC 2.0 MCP requests over stdin/stdout.
/// All protocol output is strictly written to stdout; diagnostics stay off stdout.
pub async fn serve_mcp(store: Store) -> Result<(), String> {
    let mut reader = Some(std::io::BufReader::new(std::io::stdin()));
    loop {
        let mut r = reader
            .take()
            .ok_or_else(|| "mcp stdin unavailable".to_owned())?;
        let (r_back, line_res) = tokio::task::spawn_blocking(move || {
            let mut line = String::new();
            let res = r.read_line(&mut line).map(|n| (n, line));
            (r, res)
        })
        .await
        .map_err(|e| format!("mcp stdin reader task failed: {e}"))?;
        reader = Some(r_back);

        let (n, line) = line_res.map_err(|e| format!("mcp stdin read failed: {e}"))?;
        if n == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let response = match serde_json::from_str::<Value>(trimmed) {
            Ok(req) => handle_mcp_request(&store, &req).await,
            Err(e) => Some(json_rpc_error(
                Value::Null,
                -32700,
                &format!("parse error: {e}"),
            )),
        };

        if let Some(reply) = response {
            let mut payload =
                serde_json::to_string(&reply).map_err(|e| format!("mcp serialize error: {e}"))?;
            payload.push('\n');
            let mut out = std::io::stdout().lock();
            out.write_all(payload.as_bytes())
                .map_err(|e| format!("mcp stdout write failed: {e}"))?;
            out.flush()
                .map_err(|e| format!("mcp stdout flush failed: {e}"))?;
        }
    }
    Ok(())
}

/// Pure JSON-RPC 2.0 MCP request handler exposed publicly for in-process testing.
/// Returns `None` for notifications (such as `notifications/initialized`).
pub async fn handle_mcp_request(store: &Store, req: &Value) -> Option<Value> {
    let method = req.get("method").and_then(Value::as_str);
    let id = req.get("id").cloned();

    let Some(method) = method else {
        return Some(json_rpc_error(
            id.unwrap_or(Value::Null),
            -32600,
            "invalid request: missing method",
        ));
    };

    if method == "notifications/initialized" || method.starts_with("notifications/") || id.is_none()
    {
        return None;
    }
    let req_id = id.unwrap_or(Value::Null);

    match method {
        "initialize" => {
            let protocol_version = req
                .pointer("/params/protocolVersion")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(DEFAULT_PROTOCOL_VERSION);
            Some(json_rpc_ok(
                req_id,
                json!({
                    "protocolVersion": protocol_version,
                    "capabilities": {
                        "tools": { "listChanged": false }
                    },
                    "serverInfo": {
                        "name": "sekiwake",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                }),
            ))
        }
        "ping" => Some(json_rpc_ok(req_id, json!({}))),
        "tools/list" => Some(json_rpc_ok(req_id, json!({ "tools": tool_definitions() }))),
        "tools/call" => {
            let Some(params) = req.get("params") else {
                return Some(json_rpc_error(
                    req_id,
                    -32602,
                    "invalid params: missing params object",
                ));
            };
            let Some(name) = params.get("name").and_then(Value::as_str) else {
                return Some(json_rpc_error(
                    req_id,
                    -32602,
                    "invalid params: missing tool name",
                ));
            };
            let empty_args = json!({});
            let args = params.get("arguments").unwrap_or(&empty_args);
            Some(dispatch_tool_call(store, req_id, name, args).await)
        }
        other => Some(json_rpc_error(
            req_id,
            -32601,
            &format!("method not found: {other}"),
        )),
    }
}

fn json_rpc_ok(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    })
}

fn json_rpc_error(id: Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message,
        }
    })
}

fn tool_ok(id: Value, text: String, structured: Value) -> Value {
    json_rpc_ok(
        id,
        json!({
            "content": [{ "type": "text", "text": text }],
            "structuredContent": structured,
            "isError": false,
        }),
    )
}

fn tool_err(id: Value, msg: String) -> Value {
    json_rpc_ok(
        id,
        json!({
            "content": [{ "type": "text", "text": msg }],
            "isError": true,
        }),
    )
}

fn tool_definitions() -> Value {
    json!([
        {
            "name": "list_runs",
            "description": "List recent Sekiwake security review runs stored in the local SQLite database.",
            "annotations": { "readOnlyHint": true },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "limit": {
                        "type": "integer",
                        "description": "Maximum number of runs to return (1-200, default 50)."
                    }
                }
            }
        },
        {
            "name": "get_findings",
            "description": "Return detailed findings, quality badges, and verification history for a run.",
            "annotations": { "readOnlyHint": true },
            "inputSchema": {
                "type": "object",
                "required": ["run_id"],
                "properties": {
                    "run_id": { "type": "integer", "description": "Run ID to inspect." },
                    "include_false_positives": {
                        "type": "boolean",
                        "description": "Include findings triaged as false_positive (default true)."
                    }
                }
            }
        },
        {
            "name": "get_evidence",
            "description": "Return SHA-256 code slice and redacted http_exchange / twin_log evidence blobs bound to a finding.",
            "annotations": { "readOnlyHint": true },
            "inputSchema": {
                "type": "object",
                "required": ["finding_id"],
                "properties": {
                    "finding_id": { "type": "integer", "description": "Finding ID to inspect." }
                }
            }
        },
        {
            "name": "export_sarif",
            "description": "Export a run's findings as a SARIF 2.1.0 JSON document at $0 LLM cost.",
            "annotations": { "readOnlyHint": true },
            "inputSchema": {
                "type": "object",
                "required": ["run_id"],
                "properties": {
                    "run_id": { "type": "integer", "description": "Run ID to export." }
                }
            }
        },
        {
            "name": "export_markdown",
            "description": "Export a shareable Markdown security review report for a run (excludes false positives).",
            "annotations": { "readOnlyHint": true },
            "inputSchema": {
                "type": "object",
                "required": ["run_id"],
                "properties": {
                    "run_id": { "type": "integer", "description": "Run ID to export." }
                }
            }
        },
        {
            "name": "replay_proof",
            "description": "Run $0 deterministic proof replay (HTTP or offline Digital Twin) for a finding and report reproduced/verified_fixed.",
            "annotations": { "readOnlyHint": false },
            "inputSchema": {
                "type": "object",
                "required": ["finding_id"],
                "properties": {
                    "finding_id": { "type": "integer", "description": "Finding ID with a saved proof spec." },
                    "url": {
                        "type": "string",
                        "description": "Optional loopback target URL override (e.g. http://127.0.0.1:3000) for HTTP proof replay."
                    }
                }
            }
        },
        {
            "name": "triage_finding",
            "description": "Update a finding's triage status to open, confirmed, false_positive, or fixed.",
            "annotations": { "readOnlyHint": false },
            "inputSchema": {
                "type": "object",
                "required": ["finding_id", "status"],
                "properties": {
                    "finding_id": { "type": "integer", "description": "Finding ID to triage." },
                    "status": {
                        "type": "string",
                        "enum": ["open", "confirmed", "false_positive", "fixed"],
                        "description": "New triage status."
                    }
                }
            }
        }
    ])
}

async fn dispatch_tool_call(store: &Store, req_id: Value, name: &str, args: &Value) -> Value {
    match name {
        "list_runs" => {
            let limit = args
                .get("limit")
                .and_then(Value::as_i64)
                .unwrap_or(50)
                .clamp(1, 200);
            match tool_list_runs(store, limit) {
                Ok(v) => tool_ok(req_id, pretty(&v), v),
                Err(e) => tool_err(req_id, e),
            }
        }
        "get_findings" => {
            let Some(run_id) = args.get("run_id").and_then(Value::as_i64) else {
                return tool_err(
                    req_id,
                    "missing required integer argument 'run_id'".to_owned(),
                );
            };
            let include_fp = args
                .get("include_false_positives")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            match tool_get_findings(store, run_id, include_fp) {
                Ok(v) => tool_ok(req_id, pretty(&v), v),
                Err(e) => tool_err(req_id, e),
            }
        }
        "get_evidence" => {
            let Some(finding_id) = args.get("finding_id").and_then(Value::as_i64) else {
                return tool_err(
                    req_id,
                    "missing required integer argument 'finding_id'".to_owned(),
                );
            };
            match tool_get_evidence(store, finding_id) {
                Ok(v) => tool_ok(req_id, pretty(&v), v),
                Err(e) => tool_err(req_id, e),
            }
        }
        "export_sarif" => {
            let Some(run_id) = args.get("run_id").and_then(Value::as_i64) else {
                return tool_err(
                    req_id,
                    "missing required integer argument 'run_id'".to_owned(),
                );
            };
            match tool_export_sarif(store, run_id) {
                Ok(v) => tool_ok(req_id, pretty(&v), v),
                Err(e) => tool_err(req_id, e),
            }
        }
        "export_markdown" => {
            let Some(run_id) = args.get("run_id").and_then(Value::as_i64) else {
                return tool_err(
                    req_id,
                    "missing required integer argument 'run_id'".to_owned(),
                );
            };
            match to_markdown_report(store, run_id) {
                Ok(md) => {
                    let structured = json!({ "run_id": run_id, "markdown": md });
                    tool_ok(req_id, md, structured)
                }
                Err(e) => tool_err(req_id, e),
            }
        }
        "replay_proof" => {
            let Some(finding_id) = args.get("finding_id").and_then(Value::as_i64) else {
                return tool_err(
                    req_id,
                    "missing required integer argument 'finding_id'".to_owned(),
                );
            };
            let url_override = args.get("url").and_then(Value::as_str);
            match tool_replay_proof(store, finding_id, url_override).await {
                Ok(v) => tool_ok(req_id, pretty(&v), v),
                Err(e) => tool_err(req_id, e),
            }
        }
        "triage_finding" => {
            let Some(finding_id) = args.get("finding_id").and_then(Value::as_i64) else {
                return tool_err(
                    req_id,
                    "missing required integer argument 'finding_id'".to_owned(),
                );
            };
            let Some(status) = args.get("status").and_then(Value::as_str) else {
                return tool_err(
                    req_id,
                    "missing required string argument 'status'".to_owned(),
                );
            };
            match update_finding_status(store, finding_id, status) {
                Ok(()) => {
                    let norm = status.trim().to_ascii_lowercase();
                    let v = json!({ "finding_id": finding_id, "status": norm });
                    tool_ok(req_id, pretty(&v), v)
                }
                Err(e) => tool_err(req_id, e),
            }
        }
        other => json_rpc_error(req_id, -32602, &format!("unknown tool: {other}")),
    }
}

fn pretty(v: &Value) -> String {
    serde_json::to_string_pretty(v).unwrap_or_else(|_| v.to_string())
}

fn ensure_run_exists(store: &Store, run_id: i64) -> Result<(), String> {
    store.with_conn(|conn| {
        conn.query_row("SELECT id FROM runs WHERE id = ?1", params![run_id], |r| {
            r.get::<_, i64>(0)
        })
        .map(|_| ())
        .map_err(|_| format!("run #{run_id} not found"))
    })
}

fn tool_list_runs(store: &Store, limit: i64) -> Result<Value, String> {
    store.with_conn(|conn| {
        let mut stmt = conn
            .prepare(
                "SELECT r.id, t.name, t.repo_path, r.model, r.status, r.stop_reason,
                        r.created_at, COALESCE(r.finished_at, ''),
                        (SELECT COUNT(*) FROM findings f WHERE f.run_id = r.id),
                        (SELECT COUNT(*) FROM findings f WHERE f.run_id = r.id AND f.status IN ('open','confirmed')),
                        (SELECT COUNT(*) FROM findings f WHERE f.run_id = r.id AND f.status = 'fixed'),
                        (SELECT COUNT(*) FROM findings f WHERE f.run_id = r.id AND f.status = 'false_positive')
                 FROM runs r
                 JOIN targets t ON t.id = r.target_id
                 ORDER BY r.id DESC
                 LIMIT ?1",
            )
            .map_err(|e| format!("query runs failed: {e}"))?;
        let rows = stmt
            .query_map(params![limit], |r| {
                Ok(json!({
                    "id": r.get::<_, i64>(0)?,
                    "target_name": r.get::<_, String>(1)?,
                    "repo_path": r.get::<_, String>(2)?,
                    "model": r.get::<_, String>(3)?,
                    "status": r.get::<_, String>(4)?,
                    "stop_reason": r.get::<_, String>(5)?,
                    "created_at": r.get::<_, String>(6)?,
                    "finished_at": r.get::<_, String>(7)?,
                    "findings_total": r.get::<_, i64>(8)?,
                    "findings_active": r.get::<_, i64>(9)?,
                    "findings_fixed": r.get::<_, i64>(10)?,
                    "findings_fp": r.get::<_, i64>(11)?,
                }))
            })
            .map_err(|e| format!("map runs failed: {e}"))?;
        let mut runs = Vec::new();
        for row in rows {
            runs.push(row.map_err(|e| format!("decode run failed: {e}"))?);
        }
        Ok(json!({ "runs": runs }))
    })
}

fn tool_get_findings(
    store: &Store,
    run_id: i64,
    include_false_positives: bool,
) -> Result<Value, String> {
    ensure_run_exists(store, run_id)?;
    let mut findings = list_findings_detailed(store, run_id)?;
    if !include_false_positives {
        findings.retain(|f| f.status != "false_positive");
    }
    Ok(json!({
        "run_id": run_id,
        "count": findings.len(),
        "findings": findings,
    }))
}

fn read_blob_bounded(store: &Store, sha: &str) -> String {
    if sha.trim().is_empty() {
        return String::new();
    }
    std::fs::read_to_string(store.blob_path(sha))
        .unwrap_or_default()
        .chars()
        .take(MAX_EVIDENCE_PREVIEW_CHARS)
        .collect()
}

fn tool_get_evidence(store: &Store, finding_id: i64) -> Result<Value, String> {
    store.with_conn(|conn| {
        let (run_id, name, vuln_class, severity, status, proof_level, verification_status): (
            i64,
            String,
            String,
            String,
            String,
            String,
            String,
        ) = conn
            .query_row(
                "SELECT run_id, name, vuln_class, severity, status, proof_level, verification_status
                 FROM findings WHERE id = ?1",
                params![finding_id],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                    ))
                },
            )
            .map_err(|_| format!("finding #{finding_id} not found"))?;

        let mut ev_stmt = conn
            .prepare(
                "SELECT e.id, e.kind, b.role, b.note, e.file_path,
                        COALESCE(e.line_start, 0), COALESCE(e.line_end, 0),
                        e.method, e.url, e.http_status, e.req_head, e.resp_head,
                        e.blob_sha256, e.resp_sha256, e.captured_at
                 FROM finding_evidence_bindings b
                 JOIN evidence_snapshots e ON e.id = b.snapshot_id
                 WHERE b.finding_id = ?1
                 ORDER BY b.position ASC, b.id ASC",
            )
            .map_err(|e| format!("query evidence failed: {e}"))?;
        let ev_rows = ev_stmt
            .query_map(params![finding_id], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, i64>(5)?,
                    r.get::<_, i64>(6)?,
                    r.get::<_, String>(7)?,
                    r.get::<_, String>(8)?,
                    r.get::<_, Option<i64>>(9)?,
                    r.get::<_, String>(10)?,
                    r.get::<_, String>(11)?,
                    r.get::<_, String>(12)?,
                    r.get::<_, String>(13)?,
                    r.get::<_, String>(14)?,
                ))
            })
            .map_err(|e| format!("map evidence failed: {e}"))?;

        let mut snapshots = Vec::new();
        for row in ev_rows.flatten() {
            let (
                snap_id,
                kind,
                role,
                note,
                file_path,
                line_start,
                line_end,
                method,
                url,
                http_status,
                req_head,
                resp_head,
                blob_sha256,
                resp_sha256,
                captured_at,
            ) = row;
            let entry = match kind.as_str() {
                "code_slice" => json!({
                    "snapshot_id": snap_id,
                    "kind": kind,
                    "role": role,
                    "note": note,
                    "file_path": file_path,
                    "line_start": line_start,
                    "line_end": line_end,
                    "blob_sha256": blob_sha256,
                    "content": read_blob_bounded(store, &blob_sha256),
                    "captured_at": captured_at,
                }),
                "http_exchange" => json!({
                    "snapshot_id": snap_id,
                    "kind": kind,
                    "role": role,
                    "note": note,
                    "method": method,
                    "url": url,
                    "http_status": http_status,
                    "req_head_redacted": req_head,
                    "resp_head_redacted": resp_head,
                    "req_sha256": blob_sha256,
                    "resp_sha256": resp_sha256,
                    "req_body": redact_secrets(&read_blob_bounded(store, &blob_sha256)),
                    "resp_body": redact_secrets(&read_blob_bounded(store, &resp_sha256)),
                    "captured_at": captured_at,
                }),
                _ => json!({
                    "snapshot_id": snap_id,
                    "kind": kind,
                    "role": role,
                    "note": note,
                    "recipe": file_path,
                    "blob_sha256": blob_sha256,
                    "content": read_blob_bounded(store, &blob_sha256),
                    "captured_at": captured_at,
                }),
            };
            snapshots.push(entry);
        }

        let mut v_stmt = conn
            .prepare(
                "SELECT id, mode, verdict, notes, created_at
                 FROM finding_verifications
                 WHERE finding_id = ?1
                 ORDER BY id DESC",
            )
            .map_err(|e| format!("query verifications failed: {e}"))?;
        let verifications: Vec<Value> = v_stmt
            .query_map(params![finding_id], |r| {
                Ok(json!({
                    "id": r.get::<_, i64>(0)?,
                    "mode": r.get::<_, String>(1)?,
                    "verdict": r.get::<_, String>(2)?,
                    "notes": r.get::<_, String>(3)?,
                    "created_at": r.get::<_, String>(4)?,
                }))
            })
            .map_err(|e| format!("map verifications failed: {e}"))?
            .flatten()
            .collect();

        Ok(json!({
            "finding_id": finding_id,
            "run_id": run_id,
            "name": name,
            "vuln_class": vuln_class,
            "severity": severity,
            "status": status,
            "proof_level": proof_level,
            "verification_status": verification_status,
            "evidence": snapshots,
            "verifications": verifications,
        }))
    })
}

fn tool_export_sarif(store: &Store, run_id: i64) -> Result<Value, String> {
    ensure_run_exists(store, run_id)?;
    let findings = list_findings_detailed(store, run_id)?;
    Ok(to_sarif_json(store, run_id, &findings))
}

async fn tool_replay_proof(
    store: &Store,
    finding_id: i64,
    url_override: Option<&str>,
) -> Result<Value, String> {
    let (repo_path, saved_live_url, has_http_spec, has_twin_spec): (String, String, bool, bool) =
        store.with_conn(|conn| {
            let (rp, lu): (String, String) = conn
                .query_row(
                    "SELECT t.repo_path, COALESCE(t.live_url, '')
                     FROM findings f
                     JOIN runs r ON r.id = f.run_id
                     JOIN targets t ON t.id = r.target_id
                     WHERE f.id = ?1",
                    params![finding_id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .map_err(|_| format!("finding #{finding_id} not found"))?;
            let http_cnt: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM finding_verifications
                     WHERE finding_id = ?1 AND mode = 'live_url' AND twin_spec LIKE '%\"spec\"%'
                       AND twin_spec LIKE '%\"reproduced\":true%'",
                    params![finding_id],
                    |r| r.get(0),
                )
                .unwrap_or(0);
            let twin_cnt: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM finding_verifications
                     WHERE finding_id = ?1 AND mode = 'digital_twin'
                       AND verdict = 'reproduced' AND twin_spec LIKE '%\"recipe\"%'",
                    params![finding_id],
                    |r| r.get(0),
                )
                .unwrap_or(0);
            Ok((rp, lu, http_cnt > 0, twin_cnt > 0))
        })?;

    let repo = PathBuf::from(&repo_path);
    let raw_url = url_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            let trimmed = saved_live_url.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed)
            }
        });

    if has_http_spec && let Some(u) = raw_url {
        let target = admit_url(u, &[])?;
        let res = replay_saved_proof(store, finding_id, &target, &repo).await?;
        return Ok(json!({
            "finding_id": finding_id,
            "mode": "live_url",
            "reproduced": res.reproduced,
            "verified_fixed": res.verified_fixed,
            "reason": res.reason,
        }));
    }

    if has_twin_spec {
        let res =
            replay_saved_twin_proof(store, finding_id, &repo, &TwinVerifyConfig::default(), None)
                .await?;
        return Ok(json!({
            "finding_id": finding_id,
            "mode": "digital_twin",
            "recipe": res.recipe,
            "reproduced": res.reproduced,
            "verified_fixed": res.verified_fixed,
            "reason": res.reason,
        }));
    }

    if has_http_spec {
        return Err(format!(
            "finding #{finding_id} has a saved HTTP ProofSpec but no loopback target URL; pass the 'url' argument (e.g. http://127.0.0.1:3000)"
        ));
    }

    Err(format!(
        "no saved replayable proof spec found for finding #{finding_id}"
    ))
}
