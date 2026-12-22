use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use rusqlite::params;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use strands::{Agent, InvokeLimits, InvokeOptions};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use crate::finding::{
    list_findings_detailed, record_verification, to_sarif_json, update_finding_status,
};
use crate::governance::{confine_path, has_local_image, redact_secrets};
use crate::investigation::{
    DEFAULT_TWIN_C_IMAGE, DEFAULT_TWIN_FOUNDRY_IMAGE, DEFAULT_TWIN_NODE_IMAGE,
};
use crate::platform::Store;
use crate::runtime::{DEFAULT_MODEL, build_live_model};
use crate::surface::coverage_counts;

const WEB_UI_HTML: &str = include_str!("web_ui.html");
const MAX_HTTP_BODY_BYTES: usize = 512 * 1024;
const MAX_HTTP_REQ_PREVIEW_CHARS: usize = 4096;
const MAX_HTTP_RESP_PREVIEW_CHARS: usize = 6144;
const MAX_TWIN_LOG_PREVIEW_CHARS: usize = 12_000;

#[derive(Debug, Serialize)]
pub struct HttpResponse {
    pub status: u16,
    pub content_type: &'static str,
    pub body: String,
}

impl HttpResponse {
    fn ok_json(v: Value) -> Self {
        Self {
            status: 200,
            content_type: "application/json; charset=utf-8",
            body: v.to_string(),
        }
    }

    fn err_json(status: u16, msg: impl Into<String>) -> Self {
        Self {
            status,
            content_type: "application/json; charset=utf-8",
            body: json!({ "error": msg.into() }).to_string(),
        }
    }
}

#[derive(Debug, Deserialize)]
struct TriageRequest {
    status: String,
}

#[derive(Debug, Deserialize)]
struct SideQuestionMsg {
    #[serde(default)]
    role: String,
    #[serde(default)]
    text: String,
}

#[derive(Debug, Deserialize)]
struct SideQuestionRequest {
    question: String,
    #[serde(default)]
    history: Vec<SideQuestionMsg>,
}

#[derive(Debug, Deserialize)]
struct AuditFileRequest {
    file_path: String,
}

#[derive(Debug, Default, Deserialize)]
struct RetestRequest {
    #[serde(default)]
    force_llm: bool,
}

/// Starts the localhost-only (`127.0.0.1`) embedded HTTP server serving the Sekiwake
/// workbench UI and JSON APIs directly from the SQLite WAL store.
pub async fn serve_ui(store: Store, port: u16) -> Result<(), String> {
    let addr = format!("127.0.0.1:{port}");
    let listener = TcpListener::bind(&addr)
        .await
        .map_err(|e| format!("cannot bind UI server on {addr}: {e}"))?;
    eprintln!("Sekiwake UI listening on http://{addr} (Ctrl-C to stop)");

    loop {
        let (mut stream, _) = listener
            .accept()
            .await
            .map_err(|e| format!("accept failed: {e}"))?;
        let st = store.clone();
        tokio::spawn(async move {
            let mut buf = Vec::with_capacity(8192);
            let mut tmp = [0u8; 4096];
            let mut header_end: Option<usize> = None;
            let mut content_len: usize = 0;

            loop {
                match tokio::time::timeout(
                    std::time::Duration::from_secs(10),
                    stream.read(&mut tmp),
                )
                .await
                {
                    Ok(Ok(0)) => break,
                    Ok(Ok(n)) => {
                        buf.extend_from_slice(&tmp[..n]);
                        if header_end.is_none()
                            && let Some(pos) = find_subslice(&buf, b"\r\n\r\n")
                        {
                            header_end = Some(pos + 4);
                            let head_str = String::from_utf8_lossy(&buf[..pos]);
                            for line in head_str.lines().skip(1) {
                                if let Some((k, v)) = line.split_once(':')
                                    && k.trim().eq_ignore_ascii_case("content-length")
                                {
                                    content_len = v.trim().parse().unwrap_or(0);
                                }
                            }
                            if content_len > MAX_HTTP_BODY_BYTES {
                                let resp = HttpResponse::err_json(413, "request body too large");
                                let _ = write_http_response(&mut stream, &resp).await;
                                return;
                            }
                        }
                        if let Some(hend) = header_end
                            && buf.len() >= hend + content_len
                        {
                            break;
                        }
                        if buf.len() > MAX_HTTP_BODY_BYTES + 16384 {
                            let resp = HttpResponse::err_json(413, "request too large");
                            let _ = write_http_response(&mut stream, &resp).await;
                            return;
                        }
                    }
                    _ => return,
                }
            }

            let Some(hend) = header_end else {
                return;
            };
            let head_str = String::from_utf8_lossy(&buf[..hend - 4]);
            let first_line = head_str.lines().next().unwrap_or("");
            let mut parts = first_line.split_whitespace();
            let method = parts.next().unwrap_or("");
            let raw_target = parts.next().unwrap_or("/");
            let path = raw_target.split('?').next().unwrap_or(raw_target);
            let headers: Vec<(String, String)> = head_str
                .lines()
                .skip(1)
                .filter_map(|line| {
                    line.split_once(':')
                        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_owned()))
                })
                .collect();
            if let Err(reason) = validate_ui_request_headers(method, &headers, port) {
                let resp = HttpResponse::err_json(403, reason);
                let _ = write_http_response(&mut stream, &resp).await;
                return;
            }
            let body_slice = &buf[hend..buf.len().min(hend + content_len)];
            let body = String::from_utf8_lossy(body_slice).to_string();

            let resp = handle_api_request(&st, method, path, &body).await;
            let _ = write_http_response(&mut stream, &resp).await;
        });
    }
}

/// Enforces Host + Origin + Sec-Fetch-Site validation on the localhost workbench
/// so untrusted browser tabs cannot cross-origin POST triage mutations or retests.
pub fn validate_ui_request_headers(
    method: &str,
    headers: &[(String, String)],
    port: u16,
) -> Result<(), &'static str> {
    let allowed_hosts = [
        format!("127.0.0.1:{port}"),
        format!("localhost:{port}"),
        format!("[::1]:{port}"),
    ];
    let host = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("host"))
        .map(|(_, v)| v.trim().to_ascii_lowercase())
        .unwrap_or_default();
    if !allowed_hosts.iter().any(|h| h == &host) {
        return Err("forbidden: invalid or missing Host header");
    }

    if !matches!(method, "GET" | "HEAD") {
        if let Some((_, origin)) = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("origin"))
        {
            let orig = origin.trim().to_ascii_lowercase();
            let allowed_origins = [
                format!("http://127.0.0.1:{port}"),
                format!("http://localhost:{port}"),
                format!("http://[::1]:{port}"),
            ];
            if !allowed_origins.iter().any(|o| o == &orig) {
                return Err("forbidden: cross-origin request rejected");
            }
        }
        if let Some((_, sfs)) = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("sec-fetch-site"))
        {
            let val = sfs.trim().to_ascii_lowercase();
            if !matches!(val.as_str(), "same-origin" | "none") {
                return Err("forbidden: cross-site browser request rejected");
            }
        }
    }
    Ok(())
}

async fn write_http_response(
    stream: &mut tokio::net::TcpStream,
    resp: &HttpResponse,
) -> Result<(), std::io::Error> {
    let reason = match resp.status {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        409 => "Conflict",
        413 => "Payload Too Large",
        500 => "Internal Server Error",
        _ => "OK",
    };
    let head = format!(
        "HTTP/1.1 {} {reason}\r\nContent-Type: {}\r\nContent-Length: {}\r\nX-Content-Type-Options: nosniff\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        resp.status,
        resp.content_type,
        resp.body.len()
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(resp.body.as_bytes()).await?;
    stream.flush().await
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Pure request router exposed publicly for deterministic unit/integration testing.
pub async fn handle_api_request(
    store: &Store,
    method: &str,
    path: &str,
    body: &str,
) -> HttpResponse {
    if method == "GET" && (path == "/" || path == "/index.html") {
        return HttpResponse {
            status: 200,
            content_type: "text/html; charset=utf-8",
            body: WEB_UI_HTML.to_owned(),
        };
    }
    if method == "GET" && path == "/api/runs" {
        return match query_runs(store) {
            Ok(v) => HttpResponse::ok_json(v),
            Err(e) => HttpResponse::err_json(500, e),
        };
    }
    if method == "GET" && path == "/api/preflight" {
        return HttpResponse::ok_json(query_preflight().await);
    }

    let segs: Vec<&str> = path.trim_matches('/').split('/').collect();
    match (method, segs.as_slice()) {
        ("GET", ["api", "runs", id_s, "overview"]) => {
            let Ok(run_id) = id_s.parse::<i64>() else {
                return HttpResponse::err_json(400, "invalid run_id");
            };
            match query_run_overview(store, run_id) {
                Ok(v) => HttpResponse::ok_json(v),
                Err(e) => HttpResponse::err_json(404, e),
            }
        }
        ("GET", ["api", "runs", id_s, "graph"]) => {
            let Ok(run_id) = id_s.parse::<i64>() else {
                return HttpResponse::err_json(400, "invalid run_id");
            };
            match query_run_graph(store, run_id) {
                Ok(v) => HttpResponse::ok_json(v),
                Err(e) => HttpResponse::err_json(404, e),
            }
        }
        ("GET", ["api", "runs", id_s, "sarif"]) => {
            let Ok(run_id) = id_s.parse::<i64>() else {
                return HttpResponse::err_json(400, "invalid run_id");
            };
            match query_run_sarif(store, run_id) {
                Ok(v) => HttpResponse {
                    status: 200,
                    content_type: "application/sarif+json; charset=utf-8",
                    body: serde_json::to_string_pretty(&v).unwrap_or_else(|_| v.to_string()),
                },
                Err(e) => HttpResponse::err_json(404, e),
            }
        }
        ("GET", ["api", "runs", id_s, "report.md"]) => {
            let Ok(run_id) = id_s.parse::<i64>() else {
                return HttpResponse::err_json(400, "invalid run_id");
            };
            match render_run_report_markdown(store, run_id) {
                Ok(md) => HttpResponse {
                    status: 200,
                    content_type: "text/markdown; charset=utf-8",
                    body: md,
                },
                Err(e) => HttpResponse::err_json(404, e),
            }
        }
        ("GET", ["api", "runs", id_s, "report.html"]) => {
            let Ok(run_id) = id_s.parse::<i64>() else {
                return HttpResponse::err_json(400, "invalid run_id");
            };
            match render_run_report_html(store, run_id) {
                Ok(html) => HttpResponse {
                    status: 200,
                    content_type: "text/html; charset=utf-8",
                    body: html,
                },
                Err(e) => HttpResponse::err_json(404, e),
            }
        }
        ("POST", ["api", "findings", id_s, "triage"]) => {
            let Ok(finding_id) = id_s.parse::<i64>() else {
                return HttpResponse::err_json(400, "invalid finding_id");
            };
            let Ok(req) = serde_json::from_str::<TriageRequest>(body) else {
                return HttpResponse::err_json(
                    400,
                    "invalid JSON body; expected {\"status\": ...}",
                );
            };
            match update_finding_status(store, finding_id, &req.status) {
                Ok(()) => HttpResponse::ok_json(json!({
                    "finding_id": finding_id,
                    "status": req.status.trim().to_ascii_lowercase(),
                })),
                Err(e) => HttpResponse::err_json(400, e),
            }
        }
        ("POST", ["api", "findings", id_s, "replay"]) => {
            let Ok(finding_id) = id_s.parse::<i64>() else {
                return HttpResponse::err_json(400, "invalid finding_id");
            };
            match replay_finding_zero_cost(store, finding_id).await {
                Ok(v) => HttpResponse::ok_json(v),
                Err((status, msg)) => HttpResponse::err_json(status, msg),
            }
        }
        ("POST", ["api", "findings", id_s, "retest"]) => {
            let Ok(finding_id) = id_s.parse::<i64>() else {
                return HttpResponse::err_json(400, "invalid finding_id");
            };
            let req = serde_json::from_str::<RetestRequest>(body).unwrap_or_default();
            match retest_finding(store, finding_id, req.force_llm).await {
                Ok(v) => HttpResponse::ok_json(v),
                Err(e) => HttpResponse::err_json(409, e),
            }
        }
        ("POST", ["api", "runs", id_s, "side-question"]) => {
            let Ok(run_id) = id_s.parse::<i64>() else {
                return HttpResponse::err_json(400, "invalid run_id");
            };
            let Ok(req) = serde_json::from_str::<SideQuestionRequest>(body) else {
                return HttpResponse::err_json(
                    400,
                    "invalid JSON body; expected {\"question\": ...}",
                );
            };
            if req.question.trim().is_empty() {
                return HttpResponse::err_json(400, "question must not be empty");
            }
            match answer_side_question(store, run_id, &req).await {
                Ok(v) => HttpResponse::ok_json(v),
                Err(e) => HttpResponse::err_json(500, e),
            }
        }
        ("POST", ["api", "runs", id_s, "audit-file"]) => {
            let Ok(run_id) = id_s.parse::<i64>() else {
                return HttpResponse::err_json(400, "invalid run_id");
            };
            let Ok(req) = serde_json::from_str::<AuditFileRequest>(body) else {
                return HttpResponse::err_json(
                    400,
                    "invalid JSON body; expected {\"file_path\": ...}",
                );
            };
            match dispatch_single_file_audit(store, run_id, &req.file_path).await {
                Ok(v) => HttpResponse::ok_json(v),
                Err(e) => HttpResponse::err_json(409, e),
            }
        }
        _ => HttpResponse::err_json(404, format!("not found: {method} {path}")),
    }
}

/// Rounded cost for display, or `None` when the model has no verified price.
fn estimate_cost_usd(
    model: &str,
    in_tok: i64,
    out_tok: i64,
    cr_tok: i64,
    cw_tok: i64,
) -> Option<f64> {
    let tokens = |n: i64| n.max(0) as u64;
    let usage = crate::investigation::TokenUsage {
        input_tokens: tokens(in_tok),
        output_tokens: tokens(out_tok),
        cache_read_tokens: tokens(cr_tok),
        cache_write_tokens: tokens(cw_tok),
    };
    crate::investigation::estimate_usage_cost_usd(model, usage).map(round_cost)
}

fn round_cost(cost: f64) -> f64 {
    (cost * 10000.0).round() / 10000.0
}

fn cost_label(run: &Value) -> String {
    run["est_cost_usd"]
        .as_f64()
        .map_or("unpriced".to_owned(), |cost| format!("${cost:.4}"))
}

fn detect_codeql() -> bool {
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    for dir in std::env::split_paths(&path_var) {
        let cand = dir.join("codeql");
        if cand.is_file() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if let Ok(meta) = std::fs::metadata(&cand)
                    && (meta.permissions().mode() & 0o111) != 0
                {
                    return true;
                }
            }
            #[cfg(not(unix))]
            {
                return true;
            }
        }
    }
    false
}

async fn query_preflight() -> Value {
    let anthropic_key_set = std::env::var("ANTHROPIC_API_KEY")
        .map(|v| !v.trim().is_empty())
        .unwrap_or(false);
    let openai_key_set = std::env::var("OPENAI_API_KEY")
        .map(|v| !v.trim().is_empty())
        .unwrap_or(false);
    let (twin_c_image, twin_foundry_image, twin_node_image, codeql_available) =
        tokio::task::spawn_blocking(|| {
            (
                has_local_image(DEFAULT_TWIN_C_IMAGE),
                has_local_image(DEFAULT_TWIN_FOUNDRY_IMAGE),
                has_local_image(DEFAULT_TWIN_NODE_IMAGE),
                detect_codeql(),
            )
        })
        .await
        .unwrap_or((false, false, false, false));

    json!({
        "version": env!("CARGO_PKG_VERSION"),
        "anthropic_key_set": anthropic_key_set,
        "openai_key_set": openai_key_set,
        "twin_c_image": twin_c_image,
        "twin_foundry_image": twin_foundry_image,
        "twin_node_image": twin_node_image,
        "codeql_available": codeql_available,
    })
}

fn read_blob_preview(store: &Store, sha256: &str, max_chars: usize) -> String {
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

fn parse_twin_spec_meta(mode: &str, verdict: &str, raw_spec: &str, created_at: &str) -> Value {
    let Ok(val) = serde_json::from_str::<Value>(raw_spec) else {
        return Value::Null;
    };
    if let Some(recipe) = val.get("recipe").and_then(Value::as_str) {
        let default_img = match recipe {
            "foundry" => DEFAULT_TWIN_FOUNDRY_IMAGE,
            "c_harness" | "c_project" => DEFAULT_TWIN_C_IMAGE,
            "module_http" => DEFAULT_TWIN_NODE_IMAGE,
            _ => "",
        };
        let image = val
            .get("image")
            .and_then(Value::as_str)
            .unwrap_or(default_img);
        return json!({
            "has_replay_spec": true,
            "replay_kind": "digital_twin",
            "mode": mode,
            "verdict": verdict,
            "recipe": recipe,
            "image": image,
            "network": "none",
            "test_sol_name": val.get("test_sol_name").and_then(Value::as_str),
            "build_preset": val.get("build_preset").and_then(Value::as_str),
            "binary_path": val.get("binary_path").and_then(Value::as_str),
            "rationale": val.get("rationale").and_then(Value::as_str),
            "created_at": created_at,
        });
    }
    if let Some(spec) = val.get("spec") {
        let oracle_kind = spec
            .get("oracle")
            .and_then(|o| o.get("kind").or_else(|| o.get("type")))
            .and_then(Value::as_str)
            .unwrap_or("declarative");
        let probe_method = spec
            .get("probe")
            .and_then(|p| p.get("method"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let probe_path = spec
            .get("probe")
            .and_then(|p| p.get("path"))
            .and_then(Value::as_str)
            .unwrap_or("");
        return json!({
            "has_replay_spec": true,
            "replay_kind": "live_url",
            "mode": mode,
            "verdict": verdict,
            "recipe": "http_proof",
            "oracle": oracle_kind,
            "probe_method": probe_method,
            "probe_path": probe_path,
            "passed_replays": val.get("passed_replays").and_then(Value::as_u64),
            "total_replays": val.get("total_replays").and_then(Value::as_u64),
            "created_at": created_at,
        });
    }
    Value::Null
}

fn load_code_context_lines(
    repo_path: &str,
    file_path: &str,
    line_start: i64,
    line_end: i64,
    stale_on_disk: bool,
) -> (Vec<String>, Vec<String>, i64) {
    if stale_on_disk || repo_path.is_empty() || file_path.is_empty() || line_start < 1 {
        return (Vec::new(), Vec::new(), line_start.max(1));
    }
    let repo = PathBuf::from(repo_path);
    let Ok(abs) = confine_path(&repo, file_path) else {
        return (Vec::new(), Vec::new(), line_start.max(1));
    };
    let Ok(src) = std::fs::read_to_string(&abs) else {
        return (Vec::new(), Vec::new(), line_start.max(1));
    };
    let lines: Vec<&str> = src.lines().collect();
    if lines.is_empty() {
        return (Vec::new(), Vec::new(), line_start.max(1));
    }
    let s = (line_start as usize).min(lines.len());
    let e = (line_end.max(line_start) as usize).min(lines.len());
    let before_start = s.saturating_sub(3).max(1);
    let after_end = (e + 3).min(lines.len());
    let before = if before_start < s {
        lines[before_start - 1..s - 1]
            .iter()
            .map(|l| (*l).to_owned())
            .collect()
    } else {
        Vec::new()
    };
    let after = if e < after_end {
        lines[e..after_end]
            .iter()
            .map(|l| (*l).to_owned())
            .collect()
    } else {
        Vec::new()
    };
    (before, after, before_start as i64)
}

fn enrich_findings_with_proofs(
    store: &Store,
    findings: &[crate::finding::DetailedFinding],
    repo_path: &str,
) -> Result<Vec<Value>, String> {
    store.with_conn(|conn| {
        let mut http_stmt = conn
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
            .map_err(|e| format!("prepare http_exchange query failed: {e}"))?;
        let mut twin_stmt = conn
            .prepare(
                "SELECT b.role, b.note, b.position,
                        e.id, e.file_path, e.blob_sha256, e.blob_len, e.captured_at
                 FROM finding_evidence_bindings b
                 JOIN evidence_snapshots e ON e.id = b.snapshot_id
                 WHERE b.finding_id = ?1 AND e.kind = 'twin_log'
                 ORDER BY b.position ASC, b.id ASC",
            )
            .map_err(|e| format!("prepare twin_log query failed: {e}"))?;
        let mut spec_stmt = conn
            .prepare(
                "SELECT mode, verdict, twin_spec, created_at
                 FROM finding_verifications
                 WHERE finding_id = ?1 AND twin_spec IS NOT NULL
                   AND twin_spec != '' AND twin_spec != '{}'
                 ORDER BY id DESC LIMIT 1",
            )
            .map_err(|e| format!("prepare twin_spec query failed: {e}"))?;
        let mut node_stmt = conn
            .prepare("SELECT node_id FROM findings WHERE id = ?1")
            .map_err(|e| format!("prepare finding node_id query failed: {e}"))?;

        let mut enriched = Vec::with_capacity(findings.len());
        for f in findings {
            let mut obj = serde_json::to_value(f)
                .map_err(|e| format!("serialize finding #{} failed: {e}", f.id))?;
            let node_id: Option<i64> = node_stmt
                .query_row(params![f.id], |r| r.get(0))
                .ok()
                .flatten();

            let http_exchanges: Vec<Value> = http_stmt
                .query_map(params![f.id], |r| {
                    let role: String = r.get(0)?;
                    let note: String = r.get(1)?;
                    let position: i64 = r.get(2)?;
                    let snapshot_id: String = r.get(3)?;
                    let method: String = r.get(4)?;
                    let url: String = r.get(5)?;
                    let http_status: i64 = r.get(6)?;
                    let req_head: String = r.get(7)?;
                    let resp_head: String = r.get(8)?;
                    let blob_sha256: String = r.get(9)?;
                    let blob_len: i64 = r.get(10)?;
                    let resp_sha256: String = r.get(11)?;
                    let resp_len: i64 = r.get(12)?;
                    let captured_at: String = r.get(13)?;
                    let req_body_preview =
                        read_blob_preview(store, &blob_sha256, MAX_HTTP_REQ_PREVIEW_CHARS);
                    let resp_body_preview =
                        read_blob_preview(store, &resp_sha256, MAX_HTTP_RESP_PREVIEW_CHARS);
                    Ok(json!({
                        "snapshot_id": snapshot_id,
                        "role": role,
                        "note": note,
                        "position": position,
                        "method": method,
                        "url": url,
                        "http_status": http_status,
                        "req_head": req_head,
                        "resp_head": resp_head,
                        "blob_sha256": blob_sha256,
                        "blob_len": blob_len,
                        "resp_sha256": resp_sha256,
                        "resp_len": resp_len,
                        "req_body_preview": redact_secrets(&req_body_preview),
                        "resp_body_preview": redact_secrets(&resp_body_preview),
                        "captured_at": captured_at,
                    }))
                })
                .map_err(|e| format!("query http_exchanges for #{} failed: {e}", f.id))?
                .flatten()
                .collect();

            let twin_logs: Vec<Value> = twin_stmt
                .query_map(params![f.id], |r| {
                    let role: String = r.get(0)?;
                    let note: String = r.get(1)?;
                    let position: i64 = r.get(2)?;
                    let snapshot_id: String = r.get(3)?;
                    let recipe: String = r.get(4)?;
                    let blob_sha256: String = r.get(5)?;
                    let blob_len: i64 = r.get(6)?;
                    let captured_at: String = r.get(7)?;
                    let log_preview =
                        read_blob_preview(store, &blob_sha256, MAX_TWIN_LOG_PREVIEW_CHARS);
                    let (exit_code, timed_out) = parse_twin_log_header(&log_preview);
                    Ok(json!({
                        "snapshot_id": snapshot_id,
                        "role": role,
                        "note": note,
                        "position": position,
                        "recipe": recipe,
                        "exit_code": exit_code,
                        "timed_out": timed_out,
                        "blob_sha256": blob_sha256,
                        "blob_len": blob_len,
                        "log_preview": log_preview,
                        "captured_at": captured_at,
                    }))
                })
                .map_err(|e| format!("query twin_logs for #{} failed: {e}", f.id))?
                .flatten()
                .collect();

            let twin_spec: Value = spec_stmt
                .query_row(params![f.id], |r| {
                    let mode: String = r.get(0)?;
                    let verdict: String = r.get(1)?;
                    let raw: String = r.get(2)?;
                    let created_at: String = r.get(3)?;
                    Ok(parse_twin_spec_meta(&mode, &verdict, &raw, &created_at))
                })
                .unwrap_or(Value::Null);

            let (context_before, context_after, context_start_line) = load_code_context_lines(
                repo_path,
                &f.file_path,
                f.line_start,
                f.line_end,
                f.quality.stale_on_disk,
            );

            if let Some(map) = obj.as_object_mut() {
                map.insert("node_id".to_owned(), json!(node_id));
                map.insert("http_exchanges".to_owned(), json!(http_exchanges));
                map.insert("twin_logs".to_owned(), json!(twin_logs));
                map.insert("twin_spec".to_owned(), twin_spec);
                map.insert("context_before".to_owned(), json!(context_before));
                map.insert("context_after".to_owned(), json!(context_after));
                map.insert("context_start_line".to_owned(), json!(context_start_line));
            }
            enriched.push(obj);
        }
        Ok(enriched)
    })
}

fn query_runs(store: &Store) -> Result<Value, String> {
    store.with_conn(|conn| {
        let mut stmt = conn
            .prepare(
                "SELECT r.id, r.target_id, t.name, t.repo_path, r.goal, r.model, r.status,
                        r.stop_reason, r.input_tokens, r.output_tokens,
                        r.cache_read_tokens, r.cache_write_tokens, r.created_at, COALESCE(r.finished_at, ''),
                        (SELECT COUNT(*) FROM findings f WHERE f.run_id = r.id),
                        (SELECT COUNT(*) FROM findings f WHERE f.run_id = r.id AND f.status IN ('open','confirmed')),
                        (SELECT COUNT(*) FROM findings f WHERE f.run_id = r.id AND f.status = 'false_positive'),
                        r.cost_usd
                 FROM runs r
                 JOIN targets t ON t.id = r.target_id
                 ORDER BY r.id DESC
                 LIMIT 50",
            )
            .map_err(|e| format!("query runs failed: {e}"))?;
        let rows = stmt
            .query_map([], |r| {
                let model: String = r.get(5)?;
                let in_tok: i64 = r.get(8)?;
                let out_tok: i64 = r.get(9)?;
                let cr_opt: Option<i64> = r.get(10)?;
                let cw_opt: Option<i64> = r.get(11)?;
                let cr = cr_opt.unwrap_or(0);
                let cw = cw_opt.unwrap_or(0);
                let denom = (in_tok + cr + cw).max(0);
                let cache_ratio = if denom > 0 {
                    cr as f64 / denom as f64
                } else {
                    0.0
                };
                Ok(json!({
                    "id": r.get::<_, i64>(0)?,
                    "target_id": r.get::<_, i64>(1)?,
                    "target_name": r.get::<_, String>(2)?,
                    "repo_path": r.get::<_, String>(3)?,
                    "goal": r.get::<_, String>(4)?,
                    "model": model,
                    "status": r.get::<_, String>(6)?,
                    "stop_reason": r.get::<_, String>(7)?,
                    "input_tokens": in_tok,
                    "output_tokens": out_tok,
                    "cache_read_tokens": cr_opt,
                    "cache_write_tokens": cw_opt,
                    "cache_read_ratio": (cache_ratio * 1000.0).round() / 10.0,
                    "est_cost_usd": r.get::<_, Option<f64>>(17)?.map(round_cost).or_else(|| estimate_cost_usd(&model, in_tok, out_tok, cr, cw)),
                    "created_at": r.get::<_, String>(12)?,
                    "finished_at": r.get::<_, String>(13)?,
                    "findings_total": r.get::<_, i64>(14)?,
                    "findings_active": r.get::<_, i64>(15)?,
                    "findings_fp": r.get::<_, i64>(16)?,
                }))
            })
            .map_err(|e| format!("map runs failed: {e}"))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| format!("decode run failed: {e}"))?);
        }
        Ok(json!({ "runs": out }))
    })
}

fn classify_lane(worker: &str, kind: &str) -> &'static str {
    let w = worker.to_ascii_lowercase();
    if w.starts_with("threat") || kind.starts_with("threat") {
        "threat_model"
    } else if w.starts_with("planner") || kind.starts_with("planner") {
        "planner"
    } else if w.starts_with("live-verify") || kind == "live_verify_stop" {
        "live_verify"
    } else if w.starts_with("verify") {
        "verifier"
    } else if w.starts_with("sweep") || w.starts_with("outlier") || kind == "sweep_batch" {
        "sweep"
    } else if w.starts_with("variant") || kind == "variant_plan" {
        "variant"
    } else {
        "workers"
    }
}

fn query_run_overview(store: &Store, run_id: i64) -> Result<Value, String> {
    struct RunMetaRow {
        target_id: i64,
        t_name: String,
        repo_path: String,
        goal: String,
        model: String,
        status: String,
        stop_reason: String,
        in_tok: i64,
        out_tok: i64,
        cr_opt: Option<i64>,
        cw_opt: Option<i64>,
        created_at: String,
        finished_at: String,
        cost_usd: Option<f64>,
    }

    let (target_id, repo_path, run_meta, model_name, lanes, threat_model) = store.with_conn(|conn| {
        let row = conn
            .query_row(
                "SELECT r.target_id, t.name, t.repo_path, r.goal, r.model, r.status, r.stop_reason,
                        r.input_tokens, r.output_tokens, r.cache_read_tokens, r.cache_write_tokens,
                        r.created_at, COALESCE(r.finished_at, ''), r.cost_usd
                 FROM runs r JOIN targets t ON t.id = r.target_id
                 WHERE r.id = ?1",
                params![run_id],
                |r| {
                    Ok(RunMetaRow {
                        target_id: r.get(0)?,
                        t_name: r.get(1)?,
                        repo_path: r.get(2)?,
                        goal: r.get(3)?,
                        model: r.get(4)?,
                        status: r.get(5)?,
                        stop_reason: r.get(6)?,
                        in_tok: r.get(7)?,
                        out_tok: r.get(8)?,
                        cr_opt: r.get(9)?,
                        cw_opt: r.get(10)?,
                        created_at: r.get(11)?,
                        finished_at: r.get(12)?,
                        cost_usd: r.get(13)?,
                    })
                },
            )
            .map_err(|_| format!("run #{run_id} not found"))?;

        let cr = row.cr_opt.unwrap_or(0);
        let cw = row.cw_opt.unwrap_or(0);
        let denom = (row.in_tok + cr + cw).max(0);
        let cache_ratio = if denom > 0 { cr as f64 / denom as f64 } else { 0.0 };
        let est_cost = row
            .cost_usd
            .map(round_cost)
            .or_else(|| estimate_cost_usd(&row.model, row.in_tok, row.out_tok, cr, cw));
        let repo_path = row.repo_path.clone();
        let run_meta = json!({
            "id": run_id,
            "target_id": row.target_id,
            "target_name": row.t_name,
            "repo_path": row.repo_path,
            "goal": row.goal,
            "model": row.model,
            "status": row.status,
            "stop_reason": row.stop_reason,
            "input_tokens": row.in_tok,
            "output_tokens": row.out_tok,
            "cache_read_tokens": row.cr_opt,
            "cache_write_tokens": row.cw_opt,
            "cache_read_ratio": (cache_ratio * 1000.0).round() / 10.0,
            "est_cost_usd": est_cost,
            "created_at": row.created_at,
            "finished_at": row.finished_at,
        });
        let target_id = row.target_id;
        let model = row.model;

        #[derive(Default)]
        struct LaneAcc {
            tool_calls: i64,
            errors: i64,
            input_tokens: i64,
            output_tokens: i64,
            cache_read_tokens: i64,
            cache_write_tokens: i64,
        }
        let mut by_lane: BTreeMap<&'static str, LaneAcc> = BTreeMap::new();
        let mut st = conn
            .prepare(
                "SELECT worker, kind, is_error, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens
                 FROM activity WHERE run_id = ?1",
            )
            .map_err(|e| format!("query lane activity failed: {e}"))?;
        let rows = st
            .query_map(params![run_id], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, i64>(5)?,
                    r.get::<_, i64>(6)?,
                ))
            })
            .map_err(|e| format!("map lane activity failed: {e}"))?;
        for row in rows.flatten() {
            let (w, k, err, it, ot, crt, cwt) = row;
            let lane = classify_lane(&w, &k);
            let e = by_lane.entry(lane).or_default();
            if k == "tool_use" || k == "sweep_batch" {
                e.tool_calls += 1;
            }
            if err != 0 {
                e.errors += 1;
            }
            e.input_tokens += it;
            e.output_tokens += ot;
            e.cache_read_tokens += crt;
            e.cache_write_tokens += cwt;
        }
        let lanes: Vec<Value> = by_lane
            .into_iter()
            .map(|(lane, a)| {
                let cost = estimate_cost_usd(
                    &model,
                    a.input_tokens,
                    a.output_tokens,
                    a.cache_read_tokens,
                    a.cache_write_tokens,
                );
                json!({
                    "lane": lane,
                    "tool_calls": a.tool_calls,
                    "errors": a.errors,
                    "input_tokens": a.input_tokens,
                    "output_tokens": a.output_tokens,
                    "cache_read_tokens": a.cache_read_tokens,
                    "cache_write_tokens": a.cache_write_tokens,
                    "est_cost_usd": cost,
                })
            })
            .collect();

        let threat_model: String = conn
            .query_row(
                "SELECT COALESCE(json_extract(payload, '$.content'), '')
                 FROM exploration_nodes
                 WHERE run_id = ?1 AND kind = 'digest' AND state = 'active'
                 ORDER BY id DESC LIMIT 1",
                params![run_id],
                |r| r.get(0),
            )
            .unwrap_or_default();

        Ok((target_id, repo_path, run_meta, model, lanes, threat_model))
    })?;

    let coverage = coverage_counts(store, target_id, run_id)?;
    let detailed = list_findings_detailed(store, run_id)?;
    let findings = enrich_findings_with_proofs(store, &detailed, &repo_path)?;
    let _ = model_name;
    Ok(json!({
        "run": run_meta,
        "coverage": coverage,
        "lanes": lanes,
        "threat_model": threat_model,
        "findings": findings,
    }))
}

fn query_run_sarif(store: &Store, run_id: i64) -> Result<Value, String> {
    store.with_conn(|conn| {
        conn.query_row("SELECT id FROM runs WHERE id = ?1", params![run_id], |r| {
            r.get::<_, i64>(0)
        })
        .map_err(|_| format!("run #{run_id} not found"))
    })?;
    let findings = list_findings_detailed(store, run_id)?;
    Ok(to_sarif_json(store, run_id, &findings))
}

fn query_run_graph(store: &Store, run_id: i64) -> Result<Value, String> {
    store.with_conn(|conn| {
        let target_id: i64 = conn
            .query_row("SELECT target_id FROM runs WHERE id = ?1", params![run_id], |r| {
                r.get(0)
            })
            .map_err(|_| format!("run #{run_id} not found"))?;

        let mut goals = Vec::new();
        {
            let mut st = conn
                .prepare(
                    "SELECT id, state, owner,
                            COALESCE(json_extract(payload, '$.goal'), json_extract(payload, '$.summary'), ''),
                            created_at
                     FROM exploration_nodes
                     WHERE run_id = ?1 AND kind = 'goal'
                     ORDER BY id ASC",
                )
                .map_err(|e| format!("query goals failed: {e}"))?;
            let rows = st
                .query_map(params![run_id], |r| {
                    Ok(json!({
                        "id": r.get::<_, i64>(0)?,
                        "state": r.get::<_, String>(1)?,
                        "owner": r.get::<_, String>(2)?,
                        "summary": r.get::<_, String>(3)?,
                        "created_at": r.get::<_, String>(4)?,
                    }))
                })
                .map_err(|e| format!("map goals failed: {e}"))?;
            for r in rows.flatten() {
                goals.push(r);
            }
        }

        let mut intents = Vec::new();
        {
            let mut st = conn
                .prepare(
                    "SELECT id, state, owner,
                            COALESCE(json_extract(payload, '$.summary'), ''),
                            COALESCE(json_extract(payload, '$.scope_paths'), ''),
                            COALESCE(json_extract(payload, '$.rationale'), ''),
                            created_at
                     FROM exploration_nodes
                     WHERE run_id = ?1 AND kind = 'intent'
                     ORDER BY id ASC",
                )
                .map_err(|e| format!("query intents failed: {e}"))?;
            let rows = st
                .query_map(params![run_id], |r| {
                    Ok(json!({
                        "id": r.get::<_, i64>(0)?,
                        "state": r.get::<_, String>(1)?,
                        "owner": r.get::<_, String>(2)?,
                        "summary": r.get::<_, String>(3)?,
                        "scope_paths": r.get::<_, String>(4)?,
                        "rationale": r.get::<_, String>(5)?,
                        "created_at": r.get::<_, String>(6)?,
                    }))
                })
                .map_err(|e| format!("map intents failed: {e}"))?;
            for r in rows.flatten() {
                intents.push(r);
            }
        }

        let mut facts = Vec::new();
        {
            let mut st = conn
                .prepare(
                    "SELECT id, state, owner,
                            COALESCE(json_extract(payload, '$.summary'), ''),
                            COALESCE(json_extract(payload, '$.file_path'), ''),
                            COALESCE(json_extract(payload, '$.untested_dimensions'), ''),
                            created_at
                     FROM exploration_nodes
                     WHERE run_id = ?1 AND kind = 'fact'
                     ORDER BY id DESC LIMIT 200",
                )
                .map_err(|e| format!("query facts failed: {e}"))?;
            let rows = st
                .query_map(params![run_id], |r| {
                    Ok(json!({
                        "id": r.get::<_, i64>(0)?,
                        "state": r.get::<_, String>(1)?,
                        "owner": r.get::<_, String>(2)?,
                        "summary": r.get::<_, String>(3)?,
                        "file_path": r.get::<_, String>(4)?,
                        "untested_dimensions": r.get::<_, String>(5)?,
                        "created_at": r.get::<_, String>(6)?,
                    }))
                })
                .map_err(|e| format!("map facts failed: {e}"))?;
            for r in rows.flatten() {
                facts.push(r);
            }
        }

        let mut modules = Vec::new();
        {
            let mut st = conn
                .prepare(
                    "SELECT a.file_path, COALESCE(a.line_end, 0),
                            EXISTS(
                                SELECT 1 FROM exploration_anchors ea
                                JOIN exploration_nodes n ON n.id = ea.node_id
                                WHERE ea.asset_id = a.id AND n.run_id = ?2 AND n.kind <> 'finding'
                            ) AS audited
                     FROM assets a
                     WHERE a.target_id = ?1 AND a.kind = 'module'
                     ORDER BY audited ASC, COALESCE(a.line_end, 0) DESC, a.file_path ASC
                     LIMIT 600",
                )
                .map_err(|e| format!("query modules failed: {e}"))?;
            let rows = st
                .query_map(params![target_id, run_id], |r| {
                    Ok(json!({
                        "file_path": r.get::<_, String>(0)?,
                        "lines": r.get::<_, i64>(1)?,
                        "audited": r.get::<_, i64>(2)? != 0,
                    }))
                })
                .map_err(|e| format!("map modules failed: {e}"))?;
            for r in rows.flatten() {
                modules.push(r);
            }
        }

        let mut finding_nodes = Vec::new();
        {
            let mut st = conn
                .prepare(
                    "SELECT COALESCE(f.node_id, -f.id), f.id, f.name, f.severity, f.status,
                            f.proof_level, f.vuln_class,
                            COALESCE(e.file_path, ''), COALESCE(e.line_start, 0), COALESCE(e.line_end, 0),
                            COALESCE(n.state, 'confirmed'), COALESCE(n.owner, ''), f.summary
                     FROM findings f
                     LEFT JOIN exploration_nodes n ON n.id = f.node_id
                     LEFT JOIN finding_evidence_bindings b ON b.finding_id = f.id AND b.position = 0
                     LEFT JOIN evidence_snapshots e ON e.id = b.snapshot_id
                     WHERE f.run_id = ?1
                     ORDER BY f.id ASC",
                )
                .map_err(|e| format!("query finding nodes failed: {e}"))?;
            let rows = st
                .query_map(params![run_id], |r| {
                    Ok(json!({
                        "id": r.get::<_, i64>(0)?,
                        "finding_id": r.get::<_, i64>(1)?,
                        "name": r.get::<_, String>(2)?,
                        "severity": r.get::<_, String>(3)?,
                        "status": r.get::<_, String>(4)?,
                        "proof_level": r.get::<_, String>(5)?,
                        "vuln_class": r.get::<_, String>(6)?,
                        "file_path": r.get::<_, String>(7)?,
                        "line_start": r.get::<_, i64>(8)?,
                        "line_end": r.get::<_, i64>(9)?,
                        "state": r.get::<_, String>(10)?,
                        "owner": r.get::<_, String>(11)?,
                        "summary": r.get::<_, String>(12)?,
                    }))
                })
                .map_err(|e| format!("map finding nodes failed: {e}"))?;
            for r in rows.flatten() {
                finding_nodes.push(r);
            }
        }

        let mut edges = Vec::new();
        {
            let mut st = conn
                .prepare(
                    "SELECT rowid, src_id, dst_id, rel
                     FROM exploration_edges
                     WHERE run_id = ?1
                     ORDER BY rowid ASC",
                )
                .map_err(|e| format!("query exploration_edges failed: {e}"))?;
            let rows = st
                .query_map(params![run_id], |r| {
                    Ok(json!({
                        "id": r.get::<_, i64>(0)?,
                        "from_node_id": r.get::<_, i64>(1)?,
                        "to_node_id": r.get::<_, i64>(2)?,
                        "relation": r.get::<_, String>(3)?,
                    }))
                })
                .map_err(|e| format!("map exploration_edges failed: {e}"))?;
            for r in rows.flatten() {
                edges.push(r);
            }
        }

        let mut activity = Vec::new();
        {
            let mut st = conn
                .prepare(
                    "SELECT id, worker, kind, tool, is_error, summary,
                            input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, created_at
                     FROM activity
                     WHERE run_id = ?1
                     ORDER BY id DESC LIMIT 200",
                )
                .map_err(|e| format!("query activity failed: {e}"))?;
            let rows = st
                .query_map(params![run_id], |r| {
                    Ok(json!({
                        "id": r.get::<_, i64>(0)?,
                        "worker": r.get::<_, String>(1)?,
                        "kind": r.get::<_, String>(2)?,
                        "tool": r.get::<_, String>(3)?,
                        "is_error": r.get::<_, i64>(4)? != 0,
                        "summary": r.get::<_, String>(5)?,
                        "input_tokens": r.get::<_, i64>(6)?,
                        "output_tokens": r.get::<_, i64>(7)?,
                        "cache_read_tokens": r.get::<_, i64>(8)?,
                        "cache_write_tokens": r.get::<_, i64>(9)?,
                        "created_at": r.get::<_, String>(10)?,
                    }))
                })
                .map_err(|e| format!("map activity failed: {e}"))?;
            for r in rows.flatten() {
                activity.push(r);
            }
        }
        activity.reverse();

        Ok(json!({
            "goals": goals,
            "intents": intents,
            "facts": facts,
            "finding_nodes": finding_nodes,
            "edges": edges,
            "modules": modules,
            "activity": activity,
        }))
    })
}

async fn answer_side_question(
    store: &Store,
    run_id: i64,
    req: &SideQuestionRequest,
) -> Result<Value, String> {
    let overview = query_run_overview(store, run_id)?;
    let graph = query_run_graph(store, run_id)?;
    let model_id = overview["run"]["model"]
        .as_str()
        .unwrap_or(DEFAULT_MODEL)
        .to_owned();

    // Assemble a bounded, immutable context snapshot from SQLite + SHA-256 blobs.
    // Never touches or mutates the run's exploration graph or active workers.
    let mut snapshot = format!(
        "Run #{run_id} | Target: {} | Status: {} | Findings: {}\n",
        overview["run"]["target_name"].as_str().unwrap_or(""),
        overview["run"]["status"].as_str().unwrap_or(""),
        overview["findings"].as_array().map(Vec::len).unwrap_or(0),
    );
    if let Some(fnds) = overview["findings"].as_array() {
        snapshot.push_str("\n## Findings\n");
        for f in fnds.iter().take(40) {
            let line = format!(
                "- #{} [{} {} status={}] {} ({}:{}-{}): {} | Guard check: {}\n",
                f["id"],
                f["severity"].as_str().unwrap_or(""),
                f["vuln_class"].as_str().unwrap_or(""),
                f["status"].as_str().unwrap_or(""),
                f["name"].as_str().unwrap_or(""),
                f["file_path"].as_str().unwrap_or(""),
                f["line_start"],
                f["line_end"],
                f["summary"].as_str().unwrap_or(""),
                f["counterevidence"].as_str().unwrap_or(""),
            );
            snapshot.push_str(&line);
            // Expand full code slice if the user @-mentioned this finding id or file!
            let id_tag = format!("#{}", f["id"]);
            let fp = f["file_path"].as_str().unwrap_or("");
            if (req.question.contains(&id_tag)
                || (!fp.is_empty()
                    && req
                        .question
                        .to_ascii_lowercase()
                        .contains(&fp.to_ascii_lowercase())))
                && let Some(code) = f["code_slice"].as_str()
                && !code.is_empty()
            {
                snapshot.push_str("  Code slice:\n  ```\n  ");
                snapshot.push_str(&code.chars().take(1200).collect::<String>());
                snapshot.push_str("\n  ```\n");
            }
        }
    }
    if let Some(facts) = graph["facts"].as_array() {
        snapshot.push_str("\n## Verified Guards & Facts\n");
        for ft in facts.iter().take(30) {
            let line = format!(
                "- [{} {}] {}: {}\n",
                ft["state"].as_str().unwrap_or(""),
                ft["owner"].as_str().unwrap_or(""),
                ft["file_path"].as_str().unwrap_or(""),
                ft["summary"].as_str().unwrap_or(""),
            );
            snapshot.push_str(&line);
        }
    }
    if snapshot.len() > 16 * 1024 {
        snapshot.truncate(16 * 1024);
    }

    // Try live LLM single-shot tool-free answer if an API key is configured; otherwise
    // fall back to deterministic offline snapshot search so /btw works even offline ($0).
    if let Ok((_, model)) = build_live_model(&model_id) {
        let mut prompt = format!("Immutable audit snapshot (read-only):\n{snapshot}\n\n");
        if !req.history.is_empty() {
            prompt.push_str("Prior side Q&A:\n");
            for h in req.history.iter().rev().take(6).rev() {
                prompt.push_str(&format!("{}: {}\n", h.role, h.text));
            }
            prompt.push('\n');
        }
        prompt.push_str(&format!("Operator question: {}", req.question.trim()));

        let mut agent = Agent::builder()
            .model(model)
            .printer(false)
            .system_prompt(
                "You are Sekiwake's read-only /btw side-question assistant. Answer concisely and concretely using ONLY the supplied immutable run snapshot (findings, code slices, verified guards, and intents). Never invent line numbers or claim facts absent from the snapshot.",
            )
            .build()
            .map_err(|e| format!("side-question agent failed: {e}"))?;
        let opts = InvokeOptions {
            limits: Some(InvokeLimits {
                turns: Some(1),
                ..Default::default()
            }),
            ..Default::default()
        };
        let res = agent.invoke_with(prompt, opts).await;
        let _ = agent.shutdown().await;
        if let Ok(r) = res {
            return Ok(json!({
                "mode": "llm",
                "model": model_id,
                "answer": r.to_string(),
            }));
        }
    }

    // Offline deterministic fallback over the immutable snapshot.
    let q_low = req.question.to_ascii_lowercase();
    let terms: Vec<&str> = q_low
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '.' && c != '/' && c != '#')
        .filter(|t| t.len() >= 2)
        .collect();
    let mut matches = Vec::new();
    for line in snapshot.lines() {
        let l_low = line.to_ascii_lowercase();
        if line.starts_with("- ") && terms.iter().any(|t| l_low.contains(t)) {
            matches.push(line.to_owned());
        }
    }
    let answer = if matches.is_empty() {
        format!(
            "(Offline /btw mode, no API key set.) Run #{run_id} has {} findings and {} recorded facts. Mention a finding like @#1 or a file path like @routes/login.ts to inspect its snapshot details.",
            overview["findings"].as_array().map(Vec::len).unwrap_or(0),
            graph["facts"].as_array().map(Vec::len).unwrap_or(0),
        )
    } else {
        format!(
            "(Offline /btw snapshot match, no API key set:)\n{}",
            matches.into_iter().take(12).collect::<Vec<_>>().join("\n")
        )
    };
    Ok(json!({
        "mode": "offline_snapshot",
        "model": "none",
        "answer": answer,
    }))
}

fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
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

fn render_run_report_markdown(store: &Store, run_id: i64) -> Result<String, String> {
    use std::fmt::Write as _;

    let overview = query_run_overview(store, run_id)?;
    let run = &overview["run"];
    let cov = &overview["coverage"];
    let all_findings = overview["findings"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let included: Vec<&Value> = all_findings
        .iter()
        .filter(|f| f["status"].as_str() != Some("false_positive"))
        .collect();
    let fp_count = all_findings.len().saturating_sub(included.len());

    let mut crit = 0usize;
    let mut high = 0usize;
    let mut med = 0usize;
    let mut low = 0usize;
    let mut info = 0usize;
    let mut executed = 0usize;
    for f in &included {
        match f["severity"].as_str().unwrap_or("") {
            "critical" => crit += 1,
            "high" => high += 1,
            "medium" => med += 1,
            "low" => low += 1,
            _ => info += 1,
        }
        if f["proof_level"].as_str() == Some("executed") {
            executed += 1;
        }
    }

    let mut md = String::new();
    let target_name = run["target_name"].as_str().unwrap_or("target");
    let _ = writeln!(
        &mut md,
        "# Sekiwake Security Review Report: {target_name} (Run #{run_id})\n"
    );
    let _ = writeln!(&mut md, "## Run Metadata\n");
    let _ = writeln!(&mut md, "| Field | Value |");
    let _ = writeln!(&mut md, "| --- | --- |");
    let _ = writeln!(&mut md, "| Target | `{target_name}` |");
    let _ = writeln!(
        &mut md,
        "| Repository | `{}` |",
        run["repo_path"].as_str().unwrap_or("")
    );
    let _ = writeln!(
        &mut md,
        "| Goal | {} |",
        run["goal"].as_str().unwrap_or("").replace('|', "\\|")
    );
    let _ = writeln!(
        &mut md,
        "| Model | `{}` |",
        run["model"].as_str().unwrap_or("")
    );
    let _ = writeln!(
        &mut md,
        "| Status | `{}` ({}) |",
        run["status"].as_str().unwrap_or(""),
        run["stop_reason"].as_str().unwrap_or("none")
    );
    let _ = writeln!(
        &mut md,
        "| Created | `{}` |",
        run["created_at"].as_str().unwrap_or("")
    );
    let finished = run["finished_at"].as_str().unwrap_or("");
    if !finished.is_empty() {
        let _ = writeln!(&mut md, "| Finished | `{finished}` |");
    }
    let est_cost = cost_label(run);
    let in_tok = run["input_tokens"].as_i64().unwrap_or(0);
    let out_tok = run["output_tokens"].as_i64().unwrap_or(0);
    let cache_ratio = run["cache_read_ratio"].as_f64().unwrap_or(0.0);
    let _ = writeln!(
        &mut md,
        "| Usage & Spend | {est_cost} ({in_tok} in / {out_tok} out, {cache_ratio:.1}% cache hit) |"
    );
    let _ = writeln!(
        &mut md,
        "| Coverage | Modules {}/{} | Entry Points {}/{} |",
        cov["modules_audited"].as_u64().unwrap_or(0),
        cov["modules_total"].as_u64().unwrap_or(0),
        cov["entry_points_audited"].as_u64().unwrap_or(0),
        cov["entry_points_total"].as_u64().unwrap_or(0),
    );
    let _ = writeln!(&mut md);

    let _ = writeln!(&mut md, "## Executive Summary\n");
    let _ = writeln!(
        &mut md,
        "- **Included Findings:** {} ({} executed proof, {} source trace; {} false positive excluded)",
        included.len(),
        executed,
        included.len().saturating_sub(executed),
        fp_count
    );
    let _ = writeln!(
        &mut md,
        "- **Severity Breakdown:** Critical: {crit} | High: {high} | Medium: {med} | Low: {low} | Info: {info}\n"
    );

    let threat_model = overview["threat_model"].as_str().unwrap_or("").trim();
    if !threat_model.is_empty() {
        let _ = writeln!(&mut md, "## Active Threat Model Digest\n");
        let _ = writeln!(&mut md, "{threat_model}\n");
    }

    let _ = writeln!(&mut md, "## Findings\n");
    if included.is_empty() {
        let _ = writeln!(
            &mut md,
            "_No active or confirmed findings remain after excluding false positives._\n"
        );
    } else {
        for f in included {
            let fid = f["id"].as_i64().unwrap_or(0);
            let sev = f["severity"].as_str().unwrap_or("info").to_uppercase();
            let name = f["name"].as_str().unwrap_or("Untitled finding");
            let vclass = f["vuln_class"].as_str().unwrap_or("");
            let status = f["status"].as_str().unwrap_or("open");
            let proof = f["proof_level"].as_str().unwrap_or("source_trace");
            let fp = f["file_path"].as_str().unwrap_or("");
            let ls = f["line_start"].as_i64().unwrap_or(0);
            let le = f["line_end"].as_i64().unwrap_or(0);
            let summary = f["summary"].as_str().unwrap_or("");
            let counter = f["counterevidence"].as_str().unwrap_or("");
            let code_slice = f["code_slice"].as_str().unwrap_or("");
            let report_md = f["report_md"].as_str().unwrap_or("");
            let sha = f["blob_sha256"].as_str().unwrap_or("");

            let _ = writeln!(&mut md, "### [{sev}] #{fid}: {name}\n");
            let _ = writeln!(
                &mut md,
                "- **Class:** `{vclass}` | **Status:** `{status}` | **Proof:** `{}` | **Location:** `{fp}:{ls}-{le}`",
                proof.to_uppercase()
            );
            if !sha.is_empty() {
                let _ = writeln!(&mut md, "- **Evidence SHA-256:** `{sha}`");
            }
            let _ = writeln!(&mut md, "\n**Summary**\n\n{summary}\n");
            if !counter.is_empty() {
                let _ = writeln!(&mut md, "**Counterevidence / Guard Check**\n\n{counter}\n");
            }
            if !code_slice.is_empty() {
                let _ = writeln!(&mut md, "**Code Evidence (`{fp}:{ls}-{le}`)**\n\n```");
                for (idx, line) in code_slice.lines().enumerate() {
                    let _ = writeln!(&mut md, "{:>4} | {line}", ls + idx as i64);
                }
                let _ = writeln!(&mut md, "```\n");
            }
            if let Some(exchanges) = f["http_exchanges"].as_array()
                && !exchanges.is_empty()
            {
                let _ = writeln!(&mut md, "**Executed HTTP Proofs**\n");
                for ex in exchanges {
                    let role = ex["role"].as_str().unwrap_or("reproducer");
                    let method = ex["method"].as_str().unwrap_or("");
                    let url = ex["url"].as_str().unwrap_or("");
                    let code = ex["http_status"].as_i64().unwrap_or(0);
                    let req_head = ex["req_head"].as_str().unwrap_or("");
                    let resp_head = ex["resp_head"].as_str().unwrap_or("");
                    let resp_prev = ex["resp_body_preview"].as_str().unwrap_or("");
                    let _ = writeln!(&mut md, "- `{role}`: `{method} {url}` -> HTTP `{code}`");
                    if !req_head.is_empty() || !resp_head.is_empty() {
                        let _ = writeln!(
                            &mut md,
                            "```http\n{req_head}\n---\n{resp_head}\n{resp_prev}\n```"
                        );
                    }
                }
                let _ = writeln!(&mut md);
            }
            if let Some(twins) = f["twin_logs"].as_array()
                && !twins.is_empty()
            {
                let _ = writeln!(&mut md, "**Digital Twin Proofs (`--network none`)**\n");
                for tw in twins {
                    let role = tw["role"].as_str().unwrap_or("reproducer");
                    let recipe = tw["recipe"].as_str().unwrap_or("twin");
                    let exit = tw["exit_code"]
                        .as_i64()
                        .map(|c| c.to_string())
                        .unwrap_or_else(|| "n/a".to_owned());
                    let prev = tw["log_preview"].as_str().unwrap_or("");
                    let _ = writeln!(
                        &mut md,
                        "- `{role}` recipe `{recipe}` (exit `{exit}`)\n```text\n{prev}\n```"
                    );
                }
                let _ = writeln!(&mut md);
            }
            if !report_md.trim().is_empty() {
                let _ = writeln!(&mut md, "**Detailed Analysis**\n\n{report_md}\n");
            }
            let _ = writeln!(&mut md, "---\n");
        }
    }

    Ok(md)
}

fn render_run_report_html(store: &Store, run_id: i64) -> Result<String, String> {
    use std::fmt::Write as _;

    let overview = query_run_overview(store, run_id)?;
    let run = &overview["run"];
    let cov = &overview["coverage"];
    let all_findings = overview["findings"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let included: Vec<&Value> = all_findings
        .iter()
        .filter(|f| f["status"].as_str() != Some("false_positive"))
        .collect();
    let fp_count = all_findings.len().saturating_sub(included.len());

    let mut crit = 0usize;
    let mut high = 0usize;
    let mut med = 0usize;
    let mut low = 0usize;
    let mut executed = 0usize;
    for f in &included {
        match f["severity"].as_str().unwrap_or("") {
            "critical" => crit += 1,
            "high" => high += 1,
            "medium" => med += 1,
            _ => low += 1,
        }
        if f["proof_level"].as_str() == Some("executed") {
            executed += 1;
        }
    }

    let target_name = html_escape(run["target_name"].as_str().unwrap_or("target"));
    let repo_path = html_escape(run["repo_path"].as_str().unwrap_or(""));
    let goal = html_escape(run["goal"].as_str().unwrap_or(""));
    let model = html_escape(run["model"].as_str().unwrap_or(""));
    let status = html_escape(run["status"].as_str().unwrap_or(""));
    let est_cost = cost_label(run);
    let cache_ratio = run["cache_read_ratio"].as_f64().unwrap_or(0.0);

    let mut html = String::with_capacity(8192);
    let _ = write!(
        &mut html,
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Sekiwake Report - {target_name} (Run #{run_id})</title>
<style>
:root {{
  --bg: #0b0e14; --panel: #121722; --border: #253047; --text: #e6edf7; --muted: #8b9bb4;
  --accent: #5ea1ff; --crit: #ff5c7a; --high: #ff944d; --med: #f2c94c; --ok: #3ddc97;
  --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, sans-serif;
}}
* {{ box-sizing: border-box; }}
body {{ margin: 0; padding: 28px; background: var(--bg); color: var(--text); font-family: var(--sans); font-size: 14px; line-height: 1.5; }}
.wrap {{ max-width: 1020px; margin: 0 auto; }}
.toolbar {{ display: flex; justify-content: space-between; align-items: center; margin-bottom: 18px; }}
.print-btn {{ background: #1e3a6e; color: #fff; border: 1px solid var(--accent); border-radius: 6px; padding: 7px 14px; cursor: pointer; font-weight: 600; }}
h1 {{ margin: 0 0 6px; font-size: 24px; }}
h2 {{ margin: 24px 0 10px; font-size: 17px; border-bottom: 1px solid var(--border); padding-bottom: 6px; }}
.meta-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 10px; margin: 14px 0 20px; }}
.meta-box {{ background: var(--panel); border: 1px solid var(--border); border-radius: 8px; padding: 10px 12px; }}
.meta-box .k {{ font-size: 11px; text-transform: uppercase; letter-spacing: 0.05em; color: var(--muted); }}
.meta-box .v {{ font-size: 16px; font-weight: 700; margin-top: 2px; }}
.finding {{ background: var(--panel); border: 1px solid var(--border); border-radius: 10px; margin-bottom: 16px; overflow: hidden; break-inside: avoid; }}
.f-head {{ padding: 12px 16px; background: #171e2d; border-bottom: 1px solid var(--border); display: flex; flex-wrap: wrap; gap: 8px; justify-content: space-between; align-items: center; }}
.f-body {{ padding: 14px 16px; display: grid; gap: 10px; }}
.badge {{ display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; border: 1px solid var(--border); }}
.b-critical {{ background: rgba(255,92,122,0.16); color: var(--crit); border-color: rgba(255,92,122,0.5); }}
.b-high {{ background: rgba(255,148,77,0.16); color: var(--high); border-color: rgba(255,148,77,0.5); }}
.b-medium {{ background: rgba(242,201,76,0.15); color: var(--med); border-color: rgba(242,201,76,0.5); }}
.b-low, .b-info {{ background: rgba(110,198,255,0.15); color: var(--accent); border-color: rgba(110,198,255,0.4); }}
.b-executed {{ background: rgba(61,220,151,0.18); color: var(--ok); border-color: rgba(61,220,151,0.5); }}
.b-muted {{ color: var(--muted); }}
pre {{ margin: 0; padding: 10px 12px; background: #090c12; border: 1px solid var(--border); border-radius: 6px; font-family: var(--mono); font-size: 12px; white-space: pre-wrap; word-break: break-word; overflow-x: auto; }}
.guard {{ border-left: 3px solid var(--accent); padding: 8px 12px; background: rgba(94,161,255,0.08); border-radius: 0 6px 6px 0; }}
.loc {{ font-family: var(--mono); font-size: 12px; color: var(--accent); }}
.proof-grid {{ display: grid; grid-template-columns: 1fr 1fr; gap: 10px; }}
@media (max-width: 760px) {{ .proof-grid {{ grid-template-columns: 1fr; }} }}
@page {{ margin: 15mm; }}
@media print {{
  body {{ background: #ffffff; color: #111827; padding: 0; font-size: 11.5px; }}
  .toolbar .print-btn {{ display: none !important; }}
  .meta-box, .finding {{ background: #ffffff; border-color: #d1d5db; }}
  .f-head {{ background: #f3f4f6; border-color: #d1d5db; }}
  pre {{ background: #f9fafb; border-color: #d1d5db; color: #111827; }}
  .guard {{ background: #eff6ff; border-left-color: #2563eb; }}
  .loc {{ color: #1d4ed8; }}
  .badge {{ border-color: #9ca3af; color: #111827; background: #f3f4f6; }}
  .b-critical {{ color: #b91c1c; border-color: #ef4444; background: #fee2e2; }}
  .b-high {{ color: #c2410c; border-color: #f97316; background: #ffedd5; }}
  .b-executed {{ color: #047857; border-color: #10b981; background: #d1fae5; }}
}}
</style>
</head>
<body>
<div class="wrap">
  <div class="toolbar">
    <div>
      <h1>Sekiwake Security Review Report: {target_name}</h1>
      <div style="color:var(--muted);font-size:12px">Run #{run_id} | Repo: <code>{repo_path}</code> | Model: <code>{model}</code> | Status: <code>{status}</code></div>
    </div>
    <button class="print-btn" onclick="window.print()">Print / Save PDF</button>
  </div>
  <div style="margin-bottom:14px;color:var(--muted)"><strong>Goal:</strong> {goal}</div>
  <div class="meta-grid">
    <div class="meta-box"><div class="k">Included Findings</div><div class="v">{} ({executed} executed)</div><div style="font-size:12px;color:var(--muted)">{fp_count} false positive excluded</div></div>
    <div class="meta-box"><div class="k">Severity Mix</div><div class="v">{crit}C / {high}H / {med}M / {low}L</div><div style="font-size:12px;color:var(--muted)">Active + fixed findings</div></div>
    <div class="meta-box"><div class="k">Coverage</div><div class="v">{} / {} modules</div><div style="font-size:12px;color:var(--muted)">Surfaces: {}/{}</div></div>
    <div class="meta-box"><div class="k">Usage & Spend</div><div class="v">{est_cost}</div><div style="font-size:12px;color:var(--muted)">{cache_ratio:.1}% cache hit</div></div>
  </div>
"#,
        included.len(),
        cov["modules_audited"].as_u64().unwrap_or(0),
        cov["modules_total"].as_u64().unwrap_or(0),
        cov["entry_points_audited"].as_u64().unwrap_or(0),
        cov["entry_points_total"].as_u64().unwrap_or(0),
    );

    let threat_model = overview["threat_model"].as_str().unwrap_or("").trim();
    if !threat_model.is_empty() {
        let _ = write!(
            &mut html,
            "<h2>Active Threat Model Digest</h2><pre>{}</pre>",
            html_escape(threat_model)
        );
    }

    let _ = writeln!(&mut html, "<h2>Findings ({})</h2>", included.len());
    if included.is_empty() {
        let _ = writeln!(
            &mut html,
            "<p style=\"color:var(--muted)\">No findings remain after excluding false positives.</p>"
        );
    } else {
        for f in included {
            let fid = f["id"].as_i64().unwrap_or(0);
            let sev_raw = f["severity"].as_str().unwrap_or("info");
            let sev_cls = match sev_raw {
                "critical" => "b-critical",
                "high" => "b-high",
                "medium" => "b-medium",
                _ => "b-low",
            };
            let name = html_escape(f["name"].as_str().unwrap_or("Untitled"));
            let vclass = html_escape(f["vuln_class"].as_str().unwrap_or(""));
            let st = html_escape(f["status"].as_str().unwrap_or("open"));
            let proof = f["proof_level"].as_str().unwrap_or("source_trace");
            let proof_cls = if proof == "executed" {
                "b-executed"
            } else {
                "b-muted"
            };
            let fp = html_escape(f["file_path"].as_str().unwrap_or(""));
            let ls = f["line_start"].as_i64().unwrap_or(0);
            let le = f["line_end"].as_i64().unwrap_or(0);
            let summary = html_escape(f["summary"].as_str().unwrap_or(""));
            let counter = html_escape(f["counterevidence"].as_str().unwrap_or(""));
            let code_slice = f["code_slice"].as_str().unwrap_or("");
            let report_md = f["report_md"].as_str().unwrap_or("");

            let _ = write!(
                &mut html,
                r#"<article class="finding">
  <div class="f-head">
    <div style="display:flex;flex-wrap:wrap;gap:6px;align-items:center">
      <span class="badge {sev_cls}">{}</span>
      <strong>#{fid} {name}</strong>
      <span class="badge b-muted">{vclass}</span>
      <span class="badge b-muted">{st}</span>
      <span class="badge {proof_cls}">{}</span>
    </div>
    <span class="loc">{fp}:{ls}-{le}</span>
  </div>
  <div class="f-body">
    <div>{summary}</div>
"#,
                html_escape(&sev_raw.to_uppercase()),
                html_escape(&proof.to_uppercase()),
            );
            if !counter.is_empty() {
                let _ = writeln!(
                    &mut html,
                    "    <div class=\"guard\"><strong>Counterevidence / Guard Check:</strong> {counter}</div>"
                );
            }
            if !code_slice.is_empty() {
                let mut numbered = String::new();
                for (idx, line) in code_slice.lines().enumerate() {
                    let _ = writeln!(&mut numbered, "{:>4} | {line}", ls + idx as i64);
                }
                let _ = writeln!(&mut html, "    <pre>{}</pre>", html_escape(&numbered));
            }
            if let Some(exchanges) = f["http_exchanges"].as_array()
                && !exchanges.is_empty()
            {
                for ex in exchanges {
                    let role = html_escape(ex["role"].as_str().unwrap_or("reproducer"));
                    let method = html_escape(ex["method"].as_str().unwrap_or(""));
                    let url = html_escape(ex["url"].as_str().unwrap_or(""));
                    let code = ex["http_status"].as_i64().unwrap_or(0);
                    let req = html_escape(&format!(
                        "{}\n{}",
                        ex["req_head"].as_str().unwrap_or(""),
                        ex["req_body_preview"].as_str().unwrap_or("")
                    ));
                    let resp = html_escape(&format!(
                        "{}\n{}",
                        ex["resp_head"].as_str().unwrap_or(""),
                        ex["resp_body_preview"].as_str().unwrap_or("")
                    ));
                    let _ = write!(
                        &mut html,
                        r#"    <div>
      <div style="font-size:12px;margin-bottom:6px"><strong>HTTP Proof ({role}):</strong> <code>{method} {url}</code> -> HTTP <strong>{code}</strong></div>
      <div class="proof-grid"><pre>{req}</pre><pre>{resp}</pre></div>
    </div>
"#
                    );
                }
            }
            if let Some(twins) = f["twin_logs"].as_array()
                && !twins.is_empty()
            {
                for tw in twins {
                    let role = html_escape(tw["role"].as_str().unwrap_or("reproducer"));
                    let recipe = html_escape(tw["recipe"].as_str().unwrap_or("twin"));
                    let exit = tw["exit_code"]
                        .as_i64()
                        .map(|c| c.to_string())
                        .unwrap_or_else(|| "n/a".to_owned());
                    let prev = html_escape(tw["log_preview"].as_str().unwrap_or(""));
                    let _ = writeln!(
                        &mut html,
                        "    <div><div style=\"font-size:12px;margin-bottom:6px\"><strong>Digital Twin Proof (--network none | {recipe} | {role} | exit {exit})</strong></div><pre>{prev}</pre></div>"
                    );
                }
            }
            if !report_md.trim().is_empty() {
                let _ = writeln!(
                    &mut html,
                    "    <div><strong>Analysis &amp; Trace</strong><pre>{}</pre></div>",
                    html_escape(report_md)
                );
            }
            let _ = writeln!(&mut html, "  </div>\n</article>");
        }
    }

    let _ = writeln!(&mut html, "</div>\n</body>\n</html>");
    Ok(html)
}

async fn replay_finding_zero_cost(store: &Store, finding_id: i64) -> Result<Value, (u16, String)> {
    let (repo_p, live_u, has_http_spec, has_twin_spec) = store
        .with_conn(|conn| {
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
                     WHERE finding_id = ?1 AND mode = 'digital_twin' AND verdict = 'reproduced'
                       AND twin_spec LIKE '%\"recipe\"%'",
                    params![finding_id],
                    |r| r.get(0),
                )
                .unwrap_or(0);
            Ok((rp, lu, http_cnt > 0, twin_cnt > 0))
        })
        .map_err(|e| (404, e))?;

    if has_http_spec {
        if live_u.trim().is_empty() {
            return Err((
                409,
                "saved HTTP ProofSpec exists, but target has no admitted loopback live_url configured"
                    .to_owned(),
            ));
        }
        let admitted = crate::governance::admit_url(&live_u, &[]).map_err(|e| (409, e))?;
        let res = crate::finding::replay_saved_proof(
            store,
            finding_id,
            &admitted,
            PathBuf::from(&repo_p).as_path(),
        )
        .await
        .map_err(|e| (409, e))?;
        return Ok(json!({
            "finding_id": finding_id,
            "mode": "live_url_replay_zero_cost",
            "cost_usd": 0.0,
            "reproduced": res.reproduced,
            "verdict": if res.reproduced { "reproduced" } else { "inconclusive" },
            "notes": res.reason,
        }));
    }

    if has_twin_spec {
        let res = crate::investigation::replay_saved_twin_proof(
            store,
            finding_id,
            PathBuf::from(&repo_p).as_path(),
            &crate::investigation::TwinVerifyConfig::default(),
            None,
        )
        .await
        .map_err(|e| (409, e))?;
        return Ok(json!({
            "finding_id": finding_id,
            "mode": "digital_twin_replay_zero_cost",
            "cost_usd": 0.0,
            "reproduced": res.reproduced,
            "verdict": if res.reproduced { "reproduced" } else { "inconclusive" },
            "notes": res.reason,
        }));
    }

    Err((
        409,
        format!(
            "no saved zero-cost proof recipe for finding #{finding_id}; run --url or --twin verification first, or use LLM Retest"
        ),
    ))
}

async fn retest_finding(store: &Store, finding_id: i64, force_llm: bool) -> Result<Value, String> {
    // Fast-path: unless force_llm is explicitly requested, replay deterministically
    // at $0 LLM cost before invoking any model.
    if !force_llm
        && let Ok((repo_p, live_u)) = store.with_conn(|conn| {
            conn.query_row(
                "SELECT t.repo_path, COALESCE(t.live_url, '')
                 FROM findings f
                 JOIN runs r ON r.id = f.run_id
                 JOIN targets t ON t.id = r.target_id
                 WHERE f.id = ?1",
                params![finding_id],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
            )
            .map_err(|e| e.to_string())
        })
    {
        if !live_u.trim().is_empty()
            && let Ok(admitted) = crate::governance::admit_url(&live_u, &[])
            && let Ok(res) = crate::finding::replay_saved_proof(
                store,
                finding_id,
                &admitted,
                PathBuf::from(&repo_p).as_path(),
            )
            .await
        {
            return Ok(json!({
                "finding_id": finding_id,
                "mode": "live_url_replay_zero_cost",
                "verdict": if res.reproduced { "reproduced" } else { "inconclusive" },
                "notes": res.reason,
            }));
        }
        if let Ok(res) = crate::investigation::replay_saved_twin_proof(
            store,
            finding_id,
            PathBuf::from(&repo_p).as_path(),
            &crate::investigation::TwinVerifyConfig::default(),
            None,
        )
        .await
        {
            return Ok(json!({
                "finding_id": finding_id,
                "mode": "digital_twin_replay_zero_cost",
                "verdict": if res.reproduced { "reproduced" } else { "inconclusive" },
                "notes": res.reason,
            }));
        }
    }

    let (run_id, repo_path, model_id, f_name, f_class, fp, ls, le, summary, counterev) = store
        .with_conn(|conn| {
            conn.query_row(
                "SELECT f.run_id, t.repo_path, r.model, f.name, f.vuln_class,
                        COALESCE(e.file_path, ''), COALESCE(e.line_start, 1), COALESCE(e.line_end, 1),
                        f.summary, f.counterevidence
                 FROM findings f
                 JOIN runs r ON r.id = f.run_id
                 JOIN targets t ON t.id = r.target_id
                 LEFT JOIN finding_evidence_bindings b ON b.finding_id = f.id AND b.position = 0
                 LEFT JOIN evidence_snapshots e ON e.id = b.snapshot_id
                 WHERE f.id = ?1",
                params![finding_id],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, String>(5)?,
                        r.get::<_, i64>(6)?,
                        r.get::<_, i64>(7)?,
                        r.get::<_, String>(8)?,
                        r.get::<_, String>(9)?,
                    ))
                },
            )
            .map_err(|_| format!("finding #{finding_id} not found"))
        })?;
    let _ = run_id;

    let repo = PathBuf::from(&repo_path);
    if !repo.is_dir() {
        return Err(format!("repository no longer present on disk: {repo_path}"));
    }
    let abs = confine_path(&repo, &fp)?;
    let src = std::fs::read_to_string(&abs).map_err(|e| format!("cannot read {fp}: {e}"))?;
    let lines: Vec<&str> = src.lines().collect();
    let w_start = (ls.max(1) as usize).saturating_sub(25).max(1);
    let w_end = ((le.max(ls) as usize) + 25).min(lines.len());
    let mut numbered = String::new();
    if w_start <= w_end && !lines.is_empty() {
        for (i, line) in lines[w_start - 1..w_end].iter().enumerate() {
            use std::fmt::Write as _;
            let _ = writeln!(&mut numbered, "{}: {line}", w_start + i);
        }
    }

    let (_, model) = build_live_model(&model_id)?;
    let mut agent = Agent::builder()
        .model(model)
        .printer(false)
        .system_prompt(
            "You are an independent adversarial retest verifier checking whether a previously reported static vulnerability still exists in the current file on disk. Return ONLY valid JSON: {\"verdict\": \"reproduced\"|\"disproved\"|\"inconclusive\", \"notes\": \"2-sentence code-grounded justification\"}",
        )
        .build()
        .map_err(|e| format!("retest agent build failed: {e}"))?;
    let prompt = format!(
        "Finding #{finding_id} [{f_class}] {f_name}\nLocation: {fp}:{ls}-{le}\nPrior summary: {summary}\nPrior guard check: {counterev}\n\nCurrent code on disk ({fp}:{w_start}-{w_end}):\n{numbered}"
    );
    let opts = InvokeOptions {
        limits: Some(InvokeLimits {
            turns: Some(1),
            ..Default::default()
        }),
        ..Default::default()
    };
    let res = agent.invoke_with(prompt, opts).await;
    let _ = agent.shutdown().await;
    let raw = res.map_err(|e| format!("retest failed: {e}"))?.to_string();

    let parsed: Value = serde_json::from_str(raw.trim())
        .or_else(|_| {
            let s = raw.find('{').unwrap_or(0);
            let e = raw.rfind('}').map(|i| i + 1).unwrap_or(raw.len());
            serde_json::from_str(&raw[s..e])
        })
        .unwrap_or_else(|_| json!({ "verdict": "inconclusive", "notes": raw }));
    let verdict = match parsed["verdict"].as_str().unwrap_or("inconclusive") {
        "reproduced" => "reproduced",
        "disproved" => "disproved",
        _ => "inconclusive",
    };
    let notes = parsed["notes"].as_str().unwrap_or("retest completed");
    record_verification(store, finding_id, "static_falsifier", verdict, notes)?;
    Ok(json!({
        "finding_id": finding_id,
        "verdict": verdict,
        "notes": notes,
    }))
}

async fn dispatch_single_file_audit(
    store: &Store,
    run_id: i64,
    file_path: &str,
) -> Result<Value, String> {
    let norm = file_path.trim().trim_start_matches('/').to_owned();
    if norm.is_empty() {
        return Err("file_path must not be empty".to_owned());
    }
    let (target_id, repo_path, model_id, goal_id) = store.with_conn(|conn| {
        let (tid, rp, m): (i64, String, String) = conn
            .query_row(
                "SELECT r.target_id, t.repo_path, r.model FROM runs r JOIN targets t ON t.id = r.target_id WHERE r.id = ?1",
                params![run_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .map_err(|_| format!("run #{run_id} not found"))?;
        let gid: i64 = conn
            .query_row(
                "SELECT id FROM exploration_nodes WHERE run_id = ?1 AND kind = 'goal' ORDER BY id ASC LIMIT 1",
                params![run_id],
                |r| r.get(0),
            )
            .map_err(|_| format!("goal node missing for run #{run_id}"))?;
        Ok((tid, rp, m, gid))
    })?;

    let repo = PathBuf::from(&repo_path);
    if !repo.is_dir() {
        return Err(format!("repository not found on disk: {repo_path}"));
    }
    let _ = confine_path(&repo, &norm)?;
    let (_, model) = build_live_model(&model_id)?;

    // Record an explicit operator-dispatched intent node and spawn a targeted worker in background.
    let norm_key = format!(
        "ui-audit:{norm}:{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    );
    let payload = json!({
        "summary": format!("Operator-directed audit of {norm}"),
        "scope_paths": norm,
        "rationale": format!("Targeted audit requested from Sekiwake Coverage Explorer for {norm}."),
        "norm_key": norm_key,
    })
    .to_string();
    let intent_node_id = store.with_conn(|conn| {
        conn.execute(
            "INSERT INTO exploration_nodes(run_id, kind, state, owner, payload)
             VALUES (?1, 'intent', 'open', 'operator', ?2)",
            params![run_id, payload],
        )
        .map_err(|e| format!("insert operator intent failed: {e}"))?;
        let id = conn.last_insert_rowid();
        let _ = conn.execute(
            "INSERT OR IGNORE INTO exploration_edges(run_id, src_id, dst_id, rel)
             VALUES (?1, ?2, ?3, 'spawns')",
            params![run_id, goal_id, id],
        );
        Ok(id)
    })?;

    let bg_store = store.clone();
    let bg_norm = norm.clone();
    let _ = (target_id, model);
    tokio::spawn(async move {
        // Lightweight targeted background review focused solely on the requested file.
        if let Ok((provider, m)) = build_live_model(&model_id) {
            let _ = crate::investigation::run_review(
                &bg_store,
                crate::investigation::RunConfig {
                    repo_root: repo,
                    goal: format!("Perform a deep security audit specifically on {bg_norm} and its direct callers/callees."),
                    model_id,
                    provider_name: provider.as_str().to_owned(),
                    model: Arc::clone(&m),
                    planner_model: None,
                    threat_model: crate::investigation::ThreatModelMode::None,
                    enable_sweep: false,
                    enable_variant_analysis: false,
                    max_parallel_workers: 1,
                    limit_turns: 16,
                    budget: crate::investigation::RunBudget::default(),
                    live_url: None,
                    twin: None,
                    live: None,
                },
            )
            .await;
        }
    });

    Ok(json!({
        "dispatched": true,
        "intent_id": intent_node_id,
        "file_path": norm,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::{NewFinding, record_finding};
    use crate::governance::TwinOutput;
    use crate::investigation::commit_twin_proof;
    use crate::surface::index_repo;

    fn temp_test_dir(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "sekiwake-web-test-{tag}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[tokio::test]
    async fn web_preflight_proofs_edges_reports_and_zero_cost_replay() {
        let root = temp_test_dir("showcase");
        let repo = root.join("repo");
        let data = root.join("data");
        std::fs::create_dir_all(repo.join("src")).unwrap();
        std::fs::write(
            repo.join("src/auth.c"),
            "int check_auth(const char *s) {\n  char buf[8];\n  strcpy(buf, s);\n  return buf[0];\n}\n",
        )
        .unwrap();

        let store = Store::open(&data).unwrap();
        let indexed = index_repo(&store, &repo).unwrap();
        let (run_id, goal_id, intent_id, fact_id): (i64, i64, i64, i64) = store
            .with_conn(|conn| {
                conn.execute(
                    "INSERT INTO runs(target_id, goal, model, provider, status, stop_reason, limit_turns,
                                      input_tokens, output_tokens, cache_read_tokens, cache_write_tokens)
                     VALUES (?1, 'Verify C auth parser', 'claude-sonnet-4-5', 'anthropic', 'completed', 'planner_finished', 20,
                             20000, 3000, 18000, 1000)",
                    [indexed.target_id],
                )
                .unwrap();
                let rid = conn.last_insert_rowid();
                conn.execute(
                    "INSERT INTO exploration_nodes(run_id, kind, state, owner, payload)
                     VALUES (?1, 'goal', 'met', 'planner', '{\"goal\":\"Verify C auth parser\"}')",
                    [rid],
                )
                .unwrap();
                let gid = conn.last_insert_rowid();
                conn.execute(
                    "INSERT INTO exploration_nodes(run_id, kind, state, owner, payload)
                     VALUES (?1, 'intent', 'done', 'planner', '{\"summary\":\"Audit src/auth.c\",\"scope_paths\":\"src/auth.c\"}')",
                    [rid],
                )
                .unwrap();
                let iid = conn.last_insert_rowid();
                conn.execute(
                    "INSERT INTO exploration_nodes(run_id, kind, state, owner, payload)
                     VALUES (?1, 'fact', 'confirmed', 'w1', '{\"summary\":\"Unbounded strcpy on stack buffer\",\"file_path\":\"src/auth.c\"}')",
                    [rid],
                )
                .unwrap();
                let fid = conn.last_insert_rowid();
                conn.execute(
                    "INSERT INTO exploration_edges(run_id, src_id, dst_id, rel) VALUES (?1, ?2, ?3, 'spawns')",
                    params![rid, gid, iid],
                )
                .unwrap();
                conn.execute(
                    "INSERT INTO exploration_edges(run_id, src_id, dst_id, rel) VALUES (?1, ?2, ?3, 'yields')",
                    params![rid, iid, fid],
                )
                .unwrap();
                Ok((rid, gid, iid, fid))
            })
            .unwrap();
        let _ = (goal_id, intent_id);

        let f1 = record_finding(
            &store,
            NewFinding {
                run_id,
                target_id: indexed.target_id,
                parent_node_id: fact_id,
                worker: "w1",
                repo_root: &repo,
                vuln_class: "buffer_overflow",
                name: "Stack overflow in check_auth <script>",
                severity: "critical",
                summary: "Unbounded strcpy overflows 8-byte stack buffer.",
                counterevidence: "No strlen bound check prior to strcpy in check_auth.",
                file_path: "src/auth.c",
                line_start: 2,
                line_end: 3,
                report_md: "## Root Cause\nDirect `strcpy(buf, s)` overflows `buf[8]`.",
                force_register: false,
            },
        )
        .unwrap();

        let f_fp = record_finding(
            &store,
            NewFinding {
                run_id,
                target_id: indexed.target_id,
                parent_node_id: fact_id,
                worker: "w1",
                repo_root: &repo,
                vuln_class: "info_exposure",
                name: "Dismissed false positive",
                severity: "low",
                summary: "False alarm.",
                counterevidence: "Verified benign.",
                file_path: "src/auth.c",
                line_start: 4,
                line_end: 4,
                report_md: "Should be excluded from reports.",
                force_register: true,
            },
        )
        .unwrap();
        update_finding_status(&store, f_fp.id, "false_positive").unwrap();

        // Bind a digital twin proof log + twin_spec and an http_exchange snapshot to f1.
        let probe_out = TwinOutput {
            exit_code: 1,
            timed_out: false,
            stdout: String::new(),
            stderr: "ERROR: AddressSanitizer: stack-buffer-overflow on address 0x7fff\n#0 check_auth src/auth.c:3".to_owned(),
        };
        let ctrl_out = TwinOutput {
            exit_code: 0,
            timed_out: false,
            stdout: "control ok".to_owned(),
            stderr: String::new(),
        };
        commit_twin_proof(
            &store,
            f1.id,
            "c_harness",
            r#"{"recipe":"c_harness","image":"sekiwake-twin-c:latest","rationale":"reproduce stack overflow"}"#,
            &probe_out,
            &ctrl_out,
            true,
            "ASan detected stack-buffer-overflow on probe; control exited 0",
        )
        .unwrap();

        let (req_sha, req_len) = store.put_blob(b"{\"input\":\"AAAAAAAAAAAAAAAA\"}").unwrap();
        let (resp_sha, resp_len) = store.put_blob(b"{\"error\":\"crashed\"}").unwrap();
        store
            .with_conn(|conn| {
                conn.execute(
                    "INSERT INTO evidence_snapshots(id, kind, url, method, http_status, req_head, resp_head, blob_sha256, blob_len, resp_sha256, resp_len)
                     VALUES ('snap-http-1', 'http_exchange', 'http://127.0.0.1:3000/auth', 'POST', 500,
                             'POST /auth HTTP/1.1\r\nAuthorization: [REDACTED]\r\nContent-Type: application/json',
                             'HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json',
                             ?1, ?2, ?3, ?4)",
                    params![req_sha, req_len, resp_sha, resp_len],
                )
                .unwrap();
                conn.execute(
                    "INSERT INTO finding_evidence_bindings(finding_id, snapshot_id, role, note, position)
                     VALUES (?1, 'snap-http-1', 'reproducer', 'http probe', 9)",
                    params![f1.id],
                )
                .unwrap();
                Ok(())
            })
            .unwrap();

        // 1. GET /api/preflight returns expected keys and never returns secret strings.
        let pf = handle_api_request(&store, "GET", "/api/preflight", "").await;
        assert_eq!(pf.status, 200);
        let pf_json: Value = serde_json::from_str(&pf.body).unwrap();
        assert_eq!(pf_json["version"].as_str(), Some(env!("CARGO_PKG_VERSION")));
        assert!(pf_json["anthropic_key_set"].is_boolean());
        assert!(pf_json["openai_key_set"].is_boolean());
        assert!(pf_json["twin_c_image"].is_boolean());
        assert!(pf_json["twin_foundry_image"].is_boolean());
        assert!(pf_json["twin_node_image"].is_boolean());
        assert!(pf_json["codeql_available"].is_boolean());

        // 2. GET /api/runs/:id/overview includes http_exchanges, twin_logs, twin_spec, report_md.
        let ov =
            handle_api_request(&store, "GET", &format!("/api/runs/{run_id}/overview"), "").await;
        assert_eq!(ov.status, 200);
        let ov_json: Value = serde_json::from_str(&ov.body).unwrap();
        let finding = &ov_json["findings"][0];
        assert_eq!(finding["http_exchanges"].as_array().unwrap().len(), 1);
        assert_eq!(
            finding["http_exchanges"][0]["http_status"].as_i64(),
            Some(500)
        );
        assert!(
            finding["http_exchanges"][0]["req_body_preview"]
                .as_str()
                .unwrap()
                .contains("AAAAAAAAAAAAAAAA")
        );
        assert_eq!(finding["twin_logs"].as_array().unwrap().len(), 2);
        assert_eq!(
            finding["twin_logs"][0]["recipe"].as_str(),
            Some("c_harness")
        );
        assert_eq!(finding["twin_logs"][0]["exit_code"].as_i64(), Some(1));
        assert!(
            finding["twin_logs"][0]["log_preview"]
                .as_str()
                .unwrap()
                .contains("AddressSanitizer")
        );
        assert_eq!(finding["twin_spec"]["recipe"].as_str(), Some("c_harness"));
        assert!(
            finding["report_md"]
                .as_str()
                .unwrap()
                .contains("Root Cause")
        );

        // 3. GET /api/runs/:id/graph includes edges with id, from_node_id, to_node_id, relation.
        let gr = handle_api_request(&store, "GET", &format!("/api/runs/{run_id}/graph"), "").await;
        assert_eq!(gr.status, 200);
        let gr_json: Value = serde_json::from_str(&gr.body).unwrap();
        let edges = gr_json["edges"].as_array().unwrap();
        assert!(edges.len() >= 3);
        assert!(edges.iter().all(|e| {
            e["id"].is_i64()
                && e["from_node_id"].is_i64()
                && e["to_node_id"].is_i64()
                && e["relation"].is_string()
        }));
        assert!(
            edges
                .iter()
                .any(|e| e["relation"].as_str() == Some("proves"))
        );

        // 4. GET /api/runs/:id/report.md and report.html exclude false_positive and escape HTML.
        let rmd =
            handle_api_request(&store, "GET", &format!("/api/runs/{run_id}/report.md"), "").await;
        assert_eq!(rmd.status, 200);
        assert_eq!(rmd.content_type, "text/markdown; charset=utf-8");
        assert!(rmd.body.contains("Stack overflow in check_auth"));
        assert!(!rmd.body.contains("Dismissed false positive"));
        assert!(rmd.body.contains("AddressSanitizer"));

        let rhtml = handle_api_request(
            &store,
            "GET",
            &format!("/api/runs/{run_id}/report.html"),
            "",
        )
        .await;
        assert_eq!(rhtml.status, 200);
        assert_eq!(rhtml.content_type, "text/html; charset=utf-8");
        assert!(rhtml.body.contains("@media print"));
        assert!(rhtml.body.contains("&lt;script&gt;"));
        assert!(!rhtml.body.contains("Dismissed false positive"));

        // 5. POST /api/findings/:id/replay returns 409 for finding without replay recipe (never calls LLM).
        let replay_fp = handle_api_request(
            &store,
            "POST",
            &format!("/api/findings/{}/replay", f_fp.id),
            "{}",
        )
        .await;
        assert_eq!(replay_fp.status, 409);
        assert!(replay_fp.body.contains("no saved zero-cost proof recipe"));

        let _ = std::fs::remove_dir_all(&root);
    }
}
