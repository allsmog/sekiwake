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
use crate::governance::confine_path;
use crate::platform::Store;
use crate::runtime::{DEFAULT_MODEL, build_live_model};
use crate::surface::coverage_counts;

const WEB_UI_HTML: &str = include_str!("web_ui.html");
const MAX_HTTP_BODY_BYTES: usize = 512 * 1024;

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
        ("POST", ["api", "findings", id_s, "retest"]) => {
            let Ok(finding_id) = id_s.parse::<i64>() else {
                return HttpResponse::err_json(400, "invalid finding_id");
            };
            match retest_finding(store, finding_id).await {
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

fn estimate_cost_usd(model: &str, in_tok: i64, out_tok: i64, cr_tok: i64, cw_tok: i64) -> f64 {
    crate::investigation::estimate_cost_usd_parts(model, in_tok, out_tok, cr_tok, cw_tok)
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
                        (SELECT COUNT(*) FROM findings f WHERE f.run_id = r.id AND f.status = 'false_positive')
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
                    "est_cost_usd": (estimate_cost_usd(&model, in_tok, out_tok, cr, cw) * 10000.0).round() / 10000.0,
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
    }

    let (target_id, run_meta, model_name, lanes, threat_model) = store.with_conn(|conn| {
        let row = conn
            .query_row(
                "SELECT r.target_id, t.name, t.repo_path, r.goal, r.model, r.status, r.stop_reason,
                        r.input_tokens, r.output_tokens, r.cache_read_tokens, r.cache_write_tokens,
                        r.created_at, COALESCE(r.finished_at, '')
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
                    })
                },
            )
            .map_err(|_| format!("run #{run_id} not found"))?;

        let cr = row.cr_opt.unwrap_or(0);
        let cw = row.cw_opt.unwrap_or(0);
        let denom = (row.in_tok + cr + cw).max(0);
        let cache_ratio = if denom > 0 { cr as f64 / denom as f64 } else { 0.0 };
        let est_cost = estimate_cost_usd(&row.model, row.in_tok, row.out_tok, cr, cw);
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
            "est_cost_usd": (est_cost * 10000.0).round() / 10000.0,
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
                    "est_cost_usd": (cost * 10000.0).round() / 10000.0,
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

        Ok((target_id, run_meta, model, lanes, threat_model))
    })?;

    let coverage = coverage_counts(store, target_id, run_id)?;
    let findings = list_findings_detailed(store, run_id)?;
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
                                WHERE ea.asset_id = a.id AND n.run_id = ?2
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
            "intents": intents,
            "facts": facts,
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

async fn retest_finding(store: &Store, finding_id: i64) -> Result<Value, String> {
    // Fast-path: if a declarative ProofSpec and a loopback target live_url exist,
    // replay deterministically in pure Rust at $0 LLM cost before invoking any model.
    if let Ok((repo_p, live_u)) = store.with_conn(|conn| {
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
    }) {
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
