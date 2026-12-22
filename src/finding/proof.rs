use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::params;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::finding::{VerificationInput, apply_verification, update_finding_status};
use crate::governance::{
    CredentialVault, ProbeRequest, RawExchange, ScopedTarget, confine_path, redact_body,
    redact_secrets, send_probe,
};
use crate::platform::{Store, hex_sha256};

pub const DEFAULT_PROOF_REPLAYS: usize = 3;

/// Deterministic, host-judged proof oracle.
/// HTTP status code alone is NEVER an oracle; every variant checks concrete
/// response content derived from Rust-minted fresh nonces or confined repo bytes.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ProofOracle {
    /// Rust mints two random 4-digit primes `{{A}}` and `{{B}}`; probe response
    /// must contain their product `A*B` (absent from request) and control must not.
    Computed,
    /// Rust mints a random 16-hex `{{NONCE}}` planted via `setup`; probe response
    /// must contain `{{NONCE}}` and control must not.
    Planted,
    /// Probe response must contain both first and last non-empty lines of a
    /// repo-confined file (e.g. `package.json`), and control must not.
    RepoFile { file_path: String },
    /// Rust mints `https://sekiwake-{{NONCE}}.invalid/p` for `{{REDIRECT_URL}}`;
    /// probe must return 3xx with `Location` starting with that origin and control must not.
    RedirectTarget,
    /// Auth/SQLi login bypass or unauthorized data leak: probe must return 2xx
    /// containing `expected_field` (len >= 4) that is absent from benign control.
    AuthBypass { expected_field: String },
}

/// Declarative session-acquisition step stored in `ProofSpec::auth_sessions`.
/// Replay executes this request against the loopback target to populate a fresh
/// ephemeral `CredentialVault` entry without ever persisting raw tokens/cookies.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionStep {
    pub cred_ref: String,
    pub request: ProbeRequest,
}

/// Declarative JWT verification token step stored in `ProofSpec::jwt_sessions`
/// so algorithm-pinning checks (`HS256` with a repo-confined key file or `none`)
/// can be verified and replayed deterministically at $0 LLM cost.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JwtTokenStep {
    pub cred_ref: String,
    pub alg: String,
    #[serde(default)]
    pub key_repo_path: Option<String>,
    pub claims_json: String,
}

/// Declarative, replayable Proof-Carrying Verification Spec stored in
/// `finding_verifications.twin_spec` so `--ui` Retest and CI gates can replay
/// any executed proof deterministically at $0 LLM cost.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProofSpec {
    pub oracle: ProofOracle,
    #[serde(default)]
    pub auth_sessions: Vec<SessionStep>,
    #[serde(default)]
    pub jwt_sessions: Vec<JwtTokenStep>,
    #[serde(default)]
    pub setup: Option<ProbeRequest>,
    pub control: ProbeRequest,
    pub probe: ProbeRequest,
    #[serde(default)]
    pub rationale: String,
}

fn base64url_encode(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 0x3f) as usize] as char);
        }
    }
    out
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let hashed = Sha256::digest(key);
        k_block[..32].copy_from_slice(&hashed);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut i_pad = [0x36u8; 64];
    let mut o_pad = [0x5cu8; 64];
    for i in 0..64 {
        i_pad[i] ^= k_block[i];
        o_pad[i] ^= k_block[i];
    }
    let mut inner = Sha256::new();
    inner.update(i_pad);
    inner.update(msg);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(o_pad);
    outer.update(inner_hash);
    outer.finalize().into()
}

/// Builds a JWT verification token (`HS256` keyed by a repo-confined key file
/// or `none`) and stores it as a Bearer entry in `vault` under `step.cred_ref`.
pub fn populate_jwt_session(
    repo_root: &Path,
    step: &JwtTokenStep,
    vault: &mut CredentialVault,
) -> Result<(), String> {
    let alg_norm = step.alg.trim();
    let claims_val: serde_json::Value =
        serde_json::from_str(&step.claims_json).map_err(|e| format!("invalid claims_json: {e}"))?;
    let claims_str =
        serde_json::to_string(&claims_val).map_err(|e| format!("cannot encode claims: {e}"))?;

    let token = if alg_norm.eq_ignore_ascii_case("none") {
        let h = base64url_encode(br#"{"alg":"none","typ":"JWT"}"#);
        let p = base64url_encode(claims_str.as_bytes());
        format!("{h}.{p}.")
    } else if alg_norm.eq_ignore_ascii_case("hs256") {
        let key_rel = step
            .key_repo_path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "HS256 jwt session requires key_repo_path".to_owned())?;
        let key_abs = confine_path(repo_root, key_rel)?;
        let key_bytes =
            fs::read(&key_abs).map_err(|e| format!("cannot read key '{key_rel}': {e}"))?;
        let h = base64url_encode(br#"{"alg":"HS256","typ":"JWT"}"#);
        let p = base64url_encode(claims_str.as_bytes());
        let signing_input = format!("{h}.{p}");
        let sig = hmac_sha256(&key_bytes, signing_input.as_bytes());
        format!("{signing_input}.{}", base64url_encode(&sig))
    } else {
        return Err(format!(
            "unsupported JWT alg '{alg_norm}'; supported: HS256, none"
        ));
    };

    vault.insert(&step.cred_ref, "Authorization", format!("Bearer {token}"));
    Ok(())
}

/// Extracts `Set-Cookie` and JSON auth token fields from an HTTP response into
/// `vault` under opaque handle `cred_ref` without exposing raw secret strings.
pub fn extract_session_credentials(
    ex: &RawExchange,
    cred_ref: &str,
    vault: &mut CredentialVault,
) -> Vec<&'static str> {
    let mut stored = Vec::new();
    if !ex.set_cookies.is_empty() {
        let cookie_pairs: Vec<&str> = ex
            .set_cookies
            .iter()
            .filter_map(|c| c.split(';').next())
            .collect();
        if !cookie_pairs.is_empty() {
            vault.insert(cred_ref, "Cookie", cookie_pairs.join("; "));
            stored.push("Cookie");
        }
    }
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(&ex.resp_body) {
        let tok = v
            .pointer("/authentication/token")
            .or_else(|| v.get("token"))
            .or_else(|| v.get("access_token"))
            .and_then(|t| t.as_str());
        if let Some(t) = tok
            && !t.is_empty()
        {
            vault.insert(cred_ref, "Authorization", format!("Bearer {t}"));
            stored.push("Authorization: Bearer");
        }
    }
    stored
}

#[derive(Debug, Clone, Serialize)]
pub struct ProofRunResult {
    pub reproduced: bool,
    pub verified_fixed: bool,
    pub passed_replays: usize,
    pub total_replays: usize,
    pub reason: String,
    pub audit_log: Vec<String>,
    #[serde(skip)]
    pub last_probe: Option<RawExchange>,
    #[serde(skip)]
    pub last_control: Option<RawExchange>,
}

const FOUR_DIGIT_PRIMES: &[u64] = &[
    1009, 1013, 1019, 1021, 1031, 1033, 1039, 1049, 1051, 1061, 1063, 1069, 1087, 1091, 1093, 1097,
    1103, 1109, 1117, 1123, 1129, 1151, 1153, 1163, 1171, 1181, 1187, 1193, 1201, 1213, 1217, 1223,
    1229, 1231, 1237, 1249, 1259, 1277, 1279, 1283, 1289, 1291, 1297, 1301, 1303, 1307, 1319, 1321,
    1327, 1361, 1367, 1373, 1381, 1399, 1409, 1423, 1427, 1429, 1433, 1439, 1447, 1451, 1453, 1459,
];

fn fresh_entropy_u64() -> u64 {
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let hash =
        hex_sha256(format!("sekiwake-oracle-{}-{nanos}-{seq}", std::process::id()).as_bytes());
    u64::from_str_radix(&hash[..16], 16).unwrap_or(seq)
}

fn fresh_nonce_hex() -> String {
    format!("{:016x}", fresh_entropy_u64())
}

fn substitute_req(req: &ProbeRequest, replacements: &[(&str, &str)]) -> ProbeRequest {
    let apply = |s: &str| {
        let mut out = s.to_owned();
        for (k, v) in replacements {
            out = out.replace(k, v);
        }
        out
    };
    ProbeRequest {
        method: req.method.clone(),
        path: apply(&req.path),
        headers: req
            .headers
            .iter()
            .map(|(k, v)| (k.clone(), apply(v)))
            .collect(),
        body: apply(&req.body),
        cred_ref: req.cred_ref.clone(),
    }
}

fn requests_identical(a: &ProbeRequest, b: &ProbeRequest) -> bool {
    a.method.eq_ignore_ascii_case(&b.method)
        && a.path == b.path
        && a.body == b.body
        && a.headers == b.headers
        && a.cred_ref == b.cred_ref
}

/// Pure-Rust execution and judgment of a `ProofSpec`: mints fresh nonces on
/// every replay (`3/3` required for `reproduced`) so neither generic 500s nor
/// prompt-injected responses can forge a proof.
pub async fn execute_and_judge_proof(
    target: &ScopedTarget,
    repo_root: &Path,
    spec: &ProofSpec,
    vault: &CredentialVault,
    replays: usize,
) -> ProofRunResult {
    execute_and_judge_proof_inner(target, repo_root, spec, vault, replays, false).await
}

async fn execute_and_judge_proof_inner(
    target: &ScopedTarget,
    repo_root: &Path,
    spec: &ProofSpec,
    vault: &CredentialVault,
    replays: usize,
    is_replay: bool,
) -> ProofRunResult {
    let total = replays.max(1);
    if requests_identical(&spec.probe, &spec.control) {
        return ProofRunResult {
            reproduced: false,
            verified_fixed: false,
            passed_replays: 0,
            total_replays: total,
            reason:
                "probe and control requests are identical; differential negative control required"
                    .to_owned(),
            audit_log: vec![],
            last_probe: None,
            last_control: None,
        };
    }

    // Pre-validate RepoFile oracle before sending any traffic.
    let repo_markers: Option<(String, String)> = match &spec.oracle {
        ProofOracle::RepoFile { file_path } => match confine_path(repo_root, file_path) {
            Ok(abs) => match fs::read_to_string(&abs) {
                Ok(text) => {
                    let non_empty: Vec<&str> = text
                        .lines()
                        .map(str::trim)
                        .filter(|l| l.len() >= 4)
                        .collect();
                    if non_empty.is_empty() {
                        return fail_result(total, "repo_file target has no non-empty content");
                    }
                    let head = non_empty[0].chars().take(64).collect::<String>();
                    let tail = non_empty[non_empty.len() - 1]
                        .chars()
                        .take(64)
                        .collect::<String>();
                    Some((head, tail))
                }
                Err(e) => {
                    return fail_result(
                        total,
                        &format!("cannot read repo_file '{file_path}': {e}"),
                    );
                }
            },
            Err(e) => return fail_result(total, &format!("repo_file confinement error: {e}")),
        },
        ProofOracle::AuthBypass { expected_field } => {
            if expected_field.trim().len() < 4 {
                return fail_result(
                    total,
                    "auth_bypass expected_field must be at least 4 characters",
                );
            }
            None
        }
        _ => None,
    };

    let mut passed = 0usize;
    let mut healthy_trials = 0usize;
    let mut audit_log = Vec::new();
    let mut last_probe = None;
    let mut last_control = None;
    let mut fail_reason = String::new();

    for trial in 1..=total {
        let e1 = fresh_entropy_u64();
        let e2 = fresh_entropy_u64();
        let p_a = FOUR_DIGIT_PRIMES[(e1 as usize) % FOUR_DIGIT_PRIMES.len()];
        let p_b = FOUR_DIGIT_PRIMES[(e2 as usize) % FOUR_DIGIT_PRIMES.len()];
        let prod = (p_a * p_b).to_string();
        let a_s = p_a.to_string();
        let b_s = p_b.to_string();
        let nonce = fresh_nonce_hex();
        let redir_origin = format!("https://sekiwake-{nonce}.invalid");
        let redir_url = format!("{redir_origin}/p");

        let reps = [
            ("{{A}}", a_s.as_str()),
            ("{{B}}", b_s.as_str()),
            ("{{NONCE}}", nonce.as_str()),
            ("{{REDIRECT_URL}}", redir_url.as_str()),
        ];

        let mut setup_healthy = true;
        if let Some(setup_tpl) = &spec.setup {
            let setup_req = substitute_req(setup_tpl, &reps);
            match send_probe(target, &setup_req, vault).await {
                Ok(ex) => {
                    if !(200..=499).contains(&ex.status) {
                        setup_healthy = false;
                    }
                }
                Err(e) => {
                    fail_reason = format!("trial {trial} setup failed: {e}");
                    audit_log.push(fail_reason.clone());
                    break;
                }
            }
        }

        let ctrl_req = substitute_req(&spec.control, &reps);
        let probe_req = substitute_req(&spec.probe, &reps);

        // Computed oracle safety check: product MUST NOT appear in the probe request itself.
        if matches!(spec.oracle, ProofOracle::Computed)
            && (probe_req.path.contains(&prod) || probe_req.body.contains(&prod))
        {
            fail_reason = "computed oracle product appeared literally in request".to_owned();
            audit_log.push(fail_reason.clone());
            break;
        }

        let ctrl_ex = match send_probe(target, &ctrl_req, vault).await {
            Ok(ex) => ex,
            Err(e) => {
                fail_reason = format!("trial {trial} control request failed: {e}");
                audit_log.push(fail_reason.clone());
                break;
            }
        };
        let probe_ex = match send_probe(target, &probe_req, vault).await {
            Ok(ex) => ex,
            Err(e) => {
                fail_reason = format!("trial {trial} probe request failed: {e}");
                audit_log.push(fail_reason.clone());
                break;
            }
        };

        if setup_healthy
            && (200..=499).contains(&ctrl_ex.status)
            && (200..=499).contains(&probe_ex.status)
        {
            healthy_trials += 1;
        }

        let (trial_ok, detail) = match &spec.oracle {
            ProofOracle::Computed => {
                let p_hit = probe_ex.resp_body.contains(&prod);
                let c_hit = ctrl_ex.resp_body.contains(&prod);
                (
                    p_hit && !c_hit,
                    format!(
                        "computed {p_a}*{p_b}={prod}: probe_hit={p_hit} (status {}), ctrl_hit={c_hit} (status {})",
                        probe_ex.status, ctrl_ex.status
                    ),
                )
            }
            ProofOracle::Planted => {
                let p_hit = probe_ex.resp_body.contains(&nonce);
                let c_hit = ctrl_ex.resp_body.contains(&nonce);
                (
                    p_hit && !c_hit,
                    format!(
                        "planted nonce={nonce}: probe_hit={p_hit} (status {}), ctrl_hit={c_hit} (status {})",
                        probe_ex.status, ctrl_ex.status
                    ),
                )
            }
            ProofOracle::RepoFile { .. } => {
                let (head, tail) = repo_markers.as_ref().unwrap();
                let p_hit = probe_ex.resp_body.contains(head) && probe_ex.resp_body.contains(tail);
                let c_hit = ctrl_ex.resp_body.contains(head) && ctrl_ex.resp_body.contains(tail);
                (
                    p_hit && !c_hit,
                    format!(
                        "repo_file head+tail: probe_hit={p_hit} (status {}), ctrl_hit={c_hit} (status {})",
                        probe_ex.status, ctrl_ex.status
                    ),
                )
            }
            ProofOracle::RedirectTarget => {
                let p_hit = (300..=399).contains(&probe_ex.status)
                    && probe_ex.location.starts_with(&redir_origin);
                let c_hit = (300..=399).contains(&ctrl_ex.status)
                    && ctrl_ex.location.starts_with(&redir_origin);
                (
                    p_hit && !c_hit,
                    format!(
                        "redirect_target: probe_status={} loc='{}', ctrl_status={} loc='{}'",
                        probe_ex.status, probe_ex.location, ctrl_ex.status, ctrl_ex.location
                    ),
                )
            }
            ProofOracle::AuthBypass { expected_field } => {
                let needle = expected_field.trim();
                let p_hit =
                    (200..=299).contains(&probe_ex.status) && probe_ex.resp_body.contains(needle);
                let c_hit =
                    (200..=299).contains(&ctrl_ex.status) && ctrl_ex.resp_body.contains(needle);
                (
                    p_hit && !c_hit,
                    format!(
                        "auth_bypass field='{needle}': probe_hit={p_hit} (status {}), ctrl_hit={c_hit} (status {})",
                        probe_ex.status, ctrl_ex.status
                    ),
                )
            }
        };

        audit_log.push(format!("trial {trial}/{total}: {detail}"));
        last_probe = Some(probe_ex);
        last_control = Some(ctrl_ex);
        if trial_ok {
            passed += 1;
        } else {
            fail_reason = detail;
        }
    }

    let reproduced = passed == total;
    let verified_fixed = is_replay && !reproduced && passed == 0 && healthy_trials == total;
    let reason = if reproduced {
        format!("executed proof verified ({passed}/{total} fresh-nonce replays passed)")
    } else if verified_fixed {
        format!(
            "verified_fixed: saved proof passed 0/{total} replays across {healthy_trials}/{total} healthy negative-control trials (2xx-4xx)"
        )
    } else if fail_reason.is_empty() {
        format!("inconclusive ({passed}/{total} replays passed)")
    } else {
        format!("inconclusive ({passed}/{total}): {fail_reason}")
    };

    ProofRunResult {
        reproduced,
        verified_fixed,
        passed_replays: passed,
        total_replays: total,
        reason,
        audit_log,
        last_probe,
        last_control,
    }
}

fn fail_result(total: usize, msg: &str) -> ProofRunResult {
    ProofRunResult {
        reproduced: false,
        verified_fixed: false,
        passed_replays: 0,
        total_replays: total,
        reason: msg.to_owned(),
        audit_log: vec![msg.to_owned()],
        last_probe: None,
        last_control: None,
    }
}

/// Atomically persists redacted `http_exchange` evidence snapshots (probe as
/// `reproducer`, control as `supporting`), updates `evidence_version`, and
/// applies the monotonic verification verdict + replayable `ProofSpec`.
pub fn commit_http_proof(
    store: &Store,
    finding_id: i64,
    spec: &ProofSpec,
    result: &ProofRunResult,
) -> Result<i64, String> {
    if let Some(probe) = &result.last_probe {
        bind_http_exchange(store, finding_id, probe, "reproducer", "verified probe")?;
    }
    if let Some(ctrl) = &result.last_control {
        bind_http_exchange(store, finding_id, ctrl, "supporting", "negative control")?;
    }
    let replay_verdict = if result.reproduced {
        "reproduced"
    } else if result.verified_fixed {
        "verified_fixed"
    } else {
        "inconclusive"
    };
    let twin_spec_json = serde_json::json!({
        "spec": spec,
        "reproduced": result.reproduced,
        "verified_fixed": result.verified_fixed,
        "replay_verdict": replay_verdict,
        "passed_replays": result.passed_replays,
        "total_replays": result.total_replays,
        "audit_log": result.audit_log.iter().map(|l| redact_secrets(l)).collect::<Vec<_>>(),
    })
    .to_string();

    let notes = if result.verified_fixed && !result.reason.contains("verified_fixed") {
        format!("verified_fixed: {}", result.reason)
    } else {
        result.reason.clone()
    };

    let vid = apply_verification(
        store,
        VerificationInput {
            finding_id,
            mode: "live_url",
            verdict: if result.reproduced {
                "reproduced"
            } else {
                "inconclusive"
            },
            notes: &redact_secrets(&notes),
            twin_spec_json: &twin_spec_json,
            promote_executed: result.reproduced,
        },
    )?;
    if result.verified_fixed {
        update_finding_status(store, finding_id, "fixed")?;
    }
    Ok(vid)
}

fn bind_http_exchange(
    store: &Store,
    finding_id: i64,
    ex: &RawExchange,
    role: &str,
    note: &str,
) -> Result<String, String> {
    let (req_sha, req_len) = store.put_blob(&redact_body(&ex.req_body_bytes))?;
    let (resp_sha, resp_len) = store.put_blob(&redact_body(&ex.resp_body_bytes))?;
    let url = redact_secrets(&ex.url);
    let snap_id = hex_sha256(
        format!(
            "http:{}:{}:{}:{}:{}:{}",
            ex.method, url, ex.status, req_sha, resp_sha, role
        )
        .as_bytes(),
    )[..24]
        .to_owned();

    store.with_conn(|conn| {
        let tx = conn
            .unchecked_transaction()
            .map_err(|e| format!("begin http evidence tx failed: {e}"))?;
        tx.execute(
            "INSERT OR IGNORE INTO evidence_snapshots(
                id, kind, url, method, http_status, req_head, resp_head,
                blob_sha256, blob_len, resp_sha256, resp_len
             ) VALUES (?1, 'http_exchange', ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                snap_id,
                url,
                ex.method,
                i64::from(ex.status),
                redact_secrets(&ex.req_head_redacted),
                redact_secrets(&ex.resp_head_redacted),
                req_sha,
                req_len,
                resp_sha,
                resp_len
            ],
        )
        .map_err(|e| format!("insert http_exchange snapshot failed: {e}"))?;

        let next_pos: i64 = tx
            .query_row(
                "SELECT COALESCE(MAX(position), 0) + 1 FROM finding_evidence_bindings WHERE finding_id = ?1",
                params![finding_id],
                |r| r.get(0),
            )
            .unwrap_or(1);
        tx.execute(
            "INSERT OR IGNORE INTO finding_evidence_bindings(finding_id, snapshot_id, role, note, position)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![finding_id, snap_id, role, note, next_pos],
        )
        .map_err(|e| format!("bind http_exchange failed: {e}"))?;
        tx.execute(
            "UPDATE findings SET evidence_version = evidence_version + 1 WHERE id = ?1",
            params![finding_id],
        )
        .map_err(|e| format!("bump evidence_version failed: {e}"))?;
        tx.commit()
            .map_err(|e| format!("commit http_exchange failed: {e}"))?;
        Ok(snap_id)
    })
}

/// Loads the latest saved `ProofSpec` from `finding_verifications.twin_spec` and
/// replays it deterministically against `target` with ZERO LLM calls ($0).
pub async fn replay_saved_proof(
    store: &Store,
    finding_id: i64,
    target: &ScopedTarget,
    repo_root: &Path,
) -> Result<ProofRunResult, String> {
    let raw_spec: String = store.with_conn(|conn| {
        conn.query_row(
            "SELECT twin_spec FROM finding_verifications
             WHERE finding_id = ?1 AND twin_spec LIKE '%\"spec\"%'
             ORDER BY id DESC LIMIT 1",
            params![finding_id],
            |r| r.get(0),
        )
        .map_err(|_| format!("no saved ProofSpec found for finding #{finding_id}"))
    })?;
    let val: serde_json::Value =
        serde_json::from_str(&raw_spec).map_err(|e| format!("invalid twin_spec JSON: {e}"))?;
    let spec: ProofSpec = serde_json::from_value(
        val.get("spec")
            .cloned()
            .ok_or_else(|| "twin_spec missing 'spec' field".to_owned())?,
    )
    .map_err(|e| format!("cannot decode saved ProofSpec: {e}"))?;

    let mut vault = CredentialVault::default();
    for step in &spec.auth_sessions {
        if let Ok(ex) = send_probe(target, &step.request, &vault).await {
            extract_session_credentials(&ex, &step.cred_ref, &mut vault);
        }
    }
    for jstep in &spec.jwt_sessions {
        populate_jwt_session(repo_root, jstep, &mut vault)?;
    }
    let res = execute_and_judge_proof_inner(
        target,
        repo_root,
        &spec,
        &vault,
        DEFAULT_PROOF_REPLAYS,
        true,
    )
    .await;
    commit_http_proof(store, finding_id, &spec, &res)?;
    Ok(res)
}
