use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{OptionalExtension, params};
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
    /// Rust mints a random 16-hex `{{NONCE}}` planted via a required `setup`; the
    /// probe must not carry it, its response must contain it, and control must not.
    Planted,
    /// `setup` is the unauthorized write of `{{NONCE}}`, and `probe` is a read-back
    /// by a different identity (the owner) that must return the nonce.
    CrossUserWrite,
    /// Probe response must contain both first and last non-empty lines of a
    /// repo-confined file (e.g. `package.json`), and control must not.
    RepoFile { file_path: String },
    /// Rust mints `https://sekiwake-{{NONCE}}.invalid/p` for `{{REDIRECT_URL}}`;
    /// probe must return 3xx with `Location` starting with that origin and control must not.
    RedirectTarget,
    /// Auth/SQLi login bypass or unauthorized data leak: probe must return 2xx
    /// containing `expected_field` (len >= 4) that is absent from benign control on
    /// the same route. The field is static text, so it counts as executed proof only
    /// when Rust controls the credential (see `ProofSpec::shows_bug`).
    AuthBypass { expected_field: String },
}

/// Declarative session-acquisition step stored in `ProofSpec::auth_sessions`.
/// Replay executes this request against the loopback target to populate a fresh
/// ephemeral `CredentialVault` entry without ever persisting raw tokens/cookies.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionStep {
    pub cred_ref: String,
    pub request: ProbeRequest,
    /// Status the login answered with when the proof was made; replay must match it.
    #[serde(default)]
    pub status: Option<u16>,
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

impl ProofSpec {
    /// Whether a passing `result` shows the bug itself. Nonce, product, file, and
    /// redirect oracles always do. `AuthBypass` matches text the model chose, so it
    /// does only when Rust made the credential: a login accepted with a random value
    /// in front of its password, or a forged token accepted where the control gets 401/403.
    pub fn shows_bug(&self, result: &ProofRunResult) -> bool {
        let refused = result
            .last_control
            .as_ref()
            .is_some_and(|c| matches!(c.status, 401 | 403));
        result.reproduced
            && (!matches!(self.oracle, ProofOracle::AuthBypass { .. })
                || self.is_password_login()
                || (refused && self.is_forged_token()))
    }

    fn same_request_line(&self) -> bool {
        let (p, c) = (&self.probe, &self.control);
        p.method.eq_ignore_ascii_case(&c.method) && p.path == c.path && p.headers == c.headers
    }

    fn is_password_login(&self) -> bool {
        matches!(self.oracle, ProofOracle::AuthBypass { .. })
            && self.same_request_line()
            && self.probe.cred_ref.is_none()
            && self.control.cred_ref.is_none()
            // A fresh value elsewhere could register a new account on every trial.
            && !self.probe.body.contains("{{")
            && salt_password(&self.probe.body, "x").is_some()
            && salt_password(&self.control.body, "x").is_some()
    }

    fn is_forged_token(&self) -> bool {
        let handle = self.probe.cred_ref.as_deref().map(base_handle);
        self.same_request_line()
            && self.probe.body == self.control.body
            && self
                .jwt_sessions
                .iter()
                .any(|j| Some(j.cred_ref.as_str()) == handle)
    }

    /// Same method and path, where only the query and numbered segments may differ.
    fn same_route(&self) -> bool {
        let segments = |r: &ProbeRequest| -> Vec<String> {
            let path = r.path.split('?').next().unwrap_or("");
            path.split('/').map(str::to_owned).collect()
        };
        let has_digit = |s: &str| s.bytes().any(|b| b.is_ascii_digit());
        let (p, c) = (segments(&self.probe), segments(&self.control));
        self.probe.method.eq_ignore_ascii_case(&self.control.method)
            && p.len() == c.len()
            && p.iter()
                .zip(&c)
                .all(|(a, b)| a == b || (has_digit(a) && has_digit(b)))
    }
}

/// Credential handle behind a `cookie:<name>:<handle>` or plain reference.
pub(crate) fn base_handle(raw: &str) -> &str {
    let t = raw.trim();
    match t.strip_prefix("cookie:").and_then(|r| r.split_once(':')) {
        Some((_, handle)) => handle.trim(),
        None => t,
    }
}

/// Puts `salt` in front of every password in a JSON or form body, so a login that
/// still succeeds cannot have used a valid password. `None` when there is none.
fn salt_password(body: &str, salt: &str) -> Option<String> {
    fn is_password(key: &str) -> bool {
        let k = key.to_ascii_lowercase().replace(['_', '-'], "");
        matches!(
            k.as_str(),
            "password" | "passwd" | "pass" | "pwd" | "userpassword" | "loginpassword"
        )
    }
    fn walk(v: &mut serde_json::Value, salt: &str) -> bool {
        let mut found = false;
        match v {
            serde_json::Value::Object(map) => {
                for (k, val) in map.iter_mut() {
                    if is_password(k)
                        && let Some(s) = val.as_str()
                    {
                        *val = format!("{salt}{s}").into();
                        found = true;
                    } else {
                        found |= walk(val, salt);
                    }
                }
            }
            serde_json::Value::Array(items) => {
                for item in items {
                    found |= walk(item, salt);
                }
            }
            _ => {}
        }
        found
    }
    if let Ok(mut v) = serde_json::from_str::<serde_json::Value>(body) {
        return walk(&mut v, salt).then(|| v.to_string());
    }
    let mut found = false;
    let pairs: Vec<String> = body
        .split('&')
        .map(|pair| match pair.split_once('=') {
            Some((k, v)) if is_password(k) => {
                found = true;
                format!("{k}={salt}{v}")
            }
            _ => pair.to_owned(),
        })
        .collect();
    found.then(|| pairs.join("&"))
}

/// What a response looked like, coarse enough to survive a healthy redeploy.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct ResponseShape {
    status: u16,
    kind: String,
    #[serde(default)]
    json_keys: Vec<String>,
    #[serde(default)]
    location: String,
}

impl ResponseShape {
    fn of(ex: &RawExchange) -> Self {
        let body = ex.resp_body.trim_start();
        let json = serde_json::from_str::<serde_json::Value>(body).ok();
        let kind = match &json {
            _ if body.is_empty() => "empty",
            Some(_) => "json",
            None if body.starts_with('<') => "html",
            None => "text",
        };
        Self {
            status: ex.status,
            kind: kind.to_owned(),
            json_keys: json
                .as_ref()
                .and_then(|v| v.as_object())
                .map(|o| o.keys().cloned().collect())
                .unwrap_or_default(),
            // Stored, so masked. A replay is masked the same way before the comparison.
            location: redact_secrets(ex.location.split('?').next().unwrap_or("")),
        }
    }

    /// Whether `ex` still answers this way. New JSON fields are allowed.
    fn matches(&self, ex: &RawExchange) -> bool {
        let now = Self::of(ex);
        self.status == now.status
            && self.kind == now.kind
            && self.location == now.location
            && self.json_keys.iter().all(|k| now.json_keys.contains(k))
    }
}

/// How the requests behaved when the proof was made. A replay may call the bug
/// fixed only while the control (and setup) still behave this way.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProofBaseline {
    control: ResponseShape,
    probe: ResponseShape,
    setup: Option<ResponseShape>,
}

impl ProofBaseline {
    pub fn of(setup: Option<&RawExchange>, control: &RawExchange, probe: &RawExchange) -> Self {
        Self {
            control: ResponseShape::of(control),
            probe: ResponseShape::of(probe),
            setup: setup.map(ResponseShape::of),
        }
    }

    /// Why a replay trial whose probe missed is not evidence of a fix, if it is not.
    fn fix_blocker(
        &self,
        spec: &ProofSpec,
        setup: Option<&RawExchange>,
        ctrl: &RawExchange,
        probe: &RawExchange,
    ) -> Option<String> {
        let missing = |s: u16| matches!(s, 404 | 405 | 410);
        if !self.control.matches(ctrl) {
            return Some(format!(
                "the control no longer behaves as it did when the proof was made (HTTP {} then, HTTP {} now); check the login, route, and rate limits",
                self.control.status, ctrl.status
            ));
        }
        if !(200..=499).contains(&probe.status) || probe.status == 429 {
            return Some(format!("the probe got HTTP {}", probe.status));
        }
        if missing(ctrl.status) && missing(probe.status) {
            return Some("control and probe are both missing, so the route may have moved".into());
        }
        // A refused session is a fix only if the same session still works on the control.
        let handle = |r: &ProbeRequest| r.cred_ref.as_deref().map(|c| base_handle(c).to_owned());
        let probe_handle = handle(&spec.probe);
        let has_session = spec
            .auth_sessions
            .iter()
            .any(|s| Some(&s.cred_ref) == probe_handle.as_ref());
        let session_works = handle(&spec.control) == probe_handle && ctrl.status < 300;
        if probe.status == 401 && has_session && !session_works {
            return Some("the probe's session was not accepted (HTTP 401)".to_owned());
        }
        let setup_ok = match (&self.setup, setup) {
            (Some(then), Some(now)) => then.matches(now),
            (then, now) => then.is_none() && now.is_none(),
        };
        match spec.oracle {
            // The owner must still be able to read; the write may now be forbidden.
            ProofOracle::CrossUserWrite if !self.probe.matches(probe) => {
                Some("the owner's read-back no longer works".to_owned())
            }
            ProofOracle::CrossUserWrite if setup.is_some_and(|s| s.status == 403) => None,
            _ if !setup_ok => Some(format!(
                "the setup request no longer works (HTTP {})",
                setup.map_or(0, |s| s.status)
            )),
            ProofOracle::AuthBypass { .. }
                if (200..=299).contains(&probe.status)
                    && !(spec.is_password_login() && ResponseShape::of(ctrl).matches(probe)) =>
            {
                Some(format!(
                    "the probe still gets HTTP {}; missing text alone does not show access is closed",
                    probe.status
                ))
            }
            _ => None,
        }
    }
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
    #[serde(skip)]
    pub baseline: Option<ProofBaseline>,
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

/// Whether `req` itself carries `needle`, also when percent-encoded or JSON-escaped,
/// so an echo of the request cannot pass for proof.
fn request_carries(req: &ProbeRequest, needle: &str) -> bool {
    let mut raw = format!("{}\n{}", req.path, req.body);
    for (_, v) in &req.headers {
        raw.push('\n');
        raw.push_str(v);
    }
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let hex = raw.get(i + 1..i + 3).filter(|_| bytes[i] == b'%');
        if let Some(b) = hex.and_then(|h| u8::from_str_radix(h, 16).ok()) {
            out.push(b);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    let decoded = String::from_utf8_lossy(&out).replace('\\', "");
    raw.contains(needle) || decoded.contains(&needle.replace('\\', ""))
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
    execute_and_judge_proof_inner(target, repo_root, spec, vault, replays, None).await
}

async fn execute_and_judge_proof_inner(
    target: &ScopedTarget,
    repo_root: &Path,
    spec: &ProofSpec,
    vault: &CredentialVault,
    replays: usize,
    baseline: Option<&ProofBaseline>,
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
            baseline: None,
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
            if !spec.same_route() {
                return fail_result(
                    total,
                    "auth_bypass control must use the probe's method and route; only the query, body, credential, or a numbered path segment may differ",
                );
            }
            None
        }
        _ => None,
    };
    let salted_login = spec.is_password_login();

    let mut passed = 0usize;
    let mut fixed_trials = 0usize;
    let mut audit_log = Vec::new();
    let mut last_probe = None;
    let mut last_control = None;
    let mut fail_reason = String::new();
    let mut observed = None;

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

        let setup_req = spec.setup.as_ref().map(|s| substitute_req(s, &reps));
        let ctrl_req = substitute_req(&spec.control, &reps);
        let mut probe_req = substitute_req(&spec.probe, &reps);
        if salted_login && let Some(body) = salt_password(&probe_req.body, &fresh_nonce_hex()) {
            probe_req.body = body;
        }

        // Refuse any spec whose probe already carries what its response must show.
        let handle = |r: &ProbeRequest| r.cred_ref.as_deref().map(|c| base_handle(c).to_owned());
        let refusal = match &spec.oracle {
            ProofOracle::Computed if request_carries(&probe_req, &prod) => {
                "computed oracle product appeared literally in request"
            }
            ProofOracle::Planted | ProofOracle::CrossUserWrite
                if !setup_req
                    .as_ref()
                    .is_some_and(|s| request_carries(s, &nonce)) =>
            {
                "this oracle needs a setup request that writes {{NONCE}}"
            }
            ProofOracle::Planted | ProofOracle::CrossUserWrite
                if request_carries(&probe_req, &nonce) =>
            {
                "the probe must not contain {{NONCE}}, because an echo of the request would pass; write it in setup and read it back in probe"
            }
            ProofOracle::CrossUserWrite
                if setup_req.as_ref().and_then(handle) == handle(&probe_req) =>
            {
                "cross_user_write needs a setup and probe with different credentials"
            }
            ProofOracle::RepoFile { .. }
                if repo_markers.as_ref().is_some_and(|(head, tail)| {
                    request_carries(&probe_req, head) && request_carries(&probe_req, tail)
                }) =>
            {
                "the probe already contains the file content it should read"
            }
            ProofOracle::AuthBypass { expected_field }
                if request_carries(&probe_req, expected_field.trim()) =>
            {
                "the probe already contains expected_field, so an echo would pass"
            }
            _ => "",
        };
        if !refusal.is_empty() {
            fail_reason = refusal.to_owned();
            audit_log.push(fail_reason.clone());
            break;
        }

        let mut setup_ex = None;
        if let Some(setup_req) = &setup_req {
            match send_probe(target, setup_req, vault).await {
                Ok(ex) => setup_ex = Some(ex),
                Err(e) => {
                    fail_reason = format!("trial {trial} setup failed: {e}");
                    audit_log.push(fail_reason.clone());
                    break;
                }
            }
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

        let (p_hit, c_hit, detail) = match &spec.oracle {
            ProofOracle::Computed => {
                let p_hit = probe_ex.resp_body.contains(&prod);
                let c_hit = ctrl_ex.resp_body.contains(&prod);
                (
                    p_hit,
                    c_hit,
                    format!(
                        "computed {p_a}*{p_b}={prod}: probe_hit={p_hit} (status {}), ctrl_hit={c_hit} (status {})",
                        probe_ex.status, ctrl_ex.status
                    ),
                )
            }
            ProofOracle::Planted | ProofOracle::CrossUserWrite => {
                let p_hit = probe_ex.resp_body.contains(&nonce);
                let c_hit = ctrl_ex.resp_body.contains(&nonce);
                (
                    p_hit,
                    c_hit,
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
                    p_hit,
                    c_hit,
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
                    p_hit,
                    c_hit,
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
                    p_hit,
                    c_hit,
                    format!(
                        "auth_bypass field='{needle}': probe_hit={p_hit} (status {}), ctrl_hit={c_hit} (status {})",
                        probe_ex.status, ctrl_ex.status
                    ),
                )
            }
        };

        audit_log.push(format!("trial {trial}/{total}: {detail}"));
        if p_hit && !c_hit {
            passed += 1;
        } else if p_hit {
            fail_reason = detail;
        } else if let Some(base) = baseline {
            match base.fix_blocker(spec, setup_ex.as_ref(), &ctrl_ex, &probe_ex) {
                None => fixed_trials += 1,
                Some(why) => fail_reason = format!("not proof of a fix: {why}"),
            }
        } else {
            fail_reason = detail;
        }
        observed = Some(ProofBaseline::of(setup_ex.as_ref(), &ctrl_ex, &probe_ex));
        last_probe = Some(probe_ex);
        last_control = Some(ctrl_ex);
    }

    let reproduced = passed == total;
    let verified_fixed = fixed_trials == total;
    let reason = if reproduced {
        format!("executed proof verified ({passed}/{total} fresh-nonce replays passed)")
    } else if verified_fixed {
        format!(
            "verified_fixed: saved proof passed 0/{total} replays while the control behaved as it did when the proof was made"
        )
    } else if fail_reason.is_empty() {
        format!("inconclusive ({passed}/{total} replays passed)")
    } else {
        format!("inconclusive ({passed}/{total}): {fail_reason}")
    };

    let mut result = ProofRunResult {
        reproduced,
        verified_fixed,
        passed_replays: passed,
        total_replays: total,
        reason,
        audit_log,
        last_probe,
        last_control,
        baseline: baseline.cloned().or(observed),
    };
    if reproduced && !spec.shows_bug(&result) {
        result.reason = format!(
            "probe differed from its control in {passed}/{total} replays, but static text cannot show the access was unauthorized"
        );
    }
    result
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
        baseline: None,
    }
}

/// Persists redacted `http_exchange` evidence snapshots, updates `evidence_version`,
/// and applies the monotonic verification verdict + replayable `ProofSpec`. Only a
/// probe that showed the bug is a `reproducer`; an inconclusive attempt binds nothing.
pub fn commit_http_proof(
    store: &Store,
    finding_id: i64,
    spec: &ProofSpec,
    result: &ProofRunResult,
) -> Result<i64, String> {
    let shows_bug = spec.shows_bug(result);
    let (role, note) = if shows_bug {
        ("reproducer", "verified probe")
    } else if result.verified_fixed {
        ("supporting", "probe after the fix")
    } else {
        ("supporting", "probe that differs from its control")
    };
    if result.reproduced || result.verified_fixed {
        if let Some(probe) = &result.last_probe {
            bind_http_exchange(store, finding_id, probe, role, note)?;
        }
        if let Some(ctrl) = &result.last_control {
            bind_http_exchange(store, finding_id, ctrl, "supporting", "negative control")?;
        }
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
        "baseline": result.baseline,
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
            verdict: if shows_bug {
                "reproduced"
            } else {
                "inconclusive"
            },
            notes: &redact_secrets(&notes),
            twin_spec_json: &twin_spec_json,
            promote_executed: shows_bug,
        },
    )?;
    if result.verified_fixed {
        update_finding_status(store, finding_id, "fixed")?;
    } else if result.reproduced {
        store.with_conn(|conn| {
            conn.execute(
                "UPDATE findings SET status = 'open' WHERE id = ?1 AND status = 'fixed'",
                params![finding_id],
            )
            .map_err(|e| format!("reopen finding failed: {e}"))
        })?;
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

/// Loads the latest `ProofSpec` that reproduced for a finding, with the behavior
/// recorded at that time. `None` means no HTTP proof was ever made.
pub fn load_saved_proof(
    store: &Store,
    finding_id: i64,
) -> Result<Option<(ProofSpec, Option<ProofBaseline>)>, String> {
    let raw: Option<String> = store.with_conn(|conn| {
        conn.query_row(
            "SELECT twin_spec FROM finding_verifications
             WHERE finding_id = ?1 AND mode = 'live_url' AND twin_spec LIKE '%\"spec\"%'
               AND twin_spec LIKE '%\"reproduced\":true%'
             ORDER BY id DESC LIMIT 1",
            params![finding_id],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| format!("cannot load saved proof for finding #{finding_id}: {e}"))
    })?;
    let Some(raw) = raw else { return Ok(None) };
    let mut val: serde_json::Value =
        serde_json::from_str(&raw).map_err(|e| format!("invalid twin_spec JSON: {e}"))?;
    let spec = serde_json::from_value(val["spec"].take())
        .map_err(|e| format!("cannot decode saved ProofSpec: {e}"))?;
    let baseline = serde_json::from_value(val["baseline"].take())
        .map_err(|e| format!("cannot decode saved proof baseline: {e}"))?;
    Ok(Some((spec, baseline)))
}

/// Replays the latest saved `ProofSpec` that reproduced against `target` with ZERO
/// LLM calls ($0). A login, key, or token that no longer works is an error, never a verdict.
pub async fn replay_saved_proof(
    store: &Store,
    finding_id: i64,
    target: &ScopedTarget,
    repo_root: &Path,
) -> Result<ProofRunResult, String> {
    let (spec, baseline) = load_saved_proof(store, finding_id)?
        .ok_or_else(|| format!("no saved HTTP proof found for finding #{finding_id}"))?;

    let mut vault = CredentialVault::default();
    for step in &spec.auth_sessions {
        let failed = |why: String| format!("login for session '{}' failed: {why}", step.cred_ref);
        let ex = send_probe(target, &step.request, &vault)
            .await
            .map_err(failed)?;
        let stored = extract_session_credentials(&ex, &step.cred_ref, &mut vault);
        if stored.is_empty() || step.status.is_some_and(|s| s != ex.status) {
            return Err(failed(format!("HTTP {}", ex.status)));
        }
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64();
    for jstep in &spec.jwt_sessions {
        populate_jwt_session(repo_root, jstep, &mut vault)?;
        let exp = serde_json::from_str::<serde_json::Value>(&jstep.claims_json)
            .ok()
            .and_then(|c| c["exp"].as_f64());
        if exp.is_some_and(|e| e <= now) {
            return Err(format!(
                "saved token '{}' has expired, so this proof can no longer be replayed",
                jstep.cred_ref
            ));
        }
    }
    let mut res = execute_and_judge_proof_inner(
        target,
        repo_root,
        &spec,
        &vault,
        DEFAULT_PROOF_REPLAYS,
        baseline.as_ref(),
    )
    .await;
    if baseline.is_none() && !res.reproduced {
        res.reason.push_str(
            "; this proof was saved without a record of its control, so it cannot show a fix until it is replayed once on a build that still has the bug",
        );
    }
    commit_http_proof(store, finding_id, &spec, &res)?;
    Ok(res)
}
