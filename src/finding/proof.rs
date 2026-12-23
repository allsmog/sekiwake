use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use ignore::WalkBuilder;
use ignore::gitignore::GitignoreBuilder;
use rusqlite::params;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::finding::{FindingRecord, VerificationInput, apply_verification};
use crate::governance::{
    CredentialVault, ProbeRequest, RawExchange, ScopedTarget, confine_indexed, is_env_file,
    is_secret_name, redact_body, redact_secrets, send_probe,
};
use crate::platform::{Store, hex_sha256};
use crate::surface::find_git_dir;

pub const DEFAULT_PROOF_REPLAYS: usize = 3;

/// Deterministic, host-judged proof oracle.
/// HTTP status code alone is NEVER an oracle; every variant checks concrete
/// response content derived from Rust-minted random values or confined repo bytes.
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
    /// Legitimate request to the probe's route that a fix must not break. A replay
    /// calls the bug fixed only while this still succeeds as it did.
    #[serde(default)]
    pub witness: Option<ProbeRequest>,
    #[serde(default)]
    pub rationale: String,
}

impl ProofSpec {
    /// Whether a passing `result` shows more than text the model chose. `AuthBypass`
    /// does only when Rust made the credential: a login that issued a session without
    /// a valid password, or a forged token whose claims the app accepted.
    pub fn shows_bug(&self, result: &ProofRunResult) -> bool {
        let issued = match (&result.last_probe, &result.last_control) {
            (Some(p), Some(c)) => issues_session(p, c),
            _ => false,
        };
        result.reproduced
            && (!matches!(self.oracle, ProofOracle::AuthBypass { .. })
                || (self.is_password_login() && issued)
                || self.is_forged_token())
    }

    /// What a passing proof demonstrated, in words for the reader. It never says more
    /// than the requests showed, because only a person knows what the app intends.
    pub fn claim(&self, shown: bool) -> String {
        let who = |r: Option<&ProbeRequest>| match r.and_then(|r| r.cred_ref.as_deref()) {
            Some(c) => format!("credential '{}'", base_handle(c)),
            None => "no credential".to_owned(),
        };
        let (writer, reader) = (who(self.setup.as_ref()), who(Some(&self.probe)));
        let markup = self
            .setup
            .as_ref()
            .and_then(markup_of)
            .map(|(core, _)| core);
        match &self.oracle {
            ProofOracle::Computed => {
                "the response contained the product of two random numbers sent in the request".into()
            }
            ProofOracle::Planted if markup.as_ref().is_some_and(|m| !m.contains('<')) => format!(
                "text with quotes written with {writer} came back with the quotes unescaped in a response read with {reader}, which matters only inside an HTML attribute"
            ),
            ProofOracle::Planted if markup.is_some() => format!(
                "HTML markup written with {writer} came back unescaped in a response read with {reader}"
            ),
            ProofOracle::Planted | ProofOracle::CrossUserWrite => {
                format!("a random value written with {writer} was read back with {reader}")
            }
            ProofOracle::RepoFile { file_path } => format!(
                "the response contained the first and last lines of repository file '{file_path}'"
            ),
            ProofOracle::RedirectTarget => {
                "the app redirected to a random outside host taken from the request".into()
            }
            ProofOracle::AuthBypass { .. } if shown && self.is_password_login() => {
                "a login issued a session for a request without a valid password".into()
            }
            ProofOracle::AuthBypass { .. } if shown => {
                "a token forged by Sekiwake got a response that no token and a malformed token did not".into()
            }
            ProofOracle::AuthBypass { expected_field } => {
                format!("the probe response contained '{expected_field}' and the control did not")
            }
        }
    }

    /// Two saved proofs are the same when they send the same requests.
    fn replay_key(&self) -> String {
        let requests = (&self.setup, &self.control, &self.probe);
        serde_json::json!([self.oracle, self.auth_sessions, self.jwt_sessions, requests])
            .to_string()
    }

    /// The login probe with the witness's account in place of the one it names, such as
    /// `alice'--` for `admin'--`, so that renaming an account is not taken for a fix.
    /// `None` when the probe names no account, as in `' OR 1=1--`.
    fn login_as_witness(&self) -> Option<ProbeRequest> {
        let witness = login_fields(&self.witness.as_ref()?.body);
        let mut req = self.probe.clone();
        let mut changed = false;
        for (name, text) in login_fields(&self.probe.body) {
            let Some((_, known)) = witness.iter().find(|(n, _)| *n == name) else {
                continue;
            };
            let end = text
                .find(['\'', '"', '\\', '`', ';', ')'])
                .unwrap_or(text.len());
            if end == 0 || text[..end] == **known {
                continue;
            }
            let swapped = format!("{known}{}", &text[end..]);
            req = edit_value(&req, &text, &mut |_| swapped.clone())?;
            changed = true;
        }
        changed.then_some(req)
    }

    /// The probe with another repository file of the same directory and type in place of
    /// the proved one, with the first and last lines of that file.
    fn second_file(&self, repo_root: &Path) -> Option<(ProbeRequest, String, (String, String))> {
        let ProofOracle::RepoFile { file_path } = &self.oracle else {
            return None;
        };
        let norm = normalize_rel_path(file_path).ok()?;
        if has_hidden_dir_or_git(&norm) || is_proof_secret_file(&norm, false) {
            return None;
        }
        let path = Path::new(&norm);
        let (name, ext) = (path.file_name()?.to_str()?, path.extension()?);
        let canonical_root = repo_root.canonicalize().ok()?;
        let dir = match path.parent().and_then(Path::to_str) {
            Some(parent) if !parent.is_empty() => confine_indexed(&canonical_root, parent).ok()?,
            _ => canonical_root,
        };
        let mut others: Vec<String> = fs::read_dir(&dir)
            .ok()?
            .flatten()
            .filter(|e| e.file_type().map(|t| t.is_file()).unwrap_or(false))
            .filter(|e| Path::new(&e.file_name()).extension() == Some(ext))
            .filter_map(|e| e.file_name().into_string().ok())
            .filter(|n| n != name && !n.starts_with('.'))
            .collect();
        others.sort();
        others.into_iter().find_map(|other| {
            let known = |r: &ProbeRequest| request_carries(r, &other);
            if known(&self.control) || self.witness.as_ref().is_some_and(known) {
                return None;
            }
            let rel = path.with_file_name(&other);
            let lines = repo_file_markers(repo_root, rel.to_str()?).ok()?;
            let req = substitute_req(&self.probe, &[(name, &other)]);
            (!requests_identical(&req, &self.probe)).then_some((req, other, lines))
        })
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
            // A fresh value elsewhere could register a new account on every trial, and
            // another secret that only the probe sends could be the valid credential.
            && !self.probe.body.contains("{{")
            && other_secrets(&self.probe.body)
                .iter()
                .all(|s| other_secrets(&self.control.body).contains(s))
            && salt_password(&self.probe.body, "x").is_some()
            && salt_password(&self.control.body, "x").is_some()
    }

    fn is_forged_token(&self) -> bool {
        let handle = self.probe.cred_ref.as_deref().map(base_handle);
        self.same_request_line()
            && self.probe.body == self.control.body
            && !self
                .auth_sessions
                .iter()
                .any(|s| Some(s.cred_ref.as_str()) == handle)
            && self
                .jwt_sessions
                .iter()
                .any(|j| Some(j.cred_ref.as_str()) == handle)
    }

    /// Same method and path as the probe, where only the query and numbered segments may
    /// differ, and for `repo_file` also the file name.
    fn same_route(&self, other: &ProbeRequest) -> bool {
        let segments = |r: &ProbeRequest| -> Vec<String> {
            let path = r.path.split('?').next().unwrap_or("");
            path.split('/').map(str::to_owned).collect()
        };
        let has_digit = |s: &str| s.bytes().any(|b| b.is_ascii_digit());
        let is_file = matches!(self.oracle, ProofOracle::RepoFile { .. });
        let (p, c) = (segments(&self.probe), segments(other));
        self.probe.method.eq_ignore_ascii_case(&other.method)
            && p.len() == c.len()
            && p.iter().zip(&c).enumerate().all(|(i, (a, b))| {
                a == b || (has_digit(a) && has_digit(b)) || (is_file && i + 1 == p.len())
            })
    }

    /// Longest fixed text around `{{REDIRECT_URL}}` in its parameter, such as an
    /// allowlisted URL. The witness must use it, so that renaming it is noticed.
    fn redirect_bait(&self) -> Option<String> {
        let all = format!("{}&{}", self.probe.path, self.probe.body);
        let param = all
            .split(['&', '"'])
            .find(|s| s.contains("{{REDIRECT_URL}}"))?;
        let (before, after) = param.split_once("{{REDIRECT_URL}}")?;
        let fixed = format!("{} {after}", before.rsplit('=').next().unwrap_or(""));
        fixed
            .split(|c: char| !(c.is_ascii_alphanumeric() || "./:-_%".contains(c)))
            .filter(|s| !s.is_empty())
            .max_by_key(|s| s.len())
            .map(str::to_owned)
    }

    /// Whether `ex` is a success this spec can use as proof that the route still works.
    fn succeeded(&self, ex: &RawExchange) -> bool {
        let redirect = matches!(self.oracle, ProofOracle::RedirectTarget);
        (200..=299).contains(&ex.status) || (redirect && (300..=399).contains(&ex.status))
    }

    /// Whether the control doubles as the witness: a success on the probe's route with
    /// the probe's credential. A failed login or a refused request never does.
    fn control_is_witness(&self, ctrl: &RawExchange) -> bool {
        self.succeeded(ctrl)
            && self.same_route(&self.control)
            && self.control.cred_ref == self.probe.cred_ref
            && !self.is_password_login()
            && (!matches!(self.oracle, ProofOracle::RedirectTarget)
                || self.redirect_bait().is_none())
    }
}

/// Every non-empty string under a secret name in a JSON value, with that name.
fn secret_strings(v: &serde_json::Value, out: &mut Vec<(String, String)>) {
    match v {
        serde_json::Value::Object(map) => {
            for (k, val) in map {
                if is_secret_name(k)
                    && let Some(s) = val.as_str().filter(|s| !s.is_empty())
                {
                    out.push((k.clone(), s.to_owned()));
                }
                secret_strings(val, out);
            }
        }
        serde_json::Value::Array(items) => items.iter().for_each(|i| secret_strings(i, out)),
        _ => {}
    }
}

/// Names of the sessions a response hands out: cookies and secret-named JSON strings.
fn sessions_issued(ex: &RawExchange) -> Vec<String> {
    let mut found = Vec::new();
    if let Ok(v) = serde_json::from_str(&ex.resp_body) {
        secret_strings(&v, &mut found);
    }
    let mut out: Vec<String> = found.into_iter().map(|(name, _)| name).collect();
    for pair in ex.set_cookies.iter().filter_map(|c| c.split(';').next()) {
        if let Some((name, value)) = pair.split_once('=')
            && !value.trim().is_empty()
        {
            out.push(format!("cookie {}", name.trim()));
        }
    }
    out
}

/// Whether `probe` handed out a session that `ctrl` did not.
fn issues_session(probe: &RawExchange, ctrl: &RawExchange) -> bool {
    let known = sessions_issued(ctrl);
    sessions_issued(probe).iter().any(|s| !known.contains(s))
}

/// Text fields of a JSON or form login body, without the password.
fn login_fields(body: &str) -> Vec<(String, String)> {
    let fields: Vec<(String, String)> = match serde_json::from_str(body) {
        Ok(serde_json::Value::Object(map)) => map
            .into_iter()
            .filter_map(|(k, v)| Some((k, v.as_str()?.to_owned())))
            .collect(),
        _ => body
            .split('&')
            .filter_map(|pair| pair.split_once('='))
            .map(|(k, v)| (form_name(k).0, percent_decode(v, true)))
            .collect(),
    };
    fields
        .into_iter()
        .filter(|(k, _)| !is_password_name(k))
        .collect()
}

/// Applies `edit` to the one decoded value of a request that contains `mark`: a JSON
/// string, a form or query parameter, or else the whole body.
fn edit_value(
    req: &ProbeRequest,
    mark: &str,
    edit: &mut dyn FnMut(&str) -> String,
) -> Option<ProbeRequest> {
    use serde_json::Value;
    fn json(v: &mut Value, mark: &str, edit: &mut dyn FnMut(&str) -> String) -> bool {
        match v {
            Value::String(s) if s.contains(mark) => {
                *s = edit(s);
                true
            }
            Value::Object(map) => map.values_mut().any(|v| json(v, mark, edit)),
            Value::Array(items) => items.iter_mut().any(|v| json(v, mark, edit)),
            _ => false,
        }
    }
    fn params(text: &str, mark: &str, edit: &mut dyn FnMut(&str) -> String) -> Option<String> {
        let is_name = |k: &str| {
            let plain = |c: char| c.is_ascii_alphanumeric() || "_-.[]%$".contains(c);
            !k.is_empty() && k.chars().all(plain)
        };
        let mut pairs: Vec<String> = text.split('&').map(str::to_owned).collect();
        let (at, value) = pairs.iter().enumerate().find_map(|(i, pair)| {
            let (k, v) = pair.split_once('=').filter(|(k, _)| is_name(k))?;
            let value = percent_decode(v, true);
            value.contains(mark).then(|| (i, (k.to_owned(), value)))
        })?;
        let mut encoded = String::new();
        for b in edit(&value.1).bytes() {
            if b.is_ascii_alphanumeric() || b"-_.~{}".contains(&b) {
                encoded.push(char::from(b));
            } else {
                encoded.push_str(&format!("%{b:02X}"));
            }
        }
        pairs[at] = format!("{}={encoded}", value.0);
        Some(pairs.join("&"))
    }
    let mut out = req.clone();
    let parsed = serde_json::from_str::<Value>(&req.body).ok();
    // A bare string is text that happens to start and end with a quote.
    if let Some(mut v) = parsed.filter(|v| v.is_object() || v.is_array()) {
        if json(&mut v, mark, edit) {
            out.body = v.to_string();
            return Some(out);
        }
    } else if let Some(body) = params(&req.body, mark, edit) {
        out.body = body;
        return Some(out);
    } else if req.body.contains(mark) {
        out.body = edit(&req.body);
        return Some(out);
    }
    let (path, query) = req.path.split_once('?')?;
    out.path = format!("{path}?{}", params(query, mark, edit)?);
    Some(out)
}

/// The part of `text` that has to come back unchanged for the markup around `mark` to be
/// live: from the first tag to the last `>`, or all of it when quotes and an event handler
/// break out of an attribute. `None` when `mark` is plain data, also inside an XML document.
fn markup_core(text: &str, mark: &str) -> Option<String> {
    let at = text.find(mark)?;
    let opens = |i: usize| {
        let next = text[i + 1..].chars().next();
        next.is_some_and(|c| c.is_ascii_alphabetic() || c == '/' || c == '!')
    };
    if text.trim_start().starts_with("<?xml") {
        return None;
    }
    if let Some(tag) = text.match_indices('<').map(|(i, _)| i).find(|i| opens(*i)) {
        let end = text.rfind('>').map_or(text.len(), |e| e + 1);
        let end = if end <= tag { text.len() } else { end };
        return Some(text[tag.min(at)..end.max(at + mark.len())].to_owned());
    }
    let has_handler = text
        .split(|c: char| c.is_whitespace() || matches!(c, '/' | '"' | '\''))
        .filter_map(|word| {
            word.split_once('=')
                .map(|(name, _)| name.to_ascii_lowercase())
        })
        .any(|name| name.len() > 3 && name.starts_with("on"));
    (has_handler && text.contains(['"', '\''])).then(|| text.to_owned())
}

/// Markup that a setup request writes, still holding its placeholder, and the same request
/// writing only the placeholder.
fn markup_of(setup: &ProbeRequest) -> Option<(String, ProbeRequest)> {
    let is_xml = |(k, v): &(String, String)| {
        k.eq_ignore_ascii_case("content-type") && v.to_ascii_lowercase().contains("xml")
    };
    if setup.headers.iter().any(is_xml) {
        return None;
    }
    let has_number = request_carries(setup, "{{NUMBER}}");
    let mark = if has_number {
        "{{NUMBER}}"
    } else {
        "{{NONCE}}"
    };
    let mut core = None;
    let plain = edit_value(setup, mark, &mut |text| {
        core = markup_core(text, mark);
        match &core {
            Some(core) => text.replacen(core.as_str(), mark, 1),
            None => text.to_owned(),
        }
    })?;
    Some((core?, plain))
}

/// Text with JSON and script escapes such as `\"`, `\n`, `\u003C`, and `\x3c` resolved.
fn unescape_script(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(i) = rest.find('\\') {
        out.push_str(&rest[..i]);
        rest = &rest[i + 1..];
        let Some(kind) = rest.chars().next() else {
            break;
        };
        rest = &rest[kind.len_utf8()..];
        let digits = match kind {
            'u' => 4,
            'x' => 2,
            _ => 0,
        };
        let code = rest.get(..digits).filter(|h| !h.is_empty());
        if let Some(code) = code.and_then(|h| u32::from_str_radix(h, 16).ok()) {
            out.push(char::from_u32(code).unwrap_or('\u{FFFD}'));
            rest = &rest[digits..];
        } else {
            out.push(match kind {
                'n' => '\n',
                'r' => '\r',
                't' => '\t',
                other => other,
            });
        }
    }
    out.push_str(rest);
    out
}

/// Whether `body` shows `core` with its dangerous characters written as HTML entities:
/// every `<` of a tag, or every quote when there is no tag.
fn shows_escaped(body: &str, core: &str) -> bool {
    const LT: char = '\u{E000}';
    let has_tag = core.contains('<');
    let quote = |plain: char, mark: char| if has_tag { plain } else { mark };
    let (double, single) = (quote('"', '\u{E001}'), quote('\'', '\u{E002}'));
    let mut text = unescape_script(body);
    for (entities, to) in [
        (["&lt;", "&#60;", "&#x3c;", "&#x3C;"], LT),
        (["&gt;", "&#62;", "&#x3e;", "&#x3E;"], '>'),
        (["&quot;", "&#34;", "&#x22;", "&#034;"], double),
        (["&apos;", "&#39;", "&#x27;", "&#039;"], single),
        (["&#47;", "&#x2f;", "&#x2F;", "&sol;"], '/'),
        (["&#61;", "&#x3d;", "&#x3D;", "&equals;"], '='),
        (["&amp;", "&#38;", "&#x26;", "&#038;"], '&'),
    ] {
        for entity in entities {
            text = text.replace(entity, &to.to_string());
        }
    }
    let mut want = unescape_script(core).replace('<', &LT.to_string());
    want = want.replace('"', &double.to_string());
    text.contains(&want.replace('\'', &single.to_string()))
}

/// Host a browser would go to for a `Location` with its own authority.
fn redirect_host(location: &str) -> Option<String> {
    let low = location.trim().to_ascii_lowercase();
    let rest = low
        .strip_prefix("https:")
        .or(low.strip_prefix("http:"))
        .unwrap_or(&low);
    let authority = rest
        .strip_prefix("//")?
        .split(['/', '?', '#', '\\'])
        .next()?;
    let host = authority.rsplit('@').next()?;
    Some(host.split(':').next()?.to_owned())
}

/// Credential handle behind a `cookie:<name>:<handle>`, `header:<name>:<handle>`, or plain
/// reference.
pub(crate) fn base_handle(raw: &str) -> &str {
    let t = raw.trim();
    let mapped = t.strip_prefix("cookie:").or(t.strip_prefix("header:"));
    match mapped.and_then(|r| r.split_once(':')) {
        Some((_, handle)) => handle.trim(),
        None => t,
    }
}

fn is_password_name(key: &str) -> bool {
    let k = key.to_ascii_lowercase().replace(['_', '-'], "");
    matches!(
        k.as_str(),
        "password" | "passwd" | "pass" | "pwd" | "userpassword" | "loginpassword"
    )
}

/// Query operators that match without knowing the password. `$eq` and `$regex` may hold it.
fn is_blind_operator(key: &str) -> bool {
    matches!(
        key,
        "$ne" | "$gt" | "$gte" | "$lt" | "$lte" | "$nin" | "$exists"
    )
}

/// `user[password][$ne]` as its last name and operator: `("password", Some("$ne"))`.
fn form_name(raw: &str) -> (String, Option<String>) {
    let key = percent_decode(raw, true);
    let mut parts: Vec<&str> = key.split(['[', ']']).filter(|s| !s.is_empty()).collect();
    let op = parts.pop_if(|s| s.starts_with('$')).map(str::to_owned);
    (parts.last().unwrap_or(&"").to_string(), op)
}

/// Makes every password in a JSON or form body one that cannot be valid: `salt` goes in
/// front of text, while an empty value or a blind query operator already is. `None` when
/// the body has no such password.
fn salt_password(body: &str, salt: &str) -> Option<String> {
    use serde_json::Value;
    fn walk(v: &mut Value, salt: &str) -> bool {
        let mut found = false;
        match v {
            Value::Object(map) => {
                for (k, val) in map.iter_mut() {
                    found |= match val {
                        Value::String(s) if is_password_name(k) => {
                            if !s.is_empty() {
                                s.insert_str(0, salt);
                            }
                            true
                        }
                        Value::Null if is_password_name(k) => true,
                        Value::Object(o) if is_password_name(k) && !o.is_empty() => {
                            o.keys().all(|op| is_blind_operator(op))
                        }
                        other => walk(other, salt),
                    };
                }
            }
            Value::Array(items) => {
                for item in items {
                    found |= walk(item, salt);
                }
            }
            _ => {}
        }
        found
    }
    if let Ok(mut v) = serde_json::from_str::<Value>(body) {
        return walk(&mut v, salt).then(|| v.to_string());
    }
    let mut found = false;
    let pairs: Vec<String> = body
        .split('&')
        .map(|pair| {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            let (name, op) = form_name(k);
            if !is_password_name(&name) || op.as_deref().is_some_and(|o| !is_blind_operator(o)) {
                return pair.to_owned();
            }
            found = true;
            if op.is_some() || v.is_empty() {
                pair.to_owned()
            } else {
                format!("{k}={salt}{v}")
            }
        })
        .collect();
    found.then(|| pairs.join("&"))
}

/// Secret-named fields of a login body besides the password, as `name=value`.
fn other_secrets(body: &str) -> Vec<String> {
    fn walk(v: &serde_json::Value, out: &mut Vec<String>) {
        match v {
            serde_json::Value::Object(map) => {
                for (k, val) in map {
                    if is_secret_name(k) && !is_password_name(k) {
                        out.push(format!("{k}={val}"));
                    }
                    walk(val, out);
                }
            }
            serde_json::Value::Array(items) => items.iter().for_each(|i| walk(i, out)),
            _ => {}
        }
    }
    let mut out = Vec::new();
    if let Ok(v) = serde_json::from_str(body) {
        walk(&v, &mut out);
        return out;
    }
    for pair in body.split('&') {
        let (name, _) = form_name(pair.split('=').next().unwrap_or(""));
        if is_secret_name(&name) && !is_password_name(&name) {
            out.push(pair.to_owned());
        }
    }
    out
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

/// How the requests behaved when the proof was made. A replay may report the bug as
/// fixed only while the control and a positive control still behave this way.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProofBaseline {
    control: ResponseShape,
    #[serde(default)]
    setup: Option<ResponseShape>,
    #[serde(default)]
    witness: Option<ResponseShape>,
    #[serde(default)]
    probe: Option<ResponseShape>,
    /// Hashes of the first and last line a `repo_file` probe returned, so that editing the
    /// checkout changes nothing and no line of the file is stored.
    #[serde(default)]
    repo_line_hashes: Option<(String, String)>,
    /// Whether the login probe also worked with the witness's account name.
    #[serde(default)]
    worked_as_witness: bool,
}

impl ProofBaseline {
    /// Whether a later replay of `spec` can tell a fix from a broken feature.
    pub(crate) fn can_show_fix(&self, spec: &ProofSpec, ctrl: Option<&RawExchange>) -> bool {
        matches!(
            spec.oracle,
            ProofOracle::Planted | ProofOracle::CrossUserWrite
        ) || (self.witness.is_some()
            && (self.worked_as_witness
                || !spec.is_password_login()
                || spec.login_as_witness().is_none()))
            || (spec.witness.is_none() && ctrl.is_some_and(|c| spec.control_is_witness(c)))
    }

    pub fn of(setup: Option<&RawExchange>, control: &RawExchange) -> Self {
        Self {
            control: ResponseShape::of(control),
            setup: setup.map(ResponseShape::of),
            witness: None,
            probe: None,
            repo_line_hashes: None,
            worked_as_witness: false,
        }
    }
}

/// Everything one trial needs to send its requests.
struct Trial<'a> {
    target: &'a ScopedTarget,
    spec: &'a ProofSpec,
    vault: &'a CredentialVault,
    repo_root: &'a Path,
    values: Minted,
}

/// Fresh random values for one trial.
struct Minted {
    a: String,
    b: String,
    product: String,
    nonce: String,
    number: String,
    redirect_host: String,
    redirect_url: String,
}

impl Minted {
    fn new() -> Self {
        let prime = || {
            let i = fresh_entropy_u64() as usize % FOUR_DIGIT_PRIMES.len();
            FOUR_DIGIT_PRIMES[i]
        };
        let (a, b, nonce) = (prime(), prime(), fresh_nonce_hex());
        let redirect_host = format!("sekiwake-{nonce}.invalid");
        Self {
            a: a.to_string(),
            b: b.to_string(),
            product: (a * b).to_string(),
            // Nine digits, so that it fits a 32-bit integer column.
            number: (100_000_000 + fresh_entropy_u64() % 900_000_000).to_string(),
            redirect_url: format!("https://{redirect_host}/p"),
            redirect_host,
            nonce,
        }
    }

    fn fill(&self, req: &ProbeRequest) -> ProbeRequest {
        substitute_req(
            req,
            &[
                ("{{A}}", &self.a),
                ("{{B}}", &self.b),
                ("{{NONCE}}", &self.nonce),
                ("{{NUMBER}}", &self.number),
                ("{{REDIRECT_URL}}", &self.redirect_url),
            ],
        )
    }

    /// The value `setup` writes: the number when it has one, otherwise the nonce.
    fn planted(&self, setup: &ProbeRequest) -> &str {
        if request_carries(setup, &self.number) {
            &self.number
        } else {
            &self.nonce
        }
    }
}

impl Trial<'_> {
    /// Whether two requests act as the same user: same handle, same credential, or
    /// sessions made by the same login.
    fn same_identity(&self, x: &ProbeRequest, y: &ProbeRequest) -> bool {
        let handle = |r: &ProbeRequest| r.cred_ref.as_deref().map(|c| base_handle(c).to_owned());
        let login = |h: &Option<String>| {
            let step = self
                .spec
                .auth_sessions
                .iter()
                .find(|s| Some(&s.cred_ref) == h.as_ref());
            step.map(|s| (s.request.path.clone(), s.request.body.clone()))
        };
        let (hx, hy) = (handle(x), handle(y));
        let same = |a: &str, b: &str| {
            self.vault.get(a).is_some_and(|h| !h.is_empty())
                && self.vault.get(a) == self.vault.get(b)
        };
        hx == hy
            || (login(&hx).is_some() && login(&hx) == login(&hy))
            || matches!((&hx, &hy), (Some(a), Some(b)) if same(a, b))
    }

    /// A token the app can only refuse, sent the way the probe sends its forged one.
    async fn accepts_malformed_token(&self, probe: &ProbeRequest, needle: &str) -> bool {
        let mut vault = self.vault.clone();
        let handle = base_handle(probe.cred_ref.as_deref().unwrap_or_default());
        let bad = format!("Bearer sekiwake.{}.invalid", self.values.nonce);
        vault.insert(handle, "Authorization", bad);
        match send_probe(self.target, probe, &vault).await {
            Ok(ex) => (200..=299).contains(&ex.status) && ex.resp_body.contains(needle),
            Err(_) => true,
        }
    }

    /// Why a trial whose probe missed is not evidence of a fix, if it is not.
    async fn fix_blocker(
        &self,
        base: &ProofBaseline,
        setup: Option<&RawExchange>,
        ctrl: &RawExchange,
        probe_req: &ProbeRequest,
        probe: &RawExchange,
    ) -> Option<String> {
        let (spec, vault) = (self.spec, self.vault);
        if !base.control.matches(ctrl) {
            return Some(format!(
                "the control no longer behaves as it did when the proof was made (HTTP {} then, HTTP {} now); check the login, route, and rate limits",
                base.control.status, ctrl.status
            ));
        }
        let cross = matches!(spec.oracle, ProofOracle::CrossUserWrite);
        for (name, req, ex) in [
            ("probe", Some(&spec.probe), Some(probe)),
            ("setup", spec.setup.as_ref(), setup.filter(|_| cross)),
        ] {
            let (Some(req), Some(ex)) = (req, ex) else {
                continue;
            };
            if !(200..=499).contains(&ex.status) || ex.status == 429 {
                return Some(format!("the {name} got HTTP {}", ex.status));
            }
            // A refused session is a fix only if that session still works on the control.
            let handle = req.cred_ref.as_deref().map(base_handle);
            let has_session = spec
                .auth_sessions
                .iter()
                .any(|s| Some(s.cred_ref.as_str()) == handle);
            let works =
                spec.control.cred_ref.as_deref().map(base_handle) == handle && ctrl.status < 300;
            if ex.status == 401 && has_session && !works {
                return Some(format!("the {name}'s session was not accepted (HTTP 401)"));
            }
        }
        match (&spec.oracle, &spec.setup) {
            (ProofOracle::Planted, Some(writer)) => {
                let value = self.values.planted(&self.values.fill(writer));
                if let Some((core, plain)) = markup_of(writer) {
                    return self
                        .markup_blocker(value, &core, &plain, probe_req, probe)
                        .await;
                }
                if self.same_identity(writer, probe_req) {
                    // Whoever has no login is now told to sign in, or the app still saves and
                    // shows the rest of the same request.
                    let setup_works = matches!((&base.setup, setup), (Some(then), Some(now)) if then.matches(now));
                    let anonymous = probe_req
                        .cred_ref
                        .as_deref()
                        .unwrap_or("")
                        .trim()
                        .is_empty();
                    let refused = anonymous && matches!(probe.status, 401 | 403) && setup_works;
                    if refused || self.saves_other_field(base, writer, probe_req, probe).await {
                        return None;
                    }
                    return Some("the value written by setup is no longer shown, and nothing else shows that writing still works; save the proof again with a second, harmless text field in the setup body that the page also shows".into());
                }
                let mut own = probe_req.clone();
                own.cred_ref = writer.cred_ref.clone();
                match send_probe(self.target, &own, vault).await {
                    Ok(ex) if ex.resp_body.contains(value) => None,
                    _ => {
                        Some("the identity that wrote the value cannot read it back either".into())
                    }
                }
            }
            (ProofOracle::CrossUserWrite, Some(write)) => {
                // The owner must still be able to do what the other identity no longer can.
                let fresh = Minted::new();
                let mut own = fresh.fill(write);
                own.cred_ref = spec.probe.cred_ref.clone();
                let value = fresh.planted(&own);
                let wrote = send_probe(self.target, &own, vault).await;
                let read = send_probe(self.target, probe_req, vault).await;
                match (wrote, read) {
                    (Ok(_), Ok(ex)) if ex.resp_body.contains(value) => None,
                    _ => Some("the owner's own write no longer shows up either".into()),
                }
            }
            _ => self.route_blocker(base, setup, ctrl, probe).await,
        }
    }

    /// `fix_blocker` for a page that showed live markup. It must now show the same markup
    /// escaped, or drop it and still show plain text.
    async fn markup_blocker(
        &self,
        value: &str,
        core: &str,
        plain: &ProbeRequest,
        probe_req: &ProbeRequest,
        probe: &RawExchange,
    ) -> Option<String> {
        let core = core
            .replace("{{NONCE}}", value)
            .replace("{{NUMBER}}", value);
        if shows_escaped(&probe.resp_body, &core) {
            return None;
        }
        if probe.resp_body.contains(value) {
            return Some("the text still comes back with its markup changed instead of escaped; open the page and check whether it still runs".into());
        }
        let fresh = Minted::new();
        let plain = fresh.fill(plain);
        let wrote = send_probe(self.target, &plain, self.vault).await;
        let read = send_probe(self.target, probe_req, self.vault).await;
        match (wrote, read) {
            (Ok(_), Ok(ex)) if ex.resp_body.contains(fresh.planted(&plain)) => None,
            _ => Some("the page shows neither the markup nor plain text written the same way; it may be cached, full, or moderated".into()),
        }
    }

    /// Whether another text field of the setup body is still saved and shown, while the
    /// probe answers with the same fields as when the proof was made.
    async fn saves_other_field(
        &self,
        base: &ProofBaseline,
        writer: &ProbeRequest,
        probe_req: &ProbeRequest,
        probe: &RawExchange,
    ) -> bool {
        let Ok(serde_json::Value::Object(body)) = serde_json::from_str(&writer.body) else {
            return false;
        };
        if !base.probe.as_ref().is_some_and(|then| then.matches(probe)) {
            return false;
        }
        let harmless = |(name, v): &(&String, &serde_json::Value)| {
            !is_secret_name(name)
                && v.as_str()
                    .is_some_and(|s| !s.is_empty() && !s.contains("{{"))
        };
        let mut shown = false;
        for (name, _) in body.iter().filter(harmless).take(3) {
            let fresh = Minted::new();
            let mut edited = body.clone();
            edited[name] = fresh.nonce.clone().into();
            let mut req = fresh.fill(writer);
            req.body = fresh
                .fill(&ProbeRequest {
                    body: serde_json::Value::from(edited).to_string(),
                    ..req.clone()
                })
                .body;
            let wrote = send_probe(self.target, &req, self.vault).await;
            let read = send_probe(self.target, probe_req, self.vault).await;
            shown = matches!((wrote, read), (Ok(_), Ok(ex)) if ex.resp_body.contains(&fresh.nonce));
            if shown {
                break;
            }
        }
        // Put the original text back.
        let _ = send_probe(self.target, &self.values.fill(writer), self.vault).await;
        shown
    }

    /// Whether the login probe gets a session with the witness's account name in it.
    async fn logs_in_as_witness(&self, ctrl: &RawExchange) -> bool {
        let Some(mut req) = self.spec.login_as_witness() else {
            return false;
        };
        if let Some(body) = salt_password(&req.body, &fresh_nonce_hex()) {
            req.body = body;
        }
        let ex = send_probe(self.target, &req, self.vault).await;
        ex.is_ok_and(|ex| (200..=299).contains(&ex.status) && issues_session(&ex, ctrl))
    }

    /// `fix_blocker` for oracles whose positive control is the witness or the control.
    async fn route_blocker(
        &self,
        base: &ProofBaseline,
        setup: Option<&RawExchange>,
        ctrl: &RawExchange,
        probe: &RawExchange,
    ) -> Option<String> {
        let spec = self.spec;
        if let (Some(then), Some(now)) = (&base.setup, setup)
            && !then.matches(now)
        {
            return Some(format!(
                "the setup request no longer works (HTTP {})",
                now.status
            ));
        }
        match (&spec.witness, &base.witness) {
            (Some(req), Some(then)) => {
                match send_probe(self.target, &self.values.fill(req), self.vault).await {
                    Ok(now) if then.matches(&now) => {}
                    Ok(now) => {
                        return Some(format!(
                            "a legitimate request to the same route no longer succeeds (HTTP {} then, HTTP {} now)",
                            then.status, now.status
                        ));
                    }
                    Err(e) => return Some(format!("the witness request failed: {e}")),
                }
            }
            _ if spec.witness.is_none() && spec.control_is_witness(ctrl) => {}
            _ => {
                return Some("no legitimate request that worked was saved with this proof, so a broken feature and a fix look the same".into());
            }
        }
        let ok = (200..=299).contains(&probe.status);
        let refused = (400..=499).contains(&probe.status);
        let like_control = ResponseShape::of(ctrl).matches(probe);
        let same = match &spec.oracle {
            ProofOracle::RepoFile { file_path } => {
                let denied = refused && !matches!(probe.status, 404 | 410);
                if !denied && probe.resp_body != ctrl.resp_body {
                    return Some(format!(
                        "the probe got HTTP {}, which can also mean that '{file_path}' was removed or changed on the server; a clear fix refuses the request, for example with HTTP 400 or 403",
                        probe.status
                    ));
                }
                if let Some((req, other, (head, tail))) = spec.second_file(self.repo_root)
                    && let Ok(ex) = send_probe(self.target, &req, self.vault).await
                    && ex.resp_body.contains(&head)
                    && ex.resp_body.contains(&tail)
                {
                    return Some(format!(
                        "the same request still returns the repository file '{other}'"
                    ));
                }
                true
            }
            // An injected payload that is now plain data is answered like the control or
            // refused. A database error can look like a refusal, so SQL needs a 404 for that.
            ProofOracle::Computed => {
                let text = format!("{} {}", spec.probe.path, spec.probe.body);
                let is_sql = text.to_ascii_lowercase().contains("select");
                like_control || (refused && (!is_sql || probe.status == 404))
            }
            ProofOracle::AuthBypass { .. } if spec.is_password_login() => {
                if spec.login_as_witness().is_some() {
                    if !base.worked_as_witness {
                        return Some("the saved login names an account that may have been renamed or removed, and it did not work for the witness's account when the proof was made; save the proof again with a witness that signs in to the account named in the probe".into());
                    }
                    if self.logs_in_as_witness(ctrl).await {
                        return Some(
                            "the same login still works with the witness's account name".into(),
                        );
                    }
                }
                !ok || like_control
            }
            ProofOracle::AuthBypass { .. } => {
                !ok || (spec.is_forged_token() && probe.resp_body == ctrl.resp_body)
            }
            ProofOracle::RedirectTarget | ProofOracle::Planted | ProofOracle::CrossUserWrite => {
                true
            }
        };
        (!same).then(|| {
            format!(
                "the probe got HTTP {} and an answer unlike the control's, so it may have failed for another reason",
                probe.status
            )
        })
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
        let key_abs = confine_proof_file(repo_root, key_rel, true)?;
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

    let header = ("Authorization".to_owned(), format!("Bearer {token}"));
    vault.replace(&step.cred_ref, vec![header], Vec::new());
    Ok(())
}

/// How likely a secret-named login field is the session token; lower is better, and `None`
/// is a secret with another purpose.
fn token_rank(name: &str) -> Option<u8> {
    let n = name.to_ascii_lowercase().replace(['_', '-'], "");
    let other = [
        "csrf", "xsrf", "refresh", "reset", "password", "passwd", "pwd", "secret",
    ];
    match n.as_str() {
        _ if other.iter().any(|o| n.contains(o)) => None,
        "token" => Some(0),
        "accesstoken" => Some(1),
        _ if n.contains("token") || n.contains("jwt") => Some(2),
        _ => Some(3),
    }
}

/// Stores the cookies and secret-named JSON strings of a login response in `vault` under
/// opaque handle `cred_ref`. Returns what was stored, by name only.
pub fn extract_session_credentials(
    ex: &RawExchange,
    cred_ref: &str,
    vault: &mut CredentialVault,
) -> Vec<String> {
    let (mut stored, mut headers, mut fields) = (Vec::new(), Vec::new(), Vec::new());
    let pairs = ex.set_cookies.iter().filter_map(|c| c.split(';').next());
    let cookies = pairs.collect::<Vec<_>>().join("; ");
    if !cookies.is_empty() {
        headers.push(("Cookie".to_owned(), cookies));
        stored.push("Cookie".to_owned());
    }
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(&ex.resp_body) {
        secret_strings(&v, &mut fields);
    }
    // Field names go to the model, so only plain identifiers are kept.
    let plain = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '-');
    fields.retain(|(name, _)| name.len() <= 40 && name.chars().all(plain));
    let ranked = fields.iter().filter_map(|f| Some((token_rank(&f.0)?, f)));
    if let Some((_, (name, token))) = ranked.min_by_key(|(rank, _)| *rank) {
        headers.push(("Authorization".to_owned(), format!("Bearer {token}")));
        stored.push(format!("Authorization: Bearer from {name}"));
    }
    stored.extend(fields.iter().map(|(name, _)| format!("field {name}")));
    // A new login replaces the old session as a whole; a failed one leaves it alone.
    if !stored.is_empty() {
        vault.replace(cred_ref, headers, fields);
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

fn percent_decode(raw: &str, plus: bool) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let hex = raw.get(i + 1..i + 3).filter(|_| bytes[i] == b'%');
        if let Some(b) = hex.and_then(|h| u8::from_str_radix(h, 16).ok()) {
            out.push(b);
            i += 3;
        } else {
            out.push(if plus && bytes[i] == b'+' {
                b' '
            } else {
                bytes[i]
            });
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Whether `req` itself carries `needle`, also when percent-encoded, form-encoded, or
/// JSON-escaped, so an echo of the request cannot pass for proof.
fn request_carries(req: &ProbeRequest, needle: &str) -> bool {
    let mut raw = format!("{}\n{}", req.path, req.body);
    for (_, v) in &req.headers {
        raw.push('\n');
        raw.push_str(v);
    }
    let plain = needle.replace('\\', "");
    raw.contains(needle)
        || [false, true].iter().any(|plus| {
            percent_decode(&raw, *plus)
                .replace('\\', "")
                .contains(&plain)
        })
}

fn requests_identical(a: &ProbeRequest, b: &ProbeRequest) -> bool {
    a.method.eq_ignore_ascii_case(&b.method)
        && a.path == b.path
        && a.body == b.body
        && a.headers == b.headers
        && a.cred_ref == b.cred_ref
}

/// Pure-Rust execution and judgment of a `ProofSpec`: mints new random values on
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

/// Every saved verification of a finding that matches `kind`, newest first.
fn saved_specs(store: &Store, finding_id: i64, kind: &str) -> Result<Vec<String>, String> {
    store.with_conn(|conn| {
        let mut stmt = conn
            .prepare(&format!(
                "SELECT twin_spec FROM finding_verifications
                 WHERE finding_id = ?1 AND {kind} ORDER BY id DESC"
            ))
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![finding_id], |r| r.get(0))
            .map_err(|e| e.to_string())?;
        rows.collect::<Result<_, _>>()
            .map_err(|e| format!("cannot load saved proofs of finding #{finding_id}: {e}"))
    })
}

/// Loads every distinct offline twin that reproduced for a finding, newest first. Two are the
/// same when recipe, probe, and target function match. A replay may find the function under a
/// new name, so each carries its first key along as `replay_key`.
pub(crate) fn load_saved_twin_proofs(
    store: &Store,
    finding_id: i64,
) -> Result<Vec<serde_json::Value>, String> {
    let kind = "mode = 'digital_twin' AND verdict = 'reproduced' AND twin_spec LIKE '%\"recipe\"%'";
    let mut proofs = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for raw in saved_specs(store, finding_id, kind)? {
        let mut spec: serde_json::Value =
            serde_json::from_str(&raw).map_err(|e| format!("invalid twin_spec JSON: {e}"))?;
        if spec["replay_key"].is_null() {
            let probe = [
                "recipe",
                "harness_c",
                "harness_mjs",
                "test_sol_source",
                "build_preset",
                "binary_path",
                "args_before_input",
                "input_encoding",
                "probe_input",
                "probe_expr",
            ]
            .map(|field| &spec[field]);
            let functions = spec["code"]["functions"].as_object();
            let functions: Vec<&String> = functions.into_iter().flat_map(|f| f.keys()).collect();
            let key = hex_sha256(serde_json::json!([probe, functions]).to_string().as_bytes());
            spec["replay_key"] = key.into();
        }
        if seen.insert(spec["replay_key"].to_string()) {
            proofs.push(spec);
        }
    }
    Ok(proofs)
}

/// The worst outcome of several replays: still reproduced, then an error, then inconclusive.
/// `verdict` returns `(reproduced, verified_fixed)`.
pub(crate) fn worst_replay<T>(
    results: Vec<Result<T, String>>,
    verdict: impl Fn(&T) -> (bool, bool),
) -> Option<Result<T, String>> {
    results
        .into_iter()
        .min_by_key(|r| match r.as_ref().map(&verdict) {
            Ok((true, _)) => 0,
            Err(_) => 1,
            Ok((_, false)) => 2,
            Ok(_) => 3,
        })
}

/// The form in which a line of a `repo_file` is compared and hashed.
fn marker_line(line: &str) -> String {
    line.trim().chars().take(64).collect()
}

/// Whether a line of `body`, or of a string in a JSON body, has this hash.
fn has_line_hash(body: &str, hash: &str) -> bool {
    fn strings(v: &serde_json::Value, out: &mut String) {
        match v {
            serde_json::Value::String(s) => {
                out.push('\n');
                out.push_str(s);
            }
            serde_json::Value::Array(items) => items.iter().for_each(|i| strings(i, out)),
            serde_json::Value::Object(map) => map.values().for_each(|i| strings(i, out)),
            _ => {}
        }
    }
    let mut text = body.to_owned();
    if let Ok(v) = serde_json::from_str(body) {
        strings(&v, &mut text);
    }
    text.lines()
        .any(|l| hex_sha256(marker_line(l).as_bytes()) == hash)
}

fn normalize_rel_path(rel: &str) -> Result<String, String> {
    let trimmed = rel.trim().replace('\\', "/");
    let mut parts = Vec::new();
    for comp in Path::new(&trimmed).components() {
        match comp {
            Component::Normal(s) => {
                let Some(s) = s.to_str() else {
                    return Err(format!("non-UTF-8 path: {rel}"));
                };
                parts.push(s);
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(format!("path escapes repository root: {rel}"));
            }
        }
    }
    if parts.is_empty() {
        return Err("empty repository path".to_owned());
    }
    Ok(parts.join("/"))
}

fn has_hidden_dir_or_git(norm: &str) -> bool {
    let mut parts = norm.split('/').peekable();
    while let Some(part) = parts.next() {
        if part == ".git" {
            return true;
        }
        let is_dir_component = parts.peek().is_some();
        if is_dir_component && part.starts_with('.') && part != ".github" {
            return true;
        }
    }
    false
}

fn is_proof_secret_file(rel: &str, allow_key_ext: bool) -> bool {
    let rel = rel.to_ascii_lowercase();
    let mut name = rel.rsplit('/').next().unwrap_or(&rel);
    for suffix in ["~", ".bak", ".backup", ".old", ".orig", ".save", ".swp"] {
        name = name.strip_suffix(suffix).unwrap_or(name);
    }
    let (stem, ext) = name.rsplit_once('.').unwrap_or((name, ""));
    let is = |word: &str, set: &str| set.split_whitespace().any(|s| s == word);
    let is_data = is(ext, "json yml yaml toml ini") || !name.contains('.');
    if is(ext, "example sample template dist defaults") {
        return false;
    }
    if is_env_file(name) {
        return true;
    }
    let key_exts = if allow_key_ext {
        "p12 pfx jks keystore kdbx ppk ovpn tfstate tfvars"
    } else {
        "pem key p12 pfx jks keystore kdbx ppk ovpn tfstate tfvars"
    };
    is(ext, key_exts)
        || (is_data && is(stem, "secret secrets credential credentials"))
        || (ext == "json"
            && [
                "service-account",
                "service_account",
                "serviceaccount",
                "adminsdk",
            ]
            .iter()
            .any(|part| name.contains(part)))
        || rel.ends_with("config/local.json")
        || is(
            name,
            ".secret .secrets .npmrc .yarnrc.yml .pypirc .netrc .pgpass .my.cnf .htpasswd \
             .git-credentials .dockercfg .dockerconfigjson .s3cfg .boto .mcp.json .vault_pass \
             .vault-pass .vault-token .bash_history .zsh_history .python_history .psql_history \
             .mysql_history id_rsa id_dsa id_ecdsa id_ed25519 kubeconfig auth.json \
             local_settings.py local.settings.json",
        )
}

fn is_visible_in_repo_walk(canonical_root: &Path, abs: &Path) -> bool {
    let (top, git_dir) =
        find_git_dir(canonical_root).unwrap_or_else(|| (canonical_root.to_owned(), PathBuf::new()));
    let common = fs::read_to_string(git_dir.join("commondir"))
        .map_or_else(|_| git_dir.clone(), |rel| git_dir.join(rel.trim()));
    let mut exclude = GitignoreBuilder::new(&top);
    if common.is_absolute() {
        exclude.add(common.join("info/exclude"));
    }
    let exclude = exclude.build();
    let (global, _) = GitignoreBuilder::new(&top).build_global();
    let target = abs.to_owned();
    let walker = WalkBuilder::new(canonical_root)
        .hidden(false)
        .git_ignore(true)
        .git_global(true)
        .git_exclude(true)
        .ignore(false)
        .require_git(false)
        .filter_entry(move |e| {
            if e.depth() == 0 {
                return true;
            }
            let p = e.path();
            let is_dir = e.file_type().map(|t| t.is_dir()).unwrap_or(false);
            let own = exclude.as_ref().map(|rules| rules.matched(p, is_dir));
            let is_excluded = match own {
                Ok(rule) if !rule.is_none() => rule.is_ignore(),
                _ => global.matched(p, is_dir).is_ignore(),
            };
            if is_excluded || e.file_name() == ".git" {
                return false;
            }
            let fname = e.file_name().to_string_lossy();
            if is_dir && fname.starts_with('.') && fname != ".github" {
                return false;
            }
            if is_dir {
                target.starts_with(p)
            } else {
                p == target
            }
        })
        .build();
    walker
        .flatten()
        .any(|entry| entry.file_type().map(|t| t.is_file()).unwrap_or(false) && entry.path() == abs)
}

/// Resolves `rel` strictly to a regular, non-symlink, non-secret, non-ignored file inside
/// `repo_root` so proofs never read local `.env`, `.git/config`, or excluded files.
fn confine_proof_file(repo_root: &Path, rel: &str, allow_key_ext: bool) -> Result<PathBuf, String> {
    let norm = normalize_rel_path(rel)?;
    if has_hidden_dir_or_git(&norm) {
        return Err(format!("refused hidden or git path: {rel}"));
    }
    if is_proof_secret_file(&norm, allow_key_ext) {
        return Err(format!("refused local secret file: {rel}"));
    }
    let canonical_root = repo_root
        .canonicalize()
        .map_err(|e| format!("cannot resolve repo root {}: {e}", repo_root.display()))?;
    let abs = confine_indexed(&canonical_root, &norm)?;
    let is_regular = fs::symlink_metadata(&abs).is_ok_and(|m| m.file_type().is_file());
    if !is_regular {
        return Err(format!("not a regular file: {rel}"));
    }
    if !is_visible_in_repo_walk(&canonical_root, &abs) {
        return Err(format!(
            "refused excluded or unindexed repository path: {rel}"
        ));
    }
    Ok(abs)
}

/// First and last lines of a repository file, which must differ to say anything.
fn repo_file_markers(repo_root: &Path, file_path: &str) -> Result<(String, String), String> {
    let abs = confine_proof_file(repo_root, file_path, false)
        .map_err(|e| format!("repo_file confinement error: {e}"))?;
    let text = fs::read_to_string(&abs)
        .map_err(|e| format!("cannot read repo_file '{file_path}': {e}"))?;
    let mut lines = text.lines().map(marker_line).filter(|l| l.len() >= 4);
    match (lines.next(), lines.next_back()) {
        (Some(head), Some(tail)) if head != tail => Ok((head, tail)),
        _ => Err(format!(
            "repo_file '{file_path}' needs two different lines of at least 4 characters to be recognizable"
        )),
    }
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

    // Lines that prove a file read: those of the checkout now, and hashes of those saved
    // with the proof.
    let mut repo_markers: Option<(String, String)> = None;
    let saved_lines = baseline.and_then(|b| b.repo_line_hashes.clone());
    match &spec.oracle {
        ProofOracle::RepoFile { file_path } => match repo_file_markers(repo_root, file_path) {
            Ok(m) => repo_markers = Some(m),
            Err(e) if saved_lines.is_none() => return fail_result(total, &e),
            Err(_) => {}
        },
        ProofOracle::AuthBypass { expected_field } => {
            if expected_field.trim().len() < 4 {
                return fail_result(
                    total,
                    "auth_bypass expected_field must be at least 4 characters",
                );
            }
            if !spec.same_route(&spec.control) {
                return fail_result(
                    total,
                    "auth_bypass control must use the probe's method and route; only the query, body, credential, or a numbered path segment may differ",
                );
            }
        }
        _ => {}
    }
    let salted_login = spec.is_password_login();
    let forged_token = spec.is_forged_token();

    let mut passed = 0usize;
    let mut fixed_trials = 0usize;
    let mut audit_log = Vec::new();
    let mut last_probe = None;
    let mut last_control = None;
    let mut fail_reason = String::new();
    let mut observed = None;

    for trial in 1..=total {
        let run = Trial {
            target,
            spec,
            vault,
            repo_root,
            values: Minted::new(),
        };
        let v = &run.values;
        let setup_req = spec.setup.as_ref().map(|s| v.fill(s));
        let ctrl_req = v.fill(&spec.control);
        let mut probe_req = v.fill(&spec.probe);
        if salted_login && let Some(body) = salt_password(&probe_req.body, &fresh_nonce_hex()) {
            probe_req.body = body;
        }
        let planted = setup_req
            .as_ref()
            .map_or(v.nonce.as_str(), |s| v.planted(s));
        let echoes_field = matches!(&spec.oracle, ProofOracle::AuthBypass { expected_field }
            if request_carries(&probe_req, expected_field.trim()));

        // Refuse any spec whose probe already carries what its response must show.
        let refusal = match &spec.oracle {
            ProofOracle::Computed if request_carries(&probe_req, &v.product) => {
                "computed oracle product appeared literally in request"
            }
            ProofOracle::Planted | ProofOracle::CrossUserWrite
                if !setup_req
                    .as_ref()
                    .is_some_and(|s| request_carries(s, planted)) =>
            {
                "this kind of proof needs a setup request that writes a random placeholder value"
            }
            ProofOracle::Planted | ProofOracle::CrossUserWrite
                if request_carries(&probe_req, planted) =>
            {
                "the probe must not contain the value that setup writes, because an echo of the request would pass; write it in setup and read it back in probe"
            }
            ProofOracle::CrossUserWrite
                if setup_req
                    .as_ref()
                    .is_some_and(|s| run.same_identity(s, &probe_req)) =>
            {
                "cross_user_write needs a setup and probe that act as two different users"
            }
            ProofOracle::RepoFile { .. }
                if repo_markers.iter().any(|(head, tail)| {
                    [Some(&probe_req), setup_req.as_ref()]
                        .into_iter()
                        .flatten()
                        .any(|r| request_carries(r, head) && request_carries(r, tail))
                }) =>
            {
                "a request already contains the file content it should read"
            }
            ProofOracle::AuthBypass { .. } if echoes_field && !salted_login => {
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
                let p_hit = probe_ex.resp_body.contains(&v.product);
                let c_hit = ctrl_ex.resp_body.contains(&v.product);
                (
                    p_hit,
                    c_hit,
                    format!(
                        "computed {}*{}={}: probe_hit={p_hit} (status {}), ctrl_hit={c_hit} (status {})",
                        v.a, v.b, v.product, probe_ex.status, ctrl_ex.status
                    ),
                )
            }
            ProofOracle::Planted | ProofOracle::CrossUserWrite => {
                // Markup counts only where all of it comes back as markup, not escaped.
                let markup = spec.setup.as_ref().and_then(markup_of);
                let shown = markup.map_or(planted.to_owned(), |(core, _)| {
                    core.replace("{{NONCE}}", planted)
                        .replace("{{NUMBER}}", planted)
                });
                let p_hit = probe_ex.resp_body.contains(&shown)
                    || unescape_script(&probe_ex.resp_body).contains(&unescape_script(&shown));
                let changed = if !p_hit && probe_ex.resp_body.contains(planted) {
                    "; the text came back with its markup escaped or changed"
                } else {
                    ""
                };
                let c_hit = ctrl_ex.resp_body.contains(planted);
                (
                    p_hit,
                    c_hit,
                    format!(
                        "planted value={shown}: probe_hit={p_hit} (status {}), ctrl_hit={c_hit} (status {}){changed}",
                        probe_ex.status, ctrl_ex.status
                    ),
                )
            }
            ProofOracle::RepoFile { .. } => {
                let hit = |ex: &RawExchange| {
                    let has = |line: &String| ex.resp_body.contains(line);
                    let same = |hash: &String| has_line_hash(&ex.resp_body, hash);
                    repo_markers.as_ref().is_some_and(|(h, t)| has(h) && has(t))
                        || saved_lines
                            .as_ref()
                            .is_some_and(|(h, t)| same(h) && same(t))
                };
                let (p_hit, c_hit) = (hit(&probe_ex), hit(&ctrl_ex));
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
                let hit = |ex: &RawExchange| {
                    (300..=399).contains(&ex.status)
                        && redirect_host(&ex.location).as_deref() == Some(&v.redirect_host)
                };
                let (p_hit, c_hit) = (hit(&probe_ex), hit(&ctrl_ex));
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
                let p_hit = (200..=299).contains(&probe_ex.status)
                    && probe_ex.resp_body.contains(needle)
                    && (!echoes_field || issues_session(&probe_ex, &ctrl_ex))
                    && !(forged_token && run.accepts_malformed_token(&probe_req, needle).await);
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
        if p_hit && (ctrl_ex.status >= 500 || ctrl_ex.status < 200) {
            fail_reason = format!(
                "the control got HTTP {}, so it compares nothing",
                ctrl_ex.status
            );
        } else if p_hit && !c_hit {
            passed += 1;
        } else if p_hit || c_hit {
            // A value that moved to the control is still exposed.
            fail_reason = detail;
        } else if let Some(base) = baseline {
            let why = run.fix_blocker(base, setup_ex.as_ref(), &ctrl_ex, &probe_req, &probe_ex);
            match why.await {
                None => fixed_trials += 1,
                Some(why) => fail_reason = format!("not proof of a fix: {why}"),
            }
        } else {
            fail_reason = detail;
        }
        let mut base = ProofBaseline::of(setup_ex.as_ref(), &ctrl_ex);
        base.probe = Some(ResponseShape::of(&probe_ex));
        observed = Some(base);
        last_probe = Some(probe_ex);
        last_control = Some(ctrl_ex);
    }

    let reproduced = passed == total;
    if reproduced && let Some(base) = observed.as_mut() {
        base.repo_line_hashes =
            repo_markers.map(|(h, t)| (hex_sha256(h.as_bytes()), hex_sha256(t.as_bytes())));
        base.witness = record_witness(target, spec, vault, last_control.as_ref()).await;
        if salted_login
            && base.witness.is_some()
            && let Some(ctrl) = &last_control
        {
            let values = Minted::new();
            let run = Trial {
                target,
                spec,
                vault,
                repo_root,
                values,
            };
            base.worked_as_witness = run.logs_in_as_witness(ctrl).await;
        }
    }
    let verified_fixed = fixed_trials == total;
    let reason = if reproduced {
        format!("The proof worked {passed} out of {total} times")
    } else if verified_fixed {
        format!(
            "verified_fixed: the saved proof no longer works (0 out of {total} times), while legitimate requests to the same feature still do; this checked only the saved requests, so the bug may still exist in another form"
        )
    } else if fail_reason.is_empty() {
        format!("inconclusive ({passed}/{total} replays passed)")
    } else {
        format!("inconclusive ({passed}/{total}): {fail_reason}")
    };

    // The app may repeat a credential under a harmless name, and both are stored.
    for ex in [&mut last_probe, &mut last_control].into_iter().flatten() {
        let masked = vault.mask(&ex.resp_body);
        if masked != ex.resp_body {
            ex.resp_body_bytes = masked.clone().into_bytes();
            ex.resp_body = masked;
        }
        ex.resp_head_redacted = vault.mask(&ex.resp_head_redacted);
    }
    let audit_log = audit_log.iter().map(|l| vault.mask(l)).collect();
    let reason = vault.mask(&reason);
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
    if reproduced {
        let shown = spec.shows_bug(&result);
        let claim = spec.claim(shown);
        result.reason = if shown {
            format!(
                "{}. It showed that {claim}, using {} {}. Only a person can say whether the app intends that",
                result.reason,
                spec.probe.method.trim().to_ascii_uppercase(),
                redact_secrets(spec.probe.path.split('?').next().unwrap_or(""))
            )
        } else {
            format!(
                "The probe and its control differed {passed} out of {total} times: {claim}. Static text cannot show the access was unauthorized"
            )
        };
    }
    result
}

/// Sends the witness once and keeps its behavior if it is a real success on the probe's
/// route that a failed control does not already look like.
async fn record_witness(
    target: &ScopedTarget,
    spec: &ProofSpec,
    vault: &CredentialVault,
    ctrl: Option<&RawExchange>,
) -> Option<ResponseShape> {
    let req = spec.witness.as_ref().filter(|w| spec.same_route(w))?;
    if spec
        .redirect_bait()
        .is_some_and(|b| !request_carries(req, &percent_decode(&b, false)))
    {
        return None;
    }
    let ex = send_probe(target, &Minted::new().fill(req), vault)
        .await
        .ok()?;
    let shape = ResponseShape::of(&ex);
    let like_failed_login = spec.is_password_login() && ctrl.is_some_and(|c| shape.matches(c));
    (spec.succeeded(&ex) && !like_failed_login).then_some(shape)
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
/// It never changes the triage status, which belongs to the operator.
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
        "claim": result.reproduced.then(|| spec.claim(shows_bug)),
    })
    .to_string();

    let notes = if result.verified_fixed && !result.reason.contains("verified_fixed") {
        format!("verified_fixed: {}", result.reason)
    } else if shows_bug {
        let place: String = store.with_conn(|conn| {
            conn.query_row(
                "SELECT COALESCE(e.file_path || ':' || e.line_start, 'the reported line')
                 FROM findings f
                 LEFT JOIN finding_evidence_bindings b ON b.finding_id = f.id AND b.position = 0
                 LEFT JOIN evidence_snapshots e ON e.id = b.snapshot_id
                 WHERE f.id = ?1",
                params![finding_id],
                |r| r.get(0),
            )
            .map_err(|e| format!("cannot load finding #{finding_id}: {e}"))
        })?;
        format!(
            "{}. Sekiwake did not check that this request runs {place}",
            result.reason
        )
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
            notes: &notes,
            twin_spec_json: &twin_spec_json,
            promote_executed: shows_bug,
        },
    )?;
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

/// Loads every distinct `ProofSpec` that reproduced for a finding, newest first, with
/// the behavior recorded at that time. Empty means no HTTP proof was ever made.
fn load_saved_proofs(
    store: &Store,
    finding_id: i64,
) -> Result<Vec<(ProofSpec, Option<ProofBaseline>)>, String> {
    let kind = "mode = 'live_url' AND twin_spec LIKE '%\"spec\"%' AND twin_spec LIKE '%\"reproduced\":true%'";
    let rows = saved_specs(store, finding_id, kind)?;
    let mut proofs: Vec<(ProofSpec, Option<ProofBaseline>)> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for raw in rows {
        let mut val: serde_json::Value =
            serde_json::from_str(&raw).map_err(|e| format!("invalid twin_spec JSON: {e}"))?;
        let spec: ProofSpec = serde_json::from_value(val["spec"].take())
            .map_err(|e| format!("cannot decode saved ProofSpec: {e}"))?;
        let baseline = serde_json::from_value(val["baseline"].take())
            .map_err(|e| format!("cannot decode saved proof baseline: {e}"))?;
        if seen.insert(spec.replay_key()) {
            proofs.push((spec, baseline));
        }
    }
    Ok(proofs)
}

/// The newest saved proof of a finding. `None` means no HTTP proof was ever made.
pub fn load_saved_proof(
    store: &Store,
    finding_id: i64,
) -> Result<Option<(ProofSpec, Option<ProofBaseline>)>, String> {
    Ok(load_saved_proofs(store, finding_id)?.into_iter().next())
}

/// Replays every saved HTTP proof of a finding for the fix check. A proof that cannot
/// be replayed here is an error, so it counts as not fixed. Twin proofs are replayed by
/// the caller when `run_twins` is set.
pub async fn assert_fixed_proofs(
    store: &Store,
    finding: &FindingRecord,
    target: Option<&ScopedTarget>,
    repo_root: &Path,
    run_twins: bool,
) -> Result<Vec<Result<ProofRunResult, String>>, String> {
    let mut results = match target {
        Some(t) => match replay_saved_proofs(store, finding.id, t, repo_root).await {
            Ok(results) => results,
            Err(e) => vec![Err(e)],
        },
        None => match load_saved_proofs(store, finding.id) {
            Ok(proofs) => {
                let why = "this HTTP proof needs --url, for example --url http://127.0.0.1:3000";
                proofs.iter().map(|_| Err(why.to_owned())).collect()
            }
            Err(e) => vec![Err(e)],
        },
    };
    let twins = load_saved_twin_proofs(store, finding.id)?.len();
    if !run_twins {
        let why = "this offline twin proof needs --twin";
        results.extend((0..twins).map(|_| Err(why.to_owned())));
    }
    if results.is_empty() && twins == 0 && finding.proof_level == "executed" {
        let why = "this executed proof was saved without a recipe";
        results.push(Err(why.to_owned()));
    }
    Ok(results)
}

/// Replays every distinct saved proof of a finding. An entry that could not be
/// replayed is an error, so no caller loses count of it.
async fn replay_saved_proofs(
    store: &Store,
    finding_id: i64,
    target: &ScopedTarget,
    repo_root: &Path,
) -> Result<Vec<Result<ProofRunResult, String>>, String> {
    let mut results = Vec::new();
    for (spec, baseline) in load_saved_proofs(store, finding_id)? {
        results.push(replay_proof(store, finding_id, target, repo_root, &spec, baseline).await);
    }
    Ok(results)
}

/// Replays all saved proofs of a finding against `target` with ZERO LLM calls ($0) and
/// returns the worst outcome.
pub async fn replay_saved_proof(
    store: &Store,
    finding_id: i64,
    target: &ScopedTarget,
    repo_root: &Path,
) -> Result<ProofRunResult, String> {
    let results = replay_saved_proofs(store, finding_id, target, repo_root).await?;
    worst_replay(results, |r| (r.reproduced, r.verified_fixed))
        .ok_or_else(|| format!("no saved HTTP proof found for finding #{finding_id}"))?
}

/// A login, key, or token that no longer works is an error, never a verdict.
async fn replay_proof(
    store: &Store,
    finding_id: i64,
    target: &ScopedTarget,
    repo_root: &Path,
    spec: &ProofSpec,
    baseline: Option<ProofBaseline>,
) -> Result<ProofRunResult, String> {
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
        spec,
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
    commit_http_proof(store, finding_id, spec, &res)?;
    Ok(res)
}
