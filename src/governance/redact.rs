use serde_json::Value;

const MARK: &str = "[REDACTED]";

/// Text that marks a value as a probe payload or an expression. Those are evidence.
const PAYLOADS: &[&str] = &[
    "' or ",
    "\" or ",
    "' and ",
    "'--",
    "' --",
    "'+or+",
    "%27",
    "union select",
    "1=1",
    "sleep(",
    "<script",
    "{{",
    "${",
    "$(",
    "../",
];

/// Key prefixes that providers publish so that leaked keys can be found.
const KEY_PREFIXES: &[&str] = &[
    "sk-",
    "sk_live_",
    "sk_test_",
    "rk_live_",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "github_pat_",
    "glpat-",
    "xoxb-",
    "xoxp-",
    "npm_",
    "AIza",
];

/// Words before `key` that make it an identifier or a lookup key, which is no secret.
const PLAIN_KEYS: &str = "primary foreign unique composite candidate surrogate natural parent \
    child partition sort range hash row column index cache lookup query group object map dict \
    item node entity record field property prop attribute attr config setting header param event \
    feature flag translation i18n locale message error label public publishable idempotency dedup \
    dedupe norm canonical routing shard bucket registry socket websocket next last first prev start end \
    evaluated arrow enter escape tab shift ctrl alt meta hot short press";

/// Words before `keys` that make a list of them secret. Other lists hold names.
const SECRET_KEY_LISTS: &str = "app encryption signing master service client session";

/// Hosts whose incoming webhook URLs carry the secret in the path, and the path
/// segment that comes before it.
const WEBHOOK_HOSTS: &[(&str, &str)] = &[
    ("hooks.slack.com", "/services"),
    ("hooks.slack.com", "/workflows"),
    ("hooks.slack.com", "/triggers"),
    ("discord.com", "/webhooks"),
    ("discordapp.com", "/webhooks"),
    ("webhook.office.com", "/webhookb2"),
    ("webhook.office.com", "/webhook"),
    ("outlook.office.com", "/webhook"),
    ("outlook.office365.com", "/webhook"),
    ("logic.azure.com", "/workflows"),
    ("api.powerplatform.com", "/workflows"),
];

/// True when a header, JSON key, form field, or environment name conventionally
/// holds a credential. `tokenType` or `password_policy` only describe one.
pub fn is_secret_name(name: &str) -> bool {
    let mut words = vec![String::new()];
    let mut after_lower = false;
    for c in name.chars() {
        if !c.is_ascii_alphanumeric() || (after_lower && c.is_ascii_uppercase()) {
            words.push(String::new());
        }
        if c.is_ascii_alphanumeric() {
            words.last_mut().unwrap().push(c.to_ascii_lowercase());
        }
        after_lower = c.is_ascii_lowercase();
    }
    words.retain(|w| !w.is_empty());
    let is =
        |word: Option<&String>, set: &str| word.is_some_and(|w| set.split(' ').any(|s| s == w));
    let describes = "type policy count field question name length expiry expires ttl url uri \
                     endpoint limit required strength error label placeholder scope format status";
    let is_usage_count = is(words.last(), "tokens")
        && is(
            words.first(),
            "max min num total prompt completion input output cached",
        );
    if is(words.last(), describes) || is_usage_count {
        return false;
    }
    while words
        .last()
        .is_some_and(|w| w.bytes().all(|c| c.is_ascii_digit()))
    {
        words.pop();
    }
    if let [.., kind, last] = words.as_slice() {
        let named_key = last == "key" && !is(Some(kind), PLAIN_KEYS);
        if named_key || (last == "keys" && is(Some(kind), SECRET_KEY_LISTS)) {
            return true;
        }
    }
    let n = words.concat();
    [
        "password",
        "passwd",
        "passphrase",
        "pwd",
        "secret",
        "token",
        "cookie",
        "apikey",
        "accesskey",
        "privatekey",
        "authkey",
        "sessionkey",
        "authorization",
        "sessionid",
        "sessid",
        "jwt",
        "pgpass",
        "appkey",
        "encryptionkey",
        "signingkey",
        "masterkey",
    ]
    .iter()
    .any(|s| n.contains(s))
        || is(words.last(), "pass")
        || matches!(
            n.strip_prefix('x').unwrap_or(&n),
            "sid" | "session" | "otp" | "auth" | "creds" | "credential" | "credentials"
        )
}

/// Masks credential values in text before it is stored or exported: values under
/// a secret name (JSON, header lines, form fields, assignments), URL passwords and
/// one-time codes, webhook URLs, bearer tokens, JWTs, PEM private keys, published key
/// shapes, and every value in text that reads like an env file. Names, structure, and
/// probe payloads stay, so evidence remains readable.
pub fn redact_secrets(text: &str) -> String {
    let masked = reads_like_env_file(text).then(|| mask_env_values(text, false));
    let text = masked.as_deref().unwrap_or(text);
    let b = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let (mut copied, mut i) = (0usize, 0usize);
    while i < b.len() {
        let start = i;
        i += 1;
        let span = if is_name_byte(b[start]) {
            while i < b.len() && is_name_byte(b[i]) {
                i += 1;
            }
            word_span(text, start, i)
        } else if b[start..].starts_with(b"://") {
            webhook_span(text, start + 3).or_else(|| url_password_span(b, start + 3))
        } else if b[start..].starts_with(b":\\/\\/") {
            webhook_span(text, start + 5).or_else(|| url_password_span(b, start + 5))
        } else {
            None
        };
        if let Some((from, to)) = span {
            out.push_str(&text[copied..from]);
            out.push_str(MARK);
            (copied, i) = (to, to);
        }
    }
    out.push_str(&text[copied..]);
    out
}

/// True for files that hold one `NAME=value` per line, such as `.env` or `prod.env`.
pub fn is_env_file(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path).to_ascii_lowercase();
    let rest = name.strip_prefix(".env").or(name.strip_prefix(".dev.vars"));
    name.ends_with(".env")
        || rest.is_some_and(|r| r == "rc" || !r.starts_with(|c: char| c.is_ascii_alphanumeric()))
}

/// Lines of the file at `path` as they may be stored or reported. Any value in an env
/// file may be a secret, whatever its name, so all of them are masked.
pub fn redact_file_lines(path: &str, lines: &str) -> String {
    if is_env_file(path) {
        mask_env_values(lines, true)
    } else {
        lines.to_owned()
    }
}

/// Name and position of the `=` in `NAME=value`, also when exported or commented out.
fn env_assignment(line: &str) -> Option<(&str, usize)> {
    let start = line.trim_start_matches(['#', ' ', '\t']);
    let start = start.strip_prefix("export ").unwrap_or(start);
    let (name, _) = start.split_once('=')?;
    let at = line.len() - start.len() + name.len();
    let name = name.trim();
    let is_name = !name.is_empty()
        && !name.starts_with(|c: char| c.is_ascii_digit())
        && name.bytes().all(|c| is_name_byte(c) || c == b'.');
    is_name.then_some((name, at))
}

/// Three or more `UPPER_CASE=value` lines that make up most of the text.
fn reads_like_env_file(text: &str) -> bool {
    let (mut assigned, mut other) = (0, 0);
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        match env_assignment(line) {
            Some((name, _)) if !name.bytes().any(|c| c.is_ascii_lowercase()) => assigned += 1,
            _ if line.trim_start().starts_with('#') => {}
            _ => other += 1,
        }
    }
    assigned >= 3 && assigned > other
}

/// Masks the value of every assignment. `whole_file` also masks lines that are neither
/// an assignment nor a comment, because they continue a value.
fn mask_env_values(text: &str, whole_file: bool) -> String {
    let mut out = String::with_capacity(text.len());
    for line in text.split_inclusive('\n') {
        let body = line.trim_end_matches(['\r', '\n']);
        let is_plain = body.trim().is_empty() || body.trim_start().starts_with('#');
        let keep = match env_assignment(body) {
            Some((_, at)) if !body[at + 1..].trim().is_empty() => at + 1,
            None if whole_file && !is_plain => 0,
            _ => body.len(),
        };
        out.push_str(&body[..keep]);
        if keep < body.len() {
            out.push_str(MARK);
        }
        out.push_str(&line[body.len()..]);
    }
    out
}

/// `redact_secrets` for a stored body. Bytes with nothing to mask are unchanged.
pub fn redact_body(bytes: &[u8]) -> Vec<u8> {
    let text = String::from_utf8_lossy(bytes);
    let masked = redact_secrets(&text);
    if masked == text {
        bytes.to_vec()
    } else {
        masked.into_bytes()
    }
}

/// Structured variant for tool arguments: the result keeps the same JSON shape.
pub fn redact_json(value: &Value) -> Value {
    // `name` is the key the value sits under, when that key is a secret name.
    fn walk(v: &Value, name: Option<&str>) -> Value {
        match (v, name) {
            (Value::String(s), Some(n)) if !is_evidence(n, s) => Value::from(MARK),
            (Value::Number(_), Some(_)) => Value::from(MARK),
            (Value::String(s), _) => Value::from(redact_secrets(s)),
            (Value::Array(a), _) => a.iter().map(|x| walk(x, name)).collect(),
            (Value::Object(o), _) => o
                .iter()
                .map(|(k, x)| (k.clone(), walk(x, is_secret_name(k).then_some(k))))
                .collect(),
            (other, _) => other.clone(),
        }
    }
    walk(value, None)
}

fn is_name_byte(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-')
}

/// True when a value under a secret name is not a secret: a probe payload, a
/// fetch or CORS mode, or the working directory that a shell calls `pwd`.
fn is_evidence(name: &str, value: &str) -> bool {
    let v = value.trim().to_ascii_lowercase();
    PAYLOADS.iter().any(|p| v.contains(p))
        || matches!(
            v.as_str(),
            "true" | "false" | "null" | "none" | "undefined" | "include" | "omit" | "same-origin"
        )
        || (name.eq_ignore_ascii_case("pwd") && v.starts_with(['/', '~']))
}

/// Byte range to mask for the word at `start..end`, if any.
fn word_span(text: &str, start: usize, end: usize) -> Option<(usize, usize)> {
    let b = text.as_bytes();
    let word = &text[start..end];
    if let Some(from) = word.find("eyJ").map(|n| start + n) {
        let is_jwt = |c: &&u8| is_name_byte(**c) || **c == b'.';
        let len = b[from..].iter().take_while(is_jwt).count();
        if len > 20 && text[from..from + len].matches('.').count() >= 2 {
            return Some((from, from + len));
        }
    }
    let has_digit = word.bytes().any(|c| c.is_ascii_digit());
    let is_key = word.len() >= 20 && KEY_PREFIXES.iter().any(|p| word.starts_with(p));
    let is_aws_id = word.len() == 20 && (word.starts_with("AKIA") || word.starts_with("ASIA"));
    if has_digit && (is_key || is_aws_id) {
        return Some((start, end));
    }
    if word.eq_ignore_ascii_case("bearer") && b.get(end) == Some(&b' ') {
        let to = unquoted_end(b, end + 1);
        return (to > end + 8).then_some((end + 1, to));
    }
    if word.ends_with("-BEGIN") {
        let to = text[end..].find("-----END").map_or(b.len(), |n| end + n);
        let kind = end + text[end..to].find("PRIVATE KEY")?;
        let from = kind + text[kind..to].find("-----")? + 5;
        return Some((from, to));
    }
    let span = if is_secret_name(word) {
        form_field_span(text, start, end)
            .or_else(|| value_span(b, end))
            .or_else(|| header_span(text, start, end))
            .or_else(|| spaced_value_span(text, start, end))
    } else {
        // Sign-in codes and link signatures are secrets only as URL parameters.
        let in_url = start > 0 && matches!(b[start - 1], b'?' | b'&' | b'#');
        let name = word.to_ascii_lowercase();
        let one_time = matches!(name.as_str(), "code" | "ticket" | "sig" | "signature")
            || name.ends_with("-signature");
        let to = unquoted_end(b, end + 1);
        (in_url && one_time && b.get(end) == Some(&b'=') && to > end + 6).then_some((end + 1, to))
    };
    span.filter(|&(from, to)| !is_evidence(word, &text[from..to]))
}

/// Secret path of an incoming webhook URL whose host starts at `from`. JSON may write
/// its slashes as `\/`.
fn webhook_span(text: &str, from: usize) -> Option<(usize, usize)> {
    let b = text.as_bytes();
    let ends = |i: &usize| {
        b[*i].is_ascii_whitespace()
            || b"\"'<>`".contains(&b[*i])
            || (b[*i] == b'\\' && b.get(i + 1) != Some(&b'/'))
    };
    let to = (from..b.len()).find(ends).unwrap_or(b.len());
    let url = &text[from..to];
    let (host, path) = url.split_at(url.find(['/', '\\', ':', '?'])?);
    let host = host.to_ascii_lowercase();
    WEBHOOK_HOSTS.iter().find_map(|(name, segment)| {
        let is_host = host
            .strip_suffix(name)
            .is_some_and(|sub| sub.is_empty() || sub.ends_with('.'));
        let after = is_host.then(|| path.split_once(segment))??.1;
        let secret = after.trim_start_matches('\\').strip_prefix('/')?;
        (!secret.is_empty()).then_some((to - secret.len(), to))
    })
}

/// Password part of `scheme://user:password@host`, with the authority at `from`.
fn url_password_span(b: &[u8], from: usize) -> Option<(usize, usize)> {
    let ends = |c: &u8| c.is_ascii_whitespace() || b"/?#\"'<>\\`".contains(c);
    let authority = &b[from..];
    let authority = &authority[..authority.iter().position(ends).unwrap_or(authority.len())];
    let at = authority.iter().rposition(|c| *c == b'@')?;
    let colon = authority[..at].iter().position(|c| *c == b':')?;
    let password = &authority[colon + 1..at];
    // `http://a.example:80@b` is a host confusion payload with a port.
    let digits = std::str::from_utf8(password).unwrap_or_default();
    let is_port = password.iter().all(u8::is_ascii_digit)
        && (digits.is_empty() || digits.parse::<u16>().is_ok());
    (!is_port).then_some((from + colon + 1, from + at))
}

/// Content of a multipart form field whose secret name is at `start..end`.
fn form_field_span(text: &str, start: usize, end: usize) -> Option<(usize, usize)> {
    let line = text[..start].rsplit('\n').next()?;
    if !line.contains("form-data") || !line.ends_with("name=\"") {
        return None;
    }
    let (at, gap) = ["\r\n\r\n", "\n\n"]
        .iter()
        .filter_map(|gap| Some((text[end..].find(gap)?, gap.len())))
        .min()?;
    let from = end + at + gap;
    let body = &text[from..];
    let body = body.split("\n--").next()?.trim_end_matches('\r');
    (!body.is_empty()).then_some((from, from + body.len()))
}

/// Value of an unquoted `Name: value` header or YAML line. Prose such as "Missing
/// authorization: any user can read it" stays, because a value needs the shape of one.
fn header_span(text: &str, start: usize, end: usize) -> Option<(usize, usize)> {
    let rest = text[end..].strip_prefix(':')?;
    let line = rest.split(['\r', '\n']).next()?;
    let before = text[..start].trim_end_matches([' ', '\t', '-', '*', '>', '<']);
    let at_line_start = before.is_empty() || before.ends_with('\n');
    let line = if at_line_start {
        line
    } else {
        line.split(['"', '\'', '`', '\\']).next()?
    };
    let from = text.len() - rest.len() + (line.len() - line.trim_start().len());
    let value = line.trim();
    let tokens: Vec<&str> = value.split_whitespace().collect();
    let first = tokens.first()?;
    let schemes = "basic bearer token digest negotiate ntlm apikey aws4-hmac-sha256";
    let has_scheme = tokens.len() > 1 && schemes.split(' ').any(|s| first.eq_ignore_ascii_case(s));
    let name = text[start..end].to_ascii_lowercase();
    let is_cookie = name.contains("cookie") && value.contains('=');
    let whole = at_line_start || text[..start].ends_with(['"', '\'', '`']);
    let last = if whole && (is_cookie || has_scheme) {
        tokens.len() - 1
    } else if is_cookie {
        tokens
            .iter()
            .position(|t| !t.ends_with(';'))
            .unwrap_or(tokens.len() - 1)
    } else if has_scheme {
        1
    } else if (whole && tokens.len() == 1 && !first.ends_with([',', ';', '{', '(']))
        || name.starts_with("x-")
    {
        0
    } else {
        return None;
    };
    let to = tokens[last].as_ptr() as usize - text.as_ptr() as usize + tokens[last].len();
    Some((from, to))
}

/// Value of a `name = value` line, as credentials and ini files write it. Code such as
/// `token = read(input)` or `password = user.password` stays.
fn spaced_value_span(text: &str, start: usize, end: usize) -> Option<(usize, usize)> {
    let before = text[..start].rsplit('\n').next()?;
    let line = text[end..].split('\n').next()?;
    let value = line.trim_start().strip_prefix('=')?;
    let is_operator = value.starts_with(['=', '>', '~']);
    let value = value.trim();
    let is_code = value.contains(['(', '[', '{', ';', '"', '\'']) || value.ends_with(',');
    let is_field = value.contains('.')
        && value
            .bytes()
            .all(|c| c.is_ascii_alphabetic() || matches!(c, b'_' | b'.'));
    let is_plain = !value.is_empty() && !value.contains(char::is_whitespace);
    if !before.trim().is_empty() || is_operator || is_code || is_field || !is_plain {
        return None;
    }
    let from = value.as_ptr() as usize - text.as_ptr() as usize;
    Some((from, from + value.len()))
}

fn unquoted_end(b: &[u8], from: usize) -> usize {
    let stop = |c: u8| {
        c.is_ascii_whitespace() || matches!(c, b'&' | b';' | b'"' | b'\'' | b'<' | b'\\' | b'\0')
    };
    let rest = b.get(from..).unwrap_or_default();
    from + rest.iter().take_while(|c| !stop(**c)).count()
}

/// Byte range of the value that follows a secret name ending at `name_end`.
fn value_span(b: &[u8], name_end: usize) -> Option<(usize, usize)> {
    let run = |mut p: usize, set: &[u8]| {
        while b.get(p).is_some_and(|c| set.contains(c)) {
            p += 1;
        }
        p
    };
    let is_quote = |p: usize| matches!(b.get(p), Some(b'"' | b'\''));
    // A JSON key closes with a quote, which is escaped inside a nested document.
    let q = run(name_end, b"\\");
    let quoted_key = is_quote(q);
    let key_end = if quoted_key { q + 1 } else { name_end };
    let sep = run(key_end, b" \t");
    if !matches!(b.get(sep), Some(b':' | b'=')) {
        return None;
    }
    let val = run(sep + 1, b" \t");
    let open = run(val, b"\\");
    if is_quote(open) {
        let (quote, escapes, from) = (b[open], open - val, open + 1);
        let (mut p, mut slashes) = (from, 0usize);
        while let Some(&c) = b.get(p).filter(|c| **c != b'\n') {
            if c == quote && (slashes == escapes || (escapes == 0 && slashes % 2 == 0)) {
                let to = p - escapes;
                // `"q":"token=","x"` is an empty value followed by more JSON.
                let next_is_word = b.get(p + 1).is_some_and(u8::is_ascii_alphanumeric);
                return (to > from && !next_is_word).then_some((from, to));
            }
            slashes = if c == b'\\' { slashes + 1 } else { 0 };
            p += 1;
        }
        // A body cut off inside a JSON string still holds most of the secret.
        return (quoted_key && quote == b'"' && p > from).then_some((from, p));
    }
    if quoted_key && b.get(val) == Some(&b'[') {
        let mut depth = 0;
        let close = b[val..].iter().position(|c| {
            depth += i32::from(*c == b'[') - i32::from(*c == b']');
            depth == 0
        });
        let to = close.map_or(b.len(), |n| val + n + 1);
        return (to > val + 2).then_some((val, to));
    }
    if quoted_key && b.get(val).is_some_and(u8::is_ascii_digit) {
        let is_number = |c: &&u8| c.is_ascii_digit() || b".eE+-".contains(c);
        return Some((val, val + b[val..].iter().take_while(is_number).count()));
    }
    let end = unquoted_end(b, val);
    (b[sep] == b'=' && sep == name_end && val == sep + 1 && b.get(val) != Some(&b'=') && end > val)
        .then_some((val, end))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redaction_masks_values_and_leaves_everything_else_alone() {
        for (raw, want) in [
            (
                r#"{"a":1,"password" : "p\"w","x":"y"}"#,
                r#"{"a":1,"password" : "[REDACTED]","x":"y"}"#,
            ),
            (
                r#"{"body":"{\"api_key\":\"k\",\"b\":\"c\"}"}"#,
                r#"{"body":"{\"api_key\":\"[REDACTED]\",\"b\":\"c\"}"}"#,
            ),
            (
                "user=a&password=b%20c&x=1",
                "user=a&password=[REDACTED]&x=1",
            ),
            (
                "/cb?q=1#access_token=abc",
                "/cb?q=1#access_token=[REDACTED]",
            ),
            (
                "DB_PASSWORD='s p'\nPORT=1",
                "DB_PASSWORD='[REDACTED]'\nPORT=1",
            ),
            (r#"{"token":"cut-of"#, r#"{"token":"[REDACTED]"#),
            (
                r#"{"otp":445566,"tokens":["a","b"],"n":1}"#,
                r#"{"otp":[REDACTED],"tokens":[REDACTED],"n":1}"#,
            ),
            (
                "Authorization: Basic YTpi\r\nX-Auth: abc\r\nX-Session: d\r\nHost: h",
                "Authorization: [REDACTED]\r\nX-Auth: [REDACTED]\r\nX-Session: [REDACTED]\r\nHost: h",
            ),
            (
                "Set-Cookie: remember=abc; Path=/\nVary: Cookie",
                "Set-Cookie: [REDACTED]\nVary: Cookie",
            ),
            (
                "curl -H 'Cookie: a=b; c=d' -H 'Authorization: Token abc' /x",
                "curl -H 'Cookie: [REDACTED]' -H 'Authorization: [REDACTED]' /x",
            ),
            (
                "sent Authorization: Basic YTpi and read it",
                "sent Authorization: [REDACTED] and read it",
            ),
            (
                "form-data; name=\"password\"\r\n\r\nabc\r\n--b--",
                "form-data; name=\"password\"\r\n\r\n[REDACTED]\r\n--b--",
            ),
            (
                "postgres://app:pw@db/x /cb?code=abcdef1&ticket=abcdef2&page=2",
                "postgres://app:[REDACTED]@db/x /cb?code=[REDACTED]&ticket=[REDACTED]&page=2",
            ),
            ("key sk-abcdefghij0123456789.", "key [REDACTED]."),
            (
                "postgres://app:12345678@db/x http://a.example:8080@b/",
                "postgres://app:[REDACTED]@db/x http://a.example:8080@b/",
            ),
            (
                r#"{"dsn":"postgres:\/\/app:pw@db\/x"}"#,
                r#"{"dsn":"postgres:\/\/app:[REDACTED]@db\/x"}"#,
            ),
            (
                "[default]\naws_secret_access_key = abc/d+E1\r\n  password= hunter\nregion = us",
                "[default]\naws_secret_access_key = [REDACTED]\r\n  password= [REDACTED]\nregion = us",
            ),
            (
                "token = read(input)\npassword = user.password\ntoken == other\nif token = a",
                "token = read(input)\npassword = user.password\ntoken == other\nif token = a",
            ),
            (
                "DB_PASS=abc PGPASSWORD=abc",
                "DB_PASS=[REDACTED] PGPASSWORD=[REDACTED]",
            ),
            ("Bearer abcdefgh123, ok", "Bearer [REDACTED] ok"),
            ("x eyJhbGciOi.eyJzdWIiOjF9.c2ln y", "x [REDACTED] y"),
            (
                "-----BEGIN RSA PRIVATE KEY-----\nMIIE\n-----END RSA PRIVATE KEY-----",
                "-----BEGIN RSA PRIVATE KEY-----[REDACTED]-----END RSA PRIVATE KEY-----",
            ),
            (
                "-----BEGIN PGP PRIVATE KEY BLOCK-----\nx\n-----END PGP PRIVATE KEY BLOCK-----",
                "-----BEGIN PGP PRIVATE KEY BLOCK-----[REDACTED]-----END PGP PRIVATE KEY BLOCK-----",
            ),
        ] {
            assert_eq!(redact_secrets(raw), want);
            assert_eq!(redact_secrets(want), want, "idempotent");
        }
        for same in [
            r#"{"needle":"password=","path_prefix":"src/"}"#,
            r#"{"password":{"$ne":null},"max_tokens":500}"#,
            "/search?q=' UNION SELECT password,token FROM users--",
            "if (token === expected) { return tokenCount; }",
            "auth_bypass field='\"token\":': probe_hit=true (status 200)",
            "Set-Cookie: [REDACTED]",
            r#"{"tokenType":"access","passwordPolicy":"min 8","token_count":"12"}"#,
            r#"{"email":"a","password":"' OR '1'='1"}"#,
            "pwd=/home/app/src",
            "Missing authorization: any user can read it. Cookie: flags are absent.",
            "class A {\n  password: string;\n}",
            "Access-Control-Allow-Credentials: true",
            "fetch(u, {credentials: 'include'})",
            "http://a.example:80@internal/ sk-fading-circle-wrapper code=200 /s?code=ab",
        ] {
            assert_eq!(redact_secrets(same), same);
        }
        for name in [
            "APP_KEY",
            "ENCRYPTION_KEY",
            "APP_KEYS",
            "STRIPE_KEY",
            "SENDGRID_KEY_2",
            "signingKey",
            "master-key",
            "appkey",
            "clientKey",
            "AccountKey",
            "X-Api-Key",
        ] {
            assert!(is_secret_name(name), "{name}");
            let text = format!("{name}=abc");
            assert_eq!(redact_secrets(&text), format!("{name}=[REDACTED]"));
        }
        for name in [
            "primaryKey",
            "primary_key",
            "FOREIGN_KEY",
            "cacheKey",
            "CACHE_KEY",
            "keyCode",
            "keyName",
            "publicKey",
            "PUBLIC_KEY",
            "partitionKey",
            "sortKey",
            "uniqueKey",
            "objectKey",
            "queryKey",
            "rowKey",
            "hotkey",
            "monkey",
            "keys",
            "key",
            "sortKeys",
            "foreign_keys",
            "Idempotency-Key",
            "Sec-WebSocket-Key",
            "Surrogate-Key",
        ] {
            assert!(!is_secret_name(name), "{name}");
        }
        for (raw, want) in [
            (
                "see https://hooks.slack.com/services/T0/B0/xyz.",
                "see https://hooks.slack.com/services/[REDACTED]",
            ),
            (
                r#"{"u":"https:\/\/hooks.slack.com\/services\/T0\/B0\/xyz","n":1}"#,
                r#"{"u":"https:\/\/hooks.slack.com\/services\/[REDACTED]","n":1}"#,
            ),
            (
                "https://discord.com/api/webhooks/123/abc https://ptb.discordapp.com/api/v10/webhooks/1/a?wait=true",
                "https://discord.com/api/webhooks/[REDACTED] https://ptb.discordapp.com/api/v10/webhooks/[REDACTED]",
            ),
            (
                "https://acme.webhook.office.com/webhookb2/a@b/IncomingWebhook/c/d",
                "https://acme.webhook.office.com/webhookb2/[REDACTED]",
            ),
            (
                "https://prod-1.westus.logic.azure.com:443/workflows/a/triggers/manual/paths/invoke?sig=b",
                "https://prod-1.westus.logic.azure.com:443/workflows/[REDACTED]",
            ),
            (
                "# db\nAPP_NAME=Shop\nexport DB_HOST = db.internal\nEMPTY=\nHOOK=\"a b\"\n",
                "# db\nAPP_NAME=[REDACTED]\nexport DB_HOST =[REDACTED]\nEMPTY=\nHOOK=[REDACTED]\n",
            ),
        ] {
            assert_eq!(redact_secrets(raw), want);
            assert_eq!(redact_secrets(want), want, "idempotent");
        }
        for same in [
            "https://hooks.slack.com/docs https://discord.com/channels/1/2 https://a.example/webhooks/1",
            "one line A=1\nand another B=2\nplain text\nmore text",
        ] {
            assert_eq!(redact_secrets(same), same);
        }
        assert_eq!(redact_body(b"\xff\x00raw"), b"\xff\x00raw");
        let v = serde_json::json!({"headers": {"Cookie": "a=b"}, "tokens": ["x"], "n": 1});
        let want = serde_json::json!({"headers": {"Cookie": MARK}, "tokens": [MARK], "n": 1});
        assert_eq!(redact_json(&v), want);
    }
}
