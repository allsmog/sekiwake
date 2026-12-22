use serde_json::Value;

const MARK: &str = "[REDACTED]";

/// True when a header, JSON key, form field, or environment name conventionally
/// holds a credential.
pub fn is_secret_name(name: &str) -> bool {
    let n: String = name
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .collect::<String>()
        .to_ascii_lowercase();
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
        "authorization",
        "sessionid",
        "jwt",
    ]
    .iter()
    .any(|s| n.contains(s))
        || matches!(n.as_str(), "pass" | "sid" | "session" | "otp")
}

/// Masks credential values in text before it is stored or exported: JSON keys
/// and form or environment assignments with a secret name, bearer tokens, JWTs,
/// and PEM private keys. Names and structure stay, so evidence remains readable.
pub fn redact_secrets(text: &str) -> String {
    let b = text.as_bytes();
    let is_name = |c: u8| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-');
    let mut out = String::with_capacity(text.len());
    let (mut copied, mut i) = (0usize, 0usize);
    while i < b.len() {
        if !is_name(b[i]) {
            i += 1;
            continue;
        }
        let start = i;
        while i < b.len() && is_name(b[i]) {
            i += 1;
        }
        let word = &text[start..i];
        let span = if word.starts_with("eyJ") {
            let len = b[start..]
                .iter()
                .take_while(|c| is_name(**c) || **c == b'.')
                .count();
            let dots = text[start..start + len].matches('.').count();
            (dots >= 2 && len > 20).then_some((start, start + len))
        } else if word.eq_ignore_ascii_case("bearer") && b.get(i) == Some(&b' ') {
            let end = unquoted_end(b, i + 1);
            (end > i + 8).then_some((i + 1, end))
        } else if word.ends_with("-BEGIN") {
            let end = text[i..].find("-----END").map_or(b.len(), |n| i + n);
            let header = "PRIVATE KEY-----";
            text[i..end]
                .find(header)
                .map(|n| (i + n + header.len(), end))
        } else if is_secret_name(word) {
            value_span(b, i)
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
    fn walk(v: &Value, secret: bool) -> Value {
        match v {
            Value::String(_) if secret => Value::from(MARK),
            Value::String(s) => Value::from(redact_secrets(s)),
            Value::Array(a) => a.iter().map(|x| walk(x, secret)).collect(),
            Value::Object(o) => o
                .iter()
                .map(|(k, x)| (k.clone(), walk(x, is_secret_name(k))))
                .collect(),
            other => other.clone(),
        }
    }
    walk(value, false)
}

fn unquoted_end(b: &[u8], from: usize) -> usize {
    let stop = |c: u8| {
        c.is_ascii_whitespace() || matches!(c, b'&' | b';' | b'"' | b'\'' | b'<' | b'\\' | b'\0')
    };
    from + b[from..].iter().take_while(|c| !stop(**c)).count()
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
            ("Bearer abcdefgh123, ok", "Bearer [REDACTED] ok"),
            ("x eyJhbGciOi.eyJzdWIiOjF9.c2ln y", "x [REDACTED] y"),
            (
                "-----BEGIN RSA PRIVATE KEY-----\nMIIE\n-----END RSA PRIVATE KEY-----",
                "-----BEGIN RSA PRIVATE KEY-----[REDACTED]-----END RSA PRIVATE KEY-----",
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
        ] {
            assert_eq!(redact_secrets(same), same);
        }
        assert_eq!(redact_body(b"\xff\x00raw"), b"\xff\x00raw");
        let v = serde_json::json!({"headers": {"Cookie": "a=b"}, "tokens": ["x"], "n": 1});
        let want = serde_json::json!({"headers": {"Cookie": MARK}, "tokens": [MARK], "n": 1});
        assert_eq!(redact_json(&v), want);
    }
}
