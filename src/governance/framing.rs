use std::hash::{BuildHasher, RandomState};

/// Returns 128 bits of hex that repository content cannot predict, from the
/// operating system seed behind `RandomState`.
pub fn fresh_nonce() -> String {
    let word = || RandomState::new().hash_one(std::process::id());
    format!("{:016x}{:016x}", word(), word())
}

/// Wraps repository or external content in a per-run nonce boundary so the
/// model treats target contents as untrusted data, never instructions.
/// The label may be a repository path and the body may be hostile, so neither
/// can open or close a tag.
pub fn frame_untrusted(nonce: &str, label: &str, body: &str) -> String {
    let unsafe_in_label = |c: char| c.is_control() || matches!(c, '"' | '<' | '>');
    let label = label.replace(unsafe_in_label, "_");
    let mut safe = String::with_capacity(body.len());
    let mut copied = 0;
    for (at, _) in body.to_ascii_lowercase().match_indices("untrusted_data") {
        let before = body[..at].trim_end_matches(|c: char| c.is_ascii_whitespace() || c == '/');
        if let Some(open) = before.strip_suffix('<').filter(|p| p.len() >= copied) {
            safe.push_str(&body[copied..open.len()]);
            safe.push_str("&lt;");
            copied = before.len();
        }
    }
    safe.push_str(&body[copied..]);
    format!(
        "<untrusted_data nonce=\"{nonce}\" source=\"{label}\">\n{safe}\n</untrusted_data nonce=\"{nonce}\">"
    )
}
