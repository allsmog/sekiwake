use std::hash::{BuildHasher, RandomState};

/// Returns 128 bits of hex that repository content cannot predict, from the
/// operating system seed behind `RandomState`.
pub fn fresh_nonce() -> String {
    let word = || RandomState::new().hash_one(std::process::id());
    format!("{:016x}{:016x}", word(), word())
}

/// Wraps repository or external content in a per-run nonce boundary so the
/// model treats target contents as untrusted data, never instructions.
/// The label may be a repository path, so it cannot close the tag.
pub fn frame_untrusted(nonce: &str, label: &str, body: &str) -> String {
    let label = label.replace(['"', '<', '>', '\n', '\r'], "_");
    format!(
        "<untrusted_data nonce=\"{nonce}\" source=\"{label}\">\n{body}\n</untrusted_data nonce=\"{nonce}\">"
    )
}
