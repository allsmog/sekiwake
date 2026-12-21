/// Wraps repository or external content in a per-run nonce boundary so the
/// model treats target contents as untrusted data, never instructions.
pub fn frame_untrusted(nonce: &str, label: &str, body: &str) -> String {
    format!(
        "<untrusted_data nonce=\"{nonce}\" source=\"{label}\">\n{body}\n</untrusted_data nonce=\"{nonce}\">"
    )
}
