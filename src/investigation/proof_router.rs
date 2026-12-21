use crate::finding::FindingRecord;

/// Pre-flight verification lane assigned deterministically before spending any
/// live verifier or Digital Twin tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProofLane {
    LiveHttp,
    TwinSolidity,
    TwinNative,
    StaticOnly,
}

impl ProofLane {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::LiveHttp => "live_http",
            Self::TwinSolidity => "twin_solidity",
            Self::TwinNative => "twin_native",
            Self::StaticOnly => "static_only",
        }
    }
}

/// Classifies a `source_trace` finding into the cheapest, highest-signal
/// verification lane so static-only classes cost $0 in dynamic verifier tokens.
pub fn classify_finding_lane(f: &FindingRecord) -> ProofLane {
    let fp = f.file_path.to_ascii_lowercase();
    let text = format!("{} {} {}", f.vuln_class, f.name, f.summary).to_ascii_lowercase();

    if fp.ends_with(".sol") {
        return ProofLane::TwinSolidity;
    }
    if fp.ends_with(".c")
        || fp.ends_with(".cc")
        || fp.ends_with(".cpp")
        || fp.ends_with(".cxx")
        || fp.ends_with(".h")
        || fp.ends_with(".hpp")
    {
        return ProofLane::TwinNative;
    }

    // Client-side SPA templates/components or at-rest storage/crypto/archive defects
    // cannot be proved cleanly via plain HTTP/1.1 probes alone (save verifier tokens).
    if fp.starts_with("frontend/")
        || fp.ends_with(".html")
        || fp.ends_with(".component.ts")
        || fp.ends_with(".service.ts")
    {
        return ProofLane::StaticOnly;
    }
    // Model-layer files are StaticOnly unless they expose server-side stored/unsanitized output
    // or SQL/NoSQL injection reachable through API endpoints.
    if fp.starts_with("models/")
        && !text.contains("stored xss")
        && !text.contains("unsanitized")
        && !text.contains("sql")
        && !text.contains("nosql")
    {
        return ProofLane::StaticOnly;
    }
    if [
        "weak password hash",
        "unsalted md5",
        "unsalted hmac",
        "md5",
        "hmac-sha256",
        "hardcoded",
        "private key",
        "plaintext",
        "card number",
        "dom xss",
        "rate limit",
        "brute force",
        "prometheus",
        "cardinality",
        "in-memory cache",
        "dos",
        "resource_exhaustion",
        "zip-slip",
        "zip slip",
        "zip entry",
        "multipart",
        "coupon",
        "hashids",
        "tmptoken is reusable",
        "embeds full user",
        "full user model",
    ]
    .iter()
    .any(|k| text.contains(k))
    {
        return ProofLane::StaticOnly;
    }

    // Web/API server-side classes eligible for loopback --url differential proof.
    if [
        "sql",
        "nosql",
        "injection",
        "stored xss",
        "unsanitized",
        "ssti",
        "template",
        "eval",
        "code_injection",
        "command",
        "rce",
        "traversal",
        "path",
        "file_read",
        "file read",
        "zip slip",
        "xxe",
        "redirect",
        "ssrf",
        "idor",
        "auth",
        "access_control",
        "access control",
        "ownership",
        "jwt",
        "algorithm confusion",
        "bypass",
        "forgery",
        "privilege",
        "business_logic",
        "payment",
        "coupon",
    ]
    .iter()
    .any(|k| text.contains(k))
    {
        return ProofLane::LiveHttp;
    }

    if fp.contains("route")
        || fp.contains("controller")
        || fp.contains("handler")
        || fp.contains("server")
    {
        ProofLane::LiveHttp
    } else {
        ProofLane::StaticOnly
    }
}
