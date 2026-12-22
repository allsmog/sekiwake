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

// Phrases match at a word start in a normalized class or title; a trailing space
// also requires the word to end. No phrase may name one application's features.

/// Weaknesses an HTTP differential cannot show: at-rest crypto and secrets, code that
/// only runs in a browser, load or timing, and binary archive uploads.
const STATIC_CLASSES: &[&str] = &[
    " hardcoded",
    " hard coded",
    " weak password hash",
    " weak hash",
    " weak crypto",
    " weak cipher",
    " weak encryption",
    " weak random",
    " insecure hash",
    " insecure random",
    " cryptographic",
    " unsalted",
    " md5",
    " sha1",
    " plaintext storage",
    " cleartext storage",
    " dom xss",
    " dom based",
    " rate limit",
    " brute force",
    " dos ",
    " denial of service",
    " resource exhaustion",
    " uncontrolled resource",
    " redos ",
    " zip slip",
    " race condition",
];

/// Weaknesses that execute on the server wherever the flawed line lives.
const SERVER_CLASSES: &[&str] = &[
    " sql",
    " nosql",
    " injection",
    " ssti ",
    " eval ",
    " code execution",
    " rce ",
    " command",
    " traversal",
    " file read",
    " file inclusion",
    " xxe",
    " ssrf",
    " server side request",
];

/// Weaknesses provable over HTTP when the flawed file runs on the server.
const HTTP_CLASSES: &[&str] = &[
    " xss",
    " cross site",
    " redirect",
    " idor",
    " bola ",
    " object reference",
    " auth ",
    " authentication",
    " authorization",
    " authz",
    " access control",
    " ownership",
    " jwt",
    " algorithm confusion",
    " bypass",
    " forgery",
    " csrf",
    " privilege",
    " business logic",
];

/// Classifies a `source_trace` finding into the cheapest, highest-signal
/// verification lane so static-only classes cost $0 in dynamic verifier tokens.
/// The vulnerability class decides, then the title, then the file's role. The
/// summary is prose that names many unrelated things, so it never decides.
pub fn classify_finding_lane(f: &FindingRecord) -> ProofLane {
    let fp = f.file_path.to_ascii_lowercase();
    let has_ext = |exts: &[&str]| exts.iter().any(|e| fp.ends_with(e));
    if fp.ends_with(".sol") {
        return ProofLane::TwinSolidity;
    }
    if has_ext(&[".c", ".cc", ".cpp", ".cxx", ".h", ".hpp"]) {
        return ProofLane::TwinNative;
    }

    let browser_only = has_ext(&[".component.ts", ".component.html", ".vue", ".svelte"]);
    for raw in [&f.vuln_class, &f.name] {
        let words = raw.to_ascii_lowercase();
        let words: Vec<&str> = words
            .split(|c: char| !c.is_ascii_alphanumeric())
            .filter(|w| !w.is_empty())
            .collect();
        let text = format!(" {} ", words.join(" "));
        let is = |classes: &[&str]| classes.iter().any(|c| text.contains(c));
        if is(STATIC_CLASSES) {
            return ProofLane::StaticOnly;
        }
        if is(SERVER_CLASSES) || (!browser_only && is(HTTP_CLASSES)) {
            return ProofLane::LiveHttp;
        }
    }

    let handles_requests = ["route", "controller", "handler", "server"]
        .iter()
        .any(|role| fp.contains(role));
    if handles_requests && !browser_only {
        ProofLane::LiveHttp
    } else {
        ProofLane::StaticOnly
    }
}
