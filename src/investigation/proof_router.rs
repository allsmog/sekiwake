use crate::finding::{FindingRecord, GENERAL_CLASS, classify};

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

/// What a normalized class says about proof over HTTP. `None` leaves the choice to
/// the title or the file. Wording is only consulted where one class id covers both.
fn class_lane(raw: &str, browser_only: bool) -> Option<ProofLane> {
    let raw = raw.to_ascii_lowercase();
    let words: Vec<&str> = raw
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| !w.is_empty())
        .collect();
    let says = |word: &str| words.contains(&word);
    let live = match classify(&raw).0 {
        "input_validation" => return None,
        GENERAL_CLASS if says("hardcoded") || says("timing") => false,
        GENERAL_CLASS if words.last() == Some(&"injection") => true,
        GENERAL_CLASS => return None,
        // Runs in the browser, needs a binary upload, or needs load.
        "xss" if says("dom") => false,
        "path_traversal" if says("zip") => false,
        "rate_limiting" => says("bypass"),
        // At-rest crypto and secrets, load or timing, server logs, and memory or
        // state bugs outside a request.
        "hardcoded_credentials"
        | "weak_password_hash"
        | "weak_cryptography"
        | "weak_randomness"
        | "certificate_validation"
        | "log_injection"
        | "race_condition"
        | "redos"
        | "denial_of_service"
        | "resource_exhaustion"
        | "infinite_loop"
        | "uncontrolled_recursion"
        | "reentrancy"
        | "integer_overflow"
        | "buffer_overflow"
        | "out_of_bounds_read"
        | "out_of_bounds_write"
        | "use_after_free"
        | "double_free"
        | "null_dereference"
        | "type_confusion"
        | "format_string"
        | "unchecked_return" => false,
        // These execute on the server wherever the flawed line lives.
        "ssrf"
        | "xxe"
        | "path_traversal"
        | "remote_code_execution"
        | "insecure_deserialization"
        | "unrestricted_file_upload"
        | "arbitrary_file_access" => true,
        id => id.ends_with("_injection") || !browser_only || says("stored"),
    };
    Some(if live {
        ProofLane::LiveHttp
    } else {
        ProofLane::StaticOnly
    })
}

/// Classifies a `source_trace` finding into the cheapest, highest-signal
/// verification lane so static-only classes cost $0 in dynamic verifier tokens.
/// The normalized class decides, then the title, then the file's role. The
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
    let file = fp.rsplit('/').next().unwrap_or(&fp);
    // Build and pipeline files never answer a request.
    if fp.starts_with(".github/")
        || ["dockerfile", "jenkinsfile", "makefile", ".gitlab-ci"]
            .iter()
            .any(|n| file.starts_with(n))
    {
        return ProofLane::StaticOnly;
    }

    let browser_only = has_ext(&[".component.ts", ".component.html", ".vue", ".svelte"]);
    if let Some(lane) =
        class_lane(&f.vuln_class, browser_only).or_else(|| class_lane(&f.name, browser_only))
    {
        return lane;
    }

    // `routes/a.js`, `order_controller.rb`, and `src/server.js`, but not `router_util.rs`.
    let handles_requests = fp
        .split('/')
        .map(|part| part.split('.').next().unwrap_or(part).trim_end_matches('s'))
        .any(|part| {
            ["route", "router", "controller", "handler", "server"]
                .iter()
                .any(|role| part.ends_with(role))
        })
        || fp.contains(".controller.")
        || fp.contains(".routes.");
    if handles_requests && !browser_only {
        ProofLane::LiveHttp
    } else {
        ProofLane::StaticOnly
    }
}
