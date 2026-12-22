use std::collections::BTreeMap;

use crate::finding::{FindingRecord, GENERAL_CLASS, classify};

/// Pre-flight verification lane assigned deterministically before spending any
/// live verifier or Digital Twin tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProofLane {
    /// Provable by a value the target computes, over HTTP or in an offline module twin.
    LiveHttp,
    /// Provable over HTTP only: the check needs the app's own data or sessions.
    LiveHttpOnly,
    TwinSolidity,
    TwinNative,
    StaticOnly,
}

impl ProofLane {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::LiveHttp | Self::LiveHttpOnly => "live_http",
            Self::TwinSolidity => "twin_solidity",
            Self::TwinNative => "twin_native",
            Self::StaticOnly => "static_only",
        }
    }
}

/// What the classes and the wording of a finding say about its proof. `None` leaves the
/// choice to the file. Wording is only consulted where one class id covers both.
fn class_lane(raw: &str, title: &str, browser_only: bool) -> Option<ProofLane> {
    let words_of = |s: &str| -> Vec<String> {
        s.to_ascii_lowercase()
            .split(|c: char| !c.is_ascii_alphanumeric())
            .filter(|w| !w.is_empty())
            .map(str::to_owned)
            .collect()
    };
    let words = words_of(raw);
    let title = words_of(title);
    let says = |word: &str| words.iter().any(|w| w == word);
    let either = |set: &[&str]| {
        words
            .iter()
            .chain(&title)
            .any(|w| set.contains(&w.as_str()))
    };
    let is_stored = either(&["stored", "persistent", "persisted"]);
    Some(match classify(raw).0 {
        "input_validation" => return None,
        GENERAL_CLASS if says("hardcoded") || says("timing") => ProofLane::StaticOnly,
        GENERAL_CLASS if says("host") && says("header") => ProofLane::StaticOnly,
        GENERAL_CLASS if words.last().is_some_and(|w| w == "injection") => ProofLane::LiveHttp,
        GENERAL_CLASS => return None,
        // The HTTP check plants a value and reads it back from another request.
        "xss" if is_stored => ProofLane::LiveHttpOnly,
        "xss" if browser_only || either(&["dom", "reflected", "self"]) => ProofLane::StaticOnly,
        "path_traversal" if says("zip") => ProofLane::StaticOnly,
        // No check here covers these: a browser, response headers, load or timing, the
        // session before a login, at-rest crypto and secrets, or server logs.
        "csrf"
        | "clickjacking"
        | "cors_misconfiguration"
        | "session_fixation"
        | "rate_limiting"
        | "race_condition"
        | "redos"
        | "resource_exhaustion"
        | "infinite_loop"
        | "denial_of_service"
        | "hardcoded_credentials"
        | "weak_password_hash"
        | "weak_cryptography"
        | "weak_randomness"
        | "certificate_validation"
        | "log_injection"
        | "reentrancy" => ProofLane::StaticOnly,
        id if is_memory_class(id) => ProofLane::StaticOnly,
        // The server can be made to compute something, also inside an offline module twin.
        "remote_code_execution" | "insecure_deserialization" => ProofLane::LiveHttp,
        id if id.ends_with("_injection") => ProofLane::LiveHttp,
        // These run on the server wherever the flawed line lives.
        "ssrf"
        | "xxe"
        | "path_traversal"
        | "unrestricted_file_upload"
        | "arbitrary_file_access" => ProofLane::LiveHttpOnly,
        _ if browser_only && !is_stored => ProofLane::StaticOnly,
        _ => ProofLane::LiveHttpOnly,
    })
}

/// Classes that a sanitizer build can show as a crash.
fn is_memory_class(id: &str) -> bool {
    matches!(
        id,
        "integer_overflow"
            | "buffer_overflow"
            | "out_of_bounds_read"
            | "out_of_bounds_write"
            | "use_after_free"
            | "double_free"
            | "null_dereference"
            | "type_confusion"
            | "format_string"
            | "uncontrolled_recursion"
            | "unchecked_return"
    )
}

/// The kind of check that could prove a finding, for the reader of an unproven one.
pub(crate) fn check_needed(f: &FindingRecord) -> &'static str {
    match classify_finding_lane(f) {
        ProofLane::TwinSolidity => "an offline Foundry test (--twin)",
        ProofLane::TwinNative => "an offline sanitizer build (--twin)",
        ProofLane::LiveHttp | ProofLane::LiveHttpOnly => "a running copy of the app (--url)",
        ProofLane::StaticOnly => match classify(&f.vuln_class).0 {
            "xss" | "csrf" | "clickjacking" | "open_redirect" => {
                "a browser check, which Sekiwake does not have"
            }
            "cors_misconfiguration" => "a check of response headers, which Sekiwake does not have",
            "session_fixation" => {
                "a comparison of the session before and after login, which Sekiwake does not have"
            }
            "rate_limiting"
            | "race_condition"
            | "redos"
            | "denial_of_service"
            | "resource_exhaustion"
            | "infinite_loop" => "a load or timing check, which Sekiwake does not have",
            _ => "a person to read the code; no automatic check fits it",
        },
    }
}

/// One line for each kind of check that unproven findings still need and this run did
/// not make.
pub(crate) fn checks_not_made(findings: &[FindingRecord], url: bool, twin: bool) -> Vec<String> {
    let mut by_check: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for f in findings.iter().filter(|f| f.proof_level != "executed") {
        let was_made = match classify_finding_lane(f) {
            ProofLane::LiveHttp | ProofLane::LiveHttpOnly => url,
            ProofLane::TwinNative | ProofLane::TwinSolidity => twin,
            ProofLane::StaticOnly => false,
        };
        if !was_made {
            let ids = by_check.entry(check_needed(f)).or_default();
            ids.push(format!("#{}", f.id));
        }
    }
    let line = |(check, ids): (&str, Vec<String>)| {
        format!("proof of finding {}, which needs {check}", ids.join(", "))
    };
    by_check.into_iter().map(line).collect()
}

/// Classifies a `source_trace` finding into the cheapest verification lane that can prove
/// it, so a finding no check can prove costs $0 in dynamic verifier tokens.
/// The normalized class decides, then the title, then the file's role. The
/// summary is prose that names many unrelated things, so it never decides.
pub fn classify_finding_lane(f: &FindingRecord) -> ProofLane {
    let fp = f.file_path.to_ascii_lowercase();
    let has_ext = |exts: &[&str]| exts.iter().any(|e| fp.ends_with(e));
    if fp.ends_with(".sol") {
        return ProofLane::TwinSolidity;
    }
    if has_ext(&[".c", ".cc", ".cpp", ".cxx", ".h", ".hpp"]) {
        // The sanitizer twin shows crashes only. Code execution in C is often one.
        let ids = [&f.vuln_class, &f.name].map(|raw| classify(raw).0);
        return match class_lane(&f.vuln_class, &f.name, false) {
            Some(lane) if !ids.iter().any(|id| is_memory_class(id)) => lane,
            _ => ProofLane::TwinNative,
        };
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
    if let Some(lane) = class_lane(&f.vuln_class, &f.name, browser_only)
        .or_else(|| class_lane(&f.name, "", browser_only))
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
        ProofLane::LiveHttpOnly
    } else {
        ProofLane::StaticOnly
    }
}
