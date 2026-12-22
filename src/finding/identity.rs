//! What makes two findings the same finding: a fixed vulnerability class, the
//! file, the enclosing function or route, and the evidence lines. Model prose
//! (titles, summaries, class wording) never decides identity.

use crate::finding::DetailedFinding;
use crate::platform::hex_sha256;

/// Class for wording that maps to nothing below.
pub(crate) const GENERAL_CLASS: &str = "security_finding";
const NEARBY_LINES: i64 = 5;
/// Shorter evidence than this is too generic to match across two files.
const MIN_COPIED_EVIDENCE_CHARS: usize = 24;

/// `(class id, CWE or 0 when no single CWE is certain, phrases)`. The earliest
/// phrase in the model's wording wins, so "SQL Injection (authentication bypass)"
/// is SQL injection.
#[rustfmt::skip]
const CLASSES: &[(&str, u16, &str)] = &[
    ("sql_injection", 89, "sql_injection sqli"),
    ("nosql_injection", 943, "nosql_injection nosqli"),
    ("command_injection", 77, "command_injection shell_injection command_execution"),
    ("code_injection", 94, "code_injection eval_injection eval"),
    ("template_injection", 1336, "template_injection ssti"),
    ("ldap_injection", 90, "ldap_injection"),
    ("log_injection", 117, "log_injection log_forging"),
    ("remote_code_execution", 0, "remote_code_execution arbitrary_code_execution code_execution rce"),
    ("xss", 79, "xss cross_site_scripting"),
    ("csrf", 352, "csrf cross_site_request_forgery"),
    ("ssrf", 918, "ssrf server_side_request_forgery"),
    ("xxe", 611, "xxe xml_external_entity"),
    ("path_traversal", 22, "path_traversal directory_traversal zip_slip"),
    ("arbitrary_file_access", 73, "file_write file_overwrite file_read file_inclusion"),
    ("open_redirect", 601, "open_redirect unvalidated_redirect"),
    ("insecure_deserialization", 502, "deserialization"),
    ("prototype_pollution", 1321, "prototype_pollution"),
    ("mass_assignment", 915, "mass_assignment"),
    ("unrestricted_file_upload", 434, "unrestricted_file_upload arbitrary_file_upload unrestricted_upload"),
    ("idor", 639, "idor bola insecure_direct_object_reference object_level_authorization"),
    ("missing_authorization", 862, "missing_authorization"),
    ("missing_authentication", 306, "missing_authentication"),
    ("broken_authentication", 287, "broken_authentication improper_authentication authentication_bypass"),
    ("broken_access_control", 284, "access_control authorization authz missing_auth auth_bypass privilege_escalation missing_ownership"),
    ("race_condition", 362, "race_condition toctou"),
    ("reentrancy", 0, "reentrancy re_entrancy"),
    ("integer_overflow", 190, "integer_overflow arithmetic_overflow"),
    ("buffer_overflow", 119, "buffer_overflow heap_overflow"),
    ("out_of_bounds_read", 125, "out_of_bounds_read oob_read"),
    ("out_of_bounds_write", 787, "out_of_bounds_write oob_write"),
    ("use_after_free", 416, "use_after_free uaf"),
    ("double_free", 415, "double_free"),
    ("null_dereference", 476, "null_pointer_dereference null_dereference null_deref"),
    ("type_confusion", 843, "type_confusion"),
    ("format_string", 134, "format_string"),
    ("uncontrolled_recursion", 674, "uncontrolled_recursion"),
    ("infinite_loop", 835, "infinite_loop"),
    ("resource_exhaustion", 400, "resource_exhaustion resource_consumption"),
    ("redos", 1333, "redos"),
    ("denial_of_service", 0, "denial_of_service dos"),
    ("rate_limiting", 0, "rate_limit rate_limiting brute_force"),
    ("hardcoded_credentials", 798, "hardcoded_credential hardcoded_secret hardcoded_password hardcoded_key hardcoded_cryptographic_key hard_coded_credential hard_coded_secret"),
    ("weak_password_hash", 916, "password_hash password_hashing"),
    ("weak_cryptography", 327, "weak_crypto weak_cryptography weak_cryptographic_hash weak_hash"),
    ("weak_randomness", 330, "weak_randomness insecure_randomness weak_random insecure_random predictable_randomness"),
    ("signature_verification", 347, "signature_verification algorithm_confusion jwt_validation jwt_verification jwt_none none_algorithm alg_none"),
    ("certificate_validation", 295, "certificate_validation"),
    ("session_fixation", 384, "session_fixation"),
    ("info_exposure", 200, "info_exposure information_exposure information_disclosure info_disclosure data_exposure information_leak"),
    ("cors_misconfiguration", 942, "cors"),
    ("clickjacking", 1021, "clickjacking"),
    ("unchecked_return", 252, "unchecked_return"),
    ("business_logic", 0, "business_logic logic_error logic_flaw"),
    ("input_validation", 20, "input_validation"),
];

/// Maps free-text class wording to a fixed class id and its CWE, when one is certain.
pub(crate) fn classify(raw: &str) -> (&'static str, Option<u16>) {
    let text = format!("_{}_", slug(raw));
    let by_phrase = CLASSES
        .iter()
        .filter_map(|(id, cwe, phrases)| {
            let first = phrases
                .split(' ')
                .flat_map(|p| [format!("_{p}_"), format!("_{p}s_")])
                .filter_map(|p| text.find(&p))
                .min()?;
            Some((first, *id, *cwe))
        })
        .min_by_key(|(first, _, _)| *first)
        .map(|(_, id, cwe)| (id, cwe));
    let (id, cwe) = by_phrase
        .or_else(|| {
            CLASSES
                .iter()
                .find(|(_, cwe, _)| *cwe != 0 && text.contains(&format!("_cwe_{cwe}_")))
                .map(|(id, cwe, _)| (*id, *cwe))
        })
        .unwrap_or((GENERAL_CLASS, 0));
    (id, (cwe != 0).then_some(cwe))
}

/// Class part of the stored identity. Unmapped wording stays distinct per wording,
/// so two unknown classes are never treated as one.
pub(crate) fn class_key(raw: &str) -> String {
    match classify(raw).0 {
        GENERAL_CLASS => format!("{GENERAL_CLASS}/{}", slug(raw)),
        id => id.to_owned(),
    }
}

fn slug(raw: &str) -> String {
    raw.split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join("_")
        .to_ascii_lowercase()
}

/// Evidence text without whitespace or brace-only lines, so reformatting or one
/// extra closing line in the slice does not change it.
fn normalize_snippet(code: &str) -> String {
    code.lines()
        .filter(|line| line.chars().any(|c| c.is_alphanumeric() || c == '_'))
        .flat_map(|line| line.chars().filter(|c| !c.is_whitespace()))
        .collect()
}

/// Fingerprint that survives line shifts, title changes, and class rewording.
pub(crate) fn fingerprint(f: &DetailedFinding) -> String {
    let parts = [
        classify(&f.vuln_class).0,
        &f.file_path,
        &f.scope,
        &normalize_snippet(&f.code_slice),
    ];
    hex_sha256(parts.join("\n").as_bytes())
}

/// Points each finding at the earliest one that looks like the same root cause.
/// Nothing is merged or dropped: this is a hint for the reader.
pub(crate) fn link_possible_duplicates(findings: &mut [DetailedFinding]) {
    let links: Vec<Option<i64>> = findings
        .iter()
        .map(|f| {
            findings
                .iter()
                .filter(|earlier| earlier.id < f.id && likely_same_cause(earlier, f))
                .map(|earlier| earlier.id)
                .min()
        })
        .collect();
    for (f, link) in findings.iter_mut().zip(links) {
        f.possible_duplicate_of = link;
    }
}

fn likely_same_cause(a: &DetailedFinding, b: &DetailedFinding) -> bool {
    if a.file_path.is_empty()
        || a.status == "false_positive"
        || b.status == "false_positive"
        || !related_class(&a.vuln_class, &b.vuln_class)
    {
        return false;
    }
    if a.file_path == b.file_path {
        let gap = a.line_start.max(b.line_start) - a.line_end.min(b.line_end);
        return if a.scope.is_empty() && b.scope.is_empty() {
            gap <= NEARBY_LINES
        } else {
            gap <= 0 || a.scope == b.scope
        };
    }
    // The same source file checked in at two paths, for example a contracts folder
    // mirrored under a build tool's folder.
    let file_name = |p: &str| p.rsplit('/').next().unwrap_or(p).to_owned();
    if file_name(&a.file_path) != file_name(&b.file_path) || a.scope != b.scope {
        return false;
    }
    let (x, y) = (
        normalize_snippet(&a.code_slice),
        normalize_snippet(&b.code_slice),
    );
    x.len().min(y.len()) >= MIN_COPIED_EVIDENCE_CHARS && (x.contains(&y) || y.contains(&x))
}

fn related_class(a: &str, b: &str) -> bool {
    let is_access = |raw: &str| {
        matches!(
            classify(raw).0,
            "idor"
                | "missing_authorization"
                | "missing_authentication"
                | "broken_authentication"
                | "broken_access_control"
        )
    };
    class_key(a) == class_key(b) || (is_access(a) && is_access(b))
}
