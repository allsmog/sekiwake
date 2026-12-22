use std::fs;
use std::path::Path;

use ignore::WalkBuilder;

use crate::platform::Store;
use crate::surface::symbols::is_code_file;
use crate::surface::{IndexedRepo, repo};

const MAX_INDEXED_FILES: usize = 10_000;
const MAX_TEXT_FILE_BYTES: u64 = 512 * 1024;
const MAX_AVG_LINE_BYTES: usize = 300;
const MAX_SINGLE_LINE_BYTES: usize = 4000;

/// Deterministic pre-pass: walks the repo respecting `.gitignore` (via the `ignore`
/// crate), sniffs text vs. binary/minified files structurally (zero hardcoded directory
/// or language extension lists), and seeds `module` assets in SQLite.
pub fn index_repo(store: &Store, repo_root: &Path) -> Result<IndexedRepo, String> {
    let canonical = repo_root
        .canonicalize()
        .map_err(|e| format!("cannot open target repo {}: {e}", repo_root.display()))?;
    if !canonical.is_dir() {
        return Err(format!(
            "target is not a directory: {}",
            canonical.display()
        ));
    }
    let repo_str = canonical.to_string_lossy().to_string();
    let name = canonical
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "repo".to_owned());

    let submodules = discover_submodule_prefixes(&canonical);
    let mut entries: Vec<(String, i64, bool)> = Vec::new();
    let mut oversized = 0usize;
    let walker = WalkBuilder::new(&canonical)
        .hidden(false)
        .git_ignore(true)
        .git_global(false)
        .git_exclude(false)
        .require_git(false)
        .filter_entry(|e| {
            if e.depth() == 0 {
                return true;
            }
            let is_dir = e.file_type().map(|t| t.is_dir()).unwrap_or(false);
            let fname = e.file_name().to_string_lossy();
            // Skip hidden dot-directories (e.g. .git, .cache, .venv) while keeping .github CI workflows.
            !(is_dir && fname.starts_with('.') && fname != ".github")
        })
        .build();

    for entry in walker.flatten() {
        let is_file = entry.file_type().map(|t| t.is_file()).unwrap_or(false);
        if is_file && let Ok(rel) = entry.path().strip_prefix(&canonical) {
            let rel_str = rel.to_string_lossy().replace('\\', "/");
            let line_count = count_text_lines(entry.path());
            if is_code_file(&rel_str)
                && entry
                    .metadata()
                    .is_ok_and(|m| m.len() > MAX_TEXT_FILE_BYTES)
            {
                oversized += 1;
            }
            // Prioritize readable non-empty source/text files ahead of binary/minified/test/submodule paths.
            let is_low_priority = line_count == 0
                || is_low_priority_path(&rel_str)
                || is_in_submodule(&rel_str, &submodules);
            entries.push((rel_str, line_count, is_low_priority));
        }
    }

    // Sort deterministically: primary readable files first, then shallower path depth
    // (so repo source like `vault/src/Vault.sol` beats deeply nested submodule trees),
    // then alphabetical.
    entries.sort_by(|a, b| {
        a.2.cmp(&b.2)
            .then_with(|| a.0.matches('/').count().cmp(&b.0.matches('/').count()))
            .then_with(|| a.0.cmp(&b.0))
    });
    let mut skipped = Vec::new();
    if oversized > 0 {
        skipped.push(format!(
            "{oversized} code file(s) over {} KB",
            MAX_TEXT_FILE_BYTES / 1024
        ));
    }
    if entries.len() > MAX_INDEXED_FILES {
        skipped.push(format!(
            "{} file(s) past the {MAX_INDEXED_FILES}-file index limit",
            entries.len() - MAX_INDEXED_FILES
        ));
        entries.truncate(MAX_INDEXED_FILES);
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    let files: Vec<String> = entries.iter().map(|(p, _, _)| p.clone()).collect();
    let file_lines: Vec<(String, i64)> = entries.into_iter().map(|(p, l, _)| (p, l)).collect();

    let (target_id, repo_asset_id) =
        repo::upsert_repo_modules(store, &name, &repo_str, &file_lines)?;
    Ok(IndexedRepo {
        target_id,
        repo_asset_id,
        files,
        submodules,
        skipped,
    })
}

/// Discovers vendored git submodule path prefixes directly from `.gitmodules`
/// files anywhere in the repo (depth <= 2), with zero hardcoded directory names.
pub fn discover_submodule_prefixes(repo_root: &Path) -> Vec<String> {
    let mut prefixes = Vec::new();
    let walker = WalkBuilder::new(repo_root)
        .max_depth(Some(3))
        .hidden(false)
        .git_ignore(false)
        .build();
    for entry in walker.flatten() {
        if entry.file_name() != ".gitmodules" {
            continue;
        }
        let Ok(content) = fs::read_to_string(entry.path()) else {
            continue;
        };
        let parent_rel = entry
            .path()
            .parent()
            .and_then(|p| p.strip_prefix(repo_root).ok())
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .unwrap_or_default();
        for line in content.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("path")
                && let Some((_, val)) = rest.split_once('=')
            {
                let sub = val.trim().trim_matches('/').replace('\\', "/");
                if sub.is_empty() {
                    continue;
                }
                let full = if parent_rel.is_empty() {
                    format!("{sub}/")
                } else {
                    format!("{parent_rel}/{sub}/")
                };
                if !prefixes.contains(&full) {
                    prefixes.push(full);
                }
            }
        }
    }
    prefixes
}

pub fn is_in_submodule(rel: &str, submodules: &[String]) -> bool {
    submodules.iter().any(|p| rel.starts_with(p))
}

/// Structural path heuristic to keep test specs and localization dumps behind
/// primary code in prioritization, sweep, and variant verification.
pub fn is_low_priority_path(rel: &str) -> bool {
    let lower = rel.to_ascii_lowercase();
    let fname = lower.rsplit('/').next().unwrap_or(&lower);
    lower.starts_with("test/")
        || lower.starts_with("tests/")
        || lower.contains("/test/")
        || lower.contains("/tests/")
        || lower.contains(".spec.")
        || lower.contains(".test.")
        || lower.contains("_test.")
        || fname.starts_with("test_")
        || lower.contains("/i18n/")
}

/// Structural text/binary + minification sniff: works on any language, config, or
/// custom DSL with zero hardcoded file extension whitelists.
fn count_text_lines(path: &Path) -> i64 {
    let Ok(meta) = fs::metadata(path) else {
        return 0;
    };
    if meta.len() == 0 || meta.len() > MAX_TEXT_FILE_BYTES {
        return 0;
    }
    let Ok(bytes) = fs::read(path) else {
        return 0;
    };
    // Binary sniff: NUL byte in first 1 KiB => binary file (images, fonts, DBs, objects).
    if bytes.iter().take(1024).any(|&b| b == 0) {
        return 0;
    }
    let Ok(text) = String::from_utf8(bytes) else {
        return 0;
    };
    let mut lines = 0usize;
    let mut max_line = 0usize;
    for line in text.lines() {
        lines += 1;
        if line.len() > max_line {
            max_line = line.len();
        }
    }
    if lines == 0 {
        return 0;
    }
    // Minified / giant single-line data blob sniff (catches .min.js, lockfiles, data dumps).
    if text.len() / lines > MAX_AVG_LINE_BYTES || max_line > MAX_SINGLE_LINE_BYTES {
        return 0;
    }
    lines as i64
}
