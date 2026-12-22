use std::fs;
use std::path::Path;
use std::str::FromStr;

use ast_grep_core::{Language, Pattern};
use ast_grep_language::{LanguageExt, SupportLang};

use crate::governance::confine_indexed;
use crate::surface::AstHit;

const MAX_SCAN_FILE_BYTES: u64 = 512 * 1024;

/// Runs a structural tree-sitter AST pattern search across matching files in `repo_root`.
pub fn ast_search(
    repo_root: &Path,
    files: &[String],
    lang_name: &str,
    pattern_src: &str,
    path_prefix: Option<&str>,
    limit: usize,
) -> Result<Vec<AstHit>, String> {
    let lang = SupportLang::from_str(lang_name.trim()).map_err(|_| {
        format!(
            "unsupported language '{lang_name}': try ts, tsx, js, py, go, rs, java, php, rb, c, cpp, sol, cs, kt, swift, or zig"
        )
    })?;
    let pattern = Pattern::try_new(pattern_src, lang)
        .map_err(|e| format!("invalid AST pattern for {lang}: {e}"))?;
    let prefix = path_prefix.unwrap_or("").trim().trim_start_matches('/');

    let mut hits = Vec::new();
    for rel in files {
        if hits.len() >= limit {
            break;
        }
        if !prefix.is_empty() && !rel.starts_with(prefix) && !rel.contains(prefix) {
            continue;
        }
        let Some(file_lang) = SupportLang::from_path(rel) else {
            continue;
        };
        if !langs_compatible(lang, file_lang) {
            continue;
        }
        let Ok(abs) = confine_indexed(repo_root, rel) else {
            continue;
        };
        let Ok(meta) = fs::metadata(&abs) else {
            continue;
        };
        if meta.len() > MAX_SCAN_FILE_BYTES {
            continue;
        }
        let Ok(src) = fs::read_to_string(&abs) else {
            continue;
        };
        let root = file_lang.ast_grep(&src);
        for m in root.root().find_all(&pattern) {
            let start = m.start_pos().line() + 1;
            let end = m.end_pos().line() + 1;
            let compact = m
                .text()
                .lines()
                .map(str::trim)
                .collect::<Vec<_>>()
                .join(" ");
            let snippet: String = compact.chars().take(240).collect();
            hits.push(AstHit {
                file_path: rel.clone(),
                line_start: start,
                line_end: end,
                snippet,
            });
            if hits.len() >= limit {
                break;
            }
        }
    }
    Ok(hits)
}

fn langs_compatible(query: SupportLang, file: SupportLang) -> bool {
    if query == file {
        return true;
    }
    matches!(
        (query, file),
        (
            SupportLang::TypeScript | SupportLang::Tsx | SupportLang::JavaScript,
            SupportLang::TypeScript | SupportLang::Tsx | SupportLang::JavaScript
        ) | (
            SupportLang::C | SupportLang::Cpp,
            SupportLang::C | SupportLang::Cpp
        )
    )
}
