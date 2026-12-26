use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;

use ast_grep_core::{Language, Node, tree_sitter::StrDoc};
use ast_grep_language::{LanguageExt, SupportLang};
use serde::{Deserialize, Serialize};

use crate::governance::confine_indexed;
use crate::surface::{DiffScope, is_in_submodule, is_low_priority_path};

const MAX_INDEX_FILE_BYTES: u64 = 512 * 1024;
const MAX_DEF_RESULTS: usize = 6;
const MAX_DEF_BODY_LINES: usize = 55;
const MAX_CALLER_RESULTS: usize = 40;
const MAX_OUTPUT_BYTES: usize = 16 * 1024;
/// A name defined in more files than this is too ambiguous to link two files.
const MAX_NEIGHBOR_DEF_FILES: usize = 3;

#[derive(Debug, Clone)]
pub struct SymbolDef {
    pub name: String,
    pub kind: String,
    pub file_path: String,
    pub line_start: usize,
    pub line_end: usize,
}

impl SymbolDef {
    pub(crate) fn is_function(&self) -> bool {
        matches!(self.kind.as_str(), "fn" | "method" | "export")
    }
}

#[derive(Debug, Clone)]
pub struct SymbolCall {
    pub callee: String,
    pub file_path: String,
    pub line: usize,
    pub enclosing: String,
    pub snippet: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FileFeatureStats {
    pub is_generated: bool,
    pub def_count: usize,
    pub fn_count: usize,
    pub class_count: usize,
    pub type_count: usize,
    pub macro_count: usize,
    pub state_var_count: usize,
    pub body_lines: usize,
    pub max_fn_lines: usize,
    pub calls_total: usize,
    pub unique_callees: usize,
    pub ext_calls: usize,
    pub unique_ext_callees: usize,
    pub rare_ext_callees: usize,
    pub cross_file_fanin: usize,
    pub cross_file_fanout: usize,
    pub uncalled_fns: usize,
    pub branch_nodes: usize,
}

/// Fast in-memory tree-sitter symbol definition, call-site, and structural ranking index
/// built once per run across all 15 supported languages.
#[derive(Debug, Default)]
pub struct SymbolIndex {
    defs_by_name: HashMap<String, Vec<SymbolDef>>,
    defs_by_file: HashMap<String, Vec<SymbolDef>>,
    calls_by_name: HashMap<String, Vec<SymbolCall>>,
    calls_per_file: HashMap<String, usize>,
    branches_per_file: HashMap<String, usize>,
    file_scores: HashMap<String, u64>,
    file_features: HashMap<String, FileFeatureStats>,
}

impl SymbolIndex {
    pub fn build(repo_root: &Path, files: &[String]) -> Self {
        Self::build_with_submodules(repo_root, files, &[])
    }

    pub fn build_with_submodules(
        repo_root: &Path,
        files: &[String],
        submodules: &[String],
    ) -> Self {
        let mut idx = Self::default();
        let mut generated_files: HashSet<String> = HashSet::new();
        let repo_has_cpp = files.iter().any(|f| {
            let l = f.to_ascii_lowercase();
            l.ends_with(".cpp") || l.ends_with(".cc") || l.ends_with(".cxx") || l.ends_with(".hpp")
        });

        for rel in files {
            let Some(lang) = resolve_lang(rel, repo_has_cpp) else {
                continue;
            };
            let Ok(abs) = confine_indexed(repo_root, rel) else {
                continue;
            };
            let Ok(meta) = fs::metadata(&abs) else {
                continue;
            };
            if meta.len() > MAX_INDEX_FILE_BYTES {
                continue;
            }
            let Ok(src) = fs::read_to_string(&abs) else {
                continue;
            };
            if is_minified_source(&src) {
                continue;
            }
            if is_generated_header(&src) {
                generated_files.insert(rel.clone());
            }
            let ast = lang.ast_grep(&src);
            let mut seen_calls: HashSet<(String, usize)> = HashSet::new();
            visit_node(ast.root(), rel, "<top>", &mut idx, &mut seen_calls);
        }

        // Compute structural file scores & feature stats from definitions, body spans,
        // calls, external-API density, branching, cross-file fan-in/fan-out, and uncalled entry points.
        let mut cross_file_fanin: HashMap<String, usize> = HashMap::new();
        let mut fanout_targets: HashMap<String, HashSet<String>> = HashMap::new();
        let mut file_unique_callees: HashMap<String, HashSet<String>> = HashMap::new();
        let mut file_ext_calls: HashMap<String, usize> = HashMap::new();
        let mut file_unique_ext: HashMap<String, HashSet<String>> = HashMap::new();
        let mut file_rare_ext: HashMap<String, HashSet<String>> = HashMap::new();
        let mut called_names: HashSet<String> = HashSet::new();
        for (callee_key, calls) in &idx.calls_by_name {
            called_names.insert(callee_key.clone());
            let total_freq = calls.len();
            if let Some(defs) = idx.defs_by_name.get(callee_key) {
                for d in defs {
                    let ext_callers = calls
                        .iter()
                        .filter(|c| c.file_path != d.file_path)
                        .count()
                        .min(25);
                    if ext_callers > 0 {
                        *cross_file_fanin.entry(d.file_path.clone()).or_insert(0) += ext_callers;
                    }
                }
                for c in calls {
                    file_unique_callees
                        .entry(c.file_path.clone())
                        .or_default()
                        .insert(callee_key.clone());
                    for d in defs {
                        if d.file_path != c.file_path {
                            fanout_targets
                                .entry(c.file_path.clone())
                                .or_default()
                                .insert(d.file_path.clone());
                        }
                    }
                }
            } else {
                for c in calls {
                    file_unique_callees
                        .entry(c.file_path.clone())
                        .or_default()
                        .insert(callee_key.clone());
                    *file_ext_calls.entry(c.file_path.clone()).or_insert(0) += 1;
                    file_unique_ext
                        .entry(c.file_path.clone())
                        .or_default()
                        .insert(callee_key.clone());
                    if total_freq <= 15 {
                        file_rare_ext
                            .entry(c.file_path.clone())
                            .or_default()
                            .insert(callee_key.clone());
                    }
                }
            }
        }

        for rel in files {
            let defs = idx.defs_by_file.get(rel).map(Vec::as_slice).unwrap_or(&[]);
            let calls = idx.calls_per_file.get(rel).copied().unwrap_or(0);
            if defs.is_empty() && calls == 0 {
                continue;
            }
            let def_count = defs.len() as u64;
            let fn_defs: Vec<&SymbolDef> = defs.iter().filter(|d| d.is_function()).collect();
            let raw_body_lines: usize = fn_defs
                .iter()
                .map(|d| d.line_end.saturating_sub(d.line_start) + 1)
                .sum();
            let max_fn_lines: usize = fn_defs
                .iter()
                .map(|d| d.line_end.saturating_sub(d.line_start) + 1)
                .max()
                .unwrap_or(0);
            let body_lines = (raw_body_lines as u64).min(1200);
            let raw_fanin = cross_file_fanin.get(rel).copied().unwrap_or(0);
            let fanin = raw_fanin.min(100) as u64;
            let raw_uncalled = fn_defs
                .iter()
                .filter(|d| !called_names.contains(&d.name.to_ascii_lowercase()))
                .count();
            let uncalled_defs = raw_uncalled.min(30) as u64;

            let mut score = def_count * 12
                + (calls as u64).min(200) * 3
                + fanin * 10
                + uncalled_defs * 15
                + body_lines;
            let is_gen = generated_files.contains(rel);
            if is_low_priority_path(rel) || is_in_submodule(rel, submodules) || is_gen {
                score = (score / 100).max(1);
            }
            idx.file_scores.insert(rel.clone(), score);
            idx.file_features.insert(
                rel.clone(),
                FileFeatureStats {
                    is_generated: is_gen,
                    def_count: defs.len(),
                    fn_count: fn_defs.len(),
                    class_count: defs.iter().filter(|d| d.kind == "class").count(),
                    type_count: defs.iter().filter(|d| d.kind == "type").count(),
                    macro_count: defs.iter().filter(|d| d.kind == "macro").count(),
                    state_var_count: defs.iter().filter(|d| d.kind == "state_var").count(),
                    body_lines: raw_body_lines,
                    max_fn_lines,
                    calls_total: calls,
                    unique_callees: file_unique_callees.get(rel).map(HashSet::len).unwrap_or(0),
                    ext_calls: file_ext_calls.get(rel).copied().unwrap_or(0),
                    unique_ext_callees: file_unique_ext.get(rel).map(HashSet::len).unwrap_or(0),
                    rare_ext_callees: file_rare_ext.get(rel).map(HashSet::len).unwrap_or(0),
                    cross_file_fanin: raw_fanin,
                    cross_file_fanout: fanout_targets.get(rel).map(HashSet::len).unwrap_or(0),
                    uncalled_fns: raw_uncalled,
                    branch_nodes: idx.branches_per_file.get(rel).copied().unwrap_or(0),
                },
            );
        }

        // Sort defs and callers with primary production files ahead of tests/submodules.
        let file_scores = &idx.file_scores;
        for list in idx.defs_by_name.values_mut() {
            list.sort_by(|a, b| {
                let low_a =
                    is_low_priority_path(&a.file_path) || is_in_submodule(&a.file_path, submodules);
                let low_b =
                    is_low_priority_path(&b.file_path) || is_in_submodule(&b.file_path, submodules);
                low_a
                    .cmp(&low_b)
                    .then_with(|| {
                        file_scores
                            .get(&b.file_path)
                            .copied()
                            .unwrap_or(0)
                            .cmp(&file_scores.get(&a.file_path).copied().unwrap_or(0))
                    })
                    .then_with(|| a.file_path.cmp(&b.file_path))
                    .then_with(|| a.line_start.cmp(&b.line_start))
            });
        }
        for list in idx.calls_by_name.values_mut() {
            list.sort_by(|a, b| {
                let low_a =
                    is_low_priority_path(&a.file_path) || is_in_submodule(&a.file_path, submodules);
                let low_b =
                    is_low_priority_path(&b.file_path) || is_in_submodule(&b.file_path, submodules);
                low_a
                    .cmp(&low_b)
                    .then_with(|| a.file_path.cmp(&b.file_path))
                    .then_with(|| a.line.cmp(&b.line))
            });
        }
        for list in idx.defs_by_file.values_mut() {
            list.sort_by_key(|d| (d.line_start, d.line_end));
        }
        idx
    }

    /// Resolves the changed files' direct callers and callees by symbol name.
    pub fn diff_scope(&self, changed: &[String]) -> DiffScope {
        let changed: HashSet<String> = changed.iter().cloned().collect();
        let mut neighbors = HashSet::new();
        for (name, calls) in &self.calls_by_name {
            let Some(defs) = self.defs_by_name.get(name) else {
                continue;
            };
            let def_files: HashSet<&String> = defs.iter().map(|d| &d.file_path).collect();
            if def_files.len() > MAX_NEIGHBOR_DEF_FILES {
                continue;
            }
            if def_files.iter().any(|f| changed.contains(*f)) {
                neighbors.extend(calls.iter().map(|c| c.file_path.clone()));
            } else if calls.iter().any(|c| changed.contains(&c.file_path)) {
                neighbors.extend(def_files.into_iter().cloned());
            }
        }
        neighbors.retain(|f| !changed.contains(f));
        DiffScope { changed, neighbors }
    }

    pub fn file_score(&self, rel: &str) -> u64 {
        self.file_scores.get(rel).copied().unwrap_or(0)
    }

    pub fn file_features(&self, rel: &str) -> FileFeatureStats {
        self.file_features.get(rel).cloned().unwrap_or_default()
    }

    /// Serializes deterministic tree-sitter structural features and score for `rel`
    /// as JSON for persistence in `assets.metadata` on each indexed `module` row.
    pub fn module_metadata_json(&self, rel: &str) -> Option<String> {
        let stats = self.file_features.get(rel)?;
        let structural_score = self.file_score(rel);
        Some(
            serde_json::json!({
                "structural_score": structural_score,
                "is_generated": stats.is_generated,
                "def_count": stats.def_count,
                "fn_count": stats.fn_count,
                "class_count": stats.class_count,
                "type_count": stats.type_count,
                "macro_count": stats.macro_count,
                "state_var_count": stats.state_var_count,
                "body_lines": stats.body_lines,
                "max_fn_lines": stats.max_fn_lines,
                "calls_total": stats.calls_total,
                "unique_callees": stats.unique_callees,
                "ext_calls": stats.ext_calls,
                "unique_ext_callees": stats.unique_ext_callees,
                "rare_ext_callees": stats.rare_ext_callees,
                "cross_file_fanin": stats.cross_file_fanin,
                "cross_file_fanout": stats.cross_file_fanout,
                "uncalled_fns": stats.uncalled_fns,
                "branch_nodes": stats.branch_nodes,
            })
            .to_string(),
        )
    }

    pub fn defs_in_file(&self, rel: &str) -> &[SymbolDef] {
        self.defs_by_file.get(rel).map(Vec::as_slice).unwrap_or(&[])
    }

    pub fn top_ranked_files(
        &self,
        files: &[String],
        submodules: &[String],
        limit: usize,
    ) -> Vec<String> {
        let mut ranked: Vec<(&String, bool, u64, usize)> = files
            .iter()
            .filter(|f| !is_low_priority_path(f) && !is_in_submodule(f, submodules))
            .map(|f| {
                let sc = self.file_score(f);
                (f, sc == 0, sc, f.matches('/').count())
            })
            .collect();
        ranked.sort_by(|a, b| {
            a.1.cmp(&b.1)
                .then_with(|| b.2.cmp(&a.2))
                .then_with(|| a.3.cmp(&b.3))
                .then_with(|| a.0.cmp(b.0))
        });
        ranked
            .into_iter()
            .take(limit)
            .map(|(f, _, _, _)| f.clone())
            .collect()
    }

    pub fn call_count(&self, symbol: &str) -> usize {
        let key = symbol.trim().trim_start_matches('.').to_ascii_lowercase();
        if key.is_empty() {
            return 0;
        }
        self.calls_by_name.get(&key).map(Vec::len).unwrap_or(0)
    }

    /// Call sites of this name, in any case.
    pub(crate) fn calls_to(&self, name: &str) -> &[SymbolCall] {
        let calls = self.calls_by_name.get(&name.to_ascii_lowercase());
        calls.map_or(&[], Vec::as_slice)
    }

    /// Every file's calls as (line, name of the function called), in line order. `a.b()` is
    /// indexed as both `b` and `a.b`; only the longer name is returned.
    pub(crate) fn calls_by_file(&self) -> HashMap<&str, Vec<(usize, &str)>> {
        let mut out: HashMap<&str, Vec<(usize, &str)>> = HashMap::new();
        for call in self.calls_by_name.values().flatten() {
            let calls = out.entry(&call.file_path).or_default();
            calls.push((call.line, &call.callee));
        }
        for calls in out.values_mut() {
            calls.sort_unstable();
            let tails: HashSet<(usize, &str)> = calls
                .iter()
                .filter_map(|(line, name)| Some((*line, name.rsplit_once('.')?.1)))
                .collect();
            calls.retain(|call| !tails.contains(call));
        }
        out
    }

    pub fn find_definitions(
        &self,
        symbol: &str,
        path_prefix: Option<&str>,
    ) -> (Vec<&SymbolDef>, usize, bool) {
        let q = symbol.trim().trim_start_matches('.');
        if q.is_empty() {
            return (Vec::new(), 0, false);
        }
        let prefix = path_prefix.unwrap_or("").trim().trim_start_matches('/');
        let matches_prefix = |d: &&SymbolDef| {
            prefix.is_empty() || d.file_path.starts_with(prefix) || d.file_path.contains(prefix)
        };

        let key = q.to_ascii_lowercase();
        let short_key = q
            .rsplit(['.', ':', '/'])
            .next()
            .unwrap_or(q)
            .to_ascii_lowercase();

        let mut out: Vec<&SymbolDef> = self
            .defs_by_name
            .get(&key)
            .map(|v| v.iter().filter(matches_prefix).collect())
            .unwrap_or_default();
        if out.is_empty() && short_key != key {
            out = self
                .defs_by_name
                .get(&short_key)
                .map(|v| v.iter().filter(matches_prefix).collect())
                .unwrap_or_default();
        }
        let mut fuzzy = false;
        if out.is_empty() && short_key.len() >= 3 {
            fuzzy = true;
            let mut keys: Vec<&String> = self
                .defs_by_name
                .keys()
                .filter(|k| k.contains(&short_key))
                .collect();
            keys.sort();
            for k in keys {
                if let Some(v) = self.defs_by_name.get(k) {
                    for d in v.iter().filter(matches_prefix) {
                        out.push(d);
                    }
                }
            }
        }
        let total = out.len();
        out.truncate(MAX_DEF_RESULTS);
        (out, total, fuzzy)
    }

    pub fn find_callers(
        &self,
        symbol: &str,
        path_prefix: Option<&str>,
    ) -> (Vec<&SymbolCall>, usize) {
        let q = symbol.trim().trim_start_matches('.');
        if q.is_empty() {
            return (Vec::new(), 0);
        }
        let prefix = path_prefix.unwrap_or("").trim().trim_start_matches('/');
        let matches_prefix = |c: &&SymbolCall| {
            prefix.is_empty() || c.file_path.starts_with(prefix) || c.file_path.contains(prefix)
        };

        let key = q.to_ascii_lowercase();
        let mut out: Vec<&SymbolCall> = self
            .calls_by_name
            .get(&key)
            .map(|v| v.iter().filter(matches_prefix).collect())
            .unwrap_or_default();
        if out.is_empty()
            && let Some((_, tail)) = key.rsplit_once(['.', ':'])
            && !tail.is_empty()
            && let Some(v) = self.calls_by_name.get(tail)
        {
            out = v.iter().filter(matches_prefix).collect();
        }
        let total = out.len();
        out.truncate(MAX_CALLER_RESULTS);
        (out, total)
    }

    pub fn format_definitions(
        &self,
        repo_root: &Path,
        symbol: &str,
        path_prefix: Option<&str>,
    ) -> String {
        let (defs, total, fuzzy) = self.find_definitions(symbol, path_prefix);
        if defs.is_empty() {
            return format!("No AST symbol definitions found for '{symbol}'.");
        }
        let mut out = String::new();
        if fuzzy {
            out.push_str(&format!(
                "[no exact match for '{symbol}'; showing {} of {total} fuzzy substring matches]\n",
                defs.len()
            ));
        } else if total > defs.len() {
            out.push_str(&format!(
                "[showing {} of {total} definitions for '{symbol}'; pass path_prefix to narrow]\n",
                defs.len()
            ));
        }
        for d in defs {
            let header = format!(
                "=== [{}] {} ({}:{}-{}) ===\n",
                d.kind, d.name, d.file_path, d.line_start, d.line_end
            );
            if out.len() + header.len() > MAX_OUTPUT_BYTES {
                out.push_str("[truncated]");
                break;
            }
            out.push_str(&header);
            if let Ok(abs) = confine_indexed(repo_root, &d.file_path)
                && let Ok(text) = fs::read_to_string(&abs)
            {
                let lines: Vec<&str> = text.lines().collect();
                let start = d.line_start.saturating_sub(1).min(lines.len());
                let end = d
                    .line_end
                    .min(d.line_start.saturating_add(MAX_DEF_BODY_LINES - 1))
                    .min(lines.len());
                for (i, line) in lines[start..end].iter().enumerate() {
                    let row = format!("{}: {line}\n", start + i + 1);
                    if out.len() + row.len() > MAX_OUTPUT_BYTES {
                        out.push_str("[truncated]\n");
                        return out;
                    }
                    out.push_str(&row);
                }
                if d.line_end > end {
                    out.push_str(&format!(
                        "... ({} more lines; use read_file to inspect the rest)\n",
                        d.line_end - end
                    ));
                }
            }
        }
        out.trim_end().to_owned()
    }

    pub fn format_callers(&self, symbol: &str, path_prefix: Option<&str>) -> String {
        let (calls, total) = self.find_callers(symbol, path_prefix);
        if calls.is_empty() {
            return format!("No AST call sites found for '{symbol}'.");
        }
        let mut out = String::new();
        if total > calls.len() {
            out.push_str(&format!(
                "[showing {} of {total} call sites for '{symbol}'; pass path_prefix to inspect more]\n",
                calls.len()
            ));
        }
        for c in calls {
            let line = format!(
                "{}:{} (in {}): {}\n",
                c.file_path, c.line, c.enclosing, c.snippet
            );
            if out.len() + line.len() > MAX_OUTPUT_BYTES {
                out.push_str("[truncated]");
                break;
            }
            out.push_str(&line);
        }
        out.trim_end().to_owned()
    }
}

fn resolve_lang(rel: &str, repo_has_cpp: bool) -> Option<SupportLang> {
    if repo_has_cpp && rel.to_ascii_lowercase().ends_with(".h") {
        return Some(SupportLang::Cpp);
    }
    SupportLang::from_path(rel)
}

/// True for paths in a language the symbol index parses (no markup or data formats).
pub(crate) fn is_code_file(rel: &str) -> bool {
    resolve_lang(rel, false).is_some()
}

fn is_minified_source(src: &str) -> bool {
    let mut lines = 0usize;
    let mut max_line = 0usize;
    for line in src.lines() {
        lines += 1;
        if line.len() > max_line {
            max_line = line.len();
        }
    }
    lines == 0 || src.len() / lines > 240 || max_line > 2_000
}

fn is_generated_header(src: &str) -> bool {
    for line in src.lines().take(12) {
        let low = line.to_ascii_lowercase();
        if low.contains("do not edit")
            || low.contains("code generated")
            || low.contains("auto-generated")
            || low.contains("autogenerated")
            || low.contains("@generated")
            || low.contains("automatically generated")
        {
            return true;
        }
    }
    false
}

fn visit_node(
    node: Node<'_, StrDoc<SupportLang>>,
    file_path: &str,
    enclosing: &str,
    idx: &mut SymbolIndex,
    seen_calls: &mut HashSet<(String, usize)>,
) {
    let kind = node.kind();
    let mut next_enclosing = enclosing.to_owned();

    if let Some((def_name, def_kind)) = extract_definition(&node, &kind) {
        let start = node.start_pos().line() + 1;
        let end = node.end_pos().line() + 1;
        let def = SymbolDef {
            name: def_name.clone(),
            kind: def_kind.to_owned(),
            file_path: file_path.to_owned(),
            line_start: start,
            line_end: end,
        };
        idx.defs_by_name
            .entry(def_name.to_ascii_lowercase())
            .or_default()
            .push(def.clone());
        idx.defs_by_file
            .entry(file_path.to_owned())
            .or_default()
            .push(def);
        if matches!(def_kind, "fn" | "method" | "export" | "class") {
            next_enclosing = def_name;
        }
    }

    if matches!(
        kind.as_ref(),
        "if_statement"
            | "if_expression"
            | "switch_statement"
            | "match_expression"
            | "for_statement"
            | "for_in_statement"
            | "while_statement"
            | "conditional_expression"
            | "try_statement"
            | "catch_clause"
    ) {
        *idx.branches_per_file
            .entry(file_path.to_owned())
            .or_insert(0) += 1;
    }

    if matches!(
        kind.as_ref(),
        "call_expression"
            | "call"
            | "method_invocation"
            | "member_call_expression"
            | "scoped_call_expression"
            | "function_call_expression"
            | "invocation_expression"
            | "object_creation_expression"
            | "new_expression"
            | "modifier_invocation"
            | "macro_invocation"
    ) {
        let line = node.start_pos().line() + 1;
        let snippet = compact_snippet(&node.text(), 200);
        let callees = extract_callees(&node, &kind);
        if !callees.is_empty() {
            *idx.calls_per_file.entry(file_path.to_owned()).or_insert(0) += 1;
        }
        for callee in callees {
            let key = callee.to_ascii_lowercase();
            if seen_calls.insert((key.clone(), line)) {
                idx.calls_by_name.entry(key).or_default().push(SymbolCall {
                    callee,
                    file_path: file_path.to_owned(),
                    line,
                    enclosing: next_enclosing.clone(),
                    snippet: snippet.clone(),
                });
            }
        }
    }

    for child in node.children() {
        visit_node(child, file_path, &next_enclosing, idx, seen_calls);
    }
}

fn extract_definition(
    node: &Node<'_, StrDoc<SupportLang>>,
    kind: &str,
) -> Option<(String, &'static str)> {
    match kind {
        "function_declaration"
        | "function_definition"
        | "function_item"
        | "generator_function_declaration" => {
            if let Some(n) = node.field("name") {
                let name = n.text().trim().to_owned();
                return is_valid_ident(&name).then_some((name, "fn"));
            }
            if let Some(decl) = node.field("declarator")
                && let Some(name) = extract_c_declarator_name(&decl)
            {
                return Some((name, "fn"));
            }
            None
        }
        "method_definition" | "method_declaration" | "method" | "modifier_definition" => {
            let name = node.field("name")?.text().trim().to_owned();
            is_valid_ident(&name).then_some((name, "method"))
        }
        "class_declaration"
        | "class_definition"
        | "class_specifier"
        | "class"
        | "contract_declaration"
        | "library_declaration" => {
            let name = node.field("name")?.text().trim().to_owned();
            is_valid_ident(&name).then_some((name, "class"))
        }
        "struct_item"
        | "struct_declaration"
        | "struct_specifier"
        | "enum_item"
        | "trait_item"
        | "interface_declaration"
        | "type_alias_declaration"
        | "type_spec" => {
            let name = node.field("name")?.text().trim().to_owned();
            is_valid_ident(&name).then_some((name, "type"))
        }
        "type_definition" => {
            let decl = node.field("declarator")?;
            let name = extract_c_declarator_name(&decl)?;
            Some((name, "type"))
        }
        "preproc_def" | "preproc_function_def" => {
            let name = node.field("name")?.text().trim().to_owned();
            is_valid_ident(&name).then_some((name, "macro"))
        }
        "state_variable_declaration" => {
            let name = node.field("name")?.text().trim().to_owned();
            is_valid_ident(&name).then_some((name, "state"))
        }
        "variable_declarator" => {
            let val = node.field("value")?;
            let vk = val.kind();
            if matches!(
                vk.as_ref(),
                "arrow_function" | "function_expression" | "function" | "class"
            ) {
                let name = node.field("name")?.text().trim().to_owned();
                return is_valid_ident(&name).then_some((name, "fn"));
            }
            None
        }
        "assignment_expression" => {
            let right = node.field("right")?;
            let rk = right.kind();
            if matches!(
                rk.as_ref(),
                "arrow_function" | "function_expression" | "function" | "call_expression"
            ) {
                let left = node.field("left")?;
                let raw = left.text().trim().to_owned();
                if let Some(prop) = raw.strip_prefix("exports.")
                    && is_valid_ident(prop)
                {
                    return Some((prop.to_owned(), "export"));
                }
                if let Some(prop) = raw.strip_prefix("module.exports.")
                    && is_valid_ident(prop)
                {
                    return Some((prop.to_owned(), "export"));
                }
            }
            None
        }
        "pair" => {
            let val = node.field("value")?;
            if matches!(
                val.kind().as_ref(),
                "arrow_function" | "function_expression" | "function"
            ) {
                let key = node
                    .field("key")?
                    .text()
                    .trim()
                    .trim_matches(['"', '\''])
                    .to_owned();
                return is_valid_ident(&key).then_some((key, "method"));
            }
            None
        }
        _ => None,
    }
}

fn extract_callees(node: &Node<'_, StrDoc<SupportLang>>, kind: &str) -> Vec<String> {
    let target = match kind {
        "new_expression" => node.field("constructor"),
        "object_creation_expression" => node.field("type").or_else(|| node.field("constructor")),
        "modifier_invocation" => node.children().next(),
        "macro_invocation" => node.field("macro"),
        "method_invocation" | "member_call_expression" | "scoped_call_expression" => {
            node.field("name").or_else(|| node.field("function"))
        }
        _ => node
            .field("function")
            .or_else(|| node.field("method"))
            .or_else(|| node.field("name"))
            .or_else(|| node.children().next()),
    };
    let Some(t) = target else {
        return Vec::new();
    };
    let raw_full = t.text().trim().to_owned();
    // Unwrap Solidity call options (`addr.call{value: x}` -> `addr.call`) and generic args (`foo<T>` -> `foo`).
    let raw = raw_full
        .split(['{', '<'])
        .next()
        .unwrap_or(&raw_full)
        .trim()
        .to_owned();
    if raw.is_empty() || raw.len() > 80 || raw.contains('\n') {
        return Vec::new();
    }
    let mut out = Vec::new();
    let cleaned = raw.trim_start_matches("this.").trim_start_matches("self.");
    if let Some(tail) = cleaned.rsplit(['.', ':', '>']).next()
        && is_valid_ident(tail)
    {
        out.push(tail.to_owned());
    }
    let parts: Vec<&str> = cleaned.split('.').filter(|p| !p.is_empty()).collect();
    if parts.len() >= 2 {
        let pair = format!("{}.{}", parts[parts.len() - 2], parts[parts.len() - 1]);
        if pair.len() <= 64 && !out.contains(&pair) {
            out.push(pair);
        }
    }
    out
}

fn extract_c_declarator_name(node: &Node<'_, StrDoc<SupportLang>>) -> Option<String> {
    let mut cur = node.clone();
    for _ in 0..8 {
        let k = cur.kind();
        if matches!(
            k.as_ref(),
            "identifier" | "field_identifier" | "qualified_identifier" | "type_identifier"
        ) {
            let raw = cur.text().trim().to_owned();
            let tail = raw.rsplit("::").next().unwrap_or(&raw).trim().to_owned();
            return is_valid_ident(&tail).then_some(tail);
        }
        if let Some(inner) = cur.field("declarator") {
            cur = inner;
        } else {
            break;
        }
    }
    None
}

fn is_valid_ident(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
}

fn compact_snippet(text: &str, max_chars: usize) -> String {
    let flat = text.lines().map(str::trim).collect::<Vec<_>>().join(" ");
    let mut chars = flat.chars();
    let taken: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{taken}...")
    } else {
        taken
    }
}

/// Names the function or route that encloses a line range, such as
/// `Vault.withdraw` or `get /admin/users`. Empty when the range belongs to no
/// single function or route, or the language is not supported.
pub fn enclosing_scope(rel: &str, src: &str, line_start: usize, line_end: usize) -> String {
    let Some(lang) = resolve_lang(rel, true) else {
        return String::new();
    };
    if src.len() as u64 > MAX_INDEX_FILE_BYTES || is_minified_source(src) {
        return String::new();
    }
    let mut scopes = Vec::new();
    collect_scopes(lang.ast_grep(src).root(), "", false, &mut scopes);
    let mut best: Option<&(String, usize, usize)> = None;
    for s in &scopes {
        if s.1 <= line_start && s.2 >= line_end && best.is_none_or(|b| s.2 - s.1 <= b.2 - b.1) {
            best = Some(s);
        }
    }
    if let Some((name, _, _)) = best {
        return name.clone();
    }
    // The range may start above the function, on a comment or an attribute. That is
    // still one function, unless the range also touches a second one.
    let mut touched = scopes
        .iter()
        .filter(|s| s.1 <= line_end && s.2 >= line_start);
    match touched.next() {
        Some(outer) if touched.all(|s| s.1 >= outer.1 && s.2 <= outer.2) => outer.0.clone(),
        _ => String::new(),
    }
}

fn collect_scopes(
    node: Node<'_, StrDoc<SupportLang>>,
    parent: &str,
    in_callable: bool,
    out: &mut Vec<(String, usize, usize)>,
) {
    let kind = node.kind();
    let found = match extract_definition(&node, &kind) {
        Some((name, "fn" | "method" | "export")) => Some((name, true)),
        Some((name, "class")) => Some((name, false)),
        Some(_) => None,
        None => extract_unindexed_scope(&node, &kind, in_callable),
    };
    let mut scope = parent.to_owned();
    let mut callable = in_callable;
    if let Some((name, is_callable)) = found {
        let full = if parent.is_empty() {
            name
        } else {
            format!("{parent}.{name}")
        };
        if is_callable {
            let (start, end) = (node.start_pos().line() + 1, node.end_pos().line() + 1);
            out.push((full.clone(), start, end));
        }
        // A decorated definition names its child, which adds the name itself.
        if kind != "decorated_definition" {
            scope = full;
            callable |= is_callable;
        }
    }
    for child in node.children() {
        collect_scopes(child, &scope, callable, out);
    }
}

/// Scopes that matter for finding identity but are not symbols anyone looks up:
/// route registrations, wrapped handlers, constructors, and default exports.
fn extract_unindexed_scope(
    node: &Node<'_, StrDoc<SupportLang>>,
    kind: &str,
    in_callable: bool,
) -> Option<(String, bool)> {
    let is_fn = |n: &Node<'_, StrDoc<SupportLang>>| {
        matches!(
            n.kind().as_ref(),
            "arrow_function" | "function_expression" | "function"
        )
    };
    match kind {
        "decorated_definition" => {
            let inner = node.field("definition")?;
            let (name, def_kind) = extract_definition(&inner, &inner.kind())?;
            Some((name, def_kind == "fn"))
        }
        "impl_item" => Some((compact_snippet(&node.field("type")?.text(), 80), false)),
        "constructor_declaration" | "constructor_definition" => {
            Some(("constructor".to_owned(), true))
        }
        "fallback_receive_definition" => Some(("receive".to_owned(), true)),
        "variable_declarator" if !in_callable => {
            let value = node.field("value")?;
            let wraps_fn = value.field("arguments")?.children().any(|a| is_fn(&a));
            let name = node.field("name")?.text().trim().to_owned();
            (wraps_fn && is_valid_ident(&name)).then_some((name, true))
        }
        "assignment_expression" => (node.field("left")?.text() == "module.exports"
            && is_fn(&node.field("right")?))
        .then(|| ("module.exports".to_owned(), true)),
        "export_statement" => is_fn(&node.field("value")?).then(|| ("default".to_owned(), true)),
        "call_expression"
        | "call"
        | "method_invocation"
        | "member_call_expression"
        | "scoped_call_expression" => {
            let callee = node
                .field("function")
                .or_else(|| node.field("name"))
                .or_else(|| node.field("method"))?
                .text()
                .to_ascii_lowercase();
            let verb = callee.rsplit(['.', ':', '>']).next()?.trim();
            if !matches!(
                verb,
                "get"
                    | "post"
                    | "put"
                    | "patch"
                    | "delete"
                    | "head"
                    | "options"
                    | "all"
                    | "any"
                    | "use"
                    | "match"
                    | "route"
                    | "handle"
                    | "handlefunc"
            ) {
                return None;
            }
            let args = node.field("arguments")?;
            let mut named = args.children().filter(|a| a.is_named());
            let first = named.next()?.text().trim().to_owned();
            let path = first.trim_matches(['"', '\'', '`']);
            let is_route = path.len() < first.len()
                && path.contains('/')
                && path.len() <= 120
                && !path.contains('\n')
                && (named.next().is_some() || node.field("block").is_some());
            is_route.then(|| (format!("{verb} {path}"), true))
        }
        _ => None,
    }
}
