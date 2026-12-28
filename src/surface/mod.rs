mod ast;
mod codeql;
mod indexer;
mod repo;
mod symbols;

use std::collections::{BTreeMap, HashSet};
use std::fmt;

use serde::Serialize;

pub use ast::ast_search;
pub use codeql::{
    CodeqlFlowHit, CodeqlSinkSpec, parse_codeql_csv, render_taint_query, run_codeql_taint_sinks,
    select_sinks_by_specificity,
};
pub(crate) use indexer::find_git_dir;
pub use indexer::{discover_submodule_prefixes, index_repo, is_in_submodule, is_low_priority_path};
pub(crate) use repo::unread_counter;
pub use repo::{
    UnreadFile, coverage_counts, dir_coverage_summary_ranked, hub_files_summary,
    hub_files_summary_ranked, lines_read_total, mark_lines_read, record_asset,
    save_module_features, unread_code_files, untested_assets,
};
pub use symbols::{FileFeatureStats, SymbolCall, SymbolDef, SymbolIndex, enclosing_scope};

#[derive(Debug, Clone)]
pub struct IndexedRepo {
    pub target_id: i64,
    pub repo_asset_id: i64,
    pub files: Vec<String>,
    pub submodules: Vec<String>,
    /// Fingerprint of each readable text file, to see later which ones changed.
    pub hashes: BTreeMap<String, String>,
    /// One line per kind of file the index left out because of a cap.
    pub skipped: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct CoverageCounts {
    pub entry_points_audited: usize,
    pub entry_points_total: usize,
    /// Code files with every line read, and with only some lines read.
    pub modules_audited: usize,
    pub modules_in_part: usize,
    pub modules_total: usize,
    pub lines_read: usize,
    pub lines_total: usize,
}

impl fmt::Display for CoverageCounts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "read: {}/{} code files in full, {} in part ({}/{} lines) | recorded surfaces read: {}/{}",
            self.modules_audited,
            self.modules_total,
            self.modules_in_part,
            self.lines_read,
            self.lines_total,
            self.entry_points_audited,
            self.entry_points_total
        )
    }
}

/// Files a `--diff` review covers: the changed files, plus the files that call into
/// them or that they call.
#[derive(Debug, Clone, Default)]
pub struct DiffScope {
    pub changed: HashSet<String>,
    pub neighbors: HashSet<String>,
}

impl DiffScope {
    pub fn contains(&self, path: &str) -> bool {
        self.changed.contains(path) || self.neighbors.contains(path)
    }
}

#[derive(Debug, Clone)]
pub struct UntestedAsset {
    pub kind: String,
    pub name: String,
    pub file_path: String,
    pub line_start: i64,
}

#[derive(Debug, Clone)]
pub struct AstHit {
    pub file_path: String,
    pub line_start: usize,
    pub line_end: usize,
    pub snippet: String,
}

pub struct AssetObservation<'a> {
    pub target_id: i64,
    pub run_id: i64,
    pub kind: &'a str,
    pub name: &'a str,
    pub file_path: &'a str,
    pub line_start: Option<i64>,
    pub method: &'a str,
    pub url: &'a str,
}
