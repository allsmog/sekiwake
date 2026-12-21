mod ast;
mod codeql;
mod indexer;
mod repo;
mod symbols;

use serde::Serialize;

pub use ast::ast_search;
pub use codeql::{
    CodeqlFlowHit, CodeqlSinkSpec, parse_codeql_csv, render_taint_query, run_codeql_taint_sinks,
    select_sinks_by_specificity,
};
pub use indexer::{discover_submodule_prefixes, index_repo, is_in_submodule, is_low_priority_path};
pub use repo::{
    coverage_counts, dir_coverage_summary_ranked, hub_files_summary, hub_files_summary_ranked,
    mark_file_audited, record_asset, unread_code_files, untested_assets,
};
pub use symbols::{FileFeatureStats, SymbolCall, SymbolDef, SymbolIndex};

#[derive(Debug, Clone)]
pub struct IndexedRepo {
    pub target_id: i64,
    pub repo_asset_id: i64,
    pub files: Vec<String>,
    pub submodules: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct CoverageCounts {
    pub entry_points_audited: usize,
    pub entry_points_total: usize,
    pub modules_audited: usize,
    pub modules_total: usize,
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
