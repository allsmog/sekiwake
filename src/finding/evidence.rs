use std::fs;
use std::path::Path;

use crate::governance::{confine_path, redact_file_lines};
use crate::platform::{Store, hex_sha256};
use crate::surface::enclosing_scope;

pub(crate) struct CodeEvidence {
    pub snap_id: String,
    pub norm_path: String,
    pub line_start: usize,
    pub line_end: usize,
    pub blob_sha: String,
    pub blob_len: i64,
    /// Enclosing function or route, empty when there is no single one.
    pub scope: String,
}

/// Reads the exact line range from inside `repo_root` and writes it to the
/// content-addressed SHA-256 blob store so findings keep immutable proof.
pub(crate) fn snapshot_code_slice(
    store: &Store,
    repo_root: &Path,
    file_path: &str,
    line_start: i64,
    line_end: i64,
) -> Result<CodeEvidence, String> {
    let norm_path = file_path.trim().trim_start_matches('/').to_owned();
    let abs_path = confine_path(repo_root, &norm_path)?;
    let source = fs::read_to_string(&abs_path)
        .map_err(|e| format!("cannot read evidence file {norm_path}: {e}"))?;
    let lines: Vec<&str> = source.lines().collect();
    if lines.is_empty() {
        return Err(format!("evidence file {norm_path} is empty"));
    }
    if line_start < 1 || (line_start as usize) > lines.len() {
        return Err(format!(
            "invalid line_start {line_start} for {norm_path} (file has {} lines)",
            lines.len()
        ));
    }
    if line_end < line_start || (line_end as usize) > lines.len() {
        return Err(format!(
            "invalid line_end {line_end} for {norm_path} (must be between {line_start} and {})",
            lines.len()
        ));
    }
    let start = line_start as usize;
    let end = line_end as usize;
    let slice = lines[start - 1..end].join("\n");
    if slice.trim().is_empty() {
        return Err(format!(
            "evidence slice {norm_path}:{start}-{end} is empty or whitespace-only"
        ));
    }

    let stored = redact_file_lines(&norm_path, &slice);
    let (blob_sha, blob_len) = store.put_blob(stored.as_bytes())?;
    let snap_id =
        hex_sha256(format!("{norm_path}:{start}:{end}:{blob_sha}").as_bytes())[..24].to_owned();

    let scope = enclosing_scope(&norm_path, &source, start, end);

    Ok(CodeEvidence {
        snap_id,
        norm_path,
        line_start: start,
        line_end: end,
        blob_sha,
        blob_len,
        scope,
    })
}
