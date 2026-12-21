use std::path::{Path, PathBuf};

/// Resolves `rel` strictly inside `repo_root`, rejecting path traversal and
/// symlink escapes outside the target repository.
pub fn confine_path(repo_root: &Path, rel: &str) -> Result<PathBuf, String> {
    let canonical_root = repo_root
        .canonicalize()
        .map_err(|e| format!("cannot resolve repo root {}: {e}", repo_root.display()))?;
    let trimmed = rel.trim().trim_start_matches('/');
    if trimmed.is_empty() {
        return Ok(canonical_root);
    }
    let candidate = canonical_root.join(trimmed);
    let canonical = candidate
        .canonicalize()
        .map_err(|e| format!("cannot open {trimmed}: {e}"))?;
    if !canonical.starts_with(&canonical_root) {
        return Err(format!("path escapes repository root: {rel}"));
    }
    Ok(canonical)
}
