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

/// `confine_path` for a path taken from the file index. The index holds no symlinks,
/// so a path that now goes through one was swapped after indexing and is refused.
pub fn confine_indexed(repo_root: &Path, rel: &str) -> Result<PathBuf, String> {
    let abs = confine_path(repo_root, rel)?;
    if abs != confine_path(repo_root, "")?.join(rel) {
        return Err(format!("{rel} is a symbolic link"));
    }
    Ok(abs)
}
