use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use sha2::{Digest, Sha256};

static BLOB_SEQ: AtomicU64 = AtomicU64::new(1);

/// Writes bytes to `blobs/<hh>/<sha256>.bin` atomically and returns (sha256, len).
/// Uses a per-write unique temporary filename so concurrent workers saving identical
/// evidence never collide on rename.
pub fn put_blob(blob_root: &Path, bytes: &[u8]) -> Result<(String, i64), String> {
    let hash = hex_sha256(bytes);
    let dir = blob_root.join(&hash[..2]);
    fs::create_dir_all(&dir).map_err(|e| format!("cannot create blob shard: {e}"))?;
    let dest = dir.join(format!("{hash}.bin"));
    if !dest.exists() {
        let seq = BLOB_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = dir.join(format!("{hash}.{}.{seq}.tmp", std::process::id()));
        fs::write(&tmp, bytes).map_err(|e| format!("cannot stage blob: {e}"))?;
        if let Err(err) = fs::rename(&tmp, &dest) {
            let _ = fs::remove_file(&tmp);
            if !dest.exists() {
                return Err(format!("cannot commit blob: {err}"));
            }
        }
    }
    Ok((hash, bytes.len() as i64))
}

pub fn blob_path(blob_root: &Path, sha256: &str) -> PathBuf {
    blob_root.join(&sha256[..2]).join(format!("{sha256}.bin"))
}

static SPILL_SEQ: AtomicU64 = AtomicU64::new(1);

/// Persists oversized tool output into `<spill_root>/run_<run_id>/<tool>_<seq>.txt`
/// so agents never silently lose the tail of large search results.
pub fn write_spill(
    spill_root: &Path,
    run_id: i64,
    tool_name: &str,
    content: &str,
) -> Result<String, String> {
    let safe_tool: String = tool_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let seq = SPILL_SEQ.fetch_add(1, Ordering::Relaxed);
    let file_name = format!("{safe_tool}_{}_{seq}.txt", std::process::id());
    let run_dir = spill_root.join(format!("run_{run_id}"));
    fs::create_dir_all(&run_dir).map_err(|e| format!("cannot create spill dir: {e}"))?;
    let dest = run_dir.join(&file_name);
    fs::write(&dest, content.as_bytes()).map_err(|e| format!("cannot write spill file: {e}"))?;
    Ok(file_name)
}

/// Reads a strictly confined spill file by basename for `run_id`.
pub fn read_spill(spill_root: &Path, run_id: i64, name: &str) -> Result<String, String> {
    let trimmed = name.trim();
    if trimmed.is_empty()
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains("..")
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
    {
        return Err(format!("invalid spill file name '{name}'"));
    }
    let path = spill_root.join(format!("run_{run_id}")).join(trimmed);
    fs::read_to_string(&path).map_err(|e| format!("cannot read spill '{trimmed}': {e}"))
}

pub fn hex_sha256(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}
