mod blobs;
mod db;

use std::path::PathBuf;

pub use blobs::hex_sha256;
pub use db::Store;
pub(crate) use db::{INTERRUPTED_REASON, RunLock, settle_interrupted_run};

pub fn default_data_dir() -> Result<PathBuf, String> {
    if let Ok(dir) = std::env::var("SEKIWAKE_HOME")
        && !dir.trim().is_empty()
    {
        return Ok(PathBuf::from(dir));
    }
    let home = std::env::var("HOME")
        .map_err(|_| "HOME is not set; pass --data-dir or set SEKIWAKE_HOME".to_owned())?;
    Ok(PathBuf::from(home).join(".sekiwake"))
}
