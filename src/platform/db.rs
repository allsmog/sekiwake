use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use rusqlite::Connection;

use crate::platform::blobs;

const INIT_SQL: &str = include_str!("../../migrations/0001_init.sql");

/// Shared SQLite database handle and content-addressed blob root.
#[derive(Clone)]
pub struct Store {
    conn: Arc<Mutex<Connection>>,
    blob_root: PathBuf,
    spill_root: PathBuf,
}

impl Store {
    pub fn open(data_dir: &Path) -> Result<Self, String> {
        fs::create_dir_all(data_dir)
            .map_err(|e| format!("cannot create data dir {}: {e}", data_dir.display()))?;
        let db_path = data_dir.join("sekiwake.db");
        let conn = Connection::open(&db_path)
            .map_err(|e| format!("cannot open database {}: {e}", db_path.display()))?;
        conn.execute_batch(INIT_SQL)
            .map_err(|e| format!("database migration failed: {e}"))?;
        // Safe additive upgrade for databases created before 4-bucket cache columns on `runs`.
        // Keep migrated historical rows NULL (unknown/unmeasured) rather than fabricating 0.
        for stmt in [
            "ALTER TABLE runs ADD COLUMN cache_read_tokens INTEGER",
            "ALTER TABLE runs ADD COLUMN cache_write_tokens INTEGER",
        ] {
            let _ = conn.execute(stmt, []);
        }
        let blob_root = data_dir.join("blobs");
        fs::create_dir_all(&blob_root)
            .map_err(|e| format!("cannot create blob dir {}: {e}", blob_root.display()))?;
        let spill_root = data_dir.join("spill");
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            blob_root,
            spill_root,
        })
    }

    pub fn with_conn<T>(
        &self,
        f: impl FnOnce(&Connection) -> Result<T, String>,
    ) -> Result<T, String> {
        let guard = self
            .conn
            .lock()
            .map_err(|_| "database lock poisoned".to_owned())?;
        f(&guard)
    }

    pub fn put_blob(&self, bytes: &[u8]) -> Result<(String, i64), String> {
        blobs::put_blob(&self.blob_root, bytes)
    }

    pub fn blob_path(&self, sha256: &str) -> PathBuf {
        blobs::blob_path(&self.blob_root, sha256)
    }

    pub fn write_spill(
        &self,
        run_id: i64,
        tool_name: &str,
        content: &str,
    ) -> Result<String, String> {
        blobs::write_spill(&self.spill_root, run_id, tool_name, content)
    }

    pub fn read_spill(&self, run_id: i64, name: &str) -> Result<String, String> {
        blobs::read_spill(&self.spill_root, run_id, name)
    }
}
