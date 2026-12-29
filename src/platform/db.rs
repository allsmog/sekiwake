use std::fs::{self, File, TryLockError};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use rusqlite::{Connection, Transaction, TransactionBehavior, params};

use crate::platform::blobs;

const INIT_SQL: &str = include_str!("../../migrations/0001_init.sql");

/// Ordered schema upgrades applied after `INIT_SQL`. `PRAGMA user_version` counts the
/// steps a database already has, so only ever append here. A CHECK list cannot be
/// altered in place: its step has to rebuild the table (foreign keys are off meanwhile).
const UPGRADES: &[fn(&Connection) -> rusqlite::Result<()>] =
    &[add_run_cache_columns, add_run_cost_column, add_lines_read];

/// `stop_reason` of a run whose process ended before the run finished.
pub(crate) const INTERRUPTED_REASON: &str = "interrupted: the process ended before this run finished; token counts cover finished model calls only";

/// Shared SQLite database handle and content-addressed blob root.
#[derive(Clone, Debug)]
pub struct Store {
    conn: Arc<Mutex<Connection>>,
    blob_root: PathBuf,
    spill_root: PathBuf,
}

pub(crate) struct RunLock(File);

impl Drop for RunLock {
    fn drop(&mut self) {
        // A copied handle can keep the lock alive after this file closes.
        let _ = self.0.unlock();
    }
}

impl Store {
    pub fn open(data_dir: &Path) -> Result<Self, String> {
        create_private_dir(data_dir)
            .map_err(|e| format!("cannot create data dir {}: {e}", data_dir.display()))?;
        let db_path = data_dir.join("sekiwake.db");
        restrict_to_owner(&db_path);
        let mut conn = Connection::open(&db_path)
            .map_err(|e| format!("cannot open database {}: {e}", db_path.display()))?;
        // Several processes can share this database. Taking the write lock when a transaction
        // begins makes it wait its turn instead of failing at its first write.
        conn.set_transaction_behavior(TransactionBehavior::Immediate);
        conn.execute_batch("PRAGMA busy_timeout = 5000;")
            .map_err(|e| format!("cannot set busy_timeout on {}: {e}", db_path.display()))?;
        upgrade_schema(&conn).map_err(|e| {
            format!(
                "cannot upgrade database {}: {e}. It was left unchanged; pass --data-dir to use another folder",
                db_path.display()
            )
        })?;
        restrict_to_owner(&db_path);
        if let Err(e) = settle_dead_runs(&conn) {
            eprintln!("warning: could not mark interrupted runs as stopped: {e}");
        }
        restrict_to_owner(&db_path);
        let blob_root = data_dir.join("blobs");
        let spill_root = data_dir.join("spill");
        for dir in [&blob_root, &spill_root] {
            create_private_dir(dir)
                .map_err(|e| format!("cannot create evidence dir {}: {e}", dir.display()))?;
            // Earlier releases left these open to other users.
            #[cfg(unix)]
            let _ = fs::set_permissions(dir, std::os::unix::fs::PermissionsExt::from_mode(0o700));
        }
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

    /// Runs `f` in one transaction: every write lands, or none does.
    pub fn with_tx<T>(
        &self,
        f: impl FnOnce(&Transaction<'_>) -> Result<T, String>,
    ) -> Result<T, String> {
        self.with_conn(|conn| {
            let tx = conn
                .unchecked_transaction()
                .map_err(|e| format!("begin transaction failed: {e}"))?;
            let out = f(&tx)?;
            tx.commit()
                .map_err(|e| format!("commit transaction failed: {e}"))?;
            Ok(out)
        })
    }

    /// Keep one owner while a run is active. Explicit unlock covers copied handles.
    /// If the process dies, the system releases the lock when the last handle closes.
    pub(crate) fn lock_run(&self, run_id: i64) -> Result<RunLock, TryLockError> {
        let path = self.spill_root.join(format!("run_{run_id}.lock"));
        let mut options = File::options();
        let file = options.create(true).read(true).append(true).open(path);
        let file = file.map_err(TryLockError::Error)?;
        file.try_lock()?;
        Ok(RunLock(file))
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

/// Creates a folder that only its owner can enter. One that exists keeps its mode, because
/// `--data-dir` can name a folder that holds other things.
fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.recursive(true).create(dir)
}

/// The database holds findings and proof logins, so only its owner may read it,
/// including any SQLite WAL/SHM sidecar files. A file system without modes is left alone.
fn restrict_to_owner(db_path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let _ = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(db_path);
        let _ = fs::set_permissions(db_path, fs::Permissions::from_mode(0o600));
        for suffix in ["-wal", "-shm"] {
            let mut sidecar = db_path.as_os_str().to_os_string();
            sidecar.push(suffix);
            let sidecar_path = PathBuf::from(sidecar);
            if fs::symlink_metadata(&sidecar_path).is_ok_and(|m| m.file_type().is_file()) {
                let _ = fs::set_permissions(&sidecar_path, fs::Permissions::from_mode(0o600));
            }
        }
    }
    #[cfg(not(unix))]
    let _ = db_path;
}

fn upgrade_schema(conn: &Connection) -> Result<(), String> {
    let sql = |e: rusqlite::Error| e.to_string();
    let latest = UPGRADES.len();
    let read_version = |c: &Connection| {
        c.query_row("PRAGMA user_version", [], |r| r.get::<_, u32>(0))
            .map(|v| v as usize)
            .map_err(sql)
    };
    let version = read_version(conn)?;
    if version > latest {
        return Err(format!(
            "it has schema version {version} and this release reads up to {latest}, so update sekiwake"
        ));
    }
    conn.execute_batch("PRAGMA journal_mode = WAL; PRAGMA foreign_keys = OFF;")
        .map_err(sql)?;
    if version < latest {
        let tx = conn.unchecked_transaction().map_err(sql)?;
        // Read again under the write lock: another process may have just upgraded it.
        let version = read_version(&tx)?;
        if version == 0 {
            tx.execute_batch(INIT_SQL).map_err(sql)?;
        }
        for (done, step) in UPGRADES.iter().enumerate().skip(version) {
            step(&tx).map_err(|e| format!("step {} failed: {e}", done + 1))?;
            tx.pragma_update(None, "user_version", (done + 1) as i64)
                .map_err(sql)?;
        }
        tx.commit().map_err(sql)?;
    }
    conn.execute_batch("PRAGMA foreign_keys = ON;").map_err(sql)
}

/// Databases older than v0.1.0 lack these. Their rows stay NULL (unknown), not a made-up 0.
fn add_run_cache_columns(conn: &Connection) -> rusqlite::Result<()> {
    for column in ["cache_read_tokens", "cache_write_tokens"] {
        let present: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info('runs') WHERE name = ?1)",
            [column],
            |r| r.get(0),
        )?;
        if !present {
            conn.execute_batch(&format!("ALTER TABLE runs ADD COLUMN {column} INTEGER"))?;
        }
    }
    Ok(())
}

/// NULL means the cost is unknown: an older run, or a model with no verified price.
fn add_run_cost_column(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch("ALTER TABLE runs ADD COLUMN cost_usd REAL")
}

/// Line ranges of a module that a node was actually shown. Coverage is derived from these, so
/// runs from before this table show no lines read.
fn add_lines_read(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        "CREATE TABLE lines_read (
             node_id    INTEGER NOT NULL REFERENCES exploration_nodes(id) ON DELETE CASCADE,
             asset_id   INTEGER NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
             line_start INTEGER NOT NULL,
             line_end   INTEGER NOT NULL,
             PRIMARY KEY (node_id, asset_id, line_start, line_end)
         );
         CREATE INDEX idx_lines_read_asset ON lines_read(asset_id);",
    )
}

/// Settles runs whose process is gone. A live run renews `last_heartbeat_at` on its goal
/// node every 15 seconds, so 90 seconds of silence is six missed beats. Runs from releases
/// without a heartbeat get an hour without activity, since their process may still be alive.
fn settle_dead_runs(conn: &Connection) -> rusqlite::Result<()> {
    let dead: Vec<i64> = conn
        .prepare(
            "SELECT id FROM (
                 SELECT r.id, r.created_at,
                        (SELECT MAX(last_heartbeat_at) FROM exploration_nodes
                         WHERE run_id = r.id AND kind = 'goal') AS beat,
                        (SELECT MAX(created_at) FROM activity WHERE run_id = r.id) AS active
                 FROM runs r WHERE r.status = 'running')
             WHERE CASE WHEN beat IS NOT NULL
                 THEN beat < strftime('%Y-%m-%dT%H:%M:%fZ','now','-90 seconds')
                 ELSE COALESCE(active, created_at) < strftime('%Y-%m-%dT%H:%M:%fZ','now','-1 hour')
             END",
        )?
        .query_map([], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    for run_id in dead {
        let tx = conn.unchecked_transaction()?;
        settle_interrupted_run(&tx, run_id)?;
        tx.commit()?;
    }
    Ok(())
}

/// Marks a run that never finished as stopped, along with the intents it was working on.
/// A finished run is left alone. `finished_at` is the last sign of life.
pub(crate) fn settle_interrupted_run(conn: &Connection, run_id: i64) -> rusqlite::Result<()> {
    let settled = conn.execute(
        "UPDATE runs SET status = 'stopped', stop_reason = ?2,
             finished_at = COALESCE(
                 (SELECT MAX(last_heartbeat_at) FROM exploration_nodes WHERE run_id = ?1 AND kind = 'goal'),
                 (SELECT MAX(created_at) FROM activity WHERE run_id = ?1),
                 created_at)
         WHERE id = ?1 AND status = 'running'",
        params![run_id, INTERRUPTED_REASON],
    )?;
    if settled > 0 {
        conn.execute(
            "UPDATE exploration_nodes
             SET state = 'stopped', updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now')
             WHERE run_id = ?1 AND kind = 'intent' AND state = 'running'",
            [run_id],
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn run_lock_ends_with_the_owner_even_if_a_handle_is_copied() {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap();
        let path = std::env::temp_dir().join(format!(
            "sekiwake-lock-{}-{}",
            std::process::id(),
            now.as_nanos()
        ));
        let store = Store::open(&path).unwrap();
        let other = Store::open(&path).unwrap();
        let first = store.lock_run(1).unwrap();
        let copy = first.0.try_clone().unwrap();
        assert!(matches!(other.lock_run(1), Err(TryLockError::WouldBlock)));
        drop(first);
        let second = other
            .lock_run(1)
            .expect("a finished review must release its run immediately");
        drop(copy);
        assert!(matches!(store.lock_run(1), Err(TryLockError::WouldBlock)));
        drop(second);
        drop(store.lock_run(1).unwrap());
        drop((store, other));
        fs::remove_dir_all(path).unwrap();
    }
}
