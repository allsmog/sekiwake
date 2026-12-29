use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{RecvTimeoutError, Sender, channel};
use std::thread::JoinHandle;
use std::time::Duration;

use rusqlite::{Connection, OptionalExtension, params};

use crate::finding::{FindingRecord, class_key, list_findings};
use crate::governance::redact_secrets;
use crate::investigation::sweep::CandidateBug;
use crate::investigation::{IntentTask, LiveHandle, START_NEW, TokenUsage, tell_user};
use crate::platform::{INTERRUPTED_REASON, RunLock, Store, settle_interrupted_run};
use crate::surface::{
    SymbolIndex, dir_coverage_summary_ranked, find_git_dir, hub_files_summary_ranked,
};

/// Normalizes an intent direction summary by lowercasing, collapsing digits,
/// and stripping punctuation so semantically identical rewordings match.
fn normalize_direction(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut prev_space = true;
    for ch in s.chars() {
        let low = ch.to_ascii_lowercase();
        if low.is_ascii_alphabetic() {
            out.push(low);
            prev_space = false;
        } else if !prev_space {
            out.push(' ');
            prev_space = true;
        }
    }
    out.trim().to_owned()
}

fn direction_words(norm: &str) -> HashSet<&str> {
    norm.split_whitespace().filter(|w| w.len() >= 3).collect()
}

fn parse_scope_paths(raw: &str) -> Vec<String> {
    raw.split(|c: char| c == ',' || c == ';' || c.is_whitespace())
        .map(|p| {
            p.trim()
                .trim_start_matches("./")
                .trim_start_matches('/')
                .trim_end_matches('/')
                .to_ascii_lowercase()
        })
        .filter(|p| !p.is_empty())
        .collect()
}

fn scopes_overlap(a: &[String], b: &[String]) -> bool {
    a.iter().any(|pa| {
        b.iter().any(|pb| {
            pa == pb
                || (pa.len() < pb.len() && pb.starts_with(pa) && pb.as_bytes()[pa.len()] == b'/')
                || (pb.len() < pa.len() && pa.starts_with(pb) && pa.as_bytes()[pb.len()] == b'/')
        })
    })
}

/// Semantic duplicate-intent check:
/// returns the existing in-flight intent ID if the candidate duplicates an
/// `open`, `running`, or `paused` intent on overlapping scope (or identically
/// worded scopeless direction). Distinct scopes never false-reject.
pub fn find_semantic_duplicate_intent(
    summary: &str,
    scope_paths: &str,
    in_flight: &[(i64, String, String)],
) -> Option<i64> {
    let cand_norm = normalize_direction(summary);
    if cand_norm.is_empty() {
        return None;
    }
    let cand_words = direction_words(&cand_norm);
    let cand_scopes = parse_scope_paths(scope_paths);

    for (id, ex_summary, ex_scope) in in_flight {
        let ex_norm = normalize_direction(ex_summary);
        if ex_norm.is_empty() {
            continue;
        }
        let ex_scopes = parse_scope_paths(ex_scope);
        let both_scopeless = cand_scopes.is_empty() && ex_scopes.is_empty();
        let has_scope_overlap = !cand_scopes.is_empty()
            && !ex_scopes.is_empty()
            && scopes_overlap(&cand_scopes, &ex_scopes);

        if both_scopeless {
            if cand_norm == ex_norm {
                return Some(*id);
            }
            continue;
        }
        if !has_scope_overlap {
            continue;
        }
        if cand_norm == ex_norm {
            return Some(*id);
        }
        let ex_words = direction_words(&ex_norm);
        if !cand_words.is_empty() && !ex_words.is_empty() {
            let inter = cand_words.intersection(&ex_words).count();
            let union = cand_words.union(&ex_words).count();
            let min_len = cand_words.len().min(ex_words.len());
            let jaccard = inter as f64 / union.max(1) as f64;
            let overlap = inter as f64 / min_len.max(1) as f64;
            if jaccard >= 0.60 || (inter >= 3 && overlap >= 0.75) {
                return Some(*id);
            }
        }
    }
    None
}

/// Where a run starts: at the beginning, or where an earlier process stopped.
#[derive(Default)]
pub(crate) struct RunStart {
    pub run_id: i64,
    pub goal_node_id: i64,
    /// Held while the run goes. A file system without locks leaves a new run without one.
    pub lock: Option<RunLock>,
    pub has_threat_model: bool,
    /// Planning rounds that have at least one check.
    pub rounds: usize,
    pub planning_done: bool,
    /// Checks of these rounds that did not finish.
    pub unfinished: Vec<IntentTask>,
    pub usage: TokenUsage,
    pub cost_usd: Option<f64>,
    pub changed_files: usize,
}

/// `begin` says what the run was started with, for a later `--continue`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn init_run_graph(
    store: &Store,
    target_id: i64,
    repo_asset_id: i64,
    goal: &str,
    model_id: &str,
    provider: &str,
    limit_turns: u64,
    begin: &str,
) -> Result<RunStart, String> {
    store.with_tx(|conn| {
        let target_sql = "SELECT repo_path FROM targets WHERE id = ?1";
        let repo_path: String = conn
            .query_row(target_sql, [target_id], |r| r.get(0))
            .map_err(|e| format!("read target path failed: {e}"))?;
        conn.execute(
            "INSERT INTO runs(target_id, goal, model, provider, limit_turns, commit_sha)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                target_id,
                goal,
                model_id,
                provider,
                limit_turns as i64,
                head_commit(Path::new(&repo_path)).unwrap_or_default()
            ],
        )
        .map_err(|e| format!("insert run failed: {e}"))?;
        let run_id = conn.last_insert_rowid();

        conn.execute(
            "INSERT INTO exploration_nodes(run_id, kind, state, owner, payload) VALUES (?1, 'begin', 'open', 'core', ?2)",
            params![run_id, begin],
        )
        .map_err(|e| format!("insert begin node failed: {e}"))?;
        let begin_id = conn.last_insert_rowid();

        let goal_payload = serde_json::json!({ "goal": goal }).to_string();
        conn.execute(
            "INSERT INTO exploration_nodes(run_id, kind, state, owner, payload, last_heartbeat_at)
             VALUES (?1, 'goal', 'open', 'planner', ?2, strftime('%Y-%m-%dT%H:%M:%fZ','now'))",
            params![run_id, goal_payload],
        )
        .map_err(|e| format!("insert goal node failed: {e}"))?;
        let goal_id = conn.last_insert_rowid();

        conn.execute(
            "INSERT INTO exploration_edges(run_id, src_id, dst_id, rel) VALUES (?1, ?2, ?3, 'spawns')",
            params![run_id, begin_id, goal_id],
        )
        .map_err(|e| format!("insert begin->goal edge failed: {e}"))?;

        conn.execute(
            "INSERT OR IGNORE INTO exploration_anchors(node_id, asset_id) VALUES (?1, ?2)",
            params![goal_id, repo_asset_id],
        )
        .map_err(|e| format!("insert goal anchor failed: {e}"))?;

        Ok(RunStart {
            run_id,
            goal_node_id: goal_id,
            // Taken before the commit, so no other process ever sees this run without its lock.
            lock: store.lock_run(run_id).ok(),
            ..RunStart::default()
        })
    })
}

/// A saved run that `--continue` could go on with.
pub(crate) struct SavedRun {
    pub id: i64,
    pub repo_path: String,
    pub goal: String,
    /// `None` when an older release made the run.
    pub method: Option<String>,
}

/// The run with that number, or else the newest one of the repository, first among those with
/// the same `method` and, if one was typed, the same `goal`.
pub(crate) fn find_saved_run(
    store: &Store,
    named: Option<i64>,
    repo_path: &str,
    method: &str,
    goal: Option<&str>,
) -> Result<Option<SavedRun>, String> {
    store.with_conn(|conn| {
        conn.query_row(
            "SELECT r.id, t.repo_path, r.goal, json_extract(b.payload, '$.method')
             FROM runs r JOIN targets t ON t.id = r.target_id
             LEFT JOIN exploration_nodes b ON b.run_id = r.id AND b.kind = 'begin'
             WHERE r.id = ?1 OR (?1 IS NULL AND t.repo_path = ?2)
             ORDER BY json_extract(b.payload, '$.method') IS ?3 DESC,
                      r.goal IS COALESCE(?4, r.goal) DESC, r.id DESC LIMIT 1",
            params![named, repo_path, method, goal],
            |r| {
                Ok(SavedRun {
                    id: r.get(0)?,
                    repo_path: r.get(1)?,
                    goal: r.get(2)?,
                    method: r.get(3)?,
                })
            },
        )
        .optional()
        .map_err(|e| format!("find saved run failed: {e}"))
    })
}

pub(super) fn ensure_unfinished(conn: &Connection, id: i64) -> Result<(), String> {
    let sql = "SELECT status = 'completed' FROM runs WHERE id = ?1";
    let done = conn
        .query_row(sql, [id], |r| r.get(0))
        .map_err(|e| format!("cannot read run #{id}: {e}"))?;
    if done {
        return Err(format!(
            "run #{id} is complete, so there is nothing to continue. See it with `sekiwake open {id}`, or {START_NEW}"
        ));
    }
    Ok(())
}

/// Sets a run back to running. What finished stays. What `settle_run` counts as lost, and what
/// belongs to files that changed since, is open again. The caller holds the run's lock.
pub(crate) fn reopen_run(
    store: &Store,
    run_id: i64,
    lock: RunLock,
    hashes: &BTreeMap<String, String>,
    limit_turns: u64,
    begin: &str,
) -> Result<RunStart, String> {
    let sql = |e: rusqlite::Error| format!("continue run #{run_id} failed: {e}");
    store.with_tx(|conn| {
        ensure_unfinished(conn, run_id)?;
        settle_interrupted_run(conn, run_id).map_err(sql)?;
        let begin_sql = "SELECT payload FROM exploration_nodes WHERE run_id = ?1 AND kind = 'begin'";
        let before: String = conn.query_row(begin_sql, [run_id], |r| r.get(0)).map_err(sql)?;
        let before: serde_json::Value = serde_json::from_str(&before).map_err(|e| e.to_string())?;
        let read_before = before["files"].as_object().into_iter().flatten();
        let changed: Vec<&String> = read_before
            .filter(|(path, hash)| hashes.get(*path).map(String::as_str) != hash.as_str())
            .map(|(path, _)| path)
            .collect();
        let changed_list = serde_json::json!(changed).to_string();
        // Findings stay, and so do candidates that wait for a check, which reads the new code.
        for forget in [
            "DELETE FROM exploration_anchors WHERE
                 node_id IN (SELECT id FROM exploration_nodes WHERE run_id = ?1 AND kind <> 'finding')
                 AND asset_id IN (SELECT id FROM assets WHERE file_path IN (SELECT value FROM json_each(?2)))",
            "DELETE FROM lines_read WHERE
                 node_id IN (SELECT id FROM exploration_nodes WHERE run_id = ?1)
                 AND asset_id IN (SELECT id FROM assets WHERE file_path IN (SELECT value FROM json_each(?2)))",
            "DELETE FROM exploration_nodes WHERE run_id = ?1
                 AND (kind = 'fact' OR (kind = 'hint' AND state = 'consumed'))
                 AND json_extract(payload, '$.file_path') IN (SELECT value FROM json_each(?2))",
        ] {
            conn.execute(forget, params![run_id, changed_list])
                .map_err(sql)?;
        }

        // A worker that ended by itself left a `worker_stop` row without a tool or an error.
        let mut st = conn
            .prepare(
                "SELECT n.id, json_extract(n.payload, '$.summary'),
                        json_extract(n.payload, '$.scope_paths'),
                        json_extract(n.payload, '$.rationale')
                 FROM exploration_nodes n
                 WHERE n.run_id = ?1 AND n.kind = 'intent' AND n.state NOT IN ('done','deleted')
                   AND json_extract(n.payload, '$.norm_key') NOT LIKE 'verify:%'
                   AND NOT EXISTS (SELECT 1 FROM activity a WHERE a.node_id = n.id
                                   AND a.kind = 'worker_stop' AND a.tool = '' AND a.is_error = 0)
                 ORDER BY n.id",
            )
            .map_err(sql)?;
        let unfinished: Vec<IntentTask> = st
            .query_map([run_id], |r| {
                Ok(IntentTask {
                    node_id: r.get(0)?,
                    summary: r.get(1)?,
                    scope_paths: r.get(2)?,
                    rationale: r.get(3)?,
                })
            })
            .and_then(Iterator::collect)
            .map_err(sql)?;
        for check in &unfinished {
            // Nobody drew a conclusion from what it read.
            for redo in [
                "DELETE FROM exploration_anchors WHERE node_id = ?1",
                "DELETE FROM lines_read WHERE node_id = ?1",
                "UPDATE exploration_nodes SET state = 'open' WHERE id = ?1",
            ] {
                conn.execute(redo, [check.node_id]).map_err(sql)?;
            }
        }
        // Their candidates still wait, and are grouped into new checks.
        conn.execute(
            "UPDATE exploration_nodes SET state = 'deleted'
             WHERE run_id = ?1 AND kind = 'intent' AND state <> 'done'
               AND json_extract(payload, '$.norm_key') LIKE 'verify:%'",
            [run_id],
        )
        .map_err(sql)?;

        let files = changed.len();
        conn.execute(
            "INSERT INTO activity(run_id, node_id, worker, kind, summary, metadata)
             SELECT r.id, g.id, 'core', 'continued', ?2, json_object('paused_secs',
                 CAST((julianday('now') - julianday(r.finished_at)) * 86400 AS INTEGER))
             FROM runs r JOIN exploration_nodes g ON g.run_id = r.id AND g.kind = 'goal'
             WHERE r.id = ?1",
            params![run_id, format!("{files} file(s) changed since the run last started")],
        )
        .map_err(sql)?;
        // Status and heartbeat change together, so no other command takes this run for dead.
        conn.execute(
            "UPDATE runs SET status = 'running', stop_reason = '', finished_at = NULL,
                 limit_turns = ?2 WHERE id = ?1",
            params![run_id, limit_turns as i64],
        )
        .map_err(sql)?;
        conn.execute(
            "UPDATE exploration_nodes SET last_heartbeat_at = strftime('%Y-%m-%dT%H:%M:%fZ','now')
             WHERE run_id = ?1 AND kind = 'goal'",
            [run_id],
        )
        .map_err(sql)?;
        conn.execute(
            "UPDATE exploration_nodes SET payload = ?2 WHERE run_id = ?1 AND kind = 'begin'",
            params![run_id, begin],
        )
        .map_err(sql)?;
        conn.query_row(
            "SELECT g.id,
                    EXISTS(SELECT 1 FROM exploration_nodes WHERE run_id = r.id
                           AND kind = 'digest' AND state = 'active'),
                    COALESCE((SELECT MAX(json_extract(payload, '$.round')) FROM exploration_nodes
                              WHERE run_id = r.id AND kind = 'intent'), 0),
                    EXISTS(SELECT 1 FROM activity WHERE run_id = r.id AND kind = 'planning_done'),
                    r.input_tokens, r.output_tokens, r.cache_read_tokens, r.cache_write_tokens,
                    r.cost_usd
             FROM runs r JOIN exploration_nodes g ON g.run_id = r.id AND g.kind = 'goal'
             WHERE r.id = ?1",
            [run_id],
            |r| {
                let tokens = |i| Ok::<_, rusqlite::Error>(r.get::<_, i64>(i)?.max(0) as u64);
                Ok(RunStart {
                    run_id,
                    goal_node_id: r.get(0)?,
                    lock: Some(lock),
                    has_threat_model: r.get(1)?,
                    rounds: r.get::<_, i64>(2)? as usize,
                    planning_done: r.get(3)?,
                    unfinished,
                    usage: TokenUsage {
                        input_tokens: tokens(4)?,
                        output_tokens: tokens(5)?,
                        cache_read_tokens: tokens(6)?,
                        cache_write_tokens: tokens(7)?,
                    },
                    cost_usd: r.get(8)?,
                    changed_files: files,
                })
            },
        )
        .map_err(sql)
    })
}

/// Findings without a finished attempt at this kind of proof, which is `live` or `twin`.
pub(crate) fn untried_findings(
    store: &Store,
    run_id: i64,
    proof: &str,
    live: &Option<LiveHandle>,
) -> Result<Vec<FindingRecord>, String> {
    let tried: HashSet<String> = store.with_conn(|conn| {
        conn.prepare("SELECT worker FROM activity WHERE run_id = ?1 AND kind = ?2 AND is_error = 0")
            .and_then(|mut st| {
                st.query_map(params![run_id, format!("{proof}_verify_stop")], |r| {
                    r.get(0)
                })?
                .collect()
            })
            .map_err(|e| format!("query proof attempts failed: {e}"))
    })?;
    let mut findings = list_findings(store, run_id)?;
    let all = findings.len();
    findings.retain(|f| !tried.contains(&format!("{proof}-verify-{}", f.id)));
    let done = all - findings.len();
    if done > 0 {
        let msg = format!(
            "{done} finding(s) already had a {proof} proof attempt and get no new one. `sekiwake verify {run_id}` tries them again"
        );
        tell_user(live, &msg);
    }
    Ok(findings)
}

/// Writes the totals of a run in progress. `spend` is read under the store lock, so a slower
/// writer cannot put back older totals. A NULL cost means a model used in the run has no
/// verified price.
pub(crate) fn save_run_spend(
    store: &Store,
    run_id: i64,
    spend: impl FnOnce() -> (TokenUsage, Option<f64>),
) -> Result<(), String> {
    store.with_conn(|conn| {
        let (usage, cost_usd) = spend();
        conn.execute(
            "UPDATE runs
             SET input_tokens = ?2, output_tokens = ?3, cache_read_tokens = ?4,
                 cache_write_tokens = ?5, cost_usd = ?6
             WHERE id = ?1 AND status = 'running'",
            params![
                run_id,
                usage.input_tokens as i64,
                usage.output_tokens as i64,
                usage.cache_read_tokens as i64,
                usage.cache_write_tokens as i64,
                cost_usd
            ],
        )
        .map_err(|e| format!("save run spend failed: {e}"))?;
        Ok(())
    })
}

/// Commit checked out at `repo_path`, read straight from the .git files because the target
/// is untrusted and running git would honor its config. `None` when there is no readable commit.
fn head_commit(repo_path: &Path) -> Option<String> {
    let read = |p: PathBuf| {
        let meta = fs::metadata(&p).ok()?;
        (meta.is_file() && meta.len() < 64 << 20)
            .then(|| fs::read_to_string(p).ok())
            .flatten()
    };
    let (_, git_dir) = find_git_dir(repo_path)?;
    let head = read(git_dir.join("HEAD"))?;
    let commit = match head.trim().strip_prefix("ref:").map(str::trim) {
        None => head.trim().to_owned(),
        Some(name) if !name.starts_with("refs/") || name.contains("..") => return None,
        Some(name) => {
            let common = match read(git_dir.join("commondir")) {
                Some(rel) => git_dir.join(rel.trim()),
                None => git_dir,
            };
            match read(common.join(name)) {
                Some(sha) => sha.trim().to_owned(),
                None => read(common.join("packed-refs"))?
                    .lines()
                    .filter_map(|l| l.split_once(' '))
                    .find(|(_, r)| *r == name)?
                    .0
                    .to_owned(),
            }
        }
    };
    (matches!(commit.len(), 40 | 64) && commit.bytes().all(|b| b.is_ascii_hexdigit()))
        .then_some(commit)
}

const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(15);

/// Tells other processes that this run is alive, from a thread so that long blocking work
/// cannot starve it. Dropping it before `finish_run` settles the run as interrupted.
pub(crate) struct RunHeartbeat {
    store: Store,
    run_id: i64,
    stop: Option<Sender<()>>,
    thread: Option<JoinHandle<()>>,
}

impl RunHeartbeat {
    pub(crate) fn start(store: &Store, run_id: i64, goal_node_id: i64) -> Self {
        Self::every(HEARTBEAT_INTERVAL, store, run_id, goal_node_id)
    }

    fn every(interval: Duration, store: &Store, run_id: i64, goal_node_id: i64) -> Self {
        let (stop, stopped) = channel();
        let beat_store = store.clone();
        let thread = std::thread::spawn(move || {
            while stopped.recv_timeout(interval) == Err(RecvTimeoutError::Timeout) {
                // A busy database is retried at the next beat.
                let _ = beat(&beat_store, run_id, goal_node_id);
            }
        });
        Self {
            store: store.clone(),
            run_id,
            stop: Some(stop),
            thread: Some(thread),
        }
    }
}

impl Drop for RunHeartbeat {
    fn drop(&mut self) {
        drop(self.stop.take());
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        let _ = self
            .store
            .with_tx(|conn| settle_interrupted_run(conn, self.run_id).map_err(|e| e.to_string()));
    }
}

fn beat(store: &Store, run_id: i64, goal_node_id: i64) -> Result<(), String> {
    store.with_tx(|conn| {
        conn.execute(
            "UPDATE exploration_nodes SET last_heartbeat_at = strftime('%Y-%m-%dT%H:%M:%fZ','now')
             WHERE id = ?1",
            [goal_node_id],
        )
        .map_err(|e| e.to_string())?;
        // The machine may have slept long enough for another process to settle this run.
        conn.execute(
            "UPDATE runs SET status = 'running', stop_reason = '', finished_at = NULL
             WHERE id = ?1 AND status = 'stopped' AND stop_reason = ?2",
            params![run_id, INTERRUPTED_REASON],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    })
}

pub(crate) fn finish_run(
    store: &Store,
    run_id: i64,
    goal_node_id: i64,
    status: &str,
    stop_reason: &str,
    usage: TokenUsage,
) -> Result<(), String> {
    store.with_tx(|conn| {
        conn.execute(
            "UPDATE runs
             SET status = ?1, stop_reason = ?2,
                 input_tokens = ?3, output_tokens = ?4,
                 cache_read_tokens = ?5, cache_write_tokens = ?6,
                 finished_at = strftime('%Y-%m-%dT%H:%M:%fZ','now')
             WHERE id = ?7",
            params![
                status,
                stop_reason,
                usage.input_tokens as i64,
                usage.output_tokens as i64,
                usage.cache_read_tokens as i64,
                usage.cache_write_tokens as i64,
                run_id
            ],
        )
        .map_err(|e| format!("update run failed: {e}"))?;
        // A worker that crashed could not settle its own intent.
        conn.execute(
            "UPDATE exploration_nodes
             SET state = 'stopped', updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now')
             WHERE run_id = ?1 AND kind = 'intent' AND state = 'running'",
            [run_id],
        )
        .map_err(|e| format!("settle intents failed: {e}"))?;
        if status == "completed" {
            conn.execute(
                "UPDATE exploration_nodes SET state = 'met', completed_at = strftime('%Y-%m-%dT%H:%M:%fZ','now')
                 WHERE id = ?1",
                params![goal_node_id],
            )
            .map_err(|e| format!("update goal node failed: {e}"))?;
        }
        Ok(())
    })
}

/// How a finished run is reported: its status, and the one message the user sees
/// when work was lost.
pub(crate) struct RunOutcome {
    pub status: &'static str,
    pub message: Option<String>,
}

/// Errors and gaps from before a run went on no longer count, because that work is open again.
const THIS_PART: &str = "id > COALESCE((SELECT MAX(id) FROM activity
     WHERE run_id = ?1 AND kind = 'continued'), 0)";

pub(crate) const RETRY_HINT: &str =
    "Check the API key, model name, and provider status, then run the same command again.";

/// How every message about a run that stopped early ends.
pub(crate) const KEPT_HINT: &str =
    "Findings recorded so far are kept. Run the same command with --continue to go on.";

/// Records that a whole step of the run failed, so `settle_run` counts it.
pub(crate) fn log_step_error(store: &Store, run_id: i64, goal_node_id: i64, step: &str, err: &str) {
    let _ = log_activity(
        store,
        run_id,
        goal_node_id,
        "core",
        "step_error",
        step,
        "",
        true,
        err,
    );
}

/// Ends a run whose workers have all returned. The status comes from the recorded
/// work: `completed` only when nothing was lost, `failed` when work was lost and
/// nothing usable came out, `partial` otherwise.
pub(crate) fn settle_run(
    store: &Store,
    run_id: i64,
    goal_node_id: i64,
    stop_reason: &str,
    limit: Option<&str>,
    usage: TokenUsage,
) -> Result<RunOutcome, String> {
    let (lost, nothing_worked, first_error) = store.with_conn(|conn| {
        // A worker that died without reporting back is still marked running.
        conn.execute(
            "UPDATE exploration_nodes SET state = 'blocked'
             WHERE run_id = ?1 AND kind = 'intent' AND state = 'running'",
            [run_id],
        )
        .map_err(|e| format!("settle intents failed: {e}"))?;
        let count = |sql: &str| -> Result<i64, String> {
            conn.query_row(sql, [run_id], |r| r.get(0))
                .map_err(|e| format!("count run work failed: {e}"))
        };
        let intents =
            "SELECT COUNT(*) FROM exploration_nodes WHERE run_id = ?1 AND kind = 'intent'";
        let blocked = count(&format!("{intents} AND state = 'blocked'"))?;
        let unstarted = count(&format!("{intents} AND state = 'open'"))?;
        let worked = count(&format!("{intents} AND state IN ('done','exhausted')"))?;
        let batches = "SELECT COUNT(*) FROM activity WHERE run_id = ?1 AND kind = 'sweep_batch'";
        let swept = count(&format!("{batches} AND is_error = 0"))?;
        let unswept = count(&format!("{batches} AND is_error = 1 AND {THIS_PART}"))?;
        let findings = count("SELECT COUNT(*) FROM findings WHERE run_id = ?1")?;

        let mut lost = Vec::new();
        if blocked > 0 {
            lost.push(format!("{blocked} of {} checks failed", blocked + worked));
        }
        let timed_out = count(&format!(
            "SELECT COUNT(*) FROM activity WHERE run_id = ?1 AND kind = 'worker_stop'
               AND tool = 'time_limit' AND {THIS_PART}"
        ))?;
        if timed_out > 0 {
            lost.push(format!(
                "{timed_out} of {} checks ran out of time",
                blocked + worked
            ));
        }
        if unswept > 0 {
            lost.push(format!(
                "{unswept} of {} sweep batches failed",
                unswept + swept
            ));
        }
        let mut st = conn
            .prepare(&format!(
                "SELECT DISTINCT CASE kind WHEN 'planner_error' THEN 'planning'
                                           ELSE tool END
                 FROM activity
                 WHERE run_id = ?1 AND is_error = 1 AND {THIS_PART}
                   AND kind IN ('step_error','planner_error')"
            ))
            .map_err(|e| format!("query failed steps failed: {e}"))?;
        let steps = st
            .query_map([run_id], |r| r.get::<_, String>(0))
            .map_err(|e| format!("map failed steps failed: {e}"))?;
        lost.extend(steps.flatten().map(|step| format!("{step} failed")));
        if unstarted > 0 {
            lost.push(format!("{unstarted} planned checks never started"));
        }
        let first_error: Option<String> = conn
            .query_row(
                &format!(
                    "SELECT detail FROM activity
                     WHERE run_id = ?1 AND is_error = 1 AND {THIS_PART}
                       AND kind IN ('worker_error','worker_stop','sweep_batch','step_error',
                                    'planner_error')
                     ORDER BY id LIMIT 1"
                ),
                [run_id],
                |r| r.get(0),
            )
            .ok();
        let nothing_worked = blocked + unswept > 0 && worked + swept + findings == 0;
        Ok((lost, nothing_worked, first_error))
    })?;

    let limit_hit = stop_reason == "budget_exhausted";
    let limit = limit.unwrap_or("the limit was reached");
    if lost.is_empty() && !limit_hit {
        finish_run(store, run_id, goal_node_id, "completed", stop_reason, usage)?;
        return Ok(RunOutcome {
            status: "completed",
            message: None,
        });
    }
    let mut what = lost.join(", ");
    if let Some(err) = &first_error {
        let short: String = err.chars().take(300).collect();
        what.push_str(&format!(" (first error: {short})"));
    }
    let (status, saved_reason, message) = if nothing_worked {
        let message = format!("run #{run_id} produced no results: {what}. {RETRY_HINT}");
        ("failed", message.clone(), message)
    } else {
        let (saved_reason, why) = match (limit_hit, what.is_empty()) {
            (true, true) => (format!("{stop_reason}: {limit}"), limit.to_owned()),
            (true, false) => (
                format!("{stop_reason}: {limit}; {what}"),
                format!("{what}, and {limit}"),
            ),
            (false, _) => (format!("{stop_reason}; {what}"), what),
        };
        let message = format!("run #{run_id} is incomplete: {why}. {KEPT_HINT}");
        ("partial", saved_reason, message)
    };
    finish_run(store, run_id, goal_node_id, status, &saved_reason, usage)?;
    Ok(RunOutcome {
        status,
        message: Some(message),
    })
}

/// Closes a run that is still marked running, along with its unfinished intents.
/// A run that already ended keeps its status, except that the real ending replaces the
/// generic interruption `RunHeartbeat` records when it is dropped. Usage never goes down.
pub(crate) fn close_open_run(
    store: &Store,
    run_id: i64,
    status: &str,
    stop_reason: &str,
    usage: TokenUsage,
) -> Result<(), String> {
    store.with_conn(|conn| {
        let closed = conn
            .execute(
                "UPDATE runs
                 SET status = ?1, stop_reason = ?2,
                     input_tokens = MAX(input_tokens, ?3),
                     output_tokens = MAX(output_tokens, ?4),
                     cache_read_tokens = MAX(COALESCE(cache_read_tokens, 0), ?5),
                     cache_write_tokens = MAX(COALESCE(cache_write_tokens, 0), ?6),
                     finished_at = strftime('%Y-%m-%dT%H:%M:%fZ','now')
                 WHERE id = ?7 AND (status = 'running'
                     OR (status = 'stopped' AND stop_reason = ?8))",
                params![
                    status,
                    stop_reason,
                    usage.input_tokens as i64,
                    usage.output_tokens as i64,
                    usage.cache_read_tokens as i64,
                    usage.cache_write_tokens as i64,
                    run_id,
                    INTERRUPTED_REASON
                ],
            )
            .map_err(|e| format!("close run failed: {e}"))?;
        if closed > 0 {
            conn.execute(
                "UPDATE exploration_nodes SET state = 'stopped'
                 WHERE run_id = ?1 AND kind = 'intent' AND state IN ('open','running')",
                [run_id],
            )
            .map_err(|e| format!("close intents failed: {e}"))?;
        }
        Ok(())
    })
}

pub(crate) fn insert_intent(
    store: &Store,
    run_id: i64,
    src_id: i64,
    rel: &str,
    norm_key: &str,
    payload: &str,
) -> Result<i64, String> {
    insert_intent_inner(store, run_id, src_id, rel, norm_key, payload, false)
}

/// Used exclusively by the LLM Planner's `add_intent` tool: enforces semantic
/// in-flight duplicate rejection so parallel workers do not double-audit the same
/// scope, without interfering with deterministic verifier batches (`verify:*`).
pub(crate) fn insert_planner_intent(
    store: &Store,
    run_id: i64,
    src_id: i64,
    rel: &str,
    norm_key: &str,
    payload: &str,
) -> Result<i64, String> {
    insert_intent_inner(store, run_id, src_id, rel, norm_key, payload, true)
}

fn insert_intent_inner(
    store: &Store,
    run_id: i64,
    src_id: i64,
    rel: &str,
    norm_key: &str,
    payload: &str,
    check_semantic_dup: bool,
) -> Result<i64, String> {
    store.with_tx(|conn| {
        let dup: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM exploration_nodes
                 WHERE run_id = ?1 AND kind = 'intent' AND state <> 'deleted'
                   AND json_extract(payload, '$.norm_key') = ?2",
                params![run_id, norm_key],
                |r| r.get(0),
            )
            .map_err(|e| format!("check duplicate intent failed: {e}"))?;
        if dup > 0 {
            return Err(
                "duplicate intent rejected: choose a different scope or direction".to_owned(),
            );
        }
        if check_semantic_dup && let Ok(v) = serde_json::from_str::<serde_json::Value>(payload) {
            let summary = v.get("summary").and_then(|s| s.as_str()).unwrap_or("");
            let scope = v.get("scope_paths").and_then(|s| s.as_str()).unwrap_or("");
            let mut stmt = conn
                .prepare(
                    "SELECT id, COALESCE(json_extract(payload, '$.summary'), ''),
                            COALESCE(json_extract(payload, '$.scope_paths'), '')
                     FROM exploration_nodes
                     WHERE run_id = ?1 AND kind = 'intent'
                       AND state IN ('open','running','paused')
                       AND COALESCE(json_extract(payload, '$.norm_key'), '') NOT LIKE 'verify:%'",
                )
                .map_err(|e| format!("query in-flight intents failed: {e}"))?;
            let in_flight: Vec<(i64, String, String)> = stmt
                .query_map(params![run_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
                .map_err(|e| format!("map in-flight intents failed: {e}"))?
                .flatten()
                .collect();
            if let Some(existing_id) = find_semantic_duplicate_intent(summary, scope, &in_flight) {
                return Err(format!(
                    "duplicate in-flight intent rejected (overlaps open/running intent #{existing_id}); choose a disjoint scope or direction"
                ));
            }
        }
        conn.execute(
            "INSERT INTO exploration_nodes(run_id, kind, state, owner, payload)
             VALUES (?1, 'intent', 'open', 'planner', ?2)",
            params![run_id, payload],
        )
        .map_err(|e| format!("insert intent failed: {e}"))?;
        let id = conn.last_insert_rowid();
        match conn.execute(
            "INSERT OR IGNORE INTO exploration_edges(run_id, src_id, dst_id, rel)
             VALUES (?1, ?2, ?3, ?4)",
            params![run_id, src_id, id, rel],
        ) {
            // The planner model may name a node that does not exist; keep the intent anyway.
            Err(rusqlite::Error::SqliteFailure(e, _))
                if e.extended_code.get() == rusqlite::ffi::SQLITE_CONSTRAINT_FOREIGNKEY => {}
            other => {
                other.map_err(|e| format!("insert intent edge failed: {e}"))?;
            }
        }
        Ok(id)
    })
}

pub(crate) fn set_intent_state(
    store: &Store,
    node_id: i64,
    state: &str,
    owner: &str,
) -> Result<(), String> {
    store.with_conn(|conn| {
        conn.execute(
            "UPDATE exploration_nodes
             SET state = ?1, owner = ?2, updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now')
             WHERE id = ?3",
            params![state, owner, node_id],
        )
        .map_err(|e| format!("update intent state failed: {e}"))?;
        Ok(())
    })
}

pub(crate) fn insert_fact(
    store: &Store,
    run_id: i64,
    intent_node_id: i64,
    worker_name: &str,
    state: &str,
    payload: &str,
) -> Result<i64, String> {
    store.with_tx(|conn| {
        conn.execute(
            "INSERT INTO exploration_nodes(run_id, kind, state, owner, payload)
             VALUES (?1, 'fact', ?2, ?3, ?4)",
            params![run_id, state, worker_name, payload],
        )
        .map_err(|e| format!("insert fact failed: {e}"))?;
        let id = conn.last_insert_rowid();
        conn.execute(
            "INSERT OR IGNORE INTO exploration_edges(run_id, src_id, dst_id, rel)
             VALUES (?1, ?2, ?3, 'yields')",
            params![run_id, intent_node_id, id],
        )
        .map_err(|e| format!("insert fact edge failed: {e}"))?;
        Ok(id)
    })
}

/// Saves candidates that wait for a check, each as one hint. A repeat of the same class on the
/// same line of a file is dropped, also when that one is already checked. Neighboring lines can
/// hold separate bugs, so they all count.
pub(crate) fn save_suspects(
    store: &Store,
    run_id: i64,
    pass: &str,
    suspects: &[CandidateBug],
) -> Result<(), String> {
    let key = |c: &CandidateBug| (c.file_path.clone(), c.line_start, class_key(&c.vuln_class));
    store.with_tx(|conn| {
        let known = suspects_in(conn, run_id, pass, "%")?;
        let mut known: HashSet<_> = known.iter().map(key).collect();
        for suspect in suspects.iter().filter(|c| known.insert(key(c))) {
            let payload = serde_json::to_string(suspect).map_err(|e| e.to_string())?;
            conn.execute(
                "INSERT INTO exploration_nodes(run_id, kind, state, owner, payload)
                 VALUES (?1, 'hint', 'active', ?2, ?3)",
                params![run_id, pass, payload],
            )
            .map_err(|e| format!("save candidate failed: {e}"))?;
        }
        Ok(())
    })
}

/// The candidates of one pass that no check has decided yet.
pub(crate) fn waiting_suspects(
    store: &Store,
    run_id: i64,
    pass: &str,
) -> Result<Vec<CandidateBug>, String> {
    store.with_conn(|conn| suspects_in(conn, run_id, pass, "active"))
}

fn suspects_in(
    conn: &Connection,
    run_id: i64,
    pass: &str,
    state: &str,
) -> Result<Vec<CandidateBug>, String> {
    let read = |e: rusqlite::Error| format!("read candidates failed: {e}");
    let mut st = conn
        .prepare(
            "SELECT id, payload FROM exploration_nodes
             WHERE run_id = ?1 AND kind = 'hint' AND owner = ?2 AND state LIKE ?3 ORDER BY id",
        )
        .map_err(read)?;
    let rows = st
        .query_map(params![run_id, pass, state], |r| {
            Ok((r.get(0)?, r.get::<_, String>(1)?))
        })
        .map_err(read)?;
    rows.map(|row| {
        let (id, payload) = row.map_err(read)?;
        let saved: CandidateBug = serde_json::from_str(&payload).map_err(|e| e.to_string())?;
        Ok(CandidateBug { id, ..saved })
    })
    .collect()
}

/// Marks candidates as decided, once what a check said about them is saved.
pub(crate) fn close_suspects(store: &Store, ids: &[i64]) -> Result<(), String> {
    store.with_tx(|conn| {
        for id in ids {
            conn.execute(
                "UPDATE exploration_nodes
                 SET state = 'consumed', updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now')
                 WHERE id = ?1",
                [id],
            )
            .map_err(|e| format!("close candidate failed: {e}"))?;
        }
        Ok(())
    })
}

pub(crate) fn insert_digest(
    store: &Store,
    run_id: i64,
    goal_node_id: i64,
    owner: &str,
    payload: &str,
) -> Result<i64, String> {
    store.with_tx(|conn| {
        conn.execute(
            "INSERT INTO exploration_nodes(run_id, kind, state, owner, payload)
             VALUES (?1, 'digest', 'active', ?2, ?3)",
            params![run_id, owner, payload],
        )
        .map_err(|e| format!("insert digest failed: {e}"))?;
        let id = conn.last_insert_rowid();
        conn.execute(
            "INSERT OR IGNORE INTO exploration_edges(run_id, src_id, dst_id, rel)
             VALUES (?1, ?2, ?3, 'yields')",
            params![run_id, goal_node_id, id],
        )
        .map_err(|e| format!("insert digest edge failed: {e}"))?;
        Ok(id)
    })
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn log_activity(
    store: &Store,
    run_id: i64,
    node_id: i64,
    worker: &str,
    kind: &str,
    tool: &str,
    tool_use_id: &str,
    is_error: bool,
    detail: &str,
) -> Result<(), String> {
    log_activity_with_usage(
        store,
        run_id,
        node_id,
        worker,
        kind,
        tool,
        tool_use_id,
        is_error,
        detail,
        TokenUsage::default(),
    )
}

/// Stores one line about work a cap or the diff scope left out of this run.
pub(crate) fn log_skipped(store: &Store, run_id: i64, node_id: i64, what: &str) {
    let _ = log_activity(
        store, run_id, node_id, "core", "skipped", "", "", false, what,
    );
}

pub(crate) fn skipped_work(store: &Store, run_id: i64) -> Result<Vec<String>, String> {
    store.with_conn(|conn| {
        let mut st = conn
            .prepare(&format!(
                "SELECT detail FROM activity
                 WHERE run_id = ?1 AND kind = 'skipped' AND {THIS_PART} ORDER BY id"
            ))
            .map_err(|e| format!("query skipped work failed: {e}"))?;
        let rows = st
            .query_map([run_id], |r| r.get(0))
            .map_err(|e| format!("map skipped work failed: {e}"))?;
        rows.collect::<Result<_, _>>()
            .map_err(|e| format!("decode skipped work failed: {e}"))
    })
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn log_activity_with_usage(
    store: &Store,
    run_id: i64,
    node_id: i64,
    worker: &str,
    kind: &str,
    tool: &str,
    tool_use_id: &str,
    is_error: bool,
    detail: &str,
    usage: TokenUsage,
) -> Result<(), String> {
    // Every activity row passes here, whatever step wrote it.
    let detail = redact_secrets(detail);
    let summary: String = detail.chars().take(240).collect();
    store.with_tx(|conn| {
        conn.execute(
            "INSERT INTO activity(
                 run_id, node_id, worker, kind, tool, tool_use_id, is_error, summary, detail,
                 input_tokens, output_tokens, cache_read_tokens, cache_write_tokens
             )
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            params![
                run_id,
                node_id,
                worker,
                kind,
                tool,
                tool_use_id,
                i32::from(is_error),
                summary,
                detail,
                usage.input_tokens as i64,
                usage.output_tokens as i64,
                usage.cache_read_tokens as i64,
                usage.cache_write_tokens as i64,
            ],
        )
        .map_err(|e| format!("insert activity failed: {e}"))?;
        Ok(())
    })
}

pub(crate) fn build_graph_overview(
    store: &Store,
    target_id: i64,
    run_id: i64,
    symbols: &SymbolIndex,
    submodules: &[String],
) -> Result<String, String> {
    let dirs = dir_coverage_summary_ranked(store, target_id, run_id, Some(symbols), submodules)?;
    let hubs = hub_files_summary_ranked(store, target_id, run_id, Some(symbols), submodules)?;

    let (threat_digest, intents, facts, blindspots, continuations, findings) =
        store.with_conn(|conn| {
            let threat_opt: Option<(String, String)> = match conn.query_row(
                "SELECT COALESCE(json_extract(payload, '$.mode'), ''),
                        COALESCE(json_extract(payload, '$.content'), '')
                 FROM exploration_nodes
                 WHERE run_id = ?1 AND kind = 'digest' AND state = 'active'
                 ORDER BY id DESC LIMIT 1",
                params![run_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            ) {
                Ok(v) => Some(v),
                Err(rusqlite::Error::QueryReturnedNoRows) => None,
                Err(e) => return Err(format!("query digest failed: {e}")),
            };

            let mut all_intents = Vec::new();
            {
                let mut st = conn
                    .prepare(
                        "SELECT id, state, COALESCE(json_extract(payload, '$.summary'), ''),
                                COALESCE(json_extract(payload, '$.scope_paths'), '')
                         FROM exploration_nodes
                         WHERE run_id = ?1 AND kind = 'intent' AND state <> 'deleted'
                         ORDER BY id ASC",
                    )
                    .map_err(|e| format!("query intents failed: {e}"))?;
                let rows = st
                    .query_map(params![run_id], |r| {
                        Ok((
                            r.get::<_, i64>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, String>(2)?,
                            r.get::<_, String>(3)?,
                        ))
                    })
                    .map_err(|e| format!("map intents failed: {e}"))?;
                for r in rows.flatten() {
                    all_intents.push(r);
                }
            }

            let mut all_facts = Vec::new();
            {
                let mut st = conn
                    .prepare(
                        "SELECT id, state, COALESCE(json_extract(payload, '$.summary'), ''),
                                COALESCE(json_extract(payload, '$.file_path'), ''),
                                COALESCE(json_extract(payload, '$.untested_dimensions'), '')
                         FROM exploration_nodes
                         WHERE run_id = ?1 AND kind = 'fact'
                         ORDER BY id ASC",
                    )
                    .map_err(|e| format!("query facts failed: {e}"))?;
                let rows = st
                    .query_map(params![run_id], |r| {
                        Ok((
                            r.get::<_, i64>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, String>(2)?,
                            r.get::<_, String>(3)?,
                            r.get::<_, String>(4)?,
                        ))
                    })
                    .map_err(|e| format!("map facts failed: {e}"))?;
                for r in rows.flatten() {
                    all_facts.push(r);
                }
            }

            // Cold-node folding: fold older settled intents beyond the 14 most recent.
            let mut intent_lines = Vec::new();
            if all_intents.len() > 14 {
                let older = &all_intents[..all_intents.len() - 14];
                let done = older.iter().filter(|(_, s, _, _)| s == "done").count();
                intent_lines.push(format!(
                    "- [cold digest] {} older intents folded ({done} completed)",
                    older.len()
                ));
                for (id, state, summary, scope) in older
                    .iter()
                    .filter(|(_, s, _, _)| s == "exhausted" || s == "blocked")
                    .take(8)
                {
                    intent_lines.push(format!("- intent #{id} [{state}]: {summary} (scope: {scope})"));
                }
            }
            for (id, state, summary, scope) in all_intents.iter().rev().take(14).rev() {
                intent_lines.push(format!("- intent #{id} [{state}]: {summary} (scope: {scope})"));
            }
            if all_intents
                .iter()
                .any(|(_, s, _, _)| s == "exhausted" || s == "blocked")
            {
                intent_lines.push(
                    "Note: [exhausted] ran out of turns and [blocked] stopped on an error, so neither one is covered. Try a narrower scope or a different angle."
                        .to_owned(),
                );
            }

            // Extract open blindspots (scoped negative observations with untested_dimensions)
            // and older incomplete/lead planning continuations so they are never lost to folding.
            let mut blindspot_lines = Vec::new();
            let mut continuation_lines = Vec::new();
            let mut fact_lines = Vec::new();
            let recent_fact_start = all_facts.len().saturating_sub(18);
            if recent_fact_start > 0 {
                let folded_guards = all_facts[..recent_fact_start]
                    .iter()
                    .filter(|(_, s, _, _, _)| s == "guard_verified")
                    .count();
                fact_lines.push(format!(
                    "- [cold digest] {recent_fact_start} older facts folded ({folded_guards} guard_verified)"
                ));
                for (id, state, summary, fp, unt) in &all_facts[..recent_fact_start] {
                    let lower = summary.to_ascii_lowercase();
                    if lower.contains("incomplete")
                        || lower.contains("budget")
                        || lower.contains("unverified")
                        || lower.contains("lead")
                    {
                        continuation_lines.push(format!(
                            "- continuation fact #{id} [{state}] ({fp}): {}",
                            summary.chars().take(160).collect::<String>()
                        ));
                    }
                    if !unt.trim().is_empty() && blindspot_lines.len() < 10 {
                        blindspot_lines.push(format!(
                            "- fact #{id} ({fp}): untested=[{}]",
                            unt.trim()
                        ));
                    }
                }
            }
            for (id, state, summary, fp, unt) in &all_facts[recent_fact_start..] {
                fact_lines.push(format!("- fact #{id} [{state}]: {summary} ({fp})"));
                if !unt.trim().is_empty() && blindspot_lines.len() < 10 {
                    blindspot_lines.push(format!("- fact #{id} ({fp}): untested=[{}]", unt.trim()));
                }
            }

            let mut finding_lines = Vec::new();
            {
                let mut st = conn
                    .prepare(
                        "SELECT id, severity, vuln_class, name
                         FROM findings WHERE run_id = ?1 ORDER BY id ASC LIMIT 50",
                    )
                    .map_err(|e| format!("query findings failed: {e}"))?;
                let rows = st
                    .query_map(params![run_id], |r| {
                        Ok(format!(
                            "- finding #{} [{} {}]: {}",
                            r.get::<_, i64>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, String>(2)?,
                            r.get::<_, String>(3)?
                        ))
                    })
                    .map_err(|e| format!("map findings failed: {e}"))?;
                for r in rows.flatten() {
                    finding_lines.push(r);
                }
            }
            Ok((
                threat_opt,
                intent_lines,
                fact_lines,
                blindspot_lines,
                continuation_lines,
                finding_lines,
            ))
        })?;

    let join_or = |items: &[String], empty: &str| {
        if items.is_empty() {
            empty.to_owned()
        } else {
            items.join("\n")
        }
    };
    let mut sections = Vec::new();
    if let Some((mode, content)) = threat_digest
        && !content.is_empty()
    {
        sections.push(format!("## Active threat model ({mode})\n{content}"));
    }
    sections.push(format!("## Top-level directory coverage\n{dirs}"));
    if !hubs.is_empty() {
        sections.push(format!(
            "## Largest hub files (with read line coverage)\n{hubs}"
        ));
    }
    if !blindspots.is_empty() {
        sections.push(format!(
            "## Open observation blindspots (partially checked files)\n{}",
            blindspots.join("\n")
        ));
    }
    if !continuations.is_empty() {
        sections.push(format!(
            "## Planning continuations (older incomplete leads)\n{}",
            continuations
                .into_iter()
                .take(8)
                .collect::<Vec<_>>()
                .join("\n")
        ));
    }
    sections.push(format!(
        "## Prior intents\n{}",
        join_or(&intents, "(none yet)")
    ));
    sections.push(format!(
        "## Recorded facts & verified guards\n{}",
        join_or(&facts, "(none yet)")
    ));
    sections.push(format!(
        "## Findings recorded so far\n{}",
        join_or(&findings, "(none yet)")
    ));
    Ok(sections.join("\n\n"))
}

/// Builds a bounded, intent-scoped subgraph projection showing only prior
/// facts and findings matching `scope_paths`.
pub(crate) fn build_worker_projection(
    store: &Store,
    run_id: i64,
    scope_paths: &str,
) -> Result<String, String> {
    let tokens: Vec<String> = scope_paths
        .split([',', ';', '\n'])
        .map(|s| {
            s.trim()
                .trim_start_matches("./")
                .trim_start_matches('/')
                .to_owned()
        })
        .filter(|s| !s.is_empty())
        .collect();
    if tokens.is_empty() {
        return Ok(String::new());
    }
    let dir_prefixes: Vec<String> = tokens
        .iter()
        .map(|t| match t.split_once('/') {
            Some((d, _)) => format!("{d}/"),
            None => t.clone(),
        })
        .collect();

    let matches_scope = |fp: &str| -> bool {
        if fp.is_empty() {
            return false;
        }
        tokens
            .iter()
            .any(|t| fp == t || fp.starts_with(t) || t.starts_with(fp))
            || dir_prefixes.iter().any(|d| fp.starts_with(d))
    };

    let (facts, findings) = store.with_conn(|conn| {
        let mut fact_out = Vec::new();
        {
            let mut st = conn
                .prepare(
                    "SELECT id, state, COALESCE(json_extract(payload, '$.file_path'), ''),
                            COALESCE(json_extract(payload, '$.summary'), '')
                     FROM exploration_nodes
                     WHERE run_id = ?1 AND kind = 'fact'
                     ORDER BY id DESC LIMIT 60",
                )
                .map_err(|e| format!("query projection facts failed: {e}"))?;
            let rows = st
                .query_map(params![run_id], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                    ))
                })
                .map_err(|e| format!("map projection facts failed: {e}"))?;
            for (id, state, fp, summ) in rows.flatten() {
                if matches_scope(&fp) {
                    fact_out.push(format!(
                        "- fact #{id} [{state}] ({fp}): {}",
                        summ.chars().take(160).collect::<String>()
                    ));
                    if fact_out.len() >= 10 {
                        break;
                    }
                }
            }
        }

        let mut finding_out = Vec::new();
        {
            let mut st = conn
                .prepare(
                    "SELECT f.id, f.severity, f.vuln_class, f.name,
                            COALESCE(e.file_path, ''), COALESCE(e.line_start, 0)
                     FROM findings f
                     LEFT JOIN finding_evidence_bindings b ON b.finding_id = f.id AND b.position = 0
                     LEFT JOIN evidence_snapshots e ON e.id = b.snapshot_id
                     WHERE f.run_id = ?1
                     ORDER BY f.id DESC LIMIT 40",
                )
                .map_err(|e| format!("query projection findings failed: {e}"))?;
            let rows = st
                .query_map(params![run_id], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, i64>(5)?,
                    ))
                })
                .map_err(|e| format!("map projection findings failed: {e}"))?;
            for (id, sev, vc, name, fp, ls) in rows.flatten() {
                if matches_scope(&fp) {
                    finding_out.push(format!(
                        "- already recorded #{id} [{sev} {vc}] {fp}:{ls} - {name}"
                    ));
                    if finding_out.len() >= 8 {
                        break;
                    }
                }
            }
        }
        Ok((fact_out, finding_out))
    })?;

    if facts.is_empty() && findings.is_empty() {
        return Ok(String::new());
    }
    let mut parts = vec![
        "## Scoped prior context (do not duplicate recorded findings or re-test verified guards)"
            .to_owned(),
    ];
    if !findings.is_empty() {
        parts.push(format!(
            "Already recorded in scope:\n{}",
            findings.join("\n")
        ));
    }
    if !facts.is_empty() {
        parts.push(format!("Prior facts in scope:\n{}", facts.join("\n")));
    }
    Ok(parts.join("\n"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn heartbeat_keeps_a_run_alive_and_restores_one_settled_while_it_slept() {
        let dir = std::env::temp_dir().join(format!("sekiwake-heartbeat-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let store = Store::open(&dir).unwrap();
        let goal_id = store
            .with_conn(|c| {
                c.execute_batch(
                    "INSERT INTO targets(name, repo_path) VALUES ('t', '/nonexistent');
                     INSERT INTO runs(target_id, goal, model, provider) VALUES (1, 'g', 'm', 'p');
                     INSERT INTO exploration_nodes(run_id, kind, last_heartbeat_at)
                     VALUES (1, 'goal', '2026-01-01T00:00:00.000Z');",
                )
                .map_err(|e| e.to_string())?;
                Ok(c.last_insert_rowid())
            })
            .unwrap();
        let status = || {
            store
                .with_conn(|c| {
                    c.query_row("SELECT status FROM runs", [], |r| r.get::<_, String>(0))
                        .map_err(|e| e.to_string())
                })
                .unwrap()
        };

        // Another process sees the old heartbeat and settles the run.
        Store::open(&dir).unwrap();
        assert_eq!(status(), "stopped");

        let heartbeat = RunHeartbeat::every(Duration::from_millis(5), &store, 1, goal_id);
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while status() != "running" {
            assert!(std::time::Instant::now() < deadline, "run was not restored");
            std::thread::sleep(Duration::from_millis(5));
        }
        Store::open(&dir).unwrap();
        assert_eq!(status(), "running");

        drop(heartbeat);
        assert_eq!(status(), "stopped");
        let _ = fs::remove_dir_all(&dir);
    }
}
