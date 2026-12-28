use std::collections::{BTreeMap, HashMap, HashSet};

use rusqlite::{Connection, OptionalExtension, params};

use crate::platform::Store;
use crate::surface::symbols::{SymbolIndex, is_code_file};
use crate::surface::{AssetObservation, CoverageCounts, UntestedAsset, is_low_priority_path};

pub(crate) fn upsert_repo_modules(
    store: &Store,
    name: &str,
    repo_str: &str,
    files: &[(String, i64)],
) -> Result<(i64, i64), String> {
    store.with_conn(|conn| {
        conn.execute(
            "INSERT INTO targets(name, repo_path) VALUES (?1, ?2)
             ON CONFLICT(repo_path) DO UPDATE SET name = excluded.name",
            params![name, repo_str],
        )
        .map_err(|e| format!("insert target failed: {e}"))?;
        let target_id: i64 = conn
            .query_row(
                "SELECT id FROM targets WHERE repo_path = ?1",
                params![repo_str],
                |r| r.get(0),
            )
            .map_err(|e| format!("select target failed: {e}"))?;

        conn.execute(
            "INSERT INTO assets(target_id, kind, canonical_key, name, file_path)
             VALUES (?1, 'repo', ?2, ?3, '')
             ON CONFLICT(target_id, kind, canonical_key) DO UPDATE SET last_seen_at = strftime('%Y-%m-%dT%H:%M:%fZ','now')",
            params![target_id, repo_str, name],
        )
        .map_err(|e| format!("insert repo asset failed: {e}"))?;
        let repo_asset_id: i64 = conn
            .query_row(
                "SELECT id FROM assets WHERE target_id = ?1 AND kind = 'repo' AND canonical_key = ?2",
                params![target_id, repo_str],
                |r| r.get(0),
            )
            .map_err(|e| format!("select repo asset failed: {e}"))?;

        let mut mod_stmt = conn
            .prepare(
                "INSERT INTO assets(target_id, parent_id, kind, canonical_key, name, file_path, line_end)
                 VALUES (?1, ?2, 'module', ?3, ?3, ?3, ?4)
                 ON CONFLICT(target_id, kind, canonical_key) DO UPDATE SET
                   line_end = excluded.line_end,
                   last_seen_at = strftime('%Y-%m-%dT%H:%M:%fZ','now')",
            )
            .map_err(|e| format!("prepare module insert failed: {e}"))?;
        for (f, lines) in files {
            mod_stmt
                .execute(params![target_id, repo_asset_id, f, lines])
                .map_err(|e| format!("insert module asset failed: {e}"))?;
        }
        // A file that is gone, or is kept out now, keeps its row for earlier runs. Without a
        // line count it is no longer listed or read.
        let current: Vec<&str> = files.iter().map(|(f, _)| f.as_str()).collect();
        conn.execute(
            "UPDATE assets SET line_end = NULL
             WHERE target_id = ?1 AND kind = 'module' AND line_end IS NOT NULL
               AND canonical_key NOT IN (SELECT value FROM json_each(?2))",
            params![target_id, serde_json::json!(current).to_string()],
        )
        .map_err(|e| format!("retire old modules failed: {e}"))?;
        Ok((target_id, repo_asset_id))
    })
}

/// Persists deterministic tree-sitter structural features (`FileFeatureStats` +
/// `structural_score`) into `assets.metadata` on each indexed `module` row.
pub fn save_module_features(
    store: &Store,
    target_id: i64,
    symbols: &SymbolIndex,
    files: &[String],
) -> Result<usize, String> {
    store.with_conn(|conn| {
        let tx = conn
            .unchecked_transaction()
            .map_err(|e| format!("begin module features tx failed: {e}"))?;
        let mut updated = 0usize;
        {
            let mut stmt = tx
                .prepare(
                    "UPDATE assets SET metadata = ?1
                     WHERE target_id = ?2 AND kind = 'module' AND canonical_key = ?3",
                )
                .map_err(|e| format!("prepare module features update failed: {e}"))?;
            for rel in files {
                if let Some(meta) = symbols.module_metadata_json(rel) {
                    updated += stmt
                        .execute(params![meta, target_id, rel])
                        .map_err(|e| format!("update module features failed: {e}"))?;
                }
            }
        }
        tx.commit()
            .map_err(|e| format!("commit module features tx failed: {e}"))?;
        Ok(updated)
    })
}

/// Inserts or updates a surface asset discovered by the agent (`entry_point`,
/// `guard`, `sink`, or `infra_module`), computing its canonical key and parent
/// `module` link in code.
pub fn record_asset(store: &Store, obs: AssetObservation<'_>) -> Result<i64, String> {
    let kind = match obs.kind.trim() {
        "entry_point" => "entry_point",
        "guard" => "guard",
        "sink" => "sink",
        "infra_module" => "infra_module",
        other => {
            return Err(format!(
                "invalid asset kind '{other}': expected entry_point, guard, sink, or infra_module"
            ));
        }
    };
    let file_path = obs.file_path.trim().trim_start_matches('/');
    let line = obs.line_start.unwrap_or(1).max(1);
    let method = obs.method.trim().to_ascii_uppercase();
    let url = obs.url.trim();
    let name = obs.name.trim();
    let canonical_key = if !url.is_empty() {
        format!("{file_path}:{line}:{method} {url}")
    } else {
        format!("{file_path}:{line}:{name}")
    };

    store.with_conn(|conn| {
        conn.execute(
            "INSERT INTO assets(target_id, parent_id, kind, canonical_key, name, file_path, line_start, method, url, first_run_id)
             VALUES (
                 ?1,
                 (SELECT id FROM assets WHERE target_id = ?1 AND kind = 'module' AND canonical_key = ?2),
                 ?3, ?4, ?5, ?2, ?6, ?7, ?8, ?9
             )
             ON CONFLICT(target_id, kind, canonical_key) DO UPDATE SET
                 name = excluded.name,
                 last_seen_at = strftime('%Y-%m-%dT%H:%M:%fZ','now')",
            params![
                obs.target_id,
                file_path,
                kind,
                canonical_key,
                if name.is_empty() { &canonical_key } else { name },
                line,
                method,
                url,
                obs.run_id,
            ],
        )
        .map_err(|e| format!("insert asset failed: {e}"))?;

        let asset_id: i64 = conn
            .query_row(
                "SELECT id FROM assets WHERE target_id = ?1 AND kind = ?2 AND canonical_key = ?3",
                params![obs.target_id, kind, canonical_key],
                |r| r.get(0),
            )
            .map_err(|e| format!("select asset id failed: {e}"))?;

        // If this asset's line was already read in this run, anchor the newly
        // recorded asset to the node that read it.
        let _ = conn.execute(
            "INSERT OR IGNORE INTO exploration_anchors(node_id, asset_id)
             SELECT lr.node_id, ?1
             FROM lines_read lr
             JOIN exploration_nodes n ON n.id = lr.node_id
             JOIN assets m ON m.id = lr.asset_id
             WHERE n.run_id = ?2 AND m.target_id = ?3 AND m.canonical_key = ?4
               AND ?5 BETWEEN lr.line_start AND lr.line_end",
            params![asset_id, obs.run_id, obs.target_id, file_path, line],
        );
        Ok(asset_id)
    })
}

/// Records that `node_id` was shown lines `line_start..=line_end` of `file_path`.
/// Entry points on those lines become covered; the module itself is covered only once
/// the run has read all of its lines.
pub fn mark_lines_read(
    store: &Store,
    target_id: i64,
    node_id: i64,
    file_path: &str,
    line_start: i64,
    line_end: i64,
) -> Result<(), String> {
    let norm = file_path.trim().trim_start_matches('/');
    store.with_conn(|conn| {
        let module: Option<(i64, i64)> = conn
            .query_row(
                "SELECT id, COALESCE(line_end, 0) FROM assets
                 WHERE target_id = ?1 AND kind = 'module' AND canonical_key = ?2",
                params![target_id, norm],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| format!("lookup read file failed: {e}"))?;
        let Some((asset_id, total)) = module else {
            return Ok(());
        };
        let line_end = if total > 0 {
            line_end.min(total)
        } else {
            line_end
        };
        if line_start > line_end {
            return Ok(());
        }
        conn.execute(
            "INSERT OR IGNORE INTO lines_read(node_id, asset_id, line_start, line_end)
             VALUES (?1, ?2, ?3, ?4)",
            params![node_id, asset_id, line_start, line_end],
        )
        .map_err(|e| format!("record lines read failed: {e}"))?;
        conn.execute(
            "INSERT OR IGNORE INTO exploration_anchors(node_id, asset_id)
             SELECT ?1, id FROM assets
             WHERE target_id = ?2 AND file_path = ?3 AND kind = 'entry_point'
               AND COALESCE(line_start, 1) BETWEEN ?4 AND ?5",
            params![node_id, target_id, norm, line_start, line_end],
        )
        .map_err(|e| format!("anchor read entry points failed: {e}"))?;

        let run_id: i64 = conn
            .query_row(
                "SELECT run_id FROM exploration_nodes WHERE id = ?1",
                [node_id],
                |r| r.get(0),
            )
            .map_err(|e| format!("lookup reading node failed: {e}"))?;
        let read = lines_read_by_file(conn, target_id, run_id)?;
        if total > 0 && unread_ranges(read.get(norm), total).is_empty() {
            conn.execute(
                "INSERT OR IGNORE INTO exploration_anchors(node_id, asset_id) VALUES (?1, ?2)",
                params![node_id, asset_id],
            )
            .map_err(|e| format!("anchor read file failed: {e}"))?;
        }
        Ok(())
    })
}

/// Ranges read in `run_id`, by file, ordered by first line.
fn lines_read_by_file(
    conn: &Connection,
    target_id: i64,
    run_id: i64,
) -> Result<HashMap<String, Vec<(i64, i64)>>, String> {
    let mut stmt = conn
        .prepare(
            "SELECT a.file_path, lr.line_start, lr.line_end
             FROM lines_read lr
             JOIN exploration_nodes n ON n.id = lr.node_id
             JOIN assets a ON a.id = lr.asset_id
             WHERE n.run_id = ?1 AND a.target_id = ?2
             ORDER BY lr.line_start",
        )
        .map_err(|e| format!("query lines read failed: {e}"))?;
    let rows = stmt
        .query_map(params![run_id, target_id], |r| {
            Ok((r.get::<_, String>(0)?, (r.get(1)?, r.get(2)?)))
        })
        .map_err(|e| format!("map lines read failed: {e}"))?;
    let mut out: HashMap<String, Vec<(i64, i64)>> = HashMap::new();
    for row in rows {
        let (path, range) = row.map_err(|e| format!("decode lines read failed: {e}"))?;
        out.entry(path).or_default().push(range);
    }
    Ok(out)
}

/// Distinct lines read in `run_id`, over every file.
pub fn lines_read_total(store: &Store, target_id: i64, run_id: i64) -> Result<i64, String> {
    store.with_conn(|conn| {
        let read = lines_read_by_file(conn, target_id, run_id)?;
        let distinct = |ranges: &Vec<(i64, i64)>| {
            let last = ranges.iter().map(|r| r.1).max().unwrap_or(0);
            last - count_lines(&unread_ranges(Some(ranges), last))
        };
        Ok(read.values().map(distinct).sum())
    })
}

/// The parts of `1..=total` that `read` (ordered by first line) does not cover.
fn unread_ranges(read: Option<&Vec<(i64, i64)>>, total: i64) -> Vec<(i64, i64)> {
    let mut gaps = Vec::new();
    let mut next = 1;
    for &(start, end) in read.into_iter().flatten() {
        if start > next && next <= total {
            gaps.push((next, (start - 1).min(total)));
        }
        next = next.max(end + 1);
    }
    if next <= total {
        gaps.push((next, total));
    }
    gaps
}

fn count_lines(ranges: &[(i64, i64)]) -> i64 {
    ranges.iter().map(|(s, e)| e - s + 1).sum()
}

pub fn untested_assets(
    store: &Store,
    target_id: i64,
    run_id: i64,
    kind: &str,
    limit: usize,
) -> Result<Vec<UntestedAsset>, String> {
    let resolved_kind = match kind.trim() {
        "module" => "module",
        "guard" => "guard",
        "sink" => "sink",
        _ => "entry_point",
    };
    store.with_conn(|conn| {
        let mut stmt = conn
            .prepare(
                "SELECT a.kind, a.name, a.file_path, COALESCE(a.line_start, 1)
                 FROM assets a
                 WHERE a.target_id = ?1
                   AND a.kind = ?2
                   AND NOT EXISTS (
                       SELECT 1
                       FROM exploration_anchors ea
                       JOIN exploration_nodes n ON n.id = ea.node_id
                       WHERE ea.asset_id = a.id AND n.run_id = ?3 AND n.kind <> 'finding'
                   )
                 ORDER BY a.file_path ASC, COALESCE(a.line_start, 0) ASC
                 LIMIT ?4",
            )
            .map_err(|e| format!("query untested assets failed: {e}"))?;
        let rows = stmt
            .query_map(
                params![target_id, resolved_kind, run_id, limit as i64],
                |r| {
                    Ok(UntestedAsset {
                        kind: r.get(0)?,
                        name: r.get(1)?,
                        file_path: r.get(2)?,
                        line_start: r.get(3)?,
                    })
                },
            )
            .map_err(|e| format!("map untested assets failed: {e}"))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| format!("decode untested asset failed: {e}"))?);
        }
        Ok(out)
    })
}

/// Count unread lines against the current file length, including after a reindex.
pub(crate) fn unread_counter(
    conn: &Connection,
    target_id: i64,
    run_id: i64,
) -> Result<impl Fn(&str, i64) -> i64, String> {
    let read = lines_read_by_file(conn, target_id, run_id)?;
    Ok(move |path: &str, total: i64| count_lines(&unread_ranges(read.get(path), total)))
}

/// The one source for every coverage number the user sees. Counts code files outside
/// tests, or every readable file when the repository has none in a known language.
pub fn coverage_counts(
    store: &Store,
    target_id: i64,
    run_id: i64,
) -> Result<CoverageCounts, String> {
    store.with_conn(|conn| {
        let (entry_points_total, entry_points_audited): (i64, i64) = conn
            .query_row(
                "SELECT COUNT(*), COALESCE(SUM(EXISTS(
                     SELECT 1 FROM exploration_anchors ea
                     JOIN exploration_nodes n ON n.id = ea.node_id
                     WHERE ea.asset_id = a.id AND n.run_id = ?2 AND n.kind <> 'finding'
                 )), 0)
                 FROM assets a WHERE a.target_id = ?1 AND a.kind = 'entry_point'",
                params![target_id, run_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(|e| format!("coverage query failed: {e}"))?;
        let mut files = readable_modules(conn, target_id)?;
        files.retain(|(path, _)| !is_low_priority_path(path));
        if files.iter().any(|(path, _)| is_code_file(path)) {
            files.retain(|(path, _)| is_code_file(path));
        }
        let count_unread = unread_counter(conn, target_id, run_id)?;
        let mut counts = CoverageCounts {
            entry_points_audited: entry_points_audited as usize,
            entry_points_total: entry_points_total as usize,
            modules_total: files.len(),
            ..CoverageCounts::default()
        };
        for (path, total) in files {
            let unread = count_unread(&path, total);
            counts.lines_total += total as usize;
            counts.lines_read += (total - unread) as usize;
            if unread == 0 {
                counts.modules_audited += 1;
            } else if unread < total {
                counts.modules_in_part += 1;
            }
        }
        Ok(counts)
    })
}

/// Indexed text files and their line counts, longest first.
fn readable_modules(conn: &Connection, target_id: i64) -> Result<Vec<(String, i64)>, String> {
    let mut stmt = conn
        .prepare(
            "SELECT file_path, line_end FROM assets
             WHERE target_id = ?1 AND kind = 'module' AND COALESCE(line_end, 0) > 0
             ORDER BY line_end DESC, file_path ASC",
        )
        .map_err(|e| format!("query modules failed: {e}"))?;
    let rows = stmt
        .query_map([target_id], |r| Ok((r.get(0)?, r.get(1)?)))
        .map_err(|e| format!("map modules failed: {e}"))?;
    rows.collect::<Result<_, _>>()
        .map_err(|e| format!("decode modules failed: {e}"))
}

/// A file path and its unread line ranges.
pub type UnreadFile = (String, Vec<(i64, i64)>);

struct DirStat {
    audited: usize,
    total: usize,
    sum_score: u64,
    samples: Vec<(String, u64, bool)>,
}

pub fn dir_coverage_summary_ranked(
    store: &Store,
    target_id: i64,
    run_id: i64,
    symbols: Option<&crate::surface::SymbolIndex>,
    submodules: &[String],
) -> Result<String, String> {
    store.with_conn(|conn| {
        let mut stmt = conn
            .prepare(
                "SELECT a.file_path,
                        EXISTS(
                            SELECT 1
                            FROM exploration_anchors ea
                            JOIN exploration_nodes n ON n.id = ea.node_id
                            WHERE ea.asset_id = a.id AND n.run_id = ?2 AND n.kind <> 'finding'
                        ) AS audited
                 FROM assets a
                 WHERE a.target_id = ?1 AND a.kind = 'module' AND a.line_end IS NOT NULL",
            )
            .map_err(|e| format!("query dir coverage failed: {e}"))?;
        let mut counts: BTreeMap<String, DirStat> = BTreeMap::new();
        let rows = stmt
            .query_map(params![target_id, run_id], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? != 0))
            })
            .map_err(|e| format!("map dir coverage failed: {e}"))?;
        for row in rows {
            let (path, audited) = row.map_err(|e| format!("decode dir coverage failed: {e}"))?;
            let dir = match path.split_once('/') {
                Some((d, _)) => d.to_owned(),
                None => ".".to_owned(),
            };
            let is_sub = crate::surface::is_in_submodule(&path, submodules);
            let is_low = crate::surface::is_low_priority_path(&path);
            let score = if is_sub || is_low {
                0
            } else {
                symbols.map(|s| s.file_score(&path)).unwrap_or(0)
            };
            let entry = counts.entry(dir).or_insert_with(|| DirStat {
                audited: 0,
                total: 0,
                sum_score: 0,
                samples: Vec::new(),
            });
            entry.total += 1;
            entry.sum_score = entry.sum_score.saturating_add(score);
            if audited {
                entry.audited += 1;
            } else {
                entry.samples.push((path, score, is_sub || is_low));
            }
        }
        let mut dirs: Vec<(String, DirStat)> = counts
            .into_iter()
            .map(|(dir, mut st)| {
                st.samples.sort_by(|a, b| {
                    a.2.cmp(&b.2)
                        .then_with(|| b.1.cmp(&a.1))
                        .then_with(|| a.0.matches('/').count().cmp(&b.0.matches('/').count()))
                        .then_with(|| a.0.cmp(&b.0))
                });
                (dir, st)
            })
            .collect();
        if symbols.is_some() {
            dirs.sort_by(|a, b| {
                b.1.sum_score
                    .cmp(&a.1.sum_score)
                    .then_with(|| b.1.total.cmp(&a.1.total))
                    .then_with(|| a.0.cmp(&b.0))
            });
        }
        Ok(dirs
            .into_iter()
            .take(40)
            .map(|(dir, st)| {
                let sample_paths: Vec<String> =
                    st.samples.into_iter().take(4).map(|(p, _, _)| p).collect();
                if sample_paths.is_empty() {
                    format!("- {dir}/ ({}/{} files audited)", st.audited, st.total)
                } else {
                    format!(
                        "- {dir}/ ({}/{} files audited; e.g. {})",
                        st.audited,
                        st.total,
                        sample_paths.join(", ")
                    )
                }
            })
            .collect::<Vec<_>>()
            .join("\n"))
    })
}

/// Lists the highest-signal / largest code files (`line_end >= 120`, excluding tests
/// and git submodules) together with line ranges read so far in `run_id`, so central
/// hub/router/dispatcher/contract files are not skipped after only their first slice is read.
pub fn hub_files_summary(store: &Store, target_id: i64, run_id: i64) -> Result<String, String> {
    hub_files_summary_ranked(store, target_id, run_id, None, &[])
}

pub fn hub_files_summary_ranked(
    store: &Store,
    target_id: i64,
    run_id: i64,
    symbols: Option<&crate::surface::SymbolIndex>,
    submodules: &[String],
) -> Result<String, String> {
    store.with_conn(|conn| {
        let read_ranges = lines_read_by_file(conn, target_id, run_id)?;

        let mut st = conn
            .prepare(
                "SELECT file_path, COALESCE(line_end, 0)
                 FROM assets
                 WHERE target_id = ?1 AND kind = 'module' AND COALESCE(line_end, 0) >= 80
                 ORDER BY line_end DESC, file_path ASC
                 LIMIT 2000",
            )
            .map_err(|e| format!("query hub files failed: {e}"))?;
        let rows = st
            .query_map(params![target_id], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
            })
            .map_err(|e| format!("map hub files failed: {e}"))?;

        let mut candidates: Vec<(String, i64, u64)> = rows
            .flatten()
            .filter(|(path, _)| {
                !crate::surface::is_low_priority_path(path)
                    && !crate::surface::is_in_submodule(path, submodules)
            })
            .map(|(path, lines)| {
                let score = symbols.map(|s| s.file_score(&path)).unwrap_or(0);
                (path, lines, score)
            })
            .collect();
        let has_scored = symbols.is_some() && candidates.iter().any(|(_, _, sc)| *sc > 0);
        if has_scored {
            candidates.retain(|(_, _, sc)| *sc > 0);
            candidates.sort_by(|a, b| {
                b.2.cmp(&a.2)
                    .then_with(|| b.1.cmp(&a.1))
                    .then_with(|| a.0.cmp(&b.0))
            });
        } else {
            candidates.retain(|(_, lines, _)| *lines >= 120);
            candidates.sort_by(|a, b| {
                a.0.matches('/')
                    .count()
                    .cmp(&b.0.matches('/').count())
                    .then_with(|| b.1.cmp(&a.1))
                    .then_with(|| a.0.cmp(&b.0))
            });
        }

        let mut out = Vec::new();
        for (path, total_lines, _) in candidates {
            let summary = match read_ranges.get(&path) {
                None => format!("- {path} ({total_lines} lines; unread)"),
                Some(ranges) => {
                    let unread = unread_ranges(Some(ranges), total_lines);
                    match unread.as_slice() {
                        [] => format!("- {path} ({total_lines} lines; read through {total_lines})"),
                        [(from, to)] if *from > 1 && *to == total_lines => format!(
                            "- {path} ({total_lines} lines; read ~1-{}; unread tail {from}-{to})",
                            from - 1
                        ),
                        gaps => format!(
                            "- {path} ({total_lines} lines; read {}; unread {})",
                            format_ranges(&unread_ranges(Some(&unread), total_lines)),
                            format_ranges(gaps)
                        ),
                    }
                }
            };
            out.push(summary);
            if out.len() >= 15 {
                break;
            }
        }
        Ok(out.join("\n"))
    })
}

fn format_ranges(ranges: &[(i64, i64)]) -> String {
    let shown: Vec<String> = ranges
        .iter()
        .take(6)
        .map(|(s, e)| format!("{s}-{e}"))
        .collect();
    let more = if ranges.len() > 6 { ", ..." } else { "" };
    format!("{}{more}", shown.join(", "))
}

/// Returns primary code files with unread lines, and those lines' ranges (excluding tests and
/// git submodules, and files outside `only` when set). A partly read file's score is scaled by
/// its unread share. Files are ranked by symbol-derived structural score (definitions, calls,
/// fan-in, uncalled entry points) and interleaved across directories so sweep passes focus on
/// real source code across layers.
pub fn unread_code_files(
    store: &Store,
    target_id: i64,
    run_id: i64,
    symbols: &crate::surface::SymbolIndex,
    submodules: &[String],
    only: Option<&HashSet<String>>,
) -> Result<Vec<UnreadFile>, String> {
    store.with_conn(|conn| {
        let read = lines_read_by_file(conn, target_id, run_id)?;
        let mut all: Vec<(UnreadFile, i64, u64)> = readable_modules(conn, target_id)?
            .into_iter()
            .filter(|(path, _)| {
                !is_low_priority_path(path) && !crate::surface::is_in_submodule(path, submodules)
            })
            .map(|(path, lines)| {
                let unread = unread_ranges(read.get(&path), lines);
                let score = match symbols.file_score(&path) {
                    0 => 0,
                    s => (s * count_lines(&unread) as u64 / lines as u64).max(1),
                };
                ((path, unread), lines, score)
            })
            .collect();

        // When tree-sitter parsed at least one code file, skip zero-score non-code assets
        // (docs, lockfiles, SVGs, configs) automatically without any hardcoded extension list.
        if all.iter().any(|(_, _, sc)| *sc > 0) {
            all.retain(|(_, _, sc)| *sc > 0);
        }

        all.retain(|((path, unread), _, _)| {
            !unread.is_empty() && only.is_none_or(|set| set.contains(path))
        });

        // Interleave across top-level directories ordered by highest structural score so
        // high-signal modules come first without one folder crowding out sibling layers.
        let mut by_dir: BTreeMap<String, Vec<(UnreadFile, i64, u64)>> = BTreeMap::new();
        for item in all {
            let dir = match item.0.0.split_once('/') {
                Some((d, _)) => d.to_owned(),
                None => ".".to_owned(),
            };
            by_dir.entry(dir).or_default().push(item);
        }

        let mut dir_queues: Vec<(u64, std::collections::VecDeque<UnreadFile>)> = by_dir
            .into_values()
            .map(|mut list| {
                list.sort_by(|a, b| {
                    b.2.cmp(&a.2)
                        .then_with(|| a.0.0.matches('/').count().cmp(&b.0.0.matches('/').count()))
                        .then_with(|| b.1.cmp(&a.1))
                        .then_with(|| a.0.0.cmp(&b.0.0))
                });
                let max_score = list.first().map(|x| x.2).unwrap_or(0);
                let q = list
                    .into_iter()
                    .map(|(file, _, _)| file)
                    .collect::<std::collections::VecDeque<_>>();
                (max_score, q)
            })
            .collect();
        dir_queues.sort_by_key(|a| std::cmp::Reverse(a.0));

        let mut out = Vec::new();
        loop {
            let mut progressed = false;
            for (_, q) in &mut dir_queues {
                if let Some(item) = q.pop_front() {
                    out.push(item);
                    progressed = true;
                }
            }
            if !progressed {
                break;
            }
        }
        Ok(out)
    })
}
