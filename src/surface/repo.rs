use std::collections::BTreeMap;

use rusqlite::params;

use crate::platform::Store;
use crate::surface::{AssetObservation, CoverageCounts, UntestedAsset};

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
        Ok((target_id, repo_asset_id))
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

        // If this file's module asset was already read in this run, anchor the
        // newly recorded child asset to the same exploration node automatically.
        let _ = conn.execute(
            "INSERT OR IGNORE INTO exploration_anchors(node_id, asset_id)
             SELECT ea.node_id, ?1
             FROM exploration_anchors ea
             JOIN exploration_nodes n ON n.id = ea.node_id
             JOIN assets m ON m.id = ea.asset_id
             WHERE n.run_id = ?2 AND m.target_id = ?3 AND m.kind = 'module' AND m.canonical_key = ?4",
            params![asset_id, obs.run_id, obs.target_id, file_path],
        );
        Ok(asset_id)
    })
}

/// Anchors the module asset and any entry points inside `file_path` to the
/// run's active node so coverage tracks which surfaces have been inspected.
pub fn mark_file_audited(
    store: &Store,
    target_id: i64,
    node_id: i64,
    file_path: &str,
) -> Result<(), String> {
    let norm = file_path.trim().trim_start_matches('/');
    store.with_conn(|conn| {
        conn.execute(
            "INSERT OR IGNORE INTO exploration_anchors(node_id, asset_id)
             SELECT ?1, id FROM assets
             WHERE target_id = ?2 AND file_path = ?3 AND kind IN ('module', 'entry_point')",
            params![node_id, target_id, norm],
        )
        .map_err(|e| format!("anchor audited file failed: {e}"))?;
        Ok(())
    })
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
                       WHERE ea.asset_id = a.id AND n.run_id = ?3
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

pub fn coverage_counts(
    store: &Store,
    target_id: i64,
    run_id: i64,
) -> Result<CoverageCounts, String> {
    store.with_conn(|conn| {
        let count = |kind: &str, audited: bool| -> Result<usize, String> {
            let sql = if audited {
                "SELECT COUNT(DISTINCT a.id)
                 FROM assets a
                 JOIN exploration_anchors ea ON ea.asset_id = a.id
                 JOIN exploration_nodes n ON n.id = ea.node_id
                 WHERE a.target_id = ?1 AND a.kind = ?2 AND n.run_id = ?3"
            } else {
                "SELECT COUNT(*) FROM assets WHERE target_id = ?1 AND kind = ?2"
            };
            let val: i64 = if audited {
                conn.query_row(sql, params![target_id, kind, run_id], |r| r.get(0))
            } else {
                conn.query_row(sql, params![target_id, kind], |r| r.get(0))
            }
            .map_err(|e| format!("coverage query failed: {e}"))?;
            Ok(val.max(0) as usize)
        };
        Ok(CoverageCounts {
            entry_points_audited: count("entry_point", true)?,
            entry_points_total: count("entry_point", false)?,
            modules_audited: count("module", true)?,
            modules_total: count("module", false)?,
        })
    })
}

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
                            WHERE ea.asset_id = a.id AND n.run_id = ?2
                        ) AS audited
                 FROM assets a
                 WHERE a.target_id = ?1 AND a.kind = 'module'",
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
        let mut read_ranges: BTreeMap<String, Vec<(i64, i64)>> = BTreeMap::new();
        {
            let mut st = conn
                .prepare(
                    "SELECT detail FROM activity
                     WHERE run_id = ?1 AND kind = 'tool_use' AND tool = 'read_file'",
                )
                .map_err(|e| format!("query read_file activity failed: {e}"))?;
            let rows = st
                .query_map(params![run_id], |r| r.get::<_, String>(0))
                .map_err(|e| format!("map read_file activity failed: {e}"))?;
            for raw in rows.flatten() {
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&raw)
                    && let Some(fp) = v.get("file_path").and_then(|s| s.as_str())
                {
                    let norm = fp.trim().trim_start_matches("./").replace('\\', "/");
                    let start = v
                        .get("line_start")
                        .and_then(serde_json::Value::as_i64)
                        .unwrap_or(1)
                        .max(1);
                    let end = v
                        .get("line_end")
                        .and_then(serde_json::Value::as_i64)
                        .unwrap_or(start + 199);
                    read_ranges.entry(norm).or_default().push((start, end));
                }
            }
        }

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
                    let max_end = ranges
                        .iter()
                        .map(|(_, e)| *e)
                        .max()
                        .unwrap_or(0)
                        .min(total_lines);
                    let min_start = ranges.iter().map(|(s, _)| *s).min().unwrap_or(1);
                    if max_end < total_lines {
                        format!(
                            "- {path} ({total_lines} lines; read ~{min_start}-{max_end}; unread tail {}-{total_lines})",
                            max_end + 1
                        )
                    } else {
                        format!("- {path} ({total_lines} lines; read through {max_end})")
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

/// Returns unread primary code files (`line_end > 0`, excluding tests and git submodules)
/// ranked by symbol-derived structural score (definitions, calls, fan-in, uncalled entry points)
/// and interleaved across directories so sweep passes focus on real source code across layers.
pub fn unread_code_files(
    store: &Store,
    target_id: i64,
    run_id: i64,
    symbols: &crate::surface::SymbolIndex,
    submodules: &[String],
    limit: usize,
) -> Result<Vec<(String, i64)>, String> {
    store.with_conn(|conn| {
        let mut stmt = conn
            .prepare(
                "SELECT a.file_path, COALESCE(a.line_end, 0)
                 FROM assets a
                 WHERE a.target_id = ?1
                   AND a.kind = 'module'
                   AND COALESCE(a.line_end, 0) > 0
                   AND NOT EXISTS (
                       SELECT 1
                       FROM exploration_anchors ea
                       JOIN exploration_nodes n ON n.id = ea.node_id
                       WHERE ea.asset_id = a.id AND n.run_id = ?2
                   )
                 ORDER BY a.line_end DESC, a.file_path ASC",
            )
            .map_err(|e| format!("query unread code files failed: {e}"))?;
        let rows = stmt
            .query_map(params![target_id, run_id], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
            })
            .map_err(|e| format!("map unread code files failed: {e}"))?;

        let mut all: Vec<(String, i64, u64)> = rows
            .flatten()
            .filter(|(path, _)| {
                !crate::surface::is_low_priority_path(path)
                    && !crate::surface::is_in_submodule(path, submodules)
            })
            .map(|(path, lines)| {
                let score = symbols.file_score(&path);
                (path, lines, score)
            })
            .collect();

        // When tree-sitter parsed at least one code file, skip zero-score non-code assets
        // (docs, lockfiles, SVGs, configs) automatically without any hardcoded extension list.
        if all.iter().any(|(_, _, sc)| *sc > 0) {
            all.retain(|(_, _, sc)| *sc > 0);
        }

        // Interleave across top-level directories ordered by highest structural score so
        // high-signal modules come first without one folder crowding out sibling layers.
        let mut by_dir: BTreeMap<String, Vec<(String, i64, u64)>> = BTreeMap::new();
        for item in all {
            let dir = match item.0.split_once('/') {
                Some((d, _)) => d.to_owned(),
                None => ".".to_owned(),
            };
            by_dir.entry(dir).or_default().push(item);
        }

        let mut dir_queues: Vec<(u64, std::collections::VecDeque<(String, i64)>)> = by_dir
            .into_values()
            .map(|mut list| {
                list.sort_by(|a, b| {
                    b.2.cmp(&a.2)
                        .then_with(|| a.0.matches('/').count().cmp(&b.0.matches('/').count()))
                        .then_with(|| b.1.cmp(&a.1))
                        .then_with(|| a.0.cmp(&b.0))
                });
                let max_score = list.first().map(|x| x.2).unwrap_or(0);
                let q = list
                    .into_iter()
                    .map(|(p, l, _)| (p, l))
                    .collect::<std::collections::VecDeque<_>>();
                (max_score, q)
            })
            .collect();
        dir_queues.sort_by_key(|a| std::cmp::Reverse(a.0));

        let mut out = Vec::new();
        while out.len() < limit {
            let mut progressed = false;
            for (_, q) in &mut dir_queues {
                if let Some(item) = q.pop_front() {
                    out.push(item);
                    progressed = true;
                    if out.len() >= limit {
                        break;
                    }
                }
            }
            if !progressed {
                break;
            }
        }
        Ok(out)
    })
}
