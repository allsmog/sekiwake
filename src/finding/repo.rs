use std::collections::HashSet;

use rusqlite::{Connection, params};

use crate::finding::evidence::snapshot_code_slice;
use crate::finding::report::normalize_severity;
use crate::finding::{
    DetailedFinding, FindingRecord, NewFinding, SavedFinding, VerificationRecord,
};
use crate::platform::Store;

const DEDUP_LINE_PROXIMITY: i64 = 5;

pub fn record_finding(store: &Store, input: NewFinding<'_>) -> Result<SavedFinding, String> {
    let counterevidence = input.counterevidence.trim();
    if counterevidence.is_empty() {
        return Err(
            "counterevidence is required: state which guard, sanitizer, or caller check you inspected and why it does not prevent this issue"
                .to_owned(),
        );
    }
    let sev = normalize_severity(input.severity);
    let ev = snapshot_code_slice(
        store,
        input.repo_root,
        input.file_path,
        input.line_start,
        input.line_end,
    )?;

    let dedup_key = format!(
        "{}:{}:{}",
        normalize_class_key(input.vuln_class),
        ev.norm_path,
        ev.line_start
    );
    let payload = serde_json::json!({
        "name": input.name,
        "vuln_class": input.vuln_class,
        "severity": sev,
        "file_path": ev.norm_path,
        "line_start": ev.line_start,
        "line_end": ev.line_end,
    })
    .to_string();

    store.with_conn(|conn| {
        let tx = conn
            .unchecked_transaction()
            .map_err(|e| format!("begin finding transaction failed: {e}"))?;

        if !input.force_register
            && let Some(existing_id) = find_duplicate_in_conn(
                &tx,
                input.run_id,
                &dedup_key,
                input.vuln_class,
                &ev.norm_path,
                ev.line_start as i64,
                ev.line_end as i64,
            )?
        {
            return Ok(SavedFinding {
                id: existing_id,
                duplicate: true,
            });
        }

        tx.execute(
            "INSERT INTO exploration_nodes(run_id, kind, state, owner, payload)
             VALUES (?1, 'finding', 'confirmed', ?2, ?3)",
            params![input.run_id, input.worker, payload],
        )
        .map_err(|e| format!("insert finding node failed: {e}"))?;
        let node_id = tx.last_insert_rowid();

        tx.execute(
            "INSERT OR IGNORE INTO exploration_edges(run_id, src_id, dst_id, rel)
             VALUES (?1, ?2, ?3, 'proves')",
            params![input.run_id, input.parent_node_id, node_id],
        )
        .map_err(|e| format!("insert finding edge failed: {e}"))?;

        let expected_asset_id: Option<i64> = match tx.query_row::<i64, _, _>(
            "SELECT id FROM assets WHERE target_id = ?1 AND kind = 'module' AND canonical_key = ?2",
            params![input.target_id, ev.norm_path],
            |r| r.get(0),
        ) {
            Ok(asset_id) => Some(asset_id),
            Err(rusqlite::Error::QueryReturnedNoRows) => None,
            Err(e) => return Err(format!("lookup module asset failed: {e}")),
        };
        if let Some(asset_id) = expected_asset_id {
            tx.execute(
                "INSERT OR IGNORE INTO exploration_anchors(node_id, asset_id) VALUES (?1, ?2)",
                params![node_id, asset_id],
            )
            .map_err(|e| format!("insert finding anchor failed: {e}"))?;
        }

        tx.execute(
            "INSERT INTO findings(run_id, node_id, dedup_key, vuln_class, name, severity, summary, counterevidence, proof_level, report_md)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'source_trace', ?9)",
            params![
                input.run_id,
                node_id,
                dedup_key,
                input.vuln_class,
                input.name,
                sev,
                input.summary,
                counterevidence,
                input.report_md,
            ],
        )
        .map_err(|e| format!("insert finding failed: {e}"))?;
        let finding_id = tx.last_insert_rowid();

        tx.execute(
            "INSERT OR IGNORE INTO evidence_snapshots(id, kind, file_path, line_start, line_end, blob_sha256, blob_len)
             VALUES (?1, 'code_slice', ?2, ?3, ?4, ?5, ?6)",
            params![
                ev.snap_id,
                ev.norm_path,
                ev.line_start as i64,
                ev.line_end as i64,
                ev.blob_sha,
                ev.blob_len
            ],
        )
        .map_err(|e| format!("insert evidence snapshot failed: {e}"))?;

        tx.execute(
            "INSERT OR IGNORE INTO finding_evidence_bindings(finding_id, snapshot_id, role, position)
             VALUES (?1, ?2, 'sink', 0)",
            params![finding_id, ev.snap_id],
        )
        .map_err(|e| format!("bind evidence failed: {e}"))?;

        // Per-report integrity verification before commit: ensures parent edge,
        // finding row, evidence snapshot + digest binding, and module anchor (if applicable)
        // all exist before committing. Any violation rolls back the entire write cleanly.
        let edge_ok: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM exploration_edges
                 WHERE run_id = ?1 AND src_id = ?2 AND dst_id = ?3 AND rel = 'proves'",
                params![input.run_id, input.parent_node_id, node_id],
                |r| r.get(0),
            )
            .map_err(|e| format!("verify finding edge failed: {e}"))?;
        if edge_ok == 0 {
            return Err("integrity check failed: missing parent proves edge".to_owned());
        }
        let binding_ok: i64 = tx
            .query_row(
                "SELECT COUNT(*)
                 FROM findings f
                 JOIN finding_evidence_bindings b ON b.finding_id = f.id AND b.role = 'sink' AND b.position = 0
                 JOIN evidence_snapshots e ON e.id = b.snapshot_id
                 WHERE f.id = ?1 AND f.run_id = ?2 AND f.node_id = ?3
                   AND e.id = ?4 AND e.blob_sha256 = ?5",
                params![finding_id, input.run_id, node_id, ev.snap_id, ev.blob_sha],
                |r| r.get(0),
            )
            .map_err(|e| format!("verify finding evidence binding failed: {e}"))?;
        if binding_ok == 0 {
            return Err("integrity check failed: missing finding or evidence digest binding".to_owned());
        }
        if let Some(asset_id) = expected_asset_id {
            let anchor_ok: i64 = tx
                .query_row(
                    "SELECT COUNT(*) FROM exploration_anchors WHERE node_id = ?1 AND asset_id = ?2",
                    params![node_id, asset_id],
                    |r| r.get(0),
                )
                .map_err(|e| format!("verify finding anchor failed: {e}"))?;
            if anchor_ok == 0 {
                return Err("integrity check failed: missing module asset anchor".to_owned());
            }
        }

        tx.commit()
            .map_err(|e| format!("commit finding transaction failed: {e}"))?;

        Ok(SavedFinding {
            id: finding_id,
            duplicate: false,
        })
    })
}

pub fn list_findings(store: &Store, run_id: i64) -> Result<Vec<FindingRecord>, String> {
    store.with_conn(|conn| {
        let mut stmt = conn
            .prepare(
                "SELECT f.id, f.vuln_class, f.name, f.severity, f.summary, f.counterevidence, f.proof_level,
                        COALESCE(e.file_path, ''), COALESCE(e.line_start, 0), COALESCE(e.line_end, 0),
                        f.report_md
                 FROM findings f
                 LEFT JOIN finding_evidence_bindings b ON b.finding_id = f.id AND b.position = 0
                 LEFT JOIN evidence_snapshots e ON e.id = b.snapshot_id
                 WHERE f.run_id = ?1
                 ORDER BY f.id ASC",
            )
            .map_err(|e| format!("query findings failed: {e}"))?;
        let rows = stmt
            .query_map(params![run_id], |r| {
                Ok(FindingRecord {
                    id: r.get(0)?,
                    vuln_class: r.get(1)?,
                    name: r.get(2)?,
                    severity: r.get(3)?,
                    summary: r.get(4)?,
                    counterevidence: r.get(5)?,
                    proof_level: r.get(6)?,
                    file_path: r.get(7)?,
                    line_start: r.get(8)?,
                    line_end: r.get(9)?,
                    report_md: r.get(10)?,
                })
            })
            .map_err(|e| format!("read findings failed: {e}"))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| format!("row decode failed: {e}"))?);
        }
        Ok(out)
    })
}

pub fn list_findings_detailed(store: &Store, run_id: i64) -> Result<Vec<DetailedFinding>, String> {
    store.with_conn(|conn| {
        let repo_root: Option<std::path::PathBuf> = conn
            .query_row(
                "SELECT t.repo_path FROM runs r JOIN targets t ON t.id = r.target_id WHERE r.id = ?1",
                params![run_id],
                |r| r.get::<_, String>(0),
            )
            .ok()
            .map(std::path::PathBuf::from);
        let mut stmt = conn
            .prepare(
                "SELECT f.id, f.run_id, f.vuln_class, f.name, f.severity, f.status,
                        f.verification_status, f.proof_level, COALESCE(n.owner, ''),
                        f.summary, f.counterevidence,
                        COALESCE(e.file_path, ''), COALESCE(e.line_start, 0), COALESCE(e.line_end, 0),
                        COALESCE(e.blob_sha256, ''), f.report_md, f.created_at
                 FROM findings f
                 LEFT JOIN exploration_nodes n ON n.id = f.node_id
                 LEFT JOIN finding_evidence_bindings b ON b.finding_id = f.id AND b.position = 0
                 LEFT JOIN evidence_snapshots e ON e.id = b.snapshot_id
                 WHERE f.run_id = ?1
                 ORDER BY CASE f.severity
                     WHEN 'critical' THEN 1
                     WHEN 'high' THEN 2
                     WHEN 'medium' THEN 3
                     WHEN 'low' THEN 4
                     ELSE 5
                 END, f.id ASC",
            )
            .map_err(|e| format!("query detailed findings failed: {e}"))?;
        let rows = stmt
            .query_map(params![run_id], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, String>(7)?,
                    r.get::<_, String>(8)?,
                    r.get::<_, String>(9)?,
                    r.get::<_, String>(10)?,
                    r.get::<_, String>(11)?,
                    r.get::<_, i64>(12)?,
                    r.get::<_, i64>(13)?,
                    r.get::<_, String>(14)?,
                    r.get::<_, String>(15)?,
                    r.get::<_, String>(16)?,
                ))
            })
            .map_err(|e| format!("map detailed findings failed: {e}"))?;

        let mut v_stmt = conn
            .prepare(
                "SELECT id, mode, verdict, notes, created_at
                 FROM finding_verifications
                 WHERE finding_id = ?1
                 ORDER BY id DESC",
            )
            .map_err(|e| format!("prepare verifications failed: {e}"))?;

        let mut out = Vec::new();
        for row in rows {
            let (
                id,
                rid,
                vuln_class,
                name,
                severity,
                status,
                verification_status,
                proof_level,
                worker,
                summary,
                counterevidence,
                file_path,
                line_start,
                line_end,
                blob_sha256,
                report_md,
                created_at,
            ) = row.map_err(|e| format!("decode detailed finding failed: {e}"))?;
            let code_slice = if !blob_sha256.is_empty() {
                std::fs::read_to_string(store.blob_path(&blob_sha256)).unwrap_or_default()
            } else {
                String::new()
            };
            let verifications: Vec<VerificationRecord> = v_stmt
                .query_map(params![id], |vr| {
                    Ok(VerificationRecord {
                        id: vr.get(0)?,
                        mode: vr.get(1)?,
                        verdict: vr.get(2)?,
                        notes: vr.get(3)?,
                        created_at: vr.get(4)?,
                    })
                })
                .map_err(|e| format!("query verifications failed: {e}"))?
                .flatten()
                .collect();
            let quality = crate::finding::evaluate_finding_quality(
                repo_root.as_deref(),
                &file_path,
                line_start,
                line_end,
                &blob_sha256,
                &proof_level,
                &verification_status,
                &verifications,
            );
            out.push(DetailedFinding {
                id,
                run_id: rid,
                vuln_class,
                name,
                severity,
                status,
                verification_status,
                proof_level,
                worker,
                summary,
                counterevidence,
                file_path,
                line_start,
                line_end,
                blob_sha256,
                code_slice,
                report_md,
                created_at,
                quality,
                verifications,
            });
        }
        Ok(out)
    })
}

pub fn update_finding_status(store: &Store, finding_id: i64, status: &str) -> Result<(), String> {
    let norm = status.trim().to_ascii_lowercase();
    if !matches!(
        norm.as_str(),
        "open" | "confirmed" | "false_positive" | "fixed"
    ) {
        return Err(format!(
            "invalid finding status '{status}'; expected open, confirmed, false_positive, or fixed"
        ));
    }
    store.with_conn(|conn| {
        let changed = conn
            .execute(
                "UPDATE findings SET status = ?1 WHERE id = ?2",
                params![norm, finding_id],
            )
            .map_err(|e| format!("update finding status failed: {e}"))?;
        if changed == 0 {
            return Err(format!("finding #{finding_id} not found"));
        }
        Ok(())
    })
}

pub struct VerificationInput<'a> {
    pub finding_id: i64,
    pub mode: &'a str,
    pub verdict: &'a str,
    pub notes: &'a str,
    pub twin_spec_json: &'a str,
    pub promote_executed: bool,
}

fn proof_rank(level: &str) -> u8 {
    match level {
        "signal_only" => 0,
        "source_trace" => 1,
        "executed" => 2,
        _ => 1,
    }
}

/// Monotonic single writer of finding verification state:
/// - `proof_level` only moves upward (`signal_only` -> `source_trace` -> `executed`).
/// - `live_url` and `digital_twin` modes never write `disproved` (preventing flaky PoCs
///   or missing auth from dismissing real static bugs).
/// - `inconclusive` or `blocked` never downgrades an already-`verified` or `executed` finding.
pub fn apply_verification(store: &Store, input: VerificationInput<'_>) -> Result<i64, String> {
    if !matches!(input.mode, "static_falsifier" | "live_url" | "digital_twin") {
        return Err(format!("invalid verification mode '{}'", input.mode));
    }
    if !matches!(
        input.verdict,
        "reproduced" | "disproved" | "inconclusive" | "blocked"
    ) {
        return Err(format!("invalid verification verdict '{}'", input.verdict));
    }
    if input.verdict == "disproved" && matches!(input.mode, "live_url" | "digital_twin") {
        return Err(format!(
            "{} mode cannot mark a finding disproved; record inconclusive instead",
            input.mode
        ));
    }
    store.with_conn(|conn| {
        let tx = conn
            .unchecked_transaction()
            .map_err(|e| format!("begin verification tx failed: {e}"))?;
        let (cur_proof, cur_vstatus): (String, String) = tx
            .query_row(
                "SELECT proof_level, verification_status FROM findings WHERE id = ?1",
                params![input.finding_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(|_| format!("finding #{} not found", input.finding_id))?;

        let spec = if input.twin_spec_json.trim().is_empty() {
            "{}"
        } else {
            input.twin_spec_json
        };
        tx.execute(
            "INSERT INTO finding_verifications(finding_id, mode, verdict, notes, twin_spec)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                input.finding_id,
                input.mode,
                input.verdict,
                input.notes,
                spec
            ],
        )
        .map_err(|e| format!("insert finding verification failed: {e}"))?;
        let verification_id = tx.last_insert_rowid();

        let next_proof = if input.promote_executed && input.verdict == "reproduced" {
            if proof_rank("executed") >= proof_rank(&cur_proof) {
                "executed"
            } else {
                cur_proof.as_str()
            }
        } else {
            cur_proof.as_str()
        };

        let next_vstatus = match input.verdict {
            "reproduced" => "verified",
            "disproved" => {
                if cur_proof == "executed" {
                    cur_vstatus.as_str()
                } else {
                    "disproved"
                }
            }
            "blocked" => {
                if cur_vstatus == "verified" || cur_proof == "executed" {
                    cur_vstatus.as_str()
                } else {
                    "blocked"
                }
            }
            // `inconclusive` preserves whatever stronger verification status already existed.
            _ => cur_vstatus.as_str(),
        };

        tx.execute(
            "UPDATE findings SET proof_level = ?1, verification_status = ?2 WHERE id = ?3",
            params![next_proof, next_vstatus, input.finding_id],
        )
        .map_err(|e| format!("update verification_status failed: {e}"))?;
        tx.commit()
            .map_err(|e| format!("commit verification failed: {e}"))?;
        Ok(verification_id)
    })
}

pub fn record_verification(
    store: &Store,
    finding_id: i64,
    mode: &str,
    verdict: &str,
    notes: &str,
) -> Result<(), String> {
    apply_verification(
        store,
        VerificationInput {
            finding_id,
            mode,
            verdict,
            notes,
            twin_spec_json: "{}",
            promote_executed: false,
        },
    )?;
    Ok(())
}

fn find_duplicate_in_conn(
    conn: &Connection,
    run_id: i64,
    dedup_key: &str,
    vuln_class: &str,
    norm_path: &str,
    line_start: i64,
    line_end: i64,
) -> Result<Option<i64>, String> {
    let cand_tokens = class_tokens(vuln_class);
    match conn.query_row::<i64, _, _>(
        "SELECT id FROM findings WHERE run_id = ?1 AND dedup_key = ?2 LIMIT 1",
        params![run_id, dedup_key],
        |r| r.get(0),
    ) {
        Ok(id) => return Ok(Some(id)),
        Err(rusqlite::Error::QueryReturnedNoRows) => {}
        Err(e) => return Err(format!("dedup check failed: {e}")),
    }
    if cand_tokens.is_empty() {
        return Ok(None);
    }
    let mut stmt = conn
        .prepare(
            "SELECT f.id, f.vuln_class, COALESCE(e.line_start, 0), COALESCE(e.line_end, 0)
             FROM findings f
             JOIN finding_evidence_bindings b ON b.finding_id = f.id AND b.position = 0
             JOIN evidence_snapshots e ON e.id = b.snapshot_id
             WHERE f.run_id = ?1 AND e.file_path = ?2 AND f.status != 'false_positive'
             ORDER BY f.id ASC",
        )
        .map_err(|e| format!("proximity dedup query failed: {e}"))?;
    let rows = stmt
        .query_map(params![run_id, norm_path], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, i64>(3)?,
            ))
        })
        .map_err(|e| format!("proximity dedup map failed: {e}"))?;
    for row in rows.flatten() {
        let (id, existing_class, ex_start, ex_end) = row;
        let near = line_start <= ex_end + DEDUP_LINE_PROXIMITY
            && ex_start <= line_end + DEDUP_LINE_PROXIMITY;
        if near {
            let ex_tokens = class_tokens(&existing_class);
            let overlap = ex_tokens.intersection(&cand_tokens).count();
            if !ex_tokens.is_empty()
                && (overlap >= 2
                    || cand_tokens.is_subset(&ex_tokens)
                    || ex_tokens.is_subset(&cand_tokens))
            {
                return Ok(Some(id));
            }
        }
    }
    Ok(None)
}

fn normalize_class_key(raw: &str) -> String {
    let mut out = String::new();
    let mut prev_sep = true;
    for ch in raw.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_sep = false;
        } else if !prev_sep {
            out.push('_');
            prev_sep = true;
        }
    }
    out.trim_matches('_').to_owned()
}

fn class_tokens(raw: &str) -> HashSet<String> {
    normalize_class_key(raw)
        .split('_')
        .filter(|tok| tok.len() >= 3)
        .map(str::to_owned)
        .collect()
}
