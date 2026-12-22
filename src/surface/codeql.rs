use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::io::Write as _;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use crate::governance::{confine_indexed, fresh_nonce, is_env_file};
use crate::platform::hex_sha256;
use crate::surface::{AstHit, SymbolIndex};

static QL_COUNTER: AtomicU64 = AtomicU64::new(1);
static CODEQL_TEMP_ROOT: Mutex<Option<PathBuf>> = Mutex::new(None);

const MAX_SINKS_PER_QUERY: usize = 24;
const MAX_HITS_PER_SINK: usize = 4;
const MAX_UNQUALIFIED_CALL_FREQ: usize = 35;
const CODEQL_DB_TIMEOUT: Duration = Duration::from_secs(90);
const CODEQL_QUERY_TIMEOUT: Duration = Duration::from_secs(90);
const CODEQL_FAST_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Clone)]
pub struct CodeqlSinkSpec {
    pub receiver: String,
    pub sink_name: String,
    pub vuln_class: String,
    pub rationale: String,
}

#[derive(Debug, Clone)]
pub struct CodeqlFlowHit {
    pub sink_name: String,
    pub source_loc: String,
    pub hit: AstHit,
}

/// Builds (or reuses a cached) CodeQL database for `repo_root` and executes one
/// batched interprocedural `TaintTracking::Global` query covering `sinks`.
/// Uses receiver qualification and empirical `SymbolIndex` call frequency instead
/// of any hardcoded method blocklist.
pub fn run_codeql_taint_sinks(
    repo_root: &Path,
    files: &[String],
    symbols: &SymbolIndex,
    sinks: &[CodeqlSinkSpec],
    limit: usize,
) -> Result<Vec<CodeqlFlowHit>, String> {
    if sinks.is_empty() {
        return Ok(Vec::new());
    }
    let lang = detect_codeql_language(files)
        .ok_or_else(|| "no CodeQL-supported language found in repo".to_owned())?;
    let pack_ver = find_cached_pack_version(lang)
        .ok_or_else(|| format!("no locally cached codeql/{lang}-all pack found"))?;
    let db_path = ensure_codeql_db(repo_root, files, lang)?;

    let clean_sinks = select_sinks_by_specificity(sinks, symbols);
    if clean_sinks.is_empty() {
        return Ok(Vec::new());
    }

    let ql_body = render_taint_query(lang, &clean_sinks)?;
    let work_dir = create_private_temp_dir("q")?;

    let qlpack = format!(
        "name: sekiwake/variant\nversion: 0.0.1\ndependencies:\n  codeql/{lang}-all: \"{pack_ver}\"\n"
    );
    if let Err(e) = fs::write(work_dir.join("qlpack.yml"), qlpack) {
        let _ = fs::remove_dir_all(&work_dir);
        return Err(format!("write qlpack.yml failed: {e}"));
    }
    let ql_path = work_dir.join("variant_taint.ql");
    if let Err(e) = fs::write(&ql_path, ql_body) {
        let _ = fs::remove_dir_all(&work_dir);
        return Err(format!("write variant_taint.ql failed: {e}"));
    }
    let bqrs_path = work_dir.join("results.bqrs");

    let mut install_cmd = Command::new("codeql");
    install_cmd
        .current_dir(&work_dir)
        .args(["pack", "install", "--no-strict-mode"]);
    let install_out = match run_cmd_with_timeout(&mut install_cmd, CODEQL_FAST_TIMEOUT) {
        Ok(o) => o,
        Err(e) => {
            let _ = fs::remove_dir_all(&work_dir);
            return Err(e);
        }
    };
    if !install_out.status.success() {
        let _ = fs::remove_dir_all(&work_dir);
        return Err(format!(
            "codeql pack install failed: {}",
            String::from_utf8_lossy(&install_out.stderr)
                .chars()
                .take(240)
                .collect::<String>()
        ));
    }

    let mut run_cmd = Command::new("codeql");
    run_cmd
        .current_dir(&work_dir)
        .args(["query", "run", "-d"])
        .arg(&db_path)
        .args(["--threads=4", "--output"])
        .arg(&bqrs_path)
        .arg(&ql_path);
    let run_out = match run_cmd_with_timeout(&mut run_cmd, CODEQL_QUERY_TIMEOUT) {
        Ok(o) => o,
        Err(e) => {
            let _ = fs::remove_dir_all(&work_dir);
            return Err(e);
        }
    };
    if !run_out.status.success() || !bqrs_path.exists() {
        let stderr = String::from_utf8_lossy(&run_out.stderr).to_string();
        let _ = fs::remove_dir_all(&work_dir);
        return Err(format!(
            "codeql query run failed: {}",
            stderr.chars().take(240).collect::<String>()
        ));
    }

    let mut dec_cmd = Command::new("codeql");
    dec_cmd
        .args(["bqrs", "decode", "--format=csv"])
        .arg(&bqrs_path);
    let dec_out = match run_cmd_with_timeout(&mut dec_cmd, CODEQL_FAST_TIMEOUT) {
        Ok(o) => o,
        Err(e) => {
            let _ = fs::remove_dir_all(&work_dir);
            return Err(e);
        }
    };
    let _ = fs::remove_dir_all(&work_dir);

    let csv = String::from_utf8_lossy(&dec_out.stdout);
    Ok(parse_codeql_csv(&csv, limit))
}

/// Data-driven sink selection: keeps receiver-qualified sinks as-is, skips
/// unqualified names that are empirically ubiquitous across the repo (high AST
/// call frequency in `SymbolIndex`), and orders rarer sinks first.
pub fn select_sinks_by_specificity(
    sinks: &[CodeqlSinkSpec],
    symbols: &SymbolIndex,
) -> Vec<(String, String)> {
    let mut unique: BTreeSet<(String, String)> = BTreeSet::new();
    for s in sinks {
        let sn = s.sink_name.trim();
        let rx = s
            .receiver
            .trim()
            .trim_end_matches('.')
            .rsplit('.')
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        if !is_valid_ident(sn) {
            continue;
        }
        let clean_rx = if is_valid_ident(&rx) {
            rx
        } else {
            String::new()
        };
        // If no receiver was given and this bare method name is ubiquitous in the repo,
        // skip it instead of maintaining a hardcoded English blocklist.
        if clean_rx.is_empty() && symbols.call_count(sn) >= MAX_UNQUALIFIED_CALL_FREQ {
            continue;
        }
        unique.insert((clean_rx, sn.to_owned()));
    }
    let mut ordered: Vec<(String, String)> = unique.into_iter().collect();
    ordered.sort_by_key(|(rx, sn)| {
        let lookup = if rx.is_empty() {
            sn.clone()
        } else {
            format!("{rx}.{sn}")
        };
        (symbols.call_count(&lookup), rx.clone(), sn.clone())
    });
    ordered.truncate(MAX_SINKS_PER_QUERY);
    ordered
}

fn create_private_dir_exact(path: &Path) -> std::io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn private_codeql_root() -> Result<PathBuf, String> {
    let mut guard = CODEQL_TEMP_ROOT
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(root) = guard.as_ref()
        && fs::symlink_metadata(root).is_ok_and(|m| m.file_type().is_dir())
    {
        return Ok(root.clone());
    }
    for _ in 0..4 {
        let nonce = fresh_nonce();
        let candidate =
            std::env::temp_dir().join(format!("sekiwake-codeql-{}-{nonce}", std::process::id()));
        match create_private_dir_exact(&candidate) {
            Ok(()) => {
                *guard = Some(candidate.clone());
                return Ok(candidate);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("create private codeql temp root failed: {e}")),
        }
    }
    Err("failed to create unique private codeql temp root".to_owned())
}

fn create_private_temp_dir(prefix: &str) -> Result<PathBuf, String> {
    let root = private_codeql_root()?;
    let seq = QL_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nonce = fresh_nonce();
    let dir = root.join(format!("{prefix}-{seq}-{nonce}"));
    create_private_dir_exact(&dir).map_err(|e| format!("create private codeql dir failed: {e}"))?;
    Ok(dir)
}

fn normalize_staged_rel(rel: &str) -> Option<String> {
    let trimmed = rel.trim().replace('\\', "/");
    let mut parts = Vec::new();
    for comp in Path::new(&trimmed).components() {
        match comp {
            Component::Normal(s) => parts.push(s.to_str()?),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    if parts.is_empty() {
        return None;
    }
    for (i, part) in parts.iter().enumerate() {
        if *part == ".git" {
            return None;
        }
        if i + 1 < parts.len() && part.starts_with('.') && *part != ".github" {
            return None;
        }
    }
    let norm = parts.join("/");
    let lower = norm.to_ascii_lowercase();
    let mut name = lower.rsplit('/').next().unwrap_or(&lower);
    for suffix in ["~", ".bak", ".backup", ".old", ".orig", ".save", ".swp"] {
        name = name.strip_suffix(suffix).unwrap_or(name);
    }
    let ext = name.rsplit_once('.').map(|(_, e)| e).unwrap_or("");
    let is_template = matches!(ext, "example" | "sample" | "template" | "dist" | "defaults");
    if !is_template && is_env_file(name) {
        return None;
    }
    Some(norm)
}

/// Copies only the non-symlink indexed `files` into a private `0o700` staging directory
/// so host `codeql` never reads untracked or excluded local secret files in `repo_root`.
fn stage_indexed_files(repo_root: &Path, files: &[String]) -> Result<PathBuf, String> {
    let canonical_root = repo_root
        .canonicalize()
        .map_err(|e| format!("cannot canonicalize repo_root: {e}"))?;
    let staged_dir = create_private_temp_dir("stage")?;
    for rel in files {
        let Some(norm) = normalize_staged_rel(rel) else {
            continue;
        };
        let raw_abs = canonical_root.join(&norm);
        let Ok(meta) = fs::symlink_metadata(&raw_abs) else {
            continue;
        };
        if !meta.file_type().is_file() {
            continue;
        }
        let Ok(abs) = confine_indexed(&canonical_root, &norm) else {
            continue;
        };
        let dest = staged_dir.join(&norm);
        if let Some(parent) = dest.parent() {
            let mut builder = fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            if builder.recursive(true).create(parent).is_err() {
                continue;
            }
        }
        let Ok(bytes) = fs::read(&abs) else {
            continue;
        };
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let Ok(mut file) = opts.open(&dest) else {
            continue;
        };
        if file.write_all(&bytes).is_err() {
            let _ = fs::remove_file(&dest);
        }
    }
    Ok(staged_dir)
}

fn ensure_codeql_db(repo_root: &Path, files: &[String], lang: &str) -> Result<PathBuf, String> {
    let canonical = repo_root
        .canonicalize()
        .map_err(|e| format!("cannot canonicalize repo_root: {e}"))?;
    let max_mtime: u64 = files
        .iter()
        .take(400)
        .filter_map(|rel| {
            let norm = normalize_staged_rel(rel)?;
            let abs = confine_indexed(&canonical, &norm).ok()?;
            fs::metadata(abs).ok()?.modified().ok()
        })
        .filter_map(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .max()
        .unwrap_or(0);
    let key = hex_sha256(
        format!("{}:{lang}:{}:{max_mtime}", canonical.display(), files.len()).as_bytes(),
    )[..16]
        .to_owned();
    let root = private_codeql_root()?;
    let db_path = root.join(format!("db-{key}"));
    if db_path.join("codeql-database.yml").exists() {
        return Ok(db_path);
    }
    let staged_dir = stage_indexed_files(&canonical, files)?;
    let mut db_cmd = Command::new("codeql");
    db_cmd
        .args(["database", "create"])
        .arg(&db_path)
        .args([&format!("--language={lang}"), "--threads=4", "--overwrite"])
        .arg(format!("--source-root={}", staged_dir.display()));
    let out = run_cmd_with_timeout(&mut db_cmd, CODEQL_DB_TIMEOUT);
    let _ = fs::remove_dir_all(&staged_dir);
    let out = out?;
    if !out.status.success() || !db_path.join("codeql-database.yml").exists() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let _ = fs::remove_dir_all(&db_path);
        return Err(format!(
            "codeql database create failed: {}",
            stderr.chars().take(240).collect::<String>()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&db_path, fs::Permissions::from_mode(0o700));
    }
    Ok(db_path)
}

/// Runs a subprocess in its own process group with a stripped environment
/// (preventing API keys or secrets from leaking to child tools) and terminates
/// the entire group if `timeout` elapses.
fn run_cmd_with_timeout(cmd: &mut Command, timeout: Duration) -> Result<Output, String> {
    cmd.env_clear();
    for key in [
        "PATH",
        "HOME",
        "TMPDIR",
        "USER",
        "LANG",
        "LC_ALL",
        "JAVA_HOME",
        "CODEQL_HOME",
    ] {
        if let Some(val) = std::env::var_os(key) {
            cmd.env(key, val);
        }
    }
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to spawn codeql: {e}"))?;
    #[cfg(unix)]
    let pid = child.id();
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => {
                return child
                    .wait_with_output()
                    .map_err(|e| format!("failed to collect codeql output: {e}"));
            }
            Ok(None) => {
                if start.elapsed() >= timeout {
                    #[cfg(unix)]
                    {
                        let _ = Command::new("kill")
                            .env_clear()
                            .args(["-9", &format!("-{pid}")])
                            .output();
                    }
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("codeql timed out after {}s", timeout.as_secs()));
                }
                std::thread::sleep(Duration::from_millis(150));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("codeql wait error: {e}"));
            }
        }
    }
}

pub fn render_taint_query(lang: &str, specs: &[(String, String)]) -> Result<String, String> {
    if specs.is_empty() {
        return Err("at least one sink spec is required".to_owned());
    }
    match lang {
        "javascript" => {
            let clauses: Vec<String> = specs
                .iter()
                .map(|(rx, sn)| {
                    if rx.is_empty() {
                        format!(
                            "    ((call.(DataFlow::MethodCallNode).getMethodName() = \"{sn}\" or call.getCalleeName() = \"{sn}\") and sinkName = \"{sn}\")"
                        )
                    } else {
                        format!(
                            "    (call.(DataFlow::MethodCallNode).getMethodName() = \"{sn}\" and call.(DataFlow::MethodCallNode).getReceiver().toString().toLowerCase().matches(\"%{rx}%\") and sinkName = \"{rx}.{sn}\")"
                        )
                    }
                })
                .collect();
            let body = clauses.join("\n    or\n");
            Ok(format!(
                "import javascript\n\n\
                 predicate isSinkCall(DataFlow::InvokeNode call, string sinkName, DataFlow::Node arg) {{\n\
                 \x20 (\n\
                 {body}\n\
                 \x20 )\n\
                 \x20 and arg = call.getAnArgument()\n\
                 }}\n\n\
                 module VariantFlow implements DataFlow::ConfigSig {{\n\
                 \x20 predicate isSource(DataFlow::Node src) {{\n\
                 \x20   src instanceof RemoteFlowSource\n\
                 \x20 }}\n\
                 \x20 predicate isSink(DataFlow::Node sink) {{\n\
                 \x20   exists(DataFlow::InvokeNode call, string sinkName | isSinkCall(call, sinkName, sink))\n\
                 \x20 }}\n\
                 }}\n\
                 module Flow = TaintTracking::Global<VariantFlow>;\n\n\
                 from Flow::PathNode source, Flow::PathNode sink, DataFlow::InvokeNode call, string sinkName\n\
                 where\n\
                 \x20 Flow::flowPath(source, sink)\n\
                 \x20 and isSinkCall(call, sinkName, sink.getNode())\n\
                 select\n\
                 \x20 sinkName,\n\
                 \x20 source.getNode().getLocation().getFile().getRelativePath() + \":\" + source.getNode().getLocation().getStartLine().toString(),\n\
                 \x20 sink.getNode().getLocation().getFile().getRelativePath(),\n\
                 \x20 sink.getNode().getLocation().getStartLine(),\n\
                 \x20 sink.getNode().toString()\n"
            ))
        }
        "python" => {
            let clauses: Vec<String> = specs
                .iter()
                .map(|(rx, sn)| {
                    if rx.is_empty() {
                        format!(
                            "    (call.getFunction().(DataFlow::AttrRead).getAttributeName() = \"{sn}\" and sinkName = \"{sn}\")"
                        )
                    } else {
                        format!(
                            "    (call.getFunction().(DataFlow::AttrRead).getAttributeName() = \"{sn}\" and call.getFunction().(DataFlow::AttrRead).getObject().toString().toLowerCase().matches(\"%{rx}%\") and sinkName = \"{rx}.{sn}\")"
                        )
                    }
                })
                .collect();
            let body = clauses.join("\n    or\n");
            Ok(format!(
                "import python\n\
                 import semmle.python.dataflow.new.DataFlow\n\
                 import semmle.python.dataflow.new.TaintTracking\n\
                 import semmle.python.dataflow.new.RemoteFlowSources\n\n\
                 predicate isSinkCall(DataFlow::CallCfgNode call, string sinkName, DataFlow::Node arg) {{\n\
                 \x20 (\n\
                 {body}\n\
                 \x20 )\n\
                 \x20 and arg = call.getArg(_)\n\
                 }}\n\n\
                 module VariantFlow implements DataFlow::ConfigSig {{\n\
                 \x20 predicate isSource(DataFlow::Node src) {{ src instanceof RemoteFlowSource }}\n\
                 \x20 predicate isSink(DataFlow::Node sink) {{ exists(DataFlow::CallCfgNode c, string s | isSinkCall(c, s, sink)) }}\n\
                 }}\n\
                 module Flow = TaintTracking::Global<VariantFlow>;\n\n\
                 from Flow::PathNode source, Flow::PathNode sink, DataFlow::CallCfgNode call, string sinkName\n\
                 where Flow::flowPath(source, sink) and isSinkCall(call, sinkName, sink.getNode())\n\
                 select\n\
                 \x20 sinkName,\n\
                 \x20 source.getNode().getLocation().getFile().getRelativePath() + \":\" + source.getNode().getLocation().getStartLine().toString(),\n\
                 \x20 sink.getNode().getLocation().getFile().getRelativePath(),\n\
                 \x20 sink.getNode().getLocation().getStartLine(),\n\
                 \x20 sink.getNode().toString()\n"
            ))
        }
        _ => Err(format!(
            "CodeQL taint template unsupported for language '{lang}'"
        )),
    }
}

pub fn parse_codeql_csv(csv: &str, limit: usize) -> Vec<CodeqlFlowHit> {
    let mut hits = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut per_sink: HashMap<String, usize> = HashMap::new();
    for (idx, line) in csv.lines().enumerate() {
        if idx == 0 || line.trim().is_empty() {
            continue;
        }
        let cols = split_csv_row(line);
        if cols.len() < 5 {
            continue;
        }
        let sink_name = cols[0].trim().to_owned();
        let source_loc = cols[1].trim().to_owned();
        let file_path = cols[2].trim().replace('\\', "/");
        let line_no = cols[3].trim().parse::<usize>().unwrap_or(0);
        let snippet: String = cols[4].trim().chars().take(240).collect();
        if file_path.is_empty() || line_no == 0 {
            continue;
        }
        if per_sink.get(&sink_name).copied().unwrap_or(0) >= MAX_HITS_PER_SINK {
            continue;
        }
        if !seen.insert((file_path.clone(), line_no, sink_name.clone())) {
            continue;
        }
        *per_sink.entry(sink_name.clone()).or_insert(0) += 1;
        hits.push(CodeqlFlowHit {
            sink_name,
            source_loc,
            hit: AstHit {
                file_path,
                line_start: line_no,
                line_end: line_no,
                snippet,
            },
        });
        if hits.len() >= limit {
            break;
        }
    }
    hits
}

fn split_csv_row(line: &str) -> Vec<String> {
    let mut cols = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' => {
                if in_quotes && chars.peek() == Some(&'"') {
                    chars.next();
                    cur.push('"');
                } else {
                    in_quotes = !in_quotes;
                }
            }
            ',' if !in_quotes => {
                cols.push(std::mem::take(&mut cur));
            }
            _ => cur.push(c),
        }
    }
    cols.push(cur);
    cols
}

fn detect_codeql_language(files: &[String]) -> Option<&'static str> {
    let mut counts: HashMap<&'static str, usize> = HashMap::new();
    for f in files {
        let ext = Path::new(f)
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let lang = match ext.as_str() {
            "ts" | "tsx" | "js" | "jsx" | "mjs" | "cjs" => "javascript",
            "py" => "python",
            _ => continue,
        };
        *counts.entry(lang).or_insert(0) += 1;
    }
    counts
        .into_iter()
        .max_by_key(|(_, c)| *c)
        .map(|(lang, _)| lang)
}

fn find_cached_pack_version(lang: &str) -> Option<String> {
    let home = std::env::var_os("HOME")?;
    let dir = PathBuf::from(home)
        .join(".codeql/packages/codeql")
        .join(format!("{lang}-all"));
    let mut versions: Vec<String> = fs::read_dir(dir)
        .ok()?
        .flatten()
        .filter(|e| e.file_type().map(|t| t.is_dir()).unwrap_or(false))
        .filter_map(|e| e.file_name().into_string().ok())
        .collect();
    versions.sort();
    versions.pop()
}

fn is_valid_ident(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 48
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codeql_staging_uses_private_0700_dir_and_skips_unindexed_secrets_and_symlinks() {
        let root = create_private_temp_dir("test-repo").unwrap();
        let repo = root.join("repo");
        fs::create_dir_all(repo.join("src")).unwrap();
        fs::create_dir_all(repo.join(".git")).unwrap();
        fs::write(repo.join("src/app.js"), "console.log('ok');\n").unwrap();
        fs::write(repo.join(".env"), "SECRET=do-not-stage\n").unwrap();
        fs::write(repo.join(".git/config"), "[core]\n").unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(repo.join(".env"), repo.join("src/link.js")).unwrap();
        }

        let files = vec![
            "src/app.js".to_owned(),
            "src/link.js".to_owned(),
            ".env".to_owned(),
            ".git/config".to_owned(),
            "../escape.js".to_owned(),
        ];
        let staged = stage_indexed_files(&repo, &files).unwrap();
        assert!(staged.join("src/app.js").is_file());
        assert!(!staged.join("src/link.js").exists());
        assert!(!staged.join(".env").exists());
        assert!(!staged.join(".git/config").exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&staged).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700, "staged dir must be 0o700");
            let parent_mode = fs::metadata(staged.parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(parent_mode, 0o700, "private temp root must be 0o700");
            let file_mode = fs::metadata(staged.join("src/app.js"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(file_mode, 0o600, "staged file must be 0o600");
        }

        let _ = fs::remove_dir_all(&staged);
        let _ = fs::remove_dir_all(&root);
        if let Some(parent) = staged.parent() {
            let _ = fs::remove_dir(parent);
        }
    }
}
