use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};

use ignore::WalkBuilder;
use ignore::gitignore::GitignoreBuilder;

use crate::governance::is_env_file;
use crate::platform::{Store, hex_sha256};
use crate::surface::symbols::is_code_file;
use crate::surface::{IndexedRepo, repo};

const MAX_INDEXED_FILES: usize = 10_000;
const MAX_TEXT_FILE_BYTES: u64 = 512 * 1024;
const MAX_AVG_LINE_BYTES: usize = 300;
const MAX_SINGLE_LINE_BYTES: usize = 4000;

/// Deterministic pre-pass: walks the repo respecting `.gitignore` (via the `ignore`
/// crate), sniffs text vs. binary/minified files structurally (zero hardcoded directory
/// or language extension lists), and seeds `module` assets in SQLite.
pub fn index_repo(store: &Store, repo_root: &Path) -> Result<IndexedRepo, String> {
    let canonical = repo_root
        .canonicalize()
        .map_err(|e| format!("cannot open target repo {}: {e}", repo_root.display()))?;
    if !canonical.is_dir() {
        return Err(format!(
            "target is not a directory: {}",
            canonical.display()
        ));
    }
    let repo_str = canonical.to_string_lossy().to_string();
    let name = canonical
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "repo".to_owned());

    let submodules = discover_submodule_prefixes(&canonical);
    let mut entries: Vec<(String, i64, bool)> = Vec::new();
    let mut hashes = BTreeMap::new();
    let mut oversized = 0usize;
    let mut tracked: Option<HashMap<String, TrackedFile>> = None;
    let mut kept_out: Vec<String> = Vec::new();
    let excluded = operator_excludes(&canonical);
    let walker = WalkBuilder::new(&canonical)
        .hidden(false)
        .git_ignore(true)
        .git_global(true)
        .git_exclude(true)
        // A committed `.ignore` file could re-include what the operator keeps out of git.
        .ignore(false)
        .require_git(false)
        .filter_entry(move |e| {
            if e.depth() == 0 {
                return true;
            }
            let is_dir = e.file_type().map(|t| t.is_dir()).unwrap_or(false);
            if excluded(e.path(), is_dir) || e.file_name() == ".git" {
                return false;
            }
            let fname = e.file_name().to_string_lossy();
            // Skip hidden dot-directories (e.g. .git, .cache, .venv) while keeping .github CI workflows.
            !(is_dir && fname.starts_with('.') && fname != ".github")
        })
        .build();

    for entry in walker.flatten() {
        let is_file = entry.file_type().map(|t| t.is_file()).unwrap_or(false);
        if is_file && let Ok(rel) = entry.path().strip_prefix(&canonical) {
            let rel_str = rel.to_string_lossy().replace('\\', "/");
            if is_local_secret_file(&rel_str) {
                let tracked = tracked.get_or_insert_with(|| tracked_files(&canonical));
                let is_unedited = tracked
                    .get(&rel_str)
                    .is_some_and(|recorded| entry.metadata().is_ok_and(|m| recorded.matches(&m)));
                if !is_unedited {
                    kept_out.push(rel_str.escape_debug().to_string());
                    continue;
                }
            }
            let line_count = count_text_lines(entry.path());
            if line_count > 0
                && let Ok(bytes) = fs::read(entry.path())
            {
                hashes.insert(rel_str.clone(), hex_sha256(&bytes)[..16].to_owned());
            }
            if is_code_file(&rel_str)
                && entry
                    .metadata()
                    .is_ok_and(|m| m.len() > MAX_TEXT_FILE_BYTES)
            {
                oversized += 1;
            }
            // Prioritize readable non-empty source/text files ahead of binary/minified/test/submodule paths.
            let is_low_priority = line_count == 0
                || is_low_priority_path(&rel_str)
                || is_in_submodule(&rel_str, &submodules);
            entries.push((rel_str, line_count, is_low_priority));
        }
    }

    // Sort deterministically: primary readable files first, then shallower path depth
    // (so repo source like `vault/src/Vault.sol` beats deeply nested submodule trees),
    // then alphabetical.
    entries.sort_by(|a, b| {
        a.2.cmp(&b.2)
            .then_with(|| a.0.matches('/').count().cmp(&b.0.matches('/').count()))
            .then_with(|| a.0.cmp(&b.0))
    });
    let mut skipped = Vec::new();
    if !kept_out.is_empty() {
        kept_out.sort();
        let more = if kept_out.len() > 3 { ", ..." } else { "" };
        skipped.push(format!(
            "{} likely secret file(s) not committed to git, so never sent to the model ({}{more})",
            kept_out.len(),
            kept_out[..kept_out.len().min(3)].join(", ")
        ));
    }
    if oversized > 0 {
        skipped.push(format!(
            "{oversized} code file(s) over {} KB",
            MAX_TEXT_FILE_BYTES / 1024
        ));
    }
    if entries.len() > MAX_INDEXED_FILES {
        skipped.push(format!(
            "{} file(s) past the {MAX_INDEXED_FILES}-file index limit",
            entries.len() - MAX_INDEXED_FILES
        ));
        entries.truncate(MAX_INDEXED_FILES);
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    let files: Vec<String> = entries.iter().map(|(p, _, _)| p.clone()).collect();
    let file_lines: Vec<(String, i64)> = entries.into_iter().map(|(p, l, _)| (p, l)).collect();

    let (target_id, repo_asset_id) =
        repo::upsert_repo_modules(store, &name, &repo_str, &file_lines)?;
    Ok(IndexedRepo {
        target_id,
        repo_asset_id,
        files,
        submodules,
        hashes,
        skipped,
    })
}

/// Tells whether the operator's own ignore rules cover a path: `.git/info/exclude` first,
/// then the global file. Git lets a committed `.gitignore` override both, so a hostile
/// repository could lift them with `!*`. Here they always win.
fn operator_excludes(repo_root: &Path) -> impl Fn(&Path, bool) -> bool + Send + Sync + 'static {
    let (top, git_dir) =
        find_git_dir(repo_root).unwrap_or_else(|| (repo_root.to_owned(), PathBuf::new()));
    // A linked worktree shares the exclude file of its main repository.
    let common = fs::read_to_string(git_dir.join("commondir"))
        .map_or_else(|_| git_dir.clone(), |rel| git_dir.join(rel.trim()));
    let mut exclude = GitignoreBuilder::new(&top);
    if common.is_absolute() {
        exclude.add(common.join("info/exclude"));
    }
    let exclude = exclude.build();
    let (global, _) = GitignoreBuilder::new(&top).build_global();
    move |path, is_dir| {
        let own = exclude.as_ref().map(|rules| rules.matched(path, is_dir));
        match own {
            Ok(rule) if !rule.is_none() => rule.is_ignore(),
            _ => global.matched(path, is_dir).is_ignore(),
        }
    }
}

/// File names that conventionally hold an operator's own secrets. Source files with a
/// similar name, such as `secrets.py`, are not in the list.
fn is_local_secret_file(rel: &str) -> bool {
    let rel = rel.to_ascii_lowercase();
    let mut name = rel.rsplit('/').next().unwrap_or(&rel);
    // An editor or a tool leaves `.env~` or `terraform.tfstate.backup` behind.
    for suffix in ["~", ".bak", ".backup", ".old", ".orig", ".save", ".swp"] {
        name = name.strip_suffix(suffix).unwrap_or(name);
    }
    let (stem, ext) = name.rsplit_once('.').unwrap_or((name, ""));
    let is = |word: &str, set: &str| set.split_whitespace().any(|s| s == word);
    let is_data = is(ext, "json yml yaml toml ini") || !name.contains('.');
    !is(ext, "example sample template dist defaults")
        && (is_env_file(name)
            || is(
                ext,
                "pem key p12 pfx jks keystore kdbx ppk ovpn tfstate tfvars",
            )
            || (is_data && is(stem, "secret secrets credential credentials"))
            || (ext == "json"
                && [
                    "service-account",
                    "service_account",
                    "serviceaccount",
                    "adminsdk",
                ]
                .iter()
                .any(|part| name.contains(part)))
            || rel.ends_with("config/local.json")
            || is(
                name,
                ".secret .secrets .npmrc .yarnrc.yml .pypirc .netrc .pgpass .my.cnf .htpasswd \
                 .git-credentials .dockercfg .dockerconfigjson .s3cfg .boto .mcp.json .vault_pass \
                 .vault-pass .vault-token .bash_history .zsh_history .python_history .psql_history \
                 .mysql_history id_rsa id_dsa id_ecdsa id_ed25519 kubeconfig auth.json \
                 local_settings.py local.settings.json",
            ))
}

/// The folder that holds `.git` for `path`, and the git directory itself. Linked
/// worktrees and submodules have a pointer file in place of the directory.
pub(crate) fn find_git_dir(path: &Path) -> Option<(PathBuf, PathBuf)> {
    let top = path.ancestors().find(|dir| dir.join(".git").exists())?;
    let dot_git = top.join(".git");
    let git_dir = if dot_git.is_dir() {
        dot_git
    } else {
        if fs::metadata(&dot_git).ok()?.len() > 4096 {
            return None;
        }
        let pointer = fs::read_to_string(dot_git).ok()?;
        top.join(pointer.strip_prefix("gitdir:")?.trim())
    };
    Some((top.to_owned(), git_dir))
}

/// Size and time of the last change that git recorded for a tracked file.
struct TrackedFile {
    size: u64,
    seconds: u64,
    nanos: u64,
}

impl TrackedFile {
    /// False once the file was edited, or copied without its times. Some tools record
    /// whole seconds only.
    fn matches(&self, meta: &fs::Metadata) -> bool {
        let changed = meta.modified().ok();
        let changed = changed.and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok());
        changed.is_some_and(|t| {
            self.size == meta.len()
                && self.seconds == t.as_secs() & 0xffff_ffff
                && (self.nanos == 0 || self.nanos == u64::from(t.subsec_nanos()))
        })
    }
}

/// Files under `repo_root` that git tracks, by path. Read from the index file, because the target is
/// untrusted and running git would honor its config. Index versions other than 2
/// and 3 give nothing, which keeps secret files out.
fn tracked_files(repo_root: &Path) -> HashMap<String, TrackedFile> {
    let mut out = HashMap::new();
    let Some((top, git_dir)) = find_git_dir(repo_root) else {
        return out;
    };
    let prefix = repo_root.strip_prefix(&top).unwrap_or(Path::new(""));
    let b = fs::read(git_dir.join("index")).unwrap_or_default();
    let number = |at: usize, len: usize| {
        let bytes = b.get(at..at + len)?;
        Some(bytes.iter().fold(0u64, |n, c| n << 8 | u64::from(*c)))
    };
    if !b.starts_with(b"DIRC") || !matches!(number(4, 4), Some(2 | 3)) {
        return out;
    }
    let mut at = 12;
    for _ in 0..number(8, 4).unwrap_or(0) {
        let (Some(seconds), Some(nanos), Some(size), Some(flags)) = (
            number(at + 8, 4),
            number(at + 12, 4),
            number(at + 36, 4),
            number(at + 60, 2),
        ) else {
            break;
        };
        let from = at + if flags & 0x4000 == 0 { 62 } else { 64 };
        let rest = b.get(from..).unwrap_or_default();
        let Some(len) = rest.iter().position(|c| *c == 0) else {
            break;
        };
        let path = String::from_utf8_lossy(&rest[..len]);
        if let Ok(rel) = Path::new(path.as_ref()).strip_prefix(prefix) {
            let recorded = TrackedFile {
                size,
                seconds,
                nanos,
            };
            out.insert(rel.to_string_lossy().into_owned(), recorded);
        }
        // Entries are padded with one to eight zero bytes to a multiple of eight.
        at += (from + len - at + 8) & !7;
    }
    out
}

/// Discovers vendored git submodule path prefixes directly from `.gitmodules`
/// files anywhere in the repo (depth <= 2), with zero hardcoded directory names.
pub fn discover_submodule_prefixes(repo_root: &Path) -> Vec<String> {
    let mut prefixes = Vec::new();
    let walker = WalkBuilder::new(repo_root)
        .max_depth(Some(3))
        .hidden(false)
        .git_ignore(false)
        .build();
    for entry in walker.flatten() {
        if entry.file_name() != ".gitmodules" {
            continue;
        }
        let Ok(content) = fs::read_to_string(entry.path()) else {
            continue;
        };
        let parent_rel = entry
            .path()
            .parent()
            .and_then(|p| p.strip_prefix(repo_root).ok())
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .unwrap_or_default();
        for line in content.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("path")
                && let Some((_, val)) = rest.split_once('=')
            {
                let sub = val.trim().trim_matches('/').replace('\\', "/");
                if sub.is_empty() {
                    continue;
                }
                let full = if parent_rel.is_empty() {
                    format!("{sub}/")
                } else {
                    format!("{parent_rel}/{sub}/")
                };
                if !prefixes.contains(&full) {
                    prefixes.push(full);
                }
            }
        }
    }
    prefixes
}

pub fn is_in_submodule(rel: &str, submodules: &[String]) -> bool {
    submodules.iter().any(|p| rel.starts_with(p))
}

/// Structural path heuristic to keep test specs and localization dumps behind
/// primary code in prioritization, sweep, and variant verification.
pub fn is_low_priority_path(rel: &str) -> bool {
    let lower = rel.to_ascii_lowercase();
    let fname = lower.rsplit('/').next().unwrap_or(&lower);
    lower.starts_with("test/")
        || lower.starts_with("tests/")
        || lower.contains("/test/")
        || lower.contains("/tests/")
        || lower.contains(".spec.")
        || lower.contains(".test.")
        || lower.contains("_test.")
        || fname.starts_with("test_")
        || lower.contains("/i18n/")
}

/// Structural text/binary + minification sniff: works on any language, config, or
/// custom DSL with zero hardcoded file extension whitelists.
fn count_text_lines(path: &Path) -> i64 {
    let Ok(meta) = fs::metadata(path) else {
        return 0;
    };
    if meta.len() == 0 || meta.len() > MAX_TEXT_FILE_BYTES {
        return 0;
    }
    let Ok(bytes) = fs::read(path) else {
        return 0;
    };
    // Binary sniff: NUL byte in first 1 KiB => binary file (images, fonts, DBs, objects).
    if bytes.iter().take(1024).any(|&b| b == 0) {
        return 0;
    }
    let Ok(text) = String::from_utf8(bytes) else {
        return 0;
    };
    let mut lines = 0usize;
    let mut max_line = 0usize;
    for line in text.lines() {
        lines += 1;
        if line.len() > max_line {
            max_line = line.len();
        }
    }
    if lines == 0 {
        return 0;
    }
    // Minified / giant single-line data blob sniff (catches .min.js, lockfiles, data dumps).
    if text.len() / lines > MAX_AVG_LINE_BYTES || max_line > MAX_SINGLE_LINE_BYTES {
        return 0;
    }
    lines as i64
}
