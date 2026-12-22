use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs;
use std::io::{Read, Write};
use std::path::Path;
use std::process::{Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use crate::governance::{confine_indexed, confine_path};

const MAX_TAR_FILE_BYTES: usize = 4 * 1024 * 1024;
const MAX_TAR_TOTAL_BYTES: usize = 32 * 1024 * 1024;
const MAX_TWIN_OUTPUT_BYTES: usize = 128 * 1024;
const MAX_GIT_RANGE_BYTES: usize = 256;
const DEFAULT_CANARY_IMAGES: &[&str] = &["node:24-alpine", "alpine:latest", "debian:bookworm-slim"];

/// Unforgeable sandbox capability token returned ONLY after `admit_sandbox`
/// executes a live canary container and verifies every kernel isolation check.
#[derive(Debug, Clone)]
pub struct AdmittedSandbox {
    canary_image: String,
}

impl AdmittedSandbox {
    pub fn canary_image(&self) -> &str {
        &self.canary_image
    }
}

#[derive(Debug, Clone)]
pub struct TwinSpec<'a> {
    pub image: &'a str,
    pub mem_mb: u32,
    pub pids_limit: u32,
    pub work_mb: u32,
    pub timeout: Duration,
    /// Fixed adapter-owned command executed inside `/work` after tar extraction.
    pub inner_sh: &'a str,
}

#[derive(Debug, Clone)]
pub struct TwinOutput {
    pub exit_code: i32,
    pub timed_out: bool,
    pub stdout: String,
    pub stderr: String,
}

/// Pure, closed argv builder for offline `--network none` twin containers.
/// No parameter can ever produce a bind mount (`-v`/`--mount`), `--privileged`,
/// a published port (`-p`), or host environment variables (`-e`).
pub fn build_sandbox_argv(
    container_name: &str,
    image: &str,
    mem_mb: u32,
    pids_limit: u32,
    work_mb: u32,
    cmd: &[&str],
) -> Vec<String> {
    let mem = mem_mb.clamp(64, 4096);
    let pids = pids_limit.clamp(16, 512);
    let work = work_mb.clamp(16, 1024);
    let mut args = vec![
        "run".to_owned(),
        "--rm".to_owned(),
        "-i".to_owned(),
        "--name".to_owned(),
        container_name.to_owned(),
        "--network".to_owned(),
        "none".to_owned(),
        "--read-only".to_owned(),
        "--cap-drop".to_owned(),
        "ALL".to_owned(),
        "--security-opt".to_owned(),
        "no-new-privileges:true".to_owned(),
        "--user".to_owned(),
        "65534:65534".to_owned(),
        "--pids-limit".to_owned(),
        pids.to_string(),
        "--memory".to_owned(),
        format!("{mem}m"),
        "--cpus".to_owned(),
        "2".to_owned(),
        "--tmpfs".to_owned(),
        format!("/work:rw,exec,nosuid,nodev,uid=65534,gid=65534,mode=0755,size={work}m"),
        "--tmpfs".to_owned(),
        "/tmp:rw,noexec,nosuid,nodev,uid=65534,gid=65534,mode=0755,size=64m".to_owned(),
        "--workdir".to_owned(),
        "/work".to_owned(),
        image.to_owned(),
    ];
    for c in cmd {
        args.push((*c).to_owned());
    }
    args
}

/// Builds an in-memory POSIX USTAR tar archive from repo-confined regular files
/// plus optional in-memory overlay files (PoC harness). Explicitly rejects and
/// drops symlinks, FIFOs, sockets, and device nodes so target staging never
/// touches the host filesystem through a bind mount.
pub fn build_tar_archive(
    repo_root: &Path,
    files: &[String],
    overlays: &[(&str, &[u8])],
) -> Result<(Vec<u8>, usize), String> {
    let mut tar = Vec::with_capacity(64 * 1024);
    let mut total_bytes = 0usize;
    let mut count = 0usize;

    for rel in files {
        // A name tar cannot carry skips that file; the caller sees it in `count`.
        let Ok(norm) = normalize_tar_path(rel) else {
            continue;
        };
        let raw_abs = repo_root.join(&norm);
        // Check symlink_metadata BEFORE canonicalizing/confining so any symlink
        // (even one pointing outside repo_root) is cleanly skipped without error.
        let Ok(meta) = fs::symlink_metadata(&raw_abs) else {
            continue;
        };
        if !meta.file_type().is_file() {
            continue;
        }
        let Ok(abs) = confine_indexed(repo_root, &norm) else {
            continue;
        };
        let len = meta.len() as usize;
        if len > MAX_TAR_FILE_BYTES || total_bytes.saturating_add(len) > MAX_TAR_TOTAL_BYTES {
            continue;
        }
        let Ok(bytes) = fs::read(&abs) else {
            continue;
        };
        if append_tar_entry(&mut tar, &norm, &bytes, staged_mode(&meta)).is_err() {
            continue;
        }
        total_bytes += bytes.len();
        count += 1;
    }

    for (name, bytes) in overlays {
        let norm = normalize_tar_path(name)?;
        if bytes.len() > MAX_TAR_FILE_BYTES
            || total_bytes.saturating_add(bytes.len()) > MAX_TAR_TOTAL_BYTES
        {
            return Err(format!("overlay '{norm}' exceeds tar size budget"));
        }
        append_tar_entry(&mut tar, &norm, bytes, 0o644)?;
        total_bytes += bytes.len();
        count += 1;
    }

    // Two 512-byte zero blocks terminate a POSIX tar archive.
    tar.resize(tar.len() + 1024, 0);
    Ok((tar, count))
}

/// Keeps the executable bit so a build that calls `./script.sh` works; drops the rest.
fn staged_mode(meta: &fs::Metadata) -> u32 {
    #[cfg(unix)]
    if std::os::unix::fs::PermissionsExt::mode(&meta.permissions()) & 0o111 != 0 {
        return 0o755;
    }
    let _ = meta;
    0o644
}

fn normalize_tar_path(raw: &str) -> Result<String, String> {
    let cleaned = raw.trim_start_matches("./").trim_start_matches('/');
    // Trimming a name such as ` .env` would open another file, one that may be kept out.
    if cleaned.is_empty()
        || cleaned.trim() != cleaned
        || cleaned.contains('\\')
        || cleaned.contains('\0')
        || cleaned.split('/').any(|seg| seg == ".." || seg.is_empty())
    {
        return Err(format!("invalid tar entry path '{raw}'"));
    }
    if cleaned.len() > 240 {
        return Err(format!("tar entry path too long: '{cleaned}'"));
    }
    Ok(cleaned.to_owned())
}

fn append_tar_entry(tar: &mut Vec<u8>, path: &str, data: &[u8], mode: u32) -> Result<(), String> {
    let (prefix, name) = if path.len() <= 100 {
        ("", path)
    } else if let Some(idx) = path.rfind('/') {
        let (p, n) = path.split_at(idx);
        let n = &n[1..];
        if p.len() <= 155 && n.len() <= 100 {
            (p, n)
        } else {
            return Err(format!("path exceeds USTAR name/prefix limits: '{path}'"));
        }
    } else {
        return Err(format!("filename exceeds 100-byte USTAR limit: '{path}'"));
    };

    let mut hdr = [0u8; 512];
    hdr[0..name.len()].copy_from_slice(name.as_bytes());
    write_octal(&mut hdr[100..108], u64::from(mode));
    write_octal(&mut hdr[108..116], 65534);
    write_octal(&mut hdr[116..124], 65534);
    write_octal(&mut hdr[124..136], data.len() as u64);
    write_octal(&mut hdr[136..148], 0);
    for b in &mut hdr[148..156] {
        *b = b' ';
    }
    hdr[156] = b'0'; // regular file
    hdr[257..263].copy_from_slice(b"ustar\0");
    hdr[263..265].copy_from_slice(b"00");
    if !prefix.is_empty() {
        hdr[345..345 + prefix.len()].copy_from_slice(prefix.as_bytes());
    }

    let cksum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
    let cksum_str = format!("{cksum:06o}\0 ");
    hdr[148..156].copy_from_slice(cksum_str.as_bytes());

    tar.extend_from_slice(&hdr);
    tar.extend_from_slice(data);
    let rem = data.len() % 512;
    if rem != 0 {
        tar.resize(tar.len() + (512 - rem), 0);
    }
    Ok(())
}

fn write_octal(slot: &mut [u8], val: u64) {
    let width = slot.len().saturating_sub(1);
    let s = format!("{val:0width$o}");
    let bytes = s.as_bytes();
    let take = bytes.len().min(width);
    slot[..take].copy_from_slice(&bytes[bytes.len() - take..]);
    slot[width] = 0;
}

fn docker_cmd() -> Command {
    let mut cmd = Command::new("docker");
    cmd.env_clear();
    for key in ["PATH", "HOME", "DOCKER_HOST", "DOCKER_CONFIG", "USER"] {
        if let Some(val) = std::env::var_os(key) {
            cmd.env(key, val);
        }
    }
    cmd
}

fn next_container_name(tag: &str) -> String {
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    format!("sekiwake-{tag}-{}-{n}", std::process::id())
}

/// Checks whether `image` is present locally on the Docker engine without pulling.
pub fn has_local_image(image: &str) -> bool {
    let img = image.trim();
    if img.is_empty() || img.starts_with('-') {
        return false;
    }
    docker_cmd()
        .args(["image", "inspect", img])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// Content ID of a local image, saved with a proof so a replay can say the toolchain changed.
pub fn local_image_id(image: &str) -> Option<String> {
    if !has_local_image(image) {
        return None;
    }
    let out = docker_cmd()
        .args(["image", "inspect", "--format", "{{.Id}}", image.trim()])
        .output()
        .ok()?;
    let id = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    (out.status.success() && !id.is_empty()).then_some(id)
}

/// Validates that a local Docker/OrbStack/Colima engine enforces every kernel
/// isolation guarantee via a real canary container. Returns an unforgeable
/// `AdmittedSandbox` token only on 100% pass; never falls back to host execution.
pub fn admit_sandbox(preferred_image: Option<&str>) -> Result<AdmittedSandbox, String> {
    let mut candidates: Vec<&str> = Vec::new();
    if let Some(img) = preferred_image {
        candidates.push(img);
    }
    for img in DEFAULT_CANARY_IMAGES {
        if !candidates.contains(img) {
            candidates.push(img);
        }
    }

    // Pick the first locally available image (never pulls unexpectedly during admission).
    let mut chosen = None;
    for img in candidates {
        if has_local_image(img) {
            chosen = Some(img.to_owned());
            break;
        }
    }
    let Some(image) = chosen else {
        return Err(
            "sandbox admission blocked: docker engine unreachable or no local base image available"
                .to_owned(),
        );
    };

    let cname = next_container_name("canary");
    let canary_sh = "echo UID=$(id -u); grep -E '^(CapEff|NoNewPrivs):' /proc/self/status; \
        echo NET=$(ls /sys/class/net | tr '\\n' ','); \
        (touch /ro_check 2>/dev/null && echo RO=FAIL || echo RO=OK); \
        (test -e /var/run/docker.sock && echo SOCK=FAIL || echo SOCK=OK); \
        (touch /work/ok && echo WORK=OK || echo WORK=FAIL)";
    let argv = build_sandbox_argv(&cname, &image, 256, 64, 32, &["sh", "-c", canary_sh]);
    let out = run_docker_with_stdin(&cname, &argv, &[], Duration::from_secs(15))?;
    if out.timed_out || out.exit_code != 0 {
        return Err(format!(
            "sandbox canary failed (exit={}, timed_out={}): {}",
            out.exit_code,
            out.timed_out,
            out.stderr.trim()
        ));
    }
    let s = &out.stdout;
    let uid_ok = s
        .lines()
        .find_map(|l| l.strip_prefix("UID="))
        .and_then(|v| v.trim().parse::<u32>().ok())
        .is_some_and(|u| u > 0);
    let cap_ok = s.contains("CapEff:") && s.contains("0000000000000000");
    let nnp_ok = s.contains("NoNewPrivs:") && s.contains("1");
    let net_ok = s
        .lines()
        .find_map(|l| l.strip_prefix("NET="))
        .is_some_and(|v| v.trim().trim_end_matches(',') == "lo");
    let ro_ok = s.contains("RO=OK");
    let sock_ok = s.contains("SOCK=OK");
    let work_ok = s.contains("WORK=OK");

    if !(uid_ok && cap_ok && nnp_ok && net_ok && ro_ok && sock_ok && work_ok) {
        return Err(format!(
            "sandbox canary assertions failed (uid={uid_ok} cap={cap_ok} nnp={nnp_ok} net={net_ok} ro={ro_ok} sock={sock_ok} work={work_ok})"
        ));
    }
    Ok(AdmittedSandbox {
        canary_image: image,
    })
}

/// Executes an offline (`--network none`) Digital Twin container using an
/// `AdmittedSandbox` token and tar-over-stdin staging (zero bind mounts).
pub fn run_twin(
    _admitted: &AdmittedSandbox,
    spec: &TwinSpec<'_>,
    tar_bytes: &[u8],
) -> Result<TwinOutput, String> {
    let cname = next_container_name("twin");
    let script = format!("tar -xf - -C /work && {}", spec.inner_sh);
    let argv = build_sandbox_argv(
        &cname,
        spec.image,
        spec.mem_mb,
        spec.pids_limit,
        spec.work_mb,
        &["sh", "-c", &script],
    );
    run_docker_with_stdin(&cname, &argv, tar_bytes, spec.timeout)
}

/// Reads a child pipe to its end while the child runs, keeping the first
/// `MAX_TWIN_OUTPUT_BYTES`. A pipe nobody reads fills up and blocks the container.
fn drain_pipe(pipe: Option<impl Read + Send + 'static>) -> std::thread::JoinHandle<String> {
    std::thread::spawn(move || {
        let mut kept = Vec::new();
        if let Some(mut pipe) = pipe {
            let _ = pipe
                .by_ref()
                .take(MAX_TWIN_OUTPUT_BYTES as u64)
                .read_to_end(&mut kept);
            let _ = std::io::copy(&mut pipe, &mut std::io::sink());
        }
        String::from_utf8_lossy(&kept).into_owned()
    })
}

fn run_docker_with_stdin(
    container_name: &str,
    argv: &[String],
    stdin_bytes: &[u8],
    timeout: Duration,
) -> Result<TwinOutput, String> {
    let mut child = docker_cmd()
        .args(argv)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to spawn docker: {e}"))?;

    if let Some(mut stdin) = child.stdin.take() {
        let data = stdin_bytes.to_vec();
        std::thread::spawn(move || {
            let _ = stdin.write_all(&data);
        });
    }

    let stdout = drain_pipe(child.stdout.take());
    let stderr = drain_pipe(child.stderr.take());

    let start = Instant::now();
    let mut timed_out = false;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => {
                if start.elapsed() >= timeout {
                    timed_out = true;
                    let _ = docker_cmd()
                        .args(["rm", "-f", container_name])
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .status();
                    let _ = child.kill();
                    break;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(e) => {
                let _ = child.kill();
                return Err(format!("docker wait error: {e}"));
            }
        }
    }

    let status = child
        .wait()
        .map_err(|e| format!("failed to collect twin output: {e}"))?;
    Ok(TwinOutput {
        exit_code: status.code().unwrap_or(-1),
        timed_out,
        stdout: stdout.join().unwrap_or_default(),
        stderr: stderr.join().unwrap_or_default(),
    })
}

fn validate_git_range(range: &str) -> Result<&str, String> {
    if range.is_empty() {
        return Err("invalid git diff range: must not be empty".to_owned());
    }
    if range.starts_with('-') {
        return Err("invalid git diff range: leading '-' is not allowed".to_owned());
    }
    if range.len() > MAX_GIT_RANGE_BYTES {
        return Err(format!(
            "invalid git diff range: exceeds {MAX_GIT_RANGE_BYTES} bytes"
        ));
    }
    if !range.bytes().all(|b| {
        b.is_ascii_alphanumeric()
            || matches!(b, b'.' | b'_' | b'/' | b'~' | b'^' | b':' | b'@' | b'-')
    }) {
        return Err(format!(
            "invalid git diff range '{range}': only [A-Za-z0-9._/~^:@-] characters are allowed"
        ));
    }
    Ok(range)
}

/// Lists changed repository-relative files from `git diff` (staged, commit range, or
/// working tree), enforcing strict range validation, clean environment execution, and
/// `confine_path` confinement. Returns sorted, deduplicated repo-relative paths.
pub fn git_diff_changed_files(
    repo_root: &Path,
    range: Option<&str>,
    staged: bool,
) -> Result<Vec<String>, String> {
    let validated_range = match range {
        Some(r) => Some(validate_git_range(r)?),
        None => None,
    };
    let canonical_root = repo_root
        .canonicalize()
        .map_err(|e| format!("cannot resolve repo root {}: {e}", repo_root.display()))?;

    let mut cmd = Command::new("git");
    cmd.env_clear();
    for key in ["PATH", "HOME"] {
        if let Some(val) = std::env::var_os(key) {
            cmd.env(key, val);
        }
    }
    cmd.env("GIT_TERMINAL_PROMPT", "0");
    cmd.arg("-C").arg(&canonical_root).args([
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.quotepath=false",
        "diff",
        "--name-only",
        "--relative",
        "--no-ext-diff",
        "--no-textconv",
        "--diff-filter=ACMRT",
    ]);
    if staged {
        cmd.arg("--cached");
    }
    if let Some(r) = validated_range {
        cmd.arg(r);
    }
    cmd.arg("--");

    let output = cmd
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| format!("failed to run git diff: {e}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "git diff failed (exit={}): {}",
            output.status.code().unwrap_or(-1),
            stderr.trim()
        ));
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut files = BTreeSet::new();
    for raw_line in stdout.lines() {
        let trimmed = raw_line.trim_end_matches('\r').trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(abs) = confine_path(&canonical_root, trimmed) else {
            continue;
        };
        if !abs.is_file() {
            continue;
        }
        let Ok(rel) = abs.strip_prefix(&canonical_root) else {
            continue;
        };
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        if !rel_str.is_empty() {
            files.insert(rel_str);
        }
    }
    Ok(files.into_iter().collect())
}

/// Runs a program the operator chose, such as `$EDITOR`, in the operator's terminal and waits
/// for it. It starts directly, without a shell, so an argument is never read as a command.
pub(crate) fn run_operator_program(argv: &[OsString]) -> std::io::Result<ExitStatus> {
    let (program, args) = argv
        .split_first()
        .ok_or_else(|| std::io::Error::other("no program was given"))?;
    Command::new(program).args(args).status()
}

/// Gives `text` to a clipboard tool. False when the tool is missing, fails, or hangs.
pub(crate) fn pipe_to_operator_program(tool: &str, args: &[&str], text: &str) -> bool {
    let Ok(mut child) = Command::new(tool)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    else {
        return false;
    };
    let deadline = Instant::now() + Duration::from_secs(3);
    // A tool that stops reading blocks the write, so that happens on another thread.
    let (sent, written) = std::sync::mpsc::channel();
    if let Some(mut stdin) = child.stdin.take() {
        let text = text.to_owned();
        std::thread::spawn(move || sent.send(stdin.write_all(text.as_bytes()).is_ok()));
    }
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let left = deadline.saturating_duration_since(Instant::now());
                return status.success() && written.recv_timeout(left).unwrap_or(false);
            }
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return false;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;

    fn temp_dir(prefix: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "sekiwake-sandbox-{prefix}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    /// The text is larger than a pipe holds, and the tool never reads it.
    #[cfg(unix)]
    #[test]
    fn a_clipboard_tool_that_stops_reading_is_given_up() {
        let start = Instant::now();
        let text = "x".repeat(1024 * 1024);
        assert!(!pipe_to_operator_program("sleep", &["20"], &text));
        assert!(start.elapsed() < Duration::from_secs(10));
        assert!(pipe_to_operator_program("cat", &[], &text));
    }

    fn run_git(repo: &Path, args: &[&str]) {
        let mut cmd = Command::new("git");
        cmd.env_clear();
        for key in ["PATH", "HOME"] {
            if let Some(val) = std::env::var_os(key) {
                cmd.env(key, val);
            }
        }
        let status = cmd
            .arg("-C")
            .arg(repo)
            .args(args)
            .status()
            .expect("spawn git");
        assert!(status.success(), "git {args:?} failed");
    }

    #[test]
    fn git_diff_range_validation_rejects_injection_and_accepts_valid_specs() {
        let root = temp_dir("range-val");
        for bad in [
            "",
            "-p",
            "--output=/tmp/x",
            "--ext-diff",
            "HEAD~1 HEAD",
            " HEAD",
            "HEAD\n",
            "HEAD\r",
            "HEAD\0",
            "HEAD;id",
            "$(whoami)",
            "`id`",
            "HEAD|cat",
            "HEAD&echo",
            "HEAD>out",
            "HEAD'quote",
            "HEAD\"quote",
            "HEAD\\slash",
            "HEAD@{1}",
        ] {
            let err = git_diff_changed_files(&root, Some(bad), false)
                .expect_err(&format!("expected range '{bad}' to be rejected"));
            assert!(
                err.contains("invalid git diff range"),
                "unexpected error for '{bad}': {err}"
            );
        }

        for good in [
            "HEAD",
            "HEAD~1..HEAD",
            "main...HEAD",
            "origin/main..feat/diff-rules_1",
            "v0.1.0^..v0.2.0",
            "HEAD:src",
            "main@HEAD",
        ] {
            assert!(
                validate_git_range(good).is_ok(),
                "expected valid range '{good}' to pass"
            );
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn git_diff_changed_files_handles_commit_range_staged_working_tree_and_symlink_confinement() {
        let root = temp_dir("git-diff");
        let repo = root.join("repo");
        fs::create_dir_all(repo.join("src")).unwrap();

        run_git(&repo, &["init"]);
        run_git(&repo, &["config", "user.name", "Sekiwake Test"]);
        run_git(&repo, &["config", "user.email", "test@sekiwake.local"]);

        fs::write(repo.join("src/keep.rs"), "pub fn keep() {}\n").unwrap();
        fs::write(repo.join("src/remove.rs"), "pub fn remove() {}\n").unwrap();
        fs::write(repo.join("src/unchanged.rs"), "pub fn stay() {}\n").unwrap();
        run_git(&repo, &["add", "."]);
        run_git(&repo, &["commit", "-m", "initial"]);

        // Second commit: modify keep.rs, add nested/new.rs, delete remove.rs.
        fs::write(repo.join("src/keep.rs"), "pub fn keep() { let _ = 1; }\n").unwrap();
        fs::create_dir_all(repo.join("src/nested")).unwrap();
        fs::write(repo.join("src/nested/new.rs"), "pub fn added() {}\n").unwrap();
        fs::remove_file(repo.join("src/remove.rs")).unwrap();
        run_git(&repo, &["add", "-A"]);
        run_git(&repo, &["commit", "-m", "second"]);

        // Commit-range diff excludes deleted file and returns sorted repo-relative paths.
        let range_files = git_diff_changed_files(&repo, Some("HEAD~1..HEAD"), false).unwrap();
        assert_eq!(
            range_files,
            vec!["src/keep.rs".to_owned(), "src/nested/new.rs".to_owned()]
        );

        // Staged diff returns staged additions and excludes escaping symlinks.
        fs::write(repo.join("src/staged.rs"), "pub fn staged() {}\n").unwrap();
        run_git(&repo, &["add", "src/staged.rs"]);
        #[cfg(unix)]
        {
            let outside = root.join("outside.txt");
            fs::write(&outside, "outside repo").unwrap();
            std::os::unix::fs::symlink(&outside, repo.join("src/escape_link.txt")).unwrap();
            run_git(&repo, &["add", "src/escape_link.txt"]);
        }
        let staged_files = git_diff_changed_files(&repo, None, true).unwrap();
        assert_eq!(staged_files, vec!["src/staged.rs".to_owned()]);

        // Unstaged working tree diff returns modified tracked files.
        fs::write(
            repo.join("src/unchanged.rs"),
            "pub fn stay() { let _ = 2; }\n",
        )
        .unwrap();
        let unstaged_files = git_diff_changed_files(&repo, None, false).unwrap();
        assert_eq!(unstaged_files, vec!["src/unchanged.rs".to_owned()]);

        let _ = fs::remove_dir_all(&root);
    }
}
