use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use crate::governance::confine_path;

const MAX_TAR_FILE_BYTES: usize = 4 * 1024 * 1024;
const MAX_TAR_TOTAL_BYTES: usize = 32 * 1024 * 1024;
const MAX_TWIN_OUTPUT_BYTES: usize = 128 * 1024;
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
        let norm = normalize_tar_path(rel)?;
        let raw_abs = repo_root.join(&norm);
        // Check symlink_metadata BEFORE canonicalizing/confining so any symlink
        // (even one pointing outside repo_root) is cleanly skipped without error.
        let Ok(meta) = fs::symlink_metadata(&raw_abs) else {
            continue;
        };
        if !meta.file_type().is_file() {
            continue;
        }
        let Ok(abs) = confine_path(repo_root, &norm) else {
            continue;
        };
        let len = meta.len() as usize;
        if len > MAX_TAR_FILE_BYTES || total_bytes.saturating_add(len) > MAX_TAR_TOTAL_BYTES {
            continue;
        }
        let Ok(bytes) = fs::read(&abs) else {
            continue;
        };
        append_tar_entry(&mut tar, &norm, &bytes, 0o644)?;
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

fn normalize_tar_path(raw: &str) -> Result<String, String> {
    let cleaned = raw.trim().trim_start_matches("./").trim_start_matches('/');
    if cleaned.is_empty()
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

    let output = child
        .wait_with_output()
        .map_err(|e| format!("failed to collect twin output: {e}"))?;
    let trunc = |b: &[u8]| {
        let s = String::from_utf8_lossy(&b[..b.len().min(MAX_TWIN_OUTPUT_BYTES)]);
        s.into_owned()
    };
    Ok(TwinOutput {
        exit_code: output.status.code().unwrap_or(-1),
        timed_out,
        stdout: trunc(&output.stdout),
        stderr: trunc(&output.stderr),
    })
}
