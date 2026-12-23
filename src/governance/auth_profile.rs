use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};

use ring::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use ring::pbkdf2::{self, PBKDF2_HMAC_SHA256};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};

use super::target_gate::{CredentialVault, is_forbidden_header, validate_header};

const VER: u8 = 1;
const KEY_LEN: usize = 32;
const SALT_LEN: usize = 16;
const PBKDF2_ITERS: NonZeroU32 = match NonZeroU32::new(600_000) {
    Some(n) => n,
    None => NonZeroU32::MIN,
};
const PASS_ENV: &str = "SEKIWAKE_AUTH_PASSPHRASE";
const DIR: &str = "auth_profiles";

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthProfile {
    pub name: String,
    #[serde(default)]
    pub roles: BTreeMap<String, RoleCredential>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoleCredential {
    #[serde(default)]
    pub headers: Vec<(String, String)>,
    #[serde(default)]
    pub cookies: Vec<(String, String)>,
}

#[derive(Debug, Serialize, Deserialize)]
struct Envelope {
    v: u8,
    kdf: String,
    salt_hex: String,
    nonce_hex: String,
    ciphertext_hex: String,
}

pub fn save_auth_profile(data_dir: &Path, profile: &AuthProfile) -> Result<PathBuf, String> {
    let pass = std::env::var(PASS_ENV).ok().filter(|s| !s.is_empty());
    save_auth_profile_with_passphrase(data_dir, profile, pass.as_deref())
}

pub fn save_auth_profile_with_passphrase(
    data_dir: &Path,
    profile: &AuthProfile,
    passphrase: Option<&str>,
) -> Result<PathBuf, String> {
    validate_name(&profile.name)?;
    let dir = data_dir.join(DIR);
    fs::create_dir_all(&dir).map_err(|e| format!("create auth dir: {e}"))?;
    set_mode(&dir, 0o700)?;
    let rng = SystemRandom::new();
    let (kdf, salt_hex, key_bytes) = match passphrase.filter(|s| !s.is_empty()) {
        Some(pass) => {
            let salt = rand_bytes::<SALT_LEN>(&rng)?;
            ("pbkdf2".to_owned(), to_hex(&salt), derive(pass, &salt))
        }
        None => (
            "keyfile".to_owned(),
            String::new(),
            master_key(&dir, Some(&rng))?,
        ),
    };
    let nonce = rand_bytes::<NONCE_LEN>(&rng)?;
    let nonce_hex = to_hex(&nonce);
    let aad = format!("sekiwake-auth-profile:v{VER}:{}", profile.name);
    let mut buf = serde_json::to_vec(profile).map_err(|e| format!("serialize profile: {e}"))?;
    aead_key(&key_bytes)?
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(aad.as_bytes()),
            &mut buf,
        )
        .map_err(|_| "encrypt auth profile failed")?;
    let env = Envelope {
        v: VER,
        kdf,
        salt_hex,
        nonce_hex: nonce_hex.clone(),
        ciphertext_hex: to_hex(&buf),
    };
    let bytes = serde_json::to_vec(&env).map_err(|e| format!("encode envelope: {e}"))?;
    let dest = dir.join(format!("{}.enc", profile.name));
    let tmp = dir.join(format!(".tmp-{}-{nonce_hex}", profile.name));
    write_private(&tmp, &bytes)?;
    fs::rename(&tmp, &dest).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("save profile '{}': {e}", profile.name)
    })?;
    Ok(dest)
}

pub fn load_auth_profile(data_dir: &Path, name: &str) -> Result<AuthProfile, String> {
    let pass = std::env::var(PASS_ENV).ok().filter(|s| !s.is_empty());
    load_auth_profile_with_passphrase(data_dir, name, pass.as_deref())
}

pub fn load_auth_profile_with_passphrase(
    data_dir: &Path,
    name: &str,
    passphrase: Option<&str>,
) -> Result<AuthProfile, String> {
    validate_name(name)?;
    let dir = data_dir.join(DIR);
    let raw =
        fs::read(dir.join(format!("{name}.enc"))).map_err(|e| format!("read '{name}': {e}"))?;
    let env: Envelope = serde_json::from_slice(&raw).map_err(|e| format!("parse '{name}': {e}"))?;
    if env.v != VER {
        return Err(format!("unsupported profile version {}", env.v));
    }
    let key_bytes = match env.kdf.as_str() {
        "pbkdf2" => {
            let pass = passphrase
                .filter(|s| !s.is_empty())
                .ok_or_else(|| format!("profile '{name}' requires {PASS_ENV}"))?;
            let salt = from_hex(&env.salt_hex)?;
            if salt.len() != SALT_LEN {
                return Err(format!("invalid salt in '{name}'"));
            }
            derive(pass, &salt)
        }
        "keyfile" => master_key(&dir, None)?,
        other => return Err(format!("unsupported kdf '{other}'")),
    };
    let nonce: [u8; NONCE_LEN] = from_hex(&env.nonce_hex)?
        .try_into()
        .map_err(|_| format!("invalid nonce in '{name}'"))?;
    let mut ct = from_hex(&env.ciphertext_hex)?;
    let aad = format!("sekiwake-auth-profile:v{VER}:{name}");
    let plain = aead_key(&key_bytes)?
        .open_in_place(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(aad.as_bytes()),
            &mut ct,
        )
        .map_err(|_| format!("decrypt '{name}' failed (wrong key/passphrase or tampered file)"))?;
    let profile: AuthProfile =
        serde_json::from_slice(plain).map_err(|e| format!("payload: {e}"))?;
    if profile.name != name {
        return Err(format!("profile name mismatch for '{name}'"));
    }
    Ok(profile)
}

pub fn list_auth_profiles(data_dir: &Path) -> Result<Vec<String>, String> {
    let rd = match fs::read_dir(data_dir.join(DIR)) {
        Ok(rd) => rd,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("read auth dir: {e}")),
    };
    let mut names = Vec::new();
    for entry in rd {
        let p = entry.map_err(|e| format!("read profile: {e}"))?.path();
        if p.is_file()
            && let Some(s) = p
                .file_name()
                .and_then(|s| s.to_str())
                .and_then(|s| s.strip_suffix(".enc"))
            && validate_name(s).is_ok()
        {
            names.push(s.to_owned());
        }
    }
    names.sort();
    Ok(names)
}

pub fn delete_auth_profile(data_dir: &Path, name: &str) -> Result<bool, String> {
    validate_name(name)?;
    match fs::remove_file(data_dir.join(DIR).join(format!("{name}.enc"))) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("delete '{name}': {e}")),
    }
}

pub fn load_profile_into_vault(
    profile: &AuthProfile,
    vault: &mut CredentialVault,
) -> Result<usize, String> {
    validate_name(&profile.name)?;
    let mut staged = Vec::with_capacity(profile.roles.len());
    for (role, cred) in &profile.roles {
        let r = role.trim();
        if r.is_empty() || r.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(format!("invalid role '{role}'"));
        }
        let (mut headers, mut cookies) = (Vec::new(), Vec::new());
        for (k, v) in &cred.headers {
            validate_header(k, v)?;
            if is_forbidden_header(k) {
                return Err(format!("role '{r}' forbids header '{k}'"));
            }
            if k.trim().eq_ignore_ascii_case("cookie") {
                cookies.push(v.trim().to_owned());
            } else {
                headers.push((k.trim().to_owned(), v.trim().to_owned()));
            }
        }
        for (ck, cv) in &cred.cookies {
            let (cn, cv) = (ck.trim(), cv.trim());
            let bad = cn.is_empty()
                || cn
                    .chars()
                    .any(|c| c.is_whitespace() || c.is_control() || matches!(c, ';' | '='))
                || cv.chars().any(|c| matches!(c, '\r' | '\n' | '\0' | ';'));
            if bad {
                return Err(format!("invalid cookie '{ck}' in role '{r}'"));
            }
            cookies.push(format!("{cn}={cv}"));
        }
        if !cookies.is_empty() {
            let joined = cookies.join("; ");
            validate_header("Cookie", &joined)?;
            headers.push(("Cookie".to_owned(), joined));
        }
        staged.push((r.to_owned(), headers));
    }
    let count = staged.len();
    for (r, headers) in staged {
        for (k, v) in headers {
            vault.insert(r.clone(), k, v);
        }
    }
    Ok(count)
}

fn validate_name(name: &str) -> Result<(), String> {
    let ok = !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'));
    ok.then_some(())
        .ok_or_else(|| format!("invalid auth profile name '{name}'"))
}

fn rand_bytes<const N: usize>(rng: &SystemRandom) -> Result<[u8; N], String> {
    let mut out = [0u8; N];
    rng.fill(&mut out).map_err(|_| "rng failed".to_owned())?;
    Ok(out)
}

fn aead_key(key: &[u8; KEY_LEN]) -> Result<LessSafeKey, String> {
    UnboundKey::new(&AES_256_GCM, key)
        .map(LessSafeKey::new)
        .map_err(|_| "init AES-256-GCM key failed".to_owned())
}

fn derive(pass: &str, salt: &[u8]) -> [u8; KEY_LEN] {
    let mut key = [0u8; KEY_LEN];
    pbkdf2::derive(
        PBKDF2_HMAC_SHA256,
        PBKDF2_ITERS,
        salt,
        pass.as_bytes(),
        &mut key,
    );
    key
}

fn master_key(dir: &Path, create_rng: Option<&SystemRandom>) -> Result<[u8; KEY_LEN], String> {
    let path = dir.join(".master.key");
    let parse = |b: Vec<u8>| -> Result<[u8; KEY_LEN], String> {
        let _ = set_mode(&path, 0o600);
        b.try_into()
            .map_err(|_| "corrupt auth master key".to_owned())
    };
    match (fs::read(&path), create_rng) {
        (Ok(b), _) => parse(b),
        (Err(e), Some(rng)) if e.kind() == ErrorKind::NotFound => {
            let key = rand_bytes::<KEY_LEN>(rng)?;
            match write_private(&path, &key) {
                Ok(()) => Ok(key),
                Err(_) if path.exists() => parse(fs::read(&path).map_err(|e| format!("{e}"))?),
                Err(err) => Err(err),
            }
        }
        (Err(e), _) => Err(format!("read auth master key: {e}")),
    }
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    let mut f = opts
        .open(path)
        .map_err(|e| format!("create '{}': {e}", path.display()))?;
    f.write_all(bytes)
        .and_then(|()| f.flush())
        .map_err(|e| format!("write '{}': {e}", path.display()))?;
    set_mode(path, 0o600)
}

fn set_mode(path: &Path, mode: u32) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))
            .map_err(|e| format!("chmod '{}': {e}", path.display()))?;
    }
    #[cfg(not(unix))]
    let _ = (path, mode);
    Ok(())
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn from_hex(s: &str) -> Result<Vec<u8>, String> {
    let (chunks, rem) = s.as_bytes().as_chunks::<2>();
    if !rem.is_empty() {
        return Err("invalid hex length".to_owned());
    }
    chunks
        .iter()
        .map(|p| {
            std::str::from_utf8(p)
                .ok()
                .and_then(|h| u8::from_str_radix(h, 16).ok())
                .ok_or_else(|| "invalid hex".to_owned())
        })
        .collect()
}
