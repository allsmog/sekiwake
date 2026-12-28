use std::collections::{BTreeMap, VecDeque};
use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::runtime::provider_for_model;

#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct CustomPrice {
    pub input_per_mtok: f64,
    pub output_per_mtok: f64,
    pub cache_read_per_mtok: f64,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct ModelProfile {
    pub name: String,
    pub provider: String,
    pub model: String,
    pub base_url: Option<String>,
    pub api_key_env: Option<String>,
    pub fallback: Vec<String>,
    pub max_tokens: Option<u32>,
    pub price_input_per_mtok: Option<f64>,
    pub price_output_per_mtok: Option<f64>,
    pub price_cache_read_per_mtok: Option<f64>,
}

impl ModelProfile {
    pub fn custom_price(&self) -> Option<CustomPrice> {
        Some(CustomPrice {
            input_per_mtok: self.price_input_per_mtok?,
            output_per_mtok: self.price_output_per_mtok?,
            cache_read_per_mtok: self.price_cache_read_per_mtok.unwrap_or(0.0),
        })
    }
}

pub(crate) fn strip_snapshot_date(id: &str) -> &str {
    if let Some((name, date)) = id.rsplit_once('-')
        && date.len() == 8
        && date.bytes().all(|b| b.is_ascii_digit())
    {
        return name;
    }
    let b = id.as_bytes();
    let dated = b.len() > 11
        && b[b.len() - 11] == b'-'
        && b[b.len() - 6] == b'-'
        && b[b.len() - 3] == b'-'
        && b[b.len() - 10..]
            .iter()
            .enumerate()
            .all(|(i, c)| matches!(i, 4 | 7) || c.is_ascii_digit());
    if dated { &id[..b.len() - 11] } else { id }
}

pub(crate) fn custom_price_for(
    custom_prices: &BTreeMap<String, CustomPrice>,
    model: &str,
) -> Option<CustomPrice> {
    let id = model.trim().to_ascii_lowercase();
    custom_prices
        .get(&id)
        .copied()
        .or_else(|| custom_prices.get(strip_snapshot_date(&id)).copied())
}

// The price lookup used by the meter must agree with every selected profile.
// A normalized ID may refer to several endpoints, including a dated alias.
pub(crate) fn profile_prices(
    chain: &[&ModelProfile],
) -> Result<BTreeMap<String, CustomPrice>, String> {
    let mut prices = BTreeMap::new();
    for p in chain {
        if let Some(rate) = p.custom_price() {
            prices.insert(p.model.trim().to_ascii_lowercase(), rate);
        } else if p.price_input_per_mtok.is_some()
            || p.price_output_per_mtok.is_some()
            || p.price_cache_read_per_mtok.is_some()
        {
            return Err(format!(
                "profile '{}' needs both price_input_per_mtok and price_output_per_mtok. Set both to 0 for a free model",
                p.name
            ));
        }
    }
    if let Some(p) = chain
        .iter()
        .find(|p| p.custom_price() != custom_price_for(&prices, &p.model))
    {
        return Err(format!(
            "conflicting prices for model '{}' in this fallback chain. Use distinct model IDs or matching rates",
            p.model
        ));
    }
    Ok(prices)
}

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct SekiwakeConfig {
    pub default_profile: Option<String>,
    pub profiles: BTreeMap<String, ModelProfile>,
}

impl SekiwakeConfig {
    /// Returns `[primary, fallback_1, ...]` in operator-configured order.
    pub fn fallback_chain(&self, name: &str) -> Result<Vec<&ModelProfile>, String> {
        let primary = self
            .profiles
            .get(name)
            .ok_or_else(|| missing_profile(self, name))?;
        let (mut chain, mut seen, mut q) = (Vec::new(), Vec::new(), VecDeque::from([primary]));
        while let Some(p) = q.pop_front() {
            if !seen.contains(&p.name.as_str()) {
                seen.push(p.name.as_str());
                chain.push(p);
                for fb in &p.fallback {
                    let target = self
                        .profiles
                        .get(fb)
                        .ok_or_else(|| format!("profile '{}' unknown fallback '{fb}'", p.name))?;
                    q.push_back(target);
                }
            }
        }
        Ok(chain)
    }
}

pub(crate) fn missing_profile(cfg: &SekiwakeConfig, name: &str) -> String {
    if cfg.profiles.is_empty() {
        return format!("profile '{name}' not found: no profiles in ~/.sekiwake/config.toml");
    }
    let avail: Vec<&str> = cfg.profiles.keys().map(String::as_str).collect();
    format!(
        "profile '{name}' not found (available: {})",
        avail.join(", ")
    )
}

/// Default config path: `SEKIWAKE_CONFIG` if set, else `~/.sekiwake/config.toml`.
pub fn default_config_path() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("SEKIWAKE_CONFIG")
        && !p.trim().is_empty()
    {
        return Some(PathBuf::from(p.trim()));
    }
    let home = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"))?;
    Some(PathBuf::from(home).join(".sekiwake").join("config.toml"))
}

/// Loads `~/.sekiwake/config.toml` (or an explicit path). Returns an empty default config
/// when the default file does not exist; returns clear errors if present and malformed.
pub fn load_config(path: Option<&Path>) -> Result<SekiwakeConfig, String> {
    let target = match path {
        Some(p) => p.to_path_buf(),
        None => match default_config_path() {
            Some(p) => p,
            None => return Ok(SekiwakeConfig::default()),
        },
    };
    match std::fs::read_to_string(&target) {
        Ok(s) => {
            parse_config(&s).map_err(|e| format!("invalid config '{}': {e}", target.display()))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && path.is_none() => {
            Ok(SekiwakeConfig::default())
        }
        Err(e) => Err(format!("cannot read config '{}': {e}", target.display())),
    }
}

/// Parses the Sekiwake TOML subset (`[defaults]` and `[profiles.<name>]`) and validates references.
pub fn parse_config(src: &str) -> Result<SekiwakeConfig, String> {
    let (mut cfg, mut sec): (SekiwakeConfig, Option<Option<String>>) = (Default::default(), None);
    let lines: Vec<&str> = src.lines().collect();
    let mut i = 0;
    while i < lines.len() {
        let (ln, line) = (i + 1, strip_comment(lines[i]).trim());
        i += 1;
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') {
            sec = Some(parse_section(line, ln, &mut cfg.profiles)?);
            continue;
        }
        let (k, v0) = line
            .split_once('=')
            .ok_or_else(|| format!("line {ln}: expected 'key = value', got '{line}'"))?;
        let (key, mut val) = (k.trim(), v0.trim().to_owned());
        while val.starts_with('[') && !val.ends_with(']') && i < lines.len() {
            let cont = strip_comment(lines[i]).trim();
            i += 1;
            if !cont.is_empty() {
                val.push(' ');
                val.push_str(cont);
            }
        }
        match &sec {
            None => return Err(format!("line {ln}: key '{key}' outside any section")),
            Some(None) if matches!(key, "profile" | "default_profile") => {
                cfg.default_profile = Some(parse_str(val.trim(), ln)?);
            }
            Some(None) => return Err(format!("line {ln}: unknown key '{key}' in [defaults]")),
            Some(Some(name)) => {
                let p = cfg
                    .profiles
                    .get_mut(name)
                    .ok_or_else(|| format!("line {ln}: '{name}'"))?;
                set_key(p, key, val.trim(), ln)?;
            }
        }
    }
    validate_config(&mut cfg)?;
    Ok(cfg)
}

fn parse_section(
    line: &str,
    ln: usize,
    profiles: &mut BTreeMap<String, ModelProfile>,
) -> Result<Option<String>, String> {
    let hdr = line
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .map(str::trim)
        .ok_or_else(|| format!("line {ln}: unterminated section '{line}'"))?;
    if hdr == "defaults" {
        return Ok(None);
    }
    let rest = hdr
        .strip_prefix("profiles.")
        .map(str::trim)
        .ok_or_else(|| format!("line {ln}: unsupported section '[{hdr}]'"))?;
    let name = if rest.starts_with(['"', '\'']) {
        parse_str(rest, ln)?
    } else {
        rest.to_owned()
    };
    let ok = !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    if !ok {
        return Err(format!("line {ln}: invalid profile name '{name}'"));
    }
    if profiles.contains_key(&name) {
        return Err(format!("line {ln}: duplicate profile '{name}'"));
    }
    let p = ModelProfile {
        name: name.clone(),
        ..ModelProfile::default()
    };
    profiles.insert(name.clone(), p);
    Ok(Some(name))
}

fn set_key(p: &mut ModelProfile, key: &str, val: &str, ln: usize) -> Result<(), String> {
    match key {
        "provider" => p.provider = parse_str(val, ln)?.trim().to_ascii_lowercase(),
        "model" => p.model = parse_str(val, ln)?.trim().to_owned(),
        "base_url" => p.base_url = Some(parse_str(val, ln)?.trim().to_owned()),
        "api_key_env" => p.api_key_env = Some(parse_str(val, ln)?.trim().to_owned()),
        "fallback" => p.fallback = parse_str_array(val, ln)?,
        "max_tokens" => {
            p.max_tokens = Some(
                val.replace('_', "")
                    .parse::<u32>()
                    .map_err(|_| format!("line {ln}: expected positive integer, got '{val}'"))?,
            );
        }
        "price_input_per_mtok" => p.price_input_per_mtok = Some(parse_price(val, ln)?),
        "price_output_per_mtok" => p.price_output_per_mtok = Some(parse_price(val, ln)?),
        "price_cache_read_per_mtok" => p.price_cache_read_per_mtok = Some(parse_price(val, ln)?),
        _ => return Err(format!("line {ln}: unknown profile key '{key}'")),
    }
    Ok(())
}

fn validate_config(cfg: &mut SekiwakeConfig) -> Result<(), String> {
    for p in cfg.profiles.values_mut() {
        let n = &p.name;
        if p.model.is_empty() {
            return Err(format!("profile '{n}' missing required key 'model'"));
        }
        if p.provider.is_empty() {
            p.provider = provider_for_model(&p.model)
                .map(|k| k.as_str().to_owned())
                .map_err(|_| format!("profile '{n}' missing 'provider' for '{}'", p.model))?;
        } else if !matches!(
            p.provider.as_str(),
            "anthropic" | "openai" | "openai-compatible"
        ) {
            return Err(format!(
                "profile '{n}' unsupported provider '{}'",
                p.provider
            ));
        }
        p.base_url = p.base_url.take().filter(|s| !s.is_empty());
        if let Some(ref u) = p.base_url
            && !(u.starts_with("http://") || u.starts_with("https://"))
        {
            return Err(format!("profile '{n}' invalid base_url '{u}'"));
        }
        if p.provider == "openai-compatible" && p.base_url.is_none() {
            return Err(format!("profile '{n}' openai-compatible requires base_url"));
        }
        p.api_key_env = p.api_key_env.take().filter(|s| !s.is_empty());
        if let Some(ref e) = p.api_key_env
            && !is_env_name(e)
        {
            return Err(format!(
                "profile '{n}' api_key_env '{e}' must be an env var name"
            ));
        }
        if p.max_tokens == Some(0) {
            return Err(format!("profile '{n}' max_tokens must be above 0"));
        }
    }
    if let Some(ref d) = cfg.default_profile
        && !cfg.profiles.contains_key(d)
    {
        return Err(format!("[defaults] references unknown profile '{d}'"));
    }
    for p in cfg.profiles.values() {
        if let Some(fb) = p
            .fallback
            .iter()
            .find(|f| !cfg.profiles.contains_key(f.as_str()))
        {
            return Err(format!("profile '{}' unknown fallback '{fb}'", p.name));
        }
    }
    let mut state: BTreeMap<&str, u8> = BTreeMap::new();
    for name in cfg.profiles.keys() {
        check_cycle(name, &cfg.profiles, &mut state, &mut Vec::new())?;
    }
    Ok(())
}

fn check_cycle<'a>(
    node: &'a str,
    profiles: &'a BTreeMap<String, ModelProfile>,
    state: &mut BTreeMap<&'a str, u8>,
    stack: &mut Vec<&'a str>,
) -> Result<(), String> {
    match state.get(node).copied().unwrap_or(0) {
        2 => return Ok(()),
        1 => {
            stack.push(node);
            return Err(format!("circular fallback: {}", stack.join(" -> ")));
        }
        _ => {}
    }
    state.insert(node, 1);
    stack.push(node);
    if let Some(p) = profiles.get(node) {
        for fb in &p.fallback {
            check_cycle(fb, profiles, state, stack)?;
        }
    }
    stack.pop();
    state.insert(node, 2);
    Ok(())
}

fn step_quote(ch: char, dq: &mut bool, sq: &mut bool, esc: &mut bool) -> bool {
    if *dq {
        (*esc, *dq) = if *esc {
            (false, true)
        } else if ch == '\\' {
            (true, true)
        } else {
            (false, ch != '"')
        };
        return true;
    }
    if *sq {
        *sq = ch != '\'';
        return true;
    }
    (*dq, *sq) = (ch == '"', ch == '\'');
    false
}

fn strip_comment(line: &str) -> &str {
    let (mut dq, mut sq, mut esc) = (false, false, false);
    for (idx, ch) in line.char_indices() {
        if !step_quote(ch, &mut dq, &mut sq, &mut esc) && ch == '#' {
            return &line[..idx];
        }
    }
    line
}

fn parse_str(val: &str, ln: usize) -> Result<String, String> {
    if let Some(s) = val.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')) {
        return (!s.contains('\''))
            .then(|| s.to_owned())
            .ok_or_else(|| format!("line {ln}: quote '{val}'"));
    }
    let s = val
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .ok_or_else(|| format!("line {ln}: expected quoted string, got '{val}'"))?;
    let (mut out, mut chars) = (String::with_capacity(s.len()), s.chars());
    while let Some(ch) = chars.next() {
        match ch {
            '\\' => out.push(match chars.next() {
                Some('"') => '"',
                Some('\\') => '\\',
                Some('n') => '\n',
                Some('r') => '\r',
                Some('t') => '\t',
                _ => return Err(format!("line {ln}: invalid escape in '{val}'")),
            }),
            '"' => return Err(format!("line {ln}: unescaped quote in '{val}'")),
            c => out.push(c),
        }
    }
    Ok(out)
}

fn parse_str_array(val: &str, ln: usize) -> Result<Vec<String>, String> {
    let inner = val
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .ok_or_else(|| format!("line {ln}: expected string array, got '{val}'"))?;
    let (mut out, mut cur, mut dq, mut sq, mut esc) =
        (Vec::new(), String::new(), false, false, false);
    for ch in inner.chars() {
        if !step_quote(ch, &mut dq, &mut sq, &mut esc) && ch == ',' {
            let tok = cur.trim();
            if tok.is_empty() {
                return Err(format!("line {ln}: empty item in '{val}'"));
            }
            out.push(parse_str(tok, ln)?);
            cur.clear();
        } else {
            cur.push(ch);
        }
    }
    if !cur.trim().is_empty() {
        out.push(parse_str(cur.trim(), ln)?);
    }
    Ok(out)
}

fn parse_price(val: &str, ln: usize) -> Result<f64, String> {
    let n = val
        .replace('_', "")
        .parse::<f64>()
        .map_err(|_| format!("line {ln}: bad number '{val}'"))?;
    (n.is_finite() && n >= 0.0)
        .then_some(n)
        .ok_or_else(|| format!("line {ln}: bad price '{val}'"))
}

fn is_env_name(name: &str) -> bool {
    let mut b = name.bytes();
    b.next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == b'_')
        && b.all(|c| c.is_ascii_alphanumeric() || c == b'_')
}
