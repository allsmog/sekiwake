use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::str::FromStr;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const MAX_RESPONSE_BYTES: usize = 128 * 1024;
const PROBE_TIMEOUT: Duration = Duration::from_secs(10);

/// Unforgeable loopback target capability token.
/// Can only be constructed by `admit_url`, guaranteeing every outbound HTTP
/// probe dials a verified, pinned `SocketAddr` with zero DNS rebinding window.
#[derive(Debug, Clone)]
pub struct ScopedTarget {
    addr: SocketAddr,
    host_header: String,
    origin: String,
}

impl ScopedTarget {
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn host_header(&self) -> &str {
        &self.host_header
    }

    pub fn origin(&self) -> &str {
        &self.origin
    }
}

/// Host-managed opaque credential vault: the verifier LLM passes only an opaque
/// `cred_ref` name (for example "user_a") and never sees raw tokens or cookies.
#[derive(Debug, Default, Clone)]
pub struct CredentialVault {
    entries: HashMap<String, Vec<(String, String)>>,
    /// Secret values that the login returned, by handle and JSON field name.
    fields: HashMap<String, Vec<(String, String)>>,
}

impl CredentialVault {
    /// Sets one header of a handle, replacing an earlier value of the same header.
    pub fn insert(
        &mut self,
        handle: impl Into<String>,
        header_name: impl Into<String>,
        value: impl Into<String>,
    ) {
        let name = header_name.into();
        let headers = self.entries.entry(handle.into()).or_default();
        headers.retain(|(k, _)| !k.eq_ignore_ascii_case(&name));
        headers.push((name, value.into()));
    }

    /// Sets all headers and named secrets of a handle, dropping the earlier credential.
    pub fn replace(
        &mut self,
        handle: &str,
        headers: Vec<(String, String)>,
        fields: Vec<(String, String)>,
    ) {
        self.entries.insert(handle.to_owned(), headers);
        self.fields.insert(handle.to_owned(), fields);
    }

    /// Masks every stored secret in `text`, whatever name it appears under.
    pub fn mask(&self, text: &str) -> String {
        let headers = self.entries.values().flatten().map(|(_, v)| v.as_str());
        let values = headers.flat_map(|v| {
            let cookies = v
                .split("; ")
                .filter_map(|c| c.split_once('=').map(|(_, v)| v));
            cookies.chain([v.strip_prefix("Bearer ").unwrap_or(v)])
        });
        let fields = self.fields.values().flatten().map(|(_, v)| v.as_str());
        let mut secrets: Vec<&str> = values.chain(fields).filter(|v| v.len() >= 8).collect();
        secrets.sort_by_key(|v| std::cmp::Reverse(v.len()));
        secrets
            .iter()
            .fold(text.to_owned(), |t, v| t.replace(v, "[REDACTED]"))
    }

    /// `header:<name>:<handle>` sends the session token as header `<name>` instead of as a
    /// Bearer token. A CSRF header gets the CSRF value and goes along with the session, and
    /// `header:<name>=<field>:<handle>` does the same with any field the login returned.
    fn named_header(&self, rest: &str) -> Option<Vec<(String, String)>> {
        let (name, handle) = rest.split_once(':')?;
        let (name, field) = name.split_once('=').unwrap_or((name, ""));
        let (name, field, handle) = (name.trim(), field.trim(), handle.trim());
        let is_csrf = |n: &str| {
            let n = n.to_ascii_lowercase();
            n.contains("csrf") || n.contains("xsrf")
        };
        let mut headers = self.entries.get(handle)?.clone();
        let mut fields = self.fields.get(handle).into_iter().flatten();
        let value = if !field.is_empty() {
            fields.find(|(n, _)| n == field)?.1.clone()
        } else if is_csrf(name) {
            fields.find(|(n, _)| is_csrf(n))?.1.clone()
        } else {
            let at = headers.iter().position(|(k, _)| k == "Authorization")?;
            headers
                .remove(at)
                .1
                .trim_start_matches("Bearer ")
                .to_owned()
        };
        headers.push((name.to_owned(), value));
        Some(headers)
    }

    pub fn get(&self, handle: &str) -> Option<&[(String, String)]> {
        self.entries.get(handle).map(Vec::as_slice)
    }

    /// Resolves a direct vault handle (e.g. `user_a`), a `header:` handle, or a cookie-mapped
    /// handle (`cookie:<cookie_name>:<handle>`) that sends the stored Bearer
    /// token as `Cookie: <cookie_name>=<token>`.
    pub fn resolve_headers(&self, raw_ref: &str) -> Option<Vec<(String, String)>> {
        let trimmed = raw_ref.trim();
        if let Some(rest) = trimmed.strip_prefix("header:") {
            return self.named_header(rest);
        }
        if let Some(rest) = trimmed.strip_prefix("cookie:") {
            let (cookie_name, base_handle) = rest.split_once(':')?;
            let cname = cookie_name.trim();
            let bhandle = base_handle.trim();
            if cname.is_empty()
                || bhandle.is_empty()
                || cname
                    .chars()
                    .any(|c| c.is_whitespace() || c.is_control() || matches!(c, ';' | '='))
            {
                return None;
            }
            let entries = self.entries.get(bhandle)?;
            for (k, v) in entries {
                if k.eq_ignore_ascii_case("authorization")
                    && let Some(tok) = v.strip_prefix("Bearer ")
                {
                    return Some(vec![("Cookie".to_owned(), format!("{cname}={tok}"))]);
                }
            }
            return Some(entries.clone());
        }
        self.entries.get(trimmed).cloned()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeRequest {
    pub method: String,
    pub path: String,
    #[serde(default)]
    pub headers: Vec<(String, String)>,
    #[serde(default)]
    pub body: String,
    #[serde(default)]
    pub cred_ref: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RawExchange {
    pub method: String,
    pub path: String,
    pub url: String,
    pub peer_addr: String,
    pub status: u16,
    pub location: String,
    pub req_head_redacted: String,
    pub resp_head_redacted: String,
    pub req_body_bytes: Vec<u8>,
    pub resp_body: String,
    pub resp_body_bytes: Vec<u8>,
    pub set_cookies: Vec<String>,
}

/// Validates and admits a live HTTP target URL without calling any system DNS
/// resolver on loopback. Rejects non-HTTP schemes, userinfo, fragments, odd IP
/// encodings (`127.1`, `0x7f000001`), and non-loopback hosts by default.
pub fn admit_url(raw_url: &str, allowlist: &[String]) -> Result<ScopedTarget, String> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(
            "invalid target URL: empty or contains whitespace/control characters".to_owned(),
        );
    }
    let rest = trimmed
        .strip_prefix("http://")
        .ok_or_else(|| "target URL must use http:// (loopback HTTP only in Phase 1)".to_owned())?;
    if rest.contains('@') {
        return Err("target URL must not contain userinfo (@)".to_owned());
    }
    if rest.contains('#') || rest.contains('?') {
        return Err("target base URL must not contain query (?) or fragment (#)".to_owned());
    }
    let (authority, path_tail) = match rest.split_once('/') {
        Some((a, p)) => (a, p),
        None => (rest, ""),
    };
    if !path_tail.is_empty() {
        return Err(format!(
            "target base URL must be an origin without path (got '/{path_tail}')"
        ));
    }
    if authority.is_empty() {
        return Err("target URL missing host".to_owned());
    }

    let (host, port) = parse_authority(authority)?;
    if port == 0 {
        return Err("target URL port must be 1..=65535".to_owned());
    }

    let host_low = host.to_ascii_lowercase();
    let ip = if host_low == "localhost" {
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    } else {
        let parsed = IpAddr::from_str(&host).map_err(|_| {
            format!(
                "target host '{host}' rejected: Phase 1 loopback gate accepts only literal 127.0.0.1, ::1, or localhost (no DNS resolution)"
            )
        })?;
        if !parsed.is_loopback() {
            let origin_check = format!("http://{authority}");
            if !allowlist.iter().any(|a| a.trim() == origin_check) {
                return Err(format!(
                    "target host '{host}' is not loopback and not in explicit targets.allowlist"
                ));
            }
            if is_denied_ip(parsed) {
                return Err(format!(
                    "target IP '{parsed}' is in a permanently denied range (link-local/metadata/CGNAT)"
                ));
            }
        }
        parsed
    };

    let addr = SocketAddr::new(ip, port);
    let host_header = match ip {
        IpAddr::V6(_) if host_low != "localhost" => format!("[{ip}]:{port}"),
        _ if port == 80 => host_low.clone(),
        _ => format!("{host_low}:{port}"),
    };
    let origin = format!("http://{host_header}");
    Ok(ScopedTarget {
        addr,
        host_header,
        origin,
    })
}

fn parse_authority(authority: &str) -> Result<(String, u16), String> {
    if let Some(after_open) = authority.strip_prefix('[') {
        let (v6, tail) = after_open
            .split_once(']')
            .ok_or_else(|| "malformed IPv6 bracket authority".to_owned())?;
        let port = if tail.is_empty() {
            80
        } else if let Some(p) = tail.strip_prefix(':') {
            p.parse::<u16>()
                .map_err(|_| format!("invalid port in '{authority}'"))?
        } else {
            return Err(format!("malformed IPv6 authority '{authority}'"));
        };
        Ok((v6.to_owned(), port))
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        let port = p
            .parse::<u16>()
            .map_err(|_| format!("invalid port in '{authority}'"))?;
        Ok((h.to_owned(), port))
    } else {
        Ok((authority.to_owned(), 80))
    }
}

fn is_denied_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_unspecified()
                || v4.is_link_local()
                || (o[0] == 100 && (o[1] & 0b1100_0000) == 64) // 100.64.0.0/10 CGNAT/Tailscale
                || v4 == Ipv4Addr::new(168, 63, 129, 16)
        }
        IpAddr::V6(v6) => {
            v6.is_unspecified()
                || (v6.segments()[0] & 0xffc0) == 0xfe80 // link-local fe80::/10
                || v6.segments()[0] == 0xfd00
        }
    }
}

/// Sends one HTTP/1.1 request to a verified `ScopedTarget` over raw Tokio TCP:
/// ignores all proxy env vars, never follows 3xx redirects, enforces strict
/// origin-form paths and CRLF/header hygiene, verifies peer SocketAddr, and
/// redacts credentials before returning stored headers.
pub async fn send_probe(
    target: &ScopedTarget,
    req: &ProbeRequest,
    vault: &CredentialVault,
) -> Result<RawExchange, String> {
    let method = req.method.trim().to_ascii_uppercase();
    if !matches!(
        method.as_str(),
        "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS"
    ) {
        return Err(format!("HTTP method '{method}' not allowed"));
    }
    let path = req.path.trim();
    if !path.starts_with('/')
        || path.starts_with("//")
        || path
            .chars()
            .any(|c| c == '\r' || c == '\n' || c == '\0' || c.is_whitespace())
    {
        return Err(format!(
            "invalid origin-form path '{path}' (must start with single '/' with no whitespace or CRLF)"
        ));
    }

    let mut wire_headers: Vec<(String, String)> = Vec::new();
    for (k, v) in &req.headers {
        validate_header(k, v)?;
        let low = k.trim().to_ascii_lowercase();
        if matches!(
            low.as_str(),
            "host"
                | "content-length"
                | "transfer-encoding"
                | "connection"
                | "proxy-connection"
                | "te"
        ) {
            return Err(format!("caller cannot override framing/host header '{k}'"));
        }
        wire_headers.push((k.trim().to_owned(), v.trim().to_owned()));
    }
    let inline = wire_headers.len();
    if let Some(cref) = req.cred_ref.as_deref()
        && !cref.trim().is_empty()
    {
        let creds = vault
            .resolve_headers(cref.trim())
            .ok_or_else(|| format!("unknown credential reference '{cref}'"))?;
        for (k, v) in creds {
            validate_header(&k, &v)?;
            wire_headers.push((k, v));
        }
    }

    // RFC 7578 multipart/form-data requires CRLF line endings; normalize bare LF
    // when tool arguments serialize multipart payloads with Unix newlines.
    let is_multipart = wire_headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("content-type")
            && v.to_ascii_lowercase().starts_with("multipart/form-data")
    });
    let normalized_body: Vec<u8> = if is_multipart && req.body.contains('\n') {
        req.body
            .replace("\r\n", "\n")
            .replace('\n', "\r\n")
            .into_bytes()
    } else {
        req.body.as_bytes().to_vec()
    };
    let body_bytes = normalized_body.as_slice();
    let mut wire = String::new();
    let mut redacted_head = String::new();
    let req_line = format!("{method} {path} HTTP/1.1\r\n");
    wire.push_str(&req_line);
    redacted_head.push_str(&req_line);

    let host_line = format!("Host: {}\r\n", target.host_header);
    wire.push_str(&host_line);
    redacted_head.push_str(&host_line);
    wire.push_str("Connection: close\r\n");
    redacted_head.push_str("Connection: close\r\n");
    wire.push_str("User-Agent: sekiwake-verifier/0.1\r\n");
    redacted_head.push_str("User-Agent: sekiwake-verifier/0.1\r\n");
    if !body_bytes.is_empty() || matches!(method.as_str(), "POST" | "PUT" | "PATCH") {
        let cl = format!("Content-Length: {}\r\n", body_bytes.len());
        wire.push_str(&cl);
        redacted_head.push_str(&cl);
    }
    for (i, (k, v)) in wire_headers.iter().enumerate() {
        wire.push_str(&format!("{k}: {v}\r\n"));
        if i >= inline || is_sensitive_header(k) {
            redacted_head.push_str(&format!("{k}: [REDACTED]\r\n"));
        } else {
            redacted_head.push_str(&format!("{k}: {v}\r\n"));
        }
    }
    wire.push_str("\r\n");

    let mut stream = tokio::time::timeout(PROBE_TIMEOUT, TcpStream::connect(target.addr))
        .await
        .map_err(|_| format!("connect timeout to {}", target.addr))?
        .map_err(|e| format!("connect failed to {}: {e}", target.addr))?;
    let peer = stream
        .peer_addr()
        .map_err(|e| format!("peer_addr failed: {e}"))?;
    if peer != target.addr {
        return Err(format!(
            "peer socket mismatch: expected {}, got {peer}",
            target.addr
        ));
    }

    tokio::time::timeout(PROBE_TIMEOUT, async {
        stream.write_all(wire.as_bytes()).await?;
        if !body_bytes.is_empty() {
            stream.write_all(body_bytes).await?;
        }
        stream.flush().await
    })
    .await
    .map_err(|_| "write timeout".to_owned())?
    .map_err(|e| format!("write failed: {e}"))?;

    let mut raw = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let read_res = tokio::time::timeout(PROBE_TIMEOUT, async {
        loop {
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                break;
            }
            let remaining = MAX_RESPONSE_BYTES.saturating_sub(raw.len());
            if remaining == 0 {
                break;
            }
            raw.extend_from_slice(&chunk[..n.min(remaining)]);
            if raw.len() >= MAX_RESPONSE_BYTES {
                break;
            }
        }
        Ok::<(), std::io::Error>(())
    })
    .await;
    if let Err(_) = read_res
        && raw.is_empty()
    {
        return Err("read timeout".to_owned());
    }

    let (head_bytes, body_raw) = match raw.windows(4).position(|w| w == b"\r\n\r\n") {
        Some(pos) => (&raw[..pos], &raw[pos + 4..]),
        None => (&raw[..], &[][..]),
    };
    let head_text = String::from_utf8_lossy(head_bytes);
    let mut lines = head_text.lines();
    let status_line = lines.next().unwrap_or("");
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);

    let mut location = String::new();
    let mut is_chunked = false;
    let mut set_cookies = Vec::new();
    let mut resp_head_redacted = format!("{status_line}\r\n");
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let low = k.trim().to_ascii_lowercase();
            let val = v.trim();
            if low == "location" {
                location = val.to_owned();
            } else if low == "transfer-encoding" && val.to_ascii_lowercase().contains("chunked") {
                is_chunked = true;
            } else if low == "set-cookie" {
                set_cookies.push(val.to_owned());
            }
            if is_sensitive_header(&low) {
                resp_head_redacted.push_str(&format!("{}: [REDACTED]\r\n", k.trim()));
            } else {
                resp_head_redacted.push_str(&format!("{line}\r\n"));
            }
        }
    }

    let decoded_body = if is_chunked {
        decode_chunked(body_raw)
    } else {
        body_raw.to_vec()
    };
    let resp_body = String::from_utf8_lossy(&decoded_body).to_string();

    Ok(RawExchange {
        method,
        path: path.to_owned(),
        url: format!("{}{path}", target.origin),
        peer_addr: peer.to_string(),
        status,
        location,
        req_head_redacted: redacted_head,
        resp_head_redacted,
        req_body_bytes: body_bytes.to_vec(),
        resp_body,
        resp_body_bytes: decoded_body,
        set_cookies,
    })
}

fn validate_header(name: &str, value: &str) -> Result<(), String> {
    let n = name.trim();
    if n.is_empty()
        || !n
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(format!("invalid HTTP header name '{name}'"));
    }
    if value.chars().any(|c| c == '\r' || c == '\n' || c == '\0') {
        return Err(format!("header '{name}' contains forbidden CR/LF/NUL"));
    }
    Ok(())
}

fn is_sensitive_header(name: &str) -> bool {
    crate::governance::is_secret_name(name)
}

fn decode_chunked(mut data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(pos) = data.windows(2).position(|w| w == b"\r\n") {
        let len_str = String::from_utf8_lossy(&data[..pos]);
        let hex = len_str.split(';').next().unwrap_or("").trim();
        let Ok(sz) = usize::from_str_radix(hex, 16) else {
            break;
        };
        data = &data[pos + 2..];
        if sz == 0 || data.len() < sz {
            if sz > 0 {
                out.extend_from_slice(data);
            }
            break;
        }
        out.extend_from_slice(&data[..sz]);
        data = &data[sz..];
        if data.starts_with(b"\r\n") {
            data = &data[2..];
        }
    }
    out
}
