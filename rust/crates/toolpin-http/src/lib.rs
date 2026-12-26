//! Header validation and SSRF helpers for the Streamable HTTP proxy (port of the pure
//! validation functions in `toolpin.http_proxy`). No network I/O here: DNS resolution,
//! pinning and the relay are ported later.
//!
//! URL handling follows Python `urllib.parse.urlsplit` closely enough for the checks the
//! proxy makes (scheme, userinfo, host, port, path/query/fragment presence).

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde_json::Value;
use toolpin_findings::{Finding, Severity};

/// Invalid port in a URL authority.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidPort;

const B64_SENTINEL_PREFIX: &str = "=?base64?";
const B64_SENTINEL_SUFFIX: &str = "?=";

const METADATA_HOSTS: [&str; 8] = [
    "metadata.google.internal",
    "metadata.goog",
    "metadata",
    "instance-data",
    "instance-data.ec2.internal",
    "metadata.azure.internal",
    "metadata.tencentyun.com",
    "metadata.packet.net",
];

fn finding(rule: &str, severity: Severity, message: impl Into<String>, evidence: &str) -> Finding {
    Finding::new(
        rule,
        severity,
        &message.into(),
        "http",
        None,
        evidence,
        vec![],
        None,
    )
}

fn is_py_space(c: char) -> bool {
    c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c)
}

fn py_strip(s: &str) -> &str {
    s.trim_matches(is_py_space)
}

/// First `n` characters (Python slicing counts code points).
fn chars_prefix(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

// ------------------------------------------------------------------ URL splitting

/// Pieces of a URL as `urlsplit` sees them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SplitUrl {
    /// Lower/upper-case scheme as written (empty if none).
    pub scheme: String,
    /// Raw netloc (may contain userinfo and port).
    pub netloc: String,
    /// Path.
    pub path: String,
    /// Query.
    pub query: String,
    /// Fragment.
    pub fragment: String,
}

impl SplitUrl {
    fn authority(&self) -> &str {
        match self.netloc.rfind('@') {
            Some(i) => &self.netloc[i + 1..],
            None => &self.netloc,
        }
    }

    /// Userinfo present (username or password), like `urlsplit().username is not None`.
    pub fn has_userinfo(&self) -> bool {
        self.netloc.contains('@')
    }

    /// Lowercase hostname without brackets, or `None` when absent / invalid.
    pub fn hostname(&self) -> Option<Result<String, ()>> {
        let hp = self.authority();
        let host = if let Some(rest) = hp.strip_prefix('[') {
            let close = rest.find(']')?;
            let h = &rest[..close];
            let bare = h.split('%').next().unwrap_or(h);
            if bare.parse::<Ipv6Addr>().is_err() {
                return Some(Err(()));
            }
            h.to_string()
        } else {
            match hp.rsplit_once(':') {
                Some((h, _)) => h.to_string(),
                None => hp.to_string(),
            }
        };
        if host.is_empty() {
            None
        } else {
            Some(Ok(host.to_lowercase()))
        }
    }

    /// Port: `Ok(None)` if absent, `Err(())` if invalid (Python raises `ValueError`).
    /// Invalid port in a URL authority.
    pub fn port(&self) -> Result<Option<u32>, InvalidPort> {
        let hp = self.authority();
        let port_str = if let Some(rest) = hp.strip_prefix('[') {
            let Some(close) = rest.find(']') else {
                return Err(InvalidPort);
            };
            let after = &rest[close + 1..];
            if after.is_empty() {
                return Ok(None);
            }
            match after.strip_prefix(':') {
                Some(p) => p,
                None => return Ok(None),
            }
        } else {
            match hp.rsplit_once(':') {
                Some((_, p)) => p,
                None => return Ok(None),
            }
        };
        if port_str.is_empty() {
            return Ok(None);
        }
        if !port_str.bytes().all(|b| b.is_ascii_digit()) {
            return Err(InvalidPort);
        }
        match port_str.parse::<u64>() {
            Ok(n) if n <= 65535 => Ok(Some(n as u32)),
            _ => Err(InvalidPort),
        }
    }
}

/// Split a URL like `urllib.parse.urlsplit` (without scheme-specific quirks).
pub fn urlsplit(url: &str) -> SplitUrl {
    // urlsplit strips leading C0 controls and spaces, and removes \t \r \n anywhere.
    let cleaned: String = url
        .trim_start_matches(|c: char| (c as u32) <= 0x20)
        .chars()
        .filter(|c| !matches!(c, '\t' | '\r' | '\n'))
        .collect();
    let mut rest = cleaned.as_str();
    let mut scheme = String::new();
    if let Some(colon) = rest.find(':') {
        let cand = &rest[..colon];
        let mut ch = cand.chars();
        if ch.next().is_some_and(|c| c.is_ascii_alphabetic())
            && ch.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
        {
            scheme = cand.to_lowercase();
            rest = &rest[colon + 1..];
        }
    }
    let mut fragment = String::new();
    if let Some(i) = rest.find('#') {
        fragment = rest[i + 1..].to_string();
        rest = &rest[..i];
    }
    let mut query = String::new();
    if let Some(i) = rest.find('?') {
        query = rest[i + 1..].to_string();
        rest = &rest[..i];
    }
    let mut netloc = String::new();
    if let Some(after) = rest.strip_prefix("//") {
        let end = after.find(['/', '?', '#']).unwrap_or(after.len());
        netloc = after[..end].to_string();
        rest = &after[end..];
    }
    SplitUrl {
        scheme,
        netloc,
        path: rest.to_string(),
        query,
        fragment,
    }
}

// ------------------------------------------------------------------ header validation

/// RFC 9110 field-value check: printable US-ASCII plus SP/HTAB, no CTLs or CR/LF.
pub fn is_valid_ascii_header_value(raw: &str) -> bool {
    raw.chars().all(|c| {
        let code = c as u32;
        code == 0x09 || code == 0x20 || (0x21..=0x7e).contains(&code)
    })
}

/// Validate an MCP header value and decode the `=?base64?...?=` sentinel.
/// Returns `(decoded, error)`; exactly one is `Some`.
pub fn decode_mcp_header_value(raw: &str) -> (Option<String>, Option<String>) {
    use base64::Engine;
    let err = |m: &str| (None, Some(m.to_string()));
    if !is_valid_ascii_header_value(raw) {
        return err("header contains invalid or non-ASCII characters");
    }
    let val = raw.trim_matches([' ', '\t']);
    if val.is_empty() {
        return err("header value is empty");
    }
    if val.starts_with(B64_SENTINEL_PREFIX) && val.ends_with(B64_SENTINEL_SUFFIX) {
        // A short value such as "=?base64?=" cannot both start and end with the markers
        // without overlap; guard the slice anyway.
        if val.len() < B64_SENTINEL_PREFIX.len() + B64_SENTINEL_SUFFIX.len() {
            return err("malformed base64 sentinel in MCP header");
        }
        let inner = &val[B64_SENTINEL_PREFIX.len()..val.len() - B64_SENTINEL_SUFFIX.len()];
        if inner.is_empty() || inner.contains([' ', '\t', '\r', '\n']) {
            return err("malformed base64 sentinel in MCP header");
        }
        // Python's validate=True accepts non-zero trailing bits (e.g. "YR=="); match it.
        let engine = base64::engine::GeneralPurpose::new(
            &base64::alphabet::STANDARD,
            base64::engine::general_purpose::GeneralPurposeConfig::new()
                .with_decode_allow_trailing_bits(true),
        );
        let Ok(decoded_bytes) = engine.decode(inner.as_bytes()) else {
            return err("invalid base64 payload in MCP header");
        };
        let Ok(decoded) = String::from_utf8(decoded_bytes) else {
            return err("base64 MCP header payload is not valid UTF-8");
        };
        if decoded
            .chars()
            .any(|c| (c as u32) < 0x20 || c as u32 == 0x7f)
        {
            return err("decoded MCP header contains control characters");
        }
        return (Some(decoded), None);
    }
    if val.contains(B64_SENTINEL_PREFIX) || val.starts_with("=?") {
        return err("malformed encoded-word sentinel in MCP header");
    }
    (Some(val.to_string()), None)
}

/// Parse an IP literal the way Python `ipaddress.ip_address` does (strict: no leading
/// zeros, no short forms, no scope trimming here).
pub fn parse_ip_strict(s: &str) -> Option<IpAddr> {
    if s.contains(':') {
        return s.parse::<Ipv6Addr>().ok().map(IpAddr::V6);
    }
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    let mut octets = [0u8; 4];
    for (i, p) in parts.iter().enumerate() {
        if p.is_empty() || p.len() > 3 || !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        if p.len() > 1 && p.starts_with('0') {
            return None;
        }
        octets[i] = p.parse().ok()?;
    }
    Some(IpAddr::V4(Ipv4Addr::from(octets)))
}

/// True if host is a loopback literal or `localhost`.
pub fn is_loopback_host(host: &str) -> bool {
    let h = host.trim_matches([' ', '\t']).to_lowercase();
    let h = h.trim_matches(['[', ']']);
    if h == "localhost" {
        return true;
    }
    match parse_ip_strict(h) {
        Some(IpAddr::V4(v4)) => v4.is_loopback(),
        // Python 3.12+: IPv4-mapped loopback (::ffff:127.0.0.1) is loopback.
        Some(IpAddr::V6(v6)) => v6.is_loopback() || mapped_v4(v6).is_some_and(|m| m.is_loopback()),
        None => false,
    }
}

/// Normalize an HTTP Origin to `scheme://host[:port]`, or `None` if invalid.
pub fn normalize_origin(origin: &str) -> Option<String> {
    if !is_valid_ascii_header_value(origin) {
        return None;
    }
    let s = origin.trim_matches([' ', '\t']);
    if s.is_empty() || s.to_lowercase() == "null" || s.contains('*') || s.contains([' ', '\t']) {
        return None;
    }
    let p = urlsplit(s);
    let scheme = p.scheme.to_lowercase();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    if p.has_userinfo() {
        return None;
    }
    if !(p.path.is_empty() || p.path == "/") || !p.query.is_empty() || !p.fragment.is_empty() {
        return None;
    }
    let host = match p.hostname()? {
        Ok(h) => h,
        Err(()) => return None,
    };
    let port = p.port().ok()?;
    let host_fmt = if host.contains(':') {
        format!("[{host}]")
    } else {
        host
    };
    match port {
        None => Some(format!("{scheme}://{host_fmt}")),
        Some(pt) if (scheme == "http" && pt == 80) || (scheme == "https" && pt == 443) => {
            Some(format!("{scheme}://{host_fmt}"))
        }
        Some(pt) => Some(format!("{scheme}://{host_fmt}:{pt}")),
    }
}

/// Validate an incoming Origin header. `None` means allowed.
pub fn validate_origin(
    origin: Option<&str>,
    allowed_origins: &[String],
    require_origin: bool,
) -> Option<Finding> {
    let Some(origin) = origin else {
        return if require_origin {
            Some(finding(
                "http.origin_denied",
                Severity::High,
                "missing required Origin header",
                "",
            ))
        } else {
            None
        };
    };
    let Some(norm) = normalize_origin(origin) else {
        return Some(finding(
            "http.origin_denied",
            Severity::High,
            "invalid Origin header",
            &chars_prefix(origin, 120),
        ));
    };
    if !allowed_origins.is_empty() {
        let allowed: Vec<String> = allowed_origins
            .iter()
            .filter_map(|a| normalize_origin(a))
            .collect();
        if !allowed.contains(&norm) {
            return Some(finding(
                "http.origin_denied",
                Severity::High,
                format!("Origin '{norm}' is not in the allowed origins list"),
                &chars_prefix(&norm, 120),
            ));
        }
        return None;
    }
    let host = urlsplit(&norm)
        .hostname()
        .and_then(Result::ok)
        .unwrap_or_default();
    if !is_loopback_host(&host) {
        return Some(finding(
            "http.origin_denied",
            Severity::High,
            format!("non-loopback Origin '{norm}' denied by default"),
            &chars_prefix(&norm, 120),
        ));
    }
    None
}

/// Parse an HTTP Host header into (lowercase hostname, optional port).
pub fn parse_host_header(raw: &str) -> Option<(String, Option<u32>)> {
    if !is_valid_ascii_header_value(raw) {
        return None;
    }
    let s = raw.trim_matches([' ', '\t']);
    if s.is_empty() || s.contains([' ', '\t', '/', '@', '?', '#', '\\']) {
        return None;
    }
    let p = urlsplit(&format!("http://{s}"));
    if p.has_userinfo() || !p.path.is_empty() || !p.query.is_empty() || !p.fragment.is_empty() {
        return None;
    }
    let host = p.hostname()?.ok()?;
    let port = p.port().ok()?;
    Some((host, port))
}

/// Validate an incoming Host header against DNS rebinding. `None` means allowed.
pub fn validate_host(
    host: Option<&str>,
    allowed_hosts: &[String],
    bind_host: &str,
    bind_port: i64,
) -> Option<Finding> {
    let host = match host {
        Some(h) if !h.is_empty() => h,
        _ => {
            return Some(finding(
                "http.host_denied",
                Severity::High,
                "missing Host header",
                "",
            ))
        }
    };
    let Some((hostname, port)) = parse_host_header(host) else {
        return Some(finding(
            "http.host_denied",
            Severity::High,
            "malformed Host header",
            &chars_prefix(host, 120),
        ));
    };
    let stripped = host.trim_matches([' ', '\t']);
    if !allowed_hosts.is_empty() {
        let ok = allowed_hosts.iter().any(|entry| {
            parse_host_header(entry).is_some_and(|(ehost, eport)| {
                hostname == ehost && (eport.is_none() || port == eport)
            })
        });
        if !ok {
            return Some(finding(
                "http.host_denied",
                Severity::High,
                format!("Host '{stripped}' is not in the allowed hosts list"),
                &chars_prefix(stripped, 120),
            ));
        }
        return None;
    }
    let host_ok = if is_loopback_host(bind_host) {
        is_loopback_host(&hostname)
    } else {
        hostname
            == bind_host
                .trim_matches([' ', '\t'])
                .to_lowercase()
                .trim_matches(['[', ']'])
    };
    let port_ok = match port {
        None => true,
        Some(p) => bind_port <= 0 || p as i64 == bind_port,
    };
    if !(host_ok && port_ok) {
        return Some(finding(
            "http.host_denied",
            Severity::High,
            format!("Host '{stripped}' does not match listening interface"),
            &chars_prefix(stripped, 120),
        ));
    }
    None
}

/// Validate the MCP-Protocol-Version header syntax.
pub fn validate_protocol_version(version: Option<&str>, strict: bool) -> Option<Finding> {
    let Some(version) = version else {
        return if strict {
            Some(finding(
                "http.protocol_version_invalid",
                Severity::Medium,
                "missing required MCP-Protocol-Version header",
                "",
            ))
        } else {
            None
        };
    };
    if !is_valid_ascii_header_value(version) {
        return Some(finding(
            "http.protocol_version_invalid",
            Severity::Medium,
            "MCP-Protocol-Version contains invalid characters",
            &chars_prefix(version, 80),
        ));
    }
    let v = version.trim_matches([' ', '\t']);
    if !version_syntax_ok(v) {
        return Some(finding(
            "http.protocol_version_invalid",
            Severity::Medium,
            format!("invalid MCP-Protocol-Version '{}'", chars_prefix(v, 60)),
            &chars_prefix(v, 80),
        ));
    }
    None
}

/// `^\d{4}-\d{2}-\d{2}(?:-[A-Za-z0-9._-]{1,32})?$` with ASCII digits.
pub fn version_syntax_ok(v: &str) -> bool {
    let b = v.as_bytes();
    let d = |i: usize| b.get(i).is_some_and(u8::is_ascii_digit);
    if b.len() < 10 {
        return false;
    }
    if !(d(0)
        && d(1)
        && d(2)
        && d(3)
        && b[4] == b'-'
        && d(5)
        && d(6)
        && b[7] == b'-'
        && d(8)
        && d(9))
    {
        return false;
    }
    if b.len() == 10 {
        return true;
    }
    if b[10] != b'-' {
        return false;
    }
    let suffix = &b[11..];
    (1..=32).contains(&suffix.len())
        && suffix
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

/// Headers that MUST NOT appear more than once on an HTTP request (RFC 9110 §7.2,
/// RFC 9112 §6.3, and MCP Streamable HTTP singleton transport/auth headers).
pub const SINGLETON_TRANSPORT_HEADERS: [(&str, &str); 8] = [
    ("host", "Host"),
    ("origin", "Origin"),
    ("content-length", "Content-Length"),
    ("transfer-encoding", "Transfer-Encoding"),
    ("mcp-protocol-version", "MCP-Protocol-Version"),
    ("mcp-session-id", "Mcp-Session-Id"),
    ("last-event-id", "Last-Event-Id"),
    ("authorization", "Authorization"),
];

/// Reject repeated singleton HTTP/MCP headers before dict collapsing (RFC 9110 §7.2).
///
/// Any non-empty finding list corresponds to HTTP 400 Bad Request in the Streamable HTTP proxy.
pub fn validate_duplicate_headers<K: AsRef<str>, V: AsRef<str>>(
    raw_headers: &[(K, V)],
) -> Vec<Finding> {
    let mut counts: HashMap<String, usize> = HashMap::new();
    for (name, _value) in raw_headers {
        *counts
            .entry(name.as_ref().to_ascii_lowercase())
            .or_insert(0) += 1;
    }
    let mut findings = Vec::new();
    for (key, display) in SINGLETON_TRANSPORT_HEADERS {
        let n = counts.get(key).copied().unwrap_or(0);
        if n <= 1 {
            continue;
        }
        if key == "host" {
            findings.push(finding(
                "http.duplicate_host",
                Severity::High,
                format!("multiple Host headers ({n}) in request (RFC 9110 §7.2)"),
                "",
            ));
        } else if key == "origin" {
            findings.push(finding(
                "http.duplicate_origin",
                Severity::High,
                format!("multiple Origin headers ({n}) in request"),
                "",
            ));
        } else {
            findings.push(finding(
                "http.duplicate_header",
                Severity::High,
                format!("multiple {display} headers ({n}) in request"),
                "",
            ));
        }
    }
    findings
}

/// Expected (Mcp-Method, Mcp-Name) for a JSON-RPC body.
pub fn expected_mcp_headers(body: &Value) -> (Option<String>, Option<String>) {
    let Some(obj) = body.as_object() else {
        return (None, None);
    };
    let Some(method) = obj.get("method").and_then(Value::as_str) else {
        return (None, None);
    };
    let Some(params) = obj.get("params").and_then(Value::as_object) else {
        return (Some(method.to_string()), None);
    };
    let name = match method {
        "tools/call" | "prompts/get" => params.get("name").and_then(Value::as_str),
        "resources/read" => params.get("uri").and_then(Value::as_str),
        _ => None,
    };
    (Some(method.to_string()), name.map(str::to_string))
}

fn header_get<'a>(headers: &'a [(String, String)], target: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(target))
        .map(|(_, v)| v.as_str())
}

/// Validate Mcp-Method and Mcp-Name headers against the JSON-RPC payload.
pub fn validate_mcp_headers(
    headers: &[(String, String)],
    body: &Value,
    strict: bool,
) -> Option<Finding> {
    let (exp_method, exp_name) = expected_mcp_headers(body);
    if let Some(hdr_method) = header_get(headers, "Mcp-Method") {
        let (dec_method, e) = decode_mcp_header_value(hdr_method);
        if let Some(e) = e {
            return Some(finding(
                "http.header_mismatch",
                Severity::High,
                format!("invalid Mcp-Method header: {e}"),
                &chars_prefix(hdr_method, 120),
            ));
        }
        let dec = dec_method.unwrap_or_default();
        if exp_method.as_deref() != Some(dec.as_str()) {
            let exp = exp_method.clone().unwrap_or_else(|| "None".to_string());
            return Some(finding(
                "http.header_mismatch",
                Severity::High,
                format!("Mcp-Method header '{dec}' does not match JSON-RPC method '{exp}'"),
                &chars_prefix(&format!("header={dec} body={exp}"), 120),
            ));
        }
    } else if strict {
        if let Some(m) = &exp_method {
            return Some(finding(
                "http.header_mismatch",
                Severity::High,
                format!("missing required Mcp-Method header for '{m}'"),
                &chars_prefix(m, 120),
            ));
        }
    }
    if let Some(hdr_name) = header_get(headers, "Mcp-Name") {
        let (dec_name, e) = decode_mcp_header_value(hdr_name);
        if let Some(e) = e {
            return Some(finding(
                "http.header_mismatch",
                Severity::High,
                format!("invalid Mcp-Name header: {e}"),
                &chars_prefix(hdr_name, 120),
            ));
        }
        let dec = dec_name.unwrap_or_default();
        if exp_name.as_deref() != Some(dec.as_str()) {
            let exp = exp_name.clone().unwrap_or_else(|| "None".to_string());
            return Some(finding(
                "http.header_mismatch",
                Severity::High,
                format!("Mcp-Name header '{dec}' does not match JSON-RPC target '{exp}'"),
                &chars_prefix(&format!("header={dec} body={exp}"), 120),
            ));
        }
    } else if strict {
        if let Some(n) = &exp_name {
            return Some(finding(
                "http.header_mismatch",
                Severity::High,
                format!("missing required Mcp-Name header for '{n}'"),
                &chars_prefix(n, 120),
            ));
        }
    }
    None
}

// ------------------------------------------------------------------ SSRF

fn v4_in(ip: Ipv4Addr, net: [u8; 4], bits: u32) -> bool {
    let a = u32::from(ip);
    let n = u32::from(Ipv4Addr::from(net));
    let mask = if bits == 0 {
        0
    } else {
        u32::MAX << (32 - bits)
    };
    a & mask == n & mask
}

fn v6_in(ip: Ipv6Addr, net: u128, bits: u32) -> bool {
    let mask = if bits == 0 {
        0
    } else {
        u128::MAX << (128 - bits)
    };
    u128::from(ip) & mask == net & mask
}

fn v6(s: &str) -> u128 {
    s.parse::<Ipv6Addr>().map(u128::from).unwrap_or(0)
}

const BLOCKED_V4: [([u8; 4], u32); 14] = [
    ([0, 0, 0, 0], 8),
    ([10, 0, 0, 0], 8),
    ([100, 64, 0, 0], 10),
    ([127, 0, 0, 0], 8),
    ([169, 254, 0, 0], 16),
    ([172, 16, 0, 0], 12),
    ([192, 0, 0, 0], 24),
    ([192, 0, 2, 0], 24),
    ([192, 168, 0, 0], 16),
    ([198, 18, 0, 0], 15),
    ([198, 51, 100, 0], 24),
    ([203, 0, 113, 0], 24),
    ([224, 0, 0, 0], 4),
    ([240, 0, 0, 0], 4),
];

const BLOCKED_V6: [(&str, u32); 10] = [
    ("::", 128),
    ("::1", 128),
    ("fc00::", 7),      // ULA (includes AWS IPv6 metadata fd00:ec2::254)
    ("fe80::", 10),     // link-local
    ("ff00::", 8),      // multicast
    ("100::", 64),      // discard
    ("2001:db8::", 32), // documentation
    // Stage 4 explicit Python 3.12+/IANA IPv6 Special-Purpose Address Registry tables:
    ("2002::", 16),      // 6to4 (deprecated, RFC 7526)
    ("3fff::", 20),      // documentation (RFC 9637)
    ("64:ff9b:1::", 48), // NAT64 local-use (RFC 8215)
];

// 2001::/23 is "not globally reachable" except these allocations, which Python 3.12+
// reports as global: protocol assignments, ORCHIDv2 (2001:20::/28) and Drone Remote ID
// (2001:30::/28).
const NON_GLOBAL_V6_TEREDO_BLOCK: (&str, u32) = ("2001::", 23);
const GLOBAL_V6_EXCEPTIONS: [(&str, u32); 6] = [
    ("2001:1::1", 128),
    ("2001:1::2", 128),
    ("2001:3::", 32),
    ("2001:4:112::", 48),
    ("2001:20::", 28),
    ("2001:30::", 28),
];

fn mapped_v4(ip: Ipv6Addr) -> Option<Ipv4Addr> {
    let seg = ip.segments();
    if seg[..5] == [0, 0, 0, 0, 0] && seg[5] == 0xffff {
        Some(Ipv4Addr::new(
            (seg[6] >> 8) as u8,
            seg[6] as u8,
            (seg[7] >> 8) as u8,
            seg[7] as u8,
        ))
    } else {
        None
    }
}

fn v4_block_reason(ip: Ipv4Addr) -> Option<String> {
    for (net, bits) in BLOCKED_V4 {
        if v4_in(ip, net, bits) {
            return Some(format!(
                "non-public IPv4 address in {}/{bits}",
                Ipv4Addr::from(net)
            ));
        }
    }
    None
}

fn v6_block_reason(ip: Ipv6Addr) -> Option<String> {
    let seg = ip.segments();
    // ipv4_mapped: ::ffff:a.b.c.d
    if let Some(v4) = mapped_v4(ip) {
        if let Some(r) = v4_block_reason(v4) {
            return Some(format!("IPv4-mapped IPv6 ({r})"));
        }
    }
    // sixtofour: 2002::/16, embedded IPv4 in segments 1..3
    if seg[0] == 0x2002 {
        let v4 = Ipv4Addr::new(
            (seg[1] >> 8) as u8,
            seg[1] as u8,
            (seg[2] >> 8) as u8,
            seg[2] as u8,
        );
        if let Some(r) = v4_block_reason(v4) {
            return Some(format!("6to4 IPv6 ({r})"));
        }
    }
    // Issue #38: prefixes that carry an IPv4 address in the low 32 bits (segments 6..7).
    // Judged by that embedded IPv4 address, matching Python. ::/96 also contains ::
    // (unspecified) and ::1 (loopback), which stay blocked because the embedded IPv4
    // is in 0.0.0.0/8.
    let low32 = Ipv4Addr::new(
        (seg[6] >> 8) as u8,
        seg[6] as u8,
        (seg[7] >> 8) as u8,
        seg[7] as u8,
    );
    let embedded_label = if seg[..6] == [0x0064, 0xff9b, 0, 0, 0, 0] {
        Some("NAT64 well-known IPv6") // 64:ff9b::/96 (RFC 6052)
    } else if seg[..6] == [0, 0, 0, 0, 0xffff, 0] {
        Some("IPv4-translated IPv6") // SIIT ::ffff:0:0:0/96 (RFC 2765)
    } else if seg[..6] == [0, 0, 0, 0, 0, 0] {
        Some("IPv4-compatible IPv6") // deprecated ::/96 (RFC 4291)
    } else {
        None
    };
    if let Some(label) = embedded_label {
        if let Some(r) = v4_block_reason(low32) {
            return Some(format!("{label} ({r})"));
        }
    }
    // teredo: 2001:0000::/32; server = segments 2..3, client = ~(segments 6..7)
    if seg[0] == 0x2001 && seg[1] == 0 {
        let srv = Ipv4Addr::new(
            (seg[2] >> 8) as u8,
            seg[2] as u8,
            (seg[3] >> 8) as u8,
            seg[3] as u8,
        );
        let c6 = !seg[6];
        let c7 = !seg[7];
        let cli = Ipv4Addr::new((c6 >> 8) as u8, c6 as u8, (c7 >> 8) as u8, c7 as u8);
        for sub in [srv, cli] {
            if let Some(r) = v4_block_reason(sub) {
                return Some(format!("Teredo IPv6 ({r})"));
            }
        }
    }
    for (net, bits) in BLOCKED_V6 {
        if v6_in(ip, v6(net), bits) {
            return Some(format!("non-public IPv6 address in {net}/{bits}"));
        }
    }
    if v6_in(
        ip,
        v6(NON_GLOBAL_V6_TEREDO_BLOCK.0),
        NON_GLOBAL_V6_TEREDO_BLOCK.1,
    ) && !GLOBAL_V6_EXCEPTIONS
        .iter()
        .any(|(net, bits)| v6_in(ip, v6(net), *bits))
    {
        return Some(format!(
            "non-public IPv6 address in {}/{}",
            NON_GLOBAL_V6_TEREDO_BLOCK.0, NON_GLOBAL_V6_TEREDO_BLOCK.1
        ));
    }
    None
}

fn is_multicast(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => v.is_multicast(),
        // Python 3.13+: an IPv4-mapped multicast address is multicast.
        IpAddr::V6(v) => v.is_multicast() || mapped_v4(v).is_some_and(|m| m.is_multicast()),
    }
}

fn is_unspecified(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => v.is_unspecified(),
        // Python 3.13+: ::ffff:0.0.0.0 is unspecified.
        IpAddr::V6(v) => v.is_unspecified() || mapped_v4(v).is_some_and(|m| m.is_unspecified()),
    }
}

/// Block reason if `ip_str` is disallowed, or `None` if allowed (explicit Python 3.12+ CIDR tables).
pub fn validate_ip(ip_str: &str, allow_private: bool) -> Option<String> {
    let bare = ip_str.split('%').next().unwrap_or(ip_str);
    let Some(ip) = parse_ip_strict(bare) else {
        return Some(format!("invalid IP address '{}'", chars_prefix(ip_str, 60)));
    };
    if allow_private {
        if is_multicast(ip) || is_unspecified(ip) {
            return Some("multicast or unspecified IP address".to_string());
        }
        return None;
    }
    match ip {
        IpAddr::V4(v) => v4_block_reason(v),
        IpAddr::V6(v) => v6_block_reason(v),
    }
}

/// Parsed upstream target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedUpstream {
    /// http or https.
    pub scheme: String,
    /// Lowercase host.
    pub host: String,
    /// Port (default 80/443 filled in).
    pub port: u32,
    /// Path plus query.
    pub path_query: String,
}

/// Validate an upstream URL (scheme, credentials, metadata hosts, IP literals).
pub fn validate_upstream_url(
    url: &str,
    allow_private: bool,
) -> (Option<ParsedUpstream>, Option<String>) {
    let err = |m: String| (None, Some(m));
    if py_strip(url).is_empty() {
        return err("upstream URL is empty".to_string());
    }
    if url.chars().any(|c| (c as u32) < 0x20 || c as u32 == 0x7f) {
        return err("upstream URL contains control characters".to_string());
    }
    let p = urlsplit(py_strip(url));
    let scheme = p.scheme.to_lowercase();
    if scheme != "http" && scheme != "https" {
        let shown = if scheme.is_empty() {
            "<empty>".to_string()
        } else {
            scheme.clone()
        };
        return err(format!(
            "disallowed upstream scheme '{shown}' (only http/https)"
        ));
    }
    if p.has_userinfo() {
        return err("upstream URL must not contain userinfo credentials".to_string());
    }
    let host_res = p.hostname();
    if matches!(host_res, Some(Err(()))) {
        return err("malformed upstream URL: Invalid IPv6 URL".to_string());
    }
    let Some(Ok(hostname)) = host_res else {
        return err("upstream URL has no hostname".to_string());
    };
    let port = match p.port() {
        Ok(Some(pt)) => pt,
        Ok(None) => {
            if scheme == "https" {
                443
            } else {
                80
            }
        }
        Err(InvalidPort) => return err("upstream URL has an invalid port".to_string()),
    };
    if !(1..=65535).contains(&port) {
        return err(format!("upstream port out of range: {port}"));
    }
    let host = hostname.trim_end_matches('.').to_string();
    if host.is_empty() {
        return err("upstream URL has empty hostname".to_string());
    }
    if !allow_private {
        if METADATA_HOSTS.contains(&host.as_str())
            || (host.ends_with(".internal") && host.contains("metadata"))
        {
            return err(format!(
                "upstream host '{host}' is a blocked metadata hostname"
            ));
        }
        if host == "localhost" || host.ends_with(".localhost") {
            return err(format!(
                "upstream host '{host}' is loopback (pass --allow-private-upstream)"
            ));
        }
        // urlsplit keeps an IPv6 zone id in the hostname; validate_ip strips it.
        let literal = host.split('%').next().unwrap_or(&host);
        if parse_ip_strict(literal).is_some() {
            if let Some(reason) = validate_ip(&host, false) {
                return err(format!("upstream IP '{host}' blocked: {reason}"));
            }
        }
    }
    let path = if p.path.is_empty() {
        "/".to_string()
    } else {
        p.path.clone()
    };
    let path_query = if p.query.is_empty() {
        path
    } else {
        format!("{path}?{}", p.query)
    };
    (
        Some(ParsedUpstream {
            scheme,
            host,
            port,
            path_query,
        }),
        None,
    )
}

/// True if the upstream URL is blocked.
pub fn upstream_url_blocked(url: &str, allow_private: bool) -> bool {
    validate_upstream_url(url, allow_private).1.is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duplicate_headers_cover_all_singletons_case_insensitively() {
        assert!(validate_duplicate_headers(&[
            ("Host", "localhost"),
            ("Origin", "http://localhost")
        ])
        .is_empty());

        let host_dup =
            validate_duplicate_headers(&[("Host", "localhost"), ("host", "evil.example")]);
        assert_eq!(host_dup.len(), 1);
        assert_eq!(host_dup[0].rule, "http.duplicate_host");

        let origin_dup = validate_duplicate_headers(&[
            ("Origin", "http://localhost"),
            ("ORIGIN", "http://evil.example"),
        ]);
        assert_eq!(origin_dup.len(), 1);
        assert_eq!(origin_dup[0].rule, "http.duplicate_origin");

        for hdr in [
            "Content-Length",
            "Transfer-Encoding",
            "MCP-Protocol-Version",
            "Mcp-Session-Id",
            "Last-Event-Id",
            "Authorization",
        ] {
            let f = validate_duplicate_headers(&[(hdr, "a"), (&hdr.to_lowercase(), "b")]);
            assert_eq!(f.len(), 1, "expected finding for duplicate {hdr}");
            assert_eq!(f[0].rule, "http.duplicate_header");
        }
    }

    #[test]
    fn explicit_v6_cidr_tables_match_python_v050() {
        assert!(validate_ip("2002:0808:0808::1", false)
            .unwrap()
            .contains("2002::/16"));
        assert!(validate_ip("3fff::1", false).unwrap().contains("3fff::/20"));
        assert!(validate_ip("64:ff9b:1::1", false)
            .unwrap()
            .contains("64:ff9b:1::/48"));
        assert!(validate_ip("2001:10::1", false)
            .unwrap()
            .contains("2001::/23"));
        assert!(validate_ip("2001:20::1", false).is_none());
        assert!(validate_ip("2001:30::1", false).is_none());
        // Well-known NAT64 with a public embedded IPv4 stays allowed (issue #38
        // judges the embedded IPv4 rather than blocking the whole prefix).
        assert!(validate_ip("64:ff9b::808:808", false).is_none());
    }

    #[test]
    fn embedded_ipv4_in_nat64_well_known_siit_and_ipv4_compatible() {
        for ip in [
            // NAT64 well-known 64:ff9b::/96
            "64:ff9b::169.254.169.254",
            "64:ff9b::a9fe:a9fe",
            "64:ff9b::127.0.0.1",
            "64:ff9b::10.0.0.1",
            "64:ff9b::192.168.1.1",
            "64:ff9b::100.64.0.1",
            // SIIT / IPv4-translated ::ffff:0:0:0/96
            "::ffff:0:169.254.169.254",
            "::ffff:0:a9fe:a9fe",
            "::ffff:0:127.0.0.1",
            "::ffff:0:10.0.0.1",
            "::ffff:0:192.168.0.1",
            // Deprecated IPv4-compatible ::/96
            "::127.0.0.1",
            "::169.254.169.254",
            "::10.0.0.1",
            "::192.168.1.1",
            "::172.16.0.1",
            // :: and ::1 are inside ::/96 and stay blocked.
            "::",
            "::1",
            // Existing embeddings.
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "2002:a9fe:a9fe::1",
            "2002:0808:0808::1",
            "2001:0000:4136:e378:8000:63bf:f5ff:fffe",
            "64:ff9b:1::a9fe:a9fe",
            "64:ff9b:1::808:808",
        ] {
            assert!(validate_ip(ip, false).is_some(), "{ip} should be blocked");
        }
        for ip in [
            "64:ff9b::8.8.8.8",
            "64:ff9b::808:808",
            "::ffff:0:8.8.8.8",
            "::ffff:0:808:808",
            "::8.8.8.8",
            "::808:808",
            "::ffff:8.8.8.8",
        ] {
            assert!(validate_ip(ip, false).is_none(), "{ip} should be allowed");
        }
        assert!(validate_ip("64:ff9b::169.254.169.254", false)
            .unwrap()
            .contains("NAT64 well-known"));
        assert!(validate_ip("::ffff:0:127.0.0.1", false)
            .unwrap()
            .contains("IPv4-translated"));
        assert!(validate_ip("::10.0.0.1", false)
            .unwrap()
            .contains("IPv4-compatible"));
        assert!(validate_ip("64:ff9b::169.254.169.254%eth0", false).is_some());
        assert!(validate_ip("64:ff9b::127.0.0.1", true).is_none());
    }
}
