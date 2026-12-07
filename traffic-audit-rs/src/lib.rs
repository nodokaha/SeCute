//! SeCute traffic audit — Rust port of harness/traffic_audit.py.
//!
//! An original, dependency-light egress proxy that checks what a
//! target application actually sends over the network. Synthetic
//! canary values are planted in the target through the environment;
//! a deterministic detector flags canary egress, sensitive fields
//! or credential headers to non-allowlisted destinations, unknown
//! destinations and plaintext transport. Reports and captures carry
//! ids, names and SHA256 hashes only — never canary values, header
//! secrets or bodies.
//!
//! HTTPS inspection uses a throwaway local CA minted with the
//! openssl CLI. CONNECT tunnels that cannot be inspected are
//! relayed blind and recorded as uninspected, never as clean.
//!
//! Port notes: Rust's std has no TLS, so MITM termination bridges
//! the client connection to an `openssl s_server` subprocess (the
//! plaintext side is its stdio), and upstream HTTPS uses
//! `openssl s_client` streams. The proxy binds to 127.0.0.1 only.

use regex::Regex;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const TOOL_NAME: &str = "egress-proxy";
pub const TRAFFIC_VERSION: &str = "0.1.0";
pub const REPORT_SCHEMA_VERSION: u64 = 2;

pub const HOP_BY_HOP: &[&str] = &[
    "connection", "keep-alive", "proxy-connection", "proxy-authorization",
    "proxy-authenticate", "te", "trailer", "trailers", "transfer-encoding",
    "upgrade",
];

pub const TEXT_FILE_EXTS: &[&str] = &[
    ".py", ".js", ".ts", ".tsx", ".jsx", ".cs", ".go", ".rb", ".java",
    ".kt", ".rs", ".php", ".json", ".yml", ".yaml", ".toml", ".ini",
    ".cfg", ".env", ".txt", ".md", ".html", ".xml", ".sh",
];
pub const SKIP_DIRS: &[&str] = &[".git", "node_modules", "__pycache__", ".venv", "venv"];

pub fn sha256_hex(data: &[u8]) -> String {
    Sha256::digest(data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

pub fn sha256_hex_str(text: &str) -> String {
    sha256_hex(text.as_bytes())
}

// ---------------------------------------------------------------- time

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y_adj = if m <= 2 { y - 1 } else { y };
    let era = y_adj.div_euclid(400);
    let yoe = y_adj - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 } as i64;
    let doy = (153 * mp + 2) / 5 + (d as i64 - 1);
    era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719_468
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn local_offset_seconds() -> i64 {
    static OFFSET: OnceLock<i64> = OnceLock::new();
    *OFFSET.get_or_init(|| {
        if let Ok(out) = Command::new("date").arg("+%z").output() {
            let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if s.len() == 5 {
                let sign = if s.starts_with('-') { -1 } else { 1 };
                let h: i64 = s[1..3].parse().unwrap_or(0);
                let m: i64 = s[3..5].parse().unwrap_or(0);
                return sign * (h * 3600 + m * 60);
            }
        }
        0
    })
}

/// Python: datetime.now().isoformat(timespec="seconds") — naive local.
pub fn now_iso_seconds() -> String {
    let epoch = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
        + local_offset_seconds();
    let days = epoch.div_euclid(86_400);
    let rem = epoch.rem_euclid(86_400);
    let (y, mo, d) = civil_from_days(days);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
        y, mo, d, rem / 3600, (rem % 3600) / 60, rem % 60
    )
}

pub fn now_stamp() -> String {
    let s = now_iso_seconds();
    format!(
        "{}{}{}-{}{}{}",
        &s[0..4], &s[5..7], &s[8..10], &s[11..13], &s[14..16], &s[17..19]
    )
}

fn random_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        let _ = f.read_exact(&mut buf);
    }
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

/// urllib.parse.quote(text, safe=""): percent-encode every byte
/// except the unreserved set (letters, digits, _ . - ~).
pub fn quote(text: &str) -> String {
    let mut out = String::new();
    for &b in text.as_bytes() {
        let c = b as char;
        if c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-' | '~') {
            out.push(c);
        } else {
            out += &format!("%{b:02X}");
        }
    }
    out
}

// ---------------------------------------------------------------- canaries

pub fn canary_env(id: &str) -> &'static str {
    match id {
        "email" => "SECUTE_CANARY_EMAIL",
        "phone" => "SECUTE_CANARY_PHONE",
        "device_id" => "SECUTE_CANARY_DEVICE_ID",
        "display_name" => "SECUTE_CANARY_DISPLAY_NAME",
        "chat_message" => "SECUTE_CANARY_CHAT_MESSAGE",
        "access_token" => "SECUTE_CANARY_ACCESS_TOKEN",
        _ => "",
    }
}

pub fn generate_canaries() -> Vec<Value> {
    let token = random_hex(4);
    let phone_suffix = u64::from_str_radix(&token[..4], 16).unwrap_or(0) % 10_000;
    let values: [(&str, String); 6] = [
        ("email", format!("canary-{token}@example.invalid")),
        ("phone", format!("+81-90-0000-{phone_suffix:04}")),
        ("device_id", format!("canary-device-{token}")),
        ("display_name", format!("Canary User {token}")),
        ("chat_message", format!("CANARY-CHAT-{}", token.to_uppercase())),
        (
            "access_token",
            format!("canary-access-{token}-{}", random_hex(4)),
        ),
    ];
    values
        .iter()
        .map(|(id, value)| {
            let mut m = Map::new();
            m.insert("id".into(), Value::String(id.to_string()));
            m.insert("value".into(), Value::String(value.clone()));
            m.insert("sha256".into(), Value::String(sha256_hex_str(value)));
            m.insert("env".into(), Value::String(canary_env(id).into()));
            Value::Object(m)
        })
        .collect()
}

pub fn redact_text(text: &str, canaries: &[Value]) -> String {
    let mut out = text.to_string();
    for c in canaries {
        let value = c["value"].as_str().unwrap_or("");
        let id = c["id"].as_str().unwrap_or("");
        if value.is_empty() {
            continue;
        }
        out = out.replace(value, &format!("<canary:{id}>"));
        out = out.replace(&quote(value), &format!("<canary:{id}>"));
    }
    out
}

/// Redact canaries and common credential patterns before persisting target logs.
/// Arbitrary application secrets cannot be reliably identified; logs remain sensitive.
pub fn redact_target_log(text: &str, canaries: &[Value]) -> String {
    let mut out = redact_text(text, canaries);
    static AUTH: OnceLock<Regex> = OnceLock::new();
    static KEY_VALUE: OnceLock<Regex> = OnceLock::new();
    let auth = AUTH.get_or_init(|| {
        Regex::new(r"(?i)(authorization\s*[:=]\s*(?:bearer|basic)\s+)[^\s,;]+").unwrap()
    });
    let key_value = KEY_VALUE.get_or_init(|| {
        Regex::new(
            r"(?i)((?:api[_-]?key|access[_-]?token|password|secret)\s*[:=]\s*)[^\s,;]+",
        )
        .unwrap()
    });
    out = auth.replace_all(&out, "$1<redacted>").into_owned();
    key_value.replace_all(&out, "$1<redacted>").into_owned()
}

/// Build a minimal environment; never inherit CI, cloud or user secrets.
pub fn build_target_env(
    proxy_url: &str,
    ca_cert: Option<&Path>,
    canaries: &[Value],
    home: &Path,
) -> HashMap<String, String> {
    let mut env = HashMap::from([
        (
            "PATH".into(),
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".into(),
        ),
        ("HOME".into(), home.to_string_lossy().into_owned()),
        ("TMPDIR".into(), home.to_string_lossy().into_owned()),
        ("LANG".into(), "C.UTF-8".into()),
        ("http_proxy".into(), proxy_url.into()),
        ("https_proxy".into(), proxy_url.into()),
        ("HTTP_PROXY".into(), proxy_url.into()),
        ("HTTPS_PROXY".into(), proxy_url.into()),
        ("no_proxy".into(), String::new()),
        ("NO_PROXY".into(), String::new()),
        ("SECUTE_AUDIT".into(), "traffic".into()),
    ]);
    if let Some(path) = ca_cert {
        let value = path.to_string_lossy().into_owned();
        for key in [
            "SSL_CERT_FILE",
            "REQUESTS_CA_BUNDLE",
            "NODE_EXTRA_CA_CERTS",
            "CURL_CA_BUNDLE",
        ] {
            env.insert(key.into(), value.clone());
        }
    }
    for canary in canaries {
        if let (Some(key), Some(value)) =
            (canary["env"].as_str(), canary["value"].as_str())
        {
            env.insert(key.into(), value.into());
        }
    }
    env
}

// ---------------------------------------------------------------- records

#[derive(Clone, Default)]
pub struct Record {
    pub time: String,
    pub method: String,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub path: String,
    pub query: String,
    pub headers: Vec<(String, String)>, // lowercased keys, insertion order
    pub field_names: Vec<String>,
    pub body: Vec<u8>,
    pub status: Option<u32>,
    pub response_size: usize,
    pub tunnel: bool,
    pub uninspected: bool,
    pub error: Option<String>,
    pub bytes_in: usize,
    pub bytes_out: usize,
}

pub fn header_get<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.as_str())
}

pub fn make_record(
    method: &str,
    scheme: &str,
    host: &str,
    port: u16,
    path: &str,
    query: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> Record {
    // Python dict semantics: lowercased keys, later duplicates
    // overwrite the value but keep the first position.
    let mut hdrs: Vec<(String, String)> = Vec::new();
    for (k, v) in headers {
        let low = k.to_lowercase();
        if let Some(slot) = hdrs.iter_mut().find(|(ek, _)| *ek == low) {
            slot.1 = v.clone();
        } else {
            hdrs.push((low, v.clone()));
        }
    }
    let ctype = header_get(&hdrs, "content-type")
        .unwrap_or("")
        .to_string();
    Record {
        time: now_iso_seconds(),
        method: method.to_string(),
        scheme: scheme.to_string(),
        host: host.to_string(),
        port,
        path: if path.is_empty() { "/".into() } else { path.to_string() },
        query: query.to_string(),
        field_names: extract_field_names(body, &ctype),
        headers: hdrs,
        body: body.to_vec(),
        status: None,
        response_size: 0,
        tunnel: false,
        uninspected: false,
        error: None,
        bytes_in: 0,
        bytes_out: 0,
    }
}

/// Field *names* only, from a JSON or form-encoded body.
pub fn extract_field_names(body: &[u8], content_type: &str) -> Vec<String> {
    let mut names = Vec::new();
    if body.is_empty() {
        return names;
    }
    let ctype = content_type.to_lowercase();
    let text = String::from_utf8_lossy(body).into_owned();
    let trimmed = text.trim_start();
    if ctype.contains("json") || trimmed.starts_with('{') || trimmed.starts_with('[') {
        if let Ok(parsed) = serde_json::from_str::<Value>(&text) {
            fn walk(node: &Value, names: &mut Vec<String>) {
                match node {
                    Value::Object(m) => {
                        for (k, v) in m {
                            names.push(k.clone());
                            walk(v, names);
                        }
                    }
                    Value::Array(items) => {
                        for item in items {
                            walk(item, names);
                        }
                    }
                    _ => {}
                }
            }
            walk(&parsed, &mut names);
            return names;
        }
    }
    if ctype.contains("form") || text.contains('=') {
        for key in parse_qsl_keys(&text) {
            names.push(key);
        }
    }
    names
}

fn url_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len()
                && (bytes[i + 1] as char).is_ascii_hexdigit()
                && (bytes[i + 2] as char).is_ascii_hexdigit() =>
            {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
                out.push(u8::from_str_radix(hex, 16).unwrap_or(0));
                i += 3;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// parse_qsl(text, keep_blank_values=True), keys only.
fn parse_qsl_keys(text: &str) -> Vec<String> {
    let mut keys = Vec::new();
    for pair in text.split('&') {
        if pair.is_empty() {
            continue;
        }
        let key = pair.split('=').next().unwrap_or("");
        keys.push(url_decode(key));
    }
    keys
}

fn sensitive_patterns() -> &'static Vec<Regex> {
    static PATTERNS: OnceLock<Vec<Regex>> = OnceLock::new();
    PATTERNS.get_or_init(|| {
        [
            r"pass(word|wd)?", r"secret", r"token", r"api[_-]?key",
            r"authorization", r"cookie", r"e[_-]?mail", r"phone",
            r"address", r"contact", r"location", r"latitude|longitude",
            r"device[_-]?id", r"imei|idfa|advertising[_-]?id",
            r"credit[_-]?card|card[_-]?number", r"ssn|social[_-]?security",
            r"chat|message[_-]?body|full[_-]?name|birth",
        ]
        .iter()
        .map(|p| Regex::new(p).unwrap())
        .collect()
    })
}

pub fn is_sensitive_field(name: &str) -> bool {
    let low = name.to_lowercase();
    sensitive_patterns().iter().any(|p| p.is_match(&low))
}

/// True/False when an allowlist is given, None when there is none.
pub fn host_allowed(host: &str, allowlist: Option<&[String]>) -> Option<bool> {
    let allowlist = allowlist?;
    let host = host.to_lowercase();
    for entry in allowlist {
        let entry = entry.to_lowercase();
        if let Some(stripped) = entry.strip_prefix("*.") {
            if host == stripped || host.ends_with(&entry[1..]) {
                return Some(true);
            }
        } else if host == entry {
            return Some(true);
        }
    }
    Some(false)
}

// ---------------------------------------------------------------- detection

fn base_map(record: &Record) -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("host".into(), Value::String(record.host.clone()));
    m.insert("port".into(), Value::from(record.port));
    m.insert("method".into(), Value::String(record.method.clone()));
    m.insert("path".into(), Value::String(record.path.clone()));
    m.insert("scheme".into(), Value::String(record.scheme.clone()));
    m
}

/// Deterministic detection. Returns (findings, observations).
/// Findings never contain canary values or field values: ids,
/// names, hashes and destinations only.
pub fn inspect_record(
    record: &Record,
    canaries: &[Value],
    allowlist: Option<&[String]>,
) -> (Vec<Value>, Vec<Value>) {
    let mut findings: Vec<Value> = Vec::new();
    let mut observations: Vec<Value> = Vec::new();
    if record.tunnel {
        return (findings, observations);
    }
    let allowed = host_allowed(&record.host, allowlist);
    let base = base_map(record);
    let headers_text = record
        .headers
        .iter()
        .map(|(k, v)| format!("{k}: {v}"))
        .collect::<Vec<_>>()
        .join("\n");
    let haystacks: [(&str, String); 3] = [
        ("url", format!("{}?{}", record.path, record.query)),
        ("headers", headers_text),
        ("body", String::from_utf8_lossy(&record.body).into_owned()),
    ];
    // Canary egress.
    for c in canaries {
        let value = c["value"].as_str().unwrap_or("");
        let encoded = quote(value);
        let mut where_list = Vec::new();
        for (name, text) in &haystacks {
            if text.contains(value) || text.contains(&encoded) {
                where_list.push(Value::String(name.to_string()));
            }
        }
        if where_list.is_empty() {
            continue;
        }
        let mut entry = base.clone();
        entry.insert(
            "canary_id".into(),
            Value::String(c["id"].as_str().unwrap_or("").into()),
        );
        let sha = c["sha256"].as_str().unwrap_or("");
        entry.insert(
            "canary_sha256".into(),
            Value::String(sha.chars().take(16).collect()),
        );
        entry.insert("where".into(), Value::Array(where_list));
        if allowed == Some(true) {
            entry.insert("type".into(), Value::String("canary_to_allowed".into()));
            observations.push(Value::Object(entry));
        } else {
            entry.insert("type".into(), Value::String("canary_egress".into()));
            entry.insert(
                "severity".into(),
                Value::String(if allowed == Some(false) { "high" } else { "medium" }.into()),
            );
            entry.insert(
                "destination_allowed".into(),
                allowed.map(Value::Bool).unwrap_or(Value::Null),
            );
            findings.push(Value::Object(entry));
        }
    }
    // Sensitive fields / credential headers to third parties.
    let mut sensitive: Vec<String> = record
        .field_names
        .iter()
        .filter(|n| is_sensitive_field(n))
        .cloned()
        .collect();
    sensitive.sort();
    sensitive.dedup();
    let cred_headers: Vec<String> = ["authorization", "cookie"]
        .iter()
        .filter(|h| record.headers.iter().any(|(k, _)| k == *h))
        .map(|h| h.to_string())
        .collect();
    if allowed == Some(false) {
        if !sensitive.is_empty() {
            let mut f = base.clone();
            f.insert("type".into(), Value::String("sensitive_field_egress".into()));
            f.insert("severity".into(), Value::String("medium".into()));
            f.insert(
                "fields".into(),
                Value::Array(sensitive.iter().map(|s| Value::String(s.clone())).collect()),
            );
            f.insert("destination_allowed".into(), Value::Bool(false));
            findings.push(Value::Object(f));
        }
        if !cred_headers.is_empty() {
            let mut f = base.clone();
            f.insert("type".into(), Value::String("credential_header_egress".into()));
            f.insert("severity".into(), Value::String("high".into()));
            f.insert(
                "headers".into(),
                Value::Array(cred_headers.iter().map(|s| Value::String(s.clone())).collect()),
            );
            f.insert("destination_allowed".into(), Value::Bool(false));
            findings.push(Value::Object(f));
        }
        let mut f = base.clone();
        f.insert("type".into(), Value::String("unknown_destination".into()));
        f.insert("severity".into(), Value::String("low".into()));
        f.insert("destination_allowed".into(), Value::Bool(false));
        findings.push(Value::Object(f));
    } else if allowed == Some(true) && (!sensitive.is_empty() || !cred_headers.is_empty()) {
        let mut o = base.clone();
        o.insert("type".into(), Value::String("sensitive_to_allowed".into()));
        o.insert(
            "fields".into(),
            Value::Array(sensitive.iter().map(|s| Value::String(s.clone())).collect()),
        );
        o.insert(
            "headers".into(),
            Value::Array(cred_headers.iter().map(|s| Value::String(s.clone())).collect()),
        );
        observations.push(Value::Object(o));
    }
    // Plaintext transport of anything sensitive.
    let has_canary_finding = findings.iter().any(|f| {
        f.get("type").and_then(Value::as_str) == Some("canary_egress")
    });
    if record.scheme == "http"
        && (!sensitive.is_empty() || !cred_headers.is_empty() || has_canary_finding)
    {
        let mut f = base.clone();
        f.insert("type".into(), Value::String("plaintext_egress".into()));
        f.insert("severity".into(), Value::String("medium".into()));
        findings.push(Value::Object(f));
    }
    (findings, observations)
}

/// json.dumps(item, sort_keys=True) equivalent for dedupe keys.
fn canonical_json(v: &Value) -> String {
    match v {
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort();
            let parts: Vec<String> = keys
                .iter()
                .map(|k| {
                    format!(
                        "{}:{}",
                        serde_json::to_string(k).unwrap(),
                        canonical_json(&m[*k])
                    )
                })
                .collect();
            format!("{{{}}}", parts.join(","))
        }
        Value::Array(items) => {
            let parts: Vec<String> = items.iter().map(canonical_json).collect();
            format!("[{}]", parts.join(","))
        }
        other => serde_json::to_string(other).unwrap(),
    }
}

pub fn analyze_records(
    records: &[Record],
    canaries: &[Value],
    allowlist: Option<&[String]>,
    source_dir: Option<&Path>,
) -> (Vec<Value>, Vec<Value>) {
    let mut findings: Vec<Value> = Vec::new();
    let mut observations: Vec<Value> = Vec::new();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    for record in records {
        let (f, o) = inspect_record(record, canaries, allowlist);
        for item in f {
            let key = canonical_json(&item);
            if seen.insert(key) {
                findings.push(item);
            }
        }
        observations.extend(o);
    }
    if let Some(dir) = source_dir {
        for item in findings.iter_mut() {
            let mut terms: Vec<String> = vec![
                item["host"].as_str().unwrap_or("").to_string(),
                item["path"].as_str().unwrap_or("").to_string(),
            ];
            if let Some(fields) = item.get("fields").and_then(Value::as_array) {
                for f in fields {
                    terms.push(f.as_str().unwrap_or("").to_string());
                }
            }
            if let Some(cid) = item.get("canary_id").and_then(Value::as_str) {
                terms.push(cid.split('_').next().unwrap_or("").to_string());
            }
            let locations = map_to_source(dir, &terms, 5);
            if let Some(obj) = item.as_object_mut() {
                obj.insert("source_locations".into(), Value::Array(locations));
            }
        }
    }
    (findings, observations)
}

// ---------------------------------------------------------------- source map

/// Find host / path / field-name mentions in a source tree.
pub fn map_to_source(source_dir: &Path, terms: &[String], limit: usize) -> Vec<Value> {
    let mut matches = Vec::new();
    // dict.fromkeys dedupe, then keep terms of length >= 3.
    let mut uniq: Vec<String> = Vec::new();
    for t in terms {
        if !uniq.contains(t) {
            uniq.push(t.clone());
        }
    }
    let lowered: Vec<(String, String)> = uniq
        .into_iter()
        .filter(|t| t.chars().count() >= 3)
        .map(|t| {
            let low = t.to_lowercase();
            (t, low)
        })
        .collect();
    if lowered.is_empty() || !source_dir.is_dir() {
        return matches;
    }
    fn walk(
        dir: &Path,
        base: &Path,
        lowered: &[(String, String)],
        limit: usize,
        matches: &mut Vec<Value>,
    ) -> bool {
        let entries = match std::fs::read_dir(dir) {
            Ok(e) => e,
            Err(_) => return false,
        };
        let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
        // os.walk yields dirs and files separately; process files
        // of this level first, then descend (order within a level
        // is filesystem order in both implementations).
        paths.sort_by_key(|p| !p.is_file());
        for path in paths {
            if path.is_dir() {
                let name = path.file_name().unwrap_or_default().to_string_lossy();
                if SKIP_DIRS.contains(&name.as_ref()) {
                    continue;
                }
                if walk(&path, base, lowered, limit, matches) {
                    return true;
                }
                continue;
            }
            let name = path.file_name().unwrap_or_default().to_string_lossy();
            let ext = match name.rfind('.') {
                Some(i) => name[i..].to_lowercase(),
                None => continue,
            };
            if !TEXT_FILE_EXTS.contains(&ext.as_str()) {
                continue;
            }
            let meta = match std::fs::metadata(&path) {
                Ok(m) => m,
                Err(_) => continue,
            };
            if meta.len() > 512 * 1024 {
                continue;
            }
            let text = match std::fs::read(&path) {
                Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
                Err(_) => continue,
            };
            for (lineno, line) in text.lines().enumerate() {
                let low = line.to_lowercase();
                for (term, term_low) in lowered {
                    if low.contains(term_low.as_str()) {
                        let rel = path
                            .strip_prefix(base)
                            .unwrap_or(&path)
                            .to_string_lossy()
                            .into_owned();
                        let mut m = Map::new();
                        m.insert("file".into(), Value::String(rel));
                        m.insert("line".into(), Value::from(lineno + 1));
                        m.insert("matched".into(), Value::String(term.clone()));
                        matches.push(Value::Object(m));
                        break;
                    }
                }
                if matches.len() >= limit {
                    return true;
                }
            }
        }
        false
    }
    walk(source_dir, source_dir, &lowered, limit, &mut matches);
    matches
}

// ---------------------------------------------------------------- CA

pub fn run_openssl(args: &[&str]) -> Result<(), String> {
    let out = Command::new("openssl")
        .args(args)
        .output()
        .map_err(|e| format!("openssl failed: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        let tail: String = stderr.trim().chars().take(200).collect();
        Err(format!("openssl failed: {tail}"))
    }
}

pub fn openssl_version() -> Option<String> {
    let out = Command::new("openssl")
        .arg("version")
        .output()
        .ok()?;
    Some(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

pub struct CaManager {
    pub dir: PathBuf,
    pub ca_crt: PathBuf,
    pub ca_key: PathBuf,
    leaf_cache: Mutex<HashMap<String, (PathBuf, PathBuf)>>,
}

impl CaManager {
    pub fn new(directory: &Path) -> CaManager {
        let _ = std::fs::create_dir_all(directory);
        CaManager {
            dir: directory.to_path_buf(),
            ca_crt: directory.join("ca.crt"),
            ca_key: directory.join("ca.key"),
            leaf_cache: Mutex::new(HashMap::new()),
        }
    }

    pub fn ensure(&self) -> Result<(), String> {
        if self.ca_crt.exists() && self.ca_key.exists() {
            return Ok(());
        }
        run_openssl(&[
            "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", self.ca_key.to_str().unwrap(),
            "-out", self.ca_crt.to_str().unwrap(),
            "-days", "2",
            "-subj", "/CN=SeCute Traffic Audit CA",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        ])?;
        set_mode_600(&self.ca_key);
        Ok(())
    }

    /// Per-host (crt, key) signed by the audit CA, cached.
    pub fn leaf_for(&self, host: &str) -> Result<(PathBuf, PathBuf), String> {
        {
            let cache = self.leaf_cache.lock().unwrap();
            if let Some(pair) = cache.get(host) {
                return Ok(pair.clone());
            }
        }
        self.ensure()?;
        let safe: String = host
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-') {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let crt = self.dir.join(format!("leaf-{safe}.crt"));
        let key = self.dir.join(format!("leaf-{safe}.key"));
        let csr = self.dir.join(format!("leaf-{safe}.csr"));
        let ext = self.dir.join(format!("leaf-{safe}.ext"));
        let san = if host.parse::<IpAddr>().is_ok() {
            format!("IP:{host}")
        } else {
            format!("DNS:{host}")
        };
        std::fs::write(&ext, format!("subjectAltName={san}\n"))
            .map_err(|e| e.to_string())?;
        run_openssl(&[
            "req", "-newkey", "rsa:2048", "-nodes",
            "-keyout", key.to_str().unwrap(),
            "-out", csr.to_str().unwrap(),
            "-subj", &format!("/CN={host}"),
        ])?;
        run_openssl(&[
            "x509", "-req",
            "-in", csr.to_str().unwrap(),
            "-CA", self.ca_crt.to_str().unwrap(),
            "-CAkey", self.ca_key.to_str().unwrap(),
            "-CAcreateserial",
            "-out", crt.to_str().unwrap(),
            "-days", "2",
            "-extfile", ext.to_str().unwrap(),
        ])?;
        set_mode_600(&key);
        let pair = (crt, key);
        self.leaf_cache
            .lock()
            .unwrap()
            .insert(host.to_string(), pair.clone());
        Ok(pair)
    }
}

pub fn set_mode_600(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
}

// ---------------------------------------------------------------- proxy

pub struct Recorder {
    pub records: Mutex<Vec<Arc<Mutex<Record>>>>,
}

impl Recorder {
    pub fn new() -> Arc<Recorder> {
        Arc::new(Recorder {
            records: Mutex::new(Vec::new()),
        })
    }

    pub fn add(&self, record: Record) -> Arc<Mutex<Record>> {
        let arc = Arc::new(Mutex::new(record));
        self.records.lock().unwrap().push(arc.clone());
        arc
    }

    pub fn snapshot(&self) -> Vec<Record> {
        self.records
            .lock()
            .unwrap()
            .iter()
            .map(|r| r.lock().unwrap().clone())
            .collect()
    }
}

/// A chunk-fed buffered reader: turns any Read into a channel of
/// chunks so every read carries a deadline (pipes have no timeouts).
pub struct Source {
    rx: std::sync::mpsc::Receiver<std::io::Result<Vec<u8>>>,
    buf: Vec<u8>,
    pos: usize,
    eof: bool,
}

impl Source {
    pub fn from_reader<R: Read + Send + 'static>(mut reader: R) -> Source {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut chunk = vec![0u8; 16_384];
            loop {
                match reader.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => {
                        if tx.send(Ok(chunk[..n].to_vec())).is_err() {
                            break;
                        }
                    }
                    Err(e) => {
                        let _ = tx.send(Err(e));
                        break;
                    }
                }
            }
        });
        Source {
            rx,
            buf: Vec::new(),
            pos: 0,
            eof: false,
        }
    }

    fn fill(&mut self, timeout: Duration) -> Result<bool, String> {
        if self.pos < self.buf.len() {
            return Ok(true);
        }
        if self.eof {
            return Ok(false);
        }
        match self.rx.recv_timeout(timeout) {
            Ok(Ok(data)) => {
                self.buf = data;
                self.pos = 0;
                Ok(true)
            }
            Ok(Err(e)) => Err(format!("{e}")),
            Err(_) => {
                self.eof = true;
                Ok(false)
            }
        }
    }

    /// Read until the header terminator; returns the head without
    /// the trailing blank line. None on EOF before any byte.
    pub fn read_head(&mut self, timeout: Duration) -> Result<Option<Vec<u8>>, String> {
        let mut acc: Vec<u8> = Vec::new();
        loop {
            if self.pos < self.buf.len() {
                let avail = &self.buf[self.pos..];
                acc.extend_from_slice(avail);
                self.pos = self.buf.len();
                if let Some(idx) = find_bytes(&acc, b"\r\n\r\n") {
                    let head = acc[..idx].to_vec();
                    let extra = acc[idx + 4..].to_vec();
                    self.buf = extra;
                    self.pos = 0;
                    return Ok(Some(head));
                }
                if acc.len() > 1_048_576 {
                    return Err("header block too large".into());
                }
            }
            if !self.fill(timeout)? {
                if acc.is_empty() {
                    return Ok(None);
                }
                return Ok(Some(acc));
            }
        }
    }

    pub fn read_exact(&mut self, n: usize, timeout: Duration) -> Result<Vec<u8>, String> {
        let mut out = Vec::with_capacity(n);
        while out.len() < n {
            if self.pos < self.buf.len() {
                let take = (n - out.len()).min(self.buf.len() - self.pos);
                out.extend_from_slice(&self.buf[self.pos..self.pos + take]);
                self.pos += take;
            } else if !self.fill(timeout)? {
                break;
            }
        }
        Ok(out)
    }

    pub fn read_line(&mut self, timeout: Duration) -> Result<Vec<u8>, String> {
        let mut out = Vec::new();
        loop {
            if self.pos < self.buf.len() {
                let avail = &self.buf[self.pos..];
                if let Some(idx) = find_bytes(avail, b"\r\n") {
                    out.extend_from_slice(&avail[..idx]);
                    self.pos += idx + 2;
                    return Ok(out);
                }
                out.extend_from_slice(avail);
                self.pos = self.buf.len();
            } else if !self.fill(timeout)? {
                return Ok(out);
            }
        }
    }

    pub fn read_to_eof(&mut self, timeout: Duration) -> Result<Vec<u8>, String> {
        let mut out = Vec::new();
        loop {
            if self.pos < self.buf.len() {
                out.extend_from_slice(&self.buf[self.pos..]);
                self.pos = self.buf.len();
            } else if !self.fill(timeout)? {
                return Ok(out);
            }
        }
    }

    pub fn take_leftover(&mut self) -> Vec<u8> {
        let left = self.buf[self.pos..].to_vec();
        self.pos = self.buf.len();
        left
    }

    /// Return the next available chunk (possibly short). An empty
    /// vec means EOF or timeout.
    pub fn read_some(&mut self, timeout: Duration) -> Vec<u8> {
        if self.pos < self.buf.len() {
            let out = self.buf[self.pos..].to_vec();
            self.pos = self.buf.len();
            return out;
        }
        match self.fill(timeout) {
            Ok(true) => {
                let out = self.buf.clone();
                self.pos = self.buf.len();
                out
            }
            _ => Vec::new(),
        }
    }
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn parse_head(head: &[u8]) -> Option<(String, Vec<(String, String)>)> {
    let text = String::from_utf8_lossy(head).into_owned();
    let mut lines = text.split("\r\n");
    let first = lines.next()?.to_string();
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    Some((first, headers))
}

fn header_get_pairs<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

/// _filter_headers: drop hop-by-hop, proxy-*, host, content-length.
/// Dict semantics with original-case keys.
pub fn filter_headers(items: &[(String, String)]) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for (k, v) in items {
        let low = k.to_lowercase();
        if HOP_BY_HOP.contains(&low.as_str())
            || low.starts_with("proxy-")
            || low == "host"
            || low == "content-length"
        {
            continue;
        }
        if let Some(slot) = out.iter_mut().find(|(ek, _)| *ek == *k) {
            slot.1 = v.clone();
        } else {
            out.push((k.clone(), v.clone()));
        }
    }
    out
}

pub struct ProxyConfig {
    pub recorder: Arc<Recorder>,
    pub ca: Option<Arc<CaManager>>,
    pub mitm: bool,
    pub host_map: HashMap<String, (String, u16)>,
}

pub struct ProxyServer {
    pub addr: std::net::SocketAddr,
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl ProxyServer {
    pub fn start(port: u16, cfg: Arc<ProxyConfig>) -> std::io::Result<ProxyServer> {
        let listener = TcpListener::bind(("127.0.0.1", port))?;
        listener.set_nonblocking(true)?;
        let addr = listener.local_addr()?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop2 = stop.clone();
        let handle = std::thread::spawn(move || {
            while !stop2.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let cfg = cfg.clone();
                        std::thread::spawn(move || {
                            let _ = handle_connection(stream, cfg);
                        });
                    }
                    Err(_) => {
                        std::thread::sleep(Duration::from_millis(50));
                    }
                }
            }
        });
        Ok(ProxyServer {
            addr,
            stop,
            handle: Some(handle),
        })
    }

    pub fn shutdown(mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

const IO_TIMEOUT: Duration = Duration::from_secs(30);
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(15);

fn handle_connection(mut stream: TcpStream, cfg: Arc<ProxyConfig>) -> Result<(), String> {
    let _ = stream.set_nodelay(true);
    let read_half = stream.try_clone().map_err(|e| e.to_string())?;
    let mut source = Source::from_reader(read_half);
    let head = match source.read_head(IO_TIMEOUT)? {
        Some(h) => h,
        None => return Ok(()),
    };
    let (request_line, headers) = parse_head(&head).ok_or("malformed request")?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let target = parts.next().unwrap_or("").to_string();
    if method == "CONNECT" {
        return handle_connect(stream, source, &target, cfg);
    }
    let body = read_request_body(&mut source, &headers)?;
    handle_http(
        &mut stream,
        &cfg,
        &method,
        &target,
        &headers,
        &body,
        None,
    );
    Ok(())
}

fn read_request_body(
    source: &mut Source,
    headers: &[(String, String)],
) -> Result<Vec<u8>, String> {
    match header_get_pairs(headers, "content-length") {
        Some(v) => {
            let n: usize = v.trim().parse().unwrap_or(0);
            source.read_exact(n, IO_TIMEOUT)
        }
        None => Ok(Vec::new()),
    }
}

// ---------------------------------------------------------------- http core

pub struct SplitUrl {
    pub scheme: String,
    pub host: String,
    pub port: Option<u16>,
    pub path: String,
    pub query: String,
}

/// urllib.parse.urlsplit for the forms a proxy sees.
pub fn split_url(target: &str) -> SplitUrl {
    let (scheme, rest) = match target.split_once("://") {
        Some((s, r)) if !s.contains('/') => (s.to_lowercase(), r.to_string()),
        _ => (String::new(), target.to_string()),
    };
    if scheme.is_empty() {
        // origin-form: path?query
        let (path, query) = split_path_query(&rest);
        return SplitUrl {
            scheme,
            host: String::new(),
            port: None,
            path,
            query,
        };
    }
    let auth_end = rest
        .find(['/', '?', '#'])
        .unwrap_or(rest.len());
    let authority = &rest[..auth_end];
    let tail = &rest[auth_end..];
    let hostport = authority.rsplit('@').next().unwrap_or(authority);
    let (host, port) = parse_host_port(hostport);
    let (path, query) = split_path_query(tail);
    SplitUrl {
        scheme,
        host: host.to_lowercase(),
        port,
        path,
        query,
    }
}

fn split_path_query(tail: &str) -> (String, String) {
    let nofrag = tail.split('#').next().unwrap_or("");
    match nofrag.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (nofrag.to_string(), String::new()),
    }
}

fn parse_host_port(hostport: &str) -> (String, Option<u16>) {
    if let Some(stripped) = hostport.strip_prefix('[') {
        if let Some(end) = stripped.find(']') {
            let host = stripped[..end].to_string();
            let rest = &stripped[end + 1..];
            if let Some(p) = rest.strip_prefix(':') {
                return (host, p.parse().ok());
            }
            return (host, None);
        }
    }
    match hostport.rfind(':') {
        Some(i) => {
            let tail = &hostport[i + 1..];
            if !tail.is_empty() && tail.chars().all(|c| c.is_ascii_digit()) {
                (hostport[..i].to_string(), tail.parse().ok())
            } else {
                (hostport.to_string(), None)
            }
        }
        None => (hostport.to_string(), None),
    }
}

fn relay_response(
    writer: &mut dyn Write,
    method: &str,
    status: u32,
    reason: &str,
    headers: &[(String, String)],
    body: &[u8],
) {
    let filtered = filter_headers(headers);
    let mut out = Vec::new();
    out.extend_from_slice(format!("HTTP/1.1 {status} {reason}\r\n").as_bytes());
    for (k, v) in &filtered {
        out.extend_from_slice(format!("{k}: {v}\r\n").as_bytes());
    }
    out.extend_from_slice(format!("Content-Length: {}\r\n", body.len()).as_bytes());
    out.extend_from_slice(b"Connection: close\r\n\r\n");
    if method != "HEAD" {
        out.extend_from_slice(body);
    }
    let _ = writer.write_all(&out);
    let _ = writer.flush();
}

fn handle_http(
    writer: &mut dyn Write,
    cfg: &ProxyConfig,
    method: &str,
    target: &str,
    headers: &[(String, String)],
    body: &[u8],
    mitm_target: Option<(&str, &str, u16)>,
) {
    let parsed = split_url(target);
    let (scheme, host, port, path_q, path, query);
    if (parsed.scheme == "http" || parsed.scheme == "https") && !parsed.host.is_empty() {
        scheme = parsed.scheme.clone();
        host = parsed.host.clone();
        port = parsed
            .port
            .unwrap_or(if scheme == "https" { 443 } else { 80 });
        let mut pq = if parsed.path.is_empty() {
            "/".to_string()
        } else {
            parsed.path.clone()
        };
        if !parsed.query.is_empty() {
            pq += "?";
            pq += &parsed.query;
        }
        path_q = pq;
        path = if parsed.path.is_empty() {
            "/".to_string()
        } else {
            parsed.path.clone()
        };
        query = parsed.query.clone();
    } else if let Some((ms, mh, mp)) = mitm_target {
        scheme = ms.to_string();
        host = mh.to_string();
        port = mp;
        path_q = target.to_string();
        path = if parsed.path.is_empty() {
            "/".to_string()
        } else {
            parsed.path.clone()
        };
        query = parsed.query.clone();
    } else {
        let host_header = header_get_pairs(headers, "host")
            .unwrap_or("127.0.0.1")
            .to_string();
        let (h, p) = parse_host_port(&host_header);
        host = h;
        port = p.unwrap_or(80);
        scheme = "http".to_string();
        path_q = target.to_string();
        path = if parsed.path.is_empty() {
            "/".to_string()
        } else {
            parsed.path.clone()
        };
        query = parsed.query.clone();
    }
    let pairs: Vec<(String, String)> = headers.to_vec();
    let record = cfg.recorder.add(make_record(
        method, &scheme, &host, port, &path, &query, &pairs, body,
    ));
    match upstream_request(cfg, &scheme, &host, port, method, &path_q, headers, body) {
        Ok((status, reason, resp_headers, data)) => {
            {
                let mut r = record.lock().unwrap();
                r.status = Some(status);
                r.response_size = data.len();
            }
            relay_response(writer, method, status, &reason, &resp_headers, &data);
        }
        Err(msg) => {
            {
                let mut r = record.lock().unwrap();
                let truncated: String = msg.chars().take(200).collect();
                r.error = Some(truncated);
            }
            relay_response(
                writer,
                method,
                502,
                "Bad Gateway",
                &[("Content-Type".to_string(), "text/plain".to_string())],
                b"traffic audit proxy: upstream error\n",
            );
        }
    }
}

fn read_upstream_response(
    source: &mut Source,
    method: &str,
) -> Result<(u32, String, Vec<(String, String)>, Vec<u8>), String> {
    let head = source
        .read_head(UPSTREAM_TIMEOUT)?
        .ok_or("upstream closed without a response")?;
    let (status_line, headers) = parse_head(&head).ok_or("malformed upstream response")?;
    let mut parts = status_line.splitn(3, ' ');
    let _version = parts.next();
    let status: u32 = parts
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or("malformed upstream status")?;
    let reason = parts.next().unwrap_or("").to_string();
    let body = if method == "HEAD" || status == 204 || status == 304 || (100..200).contains(&status) {
        Vec::new()
    } else if header_get_pairs(&headers, "transfer-encoding")
        .map(|v| v.to_lowercase().contains("chunked"))
        .unwrap_or(false)
    {
        let mut out = Vec::new();
        loop {
            let line = source.read_line(UPSTREAM_TIMEOUT)?;
            let size_str = String::from_utf8_lossy(&line).into_owned();
            let size = usize::from_str_radix(
                size_str.trim().split(';').next().unwrap_or(""),
                16,
            )
            .unwrap_or(0);
            if size == 0 {
                // trailer lines until the blank line
                loop {
                    let trailer = source.read_line(UPSTREAM_TIMEOUT)?;
                    if trailer.is_empty() {
                        break;
                    }
                }
                break;
            }
            let data = source.read_exact(size, UPSTREAM_TIMEOUT)?;
            out.extend_from_slice(&data);
            let _ = source.read_exact(2, UPSTREAM_TIMEOUT); // CRLF
        }
        out
    } else if let Some(len) = header_get_pairs(&headers, "content-length")
        .and_then(|v| v.trim().parse::<usize>().ok())
    {
        source.read_exact(len, UPSTREAM_TIMEOUT)?
    } else {
        source.read_to_eof(UPSTREAM_TIMEOUT)?
    };
    Ok((status, reason, headers, body))
}

fn build_upstream_request(
    cfg: &ProxyConfig,
    scheme: &str,
    host: &str,
    port: u16,
    method: &str,
    path_q: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> Vec<u8> {
    let mapped = cfg.host_map.contains_key(&host.to_lowercase());
    let default_port = if scheme == "https" { 443 } else { 80 };
    let host_header = if mapped && scheme == "http" {
        if port == 80 || port == 443 {
            host.to_string()
        } else {
            format!("{host}:{port}")
        }
    } else if port == default_port {
        host.to_string()
    } else {
        format!("{host}:{port}")
    };
    let fwd = filter_headers(headers);
    let mut out = Vec::new();
    out.extend_from_slice(format!("{method} {path_q} HTTP/1.1\r\n").as_bytes());
    out.extend_from_slice(format!("Host: {host_header}\r\n").as_bytes());
    out.extend_from_slice(format!("Content-Length: {}\r\n", body.len()).as_bytes());
    let has_accept_encoding = fwd
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("accept-encoding"));
    if !has_accept_encoding {
        out.extend_from_slice(b"Accept-Encoding: identity\r\n");
    }
    for (k, v) in &fwd {
        out.extend_from_slice(format!("{k}: {v}\r\n").as_bytes());
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(body);
    out
}

fn upstream_request(
    cfg: &ProxyConfig,
    scheme: &str,
    host: &str,
    port: u16,
    method: &str,
    path_q: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> Result<(u32, String, Vec<(String, String)>, Vec<u8>), String> {
    let request = build_upstream_request(cfg, scheme, host, port, method, path_q, headers, body);
    let mapped = cfg.host_map.get(&host.to_lowercase()).cloned();
    if scheme == "https" {
        let (connect_host, connect_port) = match &mapped {
            Some((ip, p)) => (ip.clone(), *p),
            None => (host.to_string(), port),
        };
        let mut args: Vec<String> = vec![
            "s_client".into(),
            "-quiet".into(),
            "-verify_return_error".into(),
            "-verify_hostname".into(),
            host.into(),
            "-servername".into(),
            host.into(),
            "-connect".into(),
            format!("{connect_host}:{connect_port}"),
        ];
        if mapped.is_some() {
            if let Some(ca) = &cfg.ca {
                args.push("-CAfile".into());
                args.push(ca.ca_crt.to_string_lossy().into_owned());
            }
        }
        let mut child = Command::new("openssl")
            .args(&args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("openssl spawn failed: {e}"))?;
        let mut stdin = child.stdin.take().unwrap();
        let req = request.clone();
        let writer = std::thread::spawn(move || {
            let _ = stdin.write_all(&req);
            // dropping stdin half-closes the request side
        });
        let stdout = child.stdout.take().unwrap();
        let mut source = Source::from_reader(stdout);
        let result = read_upstream_response(&mut source, method);
        let _ = writer.join();
        let _ = child.kill();
        let _ = child.wait();
        result
    } else {
        let (connect_host, connect_port) = match &mapped {
            Some((ip, p)) => (ip.clone(), *p),
            None => (host.to_string(), port),
        };
        let addr = format!("{connect_host}:{connect_port}");
        let sock_addr = addr
            .parse::<std::net::SocketAddr>()
            .ok()
            .or_else(|| {
                use std::net::ToSocketAddrs;
                addr.to_socket_addrs().ok()?.next()
            })
            .ok_or_else(|| format!("cannot resolve {addr}"))?;
        let mut stream = TcpStream::connect_timeout(&sock_addr, UPSTREAM_TIMEOUT)
            .map_err(|e| format!("connect failed: {e}"))?;
        let _ = stream.set_read_timeout(Some(UPSTREAM_TIMEOUT));
        stream
            .write_all(&request)
            .map_err(|e| format!("write failed: {e}"))?;
        let read_half = stream.try_clone().map_err(|e| e.to_string())?;
        let mut source = Source::from_reader(read_half);
        read_upstream_response(&mut source, method)
    }
}

// ---------------------------------------------------------------- CONNECT

fn handle_connect(
    mut stream: TcpStream,
    source: Source,
    target: &str,
    cfg: Arc<ProxyConfig>,
) -> Result<(), String> {
    let (host, port) = {
        let (h, p) = parse_host_port(target);
        (h, p.unwrap_or(443))
    };
    if cfg.mitm && cfg.ca.is_some() {
        // Setup (leaf cert + s_server + bridge connect) consumes no
        // client bytes, so a setup failure can still fall back to a
        // blind tunnel with the buffered source intact — the same
        // failure class the Python version falls back on (its CA /
        // wrap errors happen before any request is read).
        match mitm_setup(&host, &cfg) {
            Ok(session) => {
                let _ = mitm_run(&mut stream, source, session, &host, port, &cfg);
                return Ok(());
            }
            Err(_) => { /* fall through to a blind tunnel */ }
        }
    }
    blind_tunnel(stream, source, &host, port, &cfg)
}

fn tunnel_record(host: &str, port: u16) -> Record {
    Record {
        time: now_iso_seconds(),
        method: "CONNECT".into(),
        scheme: "https".into(),
        host: host.to_string(),
        port,
        path: String::new(),
        query: String::new(),
        headers: Vec::new(),
        field_names: Vec::new(),
        body: Vec::new(),
        status: None,
        response_size: 0,
        tunnel: true,
        uninspected: true,
        error: None,
        bytes_in: 0,
        bytes_out: 0,
    }
}

fn blind_tunnel(
    mut stream: TcpStream,
    mut source: Source,
    host: &str,
    port: u16,
    cfg: &ProxyConfig,
) -> Result<(), String> {
    let record = cfg.recorder.add(tunnel_record(host, port));
    let mapped = cfg.host_map.get(&host.to_lowercase()).cloned();
    let (connect_host, connect_port) = match &mapped {
        Some((ip, p)) => (ip.clone(), *p),
        None => (host.to_string(), port),
    };
    let addr = format!("{connect_host}:{connect_port}");
    let sock_addr = addr
        .parse::<std::net::SocketAddr>()
        .ok()
        .or_else(|| {
            use std::net::ToSocketAddrs;
            addr.to_socket_addrs().ok()?.next()
        });
    let upstream = sock_addr.and_then(|sa| {
        TcpStream::connect_timeout(&sa, UPSTREAM_TIMEOUT).ok()
    });
    let mut upstream = match upstream {
        Some(u) => u,
        None => {
            {
                let mut r = record.lock().unwrap();
                r.error = Some(
                    format!("connect failed: cannot reach {addr}")
                        .chars()
                        .take(200)
                        .collect(),
                );
            }
            let _ = stream.write_all(
                b"HTTP/1.1 502 Bad Gateway\r\n\r\n",
            );
            return Ok(());
        }
    };
    let _ = stream.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n");
    let _ = upstream.set_read_timeout(Some(IO_TIMEOUT));
    // client -> upstream pump (continues from the buffered source)
    let rec_in = record.clone();
    let mut upstream_w = upstream.try_clone().map_err(|e| e.to_string())?;
    let client_to_up = std::thread::spawn(move || {
        loop {
            let data = source.read_some(IO_TIMEOUT);
            if data.is_empty() {
                break;
            }
            if upstream_w.write_all(&data).is_err() {
                break;
            }
            rec_in.lock().unwrap().bytes_in += data.len();
        }
        let _ = upstream_w.shutdown(std::net::Shutdown::Write);
    });
    // upstream -> client in this thread
    let mut upstream_r = upstream.try_clone().map_err(|e| e.to_string())?;
    let mut client_w = stream.try_clone().map_err(|e| e.to_string())?;
    let mut buf = vec![0u8; 65_536];
    loop {
        match upstream_r.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if client_w.write_all(&buf[..n]).is_err() {
                    break;
                }
                record.lock().unwrap().bytes_out += n;
            }
            Err(_) => break,
        }
    }
    let _ = stream.shutdown(std::net::Shutdown::Both);
    let _ = upstream.shutdown(std::net::Shutdown::Both);
    let _ = client_to_up.join();
    Ok(())
}

struct MitmSession {
    child: Child,
    server_sock: TcpStream,
}

/// Prepare a MITM session: leaf cert for the host plus an
/// `openssl s_server` holding it, with the bridge socket connected.
fn mitm_setup(host: &str, cfg: &ProxyConfig) -> Result<MitmSession, String> {
    let ca = cfg.ca.as_ref().ok_or("no CA")?;
    let (crt, key) = ca.leaf_for(host)?;
    // Reserve then release an ephemeral port for s_server.
    let probe = TcpListener::bind(("127.0.0.1", 0)).map_err(|e| e.to_string())?;
    let s_port = probe.local_addr().map_err(|e| e.to_string())?.port();
    drop(probe);
    let mut child: Child = Command::new("openssl")
        .args([
            "s_server",
            "-accept",
            &s_port.to_string(),
            "-cert",
            crt.to_str().unwrap(),
            "-key",
            key.to_str().unwrap(),
            "-quiet",
            "-naccept",
            "1",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("openssl s_server spawn failed: {e}"))?;
    let server_sock = {
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut attempt = TcpStream::connect(("127.0.0.1", s_port));
        while attempt.is_err() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(25));
            attempt = TcpStream::connect(("127.0.0.1", s_port));
        }
        match attempt {
            Ok(s) => s,
            Err(e) => {
                let _ = child.kill();
                return Err(format!("s_server connect failed: {e}"));
            }
        }
    };
    Ok(MitmSession {
        child,
        server_sock,
    })
}

/// Run a prepared MITM session: pump the client's TLS bytes to the
/// s_server bridge, answer the 200, and serve the decrypted
/// request(s) from the subprocess's stdio.
fn mitm_run(
    stream: &mut TcpStream,
    mut source: Source,
    session: MitmSession,
    host: &str,
    port: u16,
    cfg: &ProxyConfig,
) -> Result<(), String> {
    let mut child = session.child;
    let mut server_sock = session.server_sock;
    // Raw pumps between the client and the s_server socket.
    let stop = Arc::new(AtomicBool::new(false));
    let stop_a = stop.clone();
    let mut server_w = server_sock.try_clone().map_err(|e| e.to_string())?;
    let client_to_server = std::thread::spawn(move || {
        loop {
            if stop_a.load(Ordering::Relaxed) {
                break;
            }
            let data = source.read_some(IO_TIMEOUT);
            if data.is_empty() {
                break;
            }
            if server_w.write_all(&data).is_err() {
                break;
            }
        }
        let _ = server_w.shutdown(std::net::Shutdown::Write);
    });
    let stop_b = stop.clone();
    let mut client_w = stream.try_clone().map_err(|e| e.to_string())?;
    let mut server_r = server_sock.try_clone().map_err(|e| e.to_string())?;
    let flushed = Arc::new(Mutex::new((0usize, Instant::now())));
    let flushed2 = flushed.clone();
    let server_to_client = std::thread::spawn(move || {
        let mut buf = vec![0u8; 65_536];
        loop {
            if stop_b.load(Ordering::Relaxed) {
                break;
            }
            match server_r.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if client_w.write_all(&buf[..n]).is_err() {
                        break;
                    }
                    let mut state = flushed2.lock().unwrap();
                    state.0 += n;
                    state.1 = Instant::now();
                }
                Err(_) => break,
            }
        }
    });
    // Plaintext side: s_server's stdio.
    let plain_out = child.stdout.take().unwrap();
    let mut plain_in = child.stdin.take().unwrap();
    let mut plain_source = Source::from_reader(plain_out);
    let result = (|| -> Result<(), String> {
        stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .map_err(|e| e.to_string())?;
        let head = plain_source
            .read_head(IO_TIMEOUT)?
            .ok_or("client closed the TLS session without a request")?;
        let (request_line, headers) =
            parse_head(&head).ok_or("malformed request inside TLS")?;
        let mut parts = request_line.split_whitespace();
        let method = parts.next().unwrap_or("").to_string();
        let target = parts.next().unwrap_or("").to_string();
        if method == "CONNECT" {
            return Err("nested CONNECT".into());
        }
        let body = read_request_body(&mut plain_source, &headers)?;
        handle_http(
            &mut plain_in,
            cfg,
            &method,
            &target,
            &headers,
            &body,
            Some(("https", host, port)),
        );
        Ok(())
    })();
    // The response travels one async hop (s_server) further than
    // in the Python version, where it is written straight into the
    // TLS stream. Wait until the pump has forwarded bytes and gone
    // quiet (max ~2 s) before tearing the bridge down.
    if result.is_ok() {
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let (bytes, last) = *flushed.lock().unwrap();
            if bytes > 0 && last.elapsed() > Duration::from_millis(50) {
                break;
            }
            if Instant::now() > deadline {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    stop.store(true, Ordering::Relaxed);
    let _ = stream.shutdown(std::net::Shutdown::Both);
    let _ = server_sock.shutdown(std::net::Shutdown::Both);
    let _ = child.kill();
    let _ = child.wait();
    let _ = client_to_server.join();
    let _ = server_to_client.join();
    result
}

// ---------------------------------------------------------------- writers

pub fn capture_entry(record: &Record, canaries: &[Value]) -> Value {
    let mut headers = Map::new();
    for (k, v) in &record.headers {
        if k == "authorization" || k == "cookie" || k == "set-cookie" {
            headers.insert(k.clone(), Value::String("<redacted>".into()));
        } else {
            headers.insert(k.clone(), Value::String(redact_text(v, canaries)));
        }
    }
    let mut m = Map::new();
    m.insert("time".into(), Value::String(record.time.clone()));
    m.insert("method".into(), Value::String(record.method.clone()));
    m.insert("scheme".into(), Value::String(record.scheme.clone()));
    m.insert("host".into(), Value::String(record.host.clone()));
    m.insert("port".into(), Value::from(record.port));
    m.insert(
        "path".into(),
        Value::String(redact_text(&record.path, canaries)),
    );
    m.insert(
        "query".into(),
        Value::String(redact_text(&record.query, canaries)),
    );
    m.insert(
        "status".into(),
        record.status.map(Value::from).unwrap_or(Value::Null),
    );
    m.insert("request_size".into(), Value::from(record.body.len()));
    m.insert("response_size".into(), Value::from(record.response_size));
    m.insert(
        "body_sha256".into(),
        Value::String(sha256_hex(&record.body)),
    );
    m.insert(
        "field_names".into(),
        Value::Array(
            record
                .field_names
                .iter()
                .map(|f| Value::String(f.clone()))
                .collect(),
        ),
    );
    m.insert("headers".into(), Value::Object(headers));
    m.insert("tunnel".into(), Value::Bool(record.tunnel));
    m.insert("uninspected".into(), Value::Bool(record.uninspected));
    m.insert(
        "error".into(),
        record
            .error
            .clone()
            .map(Value::String)
            .unwrap_or(Value::Null),
    );
    Value::Object(m)
}

pub struct ReportMeta {
    pub target: String,
    pub child_exit: Option<i64>,
    pub timed_out: bool,
    pub started_at: String,
    pub settings: Value,
}

pub fn write_outputs(
    out_dir: &Path,
    records: &[Record],
    canaries: &[Value],
    findings: Vec<Value>,
    observations: Vec<Value>,
    meta: &ReportMeta,
) -> Value {
    let _ = std::fs::create_dir_all(out_dir);
    let capture: Vec<Value> = records
        .iter()
        .map(|r| capture_entry(r, canaries))
        .collect();
    let capture_path = out_dir.join("capture.json");
    let capture_text =
        serde_json::to_string_pretty(&Value::Array(capture)).unwrap();
    let _ = std::fs::write(&capture_path, &capture_text);
    let uninspected = records.iter().filter(|r| r.uninspected).count();
    let errors = records.iter().filter(|r| r.error.is_some()).count();
    let (tool_status, overall) = if meta.timed_out {
        ("timeout", "partial")
    } else if records.is_empty() && !matches!(meta.child_exit, Some(0) | None) {
        ("error", "failed")
    } else {
        let ts = if findings.is_empty() { "passed" } else { "findings" };
        let ov = if uninspected > 0 || errors > 0 {
            "partial"
        } else {
            "complete"
        };
        (ts, ov)
    };
    let ok = tool_status == "passed" || tool_status == "findings";
    let mut tool = Map::new();
    tool.insert("status".into(), Value::String(tool_status.into()));
    tool.insert(
        "exit_code".into(),
        meta.child_exit.map(Value::from).unwrap_or(Value::Null),
    );
    tool.insert("findings".into(), Value::Array(findings.clone()));
    let mut tools = Map::new();
    tools.insert(TOOL_NAME.into(), Value::Object(tool));
    let mut coverage = Map::new();
    coverage.insert(
        "requests".into(),
        Value::from(records.iter().filter(|r| !r.tunnel).count()),
    );
    coverage.insert(
        "tunnels_total".into(),
        Value::from(records.iter().filter(|r| r.tunnel).count()),
    );
    coverage.insert("tunnels_uninspected".into(), Value::from(uninspected));
    coverage.insert("upstream_errors".into(), Value::from(errors));
    let mut summary = Map::new();
    summary.insert("total_findings".into(), Value::from(findings.len()));
    summary.insert("tools_ok".into(), Value::from(if ok { 1 } else { 0 }));
    summary.insert("tools_failed".into(), Value::from(if ok { 0 } else { 1 }));
    let capture_bytes = std::fs::read(&capture_path).unwrap_or_default();
    let mut raw_entry = Map::new();
    raw_entry.insert(
        "sha256".into(),
        Value::String(sha256_hex(&capture_bytes)),
    );
    raw_entry.insert("size".into(), Value::from(capture_bytes.len()));
    let mut raw_outputs = Map::new();
    raw_outputs.insert("capture.json".into(), Value::Object(raw_entry));
    let mut provenance = Map::new();
    provenance.insert("tool".into(), Value::String(TOOL_NAME.into()));
    provenance.insert(
        "tool_version".into(),
        Value::String(TRAFFIC_VERSION.into()),
    );
    provenance.insert(
        "openssl".into(),
        openssl_version().map(Value::String).unwrap_or(Value::Null),
    );
    provenance.insert("started_at".into(), Value::String(meta.started_at.clone()));
    provenance.insert("finished_at".into(), Value::String(now_iso_seconds()));
    provenance.insert("settings".into(), meta.settings.clone());
    provenance.insert("raw_outputs".into(), Value::Object(raw_outputs));
    let mut report = Map::new();
    report.insert("schema_version".into(), Value::from(REPORT_SCHEMA_VERSION));
    report.insert("target".into(), Value::String(meta.target.clone()));
    report.insert("profile".into(), Value::String("traffic".into()));
    report.insert("finished_at".into(), Value::String(now_iso_seconds()));
    report.insert(
        "container_exit_code".into(),
        meta.child_exit.map(Value::from).unwrap_or(Value::Null),
    );
    report.insert("timed_out".into(), Value::Bool(meta.timed_out));
    report.insert("status".into(), Value::String(overall.into()));
    report.insert("tools".into(), Value::Object(tools));
    report.insert("observations".into(), Value::Array(observations));
    report.insert("coverage".into(), Value::Object(coverage));
    report.insert("summary".into(), Value::Object(summary));
    report.insert("provenance".into(), Value::Object(provenance));
    let report = Value::Object(report);
    let _ = std::fs::write(
        out_dir.join("report.json"),
        serde_json::to_string_pretty(&report).unwrap(),
    );
    report
}

// ---------------------------------------------------------------- runner

pub fn parse_host_map(items: &[String]) -> HashMap<String, (String, u16)> {
    let mut host_map = HashMap::new();
    for item in items {
        let (name, target) = item.split_once('=').unwrap_or((item, ""));
        let (ip, port_s) = match target.rfind(':') {
            Some(i) => (&target[..i], &target[i + 1..]),
            None => (target, ""),
        };
        host_map.insert(
            name.trim().to_lowercase(),
            (ip.trim().to_string(), port_s.parse().unwrap_or(0)),
        );
    }
    host_map
}

/// Run `command` with its traffic routed through the audit proxy.
pub fn run_target(
    command: &[String],
    out_dir: &Path,
    allowlist: Option<Vec<String>>,
    source_dir: Option<&Path>,
    mitm: bool,
    host_map: HashMap<String, (String, u16)>,
    timeout_secs: u64,
    port: u16,
) -> Value {
    let _ = std::fs::create_dir_all(out_dir);
    let started_at = now_iso_seconds();
    let canaries = generate_canaries();
    let canary_path = out_dir.join("canaries.json");
    let _ = std::fs::write(
        &canary_path,
        serde_json::to_string_pretty(&Value::Array(canaries.clone())).unwrap(),
    );
    set_mode_600(&canary_path);

    let ca = if mitm {
        let ca = Arc::new(CaManager::new(&out_dir.join("ca")));
        let _ = ca.ensure();
        Some(ca)
    } else {
        None
    };
    let recorder = Recorder::new();
    let host_map_keys: Vec<String> = host_map.keys().cloned().collect();
    let cfg = Arc::new(ProxyConfig {
        recorder: recorder.clone(),
        ca: ca.clone(),
        mitm,
        host_map,
    });
    let server = ProxyServer::start(port, cfg).expect("proxy must bind");
    let proxy_url = format!("http://{}", server.addr);

    let target_home = out_dir.join("target-home");
    let _ = std::fs::create_dir_all(&target_home);
    let target_env = build_target_env(
        &proxy_url,
        ca.as_ref().map(|manager| manager.ca_crt.as_path()),
        &canaries,
        &target_home,
    );
    let mut cmd = Command::new(&command[0]);
    cmd.args(&command[1..]);
    cmd.env_clear().envs(&target_env);
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut timed_out = false;
    let mut child_exit: Option<i64> = None;
    match cmd.spawn() {
        Ok(mut child) => {
            let mut out_pipe = child.stdout.take().unwrap();
            let mut err_pipe = child.stderr.take().unwrap();
            let t_out = std::thread::spawn(move || {
                let mut buf = Vec::new();
                let _ = out_pipe.read_to_end(&mut buf);
                buf
            });
            let t_err = std::thread::spawn(move || {
                let mut buf = Vec::new();
                let _ = err_pipe.read_to_end(&mut buf);
                buf
            });
            let deadline = Instant::now() + Duration::from_secs(timeout_secs);
            loop {
                match child.try_wait() {
                    Ok(Some(status)) => {
                        child_exit = status.code().map(|c| c as i64);
                        let stdout = t_out.join().unwrap_or_default();
                        let stderr = t_err.join().unwrap_or_default();
                        let mut log = stdout;
                        log.extend_from_slice(&stderr);
                        let log = String::from_utf8_lossy(&log);
                        let log = redact_target_log(&log, &canaries);
                        let _ = std::fs::write(out_dir.join("target.log"), log);
                        break;
                    }
                    Ok(None) => {
                        if Instant::now() > deadline {
                            timed_out = true;
                            let _ = child.kill();
                            let _ = child.wait();
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(100));
                    }
                    Err(_) => break,
                }
            }
        }
        Err(_) => {
            child_exit = None;
        }
    }
    server.shutdown();

    let records = recorder.snapshot();
    let (findings, observations) = analyze_records(
        &records,
        &canaries,
        allowlist.as_deref(),
        source_dir,
    );
    let mut sorted_keys = host_map_keys;
    sorted_keys.sort();
    let mut settings = Map::new();
    settings.insert(
        "allowlist".into(),
        match &allowlist {
            Some(list) => Value::Array(
                list.iter().map(|s| Value::String(s.clone())).collect(),
            ),
            None => Value::Null,
        },
    );
    settings.insert("mitm".into(), Value::Bool(mitm));
    settings.insert(
        "host_map".into(),
        Value::Array(
            sorted_keys
                .iter()
                .map(|s| Value::String(s.clone()))
                .collect(),
        ),
    );
    settings.insert("timeout".into(), Value::from(timeout_secs));
    settings.insert(
        "source_dir".into(),
        source_dir
            .map(|p| Value::String(p.to_string_lossy().into_owned()))
            .unwrap_or(Value::Null),
    );
    write_outputs(
        out_dir,
        &records,
        &canaries,
        findings,
        observations,
        &ReportMeta {
            target: command.join(" "),
            child_exit,
            timed_out,
            started_at,
            settings: Value::Object(settings),
        },
    )
}

// ---------------------------------------------------------------- demo

/// A tiny recording HTTP upstream used by the demo (the Python
/// version's _demo_upstream): replies {"ok": true} to everything.
pub struct FixtureServer {
    pub port: u16,
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

pub fn start_fixture_server() -> FixtureServer {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let stop = Arc::new(AtomicBool::new(false));
    let stop2 = stop.clone();
    let handle = std::thread::spawn(move || {
        while !stop2.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    std::thread::spawn(move || {
                        let read_half = match stream.try_clone() {
                            Ok(s) => s,
                            Err(_) => return,
                        };
                        let mut source = Source::from_reader(read_half);
                        if let Ok(Some(head)) = source.read_head(IO_TIMEOUT) {
                            let (_, headers) = parse_head(&head)
                                .unwrap_or_default();
                            let _ = read_request_body(&mut source, &headers);
                            let payload = b"{\"ok\": true}";
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                payload.len()
                            );
                            let _ = stream.write_all(resp.as_bytes());
                            let _ = stream.write_all(payload);
                        }
                    });
                }
                Err(_) => std::thread::sleep(Duration::from_millis(20)),
            }
        }
    });
    FixtureServer {
        port,
        stop,
        handle: Some(handle),
    }
}

impl FixtureServer {
    pub fn shutdown(mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

pub const DEMO_CLIENT: &str = r#"
import json, os, urllib.request

def post(url, payload):
    req = urllib.request.Request(
        url, data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            resp.read()
    except Exception as exc:
        print("client:", url, exc)

def get(url):
    try:
        with urllib.request.urlopen(url, timeout=15) as resp:
            resp.read()
    except Exception as exc:
        print("client:", url, exc)

email = os.environ["SECUTE_CANARY_EMAIL"]
device = os.environ["SECUTE_CANARY_DEVICE_ID"]
chat = os.environ["SECUTE_CANARY_CHAT_MESSAGE"]
name = os.environ["SECUTE_CANARY_DISPLAY_NAME"]

post("http://api.example/v1/profile", {"email": email, "name": name})
get("http://api.example/config")
post("http://tracker.example/collect",
     {"email": email, "device_id": device, "chat_message": chat,
      "event": "app_start"})
print("demo client done")
"#;

/// Self-contained check: a fake app talks to an allowed API and to
/// an unlisted tracker; only the tracker traffic may be flagged.
/// The fake app is the same Python script the original demo runs
/// (via python3 instead of sys.executable).
pub fn run_demo(out_dir: &Path) -> Value {
    let api = start_fixture_server();
    let tracker = start_fixture_server();
    let mut host_map = HashMap::new();
    host_map.insert(
        "api.example".to_string(),
        ("127.0.0.1".to_string(), api.port),
    );
    host_map.insert(
        "tracker.example".to_string(),
        ("127.0.0.1".to_string(), tracker.port),
    );
    let report = run_target(
        &[
            "python3".to_string(),
            "-c".to_string(),
            DEMO_CLIENT.to_string(),
        ],
        out_dir,
        Some(vec!["api.example".to_string()]),
        None,
        true,
        host_map,
        120,
        0,
    );
    api.shutdown();
    tracker.shutdown();
    report
}
