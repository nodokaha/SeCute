//! SeCute control tower — Rust port pilot of tower/tower.py.
//!
//! Governance layer, not an attack tool: an asset registry (only
//! owner-registered assets may be examined), engagements (written
//! authorization: asset, window, techniques, authorizer) gating all
//! active checks, a findings ledger fed by the harness and by
//! built-in non-destructive black-box posture checks, and a
//! zero-trust posture dashboard rendered as static HTML.
//!
//! State files (assets.json / engagements.json / findings.json /
//! posture.json) are byte-compatible with the Python version, so the
//! two implementations can share one store directory.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

pub mod evidence;
pub mod overdose;
pub mod roe;
pub mod waf;

pub const USER_AGENT: &str = "SeCute-tower (authorized posture check)";

// ---------------------------------------------------------------- time
// Minimal UTC date/time helpers (std has no calendar support).

pub struct DateTime {
    pub year: i64,
    pub month: u32,
    pub day: u32,
    pub hour: u32,
    pub min: u32,
    pub sec: u32,
    pub micros: u32,
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

pub(crate) fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 } as i64;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

pub fn from_epoch(secs: i64, micros: u32) -> DateTime {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    DateTime {
        year,
        month,
        day,
        hour: (rem / 3600) as u32,
        min: ((rem % 3600) / 60) as u32,
        sec: (rem % 60) as u32,
        micros,
    }
}

pub fn now() -> DateTime {
    let t = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    from_epoch(t.as_secs() as i64, t.subsec_micros())
}

/// Python: datetime.now(timezone.utc).isoformat()
pub fn now_iso() -> String {
    let n = now();
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:06}+00:00",
        n.year, n.month, n.day, n.hour, n.min, n.sec, n.micros
    )
}

/// Python: date.today().isoformat() — the Python version uses the
/// local date; this port uses UTC (noted divergence for the pilot).
pub fn today_iso() -> String {
    let n = now();
    format!("{:04}-{:02}-{:02}", n.year, n.month, n.day)
}

pub fn epoch_seconds(dt: &DateTime) -> i64 {
    days_from_civil(dt.year, dt.month, dt.day) * 86_400
        + dt.hour as i64 * 3600
        + dt.min as i64 * 60
        + dt.sec as i64
}

// ---------------------------------------------------------------- store

pub fn load_json(path: &Path) -> std::io::Result<Value> {
    if !path.exists() {
        return Ok(Value::Null);
    }
    let text = std::fs::read_to_string(path)?;
    Ok(serde_json::from_str(&text).unwrap_or(Value::Null))
}

pub fn load_list(path: &Path) -> Vec<Value> {
    match load_json(path) {
        Ok(Value::Array(a)) => a,
        _ => Vec::new(),
    }
}

pub fn load_map(path: &Path) -> Map<String, Value> {
    match load_json(path) {
        Ok(Value::Object(m)) => m,
        _ => Map::new(),
    }
}

pub fn save_json(path: &Path, data: &Value) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let text = serde_json::to_string_pretty(data).unwrap();
    std::fs::write(path, text)
}

fn store(base: &Path, name: &str) -> PathBuf {
    base.join(name)
}

// ---------------------------------------------------------------- assets

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Asset {
    pub id: String,
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub target: String,
    pub owner: String,
    pub registered_at: String,
}

pub fn get_asset(base: &Path, asset_id: &str) -> Option<Asset> {
    load_list(&store(base, "assets.json"))
        .iter()
        .find(|a| a.get("id").and_then(Value::as_str) == Some(asset_id))
        .and_then(|a| serde_json::from_value(a.clone()).ok())
}

pub fn cmd_asset_add(
    base: &Path,
    id: &str,
    name: &str,
    kind: &str,
    target: &str,
    owner: &str,
) -> i32 {
    let path = store(base, "assets.json");
    let mut assets = load_list(&path);
    if assets
        .iter()
        .any(|a| a.get("id").and_then(Value::as_str) == Some(id))
    {
        eprintln!("asset {id} already exists");
        return 1;
    }
    let asset = Asset {
        id: id.into(),
        name: name.into(),
        kind: kind.into(),
        target: target.into(),
        owner: owner.into(),
        registered_at: now_iso(),
    };
    assets.push(serde_json::to_value(&asset).unwrap());
    let _ = save_json(&path, &Value::Array(assets));
    println!("registered asset {id} ({kind}: {target})");
    0
}

pub fn cmd_asset_list(base: &Path) -> i32 {
    for a in load_list(&store(base, "assets.json")) {
        let get = |k: &str| a.get(k).and_then(Value::as_str).unwrap_or("");
        println!(
            "{}\t{}\t{}\towner={}",
            get("id"),
            get("type"),
            get("target"),
            get("owner")
        );
    }
    0
}

// ---------------------------------------------------------------- engagements

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Engagement {
    pub id: String,
    pub asset: String,
    pub techniques: Vec<String>,
    pub from: String,
    pub to: String,
    pub authorized_by: String,
    pub note: String,
    pub created_at: String,
}

pub fn cmd_engage_add(
    base: &Path,
    asset: &str,
    techniques_raw: &str,
    from_date: &str,
    to_date: &str,
    by: &str,
    note: &str,
) -> i32 {
    if get_asset(base, asset).is_none() {
        eprintln!("unknown asset: {asset} (register it first)");
        return 1;
    }
    let path = store(base, "engagements.json");
    let mut engs = load_list(&path);
    let eng = Engagement {
        id: format!("eng-{:03}", engs.len() + 1),
        asset: asset.into(),
        techniques: techniques_raw
            .split(',')
            .map(|t| t.trim().to_string())
            .collect(),
        from: from_date.into(),
        to: to_date.into(),
        authorized_by: by.into(),
        note: note.into(),
        created_at: now_iso(),
    };
    engs.push(serde_json::to_value(&eng).unwrap());
    let _ = save_json(&path, &Value::Array(engs));
    println!(
        "engagement recorded for {asset}: {from_date}..{to_date} [{techniques_raw}]"
    );
    0
}

/// The authorization gate. Returns the engagement covering
/// (asset, technique, date) or None. Active work must not proceed
/// without one — this is what makes the activity an audit.
pub fn active_engagement(
    base: &Path,
    asset_id: &str,
    technique: &str,
    on: Option<&str>,
) -> Option<Engagement> {
    let today;
    let on = match on {
        Some(d) => d,
        None => {
            today = today_iso();
            &today
        }
    };
    load_list(&store(base, "engagements.json"))
        .iter()
        .filter_map(|e| serde_json::from_value::<Engagement>(e.clone()).ok())
        .find(|e| {
            e.asset == asset_id
                && e.techniques.iter().any(|t| t == technique)
                && e.from.as_str() <= on
                && on <= e.to.as_str()
        })
}

pub fn now_epoch() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn require_engagement(base: &Path, asset_id: &str, technique: &str) -> Option<Engagement> {
    let eng = active_engagement(base, asset_id, technique, None);
    if eng.is_none() {
        eprintln!(
            "refused: no active engagement covers asset {asset_id} / technique {technique} today. Record one with `engage add` first."
        );
        return None;
    }
    // Opt-in finer contract: when a canonical RoE exists, active
    // work must also be inside its scope and time windows. The
    // refusal (with resume time) is recorded in gate-events.json,
    // so a stopped run is never silently counted as success.
    if let Err(reason) = roe::gate_for_execution(base, asset_id, technique) {
        eprintln!("refused: {reason}");
        return None;
    }
    eng
}

// ---------------------------------------------------------------- findings

pub fn finding_id(asset: &str, source: &str, check: &str, title: &str) -> String {
    let raw = format!("{asset}|{source}|{check}|{title}");
    let digest = Sha256::digest(raw.as_bytes());
    digest.iter().take(6).map(|b| format!("{b:02x}")).collect()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub asset: String,
    pub source: String,
    pub check: String,
    pub severity: String,
    pub title: String,
    pub detail: String,
    pub evidence: String,
    pub found_at: String,
    pub status: String,
}

pub fn make_finding(
    asset_id: &str,
    source: &str,
    check: &str,
    severity: &str,
    title: &str,
    detail: &str,
    evidence: &str,
) -> Finding {
    Finding {
        id: finding_id(asset_id, source, check, title),
        asset: asset_id.into(),
        source: source.into(),
        check: check.into(),
        severity: severity.into(),
        title: title.into(),
        detail: detail.into(),
        evidence: evidence.into(),
        found_at: now_iso(),
        status: "open".into(),
    }
}

pub fn add_findings(base: &Path, new_findings: &[Finding]) -> usize {
    let path = store(base, "findings.json");
    let mut ledger = load_list(&path);
    let mut known: Vec<String> = ledger
        .iter()
        .filter_map(|f| f.get("id").and_then(Value::as_str).map(String::from))
        .collect();
    let mut added = 0;
    for f in new_findings {
        if !known.contains(&f.id) {
            ledger.push(serde_json::to_value(f).unwrap());
            known.push(f.id.clone());
            added += 1;
        }
    }
    let _ = save_json(&path, &Value::Array(ledger));
    added
}

// ---------------------------------------------------------------- challenge sessions
// Black-box work (CTF challenges, authorized manual testing) is
// recorded as sessions, not findings: a finding is something a
// scanner detected, a session is work performed under an
// engagement. Starting a session passes the same engagement gate
// as run/check-web. The finish vocabulary is deliberate — `solved`
// may only be claimed with verifiable evidence (e.g. the captured
// flag); anything less stays `partial` or `blocked`.

pub const SESSION_FINISH_STATES: [&str; 4] = ["solved", "partial", "blocked", "abandoned"];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Session {
    pub id: String,
    pub asset: String,
    pub technique: String,
    pub engagement: String,
    pub status: String,
    pub started_at: String,
    pub finished_at: String,
    pub summary: String,
    pub evidence: String,
}

pub fn cmd_session_start(base: &Path, asset_id: &str, technique: &str) -> i32 {
    if get_asset(base, asset_id).is_none() {
        eprintln!("unknown asset: {asset_id} (register it first)");
        return 1;
    }
    let eng = match require_engagement(base, asset_id, technique) {
        Some(e) => e,
        None => return 2,
    };
    let path = store(base, "sessions.json");
    let mut sessions = load_list(&path);
    let session = Session {
        id: format!("ses-{:03}", sessions.len() + 1),
        asset: asset_id.into(),
        technique: technique.into(),
        engagement: eng.id.clone(),
        status: "in_progress".into(),
        started_at: now_iso(),
        finished_at: String::new(),
        summary: String::new(),
        evidence: String::new(),
    };
    let id = session.id.clone();
    sessions.push(serde_json::to_value(&session).unwrap());
    let _ = save_json(&path, &Value::Array(sessions));
    println!("session {id} started for {asset_id} [{technique}] under {}", eng.id);
    0
}

pub fn cmd_session_finish(
    base: &Path,
    session_id: &str,
    status: &str,
    summary: &str,
    evidence: &str,
) -> i32 {
    if !SESSION_FINISH_STATES.contains(&status) {
        eprintln!(
            "invalid session status: {status} (one of {})",
            SESSION_FINISH_STATES.join(", ")
        );
        return 2;
    }
    if status == "solved" && evidence.trim().is_empty() {
        eprintln!(
            "refused: status solved requires --evidence (the verifiable proof, e.g. the captured flag)"
        );
        return 2;
    }
    let path = store(base, "sessions.json");
    let mut sessions = load_list(&path);
    let idx = sessions
        .iter()
        .position(|s| s.get("id").and_then(Value::as_str) == Some(session_id));
    let idx = match idx {
        Some(i) => i,
        None => {
            eprintln!("unknown session: {session_id}");
            return 1;
        }
    };
    if sessions[idx]
        .get("finished_at")
        .and_then(Value::as_str)
        .map(|s| !s.is_empty())
        .unwrap_or(false)
    {
        eprintln!("session {session_id} is already finished");
        return 1;
    }
    if let Some(obj) = sessions[idx].as_object_mut() {
        obj.insert("status".into(), Value::String(status.into()));
        obj.insert("summary".into(), Value::String(summary.into()));
        obj.insert("evidence".into(), Value::String(evidence.into()));
        obj.insert("finished_at".into(), Value::String(now_iso()));
    }
    let _ = save_json(&path, &Value::Array(sessions));
    println!("session {session_id} finished: {status}");
    0
}

pub fn cmd_session_list(base: &Path) -> i32 {
    for s in load_list(&store(base, "sessions.json")) {
        let get = |k: &str| s.get(k).and_then(Value::as_str).unwrap_or("");
        println!(
            "{}\t{}\t{}\t[{}]",
            get("id"),
            get("status"),
            get("asset"),
            get("technique")
        );
    }
    0
}

// ---------------------------------------------------------------- minimal URL + HTTP
// The Python version uses urllib (which follows redirects) and the
// stdlib ssl module. This port uses raw TCP for http:// and the
// openssl CLI for TLS, mirroring the project's traffic_audit.py
// precedent (stdlib + openssl CLI only).

#[derive(Debug, Clone)]
pub struct Url {
    pub scheme: String,
    pub authority: String, // netloc as written (host[:port])
    pub host: String,
    pub port: Option<u16>,
    pub path: String, // may be empty
    pub query: String,
}

pub fn parse_url(raw: &str) -> Url {
    let (scheme, rest) = match raw.split_once("://") {
        Some((s, r)) => (s.to_string(), r),
        None => (String::new(), raw),
    };
    let (authority, tail) = match rest.find(|c| c == '/' || c == '?') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    let (path, query) = match tail.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (tail.to_string(), String::new()),
    };
    let hostport = authority.rsplit('@').next().unwrap_or(authority);
    let (host, port) = match hostport.rsplit_once(':') {
        Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) && !p.is_empty() => {
            (h.to_string(), p.parse::<u16>().ok())
        }
        _ => (hostport.to_string(), None),
    };
    Url {
        scheme,
        authority: authority.to_string(),
        host,
        port,
        path,
        query,
    }
}

impl Url {
    pub fn request_target(&self) -> String {
        let p = if self.path.is_empty() { "/" } else { &self.path };
        if self.query.is_empty() {
            p.to_string()
        } else {
            format!("{p}?{}", self.query)
        }
    }
    pub fn to_string(&self) -> String {
        let mut s = format!("{}://{}{}", self.scheme, self.authority, self.path);
        if !self.query.is_empty() {
            s += &format!("?{}", self.query);
        }
        s
    }
}

fn resolve_redirect(base: &Url, location: &str) -> Url {
    if location.contains("://") {
        return parse_url(location);
    }
    let mut u = base.clone();
    if let Some(rest) = location.strip_prefix("//") {
        return parse_url(&format!("{}://{}", u.scheme, rest));
    }
    if let Some(p) = location.strip_prefix('/') {
        let (path, query) = match p.split_once('?') {
            Some((a, b)) => (a.to_string(), b.to_string()),
            None => (p.to_string(), String::new()),
        };
        u.path = format!("/{path}");
        u.query = query;
        return u;
    }
    // relative to the current directory of the path
    let dir = match base.path.rfind('/') {
        Some(i) => &base.path[..=i],
        None => "/",
    };
    let (p, q) = match location.split_once('?') {
        Some((a, b)) => (a.to_string(), b.to_string()),
        None => (location.to_string(), String::new()),
    };
    u.path = format!("{dir}{p}");
    u.query = q;
    u
}

pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .rev()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
    pub fn header_all(&self, name: &str) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
            .collect()
    }
}

fn parse_http_response(raw: &[u8]) -> Option<HttpResponse> {
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = String::from_utf8_lossy(&raw[..split]).into_owned();
    let mut lines = head.split("\r\n");
    let status: u16 = lines.next()?.split_whitespace().nth(1)?.parse().ok()?;
    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    let mut body = raw[split + 4..].to_vec();
    // de-chunk when needed
    let chunked = headers
        .iter()
        .any(|(k, v)| k.eq_ignore_ascii_case("transfer-encoding") && v.contains("chunked"));
    if chunked {
        let mut out = Vec::new();
        let mut rest = &body[..];
        loop {
            let eol = match rest.windows(2).position(|w| w == b"\r\n") {
                Some(p) => p,
                None => break,
            };
            let size = usize::from_str_radix(
                String::from_utf8_lossy(&rest[..eol]).trim(),
                16,
            )
            .unwrap_or(0);
            rest = &rest[eol + 2..];
            if size == 0 || rest.len() < size {
                break;
            }
            out.extend_from_slice(&rest[..size]);
            rest = &rest[size + 2.min(rest.len() - size)..];
        }
        body = out;
    }
    body.truncate(65_536);
    Some(HttpResponse { status, headers, body })
}

fn http_exchange(url: &Url) -> Option<HttpResponse> {
    let port = url.port.unwrap_or(if url.scheme == "https" { 443 } else { 80 });
    let request = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {}\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        url.request_target(),
        url.authority,
        USER_AGENT
    );
    let raw: Vec<u8> = if url.scheme == "https" {
        let mut child = Command::new("openssl")
            .args([
                "s_client",
                "-quiet",
                "-verify_return_error",
                "-verify_hostname",
                &url.host,
                "-connect",
                &format!("{}:{}", url.host, port),
                "-servername",
                &url.host,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        child
            .stdin
            .take()?
            .write_all(request.as_bytes())
            .ok()?;
        // Read concurrently and enforce the same 15 s budget the
        // plain-TCP branch (and Python's urllib timeout) uses: a
        // bare s_client would otherwise wait on a peer that never
        // closes, with no way back.
        let mut stdout_pipe = child.stdout.take()?;
        let reader = std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = stdout_pipe.read_to_end(&mut buf);
            buf
        });
        let deadline = std::time::Instant::now()
            + std::time::Duration::from_secs(15);
        loop {
            match child.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) => {
                    if std::time::Instant::now() > deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
                Err(_) => break,
            }
        }
        reader.join().unwrap_or_default()
    } else {
        use std::net::TcpStream;
        let mut stream =
            TcpStream::connect((url.host.as_str(), port)).ok()?;
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(15)))
            .ok()?;
        stream.write_all(request.as_bytes()).ok()?;
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).ok()?;
        buf
    };
    parse_http_response(&raw)
}

/// Mirrors tower.http_get: follows redirects like urllib, returns
/// (status, headers, body) or status None on any transport failure.
pub fn http_get(url: &str) -> (Option<u16>, Vec<(String, String)>, Vec<u8>) {
    let mut current = parse_url(url);
    for _ in 0..=10 {
        match http_exchange(&current) {
            Some(resp) => {
                if [301, 302, 303, 307, 308].contains(&resp.status) {
                    if let Some(loc) = resp.header("location") {
                        current = resolve_redirect(&current, loc);
                        continue;
                    }
                }
                return (Some(resp.status), resp.headers, resp.body);
            }
            None => return (None, Vec::new(), Vec::new()),
        }
    }
    (None, Vec::new(), Vec::new())
}

// ---------------------------------------------------------------- TLS probe

/// Returns Ok(notAfter string) when the TLS handshake and certificate
/// verification succeed, Err(message) otherwise.
fn tls_probe(host: &str, port: u16) -> Result<String, String> {
    // 10 s budget, matching Python's ssl probe timeout: a stalled
    // handshake must not hang the check forever.
    let mut child = Command::new("openssl")
        .args([
            "s_client",
            "-verify_return_error",
            "-verify_hostname",
            host,
            "-connect",
            &format!("{host}:{port}"),
            "-servername",
            host,
            "-showcerts",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| e.to_string())?;
    let mut stdout_pipe = child.stdout.take().unwrap();
    let mut stderr_pipe = child.stderr.take().unwrap();
    let t_out = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stdout_pipe.read_to_end(&mut buf);
        buf
    });
    let t_err = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stderr_pipe.read_to_end(&mut buf);
        buf
    });
    let deadline = std::time::Instant::now()
        + std::time::Duration::from_secs(10);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => {
                if std::time::Instant::now() > deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            Err(e) => return Err(e.to_string()),
        }
    }
    let stdout = t_out.join().unwrap_or_default();
    let stderr = t_err.join().unwrap_or_default();
    let text = String::from_utf8_lossy(&stdout).into_owned()
        + &String::from_utf8_lossy(&stderr);
    if !text.contains("Verify return code: 0") {
        let line = text
            .lines()
            .find(|l| l.contains("Verify return code"))
            .unwrap_or("TLS handshake/verification failed")
            .trim()
            .to_string();
        return Err(line);
    }
    let begin = text
        .find("-----BEGIN CERTIFICATE-----")
        .ok_or("no peer certificate")?;
    let end = text[begin..]
        .find("-----END CERTIFICATE-----")
        .ok_or("no peer certificate")?
        + begin
        + "-----END CERTIFICATE-----".len();
    let pem = &text[begin..end];
    let mut child = Command::new("openssl")
        .args(["x509", "-noout", "-enddate"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| e.to_string())?;
    child
        .stdin
        .take()
        .unwrap()
        .write_all(pem.as_bytes())
        .map_err(|e| e.to_string())?;
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    let line = String::from_utf8_lossy(&out.stdout).into_owned();
    line.trim()
        .strip_prefix("notAfter=")
        .map(|s| s.to_string())
        .ok_or_else(|| "could not read certificate expiry".to_string())
}

/// Parse openssl's "%b %d %H:%M:%S %Y %Z" date, e.g. "Dec  3 12:00:00 2026 GMT".
fn parse_cert_date(s: &str) -> Option<DateTime> {
    let parts: Vec<&str> = s.split_whitespace().collect();
    if parts.len() != 5 {
        return None;
    }
    let month = match parts[0] {
        "Jan" => 1, "Feb" => 2, "Mar" => 3, "Apr" => 4, "May" => 5,
        "Jun" => 6, "Jul" => 7, "Aug" => 8, "Sep" => 9, "Oct" => 10,
        "Nov" => 11, "Dec" => 12,
        _ => return None,
    };
    let day: u32 = parts[1].parse().ok()?;
    let hms: Vec<u32> = parts[2]
        .split(':')
        .filter_map(|x| x.parse().ok())
        .collect();
    if hms.len() != 3 {
        return None;
    }
    let year: i64 = parts[3].parse().ok()?;
    Some(DateTime {
        year,
        month,
        day,
        hour: hms[0],
        min: hms[1],
        sec: hms[2],
        micros: 0,
    })
}

// ---------------------------------------------------------------- web checks

/// Non-destructive black-box posture checks for a URL asset.
/// Returns (findings, posture) where posture maps check names to
/// pass/fail for the zero-trust dashboard.
pub fn check_web(asset: &Asset) -> (Vec<Finding>, BTreeMap<String, String>) {
    check_web_gated(asset, &|_| true)
}

/// `check_web`, asking `permitted` before each request to a URL
/// other than the asset's own. A refused check is `skipped`.
pub fn check_web_gated(
    asset: &Asset,
    permitted: &dyn Fn(&str) -> bool,
) -> (Vec<Finding>, BTreeMap<String, String>) {
    let target = &asset.target;
    let parts = parse_url(target);
    let mut findings: Vec<Finding> = Vec::new();
    let mut posture: BTreeMap<String, String> = BTreeMap::new();

    macro_rules! fail {
        ($check:expr, $sev:expr, $title:expr, $detail:expr, $evidence:expr) => {{
            posture.insert($check.to_string(), "fail".to_string());
            findings.push(make_finding(
                &asset.id, "tower-web", $check, $sev, $title, $detail, $evidence,
            ));
        }};
    }
    macro_rules! ok {
        ($check:expr) => {
            posture
                .entry($check.to_string())
                .or_insert_with(|| "pass".to_string())
        };
    }

    // --- TLS ------------------------------------------------------------
    if parts.scheme == "https" {
        let port = parts.port.unwrap_or(443);
        match tls_probe(&parts.host, port) {
            Ok(not_after) => {
                ok!("tls_valid");
                let days = parse_cert_date(&not_after)
                    .map(|exp| {
                        (epoch_seconds(&exp) - epoch_seconds(&now()))
                            .div_euclid(86_400)
                    })
                    .unwrap_or(0);
                if days < 30 {
                    fail!(
                        "tls_expiry", "medium",
                        "TLS certificate expires soon",
                        &format!("Certificate expires in {days} day(s)."),
                        &not_after
                    );
                } else {
                    ok!("tls_expiry");
                }
            }
            Err(exc) => {
                fail!(
                    "tls_valid", "high", "TLS certificate not valid",
                    &format!("TLS handshake/verification failed: {exc}"),
                    ""
                );
            }
        }
    } else {
        fail!(
            "tls_valid", "high", "Asset is not served over HTTPS",
            &format!("Target URL uses scheme '{}'.", parts.scheme),
            ""
        );
    }

    let (status, headers, _body) = http_get(target);
    let status = match status {
        None => {
            fail!(
                "reachable", "high", "Asset did not respond",
                &format!("No HTTP response from {target}."),
                ""
            );
            return (findings, posture);
        }
        Some(s) => s,
    };
    let _ = status;
    ok!("reachable");
    let resp = HttpResponse { status, headers, body: Vec::new() };
    let h_get = |name: &str| resp.header(name).unwrap_or("").to_string();

    if parts.scheme == "https" {
        if resp.header("strict-transport-security").is_some() {
            ok!("hsts");
        } else {
            fail!(
                "hsts", "medium", "HSTS header missing",
                "Strict-Transport-Security is not set; browsers may downgrade to plain HTTP.",
                ""
            );
        }
        // plain HTTP should redirect to HTTPS
        let http_url = format!(
            "http://{}{}",
            parts.authority,
            if parts.path.is_empty() { "/".into() } else { parts.path.clone() }
        );
        if permitted(&http_url) {
            let (st2, h2, _) = http_get(&http_url);
            let resp2 = HttpResponse { status: st2.unwrap_or(0), headers: h2, body: Vec::new() };
            let loc = resp2.header("location").unwrap_or("");
            if matches!(st2, Some(301 | 302 | 307 | 308)) && loc.starts_with("https://") {
                ok!("http_redirect");
            } else {
                fail!(
                    "http_redirect", "medium", "HTTP does not redirect to HTTPS",
                    &format!(
                        "GET {http_url} returned {} without an HTTPS redirect.",
                        st2.map(|s| s.to_string()).unwrap_or_else(|| "None".into())
                    ),
                    ""
                );
            }
        } else {
            posture.insert("http_redirect".into(), "skipped".into());
        }
    }

    if resp.header("content-security-policy").is_some() {
        ok!("csp");
    } else {
        fail!(
            "csp", "medium", "Content-Security-Policy missing",
            "No CSP header; XSS impact is not contained.",
            ""
        );
    }
    if h_get("x-content-type-options").to_lowercase() == "nosniff" {
        ok!("content_type_options");
    } else {
        fail!(
            "content_type_options", "low",
            "X-Content-Type-Options missing or not nosniff",
            "MIME sniffing may turn uploads into active content.",
            ""
        );
    }
    if resp.header("x-frame-options").is_some()
        || h_get("content-security-policy").contains("frame-ancestors")
    {
        ok!("frame_protection");
    } else {
        fail!(
            "frame_protection", "low", "Clickjacking protection missing",
            "Neither X-Frame-Options nor CSP frame-ancestors is set.",
            ""
        );
    }
    if resp.header("referrer-policy").is_some() {
        ok!("referrer_policy");
    } else {
        fail!(
            "referrer_policy", "low", "Referrer-Policy missing",
            "URLs may leak to third parties via the Referer header.",
            ""
        );
    }

    let cookies = resp.header_all("set-cookie");
    let weak: Vec<&str> = cookies
        .iter()
        .filter(|c| {
            let l = c.to_lowercase();
            !l.contains("secure") || !l.contains("httponly")
        })
        .copied()
        .collect();
    if !cookies.is_empty() && !weak.is_empty() {
        let evidence: String = weak.join("; ").chars().take(200).collect();
        fail!(
            "cookie_flags", "medium", "Cookies missing Secure/HttpOnly flags",
            &format!(
                "{} of {} cookie(s) lack Secure or HttpOnly.",
                weak.len(),
                cookies.len()
            ),
            &evidence
        );
    } else if !cookies.is_empty() {
        ok!("cookie_flags");
    }

    let disclosed: Vec<String> = ["server", "x-powered-by"]
        .iter()
        .filter(|k| resp.header(k).is_some())
        .map(|k| format!("{k}: {}", h_get(k)))
        .collect();
    if !disclosed.is_empty() {
        fail!(
            "version_disclosure", "info",
            "Server version information disclosed",
            &format!(
                "Response headers reveal platform details: {}",
                disclosed.join(", ")
            ),
            ""
        );
    } else {
        ok!("version_disclosure");
    }

    let txt_url = format!(
        "{}://{}/.well-known/security.txt",
        parts.scheme, parts.authority
    );
    if !permitted(&txt_url) {
        posture.insert("security_txt".into(), "skipped".into());
    } else if http_get(&txt_url).0 == Some(200) {
        ok!("security_txt");
    } else {
        fail!(
            "security_txt", "info", "security.txt not published",
            "No /.well-known/security.txt; researchers have no documented contact route (RFC 9116).",
            ""
        );
    }
    (findings, posture)
}

pub fn cmd_check_web(base: &Path, asset_id: &str) -> i32 {
    let asset = match get_asset(base, asset_id) {
        Some(a) => a,
        None => {
            eprintln!("unknown asset: {asset_id}");
            return 1;
        }
    };
    if asset.kind != "url" {
        eprintln!("check-web needs a url asset");
        return 1;
    }
    if require_engagement(base, asset_id, "blackbox").is_none() {
        return 2;
    }
    let (findings, posture) = check_web_gated(&asset, &|url| {
        roe::gate_target(base, asset_id, url, "blackbox")
            .map_err(|reason| eprintln!("skipped {url}: {reason}"))
            .is_ok()
    });
    let added = add_findings(base, &findings);
    let path = store(base, "posture.json");
    let mut postures = load_map(&path);
    let checks: Map<String, Value> = posture
        .iter()
        .map(|(k, v)| (k.clone(), Value::String(v.clone())))
        .collect();
    let mut entry = Map::new();
    entry.insert("at".into(), Value::String(now_iso()));
    entry.insert("checks".into(), Value::Object(checks));
    postures.insert(asset_id.into(), Value::Object(entry));
    let _ = save_json(&path, &Value::Object(postures));
    let summary = posture
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join(", ");
    println!(
        "{asset_id}: {} finding(s), {added} new; posture: {summary}",
        findings.len()
    );
    0
}

// ---------------------------------------------------------------- harness runs / import

/// Render a JSON value the way Python's json.dumps does by default
/// (", " and ": " separators, non-ASCII kept raw), so imported
/// finding details match the Python version's text.
pub fn python_dumps(v: &Value) -> String {
    let mut out = String::new();
    dumps_into(v, &mut out);
    out
}

fn dumps_into(v: &Value, out: &mut String) {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => out.push_str(&n.to_string()),
        Value::String(s) => {
            out.push('"');
            for c in s.chars() {
                match c {
                    '"' => out.push_str("\\\""),
                    '\\' => out.push_str("\\\\"),
                    '\n' => out.push_str("\\n"),
                    '\r' => out.push_str("\\r"),
                    '\t' => out.push_str("\\t"),
                    '\u{08}' => out.push_str("\\b"),
                    '\u{0c}' => out.push_str("\\f"),
                    c if (c as u32) < 0x20 => {
                        out.push_str(&format!("\\u{:04x}", c as u32))
                    }
                    c => out.push(c),
                }
            }
            out.push('"');
        }
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                dumps_into(item, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            out.push('{');
            for (i, (k, val)) in map.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                dumps_into(&Value::String(k.clone()), out);
                out.push_str(": ");
                dumps_into(val, out);
            }
            out.push('}');
        }
    }
}

fn truncate_chars(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

pub fn import_report(base: &Path, asset_id: &str, report_path: &Path) -> i32 {
    let text = match std::fs::read_to_string(report_path) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("cannot read report {}: {e}", report_path.display());
            return 1;
        }
    };
    let report: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
    let mut new = Vec::new();
    if let Some(tools) = report.get("tools").and_then(Value::as_object) {
        for (tool, entry) in tools {
            if let Some(findings) = entry.get("findings").and_then(Value::as_array) {
                for f in findings {
                    let pick = |keys: &[&str]| {
                        keys.iter()
                            .find_map(|k| f.get(*k).and_then(Value::as_str))
                            .map(String::from)
                    };
                    let title = pick(&["message", "rule", "id"])
                        .unwrap_or_else(|| "finding".into());
                    let check = pick(&["rule"]).unwrap_or_else(|| tool.clone());
                    let severity = pick(&["severity"])
                        .unwrap_or_else(|| "info".into())
                        .to_lowercase();
                    let detail = truncate_chars(&python_dumps(f), 400);
                    let evidence = pick(&["file"]).unwrap_or_default();
                    new.push(make_finding(
                        asset_id,
                        &format!("harness:{tool}"),
                        &check,
                        &severity,
                        &truncate_chars(&title, 160),
                        &detail,
                        &evidence,
                    ));
                }
            }
        }
    }
    let added = add_findings(base, &new);
    println!(
        "imported {} finding(s) from {} ({added} new)",
        new.len(),
        report_path.display()
    );
    0
}

pub fn cmd_import_report(base: &Path, asset_id: &str, report: &Path) -> i32 {
    if get_asset(base, asset_id).is_none() {
        eprintln!("unknown asset: {asset_id}");
        return 1;
    }
    import_report(base, asset_id, report)
}

pub fn cmd_run(base: &Path, asset_id: &str, profile: &str, exe_dir: &Path) -> i32 {
    let asset = match get_asset(base, asset_id) {
        Some(a) => a,
        None => {
            eprintln!("unknown asset: {asset_id}");
            return 1;
        }
    };
    if require_engagement(base, asset_id, "sast").is_none() {
        return 2;
    }
    if asset.kind != "repo" {
        eprintln!("run needs a repo asset");
        return 1;
    }
    // The harness is the Rust seccheck binary (harness-rs). Probe
    // the in-tree build location relative to this executable,
    // then fall back to a bare `seccheck` on PATH.
    let candidates = [
        exe_dir.join("../../../harness-rs/target/release/seccheck"),
        exe_dir.join("../../harness-rs/target/release/seccheck"),
    ];
    let seccheck = candidates
        .iter()
        .find(|p| p.exists())
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|| "seccheck".to_string());
    let out_root = base.join("runs");
    let proc = Command::new(&seccheck)
        .args([
            "run",
            "--target",
            &asset.target,
            "--profile",
            profile,
            "--out",
        ])
        .arg(&out_root)
        .output();
    let output = match proc {
        Ok(o) => o,
        Err(e) => {
            eprintln!("harness run failed to start: {e}");
            return 1;
        }
    };
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        let tail: String = {
            let t = stderr.trim_end();
            let chars: Vec<char> = t.chars().collect();
            let start = chars.len().saturating_sub(300);
            chars[start..].iter().collect()
        };
        eprintln!("harness run failed (recorded, not hidden): {tail}");
        add_findings(
            base,
            &[make_finding(
                asset_id,
                "tower",
                "harness_run",
                "info",
                &format!("Harness run ({profile}) did not complete"),
                &tail,
                "",
            )],
        );
        return 1;
    }
    let mut runs: Vec<PathBuf> = std::fs::read_dir(&out_root)
        .map(|rd| rd.filter_map(|e| e.ok().map(|e| e.path())).collect())
        .unwrap_or_default();
    runs.sort();
    match runs.last() {
        Some(dir) => import_report(base, asset_id, &dir.join("report.json")),
        None => 1,
    }
}

// ---------------------------------------------------------------- dashboard

const SEV_ORDER: &[&str] = &["critical", "high", "medium", "low", "info", "unknown"];

fn sev_rank(sev: &str) -> usize {
    SEV_ORDER.iter().position(|s| *s == sev).unwrap_or(9)
}

pub fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            c => out.push(c),
        }
    }
    out
}

pub fn cmd_report(base: &Path) -> i32 {
    let assets = load_list(&store(base, "assets.json"));
    let engs = load_list(&store(base, "engagements.json"));
    let findings = load_list(&store(base, "findings.json"));
    let postures = load_map(&store(base, "posture.json"));
    let today = today_iso();

    let mut counts: Vec<(String, usize)> = Vec::new();
    for f in &findings {
        let sev = f
            .get("severity")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        match counts.iter_mut().find(|(s, _)| *s == sev) {
            Some((_, n)) => *n += 1,
            None => counts.push((sev, 1)),
        }
    }
    let mut counts_sorted = counts.clone();
    counts_sorted.sort_by_key(|(s, _)| sev_rank(s));
    let summary = counts_sorted
        .iter()
        .map(|(s, n)| format!("{s}: {n}"))
        .collect::<Vec<_>>()
        .join(" / ");

    let mut sorted_findings = findings.clone();
    sorted_findings.sort_by_key(|f| {
        sev_rank(f.get("severity").and_then(Value::as_str).unwrap_or(""))
    });
    let mut rows = String::new();
    for f in &sorted_findings {
        let get = |k: &str| f.get(k).and_then(Value::as_str).unwrap_or("");
        rows += &format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            html_escape(get("severity")),
            html_escape(get("asset")),
            html_escape(get("source")),
            html_escape(get("title")),
            html_escape(&get("found_at").chars().take(10).collect::<String>())
        );
    }

    let mut asset_rows = String::new();
    for a in &assets {
        let get = |k: &str| a.get(k).and_then(Value::as_str).unwrap_or("");
        let active = engs
            .iter()
            .filter(|e| {
                e.get("asset").and_then(Value::as_str) == Some(get("id"))
                    && e.get("from").and_then(Value::as_str).unwrap_or("")
                        <= today.as_str()
                    && today.as_str()
                        <= e.get("to").and_then(Value::as_str).unwrap_or("")
            })
            .count();
        let post = postures
            .get(get("id"))
            .and_then(|p| p.get("checks"))
            .and_then(Value::as_object);
        let chips = match post {
            Some(checks) if !checks.is_empty() => {
                let mut items: Vec<(&String, &Value)> = checks.iter().collect();
                items.sort_by(|a, b| a.0.cmp(b.0));
                items
                    .iter()
                    .map(|(k, v)| {
                        format!(
                            "{}={}",
                            html_escape(k),
                            if v.as_str() == Some("pass") { "✓" } else { "✗" }
                        )
                    })
                    .collect::<Vec<_>>()
                    .join(" ")
            }
            _ => "not checked yet".to_string(),
        };
        asset_rows += &format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{} active</td><td>{}</td></tr>",
            html_escape(get("id")),
            html_escape(get("type")),
            html_escape(get("target")),
            active,
            chips
        );
    }

    let body = format!(
        "<h1>Control tower</h1>\n<p>Findings: {}</p>\n<h2>Assets</h2>\n<table border=\"1\" cellspacing=\"0\" cellpadding=\"4\">\n<tr><th>id</th><th>type</th><th>target</th><th>engagements</th>\n<th>zero-trust posture</th></tr>\n{}\n</table>\n<h2>Findings</h2>\n<table border=\"1\" cellspacing=\"0\" cellpadding=\"4\">\n<tr><th>severity</th><th>asset</th><th>source</th><th>title</th>\n<th>found</th></tr>\n{}\n</table>",
        if summary.is_empty() {
            "none yet".to_string()
        } else {
            html_escape(&summary)
        },
        asset_rows,
        rows
    );
    let site = base.join("site");
    let _ = std::fs::create_dir_all(&site);
    let page = format!(
        "<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><title>Control tower</title></head><body>\n{body}\n</body></html>\n"
    );
    let index = site.join("index.html");
    let _ = std::fs::write(&index, page);
    println!(
        "dashboard -> {} ({} findings, {} assets)",
        index.display(),
        findings.len(),
        assets.len()
    );
    0
}
