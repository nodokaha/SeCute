//! SeCute newsroom — Rust port of newsroom/newsroom.py.
//!
//! Pipeline: collect -> prompt -> (external LLM) -> save ->
//! approve -> render / post queue. Articles are born with status
//! "draft"; only a human flipping them to "approved" makes them
//! eligible for rendering and posting. The drafting step stays
//! split (prompt / save) and the `draft` subcommand talks to any
//! OpenAI-compatible endpoint configured purely by environment
//! variables; the tool never stores credentials.
//!
//! Unlike the Python original (standard library only), this port
//! uses serde_json, regex and quick-xml: Rust's std has no JSON,
//! regex or XML support, and those three are the smallest crates
//! that cover them faithfully.

use regex::Regex;
use serde_json::{Map, Value};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const JPCERT_RSS: &str = "https://www.jpcert.or.jp/rss/jpcert.rdf";
pub const KEV_URL: &str =
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
pub const KEV_CATALOG: &str =
    "https://www.cisa.gov/known-exploited-vulnerabilities-catalog";
pub const USER_AGENT: &str = "SeCute-newsroom (public security news collector)";

// ---------------------------------------------------------------- time

pub fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y_adj = if m <= 2 { y - 1 } else { y };
    let era = y_adj.div_euclid(400);
    let yoe = y_adj - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 } as i64;
    let doy = (153 * mp + 2) / 5 + (d as i64 - 1);
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

pub fn civil_from_days(z: i64) -> (i64, u32, u32) {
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

pub struct Parts {
    pub y: i64,
    pub mo: u32,
    pub d: u32,
    pub h: u32,
    pub mi: u32,
    pub s: u32,
    pub micros: u32,
}

pub fn parts_from_epoch(epoch: i64, micros: u32) -> Parts {
    let days = epoch.div_euclid(86_400);
    let rem = epoch.rem_euclid(86_400);
    let (y, mo, d) = civil_from_days(days);
    Parts {
        y,
        mo,
        d,
        h: (rem / 3600) as u32,
        mi: ((rem % 3600) / 60) as u32,
        s: (rem % 60) as u32,
        micros,
    }
}

pub fn now_epoch_micros() -> (i64, u32) {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    (dur.as_secs() as i64, dur.subsec_micros())
}

/// Python: datetime.now(timezone.utc).isoformat()
pub fn now_utc_iso() -> String {
    let (epoch, micros) = now_epoch_micros();
    let p = parts_from_epoch(epoch, micros);
    let frac = if p.micros != 0 {
        format!(".{:06}", p.micros)
    } else {
        String::new()
    };
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}{}+00:00",
        p.y, p.mo, p.d, p.h, p.mi, p.s, frac
    )
}

/// Python: datetime.now().astimezone().date().isoformat()
pub fn today_local_iso() -> String {
    let (epoch, _) = now_epoch_micros();
    let p = parts_from_epoch(epoch + local_offset_seconds(), 0);
    format!("{:04}-{:02}-{:02}", p.y, p.mo, p.d)
}

pub fn now_utc_epoch() -> i64 {
    now_epoch_micros().0
}

/// A parsed ISO-8601 date/datetime, keeping the local fields as
/// written plus the UTC epoch for comparisons.
pub struct IsoTime {
    pub epoch: i64,
    pub micros: u32,
    pub offset: Option<i64>,
    pub local: Parts,
    pub date_only: bool,
}

pub fn parse_iso(s: &str) -> Option<IsoTime> {
    let s = s.trim();
    let (date_part, time_part) = match s.find(['T', ' ']) {
        Some(i) => (&s[..i], Some(&s[i + 1..])),
        None => (s, None),
    };
    let mut dp = date_part.split('-');
    let y: i64 = dp.next()?.parse().ok()?;
    let mo: u32 = dp.next()?.parse().ok()?;
    let d: u32 = dp.next()?.parse().ok()?;
    let days = days_from_civil(y, mo, d);
    if time_part.is_none() {
        return Some(IsoTime {
            epoch: days * 86_400,
            micros: 0,
            offset: None,
            local: Parts { y, mo, d, h: 0, mi: 0, s: 0, micros: 0 },
            date_only: true,
        });
    }
    let t = time_part.unwrap();
    let (t_main, offset) = if let Some(stripped) = t.strip_suffix('Z') {
        (stripped, Some(0i64))
    } else if let Some(idx) = t.rfind(['+', '-']) {
        if idx > 0 && t[idx..].len() >= 5 {
            let sign = if t.as_bytes()[idx] == b'-' { -1 } else { 1 };
            let rest = &t[idx + 1..];
            let mut op = rest.split(':');
            let oh: i64 = op.next()?.parse().ok()?;
            let om: i64 = op.next().unwrap_or("0").parse().ok()?;
            (&t[..idx], Some(sign * (oh * 3600 + om * 60)))
        } else {
            (t, None)
        }
    } else {
        (t, None)
    };
    let (t_main, micros) = match t_main.find('.') {
        Some(i) => {
            let frac = &t_main[i + 1..];
            let mut digits: String = frac.chars().take(6).collect();
            while digits.len() < 6 {
                digits.push('0');
            }
            (&t_main[..i], digits.parse().unwrap_or(0))
        }
        None => (t_main, 0),
    };
    let mut tp = t_main.split(':');
    let h: u32 = tp.next()?.parse().ok()?;
    let mi: u32 = tp.next()?.parse().ok()?;
    let sec: u32 = tp.next().unwrap_or("0").parse().ok()?;
    let local_secs = days * 86_400 + h as i64 * 3600 + mi as i64 * 60 + sec as i64;
    Some(IsoTime {
        epoch: local_secs - offset.unwrap_or(0),
        micros,
        offset,
        local: Parts { y, mo, d, h, mi, s: sec, micros },
        date_only: false,
    })
}

impl IsoTime {
    /// Python: aware datetime .isoformat()
    pub fn isoformat(&self) -> String {
        let p = &self.local;
        let frac = if p.micros != 0 {
            format!(".{:06}", p.micros)
        } else {
            String::new()
        };
        match self.offset {
            Some(off) => {
                let sign = if off < 0 { "-" } else { "+" };
                let a = off.abs();
                format!(
                    "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}{}{}{:02}:{:02}",
                    p.y, p.mo, p.d, p.h, p.mi, p.s, frac, sign, a / 3600,
                    (a % 3600) / 60
                )
            }
            None => format!(
                "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}{}",
                p.y, p.mo, p.d, p.h, p.mi, p.s, frac
            ),
        }
    }

    pub fn date_iso(&self) -> String {
        format!(
            "{:04}-{:02}-{:02}",
            self.local.y, self.local.mo, self.local.d
        )
    }
}

// ---------------------------------------------------------------- http

/// Minimal HTTP(S) client with urllib's observable behavior for
/// this tool's needs: UA header, redirects followed on GET,
/// chunked or Content-Length bodies. HTTPS goes through the
/// openssl CLI, as elsewhere in SeCute.
pub fn fetch(url: &str) -> Result<Vec<u8>, String> {
    fetch_inner(url, None, &[], 60, 5)
}

pub fn http_post_json(
    url: &str,
    body: &str,
    headers: &[(String, String)],
    timeout_secs: u64,
) -> Result<Vec<u8>, String> {
    fetch_inner(url, Some(body.as_bytes()), headers, timeout_secs, 0)
}

struct UrlParts {
    scheme: String,
    host: String,
    port: u16,
    path: String,
}

fn parse_url(url: &str) -> Option<UrlParts> {
    let (scheme, rest) = url.split_once("://")?;
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    let (host, port) = match authority.rfind(':') {
        Some(i) if authority[i + 1..].chars().all(|c| c.is_ascii_digit())
            && !authority[i + 1..].is_empty() =>
        {
            (
                authority[..i].to_string(),
                authority[i + 1..].parse().unwrap_or(0),
            )
        }
        _ => (
            authority.to_string(),
            if scheme == "https" { 443 } else { 80 },
        ),
    };
    Some(UrlParts {
        scheme: scheme.to_string(),
        host,
        port,
        path: path.to_string(),
    })
}

fn fetch_inner(
    url: &str,
    body: Option<&[u8]>,
    extra_headers: &[(String, String)],
    timeout_secs: u64,
    redirects_left: u32,
) -> Result<Vec<u8>, String> {
    let parts = parse_url(url).ok_or_else(|| format!("invalid URL: {url}"))?;
    let mut request = Vec::new();
    let method = if body.is_some() { "POST" } else { "GET" };
    request.extend_from_slice(
        format!("{method} {} HTTP/1.1\r\n", parts.path).as_bytes(),
    );
    request.extend_from_slice(format!("Host: {}\r\n", parts.host).as_bytes());
    request.extend_from_slice(format!("User-Agent: {USER_AGENT}\r\n").as_bytes());
    for (k, v) in extra_headers {
        request.extend_from_slice(format!("{k}: {v}\r\n").as_bytes());
    }
    if let Some(b) = body {
        request.extend_from_slice(
            format!("Content-Length: {}\r\n", b.len()).as_bytes(),
        );
    }
    request.extend_from_slice(b"Connection: close\r\n\r\n");
    if let Some(b) = body {
        request.extend_from_slice(b);
    }
    let raw = raw_exchange(&parts, &request, timeout_secs)?;
    let (status, headers, resp_body) = parse_response_bytes(&raw)?;
    if (300..400).contains(&status) && body.is_none() && redirects_left > 0 {
        if let Some(loc) = get_header(&headers, "location") {
            let next = resolve_redirect(url, &parts, loc);
            return fetch_inner(&next, None, extra_headers, timeout_secs,
                               redirects_left - 1);
        }
    }
    if !(200..300).contains(&status) {
        return Err(format!("HTTP Error {status}"));
    }
    Ok(resp_body)
}

fn resolve_redirect(current: &str, parts: &UrlParts, loc: &str) -> String {
    if loc.contains("://") {
        loc.to_string()
    } else if let Some(rest) = loc.strip_prefix('/') {
        format!("{}://{}:{}/{}", parts.scheme, parts.host, parts.port, rest)
    } else {
        let base = current.rsplit('/').next().map(|_| {
            let idx = current.rfind('/').unwrap_or(0);
            &current[..idx + 1]
        });
        format!("{}{}", base.unwrap_or(current), loc)
    }
}

fn get_header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn raw_exchange(
    parts: &UrlParts,
    request: &[u8],
    timeout_secs: u64,
) -> Result<Vec<u8>, String> {
    if parts.scheme == "https" {
        let mut child = Command::new("openssl")
            .args([
                "s_client",
                "-quiet",
                "-verify_return_error",
                "-verify_hostname",
                &parts.host,
                "-connect",
                &format!("{}:{}", parts.host, parts.port),
            ])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .map_err(|e| format!("openssl spawn failed: {e}"))?;
        // Read both pipes concurrently (a 2 MB feed would fill a
        // pipe buffer and deadlock a wait-then-read pattern), and
        // enforce the caller's timeout: Python's urllib raises on
        // timeout=60, while a bare s_client would wait on the OS
        // connect timeout (~minutes) with no way back.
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
        {
            let mut stdin = child.stdin.take().unwrap();
            let _ = stdin.write_all(request);
        }
        let deadline = std::time::Instant::now()
            + Duration::from_secs(timeout_secs);
        let status = loop {
            match child.try_wait() {
                Ok(Some(s)) => break Ok(s),
                Ok(None) => {
                    if std::time::Instant::now() > deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        break Err(format!(
                            "openssl s_client timed out after {timeout_secs}s"
                        ));
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
                Err(e) => break Err(format!("openssl wait failed: {e}")),
            }
        };
        let stdout = t_out.join().unwrap_or_default();
        let stderr = t_err.join().unwrap_or_default();
        let status = status?;
        if status.success() || !stdout.is_empty() {
            Ok(stdout)
        } else {
            Err(format!(
                "openssl s_client failed: {}",
                String::from_utf8_lossy(&stderr).trim()
            ))
        }
    } else {
        let addr = format!("{}:{}", parts.host, parts.port);
        let sock_addr = addr
            .parse::<std::net::SocketAddr>()
            .ok()
            .or_else(|| {
                use std::net::ToSocketAddrs;
                addr.to_socket_addrs().ok()?.next()
            })
            .ok_or_else(|| format!("cannot resolve {addr}"))?;
        let mut stream = TcpStream::connect_timeout(
            &sock_addr,
            Duration::from_secs(timeout_secs.min(10)),
        )
        .map_err(|e| format!("connect failed: {e}"))?;
        stream
            .set_read_timeout(Some(Duration::from_secs(timeout_secs)))
            .ok();
        stream
            .set_write_timeout(Some(Duration::from_secs(timeout_secs)))
            .ok();
        stream
            .write_all(request)
            .map_err(|e| format!("write failed: {e}"))?;
        let mut buf = Vec::new();
        stream
            .read_to_end(&mut buf)
            .map_err(|e| format!("read failed: {e}"))?;
        Ok(buf)
    }
}

fn parse_response_bytes(
    raw: &[u8],
) -> Result<(u32, Vec<(String, String)>, Vec<u8>), String> {
    let text = String::from_utf8_lossy(raw);
    let (head, body) = match text.find("\r\n\r\n") {
        Some(i) => (&text[..i], &text[i + 4..]),
        None => return Err("malformed HTTP response".into()),
    };
    let mut lines = head.lines();
    let status: u32 = lines
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .ok_or("malformed HTTP status line")?;
    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    let body_bytes = body.as_bytes();
    let decoded = if get_header(&headers, "transfer-encoding")
        .map(|v| v.to_lowercase().contains("chunked"))
        .unwrap_or(false)
    {
        dechunk(body_bytes)
    } else if let Some(len) = get_header(&headers, "content-length")
        .and_then(|v| v.parse::<usize>().ok())
    {
        body_bytes[..len.min(body_bytes.len())].to_vec()
    } else {
        body_bytes.to_vec()
    };
    Ok((status, headers, decoded))
}

fn dechunk(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut rest = data;
    loop {
        let line_end = match find_subslice(rest, b"\r\n") {
            Some(i) => i,
            None => break,
        };
        let size_str = String::from_utf8_lossy(&rest[..line_end]).into_owned();
        let size = usize::from_str_radix(size_str.trim().split(';').next().unwrap_or(""), 16)
            .unwrap_or(0);
        if size == 0 {
            break;
        }
        let start = line_end + 2;
        if start + size > rest.len() {
            out.extend_from_slice(&rest[start..]);
            break;
        }
        out.extend_from_slice(&rest[start..start + size]);
        rest = &rest[start + size + 2..];
    }
    out
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|w| w == needle)
}

// ---------------------------------------------------------------- collect

const RSS_NS: &str = "http://purl.org/rss/1.0/";
const DC_NS: &str = "http://purl.org/dc/elements/1.1/";

fn item_map(pairs: Vec<(&str, Value)>) -> Value {
    let mut m = Map::new();
    for (k, v) in pairs {
        m.insert(k.to_string(), v);
    }
    Value::Object(m)
}

/// RSS 1.0: items are siblings of channel, namespaced.
pub fn parse_jpcert_rdf(data: &[u8], since_epoch: i64) -> Result<Vec<Value>, String> {
    use quick_xml::events::Event;
    use quick_xml::reader::Reader;
    let text = String::from_utf8_lossy(data).into_owned();
    let mut reader = Reader::from_str(&text);
    // quick-xml does not trim text by default, matching ElementTree.
    let mut buf = Vec::new();
    // Namespace scope stack: each open element pushes its xmlns map.
    let mut ns_stack: Vec<HashMap<String, String>> = vec![HashMap::new()];
    let mut depth = 0usize;
    let mut items: Vec<Value> = Vec::new();
    // Current item capture state.
    let mut in_item = false;
    let mut item_depth = 0usize;
    let mut fields: HashMap<String, String> = HashMap::new();
    let mut capture: Option<String> = None; // field being captured
    let mut capture_buf = String::new();

    let resolve = |qname: &str,
                   ns_stack: &Vec<HashMap<String, String>>|
     -> (String, String) {
        let (prefix, local) = match qname.split_once(':') {
            Some((p, l)) => (p.to_string(), l.to_string()),
            None => (String::new(), qname.to_string()),
        };
        for scope in ns_stack.iter().rev() {
            if let Some(uri) = scope.get(&prefix) {
                return (uri.clone(), local);
            }
        }
        (String::new(), local)
    };

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => {
                depth += 1;
                let mut scope = ns_stack.last().cloned().unwrap_or_default();
                let qname = String::from_utf8_lossy(e.name().as_ref()).into_owned();
                for attr in e.attributes().flatten() {
                    let key = String::from_utf8_lossy(attr.key.as_ref()).into_owned();
                    let val = String::from_utf8_lossy(&attr.value).into_owned();
                    if key == "xmlns" {
                        scope.insert(String::new(), val);
                    } else if let Some(p) = key.strip_prefix("xmlns:") {
                        scope.insert(p.to_string(), val);
                    }
                }
                ns_stack.push(scope);
                let (uri, local) = resolve(&qname, &ns_stack);
                if depth == 2 && uri == RSS_NS && local == "item" {
                    in_item = true;
                    item_depth = depth;
                    fields.clear();
                } else if in_item && depth == item_depth + 1 {
                    let field = match (uri.as_str(), local.as_str()) {
                        (RSS_NS, "title") => Some("title"),
                        (RSS_NS, "link") => Some("link"),
                        (RSS_NS, "description") => Some("description"),
                        (DC_NS, "date") => Some("date"),
                        _ => None,
                    };
                    if let Some(f) = field {
                        if !fields.contains_key(f) {
                            capture = Some(f.to_string());
                            capture_buf = String::new();
                        }
                    }
                }
            }
            Ok(Event::Text(e)) => {
                if capture.is_some() {
                    if let Ok(s) = e.unescape() {
                        capture_buf.push_str(&s);
                    }
                }
            }
            Ok(Event::CData(e)) => {
                if capture.is_some() {
                    capture_buf.push_str(&String::from_utf8_lossy(&e));
                }
            }
            Ok(Event::End(_)) => {
                if let Some(f) = capture.take() {
                    fields.entry(f).or_insert_with(|| capture_buf.clone());
                    capture_buf = String::new();
                }
                if in_item && depth == item_depth {
                    in_item = false;
                    let date_s = fields.get("date").cloned().unwrap_or_default();
                    if let Some(when) = parse_iso(&date_s.replace('Z', "+00:00")) {
                        if when.offset.is_some() && when.epoch >= since_epoch {
                            items.push(item_map(vec![
                                ("source", Value::String("JPCERT/CC".into())),
                                (
                                    "title",
                                    Value::String(
                                        fields
                                            .get("title")
                                            .map(|s| s.trim().to_string())
                                            .unwrap_or_default(),
                                    ),
                                ),
                                (
                                    "url",
                                    Value::String(
                                        fields
                                            .get("link")
                                            .map(|s| s.trim().to_string())
                                            .unwrap_or_default(),
                                    ),
                                ),
                                (
                                    "published",
                                    Value::String(when.isoformat()),
                                ),
                                (
                                    "summary",
                                    Value::String(
                                        fields
                                            .get("description")
                                            .map(|s| s.trim().to_string())
                                            .unwrap_or_default(),
                                    ),
                                ),
                            ]));
                        }
                    }
                }
                depth -= 1;
                ns_stack.pop();
            }
            Ok(Event::Eof) => break,
            Err(e) => return Err(format!("XML parse error: {e}")),
            _ => {}
        }
        buf.clear();
    }
    Ok(items)
}

pub fn parse_kev(data: &[u8], since_epoch: i64) -> Result<Vec<Value>, String> {
    let feed: Value = serde_json::from_slice(data)
        .map_err(|e| format!("KEV JSON parse error: {e}"))?;
    let mut items = Vec::new();
    for v in feed
        .get("vulnerabilities")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
    {
        let added_s = v
            .get("dateAdded")
            .and_then(Value::as_str)
            .unwrap_or("");
        let added = match parse_iso(added_s) {
            Some(t) => t,
            None => continue,
        };
        // Python: added.replace(tzinfo=timezone.utc) — naive epochs
        // here are already computed as if UTC.
        if added.epoch < since_epoch {
            continue;
        }
        let get = |k: &str| {
            v.get(k)
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string()
        };
        let title = format!(
            "{}: {}",
            v.get("cveID").and_then(Value::as_str).unwrap_or(""),
            v.get("vulnerabilityName")
                .and_then(Value::as_str)
                .unwrap_or("")
        )
        .trim()
        .to_string();
        items.push(item_map(vec![
            ("source", Value::String("CISA KEV".into())),
            ("title", Value::String(title)),
            ("url", Value::String(KEV_CATALOG.into())),
            ("published", Value::String(added.date_iso())),
            ("summary", Value::String(get("shortDescription"))),
            ("action", Value::String(get("requiredAction"))),
        ]));
    }
    Ok(items)
}

/// Python html.unescape, covering numeric references and the
/// common named entities found in the target pages.
pub fn html_unescape(text: &str) -> String {
    let re = Regex::new(r"&(#\d+|#[xX][0-9A-Fa-f]+|[A-Za-z][A-Za-z0-9]+);").unwrap();
    re.replace_all(text, |caps: &regex::Captures| {
        let body = &caps[1];
        if let Some(num) = body.strip_prefix('#') {
            let cp = if let Some(hex) = num.strip_prefix('x').or(num.strip_prefix('X')) {
                u32::from_str_radix(hex, 16).ok()
            } else {
                num.parse::<u32>().ok()
            };
            if let Some(c) = cp.and_then(char::from_u32) {
                return c.to_string();
            }
            return caps[0].to_string();
        }
        match body {
            "amp" => "&".to_string(),
            "lt" => "<".to_string(),
            "gt" => ">".to_string(),
            "quot" => "\"".to_string(),
            "apos" => "'".to_string(),
            "nbsp" => "\u{a0}".to_string(),
            _ => caps[0].to_string(),
        }
    })
    .into_owned()
}

pub fn strip_tags(page: &str) -> String {
    let scripts = Regex::new(r"(?s)<script.*?</script>|<style.*?</style>").unwrap();
    let text = scripts.replace_all(page, " ");
    let tags = Regex::new(r"<[^>]+>").unwrap();
    let text = tags.replace_all(&text, " ");
    let unescaped = html_unescape(&text);
    let ws = Regex::new(r"\s+").unwrap();
    ws.replace_all(&unescaped, " ").trim().to_string()
}

/// Weekly Report pages carry one <a name="N"> section per item.
pub fn extract_section(page: &str, anchor: &str) -> String {
    let chars: Vec<char> = page.chars().collect();
    let needle: Vec<char> = format!("name=\"{anchor}\"").chars().collect();
    let pos = find_chars(&chars, &needle);
    let m_start = match pos {
        Some(p) => p,
        None => return String::new(),
    };
    let gt = chars[m_start..]
        .iter()
        .position(|&c| c == '>')
        .map(|i| m_start + i);
    let rest: Vec<char> = match gt {
        Some(g) => chars[g + 1..].to_vec(),
        None => chars[m_start..].to_vec(),
    };
    // Search for the next <a name="N" anchor in rest[10:].
    let pat_prefix: Vec<char> = "<a name=\"".chars().collect();
    let mut seg_end = rest.len().min(8000);
    if rest.len() > 10 {
        let hay = &rest[10..];
        let mut i = 0;
        while i < hay.len() {
            if hay[i..].starts_with(&pat_prefix) {
                let mut j = i + pat_prefix.len();
                let digits_start = j;
                while j < hay.len() && hay[j].is_ascii_digit() {
                    j += 1;
                }
                if j > digits_start && j < hay.len() && hay[j] == '"' {
                    seg_end = i + 10;
                    break;
                }
            }
            i += 1;
        }
    }
    let seg: String = rest[..seg_end.min(rest.len())].iter().collect();
    let stripped = strip_tags(&seg);
    stripped.chars().take(900).collect()
}

fn find_chars(haystack: &[char], needle: &[char]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    (0..=haystack.len() - needle.len())
        .find(|&i| &haystack[i..i + needle.len()] == needle)
}

/// Fetch each linked Weekly Report page once and replace thin
/// RSS summaries with the item's actual section text.
pub fn enrich_jpcert(items: &mut [Value]) {
    let mut pages: HashMap<String, Option<String>> = HashMap::new();
    for idx in 0..items.len() {
        let (source, url) = {
            let it = &items[idx];
            (
                it.get("source").and_then(Value::as_str).unwrap_or("").to_string(),
                it.get("url").and_then(Value::as_str).unwrap_or("").to_string(),
            )
        };
        if source != "JPCERT/CC" || !url.contains('#') {
            continue;
        }
        let (base, anchor) = match url.split_once('#') {
            Some((b, a)) => (b.to_string(), a.to_string()),
            None => continue,
        };
        if !pages.contains_key(&base) {
            if pages.len() >= 3 {
                continue;
            }
            let fetched = fetch(&base)
                .ok()
                .map(|bytes| String::from_utf8_lossy(&bytes).into_owned());
            pages.insert(base.clone(), fetched);
        }
        if let Some(Some(page)) = pages.get(&base) {
            let section = extract_section(page, &anchor);
            let current_len = items[idx]
                .get("summary")
                .and_then(Value::as_str)
                .map(|s| s.chars().count())
                .unwrap_or(0);
            if section.chars().count() > current_len {
                if let Some(obj) = items[idx].as_object_mut() {
                    obj.insert("summary".into(), Value::String(section));
                }
            }
        }
    }
}

pub fn cmd_collect(base: &Path, hours: i64, out: Option<&Path>) -> i32 {
    let since = now_utc_epoch() - hours * 3600;
    let mut items: Vec<Value> = Vec::new();
    let mut errors: Vec<Value> = Vec::new();
    let feeds: [(&str, &str, bool); 2] = [
        ("JPCERT/CC", JPCERT_RSS, true),
        ("CISA KEV", KEV_URL, false),
    ];
    for (name, url, is_jpcert) in feeds {
        let result = fetch(url).and_then(|data| {
            if is_jpcert {
                parse_jpcert_rdf(&data, since)
            } else {
                parse_kev(&data, since)
            }
        });
        match result {
            Ok(mut got) => items.append(&mut got),
            Err(e) => {
                let mut m = Map::new();
                m.insert("feed".into(), Value::String(name.into()));
                m.insert("error".into(), Value::String(e));
                errors.push(Value::Object(m));
            }
        }
    }
    enrich_jpcert(&mut items);
    items.sort_by(|a, b| {
        let pa = a.get("published").and_then(Value::as_str).unwrap_or("");
        let pb = b.get("published").and_then(Value::as_str).unwrap_or("");
        pb.cmp(pa)
    });
    let out_path: PathBuf = out
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| base.join("work").join("items.json"));
    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            let _ = std::fs::create_dir_all(parent);
        }
    }
    let mut doc = Map::new();
    doc.insert("collected_at".into(), Value::String(now_utc_iso()));
    doc.insert("items".into(), Value::Array(items.clone()));
    doc.insert("errors".into(), Value::Array(errors.clone()));
    let text = serde_json::to_string_pretty(&Value::Object(doc)).unwrap();
    let _ = std::fs::write(&out_path, text);
    println!("collected {} item(s) -> {}", items.len(), out_path.display());
    for e in &errors {
        eprintln!(
            "warning: feed {} failed: {}",
            e["feed"].as_str().unwrap_or(""),
            e["error"].as_str().unwrap_or("")
        );
    }
    0
}

// ---------------------------------------------------------------- prompt

pub const PROMPT_TEMPLATE: &str = r#"あなたは一般向けセキュリティニュースの書き手です。以下の素材だけを
使って、今日のまとめ記事を Markdown で書いてください。

ルール:
- 素材に書かれた事実だけを使う。数字・製品名・バージョンは素材の
  表記をそのまま写す
- 推測や、素材にない背景説明を足さない
- 煽らない。恐怖ではなく「何をすればいいか」を伝える
- 構成: 見出し(#) → 導入2〜3文 → 項目ごとに小見出し(##)で
  「何が起きたか／誰に関係するか／何をすればいいか」→
  最後に「出典」として素材のURLを列挙
- 記事の最後に「（この記事はAIが下書きし、公開前に人間が確認しています）」
  と1行入れる

あわせて、X（旧Twitter）への投稿文も1つ作ってください。
- 140字程度まで。記事の要点と「詳しくは記事で」の一言、出典ではなく
  記事への言及として書く（URLは後から付けるので入れない）
- ハッシュタグは #セキュリティ を1つだけ

出力は必ず次の形式で:
<<<ARTICLE
（記事の Markdown 全文）
ARTICLE>>>
<<<POST
（投稿文）
POST>>>

素材:
{items}
"#;

pub fn build_prompt(items: &[Value]) -> String {
    let mut blocks = Vec::new();
    for (i, it) in items.iter().enumerate() {
        let get = |k: &str| it.get(k).and_then(Value::as_str).unwrap_or("");
        let mut block = format!(
            "[{}] {} / {}\nタイトル: {}\nURL: {}\n概要: {}",
            i + 1,
            get("source"),
            get("published"),
            get("title"),
            get("url"),
            get("summary")
        );
        let action = get("action");
        if !action.is_empty() {
            block += &format!("\n求められる対応: {action}");
        }
        blocks.push(block);
    }
    PROMPT_TEMPLATE.replace("{items}", &blocks.join("\n\n"))
}

pub fn load_items(path: &Path, max_items: usize) -> Result<Vec<Value>, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let doc: Value = serde_json::from_str(&text)
        .map_err(|e| format!("cannot parse {}: {e}", path.display()))?;
    let items = doc
        .get("items")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    Ok(items.into_iter().take(max_items).collect())
}

pub fn cmd_prompt(items_path: &Path, max_items: usize, out: Option<&Path>) -> i32 {
    let items = match load_items(items_path, max_items) {
        Ok(i) => i,
        Err(e) => {
            eprintln!("{e}");
            return 1;
        }
    };
    if items.is_empty() {
        eprintln!("no items collected; nothing to draft");
        return 1;
    }
    let text = build_prompt(&items);
    match out {
        Some(path) => {
            let _ = std::fs::write(path, &text);
            println!("prompt for {} item(s) -> {}", items.len(), path.display());
        }
        None => println!("{text}"),
    }
    0
}

// ---------------------------------------------------------------- draft

pub fn chat_completion(
    base_url: &str,
    model: &str,
    api_key: Option<&str>,
    prompt: &str,
) -> Result<String, String> {
    let url = format!("{}/chat/completions", base_url.trim_end_matches('/'));
    let mut payload = Map::new();
    payload.insert("model".into(), Value::String(model.into()));
    let mut msg = Map::new();
    msg.insert("role".into(), Value::String("user".into()));
    msg.insert("content".into(), Value::String(prompt.into()));
    payload.insert(
        "messages".into(),
        Value::Array(vec![Value::Object(msg)]),
    );
    let body = serde_json::to_string(&Value::Object(payload)).unwrap();
    let mut headers = vec![(
        "Content-Type".to_string(),
        "application/json".to_string(),
    )];
    if let Some(key) = api_key {
        if !key.is_empty() {
            headers.push(("Authorization".to_string(), format!("Bearer {key}")));
        }
    }
    let raw = http_post_json(&url, &body, &headers, 300)?;
    let data: Value = serde_json::from_slice(&raw)
        .map_err(|e| format!("LLM response is not JSON: {e}"))?;
    data.get("choices")
        .and_then(Value::as_array)
        .and_then(|c| c.first())
        .and_then(|c| c.get("message"))
        .and_then(|m| m.get("content"))
        .and_then(Value::as_str)
        .map(|s| s.to_string())
        .ok_or_else(|| "LLM response has no choices[0].message.content".to_string())
}

pub fn cmd_draft(
    base: &Path,
    items_path: &Path,
    max_items: usize,
    out: Option<&Path>,
) -> i32 {
    let base_url = std::env::var("NEWSROOM_LLM_BASE_URL").unwrap_or_default();
    let model = std::env::var("NEWSROOM_LLM_MODEL").unwrap_or_default();
    if base_url.is_empty() || model.is_empty() {
        eprintln!(
            "set NEWSROOM_LLM_BASE_URL and NEWSROOM_LLM_MODEL (any OpenAI-compatible endpoint, including your own)"
        );
        return 1;
    }
    let items = match load_items(items_path, max_items) {
        Ok(i) => i,
        Err(e) => {
            eprintln!("{e}");
            return 1;
        }
    };
    if items.is_empty() {
        eprintln!("no items collected; nothing to draft");
        return 1;
    }
    let api_key = std::env::var("NEWSROOM_LLM_API_KEY").ok();
    let content = match chat_completion(&base_url, &model, api_key.as_deref(),
                                        &build_prompt(&items)) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("draft failed: {e}");
            return 1;
        }
    };
    let out_path: PathBuf = out
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| base.join("work").join("response.txt"));
    if let Some(parent) = out_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::write(&out_path, &content);
    println!("draft response from {model} -> {}", out_path.display());
    0
}

// ---------------------------------------------------------------- save

/// X counts CJK characters as 2.
pub fn weighted_len(text: &str) -> usize {
    text.chars()
        .map(|c| if (c as u32) > 0x2E7F { 2 } else { 1 })
        .sum()
}

pub fn parse_response(text: &str) -> Result<(String, String), String> {
    let art_re = Regex::new(r"(?s)<<<ARTICLE\s*\n(.*?)\nARTICLE>>>").unwrap();
    let post_re = Regex::new(r"(?s)<<<POST\s*\n(.*?)\nPOST>>>").unwrap();
    let art = art_re.captures(text);
    let post = post_re.captures(text);
    match (art, post) {
        (Some(a), Some(p)) => Ok((
            a[1].trim().to_string(),
            p[1].trim().to_string(),
        )),
        _ => Err("response is missing the ARTICLE/POST blocks".into()),
    }
}

pub fn write_article(
    base: &Path,
    date_s: &str,
    article_md: &str,
    post_text: &str,
    items: &[Value],
) -> (PathBuf, PathBuf) {
    let title_re = Regex::new(r"(?m)^#\s+(.+)$").unwrap();
    let title = title_re
        .captures(article_md)
        .map(|c| c[1].trim().to_string())
        .unwrap_or_else(|| "セキュリティニュース".to_string());
    let slug = format!("{date_s}-digest");
    let art_dir = base.join("articles");
    let queue_dir = base.join("queue");
    let _ = std::fs::create_dir_all(&art_dir);
    let _ = std::fs::create_dir_all(&queue_dir);
    let mut sources: Vec<String> = Vec::new();
    for it in items {
        let url = it
            .get("url")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if !sources.contains(&url) {
            sources.push(url);
        }
    }
    let mut front = vec![
        "---".to_string(),
        format!("title: {title}"),
        format!("date: {date_s}"),
        "status: draft".to_string(),
    ];
    for u in &sources {
        front.push(format!("source: {u}"));
    }
    front.push("---".to_string());
    let art_path = art_dir.join(format!("{slug}.md"));
    let _ = std::fs::write(
        &art_path,
        format!("{}\n\n{}\n", front.join("\n"), article_md),
    );
    let wl = weighted_len(post_text);
    let mut post = Map::new();
    post.insert("article".into(), Value::String(format!("{slug}.md")));
    post.insert("status".into(), Value::String("draft".into()));
    post.insert("text".into(), Value::String(post_text.into()));
    post.insert("weighted_length".into(), Value::from(wl));
    post.insert("overlong".into(), Value::Bool(wl > 280));
    let post_path = queue_dir.join(format!("{slug}.post.json"));
    let _ = std::fs::write(
        &post_path,
        serde_json::to_string_pretty(&Value::Object(post)).unwrap(),
    );
    (art_path, post_path)
}

pub fn cmd_save(
    base: &Path,
    response_path: &Path,
    items_path: &Path,
    max_items: usize,
) -> i32 {
    let text = match std::fs::read_to_string(response_path) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("cannot read {}: {e}", response_path.display());
            return 1;
        }
    };
    let (article_md, post_text) = match parse_response(&text) {
        Ok(pair) => pair,
        Err(e) => {
            eprintln!("{e}");
            return 1;
        }
    };
    let items = match load_items(items_path, max_items) {
        Ok(i) => i,
        Err(e) => {
            eprintln!("{e}");
            return 1;
        }
    };
    let date_s = today_local_iso();
    let (art_path, post_path) = write_article(base, &date_s, &article_md,
                                              &post_text, &items);
    println!("article (draft) -> {}", art_path.display());
    println!("post    (draft) -> {}", post_path.display());
    if let Ok(post_text) = std::fs::read_to_string(&post_path) {
        if let Ok(post) = serde_json::from_str::<Value>(&post_text) {
            if post["overlong"].as_bool() == Some(true) {
                eprintln!("warning: post exceeds 280 weighted characters");
            }
        }
    }
    0
}

// ---------------------------------------------------------------- articles

/// Parse a front-matter article file into ordered metadata + body.
/// Returns a JSON object mirroring the Python dict: front-matter
/// keys in file order (source accumulates into an array), then
/// "body" and "slug".
pub fn read_article(path: &Path) -> Value {
    let text = std::fs::read_to_string(path).unwrap_or_default();
    let mut meta = Map::new();
    meta.insert("source".into(), Value::Array(vec![]));
    let mut body = text.clone();
    if let Some(rest) = text.strip_prefix("---\n") {
        // Python: head, _, body = rest.partition("\n---\n") — with
        // no separator, head is the whole rest and body is "".
        let (head, body_after) = match rest.find("\n---\n") {
            Some(idx) => (&rest[..idx], rest[idx + 5..].to_string()),
            None => (rest, String::new()),
        };
        body = body_after;
        {
            for line in head.lines() {
                let (key, value) = match line.split_once(": ") {
                    Some((k, v)) => (k.to_string(), v.to_string()),
                    None => (line.to_string(), String::new()),
                };
                if key == "source" {
                    if let Some(arr) = meta
                        .get_mut("source")
                        .and_then(Value::as_array_mut)
                    {
                        arr.push(Value::String(value));
                    }
                } else {
                    meta.insert(key, Value::String(value));
                }
            }
        }
    }
    meta.insert(
        "body".into(),
        Value::String(body.trim().to_string()),
    );
    let slug = path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    meta.insert("slug".into(), Value::String(slug));
    Value::Object(meta)
}

pub fn cmd_approve(base: &Path, article: &str) -> i32 {
    let path = base.join("articles").join(article);
    let meta = read_article(&path);
    let status = meta.get("status").and_then(Value::as_str);
    if status != Some("draft") {
        eprintln!(
            "article is {}, not draft",
            status.unwrap_or("None")
        );
        return 1;
    }
    let text = std::fs::read_to_string(&path).unwrap_or_default();
    let _ = std::fs::write(&path, text.replacen("status: draft", "status: approved", 1));
    let stem = Path::new(article)
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let post_path = base.join("queue").join(format!("{stem}.post.json"));
    if post_path.exists() {
        if let Ok(post) = serde_json::from_str::<Value>(
            &std::fs::read_to_string(&post_path).unwrap_or_default(),
        ) {
            let mut post = post;
            if let Some(obj) = post.as_object_mut() {
                obj.insert("status".into(), Value::String("approved".into()));
            }
            let _ = std::fs::write(
                &post_path,
                serde_json::to_string_pretty(&post).unwrap(),
            );
        }
    }
    println!("approved: {article}");
    0
}

// ---------------------------------------------------------------- render

/// Python html.escape (quote=True).
pub fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#x27;")
}

pub fn md_to_html(md: &str) -> String {
    let link_re = Regex::new(r"\[([^\]]+)\]\((https?://[^)]+)\)").unwrap();
    let bold_re = Regex::new(r"\*\*([^*]+)\*\*").unwrap();
    let code_re = Regex::new(r"`([^`]+)`").unwrap();
    let mut out: Vec<String> = Vec::new();
    let mut in_list = false;
    for raw in md.lines() {
        let line = raw.trim_end();
        if line.starts_with("```") {
            continue;
        }
        if line.trim().is_empty() {
            if in_list {
                out.push("</ul>".into());
                in_list = false;
            }
            continue;
        }
        let mut esc = html_escape(line);
        esc = link_re
            .replace_all(&esc, "<a href=\"$2\">$1</a>")
            .into_owned();
        esc = bold_re.replace_all(&esc, "<strong>$1</strong>").into_owned();
        esc = code_re.replace_all(&esc, "<code>$1</code>").into_owned();
        let skip = |s: &str, n: usize| -> String {
            s.chars().skip(n).collect()
        };
        if line.starts_with("### ") {
            out.push(format!("<h3>{}</h3>", skip(&esc, 4)));
        } else if line.starts_with("## ") {
            out.push(format!("<h2>{}</h2>", skip(&esc, 3)));
        } else if line.starts_with("# ") {
            out.push(format!("<h1>{}</h1>", skip(&esc, 2)));
        } else if line.starts_with("- ") {
            if !in_list {
                out.push("<ul>".into());
                in_list = true;
            }
            out.push(format!("<li>{}</li>", skip(&esc, 2)));
        } else {
            out.push(format!("<p>{esc}</p>"));
        }
    }
    if in_list {
        out.push("</ul>".into());
    }
    out.join("\n")
}

pub const PAGE: &str = "<!DOCTYPE html>\n<html lang=\"ja\"><head><meta charset=\"utf-8\">\n<title>{title}</title></head><body>\n{body}\n</body></html>\n";

pub fn render_page(title: &str, body: &str) -> String {
    // Python str.format substitutes template slots only; values
    // are inserted verbatim even if they contain "{title}" etc.
    match PAGE.split_once("{body}") {
        Some((head, tail)) => {
            format!("{}{}{}", head.replace("{title}", title), body, tail)
        }
        None => PAGE.replace("{title}", title),
    }
}

pub fn cmd_render(base: &Path) -> i32 {
    let art_dir = base.join("articles");
    let site_dir = base.join("site");
    let _ = std::fs::create_dir_all(&site_dir);
    let mut names: Vec<String> = Vec::new();
    if let Ok(rd) = std::fs::read_dir(&art_dir) {
        for entry in rd.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.ends_with(".md") {
                names.push(name);
            }
        }
    }
    names.sort();
    let mut approved: Vec<Value> = Vec::new();
    for name in &names {
        let meta = read_article(&art_dir.join(name));
        let status = meta.get("status").and_then(Value::as_str);
        if status != Some("approved") {
            println!("skip (status={}): {}", status.unwrap_or("None"), name);
            continue;
        }
        let title = meta.get("title").and_then(Value::as_str).unwrap_or("");
        let body = meta.get("body").and_then(Value::as_str).unwrap_or("");
        let slug = meta.get("slug").and_then(Value::as_str).unwrap_or("");
        let page = render_page(&html_escape(title), &md_to_html(body));
        let _ = std::fs::write(site_dir.join(format!("{slug}.html")), page);
        approved.push(meta);
    }
    let items_html: Vec<String> = approved
        .iter()
        .rev()
        .map(|m| {
            format!(
                "<li><a href=\"{}.html\">{}</a>（{}）</li>",
                m.get("slug").and_then(Value::as_str).unwrap_or(""),
                html_escape(m.get("title").and_then(Value::as_str).unwrap_or("")),
                html_escape(m.get("date").and_then(Value::as_str).unwrap_or(""))
            )
        })
        .collect();
    let index = render_page(
        "セキュリティニュース",
        &format!(
            "<h1>セキュリティニュース</h1>\n<ul>\n{}\n</ul>",
            items_html.join("\n")
        ),
    );
    let _ = std::fs::write(site_dir.join("index.html"), index);
    println!(
        "rendered {} approved article(s) -> {}",
        approved.len(),
        site_dir.display()
    );
    0
}
