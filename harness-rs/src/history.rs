//! Project-local execution history (Phase 1 of
//! docs/plan-agent-telemetry.md).
//!
//! Every seccheck execution (run / fix / triage) is recorded as a
//! session in `.secute/events.sqlite` under the operator's project
//! directory, with one action event per tool and one coverage
//! event per ecosystem. The store answers cross-run questions a
//! single report.json cannot: which tool keeps failing the same
//! way, which coverage gaps recur, what happened in a past run.
//!
//! Boundaries, deliberately stricter than a general agent
//! telemetry log:
//! - Finding bodies are never stored. Only counts, statuses and
//!   short detail strings, so secrets a scanner found do not get
//!   a second home here.
//! - The target is identified by a hash of its path, not the
//!   path itself.
//! - `.secute/` is added to .gitignore; the database file is
//!   mode 600; a symlinked store directory or database is
//!   refused rather than followed.
//! - Records are the operator's: `purge` deletes by session or
//!   by date. Absence of a record is not proof nothing happened;
//!   doctor and summary output say so.

use rusqlite::{params, Connection};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

pub const STORE_DIR: &str = ".secute";
pub const DB_FILE: &str = "events.sqlite";

fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

fn is_symlink(p: &Path) -> bool {
    std::fs::symlink_metadata(p)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
}

pub fn store_dir(project: &Path) -> PathBuf {
    project.join(STORE_DIR)
}

pub fn db_path(project: &Path) -> PathBuf {
    store_dir(project).join(DB_FILE)
}

/// Create the store directory and database if needed, add
/// `.secute/` to .gitignore when the project is a git work tree,
/// and return the database path. Refuses symlinked paths.
pub fn init(project: &Path) -> Result<PathBuf, String> {
    let dir = store_dir(project);
    if is_symlink(&dir) {
        return Err(format!("refusing symlinked store directory: {}", dir.display()));
    }
    std::fs::create_dir_all(&dir)
        .map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
    }
    let db = db_path(project);
    if is_symlink(&db) {
        return Err(format!("refusing symlinked database: {}", db.display()));
    }
    let conn = open_conn(&db)?;
    create_schema(&conn)?;
    drop(conn);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&db, std::fs::Permissions::from_mode(0o600));
    }
    ensure_gitignore(project);
    Ok(db)
}

fn ensure_gitignore(project: &Path) {
    if !project.join(".git").exists() {
        return;
    }
    let gi = project.join(".gitignore");
    let current = std::fs::read_to_string(&gi).unwrap_or_default();
    if current.lines().any(|l| l.trim() == ".secute/" || l.trim() == ".secute") {
        return;
    }
    let mut next = current;
    if !next.is_empty() && !next.ends_with('\n') {
        next.push('\n');
    }
    next.push_str(".secute/\n");
    let _ = std::fs::write(&gi, next);
}

fn open_conn(db: &Path) -> Result<Connection, String> {
    Connection::open(db).map_err(|e| format!("cannot open {}: {e}", db.display()))
}

fn create_schema(conn: &Connection) -> Result<(), String> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS sessions (
            session_id TEXT PRIMARY KEY,
            started_at TEXT NOT NULL,
            ended_at TEXT,
            command TEXT NOT NULL,
            profile TEXT,
            target_id TEXT NOT NULL,
            overall TEXT,
            findings INTEGER,
            report_ref TEXT,
            report_sha256 TEXT
        );
        CREATE TABLE IF NOT EXISTS events (
            event_id INTEGER PRIMARY KEY AUTOINCREMENT,
            session_id TEXT NOT NULL REFERENCES sessions(session_id),
            seq INTEGER NOT NULL,
            ts TEXT NOT NULL,
            kind TEXT NOT NULL,
            tool TEXT,
            status TEXT,
            detail TEXT
        );
        CREATE INDEX IF NOT EXISTS events_session_seq
            ON events(session_id, seq);
        CREATE INDEX IF NOT EXISTS events_kind_status
            ON events(kind, status);",
    )
    .map_err(|e| format!("cannot create schema: {e}"))
}

fn open_existing(project: &Path) -> Result<Connection, String> {
    let db = db_path(project);
    if is_symlink(&store_dir(project)) || is_symlink(&db) {
        return Err("refusing symlinked history store".into());
    }
    if !db.exists() {
        return Err(format!(
            "no history store at {} (run a scan or `seccheck history init`)",
            db.display()
        ));
    }
    open_conn(&db)
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let cut: String = s.chars().take(max).collect();
        format!("{cut}...")
    }
}

/// Record one finished seccheck execution. `report` is the same
/// value written to report.json / fix-report.json /
/// triage-report.json; only counts and statuses are extracted.
pub fn record_report(
    project: &Path,
    command: &str,
    profile: Option<&str>,
    target: &Path,
    report: &Value,
    report_path: &Path,
) -> Result<String, String> {
    let db = init(project)?;
    let mut conn = open_conn(&db)?;
    let now = crate::now_iso_seconds();
    let report_sha = std::fs::read(report_path)
        .map(|b| sha256_hex(&b))
        .unwrap_or_default();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seed = format!(
        "{}:{}:{}:{}:{}",
        now,
        nanos,
        std::process::id(),
        command,
        report_sha
    );
    let session_id = sha256_hex(seed.as_bytes())[..32].to_string();
    let target_id = sha256_hex(target.to_string_lossy().as_bytes());
    let overall = report["status"]
        .as_str()
        .or_else(|| report["overall"].as_str())
        .unwrap_or("unknown")
        .to_string();
    let findings = report["summary"]["total_findings"]
        .as_u64()
        .or_else(|| report["summary"]["total"].as_u64())
        .or_else(|| report["findings"].as_array().map(|a| a.len() as u64))
        .unwrap_or(0) as i64;

    let tx = conn
        .transaction()
        .map_err(|e| format!("cannot start transaction: {e}"))?;
    tx.execute(
        "INSERT INTO sessions (session_id, started_at, ended_at, command,
         profile, target_id, overall, findings, report_ref, report_sha256)
         VALUES (?1, ?2, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            session_id,
            now,
            command,
            profile,
            target_id,
            overall,
            findings,
            report_path.to_string_lossy(),
            report_sha,
        ],
    )
    .map_err(|e| format!("cannot record session: {e}"))?;

    let mut seq = 0i64;
    let mut insert = |kind: &str,
                      tool: Option<&str>,
                      status: Option<&str>,
                      detail: &str|
     -> Result<(), String> {
        seq += 1;
        tx.execute(
            "INSERT INTO events (session_id, seq, ts, kind, tool, status, detail)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![session_id, seq, now, kind, tool, status, detail],
        )
        .map_err(|e| format!("cannot record event: {e}"))?;
        Ok(())
    };

    insert(
        "session.started",
        None,
        None,
        &format!("command={command} profile={}", profile.unwrap_or("-")),
    )?;

    // Scanner tools (run / bin reports).
    if let Some(tools) = report["tools"].as_object() {
        for (tool, data) in tools {
            let status = data["status"].as_str().unwrap_or("unknown");
            let count = data["findings"].as_array().map(|a| a.len()).unwrap_or(0);
            let detail = data["detail"].as_str().unwrap_or("");
            insert(
                "action.result",
                Some(tool),
                Some(status),
                &truncate(&format!("findings={count} {detail}"), 240),
            )?;
        }
    }
    // Fix actions (fix-report.json).
    if let Some(actions) = report["actions"].as_array() {
        for a in actions {
            let tool = a["kind"].as_str().unwrap_or("fix");
            let status = a["status"].as_str().unwrap_or("unknown");
            let id = a["id"].as_str().unwrap_or("");
            let package = a["package"].as_str().unwrap_or("");
            insert(
                "action.result",
                Some(tool),
                Some(status),
                &truncate(&format!("id={id} package={package}"), 240),
            )?;
        }
    }
    // Triage entries (triage-report.json): verdicts are the
    // action results; evidence text is not stored.
    if let Some(entries) = report["entries"].as_array() {
        for e in entries {
            let tool = e["tool"].as_str().unwrap_or("triage");
            let status = e["verdict"].as_str().unwrap_or("unknown");
            let id = e["id"].as_str().unwrap_or("");
            let package = e["package"].as_str().unwrap_or("");
            insert(
                "action.result",
                Some(tool),
                Some(status),
                &truncate(&format!("id={id} package={package}"), 240),
            )?;
        }
    }
    // Coverage per ecosystem, with the reason kept attached so a
    // recurring gap can be searched by its reason.
    if let Some(coverage) = report["coverage"].as_object() {
        for (eco, data) in coverage {
            if let Some(status) = data["status"].as_str() {
                let reason = data["reason"].as_str().unwrap_or("");
                let unresolved = data["unresolved"]
                    .as_array()
                    .map(|a| a.len())
                    .unwrap_or(0);
                insert(
                    "coverage",
                    Some(eco),
                    Some(status),
                    &truncate(&format!("unresolved={unresolved} {reason}"), 240),
                )?;
            }
        }
    }

    insert(
        "session.ended",
        None,
        Some(&overall),
        &format!("findings={findings}"),
    )?;
    tx.commit()
        .map_err(|e| format!("cannot commit history: {e}"))?;
    Ok(session_id)
}

#[derive(Debug)]
pub struct SessionRow {
    pub session_id: String,
    pub started_at: String,
    pub command: String,
    pub profile: Option<String>,
    pub overall: Option<String>,
    pub findings: Option<i64>,
    pub events: i64,
}

pub fn sessions(project: &Path, limit: usize) -> Result<Vec<SessionRow>, String> {
    let conn = open_existing(project)?;
    let mut stmt = conn
        .prepare(
            "SELECT s.session_id, s.started_at, s.command, s.profile,
                    s.overall, s.findings, COUNT(e.event_id)
             FROM sessions s LEFT JOIN events e
               ON e.session_id = s.session_id
             GROUP BY s.session_id
             ORDER BY s.started_at DESC, s.rowid DESC LIMIT ?1",
        )
        .map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map(params![limit as i64], |r| {
            Ok(SessionRow {
                session_id: r.get(0)?,
                started_at: r.get(1)?,
                command: r.get(2)?,
                profile: r.get(3)?,
                overall: r.get(4)?,
                findings: r.get(5)?,
                events: r.get(6)?,
            })
        })
        .map_err(|e| e.to_string())?;
    rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())
}

#[derive(Debug)]
pub struct EventRow {
    pub seq: i64,
    pub ts: String,
    pub kind: String,
    pub tool: Option<String>,
    pub status: Option<String>,
    pub detail: Option<String>,
    pub session_id: String,
}

pub fn timeline(project: &Path, session_id: &str) -> Result<Vec<EventRow>, String> {
    let conn = open_existing(project)?;
    let mut stmt = conn
        .prepare(
            "SELECT seq, ts, kind, tool, status, detail, session_id
             FROM events WHERE session_id LIKE ?1 || '%'
             ORDER BY session_id, seq",
        )
        .map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map(params![session_id], |r| {
            Ok(EventRow {
                seq: r.get(0)?,
                ts: r.get(1)?,
                kind: r.get(2)?,
                tool: r.get(3)?,
                status: r.get(4)?,
                detail: r.get(5)?,
                session_id: r.get(6)?,
            })
        })
        .map_err(|e| e.to_string())?;
    rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())
}

/// Tool actions across sessions, newest first. `search` matches
/// tool, status and detail text; `status` filters exactly.
pub fn actions(
    project: &Path,
    search: Option<&str>,
    status: Option<&str>,
    limit: usize,
) -> Result<Vec<EventRow>, String> {
    let conn = open_existing(project)?;
    let mut stmt = conn
        .prepare(
            "SELECT seq, ts, kind, tool, status, detail, session_id
             FROM events
             WHERE kind = 'action.result'
               AND (?1 IS NULL OR status = ?1)
               AND (?2 IS NULL
                    OR instr(lower(coalesce(tool,'')), lower(?2)) > 0
                    OR instr(lower(coalesce(status,'')), lower(?2)) > 0
                    OR instr(lower(coalesce(detail,'')), lower(?2)) > 0)
             ORDER BY event_id DESC LIMIT ?3",
        )
        .map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map(params![status, search, limit as i64], |r| {
            Ok(EventRow {
                seq: r.get(0)?,
                ts: r.get(1)?,
                kind: r.get(2)?,
                tool: r.get(3)?,
                status: r.get(4)?,
                detail: r.get(5)?,
                session_id: r.get(6)?,
            })
        })
        .map_err(|e| e.to_string())?;
    rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())
}

pub fn doctor(project: &Path) -> Result<Vec<String>, String> {
    let db = db_path(project);
    let mut lines = vec![format!("store: {}", db.display())];
    if !db.exists() {
        lines.push("status: not initialized".into());
        return Ok(lines);
    }
    if is_symlink(&store_dir(project)) || is_symlink(&db) {
        lines.push("status: REFUSED (symlinked store)".into());
        return Ok(lines);
    }
    let conn = open_conn(&db)?;
    let integrity: String = conn
        .query_row("PRAGMA integrity_check", [], |r| r.get(0))
        .unwrap_or_else(|_| "unknown".into());
    lines.push(format!("integrity: {integrity}"));
    let sessions: i64 = conn
        .query_row("SELECT COUNT(*) FROM sessions", [], |r| r.get(0))
        .unwrap_or(0);
    let events: i64 = conn
        .query_row("SELECT COUNT(*) FROM events", [], |r| r.get(0))
        .unwrap_or(0);
    lines.push(format!("sessions: {sessions}  events: {events}"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(m) = std::fs::metadata(&db) {
            lines.push(format!("db permissions: {:o}", m.permissions().mode() & 0o777));
        }
    }
    let gi = std::fs::read_to_string(project.join(".gitignore")).unwrap_or_default();
    let ignored = gi.lines().any(|l| l.trim() == ".secute/" || l.trim() == ".secute");
    lines.push(format!(
        "gitignore: {}",
        if ignored { ".secute/ ignored" } else { ".secute/ NOT ignored" }
    ));
    lines.push(
        "coverage: seccheck executions and agent events reported through \
         hooks; subprocess file/network activity is not visible, hook \
         configuration is not proof of recording, and a missing record \
         is not proof nothing happened"
            .into(),
    );
    Ok(lines)
}

/// Delete sessions (and their events) by id prefix or by start
/// date (`before`, ISO date/datetime string comparison).
/// Returns the number of sessions removed.
pub fn purge(
    project: &Path,
    before: Option<&str>,
    session: Option<&str>,
) -> Result<usize, String> {
    let mut conn = open_existing(project)?;
    let tx = conn
        .transaction()
        .map_err(|e| format!("cannot start transaction: {e}"))?;
    let ids: Vec<String> = {
        let mut stmt = tx
            .prepare(
                "SELECT session_id FROM sessions
                 WHERE (?1 IS NULL OR started_at < ?1)
                   AND (?2 IS NULL OR session_id LIKE ?2 || '%')",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![before, session], |r| r.get::<_, String>(0))
            .map_err(|e| e.to_string())?;
        rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?
    };
    for id in &ids {
        tx.execute("DELETE FROM events WHERE session_id = ?1", params![id])
            .map_err(|e| e.to_string())?;
        tx.execute("DELETE FROM sessions WHERE session_id = ?1", params![id])
            .map_err(|e| e.to_string())?;
    }
    tx.commit().map_err(|e| e.to_string())?;
    Ok(ids.len())
}

/// Recording is on unless SECUTE_HISTORY=off or the caller
/// passes --no-history.
pub fn enabled_by_env() -> bool {
    std::env::var("SECUTE_HISTORY")
        .map(|v| v != "off" && v != "0")
        .unwrap_or(true)
}

// ----------------------------------------------------------------
// Phase 2: agent session ingest (docs/plan-agent-telemetry.md).
//
// A BYO AI agent's session is recorded into the same store as
// seccheck's own executions, via `seccheck history ingest`
// (generic JSON) or generated Codex hooks. The boundaries are
// stricter than a general telemetry log:
// - Prompt bodies are not stored by default: length and hash
//   only. `--record-raw` is the explicit opt-in.
// - Tool arguments and results pass through `redact`, which
//   replaces secret-looking values with a hash and length.
// - Coverage is what the agent reported through its hooks.
//   Subprocess file/network activity is not visible, and doctor
//   says so; a missing record proves nothing.

/// Replace secret-looking values with `[redacted sha256:… len=N]`.
/// Hand-rolled on purpose: the crate stays free of a regex
/// dependency, and the patterns are the ones that actually show
/// up in tool arguments (key=value, Bearer, known token
/// prefixes, private-key blocks, long opaque tokens).
pub fn redact(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        // URL userinfo: scheme://user:password@host. The password
        // sits between the first ':' after "://" and the '@'.
        if text[i..].starts_with("://") {
            let rest = &text[i + 3..];
            let authority_end = rest
                .find(|c: char| c == '/' || c == '?' || c == '#' || c.is_whitespace())
                .unwrap_or(rest.len());
            let authority = &rest[..authority_end];
            if let Some(at) = authority.rfind('@') {
                if let Some(colon) = authority[..at].find(':') {
                    let pw_start = i + 3 + colon + 1;
                    let pw_end = i + 3 + at;
                    if pw_end > pw_start {
                        out.push_str(&text[i..pw_start]);
                        out.push_str(&redacted_marker(&text[pw_start..pw_end]));
                        i = pw_end;
                        continue;
                    }
                }
            }
        }
        // Private-key block: swallow through the END marker.
        if text[i..].starts_with("-----BEGIN") && text[i..].contains("PRIVATE KEY-----") {
            let end = text[i..]
                .find("-----END")
                .and_then(|e| text[i + e..].find("-----").map(|f| i + e + f + 5))
                .unwrap_or(text.len());
            out.push_str(&redacted_marker(&text[i..end]));
            i = end;
            continue;
        }
        // Bearer / Basic credentials.
        if (text[i..].starts_with("Bearer ")
            || text[i..].starts_with("bearer ")
            || text[i..].starts_with("Basic ")
            || text[i..].starts_with("basic "))
            && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric())
        {
            let start = i + text[i..].find(' ').unwrap() + 1;
            let mut end = start;
            while end < bytes.len() && is_token_byte(bytes[end]) {
                end += 1;
            }
            out.push_str(&text[i..start]);
            if end > start {
                out.push_str(&redacted_marker(&text[start..end]));
            }
            i = end;
            continue;
        }
        // key=value / key: value with a secret-looking key.
        if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
            let mut kend = i;
            while kend < bytes.len()
                && (bytes[kend].is_ascii_alphanumeric() || bytes[kend] == b'_' || bytes[kend] == b'-')
            {
                kend += 1;
            }
            let key = &text[i..kend];
            let mut j = kend;
            while j < bytes.len() && (bytes[j] == b' ' || bytes[j] == b'\t') {
                j += 1;
            }
            // key=value / key: value, plus the CLI flag form
            // --password value (space-separated, no '=').
            let flag_form = i >= 2 && &text[i - 2..i] == "--" && j > kend;
            if j < bytes.len()
                && ((bytes[j] == b'=' || bytes[j] == b':') || flag_form)
                && is_secret_key(key)
            {
                let mut vstart = if flag_form && bytes[j] != b'=' && bytes[j] != b':' {
                    j
                } else {
                    j + 1
                };
                while vstart < bytes.len() && (bytes[vstart] == b' ' || bytes[vstart] == b'\t') {
                    vstart += 1;
                }
                let quote = if vstart < bytes.len()
                    && (bytes[vstart] == b'"' || bytes[vstart] == b'\'')
                {
                    Some(bytes[vstart])
                } else {
                    None
                };
                if quote.is_some() {
                    vstart += 1;
                }
                let mut vend = vstart;
                while vend < bytes.len() {
                    let b = bytes[vend];
                    if let Some(q) = quote {
                        if b == q {
                            break;
                        }
                    } else if b == b' ' || b == b'\t' || b == b'\n' || b == b','
                        || b == b';' || b == b'"' || b == b'\'' || b == b'}' || b == b']'
                    {
                        break;
                    }
                    vend += 1;
                }
                if vend > vstart {
                    let word = &text[vstart..vend];
                    if word.eq_ignore_ascii_case("bearer")
                        || word.eq_ignore_ascii_case("basic")
                    {
                        let mut tstart = vend;
                        while tstart < bytes.len() && bytes[tstart] == b' ' {
                            tstart += 1;
                        }
                        let mut tend = tstart;
                        while tend < bytes.len() && is_token_byte(bytes[tend]) {
                            tend += 1;
                        }
                        if tend > tstart {
                            out.push_str(&text[i..tstart]);
                            out.push_str(&redacted_marker(&text[tstart..tend]));
                            i = tend;
                            continue;
                        }
                    }
                    out.push_str(&text[i..vstart]);
                    out.push_str(&redacted_marker(word));
                    i = vend;
                    continue;
                }
            }
            // Known token prefixes and long opaque tokens, checked
            // at token boundaries.
            let mut tend = i;
            while tend < bytes.len() && is_token_byte(bytes[tend]) {
                tend += 1;
            }
            let token = &text[i..tend];
            if is_secret_token(token) {
                out.push_str(&redacted_marker(token));
            } else {
                out.push_str(token);
            }
            i = tend;
            continue;
        }
        // Copy one UTF-8 char.
        let ch_len = utf8_len(bytes[i]);
        out.push_str(&text[i..(i + ch_len).min(text.len())]);
        i += ch_len;
    }
    out
}

fn redacted_marker(secret: &str) -> String {
    format!(
        "[redacted sha256:{} len={}]",
        &sha256_hex(secret.as_bytes())[..8],
        secret.len()
    )
}

fn is_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'+' | b'/' | b'=')
}

fn utf8_len(b: u8) -> usize {
    if b < 0x80 {
        1
    } else if b >> 5 == 0b110 {
        2
    } else if b >> 4 == 0b1110 {
        3
    } else {
        4
    }
}

fn is_secret_key(key: &str) -> bool {
    let k = key.to_ascii_lowercase();
    [
        "password", "passwd", "secret", "token", "api_key", "apikey",
        "api-key", "auth", "credential", "private_key", "access_key",
        "client_secret", "session_key",
    ]
    .iter()
    .any(|s| k.contains(s))
}

fn is_secret_token(token: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "sk-",
        "sk-ant-", "xoxb-", "xoxp-", "xoxa-", "xoxr-", "xoxs-",
        "glpat-", "AKIA", "ASIA",
    ];
    if PREFIXES.iter().any(|p| token.starts_with(p)) && token.len() >= 12 {
        return true;
    }
    // Long opaque token: 40+ chars, mixed letters and digits, no
    // path or sentence punctuation. Hashes of 32 hex chars (our
    // own session ids) stay readable.
    token.len() >= 40
        && token.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        && token.bytes().any(|b| b.is_ascii_digit())
        && token.bytes().any(|b| b.is_ascii_alphabetic())
}

/// One normalized agent event, ready to store.
pub struct AgentEvent {
    pub session_id: String,
    pub agent: String,
    pub kind: String,
    pub tool: Option<String>,
    pub status: Option<String>,
    pub detail: String,
    pub cwd: Option<String>,
    pub ends_session: bool,
}

fn summarize(value: &Value) -> String {
    match value {
        Value::Null => String::new(),
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// Normalize a generic ingest payload:
/// `{session_id, agent?, kind, tool?, status?, detail?, prompt?, cwd?}`.
pub fn normalize_generic(payload: &Value, record_raw: bool) -> Result<AgentEvent, String> {
    let kind = payload["kind"]
        .as_str()
        .ok_or("ingest payload needs a string \"kind\"")?
        .to_string();
    let session_id = payload["session_id"]
        .as_str()
        .map(|s| s.to_string())
        .unwrap_or_else(|| {
            sha256_hex(format!("{}:{}", crate::now_iso_seconds(), std::process::id()).as_bytes())
                [..32]
                .to_string()
        });
    let mut detail = payload["detail"].as_str().unwrap_or("").to_string();
    if let Some(prompt) = payload["prompt"].as_str() {
        detail = if record_raw {
            truncate(prompt, 2000)
        } else {
            format!(
                "prompt_len={} prompt_sha256={}",
                prompt.len(),
                &sha256_hex(prompt.as_bytes())[..16]
            )
        };
    } else if !record_raw {
        detail = redact(&detail);
    }
    Ok(AgentEvent {
        session_id,
        agent: payload["agent"].as_str().unwrap_or("generic").to_string(),
        ends_session: kind == "session.ended",
        kind,
        tool: payload["tool"].as_str().map(|s| s.to_string()),
        status: payload["status"].as_str().map(|s| s.to_string()),
        detail: truncate(&detail, 500),
        cwd: payload["cwd"].as_str().map(|s| s.to_string()),
    })
}

/// Normalize a Codex hook payload (`hook_event_name`, `session_id`,
/// `tool_name`, `tool_input`, `tool_response`, `prompt`, `cwd`).
pub fn normalize_codex(payload: &Value, record_raw: bool) -> Result<AgentEvent, String> {
    let event = payload["hook_event_name"]
        .as_str()
        .ok_or("codex hook payload needs \"hook_event_name\"")?;
    let session_id = payload["session_id"]
        .as_str()
        .or_else(|| payload["thread_id"].as_str())
        .ok_or("codex hook payload needs \"session_id\"")?
        .to_string();
    let tool = payload["tool_name"].as_str().map(|s| s.to_string());
    let (kind, status, detail, ends_session) = match event {
        "SessionStart" => (
            "session.started",
            None,
            format!("source={}", payload["source"].as_str().unwrap_or("-")),
            false,
        ),
        "SessionEnd" => ("session.ended", None, String::new(), true),
        "UserPromptSubmit" => {
            let prompt = payload["prompt"].as_str().unwrap_or("");
            let detail = if record_raw {
                truncate(prompt, 2000)
            } else {
                format!(
                    "prompt_len={} prompt_sha256={}",
                    prompt.len(),
                    &sha256_hex(prompt.as_bytes())[..16]
                )
            };
            ("prompt.submitted", None, detail, false)
        }
        "PreToolUse" => {
            let input = summarize(&payload["tool_input"]);
            (
                "action.started",
                None,
                if record_raw { input } else { redact(&input) },
                false,
            )
        }
        "PostToolUse" => {
            let response = &payload["tool_response"];
            let status = match response["exit_code"].as_i64() {
                Some(0) => "passed",
                Some(_) => "error",
                None => "unknown",
            };
            let body = summarize(response);
            (
                "action.result",
                Some(status.to_string()),
                if record_raw { body } else { redact(&body) },
                false,
            )
        }
        "PermissionRequest" => ("permission.requested", None, String::new(), false),
        "Stop" => ("turn.ended", None, String::new(), false),
        other => ("agent.event", None, format!("hook_event={other}"), false),
    };
    Ok(AgentEvent {
        session_id,
        agent: "codex".to_string(),
        kind: kind.to_string(),
        tool,
        status,
        detail: truncate(&detail, 500),
        cwd: payload["cwd"].as_str().map(|s| s.to_string()),
        ends_session,
    })
}

/// Store one normalized agent event, creating the session row on
/// first sight. Returns the session id.
pub fn ingest(project: &Path, event: &AgentEvent) -> Result<String, String> {
    let db = init(project)?;
    let mut conn = open_conn(&db)?;
    let now = crate::now_iso_seconds();
    let target_id = sha256_hex(
        event
            .cwd
            .as_deref()
            .unwrap_or(&project.to_string_lossy())
            .as_bytes(),
    );
    let tx = conn
        .transaction()
        .map_err(|e| format!("cannot start transaction: {e}"))?;
    tx.execute(
        "INSERT OR IGNORE INTO sessions (session_id, started_at, ended_at,
         command, profile, target_id, overall, findings, report_ref,
         report_sha256)
         VALUES (?1, ?2, NULL, 'agent', ?3, ?4, 'unknown', 0, NULL, NULL)",
        params![event.session_id, now, event.agent, target_id],
    )
    .map_err(|e| format!("cannot record agent session: {e}"))?;
    let seq: i64 = tx
        .query_row(
            "SELECT COALESCE(MAX(seq), 0) + 1 FROM events WHERE session_id = ?1",
            params![event.session_id],
            |r| r.get(0),
        )
        .map_err(|e| e.to_string())?;
    tx.execute(
        "INSERT INTO events (session_id, seq, ts, kind, tool, status, detail)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            event.session_id,
            seq,
            now,
            event.kind,
            event.tool,
            event.status,
            event.detail
        ],
    )
    .map_err(|e| format!("cannot record agent event: {e}"))?;
    if event.ends_session {
        tx.execute(
            "UPDATE sessions SET ended_at = ?2 WHERE session_id = ?1",
            params![event.session_id, now],
        )
        .map_err(|e| e.to_string())?;
    }
    tx.commit()
        .map_err(|e| format!("cannot commit history: {e}"))?;
    Ok(event.session_id.clone())
}

/// Codex hook events worth recording. Trust is the operator's
/// decision in Codex's /hooks UI; generating the file records
/// nothing by itself, and doctor says so.
pub const CODEX_HOOK_EVENTS: &[&str] = &[
    "SessionStart",
    "SessionEnd",
    "UserPromptSubmit",
    "PreToolUse",
    "PermissionRequest",
    "PostToolUse",
    "Stop",
];

/// Write or merge `.codex/hooks.json` so Codex hooks feed
/// `seccheck history ingest --format codex`. Existing entries are
/// preserved; our entry is added once per event. The command
/// embeds this machine's absolute binary and project paths, so
/// the file is not portable — the caller warns about that.
pub fn hooks_codex(project: &Path, binary: &Path) -> Result<PathBuf, String> {
    let dir = project.join(".codex");
    if is_symlink(&dir) {
        return Err(format!("refusing symlinked directory: {}", dir.display()));
    }
    std::fs::create_dir_all(&dir)
        .map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    let path = dir.join("hooks.json");
    if is_symlink(&path) {
        return Err(format!("refusing symlinked file: {}", path.display()));
    }
    let mut root: Value = if path.exists() {
        let text = std::fs::read_to_string(&path)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        serde_json::from_str(&text)
            .map_err(|e| format!("{} is not valid JSON: {e}", path.display()))?
    } else {
        serde_json::json!({})
    };
    let command = format!(
        "{} history --project {} ingest --format codex",
        binary.display(),
        project.display()
    );
    let hooks = root
        .as_object_mut()
        .ok_or("hooks.json root is not an object")?
        .entry("hooks")
        .or_insert_with(|| serde_json::json!({}));
    let hooks = hooks
        .as_object_mut()
        .ok_or("hooks.json \"hooks\" is not an object")?;
    for event in CODEX_HOOK_EVENTS {
        let entries = hooks
            .entry(event.to_string())
            .or_insert_with(|| serde_json::json!([]));
        let entries = entries
            .as_array_mut()
            .ok_or_else(|| format!("hooks.json \"{event}\" is not an array"))?;
        let already = entries.iter().any(|e| {
            e["hooks"]
                .as_array()
                .map(|hs| hs.iter().any(|h| h["command"].as_str() == Some(&command)))
                .unwrap_or(false)
        });
        if !already {
            entries.push(serde_json::json!({
                "hooks": [{ "type": "command", "command": command }]
            }));
        }
    }
    let text = serde_json::to_string_pretty(&root).map_err(|e| e.to_string())?;
    std::fs::write(&path, text + "\n")
        .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    Ok(path)
}

// ----------------------------------------------------------------
// Phase 3: scope freeze and repeated-failure aggregation
// (docs/plan-agent-telemetry.md).
//
// A scope freezes the set of sessions a review is based on,
// with a manifest hash over the session ids and the event
// watermark, so the reviewer's own later sessions do not mix
// into the evidence. The report aggregates what single reports
// cannot show: per-tool error rates, recurring coverage gaps
// with their reasons, and repeated identical failures — the
// raw material for promoting a repeated manual step into a
// deterministic tool.

fn ensure_scopes_table(conn: &Connection) -> Result<(), String> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS scopes (
            name TEXT PRIMARY KEY,
            created_at TEXT NOT NULL,
            manifest_sha256 TEXT NOT NULL,
            session_ids TEXT NOT NULL,
            max_event_id INTEGER NOT NULL
        );",
    )
    .map_err(|e| format!("cannot create scopes table: {e}"))
}

#[derive(Debug)]
pub struct ScopeRow {
    pub name: String,
    pub created_at: String,
    pub manifest_sha256: String,
    pub sessions: usize,
    pub max_event_id: i64,
}

/// Freeze the named sessions (or all recorded sessions when
/// `session_prefixes` is empty) as a review scope. The manifest
/// hash covers the sorted session ids and the event watermark;
/// sessions recorded afterwards are outside the scope even
/// though they share the store.
pub fn scope_create(
    project: &Path,
    name: &str,
    session_prefixes: &[String],
) -> Result<ScopeRow, String> {
    let db = init(project)?;
    let mut conn = open_conn(&db)?;
    ensure_scopes_table(&conn)?;
    let now = crate::now_iso_seconds();
    let tx = conn
        .transaction()
        .map_err(|e| format!("cannot start transaction: {e}"))?;
    let mut ids: Vec<String> = Vec::new();
    if session_prefixes.is_empty() {
        let mut stmt = tx
            .prepare("SELECT session_id FROM sessions ORDER BY session_id")
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |r| r.get::<_, String>(0))
            .map_err(|e| e.to_string())?;
        for r in rows {
            ids.push(r.map_err(|e| e.to_string())?);
        }
    } else {
        for prefix in session_prefixes {
            let escaped = prefix
                .replace('\\', "\\\\")
                .replace('%', "\\%")
                .replace('_', "\\_");
            let mut stmt = tx
                .prepare(
                    "SELECT session_id FROM sessions \
                     WHERE session_id LIKE ?1 || '%' ESCAPE '\\'",
                )
                .map_err(|e| e.to_string())?;
            let rows = stmt
                .query_map(params![escaped], |r| r.get::<_, String>(0))
                .map_err(|e| e.to_string())?;
            let matched: Vec<String> = rows
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| e.to_string())?;
            if matched.is_empty() {
                return Err(format!("no session matches prefix {prefix}"));
            }
            ids.extend(matched);
        }
        ids.sort();
        ids.dedup();
    }
    if ids.is_empty() {
        return Err("no sessions recorded yet; nothing to freeze".into());
    }
    let max_event_id: i64 = tx
        .query_row(
            "SELECT COALESCE(MAX(event_id), 0) FROM events",
            [],
            |r| r.get(0),
        )
        .map_err(|e| e.to_string())?;
    let manifest = sha256_hex(format!("{}\n{}", ids.join("\n"), max_event_id).as_bytes());
    // A frozen scope is never redefined under the same name:
    // a citation of name + manifest hash must keep pointing at
    // the same evidence.
    tx.execute(
        "INSERT INTO scopes (name, created_at, manifest_sha256, session_ids, max_event_id)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            name,
            now,
            manifest,
            serde_json::to_string(&ids).unwrap_or_default(),
            max_event_id
        ],
    )
    .map_err(|e| {
        if e.to_string().contains("UNIQUE constraint") {
            format!("scope {name} already exists; choose another name")
        } else {
            format!("cannot record scope: {e}")
        }
    })?;
    tx.commit()
        .map_err(|e| format!("cannot commit history: {e}"))?;
    Ok(ScopeRow {
        name: name.to_string(),
        created_at: now,
        manifest_sha256: manifest,
        sessions: ids.len(),
        max_event_id,
    })
}

pub fn scope_list(project: &Path) -> Result<Vec<ScopeRow>, String> {
    let conn = open_existing(project)?;
    ensure_scopes_table(&conn)?;
    let mut stmt = conn
        .prepare(
            "SELECT name, created_at, manifest_sha256, session_ids, max_event_id
             FROM scopes ORDER BY created_at, name",
        )
        .map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map([], |r| {
            let ids: String = r.get(3)?;
            Ok(ScopeRow {
                name: r.get(0)?,
                created_at: r.get(1)?,
                manifest_sha256: r.get(2)?,
                sessions: serde_json::from_str::<Vec<String>>(&ids)
                    .map(|v| v.len())
                    .unwrap_or(0),
                max_event_id: r.get(4)?,
            })
        })
        .map_err(|e| e.to_string())?;
    rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())
}

fn scope_session_ids(
    conn: &Connection,
    name: &str,
) -> Result<(Vec<String>, i64), String> {
    ensure_scopes_table(conn)?;
    let (ids, max_event_id): (String, i64) = conn
        .query_row(
            "SELECT session_ids, max_event_id FROM scopes WHERE name = ?1",
            params![name],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(|_| format!("no scope named {name}"))?;
    Ok((
        serde_json::from_str(&ids).map_err(|e| e.to_string())?,
        max_event_id,
    ))
}

/// Aggregate report over all sessions, or one frozen scope.
/// Returns human-readable lines; counts are exact, and an empty
/// section says so instead of implying health.
pub fn report(project: &Path, scope: Option<&str>) -> Result<Vec<String>, String> {
    let conn = open_existing(project)?;
    // The watermark matters as much as the session set: a
    // session that is still running when the scope is frozen
    // (the reviewer's own agent session, typically) keeps
    // recording under the same id, and those later events are
    // outside the frozen evidence.
    let (ids, max_event_id): (Vec<String>, i64) = match scope {
        Some(name) => scope_session_ids(&conn, name)?,
        None => (Vec::new(), 0),
    };
    let (filter, scope_note) = match scope {
        Some(name) => {
            let placeholders = ids.iter().map(|_| "?").collect::<Vec<_>>().join(",");
            (
                format!("AND session_id IN ({placeholders}) AND event_id <= ?"),
                format!("scope {name} ({} sessions)", ids.len()),
            )
        }
        None => (String::new(), "all recorded sessions".to_string()),
    };
    let mut params_dyn: Vec<&dyn rusqlite::ToSql> =
        ids.iter().map(|s| s as &dyn rusqlite::ToSql).collect();
    if scope.is_some() {
        params_dyn.push(&max_event_id as &dyn rusqlite::ToSql);
    }

    let mut lines = vec![format!("history report: {scope_note}")];

    // Per-tool outcomes.
    lines.push("tool outcomes (action.result):".into());
    {
        let sql = format!(
            "SELECT tool, status, COUNT(*) FROM events
             WHERE kind = 'action.result' {filter}
             GROUP BY tool, status ORDER BY tool, status"
        );
        let mut stmt = conn.prepare(&sql).map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params_dyn.as_slice(), |r| {
                Ok((
                    r.get::<_, Option<String>>(0)?,
                    r.get::<_, Option<String>>(1)?,
                    r.get::<_, i64>(2)?,
                ))
            })
            .map_err(|e| e.to_string())?;
        let mut by_tool: Vec<(String, Vec<(String, i64)>)> = Vec::new();
        for row in rows {
            let (tool, status, count) = row.map_err(|e| e.to_string())?;
            let tool = tool.unwrap_or_else(|| "-".into());
            let status = status.unwrap_or_else(|| "unknown".into());
            match by_tool.iter_mut().find(|(t, _)| *t == tool) {
                Some((_, v)) => v.push((status, count)),
                None => by_tool.push((tool, vec![(status, count)])),
            }
        }
        if by_tool.is_empty() {
            lines.push("  (no actions recorded)".into());
        }
        for (tool, statuses) in by_tool {
            let total: i64 = statuses.iter().map(|(_, c)| c).sum();
            let bad: i64 = statuses
                .iter()
                .filter(|(s, _)| s == "error" || s == "timeout" || s == "invalid")
                .map(|(_, c)| c)
                .sum();
            let detail = statuses
                .iter()
                .map(|(s, c)| format!("{s}={c}"))
                .collect::<Vec<_>>()
                .join(" ");
            lines.push(format!(
                "  {tool}: total={total} error_rate={:.0}% ({detail})",
                if total > 0 {
                    bad as f64 * 100.0 / total as f64
                } else {
                    0.0
                }
            ));
        }
    }

    // Recurring coverage gaps, reason attached.
    lines.push("recurring coverage gaps:".into());
    {
        let sql = format!(
            "SELECT tool, status, detail, COUNT(*) FROM events
             WHERE kind = 'coverage' AND (status IS NULL OR status != 'scanned') {filter}
             GROUP BY tool, status, detail
             ORDER BY COUNT(*) DESC, tool LIMIT 20"
        );
        let mut stmt = conn.prepare(&sql).map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params_dyn.as_slice(), |r| {
                Ok((
                    r.get::<_, Option<String>>(0)?,
                    r.get::<_, Option<String>>(1)?,
                    r.get::<_, Option<String>>(2)?,
                    r.get::<_, i64>(3)?,
                ))
            })
            .map_err(|e| e.to_string())?;
        let mut any = false;
        for row in rows {
            let (tool, status, detail, count) = row.map_err(|e| e.to_string())?;
            any = true;
            lines.push(format!(
                "  x{count} {} [{}] {}",
                tool.unwrap_or_else(|| "-".into()),
                status.unwrap_or_else(|| "unknown".into()),
                detail.unwrap_or_default()
            ));
        }
        if !any {
            lines.push("  (none recorded)".into());
        }
    }

    // Repeated identical failures: same tool, same detail.
    lines.push("repeated failures (same tool and detail, 2+ times):".into());
    {
        let sql = format!(
            "SELECT tool, status, detail, COUNT(*) FROM events
             WHERE kind = 'action.result'
               AND status IN ('error', 'timeout', 'invalid') {filter}
             GROUP BY tool, status, detail
             HAVING COUNT(*) >= 2
             ORDER BY COUNT(*) DESC, tool LIMIT 20"
        );
        let mut stmt = conn.prepare(&sql).map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params_dyn.as_slice(), |r| {
                Ok((
                    r.get::<_, Option<String>>(0)?,
                    r.get::<_, Option<String>>(1)?,
                    r.get::<_, Option<String>>(2)?,
                    r.get::<_, i64>(3)?,
                ))
            })
            .map_err(|e| e.to_string())?;
        let mut any = false;
        for row in rows {
            let (tool, status, detail, count) = row.map_err(|e| e.to_string())?;
            any = true;
            lines.push(format!(
                "  x{count} {} [{}] {}",
                tool.unwrap_or_else(|| "-".into()),
                status.unwrap_or_else(|| "unknown".into()),
                truncate(&detail.unwrap_or_default(), 160)
            ));
        }
        if !any {
            lines.push("  (none recorded)".into());
        }
    }

    // Deterministic-tool candidates: agent tool calls repeated
    // verbatim across sessions.
    lines.push("repeated agent tool calls (deterministic-tool candidates):".into());
    {
        let sql = format!(
            "SELECT tool, detail, COUNT(*), COUNT(DISTINCT session_id) FROM events
             WHERE kind = 'action.started' {filter}
             GROUP BY tool, detail
             HAVING COUNT(*) >= 3 AND COUNT(DISTINCT session_id) >= 2
             ORDER BY COUNT(*) DESC LIMIT 20"
        );
        let mut stmt = conn.prepare(&sql).map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params_dyn.as_slice(), |r| {
                Ok((
                    r.get::<_, Option<String>>(0)?,
                    r.get::<_, Option<String>>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, i64>(3)?,
                ))
            })
            .map_err(|e| e.to_string())?;
        let mut any = false;
        for row in rows {
            let (tool, detail, count, sessions) = row.map_err(|e| e.to_string())?;
            any = true;
            lines.push(format!(
                "  x{count} in {sessions} session(s) {} {}",
                tool.unwrap_or_else(|| "-".into()),
                truncate(&detail.unwrap_or_default(), 160)
            ));
        }
        if !any {
            lines.push("  (none recorded)".into());
        }
    }

    lines.push(
        "note: counts cover recorded executions and hook-reported agent \
         events only; absence is not proof nothing happened"
            .into(),
    );
    Ok(lines)
}
