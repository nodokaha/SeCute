//! Rules of engagement (RoE) as an operator-owned canonical file.
//!
//! The engagement record (`engagements.json`) says who authorized
//! what, by asset, technique, and day. This module adds the finer
//! contract that active work is checked against at execution time:
//!
//! - `roe.json` is the canonical rules, owned by the operator.
//!   Tooling and agents may write a *candidate*
//!   (`roe.candidate.json`) but never the canonical file; only the
//!   explicit `roe adopt` step (a human action) promotes a
//!   candidate, and replacing an existing canonical file needs an
//!   explicit flag.
//! - A candidate is compiled before it can be adopted: an empty
//!   in-scope list, an empty technique list, no authorized window,
//!   an in/out scope overlap, or a malformed window are all errors
//!   (fail-closed). Scope entries match exactly or as a path
//!   prefix (`entry/...`); CIDR arithmetic is deliberately not
//!   invented here.
//! - Execution is allowed only inside an authorized window and
//!   outside every blackout window. Planning and reporting are not
//!   gated; only active work is. A refusal is recorded in
//!   `gate-events.json` with its reasons and the next resume time,
//!   so a stopped run is never silently counted as success.
//!
//! When no canonical `roe.json` exists, the pre-existing
//! engagement gate behaves exactly as before (opt-in layer).

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

pub const CANONICAL: &str = "roe.json";
pub const CANDIDATE: &str = "roe.candidate.json";
pub const GATE_EVENTS: &str = "gate-events.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TimeWindow {
    /// Inclusive start, UTC ISO-8601 (`YYYY-MM-DDTHH:MM:SSZ`).
    pub start: String,
    /// Exclusive end, UTC ISO-8601.
    pub end: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Roe {
    #[serde(default = "default_schema")]
    pub schema_version: u32,
    pub asset: String,
    pub in_scope: Vec<String>,
    #[serde(default)]
    pub out_scope: Vec<String>,
    pub techniques: Vec<String>,
    #[serde(default)]
    pub authorized_windows: Vec<TimeWindow>,
    #[serde(default)]
    pub blackout_windows: Vec<TimeWindow>,
    #[serde(default)]
    pub authorized_by: String,
    #[serde(default)]
    pub note: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub adopted_by: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub adopted_at: String,
}

fn default_schema() -> u32 {
    1
}

/// A validated RoE with windows resolved to epoch seconds.
#[derive(Debug, Clone)]
pub struct CompiledRoe {
    pub roe: Roe,
    authorized: Vec<(i64, i64)>,
    blackout: Vec<(i64, i64)>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Decision {
    pub allowed: bool,
    pub reasons: Vec<String>,
    /// Next time execution could resume, when the refusal is
    /// purely temporal and a future window exists.
    pub resume_at: Option<String>,
}

fn normalize_scope(entry: &str) -> String {
    let e = entry.trim().trim_end_matches('/');
    if e.contains("://") {
        // Scheme and host are case-insensitive; keep the path as-is.
        let (scheme, rest) = e.split_once("://").unwrap();
        let (host, path) = match rest.split_once('/') {
            Some((h, p)) => (h, format!("/{p}")),
            None => (rest, String::new()),
        };
        let scheme = scheme.to_ascii_lowercase();
        let mut host = host.to_ascii_lowercase();
        let default_port = match scheme.as_str() {
            "https" => ":443",
            "http" => ":80",
            _ => "",
        };
        if !default_port.is_empty() {
            if let Some(h) = host.strip_suffix(default_port) {
                host = h.to_string();
            }
        }
        // `host.` and `host` name the same server.
        let host = host.replacen(".:", ":", 1);
        let host = host.trim_end_matches('.');
        format!("{scheme}://{host}{path}")
    } else {
        e.to_string()
    }
}

/// Spellings that a server may resolve differently from how they
/// compare as text. They are refused rather than normalized.
fn is_ambiguous(s: &str) -> bool {
    let s = s.trim();
    match s.split_once("://") {
        Some((_, rest)) => {
            rest.contains(['?', '#', '%', '\\', '@'])
                || rest
                    .trim_end_matches('/')
                    .split('/')
                    .skip(1)
                    .any(|seg| seg.is_empty() || seg == "." || seg == "..")
        }
        None => s.split(['/', '\\']).any(|seg| seg == ".."),
    }
}

/// Does `target` fall under scope `entry`? Exact match, or the
/// entry is a path prefix of the target.
fn scope_matches(entry: &str, target: &str) -> bool {
    let entry = normalize_scope(entry);
    let target = normalize_scope(target);
    target == entry
        || target
            .strip_prefix(&entry)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// Parse `YYYY-MM-DDTHH:MM:SSZ` (or `+00:00`) to epoch seconds.
/// Only UTC is accepted; offsets are rejected rather than guessed.
pub fn parse_iso_utc(s: &str) -> Option<i64> {
    let s = s.strip_suffix('Z').or_else(|| s.strip_suffix("+00:00"))?;
    let (date, time) = s.split_once('T')?;
    let mut d = date.split('-');
    let (y, mo, da) = (
        d.next()?.parse::<i64>().ok()?,
        d.next()?.parse::<u32>().ok()?,
        d.next()?.parse::<u32>().ok()?,
    );
    if d.next().is_some() || !(1..=12).contains(&mo) || !(1..=31).contains(&da) {
        return None;
    }
    let mut t = time.split(':');
    let (h, mi, sec) = (
        t.next()?.parse::<u32>().ok()?,
        t.next()?.parse::<u32>().ok()?,
        t.next()?.parse::<u32>().ok()?,
    );
    if t.next().is_some() || h > 23 || mi > 59 || sec > 60 {
        return None;
    }
    Some(
        crate::days_from_civil(y, mo, da) * 86_400 + h as i64 * 3600 + mi as i64 * 60 + sec as i64,
    )
}

pub fn format_iso_utc(epoch: i64) -> String {
    let dt = crate::from_epoch(epoch, 0);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        dt.year, dt.month, dt.day, dt.hour, dt.min, dt.sec
    )
}

fn compile_windows(windows: &[TimeWindow], label: &str, errors: &mut Vec<String>) -> Vec<(i64, i64)> {
    let mut out = Vec::new();
    for w in windows {
        match (parse_iso_utc(&w.start), parse_iso_utc(&w.end)) {
            (Some(start), Some(end)) if start < end => out.push((start, end)),
            (Some(_), Some(_)) => errors.push(format!(
                "{label} window {}..{} is empty or reversed",
                w.start, w.end
            )),
            _ => errors.push(format!(
                "{label} window {}..{} is not UTC ISO-8601 (YYYY-MM-DDTHH:MM:SSZ)",
                w.start, w.end
            )),
        }
    }
    out
}

/// Validate an RoE. Any problem is an error: an RoE that cannot be
/// compiled authorizes nothing.
pub fn compile(roe: Roe) -> Result<CompiledRoe, Vec<String>> {
    let mut errors = Vec::new();
    if roe.schema_version != 1 {
        errors.push(format!("unsupported schema_version {}", roe.schema_version));
    }
    if roe.asset.trim().is_empty() {
        errors.push("asset is empty".into());
    }
    if roe.in_scope.iter().all(|e| e.trim().is_empty()) {
        errors.push("in_scope is empty (fail-closed: nothing is authorized)".into());
    }
    if roe.techniques.iter().all(|t| t.trim().is_empty()) {
        errors.push("techniques is empty (fail-closed: nothing is authorized)".into());
    }
    if roe.authorized_windows.is_empty() {
        errors.push("no authorized_windows (fail-closed: execution is never in window)".into());
    }
    for entry in roe.in_scope.iter().chain(&roe.out_scope) {
        if is_ambiguous(entry) {
            errors.push(format!(
                "scope entry '{entry}' is ambiguous (query, fragment, %-encoding, userinfo, backslash, or empty/./.. segment)"
            ));
        }
    }
    for in_entry in &roe.in_scope {
        for out_entry in &roe.out_scope {
            // An out_scope entry strictly inside an in_scope entry
            // is a legitimate carve-out (check() tests exclusions
            // first). The contradiction is an in_scope entry wholly
            // covered by an out_scope entry: authorized and excluded
            // at once, which would silently authorize nothing.
            if scope_matches(out_entry, in_entry) {
                errors.push(format!(
                    "scope overlap: in_scope '{in_entry}' is wholly covered by out_scope '{out_entry}'"
                ));
            }
        }
    }
    let authorized = compile_windows(&roe.authorized_windows, "authorized", &mut errors);
    let blackout = compile_windows(&roe.blackout_windows, "blackout", &mut errors);
    if errors.is_empty() {
        Ok(CompiledRoe {
            roe,
            authorized,
            blackout,
        })
    } else {
        Err(errors)
    }
}

impl CompiledRoe {
    fn in_authorized(&self, at: i64) -> bool {
        self.authorized.iter().any(|(s, e)| *s <= at && at < *e)
    }
    fn in_blackout(&self, at: i64) -> bool {
        self.blackout.iter().any(|(s, e)| *s <= at && at < *e)
    }
    fn window_allows(&self, at: i64) -> bool {
        self.in_authorized(at) && !self.in_blackout(at)
    }

    /// Earliest future time the time windows alone would allow
    /// execution, if any. Window boundaries are the only moments
    /// the answer can change, so checking them is exhaustive.
    fn next_resume(&self, at: i64) -> Option<i64> {
        let mut candidates: Vec<i64> = self
            .authorized
            .iter()
            .map(|(s, _)| *s)
            .chain(self.blackout.iter().map(|(_, e)| *e))
            .filter(|t| *t > at)
            .collect();
        candidates.sort_unstable();
        candidates.into_iter().find(|t| self.window_allows(*t))
    }

    pub fn check(&self, asset: &str, target: &str, technique: &str, at: i64) -> Decision {
        let mut reasons = Vec::new();
        if asset != self.roe.asset {
            reasons.push("asset_mismatch".into());
        }
        if !self.roe.techniques.iter().any(|t| t == technique) {
            reasons.push("technique_not_authorized".into());
        }
        if is_ambiguous(target) {
            reasons.push("target_ambiguous".into());
        } else if self.roe.out_scope.iter().any(|e| scope_matches(e, target)) {
            reasons.push("target_excluded".into());
        } else if !self.roe.in_scope.iter().any(|e| scope_matches(e, target)) {
            reasons.push("target_out_of_scope".into());
        }
        let temporal = if self.in_blackout(at) {
            reasons.push("blackout_window".into());
            true
        } else if !self.in_authorized(at) {
            reasons.push("outside_authorized_window".into());
            true
        } else {
            false
        };
        let resume_at = if temporal && reasons.len() == 1 {
            self.next_resume(at).map(format_iso_utc)
        } else {
            None
        };
        Decision {
            allowed: reasons.is_empty(),
            reasons,
            resume_at,
        }
    }
}

fn load_roe(path: &Path) -> Result<Roe, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    serde_json::from_str(&text).map_err(|e| format!("{} is not a valid RoE: {e}", path.display()))
}

/// Append a decision. An existing log that cannot be read is left
/// untouched and reported, never replaced.
fn record_gate_event(
    base: &Path,
    asset: &str,
    target: &str,
    technique: &str,
    at: i64,
    d: &Decision,
) -> Result<(), String> {
    let path = base.join(GATE_EVENTS);
    let fail = |e: String| format!("cannot record in {}: {e}", path.display());
    let mut events: Vec<Value> = match std::fs::read_to_string(&path) {
        Ok(text) => serde_json::from_str(&text).map_err(|e| fail(e.to_string()))?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(fail(e.to_string())),
    };
    events.push(json!({
        "at": format_iso_utc(at),
        "asset": asset,
        "target": target,
        "technique": technique,
        "allowed": d.allowed,
        "reasons": d.reasons,
        "resume_at": d.resume_at,
    }));
    crate::save_json(&path, &Value::Array(events)).map_err(|e| fail(e.to_string()))
}

/// Execution-time gate used by active work. Absent canonical RoE
/// keeps the engagement-only behavior; a present but invalid or
/// refusing RoE stops execution and records why.
pub fn gate_for_execution(base: &Path, asset_id: &str, technique: &str) -> Result<(), String> {
    let target = crate::get_asset(base, asset_id)
        .map(|a| a.target)
        .unwrap_or_default();
    gate_target(base, asset_id, &target, technique)
}

/// The same gate for one concrete target, for requests that go
/// beyond the asset's registered URL.
pub fn gate_target(base: &Path, asset_id: &str, target: &str, technique: &str) -> Result<(), String> {
    let canonical = base.join(CANONICAL);
    if !canonical.exists() {
        return Ok(());
    }
    let at = crate::now_epoch();
    let compiled = load_roe(&canonical)
        .and_then(|roe| compile(roe).map_err(|errs| errs.join("; ")))
        .map_err(|e| format!("canonical {CANONICAL} does not compile (fail-closed): {e}"))?;
    let decision = compiled.check(asset_id, target, technique, at);
    record_gate_event(base, asset_id, target, technique, at, &decision)?;
    if decision.allowed {
        Ok(())
    } else {
        let resume = decision
            .resume_at
            .as_deref()
            .map(|r| format!("; execution may resume at {r} (planning and reporting are not gated)"))
            .unwrap_or_default();
        Err(format!(
            "RoE refuses execution for asset {asset_id} / technique {technique}: {}{resume}",
            decision.reasons.join(", ")
        ))
    }
}

// ---------------------------------------------------------------- CLI

/// Write a candidate RoE from `from`. This never touches the
/// canonical file; adoption is a separate, explicit step.
pub fn cmd_roe_propose(base: &Path, from: &Path) -> i32 {
    if from.file_name().is_some_and(|n| n == CANONICAL)
        && from.parent().is_some_and(|p| p == base)
    {
        eprintln!("refused: {CANONICAL} is operator-owned; propose a candidate instead");
        return 2;
    }
    let roe = match load_roe(from) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("{e}");
            return 1;
        }
    };
    if let Err(errors) = compile(roe.clone()) {
        for e in &errors {
            eprintln!("invalid candidate: {e}");
        }
        return 2;
    }
    let path = base.join(CANDIDATE);
    match crate::save_json(&path, &serde_json::to_value(&roe).unwrap()) {
        Ok(()) => {
            println!(
                "candidate RoE written to {} (canonical {CANONICAL} untouched; adopt explicitly to activate)",
                path.display()
            );
            0
        }
        Err(e) => {
            eprintln!("cannot write {}: {e}", path.display());
            1
        }
    }
}

/// Promote the candidate to canonical. Replacing an existing
/// canonical RoE requires `replace`, so adoption is never a
/// silent overwrite.
pub fn cmd_roe_adopt(base: &Path, by: &str, replace: bool) -> i32 {
    let canonical: PathBuf = base.join(CANONICAL);
    if canonical.exists() && !replace {
        eprintln!(
            "refused: {CANONICAL} already exists; pass --replace to supersede it deliberately"
        );
        return 2;
    }
    let candidate = base.join(CANDIDATE);
    let mut roe = match load_roe(&candidate) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("{e}");
            return 1;
        }
    };
    if let Err(errors) = compile(roe.clone()) {
        for e in &errors {
            eprintln!("invalid candidate: {e}");
        }
        return 2;
    }
    roe.adopted_by = by.to_string();
    roe.adopted_at = crate::now_iso();
    if let Err(e) = crate::save_json(&canonical, &serde_json::to_value(&roe).unwrap()) {
        eprintln!("cannot write {}: {e}", canonical.display());
        return 1;
    }
    let _ = std::fs::remove_file(&candidate);
    println!("RoE adopted by {by} for asset {} -> {}", roe.asset, canonical.display());
    0
}

pub fn cmd_roe_validate(base: &Path, candidate: bool) -> i32 {
    let path = base.join(if candidate { CANDIDATE } else { CANONICAL });
    match load_roe(&path).and_then(|roe| compile(roe).map_err(|errs| errs.join("; "))) {
        Ok(compiled) => {
            println!(
                "RoE valid: asset={} in_scope={} out_scope={} techniques={} authorized_windows={} blackout_windows={}",
                compiled.roe.asset,
                compiled.roe.in_scope.len(),
                compiled.roe.out_scope.len(),
                compiled.roe.techniques.len(),
                compiled.roe.authorized_windows.len(),
                compiled.roe.blackout_windows.len()
            );
            0
        }
        Err(e) => {
            eprintln!("RoE invalid ({}): {e}", path.display());
            2
        }
    }
}

pub fn cmd_roe_check(
    base: &Path,
    asset: &str,
    target: &str,
    technique: &str,
    at: Option<&str>,
) -> i32 {
    let canonical = base.join(CANONICAL);
    if !canonical.exists() {
        eprintln!("refused: no canonical {CANONICAL} (fail-closed)");
        return 2;
    }
    let at_epoch = match at {
        Some(s) => match parse_iso_utc(s) {
            Some(v) => v,
            None => {
                eprintln!("--at must be UTC ISO-8601 (YYYY-MM-DDTHH:MM:SSZ)");
                return 2;
            }
        },
        None => crate::now_epoch(),
    };
    let compiled = match load_roe(&canonical)
        .and_then(|roe| compile(roe).map_err(|errs| errs.join("; ")))
    {
        Ok(c) => c,
        Err(e) => {
            eprintln!("canonical {CANONICAL} does not compile (fail-closed): {e}");
            return 2;
        }
    };
    let decision = compiled.check(asset, target, technique, at_epoch);
    if let Err(e) = record_gate_event(base, asset, target, technique, at_epoch, &decision) {
        eprintln!("refused: {e}");
        return 2;
    }
    println!("{}", serde_json::to_string_pretty(&decision).unwrap());
    if decision.allowed {
        0
    } else {
        2
    }
}
