use serde_json::{json, Map, Value};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

pub const TECHNIQUE: &str = "waf-fingerprint";
pub const RECORD: &str = "waf.json";
pub const DEFAULT_TIMEOUT_SECS: u64 = 60;

const ENV_ALLOWLIST: [&str; 6] = ["PATH", "HOME", "LANG", "LC_ALL", "TMPDIR", "TZ"];

enum RunError {
    NotFound(String),
    Io(String),
    Timeout,
}

struct ToolOutput {
    status: Option<i32>,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

fn run_tool(
    bin: &Path,
    args: &[&str],
    base: &Path,
    timeout: Duration,
) -> Result<ToolOutput, RunError> {
    let mut cmd = Command::new(bin);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env_clear();
    if base.is_dir() {
        cmd.current_dir(base);
    }
    for key in ENV_ALLOWLIST {
        if let Some(value) = std::env::var_os(key) {
            cmd.env(key, value);
        }
    }
    let mut child = cmd.spawn().map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            RunError::NotFound(bin.display().to_string())
        } else {
            RunError::Io(format!("cannot run {}: {e}", bin.display()))
        }
    })?;

    let (tx, rx) = mpsc::channel::<(bool, Vec<u8>)>();
    for (is_stdout, pipe) in [
        (
            true,
            child
                .stdout
                .take()
                .map(|p| Box::new(p) as Box<dyn Read + Send>),
        ),
        (
            false,
            child
                .stderr
                .take()
                .map(|p| Box::new(p) as Box<dyn Read + Send>),
        ),
    ] {
        if let Some(mut pipe) = pipe {
            let tx = tx.clone();
            std::thread::spawn(move || {
                let mut buf = Vec::new();
                let _ = pipe.read_to_end(&mut buf);
                let _ = tx.send((is_stdout, buf));
            });
        }
    }
    drop(tx);

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(RunError::Timeout);
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(e) => {
                return Err(RunError::Io(format!(
                    "cannot wait for {}: {e}",
                    bin.display()
                )))
            }
        }
    };

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let collect_deadline = Instant::now() + Duration::from_secs(2);
    for _ in 0..2 {
        let remaining = collect_deadline.saturating_duration_since(Instant::now());
        match rx.recv_timeout(remaining) {
            Ok((true, buf)) => stdout = buf,
            Ok((false, buf)) => stderr = buf,
            Err(_) => break,
        }
    }
    Ok(ToolOutput {
        status: status.code(),
        stdout,
        stderr,
    })
}

fn tool_version(bin: &Path, base: &Path) -> Option<String> {
    let out = run_tool(bin, &["--version"], base, Duration::from_secs(10)).ok()?;
    if out.status != Some(0) {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let text = if text.trim().is_empty() {
        String::from_utf8_lossy(&out.stderr).into_owned()
    } else {
        text.into_owned()
    };
    for token in text.split(|c: char| c.is_whitespace() || c == '~') {
        let t = token.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '.');
        let t = t.strip_prefix('v').unwrap_or(t);
        let t: String = t
            .chars()
            .take_while(|c| c.is_ascii_digit() || *c == '.')
            .collect();
        let t = t.trim_end_matches('.');
        let parts: Vec<&str> = t.split('.').collect();
        if parts.len() >= 2
            && parts
                .iter()
                .all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
        {
            return Some(t.to_string());
        }
    }
    None
}

#[derive(Debug)]
struct Detection {
    firewall: String,
    manufacturer: String,
    trigger_url: String,
}

fn parse_report(stdout: &[u8], target: &str) -> Result<Vec<Detection>, String> {
    let text = String::from_utf8_lossy(stdout);
    let start = text
        .find('[')
        .ok_or_else(|| "wafw00f output contains no JSON array".to_string())?;
    let end = text
        .rfind(']')
        .ok_or_else(|| "wafw00f output contains no JSON array".to_string())?;
    if end < start {
        return Err("wafw00f output contains no JSON array".into());
    }
    let value: Value = serde_json::from_str(&text[start..=end])
        .map_err(|e| format!("cannot parse wafw00f JSON output: {e}"))?;
    let entries = value
        .as_array()
        .ok_or_else(|| "wafw00f JSON output is not an array".to_string())?;
    if entries.is_empty() {
        return Err("wafw00f reported no result for the target".into());
    }
    let normalized = |u: &str| u.trim_end_matches('/').to_string();
    let mut mine: Vec<&Value> = entries
        .iter()
        .filter(|e| {
            e.get("url")
                .and_then(Value::as_str)
                .is_some_and(|u| normalized(u) == normalized(target))
        })
        .collect();
    if mine.is_empty() {
        if entries.len() == 1 {
            mine = entries.iter().collect();
        } else {
            return Err("wafw00f reported results only for other URLs".into());
        }
    }
    let mut detections = Vec::new();
    for entry in mine {
        let firewall = entry
            .get("firewall")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        let detected_flag = entry.get("detected").and_then(Value::as_bool);
        let named = !firewall.is_empty() && !firewall.eq_ignore_ascii_case("none");
        match (detected_flag, named) {
            (Some(true), true) | (None, true) => detections.push(Detection {
                firewall,
                manufacturer: entry
                    .get("manufacturer")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim()
                    .to_string(),
                trigger_url: entry
                    .get("trigger_url")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
            }),
            (Some(false), false) | (None, false) => {}
            _ => {
                return Err(format!(
                    "wafw00f output is contradictory (detected={detected_flag:?}, firewall={firewall:?})"
                ))
            }
        }
    }
    Ok(detections)
}

fn load_record(base: &Path) -> Result<Map<String, Value>, String> {
    let path = base.join(RECORD);
    match std::fs::read_to_string(&path) {
        Ok(text) => match serde_json::from_str::<Value>(&text) {
            Ok(Value::Object(map)) => Ok(map),
            Ok(_) => Err(format!(
                "{} is not a JSON object; refusing to overwrite it",
                path.display()
            )),
            Err(e) => Err(format!(
                "{} is not valid JSON ({e}); refusing to overwrite it",
                path.display()
            )),
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Map::new()),
        Err(e) => Err(format!("cannot read {}: {e}", path.display())),
    }
}

pub fn cmd_check_waf(
    base: &Path,
    asset_id: &str,
    wafw00f_bin: Option<&Path>,
    timeout_secs: u64,
) -> i32 {
    if timeout_secs == 0 {
        eprintln!("--timeout must be at least 1 second");
        return 2;
    }
    let asset = match crate::get_asset(base, asset_id) {
        Some(a) => a,
        None => {
            eprintln!("unknown asset: {asset_id}");
            return 1;
        }
    };
    if asset.kind != "url" {
        eprintln!("check-waf needs a url asset");
        return 1;
    }
    let parts = crate::parse_url(&asset.target);
    if (parts.scheme != "http" && parts.scheme != "https") || parts.host.is_empty() {
        eprintln!(
            "check-waf needs an http(s) target URL, got: {}",
            asset.target
        );
        return 1;
    }

    if crate::active_engagement(base, asset_id, TECHNIQUE, None).is_none() {
        eprintln!(
            "refused: no active engagement covers asset {asset_id} / technique {TECHNIQUE} today. \
             wafw00f sends attack-looking requests, so this needs its own authorization; \
             record one with `engage add --techniques {TECHNIQUE}` first."
        );
        return 2;
    }
    if let Err(reason) = crate::roe::gate_target(base, asset_id, &asset.target, TECHNIQUE) {
        eprintln!("refused: {reason}");
        return 2;
    }

    let mut record = match load_record(base) {
        Ok(map) => map,
        Err(e) => {
            eprintln!("{e}");
            return 1;
        }
    };

    let bin: PathBuf = wafw00f_bin
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("wafw00f"));
    let args = [
        "--noredirect",
        "-f",
        "json",
        "-o",
        "-",
        asset.target.as_str(),
    ];
    let out = match run_tool(&bin, &args, base, Duration::from_secs(timeout_secs)) {
        Ok(out) => out,
        Err(RunError::NotFound(name)) => {
            eprintln!(
                "wafw00f executable not found ({name}): install wafw00f or pass --wafw00f-bin. \
                 The check was not performed."
            );
            return 1;
        }
        Err(RunError::Io(e)) => {
            eprintln!("{e}. The check was not performed.");
            return 1;
        }
        Err(RunError::Timeout) => {
            eprintln!(
                "wafw00f timed out after {timeout_secs}s and was killed. \
                 The check did not complete; no result recorded."
            );
            return 1;
        }
    };
    if out.status != Some(0) {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let hint: String = stderr.trim().chars().take(300).collect();
        eprintln!(
            "wafw00f exited with status {}: {hint} \
             (an old wafw00f without -f/--format support fails this way). \
             The check did not complete; no result recorded.",
            out.status
                .map(|s| s.to_string())
                .unwrap_or_else(|| "signal".into())
        );
        return 1;
    }
    let detections = match parse_report(&out.stdout, &asset.target) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("{e}. The check did not complete; no result recorded.");
            return 1;
        }
    };

    let detected = !detections.is_empty();
    let version = tool_version(&bin, base);
    let entry = json!({
        "at": crate::now_iso(),
        "target": asset.target,
        "detected": detected,
        "result": if detected { "detected" } else { "not_detected" },
        "note": if detected {
            "A WAF was detected by wafw00f fingerprinting. This is an observation, not a vulnerability."
        } else {
            "No WAF was detected by wafw00f. This does not prove that no WAF is present."
        },
        "firewalls": detections.iter().map(|d| json!({
            "firewall": d.firewall,
            "manufacturer": d.manufacturer,
            "trigger_url": d.trigger_url,
        })).collect::<Vec<_>>(),
        "tool": {
            "name": "wafw00f",
            "version": version,
            "bin": bin.display().to_string(),
        },
    });
    record.insert(asset_id.to_string(), entry);
    let path = base.join(RECORD);
    if let Err(e) = crate::save_json(&path, &Value::Object(record)) {
        eprintln!("cannot write {}: {e}", path.display());
        return 1;
    }

    if detected {
        let names = detections
            .iter()
            .map(|d| {
                if d.manufacturer.is_empty() {
                    d.firewall.clone()
                } else {
                    format!("{} ({})", d.firewall, d.manufacturer)
                }
            })
            .collect::<Vec<_>>()
            .join(", ");
        println!("{asset_id}: WAF detected: {names}; recorded in {RECORD}");
    } else {
        println!(
            "{asset_id}: no WAF detected by wafw00f \
             (this does not prove that none is present); recorded in {RECORD}"
        );
    }
    0
}
