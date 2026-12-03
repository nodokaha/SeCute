//! SeCute harness — Rust port of harness/seccheck.py.
//!
//! Runs security scanners against a target inside a disposable,
//! isolated Docker container and collects a normalized report
//! (report.json, schema_version 2). The port keeps the Python
//! version's report shape byte-compatible: same keys in the same
//! order, same status vocabulary (passed / findings /
//! not_applicable / error / timeout / invalid; overall complete /
//! partial / failed), same provenance sections, and the same scan
//! script text, so existing consumers (tower import, CI assertion
//! script, docs) keep working unchanged.

use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

pub const IMAGE: &str = "secute-scanner";
pub const HARNESS_VERSION: &str = "0.7.2";
pub const REPORT_SCHEMA_VERSION: u64 = 2;

pub fn profiles() -> Vec<(&'static str, Vec<&'static str>)> {
    vec![
        ("repo", vec!["gitleaks", "osv-scanner"]),
        ("sbom", vec!["syft", "grype"]),
        ("sast", vec!["opengrep"]),
        ("iac", vec!["trivy-config"]),
        (
            "full",
            vec![
                "gitleaks",
                "osv-scanner",
                "syft",
                "grype",
                "opengrep",
                "trivy-config",
            ],
        ),
    ]
}

pub fn profile_tools(profile: &str) -> Vec<&'static str> {
    profiles()
        .into_iter()
        .find(|(name, _)| *name == profile)
        .map(|(_, tools)| tools)
        .unwrap_or_default()
}

pub const OPENGREP_CONFIGS: &[&str] = &[
    "apex", "bash", "c", "clojure", "csharp", "dockerfile", "elixir",
    "generic", "go", "html", "java", "javascript", "json", "kotlin",
    "libsonnet", "ocaml", "php", "python", "ruby", "rust", "scala",
    "solidity", "swift", "terraform", "typescript", "yaml", "secute",
];

pub fn version_command(tool: &str) -> &'static str {
    match tool {
        "gitleaks" => "gitleaks version",
        "osv-scanner" => "osv-scanner --version",
        "syft" => "syft version",
        "grype" => "grype version",
        "opengrep" => "opengrep --version",
        "trivy-config" => "trivy --version",
        _ => "",
    }
}

pub struct ToolSpec {
    pub output: &'static str,
    pub exit_file: &'static str,
    pub ok_exits: &'static [i32],
    pub missing_ok_exits: &'static [i32],
    pub depends_on: Option<&'static str>,
}

pub fn tool_spec(tool: &str) -> ToolSpec {
    match tool {
        "gitleaks" => ToolSpec {
            output: "gitleaks.json",
            exit_file: "gitleaks.exit",
            ok_exits: &[0, 1],
            missing_ok_exits: &[0],
            depends_on: None,
        },
        "osv-scanner" => ToolSpec {
            output: "osv.json",
            exit_file: "osv.exit",
            ok_exits: &[0, 1],
            missing_ok_exits: &[],
            depends_on: None,
        },
        "syft" => ToolSpec {
            output: "sbom.cdx.json",
            exit_file: "syft.exit",
            ok_exits: &[0],
            missing_ok_exits: &[],
            depends_on: None,
        },
        "opengrep" => ToolSpec {
            output: "opengrep.json",
            exit_file: "opengrep.exit",
            ok_exits: &[0, 1],
            missing_ok_exits: &[],
            depends_on: None,
        },
        "trivy-config" => ToolSpec {
            output: "trivy-config.json",
            exit_file: "trivy-config.exit",
            ok_exits: &[0],
            missing_ok_exits: &[],
            depends_on: None,
        },
        "grype" => ToolSpec {
            output: "grype.json",
            exit_file: "grype.exit",
            ok_exits: &[0],
            missing_ok_exits: &[],
            depends_on: Some("syft"),
        },
        _ => unreachable!("unknown tool {tool}"),
    }
}

pub const OK_STATUSES: &[&str] = &["passed", "findings", "not_applicable"];

// ---------------------------------------------------------------- time
// Python's seccheck stamps naive *local* times
// (datetime.now().isoformat(timespec="seconds")). This port gets
// the local UTC offset once from `date +%z` (the harness already
// shells out to docker/git) and formats with the same shape.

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

fn local_offset_seconds() -> i64 {
    static OFFSET: OnceLock<i64> = OnceLock::new();
    *OFFSET.get_or_init(|| {
        let out = Command::new("date").arg("+%z").output();
        if let Ok(out) = out {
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

pub fn now_local() -> (i64, u32, u32, u32, u32, u32) {
    let epoch = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
        + local_offset_seconds();
    let days = epoch.div_euclid(86_400);
    let rem = epoch.rem_euclid(86_400);
    let (y, mo, d) = civil_from_days(days);
    (
        y,
        mo,
        d,
        (rem / 3600) as u32,
        ((rem % 3600) / 60) as u32,
        (rem % 60) as u32,
    )
}

pub fn now_iso_seconds() -> String {
    let (y, mo, d, h, mi, s) = now_local();
    format!("{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}")
}

pub fn now_stamp() -> String {
    let (y, mo, d, h, mi, s) = now_local();
    format!("{y:04}{mo:02}{d:02}-{h:02}{mi:02}{s:02}")
}

pub fn now_container_stamp() -> String {
    let (y, mo, d, h, mi, s) = now_local();
    format!("{y:04}{mo:02}{d:02}{h:02}{mi:02}{s:02}")
}

// ---------------------------------------------------------------- docker

pub struct ProcOut {
    pub returncode: i32,
    pub stdout: String,
    pub stderr: String,
}

pub fn docker(args: &[&str], timeout_secs: Option<u64>) -> std::io::Result<ProcOut> {
    docker_impl(args, timeout_secs, true)
}

fn docker_impl(
    args: &[&str],
    timeout_secs: Option<u64>,
    capture: bool,
) -> std::io::Result<ProcOut> {
    let mut cmd = Command::new("docker");
    cmd.args(args);
    if capture {
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    }
    let mut child = cmd.spawn()?;
    let deadline = timeout_secs
        .map(|t| std::time::Instant::now() + std::time::Duration::from_secs(t));
    loop {
        match child.try_wait()? {
            Some(status) => {
                let mut stdout = Vec::new();
                let mut stderr = Vec::new();
                if capture {
                    if let Some(mut so) = child.stdout.take() {
                        let _ = so.read_to_end(&mut stdout);
                    }
                    if let Some(mut se) = child.stderr.take() {
                        let _ = se.read_to_end(&mut stderr);
                    }
                }
                return Ok(ProcOut {
                    returncode: status.code().unwrap_or(-1),
                    stdout: String::from_utf8_lossy(&stdout).into_owned(),
                    stderr: String::from_utf8_lossy(&stderr).into_owned(),
                });
            }
            None => {
                if let Some(d) = deadline {
                    if std::time::Instant::now() > d {
                        let _ = child.kill();
                        let _ = child.wait();
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "docker command timed out",
                        ));
                    }
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
        }
    }
}

fn uid_gid() -> (u32, u32) {
    let get = |flag: &str| -> u32 {
        Command::new("id")
            .arg(flag)
            .output()
            .ok()
            .and_then(|o| {
                String::from_utf8_lossy(&o.stdout).trim().parse().ok()
            })
            .unwrap_or(1000)
    };
    (get("-u"), get("-g"))
}

pub fn ensure_image(harness_dir: &Path) -> Result<(), String> {
    let probe = docker(&["image", "inspect", IMAGE], None)
        .map_err(|e| e.to_string())?;
    if probe.returncode != 0 {
        eprintln!("building scanner image (first run)...");
        let dockerfile = harness_dir.join("Dockerfile.scanner");
        let build = docker_impl(
            &[
                "build",
                "-f",
                dockerfile.to_str().unwrap_or("Dockerfile.scanner"),
                "-t",
                IMAGE,
                harness_dir.to_str().unwrap_or("."),
            ],
            Some(1800),
            false,
        )
        .map_err(|e| e.to_string())?;
        if build.returncode != 0 {
            return Err("scanner image build failed".into());
        }
    }
    Ok(())
}

/// The full `docker run` argument list (after "docker"), factored
/// out so tests can pin the isolation flags.
pub fn docker_run_args(
    target: &str,
    out_dir: &str,
    profile: &str,
    network: &str,
    name: &str,
) -> Vec<String> {
    let (uid, gid) = uid_gid();
    let script = build_scan_script(profile);
    vec![
        "run".into(),
        "--rm".into(),
        "--name".into(),
        name.into(),
        "--network".into(),
        network.into(),
        "--memory".into(),
        "2g".into(),
        "--cpus".into(),
        "2".into(),
        "--pids-limit".into(),
        "256".into(),
        "--read-only".into(),
        "--tmpfs".into(),
        "/tmp:rw,noexec,nosuid,size=512m".into(),
        // Isolation hardening: no capabilities at all, no privilege
        // escalation via setuid binaries. The seccomp profile is
        // deliberately left to the daemon default: naming it
        // explicitly ("seccomp=default") is not portable — some
        // Docker versions reject the run outright, which leaves a
        // scan with no tool outputs at all (seen in CI, 2026-12-02).
        "--cap-drop".into(),
        "ALL".into(),
        "--security-opt".into(),
        "no-new-privileges".into(),
        "--user".into(),
        format!("{uid}:{gid}"),
        "--env".into(),
        "HOME=/tmp".into(),
        "--env".into(),
        "GIT_CONFIG_COUNT=1".into(),
        "--env".into(),
        "GIT_CONFIG_KEY_0=safe.directory".into(),
        "--env".into(),
        "GIT_CONFIG_VALUE_0=/target".into(),
        "-v".into(),
        format!("{target}:/target:ro"),
        "-v".into(),
        format!("{out_dir}:/out"),
        IMAGE.into(),
        "bash".into(),
        "-c".into(),
        script,
    ]
}

/// Returns (exit_code, combined_log, timed_out).
pub fn run_container(
    target: &str,
    out_dir: &str,
    profile: &str,
    network: &str,
    timeout: u64,
) -> (Option<i32>, String, bool) {
    let name = format!("secute-{}", now_container_stamp());
    let args = docker_run_args(target, out_dir, profile, network, &name);
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    match docker(&arg_refs, Some(timeout)) {
        Ok(proc) => (
            Some(proc.returncode),
            format!("{}{}", proc.stdout, proc.stderr),
            false,
        ),
        Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {
            let _ = docker(&["rm", "-f", &name], None);
            (None, "timeout: container removed".into(), true)
        }
        Err(e) => (None, format!("docker failed to run: {e}"), false),
    }
}

// ---------------------------------------------------------------- scan script

pub fn build_scan_script(profile: &str) -> String {
    let tools = profile_tools(profile);
    let mut lines: Vec<String> = vec!["set -u".into(), "cd /target || exit 1".into()];
    for tool in &tools {
        lines.push(format!(
            "{{ echo '== {tool}'; {} 2>&1 || true; }} >> /out/versions.txt",
            version_command(tool)
        ));
    }
    if tools.contains(&"grype") {
        lines.push(
            "cp /opt/grype/db/*/metadata.json /out/grype-db.json 2>/dev/null || true"
                .into(),
        );
    }
    if tools.contains(&"gitleaks") {
        // Scan the working tree ("dir"), not git history ("detect"):
        // detect silently succeeds with an empty report outside a
        // git repository (and the sandbox target is a mount point).
        lines.push(
            "gitleaks dir /target --no-banner -f json -r /out/gitleaks.json > /out/gitleaks.log 2>&1; echo $? > /out/gitleaks.exit"
                .into(),
        );
    }
    if tools.contains(&"osv-scanner") {
        lines.push(
            "osv-scanner --format json --output /out/osv.json /target > /out/osv.log 2>&1; echo $? > /out/osv.exit"
                .into(),
        );
    }
    if tools.contains(&"syft") {
        lines.push(
            "syft dir:/target -o cyclonedx-json=/out/sbom.cdx.json > /out/syft.log 2>&1; echo $? > /out/syft.exit"
                .into(),
        );
    }
    if tools.contains(&"grype") {
        lines.push(
            "grype sbom:/out/sbom.cdx.json -o json --file /out/grype.json > /out/grype.log 2>&1; echo $? > /out/grype.exit"
                .into(),
        );
    }
    if tools.contains(&"opengrep") {
        lines.push(
            "cp /opt/opengrep-rules/RULES_VERSION /out/opengrep-rules-version.txt 2>/dev/null || true"
                .into(),
        );
        lines.push(
            "sha256sum /opt/opengrep-rules/secute/secute.yaml > /out/secute-rules.sha256 2>/dev/null || true"
                .into(),
        );
        let configs = OPENGREP_CONFIGS
            .iter()
            .map(|d| format!("--config {d}"))
            .collect::<Vec<_>>()
            .join(" ");
        lines.push(format!(
            "cd /opt/opengrep-rules && opengrep scan {configs} --json --output /out/opengrep.json --disable-version-check /target > /out/opengrep.log 2>&1; echo $? > /out/opengrep.exit; cd /target"
        ));
    }
    if tools.contains(&"trivy-config") {
        lines.push(
            "cp /opt/trivy-cache/policy/metadata.json /out/trivy-checks.json 2>/dev/null || true"
                .into(),
        );
        lines.push(
            "trivy config --format json --output /out/trivy-config.json --cache-dir /opt/trivy-cache --skip-check-update /target > /out/trivy-config.log 2>&1; echo $? > /out/trivy-config.exit"
                .into(),
        );
    }
    lines.join("; ")
}

// ---------------------------------------------------------------- findings extraction

fn obj_get<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
    v.as_object().and_then(|m| m.get(key))
}

fn str_or_null(v: Option<&Value>) -> Value {
    match v {
        Some(Value::Null) | None => Value::Null,
        Some(other) => other.clone(),
    }
}

fn str_field(v: &Value, key: &str) -> Value {
    str_or_null(obj_get(v, key))
}

fn finding(pairs: Vec<(&str, Value)>) -> Map<String, Value> {
    let mut m = Map::new();
    for (k, v) in pairs {
        m.insert(k.to_string(), v);
    }
    m
}

/// Normalize one tool's parsed output into report findings.
pub fn extract_findings(tool: &str, raw: &Value) -> Vec<Map<String, Value>> {
    let mut findings = Vec::new();
    match tool {
        "gitleaks" => {
            if let Some(items) = raw.as_array() {
                for f in items {
                    // Never copy the matched secret itself into the report.
                    findings.push(finding(vec![
                        ("rule", str_field(f, "RuleID")),
                        ("description", str_field(f, "Description")),
                        ("file", str_field(f, "File")),
                        ("line", str_field(f, "StartLine")),
                    ]));
                }
            }
        }
        "osv-scanner" => {
            for result in raw
                .get("results")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default()
            {
                for pkg in result
                    .get("packages")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default()
                {
                    let p = pkg.get("package").cloned().unwrap_or(Value::Null);
                    for v in pkg
                        .get("vulnerabilities")
                        .and_then(Value::as_array)
                        .cloned()
                        .unwrap_or_default()
                    {
                        let mut sev = Value::String(String::new());
                        if let Some(list) = v.get("severity").and_then(Value::as_array) {
                            for s in list {
                                if s.get("type").and_then(Value::as_str)
                                    == Some("CVSS_V3")
                                {
                                    sev = s
                                        .get("score")
                                        .cloned()
                                        .unwrap_or(Value::String(String::new()));
                                    break;
                                }
                            }
                        }
                        findings.push(finding(vec![
                            ("id", str_field(&v, "id")),
                            ("summary", str_field(&v, "summary")),
                            ("severity", sev),
                            ("package", str_field(&p, "name")),
                            ("version", str_field(&p, "version")),
                            ("ecosystem", str_field(&p, "ecosystem")),
                        ]));
                    }
                }
            }
        }
        "grype" => {
            for m in raw
                .get("matches")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default()
            {
                let v = m.get("vulnerability").cloned().unwrap_or(Value::Null);
                let a = m.get("artifact").cloned().unwrap_or(Value::Null);
                let mut cve: Option<String> = None;
                let mut summary = v
                    .get("description")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                if let Some(rels) = m
                    .get("relatedVulnerabilities")
                    .and_then(Value::as_array)
                {
                    for r in rels {
                        let rid = r.get("id").and_then(Value::as_str).unwrap_or("");
                        if rid.starts_with("CVE-") {
                            cve = Some(rid.to_string());
                            if let Some(d) =
                                r.get("description").and_then(Value::as_str)
                            {
                                if !d.is_empty() {
                                    summary = d.to_string();
                                }
                            }
                            break;
                        }
                    }
                }
                let mut best: Option<Value> = None;
                let mut best_score = f64::MIN;
                if let Some(cvss) = v.get("cvss").and_then(Value::as_array) {
                    for c in cvss {
                        if let Some(s) = c
                            .get("metrics")
                            .and_then(|mm| mm.get("baseScore"))
                        {
                            if let Some(f) = s.as_f64() {
                                if best.is_none() || f > best_score {
                                    best = Some(s.clone());
                                    best_score = f;
                                }
                            }
                        }
                    }
                }
                let fix_versions = v
                    .get("fix")
                    .and_then(|f| f.get("versions"))
                    .cloned()
                    .unwrap_or(Value::Array(vec![]));
                let has_fix = fix_versions
                    .as_array()
                    .map(|a| !a.is_empty())
                    .unwrap_or(false);
                let vid = v.get("id").and_then(Value::as_str).map(String::from);
                let id_value = match &cve {
                    Some(c) => Value::String(c.clone()),
                    None => str_or_null(v.get("id")),
                };
                let mut f = finding(vec![
                    ("id", id_value),
                    ("summary", Value::String(summary)),
                    (
                        "severity",
                        v.get("severity").cloned().unwrap_or(Value::String(String::new())),
                    ),
                    ("cvss", best.unwrap_or(Value::Null)),
                    ("package", str_field(&a, "name")),
                    ("version", str_field(&a, "version")),
                    ("ecosystem", str_field(&a, "type")),
                    ("fix_versions", fix_versions),
                    (
                        "status",
                        Value::String(
                            if has_fix { "fix_available" } else { "no_fix" }.into(),
                        ),
                    ),
                ]);
                if let (Some(c), Some(id)) = (&cve, &vid) {
                    if id != c {
                        f.insert("source_id".into(), Value::String(id.clone()));
                    }
                }
                findings.push(f);
            }
        }
        "opengrep" => {
            let sev_map = |s: &str| match s {
                "ERROR" => "high",
                "WARNING" => "medium",
                "INFO" => "low",
                _ => "",
            };
            for r in raw
                .get("results")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default()
            {
                let extra = r.get("extra").cloned().unwrap_or(Value::Null);
                let meta = extra.get("metadata").cloned().unwrap_or(Value::Null);
                let mut path = r
                    .get("path")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                // The scan target is mounted at /target; report
                // paths relative to it so reports stay portable.
                if let Some(stripped) = path.strip_prefix("/target/") {
                    path = stripped.to_string();
                }
                findings.push(finding(vec![
                    ("rule", str_field(&r, "check_id")),
                    (
                        "severity",
                        Value::String(
                            sev_map(
                                extra
                                    .get("severity")
                                    .and_then(Value::as_str)
                                    .unwrap_or(""),
                            )
                            .into(),
                        ),
                    ),
                    ("message", str_field(&extra, "message")),
                    ("file", Value::String(path)),
                    (
                        "line",
                        r.get("start")
                            .and_then(|s| s.get("line"))
                            .cloned()
                            .unwrap_or(Value::Null),
                    ),
                    ("category", str_field(&meta, "category")),
                    ("cwe", str_field(&meta, "cwe")),
                ]));
            }
        }
        "trivy-config" => {
            let sev_map = |s: &str| match s {
                "CRITICAL" => "critical",
                "HIGH" => "high",
                "MEDIUM" => "medium",
                "LOW" => "low",
                "UNKNOWN" => "unknown",
                _ => "",
            };
            for res in raw
                .get("Results")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default()
            {
                for m in res
                    .get("Misconfigurations")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default()
                {
                    let status = m.get("Status");
                    if !(status.is_none()
                        || status.and_then(Value::as_str) == Some("FAIL"))
                    {
                        continue;
                    }
                    findings.push(finding(vec![
                        ("rule", str_field(&m, "ID")),
                        (
                            "severity",
                            Value::String(
                                sev_map(
                                    m.get("Severity")
                                        .and_then(Value::as_str)
                                        .unwrap_or(""),
                                )
                                .into(),
                            ),
                        ),
                        ("message", str_field(&m, "Title")),
                        ("description", str_field(&m, "Description")),
                        ("resolution", str_field(&m, "Resolution")),
                        ("file", str_field(&res, "Target")),
                        (
                            "line",
                            m.get("CauseMetadata")
                                .and_then(|c| c.get("StartLine"))
                                .cloned()
                                .unwrap_or(Value::Null),
                        ),
                        ("config_type", str_field(&res, "Type")),
                    ]));
                }
            }
        }
        _ => {}
    }
    findings
}

// ---------------------------------------------------------------- evaluation

pub fn read_tool_exit(out_dir: &Path, spec: &ToolSpec) -> Option<i32> {
    let text = std::fs::read_to_string(out_dir.join(spec.exit_file)).ok()?;
    text.trim().parse::<i32>().ok()
}

/// Decide one check's status from its exit code and output file.
/// A check that failed must never look like a check that found
/// nothing: unparseable output is "invalid", a missing output or an
/// unexpected exit code is "error", a check cut off by the container
/// timeout is "timeout", and only a tool that demonstrably finished
/// gets "passed" / "findings" / "not_applicable".
pub fn evaluate_tool(tool: &str, out_dir: &Path, timed_out: bool) -> Map<String, Value> {
    let spec = tool_spec(tool);
    let exit_code = read_tool_exit(out_dir, &spec);
    let mut entry = Map::new();
    entry.insert("status".into(), Value::Null);
    entry.insert(
        "exit_code".into(),
        exit_code.map(|c| Value::from(c)).unwrap_or(Value::Null),
    );
    entry.insert("findings".into(), Value::Array(vec![]));

    let out_path = out_dir.join(spec.output);
    if out_path.exists() {
        let raw: Value = match std::fs::read_to_string(&out_path)
            .ok()
            .and_then(|text| serde_json::from_str(&text).ok())
        {
            Some(v) => v,
            None => {
                entry.insert("status".into(), Value::String("invalid".into()));
                entry.insert(
                    "detail".into(),
                    Value::String(format!("{} is not valid JSON", spec.output)),
                );
                return entry;
            }
        };
        if let Some(code) = exit_code {
            if !spec.ok_exits.contains(&code) {
                entry.insert("status".into(), Value::String("error".into()));
                entry.insert(
                    "detail".into(),
                    Value::String(format!("tool exited with {code}")),
                );
                return entry;
            }
        }
        let findings = extract_findings(tool, &raw);
        entry.insert(
            "findings".into(),
            Value::Array(findings.iter().map(|f| Value::Object(f.clone())).collect()),
        );
        if tool == "syft" {
            let n = raw
                .get("components")
                .and_then(Value::as_array)
                .map(|a| a.len())
                .unwrap_or(0);
            entry.insert("artifacts".into(), Value::from(n));
        }
        if tool == "trivy-config" {
            let n = raw
                .get("Results")
                .and_then(Value::as_array)
                .map(|a| a.len())
                .unwrap_or(0);
            entry.insert("artifacts".into(), Value::from(n));
        }
        if tool == "opengrep" {
            let n = raw
                .get("paths")
                .and_then(|p| p.get("scanned"))
                .and_then(Value::as_array)
                .map(|a| a.len())
                .unwrap_or(0);
            entry.insert("artifacts".into(), Value::from(n));
            let errors = raw
                .get("errors")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            if !errors.is_empty() && findings.is_empty() {
                entry.insert("status".into(), Value::String("error".into()));
                entry.insert(
                    "detail".into(),
                    Value::String(format!(
                        "opengrep reported {} error(s) and produced no findings",
                        errors.len()
                    )),
                );
                return entry;
            }
        }
        if !findings.is_empty() {
            entry.insert("status".into(), Value::String("findings".into()));
            return entry;
        }
        // No findings: distinguish "scanned and clean" from "there
        // was nothing for this check to scan" (not_applicable).
        let artifacts = entry.get("artifacts").and_then(Value::as_u64);
        let na_reason = if tool == "trivy-config" && artifacts == Some(0) {
            Some("no IaC/config files (Terraform, Dockerfile, Kubernetes, ...) found in the target")
        } else if tool == "opengrep" && artifacts == Some(0) {
            Some("no files matched the languages covered by the bundled rule set")
        } else if tool == "syft" && artifacts == Some(0) {
            Some("no packages identified in the target; the SBOM is empty")
        } else {
            None
        };
        if let Some(reason) = na_reason {
            entry.insert(
                "status".into(),
                Value::String("not_applicable".into()),
            );
            entry.insert("detail".into(), Value::String(reason.into()));
        } else {
            entry.insert("status".into(), Value::String("passed".into()));
        }
        return entry;
    }
    // No output file at all.
    if exit_code.map(|c| spec.missing_ok_exits.contains(&c)).unwrap_or(false) {
        entry.insert("status".into(), Value::String("passed".into()));
    } else if timed_out && exit_code.is_none() {
        entry.insert("status".into(), Value::String("timeout".into()));
        entry.insert(
            "detail".into(),
            Value::String("container timed out before this check finished".into()),
        );
    } else {
        entry.insert("status".into(), Value::String("error".into()));
        let detail = match exit_code {
            None => "tool did not run to completion (no exit code recorded)".to_string(),
            Some(code) => format!("tool exited with {code} and produced no output"),
        };
        entry.insert("detail".into(), Value::String(detail));
    }
    entry
}

// ---------------------------------------------------------------- provenance

/// Hand-rolled equivalent of the Python regex
/// \d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?  (leftmost match).
pub fn find_version(text: &str) -> Option<String> {
    let b = text.as_bytes();
    let digit_run = |mut i: usize| -> usize {
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        i
    };
    let mut start = 0;
    while start < b.len() {
        if b[start].is_ascii_digit() {
            let mut i = digit_run(start);
            let mut ok = i > start;
            for _ in 0..2 {
                if ok && i < b.len() && b[i] == b'.' {
                    let j = digit_run(i + 1);
                    ok = j > i + 1;
                    i = j;
                } else {
                    ok = false;
                }
            }
            if ok {
                let mut end = i;
                if i < b.len() && (b[i] == b'-' || b[i] == b'+') {
                    let mut j = i + 1;
                    while j < b.len()
                        && (b[j].is_ascii_alphanumeric()
                            || b[j] == b'.'
                            || b[j] == b'-')
                    {
                        j += 1;
                    }
                    if j > i + 1 {
                        end = j;
                    }
                }
                return Some(text[start..end].to_string());
            }
        }
        start += 1;
    }
    None
}

/// Parse the version banners the tools printed about themselves.
pub fn read_tool_versions(out_dir: &Path, profile: &str) -> Map<String, Value> {
    let mut versions = Map::new();
    let text = match std::fs::read_to_string(out_dir.join("versions.txt")) {
        Ok(t) => t,
        Err(_) => return versions,
    };
    let mut raw_by_tool: Vec<(String, Vec<String>)> = Vec::new();
    for line in text.lines() {
        if let Some(name) = line.strip_prefix("== ") {
            raw_by_tool.push((name.trim().to_string(), Vec::new()));
        } else if let Some((_, lines)) = raw_by_tool.last_mut() {
            lines.push(line.to_string());
        }
    }
    for tool in profile_tools(profile) {
        let raw = raw_by_tool
            .iter()
            .find(|(name, _)| name == tool)
            .map(|(_, lines)| lines.join("\n").trim().to_string())
            .unwrap_or_default();
        if raw.is_empty() {
            continue;
        }
        let mut entry = Map::new();
        entry.insert(
            "version".into(),
            find_version(&raw).map(Value::String).unwrap_or(Value::Null),
        );
        entry.insert("raw".into(), Value::String(raw));
        versions.insert(tool.into(), Value::Object(entry));
    }
    versions
}

pub fn read_grype_db_info(out_dir: &Path) -> Option<Value> {
    let data: Value =
        serde_json::from_str(&std::fs::read_to_string(out_dir.join("grype-db.json")).ok()?)
            .ok()?;
    if !data.is_object() {
        return None;
    }
    let mut entry = Map::new();
    entry.insert(
        "built".into(),
        data.get("built").cloned().unwrap_or(Value::Null),
    );
    let schema = if data.get("schemaVersion").is_some() {
        data.get("schemaVersion").cloned().unwrap_or(Value::Null)
    } else {
        data.get("schema_version").cloned().unwrap_or(Value::Null)
    };
    entry.insert("schema_version".into(), schema);
    Some(Value::Object(entry))
}

pub fn read_trivy_checks_info(out_dir: &Path) -> Option<Value> {
    let meta: Value = serde_json::from_str(
        &std::fs::read_to_string(out_dir.join("trivy-checks.json")).ok()?,
    )
    .ok()?;
    let digest = meta.get("Digest")?;
    if digest.is_null() || digest.as_str() == Some("") {
        return None;
    }
    let mut entry = Map::new();
    entry.insert("digest".into(), digest.clone());
    Some(Value::Object(entry))
}

pub fn read_opengrep_rules_info(out_dir: &Path) -> Option<Value> {
    let commit = std::fs::read_to_string(out_dir.join("opengrep-rules-version.txt"))
        .ok()?
        .trim()
        .to_string();
    if commit.is_empty() {
        return None;
    }
    let mut entry = Map::new();
    entry.insert("commit".into(), Value::String(commit));
    Some(Value::Object(entry))
}

pub fn read_secute_rules_info(out_dir: &Path) -> Option<Value> {
    let text = std::fs::read_to_string(out_dir.join("secute-rules.sha256")).ok()?;
    let digest = text.split_whitespace().next()?.to_string();
    if digest.is_empty() {
        return None;
    }
    let mut entry = Map::new();
    entry.insert("sha256".into(), Value::String(digest));
    Some(Value::Object(entry))
}

/// Best-effort, read-only evidence about the target's git state.
pub fn target_git_info(target: &str) -> Option<Value> {
    let git = |args: &[&str]| -> Option<String> {
        let out = Command::new("git")
            .arg("-C")
            .arg(target)
            .args(args)
            .output()
            .ok()?;
        if out.status.success() {
            Some(String::from_utf8_lossy(&out.stdout).trim().to_string())
        } else {
            None
        }
    };
    let mut entry = Map::new();
    entry.insert(
        "commit".into(),
        Value::String(git(&["rev-parse", "HEAD"])?),
    );
    entry.insert(
        "branch".into(),
        Value::String(git(&["rev-parse", "--abbrev-ref", "HEAD"])?),
    );
    entry.insert(
        "dirty".into(),
        Value::Bool(!git(&["status", "--porcelain"])?.is_empty()),
    );
    Some(Value::Object(entry))
}

pub fn scanner_image_info() -> Option<Value> {
    let proc = docker(&["image", "inspect", IMAGE], None).ok()?;
    if proc.returncode != 0 {
        return None;
    }
    let data: Value = serde_json::from_str(&proc.stdout).ok()?;
    let first = data.as_array()?.first()?;
    let mut entry = Map::new();
    entry.insert(
        "id".into(),
        first.get("Id").cloned().unwrap_or(Value::Null),
    );
    entry.insert(
        "repo_digests".into(),
        first
            .get("RepoDigests")
            .cloned()
            .unwrap_or(Value::Array(vec![])),
    );
    Some(Value::Object(entry))
}

/// SHA256 and size of each tool's raw output, for later verification.
pub fn raw_output_hashes(out_dir: &Path, profile: &str) -> Map<String, Value> {
    let mut hashes = Map::new();
    for tool in profile_tools(profile) {
        let name = tool_spec(tool).output;
        let path = out_dir.join(name);
        if !path.exists() {
            continue;
        }
        let bytes = std::fs::read(&path).unwrap_or_default();
        let digest = Sha256::digest(&bytes);
        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        let mut entry = Map::new();
        entry.insert("sha256".into(), Value::String(hex));
        entry.insert("bytes".into(), Value::from(bytes.len() as u64));
        hashes.insert(name.into(), Value::Object(entry));
    }
    hashes
}

pub fn build_provenance(
    out_dir: &Path,
    target: &str,
    profile: &str,
    network: &str,
    timeout: u64,
    started_at: &str,
    finished_at: &str,
) -> Value {
    let mut prov = Map::new();
    prov.insert(
        "harness_version".into(),
        Value::String(HARNESS_VERSION.into()),
    );
    prov.insert("started_at".into(), Value::String(started_at.into()));
    prov.insert("finished_at".into(), Value::String(finished_at.into()));
    let mut settings = Map::new();
    settings.insert("profile".into(), Value::String(profile.into()));
    settings.insert("network".into(), Value::String(network.into()));
    settings.insert("timeout".into(), Value::from(timeout));
    prov.insert("settings".into(), Value::Object(settings));
    prov.insert(
        "scanner_image".into(),
        scanner_image_info().unwrap_or(Value::Null),
    );
    prov.insert(
        "tools".into(),
        Value::Object(read_tool_versions(out_dir, profile)),
    );
    prov.insert(
        "target_git".into(),
        target_git_info(target).unwrap_or(Value::Null),
    );
    prov.insert(
        "raw_outputs".into(),
        Value::Object(raw_output_hashes(out_dir, profile)),
    );
    if let Some(info) = read_grype_db_info(out_dir) {
        prov.insert("grype_db".into(), info);
    }
    if let Some(info) = read_opengrep_rules_info(out_dir) {
        prov.insert("opengrep_rules".into(), info);
    }
    if let Some(info) = read_secute_rules_info(out_dir) {
        prov.insert("secute_rules".into(), info);
    }
    if let Some(info) = read_trivy_checks_info(out_dir) {
        prov.insert("trivy_checks".into(), info);
    }
    Value::Object(prov)
}

// ---------------------------------------------------------------- normalize

pub fn normalize(
    out_dir: &Path,
    target: &str,
    profile: &str,
    exit_code: Option<i32>,
    log: &str,
    timed_out: bool,
    provenance: Option<Value>,
) -> Value {
    let mut tools = Map::new();
    for tool in profile_tools(profile) {
        tools.insert(tool.into(), Value::Object(evaluate_tool(tool, out_dir, timed_out)));
    }
    // grype consumes syft's SBOM: if syft did not produce one, a
    // grype failure is a knock-on effect, so say so.
    let tool_names: Vec<String> = tools.keys().cloned().collect();
    for tool in tool_names {
        let depends_on = tool_spec(&tool).depends_on;
        if let Some(dep) = depends_on {
            let dep_status = tools
                .get(dep)
                .and_then(|e| e.get("status"))
                .and_then(Value::as_str)
                .map(String::from);
            let entry = tools.get_mut(&tool).unwrap().as_object_mut().unwrap();
            let status = entry
                .get("status")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            if status == "passed" && dep_status.as_deref() == Some("not_applicable") {
                entry.insert(
                    "status".into(),
                    Value::String("not_applicable".into()),
                );
                entry.insert(
                    "detail".into(),
                    Value::String(format!(
                        "input from {dep} contained nothing to check ({dep}: not_applicable)"
                    )),
                );
            } else if (status == "error" || status == "timeout")
                && !dep_status
                    .as_deref()
                    .map(|s| OK_STATUSES.contains(&s))
                    .unwrap_or(false)
            {
                let existing = entry
                    .get("detail")
                    .and_then(Value::as_str)
                    .unwrap_or("check did not complete")
                    .to_string();
                entry.insert(
                    "detail".into(),
                    Value::String(format!(
                        "input from {dep} unavailable ({dep}: {}); {existing}",
                        dep_status.as_deref().unwrap_or("None")
                    )),
                );
            }
        }
    }
    let ok = tools
        .values()
        .filter(|e| {
            e.get("status")
                .and_then(Value::as_str)
                .map(|s| OK_STATUSES.contains(&s))
                .unwrap_or(false)
        })
        .count();
    let overall = if !tools.is_empty() && ok == tools.len() {
        "complete"
    } else if ok > 0 {
        "partial"
    } else {
        "failed"
    };
    let total_findings: usize = tools
        .values()
        .map(|e| {
            e.get("findings")
                .and_then(Value::as_array)
                .map(|a| a.len())
                .unwrap_or(0)
        })
        .sum();
    let mut summary = Map::new();
    summary.insert("total_findings".into(), Value::from(total_findings));
    summary.insert("tools_ok".into(), Value::from(ok));
    summary.insert("tools_failed".into(), Value::from(tools.len() - ok));

    let mut report = Map::new();
    report.insert("schema_version".into(), Value::from(REPORT_SCHEMA_VERSION));
    report.insert("target".into(), Value::String(target.into()));
    report.insert("profile".into(), Value::String(profile.into()));
    report.insert("finished_at".into(), Value::String(now_iso_seconds()));
    report.insert(
        "container_exit_code".into(),
        exit_code.map(Value::from).unwrap_or(Value::Null),
    );
    report.insert("timed_out".into(), Value::Bool(timed_out));
    report.insert("status".into(), Value::String(overall.into()));
    report.insert("tools".into(), Value::Object(tools));
    report.insert("summary".into(), Value::Object(summary));
    if let Some(prov) = provenance {
        report.insert("provenance".into(), prov);
    }
    if !log.is_empty() {
        let tail: String = {
            let chars: Vec<char> = log.chars().collect();
            let start = chars.len().saturating_sub(2000);
            chars[start..].iter().collect()
        };
        report.insert("log_tail".into(), Value::String(tail));
    }
    let report = Value::Object(report);
    let text = serde_json::to_string_pretty(&report).unwrap();
    let _ = std::fs::write(out_dir.join("report.json"), text);
    report
}
