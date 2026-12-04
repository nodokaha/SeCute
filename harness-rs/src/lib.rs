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
pub const HARNESS_VERSION: &str = "0.8.0";
pub const REPORT_SCHEMA_VERSION: u64 = 2;

pub fn profiles() -> Vec<(&'static str, Vec<&'static str>)> {
    vec![
        ("repo", vec!["gitleaks", "osv-scanner", "sca-manifest"]),
        ("sbom", vec!["syft", "grype"]),
        ("sast", vec!["opengrep"]),
        ("iac", vec!["trivy-config"]),
        ("ci", vec!["zizmor"]),
        (
            "full",
            vec![
                "gitleaks",
                "osv-scanner",
                "sca-manifest",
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
        "sca-manifest" => "osv-scanner --version",
        "syft" => "syft version",
        "grype" => "grype version",
        "opengrep" => "opengrep --version",
        "trivy-config" => "trivy --version",
        "zizmor" => "zizmor --version",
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
        "sca-manifest" => ToolSpec {
            output: "osv-manifest.json",
            exit_file: "osv-manifest.exit",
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
        // zizmor exits 0 when clean and 14 when it reports
        // findings (verified against 1.33.1); anything else is an
        // error.
        "zizmor" => ToolSpec {
            output: "zizmor.json",
            exit_file: "zizmor.exit",
            ok_exits: &[0, 14],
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
        // osv-scanner v2: `scan source` is the explicit form.
        // --offline uses the OSV DBs baked into the image (an
        // ecosystem without a baked DB fails loudly, exit 127,
        // rather than silently reporting nothing); --no-resolve
        // keeps v1 semantics — v2's default transitive resolution
        // needs the network and reports resolved duplicates
        // alongside the lockfile's own packages. --recursive and
        // --no-ignore restore v1's walk: v2 neither descends
        // into subdirectories nor scans gitignored files by
        // default, which silently missed lockfiles that v1
        // found (a nested package-lock.json, a gitignored
        // Cargo.lock).
        lines.push(
            "osv-scanner scan source --recursive --no-ignore --no-resolve --offline --format json --output-file /out/osv.json /target > /out/osv.log 2>&1; echo $? > /out/osv.exit"
                .into(),
        );
    }
    if tools.contains(&"sca-manifest") {
        // The harness prepared /out/osv-manifest-input.cdx.json
        // (exact-pinned direct dependencies only) before the
        // container started; it exists only when there is at
        // least one exact pin to check. (--sbom is deprecated in
        // osv-scanner v2 but functional in 2.7.1, and it is the
        // only form that scans a file outside the target tree.)
        lines.push(
            "if [ -f /out/osv-manifest-input.cdx.json ]; then osv-scanner scan source --no-resolve --offline --format json --output-file /out/osv-manifest.json --sbom /out/osv-manifest-input.cdx.json > /out/osv-manifest.log 2>&1; echo $? > /out/osv-manifest.exit; else echo '{\"results\": []}' > /out/osv-manifest.json; echo 0 > /out/osv-manifest.exit; fi"
                .into(),
        );
    }
    if tools.contains(&"syft") {
        // --catalogers all: also run the catalogers syft does
        // not enable by default, so packages embedded in
        // artifacts that ship inside the target (jars, Go
        // binaries, cargo-auditable Rust binaries, archives)
        // reach the SBOM — and from there grype and the report's
        // coverage.basis — even when the repo has no lockfile
        // for that ecosystem.
        lines.push(
            "syft dir:/target --catalogers all -o cyclonedx-json=/out/sbom.cdx.json > /out/syft.log 2>&1; echo $? > /out/syft.exit"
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
    if tools.contains(&"zizmor") {
        // Count the workflow files first: with none present the
        // check is not_applicable, and zizmor itself would only
        // error on the empty directory. --no-online-audits keeps
        // the run fully offline (the audits that need a GitHub
        // token stay off) under --network none.
        lines.push(
            "n=$(find /target/.github/workflows -maxdepth 1 -type f \\( -name '*.yml' -o -name '*.yaml' \\) 2>/dev/null | wc -l); echo $n > /out/zizmor-workflows.txt; if [ \"$n\" -gt 0 ]; then zizmor --format json --no-online-audits /target/.github/workflows > /out/zizmor.json 2> /out/zizmor.log; echo $? > /out/zizmor.exit; else echo '[]' > /out/zizmor.json; echo 0 > /out/zizmor.exit; fi"
                .into(),
        );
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
        "osv-scanner" | "sca-manifest" => {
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
        "zizmor" => {
            // zizmor's JSON is a top-level array of findings.
            if let Some(items) = raw.as_array() {
                for f in items {
                    let det = f.get("determinations").cloned().unwrap_or(Value::Null);
                    let loc = f
                        .get("locations")
                        .and_then(Value::as_array)
                        .and_then(|a| a.first())
                        .cloned()
                        .unwrap_or(Value::Null);
                    let mut path = loc
                        .get("symbolic")
                        .and_then(|s| s.get("key"))
                        .and_then(|k| k.get("Local"))
                        .and_then(|l| l.get("verbatim_path"))
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    if let Some(stripped) = path.strip_prefix("/target/") {
                        path = stripped.to_string();
                    }
                    // zizmor rows are 0-based; report lines 1-based.
                    let line = loc
                        .get("concrete")
                        .and_then(|c| c.get("location"))
                        .and_then(|l| l.get("start_point"))
                        .and_then(|p| p.get("row"))
                        .and_then(Value::as_u64)
                        .map(|r| Value::from(r + 1))
                        .unwrap_or(Value::Null);
                    let lower = |v: &Value| {
                        Value::String(
                            v.as_str().unwrap_or("").to_lowercase(),
                        )
                    };
                    findings.push(finding(vec![
                        ("rule", str_field(f, "ident")),
                        ("severity", lower(&det.get("severity").cloned().unwrap_or(Value::Null))),
                        ("confidence", lower(&det.get("confidence").cloned().unwrap_or(Value::Null))),
                        ("message", str_field(f, "desc")),
                        ("url", str_field(f, "url")),
                        ("file", Value::String(path)),
                        ("line", line),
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
        if tool == "zizmor" {
            // The scan script records how many workflow files it
            // found; zizmor's own output has no scanned-count.
            let n = std::fs::read_to_string(out_dir.join("zizmor-workflows.txt"))
                .ok()
                .and_then(|t| t.trim().parse::<u64>().ok())
                .unwrap_or(0);
            entry.insert("artifacts".into(), Value::from(n));
        }
        if tool == "sca-manifest" {
            // artifacts = exact pins actually checked, per the
            // prepared inventory.
            if let Some((_, _, pins)) = manifest_inventory_stats(out_dir) {
                entry.insert("artifacts".into(), Value::from(pins as u64));
            }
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
        if tool == "sca-manifest" {
            // Nothing found. Whether that means "checked and
            // clean" or "there was nothing this fallback could
            // check" is decided by the prepared inventory.
            if let Some((manifests, _deps, pins)) = manifest_inventory_stats(out_dir) {
                if pins == 0 {
                    let reason = if manifests == 0 {
                        "no Cargo or Gradle manifests found in the target"
                    } else {
                        "manifests found, but no exact-pinned dependencies to check (see coverage for the unresolved declarations)"
                    };
                    entry.insert(
                        "status".into(),
                        Value::String("not_applicable".into()),
                    );
                    entry.insert("detail".into(), Value::String(reason.into()));
                    return entry;
                }
            }
        }
        // No findings: distinguish "scanned and clean" from "there
        // was nothing for this check to scan" (not_applicable).
        let artifacts = entry.get("artifacts").and_then(Value::as_u64);
        let na_reason = if tool == "trivy-config" && artifacts == Some(0) {
            Some("no IaC/config files (Terraform, Dockerfile, Kubernetes, ...) found in the target")
        } else if tool == "zizmor" && artifacts == Some(0) {
            Some("no GitHub Actions workflow files (.github/workflows/*.yml) found in the target")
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

// ---------------------------------------------------------------- manifest inventory & coverage
//
// Coverage answers a question the per-tool statuses cannot: "what
// did this run actually look at, per ecosystem?" A target whose only
// lockfile is an npm one makes the dependency checks green for npm
// and silent for everything else; before this section existed, that
// silence was indistinguishable from a clean scan. The inventory is
// a read-only walk of the target (never a build, never a lockfile
// generation — see docs/plan-coverage-expansion.md), and coverage is
// derived from it plus whatever the SBOM identified from artifacts.

/// Ecosystems coverage is reported for, in report order. Names match
/// OSV's ecosystem strings where OSV has one.
pub const COVERAGE_ECOSYSTEMS: &[&str] = &[
    "crates.io", "npm", "PyPI", "Maven", "Go", "RubyGems", "Packagist",
    "NuGet", "Hex", "Pub",
];

fn lockfile_ecosystem(name: &str) -> Option<&'static str> {
    match name {
        "Cargo.lock" => Some("crates.io"),
        "package-lock.json" | "yarn.lock" | "pnpm-lock.yaml" => Some("npm"),
        // osv-scanner parses requirements.txt directly, so for
        // coverage purposes it counts as a machine-readable source
        // of pinned versions, like the true lockfiles below.
        "poetry.lock" | "Pipfile.lock" | "uv.lock" | "pdm.lock" => Some("PyPI"),
        "pom.xml" | "gradle.lockfile" | "buildscript-gradle.lockfile"
        | "verification-metadata.xml" => Some("Maven"),
        "go.sum" => Some("Go"),
        "Gemfile.lock" => Some("RubyGems"),
        "composer.lock" => Some("Packagist"),
        "packages.lock.json" => Some("NuGet"),
        "mix.lock" => Some("Hex"),
        "pubspec.lock" => Some("Pub"),
        _ => None,
    }
}

fn manifest_ecosystem(name: &str) -> Option<&'static str> {
    match name {
        "Cargo.toml" => Some("crates.io"),
        "package.json" => Some("npm"),
        "pyproject.toml" | "setup.py" | "Pipfile" => Some("PyPI"),
        "build.gradle" | "build.gradle.kts" | "settings.gradle"
        | "settings.gradle.kts" => Some("Maven"),
        "go.mod" => Some("Go"),
        "Gemfile" => Some("RubyGems"),
        "composer.json" => Some("Packagist"),
        _ => None,
    }
}

const WALK_SKIP_DIRS: &[&str] = &[
    ".git", "node_modules", "target", "vendor", "__pycache__", ".venv",
];

/// Relative paths of every file under root (sorted, bounded).
fn walk_files(root: &Path) -> Vec<String> {
    fn rec(dir: &Path, prefix: &str, depth: usize, out: &mut Vec<String>) {
        if depth > 8 || out.len() > 20_000 {
            return;
        }
        let entries = match std::fs::read_dir(dir) {
            Ok(e) => e,
            Err(_) => return,
        };
        let mut entries: Vec<_> = entries.flatten().collect();
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let name = entry.file_name().to_string_lossy().into_owned();
            let rel = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}/{name}")
            };
            let is_dir = entry.file_type().map(|t| t.is_dir()).unwrap_or(false);
            if is_dir {
                if !WALK_SKIP_DIRS.contains(&name.as_str()) {
                    rec(&entry.path(), &rel, depth + 1, out);
                }
            } else {
                out.push(rel);
            }
        }
    }
    let mut out = Vec::new();
    rec(root, "", 0, &mut out);
    out
}

fn is_plain_version(s: &str) -> bool {
    !s.is_empty()
        && s.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false)
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+' | '_'))
}

/// Classify a Cargo version requirement. Only an explicit `=x.y.z`
/// is an exact pin: a bare "1.2" is a caret range in Cargo
/// semantics, and matching a range against a vulnerability DB
/// without resolving it would invent a version the target may not
/// use. Everything else is reported unresolved, with the reason.
fn cargo_requirement(req: &str) -> (Option<String>, Option<String>) {
    let s = req.trim();
    if s.is_empty() {
        return (None, Some("empty version requirement".into()));
    }
    if s.contains(',') {
        return (
            None,
            Some(format!(
                "version requirement \"{s}\" has multiple comparators; not a single exact pin"
            )),
        );
    }
    if let Some(v) = s.strip_prefix('=') {
        let v = v.trim();
        if is_plain_version(v) {
            return (Some(v.to_string()), None);
        }
        return (None, Some(format!("version requirement \"{s}\" is not a plain version")));
    }
    if s.starts_with(['<', '>', '~', '^']) || s.contains('*') {
        return (
            None,
            Some(format!(
                "version requirement \"{s}\" is a range, not an exact pin"
            )),
        );
    }
    (
        None,
        Some(format!(
            "version requirement \"{s}\" is a range (Cargo caret semantics), not an exact pin"
        )),
    )
}

/// Classify a Gradle version string. Plain versions are Gradle's
/// "required" versions and are treated as exact pins for this
/// best-effort fallback; dynamic (`+`), ranged (`[1.0,2.0)`),
/// `latest.*` and mutable `-SNAPSHOT` versions are not.
fn gradle_version(v: &str) -> (Option<String>, Option<String>) {
    let s = v.trim();
    if s.is_empty() {
        return (None, Some("empty version".into()));
    }
    if s.contains(['+', '[', ']', '(', ')', '$', ' '])
        || s.to_ascii_lowercase().starts_with("latest")
    {
        return (
            None,
            Some(format!("version \"{s}\" is dynamic or a range, not an exact pin")),
        );
    }
    if s.ends_with("-SNAPSHOT") {
        return (None, Some(format!("version \"{s}\" is a mutable snapshot")));
    }
    // Gradle versions may carry qualifiers (31.1-jre, 2.0.Final):
    // letters are fine as long as the string is a single concrete
    // version token containing a digit.
    if s.chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        && s.chars().any(|c| c.is_ascii_digit())
    {
        return (Some(s.to_string()), None);
    }
    (None, Some(format!("version \"{s}\" is not a plain version")))
}

fn dep_entry(
    ecosystem: &str,
    name: &str,
    declared: &str,
    exact: Option<String>,
    reason: Option<String>,
    manifest: &str,
) -> Value {
    let mut d = Map::new();
    d.insert("ecosystem".into(), Value::String(ecosystem.into()));
    d.insert("name".into(), Value::String(name.into()));
    d.insert("declared".into(), Value::String(declared.into()));
    d.insert(
        "exact".into(),
        exact.map(Value::String).unwrap_or(Value::Null),
    );
    d.insert(
        "reason".into(),
        reason.map(Value::String).unwrap_or(Value::Null),
    );
    d.insert("manifest".into(), Value::String(manifest.into()));
    Value::Object(d)
}

// --- Cargo.toml (line-based subset parser) ----------------------
//
// Handles the shapes dependency declarations actually take:
// `name = "1.2"`, `name = { version = "=1.2", features = [...] }`
// (inline tables may span lines), and `[dependencies.name]`
// sub-tables. Workspace inheritance is resolved against the union
// of all [workspace.dependencies] tables in the target. This is a
// best-effort static read, not a TOML implementation.

fn toml_string_value(s: &str) -> Option<String> {
    let s = s.trim();
    if let Some(rest) = s.strip_prefix('"') {
        rest.split('"').next().map(|v| v.to_string())
    } else if let Some(rest) = s.strip_prefix('\'') {
        rest.split('\'').next().map(|v| v.to_string())
    } else {
        None
    }
}

/// Extract `key = "value"` / `key = true` pairs from an inline table
/// body (the text between the braces).
fn inline_table_fields(body: &str) -> Vec<(String, String)> {
    let mut fields = Vec::new();
    for part in body.split(',') {
        if let Some(eq) = part.find('=') {
            let key = part[..eq].trim().trim_matches('"').to_string();
            let val = part[eq + 1..].trim().to_string();
            if !key.is_empty() {
                fields.push((key, val));
            }
        }
    }
    fields
}

struct CargoDep {
    name: String,
    version: Option<String>,
    package: Option<String>,
    path: bool,
    git: bool,
    workspace: bool,
}

fn parse_cargo_manifests(
    files: &[(String, String)],
) -> (Vec<Value>, Vec<(String, String)>) {
    // files: (relative path, text). First pass: workspace deps.
    let mut workspace_reqs: Vec<(String, String)> = Vec::new(); // (name, req string)
    let mut deps: Vec<Value> = Vec::new();
    let mut raw: Vec<(String, Vec<CargoDep>)> = Vec::new();

    for (rel, text) in files {
        let mut section = String::new();
        let mut subdep: Option<CargoDep> = None;
        let mut crate_deps: Vec<CargoDep> = Vec::new();
        let mut pending: Option<(String, String)> = None; // (name, accumulated rhs)
        let flush_subdep = |subdep: &mut Option<CargoDep>,
                            crate_deps: &mut Vec<CargoDep>| {
            if let Some(d) = subdep.take() {
                crate_deps.push(d);
            }
        };
        for line in text.lines() {
            let line = line.trim();
            if line.starts_with('#') || line.is_empty() {
                continue;
            }
            if pending.is_none() && line.starts_with('[') && line.contains(']') {
                flush_subdep(&mut subdep, &mut crate_deps);
                section = line
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .trim()
                    .to_string();
                // [dependencies.foo] / [workspace.dependencies.foo]
                let parts: Vec<&str> = section.split('.').collect();
                let is_dep_table = |p: &[&str]| -> Option<String> {
                    if p.len() >= 2
                        && (p[p.len() - 2] == "dependencies"
                            || p[p.len() - 2] == "dev-dependencies"
                            || p[p.len() - 2] == "build-dependencies")
                    {
                        Some(p[p.len() - 1].trim_matches('"').to_string())
                    } else {
                        None
                    }
                };
                if let Some(name) = is_dep_table(&parts) {
                    subdep = Some(CargoDep {
                        name,
                        version: None,
                        package: None,
                        path: false,
                        git: false,
                        workspace: false,
                    });
                }
                continue;
            }
            let in_deps = section == "dependencies"
                || section == "dev-dependencies"
                || section == "build-dependencies"
                || section == "workspace.dependencies"
                || (section.starts_with("target.")
                    && (section.ends_with("dependencies")
                        || section.ends_with("dev-dependencies")
                        || section.ends_with("build-dependencies")));
            // Key/value lines inside a [dependencies.name] sub-table.
            if let Some(d) = subdep.as_mut() {
                if let Some(eq) = line.find('=') {
                    let key = line[..eq].trim();
                    let val = line[eq + 1..].trim();
                    match key {
                        "version" => d.version = toml_string_value(val),
                        "package" => d.package = toml_string_value(val),
                        "path" => d.path = true,
                        "git" => d.git = true,
                        "workspace" => d.workspace = val.starts_with("true"),
                        _ => {}
                    }
                }
                continue;
            }
            if !in_deps {
                continue;
            }
            // Accumulate multi-line inline tables / arrays.
            let (name, rhs) = match pending.take() {
                Some((n, mut acc)) => {
                    acc.push(' ');
                    acc.push_str(line);
                    if acc.matches('{').count() <= acc.matches('}').count()
                        && acc.matches('[').count() <= acc.matches(']').count()
                    {
                        (n, acc)
                    } else {
                        pending = Some((n, acc));
                        continue;
                    }
                }
                None => {
                    let eq = match line.find('=') {
                        Some(e) => e,
                        None => continue,
                    };
                    let name = line[..eq].trim().trim_matches('"').to_string();
                    let rhs = line[eq + 1..].trim().to_string();
                    if rhs.matches('{').count() > rhs.matches('}').count()
                        || rhs.matches('[').count() > rhs.matches(']').count()
                    {
                        pending = Some((name, rhs));
                        continue;
                    }
                    (name, rhs)
                }
            };
            if section == "workspace.dependencies" {
                if let Some(v) = toml_string_value(&rhs) {
                    workspace_reqs.push((name.clone(), v));
                } else if rhs.starts_with('{') {
                    let body = rhs.trim_start_matches('{').trim_end_matches('}');
                    for (k, v) in inline_table_fields(body) {
                        if k == "version" {
                            if let Some(vv) = toml_string_value(&v) {
                                workspace_reqs.push((name.clone(), vv));
                            }
                        }
                    }
                }
                continue;
            }
            let mut dep = CargoDep {
                name: name.clone(),
                version: None,
                package: None,
                path: false,
                git: false,
                workspace: false,
            };
            if let Some(v) = toml_string_value(&rhs) {
                dep.version = Some(v);
            } else if rhs.starts_with('{') {
                let body = rhs.trim_start_matches('{').trim_end_matches('}');
                for (k, v) in inline_table_fields(body) {
                    match k.as_str() {
                        "version" => dep.version = toml_string_value(&v),
                        "package" => dep.package = toml_string_value(&v),
                        "path" => dep.path = true,
                        "git" => dep.git = true,
                        "workspace" => dep.workspace = v.starts_with("true"),
                        _ => {}
                    }
                }
            }
            crate_deps.push(dep);
        }
        flush_subdep(&mut subdep, &mut crate_deps);
        raw.push((rel.clone(), crate_deps));
    }

    for (rel, crate_deps) in raw {
        for dep in crate_deps {
            let real_name = dep.package.clone().unwrap_or_else(|| dep.name.clone());
            let (declared, exact, reason) = if dep.path {
                (
                    String::new(),
                    None,
                    Some("path dependency; not a registry release".into()),
                )
            } else if dep.git {
                (
                    String::new(),
                    None,
                    Some("git dependency; not a registry release".into()),
                )
            } else if let Some(v) = &dep.version {
                let (e, r) = cargo_requirement(v);
                (v.clone(), e, r)
            } else if dep.workspace {
                match workspace_reqs.iter().find(|(n, _)| *n == dep.name) {
                    Some((_, req)) => {
                        let (e, r) = cargo_requirement(req);
                        (req.clone(), e, r)
                    }
                    None => (
                        String::new(),
                        None,
                        Some(
                            "version inherited from the workspace, but no matching [workspace.dependencies] entry was found"
                                .into(),
                        ),
                    ),
                }
            } else {
                (
                    String::new(),
                    None,
                    Some("no version declared in the manifest".into()),
                )
            };
            deps.push(dep_entry("crates.io", &real_name, &declared, exact, reason, &rel));
        }
    }
    (deps, workspace_reqs)
}

// --- Gradle version catalog (libs.versions.toml) ----------------

struct CatalogEntry {
    group: String,
    name: String,
    exact: Option<String>,
    declared: String,
    reason: Option<String>,
}

fn parse_version_catalog(text: &str) -> Vec<(String, CatalogEntry)> {
    let mut versions: Vec<(String, (Option<String>, Option<String>))> = Vec::new();
    let mut libraries: Vec<(String, CatalogEntry)> = Vec::new();
    let mut section = String::new();
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('#') || line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.contains(']') {
            section = line
                .trim_start_matches('[')
                .trim_end_matches(']')
                .trim()
                .to_string();
            continue;
        }
        let eq = match line.find('=') {
            Some(e) => e,
            None => continue,
        };
        let key = line[..eq].trim().trim_matches('"').to_string();
        let rhs = line[eq + 1..].trim().to_string();
        match section.as_str() {
            "versions" => {
                if let Some(v) = toml_string_value(&rhs) {
                    versions.push((key, gradle_version(&v)));
                } else {
                    versions.push((
                        key,
                        (
                            None,
                            Some("rich version (require/strictly/prefer) is not an exact pin".into()),
                        ),
                    ));
                }
            }
            "libraries" => {
                let entry = if let Some(s) = toml_string_value(&rhs) {
                    let parts: Vec<&str> = s.split(':').collect();
                    match parts.len() {
                        3 => {
                            let (e, r) = gradle_version(parts[2]);
                            CatalogEntry {
                                group: parts[0].into(),
                                name: parts[1].into(),
                                exact: e,
                                declared: parts[2].into(),
                                reason: r,
                            }
                        }
                        2 => CatalogEntry {
                            group: parts[0].into(),
                            name: parts[1].into(),
                            exact: None,
                            declared: String::new(),
                            reason: Some(
                                "no version in the catalog entry; expected from a platform/BOM".into(),
                            ),
                        },
                        _ => CatalogEntry {
                            group: String::new(),
                            name: key.clone(),
                            exact: None,
                            declared: s.clone(),
                            reason: Some("unrecognized catalog entry shape".into()),
                        },
                    }
                } else if rhs.starts_with('{') {
                    let body = rhs.trim_start_matches('{').trim_end_matches('}');
                    let fields = inline_table_fields(body);
                    let get = |k: &str| {
                        fields
                            .iter()
                            .find(|(fk, _)| fk == k)
                            .and_then(|(_, v)| toml_string_value(v))
                    };
                    let (group, name) = match get("module") {
                        Some(m) => {
                            let mut it = m.splitn(2, ':');
                            (
                                it.next().unwrap_or("").to_string(),
                                it.next().unwrap_or("").to_string(),
                            )
                        }
                        None => (
                            get("group").unwrap_or_default(),
                            get("name").unwrap_or_else(|| key.clone()),
                        ),
                    };
                    let (declared, exact, reason) =
                        if let Some(v) = get("version") {
                            let (e, r) = gradle_version(&v);
                            (v, e, r)
                        } else if let Some(r) = fields
                            .iter()
                            .find(|(fk, _)| fk == "version.ref")
                            .and_then(|(_, v)| toml_string_value(v))
                        {
                            match versions.iter().find(|(n, _)| *n == r) {
                                Some((_, (e, rsn))) => (
                                    e.clone().unwrap_or_default(),
                                    e.clone(),
                                    rsn.clone(),
                                ),
                                None => (
                                    String::new(),
                                    None,
                                    Some(format!(
                                        "version.ref \"{r}\" not found in the catalog's [versions]"
                                    )),
                                ),
                            }
                        } else {
                            (
                                String::new(),
                                None,
                                Some(
                                    "no version in the catalog entry; expected from a platform/BOM"
                                        .into(),
                                ),
                            )
                        };
                    CatalogEntry { group, name, exact, declared, reason }
                } else {
                    CatalogEntry {
                        group: String::new(),
                        name: key.clone(),
                        exact: None,
                        declared: rhs.clone(),
                        reason: Some("unrecognized catalog entry shape".into()),
                    }
                };
                libraries.push((key, entry));
            }
            _ => {}
        }
    }
    libraries
}

// --- build.gradle / build.gradle.kts (line-based subset) --------

const GRADLE_CONFIGS: &[&str] = &[
    "implementation", "api", "compileOnly", "compileOnlyApi", "runtimeOnly",
    "testImplementation", "testRuntimeOnly", "testCompileOnly",
    "annotationProcessor", "kapt", "classpath", "apiElements",
    "runtimeElements",
];

fn quoted_strings(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '"' || c == '\'' {
            let mut s = String::new();
            for c2 in chars.by_ref() {
                if c2 == c {
                    break;
                }
                s.push(c2);
            }
            out.push(s);
        }
    }
    out
}

fn catalog_lookup<'a>(
    catalog: &'a [(String, CatalogEntry)],
    accessor: &str,
) -> Option<&'a CatalogEntry> {
    let norm = |s: &str| {
        s.chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .collect::<String>()
            .to_lowercase()
    };
    let want = norm(accessor);
    catalog
        .iter()
        .find(|(alias, _)| norm(alias) == want)
        .map(|(_, e)| e)
}

fn parse_gradle_build(
    text: &str,
    rel: &str,
    catalog: &[(String, CatalogEntry)],
    catalog_rel: Option<&str>,
    deps: &mut Vec<Value>,
) {
    let mut bom_seen = false;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with("//") || line.is_empty() {
            continue;
        }
        let is_platform = line.contains("platform(") || line.contains("enforcedPlatform(");
        let has_config = GRADLE_CONFIGS.iter().any(|c| {
            line.contains(&format!("{c}("))
                || line.contains(&format!("{c} "))
                || line.contains(&format!("{c}\""))
                || line.contains(&format!("{c}'"))
        });
        if !is_platform && !has_config {
            continue;
        }
        // Catalog accessor: implementation(libs.foo.bar)
        if let Some(idx) = line.find("libs.") {
            let rest = &line[idx + 5..];
            let accessor: String = rest
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
                .collect();
            if !accessor.is_empty() && !accessor.starts_with("versions") {
                match catalog_lookup(catalog, &accessor) {
                    Some(e) => deps.push(dep_entry(
                        "Maven",
                        &format!("{}:{}", e.group, e.name),
                        &e.declared,
                        e.exact.clone(),
                        e.reason.clone(),
                        catalog_rel.unwrap_or(rel),
                    )),
                    None => deps.push(dep_entry(
                        "Maven",
                        &accessor,
                        "",
                        None,
                        Some(
                            "version catalog reference, but no matching entry in gradle/libs.versions.toml"
                                .into(),
                        ),
                        rel,
                    )),
                }
                continue;
            }
        }
        if line.contains("project(") || line.contains("files(") || line.contains("fileTree(") {
            continue; // internal / local dependencies are not ecosystem packages
        }
        let strings = quoted_strings(line);
        // Map notation: group: 'g', name: 'n', version: 'v'
        if line.contains("group") && line.contains("name") && strings.len() >= 2 {
            let version = if line.contains("version") && strings.len() >= 3 {
                Some(strings[2].clone())
            } else {
                None
            };
            let name = format!("{}:{}", strings[0], strings[1]);
            match version {
                Some(v) => {
                    let (e, r) = gradle_version(&v);
                    deps.push(dep_entry("Maven", &name, &v, e, r, rel));
                }
                None => deps.push(dep_entry(
                    "Maven",
                    &name,
                    "",
                    None,
                    Some("no version declared; expected from a platform/BOM or constraint".into()),
                    rel,
                )),
            }
            continue;
        }
        let first = match strings.first() {
            Some(s) => s.clone(),
            None => continue,
        };
        if first.contains('$') {
            deps.push(dep_entry(
                "Maven",
                &first,
                "",
                None,
                Some("interpolated coordinate; the version is a variable, not a literal".into()),
                rel,
            ));
            continue;
        }
        let parts: Vec<&str> = first.split(':').collect();
        if is_platform {
            bom_seen = true;
            deps.push(dep_entry(
                "Maven",
                &first,
                "",
                None,
                Some(
                    "platform/BOM import; the versions it manages are not visible in this file"
                        .into(),
                ),
                rel,
            ));
            continue;
        }
        match parts.len() {
            3 => {
                let (e, r) = gradle_version(parts[2]);
                deps.push(dep_entry(
                    "Maven",
                    &format!("{}:{}", parts[0], parts[1]),
                    parts[2],
                    e,
                    r,
                    rel,
                ));
            }
            2 => {
                deps.push(dep_entry(
                    "Maven",
                    &format!("{}:{}", parts[0], parts[1]),
                    "",
                    None,
                    Some(if bom_seen {
                        "no version declared; expected from the platform/BOM imported above"
                            .into()
                    } else {
                        "no version declared; expected from a platform/BOM or constraint".into()
                    }),
                    rel,
                ));
            }
            _ => {}
        }
    }
}

/// Walk the target once and describe what dependency evidence it
/// holds: lockfiles and manifests per ecosystem, plus the parsed
/// dependency declarations of the manifest formats the fallback
/// understands (Cargo.toml, Gradle). Pure file reading — nothing in
/// the target is executed or resolved.
pub fn inventory_target(target: &Path) -> Value {
    let mut lockfiles: Map<String, Value> = Map::new();
    let mut manifests: Map<String, Value> = Map::new();
    let push = |map: &mut Map<String, Value>, eco: &str, rel: &str| {
        let arr = map
            .entry(eco.to_string())
            .or_insert_with(|| Value::Array(vec![]));
        if let Some(a) = arr.as_array_mut() {
            a.push(Value::String(rel.to_string()));
        }
    };
    let files = walk_files(target);
    let mut cargo_files: Vec<(String, String)> = Vec::new();
    let mut catalog: Vec<(String, CatalogEntry)> = Vec::new();
    let mut catalog_rel: Option<String> = None;
    let mut gradle_files: Vec<(String, String)> = Vec::new();
    for rel in &files {
        let name = rel.rsplit('/').next().unwrap_or(rel);
        if name == "requirements.txt" || (name.starts_with("requirements") && name.ends_with(".txt")) {
            push(&mut lockfiles, "PyPI", rel);
            continue;
        }
        if let Some(eco) = lockfile_ecosystem(name) {
            push(&mut lockfiles, eco, rel);
        }
        if let Some(eco) = manifest_ecosystem(name) {
            push(&mut manifests, eco, rel);
        }
        if name == "Cargo.toml" {
            if let Ok(text) = std::fs::read_to_string(target.join(rel)) {
                cargo_files.push((rel.clone(), text));
            }
        }
        if rel.ends_with("gradle/libs.versions.toml") || name == "libs.versions.toml" {
            if let Ok(text) = std::fs::read_to_string(target.join(rel)) {
                catalog = parse_version_catalog(&text);
                catalog_rel = Some(rel.clone());
                push(&mut manifests, "Maven", rel);
            }
        }
        if name == "build.gradle" || name == "build.gradle.kts" {
            if let Ok(text) = std::fs::read_to_string(target.join(rel)) {
                gradle_files.push((rel.clone(), text));
            }
        }
    }
    let (mut deps, _) = parse_cargo_manifests(&cargo_files);
    for (rel, text) in &gradle_files {
        parse_gradle_build(text, rel, &catalog, catalog_rel.as_deref(), &mut deps);
    }
    let mut inv = Map::new();
    inv.insert("lockfiles".into(), Value::Object(lockfiles));
    inv.insert("manifests".into(), Value::Object(manifests));
    inv.insert("deps".into(), Value::Array(deps));
    Value::Object(inv)
}

/// The inventory for a run: the copy the harness prepared into the
/// output directory before the container ran, if there is one,
/// otherwise a fresh walk of the target.
pub fn load_inventory(out_dir: &Path, target: &str) -> Value {
    let prepared = out_dir.join("manifest-inventory.json");
    if let Ok(text) = std::fs::read_to_string(&prepared) {
        if let Ok(v) = serde_json::from_str(&text) {
            return v;
        }
    }
    inventory_target(Path::new(target))
}

/// Exact-pinned dependencies from the inventory, as (ecosystem,
/// name, version) triples.
pub fn exact_pins(inv: &Value) -> Vec<(String, String, String)> {
    let mut out = Vec::new();
    if let Some(deps) = inv.get("deps").and_then(Value::as_array) {
        for d in deps {
            if let (Some(eco), Some(name), Some(exact)) = (
                d.get("ecosystem").and_then(Value::as_str),
                d.get("name").and_then(Value::as_str),
                d.get("exact").and_then(Value::as_str),
            ) {
                out.push((eco.to_string(), name.to_string(), exact.to_string()));
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

/// Build the CycloneDX document the manifest fallback feeds to
/// osv-scanner: exactly the exact-pinned direct dependencies,
/// nothing resolved, nothing invented.
pub fn manifest_sbom(inv: &Value) -> Value {
    let mut components = Vec::new();
    for (eco, name, version) in exact_pins(inv) {
        let mut c = Map::new();
        c.insert("type".into(), Value::String("library".into()));
        c.insert("name".into(), Value::String(name.clone()));
        c.insert("version".into(), Value::String(version.clone()));
        let purl = match eco.as_str() {
            "crates.io" => format!("pkg:cargo/{name}@{version}"),
            "Maven" => {
                let mut it = name.splitn(2, ':');
                let group = it.next().unwrap_or("");
                let artifact = it.next().unwrap_or("");
                c.insert("group".into(), Value::String(group.into()));
                c.insert("name".into(), Value::String(artifact.into()));
                format!("pkg:maven/{group}/{artifact}@{version}")
            }
            _ => format!("pkg:generic/{name}@{version}"),
        };
        c.insert("purl".into(), Value::String(purl));
        components.push(Value::Object(c));
    }
    let mut doc = Map::new();
    doc.insert("bomFormat".into(), Value::String("CycloneDX".into()));
    doc.insert("specVersion".into(), Value::String("1.5".into()));
    doc.insert("version".into(), Value::from(1));
    doc.insert("components".into(), Value::Array(components));
    Value::Object(doc)
}

/// Prepare the manifest fallback for a run: inventory the target
/// and write the inventory into the output directory, where the
/// scan container can read it from /out. The exact-pin SBOM input
/// is written only when there is at least one exact pin to check —
/// its absence is the scan script's signal to skip the scanner.
/// Returns the inventory.
pub fn prepare_manifest_scan(target: &Path, out_dir: &Path) -> Value {
    let inv = inventory_target(target);
    let _ = std::fs::write(
        out_dir.join("manifest-inventory.json"),
        serde_json::to_string_pretty(&inv).unwrap_or_default(),
    );
    if !exact_pins(&inv).is_empty() {
        let sbom = manifest_sbom(&inv);
        let _ = std::fs::write(
            out_dir.join("osv-manifest-input.cdx.json"),
            serde_json::to_string_pretty(&sbom).unwrap_or_default(),
        );
    }
    inv
}

/// What the prepared inventory says about the manifest fallback:
/// (manifests seen, parsed dependency declarations, exact pins).
fn manifest_inventory_stats(out_dir: &Path) -> Option<(usize, usize, usize)> {
    let text = std::fs::read_to_string(out_dir.join("manifest-inventory.json")).ok()?;
    let inv: Value = serde_json::from_str(&text).ok()?;
    let mut manifest_count = 0;
    if let Some(m) = inv.get("manifests").and_then(Value::as_object) {
        for (eco, files) in m {
            if eco == "crates.io" || eco == "Maven" {
                manifest_count += files.as_array().map(|a| a.len()).unwrap_or(0);
            }
        }
    }
    let dep_count = inv
        .get("deps")
        .and_then(Value::as_array)
        .map(|a| a.len())
        .unwrap_or(0);
    let pin_count = exact_pins(&inv).len();
    Some((manifest_count, dep_count, pin_count))
}

fn purl_ecosystem(purl: &str) -> Option<&'static str> {
    let rest = purl.strip_prefix("pkg:")?;
    let kind = rest.split('/').next()?;
    match kind {
        "cargo" => Some("crates.io"),
        "npm" => Some("npm"),
        "pypi" => Some("PyPI"),
        "maven" => Some("Maven"),
        "golang" => Some("Go"),
        "gem" => Some("RubyGems"),
        "composer" => Some("Packagist"),
        "nuget" => Some("NuGet"),
        "hex" => Some("Hex"),
        "pub" => Some("Pub"),
        _ => None,
    }
}

/// Per-ecosystem coverage for the report. An ecosystem counts as
/// `scanned` only when a machine-readable source of pinned versions
/// (a lockfile, or an equivalent the dependency checks parse) was
/// present. Manifests without lockfiles yield `partial` when some
/// exact pins or artifact-identified packages could still be
/// checked, and `not_covered` when nothing could. Ecosystems with
/// no evidence in the target get no entry at all.
pub fn build_coverage(out_dir: &Path, target: &str) -> Map<String, Value> {
    let inv = load_inventory(out_dir, target);
    // Packages the SBOM identified from artifacts in the target
    // (archives, binaries), per ecosystem.
    let mut artifact_counts: std::collections::HashMap<String, u64> =
        std::collections::HashMap::new();
    if let Ok(text) = std::fs::read_to_string(out_dir.join("sbom.cdx.json")) {
        if let Ok(sbom) = serde_json::from_str::<Value>(&text) {
            if let Some(components) = sbom.get("components").and_then(Value::as_array) {
                for c in components {
                    if let Some(purl) = c.get("purl").and_then(Value::as_str) {
                        if let Some(eco) = purl_ecosystem(purl) {
                            *artifact_counts.entry(eco.to_string()).or_insert(0) += 1;
                        }
                    }
                }
            }
        }
    }
    let deps = inv
        .get("deps")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut coverage = Map::new();
    for eco in COVERAGE_ECOSYSTEMS {
        let lockfiles = inv
            .get("lockfiles")
            .and_then(|m| m.get(*eco))
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let manifests = inv
            .get("manifests")
            .and_then(|m| m.get(*eco))
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let eco_deps: Vec<&Value> = deps
            .iter()
            .filter(|d| d.get("ecosystem").and_then(Value::as_str) == Some(eco))
            .collect();
        let exact_count = eco_deps
            .iter()
            .filter(|d| d.get("exact").and_then(Value::as_str).is_some())
            .count();
        let unresolved: Vec<Value> = eco_deps
            .iter()
            .filter(|d| d.get("exact").and_then(Value::as_str).is_none())
            .map(|d| {
                let mut u = Map::new();
                u.insert(
                    "name".into(),
                    d.get("name").cloned().unwrap_or(Value::Null),
                );
                u.insert(
                    "declared".into(),
                    d.get("declared").cloned().unwrap_or(Value::Null),
                );
                u.insert(
                    "reason".into(),
                    d.get("reason").cloned().unwrap_or(Value::Null),
                );
                u.insert(
                    "manifest".into(),
                    d.get("manifest").cloned().unwrap_or(Value::Null),
                );
                Value::Object(u)
            })
            .collect();
        let artifacts = artifact_counts.get(*eco).copied().unwrap_or(0);
        let strs = |v: &Vec<Value>| -> Vec<Value> {
            v.iter()
                .filter_map(|x| x.as_str().map(|s| Value::String(s.into())))
                .collect()
        };
        let mut entry = Map::new();
        if !lockfiles.is_empty() {
            entry.insert("status".into(), Value::String("scanned".into()));
            let mut basis = strs(&lockfiles);
            if artifacts > 0 {
                basis.push(Value::String(
                    "sbom.cdx.json (packages identified by syft)".into(),
                ));
            }
            entry.insert("basis".into(), Value::Array(basis));
            entry.insert("unresolved".into(), Value::Array(vec![]));
        } else if exact_count > 0 {
            entry.insert("status".into(), Value::String("partial".into()));
            let mut basis = strs(&manifests);
            basis.push(Value::String(
                "exact-pinned direct dependencies from the manifests (osv-manifest)".into(),
            ));
            entry.insert("basis".into(), Value::Array(basis));
            entry.insert("unresolved".into(), Value::Array(unresolved));
            entry.insert(
                "reason".into(),
                Value::String(
                    "no lockfile; only exact-pinned direct dependencies were checked — \
                     transitive dependencies and non-exact declarations are unresolved"
                        .into(),
                ),
            );
        } else if artifacts > 0 {
            entry.insert("status".into(), Value::String("partial".into()));
            entry.insert(
                "basis".into(),
                Value::Array(vec![Value::String(
                    "sbom.cdx.json (packages identified by syft from artifacts in the target)"
                        .into(),
                )]),
            );
            entry.insert("unresolved".into(), Value::Array(unresolved));
            entry.insert(
                "reason".into(),
                Value::String(
                    "no lockfile or manifest pins; packages were identified from artifacts \
                     (archives, binaries) present in the target"
                        .into(),
                ),
            );
        } else if !manifests.is_empty() || !eco_deps.is_empty() {
            entry.insert("status".into(), Value::String("not_covered".into()));
            entry.insert("basis".into(), Value::Array(strs(&manifests)));
            entry.insert("unresolved".into(), Value::Array(unresolved));
            entry.insert(
                "reason".into(),
                Value::String(
                    "manifests are present but there is no lockfile and no exact-pinned \
                     dependency the fallback can check"
                        .into(),
                ),
            );
        } else {
            continue;
        }
        coverage.insert(eco.to_string(), Value::Object(entry));
    }
    coverage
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
    let mut overall = if !tools.is_empty() && ok == tools.len() {
        "complete"
    } else if ok > 0 {
        "partial"
    } else {
        "failed"
    };
    // Coverage honesty: a run whose checks all passed but which
    // could not look at some ecosystem present in the target
    // (manifests without a lockfile, say) must not call itself
    // complete — the same rule traffic-audit applies to
    // uninspected traffic.
    let coverage = build_coverage(out_dir, target);
    let coverage_gap = coverage.values().any(|e| {
        e.get("status").and_then(Value::as_str) != Some("scanned")
    });
    if overall == "complete" && coverage_gap {
        overall = "partial";
    }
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
    report.insert("coverage".into(), Value::Object(coverage));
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

// ---------------------------------------------------------------------------
// Fix mode — Phase 1: dependency version bumps.
//
// `seccheck fix` reads a report.json from an earlier run, plans
// version bumps for dependency findings that carry fix versions,
// applies them to a COPY of the target (the original is never
// modified), emits a unified patch, and — when the scanner image
// is available — verifies each fix by the finding's absence from
// a re-scan of the patched copy. A fix is only called "fixed"
// after that verification; everything else keeps an honest status
// (still_present / applied_unverified / no_fix_available /
// unsupported / edit_failed).
// ---------------------------------------------------------------------------

pub const FIX_REPORT_SCHEMA_VERSION: u64 = 1;

/// String field of a finding, as an owned String (the fix engine
/// works on values, not on report fragments).
fn fix_str(f: &Value, key: &str) -> String {
    f.get(key).and_then(Value::as_str).unwrap_or("").to_string()
}


/// Simplified dotted-version comparison: segment by segment,
/// numeric prefixes numerically, the rest lexically. Covers the
/// shapes pins use in practice; it is not full PEP 440 (a
/// pre-release suffix compares as greater, not smaller).
pub fn compare_versions(a: &str, b: &str) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    let seg = |s: &str| -> (u64, String) {
        let digits: String = s.chars().take_while(|c| c.is_ascii_digit()).collect();
        let rest: String = s.chars().skip(digits.len()).collect();
        (digits.parse().unwrap_or(0), rest)
    };
    let av: Vec<&str> = a.split('.').collect();
    let bv: Vec<&str> = b.split('.').collect();
    for i in 0..av.len().max(bv.len()) {
        let (an, ar) = seg(av.get(i).copied().unwrap_or("0"));
        let (bn, br) = seg(bv.get(i).copied().unwrap_or("0"));
        match an.cmp(&bn) {
            Ordering::Equal => {}
            other => return other,
        }
        match ar.cmp(&br) {
            Ordering::Equal => {}
            other => return other,
        }
    }
    Ordering::Equal
}

/// PEP 503 normalized package name.
fn pep503(name: &str) -> String {
    let mut out = String::new();
    let mut last_dash = false;
    for c in name.chars() {
        if c == '-' || c == '_' || c == '.' {
            if !last_dash {
                out.push('-');
            }
            last_dash = true;
        } else {
            out.extend(c.to_lowercase());
            last_dash = false;
        }
    }
    out
}

/// Map the ecosystem strings the tools use onto one vocabulary.
fn fix_ecosystem(raw: &str) -> String {
    match raw {
        "PyPI" | "python" => "python".into(),
        "npm" => "npm".into(),
        "crates.io" | "rust" => "rust".into(),
        "Go" | "golang" => "golang".into(),
        "RubyGems" | "gem" => "gem".into(),
        "Maven" | "java" => "java".into(),
        other => other.to_lowercase(),
    }
}

fn fix_key(ecosystem: &str, package: &str, vuln_id: &str) -> (String, String, String) {
    let pkg = if ecosystem == "python" {
        pep503(package)
    } else {
        package.to_lowercase()
    };
    (ecosystem.to_string(), pkg, vuln_id.to_string())
}

#[derive(Clone, Debug, PartialEq)]
pub struct FixAction {
    pub kind: String,
    pub file: String,
    pub line: u64,
    pub tool: String,
    pub vuln_id: String,
    pub package: String,
    pub ecosystem: String,
    pub from_version: String,
    pub to_version: Option<String>,
    pub status: String,
    pub detail: String,
}

impl FixAction {
    pub fn to_value(&self) -> Value {
        let mut m = Map::new();
        m.insert("kind".into(), Value::String(self.kind.clone()));
        if self.kind == "code" {
            m.insert("file".into(), Value::String(self.file.clone()));
            m.insert("line".into(), Value::from(self.line));
        }
        m.insert("tool".into(), Value::String(self.tool.clone()));
        m.insert("id".into(), Value::String(self.vuln_id.clone()));
        m.insert("package".into(), Value::String(self.package.clone()));
        m.insert(
            "ecosystem".into(),
            Value::String(self.ecosystem.clone()),
        );
        m.insert(
            "from_version".into(),
            Value::String(self.from_version.clone()),
        );
        m.insert(
            "to_version".into(),
            match &self.to_version {
                Some(v) => Value::String(v.clone()),
                None => Value::Null,
            },
        );
        m.insert("status".into(), Value::String(self.status.clone()));
        m.insert("detail".into(), Value::String(self.detail.clone()));
        Value::Object(m)
    }
}

/// Plan fixes from a normalized report: every finding that carries
/// fix_versions becomes an action. The required version for one
/// finding is the lowest listed fix above the installed version.
/// Phase 1 can edit PyPI requirements.txt only; other ecosystems
/// are planned but marked unsupported.
pub fn plan_fixes(report: &Value) -> Vec<FixAction> {
    let mut actions = Vec::new();
    if let Some(tools) = report.get("tools").and_then(Value::as_object) {
        for (tool, data) in tools {
            let findings = match data.get("findings").and_then(Value::as_array) {
                Some(f) => f,
                None => continue,
            };
            for f in findings {
                let fixes = match f.get("fix_versions").and_then(Value::as_array) {
                    Some(v) => v,
                    None => continue, // not a fixable dependency finding
                };
                let from = fix_str(f, "version");
                let eco = fix_ecosystem(&fix_str(f, "ecosystem"));
                let mut action = FixAction {
                    kind: "dependency".into(),
                    file: String::new(),
                    line: 0,
                    tool: tool.clone(),
                    vuln_id: fix_str(f, "id"),
                    package: fix_str(f, "package"),
                    ecosystem: eco.clone(),
                    from_version: from.clone(),
                    to_version: None,
                    status: String::new(),
                    detail: String::new(),
                };
                let mut candidates: Vec<String> = fixes
                    .iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .filter(|v| {
                        compare_versions(v, &from) == std::cmp::Ordering::Greater
                    })
                    .collect();
                if candidates.is_empty() {
                    action.status = "no_fix_available".into();
                    action.detail =
                        "the report lists no fixed version above the installed one"
                            .into();
                } else {
                    candidates.sort_by(|x, y| compare_versions(x, y));
                    action.to_version = Some(candidates[0].clone());
                    if eco == "python" {
                        action.status = "planned".into();
                    } else {
                        action.status = "unsupported".into();
                        action.detail = "no editor for this ecosystem yet \
                                         (Phase 1 covers PyPI requirements.txt)"
                            .into();
                    }
                }
                actions.push(action);
            }
        }
    }
    actions
}

/// The version a package must reach: the highest requirement among
/// its planned actions.
pub fn fix_target_version(
    actions: &[FixAction],
    package: &str,
    ecosystem: &str,
) -> Option<String> {
    let mut best: Option<String> = None;
    for a in actions {
        if a.status == "planned" && a.package == package && a.ecosystem == ecosystem {
            if let Some(to) = &a.to_version {
                let greater = best
                    .as_ref()
                    .map(|b| compare_versions(to, b) == std::cmp::Ordering::Greater)
                    .unwrap_or(true);
                if greater {
                    best = Some(to.clone());
                }
            }
        }
    }
    best
}

/// Recursively copy a source tree (regular files and directories;
/// .git and symlinks are skipped deliberately — a patch workspace
/// holds regular source files).
pub fn copy_tree(src: &Path, dst: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dst)?;
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let name = entry.file_name();
        if name == ".git" {
            continue;
        }
        let ft = entry.file_type()?;
        if ft.is_dir() {
            copy_tree(&entry.path(), &dst.join(&name))?;
        } else if ft.is_file() {
            std::fs::copy(entry.path(), dst.join(&name))?;
        }
    }
    Ok(())
}

/// Bump one exact pin in <root>/requirements.txt. Ok(detail) on
/// success; Err(detail) when the package is not pinned there in an
/// editable shape. Only the version token is rewritten: extras,
/// environment markers and comments survive.
pub fn edit_requirements_txt(
    root: &Path,
    package: &str,
    to_version: &str,
) -> Result<String, String> {
    let path = root.join("requirements.txt");
    let text = std::fs::read_to_string(&path)
        .map_err(|e| format!("requirements.txt unreadable: {e}"))?;
    let want = pep503(package);
    let mut found_not_exact = false;
    let mut changed: Option<String> = None;
    let mut out_lines: Vec<String> = Vec::new();
    for line in text.lines() {
        let mut replaced = line.to_string();
        let trimmed = line.trim();
        if changed.is_none()
            && !trimmed.is_empty()
            && !trimmed.starts_with('#')
            && !trimmed.starts_with('-')
        {
            if let Some(eq) = line.find("==") {
                let name_part = line[..eq].trim();
                let base_name = name_part.split('[').next().unwrap_or("").trim();
                if pep503(base_name) == want {
                    let step = if line[eq..].starts_with("===") { 3 } else { 2 };
                    let mut vs = eq + step;
                    while line[vs..].starts_with(' ') {
                        vs += 1;
                    }
                    let vend = line[vs..]
                        .find(|c: char| c.is_whitespace() || c == ';' || c == '#')
                        .map(|i| vs + i)
                        .unwrap_or(line.len());
                    let old = &line[vs..vend];
                    if old == to_version {
                        changed =
                            Some(format!("{package} already at {to_version}"));
                    } else {
                        replaced =
                            format!("{}{}{}", &line[..vs], to_version, &line[vend..]);
                        changed =
                            Some(format!("{package} {old} -> {to_version}"));
                    }
                }
            } else {
                // name match without an exact pin?
                let head = trimmed
                    .split(|c: char| c.is_whitespace() || c == '<' || c == '>' || c == '=' || c == '~' || c == '!' || c == ';' || c == '[')
                    .next()
                    .unwrap_or("");
                if pep503(head) == want {
                    found_not_exact = true;
                }
            }
        }
        out_lines.push(replaced);
    }
    match changed {
        Some(detail) => {
            let mut out = out_lines.join("\n");
            if text.ends_with('\n') {
                out.push('\n');
            }
            std::fs::write(&path, out)
                .map_err(|e| format!("requirements.txt write failed: {e}"))?;
            Ok(detail)
        }
        None => Err(if found_not_exact {
            format!("{package} is in requirements.txt but not as an exact (==) pin")
        } else {
            format!("{package} not found in requirements.txt")
        }),
    }
}

/// Unified patch between <work>/original and <work>/patched, with
/// the directory prefixes rewritten to a/ and b/ so the patch
/// applies at a target root.
pub fn make_patch(work: &Path) -> Result<String, String> {
    let output = Command::new("git")
        .args(["diff", "--no-index", "--", "original", "patched"])
        .current_dir(work)
        .output()
        .map_err(|e| format!("git diff failed to start: {e}"))?;
    match output.status.code() {
        Some(0) | Some(1) => {
            let text = String::from_utf8_lossy(&output.stdout).into_owned();
            Ok(text
                .replace("a/original/", "a/")
                .replace("b/patched/", "b/"))
        }
        other => Err(format!("git diff exited with {other:?}")),
    }
}

fn sha256_file(path: &Path) -> String {
    let mut h = Sha256::new();
    if let Ok(mut f) = std::fs::File::open(path) {
        let mut buf = [0u8; 8192];
        loop {
            match f.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => h.update(&buf[..n]),
                Err(_) => break,
            }
        }
    }
    format!("{:x}", h.finalize())
}

/// True when the scanner image already exists locally. Fix mode
/// deliberately does not build it: a fix run consumes a report a
/// scan produced, and that scan already ensured the image.
fn scanner_image_present() -> bool {
    Command::new("docker")
        .args(["image", "inspect", IMAGE])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

pub struct FixOutcome {
    pub report: Value,
    pub exit_code: i32,
}

/// Run the whole fix flow. Writes <out_dir>/original,
/// <out_dir>/patched, patch.diff (when anything was edited),
/// rescan/ (when verification ran) and fix-report.json.
pub fn run_fix(
    target: &Path,
    source_report_path: &Path,
    out_dir: &Path,
) -> FixOutcome {
    let raw = match std::fs::read_to_string(source_report_path) {
        Ok(t) => t,
        Err(e) => {
            eprintln!(
                "fix: cannot read report {}: {e}",
                source_report_path.display()
            );
            return FixOutcome {
                report: Value::Null,
                exit_code: 2,
            };
        }
    };
    let report: Value = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("fix: report is not valid JSON: {e}");
            return FixOutcome {
                report: Value::Null,
                exit_code: 2,
            };
        }
    };
    let mut actions = plan_fixes(&report);
    let _ = std::fs::create_dir_all(out_dir);
    let original = out_dir.join("original");
    let patched = out_dir.join("patched");
    let mut workspace_error: Option<String> = None;
    if let Err(e) = copy_tree(target, &original).and_then(|_| copy_tree(target, &patched)) {
        workspace_error = Some(format!("copying the target failed: {e}"));
    }

    // Apply edits, one per (package, ecosystem).
    let mut edited = 0usize;
    if workspace_error.is_none() {
        let mut pkgs: Vec<(String, String)> = Vec::new();
        for a in &actions {
            if a.status == "planned" {
                let key = (a.package.clone(), a.ecosystem.clone());
                if !pkgs.contains(&key) {
                    pkgs.push(key);
                }
            }
        }
        for (pkg, eco) in &pkgs {
            let to = fix_target_version(&actions, pkg, eco).unwrap_or_default();
            let result = if eco == "python" {
                edit_requirements_txt(&patched, pkg, &to)
            } else {
                Err("no editor for this ecosystem".into())
            };
            match result {
                Ok(detail) => {
                    edited += 1;
                    for a in actions.iter_mut().filter(|a| {
                        a.status == "planned" && &a.package == pkg && &a.ecosystem == eco
                    }) {
                        a.status = "applied".into();
                        a.detail = detail.clone();
                        a.to_version = Some(to.clone());
                    }
                }
                Err(detail) => {
                    for a in actions.iter_mut().filter(|a| {
                        a.status == "planned" && &a.package == pkg && &a.ecosystem == eco
                    }) {
                        a.status = "edit_failed".into();
                        a.detail = detail.clone();
                    }
                }
            }
        }
    }

    // Patch.
    let mut patch_status = "not_generated".to_string();
    if edited > 0 {
        match make_patch(out_dir) {
            Ok(text) => {
                let _ = std::fs::write(out_dir.join("patch.diff"), &text);
                patch_status = if text.trim().is_empty() {
                    "empty".into()
                } else {
                    "written".into()
                };
            }
            Err(e) => patch_status = format!("error: {e}"),
        }
    }

    // Verification by re-scan of the patched copy.
    let mut verification = Map::new();
    let any_applied = actions.iter().any(|a| a.status == "applied");
    if !any_applied {
        verification.insert("status".into(), Value::String("skipped".into()));
        verification.insert(
            "detail".into(),
            Value::String("no edits were applied".into()),
        );
    } else if !scanner_image_present() {
        verification.insert("status".into(), Value::String("skipped".into()));
        verification.insert(
            "detail".into(),
            Value::String(
                "scanner image is not available (a normal seccheck run builds it); \
                 fixes are applied but unverified"
                    .into(),
            ),
        );
        for a in actions.iter_mut().filter(|a| a.status == "applied") {
            a.status = "applied_unverified".into();
        }
    } else {
        let profile = report
            .get("profile")
            .and_then(Value::as_str)
            .unwrap_or("sbom")
            .to_string();
        let rescan_dir = out_dir.join("rescan");
        let _ = std::fs::create_dir_all(&rescan_dir);
        let patched_str = patched.to_string_lossy().into_owned();
        let rescan_str = rescan_dir.to_string_lossy().into_owned();
        let started = now_iso_seconds();
        let (code, log, timed_out) =
            run_container(&patched_str, &rescan_str, &profile, "none", 900);
        let _ = std::fs::write(rescan_dir.join("container.log"), &log);
        let prov = build_provenance(
            &rescan_dir,
            &patched_str,
            &profile,
            "none",
            900,
            &started,
            &now_iso_seconds(),
        );
        let rescan = normalize(
            &rescan_dir,
            &patched_str,
            &profile,
            code,
            &log,
            timed_out,
            Some(prov),
        );
        // Trust absence only from tools that actually ran: if a
        // tool errored in the re-scan, its empty findings prove
        // nothing.
        let source_tools: Vec<String> = {
            let mut v: Vec<String> = Vec::new();
            for a in actions.iter().filter(|a| a.status == "applied") {
                if !v.contains(&a.tool) {
                    v.push(a.tool.clone());
                }
            }
            v
        };
        let mut trusted = rescan.get("status").and_then(Value::as_str) != Some("failed");
        for t in &source_tools {
            let st = rescan
                .get("tools")
                .and_then(|x| x.get(t))
                .and_then(|x| x.get("status"))
                .and_then(Value::as_str)
                .unwrap_or("missing");
            if st != "findings" && st != "passed" {
                trusted = false;
            }
        }
        if trusted {
            let mut remaining: Vec<(String, String, String)> = Vec::new();
            if let Some(tools) = rescan.get("tools").and_then(Value::as_object) {
                for data in tools.values() {
                    if let Some(fs) = data.get("findings").and_then(Value::as_array) {
                        for f in fs {
                            remaining.push(fix_key(
                                &fix_ecosystem(&fix_str(f, "ecosystem")),
                                &fix_str(f, "package"),
                                &fix_str(f, "id"),
                            ));
                        }
                    }
                }
            }
            for a in actions.iter_mut().filter(|a| a.status == "applied") {
                let key = fix_key(&a.ecosystem, &a.package, &a.vuln_id);
                a.status = if remaining.contains(&key) {
                    "still_present".into()
                } else {
                    "fixed".into()
                };
            }
            verification.insert("status".into(), Value::String("verified".into()));
            verification.insert(
                "rescan_report".into(),
                Value::String(
                    rescan_dir
                        .join("report.json")
                        .to_string_lossy()
                        .into_owned(),
                ),
            );
        } else {
            verification.insert("status".into(), Value::String("error".into()));
            verification.insert(
                "detail".into(),
                Value::String(
                    "the re-scan did not run the source tools cleanly; \
                     absence of findings would prove nothing"
                        .into(),
                ),
            );
            for a in actions.iter_mut().filter(|a| a.status == "applied") {
                a.status = "applied_unverified".into();
            }
        }
    }

    let count = |s: &str| actions.iter().filter(|a| a.status == s).count() as u64;
    let mut summary = Map::new();
    for s in [
        "fixed",
        "still_present",
        "applied_unverified",
        "no_fix_available",
        "unsupported",
        "edit_failed",
    ] {
        summary.insert(s.into(), Value::from(count(s)));
    }
    summary.insert("total_actions".into(), Value::from(actions.len() as u64));
    let mut src = Map::new();
    src.insert(
        "report".into(),
        Value::String(source_report_path.to_string_lossy().into_owned()),
    );
    src.insert(
        "sha256".into(),
        Value::String(sha256_file(source_report_path)),
    );
    let mut doc = Map::new();
    doc.insert(
        "schema_version".into(),
        Value::from(FIX_REPORT_SCHEMA_VERSION),
    );
    doc.insert("kind".into(), Value::String("secute-fix-report".into()));
    doc.insert("created_at".into(), Value::String(now_iso_seconds()));
    doc.insert(
        "target".into(),
        Value::String(target.to_string_lossy().into_owned()),
    );
    doc.insert("source".into(), Value::Object(src));
    doc.insert("summary".into(), Value::Object(summary));
    doc.insert(
        "actions".into(),
        Value::Array(actions.iter().map(|a| a.to_value()).collect()),
    );
    doc.insert("patch".into(), Value::String(patch_status));
    if let Some(e) = &workspace_error {
        doc.insert("workspace_error".into(), Value::String(e.clone()));
    }
    doc.insert("verification".into(), Value::Object(verification));
    let doc = Value::Object(doc);
    let _ = std::fs::write(
        out_dir.join("fix-report.json"),
        serde_json::to_string_pretty(&doc).unwrap_or_default(),
    );
    let bad = count("still_present") + count("edit_failed");
    let exit_code = if workspace_error.is_some() || bad > 0 {
        1
    } else {
        0
    };
    FixOutcome {
        report: doc,
        exit_code,
    }
}

// ---------------------------------------------------------------------------
// Fix mode — code fixes (design: docs/plan-code-fix.md).
//
// Proposals arrive as unified diffs through a file intake (an LLM
// proposer can be attached behind the same intake later). The
// harness is the verifier, not the author: mechanical guards
// reject cheats, the diff is applied to the copy only, and a fix
// is called pattern_resolved only when a sast re-scan shows the
// finding gone and nothing new appeared. pattern_resolved does
// NOT claim the code is semantically correct — the harness never
// executes target code, so the human reviewer stays the
// semantic check.
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct Proposal {
    pub rule: String,
    pub file: String,
    pub line: u64,
    pub diff_text: String,
}

/// Load proposals from a directory holding proposals.json:
/// {"proposals": [{"rule", "file", "line", "diff"}]} where diff
/// is the name of a unified-diff file in the same directory.
pub fn load_proposals(dir: &Path) -> Result<Vec<Proposal>, String> {
    let manifest = std::fs::read_to_string(dir.join("proposals.json"))
        .map_err(|e| format!("proposals.json unreadable: {e}"))?;
    let doc: Value =
        serde_json::from_str(&manifest).map_err(|e| format!("proposals.json: {e}"))?;
    let mut out = Vec::new();
    for p in doc
        .get("proposals")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
    {
        let diff_name = fix_str(&p, "diff");
        let diff_text = std::fs::read_to_string(dir.join(&diff_name))
            .map_err(|e| format!("proposal diff {diff_name} unreadable: {e}"))?;
        out.push(Proposal {
            rule: fix_str(&p, "rule"),
            file: fix_str(&p, "file"),
            line: p.get("line").and_then(Value::as_u64).unwrap_or(0),
            diff_text,
        });
    }
    Ok(out)
}

struct DiffInfo {
    files: Vec<String>,
    hunks: Vec<(u64, u64, usize, usize)>, // new_start, new_len, added, removed
    added_lines: Vec<String>,
    added_total: usize,
    removed_total: usize,
    removed_noncomment: usize,
    added_noncomment: usize,
}

fn is_comment_or_blank(line: &str) -> bool {
    let t = line.trim();
    t.is_empty()
        || t.starts_with("//")
        || t.starts_with('#')
        || t.starts_with("/*")
        || t.starts_with('*')
        || t.starts_with("<!--")
}

fn parse_diff(text: &str) -> DiffInfo {
    let mut info = DiffInfo {
        files: Vec::new(),
        hunks: Vec::new(),
        added_lines: Vec::new(),
        added_total: 0,
        removed_total: 0,
        removed_noncomment: 0,
        added_noncomment: 0,
    };
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("+++ b/") {
            let f = rest.trim().to_string();
            if !info.files.contains(&f) {
                info.files.push(f);
            }
        } else if let Some(rest) = line.strip_prefix("--- a/") {
            let f = rest.trim().to_string();
            if !info.files.contains(&f) {
                info.files.push(f);
            }
        } else if line.starts_with("@@") {
            // @@ -a,b +c,d @@
            let mut new_start = 0u64;
            let mut new_len = 1u64;
            if let Some(plus) = line.split('+').nth(1) {
                let spec = plus.split(|c: char| c == ' ' || c == '@').next().unwrap_or("");
                let mut it = spec.split(',');
                new_start = it.next().and_then(|s| s.parse().ok()).unwrap_or(0);
                new_len = it.next().and_then(|s| s.parse().ok()).unwrap_or(1);
            }
            info.hunks.push((new_start, new_len, 0, 0));
        } else if line.starts_with('+') && !line.starts_with("+++") {
            let content = &line[1..];
            info.added_total += 1;
            if !is_comment_or_blank(content) {
                info.added_noncomment += 1;
            }
            info.added_lines.push(content.to_string());
            if let Some(h) = info.hunks.last_mut() {
                h.2 += 1;
            }
        } else if line.starts_with('-') && !line.starts_with("---") {
            let content = &line[1..];
            info.removed_total += 1;
            if !is_comment_or_blank(content) {
                info.removed_noncomment += 1;
            }
            if let Some(h) = info.hunks.last_mut() {
                h.3 += 1;
            }
        }
    }
    info
}

/// The mechanical guards of docs/plan-code-fix.md. Ok(()) when the
/// proposal may be applied; Err(reason) when it is rejected. The
/// guards are a coarse gate, not a proof: they stop suppression
/// cheats, deletion-only "fixes", out-of-scope edits and oversize
/// rewrites — they cannot judge meaning.
pub fn check_proposal_guards(
    diff_text: &str,
    finding_file: &str,
    finding_line: u64,
) -> Result<(), String> {
    let info = parse_diff(diff_text);
    if info.files.is_empty() || info.hunks.is_empty() {
        return Err("not a parseable unified diff".into());
    }
    // 1. suppression cheats and comment-only changes
    for l in &info.added_lines {
        let low = l.to_lowercase();
        if low.contains("nosemgrep")
            || low.contains("opengrep: ignore")
            || low.contains("semgrep: ignore")
            || low.contains("secute: ignore")
        {
            return Err("adds a scanner suppression comment".into());
        }
    }
    if info.added_noncomment == 0 {
        return Err("comment-only or blank change".into());
    }
    // 2. deletion-only hunks / net deletion bound
    for (_, _, added, _) in &info.hunks {
        if *added == 0 {
            return Err("a hunk deletes without adding".into());
        }
    }
    if info.removed_noncomment > info.added_noncomment + 4 {
        return Err("net deletion of code exceeds the bound".into());
    }
    // 3. scope: exactly the flagged file
    if info.files.len() != 1 || info.files[0] != finding_file {
        return Err(format!(
            "diff touches {:?}, expected only {finding_file}",
            info.files
        ));
    }
    // 4. size bound
    if info.added_total + info.removed_total > 60 {
        return Err("diff exceeds the 60-line bound".into());
    }
    // 5. every hunk overlaps the finding's context window (±25)
    let lo = finding_line.saturating_sub(25);
    let hi = finding_line + 25;
    for (start, len, _, _) in &info.hunks {
        let end = start + len.saturating_sub(1);
        if *start > hi || end < lo {
            return Err("a hunk lies outside the finding's context window".into());
        }
    }
    Ok(())
}

/// Plan code-fix actions from a report's opengrep findings,
/// matched against the supplied proposals by (rule, file, line).
pub fn plan_code_fixes(report: &Value, proposals: &[Proposal]) -> Vec<FixAction> {
    let mut actions = Vec::new();
    let findings = report
        .get("tools")
        .and_then(|t| t.get("opengrep"))
        .and_then(|t| t.get("findings"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    for f in &findings {
        let rule = fix_str(f, "rule");
        let file = fix_str(f, "file");
        let line = f.get("line").and_then(Value::as_u64).unwrap_or(0);
        let matched = proposals
            .iter()
            .any(|p| p.rule == rule && p.file == file && p.line == line);
        actions.push(FixAction {
            kind: "code".into(),
            file: file.clone(),
            line,
            tool: "opengrep".into(),
            vuln_id: rule,
            package: file,
            ecosystem: String::new(),
            from_version: String::new(),
            to_version: None,
            status: if matched {
                "proposed".into()
            } else {
                "no_proposal".into()
            },
            detail: if matched {
                String::new()
            } else {
                "no proposal supplied for this finding".into()
            },
        });
    }
    actions
}

fn sast_counts(report: &Value) -> Vec<((String, String), u64)> {
    let mut counts: Vec<((String, String), u64)> = Vec::new();
    let findings = report
        .get("tools")
        .and_then(|t| t.get("opengrep"))
        .and_then(|t| t.get("findings"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    for f in &findings {
        let key = (fix_str(f, "rule"), fix_str(f, "file"));
        if let Some(e) = counts.iter_mut().find(|(k, _)| *k == key) {
            e.1 += 1;
        } else {
            counts.push((key, 1));
        }
    }
    counts
}

/// Decide code-fix verdicts from the before/after sast finding
/// counts. Any growth anywhere (a pair's count up, or a new pair)
/// is a regression for the whole run: v1 applies proposals as a
/// set, so the set answers for it.
pub fn apply_code_verdicts(
    actions: &mut [FixAction],
    orig_report: &Value,
    rescan_report: &Value,
) {
    let orig = sast_counts(orig_report);
    let new = sast_counts(rescan_report);
    let count_of = |v: &Vec<((String, String), u64)>, rule: &str, file: &str| -> u64 {
        v.iter()
            .find(|(k, _)| k.0 == rule && k.1 == file)
            .map(|e| e.1)
            .unwrap_or(0)
    };
    let regressed = new.iter().any(|(k, c)| *c > count_of(&orig, &k.0, &k.1));
    // Precompute how many applied actions target each (rule, file):
    // the count must drop by at least that many for all of them to
    // count as resolved.
    let mut applied_counts: Vec<((String, String), u64)> = Vec::new();
    for a in actions.iter().filter(|a| a.status == "applied") {
        let key = (a.vuln_id.clone(), a.file.clone());
        if let Some(e) = applied_counts.iter_mut().find(|(k, _)| *k == key) {
            e.1 += 1;
        } else {
            applied_counts.push((key, 1));
        }
    }
    for a in actions.iter_mut().filter(|a| a.status == "applied") {
        if regressed {
            a.status = "regressed".into();
            a.detail = "the re-scan reports more findings than before".into();
            continue;
        }
        let before = count_of(&orig, &a.vuln_id, &a.file);
        let after = count_of(&new, &a.vuln_id, &a.file);
        let applied_here = applied_counts
            .iter()
            .find(|(k, _)| k.0 == a.vuln_id && k.1 == a.file)
            .map(|e| e.1)
            .unwrap_or(0);
        if before - after >= applied_here {
            a.status = "pattern_resolved".into();
        } else {
            a.status = "still_present".into();
        }
    }
}

/// Run the code-fix flow (proposals from a directory). Writes the
/// same workspace layout as dependency fix mode; the fix-report
/// carries kind="code" actions and code status vocabulary.
pub fn run_fix_code(
    target: &Path,
    source_report_path: &Path,
    out_dir: &Path,
    proposals_dir: &Path,
) -> FixOutcome {
    let raw = match std::fs::read_to_string(source_report_path) {
        Ok(t) => t,
        Err(e) => {
            eprintln!(
                "fix: cannot read report {}: {e}",
                source_report_path.display()
            );
            return FixOutcome {
                report: Value::Null,
                exit_code: 2,
            };
        }
    };
    let report: Value = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("fix: report is not valid JSON: {e}");
            return FixOutcome {
                report: Value::Null,
                exit_code: 2,
            };
        }
    };
    let proposals = match load_proposals(proposals_dir) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("fix: {e}");
            return FixOutcome {
                report: Value::Null,
                exit_code: 2,
            };
        }
    };
    let mut actions = plan_code_fixes(&report, &proposals);
    let _ = std::fs::create_dir_all(out_dir);
    let original = out_dir.join("original");
    let patched = out_dir.join("patched");
    let mut workspace_error: Option<String> = None;
    if let Err(e) = copy_tree(target, &original).and_then(|_| copy_tree(target, &patched)) {
        workspace_error = Some(format!("copying the target failed: {e}"));
    }

    // Guards, then apply. One diff can answer several findings
    // (e.g. a tainted fragment assignment and the echo of that
    // fragment are two findings of one rule in one file): an
    // identical diff is applied once, and every action it answers
    // is marked applied.
    let mut edited = 0usize;
    let mut applied_diffs: Vec<String> = Vec::new();
    if workspace_error.is_none() {
        for i in 0..actions.len() {
            if actions[i].status != "proposed" {
                continue;
            }
            let proposal = proposals.iter().find(|p| {
                p.rule == actions[i].vuln_id
                    && p.file == actions[i].file
                    && p.line == actions[i].line
            });
            let proposal = match proposal {
                Some(p) => p.clone(),
                None => continue,
            };
            if let Err(reason) =
                check_proposal_guards(&proposal.diff_text, &actions[i].file, actions[i].line)
            {
                actions[i].status = "rejected_by_guard".into();
                actions[i].detail = reason;
                continue;
            }
            if applied_diffs.contains(&proposal.diff_text) {
                actions[i].status = "applied".into();
                continue;
            }
            let diff_path = out_dir.join("proposal.diff");
            let _ = std::fs::write(&diff_path, &proposal.diff_text);
            let applied = Command::new("git")
                .args(["apply", "--whitespace=nowarn"])
                .arg(&diff_path)
                .current_dir(&patched)
                .output();
            match applied {
                Ok(o) if o.status.success() => {
                    actions[i].status = "applied".into();
                    applied_diffs.push(proposal.diff_text.clone());
                    edited += 1;
                }
                Ok(o) => {
                    actions[i].status = "apply_failed".into();
                    actions[i].detail = format!(
                        "git apply: {}",
                        String::from_utf8_lossy(&o.stderr).trim()
                    );
                }
                Err(e) => {
                    actions[i].status = "apply_failed".into();
                    actions[i].detail = format!("git apply failed to start: {e}");
                }
            }
        }
    }

    // Patch (against the pristine copy).
    let mut patch_status = "not_generated".to_string();
    if edited > 0 {
        match make_patch(out_dir) {
            Ok(text) => {
                let _ = std::fs::write(out_dir.join("patch.diff"), &text);
                patch_status = if text.trim().is_empty() {
                    "empty".into()
                } else {
                    "written".into()
                };
            }
            Err(e) => patch_status = format!("error: {e}"),
        }
    }

    // Verification by sast re-scan.
    let mut verification = Map::new();
    let any_applied = actions.iter().any(|a| a.status == "applied");
    if !any_applied {
        verification.insert("status".into(), Value::String("skipped".into()));
        verification.insert(
            "detail".into(),
            Value::String("no proposals were applied".into()),
        );
    } else if !scanner_image_present() {
        verification.insert("status".into(), Value::String("skipped".into()));
        verification.insert(
            "detail".into(),
            Value::String(
                "scanner image is not available; fixes are applied but unverified"
                    .into(),
            ),
        );
        for a in actions.iter_mut().filter(|a| a.status == "applied") {
            a.status = "applied_unverified".into();
        }
    } else {
        let rescan_dir = out_dir.join("rescan");
        let _ = std::fs::create_dir_all(&rescan_dir);
        let patched_str = patched.to_string_lossy().into_owned();
        let rescan_str = rescan_dir.to_string_lossy().into_owned();
        let started = now_iso_seconds();
        let (code, log, timed_out) =
            run_container(&patched_str, &rescan_str, "sast", "none", 900);
        let _ = std::fs::write(rescan_dir.join("container.log"), &log);
        let prov = build_provenance(
            &rescan_dir,
            &patched_str,
            "sast",
            "none",
            900,
            &started,
            &now_iso_seconds(),
        );
        let rescan = normalize(
            &rescan_dir,
            &patched_str,
            "sast",
            code,
            &log,
            timed_out,
            Some(prov),
        );
        let opengrep_status = rescan
            .get("tools")
            .and_then(|t| t.get("opengrep"))
            .and_then(|t| t.get("status"))
            .and_then(Value::as_str)
            .unwrap_or("missing");
        if opengrep_status == "findings" || opengrep_status == "passed" {
            apply_code_verdicts(&mut actions, &report, &rescan);
            verification.insert("status".into(), Value::String("verified".into()));
            verification.insert(
                "profile".into(),
                Value::String("sast".into()),
            );
            verification.insert(
                "rescan_report".into(),
                Value::String(
                    rescan_dir
                        .join("report.json")
                        .to_string_lossy()
                        .into_owned(),
                ),
            );
        } else {
            verification.insert("status".into(), Value::String("error".into()));
            verification.insert(
                "detail".into(),
                Value::String(format!(
                    "opengrep did not run cleanly in the re-scan (status: {opengrep_status}); absence would prove nothing"
                )),
            );
            for a in actions.iter_mut().filter(|a| a.status == "applied") {
                a.status = "applied_unverified".into();
            }
        }
    }

    let count = |s: &str| actions.iter().filter(|a| a.status == s).count() as u64;
    let mut summary = Map::new();
    for s in [
        "pattern_resolved",
        "still_present",
        "regressed",
        "rejected_by_guard",
        "proposal_invalid",
        "apply_failed",
        "no_proposal",
        "applied_unverified",
    ] {
        summary.insert(s.into(), Value::from(count(s)));
    }
    summary.insert("total_actions".into(), Value::from(actions.len() as u64));
    let mut src = Map::new();
    src.insert(
        "report".into(),
        Value::String(source_report_path.to_string_lossy().into_owned()),
    );
    src.insert(
        "sha256".into(),
        Value::String(sha256_file(source_report_path)),
    );
    let mut doc = Map::new();
    doc.insert(
        "schema_version".into(),
        Value::from(FIX_REPORT_SCHEMA_VERSION),
    );
    doc.insert("kind".into(), Value::String("secute-fix-report".into()));
    doc.insert("mode".into(), Value::String("code".into()));
    doc.insert("created_at".into(), Value::String(now_iso_seconds()));
    doc.insert(
        "target".into(),
        Value::String(target.to_string_lossy().into_owned()),
    );
    doc.insert("source".into(), Value::Object(src));
    doc.insert("summary".into(), Value::Object(summary));
    doc.insert(
        "actions".into(),
        Value::Array(actions.iter().map(|a| a.to_value()).collect()),
    );
    doc.insert("patch".into(), Value::String(patch_status));
    if let Some(e) = &workspace_error {
        doc.insert("workspace_error".into(), Value::String(e.clone()));
    }
    doc.insert("verification".into(), Value::Object(verification));
    let doc = Value::Object(doc);
    let _ = std::fs::write(
        out_dir.join("fix-report.json"),
        serde_json::to_string_pretty(&doc).unwrap_or_default(),
    );
    let bad = count("still_present") + count("regressed") + count("apply_failed");
    let exit_code = if workspace_error.is_some() || bad > 0 {
        1
    } else {
        0
    };
    FixOutcome {
        report: doc,
        exit_code,
    }
}
