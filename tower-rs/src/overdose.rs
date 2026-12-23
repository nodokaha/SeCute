//! Overdose mode: Kali tool bundles and an operator shell, run in
//! disposable Docker containers under the engagement/RoE gates.
//!
//! Two shapes of work live here, with deliberately different
//! authorization tags:
//!
//! - The automatic bundles (`overdose <asset> --level 1|2`) run a
//!   fixed set of tools with fixed argument templates. The operator
//!   cannot inject a command, a flag, or a second target: the only
//!   inputs are the registered asset URL and the level. Level 1
//!   (`od-recon`) is fingerprinting of the asset URL and its single
//!   host:port; level 2 (`od-active`) is active web scanning of the
//!   origin root and is refused for assets below the root, because
//!   those tools probe paths outside the registered path. Without
//!   `--execute` the command only prints the plan and touches
//!   neither Docker nor the network.
//! - The interactive shell (`overdose shell <asset>`, technique
//!   `od-shell`) hands the operator a Kali container for manual
//!   work. Inside it, arbitrary commands are possible and there is
//!   no technical restriction on destinations: the container is
//!   isolated from the host, but egress is ordinary bridge
//!   networking. Scope compliance there is the operator's
//!   responsibility, which is why the shell needs its own
//!   authorization, an explicit confirmation, and a warning at
//!   entry. Command history and transcripts are not recorded by
//!   default, because operators may type credentials; evidence is
//!   whatever the operator deliberately writes to `/out`.
//!
//! The image (`Dockerfile.overdose`, profiles `web` and `full`) is
//! built by the operator; SeCute never pulls or builds it during a
//! run. A missing image is an uninspected result (exit 1), never a
//! silent success. Tools that exploit, brute-force credentials, or
//! extract data (sqlmap, hydra, Metasploit, ...) are present in the
//! `full` image for manual use under `od-shell`, but the automatic
//! bundles never run them.

use serde_json::{json, Value};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

pub const DEFAULT_IMAGE: &str = "secute-overdose:web";
pub const TECHNIQUE_RECON: &str = "od-recon";
pub const TECHNIQUE_ACTIVE: &str = "od-active";
pub const TECHNIQUE_SHELL: &str = "od-shell";

const ENV_ALLOWLIST: [&str; 6] = ["PATH", "HOME", "LANG", "LC_ALL", "TMPDIR", "TZ"];
const NUCLEI_TEMPLATES_DIR: &str = "/opt/nuclei-templates";
const FFUF_WORDLIST: &str = "/usr/share/dirb/wordlists/common.txt";

#[derive(Debug, Clone)]
pub struct Options {
    pub level: u8,
    pub execute: bool,
    pub image: String,
    pub out: Option<PathBuf>,
    /// Docker executable; tests substitute a fake.
    pub docker_bin: PathBuf,
    /// Per-tool timeout override (seconds); `None` uses each
    /// tool's fixed budget.
    pub tool_timeout_secs: Option<u64>,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            level: 1,
            execute: false,
            image: DEFAULT_IMAGE.into(),
            out: None,
            docker_bin: PathBuf::from("docker"),
            tool_timeout_secs: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ShellOptions {
    pub image: String,
    pub out: Option<PathBuf>,
    pub yes: bool,
    pub docker_bin: PathBuf,
}

impl Default for ShellOptions {
    fn default() -> Self {
        ShellOptions {
            image: DEFAULT_IMAGE.into(),
            out: None,
            yes: false,
            docker_bin: PathBuf::from("docker"),
        }
    }
}

// ---------------------------------------------------------------- target

#[derive(Debug, Clone)]
struct Target {
    raw: String,
    scheme: String,
    host: String,
    port: u16,
    path: String,
    origin: String,
}

fn parse_target(raw: &str) -> Result<Target, String> {
    if raw.contains('#') {
        return Err(format!(
            "overdose target must not contain a fragment: {raw}"
        ));
    }
    let (scheme, rest) = raw
        .split_once("://")
        .ok_or_else(|| format!("overdose needs an http(s) target URL, got: {raw}"))?;
    if scheme != "http" && scheme != "https" {
        return Err(format!("overdose needs an http(s) target URL, got: {raw}"));
    }
    let (authority, tail) = match rest.find(|c| c == '/' || c == '?') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    if authority.contains('@') {
        // Credentials in the registered URL would leak into plans,
        // manifests, and container environment variables.
        return Err("overdose target must not embed credentials (userinfo)".into());
    }
    let (path, _query) = match tail.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (tail.to_string(), String::new()),
    };
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        // IPv6 literal: [host] or [host]:port
        let (host, after) = rest
            .split_once(']')
            .ok_or_else(|| format!("malformed IPv6 authority in target: {raw}"))?;
        let port = match after.strip_prefix(':') {
            Some(p) => Some(
                p.parse::<u16>()
                    .map_err(|_| format!("malformed port in target: {raw}"))?,
            ),
            None if after.is_empty() => None,
            None => return Err(format!("malformed authority in target: {raw}")),
        };
        (host.to_string(), port)
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) if !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) => (
                h.to_string(),
                Some(
                    p.parse::<u16>()
                        .map_err(|_| format!("malformed port in target: {raw}"))?,
                ),
            ),
            _ => (authority.to_string(), None),
        }
    };
    if host.is_empty() {
        return Err(format!("overdose target has no host: {raw}"));
    }
    let port = port.unwrap_or(if scheme == "https" { 443 } else { 80 });
    let authority_out = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    Ok(Target {
        raw: raw.to_string(),
        scheme: scheme.to_string(),
        host,
        port,
        path,
        origin: format!("{scheme}://{authority_out}"),
    })
}

fn load_target(base: &Path, asset_id: &str) -> Result<(crate::Asset, Target), (i32, String)> {
    let asset = crate::get_asset(base, asset_id)
        .ok_or_else(|| (1, format!("unknown asset: {asset_id}")))?;
    if asset.kind != "url" {
        return Err((1, "overdose needs a url asset".into()));
    }
    let target = parse_target(&asset.target).map_err(|e| (1, e))?;
    Ok((asset, target))
}

// ---------------------------------------------------------------- gates

struct Gate {
    engagement: String,
    technique: &'static str,
    roe_checked: bool,
}

/// Engagement first, then the canonical RoE when one exists. Both
/// must cover the exact technique tag: a recon authorization does
/// not cover active scanning, and neither covers the shell.
fn pass_gate(
    base: &Path,
    asset_id: &str,
    target: &Target,
    technique: &'static str,
) -> Result<Gate, String> {
    let eng = crate::active_engagement(base, asset_id, technique, None).ok_or_else(|| {
        format!(
            "no active engagement covers asset {asset_id} / technique {technique} today; \
             record one with `engage add --techniques {technique}` first"
        )
    })?;
    crate::roe::gate_target(base, asset_id, &target.raw, technique)?;
    Ok(Gate {
        engagement: eng.id,
        technique,
        roe_checked: base.join(crate::roe::CANONICAL).exists(),
    })
}

fn gate_json(gate: &Gate) -> Value {
    json!({
        "engagement": gate.engagement,
        "technique": gate.technique,
        "roe_checked": gate.roe_checked,
        "allowed": true,
    })
}

// ---------------------------------------------------------------- process

enum RunError {
    NotFound(String),
    Io(String),
    Timeout,
}

struct ProcOutput {
    status: Option<i32>,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

/// Run a host process (the Docker client) with an argument array,
/// a scrubbed environment, and a hard timeout. Proxy variables are
/// not inherited: the authorization covers requests to the asset,
/// and ambient proxy state must not reroute them or leak proxy
/// credentials into the container tooling.
fn run_host(bin: &Path, args: &[String], timeout: Duration) -> Result<ProcOutput, RunError> {
    let mut cmd = Command::new(bin);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env_clear();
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
    Ok(ProcOutput {
        status: status.code(),
        stdout,
        stderr,
    })
}

fn uid_gid() -> (u32, u32) {
    let get = |flag: &str| -> u32 {
        Command::new("id")
            .arg(flag)
            .output()
            .ok()
            .and_then(|o| String::from_utf8_lossy(&o.stdout).trim().parse().ok())
            .unwrap_or(1000)
    };
    (get("-u"), get("-g"))
}

/// The isolation flags every overdose container gets. The container
/// can reach the network (that is the point), but it cannot reach
/// the host: no privileged mode, no host network, no Docker
/// socket, no host home, all capabilities dropped, read-only root
/// filesystem, only the output directory mounted.
fn docker_run_args(
    image: &str,
    out_dir: &Path,
    name: &str,
    interactive: bool,
    env: &[(&str, &str)],
    argv: &[String],
) -> Vec<String> {
    let (uid, gid) = uid_gid();
    let mut args: Vec<String> = vec!["run".into(), "--rm".into()];
    if interactive {
        args.push("-it".into());
    }
    args.extend([
        "--name".into(),
        name.into(),
        "--network".into(),
        "bridge".into(),
        "--memory".into(),
        "2g".into(),
        "--cpus".into(),
        "2".into(),
        "--pids-limit".into(),
        "256".into(),
        "--read-only".into(),
        "--tmpfs".into(),
        "/tmp:rw,noexec,nosuid,size=512m".into(),
        "--tmpfs".into(),
        "/home/od:rw,noexec,nosuid,size=256m".into(),
        "--cap-drop".into(),
        "ALL".into(),
        "--security-opt".into(),
        "no-new-privileges".into(),
        "--user".into(),
        format!("{uid}:{gid}"),
        "--workdir".into(),
        "/out".into(),
        "-v".into(),
        format!("{}:/out:rw", out_dir.display()),
    ]);
    for (key, value) in env {
        args.push("--env".into());
        args.push(format!("{key}={value}"));
    }
    args.push(image.into());
    args.extend(argv.iter().cloned());
    args
}

fn container_env(asset_id: &str, target: &Target, technique: &str) -> Vec<(String, String)> {
    vec![
        ("HOME".into(), "/home/od".into()),
        ("LANG".into(), "C.UTF-8".into()),
        ("TZ".into(), "UTC".into()),
        ("SECUTE_ASSET".into(), asset_id.into()),
        ("SECUTE_TARGET".into(), target.raw.clone()),
        ("SECUTE_ORIGIN".into(), target.origin.clone()),
        ("SECUTE_TECHNIQUE".into(), technique.into()),
    ]
}

/// Inspect the image; never pull or build. Returns the image ID
/// when Docker reports one.
fn inspect_image(docker_bin: &Path, image: &str) -> Result<Option<String>, String> {
    let args: Vec<String> = vec![
        "image".into(),
        "inspect".into(),
        "--format".into(),
        "{{.Id}}".into(),
        image.into(),
    ];
    match run_host(docker_bin, &args, Duration::from_secs(30)) {
        Ok(out) if out.status == Some(0) => {
            let id = String::from_utf8_lossy(&out.stdout).trim().to_string();
            Ok(if id.is_empty() { None } else { Some(id) })
        }
        Ok(out) => Err(format!(
            "image {image} is not available locally (docker inspect exited {}); \
             build it first, e.g. `docker build -f Dockerfile.overdose \
             --build-arg OD_PROFILE=web -t {image} .` \
             SeCute does not pull or build images during a run. The check was not performed.",
            out.status
                .map(|s| s.to_string())
                .unwrap_or_else(|| "signal".into())
        )),
        Err(RunError::NotFound(name)) => Err(format!(
            "docker executable not found ({name}); the check was not performed"
        )),
        Err(RunError::Timeout) => {
            Err("docker image inspect timed out; the check was not performed".into())
        }
        Err(RunError::Io(e)) => Err(format!("{e}; the check was not performed")),
    }
}

fn default_out(base: &Path, asset_id: &str, kind: &str) -> PathBuf {
    base.join("overdose").join(asset_id).join(format!(
        "{kind}-{}-{}",
        crate::now_epoch(),
        std::process::id()
    ))
}

fn prepare_out(out: &Path) -> Result<PathBuf, String> {
    std::fs::create_dir_all(out)
        .map_err(|e| format!("cannot create output directory {}: {e}", out.display()))?;
    std::fs::canonicalize(out)
        .map_err(|e| format!("cannot resolve output directory {}: {e}", out.display()))
}

// ---------------------------------------------------------------- bundles

#[derive(Debug, Clone)]
struct ToolPlan {
    name: &'static str,
    argv: Vec<String>,
    output_file: Option<&'static str>,
    timeout_secs: u64,
    not_ready: Option<String>,
}

fn s(v: &str) -> String {
    v.to_string()
}

fn bundle_plan(level: u8, target: &Target) -> Vec<ToolPlan> {
    match level {
        1 => vec![
            ToolPlan {
                name: "whatweb",
                argv: vec![
                    s("whatweb"),
                    s("--aggression=1"),
                    s("--follow-redirect=never"),
                    s("--no-errors"),
                    s("--log-json=/out/whatweb.json"),
                    target.raw.clone(),
                ],
                output_file: Some("whatweb.json"),
                timeout_secs: 120,
                not_ready: None,
            },
            ToolPlan {
                name: "wafw00f",
                argv: vec![
                    s("wafw00f"),
                    s("--noredirect"),
                    s("-f"),
                    s("json"),
                    s("-o"),
                    s("/out/wafw00f.json"),
                    target.raw.clone(),
                ],
                output_file: Some("wafw00f.json"),
                timeout_secs: 120,
                not_ready: None,
            },
            ToolPlan {
                name: "sslscan",
                argv: vec![
                    s("sslscan"),
                    s("--no-colour"),
                    s("--xml=/out/sslscan.xml"),
                    format!("{}:{}", target.host, target.port),
                ],
                output_file: Some("sslscan.xml"),
                timeout_secs: 180,
                not_ready: if target.scheme == "https" {
                    None
                } else {
                    Some("asset URL is plain http; there is no TLS service to scan".into())
                },
            },
            ToolPlan {
                name: "nmap",
                // The asset's single host:port only: no port ranges,
                // no host discovery sweep, no NSE scripts.
                argv: vec![
                    s("nmap"),
                    s("-Pn"),
                    s("-sT"),
                    s("-sV"),
                    s("--version-light"),
                    s("--max-retries"),
                    s("1"),
                    s("--host-timeout"),
                    s("120s"),
                    s("-p"),
                    target.port.to_string(),
                    s("-oX"),
                    s("/out/nmap.xml"),
                    target.host.clone(),
                ],
                output_file: Some("nmap.xml"),
                timeout_secs: 180,
                not_ready: None,
            },
        ],
        _ => vec![
            ToolPlan {
                name: "nikto",
                // Tuning 123b: interesting files, misconfiguration,
                // information disclosure, software identification.
                // The injection / command-execution / SQL / upload /
                // auth-bypass / DoS categories are not part of the
                // automatic bundle.
                argv: vec![
                    s("nikto"),
                    s("-host"),
                    target.origin.clone(),
                    s("-nointeractive"),
                    s("-ask"),
                    s("no"),
                    s("-nocheck"),
                    s("-Tuning"),
                    s("123b"),
                    s("-timeout"),
                    s("5"),
                    s("-maxtime"),
                    s("10m"),
                    s("-Format"),
                    s("json"),
                    s("-output"),
                    s("/out/nikto.json"),
                ],
                output_file: Some("nikto.json"),
                timeout_secs: 660,
                not_ready: None,
            },
            ToolPlan {
                name: "nuclei",
                argv: vec![
                    s("nuclei"),
                    s("-u"),
                    target.origin.clone(),
                    s("-t"),
                    s(NUCLEI_TEMPLATES_DIR),
                    s("-jsonl"),
                    s("-o"),
                    s("/out/nuclei.jsonl"),
                    s("-rate-limit"),
                    s("10"),
                    s("-concurrency"),
                    s("5"),
                    s("-bulk-size"),
                    s("1"),
                    s("-timeout"),
                    s("5"),
                    s("-retries"),
                    s("0"),
                    s("-disable-update-check"),
                    s("-no-interactsh"),
                    s("-disable-redirects"),
                    s("-exclude-tags"),
                    s("intrusive,dos,fuzz,bruteforce,default-login"),
                    s("-exclude-type"),
                    s("headless,code,file,workflow"),
                    s("-no-color"),
                ],
                output_file: Some("nuclei.jsonl"),
                timeout_secs: 900,
                not_ready: None,
            },
            ToolPlan {
                name: "ffuf",
                argv: vec![
                    s("ffuf"),
                    s("-u"),
                    format!("{}/FUZZ", target.origin),
                    s("-w"),
                    s(FFUF_WORDLIST),
                    s("-rate"),
                    s("20"),
                    s("-t"),
                    s("5"),
                    s("-timeout"),
                    s("5"),
                    s("-maxtime"),
                    s("600"),
                    s("-noninteractive"),
                    s("-o"),
                    s("/out/ffuf.json"),
                    s("-of"),
                    s("json"),
                ],
                output_file: Some("ffuf.json"),
                timeout_secs: 660,
                not_ready: None,
            },
        ],
    }
}

fn plan_json(
    level: u8,
    technique: &str,
    target: &Target,
    image: &str,
    tools: &[ToolPlan],
) -> Value {
    json!({
        "level": level,
        "technique": technique,
        "target": target.raw,
        "origin": target.origin,
        "image": image,
        "tools": tools.iter().map(|t| json!({
            "name": t.name,
            "argv": t.argv,
            "output_file": t.output_file,
            "timeout_secs": t.timeout_secs,
            "not_ready": t.not_ready,
        })).collect::<Vec<_>>(),
    })
}

fn print_plan(level: u8, technique: &str, target: &Target, image: &str, tools: &[ToolPlan]) {
    println!(
        "overdose plan: level {level} ({technique}) against {}",
        target.raw
    );
    println!("image: {image} (operator-built; never pulled or built by a run)");
    for tool in tools {
        match &tool.not_ready {
            Some(reason) => println!("  {}: not_ready ({reason})", tool.name),
            None => println!("  {}: {}", tool.name, tool.argv.join(" ")),
        }
    }
    println!(
        "containers: disposable, read-only, cap-drop ALL, no-new-privileges, \
         bridge network, only the output directory mounted"
    );
}

/// Check that the image actually carries nuclei templates. The
/// Kali `nuclei` package ships the scanner, not the template tree,
/// and a run must not download templates (that would be an
/// unrecorded network fetch and a moving target). No templates
/// means nuclei is `not_ready`, not a clean scan.
fn nuclei_templates_present(
    docker_bin: &Path,
    image: &str,
    out_dir: &Path,
    asset_id: &str,
    target: &Target,
) -> bool {
    let env = container_env(asset_id, target, TECHNIQUE_ACTIVE);
    let env_refs: Vec<(&str, &str)> = env.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    let argv: Vec<String> = vec![
        s("find"),
        s(NUCLEI_TEMPLATES_DIR),
        s("-type"),
        s("f"),
        s("-name"),
        s("*.yaml"),
        s("-print"),
        s("-quit"),
    ];
    let name = format!("secute-od-{}-nuclei-templates", std::process::id());
    let args = docker_run_args(image, out_dir, &name, false, &env_refs, &argv);
    match run_host(docker_bin, &args, Duration::from_secs(30)) {
        Ok(out) => out.status == Some(0) && !String::from_utf8_lossy(&out.stdout).trim().is_empty(),
        Err(_) => false,
    }
}

/// `overdose <asset> --level 1|2 [--execute]`: plan by default,
/// execute the fixed bundle only with `--execute`, under the
/// level's engagement technique and the canonical RoE.
/// Exit 0 = plan printed or every tool ok, 1 = some tool did not
/// complete (or the image is missing), 2 = refused by a gate.
pub fn cmd_overdose(base: &Path, asset_id: &str, opts: &Options) -> i32 {
    if opts.level != 1 && opts.level != 2 {
        eprintln!("--level must be 1 or 2");
        return 2;
    }
    let (_asset, target) = match load_target(base, asset_id) {
        Ok(v) => v,
        Err((code, msg)) => {
            eprintln!("{msg}");
            return code;
        }
    };
    let technique = if opts.level == 1 {
        TECHNIQUE_RECON
    } else {
        TECHNIQUE_ACTIVE
    };
    if opts.level == 2 && !target.path.is_empty() && target.path != "/" {
        eprintln!(
            "refused: level 2 tools probe the origin root, but asset {asset_id} is registered \
             below the root ({}). Register the origin as its own asset if the whole origin \
             is in scope.",
            target.path
        );
        return 2;
    }
    let tools = bundle_plan(opts.level, &target);
    print_plan(opts.level, technique, &target, &opts.image, &tools);
    if !opts.execute {
        println!(
            "plan only: nothing was sent. Re-run with --execute under an engagement \
             covering {technique} to run it."
        );
        return 0;
    }

    let gate = match pass_gate(base, asset_id, &target, technique) {
        Ok(g) => g,
        Err(reason) => {
            eprintln!("refused: {reason}");
            return 2;
        }
    };

    let out_dir = match prepare_out(
        opts.out
            .as_deref()
            .unwrap_or(&default_out(base, asset_id, "run")),
    ) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("{e}");
            return 1;
        }
    };

    let started_at = crate::now_iso();
    let mut manifest = json!({
        "kind": "overdose-bundle",
        "asset": asset_id,
        "target": target.raw,
        "origin": target.origin,
        "level": opts.level,
        "technique": technique,
        "gate": gate_json(&gate),
        "image": opts.image,
        "image_id": Value::Null,
        "started_at": started_at,
        "finished_at": Value::Null,
        "plan": plan_json(opts.level, technique, &target, &opts.image, &tools),
        "tools": [],
        "note": "Raw tool output only; nothing here is imported into findings.json. \
                 A tool that did not complete is recorded as such, never as a clean result.",
    });

    let image_id = match inspect_image(&opts.docker_bin, &opts.image) {
        Ok(id) => id,
        Err(msg) => {
            eprintln!("{msg}");
            manifest["tools"] = Value::Array(
                tools
                    .iter()
                    .map(|t| {
                        json!({
                            "name": t.name,
                            "status": "not_ready",
                            "reason": "image not available locally",
                            "exit_code": Value::Null,
                            "duration_secs": 0,
                            "output_files": [],
                        })
                    })
                    .collect(),
            );
            manifest["finished_at"] = json!(crate::now_iso());
            let _ = crate::save_json(&out_dir.join("manifest.json"), &manifest);
            println!("manifest: {}", out_dir.join("manifest.json").display());
            return 1;
        }
    };
    manifest["image_id"] = json!(image_id);

    let env = container_env(asset_id, &target, technique);
    let env_refs: Vec<(&str, &str)> = env.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();

    let mut results: Vec<Value> = Vec::new();
    let mut all_ok = true;
    for tool in &tools {
        if let Some(reason) = &tool.not_ready {
            println!("{}: not_ready ({reason})", tool.name);
            results.push(json!({
                "name": tool.name,
                "status": "not_ready",
                "reason": reason,
                "exit_code": Value::Null,
                "duration_secs": 0,
                "output_files": [],
            }));
            all_ok = false;
            continue;
        }
        if tool.name == "nuclei"
            && !nuclei_templates_present(&opts.docker_bin, &opts.image, &out_dir, asset_id, &target)
        {
            let reason = format!(
                "no nuclei templates under {NUCLEI_TEMPLATES_DIR} in the image; \
                 templates are not downloaded during a run"
            );
            println!("nuclei: not_ready ({reason})");
            results.push(json!({
                "name": "nuclei",
                "status": "not_ready",
                "reason": reason,
                "exit_code": Value::Null,
                "duration_secs": 0,
                "output_files": [],
            }));
            all_ok = false;
            continue;
        }

        let timeout_secs = opts.tool_timeout_secs.unwrap_or(tool.timeout_secs);
        let name = format!(
            "secute-od-{}-{}-{}",
            std::process::id(),
            tool.name,
            crate::now_epoch()
        );
        let args = docker_run_args(&opts.image, &out_dir, &name, false, &env_refs, &tool.argv);
        let started = Instant::now();
        let outcome = run_host(&opts.docker_bin, &args, Duration::from_secs(timeout_secs));
        let duration = started.elapsed().as_secs();

        let (status, exit_code, stdout, stderr) = match outcome {
            Ok(out) => {
                let status = if out.status == Some(0) {
                    "ok"
                } else {
                    "failed"
                };
                (status, out.status, out.stdout, out.stderr)
            }
            Err(RunError::Timeout) => {
                // Killing the Docker client does not stop the
                // container; remove it explicitly.
                let rm: Vec<String> = vec![s("rm"), s("-f"), name.clone()];
                let _ = run_host(&opts.docker_bin, &rm, Duration::from_secs(30));
                ("timeout", None, Vec::new(), Vec::new())
            }
            Err(RunError::NotFound(n)) => (
                "failed",
                None,
                Vec::new(),
                format!("docker executable not found ({n})").into_bytes(),
            ),
            Err(RunError::Io(e)) => ("failed", None, Vec::new(), e.into_bytes()),
        };
        if status != "ok" {
            all_ok = false;
        }

        let stdout_name = format!("{}.stdout.log", tool.name);
        let stderr_name = format!("{}.stderr.log", tool.name);
        let _ = std::fs::write(out_dir.join(&stdout_name), &stdout);
        let _ = std::fs::write(out_dir.join(&stderr_name), &stderr);
        let mut output_files = vec![stdout_name, stderr_name];
        if let Some(file) = tool.output_file {
            if out_dir.join(file).exists() {
                output_files.push(file.to_string());
            }
        }
        println!(
            "{}: {status} (exit {}, {duration}s)",
            tool.name,
            exit_code
                .map(|c| c.to_string())
                .unwrap_or_else(|| "none".into())
        );
        results.push(json!({
            "name": tool.name,
            "status": status,
            "exit_code": exit_code,
            "duration_secs": duration,
            "output_files": output_files,
        }));
    }

    manifest["tools"] = Value::Array(results);
    manifest["finished_at"] = json!(crate::now_iso());
    if let Err(e) = crate::save_json(&out_dir.join("manifest.json"), &manifest) {
        eprintln!("cannot write manifest: {e}");
        return 1;
    }
    println!("manifest: {}", out_dir.join("manifest.json").display());
    if all_ok {
        0
    } else {
        1
    }
}

// ---------------------------------------------------------------- shell

pub fn print_shell_warning(asset_id: &str, target: &str) {
    eprintln!("overdose shell: asset {asset_id} ({target})");
    eprintln!(
        "warning: inside the shell, arbitrary commands are possible and destinations \
         are not technically restricted. The container is isolated from the host, \
         but its network egress is ordinary bridge networking. Staying inside the \
         authorized scope is the operator's responsibility."
    );
    eprintln!(
        "only /out is kept; command history and transcripts are not recorded. \
         Save evidence to /out explicitly."
    );
}

/// `overdose shell <asset>`: an interactive Kali container for
/// manual work, under the dedicated `od-shell` technique.
/// `confirm` is called (after the warning) to read the typed asset
/// id when `--yes` was not given; a non-tty stdin without `--yes`
/// is refused. Exit 0/1 mirrors the container's exit, 2 = refused.
pub fn cmd_overdose_shell(
    base: &Path,
    asset_id: &str,
    opts: &ShellOptions,
    stdin_is_tty: bool,
    confirm: &mut dyn FnMut() -> Option<String>,
) -> i32 {
    let (_asset, target) = match load_target(base, asset_id) {
        Ok(v) => v,
        Err((code, msg)) => {
            eprintln!("{msg}");
            return code;
        }
    };

    let gate = match pass_gate(base, asset_id, &target, TECHNIQUE_SHELL) {
        Ok(g) => g,
        Err(reason) => {
            eprintln!("refused: {reason}");
            return 2;
        }
    };

    print_shell_warning(asset_id, &target.raw);
    if !opts.yes {
        if !stdin_is_tty {
            eprintln!(
                "refused: stdin is not a tty and --yes was not given; \
                 the shell needs an explicit confirmation"
            );
            return 2;
        }
        eprint!("type the asset id ({asset_id}) to enter the shell: ");
        let typed = confirm().unwrap_or_default();
        if typed.trim() != asset_id {
            eprintln!("refused: confirmation did not match the asset id");
            return 2;
        }
    }

    let out_dir = match prepare_out(
        opts.out
            .as_deref()
            .unwrap_or(&default_out(base, asset_id, "shell")),
    ) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("{e}");
            return 1;
        }
    };

    let started_at = crate::now_iso();
    let mut manifest = json!({
        "kind": "overdose-shell",
        "asset": asset_id,
        "target": target.raw,
        "origin": target.origin,
        "technique": TECHNIQUE_SHELL,
        "gate": gate_json(&gate),
        "image": opts.image,
        "image_id": Value::Null,
        "started_at": started_at,
        "finished_at": Value::Null,
        "exit_code": Value::Null,
        "status": "not_started",
        "note": "Interactive operator shell. Command history and transcripts are \
                 not recorded by default (credentials may be typed); evidence is \
                 what the operator deliberately wrote to /out. Destinations inside \
                 the shell are not technically restricted; scope compliance is \
                 the operator's responsibility.",
    });

    let image_id = match inspect_image(&opts.docker_bin, &opts.image) {
        Ok(id) => id,
        Err(msg) => {
            eprintln!("{msg}");
            manifest["status"] = json!("not_ready");
            manifest["finished_at"] = json!(crate::now_iso());
            let _ = crate::save_json(&out_dir.join("manifest.json"), &manifest);
            println!("manifest: {}", out_dir.join("manifest.json").display());
            return 1;
        }
    };
    manifest["image_id"] = json!(image_id);

    let env = container_env(asset_id, &target, TECHNIQUE_SHELL);
    let env_refs: Vec<(&str, &str)> = env.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    let name = format!(
        "secute-od-{}-shell-{}",
        std::process::id(),
        crate::now_epoch()
    );
    let argv: Vec<String> = vec![s("/bin/bash"), s("-l")];
    let args = docker_run_args(&opts.image, &out_dir, &name, true, &env_refs, &argv);

    let mut cmd = Command::new(&opts.docker_bin);
    cmd.args(&args)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .env_clear();
    for key in ENV_ALLOWLIST {
        if let Some(value) = std::env::var_os(key) {
            cmd.env(key, value);
        }
    }
    let status = cmd.status();
    let (exit_code, ok) = match status {
        Ok(st) => (st.code(), st.success()),
        Err(e) => {
            eprintln!("cannot run docker: {e}");
            (None, false)
        }
    };
    manifest["exit_code"] = json!(exit_code);
    manifest["status"] = json!(if ok { "completed" } else { "failed" });
    manifest["finished_at"] = json!(crate::now_iso());
    if let Err(e) = crate::save_json(&out_dir.join("manifest.json"), &manifest) {
        eprintln!("cannot write manifest: {e}");
        return 1;
    }
    println!("manifest: {}", out_dir.join("manifest.json").display());
    if ok {
        0
    } else {
        1
    }
}
