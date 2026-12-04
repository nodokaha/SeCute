//! CLI for the SeCute harness (Rust port): mirrors seccheck.py's
//! `run` subcommand, messages and report flow.

use secute_harness as h;
use std::path::{Path, PathBuf};

fn flag_value(args: &[String], name: &str) -> Option<String> {
    args.windows(2)
        .find(|w| w[0] == name)
        .map(|w| w[1].clone())
}

fn abspath(p: &str) -> PathBuf {
    let path = Path::new(p);
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(path)
    }
}

/// Locate the harness/ directory (Dockerfile.scanner lives there),
/// probing the layouts the binary can sit in relative to it.
fn harness_dir(exe_dir: &Path) -> PathBuf {
    let candidates = [
        exe_dir.join("../harness"),
        exe_dir.join("../../harness"),
        exe_dir.join("../../../harness"),
    ];
    for c in &candidates {
        if c.join("Dockerfile.scanner").exists() {
            return c.clone();
        }
    }
    candidates[2].clone()
}

fn main() {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    if argv.first().map(String::as_str) != Some("run") {
        eprintln!("usage: seccheck run --target DIR [--profile repo] [--out results] [--network none|bridge] [--timeout 900]");
        std::process::exit(2);
    }
    let args = &argv[1..];
    let target_raw = match flag_value(args, "--target") {
        Some(t) => t,
        None => {
            eprintln!("seccheck: error: --target is required");
            std::process::exit(2);
        }
    };
    let profile = flag_value(args, "--profile").unwrap_or_else(|| "repo".into());
    if h::profile_tools(&profile).is_empty() {
        eprintln!("seccheck: error: unknown profile: {profile}");
        std::process::exit(2);
    }
    let out = flag_value(args, "--out").unwrap_or_else(|| "results".into());
    let network = flag_value(args, "--network").unwrap_or_else(|| "none".into());
    if network != "none" && network != "bridge" {
        eprintln!("seccheck: error: --network must be none or bridge");
        std::process::exit(2);
    }
    let timeout: u64 = flag_value(args, "--timeout")
        .and_then(|v| v.parse().ok())
        .unwrap_or(900);

    let target = abspath(&target_raw);
    if !target.is_dir() {
        eprintln!("target is not a directory: {}", target.display());
        std::process::exit(1);
    }
    let target_str = target.to_string_lossy().into_owned();
    let stamp = h::now_stamp();
    let out_dir = abspath(&out).join(&stamp);
    let _ = std::fs::create_dir_all(&out_dir);
    let out_str = out_dir.to_string_lossy().into_owned();

    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."));
    if let Err(msg) = h::ensure_image(&harness_dir(&exe_dir)) {
        eprintln!("{msg}");
        std::process::exit(1);
    }
    if h::profile_tools(&profile).contains(&"sca-manifest") {
        // Inventory the target on the host and stage the
        // exact-pin SBOM where the container reads /out.
        h::prepare_manifest_scan(&target, &out_dir);
    }
    let started_at = h::now_iso_seconds();
    let (exit_code, log, timed_out) =
        h::run_container(&target_str, &out_str, &profile, &network, timeout);
    let _ = std::fs::write(out_dir.join("container.log"), &log);
    println!(
        "container exit code: {}",
        exit_code
            .map(|c| c.to_string())
            .unwrap_or_else(|| "None".into())
    );
    let provenance = h::build_provenance(
        &out_dir,
        &target_str,
        &profile,
        &network,
        timeout,
        &started_at,
        &h::now_iso_seconds(),
    );
    let report = h::normalize(
        &out_dir,
        &target_str,
        &profile,
        exit_code,
        &log,
        timed_out,
        Some(provenance),
    );
    let report_path = out_dir.join("report.json");
    println!("report: {}", report_path.display());
    let status = report["status"].as_str().unwrap_or("");
    println!("status: {status}");
    if status == "failed" && !log.trim().is_empty() {
        let lines: Vec<&str> = log.trim_end().lines().collect();
        let tail = lines[lines.len().saturating_sub(40)..].join("\n");
        eprintln!("container log (tail):\n{tail}");
    }
    println!(
        "findings: {}",
        report["summary"]["total_findings"].as_u64().unwrap_or(0)
    );
    if let Some(tools) = report["tools"].as_object() {
        for (tool, data) in tools {
            let mut line = format!(
                "  {tool}: {}, {} findings",
                data["status"].as_str().unwrap_or(""),
                data["findings"].as_array().map(|a| a.len()).unwrap_or(0)
            );
            if let Some(detail) = data.get("detail").and_then(|d| d.as_str()) {
                line += &format!(" ({detail})");
            }
            println!("{line}");
        }
    }
}
