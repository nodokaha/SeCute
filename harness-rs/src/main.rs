//! CLI for the SeCute harness: the `run` subcommand, parsed with
//! clap. Messages and the report flow match the original CLI.

use clap::{Parser, Subcommand};
use secute_harness as h;
use std::path::{Path, PathBuf};

#[derive(Parser)]
#[command(name = "seccheck", version, about = "SeCute harness: run security scanners against a target in a disposable container and collect a normalized report")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Scan a target directory and write a normalized report.json
    Run {
        /// Target directory to scan
        #[arg(long)]
        target: String,
        /// Scan profile
        #[arg(long, default_value = "repo")]
        profile: String,
        /// Output base directory (a timestamped subdirectory is created)
        #[arg(long, default_value = "results")]
        out: String,
        /// Container network for the scan
        #[arg(long, value_parser = ["none", "bridge"], default_value = "none")]
        network: String,
        /// Container timeout in seconds
        #[arg(long, default_value_t = 900)]
        timeout: u64,
    },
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
    let Cli {
        command:
            Command::Run {
                target: target_raw,
                profile,
                out,
                network,
                timeout,
            },
    } = Cli::parse();
    if h::profile_tools(&profile).is_empty() {
        eprintln!("seccheck: error: unknown profile: {profile}");
        std::process::exit(2);
    }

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
