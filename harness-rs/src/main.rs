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
    /// Apply fixes from a previous report to a copy of the target.
    /// Default mode: dependency version bumps (Phase 1). With
    /// --proposals: code fixes from supplied unified diffs,
    /// verified by a sast re-scan (docs/plan-code-fix.md). The
    /// original target is never modified; the outputs are the
    /// patched copy, a unified patch, and fix-report.json.
    Fix {
        /// Target directory (a copy is patched, never the original)
        #[arg(long)]
        target: String,
        /// report.json from a previous seccheck run
        #[arg(long)]
        report: PathBuf,
        /// Output base directory (a timestamped subdirectory is created)
        #[arg(long, default_value = "fix-results")]
        out: String,
        /// Code-fix mode: directory holding proposals.json + diffs
        #[arg(long)]
        proposals: Option<PathBuf>,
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

fn run_fix_cli(
    target_raw: &str,
    report_path: &Path,
    out: &str,
    proposals: Option<&Path>,
) -> ! {
    let target = abspath(target_raw);
    if !target.is_dir() {
        eprintln!("target is not a directory: {}", target.display());
        std::process::exit(1);
    }
    let stamp = h::now_stamp();
    let out_dir = abspath(out).join(&stamp);
    let _ = std::fs::create_dir_all(&out_dir);
    let outcome = match proposals {
        Some(dir) => h::run_fix_code(&target, report_path, &out_dir, dir),
        None => h::run_fix(&target, report_path, &out_dir),
    };
    if outcome.report.is_null() {
        std::process::exit(outcome.exit_code);
    }
    let report = &outcome.report;
    println!(
        "fix report: {}",
        out_dir.join("fix-report.json").display()
    );
    if report["patch"].as_str() == Some("written") {
        println!("patch: {}", out_dir.join("patch.diff").display());
    }
    if let Some(actions) = report["actions"].as_array() {
        for a in actions {
            let mut line = if a["kind"].as_str() == Some("code") {
                format!(
                    "  {}:{} {}",
                    a["file"].as_str().unwrap_or(""),
                    a["line"].as_u64().unwrap_or(0),
                    a["id"].as_str().unwrap_or(""),
                )
            } else {
                format!(
                    "  {} {} {} -> {}",
                    a["package"].as_str().unwrap_or(""),
                    a["from_version"].as_str().unwrap_or(""),
                    a["id"].as_str().unwrap_or(""),
                    a["to_version"].as_str().unwrap_or("-"),
                )
            };
            line += &format!(" [{}]", a["status"].as_str().unwrap_or(""));
            if let Some(d) = a["detail"].as_str() {
                if !d.is_empty() {
                    line += &format!(" ({d})");
                }
            }
            println!("{line}");
        }
    }
    let s = &report["summary"];
    if report["mode"].as_str() == Some("code") {
        println!(
            "pattern resolved: {}, still present: {}, regressed: {}, guard-rejected: {}, no proposal: {}, unverified: {}",
            s["pattern_resolved"].as_u64().unwrap_or(0),
            s["still_present"].as_u64().unwrap_or(0),
            s["regressed"].as_u64().unwrap_or(0),
            s["rejected_by_guard"].as_u64().unwrap_or(0),
            s["no_proposal"].as_u64().unwrap_or(0),
            s["applied_unverified"].as_u64().unwrap_or(0),
        );
    } else {
        println!(
            "fixed: {}, still present: {}, unverified: {}, no fix: {}, unsupported: {}, edit failed: {}",
            s["fixed"].as_u64().unwrap_or(0),
            s["still_present"].as_u64().unwrap_or(0),
            s["applied_unverified"].as_u64().unwrap_or(0),
            s["no_fix_available"].as_u64().unwrap_or(0),
            s["unsupported"].as_u64().unwrap_or(0),
            s["edit_failed"].as_u64().unwrap_or(0),
        );
    }
    std::process::exit(outcome.exit_code);
}

fn main() {
    let cli = Cli::parse();
    if let Command::Fix {
        target,
        report,
        out,
        proposals,
    } = &cli.command
    {
        run_fix_cli(target, report, out, proposals.as_deref());
    }
    let (target_raw, profile, out, network, timeout) = match cli.command {
        Command::Run {
            target,
            profile,
            out,
            network,
            timeout,
        } => (target, profile, out, network, timeout),
        Command::Fix { .. } => unreachable!("fix is handled above"),
    };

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
