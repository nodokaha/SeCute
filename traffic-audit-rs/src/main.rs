//! CLI for the SeCute traffic audit, parsed with clap: `run` and
//! `demo` subcommands with the original flags and summary output.

use clap::{Parser, Subcommand};
use secute_traffic_audit as ta;
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "traffic-audit", version, about = "SeCute traffic audit: an original egress proxy that checks what a target app sends")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the built-in demo (fake app, fake API) and report on it
    Demo {
        /// Output base directory (a timestamped subdirectory is created)
        #[arg(long, default_value = "results")]
        out: String,
    },
    /// Run a target command through the audit proxy
    Run {
        /// Output base directory (a timestamped subdirectory is created)
        #[arg(long, default_value = "results")]
        out: String,
        /// Allowed destination host (repeatable). Giving at least
        /// one switches on allowlist judgement; none means no list.
        #[arg(long = "allow")]
        allow: Option<Vec<String>>,
        /// Directory holding the target app's source (for context)
        #[arg(long)]
        source: Option<PathBuf>,
        /// Disable TLS interception (blind tunnels only)
        #[arg(long = "no-mitm")]
        no_mitm: bool,
        /// Map a host name to another host (repeatable, HOST=REPLACEMENT)
        #[arg(long = "map-host")]
        map_host: Vec<String>,
        /// Overall run timeout in seconds
        #[arg(long, default_value_t = 300)]
        timeout: u64,
        /// Explicitly allow running the target directly on the host.
        /// This is not a sandbox; use only with trusted, disposable targets.
        #[arg(long)]
        unsafe_host_execution: bool,
        /// Target command and its arguments, given after --
        #[arg(last = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },
}

fn abspath(p: &str) -> PathBuf {
    let path = std::path::Path::new(p);
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(path)
    }
}

fn print_report(out_dir: &std::path::Path, report: &serde_json::Value) {
    println!("report: {}", out_dir.join("report.json").display());
    println!("status: {}", report["status"].as_str().unwrap_or(""));
    println!(
        "findings: {}",
        report["summary"]["total_findings"].as_u64().unwrap_or(0)
    );
    if let Some(findings) = report["tools"][ta::TOOL_NAME]["findings"].as_array() {
        for f in findings {
            let mut line = format!(
                "  {}: {} {}://{}{}",
                f["type"].as_str().unwrap_or(""),
                f["method"].as_str().unwrap_or(""),
                f["scheme"].as_str().unwrap_or(""),
                f["host"].as_str().unwrap_or(""),
                f["path"].as_str().unwrap_or("")
            );
            if let Some(cid) = f.get("canary_id").and_then(|v| v.as_str()) {
                line += &format!(" canary={cid}");
            }
            println!("{line}");
        }
    }
    println!(
        "timed out: {}",
        report["timed_out"].as_bool().unwrap_or(false)
    );
    let cov = &report["coverage"];
    let requests = cov["requests"].as_u64().unwrap_or(0);
    let tunnels_total = cov["tunnels_total"].as_u64().unwrap_or(0);
    let tunnels_uninspected = cov["tunnels_uninspected"].as_u64().unwrap_or(0);
    let upstream_errors = cov["upstream_errors"].as_u64().unwrap_or(0);
    println!("observed coverage:");
    println!("  HTTP request records: {requests}");
    println!("  CONNECT tunnel records: {tunnels_total}");
    println!("  uninspected tunnels: {tunnels_uninspected}");
    println!("  records with upstream errors: {upstream_errors}");
    println!(
        "  note: these are observed proxy records, not a count of all application traffic; uninspected tunnels and upstream errors may overlap"
    );
    if requests == 0 && tunnels_total == 0 {
        println!("  no traffic records were observed; this does not prove the application made no network connections");
    }
}

fn main() {
    let stamp = ta::now_stamp();
    match Cli::parse().command {
        Command::Demo { out } => {
            let out_dir = abspath(&out).join(&stamp);
            let report = ta::run_demo(&out_dir);
            print_report(&out_dir, &report);
        }
        Command::Run {
            out,
            allow,
            source,
            no_mitm,
            map_host,
            timeout,
            unsafe_host_execution,
            command,
        } => {
            if !unsafe_host_execution {
                eprintln!(
                    "refusing to execute target on the host; pass --unsafe-host-execution only for trusted, disposable targets (container isolation is not implemented)"
                );
                std::process::exit(2);
            }
            if command.is_empty() {
                eprintln!("no target command given (use -- <cmd>)");
                std::process::exit(1);
            }
            let out_dir = abspath(&out).join(&stamp);
            let report = ta::run_target(
                &command,
                &out_dir,
                allow,
                source.as_deref(),
                !no_mitm,
                ta::parse_host_map(&map_host),
                timeout,
                0,
            );
            print_report(&out_dir, &report);
        }
    }
}
