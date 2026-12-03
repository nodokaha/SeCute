//! CLI for the SeCute traffic audit (Rust port): mirrors
//! traffic_audit.py's `run` and `demo` subcommands and its
//! summary output.

use secute_traffic_audit as ta;
use std::path::PathBuf;

fn flag_value(args: &[String], name: &str) -> Option<String> {
    args.windows(2)
        .find(|w| w[0] == name)
        .map(|w| w[1].clone())
}

fn flag_values(args: &[String], name: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i + 1 < args.len() {
        if args[i] == name {
            out.push(args[i + 1].clone());
            i += 2;
        } else {
            i += 1;
        }
    }
    out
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
    println!(
        "report: {}",
        out_dir.join("report.json").display()
    );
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
    let cov = &report["coverage"];
    println!(
        "coverage: {} requests, {} uninspected tunnels",
        cov["requests"].as_u64().unwrap_or(0),
        cov["tunnels_uninspected"].as_u64().unwrap_or(0)
    );
}

fn main() {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let stamp = ta::now_stamp();
    match argv.first().map(String::as_str) {
        Some("demo") => {
            let args = &argv[1..];
            let out = flag_value(args, "--out").unwrap_or_else(|| "results".into());
            let out_dir = abspath(&out).join(&stamp);
            let report = ta::run_demo(&out_dir);
            print_report(&out_dir, &report);
        }
        Some("run") => {
            // Everything after "--" is the target command (argparse
            // REMAINDER); options come before it.
            let sep = argv.iter().position(|a| a == "--");
            let (opt_args, command): (&[String], Vec<String>) = match sep {
                Some(i) => (&argv[1..i], argv[i + 1..].to_vec()),
                None => (&argv[1..], Vec::new()),
            };
            if command.is_empty() {
                eprintln!("no target command given (use -- <cmd>)");
                std::process::exit(1);
            }
            let out = flag_value(opt_args, "--out").unwrap_or_else(|| "results".into());
            let allow = flag_values(opt_args, "--allow");
            let allowlist = if opt_args.iter().any(|a| a == "--allow") {
                Some(allow)
            } else {
                None
            };
            let source = flag_value(opt_args, "--source").map(PathBuf::from);
            let mitm = !opt_args.iter().any(|a| a == "--no-mitm");
            let host_map = ta::parse_host_map(&flag_values(opt_args, "--map-host"));
            let timeout: u64 = flag_value(opt_args, "--timeout")
                .and_then(|v| v.parse().ok())
                .unwrap_or(300);
            let out_dir = abspath(&out).join(&stamp);
            let report = ta::run_target(
                &command,
                &out_dir,
                allowlist,
                source.as_deref(),
                mitm,
                host_map,
                timeout,
                0,
            );
            print_report(&out_dir, &report);
        }
        _ => {
            eprintln!("usage: traffic-audit <run|demo> ...");
            std::process::exit(2);
        }
    }
}
