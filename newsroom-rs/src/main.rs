//! CLI for the SeCute newsroom (Rust port): mirrors newsroom.py's
//! subcommands collect / prompt / draft / save / approve / render.

use secute_newsroom as nr;
use std::path::{Path, PathBuf};

fn flag_value(args: &[String], name: &str) -> Option<String> {
    args.windows(2)
        .find(|w| w[0] == name)
        .map(|w| w[1].clone())
}

fn has_flag(args: &[String], name: &str) -> bool {
    args.iter().any(|a| a == name)
}

/// Default --base: probe for the newsroom directory relative to
/// the executable (the Python version defaults to its own file's
/// directory, which holds articles/ and queue/).
fn default_base(exe_dir: &Path) -> PathBuf {
    let candidates = [
        exe_dir.join("../../../newsroom"),
        exe_dir.join("../../newsroom"),
        exe_dir.join("../newsroom"),
        exe_dir.to_path_buf(),
    ];
    for c in &candidates {
        if c.join("articles").is_dir() || c.join("newsroom.py").exists() {
            return c.clone();
        }
    }
    candidates[0].clone()
}

fn main() {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let mut base: Option<PathBuf> = None;
    let mut rest: Vec<String> = Vec::new();
    let mut i = 0;
    while i < argv.len() {
        if argv[i] == "--base" && i + 1 < argv.len() {
            base = Some(PathBuf::from(&argv[i + 1]));
            i += 2;
        } else {
            rest.push(argv[i].clone());
            i += 1;
        }
    }
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."));
    let base = base.unwrap_or_else(|| default_base(&exe_dir));

    let cmd = rest.first().map(String::as_str);
    let args = &rest[1.min(rest.len())..];
    let rc = match cmd {
        Some("collect") => {
            let hours: i64 = flag_value(args, "--hours")
                .and_then(|v| v.parse().ok())
                .unwrap_or(24);
            let out = flag_value(args, "--out").map(PathBuf::from);
            nr::cmd_collect(&base, hours, out.as_deref())
        }
        Some("prompt") => {
            let items = match flag_value(args, "--items") {
                Some(v) => PathBuf::from(v),
                None => {
                    eprintln!("newsroom prompt: --items is required");
                    std::process::exit(2);
                }
            };
            let max_items: usize = flag_value(args, "--max-items")
                .and_then(|v| v.parse().ok())
                .unwrap_or(4);
            let out = flag_value(args, "--out").map(PathBuf::from);
            nr::cmd_prompt(&items, max_items, out.as_deref())
        }
        Some("draft") => {
            let items = match flag_value(args, "--items") {
                Some(v) => PathBuf::from(v),
                None => {
                    eprintln!("newsroom draft: --items is required");
                    std::process::exit(2);
                }
            };
            let max_items: usize = flag_value(args, "--max-items")
                .and_then(|v| v.parse().ok())
                .unwrap_or(4);
            let out = flag_value(args, "--out").map(PathBuf::from);
            nr::cmd_draft(&base, &items, max_items, out.as_deref())
        }
        Some("save") => {
            let response = match flag_value(args, "--response") {
                Some(v) => PathBuf::from(v),
                None => {
                    eprintln!("newsroom save: --response is required");
                    std::process::exit(2);
                }
            };
            let items = match flag_value(args, "--items") {
                Some(v) => PathBuf::from(v),
                None => {
                    eprintln!("newsroom save: --items is required");
                    std::process::exit(2);
                }
            };
            let max_items: usize = flag_value(args, "--max-items")
                .and_then(|v| v.parse().ok())
                .unwrap_or(4);
            let _ = has_flag(args, "--max-items");
            nr::cmd_save(&base, &response, &items, max_items)
        }
        Some("approve") => {
            let article = match args.first() {
                Some(a) => a.clone(),
                None => {
                    eprintln!("newsroom approve: article file name is required");
                    std::process::exit(2);
                }
            };
            nr::cmd_approve(&base, &article)
        }
        Some("render") => nr::cmd_render(&base),
        _ => {
            eprintln!(
                "usage: newsroom [--base DIR] <collect|prompt|draft|save|approve|render> ..."
            );
            std::process::exit(2);
        }
    };
    std::process::exit(rc);
}
