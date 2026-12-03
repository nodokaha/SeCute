//! CLI for the SeCute control tower (Rust port pilot).
//! Mirrors tower.py's argparse layout: a global --base followed by
//! subcommands asset / engage / check-web / run / import-report /
//! report, with the same messages and exit codes (0 ok, 1 error,
//! 2 engagement-gate refusal).

use std::path::PathBuf;
use std::process::ExitCode;

use secute_tower as tower;

struct Args {
    rest: Vec<String>,
    pos: usize,
}

impl Args {
    fn next_flag(&mut self, name: &str) -> Option<String> {
        let mut i = self.pos;
        while i < self.rest.len() {
            if self.rest[i] == name && i + 1 < self.rest.len() {
                let v = self.rest[i + 1].clone();
                self.rest.drain(i..=i + 1);
                return Some(v);
            }
            i += 1;
        }
        None
    }
    fn positional(&self, idx: usize) -> Option<String> {
        self.rest.get(idx).cloned()
    }
}

fn usage_error(msg: &str) -> i32 {
    eprintln!("secute-tower: error: {msg}");
    2
}

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."));

    // global --base (argparse places it before the subcommand)
    let mut base = exe_dir.clone();
    let mut rest: Vec<String> = Vec::new();
    let mut i = 0;
    while i < argv.len() {
        if argv[i] == "--base" && i + 1 < argv.len() {
            base = PathBuf::from(&argv[i + 1]);
            i += 2;
        } else {
            rest.push(argv[i].clone());
            i += 1;
        }
    }
    if rest.is_empty() {
        return ExitCode::from(usage_error("a subcommand is required") as u8);
    }
    let mut args = Args { rest: rest[1..].to_vec(), pos: 0 };
    let rc = match rest[0].as_str() {
        "asset" => match args.positional(0).as_deref() {
            Some("add") => {
                let mut a = Args { rest: args.rest[1..].to_vec(), pos: 0 };
                let (id, name, kind, target, owner) = (
                    a.next_flag("--id"),
                    a.next_flag("--name"),
                    a.next_flag("--type"),
                    a.next_flag("--target"),
                    a.next_flag("--owner"),
                );
                match (id, name, kind, target, owner) {
                    (Some(id), Some(name), Some(kind), Some(target), Some(owner)) => {
                        if kind != "repo" && kind != "url" {
                            usage_error("--type must be repo or url")
                        } else {
                            tower::cmd_asset_add(&base, &id, &name, &kind, &target, &owner)
                        }
                    }
                    _ => usage_error("asset add requires --id --name --type --target --owner"),
                }
            }
            Some("list") => tower::cmd_asset_list(&base),
            _ => usage_error("asset requires subcommand add or list"),
        },
        "engage" => match args.positional(0).as_deref() {
            Some("add") => {
                let mut a = Args { rest: args.rest[1..].to_vec(), pos: 0 };
                let asset = a.next_flag("--asset");
                let techniques = a.next_flag("--techniques");
                let from = a.next_flag("--from");
                let to = a.next_flag("--to");
                let by = a.next_flag("--by");
                let note = a.next_flag("--note").unwrap_or_default();
                match (asset, techniques, from, to, by) {
                    (Some(asset), Some(t), Some(f), Some(to), Some(by)) => tower::cmd_engage_add(
                        &base, &asset, &t, &f, &to, &by, &note,
                    ),
                    _ => usage_error(
                        "engage add requires --asset --techniques --from --to --by",
                    ),
                }
            }
            _ => usage_error("engage requires subcommand add"),
        },
        "check-web" => match args.positional(0) {
            Some(asset) => tower::cmd_check_web(&base, &asset),
            None => usage_error("check-web requires an asset id"),
        },
        "run" => match args.positional(0) {
            Some(asset) => {
                let profile = args
                    .next_flag("--profile")
                    .unwrap_or_else(|| "sast".to_string());
                tower::cmd_run(&base, &asset, &profile, &exe_dir)
            }
            None => usage_error("run requires an asset id"),
        },
        "import-report" => match (args.positional(0), args.positional(1)) {
            (Some(asset), Some(report)) => {
                tower::cmd_import_report(&base, &asset, &PathBuf::from(report))
            }
            _ => usage_error("import-report requires an asset id and a report path"),
        },
        "report" => tower::cmd_report(&base),
        other => usage_error(&format!("unknown subcommand: {other}")),
    };
    ExitCode::from(rc as u8)
}
