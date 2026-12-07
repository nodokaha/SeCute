//! CLI for the SeCute control tower, parsed with clap.
//! Layout mirrors the original argparse CLI: a global --base and
//! subcommands asset / engage / check-web / run / import-report /
//! report, with the same exit codes (0 ok, 1 error, 2
//! engagement-gate refusal or usage error). The session subcommand
//! (black-box challenge records) is a Rust-era addition.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use secute_tower as tower;

#[derive(Parser)]
#[command(name = "secute-tower", version, about = "SeCute control tower: asset registry, engagement gate, findings ledger, posture dashboard")]
struct Cli {
    /// Tower state directory (assets.json, engagements.json, report.html)
    #[arg(long, global = true)]
    base: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Manage the asset registry
    Asset {
        #[command(subcommand)]
        action: AssetAction,
    },
    /// Manage engagement authorizations
    Engage {
        #[command(subcommand)]
        action: EngageAction,
    },
    /// Run the non-destructive web posture checks for a url asset
    CheckWeb {
        /// Asset id
        asset: String,
    },
    /// Run the harness against a repo asset inside its engagement window
    Run {
        /// Asset id
        asset: String,
        /// Harness profile
        #[arg(long, default_value = "sast")]
        profile: String,
    },
    /// Import an existing harness report.json for an asset
    ImportReport {
        /// Asset id
        asset: String,
        /// Path to the report.json
        report: PathBuf,
    },
    /// Write the dashboard (report.html)
    Report,
    /// Record black-box challenge sessions (CTF etc.) under an engagement
    Session {
        #[command(subcommand)]
        action: SessionAction,
    },
}

#[derive(Subcommand)]
enum SessionAction {
    /// Start a session (passes the engagement gate for the technique)
    Start {
        /// Asset id
        #[arg(long)]
        asset: String,
        /// Technique tag, e.g. bb-probe (must be covered by an engagement)
        #[arg(long)]
        technique: String,
    },
    /// Finish a session; status solved requires --evidence
    Finish {
        /// Session id, e.g. ses-001
        #[arg(long)]
        id: String,
        /// solved, partial, blocked or abandoned
        #[arg(long)]
        status: String,
        /// What was done / found (may be empty for non-solved states)
        #[arg(long, default_value = "")]
        summary: String,
        /// Verifiable proof, e.g. the captured flag (required for solved)
        #[arg(long, default_value = "")]
        evidence: String,
    },
    /// List recorded sessions
    List,
}

#[derive(Subcommand)]
enum AssetAction {
    /// Register an asset (owner-declared only)
    Add {
        #[arg(long)]
        id: String,
        #[arg(long)]
        name: String,
        /// Asset type: repo or url
        #[arg(long = "type")]
        kind: String,
        #[arg(long)]
        target: String,
        #[arg(long)]
        owner: String,
    },
    /// List registered assets
    List,
}

#[derive(Subcommand)]
enum EngageAction {
    /// Record an engagement authorization (the gate for run/check-web)
    Add {
        #[arg(long)]
        asset: String,
        /// Comma-separated techniques, e.g. sast,posture
        #[arg(long)]
        techniques: String,
        /// First day of the window (YYYY-MM-DD)
        #[arg(long)]
        from: String,
        /// Last day of the window (YYYY-MM-DD)
        #[arg(long)]
        to: String,
        /// Who approved the engagement
        #[arg(long)]
        by: String,
        #[arg(long, default_value = "")]
        note: String,
    },
}

fn usage_error(msg: &str) -> i32 {
    eprintln!("secute-tower: error: {msg}");
    2
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."));
    let base = cli.base.unwrap_or_else(|| exe_dir.clone());
    let rc = match cli.command {
        Command::Asset {
            action:
                AssetAction::Add {
                    id,
                    name,
                    kind,
                    target,
                    owner,
                },
        } => {
            if kind != "repo" && kind != "url" {
                usage_error("--type must be repo or url")
            } else {
                tower::cmd_asset_add(&base, &id, &name, &kind, &target, &owner)
            }
        }
        Command::Asset {
            action: AssetAction::List,
        } => tower::cmd_asset_list(&base),
        Command::Engage {
            action:
                EngageAction::Add {
                    asset,
                    techniques,
                    from,
                    to,
                    by,
                    note,
                },
        } => tower::cmd_engage_add(&base, &asset, &techniques, &from, &to, &by, &note),
        Command::CheckWeb { asset } => tower::cmd_check_web(&base, &asset),
        Command::Run { asset, profile } => tower::cmd_run(&base, &asset, &profile, &exe_dir),
        Command::ImportReport { asset, report } => {
            tower::cmd_import_report(&base, &asset, &report)
        }
        Command::Report => tower::cmd_report(&base),
        Command::Session {
            action:
                SessionAction::Start { asset, technique },
        } => tower::cmd_session_start(&base, &asset, &technique),
        Command::Session {
            action:
                SessionAction::Finish {
                    id,
                    status,
                    summary,
                    evidence,
                },
        } => tower::cmd_session_finish(&base, &id, &status, &summary, &evidence),
        Command::Session {
            action: SessionAction::List,
        } => tower::cmd_session_list(&base),
    };
    ExitCode::from(rc as u8)
}
