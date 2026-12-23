//! CLI for the SeCute control tower, parsed with clap.
//! Layout mirrors the original argparse CLI: a global --base and
//! subcommands asset / engage / check-web / check-waf / run / import-report /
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
    /// Fingerprint the WAF in front of a url asset with wafw00f.
    /// Unlike check-web this sends attack-looking requests, so it
    /// needs its own engagement technique (waf-fingerprint)
    CheckWaf {
        /// Asset id
        asset: String,
        /// wafw00f executable (default: wafw00f on PATH; the tool
        /// is operator-installed, not bundled)
        #[arg(long)]
        wafw00f_bin: Option<PathBuf>,
        /// Seconds before wafw00f is killed
        #[arg(long, default_value_t = tower::waf::DEFAULT_TIMEOUT_SECS)]
        timeout: u64,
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
    /// Rules of engagement: operator-owned canonical file, candidate
    /// proposals, scope/time-window checks for active work
    Roe {
        #[command(subcommand)]
        action: RoeAction,
    },
    /// Evidence packs: explicitly selected files with index and checksums
    Evidence {
        #[command(subcommand)]
        action: EvidenceAction,
    },
    /// Overdose mode: Kali tool bundles (fixed arguments, plan by
    /// default, --execute to run) and an operator shell, in
    /// disposable Docker containers under dedicated techniques
    /// (od-recon / od-active / od-shell)
    Overdose {
        /// Asset id (bundle form: `overdose <asset> --level 1|2`)
        asset: Option<String>,
        /// Bundle level: 1 = recon, 2 = active web scan
        #[arg(long, default_value_t = 1)]
        level: u8,
        /// Actually run the bundle (default: print the plan only)
        #[arg(long)]
        execute: bool,
        /// Operator-built overdose image
        #[arg(long, default_value = tower::overdose::DEFAULT_IMAGE)]
        image: String,
        /// Output directory for the manifest and raw tool output
        #[arg(long)]
        out: Option<PathBuf>,
        #[command(subcommand)]
        action: Option<OverdoseAction>,
    },
}

#[derive(Subcommand)]
enum OverdoseAction {
    /// Interactive Kali shell for manual work (od-shell technique;
    /// arbitrary commands inside, scope is the operator's duty)
    Shell {
        /// Asset id
        asset: String,
        /// Operator-built overdose image
        #[arg(long, default_value = tower::overdose::DEFAULT_IMAGE)]
        image: String,
        /// Output directory mounted at /out (kept after the shell)
        #[arg(long)]
        out: Option<PathBuf>,
        /// Skip the typed asset-id confirmation
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Subcommand)]
enum RoeAction {
    /// Write a candidate RoE from a file (canonical roe.json untouched)
    Propose {
        /// Candidate RoE JSON to validate and stage
        #[arg(long)]
        from: PathBuf,
    },
    /// Promote the candidate to canonical roe.json (operator action)
    Adopt {
        /// Who is adopting the RoE
        #[arg(long)]
        by: String,
        /// Deliberately supersede an existing canonical roe.json
        #[arg(long)]
        replace: bool,
    },
    /// Validate the canonical RoE (or the candidate with --candidate)
    Validate {
        #[arg(long)]
        candidate: bool,
    },
    /// Check one (asset, target, technique) against the canonical RoE;
    /// prints the decision as JSON, exit 2 when refused
    Check {
        #[arg(long)]
        asset: String,
        #[arg(long)]
        target: String,
        #[arg(long)]
        technique: String,
        /// Moment to check, UTC ISO-8601 (default: now)
        #[arg(long)]
        at: Option<String>,
    },
}

#[derive(Subcommand)]
enum EvidenceAction {
    /// Zip explicitly selected files with INDEX.md and SHA256SUMS.
    /// Nothing is redacted.
    Pack {
        /// Output .zip path
        #[arg(long)]
        out: PathBuf,
        /// File to include (repeat per file; explicit selection only)
        #[arg(long = "file", required = true)]
        files: Vec<PathBuf>,
        #[arg(long, default_value_t = tower::evidence::DEFAULT_MAX_FILES)]
        max_files: usize,
        #[arg(long, default_value_t = tower::evidence::DEFAULT_MAX_TOTAL_BYTES)]
        max_bytes: u64,
        /// Overwrite the output if it exists
        #[arg(long)]
        force: bool,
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
        Command::CheckWaf {
            asset,
            wafw00f_bin,
            timeout,
        } => tower::waf::cmd_check_waf(&base, &asset, wafw00f_bin.as_deref(), timeout),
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
        Command::Roe { action } => match action {
            RoeAction::Propose { from } => tower::roe::cmd_roe_propose(&base, &from),
            RoeAction::Adopt { by, replace } => tower::roe::cmd_roe_adopt(&base, &by, replace),
            RoeAction::Validate { candidate } => tower::roe::cmd_roe_validate(&base, candidate),
            RoeAction::Check {
                asset,
                target,
                technique,
                at,
            } => tower::roe::cmd_roe_check(&base, &asset, &target, &technique, at.as_deref()),
        },
        Command::Evidence { action } => match action {
            EvidenceAction::Pack {
                out,
                files,
                max_files,
                max_bytes,
                force,
            } => tower::evidence::cmd_evidence_pack(&out, &files, max_files, max_bytes, force),
        },
        Command::Overdose {
            asset,
            level,
            execute,
            image,
            out,
            action,
        } => match action {
            Some(OverdoseAction::Shell {
                asset,
                image,
                out,
                yes,
            }) => {
                let opts = tower::overdose::ShellOptions {
                    image,
                    out,
                    yes,
                    ..Default::default()
                };
                let stdin_is_tty = std::io::IsTerminal::is_terminal(&std::io::stdin());
                let mut confirm = || {
                    let mut line = String::new();
                    std::io::stdin().read_line(&mut line).ok().map(|_| line)
                };
                tower::overdose::cmd_overdose_shell(
                    &base,
                    &asset,
                    &opts,
                    stdin_is_tty,
                    &mut confirm,
                )
            }
            None => match asset {
                Some(asset) => {
                    let opts = tower::overdose::Options {
                        level,
                        execute,
                        image,
                        out,
                        ..Default::default()
                    };
                    tower::overdose::cmd_overdose(&base, &asset, &opts)
                }
                None => usage_error("overdose needs an asset id, or `overdose shell <asset>`"),
            },
        },
    };
    ExitCode::from(rc as u8)
}
