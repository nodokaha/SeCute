use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use secute_tower as tower;

#[derive(Parser)]
#[command(name = "secute-tower", version, about = "SeCute control tower: asset registry, engagement gate, findings ledger, posture dashboard")]
struct Cli {
    #[arg(long, global = true, help = "Tower state directory (assets.json, engagements.json, report.html)")]
    base: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    #[command(about = "Manage the asset registry")]
    Asset {
        #[command(subcommand)]
        action: AssetAction,
    },
    #[command(about = "Manage engagement authorizations")]
    Engage {
        #[command(subcommand)]
        action: EngageAction,
    },
    #[command(about = "Run the non-destructive web posture checks for a url asset")]
    CheckWeb {
        #[arg(help = "Asset id")]
        asset: String,
    },
    #[command(about = "Fingerprint the WAF in front of a url asset with wafw00f. Unlike check-web this sends attack-looking requests, so it needs its own engagement technique (waf-fingerprint)")]
    CheckWaf {
        #[arg(help = "Asset id")]
        asset: String,
        #[arg(long, help = "wafw00f executable (default: wafw00f on PATH; the tool is operator-installed, not bundled)")]
        wafw00f_bin: Option<PathBuf>,
        #[arg(long, default_value_t = tower::waf::DEFAULT_TIMEOUT_SECS, help = "Seconds before wafw00f is killed")]
        timeout: u64,
    },
    #[command(about = "Run the harness against a repo asset inside its engagement window")]
    Run {
        #[arg(help = "Asset id")]
        asset: String,
        #[arg(long, default_value = "sast", help = "Harness profile")]
        profile: String,
    },
    #[command(about = "Import an existing harness report.json for an asset")]
    ImportReport {
        #[arg(help = "Asset id")]
        asset: String,
        #[arg(help = "Path to the report.json")]
        report: PathBuf,
    },
    #[command(about = "Write the dashboard (report.html)")]
    Report,
    #[command(about = "Record black-box challenge sessions (CTF etc.) under an engagement")]
    Session {
        #[command(subcommand)]
        action: SessionAction,
    },
    #[command(about = "Rules of engagement: operator-owned canonical file, candidate proposals, scope/time-window checks for active work")]
    Roe {
        #[command(subcommand)]
        action: RoeAction,
    },
    #[command(about = "Evidence packs: explicitly selected files with index and checksums")]
    Evidence {
        #[command(subcommand)]
        action: EvidenceAction,
    },
    #[command(about = "Overdose mode: Kali tool bundles (fixed arguments, plan by default, --execute to run) and an operator shell, in disposable Docker containers under dedicated techniques (od-recon / od-active / od-shell)")]
    Overdose {
        #[arg(help = "Asset id (bundle form: `overdose <asset> --level 1|2`)")]
        asset: Option<String>,
        #[arg(long, default_value_t = 1, help = "Bundle level: 1 = recon, 2 = active web scan")]
        level: u8,
        #[arg(long, help = "Actually run the bundle (default: print the plan only)")]
        execute: bool,
        #[arg(long, default_value = tower::overdose::DEFAULT_IMAGE, help = "Operator-built overdose image")]
        image: String,
        #[arg(long, help = "Output directory for the manifest and raw tool output")]
        out: Option<PathBuf>,
        #[command(subcommand)]
        action: Option<OverdoseAction>,
    },
}

#[derive(Subcommand)]
enum OverdoseAction {
    #[command(about = "Interactive Kali shell for manual work (od-shell technique; arbitrary commands inside, scope is the operator's duty)")]
    Shell {
        #[arg(help = "Asset id")]
        asset: String,
        #[arg(long, default_value = tower::overdose::DEFAULT_IMAGE, help = "Operator-built overdose image")]
        image: String,
        #[arg(long, help = "Output directory mounted at /out (kept after the shell)")]
        out: Option<PathBuf>,
        #[arg(long, help = "Skip the typed asset-id confirmation")]
        yes: bool,
    },
}

#[derive(Subcommand)]
enum RoeAction {
    #[command(about = "Write a candidate RoE from a file (canonical roe.json untouched)")]
    Propose {
        #[arg(long, help = "Candidate RoE JSON to validate and stage")]
        from: PathBuf,
    },
    #[command(about = "Promote the candidate to canonical roe.json (operator action)")]
    Adopt {
        #[arg(long, help = "Who is adopting the RoE")]
        by: String,
        #[arg(long, help = "Deliberately supersede an existing canonical roe.json")]
        replace: bool,
    },
    #[command(about = "Validate the canonical RoE (or the candidate with --candidate)")]
    Validate {
        #[arg(long)]
        candidate: bool,
    },
    #[command(about = "Check one (asset, target, technique) against the canonical RoE; prints the decision as JSON, exit 2 when refused")]
    Check {
        #[arg(long)]
        asset: String,
        #[arg(long)]
        target: String,
        #[arg(long)]
        technique: String,
        #[arg(long, help = "Moment to check, UTC ISO-8601 (default: now)")]
        at: Option<String>,
    },
}

#[derive(Subcommand)]
enum EvidenceAction {
    #[command(about = "Zip explicitly selected files with INDEX.md and SHA256SUMS. Nothing is redacted.")]
    Pack {
        #[arg(long, help = "Output .zip path")]
        out: PathBuf,
        #[arg(long = "file", required = true, help = "File to include (repeat per file; explicit selection only)")]
        files: Vec<PathBuf>,
        #[arg(long, default_value_t = tower::evidence::DEFAULT_MAX_FILES)]
        max_files: usize,
        #[arg(long, default_value_t = tower::evidence::DEFAULT_MAX_TOTAL_BYTES)]
        max_bytes: u64,
        #[arg(long, help = "Overwrite the output if it exists")]
        force: bool,
    },
}

#[derive(Subcommand)]
enum SessionAction {
    #[command(about = "Start a session (passes the engagement gate for the technique)")]
    Start {
        #[arg(long, help = "Asset id")]
        asset: String,
        #[arg(long, help = "Technique tag, e.g. bb-probe (must be covered by an engagement)")]
        technique: String,
    },
    #[command(about = "Finish a session; status solved requires --evidence")]
    Finish {
        #[arg(long, help = "Session id, e.g. ses-001")]
        id: String,
        #[arg(long, help = "solved, partial, blocked or abandoned")]
        status: String,
        #[arg(long, default_value = "", help = "What was done / found (may be empty for non-solved states)")]
        summary: String,
        #[arg(long, default_value = "", help = "Verifiable proof, e.g. the captured flag (required for solved)")]
        evidence: String,
    },
    #[command(about = "List recorded sessions")]
    List,
}

#[derive(Subcommand)]
enum AssetAction {
    #[command(about = "Register an asset (owner-declared only)")]
    Add {
        #[arg(long)]
        id: String,
        #[arg(long)]
        name: String,
        #[arg(long = "type", help = "Asset type: repo or url")]
        kind: String,
        #[arg(long)]
        target: String,
        #[arg(long)]
        owner: String,
    },
    #[command(about = "List registered assets")]
    List,
}

#[derive(Subcommand)]
enum EngageAction {
    #[command(about = "Record an engagement authorization (the gate for run/check-web)")]
    Add {
        #[arg(long)]
        asset: String,
        #[arg(long, help = "Comma-separated techniques, e.g. sast,posture")]
        techniques: String,
        #[arg(long, help = "First day of the window (YYYY-MM-DD)")]
        from: String,
        #[arg(long, help = "Last day of the window (YYYY-MM-DD)")]
        to: String,
        #[arg(long, help = "Who approved the engagement")]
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
