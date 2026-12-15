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
        /// Target directory to scan (a single binary file with
        /// --profile bin)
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
        /// bin profile: pre-generated analysis bundle JSON; skips
        /// the rev engine entirely
        #[arg(long)]
        bundle: Option<PathBuf>,
        /// bin profile: directory holding analyses.json (canned AI
        /// records) to verify instead of calling an LLM
        #[arg(long)]
        analyses: Option<PathBuf>,
        /// bin profile: selector queue limit
        #[arg(long, default_value_t = 50)]
        queue_limit: usize,
        /// Do not record this execution in .secute/events.sqlite
        #[arg(long)]
        no_history: bool,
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
        /// Do not record this execution in .secute/events.sqlite
        #[arg(long)]
        no_history: bool,
    },
    /// Triage a report's SCA findings by reachability
    /// (docs/plan-triage.md): a deterministic usage search over
    /// first-party code first, then — with --llm and SECUTE_LLM_*
    /// configured — an LLM reachability judge with an adversarial
    /// rebuttal pass. Writes triage-report.json; the source
    /// report is never modified and no finding is deleted.
    Triage {
        /// Target directory the report was scanned from
        #[arg(long)]
        target: String,
        /// report.json from a previous seccheck run
        #[arg(long)]
        report: PathBuf,
        /// Output base directory (a timestamped subdirectory is created)
        #[arg(long, default_value = "triage-results")]
        out: String,
        /// Run the LLM reachability stage for directly used packages
        #[arg(long)]
        llm: bool,
        /// Maximum number of findings the LLM stage judges
        #[arg(long, default_value_t = 20)]
        llm_limit: usize,
        /// Do not record this execution in .secute/events.sqlite
        #[arg(long)]
        no_history: bool,
    },
    /// Inspect the project-local execution history
    /// (.secute/events.sqlite, docs/plan-agent-telemetry.md)
    History {
        /// Project directory holding .secute/
        #[arg(long, default_value = ".")]
        project: String,
        #[command(subcommand)]
        cmd: HistoryCmd,
    },
}

#[derive(Subcommand)]
enum HistoryCmd {
    /// Create .secute/events.sqlite and gitignore it
    Init,
    /// List recorded executions, newest first
    Sessions {
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
    /// Show one session's events in order (id prefix accepted)
    Timeline {
        session: String,
    },
    /// Search tool actions across sessions, newest first
    Actions {
        /// Substring matched against tool, status and detail
        #[arg(long)]
        search: Option<String>,
        /// Exact status filter (passed / findings / error / ...)
        #[arg(long)]
        status: Option<String>,
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    /// Check store integrity, permissions and gitignore state
    Doctor,
    /// Record one agent event from stdin (JSON). Generic format:
    /// {session_id, agent?, kind, tool?, status?, detail?, prompt?}.
    /// Prompt bodies are stored as length+hash and secret-looking
    /// values are redacted, unless --record-raw is given.
    Ingest {
        /// Payload format: generic or codex (hook payload)
        #[arg(long, default_value = "generic")]
        format: String,
        /// Store prompt bodies and tool text unredacted (opt-in)
        #[arg(long)]
        record_raw: bool,
    },
    /// Generate agent hook configuration feeding `history ingest`
    Hooks {
        /// Agent to configure (codex)
        agent: String,
    },
    /// Freeze a review scope: the set of sessions evidence is
    /// based on, with a manifest hash. Later sessions stay out.
    Scope {
        #[command(subcommand)]
        cmd: ScopeCmd,
    },
    /// Aggregate report: per-tool error rates, recurring
    /// coverage gaps, repeated failures, and repeated agent
    /// tool calls (deterministic-tool candidates)
    Report {
        /// Limit the report to a frozen scope
        #[arg(long)]
        scope: Option<String>,
    },
    /// Delete recorded sessions by id prefix or start date
    Purge {
        /// Delete sessions started before this ISO date/datetime
        #[arg(long)]
        before: Option<String>,
        /// Delete one session (id prefix accepted)
        #[arg(long)]
        session: Option<String>,
    },
}

#[derive(Subcommand)]
enum ScopeCmd {
    /// Freeze sessions as a named scope (default: all recorded)
    Create {
        name: String,
        /// Session id prefixes to include (repeatable)
        #[arg(long)]
        session: Vec<String>,
    },
    /// List frozen scopes
    List,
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


/// Best-effort history recording: a store failure warns but
/// never fails the scan itself.
fn record_history(
    no_history: bool,
    command: &str,
    profile: Option<&str>,
    target: &Path,
    report: &serde_json::Value,
    report_path: &Path,
) {
    if no_history || !h::history::enabled_by_env() {
        return;
    }
    let project = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    match h::history::record_report(&project, command, profile, target, report, report_path) {
        Ok(id) => println!("history: session {id}"),
        Err(msg) => eprintln!("seccheck: warning: history not recorded: {msg}"),
    }
}

/// Display coverage separately from findings and tool status. Missing
/// coverage entries are deliberately not presented as inspected.
fn print_coverage(report: &serde_json::Value) {
    let Some(coverage) = report.get("coverage").and_then(|v| v.as_object()) else {
        println!("coverage: unavailable (report has no coverage section)");
        return;
    };
    println!("coverage:");
    if coverage.is_empty() {
        println!("  no coverage entries reported");
        return;
    }
    for (scope, entry) in coverage {
        let status = entry.get("status").and_then(|v| v.as_str()).unwrap_or("unknown");
        let label = match status {
            "scanned" => "covered",
            "partial" => "partially covered",
            "not_covered" => "not covered",
            _ => "unknown coverage status",
        };
        let basis = entry.get("basis").and_then(|v| v.as_array())
            .map(|items| items.iter().filter_map(|v| v.as_str()).collect::<Vec<_>>().join(", "))
            .filter(|s| !s.is_empty());
        let unresolved = entry.get("unresolved").and_then(|v| v.as_array()).map(|v| v.len());
        let reason = entry.get("reason").and_then(|v| v.as_str()).filter(|s| !s.is_empty());
        let mut line = format!("  {scope}: {label} ({status})");
        if let Some(basis) = basis {
            line += &format!("; basis: {basis}");
        }
        if let Some(count) = unresolved {
            line += &format!("; unresolved entries: {count}");
        }
        if let Some(reason) = reason {
            line += &format!("; {reason}");
        }
        println!("{line}");
    }
}

fn run_history_cli(project_raw: &str, cmd: &HistoryCmd) -> ! {
    let project = abspath(project_raw);
    let result: Result<(), String> = (|| {
        match cmd {
            HistoryCmd::Init => {
                let db = h::history::init(&project)?;
                println!("history store: {}", db.display());
            }
            HistoryCmd::Sessions { limit } => {
                for r in h::history::sessions(&project, *limit)? {
                    println!(
                        "{}  {}  {}  profile={}  overall={}  findings={}  events={}",
                        &r.session_id[..12.min(r.session_id.len())],
                        r.started_at,
                        r.command,
                        r.profile.as_deref().unwrap_or("-"),
                        r.overall.as_deref().unwrap_or("unknown"),
                        r.findings.unwrap_or(0),
                        r.events,
                    );
                }
            }
            HistoryCmd::Timeline { session } => {
                for e in h::history::timeline(&project, session)? {
                    println!(
                        "{:>3}  {}  {}{}{}",
                        e.seq,
                        e.kind,
                        e.tool.as_deref().unwrap_or(""),
                        e.status.as_deref().map(|s| format!(" [{s}]")).unwrap_or_default(),
                        e.detail.as_deref().map(|d| format!("  {d}")).unwrap_or_default(),
                    );
                }
            }
            HistoryCmd::Actions { search, status, limit } => {
                for e in h::history::actions(
                    &project,
                    search.as_deref(),
                    status.as_deref(),
                    *limit,
                )? {
                    println!(
                        "{}  {}  [{}]  {}",
                        &e.session_id[..12.min(e.session_id.len())],
                        e.tool.as_deref().unwrap_or(""),
                        e.status.as_deref().unwrap_or("unknown"),
                        e.detail.as_deref().unwrap_or(""),
                    );
                }
            }
            HistoryCmd::Doctor => {
                for line in h::history::doctor(&project)? {
                    println!("{line}");
                }
            }
            HistoryCmd::Ingest { format, record_raw } => {
                use std::io::Read;
                let mut text = String::new();
                std::io::stdin()
                    .read_to_string(&mut text)
                    .map_err(|e| format!("cannot read stdin: {e}"))?;
                let payload: serde_json::Value = serde_json::from_str(&text)
                    .map_err(|e| format!("ingest payload is not valid JSON: {e}"))?;
                let event = match format.as_str() {
                    "generic" => h::history::normalize_generic(&payload, *record_raw)?,
                    "codex" => h::history::normalize_codex(&payload, *record_raw)?,
                    other => return Err(format!("unknown ingest format: {other}")),
                };
                let id = h::history::ingest(&project, &event)?;
                println!("history: session {id}");
            }
            HistoryCmd::Hooks { agent } => {
                if agent != "codex" {
                    return Err(format!("unsupported agent: {agent} (supported: codex)"));
                }
                let binary = std::env::current_exe()
                    .map_err(|e| format!("cannot locate seccheck binary: {e}"))?;
                let project = project.canonicalize().unwrap_or(project);
                let path = h::history::hooks_codex(&project, &binary)?;
                println!("codex hooks: {}", path.display());
                println!(
                    "note: the hook command embeds this machine's absolute \
                     paths; recording starts only after Codex trusts the \
                     hooks (/hooks), and configuration alone is not proof \
                     of recording (see `history doctor`)"
                );
            }
            HistoryCmd::Scope { cmd } => match cmd {
                ScopeCmd::Create { name, session } => {
                    let scope = h::history::scope_create(&project, name, session)?;
                    println!(
                        "scope {}: {} session(s), manifest sha256:{}",
                        scope.name,
                        scope.sessions,
                        &scope.manifest_sha256[..16]
                    );
                }
                ScopeCmd::List => {
                    for scope in h::history::scope_list(&project)? {
                        println!(
                            "{}  {}  sessions={}  manifest sha256:{}",
                            scope.name,
                            scope.created_at,
                            scope.sessions,
                            &scope.manifest_sha256[..16]
                        );
                    }
                }
            },
            HistoryCmd::Report { scope } => {
                for line in h::history::report(&project, scope.as_deref())? {
                    println!("{line}");
                }
            }
            HistoryCmd::Purge { before, session } => {
                if before.is_none() && session.is_none() {
                    return Err("purge needs --before or --session".into());
                }
                let n = h::history::purge(&project, before.as_deref(), session.as_deref())?;
                println!("purged {n} session(s)");
            }
        }
        Ok(())
    })();
    match result {
        Ok(()) => std::process::exit(0),
        Err(msg) => {
            eprintln!("seccheck: error: {msg}");
            std::process::exit(1);
        }
    }
}

fn run_triage_cli(
    target_raw: &str,
    report_path: &Path,
    out: &str,
    llm: bool,
    llm_limit: usize,
    no_history: bool,
) -> ! {
    let target = abspath(target_raw);
    if !target.is_dir() {
        eprintln!("target is not a directory: {}", target.display());
        std::process::exit(1);
    }
    let stamp = h::now_stamp();
    let out_dir = abspath(out).join(&stamp);
    let _ = std::fs::create_dir_all(&out_dir);
    let outcome = h::run_triage(&target, report_path, &out_dir, llm, llm_limit);
    let report = &outcome.report;
    if report.is_null() {
        std::process::exit(outcome.exit_code);
    }
    record_history(
        no_history,
        "triage",
        None,
        &target,
        report,
        &out_dir.join("triage-report.json"),
    );
    println!(
        "triage report: {}",
        out_dir.join("triage-report.json").display()
    );
    if let Some(entries) = report["entries"].as_array() {
        for e in entries {
            let mut line = format!(
                "  #{} {} {} {} [{}]",
                e["priority"].as_u64().unwrap_or(0),
                e["id"].as_str().unwrap_or(""),
                e["package"].as_str().unwrap_or(""),
                e["severity"].as_str().unwrap_or(""),
                e["verdict"].as_str().unwrap_or(""),
            );
            if let Some(ev) = e["evidence"].as_array().and_then(|a| a.first()) {
                line += &format!(
                    " (e.g. {}:{})",
                    ev["file"].as_str().unwrap_or(""),
                    ev["line"].as_u64().unwrap_or(0),
                );
            }
            println!("{line}");
        }
    }
    let s = &report["summary"];
    println!(
        "total: {}, llm reachable: {}, used directly: {}, llm uncertain: {}, unjudged: {}, no direct use: {}, llm not reachable: {} (llm stage: {})",
        s["total"].as_u64().unwrap_or(0),
        s["llm_reachable"].as_u64().unwrap_or(0),
        s["used_directly"].as_u64().unwrap_or(0),
        s["llm_uncertain"].as_u64().unwrap_or(0),
        s["unjudged"].as_u64().unwrap_or(0),
        s["no_direct_use_found"].as_u64().unwrap_or(0),
        s["llm_not_reachable"].as_u64().unwrap_or(0),
        s["llm"].as_str().unwrap_or(""),
    );
    std::process::exit(outcome.exit_code);
}

fn run_fix_cli(
    target_raw: &str,
    report_path: &Path,
    out: &str,
    proposals: Option<&Path>,
    no_history: bool,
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
    record_history(
        no_history,
        "fix",
        None,
        &target,
        report,
        &out_dir.join("fix-report.json"),
    );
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

fn run_bin_cli(
    target_raw: &str,
    out: &str,
    timeout: u64,
    bundle: Option<&Path>,
    analyses: Option<&Path>,
    queue_limit: usize,
    no_history: bool,
) -> ! {
    let target = abspath(target_raw);
    if !target.is_file() {
        eprintln!("target is not a file: {}", target.display());
        std::process::exit(1);
    }
    let stamp = h::now_stamp();
    let out_dir = abspath(out).join(&stamp);
    let _ = std::fs::create_dir_all(&out_dir);
    let opts = h::BinOptions {
        bundle: bundle.map(|p| p.to_path_buf()),
        analyses: analyses.map(|p| p.to_path_buf()),
        queue_limit,
        timeout,
    };
    let llm = h::llm_config_from_env();
    let outcome = h::run_bin(&target, &out_dir, &opts, llm.as_ref());
    let report = &outcome.report;
    record_history(
        no_history,
        "run",
        Some("bin"),
        &target,
        report,
        &out_dir.join("report.json"),
    );
    println!("report: {}", out_dir.join("report.json").display());
    println!("status: {}", report["status"].as_str().unwrap_or(""));
    print_coverage(report);
    let s = &report["binary_analysis"]["summary"];
    println!(
        "binary analysis: cited: {}, citation drifted: {}, uncited: {}, analysis invalid: {}, no analysis: {}, not configured: {}, not covered: {}",
        s["cited"].as_u64().unwrap_or(0),
        s["citation_drifted"].as_u64().unwrap_or(0),
        s["uncited"].as_u64().unwrap_or(0),
        s["analysis_invalid"].as_u64().unwrap_or(0),
        s["no_analysis"].as_u64().unwrap_or(0),
        s["not_configured"].as_u64().unwrap_or(0),
        s["not_covered"].as_u64().unwrap_or(0),
    );
    if let Some(detail) = report["binary_analysis"]["engine"]["detail"].as_str() {
        if !detail.is_empty() {
            println!("engine: {detail}");
        }
    }
    std::process::exit(outcome.exit_code);
}

fn main() {
    let cli = Cli::parse();
    if let Command::History { project, cmd } = &cli.command {
        run_history_cli(project, cmd);
    }
    if let Command::Fix {
        target,
        report,
        out,
        proposals,
        no_history,
    } = &cli.command
    {
        run_fix_cli(target, report, out, proposals.as_deref(), *no_history);
    }
    if let Command::Triage {
        target,
        report,
        out,
        llm,
        llm_limit,
        no_history,
    } = &cli.command
    {
        run_triage_cli(target, report, out, *llm, *llm_limit, *no_history);
    }
    if let Command::Run {
        target,
        profile,
        out,
        timeout,
        bundle,
        analyses,
        queue_limit,
        no_history,
        ..
    } = &cli.command
    {
        if profile == "bin" {
            run_bin_cli(
                target,
                out,
                *timeout,
                bundle.as_deref(),
                analyses.as_deref(),
                *queue_limit,
                *no_history,
            );
        }
    }
    let (target_raw, profile, out, network, timeout, no_history) = match cli.command {
        Command::Run {
            target,
            profile,
            out,
            network,
            timeout,
            no_history,
            ..
        } => (target, profile, out, network, timeout, no_history),
        Command::Fix { .. } => unreachable!("fix is handled above"),
        Command::Triage { .. } => unreachable!("triage is handled above"),
        Command::History { .. } => unreachable!("history is handled above"),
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
    print_coverage(&report);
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
    record_history(
        no_history,
        "run",
        Some(&profile),
        &target,
        &report,
        &report_path,
    );
}
