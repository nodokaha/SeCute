//! CLI for the SeCute newsroom, parsed with clap: subcommands
//! collect / prompt / draft / save / approve / render, matching
//! the original CLI's flags and defaults.

use clap::{Parser, Subcommand};
use secute_newsroom as nr;
use std::path::{Path, PathBuf};

#[derive(Parser)]
#[command(name = "newsroom", version, about = "SeCute newsroom: turn public security news into published writing (collect, draft, human approval, render)")]
struct Cli {
    /// Newsroom base directory (articles/ and queue/ live there)
    #[arg(long, global = true)]
    base: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Collect recent items from the public feeds
    Collect {
        /// Look back this many hours
        #[arg(long, default_value_t = 24)]
        hours: i64,
        /// Write items.json here instead of the default work dir
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Build the drafting prompt from collected items (offline)
    Prompt {
        /// Path to items.json from collect
        #[arg(long)]
        items: PathBuf,
        /// Cap on items included in the prompt
        #[arg(long, default_value_t = 4)]
        max_items: usize,
        /// Write the prompt here instead of stdout
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Draft articles with the configured LLM endpoint
    Draft {
        /// Path to items.json from collect
        #[arg(long)]
        items: PathBuf,
        /// Cap on items drafted
        #[arg(long, default_value_t = 4)]
        max_items: usize,
        /// Write the raw response here
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Save a drafted response as article files (born as drafts)
    Save {
        /// Path to the response text to save
        #[arg(long)]
        response: PathBuf,
        /// Path to items.json the draft was made from
        #[arg(long)]
        items: PathBuf,
        /// Cap on articles saved
        #[arg(long, default_value_t = 4)]
        max_items: usize,
    },
    /// Approve one article for publication
    Approve {
        /// Article file name
        article: String,
    },
    /// Render approved articles to the static site
    Render,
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
    let cli = Cli::parse();
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."));
    let base = cli.base.unwrap_or_else(|| default_base(&exe_dir));
    let rc = match cli.command {
        Command::Collect { hours, out } => nr::cmd_collect(&base, hours, out.as_deref()),
        Command::Prompt {
            items,
            max_items,
            out,
        } => nr::cmd_prompt(&items, max_items, out.as_deref()),
        Command::Draft {
            items,
            max_items,
            out,
        } => nr::cmd_draft(&base, &items, max_items, out.as_deref()),
        Command::Save {
            response,
            items,
            max_items,
        } => nr::cmd_save(&base, &response, &items, max_items),
        Command::Approve { article } => nr::cmd_approve(&base, &article),
        Command::Render => nr::cmd_render(&base),
    };
    std::process::exit(rc);
}
