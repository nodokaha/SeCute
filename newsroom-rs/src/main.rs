use clap::{Parser, Subcommand};
use secute_newsroom as nr;
use std::path::{Path, PathBuf};

#[derive(Parser)]
#[command(name = "newsroom", version, about = "SeCute newsroom: turn public security news into published writing (collect, draft, human approval, render)")]
struct Cli {
    #[arg(long, global = true, help = "Newsroom base directory (articles/ and queue/ live there)")]
    base: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    #[command(about = "Collect recent items from the public feeds")]
    Collect {
        #[arg(long, default_value_t = 24, help = "Look back this many hours")]
        hours: i64,
        #[arg(long, help = "Write items.json here instead of the default work dir")]
        out: Option<PathBuf>,
    },
    #[command(about = "Build the drafting prompt from collected items (offline)")]
    Prompt {
        #[arg(long, help = "Path to items.json from collect")]
        items: PathBuf,
        #[arg(long, default_value_t = 4, help = "Cap on items included in the prompt")]
        max_items: usize,
        #[arg(long, help = "Write the prompt here instead of stdout")]
        out: Option<PathBuf>,
    },
    #[command(about = "Draft articles with the configured LLM endpoint")]
    Draft {
        #[arg(long, help = "Path to items.json from collect")]
        items: PathBuf,
        #[arg(long, default_value_t = 4, help = "Cap on items drafted")]
        max_items: usize,
        #[arg(long, help = "Write the raw response here")]
        out: Option<PathBuf>,
    },
    #[command(about = "Save a drafted response as article files (born as drafts)")]
    Save {
        #[arg(long, help = "Path to the response text to save")]
        response: PathBuf,
        #[arg(long, help = "Path to items.json the draft was made from")]
        items: PathBuf,
        #[arg(long, default_value_t = 4, help = "Cap on articles saved")]
        max_items: usize,
    },
    #[command(about = "Approve one article for publication")]
    Approve {
        #[arg(help = "Article file name")]
        article: String,
    },
    #[command(about = "Render approved articles to the static site")]
    Render,
}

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
