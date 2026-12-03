//! Parity-check helper (not part of the CLI):
//!   normalize_check script <profile>            -> print build_scan_script
//!   normalize_check normalize <dir> <profile>   -> run normalize on a
//!     directory of fabricated/raw tool outputs and write report.json
//!     there, exactly like seccheck.normalize(..., provenance=None).

use secute_harness as h;
use std::path::Path;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("script") => {
            println!("{}", h::build_scan_script(&args[1]));
        }
        Some("normalize") => {
            let dir = Path::new(&args[1]);
            let report = h::normalize(dir, "/target", &args[2], Some(0), "", false, None);
            println!("status: {}", report["status"].as_str().unwrap_or(""));
        }
        _ => {
            eprintln!("usage: normalize_check script|normalize ...");
            std::process::exit(2);
        }
    }
}
