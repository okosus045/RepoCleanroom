use clap::Parser;
use std::{path::PathBuf, sync::atomic::AtomicBool};
#[derive(Parser)]
#[command(version, about = "Local working-tree privacy preflight")]
struct Args {
    root: Option<PathBuf>,
    #[arg(long, default_value_t = 50000)]
    max_entries: usize,
    #[arg(long, default_value_t = 1048576)]
    max_file_bytes: u64,
    #[arg(long, default_value_t = 67108864)]
    max_total_bytes: u64,
    #[arg(long, default_value_t = 10000)]
    max_findings: usize,
    #[arg(long)]
    fail_on_findings: bool,
    #[arg(long)]
    json: bool,
    #[arg(long)]
    output: Option<PathBuf>,
    #[arg(long)]
    gui: bool,
}
fn main() -> std::process::ExitCode {
    let a = Args::parse();
    if a.gui {
        #[cfg(feature = "gui")]
        {
            return if let Err(e) = gui::run(a.root) {
                eprintln!("{e}");
                2.into()
            } else {
                0.into()
            };
        }
        #[cfg(not(feature = "gui"))]
        {
            eprintln!("Rebuild with --features gui");
            return 2.into();
        }
    }
    let root = match a.root {
        Some(p) => p,
        None => {
            eprintln!("Select local working tree or --gui");
            return 2.into();
        }
    };
    let o = repocleanroom::Options {
        max_entries: a.max_entries,
        max_file: a.max_file_bytes,
        max_total: a.max_total_bytes,
        max_findings: a.max_findings,
    };
    match repocleanroom::scan(&root, o, &AtomicBool::new(false), |_| {}) {
        Ok(r) => {
            if let Some(p) = a.output {
                if let Err(e) = repocleanroom::save(&p, &r) {
                    eprintln!("{e}");
                    return 2.into();
                }
            }
            if a.json {
                println!("{}", serde_json::to_string_pretty(&r).unwrap())
            } else {
                println!(
                    "Working-tree review | {} files | {} bytes | {} findings",
                    r.scanned_files, r.scanned_bytes, r.total_findings
                );
                for f in &r.findings {
                    println!(
                        "{}:{} [{}]",
                        f.file,
                        f.line.map(|n| n.to_string()).unwrap_or("metadata".into()),
                        f.category
                    )
                }
                if r.truncated || r.cancelled || r.findings_truncated {
                    println!("WARNING: partial inventory or clipped findings")
                }
                for n in &r.notes {
                    println!("Note: {n}")
                }
            }
            r.code(a.fail_on_findings).into()
        }
        Err(e) => {
            eprintln!("{e}");
            2.into()
        }
    }
}
#[cfg(feature = "gui")]
mod gui;
