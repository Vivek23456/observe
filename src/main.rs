mod analyze;
mod collector;
mod config;
mod cost;
mod ingest;
mod policy;
mod replay;
mod report;
mod usage;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

/// Finds telemetry you pay for but do not need, and proves what is safe to cut.
#[derive(Parser)]
#[command(version)]
struct Cli {
    #[arg(short, long, default_value = "observe.toml", global = true)]
    config: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Rank telemetry by cost
    Analyze {
        #[arg(long)]
        json: bool,
    },
    /// Propose cuts: writes policy.yaml and collector.yaml
    Generate {
        #[arg(short, long, default_value = ".")]
        out: PathBuf,
        /// Also send a full copy to an absolute path or s3://bucket/prefix
        #[arg(long)]
        archive: Option<String>,
        /// Overwrite existing files
        #[arg(long)]
        force: bool,
    },
    /// Rebuild collector.yaml from an edited policy
    Render {
        #[arg(short, long, default_value = "policy.yaml")]
        policy: PathBuf,
        #[arg(long)]
        archive: Option<String>,
    },
    /// Test a policy against past incidents. Exits 0 = pass, 1 = evidence lost, 2 = error, 3 = unverified
    Replay {
        #[arg(short, long, default_value = "policy.yaml")]
        policy: PathBuf,
        #[arg(long)]
        json: bool,
    },
}

fn write(path: &Path, text: &str, force: bool) -> Result<()> {
    use std::io::Write;
    let mut o = std::fs::OpenOptions::new();
    o.write(true);
    if force { o.create(true).truncate(true) } else { o.create_new(true) };
    let mut f =
        o.open(path).with_context(|| format!("writing {path:?} (use --force to overwrite an existing file)"))?;
    f.write_all(text.as_bytes())?;
    println!("wrote {}", path.display());
    Ok(())
}

fn run(cli: Cli) -> Result<u8> {
    match cli.command {
        Command::Analyze { json } => {
            let cfg = config::Config::load(&cli.config)?;
            let a = report::analysis(&analyze::Stats::collect(&cfg)?, &cfg);
            if json {
                println!("{}", serde_json::to_string_pretty(&a)?);
            } else {
                print!("{}", a.markdown());
            }
        }
        Command::Generate { out, archive, force } => {
            let cfg = config::Config::load(&cli.config)?;
            let usage = cfg.usage_dir.as_deref().map(usage::Usage::load).transpose()?;
            let stats = analyze::Stats::collect(&cfg)?;
            print!("{}", report::warnings(stats.read.malformed, stats.span.seconds()));
            match &usage {
                None => println!("No usage_dir set, so no metrics will be dropped."),
                Some(u) => {
                    if let Some(q) = &u.protects_all {
                        println!("No metrics will be dropped: this query could refer to any of them: {q}");
                    }
                }
            }
            let p = policy::Policy::propose(&stats, usage.as_ref(), &cfg);
            p.compile()?;
            let yaml = collector::config(&p, archive.as_deref())?;
            std::fs::create_dir_all(&out)?;
            write(&out.join("policy.yaml"), &serde_yaml_ng::to_string(&p)?, force)?;
            write(&out.join("collector.yaml"), &yaml, force)?;
        }
        Command::Render { policy, archive } => {
            let p = policy::Policy::load(&policy)?;
            p.compile()?;
            write(&policy.with_file_name("collector.yaml"), &collector::config(&p, archive.as_deref())?, true)?;
        }
        Command::Replay { policy, json } => {
            let cfg = config::Config::load(&cli.config)?;
            let p = policy::Policy::load(&policy)?;
            let compiled = p.compile()?;
            let stats = analyze::Stats::collect(&cfg)?;
            let r = replay::run(&stats, &compiled, &cfg)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&r)?);
            } else {
                print!("{}", report::replay_markdown(&r, stats.span.seconds()));
            }
            return Ok(match r.verdict {
                replay::Verdict::Pass => 0,
                replay::Verdict::Lost => 1,
                replay::Verdict::Unverified => 3,
            });
        }
    }
    Ok(0)
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::from(2)
        }
    }
}
