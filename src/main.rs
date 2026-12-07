mod analyze;
mod collector;
mod config;
mod cost;
mod explain;
mod import;
mod ingest;
mod optimize;
mod ottl;
mod policy;
mod replay;
mod report;
mod usage;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

/// Tests telemetry cost-saving policies against your past incidents before you deploy them.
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
    /// Find the mildest policy that reaches a cost target without losing evidence.
    /// Exits 0 = written, 1 = target not reachable, 2 = error, 3 = written but not independently proven
    Optimize {
        /// Cost reduction to reach, in percent
        #[arg(long, value_parser = parse_percent)]
        reduce: f64,
        #[arg(short, long, default_value = ".")]
        out: PathBuf,
        #[arg(long)]
        archive: Option<String>,
        /// Overwrite existing files
        #[arg(long)]
        force: bool,
    },
    /// Compare two policies, or one against keeping everything.
    /// Exits 0 = no evidence lost, 1 = candidate loses evidence, 2 = error, 3 = unverified
    Compare {
        /// [BASE] CANDIDATE: each a policy.yaml or a Collector config
        #[arg(num_args = 1..=2, required = true)]
        policies: Vec<PathBuf>,
        /// Collector pipeline to test, if a config has several for one signal
        #[arg(long)]
        pipeline: Vec<String>,
    },
    /// Test a policy against past incidents and the limits in observe.toml.
    /// Exits 0 = pass, 1 = evidence lost or limit missed, 2 = error, 3 = unverified
    #[command(visible_alias = "replay")]
    Check {
        /// A policy.yaml or a Collector config
        #[arg(short, long, default_value = "policy.yaml")]
        policy: PathBuf,
        /// Collector pipeline to test, if the config has several for one signal
        #[arg(long)]
        pipeline: Vec<String>,
        #[arg(long)]
        json: bool,
    },
    /// Say what each rule in a policy cuts, saves and endangers
    Explain {
        #[arg(default_value = "policy.yaml")]
        policy: PathBuf,
    },
}

fn parse_percent(s: &str) -> Result<f64, String> {
    let p: f64 = s.trim_end_matches('%').parse().map_err(|_| "expected a percentage".to_string())?;
    if p > 0.0 && p <= 100.0 { Ok(p) } else { Err("must be above 0 and at most 100".into()) }
}

/// Writes policy.yaml and collector.yaml, or neither.
fn write_policy(p: &policy::Policy, out: &Path, archive: Option<&str>, force: bool) -> Result<()> {
    let yaml = collector::config(p, archive)?;
    std::fs::create_dir_all(out)?;
    let files = [(out.join("policy.yaml"), serde_yaml_ng::to_string(p)?), (out.join("collector.yaml"), yaml)];
    if let Some((path, _)) = files.iter().find(|(path, _)| !force && path.exists()) {
        bail!("{path:?} already exists (use --force to overwrite)");
    }
    files.iter().try_for_each(|(path, text)| write(path, text, force))
}

enum Loaded {
    Policy(policy::Policy),
    Collector(import::Imported),
}

impl Loaded {
    fn read(path: &Path, pipelines: &[String], cfg: &config::Config) -> Result<Self> {
        let text = std::fs::read_to_string(path).with_context(|| format!("reading {path:?}"))?;
        let v: serde_json::Value = serde_yaml_ng::from_str(&text).with_context(|| format!("parsing {path:?}"))?;
        if import::is_collector_config(&v) {
            let i = import::Imported::load(&v, pipelines, &cfg.captures);
            return Ok(Loaded::Collector(i.with_context(|| format!("importing {path:?}"))?));
        }
        Ok(Loaded::Policy(policy::Policy::load(path)?))
    }
    fn model(&self) -> Result<Box<dyn replay::Model + '_>> {
        Ok(match self {
            Loaded::Policy(p) => Box::new(p.compile()?),
            Loaded::Collector(i) => Box::new(i),
        })
    }
}

fn load_usage(cfg: &config::Config) -> Result<Option<usage::Usage>> {
    let usage = cfg.usage_dir.as_deref().map(usage::Usage::load).transpose()?;
    match &usage {
        None => println!("No usage_dir set, so no metrics will be dropped."),
        Some(u) => {
            if let Some(q) = &u.protects_all {
                println!("No metrics will be dropped: this query could refer to any of them: {q}");
            }
        }
    }
    Ok(usage)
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
            let usage = load_usage(&cfg)?;
            let stats = analyze::Stats::collect(&cfg)?;
            print!("{}", report::warnings(stats.read.malformed, stats.span.seconds()));
            let p = policy::Policy::propose(&stats, usage.as_ref(), &cfg, &cfg.tuning);
            p.compile()?;
            write_policy(&p, &out, archive.as_deref(), force)?;
        }
        Command::Render { policy, archive } => {
            let p = policy::Policy::load(&policy)?;
            p.compile()?;
            write(&policy.with_file_name("collector.yaml"), &collector::config(&p, archive.as_deref())?, true)?;
        }
        Command::Optimize { reduce, out, archive, force } => {
            let cfg = config::Config::load(&cli.config)?;
            let usage = load_usage(&cfg)?;
            let stats = analyze::Stats::collect(&cfg)?;
            print!("{}", report::warnings(stats.read.malformed, stats.span.seconds()));
            let found = optimize::search(&stats, usage.as_ref(), &cfg)?;
            let chosen = found.iter().position(|c| c.reduction() >= reduce);
            print!("{}", report::optimize_markdown(&found, chosen, reduce));
            let Some(c) = chosen.map(|i| &found[i]) else { return Ok(1) };
            write_policy(&c.policy, &out, archive.as_deref(), force)?;
            let proven = c.held_out.is_some_and(|s| s.incidents_lost == 0) && !c.replay.has_unverified();
            return Ok(if proven { 0 } else { 3 });
        }
        Command::Compare { policies, pipeline } => {
            let cfg = config::Config::load(&cli.config)?;
            let read = |p: &PathBuf| Loaded::read(p, &pipeline, &cfg);
            let mut loaded = policies.iter().map(read).collect::<Result<Vec<_>>>()?;
            if loaded.len() == 1 {
                loaded.insert(0, Loaded::Policy(policy::Policy::default()));
            }
            let models = loaded.iter().map(Loaded::model).collect::<Result<Vec<_>>>()?;
            let models: Vec<&dyn replay::Model> = models.iter().map(|m| &**m).collect();
            let stats = analyze::Stats::collect(&cfg)?;
            let r = replay::run_all(&stats, &models, &cfg)?;
            print!("{}", report::compare_markdown(&r[0], &r[1], stats.span.seconds()));
            return Ok(if !report::changes(&r[0], &r[1]).0.is_empty() {
                1
            } else if r[1].has_unverified() {
                3
            } else {
                0
            });
        }
        Command::Check { policy, pipeline, json } => {
            let cfg = config::Config::load(&cli.config)?;
            let loaded = Loaded::read(&policy, &pipeline, &cfg)?;
            let model = loaded.model()?;
            let stats = analyze::Stats::collect(&cfg)?;
            let r = replay::run(&stats, &*model, &cfg)?;
            let missed = r.missed_limits(&cfg)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&r)?);
            } else {
                print!("{}", report::replay_markdown(&r, stats.span.seconds(), &missed));
            }
            return Ok(if !missed.is_empty() {
                1
            } else if r.has_unverified() {
                3
            } else {
                0
            });
        }
        Command::Explain { policy } => {
            let cfg = config::Config::load(&cli.config)?;
            let p = policy::Policy::load(&policy)?;
            let stats = analyze::Stats::collect(&cfg)?;
            print!("{}", explain::markdown(&stats, &p.compile()?, &cfg)?);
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
