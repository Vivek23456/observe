//! Says what each rule in a policy does to a capture.
use crate::analyze::Stats;
use crate::config::Config;
use crate::cost::Volume;
use crate::ingest::{self, Batch};
use crate::policy::{Compiled, Rule};
use crate::replay;
use crate::report::cell;
use anyhow::Result;
use std::fmt::Write;

const SAMPLES: usize = 3;

#[derive(Default, Clone)]
struct LogEffect {
    lines: u64,
    bytes: u64,
    samples: Vec<String>,
}

pub fn markdown(stats: &Stats, policy: &Compiled, cfg: &Config) -> Result<String> {
    let p = policy.policy;
    let factor = stats.span.monthly();
    let replay = replay::run(stats, policy, cfg)?;
    let endangers = |rule: Rule| -> Vec<String> {
        replay
            .incidents
            .iter()
            .flat_map(|i| i.checks.iter().map(move |c| (i, c)))
            .filter(|(_, c)| c.rules.contains(&rule))
            .map(|(i, c)| format!("{}: {}", i.id, cell(&c.what)))
            .collect()
    };
    let mut o = String::from("# What this policy does\n\n");
    let danger = |o: &mut String, rule: Rule| {
        for e in endangers(rule) {
            let _ = writeln!(o, "- **Loses evidence:** {e}");
        }
    };

    if let Some(t) = &p.traces {
        let (mut kept, mut cut) = (0.0, Volume::default());
        for tr in stats.traces.traces.values() {
            let keep = policy.keep_trace(tr);
            kept += keep;
            cut.spans += tr.spans as f64 * (1.0 - keep);
            cut.span_bytes += tr.bytes as f64 * (1.0 - keep);
        }
        let routes: usize = t.common_routes.values().map(|r| r.len()).sum();
        let _ = writeln!(o, "## Trace sampling\n");
        let _ = writeln!(o, "- Keeps about {kept:.0} of {} traces", stats.traces.traces.len());
        let _ = writeln!(o, "- Saves {:.2} per month", cut.monthly(&cfg.prices, factor));
        if t.keep_errors {
            let _ = writeln!(o, "- Always keeps traces with an error");
        }
        let _ = writeln!(o, "- Always keeps slow traces, with a threshold for each of {} services", t.slow.len());
        let _ = writeln!(o, "- Keeps {}% of the rest, if they enter only through {routes} common routes", t.baseline_percent);
        danger(&mut o, Rule::Traces);
        o.push('\n');
    }

    let mut effects = vec![LogEffect::default(); p.logs.len()];
    if !p.logs.is_empty() {
        ingest::read(&cfg.captures, |b| {
            let Batch::Logs(data) = b else { return };
            ingest::each_log(&data, |l| {
                let (Some(i), Some(body)) = (policy.keep_log(&l).1, l.body) else { return };
                let e = &mut effects[i];
                e.lines += 1;
                e.bytes += l.bytes as u64;
                if e.samples.len() < SAMPLES && !e.samples.iter().any(|s| s == body) {
                    e.samples.push(body.to_string());
                }
            });
        })?;
    }
    for (i, (r, e)) in p.logs.iter().zip(&effects).enumerate() {
        let cut = 1.0 - r.keep_percent / 100.0;
        let saving = Volume { log_bytes: e.bytes as f64 * cut, ..Default::default() };
        let _ = writeln!(o, "## Log rule {} ({})\n", i + 1, cell(&r.service));
        if e.lines == 0 {
            let _ = writeln!(o, "- Matches nothing in this capture");
        } else {
            let _ = writeln!(o, "- Keeps {}% of {} matching lines", r.keep_percent, e.lines);
            let _ = writeln!(o, "- Saves {:.2} per month", saving.monthly(&cfg.prices, factor));
            for s in &e.samples {
                let _ = writeln!(o, "- Example: {}", cell(s));
            }
        }
        danger(&mut o, Rule::Log(i));
        o.push('\n');
    }

    if !p.metrics.is_empty() {
        o.push_str("## Dropped metrics\n\n| Metric | Series | Saves/month |\n|---|---:|---:|\n");
        for m in &p.metrics {
            let series = stats.metrics.by_name.get(&m.drop).map_or(0, |x| x.billable_series());
            let v = Volume { series: series as f64, ..Default::default() };
            let _ = writeln!(o, "| {} | {series} | {:.2} |", cell(&m.drop), v.monthly(&cfg.prices, factor));
        }
        o.push('\n');
        for m in &p.metrics {
            danger(&mut o, Rule::Metric(m.drop.clone()));
        }
    }
    Ok(o)
}
