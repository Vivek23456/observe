//! The reviewable policy. `collector.rs` and `replay.rs` both work from this model.
pub use crate::analyze::traces::DECISION_WAIT_SECS;
use crate::analyze::{Stats, traces::Trace};
use crate::config::{Config, Tuning};
use crate::cost::Volume;
use crate::ingest::LogLine;
use crate::replay::{Keep, Model, TraceKeep};
use crate::usage::Usage;
use anyhow::{Context, Result, bail};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

#[derive(Serialize, Deserialize, Default, Clone)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    #[serde(default)]
    pub traces: Option<TracePolicy>,
    #[serde(default)]
    pub logs: Vec<LogRule>,
    #[serde(default)]
    pub metrics: Vec<MetricRule>,
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct TracePolicy {
    pub reason: String,
    #[serde(default)]
    pub saving_per_month: f64,
    pub baseline_percent: f64,
    pub keep_errors: bool,
    /// Traces that reach a service and last at least this long are kept.
    #[serde(default)]
    pub slow: Vec<Slow>,
    /// Traces entering through any route not listed here are kept. service -> span names
    pub common_routes: BTreeMap<String, BTreeSet<String>>,
    /// Traces the Collector must hold in memory while deciding.
    pub num_traces: u64,
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Slow {
    pub service: String,
    pub threshold_ms: u64,
}

/// Applies only to string bodies with a known severity below WARN.
#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct LogRule {
    pub reason: String,
    #[serde(default)]
    pub saving_per_month: f64,
    pub service: String,
    pub regex: String,
    pub keep_percent: f64,
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct MetricRule {
    pub reason: String,
    #[serde(default)]
    pub saving_per_month: f64,
    pub drop: String,
}

/// Names one rule within a policy.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Rule {
    Traces,
    /// Index into `Policy::logs`.
    Log(usize),
    Metric(String),
    /// Part of an imported Collector config.
    Named(usize),
}

impl TracePolicy {
    /// Probability that a trace is kept.
    pub fn keep(&self, t: &Trace) -> f64 {
        let t = t.at_decision();
        let uncommon = t
            .entries
            .iter()
            .any(|(svc, name)| !self.common_routes.get(svc).is_some_and(|names| names.contains(name)));
        let slow =
            self.slow.iter().any(|s| t.services.contains(&s.service) && t.duration_ms() >= s.threshold_ms);
        if (self.keep_errors && t.error) || slow || uncommon { 1.0 } else { self.baseline_percent / 100.0 }
    }
}

pub struct Compiled<'a> {
    pub policy: &'a Policy,
    logs: Vec<(&'a LogRule, Regex)>,
    dropped: BTreeSet<&'a str>,
}

impl Compiled<'_> {
    pub fn keep_trace(&self, t: &Trace) -> f64 {
        self.policy.traces.as_ref().map_or(1.0, |p| p.keep(t))
    }
    /// Probability that a line is kept, and the log rule that decides.
    /// Later rules win, as in the Collector.
    pub fn keep_log(&self, l: &LogLine) -> (f64, Option<usize>) {
        let Some(body) = l.body.filter(|_| l.low_severity()) else { return (1.0, None) };
        self.logs
            .iter()
            .enumerate()
            .rev()
            .find(|(_, (r, re))| r.service == l.service && re.is_match(body))
            .map_or((1.0, None), |(i, (r, _))| (r.keep_percent / 100.0, Some(i)))
    }
    pub fn keep_metric(&self, name: &str) -> bool {
        !self.dropped.contains(name)
    }
}

impl Model for Compiled<'_> {
    fn trace(&self, _: &[u8], t: &Trace) -> TraceKeep {
        let k = self.keep_trace(t);
        let (spans, bytes) = (t.spans as f64 * k, t.bytes as f64 * k);
        TraceKeep { keep: Keep::exact(k, Some(Rule::Traces)), spans: (spans, spans), bytes: (bytes, bytes) }
    }
    fn log(&self, l: &LogLine) -> Keep {
        let (k, rule) = self.keep_log(l);
        Keep::exact(k, rule.map(Rule::Log))
    }
    fn metric(&self, name: &str) -> Keep {
        if self.keep_metric(name) { Keep::all() } else { Keep::exact(0.0, Some(Rule::Metric(name.into()))) }
    }
    fn label(&self, rule: &Rule) -> String {
        self.policy.label(rule)
    }
}

impl Policy {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading {path:?} (run `observe generate` first?)"))?;
        serde_yaml_ng::from_str(&text).with_context(|| format!("parsing {path:?}"))
    }

    pub fn compile(&self) -> Result<Compiled<'_>> {
        let percent = |p: f64| if (0.0..=100.0).contains(&p) { Ok(()) } else { bail!("{p} is not a percentage") };
        if let Some(t) = &self.traces {
            percent(t.baseline_percent)?;
        }
        let mut logs = Vec::new();
        for r in &self.logs {
            percent(r.keep_percent)?;
            logs.push((r, Regex::new(&r.regex).with_context(|| format!("log rule {:?}", r.regex))?));
        }
        Ok(Compiled { policy: self, logs, dropped: self.metrics.iter().map(|m| m.drop.as_str()).collect() })
    }

    pub fn label(&self, rule: &Rule) -> String {
        match rule {
            Rule::Traces => "trace sampling".into(),
            Rule::Log(i) => {
                let r = &self.logs[*i];
                let what = if r.reason.is_empty() { &r.regex } else { &r.reason };
                format!("log rule {} ({}): {what}", i + 1, r.service)
            }
            Rule::Metric(name) => format!("metric drop {name}"),
            Rule::Named(_) => String::new(),
        }
    }

    pub fn without(&self, rules: &BTreeSet<Rule>) -> Policy {
        let mut p = self.clone();
        if rules.contains(&Rule::Traces) {
            p.traces = None;
        }
        let mut i = 0;
        p.logs.retain(|_| {
            i += 1;
            !rules.contains(&Rule::Log(i - 1))
        });
        p.metrics.retain(|m| !rules.contains(&Rule::Metric(m.drop.clone())));
        p
    }

    pub fn propose(s: &Stats, usage: Option<&Usage>, cfg: &Config, tuning: &Tuning) -> Self {
        let monthly = s.span.monthly();
        Policy {
            traces: propose_traces(s, cfg, tuning, monthly),
            logs: propose_logs(s, cfg, tuning, monthly),
            metrics: usage.map_or_else(Vec::new, |u| propose_metrics(s, u, cfg)),
        }
    }
}

fn propose_traces(s: &Stats, cfg: &Config, tuning: &Tuning, monthly: f64) -> Option<TracePolicy> {
    let normal: Vec<&Trace> =
        s.traces.traces.values().filter(|t| !cfg.in_incident(t.start, t.end)).collect();
    let mut routes = BTreeMap::<_, u64>::new();
    let mut durations = BTreeMap::<&str, Vec<u64>>::new();
    for t in normal.iter().map(|t| t.at_decision()) {
        for r in &t.entries {
            *routes.entry(r).or_default() += 1;
        }
        for svc in t.services.iter().filter(|s| !s.is_empty()) {
            durations.entry(svc).or_default().push(t.duration_ms());
        }
    }
    let mut common = BTreeMap::<String, BTreeSet<String>>::new();
    for ((svc, name), n) in routes {
        if !svc.is_empty() && n >= tuning.common_route_min_traces {
            common.entry(svc.clone()).or_default().insert(name.clone());
        }
    }
    if common.is_empty() {
        return None;
    }
    let slow = durations
        .into_iter()
        .filter(|(_, d)| d.len() >= 100)
        .map(|(svc, mut d)| {
            d.sort_unstable();
            // +1 so that a service whose traces all take the same time is not kept whole.
            Slow { service: svc.to_string(), threshold_ms: d[d.len() * 99 / 100] + 1 }
        })
        .collect();
    let per_sec = s.traces.traces.len() as f64 / s.span.seconds().max(1.0);
    let mut p = TracePolicy {
        reason: String::new(),
        saving_per_month: 0.0,
        baseline_percent: tuning.trace_baseline_percent,
        keep_errors: true,
        slow,
        common_routes: common,
        // Four times the average load, to leave room for bursts.
        num_traces: ((per_sec * DECISION_WAIT_SECS as f64 * 4.0) as u64).max(50_000),
    };
    let (mut cut, mut kept) = (Volume::default(), 0.0);
    for t in s.traces.traces.values() {
        let keep = p.keep(t);
        kept += keep;
        cut.spans += t.spans as f64 * (1.0 - keep);
        cut.span_bytes += t.bytes as f64 * (1.0 - keep);
    }
    p.saving_per_month = cut.monthly(&cfg.prices, monthly);
    p.reason = format!(
        "keeps errors, slow traces and rare routes plus {}% of the rest: about {:.0} of {} traces",
        p.baseline_percent,
        kept,
        s.traces.traces.len()
    );
    Some(p)
}

fn propose_logs(s: &Stats, cfg: &Config, t: &Tuning, monthly: f64) -> Vec<LogRule> {
    let mut out = Vec::new();
    for (svc, drain) in s.logs.patterns.iter().filter(|(svc, _)| !svc.is_empty()) {
        for c in &drain.clusters {
            let share = c.low_bytes as f64 / (s.logs.bytes as f64).max(1.0);
            if !c.specific() || c.low_lines < t.noisy_log_min_lines.max(1) || share < t.noisy_log_min_share {
                continue;
            }
            let cut = Volume {
                log_bytes: c.low_bytes as f64 * (1.0 - t.log_keep_percent / 100.0),
                ..Default::default()
            };
            out.push(LogRule {
                reason: format!("{:?}: {} lines, {:.0}% of log bytes", c.template(), c.low_lines, share * 100.0),
                saving_per_month: cut.monthly(&cfg.prices, monthly),
                service: svc.clone(),
                regex: c.regex(),
                keep_percent: t.log_keep_percent,
            });
        }
    }
    out.sort_by(|a, b| b.saving_per_month.total_cmp(&a.saving_per_month));
    out
}

fn propose_metrics(s: &Stats, usage: &Usage, cfg: &Config) -> Vec<MetricRule> {
    let mut out: Vec<_> = s
        .metrics
        .by_name
        .iter()
        .filter(|(name, m)| !usage.uses(name, &m.unit))
        .map(|(name, m)| {
            let series = m.billable_series();
            MetricRule {
                reason: format!("{series} series; not in any supplied dashboard or rule"),
                saving_per_month: Volume { series: series as f64, ..Default::default() }.monthly(&cfg.prices, 1.0),
                drop: name.clone(),
            }
        })
        .collect();
    out.sort_by(|a, b| b.saving_per_month.total_cmp(&a.saving_per_month));
    out
}
