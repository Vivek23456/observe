//! Simulates policies over a capture and checks that incident evidence survives.
//! Uses keep probabilities rather than dice rolls, so the result is repeatable.
use crate::analyze::{Stats, logs::Drain, traces::Trace};
use crate::config::{Config, Incident};
use crate::cost::Volume;
use crate::ingest::{self, Batch, LogLine};
use crate::policy::Rule;
use anyhow::{Result, bail};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashSet};

/// A sampled group counts as surviving if at least one example does with this probability.
const CONFIDENCE: f64 = 0.999;

/// The chance that something is kept: a range, because an imported config may hold
/// settings that cannot be simulated.
#[derive(Clone, Debug)]
pub struct Keep {
    pub lo: f64,
    pub hi: f64,
    pub rule: Option<Rule>,
    /// Lines sharing a trace ID are kept or cut together.
    pub by_trace: bool,
}

impl Keep {
    pub fn all() -> Self {
        Self::exact(1.0, None)
    }
    pub fn exact(p: f64, rule: Option<Rule>) -> Self {
        Keep { lo: p, hi: p, rule, by_trace: false }
    }
}

#[derive(Clone)]
pub struct TraceKeep {
    /// Chance of keeping the trace complete.
    pub keep: Keep,
    /// Least and most expected to be stored.
    pub spans: (f64, f64),
    pub bytes: (f64, f64),
}

/// Anything that decides what telemetry to keep.
pub trait Model {
    fn trace(&self, id: &[u8], t: &Trace) -> TraceKeep;
    fn log(&self, l: &LogLine) -> Keep;
    fn metric(&self, name: &str) -> Keep;
    fn label(&self, rule: &Rule) -> String;
    /// Parts that could not be simulated.
    fn notes(&self) -> &[String] {
        &[]
    }
}

#[derive(Serialize, PartialEq, Clone, Copy, Debug)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    Pass,
    Unverified,
    Lost,
}

#[derive(Serialize)]
pub struct Check {
    pub what: String,
    pub verdict: Verdict,
    pub detail: String,
    /// The rules responsible, when evidence is lost.
    pub lost_to: Vec<String>,
    #[serde(skip)]
    pub rules: BTreeSet<Rule>,
}

#[derive(Serialize)]
pub struct IncidentResult {
    pub id: String,
    pub verdict: Verdict,
    pub checks: Vec<Check>,
}

#[derive(Serialize, Default, Clone, Copy)]
pub struct Score {
    pub kept: usize,
    /// Excludes unverified items, which never count as kept.
    pub checked: usize,
    pub unverified: usize,
    pub incidents_pass: usize,
    pub incidents_lost: usize,
    pub incidents_unverified: usize,
}

impl Score {
    pub fn add(&mut self, i: &IncidentResult) {
        for c in &i.checks {
            match c.verdict {
                Verdict::Pass => (self.kept, self.checked) = (self.kept + 1, self.checked + 1),
                Verdict::Lost => self.checked += 1,
                Verdict::Unverified => self.unverified += 1,
            }
        }
        match i.verdict {
            Verdict::Pass => self.incidents_pass += 1,
            Verdict::Lost => self.incidents_lost += 1,
            Verdict::Unverified => self.incidents_unverified += 1,
        }
    }
    pub fn percent(&self) -> Option<f64> {
        (self.checked > 0).then(|| 100.0 * self.kept as f64 / self.checked as f64)
    }
}

#[derive(Serialize)]
pub struct Replay {
    pub verdict: Verdict,
    pub score: Score,
    pub before: Volume,
    pub after: Volume,
    pub cost_before: f64,
    pub cost_after: f64,
    /// `after` and `cost_after` are the most that could be kept; these are the least.
    pub after_min: Volume,
    pub cost_after_min: f64,
    pub not_simulated: Vec<String>,
    pub malformed_lines: u64,
    pub incidents: Vec<IncidentResult>,
}

impl Replay {
    /// Cost reduction; None without prices.
    pub fn reduction_percent(&self) -> Option<f64> {
        (self.cost_before > 0.0).then(|| 100.0 * (1.0 - self.cost_after / self.cost_before))
    }

    /// Limits in observe.toml that this policy misses.
    pub fn missed_limits(&self, cfg: &Config) -> Result<Vec<String>> {
        let mut out = Vec::new();
        let l = &cfg.limits;
        if let Some(p) = self.score.percent().filter(|p| *p < l.min_evidence_percent) {
            out.push(format!("evidence kept is {p:.1}%, below the {}% limit", l.min_evidence_percent));
        }
        if let Some(min) = l.min_reduction_percent {
            match self.reduction_percent() {
                None => bail!("min_reduction_percent needs [prices] in observe.toml"),
                Some(p) if p < min => out.push(format!("cost reduction is {p:.1}%, below the {min}% limit")),
                _ => {}
            }
        }
        Ok(out)
    }

    pub fn has_unverified(&self) -> bool {
        self.incidents.is_empty() || self.score.unverified > 0
    }
}

/// Matching lines seen, the chance that every one is cut, and the rules that could cut them.
struct Group {
    lines: u64,
    /// At most and at least.
    all_cut: (f64, f64),
    rules: BTreeSet<Rule>,
    traces: HashSet<Vec<u8>>,
}

impl Default for Group {
    fn default() -> Self {
        Group { lines: 0, all_cut: (1.0, 1.0), rules: BTreeSet::new(), traces: HashSet::new() }
    }
}

impl Group {
    fn add(&mut self, k: &Keep, trace_id: &[u8]) {
        self.lines += 1;
        if k.lo < 1.0 {
            self.rules.extend(k.rule.clone());
        }
        // A second line from the same trace adds no new chance of survival.
        if k.by_trace && !self.traces.insert(trace_id.to_vec()) {
            return;
        }
        self.all_cut.0 *= 1.0 - k.lo;
        self.all_cut.1 *= 1.0 - k.hi;
    }
    fn check(&self, what: String, m: &dyn Model) -> Check {
        if self.lines == 0 {
            return check(what, Verdict::Unverified, "not in the capture");
        }
        let survive = (1.0 - self.all_cut.0, 1.0 - self.all_cut.1);
        let n = self.lines;
        if survive.0 >= CONFIDENCE {
            check(what, Verdict::Pass, format!("{n} lines, at least one kept"))
        } else if survive.1 >= CONFIDENCE {
            let detail = format!("{n} lines, cannot be judged: {}", names(m, &self.rules));
            check(what, Verdict::Unverified, detail)
        } else {
            let detail = format!("{n} lines, only {:.1}% likely to keep one", survive.1 * 100.0);
            check(what, Verdict::Lost, detail).to(m, self.rules.clone())
        }
    }
}

fn names(m: &dyn Model, rules: &BTreeSet<Rule>) -> String {
    rules.iter().map(|r| m.label(r)).collect::<Vec<_>>().join(", ")
}

/// For evidence that must be kept for certain.
fn certain(what: String, k: &Keep, m: &dyn Model, kept: &str, lost: String) -> Check {
    let rules: BTreeSet<Rule> = k.rule.iter().cloned().collect();
    if k.lo >= 1.0 {
        check(what, Verdict::Pass, kept)
    } else if k.hi >= 1.0 {
        check(what, Verdict::Unverified, format!("cannot be judged: {}", names(m, &rules)))
    } else {
        check(what, Verdict::Lost, lost).to(m, rules)
    }
}

fn check(what: String, verdict: Verdict, detail: impl Into<String>) -> Check {
    Check { what, verdict, detail: detail.into(), lost_to: Vec::new(), rules: BTreeSet::new() }
}

impl Check {
    fn to(mut self, m: &dyn Model, rules: BTreeSet<Rule>) -> Self {
        self.lost_to = rules.iter().map(|r| m.label(r)).collect();
        self.rules = rules;
        self
    }
}

fn worst(it: impl Iterator<Item = Verdict>) -> Verdict {
    it.fold(Verdict::Pass, |a, b| match (a, b) {
        (Verdict::Lost, _) | (_, Verdict::Lost) => Verdict::Lost,
        (Verdict::Unverified, _) | (_, Verdict::Unverified) => Verdict::Unverified,
        _ => Verdict::Pass,
    })
}

fn decode_hex(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    if !s.is_ascii() || s.len() % 2 != 0 {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect()
}

/// One group per policy.
type Groups = Vec<Group>;

#[derive(Default)]
struct IncidentLogs {
    evidence: Vec<Groups>,
    new: BTreeMap<String, (Drain, Vec<Groups>)>,
}

pub fn run(stats: &Stats, policy: &dyn Model, cfg: &Config) -> Result<Replay> {
    Ok(run_all(stats, &[policy], cfg)?.remove(0))
}

/// Replays several policies in one pass over the logs. Every result lists the same
/// incidents and checks in the same order.
pub fn run_all(stats: &Stats, policies: &[&dyn Model], cfg: &Config) -> Result<Vec<Replay>> {
    let groups = || policies.iter().map(|_| Group::default()).collect::<Groups>();
    let mut before = Volume::default();
    // (least, most)
    let mut after = vec![(Volume::default(), Volume::default()); policies.len()];

    for (id, t) in &stats.traces.traces {
        before.spans += t.spans as f64;
        before.span_bytes += t.bytes as f64;
        for (p, after) in policies.iter().zip(&mut after) {
            let k = p.trace(id, t);
            after.0.spans += k.spans.0;
            after.1.spans += k.spans.1;
            after.0.span_bytes += k.bytes.0;
            after.1.span_bytes += k.bytes.1;
        }
    }
    for (name, m) in &stats.metrics.by_name {
        let n = m.billable_series() as f64;
        before.series += n;
        for (p, after) in policies.iter().zip(&mut after) {
            let k = p.metric(name);
            after.0.series += n * k.lo;
            after.1.series += n * k.hi;
        }
    }

    let mut logs: Vec<IncidentLogs> = cfg
        .incidents
        .iter()
        .map(|i| IncidentLogs {
            evidence: i.evidence.logs.iter().map(|_| groups()).collect(),
            ..Default::default()
        })
        .collect();
    // A second pass, because what counts as new depends on everything outside the incidents.
    ingest::read(&cfg.captures, |b| {
        let Batch::Logs(data) = b else { return };
        ingest::each_log(&data, |l| {
            let keeps: Vec<_> = policies.iter().map(|p| p.log(&l)).collect();
            before.log_lines += 1.0;
            before.log_bytes += l.bytes as f64;
            for (after, k) in after.iter_mut().zip(&keeps) {
                after.0.log_lines += k.lo;
                after.1.log_lines += k.hi;
                after.0.log_bytes += l.bytes as f64 * k.lo;
                after.1.log_bytes += l.bytes as f64 * k.hi;
            }
            let Some(body) = l.body else { return };
            let add = |g: &mut Groups| g.iter_mut().zip(&keeps).for_each(|(g, k)| g.add(k, &l.record.trace_id));
            for (inc, state) in cfg.incidents.iter().zip(&mut logs) {
                if !inc.overlaps(l.time, l.time) {
                    continue;
                }
                for (needle, g) in inc.evidence.logs.iter().zip(&mut state.evidence) {
                    if body.contains(needle.as_str()) {
                        add(g);
                    }
                }
                let known = stats.logs.patterns.get(l.service).is_some_and(|d| d.find(body).is_some());
                if known || !inc.covers_service(l.service) {
                    continue;
                }
                let (drain, clusters) = state.new.entry(l.service.to_string()).or_default();
                if let Some(i) = drain.insert(body) {
                    if i == clusters.len() {
                        clusters.push(groups());
                    }
                    add(&mut clusters[i]);
                }
            }
        });
    })?;

    let factor = stats.span.monthly();
    Ok(policies
        .iter()
        .enumerate()
        .map(|(n, p)| {
            let incidents: Vec<_> = cfg
                .incidents
                .iter()
                .zip(&logs)
                .map(|(inc, state)| incident(stats, inc, state, *p, n))
                .collect();
            let verdict = if incidents.is_empty() {
                Verdict::Unverified
            } else {
                worst(incidents.iter().map(|i| i.verdict))
            };
            let mut score = Score::default();
            incidents.iter().for_each(|i| score.add(i));
            Replay {
                verdict,
                score,
                cost_before: before.monthly(&cfg.prices, factor),
                cost_after: after[n].1.monthly(&cfg.prices, factor),
                cost_after_min: after[n].0.monthly(&cfg.prices, factor),
                before,
                after: after[n].1,
                after_min: after[n].0,
                not_simulated: p.notes().to_vec(),
                malformed_lines: stats.read.malformed,
                incidents,
            }
        })
        .collect())
}

fn incident(stats: &Stats, inc: &Incident, state: &IncidentLogs, m: &dyn Model, n: usize) -> IncidentResult {
    let mut checks = Vec::new();
    for id in &inc.evidence.traces {
        let what = format!("trace {id}");
        let found = decode_hex(id).and_then(|k| stats.traces.traces.get_key_value(&k));
        checks.push(match found {
            None => check(what, Verdict::Unverified, "not in the capture"),
            Some((id, t)) => {
                let k = m.trace(id, t).keep;
                certain(what, &k, m, "always kept", format!("only {:.0}% likely to be kept whole", k.hi * 100.0))
            }
        });
    }
    for name in &inc.evidence.metrics {
        let what = format!("metric {name}");
        checks.push(if !stats.metrics.by_name.contains_key(name) {
            check(what, Verdict::Unverified, "not in the capture")
        } else {
            certain(what, &m.metric(name), m, "kept", "dropped".into())
        });
    }
    for (needle, g) in inc.evidence.logs.iter().zip(&state.evidence) {
        checks.push(g[n].check(format!("log {needle:?}"), m));
    }
    for (svc, (drain, clusters)) in &state.new {
        for (c, g) in drain.clusters.iter().zip(clusters) {
            checks.push(g[n].check(format!("new log pattern in {svc}: {:?}", c.template()), m));
        }
    }
    if inc.evidence.is_empty() {
        let detail = "none listed in incidents.yaml";
        checks.push(check("responder evidence".into(), Verdict::Unverified, detail));
    }
    IncidentResult { id: inc.id.clone(), verdict: worst(checks.iter().map(|c| c.verdict)), checks }
}
