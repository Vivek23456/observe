//! Simulates policies over a capture and checks that incident evidence survives.
//! Uses keep probabilities rather than dice rolls, so the result is repeatable.
use crate::analyze::{Stats, logs::Drain};
use crate::config::{Config, Incident};
use crate::cost::Volume;
use crate::ingest::{self, Batch};
use crate::policy::{Compiled, Rule};
use anyhow::{Result, bail};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

/// A sampled group counts as surviving if at least one example does with this probability.
const CONFIDENCE: f64 = 0.999;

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

/// Matching lines seen, the probability that every one is cut, and the rules that could cut them.
struct Group {
    lines: u64,
    all_cut: f64,
    rules: BTreeSet<usize>,
}

impl Default for Group {
    fn default() -> Self {
        Group { lines: 0, all_cut: 1.0, rules: BTreeSet::new() }
    }
}

impl Group {
    fn add(&mut self, (keep, rule): (f64, Option<usize>)) {
        self.lines += 1;
        self.all_cut *= 1.0 - keep;
        if keep < 1.0 {
            self.rules.extend(rule);
        }
    }
    fn check(&self, what: String, policy: &Compiled) -> Check {
        let survive = 1.0 - self.all_cut;
        if self.lines == 0 {
            check(what, Verdict::Unverified, "not in the capture")
        } else if survive >= CONFIDENCE {
            check(what, Verdict::Pass, format!("{} lines, at least one kept", self.lines))
        } else {
            let detail = format!("{} lines, only {:.1}% likely to keep one", self.lines, survive * 100.0);
            check(what, Verdict::Lost, detail).to(policy, self.rules.iter().map(|i| Rule::Log(*i)).collect())
        }
    }
}

fn check(what: String, verdict: Verdict, detail: impl Into<String>) -> Check {
    Check { what, verdict, detail: detail.into(), lost_to: Vec::new(), rules: BTreeSet::new() }
}

impl Check {
    fn to(mut self, policy: &Compiled, rules: BTreeSet<Rule>) -> Self {
        self.lost_to = rules.iter().map(|r| policy.policy.label(r)).collect();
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

pub fn run(stats: &Stats, policy: &Compiled, cfg: &Config) -> Result<Replay> {
    Ok(run_all(stats, std::slice::from_ref(policy), cfg)?.remove(0))
}

/// Replays several policies in one pass over the logs. Every result lists the same
/// incidents and checks in the same order.
pub fn run_all(stats: &Stats, policies: &[Compiled], cfg: &Config) -> Result<Vec<Replay>> {
    let groups = || policies.iter().map(|_| Group::default()).collect::<Groups>();
    let mut before = Volume::default();
    let mut after = vec![Volume::default(); policies.len()];

    for t in stats.traces.traces.values() {
        before.spans += t.spans as f64;
        before.span_bytes += t.bytes as f64;
        for (p, after) in policies.iter().zip(&mut after) {
            let keep = p.keep_trace(t);
            after.spans += t.spans as f64 * keep;
            after.span_bytes += t.bytes as f64 * keep;
        }
    }
    for (name, m) in &stats.metrics.by_name {
        let n = m.billable_series() as f64;
        before.series += n;
        for (p, after) in policies.iter().zip(&mut after) {
            if p.keep_metric(name) {
                after.series += n;
            }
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
            let keeps: Vec<_> = policies.iter().map(|p| p.keep_log(&l)).collect();
            before.log_lines += 1.0;
            before.log_bytes += l.bytes as f64;
            for (after, (keep, _)) in after.iter_mut().zip(&keeps) {
                after.log_lines += keep;
                after.log_bytes += l.bytes as f64 * keep;
            }
            let Some(body) = l.body else { return };
            let add = |g: &mut Groups| g.iter_mut().zip(&keeps).for_each(|(g, k)| g.add(*k));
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
                .map(|(inc, state)| incident(stats, inc, state, p, n))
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
                cost_after: after[n].monthly(&cfg.prices, factor),
                before,
                after: after[n],
                malformed_lines: stats.read.malformed,
                incidents,
            }
        })
        .collect())
}

fn incident(stats: &Stats, inc: &Incident, state: &IncidentLogs, policy: &Compiled, n: usize) -> IncidentResult {
    let mut checks = Vec::new();
    for id in &inc.evidence.traces {
        let what = format!("trace {id}");
        let found = decode_hex(id).and_then(|k| stats.traces.traces.get(&k));
        checks.push(match found.map(|t| policy.keep_trace(t)) {
            None => check(what, Verdict::Unverified, "not in the capture"),
            Some(k) if k >= 1.0 => check(what, Verdict::Pass, "always kept"),
            Some(k) => check(what, Verdict::Lost, format!("only {:.0}% likely to be kept", k * 100.0))
                .to(policy, [Rule::Traces].into()),
        });
    }
    for name in &inc.evidence.metrics {
        let what = format!("metric {name}");
        checks.push(if !stats.metrics.by_name.contains_key(name) {
            check(what, Verdict::Unverified, "not in the capture")
        } else if policy.keep_metric(name) {
            check(what, Verdict::Pass, "kept")
        } else {
            check(what, Verdict::Lost, "dropped by the policy").to(policy, [Rule::Metric(name.clone())].into())
        });
    }
    for (needle, g) in inc.evidence.logs.iter().zip(&state.evidence) {
        checks.push(g[n].check(format!("log {needle:?}"), policy));
    }
    for (svc, (drain, clusters)) in &state.new {
        for (c, g) in drain.clusters.iter().zip(clusters) {
            checks.push(g[n].check(format!("new log pattern in {svc}: {:?}", c.template()), policy));
        }
    }
    if inc.evidence.is_empty() {
        let detail = "none listed in incidents.yaml";
        checks.push(check("responder evidence".into(), Verdict::Unverified, detail));
    }
    IncidentResult { id: inc.id.clone(), verdict: worst(checks.iter().map(|c| c.verdict)), checks }
}
