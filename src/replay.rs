//! Simulates a policy over a capture and checks that incident evidence survives.
//! Uses keep probabilities rather than dice rolls, so the result is repeatable.
use crate::analyze::{Stats, logs::Drain};
use crate::config::Config;
use crate::cost::Volume;
use crate::ingest::{self, Batch};
use crate::policy::Compiled;
use anyhow::Result;
use serde::Serialize;
use std::collections::BTreeMap;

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
}

#[derive(Serialize)]
pub struct IncidentResult {
    pub id: String,
    pub verdict: Verdict,
    pub checks: Vec<Check>,
}

#[derive(Serialize)]
pub struct Replay {
    pub verdict: Verdict,
    pub before: Volume,
    pub after: Volume,
    pub cost_before: f64,
    pub cost_after: f64,
    pub malformed_lines: u64,
    pub incidents: Vec<IncidentResult>,
}

/// Matching lines seen, and the probability that every one of them is cut.
struct Group {
    lines: u64,
    all_cut: f64,
}

impl Default for Group {
    fn default() -> Self {
        Group { lines: 0, all_cut: 1.0 }
    }
}

impl Group {
    fn add(&mut self, keep: f64) {
        self.lines += 1;
        self.all_cut *= 1.0 - keep;
    }
    fn check(&self, what: String) -> Check {
        let survive = 1.0 - self.all_cut;
        let (verdict, detail) = if self.lines == 0 {
            (Verdict::Unverified, "not in the capture".into())
        } else if survive >= CONFIDENCE {
            (Verdict::Pass, format!("{} lines, at least one kept", self.lines))
        } else {
            (Verdict::Lost, format!("{} lines, only {:.1}% likely to keep one", self.lines, survive * 100.0))
        };
        Check { what, verdict, detail }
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

#[derive(Default)]
struct IncidentLogs {
    evidence: Vec<Group>,
    new: BTreeMap<String, (Drain, Vec<Group>)>,
}

pub fn run(stats: &Stats, policy: &Compiled, cfg: &Config) -> Result<Replay> {
    let (mut before, mut after) = (Volume::default(), Volume::default());

    for t in stats.traces.traces.values() {
        let keep = policy.keep_trace(t);
        before.spans += t.spans as f64;
        before.span_bytes += t.bytes as f64;
        after.spans += t.spans as f64 * keep;
        after.span_bytes += t.bytes as f64 * keep;
    }
    for (name, m) in &stats.metrics.by_name {
        let n = m.billable_series() as f64;
        before.series += n;
        if policy.keep_metric(name) {
            after.series += n;
        }
    }

    let mut logs: Vec<IncidentLogs> = cfg
        .incidents
        .iter()
        .map(|i| IncidentLogs {
            evidence: i.evidence.logs.iter().map(|_| Group::default()).collect(),
            ..Default::default()
        })
        .collect();
    // A second pass, because what counts as new depends on everything outside the incidents.
    ingest::read(&cfg.captures, |b| {
        let Batch::Logs(data) = b else { return };
        ingest::each_log(&data, |l| {
            let keep = policy.keep_log(&l);
            before.log_lines += 1.0;
            before.log_bytes += l.bytes as f64;
            after.log_lines += keep;
            after.log_bytes += l.bytes as f64 * keep;
            let Some(body) = l.body else { return };
            for (inc, state) in cfg.incidents.iter().zip(&mut logs) {
                if !inc.overlaps(l.time, l.time) {
                    continue;
                }
                for (needle, g) in inc.evidence.logs.iter().zip(&mut state.evidence) {
                    if body.contains(needle.as_str()) {
                        g.add(keep);
                    }
                }
                let known = stats.logs.patterns.get(l.service).is_some_and(|d| d.find(body).is_some());
                if known || !inc.covers_service(l.service) {
                    continue;
                }
                let (drain, groups) = state.new.entry(l.service.to_string()).or_default();
                if let Some(i) = drain.insert(body) {
                    if i == groups.len() {
                        groups.push(Group::default());
                    }
                    groups[i].add(keep);
                }
            }
        });
    })?;

    let mut incidents = Vec::new();
    for (inc, state) in cfg.incidents.iter().zip(&logs) {
        let mut checks = Vec::new();
        for id in &inc.evidence.traces {
            let found = decode_hex(id).and_then(|k| stats.traces.traces.get(&k));
            let (verdict, detail) = match found.map(|t| policy.keep_trace(t)) {
                None => (Verdict::Unverified, "not in the capture".into()),
                Some(k) if k >= 1.0 => (Verdict::Pass, "always kept".into()),
                Some(k) => (Verdict::Lost, format!("only {:.0}% likely to be kept", k * 100.0)),
            };
            checks.push(Check { what: format!("trace {id}"), verdict, detail });
        }
        for name in &inc.evidence.metrics {
            let (verdict, detail) = if !stats.metrics.by_name.contains_key(name) {
                (Verdict::Unverified, "not in the capture")
            } else if policy.keep_metric(name) {
                (Verdict::Pass, "kept")
            } else {
                (Verdict::Lost, "dropped by the policy")
            };
            checks.push(Check { what: format!("metric {name}"), verdict, detail: detail.into() });
        }
        for (needle, g) in inc.evidence.logs.iter().zip(&state.evidence) {
            checks.push(g.check(format!("log {needle:?}")));
        }
        for (svc, (drain, groups)) in &state.new {
            for (c, g) in drain.clusters.iter().zip(groups) {
                checks.push(g.check(format!("new log pattern in {svc}: {:?}", c.template())));
            }
        }
        let mut verdict = worst(checks.iter().map(|c| c.verdict));
        if inc.evidence.is_empty() && verdict == Verdict::Pass {
            verdict = Verdict::Unverified;
            checks.push(Check {
                what: "responder evidence".into(),
                verdict,
                detail: "none listed in incidents.yaml".into(),
            });
        }
        incidents.push(IncidentResult { id: inc.id.clone(), verdict, checks });
    }

    let verdict =
        if incidents.is_empty() { Verdict::Unverified } else { worst(incidents.iter().map(|i| i.verdict)) };
    let factor = stats.span.monthly();
    Ok(Replay {
        verdict,
        cost_before: before.monthly(&cfg.prices, factor),
        cost_after: after.monthly(&cfg.prices, factor),
        before,
        after,
        malformed_lines: stats.read.malformed,
        incidents,
    })
}
