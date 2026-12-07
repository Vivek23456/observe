//! Searches for the mildest policy that reaches a cost target without losing evidence.
//!
//! Removing every rule that loses evidence makes any set of incidents pass, so passing them
//! proves little. The leave-one-out test is what says something: tune on all incidents but
//! one, then see whether that one would have survived.
use crate::analyze::Stats;
use crate::config::{Config, Tuning};
use crate::policy::{Policy, Rule};
use crate::replay::{self, Model, Replay, Score, Verdict};
use crate::usage::Usage;
use anyhow::{Result, bail};
use std::collections::BTreeSet;

const KEEP_PERCENTS: [f64; 5] = [50.0, 25.0, 10.0, 5.0, 1.0];
const MIN_INCIDENTS: usize = 3;

pub struct Candidate {
    pub keep_percent: f64,
    pub policy: Policy,
    pub replay: Replay,
    /// Rules removed because they lost evidence.
    pub removed: Vec<String>,
    /// Incidents tested against a policy tuned without them; None if there are too few.
    pub held_out: Option<Score>,
}

impl Candidate {
    pub fn reduction(&self) -> f64 {
        self.replay.reduction_percent().unwrap_or(0.0)
    }
}

struct Variant {
    level: usize,
    /// Incident this variant may not learn from.
    held_out: Option<usize>,
    removed: BTreeSet<Rule>,
}

/// Candidates from mildest to strongest.
pub fn search(stats: &Stats, usage: Option<&Usage>, cfg: &Config) -> Result<Vec<Candidate>> {
    let proposals: Vec<Policy> = KEEP_PERCENTS
        .iter()
        .map(|&p| {
            let tuning = Tuning { trace_baseline_percent: p, log_keep_percent: p, ..cfg.tuning.clone() };
            Policy::propose(stats, usage, cfg, &tuning)
        })
        .collect();

    let folds = std::iter::once(None).chain((0..cfg.incidents.len()).map(Some));
    let mut variants: Vec<Variant> = folds
        .flat_map(|held_out| {
            (0..proposals.len()).map(move |level| Variant { level, held_out, removed: BTreeSet::new() })
        })
        .collect();

    // Removing a rule can expose another one beneath it, so repeat until nothing changes.
    // Every round but the last removes at least one rule, so this ends.
    loop {
        // Most variants end up identical; replay each distinct policy once.
        let mut keys: Vec<(usize, BTreeSet<Rule>)> = Vec::new();
        let which: Vec<usize> = variants
            .iter()
            .map(|v| {
                let key = (v.level, v.removed.clone());
                keys.iter().position(|k| *k == key).unwrap_or_else(|| {
                    keys.push(key);
                    keys.len() - 1
                })
            })
            .collect();
        let policies: Vec<Policy> = keys.iter().map(|(l, removed)| proposals[*l].without(removed)).collect();
        let compiled = policies.iter().map(Policy::compile).collect::<Result<Vec<_>>>()?;
        let models: Vec<&dyn Model> = compiled.iter().map(|c| c as &dyn Model).collect();
        let replays = replay::run_all(stats, &models, cfg)?;
        if replays[0].cost_before <= 0.0 {
            bail!("optimize needs [prices] in observe.toml, to weigh logs, traces and metrics against each other");
        }

        let mut changed = false;
        for (v, &k) in variants.iter_mut().zip(&which) {
            let replayed_without = v.removed.clone();
            for (i, inc) in replays[k].incidents.iter().enumerate() {
                if v.held_out == Some(i) {
                    continue;
                }
                let lost = inc.checks.iter().flat_map(|c| &c.rules);
                for rule in lost.map(|r| original(r, &replayed_without)).collect::<Vec<_>>() {
                    changed |= v.removed.insert(rule);
                }
            }
        }
        if changed {
            continue;
        }

        let testable: Vec<usize> = (0..cfg.incidents.len())
            .filter(|&i| replays[0].incidents[i].verdict != Verdict::Unverified)
            .collect();
        let mut out = Vec::new();
        for (level, proposal) in proposals.iter().enumerate() {
            let held_out = (testable.len() >= MIN_INCIDENTS).then(|| {
                let mut score = Score::default();
                for (v, &k) in variants.iter().zip(&which) {
                    if let Some(i) = v.held_out.filter(|i| v.level == level && testable.contains(i)) {
                        score.add(&replays[k].incidents[i]);
                    }
                }
                score
            });
            let v = &variants[level];
            out.push((level, v.removed.iter().map(|r| proposal.label(r)).collect(), held_out));
        }
        let mut replays: Vec<_> = replays.into_iter().map(Some).collect();
        return Ok(out
            .into_iter()
            .map(|(level, removed, held_out)| Candidate {
                keep_percent: KEEP_PERCENTS[level],
                policy: policies[which[level]].clone(),
                replay: replays[which[level]].take().expect("each level has its own replay"),
                removed,
                held_out,
            })
            .collect());
    }
}

/// A replay numbers log rules after removal; translate back to the proposal's numbering.
fn original(rule: &Rule, removed: &BTreeSet<Rule>) -> Rule {
    let Rule::Log(i) = rule else { return rule.clone() };
    let nth = (0..).filter(|n| !removed.contains(&Rule::Log(*n))).nth(*i);
    Rule::Log(nth.expect("unbounded range"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rule_numbers_survive_removal() {
        let removed = [Rule::Log(0), Rule::Log(2)].into();
        assert_eq!(original(&Rule::Log(0), &removed), Rule::Log(1));
        assert_eq!(original(&Rule::Log(1), &removed), Rule::Log(3));
        assert_eq!(original(&Rule::Traces, &removed), Rule::Traces);
    }
}
