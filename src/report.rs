//! Markdown and JSON output.
use crate::analyze::Stats;
use crate::config::Config;
use crate::cost::Volume;
use crate::optimize::Candidate;
use crate::replay::{Replay, Score, Verdict};
use serde::Serialize;
use std::fmt::Write;

#[derive(Serialize)]
pub struct Row {
    pub name: String,
    pub count: u64,
    pub bytes: u64,
    pub cost_per_month: f64,
}

#[derive(Serialize)]
pub struct MetricRow {
    pub name: String,
    pub series: u64,
    pub cost_per_month: f64,
    pub widest_label: Option<String>,
    pub widest_label_values: usize,
}

#[derive(Serialize)]
pub struct Analysis {
    pub capture_seconds: f64,
    pub malformed_lines: u64,
    pub log_services: Vec<Row>,
    pub log_patterns: Vec<Row>,
    pub trace_services: Vec<Row>,
    pub trace_routes: Vec<Row>,
    pub metrics: Vec<MetricRow>,
}

const TOP: usize = 10;

fn top(mut rows: Vec<Row>) -> Vec<Row> {
    rows.sort_by(|a, b| b.bytes.cmp(&a.bytes).then(a.name.cmp(&b.name)));
    rows
}

pub fn analysis(s: &Stats, cfg: &Config) -> Analysis {
    let f = s.span.monthly();
    let log = |name: String, count: u64, bytes: u64| Row {
        name,
        count,
        bytes,
        cost_per_month: Volume { log_bytes: bytes as f64, ..Default::default() }.monthly_logs(&cfg.prices, f),
    };
    let patterns = s.logs.patterns.iter().flat_map(|(svc, d)| {
        d.clusters
            .iter()
            .filter(|c| c.low_lines > 0)
            .map(move |c| (format!("{svc}: {}", c.template()), c.low_lines, c.low_bytes))
    });
    let by_route = s.traces.by_route();
    let mut route_spans = std::collections::BTreeMap::<_, u64>::new();
    for t in s.traces.traces.values() {
        for r in &t.entries {
            *route_spans.entry(r).or_default() += t.spans;
        }
    }
    let trace_cost = |spans: u64, bytes: u64| {
        Volume { spans: spans as f64, span_bytes: bytes as f64, ..Default::default() }.monthly_traces(&cfg.prices, f)
    };
    let mut metrics: Vec<_> = s
        .metrics
        .by_name
        .iter()
        .map(|(name, m)| MetricRow {
            name: name.clone(),
            series: m.billable_series(),
            cost_per_month: m.billable_series() as f64 / 1000.0 * cfg.prices.per_1k_series_month,
            widest_label: m.top_label().map(|l| l.0.to_string()),
            widest_label_values: m.top_label().map_or(0, |l| l.1),
        })
        .collect();
    metrics.sort_by(|a, b| b.series.cmp(&a.series).then(a.name.cmp(&b.name)));
    Analysis {
        capture_seconds: s.span.seconds(),
        malformed_lines: s.read.malformed,
        log_services: top(s.logs.by_service.iter().map(|(n, v)| log(n.clone(), v.0, v.1)).collect()),
        log_patterns: top(patterns.map(|(n, c, b)| log(n, c, b)).collect()),
        trace_services: top(s
            .traces
            .by_service
            .iter()
            .map(|(n, v)| Row { name: n.clone(), count: v.0, bytes: v.1, cost_per_month: trace_cost(v.0, v.1) })
            .collect()),
        trace_routes: top(by_route
            .iter()
            .map(|(r, v)| Row {
                name: format!("{}: {}", r.0, r.1),
                count: v.0,
                bytes: v.1,
                cost_per_month: trace_cost(route_spans[*r], v.1),
            })
            .collect()),
        metrics,
    }
}

fn size(b: f64) -> String {
    match b {
        b if b >= 1e9 => format!("{:.1} GB", b / 1e9),
        b if b >= 1e6 => format!("{:.1} MB", b / 1e6),
        b => format!("{:.1} KB", b / 1e3),
    }
}

/// Keeps log text from breaking the table.
pub fn cell(s: &str) -> String {
    let s: String = s.chars().take(90).map(|c| if c.is_control() { ' ' } else { c }).collect();
    s.replace('|', "\\|")
}

pub fn warnings(malformed: u64, seconds: f64) -> String {
    let mut o = String::new();
    if malformed > 0 {
        let _ = writeln!(o, "> **Warning:** skipped {malformed} unreadable lines; figures are incomplete.\n");
    }
    if seconds < 86400.0 {
        let _ = writeln!(
            o,
            "> Monthly figures are scaled up from {:.1} hours of data. Capture a full day or more for reliable numbers.\n",
            seconds / 3600.0
        );
    }
    o
}

impl Analysis {
    pub fn markdown(&self) -> String {
        let mut o = String::from("# Telemetry cost\n\n");
        o.push_str(&warnings(self.malformed_lines, self.capture_seconds));
        for (title, unit, rows) in [
            ("Logs by service", "Lines", &self.log_services),
            ("Log patterns below WARN, outside incidents", "Lines", &self.log_patterns),
            ("Traces by service", "Spans", &self.trace_services),
            ("Traces by route (a trace counts once per route it enters)", "Traces", &self.trace_routes),
        ] {
            if rows.is_empty() {
                continue;
            }
            let _ = writeln!(o, "## {title}\n\n| Name | {unit} | Size | Cost/month |\n|---|---:|---:|---:|");
            for r in rows.iter().take(TOP) {
                let _ = writeln!(
                    o,
                    "| {} | {} | {} | {:.2} |",
                    cell(&r.name),
                    r.count,
                    size(r.bytes as f64),
                    r.cost_per_month
                );
            }
            o.push('\n');
        }
        if !self.metrics.is_empty() {
            o.push_str("## Metrics\n\n| Name | Series | Cost/month | Widest label |\n|---|---:|---:|---|\n");
            for m in self.metrics.iter().take(TOP) {
                let label = m
                    .widest_label
                    .as_ref()
                    .map_or(String::new(), |l| format!("{} ({} values)", cell(l), m.widest_label_values));
                let _ = writeln!(o, "| {} | {} | {:.2} | {label} |", cell(&m.name), m.series, m.cost_per_month);
            }
        }
        o
    }
}

pub const CAVEAT: &str = "Results cover only the incidents supplied; they do not guarantee future ones.";

pub fn score_line(s: &Score) -> String {
    match s.percent() {
        None => "No evidence could be checked.".into(),
        Some(p) => {
            let extra = if s.unverified > 0 { format!(", {} unverified", s.unverified) } else { String::new() };
            format!(
                "Kept {} of {} checked items ({p:.1}%){extra}. Incidents: {} pass, {} lost, {} unverified.",
                s.kept, s.checked, s.incidents_pass, s.incidents_lost, s.incidents_unverified
            )
        }
    }
}

fn percent(p: Option<f64>) -> String {
    p.map_or("unknown (no prices)".into(), |p| format!("{p:.1}%"))
}

fn range(lo: f64, hi: f64, show: impl Fn(f64) -> String) -> String {
    let (lo, hi) = (show(lo), show(hi));
    if lo == hi { hi } else { format!("{lo} to {hi}") }
}

fn not_simulated(r: &Replay) -> String {
    let mut o = String::new();
    if !r.not_simulated.is_empty() {
        o.push_str("**Could not be simulated**, so treated as possibly cutting anything and saving nothing:\n\n");
        for n in &r.not_simulated {
            let _ = writeln!(o, "- {}", cell(n));
        }
        o.push('\n');
    }
    o
}

pub fn replay_markdown(r: &Replay, seconds: f64, missed: &[String]) -> String {
    let mut o = String::from("# Policy check\n\n");
    o.push_str(&warnings(r.malformed_lines, seconds));
    o.push_str("| | Before | After |\n|---|---:|---:|\n");
    let (b, a, m) = (&r.before, &r.after, &r.after_min);
    let count = |x: f64| format!("{x:.0}");
    let money = |x: f64| format!("{x:.2}");
    let _ = writeln!(o, "| Log lines | {:.0} | {} |", b.log_lines, range(m.log_lines, a.log_lines, count));
    let _ = writeln!(o, "| Log size | {} | {} |", size(b.log_bytes), range(m.log_bytes, a.log_bytes, size));
    let _ = writeln!(o, "| Spans | {:.0} | {} |", b.spans, range(m.spans, a.spans, count));
    let _ = writeln!(o, "| Trace size | {} | {} |", size(b.span_bytes), range(m.span_bytes, a.span_bytes, size));
    let _ = writeln!(o, "| Metric series | {:.0} | {} |", b.series, range(m.series, a.series, count));
    let _ = writeln!(o, "| Cost/month | {:.2} | {} |\n", r.cost_before, range(r.cost_after_min, r.cost_after, money));
    o.push_str(&not_simulated(r));
    o.push_str("Costs exclude the span metrics and any archive that the generated config adds.\n\n");
    for i in &r.incidents {
        let _ = writeln!(o, "## Incident {}: {}\n", i.id, word(i.verdict));
        for c in &i.checks {
            let _ = writeln!(o, "- {}: {} ({})", word(c.verdict), cell(&c.what), c.detail);
            for l in &c.lost_to {
                let _ = writeln!(o, "  - cut by {}", cell(l));
            }
        }
        o.push('\n');
    }
    let _ = writeln!(o, "{}\n\nCost reduction: {}\n", score_line(&r.score), percent(r.reduction_percent()));
    for m in missed {
        let _ = writeln!(o, "**Limit missed:** {m}\n");
    }
    if missed.is_empty() && r.verdict == Verdict::Lost {
        o.push_str("Some evidence is lost, but within the limits in observe.toml.\n\n");
    }
    let _ = writeln!(o, "**{}** {CAVEAT}", word(r.verdict));
    o
}

/// Checks that pass under `base` but not under `candidate`, and the reverse.
pub fn changes<'a>(base: &'a Replay, candidate: &'a Replay) -> (Vec<String>, Vec<String>) {
    let (mut worse, mut better) = (Vec::new(), Vec::new());
    for (bi, ci) in base.incidents.iter().zip(&candidate.incidents) {
        for (b, c) in bi.checks.iter().zip(&ci.checks) {
            let line = format!("{}: {}", ci.id, cell(&c.what));
            match (b.verdict, c.verdict) {
                (Verdict::Pass, Verdict::Lost) => {
                    let by: Vec<_> = c.lost_to.iter().map(|l| cell(l)).collect();
                    worse.push(format!("{line}, cut by {}", by.join("; ")));
                }
                (Verdict::Lost, Verdict::Pass) => better.push(line),
                _ => {}
            }
        }
    }
    (worse, better)
}

pub fn compare_markdown(base: &Replay, cand: &Replay, seconds: f64) -> String {
    let mut o = String::from("# Policy comparison\n\n");
    o.push_str(&warnings(cand.malformed_lines, seconds));
    o.push_str("| | Base | Candidate |\n|---|---:|---:|\n");
    type Field = fn(&Replay) -> (f64, f64);
    let rows: [(&str, Field, usize); 4] = [
        ("Log lines", |r| (r.after_min.log_lines, r.after.log_lines), 0),
        ("Spans", |r| (r.after_min.spans, r.after.spans), 0),
        ("Metric series", |r| (r.after_min.series, r.after.series), 0),
        ("Cost/month", |r| (r.cost_after_min, r.cost_after), 2),
    ];
    for (name, field, digits) in rows {
        let show = |r: &Replay| range(field(r).0, field(r).1, |x| format!("{x:.digits$}"));
        let _ = writeln!(o, "| {name} | {} | {} |", show(base), show(cand));
    }
    let _ = writeln!(
        o,
        "| Cost reduction, at least | {} | {} |\n",
        percent(base.reduction_percent()),
        percent(cand.reduction_percent())
    );
    for (name, r) in [("Base", base), ("Candidate", cand)] {
        if !r.not_simulated.is_empty() {
            let _ = write!(o, "{name}: {}", not_simulated(r));
        }
    }
    let _ = writeln!(o, "- Base: {}\n- Candidate: {}\n", score_line(&base.score), score_line(&cand.score));
    let (worse, better) = changes(base, cand);
    for (title, list) in [("Evidence the candidate loses", &worse), ("Evidence the candidate recovers", &better)] {
        if !list.is_empty() {
            let _ = writeln!(o, "## {title}\n");
            list.iter().for_each(|l| {
                let _ = writeln!(o, "- {l}");
            });
            o.push('\n');
        }
    }
    if worse.is_empty() {
        o.push_str("The candidate is not known to lose anything that the base keeps.\n\n");
    }
    let _ = writeln!(o, "{CAVEAT}");
    o
}

pub fn optimize_markdown(candidates: &[Candidate], chosen: Option<usize>, target: f64) -> String {
    let mut o = String::from("# Candidate policies, mildest first\n\n");
    o.push_str("| Keeps | Cost cut | Evidence kept | Held-out evidence kept | Rules removed |\n|---:|---:|---:|---:|---:|\n");
    let frac = |s: &Score| format!("{}/{}", s.kept, s.checked);
    for (i, c) in candidates.iter().enumerate() {
        let mark = if chosen == Some(i) { " (chosen)" } else { "" };
        let held = c.held_out.as_ref().map_or("not tested".into(), frac);
        let _ = writeln!(
            o,
            "| {}%{mark} | {:.1}% | {} | {held} | {} |",
            c.keep_percent,
            c.reduction(),
            frac(&c.replay.score),
            c.removed.len()
        );
    }
    o.push('\n');
    let Some(c) = chosen.map(|i| &candidates[i]) else {
        let best = candidates.iter().map(Candidate::reduction).fold(0.0, f64::max);
        let _ = writeln!(
            o,
            "**No safe policy reaches {target}%.** The largest cut that keeps the evidence is {best:.1}%. Nothing was written."
        );
        return o;
    };
    for r in &c.removed {
        let _ = writeln!(o, "- Removed, because it lost evidence: {}", cell(r));
    }
    if !c.removed.is_empty() {
        o.push('\n');
    }
    match &c.held_out {
        None => o.push_str(
            "**Not independently tested.** The policy was tuned on these incidents, so passing them proves little. \
             Supply at least three incidents with evidence.\n\n",
        ),
        Some(s) if s.incidents_lost > 0 => {
            let _ = writeln!(
                o,
                "**Tuned to these incidents.** Without seeing them in advance, it would have lost evidence in {} of {}. \
                 Expect the same for new ones.\n",
                s.incidents_lost,
                s.incidents_lost + s.incidents_pass
            );
        }
        Some(s) => {
            let _ = writeln!(
                o,
                "Independently tested: each of {} incidents passed against a policy tuned without it.\n",
                s.incidents_pass
            );
        }
    }
    let _ = writeln!(o, "{CAVEAT}");
    o
}

fn word(v: Verdict) -> &'static str {
    match v {
        Verdict::Pass => "PASS",
        Verdict::Lost => "LOST",
        Verdict::Unverified => "UNVERIFIED",
    }
}
