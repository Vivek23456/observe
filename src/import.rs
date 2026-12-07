//! Simulates an existing Collector config. Whatever cannot be simulated widens the result
//! to a range, so it can neither pass a check nor inflate a saving.
use crate::analyze::traces::Trace;
use crate::ingest::{self, Batch, LogLine};
use crate::ottl::{self, Expr, Path, Record, Val};
use crate::policy::Rule;
use crate::replay::{Keep, Model, TraceKeep};
use anyhow::{Context, Result, bail};
use opentelemetry_proto::tonic::common::v1::{KeyValue, any_value::Value as Pb};
use opentelemetry_proto::tonic::trace::v1::Span;
use prost::Message;
use regex::bytes::Regex;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;

#[derive(Clone)]
struct Dirty {
    base: String,
    /// None means every key.
    key: Option<String>,
    prefix: bool,
}

/// Fields changed by a processor we do not simulate in full; conditions on them cannot be judged.
#[derive(Clone, Default)]
struct DirtySet(Vec<Dirty>);

impl DirtySet {
    fn hits(&self, p: &Path) -> bool {
        self.0.iter().any(|d| {
            d.base == "*"
                || (d.base == p.base || (d.base == "status" && p.base.starts_with("status")))
                    && match (&d.key, &p.key) {
                        (Some(d_key), Some(k)) if d.prefix => k.starts_with(d_key.as_str()),
                        (Some(d_key), Some(k)) => d_key == k,
                        _ => true,
                    }
        })
    }
}

enum Test {
    Status(Vec<i32>),
    Text { key: String, regexes: Option<Vec<Regex>>, values: Vec<String> },
    Number { key: String, min: f64, max: f64 },
    Bool { key: String, value: bool },
    Ottl(Vec<Expr>),
}

enum Sampling {
    /// True if any span passes `tests[i]`.
    AnySpan(usize),
    Latency { min_ms: u64, max_ms: u64 },
    SpanCount { min: u64, max: u64 },
    Percent(f64),
    Always,
    All(Vec<Sampling>),
    Unknown,
}

struct Tail {
    wait: u64,
    tests: Vec<Test>,
    keep: Vec<Sampling>,
    drop: Vec<Sampling>,
    /// Could be overruled by something we do not simulate.
    uncertain: bool,
}

struct Sampler {
    percent: Option<f64>,
    priority: Option<String>,
    /// Attribute that decides; None means the trace ID.
    from: Option<String>,
    fail_closed: bool,
    no_id_rule: usize,
}

enum Action {
    Filter { conditions: Vec<Expr>, uncertain: bool },
    Names { patterns: Vec<String>, regex: bool, include: bool },
    Sampler(Sampler),
    Tail(Tail),
    Set { key: String, value: Val, when: Option<Expr> },
    Dirty(Dirty),
    Opaque,
}

struct Step {
    rule: usize,
    action: Action,
}

pub struct Imported {
    labels: Vec<String>,
    notes: Vec<String>,
    logs: Vec<Step>,
    metrics: Vec<Step>,
    units: HashMap<String, String>,
    traces: HashMap<Vec<u8>, TraceKeep>,
}

pub fn is_collector_config(v: &Value) -> bool {
    v["service"]["pipelines"].is_object()
}

fn kind(name: &str) -> &str {
    name.split('/').next().unwrap_or(name)
}

fn strings(v: &Value) -> Vec<String> {
    v.as_array().into_iter().flatten().filter_map(|x| x.as_str().map(String::from)).collect()
}

/// Config text with `$$` unescaped; None if it depends on the environment.
fn plain(s: &str) -> Option<String> {
    let t = s.replace("$$", "\0");
    (!t.contains("${")).then(|| t.replace('\0', "$"))
}

fn conditions(v: &Value) -> Vec<Expr> {
    strings(v).iter().map(|s| plain(s).map_or(Expr::Unknown, |s| Expr::parse(&s))).collect()
}

fn duration(v: &Value) -> Option<u64> {
    let re = regex::Regex::new(r"(\d+(?:\.\d+)?)(ms|us|ns|s|m|h)").expect("built-in regex");
    let s = v.as_str()?;
    let mut used = 0;
    let mut total = 0.0;
    for c in re.captures_iter(s) {
        used += c[0].len();
        let unit = match &c[2] {
            "h" => 3600e9,
            "m" => 60e9,
            "s" => 1e9,
            "ms" => 1e6,
            "us" => 1e3,
            _ => 1.0,
        };
        total += c[1].parse::<f64>().ok()? * unit;
    }
    (used == s.len() && used > 0).then_some(total as u64)
}

struct Builder<'a> {
    root: &'a Value,
    labels: Vec<String>,
    notes: Vec<String>,
}

/// Connectors that derive new data and do not carry the original onward.
const DERIVING: &[&str] =
    &["spanmetrics", "span_metrics", "servicegraph", "service_graph", "count", "sum", "exceptions", "signaltometrics", "signal_to_metrics"];

impl Builder<'_> {
    fn label(&mut self, l: String) -> usize {
        self.labels.push(l);
        self.labels.len() - 1
    }

    fn opaque(&mut self, why: String) -> Step {
        self.notes.push(why.clone());
        Step { rule: self.label(why), action: Action::Opaque }
    }

    fn steps(&mut self, signal: &str, chosen: &[String]) -> Result<Vec<Step>> {
        let pipelines = self.root["service"]["pipelines"].as_object().context("no pipelines")?;
        let connector = |n: &String| self.root["connectors"].get(n.as_str()).is_some();
        let mut picks: Vec<&String> =
            pipelines.keys().filter(|n| kind(n) == signal && chosen.contains(n)).collect();
        if picks.is_empty() {
            picks = pipelines
                .iter()
                .filter(|(n, p)| {
                    let (from, to) = (strings(&p["receivers"]), strings(&p["exporters"]));
                    let derived = !from.is_empty() && from.iter().all(connector);
                    let side = to
                        .iter()
                        .all(|e| connector(e) && DERIVING.contains(&kind(e)) || ["debug", "nop"].contains(&kind(e)));
                    kind(n) == signal && !derived && !side
                })
                .map(|(n, _)| n)
                .collect();
        }
        if picks.is_empty() {
            // Nothing reaches a backend, as in a test setup; judge what there is.
            picks = pipelines
                .iter()
                .filter(|(n, p)| kind(n) == signal && strings(&p["receivers"]).iter().any(|r| !connector(r)))
                .map(|(n, _)| n)
                .collect();
        }
        let Some(first) = picks.first() else {
            return Ok(vec![self.opaque(format!("the config has no {signal} pipeline"))]);
        };
        let processors = strings(&pipelines[*first]["processors"]);
        if picks.iter().any(|p| strings(&pipelines[*p]["processors"]) != processors) {
            let names: Vec<_> = picks.iter().map(|p| p.as_str()).collect();
            return Ok(vec![self.opaque(format!(
                "several {signal} pipelines ({}); choose one with --pipeline",
                names.join(", ")
            ))]);
        }
        let forwards = picks
            .iter()
            .flat_map(|p| strings(&pipelines[*p]["exporters"]))
            .find(|e| connector(e) && !DERIVING.contains(&kind(e)));
        let mut out = Vec::new();
        for name in &processors {
            let Some(cfg) = self.root["processors"].get(name.as_str()) else {
                bail!("processor {name} is used but not defined");
            };
            self.processor(signal, name, cfg, &mut out);
        }
        if out.iter().filter(|s| matches!(s.action, Action::Tail(_))).count() > 1 {
            out.push(self.opaque("more than one tail_sampling processor".into()));
        }
        if let Some(c) = forwards {
            out.push(self.opaque(format!("{signal} continue through connector {c}")));
        }
        Ok(out)
    }

    fn processor(&mut self, signal: &str, name: &str, cfg: &Value, out: &mut Vec<Step>) {
        let rule = self.label(name.to_string());
        let mut dirty = |base: &str, key: Option<&str>, prefix: bool| {
            let d = Dirty { base: base.into(), key: key.map(String::from), prefix };
            out.push(Step { rule, action: Action::Dirty(d) });
        };
        match kind(name) {
            "batch" | "memory_limiter" | "groupbytrace" | "cumulativetodelta" | "deltatocumulative" => {}
            "k8sattributes" | "k8s_attributes" | "resourcedetection" | "resource_detection" => {
                for p in ["k8s.", "container.", "host.", "os.", "cloud.", "process.", "azure.", "aws.", "gcp."] {
                    dirty("resource.attributes", Some(p), true);
                }
            }
            "attributes" | "resource" => {
                let (base, list) = if kind(name) == "resource" {
                    ("resource.attributes", &cfg["attributes"])
                } else {
                    ("attributes", &cfg["actions"])
                };
                for a in list.as_array().into_iter().flatten() {
                    // Pattern-based and extracting actions touch keys we cannot name.
                    let action = a["action"].as_str().unwrap_or("");
                    let key = a["key"].as_str().filter(|_| action != "extract" && a["pattern"].is_null());
                    dirty(base, key, false);
                }
            }
            "redaction" | "span" | "groupbyattrs" => dirty("*", None, false),
            "transform" => self.transform(signal, cfg, rule, out),
            "filter" => self.filter(signal, cfg, rule, out),
            "probabilistic_sampler" if signal != "metrics" => {
                let record = cfg["attribute_source"].as_str() == Some("record");
                let no_id_rule = self.label(format!(
                    "{name}: logs without {}",
                    if record { "the sampling attribute" } else { "a trace ID" }
                ));
                let simple = cfg["mode"].as_str() != Some("equalizing");
                out.push(Step {
                    rule,
                    action: Action::Sampler(Sampler {
                        percent: cfg["sampling_percentage"].as_f64().filter(|_| simple),
                        priority: cfg["sampling_priority"].as_str().map(String::from),
                        from: record.then(|| cfg["from_attribute"].as_str().unwrap_or("").to_string()),
                        fail_closed: cfg["fail_closed"].as_bool().unwrap_or(true),
                        no_id_rule,
                    }),
                });
            }
            "tail_sampling" if signal == "traces" => {
                let tail = self.tail(name, cfg);
                out.push(Step { rule, action: Action::Tail(tail) });
            }
            _ => out.push(self.opaque(format!("{signal}: processor {name}"))),
        }
    }

    fn filter(&mut self, signal: &str, cfg: &Value, rule: usize, out: &mut Vec<Step>) {
        let known = ["error_mode", "traces", "logs", "metrics", "profiles"];
        let mut uncertain = cfg.as_object().is_some_and(|o| o.keys().any(|k| !known.contains(&k.as_str())));
        let section = &cfg[signal];
        let key = match signal {
            "traces" => "span",
            "logs" => "log_record",
            _ => "metric",
        };
        for k in section.as_object().into_iter().flat_map(|o| o.keys()) {
            // Dropping a span's events leaves the span.
            if k == key || k == "spanevent" {
                continue;
            }
            let part = &section[k];
            let names_only =
                part.as_object().is_some_and(|o| o.keys().all(|k| ["match_type", "metric_names"].contains(&k.as_str())));
            let regex = part["match_type"] == "regexp";
            if signal == "metrics" && (k == "include" || k == "exclude") && names_only && (regex || part["match_type"] == "strict") {
                let patterns: Option<Vec<_>> = strings(&part["metric_names"]).iter().map(|s| plain(s)).collect();
                if let Some(patterns) = patterns {
                    out.push(Step { rule, action: Action::Names { patterns, regex, include: k == "include" } });
                    continue;
                }
            }
            uncertain = true;
        }
        if uncertain {
            let n = format!("{signal}: part of {}", self.labels[rule]);
            self.notes.push(n);
        }
        let conditions = conditions(&section[key]);
        if uncertain || !conditions.is_empty() {
            out.push(Step { rule, action: Action::Filter { conditions, uncertain } });
        }
    }

    fn transform(&mut self, signal: &str, cfg: &Value, rule: usize, out: &mut Vec<Step>) {
        let set = regex::Regex::new(r#"^set\((?:log\.)?attributes\["([^"]+)"\],\s*(.+?)\)(?:\s+where\s+(.+))?$"#);
        let target = regex::Regex::new(r#"^\w+\(\s*([a-z_.]+)(?:\["([^"]*)"\])?"#);
        let (set, target) = (set.expect("built-in regex"), target.expect("built-in regex"));
        let key = format!("{}_statements", signal.trim_end_matches('s'));
        for group in cfg[&key].as_array().into_iter().flatten() {
            let (list, context, guarded) = match group {
                Value::String(_) => (strings(&Value::Array(vec![group.clone()])), "", false),
                g => (strings(&g["statements"]), g["context"].as_str().unwrap_or(""), !g["conditions"].is_null()),
            };
            for s in list {
                let s = plain(&s).unwrap_or_default();
                let s = s.trim();
                if signal == "logs" && !guarded && ["", "log"].contains(&context)
                    && let Some(c) = set.captures(s)
                {
                    let value =
                        if &c[2] == "UUID()" { Some(Val::Str("uuid".into())) } else { ottl::literal(&c[2]) };
                    if let Some(value) = value {
                        let when = c.get(3).map(|w| Expr::parse(w.as_str()));
                        out.push(Step { rule, action: Action::Set { key: c[1].into(), value, when } });
                        continue;
                    }
                }
                let d = match target.captures(s) {
                    Some(c) => {
                        let base = if context == "resource" && !c[1].starts_with("resource.") {
                            format!("resource.{}", &c[1])
                        } else {
                            ottl::path(&c[1], None).base
                        };
                        Dirty { base, key: c.get(2).map(|k| k.as_str().into()), prefix: false }
                    }
                    None => Dirty { base: "*".into(), key: None, prefix: false },
                };
                out.push(Step { rule, action: Action::Dirty(d) });
            }
        }
    }

    fn tail(&mut self, name: &str, cfg: &Value) -> Tail {
        let mut t = Tail { wait: 30_000_000_000, tests: vec![], keep: vec![], drop: vec![], uncertain: false };
        let mut odd = Vec::new();
        if !cfg["decision_wait"].is_null() {
            match duration(&cfg["decision_wait"]) {
                Some(d) => t.wait = d,
                None => odd.push("decision_wait".to_string()),
            }
        }
        for k in ["decision_wait_after_root_received", "sample_on_first_match", "sampling_strategy"] {
            if !cfg[k].is_null() && cfg[k] != false && cfg[k] != "trace-complete" {
                odd.push(k.to_string());
            }
        }
        t.uncertain = !odd.is_empty();
        for p in cfg["policies"].as_array().into_iter().flatten() {
            let ty = p["type"].as_str().unwrap_or("");
            let label = p["name"].as_str().unwrap_or(ty).to_string();
            if ty == "drop" {
                let subs = &p["drop"]["drop_sub_policy"];
                let all = subs.as_array().into_iter().flatten().map(|s| sampling(s, &mut t.tests)).collect();
                t.drop.push(Sampling::All(all));
                continue;
            }
            let text = p.to_string();
            if text.contains("\"invert_match\":true") {
                // An inverted policy can veto the others.
                t.uncertain = true;
                odd.push(format!("policy {label}"));
                continue;
            }
            let s = sampling(p, &mut t.tests);
            if has_unknown(&s) {
                odd.push(format!("policy {label}"));
            }
            t.keep.push(s);
        }
        if t.drop.iter().any(has_unknown) {
            odd.push("a drop policy".into());
        }
        if !odd.is_empty() {
            self.notes.push(format!("traces: {name}: {}", odd.join(", ")));
        }
        t
    }
}

fn has_unknown(s: &Sampling) -> bool {
    match s {
        Sampling::Unknown => true,
        Sampling::All(v) => v.iter().any(has_unknown),
        _ => false,
    }
}

fn sampling(p: &Value, tests: &mut Vec<Test>) -> Sampling {
    let ty = p["type"].as_str().unwrap_or("");
    let c = &p[ty];
    let test = match ty {
        "always_sample" => return Sampling::Always,
        "probabilistic" => {
            return c["sampling_percentage"].as_f64().map_or(Sampling::Unknown, |p| Sampling::Percent((p / 100.0).clamp(0.0, 1.0)));
        }
        "latency" => {
            return match c["threshold_ms"].as_u64() {
                Some(min_ms) => Sampling::Latency { min_ms, max_ms: c["upper_threshold_ms"].as_u64().unwrap_or(0) },
                None => Sampling::Unknown,
            };
        }
        "span_count" => {
            return match c["min_spans"].as_u64() {
                Some(min) => Sampling::SpanCount { min, max: c["max_spans"].as_u64().unwrap_or(0) },
                None => Sampling::Unknown,
            };
        }
        "and" => {
            let subs = c["and_sub_policy"].as_array().into_iter().flatten();
            return Sampling::All(subs.map(|s| sampling(s, tests)).collect());
        }
        "status_code" => {
            let codes: Option<Vec<i32>> = strings(&c["status_codes"])
                .iter()
                .map(|s| ["UNSET", "OK", "ERROR"].iter().position(|x| x == s).map(|i| i as i32))
                .collect();
            codes.map(Test::Status)
        }
        "string_attribute" => (|| {
            let values = strings(&c["values"]).iter().map(|s| plain(s)).collect::<Option<Vec<_>>>()?;
            let regexes = if c["enabled_regex_matching"] == true {
                Some(values.iter().map(|v| ottl::regex(v)).collect::<Option<Vec<_>>>()?)
            } else {
                None
            };
            Some(Test::Text { key: c["key"].as_str()?.into(), regexes, values })
        })(),
        "numeric_attribute" => (|| {
            Some(Test::Number {
                key: c["key"].as_str()?.into(),
                min: c["min_value"].as_f64()?,
                max: c["max_value"].as_f64()?,
            })
        })(),
        "boolean_attribute" => (|| Some(Test::Bool { key: c["key"].as_str()?.into(), value: c["value"].as_bool()? }))(),
        "ottl_condition" if c["spanevent"].as_array().is_none_or(|a| a.is_empty()) => {
            Some(Test::Ottl(conditions(&c["span"])))
        }
        _ => None,
    };
    match test {
        Some(t) => {
            tests.push(t);
            Sampling::AnySpan(tests.len() - 1)
        }
        None => Sampling::Unknown,
    }
}

struct SpanRecord<'a> {
    span: &'a Span,
    resource: &'a [KeyValue],
    dirty: &'a DirtySet,
}

impl SpanRecord<'_> {
    fn status(&self) -> i32 {
        self.span.status.as_ref().map_or(0, |s| s.code)
    }
    /// The tail sampler's attribute policies look at both the resource and the span.
    fn either(&self, key: &str, test: impl Fn(&Val) -> bool) -> Option<bool> {
        ottl::or(["resource.attributes", "attributes"].into_iter().map(|b| {
            match self.get(&ottl::path(b, Some(key.into()))) {
                Val::Unknown => None,
                v => Some(test(&v)),
            }
        }))
    }
    fn test(&self, t: &Test) -> Option<bool> {
        match t {
            Test::Status(codes) => {
                (!self.dirty.hits(&ottl::path("status", None))).then(|| codes.contains(&self.status()))
            }
            Test::Text { key, regexes, values } => self.either(key, |v| match (v, regexes) {
                (Val::Str(s), Some(r)) => r.iter().any(|r| r.is_match(s.as_bytes())),
                (Val::Str(s), None) => values.contains(s),
                _ => false,
            }),
            Test::Number { key, min, max } => {
                // Only whole-number attributes are tested, whatever their value.
                let ints = |attrs: &[KeyValue]| {
                    attrs.iter().filter(|a| a.key == *key).any(|a| {
                        let v = a.value.as_ref().and_then(|v| v.value.as_ref());
                        matches!(v, Some(Pb::IntValue(_)))
                    })
                };
                let hit = self.either(key, |v| matches!(v, Val::Num(n) if n >= min && n <= max))?;
                Some(hit && (ints(self.resource) || ints(&self.span.attributes)))
            }
            Test::Bool { key, value } => self.either(key, |v| *v == Val::Bool(*value)),
            Test::Ottl(list) => ottl::or(list.iter().map(|e| e.eval(self))),
        }
    }
}

impl Record for SpanRecord<'_> {
    fn get(&self, p: &Path) -> Val {
        if self.dirty.hits(p) {
            return Val::Unknown;
        }
        match (p.base.as_str(), &p.key) {
            ("name", None) => Val::Str(self.span.name.clone()),
            ("kind", None) => Val::Num(self.span.kind.into()),
            ("status.code", None) => Val::Num(self.status().into()),
            ("attributes", Some(k)) => Val::attr(&self.span.attributes, k),
            ("resource.attributes", Some(k)) => Val::attr(self.resource, k),
            _ => Val::Unknown,
        }
    }
    fn is_root(&self) -> Option<bool> {
        Some(self.span.parent_span_id.is_empty())
    }
}

struct LogRecord<'a> {
    line: &'a LogLine<'a>,
    set: BTreeMap<&'a str, Val>,
    dirty: DirtySet,
}

impl Record for LogRecord<'_> {
    fn get(&self, p: &Path) -> Val {
        if let ("attributes", Some(v)) = (p.base.as_str(), p.key.as_deref().and_then(|k| self.set.get(k))) {
            return v.clone();
        }
        if self.dirty.hits(p) {
            return Val::Unknown;
        }
        match (p.base.as_str(), &p.key) {
            ("body", None) => Val::from_pb(self.line.record.body.as_ref()),
            ("severity_number", None) => Val::Num(self.line.severity.into()),
            ("severity_text", None) => Val::Str(self.line.record.severity_text.clone()),
            ("attributes", Some(k)) => Val::attr(&self.line.record.attributes, k),
            ("resource.attributes", Some(k)) => Val::attr(self.line.resource, k),
            _ => Val::Unknown,
        }
    }
}

struct MetricRecord<'a> {
    name: &'a str,
    unit: &'a str,
    dirty: DirtySet,
}

impl Record for MetricRecord<'_> {
    fn get(&self, p: &Path) -> Val {
        match (p.base.as_str(), &p.key) {
            _ if self.dirty.hits(p) => Val::Unknown,
            ("name", None) => Val::Str(self.name.into()),
            ("unit", None) => Val::Str(self.unit.into()),
            // Differs between series of one metric.
            _ => Val::Unknown,
        }
    }
}

/// Chance of surviving a drop test.
fn survives(dropped: Option<bool>) -> (f64, f64) {
    match dropped {
        Some(true) => (0.0, 0.0),
        Some(false) => (1.0, 1.0),
        None => (0.0, 1.0),
    }
}

fn filtered(conditions: &[Expr], uncertain: bool, r: &dyn Record) -> Option<bool> {
    ottl::or(conditions.iter().map(|e| e.eval(r)).chain(uncertain.then_some(None)))
}

impl Keep {
    fn then(&mut self, (lo, hi): (f64, f64), rule: usize) {
        if hi < 1.0 || lo < 1.0 {
            self.rule.get_or_insert(Rule::Named(rule));
        }
        self.lo *= lo;
        // Samplers in a row may agree with each other, so their chances need not multiply.
        self.hi = self.hi.min(hi);
    }
}

struct SpanRow {
    start: u64,
    end: u64,
    bytes: u64,
    /// Whether filters before and after tail sampling drop it.
    dropped_before: Option<bool>,
    dropped_after: Option<bool>,
    priority: bool,
    tests: Vec<Option<bool>>,
}

impl Imported {
    pub fn load(v: &Value, chosen: &[String], captures: &[PathBuf]) -> Result<Self> {
        let mut b = Builder { root: v, labels: vec![], notes: vec![] };
        for c in chosen {
            if v["service"]["pipelines"].get(c.as_str()).is_none() {
                bail!("the config has no pipeline called {c}");
            }
        }
        let traces = b.steps("traces", chosen)?;
        let logs = b.steps("logs", chosen)?;
        let metrics = b.steps("metrics", chosen)?;
        let (labels, notes) = (b.labels, b.notes);
        let mut out = Imported { labels, notes, logs, metrics, units: HashMap::new(), traces: HashMap::new() };
        out.simulate_traces(&traces, captures)?;
        Ok(out)
    }

    fn simulate_traces(&mut self, steps: &[Step], captures: &[PathBuf]) -> Result<()> {
        let mut rows: HashMap<Vec<u8>, Vec<SpanRow>> = HashMap::new();
        ingest::read(captures, |b| match b {
            Batch::Traces(d) => {
                for rs in &d.resource_spans {
                    let resource = rs.resource.as_ref().map_or(&[][..], |r| &r.attributes);
                    for span in rs.scope_spans.iter().flat_map(|s| &s.spans) {
                        let row = span_row(steps, span, resource);
                        rows.entry(span.trace_id.clone()).or_default().push(row);
                    }
                }
            }
            Batch::Metrics(d) => {
                for m in d.resource_metrics.iter().flat_map(|r| &r.scope_metrics).flat_map(|s| &s.metrics) {
                    if !self.units.contains_key(&m.name) {
                        self.units.insert(m.name.clone(), m.unit.clone());
                    }
                }
            }
            Batch::Logs(_) => {}
        })?;
        self.traces = rows.into_iter().map(|(id, rows)| (id, trace_keep(steps, &rows))).collect();
        Ok(())
    }
}

fn span_row(steps: &[Step], span: &Span, resource: &[KeyValue]) -> SpanRow {
    let mut row = SpanRow {
        start: span.start_time_unix_nano,
        end: span.end_time_unix_nano,
        bytes: span.encoded_len() as u64,
        dropped_before: Some(false),
        dropped_after: Some(false),
        priority: span.attributes.iter().any(|a| a.key == "sampling.priority"),
        tests: vec![],
    };
    let mut dirty = DirtySet::default();
    let mut decided = false;
    for s in steps {
        match &s.action {
            Action::Dirty(d) => dirty.0.push(d.clone()),
            Action::Filter { conditions, uncertain } => {
                let drop = filtered(conditions, *uncertain, &SpanRecord { span, resource, dirty: &dirty });
                let slot = if decided { &mut row.dropped_after } else { &mut row.dropped_before };
                *slot = ottl::or([*slot, drop].into_iter());
            }
            Action::Tail(t) if !decided => {
                let r = SpanRecord { span, resource, dirty: &dirty };
                row.tests = t.tests.iter().map(|t| r.test(t)).collect();
                decided = true;
            }
            _ => {}
        }
    }
    row
}

/// What the tail sampler had to go on.
struct Seen<'a> {
    rows: Vec<&'a SpanRow>,
    /// Some span may or may not have been filtered out first.
    unsure: bool,
}

impl Seen<'_> {
    fn chance(&self, s: &Sampling) -> (f64, f64) {
        let yes = |b: bool| if self.unsure { (0.0, 1.0) } else { (b as u8 as f64, b as u8 as f64) };
        match s {
            Sampling::Unknown => (0.0, 1.0),
            Sampling::Always => (1.0, 1.0),
            Sampling::Percent(p) => (*p, *p),
            Sampling::AnySpan(i) => {
                let any = ottl::or(self.rows.iter().map(|r| match (r.dropped_before, r.tests[*i]) {
                    (Some(false), t) => t,
                    (_, Some(false)) => Some(false),
                    _ => None,
                }));
                match any {
                    Some(b) => (b as u8 as f64, b as u8 as f64),
                    None => (0.0, 1.0),
                }
            }
            Sampling::Latency { min_ms, max_ms } => {
                let start = self.rows.iter().map(|r| r.start).min().unwrap_or(0);
                let end = self.rows.iter().map(|r| r.end).max().unwrap_or(0);
                let ms = end.saturating_sub(start) / 1_000_000;
                if *max_ms == 0 {
                    return yes(ms >= *min_ms);
                }
                // The Collector tests the duration so far at each span, so an over-long trace
                // may have matched along the way, depending on the order spans arrived.
                if ms > *max_ms && self.rows.len() > 1 {
                    return (0.0, 1.0);
                }
                yes(ms > *min_ms && ms <= *max_ms)
            }
            Sampling::SpanCount { min, max } => {
                let n = self.rows.len() as u64;
                yes(n >= *min && (*max == 0 || n <= *max))
            }
            Sampling::All(v) => {
                let c: Vec<_> = v.iter().map(|s| self.chance(s)).collect();
                let lo = c.iter().map(|x| x.0).sum::<f64>() - (c.len() as f64 - 1.0);
                (lo.max(0.0), c.iter().map(|x| x.1).fold(1.0, f64::min))
            }
        }
    }
}

fn tail_chance(t: &Tail, rows: &[SpanRow]) -> (f64, f64) {
    let reach = |r: &&SpanRow| r.dropped_before != Some(true);
    let first = rows.iter().filter(reach).map(|r| r.end).min().unwrap_or(0);
    let deadline = first.saturating_add(t.wait);
    let seen: Vec<_> = rows.iter().filter(reach).filter(|r| r.end <= deadline).collect();
    let seen = Seen { unsure: seen.iter().any(|r| r.dropped_before.is_none()), rows: seen };
    let each: Vec<_> = t.keep.iter().map(|s| seen.chance(s)).collect();
    let mut lo = each.iter().map(|x| x.0).fold(0.0, f64::max);
    // Percentages use the same hash by default, so two together keep no more than the larger,
    // unless they are salted differently.
    let mut hi = each.iter().map(|x| x.1).sum::<f64>().min(1.0);
    for d in &t.drop {
        let (dlo, dhi) = seen.chance(d);
        lo = (lo - dhi).max(0.0);
        hi = hi.min(1.0 - dlo);
    }
    if t.uncertain { (0.0, 1.0) } else { (lo, hi) }
}

fn trace_keep(steps: &[Step], rows: &[SpanRow]) -> TraceKeep {
    // The whole trace, decided by samplers; then its spans, decided by filters.
    let mut whole = Keep::all();
    let mut spans = Keep::all();
    let dropped = |r: &SpanRow| ottl::or([r.dropped_before, r.dropped_after].into_iter());
    for s in steps {
        match &s.action {
            Action::Opaque => whole.then((0.0, 1.0), s.rule),
            Action::Tail(t) => whole.then(tail_chance(t, rows), s.rule),
            Action::Sampler(p) => {
                let c = match p.percent {
                    Some(p) if !rows.iter().any(|r| r.priority) => ((p / 100.0).clamp(0.0, 1.0), (p / 100.0).clamp(0.0, 1.0)),
                    _ => (0.0, 1.0),
                };
                whole.then(c, s.rule);
            }
            Action::Filter { .. } => {
                // Evidence needs the whole trace, so one missing span counts as losing it.
                let any = ottl::or(rows.iter().map(dropped));
                if any != Some(false) {
                    spans.then(survives(any), s.rule);
                }
            }
            _ => {}
        }
    }
    let mut out = TraceKeep { spans: (0.0, 0.0), bytes: (0.0, 0.0), keep: Keep::all() };
    for r in rows {
        let (lo, hi) = survives(dropped(r));
        out.spans.0 += lo * whole.lo;
        out.spans.1 += hi * whole.hi;
        out.bytes.0 += r.bytes as f64 * lo * whole.lo;
        out.bytes.1 += r.bytes as f64 * hi * whole.hi;
    }
    out.keep = Keep {
        lo: whole.lo * spans.lo,
        hi: whole.hi.min(spans.hi),
        rule: if spans.hi < whole.hi { spans.rule } else { whole.rule.or(spans.rule) },
        by_trace: false,
    };
    out
}

impl Model for Imported {
    fn trace(&self, id: &[u8], _: &Trace) -> TraceKeep {
        self.traces.get(id).cloned().expect("every captured trace was simulated")
    }

    fn log(&self, line: &LogLine) -> Keep {
        let mut k = Keep::all();
        let mut r = LogRecord { line, set: BTreeMap::new(), dirty: DirtySet::default() };
        for s in &self.logs {
            match &s.action {
                Action::Opaque => k.then((0.0, 1.0), s.rule),
                Action::Dirty(d) => {
                    r.set.retain(|key, _| {
                        !DirtySet(vec![d.clone()]).hits(&ottl::path("attributes", Some(key.to_string())))
                    });
                    r.dirty.0.push(d.clone());
                }
                Action::Set { key, value, when } => match when.as_ref().map_or(Some(true), |w| w.eval(&r)) {
                    Some(true) => drop(r.set.insert(key, value.clone())),
                    Some(false) => {}
                    None => drop(r.set.insert(key, Val::Unknown)),
                },
                Action::Filter { conditions, uncertain } => {
                    k.then(survives(filtered(conditions, *uncertain, &r)), s.rule)
                }
                Action::Sampler(p) => {
                    let attr = |key: &str| r.get(&ottl::path("attributes", Some(key.into())));
                    let has_id = match &p.from {
                        Some(key) => match attr(key) {
                            Val::Unknown => None,
                            v => Some(v != Val::Nil),
                        },
                        None => Some(line.record.trace_id.iter().any(|b| *b != 0)),
                    };
                    // A priority outside 0 to 100, or of zero, falls back to the percentage.
                    let priority = p.priority.as_deref().map(attr);
                    let prioritized = matches!(priority, Some(Val::Num(n)) if n > 0.0 && n <= 100.0);
                    let percent = match priority {
                        Some(Val::Num(n)) if prioritized => Some(n),
                        Some(Val::Unknown) => None,
                        _ => p.percent,
                    };
                    let chance = percent.map_or((0.0, 1.0), |p| {
                        let p = (p / 100.0).clamp(0.0, 1.0);
                        (p, p)
                    });
                    match has_id {
                        Some(true) => {
                            k.by_trace |= p.from.is_none();
                            k.then(chance, s.rule)
                        }
                        // Measured: with nothing to hash, any valid priority keeps the line.
                        Some(false) if prioritized => {}
                        Some(false) if priority == Some(Val::Unknown) => k.then((0.0, 1.0), s.rule),
                        // Measured: even a 100% sampler drops these by default.
                        Some(false) if p.fail_closed => k.then((0.0, 0.0), p.no_id_rule),
                        Some(false) if p.percent.is_some_and(|p| p > 0.0) => {}
                        _ => k.then((0.0, 1.0), s.rule),
                    }
                }
                Action::Tail(_) | Action::Names { .. } => {}
            }
        }
        k
    }

    fn metric(&self, name: &str) -> Keep {
        let mut k = Keep::all();
        let unit = self.units.get(name).map_or("", |u| u);
        let mut r = MetricRecord { name, unit, dirty: DirtySet::default() };
        for s in &self.metrics {
            match &s.action {
                Action::Opaque => k.then((0.0, 1.0), s.rule),
                Action::Dirty(d) => r.dirty.0.push(d.clone()),
                Action::Filter { conditions, uncertain } => {
                    k.then(survives(filtered(conditions, *uncertain, &r)), s.rule)
                }
                Action::Names { patterns, regex, include } => {
                    let known = !r.dirty.hits(&ottl::path("name", None));
                    let hit = ottl::or(patterns.iter().map(|p| {
                        if *regex { ottl::regex(p).map(|re| re.is_match(name.as_bytes())) } else { Some(p == name) }
                    }));
                    let dropped = if known { hit.map(|h| h != *include) } else { None };
                    k.then(survives(dropped), s.rule)
                }
                _ => {}
            }
        }
        k
    }

    fn label(&self, rule: &Rule) -> String {
        match rule {
            Rule::Named(i) => self.labels[*i].clone(),
            _ => String::new(),
        }
    }

    fn notes(&self) -> &[String] {
        &self.notes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations_and_escapes() {
        for (s, want) in [("30s", Some(30_000_000_000)), ("1m30s", Some(90_000_000_000)), ("soon", None), ("5", None)] {
            assert_eq!(duration(&Value::from(s)), want, "{s}");
        }
        assert_eq!(plain("a$$b").as_deref(), Some("a$b"));
        assert_eq!(plain("${env:X}"), None);
        assert_eq!(plain("$${X}").as_deref(), Some("${X}"));
    }
}

impl Model for &Imported {
    fn trace(&self, id: &[u8], t: &Trace) -> TraceKeep {
        (**self).trace(id, t)
    }
    fn log(&self, l: &LogLine) -> Keep {
        (**self).log(l)
    }
    fn metric(&self, name: &str) -> Keep {
        (**self).metric(name)
    }
    fn label(&self, rule: &Rule) -> String {
        (**self).label(rule)
    }
    fn notes(&self) -> &[String] {
        (**self).notes()
    }
}
