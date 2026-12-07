//! Which metrics do dashboards and alert rules refer to? Deliberately over-protects:
//! a metric counts as used if its name appears anywhere in those files.
use anyhow::{Context, Result, bail};
use regex::Regex;
use serde_json::Value;
use std::collections::BTreeSet;
use std::path::Path;

/// Grafana data sources that hold no metrics. Anything unlisted is treated as metrics.
const NOT_METRICS: &[&str] =
    &["opensearch", "elasticsearch", "loki", "jaeger", "tempo", "zipkin", "postgres", "mysql"];

#[derive(Default)]
pub struct Usage {
    words: BTreeSet<String>,
    patterns: Vec<Regex>,
    /// Set when a query could refer to any metric at all.
    pub protects_all: Option<String>,
    pub queries: usize,
}

struct Rules {
    word: Regex,
    name_matcher: Regex,
    noise: Vec<Regex>,
    variable: Regex,
    name_with_variable: Regex,
}

impl Rules {
    fn new() -> Self {
        let r = |s: &str| Regex::new(s).expect("built-in regex");
        Rules {
            word: r(r"[A-Za-z_:][A-Za-z0-9_:.]*"),
            name_matcher: r(r#"__name__["']?\s*(=~|!~|!=|=)\s*(?:"((?:[^"\\]|\\.)*)"|'((?:[^'\\]|\\.)*)'|`([^`]*)`)"#),
            // Places where a Grafana variable cannot be a metric name.
            noise: vec![
                r(r#""(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|`[^`]*`"#),
                r(r"\[[^\]]*\]"),
                r(r"\b(?:by|without|on|ignoring|group_left|group_right)\s*\([^)]*\)"),
                // Grafana built-ins such as $__interval_ms.
                r(r"\$__\w+|\$\{__[^}]*\}"),
                r(r"\boffset\s+-?\$\{?\w+\}?"),
                r(r"\b(?:topk|bottomk|quantile|histogram_quantile)\s*\(\s*\$\{?\w+\}?\s*,"),
                r(r"[<>=]=?\s*\$\{?\w+\}?"),
            ],
            variable: r(r"\$\{[^}]*\}|\$\w+|\[\[\w+\]\]"),
            name_with_variable: r(r"[A-Za-z0-9_:]*(?:(?:\$\{[^}]*\}|\$\w+|\[\[\w+\]\])[A-Za-z0-9_:]*)+"),
        }
    }
}

fn sanitize(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        let c = if c.is_ascii_alphanumeric() { c } else { '_' };
        if c != '_' || !out.ends_with('_') {
            out.push(c);
        }
    }
    out.trim_matches('_').to_ascii_lowercase()
}

impl Usage {
    pub fn load(dir: &Path) -> Result<Self> {
        let mut u = Usage::default();
        let rules = Rules::new();
        u.walk_dir(dir, &rules)?;
        if u.queries == 0 {
            bail!("no dashboard or rule queries found in {dir:?}; remove usage_dir to skip metric analysis");
        }
        Ok(u)
    }

    fn walk_dir(&mut self, dir: &Path, rules: &Rules) -> Result<()> {
        for entry in std::fs::read_dir(dir).with_context(|| format!("reading {dir:?}"))? {
            let path = entry?.path();
            if path.is_dir() {
                self.walk_dir(&path, rules)?;
                continue;
            }
            let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
            if !["json", "yaml", "yml"].contains(&ext) {
                continue;
            }
            let text = std::fs::read_to_string(&path).with_context(|| format!("reading {path:?}"))?;
            // An unreadable file could hide a metric in use, so it is an error, not a skip.
            if ext == "json" {
                let v = serde_json::from_str(&text).with_context(|| format!("parsing {path:?}"))?;
                self.walk(&v, "", true, rules);
            } else {
                use serde::Deserialize;
                for doc in serde_yaml_ng::Deserializer::from_str(&text) {
                    let v = Value::deserialize(doc).with_context(|| format!("parsing {path:?}"))?;
                    self.walk(&v, "", true, rules);
                }
            }
        }
        Ok(())
    }

    /// `metrics` is false inside panels that query a log, trace or SQL store: their variables
    /// cannot be metric names, though any words in them still protect a metric.
    fn walk(&mut self, v: &Value, key: &str, metrics: bool, rules: &Rules) {
        match v {
            Value::String(s) => {
                self.text(s, metrics && matches!(key, "expr" | "query" | "definition"), rules)
            }
            Value::Array(a) => a.iter().for_each(|x| self.walk(x, key, metrics, rules)),
            Value::Object(o) => {
                let metrics = match o.get("datasource").and_then(|d| d.get("type")).and_then(Value::as_str) {
                    Some("prometheus") => true,
                    Some(t) if NOT_METRICS.iter().any(|n| t.contains(n)) => false,
                    _ => metrics,
                };
                o.iter().for_each(|(k, x)| self.walk(x, k, metrics, rules))
            }
            _ => {}
        }
    }

    fn protect_all(&mut self, query: &str) {
        self.protects_all.get_or_insert_with(|| query.to_string());
    }

    fn pattern(&mut self, pattern: &str, query: &str) {
        match Regex::new(&format!("^(?:{pattern})$")) {
            Ok(r) => self.patterns.push(r),
            Err(_) => self.protect_all(query),
        }
    }

    fn text(&mut self, s: &str, is_query: bool, rules: &Rules) {
        self.words.extend(rules.word.find_iter(s).map(|m| sanitize(m.as_str())));
        if !is_query {
            return;
        }
        self.queries += 1;
        for c in rules.name_matcher.captures_iter(s) {
            let value = c.get(2).or(c.get(3)).or(c.get(4)).map_or("", |m| m.as_str());
            match &c[1] {
                "=~" => self.pattern(&rules.variable.replace_all(value, ".*"), s),
                "=" if rules.variable.is_match(value) => {
                    self.pattern(&rules.variable.replace_all(value, ".*"), s)
                }
                "=" => {}
                _ => self.protect_all(s),
            }
        }
        let mut bare = s.replace("[[", "${").replace("]]", "}");
        for r in &rules.noise {
            bare = r.replace_all(&bare, " ").into_owned();
        }
        for m in rules.name_with_variable.find_iter(&bare) {
            let p = rules.variable.replace_all(m.as_str(), ".*").into_owned();
            self.pattern(&p, s);
            if p.trim_matches(['.', '*']).is_empty() {
                self.protect_all(s);
            }
        }
    }

    pub fn uses(&self, metric: &str, unit: &str) -> bool {
        if self.protects_all.is_some() {
            return true;
        }
        let base = sanitize(metric);
        if base.is_empty() {
            return true;
        }
        // Prometheus adds unit and type suffixes, and exporters may add a prefix.
        let needle = format!("_{base}_");
        if self.words.iter().any(|w| format!("_{w}_").contains(&needle)) {
            return true;
        }
        if self.patterns.is_empty() {
            return false;
        }
        let unit = match unit {
            "s" => "seconds".into(),
            "ms" => "milliseconds".into(),
            "By" => "bytes".into(),
            "1" => "ratio".into(),
            "%" => "percent".into(),
            u => sanitize(u),
        };
        let mut stems = vec![metric.to_string(), base.clone()];
        if !unit.is_empty() {
            stems.push(format!("{base}_{unit}"));
        }
        stems.iter().any(|s| {
            ["", "_total", "_bucket", "_count", "_sum"].iter().any(|suffix| {
                let name = format!("{s}{suffix}");
                self.patterns.iter().any(|p| p.is_match(&name))
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn usage(q: &str) -> Usage {
        let mut u = Usage::default();
        u.text(q, true, &Rules::new());
        u
    }

    #[test]
    fn maps_otlp_names_to_prometheus() {
        let u = usage("histogram_quantile($q, sum by (le, $group) (rate(app_http_server_duration_seconds_bucket{job=\"$job\"}[$__rate_interval])))");
        assert!(u.protects_all.is_none());
        assert!(u.uses("http.server.duration", "s"));
        assert!(!u.uses("jvm.gc.count", ""));
    }

    #[test]
    fn name_regexes_and_variables() {
        assert!(usage(r#"{__name__=~"jvm_.*"}"#).uses("jvm.gc", ""));
        assert!(!usage(r#"{__name__=~"jvm_.*"}"#).uses("db.pool", ""));
        assert!(usage("rate(${kind}_pool_total[5m])").uses("db.pool", ""));
        assert!(!usage("rate(${kind}_pool_total[5m])").uses("jvm.gc", ""));
        assert!(usage("sum($metric)").protects_all.is_some());
        assert!(usage(r#"{__name__!="x"}"#).protects_all.is_some());
        assert!(usage("topk($n, up) > $limit").protects_all.is_none());
        assert!(usage("rate(up[5m]) * $__interval_ms / ${__range_s}").protects_all.is_none());
        assert!(usage("up offset $o").protects_all.is_none());
    }

    #[test]
    fn log_queries_do_not_protect_every_metric() {
        let load = |v: Value| {
            let mut u = Usage::default();
            u.walk(&v, "", true, &Rules::new());
            u
        };
        let panel = |ds: &str, inner: &str| {
            serde_json::json!({"datasource": {"type": ds}, "targets": [
                {"query": "source=otel-logs-* | where service in (${service:singlequote})"},
                {"datasource": {"type": inner}, "expr": "sum($metric)"}]})
        };
        let log = "grafana-opensearch-datasource";
        let u = load(panel(log, log));
        assert!(u.protects_all.is_none() && u.queries == 0);
        assert!(load(panel(log, "prometheus")).protects_all.is_some());
        assert!(load(panel("unknown", log)).protects_all.is_some());
    }
}
