//! `observe.toml` and `incidents.yaml`.
use anyhow::{Context, Result, bail};
use serde::Deserialize;
use std::path::{Path, PathBuf};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    captures: Vec<String>,
    usage_dir: Option<PathBuf>,
    incidents: Option<PathBuf>,
    #[serde(default)]
    prices: Prices,
    #[serde(default)]
    tuning: Tuning,
    #[serde(default)]
    limits: Limits,
}

pub struct Config {
    pub captures: Vec<PathBuf>,
    pub usage_dir: Option<PathBuf>,
    pub incidents: Vec<Incident>,
    pub prices: Prices,
    pub tuning: Tuning,
    pub limits: Limits,
}

/// What `observe check` insists on.
#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Limits {
    pub min_reduction_percent: Option<f64>,
    pub min_evidence_percent: f64,
}

impl Default for Limits {
    fn default() -> Self {
        Limits { min_reduction_percent: None, min_evidence_percent: 100.0 }
    }
}

/// Prices come from the user's own bill; anything unset counts as free.
#[derive(Deserialize, Default, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct Prices {
    pub logs_per_gb: f64,
    pub traces_per_gb: f64,
    pub per_million_spans: f64,
    pub per_1k_series_month: f64,
}

#[derive(Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct Tuning {
    /// Share of ordinary traces to keep.
    pub trace_baseline_percent: f64,
    /// A route seen in fewer traces than this is rare and always kept.
    pub common_route_min_traces: u64,
    /// Share of a noisy log pattern to keep.
    pub log_keep_percent: f64,
    /// A pattern needs at least this many lines to count as noisy...
    pub noisy_log_min_lines: u64,
    /// ...and at least this share of all log bytes.
    pub noisy_log_min_share: f64,
}

impl Default for Tuning {
    fn default() -> Self {
        Self {
            trace_baseline_percent: 10.0,
            common_route_min_traces: 100,
            log_keep_percent: 10.0,
            noisy_log_min_lines: 1000,
            noisy_log_min_share: 0.01,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawIncident {
    id: String,
    start: String,
    end: String,
    #[serde(default)]
    services: Vec<String>,
    #[serde(default)]
    evidence: Evidence,
}

#[derive(Clone)]
pub struct Incident {
    pub id: String,
    pub start: u64,
    pub end: u64,
    pub services: Vec<String>,
    pub evidence: Evidence,
}

/// What responders actually used.
#[derive(Deserialize, Default, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct Evidence {
    pub traces: Vec<String>,
    pub logs: Vec<String>,
    pub metrics: Vec<String>,
}

impl Evidence {
    pub fn is_empty(&self) -> bool {
        self.traces.is_empty() && self.logs.is_empty() && self.metrics.is_empty()
    }
}

impl Incident {
    pub fn overlaps(&self, start: u64, end: u64) -> bool {
        start <= self.end && end >= self.start
    }
    pub fn covers_service(&self, service: &str) -> bool {
        self.services.is_empty() || self.services.iter().any(|s| s == service)
    }
}

fn nanos(s: &str) -> Result<u64> {
    let t = chrono::DateTime::parse_from_rfc3339(s).with_context(|| format!("bad time {s:?}"))?;
    let n = t.timestamp_nanos_opt().context("time out of range")?;
    Ok(u64::try_from(n)?)
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path).with_context(|| format!("reading {path:?}"))?;
        let raw: RawConfig = toml::from_str(&text).with_context(|| format!("parsing {path:?}"))?;
        let dir = path.parent().unwrap_or(Path::new(""));
        let mut captures = Vec::new();
        for pattern in &raw.captures {
            let full = dir.join(pattern);
            let before = captures.len();
            for p in glob::glob(full.to_str().context("capture path is not UTF-8")?)? {
                captures.push(p?);
            }
            if captures.len() == before {
                bail!("no capture files match {full:?}");
            }
        }
        captures.sort();
        captures.dedup();
        let t = &raw.tuning;
        let l = &raw.limits;
        for p in [
            t.trace_baseline_percent,
            t.log_keep_percent,
            l.min_evidence_percent,
            l.min_reduction_percent.unwrap_or(0.0),
        ] {
            if !(0.0..=100.0).contains(&p) {
                bail!("percentages must be between 0 and 100, got {p}");
            }
        }
        let mut incidents = Vec::new();
        if let Some(p) = &raw.incidents {
            let p = dir.join(p);
            let text = std::fs::read_to_string(&p).with_context(|| format!("reading {p:?}"))?;
            let list: Vec<RawIncident> =
                serde_yaml_ng::from_str(&text).with_context(|| format!("parsing {p:?}"))?;
            for i in list {
                let (start, end) = (nanos(&i.start)?, nanos(&i.end)?);
                if start >= end {
                    bail!("incident {}: start must be before end", i.id);
                }
                incidents.push(Incident { id: i.id, start, end, services: i.services, evidence: i.evidence });
            }
        }
        Ok(Config {
            captures,
            usage_dir: raw.usage_dir.map(|d| dir.join(d)),
            incidents,
            prices: raw.prices,
            tuning: raw.tuning,
            limits: raw.limits,
        })
    }

    pub fn in_incident(&self, start: u64, end: u64) -> bool {
        self.incidents.iter().any(|i| i.overlaps(start, end))
    }
}
