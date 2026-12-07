pub mod logs;
pub mod metrics;
pub mod traces;

use crate::config::Config;
use crate::ingest::{self, Batch, ReadStats};
use anyhow::Result;

/// Everything measured from a capture. Costs cover all data; anything a policy
/// learns from covers only data outside incident windows.
#[derive(Default)]
pub struct Stats {
    pub traces: traces::TraceStats,
    pub logs: logs::LogStats,
    pub metrics: metrics::MetricStats,
    pub read: ReadStats,
    pub span: TimeSpan,
}

#[derive(Default, Clone, Copy)]
pub struct TimeSpan {
    first: u64,
    last: u64,
}

impl TimeSpan {
    pub fn add(&mut self, t: u64) {
        if t == 0 {
            return;
        }
        if self.first == 0 || t < self.first {
            self.first = t;
        }
        self.last = self.last.max(t);
    }
    pub fn seconds(&self) -> f64 {
        (self.last - self.first) as f64 / 1e9
    }
    /// Multiplier from captured volume to a 30-day month. Never extrapolates from under a minute.
    pub fn monthly(&self) -> f64 {
        30.0 * 86400.0 / self.seconds().max(60.0)
    }
}

impl Stats {
    pub fn collect(cfg: &Config) -> Result<Self> {
        let mut s = Stats::default();
        s.read = ingest::read(&cfg.captures, |b| match b {
            Batch::Traces(d) => s.traces.add(&d, &mut s.span),
            Batch::Logs(d) => s.logs.add(&d, cfg, &mut s.span),
            Batch::Metrics(d) => s.metrics.add(&d, &mut s.span),
        })?;
        s.traces.finish();
        Ok(s)
    }
}
