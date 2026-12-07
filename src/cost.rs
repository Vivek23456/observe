use crate::config::Prices;
use serde::Serialize;

/// Billable volume in a capture. Sampled volumes are expected values, hence f64.
#[derive(Default, Clone, Copy, Serialize)]
pub struct Volume {
    pub log_lines: f64,
    pub log_bytes: f64,
    pub spans: f64,
    pub span_bytes: f64,
    pub series: f64,
}

impl Volume {
    /// Cost per 30 days. Series are already a standing count, so they are not scaled by time.
    pub fn monthly(&self, p: &Prices, factor: f64) -> f64 {
        self.monthly_logs(p, factor)
            + self.monthly_traces(p, factor)
            + self.series / 1000.0 * p.per_1k_series_month
    }
    pub fn monthly_logs(&self, p: &Prices, factor: f64) -> f64 {
        self.log_bytes / 1e9 * factor * p.logs_per_gb
    }
    pub fn monthly_traces(&self, p: &Prices, factor: f64) -> f64 {
        factor * (self.span_bytes / 1e9 * p.traces_per_gb + self.spans / 1e6 * p.per_million_spans)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scales_volume_but_not_series() {
        let p = Prices { logs_per_gb: 0.5, per_million_spans: 2.0, per_1k_series_month: 8.0, traces_per_gb: 0.0 };
        let v = Volume { log_bytes: 2e9, spans: 1e6, series: 500.0, ..Default::default() };
        assert_eq!(v.monthly(&p, 10.0), 10.0 + 20.0 + 4.0);
    }
}
