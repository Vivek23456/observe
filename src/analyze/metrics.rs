use super::TimeSpan;
use opentelemetry_proto::tonic::common::v1::KeyValue;
use opentelemetry_proto::tonic::metrics::v1::{MetricsData, metric::Data};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::hash::{DefaultHasher, Hash, Hasher};

#[derive(Default)]
pub struct Metric {
    pub unit: String,
    pub points: u64,
    /// series hash -> billable series (a histogram counts one per bucket, plus sum and count)
    series: HashMap<u64, u64>,
    /// label -> distinct value hashes
    labels: BTreeMap<String, HashSet<u64>>,
}

impl Metric {
    pub fn billable_series(&self) -> u64 {
        self.series.values().sum()
    }
    /// The label with the most distinct values.
    pub fn top_label(&self) -> Option<(&str, usize)> {
        self.labels.iter().map(|(k, v)| (k.as_str(), v.len())).max_by_key(|x| x.1)
    }
}

#[derive(Default)]
pub struct MetricStats {
    pub by_name: BTreeMap<String, Metric>,
}

fn hash(s: impl Hash) -> u64 {
    let mut h = DefaultHasher::new();
    s.hash(&mut h);
    h.finish()
}

fn attrs_hash(attrs: &[KeyValue]) -> u64 {
    let mut v: Vec<_> = attrs.iter().map(|kv| format!("{}={:?}", kv.key, kv.value)).collect();
    v.sort();
    hash(v)
}

impl MetricStats {
    pub fn add(&mut self, data: &MetricsData, time: &mut TimeSpan) {
        for rm in &data.resource_metrics {
            let res = rm.resource.as_ref().map_or(0, |r| attrs_hash(&r.attributes));
            for m in rm.scope_metrics.iter().flat_map(|s| &s.metrics) {
                let e = self.by_name.entry(m.name.clone()).or_default();
                e.unit.clone_from(&m.unit);
                let mut point = |attrs: &[KeyValue], t: u64, weight: usize| {
                    time.add(t);
                    e.points += 1;
                    let w = e.series.entry(hash((res, attrs_hash(attrs)))).or_default();
                    *w = (*w).max(weight as u64);
                    for kv in attrs {
                        let v = hash(format!("{:?}", kv.value));
                        e.labels.entry(kv.key.clone()).or_default().insert(v);
                    }
                };
                match &m.data {
                    Some(Data::Gauge(d)) => {
                        d.data_points.iter().for_each(|p| point(&p.attributes, p.time_unix_nano, 1))
                    }
                    Some(Data::Sum(d)) => {
                        d.data_points.iter().for_each(|p| point(&p.attributes, p.time_unix_nano, 1))
                    }
                    Some(Data::Histogram(d)) => d
                        .data_points
                        .iter()
                        .for_each(|p| point(&p.attributes, p.time_unix_nano, p.bucket_counts.len() + 2)),
                    // Billed differently by each vendor; counted as a single series.
                    Some(Data::ExponentialHistogram(d)) => {
                        d.data_points.iter().for_each(|p| point(&p.attributes, p.time_unix_nano, 1))
                    }
                    Some(Data::Summary(d)) => d
                        .data_points
                        .iter()
                        .for_each(|p| point(&p.attributes, p.time_unix_nano, p.quantile_values.len() + 2)),
                    None => {}
                }
            }
        }
    }
}
