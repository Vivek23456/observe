//! Streaming reader for OTLP JSON lines, as written by the Collector's file exporter.
use anyhow::{Context, Result, bail};
use opentelemetry_proto::tonic::common::v1::{KeyValue, any_value::Value};
use opentelemetry_proto::tonic::{
    logs::v1::{LogRecord, LogsData}, metrics::v1::MetricsData, resource::v1::Resource, trace::v1::TracesData,
};
use prost::Message;
use serde::de::IgnoredAny;
use std::io::{BufRead, BufReader};
use std::path::PathBuf;

pub enum Batch {
    Traces(TracesData),
    Logs(LogsData),
    Metrics(MetricsData),
}

#[derive(Default, Clone, Copy, serde::Serialize)]
pub struct ReadStats {
    pub batches: u64,
    pub malformed: u64,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct Probe {
    resource_spans: Option<IgnoredAny>,
    resource_logs: Option<IgnoredAny>,
    resource_metrics: Option<IgnoredAny>,
}

fn parse(line: &[u8]) -> Option<Batch> {
    let p: Probe = serde_json::from_slice(line).ok()?;
    if p.resource_spans.is_some() {
        serde_json::from_slice(line).ok().map(Batch::Traces)
    } else if p.resource_logs.is_some() {
        serde_json::from_slice(line).ok().map(Batch::Logs)
    } else if p.resource_metrics.is_some() {
        serde_json::from_slice(line).ok().map(Batch::Metrics)
    } else {
        None
    }
}

pub fn read(paths: &[PathBuf], mut f: impl FnMut(Batch)) -> Result<ReadStats> {
    let mut stats = ReadStats::default();
    for path in paths {
        let file = std::fs::File::open(path).with_context(|| format!("opening {path:?}"))?;
        let mut reader = BufReader::with_capacity(1 << 20, file);
        let mut line = Vec::new();
        loop {
            line.clear();
            if reader.read_until(b'\n', &mut line).with_context(|| format!("reading {path:?}"))? == 0 {
                break;
            }
            if line.iter().all(u8::is_ascii_whitespace) {
                continue;
            }
            match parse(&line) {
                Some(b) => {
                    stats.batches += 1;
                    f(b);
                }
                None => stats.malformed += 1,
            }
        }
    }
    if stats.batches == 0 {
        bail!("no OTLP JSON found in the capture files ({} unreadable lines)", stats.malformed);
    }
    Ok(stats)
}

pub fn service(resource: &Option<Resource>) -> &str {
    resource.as_ref().and_then(|r| str_attr(&r.attributes, "service.name")).unwrap_or("")
}

fn str_attr<'a>(attrs: &'a [KeyValue], key: &str) -> Option<&'a str> {
    let kv = attrs.iter().find(|kv| kv.key == key)?;
    match kv.value.as_ref()?.value.as_ref()? {
        Value::StringValue(s) => Some(s),
        _ => None,
    }
}

pub struct LogLine<'a> {
    pub service: &'a str,
    pub severity: i32,
    /// None when the body is not a string; such lines are never cut.
    pub body: Option<&'a str>,
    pub time: u64,
    pub bytes: usize,
    pub record: &'a LogRecord,
    pub resource: &'a [KeyValue],
}

impl LogLine<'_> {
    /// Known severity below WARN.
    pub fn low_severity(&self) -> bool {
        (1..13).contains(&self.severity)
    }
}

pub fn each_log(data: &LogsData, mut f: impl FnMut(LogLine)) {
    for rl in &data.resource_logs {
        let service = service(&rl.resource);
        let resource = rl.resource.as_ref().map_or(&[][..], |r| &r.attributes);
        for r in rl.scope_logs.iter().flat_map(|s| &s.log_records) {
            let body = match r.body.as_ref().and_then(|b| b.value.as_ref()) {
                Some(Value::StringValue(s)) => Some(s.as_str()),
                _ => None,
            };
            let time = if r.time_unix_nano != 0 { r.time_unix_nano } else { r.observed_time_unix_nano };
            f(LogLine { service, severity: r.severity_number, body, time, bytes: r.encoded_len(), record: r, resource });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn skips_and_counts_malformed_lines() {
        let p = std::env::temp_dir().join(format!("observe-ingest-{}.jsonl", std::process::id()));
        std::fs::write(&p, b"{\"resourceLogs\":[]}\n{\"resourceLo\n\xff\xfe\n\n{\"other\":1}\n").unwrap();
        let s = read(std::slice::from_ref(&p), |_| {}).unwrap();
        std::fs::remove_file(p).unwrap();
        assert_eq!((s.batches, s.malformed), (1, 3));
    }
}
