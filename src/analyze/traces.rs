use super::TimeSpan;
use crate::ingest::service;
use opentelemetry_proto::tonic::trace::v1::{TracesData, span::SpanKind, status::StatusCode};
use prost::Message;
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// A route: the service and the span name it was entered through.
pub type Route = (String, String);

#[derive(Default)]
pub struct Trace {
    pub start: u64,
    pub end: u64,
    pub error: bool,
    pub services: BTreeSet<String>,
    /// Root, server and consumer spans.
    pub entries: BTreeSet<Route>,
    pub spans: u64,
    pub bytes: u64,
}

impl Trace {
    /// Whole milliseconds, as the Collector's latency policy measures it.
    pub fn duration_ms(&self) -> u64 {
        self.end.saturating_sub(self.start) / 1_000_000
    }
}

#[derive(Default)]
pub struct TraceStats {
    pub traces: HashMap<Vec<u8>, Trace>,
    /// service -> (spans, bytes)
    pub by_service: BTreeMap<String, (u64, u64)>,
}

impl TraceStats {
    pub fn add(&mut self, data: &TracesData, time: &mut TimeSpan) {
        for rs in &data.resource_spans {
            let svc = service(&rs.resource);
            for s in rs.scope_spans.iter().flat_map(|s| &s.spans) {
                time.add(s.start_time_unix_nano);
                time.add(s.end_time_unix_nano);
                let bytes = s.encoded_len() as u64;
                let t = self.traces.entry(s.trace_id.clone()).or_default();
                if t.spans == 0 || s.start_time_unix_nano < t.start {
                    t.start = s.start_time_unix_nano;
                }
                t.end = t.end.max(s.end_time_unix_nano);
                t.error |= s.status.as_ref().is_some_and(|st| st.code == StatusCode::Error as i32);
                if !t.services.contains(svc) {
                    t.services.insert(svc.to_string());
                }
                if s.parent_span_id.is_empty()
                    || s.kind == SpanKind::Server as i32
                    || s.kind == SpanKind::Consumer as i32
                {
                    t.entries.insert((svc.to_string(), s.name.clone()));
                }
                t.spans += 1;
                t.bytes += bytes;
                let e = self.by_service.entry(svc.to_string()).or_default();
                e.0 += 1;
                e.1 += bytes;
            }
        }
    }

    /// route -> (traces, bytes of those traces)
    pub fn by_route(&self) -> BTreeMap<&Route, (u64, u64)> {
        let mut m = BTreeMap::<_, (u64, u64)>::new();
        for t in self.traces.values() {
            for r in &t.entries {
                let e = m.entry(r).or_default();
                e.0 += 1;
                e.1 += t.bytes;
            }
        }
        m
    }
}
