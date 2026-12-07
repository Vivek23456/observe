use super::TimeSpan;
use crate::ingest::service;
use opentelemetry_proto::tonic::trace::v1::{TracesData, span::SpanKind, status::StatusCode};
use prost::Message;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::rc::Rc;

/// How long the Collector waits after a trace's first span before deciding.
pub const DECISION_WAIT_SECS: u64 = 30;

/// A route: the service and the span name it was entered through.
pub type Route = (String, String);

/// One span, kept only until the decision view has been worked out.
struct Part {
    start: u64,
    end: u64,
    error: bool,
    service: Rc<str>,
    entry: Option<Rc<str>>,
}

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
    parts: Vec<Part>,
    /// What the Collector had seen when it decided, if that was not everything.
    decided: Option<Box<Trace>>,
}

impl Trace {
    pub fn at_decision(&self) -> &Trace {
        self.decided.as_deref().unwrap_or(self)
    }

    fn include(&mut self, p: &Part) {
        if self.end == 0 || p.start < self.start {
            self.start = p.start;
        }
        self.end = self.end.max(p.end);
        self.error |= p.error;
        if !self.services.contains(&*p.service) {
            self.services.insert(p.service.to_string());
        }
        if let Some(name) = &p.entry {
            self.entries.insert((p.service.to_string(), name.to_string()));
        }
    }

    /// Spans are sent when they end, so end times stand in for arrival times.
    fn finish(&mut self) {
        let parts = std::mem::take(&mut self.parts);
        let first = parts.iter().map(|p| p.end).min().unwrap_or(0);
        let deadline = first.saturating_add(DECISION_WAIT_SECS * 1_000_000_000);
        if parts.iter().any(|p| p.end > deadline) {
            let mut seen = Trace::default();
            parts.iter().filter(|p| p.end <= deadline).for_each(|p| seen.include(p));
            self.decided = Some(Box::new(seen));
        }
    }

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
            let svc_rc: Rc<str> = svc.into();
            for s in rs.scope_spans.iter().flat_map(|s| &s.spans) {
                time.add(s.start_time_unix_nano);
                time.add(s.end_time_unix_nano);
                let bytes = s.encoded_len() as u64;
                let entry = s.parent_span_id.is_empty()
                    || s.kind == SpanKind::Server as i32
                    || s.kind == SpanKind::Consumer as i32;
                let part = Part {
                    start: s.start_time_unix_nano,
                    end: s.end_time_unix_nano,
                    error: s.status.as_ref().is_some_and(|st| st.code == StatusCode::Error as i32),
                    service: svc_rc.clone(),
                    entry: entry.then(|| s.name.as_str().into()),
                };
                let t = self.traces.entry(s.trace_id.clone()).or_default();
                t.include(&part);
                t.parts.push(part);
                t.spans += 1;
                t.bytes += bytes;
                let e = self.by_service.entry(svc.to_string()).or_default();
                e.0 += 1;
                e.1 += bytes;
            }
        }
    }

    pub fn finish(&mut self) {
        self.traces.values_mut().for_each(Trace::finish);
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
