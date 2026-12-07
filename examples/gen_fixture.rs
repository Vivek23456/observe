//! Writes a synthetic hour of telemetry with one incident: cargo run --example gen_fixture -- fixture
use serde_json::{Value, json};
use std::fs;
use std::path::Path;

pub const T0: u64 = 1_764_547_200_000_000_000; // 2025-12-01T00:00:00Z
/// Fails 45 seconds in, after the Collector has decided. In late.jsonl, not in captures/.
#[allow(dead_code)]
pub const LATE_TRACE: &str = "000000000000000000000000000001a7";
const SEC: u64 = 1_000_000_000;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        // splitmix64
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

fn attr(k: &str, v: &str) -> Value {
    json!({"key": k, "value": {"stringValue": v}})
}
fn resource(svc: &str) -> Value {
    json!({"attributes": [attr("service.name", svc)]})
}
fn lines(v: &[Value]) -> String {
    v.iter().map(|x| format!("{x}\n")).collect()
}

pub fn write(dir: &Path) {
    let mut r = Rng(7);
    for d in ["captures", "dashboards"] {
        fs::create_dir_all(dir.join(d)).unwrap();
    }

    // Traces: two busy routes, one rare one; payments slow and failing in minutes 40-45.
    let (mut traces, mut evidence, mut planted_id) = (Vec::new(), Vec::new(), String::new());
    for i in 0..6000u64 {
        let start = T0 + i * 3600 * SEC / 6000;
        let incident = (2400..2700).contains(&((start - T0) / SEC));
        let route = match i {
            i if i % 1000 == 500 => "GET /admin/export",
            i if i % 3 == 0 => "POST /checkout",
            _ => "GET /products",
        };
        let bad = incident && route == "POST /checkout";
        let ms = if bad { 4000 + r.below(1000) } else { 20 + r.below(80) };
        let planted = i == 1010; // in the second incident
        let error = if planted { true } else if bad { i % 2 == 0 } else { r.below(200) == 0 };
        let id = format!("{:016x}{:016x}", r.next(), r.next());
        if planted {
            planted_id = id.clone();
        }
        let (root, child) = (format!("{:016x}", r.next() | 1), format!("{:016x}", r.next() | 1));
        if bad && evidence.len() < 2 && (evidence.is_empty() == error) {
            evidence.push(id.clone()); // one failing, one merely slow
        }
        let span = |span: &str, parent: &str, name: &str, ms: u64| {
            json!({"traceId": id, "spanId": span, "parentSpanId": parent, "name": name, "kind": 2,
                   "startTimeUnixNano": start.to_string(), "endTimeUnixNano": (start + ms * 1_000_000).to_string(),
                   "status": if error { json!({"code": 2}) } else { json!({}) }})
        };
        let mut rs = vec![json!({"resource": resource("gateway"),
                                 "scopeSpans": [{"spans": [span(&root, "", route, ms)]}]})];
        if route == "POST /checkout" {
            rs.push(json!({"resource": resource("payments"),
                           "scopeSpans": [{"spans": [span(&child, &root, "Charge", ms - 5)]}]}));
        }
        traces.push(json!({"resourceSpans": rs}));
    }
    fs::write(dir.join("captures/traces.jsonl"), lines(&traces)).unwrap();

    let start = T0 + 610 * SEC;
    let late = |svc: &str, id: &str, parent: &str, name: &str, ms: u64, code: u32| {
        json!({"resource": resource(svc), "scopeSpans": [{"spans": [
            {"traceId": LATE_TRACE, "spanId": id, "parentSpanId": parent, "name": name, "kind": 2,
             "startTimeUnixNano": start.to_string(), "endTimeUnixNano": (start + ms * 1_000_000).to_string(),
             "status": {"code": code}}]}]})
    };
    let late = json!({"resourceSpans": [
        late("payments", "00000000000000b2", "00000000000000b1", "Charge", 10, 0),
        late("gateway", "00000000000000b1", "", "POST /checkout", 45_000, 2)]});
    fs::write(dir.join("late.jsonl"), lines(&[late])).unwrap();

    // Logs: a chatty cache line, a severity-less line, and a low-severity clue seen only in the incident.
    let mut logs = Vec::new();
    for s in 0..3600u64 {
        let t = |n: u64| (T0 + s * SEC + n).to_string();
        let log = |n: u64, sev: u32, body: String| json!({"timeUnixNano": t(n), "severityNumber": sev, "body": {"stringValue": body}});
        let mut gw: Vec<_> = (0..8)
            .map(|n| log(n, 9, format!("cache hit for key=${{item:{}}} \"ok\" [shard {}]", r.below(99999), r.below(16))))
            .collect();
        gw.push(log(8, 13, format!("cache hit for key=${{item:{}}} \"ok\" [shard 1]", r.below(99999))));
        if s == 3030 {
            gw.push(log(12, 13, "disk almost full".into()));
        }
        if s % 60 == 0 {
            gw.push(log(9, 9, "config reloaded from disk".into()));
            gw.push(log(10, 0, "line without any severity".into()));
        }
        logs.push(json!({"resourceLogs": [{"resource": resource("gateway"), "scopeLogs": [{"logRecords": gw}]}]}));
        if (2400..2700).contains(&s) && s % 20 == 0 {
            logs.push(json!({"resourceLogs": [{"resource": resource("payments"), "scopeLogs": [{"logRecords":
                [log(11, 9, format!("connection pool exhausted, waiting {}ms", r.below(5000)))]}]}]}));
        }
    }
    fs::write(dir.join("captures/logs.jsonl"), lines(&logs)).unwrap();

    // Metrics: two in use, two not, one of those with a very wide label.
    let mut metrics = Vec::new();
    for s in (0..3600u64).step_by(300) {
        let time = (T0 + s * SEC).to_string();
        let point = |k: &str, v: String| json!({"timeUnixNano": time, "asDouble": 1.0, "attributes": [attr(k, &v)]});
        let wide: Vec<_> = (0..500).map(|u| point("user_id", u.to_string())).collect();
        metrics.push(json!({"resourceMetrics": [{"resource": resource("payments"), "scopeMetrics": [{"metrics": [
            {"name": "http.server.duration", "unit": "s", "histogram": {"aggregationTemporality": 2, "dataPoints": [
                {"timeUnixNano": time, "count": "2", "sum": 1.0, "bucketCounts": ["1", "1", "0"], "explicitBounds": [0.1, 1.0],
                 "attributes": [attr("route", "Charge")]}]}},
            {"name": "db.pool.active", "gauge": {"dataPoints": [point("pool", "main".into())]}},
            {"name": "debug.user.events", "gauge": {"dataPoints": wide}},
            {"name": "legacy.ticks", "sum": {"aggregationTemporality": 2, "isMonotonic": true, "dataPoints": [point("x", "y".into())]}},
        ]}]}]}));
    }
    fs::write(dir.join("captures/metrics.jsonl"), lines(&metrics)).unwrap();

    let dash = json!({"panels": [{"targets": [
        {"expr": "histogram_quantile(0.99, sum by (le) (rate(http_server_duration_seconds_bucket{job=\"$job\"}[$__rate_interval])))"}]}]});
    fs::write(dir.join("dashboards/service.json"), dash.to_string()).unwrap();
    fs::write(
        dir.join("dashboards/alerts.yaml"),
        "groups:\n- name: db\n  rules:\n  - alert: PoolFull\n    expr: db_pool_active > 90\n",
    )
    .unwrap();
    fs::write(
        dir.join("incidents.yaml"),
        format!(
            "- id: payments-pool\n  start: 2025-12-01T00:40:00Z\n  end: 2025-12-01T00:45:00Z\n  services: [payments]\n  \
             evidence:\n    traces: ['{}', '{}']\n    logs: ['connection pool exhausted']\n    metrics: [db.pool.active]\n\
             - id: product-errors\n  start: 2025-12-01T00:10:00Z\n  end: 2025-12-01T00:12:00Z\n  services: [gateway]\n  \
             evidence:\n    traces: ['{planted_id}']\n\
             - id: disk-full\n  start: 2025-12-01T00:50:00Z\n  end: 2025-12-01T00:52:00Z\n  services: [gateway]\n  \
             evidence:\n    logs: ['disk almost full']\n    metrics: [http.server.duration]\n",
            evidence[0], evidence[1]
        ),
    )
    .unwrap();
    fs::write(
        dir.join("observe.toml"),
        "captures = [\"captures/*.jsonl\"]\nusage_dir = \"dashboards\"\nincidents = \"incidents.yaml\"\n\n\
         # Example prices; replace with your own.\n[prices]\nlogs_per_gb = 0.5\ntraces_per_gb = 0.3\nper_1k_series_month = 8.0\n",
    )
    .unwrap();
}

#[allow(dead_code)]
fn main() {
    let dir = std::env::args().nth(1).unwrap_or_else(|| "fixture".into());
    write(Path::new(&dir));
    println!("wrote {dir}");
}
