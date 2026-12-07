# observe

Finds telemetry you pay for but do not need, proposes cuts, and tests them against your past incidents before you deploy them. It works offline on captured data and outputs an OpenTelemetry Collector config.

## Try it

```sh
cargo build --release
cargo run --release --example gen_fixture -- fixture   # synthetic data with one incident
cd fixture
../target/release/observe analyze
../target/release/observe generate    # writes policy.yaml and collector.yaml
../target/release/observe replay
```

## Use your own data

1. **Capture** unsampled telemetry by adding this to your Collector, ideally for a day or more, including an incident:
   ```yaml
   exporters:
     file: {path: /var/capture/otlp.jsonl}
   ```
   Add `file` to your traces, logs and metrics pipelines. Captures contain raw log text, so treat them as sensitive.
2. **Write `observe.toml`** (paths are relative to it):
   ```toml
   captures = ["capture/*.jsonl"]
   usage_dir = "dashboards"       # Grafana JSON and Prometheus rules; without it no metric is dropped
   incidents = "incidents.yaml"

   [prices]                       # from your bill; unset means free
   logs_per_gb = 0.5
   traces_per_gb = 0.3
   per_million_spans = 0.0
   per_1k_series_month = 8.0
   ```
   `[tuning]` is optional; its settings and defaults are in `src/config.rs`.
3. **Write `incidents.yaml`**, listing what responders actually used:
   ```yaml
   - id: payments-pool
     start: 2025-12-01T00:40:00Z
     end: 2025-12-01T00:45:00Z
     services: [payments]         # optional
     evidence:
       traces: [0af7651916cd43dd8448eb211c80319c]
       logs: ["connection pool exhausted"]
       metrics: [db.pool.active]  # OTLP name
   ```
4. Run `generate`, review `policy.yaml`, then `replay`. After editing the policy, run `render` to rebuild `collector.yaml`.

`replay` exit codes: 0 pass, 1 evidence lost, 2 error, 3 unverified.

## Before deploying

- **Route whole traces to one Collector.** Tail sampling decides per trace. With several Collectors, put a layer in front using the `loadbalancing` exporter keyed on trace ID.
- **Set `OBSERVE_BACKEND_ENDPOINT`**, and add any authentication and TLS settings your backend needs.
- **Consider `--archive`** (`/path` or `s3://bucket/prefix`) to keep a full cheap copy while you build trust.

## Limits

- A pass covers only the incidents you supplied.
- A metric counts as unused if no supplied dashboard or rule names it. Ad hoc queries, SLO tools and autoscalers are invisible unless you include their files.
- Wide metric labels are reported but not removed: doing that to cumulative metrics can produce wrong values.
- Sizes are OTLP protobuf bytes, so your vendor's bill may differ. Savings exclude the cost of added span metrics and any archive.
- Trace summaries are held in memory.

## Tests

```sh
cargo test
cargo build --release && python3 scripts/verify_collector.py   # compares the simulator with a real Collector in Docker
```
# observe
