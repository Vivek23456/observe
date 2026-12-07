# observe

Tests telemetry cost-saving policies against your past incidents before you deploy them.

Sampling and filtering cut observability bills, but can throw away what explains the next outage. `observe` replays a policy over captured OpenTelemetry data, reports what it saves and which incident evidence it would have lost, and writes the Collector config. It works offline and is not a sampling engine: the OpenTelemetry Collector does the sampling.

## Try it

```sh
cargo build --release
cargo run --release --example gen_fixture -- fixture   # synthetic data with one incident
cd fixture
../target/release/observe analyze
../target/release/observe optimize --reduce 40   # writes policy.yaml and collector.yaml
../target/release/observe check
../target/release/observe explain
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
4. Run `optimize --reduce 40`, review `policy.yaml`, then `check`. After editing the policy, run `render` to rebuild `collector.yaml`.

## Commands

| Command | Does | Exits 1 when |
|---|---|---|
| `analyze` | Ranks telemetry by cost | |
| `generate` | Proposes a policy from `[tuning]` | |
| `optimize --reduce 40` | Finds the mildest policy that cuts cost by 40% without losing evidence | Target not reachable |
| `compare [BASE] CANDIDATE` | Compares two policies, or one against keeping everything | Candidate loses evidence |
| `check` (or `replay`) | Tests a policy against incidents and limits | Evidence lost or limit missed |
| `explain` | Says what each rule cuts, saves and endangers | |
| `render` | Rebuilds `collector.yaml` from an edited policy | |

Other exit codes: 0 success, 2 error, 3 unverified. For `optimize`, 3 means the policy was written but not independently proven.

### Why `optimize` reports held-out evidence

It removes any rule that loses evidence, so it always passes the incidents it was given. That alone proves little. With three or more incidents, it also tunes on all but one, tests on that one, and repeats. Trust that column more.

## Run it in CI

Optional limits in `observe.toml`:

```toml
[limits]
min_evidence_percent = 100    # the default
min_reduction_percent = 30
```

Keep captures in private storage, not in the repository:

```yaml
- run: ./fetch-captures.sh    # yours: download captures from private storage
- run: observe compare deployed-policy.yaml policy.yaml
- run: observe check
```

## Before deploying

- **Route whole traces to one Collector.** Tail sampling decides per trace. With several Collectors, put a layer in front using the `loadbalancing` exporter keyed on trace ID.
- **Set `OBSERVE_BACKEND_ENDPOINT`**, and add any authentication and TLS settings your backend needs.
- **Consider `--archive`** (`/path` or `s3://bucket/prefix`) to keep a full cheap copy while you build trust.

## Limits

- Results cover only the incidents you supplied. They do not guarantee future ones.
- `compare` reads `observe` policies, not existing Collector configs.
- A metric counts as unused if no supplied dashboard or rule names it. Ad hoc queries, SLO tools and autoscalers are invisible unless you include their files.
- Wide metric labels are reported but not removed: doing that to cumulative metrics can produce wrong values.
- Sizes are OTLP protobuf bytes, so your vendor's bill may differ. Savings exclude the cost of added span metrics and any archive.
- Trace summaries are held in memory.
- The Collector decides on a trace 30 seconds after its first span arrives. `check` models this using span end times, so network and batching delays are not included.

## Tests

```sh
cargo test
cargo build --release && python3 scripts/verify_collector.py   # compares the simulator with a real Collector in Docker
```
# observe
