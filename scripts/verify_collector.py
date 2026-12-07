#!/usr/bin/env python3
"""Check generated configs, and the replay simulator, against a real Collector.

Needs Docker and a built ./target/release/observe. Uses a temporary directory.
"""
import json, os, subprocess, sys, tempfile, time, urllib.request
from pathlib import Path

IMAGE = "otel/opentelemetry-collector-contrib:0.140.0"
ROOT = Path(__file__).resolve().parent.parent
OBSERVE = ROOT / "target/release/observe"

OVERLAY = {
    "receivers": {"otlpjsonfile": {"include": ["/in/*.jsonl"], "start_at": "beginning", "include_file_name": False}},
    "processors": {"tail_sampling": {"decision_wait": "5s"}},
    "exporters": {f"file/{s}": {"path": f"/out/{s}.jsonl"} for s in ("traces", "logs", "metrics", "spanmetrics")},
    "service": {"pipelines": {
        "traces/spanmetrics": {"receivers": ["otlpjsonfile"]},
        "metrics/spanmetrics": {"exporters": ["file/spanmetrics"]},
        **{s: {"receivers": ["otlpjsonfile"], "exporters": [f"file/{s}"]} for s in ("traces", "logs", "metrics")},
    }},
}


def docker(args, mounts):
    vols = [x for m in mounts for x in ("-v", m)]
    return ["docker", "run", "--rm", "--user", f"{os.getuid()}:{os.getgid()}",
            "-e", "OBSERVE_BACKEND_ENDPOINT=localhost:4317", "-e", "AWS_REGION=us-east-1", *vols, IMAGE, *args]


def validate(d):
    subprocess.run(docker(["validate", "--config", "/w/collector.yaml"], [f"{d}:/w:ro"]), check=True)


def records(path):
    return [json.loads(l) for l in path.read_text().splitlines()] if path.exists() else []


def run_collector(d, name):
    out = d / f"out-{name}"
    out.mkdir()
    (d / "overlay.yaml").write_text(json.dumps(OVERLAY))
    cname = f"observe-verify-{os.getpid()}-{name}"
    cmd = docker(["--config", "/w/collector.yaml", "--config", "/w/overlay.yaml"],
                 [f"{d}:/w:ro", f"{d}/captures:/in:ro", f"{out}:/out"])
    cmd[3:3] = ["--name", cname]
    with open(d / f"{name}.log", "w") as log:
        p = subprocess.Popen(cmd, stdout=log, stderr=log)
        time.sleep(25)  # read everything, then pass the 5s tail-sampling wait
        early_exit = p.poll()
        subprocess.run(["docker", "stop", "-t", "15", cname], capture_output=True)
        p.wait()
    text = (d / f"{name}.log").read_text()
    if early_exit is not None or "\terror\t" in text:
        sys.exit(f"Collector problem:\n{text[-3000:]}")
    spans = [s for b in records(out / "traces.jsonl") for r in b["resourceSpans"]
             for ss in r["scopeSpans"] for s in ss["spans"]]
    logs = [l for b in records(out / "logs.jsonl") for r in b["resourceLogs"]
            for sl in r["scopeLogs"] for l in sl["logRecords"]]
    metrics = {m["name"] for b in records(out / "metrics.jsonl") for r in b["resourceMetrics"]
               for sm in r["scopeMetrics"] for m in sm["metrics"]}
    leftover = any(a["key"].startswith("observe.") for l in logs for a in l.get("attributes", []))
    assert not leftover, "marker attributes were left on log lines"
    assert (out / "spanmetrics.jsonl").exists(), "no span metrics"
    return len(spans), len(logs), metrics


def late_errors(d):
    """Send a trace whose error arrives after the decision, and one whose error arrives before."""
    out = d / "out-late"
    out.mkdir()
    overlay = json.loads(json.dumps(OVERLAY))
    for p in overlay["service"]["pipelines"].values():
        if "receivers" in p:
            p["receivers"] = ["otlp"]
    (d / "overlay.yaml").write_text(json.dumps(overlay))
    cname = f"observe-verify-{os.getpid()}-late"
    cmd = docker(["--config", "/w/collector.yaml", "--config", "/w/overlay.yaml"],
                 [f"{d}:/w:ro", f"{d}/captures:/in:ro", f"{out}:/out"])
    cmd[3:3] = ["--name", cname, "-p", "127.0.0.1:0:4318"]
    with open(d / "late.log", "w") as log:
        p = subprocess.Popen(cmd, stdout=log, stderr=log)
        try:
            time.sleep(5)
            port = subprocess.run(["docker", "port", cname, "4318"], check=True, capture_output=True, text=True).stdout
            url = f"http://{port.split()[0]}/v1/traces"
            batch = json.loads((d / "late.jsonl").read_text())

            def send(i, trace):  # the fixture's first part is the healthy child, the second the failing root
                part = json.loads(json.dumps(batch["resourceSpans"][i]))
                part["scopeSpans"][0]["spans"][0]["traceId"] = trace
                body = json.dumps({"resourceSpans": [part]}).encode()
                urllib.request.urlopen(urllib.request.Request(url, body, {"Content-Type": "application/json"}), timeout=5)

            late, early = "1" * 32, "2" * 32
            for i, trace in ((0, late), (0, early), (1, early)):
                send(i, trace)
            time.sleep(9)  # past the 5s wait
            send(1, late)
            time.sleep(9)
        finally:
            subprocess.run(["docker", "stop", "-t", "15", cname], capture_output=True)
            p.wait()
    spans = [s for b in records(out / "traces.jsonl") for r in b["resourceSpans"]
             for ss in r["scopeSpans"] for s in ss["spans"]]
    return {t: sum(s["traceId"] == t for s in spans) for t in (late, early)}.values()


def main():
    fails = 0

    def check(what, good):
        nonlocal fails
        print(("ok   " if good else "FAIL ") + what)
        fails += not good

    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        d.chmod(0o755)
        run = lambda *a: subprocess.run([OBSERVE, *a], cwd=d, check=True, capture_output=True, text=True).stdout
        subprocess.run(["cargo", "run", "-q", "--release", "--example", "gen_fixture", "--", str(d)], cwd=ROOT, check=True)
        for archive in ("/var/archive", "s3://bucket/prefix"):
            run("generate", "--force", "--archive", archive)
            validate(d)
        run("generate", "--force")
        validate(d)
        print("ok   generated configs are valid")

        names = {"http.server.duration", "db.pool.active"}
        for name in ("sampled", "exact"):
            if name == "exact":
                # With sampling rates at zero, every decision is rule-based and must match exactly.
                text = (d / "policy.yaml").read_text()
                lines = [l.split(":")[0] + ": 0.0" if l.strip().startswith(("baseline_percent:", "keep_percent:")) else l
                         for l in text.splitlines()]
                (d / "policy.yaml").write_text("\n".join(lines))
                run("render")
            sim = json.loads(run("replay", "--json"))["after"]
            spans, logs, metrics = run_collector(d, name)
            tol = 0.05 if name == "sampled" else 0.0
            for what, real, want in (("spans", spans, sim["spans"]), ("log lines", logs, sim["log_lines"])):
                check(f"{name}: {what}: Collector {real}, simulator {want:.1f}", abs(real - want) <= tol * want + 1e-6)
            check(f"{name}: metrics {sorted(metrics)}", metrics == names)
        # The policy still samples at zero, so only a rule can keep a trace.
        late, early = late_errors(d)
        check(f"late error: Collector keeps {late} of 2 spans, simulator expects 0", late == 0)
        check(f"early error: Collector keeps {early} of 2 spans, simulator expects 2", early == 2)
    sys.exit(fails > 0)


main()
