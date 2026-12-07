#!/usr/bin/env python3
"""Check how observe simulates Collector configs, against a real Collector.

Runs many small configs over one random data set. Needs Docker and ./target/release/observe.
"""
import json, os, random, subprocess, sys, tempfile, time
from pathlib import Path

IMAGE = "otel/opentelemetry-collector-contrib:0.140.0"
OBSERVE = Path(__file__).resolve().parent.parent / "target/release/observe"
T0 = 1_764_547_200_000_000_000
rng = random.Random(5)


def av(v):
    if isinstance(v, bool): return {"boolValue": v}
    if isinstance(v, int): return {"intValue": str(v)}
    if isinstance(v, float): return {"doubleValue": v}
    if isinstance(v, dict): return {"kvlistValue": {"values": attrs(v)}}
    return {"stringValue": v}


def attrs(d):
    return [{"key": k, "value": av(v)} for k, v in d.items() if v is not None]


def some(*choices):
    return rng.choice([None, *choices])


def data():
    hexid = lambda n: f"{rng.getrandbits(n * 4) | 1:0{n}x}"
    out = []
    for i in range(1500):
        tid, rows, parent = hexid(32), [], ""
        for j in range(rng.randint(1, 5)):
            sid = hexid(16)
            start = T0 + i * 10**6 + j * 10**6
            a = {"route": some("/health", "/cart", "/café", "/x y"), "code": some(200, 404, 500), "dur": some(0.5, 1.5),
                 "flag": some(True, False), "num_text": some("200"), "tier": some("gold")}
            span = {"traceId": tid, "spanId": sid, "parentSpanId": parent, "name": rng.choice(["GET /a", "POST /b", "job"]),
                    "kind": rng.randint(1, 5), "startTimeUnixNano": str(start),
                    "endTimeUnixNano": str(start + rng.choice([1, 10, 99, 100, 101, 500]) * 10**6), "attributes": attrs(a),
                    "status": {"code": rng.choice([0, 0, 0, 1, 2])}}
            rows.append({"resource": {"attributes": attrs({"service.name": rng.choice(["a", "b"]), "tier": some("silver")})},
                         "scopeSpans": [{"spans": [span]}]})
            parent = sid
        out.append({"resourceSpans": rows})
    for i in range(300):
        recs = []
        for j in range(10):
            body = rng.choice(["cache hit 12", "cache miss", "line\ntwo", "", {"k": "v"}, 5])
            r = {"timeUnixNano": str(T0 + i * 10**6), "severityNumber": rng.choice([0, 1, 5, 9, 10, 13, 17]),
                 "severityText": rng.choice(["", "INFO", "info"]), "body": av(body),
                 "attributes": attrs({"code": some(200, 500), "s": some("abc", "ABC", "12"), "ok": some(True, False), "prio": some(0, 30)})}
            if rng.random() < 0.5:
                r["traceId"], r["spanId"] = hexid(32), hexid(16)
            recs.append(r)
        out.append({"resourceLogs": [{"resource": {"attributes": attrs({"service.name": rng.choice(["a", "b"])})},
                                      "scopeLogs": [{"logRecords": recs}]}]})
    metric = lambda n: {"name": n, "unit": "1", "gauge": {"dataPoints": [{"timeUnixNano": str(T0), "asDouble": 1.0}]}}
    out.append({"resourceMetrics": [{"resource": {"attributes": attrs({"service.name": "a"})}, "scopeMetrics": [
        {"metrics": [metric(n) for n in ("app.a", "app.b", "system.cpu", "x")]}]}]})
    return out


def tail(*policies):
    return {"tail_sampling": {"decision_wait": "5s", "policies": [dict(p, name=f"p{i}") for i, p in enumerate(policies)]}}


def pol(ty, **cfg):
    return {"type": ty, ty: cfg}


def sub(ty, **cfg):
    return dict(pol(ty, **cfg), name=ty)


def flt(signal, *conds):
    return {"filter": {"error_mode": "ignore", signal: {{"traces": "span", "logs": "log_record", "metrics": "metric"}[signal]: list(conds)}}}


ERR = pol("status_code", status_codes=["ERROR"])
CASES = {
    "traces": {
        "errors": [tail(ERR)],
        "ok_unset": [tail(pol("status_code", status_codes=["OK", "UNSET"]))],
        "latency": [tail(pol("latency", threshold_ms=101))],
        "latency_band": [tail(pol("latency", threshold_ms=99, upper_threshold_ms=101))],
        "span_count": [tail(pol("span_count", min_spans=3))],
        "span_band": [tail(pol("span_count", min_spans=2, max_spans=3))],
        "string": [tail(pol("string_attribute", key="route", values=["/cart", "/x y"]))],
        "string_resource": [tail(pol("string_attribute", key="tier", values=["silver"]))],
        "string_regex": [tail(pol("string_attribute", key="route", values=["^/c\\w+$"], enabled_regex_matching=True))],
        "string_on_int": [tail(pol("string_attribute", key="code", values=["200"]))],
        "number": [tail(pol("numeric_attribute", key="code", min_value=404, max_value=500))],
        "number_on_double": [tail(pol("numeric_attribute", key="dur", min_value=1, max_value=2))],
        "number_on_text": [tail(pol("numeric_attribute", key="num_text", min_value=1, max_value=999))],
        "boolean": [tail(pol("boolean_attribute", key="flag", value=True))],
        "boolean_false": [tail(pol("boolean_attribute", key="flag", value=False))],
        "and": [tail(pol("and", and_sub_policy=[sub("status_code", status_codes=["ERROR"]), sub("latency", threshold_ms=100)]))],
        "or": [tail(ERR, pol("latency", threshold_ms=400))],
        "drop": [tail(pol("always_sample"), pol("drop", drop_sub_policy=[sub("string_attribute", key="route", values=["/health"])]))],
        "ottl": [tail(pol("ottl_condition", error_mode="ignore", span=['attributes["code"] >= 500 and name != "job"']))],
        "ottl_root": [tail(pol("ottl_condition", error_mode="ignore", span=['IsRootSpan() and span.kind == SPAN_KIND_SERVER']))],
        "ottl_nil": [tail(pol("ottl_condition", error_mode="ignore", span=['attributes["code"] == nil and attributes["route"] != nil']))],
        "invert": [tail(pol("string_attribute", key="route", values=["/cart"], invert_match=True))],
        "rate": [tail(ERR, pol("rate_limiting", spans_per_second=50))],
        "filter": [flt("traces", 'attributes["route"] == "/health"', 'status.code == STATUS_CODE_OK')],
        "filter_resource": [flt("traces", 'resource.attributes["service.name"] == "a" and not IsMatch(name, "^(GET|POST)")')],
        "filter_tail": [flt("traces", 'kind == SPAN_KIND_CLIENT'), tail(ERR)],
        "tail_filter": [tail(ERR), flt("traces", 'kind == SPAN_KIND_CLIENT')],
        "percent": [tail(pol("probabilistic", sampling_percentage=30))],
        "sampler": [{"probabilistic_sampler": {"sampling_percentage": 30}}],
        "transform_tail": [{"transform": {"trace_statements": ['set(span.attributes["code"], 500)']}},
                           tail(pol("numeric_attribute", key="code", min_value=500, max_value=500))],
    },
    "logs": {
        "severity": [flt("logs", "severity_number < SEVERITY_NUMBER_WARN")],
        "severity_text": [flt("logs", 'severity_text == "INFO"')],
        "body": [flt("logs", 'IsMatch(body, "^cache hit \\\\d+$")')],
        "body_equal": [flt("logs", 'body == "cache miss"')],
        "body_string": [flt("logs", "IsString(body)")],
        "nil_equal": [flt("logs", 'attributes["s"] == nil')],
        "nil_unequal": [flt("logs", 'attributes["s"] != "abc"')],
        "nil_less": [flt("logs", 'attributes["code"] < 300')],
        "nil_at_most": [flt("logs", 'attributes["code"] <= 200')],
        "nil_match": [flt("logs", 'IsMatch(attributes["s"], "b")')],
        "int_match": [flt("logs", 'IsMatch(attributes["code"], "^5")')],
        "types_differ": [flt("logs", 'attributes["code"] == "200"')],
        "types_order": [flt("logs", 'attributes["s"] > 5')],
        "text_order": [flt("logs", 'attributes["s"] >= "ABC"')],
        "bool": [flt("logs", 'attributes["ok"] == true')],
        "precedence": [flt("logs", 'severity_number == 9 or severity_number == 10 and attributes["ok"] == true')],
        "not": [flt("logs", 'not (attributes["ok"] == true or severity_number > 9)')],
        "unknown_function": [flt("logs", 'Len(attributes["s"]) == 3')],
        "set_then_filter": [{"transform": {"error_mode": "ignore", "log_statements": ['set(log.attributes["m"], 1) where log.severity_number == 9']}},
                            flt("logs", 'attributes["m"] == 1')],
        "change_then_filter": [{"attributes": {"actions": [{"key": "s", "value": "zzz", "action": "upsert"}]}}, flt("logs", 'attributes["s"] == "abc"')],
        "sampler": [{"probabilistic_sampler": {"sampling_percentage": 40}}],
        "sampler_open": [{"probabilistic_sampler": {"sampling_percentage": 40, "fail_closed": False}}],
        "sampler_all": [{"probabilistic_sampler": {"sampling_percentage": 100}}],
        "sampler_priority": [{"probabilistic_sampler": {"sampling_percentage": 60, "sampling_priority": "prio"}}],
        "sampler_record": [{"probabilistic_sampler": {"sampling_percentage": 100, "attribute_source": "record", "from_attribute": "s"}}],
    },
    "metrics": {
        "name": [flt("metrics", 'name == "x"')],
        "name_match": [flt("metrics", 'IsMatch(name, "^app\\\\.")')],
        "exclude": [{"filter": {"metrics": {"exclude": {"match_type": "regexp", "metric_names": ["app"]}}}}],
        "include": [{"filter": {"metrics": {"include": {"match_type": "strict", "metric_names": ["x", "app.a"]}}}}],
    },
}
SAMPLED = {"percent", "sampler", "sampler_open", "sampler_priority"}


def count(path, signal):
    top, scope, leaf = {"traces": ("resourceSpans", "scopeSpans", "spans"), "logs": ("resourceLogs", "scopeLogs", "logRecords"),
                        "metrics": ("resourceMetrics", "scopeMetrics", "metrics")}[signal]
    if not path.exists():
        return 0
    return sum(len(s.get(leaf, [])) for l in path.read_text().splitlines() for r in json.loads(l)[top] for s in r[scope])


def main():
    fails = wide = total = 0
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        (d / "out").mkdir(); (d / "in").mkdir()
        (d / "in/data.jsonl").write_text("".join(json.dumps(x) + "\n" for x in data()))
        (d / "observe.toml").write_text('captures = ["in/data.jsonl"]\n')
        big = {"receivers": {"otlpjsonfile": {"include": ["/in/*.jsonl"], "start_at": "beginning", "include_file_name": False}},
               "processors": {}, "exporters": {}, "service": {"telemetry": {"metrics": {"level": "none"}}, "pipelines": {}}}
        for signal, cases in CASES.items():
            for name, procs in cases.items():
                names = []
                for i, p in enumerate(procs):
                    (ty, cfg), = p.items()
                    names.append(f"{ty}/{signal}_{name}_{i}")
                    big["processors"][names[-1]] = cfg
                big["exporters"][f"file/{signal}_{name}"] = {"path": f"/out/{signal}_{name}.jsonl"}
                big["service"]["pipelines"][f"{signal}/{name}"] = {
                    "receivers": ["otlpjsonfile"], "processors": names, "exporters": [f"file/{signal}_{name}"]}
        (d / "c.yaml").write_text(json.dumps(big))
        cname = f"observe-verify-{os.getpid()}"
        cmd = ["docker", "run", "--rm", "--name", cname, "--user", f"{os.getuid()}:{os.getgid()}", "-v", f"{d}/in:/in:ro",
               "-v", f"{d}/out:/out", "-v", f"{d}/c.yaml:/c.yaml:ro", IMAGE, "--config", "/c.yaml"]
        with open(d / "log", "w") as log:
            p = subprocess.Popen(cmd, stdout=log, stderr=log)
            time.sleep(25)
            early = p.poll()
            subprocess.run(["docker", "stop", "-t", "20", cname], capture_output=True)
            p.wait()
        if early is not None:
            sys.exit((d / "log").read_text()[-3000:])
        for signal, cases in CASES.items():
            for name in cases:
                # Each case is one pipeline of the same file.
                r = subprocess.run([OBSERVE, "check", "--json", "-p", "c.yaml", "--pipeline", f"{signal}/{name}"],
                                   cwd=d, capture_output=True, text=True)
                if not r.stdout:
                    sys.exit(r.stderr)
                r = json.loads(r.stdout)
                field = {"traces": "spans", "logs": "log_lines", "metrics": "series"}[signal]
                lo, hi = r["after_min"][field], r["after"][field]
                real = count(d / f"out/{signal}_{name}.jsonl", signal)
                slack = 0.1 * hi if name in SAMPLED else 0.5
                good = lo - slack <= real <= hi + slack
                total += 1
                fails += not good
                wide += hi - lo > 0.5
                want = f"{lo:.0f}" if hi - lo < 0.5 else f"{lo:.0f} to {hi:.0f}"
                print(f"{'ok  ' if good else 'FAIL'} {signal}/{name}: Collector {real}, observe {want}")
    print(f"{total} cases, {fails} wrong, {wide} given as a range")
    sys.exit(fails > 0)


main()
