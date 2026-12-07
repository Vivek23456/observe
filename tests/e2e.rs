#[path = "../examples/gen_fixture.rs"]
mod gen_fixture;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn fixture(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = fs::remove_dir_all(&dir);
    gen_fixture::write(&dir);
    dir
}

fn observe(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_observe")).args(args).current_dir(dir).output().unwrap()
}

fn ok(o: Output) -> String {
    assert!(o.status.success(), "{}\n{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
    String::from_utf8(o.stdout).unwrap()
}

fn policy(dir: &Path) -> serde_json::Value {
    serde_yaml_ng::from_str(&fs::read_to_string(dir.join("policy.yaml")).unwrap()).unwrap()
}

fn save(dir: &Path, p: &serde_json::Value) {
    fs::write(dir.join("policy.yaml"), p.to_string()).unwrap();
}

#[test]
fn finds_waste_and_keeps_incident_evidence() {
    let d = fixture("main");
    let report = ok(observe(&d, &["analyze"]));
    assert!(report.contains("cache hit for"), "{report}");
    assert!(report.contains("user_id (500 values)"), "{report}");
    ok(observe(&d, &["generate"]));

    let p = policy(&d);
    let dropped: Vec<_> = p["metrics"].as_array().unwrap().iter().map(|m| m["drop"].as_str().unwrap()).collect();
    assert_eq!(dropped, ["debug.user.events", "legacy.ticks"]);
    let logs = p["logs"].as_array().unwrap();
    assert_eq!(logs.len(), 1);
    assert!(logs[0]["reason"].as_str().unwrap().contains("cache hit"));
    let routes = p["traces"]["common_routes"].to_string();
    assert!(routes.contains("GET /products") && !routes.contains("/admin/export"), "{routes}");

    let r: serde_json::Value = serde_json::from_str(&ok(observe(&d, &["replay", "--json"]))).unwrap();
    assert_eq!(r["verdict"], "pass");
    // Two traces, a metric, a log, and the pattern never seen before the incident.
    assert_eq!(r["incidents"][0]["checks"].as_array().unwrap().len(), 5);
    assert!(r["after"]["log_lines"].as_f64().unwrap() < 0.3 * r["before"]["log_lines"].as_f64().unwrap());
    assert!(r["after"]["spans"].as_f64().unwrap() < 0.3 * r["before"]["spans"].as_f64().unwrap());
    assert!(r["cost_after"].as_f64() < r["cost_before"].as_f64());
}

#[test]
fn replay_rejects_aggressive_policies() {
    let d = fixture("aggressive");
    ok(observe(&d, &["generate"]));
    let good = policy(&d);
    let rule = |percent: f64| {
        serde_json::json!({"reason": "", "service": "payments", "regex": ".*", "keep_percent": percent})
    };

    let mut p = good.clone();
    p["logs"].as_array_mut().unwrap().push(rule(0.0));
    save(&d, &p);
    assert_eq!(observe(&d, &["replay"]).status.code(), Some(1), "logs");

    // 15 lines at 10% are not reliably seen.
    let mut p = good.clone();
    p["logs"].as_array_mut().unwrap().push(rule(10.0));
    save(&d, &p);
    assert_eq!(observe(&d, &["replay"]).status.code(), Some(1), "sampled logs");

    let mut p = good.clone();
    p["metrics"].as_array_mut().unwrap().push(serde_json::json!({"reason": "", "drop": "db.pool.active"}));
    save(&d, &p);
    assert_eq!(observe(&d, &["replay"]).status.code(), Some(1), "metrics");

    let mut p = good.clone();
    p["traces"]["slow"] = serde_json::json!([]);
    save(&d, &p);
    assert_eq!(observe(&d, &["replay"]).status.code(), Some(1), "slow traces");
}

#[test]
fn untested_is_not_a_pass() {
    let d = fixture("untested");
    ok(observe(&d, &["generate"]));
    let toml = fs::read_to_string(d.join("observe.toml")).unwrap();
    fs::write(d.join("observe.toml"), toml.replace("incidents = \"incidents.yaml\"\n", "")).unwrap();
    assert_eq!(observe(&d, &["replay"]).status.code(), Some(3));

    fs::write(d.join("observe.toml"), toml).unwrap();
    let inc = fs::read_to_string(d.join("incidents.yaml")).unwrap();
    fs::write(d.join("incidents.yaml"), inc.replace("db.pool.active", "no.such.metric")).unwrap();
    assert_eq!(observe(&d, &["replay"]).status.code(), Some(3));
}

#[test]
fn without_dashboards_no_metric_is_dropped() {
    let d = fixture("nodash");
    let toml = fs::read_to_string(d.join("observe.toml")).unwrap();
    fs::write(d.join("observe.toml"), toml.replace("usage_dir = \"dashboards\"\n", "")).unwrap();
    ok(observe(&d, &["generate"]));
    assert!(policy(&d)["metrics"].as_array().unwrap().is_empty());
}

#[test]
fn generate_does_not_overwrite_edits() {
    let d = fixture("overwrite");
    ok(observe(&d, &["generate"]));
    fs::write(d.join("policy.yaml"), "edited").unwrap();
    assert_eq!(observe(&d, &["generate"]).status.code(), Some(2));
    assert_eq!(fs::read_to_string(d.join("policy.yaml")).unwrap(), "edited");
    ok(observe(&d, &["generate", "--force"]));
}

fn edit(dir: &Path, file: &str, from: &str, to: &str) {
    let text = fs::read_to_string(dir.join(file)).unwrap();
    assert!(text.contains(from), "{file} has no {from:?}");
    fs::write(dir.join(file), text.replace(from, to)).unwrap();
}

fn out(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr)
}

/// Makes ordinary sampled lines the evidence, so that only removing the rule keeps them.
fn make_noise_evidence(d: &Path) {
    let text = fs::read_to_string(d.join("captures/logs.jsonl")).unwrap();
    let line = text.lines().nth(3050).unwrap(); // inside the disk-full incident
    let v: serde_json::Value = serde_json::from_str(line).unwrap();
    let body = v["resourceLogs"][0]["scopeLogs"][0]["logRecords"][0]["body"]["stringValue"].as_str().unwrap();
    let id = body.split_once("item:").unwrap().1.split('}').next().unwrap();
    edit(d, "incidents.yaml", "disk almost full", &format!("item:{id}}}"));
}

#[test]
fn error_after_the_decision_is_not_kept() {
    let d = fixture("late");
    ok(observe(&d, &["generate"]));
    edit(&d, "observe.toml", "captures = [", "captures = [\"late.jsonl\", ");
    edit(&d, "incidents.yaml", "evidence:\n    traces: ['", &format!("evidence:\n    traces: ['{}', '", gen_fixture::LATE_TRACE));
    let o = observe(&d, &["check"]);
    assert_eq!(o.status.code(), Some(1));
    let line = out(&o).lines().find(|l| l.contains(gen_fixture::LATE_TRACE)).unwrap().to_string();
    assert!(line.contains("LOST") && out(&o).contains("cut by trace sampling"), "{}", out(&o));

    // The same trace, failing ten seconds in, is kept.
    edit(&d, "late.jsonl", &(gen_fixture::T0 + 655_000_000_000).to_string(), &(gen_fixture::T0 + 620_000_000_000).to_string());
    ok(observe(&d, &["check"]));
}

#[test]
fn optimize_reaches_a_target_or_writes_nothing() {
    let d = fixture("optimize");
    let o = observe(&d, &["optimize", "--reduce", "40%"]);
    assert_eq!(o.status.code(), Some(0), "{}", out(&o));
    assert!(out(&o).contains("| 50% (chosen) |") && out(&o).contains("Independently tested"), "{}", out(&o));
    ok(observe(&d, &["check"]));

    let d = fixture("unreachable");
    let o = observe(&d, &["optimize", "--reduce", "99.9"]);
    assert_eq!(o.status.code(), Some(1), "{}", out(&o));
    assert!(!d.join("policy.yaml").exists() && !d.join("collector.yaml").exists());

    edit(&d, "observe.toml", "[prices]", "[tuning]\n[prices]");
    let toml = fs::read_to_string(d.join("observe.toml")).unwrap();
    fs::write(d.join("observe.toml"), toml.split("# Example").next().unwrap()).unwrap();
    assert_eq!(observe(&d, &["optimize", "--reduce", "10"]).status.code(), Some(2), "no prices");
}

#[test]
fn held_out_test_exposes_tuning() {
    let d = fixture("heldout");
    make_noise_evidence(&d);
    let o = observe(&d, &["optimize", "--reduce", "40"]);
    assert_eq!(o.status.code(), Some(3), "{}", out(&o));
    assert!(out(&o).contains("lost evidence in 1 of 3"), "{}", out(&o));
    assert!(out(&o).contains("Removed, because it lost evidence: log rule 1"), "{}", out(&o));
    // It does pass the incidents it was tuned on, which is why that is not enough.
    ok(observe(&d, &["check"]));
}

#[test]
fn too_few_incidents_is_not_independent() {
    let d = fixture("few");
    let inc = fs::read_to_string(d.join("incidents.yaml")).unwrap();
    fs::write(d.join("incidents.yaml"), inc.split("- id: disk-full").next().unwrap()).unwrap();
    let o = observe(&d, &["optimize", "--reduce", "40"]);
    assert_eq!(o.status.code(), Some(3));
    assert!(out(&o).contains("Not independently tested"), "{}", out(&o));
}

#[test]
fn compare_flags_regressions() {
    let d = fixture("compare");
    ok(observe(&d, &["generate"]));
    fs::copy(d.join("policy.yaml"), d.join("base.yaml")).unwrap();
    ok(observe(&d, &["compare", "policy.yaml"]));
    let mut p = policy(&d);
    p["metrics"].as_array_mut().unwrap().push(serde_json::json!({"reason": "", "drop": "db.pool.active"}));
    save(&d, &p);
    let o = observe(&d, &["compare", "base.yaml", "policy.yaml"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(out(&o).contains("metric db.pool.active, cut by metric drop db.pool.active"), "{}", out(&o));
    let o = observe(&d, &["compare", "policy.yaml", "base.yaml"]);
    assert_eq!(o.status.code(), Some(0));
    assert!(out(&o).contains("Evidence the candidate recovers"));
}

#[test]
fn check_enforces_limits() {
    let d = fixture("limits");
    ok(observe(&d, &["generate"]));
    let limit = |l: &str| {
        let toml = fs::read_to_string(d.join("observe.toml")).unwrap();
        fs::write(d.join("observe.toml"), format!("{}[limits]\n{l}\n", toml.split("[limits]").next().unwrap())).unwrap();
    };
    limit("min_reduction_percent = 50");
    ok(observe(&d, &["check"]));
    limit("min_reduction_percent = 99.9");
    assert_eq!(observe(&d, &["check"]).status.code(), Some(1));

    // A tolerated loss passes, but is still reported.
    let mut p = policy(&d);
    p["metrics"].as_array_mut().unwrap().push(serde_json::json!({"reason": "", "drop": "db.pool.active"}));
    save(&d, &p);
    limit("min_evidence_percent = 80");
    let text = ok(observe(&d, &["check"]));
    assert!(text.contains("within the limits") && text.contains("LOST"), "{text}");
    limit("min_evidence_percent = 95");
    assert_eq!(observe(&d, &["check"]).status.code(), Some(1));
}

#[test]
fn explain_shows_effects_and_dangers() {
    let d = fixture("explain");
    ok(observe(&d, &["generate"]));
    make_noise_evidence(&d);
    let text = ok(observe(&d, &["explain"]));
    for want in ["## Trace sampling", "## Log rule 1 (gateway)", "Example: cache hit", "**Loses evidence:** disk-full", "| debug.user.events | 500 |"] {
        assert!(text.contains(want), "missing {want:?} in {text}");
    }
}
