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
