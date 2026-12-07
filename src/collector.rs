//! Turns a policy into an OpenTelemetry Collector (contrib) config.
use crate::policy::{DECISION_WAIT_SECS, Policy};
use anyhow::{Result, bail};
use serde_json::{Map, Value, json};

/// An OTTL string literal. `$` is doubled because the Collector expands `$VAR` in its config.
fn lit(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '$' => out.push_str("$$"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn archive_exporter(target: &str, signal: &str) -> Result<(String, Value)> {
    if let Some(rest) = target.strip_prefix("s3://") {
        let (bucket, prefix) = rest.split_once('/').unwrap_or((rest, ""));
        let prefix = format!("{}/{signal}", prefix.trim_end_matches('/'));
        Ok((
            format!("awss3/archive_{signal}"),
            json!({"s3uploader": {"region": "${env:AWS_REGION}", "s3_bucket": bucket,
                   "s3_prefix": prefix.trim_start_matches('/')}}),
        ))
    } else if target.starts_with('/') {
        let path = format!("{}/{signal}.jsonl", target.trim_end_matches('/'));
        Ok((format!("file/archive_{signal}"), json!({"path": path})))
    } else {
        bail!("--archive must be an absolute path or s3://bucket/prefix, got {target:?}")
    }
}

pub fn config(policy: &Policy, archive: Option<&str>) -> Result<String> {
    let mut processors = Map::new();
    let mut exporters = Map::new();
    let mut pipelines = Map::new();
    let mut connectors = Map::new();
    processors.insert(
        "memory_limiter".into(),
        json!({"check_interval": "1s", "limit_percentage": 80, "spike_limit_percentage": 20}),
    );
    processors.insert("batch".into(), json!({}));
    exporters.insert("otlp".into(), json!({"endpoint": "${env:OBSERVE_BACKEND_ENDPOINT}"}));

    let mut trace_procs = vec!["memory_limiter"];
    if let Some(t) = &policy.traces {
        let mut policies = Vec::new();
        if t.keep_errors {
            policies.push(json!({"name": "errors", "type": "status_code",
                                 "status_code": {"status_codes": ["ERROR"]}}));
        }
        for (i, s) in t.slow.iter().enumerate() {
            policies.push(json!({"name": format!("slow-{i}"), "type": "and", "and": {"and_sub_policy": [
                {"name": "service", "type": "string_attribute",
                 "string_attribute": {"key": "service.name", "values": [s.service.replace('$', "$$")]}},
                {"name": "latency", "type": "latency", "latency": {"threshold_ms": s.threshold_ms}},
            ]}}));
        }
        let common: Vec<String> = t
            .common_routes
            .iter()
            .filter(|(_, names)| !names.is_empty())
            .map(|(svc, names)| {
                let names: Vec<_> = names.iter().map(|n| format!("span.name == {}", lit(n))).collect();
                format!(
                    "(resource.attributes[\"service.name\"] == {} and ({}))",
                    lit(svc),
                    names.join(" or ")
                )
            })
            .collect();
        let entry = "(IsRootSpan() or span.kind == SPAN_KIND_SERVER or span.kind == SPAN_KIND_CONSUMER)";
        let uncommon = if common.is_empty() {
            entry.to_string()
        } else {
            format!("{entry} and not ({})", common.join(" or "))
        };
        policies.push(json!({"name": "rare-routes", "type": "ottl_condition",
                             "ottl_condition": {"error_mode": "ignore", "span": [uncommon]}}));
        policies.push(json!({"name": "baseline", "type": "probabilistic",
                             "probabilistic": {"sampling_percentage": t.baseline_percent}}));
        processors.insert(
            "tail_sampling".into(),
            json!({"decision_wait": format!("{DECISION_WAIT_SECS}s"), "num_traces": t.num_traces, "policies": policies}),
        );
        trace_procs.push("tail_sampling");
        // Request and error rates are computed from every span, before sampling.
        connectors.insert("spanmetrics".into(), json!({}));
        pipelines.insert(
            "traces/spanmetrics".into(),
            json!({"receivers": ["otlp"], "processors": ["memory_limiter"], "exporters": ["spanmetrics"]}),
        );
        pipelines.insert(
            "metrics/spanmetrics".into(),
            json!({"receivers": ["spanmetrics"], "processors": ["batch"], "exporters": ["otlp"]}),
        );
    }
    trace_procs.push("batch");

    let mut log_procs = vec!["memory_limiter"];
    if !policy.logs.is_empty() {
        let mut statements = vec![r#"set(log.attributes["observe.key"], UUID())"#.to_string()];
        for r in &policy.logs {
            statements.push(format!(
                "set(log.attributes[\"observe.rate\"], {:?}) where resource.attributes[\"service.name\"] == {} \
                 and log.severity_number > 0 and log.severity_number < SEVERITY_NUMBER_WARN \
                 and IsString(log.body) and IsMatch(log.body, {})",
                r.keep_percent,
                lit(&r.service),
                lit(&r.regex)
            ));
        }
        processors.insert(
            "transform/mark_logs".into(),
            json!({"error_mode": "ignore", "log_statements": [{"context": "log", "statements": statements}]}),
        );
        // Unmarked lines fall through to 100%. fail_closed must be false or they could be dropped.
        processors.insert(
            "probabilistic_sampler/logs".into(),
            json!({"mode": "hash_seed", "sampling_percentage": 100, "attribute_source": "record",
                   "from_attribute": "observe.key", "sampling_priority": "observe.rate", "fail_closed": false}),
        );
        processors.insert(
            "transform/unmark_logs".into(),
            json!({"error_mode": "ignore", "log_statements": [{"context": "log", "statements": [
                r#"delete_key(log.attributes, "observe.key")"#, r#"delete_key(log.attributes, "observe.rate")"#]}]}),
        );
        log_procs.push("transform/mark_logs");
        // The sampler reads a 0% priority as "keep everything", so full drops need a filter.
        if policy.logs.iter().any(|r| r.keep_percent == 0.0) {
            processors.insert(
                "filter/logs".into(),
                json!({"error_mode": "ignore", "logs": {"log_record": [r#"log.attributes["observe.rate"] == 0.0"#]}}),
            );
            log_procs.push("filter/logs");
        }
        log_procs.extend(["probabilistic_sampler/logs", "transform/unmark_logs"]);
    }
    log_procs.push("batch");

    let mut metric_procs = vec!["memory_limiter"];
    if !policy.metrics.is_empty() {
        let drops: Vec<_> = policy.metrics.iter().map(|m| format!("metric.name == {}", lit(&m.drop))).collect();
        processors.insert("filter/metrics".into(), json!({"error_mode": "ignore", "metrics": {"metric": drops}}));
        metric_procs.push("filter/metrics");
    }
    metric_procs.push("batch");

    for (signal, procs) in [("traces", trace_procs), ("logs", log_procs), ("metrics", metric_procs)] {
        pipelines.insert(
            signal.into(),
            json!({"receivers": ["otlp"], "processors": procs, "exporters": ["otlp"]}),
        );
        if let Some(target) = archive {
            let (name, cfg) = archive_exporter(target, signal)?;
            pipelines.insert(
                format!("{signal}/archive"),
                json!({"receivers": ["otlp"], "processors": ["memory_limiter", "batch"], "exporters": [&name]}),
            );
            exporters.insert(name, cfg);
        }
    }

    let mut root = json!({
        "receivers": {"otlp": {"protocols": {"grpc": {"endpoint": "0.0.0.0:4317"}, "http": {"endpoint": "0.0.0.0:4318"}}}},
        "processors": processors,
        "exporters": exporters,
        "service": {"pipelines": pipelines},
    });
    if !connectors.is_empty() {
        root["connectors"] = Value::Object(connectors);
    }
    Ok(format!(
        "# Generated by observe from policy.yaml. Edit the policy, then run `observe render`.\n\
         # Tail sampling needs every span of a trace to reach the same Collector; see the README.\n{}",
        serde_yaml_ng::to_string(&root)?
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn literals_survive_ottl_and_env_expansion() {
        assert_eq!(lit(r#"^a\d "x" ${HOME}$"#), r#""^a\\d \"x\" $${HOME}$$""#);
    }
}
