//! Groups log lines into patterns with a fixed-depth Drain-style clusterer.
use super::TimeSpan;
use crate::config::Config;
use crate::ingest::each_log;
use opentelemetry_proto::tonic::logs::v1::LogsData;
use std::collections::{BTreeMap, HashMap};

pub const WILD: &str = "<*>";
const MAX_TOKENS: usize = 200;
const MAX_CLUSTERS_PER_BUCKET: usize = 200;

pub struct Cluster {
    pub tokens: Vec<String>,
    /// Lines a policy may cut: known severity below WARN.
    pub low_lines: u64,
    pub low_bytes: u64,
}

impl Cluster {
    pub fn template(&self) -> String {
        self.tokens.join(" ")
    }

    /// Too few fixed words would make the regex match unrelated lines.
    pub fn specific(&self) -> bool {
        let fixed = self.tokens.iter().filter(|t| *t != WILD).count();
        fixed >= 2 && fixed * 2 >= self.tokens.len()
    }

    /// Written with explicit classes so Rust and the Collector's RE2 agree exactly.
    pub fn regex(&self) -> String {
        const SP: &str = r"[\t\n\f\r ]";
        let parts: Vec<_> = self
            .tokens
            .iter()
            .map(|t| if t == WILD { r"[^\t\n\f\r ]+".to_string() } else { regex::escape(t) })
            .collect();
        format!("^{SP}*{}{SP}*$", parts.join(&format!("{SP}+")))
    }
}

#[derive(Default)]
pub struct Drain {
    pub clusters: Vec<Cluster>,
    buckets: HashMap<(usize, String), Vec<usize>>,
}

fn tokenize(body: &str) -> Option<Vec<&str>> {
    let tokens: Vec<&str> = body
        .split_ascii_whitespace()
        .map(|t| if t.bytes().any(|b| b.is_ascii_digit()) { WILD } else { t })
        .collect();
    (!tokens.is_empty() && tokens.len() <= MAX_TOKENS).then_some(tokens)
}

impl Drain {
    fn find_tokens(&self, tokens: &[&str]) -> Option<usize> {
        let bucket = self.buckets.get(&(tokens.len(), tokens[0].to_string()))?;
        bucket
            .iter()
            .map(|&i| {
                let same = self.clusters[i].tokens.iter().zip(tokens).filter(|(a, b)| a == *b).count();
                (same, i)
            })
            .filter(|(same, _)| same * 2 > tokens.len())
            .max_by_key(|&(same, i)| (same, std::cmp::Reverse(i)))
            .map(|(_, i)| i)
    }

    pub fn find(&self, body: &str) -> Option<usize> {
        self.find_tokens(&tokenize(body)?)
    }

    /// Adds a line; None if it is empty, huge, or there are too many patterns.
    pub fn insert(&mut self, body: &str) -> Option<usize> {
        let tokens = tokenize(body)?;
        if let Some(i) = self.find_tokens(&tokens) {
            for (a, b) in self.clusters[i].tokens.iter_mut().zip(&tokens) {
                if a != b {
                    *a = WILD.to_string();
                }
            }
            return Some(i);
        }
        let bucket = self.buckets.entry((tokens.len(), tokens[0].to_string())).or_default();
        if bucket.len() >= MAX_CLUSTERS_PER_BUCKET {
            return None;
        }
        let i = self.clusters.len();
        bucket.push(i);
        let tokens = tokens.iter().map(|t| t.to_string()).collect();
        self.clusters.push(Cluster { tokens, low_lines: 0, low_bytes: 0 });
        Some(i)
    }
}

#[derive(Default)]
pub struct LogStats {
    pub lines: u64,
    pub bytes: u64,
    /// service -> (lines, bytes)
    pub by_service: BTreeMap<String, (u64, u64)>,
    /// Patterns seen outside incidents, per service.
    pub patterns: BTreeMap<String, Drain>,
}

impl LogStats {
    pub fn add(&mut self, data: &LogsData, cfg: &Config, time: &mut TimeSpan) {
        each_log(data, |l| {
            time.add(l.time);
            let bytes = l.bytes as u64;
            self.lines += 1;
            self.bytes += bytes;
            let e = self.by_service.entry(l.service.to_string()).or_default();
            e.0 += 1;
            e.1 += bytes;
            // A line without a time might belong to an incident, so do not learn from it.
            if l.time == 0 || cfg.in_incident(l.time, l.time) {
                return;
            }
            let Some(body) = l.body else { return };
            let drain = self.patterns.entry(l.service.to_string()).or_default();
            if let Some(i) = drain.insert(body)
                && l.low_severity()
            {
                drain.clusters[i].low_lines += 1;
                drain.clusters[i].low_bytes += bytes;
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn groups_lines_and_regex_matches_them() {
        let mut d = Drain::default();
        let lines = ["cache hit for alice in 3ms", "cache hit  for bob in 12ms", "cache hit for c$[x in 1ms"];
        for l in lines {
            assert_eq!(d.insert(l), Some(0));
        }
        assert_eq!(d.insert("pool exhausted"), Some(1));
        assert_eq!(d.clusters[0].template(), "cache hit for <*> in <*>");
        let r = regex::Regex::new(&d.clusters[0].regex()).unwrap();
        assert!(lines.iter().all(|l| r.is_match(l)));
        assert!(!r.is_match("cache hit for alice and bob in 3ms"));
        assert!(d.find("something else entirely").is_none());
    }

    #[test]
    fn vague_patterns_are_not_specific() {
        let mut d = Drain::default();
        let i = d.insert("1 2 3 done").unwrap();
        assert!(!d.clusters[i].specific());
    }
}
