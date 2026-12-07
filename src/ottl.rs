//! Evaluates the common subset of OTTL, the Collector's condition language.
//! Anything outside the subset evaluates to None, meaning "cannot tell".
use opentelemetry_proto::tonic::common::v1::{AnyValue, KeyValue, any_value::Value as Pb};
use regex::bytes::{Regex, RegexBuilder};

#[derive(Clone, Debug, PartialEq)]
pub enum Val {
    Nil,
    Bool(bool),
    Num(f64),
    Str(String),
    /// Present, but a map, list or bytes.
    Other,
    Unknown,
}

impl Val {
    pub fn from_pb(v: Option<&AnyValue>) -> Val {
        match v.and_then(|v| v.value.as_ref()) {
            None => Val::Nil,
            Some(Pb::StringValue(s)) => Val::Str(s.clone()),
            Some(Pb::BoolValue(b)) => Val::Bool(*b),
            Some(Pb::IntValue(i)) => Val::Num(*i as f64),
            Some(Pb::DoubleValue(d)) => Val::Num(*d),
            Some(_) => Val::Other,
        }
    }
    pub fn attr(attrs: &[KeyValue], key: &str) -> Val {
        attrs.iter().find(|kv| kv.key == key).map_or(Val::Nil, |kv| Val::from_pb(kv.value.as_ref()))
    }
}

/// `attributes["x"]` is base "attributes", key "x". The record's own prefix is removed.
#[derive(Clone, Debug, PartialEq)]
pub struct Path {
    pub base: String,
    pub key: Option<String>,
}

pub trait Record {
    fn get(&self, path: &Path) -> Val;
    fn is_root(&self) -> Option<bool> {
        None
    }
}

#[derive(Clone, Debug)]
enum Operand {
    Lit(Val),
    Path(Path),
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Op {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

#[derive(Clone, Debug)]
pub enum Expr {
    Or(Vec<Expr>),
    And(Vec<Expr>),
    Not(Box<Expr>),
    Const(bool),
    Unknown,
    IsRoot,
    Cmp(Op, OperandPair),
    Match(PathOrLit, Regex),
    IsString(PathOrLit),
}

#[derive(Clone, Debug)]
pub struct OperandPair(Operand, Operand);
#[derive(Clone, Debug)]
pub struct PathOrLit(Operand);

pub fn or(it: impl Iterator<Item = Option<bool>>) -> Option<bool> {
    let mut out = Some(false);
    for x in it {
        match x {
            Some(true) => return Some(true),
            None => out = None,
            _ => {}
        }
    }
    out
}

pub fn regex(pattern: &str) -> Option<Regex> {
    // The Collector's RE2 uses ASCII classes.
    RegexBuilder::new(pattern).unicode(false).build().ok()
}

impl Operand {
    fn value(&self, r: &dyn Record) -> Val {
        match self {
            Operand::Lit(v) => v.clone(),
            Operand::Path(p) => r.get(p),
            Operand::Unknown => Val::Unknown,
        }
    }
}

fn compare(op: Op, a: &Val, b: &Val) -> Option<bool> {
    use std::cmp::Ordering::*;
    let ord = match (a, b) {
        (Val::Unknown, _) | (_, Val::Unknown) => return None,
        (Val::Other, Val::Nil) | (Val::Nil, Val::Other) => None,
        (Val::Other, _) | (_, Val::Other) => return None,
        (Val::Nil, Val::Nil) => Some(Equal),
        (Val::Num(x), Val::Num(y)) => x.partial_cmp(y),
        (Val::Str(x), Val::Str(y)) => Some(x.as_bytes().cmp(y.as_bytes())),
        (Val::Bool(x), Val::Bool(y)) => Some(x.cmp(y)),
        _ => None,
    };
    Some(match op {
        Op::Eq => ord == Some(Equal),
        Op::Ne => ord != Some(Equal),
        // Ordering anything but numbers and text is too unusual to be worth modelling.
        _ if !matches!(a, Val::Num(_) | Val::Str(_)) && *a != Val::Nil => return None,
        Op::Lt => ord == Some(Less),
        Op::Le => matches!(ord, Some(Less | Equal)) && *a != Val::Nil,
        Op::Gt => ord == Some(Greater),
        Op::Ge => matches!(ord, Some(Greater | Equal)) && *a != Val::Nil,
    })
}

impl Expr {
    pub fn eval(&self, r: &dyn Record) -> Option<bool> {
        match self {
            Expr::Or(v) => or(v.iter().map(|e| e.eval(r))),
            Expr::And(v) => or(v.iter().map(|e| e.eval(r).map(|b| !b))).map(|b| !b),
            Expr::Not(e) => e.eval(r).map(|b| !b),
            Expr::Const(b) => Some(*b),
            Expr::Unknown => None,
            Expr::IsRoot => r.is_root(),
            Expr::Cmp(op, OperandPair(a, b)) => compare(*op, &a.value(r), &b.value(r)),
            Expr::Match(PathOrLit(o), re) => match o.value(r) {
                Val::Nil => Some(false),
                Val::Str(s) => Some(re.is_match(s.as_bytes())),
                _ => None,
            },
            Expr::IsString(PathOrLit(o)) => match o.value(r) {
                Val::Unknown => None,
                v => Some(matches!(v, Val::Str(_))),
            },
        }
    }

    /// Never fails: what cannot be understood becomes Unknown.
    pub fn parse(text: &str) -> Expr {
        let parsed = (|| {
            let mut p = Parser { tokens: lex(text)?, at: 0 };
            let e = p.or()?;
            (p.at == p.tokens.len()).then_some(e)
        })();
        parsed.unwrap_or(Expr::Unknown)
    }
}

/// A literal such as `"x"`, `10` or `true`.
pub fn literal(text: &str) -> Option<Val> {
    let mut p = Parser { tokens: lex(text)?, at: 0 };
    match (p.operand()?, p.at == p.tokens.len()) {
        (Operand::Lit(v), true) => Some(v),
        _ => None,
    }
}

#[derive(Clone, Debug, PartialEq)]
enum Tok {
    Ident(String),
    Str(String),
    Num(f64),
    Sym(&'static str),
}

fn lex(s: &str) -> Option<Vec<Tok>> {
    const SYMS: [&str; 13] = ["==", "!=", "<=", ">=", "<", ">", "(", ")", "[", "]", ",", ".", "="];
    let mut out = Vec::new();
    let mut rest = s.trim_start();
    while let Some(c) = rest.chars().next() {
        let len = if c == '"' {
            let mut text = String::new();
            let mut it = rest.char_indices().skip(1);
            let end = loop {
                let (i, c) = it.next()?;
                match c {
                    '"' => break i + 1,
                    '\\' => text.push(match it.next()?.1 {
                        'n' => '\n',
                        't' => '\t',
                        'r' => '\r',
                        c @ ('"' | '\\') => c,
                        _ => return None,
                    }),
                    c => text.push(c),
                }
            };
            out.push(Tok::Str(text));
            end
        } else if c.is_ascii_digit() || (c == '-' && rest[1..].starts_with(|c: char| c.is_ascii_digit())) {
            let end = rest[1..].find(|c: char| !c.is_ascii_digit() && c != '.').map_or(rest.len(), |i| i + 1);
            out.push(Tok::Num(rest[..end].parse().ok()?));
            end
        } else if c.is_ascii_alphabetic() || c == '_' {
            let end = rest.find(|c: char| !c.is_ascii_alphanumeric() && c != '_').unwrap_or(rest.len());
            out.push(Tok::Ident(rest[..end].to_string()));
            end
        } else {
            let sym = SYMS.iter().find(|s| rest.starts_with(**s))?;
            out.push(Tok::Sym(sym));
            sym.len()
        };
        rest = rest[len..].trim_start();
    }
    Some(out)
}

struct Parser {
    tokens: Vec<Tok>,
    at: usize,
}

impl Parser {
    fn peek(&self) -> Option<&Tok> {
        self.tokens.get(self.at)
    }
    fn eat(&mut self, t: &Tok) -> bool {
        let hit = self.peek() == Some(t);
        self.at += hit as usize;
        hit
    }
    fn sym(&mut self, s: &'static str) -> bool {
        self.eat(&Tok::Sym(s))
    }
    fn word(&mut self, s: &str) -> bool {
        self.eat(&Tok::Ident(s.into()))
    }

    fn or(&mut self) -> Option<Expr> {
        let mut v = vec![self.and()?];
        while self.word("or") {
            v.push(self.and()?);
        }
        Some(if v.len() == 1 { v.remove(0) } else { Expr::Or(v) })
    }
    fn and(&mut self) -> Option<Expr> {
        let mut v = vec![self.unary()?];
        while self.word("and") {
            v.push(self.unary()?);
        }
        Some(if v.len() == 1 { v.remove(0) } else { Expr::And(v) })
    }
    fn unary(&mut self) -> Option<Expr> {
        if self.word("not") {
            return Some(Expr::Not(Box::new(self.unary()?)));
        }
        if self.sym("(") {
            let e = self.or()?;
            return self.sym(")").then_some(e);
        }
        let call = matches!((self.peek(), self.tokens.get(self.at + 1)), (Some(Tok::Ident(_)), Some(Tok::Sym("("))));
        if call && let Some(e) = self.known_call() {
            return Some(e);
        }
        let a = self.operand()?;
        let op = match self.peek() {
            Some(Tok::Sym("==")) => Op::Eq,
            Some(Tok::Sym("!=")) => Op::Ne,
            Some(Tok::Sym("<")) => Op::Lt,
            Some(Tok::Sym("<=")) => Op::Le,
            Some(Tok::Sym(">")) => Op::Gt,
            Some(Tok::Sym(">=")) => Op::Ge,
            _ => {
                return Some(match a {
                    Operand::Lit(Val::Bool(b)) => Expr::Const(b),
                    _ => Expr::Unknown,
                });
            }
        };
        self.at += 1;
        Some(Expr::Cmp(op, OperandPair(a, self.operand()?)))
    }

    /// Restores its position if the call is not one we model.
    fn known_call(&mut self) -> Option<Expr> {
        let start = self.at;
        let e = (|| {
            let Some(Tok::Ident(name)) = self.peek().cloned() else { return None };
            self.at += 2;
            let e = match name.as_str() {
                "IsRootSpan" => Expr::IsRoot,
                "IsString" => Expr::IsString(PathOrLit(self.operand()?)),
                "IsMatch" => {
                    let o = self.operand()?;
                    if !self.sym(",") {
                        return None;
                    }
                    let Operand::Lit(Val::Str(p)) = self.operand()? else { return None };
                    Expr::Match(PathOrLit(o), regex(&p)?)
                }
                _ => return None,
            };
            self.sym(")").then_some(e)
        })();
        if e.is_none() {
            self.at = start;
        }
        e
    }

    fn operand(&mut self) -> Option<Operand> {
        let t = self.peek()?.clone();
        self.at += 1;
        let first = match t {
            Tok::Str(s) => return Some(Operand::Lit(Val::Str(s))),
            Tok::Num(n) => return Some(Operand::Lit(Val::Num(n))),
            Tok::Sym(_) => return None,
            Tok::Ident(i) => i,
        };
        if self.sym("(") {
            let mut depth = 1;
            while depth > 0 {
                match self.peek()? {
                    Tok::Sym("(") => depth += 1,
                    Tok::Sym(")") => depth -= 1,
                    _ => {}
                }
                self.at += 1;
            }
            while self.sym("[") {
                self.at += 1;
                if !self.sym("]") {
                    return None;
                }
            }
            return Some(Operand::Unknown);
        }
        match first.as_str() {
            "true" => return Some(Operand::Lit(Val::Bool(true))),
            "false" => return Some(Operand::Lit(Val::Bool(false))),
            "nil" => return Some(Operand::Lit(Val::Nil)),
            "and" | "or" | "not" | "where" => return None,
            _ => {}
        }
        if first.starts_with(|c: char| c.is_ascii_uppercase()) {
            return Some(constant(&first).map_or(Operand::Unknown, |n| Operand::Lit(Val::Num(n))));
        }
        let mut base = first;
        while self.sym(".") {
            let Some(Tok::Ident(i)) = self.peek().cloned() else { return None };
            self.at += 1;
            base = format!("{base}.{i}");
        }
        let mut keys = Vec::new();
        while self.sym("[") {
            match self.peek()?.clone() {
                Tok::Str(s) => keys.push(s),
                _ => keys.extend([String::new(), String::new()]), // not a plain key
            }
            self.at += 1;
            if !self.sym("]") {
                return None;
            }
        }
        if keys.len() > 1 {
            return Some(Operand::Unknown);
        }
        Some(Operand::Path(path(&base, keys.pop())))
    }
}

pub fn path(base: &str, key: Option<String>) -> Path {
    let base = ["span.", "log.", "metric."].iter().find_map(|p| base.strip_prefix(p)).unwrap_or(base);
    Path { base: if base == "body.string" { "body" } else { base }.into(), key }
}

fn constant(name: &str) -> Option<f64> {
    let index = |list: &[&str], s: &str| list.iter().position(|x| *x == s).map(|i| i as f64);
    if let Some(k) = name.strip_prefix("SPAN_KIND_") {
        return index(&["UNSPECIFIED", "INTERNAL", "SERVER", "CLIENT", "PRODUCER", "CONSUMER"], k);
    }
    if let Some(k) = name.strip_prefix("STATUS_CODE_") {
        return index(&["UNSET", "OK", "ERROR"], k);
    }
    let k = name.strip_prefix("SEVERITY_NUMBER_")?;
    if k == "UNSPECIFIED" {
        return Some(0.0);
    }
    let word = k.trim_end_matches(|c: char| c.is_ascii_digit());
    let step = if word == k { 1.0 } else { k[word.len()..].parse().ok()? };
    Some(index(&["TRACE", "DEBUG", "INFO", "WARN", "ERROR", "FATAL"], word)? * 4.0 + step)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct R;
    impl Record for R {
        fn get(&self, p: &Path) -> Val {
            match (p.base.as_str(), p.key.as_deref()) {
                ("attributes", Some("route")) => Val::Str("/health".into()),
                ("attributes", Some("code")) => Val::Num(200.0),
                ("attributes", _) => Val::Nil,
                ("severity_number", None) => Val::Num(9.0),
                _ => Val::Unknown,
            }
        }
    }

    #[test]
    fn evaluates_the_common_subset() {
        for (text, want) in [
            (r#"attributes["route"] == "/health""#, Some(true)),
            (r#"IsMatch(span.attributes["route"], "^/he\\w+$") and attributes["code"] < 400"#, Some(true)),
            (r#"not (attributes["none"] != nil)"#, Some(true)),
            (r#"attributes["none"] != "x""#, Some(true)),
            (r#"attributes["none"] < 5 or IsMatch(attributes["none"], ".*")"#, Some(false)),
            ("severity_number < SEVERITY_NUMBER_WARN", Some(true)),
            ("log.severity_number >= SEVERITY_NUMBER_INFO2", Some(false)),
            // Unknown only where it matters.
            (r#"Odd(attributes["a"], [1]) == "x""#, None),
            (r#"Odd(1) == "x" and attributes["code"] == 500"#, Some(false)),
            (r#"Odd(1) == "x" or attributes["code"] == 200"#, Some(true)),
            (r#"attributes["a"]["b"] == 1"#, None),
            ("end_time - start_time > 5", None),
            ("garbage ((", None),
        ] {
            assert_eq!(Expr::parse(text).eval(&R), want, "{text}");
        }
    }
}
