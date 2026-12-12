//! A small argument parser: `xmr-lez-admin <command> [--flag value]…`.
//! Flags take one value, except switches (no value) and the multi-value
//! flags, which take every following token up to the next `--flag`.

use std::collections::BTreeMap;

use crate::Fail;

/// Flags that take no value.
const SWITCHES: [&str; 3] = ["--immutable", "--emergency", "--copy-binaries"];
/// Flags that take one or more values.
const MULTI: [&str; 2] = ["--allowed-set", "--expect-allowed-set"];

#[derive(Debug, Default)]
pub struct Args {
    pub command: String,
    values: BTreeMap<String, Vec<String>>,
}

impl Args {
    pub fn parse(argv: &[String]) -> Result<Args, Fail> {
        let mut it = argv.iter().peekable();
        let command = it.next().cloned().ok_or_else(|| Fail::usage("no command given"))?;
        let mut values: BTreeMap<String, Vec<String>> = BTreeMap::new();
        while let Some(flag) = it.next() {
            if !flag.starts_with("--") {
                return Err(Fail::usage(format!("unexpected argument {flag:?}")));
            }
            let entry = values.entry(flag.clone()).or_default();
            if SWITCHES.contains(&flag.as_str()) {
                entry.push(String::new());
            } else if MULTI.contains(&flag.as_str()) {
                let mut n = 0;
                while let Some(v) = it.peek() {
                    if v.starts_with("--") {
                        break;
                    }
                    entry.push((*v).clone());
                    it.next();
                    n += 1;
                }
                if n == 0 {
                    return Err(Fail::usage(format!("{flag} needs at least one value")));
                }
            } else {
                match it.next() {
                    Some(v) if !v.starts_with("--") => entry.push(v.clone()),
                    _ => return Err(Fail::usage(format!("{flag} needs a value"))),
                }
            }
        }
        Ok(Args { command, values })
    }

    /// Refuses any flag outside `allowed` (and repeated single-value flags).
    pub fn allow(&self, allowed: &[&str]) -> Result<(), Fail> {
        for (flag, v) in &self.values {
            if !allowed.contains(&flag.as_str()) {
                return Err(Fail::usage(format!("{} does not take {flag}", self.command)));
            }
            if !MULTI.contains(&flag.as_str()) && v.len() > 1 {
                return Err(Fail::usage(format!("{flag} given more than once")));
            }
        }
        Ok(())
    }

    pub fn get(&self, flag: &str) -> Option<&str> {
        self.values.get(flag).and_then(|v| v.first()).map(String::as_str)
    }

    pub fn req(&self, flag: &str) -> Result<&str, Fail> {
        self.get(flag).ok_or_else(|| Fail::usage(format!("{} needs {flag}", self.command)))
    }

    pub fn switch(&self, flag: &str) -> bool {
        self.values.contains_key(flag)
    }

    pub fn many(&self, flag: &str) -> Vec<String> {
        self.values.get(flag).cloned().unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(s: &str) -> Vec<String> {
        s.split_whitespace().map(str::to_owned).collect()
    }

    #[test]
    fn flags_switches_and_multi() {
        let p = Args::parse(&a("consumer-config --deployment d --allowed-set aa bb --min-threshold 3 --emergency")).unwrap();
        assert_eq!(p.command, "consumer-config");
        assert_eq!(p.get("--deployment"), Some("d"));
        assert_eq!(p.many("--allowed-set"), vec!["aa", "bb"]);
        assert!(p.switch("--emergency"));
        assert!(!p.switch("--immutable"));
        assert!(p.allow(&["--deployment", "--allowed-set", "--min-threshold", "--emergency"]).is_ok());
        assert!(p.allow(&["--deployment"]).is_err());
        assert!(Args::parse(&a("show --deployment")).is_err());
        assert!(Args::parse(&a("show stray")).is_err());
        assert!(Args::parse(&a("x --allowed-set --min-threshold 3")).is_err());
        let twice = Args::parse(&a("show --deployment a --deployment b")).unwrap();
        assert!(twice.allow(&["--deployment"]).is_err());
        assert!(Args::parse(&[]).is_err());
    }

    /// F12: `--expect-allowed-set` takes one or more values, like `--allowed-set`.
    #[test]
    fn expect_allowed_set_is_multi_valued() {
        let p = Args::parse(&a("consumer-config --expect-allowed-set aa bb --allowed-set aa bb cc --min-threshold 3")).unwrap();
        assert_eq!(p.many("--expect-allowed-set"), vec!["aa", "bb"]);
        assert_eq!(p.many("--allowed-set"), vec!["aa", "bb", "cc"]);
        let none = Args::parse(&a("consumer-config --expect-allowed-set none --allowed-set aa")).unwrap();
        assert_eq!(none.many("--expect-allowed-set"), vec!["none"]);
        assert!(Args::parse(&a("consumer-config --expect-allowed-set --allowed-set aa")).is_err());
        let without = Args::parse(&a("consumer-config --allowed-set aa")).unwrap();
        assert!(without.many("--expect-allowed-set").is_empty());
    }
}
