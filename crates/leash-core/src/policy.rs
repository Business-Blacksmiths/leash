//! `leash.policy.toml`: repo rules that `leash check` enforces (R-PO-1, R-PO-2).
//!
//! ```toml
//! # No install scripts, except in these packages.
//! [[deny]]
//! cap = "install.script"
//! except = ["esbuild", "sharp"]
//!
//! # No dynamic code that the analyzer flags as suspicious (obfuscated).
//! [[deny]]
//! cap = "code.dynamic"
//! suspicious = true
//!
//! # New packages with network access need approval.
//! [[require-approval]]
//! cap = "net.*"
//! new-packages = true
//!
//! # R-LF-3: override the default severity of a capability.
//! [severity]
//! "fs.read" = "high"
//! ```
//!
//! - `[[deny]]` and `[[require-approval]]` take the same keys. Only `cap` is required.
//! - `cap` is a capability name or a `prefix*` glob, such as `net.*` or `*`.
//!   It must match at least one known capability.
//! - Rules match each package's *direct* capabilities, not the ones it inherits from dependencies.
//! - `except` lists package names that the rule skips.
//! - `suspicious = true` matches only evidence that the analyzer flagged as suspicious.
//! - `new-packages = true` matches only packages whose name is not in the base lock
//!   (`leash check --base OLD.lock`). Without `--base`, every package counts as new.
//! - `require-approval` acts as `deny` until `leash approve` exists (M2). Until then, `except` is the approval list.
//! - Unknown keys, capability names and severities are errors, so a typo can never quietly allow something.
//!
//! `leash check` exits 0 with no violations, 1 with violations, and 2 when the policy file,
//! a lock or the arguments are invalid.

use crate::{Cap, Lock, Severity};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Policy {
    deny: Vec<Rule>,
    // ponytail: behaves as `deny` until `leash approve` (M2) can record approvals
    require_approval: Vec<Rule>,
    severity: BTreeMap<Cap, Severity>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct Rule {
    cap: String,
    #[serde(default)]
    except: Vec<String>,
    #[serde(default)]
    suspicious: bool,
    #[serde(default)]
    new_packages: bool,
    /// `cap` expanded against `Cap::ALL`. Filled by `Policy::from_toml`.
    #[serde(skip)]
    caps: BTreeSet<Cap>,
}

impl Rule {
    /// The rule as people write it, e.g. `require-approval net.* for new packages`.
    fn describe(&self, kind: &str) -> String {
        let mut s = format!("{kind} {}", self.cap);
        if self.suspicious {
            s.push_str("+suspicious");
        }
        if self.new_packages {
            s.push_str(" for new packages");
        }
        if !self.except.is_empty() {
            let _ = write!(s, " except {:?}", self.except);
        }
        s
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct Violation {
    pub rule: String,
    pub package: String,
    pub version: String,
    pub cap: Cap,
    pub severity: Severity,
    pub locations: Vec<String>,
}

impl Policy {
    pub fn from_toml(src: &str) -> Result<Policy, String> {
        let mut p: Policy = toml::from_str(src).map_err(|e| e.to_string())?;
        for (kind, rules) in [("deny", &mut p.deny), ("require-approval", &mut p.require_approval)] {
            for (i, r) in rules.iter_mut().enumerate() {
                // ponytail: trailing-`*` globs only; anything else is an exact name
                let hit = |c: &Cap| match r.cap.strip_suffix('*') {
                    Some(prefix) => c.as_str().starts_with(prefix),
                    None => c.as_str() == r.cap,
                };
                r.caps = Cap::ALL.into_iter().filter(hit).collect();
                if r.caps.is_empty() {
                    let known: Vec<&str> = Cap::ALL.iter().map(|c| c.as_str()).collect();
                    return Err(format!(
                        "{kind}[{i}]: cap {:?} matches no capability (known: {})",
                        r.cap,
                        known.join(", ")
                    ));
                }
            }
        }
        Ok(p)
    }

    /// R-LF-3: the default severity of `cap`, unless `[severity]` overrides it.
    pub fn severity(&self, cap: Cap) -> Severity {
        self.severity.get(&cap).copied().unwrap_or(cap.severity())
    }

    /// Violations in `lock`, highest severity first. A package is new when its name is not in
    /// `base`. With no `base`, every package is new.
    pub fn check(&self, lock: &Lock, base: Option<&Lock>) -> Vec<Violation> {
        let known: BTreeSet<&str> = base.iter().flat_map(|b| &b.packages).map(|p| p.name.as_str()).collect();
        let rules = (self.deny.iter().map(|r| ("deny", r)))
            .chain(self.require_approval.iter().map(|r| ("require-approval", r)));
        let mut out = Vec::new();
        for (kind, r) in rules {
            for p in &lock.packages {
                if r.except.contains(&p.name) || (r.new_packages && known.contains(p.name.as_str())) {
                    continue;
                }
                for &cap in p.direct.intersection(&r.caps) {
                    let ev = p.evidence.get(&cap);
                    if r.suspicious && !ev.is_some_and(|e| e.suspicious) {
                        continue;
                    }
                    out.push(Violation {
                        rule: r.describe(kind),
                        package: p.name.clone(),
                        version: p.version.clone(),
                        cap,
                        severity: self.severity(cap),
                        locations: ev.map(|e| e.locations.clone()).unwrap_or_default(),
                    });
                }
            }
        }
        out.sort_by_key(|v| std::cmp::Reverse(v.severity));
        out
    }
}

/// Human-readable `leash check` report.
pub fn render(violations: &[Violation]) -> String {
    if violations.is_empty() {
        return "leash: no policy violations\n".into();
    }
    let mut out = format!("leash: {} policy violation(s)\n", violations.len());
    for v in violations {
        let sev = format!("{:?}", v.severity).to_uppercase();
        let _ = writeln!(out, "  {sev:<6} {} {} {} ({})", v.package, v.version, v.cap, v.rule);
        let _ = writeln!(out, "         {}", v.locations.join(", "));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Cap::*;
    use crate::{Confidence, Finding, Node, build_lock};

    /// One package per `(name, cap, suspicious)`.
    fn lock(pkgs: &[(&str, Cap, bool)]) -> Lock {
        let nodes: Vec<Node> = pkgs
            .iter()
            .map(|&(name, ..)| Node {
                name: name.into(),
                version: "1.0.0".into(),
                integrity: name.into(),
                resolved: String::new(),
                deps: vec![],
            })
            .collect();
        let findings = pkgs
            .iter()
            .map(|&(name, cap, suspicious)| {
                let f = Finding {
                    cap,
                    location: format!("{name}.js:1"),
                    snippet: name.into(),
                    confidence: Confidence::StaticCertain,
                    suspicious,
                };
                (name.to_string(), vec![f])
            })
            .collect();
        build_lock("npm", &nodes, &findings)
    }

    fn hits(policy: &str, lock: &Lock, base: Option<&Lock>) -> Vec<String> {
        let p = Policy::from_toml(policy).unwrap();
        p.check(lock, base)
            .iter()
            .map(|v| format!("{} {}", v.package, v.cap))
            .collect()
    }

    #[test]
    fn deny_with_except() {
        let l = lock(&[
            ("esbuild", InstallScript, false),
            ("evil", InstallScript, false),
            ("fetchy", NetClient, false),
        ]);
        let p = "[[deny]]\ncap = \"install.script\"\nexcept = [\"esbuild\", \"sharp\"]";
        assert_eq!(hits(p, &l, None), ["evil install.script"]);
        let v = &Policy::from_toml(p).unwrap().check(&l, None)[0];
        assert_eq!(v.rule, r#"deny install.script except ["esbuild", "sharp"]"#);
        assert_eq!(v.locations, ["evil.js:1"]);
    }

    #[test]
    fn require_approval_for_new_packages() {
        let l = lock(&[
            ("fetchy", NetClient, false),
            ("server", NetServer, false),
            ("fs", FsRead, false),
        ]);
        let p = "[[require-approval]]\ncap = \"net.*\"\nnew-packages = true";
        assert_eq!(hits(p, &l, None), ["fetchy net.client", "server net.server"]);
        let base = lock(&[("fetchy", NetClient, false)]);
        assert_eq!(hits(p, &l, Some(&base)), ["server net.server"]);
    }

    #[test]
    fn deny_suspicious_dynamic_code() {
        let l = lock(&[("obf", CodeDynamic, true), ("plain", CodeDynamic, false)]);
        let p = "[[deny]]\ncap = \"code.dynamic\"\nsuspicious = true";
        assert_eq!(hits(p, &l, None), ["obf code.dynamic"]);
        // The flag round-trips, and is left out when false so older lockfiles stay byte-identical.
        let text = l.to_toml();
        assert_eq!(text.matches("suspicious = true").count(), 1, "{text}");
        assert_eq!(Lock::from_toml(&text).unwrap(), l);
        assert!(!lock(&[("plain", CodeDynamic, false)]).to_toml().contains("suspicious"));
    }

    #[test]
    fn severity_overrides() {
        let l = lock(&[("evil", InstallScript, false)]);
        let p = Policy::from_toml("[[deny]]\ncap = \"*\"\n[severity]\n\"install.script\" = \"low\"").unwrap();
        assert_eq!(p.check(&l, None)[0].severity, Severity::Low);
        assert_eq!(p.severity(NetClient), Severity::High);
    }

    #[test]
    fn typos_are_errors() {
        for bad in [
            "[[dney]]\ncap = \"net.*\"",
            "[[deny]]\ncap = \"net.*\"\nexcpet = [\"a\"]",
            "[[deny]]\nexcept = [\"a\"]",
            "[[deny]]\ncap = \"net.clinet\"",
            "[[deny]]\ncap = \"nte.*\"",
            "[[deny]]\ncap = \"code.dynamic+suspicious\"",
            "[[deny]]\ncap = \"net.*\"\nsuspicious = \"yes\"",
            "[severity]\n\"net.clinet\" = \"low\"",
            "[severity]\n\"net.client\" = \"lowest\"",
        ] {
            assert!(Policy::from_toml(bad).is_err(), "{bad}");
        }
        assert!(Policy::from_toml("").is_ok());
    }
}
