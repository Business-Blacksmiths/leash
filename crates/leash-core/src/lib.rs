//! Capability model, `leash.lock` format, effective-capability propagation and diffing.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::{self, Write as _};

pub mod policy;

pub const SCHEMA: &str = "leash.lock/v1";
/// Locations kept per capability per package. Snippet hashes are kept in full.
const MAX_LOCATIONS: usize = 5;

/// Declared in alphabetical order so the derived `Ord` gives sorted lockfile output.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Cap {
    #[serde(rename = "code.dynamic")]
    CodeDynamic,
    #[serde(rename = "env.read")]
    EnvRead,
    #[serde(rename = "fs.read")]
    FsRead,
    #[serde(rename = "fs.write")]
    FsWrite,
    #[serde(rename = "global.mutate")]
    GlobalMutate,
    #[serde(rename = "install.script")]
    InstallScript,
    #[serde(rename = "native")]
    Native,
    #[serde(rename = "net.client")]
    NetClient,
    #[serde(rename = "net.server")]
    NetServer,
    #[serde(rename = "proc.spawn")]
    ProcSpawn,
}

impl Cap {
    /// Every variant. Policy globs expand against this, so a cap missing here cannot be named in a policy.
    pub const ALL: [Cap; 10] = [
        Cap::CodeDynamic,
        Cap::EnvRead,
        Cap::FsRead,
        Cap::FsWrite,
        Cap::GlobalMutate,
        Cap::InstallScript,
        Cap::Native,
        Cap::NetClient,
        Cap::NetServer,
        Cap::ProcSpawn,
    ];

    pub fn as_str(self) -> &'static str {
        use Cap::*;
        match self {
            CodeDynamic => "code.dynamic",
            EnvRead => "env.read",
            FsRead => "fs.read",
            FsWrite => "fs.write",
            GlobalMutate => "global.mutate",
            InstallScript => "install.script",
            Native => "native",
            NetClient => "net.client",
            NetServer => "net.server",
            ProcSpawn => "proc.spawn",
        }
    }

    /// R-LF-3.
    pub fn severity(self) -> Severity {
        use Cap::*;
        match self {
            NetClient | NetServer | ProcSpawn | InstallScript | CodeDynamic | EnvRead => Severity::High,
            FsWrite | Native => Severity::Medium,
            FsRead | GlobalMutate => Severity::Low,
        }
    }
}

impl fmt::Display for Cap {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low,
    Medium,
    High,
}

/// Ordered weakest → strongest, so `max` picks the best evidence.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Confidence {
    StaticLikely,
    StaticCertain,
}

/// One analyzer hit.
#[derive(Clone, Debug)]
pub struct Finding {
    pub cap: Cap,
    /// `path/in/package.js:line`, or just the path for whole-file evidence.
    pub location: String,
    /// Source text that triggered the finding. Hashed, never stored.
    pub snippet: String,
    pub confidence: Confidence,
    /// Looks obfuscated (set by the analyzer, RED-115). Policies can deny `cap` only when this is set.
    pub suspicious: bool,
}

/// One installed package in the dependency graph, as read from a package-manager lockfile.
#[derive(Clone, Debug)]
pub struct Node {
    pub name: String,
    pub version: String,
    pub integrity: String,
    /// Tarball URL (`https://…` or `file:…`).
    pub resolved: String,
    /// Indices into the same node list.
    pub deps: Vec<usize>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Evidence {
    pub locations: Vec<String>,
    pub confidence: Confidence,
    /// Short hashes of the triggering source text; stable across line shifts, used for "new evidence".
    pub snippets: Vec<String>,
    /// Any contributing finding was suspicious. Omitted when false, so older lockfiles stay byte-identical.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub suspicious: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Package {
    pub name: String,
    pub version: String,
    pub integrity: String,
    pub direct: BTreeSet<Cap>,
    pub effective: BTreeSet<Cap>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub evidence: BTreeMap<Cap, Evidence>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Lock {
    pub schema: String,
    pub ecosystem: String,
    #[serde(default, rename = "package")]
    pub packages: Vec<Package>,
}

impl Lock {
    pub fn to_toml(&self) -> String {
        toml::to_string(self).expect("lock is always serializable")
    }

    pub fn from_toml(src: &str) -> Result<Lock, String> {
        let lock: Lock = toml::from_str(src).map_err(|e| e.to_string())?;
        if lock.schema != SCHEMA {
            return Err(format!("unsupported schema {:?} (expected {SCHEMA:?})", lock.schema));
        }
        Ok(lock)
    }
}

fn snippet_hash(s: &str) -> String {
    Sha256::digest(s.as_bytes())[..6]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn evidence(findings: &[Finding]) -> BTreeMap<Cap, Evidence> {
    let mut by_cap: BTreeMap<Cap, (BTreeSet<&str>, Confidence, BTreeSet<String>)> = BTreeMap::new();
    for f in findings {
        let e = by_cap
            .entry(f.cap)
            .or_insert((BTreeSet::new(), f.confidence, BTreeSet::new()));
        e.0.insert(&f.location);
        e.1 = e.1.max(f.confidence);
        e.2.insert(snippet_hash(&f.snippet));
    }
    let suspicious: BTreeSet<Cap> = findings.iter().filter(|f| f.suspicious).map(|f| f.cap).collect();
    by_cap
        .into_iter()
        .map(|(cap, (locs, confidence, snips))| {
            let mut locs: Vec<&str> = locs.into_iter().collect();
            locs.sort_by_key(|l| {
                l.rsplit_once(':')
                    .map_or((*l, 0), |(p, n)| (p, n.parse::<u32>().unwrap_or(0)))
            });
            // ponytail: first N sorted locations; full list if reviewers ask for it
            let locations = locs.into_iter().take(MAX_LOCATIONS).map(String::from).collect();
            (
                cap,
                Evidence {
                    locations,
                    confidence,
                    snippets: snips.into_iter().collect(),
                    suspicious: suspicious.contains(&cap),
                },
            )
        })
        .collect()
}

/// Build a deterministic lock from the graph plus per-integrity findings.
/// Nodes sharing name+version+integrity (npm duplicates at several paths) are merged.
pub fn build_lock(ecosystem: &str, nodes: &[Node], findings: &HashMap<String, Vec<Finding>>) -> Lock {
    let none = Vec::new();
    let found = |n: &Node| findings.get(&n.integrity).unwrap_or(&none);
    let direct: Vec<BTreeSet<Cap>> = nodes.iter().map(|n| found(n).iter().map(|f| f.cap).collect()).collect();

    // Fixed point handles cycles; at most |caps| additions per node so it converges fast.
    let mut effective = direct.clone();
    let mut changed = true;
    while changed {
        changed = false;
        for (i, n) in nodes.iter().enumerate() {
            for &d in &n.deps {
                let add: Vec<Cap> = effective[d].difference(&effective[i]).copied().collect();
                if !add.is_empty() {
                    effective[i].extend(add);
                    changed = true;
                }
            }
        }
    }

    let mut merged: BTreeMap<(&str, &str, &str), Package> = BTreeMap::new();
    for (i, n) in nodes.iter().enumerate() {
        let p = merged
            .entry((&n.name, &n.version, &n.integrity))
            .or_insert_with(|| Package {
                name: n.name.clone(),
                version: n.version.clone(),
                integrity: n.integrity.clone(),
                direct: direct[i].clone(),
                effective: BTreeSet::new(),
                evidence: evidence(found(n)),
            });
        p.effective.extend(&effective[i]);
    }
    Lock {
        schema: SCHEMA.into(),
        ecosystem: ecosystem.into(),
        packages: merged.into_values().collect(),
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct CapChange {
    pub cap: Cap,
    pub severity: Severity,
    pub locations: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct Change {
    pub name: String,
    /// Base versions that are gone in head (empty for a new package).
    pub from: Vec<String>,
    /// Head versions not in base.
    pub to: Vec<String>,
    pub new_package: bool,
    pub added: Vec<CapChange>,
    pub removed: Vec<Cap>,
    pub new_evidence: Vec<CapChange>,
}

impl Change {
    pub fn severity(&self) -> Option<Severity> {
        self.added.iter().map(|c| c.severity).max()
    }
}

/// R-LF-2. Compares per package *name* (union over installed versions), so an
/// upgrade `a@1 → a@2` is one change.
// ponytail: name-level union hides a cap that one copy of a multi-version package gains while another copy already had it
pub fn diff(base: &Lock, head: &Lock) -> Vec<Change> {
    let group = |l: &Lock| {
        let mut m: BTreeMap<String, Vec<Package>> = BTreeMap::new();
        for p in &l.packages {
            m.entry(p.name.clone()).or_default().push(p.clone());
        }
        m
    };
    let (base, head) = (group(base), group(head));
    let mut changes = Vec::new();

    for (name, hs) in &head {
        let bs = base.get(name).map(Vec::as_slice).unwrap_or(&[]);
        let same = |a: &Package, b: &Package| a.version == b.version && a.integrity == b.integrity;
        let to: Vec<String> = hs
            .iter()
            .filter(|h| !bs.iter().any(|b| same(h, b)))
            .map(|h| h.version.clone())
            .collect();
        let from: Vec<String> = bs
            .iter()
            .filter(|b| !hs.iter().any(|h| same(h, b)))
            .map(|b| b.version.clone())
            .collect();

        let caps = |ps: &[Package]| {
            ps.iter()
                .flat_map(|p| p.direct.iter().copied())
                .collect::<BTreeSet<Cap>>()
        };
        let snips = |ps: &[Package], cap: Cap| {
            ps.iter()
                .filter_map(|p| p.evidence.get(&cap))
                .flat_map(|e| e.snippets.iter().cloned())
                .collect::<BTreeSet<_>>()
        };
        let locs = |cap: Cap| {
            hs.iter()
                .filter_map(|p| p.evidence.get(&cap))
                .flat_map(|e| e.locations.iter().cloned())
                .collect::<BTreeSet<_>>()
        };
        let cap_change = |cap: Cap| CapChange {
            cap,
            severity: cap.severity(),
            locations: locs(cap).into_iter().collect(),
        };

        let (bc, hc) = (caps(bs), caps(hs));
        let added: Vec<CapChange> = hc.difference(&bc).map(|&c| cap_change(c)).collect();
        let removed: Vec<Cap> = bc.difference(&hc).copied().collect();
        let new_evidence: Vec<CapChange> = hc
            .intersection(&bc)
            .filter(|&&c| !snips(hs, c).is_subset(&snips(bs, c)))
            .map(|&c| cap_change(c))
            .collect();

        if to.is_empty() && added.is_empty() && removed.is_empty() && new_evidence.is_empty() {
            continue;
        }
        changes.push(Change {
            name: name.clone(),
            from,
            to,
            new_package: bs.is_empty(),
            added,
            removed,
            new_evidence,
        });
    }
    changes.sort_by(|a, b| b.severity().cmp(&a.severity()).then_with(|| a.name.cmp(&b.name)));
    changes
}

pub fn is_escalation(changes: &[Change]) -> bool {
    changes.iter().any(|c| !c.added.is_empty())
}

/// Human-readable report for terminals and PR comments.
pub fn render(changes: &[Change]) -> String {
    let mut out = String::new();
    let esc: Vec<&Change> = changes.iter().filter(|c| !c.added.is_empty()).collect();
    if esc.is_empty() {
        out.push_str("leash: no capability escalations\n");
    } else {
        let count = |s| esc.iter().filter(|c| c.severity() == Some(s)).count();
        let _ = writeln!(
            out,
            "leash: {} package(s) escalated ({} high, {} medium, {} low)",
            esc.len(),
            count(Severity::High),
            count(Severity::Medium),
            count(Severity::Low)
        );
    }
    let versions = |c: &Change| match (c.new_package, c.from.is_empty() && c.to.is_empty()) {
        (true, _) => format!(" {} (new)", c.to.join(", ")),
        (false, true) => String::new(), // same version, re-analyzed
        (false, false) => format!(" {} → {}", c.from.join(", "), c.to.join(", ")),
    };
    let caps = |cs: &[CapChange]| cs.iter().map(|c| c.cap.as_str()).collect::<Vec<_>>().join(", ");
    let evidence = |out: &mut String, cs: &[CapChange]| {
        for c in cs {
            let _ = writeln!(out, "        {:<15} {}", c.cap.as_str(), c.locations.join(", "));
        }
    };
    for c in &esc {
        let sev = format!("{:?}", c.severity().unwrap()).to_uppercase();
        let verb = if c.new_package { "has" } else { "gains" };
        let _ = writeln!(out, "  {sev:<6} {}{} {verb} {}", c.name, versions(c), caps(&c.added));
        evidence(&mut out, &c.added);
    }
    for c in changes.iter().filter(|c| !c.new_evidence.is_empty()) {
        let _ = writeln!(
            out,
            "  info   {}{} new evidence for {}",
            c.name,
            versions(c),
            caps(&c.new_evidence)
        );
        evidence(&mut out, &c.new_evidence);
    }
    for c in changes.iter().filter(|c| !c.removed.is_empty()) {
        let removed = c.removed.iter().map(|c| c.as_str()).collect::<Vec<_>>().join(", ");
        let _ = writeln!(out, "  info   {}{} drops {removed}", c.name, versions(c));
    }
    let quiet = changes.iter().filter(|c| c.new_package && c.added.is_empty()).count();
    if quiet > 0 {
        let _ = writeln!(out, "  info   {quiet} new package(s) without capabilities");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn f(cap: Cap, loc: &str, snip: &str) -> Finding {
        Finding {
            cap,
            location: loc.into(),
            snippet: snip.into(),
            confidence: Confidence::StaticCertain,
            suspicious: false,
        }
    }
    fn node(name: &str, ver: &str, deps: Vec<usize>) -> Node {
        Node {
            name: name.into(),
            version: ver.into(),
            integrity: format!("sha512-{name}{ver}"),
            resolved: String::new(),
            deps,
        }
    }

    #[test]
    fn propagates_through_cycles_and_roundtrips() {
        // a -> b -> c -> b (cycle), c has net.client
        let nodes = vec![
            node("a", "1.0.0", vec![1]),
            node("b", "1.0.0", vec![2]),
            node("c", "1.0.0", vec![1]),
        ];
        let findings = HashMap::from([(
            "sha512-c1.0.0".to_string(),
            vec![f(Cap::NetClient, "i.js:1", "http.get")],
        )]);
        let lock = build_lock("npm", &nodes, &findings);
        assert!(lock.packages.iter().all(|p| p.effective.contains(&Cap::NetClient)));
        assert!(lock.packages[0].direct.is_empty());
        let text = lock.to_toml();
        assert!(text.contains("[package.evidence.\"net.client\"]"), "{text}");
        assert_eq!(Lock::from_toml(&text).unwrap(), lock);
    }

    #[test]
    fn diff_reports_added_removed_and_new_evidence() {
        let mk = |ver: &str, fs: Vec<Finding>| {
            let n = node("x", ver, vec![]);
            build_lock(
                "npm",
                std::slice::from_ref(&n),
                &HashMap::from([(n.integrity.clone(), fs)]),
            )
        };
        let base = mk(
            "1.0.0",
            vec![
                f(Cap::FsWrite, "a.js:1", "fs.writeFile"),
                f(Cap::EnvRead, "a.js:2", "process.env"),
            ],
        );
        let head = mk(
            "1.0.1",
            vec![
                f(Cap::NetClient, "a.js:9", "fetch"),
                f(Cap::EnvRead, "b.js:2", "process.env"),
                f(Cap::EnvRead, "b.js:3", "process[k]"),
            ],
        );
        let d = diff(&base, &head);
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].added[0].cap, Cap::NetClient);
        assert_eq!(d[0].removed, vec![Cap::FsWrite]);
        assert_eq!(d[0].new_evidence[0].cap, Cap::EnvRead);
        assert!(is_escalation(&d));
        assert!(diff(&head, &head).is_empty());
        assert!(
            render(&d).contains("x 1.0.0 → 1.0.1 gains net.client"),
            "{}",
            render(&d)
        );
    }
}
