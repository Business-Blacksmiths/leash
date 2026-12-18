//! yarn.lock → dependency graph: classic v1 (yarn 1) and Berry (yarn 2+, `__metadata.version` 4 to 10).
//!
//! Classic entries pin `resolved` and a registry SRI `integrity`, so they verify exactly like package-lock.
//!
//! Berry entries pin only `checksum`: a hash of Yarn's own zip re-pack of the tarball, which Leash cannot
//! recompute. Berry nodes therefore come out with an **empty `integrity`**, and `leash lock` fills it from the
//! registry's `dist.integrity` before fetching (leash-cli `fill_integrity`). An empty integrity never verifies,
//! so a Berry node nobody filled fails the lock instead of being analyzed unverified.
//!
//! Trust difference: a package-lock or yarn v1 hash proves Leash analyzed the bytes the developer installed.
//! A Berry hash only proves the tarball matches what the registry says *now*. A registry that served different
//! bytes for an already-locked version would get past Leash (Yarn's own checksum would still catch it at install).
//!
//! `patch:` entries are analyzed as the unpatched package, with a warning. `workspace:` entries are first-party and
//! skipped. git, file, link, portal, exec and URL entries are skipped with a warning, like package-lock's.

use super::{REGISTRY, skip, split_name_version, unquote};
use leash_core::Node;
use std::collections::HashMap;

/// One top-level entry: its descriptors (`a@^1, a@^1.1`), scalar fields, and `(name, range)` dependencies.
#[derive(Default)]
struct Entry<'a> {
    keys: Vec<&'a str>,
    fields: HashMap<&'a str, &'a str>,
    deps: Vec<(&'a str, &'a str)>,
}

// ponytail: line reader for Yarn's machine-written output (2-space indent, one entry per top-level key), not a YAML parser
pub fn parse_yarn_lock(src: &str) -> Result<Vec<Node>, String> {
    let mut entries: Vec<Entry> = Vec::new();
    let mut in_deps = false;
    for line in src.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let indent = line.len() - line.trim_start().len();
        if indent == 0 {
            let keys = t.strip_suffix(':').unwrap_or(t).split(", ").map(unquote).collect();
            entries.push(Entry {
                keys,
                ..Default::default()
            });
            in_deps = false;
            continue;
        }
        let Some(e) = entries.last_mut() else { continue };
        let (k, v) = field(t);
        match indent {
            2 => {
                in_deps = k == "dependencies" || k == "optionalDependencies";
                e.fields.insert(k, v);
            }
            4 if in_deps => e.deps.push((k, v)),
            _ => {}
        }
    }

    match entries.iter().find(|e| e.keys == ["__metadata"]) {
        Some(meta) => {
            let version = meta.fields.get("version").copied().unwrap_or("");
            if !matches!(version.parse::<u32>(), Ok(4..=10)) {
                return Err(format!(
                    "yarn Berry lockfile version {version:?} is not supported (need 4 to 10)"
                ));
            }
            // Berry < 8 writes dependency ranges without the default `npm:` protocol; keys always carry it.
            Ok(graph(&entries, berry_node, |name, range| {
                if range.contains(':') {
                    format!("{name}@{range}")
                } else {
                    format!("{name}@npm:{range}")
                }
            }))
        }
        None if src.contains("# yarn lockfile v1") => {
            Ok(graph(&entries, classic_node, |name, range| format!("{name}@{range}")))
        }
        None => Err("neither a yarn v1 nor a yarn Berry lockfile".into()),
    }
}

/// Nodes for the entries `node` accepts; a dependency is an edge when its descriptor is one of an entry's keys.
fn graph(entries: &[Entry], node: fn(&Entry) -> Option<Node>, descriptor: fn(&str, &str) -> String) -> Vec<Node> {
    let mut index = HashMap::new(); // descriptor → node, `None` for a skipped entry
    let (mut nodes, mut kept) = (Vec::new(), Vec::new());
    for e in entries {
        let n = node(e);
        index.extend(e.keys.iter().map(|k| (*k, n.as_ref().map(|_| nodes.len()))));
        if let Some(n) = n {
            nodes.push(n);
            kept.push(e);
        }
    }
    // Berry drops a descriptor that package.json `resolutions` remapped (`got@npm:^12` → only `got@npm:11.8.2` is
    // a key), so such an edge goes to the package's only locked version.
    // ponytail: guesses instead of reading `resolutions`; a remapped dep with several locked versions loses its edge
    let mut only: HashMap<&str, Option<usize>> = HashMap::new();
    for (i, n) in nodes.iter().enumerate() {
        let o = only.entry(&n.name).or_insert(Some(i));
        if o.is_some_and(|j| nodes[j].version != n.version) {
            *o = None;
        }
    }
    let deps: Vec<Vec<usize>> = kept
        .iter()
        .map(|e| {
            e.deps
                .iter()
                .filter_map(|&(name, range)| {
                    let d = descriptor(name, range);
                    match index.get(d.as_str()) {
                        Some(target) => *target,
                        None => only.get(name).copied().flatten().or_else(|| {
                            eprintln!("leash: warning: yarn.lock has no entry for {d}; its capabilities do not propagate to dependents");
                            None
                        }),
                    }
                })
                .collect()
        })
        .collect();
    for (n, d) in nodes.iter_mut().zip(deps) {
        n.deps = d;
    }
    nodes
}

/// Classic: `"wrap@npm:b@^2.0.0", b@^2.0.0:` with `version`, `resolved` (`url#sha1`) and `integrity`.
fn classic_node(e: &Entry) -> Option<Node> {
    let key = *e.keys.first()?;
    let (Some(version), Some(integrity), Some(resolved)) = (
        e.fields.get("version"),
        e.fields.get("integrity").filter(|i| !i.is_empty()), // empty means "fill from registry" (Berry only)
        e.fields.get("resolved"),
    ) else {
        // ponytail: pre-1.10 entries pin only a sha1 in `resolved`'s #fragment and are skipped like any
        // integrity-less entry; turn that fragment into `sha1-` SRI if real lockfiles still have them
        skip(key);
        return None;
    };
    let (name, range) = split_name_version(key).unwrap_or((key, ""));
    // `wrap@npm:b@^2.0.0` installs `b`.
    let name = range
        .strip_prefix("npm:")
        .and_then(split_name_version)
        .map_or(name, |(real, _)| real);
    Some(Node {
        name: name.into(),
        version: version.to_string(),
        integrity: integrity.to_string(),
        // The fragment is Yarn's sha1, not part of the URL.
        resolved: resolved.split_once('#').map_or(*resolved, |(url, _)| url).into(),
        deps: vec![],
    })
}

/// Berry: `resolution: "<name>@npm:<version>"`, or `"<name>@patch:<name>@npm%3A<version>#<patch>::<params>"`.
fn berry_node(e: &Entry) -> Option<Node> {
    let res = *e.fields.get("resolution")?; // `__metadata` has none
    let (name, reference) = split_name_version(res).unwrap_or((res, ""));
    let patch = reference.strip_prefix("patch:");
    let version = match patch {
        // The patch's source locator, URL-encoded: `c@npm%3A2.0.0`.
        Some(p) => split_name_version(p).and_then(|(_, r)| r.strip_prefix("npm%3A")),
        None => reference.strip_prefix("npm:"),
    }
    // Drop `#<patch file>` and `::<params>`. ponytail: `::__archiveUrl=` (non-standard registry tarball path) is
    // ignored, so such a package is fetched from the conventional URL below and fails the lock if it isn't there.
    .map(|v| v.split(['#', ':']).next().unwrap_or(v));
    let Some(version) = version else {
        if !reference.starts_with("workspace:") {
            skip(res);
        }
        return None;
    };
    if patch.is_some() {
        eprintln!(
            "leash: warning: {name}@{version}: yarn `patch:` is not applied; its capabilities are those of the unpatched package"
        );
    }
    // Same conventional tarball URL as pnpm-lock entries without a `tarball`.
    let base = name.rsplit('/').next().unwrap_or(name);
    Some(Node {
        name: name.into(),
        version: version.into(),
        integrity: String::new(),
        resolved: format!("{REGISTRY}/{name}/-/{base}-{version}.tgz"),
        deps: vec![],
    })
}

/// `version "1.0.0"` (v1) or `version: 1.0.0` (Berry), key optionally quoted → (`version`, `1.0.0`).
fn field(t: &str) -> (&str, &str) {
    let (k, v) = match t.strip_prefix('"') {
        Some(q) => q.split_once('"').unwrap_or((q, "")),
        None => t.split_at(t.find([' ', ':']).unwrap_or(t.len())),
    };
    (k, unquote(v.trim_start_matches(':')))
}

#[cfg(test)]
mod tests {
    use super::super::parse_package_lock;
    use super::*;
    use std::collections::BTreeSet;

    /// Order-independent view of a graph: one line per node with its sorted deps.
    fn view(nodes: &[Node]) -> BTreeSet<String> {
        nodes
            .iter()
            .map(|n| {
                let mut deps: Vec<_> = n
                    .deps
                    .iter()
                    .map(|&d| format!("{}@{}", nodes[d].name, nodes[d].version))
                    .collect();
                deps.sort();
                format!(
                    "{}@{} {} {} -> {}",
                    n.name,
                    n.version,
                    n.integrity,
                    n.resolved,
                    deps.join(", ")
                )
            })
            .collect()
    }

    /// The project all three lockfiles describe: a scoped package, an `npm:` alias (`wrap` → `b@2`),
    /// a multi-spec key, two versions of `c` (one nested under `@scope/a` in npm's tree) and an optional dep.
    const NPM: &str = r#"{"lockfileVersion": 3, "packages": {
      "": {"dependencies": {"@scope/a": "^1.0.0", "b": "^1.0.0", "c": "^1.0.0", "wrap": "npm:b@^2.0.0"}},
      "node_modules/@scope/a": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/@scope/a/-/a-1.0.0.tgz",
        "integrity": "sha512-A", "dependencies": {"b": "^1.1.0", "c": "^2.0.0"}},
      "node_modules/@scope/a/node_modules/c": {"version": "2.0.0",
        "resolved": "https://registry.npmjs.org/c/-/c-2.0.0.tgz", "integrity": "sha512-C2"},
      "node_modules/b": {"version": "1.1.0", "resolved": "https://registry.npmjs.org/b/-/b-1.1.0.tgz", "integrity": "sha512-B1"},
      "node_modules/c": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/c/-/c-1.0.0.tgz", "integrity": "sha512-C1"},
      "node_modules/wrap": {"name": "b", "version": "2.0.0", "resolved": "https://registry.npmjs.org/b/-/b-2.0.0.tgz",
        "integrity": "sha512-B2", "optionalDependencies": {"c": "^1.0.0"}}
    }}"#;

    #[test]
    fn yarn_v1_matches_package_lock() {
        let v1 = r#"# THIS IS AN AUTOGENERATED FILE. DO NOT EDIT THIS FILE DIRECTLY.
# yarn lockfile v1


"@scope/a@^1.0.0":
  version "1.0.0"
  resolved "https://registry.npmjs.org/@scope/a/-/a-1.0.0.tgz#0a"
  integrity sha512-A
  dependencies:
    b "^1.1.0"
    c "^2.0.0"

b@^1.0.0, b@^1.1.0:
  version "1.1.0"
  resolved "https://registry.npmjs.org/b/-/b-1.1.0.tgz#0b"
  integrity sha512-B1

c@^1.0.0:
  version "1.0.0"
  resolved "https://registry.npmjs.org/c/-/c-1.0.0.tgz#0c"
  integrity sha512-C1

c@^2.0.0:
  version "2.0.0"
  resolved "https://registry.npmjs.org/c/-/c-2.0.0.tgz#0d"
  integrity sha512-C2

"g@git+https://example.invalid/g.git":
  version "1.0.0"
  resolved "git+https://example.invalid/g.git#abc"

"local@file:./local":
  version "0.0.0"

"wrap@npm:b@^2.0.0":
  version "2.0.0"
  resolved "https://registry.npmjs.org/b/-/b-2.0.0.tgz#0e"
  integrity sha512-B2
  optionalDependencies:
    c "^1.0.0"
"#;
        let nodes = parse_yarn_lock(v1).unwrap();
        assert_eq!(nodes.len(), 5, "git and file entries are skipped");
        let npm = view(&parse_package_lock(NPM).unwrap());
        assert_eq!(npm.len(), 5);
        assert_eq!(view(&nodes), npm);
    }

    #[test]
    fn yarn_berry_matches_package_lock() {
        let berry = r#"# This file is generated by running "yarn install" inside your project.
# Manual changes might be lost - proceed with caution!

__metadata:
  version: 8
  cacheKey: 10c0

"@scope/a@npm:^1.0.0":
  version: 1.0.0
  resolution: "@scope/a@npm:1.0.0"
  dependencies:
    b: "npm:^1.1.0"
    c: "patch:c@npm%3A^2.0.0#~/.yarn/patches/c-npm-2.0.0-abc.patch"
  checksum: 10c0/aa
  languageName: node
  linkType: hard

"app@workspace:.":
  version: 0.0.0-use.local
  resolution: "app@workspace:."
  dependencies:
    "@scope/a": "npm:^1.0.0"
    b: "npm:^1.0.0"
    c: "npm:^1.0.0"
    g: "git+https://example.invalid/g.git"
    wrap: "npm:b@^2.0.0"
  languageName: unknown
  linkType: soft

"b@npm:^1.0.0, b@npm:^1.1.0":
  version: 1.1.0
  resolution: "b@npm:1.1.0"
  checksum: 10c0/b1
  languageName: node
  linkType: hard

"c@npm:^1.0.0":
  version: 1.0.0
  resolution: "c@npm:1.0.0"
  checksum: 10c0/c1
  languageName: node
  linkType: hard

"c@npm:^2.0.0":
  version: 2.0.0
  resolution: "c@npm:2.0.0"
  checksum: 10c0/c2
  languageName: node
  linkType: hard

"c@patch:c@npm%3A^2.0.0#~/.yarn/patches/c-npm-2.0.0-abc.patch":
  version: 2.0.0
  resolution: "c@patch:c@npm%3A2.0.0#~/.yarn/patches/c-npm-2.0.0-abc.patch::version=2.0.0&hash=abc"
  checksum: 10c0/c2p
  languageName: node
  linkType: hard

"g@git+https://example.invalid/g.git":
  version: 1.0.0
  resolution: "g@https://example.invalid/g.git#commit=abc"
  languageName: node
  linkType: hard

"wrap@npm:b@^2.0.0":
  version: 2.0.0
  resolution: "b@npm:2.0.0"
  dependencies:
    c: "npm:^1.0.0"
  dependenciesMeta:
    c:
      optional: true
  checksum: 10c0/b2
  languageName: node
  linkType: hard
"#;
        let nodes = parse_yarn_lock(berry).unwrap();
        // a, b@1, b@2, c@1, c@2, and the patched c@2 analyzed as plain c@2; the workspace and git entry are skipped.
        assert_eq!(nodes.len(), 6);
        assert!(
            nodes.iter().all(|n| n.integrity.is_empty()),
            "Berry pins no registry hash"
        );
        let mut npm = parse_package_lock(NPM).unwrap();
        npm.iter_mut().for_each(|n| n.integrity.clear());
        assert_eq!(view(&nodes), view(&npm));
    }

    #[test]
    fn yarn_berry_v6_and_rejects() {
        let v6 = r#"__metadata:
  version: 6
  cacheKey: 8

"@s/a@npm:^1.0.0":
  version: 1.0.0
  resolution: "@s/a@npm:1.0.0"
  dependencies:
    b: ^2.0.0 || ^3.0.0
    c: ^1.0.0
  checksum: 6b6b
  languageName: node
  linkType: hard

"b@npm:^2.0.0 || ^3.0.0":
  version: 3.1.0
  resolution: "b@npm:3.1.0"
  checksum: 7c7c
  languageName: node
  linkType: hard

"b@npm:^4.0.0":
  version: 4.0.0
  resolution: "b@npm:4.0.0"
  checksum: 7d7d
  languageName: node
  linkType: hard

"c@npm:1.5.0":
  version: 1.5.0
  resolution: "c@npm:1.5.0"
  checksum: 8d8d
  languageName: node
  linkType: hard
"#;
        let nodes = parse_yarn_lock(v6).unwrap();
        assert_eq!(nodes[0].resolved, "https://registry.npmjs.org/@s/a/-/a-1.0.0.tgz");
        // `c: ^1.0.0` was remapped by package.json `resolutions`, so only `c@npm:1.5.0` is a key.
        assert_eq!(nodes[0].deps, [1, 3]);
        assert_eq!((nodes[1].name.as_str(), nodes[1].version.as_str()), ("b", "3.1.0"));
        assert!(parse_yarn_lock("__metadata:\n  version: 11\n").is_err());
        assert!(parse_yarn_lock("lockfileVersion: 3\n").is_err());
    }
}
