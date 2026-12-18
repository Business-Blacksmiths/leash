//! package-lock.json (v2/v3), pnpm-lock.yaml (v6/v9) and yarn.lock (v1, Berry) → dependency graph.

mod yarn;

use leash_core::Node;
use std::collections::BTreeMap;
use std::path::Path;

const REGISTRY: &str = "https://registry.npmjs.org";

/// Finds and parses the package-manager lockfile in `dir`.
pub fn read_lockfile(dir: &Path) -> Result<(&'static str, Vec<Node>), String> {
    for (file, parse) in [
        (
            "package-lock.json",
            parse_package_lock as fn(&str) -> Result<Vec<Node>, String>,
        ),
        ("npm-shrinkwrap.json", parse_package_lock),
        ("pnpm-lock.yaml", parse_pnpm_lock),
        ("yarn.lock", yarn::parse_yarn_lock),
    ] {
        let path = dir.join(file);
        if path.exists() {
            let src = std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
            return parse(&src)
                .map(|n| (file, n))
                .map_err(|e| format!("{}: {e}", path.display()));
        }
    }
    Err(format!(
        "no package-lock.json, pnpm-lock.yaml or yarn.lock in {}",
        dir.display()
    ))
}

fn skip(what: &str) {
    eprintln!(
        "leash: warning: skipping {what}: no integrity (git or local dependency); its capabilities are not tracked"
    );
}

pub fn parse_package_lock(src: &str) -> Result<Vec<Node>, String> {
    let v: serde_json::Value = serde_json::from_str(src).map_err(|e| e.to_string())?;
    if v["lockfileVersion"].as_u64().unwrap_or(0) < 2 {
        return Err("lockfileVersion 1 is not supported; regenerate with npm >= 7".into());
    }
    let pkgs = v["packages"].as_object().ok_or("missing \"packages\"")?;

    let mut index = BTreeMap::new();
    let mut nodes = Vec::new();
    for (loc, e) in pkgs {
        // Root, workspace sources, symlinks and bundled deps (analyzed inside their parent's tarball).
        if !loc.contains("node_modules/") || e["link"] == true || e["inBundle"] == true {
            continue;
        }
        let name = e["name"]
            .as_str()
            .unwrap_or_else(|| loc.rsplit_once("node_modules/").map_or(loc, |(_, n)| n));
        let (Some(version), Some(integrity), Some(resolved)) =
            (e["version"].as_str(), e["integrity"].as_str(), e["resolved"].as_str())
        else {
            skip(loc);
            continue;
        };
        index.insert(loc.as_str(), nodes.len());
        nodes.push(Node {
            name: name.into(),
            version: version.into(),
            integrity: integrity.into(),
            resolved: resolved.into(),
            deps: vec![],
        });
    }
    for (loc, &i) in &index {
        let e = &pkgs[*loc];
        for kind in ["dependencies", "optionalDependencies", "peerDependencies"] {
            for dep in e[kind].as_object().into_iter().flat_map(|m| m.keys()) {
                if let Some(j) = resolve(pkgs, loc, dep).and_then(|l| index.get(l.as_str())) {
                    nodes[i].deps.push(*j);
                }
            }
        }
    }
    Ok(nodes)
}

/// Node's lookup: `<from>/node_modules/<name>`, then each ancestor, then the root.
fn resolve(pkgs: &serde_json::Map<String, serde_json::Value>, mut from: &str, name: &str) -> Option<String> {
    loop {
        let cand = if from.is_empty() {
            format!("node_modules/{name}")
        } else {
            format!("{from}/node_modules/{name}")
        };
        if pkgs.contains_key(&cand) {
            return Some(cand);
        }
        if from.is_empty() {
            return None;
        }
        from = from.rfind("/node_modules/").map_or("", |i| &from[..i]);
    }
}

// ponytail: line reader for pnpm's machine-written YAML (fixed 2-space layout), not a YAML parser; swap in one if pnpm changes its emitter
pub fn parse_pnpm_lock(src: &str) -> Result<Vec<Node>, String> {
    let version = src
        .lines()
        .find_map(|l| l.strip_prefix("lockfileVersion:"))
        .map(|v| unquote(v.trim()))
        .unwrap_or("");
    if !(version.starts_with('6') || version.starts_with('9')) {
        return Err(format!(
            "pnpm lockfileVersion {version:?} is not supported (need 6.x or 9.x)"
        ));
    }
    #[derive(Default)]
    struct Entry {
        integrity: Option<String>,
        tarball: Option<String>,
        deps: Vec<String>,
    }
    let mut entries: BTreeMap<String, Entry> = BTreeMap::new();
    let mut in_packages = false;
    let (mut section, mut key, mut in_deps) = ("", String::new(), false);
    for line in src.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let (k, rest) = split_key(t);
        match line.len() - line.trim_start().len() {
            0 => {
                section = k;
                key.clear();
            }
            2 if section == "packages" || section == "snapshots" => {
                key = package_key(k).to_string();
                in_packages = section == "packages";
                if in_packages {
                    entries.entry(key.clone()).or_default();
                }
                in_deps = false;
            }
            4 if !key.is_empty() => {
                in_deps = k == "dependencies" || k == "optionalDependencies";
                if k == "resolution" && in_packages {
                    let e = entries.entry(key.clone()).or_default();
                    e.integrity = flow_field(rest, "integrity");
                    e.tarball = flow_field(rest, "tarball");
                }
            }
            6 if in_deps => {
                let v = unquote(rest);
                if v.starts_with("link:") || v.starts_with("file:") {
                    continue;
                }
                let v = package_key(v);
                // Aliases carry the full target (`string-width@4.2.3`); plain entries carry just the version.
                let target = if v[1..].contains('@') {
                    v.to_string()
                } else {
                    format!("{}@{v}", unquote(k))
                };
                entries.entry(key.clone()).or_default().deps.push(target);
            }
            _ => {}
        }
    }

    let mut index = BTreeMap::new();
    let mut nodes = Vec::new();
    for (key, e) in &entries {
        let Some((name, version)) = split_name_version(key) else {
            continue;
        };
        let Some(integrity) = &e.integrity else {
            skip(key);
            continue;
        };
        let resolved = e.tarball.clone().unwrap_or_else(|| {
            let base = name.rsplit('/').next().unwrap_or(name);
            format!("{REGISTRY}/{name}/-/{base}-{version}.tgz")
        });
        index.insert(key.as_str(), nodes.len());
        nodes.push(Node {
            name: name.into(),
            version: version.into(),
            integrity: integrity.clone(),
            resolved,
            deps: vec![],
        });
    }
    for (key, &i) in &index {
        nodes[i].deps = entries[*key]
            .deps
            .iter()
            .filter_map(|d| index.get(d.as_str()).copied())
            .collect();
    }
    Ok(nodes)
}

fn unquote(s: &str) -> &str {
    s.trim().trim_matches(|c| c == '\'' || c == '"')
}

/// `'@a/b@1.0.0': {x: y}` → (`@a/b@1.0.0`, `{x: y}`).
fn split_key(t: &str) -> (&str, &str) {
    let (k, rest) = if let Some(q @ ('\'' | '"')) = t.chars().next() {
        let end = t[1..].find(q).map_or(t.len(), |i| i + 2);
        (&t[1..end.saturating_sub(1).max(1)], &t[end..])
    } else {
        t.split_once(": ")
            .or_else(|| t.strip_suffix(':').map(|k| (k, "")))
            .unwrap_or((t, ""))
    };
    (k, rest.trim_start_matches(':').trim())
}

/// v6 `/name@1.0.0(peer@2)` and v9 `name@1.0.0(peer@2)` → `name@1.0.0`.
fn package_key(k: &str) -> &str {
    let k = unquote(k);
    let k = k.strip_prefix('/').unwrap_or(k);
    k.split_once('(').map_or(k, |(a, _)| a)
}

/// `@scope/name@1.0.0` → (`@scope/name`, `1.0.0`). Names never contain `@` past a leading scope.
fn split_name_version(k: &str) -> Option<(&str, &str)> {
    let i = k.get(1..)?.find('@')? + 1;
    Some((&k[..i], &k[i + 1..]))
}

/// `{integrity: sha512-x, tarball: https://y}` → field value.
fn flow_field(flow: &str, field: &str) -> Option<String> {
    let start = flow.find(&format!("{field}: "))? + field.len() + 2;
    let v = &flow[start..];
    Some(unquote(&v[..v.find([',', '}']).unwrap_or(v.len())]).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(nodes: &[Node], i: usize) -> Vec<String> {
        nodes[i]
            .deps
            .iter()
            .map(|&d| format!("{}@{}", nodes[d].name, nodes[d].version))
            .collect()
    }

    #[test]
    fn package_lock_nested_resolution() {
        let src = r#"{"lockfileVersion": 3, "packages": {
          "": {"dependencies": {"a": "1"}},
          "node_modules/a": {"version": "1.0.0", "resolved": "https://r/a.tgz", "integrity": "sha512-a", "dependencies": {"b": "2", "c": "1"}},
          "node_modules/a/node_modules/b": {"version": "2.0.0", "resolved": "https://r/b2.tgz", "integrity": "sha512-b2"},
          "node_modules/b": {"version": "1.0.0", "resolved": "https://r/b1.tgz", "integrity": "sha512-b1"},
          "node_modules/c": {"version": "1.0.0", "resolved": "https://r/c.tgz", "integrity": "sha512-c", "dependencies": {"b": "1"}},
          "node_modules/@s/alias": {"name": "real", "version": "3.0.0", "resolved": "https://r/r.tgz", "integrity": "sha512-r"},
          "node_modules/g": {"version": "1.0.0", "resolved": "git+ssh://git@x/g.git#abc"},
          "node_modules/ws": {"resolved": "packages/ws", "link": true}
        }}"#;
        let nodes = parse_package_lock(src).unwrap();
        assert_eq!(nodes.len(), 5);
        let a = nodes.iter().position(|n| n.name == "a").unwrap();
        let c = nodes.iter().position(|n| n.name == "c").unwrap();
        assert_eq!(names(&nodes, a), ["b@2.0.0", "c@1.0.0"]);
        assert_eq!(names(&nodes, c), ["b@1.0.0"]);
        assert!(nodes.iter().any(|n| n.name == "real"));
    }

    #[test]
    fn pnpm_v9_and_v6() {
        let v9 = "lockfileVersion: '9.0'

importers:
  .:
    dependencies:
      chalk:
        specifier: ^5.3.0
        version: 5.3.0

packages:

  '@scope/pkg@1.0.0':
    resolution: {integrity: sha512-s}

  chalk@5.3.0:
    resolution: {integrity: sha512-c}
    engines: {node: '>=12'}

  ws@8.0.0:
    resolution: {integrity: sha512-w, tarball: https://example.invalid/ws.tgz}

  gitdep@1.0.0:
    resolution: {commit: abc, repo: https://x, type: git}

snapshots:

  '@scope/pkg@1.0.0': {}

  chalk@5.3.0:
    dependencies:
      '@scope/pkg': 1.0.0
      ws-alias: ws@8.0.0(bufferutil@4.0.0)
      local: link:../local
";
        let nodes = parse_pnpm_lock(v9).unwrap();
        assert_eq!(nodes.len(), 3);
        let chalk = nodes.iter().position(|n| n.name == "chalk").unwrap();
        assert_eq!(names(&nodes, chalk), ["@scope/pkg@1.0.0", "ws@8.0.0"]);
        assert_eq!(
            nodes[0].resolved,
            "https://registry.npmjs.org/@scope/pkg/-/pkg-1.0.0.tgz"
        );
        assert!(nodes.iter().any(|n| n.resolved == "https://example.invalid/ws.tgz"));

        let v6 = "lockfileVersion: '6.0'

packages:

  /a@1.0.0(react@18.0.0):
    resolution: {integrity: sha512-a}
    dependencies:
      b: 2.0.0
    dev: false

  /b@2.0.0:
    resolution: {integrity: sha512-b}
    dev: false
";
        let nodes = parse_pnpm_lock(v6).unwrap();
        assert_eq!(names(&nodes, 0), ["b@2.0.0"]);
        assert!(parse_pnpm_lock("lockfileVersion: 5.4\n").is_err());
    }
}
