use base64::Engine;
use leash_core::{Finding, Lock, Node};
use sha2::Digest;
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::{env, fs, thread};

const USAGE: &str = "usage:
  leash lock [--dir DIR]           write DIR/leash.lock from package-lock.json, pnpm-lock.yaml or yarn.lock
  leash diff BASE [HEAD] [--json]  compare two leash.lock files (HEAD defaults to ./leash.lock);
                                   exits 1 when any package gains a capability

env:
  LEASH_CACHE  tarball cache directory (default: $XDG_CACHE_HOME/leash or ~/.cache/leash)";

/// Largest tarball we will download.
const MAX_TARBALL: u64 = 256 << 20;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let result = match args.first().map(String::as_str) {
        Some("lock") => lock(&args[1..]),
        Some("diff") => diff(&args[1..]),
        _ => Err(USAGE.into()),
    };
    result.unwrap_or_else(|e| {
        eprintln!("leash: {e}");
        ExitCode::from(2)
    })
}

fn lock(args: &[String]) -> Result<ExitCode, String> {
    let dir = match args {
        [] => PathBuf::from("."),
        [flag, d] if flag == "--dir" => PathBuf::from(d),
        _ => return Err(USAGE.into()),
    };
    let (source, mut nodes) = leash_js::read_lockfile(&dir)?;
    // Only Berry leaves integrity empty on purpose; elsewhere an empty one must still fail verification.
    if source == "yarn.lock" {
        fill_integrity(&mut nodes)?;
    }
    let unique: Vec<&Node> = nodes
        .iter()
        .map(|n| (n.integrity.as_str(), n))
        .collect::<BTreeMap<_, _>>()
        .into_values()
        .collect();
    let cache = cache_dir()?;

    let results = parallel(&unique, |n| {
        fetch(&dir, &cache, n)
            .and_then(|tgz| leash_js::analyze_tarball(&tgz))
            .map_err(|e| format!("{}@{}: {e}", n.name, n.version))
    });
    let mut findings: HashMap<String, Vec<Finding>> = HashMap::new();
    let mut errors = Vec::new();
    for (n, r) in unique.iter().zip(results) {
        match r {
            Ok(f) => drop(findings.insert(n.integrity.clone(), f)),
            Err(e) => errors.push(e),
        }
    }
    // A partial lockfile would look like a clean one, so any failure aborts.
    if !errors.is_empty() {
        return Err(format!(
            "could not analyze {} package(s):\n  {}",
            errors.len(),
            errors.join("\n  ")
        ));
    }

    let lock = leash_core::build_lock("npm", &nodes, &findings);
    let out = dir.join("leash.lock");
    fs::write(&out, lock.to_toml()).map_err(|e| format!("{}: {e}", out.display()))?;
    let with_caps = lock.packages.iter().filter(|p| !p.direct.is_empty()).count();
    eprintln!(
        "leash: wrote {} from {source}: {} packages, {with_caps} with direct capabilities",
        out.display(),
        lock.packages.len()
    );
    Ok(ExitCode::SUCCESS)
}

fn diff(args: &[String]) -> Result<ExitCode, String> {
    let json = args.iter().any(|a| a == "--json");
    let files: Vec<&str> = args.iter().map(String::as_str).filter(|a| *a != "--json").collect();
    let (base, head) = match files[..] {
        [b] => (b, "leash.lock"),
        [b, h] => (b, h),
        _ => return Err(USAGE.into()),
    };
    let read = |p: &str| {
        let src = fs::read_to_string(p).map_err(|e| format!("{p}: {e}"))?;
        Lock::from_toml(&src).map_err(|e| format!("{p}: {e}"))
    };
    let changes = leash_core::diff(&read(base)?, &read(head)?);
    if json {
        println!("{}", serde_json::to_string_pretty(&changes).expect("serializable"));
    } else {
        print!("{}", leash_core::render(&changes));
    }
    Ok(if leash_core::is_escalation(&changes) {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    })
}

/// Map `f` over `items` on a small thread pool, preserving order.
fn parallel<T: Sync, R: Send>(items: &[T], f: impl Fn(&T) -> R + Sync) -> Vec<R> {
    let next = AtomicUsize::new(0);
    let slots: Vec<Mutex<Option<R>>> = items.iter().map(|_| Mutex::new(None)).collect();
    let workers = thread::available_parallelism().map_or(4, |n| n.get()) * 2; // fetches are I/O-bound
    thread::scope(|s| {
        for _ in 0..workers.min(items.len()) {
            s.spawn(|| {
                loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    let Some(item) = items.get(i) else { break };
                    *slots[i].lock().unwrap() = Some(f(item));
                }
            });
        }
    });
    slots
        .into_iter()
        .map(|m| m.into_inner().unwrap().expect("every slot filled"))
        .collect()
}

fn cache_dir() -> Result<PathBuf, String> {
    if let Some(d) = env::var_os("LEASH_CACHE") {
        return Ok(PathBuf::from(d));
    }
    if let Some(d) = env::var_os("XDG_CACHE_HOME") {
        return Ok(PathBuf::from(d).join("leash"));
    }
    env::var_os("HOME")
        .map(|h| PathBuf::from(h).join(".cache/leash"))
        .ok_or_else(|| "set LEASH_CACHE or HOME".into())
}

/// Strongest hash in an SRI string like `sha512-AAA… sha1-BBB…` → (algorithm, digest bytes).
fn pick_hash(integrity: &str) -> Result<(&str, Vec<u8>), String> {
    let mut best: Option<(usize, &str, &str)> = None;
    for part in integrity.split_whitespace() {
        let Some((alg, b64)) = part.split_once('-') else {
            continue;
        };
        let Some(rank) = ["sha1", "sha256", "sha384", "sha512"].iter().position(|a| *a == alg) else {
            continue;
        };
        if best.is_none_or(|(r, ..)| rank > r) {
            best = Some((rank, alg, b64));
        }
    }
    let (_, alg, b64) = best.ok_or_else(|| format!("unsupported integrity {integrity:?}"))?;
    let digest = base64::engine::general_purpose::STANDARD
        .decode(b64)
        .map_err(|e| format!("bad integrity: {e}"))?;
    Ok((alg, digest))
}

fn verify(data: &[u8], alg: &str, expected: &[u8]) -> Result<(), String> {
    let actual: Vec<u8> = match alg {
        "sha512" => sha2::Sha512::digest(data).to_vec(),
        "sha384" => sha2::Sha384::digest(data).to_vec(),
        "sha256" => sha2::Sha256::digest(data).to_vec(),
        _ => sha1::Sha1::digest(data).to_vec(),
    };
    if actual == expected {
        Ok(())
    } else {
        Err(format!("integrity mismatch ({alg})"))
    }
}

/// Tarball bytes, verified against the lockfile integrity. Registry tarballs are cached by hash.
fn fetch(project: &Path, cache: &Path, n: &Node) -> Result<Vec<u8>, String> {
    let (alg, expected) = pick_hash(&n.integrity)?;
    if let Some(rel) = n.resolved.strip_prefix("file:") {
        let data = fs::read(project.join(rel)).map_err(|e| format!("{rel}: {e}"))?;
        verify(&data, alg, &expected)?;
        return Ok(data);
    }
    let hex: String = expected.iter().map(|b| format!("{b:02x}")).collect();
    let file = cache.join("tarballs").join(format!("{alg}-{hex}.tgz"));
    if let Ok(data) = fs::read(&file)
        && verify(&data, alg, &expected).is_ok()
    {
        return Ok(data);
    }
    let data = ureq::get(&n.resolved)
        .call()
        .and_then(|mut r| r.body_mut().with_config().limit(MAX_TARBALL).read_to_vec())
        .map_err(|e| format!("{}: {e}", n.resolved))?;
    verify(&data, alg, &expected)?;
    fs::create_dir_all(file.parent().unwrap()).map_err(|e| e.to_string())?;
    let tmp = file.with_extension(format!("tmp{}", std::process::id()));
    fs::write(&tmp, &data)
        .and_then(|_| fs::rename(&tmp, &file))
        .map_err(|e| format!("cache {}: {e}", file.display()))?;
    Ok(data)
}

/// yarn Berry pins only Yarn's own zip checksum, so its nodes arrive with an empty integrity (see leash-js
/// `lockfile/yarn.rs` for the trust difference). Take `dist.integrity` from the registry's version document
/// instead; `fetch` then verifies the tarball against it. Any lookup failure aborts the lock.
// ponytail: one metadata request per package on every run, even with a warm tarball cache; cache name@version → SRI if lock time matters
fn fill_integrity(nodes: &mut [Node]) -> Result<(), String> {
    let todo: Vec<usize> = (0..nodes.len()).filter(|&i| nodes[i].integrity.is_empty()).collect();
    if todo.is_empty() {
        return Ok(());
    }
    eprintln!(
        "leash: warning: {} package(s) have no registry hash in the lockfile (yarn Berry); verifying them against registry metadata instead",
        todo.len()
    );
    let found = parallel(&todo, |&i| {
        registry_integrity(&nodes[i]).map_err(|e| format!("{}@{}: {e}", nodes[i].name, nodes[i].version))
    });
    let errors: Vec<String> = todo
        .iter()
        .zip(found)
        .filter_map(|(&i, r)| r.map(|sri| nodes[i].integrity = sri).err())
        .collect();
    if !errors.is_empty() {
        return Err(format!(
            "no registry integrity for {} package(s):\n  {}",
            errors.len(),
            errors.join("\n  ")
        ));
    }
    Ok(())
}

/// `<registry>/<name>/-/<file>.tgz` → `dist.integrity` from `<registry>/<name>/<version>`.
fn registry_integrity(n: &Node) -> Result<String, String> {
    let (pkg, _) = n
        .resolved
        .split_once("/-/")
        .ok_or_else(|| format!("{}: not a registry tarball URL", n.resolved))?;
    let url = format!("{pkg}/{}", n.version);
    let body = ureq::get(&url)
        .call()
        .and_then(|mut r| r.body_mut().read_to_string())
        .map_err(|e| format!("{url}: {e}"))?;
    let doc: serde_json::Value = serde_json::from_str(&body).map_err(|e| format!("{url}: {e}"))?;
    doc["dist"]["integrity"]
        .as_str()
        .map(String::from)
        .ok_or_else(|| format!("{url}: no dist.integrity"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Write};

    #[test]
    fn berry_integrity_from_registry_metadata() {
        let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", server.local_addr().unwrap());
        thread::spawn(move || {
            for mut s in server.incoming().flatten() {
                let mut lines = BufReader::new(&s).lines().map_while(Result::ok);
                let first = lines.next().unwrap_or_default();
                lines.find(|l| l.is_empty()); // drain headers
                let (status, body) = if first.starts_with("GET /@s/a/1.0.0 ") {
                    ("200 OK", r#"{"dist":{"integrity":"sha512-abc"}}"#)
                } else {
                    ("404 Not Found", "{}")
                };
                let _ = write!(
                    s,
                    "HTTP/1.1 {status}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
            }
        });
        let node = |v: &str| Node {
            name: "@s/a".into(),
            version: v.into(),
            integrity: String::new(),
            resolved: format!("{base}/@s/a/-/a-{v}.tgz"),
            deps: vec![],
        };
        let mut nodes = [node("1.0.0")];
        fill_integrity(&mut nodes).unwrap();
        assert_eq!(nodes[0].integrity, "sha512-abc");
        // Fail closed: a package the registry does not vouch for aborts the lock.
        let err = fill_integrity(&mut [node("2.0.0")]).unwrap_err();
        assert!(err.contains("@s/a@2.0.0"), "{err}");
    }
}
