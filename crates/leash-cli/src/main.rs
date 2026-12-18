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
  leash lock [--dir DIR]           write DIR/leash.lock from package-lock.json or pnpm-lock.yaml
  leash diff BASE [HEAD] [--json]  compare two leash.lock files (HEAD defaults to ./leash.lock);
                                   exits 1 when any package gains a capability
  leash check [--dir DIR] [--base BASE] [--json]
                                   check DIR/leash.lock against DIR/leash.policy.toml; packages
                                   not in BASE (default: all) count as new; exits 1 on violations

env:
  LEASH_CACHE  tarball cache directory (default: $XDG_CACHE_HOME/leash or ~/.cache/leash)";

/// Largest tarball we will download.
const MAX_TARBALL: u64 = 256 << 20;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let result = match args.first().map(String::as_str) {
        Some("lock") => lock(&args[1..]),
        Some("diff") => diff(&args[1..]),
        Some("check") => check(&args[1..]),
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
    let (source, nodes) = leash_js::read_lockfile(&dir)?;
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

/// Exit codes are documented in `leash_core::policy`.
fn check(args: &[String]) -> Result<ExitCode, String> {
    let (mut dir, mut base, mut json) = (PathBuf::from("."), None, false);
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--dir" => dir = PathBuf::from(it.next().ok_or(USAGE)?),
            "--base" => base = Some(PathBuf::from(it.next().ok_or(USAGE)?)),
            "--json" => json = true,
            _ => return Err(USAGE.into()),
        }
    }
    let read = |p: &Path| fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()));
    let read_lock = |p: &Path| Lock::from_toml(&read(p)?).map_err(|e| format!("{}: {e}", p.display()));
    let policy_file = dir.join("leash.policy.toml");
    let policy = leash_core::policy::Policy::from_toml(&read(&policy_file)?)
        .map_err(|e| format!("{}: {e}", policy_file.display()))?;
    let lock = read_lock(&dir.join("leash.lock"))?;
    let base = base.as_deref().map(read_lock).transpose()?;

    let violations = policy.check(&lock, base.as_ref());
    if json {
        println!("{}", serde_json::to_string_pretty(&violations).expect("serializable"));
    } else {
        print!("{}", leash_core::policy::render(&violations));
    }
    Ok(if violations.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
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
