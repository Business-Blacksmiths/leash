//! M0 exit criteria: `leash diff` catches the escalation in five historical attacks.
//! Runs the real binary on packed fixture tarballs; fully offline (`file:` resolved URLs).

use base64::Engine;
use sha2::Digest;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/attacks")
}

fn pack(dir: &Path) -> Vec<u8> {
    let gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    let mut tar = tar::Builder::new(gz);
    tar.append_dir_all("package", dir).unwrap();
    tar.into_inner().unwrap().finish().unwrap()
}

/// Turn `<state>/<pkg dirs>` into a project with tarballs and a flat package-lock.json.
fn project(state: &Path, out: &Path) -> PathBuf {
    let _ = fs::remove_dir_all(out);
    fs::create_dir_all(out.join("tarballs")).unwrap();
    let mut packages = serde_json::Map::new();
    let mut root_deps = serde_json::Map::new();
    let mut dirs: Vec<_> = fs::read_dir(state).unwrap().map(|e| e.unwrap().path()).collect();
    dirs.sort();
    for dir in dirs {
        let pj: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(dir.join("package.json")).unwrap()).unwrap();
        let (name, version) = (pj["name"].as_str().unwrap(), pj["version"].as_str().unwrap());
        let tgz = pack(&dir);
        let file = format!("tarballs/{}-{version}.tgz", name.replace('/', "-"));
        fs::write(out.join(&file), &tgz).unwrap();
        let integrity = format!(
            "sha512-{}",
            base64::engine::general_purpose::STANDARD.encode(sha2::Sha512::digest(&tgz))
        );
        let entry = serde_json::json!({
            "version": version,
            "resolved": format!("file:{file}"),
            "integrity": integrity,
            "dependencies": pj.get("dependencies").cloned().unwrap_or_default(),
        });
        packages.insert(format!("node_modules/{name}"), entry);
        root_deps.insert(name.into(), version.into());
    }
    packages.insert(
        "".into(),
        serde_json::json!({ "name": "app", "dependencies": root_deps }),
    );
    let lock = serde_json::json!({ "name": "app", "lockfileVersion": 3, "requires": true, "packages": packages });
    fs::write(
        out.join("package-lock.json"),
        serde_json::to_string_pretty(&lock).unwrap(),
    )
    .unwrap();
    out.to_path_buf()
}

fn leash(tmp: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_leash"))
        .args(args)
        .env("LEASH_CACHE", tmp.join("cache"))
        .output()
        .unwrap()
}

fn lock(tmp: &Path, proj: &Path) -> String {
    let o = leash(tmp, &["lock", "--dir", proj.to_str().unwrap()]);
    assert!(
        o.status.success(),
        "lock failed: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    fs::read_to_string(proj.join("leash.lock")).unwrap()
}

/// Locks both states, diffs them, and returns (exit code, JSON changes, human output).
fn run(attack: &str) -> (i32, serde_json::Value, String) {
    let tmp = Path::new(env!("CARGO_TARGET_TMPDIR")).join(attack);
    let before = project(&fixtures().join(attack).join("before"), &tmp.join("before"));
    let after = project(&fixtures().join(attack).join("after"), &tmp.join("after"));
    let first = lock(&tmp, &after);
    assert_eq!(
        first,
        lock(&tmp, &after),
        "leash.lock must be byte-identical across runs"
    );
    lock(&tmp, &before);

    let (b, a) = (before.join("leash.lock"), after.join("leash.lock"));
    let same = leash(&tmp, &["diff", b.to_str().unwrap(), b.to_str().unwrap()]);
    assert_eq!(same.status.code(), Some(0), "no-op diff must not alert");

    let json = leash(&tmp, &["diff", b.to_str().unwrap(), a.to_str().unwrap(), "--json"]);
    let human = leash(&tmp, &["diff", b.to_str().unwrap(), a.to_str().unwrap()]);
    let fmt = |f| leash(&tmp, &["diff", b.to_str().unwrap(), a.to_str().unwrap(), "--format", f]);
    assert_eq!(fmt("json").stdout, json.stdout, "--json is --format json");
    let md = fmt("markdown");
    assert_eq!(md.status.code(), json.status.code());
    assert!(
        md.stdout.starts_with(b"<!-- leash:diff -->\n"),
        "{attack}: markdown needs the marker"
    );
    let changes = serde_json::from_slice(&json.stdout).unwrap();
    (
        json.status.code().unwrap(),
        changes,
        String::from_utf8(human.stdout).unwrap(),
    )
}

/// Asserts `pkg` escalated by exactly `caps`, at high severity.
fn assert_escalation(attack: &str, pkg: &str, new_package: bool, caps: &[&str]) {
    let (code, changes, human) = run(attack);
    assert_eq!(code, 1, "{attack}: escalation must exit 1\n{human}");
    let c = changes
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == pkg)
        .unwrap_or_else(|| panic!("{attack}: no change for {pkg}\n{human}"));
    let added: Vec<&str> = c["added"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["cap"].as_str().unwrap())
        .collect();
    assert_eq!(added, caps, "{attack}\n{human}");
    assert_eq!(c["new_package"], new_package);
    assert!(
        c["added"].as_array().unwrap().iter().any(|a| a["severity"] == "high"),
        "{attack}: expected a high-severity escalation"
    );
    assert!(
        c["added"]
            .as_array()
            .unwrap()
            .iter()
            .all(|a| !a["locations"].as_array().unwrap().is_empty()),
        "{attack}: evidence required"
    );
    println!("{attack}:\n{human}");
}

#[test]
fn event_stream() {
    assert_escalation("event-stream", "flatmap-stream", true, &["code.dynamic", "env.read"]);
    // The parent's effective capabilities pick it up too.
    let lock =
        fs::read_to_string(Path::new(env!("CARGO_TARGET_TMPDIR")).join("event-stream/after/leash.lock")).unwrap();
    let es = lock
        .split("[[package]]")
        .find(|p| p.contains("name = \"event-stream\""))
        .unwrap();
    assert!(
        es.contains("direct = []") && es.contains("effective = [\"code.dynamic\", \"env.read\"]"),
        "{es}"
    );
}

#[test]
fn ua_parser_js() {
    assert_escalation("ua-parser-js", "ua-parser-js", false, &["install.script", "proc.spawn"]);
}

#[test]
fn debug_2025() {
    assert_escalation("debug-2025", "debug", false, &["global.mutate", "net.client"]);
}

#[test]
fn eslint_scope() {
    assert_escalation(
        "eslint-scope",
        "eslint-scope",
        false,
        &["code.dynamic", "install.script", "net.client"],
    );
}

#[test]
fn shai_hulud() {
    assert_escalation(
        "shai-hulud",
        "@ctrl/tinycolor",
        false,
        &[
            "env.read",
            "fs.read",
            "fs.write",
            "install.script",
            "net.client",
            "proc.spawn",
        ],
    );
}

#[test]
fn tampered_tarball_is_rejected() {
    let tmp = Path::new(env!("CARGO_TARGET_TMPDIR")).join("tampered");
    let proj = project(&fixtures().join("debug-2025/after"), &tmp.join("proj"));
    let tgz = proj.join("tarballs/debug-4.4.2.tgz");
    let mut bytes = fs::read(&tgz).unwrap();
    *bytes.last_mut().unwrap() ^= 1;
    fs::write(&tgz, bytes).unwrap();
    let o = leash(&tmp, &["lock", "--dir", proj.to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&o.stderr).contains("integrity mismatch"));
    assert!(!proj.join("leash.lock").exists(), "no partial lockfile on failure");
}
