//! `leash lock` against in-process registries on 127.0.0.1: credentials go only where they belong.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use sha2::Digest;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::{Arc, Mutex};
use std::{fs, thread};

const TOKEN: &str = "s3cret-registry-token";

/// (path, Authorization header) of each request a server received.
type Log = Arc<Mutex<Vec<(String, Option<String>)>>>;

/// An HTTP server on 127.0.0.1 answering each request with `respond(path, authorization)`.
fn serve(respond: impl Fn(&str, Option<&str>) -> Vec<u8> + Send + 'static) -> (String, Log) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let log = Log::default();
    let seen = log.clone();
    thread::spawn(move || {
        for stream in listener.incoming() {
            let stream = stream.unwrap();
            let mut lines = BufReader::new(&stream).lines().map(Result::unwrap);
            let path = lines.next().unwrap().split(' ').nth(1).unwrap().to_string();
            let headers: Vec<String> = lines.take_while(|l| !l.is_empty()).collect();
            let auth = headers.iter().find_map(|h| {
                let (k, v) = h.split_once(':')?;
                k.eq_ignore_ascii_case("authorization").then(|| v.trim().to_string())
            });
            let reply = respond(&path, auth.as_deref());
            seen.lock().unwrap().push((path, auth));
            (&stream).write_all(&reply).unwrap();
        }
    });
    (base, log)
}

fn response(status: &str, headers: &str, body: &[u8]) -> Vec<u8> {
    let head = format!(
        "HTTP/1.1 {status}\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    [head.as_bytes(), body].concat()
}

fn tarball(name: &str) -> Vec<u8> {
    let gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    let mut tar = tar::Builder::new(gz);
    let pj = format!(r#"{{"name": "{name}", "version": "1.0.0"}}"#);
    let mut h = tar::Header::new_gnu();
    h.set_size(pj.len() as u64);
    h.set_mode(0o644);
    h.set_cksum();
    tar.append_data(&mut h, "package/package.json", pj.as_bytes()).unwrap();
    tar.into_inner().unwrap().finish().unwrap()
}

fn integrity(tgz: &[u8]) -> String {
    format!("sha512-{}", B64.encode(sha2::Sha512::digest(tgz)))
}

fn project(name: &str, files: &[(&str, String)]) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("registry").join(name);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    for (f, src) in files {
        fs::write(dir.join(f), src).unwrap();
    }
    dir
}

/// `leash lock` with only `vars` in the environment and an empty cache, so every tarball is fetched.
fn lock(dir: &Path, vars: &[(&str, &str)]) -> Output {
    let _ = fs::remove_dir_all(dir.join("cache"));
    Command::new(env!("CARGO_BIN_EXE_leash"))
        .args(["lock", "--dir", dir.to_str().unwrap()])
        .env_clear()
        .env("HOME", dir.join("home")) // keep the tester's own ~/.npmrc out of it
        .env("LEASH_CACHE", dir.join("cache"))
        .envs(vars.iter().copied())
        .output()
        .unwrap()
}

/// Every file under `dir`, recursively: (path, contents).
fn files(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut out = Vec::new();
    for e in fs::read_dir(dir).into_iter().flatten().map(Result::unwrap) {
        if e.path().is_dir() {
            out.extend(files(&e.path()));
        } else {
            out.push((e.path(), fs::read(e.path()).unwrap()));
        }
    }
    out
}

fn contains(haystack: &[u8], needle: &str) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle.as_bytes())
}

#[test]
fn token_goes_only_to_its_registry() {
    let (a, b, c) = (tarball("a"), tarball("b"), tarball("c"));
    let (b2, c2) = (b.clone(), c.clone());
    let (other, other_log) = serve(move |path, _| match path {
        "/b.tgz" => response("200 OK", "", &b2),
        "/c.tgz" => response("200 OK", "", &c2),
        _ => response("404 Not Found", "", b""),
    });
    let redirect = format!("Location: {other}/c.tgz\r\n");
    let a2 = a.clone();
    let (private, private_log) = serve(move |path, auth| {
        if auth != Some(&format!("Bearer {TOKEN}")) {
            return response("401 Unauthorized", "", b"");
        }
        match path {
            "/npm/a/-/a-1.0.0.tgz" => response("200 OK", "", &a2),
            "/npm/c/-/c-1.0.0.tgz" => response("302 Found", &redirect, b""),
            _ => response("404 Not Found", "", b""),
        }
    });
    let entry =
        |url: String, tgz: &[u8]| serde_json::json!({"version": "1.0.0", "resolved": url, "integrity": integrity(tgz)});
    let package_lock = serde_json::json!({"lockfileVersion": 3, "packages": {
        "": {"dependencies": {"a": "1.0.0", "b": "1.0.0", "c": "1.0.0"}},
        "node_modules/a": entry(format!("{private}/npm/a/-/a-1.0.0.tgz"), &a),
        "node_modules/b": entry(format!("{other}/b.tgz"), &b),
        "node_modules/c": entry(format!("{private}/npm/c/-/c-1.0.0.tgz"), &c),
    }});
    let npmrc = format!(
        "{}/npm/:_authToken=${{CORP_TOKEN}}\n",
        private.strip_prefix("http:").unwrap()
    );
    let dir = project(
        "token",
        &[("package-lock.json", package_lock.to_string()), (".npmrc", npmrc)],
    );

    let o = lock(&dir, &[("CORP_TOKEN", TOKEN)]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let private_log = private_log.lock().unwrap().clone();
    assert_eq!(private_log.len(), 2, "{private_log:?}");
    assert!(
        private_log
            .iter()
            .all(|(_, auth)| auth.as_deref() == Some(&format!("Bearer {TOKEN}")))
    );
    // b is another host; c redirected there. Neither may see the token.
    let other_log = other_log.lock().unwrap().clone();
    let mut paths: Vec<&str> = other_log.iter().map(|(p, _)| p.as_str()).collect();
    paths.sort();
    assert_eq!(paths, ["/b.tgz", "/c.tgz"]);
    assert!(other_log.iter().all(|(_, auth)| auth.is_none()), "{other_log:?}");
    // Nor the lockfile, the output or the cache.
    for (path, data) in files(&dir)
        .into_iter()
        .chain([("stdout".into(), o.stdout), ("stderr".into(), o.stderr)])
    {
        if !path.ends_with(".npmrc") {
            let name = path.display().to_string();
            assert!(
                !contains(&data, TOKEN) && !name.contains(TOKEN),
                "token leaked into {name}"
            );
        }
    }
    assert!(dir.join("leash.lock").exists());

    let o = lock(&dir, &[("CORP_TOKEN", "wrong-token-value")]);
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(
        !o.status.success() && err.contains("401") && !err.contains("wrong-token-value"),
        "{err}"
    );

    let o = lock(&dir, &[]);
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(!o.status.success() && err.contains("CORP_TOKEN is not set"), "{err}");
}

#[test]
fn pnpm_scoped_registry_with_basic_auth() {
    let tgz = tarball("@corp/pkg");
    let expected = format!("Basic {}", B64.encode("ci-user:pa55"));
    let body = tgz.clone();
    let (base, log) = serve(move |path, auth| match (path, auth) {
        ("/npm/@corp/pkg/-/pkg-1.0.0.tgz", Some(a)) if a == expected => response("200 OK", "", &body),
        _ => response("401 Unauthorized", "", b""),
    });
    // No `tarball:` field, so the URL is built from `@corp:registry`.
    let pnpm_lock = format!(
        "lockfileVersion: '9.0'\n\npackages:\n\n  '@corp/pkg@1.0.0':\n    resolution: {{integrity: {}}}\n\n\
         snapshots:\n\n  '@corp/pkg@1.0.0': {{}}\n",
        integrity(&tgz)
    );
    let key = format!("{}/npm/", base.strip_prefix("http:").unwrap());
    let npmrc = format!(
        "@corp:registry={base}/npm/\n{key}:username=ci-user\n{key}:_password={}\n",
        B64.encode("pa55")
    );
    let dir = project("pnpm", &[("pnpm-lock.yaml", pnpm_lock), (".npmrc", npmrc)]);

    let o = lock(&dir, &[]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let log = log.lock().unwrap().clone();
    assert_eq!(log.len(), 1, "{log:?}");
    assert_eq!(log[0].0, "/npm/@corp/pkg/-/pkg-1.0.0.tgz");
}
