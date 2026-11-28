//! `leash check` CLI contract: exit codes, `--base`, `--json`. Offline; locks are built in-process.

use leash_core::{Cap, Confidence, Finding, Node, build_lock};
use std::fs;
use std::path::Path;
use std::process::{Command, Output};

/// A leash.lock with one package per `(name, cap)`.
fn lock(pkgs: &[(&str, Cap)]) -> String {
    let nodes: Vec<Node> = pkgs
        .iter()
        .map(|&(name, _)| Node {
            name: name.into(),
            version: "1.0.0".into(),
            integrity: format!("sha512-{name}"),
            resolved: String::new(),
            deps: vec![],
        })
        .collect();
    let findings = pkgs
        .iter()
        .map(|&(name, cap)| {
            let f = Finding {
                cap,
                location: format!("{name}.js:1"),
                snippet: name.into(),
                confidence: Confidence::StaticCertain,
                suspicious: false,
            };
            (format!("sha512-{name}"), vec![f])
        })
        .collect();
    build_lock("npm", &nodes, &findings).to_toml()
}

#[test]
fn check_cli() {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("check");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let pkgs = [
        ("esbuild", Cap::InstallScript),
        ("evil", Cap::InstallScript),
        ("fetchy", Cap::NetClient),
    ];
    fs::write(dir.join("leash.lock"), lock(&pkgs)).unwrap();
    let base = dir.join("base.lock");
    fs::write(&base, lock(&[("fetchy", Cap::NetClient)])).unwrap();
    let policy = |src: &str| fs::write(dir.join("leash.policy.toml"), src).unwrap();
    let run = |args: &[&str]| -> Output {
        let o = Command::new(env!("CARGO_BIN_EXE_leash"))
            .args(["check", "--dir", dir.to_str().unwrap()])
            .args(args)
            .output()
            .unwrap();
        eprintln!(
            "{}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        );
        o
    };

    policy(
        "[[deny]]\ncap = \"install.script\"\nexcept = [\"esbuild\"]\n\n\
         [[require-approval]]\ncap = \"net.*\"\nnew-packages = true\n",
    );
    let o = run(&[]);
    assert_eq!(o.status.code(), Some(1));
    let text = String::from_utf8(o.stdout).unwrap();
    assert!(text.starts_with("leash: 2 policy violation(s)\n"));
    assert!(text.contains(r#"  HIGH   evil 1.0.0 install.script (deny install.script except ["esbuild"])"#));
    assert!(text.contains("  HIGH   fetchy 1.0.0 net.client (require-approval net.* for new packages)"));
    assert!(text.contains("         evil.js:1\n"));

    // fetchy is in the base lock, so it is not new.
    let o = run(&["--base", base.to_str().unwrap(), "--json"]);
    assert_eq!(o.status.code(), Some(1));
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v.as_array().unwrap().len(), 1);
    assert_eq!(v[0]["package"], "evil");
    assert_eq!(v[0]["cap"], "install.script");
    assert_eq!(v[0]["severity"], "high");
    assert_eq!(v[0]["locations"][0], "evil.js:1");

    policy("[[require-approval]]\ncap = \"net.*\"\nnew-packages = true\n");
    let o = run(&["--base", base.to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(0));
    assert_eq!(String::from_utf8(o.stdout).unwrap(), "leash: no policy violations\n");

    // A bad policy is an error (2), not "no violations".
    policy("[[deny]]\ncap = \"net.clinet\"\n");
    let o = run(&[]);
    assert_eq!(o.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&o.stderr).contains("\"net.clinet\" matches no capability"));
}
