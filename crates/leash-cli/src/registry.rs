//! Registry config → the URL to fetch a tarball from and the credentials to send with it.
//!
//! Read, lowest precedence first:
//! - user `.npmrc` (`$NPM_CONFIG_USERCONFIG`, else `~/.npmrc`), project `.npmrc`, `$npm_config_registry`.
//!   npm, pnpm and yarn classic all read these. Keys: `registry`, `@scope:registry`, and per registry
//!   `//host[:port]/path/:_authToken` (Bearer), `:_auth` or `:username` + `:_password` (Basic).
//! - for yarn.lock only, yarn berry's `~/.yarnrc.yml`, project `.yarnrc.yml`, `$YARN_NPM_*`:
//!   `npmRegistryServer`, `npmAuthToken`, `npmAuthIdent`, the same under `npmScopes.<scope>`,
//!   and tokens under `npmRegistries."//host"`.
//! - `${VAR}` and `${VAR:-fallback}` in keys and values. An unset or empty `${VAR}` is an error naming
//!   VAR, raised when that value is used, so unrelated entries in `~/.npmrc` don't block a run.
//!
//! Credentials go only to URLs under their `//host[:port]/path/` (npm's nerf-dart rule), only over
//! https (plain http only to loopback), and never on redirects. Lockfile URLs on the public registry are
//! fetched from the configured registry for the package's scope instead, like npm's default
//! `replace-registry-host=npmjs`; this is also how pnpm entries without a `tarball` URL are fetched.
//!
//! Not supported: global npmrc (`$PREFIX/etc/npmrc`), pnpm's `~/.config/pnpm/rc`, yarn classic `.yarnrc`,
//! `.yarnrc.yml` in parent directories, proxy/CA settings, `always-auth`. Errors, rather than a silent
//! unauthenticated request: unscoped `_authToken`/`_auth`/`username`/`_password`, and client
//! certificates (`certfile`/`keyfile`).

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// Same as `REGISTRY` in leash-js's lockfile reader.
const PUBLIC: &str = "https://registry.npmjs.org";
const AUTH_FIELDS: [&str; 6] = ["_authToken", "_auth", "username", "_password", "certfile", "keyfile"];

type Env<'a> = &'a dyn Fn(&str) -> Option<String>;
/// A config value. `Err` names an unset `${VAR}` and is raised only if the value is used.
type Val = Result<String, String>;

/// Merged config, as npm-style keys (`registry`, `@scope:registry`, `//host/path/:_authToken`, …).
pub struct Registry(HashMap<String, Val>);

impl Registry {
    /// `yarn`: the project uses yarn.lock, so yarn berry's config applies too.
    pub fn load(project: &Path, yarn: bool, env: Env) -> Result<Self, String> {
        let mut reg = Registry(HashMap::new());
        let home = env("HOME").map(PathBuf::from);
        let user = env("NPM_CONFIG_USERCONFIG")
            .or_else(|| env("npm_config_userconfig"))
            .map(PathBuf::from)
            .or_else(|| home.as_ref().map(|h| h.join(".npmrc")));
        for path in user.into_iter().chain([project.join(".npmrc")]) {
            if let Some(src) = read(&path)? {
                reg.npmrc(&path, &src, env)?;
            }
        }
        if let Some(r) = env("npm_config_registry").or_else(|| env("NPM_CONFIG_REGISTRY")) {
            reg.0.insert("registry".into(), Ok(r));
        }
        if yarn {
            let mut leaves = Vec::new();
            for path in home
                .map(|h| h.join(".yarnrc.yml"))
                .into_iter()
                .chain([project.join(".yarnrc.yml")])
            {
                if let Some(src) = read(&path)? {
                    yaml_leaves(&mut leaves, &path, &src, env);
                }
            }
            for (var, key) in [
                ("YARN_NPM_REGISTRY_SERVER", "npmRegistryServer"),
                ("YARN_NPM_AUTH_TOKEN", "npmAuthToken"),
                ("YARN_NPM_AUTH_IDENT", "npmAuthIdent"),
            ] {
                if let Some(v) = env(var) {
                    leaves.push((vec![key.into()], Ok(v)));
                }
            }
            reg.yarn(&leaves)?;
        }
        Ok(reg)
    }

    /// The URL to fetch `resolved` from, and the `Authorization` header to send with it.
    pub fn request(&self, name: &str, resolved: &str) -> Result<(String, Option<String>), String> {
        let url = match resolved.strip_prefix(PUBLIC).filter(|p| p.starts_with('/')) {
            Some(path) => {
                let scope = name.strip_prefix('@').and_then(|n| n.split_once('/')).map(|(s, _)| s);
                format!("{}{path}", self.registry(scope)?.trim_end_matches('/'))
            }
            None => resolved.to_string(),
        };
        let auth = self.auth(&url)?;
        if auth.is_some() {
            if !(url.starts_with("https://") || loopback_http(&url)) {
                return Err(format!("{url}: refusing to send registry credentials without https"));
            }
            // The server may normalise `..` out of the path, landing outside the credential's path prefix.
            let path = url.split_once("://").map_or("", |(_, r)| r);
            if path.contains("..") || path.to_ascii_lowercase().contains("%2e") {
                return Err(format!(
                    "{url}: refusing to send registry credentials to a path with dot segments"
                ));
            }
        }
        Ok((url, auth))
    }

    fn get(&self, key: &str) -> Result<Option<&str>, String> {
        match self.0.get(key) {
            Some(Ok(v)) if !v.is_empty() => Ok(Some(v)),
            Some(Err(e)) => Err(e.clone()),
            _ => Ok(None),
        }
    }

    fn registry(&self, scope: Option<&str>) -> Result<&str, String> {
        if let Some(s) = scope
            && let Some(r) = self.get(&format!("@{s}:registry"))?
        {
            return Ok(r);
        }
        Ok(self.get("registry")?.unwrap_or(PUBLIC))
    }

    /// npm's nerf-dart lookup: try `//host/a/b.tgz`, `//host/a/`, `//host/a`, `//host/`, `//host`, and
    /// use the first (longest) key that has credentials. It only drops path segments, never host characters.
    fn auth(&self, url: &str) -> Result<Option<String>, String> {
        let Some((_, rest)) = url.split_once("://") else {
            return Ok(None);
        };
        let mut key = format!("//{}", rest.split(['?', '#']).next().unwrap_or(""));
        while key.len() > 2 {
            if let Some(a) = self.auth_at(&key)? {
                return Ok(Some(a));
            }
            let cut = if key.ends_with('/') {
                key.len() - 1
            } else {
                key.rfind('/').map_or(0, |i| i + 1)
            };
            key.truncate(cut);
        }
        Ok(None)
    }

    fn auth_at(&self, key: &str) -> Result<Option<String>, String> {
        let get = |field: &str| self.get(&format!("{key}:{field}"));
        if let Some(token) = get("_authToken")? {
            return Ok(Some(format!("Bearer {token}")));
        }
        if let Some(auth) = get("_auth")? {
            return Ok(Some(format!("Basic {auth}")));
        }
        match (get("username")?, get("_password")?) {
            (Some(user), Some(pass)) => {
                // `_password` is stored base64-encoded.
                let mut pair = format!("{user}:").into_bytes();
                pair.extend(B64.decode(pass).map_err(|_| format!("{key}:_password is not base64"))?);
                return Ok(Some(format!("Basic {}", B64.encode(pair))));
            }
            (None, None) => {}
            _ => return Err(format!("{key}: set both username and _password")),
        }
        if get("certfile")?.is_some() || get("keyfile")?.is_some() {
            return Err(format!(
                "{key}: client certificates (certfile/keyfile) are not supported"
            ));
        }
        Ok(None)
    }

    fn npmrc(&mut self, path: &Path, src: &str, env: Env) -> Result<(), String> {
        for (i, line) in src.lines().enumerate() {
            let at = |e: String| format!("{}:{}: {e}", path.display(), i + 1);
            let line = line.trim();
            if line.starts_with(['#', ';']) {
                continue;
            }
            let Some((key, value)) = line.split_once('=') else {
                continue; // blank lines, `[section]`s, bare boolean keys
            };
            let key = expand(key.trim(), env).map_err(at)?;
            let field = key.rsplit(':').next().unwrap_or("");
            if AUTH_FIELDS.contains(&field) && !key.starts_with("//") {
                return Err(at(format!(
                    "`{key}` must be scoped to a registry, e.g. `//registry.example.com/:{field}=…`"
                )));
            }
            let value = value.trim();
            // ini: an unquoted value ends at a comment.
            let value = unquote(value).unwrap_or_else(|| value.split([';', '#']).next().unwrap_or("").trim());
            self.0.insert(key, expand(value, env).map_err(at));
        }
        Ok(())
    }

    /// Maps yarn berry settings onto npm-style keys, registries first since tokens are keyed by them.
    // ponytail: tokens are keyed by registry host/path like npm's, so two scopes on one registry with
    // different tokens share the last one; key by scope if that ever matters
    fn yarn(&mut self, leaves: &[(Vec<String>, Val)]) -> Result<(), String> {
        fn path(p: &[String]) -> Vec<&str> {
            p.iter().map(String::as_str).collect()
        }
        for (p, v) in leaves {
            match path(p)[..] {
                ["npmRegistryServer"] => drop(self.0.insert("registry".into(), v.clone())),
                ["npmScopes", s, "npmRegistryServer"] => drop(
                    self.0
                        .insert(format!("@{}:registry", s.trim_start_matches('@')), v.clone()),
                ),
                _ => {}
            }
        }
        for (p, v) in leaves {
            let (scope, server, field) = match path(p)[..] {
                [f] => (None, None, f),
                ["npmScopes", s, f] => (Some(s.trim_start_matches('@')), None, f),
                ["npmRegistries", r, f] => (None, Some(r), f),
                _ => continue,
            };
            let (suffix, v) = match field {
                "npmAuthToken" => ("_authToken", v.clone()),
                // Either `user:pass` or already base64.
                "npmAuthIdent" => (
                    "_auth",
                    v.clone().map(|v| if v.contains(':') { B64.encode(v) } else { v }),
                ),
                _ => continue,
            };
            let server = match server {
                Some(s) => s.to_string(),
                None => self.registry(scope)?.to_string(),
            };
            self.0.insert(format!("{}:{suffix}", nerf(&server)), v);
        }
        Ok(())
    }
}

fn read(path: &Path) -> Result<Option<String>, String> {
    match std::fs::read_to_string(path) {
        Ok(s) => Ok(Some(s)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

/// `${VAR}` / `${VAR:-fallback}` → its value. Never echoes the input: it may be a token.
fn expand(s: &str, env: Env) -> Result<String, String> {
    let (mut out, mut rest) = (String::new(), s);
    while let Some(i) = rest.find("${") {
        let end = rest[i..].find('}').ok_or("unterminated `${`")? + i;
        let expr = &rest[i + 2..end];
        let (name, fallback) = expr.split_once(":-").map_or((expr, None), |(n, f)| (n, Some(f)));
        out.push_str(&rest[..i]);
        match (env(name).filter(|v| !v.is_empty()), fallback) {
            (Some(v), _) => out.push_str(&v),
            (None, Some(f)) => out.push_str(f),
            (None, None) => return Err(format!("environment variable {name} is not set")),
        }
        rest = &rest[end + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

fn unquote(s: &str) -> Option<&str> {
    ['"', '\''].iter().find_map(|&q| s.strip_prefix(q)?.strip_suffix(q))
}

/// Registry URL → its credential key: `https://host:8080/a/b?x` → `//host:8080/a/b/`.
fn nerf(url: &str) -> String {
    let rest = url.split_once("//").map_or(url, |(_, r)| r);
    format!(
        "//{}/",
        rest.split(['?', '#']).next().unwrap_or("").trim_end_matches('/')
    )
}

fn loopback_http(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("http://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = match authority.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or(""),
        None => authority.split(':').next().unwrap_or(""),
    };
    host == "localhost" || host.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// Leaf `key: value` pairs of `.yarnrc.yml`, with their key paths.
// ponytail: indentation-based reader for the block mappings .yarnrc.yml uses; no flow style, lists,
// anchors or multi-line strings (none of which the registry settings need)
fn yaml_leaves(out: &mut Vec<(Vec<String>, Val)>, path: &Path, src: &str, env: Env) {
    let mut parents: Vec<(usize, String)> = Vec::new();
    for (i, line) in src.lines().enumerate() {
        let t = line.trim();
        if t.is_empty() || t.starts_with(['#', '-']) {
            continue;
        }
        let indent = line.len() - line.trim_start().len();
        parents.retain(|(d, _)| *d < indent);
        let (key, value) = match t.chars().next() {
            Some(q @ ('"' | '\'')) => match t[1..].find(q) {
                Some(e) => (&t[1..=e], t[e + 2..].trim_start_matches(':')),
                None => continue,
            },
            _ => match t.split_once(": ").or_else(|| t.strip_suffix(':').map(|k| (k, ""))) {
                Some(kv) => kv,
                None => continue,
            },
        };
        let value = value.trim();
        if value.is_empty() {
            parents.push((indent, key.to_string()));
            continue;
        }
        let value = unquote(value).unwrap_or_else(|| value.split(" #").next().unwrap_or(""));
        let mut p: Vec<String> = parents.iter().map(|(_, k)| k.clone()).collect();
        p.push(key.to_string());
        out.push((
            p,
            expand(value, env).map_err(|e| format!("{}:{}: {e}", path.display(), i + 1)),
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOKEN: &str = "s3cret-tok";

    /// A project dir with `files` (paths relative to it; `home/` is $HOME), loaded with `vars` as the env.
    fn load(name: &str, files: &[(&str, &str)], vars: &[(&str, &str)], yarn: bool) -> Result<Registry, String> {
        let dir = std::env::temp_dir().join(format!("leash-registry-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for (f, src) in files {
            let p = dir.join(f);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, src).unwrap();
        }
        let home = dir.join("home").display().to_string();
        let env = |k: &str| match k {
            "HOME" => Some(home.clone()),
            _ => vars.iter().find(|(n, _)| *n == k).map(|(_, v)| v.to_string()),
        };
        Registry::load(&dir, yarn, &env)
    }

    fn auth(r: &Registry, url: &str) -> Option<String> {
        r.request("pkg", url).unwrap().1
    }

    #[test]
    fn nerf_dart_scoping() {
        let npmrc = format!("//r.corp/npm/:_authToken={TOKEN}\n//r.corp:8443/:_authToken=port-tok\n");
        let r = load("nerf", &[(".npmrc", &npmrc)], &[], false).unwrap();
        let bearer = Some(format!("Bearer {TOKEN}"));
        assert_eq!(auth(&r, "https://r.corp/npm/a/-/a-1.0.0.tgz"), bearer);
        assert_eq!(auth(&r, "https://r.corp/npm/"), bearer);
        assert_eq!(auth(&r, "https://r.corp:8443/a.tgz"), Some("Bearer port-tok".into()));
        for other in [
            "https://r.corp/npmx/a.tgz",    // segment boundary
            "https://r.corp/a.tgz",         // outside the path prefix
            "https://r.corp:444/npm/a.tgz", // other port
            "https://r.corp.evil.example/npm/a.tgz",
            "https://evil.example/r.corp/npm/a.tgz",
            "https://r.corp@evil.example/npm/a.tgz",
            "https://registry.npmjs.org/a/-/a-1.0.0.tgz",
            "file:r.corp/npm/a.tgz",
        ] {
            assert_eq!(auth(&r, other), None, "{other}");
        }
        for refused in [
            "http://r.corp/npm/a.tgz",
            "https://r.corp/npm/../a.tgz",
            "https://r.corp/npm/%2E%2E/a.tgz",
        ] {
            let e = r.request("pkg", refused).unwrap_err();
            assert!(e.contains("refusing") && !e.contains(TOKEN), "{e}");
        }
        let local = load("loopback", &[(".npmrc", "//127.0.0.1:9/:_authToken=t\n")], &[], false).unwrap();
        assert_eq!(auth(&local, "http://127.0.0.1:9/a.tgz"), Some("Bearer t".into()));
    }

    #[test]
    fn registries_and_precedence() {
        let files = [
            (
                "home/.npmrc",
                "registry=https://user.example/\n@corp:registry=https://user-corp.example/\n",
            ),
            (".npmrc", "; project\n@corp:registry = \"https://corp.example/npm\"\n"),
        ];
        let r = load("prec", &files, &[], false).unwrap();
        let req = |name, url| r.request(name, url).unwrap().0;
        assert_eq!(
            req("@corp/a", "https://registry.npmjs.org/@corp/a/-/a-1.0.0.tgz"),
            "https://corp.example/npm/@corp/a/-/a-1.0.0.tgz"
        );
        assert_eq!(
            req("b", "https://registry.npmjs.org/b/-/b-1.0.0.tgz"),
            "https://user.example/b/-/b-1.0.0.tgz"
        );
        assert_eq!(req("b", "https://mirror.example/b.tgz"), "https://mirror.example/b.tgz");
        assert_eq!(
            req("b", "https://registry.npmjs.org.evil/b.tgz"),
            "https://registry.npmjs.org.evil/b.tgz"
        );

        let r = load(
            "prec-env",
            &files,
            &[("npm_config_registry", "https://env.example")],
            false,
        )
        .unwrap();
        assert_eq!(r.registry(None).unwrap(), "https://env.example");
        assert_eq!(r.registry(Some("corp")).unwrap(), "https://corp.example/npm");
        let r = load(
            "prec-userconfig",
            &files,
            &[("NPM_CONFIG_USERCONFIG", "/nonexistent")],
            false,
        )
        .unwrap();
        assert_eq!(r.registry(None).unwrap(), PUBLIC);
    }

    #[test]
    fn env_expansion() {
        let npmrc = "//a.example/:_authToken=${A_TOKEN}\n//b.example/:_authToken=${B_TOKEN}\n\
                     //c.example/:_authToken=${C_TOKEN:-fallback}\n//${HOST}/:_authToken=${A_TOKEN}\n";
        let r = load(
            "env",
            &[(".npmrc", npmrc)],
            &[("A_TOKEN", TOKEN), ("HOST", "d.example")],
            false,
        )
        .unwrap();
        assert_eq!(auth(&r, "https://a.example/x.tgz"), Some(format!("Bearer {TOKEN}")));
        assert_eq!(auth(&r, "https://c.example/x.tgz"), Some("Bearer fallback".into()));
        assert_eq!(auth(&r, "https://d.example/x.tgz"), Some(format!("Bearer {TOKEN}")));
        let e = r.request("pkg", "https://b.example/x.tgz").unwrap_err();
        assert!(e.contains("B_TOKEN is not set") && e.contains(".npmrc:2"), "{e}");
        // Unset variable in a key: nothing can be matched, so fail at load.
        let e = load("env-key", &[(".npmrc", "//${NOPE}/:_authToken=x\n")], &[], false)
            .err()
            .unwrap();
        assert!(e.contains("NOPE is not set"), "{e}");
    }

    #[test]
    fn auth_forms() {
        let npmrc = "//basic.example/:_auth=dTpw\n\
                     //azure.example/feed/:username=u\n//azure.example/feed/:_password=cA==\n//azure.example/feed/:email=x\n\
                     //half.example/:username=u\n//cert.example/:certfile=/c.pem\n";
        let r = load("forms", &[(".npmrc", npmrc)], &[], false).unwrap();
        assert_eq!(auth(&r, "https://basic.example/a.tgz"), Some("Basic dTpw".into()));
        assert_eq!(auth(&r, "https://azure.example/feed/a.tgz"), Some("Basic dTpw".into())); // base64("u:p")
        assert!(
            r.request("pkg", "https://half.example/a.tgz")
                .unwrap_err()
                .contains("_password")
        );
        assert!(
            r.request("pkg", "https://cert.example/a.tgz")
                .unwrap_err()
                .contains("not supported")
        );
        for unscoped in ["_authToken=x", "@corp:_authToken=x", "_auth=x", "username=u"] {
            let e = load("unscoped", &[(".npmrc", unscoped)], &[], false).err().unwrap();
            assert!(e.contains("must be scoped") && !e.contains("=x"), "{e}");
        }
    }

    #[test]
    fn yarnrc() {
        let yml = "npmRegistryServer: \"https://yarn.example/npm/\"\nnpmAuthToken: ${Y_TOKEN}\n\
                   npmScopes:\n  corp:\n    npmRegistryServer: https://corp.example # comment\n    npmAuthToken: corp-tok\n\
                   npmRegistries:\n  \"//other.example\":\n    npmAuthIdent: \"u:p\"\n\
                   plugins:\n  - path: x.cjs\n    spec: y\n";
        let files = [(".yarnrc.yml", yml)];
        let r = load("yarn", &files, &[("Y_TOKEN", TOKEN)], true).unwrap();
        assert_eq!(
            auth(&r, "https://yarn.example/npm/a.tgz"),
            Some(format!("Bearer {TOKEN}"))
        );
        assert_eq!(auth(&r, "https://corp.example/a.tgz"), Some("Bearer corp-tok".into()));
        assert_eq!(auth(&r, "https://other.example/a.tgz"), Some("Basic dTpw".into()));
        assert_eq!(
            r.request("@corp/a", "https://registry.npmjs.org/@corp/a/-/a-1.0.0.tgz")
                .unwrap()
                .0,
            "https://corp.example/@corp/a/-/a-1.0.0.tgz"
        );
        // npm and pnpm don't read .yarnrc.yml.
        let r = load("yarn-off", &files, &[], false).unwrap();
        assert_eq!(auth(&r, "https://corp.example/a.tgz"), None);
        let r = load("yarn-env", &[], &[("YARN_NPM_AUTH_TOKEN", TOKEN)], true).unwrap();
        assert_eq!(
            auth(&r, "https://registry.npmjs.org/a.tgz"),
            Some(format!("Bearer {TOKEN}"))
        );
    }
}
