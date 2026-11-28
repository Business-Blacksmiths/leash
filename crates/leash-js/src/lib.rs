//! npm ecosystem: lockfile readers and the static capability analyzer (oxc).

mod lockfile;
pub use lockfile::{parse_package_lock, parse_pnpm_lock, read_lockfile};

use leash_core::{Cap, Confidence, Finding};
use oxc_allocator::Allocator;
use oxc_ast::ast::*;
use oxc_ast_visit::{Visit, walk};
use oxc_parser::Parser;
use oxc_span::{GetSpan, SourceType, Span};
use std::collections::{HashMap, HashSet};
use std::io::Read;

/// Decompressed-size ceiling per tarball, to stop gzip bombs.
const MAX_UNPACKED: u64 = 512 << 20;
/// Files bigger than this are not parsed and are flagged instead (padding is an evasion trick).
const MAX_FILE: usize = 32 << 20;

const CERTAIN: Confidence = Confidence::StaticCertain;
const LIKELY: Confidence = Confidence::StaticLikely;

/// Analyze an npm tarball in memory. Nothing is written to disk.
pub fn analyze_tarball(tgz: &[u8]) -> Result<Vec<Finding>, String> {
    let gz = flate2::read::GzDecoder::new(tgz).take(MAX_UNPACKED);
    let mut ar = tar::Archive::new(gz);
    let mut files = Vec::new();
    for entry in ar.entries().map_err(|e| e.to_string())? {
        let mut e = entry.map_err(|e| e.to_string())?;
        if !e.header().entry_type().is_file() {
            continue;
        }
        let raw = e.path().map_err(|e| e.to_string())?.to_string_lossy().into_owned();
        // npm tarballs nest everything under one top directory (usually `package/`).
        let path = raw.split_once('/').map_or(raw.as_str(), |(_, rest)| rest).to_string();
        let mut buf = Vec::new();
        e.read_to_end(&mut buf).map_err(|e| e.to_string())?;
        files.push((path, buf));
    }
    Ok(analyze_files(&files))
}

/// Analyze an unpacked package: `(path relative to package root, contents)`.
pub fn analyze_files(files: &[(String, Vec<u8>)]) -> Vec<Finding> {
    let mut out = Vec::new();
    for (path, data) in files {
        let hit = |cap, snippet: &str| Finding {
            cap,
            location: path.clone(),
            snippet: snippet.into(),
            confidence: CERTAIN,
            suspicious: false,
        };
        if path == "package.json" {
            out.extend(install_scripts(&String::from_utf8_lossy(data)));
        } else if path == "binding.gyp" {
            // npm runs `node-gyp rebuild` implicitly when this exists.
            out.push(hit(Cap::Native, "binding.gyp"));
            out.push(hit(Cap::InstallScript, "binding.gyp"));
        } else if path.ends_with(".node") {
            out.push(hit(Cap::Native, ".node"));
        } else if is_js(path, data) {
            if data.len() > MAX_FILE {
                out.push(Finding {
                    cap: Cap::CodeDynamic,
                    location: path.clone(),
                    snippet: "<too large>".into(),
                    confidence: LIKELY,
                    suspicious: false,
                });
            } else {
                out.extend(analyze_js(path, &String::from_utf8_lossy(data)));
            }
        }
    }
    out
}

fn is_js(path: &str, data: &[u8]) -> bool {
    const EXT: [&str; 8] = [".js", ".cjs", ".mjs", ".jsx", ".ts", ".mts", ".cts", ".tsx"];
    let types_only = [".d.ts", ".d.mts", ".d.cts"].iter().any(|e| path.ends_with(e));
    let shebang = data.starts_with(b"#!")
        && data
            .split(|&b| b == b'\n')
            .next()
            .is_some_and(|l| l.windows(4).any(|w| w == b"node"));
    (EXT.iter().any(|e| path.ends_with(e)) && !types_only) || shebang
}

fn install_scripts(pkg_json: &str) -> Vec<Finding> {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(pkg_json) else {
        return vec![];
    };
    ["preinstall", "install", "postinstall"]
        .iter()
        .filter_map(|&k| {
            let cmd = v["scripts"][k].as_str()?;
            let line = pkg_json
                .find(&format!("\"{k}\""))
                .map_or(1, |i| pkg_json[..i].matches('\n').count() + 1);
            Some(Finding {
                cap: Cap::InstallScript,
                location: format!("package.json:{line}"),
                snippet: format!("{k}: {cmd}"),
                confidence: CERTAIN,
                suspicious: false,
            })
        })
        .collect()
}

/// Analyze one JS/TS source file.
pub fn analyze_js(path: &str, src: &str) -> Vec<Finding> {
    let alloc = Allocator::default();
    let st = SourceType::from_path(path).unwrap_or(SourceType::cjs());
    let mut ret = Parser::new(&alloc, src, st).parse();
    // Retry as CommonJS (top-level `return`, sloppy syntax), then with JSX (React sources shipped as .js).
    for alt in [st.with_commonjs(true), st.with_jsx(true)] {
        if ret.diagnostics.is_empty() {
            break;
        }
        let r = Parser::new(&alloc, src, alt).parse();
        if r.diagnostics.len() < ret.diagnostics.len() {
            ret = r;
        }
    }
    let mut v = Analyzer::new(path, src, &ret.program);
    if !ret.diagnostics.is_empty() && ret.program.body.is_empty() && !src.trim().is_empty() {
        v.hit(Cap::CodeDynamic, Span::new(0, 0), LIKELY); // unparseable: cannot vouch for it
    }
    v.visit_program(&ret.program);
    v.out
}

#[derive(Clone, Copy, PartialEq)]
enum Module {
    Fs,
    Net,
    Process,
}

/// Builtins whose mere import grants the capability.
fn import_cap(spec: &str) -> Option<Cap> {
    match spec.strip_prefix("node:").unwrap_or(spec).split('/').next()? {
        "child_process" | "cluster" => Some(Cap::ProcSpawn),
        "vm" | "worker_threads" | "module" | "repl" | "inspector" => Some(Cap::CodeDynamic),
        _ if spec.ends_with(".node") => Some(Cap::Native),
        _ => None,
    }
}

/// Builtins where usage decides the capability (`fs.readFile` vs `fs.writeFile`).
fn tracked_module(spec: &str) -> Option<Module> {
    match spec.strip_prefix("node:").unwrap_or(spec).split('/').next()? {
        "fs" => Some(Module::Fs),
        "net" | "http" | "https" | "http2" | "tls" | "dgram" | "dns" => Some(Module::Net),
        "process" => Some(Module::Process),
        _ => None,
    }
}

fn member_caps(m: Module, prop: &str) -> &'static [Cap] {
    use Cap::*;
    match m {
        Module::Fs => {
            const WRITE: &[&str] = &[
                "writeFile",
                "appendFile",
                "mkdir",
                "mkdtemp",
                "rm",
                "rmdir",
                "unlink",
                "rename",
                "copyFile",
                "cp",
                "symlink",
                "link",
                "chmod",
                "chown",
                "lchmod",
                "lchown",
                "truncate",
                "ftruncate",
                "utimes",
                "futimes",
                "lutimes",
                "fchmod",
                "fchown",
                "write",
                "writev",
                "createWriteStream",
                "fsync",
                "fdatasync",
            ];
            const READ: &[&str] = &[
                "readFile",
                "readdir",
                "read",
                "readv",
                "readlink",
                "realpath",
                "stat",
                "lstat",
                "fstat",
                "statfs",
                "exists",
                "access",
                "createReadStream",
                "watch",
                "watchFile",
                "unwatchFile",
                "opendir",
                "glob",
                "openAsBlob",
            ];
            let p = prop.strip_suffix("Sync").unwrap_or(prop);
            match p {
                _ if WRITE.contains(&p) => &[FsWrite],
                _ if READ.contains(&p) => &[FsRead],
                "constants" | "close" => &[],
                _ => &[FsRead, FsWrite], // open, promises, unknown
            }
        }
        Module::Net => match prop {
            "createServer" | "Server" | "createSecureServer" | "listen" => &[NetServer],
            "STATUS_CODES"
            | "METHODS"
            | "constants"
            | "isIP"
            | "isIPv4"
            | "isIPv6"
            | "validateHeaderName"
            | "validateHeaderValue"
            | "maxHeaderSize" => &[],
            _ => &[NetClient],
        },
        Module::Process => match prop {
            "env" => &[EnvRead],
            "binding" | "_linkedBinding" | "dlopen" => &[Native],
            _ => &[],
        },
    }
}

/// Capabilities assumed when a tracked module escapes (passed around, aliased, computed access).
fn coarse_caps(m: Module) -> &'static [Cap] {
    match m {
        Module::Fs => &[Cap::FsRead, Cap::FsWrite],
        Module::Net => &[Cap::NetClient],
        Module::Process => &[Cap::EnvRead],
    }
}

const GLOBAL_OBJECTS: &[&str] = &["globalThis", "window", "global", "self"];
const NET_GLOBALS: &[&str] = &["fetch", "XMLHttpRequest", "WebSocket", "EventSource"];
/// Assigning into these (or their prototypes) changes behavior for every other package.
const SHARED_ROOTS: &[&str] = &[
    "globalThis",
    "window",
    "global",
    "self",
    "Object",
    "Array",
    "String",
    "Number",
    "Boolean",
    "Function",
    "Promise",
    "RegExp",
    "Date",
    "Error",
    "Map",
    "Set",
    "WeakMap",
    "WeakSet",
    "Symbol",
    "JSON",
    "Math",
    "Reflect",
    "XMLHttpRequest",
    "console",
    "Buffer",
];

// ponytail: bindings are tracked by name per file with no scope analysis (a shadowing local can mislead it); move to oxc_semantic if false positives show up in M1 measurement
struct Analyzer<'s> {
    path: &'s str,
    src: &'s str,
    line_starts: Vec<usize>,
    bindings: HashMap<String, Module>,
    /// Every name declared anywhere in the file: a local `self`/`window`/`fetch` is not the global.
    declared: HashSet<String>,
    out: Vec<Finding>,
}

struct Declared(HashSet<String>);
impl<'a> Visit<'a> for Declared {
    fn visit_binding_identifier(&mut self, it: &BindingIdentifier<'a>) {
        self.0.insert(it.name.to_string());
    }
}

impl<'s> Analyzer<'s> {
    fn new(path: &'s str, src: &'s str, program: &Program) -> Self {
        let line_starts = std::iter::once(0)
            .chain(src.match_indices('\n').map(|(i, _)| i + 1))
            .collect();
        let mut d = Declared(HashSet::new());
        d.visit_program(program);
        let mut bindings = HashMap::new();
        if !d.0.contains("process") {
            bindings.insert("process".to_string(), Module::Process);
        }
        Analyzer {
            path,
            src,
            line_starts,
            bindings,
            declared: d.0,
            out: Vec::new(),
        }
    }

    fn global(&self, name: &str) -> bool {
        !self.declared.contains(name)
    }

    fn global_object(&self, e: &Expression) -> bool {
        matches!(e.without_parentheses(), Expression::Identifier(id) if GLOBAL_OBJECTS.contains(&id.name.as_str()) && self.global(&id.name))
    }

    /// `fetch` or `globalThis.fetch` → `"fetch"`, unless `fetch` is a local.
    fn global_name<'a>(&self, e: &'a Expression<'a>) -> Option<&'a str> {
        match e.without_parentheses() {
            Expression::Identifier(id) if self.global(&id.name) => Some(id.name.as_str()),
            Expression::StaticMemberExpression(m) if self.global_object(&m.object) => Some(m.property.name.as_str()),
            _ => None,
        }
    }

    fn shared_root(&self, e: &Expression) -> bool {
        member_root(e).is_some_and(|r| SHARED_ROOTS.contains(&r) && self.global(r))
    }

    fn hit(&mut self, cap: Cap, span: Span, confidence: Confidence) {
        let line = self.line_starts.partition_point(|&s| s <= span.start as usize);
        let text = self.src.get(span.start as usize..span.end as usize).unwrap_or("");
        let snippet: String = text
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .chars()
            .take(120)
            .collect();
        self.out.push(Finding {
            cap,
            location: format!("{}:{line}", self.path),
            snippet,
            confidence,
            suspicious: false,
        });
    }

    fn hits(&mut self, caps: &[Cap], span: Span, confidence: Confidence) {
        for &c in caps {
            self.hit(c, span, confidence);
        }
    }

    /// An import/require of `spec`. `bind` is the local name it is assigned to, if any.
    fn import(&mut self, spec: &str, span: Span, bind: Option<&str>) {
        if let Some(cap) = import_cap(spec) {
            self.hit(cap, span, CERTAIN);
        } else if let Some(m) = tracked_module(spec) {
            match bind {
                Some(name) => {
                    self.bindings.insert(name.to_string(), m);
                }
                None => self.hits(coarse_caps(m), span, LIKELY),
            }
        }
    }

    /// `const { readFileSync, writeFile: w } = require('fs')` and `import { env } from 'process'`.
    fn import_named(&mut self, spec: &str, span: Span, name: Option<&str>) {
        if let Some(cap) = import_cap(spec) {
            self.hit(cap, span, CERTAIN);
        } else if let Some(m) = tracked_module(spec) {
            match name {
                Some(n) => self.hits(member_caps(m, n), span, CERTAIN),
                None => self.hits(coarse_caps(m), span, LIKELY),
            }
        }
    }

    fn tracked(&self, e: &Expression) -> Option<Module> {
        match e.without_parentheses() {
            Expression::Identifier(id) => self.bindings.get(id.name.as_str()).copied(),
            // globalThis.process
            Expression::StaticMemberExpression(m) if self.global_object(&m.object) => self
                .bindings
                .get(m.property.name.as_str())
                .copied()
                .filter(|&m| m == Module::Process),
            _ => None,
        }
    }
}

fn is_require(callee: &Expression) -> bool {
    match callee.without_parentheses() {
        Expression::Identifier(id) => id.name == "require",
        Expression::StaticMemberExpression(m) => m.property.name == "require" && m.object.is_specific_id("module"),
        _ => false,
    }
}

fn literal<'a>(e: &'a Expression<'a>) -> Option<&'a str> {
    match e.without_parentheses() {
        Expression::StringLiteral(s) => s.value.as_str(),
        Expression::TemplateLiteral(t) if t.expressions.is_empty() => t.quasis.first()?.value.cooked?.as_str(),
        _ => None,
    }
}

/// `require('x')` with a literal argument → `"x"`.
fn require_spec<'a>(e: &'a Expression<'a>) -> Option<&'a str> {
    match e.without_parentheses() {
        Expression::CallExpression(c) if is_require(&c.callee) => literal(c.arguments.first()?.as_expression()?),
        _ => None,
    }
}

/// Root identifier of `a.b[c].d`.
fn member_root<'a>(mut e: &'a Expression<'a>) -> Option<&'a str> {
    loop {
        match e.without_parentheses() {
            Expression::StaticMemberExpression(m) => e = &m.object,
            Expression::ComputedMemberExpression(m) => e = &m.object,
            Expression::Identifier(id) => return Some(id.name.as_str()),
            _ => return None,
        }
    }
}

impl<'a> Visit<'a> for Analyzer<'_> {
    fn visit_import_declaration(&mut self, it: &ImportDeclaration<'a>) {
        if it.import_kind == ImportOrExportKind::Type {
            return;
        }
        let Some(spec) = it.source.value.as_str() else { return };
        let specs: Vec<_> = it.specifiers.iter().flatten().collect();
        if specs.is_empty() {
            return self.import(spec, it.span, None);
        }
        for s in specs {
            match s {
                ImportDeclarationSpecifier::ImportSpecifier(s) => {
                    if s.import_kind == ImportOrExportKind::Type {
                        continue;
                    }
                    let name = match &s.imported {
                        ModuleExportName::IdentifierName(n) => Some(n.name.as_str()),
                        ModuleExportName::IdentifierReference(n) => Some(n.name.as_str()),
                        ModuleExportName::StringLiteral(n) => n.value.as_str(),
                    };
                    self.import_named(spec, it.span, name);
                }
                ImportDeclarationSpecifier::ImportDefaultSpecifier(s) => {
                    self.import(spec, it.span, Some(s.local.name.as_str()))
                }
                ImportDeclarationSpecifier::ImportNamespaceSpecifier(s) => {
                    self.import(spec, it.span, Some(s.local.name.as_str()))
                }
            }
        }
    }

    fn visit_export_all_declaration(&mut self, it: &ExportAllDeclaration<'a>) {
        if let Some(spec) = it.source.value.as_str() {
            self.import(spec, it.span, None);
        }
    }

    fn visit_export_from_declaration(&mut self, it: &ExportFromDeclaration<'a>) {
        if let Some(spec) = it.source.value.as_str() {
            self.import(spec, it.span, None);
        }
    }

    fn visit_import_expression(&mut self, it: &ImportExpression<'a>) {
        match literal(&it.source) {
            Some(spec) => self.import(spec, it.span, None),
            None => self.hit(Cap::CodeDynamic, it.span, LIKELY), // import(computed)
        }
        walk::walk_import_expression(self, it);
    }

    fn visit_variable_declarator(&mut self, it: &VariableDeclarator<'a>) {
        let Some(init) = &it.init else {
            return walk::walk_variable_declarator(self, it);
        };
        // `const fs = require('fs')`, `const { env } = process`
        let spec = require_spec(init);
        let from_binding = if spec.is_none() { self.tracked(init) } else { None };
        if spec.is_none() && from_binding.is_none() {
            return walk::walk_variable_declarator(self, it);
        }
        let span = init.span();
        match &it.id {
            BindingPattern::BindingIdentifier(id) => match (spec, from_binding) {
                (Some(s), _) => self.import(s, span, Some(id.name.as_str())),
                (None, Some(m)) => {
                    self.bindings.insert(id.name.to_string(), m); // alias: `var t = process`
                }
                _ => {}
            },
            BindingPattern::ObjectPattern(p) => {
                for prop in &p.properties {
                    let name = prop.key.static_name();
                    let name = name.as_ref().and_then(|n| match n {
                        oxc_ast::StaticPropertyName::Borrowed(s) => s.as_str(),
                        oxc_ast::StaticPropertyName::Owned(s) => Some(s.as_str()),
                    });
                    match (spec, from_binding) {
                        (Some(s), _) => self.import_named(s, prop.span, name),
                        (None, Some(m)) => match name {
                            Some(n) => self.hits(member_caps(m, n), prop.span, CERTAIN),
                            None => self.hits(coarse_caps(m), prop.span, LIKELY),
                        },
                        _ => {}
                    }
                }
                if let (Some(rest), Some(m)) = (&p.rest, spec.and_then(tracked_module).or(from_binding)) {
                    self.hits(coarse_caps(m), rest.span, LIKELY);
                }
            }
            _ => match (spec, from_binding) {
                (Some(s), _) => self.import(s, span, None),
                (None, Some(m)) => self.hits(coarse_caps(m), span, LIKELY),
                _ => {}
            },
        }
    }

    fn visit_call_expression(&mut self, it: &CallExpression<'a>) {
        let callee = it.callee.without_parentheses();
        if is_require(callee) {
            match it.arguments.first().and_then(|a| a.as_expression()).and_then(literal) {
                Some(spec) => self.import(spec, it.span, None),
                None => self.hit(Cap::CodeDynamic, it.span, LIKELY), // require(computed)
            }
            return walk::walk_arguments(self, &it.arguments);
        }
        match self.global_name(callee) {
            Some("eval") | Some("Function") => {
                self.hit(Cap::CodeDynamic, it.span, CERTAIN);
                return walk::walk_arguments(self, &it.arguments);
            }
            _ => {}
        }
        if matches!(callee, Expression::Identifier(id) if self.bindings.contains_key(id.name.as_str())) {
            return walk::walk_arguments(self, &it.arguments); // `process(x)`: a local function, not the builtin
        }
        // Object.defineProperty(Array.prototype, …), Object.assign(globalThis, …)
        if let Expression::StaticMemberExpression(m) = callee {
            let target = matches!(
                (member_root(&m.object), m.property.name.as_str()),
                (
                    Some("Object"),
                    "defineProperty" | "defineProperties" | "setPrototypeOf" | "assign"
                ) | (Some("Reflect"), "defineProperty" | "set" | "setPrototypeOf")
            );
            let root = it.arguments.first().and_then(|a| a.as_expression());
            if target && root.is_some_and(|r| self.shared_root(r)) {
                self.hit(Cap::GlobalMutate, it.span, CERTAIN);
            }
        }
        walk::walk_call_expression(self, it);
    }

    fn visit_new_expression(&mut self, it: &NewExpression<'a>) {
        if self.global_name(&it.callee) == Some("Function") {
            self.hit(Cap::CodeDynamic, it.span, CERTAIN);
        }
        walk::walk_new_expression(self, it);
    }

    fn visit_static_member_expression(&mut self, it: &StaticMemberExpression<'a>) {
        let prop = it.property.name.as_str();
        // `process.env.NODE_ENV` is toolchain configuration, not a secret read.
        if prop == "NODE_ENV"
            && matches!(&it.object, Expression::StaticMemberExpression(e) if e.property.name == "env" && self.tracked(&e.object) == Some(Module::Process))
        {
            return;
        }
        if let Some(m) = self.tracked(&it.object) {
            return self.hits(member_caps(m, prop), it.span, CERTAIN);
        }
        if let Some(m) = require_spec(&it.object).and_then(tracked_module) {
            return self.hits(member_caps(m, prop), it.span, CERTAIN); // require('fs').readFileSync
        }
        if self.global_object(&it.object) {
            if NET_GLOBALS.contains(&prop) {
                return self.hit(Cap::NetClient, it.span, CERTAIN);
            }
            if prop == "eval" {
                return self.hit(Cap::CodeDynamic, it.span, LIKELY);
            }
        }
        // Module loader internals: `new module.constructor`, then `m._compile(src)`.
        if prop == "constructor" && it.object.is_specific_id("module") {
            self.hit(Cap::CodeDynamic, it.span, LIKELY);
        }
        if it.object.is_specific_id("require") {
            return; // require.resolve / require.main: not a load
        }
        walk::walk_static_member_expression(self, it);
    }

    fn visit_computed_member_expression(&mut self, it: &ComputedMemberExpression<'a>) {
        if let Some(m) = self.tracked(&it.object) {
            match it.static_property_name().and_then(|p| p.as_str()) {
                Some(p) => self.hits(member_caps(m, p), it.span, CERTAIN),
                None => self.hits(coarse_caps(m), it.span, LIKELY),
            }
            return self.visit_expression(&it.expression);
        }
        // ponytail: `globalThis['ev' + 'al']` is flagged; a named key (`globalThis[k]`) or Symbol registry is not, since those are everywhere. Taint-track keys if evasion shows up.
        let key = it.expression.without_parentheses();
        let symbol = matches!(key, Expression::CallExpression(c) if self.global_name(&c.callee) == Some("Symbol") || matches!(&c.callee, Expression::StaticMemberExpression(m) if m.object.is_specific_id("Symbol")));
        let built = !symbol && !matches!(key, Expression::Identifier(_));
        if self.global_object(&it.object) && it.static_property_name().is_none() && built {
            self.hit(Cap::CodeDynamic, it.span, LIKELY);
        }
        walk::walk_computed_member_expression(self, it);
    }

    fn visit_assignment_expression(&mut self, it: &AssignmentExpression<'a>) {
        if let Some(m) = it.left.as_member_expression() {
            let benign = matches!(
                m.static_property_name().and_then(|p| p.as_str()),
                Some("stackTraceLimit" | "prepareStackTrace")
            );
            if self.shared_root(m.object()) && !benign {
                self.hit(Cap::GlobalMutate, it.span, CERTAIN);
            }
        }
        walk::walk_assignment_expression(self, it);
    }

    fn visit_unary_expression(&mut self, it: &UnaryExpression<'a>) {
        // `typeof fetch`, `typeof process.env` are feature checks, not uses.
        let probe = matches!(
            it.argument.without_parentheses(),
            Expression::Identifier(_) | Expression::StaticMemberExpression(_)
        );
        if it.operator == UnaryOperator::Typeof && probe {
            return;
        }
        walk::walk_unary_expression(self, it);
    }

    fn visit_identifier_reference(&mut self, it: &IdentifierReference<'a>) {
        let name = it.name.as_str();
        if let Some(&m) = self.bindings.get(name) {
            return self.hits(coarse_caps(m), it.span, LIKELY); // escaped: passed around or aliased
        }
        match name {
            _ if NET_GLOBALS.contains(&name) && self.global(name) => self.hit(Cap::NetClient, it.span, CERTAIN),
            "eval" if self.global(name) => self.hit(Cap::CodeDynamic, it.span, LIKELY),
            "require" => self.hit(Cap::CodeDynamic, it.span, LIKELY), // aliased loader: `var r = require`
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Cap::*;

    fn caps(src: &str) -> Vec<(Cap, Confidence)> {
        let mut v: Vec<_> = analyze_js("x.js", src)
            .into_iter()
            .map(|f| (f.cap, f.confidence))
            .collect();
        v.sort();
        v.dedup();
        v
    }
    fn only(src: &str) -> Vec<Cap> {
        let mut v: Vec<Cap> = caps(src).into_iter().map(|(c, _)| c).collect();
        v.dedup();
        v
    }

    #[test]
    fn module_usage_is_classified() {
        assert_eq!(only("const fs = require('fs'); fs.readFileSync('a')"), [FsRead]);
        assert_eq!(only("import { writeFile } from 'node:fs/promises'"), [FsWrite]);
        assert_eq!(only("const { execSync } = require('child_process')"), [ProcSpawn]);
        assert_eq!(only("import http from 'http'; http.createServer()"), [NetServer]);
        assert_eq!(only("require('https').get('x')"), [NetClient]);
        assert_eq!(only("const s = require('http').STATUS_CODES"), []);
        assert_eq!(only("const v = process.env.HOME; process.nextTick(f)"), [EnvRead]);
        assert_eq!(only("if (process.env.NODE_ENV !== 'production') {}"), []);
        assert_eq!(only("function fetch(u) {} fetch('x')"), []);
        assert_eq!(only("const { env } = process"), [EnvRead]);
        assert_eq!(
            only("if (typeof process !== 'undefined' && typeof fetch === 'function') {}"),
            []
        );
        assert_eq!(only("await fetch('https://x')"), [NetClient]);
        assert_eq!(only("import(\"vm\")"), [CodeDynamic]);
        assert_eq!(only("const path = require('path'); export * from './x'"), []);
        assert!(analyze_js("x.ts", "import type { Stats } from 'fs'; let s: Stats").is_empty());
    }

    #[test]
    fn escapes_and_evasion_are_flagged() {
        assert_eq!(
            caps("const fs = require('fs'); use(fs)"),
            [(FsRead, LIKELY), (FsWrite, LIKELY)]
        );
        assert_eq!(
            caps("var r = require, t = process; t[k(1)]"),
            [(CodeDynamic, LIKELY), (EnvRead, LIKELY)]
        );
        assert_eq!(only("require('child_' + 'process')"), [CodeDynamic]);
        assert_eq!(only("eval(atob(x))"), [CodeDynamic]);
        assert_eq!(only("new Function('return 1')"), [CodeDynamic]);
        assert_eq!(only("var m = new module.constructor"), [CodeDynamic]);
        assert_eq!(only("process[k]"), [EnvRead]);
        assert_eq!(only("return 1; with (a) {}"), []); // sloppy CJS still parses
        assert_eq!(only("function process(d) {} process(1)"), []);
        assert_eq!(only("globalThis['ev' + 'al'](x)"), [CodeDynamic]);
        assert_eq!(only("globalThis[Symbol.for('k')] = globalThis[KEY]"), [GlobalMutate]);
        assert_eq!(only("if (require.main === module) require.resolve('x')"), []);
        assert_eq!(only("class A { c(s) { return this._compile(s) } }"), []);
        assert_eq!(only("const a = <b />; require('child_process')"), [ProcSpawn]); // JSX in .js
    }

    #[test]
    fn global_mutation() {
        assert_eq!(only("Array.prototype.flat = function () {}"), [GlobalMutate]);
        assert_eq!(only("Object.defineProperty(String.prototype, 'x', {})"), [GlobalMutate]);
        assert_eq!(
            only("const f = window.fetch; window.fetch = g"),
            [GlobalMutate, NetClient]
        );
        assert_eq!(only("module.exports.x = 1; exports.y = 2"), []);
        assert_eq!(only("const self = this; self.diff = 1; self[k] = 2"), []);
        assert_eq!(only("Error.stackTraceLimit = 10"), []);
        assert_eq!(only("self.fetch = f"), [GlobalMutate, NetClient]);
    }

    #[test]
    fn package_level_files() {
        let files = vec![
            (
                "package.json".to_string(),
                b"{\n  \"scripts\": {\n    \"postinstall\": \"node x.js\"\n  }\n}".to_vec(),
            ),
            ("build/Release/a.node".to_string(), vec![0]),
            (
                "bin/cli".to_string(),
                b"#!/usr/bin/env node\nrequire('child_process')".to_vec(),
            ),
            ("index.d.ts".to_string(), b"import fs from 'fs'".to_vec()),
        ];
        let f = analyze_files(&files);
        let mut got: Vec<_> = f.iter().map(|f| (f.cap, f.location.as_str())).collect();
        got.sort();
        assert_eq!(
            got,
            [
                (InstallScript, "package.json:3"),
                (Native, "build/Release/a.node"),
                (ProcSpawn, "bin/cli:2")
            ]
        );
    }
}
