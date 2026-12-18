//! `leash diff --format markdown`: the PR comment body (R-CI-1).

use crate::{CapChange, Change, Severity};
use std::cmp::Reverse;

/// First line of every comment, so the GitHub Action can find and update its own.
pub const MARKER: &str = "<!-- leash:diff -->";
/// GitHub rejects comment bodies over 65,536 characters. We count bytes, which is stricter.
const LIMIT: usize = 65_536;
/// Kept free for the truncation note, `</details>` and the footer.
const RESERVE: usize = 1_024;
/// Longest untrusted string shown in one code span.
const MAX_SPAN: usize = 200;
const FOOTER: &str = "<sub>Leash checks what each dependency's code can do (network, processes, files, \
env vars, install scripts, dynamic code) and flags updates that gain new capabilities.</sub>";

/// Whole lines, until the comment would pass `LIMIT - RESERVE`; then it counts what it drops.
#[derive(Default)]
struct Out {
    s: String,
    dropped: usize,
}

impl Out {
    fn line(&mut self, l: impl AsRef<str>) -> bool {
        let l = l.as_ref();
        if self.dropped > 0 || self.s.len() + l.len() + 1 > LIMIT - RESERVE {
            self.dropped += 1;
            return false;
        }
        self.s.push_str(l);
        self.s.push('\n');
        true
    }
}

/// `s` as an inline code span. Names, versions and paths come from attacker-controlled lockfiles
/// and tarballs; inside a code span GitHub renders no Markdown, HTML, links, images or @mentions.
/// Control, bidi and zero-width characters become `\u{..}` so they can't break the line or
/// disguise the text, and the fence is longer than any backtick run inside.
fn code(s: &str) -> String {
    let mut t = String::new();
    for c in s.chars().take(MAX_SPAN) {
        if c.is_control()
            || matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}')
        {
            t.extend(c.escape_unicode());
        } else {
            t.push(c);
        }
    }
    if s.chars().nth(MAX_SPAN).is_some() {
        t.push('…');
    }
    let fence = "`".repeat(t.split(|c| c != '`').map(str::len).max().unwrap_or(0) + 1);
    let pad = if t.starts_with('`') || t.ends_with('`') || (t.starts_with(' ') && t.ends_with(' ')) {
        " "
    } else {
        ""
    };
    format!("{fence}{pad}{t}{pad}{fence}")
}

fn plural(n: usize, word: &str) -> String {
    format!("{n} {word}{}", if n == 1 { "" } else { "s" })
}

fn sev(s: Severity) -> &'static str {
    match s {
        Severity::High => "high",
        Severity::Medium => "medium",
        Severity::Low => "low",
    }
}

/// `name@old → new` as one code span, plus ` (new)` for a new package.
fn package(c: &Change) -> String {
    let v = |vs: &[String]| vs.join(", ");
    match (c.new_package, c.from.is_empty() && c.to.is_empty()) {
        (true, _) => format!("{} (new)", code(&format!("{}@{}", c.name, v(&c.to)))),
        (false, true) => code(&c.name), // same version, re-analyzed
        (false, false) => code(&format!("{}@{} → {}", c.name, v(&c.from), v(&c.to))),
    }
}

/// Most severe first; alphabetical within a severity.
fn by_severity(cs: &[CapChange]) -> Vec<&CapChange> {
    let mut cs: Vec<&CapChange> = cs.iter().collect();
    cs.sort_by_key(|c| Reverse(c.severity));
    cs
}

/// PR comment body. Always non-empty and starts with [`MARKER`].
pub fn render(changes: &[Change]) -> String {
    let esc: Vec<&Change> = changes.iter().filter(|c| !c.added.is_empty()).collect();
    let evidence: Vec<&Change> = changes.iter().filter(|c| !c.new_evidence.is_empty()).collect();
    let removed: Vec<&Change> = changes.iter().filter(|c| !c.removed.is_empty()).collect();
    let quiet = changes.iter().filter(|c| c.new_package && c.added.is_empty()).count();

    let mut o = Out::default();
    o.line(MARKER);
    if esc.is_empty() {
        o.line("✅ **No capability escalations**");
    } else {
        let counts: Vec<String> = [Severity::High, Severity::Medium, Severity::Low]
            .into_iter()
            .map(|s| (s, esc.iter().filter(|c| c.severity() == Some(s)).count()))
            .filter(|&(_, n)| n > 0)
            .map(|(s, n)| format!("{n} {}", sev(s)))
            .collect();
        let headline = plural(esc.len(), "capability escalation");
        o.line(format!("⚠️ **{headline}** ({})", counts.join(", ")));
        o.line("");
        for c in &esc {
            let added = by_severity(&c.added);
            let verb = if c.new_package { "has" } else { "gains" };
            let first = added[0]
                .locations
                .first()
                .map_or(String::new(), |l| format!(" — first at {}", code(l)));
            let caps: Vec<String> = added.iter().map(|c| code(c.cap.as_str())).collect();
            let s = sev(c.severity().expect("escalated"));
            o.line(format!("- **{s}** {} {verb} {}{first}", package(c), caps.join(", ")));
        }
    }

    let mut also = Vec::new();
    if !removed.is_empty() {
        also.push(format!("{} dropped capabilities", plural(removed.len(), "package")));
    }
    if !evidence.is_empty() {
        also.push(format!(
            "{} with new evidence for existing capabilities",
            plural(evidence.len(), "package")
        ));
    }
    if quiet > 0 {
        also.push(format!("{} without capabilities", plural(quiet, "new package")));
    }
    if !also.is_empty() {
        o.line("");
        o.line(format!("Also: {}", also.join(" · ")));
    }

    let mut open = false;
    if !(esc.is_empty() && evidence.is_empty() && removed.is_empty()) {
        o.line("");
        open = o.line("<details><summary>Full evidence</summary>");
        o.line("");
        let detail = |o: &mut Out, c: &Change, what: &str, cs: &[CapChange]| {
            o.line(format!("- {} {what}:", package(c)));
            for cc in by_severity(cs) {
                let locs: Vec<String> = cc.locations.iter().map(|l| code(l)).collect();
                let at = if locs.is_empty() {
                    String::new()
                } else {
                    format!(": {}", locs.join(", "))
                };
                o.line(format!("  - {} ({}){at}", code(cc.cap.as_str()), sev(cc.severity)));
            }
        };
        for c in &esc {
            detail(&mut o, c, if c.new_package { "has" } else { "gains" }, &c.added);
        }
        for c in &evidence {
            detail(&mut o, c, "has new evidence for", &c.new_evidence);
        }
        for c in &removed {
            let caps: Vec<String> = c.removed.iter().map(|c| code(c.as_str())).collect();
            o.line(format!("- {} drops {}", package(c), caps.join(", ")));
        }
    }

    // Past the budget: RESERVE leaves room for the rest.
    let mut s = o.s;
    if o.dropped > 0 {
        s.push_str(&format!(
            "\n… {} more lines truncated to fit GitHub's comment limit. Run `leash diff` locally for the full report.\n",
            o.dropped
        ));
    }
    if open {
        s.push_str("\n</details>\n");
    }
    // ponytail: "approve with `leash approve …`" hint goes here once `leash approve` exists (M2)
    s.push('\n');
    s.push_str(FOOTER);
    s.push('\n');
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Cap;

    fn cap(cap: Cap, locs: &[&str]) -> CapChange {
        CapChange {
            cap,
            severity: cap.severity(),
            locations: locs.iter().map(|l| l.to_string()).collect(),
        }
    }

    fn change(name: &str, from: &[&str], to: &[&str], added: Vec<CapChange>) -> Change {
        Change {
            name: name.into(),
            from: from.iter().map(|v| v.to_string()).collect(),
            to: to.iter().map(|v| v.to_string()).collect(),
            new_package: from.is_empty() && !to.is_empty(),
            added,
            removed: vec![],
            new_evidence: vec![],
        }
    }

    /// Every branch, plus hostile names and paths. Review `markdown_snapshot.md` by eye when it changes:
    /// it pins the escaping too.
    #[test]
    fn snapshot() {
        let mut dropped = change("left-pad", &["1.0.0"], &["1.1.0"], vec![]);
        dropped.removed = vec![Cap::FsWrite];
        let mut evidence = change("@scope/http-thing", &["2.0.0"], &["2.0.1"], vec![]);
        evidence.new_evidence = vec![cap(Cap::NetClient, &["lib/req.js:40"])];
        let changes = vec![
            change(
                "debug",
                &["4.4.1"],
                &["4.4.2"],
                vec![
                    cap(Cap::GlobalMutate, &["src/browser.js:10"]),
                    cap(Cap::NetClient, &["src/browser.js:9", "src/browser.js:11"]),
                ],
            ),
            change(
                "flatmap-stream",
                &[],
                &["0.1.1"],
                vec![
                    cap(Cap::CodeDynamic, &["index.min.js:4"]),
                    cap(Cap::EnvRead, &["index.min.js:4"]),
                ],
            ),
            change(
                "evil<img src=x onerror=alert(1)>@everyone",
                &[],
                &["1.0.0 [click](https://evil.invalid) ![x](https://evil.invalid/x.png)"],
                vec![cap(
                    Cap::ProcSpawn,
                    &[
                        "a`b``c.js:1",
                        "x\n\n</details>\n\n# pwned #1 @org/team:2",
                        "\u{202e}sj.edon:3",
                    ],
                )],
            ),
            change("tiny-fs", &["1.0.0"], &["1.0.1"], vec![cap(Cap::FsRead, &[])]),
            dropped,
            evidence,
            change("quiet-a", &[], &["1.0.0"], vec![]),
            change("quiet-b", &[], &["1.0.0"], vec![]),
        ];
        let out = render(&changes);
        assert!(!out.contains("\n# pwned"), "a path must not start a new Markdown block");
        let expected = include_str!("markdown_snapshot.md");
        assert!(out == expected, "markdown snapshot changed; new output:\n{out}");
    }

    #[test]
    fn no_escalations() {
        let out = render(&[change("quiet", &[], &["1.0.0"], vec![])]);
        let expected = format!(
            "{MARKER}\n✅ **No capability escalations**\n\nAlso: 1 new package without capabilities\n\n{FOOTER}\n"
        );
        assert_eq!(out, expected);
    }

    #[test]
    fn truncates_to_github_limit() {
        // The list fits; the evidence overflows.
        let locs = ["lib/a.js:1", "lib/b.js:2", "lib/c.js:3", "lib/d.js:4", "lib/e.js:5"];
        let changes: Vec<Change> = (0..500)
            .map(|i| {
                change(
                    &format!("pkg-{i:03}"),
                    &["1.0.0"],
                    &["1.0.1"],
                    vec![cap(Cap::NetClient, &locs)],
                )
            })
            .collect();
        let out = render(&changes);
        assert!(out.len() <= LIMIT, "{} bytes", out.len());
        assert!(out.starts_with(MARKER) && out.contains("**500 capability escalations** (500 high)"));
        assert!(
            out.contains("`pkg-499@1.0.0 → 1.0.1` gains"),
            "every escalation is listed"
        );
        assert!(out.contains("more lines truncated") && out.ends_with(&format!("{FOOTER}\n")));
        assert_eq!(out.matches("<details>").count(), out.matches("</details>").count());
    }
}
