# Attack fixtures (M0 exit criteria)

Synthetic, **inert** packages that copy the *capability shape* of five real supply-chain attacks.
They contain no real malware: every payload is a function that is never called, and all hosts are `.invalid`.

Each `<attack>/before` and `<attack>/after` directory holds unpacked packages (one per subdirectory).
`crates/leash-cli/tests/attacks.rs` packs them into tarballs, writes a `package-lock.json`, runs
`leash lock` on both states and checks that `leash diff` reports the escalation.

| Fixture | Real incident | Escalation Leash must catch |
|---|---|---|
| `event-stream` | event-stream 3.3.6 pulls in flatmap-stream 0.1.1 (2018) | new transitive package with `code.dynamic`, `env.read` |
| `ua-parser-js` | ua-parser-js 0.7.29 hijack (Oct 2021) | `install.script`, `proc.spawn` |
| `debug-2025` | debug/chalk maintainer compromise (Sep 2025) | `net.client`, `global.mutate` |
| `eslint-scope` | eslint-scope 3.7.2 token theft (Jul 2018) | `install.script`, `net.client`, `code.dynamic` |
| `shai-hulud` | Shai-Hulud worm, @ctrl/tinycolor 4.1.1 (Sep 2025) | `install.script`, `proc.spawn`, `net.client`, `env.read`, `fs.read`, `fs.write` |
