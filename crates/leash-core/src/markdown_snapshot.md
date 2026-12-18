<!-- leash:diff -->
⚠️ **4 capability escalations** (3 high, 1 low)

- **high** `debug@4.4.1 → 4.4.2` gains `net.client`, `global.mutate` — first at `src/browser.js:9`
- **high** `flatmap-stream@0.1.1` (new) has `code.dynamic`, `env.read` — first at `index.min.js:4`
- **high** `evil<img src=x onerror=alert(1)>@everyone@1.0.0 [click](https://evil.invalid) ![x](https://evil.invalid/x.png)` (new) has `proc.spawn` — first at ```a`b``c.js:1```
- **low** `tiny-fs@1.0.0 → 1.0.1` gains `fs.read`

Also: 1 package dropped capabilities · 1 package with new evidence for existing capabilities · 2 new packages without capabilities

<details><summary>Full evidence</summary>

- `debug@4.4.1 → 4.4.2` gains:
  - `net.client` (high): `src/browser.js:9`, `src/browser.js:11`
  - `global.mutate` (low): `src/browser.js:10`
- `flatmap-stream@0.1.1` (new) has:
  - `code.dynamic` (high): `index.min.js:4`
  - `env.read` (high): `index.min.js:4`
- `evil<img src=x onerror=alert(1)>@everyone@1.0.0 [click](https://evil.invalid) ![x](https://evil.invalid/x.png)` (new) has:
  - `proc.spawn` (high): ```a`b``c.js:1```, `x\u{a}\u{a}</details>\u{a}\u{a}# pwned #1 @org/team:2`, `\u{202e}sj.edon:3`
- `tiny-fs@1.0.0 → 1.0.1` gains:
  - `fs.read` (low)
- `@scope/http-thing@2.0.0 → 2.0.1` has new evidence for:
  - `net.client` (high): `lib/req.js:40`
- `left-pad@1.0.0 → 1.1.0` drops `fs.write`

</details>

<sub>Leash checks what each dependency's code can do (network, processes, files, env vars, install scripts, dynamic code) and flags updates that gain new capabilities.</sub>
