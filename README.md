[English](README.md) · [简体中文](README.zh-CN.md)

# Saving Your Ass

![Saving Your Ass banner](assets/banner.svg)

**A safety net for full-access AI agents: a wrong command still cannot reach your drives, personal files, or credentials — with no OS sandbox lockouts and no script-review screens nobody can read.**

> **Status**: stable `1.1.0` — see [CHANGELOG](CHANGELOG.md), which also lists what this release does not yet guarantee. Powered by **Mirai Engine**. Requires Node.js `>=20` and runs inside DSH on Windows; the exact host versions it targets are stated once, under [Quick start and configuration](#quick-start-and-configuration).

> **Boundaries, up front.** **Windows only** — Linux and macOS are not supported, and the package will not install there. Saving Your Ass assumes a **trusted host**: you control DSH, the installed plugins, the guard's own files and configuration, and the machine, and the agent is honest but can make mistakes. It is built to catch accidental damage. It is **not** a defense against a deliberately hostile agent or host, so obfuscation and evasion tricks are out of scope by design. Details: [Known security boundaries](#known-security-boundaries).

### 30-second start

1. Open the DSH sidebar **Plugins** → **Add plugin** → **Install a third-party plugin** and enter the npm package name `saving-your-ass`. You can also supply a Git URL, a `.tgz` archive, or an absolute local package directory path. Enable the plugin, then refresh or restart DSH as prompted so the bundled `cordis.patch.yml` takes effect.
2. The **Plugins** list shows **Saving Your Ass** with its official vector icon and localized name and summary; in a Chinese environment the detail view loads `README.zh-CN.md` automatically. Open **Settings → Guardian** (设置 → 安全守卫 in a Chinese host) for the panel.
3. To install from the CLI instead, use `dsh plugin --profile web add saving-your-ass`, or point it at a local package directory with `dsh plugin --profile web add /path/to/saving-your-ass`. `--profile` is required; in the TUI profile use `--profile tui`, for example `dsh plugin --profile tui add saving-your-ass`.
4. `balanced` mode is active by default. Baseline protection (drive roots, personal directories, credential files) needs no manual setup.

---

## What this is

**Saving Your Ass** is a **source-available plugin built specifically for DeepSeek Harness (DSH)** and licensed under [FSL-1.1-MIT](LICENSE) — the source is visible, but this is not an open-source or OSI-approved license. Version `0.1.0` stays MIT-licensed permanently. It is not a generic third-party host protocol and does not target other agent runtimes. The historical `./hooks` exports and the `saving-your-ass-hook` binary remain as an experimental, independent pure-module baseline only; they are not the main product or a delivery gate. The older binary name `dsh-guardian-hook` is kept as a compatibility alias pointing at the same entry; new installs should use `saving-your-ass-hook`.

The agent still runs with Full Access; the checks sit around the call, so a wrong path variable or a careless cleanup cannot erase photos, documents, or projects.

![Saving Your Ass settings panel preview](assets/panel-preview.svg)

---

## Why Saving Your Ass

Users of AI coding or desktop assistants commonly run into these limits:

- **OS sandboxes (`read-only` / `workspace-write`) are restrictive**: the agent cannot install dependencies, use legitimate tools outside the workspace, or coordinate sessions, so automation breaks. Repeated approval popups lead many users to switch to `danger-full-access` anyway.
- **Full Access is fast but leaves no room for error**: an undefined variable, a cleanup through a junction or symlink, or a stray `git clean -fdx` can permanently remove personal data.
- **Script review is not meaningful for non-programmers**: an 80-line shell or Python snippet tells someone who does not code little about what it will do.

Full-access failure modes this project defends against include: recursive deletion of a user home directory through an accidental automatic variable, cross-drive deletion following junctions/symlinks, destructive Git resets and cleans, reading or exfiltrating SSH keys / browser sessions / cloud credentials, killing host or system processes, and tampering with the host's own state.

---

## The Four Checks

### 1. Hard red-line stops with self-correction

The hard red-line rules deny the following: formatting or erasing disks, including the PowerShell Storage module's `Format-Volume`, `Clear-Disk`, `Remove-Partition`, and related irreversible cmdlets; deleting drive roots, personal directories (Desktop, Documents, Pictures, Downloads, cloud sync), or the host's own state; touching credential files; paths containing unresolved variables or wildcards; escapes through symlinks or junctions; destructive Git rewrites; and process or power abuse. The refusal is written back to the agent as a concrete, safe alternative, so it can reroute and keep working.

Interpreter inline code is scanned on what the code actually does: the body of `python -c` / `node -e` / `pwsh -Command` is parsed recursively and scored on the risks found there; a single-quoted literal stays a literal and is not treated as dynamic. When one command line writes a script and then runs it (heredoc or redirection), the written body is what gets scanned.

Windows PowerShell in-memory provider items get a precise exemption for a static single item under `Env:`, `Variable:`, `Alias:`, and `Function:` (for example clearing one environment variable is not misread as an `ntfs-ads` deletion). Registry (`HKLM:`, `HKCU:`, `Registry::`), certificate and filesystem providers, wildcard or dynamic item names, and genuine NTFS alternate data streams stay hard-denied.

### 2. Guardian Vault — reversible deletion

Physical deletion bypasses the recycle bin, so the plugin exposes three tools and nothing else:

- `guardian_safe_delete({ paths, reason })` — move files or directories into a time-stamped vault entry instead of deleting them. Same-volume moves use an atomic rename; cross-volume moves use a three-phase copy → verify (count / bytes / digest) → delete-source → atomic place, and keep the source if any step fails.
- `guardian_restore({ entry_id, target_path? })` — restore an entry to its original path or an explicit target. Restore re-runs the full deny-zone, link, and filesystem checks; if the destination already exists it refuses to overwrite and suggests a conflict-free path.
- `guardian_vault_list({ limit? })` — list recoverable entries and capacity usage.

Retention is 7 days with a 5 GiB cap, cleaned oldest-first (FIFO). The vault is pruned automatically at startup, whenever the retention, size-cap, allowed-root or protected-root settings change, and after every successful `guardian_safe_delete` call; entries that exceed the cap are evicted oldest-first. Traversal skips embedded links rather than following them, and skips entries currently being restored. All three defaults live in a single source (`vaultRetentionDays`, `vaultMaxSizeGb`, `vaultEnabled` in `cordis.patch.yml` and the config store); the Web panel can toggle the vault switch and adjust retention and the size cap, and changes take effect live without a restart. Turning the vault off only blocks moving **new** items in — `guardian_vault_list` and `guardian_restore` keep working so older entries remain recoverable.

### 3. Plain-language impact cards

Outside the hard red lines, when an action still crosses beyond the current workspace, the user sees a plain-language card rather than raw source code. It answers three questions, all derived from deterministic scanning and on-disk measurement:

- **Where** — a human-readable path and zone label (for example `/workspace/app/dist`, a regenerable cache directory).
- **What** — a plain verb such as "clean build artifacts".
- **Measured impact** — for example "128 files, 42.6 MB". If the target cannot be fully measured, the card says so instead of inventing a number.

The preferred choice is the reversible **vault move**; decline-and-reroute and allow-once are secondary. With no interactive channel, a closed card, or a timeout, the card resolves to an explicit deny rather than a silent allow.

![Plain-Language Impact Card vs Script Popup](assets/impact-card-preview.svg)

#### Native one-time approval

Starting with 1.0, when the DSH host provides its native approval service and the verdict is `ask`, the call asks the host through that service instead of failing closed, and the answer comes back from the host's own approval UI. The plain-language impact card is sent with the request as the localized `displayReason` (`en` / `zh-CN`), so the host approval UI shows the card instead of raw code. This is on by default. An explicit `interactiveAsk: false` turns it off — an assembly-time option of the plugin instance, not a config field; see [Quick start and configuration](#quick-start-and-configuration). With no approval service, when the caller is a subagent, or in any mode other than `balanced`, the call is treated as not approved and denied.

**DSH access mode.** Selecting **Full access** sets the host approval policy to `never`. The host does not show an approval card in that mode; Guardian rejects the call and appends the same plain-language impact card to the denial reason.

A permit covers one `exec` and nothing else. It is stored in memory only, never persisted, and bound by SHA-256 to the arguments, cwd, environment, mode, policy inputs, and the ordered list of closure hashes. The synchronous guard re-evaluates the call and re-reads the closure bytes, then consumes the permit exactly once. A changed input, or a second call reusing the same permit, is denied. The approval layer never lets a user click substitute for scanning: over budget, dynamic targets, unreadable content, and scanner errors are never confirmable, so no card is offered for them at all.

#### Missing scripts are not blocked on speculation

A plain, single, rooted, literal script invocation such as `bash ./build.sh` used to be denied merely because the file was not there. Since 1.0 it is allowed in `balanced` mode only when a `stat` through the same injected `fsApi` independently confirms `ENOENT`/`ENOTDIR`; the resulting verdict carries the `script-missing-benign` reason. If `stat` succeeds, is unavailable, or fails for any other reason, the call stays denied. Bare names that rely on `PATH` lookup, background and subshell forms, write-related forms, and unmappable paths are never de-noised. See [Remaining limitations](#remaining-limitations) for what this evidence does and does not prove.

#### Scan budget and the pure scan cache

Every call runs under three per-edge limits (256 KiB per file, depth 4, 16 script files) plus two whole-call limits: **16 MiB** of script bytes and **10 s** of scanning. When either whole-call limit is hit, the closure is marked incomplete and the call goes to review — nothing is truncated and then treated as fully scanned.

Scan results for individual files are cached in memory, capped at **64** entries, keyed by the content SHA-256 plus the language plus the scanner version. A cache hit still counts toward the byte and time budget, and a hit never skips the closure integrity check. Changing scanner semantics bumps the scanner version, which invalidates every old entry. Path classification, the four-state verdict, and policy are recomputed on every call and are never cached.

### 4. Default protection and the DSH Web settings panel

Baseline protection is part of the default policy out of the box: enabling the plugin covers drive roots, personal directories, and core credential files for the patterns above, with no manual setup required for this baseline. The DSH **Settings → Guardian** panel turns all of this into plain language:

- three modes switched live (the next tool call is judged under the new mode; no restart);
- a vault list with one-click restore (a 409 conflict offers a suggested path instead of overwriting);
- a plain-language interception feed with collapsible technical details;
- editable allow-listed directories and absolute deny zones.

The Web settings panel is fully bilingual in Chinese and English: it follows the DSH host language via `ctx.locale` and switches live with no reload. The plugin also ships an official SVG icon (`assets/icon.svg`) shown in the plugin manager, plus localized metadata (`locale/en.json`, `locale/zh.json`); the detail view routes to the matching README by host language.

Read-only access to ordinary files outside the workspace is allowed and audited (`outside-workspace`); write/edit requests crossing out of the workspace still need confirmation, and are denied outright under `strict`. Reads of credential files, system directories, and the host's own state remain hard-denied.

Panel write requests are protected by host session cookies, cross-site origin checks, and a dedicated UI header; unauthenticated requests get 401, cross-site or unmarked requests get 403.

---

## Quick start and configuration

Requirements, stated once. Saving Your Ass supports **Windows only**: `package.json` declares `os: ["win32"]`, and the policy layer refuses to construct a policy on any other platform. **Linux** is not a supported target today: ordinary Linux users and the community can handle their own setups, and Linux support can be added later if there is a need. **macOS** is explicitly out of scope because no macOS device is available for verification. `engines.dsh` in `package.json` and all six `@deepseek-ai/dsh-*` peer dependencies accept the host range `>=0.2.2-rc.5 <0.4.0-0`. The full regression suite has passed on both DSH `0.2.2-rc.5` and DSH `0.3.0-rc.3`, and both are marked `verified` in `dsh.compatibility.dshReleases`. `engines` also declares Node.js `>=20`. Version 1.1.0 was re-verified on Windows with Node.js `v24.24.0` against DSH `0.3.0-rc.3`; the rc.5 runtime itself requires Node.js `>=24.9`. Node.js 20 and 22 stay declared targets. There are no runtime dependencies beyond the modules that ship with Node, and peer dependencies are optional, supplied by the DSH host.

`balanced` mode is the default, and baseline protection works with no configuration at all. Here is the config the package ships, unchanged:

```yaml
- insert:
    - id: dsh-guardian
      name: "saving-your-ass"
      config:
        mode: balanced
        enableConfigStore: true
        vaultEnabled: true
        vaultRetentionDays: 7
        vaultMaxSizeGb: 5
        allowRoots: []
        protectedRoots: []
```

`mode` accepts `balanced`, `strict`, or `observe`; unknown values fall back safely to `balanced`. `enableConfigStore` must stay on so the HTTP settings API is mounted. `allowRoots` and `protectedRoots` can also be edited from the Web panel. By default the process guard protects all DSH profiles and ports; a controlled test sandbox can narrow that scope only by explicitly declaring the optional `sandboxPorts` / `sandboxProfiles` in the plugin config.

Native approval is **on when the host provides the service**. It is an assembly-time switch, not one of the config fields shown above: `interactiveAsk` is not part of the config stored in `cordis.patch.yml` or the Web panel, and setting it there has no effect (the assembly reads it only from the plugin instance's load options, `options.interactiveAsk`, where an explicit `false` turns approval off). Disabling it in the shipped configuration is not supported; to run without the host approval UI, use `strict` mode, where nothing is confirmable and every `ask` is denied outright.

| Mode | Behavior |
|---|---|
| `balanced` (recommended) | Hard-protect the whole drive and personal areas, allow workspace cache cleanup, route business-directory deletions into the vault, and show a plain-language card outside the workspace. |
| `strict` | Hard-deny everything outside the workspace; every deletion inside the workspace must go through the vault. |
| `observe` | Only write plain-language audit events; nothing is blocked. Useful for a trial run in a new environment. |

### Where things live, and how to turn it off

- **Vault**: `<DSH_HOME>/guardian-vault` (`DSH_HOME` defaults to `~/.dsh`). Vault entries are ordinary directories, so back this location up before reinstalling or wiping the host — it is the only copy of a soft-deleted file.
- **Audit events**: `<DSH_HOME>/guardian-audit`.
- **Stop blocking without uninstalling**: switch to `observe` in the panel. Nothing is blocked; events are still written.
- **Turn the plugin off**: disable it in the DSH **Plugins** list. Disabling the plugin, or turning the vault switch off, never deletes existing vault entries.

No machine-specific path is required or embedded in the project.

### Upgrading, and rolling back

An install that upgrades in place keeps your existing configuration and your vault entries. The upgrade from 0.1.0 to the 1.0 release candidate and the rollback back to 0.1.0 were rehearsed on Windows: configuration and vault entries were byte-identical before and after, and entries written by the newer version stayed recoverable after rolling back. The rehearsal was not repeated for 1.1.0. Back up `<DSH_HOME>/guardian-vault` and your host config before any upgrade you care about, the same precaution the vault location above already calls for.

---

## Exports and architecture

`package.json` exposes these subpaths:

| Subpath | Target | Purpose |
|---|---|---|
| `.` | `src/index.mjs` | Plugin entry (`apply`, `createGuardian`, `name`, modes, `core`, `vault`, `humanizer`, `hooks` namespace) |
| `./core` | `src/core/evaluate.mjs` | Deterministic verdict engine and shared constants |
| `./hostsafe-compat` | `src/core/hostsafe-compat.mjs` | Three-state HostSafe compatibility bridge + script closure SHA-256 binding |
| `./vault` | `src/vault/index.mjs` | Guardian Vault (safe delete, restore, list, retention) |
| `./humanizer` | `src/humanizer/index.mjs` | Plain-language cards and audit-event translation |
| `./client` | `src/plugin/client.js` | DSH Web settings panel component |
| `./locale/*.json` | `locale/*.json` | Localized plugin metadata (`en`, `zh`) for display name, summary, and README detail routing |
| `./icon` | `assets/icon.svg` | Official SVG icon shown in the DSH plugin manager |
| `./cordis.patch.yml` | `cordis.patch.yml` | Bundled default plugin configuration (balanced mode, vault defaults) |
| `./hooks` | `src/hooks/adapter.mjs` | Experimental: standalone pure-module baseline, kept as an export; not the DSH main line |

The runtime implementation lives under `src/core/`, `src/vault/`, `src/humanizer/`, and `src/plugin/`; authority for each rule stays in one module, and subpath exports only re-export it.

Known boundaries: this is not OS kernel isolation or antivirus software, it does not replace off-machine backups, and it deliberately excludes unattended multi-agent dual-review machinery.

### Known security boundaries

This section states exactly what the plugin guards on the host-tool surface. The list reflects behavior as of 1.1.0.

- **Trust assumption (read this first)**: the plugin assumes a trusted host environment — you control DSH, the installed plugins, the guard's own files and configuration, and the machine — and an agent that is honest but fallible. Anything that requires the host, another plugin, or the agent to work deliberately against the guard (obfuscated commands, routing through tools the guard does not cover, editing the guard or its configuration) is outside the threat model. Demonstrating such a bypass does not show a flaw in what this plugin promises.
- **Windows only**: `package.json` declares `os: ["win32"]` and policy construction fails closed on any other platform. Linux and macOS are not supported.
- **Covered**: filesystem write tools are scanned by the same guard, including `apply_patch` (its Add, Update, Delete, and Move to forms, plus the `*** End of File` marker), `read_image`, and `grep` / `glob` search tools; `terminal_send` (the PTY tool) is now inspected across the POSIX shell, PowerShell, and cmd families. Delete and Move forms are routed through the reversible vault or the red-line checks rather than raw deletion.
- **`exec.host` is fail-closed**: `exec.host` targets a remote SSH host. Because Saving Your Ass protects only the local machine, any non-empty `exec.host` invocation is denied outright with a fail-closed verdict; remote-host commands are outside this plugin's guarantee.
- **Shell scanning is effect-based, not an anti-obfuscation boundary**: static checks cover literal destructive commands (recursive deletes, disk/format/registry damage, destructive git), static write primitives (`truncate`, `tee`, `sed -i`, `cp /dev/null`) aimed at protected targets, git execution config keys (`alias.*` with a shell value, `core.pager`, `diff.external`, `core.hooksPath`, and related keys), and credential paths split across quoted fragments. `terminal_send` evaluates the POSIX shell, PowerShell, and cmd families and uses the strictest verdict.
- **Deliberate obfuscation is out of scope**: the guard does **not** try to defeat an adversarial agent. Command-name deobfuscation (variable concatenation, wildcards, ANSI-C escapes, unknown variables in command position), dynamic `eval`, nested bodies in `find -exec` / `xargs` / `awk` / `ruby` / `perl` / `php -e`, and unresolved dynamic redirect targets are not blocked. These forms can be normal shell idioms, and an agent that is deliberately hostile can change the guard or use tools outside its surface anyway; if the host or agent is untrusted, this plugin is not a security boundary. It is meant to prevent accidental destructive operations by an honest but fallible agent.
- **Not covered**: unknown third-party tools, MCP tools, and any tool not on the guarded surface are reported as `handled: false` and allowed. Do not assume they receive the same checks as the tools above.
- **Command scanning is heuristic, not a sandbox.** The checks are static heuristics for common accidental mistakes. Commands passed through arbitrary interpreters, shell functions, aliases, or deliberately obfuscated forms may not be recognized. Treat this plugin as one layer of defence against mistakes, not as a guarantee against a deliberately malicious agent or host.

---

## Remaining limitations

These are the open items for this release. Each one is written at the strength the project can currently demonstrate; none of them is a claim that the protection above does not work.

- **The native approval UI and its timing have not been exercised.** The approval path is pinned against the real Cordis `tools/pre-execute` and `tools.guard` seams, but no run has driven a real host's approval UI end to end, so the order in which the card renders, the user answers, and the guard re-evaluates is unverified.
- **The upgrade and rollback rehearsal was not repeated for 1.1.0.** It was run for the 1.0 release candidate; see [Upgrading, and rolling back](#upgrading-and-rolling-back) above.
- **Windows only.** Linux is not a supported target today: ordinary Linux users and the community can handle their own setups, and Linux support can be added later if there is a need. macOS is explicitly out of scope because no macOS device is available for verification. `package.json` declares `os: ["win32"]` and policy construction fails closed on other platforms.
- **Two external substitutions are outside the guarantee.** If the `tools/execute` wrapper replaces the request body after the guard has run, or if the file or environment changes on disk between the moment approval is granted and the moment the call executes, nothing above prevents it. The guarantee covers what could be checked at decision time, not what happens after it.

---

## Verification & Tests

The full regression suite (62 test files, 1,417 cases) is maintained in the development repository and is not shipped inside the release distribution (neither the npm tarball nor this release repository includes the tests), so `npm test` does not work inside an installed package directory. Version 1.1.0 was tested on Windows with Node.js `v24.24.0`: against a DSH `0.3.0-rc.3` runtime the full suite reported 1,417 passes, 0 failures, and 0 skipped; a bare run without a DSH runtime reported 1,414 passes, 0 failures, and 3 explicit skips for environment-dependent cases.

---

## Relationship with Mirai Free

Saving Your Ass and Mirai Free are complementary: Mirai Free covers workspace-scoped write limits and destructive-Git guards for managed sessions, while Saving Your Ass supplies the broader full-access safety net described above. To be accepted together in an isolated install, this complementarity is verified with the `1.0.0` release.

---

## Docs navigation

- [CHANGELOG.md](CHANGELOG.md) — release history and notable changes.
- [SECURITY.md](SECURITY.md) — how to report a vulnerability privately.
- [README.zh-CN.md](README.zh-CN.md) — Simplified Chinese README.
- [assets/manifest.json](assets/manifest.json) — metadata for the bundled visual assets: banner, panel preview, plain-language impact card, SVG plugin icon (`assets/icon.svg`), and PNG storefront tile (`assets/icon-180.png`).

---

## License

[FSL-1.1-MIT](LICENSE) — source-available, not open source or OSI-approved. Version `0.1.0` remains permanently MIT-licensed; see the "Former Releases" section of the [LICENSE](LICENSE) file.

---

*Powered by **Mirai Engine**.*
