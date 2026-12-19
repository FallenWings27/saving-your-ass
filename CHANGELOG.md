# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.1.0] - 2026-12-19

### Added

- **Static shell checks focused on accidental damage.** Literal destructive
  commands (recursive deletes, disk/format/registry damage, destructive git)
  and static write primitives (`truncate`, `tee`, `sed -i`, `cp /dev/null`)
  aimed at protected targets are checked. Git execution config keys
  (`alias.*` with a shell value, `core.pager`, `diff.external`,
  `core.hooksPath`, and related keys) and credential paths split across quoted
  fragments are also covered. The scan does not try to defeat deliberate
  obfuscation.
- **`terminal_send` is now a handled shell surface.** Its text is evaluated as
  the POSIX shell, PowerShell, and cmd families and uses the strictest verdict.
  Unknown third-party and MCP tools remain `handled: false` by design; they
  are not claimed as covered.
- **Vault maintenance is wired to plugin lifecycle events.** `pruneVault` runs
  on startup, when retention / size-cap / allowed-root / protected-root settings change,
  and after successful safe-delete calls; the
  Fetch route preserves the vault getter.

### Changed

- **Trust assumption stated explicitly.** README and SECURITY now say up
  front that the plugin assumes a trusted host (you control DSH, the installed
  plugins, the guard's files and configuration, and the machine) and an agent
  that is honest but fallible. Bypasses that depend on deliberate obfuscation
  or evasion are outside the threat model and are not treated as
  vulnerabilities.
- **Windows only (`os: ["win32"]`).** If you were running 1.0.0 on Linux or
  macOS, stay on 1.0.0: 1.1.0 will not install there. Policy construction rejects non-Windows platforms, the
  POSIX platform branches are removed, and `package.json` declares
  `os: ["win32"]`. Linux is not a supported target today (ordinary Linux users
  and the community can handle their own setups; support can be added later if
  needed); macOS is explicitly out of scope because no macOS device is
  available for verification. The process guard's POSIX `ps` fallback is also
  removed: on non-Windows platforms it reports an unreadable process table and
  stays fail-closed.
- **Approval reasons are bilingual and never-mode refusals carry a
  plain-language card.** The guard's `displayReason` is provided in English
  and Simplified Chinese, and refusal reasons in `never` mode append the
  plain-language explanation.
- **Obfuscation-focused defenses removed.** Command-name deobfuscation
  (variable concatenation, wildcard or ANSI-C escaped names, unknown variables
  in command position), dynamic `eval`, nested bodies in `find -exec` /
  `xargs` / `awk` / `ruby` / `perl` / `php -e`, unresolved dynamic redirect
  targets, and `terminal_send` primary-family inference are no longer part of
  the scan. They target a deliberately adversarial agent that the plugin does
  not claim to defend against: an untrusted host or agent can modify the guard
  or use tools outside its surface. The guard remains a layer against
  accidental destructive operations by an honest but fallible agent. Git
  executor config values keep the bounded safe-program allowlist; unsafe
  values, `core.hooksPath`/`core.fsmonitor`/`core.sshCommand`/`filter.*`
  remain denied.

### Compatibility and verification

- Full suite: **62 test files / 1,417 cases** on Windows with Node.js
  `v24.24.0` — against a DSH `0.3.0-rc.3` runtime **1,417 passes, 0 failures,
  0 skips**; bare run without a DSH runtime **1,414 passes, 0 failures,
  3 explicit skips** (environment-dependent cases).
- The 0.1.0 upgrade/rollback rehearsal and the real host approval UI were not
  re-run for this release.

## [1.0.0] - 2026-12-17

### Added

- **HostSafe R-5 port — MSYS path and bypass handling.** `//c/` and
  `/cygdrive/` drive-letter forms are now normalized like any other Windows
  path, while MSYS paths that cannot be mapped to an absolute host path stay
  fail-closed. Four bypass families are covered: .NET/CIM process invocation,
  fully-qualified and indirect PowerShell invocation, junction/symlink targets
  moved out of the guarded root, and re-entry through `wsl` / `perl`.
- **Credential-exfiltration detection (five classes).** Scanning now covers
  `.env` files sent to the network, whole-environment dumps, secret environment
  variables sent to public endpoints, credentials smuggled out through
  packaging/encoding and DNS exfiltration, and Firefox `logins.json` /
  `key4.db` access. The module is wired into the main scan link.
- **Mirai Free compatibility — legitimate git worktrees.** Same-repository
  worktrees are identified by triple bidirectional registration, so a worktree
  is neither mistaken for a forged `.git` pointer that expands the guarded
  root, nor wrongly seen as outside the workspace by a Mirai teammate working
  in its own checkout.

### Changed

- **`apply_patch` parsing has a single source of truth.** Parsing moved to
  `src/core/patch-parser.mjs`: `*** Add File`, `*** Update File` (including
  `*** Move to`), `*** Delete File`, the `*** End of File` anchor, malformed
  patches fail closed, and the entry count is capped at 200.
- **DSH compatibility range widened.** `engines.dsh` and all six `dsh-*` peers
  now accept `>=0.2.2-rc.5 <0.4.0-0` instead of an rc.5-only range.
- **Licence switched to FSL-1.1-MIT.** The published `0.1.0` stays MIT
  permanently; the current work is FSL-1.1-MIT, and a new release-audit guard
  enforces the switch across the published file set.

### Compatibility

- Covered against `@deepseek-ai/dsh@0.2.2-rc.5` and
  `@deepseek-ai/dsh@0.3.0-rc.3` by this candidate. The runtime test bootstrap
  now supplies the `SessionProjections` dependency expected by 0.3.0-rc.3, and
  the full suite reported 1,395 tests with 0 failures and 0 skipped on each
  kernel; the bare run reported 1,392 passes, 0 failures, and 3 explicit skips
  for environment-dependent cases. The same code tree was then re-run on a
  second, clean Windows machine under Node `v24.18.0`, `v22.23.3` and
  `v20.20.2`: each run reported 1,392 passes, 0 failures and the same 3
  environment-dependent skips.
- 0.3.0-rc.3 has been verified by a full suite run on a real rc3 runtime
  (1,395 tests, 0 failures, 0 skipped) and by an isolated-host same-install
  end-to-end run. Same-install of the full plugin set under a complete
  `dsh web` host with mirai-free is still unverified.

### Planned

- Next version only: `terminal_send`, persistent HostSafe state (`hs-persist`)
  and indirect-invocation analysis (`hs-indirect`).

## [1.0.0-rc.1] - 2026-12-06

### Added

- **One script execution closure per call.** Script scanning now returns the
  bytes that will actually run as a single closure: every member carries
  `path`, `canonicalKey`, `lang`, `bytes` and SHA-256, together with a `complete`
  flag and structured failure reasons. The HostSafe compatibility bridge
  consumes that closure instead of rebuilding the set with a second filesystem
  pass, and the old 64-read truncation is gone.
- **Per-call scan budget and pure scan cache.** Closure scanning is bounded to
  16 MiB and 10 s per call; results are cached by content SHA-256 + language +
  scanner version, capped at 64 entries, and cache hits still count toward the
  budget.
- **Native one-time approval.** When DSH exposes an approval service, an `ask`
  verdict now asks the host natively instead of failing closed. A permit is
  written only for `allowed-once`, bound to that single `exec` and a
  deterministic fingerprint (arguments, cwd, env, mode, policy inputs and the
  closure hashes), and is consumed exactly once by the synchronous guard, which
  re-evaluates the call first. A changed input, a missing service, a subagent
  caller or a non-balanced mode keeps the call denied.
- **Precision de-noise for missing scripts.** A plain, rooted, single script
  invocation such as `bash ./build.sh` is no longer denied merely because the
  file is absent: a `readFile` `ENOENT` is only a candidate, and the same
  injected `fsApi` must independently confirm `ENOENT`/`ENOTDIR` through `stat`.
  If `stat` succeeds, is unavailable, or fails for any other reason, the verdict
  stays closed. Bare names, background/subshell forms, command chains,
  write-related forms and unmappable MSYS paths remain denied.
- **Protected test cleanup helper.** The suite's cleanup helper refuses to delete a
  real home directory, `DSH_HOME`, the cwd, a drive root, an ancestor or a
  symlink target, and only removes directories it registered itself.
- **Unified local module specifiers.** Relative paths and local `file:` URLs
  resolve to the same canonical key and SHA-256; `data:`, UNC, remote
  authorities and unmappable MSYS paths stay fail-closed.
- `saving-your-ass-hook` binary. The older name `dsh-guardian-hook` is kept as a
  compatibility alias pointing at the same entry, so existing hook configs keep
  working; new installs should use `saving-your-ass-hook`, which is also what
  `--print-config` now prints by default. The npm package name is unchanged.
- Background for the closure change: a test cleanup helper loaded through a
  static `import` once wiped a real host home directory after the run was
  switched to `node -e "import(...)"`, because the helper was never scanned.

### Changed

- Local modules loaded by a script are now part of the script closure by default:
  ESM static `import … from` / `import '…'` / `export … from`, plus literal
  `import('./x.mjs')` / `require('./x.js')`. Only local files (relative or
  absolute paths) are followed; `node:` built-ins, bare package names and
  `node_modules` paths are skipped. Module loads have their own budget of 384
  files (`MAX_STATIC_CLOSURE_FILES`) and do not count toward script-call depth;
  when the module graph exceeds it, or a loaded module is larger than the
  per-file byte budget, the verdict is `ask` (`script-static-budget-exceeded`),
  never `allow`. Script calls (another interpreter running another file) keep the
  16-file / depth-4 budget and still deny when exceeded. Pass
  `followStaticImports: false` to the evaluator to opt out.
- Inline code (`node -e` / `--eval` / `-p` / `--print`) that loads a local module
  through a non-literal argument (`import(p)`, `require(process.argv[1])`) is now
  denied as a dynamic target, the same as `node $X`.
- PowerShell redirection targets (`2>$null`, `2>&1`, `*>$null`, `>>$null`) are no
  longer mistaken for deletion targets; the judgement is per operator, so a real
  path redirect, `$null.evil` or a dangerous pipeline keeps its original verdict.

### Compatibility

- Verified against `@deepseek-ai/dsh@0.2.2-rc.5` and
  `@deepseek-ai/dsh@0.3.0-rc.3` — the seam tests load
  `@deepseek-ai/cordis` and `@deepseek-ai/dsh-tools` from each runtime — with
  Node `v24.24.0`.
- Node 20 and Node 22 remain supported targets for the loader, but this
  candidate was not re-run on them.

### Notes

- Following module graphs makes large ESM entry points slower to check (about
  3–5 s for ~200 modules in our measurements) and surfaces findings inside
  imported modules, such as recursive deletes with variable targets.

### Known limitations of this candidate

- The native approval path is pinned against real Cordis `tools/pre-execute` and
  `tools.guard` seams, but the interactive approval UI and its timing were not
  exercised; that is a later verification stage.
- Upgrading from the published `0.1.0` package, and rolling back to it with
  existing configuration and vault entries, have not been verified yet.
- Linux full-suite and packaging acceptance have not been run for this candidate.

## [0.1.0] - 2026-11-27

### Added

- Phase 5 — DSH public-release plugin presentation: official plugin display
  metadata (`locale/en.json`, `locale/zh.json`) with sentence-case name and
  summary, whose `meta.detail` auto-routes Chinese users to `README.zh-CN.md`
  and English users to `README.md`; an original SVG plugin icon
  (`assets/icon.svg`, shield-and-reins motif) registered in `assets/manifest.json`
  and shown in the DSH plugin manager; package `exports` subpaths
  (`./locale/*.json`, `./icon`, `./cordis.patch.yml`) plus a top-level `icon`
  field; and full Chinese/English bilingual UI in `src/plugin/client.js` driven
  by the host `ctx.locale` service (live language switch, zero hardcoded Chinese
  left in English mode, graceful Chinese fallback when no locale service is
  injected).
- Web settings panel vault controls: a live usage summary (entry count, bytes
  used versus the configured cap, and retention days), an instant enable/disable
  toggle, and validated configuration inputs for `vaultRetentionDays` (`1–90`)
  and `vaultMaxSizeGb` (`0.1–100`). Turning the vault off only stops new items
  from being moved in — listing and restoring existing entries keep working, and
  a failed toggle rolls back with an error.
- `publishConfig` (`access: "public"`) and an `npm run release:check` script in
  `package.json` that runs the directory-docs guard, open-source release audit,
  entry-baseline contract, and plugin-release-metadata checks together.

### Changed

- Public rename: the project is published as **Saving Your Ass** (npm package
  `saving-your-ass`). The plugin-list title (`locale/en.json`, `locale/zh.json`),
  README headings, banner, icon label, and `assets/manifest.json` now use the
  public name, and `cordis.patch.yml` resolves the plugin by the new package
  name. Internal identifiers are unchanged on purpose: the plugin instance id
  (`dsh-guardian`), the `/api/dsh-guardian` route prefix, the locale namespace,
  the `PLUGIN_NAME` export, and the `dsh-guardian-hook` binary. The settings
  panel keeps its functional label ("Security Guardian" / "安全守卫").
- Release-audit guard: `test/` fixture scanning now also rejects machine
  private directories under a drive root and sandbox code names (previously
  only usernames and private IPs were checked there); fixtures that tripped
  the rule were reworded, with a new negative control proving the rule fires.
- Phase 5 — clean release packaging: the `package.json` `files` whitelist now
  admits all public assets while excluding every internal `DIRECTORY.md` via
  `!**/DIRECTORY.md`, enforced end to end by the release audit test
  (no `DIRECTORY.md` may enter the tarball).
- Phase 5 — single-source vault defaults: `src/plugin/config-store.mjs` derives
  `vaultRetentionDays` (`7`) and `vaultMaxSizeGb` (`5`) from
  `DEFAULT_RETENTION_DAYS` / `DEFAULT_MAX_SIZE_BYTES` exported by
  `src/vault/index.mjs`, so the config store, `cordis.patch.yml`, and the vault
  core can no longer drift apart.
- Phase 5 — live hot-reload wiring in `src/plugin/wire.mjs` and
  `src/plugin/tools.mjs`: `vaultEnabled`, retention days, size cap, and
  `protectedRoots` now drive the running vault through dynamic getters without
  a restart; turning the vault off only blocks `guardian_safe_delete` (returns
  `vault-disabled`), while `guardian_vault_list` and `guardian_restore` stay
  available so older entries remain recoverable. Hard red-line denials are
  never relaxed.
- Split the two modules that were sitting on the 1,200-line ceiling into
  submodules, with no behavioural change and no change to any existing export
  (every split-out symbol is re-exported from its original module, so importers
  and the single-source-of-truth rules stay 100% compatible):
  - `src/core/script-closure.mjs` — the two-step file interposition and script
    closure analysis moved out of `src/core/evaluate.mjs`; `evaluate.mjs` now
    stays at 1,094/1,095 lines (was 1,199/1,200) and keeps full re-exports.
  - `src/core/scan/shell-npm.mjs` — npm/monorepo script expansion moved out of
    `src/core/scan/shell-commands.mjs`, including the `scanShell` callback that
    `createScanContext` injects (avoids a circular import); `shell-commands.mjs`
    now stays at 836/837 lines (was 1,189/1,190).
- Phase 7 — pre-release hardening:
  - Script closure analysis (`src/core/script-closure.mjs`) now performs direct
    execution and `cd` splitting only for shell languages (POSIX shell,
    PowerShell, cmd); Node.js and Python sources are tracked through their real
    child-process commands (e.g. `execSync('./deploy.sh')` or
    `subprocess.run(..., shell=True)`) and through calls whose first argument is
    a script-path literal (`require('./x.js')`, `import()`, `new Worker()`,
    `fork()`, `execFileSync('./x.sh')`, `runpy.run_path()`, or a wrapper
    function), so multi-line error strings, hint sentences, URLs, package
    specifiers, and code comments no longer trigger false `script-missing`
    denials while loaded and executed scripts stay fail-closed. `child_process`
    methods imported under another name (`execSync as run`) are now scanned like
    the original method. Windows command targets now reuse the shared
    tool-target resolver, fixing Git Bash (MSYS) `cwd` forms such as `/f/...`
    being mis-rooted as a phantom drive path.
  - Script closure seeding now also traces `cmd /c` / `bash -c` inline shell
    bodies (`interpreter-inline-code` metadata is re-parsed by its inline
    language) and bare batch script names (`x.cmd` / `x.bat`, resolved against
    the current directory) into the same fail-closed closure, so a script
    hidden inside an inline command body can no longer bypass closure reading.
    Calls whose first argument is a static literal script path but that are
    standard non-executing probes (`fs.existsSync('./x.sh')`, `readFileSync`,
    `log`, `URL`, … — the `NON_EXEC_CALLEES` allowlist, capped by
    `MAX_NON_EXEC_CALLEES = 48`) no longer trip `script-missing`, while nested
    `require` / `import()` and custom wrapper calls stay intercepted. Design
    boundary: static ESM `import './x.mjs'` declarations and Python
    `import module` statements remain outside script closure — only call forms
    whose first argument is a script-path literal are tracked, fail-closed.
  - The Node scanner (`src/core/scan/lang-node.mjs`) now tracks destructured or
    aliased `fs` delete/write methods (`rmSync as wipe`, `{ rmSync: wipe }`)
    under the original method name — the same accounting already applied to
    `child_process` — and expands fully static string-literal array arguments
    of the `spawn` family (`spawn`, `spawnSync`, `execFile`, `execFileSync`,
    `fork`) into an equivalent POSIX command line recorded as
    `meta.argvCommand` (`meta.shellCommand` stays strictly `null`) for
    recursive shell scanning and script closure; arrays containing any dynamic
    element are never guessed.
  - The process guard (`src/core/process-guard.mjs`) no longer hard-codes
    exemptions for local test ports or test profile names: by default every
    DSH `--profile` instance (including `web`, `tui`, and custom profiles) and
    every port is protected, and test sandboxes can be declared explicitly
    through the optional `sandboxPorts` / `sandboxProfiles` plugin settings
    (validated as capped, wildcard-free lists).
  - Process-guard profile/port parsing was tightened against bypasses: quoted
    `--port` / `--profile` values are parsed correctly, a non-numeric port
    fails closed (`NaN` never matches), multi-profile protection uses
    any-match semantics so protecting one profile cannot be bypassed by
    listing another, an explicitly protected production profile takes priority
    over `sandboxPorts` / `sandboxProfiles` declarations, and null or
    non-object `options` no longer crash or bypass the guard.
  - The credential scan (`src/core/scan/credentials.mjs`) allowlist now covers
    read-only DSH configuration variables such as `DSH_PROFILE_DIR` (paths,
    versions, and feature switches verified against the runtime source), with a
    fixed-size cap on the allowlist; every `DSH_*` variable carrying
    token/cookie/key/secret/auth semantics stays hard-denied.
  - The credential scanner now exports a frozen, read-only `BENIGN_ENV_NAMES`
    view backed by a private `Set`, enforces credential-word and size-cap
    guards at load time, and re-verifies the cap on every `isSecretEnvName`
    call.
  - The open-source release audit test now also
    rejects bare internal sandbox code names (not only the prefixed form) in
    the published file set and the test suite, with negative controls
    proving the tightened rule fires.
  - The settings panel now uses a transparent canvas that syncs the official
    DSH `--dsw-alias-*` skin tokens (with independent fallback variables for
    dark themes), so its background follows the host skin instead of an opaque
    color block.
  - Web client UI and docs polish: the `--guardian-accent` light-theme contrast
    fallback was switched to --dsw-alias-brand-primary and the panel now inherits the
    host `color-scheme`; `src/plugin/client.js` is wrapped in a top-level IIFE
    with scoped combo package-id detection; the bilingual `README.md` /
    `README.zh-CN.md` / `SECURITY.md` prose was polished, the test-runner
    requirement and source-repo-only doc links were clarified, the `wire.mjs`
    sandbox option wording was aligned with its actual source, and internal
    traces were sanitized from comments.

### Fixed

- The settings panel client (`src/plugin/client.js`) registers itself under the
  package id it was actually loaded from (script URL or host boot entries,
  defaulting to `saving-your-ass`) instead of the pre-rename name, so the
  published package's panel and plugin-manager slots load, and existing installs
  under the old name keep working.
- Cross-platform path policy, config validation, hook CLI, and test runner:
  - `src/core/policy.mjs`: Windows 8.3 short-name expansion now defaults to
    `fs.realpathSync.native` (with ancestor prefix expansion for not-yet-created
    target files, and matching root normalization in `createPolicy` /
    `rebasePolicyWorkspace` / `isInsideWorkspace`) while keeping unresolvable
    short names fail-closed (`uncertain-short-name`); POSIX hosts now protect
    case-sensitive standard personal and cloud-sync directory names
    (`Documents`, `Desktop`, `Pictures`, `Downloads`, `OneDrive`, …) in addition
    to lowercase forms.
  - `src/plugin/config-store.mjs`: relative paths in `allowRoots` /
    `protectedRoots` are rejected as `not-absolute-path` before policy
    classification, preventing POSIX working directories under `/home/...` from
    misreporting relative entries as `system-directory` while keeping Windows
    device-namespace / drive-relative / ADS hard rejections intact.
  - `src/hooks/cli.mjs`: removed `timer.unref()` on `readStdinBounded`'s active
    timeout guard so the Node.js event loop cannot exit prematurely while
    waiting for stdin to time out.
  - `src/core/evaluate.mjs` / `src/core/scan/shell-npm.mjs`: forward the
    evaluated command's `cwd` / `workspaceRoot` (and explicit `fsApi`) into
    `package.json` / workspace manifest expansion so `npm test` and `npm run`
    always inspect the target workspace instead of the host process cwd.
  - `package.json`: `npm test` now runs a Node test runner script
    that enumerates the test files via `node:test` `run()` instead of relying on
    shell glob expansion, fixing Windows Node 20 shells (`cmd` / PowerShell) as
    well as Linux while staying isolated from `var/`.
- Live bilingual language switching in `src/plugin/client.js`: the locale
  namespace (`'dsh-guardian'`) is now declared consistently across
  `plugins.row.config`, `plugins.bundle.config`, and `settings.section` when the
  host locale service is present, and omitted when it is absent. `GuardianPanel`
  and `SummaryView` subscribe to `ctx.locale.subscribe` (with cleanup), prefer
  the host-provided `props.t` with a fallback, and re-humanize raw audit events
  at render time, so switching between Chinese and English updates the whole
  panel without a page reload.
- Bilingual READMEs (`README.md`, `README.zh-CN.md`): CLI installation examples
  now include the required `--profile` option (`dsh plugin --profile web add
  saving-your-ass` / `--profile tui`), and the Web plugin-manager navigation
  steps are aligned with DSH (`Plugins` → `Add plugin` → `Install a third-party
  plugin`).
- Phase 5 — PowerShell in-memory provider false positives: a static single item
  under `Env:`, `Variable:`, `Alias:`, or `Function:` in a PowerShell delete
  context (e.g. clearing one environment variable) is no longer misread as an
  `ntfs-ads` deletion; wildcards, variables, slashes, and secondary colons are
  still rejected. Registry (`HKLM:` / `HKCU:` / `Registry::`), certificate and
  filesystem providers, wildcard/dynamic clears, genuine NTFS alternate data
  streams, and the bash/cmd language families stay hard-denied.
- Phase 4D false-positive cleanup and adversarial-review hardening: six production
  over-correction fixes (each closed with a replay/review round), plus the
  release-audit fixtures. Every safety red line stayed fail-closed — the red-line
  replay set stays 14/14 denied with zero regressions, and the over-correction
  set went from 6/16 to 15/16 allowed (the one remaining case is a synthetic
  user path that is deliberately outside the real temp directory):
  - MSYS `cmd //c` / `//k` — the inline body is now scanned recursively as a
    whole instead of being misread as a script path, while `cmd //c format`
    is still denied as `disk-level-destroy` (`critical`).
  - Interpreter-value flags that only carry configuration (`-X`, `-W`,
    `-ExecutionPolicy`, `-C`, `-o`, …) are no longer mistaken for a local
    script path, so the real script after them still goes through the two-step
    file interposition; code-preloading flags (`-r` / `--require` / `--import` /
    `--loader`) are still parsed and still judged.
  - Piping into a static literal inline program (`python -c "<literal>"`,
    `node -e "<literal>"`) no longer trips `pipe-to-interpreter`; bare stdin,
    `exec(stdin)` and `curl … | bash` are still hard-denied.
  - `policy`-partitioned handling for `os.tmpdir()` and non-recursive single-file
    deletion inside the workspace (`balanced` allows, `strict` routes through the
    vault), and for `cd <absolute path>` followed by multi-hop accumulation and
    workspace redirection; recursive deletion, the temp root itself,
    out-of-zone absolute paths, symlinks/ADS/8.3 names are still denied.
  - Node sandbox provenance is now lexical-block scoped for
    `mkdtempSync(join(tmpdir(), '<literal>'))` in the same file (single-`return`
    factories, `for-of` over static literal arrays, non-exported single-file
    helper parameters), which makes `npm run test:guards` pass end to end;
    shadowing, TDZ, out-of-scope, `let`/`var`, reassignment and
    `process.env.TMP*` pollution all stay fail-closed. Alongside it:
    `Function(...)` dynamic dispatch is blocked even without `new`, the `visits`
    key covers the whole body (removing the 64-character truncation), JS regular
    expression literals are masked from expression position only, and inline
    body extraction is gated on `SHELL_LANGS`.
  - Release audit test fixtures use synthetic private
    addresses only (the release audit also scans the test suite), and the parity
    corpus grew to 115 entries with `KNOWN_GAP_COUNT=0`.

## [0.1.0-alpha.0]

### Added

- Deterministic four-way verdict engine — every agent action is judged into one
  of four actions (`allow`, `ask`, `soft-delete`, `deny`), with a monotonic
  merge guard: when several checks weigh in on the same action, the most
  protective verdict wins and protection can never be softened silently.
- Hard red-line stops with self-correction — formatting disks, deleting drive
  roots, personal directories, credential files, unresolved variables and
  wildcards, symlink/junction escapes, destructive Git operations, and
  process/host abuse are denied outright, with a safe alternative written back
  to the agent so it reroutes on its own instead of popping a dialog.
- Guardian Vault, reversible deletion, exposed as exactly three low-surface
  tools:
  - `guardian_safe_delete({ paths, reason })` — move files or directories into
    a time-stamped vault entry instead of deleting them; same-volume moves use
    an atomic rename, cross-volume moves use a three-phase
    copy → verify (count / bytes / digest) → delete-source → atomic place, and
    the source is kept if any step fails.
  - `guardian_restore({ entry_id, target_path? })` — restore to the original
    path or an explicit target, re-running the full deny-zone, link, and
    filesystem checks; a conflicting destination is never overwritten and a
    suggested path is offered instead.
  - `guardian_vault_list({ limit? })` — list recoverable entries and capacity
    usage.
  Retention is 7 days with a 5 GiB cap, cleaned oldest-first; traversal never
  follows embedded links and skips entries currently being restored.
- Plain-language impact cards with audit-event translation — for the rare
  actions that are not hard red lines but still cross outside the workspace,
  the user sees a card answering where (a readable path and zone label), what
  (a plain verb such as "clean build artifacts"), and the measured impact
  (e.g. "128 files, 42.6 MB"; when a target cannot be fully measured the card
  says so rather than inventing a number). The preferred choice is always the
  reversible vault move; with no interactive channel, a closed card, or a
  timeout, the result is deny — never an implicit allow.
- Zero-config protection — enabling the plugin covers drive roots, personal
  directories, and core credentials without hand-editing configuration, under
  the `balanced` mode (hard-protect drive and personal areas, allow workspace
  cache cleanup, route business-directory deletions into the vault). The
  `strict` mode hard-denies everything outside the workspace and routes all
  workspace deletions through the vault; the `observe` mode only writes
  plain-language audit events. Unknown modes fall back safely to `balanced`.
- DSH Web settings panel served over the plugin's HTTP/Fetch bridge — modes
  (`balanced` / `strict` / `observe`) switch live so the next tool call is
  judged under the new mode without a restart; the panel lists vault entries
  with one-click restore (a restore conflict offers a suggested path and never
  overwrites), a plain-language interception feed with collapsible technical
  details, and editable allow-listed directories and absolute deny zones. Panel
  write requests are protected by host session cookies, cross-site origin
  checks, and a dedicated UI header; unauthenticated requests get 401,
  cross-site or unmarked requests get 403.
- HostSafe compatibility bridge, exported as
  `saving-your-ass/hostsafe-compat` — re-exports the same-core three-state bridge
  with script-closure SHA-256 binding, so HostSafe callers get identical
  verdicts (covered by a corpus parity test matrix).
- Historical `./hooks` exports and the `dsh-guardian-hook` binary remain
  available as an independent pure-module baseline; they are not the main
  product or a delivery gate.
