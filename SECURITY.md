# Security Policy

## License

Saving Your Ass is distributed under `FSL-1.1-MIT` (Functional Source License 1.1, MIT Future License); the full text is in `LICENSE`, and `package.json` declares the same identifier. Version `0.1.0` was published under the MIT License and remains permanently MIT-licensed; this security policy does not change that.

## Supported Versions

Saving Your Ass (`saving-your-ass` on npm) is currently at `1.1.0`, targeting `@deepseek-ai/dsh@>=0.2.2-rc.5 <0.4.0-0` on Windows. The `1.1.0` full suite was run on Windows with Node.js `v24.24.0` against the DSH `0.3.0-rc.3` runtime; see the platform boundary below.

| Version | Supported |
| --- | --- |
| `1.1.x` | :white_check_mark: |
| Earlier versions | :x: |

The one-time approval boundary is:

- A permit is recorded only after the native approval service returns `allowed-once`. It is bound to that single `exec` and a deterministic fingerprint covering arguments, cwd, environment, mode, policy inputs and execution-closure hashes (`src/plugin/approval.mjs`).
- The synchronous guard re-evaluates the call and consumes the permit once. Any changed fingerprint input or a second call using the same `exec` is denied (`src/plugin/approval.mjs`, `src/plugin/guard.mjs`).
- Without an approval service, for subagent calls, outside `balanced` mode, or when `interactiveAsk: false` is explicitly set, the operation remains unapproved and is denied (`src/plugin/approval.mjs`, `src/plugin/guard.mjs`, `src/plugin/wire.mjs`).
- This boundary does not guarantee that a `tools/execute` wrapper will preserve the approved body after the guard, or prevent external concurrent changes between approval and execution. OS-level TOCTOU protection is outside this guarantee.

## Trust assumptions

Saving Your Ass is designed for a **trusted host environment** on **Windows only**:

- You control DSH, the installed plugins, the guard's own files and configuration, and the machine.
- The agent is honest but fallible: it may run a wrong command, but it is not trying to defeat the guard.
- The guard catches accidental destructive operations. It is not a sandbox and not a security boundary against a deliberately malicious agent, plugin, or host; a hostile party with that level of access can edit the guard or use tools it does not cover.

Everything below, including what counts as a vulnerability, is defined against these assumptions.

## Protection boundary (1.1.0)

Saving Your Ass is a local-only protection layer. The following boundary applies to `1.1.0`.

- **Covered decision surfaces:** file read, write and edit operations; `apply_patch` (Add / Update / Delete / Move to, including the `*** End of File` anchor); `read_image`; `grep` / `glob`; `bash` / `pwsh` commands, including their native-argv form; and `terminal_send` (the PTY tool), whose text is scanned for the POSIX shell, PowerShell, and cmd families.
- **Explicit refusal:** whenever `exec.host` is non-empty — that is, execution targets a remote SSH host — every covered decision surface is denied fail-closed with reason `exec-host-unsupported`. Saving Your Ass protects the local machine only and does not classify remote-host paths; applying local path classes across operating systems would allow paths to be laundered.
- **Effect-based shell scanning:** static checks cover literal destructive commands (recursive deletes, disk/format/registry damage, destructive git), static write primitives (`truncate`, `tee`, `sed -i`, `cp /dev/null`) aimed at protected targets, git execution config keys (`alias.*` with a shell value, `core.pager`, `diff.external`, `core.hooksPath`, and related keys), and credential paths split across quoted fragments. `terminal_send` evaluates the POSIX shell, PowerShell, and cmd families and uses the strictest verdict. These checks remain static heuristics, not a sandbox.
- **Deliberate obfuscation is out of scope:** the guard does not try to defeat an adversarial agent. Command-name deobfuscation (variable concatenation, wildcards, ANSI-C escapes, unknown variables in command position), dynamic `eval`, nested bodies in `find -exec` / `xargs` / `awk` / `ruby` / `perl` / `php -e`, and unresolved dynamic redirect targets are not blocked. If the agent or host is deliberately malicious, it can modify the guard or use tools outside its surface, so this plugin is not a security boundary against a malicious agent or host; it exists to prevent accidental destructive operations by an honest but fallible agent.
- **Not covered:** unknown third-party tools, MCP tools, and any tool not on the guarded surface are reported as `handled: false` and allowed. Do not assume they receive the same checks as the tools above.
- **Platform boundary:** Windows only (`os: ["win32"]`; policy construction fails closed elsewhere). Linux is not a supported target today: ordinary Linux users and the community can handle their own setups, and Linux support can be added later if there is a need. macOS is explicitly out of scope because no macOS device is available for verification.
- **Known limitation:** on Windows, unmappable MSYS absolute paths such as `/mnt`, `/proc` and `/tmp` are denied fail-closed.

Known unverified items:

- The real native approval UI and its authorization timing have not been verified end to end; automated tests pin the Cordis seam with an in-memory approval service.
- Upgrade from `0.1.0` and rollback were rehearsed on Windows for the 1.0 release candidate; the rehearsal was not repeated for `1.1.0`.
- The full suite was run on Windows only.

## Reporting a Vulnerability

Report vulnerabilities privately. Please do not open a public issue for a vulnerability that has no fix yet.

1. On GitHub, open the repository's **Security and quality** tab.
2. Click **Report a vulnerability** to open the private advisory form.
3. Fill in the summary, details, proof of concept, and impact statement. Include enough for the maintainers to reproduce and assess the issue.

Do not email anyone personally: no personal address is published for security reports, and the GitHub advisory form is the only supported channel. If a fork or mirror has private vulnerability reporting turned off, keep the details private and contact the upstream maintainers through the channel they publish.

## Response Expectations

- Acknowledgement: within 5 business days of a private report.
- Status updates: at least once every 10 business days while the report is under investigation, and more often as a fix gets close.
- Fixes: a patch in the corresponding supported line, plus a published security advisory once a fix ships. Reporters are credited unless they ask to stay anonymous.
- Coordinated disclosure: give maintainers a reasonable window to release a fix before any public disclosure. If a report is declined, we will say why.

These are best-effort targets for a volunteer-maintained project, not contractual deadlines.

## Scope

In scope: security weaknesses in this plugin as shipped — its verdict/evaluation logic, the reversible-deletion vault (safe delete, restore, list, retention), the DSH Web settings panel (authentication, cross-site checks, write authorization), the audit/humanizer output path, and the published package contents. Examples: a hard red-line stop that can be bypassed, path traversal or link escape in the vault, unintended exposure of a protected credential file, an authorization bypass on the settings API.

This project is a policy/verdict layer for a Full Access AI agent. It is not OS kernel isolation, a sandbox, antivirus software, or a backup system. It does not replace off-machine backups and does not implement unattended multi-agent dual-review. A finding that only shows one of those is absent is not a vulnerability here. Also out of scope, in general: issues that need the host itself to be malicious, that rely on an override the user deliberately granted, or that concern third-party software or DSH host internals. Bypasses that rely on deliberate obfuscation or evasion — for example command names built from variables, nested interpreter bodies, dynamic `eval`, or routing an operation through a tool the guard does not cover — assume an adversarial agent and are out of scope (see "Trust assumptions" above).

Saving Your Ass promises protection only at the local-machine boundary. It does not promise protection for remote hosts: when `exec.host` points at a remote SSH host, all covered decision surfaces fail closed (`exec-host-unsupported`) instead of extending a verdict across machines. See "Protection boundary (1.1.0)" above.

Please include the affected version, reproduction steps, and impact so we can classify the report quickly.

---

## 安全政策（简体中文）

### 协议

Saving Your Ass 按 `FSL-1.1-MIT`（Functional Source License 1.1，MIT Future License）发布；全文见 `LICENSE`，`package.json` 中的 `license` 同为该标识。`0.1.0` 版本按 MIT License 发布并永久保持 MIT；本安全政策不改变这一事实。

### 支持版本

Saving Your Ass（npm 包名 `saving-your-ass`）当前版本为 `1.1.0`，面向 Windows 上的 `@deepseek-ai/dsh@>=0.2.2-rc.5 <0.4.0-0`。`1.1.0` 的全量测试在 Windows（Node.js `v24.24.0`）上对 DSH `0.3.0-rc.3` 运行时跑过；平台边界见下。

| 版本 | 是否支持 |
| --- | --- |
| `1.1.x` | :white_check_mark: |
| 更早版本 | :x: |

一次性确认边界如下：

- 只有原生确认服务返回 `allowed-once` 后才记录许可；许可绑定单次 `exec`，并绑定覆盖参数、cwd、环境、模式、策略输入和执行闭包哈希的确定性指纹（`src/plugin/approval.mjs`）。
- 同步 guard 会重新评估调用并消费一次许可。任一指纹输入变化，或同一个 `exec` 再次调用，都会拒绝（`src/plugin/approval.mjs`、`src/plugin/guard.mjs`）。
- 没有 approval 服务、调用来自子代理、模式不是 `balanced`，或显式设置 `interactiveAsk: false` 时，操作视为未获准并拒绝（`src/plugin/approval.mjs`、`src/plugin/guard.mjs`、`src/plugin/wire.mjs`）。
- 本边界不保证 `tools/execute` 包装器在 guard 之后仍保留获准的 body，也不保证从确认到执行之间没有外部并发修改。OS 级 TOCTOU 不在此承诺范围内。

### 信任假设

Saving Your Ass 面向**仅 Windows** 上的**可信宿主环境**设计：

- DSH、已装插件、守卫自身的文件与配置、以及这台机器都由你掌控。
- AI 诚实但会犯错：它可能执行写错的命令，但不会刻意绕过守卫。
- 守卫拦截的是误操作造成的破坏。它不是沙箱，也不是对抗恶意 agent、插件或宿主的安全边界；拥有这一级权限的敌对方可以改写守卫，或改用守卫不覆盖的工具。

下文的全部内容，包括什么算漏洞，都以这些假设为前提。

### 保护边界（1.1.0）

Saving Your Ass 是仅本机的保护层。以下边界适用于 `1.1.0`。

- **已纳管判定面：**文件读 / 写 / 编辑、`apply_patch`（Add / Update / Delete / Move to，含 `*** End of File` 锚点）、`read_image`、`grep` / `glob`、`bash` / `pwsh` 命令（含其 native-argv 调用形态），以及 `terminal_send`（PTY）：其文本按 POSIX shell、PowerShell 与 cmd 三族分别送扫。
- **显式拒止：**只要 `exec.host` 非空（即执行目标为远端 SSH 宿主），全部已纳管判定面一律 fail-closed，reason 为 `exec-host-unsupported`。SYA 只保护本机，不替远端宿主做本机路径分类；跨操作系统套用本机路径分类会让路径被洗白。
- **Shell 扫描以实际效果为准：**静态检查覆盖字面量危险命令（递归删除、磁盘/格式化/注册表破坏、破坏性 git）、指向受保护目标的静态写入原语（`truncate` / `tee` / `sed -i` / `cp /dev/null`）、git 执行点配置键（`alias.*` 的 `!` 值、`core.pager`、`diff.external`、`core.hooksPath` 及相关键）以及跨引号片段拆分的凭据路径。`terminal_send` 按 POSIX shell、PowerShell 与 cmd 三族分别评估并取最严裁决。这些检查仍是静态启发式，不是沙箱。
- **刻意混淆不在范围内：**守卫不试图击败对抗性的 agent。命令名去混淆（变量拼接、通配、ANSI-C 转义、未知变量命令位）、动态 `eval`、`find -exec` / `xargs` / `awk` / `ruby` / `perl` / `php -e` 的嵌套正文，以及未解析的动态重定向目标都不拦截。若 agent 或宿主蓄意敌对，它可以改守卫或使用覆盖不到的工具，因此本插件不是对恶意 agent/宿主的安全边界；它用于防止诚实但会犯错的 agent 造成误删除等破坏。
- **未纳管：**未在纳管判定面上的工具（含未知第三方工具与 MCP 工具）一律 `handled: false` 放行，不假定它们接受与上述工具相同的检查。
- **平台边界：**仅支持 Windows（`os: ["win32"]`；其他平台在策略构建处 fail-closed）。Linux 当前不提供支持：默认 Linux 用户与社区具备自行处理能力，后续如有需要再加入 Linux 支持。macOS 没有可用于验证的设备，明确不做。
- **已知限制：**Windows 上无法映射的 MSYS 绝对路径（如 `/mnt`、`/proc`、`/tmp`）一律 fail-closed。

已知未验证项：

- 尚未端到端验证真实原生 approval UI 与授权时序；自动化测试用内存 approval service 固定 Cordis 接缝。
- 从 `0.1.0` 升级与回退已在 Windows 上针对 1.0 候选版演练；`1.1.0` 未重跑该演练。
- 全量测试只在 Windows 上运行。

### 如何报告漏洞

请私下报告漏洞。尚未修复的问题，请不要公开提交 issue。

1. 在 GitHub 上打开仓库的 **Security and quality**（安全与质量）标签页。
2. 点击 **Report a vulnerability**（报告漏洞），打开私密安全公告表单。
3. 填写摘要、详情、复现验证和影响说明，信息要足够让维护者复现并评估问题。

请不要给任何人发私人邮件：本项目不公布安全报告用的个人邮箱，GitHub 安全公告表单是唯一受支持的渠道。如果某个 fork 或镜像没有开启私密漏洞报告，请勿公开细节，改走该上游仓库自己公布的渠道联系维护者。

### 响应预期

- 确认收到：私密报告提交后 5 个工作日内。
- 进度更新：调查期间至少每 10 个工作日一次；修复临近时会更频繁。
- 修复：在对应的受支持版本线发布补丁，修复可用后发布安全公告。除非报告者要求匿名，公告中会致谢报告者。
- 协调披露：公开披露前，请给维护者留出合理的修复时间。如果报告未被采纳，我们会说明原因。

以上是志愿者维护的项目的尽力目标，不是合同期限。

### 范围

范围内的，是插件发布形态里的安全弱点：判定/评估逻辑，可恢复删除保险箱（安全删除、还原、列表、保留期），DSH Web 设置面板（认证、跨站检查、写入授权），审计/人读输出路径，以及发布的包内容。例如硬红线拦截被绕过、保险箱里的路径穿越或链接逃逸、受保护凭据文件被意外暴露、设置 API 的授权绕过。

本项目是面向 Full Access AI agent 的策略/判定层，不是操作系统内核隔离、沙箱、杀毒软件或备份系统。它不替代异地备份，也不实现无人值守的多 agent 双重审查。只指出这些能力不具备的问题，不算本项目的漏洞。以下情况一般也不在范围内：需要宿主本身作恶、依赖用户主动授予的覆盖权限，或涉及第三方软件与 DSH 宿主内部实现。依赖蓄意混淆或绕过的手法——例如用变量拼出命令名、嵌套解释器正文、动态 `eval`，或把操作改走守卫不覆盖的工具——都以敌对 agent 为前提，不在范围内（见上文「信任假设」）。

Saving Your Ass 只承诺本机边界上的保护，不承诺远端宿主保护：当 `exec.host` 指向远端 SSH 宿主时，所有已纳管判定面都会 fail-closed（`exec-host-unsupported`），而不会把判定延伸到另一台机器。见上文「保护边界（1.1.0）」。

报告中请附上受影响版本、复现步骤和影响说明，方便我们快速归类。
