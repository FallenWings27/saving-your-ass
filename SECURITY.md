# Security Policy

## License

Saving Your Ass is distributed under `FSL-1.1-MIT` (Functional Source License 1.1, MIT Future License); the full text is in `LICENSE`, and `package.json` declares the same identifier. Version `0.1.0` was published under the MIT License and remains permanently MIT-licensed; this security policy does not change that.

## Supported Versions

Saving Your Ass (`saving-your-ass` on npm) is currently the `1.0.0-rc.1` candidate. This candidate supports only `@deepseek-ai/dsh@0.2.2-rc.5`. Node 20 and 22 are the stated target versions, but the full test suite for this candidate has run only on Node `v24.19.0`.

| Version | Supported |
| --- | --- |
| `1.0.0-rc.1` | :white_check_mark: |
| Earlier versions | :x: |

The one-time approval boundary in this candidate is:

- A permit is recorded only after the native approval service returns `allowed-once`. It is bound to that single `exec` and a deterministic fingerprint covering arguments, cwd, environment, mode, policy inputs and execution-closure hashes (`src/plugin/approval.mjs`; `CHANGELOG.md`, `1.0.0-rc.1`).
- The synchronous guard re-evaluates the call and consumes the permit once. Any changed fingerprint input or a second call using the same `exec` is denied (`src/plugin/approval.mjs`, `src/plugin/guard.mjs`; `test/plugin-approval-runtime.test.mjs`, task a2; `test/plugin-monotonic.test.mjs`, task a1).
- Without an approval service, for subagent calls, outside `balanced` mode, or when `interactiveAsk: false` is explicitly set, the operation remains unapproved and is denied (`src/plugin/approval.mjs`, `src/plugin/guard.mjs`, `src/plugin/wire.mjs`; `CHANGELOG.md`, `1.0.0-rc.1`; `test/plugin-approval-runtime.test.mjs`, task a2).
- This boundary does not guarantee that a `tools/execute` wrapper will preserve the approved body after the guard, or prevent external concurrent changes between approval and execution. OS-level TOCTOU protection is outside this guarantee.

## Protection boundary (from 1.0.0)

Saving Your Ass is a local-only protection layer. The following boundary applies from `1.0.0` onward; the current `1.0.0-rc.1` candidate implements it.

- **Covered decision surfaces:** file read, write and edit operations; `apply_patch` (Add / Update / Delete / Move to, including the `*** End of File` anchor); `read_image`; `grep` / `glob`; and `bash` / `pwsh` commands, including their native-argv form.
- **Explicit refusal:** whenever `exec.host` is non-empty — that is, execution targets a remote SSH host — every covered decision surface is denied fail-closed with reason `exec-host-unsupported`. Saving Your Ass protects the local machine only and does not classify remote-host paths; applying local path classes across operating systems would allow paths to be laundered.
- **Not covered:** interactive PTY sessions (`terminal_send`) are not covered by this boundary and are deferred to a later version.
- **Known limitation:** on Windows, unmappable MSYS absolute paths such as `/mnt`, `/proc` and `/tmp` are denied fail-closed.

Known unverified items for this candidate:

- The real native approval UI and its authorization timing have not been verified. Task a2 uses an in-memory approval service to pin the Cordis seam; real-host verification is assigned to q2 (`test/plugin-approval-runtime.test.mjs`, task a2).
- Upgrade from `0.1.0` to `1.0.0-rc.1` and rollback have not been verified (task q1).
- The full suite has not been run on Linux (task q3).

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

This project is a policy/verdict layer for a Full Access AI agent. It is not OS kernel isolation, a sandbox, antivirus software, or a backup system. It does not replace off-machine backups and does not implement unattended multi-agent dual-review. A finding that only shows one of those is absent is not a vulnerability here. Also out of scope, in general: issues that need the host itself to be malicious, that rely on an override the user deliberately granted, or that concern third-party software or DSH host internals.

Saving Your Ass promises protection only at the local-machine boundary. It does not promise protection for remote hosts: when `exec.host` points at a remote SSH host, all covered decision surfaces fail closed (`exec-host-unsupported`) instead of extending a verdict across machines. See "Protection boundary (from 1.0.0)" above.

Please include the affected version, reproduction steps, and impact so we can classify the report quickly.

---

## 安全政策（简体中文）

### 协议

Saving Your Ass 按 `FSL-1.1-MIT`（Functional Source License 1.1，MIT Future License）发布；全文见 `LICENSE`，`package.json` 中的 `license` 同为该标识。`0.1.0` 版本按 MIT License 发布并永久保持 MIT；本安全政策不改变这一事实。

### 支持版本

Saving Your Ass（npm 包名 `saving-your-ass`）当前候选为 `1.0.0-rc.1`，仅支持 `@deepseek-ai/dsh@0.2.2-rc.5`。Node 20 和 22 是标称目标版本，但本候选目前只在 Node `v24.19.0` 上运行过全量测试。

| 版本 | 是否支持 |
| --- | --- |
| `1.0.0-rc.1` | :white_check_mark: |
| 更早版本 | :x: |

本候选的一次性确认边界如下：

- 只有原生确认服务返回 `allowed-once` 后才记录许可；许可绑定单次 `exec`，并绑定覆盖参数、cwd、环境、模式、策略输入和执行闭包哈希的确定性指纹（`src/plugin/approval.mjs`；`CHANGELOG.md` 的 `1.0.0-rc.1` 段）。
- 同步 guard 会重新评估调用并消费一次许可。任一指纹输入变化，或同一个 `exec` 再次调用，都会拒绝（`src/plugin/approval.mjs`、`src/plugin/guard.mjs`；`test/plugin-approval-runtime.test.mjs`，task a2；`test/plugin-monotonic.test.mjs`，task a1）。
- 没有 approval 服务、调用来自子代理、模式不是 `balanced`，或显式设置 `interactiveAsk: false` 时，操作视为未获准并拒绝（`src/plugin/approval.mjs`、`src/plugin/guard.mjs`、`src/plugin/wire.mjs`；`CHANGELOG.md` 的 `1.0.0-rc.1` 段；`test/plugin-approval-runtime.test.mjs`，task a2）。
- 本边界不保证 `tools/execute` 包装器在 guard 之后仍保留获准的 body，也不保证从确认到执行之间没有外部并发修改。OS 级 TOCTOU 不在此承诺范围内。

### 保护边界（1.0.0 起）

Saving Your Ass 是仅本机的保护层。以下边界从 `1.0.0` 起适用，当前 `1.0.0-rc.1` 候选已实现该边界。

- **已纳管判定面：**文件读 / 写 / 编辑、`apply_patch`（Add / Update / Delete / Move to，含 `*** End of File` 锚点）、`read_image`、`grep` / `glob`，以及 `bash` / `pwsh` 命令（含其 native-argv 调用形态）。
- **显式拒止：**只要 `exec.host` 非空（即执行目标为远端 SSH 宿主），全部已纳管判定面一律 fail-closed，reason 为 `exec-host-unsupported`。SYA 只保护本机，不替远端宿主做本机路径分类；跨操作系统套用本机路径分类会让路径被洗白。
- **未纳管：**交互式 PTY 会话（`terminal_send`）不在本边界内，留待后续版本处理。
- **已知限制：**Windows 上无法映射的 MSYS 绝对路径（如 `/mnt`、`/proc`、`/tmp`）一律 fail-closed。

本候选已知未验证项：

- 尚未验证真实原生 approval UI 与授权时序。task a2 使用内存 approval service 固定 Cordis 接缝；真宿主验证由 q2 承接（`test/plugin-approval-runtime.test.mjs`，task a2）。
- 尚未验证从 `0.1.0` 升级到 `1.0.0-rc.1` 及回退（task q1）。
- 尚未在 Linux 上运行全量测试（task q3）。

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

本项目是面向 Full Access AI agent 的策略/判定层，不是操作系统内核隔离、沙箱、杀毒软件或备份系统。它不替代异地备份，也不实现无人值守的多 agent 双重审查。只指出这些能力不具备的问题，不算本项目的漏洞。以下情况一般也不在范围内：需要宿主本身作恶、依赖用户主动授予的覆盖权限，或涉及第三方软件与 DSH 宿主内部实现。

Saving Your Ass 只承诺本机边界上的保护，不承诺远端宿主保护：当 `exec.host` 指向远端 SSH 宿主时，所有已纳管判定面都会 fail-closed（`exec-host-unsupported`），而不会把判定延伸到另一台机器。见上文「保护边界（1.0.0 起）」。

报告中请附上受影响版本、复现步骤和影响说明，方便我们快速归类。
