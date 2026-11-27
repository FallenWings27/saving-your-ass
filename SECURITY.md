# Security Policy

## Supported Versions

Saving Your Ass (`saving-your-ass` on npm) is on its initial `0.1.x` release line. Security fixes go to the current `0.1.x` line only.

| Version | Supported |
| --- | --- |
| `0.1.x` | :white_check_mark: |
| `< 0.1` | :x: |

Before you report an issue, make sure you are on the latest `0.1.x`.

## Reporting a Vulnerability

Report vulnerabilities privately. Please do not open a public issue for a vulnerability that has no fix yet.

1. On GitHub, open the repository's **Security and quality** tab.
2. Click **Report a vulnerability** to open the private advisory form.
3. Fill in the summary, details, proof of concept, and impact statement. Include enough for the maintainers to reproduce and assess the issue.

Do not email anyone personally: no personal address is published for security reports, and the GitHub advisory form is the only supported channel. If a fork or mirror has private vulnerability reporting turned off, keep the details private and contact the upstream maintainers through the channel they publish.

## Response Expectations

- Acknowledgement: within 5 business days of a private report.
- Status updates: at least once every 10 business days while the report is under investigation, and more often as a fix gets close.
- Fixes: a patch in the current `0.1.x` line, plus a published security advisory once a fix ships. Reporters are credited unless they ask to stay anonymous.
- Coordinated disclosure: give maintainers a reasonable window to release a fix before any public disclosure. If a report is declined, we will say why.

These are best-effort targets for a volunteer-maintained open-source project, not contractual deadlines.

## Scope

In scope: security weaknesses in this plugin as shipped — its verdict/evaluation logic, the reversible-deletion vault (safe delete, restore, list, retention), the DSH Web settings panel (authentication, cross-site checks, write authorization), the audit/humanizer output path, and the published package contents. Examples: a hard red-line stop that can be bypassed, path traversal or link escape in the vault, unintended exposure of a protected credential file, an authorization bypass on the settings API.

This project is a policy/verdict layer for a Full Access AI agent. It is not OS kernel isolation, a sandbox, antivirus software, or a backup system. It does not replace off-machine backups and does not implement unattended multi-agent dual-review. A finding that only shows one of those is absent is not a vulnerability here. Also out of scope, in general: issues that need the host itself to be malicious, that rely on an override the user deliberately granted, or that concern third-party software or DSH host internals.

Please include the affected version, reproduction steps, and impact so we can classify the report quickly.

---

## 安全政策（简体中文）

### 支持版本

Saving Your Ass（npm 包名 `saving-your-ass`）当前处于初始 `0.1.x` 版本线，安全修复只覆盖当前的 `0.1.x` 版本线。

| 版本 | 是否支持 |
| --- | --- |
| `0.1.x` | :white_check_mark: |
| `< 0.1` | :x: |

报告问题前，请先确认已升级到最新的 `0.1.x`。

### 如何报告漏洞

请私下报告漏洞。尚未修复的问题，请不要公开提交 issue。

1. 在 GitHub 上打开仓库的 **Security and quality**（安全与质量）标签页。
2. 点击 **Report a vulnerability**（报告漏洞），打开私密安全公告表单。
3. 填写摘要、详情、复现验证和影响说明，信息要足够让维护者复现并评估问题。

请不要给任何人发私人邮件：本项目不公布安全报告用的个人邮箱，GitHub 安全公告表单是唯一受支持的渠道。如果某个 fork 或镜像没有开启私密漏洞报告，请勿公开细节，改走该上游仓库自己公布的渠道联系维护者。

### 响应预期

- 确认收到：私密报告提交后 5 个工作日内。
- 进度更新：调查期间至少每 10 个工作日一次；修复临近时会更频繁。
- 修复：在当前 `0.1.x` 版本线发布补丁，修复可用后发布安全公告。除非报告者要求匿名，公告中会致谢报告者。
- 协调披露：公开披露前，请给维护者留出合理的修复时间。如果报告未被采纳，我们会说明原因。

以上是志愿者维护的开源项目的尽力目标，不是合同期限。

### 范围

范围内的，是插件发布形态里的安全弱点：判定/评估逻辑，可恢复删除保险箱（安全删除、还原、列表、保留期），DSH Web 设置面板（认证、跨站检查、写入授权），审计/人读输出路径，以及发布的包内容。例如硬红线拦截被绕过、保险箱里的路径穿越或链接逃逸、受保护凭据文件被意外暴露、设置 API 的授权绕过。

本项目是面向 Full Access AI agent 的策略/判定层，不是操作系统内核隔离、沙箱、杀毒软件或备份系统。它不替代异地备份，也不实现无人值守的多 agent 双重审查。只指出这些能力不具备的问题，不算本项目的漏洞。以下情况一般也不在范围内：需要宿主本身作恶、依赖用户主动授予的覆盖权限，或涉及第三方软件与 DSH 宿主内部实现。

报告中请附上受影响版本、复现步骤和影响说明，方便我们快速归类。
