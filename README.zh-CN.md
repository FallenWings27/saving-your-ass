[English](README.md) · [简体中文](README.zh-CN.md)

# Saving Your Ass

![Saving Your Ass banner](assets/banner.svg)

**给全权限运行的 AI Agent 加一道安全网：一条写错的命令，也碰不到你的硬盘、个人文件和凭据——既不用把权限锁死，也不用去看那些没人看得懂的脚本审查弹窗。**

> **当前状态**：0.1.0 — 详见 [CHANGELOG](CHANGELOG.md)。Powered by **Mirai Engine**。需要 Node.js `>=20`，在 DSH 内运行；已验证在一起的版本组合只在[快速启用与配置](#快速启用与配置)一节交代一次。

### 30 秒上手

1. 打开 DSH 侧边栏 **Plugins（插件）** → **Add plugin（添加插件）** → **Install a third-party plugin（安装第三方插件）**，输入 npm 包名 `saving-your-ass` 安装；也支持 Git 地址、`.tgz` 包或本地绝对包目录路径。安装后打开启用开关，并按提示刷新或重启 DSH，让随包的 `cordis.patch.yml` 生效。
2. 侧边栏 **Plugins** 列表中会显示 **Saving Your Ass** 的官方矢量图标与中英文名称、简介；中文环境下点击详情会自动加载 `README.zh-CN.md`。打开「设置 → 安全守卫」进入面板。
3. 也可以从 DSH CLI 安装，例如 `dsh plugin --profile web add saving-your-ass`；本地包目录用 `dsh plugin --profile web add /path/to/saving-your-ass` 指向。`--profile` 为必填；TUI profile 用 `--profile tui`，例如 `dsh plugin --profile tui add saving-your-ass`。
4. `balanced` 档默认生效，基线防护（盘符根目录、个人目录、凭据文件）无需手动配置。

---

## 这是什么

**Saving Your Ass** 是**专为 DeepSeek Harness（DSH）打造的开源插件**。它不是通用的第三方宿主协议，也不面向其他 Agent 运行时。历史遗留的 `./hooks` 导出与 `dsh-guardian-hook` 命令行入口是**实验性的**独立纯模块基线（保留导出），不是产品主线，也不是交付门槛。

AI 照常在全权限下干活，检查加在每次工具调用之外：路径变量写错、顺手清理删错目录，也不会删掉照片、文档和项目。

![DSH 守卫设置面板预览](assets/panel-preview.svg)

---

## 为什么做这个

用 AI 写代码或操作电脑的人，常遇到这些限制：

- **操作系统沙盒（`read-only` / `workspace-write`）限制较多**：AI 装不了依赖、用不了工作区外的合法工具、协调不了会话，自动化容易被打断；确认框反复弹出，不少用户最终还是切到 `danger-full-access`。
- **全权限速度快，但一步错就是永久损失**：一个没定义的变量、顺着目录连接点或符号链接删到别的盘、一条 `git clean -fdx`，都可能删掉个人数据。
- **脚本审查对不懂代码的人意义有限**：80 行 Shell 或 Python 脚本，非技术用户很难看出它会做什么。

本项目要防的全权限误操作包括：误撞自动变量递归删掉用户主目录、顺着 Junction / Symlink 跨盘清空、`git reset --hard` / `git clean -fdx` 删掉未提交内容、误读或外带 SSH 私钥 / 浏览器会话 / 云凭据、误杀宿主或系统进程、篡改宿主自身状态。

---

## 四道检查

### 第一道：硬红线勒停，AI 自己改道

硬红线规则直接拦下以下操作：格式化和擦除磁盘，包括 PowerShell Storage 模块的 `Format-Volume`、`Clear-Disk`、`Remove-Partition` 及同类不可逆 cmdlet；删除盘符根目录、个人核心目录（桌面、文档、图片、下载、云同步）或宿主自身状态；读取凭据文件；删除带未确定变量或通配符的路径；顺着符号链接或目录连接点逃逸；毁灭性 Git 重写；乱杀进程或乱切电源。拒绝时会把一条具体、安全的替代做法写给 AI，让它换条路继续干活。

解释器内联代码按代码实际做的事扫描：`python -c` / `node -e` / `pwsh -Command` 的正文逐层解析，按扫出来的风险打分；单引号字面量就按字面量处理，不当动态内容。同一条命令里先写脚本再执行（heredoc 或重定向），被扫描的就是写进去的那段正文。

Windows PowerShell 纯内存提供程序的静态单项（`Env:`、`Variable:`、`Alias:`、`Function:`，例如清理单个环境变量）已精确豁免，不再被误判为 `ntfs-ads` 删除；注册表（`HKLM:`、`HKCU:`、`Registry::`）、证书与文件系统提供程序、通配或动态项名，以及真实 NTFS 备用数据流仍一律硬拒。

### 第二道：保险箱软删除，删错能找回

物理删除不进回收站，所以插件对外开放的工具只有三个：

- `guardian_safe_delete({ paths, reason })`：把文件或目录安全移入带时间戳的保险箱条目，而不是真删。同卷用原子改名；跨卷走「复制 → 校验文件数/字节/摘要 → 校验通过才删源 → 原子落位」三段式，任一步失败就保留源目录。
- `guardian_restore({ entry_id, target_path? })`：把条目无损还原回原位置或指定位置。还原时会重新做一遍禁区、链接和文件系统检查；目标已有内容不覆盖，会给不冲突的建议路径。
- `guardian_vault_list({ limit? })`：列出当前可还原的条目与占用容量。

默认保留 7 天、上限 5 GiB，超期超限按移入时间先进先出清理；遍历不跟随内嵌符号链接，也跳过正在还原的条目。三个默认值同源维护（`cordis.patch.yml` 与配置存储中的 `vaultEnabled`、`vaultRetentionDays`、`vaultMaxSizeGb`），均可在 Web 面板调整开关、留存天数与容量上限并热生效，无需重启；关闭保险箱只禁止移入**新**条目，`guardian_vault_list` 与 `guardian_restore` 照常可用，旧条目仍可列出与还原。

### 第三道：白话影响卡，只说人话不说代码

当某个操作不属于硬红线、却又越出当前工作区时，用户看到的是一张白话卡片，而不是源码。卡片由确定性静态扫描和当场实测得出，只回答三件事：

- **动哪里**：人类可读的路径加位置标注，例如 `/workspace/app/dist`（可重新生成的缓存目录）。
- **干什么**：白话动词，例如「清理构建产物目录」。
- **实测影响**：例如「128 个文件 · 42.6 MB」；测不全就直接说测不全，不凑一个数字。

首选是「移入保险箱（可反悔）」；「拒绝并改道」和「仅放行一次」是备选。没有交互通道、卡片被关掉或超时，就会明确拒绝，而不是默默放行。随包的默认配置**没有**开启交互通道，所以这类情况目前一律落为「带着卡片文字的明确拒绝」，交互选择默认不启用。

![白话影响卡对脚本弹窗](assets/impact-card-preview.svg)

### 第四道：默认保护 + DSH Web 设置面板

基线防护是默认策略的一部分：启用插件后，盘符根目录、个人目录和核心凭据文件就自动纳入上面这些模式的防护，无需手改 YAML，也无需额外安装。DSH「设置 → 安全守卫」面板把上面这些翻成人话：

- 三档实时切换（下一笔工具调用立刻按新档位裁决，不用重启）；
- 保险箱列表与一键还原（遇到 409 冲突给建议路径，不覆盖原内容）；
- 白话拦截动态，默认折叠技术排错详情；
- 图形化增删「允许 AI 自由整理的目录」与「额外锁死的私密目录」。

Web 设置面板完整支持中英双语：通过 `ctx.locale` 跟随 DSH 宿主语言自动切换，无需刷新即可随语言实时切换。插件还自带官方 SVG 图标（`assets/icon.svg`，显示在插件管理器中）与双语本地化元数据（`locale/en.json`、`locale/zh.json`），详情页按宿主语言自动路由到对应的 README。

对工作区外的普通文件，只读取类操作放行并写审计（`outside-workspace`）；写和编辑类操作仍要确认，在 `strict` 档直接拒。凭据文件、系统目录和宿主自身状态的读取仍被硬拒。

面板写请求由宿主会话 Cookie、跨站来源检查和专用 UI 头保护：未登录返回 401，跨站或缺标记头返回 403。

---

## 快速启用与配置

版本与运行环境只在这里说一次。`package.json` 的 `engines` 声明 Node.js `>=20`、DSH `>=0.2.0-rc.1`；实际验证过的组合是 DSH `0.2.2-rc.1`，它自身的运行时要求 Node.js `>=24.9`。全量测试已在 Windows 与 Linux x86_64 上用 Node.js 20 与 22 跑通，macOS 尚未测试。运行期除 Node 自带的模块外没有第三方依赖，同伴依赖均可选，由 DSH 宿主提供。

`balanced` 档默认生效，基线防护不用任何配置。下面是随包 `cordis.patch.yml` 的原样内容：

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

`mode` 可取 `balanced`、`strict`、`observe`；未知值安全回退到 `balanced`。`enableConfigStore` 必须保持开启，否则 HTTP 设置接口不会挂载。`allowRoots` 与 `protectedRoots` 也能在 Web 面板里直接改。进程守卫默认保护所有 DSH profile 与端口；受控测试沙盒只能在插件配置里显式声明可选的 `sandboxPorts` / `sandboxProfiles` 来收窄这一范围。

| 档位 | 行为 |
|---|---|
| `balanced`（推荐） | 全盘与个人区硬保护，工作区缓存放行，业务目录删除引导进保险箱，越出工作区给白话卡。 |
| `strict`（严防死守） | 工作区外用硬拒；工作区内任何删除都必须先进保险箱。 |
| `observe`（只观察） | 只写白话审计日志，不拦任何东西；适合新环境先试跑。 |

### 数据落在哪、怎么关掉

- **保险箱**：`<DSH_HOME>/guardian-vault`（`DSH_HOME` 默认是 `~/.dsh`）。保险箱条目就是普通目录，重装或清空宿主前请先备份——那是被软删文件唯一的副本。
- **审计事件**：`<DSH_HOME>/guardian-audit`。
- **不卸载、只停止拦截**：在面板切到 `observe`。不再拦任何东西，事件照常记录。
- **彻底关掉**：在 DSH 的 **Plugins** 列表里停用本插件。停用插件或关掉保险箱开关，都不会删除已有保险箱条目。

项目不要求、也不内嵌任何本机特定路径。

---

## 导出与架构

`package.json` 暴露以下子路径：

| 子路径 | 目标 | 用途 |
|---|---|---|
| `.` | `src/index.mjs` | 插件入口（`apply`、`createGuardian`、`name`、档位、`core`、`vault`、`humanizer`、`hooks` 命名空间） |
| `./core` | `src/core/evaluate.mjs` | 确定性裁决引擎与共享常量 |
| `./hostsafe-compat` | `src/core/hostsafe-compat.mjs` | HostSafe 三态同核兼容桥 + 脚本闭包 SHA-256 绑定 |
| `./vault` | `src/vault/index.mjs` | 保险箱（安全移入、还原、列表、留存管理） |
| `./humanizer` | `src/humanizer/index.mjs` | 白话影响卡与审计事件翻译 |
| `./client` | `src/plugin/client.js` | DSH Web 设置面板组件 |
| `./locale/*.json` | `locale/*.json` | 本地化插件元数据（`en`、`zh`）：显示名、简介与 README 详情路由 |
| `./icon` | `assets/icon.svg` | 显示在 DSH 插件管理器中的官方 SVG 图标 |
| `./cordis.patch.yml` | `cordis.patch.yml` | 随包默认配置（balanced 档、保险箱默认值） |
| `./hooks` | `src/hooks/adapter.mjs` | 实验性：独立纯模块基线，保留导出；非 DSH 交付主线 |

运行期实现分布在 `src/core/`、`src/vault/`、`src/humanizer/`、`src/plugin/`；每条规则的权威实现只留一处，子路径导出只做再导出。

边界说明：它不是操作系统内核隔离或杀毒软件，不能替代异地备份，也刻意不包含无人值守多智能体双审机制。

---

## 验证与测试

完整回归测试套件（38 套测试、1,096 条用例）保存在上游开发仓库中，不随发行包分发（npm 包与公开发行仓库均不含 `test/` 目录），因此在已安装的包目录中直接执行 `npm test` 会提示缺少 `test/run-all.mjs`。每个发行版本在发布前均会在 Windows（Node.js 24 + DSH `0.2.2-rc.1`）与 Linux x86_64（Node.js 20 / 22）双端跑通全量验证。

---

## 文档导航

- [CHANGELOG.md](CHANGELOG.md) — 版本历史与重要变更。
- [SECURITY.md](SECURITY.md) — 如何私下报告漏洞。
- [README.md](README.md) — 英文版说明。
- [assets/manifest.json](assets/manifest.json) — 随包视觉资产元数据：品牌横幅、面板预览、白话影响卡、SVG 插件图标（`assets/icon.svg`）与市场卡片 PNG 图标（`assets/icon-180.png`）。

---

## 许可证

[MIT](LICENSE)

---

*Powered by **Mirai Engine**.*
