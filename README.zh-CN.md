[English](README.md) · [简体中文](README.zh-CN.md)

# Saving Your Ass

![Saving Your Ass banner](assets/banner.svg)

**给全权限运行的 AI Agent 加一道安全网：一条写错的命令，也碰不到你的硬盘、个人文件和凭据——既不用把权限锁死，也不用去看那些没人看得懂的脚本审查弹窗。**

> **当前状态**：候选版 `1.0.0-rc.1` — 详见 [CHANGELOG](CHANGELOG.md)，其中也列明本候选版尚不保证的事项。最近一个已发布版本是 `0.1.0`。Powered by **Mirai Engine**。需要 Node.js `>=20`，在 DSH 内运行；已验证在一起的版本组合只在[快速启用与配置](#快速启用与配置)一节交代一次。

### 30 秒上手

1. 打开 DSH 侧边栏 **Plugins（插件）** → **Add plugin（添加插件）** → **Install a third-party plugin（安装第三方插件）**，输入 npm 包名 `saving-your-ass` 安装；也支持 Git 地址、`.tgz` 包或本地绝对包目录路径。安装后打开启用开关，并按提示刷新或重启 DSH，让随包的 `cordis.patch.yml` 生效。
2. 侧边栏 **Plugins** 列表中会显示 **Saving Your Ass** 的官方矢量图标与中英文名称、简介；中文环境下点击详情会自动加载 `README.zh-CN.md`。打开「设置 → 安全守卫」进入面板。
3. 也可以从 DSH CLI 安装，例如 `dsh plugin --profile web add saving-your-ass`；本地包目录用 `dsh plugin --profile web add /path/to/saving-your-ass` 指向。`--profile` 为必填；TUI profile 用 `--profile tui`，例如 `dsh plugin --profile tui add saving-your-ass`。
4. `balanced` 档默认生效，基线防护（盘符根目录、个人目录、凭据文件）无需手动配置。

---

## 这是什么

**Saving Your Ass** 是**专为 DeepSeek Harness（DSH）打造的源码可见（source-available）插件**。它不是通用的第三方宿主协议，也不面向其他 Agent 运行时。历史遗留的 `./hooks` 导出与 `saving-your-ass-hook` 命令行入口是**实验性的**独立纯模块基线（保留导出），不是产品主线，也不是交付门槛。旧命令名 `dsh-guardian-hook` 为兼容保留（指向同一入口），新安装请用 `saving-your-ass-hook`。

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

首选是「移入保险箱（可反悔）」；「拒绝并改道」和「仅放行一次」是备选。没有交互通道、卡片被关掉或超时，就会明确拒绝，而不是默默放行。

![白话影响卡对脚本弹窗](assets/impact-card-preview.svg)

#### 原生一次性确认

从 1.0 起，若 DSH 宿主提供原生 approval 服务、且裁决为 `ask`，这次调用会经该服务向宿主询问，而不是直接按未获准拒掉；用户看到并回答的是宿主自己的确认界面。该行为**默认开启**。显式 `interactiveAsk: false` 可关闭——它是插件实例的装配期选项，不是配置字段，见[快速启用与配置](#快速启用与配置)。没有 approval 服务、调用方是子代理、或档位不是 `balanced`，一律按未获准处理并拒绝。

**DSH 访问模式。** 选择「完全权限」会把宿主审批策略设为 `never`。宿主会直接拒绝 Guardian 的交互确认请求，界面不会弹卡。

一张许可只覆盖一次 `exec`，别的什么都不算。许可只存在内存里、不落盘，并以 SHA-256 绑定参数、cwd、环境变量、档位、策略输入以及闭包哈希的有序列表。同步守卫会先重新评估这次调用、重读闭包字节，然后恰好消费一次许可。任一输入变化，或用同一张许可发起第二次调用，都会被拒。确认层不允许「用户点了允许」替代扫描：超预算、动态目标、内容不可读、扫描异常都不是可确认项，因此这类调用根本不会弹卡。

#### 缺失脚本不再被当成可疑

`bash ./build.sh` 这种单条、带根、字面量的脚本调用，过去只要文件不存在就被拒绝。从 1.0 起，只有在**同一个注入 `fsApi`** 的 `stat` 也独立复证 `ENOENT`/`ENOTDIR` 时，`balanced` 档才放行，裁决记为 `script-missing-benign`。`stat` 成功、`stat` 能力不可用、或报了其它错误，一律维持拒绝。靠 `PATH` 搜索的裸名、后台与子 shell 形式、写文件相关形式、以及无法映射的路径，都不降噪。这条证据证明了什么、没证明什么，见[剩余限制](#剩余限制)。

#### 扫描预算与纯扫描缓存

每次调用都同时受三条逐次执行边限制（单文件 256 KiB、深度 4、脚本文件 16 个）和两条整次调用限制约束：脚本字节合计 **16 MiB**、扫描耗时 **10 s**。任一整次限制被触及，闭包即标记为不完整、这次调用转送审——不会先截断再当成「已经审完了」。

单文件的扫描结果放在内存缓存里，上限 **64** 项，键＝正文 SHA-256 + 语言 + 扫描器版本。缓存命中仍然计入字节与时间预算，也绝不跳过闭包完整性检查。扫描器语义一改，扫描器版本就递增，旧缓存全部失效。路径分类、四态裁决与策略每次都重算，永不进缓存。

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

版本与运行环境只在这里说一次。`package.json` 的 `engines` 声明 Node.js `>=20`，宿主区间精确钉死为 `>=0.2.2-rc.5 <0.4.0-0`（`engines.dsh` 与六个 `@deepseek-ai/dsh-*` peer 是同一个字符串，有测试逐条守住；发布元数据 `dsh.compatibility.dshReleases` 已把两个内核都标为 verified）；本候选版的全量测试在 Windows 上用 Node.js `v24.24.0` 跑过，DSH `0.2.2-rc.5` 与 `0.3.0-rc.3` 两个内核各 1,395 条用例 0 fail（`0.2.2-rc.5` 自身的运行时要求 Node.js `>=24.9`）。Node.js 20 与 22 仍是声明支持的目标，但本候选版没有重跑；Linux x86_64 未在本候选版上跑过，macOS 尚未测试。运行期除 Node 自带的模块外没有第三方依赖，同伴依赖均可选，由 DSH 宿主提供。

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

原生确认是**宿主提供了服务就开启**。它是个装配期开关，不在上面那张配置表里：`interactiveAsk` 既不属于 `cordis.patch.yml`、也不属于 Web 面板保存的配置字段，写在那里不会生效（装配只从插件实例的加载选项 `options.interactiveAsk` 读取它，那里显式给 `false` 才关闭）。随包配置不支持关闭它；想在不用宿主确认界面的前提下运行，请用 `strict` 档——该档没有任何可确认项，每一次 `ask` 都直接拒绝。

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

### 升级，以及回退

就地升级应当保留你已有的配置与保险箱条目，从候选版回退到 0.1.0 也应当仍能还原候选版写下的条目。**这是 1.0 的设计意图，不是实测结果：本候选版尚未跑过升级与回退演练，那是 q1 验收卡要做的事。** 在它落进证据之前，请把你在意的 0.1.0 安装当成「升级前必须先备份 `<DSH_HOME>/guardian-vault` 与宿主配置」来处理——这和上面保险箱位置一节要求的是同一份备份。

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

边界说明：它不是操作系统内核隔离或杀毒软件，不能替代异地备份，也刻意不包含无人值守多智能体双审机制。`0.1.0` 采用永久 MIT。

---

## 剩余限制

**宿主兼容区间精确钉死**：`engines.dsh` 与 `@deepseek-ai/dsh-*` 六个 peer 为 `">=0.2.2-rc.5 <0.4.0-0"`；全量回归已在 `0.2.2-rc.5` 与 `0.3.0-rc.3` 两个内核上跑绿，发布元数据 `dsh.compatibility.dshReleases` 也已把两个内核都标为 verified。

以下是 `1.0.0-rc.1` 候选版尚未收口的几项。每一项都只写到项目目前拿得出证据的强度；它们都不是「上面那些防护不成立」的说法，而且目前**都还没有验证**。

- **原生确认界面及其时序没有跑过。** 确认路径确实钉在真实 Cordis `tools/pre-execute` 与 `tools.guard` 接缝上，但没有一次运行驱动过真实宿主的确认界面，因此「卡片怎么渲染、用户怎么答、守卫何时复核」这个先后顺序尚未验证（a2）。
- **从 0.1.0 升级、以及回退，都没有验证。** 见上文[升级，以及回退](#升级以及回退)；这项演练是 q1 验收卡的任务。
- **本候选版的全量测试没有在 Linux 上跑过。** 本候选版在 Windows（Node.js `v24.24.0`）上对 DSH `0.2.2-rc.5` 与 `0.3.0-rc.3` 两个内核各跑过一轮全量，两边都是 1,395 条用例 0 fail；Node.js 20 与 22 仍是支持目标，但没有重跑；Linux 全量测试与打包验收都还没做。
- **有两类外部替换不在保证范围内。** 若 `tools/execute` 包装器在守卫之后替换了请求体，或文件与运行环境在「批准」到「实际执行」之间被改动，上面的机制都拦不住。保证覆盖的是裁决当时可核实的事实，不是裁决之后发生的事。

---

## 验证与测试

完整回归测试套件（61 个测试文件、1,395 条用例）保存在上游开发仓库中，不随发行包分发（npm 包与公开发行仓库均不含 `test/` 目录），因此在已安装的包目录中直接执行 `npm test` 会提示缺少 `test/run-all.mjs`。本候选版（`1.0.0-rc.1`）在 Windows（Node.js `v24.24.0`）上对 DSH `0.2.2-rc.5` 与 `0.3.0-rc.3` 两个内核各跑过一轮全量，均为 1,395 条用例 0 fail、0 skipped，四件套发布检查各 35 条全部通过；未设运行时环境变量的裸跑同样 0 fail（1,395 条里 1,392 条通过、3 条按设计显式跳过，都是「需要 env 才跑」的用例；裸跑四件套 33 条通过、2 条跳过）。Linux x86_64 与 Node.js 20 / 22 的重跑仍未完成，见「剩余限制」。

---

## 文档导航

- [CHANGELOG.md](CHANGELOG.md) — 版本历史与重要变更。
- [SECURITY.md](SECURITY.md) — 如何私下报告漏洞。
- [README.md](README.md) — 英文版说明。
- [assets/manifest.json](assets/manifest.json) — 随包视觉资产元数据：品牌横幅、面板预览、白话影响卡、SVG 插件图标（`assets/icon.svg`）与市场卡片 PNG 图标（`assets/icon-180.png`）。

---

## 与 Mirai Free 的关系

Saving Your Ass 与 Mirai Free 互补：Mirai Free 面向受管会话，提供工作区范围内的写入限制与破坏性 Git 守卫；Saving Your Ass 提供上文所述的、覆盖全权限场景的更广安全网。两者能否在同一隔离安装中同时被接受，由 `1.0.0` 候选版实测验证。

---

## 已知安全边界（1.0.0 起）

- **已纳管**：文件读写编辑（Add/Update/Delete/Move to，含 `*** End of File`）、`read_image`、`grep`、`glob`。
- **显式拒止**：`exec.host` 非空一律 `fail-closed`，reason `exec-host-unsupported`，只保护本机、不替远端做路径分类。
- **未纳管（下一版本）**：`terminal_send`（PTY）。

---

## 许可证

[FSL-1.1-MIT](LICENSE)

源码向公众公开时以 **FSL-1.1-MIT** 发布（Functional Source License 1.1，内含 MIT 例外条款；源码可见 source-available，非 OSI 认可）。发布物必须携带许可证全文。

- **允许**：研究、修改、再分发与商业用途（含公司内部使用）；须保留许可证与版权声明，不得暗示作者背书。
- **禁止**：**竞争性使用**——不得用本软件或其衍生作品，提供与本软件竞争的产品或服务。这是 FSL 的核心限制条款，其余用途不受限。
- **转换**：每个版本自发布起满两年自动转为 MIT 许可；`0.1.0` 永久采用 MIT。

以上为要点摘述，具约束力的条款以 [LICENSE](LICENSE) 全文为准。

---

*Powered by **Mirai Engine**.*
