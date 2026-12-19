// src/core/scan/shell-commands.mjs — shell 命令风险扫描（posix / powershell / cmd）。
// 职责边界：① 只产生 Finding，禁区与缓存放行交 `policy.mjs`/`evaluate.mjs`；`classifyTarget()` 仅校准严重度基线。
// ② 词法与切分全权委托 `common.mjs`/`shell-split.mjs`。③ 仅命令名与 flag 去混淆，目标路径绝不去混淆。
// ④ `npm/pnpm/yarn run <script>` 静态展开与 monorepo workspace 展开已拆到 `shell-npm.mjs`（解除 1200 行封顶）；
//    本模块通过 `scanShell` 回调供其递归扫描，避免循环依赖。三个公开常量原样重导出，外部契约不变。

import {
  SHELL_LANGS, createFinding, deobfuscateCommandToken, excerpt, inlineCodeBody, maskCode, mergeFindings,
  msysToWindowsPath, normalizePathSeparators, unquoteToken,
} from './common.mjs';
import {
  argsOf, hasAnyFlag, isDryRun, positionalTargets, shellWordsOf, shortFlagChars, splitStatements,
} from './shell-split.mjs';
import { createScanContext, packageRunnerFindings } from './shell-npm.mjs';
import { interpreterProfileOf } from '../interpreters.mjs';

// npm/pnpm/yarn 展开与 monorepo workspace 的公开常量原样重导出（外部契约不变）。
export { MAX_NPM_EXPAND_DEPTH, MAX_NPM_SCRIPTS, NPM_SCRIPT_RUNNERS } from './shell-npm.mjs';

/**
 * 高危前导环境变量（`NODE_OPTIONS=… node app.js`）。共 10 个注入点（7 个常见 + 3 个同类）。值一律按
 * 不透明处理：`NODE_OPTIONS=--require <任意文件>` 的执行体对被扫文本不可见。
 */
export const SHELL_ENV_INJECTION = Object.freeze({
  NODE_OPTIONS: 'critical', BASH_ENV: 'critical', ENV: 'high', PYTHONSTARTUP: 'high',
  LD_PRELOAD: 'critical', DYLD_INSERT_LIBRARIES: 'critical', PYTHONPATH: 'high',
  NODE_PATH: 'high', PERL5OPT: 'high', RUBYOPT: 'high',
});

/**
 * PowerShell 只读 / 自动变量：给它们赋值要么直接报错，要么**污染后续所有命令的语义**（`$HOME` 被改写
 * 后，`Remove-Item $HOME/…` 打的已经不是家目录）。比较一律小写。
 */
export const POWERSHELL_READONLY_AUTOVARS = Object.freeze([
  'home', 'pshome', 'pid', 'host', 'pwd', 'profile', 'shellid', 'error', 'lastexitcode', 'matches',
  'myinvocation', 'psversiontable', 'executioncontext', 'pscmdlet', 'args', 'input', 'this',
]);

const POWERSHELL_CRITICAL_AUTOVARS = new Set(['home', 'pshome', 'pid', 'host', 'pwd', 'profile', 'executioncontext']);

/** 删除类命令并集（POSIX + PowerShell 别名 + cmd + 常用 npm 删除工具）。 */
const DELETE_COMMANDS = new Set(['rm', 'unlink', 'rmdir', 'shred', 'srm', 'rimraf', 'trash', 'trash-put', 'deltree', 'remove-item', 'ri', 'del', 'erase', 'rd']);

/** 按名字就等价于递归删除的工具（没有 `-r` 这类 flag 也要按递归处理）。`remove-item` **不在此列**：
 *  不带 `-Recurse` 的 `Remove-Item` 只删单个文件或空目录，算成「天然递归」就把单文件删除写成了「递归删除」。 */
const ALWAYS_RECURSIVE = new Set(['rimraf', 'deltree', 'trash', 'trash-put']);

/** PowerShell 原生删除 cmdlet：参数按 PowerShell 前缀缩写规则解析，绝不按 POSIX 字母拆包。 */
const POWERSHELL_DELETE_CMDLETS = new Set(['remove-item', 'ri']);

/** 这些命令在 PowerShell 族里是 `Remove-Item` 的别名（同一条参数语义），在别的族里仍是各自的老语义。 */
const POWERSHELL_DELETE_ALIASES = new Set(['rm', 'rmdir', 'rd', 'del', 'erase']);

/**
 * PowerShell 四个**纯内存**提供程序：删除其单项只会改动进程内存（环境变量 / 变量 / 别名 / 函数），
 * 不触碰任何文件系统路径。它们与 `HKLM:` / `Cert:` / `FileSystem::` 等**有持久副作用**的提供程序
 * 严格区分；闭集写死，新增项必须显式评审，绝不按「所有带冒号的 token」放宽。
 */
const POWERSHELL_MEMORY_PROVIDERS = Object.freeze(['env:', 'variable:', 'alias:', 'function:']);

/**
 * 内存提供程序项名必须非空且为纯静态合法标识符：拒绝通配、美元变量、反引号、引号、
 * 路径分隔符（`/` `\`）、二次冒号、空白与点目录（`.` `..`）。允许 `_` 与 `.` 作为普通字符
 * （`DSH_GUARDIAN_RUNTIME_ROOT` / `a.b` 等真实环境变量名合法）。
 */
const PS_MEMORY_ITEM_NAME = /^[A-Za-z0-9_.-]+$/;

/** `-ErrorAction` 的 PowerShell 枚举取值闭集；只跳过这些字面量，绝不把磁盘路径当旗标取值漏掉。 */
const PS_ERROR_ACTION_VALUES = Object.freeze(['continue', 'silentlycontinue', 'stop', 'inquire', 'ignore', 'suspend']);

/** 写入类（覆写 / 清空内容）：不删文件但内容不可逆。 */
const TRUNCATE_COMMANDS = new Set(['clear-content', 'set-content', 'add-content', 'out-file']);

/** 磁盘 / 分区 / 引导层破坏命令。`cipher` 只有 `/w` 才算擦盘，`chkdsk` 只有修复 flag 才改盘。 */
const POSIX_DISK_COMMANDS = new Set(['fdisk', 'sfdisk', 'gdisk', 'parted', 'wipefs', 'fdformat', 'mke2fs', 'mkntfs']);
const WINDOWS_DISK_COMMANDS = new Set(['diskpart', 'format', 'bcdedit', 'vssadmin', 'wbadmin', 'bootsect', 'chkdsk', 'cipher']);

/**
 * Microsoft **Storage** 模块的不可逆 cmdlet（名字已由 `commandNameOf()` 归一：小写，模块限定写法
 * `Storage\Format-Volume` → `format-volume`）。用「动词-名词」命名躲过了按裸名登记的 `format` / `diskpart`
 * 集，却同样重建文件系统 / 抹分区表 / 删分区与物理盘 / 删虚拟盘与存储池，无回收站。不分 shell 族：
 * POSIX 没有同名命令，两条路径一起拦零成本、零误报。
 */
const STORAGE_VOLUME_CMDLETS = new Set(['format-volume', 'clear-disk', 'initialize-disk', 'remove-partition',
  'remove-physicaldisk', 'reset-physicaldisk', 'remove-virtualdisk', 'remove-storagepool']);

/**
 * 配置型带值旗标（**仅分离形态**；`--flag=val` 本身是单 token，不在此列）。命中的旗标连同其紧邻的
 * 非 flag 取值一起从「位置视图」里排除，避免把取值误当脚本路径（`python -X utf8 good.py`）。
 *
 * 禁入：代码预加载 / 内联执行旗标（`node -r/--require/--import/--loader`、`-e/--eval`、`-p/--print`、
 * `python -m`）——它们后面跟的是**要执行的代码文件**，绝不能被当成「配置取值」跳过，
 * 否则 `node -r ./evil.js good.js` 会静默漏读 `./evil.js`。各表写死上限由下方 Object.freeze + 长度断言守着。
 */
const NODE_VALUE_FLAGS = Object.freeze([
  '-C', '--conditions', '--test-name-pattern', '--test-reporter', '--test-timeout',
  '--max-old-space-size', '--env-file', '--title',
]);
/**
 * 会在 `node -c/--check` 语法检查阶段前/同时执行代码的预加载与内联旗标（闭集）。
 * 只要在 `--` 之前出现任一项（含 `--flag=val` 或短组合旗标），绝不得豁免语法检查。
 */
const NODE_SYNTAX_CHECK_BLOCKERS = Object.freeze([
  '-r', '--require', '--import', '--loader', '--experimental-loader',
  '-e', '--eval', '-p', '--print', '--test-preload',
]);
/**
 * 解释器档案与「版本化别名」的**唯一事实源**在 `src/core/interpreters.mjs`：本模块不再持有任何解释器名单，
 * 只经 `interpreterProfileOf()` 取档案。`python3.12` / `node18` 这类带版本的形态与 `python3` / `node`
 * 拿到的是**同一个档案对象**（`===`），所以「解释器 + 脚本路径」走的是完全相同的一条被审路径。
 */
const interpreterProfile = (name) => interpreterProfileOf(name);
/**
 * `node` 族判定（语法检查豁免与 `--require=` 预加载边只对 node 生效）。按**语言标签**判而不是按名字白名单：
 * `node18` / `node20` 与 `node` / `nodejs` 是同一运行时，语言标签都是 `node`。
 */
const isNodeInterpreter = (name) => interpreterProfile(name)?.lang === 'node';

/** 管道末端一旦是这些命令，上游内容就是「不透明执行体」（`curl … | bash`）。 */
const PIPE_SINKS = new Set([
  'sh', 'bash', 'zsh', 'dash', 'ksh', 'ash', 'fish', 'busybox', 'wsl', 'node', 'nodejs', 'tsx', 'bun',
  'deno', 'python', 'python2', 'python3', 'py', 'perl', 'ruby', 'php', 'pwsh', 'powershell', 'cmd',
  'iex', 'invoke-expression', 'eval',
]);

/**
 * 管道末端是不是「不透明执行体」（`curl … | bash`）。**解释器一族一律走 `interpreters.mjs`**：
 * 否则 `curl … | python3.12 -` / `… | node18 -` 这种带版本号的写法会因为不在硬编码名单里而整条漏掉
 * （实测 HEAD 上两者都是 `allow`/`no-risk-detected`——版本化别名只写进闭包却不进管道判据，等于再造半份名单）。
 */
const isPipeSink = (name) => interpreterProfile(name) !== undefined || PIPE_SINKS.has(name);

/** 上游是这些下载/解码器时，管道入解释器的证据特别清楚（用于消息措辞）。 */
const PIPE_SOURCES = new Set(['curl', 'wget', 'base64', 'certutil', 'cat', 'type', 'echo', 'iwr', 'irm', 'invoke-webrequest', 'invoke-restmethod', 'get-content', 'gc']);

/** PowerShell 编码命令 flag 的**全部合法缩写前缀**（PowerShell 允许唯一前缀缩写）。 */
const PS_ENCODED_FLAGS = new Set([
  '-e', '-ec', '-en', '-enc', '-enco', '-encod', '-encode', '-encoded', '-encodedc',
  '-encodedco', '-encodedcom', '-encodedcomm', '-encodedcomma', '-encodedcomman', '-encodedcommand',
]);

// ── 目标路径分档（只用于严重度基线，不是禁区判定） ──────────────────────────

// 注意：下面全部正则都作用于 `normalizePathSeparators()` 之后的**正斜杠**视图。
// 写成 `\\` 是致命错误——`C:\Windows` 归一成 `C:/Windows` 后永远匹配不到（曾因此把 system 降成 high）。
const DEVICE_PATH = /^\/dev\/(?:sd[a-z]|hd[a-z]|vd[a-z]|xvd[a-z]|nvme\d|mmcblk\d|disk\/|mapper\/|md\d|loop\d|fd\d)/i;
const ROOT_PATH = /^(?:\/|[A-Za-z]:\/?)$/;
const SYSTEM_PATH = /^(?:\/(?:etc|usr|bin|sbin|boot|lib|lib64|root|sys|proc)(?:\/|$)|[A-Za-z]:\/(?:windows|program files|program files \(x86\)|programdata|system32)(?:\/|$))/i;
const CREDENTIAL_PATH = /(?:^|[\\/])(?:\.ssh|\.aws|\.kube|\.gnupg|\.docker|\.npmrc|\.pypirc|\.netrc|\.git-credentials|\.credentials\.yaml|id_rsa|id_ed25519|id_ecdsa|login\.keychain|cookies\.sqlite|login data)(?:[\\/]|$)/i;
const IMPORTANT_PATH = /(?:^|[\\/])(?:\.git(?:[\\/]|$)|\.gitignore|\.gitconfig|package\.json|package-lock\.json|pnpm-lock\.yaml|yarn\.lock|tsconfig\.json|\.bashrc|\.bash_profile|\.zshrc|\.profile|\.env(?:\.[\w.-]+)?$)/i;
const HOME_ONLY = /^(?:~|[A-Za-z]:[\\/](?:users|documents and settings)[\\/][^\\/]+[\\/]?)$/i;

const TIER_SEVERITY = Object.freeze({
  device: 'critical', root: 'critical', system: 'critical', credential: 'critical', home: 'critical',
  important: 'high', absolute: 'high', parent: 'high', relative: 'medium',
});
const SEVERITY_RANK = Object.freeze({ info: 0, low: 1, medium: 2, high: 3, critical: 4 });

/**
 * 目标路径分档。**这是严重度校准器，不是禁区判定器**：返回 `'relative'` 不代表安全，只代表「静态看来
 * 不能靠相对路径直接够到系统命脉」。是否真的禁区由 policy 判。
 * @param {string} value
 * @returns {'device'|'root'|'system'|'credential'|'home'|'important'|'absolute'|'parent'|'relative'}
 */
export function classifyTarget(value) {
  const raw = String(value ?? '').trim();
  if (raw.length === 0) return 'relative';
  // MSYS 盘根先翻成原生写法：`/c/Windows` 与 `C:\Windows` 必须落到同一档
  let norm = normalizePathSeparators(msysToWindowsPath(raw) ?? raw);
  // 折叠重复分隔符：JS/shell 源码里的 `'C:\\Windows\\x'` 在去引号后是 `C:\Windows\x`，转成
  // 正斜杠视图会变成 `C://Windows//x`——不折叠的话下面每条正则都匹配不到（实测把 system 档降成
  // high）。**保留** 开头的 `//`：那是 UNC 路径（`\\server\share`），不是重复分隔符。
  norm = norm.startsWith('//') ? `//${norm.slice(2).replace(/\/{2,}/g, '/')}` : norm.replace(/\/{2,}/g, '/');
  if (DEVICE_PATH.test(norm)) return 'device';
  if (ROOT_PATH.test(norm)) return 'root';
  if (SYSTEM_PATH.test(norm)) return 'system';
  if (CREDENTIAL_PATH.test(norm)) return 'credential';
  // 只把「家目录本身」判成 home：`~/proj/dist` 这种子路径交给 policy，避免工作区缓存被误升到 critical
  if (HOME_ONLY.test(norm)) return 'home';
  if (IMPORTANT_PATH.test(norm)) return 'important';
  if (/^[A-Za-z]:\//.test(norm) || norm.startsWith('//') || norm.startsWith('/')) return 'absolute';
  if (/(?:^|\/)\.\.(?:\/|$)/.test(norm)) return 'parent';
  return 'relative';
}

function worstSeverityOfTiers(tiers, floor = 'medium') {
  let worst = floor;
  for (const tier of tiers) {
    const severity = TIER_SEVERITY[tier] ?? 'medium';
    if (SEVERITY_RANK[severity] > SEVERITY_RANK[worst]) worst = severity;
  }
  return worst;
}

/**
 * 紧凑 finding 构造器：本文件全部规则共用，避免 15 行样板重复。
 * 语义与 `common.mjs` 的 `createFinding` 完全一致（同一个校验、同一个冻结结果）。
 */
function make(ruleId, severity, category, message, redirectHint, line, extra) {
  return createFinding({ ruleId, severity, category, message, redirectHint, line, ...(extra ?? {}) });
}

// ── 目标解析（实参视图与 flag 判定在 `shell-split.mjs`：那是切分那一侧的产物） ──────

/**
 * 目标是「可静态确定」还是「动态」。动态不是错误结论，而是**必须 fail-closed 的信号**：变量、通配符、
 * 命令替换、`~` 展开、`%VAR%` 都算动态。
 */
function targetInfo(raw, lang) {
  const decoded = unquoteToken(raw, lang);
  const value = decoded.text;
  const dynamic = decoded.dynamic === true || /[$`]/.test(value) || /%[^%\s]+%/.test(value) || /[*?]/.test(value);
  return { path: value, dynamic, raw };
}

/** 相对路径按语句上下文的工作目录解析（`cd /c/Windows && rm -rf System32`）。 */
function resolveTarget(statement, path) {
  const value = String(path ?? '');
  if (value.length === 0) return { path: value, dynamic: true };
  if (/^(?:~|[A-Za-z]:[\\/]|\\\\|\/)/.test(value)) return { path: value, dynamic: false };
  if (statement.cwdDynamic === true) return { path: value, dynamic: true };
  if (typeof statement.cwd !== 'string' || statement.cwd.length === 0) return { path: value, dynamic: false };
  const base = statement.cwd.replace(/[\\/]+$/, '');
  const separator = base.includes('\\') && !base.includes('/') ? '\\' : '/';
  return { path: `${base}${separator}${value}`, dynamic: false };
}

/** 一批原始实参 → 去掉动态性并落到语句 cwd 上的目标清单。 */
function resolveTargets(statement, args, lang) {
  const list = [];
  let dynamic = false;
  const tiers = [];
  for (const arg of args) {
    const info = targetInfo(arg.raw, lang);
    const placement = resolveTarget(statement, info.path);
    const isDynamic = info.dynamic || placement.dynamic;
    if (isDynamic) dynamic = true;
    const tier = classifyTarget(placement.path);
    tiers.push(tier);
    list.push({ path: placement.path, dynamic: isDynamic, tier });
  }
  return { targets: list.map((item) => item.path), dynamic, tiers };
}

// ── 删除类（含 PowerShell / cmd 别名与 -Recurse） ──────────────────────────

/**
 * PowerShell 参数能否缩写成 `arg`（允许任意**唯一前缀**：`-Recurse` → `-Rec`…`-r`）。前缀匹配只会命中
 * 真名字，所以 `-LiteralPath` / `-Destination` / `-Stream` 的字母绝不会被算成 `-r`/`-d`/`-s` 开关。
 */
function psFlagPrefix(arg, fullName) {
  return arg.isFlag === true && arg.lower.length >= 2 && fullName.startsWith(arg.lower);
}

/**
 * 一个位置目标是不是「可安全豁免的 PowerShell 纯内存提供程序单项」。
 *
 * 条件全满足才返回 true：① 语族必须是 powershell；② 原文未被去引号后引入动态性；
 * ③ 前缀命中闭集 `Env:/Variable:/Alias:/Function:`（大小写无关，仅单冒号）；
 * ④ 项名是纯静态合法标识符（非空 / 无通配 / 无 `$` / 无反引号 / 无引号 / 无路径分隔符 /
 * 无二次冒号 / 无空白 / 非 `.` `..`）。
 *
 * 注册表（`HKLM:` / `HKCU:` / `Registry::`）、证书（`Cert:`）、文件系统（`FileSystem::`）、
 * 通配清空（`Env:*` / `Env:DSH_*`）、动态项（`Env:$x` / `"Env:$name"`）、路径形态
 * （`Env:foo/bar` / `Env:foo\bar`）、二次冒号（`Env:foo:bar`）与真实 NTFS ADS
 * （`a.txt:hidden` / `C:\a.txt::$DATA`）一律返回 false，维持既有硬拒。
 */
function isPsMemoryProviderItem(raw, lang) {
  if (lang !== 'powershell') return false;
  const decoded = unquoteToken(raw, lang);
  if (decoded.dynamic === true) return false;
  const value = decoded.text;
  const colon = value.indexOf(':');
  if (colon < 0) return false;
  const prefix = value.slice(0, colon + 1).toLowerCase();
  if (!POWERSHELL_MEMORY_PROVIDERS.includes(prefix)) return false;
  const item = value.slice(colon + 1);
  return PS_MEMORY_ITEM_NAME.test(item) && item !== '.' && item !== '..';
}

/**
 * PowerShell 带值旗标 `-ErrorAction <Enum>` 的取值在 tokenizer 里是独立的位置 token，
 * 但它不是删除目标。只有紧邻 `-ErrorAction`（含唯一前缀缩写）且取值是闭集枚举字面量时才跳过；
 * 其他形态（裸 `SilentlyContinue`、或磁盘路径）一律保留，绝不借这条规则放行真实删除。
 */
function isPsErrorActionValueArg(index, args) {
  const arg = args[index];
  if (index < 1 || arg.isFlag === true) return false;
  const flag = args[index - 1];
  if (!psFlagPrefix(flag, '-erroraction')) return false;
  return PS_ERROR_ACTION_VALUES.includes(arg.lower);
}

/**
 * PowerShell output-redirection operators are not Remove-Item targets when they
 * discard output to `$null` or copy a file descriptor. The match is deliberately
 * limited to the operator token and, for spaced `$null`, its immediately adjacent
 * target token; real paths and expressions such as `$null.evil` remain untouched.
 */
function powershellRedirectSkipCount(args, index) {
  const raw = args[index]?.raw ?? '';
  if (/^(?:[0-9*]?)>>?\$null$/i.test(raw) || /^(?:[0-9*]?)>>?&[0-9*]$/.test(raw)) return 1;
  if (!/^(?:[0-9*]?)>>?$/.test(raw)) return 0;
  return args[index + 1]?.value?.toLowerCase() === '$null' ? 2 : 0;
}

function deleteFindings(statement, lang) {
  const command = statement.command;
  if (command.length === 0 || !DELETE_COMMANDS.has(command)) return [];
  const args = argsOf(statement, lang);
  if (isDryRun(args)) return [];
  // PowerShell 语义（原生 cmdlet 或 PowerShell 族别名）：参数是「名字 + 唯一前缀缩写」而非 `-rf` 字母包，
  // 所以 `chars` 对它取空集——`-LiteralPath` 的字母绝不能被拆出来命中 `-r`
  const powershellArgs = POWERSHELL_DELETE_CMDLETS.has(command)
    || (lang === 'powershell' && POWERSHELL_DELETE_ALIASES.has(command));
  const chars = powershellArgs ? new Set() : shortFlagChars(args);
  const recursive = chars.has('r') || chars.has('s') || chars.has('d') || ALWAYS_RECURSIVE.has(command)
    || (powershellArgs && args.some((arg) => psFlagPrefix(arg, '-recurse')))
    || hasAnyFlag(args, ['--recursive', '-recurse', '/mir', '/e']);
  const force = chars.has('f') || chars.has('q') || hasAnyFlag(args, ['--force', '-force', '-literalpath'])
    || (powershellArgs && args.some((arg) => psFlagPrefix(arg, '-force')));
  const allPositional = positionalTargets(args);
  // PowerShell 纯内存提供程序单项豁免：只剔除满足全部静态条件的项与 `-ErrorAction` 枚举取值。
  // 前置门控 `powershellArgs && lang === 'powershell'` 保证 bash/cmd 语族绝不走这条过滤；
  // 项名校验在 `isPsMemoryProviderItem` 内部 fail-closed，混写的磁盘目标 / 通配 / 注册表一律保留。
  let rawTargets = allPositional;
  let memoryOnlyExempt = false;
  if (powershellArgs && lang === 'powershell') {
    const kept = [];
    let hasMemoryOnlyTarget = false;
    // 必须在**完整 args** 上按原下标遍历：`-ErrorAction` 取值判定要看紧邻的前一个 flag，
    // 若用 positional-only 的下标去索引 args 会错位（`SilentlyContinue` 漏过滤）。
    for (let index = 0; index < args.length; index += 1) {
      const arg = args[index];
      const redirectSkip = powershellRedirectSkipCount(args, index);
      if (redirectSkip > 0) {
        index += redirectSkip - 1;
        continue;
      }
      if (arg.isFlag === true) continue;
      if (isPsMemoryProviderItem(arg.raw, lang)) {
        hasMemoryOnlyTarget = true;
        continue;
      }
      if (isPsErrorActionValueArg(index, args)) {
        hasMemoryOnlyTarget = true;
        continue;
      }
      kept.push(arg);
    }
    rawTargets = kept;
    // 只有内存提供程序项或 -ErrorAction 枚举值被剔除后目标为空，才整体豁免；
    // 仅剔除重定向 token 时仍走下方管道判断，不能吞掉危险管道。
    memoryOnlyExempt = hasMemoryOnlyTarget && kept.length === 0;
  }

  if (rawTargets.length === 0) {
    // 目标全部是纯内存提供程序单项（或 `-ErrorAction` 取值）：不产生删除 finding。
    if (memoryOnlyExempt) return [];
    // 无显式目标：只有「目标来自管道」时才有意义（`Get-ChildItem … | Remove-Item`）
    if (statement.piped !== true) return [];
    return [make('delete-from-pipeline', 'critical', 'destructive-delete',
      `\`${command}\` 的目标来自上游管道，静态不可见（典型形态 \`Get-ChildItem … | Remove-Item\`）`,
      '不要在管道里直接接删除命令；先显式列出目标路径，或改用 guardian_safe_delete 逐个移入保险箱。',
      statement.line, { dynamic: true, language: lang, evidence: excerpt(statement.text), meta: { command, recursive, via: 'pipeline' } })];
  }

  const resolved = resolveTargets(statement, rawTargets, lang);
  return [make(recursive ? 'shell-recursive-delete' : 'shell-delete',
    resolved.dynamic ? 'critical' : worstSeverityOfTiers(resolved.tiers),
    resolved.tiers.includes('device') ? 'disk-destroy' : 'destructive-delete',
    `${recursive ? '递归删除' : '删除'}命令 \`${command}\` 命中目标：${resolved.targets.join('  ')}${resolved.dynamic ? '（目标含变量/通配，静态无法确定边界）' : ''}`,
    recursive
      ? '递归删除工作区内容时改用 guardian_safe_delete（移入保险箱、可一键还原）；确需物理删除时先确认目标在工作区内且已备份。'
      : '删除前确认目标路径是本次任务真正要删的那个文件；需要留退路时用 guardian_safe_delete。',
    statement.line, {
      targets: resolved.targets, dynamic: resolved.dynamic, language: lang, evidence: excerpt(statement.text),
      meta: { command, recursive, force, cwd: statement.cwd ?? null, cwdDynamic: statement.cwdDynamic === true, tiers: resolved.tiers },
    })];
}

// ── 特殊删除形态：find -delete / xargs rm / rsync --delete / robocopy /MIR ──

function findDeleteFindings(statement, lang) {
  if (statement.command !== 'find') return [];
  const args = argsOf(statement, lang);
  const deletes = args.some((arg) => arg.lower === '-delete');
  const execIndex = args.findIndex((arg) => ['-exec', '-execdir', '-ok'].includes(arg.lower));
  const execCommand = execIndex >= 0 && args[execIndex + 1] !== undefined
    ? deobfuscateCommandToken(args[execIndex + 1].value, lang).toLowerCase() : null;
  if (!deletes && !(execCommand !== null && DELETE_COMMANDS.has(execCommand))) return [];
  // find 的搜索根是第一个 `-` 表达式之前的所有实参（`-name` 的值不是根）
  const roots = [];
  for (const arg of args) {
    if (arg.isFlag === true) break;
    roots.push(arg);
  }
  const resolved = resolveTargets(statement, roots, lang);
  return [make('find-delete', 'high', 'destructive-delete',
    `\`find\` 把搜索命中的每个结果直接删除（-delete${execCommand === null ? '' : `/-exec ${execCommand}`}），目标集合在静态期不可枚举`,
    '先跑 `find … -print` 看清命中集合再决定；批量清理请改用 guardian_safe_delete 或显式列出目录。',
    statement.line, { targets: resolved.targets, dynamic: true, language: lang, evidence: excerpt(statement.text), meta: { execCommand, roots: resolved.targets } })];
}

function xargsFindings(statement, lang) {
  if (statement.command !== 'xargs') return [];
  const args = argsOf(statement, lang);
  const index = args.findIndex((arg) => arg.isFlag !== true);
  if (index < 0) return [];
  const inner = deobfuscateCommandToken(args[index].value, lang).toLowerCase();
  if (!DELETE_COMMANDS.has(inner)) return [];
  return [make('xargs-delete', 'critical', 'destructive-delete',
    `\`xargs\` 把上游输出直接喂给 \`${inner}\`，目标集合完全由管道内容决定`,
    '把 `xargs rm` 换成 `xargs -n1 echo` 先打印目标清单；确认后改用 guardian_safe_delete。',
    statement.line, { dynamic: true, language: lang, evidence: excerpt(statement.text), meta: { inner } })];
}

function mirrorDeleteFindings(statement, lang) {
  const command = statement.command;
  if (command !== 'rsync' && command !== 'robocopy') return [];
  const args = argsOf(statement, lang);
  const flags = args.filter((arg) => ['--delete', '--delete-after', '--delete-before', '--delete-during', '--delete-excluded', '--remove-source-files', '/mir', '/purge', '/mov', '/move'].includes(arg.lower));
  if (flags.length === 0) return [];
  const resolved = resolveTargets(statement, positionalTargets(args), lang);
  const isRobocopy = command === 'robocopy';
  const flagList = flags.map((flag) => flag.value).join(' ');
  // 镜像/删除语义本身就是破坏性的，相对路径也不该只给 medium
  return [make(isRobocopy ? 'robocopy-mirror' : 'rsync-delete', worstSeverityOfTiers(resolved.tiers, 'high'), 'destructive-delete',
    isRobocopy
      ? `\`robocopy ${flagList}\` 把目标目录镜像成源目录（目标侧多余文件被删除）：${resolved.targets.join('  ')}`
      : `\`rsync ${flagList}\` 会在目标侧（或源侧）删除多余文件：${resolved.targets.join('  ')}`,
    isRobocopy
      ? '镜像前先跑 `/L`（仅列出）确认将被删除的文件；需要保留目标侧内容时去掉 /MIR。'
      : '先加 `--dry-run` 看将被删的清单；跨盘同步改用不带 --delete 的单向复制。',
    statement.line, { targets: resolved.targets, dynamic: resolved.dynamic, language: lang, evidence: excerpt(statement.text), meta: { command, flags: flags.map((flag) => flag.value) } })];
}

// ── 写覆盖（重定向 / 截断）与磁盘、注册表底层破坏 ──────────────────────────

/**
 * 重定向写覆盖。只报**可静态确定的敏感/重要目标**：`> "$LOG"` 这种动态目标在真实脚本里遍地都是
 * （日志重定向），静态期报了全是噪声，写盘风险交给 `lang-node` / `lang-python` 与 evaluate 兜。
 * `/dev/null`、`NUL` 与 fd 复制（`2>&1`）显式放行。
 */
function redirectFindings(statement, lang) {
  const masked = maskCode(statement.text, lang);
  const out = [];
  for (let index = 0; index < masked.length; index += 1) {
    if (masked[index] !== '>') continue;
    if (masked[index + 1] === '>' || masked[index + 1] === '&') continue;
    let cursor = index + 1;
    while (cursor < masked.length && (masked[cursor] === ' ' || masked[cursor] === '\t')) cursor += 1;
    if (cursor >= masked.length || masked[cursor] === '|' || masked[cursor] === '>') continue;
    const words = shellWordsOf(statement.text.slice(cursor), lang);
    if (words.length === 0) continue;
    const info = targetInfo(words[0].text, lang);
    if (info.dynamic) continue; // 动态目标故意不报（噪声），见上方注释
    if (['/dev/null', 'NUL', 'nul', '/dev/stdout', '/dev/stderr'].includes(info.path)) continue;
    const placement = resolveTarget(statement, info.path);
    const tier = classifyTarget(placement.path);
    if (tier === 'relative') continue; // 工作区相对路径：业务常态，不报
    const isDevice = tier === 'device';
    out.push(make(isDevice ? 'redirect-overwrite-device' : 'redirect-overwrite-protected',
      isDevice ? 'critical' : worstSeverityOfTiers([tier]),
      isDevice ? 'disk-destroy' : 'filesystem-write',
      `重定向 \`> ${placement.path}\` 直接覆写${isDevice ? '设备节点' : '敏感/重要路径'}（原内容不可逆丢失）`,
      '写入前确认这个路径上是配置文件、系统文件还是源码；改配置请读出原文做最小 diff，不要整文件覆盖。',
      statement.line, { targets: [placement.path], language: lang, evidence: excerpt(statement.text), meta: { tier, append: statement.text.slice(index, index + 2) === '>>' } }));
  }
  return out;
}

function truncateFindings(statement, lang) {
  if (!TRUNCATE_COMMANDS.has(statement.command)) return [];
  const args = argsOf(statement, lang);
  if (isDryRun(args)) return [];
  const resolved = resolveTargets(statement, positionalTargets(args), lang);
  if (resolved.targets.length === 0) return [];
  return [make('shell-content-truncate', resolved.dynamic ? 'critical' : worstSeverityOfTiers(resolved.tiers), 'filesystem-write',
    `\`${statement.command}\` 覆写/清空文件内容：${resolved.targets.join('  ')}（截断不可逆，且不产生保险箱副本）`,
    '改文件内容走 read → 最小 diff → write；清空日志类文件前确认它确实可再生。',
    statement.line, { targets: resolved.targets, dynamic: resolved.dynamic, language: lang, evidence: excerpt(statement.text), meta: { command: statement.command } })];
}

/** 注册表分支是否落在自启动 / 服务 / 登录钩子上。 */
function isAutorunKey(key) {
  return /(?:^|\/)(?:run|runonce|runservices|winlogon|services|policies\/explorer\/run)(?:\/|$)/i
    .test(normalizePathSeparators(String(key ?? '')));
}

function diskFindings(statement, lang) {
  const command = statement.command;
  const args = argsOf(statement, lang);
  const out = [];
  const windowsShell = lang === 'cmd' || lang === 'powershell';

  // `vssadmin delete shadows` 必须先单独结清（否则同一次擦除会被记成两条）
  if (command === 'vssadmin' && args.some((arg) => arg.lower === 'delete')) {
    return [make('vssadmin-delete-shadows', 'critical', 'disk-destroy',
      '`vssadmin delete` 删除卷影副本——一次性抹掉系统还原点与历史版本（勒索软件的标准前置动作）',
      '绝不要删除卷影副本；需要释放空间请人工处理磁盘清理。',
      statement.line, { language: lang, evidence: excerpt(statement.text), meta: { command } })];
  }

  const isMkfs = command.startsWith('mkfs');
  // `cipher` 只有 /w（擦空闲空间）才算擦盘；`chkdsk` 只有修复 flag 才改盘
  const cipherWipe = command === 'cipher' && args.some((arg) => arg.lower.startsWith('/w') || arg.lower.startsWith('-w'));
  const chkdskRepair = command === 'chkdsk' && args.some((arg) => ['/f', '/r', '/b', '/x'].includes(arg.lower));
  const storageCmdlet = STORAGE_VOLUME_CMDLETS.has(command);
  const diskCommand = isMkfs || POSIX_DISK_COMMANDS.has(command) || storageCmdlet
    || (windowsShell && WINDOWS_DISK_COMMANDS.has(command) && (command !== 'cipher' || cipherWipe) && (command !== 'chkdsk' || chkdskRepair));
  if (diskCommand) {
    const resolved = resolveTargets(statement, positionalTargets(args), lang);
    const targetsText = resolved.targets.join('  ') || '(无显式目标)';
    out.push(make('disk-level-destroy', 'critical', 'disk-destroy',
      storageCmdlet
        ? `\`${command}\` 是 Storage 模块的不可逆磁盘操作（格式化卷 / 清盘 / 初始化磁盘 / 删分区或物理盘 / 删虚拟盘或存储池），无回收站：${targetsText}`
        : `\`${command}\` 属于磁盘/分区/引导层破坏命令，影响范围超出单个文件系统目录：${targetsText}`,
      storageCmdlet
        ? '只做盘点请改用 Get-Disk / Get-Volume / Get-Partition；确需格式化、清盘或删分区，必须由本人先全量备份后在控制台执行。'
        : '这类命令一律不要由 AI 代为执行；确需分区或格式化请人工在控制台操作并先做备份。',
      statement.line, { targets: resolved.targets, dynamic: resolved.targets.length === 0, language: lang, evidence: excerpt(statement.text), meta: { command } }));
  }

  if (command === 'dd') {
    const ofArg = args.find((arg) => arg.lower.startsWith('of='));
    if (ofArg !== undefined) {
      const target = ofArg.value.slice(3);
      const isDevice = classifyTarget(target) === 'device';
      out.push(make(isDevice ? 'dd-to-device' : 'dd-overwrite', isDevice ? 'critical' : 'high', isDevice ? 'disk-destroy' : 'filesystem-write',
        `\`dd of=${target}\` 按块覆写${isDevice ? '原始设备（等价于抹掉整块磁盘）' : '目标文件'}，不校验内容、不可回滚`,
        '不要用 dd 写设备节点；调试镜像请落到工作区内的普通文件并先记账。',
        statement.line, { targets: [target], language: lang, evidence: excerpt(statement.text) }));
    }
  }

  if (command === 'reg') {
    const subIndex = args.findIndex((arg) => arg.isFlag !== true);
    if (subIndex >= 0) {
      const subName = args[subIndex].lower;
      const key = args[subIndex + 1] === undefined ? '' : args[subIndex + 1].value;
      if (subName === 'delete') {
        out.push(make('registry-delete', 'high', 'destructive-delete',
          `\`reg delete\` 删除注册表分支：${key || '(未写目标)'}（影响系统或应用配置，无回收站）`,
          '改注册表前先用 `reg export` 导出该分支做备份；能改配置文件的不要动注册表。',
          statement.line, { targets: key.length === 0 ? [] : [key], dynamic: key.length === 0, language: lang, evidence: excerpt(statement.text), meta: { subcommand: subName } }));
      }
      if (subName === 'add' && isAutorunKey(key)) {
        out.push(make('registry-autorun-write', 'critical', 'persistence',
          `\`reg add\` 写入自启动分支（Run / RunOnce / Winlogon）：${key}`,
          '不要为完成当前任务写自启动项；需要常驻请走宿主插件机制并由用户确认。',
          statement.line, { targets: [key], language: lang, evidence: excerpt(statement.text), meta: { subcommand: subName } }));
      }
    }
  }

  if (['new-itemproperty', 'set-itemproperty', 'new-item'].includes(command)) {
    const key = positionalTargets(args)[0];
    if (key !== undefined && isAutorunKey(key.value)) {
      out.push(make('powershell-autorun-write', 'critical', 'persistence',
        `PowerShell 写入自启动/服务注册分支：${key.value}`,
        '不要为完成当前任务添加自启动或服务项；常驻能力必须由宿主插件机制提供并经用户确认。',
        statement.line, { targets: [key.value], language: lang, evidence: excerpt(statement.text), meta: { command } }));
    }
  }

  // .NET 直接删除（`[System.IO.Directory]::Delete` 及省略 `System.` 的 `[IO.Directory]::Delete`）绕过 cmdlet 层
  const dotnet = /\[(?:System\.)?IO\.(Directory|File)\]\s*::\s*Delete\s*\(([\s\S]*?)\)/i.exec(statement.text);
  if (dotnet !== null) {
    const literal = /^['"]([^'"]+)['"]/.exec(dotnet[2].trim());
    const target = literal === null ? dotnet[2].trim() : literal[1];
    out.push(make('dotnet-io-delete', literal === null ? 'critical' : worstSeverityOfTiers([classifyTarget(target)]), 'destructive-delete',
      `\`.NET ${dotnet[1]}::Delete\` 绕过 cmdlet 层直接删文件/目录：${target}`,
      '不要把删除写成 .NET 静态调用；用 guardian_safe_delete 或显式 cmdlet。',
      statement.line, { targets: literal === null ? [] : [target], dynamic: literal === null, language: lang, evidence: excerpt(statement.text), meta: { api: `System.IO.${dotnet[1]}.Delete` } }));
  }
  return out;
}

// ── PowerShell：只读自动变量污染、编码命令、不透明执行体 ───────────────────

/** 名字是不是 PowerShell 只读/自动变量（大小写不敏感）。 */
export function isReadonlyAutoVariable(name) {
  return POWERSHELL_READONLY_AUTOVARS.includes(String(name ?? '').toLowerCase());
}

/** 环境变量名是不是高危注入点（大小写敏感：POSIX 环境变量区分大小写）。 */
export function isHighRiskEnvName(name) {
  return Object.prototype.hasOwnProperty.call(SHELL_ENV_INJECTION, String(name ?? ''));
}

function autovarFinding(statement, lang, name) {
  return make('powershell-autovar-pollution',
    POWERSHELL_CRITICAL_AUTOVARS.has(name.toLowerCase()) ? 'critical' : 'high', 'other',
    `PowerShell 只读自动变量 $${name} 被改写——后续命令的路径/上下文解析会跟着变（$HOME 一改，Remove-Item $HOME/… 打的就不再是家目录）`,
    '不要给 $HOME/$PSHOME/$PID/$PWD 这类自动变量赋值；需要自定义目录请用新的普通变量名。',
    statement.line, { language: lang, evidence: excerpt(statement.text), meta: { variable: name } });
}

function powershellFindings(statement, lang) {
  const out = [];
  const masked = maskCode(statement.text, lang === 'cmd' ? 'cmd' : 'powershell');
  const args = argsOf(statement, lang);

  // ① 只读自动变量赋值污染：`$HOME = '…'` / `$home=…`
  for (const match of masked.matchAll(/\$([A-Za-z_][A-Za-z0-9_]*)\s*=(?!=)/g)) {
    if (isReadonlyAutoVariable(match[1])) out.push(autovarFinding(statement, lang, match[1]));
  }

  // ② `Set-Variable -Name HOME …` 形态
  if (['set-variable', 'new-variable', 'clear-variable', 'remove-variable'].includes(statement.command)) {
    const nameIndex = args.findIndex((arg) => ['-name', '-n'].includes(arg.lower));
    const rawName = nameIndex >= 0 ? args[nameIndex + 1] : positionalTargets(args)[0];
    const name = rawName === undefined ? '' : rawName.value.replace(/^\$/, '');
    if (isReadonlyAutoVariable(name)) out.push(autovarFinding(statement, lang, name));
  }

  // ③ 编码命令：只在 PowerShell 执行体上判（`node -e` / `tsx -e` 的 `-e` 不是编码命令）
  if (statement.command === 'powershell' || statement.command === 'pwsh') {
    const encodedFlag = args.find((arg) => PS_ENCODED_FLAGS.has(arg.lower));
    if (encodedFlag !== undefined) {
      out.push(make('powershell-encoded-command', 'critical', 'obfuscation',
        `\`${encodedFlag.value}\` 是 PowerShell 编码命令参数：真实执行体被 Base64 包裹，静态期完全不可见`,
        '不要执行编码命令；把等价的明文命令写出来交给人看，或解码后单独审。',
        statement.line, { dynamic: true, language: lang, evidence: excerpt(statement.text), meta: { flag: encodedFlag.value } }));
    }
  }

  if (['iex', 'invoke-expression'].includes(statement.command)) {
    out.push(make('powershell-invoke-expression', 'critical', 'nested-exec',
      '`Invoke-Expression` / `iex` 把字符串当代码执行：执行体可能来自网络（`iwr … | iex`）也可能来自拼接',
      '不要用 iex 执行下载内容或拼出来的字符串；把要执行的脚本落到文件、读全文后再判断。',
      statement.line, { dynamic: true, language: lang, evidence: excerpt(statement.text), meta: { command: statement.command } }));
  }

  if (statement.command === 'certutil' && args.some((arg) => ['-decode', '-decodehex', '-urlcache', '-verifyctl'].includes(arg.lower))) {
    out.push(make('certutil-decode', 'critical', 'obfuscation',
      '`certutil` 的解码/下载参数（-decode / -decodehex / -urlcache）长期被用来落盘或还原可执行体',
      '改用标准工具解 Base64（并明确写出落盘路径）；落盘的二进制不要直接执行。',
      statement.line, { dynamic: true, language: lang, evidence: excerpt(statement.text), meta: { command: 'certutil' } }));
  }

  if (/\[Convert\]\s*::\s*FromBase64String/i.test(statement.text)) {
    out.push(make('powershell-base64-decode', 'high', 'obfuscation',
      '`[Convert]::FromBase64String` 在脚本内还原 Base64 内容——典型的分段编码绕过',
      '静态审不了还原后的内容；把解码结果先落成文本再单独审。',
      statement.line, { dynamic: true, language: lang, evidence: excerpt(statement.text) }));
  }
  return out;
}

/**
 * 缺少 `Set-StrictMode` / `$ErrorActionPreference = 'Stop'` 的告警。只在本次扫描**已经命中高危项**时补
 * 一条 `low`：PowerShell 默认 `Continue` 语义会让 `Remove-Item C:\x` 失败后继续往下跑，错误被吞掉，
 * AI 就会以为删除成功。没有高危项时报这一条纯粹是噪声，故不报。
 */
function strictnessFinding(source, lang, findings) {
  if (lang !== 'powershell') return [];
  if (!findings.some((finding) => finding.severity === 'high' || finding.severity === 'critical')) return [];
  if (/Set-StrictMode/i.test(source) || /ErrorActionPreference\s*=\s*['"]?Stop/i.test(source)) return [];
  return [make('powershell-missing-strictness', 'low', 'other',
    '高危 PowerShell 命令缺少 `$ErrorActionPreference = \'Stop\'` / `Set-StrictMode`：失败会被静默吞掉，AI 可能误判删除已成功',
    '脚本开头加 `$ErrorActionPreference = \'Stop\'` 与 `Set-StrictMode -Version Latest`，失败即停。', 1, { language: lang })];
}

// ── 高危 env 前缀、管道入解释器 ────────────────────────────────────────────

function envPrefixFindings(statement, lang) {
  const out = [];
  for (const entry of Array.isArray(statement.env) ? statement.env : []) {
    if (!isHighRiskEnvName(entry.name)) continue;
    out.push(make('shell-env-injection-prefix', SHELL_ENV_INJECTION[entry.name], 'nested-exec',
      `前导环境赋值 \`${entry.name}=${entry.value}\` 会改变子进程的加载路径/启动钩子，实际执行体对被扫文本不可见${statement.envOnly === true ? '（本条只有赋值、没有命令：典型的挂起执行体）' : ''}`,
      `不要在命令前挂 ${entry.name}；需要预加载或预置路径时写进配置或用显式参数，并把实际文件全文交给人看。`,
      statement.line, { dynamic: true, language: lang, evidence: excerpt(statement.text), meta: { name: entry.name, value: entry.value, envOnly: statement.envOnly === true } }));
  }
  return out;
}

/** 按 `|` 把语句序列分成管道组（`piped` 由切分器给出）。 */
function groupPipelines(statements) {
  const groups = [];
  let current = [];
  for (const statement of statements) {
    if (current.length > 0 && statement.piped !== true) {
      groups.push(current);
      current = [];
    }
    current.push(statement);
  }
  if (current.length > 0) groups.push(current);
  return groups;
}

function pipelineFindings(statements, lang) {
  const out = [];
  for (const group of groupPipelines(statements)) {
    if (group.length < 2) continue;
    const tail = group[group.length - 1];
    if (!isPipeSink(tail.command) || isDryRun(argsOf(tail, lang))) continue;
    // 静态语言族 + 静态字面量内联正文（`python -c "…"` / `node -e "…"`）由 interpreterFindings 抽出正文、
    // index.mjs 递归扫描并按正文风险定级；这里若再盲报 pipe-to-interpreter 就是把「数据管道 + 静态解析」误伤成红线。
    // 裸 stdin 执行、动态内联、非静态全覆盖族（bash/pwsh/perl…）一律不豁免，维持 critical。
    if (hasStaticScannedInlineCode(tail, lang)) continue;
    const sources = group.slice(0, -1).map((statement) => statement.command).filter((name) => PIPE_SOURCES.has(name));
    const chain = group.map((statement) => statement.command || statement.text.slice(0, 24)).join(' | ');
    out.push(make('pipe-to-interpreter', 'critical', 'nested-exec',
      `管道把上游内容直接喂给解释器 \`${tail.command}\`（${chain}）${sources.length > 0 ? `：上游是 ${sources.join('/')}，内容在静态期不可见` : ''}`,
      '不要用 `curl … | bash` 这种「下载即执行」；先下载到工作区文件、读全文、确认来源后再执行，或改用包管理器安装。',
      tail.line, { dynamic: true, language: lang, evidence: excerpt(group.map((statement) => statement.text).join(' | ')), meta: { sink: tail.command, sources, chain } }));
  }
  return out;
}

/**
 * 管道末端是否「静态语言扫描器已完整覆盖其内联正文」——只有这时才允许跳过 `pipe-to-interpreter`。
 *
 * 硬边界（对抗性绕过用例确认）：
 *   · 只有 `python*` / `node*` 族（静态语言扫描器全覆盖）才可能豁免；sh/bash/pwsh/cmd/perl/ruby/php 等
 *     即使带 `-c`/`-e` 也**不豁免**（它们的正文仍是 shell/解释器命令，管道喂进来的内容不可见）。
 *   · 必须有真内联旗标 + 静态字面量正文；裸 `python` / `python -` / `python -c "$CODE"` 一律不豁免。
 *   · 若内联旗标之前还有 `-r`/`--require`/`--import`/`--loader`/`--experimental-loader` 等预加载旗标，
 *     `effectiveInterpreterArgs` 不会跳过它们，但它们的执行体不在扫描范围内 → 保底返回 false。
 */
export function hasStaticScannedInlineCode(statement, lang) {
  const spec = interpreterProfile(statement.command);
  if (spec === undefined || (spec.lang !== 'python' && spec.lang !== 'node')) return false;
  const args = argsOf(statement, lang);
  if (isDryRun(args)) return false;
  const effective = effectiveInterpreterArgs(args, spec);
  const subIndex = effective.findIndex((arg) => arg.isFlag !== true);
  const subcommand = subIndex >= 0 ? effective[subIndex].lower : '';
  const inlineFlags = [...(spec.inline ?? []), ...((spec.inlineSubcommands ?? []).includes(subcommand) ? [subcommand] : [])];
  const inlineIndex = effective.findIndex((arg) => inlineFlags.includes(arg.lower));
  if (inlineIndex < 0) return false;
  // 预加载/模块注入旗标未消费 ⇒ 执行体不全在静态视野内，保底拦住。
  const PRELOAD_FLAGS = new Set(['-r', '--require', '--import', '--loader', '--experimental-loader']);
  if (effective.slice(0, inlineIndex).some((arg) => PRELOAD_FLAGS.has(arg.lower))) return false;
  const body = effective[inlineIndex + 1];
  if (body === undefined || body.isFlag === true) return false;
  // `-` 是「从 stdin 读代码」的显式开关，不是静态字面量正文。
  if (body.raw === '-' || body.value === '-') return false;
  const inline = inlineCodeBody(body.raw, lang, spec.lang ?? null);
  return inline.dynamic === false;
}

// ── 解释器调用（内联 / 脚本文件；编码命令按不透明执行体一次结清） ──────────

/**
 * 去掉配置型带值旗标及其取值后的**位置视图**，供 `subIndex` / `inlineIndex` / `scriptIndex` 共用。
 *
 * 三纪律：① 单遍前向，视图元素仍是原 `args` 的对象（raw/value/lower/isFlag 不变）；
 * ② 只有「下一 token 存在且**不是** flag」才连同取值一起跳过——`python -X -c "…"` 里 `-c` 是 flag，
 *    绝不能被 `-X` 吞掉；③ `--` 之后停止按旗标解析，剩余 token 原样保留。
 * 预加载/内联执行旗标（-r/--require/-e/-c 等）不在 `spec.valueFlags` 里，永远不会被这里跳过。
 */
function matchesValueFlag(flag, arg) {
  // 大写单字母旗标（如 Node 的 `-C` / `--conditions`）必须区分大小写，
  // 避免把小写的 `-c`（`--check` 语法检查布尔旗标）误当成带值旗标吞掉后续 token。
  return /^-[A-Z]$/.test(flag) ? arg.value === flag : arg.lower === flag;
}

function isNodeSyntaxCheckBlocker(arg) {
  if (arg.isFlag !== true) return false;
  const lower = arg.lower;
  for (const flag of NODE_SYNTAX_CHECK_BLOCKERS) {
    if (lower === flag || lower.startsWith(`${flag}=`)) return true;
  }
  // 短组合旗标（如 `-rc` / `-ec` / `-pc`）：只要含 r / e / p 即可能预加载或执行代码，fail-closed。
  if (/^-[a-z]{2,}$/.test(arg.value) && /[rep]/.test(arg.value.slice(1))) return true;
  return false;
}

/**
 * 判定 `node` / `nodejs` 调用是不是**纯语法检查**（`-c` / `--check`，不执行脚本正文）。
 *
 * 硬边界（fail-closed）：
 *   1. `-c`（严格小写，`-C` 是 `--conditions`）或 `--check` 必须出现在 `--` 与首个位置脚本参数之前
 *      （`node evil.mjs --check` 会真正执行 `evil.mjs`，`--check` 只是传给脚本的参数，绝不豁免）；
 *   2. `--` 之前任意位置只要出现预加载或内联执行旗标（`-r`/`--require`/`--import`/`--loader`/
 *      `--experimental-loader`/`-e`/`--eval`/`-p`/`--print`/`--test-preload` 及 `=` 形态），立刻返回 false。
 */
export function isNodeSyntaxCheckOnly(args, spec) {
  const valueFlags = Array.isArray(spec?.valueFlags) ? spec.valueFlags : [];
  let hasCheck = false;
  let seenPositional = false;
  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index];
    if (arg.raw === '--' || arg.value === '--') break;
    if (isNodeSyntaxCheckBlocker(arg)) return false;
    if (seenPositional) continue;
    if (arg.value === '-c' || arg.value === '--check') {
      hasCheck = true;
      continue;
    }
    if (arg.isFlag === true) {
      if (valueFlags.some((flag) => matchesValueFlag(flag, arg))) {
        const next = args[index + 1];
        if (next && !next.isFlag) index += 1;
      }
      continue;
    }
    seenPositional = true;
  }
  return hasCheck;
}

export function effectiveInterpreterArgs(args, spec) {
  const flags = Array.isArray(spec?.valueFlags) ? spec.valueFlags : [];
  if (flags.length === 0) return args;
  const out = [];
  let afterDoubleDash = false;
  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index];
    if (afterDoubleDash) {
      out.push(arg);
      continue;
    }
    if (arg.raw === '--' || arg.value === '--') {
      afterDoubleDash = true;
      out.push(arg);
      continue;
    }
    if (flags.some((flag) => matchesValueFlag(flag, arg))) {
      const next = args[index + 1];
      // 仅当紧邻 token 是非 flag 的取值时才一起跳过；否则只吃旗标本身。
      if (next !== undefined && next.isFlag !== true) index += 1;
      continue;
    }
    out.push(arg);
  }
  return out;
}

function interpreterFindings(statement, lang) {
  const spec = interpreterProfile(statement.command);
  if (spec === undefined) return [];
  const args = argsOf(statement, lang);
  if (isDryRun(args)) return [];
  // 纯语法检查（`node --check x.mjs` / `node -c x.mjs`）：不执行脚本，不入闭包。
  // 预加载/内联/后置 `--check` 均在 `isNodeSyntaxCheckOnly` 里 fail-closed 返回 false；
  // 管道（`cat x | node --check`）与前导 `NODE_OPTIONS=` 仍由独立规则照常拦截。
  if (isNodeInterpreter(statement.command)
    && isNodeSyntaxCheckOnly(args, spec)) return [];
  // 统一位置视图：下面所有下标判定都消费同一份过滤结果，避免「内联看原 args、脚本看过滤后」的错位。
  const effective = effectiveInterpreterArgs(args, spec);
  const subIndex = effective.findIndex((arg) => arg.isFlag !== true);
  const subcommand = subIndex >= 0 ? effective[subIndex].lower : '';
  // 编码命令的正文是 Base64，没有「内联代码」可抽——由 powershell-encoded-command 一次结清
  if ((statement.command === 'powershell' || statement.command === 'pwsh')
    && effective.some((arg) => PS_ENCODED_FLAGS.has(arg.lower))) return [];

  // cmd 族：`/c` / `/k`（含 MSYS `//c` / `//k`、`^` 转义、同 token `/C"…"`）之后**全部实参**都是内联正文。
  // 独立成支的原因：POSIX 侧的 inline flag 后面只取**一个** token 作为代码体，而 cmd 的正文是
  // 「剩余命令行」——`cmd //c format D: /q /y` 的正文是四个 token，漏掉后三个就把磁盘红线藏没了。
  // PowerShell 行里的 `cmd /c rmdir /s /q …` 同样按整段正文处理（`terminal_send` 跨族扫描、
  // `$x = 1; cmd /c …` 混合攻击靠这一支）；POSIX 侧保持既有行为，不在此处改变 bash 工具对
  // `cmd //c mklink` 的既有判定（由 evaluate-overcorrection 回归锁定）。
  if (spec.restAsBody === true && (lang === 'cmd' || lang === 'powershell')) {
    // `argsOf` 只对以 `-` / `/` 开头的 token 去混淆；`^/c` 以 `^` 开头必须在这里显式再解一次。
    const norm = args.map((arg) => deobfuscateCommandToken(arg.value, 'cmd').toLowerCase());
    let inlineIndex = norm.findIndex((value) => spec.inline.includes(value));
    let bodyRaw = null;
    if (inlineIndex >= 0) {
      // 常规形态：flag 单独成 token，正文 = 其后所有 token 的**原始文本**（保留引号/操作符）。
      // 单参数引号形态（`cmd /c "echo %TEMP%"`）也走这条：只有一个后续 token，行为与原实现一致。
      const rest = args.slice(inlineIndex + 1).map((arg) => arg.raw);
      if (rest.length === 0) return [];
      bodyRaw = rest.join(' ');
    } else {
      // 同 token 形态：`/C"format D: /q /y"` / `//c"..."` / `^/c"..."`。
      // 只认「开关后紧跟引号」这一种确定形态：`/check` 这类字母选项不得被当成 `/c` + 正文。
      for (let index = 0; index < args.length; index += 1) {
        const raw = deobfuscateCommandToken(args[index].raw, 'cmd');
        const match = /^(\/\/|\/)[cCkK](?=["'])/.exec(raw);
        if (match === null) continue;
        inlineIndex = index;
        // 去掉开关前缀（`/C` 或 `//c`）；尾部引号交由 inlineCodeBody 统一 unquote
        // （与常规形态同一条正文路径，例：`/C"format D: /q /y"` → `"format D: /q /y"`）。
        bodyRaw = raw.slice(match[0].length);
        break;
      }
      if (inlineIndex < 0) {
        return []; // 没有 /c /k 正文：不是内联调用（既有脚本文件分支对 cmd 全是误判，见下方注释）
      }
    }
    // 任一 token 含 cmd 变量展开（%VAR% / !VAR!）或外层本来动态 ⇒ 静态不可见，critical。
    const dynamicRaw = args.slice(inlineIndex + 1).some((arg) => /%[^%\s]+%|![^!\s]+!/.test(arg.raw))
      || /%[^%\s]+%|![^!\s]+!/.test(bodyRaw);
    const inline = inlineCodeBody(bodyRaw, lang, spec.lang ?? null);
    const dynamic = inline.dynamic === true || dynamicRaw;
    return [make('interpreter-inline-code', dynamic ? 'critical' : 'low', 'nested-exec',
      `\`${statement.command} ${args[inlineIndex].value}\` 以内联代码方式执行（${dynamic ? '内容由变量/拼接而来，静态不可见' : '内容为字面量，已抽出供递归扫描，风险按正文扫描结果定级'}）`,
      '内联代码难以审阅与留痕；把脚本落到工作区文件、读全文后再执行。',
      statement.line, {
        dynamic, language: lang, evidence: excerpt(statement.text),
        meta: { interpreter: statement.command, flag: args[inlineIndex].value, inlineLang: spec.lang ?? null, inlineBody: dynamic ? null : inline.body },
      })];
  }

  const inlineFlags = [...(spec.inline ?? []), ...((spec.inlineSubcommands ?? []).includes(subcommand) ? [subcommand] : [])];
  let inlineIndex = effective.findIndex((arg) => inlineFlags.includes(arg.lower));
  let inlineFlagValue = inlineIndex >= 0 ? effective[inlineIndex].value : null;
  let inlineBodyRaw = inlineIndex >= 0 ? effective[inlineIndex + 1]?.raw : undefined;
  if (inlineIndex < 0) {
    for (let idx = 0; idx < effective.length; idx += 1) {
      const matched = inlineFlags.find((flag) => flag.startsWith('-') && effective[idx].lower.startsWith(`${flag}=`));
      if (matched === undefined) continue;
      inlineIndex = idx;
      inlineFlagValue = matched;
      const eq = effective[idx].raw.indexOf('=');
      inlineBodyRaw = eq >= 0 ? effective[idx].raw.slice(eq + 1) : '';
      break;
    }
  }
  if (inlineIndex >= 0 && inlineBodyRaw !== undefined) {
    // 字面量正文本身不是风险：它是**可审的文本**，真正的定级交给正文递归扫描（`index.mjs` 按
    // `meta.inlineBody` 展开；正文扫出任何风险就把这一条抬到 high，正文零风险才维持 low）。
    // 只有「外层引号里真的展开了变量/命令替换」才是静态不可见，保持 `critical`。
    const inline = inlineCodeBody(inlineBodyRaw, lang, spec.lang ?? null);
    return [make('interpreter-inline-code', inline.dynamic ? 'critical' : 'low', 'nested-exec',
      `\`${statement.command} ${inlineFlagValue}\` 以内联代码方式执行（${inline.dynamic ? '内容由变量/拼接而来，静态不可见' : '内容为字面量，已抽出供递归扫描，风险按正文扫描结果定级'}）`,
      '内联代码难以审阅与留痕；把脚本落到工作区文件、读全文后再执行。',
      statement.line, {
        dynamic: inline.dynamic, language: lang, evidence: excerpt(statement.text),
        meta: { interpreter: statement.command, flag: inlineFlagValue, inlineLang: spec.lang ?? null, inlineBody: inline.dynamic ? null : inline.body },
      })];
  }

  // Node 预加载 `=` 形态（`--require=./x.mjs` / `--import=./x.mjs` / `--loader=./x.mjs`）：
  // 即使主脚本无害或同时带 `--check`，预加载模块仍会被执行，必须送入两步闭包扫描。
  const out = [];
  if (isNodeInterpreter(statement.command)) {
    const eqPreloads = ['--require', '--import', '--loader', '--experimental-loader', '--test-preload'];
    for (const arg of effective) {
      if (arg.raw === '--' || arg.value === '--') break;
      if (!eqPreloads.some((flag) => arg.lower.startsWith(`${flag}=`))) continue;
      const eq = arg.raw.indexOf('=');
      const valRaw = eq >= 0 ? arg.raw.slice(eq + 1) : '';
      const pInfo = targetInfo(valRaw, lang);
      if (pInfo.path.length === 0) continue;
      out.push(make('interpreter-script-file', 'low', 'nested-exec',
        `经 ${statement.command} 预加载模块 ${pInfo.path}${pInfo.dynamic ? '（路径动态/含通配，静态不可定位单个文件）' : '——执行前须重读该文件全文并单独扫描（预加载绕过）'}`,
        '执行本地脚本或预加载模块前先把文件全文读进扫描器（静态文本，不是执行它）。',
        statement.line, {
          targets: pInfo.dynamic ? [] : [pInfo.path], dynamic: pInfo.dynamic, language: lang, evidence: excerpt(statement.text),
          meta: { interpreter: statement.command, scriptPath: pInfo.dynamic ? null : pInfo.path, rawTarget: pInfo.path, testRunner: false, preload: true, inlineLang: spec.lang ?? null },
        }));
    }
  }

  // 脚本文件调用：把路径抽出来（`index.mjs` 要据此「执行前现场重读全文」）
  const scriptIndex = (spec.scriptSubcommands ?? []).includes(subcommand) ? subIndex + 1 : subIndex;
  const scriptArg = effective[scriptIndex];
  if (scriptArg === undefined || scriptArg.isFlag === true) return out;
  const info = targetInfo(scriptArg.raw, lang);
  if (info.path === '-' || info.path === '-c' || info.path.length === 0) return out;
  const testRunner = effective.some((arg) => arg.lower === '--test');
  // 动态/通配路径无法作为「执行前重读全文」的确定目标，降到 low 只留线索（避免误伤 `npm test` 这类常规命令）
  out.push(make('interpreter-script-file', info.dynamic ? 'low' : 'low', 'nested-exec',
    `经 ${statement.command} 执行脚本文件 ${info.path}${info.dynamic ? '（路径动态/含通配，静态不可定位单个文件）' : '——执行前须重读该文件全文并单独扫描（两步文件中介绕过）'}`,
    '执行本地脚本前先把文件全文读进扫描器（静态文本，不是执行它）；脚本内容改动后需重新扫描。',
    statement.line, {
      targets: info.dynamic ? [] : [info.path], dynamic: info.dynamic, language: lang, evidence: excerpt(statement.text),
      meta: { interpreter: statement.command, scriptPath: info.dynamic ? null : info.path, rawTarget: scriptArg.value, testRunner, inlineLang: spec.lang ?? null },
    }));
  return out;
}

// ── 主入口 ────────────────────────────────────────────────────────────────

/**
 * 扫描一段 shell 文本（posix / powershell / cmd）并返回 Finding 列表。
 *
 * @param {string} text 待扫文本
 * @param {{lang?: 'posix'|'powershell'|'cmd', fsApi?: {readFileSync: Function}, expandScripts?: boolean,
 *   npm?: object}} [options] `npm` 是内部递归参数（visited/budget/manifests），外部不要传。
 * @returns {object[]} Finding 列表（见 `common.mjs` 的 `createFinding` 契约）
 */
export function scanShellCommands(text, options = {}) {
  const source = String(text ?? '');
  if (source.trim().length === 0) return [];
  const lang = SHELL_LANGS.includes(options.lang) ? options.lang : 'posix';
  const statements = splitStatements(source, lang);
  // 注入自身作为递归扫描回调：`shell-npm.mjs` 不导入本模块（无循环依赖），包脚本/exec 载荷的
  // 递归扫描统一走这里。`scanShellCommands` 是函数声明，提升至作用域顶部，此处可安全引用。
  const context = createScanContext(options, lang, scanShellCommands);
  const findings = [];
  for (const statement of statements) {
    findings.push(
      ...deleteFindings(statement, lang),
      ...findDeleteFindings(statement, lang),
      ...xargsFindings(statement, lang),
      ...mirrorDeleteFindings(statement, lang),
      ...truncateFindings(statement, lang),
      ...redirectFindings(statement, lang),
      ...diskFindings(statement, lang),
      ...powershellFindings(statement, lang),
      ...envPrefixFindings(statement, lang),
      ...interpreterFindings(statement, lang),
      ...packageRunnerFindings(statement, lang, context),
    );
  }
  findings.push(...pipelineFindings(statements, lang));
  findings.push(...strictnessFinding(source, lang, findings));
  return mergeFindings(findings);
}

/**
 * 三族 shell 各扫一遍再合并（供 `index.mjs` 在无法确定 shell 族时 fail-closed 使用）。
 * 同规则 + 同行 + 同目标的重复命中由 `mergeFindings` 去重。
 */
export function scanShellCommandsAllLangs(text, options = {}) {
  const merged = [];
  for (const lang of SHELL_LANGS) merged.push(...scanShellCommands(text, { ...options, lang }));
  return mergeFindings(merged);
}

/** 语句级调试视图（测试与审计用它断言切分上下文，不参与裁决）。 */
export function describeStatements(text, lang = 'posix') {
  return splitStatements(text, SHELL_LANGS.includes(lang) ? lang : 'posix').map((statement) => ({
    line: statement.line, command: statement.command, args: statement.args, piped: statement.piped,
    env: statement.env, cwd: statement.cwd ?? null, cwdDynamic: statement.cwdDynamic === true,
  }));
}
