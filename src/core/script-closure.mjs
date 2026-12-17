// src/core/script-closure.mjs — 两步文件中介与脚本闭包读取（fail-closed，零第三方运行依赖）。
// 从 evaluate.mjs 拆出的纯读取层：只做本地脚本路径识别、逐行 cwd 推导、三重预算约束下的闭包 BFS 读取与扫描汇总；
// 不产出四态裁决、不放宽任何预算。依赖严格向下：node:* / scan/index.mjs / policy.mjs / fs-guard.mjs。

import { readFileSync, statSync } from "node:fs";
import { createHash } from "node:crypto";
import { posix, win32 } from "node:path";

import {
  SHELL_LANGS, extractChildShellCommands, languageOfScriptPath, lineNumberAt, lineStartsOf, maskSourceCode,
  scanText, shellWordsOf, splitStatements,
} from "./scan/index.mjs";
import {
  REASONS,
  ZONES,
  classifyPath,
  hasNtfsAlternateDataStream,
  isAtOrInside,
  isDriveRelativePath,
  isStrictlyInside,
  isWindowsDeviceNamespacePath,
  normalizePath,
  translateMsysPath,
} from "./policy.mjs";
import { resolveToolTarget } from "./fs-guard.mjs";
import { createInlineScriptWrites } from "./inline-script-writes.mjs";
import { fileURLToPath } from "node:url";

// ── 1. 预算常量与原因码（从 evaluate.mjs 原样拆出）─────────────────────────────────

export const DEFAULT_SCRIPT_MAX_BYTES = 256 * 1024;
/** 脚本闭包递归深度上限（`a.sh` → `b.sh` → `c.sh` → `d.sh` → `e.sh` 即越界）。 */
export const DEFAULT_SCRIPT_MAX_DEPTH = 4;
/** 一次裁决里允许读取的脚本文件数上限（防止闭包把钩子拖成文件系统遍历）。 */
export const DEFAULT_SCRIPT_MAX_FILES = 16;
export const DEFAULT_SCRIPT_MAX_TOTAL_BYTES = 16 * 1024 * 1024;
export const DEFAULT_SCRIPT_SCAN_DEADLINE_MS = 10_000;
export const DEFAULT_SCRIPT_SCAN_CACHE_ENTRIES = 64;
export const SCRIPT_SCAN_CACHE_VERSION = 'script-scan-v2';
const scriptScanCache = new Map();
/**
 * Node ESM 静态模块图的独立文件数上限（与 Mirai Engine HostSafe `MAX_STATIC_CLOSURE_FILES` 同值）。
 * 静态 import 是同进程模块图、不是另起解释器的执行边：不计入 `DEFAULT_SCRIPT_MAX_FILES`、不加深度，
 * 每个模块仍完整读取与扫描；到顶只折算 `STATIC_FILES_EXCEEDED`（裁决层判送审 `ask`），绝不放行。
 */
export const MAX_STATIC_CLOSURE_FILES = 384;

/** 受信任工作区脚本白名单的硬上限（与 `sandboxPorts`/`sandboxProfiles` 同口径，超出截断、绝不接受通配符）。 */
export const MAX_TRUSTED_WORKSPACE_SCRIPTS = 16;

export function canonicalScriptKey(path, platform = process.platform === 'win32' ? 'win32' : 'posix', base = undefined) {
  let raw = asString(path).trim();
  if (raw.length === 0) return '';
  if (/^file:/i.test(raw)) {
    try { raw = fileURLToPath(raw, { windows: platform === 'win32' }); } catch { return ''; }
  }
  if (platform === 'win32' && raw.startsWith('/') && !/^\/[A-Za-z](?:\/|$)/.test(raw)) return '';
  const api = pathApi(platform);
  if (!api.isAbsolute(raw)) {
    if (typeof base !== 'string' || !api.isAbsolute(base)) return '';
    raw = api.resolve(base, raw);
  } else {
    raw = translateMsysPath(raw, platform);
  }
  const norm = normalizePath(raw, { platform });
  return platform === 'win32' ? norm.toLowerCase() : norm;
}

/**
 * 规范化程序化注入的受信任工作区脚本清单（缺省 `[]` 零豁免；绝不进 Web `CONFIG_FIELDS`）。
 *
 * 严格约束：
 *   · 拒绝通配符（`*`/`?`/`[`/`]`）、`..` 穿越段、NUL/控制字符、驱动器相对路径、设备命名空间与 NTFS ADS；
 *   · 相对路径**严格锚定**到 `policy.workspaceRoot`（绝不随命令里的 `cd` / `args.workdir` 漂移）；
 *   · 最多收 `MAX_TRUSTED_WORKSPACE_SCRIPTS` 条，超出静默截断。
 */
export function normalizeTrustedWorkspaceScripts(rawList, policy) {
  if (!Array.isArray(rawList) || rawList.length === 0 || policy === null || typeof policy !== 'object') {
    return Object.freeze([]);
  }
  const platform = policy.platform ?? 'posix';
  const out = [];
  const seen = new Set();
  for (const item of rawList) {
    if (out.length >= MAX_TRUSTED_WORKSPACE_SCRIPTS) break;
    if (typeof item !== 'string') continue;
    const raw = item.trim();
    if (raw.length === 0) continue;
    if (/[\0\r\n*?[\]]/.test(raw)) continue;
    if (/(?:^|[\\/])\.\.(?:[\\/]|$)/.test(raw)) continue;
    if (isDriveRelativePath(raw, platform)) continue;
    if (isWindowsDeviceNamespacePath(raw)) continue;
    if (hasNtfsAlternateDataStream(raw, platform)) continue;
    // 受信任脚本名单是**安全白名单**：冒号后缀（NTFS ADS 形态）在**所有平台**一律拒。
    // Windows 上由 hasNtfsAlternateDataStream 拦下；Linux 上冒号是合法文件名字符，
    // 若只在 Windows 拒，同一份配置在 Linux 会被接受成一条受信任脚本（q3 实测 badEntries 1 vs 0）。
    if (/:[^\/]/.test(raw.replace(/^[A-Za-z]:/, ''))) continue;
    let resolved;
    try {
      resolved = resolveCommandTarget(raw, policy, policy.workspaceRoot);
    } catch {
      continue;
    }
    const key = canonicalScriptKey(resolved, platform);
    if (key.length === 0 || seen.has(key)) continue;
    seen.add(key);
    out.push(Object.freeze({ raw, resolved, key }));
  }
  return Object.freeze(out);
}

/**
 * 判断某个已解析的脚本路径是否被显式列为受信任工作区脚本，且经 `policy.classifyPath` 核实为
 * 当前工作区内的真实非链接文件（非 symlink / junction / 入站链接 / 禁区 / 越界）。
 */
export function isTrustedWorkspaceScriptPath(resolvedPath, trustedEntries, policy) {
  if (!Array.isArray(trustedEntries) || trustedEntries.length === 0) return false;
  if (typeof resolvedPath !== 'string' || resolvedPath.length === 0 || policy === null || typeof policy !== 'object') return false;
  const platform = policy.platform ?? 'posix';
  const key = canonicalScriptKey(resolvedPath, platform);
  if (!trustedEntries.some((entry) => entry.key === key)) return false;
  let classified;
  try {
    classified = classifyPath(resolvedPath, policy);
  } catch {
    return false;
  }
  if (classified.zone === ZONES.DENY || classified.protected === true) return false;
  if (classified.linkInfo !== null) return false;
  if (classified.reason === REASONS.LINK_IN_CHAIN || classified.reason === REASONS.INBOUND_LINK) return false;
  if (classified.inWorkspace !== true) return false;
  if (!isStrictlyInside(classified.normalizedPath, policy.workspaceRoot, { platform })) return false;
  if (classified.zone !== ZONES.WORKSPACE) {
    // 若工作区本身建在系统 tmp 下（如隔离测试工作区），policy 会先归为 CACHE；
    // 此时仅当 workspaceRoot 位于 tmp 内且工作区相对路径不含可再生缓存目录段（如 node_modules/dist）时才放行。
    if (classified.zone !== ZONES.CACHE || !isAtOrInside(policy.workspaceRoot, policy.tmp, { platform })) return false;
    const wsNorm = normalizePath(policy.workspaceRoot, { platform });
    const relSegs = classified.normalizedPath.slice(wsNorm.length).split('/').filter(Boolean).map((s) => s.toLowerCase());
    if (relSegs.some((seg) => (policy.cacheNames ?? []).includes(seg))) return false;
  }
  return true;
}

/** 脚本读取失败 / 超预算的原因码（写进 `detail.code`，测试按它断言）。 */
export const SCRIPT_FAILURE_CODES = Object.freeze({
  MISSING: 'script-missing',
  UNREADABLE: 'script-unreadable',
  TOO_LARGE: 'script-too-large',
  FILES_EXCEEDED: 'script-files-exceeded',
  DEPTH_EXCEEDED: 'script-depth-exceeded',
  /** 内联正文用非字面量实参加载本地模块（`node -e "import(p)"`）：要执行哪份文件静态不可见。 */
  DYNAMIC_TARGET: 'script-dynamic-target',
  /** ESM 静态模块图超过 `MAX_STATIC_CLOSURE_FILES`：剩余模块未读，送审而非放行。 */
  STATIC_FILES_EXCEEDED: 'script-static-files-exceeded',
  TOTAL_BYTES_EXCEEDED: 'script-total-bytes-exceeded',
  DEADLINE_EXCEEDED: 'script-scan-deadline-exceeded',
});

/**
 * shell 工具名 → 扫描语言族。名字大小写不敏感，`.exe` / `.cmd` 后缀先剥掉。
 * 只收「确定会把实参当 shell 语义执行」的名字；未知工具一律走 `handled: false`，
 * 绝不去猜一个名字像 shell 的工具（误判比漏判更毁信任）。
 */
export const SHELL_TOOL_LANGS = Object.freeze({
  bash: 'posix', sh: 'posix', zsh: 'posix', dash: 'posix', ksh: 'posix', ash: 'posix',
  pwsh: 'powershell', powershell: 'powershell',
  cmd: 'cmd',
  run_command: 'posix',
  execute_command: 'posix',
  shell: 'posix',
});


// 仅闭包使用的词法常量（`source` / `.` 内建与脚本后缀闭集，从 evaluate.mjs 原样拆出）。
const SOURCE_COMMANDS = Object.freeze(new Set(["source", "."]));
const SCRIPT_EXECUTION_RE = /\.(?:sh|bash|zsh|ksh|dash|ash|py|pyw|ps1|psm1|js|mjs|cjs|bat|cmd)$/i;

/**
 * cmd 的**裸批处理名**（`x.cmd` / `x.bat`）：没有路径分隔符、也没有 `%VAR%` / `!VAR!` 展开。
 *
 * 为什么它可以不经 PATH 静态确定：`cmd /c x.cmd` 按**当前目录**解析相对批处理名，
 * 不像 POSIX 那样先搜 `PATH`。所以纯文件名在这里是可定位的——落点就是该语句的 cwd/工作区根。
 * 含变量的形态是动态目标，一律不进这条分支（越界交给上层 fail-closed）。
 */
const BARE_CMD_BATCH_RE = /^[^%!\\/]+\.(?:bat|cmd)$/i;

function isBareCmdBatchName(scriptPath, shell) {
  return shell === 'cmd' && BARE_CMD_BATCH_RE.test(scriptPath);
}

// ── 2. 内部小工具（原样自 evaluate.mjs 拆出）─────────────────────────────────

function asString(value) {
  return typeof value === "string" ? value : (value === null || value === undefined ? "" : String(value));
}

/** 扫描语言族归一：未知值回退 posix（与 evaluate 的同名函数同源，由本模块导出供上层引用）。 */
export function shellLangOf(value) {
  const text = asString(value).trim().toLowerCase();
  return SHELL_LANGS.includes(text) ? text : "posix";
}

/**
 * 本模块的**语言分流**：`shell` 词法（`posix`/`powershell`/`cmd`）与**非 shell 源码**（`node`/`python`）。
 *
 * 为什么必须显式分流：`splitStatements` 只懂 shell，任何不认识的标签都会被它**回退成 posix**。
 * 把 JS / Python 正文喂进去，源码里的东西就会长出「脚本路径」——
 *   · 多行报错串（`Failed to locate` 后跟一个反斜杠与 `nsync-dsh-to-cc.mjs` 拼成的落点）：
 *     字面量里的反斜杠被当成路径分隔符、`.mjs` 命中脚本后缀；
 *   · 注释里的脚本路径形态（`// scripts/` 后跟 `verify.mjs`）：正斜杠让首词看起来像带分隔符的路径。
 * 于是良性源码被当成「命令要执行的脚本」去读，闭包 ENOENT ⇒ `script-missing` 误拒。
 *
 * 语言集的**正本在 `scan/common.mjs`（`SHELL_LANGS`）**，本模块只引用，绝不复制第二份。
 * 其它标签（含空 / 未知）按 posix 处理：与 `scanText` 的语言回退一致——标签不认识时宁可多读脚本，
 * 也不能因为标签缺失就把本该读的脚本放过去（那是静默放行）。
 *
 * @returns {{shell: string|null, source: string|null}} 二者恰有一个非 `null`
 */
function shellLangBranchOf(lang) {
  const text = asString(lang).trim().toLowerCase();
  if (SHELL_LANGS.includes(text)) return { shell: text, source: null };
  if (text === "node" || text === "python") return { shell: null, source: text };
  return { shell: "posix", source: null };
}

// ── 3. 逐行 cwd 与脚本闭包读取 ───────────────────────────────────────────────

function pathApi(platform) {
  return platform === 'win32' ? win32 : posix;
}

/**
 * 把命令里的目标路径落到工作区（或显式 cwd）上。
 *
 * 命令里的相对路径基准是**执行时的工作目录**，不是进程 cwd：直接交给 `classifyPath`
 * 会按本进程 cwd 解析，把「工作区内的 `src`」判成外部路径。解析本体复用 `fs-guard` 的
 * `resolveToolTarget`（`~` 展开 / MSYS 翻译 / 相对路径基准都在那一处，不复制）。
 *
 * `cwd` 本身也必须交给同一个 `resolveToolTarget`：Windows Git Bash 传进来的 cwd 是 MSYS 形态
 * （`/f/...`），若在这里直接 `path.win32.resolve` 当基准，MSYS 根会被当成「当前盘下的 f 目录」
 * 解析成 `C:\f\...`（实测落成 `H:\f\work\...`，取决于进程所在盘），`~` 也永远展不开。
 */
export function resolveCommandTarget(target, policy, cwd) {
  // 驱动器相对路径（`C:notes.txt`）在 Windows 上按「该盘当前目录」解释，语义歧义。
  // 解析会把这个信号抹掉，所以原样交给 `classifyPath` 按 policy 自己的判据拒。
  if (isDriveRelativePath(target, policy.platform)) return asString(target).trim();
  const raw = asString(cwd).trim();
  if (raw.length === 0) return resolveToolTarget(target, policy);
  // cwd 同样过一遍 `resolveToolTarget`：`/f/...` → `F:\...`、`~/x` 展开、相对 cwd 以工作区为基准。
  // 驱动器相对 cwd 保留原样（同 target 的理由：交给下层判据，别在翻译里抹掉歧义信号）。
  const baseCwd = isDriveRelativePath(raw, policy.platform) ? raw : resolveToolTarget(raw, policy);
  return resolveToolTarget(target, { ...policy, workspaceRoot: baseCwd });
}


export function statementCwdByLine(text, lang) {
  const map = new Map();
  const branch = shellLangBranchOf(lang);
  // 非 shell 源码没有 shell 语句，也不存在 `cd`：按 POSIX 词法切 js/py 只会切出假语句与假 cwd。
  if (branch.shell === null) return map;
  try {
    for (const statement of splitStatements(text, branch.shell)) {
      if (typeof statement?.cwd === 'string' && statement.cwd.length > 0 && !map.has(statement.line)) {
        map.set(statement.line, statement.cwd);
      }
    }
  } catch { /* 切分失败：退化为无 cwd 上下文，仍会 fail-closed */ }
  return map;
}


// ── 2. 两步文件中介：脚本闭包读取（fail-closed） ────────────────────────────────────────

/** 缺省 fs 能力（可被 `options.fsApi` 整体替换：单测用注入夹具，生产用 node:fs）。 */
function createScriptFs(fsApi) {
  const api = fsApi ?? {};
  return {
    readFile: typeof api.readFile === 'function' ? api.readFile
      : (typeof api.readFileSync === 'function' ? api.readFileSync : ((path) => readFileSync(path, 'utf8'))),
    stat: typeof api.stat === 'function' ? api.stat
      : (typeof api.statSync === 'function' ? api.statSync : ((path) => statSync(path))),
  };
}

function errorCode(error) {
  const code = asString(error?.code);
  if (code === 'ENOENT' || code === 'ENOTDIR') return SCRIPT_FAILURE_CODES.MISSING;
  return SCRIPT_FAILURE_CODES.UNREADABLE;
}

/** 读一份脚本正文（带字节预算；任何异常都折算成原因码，不抛给调用方）。 */
function readScriptFile(fs, resolvedPath, maxBytes) {
  try {
    const stat = fs.stat(resolvedPath);
    if (stat !== null && typeof stat === 'object' && Number.isFinite(stat.size) && stat.size > maxBytes) {
      return { ok: false, code: SCRIPT_FAILURE_CODES.TOO_LARGE, size: stat.size };
    }
  } catch (error) {
    return { ok: false, code: errorCode(error) };
  }
  try {
    const raw = fs.readFile(resolvedPath);
    const text = typeof raw === 'string' ? raw : Buffer.isBuffer(raw) ? raw.toString('utf8') : asString(raw);
    const bytes = Buffer.byteLength(text, 'utf8');
    if (bytes > maxBytes) return { ok: false, code: SCRIPT_FAILURE_CODES.TOO_LARGE, size: bytes };
    return { ok: true, text, bytes, source: 'filesystem' };
  } catch (error) {
    return { ok: false, code: errorCode(error) };
  }
}

function executionPointOf(text, lang, seed) {
  if (Number.isFinite(seed?.executionPoint)) return seed.executionPoint;
  const branch = shellLangBranchOf(lang);
  if (branch.shell === null) return 0;
  let statements;
  try { statements = splitStatements(asString(text), branch.shell); } catch { return null; }
  const wanted = asString(seed?.path).replaceAll('\\', '/').replace(/^\.\//, '').toLowerCase();
  if (wanted.length === 0) return null;
  const matches = [];
  for (const [index, statement] of statements.entries()) {
    if (Number.isFinite(seed?.line) && statement.line !== seed.line) continue;
    let words;
    try { words = shellWordsOf(asString(statement?.commandText), branch.shell); } catch { return null; }
    if (words.some((word) => asString(word?.value).replaceAll('\\', '/').replace(/^\.\//, '').toLowerCase() === wanted)) matches.push(index);
  }
  return matches.length === 1 ? matches[0] : null;
}

function createWriteTimeline(context, cwd, policy, foreignWrites = []) {
  if (context === null || typeof context !== 'object' || typeof context.text !== 'string') return null;
  const shellText = shellLangBranchOf(context.lang).shell === null ? '' : context.text;
  return createInlineScriptWrites(shellText, {
    lang: context.lang,
    cwd: typeof cwd === 'string' ? cwd : null,
    platform: policy.platform,
    resolve: (path, baseCwd) => resolveCommandTarget(path, policy, baseCwd),
    otherContextWrites: foreignWrites,
  });
}

function appendBaseReader(fs, maxBytes, inheritedBase = null) {
  return (path) => {
    const inherited = inheritedBase?.(path);
    if (inherited?.kind === 'content') return { exists: true, text: inherited.text };
    if (inherited?.kind === 'incomplete') {
      const error = new Error(inherited.detail);
      error.code = inherited.detail === 'script-timeline-cross-context-write'
        ? 'ERR_SYA_CROSS_CONTEXT_WRITE' : 'ERR_SYA_CROSS_CONTEXT_ORDER_UNKNOWN';
      throw error;
    }
    const stat = fs.stat(path);
    if (stat !== null && typeof stat === 'object' && Number.isFinite(stat.size) && stat.size > maxBytes) {
      const error = new Error('append base exceeds script byte budget');
      error.code = 'ERR_SYA_SCRIPT_BASE_TOO_LARGE';
      throw error;
    }
    const raw = fs.readFile(path);
    const text = typeof raw === 'string' ? raw : Buffer.isBuffer(raw) ? raw.toString('utf8') : asString(raw);
    if (Buffer.byteLength(text, 'utf8') > maxBytes) {
      const error = new Error('append base exceeds script byte budget');
      error.code = 'ERR_SYA_SCRIPT_BASE_TOO_LARGE';
      throw error;
    }
    return { exists: true, text };
  };
}

function inheritedSnapshot(fs, resolvedPath, ancestors, options, before = ancestors.length) {
  for (let index = before - 1; index >= 0; index -= 1) {
    const ancestor = ancestors[index];
    const facts = ancestor.timeline;
    const point = Number.isFinite(ancestor.executionPoint) ? ancestor.executionPoint : null;
    const pathWrites = [...facts.writes, ...facts.unknownWrites].filter((write) => {
      if (typeof write.path !== 'string' || write.resolved === null) return true;
      try {
        const writePath = write.resolved ?? resolveCommandTarget(write.path, options.policy, write.cwd ?? ancestor.cwd);
        const writeKey = canonicalScriptKey(writePath, options.policy.platform);
        const targetKey = canonicalScriptKey(resolvedPath, options.policy.platform);
        return writeKey === '' || targetKey === '' || writeKey === targetKey;
      } catch {
        return true;
      }
    });
    if (point === null) {
      if (pathWrites.length > 0) return { kind: 'incomplete', detail: 'script-timeline-cross-context-order-unknown' };
      continue;
    }
    const decision = facts.at(resolvedPath, point, {
      readBase: appendBaseReader(fs, options.maxBytes, (path) => inheritedSnapshot(fs, path, ancestors, options, index)),
      maxBytes: options.maxBytes,
    });
    if (decision.kind === 'content') return decision;
    if (decision.kind === 'incomplete') {
      const laterKnownWrite = pathWrites.some((write) => Number.isFinite(write.sequence) && write.sequence >= point);
      return { kind: 'incomplete', detail: laterKnownWrite
        ? 'script-timeline-cross-context-write' : 'script-timeline-cross-context-order-unknown' };
    }
    if (pathWrites.some((write) => Number.isFinite(write.sequence) && write.sequence >= point)) {
      return { kind: 'incomplete', detail: 'script-timeline-cross-context-write' };
    }
  }
  return { kind: 'none' };
}

function readScriptAtExecution(fs, resolvedPath, item, timeline, options) {
  const ancestors = Array.isArray(item.timelineAncestors) ? item.timelineAncestors : [];
  const inheritedBase = (path) => inheritedSnapshot(fs, path, ancestors, options);
  if (timeline === null) return { ok: false, code: SCRIPT_FAILURE_CODES.UNREADABLE, detail: 'script-timeline-missing' };
  const point = Number.isFinite(item.executionPoint) ? item.executionPoint : null;
  if (point === null) {
    const samePathWrite = timeline.writes.some((write) => write.resolved === resolvedPath)
      || timeline.unknownWrites.some((write) => write.resolved === resolvedPath || write.resolved === null);
    if (samePathWrite) return { ok: false, code: SCRIPT_FAILURE_CODES.UNREADABLE, detail: 'script-timeline-execution-point-unknown' };
  }
  const decision = timeline.at(resolvedPath, point, { readBase: appendBaseReader(fs, options.maxBytes, inheritedBase), maxBytes: options.maxBytes });
  if (decision.kind === 'incomplete') {
    const inheritedFailure = decision.errorCode === 'ERR_SYA_CROSS_CONTEXT_WRITE'
      ? 'script-timeline-cross-context-write'
      : decision.errorCode === 'ERR_SYA_CROSS_CONTEXT_ORDER_UNKNOWN'
        ? 'script-timeline-cross-context-order-unknown' : null;
    if (inheritedFailure !== null) return { ok: false, code: SCRIPT_FAILURE_CODES.UNREADABLE, detail: inheritedFailure };
    const tooLarge = decision.reason === 'script-too-large' || decision.errorCode === 'ERR_SYA_SCRIPT_BASE_TOO_LARGE';
    return { ok: false, code: tooLarge ? SCRIPT_FAILURE_CODES.TOO_LARGE : SCRIPT_FAILURE_CODES.UNREADABLE, detail: `script-timeline-${decision.reason}${decision.errorCode ? `:${decision.errorCode}` : ''}` };
  }
  if (decision.kind === 'content') return { ok: true, text: decision.text, bytes: decision.bytes, source: 'timeline' };
  const inherited = inheritedBase(resolvedPath);
  if (inherited.kind === 'content') return { ok: true, text: inherited.text, bytes: inherited.bytes, source: 'timeline' };
  if (inherited.kind === 'incomplete') return { ok: false, code: SCRIPT_FAILURE_CODES.UNREADABLE, detail: inherited.detail };
  return readScriptFile(fs, resolvedPath, options.maxBytes);
}

/** 以根或 `.`/`..`/`~`/盘符开头的路径形态。 */
const ROOTED_PATH_RE = /^(?:\.{1,2}[\\/]|[\\/]|~[\\/]|[A-Za-z]:[\\/])/;
/** 调用的首个实参是字符串字面量：`(` + 可选 python 前缀 + 引号 + 正文 + 同款引号 + `,` 或 `)`。 */
const FIRST_LITERAL_ARG_RE = /\(\s*([rRbBuUfF]{0,2})(["'`])((?:\\[\s\S]|(?!\2)[^\\])*)\2(?=\s*[,)])/y;
const SIMPLE_ESCAPES = Object.freeze({ n: "\n", t: "\t", r: "\r", b: "\b", f: "\f", v: "\v", 0: "\0" });

/** 解码字面量转义；python 不认识的转义保留反斜杠（`'.\scripts'`），JS 则丢掉反斜杠。 */
function decodeLiteral(body, lang) {
  return body.replace(/\\(?:x([0-9a-fA-F]{2})|u([0-9a-fA-F]{4})|u\{([0-9a-fA-F]{1,5})\}|([\s\S]))/g, (whole, hex, u4, uv, one) => {
    if (one === undefined) return String.fromCodePoint(Number.parseInt(hex ?? u4 ?? uv, 16));
    if (Object.hasOwn(SIMPLE_ESCAPES, one)) return SIMPLE_ESCAPES[one];
    if (one === "\n") return "";
    return lang === "python" && !"\\'\"".includes(one) ? whole : one;
  });
}

/** 这个字面量像不像「要加载 / 执行的本地脚本」：多行报错串、整句提示语与网络地址都不是。 */
function looksLikeScriptPath(value) {
  if (/[\u0000-\u001f]/.test(value)) return false;
  if (!/[\\/]/.test(value) || !SCRIPT_EXECUTION_RE.test(value)) return false;
  if (/^(?:https?|wss?|ftp|data|node):/i.test(value)) return false;
  return !/\s/.test(value) || ROOTED_PATH_RE.test(value);
}

/**
 * 非执行被调名的**条数上限**（写死的历史基准，棘轮用）。
 *
 * 为什么需要棘轮：`NON_EXEC_CALLEES` 是一条「放过」名单，它每长长一条，`literalScriptRefs`
 * 的覆盖面就窄一分。没有上限时，任何一次「这个也误报了」都能顺手往集合里塞一条，
 * 三个月后这份名单会把真实执行形态一并吃掉，而所有测试依旧全绿。
 * 所以条数上限是写死的常量，不是 `NON_EXEC_CALLEES.size` 的自引用（那会随被测对象一起变，等于没有上限）。
 * 要加名字必须先删名字，或先改这个基准——后者是一次显式的规则变更，会被评审看见。
 */
export const MAX_NON_EXEC_CALLEES = 48;

/**
 * 通用的**标准非执行被调名**：这些函数拿到一个路径字面量时只是读、看、比、拼、打印，从不执行它。
 *
 * 起因（实测）：`fs.existsSync('./missing.sh')` / `console.log('scripts/build.sh')` /
 * `readFileSync('fixtures/nope.js')` / `assert.equal('./demo.mjs', x)` / `new URL('./common.mjs', base)`
 * 都因「首个实参是长得像脚本的字面量」被当成待执行脚本，闭包读不到 ⇒ `script-missing` 误拒。
 * 误拒比漏判更容易让人关掉守卫，所以这一层必须收窄。
 *
 * **只跳过「首实参就是该字面量」的直接调用**，绝不跳过嵌套：
 *   · `console.log(require('./evil.js'))` 内层 `(` 的 callee 仍是 `require`，照旧进闭包；
 *   · `runTool('./evil.sh')` 这类自定义包装不在名单里，照旧进闭包。
 * 名单按「名字本身就是这个动作」取值，刻意不收 `run`/`exec`/`load` 这类**同名即歧义**的词。
 */
export const NON_EXEC_CALLEES = new Set([
  // 文件系统只读探测 / 读取
  "existsSync", "statSync", "lstatSync", "accessSync", "readFileSync", "readFile", "realpathSync",
  // 日志与调试输出（含 Python logging 与 node 的 console.dir/trace）
  "log", "error", "warn", "info", "debug", "dir", "trace",
  // 断言（node:assert 与 expect 风格）
  "equal", "strictEqual", "deepEqual", "deepStrictEqual", "notEqual", "ok", "match", "expect",
  // URL 解析（`new URL('./x.mjs', base)` 只是解析引用，不加载）
  "URL",
  // 路径拼接与解析
  "join", "resolve", "dirname", "basename", "extname", "normalize", "relative", "parse", "isAbsolute",
  // 字符串谓词与变换（`includes('./a.sh')` 之类不是执行）
  "includes", "startsWith", "endsWith", "indexOf", "lastIndexOf", "replace", "replaceAll", "split", "test",
  // Python 内建 / os.path 只读同名
  "print", "exists", "isfile", "isdir", "abspath", "normpath",
]);

/** 实参决定「加载哪份模块文件」的 node 被调名：实参不是字面量时，加载目标静态不可见。 */
const DYNAMIC_LOAD_CALLEES = new Set(["import", "require"]);

/**
 * ESM 静态引入：`import './x.mjs'`、`import x, { a } from './x.mjs'`、`import * as ns from`、
 * `export * from`、`export { a } from`。关键字位置取自掩码视图（注释与字符串里的字样天然排除），
 * 正文从原文按同一位置粘性匹配。`import(…)` 不在这里，走调用那一路。
 */
const STATIC_MODULE_RE = /(?:import|export)\s*(?:(?:[\w$]+\s*,?\s*)?(?:\*\s*(?:as\s+[\w$]+\s*)?|\{[^{}]*\}\s*)?from\s*)?(["'])((?:\\[\s\S]|(?!\1)[^\\\n])*)\1/y;

/** 掩码视图里与 `open` 处 `(` 配对的 `)`；找不到返回 -1（字符串内容已抹白，不会误配）。 */
function matchingParen(masked, open) {
  let depth = 0;
  for (let index = open; index < masked.length; index += 1) {
    if (masked[index] === "(") depth += 1;
    else if (masked[index] === ")" && --depth === 0) return index;
  }
  return -1;
}

/**
 * ESM 静态 `import` / `export … from` 引入的本地模块（只认相对或带根路径、且带脚本扩展名）。
 *
 * 起因（2026-11-29 案例 C-001，见 `docs/CASE-STUDIES.md`）：测试文件经静态 `import` 引入的清理助手里
 * 有变量目标的递归删除；闭包只收 `require('./x.js')` / `import('./x.mjs')` 这类调用形态，
 * 于是 `node x.test.mjs` 与 `node -e "import('./x.test.mjs')"` 都只读到测试文件本身，助手整份漏扫。
 */
function staticModuleRefs(source, lang) {
  if (lang !== "node") return [];
  const masked = maskSourceCode(source, lang);
  const starts = lineStartsOf(source);
  const out = [];
  for (const keyword of masked.matchAll(/(?<![\w$.])(?:import|export)(?![\w$])/g)) {
    STATIC_MODULE_RE.lastIndex = keyword.index;
    const match = STATIC_MODULE_RE.exec(source);
    if (match === null) continue;
    const path = decodeLiteral(match[2], lang);
    // 只跟本地文件（相对 / 绝对路径）：`node:` 内建与裸包名天然不过 ROOTED_PATH_RE；
    // 显式指进 `node_modules` 的路径属于依赖包，与 HostSafe 同口径跳过。
    if (!ROOTED_PATH_RE.test(path) || !looksLikeScriptPath(path)) continue;
    if (/(?:^|[\\/])node_modules(?:[\\/]|$)/i.test(path)) continue;
    if (out.some((entry) => entry.path === path)) continue;
    out.push({
      path, line: lineNumberAt(starts, keyword.index), lang: languageOfScriptPath(path), interpreter: null, via: "import", cwd: null,
    });
  }
  return out;
}

/**
 * node / python 源码里「首个实参就是脚本路径」的调用：`require('./x.js')`、`import('./x.mjs')`、
 * `new Worker('./x.js')`、`execFileSync('./x.sh')`、`fork('./x.js')`、`runpy.run_path('./x.py')`、
 * 自定义包装 `run('./x.sh')`。源码不按 shell 切分后，这层覆盖由它承接，缺了就是静默放行。
 * 只认掩码视图里仍是代码的 `(`，注释与字符串内部天然排除。
 */
function literalScriptRefs(source, lang) {
  const masked = maskSourceCode(source, lang);
  const starts = lineStartsOf(source);
  const out = [];
  for (let open = masked.indexOf("("); open >= 0; open = masked.indexOf("(", open + 1)) {
    const head = masked.slice(Math.max(0, open - 64), open);
    const callee = /([\w$]+)\s*$/.exec(head)?.[1];
    FIRST_LITERAL_ARG_RE.lastIndex = open;
    const match = FIRST_LITERAL_ARG_RE.exec(source);
    const interpolated = match !== null && match[2] === "`" && match[3].includes("${");
    // 非字面量的 `import(expr)` / `require(expr)`：加载哪份文件静态不可见，记一条 dynamic 引用。
    // 只有调用方显式要（内联正文，见 `scriptSeedsOf`）才会被当成种子；脚本文件里照旧只收字面量。
    if (DYNAMIC_LOAD_CALLEES.has(callee) && lang === "node" && (match === null || interpolated)
      && !/(?:^|[^\w$])function\s+[\w$]+\s*$/.test(head) && /^\(\s*[^\s)]/.test(masked.slice(open))) {
      const close = matchingParen(masked, open);
      out.push({
        path: null, dynamic: true, expression: source.slice(open + 1, close < 0 ? open + 81 : close).trim().slice(0, 200),
        line: lineNumberAt(starts, open), lang: null, interpreter: null, via: "exec", cwd: null,
      });
      continue;
    }
    if (match === null) continue;
    const [, prefix, quote, body] = match;
    if (lang !== "python" && prefix !== "") continue;
    if ((quote === "`" && body.includes("${")) || (/f/i.test(prefix) && body.includes("{"))) continue; // 插值：动态
    const path = /r/i.test(prefix) ? body : decodeLiteral(body, lang);
    if (!looksLikeScriptPath(path)) continue;
    // `require` / `import` 的裸包名（`lodash/fp.js`）走依赖解析，不是本地文件。
    // 标准非执行被调名：`fs.existsSync('./x.sh')` 只是探测，不是执行（见 `NON_EXEC_CALLEES`）。
    // 只跳过「首实参就是该字面量」的这一层调用；嵌套里的 `require(...)` 会以**自己的** `(` 再走一遍。
    if (NON_EXEC_CALLEES.has(callee)) continue;
    const moduleLoad = callee === "require" || callee === "import";
    if (moduleLoad && !ROOTED_PATH_RE.test(path)) continue;
    // 字面量 `require` / `import()` 与静态 import 同是同进程模块加载：记 import 边（独立预算、不加执行深度）。
    if (moduleLoad && /(?:^|[\\/])node_modules(?:[\\/]|$)/i.test(path)) continue;
    out.push({
      path, line: lineNumberAt(starts, open), lang: languageOfScriptPath(path), interpreter: null, via: moduleLoad ? "import" : "exec", cwd: null,
    });
  }
  return out;
}

/**
 * 命令里「直接执行脚本文件」的路径（`./cleanup.sh` / `scripts/x.py`）。
 * 为什么本文件要单独抽这一层：`scan/index.mjs` 的 `scriptPaths` 只收解释器形态
 * （`bash ./x.sh`、`python x.py`、`pwsh -File x.ps1`）。`./x.sh`（shebang 直执行）不经过解释器，
 * 拿不到任何 `scriptPaths`——若就此放行，`./cleanup.sh` 里藏 `rm -rf ~` 就是一条真实绕过。
 *
 * 本函数**不重新实现语句切分**：切分与去引号全部来自 `scan/shell-split.mjs`，只补一条「首个词是不是
 * 脚本文件」的判据，且只认带路径分隔符的形态（纯文件名要经 PATH 解析，静态不可确定，不猜）。
 *
 * **非 shell 源码（`node` / `python`）不切原文**：源码正文不是 shell 词法，切它只会切出报错串与
 * 注释里的假路径（见 `shellLangBranchOf` 的说明）。这类语言追两路静态可确定的目标：
 *   ① 真实子进程命令（正本是 `scan/index.mjs` 的 `extractChildShellCommands`），每条按 `posix` 再抽直执行，
 *      于是 `execSync('./evil.sh')`、`subprocess.run('sh ./evil.sh', shell=True)` 进闭包；
 *   ② 首个实参是脚本路径字面量的调用（`literalScriptRefs`）：`require` / `import()` / `Worker` / `fork` /
 *      `execFileSync` / `runpy.run_path` 等加载与执行形态同样进闭包并 fail-closed。
 *
 * @returns {{path: string, line: number, lang: string|null, interpreter: string|null,
 *   via: 'exec'|'source', cwd: string|null}[]}
 */
export function directScriptPathsOf(text, lang = 'posix', options = {}) {
  const branch = shellLangBranchOf(lang);
  if (branch.source !== null) {
    // 子进程命令是独立字符串，行号只能按命令内部算（子命令正本不携带源码行号，
    // 本模块不去重建第二份解析）；闭包诊断里的 `line` 因此是命令内行号，不是源码行号。
    const out = [];
    for (const command of extractChildShellCommands(asString(text), branch.source)) {
      out.push(...directScriptPathsOf(command, 'posix'));
    }
    // ESM 静态引入只在 `options.staticImports` 时跟进：内联正文恒开（与字面量 `import()` 同口径）；
    // 脚本文件由评估器选项 `followStaticImports` 决定——默认关，因为真实 ESM 入口的本地 import 图
    // 普遍超过闭包文件数预算（16），默认开会把大量正常 `node x.mjs` 误拒（实测见 docs/CASE-STUDIES.md C-001）。
    const staticRefs = options?.staticImports === true ? staticModuleRefs(asString(text), branch.source) : [];
    for (const ref of [...literalScriptRefs(asString(text), branch.source), ...staticRefs]) {
      // 非字面量动态加载只在 `options.dynamicLoads` 时产出（内联正文）；脚本文件里的
      // `import(pathToFileURL(x).href)` 是常规插件加载写法，按它 fail-closed 会把正常脚本整片误拒。
      if (ref.dynamic === true) {
        if (options?.dynamicLoads === true) out.push(ref);
        continue;
      }
      if (!out.some((entry) => entry.path === ref.path)) out.push(ref);
    }
    return out;
  }
  const shell = branch.shell;
  const out = [];
  let statements;
  try {
    statements = splitStatements(asString(text), shell);
  } catch {
    return out;
  }
  for (const [statementIndex, statement] of statements.entries()) {
    let words;
    try {
      words = shellWordsOf(asString(statement?.commandText), shell);
    } catch {
      continue;
    }
    if (!Array.isArray(words) || words.length === 0) continue;
    const command = asString(words[0]?.value);
    const isSource = SOURCE_COMMANDS.has(command.toLowerCase());
    const scriptPath = isSource ? asString(words[1]?.value) : command;
    if (scriptPath.length === 0) continue;
    // 直执行（`./x.sh`）必须带路径分隔符：纯文件名要过 PATH 解析，静态不可确定，不猜。
    // 两个例外都是**静态可确定**的：
    //   ① `source` / `.` 的目标本身就是按 cwd 解析的相对路径；
    //   ② cmd 的裸批处理名（`x.cmd` / `x.bat`，见 `isBareCmdBatchName`）按当前目录解析，不经 PATH。
    if (!isSource && !/[\\/]/.test(scriptPath) && !isBareCmdBatchName(scriptPath, shell)) continue;
    if (!SCRIPT_EXECUTION_RE.test(scriptPath) && !(isSource && /[\\/]/.test(scriptPath))) continue;
    out.push({
      path: scriptPath,
      line: Number.isFinite(statement.line) ? statement.line : 1,
      lang: languageOfScriptPath(scriptPath),
      interpreter: isSource ? command : null,
      via: isSource ? 'source' : 'exec',
      cwd: typeof statement.cwd === 'string' && statement.cwd.length > 0 ? statement.cwd : null,
      executionPoint: statementIndex,
    });
  }
  return out;
}

/**
 * 种子像不像一条文件路径。
 *
 * `bash <<'EOF'` 被记成 `interpreter-script-file`（`scriptPath` 是重定向标记 `<<EOF`），`bash -` 读 stdin。
 * 两者都不是「要重读的文件」：按文件读只会 ENOENT，把良性 heredoc 判成「脚本读不到」。
 */
function isPlausibleScriptPath(path) {
  const text = asString(path).trim();
  if (text.length === 0 || text === '-') return false;
  if (/^[<>|&]/.test(text)) return false;
  if (text.includes('\u0000')) return false;
  return true;
}

/**
 * 收集一次裁决里的脚本种子：扫描器给的 `scriptPaths` + 直执行脚本 + 解释器内联正文里的脚本。
 *
 * 第三条为什么必须在这里补：`bash -c "./x.sh"` / `cmd /c x.cmd` 的**脚本目标在引号里面**，
 * 扫描器只把它记成 `interpreter-inline-code` 的 `meta.inlineBody`（正文留给递归扫描），
 * 不会产出 `scriptPaths`。不在这里补收，闭包就看不到这个子脚本——
 * 于是「把危险命令写进 `bash -c` 的字符串」成为一条官方放行路径（实测确实全 allow）。
 * 内联正文按它自己的 `meta.inlineLang`（`cmd` / `posix` / …）再走一次 `directScriptPathsOf`，
 * 与「文件里的脚本」共用同一套识别口径，不另写第二份规则。
 */
export function scriptSeedsOf(scan, text, lang, cwdByLine, options = {}) {
  const seeds = [];
  const sourceContext = { text: asString(text), lang, cwd: options?.timelineCwd ?? null, root: options?.timelineCwd === undefined };
  for (const entry of Array.isArray(scan?.scriptPaths) ? scan.scriptPaths : []) {
    const path = asString(entry?.path);
    if (!isPlausibleScriptPath(path)) continue;
    seeds.push({
      path,
      depth: 0,
      baseCwd: cwdByLine.get(entry.line) ?? null,
      lang: typeof entry.lang === 'string' ? entry.lang : languageOfScriptPath(path),
      interpreter: typeof entry.interpreter === 'string' ? entry.interpreter : null,
      line: Number.isFinite(entry.line) ? entry.line : 1,
      executionPoint: executionPointOf(text, lang, entry),
      timelineContext: sourceContext,
    });
  }
  for (const entry of directScriptPathsOf(text, lang, { staticImports: options?.followStaticImports !== false })) {
    seeds.push({
      ...entry, depth: 0, baseCwd: entry.cwd ?? cwdByLine.get(entry.line) ?? null,
      executionPoint: executionPointOf(text, lang, entry), timelineContext: sourceContext,
    });
  }
  // ③ 解释器内联正文（`cmd /c x.cmd` / `bash -c "./x.sh"`）：正文里的脚本同样要进闭包。
  for (const finding of Array.isArray(scan?.findings) ? scan.findings : []) {
    if (finding?.ruleId !== 'interpreter-inline-code') continue;
    const meta = finding.meta ?? {};
    if (typeof meta.inlineBody !== 'string' || meta.inlineBody.trim().length === 0) continue;
    const line = Number.isFinite(finding.line) ? finding.line : 1;
    const inlineLang = meta.inlineLang ?? 'posix';
    const inlineContext = { text: meta.inlineBody, lang: inlineLang, cwd: cwdByLine.get(line) ?? null, root: false };
    // `dynamicLoads`：内联正文里 `import(p)` / `require(p)` 的目标不可见 ⇒ 记成 dynamic 种子，闭包折算
    // `DYNAMIC_TARGET`（与 `node $X` 同档）。一行内联代码没有理由不把路径写成字面量（C-001 绕闸入口）。
    for (const entry of directScriptPathsOf(meta.inlineBody, inlineLang, { dynamicLoads: true, staticImports: true })) {
      if (entry.dynamic !== true && !isPlausibleScriptPath(entry.path)) continue;
      seeds.push({
        ...entry, depth: 0, baseCwd: entry.cwd ?? cwdByLine.get(line) ?? null, line,
        executionPoint: executionPointOf(meta.inlineBody, inlineLang, entry), timelineContext: inlineContext,
      });
    }
  }
  return seeds;
}

/**
 * 读取脚本闭包并逐份送扫（BFS + 三重预算）。fail-closed 语义：命令确实要执行脚本、而脚本读不到，
 * 结论只能是「不可核实」——静默放行等于把「把危险命令写进 .sh 再执行」变成官方推荐绕过路径。
 */
export function collectScriptClosure(seeds, options) {
  const fs = createScriptFs(options.fsApi);
  const findings = [];
  const processTargets = [];
  const failures = [];
  const scanned = [];
  const members = [];
  const trustedFindings = new WeakSet();
  const trustedScripts = Array.isArray(options.trustedScripts) ? options.trustedScripts : [];
  const visited = new Set();
  const queue = [...seeds];
  let files = 0;
  let staticFiles = 0;
  let bytes = 0;
  let depth = 0;
  let coldScans = 0;
  let hotScans = 0;
  let scanMs = 0;
  let deadlineExceeded = false;
  const startedAt = typeof options.now === 'function' ? options.now() : Date.now();
  const maxTotalBytes = Number.isFinite(options.maxTotalBytes) ? options.maxTotalBytes : DEFAULT_SCRIPT_MAX_TOTAL_BYTES;
  const scanDeadlineMs = Number.isFinite(options.scanDeadlineMs) ? options.scanDeadlineMs : DEFAULT_SCRIPT_SCAN_DEADLINE_MS;
  const cacheLimit = Number.isFinite(options.scanCacheEntries) ? Math.max(0, Math.min(DEFAULT_SCRIPT_SCAN_CACHE_ENTRIES, options.scanCacheEntries)) : DEFAULT_SCRIPT_SCAN_CACHE_ENTRIES;
  // 缓存开关**与 now 解耦**：now 只负责计时（deadline / elapsedMs），用不用缓存由 scanCache / scanCacheEntries 决定。
  // 旧实现是「传了 now 就整体绕开缓存」，而 createEvaluator 的生产路径恒传 now（缺省 Date.now），
  // 结果缓存只在直接调 collectScriptClosure 的测试里生效，真实全链路 100% 冷扫（q0 实测 coldScans=N / hotScans=0）。
  const cacheEnabled = options.scanCache !== false && cacheLimit > 0;
  const now = () => typeof options.now === 'function' ? options.now() : Date.now();
  const maxStaticFiles = Number.isFinite(options.maxStaticFiles) ? options.maxStaticFiles : MAX_STATIC_CLOSURE_FILES;
  const contextStates = new Map();
  const timelineCache = new Map();
  const registerContexts = (items) => {
    for (const item of items) {
      const context = item?.timelineContext;
      if (context === null || typeof context !== 'object' || contextStates.has(context)) continue;
      const cwd = context.cwd ?? item.baseCwd ?? options.policy.workspaceRoot;
      const timeline = context.root === true && options.inlineWrites
        ? options.inlineWrites : createWriteTimeline(context, cwd, options.policy);
      contextStates.set(context, { cwd, timeline });
    }
  };
  const timelineFor = (context) => {
    const state = contextStates.get(context);
    if (state === undefined) return null;
    if (context.root === true && options.inlineWrites) return options.inlineWrites;
    if (timelineCache.has(context)) return timelineCache.get(context);
    const timeline = createWriteTimeline(context, state.cwd, options.policy);
    timelineCache.set(context, timeline);
    return timeline;
  };
  registerContexts(queue);

  while (queue.length > 0) {
    if (!deadlineExceeded && now() - startedAt >= scanDeadlineMs) {
      deadlineExceeded = true;
      failures.push({ code: SCRIPT_FAILURE_CODES.DEADLINE_EXCEEDED, path: null, detail: 'script-scan-deadline-exceeded' });
      break;
    }
    const item = queue.shift();
    if (item.dynamic === true) { // 加载目标静态不可见：不读、不猜，折算原因码（fail-closed）
      failures.push({ code: SCRIPT_FAILURE_CODES.DYNAMIC_TARGET, path: asString(item.expression), line: item.line ?? null });
      continue;
    }
    const rawPath = asString(item.path).trim();
    const platform = options.policy.platform;
    let resolved;
    if (/^file:/i.test(rawPath)) {
      try {
        resolved = fileURLToPath(rawPath, { windows: platform === 'win32' });
      } catch {
        failures.push({ code: SCRIPT_FAILURE_CODES.UNREADABLE, path: rawPath, via: item.via === 'import' ? 'import' : 'exec', detail: 'invalid-file-url' });
        continue;
      }
    } else {
      if (platform === 'win32' && rawPath.startsWith('/') && canonicalScriptKey(rawPath, platform) === '') {
        failures.push({ code: SCRIPT_FAILURE_CODES.UNREADABLE, path: rawPath, via: item.via === 'import' ? 'import' : 'exec', detail: 'unmapped-msys-path' });
        continue;
      }
      resolved = resolveCommandTarget(rawPath, options.policy, item.baseCwd);
    }
    const key = canonicalScriptKey(resolved, platform);
    if (key === '') {
      failures.push({ code: SCRIPT_FAILURE_CODES.UNREADABLE, path: resolved, via: item.via === 'import' ? 'import' : 'exec', detail: 'invalid-local-path' });
      continue;
    }
    if (visited.has(key)) continue;
    const viaImport = item.via === 'import';
    if (!viaImport && item.depth > options.maxDepth) {
      failures.push({ code: SCRIPT_FAILURE_CODES.DEPTH_EXCEEDED, path: resolved, depth: item.depth });
      continue;
    }
    if (viaImport ? staticFiles >= maxStaticFiles : files >= options.maxFiles) {
      failures.push(viaImport
        ? { code: SCRIPT_FAILURE_CODES.STATIC_FILES_EXCEEDED, path: resolved, files: staticFiles }
        : { code: SCRIPT_FAILURE_CODES.FILES_EXCEEDED, path: resolved, files });
      continue;
    }
    visited.add(key);
    if (viaImport) staticFiles += 1;
    else files += 1;
    depth = Math.max(depth, item.depth);

    const timelineContext = item.timelineContext;
    const timeline = timelineContext === undefined ? options.inlineWrites ?? null : timelineFor(timelineContext);
    const read = readScriptAtExecution(fs, resolved, item, timeline, { maxBytes: options.maxBytes });
    if (read.ok !== true) {
      failures.push({ code: read.code, path: resolved, size: read.size ?? null, via: viaImport ? 'import' : 'exec', detail: read.detail ?? read.code });
      continue;
    }
    if (bytes + read.bytes > maxTotalBytes) {
      failures.push({ code: SCRIPT_FAILURE_CODES.TOTAL_BYTES_EXCEEDED, path: resolved, via: viaImport ? 'import' : 'exec', size: bytes + read.bytes, detail: 'script-total-bytes-exceeded' });
      break;
    }
    bytes += read.bytes;
    // 语言标签原样使用：`scanText` 自己会校验 hint（node/python/powershell/posix/cmd），
    // 这里若过一道 shell 归一，Python 脚本正文会被按 shell 扫，`shutil.rmtree` 当场漏掉。
    const lang = typeof item.lang === 'string' && item.lang.length > 0
      ? item.lang
      : (languageOfScriptPath(resolved) ?? 'posix');
    let summary;
    const sha256 = createHash('sha256').update(Buffer.from(read.text, 'utf8')).digest('hex');
    const cacheKey = `${sha256}:${lang}:${SCRIPT_SCAN_CACHE_VERSION}`;
    const cached = cacheEnabled ? scriptScanCache.get(cacheKey) : undefined;
    if (cached !== undefined) {
      hotScans += 1;
      scriptScanCache.delete(cacheKey);
      scriptScanCache.set(cacheKey, cached);
      summary = cached;
    } else {
      const scanStarted = Date.now();
      try {
        summary = scanText(read.text, { lang, now: options.now });
      } catch (error) {
        failures.push({ code: SCRIPT_FAILURE_CODES.UNREADABLE, path: resolved, detail: asString(error?.message ?? error) });
        continue;
      } finally {
        scanMs += Date.now() - scanStarted;
      }
      coldScans += 1;
      if (cacheEnabled && summary.overBudget !== true && summary.truncated !== true) {
        scriptScanCache.set(cacheKey, { ...summary, stats: { ...summary.stats, elapsedMs: 0 } });
        while (scriptScanCache.size > cacheLimit) scriptScanCache.delete(scriptScanCache.keys().next().value);
      }
    }
    if (!deadlineExceeded && now() - startedAt >= scanDeadlineMs) {
      deadlineExceeded = true;
      failures.push({ code: SCRIPT_FAILURE_CODES.DEADLINE_EXCEEDED, path: resolved, detail: 'script-scan-deadline-exceeded' });
    }
    if (summary.overBudget === true || summary.truncated === true) {
      failures.push({
        code: SCRIPT_FAILURE_CODES.UNREADABLE,
        path: resolved,
        via: viaImport ? 'import' : 'exec',
        detail: summary.truncated === true ? 'script-scan-truncated' : 'script-scan-over-budget',
      });
    }
    const trusted = isTrustedWorkspaceScriptPath(resolved, trustedScripts, options.policy);
    if (trusted) {
      for (const finding of summary.findings) trustedFindings.add(finding);
    }
    findings.push(...summary.findings);
    processTargets.push(...summary.processTargets);
    const via = viaImport ? 'import' : (item.via ?? 'exec');
    members.push({
      path: resolved,
      canonicalKey: key,
      lang,
      bytes: read.bytes,
      sha256,
      via,
      depth: item.depth,
      source: read.source ?? 'filesystem',
    });
    scanned.push({ path: resolved, bytes: read.bytes, depth: item.depth, lang, findings: summary.findings.length, ...(trusted ? { trusted: true } : {}) });
    const nestedCwd = pathApi(options.policy.platform).dirname(resolved);
    const nestedMap = statementCwdByLine(read.text, lang);
    const nestedSeeds = scriptSeedsOf(summary, read.text, lang, nestedMap, {
      followStaticImports: options.followStaticImports !== false,
      timelineCwd: nestedCwd,
    }).map((seed) => ({
      ...seed, depth: seed.via === 'import' ? item.depth : item.depth + 1,
      baseCwd: seed.baseCwd ?? nestedCwd,
      timelineAncestors: [...(Array.isArray(item.timelineAncestors) ? item.timelineAncestors : []), {
        timeline, executionPoint: item.executionPoint, cwd: timelineContext?.cwd ?? item.baseCwd ?? options.policy.workspaceRoot,
      }],
    }));
    registerContexts(nestedSeeds);
    // 静态 import 是同进程模块图：不加执行深度（与 HostSafe 一致，模块层级本身不构成执行边）。
    queue.push(...nestedSeeds);
  }

  return {
    findings,
    processTargets,
    failures,
    scanned,
    members,
    complete: failures.length === 0,
    trustedFindings,
    stats: { files, staticFiles, bytes, depth, coldScans, hotScans, scanMs },
  };
}
