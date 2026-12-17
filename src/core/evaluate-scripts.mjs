// src/core/evaluate-scripts.mjs — evaluate 侧脚本闭包适配与失败翻译。
// 闭包发现、路径识别、预算与扫描均委托给 script-closure.mjs；本模块只把结果接入四态裁决累积器。
// 普通缺失降噪只在本层做：闭包给出的 script-missing 只是候选，放行前必须用同一份 fsApi 再 stat 一次。

import { statSync as nodeStatSync } from 'node:fs';
import {
  collectScriptClosure,
  SCRIPT_FAILURE_CODES,
  resolveCommandTarget,
  scriptSeedsOf,
  statementCwdByLine,
  normalizeTrustedWorkspaceScripts,
} from './script-closure.mjs';
import { createInlineScriptWrites } from './inline-script-writes.mjs';
import { interpreterProfileOf, resolveInterpreterName } from './interpreters.mjs';
import { createFinding } from './scan/index.mjs';

const BENIGN_MISSING_REASON = 'script-missing-benign';

/**
 * 单个、字面量、显式带根的脚本调用：`<解释器>? <带根路径>`。
 * 这不是第二份 shell 解析器：后台、子 shell、管道、重定向、命令串联和额外参数都匹配不上，维持拒绝。
 * 路径必须自己以 `./`、`../`、`/` 或盘符根开头；裸名留给 PATH 搜索，不在这里放行。
 * **只能有一个 token**（解释器可选）——所以「解释器名单」不再写成正则里的备选分支，而是先用
 * `interpreters.mjs` 的 `resolveInterpreterName()` 判第一个 token，再用同一份判据拆路径（见 `plainRootedInvocationOf`）。
 * 旧实现在这里硬写了一份解释器名单（`python(?:3)?|python3\.\d+|node|…`），它和扫描器那份是对不上号的
 * 第二份事实源：扫描器认 `nodejs`/`py`/`bun`…，这里一个都没收，于是同一条命令「闭包里被审了」
 * 却「不算良性缺失」，两种行为各按各的名单走。
 */
const ROOTED_PATH_ONLY = /^(?:\.{1,2}[\\/]|[\\/]|[A-Za-z]:[\\/])[A-Za-z0-9._\\/-]+$/;

/**
 * 把一个「解释器? + 带根路径」的文法视图拆成 `{ interpreter, path }`；不像这个形状返回 `null`。
 * - 单 token：整句就是脚本路径（`./build.sh` 直接执行）⇒ `interpreter = null`；
 * - 两 token：第一个必须是 `interpreters.mjs` 认识的解释器（含版本化别名），否则返回 `null`（维持拒绝）。
 * @param {string} text
 * @returns {{interpreter: string|null, path: string}|null}
 */
function plainRootedInvocationOf(text) {
  const words = text.split(/\s+/).filter((word) => word.length > 0);
  if (words.length === 1) return ROOTED_PATH_ONLY.test(words[0]) ? { interpreter: null, path: words[0] } : null;
  if (words.length !== 2) return null;
  const interpreter = resolveInterpreterName(words[0]);
  if (interpreter === null) return null;
  // §3.5 资格闸：认得这个解释器**不等于**能走良性缺失放行。判据只有一处——档案上的
  // `benignMissingEligible === true`（`interpreters.mjs` 的 `INTERPRETER_PROFILES`，缺省即无资格）。
  // 版本化别名按族档案继承（`python3.14` → `python3` 有资格；`python2.7` → `python2` 无资格）。
  // 没有这道闸，`nodejs`/`py`/`python2`/`bun`/`tsx`/`ts-node`/`perl`/`ruby`/`php` 会从
  // 主线上一致的 `deny script-unreadable` 静默变成放行——那是扩大放行面，不得随重构搭车。
  const profile = interpreterProfileOf(interpreter);
  if (profile?.benignMissingEligible !== true) return null;
  return ROOTED_PATH_ONLY.test(words[1]) ? { interpreter, path: words[1] } : null;
}

function fsCapabilityInjected(api) {
  return api !== null && typeof api === 'object' && !Array.isArray(api) && Object.keys(api).length > 0;
}

/**
 * 独立存在性正证。`readFile` 的 ENOENT 不能单独放行。
 * - `missing`：这一次 stat/statSync 自己报了 ENOENT 或 ENOTDIR
 * - `exists`：stat 成功（指向文件或目录都算在场）
 * - `unavailable`：注入了 fsApi，但没有可用的同步 stat/statSync；禁止改去问真实 fs
 * - `error`：EACCES / EIO / 其它错误，或者拿到的不是同步结果
 * 只有完全没注入 fsApi（缺省或空对象）时才用 `node:fs` 的 statSync。
 */
function existenceEvidenceOf(ctx, targetPath) {
  if (typeof targetPath !== 'string' || targetPath.length === 0) return 'unavailable';
  const api = ctx?.fsApi;
  const injected = fsCapabilityInjected(api);
  const probe = typeof api?.stat === 'function'
    ? api.stat
    : typeof api?.statSync === 'function'
      ? api.statSync
      : injected
        ? null
        : nodeStatSync;
  if (probe === null) return 'unavailable';
  let outcome;
  try {
    outcome = probe(targetPath);
  } catch (error) {
    const code = error?.code;
    return code === 'ENOENT' || code === 'ENOTDIR' ? 'missing' : 'error';
  }
  if (outcome !== null && typeof outcome === 'object' && typeof outcome.then === 'function') return 'unavailable';
  return 'exists';
}

function eligibleBenignMissing({ text, seed, failure, closure, ctx, acc }) {
  if (ctx.mode !== 'balanced') return false;
  if (failure.code !== SCRIPT_FAILURE_CODES.MISSING || failure.detail !== SCRIPT_FAILURE_CODES.MISSING) return false;
  if (failure.via === 'import') return false;
  if (seed === undefined || seed.via === 'import' || typeof seed.path !== 'string') return false;
  const commandText = typeof text === 'string' ? text.trim() : '';
  if (commandText.length === 0 || /[\n\r;&|<>()`]/.test(commandText)) return false;
  const invocation = plainRootedInvocationOf(commandText);
  if (invocation === null || invocation.path !== seed.path) return false;
  if (!/[\\/]/.test(seed.path) || /^(?:data:|\\\\|\/\/)/i.test(seed.path)) return false;
  if (closure.failures.length !== 1 || closure.findings.length !== 0 || acc.candidates.length !== 0) return false;
  if (acc.findings.some((finding) => finding.severity !== 'low')) return false;
  try {
    const resolved = resolveCommandTarget(seed.path, ctx.policy, seed.baseCwd ?? ctx.cwd ?? null);
    if (typeof resolved !== 'string' || resolved.length === 0 || resolved !== failure.path) return false;
  } catch {
    return false;
  }
  // stat 正证接线在这一行。不调用，或调用了却不认返回值，负控①②③都会放行变红。
  return existenceEvidenceOf(ctx, failure.path) === 'missing';
}

/**
 * 收集命令的脚本闭包，将 finding / target / failure 翻译接入 evaluate 累积器。
 * 闭包事实与词法解析始终来自 script-closure.mjs，本适配层不复制扫描规则。
 */
export function evaluateScripts({ text, lang, scan, ctx, acc, raise, addTarget, reasons, isTrustedWorkspaceScriptFinding }) {
  const cwdByLine = statementCwdByLine(text, lang);
  const seeds = scriptSeedsOf(scan, text, lang, cwdByLine, { followStaticImports: ctx.followStaticImports })
    .map((seed) => ({ ...seed, baseCwd: seed.baseCwd ?? ctx.cwd ?? null }));
  const trustedScripts = normalizeTrustedWorkspaceScripts(ctx.trustedWorkspaceScripts, ctx.policy);
  const closure = collectScriptClosure(seeds, {
    inlineWrites: createInlineScriptWrites(text, { lang, cwd: ctx.cwd ?? null, platform: ctx.policy.platform, resolve: (path, cwd) => resolveCommandTarget(path, ctx.policy, cwd) }),
    policy: ctx.policy,
    fsApi: ctx.fsApi,
    now: ctx.now,
    maxBytes: ctx.limits.maxBytes,
    maxDepth: ctx.limits.maxDepth,
    maxFiles: ctx.limits.maxFiles,
    maxStaticFiles: ctx.limits.maxStaticFiles,
    trustedScripts,
    followStaticImports: ctx.followStaticImports,
  });
  for (const finding of closure.findings) {
    if (isTrustedWorkspaceScriptFinding(finding, closure.trustedFindings)) {
      acc.findings.push(createFinding({
        ...finding,
        severity: 'low',
        dynamic: false,
        meta: { ...(finding.meta ?? {}), trustedWorkspaceScript: true, originalSeverity: finding.severity },
      }));
    } else {
      acc.findings.push(finding);
    }
  }
  acc.scriptStats = { ...closure.stats };
  for (const scanned of closure.scanned) {
    addTarget(acc, { path: scanned.path, role: 'script', bytes: scanned.bytes, depth: scanned.depth, findings: scanned.findings });
  }
  // ESM 静态模块图「没审完」：模块数超上限，或经 import 读到的单个模块超字节预算。合并成一条送审
  // （`ask`，与 HostSafe `closure-too-many` / `script-too-large` 的 review 同档），不放行也不硬拒。
  // 执行边（另起解释器跑脚本）的同类超限仍按 SCRIPT_BUDGET 拒绝，口径不放宽。
  const isStaticBudget = (failure) => failure.code === SCRIPT_FAILURE_CODES.STATIC_FILES_EXCEEDED
    || (failure.via === 'import' && failure.code === SCRIPT_FAILURE_CODES.TOO_LARGE);
  const staticOverflow = closure.failures.filter(isStaticBudget);
  if (staticOverflow.length > 0) {
    const paths = [...new Set(staticOverflow.map((failure) => failure.path))];
    const tooLarge = staticOverflow.filter((failure) => failure.code === SCRIPT_FAILURE_CODES.TOO_LARGE).length;
    const overflow = staticOverflow.length - tooLarge;
    raise(acc, 'ask', reasons.SCRIPT_STATIC_BUDGET, {
      message: `ESM 静态 import 模块图没有审完：${overflow > 0 ? `超过上限 ${ctx.limits.maxStaticFiles} 个模块` : ''}${overflow > 0 && tooLarge > 0 ? '，且' : ''}${tooLarge > 0 ? `${tooLarge} 个模块超过单文件字节预算 ${ctx.limits.maxBytes}` : ''}，共 ${paths.length} 个模块没有做静态分析。`,
      detail: `${paths.slice(0, 5).join('；')}${paths.length > 5 ? `；…共 ${paths.length} 个` : ''}`,
      hints: ['确认这条命令确实需要加载这么多 / 这么大的本地模块；或直接运行更小的入口文件，让守卫能读完整个模块图。'],
    });
  }
  for (const failure of closure.failures) {
    if (isStaticBudget(failure)) continue;
    const matchingSeed = seeds.find((seed) => {
      try {
        return resolveCommandTarget(seed.path, ctx.policy, seed.baseCwd ?? ctx.cwd ?? null) === failure.path;
      } catch {
        return false;
      }
    });
    if (eligibleBenignMissing({ text, seed: matchingSeed, failure, closure, ctx, acc })) {
      raise(acc, 'allow', BENIGN_MISSING_REASON, {
        message: '命令要执行的本地脚本经 stat 复证不存在，没有可审正文，按普通缺失放行。',
        detail: `${failure.code}:${failure.path}`,
        hints: ['确认目标路径拼写正确；需要执行脚本时先创建文件。'],
      });
      continue;
    }
    // 内联正文用非字面量加载本地模块：与 `node $X` 同一出口（DYNAMIC_TARGET），不另立裁决。
    if (failure.code === SCRIPT_FAILURE_CODES.DYNAMIC_TARGET) {
      raise(acc, 'deny', reasons.DYNAMIC_TARGET, {
        message: `内联代码要加载的本地模块由表达式决定（静态不可见）：\`${failure.path}\``,
        detail: `${failure.code}:${failure.path}`,
        hints: ['把要加载的文件写成字面量路径（`import(\'./x.mjs\')`），或直接 `node <文件>`，让守卫能在执行前重读全文。'],
      });
      continue;
    }
    // 三类「没审完」共用一个原因码 SCRIPT_BUDGET：文件数 / 深度 / 单文件字节都超了预算；
    // 只有「读不到」才是 SCRIPT_UNREADABLE（那说明命令要执行的脚本根本不在场）。
    const exceeded = failure.code === SCRIPT_FAILURE_CODES.FILES_EXCEEDED
      || failure.code === SCRIPT_FAILURE_CODES.DEPTH_EXCEEDED
      || failure.code === SCRIPT_FAILURE_CODES.TOO_LARGE;
    const message = failure.code === SCRIPT_FAILURE_CODES.FILES_EXCEEDED
      ? `本地脚本闭包超过文件数上限 ${ctx.limits.maxFiles}，剩余脚本没有做静态分析。`
      : failure.code === SCRIPT_FAILURE_CODES.DEPTH_EXCEEDED
        ? `本地脚本闭包递归深度超过上限 ${ctx.limits.maxDepth}，更深的执行体没有做静态分析。`
        : failure.code === SCRIPT_FAILURE_CODES.TOO_LARGE
          ? `本地脚本超过单文件字节预算 ${ctx.limits.maxBytes}，正文没有做完整静态分析：${failure.path}`
          : `命令要执行的本地脚本读不到：${failure.path}`;
    raise(acc, 'deny', exceeded ? reasons.SCRIPT_BUDGET : reasons.SCRIPT_UNREADABLE, {
      message,
      detail: `${failure.code}:${failure.path}`,
      hints: [exceeded
        ? '把脚本拆小、减少相互调用层数；不要用「层层套娃 / 超大脚本」把危险动作藏到扫描预算之外。'
        : '把脚本放进当前工作区并确认路径正确，再重试；不要执行一个无法审阅的脚本。'],
    });
  }
  return { closure, cwdByLine };
}
