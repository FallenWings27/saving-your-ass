// src/core/hostsafe-compat.mjs — HostSafe 三态口径 ↔ Saving Your Ass 四态裁决的**同核适配桥**（零第三方运行依赖）。
//
// 定位：给宿主 `tools/pre-execute` 与 `hostsafe_check` 提供「HostSafe 对外形状」的输出，内部
// **100% 调用本仓权威实现**（evaluate / policy / process-guard / redact / scan）。本文件不复制任何
// 一条风险规则：没有命令切分、没有危险词表、没有禁区目录、没有脱敏正则——那些都只在权威实现里有一份。
//
// ═══ 对外形状（与 HostSafe 一致，供下游 Pin / 批复复用）═══
//   { action: 'allow'|'deny'|'review',
//     subjects: [{ kind, path, lang, sha256, closure, closure_key, issues, notes }],
//     guardianVerdict: <evaluate.mjs 的四态原文，已脱敏> }
//
// ═══ 四态 → 三态（单调：只升不降）═══
//   deny        → deny    硬拒，审批也解不开（系统/家目录/DSH 命脉/自动变量污染/编码命令/动态删除目标…）
//   ask         → review  送审（越界非红线、脚本内需人工复核项）
//   soft-delete → `options.workspaceDeleteAction`（allow | review | deny，缺省 allow——对齐 HostSafe
//                 工作区内字面量清理的 inside-allow 放行语义；要送审就显式传 'review'）
//   allow       → allow
//   未知 action → deny    fail-closed：不认识的档位绝不当成放行
//
// ═══ 闭包绑定（与 HostSafe `closureKeyOf` 语义一致）═══
//   脚本主体与它读到的子脚本/静态引用一起绑定：`computeClosureKey` 把 authority closure 的
//   `canonicalKey + sha256` 全量排序后哈希；任一成员改 1 字节 ⇒ 闭包键必变。兼容桥只消费 verdict 的
//   `executionClosure`，不重新读盘、不另建集合。不完整闭包不产键并至少送审；单文件完整闭包维持旧版
//   `closure_key=null` 行为，主体键仍退回根文件哈希。
//
// ═══ 归因粒度（明确写出来，避免下游误读）═══
//   `evaluate.mjs` 一次裁决只给「命令 + 全部脚本」一个总档位，不按脚本分别给档位。故本条命令读到的
//   脚本集合作为一份整闭包，同时挂在命令主体与每个脚本主体上；只有当次裁决读到的脚本里确实有发现
//   （`findings > 0`）时，才把同一个 issue 也挂到该脚本主体上——宁可多绑（更严格），不假装能精确归因。
//
// ═══ 不覆盖的面（留给宿主集成时显式接线，别在这里兜）═══
//   原生文件工具（read / write / edit）不在本桥内：它的判定面是 `evaluate.mjs` 的 `evaluateFileOp`，
//   入参是文件路径而不是命令行文本。宿主 `tools/pre-execute` 必须按工具类型分别调用，不要用本桥代跑。

import { createHash } from 'node:crypto';
import { readFileSync, statSync } from 'node:fs';

import { createEvaluator, shellLangOfTool } from './evaluate.mjs';
import { createPolicy, normalizePath } from './policy.mjs';
import { redactObject } from './redact.mjs';
import { languageOfScriptPath } from './scan/index.mjs';

// 权威原样重导出：下游只需认这一个入口，避免各处各自 import 一份判定原语。
export { redactObject, redactText } from './redact.mjs';
export { createProcessGuard, isDshBackendCommandLine } from './process-guard.mjs';

/** HostSafe 三态集合（顺序即展示顺序；优先级见 `HOSTSAFE_ACTION_RANK`）。 */
export const HOSTSAFE_ACTIONS = Object.freeze(['allow', 'review', 'deny']);

/** 三态优先级：数值越大越严格，折叠时只取最大者（单调，不可降级）。 */
export const HOSTSAFE_ACTION_RANK = Object.freeze({ allow: 0, review: 1, deny: 2 });

/** 工作区内字面量清理的缺省处置（对齐 HostSafe `inside-allow`）。 */
export const DEFAULT_WORKSPACE_DELETE_ACTION = 'allow';

/** 稳定原因码（下游按它断言，不要用 `detail` 文案匹配——文案会改，码不会）。 */
export const COMPAT_REASONS = Object.freeze({
  INVALID_DELETE_ACTION: 'invalid-workspace-delete-action',
  ANALYZER_ERROR: 'extra-analyzer-error',
  ANALYZER_UNKNOWN: 'extra-analyzer-unreadable',
  OBSERVE_MODE: 'observe-mode-not-enforced',
  SCRIPT_MEMBER: 'closure-member',
  SCAN_OVER_BUDGET: 'scan-over-budget',
});

/** policy 缓存上限（同一进程里宿主可能轮换多个工作区）。 */
const MAX_POLICY_CACHE = 32;

/** 会影响 `createPolicy` 结论的入参（只有这些键变化才需要重建 policy）。 */
const POLICY_KEYS = Object.freeze([
  'platform', 'env', 'home', 'tmp', 'workspaceRoot', 'allowRoots', 'protectedRoots',
  'systemRoots', 'homeRoots', 'personalRoots', 'dshCorePaths', 'cacheRoots', 'dshHome',
]);

/** `evaluate.mjs` 四态 → HostSafe 三态（`soft-delete` 单独按兼容选项处理，不在表里）。 */
const BASE_VERDICT_MAP = Object.freeze({ allow: 'allow', ask: 'review', deny: 'deny' });

/** 扩展分析器允许返回的动作名：四态与三态都收（`soft-delete` 按「需人工确认」处理）。 */
const ANALYZER_ACTIONS = Object.freeze({
  allow: 'allow',
  review: 'review',
  deny: 'deny',
  ask: 'review',
  'soft-delete': 'review',
});

/** 扫描语言族（`evaluate.mjs` 的 `lang` 入参闭集）。 */
const SHELL_LANGS = Object.freeze(['posix', 'powershell', 'cmd']);

// ── 1. 小工具 ────────────────────────────────────────

function asString(value) {
  if (typeof value === 'string') return value;
  return value === null || value === undefined ? '' : String(value);
}

function asArray(value) {
  return Array.isArray(value) ? value : [];
}

function errorOf(message, code) {
  const error = new Error(message);
  error.code = code;
  return error;
}

function byteLengthOf(value) {
  if (Buffer.isBuffer(value)) return value.length;
  return Buffer.byteLength(asString(value), 'utf8');
}

/** sha256（string 走 utf8 字节，Buffer 走原始字节；两者对同一份文本结果相同）。 */
export function sha256Hex(value) {
  const hash = createHash('sha256');
  if (Buffer.isBuffer(value)) hash.update(value);
  else hash.update(asString(value), 'utf8');
  return hash.digest('hex');
}

/** 三态归一：不是三态之一返回 `null`（未知档位由调用方 fail-closed）。 */
export function normalizeHostSafeAction(value) {
  const text = asString(value).trim().toLowerCase();
  return HOSTSAFE_ACTIONS.includes(text) ? text : null;
}

/**
 * 单调抬升：只允许把结论改得更严格，低档永远不能推翻高档。
 *
 * 这是本文件全部「加严」路径的唯一实现（`extraAnalyzers`、脚本发现归因都走它）。
 * 未知档位按 `-1` 参与比较：既不能抬升，也不会被误当成 allow 去降级。
 */
export function escalateHostSafeAction(current, next) {
  const currentRank = HOSTSAFE_ACTION_RANK[current] ?? -1;
  const nextRank = HOSTSAFE_ACTION_RANK[next] ?? -1;
  return nextRank > currentRank ? next : current;
}

// ── 2. 四态 → 三态 ────────────────────────────────────────

/** `workspaceDeleteAction` 归一：未知值 fail-closed 成 `review`（宁可送审，不静默放行）。 */
function normalizeWorkspaceDeleteAction(value) {
  if (value === undefined || value === null) return DEFAULT_WORKSPACE_DELETE_ACTION;
  return normalizeHostSafeAction(value) ?? 'review';
}

/** 基础映射（不含扩展分析器）：四态 → 三态。 */
function baseActionOf(verdict, workspaceDeleteAction) {
  const action = asString(verdict?.action).trim().toLowerCase();
  if (action === 'soft-delete') return normalizeWorkspaceDeleteAction(workspaceDeleteAction);
  return BASE_VERDICT_MAP[action] ?? 'deny';
}

/** 扩展分析器归一：既接受函数，也接受 `{ name, analyze }`。 */
function normalizeAnalyzers(list) {
  const out = [];
  for (const entry of asArray(list)) {
    if (typeof entry === 'function') {
      out.push({ name: entry.name || `analyzer-${out.length + 1}`, analyze: entry });
    } else if (entry !== null && typeof entry === 'object' && typeof entry.analyze === 'function') {
      out.push({ name: asString(entry.name) || `analyzer-${out.length + 1}`, analyze: entry.analyze.bind(entry) });
    }
  }
  return out;
}

/**
 * 解释一个扩展分析器的返回值。
 *
 * 契约：返回 `'allow'|'review'|'deny'`（也收四态的 `ask` / `soft-delete`，按送审处理）、
 * `{ action }` / `{ verdict }`，或 evaluate 风格的 findings 数组（有内容即视为送审信号）。
 * 返回 `{ action: null }` = 无意见；**无法解释的值一律折成 `review`**（fail-closed，绝不把看不懂
 * 当成批准），并置 `unknown` 供上层留一条审计说明。
 */
function analyzerActionOf(output) {
  if (output === null || output === undefined) return { action: null, unknown: false };
  if (typeof output === 'string') {
    const text = output.trim().toLowerCase();
    if (text.length === 0) return { action: null, unknown: false };
    const mapped = ANALYZER_ACTIONS[text];
    return mapped === undefined ? { action: 'review', unknown: true } : { action: mapped, unknown: false };
  }
  if (typeof output === 'object') {
    if (Array.isArray(output)) {
      return output.length > 0 ? { action: 'review', unknown: false } : { action: null, unknown: false };
    }
    const raw = asString(output.action ?? output.verdict).trim().toLowerCase();
    if (raw.length === 0) {
      return asArray(output.findings).length > 0
        ? { action: 'review', unknown: false }
        : { action: null, unknown: false };
    }
    const mapped = ANALYZER_ACTIONS[raw];
    return mapped === undefined ? { action: 'review', unknown: true } : { action: mapped, unknown: false };
  }
  return { action: 'review', unknown: true };
}

/**
 * 跑扩展分析器（宿主专属规则：production-install / asset-grant 这一类）。
 *
 * 单调性由 `escalateHostSafeAction` 保证：分析器只能加严，返回 `'allow'` 无法推翻已经出现的 `deny`。
 * 抛错不许静默：折成一条 `extra-analyzer-error` 说明并至少升格到 `review`。
 *
 * @returns {{action: 'allow'|'review'|'deny'|null, notes: object[]}}
 */
function runExtraAnalyzers(analyzers, context) {
  const notes = [];
  let action = null;
  for (const analyzer of normalizeAnalyzers(analyzers)) {
    let output;
    try {
      output = analyzer.analyze(context);
    } catch (error) {
      action = escalateHostSafeAction(action ?? 'allow', 'review');
      notes.push({
        code: COMPAT_REASONS.ANALYZER_ERROR,
        detail: `扩展分析器 ${analyzer.name} 抛错：${asString(error?.message ?? error)}（结论不可核实，按 fail-closed 至少送审）`,
      });
      continue;
    }
    const judged = analyzerActionOf(output);
    if (judged.unknown) {
      notes.push({
        code: COMPAT_REASONS.ANALYZER_UNKNOWN,
        detail: `扩展分析器 ${analyzer.name} 返回了无法解释的动作，按 fail-closed 送审`,
      });
    }
    if (judged.action === null) continue;
    action = escalateHostSafeAction(action ?? 'allow', judged.action);
  }
  return { action, notes };
}

/**
 * 四态裁决 → HostSafe 三态。
 *
 * @param {{action?: string}} verdict `evaluate.mjs` 的裁决结果
 * @param {object} [options]
 * @param {'allow'|'review'|'deny'} [options.workspaceDeleteAction] `soft-delete` 的处置（缺省 `allow`）
 * @param {Function[]} [options.extraAnalyzers] 宿主专属加严口（只升不降；抛错至少 `review`）
 * @returns {'allow'|'review'|'deny'}
 */
export function mapVerdictToHostSafe(verdict, options = {}) {
  const opts = options ?? {};
  let action = baseActionOf(verdict, opts.workspaceDeleteAction);
  const extra = runExtraAnalyzers(opts.extraAnalyzers, {
    kind: 'command',
    command: opts.command ?? null,
    lang: opts.lang ?? null,
    cwd: opts.cwd ?? null,
    toolName: opts.toolName ?? null,
    verdict: verdict ?? null,
    policy: opts.policy ?? null,
  });
  if (extra.action !== null) action = escalateHostSafeAction(action, extra.action);
  return action;
}

// ── 3. 闭包键与主体键（与 HostSafe closureKeyOf / subjectKey 语义一致）────────────────────

/**
 * 闭包键：把 authority 提供的「canonicalKey + 文件 sha256」排序后一起哈希。
 *
 * 为什么不能只用根文件哈希：批复批的是「这一次执行会碰到的全部代码」，脚本调脚本时真正干活的往往是
 * 子件；子件改一个字节而根文件纹丝不动，只看根哈希就会放行一份没人看过的代码。
 * 为什么排序：让键与遍历顺序无关（同一棵树换个扫描顺序，键必须一样）。
 *
 * 空集合或任一成员不可认证时返回 `null`——绝不用一个「看起来权威」的键掩盖「有一份没读到」。
 *
 * @param {{members: object[], complete: boolean}|object[]} closure
 * @param {string} [platform] 保留的兼容参数（canonicalKey 已由权威闭包规范化）
 * @returns {string|null}
 */
export function computeClosureKey(closure, platform = process.platform) {
  if (closure?.complete === false) return null;
  const list = Array.isArray(closure) ? closure : asArray(closure?.members);
  if (list.length === 0) return null;
  const parts = [];
  for (const item of list) {
    const key = asString(item?.canonicalKey).trim();
    const sha = asString(item?.sha256).trim().toLowerCase();
    if (key.length === 0 || sha.length === 0) return null;
    parts.push(`${key}:${sha}`);
  }
  parts.sort();
  return sha256Hex(parts.join('\n'));
}

/** 主体上已绑定的闭包键（兼容 `closure_key` 与 `closureKey` 两种字段名）。 */
function closureKeyBoundTo(subject) {
  const raw = subject?.closure_key ?? subject?.closureKey;
  const text = asString(raw).trim();
  return text.length > 0 ? text : null;
}

/**
 * 主体的稳定键。脚本主体带闭包键时按闭包，否则退回根文件哈希；命令主体携带闭包键时并进键
 * （`command:<sha>:<closure_key>`），否则逐位不变（`command:<sha>`）。
 *
 * @param {object} subject
 * @param {string} [platform]
 * @returns {string}
 */
export function computeSubjectKey(subject, platform = process.platform) {
  if (subject?.closure_complete === false) return null;
  const sha = asString(subject?.sha256).trim();
  const bound = closureKeyBoundTo(subject);
  if (asString(subject?.kind).trim() === 'script') {
    const path = asString(subject?.path).trim();
    const pathKey = path.length > 0 ? normalizePath(path, { platform }) : '';
    return `script:${pathKey}:${bound ?? sha}`;
  }
  return bound === null ? `command:${sha}` : `command:${sha}:${bound}`;
}

// ── 4. 读脚本适配（readScript / fsApi 注入 + 读取面记录）────────────────────────

/** 把 `readScript` 的返回值折成 `{ content, tooLarge, size }`（字符串/Buffer 直接当正文）。 */
function normalizeScriptRead(result, path) {
  if (result === null || result === undefined) throw errorOf(`读不到脚本：${path}`, 'ENOENT');
  if (typeof result === 'string' || Buffer.isBuffer(result)) {
    return { content: result, tooLarge: false, size: byteLengthOf(result) };
  }
  const content = result.content;
  const size = Number.isFinite(result.size) ? result.size : byteLengthOf(content);
  return { content, tooLarge: result.tooLarge === true, size };
}

/**
 * 基础读能力：`fsApi` 优先，其次 HostSafe 风格的 `readScript`，最后才落到本地 `node:fs`。
 *
 * `readScript` 的契约（与 HostSafe 一致）：返回 `{ content, tooLarge, size }`，读不到就抛带 `code`
 * 的错误（`ENOENT` 必须原样保留，`evaluate.mjs` 按它区分「脚本不存在」与「读不到」）。
 */
function createScriptReaders(request) {
  const fsApi = request.fsApi ?? {};
  const readScript = typeof request.readScript === 'function' ? request.readScript : null;
  const read = typeof fsApi.readFile === 'function' ? (path) => fsApi.readFile(path)
    : typeof fsApi.readFileSync === 'function' ? (path) => fsApi.readFileSync(path)
      : readScript !== null ? (path) => {
        const scriptRead = normalizeScriptRead(readScript(path), path);
        if (scriptRead.tooLarge) throw errorOf(`脚本超过单文件预算，未读入：${path}`, 'EFBIG');
        return scriptRead.content;
      } : (path) => readFileSync(path);
  const stat = typeof fsApi.stat === 'function' ? (path) => fsApi.stat(path)
    : typeof fsApi.statSync === 'function' ? (path) => fsApi.statSync(path)
      : readScript !== null ? (path) => {
        const scriptRead = normalizeScriptRead(readScript(path), path);
        return { size: scriptRead.tooLarge ? Number.MAX_SAFE_INTEGER : scriptRead.size, isFile: () => true };
      } : (path) => statSync(path);
  return { read, stat };
}

/**
 * 为 evaluator 装配兼容读接口，不记录文件内容或重建成员集合。
 *
 * 闭包发现、执行字节和哈希统一由 `evaluate.mjs` 的两步文件中介产出；这里仅保留注入 reader 适配。
 */
function scriptFsApi(request) {
  const base = createScriptReaders(request);
  return {
    stat: (path) => base.stat(path),
    readFile: (path) => base.read(path),
  };
}

// ── 5. policy / evaluator 装配 ────────────────────────────────────────

const POLICY_CACHE = new Map();

function policyInputsOf(source) {
  const out = {};
  for (const key of POLICY_KEYS) {
    if (source?.[key] !== undefined) out[key] = source[key];
  }
  return out;
}

/**
 * 取一份 policy（按入参签名缓存；带 `fsApi` 注入时不缓存，避免把某条命令的 fs 替身泄漏给下一条）。
 *
 * 必须把 `allowRoots` / `protectedRoots` / `dshHome` 一起交给 `createPolicy`：`createEvaluator` 在
 * 没有显式 policy 时只透传 workspaceRoot / home / env / platform / tmp，允许根与自定义保护根会被
 * 静默丢掉（表现为「允许根内的清理被误判成越界」）。
 */
function policyFor(source) {
  const inputs = { ...policyInputsOf(source), fsApi: source?.fsApi };
  const cacheable = inputs.fsApi === undefined;
  const signature = JSON.stringify(policyInputsOf(inputs));
  if (cacheable) {
    const cached = POLICY_CACHE.get(signature);
    if (cached !== undefined) return cached;
  }
  if (POLICY_CACHE.size >= MAX_POLICY_CACHE) POLICY_CACHE.clear();
  const policy = createPolicy(inputs);
  if (cacheable) POLICY_CACHE.set(signature, policy);
  return policy;
}

/** 命令语言：调用方显式给的最好，其次按 shell 工具名推导（工具名归一表只在 evaluate.mjs 有一份）。 */
function commandLangOf(request) {
  const explicit = asString(request.lang).trim().toLowerCase();
  if (SHELL_LANGS.includes(explicit)) return explicit;
  return shellLangOfTool(request.toolName) ?? 'posix';
}

// ── 6. subjects 装配 ────────────────────────────────────────

/** 一次裁决 → issue 列表（只有 deny / review 才产出；allow 不伪造证据）。 */
function issuesOfVerdict(action, verdict) {
  if (action === 'allow') return [];
  return [{
    severity: action === 'deny' ? 'deny' : 'review',
    code: asString(verdict?.reason) || 'guardian-verdict',
    detail: asString(verdict?.summary),
    hint: asString(verdict?.redirectHint),
  }];
}

/** 脚本主体上挂的 issue：只在该脚本确实有发现、且总档位不是 allow 时才挂（不假装精确归因）。 */
function issuesOfScriptTarget(action, verdict, target) {
  const found = Number(target?.findings ?? 0);
  return action !== 'allow' && found > 0 ? issuesOfVerdict(action, verdict) : [];
}

/** `evaluate.mjs` 的脚本 targets → 规范化路径索引（取深度与发现数）。 */
function scriptTargetIndex(verdict, platform) {
  const index = new Map();
  for (const target of asArray(verdict?.targets)) {
    if (asString(target?.role) !== 'script') continue;
    const pathKey = normalizePath(asString(target.path).trim(), { platform });
    if (pathKey.length === 0) continue;
    index.set(pathKey, target);
  }
  return index;
}

function subjectsOf(verdict, executionClosure, closureKey, context) {
  const { action, command, lang, platform } = context;
  const closure = asArray(executionClosure?.members);
  const complete = executionClosure?.complete !== false;
  const commandSubject = {
    kind: 'command',
    path: null,
    lang,
    sha256: sha256Hex(command),
    closure,
    closure_key: closureKey,
    closure_complete: complete,
    closure_failures: asArray(executionClosure?.failures),
    issues: issuesOfVerdict(action, verdict),
    notes: [],
  };
  if (asString(verdict?.mode) === 'observe' && asString(verdict?.originalAction) !== asString(verdict?.action)) {
    commandSubject.notes.push({
      code: COMPAT_REASONS.OBSERVE_MODE,
      detail: `observe 档只观测不拦：真实裁决 ${asString(verdict.originalAction)}（${asString(verdict.reason)}）`,
    });
  }
  if (verdict?.overBudget === true) {
    commandSubject.notes.push({ code: COMPAT_REASONS.SCAN_OVER_BUDGET, detail: '待审内容超出静态扫描预算，剩余部分没有做完整分析' });
  }
  const index = scriptTargetIndex(verdict, platform);
  const scriptSubjects = closure.map((entry) => {
    const target = index.get(normalizePath(entry.path, { platform }));
    const depth = Number.isFinite(target?.depth) ? target.depth : 0;
    return {
      kind: 'script',
      path: entry.path,
      lang: languageOfScriptPath(entry.path) ?? null,
      sha256: entry.sha256,
      closure,
      closure_key: closureKey,
      closure_complete: complete,
      closure_failures: asArray(executionClosure?.failures),
      issues: issuesOfScriptTarget(action, verdict, target),
      notes: [{
        code: COMPAT_REASONS.SCRIPT_MEMBER,
        detail: `第 ${depth} 层闭包成员（${entry.bytes} 字节，${Number(target?.findings ?? 0)} 条发现）`,
      }],
    };
  });
  return [commandSubject, ...scriptSubjects];
}

// ── 7. 入口 ────────────────────────────────────────

/**
 * 检查一条 shell 命令，按 HostSafe 形状返回（结果整份过 `redact.mjs`，sha256 与路径锚点保留）。
 *
 * @param {object} request
 * @param {string} request.command 命令行文本
 * @param {'posix'|'powershell'|'cmd'} [request.lang] 外层 shell（缺省按 toolName 推导，再缺省 posix）
 * @param {string} [request.toolName] shell 工具名（只用于推导语言族）
 * @param {string} [request.cwd] 执行时工作目录（相对目标按它解析）
 * @param {string|string[]} [request.allowRoots] 追加允许根
 * @param {string|string[]} [request.protectedRoots] 追加自定义保护根
 * @param {string} [request.workspaceRoot] 工作区根
 * @param {Record<string,string>} [request.env] 环境（参与 policy 推导）
 * @param {object} [request.fsApi] 读脚本/分类用的 fs 替身
 * @param {Function} [request.readScript] HostSafe 风格读脚本钩子
 * @param {Function[]} [request.extraAnalyzers] 宿主专属加严口（只升不降）
 * @param {'balanced'|'strict'|'observe'} [request.mode] 防护档位
 * @param {'allow'|'review'|'deny'} [request.workspaceDeleteAction] 工作区内删除的处置
 * @param {object} [request.processGuard] 已装配的进程守卫（测试注入夹具用）
 * @returns {{action: 'allow'|'review'|'deny', subjects: object[], guardianVerdict: object}}
 */
export function inspectHostSafeCommand(request = {}) {
  const req = request ?? {};
  const policy = policyFor(req);
  const platform = policy.platform;
  const evaluator = createEvaluator({
    policy,
    processGuard: req.processGuard,
    fsApi: scriptFsApi(req),
    mode: req.mode,
  });
  const command = asString(req.command);
  const lang = commandLangOf(req);
  const verdict = evaluator.evaluateCommand(command, { lang, cwd: req.cwd, mode: req.mode });
  const executionClosure = verdict?.executionClosure ?? {
    members: [], complete: false, failures: [{ code: 'execution-closure-missing', path: null }],
  };
  const closure = asArray(executionClosure.members);
  const closureKey = executionClosure.complete === true && closure.length > 1
    ? computeClosureKey(executionClosure, platform)
    : null;
  const extra = runExtraAnalyzers(req.extraAnalyzers, {
    kind: 'command',
    command,
    lang,
    cwd: req.cwd ?? null,
    toolName: req.toolName ?? null,
    verdict,
    policy,
  });
  let action = baseActionOf(verdict, req.workspaceDeleteAction);
  if (extra.action !== null) action = escalateHostSafeAction(action, extra.action);
  if (executionClosure.complete === false) action = escalateHostSafeAction(action, 'review');
  const subjects = subjectsOf(verdict, executionClosure, closureKey, { action, command, lang, platform });
  if (executionClosure.complete === false) {
    subjects[0].notes.push({
      code: 'execution-closure-incomplete',
      failures: asArray(executionClosure.failures),
      detail: '执行闭包不完整，无法生成稳定批准键，必须复核',
    });
  }
  if (extra.notes.length > 0) subjects[0].notes.push(...extra.notes);
  return redactObject({ action, subjects, guardianVerdict: verdict });
}

/**
 * 造一个可复用的适配桥：policy 只解析一次，逐条命令只换可变部分。
 *
 * 合并语义：请求字段整体覆盖配置字段（数组不做拼接——`allowRoots` 要追加就自己合并好再传）。
 *
 * @param {object} [config] 与 `inspectHostSafeCommand` 入参同形（除 `command` 外都可作为缺省）
 * @returns {{inspectHostSafeCommand: Function, inspect: Function, policy: object, config: object,
 *   mapVerdictToHostSafe: Function, computeClosureKey: Function, computeSubjectKey: Function}}
 */
export function createHostSafeCompat(config = {}) {
  const base = { ...(config ?? {}) };
  const merge = (request) => ({ ...base, ...(request ?? {}) });
  const inspect = (request) => inspectHostSafeCommand(merge(request));
  return Object.freeze({
    config: Object.freeze({ ...base }),
    policy: policyFor(base),
    inspectHostSafeCommand: inspect,
    inspect,
    mapVerdictToHostSafe,
    computeClosureKey,
    computeSubjectKey,
  });
}
