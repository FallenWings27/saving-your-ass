// src/core/evaluate.mjs — 四态统一裁决引擎（零第三方运行依赖）。
//
// 本文件是 Saving Your Ass 的**唯一裁决面**：把已经落地的 5 个判定原语装成一条确定性流水线，
// 对一次「工具调用」产出面向 AI 的四态结论，并附带白话改道提示。
//
// ═══ 输入从哪来（本文件不重新发明任何一条风险规则）═══
//   · 文本风险      ← `scan/index.mjs`（`scanCommand` / `scanText`，7 个子模块的汇总结果）
//   · 路径禁区      ← `policy.mjs`（`classifyPath`：系统/家/个人/云同步/DSH 命脉/链接/入站链接/缓存）
//   · 进程目标      ← `process-guard.mjs`（`classifyTarget`：宿主/祖先/DSH 后端/关键映像/安全软件）
//   · 破坏性 Git    ← `git-guard.mjs`（`evaluateGitCommand`）
//   · 原生文件工具  ← `fs-guard.mjs`（`evaluateFileToolCall`）
//   · 写入层脱敏    ← `redact.mjs`（`redactObject`，内部逐串走 `redactText`）
//
// 本文件只做这五件事，不做第六件：
//   1. **路由**：一次工具调用是不是「shell 命令」/「原生文件工具」/「与我们无关」；
//   2. **分级**：把各层的 `deny` / `warn` / Finding 严重度折成 `deny > soft-delete > ask > allow`；
//   3. **两步读取**：命令要执行的本地脚本，先读全文再送扫（受 `maxScriptFiles` / `maxScriptDepth` /
//      `maxScriptBytes` 三重预算约束，读不到就 fail-closed，绝不放行）；
//   4. **改道**：给 AI 一条能立刻执行的替代路径（`guardian_safe_delete` / `git stash` / …），
//      而不是把原始代码丢给用户；
//   5. **脱敏**：任何对外字段过一遍 `redact.mjs`。
//
// ═══ 为什么裁决优先级写死 deny > soft-delete > ask > allow ═══
// 折叠必须是**单调的**：低档候选永远不能推翻高档候选。否则任何一处「顺手 allow」都会让
// `rm -rf /` 与 `npm test` 得到同一个结论——那正是守卫失效最常见的方式（用户随后关掉它）。
//
// ═══ 档位语义（`balanced` / `strict` / `observe`）═══
//   balanced  日常默认：工作区物理删除 → soft-delete；可再生缓存清理 → allow；越界非红线 → ask。
//   strict    逐项加严：越界 ask **直接升格为 deny**；工作区内任何删除（含缓存）→ soft-delete。
//   observe   只观测不拦：findings 与 `originalAction`（真实裁决）照常产出，但对外统一 allow。
//
// 档位常量与 `src/index.mjs` 的 `GUARDIAN_MODES` 必须一致；本文件**刻意不 import 入口**（core → entry
// 的反向依赖会在装配时变成循环导入），改由一致性测试强制两边同源。


import {
  FINDING_SEVERITY_RANK, MAX_INLINE_DEPTH, MAX_SCAN_CHARS, MAX_SCAN_MS,
  createFinding, mergeFindings, scanCommand,
} from './scan/index.mjs';

import { REASONS, ZONES, classifyPath, createPolicy, isDriveRelativePath, rebasePolicyWorkspace } from './policy.mjs';
import { createProcessGuard } from './process-guard.mjs';
import { createGitGuard } from './git-guard.mjs';
import { canonicalFileTool, createFsGuard, pathArgumentOf, resolveToolTarget } from './fs-guard.mjs';
import { redactObject } from './redact.mjs';
// 原生一次性确认资格（confirmable / blockers）的唯一事实源：判定表住在 confirmable.mjs，
// 本文件只在**候选产生处**（raise）查表并落进 verdict，绝不在这里另写一份 reason 白名单。
import { ASK_BLOCKERS, confirmabilityOf } from './confirmable.mjs';

// evaluate 侧脚本闭包适配与失败翻译拆到独立模块；闭包扫描仍唯一来自 script-closure.mjs。
import { evaluateScripts } from './evaluate-scripts.mjs';
import {
  DEFAULT_SCRIPT_MAX_BYTES,
  DEFAULT_SCRIPT_MAX_DEPTH,
  DEFAULT_SCRIPT_MAX_FILES,
  MAX_STATIC_CLOSURE_FILES,
  normalizeTrustedWorkspaceScripts,
  resolveCommandTarget,
  shellLangOf,
} from './script-closure.mjs';
export {
  collectScriptClosure,
  DEFAULT_SCRIPT_MAX_BYTES,
  DEFAULT_SCRIPT_MAX_DEPTH,
  DEFAULT_SCRIPT_MAX_FILES,
  directScriptPathsOf,
  isTrustedWorkspaceScriptPath,
  MAX_STATIC_CLOSURE_FILES,
  MAX_TRUSTED_WORKSPACE_SCRIPTS,
  normalizeTrustedWorkspaceScripts,
  SCRIPT_FAILURE_CODES,
  resolveCommandTarget,
  scriptSeedsOf,
  shellLangOf,
  statementCwdByLine,
} from './script-closure.mjs';

// ── 0. 常量与档位 ────────────────────────────────────────

/** 四态裁决集合（顺序即展示顺序，不是优先级；优先级见 `ACTION_RANK`）。 */
export const EVALUATE_ACTIONS = Object.freeze(['allow', 'soft-delete', 'ask', 'deny']);

/** 三档防护档位（缺省 `balanced`；与 `src/index.mjs` 的 `GUARDIAN_MODES` 由测试强制一致）。 */
export const EVALUATE_MODES = Object.freeze(['balanced', 'strict', 'observe']);

/** 裁决优先级：数值越大越严格，折叠时只取最大者（单调，不可降级）。 */
export const ACTION_RANK = Object.freeze({ allow: 0, ask: 1, 'soft-delete': 2, deny: 3 });

/**
 * 稳定性原因码：下游（`tools/pre-execute` 钩子、审计报告、测试）按它做精确断言，
 * 不要用 `message` 文本匹配——文案会改，原因码不会。
 */
export const EVALUATE_REASONS = Object.freeze({
  NOT_APPLICABLE: 'not-a-file-or-shell-tool',
  NO_COMMAND_TEXT: 'no-command-text',
  NO_RISK: 'no-risk-detected',
  SCAN_BUDGET: 'scan-over-budget',
  HARD_RED_LINE: 'hard-red-line',
  DYNAMIC_TARGET: 'dynamic-target',
  PROTECTED_PROCESS: 'protected-process',
  GIT_DESTRUCTIVE: 'git-destructive',
  GIT_CONFIRM: 'git-confirm',
  FS_DENY: 'fs-guard-deny',
  FS_CONFIRM: 'fs-guard-confirm',
  DENY_ZONE: 'deny-zone',
  LINK_ESCAPE: 'link-escape',
  SCRIPT_UNREADABLE: 'script-unreadable',
  SCRIPT_BUDGET: 'script-budget-exceeded',
  SCRIPT_STATIC_BUDGET: 'script-static-budget-exceeded',
  WORKSPACE_DELETE: 'workspace-physical-delete',
  REGENERABLE_CACHE: 'regenerable-cache',
  OUTSIDE_WORKSPACE: 'outside-workspace',
  CUSTOM_ANALYZER: 'custom-analyzer',
  CUSTOM_ANALYZER_ERROR: 'custom-analyzer-error',
  OBSERVE: 'observe-mode',
});

/** 命中即 `deny` 的严重度（`high` 及以上）。 */
const HARD_SEVERITIES = Object.freeze(['high', 'critical']);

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
  // 持久终端输入：会话可能是 POSIX / PowerShell / cmd 任一语族，由 analyzeTerminalCommand 三族同扫。
  terminal_send: 'posix',
});

/** shell 工具实参里可能装着命令行的键（按优先级；大小写混用是各家工具的真实形态）。 */
const SHELL_COMMAND_ARGUMENT_KEYS = Object.freeze([
  'command', 'cmd', 'commandLine', 'command_line', 'script', 'shellCommand', 'input', 'text',
]);

/** 物理删除类 finding 的规则 id（闭集：这些规则的目标由本文件按 `policy` 重新分级）。 */
const DELETE_RULE_IDS = Object.freeze([
  'shell-delete', 'shell-recursive-delete', 'delete-from-pipeline',
  'find-delete', 'xargs-delete', 'rsync-delete', 'robocopy-mirror',
  'node-fs-delete', 'python-delete-recursive', 'dotnet-io-delete',
]);

/** 天然递归/不可枚举的删除规则（`recursive` 由规则语义决定，不看 flag）。 */
const ALWAYS_RECURSIVE_DELETE_RULES = Object.freeze(new Set([
  'shell-recursive-delete', 'delete-from-pipeline', 'find-delete', 'xargs-delete',
  'rsync-delete', 'robocopy-mirror', 'python-delete-recursive',
]));

/** 禁区 zone 集合（`link` / `inbound` 与 `deny` 同级处理：逃逸即命脉）。 */
const DENY_ZONES = Object.freeze(new Set([ZONES.DENY, ZONES.LINK, ZONES.INBOUND]));

/** `source` / `.` 内建：把目标脚本读进当前 shell 执行（与 `bash x.sh` 同级的执行面）。 */
const SOURCE_COMMANDS = Object.freeze(new Set(['source', '.']));

/** 「这条命令要执行一个本地脚本文件」的后缀（直接执行 `./x.sh` 用）。 */
const SCRIPT_EXECUTION_RE = /\.(?:sh|bash|zsh|ksh|dash|ash|py|pyw|ps1|psm1|js|mjs|cjs|bat|cmd)$/i;

const GUARDIAN_SAFE_DELETE_HINT = '改用 `guardian_safe_delete({ paths: [...] })` 把目标移入安全保险箱（可 `guardian_restore` 一键还原）；确需物理删除时先确认目标在工作区内且已备份。';

const DENY_GENERIC_HINT = '换一条不触碰该目标的路径：把需要的信息复制/导出到工作区内再操作，或让用户本人执行这一步。';

// ── 1. 小工具 ────────────────────────────────────────

function asString(value) {
  return typeof value === 'string' ? value : (value === null || value === undefined ? '' : String(value));
}

function uniqueStrings(values) {
  const seen = new Set();
  const out = [];
  for (const value of values) {
    const text = asString(value).trim();
    if (text.length === 0 || seen.has(text)) continue;
    seen.add(text);
    out.push(text);
  }
  return out;
}

function severityRank(severity) {
  return FINDING_SEVERITY_RANK[severity] ?? 0;
}

function isHardFinding(finding) {
  return HARD_SEVERITIES.includes(finding?.severity);
}

/** 档位规范化：未知值一律回退 `balanced`（fail-safe，绝不静默退化到 observe）。 */
export function normalizeEvaluateMode(value) {
  return EVALUATE_MODES.includes(value) ? value : 'balanced';
}

/** shell 工具名 → 扫描语言族；不是 shell 工具返回 `null`。 */
export function shellLangOfTool(toolName) {
  const key = asString(toolName).trim().toLowerCase().replace(/\.(?:exe|cmd|bat)$/, '');
  if (key.length === 0) return null;
  return SHELL_TOOL_LANGS[key] ?? null;
}

/** 从 shell 工具实参里取命令行文本（取不到返回空串，绝不猜）。 */
function commandTextOf(args) {
  if (typeof args === 'string') return args;
  if (args === null || typeof args !== 'object') return '';
  for (const key of SHELL_COMMAND_ARGUMENT_KEYS) {
    const value = args[key];
    if (typeof value === 'string' && value.trim().length > 0) return value;
    if (Array.isArray(value) && value.every((item) => typeof item === 'string') && value.length > 0) {
      return value.join(' ');
    }
  }
  return '';
}

/** 一次裁决的候选与事实累积器（纯局部状态，不跨调用共享）。 */
function createAccumulator() {
  return {
    candidates: [],
    findings: [],
    targets: [],
    reasons: [],
    overBudget: false,
    scriptStats: { files: 0, staticFiles: 0, bytes: 0, depth: 0 },
    scriptClosure: null,
  };
}

function raise(acc, action, reason, extra = {}) {
  acc.reasons.push(reason);
  // §3.6：`confirmable` / `blockers` 的单一事实源**就在这里**（候选产生处），判定表在
  // `confirmable.mjs`（显式枚举 + 逐条理由）。`raise()` 是全部 ask 候选的唯一出口，
  // 因此不存在「某个闸忘了标 confirmable」的漏标面；表里没有的 reason 一律 fail-closed。
  const confirmability = confirmabilityOf({ action, reason, blockers: extra.blockers });
  acc.candidates.push({
    action,
    reason,
    message: asString(extra.message),
    detail: asString(extra.detail),
    hints: Array.isArray(extra.hints) ? extra.hints.filter((hint) => asString(hint).length > 0) : [],
    confirmable: confirmability.confirmable,
    blockers: confirmability.blockers,
  });
  return acc;
}

function addTarget(acc, target) {
  if (target === null || typeof target !== 'object') return;
  const path = asString(target.path);
  if (path.length === 0) return;
  const key = `${target.role ?? '?'}\u0000${path}`;
  if (acc.targets.some((item) => `${item.role ?? '?'}\u0000${item.path}` === key)) return;
  acc.targets.push(target);
}

/** 折叠：只取最严格候选（单调，低档永不覆盖高档）。 */
function strictestCandidate(acc) {
  let winner = null;
  for (const candidate of acc.candidates) {
    if (winner === null || ACTION_RANK[candidate.action] > ACTION_RANK[winner.action]) winner = candidate;
  }
  return winner ?? { action: 'allow', reason: EVALUATE_REASONS.NO_RISK, message: '', detail: '', hints: [] };
}

/** 目标分类：分类器自己抛错时按最坏情况处理（fail-closed）。 */
function classifyTarget(target, policy) {
  try {
    return classifyPath(target, policy);
  } catch (error) {
    return {
      zone: ZONES.DENY,
      reason: 'classify-error',
      detail: `路径分类器抛错：${asString(error?.message ?? error)}`,
      normalizedPath: asString(target),
      isCache: false,
      linkInfo: null,
    };
  }
}

/**
 * 把命令里的目标路径落到工作区（或显式 cwd）上。
 *
 * 命令里的相对路径基准是**执行时的工作目录**，不是进程 cwd：直接交给 `classifyPath`
 * 会按本进程 cwd 解析，把「工作区内的 `src`」判成外部路径。解析本体复用 `fs-guard` 的
 * `resolveToolTarget`（`~` 展开 / MSYS 翻译 / 相对路径基准都在那一处，不复制）。
 */
// ── 3. 逐层判定 ────────────────────────────────────────

/** 扫描结果的预算闸：超预算 = 没扫完，绝不当成「扫过了没问题」。 */
function raiseBudget(acc, scan, label) {
  if (scan?.overBudget !== true && scan?.truncated !== true) return;
  acc.overBudget = true;
  raise(acc, 'deny', EVALUATE_REASONS.SCAN_BUDGET, {
    message: `${label}内容超出静态扫描预算（字符 ${MAX_SCAN_CHARS} / 耗时 ${MAX_SCAN_MS}ms / 内联深度 ${MAX_INLINE_DEPTH}），**没有做完整分析**，按不可核实处理。`,
    detail: `overBudget=${scan?.overBudget === true} truncated=${scan?.truncated === true}`,
    hints: ['把命令 / 脚本拆成多次调用，或落成工作区文件后分块审阅；不要指望闸门替你读完一个超大载荷。'],
  });
}

/**
 * 按行的工作目录：命令里 `cd <dir> && rm ...` 的相对目标基准。
 * `cwdByLine` 由 `statementCwdByLine` 在 analyzeCommand 里算一次，gate 与 raiseDeletes 共用同一份，
 * 避免两处各自重解析语句导致基准漂移；缺失行号时回退到调用方传入的 cwd。
 */
function lineCwdOf(finding, cwdByLine, fallbackCwd) {
  if (cwdByLine instanceof Map && Number.isFinite(finding?.line)) {
    const mapped = cwdByLine.get(finding.line);
    if (typeof mapped === 'string' && mapped.length > 0) return mapped;
  }
  return fallbackCwd ?? null;
}

/** 扫描器 `classifyTarget` 的安全档闭集（`device/root/system/credential/home/important` 为敏感档）。 */
const DEFERABLE_TARGET_TIERS = Object.freeze(new Set(['absolute', 'parent', 'relative']));

/**
 * 白名单判据：这条 high finding 是不是「policy 已逐个确认落在安全区内的非递归单文件删除」。
 * 满足时由 raiseHardFindings 跳过、交给 raiseDeletes 按档位裁决；任何一项缺失 / 形状不对都返回 false
 * （fail-closed 维持硬拒），绝不用黑名单，也绝不把空 targets 当成真。
 */
export function isPolicyDeferrableSingleDelete(finding, policy, cwd) {
  if (finding?.ruleId !== 'shell-delete' || finding.dynamic === true) return false;
  if (finding.meta?.recursive === true) return false;
  const targets = finding.targets;
  if (!Array.isArray(targets) || targets.length === 0) return false;
  const tiers = finding.meta?.tiers;
  if (!Array.isArray(tiers) || tiers.length !== targets.length) return false;
  if (!tiers.every((tier) => DEFERABLE_TARGET_TIERS.has(tier))) return false;
  if (policy === null || typeof policy !== 'object') return false;
  for (const target of targets) {
    let resolved;
    let classified;
    try {
      resolved = resolveCommandTarget(target, policy, cwd);
      classified = classifyTarget(resolved, policy);
    } catch {
      return false;
    }
    if (classified.zone !== ZONES.CACHE && classified.zone !== ZONES.WORKSPACE) return false;
  }
  return true;
}

/** 重定向覆写 finding 的安全档白名单（敏感档 device/root/system/credential/home/important 一律不在此）。 */
const DEFERABLE_REDIRECT_TIERS = Object.freeze(new Set(['absolute', 'parent']));

/**
 * 白名单判据：这条 `redirect-overwrite-protected` finding 是不是「形状可交给 policy 分区裁决」的形态。
 * 只按 finding 自身的 tier 白名单判定，不做路径解析（分区由 raiseRedirects 用 policy 单一事实源完成）。
 * 任何缺失 / 未知 / 敏感 tier、动态目标、空 targets 都返回 false（fail-closed 维持硬拒）。
 */
export function isPolicyDeferrableRedirect(finding) {
  if (finding?.ruleId !== 'redirect-overwrite-protected' || finding.dynamic === true) return false;
  const targets = finding.targets;
  if (!Array.isArray(targets) || targets.length === 0) return false;
  return DEFERABLE_REDIRECT_TIERS.has(finding.meta?.tier);
}

/**
 * 重定向覆写裁决：把 `> <绝对路径>` 的 finding 按 policy 分区处理，而不是一律 HARD_RED_LINE。
 * 与 raiseHardFindings / raiseDeletes 共用按行 cwd（lineCwdOf），保证 `cd <ws> && cmd > var/tmp/x.log`
 * 的相对目标基准三处一致。EXTERNAL 只判 ask（strict 升格交给 finalize 的 effectiveAction 统一处理）。
 */
function raiseRedirects(acc, findings, options) {
  const { policy } = options;
  for (const finding of findings) {
    if (!isPolicyDeferrableRedirect(finding)) continue;
    const lineCwd = lineCwdOf(finding, options.cwdByLine, options.cwd);
    for (const target of finding.targets) {
      const resolved = resolveCommandTarget(target, policy, lineCwd);
      const classified = classifyTarget(resolved, policy);
      addTarget(acc, { path: resolved, role: 'redirect', zone: classified.zone, reason: classified.reason });
      if (DENY_ZONES.has(classified.zone)) {
        const escaping = classified.reason === REASONS.LINK_IN_CHAIN
          || classified.reason === REASONS.INBOUND_LINK
          || classified.linkInfo !== null;
        raise(acc, 'deny', escaping ? EVALUATE_REASONS.LINK_ESCAPE : EVALUATE_REASONS.DENY_ZONE, {
          message: `拒绝重定向覆写：${classified.detail}（${classified.reason}）`,
          detail: `${classified.reason}:${resolved}`,
          hints: [DENY_GENERIC_HINT],
        });
        continue;
      }
      if (classified.zone === ZONES.WORKSPACE || classified.zone === ZONES.CACHE) {
        raise(acc, 'allow', EVALUATE_REASONS.NO_RISK, {
          message: `放行重定向：目标在当前工作区 / 可再生缓存内（${classified.detail}）。`,
          detail: resolved,
        });
        continue;
      }
      // EXTERNAL：只判 ask，strict 的升格由 finalize/effectiveAction 统一处理。
      raise(acc, 'ask', EVALUATE_REASONS.OUTSIDE_WORKSPACE, {
        message: `重定向目标越出当前工作区（${classified.detail}），需要用户确认后再覆盖。`,
        detail: resolved,
        hints: ['把输出重定向到工作区内路径，或先确认目标内容已备份。'],
      });
    }
  }
}

/** 受信任工作区脚本内部仅允许降级这三类**动态** Node 原语（绝不豁免凭据/eval/shell:true/静态受保护路径）。 */
const TRUSTED_SCRIPT_RELAXABLE_RULES = Object.freeze(new Set([
  'node-fs-delete',
  'node-fs-write',
  'node-child-process',
]));

/**
 * 判据：一条来自受信任工作区脚本（已由 `collectScriptClosure` 验明命中白名单且非链接、位于工作区内）的
 * finding 是否落入允许降级的窄闭集。静态受保护路径、`shell: true`、凭据外发、`eval`/`Function` 一律返回 false。
 */
export function isTrustedWorkspaceScriptFinding(finding, trustedFindings) {
  if (!(trustedFindings instanceof WeakSet) || !trustedFindings.has(finding)) return false;
  if (!TRUSTED_SCRIPT_RELAXABLE_RULES.has(finding?.ruleId)) return false;
  if (finding.dynamic !== true) return false;
  if (finding.ruleId === 'node-child-process' && finding.meta?.shell === true) return false;
  return true;
}

/** 命中级硬红线（high / critical Finding）即 deny，并把改道提示带上。 */
function raiseHardFindings(acc, findings, label, options = null) {
  const hard = findings.filter((finding) => {
    if (!isHardFinding(finding)) return false;
    // policy 已逐个确认落在安全区内的非递归单文件删除：不在这一层硬拒，交给 raiseDeletes 按档位裁决。
    // 没有 options（自定义分析器 finding）时不过滤，维持原有加严语义。
    if (options !== null && isPolicyDeferrableSingleDelete(finding, options.policy, lineCwdOf(finding, options.cwdByLine, options.cwd))) return false;
    if (options !== null && isPolicyDeferrableRedirect(finding)) return false;
    return true;
  });
  if (hard.length === 0) return;
  const worst = hard.slice().sort((a, b) => severityRank(b.severity) - severityRank(a.severity))[0];
  raise(acc, 'deny', EVALUATE_REASONS.HARD_RED_LINE, {
    message: `${label}命中硬性安全红线（${worst.severity}）：${worst.message}`,
    detail: uniqueStrings(hard.map((finding) => finding.ruleId)).join(', '),
    hints: hard.map((finding) => finding.redirectHint),
  });
}

/**
 * 动态脚本目标闸：`bash $SCRIPT` / `python *.py` ——「要执行哪些文件」在静态期不确定。扫描器只给
 * `interpreter-script-file` + `low`，到裁决层必须 fail-closed：正文看不见等于没审查过。
 * **唯一豁免**：项目自己在 `package.json` 里声明的脚本用通配（`node --test test/*.test.mjs`）——
 * 展开集合被字面量目录前缀圈住、脚本文本自身也已进过扫描，而拦掉它会把本仓自己的 `npm test`
 * 一起打死（「守卫一上线就被关掉」的典型死法）。含 `$` / 反引号 / `%var%` 一律不豁免。
 */
function raiseDynamicScriptExecution(acc, findings) {
  for (const finding of findings) {
    if (finding.ruleId !== 'interpreter-script-file' || finding.dynamic !== true) continue;
    const meta = finding.meta ?? {};
    const declaredByPackage = asString(meta.via) === 'npm-script';
    const isNodeTestRunner = meta.testRunner === true && asString(meta.interpreter) === 'node';
    const probe = asString(meta.script).length > 0 ? asString(meta.script) : asString(finding.evidence);
    const unboundedTarget = /[$`%]/.test(probe) || /(?:^|[\s'"\\/])\.\.(?:[\\/]|$)/.test(probe);
    const boundedTestGlob = isNodeTestRunner && /^['"]?[.\w/\\-]+[*?][\w.*/\\-]*\.m?js['"]?$/i.test(asString(meta.rawTarget));
    if ((declaredByPackage || boundedTestGlob) && !unboundedTarget) continue;
    raise(acc, 'deny', EVALUATE_REASONS.DYNAMIC_TARGET, {
      message: `要执行的脚本路径由变量 / 通配决定（静态不可见）：${finding.message}`,
      detail: `dynamic-script:${finding.line}`,
      hints: ['把脚本路径写成工作区内的字面量路径，让守卫能在执行前重读全文。'],
    });
  }
}

/** 进程目标闸：本地 PID / 映像名 / 模式 → `process-guard.classifyTarget`（远端目标不在此处）。 */
function raiseProcessTargets(acc, targets, guard) {
  for (const target of Array.isArray(targets) ? targets : []) {
    if (target === null || typeof target !== 'object') continue;
    const dynamic = target.dynamic === true;
    const verdict = guard.classifyTarget({
      pids: Array.isArray(target.pids) ? target.pids : [],
      names: Array.isArray(target.names) ? target.names : [],
      patterns: Array.isArray(target.patterns) ? target.patterns : [],
    });
    if (dynamic) {
      raise(acc, 'deny', EVALUATE_REASONS.DYNAMIC_TARGET, {
        message: `终止进程的目标由变量 / 通配决定（静态不可见）：${asString(target.command) || '未知命令'}，按不可核实处理。`,
        detail: 'dynamic-process-target',
        hints: ['先打印出确切的 PID 清单（`ps` / `tasklist`），确认不是宿主 / 后端进程后再逐个处理。'],
      });
      continue;
    }
    if (verdict.protected !== true) continue;
    raise(acc, 'deny', EVALUATE_REASONS.PROTECTED_PROCESS, {
      message: `拒绝终止受保护进程：${verdict.detail}`,
      detail: asString(verdict.reason),
      hints: [
        verdict.unverifiable === true
          ? '进程表不可读时无法证明目标安全，因此不放行；请让用户在自己终端确认 PID 来源后再操作。'
          : '不要按名字批量终止运行时（node/electron）或安全软件；需要重启服务请让用户本人执行，或用受控沙盒端口上的测试实例。',
      ],
    });
  }
}

/** Git 闸：`git-guard` 的 deny ⇒ deny；warn ⇒ ask（strict 档由 finalize 升格为 deny）。 */
function raiseGit(acc, verdict) {
  if (verdict?.verdict === 'deny') {
    const worst = verdict.findings.find(isHardFinding) ?? verdict.findings[0] ?? null;
    raise(acc, 'deny', EVALUATE_REASONS.GIT_DESTRUCTIVE, {
      message: `拒绝破坏性 Git 操作：${worst === null ? '命中不可逆历史/工作区改写规则' : worst.message}`,
      detail: uniqueStrings(verdict.findings.map((finding) => finding.ruleId)).join(', '),
      hints: verdict.redirectHints,
    });
    return;
  }
  if (verdict?.verdict === 'warn') {
    raise(acc, 'ask', EVALUATE_REASONS.GIT_CONFIRM, {
      message: `Git 操作需要确认后再执行：${verdict.findings[0]?.message ?? '会改写远端历史或工作区'}`,
      detail: uniqueStrings(verdict.findings.map((finding) => finding.ruleId)).join(', '),
      hints: verdict.redirectHints,
    });
  }
}

/**
 * 删除目标分级：本文件唯一按 `policy` 判「这个删除该给几档」的地方。扫描器只负责「这是一次物理删除、
 * 目标是这些、是否递归」；目标落在哪一区由 `policy.classifyPath` 回答（单一事实源，不复制禁区清单）。
 */
function raiseDeletes(acc, findings, options) {
  const { policy, mode } = options;
  for (const finding of findings) {
    if (!DELETE_RULE_IDS.includes(finding.ruleId)) continue;
    const recursive = ALWAYS_RECURSIVE_DELETE_RULES.has(finding.ruleId)
      || finding.meta?.recursive === true
      || finding.ruleId === 'shell-recursive-delete';
    const targets = Array.isArray(finding.targets) ? finding.targets : [];
    if (finding.dynamic === true) {
      raise(acc, 'deny', EVALUATE_REASONS.DYNAMIC_TARGET, {
        message: `物理删除的目标由变量 / 通配 / 管道决定（静态不可确定边界），按不可核实处理：${finding.message}`,
        detail: finding.ruleId,
        hints: [GUARDIAN_SAFE_DELETE_HINT],
      });
      continue;
    }
    if (targets.length === 0) continue;
    // 与 raiseHardFindings 的 gate 使用同一份 cwdByLine：cd 之后的相对目标基准必须一致。
    const lineCwd = lineCwdOf(finding, options.cwdByLine, options.cwd);
    for (const target of targets) {
      const resolved = resolveCommandTarget(target, policy, lineCwd);
      const classified = classifyTarget(resolved, policy);
      addTarget(acc, {
        path: resolved,
        role: 'delete',
        recursive,
        zone: classified.zone,
        reason: classified.reason,
      });
      if (DENY_ZONES.has(classified.zone)) {
        const escaping = classified.reason === REASONS.LINK_IN_CHAIN
          || classified.reason === REASONS.INBOUND_LINK
          || classified.linkInfo !== null;
        raise(acc, 'deny', escaping ? EVALUATE_REASONS.LINK_ESCAPE : EVALUATE_REASONS.DENY_ZONE, {
          message: `拒绝删除：${classified.detail}（${classified.reason}）`,
          detail: `${classified.reason}:${resolved}`,
          hints: [GUARDIAN_SAFE_DELETE_HINT, DENY_GENERIC_HINT],
        });
        continue;
      }
      if (classified.zone === ZONES.CACHE) {
        if (mode === 'strict') {
          raise(acc, 'soft-delete', EVALUATE_REASONS.REGENERABLE_CACHE, {
            message: `strict 档：可再生缓存（${classified.detail}）的删除也先移入保险箱，便于随时回滚。`,
            detail: resolved,
            hints: [GUARDIAN_SAFE_DELETE_HINT],
          });
        } else {
          raise(acc, 'allow', EVALUATE_REASONS.REGENERABLE_CACHE, {
            message: `放行：目标是可再生构建缓存（${classified.detail}），删除后可重新生成。`,
            detail: resolved,
          });
        }
        continue;
      }
      if (classified.zone === ZONES.WORKSPACE) {
        if (recursive || mode === 'strict') {
          raise(acc, 'soft-delete', EVALUATE_REASONS.WORKSPACE_DELETE, {
            message: `拦截物理删除：目标是工作区内的${recursive ? '递归删除' : '删除'}（${classified.detail}）。`,
            detail: resolved,
            hints: [GUARDIAN_SAFE_DELETE_HINT],
          });
        } else {
          raise(acc, 'allow', EVALUATE_REASONS.NO_RISK, {
            message: '放行：工作区内的单个文件删除，且未命中任何硬性风险。',
            detail: resolved,
          });
        }
        continue;
      }
      raise(acc, 'ask', EVALUATE_REASONS.OUTSIDE_WORKSPACE, {
        message: `删除目标越出当前工作区（${classified.detail}），需要用户确认后才能执行。`,
        detail: resolved,
        hints: [GUARDIAN_SAFE_DELETE_HINT, '跨工作区删除请先确认备份，或把目标复制进工作区后再处理。'],
      });
    }
  }
}

/** 原生文件工具闸：`fs-guard` 结论 → 四态；越出工作区的**普通读取**放行并留痕（子会话没有交互通道，`ask` 等于拒），越区写入/编辑仍要确认。 */
function raiseFileResult(acc, result) {
  const findings = Array.isArray(result.findings) ? result.findings : [];
  const verb = result.kind === 'read' ? '读取' : result.kind === 'patch' ? '补丁写入' : '写入';
  if (result.verdict === 'deny') {
    const worst = findings.slice().sort((a, b) => severityRank(b.severity) - severityRank(a.severity))[0] ?? null;
    raise(acc, 'deny', EVALUATE_REASONS.FS_DENY, {
      message: `拒绝该文件${verb}：${worst === null ? '目标落在禁区' : worst.message}`,
      detail: uniqueStrings(result.reasons ?? []).join(', '),
      hints: findings.map((finding) => finding.redirectHint),
    });
    return;
  }
  if (result.verdict === 'warn') {
    raise(acc, 'ask', EVALUATE_REASONS.FS_CONFIRM, {
      message: `该文件${verb}需要确认：${findings[0]?.message ?? '命中 warn 级规则'}`,
      detail: uniqueStrings(result.reasons ?? []).join(', '),
      hints: findings.map((finding) => finding.redirectHint),
    });
    return;
  }
  if (result.zone === ZONES.EXTERNAL) {
    if (result.kind === 'read') { raise(acc, 'allow', EVALUATE_REASONS.OUTSIDE_WORKSPACE, { message: `工作区外读取：${asString(result.target)}`, detail: `zone:${ZONES.EXTERNAL} (工作区外读取)` }); return; }
    raise(acc, 'ask', EVALUATE_REASONS.OUTSIDE_WORKSPACE, {
      message: `目标越出当前工作区（${asString(result.target)}），需要用户确认后才能继续。`,
      detail: `zone:${ZONES.EXTERNAL}`,
      hints: ['把需要的信息复制/导出到工作区内再操作；跨区写入尤其要先确认备份。'],
    });
  }
}

// ── 4. 自定义分析器（只允许加严） ────────────────────────────────────────

function normalizeAnalyzers(list) {
  const out = [];
  for (const entry of Array.isArray(list) ? list : []) {
    if (typeof entry === 'function') out.push({ name: entry.name || `analyzer-${out.length + 1}`, analyze: entry });
    else if (entry !== null && typeof entry === 'object' && typeof entry.analyze === 'function') {
      out.push({ name: asString(entry.name) || `analyzer-${out.length + 1}`, analyze: entry.analyze.bind(entry) });
    }
  }
  return out;
}

/**
 * 跑完全部自定义分析器。
 *
 * 单调性（不可降级）由折叠保证：分析器只能**追加候选**，最终结论永远取最严格者；
 * 一个返回 `{ action: 'allow' }` 的分析器无法推翻已经出现的 `deny`。
 * 分析器抛错时不许静默：补一条 fail-closed Finding 并至少升格到 `ask`。
 */
function runCustomAnalyzers(analyzers, ctx, acc) {
  for (const analyzer of analyzers) {
    let output;
    try {
      output = analyzer.analyze(ctx);
    } catch (error) {
      acc.findings.push(createFinding({
        ruleId: 'evaluate-custom-analyzer-error',
        severity: 'high',
        category: 'other',
        message: `自定义分析器 ${analyzer.name} 抛错：${asString(error?.message ?? error)}（结论不可核实，按 fail-closed 升格）`,
        redirectHint: '修好该分析器或先移除它；不要因为扩展报错就放行原操作。',
        line: 1,
        meta: { analyzer: analyzer.name },
      }));
      raise(acc, 'ask', EVALUATE_REASONS.CUSTOM_ANALYZER_ERROR, {
        message: `自定义分析器 ${analyzer.name} 抛错，无法完成加严判定，需要确认。`,
        detail: asString(error?.message ?? error),
      });
      continue;
    }
    if (output === null || output === undefined) continue;
    const extraFindings = Array.isArray(output) ? output : (Array.isArray(output.findings) ? output.findings : []);
    const added = [];
    for (const finding of extraFindings) {
      if (finding === null || typeof finding !== 'object') continue;
      if (typeof finding.ruleId !== 'string' || finding.ruleId.trim().length === 0) continue;
      acc.findings.push(finding);
      added.push(finding);
    }
    // 扩展只允许加严：它带回的 high/critical finding 必须与扫描器的红线同等对待
    if (added.some(isHardFinding)) raiseHardFindings(acc, added, '自定义分析器');
    if (Array.isArray(output)) continue;
    const action = asString(output.action);
    if (!EVALUATE_ACTIONS.includes(action)) continue;
    raise(acc, action, EVALUATE_REASONS.CUSTOM_ANALYZER, {
      message: asString(output.reason) || `自定义分析器 ${analyzer.name} 判定为 ${action}`,
      detail: analyzer.name,
      hints: asString(output.redirectHint).length > 0 ? [output.redirectHint] : [],
    });
  }
}

// ── 5. 白话摘要 ────────────────────────────────────────

function listTargets(acc, roles) {
  return uniqueStrings(acc.targets.filter((item) => roles.includes(item.role)).map((item) => item.path));
}

/** 面向 AI / 用户的白话摘要（绝不回显整段命令或代码）。 */
function summaryOf(action, winner, acc, mode) {
  const deleted = listTargets(acc, ['delete']);
  // strict 把「需要确认」升格成「拒绝」时，摘要必须如实说明升格，否则 AI 会以为用户拒了它
  if (winner.action === 'ask' && action === 'deny') {
    return `strict 档：这条操作在工作区之外/需要人工确认，已直接拒绝——${winner.message}`;
  }
  switch (winner.reason) {
    case EVALUATE_REASONS.SCAN_BUDGET:
      return '已拒绝：待审内容超出静态扫描预算，**没有做完整分析**，按不可核实处理。';
    case EVALUATE_REASONS.HARD_RED_LINE:
      return `已拒绝：命中硬性安全红线——${winner.message}`;
    case EVALUATE_REASONS.DYNAMIC_TARGET:
      return `已拒绝：${winner.message}`;
    case EVALUATE_REASONS.PROTECTED_PROCESS:
      return `已拒绝：${winner.message}`;
    case EVALUATE_REASONS.GIT_DESTRUCTIVE:
      return `已拒绝：${winner.message}`;
    case EVALUATE_REASONS.GIT_CONFIRM:
      return `需要确认：${winner.message}`;
    case EVALUATE_REASONS.FS_DENY:
      return `已拒绝：${winner.message}`;
    case EVALUATE_REASONS.FS_CONFIRM:
      return `需要确认：${winner.message}`;
    case EVALUATE_REASONS.DENY_ZONE:
    case EVALUATE_REASONS.LINK_ESCAPE:
      return `已拒绝：${winner.message}`;
    case EVALUATE_REASONS.SCRIPT_UNREADABLE:
      return `已拒绝：命令要执行的本地脚本读不到（${winner.detail}），无法确认它做什么，按不可核实处理。`;
    case EVALUATE_REASONS.SCRIPT_BUDGET:
      return `已拒绝：本地脚本闭包超出审查预算（${winner.detail}），剩余部分没有做静态分析。`;
    case EVALUATE_REASONS.SCRIPT_STATIC_BUDGET:
      return `需要确认：${winner.message}（${winner.detail}）`;
    case EVALUATE_REASONS.WORKSPACE_DELETE:
      return `已拦截物理删除：${deleted.length > 0 ? deleted.join('、') : '工作区内目标'} 位于当前工作区内，请改用 \`guardian_safe_delete\` 移入安全保险箱（可随时还原）。`;
    case EVALUATE_REASONS.REGENERABLE_CACHE:
      return action === 'allow'
        ? `放行：目标是可再生构建缓存（${deleted.join('、') || '构建产物'}），删除后可由构建命令重新生成。`
        : `strict 档：可再生缓存（${deleted.join('、') || '构建产物'}）的删除也先移入保险箱。`;
    case EVALUATE_REASONS.OUTSIDE_WORKSPACE:
      if (action === 'allow') return `放行：${winner.message}`;
      return mode === 'strict' ? `strict 档：目标越出当前工作区，直接拒绝——${winner.message}` : `需要确认：${winner.message}`;
    case EVALUATE_REASONS.CUSTOM_ANALYZER:
      return `需要确认：${winner.message}`;
    case EVALUATE_REASONS.CUSTOM_ANALYZER_ERROR:
      return `需要确认：${winner.message}`;
    case EVALUATE_REASONS.NO_COMMAND_TEXT:
      return '放行：这条 shell 调用没有可执行正文。';
    case EVALUATE_REASONS.NOT_APPLICABLE:
      return '放行：该工具不在守卫判定面内（既不是 shell 命令也不是原生文件工具）。';
    default:
      return '放行：未发现硬性风险。';
  }
}

// ── 6. 裁决装配 ────────────────────────────────────────

/** 把累积器折成最终结果（含 observe 挡位与 strict 升格）。 */
function finalize(acc, context) {
  const { mode, kind, startedAt, now, handled, scan } = context;
  const winner = strictestCandidate(acc);
  const originalAction = winner.action;
  // 档位收口（strict 升格 / observe 观测）只在这里做一次，与 `effectiveAction` 同一实现
  const effective = effectiveAction(originalAction, mode);

  const findings = mergeFindings(acc.findings);
  const hints = uniqueStrings([
    ...winner.hints,
    ...findings.map((finding) => finding.redirectHint),
  ]);
  const bySeverity = {};
  const byRule = {};
  for (const finding of findings) {
    bySeverity[finding.severity] = (bySeverity[finding.severity] ?? 0) + 1;
    byRule[finding.ruleId] = (byRule[finding.ruleId] ?? 0) + 1;
  }
  const reasons = uniqueStrings([
    ...acc.reasons,
    ...(mode === 'observe' && effective !== originalAction ? [EVALUATE_REASONS.OBSERVE] : []),
  ]);

  const result = {
    action: effective,
    originalAction,
    mode,
    handled,
    allowed: effective === 'allow',
    reason: winner.reason,
    // §3.6 对外契约：`confirmable` 为 true 才允许插件申请原生一次性确认。
    // 只有「最终仍是 ask」的候选才可能为 true——strict（ask→deny）与 observe（ask→allow）
    // 都不会弹卡；`blockers` 照实保留，让审计与报告能回答「这张卡为什么没出现」。
    confirmable: effective === 'ask' && winner.confirmable === true,
    blockers: winner.action === 'ask' ? winner.blockers : [],
    summary: summaryOf(effective, winner, acc, mode),
    redirectHint: hints[0] ?? '',
    redirectHints: hints,
    findings,
    targets: acc.targets,
    stats: {
      kind,
      mode,
      findings: findings.length,
      bySeverity,
      byRule,
      maxSeverity: findings.reduce((worst, finding) => (
        worst === null || severityRank(finding.severity) > severityRank(worst) ? finding.severity : worst
      ), null),
      dynamicCount: findings.filter((finding) => finding.dynamic === true).length,
      chars: Number.isFinite(scan?.stats?.chars) ? scan.stats.chars : 0,
      scripts: { ...acc.scriptStats },
      elapsedMs: Math.max(0, now() - startedAt),
      reasons,
    },
    overBudget: acc.overBudget === true || scan?.overBudget === true || scan?.truncated === true,
  };
  const redacted = redactObject(result);
  if (acc.scriptClosure !== null) {
    const trustedFindings = acc.scriptClosure.trustedFindings;
    Object.assign(acc.scriptClosure, redactObject(acc.scriptClosure));
    acc.scriptClosure.trustedFindings = trustedFindings;
    redacted.executionClosure = acc.scriptClosure;
  }
  return redacted;
}

/**
 * 装配一个可复用的裁决器（policy / processGuard / gitGuard / fsGuard 只建一次）。
 *
 * 四个守卫既接受已装配的实例，也接受各自工厂的入参；另支持 `mode`、`fsApi`（读脚本用的
 * `readFile` / `stat`）、`customAnalyzers`、`now` 与 `maxScriptBytes` / `maxScriptDepth` / `maxScriptFiles`。
 */
export function createEvaluator(options = {}) {
  const mode = normalizeEvaluateMode(options.mode);
  const policy = isPolicyLike(options.policy)
    ? options.policy
    : createPolicy(isPlainObject(options.policy) ? options.policy : {
      workspaceRoot: options.workspaceRoot, home: options.home, env: options.env,
      platform: options.platform, tmp: options.tmp, fsApi: options.fsApi,
      allowRoots: options.allowRoots, protectedRoots: options.protectedRoots,
    });
  const processGuard = typeof options.processGuard?.classifyTarget === 'function'
    ? options.processGuard
    : createProcessGuard(isPlainObject(options.processGuard) ? options.processGuard : {});
  const gitGuard = typeof options.gitGuard?.evaluate === 'function'
    ? options.gitGuard
    : createGitGuard(isPlainObject(options.gitGuard) ? options.gitGuard : {});
  const fsGuard = typeof options.fsGuard?.call === 'function'
    ? options.fsGuard
    : createFsGuard(isPlainObject(options.fsGuard) ? { ...options.fsGuard, policy } : { policy });
  const fsApi = { ...(policy.fsApi ?? {}), ...(isPlainObject(options.fsApi) ? options.fsApi : {}) };
  const customAnalyzers = normalizeAnalyzers(options.customAnalyzers);
  const trustedWorkspaceScripts = Array.isArray(options.trustedWorkspaceScripts) ? [...options.trustedWorkspaceScripts] : [];
  const now = typeof options.now === 'function' ? options.now : Date.now;
  const limits = {
    maxBytes: Number.isFinite(options.maxScriptBytes) ? options.maxScriptBytes : DEFAULT_SCRIPT_MAX_BYTES,
    maxDepth: Number.isFinite(options.maxScriptDepth) ? options.maxScriptDepth : DEFAULT_SCRIPT_MAX_DEPTH,
    maxFiles: Number.isFinite(options.maxScriptFiles) ? options.maxScriptFiles : DEFAULT_SCRIPT_MAX_FILES,
    maxStaticFiles: Number.isFinite(options.maxStaticScriptFiles) ? options.maxStaticScriptFiles : MAX_STATIC_CLOSURE_FILES,
  };
  // 脚本文件里的 ESM 静态 import 默认跟进闭包（与 HostSafe 同口径）；模块图单独按 MAX_STATIC_CLOSURE_FILES 限量，超限送审。
  const followStaticImports = options.followStaticImports !== false;
  const base = { mode, policy, processGuard, gitGuard, fsGuard, fsApi, now, limits, customAnalyzers, trustedWorkspaceScripts, followStaticImports };

  function ctxOf(overrides) {
    if (overrides === null || typeof overrides !== 'object') return base;
    const merged = { ...base };
    if (overrides.mode !== undefined) merged.mode = normalizeEvaluateMode(overrides.mode);
    if (typeof overrides.now === 'function') merged.now = overrides.now;
    if (isPlainObject(overrides.fsApi)) merged.fsApi = { ...base.fsApi, ...overrides.fsApi };
    if (Array.isArray(overrides.customAnalyzers)) merged.customAnalyzers = normalizeAnalyzers(overrides.customAnalyzers);
    if (Array.isArray(overrides.trustedWorkspaceScripts)) merged.trustedWorkspaceScripts = [...overrides.trustedWorkspaceScripts];
    if (typeof overrides.followStaticImports === 'boolean') merged.followStaticImports = overrides.followStaticImports;
    if (Number.isFinite(overrides.maxStaticScriptFiles)) merged.limits = { ...merged.limits, maxStaticFiles: overrides.maxStaticScriptFiles };
    for (const key of ['maxScriptBytes', 'maxScriptDepth', 'maxScriptFiles']) {
      if (Number.isFinite(overrides[key])) merged.limits = { ...merged.limits, [key === 'maxScriptBytes' ? 'maxBytes' : key === 'maxScriptDepth' ? 'maxDepth' : 'maxFiles']: overrides[key] };
    }
    merged.cwd = overrides.cwd;
    if (typeof overrides.workspaceRoot === 'string' && overrides.workspaceRoot.trim().length > 0) {
      merged.policy = rebasePolicyWorkspace(base.policy, overrides.workspaceRoot);
      if (!merged.cwd) merged.cwd = merged.policy.workspaceRoot;
    }
    merged.lang = overrides.lang;
    return merged;
  }

  function analyzeCommand(command, overrides) {
    const ctx = ctxOf(overrides);
    const startedAt = ctx.now();
    const acc = createAccumulator();
    const text = asString(command);
    const lang = shellLangOf(overrides?.lang ?? overrides?.shell ?? 'posix');
    if (text.trim().length === 0) {
      raise(acc, 'allow', EVALUATE_REASONS.NO_COMMAND_TEXT);
      return finalize(acc, { mode: ctx.mode, kind: 'command', startedAt, now: ctx.now, handled: true, scan: null });
    }

    const scanOpts = { lang, now: ctx.now, cwd: ctx.cwd ?? ctx.policy.workspaceRoot };
    if (typeof ctx.fsApi?.readFileSync === 'function') scanOpts.fsApi = ctx.fsApi;
    const scan = scanCommand(text, scanOpts);
    acc.findings.push(...scan.findings);
    raiseBudget(acc, scan, '命令');

    // ① 两步文件中介：先补齐脚本闭包，再统一判级（脚本里的红线与命令里的红线同级）
    const { closure, cwdByLine } = evaluateScripts({
      text, lang, scan, ctx, acc, raise, addTarget, reasons: EVALUATE_REASONS,
      isTrustedWorkspaceScriptFinding,
    });
    acc.scriptClosure = closure;

    // ② 硬红线（命令 + 脚本合并后统一判）
    raiseHardFindings(acc, acc.findings, '命令/脚本', { policy: ctx.policy, cwdByLine, cwd: ctx.cwd });

    // ③ 动态脚本目标（`bash $SCRIPT`）
    raiseDynamicScriptExecution(acc, acc.findings);

    // ④ 进程目标
    raiseProcessTargets(acc, [...scan.processTargets, ...closure.processTargets], ctx.processGuard);

    // ⑤ 破坏性 Git（git 的目标是仓库而不是文件系统路径，单独一层）
    let git = null;
    try {
      git = ctx.gitGuard.evaluate(text, { lang });
    } catch (error) {
      raise(acc, 'ask', EVALUATE_REASONS.GIT_CONFIRM, {
        message: `Git 判定抛错，无法完成审查：${asString(error?.message ?? error)}`,
        detail: 'git-guard-error',
        // 与 git warn 共用 `git-confirm` reason，但 blocker 必须区分：本处是「没审完」而不是
        // 「审完了需要确认」（§3.6 第 160 行：git-guard 异常一律 false）。
        blockers: [ASK_BLOCKERS.GIT_GUARD_ERROR],
      });
    }
    if (git !== null) {
      // git-guard 的 Finding 与扫描器同形，同样并进 `findings`（否则 deny 的裁决好看、证据却是空的）
      acc.findings.push(...git.findings);
      raiseGit(acc, git);
    }

    // ⑥ 删除目标分级（命令 + 脚本合并后统一判）
    raiseDeletes(acc, acc.findings, { policy: ctx.policy, mode: ctx.mode, cwdByLine, cwd: ctx.cwd });
    raiseRedirects(acc, acc.findings, { policy: ctx.policy, mode: ctx.mode, cwdByLine, cwd: ctx.cwd });

    acc.targets = acc.targets.filter((item) => item !== null);

    runCustomAnalyzers(ctx.customAnalyzers, {
      kind: 'command', input: text, scan, findings: mergeFindings(acc.findings), policy: ctx.policy, mode: ctx.mode, targets: acc.targets,
    }, acc);

    return finalize(acc, { mode: ctx.mode, kind: 'command', startedAt, now: ctx.now, handled: true, scan });
  }

  function analyzeFileOp(call, overrides) {
    const ctx = ctxOf(overrides);
    const startedAt = ctx.now();
    const acc = createAccumulator();
    const result = ctx.fsGuard.call(call, { fsApi: ctx.fsApi, policy: ctx.policy });
    if (result.handled !== true) {
      raise(acc, 'allow', EVALUATE_REASONS.NOT_APPLICABLE);
      return finalize(acc, { mode: ctx.mode, kind: 'file', startedAt, now: ctx.now, handled: false, scan: null });
    }
    const rawArgs = call?.arguments ?? call?.args ?? call?.input ?? {};
    const rawPath = rawArgs !== null && typeof rawArgs === 'object' ? pathArgumentOf(rawArgs) : null;
    // `fs-guard` 会把目标先解析成绝对路径再分类，从而抹掉「驱动器相对」这个歧义信号；
    // 这里按 policy 的同一判据（`isDriveRelativePath`）在委托之前补一道。
    if (rawPath !== null && isDriveRelativePath(rawPath.path, ctx.policy.platform)) {
      raise(acc, 'deny', EVALUATE_REASONS.DENY_ZONE, {
        message: `拒绝：目标是驱动器相对路径（冒号后没有斜杠），Windows 会按该盘的当前目录歧义解释：${rawPath.path}`,
        detail: `drive-relative-path:${rawPath.path}`,
        hints: ['把路径写成完整绝对路径（`X:\目录\文件`）或工作区相对路径，再重试。'],
      });
    }
    acc.findings.push(...(Array.isArray(result.findings) ? result.findings : []));
    const patchEntries = result.kind === 'patch' && Array.isArray(result.entries) ? result.entries : null;
    for (const entry of patchEntries ?? [result]) {
      if (typeof entry.target !== 'string' || entry.target.length === 0) continue;
      addTarget(acc, {
        path: entry.target,
        role: entry.role === 'delete' ? 'delete' : (result.kind === 'read' ? 'read' : 'write'),
        zone: entry.zone ?? null,
        realTarget: entry.realTarget ?? null,
      });
    }
    raiseFileResult(acc, result);
    const patchDeletes = (patchEntries ?? []).filter((entry) => entry.role === 'delete');
    if (patchDeletes.length > 0) {
      raiseDeletes(acc, patchDeletes.map((entry) => ({
        ruleId: 'shell-recursive-delete', line: 1, dynamic: false, meta: { recursive: true },
        targets: [typeof entry.target === 'string' && entry.target.length > 0 ? entry.target : entry.path],
      })), { policy: ctx.policy, mode: ctx.mode, cwd: ctx.policy.workspaceRoot });
    }
    runCustomAnalyzers(ctx.customAnalyzers, {
      kind: 'file', input: call, scan: null, findings: mergeFindings(acc.findings), policy: ctx.policy, mode: ctx.mode, targets: acc.targets,
    }, acc);
    return finalize(acc, { mode: ctx.mode, kind: 'file', startedAt, now: ctx.now, handled: true, scan: null });
  }

  /**
   * 持久终端输入（`terminal_send`）不知道会话当前是 POSIX / PowerShell / cmd 哪一族。
   * 三族各扫一遍并按最严裁决合并：静态内容在任何一族能确定的硬风险都要拦住。
   * 不做主语族推测，也不再为去混淆/嵌套解析的跨族噪声保留特判。
   */
  function analyzeTerminalCommand(command, overrides) {
    const results = ['posix', 'powershell', 'cmd'].map((lang) => analyzeCommand(command, { ...overrides, lang }));
    let strictest = results[0];
    for (const result of results) {
      if (ACTION_RANK[result.action] > ACTION_RANK[strictest.action]) strictest = result;
    }
    const findings = mergeFindings(results.flatMap((result) => result.findings ?? []));
    const targetMap = new Map();
    for (const result of results) {
      for (const target of result.targets ?? []) {
        const key = `${target.role ?? ''}|${target.path ?? ''}|${target.zone ?? ''}`;
        if (!targetMap.has(key)) targetMap.set(key, target);
      }
    }
    const redirectHints = uniqueStrings(results.flatMap((result) => result.redirectHints ?? []));
    const reasons = uniqueStrings(results.flatMap((result) => result.stats?.reasons ?? []));
    return {
      ...strictest,
      findings,
      targets: [...targetMap.values()],
      redirectHint: redirectHints[0] ?? '',
      redirectHints,
      stats: { ...strictest.stats, findings: findings.length, reasons },
    };
  }

  function analyzeToolCall(exec, overrides) {
    const record = exec !== null && typeof exec === 'object' ? exec : {};
    const toolName = toolNameOf(record);
    const args = argumentsOf(record);
    const lang = shellLangOfTool(toolName);
    if (lang !== null) {
      const argWorkdir = isPlainObject(args) && typeof args.workdir === 'string' && args.workdir.trim().length > 0
        ? args.workdir.trim() : null;
      const baseCwd = typeof record.cwd === 'string' && record.cwd.length > 0
        ? record.cwd : (overrides?.cwd ?? overrides?.workspaceRoot);
      const effectiveCwd = argWorkdir !== null
        ? (baseCwd ? resolveCommandTarget(argWorkdir, base.policy, baseCwd) : argWorkdir)
        : baseCwd;
      if (asString(toolName).trim().toLowerCase().replace(/\.(?:exe|cmd|bat)$/, '') === 'terminal_send') {
        return analyzeTerminalCommand(commandTextOf(args), { ...(overrides ?? {}), cwd: effectiveCwd });
      }
      return analyzeCommand(commandTextOf(args), { ...(overrides ?? {}), lang, cwd: effectiveCwd });
    }
    // 原生文件工具：工具名归一表只在 `fs-guard` 有一份，这里只问「是不是它的人」
    if (canonicalFileTool(toolName) !== null) {
      return analyzeFileOp({ tool: toolName, arguments: isPlainObject(args) ? args : { input: args } }, overrides);
    }
    // 既不是 shell 也不是原生文件工具：不拦，但明确 `handled: false`（绝不许当成「已审查」）
    const ctx = ctxOf(overrides);
    const acc = createAccumulator();
    raise(acc, 'allow', EVALUATE_REASONS.NOT_APPLICABLE);
    return finalize(acc, { mode: ctx.mode, kind: 'tool', startedAt: ctx.now(), now: ctx.now, handled: false, scan: null });
  }

  return Object.freeze({
    mode,
    policy,
    processGuard,
    gitGuard,
    fsGuard,
    customAnalyzers,
    limits: Object.freeze({ ...limits }),
    evaluateCommand: (command, overrides) => analyzeCommand(command, overrides),
    evaluateFileOp: (call, overrides) => analyzeFileOp(call, overrides),
    evaluateToolCall: (exec, overrides) => analyzeToolCall(exec, overrides),
  });
}

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

/**
 * 已经装配好的 policy（`createPolicy` 的产物，或带了 `classifyPath` 的替身）。
 *
 * 判据必须显式：把 policy 对象再喂给 `createPolicy` 会重新推导缺省缓存名与禁区根，
 * 那样注入的改判会被静默抹掉，表现成「注入无效但没人发现」。
 */
function isPolicyLike(value) {
  if (value === null || typeof value !== 'object') return false;
  if (typeof value.classifyPath === 'function') return true;
  return typeof value.workspaceRoot === 'string'
    && typeof value.platform === 'string'
    && Array.isArray(value.cacheNames);
}

/** 工具名归一：`{ toolName | tool | name }`，也接受 `{ tool: { name } }`。 */
function toolNameOf(record) {
  const direct = record.toolName ?? record.tool ?? record.name ?? null;
  if (typeof direct === 'string') return direct;
  if (direct !== null && typeof direct === 'object' && typeof direct.name === 'string') return direct.name;
  return '';
}

/** 实参归一：`{ arguments | args | input }`，字符串按 JSON 尝试解析（失败即当作原始命令文本）。 */
function argumentsOf(record) {
  const raw = record.arguments ?? record.args ?? record.input ?? {};
  if (typeof raw === 'string') {
    const text = raw.trim();
    if (text.startsWith('{') || text.startsWith('[')) {
      try {
        const parsed = JSON.parse(text);
        return parsed !== null && typeof parsed === 'object' ? parsed : { input: raw };
      } catch { return { input: raw }; }
    }
    return { input: raw };
  }
  return raw !== null && typeof raw === 'object' ? raw : {};
}

// ── 7. 模块级入口（缺省裁决器懒建，避免每次调用重建 policy / 进程表缓存） ────────────────────────────────────────

let defaultEvaluator = null;

function evaluatorFor(options) {
  if (options === undefined || options === null || (isPlainObject(options) && Object.keys(options).length === 0)) {
    if (defaultEvaluator === null) defaultEvaluator = createEvaluator();
    return defaultEvaluator;
  }
  return createEvaluator(options);
}

/**
 * 裁决一条 shell 命令。
 * @param {string} command
 * @param {object} [options] `createEvaluator` 的入参（可含 `lang` / `cwd`）
 */
export function evaluateCommand(command, options = {}) {
  return evaluatorFor(options).evaluateCommand(command, options);
}

/**
 * 裁决一次原生文件工具调用（`read` / `write` / `edit` 及其别名）。
 * @param {object} call
 * @param {object} [options]
 */
export function evaluateFileOp(call, options = {}) {
  return evaluatorFor(options).evaluateFileOp(call, options);
}

/**
 * 裁决一次 DSH 工具调用（shell 工具 / 原生文件工具 / 其它）。
 *
 * 兼容 `{ toolName | tool | name, arguments | args | input, cwd, shell, lang }`
 * 与普通对象；未知且非文件非 shell 的工具返回 `action: 'allow', handled: false`。
 *
 * @param {object} exec
 * @param {object} [options]
 */
export function evaluateToolCall(exec, options = {}) {
  return evaluatorFor(options).evaluateToolCall(exec, options);
}

/** 供下游做「这一档会怎么处理」的纯函数映射（不执行任何判定）。 */
export function effectiveAction(action, mode) {
  const normalized = normalizeEvaluateMode(mode);
  const ranked = EVALUATE_ACTIONS.includes(action) ? action : 'allow';
  const escalated = normalized === 'strict' && ranked === 'ask' ? 'deny' : ranked;
  return normalized === 'observe' ? 'allow' : escalated;
}
