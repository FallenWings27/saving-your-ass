// src/core/confirmable.mjs — 「这条 ask 能不能交给 DSH 原生一次性确认」的唯一事实源（零第三方、零依赖）。
//
// 正本口径：`Saving-Your-Ass-1.0-HostSafe-Port-Plan.md` §3.6（第 158–160 行，先读原文再改本表）：
//   · `confirmable` / `blockers` 的**单一事实源在 core 的候选产生处**（`evaluate.mjs` 的 `raise()`）；
//     消费端 `src/plugin/approval.mjs` 只认 `verdict.confirmable === true`，**不允许再维护第二份
//     reason 白名单**（那正是 A3 之前 P0 的形态：core 一个都不产，插件逐个 reason 猜资格）。
//   · 1.0 **只给事实完整的越界文件/路径操作**显式 `confirmable=true`；
//   · 静态预算、custom analyzer 及其异常、git-guard 异常、动态目标、解析异常**全部 false**，
//     由插件 deny、**不弹卡**；
//   · 绝不允许「默认 true」：本表没有的 ask reason 一律 `confirmable=false` + 稳定 blocker 码
//     （`unclassified-ask-reason`），fail-closed。
//
// 本模块与 `evaluate.mjs` 是单向依赖（evaluate → confirmable），不 import 任何模块，避免循环导入。
// 表键是 `EVALUATE_REASONS` 的**字符串值**（不是符号名）；`test/confirmable-core-approval.test.mjs`
// 会 ①逐条断言键与 `EVALUATE_REASONS` 同源、②静态扫源码里每一个 `raise(acc, 'ask', …)` 点，
// 确认没有漏登记的 reason、③注入违规（表里加/删一条）必红。

/**
 * 稳定 blocker 码闭集：`confirmable=false` 时回答「为什么不能弹卡」。
 * 这些码进 `verdict.blockers`，下游只做精确匹配，**不要按文案匹配**（码会写进审计与报告）。
 */
export const ASK_BLOCKERS = Object.freeze({
  GIT_GUARD_CONFIRM: 'git-guard-confirm',
  GIT_GUARD_ERROR: 'git-guard-error',
  FS_GUARD_WARN: 'fs-guard-warn',
  CUSTOM_ANALYZER: 'custom-analyzer-ask',
  CUSTOM_ANALYZER_ERROR: 'custom-analyzer-error',
  SCRIPT_STATIC_BUDGET: 'script-static-budget',
  UNCLASSIFIED: 'unclassified-ask-reason',
});

/**
 * ask reason → 确认资格（显式枚举，逐条给理由）。
 *
 * `why` 只写给人看（报告与审计解释用），**不参与任何判定**。
 * 加新 ask reason 必须同时加表项，否则运行时 fail-closed 为 `unclassified-ask-reason`，
 * 并由测试的「源码 ask 点全覆盖」断言拦下。
 */
export const ASK_CONFIRMABILITY = Object.freeze({
  // ── 可确认：事实完整的越界文件/路径操作 ────────────────────────────────────
  // 三处 `raise(acc, 'ask', OUTSIDE_WORKSPACE)`（重定向越区覆写 / 越区删除目标 / 原生文件工具越区写改）
  // 共同点：目标路径已经 `resolveCommandTarget`+`classifyTarget` 静态解析成绝对路径并落进
  // `verdict.targets`（`policy` 已把系统/家目录/凭据/命脉/链接逃逸判成 deny，根本走不到 ask），
  // 动态目标/超预算/解析异常各自走 DENY 或被 fail-closed 升格，都不会产出本 reason。
  // 因此这里的事实集是「用户要看一眼就能判」的：目标是谁、哪个区、哪些内容摘要。
  'outside-workspace': Object.freeze({
    confirmable: true,
    blockers: Object.freeze([]),
    why: '§3.6 第 158 行：目标与影响可核实、非红线、非动态、非预算/异常档的越界文件/路径操作',
  }),

  // ── 不可确认：其余 ask 一律由插件 deny、不弹卡 ───────────────────────────
  'git-confirm': Object.freeze({
    confirmable: false,
    blockers: Object.freeze([ASK_BLOCKERS.GIT_GUARD_CONFIRM]),
    why: 'A3 判据：force-with-lease 等 git 改写远端历史/工作区的动作，影响范围不在本地静态事实里（远端状态、他人分支），不交给一次性确认',
  }),
  'fs-guard-confirm': Object.freeze({
    confirmable: false,
    blockers: Object.freeze([ASK_BLOCKERS.FS_GUARD_WARN]),
    why: '§3.6 第 160 行只给「越界文件/路径操作」true；`fs-guard` 的 warn（如 `.env` 形态读取）是内容敏感档，不是可静态核实的越界路径事实',
  }),
  'custom-analyzer': Object.freeze({
    confirmable: false,
    blockers: Object.freeze([ASK_BLOCKERS.CUSTOM_ANALYZER]),
    why: '§3.6 第 160 行：custom analyzer 的结论不属 core 事实集，1.0 不弹卡',
  }),
  'custom-analyzer-error': Object.freeze({
    confirmable: false,
    blockers: Object.freeze([ASK_BLOCKERS.CUSTOM_ANALYZER_ERROR]),
    why: '§3.6 第 160 行：custom analyzer 异常＝没审完，按不可核实处理',
  }),
  'script-static-budget-exceeded': Object.freeze({
    confirmable: false,
    blockers: Object.freeze([ASK_BLOCKERS.SCRIPT_STATIC_BUDGET]),
    why: '§3.6 第 160 行：静态预算（ESM 模块图没审完）尚未形成完整事实，确认卡无法给出真实影响面',
  }),
});

/**
 * 求一条候选的确认资格。
 *
 * @param {object} input
 * @param {string} input.action 候选动作（只有 `ask` 才可能有确认资格）
 * @param {string} input.reason 稳定 reason 码（`EVALUATE_REASONS` 的值）
 * @param {string[]} [input.blockers] 产生处补充的 blocker 码（**只能用于 false 项**：
 *   例如 git-guard 抛错与 git warn 共用一个 reason，但 blocker 必须区分；true 项一律忽略本参数，
 *   绝不允许产生处自己把 false 翻成 true）
 * @returns {{confirmable: boolean, blockers: string[]}}
 */
export function confirmabilityOf({ action, reason, blockers } = {}) {
  if (action !== 'ask') return { confirmable: false, blockers: [] };
  if (!Object.hasOwn(ASK_CONFIRMABILITY, reason)) return { confirmable: false, blockers: [ASK_BLOCKERS.UNCLASSIFIED] };
  const entry = ASK_CONFIRMABILITY[reason];
  if (entry.confirmable === true) return { confirmable: true, blockers: [] };
  const extra = Array.isArray(blockers)
    ? blockers.filter((code) => typeof code === 'string' && code.trim().length > 0)
    : [];
  return { confirmable: false, blockers: extra.length > 0 ? extra : [...entry.blockers] };
}

/** ask reason 全集（测试用来断言「源码里每个 ask 点都登记过」）。 */
export const ASK_REASONS = Object.freeze(Object.keys(ASK_CONFIRMABILITY));
