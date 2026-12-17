// src/index.mjs — Saving Your Ass（`saving-your-ass`）包主入口（Phase 1 MVP 可运行入口）。
//
// 稳定导出（PLUGIN_NAME / GUARDIAN_MODES / normalizeGuardianMode / name）保持不变；
// Phase 1 在此装配单调守卫与三保险箱工具，并把 core / vault 子域暴露给外部复用。
// 档位集合与 core/evaluate.mjs 的 EVALUATE_MODES 由 test/evaluate.test.mjs 强制一致。

import { applyGuardian, createGuardian, GUARDIAN_MODES, normalizeMode } from './plugin/wire.mjs';

import { createPolicy, classifyPath, checkRestoreTarget } from './core/policy.mjs';
import {
  createEvaluator, evaluateCommand, evaluateFileOp, evaluateToolCall,
  effectiveAction, EVALUATE_ACTIONS, EVALUATE_MODES, EVALUATE_REASONS,
} from './core/evaluate.mjs';
import { createProcessGuard } from './core/process-guard.mjs';
import { createGitGuard } from './core/git-guard.mjs';
import { createFsGuard } from './core/fs-guard.mjs';
import { redactObject, redactText, redactJson } from './core/redact.mjs';
import { scanCommand, scanText } from './core/scan/index.mjs';
import {
  createHostSafeCompat, inspectHostSafeCommand, mapVerdictToHostSafe,
} from './core/hostsafe-compat.mjs';

export const PLUGIN_NAME = 'dsh-guardian';
export const PLUGIN_STAGE = 'phase1-mvp';

/** 三档面向非技术用户的防护档位（缺省 balanced）。 */
export { GUARDIAN_MODES };

/**
 * 规范化防护档位：任何未知值一律回退为 `balanced`（fail-safe，不静默退化到 observe）。
 * @param {unknown} value
 * @returns {'balanced'|'strict'|'observe'}
 */
export function normalizeGuardianMode(value) {
  return normalizeMode(value);
}

export const name = PLUGIN_NAME;

/**
 * Cordis 服务依赖声明（**没有这一条，插件在真实宿主里根本不会激活**）。
 *
 * 为什么必须有（真宿主装配实测）：
 * Cordis 4.x 的 `ReflectService` 给每个 ctx 套了一层 Proxy，**取任何没在 `inject` 里
 * 声明过的服务属性都会当场 `throw new Error('cannot get property "<prop>" without inject')`**
 * （`cordis/src/reflect.ts`）。`ctx.tools?.guard` 这种可选链救不了——抛错发生在取属性那一刻，
 * 还没轮到 `?.`。所以 `apply()` 里只要碰 `ctx.tools`，就必须先把 `tools` 声明进来。
 *
 * 为什么是 `required: false`：`guard.mjs` 自身有 `no-tools-guard` 的降级分支（宿主没有
 * `tools.guard` 接缝时如实返回 `protected:false` 并告警）。声明成可选依赖，才能让插件
 * 在缺少该接缝的宿主里**照样装载**、由守卫自己如实降级；声明成必需则会连插件一起拒绝装载。
 *
 * 为什么单测抓不到：所有单测传的是普通对象当 ctx，没有这层 Proxy 语义。
 */
export const inject = { tools: { required: false }, workingDirectory: { required: false } };

/**
 * DSH Cordis 插件入口：挂单调守卫 + 注册三保险箱工具。
 *
 * 返回值契约（依真实 `@deepseek-ai/cordis` 的 `Fiber._execute` 实测）：
 * 插件 `apply()` 的返回值被当作 effect 收集，只有 **函数**（dispose）、`null`/`undefined`、
 * 带 `then` 的 Thenable，或带 `Symbol.iterator`/`Symbol.asyncIterator` 的对象被接受；
 * 其余普通对象一律 `throw new TypeError('Invalid effect')`，插件在真实宿主装载即死。
 * 故此处返回**函数**（dispose），并把运行时句柄的全部字段挂到该函数上
 * （`installed` / `protected` / `runtime` / `toolNames` / `dispose` 等），
 * 让 Phase 1/2 既有的「拿句柄读字段、调 handle.dispose()」用法 100% 不变。
 *
 * 无 ctx.tools.guard 时由守卫如实返回 protected:false 并告警，绝不伪装单调保护。
 */
export function apply(ctx, config = {}, options = {}) {
  const handle = applyGuardian(ctx, config, options);
  const dispose = () => handle.dispose();
  // Object.assign 只搬自有可枚举属性，句柄若被 Object.freeze 也照搬不误。
  Object.assign(dispose, handle);
  return dispose;
}

export { createGuardian, applyGuardian };

/** core 子域：常用入口集中导出（权威实现仍只在 src/core/*，此处只做聚合引用）。 */
export const core = Object.freeze({
  createPolicy, classifyPath, checkRestoreTarget,
  createEvaluator, evaluateCommand, evaluateFileOp, evaluateToolCall,
  effectiveAction, EVALUATE_ACTIONS, EVALUATE_MODES, EVALUATE_REASONS,
  createProcessGuard, createGitGuard, createFsGuard,
  redactObject, redactText, redactJson,
  scanCommand, scanText,
  createHostSafeCompat, inspectHostSafeCommand, mapVerdictToHostSafe,
});

/** vault 子域：保险箱全部对外能力集中导出（权威实现在 src/vault/index.mjs）。 */
export * as vault from './vault/index.mjs';

// Phase 3 子域：白话层与多端 Hook 适配层。
//
// 只做命名空间聚合，**不复制任何判定逻辑** —— 权威实现仍分别在
// `src/humanizer/index.mjs`（白话影响卡 / 审计白话翻译）与
// `src/hooks/adapter.mjs`（Claude Code / Codex CLI 的 `PreToolUse` 适配，
// 内部直调 `src/core/evaluate.mjs` 权威实现）里。
//
// 用命名空间导出而不是逐个具名导出，是为了让 Phase 1/2 已有的具名导出
// （`PLUGIN_NAME` / `apply` / `createGuardian` / `core` / `vault` …）一个都不动，
// 外部调用方零迁移成本。
export * as humanizer from './humanizer/index.mjs';
export * as hooks from './hooks/adapter.mjs';
