// src/plugin/tools.mjs — Guardian 保险箱三工具（DSH ctx.tools.register 契约，零第三方运行依赖）。
//
// 设计边界：
//   - 只依赖 node:* 与 ../vault/*、../core/*；绝不 import dsh-tools 宿主包，
//     因此本文件可以在零 node_modules 的隔离环境被直接 node --test。
//   - output.schema.type 闭集只允许 object/array/string/number/integer/boolean/null；
//     实测 @deepseek-ai/dsh-tools@0.2.2-rc.1 的 assertSupportedJsonSchema 遇到 'json'
//     会直接抛 JsonSchemaError，故 TOOL_OUTPUT 写死 'object' 且整体 Object.freeze。
//   - paths 用 oneOf 表达 string | string[]：按实测契约 oneOf 不能与 type 并列，
//     且数组长度必须 >= 2；parameters 根必须是 type='object'。
//   - 所有返回值与审计回调都经 redactObject 脱敏，绝不让 reason / 错误消息里的
//     凭据原文流出到模型上下文或日志。
//   - 保险箱的全部硬红线（deny / 链接 / 入站链接 / .git / 反向写禁区 / 冲突防覆盖）
//     由 ../vault/index.mjs 单一事实源执行；本文件只做参数整形与结构化结果映射，
//     绝不复制路径判定逻辑。

import {
  safeDelete,
  restore,
  listVault,
  pruneVault,
  VaultError,
  VAULT_ERRORS,
  assertValidEntryId,
} from '../vault/index.mjs';
import {
  redactObject,
  redactText,
} from '../core/redact.mjs';
import { rebasePolicyWorkspace } from '../core/policy.mjs';

/** 稳定工具名清单（单一事实源，注册只认这三个名字）。 */
export const GUARDIAN_TOOL_NAMES = Object.freeze([
  'guardian_safe_delete',
  'guardian_restore',
  'guardian_vault_list',
]);

/**
 * 三工具共用的输出契约。
 *
 * ⚠️ 实测宿主约束：output.schema.type 闭集为
 * object/array/string/number/integer/boolean/null，严禁写 'json'。
 */
export const TOOL_OUTPUT = Object.freeze({
  schema: Object.freeze({
    type: 'object',
    additionalProperties: true,
  }),
  render: (_args, value) => [{ type: 'text', text: JSON.stringify(value, null, 2) }],
});

const DEFAULT_LIST_LIMIT = 50;
const MAX_LIST_LIMIT = 200;

/** 把 getVault 回调优先、静态 vault 兜底解析成当前可用的保险箱实例，并按当前会话工作区重定基。 */
function resolveVault(options, exec) {
  const { vault, getVault, getSessionCwd } = options ?? {};
  let active = vault ?? null;
  if (typeof getVault === 'function') {
    try {
      const resolved = getVault();
      if (resolved) active = resolved;
    } catch {
      // 动态解析失败与解析为空等价：继续尝试静态注入，绝不把异常原文外泄。
    }
  }
  if (!active || typeof getSessionCwd !== 'function') return active;
  try {
    const cwd = getSessionCwd(exec);
    if (typeof cwd === 'string' && cwd.trim().length > 0 && active.policy) {
      return Object.freeze({ ...active, policy: rebasePolicyWorkspace(active.policy, cwd.trim()) });
    }
  } catch { /* 取不到会话工作区时退回静态 policy */ }
  return active;
}

/**
 * mode=off / vaultEnabled=false / 无保险箱实例的统一短路结果。
 *
 * - mode=off：三工具全部拒绝（Guardian 整体关闭）。
 * - vaultEnabled=false：**只拦 guardian_safe_delete**；restore / vault_list 继续可用，
 *   让用户能把历史条目找回来。绝不放宽任何硬红线——判定仍全在 vault/index.mjs。
 * - 无 vault：三工具都不可用（与静态注入缺失时的旧行为一致）。
 */
function blockedState(mode, vault, { toolName, vaultEnabled = true } = {}) {
  if (mode === 'off') {
    return Object.freeze({
      ok: false,
      code: 'guardian-disabled',
      error: 'Guardian 工具已被 mode=off 关闭。',
    });
  }
  if (vaultEnabled === false && toolName === GUARDIAN_TOOL_NAMES[0]) {
    return Object.freeze({
      ok: false,
      code: 'vault-disabled',
      error: '保险箱已被用户关闭（vaultEnabled=false），不能再移入新条目；已有条目仍可列出与还原。',
    });
  }
  if (!vault) {
    return Object.freeze({
      ok: false,
      code: 'vault-unavailable',
      error: '保险箱不可用：未注入 vault，或 getVault 解析为空。',
    });
  }
  return null;
}

/** paths 参数整形：string 或 string[]，拒绝空数组/空字符串/非字符串项。 */
function normalizePaths(paths) {
  if (typeof paths === 'string') {
    if (paths.trim().length === 0) return { error: 'paths 不能是空字符串。' };
    return { list: [paths] };
  }
  if (Array.isArray(paths)) {
    if (paths.length === 0) return { error: 'paths 数组不能为空。' };
    for (const item of paths) {
      if (typeof item !== 'string') return { error: 'paths 数组每一项都必须是字符串。' };
      if (item.trim().length === 0) return { error: 'paths 数组项不能是空字符串。' };
    }
    return { list: [...paths] };
  }
  return { error: 'paths 必须是字符串或非空字符串数组。' };
}

/** VaultError → 结构化错误结果；任何原文先过 redactText。 */
function vaultErrorResult(error) {
  return redactObject({
    ok: false,
    code: error instanceof VaultError ? error.code : 'unexpected-error',
    error: redactText(String(error?.message ?? error)),
  });
}

/**
 * 创建三个工具定义。
 *
 * @param {object}  [options]
 * @param {unknown} [options.vault]      静态保险箱实例（createVault 返回值）。
 * @param {Function}[options.getVault]   可选动态解析器，优先于静态 vault。
 * @param {string}  [options.mode]       'off' 时三工具统一返回 guardian-disabled。
 * @param {Function}[options.getMode]    可选动态档位解析器，优先于静态 mode（热重载用）。
 * @param {Function}[options.isVaultEnabled] 可选动态开关；false 时仅拦 guardian_safe_delete。
 * @param {Function}[options.onEvent]    可选审计回调；收到的是已脱敏的 { tool, result }。
 * @param {object}  [options.logger]     可选 console-like 记录器，仅用于审计回调异常兜底。
 * @returns {Array<{name:string,description:string,parameters:object,output:object,execute:Function}>}
 */
export function createGuardianToolDefinitions(options = {}) {
  const { mode, onEvent, logger } = options;
  const getModeOption = typeof options.getMode === 'function' ? options.getMode : null;
  const isVaultEnabledOption = typeof options.isVaultEnabled === 'function' ? options.isVaultEnabled : null;

  /**
   * 每笔调用都重新取当前 mode / vaultEnabled：热重载后无需重新注册工具。
   * 回调抛错按最坏情况拒绝（mode 回 'off'、enabled 回 false），绝不因取态失败而放宽防护。
   */
  function currentState() {
    let currentMode = mode;
    if (getModeOption !== null) {
      try {
        const value = getModeOption();
        if (typeof value === 'string') currentMode = value;
      } catch { currentMode = 'off'; }
    }
    let enabled = true;
    if (isVaultEnabledOption !== null) {
      try {
        enabled = isVaultEnabledOption() !== false;
      } catch { enabled = false; }
    }
    return { mode: currentMode, vaultEnabled: enabled };
  }

  /** 审计出口：回调拿到的永远是 redactObject 之后的副本。 */
  const emit = (tool, result) => {
    if (typeof onEvent !== 'function') return;
    let payload;
    try {
      payload = redactObject({ tool, result });
    } catch {
      return; // 脱敏自身失败时宁可丢审计，也不外泄原文。
    }
    try {
      onEvent(payload);
    } catch (error) {
      try { logger?.warn?.('[dsh-guardian] onEvent failed:', error); } catch { /* 兜底失败即静默 */ }
    }
  };

  const safeDeleteDefinition = {
    name: GUARDIAN_TOOL_NAMES[0],
    description: '将工作区内指定文件/目录移入 Guardian 保险箱（软删除）。硬红线、链接、.git 与保险箱自身会被逐条拒绝并写入 refused；结果自动脱敏。',
    parameters: {
      type: 'object',
      properties: {
        paths: {
          oneOf: [
            { type: 'string' },
            { type: 'array', items: { type: 'string' } },
          ],
        },
        reason: { type: 'string' },
      },
      required: ['paths'],
      additionalProperties: false,
    },
    output: TOOL_OUTPUT,
    async execute(args = {}, exec) {
      const vault = resolveVault(options, exec);
      const { mode: currentMode, vaultEnabled } = currentState();
      const blocked = blockedState(currentMode, vault, { toolName: this.name, vaultEnabled });
      if (blocked) {
        emit(this.name, blocked);
        return blocked;
      }
      const normalized = normalizePaths(args?.paths);
      if (normalized.error) {
        const result = redactObject({ ok: false, code: 'invalid-paths', error: normalized.error });
        emit(this.name, result);
        return result;
      }
      let moved;
      try {
        moved = safeDelete(vault, normalized.list, { reason: args?.reason });
      } catch (error) {
        const result = vaultErrorResult(error);
        emit(this.name, result);
        return result;
      }
      try {
        pruneVault(vault);
      } catch (error) {
        try { logger?.warn?.('[dsh-guardian] 保险箱自动清理失败（不影响本次移入）：', error); } catch { /* 静默 */ }
      }
      const result = redactObject({
        ok: moved.refused.length === 0,
        movedCount: moved.entries.length,
        refusedCount: moved.refused.length,
        entries: moved.entries,
        refused: moved.refused,
      });
      emit(this.name, result);
      return result;
    },
  };

  const restoreDefinition = {
    name: GUARDIAN_TOOL_NAMES[1],
    description: '从 Guardian 保险箱按 entry_id 还原条目。entry_id 严格白名单校验；目标冲突返回 suggestedPath；写入禁区（~/.ssh、.git/hooks 等）一律拒绝；结果自动脱敏。',
    parameters: {
      type: 'object',
      properties: {
        entry_id: { type: 'string' },
        target_path: { type: 'string' },
        overwrite: { type: 'boolean' },
      },
      required: ['entry_id'],
      additionalProperties: false,
    },
    output: TOOL_OUTPUT,
    async execute(args = {}, exec) {
      const vault = resolveVault(options, exec);
      const { mode: currentMode, vaultEnabled } = currentState();
      const blocked = blockedState(currentMode, vault, { toolName: this.name, vaultEnabled });
      if (blocked) {
        emit(this.name, blocked);
        return blocked;
      }
      const entryId = args?.entry_id;
      try {
        assertValidEntryId(entryId);
      } catch (error) {
        const result = redactObject({
          ok: false,
          code: error instanceof VaultError ? error.code : VAULT_ERRORS.INVALID_ENTRY_ID,
          error: redactText(String(error?.message ?? error)),
        });
        emit(this.name, result);
        return result;
      }

      let outcome;
      try {
        outcome = restore(vault, entryId, {
          targetPath: args?.target_path,
          overwrite: args?.overwrite === true,
        });
      } catch (error) {
        const result = vaultErrorResult(error);
        emit(this.name, result);
        return result;
      }

      const result = outcome.conflict
        ? redactObject({
          ok: false,
          conflict: true,
          entryId: outcome.entryId,
          targetPath: outcome.targetPath,
          suggestedPath: outcome.suggestedPath,
          hint: outcome.hint,
        })
        : redactObject({
          ok: true,
          conflict: false,
          entryId: outcome.entryId,
          targetPath: outcome.targetPath,
          manifest: outcome.manifest,
        });
      emit(this.name, result);
      return result;
    },
  };

  const vaultListDefinition = {
    name: GUARDIAN_TOOL_NAMES[2],
    description: '按创建时间倒序列出 Guardian 保险箱条目摘要（含 entryId、originalPath、fileCount、totalBytes、createdAt、expiresAt、reason），limit 默认 50、上限 200；结果自动脱敏。',
    parameters: {
      type: 'object',
      properties: {
        limit: { type: 'integer' },
      },
      required: [],
      additionalProperties: false,
    },
    output: TOOL_OUTPUT,
    async execute(args = {}, exec) {
      const vault = resolveVault(options, exec);
      const { mode: currentMode, vaultEnabled } = currentState();
      const blocked = blockedState(currentMode, vault, { toolName: this.name, vaultEnabled });
      if (blocked) {
        emit(this.name, blocked);
        return blocked;
      }
      const rawLimit = args?.limit === undefined ? DEFAULT_LIST_LIMIT : args.limit;
      if (!Number.isInteger(rawLimit) || !Number.isFinite(rawLimit)
          || rawLimit < 1 || rawLimit > MAX_LIST_LIMIT) {
        const result = redactObject({
          ok: false,
          code: 'invalid-limit',
          error: `limit 必须是 1..${MAX_LIST_LIMIT} 的整数（默认 ${DEFAULT_LIST_LIMIT}）。`,
        });
        emit(this.name, result);
        return result;
      }
      let all;
      try {
        all = listVault(vault);
      } catch (error) {
        const result = vaultErrorResult(error);
        emit(this.name, result);
        return result;
      }
      const byCreatedAtDesc = all.slice().sort((a, b) => {
        const ta = Date.parse(a?.createdAt);
        const tb = Date.parse(b?.createdAt);
        if (Number.isNaN(ta) && Number.isNaN(tb)) return 0;
        if (Number.isNaN(ta)) return 1;
        if (Number.isNaN(tb)) return -1;
        return tb - ta;
      });
      const items = byCreatedAtDesc.slice(0, rawLimit);
      const result = redactObject({
        ok: true,
        total: all.length,
        returned: items.length,
        entries: items,
      });
      emit(this.name, result);
      return result;
    },
  };

  return [safeDeleteDefinition, restoreDefinition, vaultListDefinition];
}

/**
 * 把三个工具注册到 ctx.tools。注册失败时回滚已注册项；
 * dispose() 按逆序逐个调用宿主返回的 disposer，且保证全部都被调用一次。
 */
export function registerGuardianTools(ctx, options = {}) {
  if (!ctx || typeof ctx.tools?.register !== 'function') {
    throw new TypeError('registerGuardianTools 需要 ctx.tools.register(definition)');
  }
  const definitions = createGuardianToolDefinitions(options);
  const disposers = [];

  try {
    for (const definition of definitions) {
      const disposeOne = ctx.tools.register(definition);
      disposers.push(typeof disposeOne === 'function' ? disposeOne : () => {});
    }
  } catch (error) {
    for (const disposeOne of disposers.splice(0).reverse()) {
      try { disposeOne(); } catch { /* 回滚阶段不再抛新错，保留首错 */ }
    }
    throw error;
  }

  let disposed = false;
  return function dispose() {
    if (disposed) return;
    disposed = true;
    const errors = [];
    for (const disposeOne of disposers.splice(0).reverse()) {
      try { disposeOne(); } catch (error) { errors.push(error); }
    }
    if (errors.length === 1) throw errors[0];
    if (errors.length > 1) throw new AggregateError(errors, 'guardian 工具 dispose 部分失败');
  };
}
