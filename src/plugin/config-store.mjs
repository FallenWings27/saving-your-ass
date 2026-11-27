// src/plugin/config-store.mjs — Phase 3 配置原子持久化与审计流读取（零第三方运行依赖）。
//
// 职责边界（本文件只做三件事）：
//   1. `guardian-config.json` 的**唯一读写入口**：字段校验 → 原子落盘 → onChange 热重载回调；
//   2. 面板提交补丁的**纯校验**（`validateConfigPatch`：不读盘、不写盘、不回调）；
//   3. 审计流水 `<auditDir>/audit-YYYY-MM-DD.jsonl` 的**倒序分页读取**（脱敏后才交给面板）。
//
// 单一事实源（本文件不复制任何一条规则）：
//   · 档位取值        ← `../core/evaluate.mjs` 的 `EVALUATE_MODES`
//   · 路径红线判定    ← `../core/policy.mjs` 的 `classifyPath` / `ZONES.DENY`（含设备命名空间、ADS、
//                       链接、入站链接、系统/家/个人/云同步/DSH 命脉全部分类）
//   · 脱敏            ← `../core/redact.mjs` 的 `redactObject`
//   · 保险箱默认值    ← `../vault/index.mjs` 的 `DEFAULT_RETENTION_DAYS` / `DEFAULT_MAX_SIZE_BYTES`
//
// 三条硬纪律：
//   · 落盘一律「同目录 .tmp + renameSync 原子替换」，UTF-8 **无 BOM**；写失败不改变内存态；
//   · 配置读不到 / 读坏 ⇒ 回退 `mode='balanced'` 并 `logger.warn`。**绝不静默退化为 observe**：
//     observe 只审计不拦截，等于把守卫关掉，是最危险的一种"默认值事故"；
//   · 载入时也执行 allowRoots 红线（手改配置文件不能绕过面板校验），坏条目逐条丢弃而不是整份作废。

import {
  existsSync,
  mkdirSync,
  readFileSync,
  readdirSync,
  renameSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import { dirname, join } from 'node:path';
import { homedir } from 'node:os';

import {
  ZONES,
  REASONS,
  classifyPath,
  createPolicy,
  hasNtfsAlternateDataStream,
  isDriveRelativePath,
  isWindowsDeviceNamespacePath,
  normalizePath,
  translateMsysPath,
} from '../core/policy.mjs';
import { redactObject } from '../core/redact.mjs';
import { EVALUATE_MODES } from '../core/evaluate.mjs';
import { DEFAULT_MAX_SIZE_BYTES, DEFAULT_RETENTION_DAYS } from '../vault/index.mjs';

const TAG = '[dsh-guardian]';
const CONFIG_FILE_NAME = 'guardian-config.json';
const FALLBACK_MODE = 'balanced';

/** 允许出现在配置文件里的字段（缺失字段即用 defaults 覆盖；未知字段只告警不生效）。 */
export const CONFIG_FIELDS = Object.freeze([
  'mode',
  'vaultEnabled',
  'vaultRetentionDays',
  'vaultMaxSizeGb',
  'allowRoots',
  'protectedRoots',
]);

/** 字段取值域（面板滑块 / 输入框必须与这里同源）。 */
export const CONFIG_LIMITS = Object.freeze({
  vaultRetentionDays: Object.freeze({ min: 1, max: 90, integer: true }),
  vaultMaxSizeGb: Object.freeze({ min: 0.1, max: 100, integer: false }),
});

/**
 * 库级默认值（`createConfigStore({ defaults })` 覆盖的是同一张表的字段）。
 *
 * 保险箱两项默认值不在本文件写死，直接派生自 vault 内核的单一事实源：
 *   - vaultRetentionDays ← DEFAULT_RETENTION_DAYS（当前 7 天）；
 *   - vaultMaxSizeGb     ← DEFAULT_MAX_SIZE_BYTES / 1024**3（当前 5 GiB）。
 * 内核调整上限/保留期时本表自动同步，避免与 cordis.patch.yml、README 及文档分裂。
 * 注意：CONFIG_LIMITS 的 min/max 是面板取值域，与本表的默认值无关，保持原值。
 */
export const GUARDIAN_CONFIG_DEFAULTS = Object.freeze({
  mode: FALLBACK_MODE,
  vaultEnabled: true,
  vaultRetentionDays: DEFAULT_RETENTION_DAYS,
  vaultMaxSizeGb: DEFAULT_MAX_SIZE_BYTES / (1024 ** 3),
  allowRoots: Object.freeze([]),
  protectedRoots: Object.freeze([]),
});

/** 稳定错误码（测试与面板按码断言，不按中文文案断言）。 */
export const CONFIG_ERROR_CODES = Object.freeze({
  INVALID_PATCH: 'invalid-patch',
  UNKNOWN_FIELD: 'unknown-field',
  INVALID_MODE: 'invalid-mode',
  INVALID_TYPE: 'invalid-type',
  OUT_OF_RANGE: 'out-of-range',
  NOT_ABSOLUTE_PATH: 'not-absolute-path',
  DENIED_ROOT: 'denied-root',
  DUPLICATE_PATH: 'duplicate-path',
  REDUNDANT_PROTECTED_ROOT: 'redundant-protected-root',
  CONFIG_MISSING: 'config-missing',
  CONFIG_UNREADABLE: 'config-unreadable',
  CONFIG_CORRUPT: 'config-corrupt',
  WRITE_FAILED: 'write-failed',
  AUDIT_UNREADABLE: 'audit-unreadable',
  HUMANIZE_FAILED: 'humanize-failed',
});

/** 审计文件名口径（与 `wire.mjs` 的 createAuditWriter 必须一致）。 */
export const AUDIT_FILE_PATTERN = /^audit-(\d{4})-(\d{2})-(\d{2})\.jsonl$/;

/** 文件名里的日期必须是真实存在的日历日（`audit-2026-13-99.jsonl` 不能参与倒序分页）。 */
function parseAuditFileName(name) {
  const match = AUDIT_FILE_PATTERN.exec(name);
  if (match === null) return null;
  const [year, month, day] = [Number(match[1]), Number(match[2]), Number(match[3])];
  if (month < 1 || month > 12 || day < 1 || day > 31) return null;
  const probe = new Date(Date.UTC(year, month - 1, day));
  if (probe.getUTCFullYear() !== year || probe.getUTCMonth() !== month - 1 || probe.getUTCDate() !== day) return null;
  return { name, day: `${match[1]}-${match[2]}-${match[3]}` };
}

/** 审计流分页边界（默认 50，硬上限 200，防止面板一次拉爆上下文）。 */
export const AUDIT_FEED_LIMITS = Object.freeze({ defaultLimit: 50, maxLimit: 200 });

/** deny 原因码 → 面板能直接展示的中文白话（只做措辞映射，不参与判定）。 */
const DENY_LABELS = Object.freeze({
  [REASONS.INVALID_INPUT]: '空的或非字符串路径',
  [REASONS.FILESYSTEM_ROOT]: '盘符根 / 文件系统根',
  [REASONS.SYSTEM_DIRECTORY]: '系统目录',
  [REASONS.HOME_DIRECTORY]: '用户主目录本身',
  [REASONS.PERSONAL_DIRECTORY]: '个人核心目录（桌面 / 文档 / 下载 / 图片等）',
  [REASONS.CLOUD_SYNC_DIRECTORY]: '云同步目录（OneDrive / iCloud / Dropbox 等）',
  [REASONS.DSH_CORE]: 'DSH 命脉（.dsh 的配置 / 会话 / 凭据 / 工具）',
  [REASONS.SENSITIVE_DOT_DIRECTORY]: '敏感凭据目录（.ssh / .aws / .kube / .gnupg）',
  [REASONS.PROTECTED_ROOT]: '已登记的自定义受保护根',
  [REASONS.LINK_IN_CHAIN]: '路径链上有符号链接 / junction',
  [REASONS.INBOUND_LINK]: '指向受保护目标的入站链接',
  [REASONS.DEVICE_NAMESPACE]: 'Windows 设备命名空间路径',
  [REASONS.DRIVE_RELATIVE_PATH]: '驱动器相对歧义路径（如 C:notes）',
  [REASONS.NTFS_ADS]: 'NTFS 备用数据流',
  [REASONS.UNCERTAIN_SHORT_NAME]: '无法展开的 8.3 短名',
});

// ───────────────────────────── 基础小工具 ─────────────────────────────

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function asString(value) {
  return typeof value === 'string' ? value : (value === null || value === undefined ? '' : String(value));
}

function clip(text, max = 80) {
  const s = asString(text);
  return s.length <= max ? s : `${s.slice(0, max)}…`;
}

function typeName(value) {
  if (value === null) return 'null';
  if (Array.isArray(value)) return 'array';
  return typeof value;
}

function errorOf(field, code, message) {
  return Object.freeze({ field: field ?? null, code, message });
}

function warn(logger, message, error) {
  try {
    if (error === undefined) logger?.warn?.(`${TAG} ${message}`);
    else logger?.warn?.(`${TAG} ${message}`, error);
  } catch { /* 告警失败绝不影响主流程 */ }
}

/** 一律返回**冻结**配置：调用方拿到的配置不能被就地改写（否则内存态与磁盘态会静默分叉）。 */
function freezeConfig(config) {
  return Object.freeze({
    mode: config.mode,
    vaultEnabled: config.vaultEnabled,
    vaultRetentionDays: config.vaultRetentionDays,
    vaultMaxSizeGb: config.vaultMaxSizeGb,
    allowRoots: Object.freeze([...config.allowRoots]),
    protectedRoots: Object.freeze([...config.protectedRoots]),
  });
}

function sameConfig(a, b) {
  if (a.mode !== b.mode
    || a.vaultEnabled !== b.vaultEnabled
    || a.vaultRetentionDays !== b.vaultRetentionDays
    || a.vaultMaxSizeGb !== b.vaultMaxSizeGb) return false;
  const sameList = (left, right) => left.length === right.length
    && left.every((item, index) => item === right[index]);
  return sameList(a.allowRoots, b.allowRoots) && sameList(a.protectedRoots, b.protectedRoots);
}

function resolveFsApi(injected) {
  const base = {
    existsSync,
    mkdirSync,
    readFileSync,
    readdirSync,
    renameSync,
    unlinkSync,
    writeFileSync,
  };
  if (!isPlainObject(injected)) return base;
  const merged = { ...base };
  for (const [key, value] of Object.entries(injected)) {
    if (typeof value === 'function') merged[key] = value;
  }
  return merged;
}

// ───────────────────────────── 策略与路径 ─────────────────────────────

/**
 * 接受两种入参：已装配的 policy 实例，或 `createPolicy` 的入参对象（实例原样复用，不重建）。
 * policyOptions 里的 allowRoots/protectedRoots 只用于**分类**，不会让候选路径自我批准：
 * `classifyPath` 的硬拒判定排在 allowRoots 放行之前，因此"把 C:\\ 塞进 allowRoots 再自证"走不通。
 */
function isPolicyInstance(value) {
  return isPlainObject(value)
    && typeof value.platform === 'string'
    && typeof value.workspaceRoot === 'string'
    && Array.isArray(value.systemRoots)
    && Array.isArray(value.personalRoots)
    && Array.isArray(value.dshCorePaths)
    && Array.isArray(value.allowRoots);
}

/**
 * 已装配的 policy 实例必须**原样复用**（`wire.mjs` 的 runtime.policy 可直接透传）；若重建，
 * 调用方自定义的 systemRoots / homeRoots / protectedRoots 会丢失，红线判定就与真正的守卫不一致。
 */
function policyOf(policyOptions) {
  const opts = isPlainObject(policyOptions) ? policyOptions : {};
  if (typeof opts.classifyPath === 'function') return opts;
  if (isPolicyInstance(opts)) return opts;
  return createPolicy(opts);
}

/**
 * 是否**平台意义上的绝对路径**（用于挡住 `foo/bar`、`..\\x`、`C:notes` 这类会被 fs 相对当前工作区解析的输入）。
 * 与 policy 的分工：这里只判"是不是绝对",是不是禁区由 `classifyPath` 判（单一事实源）。
 */
function isAbsolutePathFor(value, platform) {
  const text = asString(value).trim();
  if (text.length === 0) return false;
  // translateMsysPath 兼管 `/h/work` → `H:\work` 与 `\\?\` 前缀归一，避免两处各写一套 Windows 变体规则。
  const translated = translateMsysPath(text, platform);
  if (platform === 'win32') {
    return /^[A-Za-z]:[\\/]/.test(translated) || /^\\\\[^\\/]+[\\/][^\\/]+/.test(translated);
  }
  return translated.startsWith('/');
}

/** 配置默认落点：显式 configPath > 显式 dshHome > policyOptions.dshHome > policy.dshHome > env.DSH_HOME > ~/.dsh。 */
function resolveConfigPath(options, policyOptions, policy) {
  const explicit = asString(options.configPath).trim();
  if (explicit.length > 0) return explicit;
  const explicitHome = asString(options.dshHome).trim()
    || asString(policyOptions.dshHome).trim()
    || asString(policy.dshHome).trim();
  if (explicitHome.length > 0) return join(explicitHome, CONFIG_FILE_NAME);
  const env = isPlainObject(policyOptions.env) ? policyOptions.env : (globalThis.process?.env ?? {});
  const fromEnv = asString(env.DSH_HOME).trim();
  if (fromEnv.length > 0) return join(fromEnv, CONFIG_FILE_NAME);
  return join(homedir(), '.dsh', CONFIG_FILE_NAME);
}

// ───────────────────────────── 字段校验 ─────────────────────────────

function checkMode(value) {
  if (typeof value !== 'string') {
    return {
      ok: false,
      errors: [errorOf('mode', CONFIG_ERROR_CODES.INVALID_MODE,
        `mode 必须是字符串（收到 ${typeName(value)}），可选值：${EVALUATE_MODES.join(' / ')}`)],
      warnings: [],
      value: undefined,
    };
  }
  if (!EVALUATE_MODES.includes(value)) {
    return {
      ok: false,
      errors: [errorOf('mode', CONFIG_ERROR_CODES.INVALID_MODE,
        `mode 只能是 ${EVALUATE_MODES.join(' / ')}，收到「${clip(value, 40)}」`)],
      warnings: [],
      value: undefined,
    };
  }
  return { ok: true, errors: [], warnings: [], value };
}

function checkBoolean(field, value) {
  if (typeof value !== 'boolean') {
    return {
      ok: false,
      errors: [errorOf(field, CONFIG_ERROR_CODES.INVALID_TYPE, `${field} 必须是 true 或 false（收到 ${typeName(value)}）`)],
      warnings: [],
      value: undefined,
    };
  }
  return { ok: true, errors: [], warnings: [], value };
}

function checkRange(field, value, { min, max, integer }) {
  const name = integer ? '整数' : '数值';
  if (typeof value !== 'number' || !Number.isFinite(value)) {
    return {
      ok: false,
      errors: [errorOf(field, CONFIG_ERROR_CODES.INVALID_TYPE, `${field} 必须是有限${name}（收到 ${typeName(value)}${typeof value === 'number' ? ` ${value}` : ''}）`)],
      warnings: [],
      value: undefined,
    };
  }
  if (integer && !Number.isInteger(value)) {
    return {
      ok: false,
      errors: [errorOf(field, CONFIG_ERROR_CODES.OUT_OF_RANGE, `${field} 必须是整数，收到 ${value}`)],
      warnings: [],
      value: undefined,
    };
  }
  if (value < min || value > max) {
    return {
      ok: false,
      errors: [errorOf(field, CONFIG_ERROR_CODES.OUT_OF_RANGE, `${field} 必须在 ${min} ~ ${max} 之间（${integer ? '含两端整数' : '含两端'}），收到 ${value}`)],
      warnings: [],
      value: undefined,
    };
  }
  return { ok: true, errors: [], warnings: [], value };
}

/**
 * 路径数组校验：绝对路径 + 按平台规范形去重（`D:\\work`、`d:/work/`、`/d/work` 视为同一项）。
 * `enforceDeny=true` 时逐项过 `classifyPath` 权威红线；`soft=false`（面板补丁）命中即整条拒绝，
 * `soft=true`（载入清洗）只丢命中项。
 */
function checkPathList(value, { field, policy, enforceDeny, soft = false }) {
  const errors = [];
  const warnings = [];
  // soft=true（载入清洗）：坏条目只丢自己并留告警，其余条目继续生效；
  // soft=false（面板补丁）：整份补丁原子拒绝，避免用户以为提交成功而实际写进半份配置。
  const reject = soft ? (item) => warnings.push(item) : (item) => errors.push(item);
  if (!Array.isArray(value)) {
    return {
      ok: false,
      errors: [errorOf(field, CONFIG_ERROR_CODES.INVALID_TYPE,
        `${field} 必须是绝对路径字符串数组（收到 ${typeName(value)}）`)],
      warnings,
      value: undefined,
    };
  }
  const platform = policy.platform;
  const out = [];
  const seen = new Set();
  value.forEach((item, index) => {
    const position = `${field}[${index}]`;
    if (typeof item !== 'string' || item.trim().length === 0) {
      reject(errorOf(field, CONFIG_ERROR_CODES.INVALID_TYPE, `${position} 必须是非空字符串（收到 ${typeName(item)}）`));
      return;
    }
    const candidate = item.trim();
    // 绝对路径是硬要求，且必须先于 classifyPath 判定：POSIX 的 resolve 会把相对路径拼到
    // cwd 下，若 cwd 落在系统/家目录内会误报 denied-root(system-directory)。
    // Windows 三种危险形态（设备命名空间 / 驱动器相对 / ADS）虽不满足常规绝对路径，
    // 语义上必须按红线拒绝；仅 enforceDeny 分支豁免，交给 classifyPath 判稳定原因码。
    const windowsDangerShape = enforceDeny && (
      isWindowsDeviceNamespacePath(candidate, platform)
      || isDriveRelativePath(candidate, platform)
      || isDriveRelativePath(translateMsysPath(candidate, platform), platform)
      || hasNtfsAlternateDataStream(candidate, platform));
    if (!windowsDangerShape && !isAbsolutePathFor(candidate, platform)) {
      reject(errorOf(field, CONFIG_ERROR_CODES.NOT_ABSOLUTE_PATH,
        `${position}「${clip(candidate, 120)}」不是绝对路径；相对路径会被按当前工作区解析，含义不唯一`));
      return;
    }
    if (enforceDeny) {
      let verdict;
      try {
        verdict = classifyPath(candidate, policy);
      } catch (error) {
        // 判定器自身异常 ⇒ fail-closed：宁可拒绝这一项，也不放行一条未核实的目录。
        reject(errorOf(field, CONFIG_ERROR_CODES.DENIED_ROOT,
          `${position}「${clip(candidate, 120)}」无法完成红线校验（${clip(error?.message ?? error, 120)}），按最坏情况拒绝`));
        return;
      }
      if (verdict.zone === ZONES.DENY) {
        const label = DENY_LABELS[verdict.reason] ?? `硬拒区（${verdict.reason}）`;
        reject(errorOf(field, CONFIG_ERROR_CODES.DENIED_ROOT,
          `${position}「${clip(candidate, 120)}」是${label}，不能作为允许根放开：`
          + `这等于把系统/个人/凭据命脉直接交给 agent（policy 判定 ${verdict.reason}）。`));
        return;
      }
    }
    const key = normalizePath(candidate, { platform });
    if (seen.has(key)) {
      warnings.push(errorOf(field, CONFIG_ERROR_CODES.DUPLICATE_PATH,
        `${position}「${clip(candidate, 120)}」与前面的项是同一个目录，已自动去重`));
      return;
    }
    seen.add(key);
    out.push(candidate);
  });
  return { ok: soft ? true : errors.length === 0, errors, warnings, value: out };
}

/** 单字段分派（补丁校验与载入清洗共用同一套判据）。 */
function checkField(field, value, policy, { soft = false } = {}) {
  switch (field) {
    case 'mode': return checkMode(value);
    case 'vaultEnabled': return checkBoolean(field, value);
    case 'vaultRetentionDays': return checkRange(field, value, CONFIG_LIMITS.vaultRetentionDays);
    case 'vaultMaxSizeGb': return checkRange(field, value, CONFIG_LIMITS.vaultMaxSizeGb);
    case 'allowRoots': return checkPathList(value, { field, policy, enforceDeny: true, soft });
    case 'protectedRoots': {
      const result = checkPathList(value, { field, policy, enforceDeny: false, soft });
      if (!result.ok) return result;
      // 保护一个本来就被硬拒的目录不危险，只是没意义：接受，但明确告知。
      const warnings = [...result.warnings];
      for (const item of result.value) {
        let verdict;
        try { verdict = classifyPath(item, policy); } catch { continue; }
        if (verdict.zone === ZONES.DENY) {
          warnings.push(errorOf(field, CONFIG_ERROR_CODES.REDUNDANT_PROTECTED_ROOT,
            `「${clip(item, 120)}」本来就在硬拒区（${verdict.reason}），加入 protectedRoots 不产生额外保护`));
        }
      }
      return { ...result, warnings };
    }
    default:
      return {
        ok: false,
        errors: [errorOf(field, CONFIG_ERROR_CODES.UNKNOWN_FIELD,
          `不认识的配置项「${clip(field, 40)}」；可用项：${CONFIG_FIELDS.join(' / ')}`)],
        warnings: [],
        value: undefined,
      };
  }
}

/**
 * 校验一份**部分**配置补丁（面板一次提交的字段集合）。
 *
 * 纯函数：不读盘、不写盘、不触发 onChange。任何一项不合法都返回 `ok:false` 且整份补丁不生效
 * （语义是"表单提交原子成功或原子失败"，避免面板写进半份配置）。
 *
 * @param {object} patch 形如 `{ mode?: ..., vaultRetentionDays?: ..., allowRoots?: [...] }`
 * @param {object} [policyOptions] `createPolicy` 入参，或已装配的 policy 实例
 * @returns {{ok: boolean, errors: Array<{field: string|null, code: string, message: string}>,
 *            warnings: Array<{field: string|null, code: string, message: string}>, patch: object}}
 */
export function validateConfigPatch(patch, policyOptions = {}) {
  const policy = policyOf(policyOptions);
  if (!isPlainObject(patch)) {
    return {
      ok: false,
      errors: [errorOf(null, CONFIG_ERROR_CODES.INVALID_PATCH, `配置补丁必须是对象（收到 ${typeName(patch)}）`)],
      warnings: [],
      patch: {},
    };
  }
  const errors = [];
  const warnings = [];
  const normalized = {};
  for (const key of Object.keys(patch)) {
    if (!CONFIG_FIELDS.includes(key)) {
      errors.push(errorOf(key, CONFIG_ERROR_CODES.UNKNOWN_FIELD,
        `不认识的配置项「${clip(key, 40)}」；可用项：${CONFIG_FIELDS.join(' / ')}`));
      continue;
    }
    const result = checkField(key, patch[key], policy);
    errors.push(...result.errors);
    warnings.push(...result.warnings);
    if (result.ok) normalized[key] = result.value;
  }
  return { ok: errors.length === 0, errors, warnings, patch: normalized };
}

// ───────────────────────────── 载入与清洗 ─────────────────────────────

function normalizeDefaults(input, policy, logger) {
  const raw = isPlainObject(input) ? input : {};
  const config = { ...GUARDIAN_CONFIG_DEFAULTS };
  for (const field of CONFIG_FIELDS) {
    if (!(field in raw)) continue;
    const result = checkField(field, raw[field], policy);
    if (result.ok) {
      config[field] = result.value;
      continue;
    }
    // 代码级 defaults 写错属于开发缺陷：不静默吞掉，退回库级默认并告警。
    warn(logger, `createConfigStore 的 defaults.${field} 不合法，已退回库级默认：`
      + result.errors.map((failure) => failure.message).join('；'));
  }
  return freezeConfig(config);
}

/**
 * 安全默认：**忽略 defaults.mode**，强制 balanced。
 * 依据：配置不可读时若落到 observe，守卫会变成"只看不拦"，用户以为自己被保护其实没有。
 */
function fallbackConfig(defaults) {
  return freezeConfig({ ...defaults, mode: FALLBACK_MODE });
}

/** 清洗一份已解析的配置对象：逐字段校验，坏字段回退默认并留告警；未知字段只提示不生效。 */
function sanitizeLoadedConfig(raw, { defaults, policy, logger }) {
  const warnings = [];
  const config = { ...defaults };
  for (const field of CONFIG_FIELDS) {
    if (!(field in raw)) continue;
    const result = checkField(field, raw[field], policy, { soft: true });
    if (result.ok) {
      config[field] = result.value;
      warnings.push(...result.warnings);
      // soft 模式下坏条目已在 warnings 里逐条留痕，这里补一条聚合告警便于用户定位。
      for (const dropped of result.warnings.filter((item) => item.code !== CONFIG_ERROR_CODES.DUPLICATE_PATH
        && item.code !== CONFIG_ERROR_CODES.REDUNDANT_PROTECTED_ROOT)) {
        warn(logger, `配置项 ${field} 的条目已丢弃：${dropped.message}`);
      }
      continue;
    }
    config[field] = field === 'mode' ? FALLBACK_MODE : defaults[field];
    for (const failure of result.errors) {
      warnings.push({ ...failure, fallback: config[field] });
    }
    warn(logger, `配置项 ${field} 不合法，已回退到「${clip(String(config[field]), 60)}」：`
      + result.errors.map((failure) => failure.message).join('；'));
  }
  for (const key of Object.keys(raw)) {
    if (CONFIG_FIELDS.includes(key)) continue;
    warnings.push(errorOf(key, CONFIG_ERROR_CODES.UNKNOWN_FIELD,
      `配置文件里有不认识的字段「${clip(key, 40)}」，已忽略（可用项：${CONFIG_FIELDS.join(' / ')}）`));
  }
  return { config: freezeConfig(config), warnings };
}

/**
 * 从磁盘载入配置。
 * @returns {{config: object, source: 'file'|'missing'|'corrupt', warnings: Array}}
 */
function loadFromDisk({ configPath, defaults, policy, logger, fsApi }) {
  const fallback = (source, code, message, error) => {
    warn(logger, message, error);
    return {
      config: fallbackConfig(defaults),
      source,
      warnings: [errorOf(null, code, message)],
    };
  };

  let exists = false;
  try {
    exists = fsApi.existsSync(configPath) === true;
  } catch (error) {
    return fallback('missing', CONFIG_ERROR_CODES.CONFIG_UNREADABLE,
      `配置文件存在性检查失败（${configPath}），已按安全默认 mode=${FALLBACK_MODE} 启动`, error);
  }
  if (!exists) {
    return fallback('missing', CONFIG_ERROR_CODES.CONFIG_MISSING,
      `配置文件不存在（${configPath}），已按安全默认 mode=${FALLBACK_MODE} 启动`);
  }

  let text;
  try {
    text = asString(fsApi.readFileSync(configPath, 'utf8'));
  } catch (error) {
    return fallback('corrupt', CONFIG_ERROR_CODES.CONFIG_UNREADABLE,
      `配置文件读取失败（${configPath}），已按安全默认 mode=${FALLBACK_MODE} 启动`, error);
  }

  let raw;
  try {
    // 兼容手工编辑留下的 BOM：JSON.parse 不接受前导 \uFEFF。
    raw = JSON.parse(text.replace(/^\uFEFF/, ''));
  } catch (error) {
    return fallback('corrupt', CONFIG_ERROR_CODES.CONFIG_CORRUPT,
      `配置文件不是合法 JSON（${configPath}），已按安全默认 mode=${FALLBACK_MODE} 启动：${clip(error?.message ?? error, 160)}`, error);
  }
  if (!isPlainObject(raw)) {
    return fallback('corrupt', CONFIG_ERROR_CODES.CONFIG_CORRUPT,
      `配置文件顶层必须是对象（收到 ${typeName(raw)}），已按安全默认 mode=${FALLBACK_MODE} 启动`);
  }

  const { config, warnings } = sanitizeLoadedConfig(raw, { defaults, policy, logger });
  return { config, source: 'file', warnings };
}

// ───────────────────────────── 原子写 ─────────────────────────────

/**
 * 原子落盘：同目录 `.tmp` 写入 → `renameSync` 替换。
 * 失败时尽力清掉 .tmp（不留半份文件，也不删用户原配置），再把错误抛给调用方统一处置。
 * UTF-8 无 BOM（JSON.stringify 不会产生 BOM）。
 */
function writeAtomically(configPath, config, fsApi) {
  const tmpPath = `${configPath}.tmp`;
  const text = `${JSON.stringify(config, null, 2)}\n`;
  try {
    fsApi.mkdirSync(dirname(configPath), { recursive: true });
    // 配置里只有本机路径与档位，没有凭据；仍按最小权限落盘（POSIX 生效，Windows 忽略 mode）。
    fsApi.writeFileSync(tmpPath, text, { encoding: 'utf8', mode: 0o600 });
    fsApi.renameSync(tmpPath, configPath);
  } catch (error) {
    try { fsApi.unlinkSync(tmpPath); } catch { /* tmp 可能根本没写成 */ }
    throw error;
  }
  return configPath;
}

// ───────────────────────────── 配置存储 ─────────────────────────────

/**
 * 创建配置存储。
 *
 * @param {object} [options]
 * @param {string} [options.configPath] 显式配置文件路径（缺省 `<dshHome>/guardian-config.json`）
 * @param {string} [options.dshHome] 显式 dshHome（优先级低于 configPath）
 * @param {object} [options.defaults] 代码级默认值（只覆盖 CONFIG_FIELDS 里的字段）
 * @param {object} [options.policyOptions] `createPolicy` 入参或已装配 policy（红线判定的唯一依据）
 * @param {(nextConfig: object) => void} [options.onChange] 落盘成功后的同步回调（wire.mjs 热重载策略）
 * @param {{warn?: Function}} [options.logger]
 * @param {object} [options.fsApi] fs 夹具注入点（测试用）
 * @param {() => Date|number} [options.now] 时间源
 */
export function createConfigStore(options = {}) {
  const opt = isPlainObject(options) ? options : {};
  const fsApi = resolveFsApi(opt.fsApi);
  const policyOptions = isPlainObject(opt.policyOptions) ? opt.policyOptions : {};
  const policy = policyOf(policyOptions);
  const configPath = resolveConfigPath(opt, policyOptions, policy);
  const logger = opt.logger !== null && typeof opt.logger === 'object' && typeof opt.logger.warn === 'function'
    ? opt.logger : null;
  const onChange = typeof opt.onChange === 'function' ? opt.onChange : null;
  const defaults = normalizeDefaults(opt.defaults, policy, logger);
  const now = typeof opt.now === 'function' ? opt.now : (() => new Date());
  const stamp = () => {
    try {
      const value = now();
      return value instanceof Date ? value.toISOString() : new Date(value).toISOString();
    } catch { return null; }
  };

  const loaded = loadFromDisk({ configPath, defaults, policy, logger, fsApi });
  let state = {
    config: loaded.config,
    source: loaded.source,
    warnings: loaded.warnings,
    loadedAt: stamp(),
    savedAt: null,
  };

  function getConfig() {
    return state.config;
  }

  function getState() {
    return {
      path: configPath,
      config: state.config,
      source: state.source,
      warnings: state.warnings.map((item) => ({ ...item })),
      loadedAt: state.loadedAt,
      savedAt: state.savedAt,
    };
  }

  /** 重新读盘（面板外部修改 / 排障用）；不改写磁盘。 */
  function reload() {
    const next = loadFromDisk({ configPath, defaults, policy, logger, fsApi });
    state = {
      config: next.config,
      source: next.source,
      warnings: next.warnings,
      loadedAt: stamp(),
      savedAt: null,
    };
    return getState();
  }

  /** 纯校验透传（面板做即时反馈时用，不落盘）；复用已装配 policy，避免每次校验重建策略。 */
  function validate(patch) {
    return validateConfigPatch(patch, policy);
  }

  /**
   * 校验 → 合并 → 原子落盘 → onChange。
   * 失败时不写盘、不改内存态；成功但内容无变化时也不写盘（避免无意义的 rename 与热重载）。
   */
  function update(patch) {
    const checked = validate(patch);
    if (!checked.ok) {
      return {
        ok: false,
        path: configPath,
        changed: false,
        config: state.config,
        errors: checked.errors,
        warnings: checked.warnings,
      };
    }
    const fields = Object.keys(checked.patch);
    if (fields.length === 0) {
      return { ok: true, path: configPath, changed: false, config: state.config, errors: [], warnings: checked.warnings };
    }
    const merged = { ...state.config };
    for (const field of fields) merged[field] = checked.patch[field];
    const nextConfig = freezeConfig(merged);
    if (sameConfig(nextConfig, state.config)) {
      return { ok: true, path: configPath, changed: false, config: state.config, errors: [], warnings: checked.warnings };
    }

    try {
      writeAtomically(configPath, nextConfig, fsApi);
    } catch (error) {
      warn(logger, `配置写入失败（${configPath}），内存态保持上一份有效配置：`, error);
      return {
        ok: false,
        path: configPath,
        changed: false,
        config: state.config,
        errors: [errorOf(null, CONFIG_ERROR_CODES.WRITE_FAILED,
          `配置写入失败：${clip(error?.message ?? error, 200)}；磁盘与内存都仍是上一份有效配置`)],
        warnings: checked.warnings,
      };
    }

    state = {
      config: nextConfig,
      source: 'file',
      warnings: checked.warnings,
      loadedAt: state.loadedAt,
      savedAt: stamp(),
    };
    if (onChange !== null) {
      try { onChange(nextConfig); } catch (error) {
        // 已落盘：热重载失败只告警，不回滚配置（否则磁盘态与内存态会分叉）。
        warn(logger, '配置已保存，但 onChange 热重载回调抛错（磁盘态已生效，重启后仍会读到新配置）：', error);
      }
    }
    return { ok: true, path: configPath, changed: true, config: nextConfig, errors: [], warnings: checked.warnings };
  }

  return Object.freeze({
    path: configPath,
    configPath,
    policy,
    defaults,
    getConfig,
    getState,
    reload,
    update,
    validate,
  });
}

// ───────────────────────────── 审计流读取 ─────────────────────────────

function normalizeLimit(value) {
  const numeric = Number(value);
  if (!Number.isFinite(numeric) || numeric <= 0) return AUDIT_FEED_LIMITS.defaultLimit;
  return Math.min(Math.trunc(numeric), AUDIT_FEED_LIMITS.maxLimit);
}

function normalizeOffset(value) {
  const numeric = Number(value);
  if (!Number.isFinite(numeric) || numeric <= 0) return 0;
  return Math.trunc(numeric);
}

/**
 * 倒序分页读取最近 N 条审计事件（新 → 旧）。
 *
 * 顺序依据：文件名 `audit-YYYY-MM-DD.jsonl` 按 ISO 日期倒序；同一文件内追加写，故行序取反即"新在前"。
 * 每条事件：`redactObject` 脱敏后，再交给 `humanizeEvent(event, {file, day, line})` 追加 `human` 字段
 * （human 结果同样脱敏）。坏行（半行 / 非对象 / 解析失败）只跳过并计数，绝不抛错——面板不能因为
 * 一条畸形审计而整页打不开。
 *
 * @param {object} [options]
 * @param {string} [options.auditDir] 审计目录（缺省返回空流并给出 error）
 * @param {number} [options.limit=50] 条数（硬上限 200）
 * @param {number} [options.offset=0] 跳过最近的多少条（坏行不计入 offset）
 * @param {(event: object, meta: {file: string, day: string, line: number}) => any} [options.humanizeEvent]
 * @param {object} [options.fsApi]
 * @returns {{events: Array, limit: number, offset: number, hasMore: boolean,
 *            files: string[], skipped: number, count: number, errors: Array}}
 */
export function readAuditFeed(options = {}) {
  const opt = isPlainObject(options) ? options : {};
  const fsApi = resolveFsApi(opt.fsApi);
  const dir = asString(opt.auditDir).trim();
  const limit = normalizeLimit(opt.limit);
  const offset = normalizeOffset(opt.offset);
  const humanize = typeof opt.humanizeEvent === 'function' ? opt.humanizeEvent : null;
  const errors = [];
  const result = (events, files, skipped, hasMore) => ({
    events,
    limit,
    offset,
    hasMore,
    files,
    skipped,
    count: events.length,
    errors,
  });

  if (dir.length === 0) {
    errors.push(errorOf(null, CONFIG_ERROR_CODES.AUDIT_UNREADABLE, '未提供审计目录 auditDir，返回空审计流'));
    return result([], [], 0, false);
  }

  let names;
  try {
    names = fsApi.readdirSync(dir) ?? [];
  } catch (error) {
    if (error?.code !== 'ENOENT') {
      errors.push(errorOf(null, CONFIG_ERROR_CODES.AUDIT_UNREADABLE,
        `审计目录不可读（${dir}）：${clip(error?.message ?? error, 160)}`));
    }
    return result([], [], 0, false);
  }

  const files = [];
  for (const entry of names) {
    const name = typeof entry === 'string' ? entry : asString(entry?.name);
    const parsed = parseAuditFileName(name);
    if (parsed !== null) files.push(parsed);
  }
  files.sort((left, right) => right.day.localeCompare(left.day));

  const events = [];
  const readFiles = [];
  let skipped = 0;
  let hasMore = false;
  let skipRemaining = offset;

  outer:
  for (const file of files) {
    let text;
    try {
      text = asString(fsApi.readFileSync(join(dir, file.name), 'utf8'));
    } catch (error) {
      errors.push(errorOf(file.name, CONFIG_ERROR_CODES.AUDIT_UNREADABLE,
        `审计文件不可读：${clip(error?.message ?? error, 160)}`));
      continue;
    }
    readFiles.push(file.name);
    const lines = text.split(/\r?\n/);
    for (let index = lines.length - 1; index >= 0; index -= 1) {
      const line = lines[index].trim();
      if (line.length === 0) continue;
      let parsed;
      try { parsed = JSON.parse(line); } catch { skipped += 1; continue; }
      if (!isPlainObject(parsed)) { skipped += 1; continue; }
      if (skipRemaining > 0) { skipRemaining -= 1; continue; }
      if (events.length >= limit) { hasMore = true; break outer; }
      let event;
      try { event = redactObject(parsed); } catch { skipped += 1; continue; }
      if (humanize !== null) {
        try {
          const human = humanize(event, { file: file.name, day: file.day, line: index + 1 });
          if (human !== null && human !== undefined) {
            event = { ...event, human: redactObject(human) };
          }
        } catch (error) {
          errors.push(errorOf(file.name, CONFIG_ERROR_CODES.HUMANIZE_FAILED,
            `第 ${index + 1} 行白话化失败（原事件仍返回）：${clip(error?.message ?? error, 160)}`));
        }
      }
      events.push({ ...event, file: file.name, day: file.day, line: index + 1 });
    }
  }

  return result(events, readFiles, skipped, hasMore);
}

export { CONFIG_FILE_NAME, FALLBACK_MODE };
