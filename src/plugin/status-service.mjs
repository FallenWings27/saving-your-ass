// src/plugin/status-service.mjs — 零强依赖只读 guardianStatus 安全快照服务（零第三方运行依赖）。
//
// 职责边界：
//   - 只做「读 + 计数 + 归类 + 脱敏 + 冻结」：从既有权威实现取数（审计流 → config-store 的
//     readAuditFeed，保险箱计数 → vault 的 listVault，档位/保护态 → 装配层注入的 getter），
//     本文件**不复制**任何扫描、路径、进程、Git、档位或脱敏规则。
//   - 快照只放计数 / 枚举 / 时间戳：不放明文路径、命令正文、凭据、token、用户名校验串；
//     唯一脱敏出口是 core/redact.mjs 的 redactObject（与审计、HTTP、面板共用同一事实源）。
//   - 不 import 宿主包、不读进程表、不写盘、不挂 ctx 生命周期；宿主侧接线只在 wire.mjs。
//   - 只读：对外只暴露 getter / snapshot()，没有任何写接口；dispose() 只翻转本地标记。
//   - 零强依赖：本模块与 wire 的接入都不新增 inject；宿主没有 ctx.provide 时整个服务不创建。

import { redactObject } from '../core/redact.mjs';
import { listVault } from '../vault/index.mjs';
import { readAuditFeed, AUDIT_FEED_LIMITS } from './config-store.mjs';

/** 服务名（唯一正本；wire.mjs 与测试都引用本常量，不各自写字符串）。 */
export const GUARDIAN_STATUS_SERVICE = 'guardianStatus';

/** 快照结构版本：消费方按它判断字段口径，字段增减必须递增。 */
export const GUARDIAN_STATUS_SCHEMA_VERSION = 1;

/** 单次快照最多返回的近期事件条数（写死上限，防一次拉爆消费方上下文）。 */
export const STATUS_MAX_RECENT_EVENTS = 8;

/** 当日计数扫描窗口，直接引用 config-store 的权威硬上限，不自造第二个数字。 */
export const STATUS_SCAN_LIMIT = AUDIT_FEED_LIMITS.maxLimit;

/** 事件类型枚举：只认守卫/配置层实际写出的 type，其余一律归 'other'。 */
const EVENT_TYPE_ENUM = Object.freeze([
  'allowed', 'blocked', 'ask-denied', 'guard-failure',
  'monotonic-fallback-blocked', 'config-relaxed',
  'exec-host-boundary-denied',
]);

/** 裁决枚举：与 core/evaluate.mjs 的 EVALUATE_ACTIONS 同口径的收敛集合。 */
const ACTION_ENUM = Object.freeze(['allow', 'deny', 'ask', 'relax', 'unknown']);

/** 档位枚举：与 core/evaluate.mjs 的 EVALUATE_MODES 同口径，未知一律回 observe（fail-safe 展示）。 */
const MODE_ENUM = Object.freeze(['balanced', 'strict', 'observe']);

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function asString(value) {
  return typeof value === 'string' ? value : (value === null || value === undefined ? '' : String(value));
}

function asEnum(value, whitelist, fallback) {
  const text = asString(value);
  return whitelist.includes(text) ? text : fallback;
}

function asCount(value) {
  return Number.isSafeInteger(value) && value >= 0 ? value : 0;
}

const ISO_DATE_RE = /^\d{4}-\d{2}-\d{2}$/;

/** 只保留 ISO 时间戳形态，其余归 null（绝不把原始对象/命令正文带进快照）。 */
function asTimestamp(value) {
  if (value instanceof Date) {
    return Number.isFinite(value.getTime()) ? value.toISOString() : null;
  }
  if (typeof value !== 'string') return null;
  if (ISO_DATE_RE.test(value)) return value;
  const time = Date.parse(value);
  return Number.isFinite(time) ? new Date(time).toISOString() : null;
}

/** 本地日期戳，与 wire.mjs 的 dateStampOf / 审计文件名口径一致。 */
function dayStampOf(now) {
  const date = now instanceof Date ? now : new Date();
  const year = date.getFullYear();
  const month = String(date.getMonth() + 1).padStart(2, '0');
  const day = String(date.getDate()).padStart(2, '0');
  return `${year}-${month}-${day}`;
}

function deepFreeze(value) {
  if (value && typeof value === 'object' && !Object.isFrozen(value)) {
    Object.freeze(value);
    for (const key of Object.keys(value)) deepFreeze(value[key]);
  }
  return value;
}

/** 单一事件投影：只有 at / type / action 三个枚举或时间戳字段。 */
function projectEvent(event) {
  return deepFreeze({
    at: asTimestamp(event?.at),
    type: asEnum(event?.type, EVENT_TYPE_ENUM, 'other'),
    action: asEnum(event?.action, ACTION_ENUM, 'unknown'),
  });
}

/**
 * 从审计流导出当日计数与近期事件。
 * 读盘失败 / 目录不可读一律返回空计数并标 available:false，绝不抛给消费方，也绝不影响保护本身。
 */
function auditSummaryOf(auditDir, fsApi, now) {
  const date = dayStampOf(now());
  const blank = {
    date,
    scanned: 0,
    window: STATUS_SCAN_LIMIT,
    available: false,
    total: 0,
    allowed: 0,
    blocked: 0,
    askDenied: 0,
    guardFailures: 0,
    configRelaxations: 0,
    recentEvents: Object.freeze([]),
  };
  if (asString(auditDir).length === 0) return blank;

  let feed;
  try {
    feed = readAuditFeed({ auditDir, limit: STATUS_SCAN_LIMIT, fsApi });
  } catch {
    return blank;
  }
  const events = Array.isArray(feed?.events) ? feed.events : [];
  const today = events.filter((event) => asString(event?.day) === date);
  const recentEvents = today.slice(0, STATUS_MAX_RECENT_EVENTS).map(projectEvent);
  const counts = {
    ...blank,
    scanned: asCount(feed?.count),
    available: true,
    total: today.length,
    allowed: today.filter((event) => event?.type === 'allowed').length,
    blocked: today.filter((event) => event?.type === 'blocked').length,
    askDenied: today.filter((event) => event?.type === 'ask-denied').length,
    guardFailures: today.filter((event) => event?.type === 'guard-failure' && event?.risky === true).length,
    configRelaxations: today.filter((event) => event?.type === 'config-relaxed').length,
    recentEvents: Object.freeze(recentEvents),
  };
  return counts;
}

/** 保险箱计数：只读 listVault 的长度，不把任何条目/路径带进快照。 */
function vaultCountOf(getVault) {
  try {
    const vault = getVault();
    if (!vault) return 0;
    const entries = listVault(vault);
    return Array.isArray(entries) ? entries.length : 0;
  } catch {
    return 0;
  }
}

/**
 * 构造只读 guardianStatus 服务。
 *
 * @param {object} [deps] 全部可选、全部惰性读取；只由 wire.mjs 装配，消费方不传参。
 * @param {() => string} [deps.getMode] 当前档位 getter（热切档后返回新值）
 * @param {() => boolean} [deps.isProtected] 单调守卫当前是否已接管
 * @param {() => unknown} [deps.getVault] 当前保险箱门面 getter
 * @param {string} [deps.auditDir] 审计目录
 * @param {object} [deps.fsApi] 文件系统夹具（测试用；缺省走 node:fs）
 * @param {() => Date} [deps.now] 时间源（测试冻结用）
 * @param {boolean} [deps.interactiveAsk] 宿主是否提供可交互确认通道
 * @returns {Readonly<{snapshot: Function, dispose: Function, ...}>}
 */
export function createGuardianStatusService(deps = {}) {
  const opt = isPlainObject(deps) ? deps : {};
  const getMode = typeof opt.getMode === 'function' ? opt.getMode : () => 'balanced';
  const isProtected = typeof opt.isProtected === 'function' ? opt.isProtected : () => false;
  const getVault = typeof opt.getVault === 'function' ? opt.getVault : () => null;
  const auditDir = asString(opt.auditDir);
  const fsApi = isPlainObject(opt.fsApi) ? opt.fsApi : undefined;
  const now = typeof opt.now === 'function' ? opt.now : (() => new Date());
  const interactiveAsk = opt.interactiveAsk === true;
  let disposed = false;

  /** 生成一份全新、冻结、脱敏的快照；每次调用都重算，绝不返回可被消费方改写的旧引用。 */
  function snapshot() {
    const audit = auditSummaryOf(auditDir, fsApi, now);
    const payload = {
      schemaVersion: GUARDIAN_STATUS_SCHEMA_VERSION,
      service: GUARDIAN_STATUS_SERVICE,
      mode: asEnum(getMode(), MODE_ENUM, 'observe'),
      protected: isProtected() === true,
      todayCounts: {
        date: audit.date,
        window: audit.window,
        scanned: audit.scanned,
        available: audit.available,
        total: audit.total,
        allowed: audit.allowed,
        blocked: audit.blocked,
        askDenied: audit.askDenied,
        guardFailures: audit.guardFailures,
        configRelaxations: audit.configRelaxations,
      },
      vaultCount: vaultCountOf(getVault),
      recentHumanEvents: audit.recentEvents.map(projectEvent),
      approvalPolicy: {
        mode: interactiveAsk ? 'interactive' : 'never',
        interactiveAsk,
      },
      generatedAt: asTimestamp(now()),
      disposed,
    };
    // 唯一脱敏出口：即便上游夹具塞进了意外字段，也不让明文穿透本服务边界。
    return deepFreeze(redactObject(payload));
  }

  const service = Object.freeze({
    schemaVersion: GUARDIAN_STATUS_SCHEMA_VERSION,
    snapshot,
    get mode() { return snapshot().mode; },
    get protected() { return snapshot().protected; },
    get todayCounts() { return snapshot().todayCounts; },
    get vaultCount() { return snapshot().vaultCount; },
    get recentHumanEvents() { return snapshot().recentHumanEvents; },
    get approvalPolicy() { return snapshot().approvalPolicy; },
    dispose() { disposed = true; },
  });
  return service;
}

export {
  EVENT_TYPE_ENUM,
  ACTION_ENUM,
  MODE_ENUM,
  deepFreeze,
};
