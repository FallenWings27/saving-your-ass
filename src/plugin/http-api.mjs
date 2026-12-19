// src/plugin/http-api.mjs — DSH WebServer HTTP API 桥（零第三方运行依赖）。
//
// 职责边界（本文件只做三件事）：
//   1. 把 `@deepseek-ai/dsh-host-webserver` 的 `WebRoute` 契约翻译成**一条 `prefix` 路由**
//      `{ kind: 'prefix', path: '/api/dsh-guardian', handler }` —— 单条注册既避免
//      「尾斜杠落进 SPA fallback 被当页面渲染」，也让 5 个端点共用同一个前置闸门；
//      handler 内按**严格白名单**分派（`GET /status`、`POST /config`、`GET /vault`、
//      `POST /vault/restore`、`GET /events`），其余子路径一律 JSON 404，绝不放行到页面兜底。
//   2. **鉴权与输入卫生**：有 `connection` 服务时最先调 `connection.requestRejection({ headers })`
//      （实测契约：返回 `401 | 403 | undefined`）；没有 `connection` 的离线模式退化为
//      严格回环 Host（`127.0.0.1` / `localhost` / `[::1]`）+ 同源 Origin 校验。
//      写端点固定三闸：只接受 POST（405 + `Allow`）→ `Content-Type: application/json`（415）
//      → 必带 `x-dsh-guardian-ui: 1`（403）；请求体硬上限 64 KiB（413）。
//   3. 把面板要读写的东西**原样转给权威实现**：配置 → `./config-store.mjs` 的 `update()`，
//      保险箱 → `../vault/index.mjs` 的 `listVault()` / `restore()`，动态流 → `readAuditFeed()`，
//      脱敏 → `../core/redact.mjs` 的 `redactObject`。本文件不重写任何一条路径红线、
//      档位清单、体积账本或脱敏规则。
//
// 三条硬纪律：
//   · **fail-closed**：鉴权服务抛错、Host 缺失、`Origin: null`、跨源、`Sec-Fetch-Site: cross-site`
//     一律拒绝；拿不准就拒绝，不"为了方便"放宽成放行。
//   · **放宽必须留痕**：任何降低防护的操作（档位降级 / 新增允许目录 / 关掉保险箱）在落盘成功后
//     立刻写一条高可见度 `config-relaxed` 审计事件（先 `redactObject`，再交给注入的
//     脱敏审计回调 `deps.onAuditEvent`），并同步 `logger.warn`——放宽是用户的正当选择，
//     但绝不能悄悄发生。
//   · **装配期零副作用**：`createGuardianHttpRoutes()` / `registerGuardianHttpRoutes()` 不调
//     `webServer.getOrigin()`、不读 `port`（listen 前必抛）、不读盘、不注册监听器；
//     一切宿主事实都在请求处理期内惰性获取。
//
// 面板契约（`src/plugin/client.js` 已按此读取，改动必须同步两边）：
//   GET  /status          → { ok, mode, config, protection, protected, vault, vaultCount, recentBlocks, api }
//   POST /config          → 成功回 /status 同形 + { changed, warnings }；校验失败 400 + { errors }
//   GET  /vault?limit=50  → { ok, available, entries, count, returned, limit, totalBytes }
//   POST /vault/restore   → 200 { ok, entryId, targetPath }；冲突 409 + { suggestedPath }；404 / 403 见映射表
//   GET  /events?limit=50 → { ok, events, count, limit, offset, hasMore, skipped, files, errors }
//
// deps 契约（`wire.mjs` 集成时按此传参；除 configStore 外全部可选、全部惰性读取）：
//   configStore    必需  `createConfigStore()` 的返回值（需 getConfig / getState / update）
//   vault          可选  `createVault()` 的返回值
//   auditDir       可选  审计目录（/events 与近期拦截数的来源）
//   humanizeEvent  可选  白话翻译器（`humanizer/index.mjs` 的 humanizeAuditEvent），本文件不 import humanizer
//   onAuditEvent   可选  脱敏审计回调（放宽事件走这里；与 `wire.mjs` 的 createAuditWriter.write 同签名）
//   getProtection  可选  () => { installed, protected, reason?, warning? }（守卫挂载态的唯一来源）
//   protection     可选  同上静态对象
//   connection     可选  `@deepseek-ai/dsh-client-connection` 的 Host 服务（实测契约：
//                        `requestRejection({ headers }) → 401 | 403 | undefined`）；
//                        也接受 `ctx.get('connection')` / `ctx.connection` / `getConnection()` 惰性取用
//   ctx            可选  Cordis 上下文（只在请求处理期内被读，装配期不碰）
//   logger         可选  { warn }，只记内部异常与放宽动作，不进响应体
//   now            可选  时间源（测试冻结时间戳用）

import { redactObject } from '../core/redact.mjs';
import {
  AUDIT_FEED_LIMITS,
  CONFIG_ERROR_CODES,
  readAuditFeed,
} from './config-store.mjs';
import { VaultError, VAULT_ERRORS, listVault, restore } from '../vault/index.mjs';

const TAG = '[dsh-guardian]';

/** 全部端点共用前缀；也正是唯一注册进 WebServer 的 `prefix` 路由路径（无尾斜杠）。 */
export const GUARDIAN_API_PREFIX = '/api/dsh-guardian';

/** 5 个端点的绝对路径（白名单的唯一正本；`HTTP_ENDPOINT_TABLE` 的 suffix 由它派生）。 */
export const HTTP_ENDPOINTS = Object.freeze({
  status: `${GUARDIAN_API_PREFIX}/status`,
  config: `${GUARDIAN_API_PREFIX}/config`,
  vault: `${GUARDIAN_API_PREFIX}/vault`,
  restore: `${GUARDIAN_API_PREFIX}/vault/restore`,
  events: `${GUARDIAN_API_PREFIX}/events`,
});

/** 请求体硬上限（面板只会提交几百字节的补丁；64 KiB 已足够，超限一律 413）。 */
export const HTTP_BODY_LIMIT_BYTES = 64 * 1024;

/** 面板列表分页：默认 50、硬上限 200（防止一次拉爆上下文）。 */
export const VAULT_LIST_LIMITS = Object.freeze({ defaultLimit: 50, maxLimit: 200 });

/** `/status` 里「近期拦截」的统计口径：只扫最近 200 条审计（上限来自 config-store 权威常量）。 */
export const RECENT_BLOCK_SCAN_LIMIT = AUDIT_FEED_LIMITS.maxLimit;

/** 算作「拦截」的审计事件类型（与 `plugin/guard.mjs` 写出的 type 逐字一致）。 */
export const BLOCK_EVENT_TYPES = Object.freeze(['blocked', 'ask-denied', 'monotonic-fallback-blocked']);

/** 档位严格度（只做「是不是放宽」的比较，档位取值本身仍来自权威配置）。 */
export const MODE_STRICTNESS = Object.freeze({ strict: 3, balanced: 2, observe: 1 });

/** 回环主机名白名单（`127/8` 由下面的正则单独判，IPv6 只认 `::1`）。 */
const LOOPBACK_NAMES = Object.freeze(new Set([
  'localhost',
  '::1',
  '0:0:0:0:0:0:0:1',
  '::ffff:127.0.0.1',
]));

const IPV4_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;

/** 所有响应共有的头（JSON + 不缓存 + 不嗅探）。 */
const BASE_HEADERS = Object.freeze({
  'Content-Type': 'application/json; charset=utf-8',
  'Cache-Control': 'no-store',
  'X-Content-Type-Options': 'nosniff',
});

/** `VaultError.code` → HTTP 状态码（认不出的码按 500 处理，绝不猜成 200）。 */
const VAULT_STATUS = Object.freeze(new Map([
  [VAULT_ERRORS.INVALID_ENTRY_ID, 400],
  [VAULT_ERRORS.NOT_FOUND, 404],
  [VAULT_ERRORS.PATH_ESCAPE, 403],
  [VAULT_ERRORS.TOO_LARGE, 400],
  [VAULT_ERRORS.LINK_IN_SOURCE, 403],
  [VAULT_ERRORS.HARDLINK_IN_SOURCE, 403],
  [VAULT_ERRORS.CONFLICT, 409],
  [VAULT_ERRORS.IN_USE, 409],
  [VAULT_ERRORS.ENTRY_BUSY, 409],
  [VAULT_ERRORS.CHECKSUM_MISMATCH, 409],
  [VAULT_ERRORS.COUNT_MISMATCH, 409],
  [VAULT_ERRORS.SIZE_MISMATCH, 409],
  [VAULT_ERRORS.SOURCE_CHANGED, 409],
  [VAULT_ERRORS.IO_LOCKED, 503],
  [VAULT_ERRORS.EXDEV_RETRY, 503],
]));

/** 还原失败的**白话**结论（技术排错字段留在 detail / code 里，不进主文案）。 */
const VAULT_MESSAGES = Object.freeze({
  [VAULT_ERRORS.INVALID_ENTRY_ID]: '这条备份编号看起来不对，请刷新列表后重试。',
  [VAULT_ERRORS.NOT_FOUND]: '保险箱里找不到这一条（可能已经还原过，或已过期清理）。',
  [VAULT_ERRORS.PATH_ESCAPE]: '那个位置在安全禁区里，不能还原到那里。请换一个位置再试。',
  [VAULT_ERRORS.TOO_LARGE]: '这一条太大，超出了当前保险箱的单条上限。',
  [VAULT_ERRORS.LINK_IN_SOURCE]: '备份里有链接，出于安全考虑不能这样还原。',
  [VAULT_ERRORS.HARDLINK_IN_SOURCE]: '备份与原位置共用同一份数据，为免互相改写，这里不做还原。',
  [VAULT_ERRORS.CONFLICT]: '原位置已经有同名内容，没有覆盖。',
  [VAULT_ERRORS.IN_USE]: '这一条正在被另一个操作处理，请稍后再试。',
  [VAULT_ERRORS.ENTRY_BUSY]: '这一条正在被另一个操作处理，请稍后再试。',
  [VAULT_ERRORS.CHECKSUM_MISMATCH]: '校验没通过：备份内容和记录对不上，为安全起见没有还原。',
  [VAULT_ERRORS.COUNT_MISMATCH]: '校验没通过：文件数量和记录对不上，为安全起见没有还原。',
  [VAULT_ERRORS.SIZE_MISMATCH]: '校验没通过：体积和记录对不上，为安全起见没有还原。',
  [VAULT_ERRORS.SOURCE_CHANGED]: '原位置在你操作期间被改过，为免覆盖新内容，这次没有还原。',
  [VAULT_ERRORS.IO_LOCKED]: '文件正被别的程序占用，这次什么都没改动，可以稍后原样重试。',
  [VAULT_ERRORS.EXDEV_RETRY]: '跨盘搬运中途失败（数据已保留在保险箱），可以稍后重试。',
});

// ───────────────────────────── 基础小工具 ─────────────────────────────

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function asString(value) {
  if (typeof value === 'string') return value;
  return value === null || value === undefined ? '' : String(value);
}

function clip(text, max) {
  const value = asString(text);
  return value.length <= max ? value : `${value.slice(0, max)}…`;
}

function warnOf(deps, message, error) {
  try {
    deps?.logger?.warn?.(`${TAG} ${message}`, error);
  } catch {
    /* logger 自己炸了也不能影响响应 */
  }
}

function nowIso(deps) {
  try {
    const source = typeof deps?.now === 'function' ? deps.now() : new Date();
    const date = source instanceof Date ? source : new Date(source);
    return Number.isNaN(date.getTime()) ? null : date.toISOString();
  } catch {
    return null;
  }
}

// ───────────────────────────── 鉴权闸门 ─────────────────────────────

/** `localhost`、`127/8`（任意回环地址）、`::1` 及其映射形式算回环；其余一律不算。 */
export function isLoopbackHostname(value) {
  const name = asString(value).trim().toLowerCase().replace(/\.$/, '');
  if (name.length === 0) return false;
  if (LOOPBACK_NAMES.has(name)) return true;
  const match = IPV4_RE.exec(name);
  if (match === null) return false;
  if (match[1] !== '127') return false;
  for (let index = 2; index <= 4; index += 1) {
    if (Number(match[index]) > 255) return false;
  }
  return true;
}

/**
 * 从 `Host` 头取出主机名（去掉端口；IPv6 去括号）。
 * 例：`127.0.0.1:8080` → `127.0.0.1`，`[::1]:8080` → `::1`，`::1` → `::1`。
 */
function hostnameOfHeader(value) {
  const text = asString(value).trim().toLowerCase();
  if (text.length === 0) return '';
  if (text.startsWith('[')) {
    const end = text.indexOf(']');
    return end < 0 ? '' : text.slice(1, end);
  }
  const first = text.indexOf(':');
  if (first >= 0 && first === text.lastIndexOf(':')) return text.slice(0, first);
  return text;
}

function isLoopbackOrigin(value) {
  let url;
  try {
    url = new URL(asString(value));
  } catch {
    return false;
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return false;
  return isLoopbackHostname(url.hostname.replace(/^\[/, '').replace(/\]$/, ''));
}

/**
 * 惰性解析 `connection` 服务（`@deepseek-ai/dsh-client-connection`）。
 * 只在请求处理期内调用：装配期读 `ctx.get('connection')` 会在服务还没挂上时拿到空值，
 * 从而把「有鉴权」的系统误判成离线模式——那正是最危险的一种误判。
 */
function resolveConnection(deps) {
  const direct = deps?.connection;
  if (isPlainObject(direct) && typeof direct.requestRejection === 'function') return direct;
  if (typeof direct === 'function') {
    try {
      const created = direct();
      if (isPlainObject(created) && typeof created.requestRejection === 'function') return created;
    } catch (error) {
      warnOf(deps, 'connection 工厂抛错，按离线严格模式处理', error);
    }
  }
  if (typeof deps?.getConnection === 'function') {
    try {
      const value = deps.getConnection();
      if (isPlainObject(value) && typeof value.requestRejection === 'function') return value;
    } catch (error) {
      warnOf(deps, 'getConnection() 抛错，按离线严格模式处理', error);
    }
  }
  const ctx = deps?.ctx;
  if (ctx && typeof ctx === 'object') {
    if (typeof ctx.get === 'function') {
      try {
        const value = ctx.get('connection');
        if (isPlainObject(value) && typeof value.requestRejection === 'function') return value;
      } catch {
        /* 服务未就绪：按离线模式处理 */
      }
    }
    // 仅在无 ctx.get 时退回直接属性读（Cordis 4.x Proxy 未 inject 时读 ctx.connection 会同步 throw）。
    try {
      const value = ctx.connection;
      if (isPlainObject(value) && typeof value.requestRejection === 'function') return value;
    } catch {
      /* 未声明 inject.connection 的 Cordis Proxy：按离线模式处理 */
    }
  }
  return null;
}

/**
 * 请求前置鉴权。
 *
 * 有 `connection` ⇒ **先**走宿主 Host/Origin fence + 会话鉴权（实测返回 `401 | 403 | undefined`）；
 * 无 `connection`（离线单测 / 未装连接服务）⇒ 严格回环 Host 闸，写端点额外校验同源 Origin。
 *
 * @returns {{ok:true, offline:boolean} | {ok:false, status:number, code:string, message:string}}
 */
function authorizeRequest(deps, req) {
  const connection = resolveConnection(deps);
  if (connection !== null) {
    let rejection;
    try {
      rejection = connection.requestRejection({ headers: isPlainObject(req?.headers) ? req.headers : {} });
    } catch (error) {
      warnOf(deps, 'connection.requestRejection 抛错，按未通过鉴权拒绝', error);
      return {
        ok: false,
        status: 401,
        code: 'connection-check-failed',
        message: '这次请求的鉴权检查出错，按最坏情况拒绝；没有做任何改动。',
      };
    }
    if (rejection !== undefined && rejection !== null && rejection !== 0) {
      const status = rejection === 403 ? 403 : 401;
      return {
        ok: false,
        status,
        code: status === 403 ? 'connection-forbidden' : 'connection-unauthenticated',
        message: status === 403
          ? '宿主连接层拒绝了这个来源（Host / Origin 不在可信清单里）。'
          : '这个请求没有通过宿主的会话鉴权，请从本机面板页面操作。',
      };
    }
    return { ok: true, offline: false };
  }

  const raw = req?.headers?.host;
  const hostname = hostnameOfHeader(raw);
  if (hostname.length === 0) {
    return {
      ok: false,
      status: 403,
      code: 'host-missing',
      message: '请求没有带主机信息（Host），无法确认来自本机面板，已拒绝。',
    };
  }
  if (!isLoopbackHostname(hostname)) {
    return {
      ok: false,
      status: 403,
      code: 'host-not-loopback',
      message: `只接受来自本机面板的请求（127.0.0.1 / localhost / [::1]），收到的主机是「${clip(hostname, 80)}」，已拒绝。`,
    };
  }
  return { ok: true, offline: true };
}

/** 请求头取值（大小写不敏感；Node 已小写化，这里再兜一层）。 */
function headerOf(req, name) {
  const headers = req?.headers;
  if (!headers || typeof headers !== 'object') return '';
  const direct = headers[name];
  if (typeof direct === 'string') return direct;
  return asString(headers[String(name).toLowerCase()]);
}

/** 写端点的同源 Origin 校验（仅在离线严格模式下作为 Host 闸的补充）。 */
function checkOrigin(req) {
  const origin = headerOf(req, 'origin').trim();
  if (origin.length > 0) {
    if (origin.toLowerCase() === 'null') {
      return {
        ok: false,
        status: 403,
        code: 'origin-opaque',
        message: '请求来源不可信（Origin: null），已拒绝。请从本机面板页面操作。',
      };
    }
    if (!isLoopbackOrigin(origin)) {
      return {
        ok: false,
        status: 403,
        code: 'cross-origin',
        message: `不允许跨站修改设置（来源「${clip(origin, 120)}」不是本机面板），已拒绝。`,
      };
    }
  }
  const site = headerOf(req, 'sec-fetch-site').trim().toLowerCase();
  if (site === 'cross-site') {
    return {
      ok: false,
      status: 403,
      code: 'cross-site',
      message: '浏览器标记这次请求来自其它站点，已拒绝。',
    };
  }
  return { ok: true };
}

// ───────────────────────────── 响应写出 ─────────────────────────────

/**
 * 统一的 JSON 写出：脱敏 → 固定头 → 定长 → 结束。
 * 已写出过（`writableEnded` / `headersSent`）时静默返回 false，避免二次写头抛错。
 */
function sendJson(res, statusCode, payload, options = {}) {
  if (!res || typeof res.end !== 'function') return false;
  if (res.writableEnded === true || res.headersSent === true) return false;
  let body;
  let status = statusCode;
  try {
    body = JSON.stringify(redactObject(payload ?? {}) ?? {});
  } catch {
    status = 500;
    body = '{"ok":false,"code":"serialize-failed","error":"服务器无法整理这次的结果，已按出错处理。"}';
  }
  res.statusCode = status;
  for (const [name, value] of Object.entries(BASE_HEADERS)) res.setHeader(name, value);
  if (isPlainObject(options.headers)) {
    for (const [name, value] of Object.entries(options.headers)) res.setHeader(name, value);
  }
  res.setHeader('Content-Length', Buffer.byteLength(body, 'utf8'));
  if (options.head === true) {
    res.end();
    return true;
  }
  res.end(body);
  return true;
}

/** 失败响应统一形状：`{ ok:false, code, error, ...额外字段 }`（`error` 必是白话）。 */
function fail(res, statusCode, code, message, extra = {}, options = {}) {
  return sendJson(res, statusCode, {
    ok: false,
    code,
    error: message,
    ...(isPlainObject(extra) ? extra : {}),
  }, options);
}

// ───────────────────────────── 请求体读取 ─────────────────────────────

/**
 * 有界读取请求体并解析 JSON。
 * @returns {Promise<{ok:true, value:any} | {ok:false, status:number, code:string, message:string}>}
 */
function readJsonBody(req, limitBytes) {
  return new Promise((resolve) => {
    let settled = false;
    let total = 0;
    const chunks = [];

    const finish = (result) => {
      if (settled) return;
      settled = true;
      chunks.length = 0;
      // 已经超限/出错时把剩下的字节读掉（丢弃），否则内核缓冲区会把连接卡住。
      if (result.ok !== true && typeof req.resume === 'function') {
        try { req.resume(); } catch { /* 静默 */ }
      }
      resolve(result);
    };

    const declared = Number(headerOf(req, 'content-length'));
    if (Number.isFinite(declared) && declared > limitBytes) {
      finish({
        ok: false,
        status: 413,
        code: 'body-too-large',
        message: `提交内容超过 ${Math.floor(limitBytes / 1024)} KiB 上限（声明 ${declared} 字节），已拒绝且未做任何改动。`,
      });
      return;
    }

    req.on('data', (chunk) => {
      if (settled) return;
      const size = typeof chunk?.length === 'number' ? chunk.length : 0;
      total += size;
      if (total > limitBytes) {
        finish({
          ok: false,
          status: 413,
          code: 'body-too-large',
          message: `提交内容超过 ${Math.floor(limitBytes / 1024)} KiB 上限，已拒绝且未做任何改动。`,
        });
        return;
      }
      chunks.push(chunk);
    });

    req.on('end', () => {
      if (settled) return;
      const text = Buffer.concat(chunks).toString('utf8').replace(/^\uFEFF/, '').trim();
      if (text.length === 0) {
        finish({ ok: true, value: {} });
        return;
      }
      let parsed;
      try {
        parsed = JSON.parse(text);
      } catch (error) {
        finish({
          ok: false,
          status: 400,
          code: 'invalid-json',
          message: `提交内容不是合法 JSON（${clip(error?.message ?? error, 120)}），未做任何改动。`,
        });
        return;
      }
      finish({ ok: true, value: parsed });
    });

    req.on('error', () => {
      finish({ ok: false, status: 400, code: 'body-unreadable', message: '读取提交内容失败，未做任何改动。' });
    });
    req.on('aborted', () => {
      finish({ ok: false, status: 400, code: 'body-aborted', message: '连接在提交过程中断开，未做任何改动。' });
    });
  });
}

// ───────────────────────────── 查询参数与路径 ─────────────────────────────

function pathnameOf(req) {
  const raw = asString(req?.url);
  const cut = raw.split('#')[0].split('?')[0];
  return cut.length === 0 ? '/' : cut;
}

/** 去掉全部尾斜杠（除根），把 `/api/dsh-guardian/status/` 归一成登记形态。 */
function trimTrailingSlashes(pathname) {
  let out = pathname;
  while (out.length > 1 && out.endsWith('/')) out = out.slice(0, -1);
  return out;
}

/**
 * 把请求路径映射成 5 端点白名单里的一项；不在白名单内一律 `null`（调用方回 404）。
 * 严格匹配：不做大小写折叠、不做多斜杠折叠、不认 `..`——白名单之外没有第二个入口。
 */
function matchEndpoint(req) {
  const pathname = trimTrailingSlashes(pathnameOf(req));
  if (!pathname.startsWith(`${GUARDIAN_API_PREFIX}/`)) return null;
  const suffix = pathname.slice(GUARDIAN_API_PREFIX.length);
  return ENDPOINT_TABLE.find((endpoint) => endpoint.suffix === suffix) ?? null;
}

function queryParam(req, name) {
  try {
    const url = new URL(asString(req?.url) || '/', 'http://127.0.0.1');
    return url.searchParams.get(name);
  } catch {
    return null;
  }
}

function clampCount(value, limits) {
  const numeric = Number(value);
  if (!Number.isFinite(numeric) || numeric <= 0) return limits.defaultLimit;
  return Math.min(Math.trunc(numeric), limits.maxLimit);
}

// ───────────────────────────── 状态数据 ─────────────────────────────

function configStateOf(deps) {
  const store = deps.configStore;
  try {
    if (typeof store.getState === 'function') return store.getState();
    return { config: store.getConfig(), path: null, warnings: [], loadedAt: null, savedAt: null };
  } catch (error) {
    warnOf(deps, '读取配置状态失败，按空配置展示', error);
    return {
      config: {},
      path: null,
      warnings: [{ field: null, code: 'config-state-failed', message: '配置状态暂时读不出来，面板显示的是空配置。' }],
      loadedAt: null,
      savedAt: null,
    };
  }
}

/** 守卫挂载态的唯一来源；宿主没上报时显式标 `known:false`，绝不伪造成「已保护」。 */
function protectionOf(deps) {
  let raw = null;
  try {
    raw = typeof deps.getProtection === 'function' ? deps.getProtection() : deps.protection;
  } catch (error) {
    warnOf(deps, '读取守卫保护态失败', error);
    raw = null;
  }
  if (!isPlainObject(raw)) {
    return {
      known: false,
      installed: false,
      protected: false,
      reason: 'not-reported',
      hint: '宿主还没有上报守卫的挂载状态。',
    };
  }
  return {
    known: true,
    installed: raw.installed === true,
    protected: raw.protected === true,
    ...(typeof raw.reason === 'string' && raw.reason.length > 0 ? { reason: clip(raw.reason, 200) } : {}),
    ...(typeof raw.warning === 'string' && raw.warning.length > 0 ? { warning: clip(raw.warning, 400) } : {}),
  };
}

/** 保险箱占用统计（只算数，不把整份清单塞进 /status）。 */
function vaultUsageOf(deps) {
  if (!deps.vault) {
    return { available: false, count: 0, totalBytes: 0, retentionDays: null, maxSizeBytes: null };
  }
  const storeConfig = isPlainObject(deps.vault.store?.config) ? deps.vault.store.config : {};
  const base = {
    available: true,
    count: 0,
    totalBytes: 0,
    retentionDays: Number.isFinite(storeConfig.retentionDays) ? storeConfig.retentionDays : null,
    maxSizeBytes: Number.isFinite(storeConfig.maxSizeBytes) ? storeConfig.maxSizeBytes : null,
  };
  try {
    const entries = listVault(deps.vault);
    let totalBytes = 0;
    for (const entry of entries) {
      const size = Number(entry?.totalBytes);
      if (Number.isFinite(size) && size > 0) totalBytes += size;
    }
    return { ...base, count: entries.length, totalBytes };
  } catch (error) {
    warnOf(deps, '保险箱占用统计读取失败（数据没有丢失）', error);
    return { ...base, error: '保险箱占用统计暂时读不出来（数据没有丢失）。' };
  }
}

function isBlockEvent(event) {
  const type = asString(event?.type).toLowerCase();
  if (BLOCK_EVENT_TYPES.includes(type)) return true;
  // guard-failure 只在高危/文件操作时才等于"拦下"；仅告警的那次不算。
  return type === 'guard-failure' && event?.risky === true;
}

/** 近期拦截数：只读最近 `RECENT_BLOCK_SCAN_LIMIT` 条审计，读盘失败也不影响 /status 主用途。 */
function recentBlocksOf(deps) {
  const auditDir = asString(deps.auditDir);
  if (auditDir.length === 0) {
    return { count: 0, scanned: 0, window: RECENT_BLOCK_SCAN_LIMIT, available: false };
  }
  const feed = readAuditFeed({ auditDir, limit: RECENT_BLOCK_SCAN_LIMIT });
  let count = 0;
  for (const event of feed.events) {
    if (isBlockEvent(event)) count += 1;
  }
  return {
    count,
    scanned: feed.count,
    window: RECENT_BLOCK_SCAN_LIMIT,
    available: true,
    ...(feed.errors.length > 0
      ? { errors: feed.errors.map((item) => ({ code: item?.code ?? null, message: clip(item?.message, 200) })) }
      : {}),
  };
}

function statusPayload(deps) {
  const state = configStateOf(deps);
  const config = isPlainObject(state.config) ? { ...state.config } : {};
  const protection = protectionOf(deps);
  const vault = vaultUsageOf(deps);
  return {
    ok: true,
    mode: typeof config.mode === 'string' ? config.mode : null,
    config,
    configPath: state.path ?? null,
    configWarnings: Array.isArray(state.warnings) ? state.warnings : [],
    protection,
    protected: protection.protected === true,
    vault,
    vaultCount: vault.count,
    recentBlocks: recentBlocksOf(deps),
    generatedAt: nowIso(deps),
    api: {
      prefix: GUARDIAN_API_PREFIX,
      endpoints: HTTP_ENDPOINTS,
      bodyLimitBytes: HTTP_BODY_LIMIT_BYTES,
      auth: resolveConnection(deps) === null ? 'loopback' : 'connection',
    },
  };
}

// ───────────────────────────── 放宽留痕 ─────────────────────────────

/** 所有会让防护变弱的改动（档位降级 / 新增允许目录 / 关掉保险箱）。 */
function relaxationsOf(previous, next) {
  const relaxations = [];
  const previousRank = MODE_STRICTNESS[previous?.mode];
  const nextRank = MODE_STRICTNESS[next?.mode];
  if (Number.isFinite(previousRank) && Number.isFinite(nextRank) && nextRank < previousRank) {
    relaxations.push({ kind: 'mode-downgrade', from: previous.mode, to: next.mode });
  }
  const previousAllow = new Set(Array.isArray(previous?.allowRoots) ? previous.allowRoots : []);
  const added = (Array.isArray(next?.allowRoots) ? next.allowRoots : [])
    .filter((item) => !previousAllow.has(item))
    .map((item) => clip(item, 200));
  if (added.length > 0) relaxations.push({ kind: 'allow-roots-added', added });
  if (previous?.vaultEnabled === true && next?.vaultEnabled === false) {
    relaxations.push({ kind: 'vault-disabled' });
  }
  return relaxations;
}

/**
 * 写一条高可见度 `config-relaxed` 审计事件。
 * 顺序固定：先 `redactObject`（唯一出口），再交给注入的审计回调与 logger；
 * 任一步抛错都只告警——放宽已经生效，绝不能让留痕失败反过来改变结果或吐堆栈给面板。
 */
function emitRelaxation(deps, relaxations, previous, next) {
  const payload = {
    type: 'config-relaxed',
    severity: 'high',
    action: 'relax',
    actor: 'web-panel',
    at: nowIso(deps),
    reasons: relaxations.map((item) => item.kind),
    relaxations,
    previousMode: typeof previous?.mode === 'string' ? previous.mode : null,
    mode: typeof next?.mode === 'string' ? next.mode : null,
    allowRoots: Array.isArray(next?.allowRoots) ? next.allowRoots.map((item) => clip(item, 200)) : [],
    vaultEnabled: next?.vaultEnabled === true,
  };
  let safe;
  try {
    safe = redactObject(payload);
  } catch {
    safe = { type: 'config-relaxed', severity: 'high', at: payload.at, redactionFailed: true };
  }
  try {
    deps?.onAuditEvent?.(safe);
  } catch (error) {
    warnOf(deps, '放宽审计回调失败（放宽已生效，仅留痕丢失）', error);
  }
  try {
    deps?.logger?.warn?.(`${TAG} 防护被放宽（${safe.reasons?.join(' / ') ?? 'unknown'}）：`
      + `档位 ${safe.previousMode} → ${safe.mode}`);
  } catch {
    /* 静默 */
  }
  return safe;
}

// ───────────────────────────── 端点实现 ─────────────────────────────

function handleStatus(req, res, deps, context) {
  return sendJson(res, 200, statusPayload(deps), { head: context.method === 'HEAD' });
}

async function handleConfigPost(req, res, deps) {
  const body = await readJsonBody(req, HTTP_BODY_LIMIT_BYTES);
  if (body.ok !== true) {
    return fail(res, body.status, body.code, body.message);
  }
  if (!isPlainObject(body.value)) {
    return fail(res, 400, 'invalid-body', '提交内容必须是一个 JSON 对象（例如 {"mode":"strict"}），未做任何改动。');
  }
  const patch = body.value;

  let previous;
  try {
    const raw = deps.configStore.getConfig();
    previous = isPlainObject(raw) ? raw : {};
  } catch (error) {
    warnOf(deps, '读取上一份配置失败（放宽判定退化为仅看结果）', error);
    previous = {};
  }

  let result;
  try {
    result = deps.configStore.update(patch);
  } catch (error) {
    warnOf(deps, '配置更新抛错（磁盘与内存都仍是上一份有效配置）', error);
    return fail(res, 500, 'config-update-failed', '保存设置时出现意外错误；磁盘与内存都仍是上一份有效配置。');
  }

  if (!isPlainObject(result) || result.ok !== true) {
    const errors = Array.isArray(result?.errors) ? result.errors : [];
    const warnings = Array.isArray(result?.warnings) ? result.warnings : [];
    const writeFailed = errors.some((item) => item?.code === CONFIG_ERROR_CODES.WRITE_FAILED);
    const first = isPlainObject(errors[0]) ? errors[0] : null;
    return fail(
      res,
      writeFailed ? 500 : 400,
      first?.code ?? 'invalid-config',
      first?.message ?? '这份设置没有通过校验，未保存。',
      { errors, warnings },
    );
  }

  const nextConfig = isPlainObject(result.config) ? result.config : {};
  const relaxations = result.changed === true ? relaxationsOf(previous, nextConfig) : [];
  const audited = relaxations.length > 0 ? emitRelaxation(deps, relaxations, previous, nextConfig) : null;

  const payload = statusPayload(deps);
  return sendJson(res, 200, {
    ...payload,
    changed: result.changed === true,
    warnings: Array.isArray(result.warnings) ? result.warnings : [],
    ...(audited === null ? {} : { relaxed: true, relaxationReasons: audited.reasons }),
  });
}

function handleVaultGet(req, res, deps, context) {
  const head = context.method === 'HEAD';
  if (!deps.vault) {
    return sendJson(res, 200, {
      ok: true,
      available: false,
      entries: [],
      count: 0,
      returned: 0,
      limit: VAULT_LIST_LIMITS.defaultLimit,
      totalBytes: 0,
      hint: '保险箱这次没有装配上，所以暂时没有可还原的条目。',
    }, { head });
  }

  const limit = clampCount(queryParam(req, 'limit'), VAULT_LIST_LIMITS);
  let entries;
  try {
    entries = listVault(deps.vault);
  } catch (error) {
    warnOf(deps, '保险箱清单读取失败（数据没有丢失）', error);
    return fail(res, 500, 'vault-unreadable', '保险箱清单暂时读不出来（里面的数据没有丢失），请稍后重试。');
  }

  // 新的在前：面板第一眼看到的就是刚被移入的那几条。同秒并列按 entryId 稳定排序。
  const sorted = entries.slice().sort((left, right) => {
    const byTime = asString(right?.createdAt).localeCompare(asString(left?.createdAt));
    if (byTime !== 0) return byTime;
    return asString(right?.entryId).localeCompare(asString(left?.entryId));
  });
  const page = sorted.slice(0, limit);
  let totalBytes = 0;
  for (const entry of entries) {
    const size = Number(entry?.totalBytes);
    if (Number.isFinite(size) && size > 0) totalBytes += size;
  }

  return sendJson(res, 200, {
    ok: true,
    available: true,
    entries: page,
    count: entries.length,
    returned: page.length,
    limit,
    totalBytes,
  }, { head });
}

/** `VaultError` → 白话 + 稳定码 + 状态码（认不出的错误按 500，且只暴露脱敏后的 detail）。 */
function restoreFailure(res, error, deps) {
  if (error instanceof VaultError) {
    const status = VAULT_STATUS.get(error.code) ?? 500;
    const message = VAULT_MESSAGES[error.code]
      ?? '这次还原没有成功；保险箱里的备份仍然完好，可以稍后重试。';
    return fail(res, status, error.code, message, {
      detail: clip(error?.message, 400),
      ...(typeof error.entryId === 'string' ? { entryId: error.entryId } : {}),
      ...(typeof error.targetPath === 'string' ? { targetPath: error.targetPath } : {}),
      ...(typeof error.reason === 'string' ? { reason: error.reason } : {}),
    });
  }
  warnOf(deps, '还原过程中出现未归类的异常', error);
  return fail(res, 500, 'restore-failed', '还原过程中出现意外错误；保险箱里的备份仍然完好。', {
    detail: clip(error?.message ?? error, 400),
  });
}

async function handleRestorePost(req, res, deps) {
  const body = await readJsonBody(req, HTTP_BODY_LIMIT_BYTES);
  if (body.ok !== true) {
    return fail(res, body.status, body.code, body.message);
  }
  if (!isPlainObject(body.value)) {
    return fail(res, 400, 'invalid-body', '提交内容必须是一个 JSON 对象（至少包含 entryId），未做任何改动。');
  }
  const payload = body.value;
  const entryId = asString(payload.entryId ?? payload.entry_id).trim();
  if (entryId.length === 0) {
    return fail(res, 400, 'missing-entry-id', '请求里缺少要还原的条目编号（entryId），未做任何改动。');
  }
  if (!deps.vault) {
    return fail(res, 503, 'vault-unavailable', '保险箱这次没有装配上，暂时无法还原。');
  }

  const options = {};
  if (typeof payload.targetPath === 'string' && payload.targetPath.trim().length > 0) {
    options.targetPath = payload.targetPath;
  }
  if (payload.overwrite === true) options.overwrite = true;
  if (payload.useSuggestedPath === true && typeof payload.suggestedPath === 'string' && payload.suggestedPath.trim().length > 0) {
    options.useSuggestedPath = true;
    options.suggestedPath = payload.suggestedPath;
  }

  let result;
  try {
    result = restore(deps.vault, entryId, options);
  } catch (error) {
    return restoreFailure(res, error, deps);
  }

  if (isPlainObject(result) && result.conflict === true) {
    return fail(res, 409, 'conflict', '原位置已经有同名内容，没有覆盖。可以用建议的新位置还原，或先自行处理原处内容。', {
      entryId,
      targetPath: result.targetPath ?? null,
      suggestedPath: result.suggestedPath ?? null,
      ...(typeof result.hint === 'string' ? { hint: clip(result.hint, 300) } : {}),
    }, { headers: { 'X-Guardian-Conflict': 'restore-target-exists' } });
  }

  return sendJson(res, 200, {
    ok: true,
    entryId,
    targetPath: isPlainObject(result) ? (result.targetPath ?? null) : null,
    manifest: isPlainObject(result?.manifest) ? result.manifest : null,
    message: '已还原。',
  });
}

function handleEventsGet(req, res, deps, context) {
  const limit = clampCount(queryParam(req, 'limit'), AUDIT_FEED_LIMITS);
  const rawOffset = Number(queryParam(req, 'offset'));
  const offset = Number.isFinite(rawOffset) && rawOffset > 0 ? Math.trunc(rawOffset) : 0;
  const auditDir = asString(deps.auditDir);

  const feed = readAuditFeed({
    auditDir,
    limit,
    offset,
    humanizeEvent: typeof deps.humanizeEvent === 'function' ? deps.humanizeEvent : undefined,
  });

  return sendJson(res, 200, {
    ok: true,
    ...feed,
    auditConfigured: auditDir.length > 0,
  }, { head: context.method === 'HEAD' });
}

// ───────────────────────────── 白名单分派 ─────────────────────────────

/** 5 端点白名单（唯一正本；suffix 由 `HTTP_ENDPOINTS` 派生，避免两处写路径）。 */
const ENDPOINT_TABLE = Object.freeze([
  Object.freeze({
    suffix: HTTP_ENDPOINTS.status.slice(GUARDIAN_API_PREFIX.length),
    allow: ['GET', 'HEAD'],
    write: false,
    handle: handleStatus,
  }),
  Object.freeze({
    suffix: HTTP_ENDPOINTS.config.slice(GUARDIAN_API_PREFIX.length),
    allow: ['POST'],
    write: true,
    handle: handleConfigPost,
  }),
  Object.freeze({
    suffix: HTTP_ENDPOINTS.vault.slice(GUARDIAN_API_PREFIX.length),
    allow: ['GET', 'HEAD'],
    write: false,
    handle: handleVaultGet,
  }),
  Object.freeze({
    suffix: HTTP_ENDPOINTS.restore.slice(GUARDIAN_API_PREFIX.length),
    allow: ['POST'],
    write: true,
    handle: handleRestorePost,
  }),
  Object.freeze({
    suffix: HTTP_ENDPOINTS.events.slice(GUARDIAN_API_PREFIX.length),
    allow: ['GET', 'HEAD'],
    write: false,
    handle: handleEventsGet,
  }),
]);

/** 写端点的三道硬闸：只收 POST → 必须 application/json → 必须带面板标记头。 */
function checkWriteRequest(req, offline) {
  const contentType = headerOf(req, 'content-type').trim().toLowerCase();
  if (!/^application\/json\b/.test(contentType)) {
    return {
      ok: false,
      status: 415,
      code: 'unsupported-media-type',
      message: `修改设置的请求必须用 application/json 提交（收到「${clip(contentType || '(空)', 80)}」），已拒绝。`,
    };
  }
  const hasUiMarker = headerOf(req, 'x-dsh-guardian-ui').trim() === '1';
  if (!hasUiMarker) {
    return {
      ok: false,
      status: 403,
      code: 'missing-ui-marker',
      message: '修改设置的请求必须来自本机面板（缺少 X-DSH-Guardian-UI: 1 标记），已拒绝。',
    };
  }
  if (offline) {
    const origin = checkOrigin(req);
    if (origin.ok !== true) return origin;
  }
  return { ok: true };
}

/**
 * 全部 5 个端点的唯一入口（`prefix` 路由与裸 `node:http` 分发器共用）。
 * 顺序：connection 鉴权 → 路径白名单 → 方法 → 写端点三闸 → 业务处理。
 */
async function dispatch(deps, req, res) {
  const auth = authorizeRequest(deps, req);
  if (auth.ok !== true) {
    return fail(res, auth.status, auth.code, auth.message);
  }

  const endpoint = matchEndpoint(req);
  if (endpoint === null) {
    return fail(res, 404, 'not-found', '没有这个接口。可用接口见 /api/dsh-guardian/status 返回的 api.endpoints。', {
      path: clip(trimTrailingSlashes(pathnameOf(req)), 200),
    });
  }

  const method = asString(req?.method).trim().toUpperCase() || 'GET';
  if (!endpoint.allow.includes(method)) {
    return fail(res, 405, 'method-not-allowed', `这个接口只接受 ${endpoint.allow.join(' / ')} 请求。`, { method }, {
      headers: { Allow: endpoint.allow.join(', ') },
    });
  }

  if (endpoint.write === true) {
    const gate = checkWriteRequest(req, auth.offline === true);
    if (gate.ok !== true) {
      return fail(res, gate.status, gate.code, gate.message);
    }
  }

  try {
    return await endpoint.handle(req, res, deps, { method, suffix: endpoint.suffix });
  } catch (error) {
    warnOf(deps, `处理 ${endpoint.suffix} 时出现未捕获异常`, error);
    return fail(res, 500, 'internal-error', '这一路接口出了意外错误；没有对设置或文件做任何改动。');
  }
}

function normalizeDeps(input) {
  if (!isPlainObject(input)) {
    throw new TypeError(`${TAG} createGuardianHttpRoutes(deps) 需要一个 deps 对象`);
  }
  const store = input.configStore;
  const usable = isPlainObject(store)
    && typeof store.getConfig === 'function'
    && typeof store.update === 'function';
  if (!usable) {
    // 装配时大声失败：面板的档位开关若接不上存储会静默失效，那比抛错更危险。
    throw new TypeError(`${TAG} 缺少可用的 configStore（需 getConfig() 与 update(patch)），拒绝装配 HTTP API`);
  }
  return input;
}

/**
 * 生成**唯一一条** `prefix` WebRoute（`path` 为无尾斜杠的 `/api/dsh-guardian`）。
 * 纯装配：不注册、不监听、不读盘、不碰 `getOrigin()` / `port`。
 */
export function createGuardianHttpRoutes(deps = {}) {
  const resolved = normalizeDeps(deps);
  const handler = async (req, res) => dispatch(resolved, req, res);
  return Object.freeze([
    Object.freeze({ kind: 'prefix', path: GUARDIAN_API_PREFIX, handler }),
  ]);
}

/**
 * 把那条 `prefix` 路由注册进 `webServer`。
 * 注册失败 ⇒ 撤掉已注册的再抛错；返回的 dispose 幂等。
 *
 * @param {{register: (route: object) => (() => void)}} webServer `ctx.webServer`
 * @param {object} deps 见文件头 deps 契约
 * @returns {() => Error[]} 聚合 dispose（逆序卸载，返回收集到的异常）
 */
export function registerGuardianHttpRoutes(webServer, deps = {}) {
  if (!webServer || typeof webServer.register !== 'function') {
    throw new TypeError(`${TAG} registerGuardianHttpRoutes(webServer, deps) 需要带 register() 的 WebServer（ctx.webServer）`);
  }
  const routes = createGuardianHttpRoutes(deps);
  const disposers = [];
  try {
    for (const route of routes) {
      const dispose = webServer.register(route);
      if (typeof dispose === 'function') disposers.push(dispose);
    }
  } catch (error) {
    for (const dispose of disposers.slice().reverse()) {
      try { dispose(); } catch { /* 回滚失败不掩盖原始错误 */ }
    }
    throw error;
  }

  let disposed = false;
  return function disposeGuardianHttpRoutes() {
    if (disposed) return [];
    disposed = true;
    const errors = [];
    for (const dispose of disposers.slice().reverse()) {
      try { dispose(); } catch (error) { errors.push(error); }
    }
    return errors;
  };
}

/**
 * 把 5 个端点注册为 `connection.fetch.register` 精确 Fetch 路由（rc5 宿主共享 `/api` 通道）。
 * 经由该通道抵达的请求已由宿主完成 `connection.admit` 鉴权，本桥复用同一套 `dispatch`。
 */
export function registerGuardianFetchRoutes(connection, deps = {}) {
  const register = connection?.fetch?.register;
  if (typeof register !== 'function') {
    throw new TypeError(`${TAG} registerGuardianFetchRoutes(connection, deps) 需要带 fetch.register() 的 connection 服务`);
  }
  const resolved = normalizeDeps(deps);
  // 不能展开 resolved：那会在装配时把 vault 等 getter 拍成快照，热重载后的门面不会生效。
  const bridgedDeps = Object.assign(Object.create(resolved), { connection: { requestRejection: () => undefined } });
  const fetchAdapter = (request) => new Promise((resolveResponse) => {
    const url = new URL(request.url);
    const headers = {};
    request.headers.forEach((value, key) => { headers[key.toLowerCase()] = value; });
    const listeners = new Map();
    const req = {
      method: request.method,
      url: `${url.pathname}${url.search}`,
      headers,
      on(ev, fn) { (listeners.get(ev) ?? listeners.set(ev, []).get(ev)).push(fn); },
      resume() {},
    };
    const responseHeaders = new Headers();
    const res = {
      statusCode: 200,
      headersSent: false,
      writableEnded: false,
      setHeader(name, value) { responseHeaders.set(String(name), String(value)); },
      end(chunk) {
        if (this.writableEnded) return;
        this.headersSent = true;
        this.writableEnded = true;
        resolveResponse(new Response(chunk ?? null, { status: this.statusCode, headers: responseHeaders }));
      },
    };
    (async () => {
      try {
        const bodyBuf = request.body === null ? Buffer.alloc(0) : Buffer.from(await request.arrayBuffer());
        const pending = dispatch(bridgedDeps, req, res);
        const emit = (ev, arg) => { for (const fn of (listeners.get(ev) ?? [])) fn(arg); };
        if (bodyBuf.length > 0) emit('data', bodyBuf);
        emit('end');
        await pending;
        if (!res.writableEnded) res.end();
      } catch (error) {
        warnOf(deps, 'Fetch 桥接处理异常', error);
        if (!res.writableEnded) fail(res, 500, 'internal-error', '这一路接口出了意外错误；没有对设置或文件做任何改动。');
      }
    })();
  });
  const disposers = [];
  try {
    for (const endpoint of ENDPOINT_TABLE) {
      const dispose = register({
        path: `${GUARDIAN_API_PREFIX}${endpoint.suffix}`,
        methods: [...endpoint.allow],
        requestBody: 'buffered',
        fetch: fetchAdapter,
      });
      if (typeof dispose === 'function') disposers.push(dispose);
    }
  } catch (error) {
    for (const dispose of disposers.slice().reverse()) { try { dispose(); } catch { /* 静默 */ } }
    throw error;
  }
  let disposed = false;
  return function disposeGuardianFetchRoutes() {
    if (disposed) return [];
    disposed = true;
    const errors = [];
    for (const dispose of disposers.slice().reverse()) {
      try { dispose(); } catch (error) { errors.push(error); }
    }
    return errors;
  };
}

/**
 * 同一条分派器的裸 `node:http` 入口：供测试起真实随机端口服务器、或外部宿主自行挂载时复用。
 * 与 WebServer 路径共用同一个 `dispatch`（不存在第二套路由逻辑）。
 *
 * @param {object} deps 见文件头 deps 契约
 * @param {object} [options] `{ routes }` 可注入已生成的 route 表（只用其 handler）
 * @returns {(req: import('node:http').IncomingMessage, res: import('node:http').ServerResponse) => Promise<void>}
 */
export function createGuardianRequestHandler(deps = {}, options = {}) {
  const resolved = normalizeDeps(deps);
  const routes = Array.isArray(options.routes) ? options.routes : createGuardianHttpRoutes(resolved);
  const route = routes.find((item) => item?.kind === 'prefix' && item.path === GUARDIAN_API_PREFIX);
  if (!route) {
    throw new TypeError(`${TAG} routes 里没有 ${GUARDIAN_API_PREFIX} 的 prefix 路由`);
  }
  return function guardianHttpHandler(req, res) {
    return route.handler(req, res);
  };
}
