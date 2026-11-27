// src/core/redact.mjs — 日志与白话卡片共用的脱敏单一事实源（零第三方运行依赖）。
//
// 写入层统一脱敏：探针只管如实观测，任何落盘 / 卡片输出前都经本模块。
//
// ── 形态学（不可逆）────────────────────────────────────────────────────────────
// 替换值一律是 `<redacted:sha8=<8位> len=<长度>>`；sha256 前 8 位只用于跨轮次对账同一值，
// 不做任何可逆编码（base64 / hex / rot 都只是换写法，不算脱敏）。
//
// ── 规则分层（fail-closed）──────────────────────────────────────────────────────
// R1 上下文敏感键名命中 ⇒ 无条件脱敏其值（形态无关，不依赖值长 / 熵）。
// R2 URL 查询串敏感键 + 高熵参数值 + URL 路径段里的高熵串。
// R3 Authorization / Proxy-Authorization 头（Bearer/Basic/Token/...）。
// R4 Set-Cookie / Cookie 头。
// R5 已知厂商 key 前缀（sk-/ghp_/AKIA/xoxb-/JWT 等）。
// R6 PEM 私钥块（-----BEGIN ... PRIVATE KEY----- ... -----END ...-----）。
// R7 独立出现的高熵 token（≥32 字符，明确可判定为校验和 / UUID / 路径段 / 散文的放过）。
//
// ── 明确不脱敏（保留可追溯性）────────────────────────────────────────────────
// 纯 hex 摘要（32/40/64 位 git sha / md5 / sha256）、标准 UUID、纯数字、
// 文件路径与路径段、单词型 slug。这些是判读证据的锚点，脱掉报告就无法复核。

import crypto from 'node:crypto';

/** 规则清单（供报告与测试引用；改动此表等于改判据）。 */
export const REDACTION_RULES = Object.freeze([
  'R1 context-key: 敏感键名命中的值无条件脱敏（fail-closed 正本）',
  'R2 url-query: URL 查询串敏感键值 + 高熵参数值 + 路径段高熵串',
  'R3 auth-header: Authorization / Proxy-Authorization 的 Bearer/Basic/Token/Digest 值',
  'R4 cookie-header: Set-Cookie / Cookie 头的值',
  'R5 known-prefix: sk- / sk-ant- / ghp_ / gho_ / github_pat_ / xox?- / AIza / AKIA / JWT',
  'R6 private-key: BEGIN…END PRIVATE KEY 整块',
  'R7 high-entropy: 独立出现、≥32 字符的高熵 token 形态串',
]);

const BENIGN_VALUES = new Set([
  'same-origin', 'include', 'omit', 'none', 'null', 'undefined', 'true', 'false', 'n/a', 'redacted',
]);

/** R1：上下文敏感键名（sessionId / taskId / effect_token 这类标识符刻意不在表里）。 */
const SENSITIVE_KEY_RE = new RegExp(
  '(?:^|[^a-z])(?:' + [
    'password', 'passwd', 'pwd',
    'secret', 'client[_-]?secret', 'secret[_-]?key',
    'token', 'tokens', 'access[_-]?token', 'refresh[_-]?token', 'id[_-]?token',
    'api[_-]?key', 'apikey', 'access[_-]?key', 'private[_-]?key',
    'credential', 'credentials',
    'authorization', 'auth[_-]?token',
    'bearer', 'cookie', 'session[_-]?key',
  ].join('|') + ')(?:$|[^a-z])',
  'i',
);

/** R2：URL 查询串里按名字就该脱敏的键。 */
const SENSITIVE_QUERY_KEYS = new Set([
  'token', 'access_token', 'refresh_token', 'id_token', 'auth_token',
  'api_key', 'apikey', 'key', 'secret', 'password', 'passwd', 'pwd',
  'auth', 'authorization', 'sig', 'signature', 'session', 'sessionkey', 'session_key',
  'code', 'jwt', 'credential', 'nonce', 'x-api-key', 'client_secret',
]);

/** R5：已知厂商 key 形态；左边界禁止紧邻字母数字（避免 `task-` 撞 `sk-`）。 */
const KNOWN_PREFIX_RE = new RegExp(
  '(?<![A-Za-z0-9])('
  + '(?:sk-ant-[A-Za-z0-9_-]{16,}|sk-[A-Za-z0-9_-]{16,}'
  + '|github_pat_[A-Za-z0-9_]{20,}|ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}'
  + '|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[A-Za-z0-9_-]{20,}|AKIA[A-Z0-9]{16}'
  + '|tp-[A-Za-z0-9_-]{20,}'
  + '|eyJ[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,})'
  + ')',
  'g',
);

/** R6：PEM 私钥块（支持 RSA / EC / OPENSSH / ENCRYPTED / PKCS8 等）。 */
const PRIVATE_KEY_RE = /-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----[\s\S]*?-----END (?:[A-Z0-9]+ )*PRIVATE KEY-----/g;

/** R3：Authorization 头。值段排除引号 / 逗号 / 分号 / 尖括号，避免吃到 JSON 结构。 */
const AUTH_HEADER_RE = /(\b(?:proxy-)?authorization\b\s*[:=]\s*)(?:"|')?((?:bearer|basic|token|apikey|digest|negotiate)\s+)?([^\s"',;<>}\]]{4,})/gi;
const AUTH_INLINE_RE = /\b(Bearer|Basic)\s+([A-Za-z0-9_\-.=+/]{16,})/g;

/** R4：Cookie 头。 */
const COOKIE_HEADER_RE = /\b(set-cookie|cookie)\s*[:=]\s*([^\n\r]+)/gi;

/** R7：独立的 token 形态串。 */
const TOKENISH_RE = /(?<![A-Za-z0-9_-])([A-Za-z0-9_-]{32,})(?![A-Za-z0-9_-])/g;

/** UUID（标准 8-4-4-4-12 形态，允许出现在标识符尾巴里）。 */
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const UUID_SUFFIX_RE = /(?:^|-)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** URL 匹配时允许吞进去的尾随标点（JSON 的 , 与句子的 . 不属于 URL）。 */
const URL_TRAILING_RE = /[.,;:!?)\]}'"]+$/;

const MAX_DEPTH = 64;

/**
 * 不可逆占位符：只带 sha256 前 8 位与原长度。
 * @param {unknown} value
 * @returns {string}
 */
export function placeholder(value) {
  const s = String(value);
  const sha8 = crypto.createHash('sha256').update(s, 'utf8').digest('hex').slice(0, 8);
  return `<redacted:sha8=${sha8} len=${s.length}>`;
}

/** Shannon 熵（bit/字符）。 */
function shannonEntropy(s) {
  if (s.length === 0) return 0;
  const counts = new Map();
  for (const ch of s) counts.set(ch, (counts.get(ch) ?? 0) + 1);
  let h = 0;
  for (const n of counts.values()) {
    const p = n / s.length;
    h -= p * Math.log2(p);
  }
  return h;
}

function charClasses(s) {
  return Number(/[a-z]/.test(s)) + Number(/[A-Z]/.test(s)) + Number(/[0-9]/.test(s));
}

/**
 * R7 判定：独立串是不是高熵 token 形态。
 * 放过的类别都有代码判据：纯 hex 摘要 / 标准 UUID / UUID 尾巴标识符 / 纯数字 /
 * 单一字符类散文 / 紧邻路径分隔符的路径段。
 * @param {string} value
 * @returns {boolean}
 */
export function isHighEntropyToken(value) {
  if (value.length < 32) return false;
  if (/^[0-9a-fA-F]+$/.test(value)) return false; // 纯 hex = 32/40/64 位校验和
  if (UUID_RE.test(value) || UUID_SUFFIX_RE.test(value)) return false; // 标准 UUID / <name>-<uuid>
  if (/^[0-9]+$/.test(value)) return false; // 纯数字 = 计数 / id
  const classes = charClasses(value);
  if (classes < 2) return false; // 单词型散文 / 常量名
  if (classes >= 3) return true; // 大小写 + 数字齐全 = 随机串
  return shannonEntropy(value) >= 3.0;
}

/** R2：URL 内脱敏（查询串 + 路径段）。 */
function redactUrls(text) {
  return text.replace(/https?:\/\/[^\s"'<>]+/gi, (raw) => {
    const trailing = (raw.match(URL_TRAILING_RE) ?? [''])[0];
    const url = trailing ? raw.slice(0, raw.length - trailing.length) : raw;
    const head = url.split(/[?#]/)[0];
    const rest = url.slice(head.length);
    let out = head;
    if (rest !== '') {
      rest.split(/(?=[?#])/).forEach((piece) => {
        if (piece[0] === '#') {
          out += piece; // 片段不是查询参数
          return;
        }
        const query = piece.slice(1);
        out += '?';
        out += query.split('&').map((kv) => {
          const eq = kv.indexOf('=');
          if (eq === -1) return kv;
          const k = kv.slice(0, eq);
          const v = kv.slice(eq + 1);
          if (v.length < 4) return kv;
          let key = k;
          try { key = decodeURIComponent(k); } catch { /* 原样 */ }
          if (SENSITIVE_QUERY_KEYS.has(key.toLowerCase()) || isHighEntropyToken(v)) {
            return `${k}=${placeholder(v)}`;
          }
          return kv;
        }).join('&');
      });
    }
    // 路径段里的高熵串（/session/<token> 形态）
    out = out.replace(/\/([A-Za-z0-9_-]{32,})(?![A-Za-z0-9_-])/g, (m, seg) => (
      isHighEntropyToken(seg) ? `/${placeholder(seg)}` : m
    ));
    return out + trailing;
  });
}

/** R3。 */
function redactAuthHeaders(text) {
  let out = text.replace(AUTH_HEADER_RE, (m, prefix, scheme, value) => {
    if (!scheme && /^[a-z]+$/.test(value)) return m; // 散文里的 "needs authorization" 不是凭据
    return `${prefix}${scheme ?? ''}${placeholder(value)}`;
  });
  out = out.replace(AUTH_INLINE_RE, (m, scheme, value) => `${scheme} ${placeholder(value)}`);
  return out;
}

/** R4。 */
function redactCookieHeaders(text) {
  return text.replace(COOKIE_HEADER_RE, (m, name, value) => {
    if (!value.includes('=')) return m; // 散文里的 "cookie:" 不带头
    return `${name}: ${placeholder(value)}`;
  });
}

/** 对一段文本跑完 R2–R7 全部形态规则。 */
export function redactText(text) {
  if (typeof text !== 'string' || text === '') return text;
  let out = text;
  out = redactUrls(out);
  out = redactAuthHeaders(out);
  out = redactCookieHeaders(out);
  out = out.replace(PRIVATE_KEY_RE, (m) => placeholder(m));
  out = out.replace(KNOWN_PREFIX_RE, (m) => placeholder(m));
  out = out.replace(TOKENISH_RE, (m, value, offset, whole) => {
    const before = offset > 0 ? whole[offset - 1] : '';
    const after = offset + m.length < whole.length ? whole[offset + m.length] : '';
    if ('/\\.'.includes(before) || '/\\.'.includes(after)) return m; // 路径 / 文件名的一个段
    return isHighEntropyToken(value) ? placeholder(value) : m;
  });
  return out;
}

/** R1：键名判定。 */
export function isSensitiveKey(key) {
  return SENSITIVE_KEY_RE.test(String(key));
}

/** R1 值是不是良性（ Fetch 标准选项、布尔 / 空值等；脱掉只毁证据不增安全）。 */
function isBenignValue(value) {
  if (typeof value !== 'string') return true;
  return BENIGN_VALUES.has(value.trim().toLowerCase());
}

/**
 * 深度遍历：字符串过形态规则，敏感键下的值无条件脱敏，其余原样递归。
 * 标量敏感值整段替换（不做半吊子的局部替换）；含空白的大块走形态规则，
 * 避免把嵌在正文里的证据整段涂没。
 * @param {unknown} node
 * @param {number} [depth]
 * @returns {unknown}
 */
export function redactValue(node, depth = 0) {
  if (depth > MAX_DEPTH) return node;
  if (typeof node === 'string') return redactText(node);
  if (Array.isArray(node)) return node.map((item) => redactValue(item, depth + 1));
  if (node && typeof node === 'object') {
    const out = {};
    for (const [key, value] of Object.entries(node)) {
      if (isSensitiveKey(key)) {
        if (Array.isArray(value)) {
          // R1 是"键名即凭据"，数组每一项的短值也必须整体脱敏，不能走形态规则漏掉。
          out[key] = value.map((item) => (isBenignValue(item) ? item : placeholder(item)));
        } else if (typeof value === 'string' && !isBenignValue(value)) {
          out[key] = /\s/.test(value) ? redactText(value) : placeholder(value);
        } else {
          out[key] = redactValue(value, depth + 1);
        }
        continue;
      }
      out[key] = redactValue(value, depth + 1);
    }
    return out;
  }
  return node;
}

/** 对象脱敏入口（报告 / 卡片的统一出口）。 */
export function redactObject(value) {
  return redactValue(value, 0);
}

/** 报告脱敏别名（兼容既有调用方）。 */
export function redactReport(report) {
  return redactObject(report);
}

/** JSON 序列化前统一脱敏：返回脱敏后的对象，调用方再 JSON.stringify。 */
export function redactJson(value) {
  return redactValue(value, 0);
}
