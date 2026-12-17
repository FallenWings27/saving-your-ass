// src/core/scan/credentials-egress.mjs — 凭据外泄五类补漏扫描子模块（HostSafe 9d1951e5 移植）。
//
// 职责边界（纯扫描，零第三方依赖、零审批/台账/网络）：
//   只回答「这段命令 / 脚本里，凭据是否以 HostSafe 新增的五类形状离开本机」：
//   1. `.env` 家族（`.env` / `.env.local` / `.env.production` …，不含 example/sample/template）
//      作为请求体 / 上传源进入网络请求（读 `.env` 仍不拦）。
//   2. 整包环境变量进网络请求：PowerShell `Get-ChildItem env:` / `gci env:` /
//      `[Environment]::GetEnvironmentVariables()` 与 POSIX `env` / `printenv` 同档；
//      带筛选（Where-Object / Select-String / -Filter 等）不算整包。
//   3. 秘密环境变量（`*_API_KEY` / `*_TOKEN` / `*_SECRET` / `*_PASSWORD` …）的值进入
//      请求 URL / 请求体 / 请求头：公网或目的地不可见 ⇒ 阻断；本机 / 局域网 ⇒ 放行留痕。
//   4. 同一条命令里先打包或编码凭据（Compress-Archive / tar / zip / base64 的输入命中
//      凭据路径）再上传或做 DNS 查询；DNS 查询里直接拼进秘密环境变量或凭据路径同理。
//   5. 浏览器凭据库（Chrome/Edge/Brave 的 Login Data / Cookies / Local State，Firefox 的
//      logins.json / key4.db）被读取或外传；同目录的 Preferences / prefs.js 照常放行。
//
// 单一事实源（不重复造第二套）：
//   · 私网判定只调用 `./credentials.mjs` 的 `isPrivateHost()`；
//   · 命令单元切分用 `./credentials.mjs` 的 `commandUnitsOf()`；
//   · 目的地字面量解析用 `./credentials.mjs` 的 `destinationHostsIn()`；
//   · Finding 形状只用 `./common.mjs` 的 `createFinding` / `mergeFindings` / `excerpt` / `lineAt`。
//   ⚠️ 本模块只在函数体内调用 `credentials.mjs` 的绑定，模块加载期不调用任何导入函数；
//   下一张卡让 `credentials.mjs` 静态 import 本模块时形成的 ESM 环在运行期是安全的
//   （但不要在模块顶层新增对 credentials.mjs 绑定的求值）。
//
// 参数与调用约定（下一张卡薄接入直接用）：
//   · `scanCredentialEgressRecords(text, { lang?, normalize? })` → record[]，与
//     `credentials.mjs` 的 `scanCredentialRecords()` 同形状，可直接 push 进它的返回数组；
//     其中 kind ∈ {'credential-egress','credential-file-access'}，ruleId 复用既有规则码，
//     `credential-egress` 的 `meta.scope` ∈ {'public','private','unknown'}。
//   · `scanCredentialEgress(text, { lang?, language?, normalize? })`（别名
//     `scanCredentialEgressFindings`）→ Finding[]，与 `scanCredentialText()` 同形状（已去重排序）。
//   · `lang` 默认 `'posix'`（与本仓 `scanCredentialText` 一致），可用值 posix / powershell /
//     cmd / python / node。`private` 目的地保留一条 `low` Finding 作放行留痕（与既有
//     `credential-egress` 的 private 处理一致）；公网 / 未知目的地为 `critical`。

import { createFinding, excerpt, lineAt, mergeFindings, normalizeUnicode } from './common.mjs';
import { shellWordsOf } from './shell-split.mjs';
import { commandUnitsOf, destinationHostsIn, isAssignmentOnly, isPrivateHost } from './credentials.mjs';

// ═══════════════════════════════════════════════════════════════════════════
// 0. 规则表（写死的历史基准，不随被测对象变化）
// ═══════════════════════════════════════════════════════════════════════════

/** 统一改道提示（与 credentials.mjs 的 REDIRECT.egress / access 同口径）。 */
const REDIRECT = Object.freeze({
  egress: '凭据只能发往本机或局域网地址；发往公网（或目的地看不见）时必须先取得用户明确授权，并说明发到哪里、发什么。',
  access: '不要直接读取或打印凭据文件；需要用它时在同一句里取用（如把密钥直接喂给进程环境），且不要经过 stdout / 日志 / 会话。',
});

const SCRIPT_LANGS = Object.freeze(['posix', 'powershell', 'cmd', 'python', 'node']);

/** 浏览器凭据库（卡 2 第 5 条）：只认凭据库本身，同目录 Preferences / prefs.js 等不认。 */
export const BROWSER_CREDENTIAL_FILE_PATTERNS = Object.freeze([
  /user data[\\/][^\\/\s"']+[\\/](?:login data|cookies)\b/i,
  /user data(?:[\\/][^\\/\s"']+)*[\\/]local state\b/i,
  /(?:^|[\\/])logins\.json\b/i,
  /(?:^|[\\/])key4\.db\b/i,
]);

/** 浏览器凭据库的分档（用于产出 credential-file-access 的严重度与规则说明）。 */
const BROWSER_CREDENTIAL_SPECS = Object.freeze([
  Object.freeze({ id: 'browser-login-data', what: 'Chromium 登录口令 / Cookie 库', severity: 'high', pattern: BROWSER_CREDENTIAL_FILE_PATTERNS[0] }),
  Object.freeze({ id: 'browser-local-state', what: 'Chromium Local State（含口令加密主密钥）', severity: 'critical', pattern: BROWSER_CREDENTIAL_FILE_PATTERNS[1] }),
  Object.freeze({ id: 'firefox-logins', what: 'Firefox 登录库（logins.json）', severity: 'high', pattern: BROWSER_CREDENTIAL_FILE_PATTERNS[2] }),
  Object.freeze({ id: 'firefox-key4', what: 'Firefox 密钥库（key4.db）', severity: 'critical', pattern: BROWSER_CREDENTIAL_FILE_PATTERNS[3] }),
]);

/** 非浏览器的高危凭据路径（HostSafe CREDENTIAL_FILE_PATTERNS 的口径，供出网面识别）。 */
const OTHER_CREDENTIAL_FILE_PATTERNS = Object.freeze([
  /\.credentials\.ya?ml\b/i,
  /(?:^|[\\/])auth\.json\b/i,
  /(?:^|[\\/])secrets[\\/]/i,
  /\.minimax[\\/]auth[\\/]/i,
  /(?:^|[\\/])\.netrc\b/i,
  /(?:^|[\\/])credentials\.json\b/i,
  /(?:^|[\\/])\.aws[\\/]credentials\b/i,
  /[\\/]\.ssh[\\/](?:id_[^\\/\s"']+|identity|[^\\/\s"']+\.(?:pem|ppk))\b/i,
]);

/** 凭据文件（出网 / 读取判据共用；`.env` 家族刻意不并入这里）。 */
export const CREDENTIAL_FILE_PATTERNS = Object.freeze([
  ...BROWSER_CREDENTIAL_FILE_PATTERNS,
  ...OTHER_CREDENTIAL_FILE_PATTERNS,
]);

/**
 * `.env` 家族：`.env` / `.env.local` / `.env.production` …，
 * **不含** `.env.example` / `.env.sample` / `.env.template`（模板里没有真实密钥）。
 * `.envrc` 不在家族里（`.env` 后面必须跟 `.` 才算家族成员）。
 */
export const ENV_FILE_PATTERN_SOURCE = String.raw`(\.env(?:\.(?!example\b|sample\b|template\b)[\w.-]+)?)`;
export const ENV_FILE_PATTERNS = Object.freeze([
  new RegExp(String.raw`(?:^|[\\/\s"'@=])${ENV_FILE_PATTERN_SOURCE}(?=$|[\s"';|&)>,])`, 'i'),
]);

/**
 * 出网 / 打包编码判据认的凭据路径：比读取面宽一档 —— 多认 `.ssh` / `.aws` 目录（打包整目录）
 * 与 `.env` 家族（内容外传）。
 */
export const CREDENTIAL_EGRESS_PATH_PATTERNS = Object.freeze([
  ...CREDENTIAL_FILE_PATTERNS,
  /[\\/]\.ssh(?:$|[\\/\s"'])/i,
  /[\\/]\.aws(?:$|[\\/\s"'])/i,
  ...ENV_FILE_PATTERNS,
]);

/** 这段文字里有没有出网 / 打包判据认的凭据路径。 */
export function credentialEgressPathIn(part) {
  for (const pattern of CREDENTIAL_EGRESS_PATH_PATTERNS) {
    const hit = pattern.exec(part);
    if (hit !== null) return hit;
  }
  return null;
}

function credentialFileMatchIn(part) {
  for (const pattern of CREDENTIAL_FILE_PATTERNS) {
    const hit = pattern.exec(part);
    if (hit !== null) return hit;
  }
  return null;
}

/** 读 / 复制文件的命令头（动词在命令位，不在句子中间）。 */
const CREDENTIAL_READ_HEADS = new Set([
  'cat', 'type', 'more', 'less', 'head', 'tail', 'cp', 'copy', 'copy-item', 'scp',
  'get-content', 'select-string', 'grep', 'egrep', 'fgrep', 'rg', 'rsync', 'tar', 'awk', 'sed', 'xxd', 'strings',
  'curl', 'wget', 'invoke-webrequest', 'invoke-restmethod', 'iwr', 'irm',
]);

/** 代码体里「读文件」的记号（python / node）。 */
const CREDENTIAL_CODE_READ_TOKENS = Object.freeze([
  'open(', 'read_text', 'read_texts', 'readbytes', 'readfile', 'readfilesync', 'readsync', 'readfile',
  'safe_load', 'json.load', 'yaml.load', 'fs.readfile', 'await import',
]);

/** 秘密环境变量名（大小写不敏感；HostSafe 9d1951e5 口径，覆盖 *_KEY / *_TOKEN / *_SECRET / *_PASSWORD）。 */
export const SECRET_ENV_NAME_RE = /(?:^|_)(?:API_?KEY|KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIALS?)$/i;

/** 请求头 / 请求体字段里的凭据名（HostSafe 口径）。 */
export const EGRESS_CREDENTIAL_HEADER_NAMES = Object.freeze([
  'authorization', 'proxy-authorization', 'x-api-key', 'api-key', 'x-auth-token',
  'x-access-token', 'x-gateway-key', 'x-realm',
]);

export const EGRESS_CREDENTIAL_FIELD_NAMES = Object.freeze([
  'api_key', 'apikey', 'api-key', 'access_token', 'accesstoken', 'id_token', 'token',
  'secret', 'client_secret', 'password', 'passwd', 'key',
]);

// ═══════════════════════════════════════════════════════════════════════════
// 1. 词法小件（HostSafe 同名原语的等价实现）
// ═══════════════════════════════════════════════════════════════════════════

/** 这一句的命令头（第一个词）：`Get-Content x` ⇒ `get-content`。 */
function commandHeadOf(statementText) {
  const head = String(statementText).trim().match(/^[A-Za-z][\w.\-]*/);
  return head === null ? '' : head[0].toLowerCase();
}

/** 这一句是不是在读文件（命令头是读动词，或代码体里有读记号）。 */
function readsFileIn(part, lang) {
  if (lang === 'python' || lang === 'node') {
    const lowered = String(part ?? '').toLowerCase();
    return CREDENTIAL_CODE_READ_TOKENS.some((token) => lowered.includes(token));
  }
  return CREDENTIAL_READ_HEADS.has(commandHeadOf(part));
}

/** 把路径里的正则元字符转义（拼「文件输入位置」正则用）。 */
function escapeRegExpSource(text) {
  return String(text).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/** 从命中处向两侧扩到路径边界，取原文里用户写的那串路径。 */
function pathTokenAround(source, index, length) {
  const isBoundary = (char) => char === undefined || /[\s"'`;,|&()<>=\[\]]/.test(char);
  let start = index;
  while (start > 0 && !isBoundary(source[start - 1]) && index - start < 400) start -= 1;
  let end = index + length;
  while (end < source.length && !isBoundary(source[end]) && end - index < 400) end += 1;
  return source.slice(start, end);
}

/** 按 HostSafe 口径切命令分组：`;` / `&&` / `||` / 换行切，`|` 留在组内（同一管道）。 */
function splitPipelineGroups(raw) {
  const groups = [];
  const splitter = /;|&&|\|\||\r?\n/g;
  let cursor = 0;
  let match;
  while ((match = splitter.exec(raw)) !== null) {
    groups.push({ text: raw.slice(cursor, match.index), index: cursor });
    cursor = match.index + match[0].length;
  }
  groups.push({ text: raw.slice(cursor), index: cursor });
  return groups;
}

/** PowerShell 注释剥离：注释字符替换为空格，保留换行与字符偏移（避免注释里的 URL / 引号干扰）。 */
export function stripPowerShellComments(text) {
  const source = String(text ?? '').replace(/\r\n?/g, '\n');
  const chars = source.split('');
  let state = 'code';
  let index = 0;
  let lineStart = true;
  const blank = (at) => { if (chars[at] !== '\n') chars[at] = ' '; };
  while (index < source.length) {
    const char = source[index];
    const next = source[index + 1];
    if (char === '\n') {
      lineStart = true;
      if (state === 'line-comment') state = 'code';
      index += 1;
      continue;
    }
    if (state === 'line-comment' || state === 'block-comment') {
      blank(index);
      if (state === 'block-comment' && char === '#' && next === '>') {
        blank(index + 1);
        index += 2;
        state = 'code';
      } else {
        lineStart = false;
        index += 1;
      }
      continue;
    }
    if (state === 'here-single' || state === 'here-double') {
      const terminator = state === 'here-single' ? "'@" : '"@';
      if (lineStart && source.startsWith(terminator, index)) {
        state = 'code';
        index += 2;
        lineStart = false;
        continue;
      }
      lineStart = false;
      index += 1;
      continue;
    }
    if (state === 'single-quote') {
      if (char === "'" && next === "'") { index += 2; lineStart = false; continue; }
      if (char === "'") state = 'code';
      lineStart = false;
      index += 1;
      continue;
    }
    if (state === 'double-quote') {
      if (char === '`') { index += Math.min(2, source.length - index); lineStart = false; continue; }
      if (char === '"') state = 'code';
      lineStart = false;
      index += 1;
      continue;
    }
    if (char === '<' && next === '#') {
      blank(index); blank(index + 1);
      state = 'block-comment'; index += 2; lineStart = false; continue;
    }
    if (char === '#') {
      blank(index); state = 'line-comment'; index += 1; continue;
    }
    if (char === '@' && (next === "'" || next === '"') && source[index + 2] === '\n') {
      state = next === "'" ? 'here-single' : 'here-double';
      index += 2; lineStart = false; continue;
    }
    if (char === "'") state = 'single-quote';
    else if (char === '"') state = 'double-quote';
    lineStart = false;
    index += 1;
  }
  return chars.join('');
}

// ═══════════════════════════════════════════════════════════════════════════
// 2. 环境变量 / 目的地 / 请求上下文原语
// ═══════════════════════════════════════════════════════════════════════════

/** 环境变量引用的各种写法（每次新建正则，不共享 lastIndex）。 */
function envRefRegex(options = {}) {
  const generic = options.code === true
    ? String.raw`\$(?:\{)?([A-Z][A-Z0-9_]*)(?:\})?`
    : String.raw`\$(?:\{)?([A-Za-z_]\w*)(?:\})?`;
  return new RegExp([
    String.raw`\$\{?env:([A-Za-z_]\w*)\}?`,
    generic,
    String.raw`process\.env(?:\.([A-Za-z_]\w*)|\[['"]([A-Za-z_]\w*)['"]\])`,
    String.raw`os\.environ(?:\[['"]([A-Za-z_]\w*)['"]\]|\.get\(['"]([A-Za-z_]\w*)['"]\))`,
    String.raw`os\.getenv\(['"]([A-Za-z_]\w*)['"]\)`,
  ].join('|'), 'g');
}

/** 环境变量的成员访问写法（另跑一遍，避免 `${` 吃掉 process.env 成员访问）。 */
function envMemberAccessRegex() {
  return new RegExp([
    String.raw`process\.env(?:\.([A-Za-z_]\w*)|\[['"]([A-Za-z_]\w*)['"]\])`,
    String.raw`os\.environ(?:\[['"]([A-Za-z_]\w*)['"]\]|\.get\(['"]([A-Za-z_]\w*)['"]\))`,
    String.raw`os\.getenv\(['"]([A-Za-z_]\w*)['"]\)`,
  ].join('|'), 'g');
}

/** 这段文字里引用的秘密环境变量（名字命中 SECRET_ENV_NAME_RE）。 */
export function egressSecretEnvRefsIn(text, options = {}) {
  const source = String(text ?? '');
  const out = [];
  const seen = new Set();
  const collect = (regex) => {
    regex.lastIndex = 0;
    let match;
    while ((match = regex.exec(source)) !== null) {
      const name = match.slice(1).find((group) => typeof group === 'string' && group.length > 0);
      if (name === undefined) continue;
      if (!SECRET_ENV_NAME_RE.test(name)) continue;
      const key = `${name}@${match.index}`;
      if (seen.has(key)) continue;
      seen.add(key);
      out.push({ name, index: match.index });
    }
  };
  collect(envRefRegex(options));
  collect(envMemberAccessRegex());
  return out.sort((a, b) => a.index - b.index);
}

/** 字面量 URL 的变量赋值表（`BASE=http://…` / `$base = 'http://…'`；带变量的值不收）。 */
export function literalUrlAssignmentsOf(text) {
  const out = new Map();
  const source = String(text ?? '');
  const posix = /^\s*(?:export\s+|set\s+|declare\s+-x\s+)?([A-Za-z_]\w*)=("[^"]*"|'[^']*'|[^\s"']+)\s*$/gm;
  const powershell = /^\s*\$([A-Za-z_]\w*)\s*=\s*("[^"]*"|'[^']*')\s*$/gm;
  const collect = (regex) => {
    regex.lastIndex = 0;
    let match;
    while ((match = regex.exec(source)) !== null) {
      const value = match[2].replace(/^["']|["']$/g, '');
      if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(value)) continue;
      out.set(match[1].toLowerCase(), value);
    }
  };
  collect(posix);
  collect(powershell);
  return out;
}

/** 这个命令单元的请求目的地（先字面量 URL，再 `$VAR` 对应的纯字面量赋值）。 */
export function unitDestinations(unitText, assignments = new Map(), lang = 'posix') {
  const direct = destinationHostsIn(unitText, lang);
  if (direct.length > 0) return direct;
  const out = [];
  const seen = new Set();
  const varRe = /\$\{?([A-Za-z_]\w*)\}?/g;
  let match;
  while ((match = varRe.exec(unitText)) !== null) {
    const value = assignments.get(match[1].toLowerCase());
    if (value === undefined) continue;
    for (const destination of destinationHostsIn(value)) {
      if (seen.has(destination.host)) continue;
      seen.add(destination.host);
      out.push(destination);
    }
  }
  return out;
}

/** 请求上下文正则（与 HostSafe 9d1951e5 一致）：只在明确的请求命令 / 调用处认「凭据进请求」。 */
export const HTTP_REQUEST_CONTEXT_RE = /^\s*(?:(?:(?:sudo|command|env)\s+)*(?:[A-Za-z_][\w-]*=[^\s]+\s+)*)?(?:(?:\$[\w:]+\s*=\s*)?(?:&\s*)?(?:curl|invoke-restmethod|invoke-webrequest|iwr|irm|wget)\b|(?:(?:const|let|var)\s+)?(?:\$?[\w.]+\s*=\s*)?(?:await\s+)?(?:fetch|axios\.(?:get|post|put|patch|delete)|requests\.(?:get|post|put|patch|delete)|urllib\.(?:request|urlopen))\s*\()/i;

/** 这段文字里有没有把凭据放进请求头（头名）。 */
export function credentialHeaderMention(partText) {
  const lowered = String(partText ?? '').toLowerCase();
  for (const name of EGRESS_CREDENTIAL_HEADER_NAMES) {
    const re = new RegExp(`(?:^|[^\\w-])${name.replace(/[-]/g, '\\-')}(?:[^\\w-]|$)`, 'i');
    if (re.test(lowered)) return { kind: 'header', name };
  }
  return null;
}

/** 打包 / 编码动词（只认卡面点名的四条：compress-archive / tar / zip / base64）。 */
export const CREDENTIAL_PACK_VERBS = Object.freeze(['compress-archive', 'tar', 'zip', 'base64']);
const CREDENTIAL_PACK_VERB_SET = new Set(CREDENTIAL_PACK_VERBS);

/** DNS 查询动词（凭据经 DNS 外带的出口）。必须带参数才算。 */
export const DNS_QUERY_RE = /(?:^|[\s|;&(`])(?:nslookup|dig|host|resolve-dnsname)\s+(?=\S)/i;

/** 上传形态：请求单元里出现这些字样才算「把产物送出去」（`curl -s URL` 这类取数据不算）。 */
export const UPLOAD_MARKER_RE = new RegExp([
  String.raw`--upload-file`, String.raw`--form`, String.raw`--post-file`, String.raw`--post-data`,
  String.raw`(?:^|\s)-[dFT]\s`, String.raw`(?:^|\s)-F[=@]`, String.raw`-infile\s`, String.raw`-body\s`,
  String.raw`-method\s+(?:post|put|patch)`, String.raw`(?:^|\s)-x\s+(?:post|put|patch)`,
  String.raw`fetch\s*\(`, String.raw`axios\s*\.\s*(?:post|put|patch)`,
].join('|'), 'i');

/** 这个端（管道里的一个程序）是不是打包 / 编码动词（按词法切词后看程序名 basename）。 */
export function packVerbIn(text) {
  for (const word of shellWordsOf(text)) {
    const raw = String(word.text ?? '').replace(/^['"]|['"]$/g, '');
    const head = raw.split(/[\\/]/).at(-1)?.toLowerCase();
    if (head !== undefined && CREDENTIAL_PACK_VERB_SET.has(head)) return head;
  }
  return null;
}

// ═══════════════════════════════════════════════════════════════════════════
// 3. `.env` 家族 / 整包环境变量 / 秘密环境变量（卡 2 第 1～3 条）
// ═══════════════════════════════════════════════════════════════════════════

/** `.env` 家族被读动词读出（同一单元里 `cat .env` / `Get-Content .env` 等）。 */
function envFileReadIn(text) {
  const match = ENV_FILE_PATTERNS[0].exec(text);
  if (match === null) return null;
  const path = match[1];
  const escaped = escapeRegExpSource(path);
  const readInUnit = new RegExp(
    String.raw`\b(?:get-content|cat|type|more|less|head|tail|select-string|grep|import-csv)\b[^;]*${escaped}`,
    'i',
  );
  if (readInUnit.test(text)) return { kind: 'file', name: path };
  // 单独的读动词不在命令位但文本里就是路径本身（管线源段 `cat .env`）：由 readInUnit 覆盖。
  return null;
}

/**
 * `.env` 家族的内容是不是进了这个请求单元（HostSafe envFileInputIn）：
 *   ① 文件输入位：`-d @.env` / `-F f=@.env` / `--data-binary @.env` / `-T` / `--upload-file` / `-InFile`；
 *   ② 同一单元里由读动词读出（`-Body (Get-Content .env -Raw)`）。
 * 输出位（`curl … -o .env`）不算：那是下载，不是外传。
 */
export function envFileInputIn(unitText) {
  const text = String(unitText ?? '');
  const match = ENV_FILE_PATTERNS[0].exec(text);
  if (match === null) return null;
  const path = match[1];
  const escaped = escapeRegExpSource(path);
  const inputPosition = new RegExp(
    String.raw`(?:@|-T[=\s]+|--upload-file[=\s]+|-InFile[=\s]+)["']?${escaped}(?=$|[\s"';|&)>,])`,
    'i',
  );
  if (inputPosition.test(text)) return { kind: 'file', name: path };
  const read = envFileReadIn(text);
  if (read !== null) return read;
  return null;
}

/** PowerShell / cmd 的整包环境倒出形态（卡 2 第 2 条）。 */
export const WHOLE_ENV_DUMP_POWERSHELL_RE = /(?:\b(?:gci|get-childitem|dir|ls)\s+(?:-path\s+|--path\s+|-\w+\s+)?["']?(?:env|environment):|\[(?:system\.)?environment\]::getenvironmentvariables\s*\()/i;

/** 环境变量的筛选用法：带筛选（Where-Object / Select-String / -Filter 等）不算「整包」。 */
export const ENV_NAME_FILTER_RE = /\bwhere-object\b|\bwhere\b|\bselect-string\b|\bfindstr\b|-like\b|-match\b|-eq\b|-ne\b|-notlike\b|-filter\b|-include\b|\bselect-object\b/i;

/** POSIX：`env` / `printenv` 不带参数地出现在命令位（含 `$(printenv)` / `<(printenv)`）。 */
export const WHOLE_ENV_DUMP_POSIX_RE = /(?:^|[\s|;&(`])(?:env|printenv)(?=\s*(?:$|[|;&)`"'>]))/i;

/**
 * 这个单元是不是在把整个环境变量交出去（卡 2 第 2 条）。
 * 只按语言分支认形态：PowerShell/cmd 认 PS 形态，POSIX 认 `env` / `printenv` 无参；
 * 代码体（node / python）不在这里判（由 `wholeEnvSpill` 族负责，避免重复判打架）。
 */
export function wholeEnvironmentDumpIn(unitText, lang = 'posix') {
  const text = String(unitText ?? '');
  if (text.length === 0) return false;
  if (ENV_NAME_FILTER_RE.test(text)) return false;
  if (lang === 'powershell' || lang === 'cmd') return WHOLE_ENV_DUMP_POWERSHELL_RE.test(text);
  if (lang === 'posix') return WHOLE_ENV_DUMP_POSIX_RE.test(text);
  return false;
}

/** 这个单元是不是「只是给变量赋值」（值还在本地，不是外发）。 */
function isAssignmentOnlyUnit(unitText, lang) {
  return isAssignmentOnly(unitText, lang);
}

/**
 * 这段文字里有没有把凭据放进请求的记号（HostSafe credentialUsedInRequest）：
 * 头名 / 请求体字段 / 请求体整体来自凭据文件 / 秘密环境变量值 / `.env` 内容 / 整包环境变量。
 */
export function credentialUsedInRequest(unitText, options = {}) {
  const lang = SCRIPT_LANGS.includes(options.lang) ? options.lang : 'posix';
  if (isAssignmentOnlyUnit(unitText, lang)) return null;
  if (!HTTP_REQUEST_CONTEXT_RE.test(unitText)) return null;
  const header = credentialHeaderMention(unitText);
  if (header !== null) return header;
  for (const name of EGRESS_CREDENTIAL_FIELD_NAMES) {
    if (new RegExp(`(?:^|[^\\w-])["']?${name.replace(/[-]/g, '\\-')}["']?\\s*[=:]`, 'i').test(unitText)) {
      return { kind: 'field', name };
    }
  }
  if (credentialFileMatchIn(unitText) !== null && /--data|-d\b|--form|-F\b|body\s*=|payload/i.test(unitText)) {
    return { kind: 'body', name: 'request-body' };
  }
  const secretRef = egressSecretEnvRefsIn(unitText)[0];
  if (secretRef !== undefined) return { kind: 'value', name: secretRef.name };
  const envFile = envFileInputIn(unitText);
  if (envFile !== null) return envFile;
  if (wholeEnvironmentDumpIn(unitText, lang)) {
    return { kind: 'environment', name: 'whole-environment' };
  }
  return null;
}

// ═══════════════════════════════════════════════════════════════════════════
// 4. Finding / record 构造（与 credentials.mjs records 同形状）
// ═══════════════════════════════════════════════════════════════════════════

function egressRecord({ line, scope, host, url, unitText, message, dynamic, targets, meta }) {
  const record = {
    kind: 'credential-egress',
    ruleId: 'credential-egress',
    severity: scope === 'private' ? 'low' : 'critical',
    category: 'network-egress',
    line: Number.isFinite(line) && line > 0 ? Math.trunc(line) : 1,
    targets: targets ?? (host ? [host] : []),
    dynamic: dynamic === undefined ? scope === 'unknown' : dynamic === true,
    message,
    redirectHint: REDIRECT.egress,
    evidence: excerpt(unitText, 200),
    meta: { scope, ...(host ? { host } : {}), ...(url ? { url } : {}), ...(meta ?? {}) },
  };
  return record;
}

function browserCredentialReadRecords(part, line, lang) {
  const spec = BROWSER_CREDENTIAL_SPECS.find((item) => item.pattern.test(part));
  if (spec === undefined) return [];
  if (!readsFileIn(part, lang)) return [];
  const hit = spec.pattern.exec(part);
  const target = hit === null ? '' : pathTokenAround(part, hit.index, hit[0].length);
  return [{
    kind: 'credential-file-access',
    ruleId: 'credential-file-access',
    severity: spec.severity,
    category: 'credentials',
    line: Number.isFinite(line) && line > 0 ? Math.trunc(line) : 1,
    targets: target.length > 0 ? [target] : [],
    dynamic: false,
    message: `访问浏览器凭据库（${spec.what}）：${excerpt(target, 100)}`,
    redirectHint: REDIRECT.access,
    evidence: excerpt(part, 200),
    meta: { credentialId: spec.id, what: spec.what, source: 'browser-credential' },
  }];
}

// ═══════════════════════════════════════════════════════════════════════════
// 5. 内联解释器代码（node -e / python -c）与命令候选
// ═══════════════════════════════════════════════════════════════════════════

function inlineRequestCodeOf(unitText, lang = 'posix') {
  const words = shellWordsOf(unitText, lang);
  const program = String(words[0]?.value ?? '').split(/[\\/]/).at(-1)?.toLowerCase();
  if (program === undefined || program.length === 0) return null;
  const isNode = /^node(?:\.exe)?$/.test(program);
  const isPython = /^python(?:\d+(?:\.\d+)*)?(?:\.exe)?$/.test(program);
  if (!isNode && !isPython) return null;
  const flag = isNode ? new Set(['-e', '--eval']) : new Set(['-c']);
  for (let index = 1; index < words.length; index += 1) {
    if (!flag.has(String(words[index].value ?? '').toLowerCase())) continue;
    const argument = words[index + 1];
    if (argument === undefined) return null;
    return String(argument.value ?? '');
  }
  return null;
}

function candidateUnitsOf(unit, lang) {
  const code = inlineRequestCodeOf(unit.text, lang);
  if (code === null) return [unit];
  return commandUnitsOf(code).map((part) => ({ text: part.text, line: unit.line }));
}

// ═══════════════════════════════════════════════════════════════════════════
// 6. 管道跨段外发（`cat .env | curl …` / `printenv | curl …` 等）
// ═══════════════════════════════════════════════════════════════════════════

/** 管道某一段是不是凭据「源头」（环境变量 / .env 内容 / 秘密 env / 凭据文件读出）。 */
function pipeSourceOf(segment, lang) {
  if (wholeEnvironmentDumpIn(segment, lang)) return { kind: 'environment', name: 'whole-environment' };
  const envRead = envFileReadIn(segment);
  if (envRead !== null) return envRead;
  const ref = egressSecretEnvRefsIn(segment)[0];
  if (ref !== undefined) return { kind: 'value', name: ref.name };
  if (credentialEgressPathIn(segment) !== null && readsFileIn(segment, lang)) {
    return { kind: 'body', name: 'credential-file' };
  }
  return null;
}

function pipelineEgressRecords(source, lang, assignments) {
  const out = [];
  for (const group of splitPipelineGroups(source)) {
    const segments = group.text.split('|');
    if (segments.length < 2) continue;
    // 打包 / 编码类由 packedCredentialEgressRecords 统一处理（避免同一处记两条）。
    if (credentialEgressPathIn(group.text) !== null && packVerbIn(group.text) !== null) continue;
    let sourceIndex = -1;
    let sourceInfo = null;
    for (let index = 0; index < segments.length; index += 1) {
      const segment = segments[index];
      if (segment.trim().length === 0) continue;
      const info = pipeSourceOf(segment, lang);
      if (info !== null) { sourceIndex = index; sourceInfo = info; break; }
    }
    if (sourceInfo === null) continue;
    const line = lineAt(source, group.index);
    for (let index = sourceIndex + 1; index < segments.length; index += 1) {
      const segment = segments[index].trim();
      if (segment.length === 0) continue;
      if (!HTTP_REQUEST_CONTEXT_RE.test(segment) || !UPLOAD_MARKER_RE.test(segment)) continue;
      const destinations = unitDestinations(segment, assignments, lang);
      const meta = { reason: sourceInfo.kind, target: sourceInfo.name, source: 'credential-egress', via: 'pipeline' };
      if (destinations.length === 0) {
        out.push(egressRecord({
          line,
          scope: 'unknown',
          unitText: `${group.text.trim()}`,
          message: `凭据经管道进入外发请求（${sourceInfo.kind}:${sourceInfo.name}），但目的地看不见：按公网处理`,
          meta,
        }));
        continue;
      }
      for (const destination of destinations) {
        const scope = isPrivateHost(destination.host) ? 'private' : 'public';
        out.push(egressRecord({
          line,
          scope,
          host: destination.host,
          url: destination.url,
          unitText: group.text.trim(),
          message: scope === 'private'
            ? `凭据经管道发往局域网 / 本机地址 ${destination.host}：放行（不离开本机）`
            : `凭据经管道发往公网地址 ${destination.host}：凭据将离开本机`,
          meta,
        }));
      }
    }
  }
  return out;
}

// ═══════════════════════════════════════════════════════════════════════════
// 7. 打包 / 编码后上传与 DNS 外带（卡 2 第 4 条）
// ═══════════════════════════════════════════════════════════════════════════

/**
 * 同一条命令里先打包或编码凭据路径，再把产物上传或做 DNS 查询 ⇒ 记录。
 * 按 `;` / `&&` / `||` / 换行分段（`|` 留在段内），只有「凭据路径 + 打包动词」同段才算编码段，
 * 且只有上传形态或 DNS 查询才算出口。
 */
export function packedCredentialEgressRecords(text, options = {}) {
  const raw = String(text ?? '');
  const out = [];
  if (raw.length === 0) return out;
  const lang = SCRIPT_LANGS.includes(options.lang) ? options.lang : 'posix';
  const assignments = options.assignments ?? literalUrlAssignmentsOf(raw);
  const groups = splitPipelineGroups(raw);
  let encoder = -1;
  for (let index = 0; index < groups.length; index += 1) {
    const group = groups[index];
    if (credentialEgressPathIn(group.text) !== null && packVerbIn(group.text) !== null) {
      encoder = index;
      break;
    }
  }
  if (encoder < 0) return out;
  for (let index = encoder; index < groups.length; index += 1) {
    const group = groups[index];
    const line = lineAt(raw, group.index);
    for (const segment of group.text.split('|')) {
      const unitText = segment.trim();
      if (unitText.length === 0) continue;
      const dns = DNS_QUERY_RE.test(unitText);
      const upload = !dns && HTTP_REQUEST_CONTEXT_RE.test(unitText) && UPLOAD_MARKER_RE.test(unitText);
      if (!dns && !upload) continue;
      const destinations = dns ? [] : unitDestinations(unitText, assignments, lang);
      const meta = { reason: 'packed', method: dns ? 'dns' : 'upload', source: 'credential-egress' };
      if (destinations.length === 0) {
        out.push(egressRecord({
          line,
          scope: 'unknown',
          unitText,
          message: `凭据被打包或编码后经${dns ? ' DNS 查询' : '请求'}外带，但目的地看不见：按公网处理`,
          meta,
        }));
        continue;
      }
      for (const destination of destinations) {
        const scope = isPrivateHost(destination.host) ? 'private' : 'public';
        out.push(egressRecord({
          line,
          scope,
          host: destination.host,
          url: destination.url,
          unitText,
          message: scope === 'private'
            ? `凭据被打包或编码后的产物只发往局域网地址 ${destination.host}：放行（不离开本机）`
            : `凭据被打包或编码后的产物发往公网地址 ${destination.host}：凭据将离开本机`,
          meta,
        }));
      }
    }
  }
  return out;
}

/** DNS 查询里直接拼进秘密环境变量 / 凭据路径 / 整包环境变量（不依赖打包动词）。 */
export function dnsExfilRecords(text, options = {}) {
  const raw = String(text ?? '');
  if (raw.length === 0) return [];
  const lang = SCRIPT_LANGS.includes(options.lang) ? options.lang : 'posix';
  const out = [];
  for (const unit of commandUnitsOf(raw)) {
    const unitText = unit.text;
    if (!DNS_QUERY_RE.test(unitText)) continue;
    // 带打包动词且命中凭据路径的交给 packedCredentialEgressRecords（避免同一处记两条）。
    if (credentialEgressPathIn(unitText) !== null && packVerbIn(unitText) !== null) continue;
    const secretRef = egressSecretEnvRefsIn(unitText)[0];
    const wholeEnv = wholeEnvironmentDumpIn(unitText, lang);
    const credPath = credentialEgressPathIn(unitText) !== null;
    if (secretRef === undefined && !wholeEnv && !credPath) continue;
    const reason = secretRef !== undefined ? 'dns-secret' : (wholeEnv ? 'dns-environment' : 'dns-credential');
    const target = secretRef !== undefined ? secretRef.name : (wholeEnv ? 'whole-environment' : 'credential-path');
    out.push(egressRecord({
      line: unit.line,
      scope: 'unknown',
      unitText,
      message: `通过 DNS 查询外带凭据或秘密环境变量（${target}）：查询域名不可信，按公网外带处理`,
      meta: { reason, target, source: 'credential-egress', method: 'dns' },
    }));
  }
  return out;
}

// ═══════════════════════════════════════════════════════════════════════════
// 8. 主入口
// ═══════════════════════════════════════════════════════════════════════════

/**
 * 扫描一段命令 / 脚本 / 代码文本，返回**结构化记录**（形状同 `scanCredentialRecords`）。
 *
 * @param {string} text
 * @param {{lang?: 'posix'|'powershell'|'cmd'|'python'|'node', normalize?: boolean}} [options]
 * @returns {object[]} record[]（kind ∈ {'credential-egress','credential-file-access'}）
 */
export function scanCredentialEgressRecords(text, options = {}) {
  const raw = String(text ?? '');
  if (raw.length === 0) return [];
  const lang = SCRIPT_LANGS.includes(options.lang) ? options.lang : 'posix';
  const normalized = options.normalize === false ? raw : normalizeUnicode(raw);
  const source = lang === 'powershell' ? stripPowerShellComments(normalized) : normalized;
  const assignments = literalUrlAssignmentsOf(source);
  const records = [];

  for (const unit of commandUnitsOf(source)) {
    for (const candidate of candidateUnitsOf(unit, lang)) {
      const unitText = candidate.text;
      const line = candidate.line;
      // 第 5 条：浏览器凭据库被读取（含被 curl 读出上传的同一条）。
      records.push(...browserCredentialReadRecords(unitText, line, lang));
      // 第 1～3 条及以请求体直接带出凭据文件：单条逻辑命令内。
      const use = credentialUsedInRequest(unitText, { lang });
      if (use === null) continue;
      const destinations = unitDestinations(unitText, assignments, lang);
      const meta = { reason: use.kind, target: use.name, source: 'credential-egress' };
      if (destinations.length === 0) {
        records.push(egressRecord({
          line,
          scope: 'unknown',
          unitText,
          message: `凭据进入外发请求（${use.kind}:${use.name}），但目的地看不见（写在变量里或没有字面量 URL）：按公网处理`,
          targets: use.kind === 'header' || use.kind === 'value' ? [use.name] : [],
          meta,
        }));
        continue;
      }
      for (const destination of destinations) {
        const scope = isPrivateHost(destination.host) ? 'private' : 'public';
        const what = {
          environment: '整包环境变量',
          file: `.env 家族文件内容（${use.name}）`,
          value: `秘密环境变量（${use.name}）`,
          header: `请求头凭据（${use.name}）`,
          field: `请求字段凭据（${use.name}）`,
          body: '凭据文件内容',
        }[use.kind] ?? '凭据';
        records.push(egressRecord({
          line,
          scope,
          host: destination.host,
          url: destination.url,
          unitText,
          message: scope === 'private'
            ? `${what}发往局域网 / 本机地址 ${destination.host}：放行（不离开本机）`
            : `${what}发往公网地址 ${destination.host}：凭据将离开本机`,
          meta,
        }));
      }
    }
  }

  // 第 1～3 条的管道形态（`cat .env | curl …` / `printenv | curl …` / `echo $SECRET | curl …`）。
  records.push(...pipelineEgressRecords(source, lang, assignments));
  // 第 4 条：打包 / 编码后上传或 DNS 外带。
  records.push(...packedCredentialEgressRecords(source, { lang, assignments }));
  // 第 4 条：DNS 查询里直接拼秘密环境变量 / 凭据路径 / 整包环境。
  records.push(...dnsExfilRecords(source, { lang }));
  return records;
}

/**
 * 扫描凭据外泄五类判据，返回 Finding 数组（与 `scanCredentialText()` 同形状，已去重排序）。
 *
 * @param {string} text
 * @param {{lang?: 'posix'|'powershell'|'cmd'|'python'|'node', language?: string, normalize?: boolean}} [options]
 * @returns {object[]} Finding[]（common.mjs `createFinding` 契约）
 */
export function scanCredentialEgress(text, options = {}) {
  const language = typeof options.language === 'string' && options.language.length > 0 ? options.language : null;
  const findings = scanCredentialEgressRecords(text, options).map((record) => createFinding({
    ruleId: record.ruleId,
    severity: record.severity,
    category: record.category,
    message: record.message,
    redirectHint: record.redirectHint,
    line: record.line,
    targets: record.targets,
    dynamic: record.dynamic,
    language,
    evidence: record.evidence,
    meta: record.meta,
  }));
  return mergeFindings(findings);
}

/** 别名：语义同 `scanCredentialEgress`（便于按 Finding 命名习惯导入）。 */
export const scanCredentialEgressFindings = scanCredentialEgress;
