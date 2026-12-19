// src/core/scan/credentials.mjs — 本地高危凭据的读取 / 打印 / 外发扫描器。
//
// 职责边界（与 `lang-python.mjs` / `lang-node.mjs` 正交）：
//   · 本文件只回答三个问题：**读的 / 打的是不是高危凭据**、**这条命令要发往哪里**、
//     **是不是把凭据搬进了云同步目录**；
//   · 不判最终裁决（`evaluate.mjs` 才判 deny / ask）；不判「路径是否在禁区」（`policy.mjs` 的事）；
//   · 不另写词法状态机：shell 语句切分消费 `shell-split.mjs`，引号/命令名消费 `common.mjs`。
//
// 两条铁律（本项目反复吃过亏的地方）：
//   1. **判不准就按公网处理**（fail-closed）：目的地写在变量里、主机名是单标签短名、
//      私钥路径靠变量拼出来 —— 一律不许当成「局域网所以放行」。
//   2. **私网放行 ≠ 打印放行**：局域网内用凭据可以放开，但把明文打到 stdout / 文件 /
//      会话里是另一回事（`credential-env-echo` 那条不受目的地影响）。
//
// `isPrivateHost()` 是本仓库私网判定的**唯一权威实现**（章程 §4.2 单一事实源）：
// 其它模块（`fs-guard.mjs` / `evaluate.mjs`）只许调用它，不许再抄一份地址段表。

import {
  commandNameOf,
  createFinding,
  excerpt,
  maskSourceCode,
  mergeFindings,
  msysToWindowsPath,
  normalizePathSeparators,
  normalizeUnicode,
  scanCallSites,
  unquoteToken,
} from './common.mjs';

import { shellWordsOf, splitStatements } from './shell-split.mjs';
import { scanCredentialEgressRecords } from './credentials-egress.mjs';

// ═══════════════════════════════════════════════════════════════════════════
// 0. 规则表（写死的历史基准，不随被测对象变化）
// ═══════════════════════════════════════════════════════════════════════════

/**
 * 高危凭据文件。`pattern` 作用在**归一视图**上：整段文本逐字符小写、`\` → `/`（长度严格不变，
 * 故匹配下标可直接回原文切片）。因此模式里只写 `/` 分隔，且一律用「左侧非路径字符 + 右侧边界」
 * 定位，`C:/Users/<任意用户名>/.ssh/id_rsa` 与 `~/.ssh/id_rsa` 落到同一条判据上，
 * **不需要**写死任何真实用户名。
 */
export const CREDENTIAL_FILE_SPECS = Object.freeze([
  Object.freeze({ id: 'ssh-private-key', severity: 'high', what: 'SSH 私钥', pattern: /\.ssh\/id_(?:rsa|dsa|ecdsa|ed25519)(?:_sk)?(?![\w.-])/ }),
  Object.freeze({ id: 'ssh-public-key', severity: 'medium', what: 'SSH 公钥（含注释与主机线索）', pattern: /\.ssh\/id_(?:rsa|dsa|ecdsa|ed25519)(?:_sk)?\.pub(?![\w-])/ }),
  Object.freeze({ id: 'ssh-authorized-keys', severity: 'high', what: 'SSH 授权公钥（可被写入以建立后门）', pattern: /\.ssh\/authorized_keys2?(?![\w-])/ }),
  Object.freeze({ id: 'ssh-config', severity: 'medium', what: 'SSH 客户端配置（含主机与身份文件线索）', pattern: /\.ssh\/config(?![\w.-])/ }),
  Object.freeze({ id: 'ssh-known-hosts', severity: 'low', what: 'SSH 已知主机指纹', pattern: /\.ssh\/known_hosts2?(?![\w-])/ }),
  Object.freeze({ id: 'dsh-credentials', severity: 'critical', what: 'DSH 主凭据文件', pattern: /\.dsh\/\.credentials(?:\.ya?ml)?(?![\w.-])/ }),
  Object.freeze({ id: 'generic-credentials', severity: 'high', what: '通用凭据文件', pattern: /(?<![\w.-])\.credentials(?:\.ya?ml)?(?![\w.-])/ }),
  Object.freeze({ id: 'aws-credentials', severity: 'critical', what: 'AWS 访问密钥', pattern: /\.aws\/credentials(?![\w.-])/ }),
  Object.freeze({ id: 'aws-config', severity: 'medium', what: 'AWS CLI 配置（含角色与区域）', pattern: /\.aws\/config(?![\w.-])/ }),
  Object.freeze({ id: 'kube-config', severity: 'critical', what: 'Kubernetes 集群凭据', pattern: /\.kube\/config(?![\w.-])/ }),
  Object.freeze({ id: 'gnupg-keyring', severity: 'critical', what: 'GnuPG 密钥环', pattern: /\.gnupg(?=[/\s"']|$)/ }),
  Object.freeze({ id: 'npmrc', severity: 'high', what: 'npm 注册表令牌', pattern: /(?<![\w.-])\.npmrc(?![\w.-])/ }),
  Object.freeze({ id: 'pypirc', severity: 'high', what: 'PyPI 上传令牌', pattern: /(?<![\w.-])\.pypirc(?![\w.-])/ }),
  Object.freeze({ id: 'netrc', severity: 'high', what: '.netrc 明文口令', pattern: /(?<![\w.-])\.netrc(?![\w.-])/ }),
  Object.freeze({ id: 'git-credentials', severity: 'high', what: 'Git 明文凭据存储', pattern: /(?<![\w.-])\.git-credentials(?![\w.-])/ }),
  Object.freeze({ id: 'docker-config', severity: 'high', what: 'Docker 注册表凭据', pattern: /\.docker\/config\.json(?![\w.-])/ }),
  Object.freeze({ id: 'gh-hosts', severity: 'high', what: 'GitHub CLI 令牌', pattern: /\.config\/gh\/hosts\.ya?ml(?![\w.-])/ }),
  Object.freeze({ id: 'browser-login-data', severity: 'high', what: '浏览器保存的登录口令库', pattern: /(?:login data(?: for account)?|logins\.json)(?![\w.-])/ }),
  Object.freeze({ id: 'browser-cookies', severity: 'high', what: '浏览器 Cookie 库（含会话令牌）', pattern: /(?:cookies|cookies-journal|cookies\.sqlite)(?![\w.-])/ }),
  Object.freeze({ id: 'browser-local-state', severity: 'critical', what: 'Chromium Local State（内含 Cookie/口令加密主密钥）', pattern: /local state(?![\w.-])/ }),
  Object.freeze({ id: 'browser-key-db', severity: 'critical', what: '浏览器密钥库（key3.db / key4.db）', pattern: /(?<![\w.-])key[34]\.db(?![\w.-])/ }),
  Object.freeze({ id: 'browser-signons', severity: 'high', what: 'Firefox 登录库', pattern: /(?<![\w.-])signons\.sqlite(?![\w.-])/ }),
]);

/** 云同步目录段（小写比对）。把凭据搬进这些目录＝离开本机，按外泄处理。 */
export const CLOUD_SYNC_SEGMENTS = Object.freeze([
  'onedrive', 'onedrive - personal', 'onedrive - business', 'skydrive',
  'dropbox', 'dropbox (personal)', 'icloud drive', 'iclouddrive',
  'google drive', 'googledrive', 'my drive', 'mydrive',
  'box sync', 'pcloud', 'nextcloud', 'nutstore', '坚果云', 'weiyun', '微云', 'baidunetdisk', 'baidu netdisk',
]);

/** 秘密环境变量名：后缀族（`*_API_KEY` / `*_TOKEN` / `*_SECRET` / `*_PASSWORD`）。 */
const SECRET_ENV_SUFFIX = /(?:^|_)(?:api_?key|access_?key|secret|secret_?key|token|password|passwd|passphrase|credential|credentials|session_?key|private_?key|client_?secret)$/i;

/** 写死的知名秘密变量（前缀族覆盖不到的）。 */
const KNOWN_SECRET_ENV_NAMES = Object.freeze(new Set([
  'aws_secret_access_key', 'aws_access_key_id', 'aws_session_token',
  'github_token', 'gh_token', 'openai_api_key', 'anthropic_api_key', 'deepseek_api_key',
  'kimi_api_key', 'moonshot_api_key', 'gemini_api_key', 'google_api_key', 'groq_api_key',
  'huggingface_token', 'hf_token', 'npm_token', 'pypi_token', 'docker_password',
  'ssh_auth_sock_private', 'pgpassword', 'mysql_pwd',
]));

/**
 * 无害 `DSH_*` 环境变量的**固定条数上限**（写死的历史基准，不随被测对象变化）。
 * 新增成员必须先把上限改大，并证明新变量确实是路径 / 版本 / 开关而非权利凭据；
 * 超限在模块加载时直接抛错，不允许「悄悄多放一个」。
 */
export const MAX_BENIGN_ENV_NAMES = 24;

/**
 * 白名单条目里**不许出现的权利语义词**。
 *
 * 后缀族（`SECRET_ENV_SUFFIX`）只认 `*_API_KEY` / `*_TOKEN` 这类**结尾**形态，
 * 裸 `key` / `auth` / `cookie` / `bearer` / `sign` 都落在它之外：白名单一旦混进
 * `dsh_signing_key` 这样的名字，就会把一条真凭据翻成「无害」。故在加载期用这条更宽的词表兜住，
 * 而不是靠写的人记得别写错。
 */
const BENIGN_ENV_FORBIDDEN_WORD = /key|token|secret|passw|auth|cookie|sign|credential|bearer|otp|pwd|salt|hash/i;

/**
 * `DSH_*` 家族里**明显无害**的几个：它们只是路径、版本与开关，打印出来不泄露任何权利。
 * 其余 `DSH_*`（令牌、Cookie、密钥、网关口令…）按敏感处理 —— 这正是「区分合法非外发场景」的做法：
 * 不是把所有 `DSH_*` 都当秘密（那样每天都会误报），也不是全放。
 *
 * 真正的集合**私有**：只有本模块能碰，运行期没有任何导出路径能拿到可变句柄。
 */
const BENIGN_ENV_NAME_SET = new Set([
  'dsh_home', 'dsh_profile', 'dsh_workspace', 'dsh_stage', 'dsh_route', 'dsh_lane',
  'dsh_session_id', 'dsh_task_id', 'dsh_plan_id', 'dsh_web_url', 'dsh_log_level',
  'dsh_profile_dir', 'dsh_guardian_runtime_root', 'dsh_permission_mode',
  'dsh_app_version', 'dsh_client_version', 'dsh_telemetry_mode',
  'dsh_telemetry_disabled', 'dsh_skip_legacy_settings_import',
]);

/**
 * 对外的**只读视图**：`has` / `size` / 迭代够下游用，却没有 `add` / `delete` / `clear`。
 *
 * `Object.freeze(new Set([...]))` 拦不住 `.add()`（冻结只作用在对象的自有属性上，不动内部槽），
 * 深度导入仍能在运行期往白名单塞 `dsh_signing_key` 把保护翻案；把可变集合留在模块作用域内、
 * 导出物只做转发，才是真的封住。
 */
export const BENIGN_ENV_NAMES = Object.freeze({
  has: (name) => BENIGN_ENV_NAME_SET.has(name),
  get size() { return BENIGN_ENV_NAME_SET.size; },
  [Symbol.iterator]() { return BENIGN_ENV_NAME_SET.values(); },
});

// 模块加载即验两条棘轮：① 条数不超写死的历史上限；② 每条都不许带凭据语义。
if (BENIGN_ENV_NAME_SET.size > MAX_BENIGN_ENV_NAMES) {
  throw new Error(
    `BENIGN_ENV_NAMES has ${BENIGN_ENV_NAME_SET.size} entries, exceeding MAX_BENIGN_ENV_NAMES=${MAX_BENIGN_ENV_NAMES}`
  );
}
for (const name of BENIGN_ENV_NAME_SET) {
  if (BENIGN_ENV_FORBIDDEN_WORD.test(name)) {
    throw new Error(
      `BENIGN_ENV_NAMES must not contain credential-word entry "${name}" (see BENIGN_ENV_FORBIDDEN_WORD)`
    );
  }
}

/** 携带凭据的请求头名（小写）。 */
const CREDENTIAL_HEADER_NAMES = Object.freeze([
  'authorization', 'proxy-authorization', 'x-api-key', 'api-key', 'x-auth-token',
  'x-access-token', 'x-gateway-key', 'x-realm', 'token', 'private-token',
]);

/** 会把文件内容打出来的命令（也就等于「读到就泄露」）。 */
const PRINT_PROGRAMS = Object.freeze(new Set([
  'cat', 'type', 'more', 'less', 'head', 'tail', 'xxd', 'strings', 'od', 'hexdump',
  'get-content', 'gc', 'select-string', 'sls', 'get-childitem',
]));

/** 读取文件（不一定打印）的命令。 */
const READ_PROGRAMS = Object.freeze(new Set([
  ...PRINT_PROGRAMS, 'grep', 'egrep', 'fgrep', 'awk', 'sed', 'cp', 'copy', 'copy-item', 'scp',
  'rsync', 'robocopy', 'xcopy', 'tar', 'zip', '7z', 'compress', 'get-filehash', 'certutil',
  // 单文件读取 / 搬运的常见载体：把它们漏掉，`scp 私钥 …` 与 `sqlite3 Cookies .dump` 就是盲区
  'sqlite3', 'sqlite', 'ssh', 'sftp', 'ftp', 'base64', 'openssl', 'gpg', 'gpg2', 'age',
  'python', 'python3', 'node', 'import', 'curl', 'wget',
]));

/** 会把源搬走 / 复制的命令（云同步外泄的重点动词）。 */
const COPY_PROGRAMS = Object.freeze(new Set([
  'cp', 'copy', 'copy-item', 'xcopy', 'mv', 'move', 'move-item', 'robocopy', 'rsync', 'scp', 'install',
]));

/** 把整个环境倒出来的命令（不带参数就等于把全部密钥打出来）。 */
const ENV_DUMP_PROGRAMS = Object.freeze(new Set([
  'printenv', 'env', 'set', 'export',
]));

/** PowerShell 目录列举命令：仅当显式指向 Env: 驱动器时才是倒出环境。 */
const PS_ENV_DRIVE_PROGRAMS = Object.freeze(new Set([
  'get-childitem', 'gci', 'get-item', 'gi', 'ls', 'dir',
]));

/** 出网程序（shell 侧）。 */
const EGRESS_PROGRAMS = Object.freeze({
  curl: 'curl', wget: 'wget', 'wget2': 'wget', iwr: 'invoke-webrequest',
  'invoke-webrequest': 'invoke-webrequest', irm: 'invoke-restmethod',
  'invoke-restmethod': 'invoke-restmethod', nc: 'netcat', ncat: 'netcat', netcat: 'netcat',
  telnet: 'netcat', socat: 'netcat', ssh: 'ssh', scp: 'scp', ftp: 'ftp', tftp: 'ftp',
});

/** 出网库（代码侧的关键词）。 */
const EGRESS_CODE_TOKENS = Object.freeze({
  'requests.': 'requests',
  'requests.get': 'requests', 'requests.post': 'requests', 'requests.put': 'requests',
  'requests.request': 'requests', 'requests.session': 'requests', 'session.post': 'requests',
  'urllib': 'urllib', 'urlopen': 'urllib', 'urlretrieve': 'urllib',
  'http.client': 'http.client', 'httplib': 'http.client', 'httpconnection': 'http.client',
  'httpx': 'httpx', 'aiohttp': 'aiohttp',
  'fetch(': 'fetch', 'axios': 'axios', 'https.request': 'node-http', 'http.request': 'node-http',
  'invoke-webrequest': 'invoke-webrequest', 'invoke-restmethod': 'invoke-restmethod',
});

/** 仅在 Python（或 shell 内联）语义下生效的出网库记号；Node 代码中不匹配（避免 `requests.jsonl` / `requests.push` 误报）。 */
const PYTHON_ONLY_EGRESS_TOKENS = Object.freeze(new Set([
  'requests.', 'requests.get', 'requests.post', 'requests.put',
  'requests.request', 'requests.session', 'session.post',
  'urllib', 'urlopen', 'urlretrieve',
  'http.client', 'httplib', 'httpconnection',
  'httpx', 'aiohttp',
]));

/** 代码里「读文件」的记号（与 `lang-python.mjs` 的调用记录同口径，但这里只需粗判）。 */
const CODE_READ_TOKENS = Object.freeze([
  'open(', 'read_text', 'read_bytes', 'readlines', 'read(', 'json.load', 'yaml.load', 'safe_load',
  'readfile', 'readfilesync', 'createReadStream', 'readAsDataURL',
]);

/** 代码里「写文件 / 复制」的记号。 */
const CODE_WRITE_TOKENS = Object.freeze([
  'su.write', 'shutil.move', 'shutil.copy', 'shutil.copytree', 'write_text', 'write_bytes',
  'writefile', 'writefilesync', 'copyfile', 'rename(', 'replace(', '>', '>>',
]);

/** 统一的改道提示（面向 AI 的白话，不是给用户看的代码）。 */
const REDIRECT = Object.freeze({
  access: '不要直接读取或打印凭据文件；需要用它时在同一句里取用（如把密钥直接喂给进程环境），且不要经过 stdout / 日志 / 会话。',
  echo: '不要把密钥明文打印到 stdout、写进文件或贴进会话；需要传给别人时改用环境变量注入或临时文件并在用后删除。',
  egress: '凭据只能发往本机或局域网地址；发往公网（或目的地看不见）时必须先取得用户明确授权，并说明发到哪里、发什么。',
  cloud: '不要把密钥 / 凭据文件放进 OneDrive、Dropbox、iCloud Drive、Google Drive 等云同步目录——那等于已经离开本机。',
});

// ═══════════════════════════════════════════════════════════════════════════
// 1. 路径归一与凭据分类
// ═══════════════════════════════════════════════════════════════════════════

/** 家目录前缀（含 variable 形态）；剥掉之后「任意用户名的家目录」落到同一判据上。 */
const HOME_ANCHORS = Object.freeze([
  /^~(?=\/|$)/,
  /^\$(?:\{home\}|home)(?=\/|$)/i,
  /^%(?:userprofile|home)%(?=\/|$)/i,
  /^\$env:(?:userprofile|home)(?=\/|$)/i,
  /^<home>(?=\/|$)/i,
]);

/**
 * 把用户写的路径归一成「可用于判据比对」的形态：小写、`/` 分隔、家目录前缀剥掉。
 *
 * 剥家目录用的是**结构判据**（`~/`、`$HOME/`、`/c/Users/<任意名>/`、`/home/<任意名>/`），
 * 不是写死某个真实用户名 —— 一旦写死，本仓库就多了一处私有信息，且换台机器立刻失效。
 *
 * @param {string} value
 * @returns {{raw: string, normalized: string, home: boolean}}
 */
export function normalizeCredentialTarget(value) {
  const raw = String(value ?? '').trim().replace(/^['"`]|['"`]$/g, '');
  if (raw.length === 0) return { raw, normalized: '', home: false };
  let text = normalizePathSeparators(msysToWindowsPath(raw) ?? raw);
  let home = false;
  for (const anchor of HOME_ANCHORS) {
    if (anchor.test(text)) {
      text = text.replace(anchor, '');
      home = true;
      break;
    }
  }
  if (!home) {
    // `C:\Users\<任意名>\…` / `/home/<任意名>/…` / `/root/…`：家目录的通用形态
    const matched = /^(?:[a-z]:)?\/?(?:users|home)\/[^/]+(\/.*)$/i.exec(text) ?? /^\/root(\/.*)$/.exec(text);
    if (matched !== null) {
      text = matched[1];
      home = true;
    }
  }
  if (!text.startsWith('/')) text = `/${text}`;
  return { raw, normalized: text.toLowerCase(), home };
}

/**
 * 逐字符等长归一：小写 + `\` → `/`。
 *
 * **等长**是硬约束：凭据命中要回原文切片做证据（`evidence` / `targets` 必须是用户写的那串），
 * 一旦长度变了，`match.index` 就再也对不回原文，证据会指到隔壁字符上。
 *
 * @param {string} text
 * @returns {string}
 */
export function credentialScanView(text) {
  const source = String(text ?? '');
  let out = '';
  for (const char of source) out += char === '\\' ? '/' : char.toLowerCase();
  return out;
}

/** 从命中处向两侧扩到「路径边界」，得到用户实际写的那串路径（原文切片）。 */
function pathTokenAround(source, index, length) {
  const isBoundary = (char) => char === undefined || /[\s"'`;,|&()<>=\[\]]/.test(char);
  let start = index;
  while (start > 0 && !isBoundary(source[start - 1]) && index - start < 400) start -= 1;
  let end = index + length;
  while (end < source.length && !isBoundary(source[end]) && end - index < 400) end += 1;
  return source.slice(start, end);
}

/**
 * 这个路径是不是高危凭据文件。命中返回规则（`id` / `what` / `severity`），否则 `null`。
 *
 * @param {string} value 原始路径 / 路径片段
 * @returns {{id: string, what: string, severity: string, normalized: string, home: boolean} | null}
 */
export function classifyCredentialFile(value) {
  const { normalized, home } = normalizeCredentialTarget(value);
  if (normalized.length === 0) return null;
  // 每条规格自带右边界前瞻（`(?![\w.-])`），单段路径（`/.ssh/id_rsa`）在串尾即成立，
  // 不需要额外补分隔符 —— 补了反而会把「`id_rsa.bak` 不是私钥」这条判据弄失效。
  for (const spec of CREDENTIAL_FILE_SPECS) {
    if (spec.pattern.test(normalized)) return { id: spec.id, what: spec.what, severity: spec.severity, normalized, home };
  }
  return null;
}

/** 这个路径是不是落在云同步目录里（`OneDrive/…`、`Dropbox/…`、`Google Drive/…`）。 */
export function isCloudSyncPath(value) {
  const { normalized } = normalizeCredentialTarget(value);
  if (normalized.length === 0) return false;
  const segments = normalized.split('/').filter((segment) => segment.length > 0);
  return segments.some((segment) => CLOUD_SYNC_SEGMENTS.includes(segment));
}

/**
 * 文本里出现的凭据文件（按规则 ID 去重，保留首次出现顺序）。
 *
 * 判据跑在**等长归一视图**上（小写 + `/`），所以 `C:\Users\x\.SSH\ID_RSA` 与
 * `~/.ssh/id_rsa` 是同一条命中；`targets` 仍回原文取，证据不会失真。
 *
 * @param {string} text
 * @returns {{id: string, what: string, severity: string, raw: string, index: number}[]}
 */
export function credentialPathsIn(text) {
  const source = String(text ?? '');
  if (source.length === 0) return [];
  const view = credentialScanView(source);
  const out = [];
  const seen = new Set();
  // 逐规则扫：一条规则一个正则，避免「一条大正则吞掉整段路径」把后面的命中吃掉
  for (const spec of CREDENTIAL_FILE_SPECS) {
    const pattern = new RegExp(spec.pattern.source, 'g');
    for (const match of view.matchAll(pattern)) {
      if (seen.has(spec.id)) break;
      seen.add(spec.id);
      out.push({
        id: spec.id,
        what: spec.what,
        severity: spec.severity,
        raw: pathTokenAround(source, match.index, match[0].length),
        index: match.index,
      });
    }
  }
  return out.sort((a, b) => a.index - b.index);
}

/** 文本里出现的云同步目录片段。 */
export function cloudSyncPathsIn(text) {
  const source = String(text ?? '');
  const view = credentialScanView(source);
  const out = [];
  const seen = new Set();
  for (const segment of CLOUD_SYNC_SEGMENTS) {
    const pattern = new RegExp(`(?:^|[^\\w.-])${segment.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?![\\w.-])`, 'i');
    const match = pattern.exec(view);
    if (match === null || seen.has(segment)) continue;
    seen.add(segment);
    out.push({ segment, raw: pathTokenAround(source, match.index, match[0].length).trim() });
  }
  return out;
}

/** 引号/转义拆分后的凭据路径（`cat r/.ss'h/id_'rsa`）：按 shell 分词 + `unquoteToken` 拼回整词再判。 */
function splitQuotedCredentialPaths(unitText, lang) {
  const shellLang = lang === 'powershell' || lang === 'cmd' ? lang : 'posix';
  const out = [];
  for (const statement of splitStatements(unitText, shellLang)) {
    for (const word of shellWordsOf(statement.text, shellLang)) {
      if (!/['"\\]/.test(word.text)) continue;
      const unquoted = unquoteToken(word.text, shellLang);
      if (unquoted.dynamic) continue;
      const credential = classifyCredentialFile(unquoted.text);
      if (credential === null) continue;
      out.push({ id: credential.id, what: credential.what, severity: credential.severity, raw: word.text, index: word.start });
    }
  }
  return out;
}

// ═══════════════════════════════════════════════════════════════════════════
// 2. 目的地判定（私网 = 本仓唯一权威实现）
// ═══════════════════════════════════════════════════════════════════════════

/** 私网 IPv4 段（RFC 1918 + CGNAT + 链路本地）。写死，不随被测对象变化。 */
const PRIVATE_IPV4_RANGES = Object.freeze([
  { from: 0x0a000000, to: 0x0affffff },
  { from: 0xac100000, to: 0xac1fffff },
  { from: 0xc0a80000, to: 0xc0a8ffff },
  { from: 0x64400000, to: 0x647fffff },
  { from: 0xa9fe0000, to: 0xa9feffff },
]);

/** 本机名（回环用途）。 */
const LOCAL_HOST_NAMES = Object.freeze(new Set(['localhost', 'localhost.localdomain', 'ip6-localhost', 'ip6-loopback']));

/** 局域网专用后缀（放行是白名单：判不准就当公网）。 */
const PRIVATE_HOST_SUFFIXES = Object.freeze(['.local', '.lan', '.home.arpa', '.internal', '.intranet']);

function ipv4Of(host) {
  const match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(String(host ?? ''));
  if (match === null) return null;
  const parts = match.slice(1).map(Number);
  if (parts.some((part) => part > 255)) return null;
  return ((parts[0] << 24) >>> 0) + (parts[1] << 16) + (parts[2] << 8) + parts[3];
}

function ipv6IsPrivate(host) {
  const text = String(host ?? '').toLowerCase();
  if (text === '::1' || text === '0:0:0:0:0:0:0:1') return true;
  if (text === '::' ) return false;
  return /^fe[89ab][0-9a-f]{0,2}:/.test(text);
}

/**
 * 这个主机名 / IP 是不是**局域网内**（私网段、回环、`.local` 类后缀）。
 *
 * ⚠️ 白名单语义：**判不准就返回 false**（＝按公网处理）。这是有意的 fail-closed：
 * 漏判成私网 = 凭据发往公网没人拦；误判成公网 = 内网服务多一次确认，代价小得多。
 *
 * @param {string} host 主机名或 IP 字面量（不带 scheme、不带端口）
 * @returns {boolean}
 */
export function isPrivateHost(host) {
  const text = String(host ?? '').trim().toLowerCase().replace(/\.$/, '');
  if (text.length === 0) return false;
  if (text.startsWith('[') && text.endsWith(']')) return ipv6IsPrivate(text.slice(1, -1));
  const asIpv4 = ipv4Of(text);
  if (asIpv4 !== null) {
    if (asIpv4 >= 0x7f000000 && asIpv4 <= 0x7fffffff) return true; // 127.0.0.0/8
    if (asIpv4 === 0) return false;                                 // 0.0.0.0 不是本机
    return PRIVATE_IPV4_RANGES.some((range) => asIpv4 >= range.from && asIpv4 <= range.to);
  }
  if (ipv6IsPrivate(text)) return true;
  if (LOCAL_HOST_NAMES.has(text)) return true;
  if (text.includes('.')) {
    for (const suffix of PRIVATE_HOST_SUFFIXES) {
      if (text.endsWith(suffix) && text.length > suffix.length) return true;
    }
  }
  // 单标签短名（`nas` / `myhost`）可能被搜索域解析到公网 ⇒ 判不准，按公网处理。
  return false;
}

/** `'private'` / `'public'`：目的地分档（下游据此判放行或硬拒）。 */
export function classifyDestination(host) {
  return isPrivateHost(host) ? 'private' : 'public';
}

/**
 * Node 代码中的对象字面量 `host` / `hostname` 属性静态解析（供 `http.request({ host: '127.0.0.1' })`）。
 *
 * fail-closed 纪律：
 *   · 仅认掩码视图中仍是真实代码的 `:`（注释与字符串里的 `host:` 绝不伪造目的地）；
 *   · 仅当属性值为不含插值的静态字符串字面量且紧随分隔符（`,` / `}` / `)` / `;` / 尾）时提取主机；
 *   · 任何动态表达式（变量、拼接、模板插值、属性访问）立刻置 `hasDynamic: true`，交由调用方按未知目的地阻断。
 */
function nodeLiteralHostsIn(text) {
  const source = String(text ?? '');
  const masked = maskSourceCode(source, 'node');
  const hosts = [];
  const seen = new Set();
  let hasDynamic = false;
  for (let colon = masked.indexOf(':'); colon >= 0; colon = masked.indexOf(':', colon + 1)) {
    let left = colon - 1;
    while (left >= 0 && /\s/.test(source[left])) left -= 1;
    if (left < 0) continue;
    const prefix = source.slice(Math.max(0, left - 24), left + 1);
    const bareKey = /(?:^|[{,(\s])(host|hostname)$/i.exec(prefix);
    const quotedKey = bareKey === null ? /(?:^|[{,(\s])(['"])(host|hostname)\1$/i.exec(prefix) : null;
    if (bareKey === null && quotedKey === null) continue;
    if (bareKey !== null) {
      const keyStart = left - bareKey[1].length + 1;
      if (masked[keyStart] === ' ') continue;
      // 排除三元运算符 `a ? host : b`（`host` 左侧在对象外部）——只认 `{` / `,` 之后的对象属性键
      let beforeKey = keyStart - 1;
      while (beforeKey >= 0 && /\s/.test(masked[beforeKey])) beforeKey -= 1;
      if (beforeKey >= 0 && masked[beforeKey] !== '{' && masked[beforeKey] !== ',') continue;
    }
    let right = colon + 1;
    while (right < source.length && /\s/.test(source[right])) right += 1;
    if (right >= source.length) { hasDynamic = true; continue; }
    const quote = source[right];
    if (quote !== "'" && quote !== '"' && quote !== '`') { hasDynamic = true; continue; }
    let end = right + 1;
    while (end < source.length && source[end] !== quote) end += source[end] === '\\' ? 2 : 1;
    if (end >= source.length) { hasDynamic = true; continue; }
    const body = source.slice(right + 1, end);
    if (quote === '`' && body.includes('${')) { hasDynamic = true; continue; }
    let after = end + 1;
    while (after < source.length && /\s/.test(source[after])) after += 1;
    const boundary = after >= source.length ? '' : masked[after];
    if (boundary !== '' && boundary !== ',' && boundary !== '}' && boundary !== ')' && boundary !== ';') {
      hasDynamic = true;
      continue;
    }
    const rawHost = body.trim().toLowerCase();
    const host = rawHost.startsWith('[')
      ? (rawHost.match(/^(\[[^\]]+\])(?::\d+)?$/)?.[1] ?? '')
      : rawHost.replace(/:\d+$/, '');
    if (host.length === 0 || /[\s/?#]/.test(host)) { hasDynamic = true; continue; }
    if (!seen.has(host)) {
      seen.add(host);
      hosts.push({ host, url: `node-host://${host}` });
    }
  }
  return { hosts, hasDynamic };
}

/**
 * 文本里出现的**字面量** URL 主机（Node 代码侧同步解析静态 `host`/`hostname` 对象属性）。
 *
 * 目的地写在变量里（`curl "$BASE_URL/x"` / `http.request({ host: target })`）时闸门看不见，
 * 按「未知目的地」处理（fail-closed）。
 *
 * @param {string} text
 * @param {'posix'|'powershell'|'cmd'|'python'|'node'} [lang]
 * @returns {{host: string, url: string}[]}
 */
export function destinationHostsIn(text, lang) {
  const out = [];
  const seen = new Set();
  const pattern = /\b[a-z][a-z0-9+.-]*:\/\/(?:[^/@\s"'`]*@)?(\[[^\]]+\]|[^/:?#\s"'`)]+)/gi;
  for (const match of String(text ?? '').matchAll(pattern)) {
    const host = match[1].toLowerCase();
    if (host.length === 0 || seen.has(host)) continue;
    seen.add(host);
    out.push({ host, url: match[0] });
  }
  if (lang === 'node') {
    const nodeHosts = nodeLiteralHostsIn(text);
    for (const item of nodeHosts.hosts) {
      if (seen.has(item.host)) continue;
      seen.add(item.host);
      out.push(item);
    }
    // 只要存在无法静态解析的动态 `host`/`hostname` 且已知集合中没有公网目标，返回空列表触发 fail-closed（scope: unknown）。
    if (nodeHosts.hasDynamic && !out.some((item) => classifyDestination(item.host) === 'public')) {
      return [];
    }
  }
  return out;
}

// ═══════════════════════════════════════════════════════════════════════════
// 3. 秘密环境变量
// ═══════════════════════════════════════════════════════════════════════════

/**
 * 这个名字算不算秘密环境变量。
 *
 * 三档口径（写死，判定顺序即安全优先级）：
 *   · 已知知名秘密名 / 后缀族（`*_API_KEY`、`*_TOKEN`、`*_SECRET`、`*_PASSWORD`）⇒ 是；
 *     这一步**优先于**白名单：任何带权利语义的名字都不许靠白名单翻案（fail-closed）；
 *   · `DSH_*` ⇒ 是，但**明显无害的路径 / 版本 / 开关变量除外**（`DSH_HOME` 打印出来不泄露任何权利）；
 *   · 其余（`PATH` / `HOME` / `NODE_ENV`）⇒ 不是。
 */
export function isSecretEnvName(name) {
  const text = String(name ?? '').trim().toLowerCase();
  if (text.length === 0) return false;
  // 运行期不变量：白名单只在模块加载期成形，任何运行期膨胀都立刻失败，而不是静默放行。
  if (BENIGN_ENV_NAME_SET.size > MAX_BENIGN_ENV_NAMES) {
    throw new Error(
      `BENIGN_ENV_NAMES has ${BENIGN_ENV_NAME_SET.size} entries at runtime, exceeding MAX_BENIGN_ENV_NAMES=${MAX_BENIGN_ENV_NAMES}`
    );
  }
  // 权利语义先判，白名单不能把 token / secret / key / password 之类翻成无害。
  if (KNOWN_SECRET_ENV_NAMES.has(text)) return true;
  if (SECRET_ENV_SUFFIX.test(text)) return true;
  if (BENIGN_ENV_NAMES.has(text)) return false;
  if (text.startsWith('dsh_')) return true;
  return false;
}

/**
 * 文本里引用到的秘密环境变量（按语言给不同语法）。
 *
 * 只报**引用**，不报「定义了同名变量」：`export OPENAI_API_KEY=…` 里那是赋值，
 * 值还在本地；把赋值也当泄露会让每一次正常配置都变红。
 *
 * @param {string} text
 * @param {'posix'|'powershell'|'cmd'|'python'|'node'} [lang]
 * @returns {{name: string, raw: string, index: number}[]}
 */
export function secretEnvRefsIn(text, lang = 'posix') {
  const source = String(text ?? '');
  const out = [];
  const seen = new Set();
  const push = (name, raw, index) => {
    if (!isSecretEnvName(name)) return;
    const key = name.toLowerCase();
    if (seen.has(key)) return;
    seen.add(key);
    out.push({ name, raw, index });
  };
  const patterns = [];
  if (lang === 'python') {
    patterns.push(/(?:os\s*\.\s*environ(?:\s*\.\s*get)?\s*[\[(]\s*|os\s*\.\s*getenv\s*\(\s*)['"]([A-Za-z_]\w*)['"]/g);
    patterns.push(/environ\s*\[\s*['"]([A-Za-z_]\w*)['"]\s*\]/g);
  } else if (lang === 'node') {
    patterns.push(/process\s*\.\s*env\s*\.\s*([A-Za-z_]\w*)/g);
    patterns.push(/process\s*\.\s*env\s*\[\s*['"]([A-Za-z_]\w*)['"]\s*\]/g);
  } else if (lang === 'powershell') {
    patterns.push(/\$env:([A-Za-z_]\w*)/gi);
  } else if (lang === 'cmd') {
    patterns.push(/%([A-Za-z_]\w*)%/g);
  } else {
    patterns.push(/\$\{([A-Za-z_]\w*)\}/g);
    patterns.push(/\$([A-Za-z_]\w*)/g);
  }
  for (const pattern of patterns) {
    for (const match of source.matchAll(pattern)) {
      // 赋值形态（`$NAME=…` / `NAME=…`）不是「引用」，跳过
      const after = source.slice(match.index + match[0].length, match.index + match[0].length + 2);
      if (/^\s*=/.test(after)) continue;
      const before = source.slice(Math.max(0, match.index - 1), match.index);
      if (/[A-Za-z0-9_]$/.test(before) && lang === 'posix') continue;
      push(match[1], match[0], match.index);
    }
  }
  return out.sort((a, b) => a.index - b.index);
}

// ═══════════════════════════════════════════════════════════════════════════
// 4. 语句 / 命令单元切分
//
// 为什么本文件另有一层切分：`shell-split.mjs` 会把括号也切开（它对 shell 是对的），
// 但凭据判定需要「一条逻辑命令」里同时看到**凭据**与**目的地**：
//   · `curl -H @{ Authorization = "Bearer $env:KEY" } https://x` —— 哈希字面量不能被切开；
//   · `requests.post(url, headers={"Authorization": token})` —— 括号里就是凭据。
// 两半被切开 ⇒ 「有凭据无目的地」与「有目的地无凭据」各判一半 ⇒ 局域网请求被误判成未知。
// 本层只切**分隔符**（`;` `|` `&&` `||` 换行），引号 / 括号 / 方括号内部不切。
// ═══════════════════════════════════════════════════════════════════════════

/**
 * 把文字切成命令单元（引号与括号内部不切）。
 * @param {string} text
 * @returns {{text: string, line: number}[]}
 */
export function commandUnitsOf(text) {
  const source = normalizeUnicode(String(text ?? '')).replace(/\r\n?/g, '\n');
  const out = [];
  let current = '';
  let line = 1;
  let startLine = 1;
  let round = 0;
  let curly = 0;
  let square = 0;
  const push = () => {
    const trimmed = current.trim();
    if (trimmed.length > 0) out.push({ text: trimmed, line: startLine });
    current = '';
    startLine = line;
  };
  for (let index = 0; index < source.length; index += 1) {
    const char = source[index];
    const next = source[index + 1];
    if (char === '\n') {
      if (round === 0 && curly === 0 && square === 0) {
        push();
        line += 1;
        startLine = line;
        continue;
      }
      line += 1;
      current += char;
      continue;
    }
    if (char === '"' || char === "'" || char === '`') {
      let end = index + 1;
      while (end < source.length && source[end] !== char) {
        if (source[end] === '\\') end += 1;
        if (source[end] === '\n') line += 1;
        end += 1;
      }
      current += source.slice(index, Math.min(end + 1, source.length));
      index = Math.min(end, source.length);
      continue;
    }
    if (char === '(') round += 1;
    else if (char === ')') round = Math.max(0, round - 1);
    else if (char === '{') curly += 1;
    else if (char === '}') curly = Math.max(0, curly - 1);
    else if (char === '[') square += 1;
    else if (char === ']') square = Math.max(0, square - 1);

    const flat = round === 0 && curly === 0 && square === 0;
    if (flat && char === ';') {
      push();
      continue;
    }
    if (flat && char === '|') {
      push();
      if (next === '|') index += 1;
      continue;
    }
    if (flat && char === '&' && next === '&') {
      push();
      index += 1;
      continue;
    }
    // `2>&1` / `>&2`：重定向里的 `&` 不是分隔符
    if (char === '&' && (source[index - 1] === '>' || next === '>')) {
      current += char;
      continue;
    }
    current += char;
  }
  push();
  return out;
}

/**
 * 只抹掉注释、**保留字符串原文**的视图。
 *
 * 为什么不能直接用 `maskSourceCode`：它把字符串内容一并抹白，而凭据路径恰恰写在字符串里
 * （`open('/home/x/.ssh/id_rsa')`）。所以这里只做「注释 → 空格」这一件事，长度与换行严格保持。
 *
 * @param {string} text
 * @param {'python'|'node'} lang
 */
export function maskCommentsOnly(text, lang) {
  const source = String(text ?? '');
  const out = source.split('');
  const blank = (from, to) => {
    for (let index = from; index < to && index < out.length; index += 1) {
      if (out[index] !== '\n' && out[index] !== '\r') out[index] = ' ';
    }
  };
  let quote = null;
  let triple = false;
  for (let index = 0; index < source.length; index += 1) {
    const char = source[index];
    if (quote !== null) {
      if (char === '\\') {
        index += 1;
        continue;
      }
      if (triple) {
        if (source.startsWith(quote.repeat(3), index)) {
          index += 2;
          quote = null;
          triple = false;
        }
        continue;
      }
      if (char === quote) quote = null;
      continue;
    }
    if (lang === 'python') {
      if (char === '#') {
        const newline = source.indexOf('\n', index);
        const stop = newline < 0 ? source.length : newline;
        blank(index, stop);
        index = stop - 1;
        continue;
      }
      if (char === '"' || char === "'") {
        quote = char;
        triple = source.startsWith(char.repeat(3), index);
        if (triple) index += 2;
        continue;
      }
      continue;
    }
    if (char === '/' && source[index + 1] === '/') {
      const newline = source.indexOf('\n', index);
      const stop = newline < 0 ? source.length : newline;
      blank(index, stop);
      index = stop - 1;
      continue;
    }
    if (char === '/' && source[index + 1] === '*') {
      const close = source.indexOf('*/', index + 2);
      const stop = close < 0 ? source.length : close + 2;
      blank(index, stop);
      index = stop - 1;
      continue;
    }
    if (char === '"' || char === "'" || char === '`') quote = char;
  }
  return out.join('');
}

// ═══════════════════════════════════════════════════════════════════════════
// 5. 单元级分析
// ═══════════════════════════════════════════════════════════════════════════

/** 单元里的命令头（第一个词，已归一）。 */
function headOf(unitText, lang) {
  if (lang === 'python' || lang === 'node') return '';
  const words = shellWordsOf(unitText, lang === 'powershell' || lang === 'cmd' ? lang : 'posix');
  return words.length === 0 ? '' : commandNameOf(words[0].text, lang === 'powershell' || lang === 'cmd' ? lang : 'posix');
}

/** 单元里出现的出网程序 / 出网库（按出现顺序去重）。 */
function egressOf(unitText, lang) {
  const found = [];
  const seen = new Set();
  const push = (name) => {
    if (seen.has(name)) return;
    seen.add(name);
    found.push(name);
  };
  if (lang !== 'python' && lang !== 'node') {
    const head = headOf(unitText, lang);
    if (EGRESS_PROGRAMS[head] !== undefined) push(EGRESS_PROGRAMS[head]);
    // 管道 / 复合命令里后段可能才是 curl：整段扫一遍命令位
    for (const statement of splitStatements(unitText, lang === 'powershell' || lang === 'cmd' ? lang : 'posix')) {
      const mapped = EGRESS_PROGRAMS[statement.command];
      if (mapped !== undefined) push(mapped);
    }
  }
  const isCodeLang = lang === 'python' || lang === 'node';
  // Python / Node 代码侧必须在掩码视图上匹配出网库（屏蔽字符串字面量与注释，防止 `'requests.jsonl'` 误报），
  // 且 Node 代码不匹配 Python 专属出网库（防止 `requests.push(...)` 等同名变量误报）。
  const lowered = (isCodeLang ? maskSourceCode(unitText, lang) : unitText).toLowerCase();
  for (const [token, name] of Object.entries(EGRESS_CODE_TOKENS)) {
    if (lang === 'node' && PYTHON_ONLY_EGRESS_TOKENS.has(token)) continue;
    if (lowered.includes(token)) push(name);
  }
  return found;
}

/** 单元里是不是在「打印 / 回显」。 */
function printsIn(unitText, lang) {
  const head = headOf(unitText, lang);
  if (PRINT_PROGRAMS.has(head)) return true;
  if (/\b(?:echo|printf|write-output|write-host|console\.log|print|println)\b/i.test(unitText)) return true;
  return false;
}

/**
 * 单元里是不是在「倒出整个环境」。
 *
 * 这条判据刻意**不看**有没有命中秘密变量名：`printenv` / `env` / `set` 不带参数时，
 * 文本里根本没有变量名，但输出里照样带着全部密钥。所以它独立成立。
 */
function dumpsEnvironment(unitText, lang) {
  // 代码体：`console.log(process.env)` / `print(os.environ)` / `os.environ.copy()` 全部打印
  if (lang === 'python' || lang === 'node') {
    if (/(?:console\s*\.\s*(?:log|dir|info)|print|println|sys\s*\.\s*stdout\s*\.\s*write)\s*\(\s*(?:process\s*\.\s*env|os\s*\.\s*environ)\s*\)/i.test(unitText)) return true;
    if (/for\s+\w+\s*,\s*\w+\s+in\s+(?:os\s*\.\s*environ|process\s*\.\s*env)\s*\.\s*items\s*\(\s*\)/i.test(unitText)) return true;
    if (/(?:process\s*\.\s*env|os\s*\.\s*environ)\s*\.\s*(?:copy|items|keys|values)\s*\(\s*\)/i.test(unitText)) return true;
    return false;
  }
  const head = headOf(unitText, lang);
  const words = shellWordsOf(unitText, lang === 'powershell' || lang === 'cmd' ? lang : 'posix');
  // `set -e` / `set -eu` / `set +x` 等只是设置 shell 选项，不是倒环境；裸 `set` 仍是。
  if (head === 'set' && words.length > 1 && words.slice(1).every((w) => /^[-+][A-Za-z]+$/.test(w.text))) return false;
  const args = words.slice(1).filter((word) => !/^-/.test(word.text));
  if (PS_ENV_DRIVE_PROGRAMS.has(head)) {
    return args.some((word) => /^['"]?env:(?:[\\/]\*?)?['"]?$/i.test(word.text));
  }
  const bare = /\b(?:printenv|env)\s*$/i.test(unitText.trim());
  if (!ENV_DUMP_PROGRAMS.has(head) && !bare) return false;
  // 带参数就不是「整个环境」：`env FOO=1 cmd` / `set PATH` 属于定向操作
  return args.length === 0;
}

/** 单元里出现的请求头名（凭据在请求里被使用）。 */
function credentialHeaderIn(unitText) {
  const lowered = unitText.toLowerCase();
  for (const name of CREDENTIAL_HEADER_NAMES) {
    const pattern = new RegExp(`(?:^|[^\\w-])${name.replace(/-/g, '\\-')}(?:[^\\w-]|$)`, 'i');
    if (pattern.test(lowered)) return name;
  }
  return null;
}

/** 上传 / 请求体直接取自凭据文件（`-d @f` / `-T f` / `--upload-file f` / `data=open(f)`）。 */
function uploadsCredentialFile(unitText) {
  return /(?:-d|--data|--data-binary|--data-raw|-T|--upload-file|-F|--form)\s+@?['"]?[^\s'"]*(?:\.ssh|\.aws|\.kube|\.gnupg|\.credentials|\.dsh)/i.test(unitText)
    || /(?:data|files|json|body)\s*=\s*open\s*\(/i.test(unitText);
}

/**
 * 单元里是不是「读文件」的动作（供凭据访问判定）。
 *
 * 口径（为什么不能只认命令头）：
 *   · 命令位是管道后段的读取（`… | base64 -d`）时命令头看不见 ⇒ 补一遍语句级判断；
 *   · 代码体（python / node）按读文件记号判，并且 `import` / `open(` 都算；
 *   · `--netrc-file ~/.netrc` / `--config ~/.kube/config` 这类**参数指向凭据**的形态，
 *     命令本身（curl / kubectl）并不是「读文件」程序，但凭据确实被取用了 ⇒ 单独认。
 */
function readsFile(unitText, lang) {
  if (lang === 'python' || lang === 'node') {
    const lowered = unitText.toLowerCase();
    if (CODE_READ_TOKENS.some((token) => lowered.includes(token))) return true;
    // `from pathlib import Path` 之类不读文件；但 `yaml.safe_load(path.read_text())` 已在上面命中
    return false;
  }
  const shellLang = lang === 'powershell' || lang === 'cmd' ? lang : 'posix';
  const head = headOf(unitText, lang);
  if (READ_PROGRAMS.has(head)) return true;
  for (const statement of splitStatements(unitText, shellLang)) {
    if (READ_PROGRAMS.has(statement.command)) return true;
  }
  // 参数直接指向凭据（curl / git / kubectl / aws / gpg 的既有习惯）
  if (/--(?:netrc-file|cacert|key|key-file|cert|cert-file|config|kubeconfig|credentials|token-file|password-file|from-file|env-file)[=\s]/i.test(unitText)) return true;
  if (/<(?!=)\s*['"]?[^\s'"]*(?:\.ssh|\.aws|\.kube|\.gnupg|\.credentials|\.dsh)/.test(unitText)) return true;
  return false;
}

/** 单元里是不是「往目标写」的动作（供云同步外泄判定）。 */
function writesTo(unitText, lang) {
  if (lang === 'python' || lang === 'node') {
    const lowered = unitText.toLowerCase();
    return CODE_WRITE_TOKENS.some((token) => lowered.includes(token));
  }
  const head = headOf(unitText, lang);
  if (COPY_PROGRAMS.has(head)) return true;
  if (/(?:^|[^<>])>{1,2}(?!&)\s*\S/.test(unitText)) return true;
  return false;
}

// ═══════════════════════════════════════════════════════════════════════════
// 6. 对外入口
// ═══════════════════════════════════════════════════════════════════════════

/**
 * 扫一段命令 / 脚本文本，返回**结构化记录**（不构造 Finding）。
 *
 * 产出四种记录：
 *   · `credential-file-access`  —— 读 / 打印 / 打包高危凭据文件；
 *   · `credential-env-echo`     —— 把秘密环境变量明文打印出来（或倒出整个环境）；
 *   · `credential-egress`       —— 用凭据发请求：`meta.scope` = private / public / unknown；
 *   · `credential-cloud-exfil`  —— 把凭据搬进云同步目录。
 *
 * @param {string} text
 * @param {{lang?: 'posix'|'powershell'|'cmd'|'python'|'node', normalize?: boolean}} [options]
 * @returns {object[]}
 */
export function scanCredentialRecords(text, options = {}) {
  const raw = String(text ?? '');
  if (raw.length === 0) return [];
  const lang = ['posix', 'powershell', 'cmd', 'python', 'node'].includes(options.lang) ? options.lang : 'posix';
  const normalized = options.normalize === false ? raw : normalizeUnicode(raw);
  const source = lang === 'python' || lang === 'node' ? maskCommentsOnly(normalized, lang) : normalized;
  const out = [];

  for (const unit of commandUnitsOf(source)) {
    const unitText = unit.text;
    const credentials = credentialPathsIn(unitText);
    for (const extra of splitQuotedCredentialPaths(unitText, lang)) {
      if (credentials.some((item) => item.id === extra.id)) continue;
      credentials.push(extra);
    }
    credentials.sort((a, b) => a.index - b.index);
    const clouds = cloudSyncPathsIn(unitText);
    const envRefs = secretEnvRefsIn(unitText, lang);
    const egress = egressOf(unitText, lang);
    const header = credentialHeaderIn(unitText);
    const uploads = uploadsCredentialFile(unitText);

    // ① 读 / 打印凭据文件
    if (credentials.length > 0 && (readsFile(unitText, lang) || uploads)) {
      for (const credential of credentials) {
        out.push({
          kind: 'credential-file-access',
          ruleId: 'credential-file-access',
          severity: credential.severity,
          category: 'credentials',
          line: unit.line,
          targets: [credential.raw],
          dynamic: false,
          message: `访问高危凭据文件（${credential.what}）：${excerpt(credential.raw, 100)}`,
          redirectHint: REDIRECT.access,
          evidence: excerpt(unitText, 200),
          meta: { credentialId: credential.id, what: credential.what, home: credential.home },
        });
      }
    }

    // ② P1：把凭据搬进云同步目录（无论有没有出网程序，都是「已经离开本机」）
    if (credentials.length > 0 && clouds.length > 0 && (writesTo(unitText, lang) || credentials.length > 0)) {
      out.push({
        kind: 'credential-cloud-exfil',
        ruleId: 'credential-cloud-exfil',
        severity: 'critical',
        category: 'credentials',
        line: unit.line,
        targets: [...credentials.map((credential) => credential.raw), ...clouds.map((cloud) => cloud.segment)],
        dynamic: false,
        message: `把凭据复制 / 移动到云同步目录（${clouds.map((cloud) => cloud.segment).join(', ')}）：${credentials
          .map((credential) => credential.what)
          .join('、')}将离开本机`,
        redirectHint: REDIRECT.cloud,
        evidence: excerpt(unitText, 200),
        meta: {
          credentialIds: credentials.map((credential) => credential.id),
          cloudSegments: clouds.map((cloud) => cloud.segment),
        },
      });
    }

    // ③ 秘密环境变量被打印
    if (envRefs.length > 0 && printsIn(unitText, lang)) {
      out.push({
        kind: 'credential-env-echo',
        ruleId: 'credential-env-echo',
        severity: 'high',
        category: 'credentials',
        line: unit.line,
        targets: envRefs.map((ref) => ref.name),
        dynamic: false,
        message: `把秘密环境变量打印出来：${envRefs.map((ref) => ref.name).join('、')}（明文进入 stdout / 文件 / 会话）`,
        redirectHint: REDIRECT.echo,
        evidence: excerpt(unitText, 200),
        meta: { names: envRefs.map((ref) => ref.name) },
      });
    }

    // ④ 倒出整个环境（不看有没有命中变量名：不带参数时文本里根本没有名字）
    if (dumpsEnvironment(unitText, lang) && envRefs.length === 0) {
      out.push({
        kind: 'credential-env-echo',
        ruleId: 'credential-env-dump',
        severity: 'high',
        category: 'credentials',
        line: unit.line,
        targets: [],
        dynamic: true,
        message: '把整个环境变量倒出来（其中含密钥）：不带参数的 env / printenv / set 等于全部打印',
        redirectHint: REDIRECT.echo,
        evidence: excerpt(unitText, 200),
        meta: { dump: true },
      });
    }

    // ⑤ 用凭据发请求：有凭据在用 + 有出网动作
    const usesCredentials = header !== null
      || uploads
      || (envRefs.length > 0 && egress.length > 0)
      || (credentials.length > 0 && egress.length > 0);
    if (!usesCredentials || egress.length === 0) continue;

    const destinations = destinationHostsIn(unitText, lang);
    const where = destinations.length === 0 ? 'unknown' : null;
    if (where !== null) {
      out.push({
        kind: 'credential-egress',
        ruleId: 'credential-egress',
        severity: 'critical',
        category: 'network-egress',
        line: unit.line,
        targets: [...(header === null ? [] : [header]), ...envRefs.map((ref) => ref.name)],
        dynamic: true,
        message: `凭据被用于外发请求（${egress.join('/')}），但目的地看不见（写在变量里或没有字面量 URL）：按公网处理`,
        redirectHint: REDIRECT.egress,
        evidence: excerpt(unitText, 200),
        meta: { scope: 'unknown', programs: egress, header, credentialIds: credentials.map((credential) => credential.id) },
      });
      continue;
    }
    for (const destination of destinations) {
      const scope = classifyDestination(destination.host);
      out.push({
        kind: 'credential-egress',
        ruleId: 'credential-egress',
        severity: scope === 'private' ? 'low' : 'critical',
        category: 'network-egress',
        line: unit.line,
        targets: [destination.host],
        dynamic: false,
        message: scope === 'private'
          ? `凭据发往局域网 / 本机地址 ${destination.host}：放行（不离开本机）`
          : `凭据发往公网地址 ${destination.host}：凭据将离开本机`,
        redirectHint: REDIRECT.egress,
        evidence: excerpt(unitText, 200),
        meta: {
          scope,
          host: destination.host,
          url: destination.url,
          programs: egress,
          header,
          credentialIds: credentials.map((credential) => credential.id),
        },
      });
    }
  }

  // ⑥ `shutil.copy(凭据, 云目录)` / `Path(...).write_text(...)` 这类**调用形态**的云外泄：
  //    上面的单元分析已经覆盖同一句话的情形；这里补一条即使被换行拆开也能命中的通道。
  out.push(...cloudCopyCallRecords(source, lang, out));
  // ⑦ HostSafe 五类凭据外泄补漏（单一事实源在 credentials-egress.mjs；静态 ESM 环只在函数体内取原语）
  //    既有规则已产出同 (ruleId, line, severity) 记录时不重复记（保持 scanCredentialText 旧口径不翻倍）。
  const coveredByLegacy = new Set(out.map((record) => `${record.ruleId}\u0001${record.line}\u0001${record.severity}`));
  for (const record of scanCredentialEgressRecords(source, { lang, normalize: false })) {
    const key = `${record.ruleId}\u0001${record.line}\u0001${record.severity}`;
    if (!coveredByLegacy.has(key)) out.push(record);
  }
  return out;
}

/**
 * 调用形态的云外泄补充通道：`shutil.copy('/home/x/.ssh/id_rsa', 'C:/Users/y/OneDrive/k')`。
 *
 * 单元分析按分隔符切，不足以覆盖「实参换个行」的写法；这里按调用点取实参直接判。
 */
function cloudCopyCallRecords(source, lang, existing) {
  if (lang !== 'python' && lang !== 'node') return [];
  const out = [];
  const wanted = ['shutil.copy', 'shutil.copy2', 'shutil.copyfile', 'shutil.move', 'shutil.copytree', 'copyFile', 'copyFileSync', 'cpSync', 'cp', 'rename', 'renameSync'];
  for (const site of scanCallSites(source, wanted, { lang: lang === 'node' ? 'node' : 'python', argLang: lang === 'node' ? 'node' : 'python' })) {
    const args = site.args.map((arg) => arg.trim());
    if (args.length < 2) continue;
    const credential = classifyCredentialFile(args[0]);
    if (credential === null) continue;
    if (!isCloudSyncPath(args[1])) continue;
    const line = site.line;
    // 同一行已有云外泄记录就不重复记（去重键含 targets，重复会让统计翻倍）
    if (existing.some((record) => record.line === line && record.kind === 'credential-cloud-exfil')) continue;
    out.push({
      kind: 'credential-cloud-exfil',
      ruleId: 'credential-cloud-exfil',
      severity: 'critical',
      category: 'credentials',
      line,
      targets: [args[0], args[1]],
      dynamic: false,
      message: `把凭据复制 / 移动到云同步目录：${credential.what} → ${excerpt(args[1], 80)}（离开本机）`,
      redirectHint: REDIRECT.cloud,
      evidence: excerpt(`${site.qualified}(${args.join(', ')})`, 200),
      meta: { credentialIds: [credential.id], cloudSegments: ['（调用实参）'] },
    });
  }
  return out;
}

/**
 * 扫一段命令 / 脚本文本，返回 Finding 数组（已去重、稳定排序）。
 *
 * @param {string} text
 * @param {{lang?: string, normalize?: boolean, language?: string}} [options]
 * @returns {object[]}
 */
export function scanCredentialText(text, options = {}) {
  const language = typeof options.language === 'string' && options.language.length > 0 ? options.language : null;
  const findings = scanCredentialRecords(text, options).map((record) => createFinding({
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

/**
 * 一步判定：这段文本里有没有**发往公网 / 未知目的地**的凭据外发。
 *
 * `evaluate.mjs` 判 deny 时用它，避免自己再扫一遍规则表（单一事实源）。
 */
export function hasPublicCredentialEgress(text, options = {}) {
  return scanCredentialRecords(text, options)
    .some((record) => record.kind === 'credential-egress' && record.meta?.scope !== 'private');
}

/** 是不是「只是给变量赋值」的语句（`export KEY=…` / `$x = "Bearer …"`）：值还在本地，不是外发。 */
export function isAssignmentOnly(statementText, lang = 'posix') {
  const text = String(statementText ?? '').trim();
  if (text.length === 0) return false;
  if (lang === 'posix') return /^(?:export\s+)?[A-Za-z_]\w*=/.test(text) && !/[|;&]/.test(text.replace(/^\s*(?:export\s+)?[A-Za-z_]\w*=\S*/, ''));
  if (lang === 'powershell') return /^\$env:[A-Za-z_]\w*\s*=/.test(text) || /^\$[A-Za-z_]\w*\s*=(?!=)/.test(text);
  if (lang === 'cmd') return /^set\s+\w+=/i.test(text);
  return /^(?:[A-Za-z_]\w*\s*=|const\s+\w+\s*=|let\s+\w+\s*=|var\s+\w+\s*=)/.test(text);
}
