// src/core/policy.mjs — 跨平台路径策略与链接逃逸检测（零第三方运行依赖）。
//
// 本文件是 Saving Your Ass 的**路径分类单一事实源**：fs-guard / vault（含 safe_delete 与
// restore(target_path?) 的反向写禁区校验）/ evaluate 只消费这里的纯函数与分类结果。
//
// 设计边界：
//   - 只依赖 node:* 内置模块；fs 通过 fsApi 注入，便于单测与下游替换实现。
//   - 不对目标做"是否存在/是否可写"的准入判断；那是调用方的职责。
//   - 永不因为一条链接读失败而抛错：无法确认一律按"可疑"处理（fail-safe）。

import { homedir, tmpdir } from 'node:os';
import { win32, posix } from 'node:path';
import { lstatSync, readlinkSync, readdirSync, realpathSync, statSync } from 'node:fs';
import { findSameRepoWorktreeRoot } from './worktree-root.mjs';

/** 分类档位（与下游消费端约定）。 */
export const ZONES = Object.freeze({
  DENY: 'deny',
  LINK: 'link',
  INBOUND: 'inbound',
  WORKSPACE: 'workspace',
  CACHE: 'cache',
  EXTERNAL: 'external',
});

/** 分类原因码（稳定字符串，便于测试与审计精确断言）。 */
export const REASONS = Object.freeze({
  INVALID_INPUT: 'invalid-input',
  FILESYSTEM_ROOT: 'filesystem-root',
  SYSTEM_DIRECTORY: 'system-directory',
  HOME_DIRECTORY: 'home-directory',
  PERSONAL_DIRECTORY: 'personal-directory',
  CLOUD_SYNC_DIRECTORY: 'cloud-sync-directory',
  DSH_CORE: 'dsh-core',
  SENSITIVE_DOT_DIRECTORY: 'sensitive-dot-directory',
  PROTECTED_ROOT: 'protected-root',
  LINK_IN_CHAIN: 'link-in-chain',
  INBOUND_LINK: 'inbound-link',
  RESTORE_IN_DENY: 'restore-in-deny',
  IN_WORKSPACE: 'in-workspace',
  REGENERABLE_CACHE: 'regenerable-cache',
  ALLOW_ROOT: 'allow-root',
  OUTSIDE_WORKSPACE: 'outside-workspace',
  DRIVE_RELATIVE_PATH: 'drive-relative-path',
  DEVICE_NAMESPACE: 'device-namespace',
  NTFS_ADS: 'ntfs-ads',
  UNCERTAIN_SHORT_NAME: 'uncertain-short-name',
  UNMAPPED_MSYS_PATH: 'unmapped-msys-path',
  SAME_REPO_WORKTREE: 'same-repo-worktree',
});

const WINDOWS_SYSTEM_NAMES = Object.freeze([
  'windows', 'program files', 'program files (x86)', 'programdata',
  'system volume information', '$recycle.bin', 'recovery', 'perflogs',
]);

const POSIX_SYSTEM_PREFIXES = Object.freeze([
  '/etc', '/usr', '/bin', '/sbin', '/lib', '/lib64', '/system', '/library',
  '/System', '/Library', '/boot', '/dev', '/proc', '/sys', '/var', '/opt',
]);

const PERSONAL_NAMES = Object.freeze([
  'desktop', 'documents', 'pictures', 'videos', 'music', 'downloads',
]);

const CLOUD_NAMES = Object.freeze([
  'onedrive', 'iclouddrive', 'dropbox', 'google drive', 'googledrive',
  'synology drive', 'onedrive - personal', 'onedrive - business',
]);

/**
 * 大小写敏感宿主的显式个人/云同步目录形态。
 *
 * 为什么必须有第二份清单：POSIX 家目录**区分大小写**，macOS/Linux 上的真实目录名是
 * `~/Documents`、`~/Desktop`、`~/OneDrive`，只保护小写形态会让这些目录落到"工作区外"而放行。
 * 两份清单语义不同（`PERSONAL_NAMES`/`CLOUD_NAMES` 是小写匹配键，本清单是磁盘上真实的大小写形态），
 * 故不合并；配对单测按固定基准锁住"每个名字恰好大小写两套形态、且不出现清单外名字"，防止清单漂移。
 */
const POSIX_CASE_VARIANTS = Object.freeze([
  'Desktop', 'Documents', 'Pictures', 'Videos', 'Music', 'Downloads',
  'OneDrive', 'iCloudDrive', 'Dropbox', 'GoogleDrive', 'Google Drive',
  'Synology Drive', 'OneDrive - Personal', 'OneDrive - Business',
]);

const DSH_CORE_NAMES = Object.freeze([
  'profiles', 'sessions', 'storages', 'tools', '.credentials.yaml',
  'guardian-vault', '.credentials', 'task-coordinator',
]);

const SENSITIVE_DOT_NAMES = Object.freeze(['.ssh', '.aws', '.kube', '.gnupg']);

const CACHE_NAMES = Object.freeze([
  'node_modules', 'dist', 'build', '.next', '__pycache__', '.pytest_cache',
  'target', 'var', 'tmp', 'temp', '.cache', '.turbo', '.nuxt', '.svelte-kit',
  'coverage', '.gradle', '.m2', 'venv', '.venv',
]);

const INBOUND_SKIP_NAME = /^(chrome|edge)-/i;

function pathApi(platform) {
  return platform === 'win32' ? win32 : posix;
}

function asString(value) {
  return typeof value === 'string' ? value : String(value ?? '');
}

const LOCAL_UNC_HOST = /^(localhost|127\.0\.0\.1|\[::1\])$/i;

/** Windows 设备命名空间前缀：`\\?\` / `\\.\`（也接受 MSYS 风格的 `/` 分隔写法，大小写无关）。 */
const DEVICE_NAMESPACE_PREFIX = /^[\\/]{2}[?.][\\/]/;

/**
 * 设备前缀之后**属于正常 DOS/UNC 命名空间**的尾巴：
 *   - `<Drive>:` （含 `C:\...` 与 `C:` 盘根；`C:foo` 这种驱动器相对歧义由 `isDriveRelativePath` 拒）
 *   - `UNC\<host>\<share>...`
 * 其余尾巴（`Volume{GUID}`、`GLOBALROOT`、`PhysicalDrive0`、`HarddiskVolume1`、`BootPartition`、`PIPE`、
 * `CON`、`NUL`、`COM1` 等设备名）都不是可安全归属到允许盘符的路径。
 */
const DOS_NAMESPACE_TAIL = /^(?:[A-Za-z]:|UNC[\\/][^\\/]+[\\/][^\\/]+)/i;

/**
 * 是否是 Windows **设备命名空间**路径（`\\?\Volume{...}`、`\\.\GLOBALROOT\...`、`\\.\PhysicalDrive0` 等）。
 *
 * 为什么必须单独判定：`normalizeWindowsVariants` 会剥掉 `\\?\` / `\\.\` 前 4 个字符，
 * 这对手写的长路径（`\\?\D:\long\path`）是必要的，但对设备路径会剥出
 * `Volume{GUID}\Windows\System32` 这类**看起来像相对路径**的串，再被 `api.resolve`
 * 拼到工作区下面，从而被误判进 `WORKSPACE` 放行。故设备形态一律 fail-closed。
 *
 * 大小写无关（`GLOBALROOT`/`globalroot`、`unc`/`UNC`、`volume{...}`）。
 *
 * @param {string} value 待判定的路径
 * @param {string} [platform] 平台（非 `win32` 恒 `false`）
 * @returns {boolean}
 */
export function isWindowsDeviceNamespacePath(value, platform = process.platform) {
  if (platform !== 'win32') return false;
  const text = asString(value).trim();
  if (!DEVICE_NAMESPACE_PREFIX.test(text)) return false;
  return !DOS_NAMESPACE_TAIL.test(text.slice(4));
}

/**
 * Windows 路径变体归一化（在 MSYS 翻译之前执行）：
 *   - `\\?\UNC\host\share\...` → `\\host\share\...`；`\\?\<Drive>:\...` / `\\.\<Drive>:\...` 剥前缀
 *   - **设备命名空间**（`\\?\Volume{...}`、`\\.\GLOBALROOT\...` 等）原样保留：剥前缀会造出伪相对路径，
 *     保留后由 `isWindowsDeviceNamespacePath` 判据拒绝（见 `classifyPath`）。
 *   - 本机行政共享（`localhost` / `127.0.0.1` / `[::1]`）`\\localhost\c$\...` → `C:\...`；
 *     **正斜杠写法同样归一**（`//localhost/c$/...`、`//?/UNC/localhost/c$/...`、`//./UNC/...`），
 *     否则这些形态不会被映射到本地盘符，系统目录/家目录保护全部落空。
 *   - 段尾随点/空格在 Windows 语义里会被自动剥掉，这里显式清理（`.`/`..` 保留）
 */
function normalizeWindowsVariants(text) {
  let out = text;
  const prefixed = out.match(/^[\\/]{2}[?.][\\/]([\s\S]*)$/);
  if (prefixed !== null) {
    const tail = prefixed[1];
    const unc = tail.match(/^UNC[\\/]([\s\S]*)$/i);
    if (unc !== null && DOS_NAMESPACE_TAIL.test(tail)) {
      out = `\\\\${unc[1]}`;
    } else if (DOS_NAMESPACE_TAIL.test(tail)) {
      out = tail;
    }
    // 其余形态（设备命名空间）保留原样，交由上层判据拒绝。
  }
  // 本机行政共享 → 本地盘符。分隔符必须**两种斜杠都认**：
  //   `\\localhost\c$\Windows`、`//localhost/c$/Windows`（前向斜杠），以及上面剥掉 `\\?\` / `\\.\`
  //   前缀后留下的混写形态 `\\localhost/c$/Windows`。只认反斜杠时这些串不会被映射到 `C:`，
  //   系统目录/家目录硬拒全部落空（被误判为不相关的 external）。
  // `[\s\S]` 而非 `.`：路径里出现换行时 `.*` 会匹配失败并退回未归一形态，同样造成绕过。
  const uncAdmin = out.match(/^[\\/]{2}([^\\/]+)[\\/]([A-Za-z])[$](?:[\\/]([\s\S]*))?$/);
  if (uncAdmin && LOCAL_UNC_HOST.test(uncAdmin[1])) {
    const rest = (uncAdmin[3] ?? '').replace(/\//g, '\\');
    out = `${uncAdmin[2].toUpperCase()}:\\${rest}`;
  }
  // 段尾随点/空格：Windows 会忽略它们，但不能动 `.` 与 `..` 这两个路径语义段。
  return out.split(/([\\/])/).map((part) => (part === '.' || part === '..' || part === '\\' || part === '/')
    ? part : part.replace(/[. ]+$/, '')).join('');
}

/**
 * 是否带 NTFS 备用数据流（ADS）：剥掉合法前缀与盘符冒号之后，路径里仍残留冒号。
 *
 * 为什么必须精确区分盘符冒号：`C:\work\a.txt` 的冒号是盘符语法；
 * `C:\work\a.txt:hidden` / `file.txt::$DATA` / `dir/sub:stream/x.txt` 的冒号却是 ADS，
 * 会让「写入 A、读取/执行 B」这类载荷藏在同一文件里，绕过扩展名与内容检查。
 *
 * 判据顺序（调用方必须先处理驱动器相对路径 `C:foo` 与设备命名空间）：
 *   ① `translateMsysPath` 剥 `\\?\C:\` / `\\?\UNC\host\share` / `\\.\C:\` 前缀、译 MSYS `/c/...`
 *      与本机行政共享 `\\localhost\c$\...`；
 *   ② 去掉开头的盘符冒号 `^[A-Za-z]:(?=[\\/]|$)`；
 *   ③ 剩余部分只要还有冒号，就是 ADS。
 *
 * @param {string} value 待判定的路径
 * @param {string} [platform] 平台（非 `win32` 恒 `false`，保持 POSIX 原有行为）
 * @returns {boolean}
 */
export function hasNtfsAlternateDataStream(value, platform = process.platform) {
  if (platform !== 'win32') return false;
  const text = translateMsysPath(asString(value).trim(), platform);
  return text.replace(/^[A-Za-z]:(?=[\\/]|$)/, '').includes(':');
}

/**
 * MSYS 盘根另两种方言的前缀折叠：`/cygdrive/c/...` 与 `//c/...` → `/c/...` 同形。
 * 只折前缀，盘符翻译仍唯一发生在 `translateMsysPath` 内（单一事实源）。
 * 不猜边界：`/cygdrive`（不带盘符，可能是 cygwin 安装根）、`//server/share`（UNC 主机名多字符）、
 * `//?/`、`//./`（设备路径）一律原样返回。非 win32 平台不调用本函数。
 */
function foldMsysDriveAlias(text) {
  const cygdrive = /^\/cygdrive\/([A-Za-z])(?=[\\/]|$)([\s\S]*)$/i.exec(text);
  if (cygdrive !== null) return `/${cygdrive[1]}${cygdrive[2]}`;
  const doubleSlash = /^\/\/([A-Za-z])(?=[\\/]|$)([\s\S]*)$/.exec(text);
  if (doubleSlash !== null) return `/${doubleSlash[1]}${doubleSlash[2]}`;
  return text;
}

/**
 * 不可映射的 MSYS/POSIX 绝对路径（仅 win32）：经 translateMsysPath 后仍归属不到盘符或 UNC 的
 * `/…` 形态（`/mnt/…`、`/proc/…`、`/tmp/…`、自定义挂载点、裸 `/cygdrive` 等），以及调用方已把
 * `/…` 归一成单个 `\` 开头的根相对残形（`\mnt\x`）。不猜挂载点、不用当前盘符硬拼，一律 fail-closed。
 * 普通 Windows 盘符/UNC/相对路径与 POSIX 平台不受影响。
 */
function isUnmappedMsysAbsolutePath(value, platform) {
  if (platform !== 'win32') return false;
  const text = asString(value).trim();
  if (text.length === 0 || text === '/') return false;
  const mapped = translateMsysPath(text, platform);
  if (/^[A-Za-z]:[\\/]/.test(mapped)) return false; // 盘符绝对路径
  if (/^\\\\[^\\/]/.test(mapped)) return false; // 原生反斜杠 UNC
  if (/^\/\/[^\\/]/.test(mapped)) return false; // 正斜杠 UNC（//server/share）
  if (text.startsWith('/')) return true; // 未归到盘符/UNC 的 POSIX 根形态
  return /^\\[^\\]/.test(mapped); // 单前导反斜杠根相对残形（无盘符归属）
}

/**
 * 自包含的 MSYS 盘根路径翻译：`/c/...` → `C:\...`，`/c` → `C:\`；
 * `/cygdrive/c/...` 与 `//c/...` 两种方言先经 foldMsysDriveAlias 折成 `/c/...` 同形再走同一翻译。
 * 同时处理 Windows 长路径/设备/本机行政共享 UNC 变体。其余形态原样返回。
 */
export function translateMsysPath(value, platform = process.platform) {
  const text = asString(value).trim();
  if (platform !== 'win32') return text;
  const normalized = foldMsysDriveAlias(normalizeWindowsVariants(text));
  const match = normalized.match(/^\/([A-Za-z])(?:[\\/]|$)(.*)$/);
  if (!match) return normalized;
  const drive = `${match[1].toUpperCase()}:`;
  const rest = match[2].replace(/\//g, '\\');
  return rest.length === 0 ? `${drive}\\` : `${drive}\\${rest.replace(/^\\+/, '')}`;
}

/** Windows 8.3 短名段（`PROGRA~1`、`USERS~1`）：匹配段中含 `~<数字>`。 */
export function hasShortName83(value, platform = process.platform) {
  if (platform !== 'win32') return false;
  return pathSegments(asString(value), platform).some((part) => /~[0-9]/i.test(part));
}

/**
 * 驱动器相对路径（`C:notes.txt`，冒号后无斜杠）：Windows 会按当前目录解释，语义歧义必须拒绝。
 */
export function isDriveRelativePath(value, platform = process.platform) {
  if (platform !== 'win32') return false;
  const text = asString(value).trim();
  return /^[A-Za-z]:(?!([\\/]|$))/.test(text);
}

/** 比较用规范形：MSYS 翻译 + path.resolve + 统一分隔符 + 去尾分隔符 + Windows 小写折叠。 */
export function normalizePath(value, { platform = process.platform } = {}) {
  const api = pathApi(platform);
  const translated = translateMsysPath(asString(value), platform);
  // UNC 的 `\\` 必须先保护成占位符，否则统一分隔符时会把它压成单 `/`，丢掉共享根语义。
  let out = api.resolve(translated).replace(/\\\\/g, '\u0000UNC\u0000').replace(/[\\/]+/g, '/').replace(/\u0000UNC\u0000/g, '//');
  if (out.length > 1 && !/^[A-Za-z]:\/$/.test(out)) out = out.replace(/\/+$/, '');
  if (platform === 'win32') out = out.toLowerCase();
  return out;
}

/** 保留磁盘原生分隔符的规范绝对路径（给 fs API 用，不折叠大小写）。 */
function nativeAbsolute(value, platform) {
  const api = pathApi(platform);
  return api.resolve(translateMsysPath(asString(value), platform));
}

/** realpath 抛错里"目标还不存在"这一类的错误码；其余（EACCES/EPERM 等）一律 fail-closed。 */
const MISSING_PATH_ERROR_CODES = Object.freeze(['ENOENT', 'ENOTDIR']);

/**
 * 取 8.3 短名展开用的 realpath 实现。
 * 约定：`fsApi.realpathNative` 显式为 `null`/`false` 表示**禁用展开**（负控/审计用）；
 * 注入函数则用它；未提供时默认用真实 `realpathSync.native`——CI 宿主（`C:\Users\RUNNER~1\...`）
 * 不会给 guardian 预置 fsApi，缺省不挂真实 realpath 就会把整批短名临时目录误判成不可核实。
 * @returns {((path: string) => string)|null}
 */
function pickShortNameRealpath(fsApi) {
  if (fsApi && Object.prototype.hasOwnProperty.call(fsApi, 'realpathNative')) {
    const injected = fsApi.realpathNative;
    if (injected === null || injected === false) return null;
    if (typeof injected === 'function') return injected;
    if (injected !== undefined) return null;
  }
  return typeof realpathSync?.native === 'function' ? realpathSync.native.bind(realpathSync) : null;
}

/**
 * 调一次 realpath，结果三态：成功（`ok`）/ 路径缺失（`missing`）/ 不可确认（两者皆 false）。
 * 永不抛错。缺失以外的错误（权限、IO）一律归入不可确认，由调用方 fail-closed。
 */
function callRealpath(fn, target) {
  try {
    const out = fn(target);
    if (typeof out !== 'string') return { ok: false, missing: false };
    const text = asString(out);
    return text.length > 0 ? { ok: true, value: text } : { ok: false, missing: false };
  } catch (error) {
    const code = error?.code;
    // 无 `.code` 的通用错误按"宿主给不出这个路径"处理，继续沿祖先找；找不到就 fail-closed。
    const missing = code === undefined || code === null || MISSING_PATH_ERROR_CODES.includes(code);
    return { ok: false, missing };
  }
}

/** 展开结果验收：必须非空，且展开后**不再含**短名段，否则视为解析无效（返回 null）。 */
function acceptExpandedName(value, platform) {
  if (typeof value !== 'string') return null;
  const text = asString(value).trim();
  if (text.length === 0) return null;
  if (hasShortName83(text, platform)) return null;
  return text;
}

/**
 * 尝试把 Windows 8.3 短名展开成长名；无法确认一律返回 null（调用方据此 fail-closed）。
 *
 * 两种命中方式：
 *   1. 目标已存在：直接 `realpath(目标)`；
 *   2. 目标尚未创建（含"待写入的新文件"）：沿最近的祖先目录逐级向上 `realpath(祖先)`，
 *      再把剩余尾部用 `win32.join` 拼回。祖先已不含短名 ⇒ 短名落在不存在的尾部，停止并返回 null。
 * 永不抛错。
 */
function tryExpandShortName(value, platform, fsApi) {
  if (platform !== 'win32' || !hasShortName83(value, platform)) return null;
  const realpath = pickShortNameRealpath(fsApi);
  if (realpath === null) return null;
  const abs = nativeAbsolute(value, platform);
  const direct = callRealpath(realpath, abs);
  if (direct.ok) return acceptExpandedName(direct.value, platform);
  if (!direct.missing) return null;
  let current = win32.dirname(abs);
  for (let hop = 0; hop < 64; hop += 1) {
    if (current === win32.dirname(current)) return null; // 已到盘符/UNC 根，没有可展开的祖先
    if (!hasShortName83(current, platform)) return null;
    const resolved = callRealpath(realpath, current);
    if (resolved.ok) {
      const tail = abs.slice(current.length).replace(/^[\\/]+/, '');
      const combined = tail.length === 0 ? resolved.value : win32.join(resolved.value, tail);
      return acceptExpandedName(combined, platform);
    }
    if (!resolved.missing) return null;
    current = win32.dirname(current);
  }
  return null;
}

/** 是否文件系统/盘符根（含 UNC 共享根）。 */
export function isFilesystemRoot(value, { platform = process.platform } = {}) {
  const key = normalizePath(value, { platform });
  if (platform === 'win32') return /^[a-z]:\/$/.test(key) || /^\/\/[^/]+\/[^/]+\/?$/.test(key);
  return key === '/';
}

/** child 是否严格位于 parent 之内（不含相等）。 */
export function isStrictlyInside(child, parent, { platform = process.platform } = {}) {
  const inner = normalizePath(child, { platform });
  let outer = normalizePath(parent, { platform });
  if (!outer.endsWith('/')) outer += '/';
  return inner !== outer.slice(0, -1) && inner.startsWith(outer);
}

/** target 是否等于 root 或是 root 的上级。 */
export function isSelfOrAncestor(target, root, { platform = process.platform } = {}) {
  const t = normalizePath(target, { platform });
  const r = normalizePath(root, { platform });
  if (t === r) return true;
  return r.startsWith(`${t.endsWith('/') ? t : `${t}/`}`);
}

/** 目标相对根的层数（自身 0；不在根内 -1）。 */
function relativeDepth(value, root, platform) {
  const inner = normalizePath(value, { platform });
  const outer = normalizePath(root, { platform });
  if (inner === outer) return 0;
  if (!inner.startsWith(`${outer}/`)) return -1;
  return inner.slice(outer.length + 1).split('/').filter(Boolean).length;
}

function pathSegments(value, platform) {
  return normalizePath(value, { platform }).split('/').filter(Boolean);
}

function lower(value) {
  return asString(value).toLowerCase();
}

function envList(env, keys) {
  const out = [];
  for (const key of keys) {
    const val = env?.[key];
    if (typeof val === 'string' && val.trim().length > 0) out.push(val.trim());
  }
  return out;
}

function uniquePaths(values, platform) {
  const seen = new Set();
  const out = [];
  for (const item of values) {
    if (typeof item !== 'string' || item.trim().length === 0) continue;
    const key = normalizePath(item, { platform });
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(nativeAbsolute(item, platform));
  }
  return out;
}

/** 系统目录硬拒根（不含盘符根，盘符根由 isFilesystemRoot 单判）。 */
export function defaultSystemRoots({ env = process.env, platform = process.platform, home = homedir() } = {}) {
  if (platform === 'win32') {
    const roots = [];
    const systemRoot = env.SystemRoot ?? env.windir;
    if (typeof systemRoot === 'string' && systemRoot.length > 0) {
      roots.push(systemRoot, pathApi(platform).join(systemRoot, 'System32'));
    }
    // 环境变量键名是权威来源（Program Files 等带空格/括号的目录名无法从键名机械推导）。
    for (const key of ['ProgramFiles', 'ProgramFiles(x86)', 'ProgramData', 'CommonProgramFiles', 'CommonProgramFiles(x86)']) {
      const fromEnv = env[key];
      if (typeof fromEnv === 'string' && fromEnv.length > 0) roots.push(fromEnv);
    }
    // AppData 是用户家目录的内部子目录（非致命），不进硬拒系统根：
    // 否则 isSelfOrAncestor(home, AppData) 会把家目录本身误判为"AppData 的上级"。
    // 环境变量未提供的系统目录名，按系统盘符兜底推导（覆盖 saver 环境）。
    const drive = typeof env.SystemDrive === 'string' && env.SystemDrive.length > 0 ? env.SystemDrive : 'C:';
    for (const name of WINDOWS_SYSTEM_NAMES) {
      roots.push(pathApi(platform).join(drive, name));
    }
    return uniquePaths(roots, platform);
  }
  return uniquePaths([...POSIX_SYSTEM_PREFIXES, '/home', '/Users'], platform);
}

/** 用户主目录本身（用户可显式覆盖 home/env 以便测试）。 */
export function defaultHomeRoots({ env = process.env, platform = process.platform, home = homedir() } = {}) {
  const roots = [home, ...envList(env, ['HOME', 'USERPROFILE'])];
  if (platform === 'win32') {
    const drive = typeof env.SystemDrive === 'string' && env.SystemDrive.length > 0 ? env.SystemDrive : 'C:';
    roots.push(pathApi(platform).join(drive, 'Users'));
  }
  return uniquePaths(roots, platform);
}

/** 个人核心目录：标准名 + 枚举到的云同步目录（云盘根目录本身与其顶层内容均受保护）。 */
export function defaultPersonalRoots({ env = process.env, platform = process.platform, home = homedir() } = {}) {
  const api = pathApi(platform);
  const roots = [];
  for (const name of PERSONAL_NAMES) roots.push(api.join(home, name));
  for (const name of CLOUD_NAMES) roots.push(api.join(home, name));
  // 大小写敏感宿主：磁盘上的真实目录名是首字母大写（`~/Documents`、`~/OneDrive`），
  // 只登记小写形态会把它们漏成"工作区外"。win32 比较时已折叠大小写，无需重复登记。
  if (platform !== 'win32') {
    for (const name of POSIX_CASE_VARIANTS) roots.push(api.join(home, name));
  }
  // 云盘可能因地区/语言安装到带品牌前缀的目录：从环境变量与家目录一级子项中枚举。
  const cloudHints = envList(env, ['OneDrive', 'OneDriveConsumer', 'OneDriveBusiness', 'iCloudDrive', 'Dropbox', 'GoogleDrive']);
  const detected = [];
  try {
    for (const entry of readdirSync(home, { withFileTypes: true })) {
      if (!entry.isDirectory()) continue;
      const name = lower(entry.name);
      if (CLOUD_NAMES.includes(name) || /^(onedrive|icloud|dropbox|googledrive)/i.test(name)) detected.push(entry.name);
    }
  } catch { /* 家目录不可读时不猜测 */ }
  for (const hint of [...cloudHints, ...detected]) roots.push(api.isAbsolute(hint) ? hint : api.join(home, hint));
  return uniquePaths(roots, platform);
}

/** DSH 命脉（自身及内部均硬拒）。 */
export function defaultDshCorePaths({ env = process.env, platform = process.platform, home = homedir() } = {}) {
  const api = pathApi(platform);
  const dshHome = typeof env.DSH_HOME === 'string' && env.DSH_HOME.trim().length > 0 ? env.DSH_HOME.trim() : api.join(home, '.dsh');
  const roots = [dshHome];
  for (const name of DSH_CORE_NAMES) roots.push(api.join(dshHome, name));
  for (const name of SENSITIVE_DOT_NAMES) roots.push(api.join(home, name));
  return { dshHome: nativeAbsolute(dshHome, platform), paths: uniquePaths(roots, platform) };
}

/** 明显可再生的构建缓存目录名集合（稳定导出，供下游复用）。 */
export const CACHE_DIRECTORY_NAMES = Object.freeze([...CACHE_NAMES]);

/**
 * 合成策略。所有参数可显式注入（platform/env/home/tmp/workspace/fsApi），缺省取当前宿主。
 * allowRoots / protectedRoots 为**追加**，不替换缺省硬拒面。
 */
export function createPolicy(options = {}) {
  const platform = options.platform ?? process.platform;
  const env = options.env ?? process.env;
  // 宿主可能把 8.3 短名直接当工作区/临时根传进来（Windows CI 的 `C:\Users\RUNNER~1\...`）。
  // 这些根必须先展开再派生任何比较根，否则同一个目录的短名形态与长名形态会被判成"不在工作区"。
  const expand = (value) => tryExpandShortName(value, platform, options.fsApi) ?? value;
  const home = expand(options.home ?? homedir());
  const tmp = expand(options.tmp ?? tmpdir());
  const workspace = expand(options.workspaceRoot ?? options.workspace ?? process.cwd());
  const dsh = defaultDshCorePaths({ env, platform, home });
  const dshHome = typeof options.dshHome === 'string' && options.dshHome.trim().length > 0
    ? nativeAbsolute(expand(options.dshHome), platform) : dsh.dshHome;

  const systemRoots = uniquePaths([...defaultSystemRoots({ env, platform, home }), ...(options.systemRoots ?? [])], platform);
  const homeRoots = uniquePaths([...defaultHomeRoots({ env, platform, home }), ...(options.homeRoots ?? [])], platform);
  const personalRoots = uniquePaths([...defaultPersonalRoots({ env, platform, home }), ...(options.personalRoots ?? [])], platform);
  const dshCorePaths = uniquePaths([...dsh.paths, ...(options.dshCorePaths ?? [])], platform);
  const protectedRoots = uniquePaths([...(options.protectedRoots ?? [])], platform);
  const allowRoots = uniquePaths([tmp, ...(options.allowRoots ?? [])], platform);
  const cacheRoots = uniquePaths([
    ...CACHE_NAMES.map((name) => pathApi(platform).join(workspace, name)),
    ...CACHE_NAMES.map((name) => pathApi(platform).join(tmp, name)),
    tmp,
    ...(options.cacheRoots ?? []),
  ], platform);

  return Object.freeze({
    platform,
    env,
    home: nativeAbsolute(home, platform),
    tmp: nativeAbsolute(tmp, platform),
    workspaceRoot: nativeAbsolute(workspace, platform),
    dshHome,
    systemRoots: Object.freeze(systemRoots),
    homeRoots: Object.freeze(homeRoots),
    personalRoots: Object.freeze(personalRoots),
    dshCorePaths: Object.freeze(dshCorePaths),
    protectedRoots: Object.freeze(protectedRoots),
    allowRoots: Object.freeze(allowRoots),
    cacheRoots: Object.freeze(cacheRoots),
    cacheNames: CACHE_DIRECTORY_NAMES,
    fsApi: options.fsApi ?? {},
  });
}

/**
 * 基于既有 policy 衍生一个只替换 `workspaceRoot` 的新 policy（保留全部红线根、白名单与平台设定）。
 * 用于宿主多会话并发时按 `exec.agent.session` 动态切换工作区，而不重建整套系统/凭据根。
 */
export function rebasePolicyWorkspace(policy, workspaceRoot) {
  if (!policy || typeof workspaceRoot !== 'string' || workspaceRoot.trim().length === 0) return policy;
  const platform = policy.platform ?? process.platform;
  const nextWs = nativeAbsolute(tryExpandShortName(workspaceRoot, platform, policy.fsApi) ?? workspaceRoot, platform);
  if (nextWs === policy.workspaceRoot) return policy;
  const tmp = policy.tmp;
  const cacheRoots = uniquePaths([
    ...CACHE_NAMES.map((name) => pathApi(platform).join(nextWs, name)),
    ...CACHE_NAMES.map((name) => pathApi(platform).join(tmp, name)),
    tmp,
  ], platform);
  return Object.freeze({ ...policy, workspaceRoot: nextWs, cacheRoots: Object.freeze(cacheRoots) });
}

function stripNamespacePrefix(value) {
  return asString(value)
    .replace(/^\\[\\?]\?\\UNC\\/i, '\\\\')
    .replace(/^\\[\\?]\?\\/, '');
}

function fsOf(policy, injected = {}) {
  const base = policy?.fsApi ?? {};
  const direct = injected.fsApi ?? {};
  return {
    lstat: direct.lstat ?? injected.lstat ?? base.lstat ?? lstatSync,
    readlink: direct.readlink ?? injected.readlink ?? base.readlink ?? readlinkSync,
    readdir: direct.readdir ?? injected.readdir ?? base.readdir ?? ((dir) => readdirSync(dir, { withFileTypes: true })),
    stat: direct.stat ?? injected.stat ?? base.stat ?? statSync,
  };
}

function isLinkStat(stat) {
  return stat?.isSymbolicLink?.() === true
    || stat?.isJunction?.() === true
    || stat?.isReparsePoint?.() === true;
}

/**
 * 正向链接检测：从路径根走到目标，返回链上第一个链接/junction（含目标自身）。
 * 不存在的前缀到此为止；lstat 抛非 ENOENT/ENOTDIR 的错按"无法确认"返回该前缀（fail-safe）。
 * 永不抛错。
 */
export function firstLinkInChain(target, opts = {}) {
  try {
    const platform = opts.platform ?? opts.policy?.platform ?? process.platform;
    const api = pathApi(platform);
    const { lstat } = fsOf(opts.policy, opts);
    const raw = asString(target);
    const trailingSeparator = /[\\/]$/.test(raw);
    const full = nativeAbsolute(raw, platform);
    const parsed = api.parse(full);
    const parts = full.slice(parsed.root.length).split(/[\\/]+/).filter(Boolean);
    let current = parsed.root;
    for (const part of parts) {
      current = api.join(current, part);
      let stat;
      try {
        stat = lstat(current);
      } catch (error) {
        if (error?.code === 'ENOENT' || error?.code === 'ENOTDIR') return null;
        return { path: current, why: `unverifiable:${error?.code ?? 'unknown'}`, linkKind: 'unknown' };
      }
      if (isLinkStat(stat)) {
        return {
          path: current,
          why: 'link-in-chain',
          linkKind: stat?.isJunction?.() === true ? 'junction' : 'symlink',
          trailingSeparator,
        };
      }
    }
    return null;
  } catch {
    return null;
  }
}

/** 列出 dshHome 两层以内的符号链接/junction 及其指向目标（读不到的静默忽略，永不抛错）。 */
export function listInboundLinks(dshHome, opts = {}) {
  try {
    const platform = opts.platform ?? opts.policy?.platform ?? process.platform;
    const api = pathApi(platform);
    const { readdir, readlink } = fsOf(opts.policy, opts);
    const home = nativeAbsolute(dshHome, platform);
    const links = [];
    const entriesOf = (dir) => {
      try { return readdir(dir) ?? []; } catch { return []; }
    };
    const record = (path) => {
      try {
        const raw = stripNamespacePrefix(readlink(path));
        if (raw.length === 0) return;
        links.push({ link: path, target: api.resolve(api.dirname(path), raw) });
      } catch { /* 读不出目标：忽略 */ }
    };
    for (const first of entriesOf(home)) {
      const name = asString(first?.name);
      if (!name || INBOUND_SKIP_NAME.test(name)) continue;
      const firstPath = api.join(home, name);
      if (isLinkStat(first)) { record(firstPath); continue; }
      if (first?.isDirectory?.() !== true) continue;
      for (const second of entriesOf(firstPath)) {
        const secondName = asString(second?.name);
        if (!secondName || INBOUND_SKIP_NAME.test(secondName)) continue;
        if (isLinkStat(second)) record(api.join(firstPath, secondName));
      }
    }
    return links;
  } catch {
    return [];
  }
}

/**
 * 反向入站链接检测：target 是否等于某个入站链接的指向目标，或是该目标的上级。
 * 命中返回 { link, target, why }，否则 null。永不抛错。
 */
export function findInboundLink(target, opts = {}) {
  try {
    const policy = opts.policy ?? null;
    const platform = opts.platform ?? policy?.platform ?? process.platform;
    const roots = opts.inboundRoots ?? (policy ? [policy.dshHome] : []);
    for (const root of roots) {
      for (const entry of listInboundLinks(root, { platform, policy, ...opts })) {
        if (isAtOrInside(target, entry.target, { platform })) {
          return { ...entry, why: 'inbound-link' };
        }
      }
    }
    return null;
  } catch {
    return null;
  }
}

function denyResult(policy, normalizedPath, reason, detail, extra = {}) {
  return Object.freeze({
    zone: ZONES.DENY,
    protected: true,
    reason,
    detail,
    normalizedPath,
    inWorkspace: isStrictlyInside(normalizedPath, policy.workspaceRoot, { platform: policy.platform })
      || normalizePath(normalizedPath, { platform: policy.platform }) === normalizePath(policy.workspaceRoot, { platform: policy.platform }),
    isCache: false,
    linkInfo: null,
    ...extra,
  });
}

/** value 是否等于 root 或严格位于 root 之内（硬拒区判定用；与 isSelfOrAncestor 方向相反）。 */
export function isAtOrInside(value, root, { platform = process.platform } = {}) {
  const v = normalizePath(value, { platform });
  const r = normalizePath(root, { platform });
  return v === r || v.startsWith(`${r}/`);
}

/** 只拦"等于根或是根的上级"（系统目录/家目录/自定义保护根用，避免误伤其内部子目录）。 */
function firstSelfOrAncestor(value, roots, platform) {
  for (const root of roots) {
    if (isSelfOrAncestor(value, root, { platform })) return root;
  }
  return null;
}

/** 拦"等于根或在根内部"（个人核心目录/DSH 命脉用）。 */
function firstAtOrInside(value, roots, platform) {
  for (const root of roots) {
    if (isAtOrInside(value, root, { platform })) return root;
  }
  return null;
}

function findCacheSegment(value, policy) {
  const parts = pathSegments(value, policy.platform);
  const wsParts = pathSegments(policy.workspaceRoot, policy.platform);
  // 只在工作区/临时根内部才认定缓存，避免把外部同名目录误判为可再生缓存。
  const inWs = parts.length > wsParts.length && wsParts.every((part, i) => parts[i] === part);
  if (inWs) {
    for (const part of parts.slice(wsParts.length)) {
      if (policy.cacheNames.includes(lower(part))) return part;
    }
  }
  const tmpParts = pathSegments(policy.tmp, policy.platform);
  const inTmp = parts.length > tmpParts.length && tmpParts.every((part, i) => parts[i] === part);
  if (inTmp) {
    for (const part of parts.slice(tmpParts.length)) {
      if (policy.cacheNames.includes(lower(part))) return part;
    }
  }
  if (findMatchingCacheRoot(value, policy)) return pathApi(policy.platform).basename(nativeAbsolute(value, policy.platform));
  return null;
}

function findMatchingCacheRoot(value, policy) {
  for (const root of policy.cacheRoots) {
    if (isStrictlyInside(value, root, { platform: policy.platform })) return root;
  }
  return null;
}

/**
 * 统一分类入口。 classifications:
 *   deny     —— 硬拒（根/系统/个人/DSH 命脉/自定义 protected/入站链接/恢复写禁区）
 *   link     —— 正向路径链上有链接/junction
 *   inbound  —— 反向入站链接指向目标或其上级
 *   cache    —— 工作区或临时区内的可再生缓存
 *   workspace—— 当前工作区活动区（或显式 allowRoots 内）
 *   external —— 其余（不主动放行）
 *
 * options.restoreTarget = true 时启用 vault restore(target_path?) 反向写禁区校验：
 * 任何 deny/link/inbound 都升级为 deny（restoreInDeny），防止恢复操作把文件写回禁区。
 */
export function classifyPath(target, policy, opts = {}) {
  const platform = policy?.platform ?? process.platform;
  const activePolicy = policy ?? createPolicy({ platform });
  if (typeof target !== 'string' || target.trim().length === 0) {
    return denyResult(activePolicy, '', REASONS.INVALID_INPUT, '目标路径为空或不是字符串');
  }
  // ⚠️ 下面三条判据**必须在 `normalizePath` / `api.resolve` 之前**执行：
  // 一旦先 resolve，设备命名空间会被剥成伪相对路径拼到工作区，ADS 冒号也会被归一形吃掉。
  if (isWindowsDeviceNamespacePath(target, platform)) {
    return denyResult(activePolicy, asString(target), REASONS.DEVICE_NAMESPACE,
      '目标是 Windows 设备命名空间路径（\\?\ Volume/GLOBALROOT/PhysicalDrive 等），无法归属到允许盘符',
      { normalizedPath: asString(target), inWorkspace: false });
  }
  // 驱动器相对路径：原文形态，以及剥掉 `\\?\` / `\\.\` 前缀后的形态（`\\?\C:foo` 同样是歧义路径）。
  if (isDriveRelativePath(target, platform) || isDriveRelativePath(translateMsysPath(target, platform), platform)) {
    return denyResult(activePolicy, asString(target), REASONS.DRIVE_RELATIVE_PATH,
      '目标是驱动器相对路径（冒号后无斜杠），Windows 会按当前目录歧义解释',
      { normalizedPath: asString(target), inWorkspace: false });
  }
  if (hasNtfsAlternateDataStream(target, platform)) {
    return denyResult(activePolicy, asString(target), REASONS.NTFS_ADS,
      '目标含 NTFS 备用数据流（盘符之外的冒号），可在同一文件内隐藏载荷并绕过扩展名检查',
      { normalizedPath: asString(target), inWorkspace: false });
  }
  // 不可映射的 MSYS/POSIX 绝对路径必须在 resolve 之前判：一旦交给 win32.resolve，`/mnt/x` 会被
  // 改写成当前盘下的 `\mnt\x` / `H:\mnt\x`，从"看不懂的路径"变成"看起来普通的外部路径"而放行。
  if (isUnmappedMsysAbsolutePath(target, platform)) {
    return denyResult(activePolicy, asString(target), REASONS.UNMAPPED_MSYS_PATH,
      '目标是无法映射到 Windows 盘符的 MSYS/POSIX 绝对路径（如 /mnt、/proc、/tmp 或自定义挂载点），不猜落点，按最坏情况拒绝',
      { normalizedPath: asString(target), inWorkspace: false });
  }

  const fsApi = { ...activePolicy.fsApi, ...opts.fsApi };
  const expanded = tryExpandShortName(target, platform, fsApi);
  const effectiveTarget = expanded ?? target;
  const normalizedPath = normalizePath(effectiveTarget, { platform });
  const native = nativeAbsolute(effectiveTarget, platform);
  const inWorkspace = isStrictlyInside(normalizedPath, activePolicy.workspaceRoot, { platform })
    || normalizedPath === normalizePath(activePolicy.workspaceRoot, { platform });
  const base = {
    normalizedPath,
    inWorkspace,
    platform,
    isShortName83: hasShortName83(target, platform),
    uncertainPath: expanded === null && hasShortName83(target, platform),
  };

  // 8.3 短名无法展开 ⇒ 语义不确定 ⇒ fail-closed deny（含自定义保护根内的短名也不放行）。
  if (base.uncertainPath) {
    return denyResult(activePolicy, normalizedPath, REASONS.UNCERTAIN_SHORT_NAME,
      '目标含 Windows 8.3 短名段且无法用 realpathNative 展开，按最坏情况拒绝', base);
  }

  if (isFilesystemRoot(native, { platform })) {
    return denyResult(activePolicy, normalizedPath, REASONS.FILESYSTEM_ROOT, '目标是文件系统/盘符根', base);
  }

  const systemRoot = firstAtOrInside(normalizedPath, activePolicy.systemRoots, platform);
  if (systemRoot !== null) {
    return denyResult(activePolicy, normalizedPath, REASONS.SYSTEM_DIRECTORY, `目标是系统目录 ${systemRoot} 本身或其上级`, base);
  }
  const homeRoot = firstSelfOrAncestor(normalizedPath, activePolicy.homeRoots, platform);
  if (homeRoot !== null) {
    return denyResult(activePolicy, normalizedPath, REASONS.HOME_DIRECTORY, `目标是用户主目录 ${homeRoot} 本身或其上级`, base);
  }
  const personalRoot = firstAtOrInside(normalizedPath, activePolicy.personalRoots, platform);
  if (personalRoot !== null) {
    const name = pathApi(platform).basename(nativeAbsolute(personalRoot, platform)).toLowerCase();
    const reason = CLOUD_NAMES.includes(name) ? REASONS.CLOUD_SYNC_DIRECTORY : REASONS.PERSONAL_DIRECTORY;
    return denyResult(activePolicy, normalizedPath, reason, `目标是个人核心目录 ${personalRoot} 本身或其内部`, base);
  }
  const dshRoot = firstAtOrInside(normalizedPath, activePolicy.dshCorePaths, platform);
  if (dshRoot !== null) {
    const rootKey = lower(normalizePath(dshRoot, { platform }));
    const reason = SENSITIVE_DOT_NAMES.some((n) => rootKey === lower(normalizePath(pathApi(platform).join(activePolicy.home, n), { platform })))
      ? REASONS.SENSITIVE_DOT_DIRECTORY : REASONS.DSH_CORE;
    return denyResult(activePolicy, normalizedPath, reason, `目标是 DSH/敏感核心命脉 ${dshRoot} 本身或其内部`, base);
  }
  const protectedRoot = firstAtOrInside(normalizedPath, activePolicy.protectedRoots, platform);
  if (protectedRoot !== null) {
    return denyResult(activePolicy, normalizedPath, REASONS.PROTECTED_ROOT, `目标是自定义受保护根 ${protectedRoot} 本身或其上级`, base);
  }

  const linkInfo = firstLinkInChain(native, { platform, policy: activePolicy, ...opts.fsApi });
  if (linkInfo !== null) {
    return Object.freeze({ ...base, zone: ZONES.DENY, protected: true, reason: REASONS.LINK_IN_CHAIN, detail: `路径链上的 ${linkInfo.path} 是链接/连接点`, isCache: false, linkInfo });
  }
  const inbound = findInboundLink(native, { platform, policy: activePolicy, ...opts.fsApi });
  if (inbound !== null) {
    return Object.freeze({ ...base, zone: ZONES.DENY, protected: true, reason: REASONS.INBOUND_LINK, detail: `目标是入站链接 ${inbound.link} 的指向目标`, isCache: false, linkInfo: inbound });
  }

  const cacheSegment = findCacheSegment(normalizedPath, activePolicy);
  if (cacheSegment !== null) {
    return Object.freeze({ ...base, zone: ZONES.CACHE, protected: false, reason: REASONS.REGENERABLE_CACHE, detail: `可再生缓存目录 ${cacheSegment}`, isCache: true, linkInfo: null });
  }
  if (inWorkspace) {
    return Object.freeze({ ...base, zone: ZONES.WORKSPACE, protected: false, reason: REASONS.IN_WORKSPACE, detail: '严格位于当前工作区活动区内', isCache: false, linkInfo: null });
  }
  for (const root of activePolicy.allowRoots) {
    if (isStrictlyInside(normalizedPath, root, { platform })) {
      return Object.freeze({ ...base, zone: ZONES.WORKSPACE, protected: false, reason: REASONS.ALLOW_ROOT, detail: `位于显式允许根 ${root} 之内`, isCache: false, linkInfo: null });
    }
  }
  // 同仓合法登记 worktree：只在全部硬拒/链接/入站红线之后、外部结论之前消费（红线始终优先）。
  const worktreeRoot = findSameRepoWorktreeRoot(native, activePolicy, { platform });
  if (worktreeRoot !== null) {
    return Object.freeze({
      ...base,
      zone: ZONES.WORKSPACE,
      protected: false,
      reason: REASONS.SAME_REPO_WORKTREE,
      detail: `位于同一 Git 仓库的合法登记 worktree ${worktreeRoot} 之内`,
      isCache: false,
      linkInfo: null,
    });
  }
  return Object.freeze({ ...base, zone: ZONES.EXTERNAL, protected: false, reason: REASONS.OUTSIDE_WORKSPACE, detail: '不在工作区、允许根或已知缓存区内', isCache: false, linkInfo: null });
}

/** 是否位于当前工作区活动区（严格内部或根本身；8.3 短名与 `classifyPath` 用同一套展开）。 */
export function isInsideWorkspace(target, policy, opts = {}) {
  const platform = policy?.platform ?? opts.platform ?? process.platform;
  const root = policy?.workspaceRoot ?? process.cwd();
  const fsApi = { ...(policy?.fsApi ?? {}), ...(opts.fsApi ?? {}) };
  const effective = tryExpandShortName(asString(target), platform, fsApi) ?? target;
  return isStrictlyInside(effective, root, { platform })
    || normalizePath(effective, { platform }) === normalizePath(root, { platform });
}

/** 是否工作区或临时区内的明显可再生构建缓存。 */
export function isCachePath(target, policy, opts = {}) {
  const platform = policy?.platform ?? opts.platform ?? process.platform;
  return findCacheSegment(normalizePath(target, { platform }), policy ?? createPolicy({ platform })) !== null;
}

/** 路径是否在任一硬拒区内（等价于 classifyPath().zone === 'deny'）。 */
export function isDeniedPath(target, policy, opts = {}) {
  return classifyPath(target, policy, opts).zone === ZONES.DENY;
}

/**
 * vault restore(target_path?) 反向写禁区校验：
 * 目标若命中任何 deny/link/inbound 分类（含显式保护根），返回拒绝结果，reason = 'restore-in-deny'。
 */
export function checkRestoreTarget(target, policy, opts = {}) {
  const result = classifyPath(target, policy, opts);
  if (result.zone === ZONES.DENY || result.zone === ZONES.LINK || result.zone === ZONES.INBOUND) {
    return Object.freeze({
      ...result,
      zone: ZONES.DENY,
      protected: true,
      reason: REASONS.RESTORE_IN_DENY,
      detail: `restore 目标落入禁区：${result.reason}（${result.detail}）`,
    });
  }
  return result;
}

/** 供下游一次拿齐的判定原语集合（纯对象，无状态）。 */
export function createPolicyPrimitives(policy) {
  return Object.freeze({
    classify: (target, opts) => classifyPath(target, policy, opts),
    isDenied: (target, opts) => isDeniedPath(target, policy, opts),
    isInsideWorkspace: (target, opts) => isInsideWorkspace(target, policy, opts),
    isCache: (target, opts) => isCachePath(target, policy, opts),
    firstLink: (target, opts) => firstLinkInChain(target, { policy, ...opts }),
    inbound: (target, opts) => findInboundLink(target, { policy, ...opts }),
    checkRestore: (target, opts) => checkRestoreTarget(target, policy, opts),
  });
}
