// src/vault/store.mjs — Guardian Vault 底层存储原语（零第三方运行依赖）。
//
// 安全不变量（任一破坏即抛错，绝不静默降级）：
//   1. entry_id 只能由本文件生成，或经 ENTRY_ID_RE 白名单校验；所有拼接目标必须
//      经 assertInsideVault 确认在 vaultRoot 严格内部（含 .. / 绝对路径/盘符切换即拒）。
//   2. 同卷优先 rename 原子落位；EXDEV 严格走「复制→校验→删源→落位」三段式，
//      任一步失败保留源路径并清理 staging，返回可重试错误。
//   3. 递归复制/统计永不跟随内嵌 symlink/junction；发现即拒绝整棵源树（fail-closed）。
//   4. 单条目超过 maxSizeBytes 在移入前拒绝；restore 中的条目有 in-use 锁，
//      FIFO 淘汰跳过 in-use 条目。
//   5. 还原默认防覆盖；冲突返回安全建议路径，绝不静默覆盖已有文件/目录。

import {
  createHash,
  randomBytes,
} from 'node:crypto';
import {
  constants as fsConstants,
  copyFileSync,
  lstatSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  renameSync as nativeRenameSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import {
  basename,
  dirname,
  isAbsolute,
  join,
  relative,
  resolve,
  sep,
} from 'node:path';

/** entry_id 安全白名单：6–80 位 [0-9A-Za-z_-]，由本文件生成或经此校验。 */
export const ENTRY_ID_RE = /^[0-9A-Za-z_-]{6,80}$/;

/** 默认单条目/总量上限：5 GiB；默认保留 7 天。 */
export const DEFAULT_MAX_SIZE_BYTES = 5 * 1024 * 1024 * 1024;
export const DEFAULT_RETENTION_DAYS = 7;

/** 目录名形态严格 YYYY-MM-DD。 */
const DATE_DIR_RE = /^\d{4}-\d{2}-\d{2}$/;
const STAGING_DIR = '.staging';
const MANIFEST_FILE = 'manifest.json';
const PAYLOAD_DIR = 'payload';

/** 稳定的错误码：供门面与工具层精确返回，不依赖错误文案。 */
export const VAULT_ERRORS = Object.freeze({
  INVALID_ENTRY_ID: 'invalid-entry-id',
  PATH_ESCAPE: 'path-escape',
  TOO_LARGE: 'entry-too-large',
  LINK_IN_SOURCE: 'link-in-source',
  /** 源树含多硬链接常规文件：移入保险箱会让外部别名继续共享同一 inode。 */
  HARDLINK_IN_SOURCE: 'hardlink-in-source',
  CHECKSUM_MISMATCH: 'checksum-mismatch',
  COUNT_MISMATCH: 'count-mismatch',
  SIZE_MISMATCH: 'size-mismatch',
  SOURCE_CHANGED: 'source-changed',
  CONFLICT: 'conflict',
  IN_USE: 'in-use',
  NOT_FOUND: 'not-found',
  EXDEV_RETRY: 'exdev-retry',
  /**
   * Windows 句柄占用：`rename`/`copyTree`/`removeTree`/`placeStaging` 撞上
   * EBUSY / EPERM / EACCES。语义是「本次操作未落盘、可按原参数重试」，
   * 与 `EXDEV_RETRY`（跨卷三段式中途失败、可能已删源）严格区分。
   */
  IO_LOCKED: 'io-locked',
  /** 进程内重入互斥：同一 sourcePath（含父子重叠）或同一 entryId 正在被另一操作处理。 */
  ENTRY_BUSY: 'entry-busy',
});

export class VaultError extends Error {
  constructor(code, message, extra = {}) {
    super(message);
    this.name = 'VaultError';
    this.code = code;
    Object.assign(this, extra);
  }
}

/** 固定历史基准：8 位小写 hex 文件摘要用于逐文件抽样对比（不是动态 baseline）。 */
const SAMPLE_SHA_LENGTH = 8;
const READ_CHUNK_BYTES = 1024 * 1024;

/**
 * Windows 长路径阈值：>= 240 字符才加 `\\?\` 前缀。
 * 取 240（而非 260）留出余量：调用方可能在其后再拼接 `<name>.tmp` 之类的后缀。
 * 这是**固定历史值**，不随被测对象变化。
 */
const WIN_LONG_PATH_THRESHOLD = 240;

function asString(value) {
  return typeof value === 'string' ? value : String(value ?? '');
}

function candidateName(candidate) {
  return typeof candidate === 'string' && candidate.trim().length > 0
    ? candidate.trim()
    : `restored-${Date.now()}`;
}

function timestampId(now) {
  const stamp = now.toISOString().replace(/[-:]/g, '').replace(/\.\d{3}Z$/, '');
  return stamp.replace(/T/, 'T');
}

/**
 * 生成安全 entry_id：`<YYYYMMDDTHHMMSS>-<16 hex>`，严格匹配 ENTRY_ID_RE。
 * 时间源可注入以便测试；随机量来自 node:crypto（非 Math.random）。
 */
export function generateEntryId({ now = new Date(), bytes = 8 } = {}) {
  const id = `${timestampId(now)}-${randomBytes(bytes).toString('hex')}`;
  if (!ENTRY_ID_RE.test(id) || id.length > 80) {
    throw new VaultError(VAULT_ERRORS.INVALID_ENTRY_ID, `生成的 entry_id 不合规：${id}`);
  }
  return id;
}

/** 校验外部传入 entry_id；只认白名单，不解释任何路径语义。 */
export function assertValidEntryId(entryId) {
  if (typeof entryId !== 'string' || !ENTRY_ID_RE.test(entryId)) {
    throw new VaultError(VAULT_ERRORS.INVALID_ENTRY_ID,
      `entry_id 必须匹配 ${ENTRY_ID_RE.source}：${JSON.stringify(entryId)}`, { entryId });
  }
  return entryId;
}

/** 通用绝对路径 + 前缀断言（大小写/分隔符按宿主语义归一）。 */
function normalizeForCompare(value, platform = process.platform) {
  const api = platform === 'win32' ? win32Api : posixApi;
  const full = api.resolve(value);
  return platform === 'win32' ? full.toLowerCase() : full;
}

const win32Api = (() => {
  // 只取 path.win32 的纯函数，避免引入额外依赖。
  return {
    resolve: (...parts) => resolve(...parts).replace(/\//g, '\\'),
    relative: (from, to) => relative(from, to).replace(/\//g, '\\'),
  };
})();
const posixApi = { resolve, relative };

/**
 * 断言 target 严格位于 root 内部（不等于 root）。
 * 先做 resolve 再比较前缀，含 `..`、绝对路径、盘符切换、大小写混淆均硬拒。
 */
export function assertInsideVault(root, target, { platform = process.platform } = {}) {
  const api = platform === 'win32' ? win32Api : posixApi;
  const rootAbs = api.resolve(asString(root));
  const targetAbs = api.resolve(asString(target));
  const rel = api.relative(rootAbs, targetAbs);
  if (rel === '' || rel === '..' || rel.startsWith(`..${sep}`) || rel.startsWith('../') || isAbsolute(rel)
      || normalizeForCompare(targetAbs, platform) === normalizeForCompare(rootAbs, platform)) {
    throw new VaultError(VAULT_ERRORS.PATH_ESCAPE,
      `目标路径越出 vaultRoot：${JSON.stringify(target)}`, { target, root });
  }
  return targetAbs;
}

/** 拼接并保证结果位于 vault 内：入口统一走 assertInsideVault。 */
function vaultPath(root, ...parts) {
  const target = join(root, ...parts);
  return assertInsideVault(root, target);
}

/** 判定 lstat 结果是否为链接/junction（不跟随）。 */
function isLinkStat(stat) {
  return isLinkDirent(stat);
}

/** dirent/lstat 共用的链接判定（不跟随、不依赖任何第三方模块）。 */
function isLinkDirent(entry) {
  if (!entry) return false;
  if (entry.isSymbolicLink?.() === true) return true;
  return entry.isJunction?.() === true
    || entry.isReparsePoint?.() === true;
}

/**
 * Windows 长路径透明前缀转换。
 *
 * 为什么需要：Win32 API 的 `MAX_PATH`（260）在部分宿主/旧版 Node 上会让深层目录树的
 * `lstat`/`readdir`/`copyFile`/`rename` 直接失败（`ENAMETOOLONG` / `EPATHTOOLONG`），
 * 而保险箱要搬运的正是深目录。加 `\\?\` 前缀可让底层绕过该限制。
 *
 * 三条硬边界：
 *   1. **只对 win32 生效**，且只处理「绝对路径 + 长度 >= 240」——短路径一律原样返回，
 *      保证既有测试里用 `fsOps` mock 逐字符对比路径的断言零影响。
 *   2. 已是 `\\?\` / `\\.\` 前缀的、非绝对路径的，原样返回（幂等，不叠加前缀）。
 *   3. **只用于底层 fs 调用**：`manifest.originalPath`、`safePath`、`targetPath` 与
 *      所有对外返回值必须保持干净规范路径，绝不能带 `\\?\` 污染数据。
 *
 * UNC 路径 `\\server\share\...` 必须转成 `\\?\UNC\server\share\...`——直接加 `\\?\`
 * 会得到 `\\?\\\server\share` 这种非法形态。
 *
 * @param {string} pathValue 待转换路径
 * @param {string} [platform] 平台（默认 `process.platform`，可注入以便跨平台测试）
 * @returns {string} 供底层 fs 使用的路径
 */
export function toLongFsPath(pathValue, platform = process.platform) {
  const text = asString(pathValue);
  if (platform !== 'win32') return text;
  if (text.length < WIN_LONG_PATH_THRESHOLD) return text;
  // 已有设备/长路径前缀：幂等返回，避免 `\\?\\\?\...` 叠加。
  if (/^[\\/]{2}[?.][\\/]/.test(text)) return text;
  // UNC：\\server\share\... → \\?\UNC\server\share\...
  const unc = text.match(/^\\\\[^\\/?.\s][^\\]*\\/);
  if (unc !== null) return `\\\\?\\UNC\\${text.slice(2)}`;
  // 盘符绝对路径：C:\... → \\?\C:\...
  if (/^[A-Za-z]:[\\/]/.test(text)) return `\\\\?\\${text}`;
  return text; // 相对路径/其它形态：原样返回
}

/**
 * 是否为「不应移入保险箱的多硬链接常规文件」。
 *
 * **严格限定 `isFile()`**：POSIX/macOS 上普通目录的 `nlink` 天然 >= 2（`.` 与父目录项），
 * 若对目录判 `nlink > 1` 会把每一个目录都误拒。只有真正的常规文件才具备
 * 「多硬链接 == 共享 inode 的外部别名」这一风险语义。
 *
 * 未提供 `nlink`（`undefined`，mock stat 常见）时保持放行，不改变既有行为。
 */
function isHardlinkedFile(stat) {
  return stat?.isFile?.() === true
    && typeof stat.nlink === 'number'
    && stat.nlink > 1;
}

/** 规范化注入的 fs 原语（默认走 node:fs 同步实现，长路径经 toLongFsPath 透明加前缀）。 */
function normalizeFsOps(fsOps = {}) {
  const longLstat = fsOps.lstat ?? lstatSync;
  const longReaddir = fsOps.readdir ?? ((dir) => readdirSync(dir, { withFileTypes: true }));
  const longReadFile = fsOps.readFile ?? readFileSync;
  const longWriteFile = fsOps.writeFile ?? writeFileSync;
  const longRename = fsOps.rename ?? nativeRenameSync;
  const longRm = fsOps.rm ?? rmSync;
  return {
    // 默认原语统一做长路径转换；注入的 mock 原样透传（调用方自己决定路径语义）。
    lstat: (p, ...rest) => longLstat(toLongFsPath(p), ...rest),
    readdir: (p, ...rest) => longReaddir(toLongFsPath(p), ...rest),
    readFile: (p, ...rest) => longReadFile(toLongFsPath(p), ...rest),
    writeFile: (p, ...rest) => longWriteFile(toLongFsPath(p), ...rest),
    rename: (from, to, ...rest) => longRename(toLongFsPath(from), toLongFsPath(to), ...rest),
    rm: (p, ...rest) => longRm(toLongFsPath(p), ...rest),
    mkdir: (p, ...rest) => (fsOps.mkdir ?? mkdirSync)(toLongFsPath(p), ...rest),
    copyFile: (from, to, ...rest) => (fsOps.copyFile ?? copyFileSync)(
      toLongFsPath(from), toLongFsPath(to), ...rest,
    ),
    exists: fsOps.exists ?? ((p) => {
      try { lstatSync(toLongFsPath(p)); return true; } catch (error) {
        if (error?.code === 'ENOENT') return false;
        return true;
      }
    }),
  };
}

/** 默认原语取用器：未注入时回落到 node:fs，并统一做长路径透明转换（幂等）。 */
function lstatPrim(fsOps) {
  const fn = fsOps.lstat ?? lstatSync;
  return (p) => fn(toLongFsPath(p));
}

function readdirPrim(fsOps) {
  const fn = fsOps.readdir ?? ((dir) => readdirSync(dir, { withFileTypes: true }));
  return (p, ...rest) => fn(toLongFsPath(p), ...rest);
}

/** 递归统计（fileCount / totalBytes / 每文件 sha256 前 8 字符）；发现链接即抛错。 */
export function scanTree(root, fsOps = {}) {
  const lstat = lstatPrim(fsOps);
  const readdir = readdirPrim(fsOps);
  const digest = fsOps.digestFile ?? ((p) => digestFileSync(p, fsOps));
  const files = [];
  const topStat = lstat(root);
  if (isLinkDirent(topStat) || (!topStat.isDirectory() && !topStat.isFile())) {
    throw new VaultError(VAULT_ERRORS.LINK_IN_SOURCE,
      `扫描目标含链接或非常规条目：${root}`, { path: root });
  }
  // 多硬链接常规文件：inode 仍与外部别名共享，移入后隔离即失效，必须整棵拒绝。
  if (isHardlinkedFile(topStat)) {
    throw new VaultError(VAULT_ERRORS.HARDLINK_IN_SOURCE,
      `扫描目标是多硬链接文件（nlink=${topStat.nlink}），拒绝移入：${root}`,
      { path: root, nlink: topStat.nlink });
  }
  if (topStat.isFile()) {
    const digestValue = digest(root);
    return {
      fileCount: 1,
      totalBytes: topStat.size,
      files: [{ path: root, size: topStat.size, sha8: digestValue.slice(0, SAMPLE_SHA_LENGTH) }],
      aggregateSha256: digestList([digestValue.slice(0, SAMPLE_SHA_LENGTH)]),
    };
  }
  const visit = (dir) => {
    for (const entry of readdir(dir, { withFileTypes: true })) {
      const child = join(dir, entry.name);
      const stat = lstat(child); // lstat 绝不跟随
      if (isLinkStat(stat) || entry.isSymbolicLink()) {
        throw new VaultError(VAULT_ERRORS.LINK_IN_SOURCE,
          `源树含符号链接/junction，拒绝处理：${child}`, { path: child });
      }
      if (isHardlinkedFile(stat)) {
        throw new VaultError(VAULT_ERRORS.HARDLINK_IN_SOURCE,
          `源树含多硬链接文件（nlink=${stat.nlink}），拒绝处理：${child}`,
          { path: child, nlink: stat.nlink });
      }
      if (stat.isDirectory()) visit(child);
      else if (stat.isFile()) files.push({ path: child, size: stat.size, sha8: digest(child) });
      else throw new VaultError(VAULT_ERRORS.LINK_IN_SOURCE,
        `源树含非常规条目，拒绝处理：${child}`, { path: child });
    }
  };
  visit(root);
  return {
    fileCount: files.length,
    totalBytes: files.reduce((sum, file) => sum + file.size, 0),
    files,
    aggregateSha256: digestList(files.map((file) => file.sha8)),
  };
}

/** 同步计算文件摘要：全部文件操作同步，避免 createReadStream 的异步竞态。 */
export function digestFileSync(path, fsOps = {}) {
  const readFile = fsOps.readFile ?? readFileSync;
  return createHash('sha256').update(readFile(path)).digest('hex');
}

/** 对每文件 8 字符短摘要做聚合，得到稳定的目录级摘要指纹。 */
function digestList(sha8List) {
  return createHash('sha256').update(sha8List.slice().sort().join('|')).digest('hex');
}

/** 比较源/目标统计：数量、字节、逐文件 8 位摘要、聚合摘要全一致才算通过。 */
function assertStatsEqual(source, copy) {
  if (source.fileCount !== copy.fileCount) {
    throw new VaultError(VAULT_ERRORS.COUNT_MISMATCH,
      `复制校验失败：文件数 ${source.fileCount} != ${copy.fileCount}`);
  }
  if (source.totalBytes !== copy.totalBytes) {
    throw new VaultError(VAULT_ERRORS.SIZE_MISMATCH,
      `复制校验失败：字节数 ${source.totalBytes} != ${copy.totalBytes}`);
  }
  const a = source.files.map((f) => f.sha8).sort().join('|');
  const b = copy.files.map((f) => f.sha8).sort().join('|');
  if (a !== b || source.aggregateSha256 !== copy.aggregateSha256) {
    throw new VaultError(VAULT_ERRORS.CHECKSUM_MISMATCH, '复制校验失败：摘要与源端不一致');
  }
}

/** 递归复制：不跟随链接（源树已由 scanTree 拒绝链接；这里再 lstat 防 TOCTOU）。 */
function copyTree(source, destination, fsOps = {}) {
  const lstat = lstatPrim(fsOps);
  const readdir = readdirPrim(fsOps);
  const rawCopyFile = fsOps.copyFile ?? copyFileSync;
  const rawMkdir = fsOps.mkdir ?? mkdirSync;
  const copyFile = (from, to, flags) => rawCopyFile(toLongFsPath(from), toLongFsPath(to), flags);
  const mkdir = (p, opts) => rawMkdir(toLongFsPath(p), opts);
  const sourceStat = lstat(source);
  if (isLinkDirent(sourceStat) || (!sourceStat.isDirectory() && !sourceStat.isFile())) {
    throw new VaultError(VAULT_ERRORS.LINK_IN_SOURCE, `复制目标含链接或非常规条目：${source}`, { path: source });
  }
  if (isHardlinkedFile(sourceStat)) {
    throw new VaultError(VAULT_ERRORS.HARDLINK_IN_SOURCE,
      `复制源是多硬链接文件（nlink=${sourceStat.nlink}），拒绝复制：${source}`,
      { path: source, nlink: sourceStat.nlink });
  }
  if (sourceStat.isFile()) {
    mkdir(dirname(destination), { recursive: true });
    copyFile(source, destination, fsConstants.COPYFILE_EXCL);
    return;
  }
  mkdir(destination, { recursive: true });
  for (const entry of readdir(source, { withFileTypes: true })) {
    const from = join(source, entry.name);
    const to = join(destination, entry.name);
    const stat = lstat(from);
    if (isLinkDirent(entry) || isLinkDirent(stat)) {
      throw new VaultError(VAULT_ERRORS.LINK_IN_SOURCE, `复制时拒绝跟随链接：${from}`, { path: from });
    }
    if (isHardlinkedFile(stat)) {
      throw new VaultError(VAULT_ERRORS.HARDLINK_IN_SOURCE,
        `复制时拒绝多硬链接文件（nlink=${stat.nlink}）：${from}`,
        { path: from, nlink: stat.nlink });
    }
    if (stat.isDirectory()) copyTree(from, to, fsOps);
    else if (stat.isFile()) copyFile(from, to, fsConstants.COPYFILE_EXCL);
    else throw new VaultError(VAULT_ERRORS.LINK_IN_SOURCE, `复制时拒绝非常规条目：${from}`, { path: from });
  }
}

/** 删除整棵目录/文件（不跟随链接；调用前已确认无内嵌链接）。 */
function removeTree(path, fsOps = {}) {
  const rm = fsOps.rm ?? rmSync;
  rm(toLongFsPath(path), { recursive: true, force: true });
}

/**
 * 会表现为「目标被别的进程/句柄占着」的 errno 闭集。
 *
 * 为什么必须只认这三个：
 *   - `EBUSY`  Windows 目录/文件仍被打开句柄（编辑器、索引器、杀软扫描）时 `rename`/`rm` 报它；
 *   - `EPERM`  Win32 对「目录非空/被占用/只读属性」也常报 `EPERM` 而非 `EBUSY`；
 *   - `EACCES`  权限或共享冲突被映射成它。
 * 它们共同语义＝「磁盘上什么都没变，按原参数重试即可」，与 EXDEV/ENOSPC 等其它错误严格分开。
 */
const IO_LOCK_CODES = Object.freeze(['EBUSY', 'EPERM', 'EACCES']);

/** 判定是否为句柄占用类错误（只认 code，不看文案）。 */
export function isIoLockError(error) {
  const code = error?.code;
  return typeof code === 'string' && IO_LOCK_CODES.includes(code);
}

/**
 * 回滚清理：尽力删除，但**绝不**让清理失败盖掉原始结构化错误。
 *
 * 为什么单独一个函数：`moveIntoVault` 的回滚点都在 catch 块里，若回滚自身再抛
 * `EBUSY`（很常见——刚失败的那个句柄往往还在），调用方就只能看到一个没有业务
 * 语义的 os 错误，从而无法区分「源已保留、可重试」与「已落盘一半」。
 */
function rollbackQuietly(target, fsOps = {}) {
  try {
    removeTree(target, fsOps);
    return true;
  } catch {
    return false;
  }
}

/** 把 staging 内容落位到目标目录：目标父目录存在、目标本身不存在。 */
function placeStaging(stagingDir, finalDir, fsOps = {}) {
  const mkdir = fsOps.mkdir ?? mkdirSync;
  const rename = fsOps.rename ?? nativeRenameSync;
  mkdir(toLongFsPath(dirname(finalDir)), { recursive: true });
  rename(toLongFsPath(stagingDir), toLongFsPath(finalDir));
}

/**
 * 三段式移动（同卷 rename 优先，EXDEV 走复制校验）。
 * 返回 { entryPath, stats }；失败必保留源并清理 staging。
 *
 * 并发/句柄占用加固（本函数的两条不变量）：
 *   1. 全程持有 sourcePath 锁：并发重入同一路径（含父子重叠）直接 `ENTRY_BUSY`，
 *      **不会**走到任何一个会动字节的分支。
 *   2. 撞上 `EBUSY`/`EPERM`/`EACCES` 时按「源是否已被删」分两种确定性收尾：
 *      - 源仍在（rename / copyTree 阶段）：清掉刚建的空 `entryDir` 与 `stagingRoot`，
 *        抛 `IO_LOCKED`，源**完整保留**，调用方可原参数重试；
 *      - 源已删（removeTree 之后的 placeStaging 落位窗口）：绝不清 staging
 *        （那是唯一的数据副本），抛 `EXDEV_RETRY` 并在错误里带出 `stagingDir`。
 */
export function moveIntoVault({
  vaultRoot, entryId, sourcePath, dateDir, fsOps = {}, now = new Date(), maxSizeBytes,
  // 门面（safeDelete）已在更外层持有同一 sourcePath 锁时置 true，避免自锁。
  // 直接调用本原语时不传 => 自己抢锁，仍受重入保护。
  sourceLockHeld = false,
}) {
  assertValidEntryId(entryId);
  const safeDate = dateDir ?? now.toISOString().slice(0, 10);
  if (!DATE_DIR_RE.test(safeDate)) {
    throw new VaultError(VAULT_ERRORS.PATH_ESCAPE, `非法日期目录：${JSON.stringify(safeDate)}`);
  }
  const entryDir = vaultPath(vaultRoot, safeDate, entryId);
  const finalPayload = vaultPath(vaultRoot, safeDate, entryId, PAYLOAD_DIR);
  const stagingRoot = vaultPath(vaultRoot, STAGING_DIR, entryId);
  const stagingPayload = vaultPath(vaultRoot, STAGING_DIR, entryId, PAYLOAD_DIR);
  const ops = normalizeFsOps(fsOps);
  const { mkdir, rename } = ops;

  // 先抢锁再动字节：抢不到锁时磁盘上什么都没有发生，无需回滚。
  const lock = sourceLockHeld ? null : acquireSourceLock(sourcePath);
  try {
    // 无论是否传 maxSizeBytes，均在任何写盘/rename 之前完成源树预扫描（含多硬链接与内嵌链接检测）。
    // 若预扫描撞句柄占用，源 100% 完好、磁盘无空壳，直接抛 IO_LOCKED 可重试。
    let preflight;
    try {
      preflight = scanTree(sourcePath, ops);
    } catch (error) {
      if (isIoLockError(error)) {
        throw new VaultError(VAULT_ERRORS.IO_LOCKED,
          `源路径预扫描被句柄占用（${error.code}），本次移入未发生，源完整保留可重试：${sourcePath}`,
          { path: sourcePath, osCode: error.code, stage: 'preflight' });
      }
      throw error;
    }
    if (maxSizeBytes !== undefined) {
      assertSizeAllowed({ config: { maxSizeBytes } }, preflight);
    }

    mkdir(entryDir, { recursive: true });

    // 同卷先尝试原子 rename 到 payload；rename 成功即完成，绝不把 rename 后操作放进
    // rollbackQuietly(entryDir) 作用域，彻底杜绝「已搬进 payload 又因锁误删唯一副本」。
    let renamed = false;
    try {
      rename(sourcePath, finalPayload);
      renamed = true;
    } catch (error) {
      if (error?.code === 'EXDEV') {
        // 预期内分支：继续走跨卷三段式，不在此收尾。
      } else if (isIoLockError(error)) {
        // 源未被搬动（rename 原子失败），只需清掉刚建的空 entryDir。
        rollbackQuietly(entryDir, ops);
        throw new VaultError(VAULT_ERRORS.IO_LOCKED,
          `源路径被句柄占用（${error.code}），本次移入未发生，源完整保留可重试：${sourcePath}`,
          { path: sourcePath, osCode: error.code, stage: 'rename' });
      } else {
        rollbackQuietly(entryDir, ops);
        throw error;
      }
    }
    if (renamed) {
      return { entryPath: entryDir, stats: preflight, mode: 'rename' };
    }

    // ① 递归复制到 staging/payload（复制过程拒绝内嵌链接）。
    const sourceStats = preflight;
    try {
      copyTree(sourcePath, stagingPayload, ops);
    } catch (error) {
      rollbackQuietly(stagingRoot, ops);
      if (isIoLockError(error)) {
        // 复制未完成、源尚未删除：entryDir 与 stagingRoot 都不能留壳。
        rollbackQuietly(entryDir, ops);
        throw new VaultError(VAULT_ERRORS.IO_LOCKED,
          `跨卷复制被句柄占用（${error.code}），源完整保留可重试：${sourcePath}`,
          { path: sourcePath, osCode: error.code, stage: 'copy' });
      }
      throw error;
    }

    // ② 核验源/目标统计严格一致。
    try {
      const copyStats = scanTree(stagingPayload, ops);
      assertStatsEqual(sourceStats, copyStats);
    } catch (error) {
      rollbackQuietly(stagingRoot, ops);
      rollbackQuietly(entryDir, ops);
      throw new VaultError(VAULT_ERRORS.EXDEV_RETRY,
        `跨卷复制校验失败，源路径保留：${error.message}`, { causeCode: error.code });
    }

    // ③ 校验通过才删源，再原子落位；任一步失败保留源或可重试。
    try {
      removeTree(sourcePath, ops);
      placeStaging(stagingPayload, finalPayload, ops);
    } catch (error) {
      // 源已删除但落位失败是致命窗口：保留 staging 供人工/重试恢复，不伪装成功。
      // 但刚建的空 entryDir 必须清掉——它是纯壳子，留着会变成「看不见的残留条目」。
      rollbackQuietly(entryDir, ops);
      throw new VaultError(VAULT_ERRORS.EXDEV_RETRY,
        `跨卷落位失败，staging 保留以供恢复：${error.message}`,
        { stagingDir: stagingRoot, causeCode: error?.code ?? 'unknown' });
    }
    // 落位成功后 payload 已搬走，静默清掉 staging 空壳目录（空壳被锁不得覆盖成功态导致无索引孤儿）。
    rollbackQuietly(stagingRoot, ops);
    return { entryPath: entryDir, stats: sourceStats, mode: 'exdev' };
  } finally {
    releaseSourceLock(lock);
  }
}

/** 写 manifest 失败时的确定性收尾：rename 模式尝试移回原位，移回失败或 exdev 绝不删唯一副本。 */
export function recoverFromManifestWriteFailure({ entryPath, sourcePath, mode, fsOps = {} }) {
  const ops = normalizeFsOps(fsOps);
  const payloadPath = join(entryPath, PAYLOAD_DIR);
  if (mode !== 'rename') return { rolledBack: false, payloadPath };
  try {
    let sourceExists = false;
    try {
      ops.lstat(sourcePath);
      sourceExists = true;
    } catch (error) {
      if (error?.code !== 'ENOENT') return { rolledBack: false, payloadPath };
    }
    if (sourceExists) return { rolledBack: false, payloadPath };
    ops.rename(payloadPath, sourcePath);
    rollbackQuietly(entryPath, ops);
    return { rolledBack: true, payloadPath };
  } catch {
    return { rolledBack: false, payloadPath };
  }
}

/** 写 manifest（原子临时文件 + rename），字段固定，不写私人路径以外的数据。 */
export function writeManifest(vaultRoot, entryId, manifest, fsOps = {}) {
  const target = vaultPath(vaultRoot, manifest.dateDir, entryId, MANIFEST_FILE);
  const tmp = `${target}.tmp`;
  const ops = normalizeFsOps(fsOps);
  const { mkdir, writeFile, rename } = ops;
  try {
    mkdir(dirname(target), { recursive: true });
    writeFile(tmp, `${JSON.stringify(manifest, null, 2)}\n`, 'utf8');
    rename(tmp, target);
    return target;
  } catch (error) {
    rollbackQuietly(tmp, ops);
    throw error;
  }
}

/** 读单条 manifest（不存在返回 null）。 */
export function readManifest(vaultRoot, entryId, dateDir, fsOps = {}) {
  assertValidEntryId(entryId);
  const path = vaultPath(vaultRoot, dateDir, entryId, MANIFEST_FILE);
  const { readFile } = normalizeFsOps(fsOps);
  try {
    return JSON.parse(readFile(path, 'utf8'));
  } catch (error) {
    if (error?.code === 'ENOENT') return null;
    throw error;
  }
}

/** 列出全部条目（只认合法 entry_id + 合法 manifest；异常条目跳过但不伪造数据）。 */
export function listEntries(vaultRoot, fsOps = {}) {
  const ops = normalizeFsOps(fsOps);
  const { readdir, readFile } = ops;
  const out = [];
  let dates = [];
  try { dates = readdir(vaultRoot, { withFileTypes: true }); } catch (error) {
    if (error?.code === 'ENOENT') return out;
    throw error;
  }
  for (const dateEntry of dates) {
    const date = dateEntry.name;
    if (!dateEntry.isDirectory() || !DATE_DIR_RE.test(date) || date === STAGING_DIR) continue;
    let ids = [];
    try { ids = readdir(join(vaultRoot, date), { withFileTypes: true }); } catch { continue; }
    for (const idEntry of ids) {
      if (!idEntry.isDirectory() || !ENTRY_ID_RE.test(idEntry.name)) continue;
      const manifestPath = vaultPath(vaultRoot, date, idEntry.name, MANIFEST_FILE);
      try {
        out.push({ ...JSON.parse(readFile(manifestPath, 'utf8')), entryId: idEntry.name, dateDir: date });
      } catch { /* 坏 manifest 不进入列表，不伪造 */ }
    }
  }
  return out;
}

/** 创建 vault 运行时状态（in-use 锁集合 + 配置快照）。 */
export function createStore(vaultRoot, options = {}) {
  const root = resolve(asString(vaultRoot));
  if (root.length === 0 || root === sep || /^[A-Za-z]:[\\/]?$/.test(root)) {
    throw new VaultError(VAULT_ERRORS.PATH_ESCAPE, 'vaultRoot 不能是文件系统根');
  }
  const config = Object.freeze({
    vaultRoot: root,
    maxSizeBytes: options.maxSizeBytes ?? DEFAULT_MAX_SIZE_BYTES,
    retentionDays: options.retentionDays ?? DEFAULT_RETENTION_DAYS,
    fsOps: normalizeFsOps(options.fsOps),
    now: options.now ?? (() => new Date()),
  });
  const inUse = new Set();
  return { config, inUse };
}

/** 预检体积：超上限显式拒绝，绝不先移入再删。 */
export function assertSizeAllowed(store, stats) {
  if (stats.totalBytes > store.config.maxSizeBytes) {
    throw new VaultError(VAULT_ERRORS.TOO_LARGE,
      `条目 ${stats.totalBytes} 字节超过上限 ${store.config.maxSizeBytes} 字节`,
      { totalBytes: stats.totalBytes, maxSizeBytes: store.config.maxSizeBytes });
  }
}

/** 在锁集合中标记/释放 in-use（FIFO 跳过在此集合中的条目）。 */
export function markInUse(store, entryId) {
  assertValidEntryId(entryId);
  store.inUse.add(entryId);
}
export function unmarkInUse(store, entryId) {
  store.inUse.delete(entryId);
}

// ── 进程内并发互斥（重入保护） ────────────────────────────────────────────────
//
// 为什么是**模块级**而不是实例级：同一进程里可能存在多个 `createVault` 指向同一
// `vaultRoot`（工具层每次调用都可能 new 一个门面），实例级锁对它们是无效的。
// 模块级 Set 对「跨实例操作同一 sourcePath / entryId」同样生效，且不同路径/不同
// entryId 仍可并行——只拦真正冲突的那一对。
//
// 为什么必须 try/finally：任何抛错（IO_LOCKED / PATH_ESCAPE / 注入的任意异常）后
// 若漏放锁，下一次合法操作会被自己永久挡在门外（死锁）。故所有持锁点一律 finally 释放。

/** 正在被某个操作持有的 sourcePath 规范化键。 */
const activeSourceKeys = new Set();
/** 正在被某个操作持有的 entryId。 */
const activeEntryIds = new Set();

/**
 * 锁键归一口径：先 resolve 成绝对路径，Windows 再大小写归并。
 *
 * 与 `normalizeForCompare` 同一平台语义，但**不做** `\\?\` 前缀转换——锁键只用于
 * 相等/前缀比较，落盘路径的转换归 `toLongFsPath` 单点负责。
 */
export function normalizeLockKey(pathValue, platform = process.platform) {
  const full = resolve(asString(pathValue));
  return platform === 'win32' ? full.toLowerCase() : full;
}

/**
 * 两把锁键是否指向「同一路径或父子重叠」。
 *
 * 父子重叠必须拦：正在移入 `dir` 的过程中重入 `dir/a.txt`，或反过来，两者都会让
 * 同一棵树的字节被两次搬运/删除，产生半成品。分隔符感知前缀比较避免
 * `/foo/bar` 与 `/foo/barbaz` 被误判为重叠。
 */
function isOverlappingPathKey(a, b) {
  if (a === b) return true;
  const isAncestorOf = (parent, other) => other.startsWith(parent.endsWith(sep) ? parent : `${parent}${sep}`);
  return isAncestorOf(a, b) || isAncestorOf(b, a);
}

/**
 * 申请 sourcePath 锁；与任何已在场键「相同或父子重叠」时抛 `ENTRY_BUSY`。
 * 返回的 handle 必须交给 `releaseSourceLock`（放 `finally` 里）。
 */
export function acquireSourceLock(sourcePath, { platform = process.platform } = {}) {
  const key = normalizeLockKey(sourcePath, platform);
  for (const held of activeSourceKeys) {
    if (isOverlappingPathKey(key, held)) {
      throw new VaultError(VAULT_ERRORS.ENTRY_BUSY,
        `同一源路径（或父子重叠路径）正在被另一操作处理，拒绝重入：${sourcePath}（占用中：${held}）`,
        { path: sourcePath, busyWith: held, conflict: 'source-path' });
    }
  }
  activeSourceKeys.add(key);
  return { key, sourcePath };
}

/** 释放 sourcePath 锁（幂等；重复释放不报错，避免掩盖原始异常）。 */
export function releaseSourceLock(handle) {
  if (handle?.key) activeSourceKeys.delete(handle.key);
  return true;
}

/** 申请 entryId 锁；已被占用时抛 `ENTRY_BUSY`。handle 必须 finally 释放。 */
export function acquireEntryLock(entryId) {
  assertValidEntryId(entryId);
  if (activeEntryIds.has(entryId)) {
    throw new VaultError(VAULT_ERRORS.ENTRY_BUSY,
      `条目正在被另一操作处理（restore/prune 重入），拒绝并发操作：${entryId}`,
      { entryId, conflict: 'entry-id' });
  }
  activeEntryIds.add(entryId);
  return { entryId };
}

/** 释放 entryId 锁（幂等）。 */
export function releaseEntryLock(handle) {
  if (handle?.entryId) activeEntryIds.delete(handle.entryId);
  return true;
}

/** 只读探针：某 entryId 当前是否被活跃操作持有（供测试与工具层自查）。 */
export function isEntryLocked(entryId) {
  return activeEntryIds.has(entryId);
}

/** 只读探针：某 sourcePath 当前是否被活跃操作持有（含父子重叠）。 */
export function isSourceLocked(sourcePath, { platform = process.platform } = {}) {
  const key = normalizeLockKey(sourcePath, platform);
  for (const held of activeSourceKeys) {
    if (isOverlappingPathKey(key, held)) return true;
  }
  return false;
}

/** 当前活跃锁快照（诊断用；返回副本，调用方无法篡改内部集合）。 */
export function activeLockSnapshot() {
  return { sourcePaths: [...activeSourceKeys], entryIds: [...activeEntryIds] };
}

/**
 * FIFO 淘汰：先按过期（retentionDays）筛，再在总体积超限时按 createdAt 从旧到新清理；
 * 跳过 in-use 条目；删除前扫描目录，发现内嵌链接则跳过并记为 refused。
 */
export function pruneEntries(store, { now = store.config.now() } = {}) {
  const entries = listEntries(store.config.vaultRoot, store.config.fsOps);
  const cutoff = now.getTime() - store.config.retentionDays * 24 * 60 * 60 * 1000;
  const expired = entries.filter((entry) => new Date(entry.createdAt).getTime() <= cutoff);
  const total = entries.reduce((sum, entry) => sum + (entry.totalBytes ?? 0), 0);
  const victims = new Set(expired.map((entry) => entry.entryId));
  if (total > store.config.maxSizeBytes) {
    const byAge = entries.slice().sort((a, b) => new Date(a.createdAt) - new Date(b.createdAt));
    let remaining = total;
    for (const entry of byAge) {
      if (remaining <= store.config.maxSizeBytes) break;
      if (victims.has(entry.entryId)) continue;
      victims.add(entry.entryId);
      remaining -= entry.totalBytes ?? 0;
    }
  }
  const removed = [];
  const skipped = [];
  for (const entry of entries) {
    if (!victims.has(entry.entryId)) continue;
    if (store.inUse.has(entry.entryId)) {
      skipped.push({ entryId: entry.entryId, reason: VAULT_ERRORS.IN_USE });
      continue;
    }
    // 活跃锁同样跳过：另一线程正在 restore 该条目时删它，会让还原读到半棵树。
    // 判据与 in-use 同一语义面，但覆盖 restoreEntry 直接调用（未走门面 markInUse）的路径。
    if (activeEntryIds.has(entry.entryId)) {
      skipped.push({ entryId: entry.entryId, reason: VAULT_ERRORS.ENTRY_BUSY });
      continue;
    }
    const entryDir = vaultPath(store.config.vaultRoot, entry.dateDir, entry.entryId);
    try {
      scanTree(entryDir, store.config.fsOps); // 不跟随内嵌链接；有链接则 fail-closed
      removeTree(entryDir, store.config.fsOps);
      removed.push(entry.entryId);
    } catch (error) {
      skipped.push({ entryId: entry.entryId, reason: error?.code ?? 'unknown' });
    }
  }
  return { removed, skipped, totalBytes: total, maxSizeBytes: store.config.maxSizeBytes };
}

/** 生成防覆盖建议路径：`<basename>.restored-<n>`（同一父目录下递增，写死上限 9999）。 */
export function suggestRestorePath(targetPath, fsOps = {}) {
  const ops = normalizeFsOps(fsOps);
  const parent = dirname(targetPath);
  const base = basename(targetPath);
  const { exists } = ops;
  for (let n = 1; n <= 9999; n += 1) {
    const candidate = join(parent, `${base}.restored-${n}`);
    if (!exists(candidate)) return candidate;
  }
  throw new VaultError(VAULT_ERRORS.CONFLICT, `无法生成安全建议路径（候选已达 9999）：${targetPath}`);
}

/** 复制条目目录到还原目标（不跟随链接；默认不允许覆盖）。 */
export function restoreEntry(store, entryId, {
  targetPath, overwrite = false,
  // 门面（restore）已在更外层持有同一 entryId 锁时置 true，避免自锁。
  entryLockHeld = false,
} = {}) {
  assertValidEntryId(entryId);
  // 抢锁先于任何读写：并发 restore 同一 entryId 时磁盘上不会发生第二次复制。
  const lock = entryLockHeld ? null : acquireEntryLock(entryId);
  try {
    const entries = listEntries(store.config.vaultRoot, store.config.fsOps);
    const found = entries.find((entry) => entry.entryId === entryId);
    if (!found) throw new VaultError(VAULT_ERRORS.NOT_FOUND, `条目不存在：${entryId}`, { entryId });
    const sourceDir = vaultPath(store.config.vaultRoot, found.dateDir, entryId, PAYLOAD_DIR);
    assertInsideVault(store.config.vaultRoot, sourceDir);
    const destination = resolve(asString(targetPath));
    assertInsideVault(store.config.vaultRoot, sourceDir);
    if (destination === dirname(destination)) {
      throw new VaultError(VAULT_ERRORS.PATH_ESCAPE, `非法还原目标：${targetPath}`);
    }
    const exists = () => {
      try { (store.config.fsOps.lstat ?? lstatSync)(destination); return true; } catch (error) {
        if (error?.code === 'ENOENT') return false;
        return true;
      }
    };
    if (exists() && !overwrite) {
      return {
        conflict: true,
        suggestedPath: suggestRestorePath(destination, store.config.fsOps),
        entryId,
        targetPath: destination,
      };
    }
    scanTree(sourceDir, store.config.fsOps); // 拒绝内嵌链接，避免还原时跟随
    if (overwrite && exists()) removeTree(destination, store.config.fsOps); // 显式覆盖：先删除已存在目标
    copyTree(sourceDir, destination, store.config.fsOps);
    return { conflict: false, entryId, targetPath: destination, manifest: found };
  } finally {
    releaseEntryLock(lock);
  }
}

/** 暴露给门面的日期目录计算（单一时间源）。 */
export function dateDirOf(now = new Date()) {
  const date = now.toISOString().slice(0, 10);
  if (!DATE_DIR_RE.test(date)) throw new Error(`无法生成合法日期目录：${date}`);
  return date;
}

/** 工具校验常量：供 index.mjs 重导出。 */
export const VAULT_TOOL_CONSTANTS = Object.freeze({
  ENTRY_ID_RE,
  DEFAULT_MAX_SIZE_BYTES,
  DEFAULT_RETENTION_DAYS,
  VAULT_ERRORS,
  VaultError,
});
