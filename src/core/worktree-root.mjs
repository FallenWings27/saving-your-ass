// src/core/worktree-root.mjs — 同仓合法 git worktree 识别（零第三方运行依赖）。
//
// 目的：Mirai Free 托管子代理在同一仓的独立 git worktree 里施工时，文件目标位于
// `policy.workspaceRoot` 之外。若只按字面工作区根比较，原生读写/重定向会被判成
// outside-workspace 送审；子代理没有交互通道，ask 等于卡死。
//
// 唯一信任锚 = 当前可信 workspaceRoot 自身的真实 git common-dir（realpath 规范化）：
//   1. 从 workspaceRoot/.git 解析：目录直接取之；文件则读 `gitdir: <path>` 后读其 `commondir`
//      （workspaceRoot 本身是 linked worktree 时也成立）。四类失败/不可读均 fail-closed 返回 null。
//   2. 从 target 向上定位最近的 `.git` 标记作为候选，再按 `<commonGitDir>/worktrees/<id>` 做
//      双向登记核验：候选目录自己的 `.git` 文件必须指向同一 `<commonGitDir>/worktrees/<id>`
//      （实路径），该登记项的 `commondir` 必须解析回同一 commonGitDir，且 `<id>/gitdir`
//      反向指回候选 `.git` 实路径（不枚举/不信任登记外目录）。
//   3. 路径经 realpath 规范化后必须仍在候选 worktree 实根之内；`.git`/`.git` 指针/元数据文件
//      若是符号链接一律不认（不跟随伪造指针），任何异常/缺失均不认（fail-closed）。
//
// 本模块只回答「是否同一仓合法登记 worktree」，不判定禁区/凭据/系统/链接红线：
// 这些硬拒由 policy.classifyPath 在消费本模块之前完成且始终优先。

import { lstatSync, readFileSync, realpathSync } from 'node:fs';
import { posix, win32 } from 'node:path';

const MAX_METADATA_BYTES = 4096;
const MAX_ANCESTOR_HOPS = 512;

function pathApi(platform) {
  return platform === 'win32' ? win32 : posix;
}

function realpathOf(value) {
  try {
    const fn = typeof realpathSync.native === 'function' ? realpathSync.native : realpathSync;
    const out = fn(value);
    return typeof out === 'string' && out.length > 0 ? out : null;
  } catch {
    return null;
  }
}

function lstatOf(value) {
  try {
    return lstatSync(value);
  } catch {
    return null;
  }
}

function isRealDirectory(stat) {
  return stat !== null && typeof stat?.isDirectory === 'function'
    && stat.isDirectory() && typeof stat?.isSymbolicLink === 'function' && !stat.isSymbolicLink();
}

/** 读取小型 Git 元数据文件：必须是常规文件、非符号链接、≤4KiB（防恶意巨型文件拖垮钩子）。 */
function readMetadataFile(file) {
  const stat = lstatOf(file);
  if (stat === null || !stat.isFile() || stat.isSymbolicLink()) return null;
  if (Number.isFinite(stat.size) && stat.size > MAX_METADATA_BYTES) return null;
  let buffer;
  try {
    buffer = readFileSync(file);
  } catch {
    return null;
  }
  if (!Buffer.isBuffer(buffer) || buffer.length === 0 || buffer.length > MAX_METADATA_BYTES) return null;
  if (buffer.includes(0)) return null;
  return buffer.toString('utf8');
}

/** 取唯一一行非空内容（容忍 BOM/CRLF/尾换行）；多于一行或为空一律 null。 */
function singleLineOf(text) {
  if (typeof text !== 'string') return null;
  const lines = text.replace(/^\uFEFF/, '').split(/\r?\n/).map((line) => line.trim()).filter((line) => line.length > 0);
  return lines.length === 1 ? lines[0] : null;
}

/** 解析 worktree `.git` 文件：唯一一行 `gitdir: <path>`。 */
function parseGitdirPointer(text) {
  const line = singleLineOf(text);
  if (line === null) return null;
  const match = /^gitdir:[ \t]*(.+)$/.exec(line);
  if (match === null) return null;
  const pointer = match[1].trim();
  return pointer.length > 0 ? pointer : null;
}

/** 解析 commondir / 登记 gitdir 的单行路径内容。 */
function parsePlainPointer(text) {
  const line = singleLineOf(text);
  if (line === null) return null;
  return line.trim().length > 0 ? line.trim() : null;
}

/** 比较用规范键：绝对化 + Windows 小写折叠 + 去非根尾分隔符（只用于比较，不落盘）。 */
function pathKey(value, platform) {
  const api = pathApi(platform);
  let out = api.resolve(String(value));
  if (platform === 'win32') out = out.toLowerCase();
  if (out.length > 1 && !(platform === 'win32' ? /^[a-z]:[\\/]$/.test(out) : out === '/')) {
    out = out.replace(/[\\/]+$/, '');
  }
  return out;
}

function samePath(left, right, platform) {
  return pathKey(left, platform) === pathKey(right, platform);
}

/** child 是否等于 parent 或严格位于 parent 之内（规范化键比较）。 */
function isInsideOrEqual(child, parent, platform) {
  const api = pathApi(platform);
  const sep = platform === 'win32' ? '\\' : '/';
  const childKey = pathKey(child, platform);
  const parentKey = pathKey(parent, platform);
  if (childKey === parentKey) return true;
  const prefix = parentKey.endsWith(sep) ? parentKey : `${parentKey}${sep}`;
  return childKey.startsWith(prefix);
}

/** child 若为 parent 的直接子目录返回其单段名；否则 null（用来锁定 worktrees/<id> 一层）。 */
function directChildName(child, parent, platform) {
  const sep = platform === 'win32' ? '\\' : '/';
  const childKey = pathKey(child, platform);
  const parentKey = pathKey(parent, platform);
  const prefix = parentKey.endsWith(sep) ? parentKey : `${parentKey}${sep}`;
  if (!childKey.startsWith(prefix)) return null;
  const tail = childKey.slice(prefix.length);
  if (tail.length === 0 || tail === '.' || tail === '..' || tail.includes(sep) || tail.includes('/')) return null;
  return tail;
}

/**
 * 从可信 workspaceRoot 解析真实 commonGitDir：
 *   - `<ws>/.git` 是目录（且非符号链接）→ realpath(.git)；
 *   - `<ws>/.git` 是文件（linked worktree）→ 读 `gitdir:` 指向的 gitDir 实路径，再读其
 *     `commondir` 解析回真实 commonGitDir。
 * 任何缺失/符号链接/畸形/不可读均返回 null（fail-closed）。
 */
function resolveWorkspaceCommonDir(workspaceRoot, api) {
  const workspaceReal = realpathOf(workspaceRoot);
  if (workspaceReal === null || !isRealDirectory(lstatOf(workspaceReal))) return null;
  const dotGit = api.join(workspaceReal, '.git');
  const stat = lstatOf(dotGit);
  if (stat === null || stat.isSymbolicLink()) return null;
  if (stat.isDirectory()) {
    const commonReal = realpathOf(dotGit);
    return commonReal !== null && isRealDirectory(lstatOf(commonReal)) ? commonReal : null;
  }
  if (!stat.isFile()) return null;
  const pointer = parseGitdirPointer(readMetadataFile(dotGit));
  if (pointer === null) return null;
  const gitDirLexical = api.resolve(workspaceReal, pointer);
  const gitDirStat = lstatOf(gitDirLexical);
  if (gitDirStat === null || gitDirStat.isSymbolicLink() || !gitDirStat.isDirectory()) return null;
  const gitDirReal = realpathOf(gitDirLexical);
  if (gitDirReal === null || !isRealDirectory(lstatOf(gitDirReal))) return null;
  const commonRaw = parsePlainPointer(readMetadataFile(api.join(gitDirReal, 'commondir')));
  if (commonRaw === null) return null;
  const commonReal = realpathOf(api.resolve(gitDirReal, commonRaw));
  return commonReal !== null && isRealDirectory(lstatOf(commonReal)) ? commonReal : null;
}

/**
 * 目标路径的规范实路径：目标不存在时向上找到最深已存在祖先做 realpath，再拼回缺失尾段。
 * 已存在祖先若是链接则 realpath 会跟到链接目标，后续 containment 检查会自然拒绝仓外逃逸；
 * 遇到 ENOENT/ENOTDIR 之外错误返回 null（fail-closed）。
 */
function canonicalTargetPath(targetAbs, api) {
  let current = api.resolve(targetAbs);
  const tail = [];
  for (let hop = 0; hop < MAX_ANCESTOR_HOPS; hop += 1) {
    try {
      const fn = typeof realpathSync.native === 'function' ? realpathSync.native : realpathSync;
      const real = fn(current);
      if (typeof real !== 'string' || real.length === 0) return null;
      return tail.length === 0 ? api.resolve(real) : api.resolve(real, ...tail.slice().reverse());
    } catch (error) {
      const code = error?.code;
      if (code !== 'ENOENT' && code !== 'ENOTDIR') return null;
      const parent = api.dirname(current);
      if (parent === current) return null;
      tail.push(api.basename(current));
      current = parent;
    }
  }
  return null;
}

/**
 * 校验候选 worktree 根是否合法登记且与当前 commonGitDir 同仓：
 *   候选 `.git` 文件（非符号链接）里的 `gitdir:` → 必须解析到 `<commonGitDir>/worktrees/<id>` 内
 *   该登记项的 `commondir` → 必须解析回 `commonReal`；
 *   该登记项的 `gitdir` 反向指针 → 必须指回候选自己的 `.git` 实路径。
 *   最后要求目标规范实路径落在候选根实路径之内。
 */
function validateCandidate(candidateRootLexical, gitEntryLexical, commonReal, worktreesReal, targetAbs, platform, api) {
  const gitEntryStat = lstatOf(gitEntryLexical);
  if (gitEntryStat === null || gitEntryStat.isSymbolicLink() || !gitEntryStat.isFile()) return null;
  const rootStat = lstatOf(candidateRootLexical);
  if (rootStat === null || rootStat.isSymbolicLink() || !rootStat.isDirectory()) return null;
  const rootReal = realpathOf(candidateRootLexical);
  if (rootReal === null || !isRealDirectory(lstatOf(rootReal))) return null;
  const gitEntryReal = realpathOf(gitEntryLexical);
  if (gitEntryReal === null || !isInsideOrEqual(gitEntryReal, rootReal, platform)) return null;

  // 候选 → 登记：候选 .git 的 gitdir 必须指向本仓 <commonGitDir>/worktrees/<id> 的真实目录。
  const pointerRaw = parseGitdirPointer(readMetadataFile(gitEntryLexical));
  if (pointerRaw === null) return null;
  const entryLexical = api.resolve(rootReal, pointerRaw);
  const entryStat = lstatOf(entryLexical);
  if (entryStat === null || entryStat.isSymbolicLink() || !entryStat.isDirectory()) return null;
  const entryReal = realpathOf(entryLexical);
  if (entryReal === null || !isRealDirectory(lstatOf(entryReal))) return null;
  if (directChildName(entryReal, worktreesReal, platform) === null) return null;

  // 登记 → common：该 worktree 管理目录的 commondir 必须解析回同一 commonGitDir。
  const commonRaw = parsePlainPointer(readMetadataFile(api.join(entryReal, 'commondir')));
  if (commonRaw === null) return null;
  const commonResolved = realpathOf(api.resolve(entryReal, commonRaw));
  if (commonResolved === null || !isRealDirectory(lstatOf(commonResolved))) return null;
  if (!samePath(commonResolved, commonReal, platform)) return null;

  // 登记 → 候选：<commonGitDir>/worktrees/<id>/gitdir 必须反向指回候选自己的 .git 实文件。
  const registryRaw = parsePlainPointer(readMetadataFile(api.join(entryReal, 'gitdir')));
  if (registryRaw === null) return null;
  const registeredGitFile = api.resolve(entryReal, registryRaw);
  if (api.basename(registeredGitFile).toLowerCase() !== '.git') return null;
  const registeredStat = lstatOf(registeredGitFile);
  if (registeredStat === null || registeredStat.isSymbolicLink() || !registeredStat.isFile()) return null;
  const registeredReal = realpathOf(registeredGitFile);
  if (registeredReal === null || !samePath(registeredReal, gitEntryReal, platform)) return null;

  // 目标必须落在候选根实路径之内（新文件沿最深已存在祖先 realpath 判定；符号链接逃逸到仓外自然拒绝）。
  const targetCanonical = canonicalTargetPath(targetAbs, api);
  if (targetCanonical === null || !isInsideOrEqual(targetCanonical, rootReal, platform)) return null;
  return rootReal;
}

/**
 * 判断 target（绝对路径）是否位于当前 workspaceRoot 所属 Git 仓库的合法登记 linked worktree 内。
 *
 * 做法：从可信 workspaceRoot 求真实 commonGitDir → 要求 `<common>/worktrees` 是真实目录 →
 * 从 target 向上找最近的 `.git` 标记（找到即校验，不向上再爬，避免嵌套伪仓借外层仓扩根）→
 * 双向核验该候选管理目录与候选 `.git` 后返回候选根实路径；不匹配/任何异常返回 null。
 *
 * @param {string} target 待判定的绝对路径（通常来自 policy 的 nativeAbsolute）
 * @param {{workspaceRoot?: string, platform?: string}} policy 当前 policy
 * @param {{platform?: string}} [options]
 * @returns {string|null} 合法登记 worktree 的真实根路径；否则 null（fail-closed）
 */
export function findSameRepoWorktreeRoot(target, policy, options = {}) {
  try {
    if (typeof target !== 'string' || target.trim().length === 0) return null;
    const workspaceRoot = policy?.workspaceRoot;
    if (typeof workspaceRoot !== 'string' || workspaceRoot.trim().length === 0) return null;
    const platform = options.platform ?? policy?.platform ?? process.platform;
    const api = pathApi(platform);
    const commonReal = resolveWorkspaceCommonDir(workspaceRoot, api);
    if (commonReal === null) return null;
    const worktreesLexical = api.join(commonReal, 'worktrees');
    const worktreesStat = lstatOf(worktreesLexical);
    if (worktreesStat === null || worktreesStat.isSymbolicLink() || !worktreesStat.isDirectory()) return null;
    const worktreesReal = realpathOf(worktreesLexical);
    if (worktreesReal === null || !isRealDirectory(lstatOf(worktreesReal))) return null;

    let current = api.resolve(target);
    for (let hop = 0; hop < MAX_ANCESTOR_HOPS; hop += 1) {
      const gitEntry = api.join(current, '.git');
      const markerStat = lstatOf(gitEntry);
      if (markerStat !== null) {
        // 最近标记即候选：无论它是目录（普通仓）还是畸形/伪造文件，都只校验它，不继续向上爬。
        return validateCandidate(current, gitEntry, commonReal, worktreesReal, api.resolve(target), platform, api);
      }
      const parent = api.dirname(current);
      if (parent === current) return null;
      current = parent;
    }
    return null;
  } catch {
    return null;
  }
}
