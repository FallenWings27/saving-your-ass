// src/vault/index.mjs — Guardian Vault 对外门面（零第三方运行依赖）。
//
// 安全不变量：
//   - safeDelete 对所有源路径先过 policy.classifyPath / firstLinkInChain / findInboundLink，
//     deny / link / inbound 与 .git 目录（含父路径含 .git）一律硬拒。
//   - 目录内嵌 symlink/junction 永不跟随：预扫描发现即硬拒；prune/restore 也不跟随。
//   - restore 是任意写原语：对最终目标重新执行 checkRestoreTarget（来自 core/policy）
//     及 .git/hooks / .git/config 写入保护；原路径在删除后变链接（TOCTOU）时拒绝并要求
//     显式指定安全 targetPath；默认防覆盖，冲突返回建议路径。
//   - 只依赖 node:* 内置模块与 ../core/policy.mjs、./store.mjs。

import {
  lstatSync,
  readdirSync,
  realpathSync,
} from 'node:fs';
import {
  basename,
  dirname,
  join,
  resolve,
  sep,
} from 'node:path';

import {
  ZONES,
  createPolicy,
  classifyPath,
  firstLinkInChain,
  findInboundLink,
  checkRestoreTarget,
} from '../core/policy.mjs';
import {
  VAULT_ERRORS,
  VaultError,
  ENTRY_ID_RE,
  DEFAULT_MAX_SIZE_BYTES,
  DEFAULT_RETENTION_DAYS,
  assertValidEntryId,
  assertInsideVault,
  createStore,
  dateDirOf,
  generateEntryId,
  listEntries,
  moveIntoVault,
  recoverFromManifestWriteFailure,
  scanTree,
  writeManifest,
  restoreEntry,
  markInUse,
  unmarkInUse,
  pruneEntries,
  digestFileSync,
  suggestRestorePath,
  toLongFsPath,
  acquireSourceLock,
  releaseSourceLock,
  acquireEntryLock,
  releaseEntryLock,
  isEntryLocked,
  isSourceLocked,
  normalizeLockKey,
  activeLockSnapshot,
  isIoLockError,
} from './store.mjs';

/** 供下游工具层直接复用的校验常量（单一事实源来自 store.mjs）。 */
export {
  VAULT_ERRORS,
  VaultError,
  ENTRY_ID_RE,
  DEFAULT_MAX_SIZE_BYTES,
  DEFAULT_RETENTION_DAYS,
  assertValidEntryId,
  assertInsideVault,
  generateEntryId,
  scanTree,
  toLongFsPath,
  acquireSourceLock,
  releaseSourceLock,
  acquireEntryLock,
  releaseEntryLock,
  isEntryLocked,
  isSourceLocked,
  normalizeLockKey,
  activeLockSnapshot,
  isIoLockError,
};

function asString(value) {
  return typeof value === 'string' ? value : String(value ?? '');
}

function isLinkDirent(entry) {
  return entry?.isSymbolicLink?.() === true
    || entry?.isJunction?.() === true
    || entry?.isReparsePoint?.() === true;
}

/**
 * 是否为「不应移入保险箱的多硬链接常规文件」（与 store.mjs 同一判定口径）。
 *
 * `isFile()` 严格限定：POSIX/macOS 上普通目录 `nlink` 天然 >= 2，对目录判
 * `nlink > 1` 会把每个目录都误拒。mock stat 未提供 `nlink`（`undefined`）时放行。
 */
function isHardlinkedFile(stat) {
  return stat?.isFile?.() === true
    && typeof stat.nlink === 'number'
    && stat.nlink > 1;
}

/** 判断路径本身或其任一父目录段是 .git（大小写不敏感，跨平台分隔）。 */
function containsGitSegment(target, platform = process.platform) {
  const normalized = asString(target).replace(/\\/g, '/');
  return normalized.split('/').some((part) => part.toLowerCase() === '.git');
}

/** 还原联邦写禁区：.git/hooks 与 .git/config 及其内部一律拒。 */
function isGitProtectedWrite(target) {
  const parts = asString(target).replace(/\\/g, '/').toLowerCase().split('/');
  for (let i = 0; i < parts.length; i += 1) {
    if (parts[i] !== '.git') continue;
    if (parts[i + 1] === 'hooks' || parts[i + 1] === 'config') return true;
  }
  return false;
}

/**
 * 预扫描目录：发现任何内嵌 symlink/junction 或多硬链接常规文件即硬拒
 * （不跟随、不读其指向实体）。
 *
 * 硬链接与符号链接的差别：硬链接**没有**可跟随的「指向」，它和目标共享同一 inode，
 * `realpath` 仍显示本树内的字面路径。因此移入保险箱**不能**让外部别名失效——
 * 外部那份仍能改写保险箱里的副本。唯一安全动作是整棵拒绝。
 *
 * `isFile()` 限定是硬性边界：POSIX/macOS 上普通目录的 `nlink` 天然 >= 2，
 * 对目录判 `nlink > 1` 会把每一个目录都误拒。
 */
function assertNoEmbeddedLinks(sourcePath, fsOps = {}) {
  const rawLstat = fsOps.lstat ?? lstatSync;
  const rawReaddir = fsOps.readdir ?? ((dir) => readdirSync(dir, { withFileTypes: true }));
  const lstat = (p) => rawLstat(toLongFsPath(p));
  const readdir = (p, ...rest) => rawReaddir(toLongFsPath(p), ...rest);
  const visit = (dir) => {
    for (const entry of readdir(dir, { withFileTypes: true })) {
      const child = join(dir, entry.name);
      const stat = lstat(child);
      if (isLinkDirent(entry) || isLinkDirent(stat)) {
        throw new VaultError(VAULT_ERRORS.LINK_IN_SOURCE,
          `源目录内嵌符号链接/junction，拒绝移入（不跟随）：${child}`, { path: child });
      }
      if (isHardlinkedFile(stat)) {
        throw new VaultError(VAULT_ERRORS.HARDLINK_IN_SOURCE,
          `源目录含多硬链接文件（nlink=${stat.nlink}），移入后外部别名仍可改写，拒绝：${child}`,
          { path: child, nlink: stat.nlink });
      }
      if (stat.isDirectory()) visit(child);
      else if (!stat.isFile()) {
        throw new VaultError(VAULT_ERRORS.LINK_IN_SOURCE,
          `源目录含非常规条目，拒绝移入：${child}`, { path: child });
      }
    }
  };
  visit(sourcePath);
}

/**
 * 锁键的平台口径：policy 携带平台（测试可注入），缺省回落宿主平台。
 *
 * 为什么取 policy 而不是 `process.platform`：`vault.test.mjs` / `policy.test.mjs`
 * 会用 `createPolicy({ platform })` 注入非宿主平台来验跨平台语义；若锁键固定按宿主
 * 平台归并，注入平台的用例会出现「同一路径两种键」的分裂，重入判定随之失真。
 */
function policyPlatform(vault) {
  return vault?.policy?.platform ?? process.platform;
}

/** 判断目标是否存在（lstat 不跟随链接）。 */function pathExists(target, fsOps = {}) {
  const lstat = fsOps.lstat ?? lstatSync;
  try {
    lstat(target);
    return true;
  } catch (error) {
    if (error?.code === 'ENOENT' || error?.code === 'ENOTDIR') return false;
    return true; // 无法确认一律按存在处理（fail-safe）
  }
}

/** 硬红线前置：deny / link / inbound / .git 任一命中即抛 VaultError。 */
function assertSafeDeleteSource(sourcePath, policy, vaultRoot, fsOps) {
  const target = resolve(asString(sourcePath));
  if (containsGitSegment(target, policy.platform)) {
    throw new VaultError(VAULT_ERRORS.PATH_ESCAPE,
      `.git 目录及其内部禁止移入保险箱：${target}`, { target, reason: 'git-directory' });
  }
  if (target === resolve(vaultRoot) || target.startsWith(`${resolve(vaultRoot)}${sep}`)) {
    throw new VaultError(VAULT_ERRORS.PATH_ESCAPE,
      `Vault 自身禁止移入保险箱：${target}`, { target, reason: 'vault-self' });
  }
  const classification = classifyPath(target, policy, { fsApi: fsOps });
  if (classification.zone === ZONES.DENY) {
    throw new VaultError(VAULT_ERRORS.PATH_ESCAPE,
      `安全策略硬拒移入：${target}（${classification.reason}）`,
      { target, reason: classification.reason, detail: classification.detail });
  }
  const link = firstLinkInChain(target, { platform: policy.platform, policy, fsApi: fsOps });
  if (link) {
    throw new VaultError(VAULT_ERRORS.PATH_ESCAPE,
      `正向 symlink/junction 禁止移入：${link.path}`, { target, reason: 'link-in-chain' });
  }
  const inbound = findInboundLink(target, { platform: policy.platform, policy, fsApi: fsOps });
  if (inbound) {
    throw new VaultError(VAULT_ERRORS.PATH_ESCAPE,
      `入站链接指向的目标禁止移入：${inbound.target}`, { target, reason: 'inbound-link' });
  }
  return target;
}

/**
 * restore 目标反向封堵：重新执行 checkRestoreTarget（含 classifyPath + 双链接检测）
 * 和 .git/hooks、.git/config 保护；TOCTOU 变链接时拒绝并要求显式 targetPath。
 */
function assertRestoreTarget(target, policy, { explicit = false, fsOps = {} } = {}) {
  const check = checkRestoreTarget(target, policy, { fsApi: fsOps });
  if (check.zone === ZONES.DENY || check.protected) {
    throw new VaultError(VAULT_ERRORS.PATH_ESCAPE,
      `restore 目标落入禁区：${target}（${check.reason}）`,
      { target, reason: check.reason, detail: check.detail });
  }
  if (isGitProtectedWrite(target) || containsGitSegment(target, policy.platform)) {
    throw new VaultError(VAULT_ERRORS.PATH_ESCAPE,
      `restore 禁止写入 .git 受保护路径：${target}`, { target, reason: 'git-protected' });
  }
  const link = firstLinkInChain(target, { platform: policy.platform, policy, fsApi: fsOps });
  if (link) {
    throw new VaultError(VAULT_ERRORS.PATH_ESCAPE,
      explicit
        ? `显式 targetPath 含 symlink/junction，拒绝写入：${link.path}`
        : `原路径在删除后变为 symlink/junction（TOCTOU），请显式指定安全 targetPath：${link.path}`,
      { target, reason: 'restore-link-toctou', explicit });
  }
  const inbound = findInboundLink(target, { platform: policy.platform, policy, fsApi: fsOps });
  if (inbound) {
    throw new VaultError(VAULT_ERRORS.PATH_ESCAPE,
      `restore 目标是入站链接指向目标，拒绝写入：${inbound.target}`,
      { target, reason: 'restore-inbound' });
  }
}

/**
 * 创建保险箱门面。
 * options: { vaultRoot, policy?, workspaceRoot?, maxSizeBytes?, retentionDays?, fsOps?, now? }
 */
export function createVault(options = {}) {
  const vaultRoot = resolve(asString(options.vaultRoot));
  if (!vaultRoot || vaultRoot === sep || /^[A-Za-z]:[\\/]?$/.test(vaultRoot)) {
    throw new VaultError(VAULT_ERRORS.PATH_ESCAPE, 'vaultRoot 不能为空或文件系统根');
  }
  const policy = options.policy ?? createPolicy({
    workspaceRoot: options.workspaceRoot ?? process.cwd(),
    tmp: options.tmp ?? undefined,
    dshHome: options.dshHome ?? undefined,
    protectedRoots: [...(options.protectedRoots ?? []), join(vaultRoot, '.staging')],
    fsApi: options.fsOps ?? {},
  });
  const store = createStore(vaultRoot, {
    maxSizeBytes: options.maxSizeBytes,
    retentionDays: options.retentionDays,
    fsOps: options.fsOps,
    now: options.now,
  });
  return Object.freeze({ vaultRoot, policy, store });
}

/**
 * safeDelete(sourcePaths, options?)：前置硬红线 → 生成 entryId → 移入 → 写 manifest。
 * 返回 { entries, refused }；单个源失败不回滚已成功条目，逐条给出可审计原因。
 */
export function safeDelete(vault, sourcePaths, options = {}) {
  const sources = Array.isArray(sourcePaths) ? sourcePaths : [sourcePaths];
  const entries = [];
  const refused = [];
  const fsOps = vault.store.config.fsOps;
  const reason = asString(options.reason ?? 'agent-requested');
  const kind = asString(options.kind ?? 'file');
  const now = options.now instanceof Date ? options.now : new Date();
  const dateDir = options.dateDir ?? dateDirOf(now);
  const maxSizeBytes = vault.store.config.maxSizeBytes;

  for (const source of sources) {
    let rawPath;
    let sourceLock = null;
    try {
      rawPath = asString(source);
      if (!rawPath) throw new VaultError(VAULT_ERRORS.NOT_FOUND, '源路径为空');
      // 重入互斥必须**先于**任何字节动作：并发重入同一路径（含父子重叠）时
      // 在 policy 预扫描之前的这一行就抛 ENTRY_BUSY，磁盘上什么都没动。
      sourceLock = acquireSourceLock(rawPath, { platform: policyPlatform(vault) });
      const safePath = assertSafeDeleteSource(rawPath, vault.policy, vault.vaultRoot, fsOps);
      if (!pathExists(safePath, fsOps)) {
        throw new VaultError(VAULT_ERRORS.NOT_FOUND, `源路径不存在：${safePath}`);
      }
      // 内嵌链接：目录预扫描 + 体积预检均永不跟随链接。
      let stats;
      try {
        const stat = (fsOps.lstat ?? lstatSync)(toLongFsPath(safePath));
        // 多硬链接单文件源：外部别名与保险箱副本共享同一 inode，隔离不成立，必须拒绝。
        if (isHardlinkedFile(stat)) {
          throw new VaultError(VAULT_ERRORS.HARDLINK_IN_SOURCE,
            `源文件是多硬链接文件（nlink=${stat.nlink}），移入后外部别名仍可改写，拒绝：${safePath}`,
            { path: safePath, nlink: stat.nlink });
        }
        if (stat.isDirectory()) {
          assertNoEmbeddedLinks(safePath, fsOps);
          stats = scanTree(safePath, fsOps);
        } else if (stat.isFile()) {
          // 文件源：policy 已判链上无链接；单文件摘要按父目录 scanTree 取（只含该文件）。
          stats = {
            fileCount: 1,
            totalBytes: stat.size,
            files: [{ path: safePath, size: stat.size, sha8: digestFileSync(safePath, fsOps).slice(0, 8) }],
            aggregateSha256: digestFileSync(safePath, fsOps),
          };
        } else {
          throw new VaultError(VAULT_ERRORS.LINK_IN_SOURCE,
            `源路径不是常规文件/目录，拒绝移入：${safePath}`, { path: safePath });
        }
      } catch (error) {
        if (error instanceof VaultError) throw error;
        throw new VaultError(VAULT_ERRORS.LINK_IN_SOURCE,
          `源路径预扫描失败（按最坏情况拒绝）：${error.message}`);
      }
      if (stats.totalBytes > maxSizeBytes) {
        throw new VaultError(VAULT_ERRORS.TOO_LARGE,
          `条目 ${stats.totalBytes} 字节超过上限 ${maxSizeBytes} 字节`);
      }

      const entryId = generateEntryId({ now, bytes: options.randomBytes ?? 8 });
      const moved = moveIntoVault({
        vaultRoot: vault.vaultRoot,
        entryId,
        sourcePath: safePath,
        dateDir,
        fsOps,
        now,
        maxSizeBytes,
        // 外层已持锁，避免自锁（同键二次 acquire 会被自己判成重入）。
        sourceLockHeld: sourceLock !== null,
      });
      const manifest = Object.freeze({
        entryId,
        originalPath: safePath,
        createdAt: now.toISOString(),
        expiresAt: new Date(now.getTime() + vault.store.config.retentionDays * 24 * 60 * 60 * 1000).toISOString(),
        fileCount: moved.stats.fileCount,
        totalBytes: moved.stats.totalBytes,
        sha256: moved.stats.aggregateSha256,
        reason,
        kind,
        dateDir,
        mode: moved.mode,
      });
      try {
        writeManifest(vault.vaultRoot, entryId, manifest, fsOps);
      } catch (error) {
        const recovery = recoverFromManifestWriteFailure({
          entryPath: moved.entryPath,
          sourcePath: safePath,
          mode: moved.mode,
          fsOps,
        });
        if (recovery.rolledBack) {
          throw new VaultError(
            isIoLockError(error) ? VAULT_ERRORS.IO_LOCKED : VAULT_ERRORS.EXDEV_RETRY,
            `写入 manifest 失败（${error?.code ?? 'unknown'}），已将源完整恢复原位可重试：${safePath}`,
            { path: safePath, stage: 'manifest-rollback', osCode: error?.code ?? 'unknown' },
          );
        }
        throw new VaultError(
          VAULT_ERRORS.EXDEV_RETRY,
          `数据已安全落入保险箱但 manifest 写入失败（${error?.code ?? 'unknown'}），已保留副本未删除：entryId=${entryId}, entryPath=${moved.entryPath}`,
          {
            entryId,
            entryPath: moved.entryPath,
            payloadPath: recovery.payloadPath,
            path: safePath,
            stage: 'manifest',
            osCode: error?.code ?? 'unknown',
            recoverable: true,
          },
        );
      }
      entries.push({ ...manifest, sourcePath: safePath });
    } catch (error) {
      refused.push({
        sourcePath: rawPath,
        code: error instanceof VaultError ? error.code : 'unexpected-error',
        reason: error instanceof VaultError ? (error.reason ?? error.code) : 'unexpected',
        detail: error?.message ?? String(error),
        ...(error instanceof VaultError && error.entryId ? { entryId: error.entryId } : {}),
        ...(error instanceof VaultError && error.entryPath ? { entryPath: error.entryPath } : {}),
        ...(error instanceof VaultError && error.payloadPath ? { payloadPath: error.payloadPath } : {}),
        ...(error instanceof VaultError && error.recoverable === true ? { recoverable: true } : {}),
      });
    } finally {
      // 百分百释放：IO_LOCKED / PATH_ESCAPE / 任意注入异常之后都必须能再次操作同一路径。
      releaseSourceLock(sourceLock);
    }
  }
  return { entries, refused };
}

/** listVault()：只读罗列，永不跟随内嵌链接。 */
export function listVault(vault) {
  return listEntries(vault.vaultRoot, vault.store.config.fsOps).map((entry) => ({ ...entry }));
}

/**
 * restore(entryId, { targetPath?, overwrite?, suggestedPath? }?)
 * 默认还原到 manifest.originalPath；必须重新过反向写禁区校验。
 */
export function restore(vault, entryId, options = {}) {
  assertValidEntryId(entryId);
  const entries = listVault(vault);
  const found = entries.find((entry) => entry.entryId === entryId);
  if (!found) throw new VaultError(VAULT_ERRORS.NOT_FOUND, `条目不存在：${entryId}`, { entryId });

  const explicit = typeof options.targetPath === 'string' && options.targetPath.length > 0;
  const useSuggestion = options.useSuggestedPath === true && typeof options.suggestedPath === 'string';
  const chosen = useSuggestion
    ? resolve(asString(options.suggestedPath))
    : explicit ? resolve(asString(options.targetPath)) : resolve(asString(found.originalPath));
  assertRestoreTarget(chosen, vault.policy, { explicit: explicit || useSuggestion, fsOps: vault.store.config.fsOps });

  // entryId 互斥：并发 restore 同一条目，或 restore 撞上正在被处理的条目，
  // 立刻 ENTRY_BUSY —— 绝不让两个操作同时往同一 targetPath 复制。
  const entryLock = acquireEntryLock(entryId);
  markInUse(vault.store, entryId);
  try {
    const result = restoreEntry(vault.store, entryId, {
      targetPath: chosen,
      overwrite: options.overwrite === true,
      entryLockHeld: entryLock !== null,
    });
    if (result.conflict) {
      // 冲突路径同样要过禁区校验；返回的建议路径是调用方下一次调用的显式 targetPath。
      assertRestoreTarget(result.suggestedPath, vault.policy, { explicit: true, fsOps: vault.store.config.fsOps });
      return {
        conflict: true,
        entryId,
        targetPath: result.targetPath,
        suggestedPath: result.suggestedPath,
        hint: '目标已存在；可用 suggestedPath 作为 targetPath 重试，或显式传 overwrite: true（仍受禁区约束）。',
      };
    }
    return { conflict: false, entryId, targetPath: result.targetPath, manifest: result.manifest };
  } finally {
    // 释放顺序与加锁顺序相反；两者幂等，任一抛错都不会漏放。
    unmarkInUse(vault.store, entryId);
    releaseEntryLock(entryLock);
  }
}

/** pruneVault()：过期 + 超容 FIFO 淘汰，跳过 in-use 与含内嵌链接的条目。 */
export function pruneVault(vault, options = {}) {
  return pruneEntries(vault.store, options);
}

/** 供门面消费的 SHA-256 工具（单一事实源在 store.mjs）。 */
export const vaultDigest = digestFileSync;

/** 安全建议路径生成器（单一事实源在 store.mjs）。 */
export const vaultSuggestPath = suggestRestorePath;

/** 还原目标预检（供工具层在不执行还原时做 dry-run 判定）。 */
export function checkVaultRestoreTarget(vault, targetPath, options = {}) {
  assertRestoreTarget(resolve(asString(targetPath)), vault.policy, { explicit: true, fsOps: vault.store.config.fsOps });
  return { allowed: true, targetPath: resolve(asString(targetPath)) };
}
