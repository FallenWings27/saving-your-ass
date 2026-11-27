// src/humanizer/measure.mjs — 现场受限体积测算器（零第三方运行依赖）。
//
// 用途：给白话影响卡提供「共 N 个文件，约 X」的机器实测事实。
// 安全不变量：
//   - 永不跟随 symlink / junction：lstat 判到链接只记录 { kind:'symlink', followed:false }
//     并跳过递归，因此链接环与跨盘链接都无法造成无界递归或目录穿越。
//   - maxFiles / maxDepth / maxMs / maxTargets 四重有界预算，超限置 truncated + 中文原因，
//     白话文案用「至少 … 约 …+」，绝不伪装成精确值。
//   - 目标根自身的 lstat 失败分两类：ENOENT/ENOTDIR ⇒ missing；其余（EACCES/EPERM…）⇒
//     status='unreadable' + truncated=true，严禁把「读不到」说成「不存在」。
//   - 链接根（目标自身就是 symlink）只记 { linkRoot:true, followed:false } 不递归，
//     card 层据此渲染「未跟随」，不会输出「共 0 个文件，约 0 B」。
//   - symlinks 明细数组守 20 条记录上限，但 symlinkTotal 记录未截断前的真实总数（先计后截），
//     summary 一律以 symlinkTotal 为准。
//   - Windows 长路径（>=240 字符）只在底层 fs 调用加 \\?\ 前缀；对外路径保持可读并经
//     redactText 脱敏。
//   - 只依赖 node:* 与 ../core/redact.mjs；纯只读测算，不做路径合法性裁决或写盘。

import {
  lstatSync as nativeLstatSync,
  readdirSync as nativeReaddirSync,
} from 'node:fs';
import { isAbsolute, posix, win32 } from 'node:path';

import { redactText, redactObject } from '../core/redact.mjs';

/** 默认预算（硬编码固定值，不随被测对象变化）。 */
export const DEFAULT_MEASURE_BUDGETS = Object.freeze({
  maxFiles: 5000,
  maxDepth: 8,
  maxMs: 150,
  maxTargets: 20,
});

const WIN_LONG_PATH_THRESHOLD = 240;
const BINARY_UNITS = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];

/**
 * 「不存在」的错误码闭集：只有这些码才能把目标判成 missing。
 * R4：EACCES / EPERM 等**读不到**的情况属于 unreadable（读取失败），
 * 严禁折叠成 missing——「读不到」与「不存在」对用户是完全不同的两件事。
 */
const MISSING_CODES = Object.freeze(new Set(['ENOENT', 'ENOTDIR']));

/** 状态 → 中文白话（避免 summary 里出现英文枚举原文）。 */
const STATUS_LABELS = Object.freeze({
  measured: '已实测',
  missing: '目标不存在',
  unreadable: '目标无法读取',
  unknown: '无法现场确认',
});

/** 目标根自身属性读不到时的固定原因（与 card.mjs 的 unreadable 文案对齐）。 */
const ROOT_UNREADABLE_REASON = '无法读取目标属性，无法预先盘点';

/** symlinks 明细数组的硬上限（先计后截：summary 用 symlinkTotal 的真实总数）。 */
const MAX_SYMLINK_RECORDS = 20;

const KNOWN_DYNAMIC_RE = /[*?[\]{}]|\$|\$\(|`|%\w+%|\{\{|\}\}|<[A-Za-z_][\w-]*>|(?:^|[\\/])~(?:$|[\\/])/;
const WIN_ABS_RE = /^[A-Za-z]:[\\/]/;
const UNC_RE = /^\\\\[^\\/?.\s][^\\]*\\/;
const DEVICE_RE = /^[\\/]{2}[?.][\\/]/;

/** 任意输入规范成字符串。 */
function asString(value) {
  if (typeof value === 'string') return value;
  if (typeof value === 'number' && Number.isFinite(value)) return String(value);
  return '';
}

/**
 * Windows 长路径底层前缀转换（与 vault.store.toLongFsPath 同语义，仅底层使用）。
 * 导出供负向控制测试直接验证「>=240 才加前缀」的阈值。
 */
export function toMeasureFsPath(pathValue, platform = process.platform) {
  const text = asString(pathValue);
  if (platform !== 'win32' || text.length < WIN_LONG_PATH_THRESHOLD) return text;
  if (DEVICE_RE.test(text)) return text;
  const unc = text.match(UNC_RE);
  if (unc !== null) return `\\\\?\\UNC\\${text.slice(2)}`;
  if (WIN_ABS_RE.test(text)) return `\\\\?\\${text}`;
  return text;
}

/** 人类可读字节数：1024 进制，去掉无意义的小数尾零。 */
export function formatBytes(bytes) {
  const n = Number(bytes);
  if (!Number.isFinite(n) || n <= 0) return '0 B';
  let value = n;
  let unit = 0;
  while (value >= 1024 && unit < BINARY_UNITS.length - 1) {
    value /= 1024;
    unit += 1;
  }
  if (unit === 0) return `${Math.round(value)} B`;
  return `${value.toFixed(2).replace(/\.00$/, '').replace(/(\.\d)0$/, '$1')} ${BINARY_UNITS[unit]}`;
}

/** 目标是否含动态/通配成分（=> unknown）。 */
function looksDynamic(p) {
  return KNOWN_DYNAMIC_RE.test(p);
}

/** 路径形态是否可作现场测算。 */
function isConcretePath(p) {
  return isAbsolute(p) || WIN_ABS_RE.test(p) || UNC_RE.test(p);
}

/** 预算归一：缺省取默认、逐项钳制为非负整数 / 正毫秒数。 */
function normalizeBudgets(options = {}) {
  const raw = options?.budgets ?? {};
  const pick = (key, min, max) => {
    const value = raw?.[key];
    if (value === undefined || value === null || value === '') return DEFAULT_MEASURE_BUDGETS[key];
    const n = Math.trunc(Number(value));
    if (!Number.isFinite(n)) return DEFAULT_MEASURE_BUDGETS[key];
    return Math.max(min, Math.min(max, n));
  };
  return {
    maxFiles: pick('maxFiles', 0, 100000),
    maxDepth: pick('maxDepth', 0, 100),
    maxMs: pick('maxMs', 0, 600000),
    maxTargets: pick('maxTargets', 1, 1000),
  };
}

/** 归一化注入的 fs 原语；注入的 mock 原样透传路径，默认实现才做长路径转换。 */
function normalizeFsApi(options = {}) {
  const injected = options?.fsApi ?? {};
  const platform = options?.platform ?? process.platform;
  const rawLstat = injected.lstatSync ?? injected.lstat ?? nativeLstatSync;
  const rawReaddir = injected.readdirSync ?? injected.readdir;
  const wrap = platform === 'win32' ? (p) => toMeasureFsPath(p, platform) : (p) => p;
  return {
    platform,
    lstat: (p) => rawLstat(wrap(p)),
    readdir: (p) => (rawReaddir
      ? rawReaddir(wrap(p))
      : nativeReaddirSync(wrap(p), { withFileTypes: true })),
  };
}

/** 真实「未跟随链接」总数（单一口径）：symlinkTotal 优先（先计后截），缺省退化为明细条数。 */
function resolveSymlinkTotal(result) {
  const recorded = Array.isArray(result?.symlinks) ? result.symlinks.length : 0;
  const declared = Number(result?.symlinkTotal);
  return Number.isFinite(declared) && declared > recorded ? Math.trunc(declared) : recorded;
}

/** 结果统一出口：全部字符串过 redactText（经 redactObject 递归），敏感路径不泄露。 */
function finalizeResult(result) {
  const rawSymlinks = Array.isArray(result.symlinks) ? result.symlinks : [];
  // 先计后截（R6）：symlinkTotal 记录未截断前的真实总数，明细数组另守 20 条记录上限。
  const symlinkTotal = resolveSymlinkTotal({ symlinks: rawSymlinks, symlinkTotal: result.symlinkTotal });
  const out = {
    ...result,
    input: asString(result.input),
    path: asString(result.path ?? result.input),
    skipped: Array.isArray(result.skipped)
      ? result.skipped.slice(0, 20).map((item) => ({ ...item }))
      : [],
    symlinks: rawSymlinks.slice(0, MAX_SYMLINK_RECORDS).map((item) => ({ ...item })),
    symlinkTotal,
  };
  return redactObject(out);
}

/** 未进入实际扫描时的占位结果。 */
function makeResult(input, status, reason, extra = {}) {
  const base = {
    input: asString(input),
    path: asString(extra.path ?? input),
    status,
    reason,
    fileCount: 0,
    dirCount: 0,
    totalBytes: 0,
    symlinks: [],
    symlinkTotal: 0,
    skipped: [],
    truncated: false,
    truncatedReason: null,
    summary: '',
    ...extra,
  };
  if (!base.summary && status !== 'measured') {
    base.summary = `${STATUS_LABELS[status] ?? STATUS_LABELS.unknown}：${reason}`;
  }
  return finalizeResult(base);
}

/** 白话量级文本；truncated 时明确「至少 / +」，含未跟随链接时附加提示。 */
function buildSummary(result) {
  const size = formatBytes(result.totalBytes);
  const dirs = result.dirCount > 0 ? `、${result.dirCount.toLocaleString('zh-CN')} 个子目录` : '';
  const linkCount = resolveSymlinkTotal(result);
  const linkNote = linkCount > 0 ? `，另含 ${linkCount} 个未跟随链接未计入` : '';
  if (result.truncated) {
    const reasonText = asString(result.truncatedReason);
    const reasonTag = reasonText.includes('无法读取')
      ? reasonText
      : `已达扫描上限${reasonText ? `，${reasonText}` : ''}`;
    return `至少 ${result.fileCount.toLocaleString('zh-CN')} 个文件${dirs}（${reasonTag}），约 ${size}+${linkNote}`;
  }
  const files = `${result.fileCount.toLocaleString('zh-CN')} 个文件`;
  if (result.status !== 'measured') return `${files}${dirs}，未能完成测算${linkNote}`;
  return `${files}${dirs}，约 ${size}${linkNote}`;
}

/** 递归扫描一个已确认存在的根目录；所有链接均跳过，绝不跟随。 */
function scanRoot(root, budgets, api, now, deadline) {
  const pathSep = api.platform === 'win32' ? '\\' : '/';
  const stats = { fileCount: 0, dirCount: 0, totalBytes: 0 };
  const symlinks = [];
  const skipped = [];
  let truncated = false;
  let truncatedReason = null;

  const markUnreadable = () => {
    truncated = true;
    truncatedReason = truncatedReason ?? '部分子目录或文件无法读取，当前仅统计可读下限';
  };

  const checkBudget = () => {
    if (truncated) return false;
    if (stats.fileCount >= budgets.maxFiles) {
      truncated = true;
      truncatedReason = `已达文件数上限 ${budgets.maxFiles}`;
      return false;
    }
    if (now() >= deadline) {
      truncated = true;
      truncatedReason = `已达时间上限 ${budgets.maxMs}ms`;
      return false;
    }
    return true;
  };

  const walk = (dir, depth) => {
    if (truncated || !checkBudget()) return;
    let entries;
    try {
      // 边界说明：单次 readdirSync 同步系统调用不可中断，maxMs 与 maxFiles 预算在条目与目录边界生效。
      entries = api.readdir(dir);
    } catch (error) {
      skipped.push({ path: dir, reason: `目录无法读取：${asString(error?.code ?? 'UNKNOWN')}`, kind: 'unreadable' });
      markUnreadable();
      return;
    }
    for (const entry of entries) {
      if (truncated) break;
      const name = asString(entry?.name ?? (typeof entry === 'string' ? entry : ''));
      if (name === '' || name === '.' || name === '..') continue;
      const child = `${dir}${pathSep}${name}`;
      let stat;
      try {
        stat = api.lstat(child);
      } catch (error) {
        skipped.push({ path: child, reason: `无法读取属性：${asString(error?.code ?? 'UNKNOWN')}`, kind: 'unreadable' });
        markUnreadable();
        continue;
      }
      // 链接与特殊文件：记录后跳过，绝不跟随（链接环/跨盘穿越在此被截断）。
      if (stat?.isSymbolicLink?.() === true
        || (stat?.isDirectory?.() === false && stat?.isFile?.() === false)) {
        symlinks.push({ kind: 'symlink', followed: false, path: child });
        skipped.push({ path: child, reason: '链接/特殊文件，未跟随', kind: 'symlink' });
        continue;
      }
      if (stat.isDirectory()) {
        stats.dirCount += 1;
        if (depth + 1 > budgets.maxDepth) {
          truncated = true;
          truncatedReason = `已达目录深度上限 ${budgets.maxDepth}`;
          break;
        }
        walk(child, depth + 1);
        continue;
      }
      if (stat.isFile()) {
        if (!checkBudget()) break;
        stats.fileCount += 1;
        const size = Number(stat.size);
        if (Number.isFinite(size) && size > 0) stats.totalBytes += size;
      }
    }
  };

  try {
    walk(root, 0);
  } catch (error) {
    skipped.push({ path: root, reason: `扫描中断：${asString(error?.code ?? 'UNKNOWN')}`, kind: 'error' });
    truncated = true;
    truncatedReason = truncatedReason ?? '扫描中断';
  }

  return { ...stats, symlinks, skipped, truncated, truncatedReason };
}

/** 单个目标的现场测算。 */
function measureOne(rawTarget, budgets, api, now, deadline, truncatedByTargetCount) {
  const input = asString(rawTarget);
  if (truncatedByTargetCount) {
    return makeResult(input, 'unknown', `目标数超过上限 ${budgets.maxTargets}，未纳入本次测算`, {
      truncated: true,
      truncatedReason: `已达目标数上限 ${budgets.maxTargets}`,
    });
  }
  if (input === '' || looksDynamic(input)) {
    return makeResult(input, 'unknown', '目标含动态/通配成分或为空，无法现场测算');
  }
  if (!isConcretePath(input)) {
    return makeResult(input, 'unknown', '目标不是明确的绝对路径，无法现场测算');
  }
  if (DEVICE_RE.test(input)) {
    return makeResult(input, 'unknown', '设备命名空间路径不接受现场测算');
  }

  // root 只用于底层 fs；对外 path 恒保留用户传入的可读原文（经 finalizeResult 脱敏）。
  // 必须按目标 platform 解析，避免 POSIX 宿主对显式注入 platform:'win32' 的盘符路径拼上宿主 cwd。
  const isWin = api.platform === 'win32';
  const pathMod = isWin ? win32 : posix;
  const root = pathMod.resolve(isWin ? input.replace(/\//g, '\\') : input.replace(/\\/g, '/'));
  let stat;
  try {
    stat = api.lstat(root);
  } catch (error) {
    const code = asString(error?.code ?? 'UNKNOWN');
    if (MISSING_CODES.has(code)) {
      return makeResult(input, 'missing', '目标不存在');
    }
    // R4：属性读不到（EACCES / EPERM / EIO 等）绝不能标成 missing，
    // 否则「读不到」会被用户读成「文件已经没了」。
    return makeResult(input, 'unreadable', `目标无法访问（${code}）`, {
      truncated: true,
      truncatedReason: ROOT_UNREADABLE_REASON,
      summary: '目标或部分内容无法读取，当前无法预先盘点',
    });
  }

  if (stat.isSymbolicLink()) {
    // R5：链接根不递归、不计体积；linkRoot 是与 card 层的显式契约，
    // 杜绝卡片把「没跟随的链接」渲染成「共 0 个文件，约 0 B」。
    return makeResult(input, 'measured', '目标是链接，未跟随', {
      linkRoot: true,
      symlinks: [{ kind: 'symlink', followed: false, path: input }],
      symlinkTotal: 1,
      summary: '目标是链接，未跟随（不会产生文件体积）',
    });
  }
  if (stat.isFile()) {
    const size = Number(stat.size);
    const totalBytes = Number.isFinite(size) && size > 0 ? size : 0;
    return makeResult(input, 'measured', '单文件', {
      fileCount: 1,
      dirCount: 0,
      totalBytes,
      summary: `1 个文件，约 ${formatBytes(totalBytes)}`,
    });
  }
  if (!stat.isDirectory()) {
    return makeResult(input, 'unknown', '目标不是普通文件或目录');
  }

  const scanned = scanRoot(root, budgets, api, now, deadline);
  const drafted = {
    input,
    path: input,
    status: 'measured',
    reason: '现场实测',
    fileCount: scanned.fileCount,
    dirCount: scanned.dirCount,
    totalBytes: scanned.totalBytes,
    // 先计后截（R6）：明细数组只留 MAX_SYMLINK_RECORDS 条记录，真实总数单独记进 symlinkTotal，
    // 于是 summary 与下游消费方拿到的是「25 个链接」而不是「20 条记录」。
    symlinks: scanned.symlinks.slice(0, MAX_SYMLINK_RECORDS),
    symlinkTotal: scanned.symlinks.length,
    skipped: scanned.skipped,
    truncated: scanned.truncated,
    truncatedReason: scanned.truncatedReason,
  };
  drafted.summary = buildSummary(drafted);
  return finalizeResult(drafted);
}

/**
 * 主入口：对 targets 逐个现场测算。
 * options: { budgets?, fsApi?, now?, platform? } —— 全部可注入夹具，便于负向控制。
 */
export function measureTargets(targets, options = {}) {
  const startedAt = typeof options.now === 'function' ? options.now() : Date.now();
  const budgets = normalizeBudgets(options);
  const api = normalizeFsApi(options);
  const now = typeof options.now === 'function' ? options.now : () => Date.now();
  const deadline = startedAt + budgets.maxMs;
  const list = Array.isArray(targets) ? targets : [targets];
  return list.map((target, index) => (
    measureOne(target, budgets, api, now, deadline, index >= budgets.maxTargets)
  ));
}
