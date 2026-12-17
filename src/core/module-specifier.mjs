// src/core/module-specifier.mjs — 纯本地模块说明符解析；不访问文件系统、不做闭包接线。
// 路径根、MSYS 盘符翻译复用 policy；local path 在此归一，canonicalKey 由闭包唯一计算。

import { posix, win32 } from 'node:path';
import { fileURLToPath } from 'node:url';
import { translateMsysPath } from './policy.mjs';

export const MODULE_SPECIFIER_REASONS = Object.freeze({
  INVALID_TYPE: 'invalid-type',
  EMPTY: 'empty-specifier',
  INVALID_URL: 'invalid-file-url',
  INVALID_ENCODING: 'invalid-percent-encoding',
  ENCODED_SEPARATOR: 'encoded-path-separator',
  ENCODED_TRAVERSAL: 'encoded-path-traversal',
  REMOTE_AUTHORITY: 'remote-file-authority',
  UNC_PATH: 'unc-path',
  UNMAPPED_MSYS: 'unmapped-msys-path',
  DRIVE_RELATIVE: 'drive-relative-path',
  MISSING_BASE: 'relative-path-without-base',
  INVALID_PATH: 'invalid-local-path',
  DYNAMIC_TARGET: 'dynamic-target',
});

const WIN_DRIVE_ABSOLUTE = /^[A-Za-z]:[\\/]/;
const WIN_UNC = /^(?:\\\\|\/\/)[^\\/]+[\\/][^\\/]+(?:[\\/]|$)/;
const ENCODED_SEPARATOR = /%(?:2f|5c)/i;
const ENCODED_DOT_TRAVERSAL = /(?:^|[\\/])(?:%2e|\.)(?:%2e|\.)(?:[\\/]|$)/i;
const CONTROL_CHARACTERS = /[\u0000-\u001f\u007f]/;

function invalid(reason) {
  return Object.freeze({ kind: 'invalid', reason });
}

function external() {
  return Object.freeze({ kind: 'external' });
}

function stripQueryHash(specifier) {
  const index = specifier.search(/[?#]/);
  return index < 0 ? specifier : specifier.slice(0, index);
}

function hasUncPrefix(path) {
  return WIN_UNC.test(path);
}

function isWinAbsolute(path) {
  return WIN_DRIVE_ABSOLUTE.test(path);
}

function normalizeLocalPath(path, { platform, base }) {
  if (CONTROL_CHARACTERS.test(path)) return invalid(MODULE_SPECIFIER_REASONS.INVALID_PATH);
  if (platform === 'win32') {
    if (hasUncPrefix(path)) return invalid(MODULE_SPECIFIER_REASONS.UNC_PATH);
    if (/^[A-Za-z]:(?![\\/]|$)/.test(path)) return invalid(MODULE_SPECIFIER_REASONS.DRIVE_RELATIVE);
    if (path.startsWith('\\')) return invalid(MODULE_SPECIFIER_REASONS.UNMAPPED_MSYS);
    if (path.startsWith('/') && !/^\/[A-Za-z](?:\/|$)/.test(path)) {
      return invalid(MODULE_SPECIFIER_REASONS.UNMAPPED_MSYS);
    }
    const translated = translateMsysPath(path, 'win32');
    const normalized = isWinAbsolute(translated)
      ? win32.resolve(translated)
      : typeof base === 'string' && isWinAbsolute(base)
        ? win32.resolve(base, translated)
        : null;
    if (!normalized || !isWinAbsolute(normalized)) return invalid(MODULE_SPECIFIER_REASONS.MISSING_BASE);
    return Object.freeze({ kind: 'local', path: normalized.toLowerCase() });
  }
  if (path.startsWith('\\\\')) return invalid(MODULE_SPECIFIER_REASONS.UNC_PATH);
  const normalized = posix.isAbsolute(path)
    ? posix.resolve(path)
    : typeof base === 'string' && posix.isAbsolute(base)
      ? posix.resolve(base, path)
      : null;
  if (!normalized) return invalid(MODULE_SPECIFIER_REASONS.MISSING_BASE);
  return Object.freeze({ kind: 'local', path: normalized });
}

function parseFileUrl(specifier, { platform, base }) {
  const withoutSuffix = stripQueryHash(specifier);
  // URL parsing normalizes encoded dot segments, so reject traversal in the raw URL first.
  if (ENCODED_DOT_TRAVERSAL.test(withoutSuffix)) return invalid(MODULE_SPECIFIER_REASONS.ENCODED_TRAVERSAL);

  let url;
  try {
    url = new URL(withoutSuffix);
  } catch {
    return invalid(MODULE_SPECIFIER_REASONS.INVALID_URL);
  }
  if (url.protocol !== 'file:' || url.username || url.password || url.port) {
    return invalid(MODULE_SPECIFIER_REASONS.INVALID_URL);
  }
  if (ENCODED_SEPARATOR.test(url.pathname)) return invalid(MODULE_SPECIFIER_REASONS.ENCODED_SEPARATOR);
  if (url.hostname && url.hostname.toLowerCase() !== 'localhost') {
    return invalid(MODULE_SPECIFIER_REASONS.REMOTE_AUTHORITY);
  }

  let decodedPath;
  try {
    // fileURLToPath is the single percent-decoding operation and applies Node's platform URL rules.
    decodedPath = fileURLToPath(url, { windows: platform === 'win32' });
  } catch (error) {
    return invalid(error instanceof URIError
      ? MODULE_SPECIFIER_REASONS.INVALID_ENCODING
      : MODULE_SPECIFIER_REASONS.INVALID_URL);
  }
  if (CONTROL_CHARACTERS.test(decodedPath)) return invalid(MODULE_SPECIFIER_REASONS.INVALID_PATH);
  if (hasUncPrefix(decodedPath)) return invalid(MODULE_SPECIFIER_REASONS.UNC_PATH);
  if (platform === 'win32' && decodedPath.startsWith('\\')) {
    return invalid(MODULE_SPECIFIER_REASONS.UNMAPPED_MSYS);
  }
  return normalizeLocalPath(decodedPath, { platform, base });
}

/**
 * Pure parser. Returns exactly one of {kind:'local',path}, {kind:'external'}, {kind:'invalid',reason}.
 * Options: platform ('posix'|'win32'), base (absolute directory for relative paths).
 */
export function resolveModuleSpecifier(specifier, { platform = process.platform, base } = {}) {
  if (typeof specifier !== 'string') return invalid(MODULE_SPECIFIER_REASONS.INVALID_TYPE);
  const raw = specifier.trim();
  if (!raw) return invalid(MODULE_SPECIFIER_REASONS.EMPTY);
  if (/^data:/i.test(raw)) return invalid(MODULE_SPECIFIER_REASONS.DYNAMIC_TARGET);
  if (/^(?:node|https?):/i.test(raw)) return external();
  // Package-manager / package subpath resolution is deliberately outside the local file closure.
  if (/(?:^|[\\/])node_modules(?:[\\/]|$)/i.test(raw)) return external();
  if (/^file:/i.test(raw)) return parseFileUrl(raw, { platform, base });
  if (/^[A-Za-z][A-Za-z\d+.-]*:/.test(raw)
    && !(platform === 'win32' && /^[A-Za-z]:/.test(raw))) return invalid(MODULE_SPECIFIER_REASONS.INVALID_URL);

  const path = stripQueryHash(raw);
  if (CONTROL_CHARACTERS.test(path)) return invalid(MODULE_SPECIFIER_REASONS.INVALID_PATH);
  if (hasUncPrefix(path)) return invalid(MODULE_SPECIFIER_REASONS.UNC_PATH);
  if (ENCODED_SEPARATOR.test(path)) return invalid(MODULE_SPECIFIER_REASONS.ENCODED_SEPARATOR);
  if (ENCODED_DOT_TRAVERSAL.test(path)) return invalid(MODULE_SPECIFIER_REASONS.ENCODED_TRAVERSAL);

  const winDriveRelative = platform === 'win32' && /^[A-Za-z]:(?![\\/]|$)/.test(path);
  if (winDriveRelative) return invalid(MODULE_SPECIFIER_REASONS.DRIVE_RELATIVE);
  const pathLike = /^(?:\.{1,2}[\\/]|[\\/])/.test(path)
    || (platform === 'win32' && /^[A-Za-z]:/.test(path));
  if (!pathLike) return external();
  return normalizeLocalPath(path, { platform, base });
}
