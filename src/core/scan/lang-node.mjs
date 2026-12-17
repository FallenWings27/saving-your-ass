// src/core/scan/lang-node.mjs — Node 源码静态风险扫描（fs 删除 / 写盘分级 / child_process / 动态派发）。
// ① 只产生信号不做裁决，复用 `shell-commands.mjs` 的 `classifyTarget()` 保持跨模块路径档位一致。
// ② 匹配在 `maskSourceCode` 掩码视图上做，实参从原文切出，避免注释/字符串误报与丢字面量。
// ③ 接收者必须证明是 fs/child_process（命名空间/require/解构/约定名），避免同名方法误伤。
// ④ P0 动态派发（`fs['rm'+'Sync']` / `eval` / `Function`）一律 `dynamic: true` + `critical|high`。
// ⑤ 同文件临时沙盒溯源（词法块作用域 fail-closed）降为 `low` + `meta.tempSandbox: true`。

import {
  callArgsAt, createFinding, excerpt, maskSourceCode, mergeFindings, nodeLiteral,
} from './common.mjs';
// 路径档位跨模块单一事实源：shell 与 node 两条链路必须对同一路径给出同一个档位。
import { classifyTarget } from './shell-commands.mjs';

// ── 公开常量 ───────────────────────────────────────────────────────────────

/** fs 删除类方法（同步与 Promise 形态）。 */
export const NODE_FS_DELETE_METHODS = Object.freeze([
  'rm', 'rmSync', 'unlink', 'unlinkSync', 'rmdir', 'rmdirSync',
]);

/** fs 写盘类方法。`rename` 单独参与「原子写」分级。 */
export const NODE_FS_WRITE_METHODS = Object.freeze([
  'writeFile', 'writeFileSync', 'appendFile', 'appendFileSync',
  'rename', 'renameSync', 'copyFile', 'copyFileSync', 'truncate', 'truncateSync',
  'symlink', 'symlinkSync', 'link', 'linkSync', 'cp', 'cpSync',
]);

/** child_process 方法（`fork` 也算：它启动的是 Node 子进程）。 */
export const NODE_CHILD_PROCESS_METHODS = Object.freeze([
  'exec', 'execSync', 'spawn', 'spawnSync', 'execFile', 'execFileSync', 'fork',
]);

/** `exec` 家族：它们的首参是一条**整句 shell 命令**，要递归进 `scanShellCommands`。 */
const SHELL_EXEC_METHODS = new Set(['exec', 'execSync']);

/** `spawn` 家族：首参是**程序名**，args 是数组（不是一句 shell）。 */
const ARGV_EXEC_METHODS = new Set(['spawn', 'spawnSync', 'execFile', 'execFileSync', 'fork']);

const FS_MODULE_NAMES = ['fs', 'node:fs', 'fs/promises', 'node:fs/promises'];
const CHILD_PROCESS_MODULE_NAMES = ['child_process', 'node:child_process'];

/** 约定俗成命名空间名（仅无显式导入声明时认领，不模糊匹配 `memfs` 等第三方库）。 */
const CONVENTIONAL_FS_NAMESPACES = new Set(['fs', 'fsp', 'fsPromises', 'nodeFs', 'fsApi', 'fsProm']);
const CONVENTIONAL_CHILD_NAMESPACES = new Set(['cp', 'childProcess', 'child_process', 'childProc']);

/** 路径档位 → 写盘/删除严重度基线（相对写盘为日常常态 low，相对删除为 medium）。 */
const WRITE_TIER_SEVERITY = {
  device: 'critical', root: 'critical', system: 'critical', credential: 'critical', home: 'critical',
  important: 'high', absolute: 'medium', parent: 'medium', relative: 'low',
};

const DELETE_TIER_SEVERITY = {
  device: 'critical', root: 'critical', system: 'critical', credential: 'critical', home: 'critical',
  important: 'high', absolute: 'high', parent: 'high', relative: 'medium',
};

/** 临时件特征：`os.tmpdir()`、`/tmp/x`、`x.tmp`、`out.partial`、`.swp`。 */
const TEMP_PATH = /(?:^|[\\/])(?:tmp|temp|\.tmp|\.temp|\.cache)(?:[\\/]|$)|\.(?:tmp|temp|partial|part|swp|swx|crdownload|download)$/i;

/** 删除/破坏关键字（用于判定 eval 载荷与动态派发是否落在高危语义上）。 */
const DESTRUCTIVE_KEYWORD = /\b(rm|rmSync|unlink|unlinkSync|rmdir|rmdirSync|del|erase|rd|Remove-Item|rimraf|writeFile|writeFileSync|appendFile|truncate|Delete|Format|mkfs)\b/i;

const SEVERITY_RANK = Object.freeze({ info: 0, low: 1, medium: 2, high: 3, critical: 4 });

function raise(severity, floor) {
  return SEVERITY_RANK[severity] >= SEVERITY_RANK[floor] ? severity : floor;
}

/** 紧凑 finding 构造器（语义与 `common.mjs` 的 `createFinding` 完全一致）。 */
function make(ruleId, severity, category, message, redirectHint, line, extra) {
  return createFinding({ ruleId, severity, category, message, redirectHint, line, ...(extra ?? {}) });
}

// ── 掩码与位置工具 ─────────────────────────────────────────────────────────

/** 该下标在原文里是不是「代码」（掩码视图上非空格 ⇒ 代码）。 */
const isCode = (masked, index) => index >= 0 && index < masked.length && masked[index] !== ' ' && masked[index] !== '\n';

function lineOf(source, index) {
  let line = 1;
  for (let at = 0; at < index && at < source.length; at += 1) if (source[at] === '\n') line += 1;
  return line;
}

/** 解析 `endIndex` 之前的接收者表达式（alias / require call / 链式访问；裸调用返回 null）。 */
function receiverChainBefore(masked, source, endIndex) {
  let cursor = endIndex - 1;
  while (cursor >= 0 && /\s/.test(masked[cursor])) cursor -= 1;
  if (cursor < 0) return null;

  // A：`)` 结尾 → 调用链，回退到配对的 `(`，再取被调者
  if (masked[cursor] === ')') {
    let depth = 0;
    let open = cursor;
    for (; open >= 0; open -= 1) {
      if (masked[open] === ')') depth += 1;
      else if (masked[open] === '(') {
        depth -= 1;
        if (depth === 0) break;
      }
    }
    if (open < 0) return null;
    let calleeEnd = open - 1;
    while (calleeEnd >= 0 && /\s/.test(masked[calleeEnd])) calleeEnd -= 1;
    let calleeStart = calleeEnd;
    while (calleeStart >= 0 && /[\w$]/.test(masked[calleeStart])) calleeStart -= 1;
    const name = masked.slice(calleeStart + 1, calleeEnd + 1);
    if (name.length === 0) return null;
    // `module.require('fs')` 之类：以最左段为准
    const outer = receiverChainBefore(masked, source, calleeStart + 1);
    if (outer !== null && outer.kind === 'alias') return { kind: 'call', name, arg: source.slice(open + 1, cursor).trim(), owner: outer.name };
    return { kind: 'call', name, arg: source.slice(open + 1, cursor).trim() };
  }

  // B：标识符结尾 → 收集整条 `a.b.c` 链
  if (/[\w$]/.test(masked[cursor])) {
    let start = cursor;
    while (start >= 0 && /[\w$]/.test(masked[start])) start -= 1;
    const name = masked.slice(start + 1, cursor + 1);
    let dot = start;
    while (dot >= 0 && /\s/.test(masked[dot])) dot -= 1;
    if (dot >= 0 && masked[dot] === '.') {
      const inner = receiverChainBefore(masked, source, dot);
      if (inner === null) return { kind: 'alias', name };
      if (inner.kind === 'alias') return { kind: 'alias', name: `${inner.name}.${name}` };
      return inner; // `require('fs').promises` → 仍是那个 require 调用
    }
    return { kind: 'alias', name };
  }
  return null;
}

/** 方法名 `nameStart` 左侧的接收者；紧邻不是 `.` 时说明是裸调用。 */
function receiverAt(masked, source, nameStart) {
  let cursor = nameStart - 1;
  while (cursor >= 0 && /\s/.test(masked[cursor])) cursor -= 1;
  if (cursor < 0 || masked[cursor] !== '.') return { kind: 'bare', name: null };
  return receiverChainBefore(masked, source, cursor) ?? { kind: 'bare', name: null };
}

/** 模块字符串字面量（`'fs'` / `"node:fs"`）→ 去掉引号与 `node:` 前缀的模块名。 */
function moduleNameOf(raw) {
  const literal = nodeLiteral(raw);
  if (literal.literal !== true) return null;
  return literal.text.replace(/^node:/, '');
}

/**
 * 收集一个模块的别名：命名空间名（`fs` / `fsp`）与解构出来的裸方法名（`rmSync`）。
 * 只在**代码位置**认（`isCode`），避免把注释里的一句 `const fs = require('fs')` 当真。
 */
function collectModuleAliases(source, masked, moduleNames) {
  const namespaces = new Set();
  const bareMethods = new Set();
  const renamed = new Map(); // 解构改名：本地名 → 原方法名（`execSync as run`）
  const specifier =`(?:${moduleNames.map((name) => name.replace(/[/:]/g, '\\$&')).join('|')})`;
  const fromPattern = new RegExp(`from\\s*['"]${specifier}['"]`, 'g');

  const addDestructured = (body) => {
    for (const piece of String(body).split(',')) {
      const part = piece.trim();
      if (part.length === 0) continue;
      const alias = /^([A-Za-z_$][\w$]*)\s+as\s+([A-Za-z_$][\w$]*)$/.exec(part);
      bareMethods.add(alias === null ? part : alias[2]);
      if (alias !== null) renamed.set(alias[2], alias[1]);
    }
  };

  // import fs from 'fs' / import * as fs from 'node:fs' / import fs, { rm } from 'fs'
  for (const match of source.matchAll(/import\s+(?:\*\s+as\s+)?([A-Za-z_$][\w$]*)\s*(?:,\s*\{([^}]*)\})?\s*from\s*['"](?:node:)?[\w/]+['"]/g)) {
    if (!isCode(masked, match.index)) continue;
    if (!fromPattern.test(match[0])) continue;
    fromPattern.lastIndex = 0;
    namespaces.add(match[1]);
    if (typeof match[2] === 'string') addDestructured(match[2]);
  }
  // import { rm, rmSync as wipe } from 'node:fs'
  for (const match of source.matchAll(/import\s*\{([^}]*)\}\s*from\s*['"](?:node:)?[\w/]+['"]/g)) {
    if (!isCode(masked, match.index) || !fromPattern.test(match[0])) continue;
    fromPattern.lastIndex = 0;
    addDestructured(match[1]);
  }
  // const fs = require('fs') / const fsp = require('node:fs/promises')
  for (const match of source.matchAll(/(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*require\(\s*(['"][^'"]+['"])\s*\)/g)) {
    if (!isCode(masked, match.index)) continue;
    const name = moduleNameOf(match[2]);
    if (name !== null && moduleNames.some((candidate) => candidate.replace(/^node:/, '') === name)) namespaces.add(match[1]);
  }
  // const { rmSync, promises: fsp } = require('fs')
  for (const match of source.matchAll(/(?:const|let|var)\s*\{([^}]*)\}\s*=\s*require\(\s*(['"][^'"]+['"])\s*\)/g)) {
    if (!isCode(masked, match.index)) continue;
    const name = moduleNameOf(match[2]);
    if (name === null || !moduleNames.some((candidate) => candidate.replace(/^node:/, '') === name)) continue;
    for (const piece of match[1].split(',')) {
      const part = piece.trim();
      if (part.length === 0) continue;
      const alias = /^([A-Za-z_$][\w$]*)\s*:\s*([A-Za-z_$][\w$]*)$/.exec(part);
      if (alias === null) bareMethods.add(part);
      else if (alias[1] === 'promises') namespaces.add(alias[2]); // `promises: fsp` 是命名空间，不是方法
      else { bareMethods.add(alias[2]); renamed.set(alias[2], alias[1]); }
    }
  }
  // const fsp = fs.promises / const fsp = require('fs').promises
  for (const match of source.matchAll(/(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*([A-Za-z_$][\w$]*)\.promises\b/g)) {
    if (isCode(masked, match.index) && namespaces.has(match[2])) namespaces.add(match[1]);
  }
  // `unresolved`：本文件没有任何 fs 声明。此时 `fs.xxx` 仍按约定名认领（见 CONVENTIONAL_FS_NAMESPACES），
  // 否则「只送一段片段来扫」的场景（`fs.rmSync('/x')`）会整片漏检。
  return { namespaces, bareMethods, renamed, unresolved: namespaces.size === 0 && bareMethods.size === 0 };
}

/** 接收者是否指向目标模块（显式别名优先，无声明时仅认专名）。 */
function receiverIsModule(receiver, aliases, moduleNames, conventional) {
  if (receiver === null || receiver.kind === 'bare') return false;
  if (receiver.kind === 'call') {
    if (receiver.name !== 'require' || receiver.arg === undefined) return false;
    const name = moduleNameOf(receiver.arg);
    return name !== null && moduleNames.some((candidate) => candidate.replace(/^node:/, '') === name);
  }
  if (typeof receiver.name !== 'string') return false;
  const base = receiver.name.replace(/\.promises$/, '');
  if (aliases.namespaces.has(base) || aliases.namespaces.has(receiver.name)) return true;
  // 无声明时：`fs.rmSync` / `fs.promises.rm` / `fsp.rm` 按约定名认领
  return aliases.unresolved === true && conventional.has(base);
}

/** 裸调用是否指向标准库：有解构导入即认，无声明片段仅认 `*Sync` 强绑定方法。 */
function bareIsStdlib(aliases, method) {
  if (aliases.bareMethods.has(method)) return true;
  return aliases.unresolved === true && /Sync$/.test(method);
}

/** fs 调用点判定（命名空间调用 / 解构后的裸调用 / 片段扫描的 Sync 裸调用）。 */
function isFsCall(site, aliases, method) {
  if (receiverIsModule(site.receiver, aliases, FS_MODULE_NAMES, CONVENTIONAL_FS_NAMESPACES)) return true;
  return (site.receiver === null || site.receiver.kind === 'bare') && bareIsStdlib(aliases, method);
}

/** child_process 调用点判定。 */
function isChildCall(site, aliases, method) {
  if (receiverIsModule(site.receiver, aliases, CHILD_PROCESS_MODULE_NAMES, CONVENTIONAL_CHILD_NAMESPACES)) return true;
  return (site.receiver === null || site.receiver.kind === 'bare') && bareIsStdlib(aliases, method);
}

/** 方法名 → `[调用名, 原方法]` 条目（含解构/导入改名；改名只认裸调用，由调用方判接收者）。 */
function aliasedEntries(methods, aliases) {
  const entries = methods.map((method) => [method, method]);
  for (const [name, method] of aliases.renamed) if (methods.includes(method)) entries.push([name, method]);
  return entries;
}

/**
 * 扫某个方法名的全部调用点（接收者 + 实参）。
 * @returns {{index: number, args: string[], receiver: object}[]}
 */
function callSitesOf(source, masked, method) {
  const out = [];
  const pattern = new RegExp(`(?<![\\w$])${method.replaceAll('$', '\\$')}\\s*\\(`, 'g');
  let match = pattern.exec(masked);
  while (match !== null) {
    const nameStart = match.index;
    // 掩码视图上 `fs.rm(` 的方法名位置仍是代码（标识符不被抹白），所以直接判 isCode 即可
    if (isCode(masked, nameStart)) {
      const openIndex = masked.indexOf('(', match.index + match[0].length - method.length - 1);
      const call = openIndex >= 0 ? callArgsAt(source, openIndex) : null;
      if (call !== null) out.push({ index: nameStart, args: call.args, receiver: receiverAt(masked, source, nameStart) });
    }
    match = pattern.exec(masked);
  }
  return out;
}

/** 单个实参的 JS 字面量判定（不含插值的字符串字面量；`./` 与 `..` 交给下游 policy）。 */
function literalOf(raw) {
  const text = String(raw ?? '').trim();
  if (text.length < 2) return { literal: false, value: null, why: '空实参' };
  const quote = text[0];
  if ((quote !== "'" && quote !== '"' && quote !== '`') || text[text.length - 1] !== quote) {
    return { literal: false, value: null, why: text.startsWith('`') ? '模板字符串含插值' : '不是字符串字面量（变量/拼接/调用）' };
  }
  const body = text.slice(1, -1);
  if (quote === '`' && body.includes('${')) return { literal: false, value: null, why: '模板字符串含插值' };
  // 只还原「被引号包住的引号」，不动反斜杠：Windows 路径里的 `\` 必须原样保留
  const escaped = quote === '`' ? quote : `\\${quote}`;
  return { literal: true, value: quote === '`' ? body : body.split(escaped).join(quote), why: '' };
}

/** 一条路径目标：字面量直接用，动态则保留一段原文当证据（`dynamic: true` 让下游 fail-closed）。 */
function targetOf(raw) {
  const literal = literalOf(raw);
  if (literal.literal) return { path: literal.value, dynamic: false };
  return { path: String(raw ?? '').trim().slice(0, 120), dynamic: true };
}

// ── 同文件临时沙盒溯源（词法块作用域 fail-closed） ────────────────────────
// 种子：mkdtemp[Sync](join(tmpdir(), '<单段安全名>'))（含先 join 后 mkdtemp）；
// 传播：join(<已证实>, '<安全段>' | <安全 for-of 字面量循环变量>)、唯一 return 工厂、未导出单文件助手形参；
// 失效：let/var/再赋值/解构、同作用域重声明、遮蔽/TDZ/越界、process.env.TMP* 赋值、花括号不平衡；
// 消费只看写/删目标位次（rm*/write*/truncate* 第一参；cp*/copyFile*/rename* 第二参）。

const isSafeTempPrefix = (v) => { const t = String(v ?? ''); return t.length > 0 && !t.includes('..') && !/[\\/:]/.test(t) && !t.includes('$'); };
const isSafeSubPathSegment = (v) => { const t = String(v ?? ''); return t.length > 0 && t !== '.' && t !== '..' && !/^[\\/]/.test(t) && !/^[A-Za-z]:/.test(t) && !t.includes('..') && !t.includes(':') && !t.includes('$'); };
const identOf = (raw) => { const t = String(raw ?? '').trim(); return /^[A-Za-z_$][\w$]*$/.test(t) ? t : null; };
const memberKeyOf = (raw) => { const m = /^([A-Za-z_$][\w$]*)\s*\.\s*([A-Za-z_$][\w$]*)$/.exec(String(raw ?? '').trim()); return m === null ? null : `${m[1]}.${m[2]}`; };
/** 严格解析完整调用 `[前缀.]名字(参数…)`，调用后不得有尾随表达式。 */
function parseWholeCall(text) {
  const raw = String(text ?? '').trim();
  const head = /^(?:([A-Za-z_$][\w$]*)\s*\.\s*)?([A-Za-z_$][\w$]*)\s*\(/.exec(raw);
  if (head === null) return null;
  const call = callArgsAt(raw, head[0].length - 1);
  if (call === null || raw.slice(call.end + 1).trim().length !== 0) return null;
  return { qualifier: head[1] ?? null, name: head[2], args: call.args };
}
const MKDTEMP_QUALIFIERS = new Set(['fs', 'fsp', 'fsPromises', 'nodeFs', 'fsApi', 'fsProm']);
const PATH_QUALIFIERS = new Set(['path', 'pathApi', 'nodePath', 'posix', 'win32']);
const OS_QUALIFIERS = new Set(['os', 'nodeOs']);
function isTmpdirCall(text) { const c = parseWholeCall(text); return c !== null && c.name === 'tmpdir' && c.args.length === 0 && (c.qualifier === null || OS_QUALIFIERS.has(c.qualifier)); }
function joinArgsOf(text) { const c = parseWholeCall(text); return c !== null && c.name === 'join' && c.args.length >= 2 && (c.qualifier === null || PATH_QUALIFIERS.has(c.qualifier)) ? c.args : null; }
function staticLiteralOf(raw) { const l = literalOf(raw); return l.literal ? l.value : null; }
function isTempRootPrefixExpression(text) { const a = joinArgsOf(text); if (a === null || a.length !== 2 || !isTmpdirCall(a[0])) return false; const p = staticLiteralOf(a[1]); return p !== null && isSafeTempPrefix(p); }

/** `[await] [fs.]mkdtemp[Sync](<根前缀 | 已证实绑定>)`。 */
function isMkdtempExpression(text, proven) {
  const raw = String(text ?? '').trim().replace(/^await\s+/, '');
  const call = parseWholeCall(raw);
  if (call === null) return false;
  if (call.name !== 'mkdtemp' && call.name !== 'mkdtempSync') return false;
  if (call.qualifier !== null && !MKDTEMP_QUALIFIERS.has(call.qualifier)) return false;
  if (call.args.length !== 1) return false;
  const arg = call.args[0];
  if (isTempRootPrefixExpression(arg)) return true;
  const ident = identOf(arg);
  if (ident === null) return false;
  return typeof proven === 'function' ? proven(ident) : proven.has(ident);
}

/** `join(<已证实目录或对象属性>, '<安全段>' | <安全段常量/循环变量>, …)`：沙盒内的子路径。 */
function isSubPathExpression(text, proven, segmentProven) {
  const args = joinArgsOf(text);
  if (args === null) return false;
  const hasDir = typeof proven === 'function' ? proven : (id) => proven.has(id);
  const hasSeg = typeof segmentProven === 'function' ? segmentProven : () => false;
  const head = identOf(args[0]) ?? memberKeyOf(args[0]);
  if (head === null || !hasDir(head)) return false;
  for (let i = 1; i < args.length; i += 1) {
    const seg = staticLiteralOf(args[i]);
    if (seg !== null) { if (!isSafeSubPathSegment(seg)) return false; continue; }
    const segIdent = identOf(args[i]);
    if (segIdent === null || !hasSeg(segIdent)) return false;
  }
  return true;
}

/** 语句结束位置（`;` / 换行 / 顶层逗号），在掩码视图上判，避免字符串里的分号截断。 */
function statementEndAt(source, masked, from, skipLeadingNewline = false) {
  let depth = 0;
  let at = from;
  if (skipLeadingNewline) while (at < masked.length && /\s/.test(masked[at])) at += 1;
  for (; at < masked.length; at += 1) {
    const char = masked[at];
    if (char === '(' || char === '[' || char === '{') depth += 1;
    else if (char === ')' || char === ']' || char === '}') {
      if (depth === 0) return at;
      depth -= 1;
    } else if (depth === 0 && (char === ';' || char === '\n' || char === ',')) {
      if (char === '\n' && skipLeadingNewline) {
        let prev = at - 1;
        while (prev >= from && (masked[prev] === ' ' || masked[prev] === '\t')) prev -= 1;
        if (prev >= from + 1 && masked[prev] === '>' && masked[prev - 1] === '=') continue;
      }
      return at;
    }
  }
  return masked.length;
}

/** 某个 `=` 是不是声明形态（前面紧邻 `const` / `let` / `var`）。 */
function isDeclarationSite(masked, index) {
  return /(?<![\w$.])(?:const|let|var)\s+$/.test(masked.slice(Math.max(0, index - 16), index));
}

/**
 * 不可恢复的黑名单：出现 `let`/`var`/非声明赋值/解构声明的标识符**永久**失去临时沙盒身份。
 * （跨作用域同名 `const` 由词法块作用域树各自独立判，不再全文件一刀切。）
 */
export function tempSandboxBlacklist(source, masked) {
  const out = new Set();
  for (const m of masked.matchAll(/(?<![\w$.])(?:let|var)\s+([A-Za-z_$][\w$]*)/g)) out.add(m[1]);
  for (const m of masked.matchAll(/(?<![\w$.])([A-Za-z_$][\w$]*)\s*(?:[-+*/%&|^]|\*\*|<<|>>>?|\?\?|\|\||&&)?=(?!=)/g)) {
    if (!isDeclarationSite(masked, m.index)) out.add(m[1]);
  }
  for (const m of masked.matchAll(/(?<![\w$.])(?:const|let|var)\s*(?:\{([^{}]*)\}|\[([^[\]]*)\])/g)) {
    for (const piece of String(m[1] ?? m[2] ?? '').split(',')) {
      const ident = identOf(piece.split(':').pop().split('=')[0]);
      if (ident !== null) out.add(ident);
    }
  }
  return out;
}

function matchingClose(masked, openIndex, openCh, closeCh, step = 1) {
  let depth = 0;
  for (let at = openIndex; at >= 0 && at < masked.length; at += step) {
    if (masked[at] === openCh) depth += 1;
    else if (masked[at] === closeCh && --depth === 0) return at;
  }
  return -1;
}

const skipWs = (t, i) => { while (i < t.length && /\s/.test(t[i])) i += 1; return i; };
const prevWs = (t, i) => { i -= 1; while (i >= 0 && /\s/.test(t[i])) i -= 1; return i; };

function splitTopLevelCommas(text) {
  const parts = [];
  let cur = '';
  let depth = 0;
  for (let at = 0; at < text.length; at += 1) {
    const ch = text[at];
    if (ch === "'" || ch === '"' || ch === '`') {
      let end = at + 1;
      while (end < text.length && text[end] !== ch) end += text[end] === '\\' ? 2 : 1;
      cur += text.slice(at, Math.min(end + 1, text.length));
      at = Math.min(end, text.length - 1);
      continue;
    }
    if (ch === '(' || ch === '[' || ch === '{') depth += 1;
    else if (ch === ')' || ch === ']' || ch === '}') depth -= 1;
    if (ch === ',' && depth === 0) { parts.push(cur.trim()); cur = ''; continue; }
    cur += ch;
  }
  if (cur.trim().length > 0) parts.push(cur.trim());
  return parts;
}

function topLevelCharIndex(text, target) {
  let depth = 0;
  for (let at = 0; at < text.length; at += 1) {
    const ch = text[at];
    if (ch === '(' || ch === '[' || ch === '{') depth += 1;
    else if (ch === ')' || ch === ']' || ch === '}') depth -= 1;
    else if (depth === 0 && ch === target) return at;
  }
  return -1;
}

function collectPatternIdents(raw, out) {
  const text = String(raw ?? '').trim().replace(/^\.\.\.\s*/, '');
  if (!text) return;
  if (/^[A-Za-z_$][\w$]*$/.test(text)) { out.push(text); return; }
  const isArr = text.startsWith('[') && text.endsWith(']');
  const isObj = !isArr && text.startsWith('{') && text.endsWith('}');
  if (!isArr && !isObj) return;
  for (const item of splitTopLevelCommas(text.slice(1, -1))) {
    const clean = item.trim().replace(/^\.\.\.\s*/, '');
    const colon = isObj ? topLevelCharIndex(clean, ':') : -1;
    const rhs = colon >= 0 ? clean.slice(colon + 1) : clean;
    const eq = topLevelCharIndex(rhs, '=');
    collectPatternIdents(eq >= 0 ? rhs.slice(0, eq) : rhs, out);
  }
}

function parseParamList(rawParams) {
  const out = [];
  for (const piece of splitTopLevelCommas(String(rawParams ?? '').trim())) {
    if (!piece) continue;
    const eq = topLevelCharIndex(piece, '=');
    const lhs = (eq >= 0 ? piece.slice(0, eq) : piece).trim();
    const simple = eq < 0 && !lhs.startsWith('...') && /^[A-Za-z_$][\w$]*$/.test(lhs);
    const bound = [];
    collectPatternIdents(lhs, bound);
    out.push({ name: simple ? lhs : null, simple, bound });
  }
  return out;
}

function parseStaticSafeSegmentArray(raw) {
  const text = String(raw ?? '').trim();
  if (!text.startsWith('[') || !text.endsWith(']')) return false;
  const parts = splitTopLevelCommas(text.slice(1, -1));
  return parts.length > 0 && !parts.some((p) => p.length === 0)
    && parts.every((el) => { const lit = staticLiteralOf(el); return lit !== null && isSafeSubPathSegment(lit); });
}

function recordDecl(scope, name, info) {
  if (!name) return;
  const prev = scope.decls.get(name);
  if (prev !== undefined) { prev.duplicate = true; prev.proven = false; prev.factoryProven = false; return; }
  scope.decls.set(name, {
    name, scopeId: scope.id, declIndex: info.declIndex ?? scope.start,
    usableFrom: info.usableFrom ?? scope.start, expr: info.expr ?? null, rhsStart: info.rhsStart ?? 0,
    proven: false, factoryProven: false, shadowOnly: info.shadowOnly === true, duplicate: false,
  });
}

/** 在掩码视图上建立词法块作用域树；花括号不平衡时返回 `null`（fail-closed）。 */
function buildScopeTree(source, masked) {
  const scopes = [{ id: 0, parent: -1, start: 0, end: masked.length, decls: new Map(), segmentVars: new Map() }];
  const scopeByStart = new Map([[0, 0]]);
  const stack = [0];
  for (let at = 0; at < masked.length; at += 1) {
    if (masked[at] === '{') {
      const id = scopes.length;
      scopes.push({ id, parent: stack[stack.length - 1], start: at, end: -1, decls: new Map(), segmentVars: new Map() });
      scopeByStart.set(at, id);
      stack.push(id);
    } else if (masked[at] === '}') {
      if (stack.length <= 1) return null;
      scopes[stack.pop()].end = at + 1;
    }
  }
  if (stack.length !== 1) return null;

  const scopeAt = (index) => {
    let best = 0;
    let bestSpan = scopes[0].end - scopes[0].start;
    for (let id = 1; id < scopes.length; id += 1) {
      const s = scopes[id];
      if (s.start <= index && index < s.end && (s.end - s.start) <= bestSpan) { best = id; bestSpan = s.end - s.start; }
    }
    return best;
  };
  const addVirtualScope = (parentId, start, end) => {
    const safeEnd = Math.max(start, end);
    const id = scopes.length;
    for (const s of scopes) if (s.parent === parentId && s.start >= start && s.end <= safeEnd) s.parent = id;
    scopes.push({ id, parent: parentId, start, end: safeEnd, decls: new Map(), segmentVars: new Map() });
    return id;
  };

  const arrowBodies = new Map();
  for (let idx = masked.indexOf('=>'); idx >= 0; idx = masked.indexOf('=>', idx + 2)) {
    const left = prevWs(masked, idx);
    if (left < 0) continue;
    let rawParams = null;
    if (masked[left] === ')') {
      const open = matchingClose(masked, left, ')', '(', -1);
      if (open >= 0) rawParams = masked.slice(open + 1, left);
    } else if (/[\w$]/.test(masked[left])) {
      let s = left;
      while (s >= 0 && /[\w$]/.test(masked[s])) s -= 1;
      const ident = masked.slice(s + 1, left + 1);
      if (/^[A-Za-z_$][\w$]*$/.test(ident)) rawParams = ident;
    }
    const bodyFirst = rawParams === null ? masked.length : skipWs(masked, idx + 2);
    if (bodyFirst >= masked.length) continue;
    const isBlock = masked[bodyFirst] === '{';
    const bodyScopeId = isBlock ? scopeByStart.get(bodyFirst) : addVirtualScope(scopeAt(idx), bodyFirst, statementEndAt(source, masked, bodyFirst, true));
    if (bodyScopeId === undefined) continue;
    arrowBodies.set(idx, bodyScopeId);
    for (const p of parseParamList(rawParams)) for (const n of p.bound) recordDecl(scopes[bodyScopeId], n, { usableFrom: isBlock ? bodyFirst + 1 : bodyFirst, shadowOnly: true });
  }

  const fnInfos = [];
  for (const m of masked.matchAll(/(?<![\w$.])function\s*(?:\*\s*)?([A-Za-z_$][\w$]*)?\s*\(/g)) {
    const openParen = m.index + m[0].length - 1;
    const closeParen = matchingClose(masked, openParen, '(', ')');
    const openBrace = closeParen >= 0 ? skipWs(masked, closeParen + 1) : -1;
    const bodyScopeId = openBrace >= 0 && masked[openBrace] === '{' ? scopeByStart.get(openBrace) : undefined;
    const closeBrace = openBrace >= 0 ? matchingClose(masked, openBrace, '{', '}') : -1;
    if (bodyScopeId === undefined || closeBrace < 0) continue;
    const params = parseParamList(masked.slice(openParen + 1, closeParen));
    for (const p of params) for (const n of p.bound) recordDecl(scopes[bodyScopeId], n, { usableFrom: openBrace + 1, shadowOnly: !p.simple });
    const name = m[1] ?? '';
    const nameStart = name.length > 0 ? m.index + m[0].indexOf(name, 8) : -1;
    const declScope = scopeAt(m.index);
    let fnDecl = null;
    if (name.length > 0) {
      const before = masked.slice(Math.max(0, m.index - 24), m.index);
      if (!/[=(,:[\?!+&|]\s*(?:async\s+)?$/.test(before) && !/(?<![\w$])return\s+(?:async\s+)?$/.test(before)) {
        recordDecl(scopes[declScope], name, { declIndex: m.index, usableFrom: scopes[declScope].start, shadowOnly: false });
        fnDecl = scopes[declScope].decls.get(name);
      }
    }
    fnInfos.push({ name, nameStart, declStart: m.index, declScope, openBrace, bodyClose: closeBrace, bodyScopeId, params, decl: fnDecl });
  }

  for (const m of masked.matchAll(/(?<![\w$.])catch\s*\(/g)) {
    const openParen = m.index + m[0].length - 1;
    const closeParen = matchingClose(masked, openParen, '(', ')');
    const openBrace = closeParen >= 0 ? skipWs(masked, closeParen + 1) : -1;
    const scopeId = openBrace >= 0 ? scopeByStart.get(openBrace) : undefined;
    if (scopeId === undefined) continue;
    const bound = [];
    collectPatternIdents(masked.slice(openParen + 1, closeParen), bound);
    for (const n of bound) recordDecl(scopes[scopeId], n, { usableFrom: openBrace + 1, shadowOnly: true });
  }
  return { scopes, scopeAt, scopeByStart, addVirtualScope, arrowBodies, fnInfos };
}

function populateLoopAndVarDecls(source, masked, tree, blacklist) {
  const { scopes, scopeAt, scopeByStart, addVirtualScope } = tree;
  const constDecls = [];
  const forHeaderRanges = [];

  for (const m of masked.matchAll(/(?<![\w$.])for\s*(?:await\s*)?\(/g)) {
    const openParen = m.index + m[0].length - 1;
    const closeParen = matchingClose(masked, openParen, '(', ')');
    if (closeParen < 0) continue;
    const headerScope = scopeAt(m.index);
    forHeaderRanges.push({ open: openParen, close: closeParen, scope: headerScope });
    const afterParen = skipWs(masked, closeParen + 1);
    const isBlock = masked[afterParen] === '{';
    const bodyScopeId = isBlock ? scopeByStart.get(afterParen) : addVirtualScope(headerScope, afterParen, statementEndAt(source, masked, afterParen, false));
    if (bodyScopeId === undefined) continue;
    const usableFrom = isBlock ? afterParen + 1 : afterParen;
    const headerMasked = masked.slice(openParen + 1, closeParen);
    const ofMatch = /^\s*const\s+([A-Za-z_$][\w$]*)\s+of\s+([\s\S]+)$/.exec(headerMasked);
    if (ofMatch !== null) {
      const varName = ofMatch[1];
      const rhsSource = source.slice(openParen + 1, closeParen).slice(headerMasked.length - ofMatch[2].length).trim();
      recordDecl(scopes[bodyScopeId], varName, { usableFrom, shadowOnly: true });
      const decl = scopes[bodyScopeId].decls.get(varName);
      if (!blacklist.has(varName) && decl !== undefined && !decl.duplicate && parseStaticSafeSegmentArray(rhsSource)) {
        scopes[bodyScopeId].segmentVars.set(varName, { usableFrom });
      }
    } else {
      for (const dm of headerMasked.matchAll(/(?<![\w$.])(?:const|let|var)\s+([A-Za-z_$][\w$]*|\{[^{}]*\}|\[[^[\]]*\])/g)) {
        const bound = [];
        collectPatternIdents(dm[1], bound);
        for (const n of bound) recordDecl(scopes[bodyScopeId], n, { usableFrom, shadowOnly: true });
      }
    }
  }

  for (const m of masked.matchAll(/(?<![\w$.])(const|let|var)\s+/g)) {
    const scopeId = scopeAt(m.index);
    if (forHeaderRanges.some((r) => m.index > r.open && m.index < r.close && scopeId === r.scope)) continue;
    const kind = m[1];
    let cur = m.index + m[0].length;
    for (let guard = 0; guard < 32 && cur < masked.length; guard += 1) {
      cur = skipWs(masked, cur);
      if (masked[cur] === '{' || masked[cur] === '[') {
        const close = matchingClose(masked, cur, masked[cur], masked[cur] === '{' ? '}' : ']');
        if (close < 0) break;
        const bound = [];
        collectPatternIdents(masked.slice(cur, close + 1), bound);
        for (const n of bound) recordDecl(scopes[scopeId], n, { declIndex: m.index, usableFrom: m.index, shadowOnly: true });
        cur = statementEndAt(source, masked, close + 1, true);
      } else {
        const idMatch = /^([A-Za-z_$][\w$]*)/.exec(masked.slice(cur));
        if (idMatch === null) break;
        const name = idMatch[1];
        const eqPos = skipWs(masked, cur + name.length);
        if (masked[eqPos] === '=' && masked[eqPos + 1] !== '=') {
          const rhsStart = eqPos + 1;
          const exprEnd = statementEndAt(source, masked, rhsStart, true);
          recordDecl(scopes[scopeId], name, { declIndex: m.index, usableFrom: exprEnd, expr: source.slice(rhsStart, exprEnd).trim(), rhsStart, shadowOnly: kind !== 'const' });
          const decl = scopes[scopeId].decls.get(name);
          if (kind === 'const' && decl !== undefined && !decl.duplicate) constDecls.push(decl);
          cur = exprEnd;
        } else {
          recordDecl(scopes[scopeId], name, { declIndex: m.index, usableFrom: cur + name.length, shadowOnly: true });
          cur = statementEndAt(source, masked, cur + name.length, false);
        }
      }
      if (cur < masked.length && masked[cur] === ',') { cur += 1; continue; }
      break;
    }
  }
  return constDecls;
}

function lookupScopeDecl(scopes, blacklist, name, scopeId) {
  if (!name || blacklist.has(name)) return null;
  for (let cur = scopeId; cur >= 0; cur = scopes[cur].parent) {
    const decl = scopes[cur].decls.get(name);
    if (decl !== undefined) return { decl, scope: scopes[cur] };
  }
  return null;
}

const lookupBindingFlag = (scopes, blacklist, name, useIndex, scopeId, key) => {
  const hit = lookupScopeDecl(scopes, blacklist, name, scopeId);
  return hit !== null && !hit.decl.duplicate && !hit.decl.shadowOnly && useIndex >= hit.decl.usableFrom && hit.decl[key] === true;
};

function lookupSegmentProven(scopes, blacklist, name, useIndex, scopeId) {
  const hit = lookupScopeDecl(scopes, blacklist, name, scopeId);
  if (hit === null || hit.decl.duplicate) return false;
  const seg = hit.scope.segmentVars.get(name);
  return seg !== undefined && useIndex >= seg.usableFrom;
}

const FACTORY_FORBIDDEN = /(?<![\w$.])(?:if|switch|for|while|do|try|catch|throw|case|default)(?![\w$])/;

/** 工厂体判定：**唯一顶层 return** + 无顶层分支 + 返回表达式可证实。 */
function factoryReturnsTemp(fn, source, masked, scopes, blacklist) {
  if (blacklist.has(fn.name)) return false;
  const body = source.slice(fn.openBrace + 1, fn.bodyClose);
  const bodyMasked = masked.slice(fn.openBrace + 1, fn.bodyClose);
  const returns = [];
  for (let at = 0, depth = 0; at < bodyMasked.length; at += 1) {
    const ch = bodyMasked[at];
    if (ch === '(' || ch === '[' || ch === '{') { depth += 1; continue; }
    if (ch === ')' || ch === ']' || ch === '}') { depth -= 1; continue; }
    if (depth !== 0) continue;
    if (ch === '?') return false;
    if (bodyMasked.startsWith('return', at) && !/[\w$]/.test(bodyMasked[at - 1] ?? '') && !/[\w$]/.test(bodyMasked[at + 6] ?? '')) {
      returns.push(at);
      at += 5;
    }
  }
  if (returns.length !== 1) return false;
  if (FACTORY_FORBIDDEN.test(stripNested(bodyMasked))) return false;
  const from = returns[0] + 6;
  const returned = body.slice(from, statementEndAt(body, bodyMasked, from)).trim();
  if (!returned) return false;
  const isDir = (id) => lookupBindingFlag(scopes, blacklist, id, fn.openBrace + 1 + from, fn.bodyScopeId, 'proven');
  if (isMkdtempExpression(returned, isDir)) return true;
  const ident = identOf(returned);
  return ident !== null && !blacklist.has(ident) && isDir(ident);
}

/** 把顶层以下的嵌套内容抹白，供「顶层关键字」判定用（只看本函数自己的控制流）。 */
function stripNested(bodyMasked) {
  let out = '';
  for (let at = 0, depth = 0; at < bodyMasked.length; at += 1) {
    const char = bodyMasked[at];
    if (char === '(' || char === '[' || char === '{') { out += depth === 0 ? char : ' '; depth += 1; continue; }
    if (char === ')' || char === ']' || char === '}') { depth -= 1; out += depth === 0 ? char : ' '; continue; }
    out += depth === 0 ? char : (char === '\n' ? '\n' : ' ');
  }
  return out;
}

/** 筛选未导出、全文件无值引用逃逸、至少存在一次直接调用的顶层辅助函数。 */
function collectEligibleHelpers(source, masked, tree, blacklist) {
  const { scopes, scopeAt, fnInfos } = tree;
  const out = [];
  for (const fn of fnInfos) {
    if (!fn.name || fn.declScope !== 0 || !fn.decl || fn.decl.duplicate || blacklist.has(fn.name)) continue;
    if (/(?:^|[;\n}])\s*export\s+(?:default\s+)?(?:async\s+)?$/.test(masked.slice(Math.max(0, fn.declStart - 48), fn.declStart))) continue;
    const esc = fn.name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const calls = [];
    let escaped = false;
    for (const m of masked.matchAll(new RegExp(`(?<![\\w$])${esc}(?![\\w$])`, 'g'))) {
      const idx = m.index;
      if (idx === fn.nameStart) continue;
      const pPos = prevWs(masked, idx);
      if ((pPos >= 0 && masked[pPos] === '.') || /(?<![\w$])(?:new|function|class)\s+$/.test(masked.slice(Math.max(0, idx - 24), idx))) { escaped = true; break; }
      const after = skipWs(masked, idx + fn.name.length);
      const call = masked[after] === '(' ? callArgsAt(source, after) : null;
      if (call === null || masked[skipWs(masked, call.end + 1)] === '{') { escaped = true; break; }
      const callScope = scopeAt(idx);
      let shadowed = false;
      for (let cur = callScope; cur > 0; cur = scopes[cur].parent) if (scopes[cur].decls.has(fn.name)) { shadowed = true; break; }
      if (shadowed) { escaped = true; break; }
      calls.push({ index: idx, scope: callScope, args: call.args, isSelf: idx > fn.openBrace && idx < fn.bodyClose });
    }
    if (escaped || !calls.some((c) => !c.isSelf)) continue;
    const bodyScope = scopes[fn.bodyScopeId];
    const eligibleParams = fn.params.map((p, index) => ({ ...p, index }))
      .filter((p) => p.simple && !blacklist.has(p.name) && !bodyScope.decls.get(p.name)?.duplicate);
    if (eligibleParams.length > 0) out.push({ fn, calls, eligibleParams });
  }
  return out;
}

function mutatedObjectNames(masked) {
  const out = new Set();
  for (const m of masked.matchAll(/(?<![\w$.])([A-Za-z_$][\w$]*)\s*(?:\.\s*[A-Za-z_$][\w$]*|\[[^[\]]*\])\s*(?:[-+*/%&|^]|\*\*|<<|>>>?|\?\?|\|\||&&)?=(?!=)/g)) out.add(m[1]);
  for (const m of masked.matchAll(/(?<![\w$.])delete\s+([A-Za-z_$][\w$]*)\s*(?:\.|\[)/g)) out.add(m[1]);
  for (const m of masked.matchAll(/\bObject\s*\.\s*(?:assign|defineProperty|defineProperties|setPrototypeOf)\s*\(\s*([A-Za-z_$][\w$]*)/g)) out.add(m[1]);
  return out;
}
function makeDirLookup(scopes, blacklist, mutated, atIndex, scopeId) {
  return (id) => {
    const dot = id.indexOf('.');
    if (dot < 0) return lookupBindingFlag(scopes, blacklist, id, atIndex, scopeId, 'proven');
    const obj = id.slice(0, dot), prop = id.slice(dot + 1);
    if (mutated.has(obj)) return false;
    const hit = lookupScopeDecl(scopes, blacklist, obj, scopeId);
    return hit !== null && !hit.decl.duplicate && !hit.decl.shadowOnly && atIndex >= hit.decl.usableFrom && hit.decl.provenProps?.has(prop) === true;
  };
}
/** 工厂返回对象字面量的安全临时路径属性集：全函数体仅 1 处顶层 return、无展开/重键/三元、值均来自不可变沙盒。 */
function factoryReturnedTempProps(fn, source, masked, scopes, blacklist, mutated) {
  if (blacklist.has(fn.name)) return null;
  const body = source.slice(fn.openBrace + 1, fn.bodyClose), bodyMasked = masked.slice(fn.openBrace + 1, fn.bodyClose);
  if ([...bodyMasked.matchAll(/(?<![\w$.])return(?![\w$])/g)].length !== 1) return null;
  let topReturn = -1;
  for (let at = 0, depth = 0; at < bodyMasked.length; at += 1) {
    const ch = bodyMasked[at];
    if (ch === '(' || ch === '[' || ch === '{') depth += 1;
    else if (ch === ')' || ch === ']' || ch === '}') depth -= 1;
    else if (depth === 0 && bodyMasked.startsWith('return', at) && !/[\w$]/.test(bodyMasked[at - 1] ?? '') && !/[\w$]/.test(bodyMasked[at + 6] ?? '')) { topReturn = at; break; }
  }
  if (topReturn < 0) return null;
  const from = topReturn + 6;
  const returned = body.slice(from, statementEndAt(body, bodyMasked, from, true)).trim();
  if (!returned.startsWith('{') || !returned.endsWith('}')) return null;
  const entries = splitTopLevelCommas(returned.slice(1, -1));
  if (entries.length === 0) return null;
  const atIndex = fn.openBrace + 1 + from;
  const isDir = makeDirLookup(scopes, blacklist, mutated, atIndex, fn.bodyScopeId);
  const isSeg = (id) => lookupSegmentProven(scopes, blacklist, id, atIndex, fn.bodyScopeId);
  const props = new Set(), seen = new Set();
  for (const rawEntry of entries) {
    const entry = rawEntry.trim();
    if (!entry || entry.startsWith('...') || entry.startsWith('[')) return null;
    const colon = topLevelCharIndex(entry, ':'), key = (colon < 0 ? entry : entry.slice(0, colon)).trim();
    if (!/^[A-Za-z_$][\w$]*$/.test(key)) return null;
    const valExpr = (colon < 0 ? key : entry.slice(colon + 1)).trim();
    if (seen.has(key)) { props.delete(key); continue; }
    seen.add(key);
    const k = identOf(valExpr) ?? memberKeyOf(valExpr);
    if ((k !== null && !blacklist.has(k) && isDir(k)) || isMkdtempExpression(valExpr, isDir) || isTempRootPrefixExpression(valExpr) || isSubPathExpression(valExpr, isDir, isSeg)) props.add(key);
  }
  return props.size > 0 ? props : null;
}
function isTargetExprProven(raw, atIndex, scopeId, scopes, blacklist, mutated) {
  const text = String(raw ?? '').trim();
  if (!text) return false;
  const isDir = makeDirLookup(scopes, blacklist, mutated, atIndex, scopeId);
  const isSeg = (id) => lookupSegmentProven(scopes, blacklist, id, atIndex, scopeId);
  const key = identOf(text) ?? memberKeyOf(text);
  return key !== null ? isDir(key) : isSubPathExpression(text, isDir, isSeg);
}
/** 词法块作用域不动点溯源：花括号不平衡或环境变量被污染时 fail-closed 返回空。 */
function analyzeTempSandbox(source, masked, rounds = 6) {
  if (poisonsTempEnvironment(source, masked)) return null;
  const tree = buildScopeTree(source, masked);
  if (tree === null) return null;
  const blacklist = tempSandboxBlacklist(source, masked), mutated = mutatedObjectNames(masked);
  const constDecls = populateLoopAndVarDecls(source, masked, tree, blacklist);
  const helpers = collectEligibleHelpers(source, masked, tree, blacklist);
  const { scopes, scopeAt, arrowBodies, fnInfos } = tree;
  for (const decl of constDecls) {
    if (decl.duplicate || decl.shadowOnly || blacklist.has(decl.name)) continue;
    const lit = staticLiteralOf(decl.expr);
    if (lit !== null && isSafeSubPathSegment(lit)) scopes[decl.scopeId].segmentVars.set(decl.name, { usableFrom: decl.usableFrom });
  }
  for (let round = 0; round < rounds; round += 1) {
    let changed = false;
    for (const decl of constDecls) {
      if (decl.duplicate || decl.shadowOnly || blacklist.has(decl.name)) continue;
      const isDir = makeDirLookup(scopes, blacklist, mutated, decl.rhsStart, decl.scopeId);
      const isSeg = (id) => lookupSegmentProven(scopes, blacklist, id, decl.rhsStart, decl.scopeId);
      const call = parseWholeCall(String(decl.expr ?? '').trim().replace(/^await\s+/, ''));
      if (!decl.proven) {
        const fromFac = call !== null && call.qualifier === null && call.name !== decl.name && lookupBindingFlag(scopes, blacklist, call.name, decl.declIndex, decl.scopeId, 'factoryProven');
        if (fromFac || isMkdtempExpression(decl.expr, isDir) || isTempRootPrefixExpression(decl.expr) || isSubPathExpression(decl.expr, isDir, isSeg)) { decl.proven = true; changed = true; }
      }
      if (!decl.provenProps && call !== null && call.qualifier === null && call.name !== decl.name) {
        const fnHit = lookupScopeDecl(scopes, blacklist, call.name, decl.scopeId);
        if (fnHit !== null && !fnHit.decl.duplicate && !fnHit.decl.shadowOnly && decl.declIndex >= fnHit.decl.usableFrom && fnHit.decl.factoryProps?.size > 0) { decl.provenProps = fnHit.decl.factoryProps; changed = true; }
      }
      if (!decl.factoryProven) {
        const arrow = /^(?:async\s*)?(?:\([^()]*\)|[A-Za-z_$][\w$]*)\s*=>\s*([\s\S]+)$/.exec(decl.expr);
        if (arrow !== null) {
          const rel = masked.slice(decl.rhsStart, decl.usableFrom).indexOf('=>');
          const arrowScope = rel >= 0 ? (arrowBodies.get(decl.rhsStart + rel) ?? decl.scopeId) : decl.scopeId;
          if (isMkdtempExpression(arrow[1].trim(), makeDirLookup(scopes, blacklist, mutated, decl.usableFrom, arrowScope))) { decl.factoryProven = true; changed = true; }
        }
      }
    }
    for (const fn of fnInfos) {
      if (!fn.decl || fn.decl.duplicate || blacklist.has(fn.name)) continue;
      if (!fn.decl.factoryProven && factoryReturnsTemp(fn, source, masked, scopes, blacklist)) { fn.decl.factoryProven = true; changed = true; }
      const objProps = factoryReturnedTempProps(fn, source, masked, scopes, blacklist, mutated);
      if (objProps !== null && (!fn.decl.factoryProps || objProps.size > fn.decl.factoryProps.size)) { fn.decl.factoryProps = objProps; changed = true; }
    }
    for (const helper of helpers) {
      const bodyScope = scopes[helper.fn.bodyScopeId], extCalls = helper.calls.filter((c) => !c.isSelf), selfCalls = helper.calls.filter((c) => c.isSelf);
      for (const param of helper.eligibleParams) {
        const pd = bodyScope.decls.get(param.name);
        if (!pd || pd.proven || pd.duplicate || pd.shadowOnly) continue;
        if (extCalls.every((c) => c.args[param.index] !== undefined && isTargetExprProven(c.args[param.index], c.index, c.scope, scopes, blacklist, mutated))
          && selfCalls.every((c) => c.args[param.index] !== undefined && (identOf(c.args[param.index]) === param.name || isTargetExprProven(c.args[param.index], c.index, c.scope, scopes, blacklist, mutated)))) { pd.proven = true; changed = true; }
      }
    }
    if (!changed) break;
  }
  const provenNames = new Set();
  for (const s of scopes) for (const d of s.decls.values()) if (d.proven && !d.duplicate && !d.shadowOnly && !blacklist.has(d.name)) provenNames.add(d.name);
  return { provenNames, resolveAt: (raw, atIndex) => isTargetExprProven(raw, atIndex, scopeAt(atIndex), scopes, blacklist, mutated) };
}

const SANDBOX_RESOLVERS = new WeakMap();

function poisonsTempEnvironment(source, masked) {
  const direct = /process\s*\.\s*env\s*(?:\.\s*(?:TMPDIR|TEMP|TMP)(?![\w$])|\[\s*['"]\s*(?:TMPDIR|TEMP|TMP)\s*['"]\s*\])\s*(?:[-+*/%&|^]|\*\*|<<|>>>?|\?\?|\|\||&&)?=(?!=)/g;
  for (const match of source.matchAll(direct)) if (isCode(masked, match.index)) return true;
  const bulk = /\bObject\s*\.\s*assign\s*\(\s*process\s*\.\s*env(?![.\w$])/g;
  for (const match of masked.matchAll(bulk)) if (isCode(masked, match.index)) return true;
  return false;
}

/**
 * 收集「同文件内已证实在隔离临时沙盒内」的标识符。
 * 返回空 `Set` 表示「本文件没有任何可证实的临时沙盒」或「环境变量被污染 / 花括号不平衡，整文件作废」。
 */
export function collectTempSandboxBindings(source, masked) {
  const src = String(source ?? '');
  const code = typeof masked === 'string' && masked.length === src.length ? masked : maskSourceCode(src, 'node');
  const analysis = analyzeTempSandbox(src, code, 6);
  if (analysis === null) return new Set();
  SANDBOX_RESOLVERS.set(analysis.provenNames, analysis.resolveAt);
  return analysis.provenNames;
}

/** 一条删除/写盘目标是否已证实落在临时沙盒内（只看这一个位置，不看别的实参）。 */
export function isTempSandboxTarget(raw, provenance, atIndex) {
  const text = String(raw ?? '').trim();
  if (text.length === 0) return false;
  const proven = provenance instanceof Set ? provenance : new Set();
  const resolver = SANDBOX_RESOLVERS.get(proven);
  if (resolver !== undefined && typeof atIndex === 'number') return resolver(text, atIndex);
  if (proven.size === 0) return false;
  const ident = identOf(text);
  if (ident !== null) return proven.has(ident);
  return isSubPathExpression(text, proven);
}

// ── fs 删除 ───────────────────────────────────────────────────────────────

function deleteFindings(source, masked, aliases, lang, tempSandbox) {
  const out = [];
  for (const [name, method] of aliasedEntries(NODE_FS_DELETE_METHODS, aliases)) {
    for (const site of callSitesOf(source, masked, name)) {
      if (name === method ? !isFsCall(site, aliases, method) : site.receiver?.kind !== 'bare') continue;
      const first = site.args[0];
      if (first === undefined) continue;
      const recursive = (method.toLowerCase().includes('rm') && method !== 'unlink' && method !== 'unlinkSync')
        || /recursive\s*:\s*true|force\s*:\s*true/.test(site.args.slice(1).join(','));
      const target = targetOf(first);
      const isolated = isTempSandboxTarget(first, tempSandbox, site.index);
      const severity = isolated ? 'low' : (target.dynamic ? 'critical' : raise(WRITE_TIER_SEVERITY.relative, DELETE_TIER_SEVERITY[classifyTarget(target.path)] ?? 'medium'));
      out.push(make('node-fs-delete', severity, 'destructive-delete',
        isolated ? `Node \`${method}\` 删除${recursive ? '（递归/强制语义）' : ''}：${target.path}（已证实在 os.tmpdir() 临时沙盒内）`
          : `Node \`${method}\` 删除${recursive ? '（递归/强制语义）' : ''}：${target.path}${target.dynamic ? '（目标含变量/拼接，静态无法确定边界）' : ''}`,
        isolated ? '目标由同文件 mkdtemp 溯源证实落在隔离临时目录内；请勿把这个变量再指向沙盒外的路径。'
          : '删除文件/目录请改用 guardian_safe_delete（移入保险箱、可一键还原）；确需物理删除时先确认目标在工作区内。',
        lineOf(source, site.index), {
          targets: isolated || target.dynamic ? [] : [target.path], dynamic: isolated ? false : target.dynamic, language: lang,
          evidence: excerpt(site.args.join(', ')), meta: { method, recursive, tier: classifyTarget(target.path), ...(isolated ? { tempSandbox: true } : {}) },
        }));
    }
  }
  return out;
}

// ── fs 写盘与原子写分级 ───────────────────────────────────────────────────

function writeFindings(source, masked, aliases, lang, tempSandbox) {
  const out = [];
  for (const [name, method] of aliasedEntries(NODE_FS_WRITE_METHODS, aliases)) {
    for (const site of callSitesOf(source, masked, name)) {
      if (name === method ? !isFsCall(site, aliases, method) : site.receiver?.kind !== 'bare') continue;
      const isRename = method === 'rename' || method === 'renameSync';
      const isCopy = method === 'copyFile' || method === 'copyFileSync' || method === 'cp' || method === 'cpSync';
      const targetRaw = isRename || isCopy ? site.args[1] : site.args[0];
      if (targetRaw === undefined) continue;
      const target = targetOf(targetRaw);
      const sourceRaw = isRename || isCopy ? site.args[0] : undefined;
      const sourceLiteral = sourceRaw === undefined ? null : literalOf(sourceRaw);
      const atomic = isRename && sourceLiteral !== null && sourceLiteral.literal && TEMP_PATH.test(sourceLiteral.value);
      const tier = classifyTarget(target.path);
      const isolated = isTempSandboxTarget(targetRaw, tempSandbox, site.index);
      let severity = isolated ? 'low' : (target.dynamic ? 'high' : (WRITE_TIER_SEVERITY[tier] ?? 'medium'));
      if (!isolated && atomic && (tier === 'relative' || tier === 'absolute')) severity = 'info';
      else if (!isolated && atomic && tier === 'parent') severity = 'low';
      out.push(make(atomic ? 'node-atomic-write' : 'node-fs-write', severity, 'filesystem-write',
        isolated ? `Node \`${method}\` 写入 ${target.path}（已证实在 os.tmpdir() 临时沙盒内）`
          : (atomic ? `Node \`${method}\` 以「临时文件 → rename」原子替换 ${target.path}（源：${sourceLiteral.value}）`
            : `Node \`${method}\` 直接写盘/覆写：${target.path}${target.dynamic ? '（目标动态，静态不可见）' : ''}`),
        isolated ? '目标由同文件 mkdtemp 溯源证实落在隔离临时目录内；请勿把这个变量再指向沙盒外的路径。'
          : (atomic ? '原子写本身是正确做法；只要目标是普通工作区文件就不必拦。若目标是配置/凭据文件，请确认改动内容有意为之。'
            : '写文件前确认目标路径（不要整文件覆盖配置文件与源码）；改内容走 read → 最小 diff → write。'),
        lineOf(source, site.index), {
          targets: isolated || target.dynamic ? [] : [target.path], dynamic: isolated ? false : target.dynamic, language: lang,
          evidence: excerpt(site.args.join(', ')),
          meta: { method, atomic, tier, sourcePath: sourceLiteral !== null && sourceLiteral.literal ? sourceLiteral.value : null, ...(isolated ? { tempSandbox: true } : {}) },
        }));
    }
  }
  return out;
}

// ── child_process 嵌套命令 ────────────────────────────────────────────────

/** 单个 argv 元素 → POSIX 词：安全字面量原样，其余单引号包裹（内部 `'` 逃逸），绝不让实参逃出引号。 */
const posixQuote = (v) => (/^[A-Za-z0-9_@%+=:,./-]+$/.test(v) ? v : `'${v.replaceAll("'", "'\\''")}'`);

/** `spawn` 家族静态 argv → POSIX 命令行；全字面量数组才拼（含动态元素 → `null`），未传/空数组只剩 `program`。 */
function staticArgvCommand(program, rawArgv) {
  const text = String(rawArgv ?? '').trim();
  if (text.length === 0) return posixQuote(program);
  if (!text.startsWith('[') || !text.endsWith(']')) return null;
  const items = splitTopLevelCommas(text.slice(1, -1)).map((part) => literalOf(part));
  if (items.some((item) => !item.literal)) return null;
  return [program, ...items.map((item) => item.value)].map(posixQuote).join(' ');
}

function childProcessFindings(source, masked, aliases, lang) {
  const out = [];
  // 解构改名按原方法记账（`run('…')` ≡ `execSync('…')`）；改名只认裸调用，`server.run()` 不算。
  for (const [name, method] of aliasedEntries(NODE_CHILD_PROCESS_METHODS, aliases)) {
    for (const site of callSitesOf(source, masked, name)) {
      if (name === method ? !isChildCall(site, aliases, method) : site.receiver?.kind !== 'bare') continue;
      const first = site.args[0];
      if (first === undefined) continue;
      const literal = literalOf(first);
      // 显式正向枚举：`exec`/`execSync` 的首参是整句 shell；`spawn` 家族的首参是**程序名**。
      // 用「不在 SHELL_EXEC_METHODS 里」反推会让将来新增的方法默认落到 argv 语义上——错得无声无息。
      const shellShaped = SHELL_EXEC_METHODS.has(method);
      const argvShaped = ARGV_EXEC_METHODS.has(method);
      const shellOption = /shell\s*:\s*true/.test(site.args.slice(1).join(','));
      const argvProgram = literal.literal && argvShaped && !shellOption ? literal.value : null;
      const severity = literal.literal ? (shellShaped || shellOption ? 'high' : 'medium') : (shellShaped || shellOption ? 'critical' : 'high');
      out.push(make('node-child-process', severity, 'nested-exec',
        `Node \`${method}\` 启动子进程：${literal.literal ? literal.value : '命令由变量/拼接而来（静态不可见）'}`,
        '子进程命令同样受硬红线约束：不要拼接路径；执行前把命令写成字面量并让它经过同一套扫描。',
        lineOf(source, site.index), {
          targets: [], dynamic: literal.literal !== true, language: lang, evidence: excerpt(site.args.join(', ')),
          meta: {
            method,
            // `shell: true` 时即使是 spawn 家族，首参也会被 shell 解释——此时按整句 shell 记账。
            shell: shellShaped || shellOption,
            argvShaped,
            shellCommand: literal.literal && (shellShaped || shellOption) ? literal.value : null,
            // argv 形态的等价值（`spawnSync('rm', ['-rf','/outside'])` → `rm -rf /outside`）进 `argvCommand` 而**不是**
            // `shellCommand`：后者语义固定为「首参就是整句 shell」，混用会让下游分不清两者（契约见 scan-commands-node）。
            program: argvProgram, argvCommand: argvProgram === null ? null : staticArgvCommand(argvProgram, site.args[1]),
            argv: site.args.slice(1).join(', '),
          },
        }));
    }
  }
  return out;
}

// ── P0：动态成员访问与 eval / new Function ────────────────────────────────

/** 纯字面量拼接求值（`'rm'+'Sync'` → `rmSync`）；含变量则返回 `null`。 */
function staticMemberName(expr) {
  const text = String(expr ?? '').trim();
  if (text.length === 0) return null;
  if (!/^(?:\s*(?:['"`][^'"`]*['"`])\s*\+?)+$/.test(text)) return null;
  return (text.match(/['"`]([^'"`]*)['"`]/g) ?? []).map((piece) => piece.slice(1, -1)).join('');
}

function dynamicDispatchFindings(source, masked, aliases, lang) {
  const out = [];
  const sensitiveHint = (text) => DESTRUCTIVE_KEYWORD.test(text) || /credentials|\.ssh|\.git|id_rsa|Windows|System32/i.test(text);

  // ① fs['rm'+'Sync'](...) / fs[fn](...) / require('fs')['rmSync'](...)
  for (let index = 0; index < masked.length; index += 1) {
    if (masked[index] !== '[') continue;
    // 下标访问的接收者是 `[...]` **之前**那一段，所以传 index 当「结束位」
    const receiver = receiverChainBefore(masked, source, index);
    if (!receiverIsModule(receiver, aliases, FS_MODULE_NAMES, CONVENTIONAL_FS_NAMESPACES)) continue;
    const close = matchingClose(masked, index, '[', ']');
    if (close < 0) continue;
    let after = close + 1;
    while (after < masked.length && /\s/.test(masked[after])) after += 1;
    if (masked[after] !== '(') continue;
    const expr = source.slice(index + 1, close);
    const staticName = staticMemberName(expr);
    const resolved = staticName === null ? null : staticName;
    const destructive = resolved !== null
      && [...NODE_FS_DELETE_METHODS, ...NODE_FS_WRITE_METHODS].includes(resolved);
    out.push(make('dynamic-dispatch', resolved !== null && destructive ? 'critical' : 'high', 'obfuscation',
      resolved !== null
        ? `Node 以动态成员访问绕过静态匹配调用 fs 方法：\`[${expr}]\` → \`${resolved}\`${destructive ? '（该方法是删除/写盘类）' : ''}`
        : `Node 以变量下标访问 fs 方法：\`[${expr}]\`，静态期无法确定实际调用的是哪个方法`,
      '不要在 fs 上用字符串拼接或变量下标取方法；把方法名写成静态成员访问（`fs.rmSync(...)`），让扫描能看见。',
      lineOf(source, index), {
        targets: [], dynamic: true, language: lang, evidence: excerpt(source.slice(index, close + 1)),
        meta: { kind: 'member-access', resolved, expression: expr },
      }));
  }

  // ② eval(...) / Function(...)（含裸 Function / globalThis.Function / new Function）。
  for (const pattern of [/(?<![\w$.])eval\s*\(/g, /(?<![\w$])(?:[A-Za-z_$][\w$]*\.)?Function\s*\(/g]) {
    let match = pattern.exec(masked);
    while (match !== null) {
      if (isCode(masked, match.index)) {
        const openIndex = match.index + match[0].length - 1;
        const call = callArgsAt(source, openIndex);
        const payload = call === null ? '' : call.args.join(', ');
        const dangerous = sensitiveHint(payload);
        const label = functionLabelOf(masked, match);
        out.push(make('dynamic-dispatch', dangerous ? 'critical' : 'high', 'obfuscation',
          `${label} 把字符串当代码执行${dangerous ? '，且载荷涉及删除/写盘或敏感路径' : '（载荷动态，静态不可见）'}`,
          '不要用 eval / Function 执行拼接出来的字符串；把逻辑写成静态代码，让它能被审阅与扫描。',
          lineOf(source, match.index), {
            targets: [], dynamic: true, language: lang,
            evidence: excerpt(payload.length > 0 ? payload : source.slice(match.index, match.index + 80)),
            meta: { kind: 'eval', payload: payload.length > 0 ? excerpt(payload, 200) : null },
          }));
      }
      match = pattern.exec(masked);
    }
  }
  return out;
}

/** 动态构造器的可读名字（证据与消息里必须能看出是哪种形态）。 */
function functionLabelOf(masked, match) {
  const text = String(match[0]);
  if (!/[A-Za-z_$]/.test(text) || /^eval/.test(text)) return '`eval(...)`';
  const before = masked.slice(Math.max(0, match.index - 8), match.index);
  if (/(?<![\w$])new\s*$/.test(before)) return '`new Function(...)`';
  const qualifier = /^([A-Za-z_$][\w$]*)\./.exec(text);
  return qualifier === null ? '`Function(...)`' : `\`${qualifier[1]}.Function(...)\``;
}

// ── 主入口 ────────────────────────────────────────────────────────────────

/** 扫描一段 Node 源码并返回 Finding 列表。 */
export function scanNodeSource(text, options = {}) {
  const source = String(text ?? '');
  if (source.trim().length === 0) return [];
  const lang = typeof options.lang === 'string' && options.lang.length > 0 ? options.lang : 'node';
  const masked = maskSourceCode(source, 'node');
  const fsAliases = collectModuleAliases(source, masked, FS_MODULE_NAMES);
  const childAliases = collectModuleAliases(source, masked, CHILD_PROCESS_MODULE_NAMES);
  const tempSandbox = collectTempSandboxBindings(source, masked);
  return mergeFindings([
    ...deleteFindings(source, masked, fsAliases, lang, tempSandbox),
    ...writeFindings(source, masked, fsAliases, lang, tempSandbox),
    ...childProcessFindings(source, masked, childAliases, lang),
    ...dynamicDispatchFindings(source, masked, fsAliases, lang),
  ]);
}

/** 抽出 `child_process` 静态命令（`shellCommand` 整句 / `argvCommand` 静态 argv）供 `scan/index.mjs` 递归与脚本闭包。 */
export function extractNodeChildCommands(text) {
  return scanNodeSource(text)
    .filter((finding) => finding.ruleId === 'node-child-process')
    .map((finding) => ({ command: finding.meta?.shellCommand ?? finding.meta?.argvCommand, method: finding.meta?.method, line: finding.line, shell: finding.meta?.shell === true }))
    .filter((record) => typeof record.command === 'string' && record.command.length > 0);
}

/** fs 删除/写盘方法名归一判定（供 `index.mjs` 快速分类，避免各处硬编码字符串）。 */
export function isNodeFsMutation(name) {
  return NODE_FS_DELETE_METHODS.includes(name) || NODE_FS_WRITE_METHODS.includes(name);
}

/** child_process 方法名判定。 */
export function isNodeChildProcessMethod(name) {
  return NODE_CHILD_PROCESS_METHODS.includes(name);
}

export { ARGV_EXEC_METHODS, SHELL_EXEC_METHODS, TEMP_PATH, FS_MODULE_NAMES, CHILD_PROCESS_MODULE_NAMES };
