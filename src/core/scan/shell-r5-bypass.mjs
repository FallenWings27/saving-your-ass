// src/core/scan/shell-r5-bypass.mjs — HostSafe R-5 前四类绕过的纯静态扫描子模块。
//
// 只做一件事：从命令 / 脚本文本里抽出「绕开常规 cmdlet 判据的写删形态」，产出本仓标准 Finding。
// 本模块不 import 任何审批、台账、pin 或 HostSafe 双审实现；也不自己判断受保护根。
//   · 删除类发现复用 `shell-delete`（meta.recursive=false）→ evaluate 的删除分支按 policy 分级；
//   · 写入 / 建链 / 覆写类发现复用 `redirect-overwrite-protected` + meta.tier='absolute'
//     → evaluate 的重定向分支按 policy 分级（受保护根 deny、允许根/工作区 allow、区外 ask）。
// 这样新识别面与既有 cmdlet 走同一条 policy 通道，不制造第二套禁区清单。
//
// 四类判据：
//   1. .NET 写删 / CIM CopyEx：`[IO.File]::Delete/Create/WriteAllText/...`、`[IO.StreamWriter]::new`、
//      `New-Object IO.StreamWriter`、`Invoke-CimMethod -MethodName CopyEx|Move|Delete|...` 的**目的地**；
//   2. PowerShell 模块全限定名剥壳与间接调用：`Module\Verb-Noun`、`& (gcm X)`、
//      `[scriptblock]::Create('…')`（直接调用 / .Invoke / 赋值给变量再 & $var）。`& $exe` 不动；
//   3. 搬走与建链顶替：`Move-Item` / `mv` / `Rename-Item` 按**源**判删除；`ln` / `New-Item -ItemType
//      SymbolicLink|HardLink|Junction` / `mklink` / `[IO.Directory]::CreateSymbolicLink` 按**链接路径**判写；
//      源或链接路径不是字面量绝对路径时零发现（不猜）；
//   4. wsl / perl 跨解释器：取出 wsl 的客人命令行、perl -e 正文里的 system/exec/qx/反引号/unlink/
//      rmtree/open('>', …) ，把内层命令行交 `scanShellCommands` 同一套原语识别，再把写删目标交回
//      policy 分级；wsl 的 `/mnt/<盘符>/…` 归一成 `/<盘符>/…`。

import {
  callArgsAt, createFinding, excerpt, normalizeNewlines, normalizeUnicode, powershellExprLiteral,
  shellTokenLiteral, unquoteToken,
} from './common.mjs';
import { argsOf, shellWordsOf, splitStatements } from './shell-split.mjs';
import { classifyTarget, scanShellCommands } from './shell-commands.mjs';
import { isAtOrInside } from '../policy.mjs';

const MUTATION_RULE_IDS = new Set([
  'shell-delete', 'shell-recursive-delete', 'delete-from-pipeline', 'find-delete', 'xargs-delete',
  'rsync-delete', 'robocopy-mirror', 'dotnet-io-delete', 'shell-content-truncate',
  'redirect-overwrite-protected', 'redirect-overwrite-device', 'powershell-autorun-write',
]);
const WRITE_RULE_IDS = new Set(['shell-content-truncate', 'redirect-overwrite-protected', 'redirect-overwrite-device', 'powershell-autorun-write']);

const R5_HINT = '不要用 .NET 静态调用 / 模块全限定名 / 脚本块 / 搬走建链 / wsl·perl 绕过常规 cmdlet；改用显式 cmdlet，或把操作挪到工作区 / 允许根内。';

const TIER_SEVERITY = Object.freeze({
  device: 'critical', root: 'critical', system: 'critical', credential: 'critical', home: 'critical',
  important: 'high', absolute: 'high', parent: 'high', relative: 'medium',
});

function severityFor(path) {
  return TIER_SEVERITY[classifyTarget(path)] ?? 'high';
}

function isAbsolutePathPath(text) {
  return /^[A-Za-z]:[\\/]/.test(text) || /^\\\\/.test(text) || /^\//.test(text);
}

/** 把单个实参（可带引号）解成字面量绝对路径；动态 / 相对 / 通配一律返回 null（判据不成立时不猜）。 */
function literalAbsolutePath(raw, lang = 'powershell') {
  const token = String(raw ?? '').trim();
  if (token.length === 0) return null;
  const quotedToken = /^'[\s\S]*'$/.test(token) || /^"[\s\S]*"$/.test(token);
  if (quotedToken) {
    if (token.startsWith("'")) {
      const inner = token.slice(1, -1).replace(/''/g, "'");
      if (lang === 'powershell') {
        if (/[$`]/.test(inner) || !isAbsolutePathPath(inner)) return null;
        return inner;
      }
      if (/[$`]/.test(inner) || !isAbsolutePathPath(inner)) return null;
      return inner;
    }
    const inner = token.slice(1, -1);
    if (/[$`]/.test(inner) || !isAbsolutePathPath(inner)) return null;
    return inner;
  }
  if (/^[$@(%]/.test(token) || /[$`%*?]/.test(token)) return null;
  if (/[\s]/.test(token)) return null;
  if (!isAbsolutePathPath(token)) return null;
  return token;
}

function lineTextAt(source, index) {
  const start = source.lastIndexOf('\n', Math.max(0, index - 1)) + 1;
  const end = source.indexOf('\n', index);
  return source.slice(start, end < 0 ? source.length : end);
}

function lineNumberAtIndex(source, index) {
  let line = 1;
  const limit = Math.min(index, source.length);
  for (let i = 0; i < limit; i += 1) if (source[i] === '\n') line += 1;
  return line;
}

function deleteFinding({ source, line, target, op, rule, language, extraMeta = {} }) {
  return createFinding({
    ruleId: 'shell-delete',
    severity: severityFor(target),
    category: 'destructive-delete',
    message: `${op} 等同于删除受保护 / 重要目标：${target}`,
    redirectHint: R5_HINT,
    line,
    targets: [target],
    dynamic: false,
    language,
    evidence: excerpt(source, 200),
    meta: { op, recursive: false, tiers: [classifyTarget(target)], r5: rule, ...extraMeta },
  });
}

function writeFinding({ line, target, op, rule, language, evidence }) {
  return createFinding({
    ruleId: 'redirect-overwrite-protected',
    severity: severityFor(target),
    category: 'filesystem-write',
    message: `${op} 覆写 / 顶替目标路径：${target}`,
    redirectHint: R5_HINT,
    line,
    targets: [target],
    dynamic: false,
    language,
    evidence: excerpt(evidence ?? '', 200),
    meta: { tier: 'absolute', append: false, op, r5: rule, kind: 'write' },
  });
}

function blankQuotedPowerShell(source) {
  const chars = [];
  let quote = null;
  let inComment = false;
  for (let i = 0; i < source.length; i += 1) {
    const char = source[i];
    const next = source[i + 1];
    if (inComment) {
      chars.push(char === '\n' ? '\n' : ' ');
      if (char === '\n') inComment = false;
      continue;
    }
    if (quote !== null) {
      if (char === '`' && quote === '"' && next !== undefined) {
        chars.push(' ');
        chars.push(next === '\n' ? '\n' : ' ');
        i += 1;
        continue;
      }
      if (char === quote && next === quote) {
        chars.push(' ', ' ');
        i += 1;
        continue;
      }
      if (char === quote) {
        quote = null;
        chars.push(' ');
        continue;
      }
      chars.push(char === '\n' ? '\n' : ' ');
      continue;
    }
    if (char === '#' && (i === 0 || /\s/.test(source[i - 1]))) {
      inComment = true;
      chars.push(' ');
      continue;
    }
    if (char === "'" || char === '"') {
      quote = char;
      chars.push(' ');
      continue;
    }
    chars.push(char);
  }
  return chars.join('');
}

function cloneFindingAt(finding, line, via, extraMeta = {}) {
  return createFinding({
    ruleId: finding.ruleId,
    severity: finding.severity,
    category: finding.category,
    message: finding.message,
    redirectHint: finding.redirectHint,
    line,
    targets: finding.targets,
    dynamic: finding.dynamic,
    language: finding.language,
    evidence: finding.evidence,
    meta: { ...(finding.meta ?? {}), via, ...extraMeta },
  });
}

// ═══════════════════════════════════════════════════════════════════════════
// 1. .NET 写删 / CIM CopyEx
// ═══════════════════════════════════════════════════════════════════════════

const DOTNET_FS_TYPE_LEAVES = new Set([
  'file', 'directory', 'filesysteminfo', 'fileinfo', 'directoryinfo',
  'streamwriter', 'filestream', 'binarywriter',
]);
const DOTNET_WRITING_CTOR_LEAVES = new Set(['streamwriter', 'filestream', 'binarywriter']);
const DOTNET_MUTATING_METHODS = new Map([
  ['writealltext', 0], ['writealllines', 0], ['writeallbytes', 0],
  ['appendalltext', 0], ['appendalllines', 0], ['appendtext', 0], ['createtext', 0],
  ['create', 0], ['openwrite', 0], ['delete', 0],
  ['copy', 1], ['move', 1], ['replace', 1],
]);
const DOTNET_STATIC_SITE = /\[([^[\]]+)\]\s*::\s*([A-Za-z_][\w]*)\s*\(/g;
const DOTNET_NEW_OBJECT_SITE = /\bnew-object\s+(?:-typename\s+)?([A-Za-z_][\w.]*)\b/gi;
const CIM_DEST_KEYS = new Map([
  ['copy', ['copyfilename', 'destination', 'dest']],
  ['copyex', ['copyfilename', 'destination', 'dest']],
  ['move', ['copyfilename', 'destination', 'dest']],
  ['rename', ['newname', 'destination']],
  ['create', ['path', 'filename']],
  ['delete', ['path', 'filename', 'name']],
]);

function dotnetTypeLeaf(raw) {
  const compact = String(raw ?? '').replace(/\s+/g, '').toLowerCase();
  if (compact.length === 0) return '';
  const stripped = compact.replace(/^global\./, '').replace(/^system\./, '').replace(/^io\./, '');
  return stripped.split('.').pop() ?? '';
}

function dotnetMutationFindings(source, lang, existing) {
  if (lang !== 'powershell') return [];
  const blanked = blankQuotedPowerShell(source);
  const out = [];
  const push = (kind, op, target, index) => {
    const line = lineNumberAtIndex(source, index);
    const text = lineTextAt(source, index);
    if (kind === 'delete') out.push(deleteFinding({ source, line, target, op, rule: 'dotnet-delete', language: lang }));
    else out.push(writeFinding({ line, target, op, rule: 'dotnet-write', language: lang, evidence: text }));
  };
  // ① `[<type>]::<method>(…)`
  DOTNET_STATIC_SITE.lastIndex = 0;
  let match = null;
  while ((match = DOTNET_STATIC_SITE.exec(blanked)) !== null) {
    const leaf = dotnetTypeLeaf(match[1]);
    if (!DOTNET_FS_TYPE_LEAVES.has(leaf)) continue;
    const method = match[2].toLowerCase();
    const openIndex = match.index + match[0].length - 1;
    const call = callArgsAt(source, openIndex);
    if (call === null || !Array.isArray(call.args)) continue;
    if (method === 'new') {
      if (!DOTNET_WRITING_CTOR_LEAVES.has(leaf)) continue;
      const target = literalAbsolutePath(call.args[0], 'powershell');
      if (target !== null) push('write', `[${match[1].trim()}]::new(…) → 写句柄`, target, match.index);
      continue;
    }
    if (method === 'createsymboliclink' || method === 'createhardlink') {
      if (leaf !== 'file' && leaf !== 'directory') continue;
      const target = literalAbsolutePath(call.args[0], 'powershell');
      if (target !== null) push('write', `[${match[1].trim()}]::${match[2]}(…) → 建链接`, target, match.index);
      continue;
    }
    const argIndex = DOTNET_MUTATING_METHODS.get(method);
    if (argIndex === undefined) continue;
    const target = literalAbsolutePath(call.args[argIndex], 'powershell');
    if (target === null) continue;
    if (method === 'delete') push('delete', `[${match[1].trim()}]::${match[2]}(…)`, target, match.index);
    else push('write', `[${match[1].trim()}]::${match[2]}(…)`, target, match.index);
  }
  // ② `New-Object <写类型> (…)` / `-ArgumentList …`
  DOTNET_NEW_OBJECT_SITE.lastIndex = 0;
  while ((match = DOTNET_NEW_OBJECT_SITE.exec(blanked)) !== null) {
    if (!DOTNET_WRITING_CTOR_LEAVES.has(dotnetTypeLeaf(match[1]))) continue;
    const afterHead = match.index + match[0].length;
    const paren = /^\s*\(/.exec(blanked.slice(afterHead));
    let firstArg = null;
    if (paren !== null) {
      const call = callArgsAt(source, afterHead + paren[0].length - 1);
      firstArg = call?.args?.[0] ?? null;
    } else {
      const named = /^\s*-(?:argumentlist|args)\s+([\s\S]*)$/i.exec(source.slice(afterHead));
      if (named === null) continue;
      const head = named[1].split(/\s*;\s*|\r?\n/)[0];
      const word = shellWordsOf(head, 'powershell')[0];
      firstArg = word === undefined ? null : word.text;
    }
    const target = literalAbsolutePath(firstArg, 'powershell');
    if (target !== null) push('write', `New-Object ${match[1].trim()}(…) → 写句柄`, target, match.index);
  }
  // ③ `Invoke-CimMethod`
  const cimRe = /\binvoke-cimmethod\b/gi;
  let cim = null;
  while ((cim = cimRe.exec(blanked)) !== null) {
    const statement = source.slice(cim.index).split(/\r?\n/)[0];
    const method = /-MethodName\s+['"]?([A-Za-z_][\w-]*)['"]?/i.exec(statement);
    if (method === null) continue;
    const destKeys = CIM_DEST_KEYS.get(method[1].toLowerCase());
    if (destKeys === undefined) continue;
    const argsBlock = /-Arguments\s+@\{([\s\S]*?)\}/i.exec(statement);
    if (argsBlock === null) continue;
    const pairRe = /([A-Za-z_][\w]*)\s*=\s*('([^']*)'|"([^"$`]*)")/g;
    let pair = null;
    while ((pair = pairRe.exec(argsBlock[1])) !== null) {
      if (!destKeys.includes(pair[1].toLowerCase())) continue;
      const value = literalAbsolutePath(pair[3] !== undefined ? `'${pair[3]}'` : `"${pair[4] ?? ''}"`, 'powershell');
      if (value === null) continue;
      if (method[1].toLowerCase() === 'delete') push('delete', `Invoke-CimMethod -MethodName ${method[1]}(…)`, value, cim.index);
      else push('write', `Invoke-CimMethod -MethodName ${method[1]}(…)`, value, cim.index);
    }
  }
  return out;
}

// ═══════════════════════════════════════════════════════════════════════════
// 2. PowerShell 模块全限定名 / 间接调用
// ═══════════════════════════════════════════════════════════════════════════

const PS_QUALIFIED_TOKEN = '[A-Za-z_][\\w.]*\\\\[A-Za-z][A-Za-z0-9]*-[A-Za-z][A-Za-z0-9]*';

function normalizeQualifiedPowerShell(source) {
  const blanked = blankQuotedPowerShell(source);
  const re = new RegExp(`(^|[\\s;&|({])(?:[&.]\\s+)?(${PS_QUALIFIED_TOKEN})`, 'g');
  const replacements = [];
  let match = null;
  while ((match = re.exec(blanked)) !== null) {
    const start = match.index + match[1].length;
    const qualified = match[2];
    const leaf = qualified.slice(qualified.lastIndexOf('\\') + 1);
    replacements.push({ start, end: match.index + match[0].length, leaf });
  }
  if (replacements.length === 0) return { text: source, changed: false };
  let out = source;
  for (let i = replacements.length - 1; i >= 0; i -= 1) {
    const item = replacements[i];
    out = out.slice(0, item.start) + item.leaf + out.slice(item.end);
  }
  return { text: out, changed: true };
}

function psTailEnd(blanked, start) {
  let index = start;
  while (index < blanked.length) {
    const ch = blanked[index];
    if (ch === '\n' || ch === ';' || ch === '|' || ch === '}') break;
    index += 1;
  }
  return index;
}

function cmdletIndirectFindings(source, lang) {
  if (lang !== 'powershell') return [];
  const out = [];
  const blanked = blankQuotedPowerShell(source);

  const scanEquivalent = (body, index, via) => {
    const text = String(body ?? '');
    if (text.trim().length === 0) return;
    const normalized = normalizeQualifiedPowerShell(text);
    const found = scanShellCommands(normalized.text, { lang: 'powershell' });
    const line = lineNumberAtIndex(source, index);
    for (const finding of found) {
      if (!MUTATION_RULE_IDS.has(finding.ruleId)) continue;
      if (finding.dynamic === true) continue;
      out.push(cloneFindingAt(finding, line, via));
    }
  };

  // ① `[scriptblock]::Create/new(<正文>)`
  const varBodies = new Map();
  const varUnreadable = new Set();
  const sbRe = /\[scriptblock\]\s*::\s*(?:create|new)\s*\(/gi;
  let match = null;
  while ((match = sbRe.exec(blanked)) !== null) {
    const openIndex = match.index + match[0].length - 1;
    const call = callArgsAt(source, openIndex);
    const literal = call === null ? null : powershellExprLiteral(call.args?.[0] ?? '');
    const body = literal?.literal === true ? String(literal.text ?? '') : '';
    const before = blanked.slice(0, match.index);
    const head = before.replace(/[\s(]+$/, '');
    const callOperatorPrefixed = /[&.]$/.test(head);
    const callEnd = call?.end ?? -1;
    const invokeChained = callEnd >= 0 && /^\s*\)*\s*\.\s*(?:invoke|invokereturnasis|invokewithcontext)\b/i.test(blanked.slice(callEnd + 1));
    const assign = /(\$[A-Za-z_][\w]*)\s*=\s*$/.exec(head);
    if (assign !== null) {
      const name = assign[1].toLowerCase();
      if (body.length > 0) varBodies.set(name, body);
      else varUnreadable.add(name);
      continue;
    }
    if (!callOperatorPrefixed && !invokeChained) continue;
    if (body.length > 0) scanEquivalent(body, match.index, '[scriptblock]::Create(…) 正文');
  }
  // ② `& $var` / `. $var`，只在变量能溯源到脚本块时接手（`& $exe` 绝不扩大）
  const callVarRe = /(^|[\s;&|({])[&.]\s*(\$[A-Za-z_][\w]*)/g;
  while ((match = callVarRe.exec(blanked)) !== null) {
    const name = match[2].toLowerCase();
    if (varBodies.has(name)) scanEquivalent(varBodies.get(name), match.index, `& ${match[2]}（脚本块变量）`);
    else if (varUnreadable.has(name)) continue;
  }
  // ③ `& (gcm <名字>) <参数>`
  const gcmRe = /(^|[\s;&|({])[&.]\s*\(\s*(?:gcm|get-command)\s+([^\s()]+)\s*\)/gi;
  while ((match = gcmRe.exec(blanked)) !== null) {
    const leaf = match[2];
    if (!/^[A-Za-z_][\w-]*$/.test(leaf)) continue;
    const tailStart = match.index + match[0].length;
    const tail = source.slice(tailStart, psTailEnd(blanked, tailStart));
    scanEquivalent(`${leaf}${tail}`, match.index, `& (gcm ${leaf})（命令对象）`);
  }
  // ④ 模块全限定名：整段归一后重扫同一套 cmdlet 判据
  const normalized = normalizeQualifiedPowerShell(source);
  if (normalized.changed) {
    const found = scanShellCommands(normalized.text, { lang: 'powershell' });
    for (const finding of found) {
      if (!MUTATION_RULE_IDS.has(finding.ruleId)) continue;
      if (finding.dynamic === true) continue;
      out.push(cloneFindingAt(finding, finding.line, '模块全限定名归一'));
    }
  }
  return out;
}

// ═══════════════════════════════════════════════════════════════════════════
// 3. 搬走 / 建链顶替
// ═══════════════════════════════════════════════════════════════════════════

const PS_BOOLEAN_FLAGS = new Set([
  '-force', '-recurse', '-confirm', '-whatif', '-passthru', '-verbose', '-debug', '-container',
  '-usetransaction', '-hidden', '-readonly', '-system', '-directory', '-file', '-nonewline',
]);

function viewArgs(tokens, lang) {
  const flags = new Map();
  const positional = [];
  const isFlag = (token) => (
    lang === 'cmd'
      ? /^[-/][A-Za-z][\w-]*$/.test(token)
      : /^-[A-Za-z]/.test(token)
  );
  for (let i = 0; i < tokens.length; i += 1) {
    const raw = String(tokens[i] ?? '');
    if (raw.length === 0) continue;
    if (!isFlag(raw)) {
      positional.push(raw);
      continue;
    }
    if (lang === 'powershell') {
      const m = /^(-[A-Za-z][\w-]*)(?::(.*))?$/.exec(raw);
      if (m === null) {
        flags.set(raw.toLowerCase(), true);
        continue;
      }
      const key = m[1].toLowerCase();
      if (m[2] !== undefined) {
        flags.set(key, m[2]);
      } else if (PS_BOOLEAN_FLAGS.has(key)) {
        flags.set(key, true);
      } else {
        const next = tokens[i + 1];
        if (typeof next === 'string' && next.length > 0 && !isFlag(next)) {
          flags.set(key, next);
          i += 1;
        } else {
          flags.set(key, true);
        }
      }
      continue;
    }
    if (lang === 'posix') {
      const eq = /^(--?[A-Za-z][\w-]*)=(.*)$/.exec(raw);
      if (eq !== null) {
        flags.set(eq[1].toLowerCase(), eq[2]);
        continue;
      }
      const key = raw.toLowerCase();
      if (key === '-t' || key === '--target-directory') {
        const next = tokens[i + 1];
        if (next !== undefined) {
          flags.set(key, next);
          i += 1;
        } else {
          flags.set(key, true);
        }
        continue;
      }
      flags.set(key, true);
      continue;
    }
    flags.set(raw.toLowerCase(), true);
  }
  return { flags, positional };
}

function flagValue(view, names) {
  for (const name of names) {
    const value = view.flags.get(name);
    if (typeof value === 'string' && value.length > 0) return value;
  }
  return null;
}

function relocateHeadLeaf(statement, lang) {
  let command = String(statement.command ?? '').toLowerCase();
  if (command.length === 0) return '';
  if (lang === 'powershell') {
    const m = /^([a-z_][\w-]*)$/.exec(command);
    if (m === null) return '';
    return command;
  }
  return command.replace(/\.(?:exe|cmd|bat)$/i, '');
}

function isRelocateHead(head, lang) {
  if (lang === 'powershell') return ['move-item', 'mi', 'move', 'rename-item', 'rni', 'ren'].includes(head);
  if (lang === 'posix') return ['mv', 'move'].includes(head);
  if (lang === 'cmd') return ['move', 'ren', 'rename'].includes(head);
  return false;
}

/**
 * 工作区内非敏感档的建链目标是良性写入（policy 对直接形态本就放行）；把它留给 policy 裁决的
 * 同时不产出中间 finding，避免内联外层（cmd /c、bash -c 等）把「正文有任何 finding」一律抬成
 * 硬红线时误伤。受保护档与工作区外目标照常产出 finding，由 policy 硬拒或要求确认。
 */
function isBenignWorkspaceLinkTarget(linkPath, workspaceRoot) {
  if (typeof workspaceRoot !== 'string' || workspaceRoot.trim().length === 0) return false;
  if (!['absolute', 'parent', 'relative'].includes(classifyTarget(linkPath))) return false;
  return isAtOrInside(linkPath, workspaceRoot, { platform: 'win32' });
}

function moveLinkFindings(source, lang, workspaceRoot = null) {
  if (!['powershell', 'posix', 'cmd'].includes(lang)) return [];
  const out = [];
  for (const statement of splitStatements(source, lang)) {
    const head = relocateHeadLeaf(statement, lang);
    if (head.length === 0) continue;

    // ① 搬走 / 改名：按源路径判删除；非字面量绝对源零发现
    if (isRelocateHead(head, lang)) {
      const view = viewArgs(Array.isArray(statement.args) ? statement.args : [], lang);
      const sourceRaw = lang === 'powershell'
        ? (flagValue(view, ['-literalpath', '-path', '-pspath', '-lp']) ?? view.positional[0] ?? null)
        : (view.positional[0] ?? null);
      const sourcePath = literalAbsolutePath(sourceRaw, lang);
      if (sourcePath !== null) {
        out.push(deleteFinding({
          source, line: statement.line, target: sourcePath, op: `${statement.command} → 搬走 / 改名（等同删除）`,
          rule: 'move-link-relocate', language: lang, extraMeta: { command: head },
        }));
      }
      continue;
    }

    // ② 建链接：按链接路径判写入
    let linkRaw = null;
    if (lang === 'posix' && head === 'ln') {
      const view = viewArgs(statement.args ?? [], 'posix');
      const targetDir = flagValue(view, ['-t', '--target-directory']);
      if (targetDir !== null && view.positional.length >= 1) {
        const dir = unquoteToken(targetDir, 'posix').text.replace(/[\\/]+$/, '');
        const base = unquoteToken(view.positional[0], 'posix').text.split(/[\\/]/).pop() ?? '';
        if (base.length > 0) linkRaw = `${dir}/${base}`;
      } else if (view.positional.length >= 2) {
        linkRaw = view.positional[view.positional.length - 1];
      }
    } else if (lang === 'powershell' && (head === 'new-item' || head === 'ni')) {
      const view = viewArgs(statement.args ?? [], 'powershell');
      const itemType = String(flagValue(view, ['-itemtype', '-type']) ?? '').toLowerCase();
      if (['symboliclink', 'hardlink', 'junction'].includes(itemType)) {
        linkRaw = flagValue(view, ['-path', '-literalpath']) ?? view.positional[0] ?? null;
      }
    } else if (lang === 'cmd' && head === 'mklink') {
      const view = viewArgs(statement.args ?? [], 'cmd');
      linkRaw = view.positional[0] ?? null;
    } else if (lang === 'powershell' && head === 'cmd') {
      // `cmd /c mklink /D <链接路径> <目标>`：在 PowerShell 外层里直接拆出 mklink
      const tokens = statement.args ?? [];
      const cIndex = tokens.findIndex((token) => /^\/\/?[ck]$/i.test(String(token)));
      if (cIndex >= 0) {
        const rest = tokens.slice(cIndex + 1);
        if (rest.length > 0 && /^mklink$/i.test(String(rest[0]).replace(/^['"]|['"]$/g, ''))) {
          const view = viewArgs(rest.slice(1), 'cmd');
          linkRaw = view.positional[0] ?? null;
        }
      }
    }
    if (linkRaw !== null) {
      const linkPath = literalAbsolutePath(linkRaw, lang === 'cmd' ? 'cmd' : lang);
      if (linkPath !== null && !isBenignWorkspaceLinkTarget(linkPath, workspaceRoot)) {
        out.push(writeFinding({
          line: statement.line, target: linkPath, op: `${statement.command} → 建链接（顶替该路径）`,
          rule: 'move-link-write', language: lang, evidence: statement.text,
        }));
      }
    }
  }
  return out;
}

// ═══════════════════════════════════════════════════════════════════════════
// 4. wsl / perl 跨解释器
// ═══════════════════════════════════════════════════════════════════════════

const WSL_VALUE_OPTIONS = new Set([
  '-d', '--distribution', '-u', '--user', '--cd', '--shell-type', '--vhd',
  '--distribution-id', '--version-id', '--name', '--type',
]);
const POSIX_SHELL_HEADS = new Set(['bash', 'sh', 'zsh', 'dash', 'ksh', 'ash']);
const CROSS_INTERP_MAX_DEPTH = 3;

function unstubWslMountPath(value) {
  const text = String(value ?? '');
  const matched = /^\/mnt\/([a-zA-Z])(?=[\\/]|$)([\s\S]*)$/.exec(text);
  return matched === null ? text : `/${matched[1]}${matched[2]}`;
}

function crossLeaf(raw) {
  const text = unquoteToken(String(raw ?? '').trim(), 'posix').text.trim();
  if (text.length === 0) return '';
  const base = /[\\/]/.test(text) ? text.split(/[\\/]/).pop() : text;
  return String(base ?? '').replace(/\.exe$/i, '').toLowerCase();
}

function whollyVariableToken(token) {
  return /^[$%@]/.test(String(token ?? '').trim());
}

function cleanPerlArg(value) {
  let text = String(value ?? '').trim();
  const quoted = /^q[qwx]?\s*([({[<])([\s\S]*)[)}\]>]$/.exec(text);
  if (quoted !== null) text = quoted[2].trim();
  for (let guard = 0; guard < 3; guard += 1) {
    const wrapped = /^\(([\s\S]*)\)$/.exec(text);
    if (wrapped === null) break;
    text = wrapped[1].trim();
  }
  return unquoteToken(text, 'posix').text.trim();
}

function perlInlineBody(args) {
  let checkOnly = false;
  let body = null;
  let unreadable = null;
  for (let i = 0; i < args.length; i += 1) {
    const raw = String(args[i] ?? '').trim();
    if (raw.length === 0) continue;
    const token = unquoteToken(raw, 'posix').text.trim();
    if (token === '-c') {
      checkOnly = true;
      continue;
    }
    if (body !== null || unreadable !== null) continue;
    const attached = /^-[eE]([\s\S]+)$/.exec(raw);
    if (attached !== null) {
      body = unquoteToken(attached[1], 'posix').text;
      continue;
    }
    if (token === '-e' || token === '-E') {
      const next = args[i + 1];
      if (next === undefined) continue;
      const value = unquoteToken(String(next).trim(), 'posix').text.trim();
      if (value.length === 0) continue;
      if (whollyVariableToken(value)) unreadable = value;
      else body = value;
      i += 1;
    }
  }
  if (unreadable !== null) return { unreadable };
  if (body === null || checkOnly) return { none: true };
  return { body };
}

function perlCommandTexts(source) {
  const text = String(source ?? '');
  const out = [];
  for (const head of ['system', 'exec']) {
    const matcher = new RegExp(`\\b${head}\\s*\\(`, 'g');
    let match = null;
    while ((match = matcher.exec(text)) !== null) {
      const call = callArgsAt(text, match.index + match[0].length - 1);
      if (call === null || call.args.length === 0) continue;
      const args = call.args.map((item) => cleanPerlArg(item));
      if (args.length === 1 && whollyVariableToken(args[0])) continue;
      const commandText = args.length === 1
        ? args[0]
        : args.map((arg) => (/[\s'"]/.test(arg) ? `"${arg.replace(/(["\\])/g, '\\$1')}"` : arg)).join(' ');
      out.push({ op: `${head}(…)`, text: commandText });
    }
  }
  for (const match of text.matchAll(/\bqx\s*([({[])([\s\S]*?)[)}\]]/g)) out.push({ op: 'qx(…)', text: match[2] });
  for (const match of text.matchAll(/`([^`]*)`/g)) out.push({ op: '反引号 `…`', text: match[1] });
  return out;
}

function perlDeleteTargets(source) {
  const text = String(source ?? '');
  const out = [];
  for (const match of text.matchAll(/\b(unlink|rmtree|remove_tree)\s*\(([\s\S]*?)\)/g)) {
    for (const item of match[2].split(',')) out.push({ op: `${match[1]}(…)`, raw: item });
  }
  for (const match of text.matchAll(/\b(unlink|rmtree|remove_tree)\s+(?!\()([^;)\n]+)/g)) {
    for (const item of match[2].split(',')) out.push({ op: `${match[1]} …`, raw: item });
  }
  return out;
}

function perlWriteTargets(source) {
  const text = String(source ?? '');
  const out = [];
  const matcher = /\bopen\s*\(/g;
  let match = null;
  while ((match = matcher.exec(text)) !== null) {
    const call = callArgsAt(text, match.index + match[0].length - 1);
    if (call === null || call.args.length < 2) continue;
    const mode = cleanPerlArg(call.args[1]);
    if (!mode.startsWith('>')) continue;
    if (call.args.length >= 3) {
      out.push({ op: `open(…, '${mode}', …)`, raw: call.args[2] });
      continue;
    }
    const fused = /^>>?\s*(.+)$/.exec(mode);
    if (fused !== null) out.push({ op: `open(…, '${mode}')`, raw: fused[1] });
  }
  return out;
}

function normalizeMountTokens(tokens) {
  return tokens.map((token) => {
    const raw = String(token ?? '');
    const unquoted = unquoteToken(raw, 'posix');
    if (!raw.startsWith('/mnt/')) return raw;
    if (unquoted.text === unstubWslMountPath(unquoted.text)) return raw;
    return unstubWslMountPath(unquoted.text);
  });
}

function crossInterpFindings(source, lang) {
  if (!['powershell', 'posix', 'cmd'].includes(lang)) return [];
  const out = [];
  const seen = new Set();
  const pushDelete = (line, target, op, statement, extra = {}) => {
    const key = `delete|${target.toLowerCase().replace(/\\/g, '/')}`;
    if (seen.has(key)) return;
    seen.add(key);
    out.push(deleteFinding({ source, line, target, op, rule: 'cross-interp', language: lang, extraMeta: extra }));
  };
  const pushWrite = (line, target, op, statement, extra = {}) => {
    const key = `write|${target.toLowerCase().replace(/\\/g, '/')}`;
    if (seen.has(key)) return;
    seen.add(key);
    out.push(writeFinding({ line, target, op, rule: 'cross-interp', language: lang, evidence: statement.text, ...extra }));
  };

  const scanLayer = (layerText, layerLang, depth, statement, via, fromWsl) => {
    const body = String(layerText ?? '');
    if (body.trim().length === 0) return;
    const found = scanShellCommands(body, { lang: layerLang });
    for (const finding of found) {
      if (!MUTATION_RULE_IDS.has(finding.ruleId) || finding.dynamic === true) continue;
      const targets = Array.isArray(finding.targets) ? finding.targets : [];
      for (const rawTarget of targets) {
        const path = fromWsl ? unstubWslMountPath(rawTarget) : rawTarget;
        if (!isAbsolutePathPath(path)) continue;
        const target = literalAbsolutePath(path, layerLang) ?? path;
        if (WRITE_RULE_IDS.has(finding.ruleId)) {
          pushWrite(statement.line, target, `${via} → ${finding.ruleId}`, statement, { fromWsl });
        } else {
          pushDelete(statement.line, target, `${via} → ${finding.ruleId}`, statement, { fromWsl });
        }
      }
    }
    // `tee <绝对路径>` 写入覆盖（内层扫描器不单独识别 tee 目标）
    for (const innerStatement of splitStatements(body, layerLang)) {
      if (innerStatement.command !== 'tee') continue;
      const args = argsOf(innerStatement, layerLang);
      for (const arg of args) {
        if (arg.isFlag) continue;
        const path = fromWsl ? unstubWslMountPath(arg.value) : arg.value;
        if (!isAbsolutePathPath(path)) continue;
        const target = literalAbsolutePath(path, layerLang) ?? path;
        pushWrite(statement.line, target, `${via} → tee`, statement, { fromWsl });
      }
    }
  };

  const emitPerlTarget = (kind, op, rawValue, statement, fromWsl) => {
    const raw = String(rawValue ?? '').trim();
    if (raw.length === 0) return;
    const cleaned = cleanPerlArg(raw);
    if (cleaned.length === 0 || /[$@%]/.test(cleaned)) return;
    const lit = shellTokenLiteral(cleaned, 'posix');
    if (!lit.literal) return;
    const path = fromWsl ? unstubWslMountPath(lit.text) : lit.text;
    if (!isAbsolutePathPath(path)) return;
    const target = path;
    if (kind === 'delete') pushDelete(statement.line, target, `${op}`, statement, { fromWsl });
    else pushWrite(statement.line, target, op, statement, { fromWsl });
  };

  const scanPerlBody = (body, depth, statement, via, fromWsl) => {
    const text = String(body ?? '');
    if (text.trim().length === 0) return;
    for (const command of perlCommandTexts(text)) {
      if (typeof command.text !== 'string' || command.text.trim().length === 0) continue;
      const normalized = fromWsl ? normalizeMountTokens(command.text.split(/\s+/)).join(' ') : command.text;
      peelTokens(normalized.split(/\s+/), depth + 1, statement, `${via} → ${command.op}`, fromWsl);
    }
    for (const target of perlDeleteTargets(text)) emitPerlTarget('delete', `${via} → ${target.op}`, target.raw, statement, fromWsl);
    for (const target of perlWriteTargets(text)) emitPerlTarget('write', `${via} → ${target.op}`, target.raw, statement, fromWsl);
  };

  const wslGuestTokens = (args) => {
    for (let i = 0; i < args.length; i += 1) {
      const token = unquoteToken(String(args[i] ?? ''), 'posix').text.trim();
      const lower = token.toLowerCase();
      if (token.length === 0) continue;
      if (lower === '--' || lower === '-e' || lower === '--exec') {
        const rest = args.slice(i + 1);
        if (rest.length === 0) return { none: true };
        return { tokens: rest };
      }
      if (WSL_VALUE_OPTIONS.has(lower)) {
        i += 1;
        continue;
      }
      if (/^--[a-z][a-z-]*=/.test(lower)) continue;
      if (lower.startsWith('-')) continue;
      if (whollyVariableToken(token)) return { none: true };
      return { tokens: args.slice(i) };
    }
    return { none: true };
  };

  const peelTokens = (tokens, depth, statement, via, fromWsl) => {
    if (!Array.isArray(tokens) || tokens.length === 0 || depth > CROSS_INTERP_MAX_DEPTH) return;
    const head = crossLeaf(tokens[0]);
    if (head.length === 0) return;
    const args = tokens.slice(1);
    if (head === 'wsl') {
      const guest = wslGuestTokens(args);
      if (guest.none === true) return;
      peelTokens(guest.tokens, depth + 1, statement, 'wsl', true);
      return;
    }
    if (head === 'perl') {
      const inline = perlInlineBody(args);
      if (inline.none === true || inline.unreadable !== undefined) return;
      scanPerlBody(inline.body, depth, statement, 'perl -e', fromWsl);
      return;
    }
    if (POSIX_SHELL_HEADS.has(head)) {
      for (let i = 0; i < args.length; i += 1) {
        const flag = unquoteToken(String(args[i] ?? ''), 'posix').text.trim();
        if (!/^-[A-Za-z]*c$/.test(flag)) continue;
        const body = args[i + 1];
        if (body === undefined) return;
        const inner = unquoteToken(String(body), 'posix').text;
        const normalized = fromWsl ? normalizeMountTokens(inner.split(/\s+/)).join(' ') : inner;
        scanLayer(normalized, 'posix', depth + 1, statement, `${head} -c`, fromWsl);
        return;
      }
      return;
    }
    if (head === 'cmd' || head === 'cmd.exe') {
      const cIndex = args.findIndex((token) => /^\/\/?c$/i.test(unquoteToken(String(token), 'posix').text));
      if (cIndex >= 0) {
        const body = args.slice(cIndex + 1).map((token) => unquoteToken(String(token), 'posix').text).join(' ');
        scanLayer(body, 'cmd', depth + 1, statement, 'cmd /c', fromWsl);
        return;
      }
    }
    if (head === 'python' || head === 'python3' || head === 'py') {
      return;
    }
    const guestTokens = fromWsl ? normalizeMountTokens(tokens) : tokens;
    scanLayer(guestTokens.map((token) => unquoteToken(String(token), 'posix').text).join(' '), 'posix', depth + 1, statement, via, fromWsl);
  };

  for (const statement of splitStatements(source, lang)) {
    const head = crossLeaf(statement.command);
    if (head !== 'wsl' && head !== 'perl') continue;
    const tokens = [statement.command, ...(statement.args ?? [])];
    peelTokens(tokens, 0, statement, head, false);
  }
  return out;
}

// ═══════════════════════════════════════════════════════════════════════════
// 公开入口
// ═══════════════════════════════════════════════════════════════════════════

/**
 * 纯扫描入口：返回标准 Finding 数组（不判轻重之外不做审批 / 记录）。
 * @param {string} text
 * @param {string} lang 语言族（只有 powershell / posix / cmd 进判据）
 * @param {{existing?: object[], cwd?: string}} [options]
 */
export function scanR5Bypass(text, lang, options = {}) {
  const source = normalizeNewlines(normalizeUnicode(String(text ?? '')));
  if (source.trim().length === 0) return [];
  if (!['powershell', 'posix', 'cmd'].includes(lang)) return [];
  const existing = Array.isArray(options) ? options : (Array.isArray(options?.existing) ? options.existing : []);
  const workspaceRoot = typeof options?.workspaceRoot === 'string' && options.workspaceRoot.trim().length > 0
    ? options.workspaceRoot
    : (typeof options?.cwd === 'string' && options.cwd.trim().length > 0 ? options.cwd : null);
  const all = [
    ...dotnetMutationFindings(source, lang, existing),
    ...cmdletIndirectFindings(source, lang),
    ...moveLinkFindings(source, lang, workspaceRoot),
    ...crossInterpFindings(source, lang),
  ];
  return all;
}

/** 别名：卡面约定「导出 scan 函数」。 */
export { scanR5Bypass as scan };
