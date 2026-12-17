// src/core/inline-script-writes.mjs — 同一条命令里「先写脚本、随后执行」的写入正文索引。
//
// ═══ 为什么需要这一层 ═══
// 审计里 `script-missing` 最常见的形态就是：
//
//   cat > var/tmp/x.py <<'EOF'
//   …脚本正文…
//   EOF
//   python var/tmp/x.py
//
// 裁决发生在命令**执行之前**，脚本文件此刻还不存在，脚本闭包按 `ENOENT` 判「读不到、不可核实」
// 于是 fail-closed 拦截一条完全良性的命令。本模块把同一条命令里写入的正文抽出来，按**写入路径**
// 建执行序号时间线；调用方按执行点查询覆盖/追加结果，只有 `kind:'none'` 才能证明该上下文没有先前写入。
// 未知正文、目标、顺序或其它上下文的同路径写入均回 `complete:false`，不保留良性前缀。
//
// ═══ 边界（刻意不做的事，未知即不算数）═══
//   · 不放宽任何预算：返回正文仍受调用方 `maxScriptBytes` 约束；
//   · 不猜内容：正文或写入顺序不可完整还原时明确返回不完整；
//   · 不重实现词法：语句切分、heredoc 提取、分词全部复用 `scan/index.mjs`（`splitStatements` /
//     `extractHeredocs` / `shellWordsOf`），本模块只补目标归属与已知/未知写入事实；
//   · 不判定裁决、不读取磁盘：已有文件追加由调用方注入 `readBase`；是否拒绝由闭包/裁决层决定。

import { extractHeredocs, shellWordsOf, splitStatements } from './scan/index.mjs';

/**
 * 认得的写入形态（写进 `detail.via`，测试与排障按它断言）。
 * 加新形态前先回答两件事：正文能否在不执行的前提下完整取出？取不全时会不会变成放行？
 */
export const INLINE_WRITE_KINDS = Object.freeze({
  HEREDOC: 'heredoc',
  ECHO: 'echo',
});

/** 会把 stdout 落到文件的命令（heredoc 正文则由 `extractHeredocs` 提供）。 */
const TEE_COMMAND = 'tee';
/** `echo` 的实参必须全是单引号字面量才敢当正文（双引号/裸词会展开变量）。 */
const ECHO_COMMAND = 'echo';

/** `> path` / `1>>path` 这类 stdout 重定向；`2>` / `>&1` 不写脚本正文，跳过。 */
const STDOUT_REDIRECT = /^(\d*)(>>?)(.*)$/;

/** 单引号字面量（POSIX 单引号内无转义，出现内嵌引号就不是一个字面量）。 */
const SINGLE_QUOTED = /^'[^']*'$/;

function asString(value) {
  return typeof value === 'string' ? value : (value === null || value === undefined ? '' : String(value));
}

/** 去掉一层成对引号（`'> x.py'` 这种写法只有在两端引号成对时才剥）。 */
function unquote(raw) {
  const text = asString(raw).trim();
  if (text.length < 2) return text;
  const first = text[0];
  if ((first === '\'' || first === '"') && text[text.length - 1] === first) return text.slice(1, -1);
  return text;
}

/** 重定向目标是否可用：`&1`（dup fd）、变量/命令替换（静态不可知）一律不猜。 */
function isStaticTarget(path) {
  const text = asString(path).trim();
  if (text.length === 0) return false;
  return !text.startsWith('&') && !/[$`]/.test(text);
}

/**
 * 一条语句里 stdout 重定向的目标（`> a.py`、`>a.py`、`>> a.py` 三种写法都收）。
 *
 * @param {{text: string, value?: string}[]} words
 * @returns {{path: string, append: boolean}[]}
 */
function stdoutTargets(words) {
  const out = [];
  for (let index = 0; index < words.length; index += 1) {
    const match = STDOUT_REDIRECT.exec(asString(words[index]?.text));
    if (match === null) continue;
    const [, fd, operator, rest] = match;
    if (fd !== '' && fd !== '1') continue; // `2>` 是 stderr，不产生脚本文件
    let target = rest;
    if (target.length === 0) {
      // `> path`：目标是下一个词（用 `value` 拿到去引号后的路径，而不是带引号的原文）
      target = asString(words[index + 1]?.value);
      index += 1;
    }
    target = unquote(target);
    if (!isStaticTarget(target)) continue;
    out.push({ path: target, append: operator === '>>' });
  }
  return out;
}

/** `tee` 的写入目标来自位置参数（`tee path <<'EOF'`），不是重定向语法。 */
function teeTargets(words) {
  const append = words.some((word) => {
    const value = asString(word?.value);
    return value === '-a' || value === '--append';
  });
  const out = [];
  for (let index = 1; index < words.length; index += 1) {
    const value = asString(words[index]?.value);
    if (value.length === 0) continue;
    if (/^[<>]/.test(value)) break; // 到重定向段落为止，后面不是 tee 的目标
    if (value.startsWith('-') && value !== '-') continue; // `-a` / `-i` 等开关
    if (!isStaticTarget(value)) continue;
    out.push({ path: value, append });
  }
  return out;
}

/** heredoc 正文（`<<-` 要先剥掉行首制表符，否则正文与写进文件的内容不一致）。 */
function heredocText(heredoc) {
  const body = asString(heredoc?.body);
  if (heredoc?.strip !== true) return body;
  return body.split('\n').map((line) => line.replace(/^\t+/, '')).join('\n');
}

/** 语句的实参里剔除重定向片段，剩下的才可能是被写入的正文（`echo …` 用）。 */
function literalArgs(words) {
  const out = [];
  for (let index = 1; index < words.length; index += 1) {
    const text = asString(words[index]?.text);
    if (STDOUT_REDIRECT.test(text)) {
      if (STDOUT_REDIRECT.exec(text)[3].length === 0) index += 1; // 吃掉重定向目标
      continue;
    }
    if (/^<</.test(text)) break; // heredoc 标记之后是正文区间，不是实参
    if (text.startsWith('-') && text !== '-') continue; // `-n` / `-e` 等开关
    out.push(words[index]);
  }
  return out;
}

/**
 * 一条语句的写入正文（认不出来就返回 `null`，让闭包维持 `script-missing`）。
 *
 * @returns {{text: string, via: string} | null}
 */
function writeContentOf(command, words, heredoc) {
  if (heredoc !== null) {
    if (command !== 'cat' && command !== TEE_COMMAND) return null;
    return { text: heredocText(heredoc), via: INLINE_WRITE_KINDS.HEREDOC };
  }
  if (command !== ECHO_COMMAND) return null;
  const args = literalArgs(words);
  if (args.length === 0) return null;
  // 只有「全部实参都是单引号字面量」才敢当正文：双引号与裸词会做变量/命令替换，
  // 静态正文与实际内容不一致，按它扫描等于用错的文本放行。
  const values = [];
  for (const word of args) {
    const text = asString(word?.text);
    if (!SINGLE_QUOTED.test(text)) return null;
    values.push(text.slice(1, -1));
  }
  return { text: `${values.join(' ')}\n`, via: INLINE_WRITE_KINDS.ECHO };
}

/**
 * 抽出一次命令里的所有「脚本写入」事实。
 *
 * @param {string} text 完整命令原文
 * @param {{lang?: 'powershell'|'posix'|'cmd'}} [options]
 * @returns {{path: string, content: string, bytes: number, append: boolean, via: string,
 *   line: number, cwd: string|null}[]}
 */
function collectInlineScriptWrites(text, options = {}) {
  const source = asString(text);
  if (source.trim().length === 0) return { writes: [], unknownWrites: [] };
  const lang = options.lang ?? 'posix';
  let statements;
  let heredocs;
  const scanApi = options.scanApi ?? {};
  try {
    statements = (scanApi.splitStatements ?? splitStatements)(source, lang);
    heredocs = (scanApi.extractHeredocs ?? extractHeredocs)(source, lang);
  } catch {
    return { writes: [], unknownWrites: [{ path: null, line: 1, sequence: 0, cwd: null, reason: 'statement-split-failed' }] };
  }
  if (!Array.isArray(statements) || statements.length === 0) return { writes: [], unknownWrites: [] };
  // heredoc 的 `startLine` 是正文首行 ⇒ 开启符所在行是它的前一行
  const heredocByLine = new Map();
  const ambiguousHeredocLines = new Set();
  for (const heredoc of Array.isArray(heredocs) ? heredocs : []) {
    const line = Number.isFinite(heredoc?.startLine) ? heredoc.startLine - 1 : null;
    if (line === null || line <= 0) continue;
    if (heredocByLine.has(line)) {
      heredocByLine.delete(line);
      ambiguousHeredocLines.add(line);
    } else if (!ambiguousHeredocLines.has(line)) heredocByLine.set(line, heredoc);
  }

  const writes = [];
  const unknownWrites = [];
  for (const [sequence, statement] of statements.entries()) {
    if (statement?.operator === '&' && sequence > 0) {
      unknownWrites.push({ path: null, line: statement?.line ?? 1, sequence: sequence - 1, cwd: null, reason: 'background-write-order-unknown' });
    }
    if (statement?.operator === '(') {
      unknownWrites.push({ path: null, line: statement?.line ?? 1, sequence, cwd: statement?.cwd ?? null, reason: 'subshell-write-order-unknown' });
    }
  }
  for (const [sequence, statement] of statements.entries()) {
    const line = Number.isFinite(statement?.line) ? statement.line : 1;
    let words;
    try {
      words = shellWordsOf(asString(statement?.commandText), lang);
    } catch {
      unknownWrites.push({ path: null, line, sequence, cwd: null, reason: 'statement-parse-failed' });
      continue;
    }
    if (!Array.isArray(words) || words.length === 0) continue;
    if (statement?.piped === true) {
      unknownWrites.push({ path: null, line, sequence, cwd: statement?.cwd ?? null, reason: 'pipeline-write-order-unknown' });
      continue;
    }
    const command = asString(words[0]?.value).toLowerCase();
    if (command.length === 0) continue;
    const targets = command === TEE_COMMAND ? teeTargets(words) : stdoutTargets(words);
    const content = writeContentOf(command, words, heredocByLine.get(line) ?? null);
    const cwd = typeof statement?.cwd === 'string' && statement.cwd.length > 0 ? statement.cwd : null;
    if (targets.length > 0) {
      for (const target of targets) {
        if (content === null) {
          unknownWrites.push({ path: target.path, append: target.append, line, sequence, cwd, reason: 'dynamic-or-unsupported-content' });
          continue;
        }
        writes.push({
          path: target.path,
          content: content.text,
          bytes: Buffer.byteLength(content.text, 'utf8'),
          append: target.append,
          via: content.via,
          line,
          sequence,
          cwd,
        });
      }
    }
    // A static redirection with an unresolved target is still an unknown write.
    if (stdoutRedirectPresent(words) && stdoutTargets(words).length === 0) {
      unknownWrites.push({ path: null, line, sequence, cwd, reason: 'dynamic-write-target' });
    }
    if (['cp', 'mv', 'ln', 'install'].includes(command)) {
      const destination = asString(words.at(-1)?.value);
      unknownWrites.push({
        path: isStaticTarget(destination) ? destination : null,
        line, sequence, cwd, reason: `${command}-write`,
      });
    }
    if (command === 'dd') {
      const output = words.map((word) => asString(word?.value)).find((value) => value.startsWith('of='));
      if (output !== undefined) {
        const destination = output.slice(3);
        unknownWrites.push({ path: isStaticTarget(destination) ? destination : null, line, sequence, cwd, reason: 'dd-write' });
      }
    }
  }
  return { writes, unknownWrites };
}

function stdoutRedirectPresent(words) {
  return words.some((word) => STDOUT_REDIRECT.test(asString(word?.text)));
}

/** 旧 API 仍只返回可还原的写入事实。 */
export function inlineScriptWritesOf(text, options = {}) {
  return collectInlineScriptWrites(text, options).writes;
}

/** 路径索引键：Windows 下大小写不敏感（其余平台按原样比较）。 */
function keyOf(resolvedPath, platform) {
  const text = asString(resolvedPath);
  return platform === 'win32' ? text.toLowerCase() : text;
}

/**
 * 建一张「写入路径 → 正文」索引，供脚本闭包在 `script-missing` 时回落。
 *
 * @param {string} text 完整命令原文
 * @param {{lang?: string, cwd?: string|null, platform?: string,
 *   resolve?: (path: string, cwd: string|null) => string, scanApi?: object,
 *   otherContextWrites?: {path?: string, resolvedPath?: string, cwd?: string|null, context?: string}[]}} [options]
 *   `resolve` 由 `evaluate.mjs` 注入（复用 `fs-guard` 的 `resolveToolTarget`），
 *   本模块不复制路径解析口径。
 * @returns {{writes: object[], unknownWrites: object[], at: (resolvedPath: string, executionPoint: number,
 *   options?: {readBase?: (path: string) => string|{exists: boolean, text?: string}, maxBytes?: number}) =>
 *   ({kind: 'none', complete: true}|{kind: 'content', complete: true, text: string, bytes: number, via: string}|
 *   {kind: 'incomplete', complete: false, reason: string}), lookup: Function}}
 */
export function createInlineScriptWrites(text, options = {}) {
  const resolve = typeof options.resolve === 'function' ? options.resolve : null;
  const platform = asString(options.platform);
  const defaultCwd = typeof options.cwd === 'string' && options.cwd.length > 0 ? options.cwd : null;
  const { writes, unknownWrites } = collectInlineScriptWrites(text, { lang: options.lang, scanApi: options.scanApi });
  for (const foreign of Array.isArray(options.otherContextWrites) ? options.otherContextWrites : []) {
    const resolvedPath = typeof foreign?.resolvedPath === 'string' ? foreign.resolvedPath : null;
    unknownWrites.push({
      path: resolvedPath ?? (typeof foreign?.path === 'string' ? foreign.path : null),
      preResolved: resolvedPath !== null,
      sequence: Number.NEGATIVE_INFINITY,
      line: 1,
      cwd: typeof foreign?.cwd === 'string' ? foreign.cwd : null,
      reason: 'cross-context-write',
      context: typeof foreign?.context === 'string' ? foreign.context : null,
    });
  }
  const index = new Map();
  const unknownIndex = new Map();
  const resolveRecord = (record) => {
    if (record.path === null) return null;
    if (record.preResolved === true) return record.path;
    try {
      const resolved = resolve === null ? record.path : asString(resolve(record.path, record.cwd ?? defaultCwd));
      return resolved.trim().length === 0 ? null : resolved;
    } catch {
      return null;
    }
  };
  for (const write of writes) {
    const resolved = resolveRecord(write);
    if (resolved === null) {
      unknownWrites.push({ ...write, path: null, reason: 'path-resolution-failed' });
      continue;
    }
    const key = keyOf(resolved, platform);
    if (!index.has(key)) index.set(key, []);
    index.get(key).push({ ...write, resolved });
  }
  for (const write of unknownWrites) {
    const resolved = resolveRecord(write);
    const key = resolved === null ? '*' : keyOf(resolved, platform);
    if (!unknownIndex.has(key)) unknownIndex.set(key, []);
    unknownIndex.get(key).push({ ...write, resolved });
  }
  for (const chain of index.values()) chain.sort((left, right) => left.sequence - right.sequence);
  for (const chain of unknownIndex.values()) chain.sort((left, right) => left.sequence - right.sequence);

  const at = (resolvedPath, executionPoint, { readBase, maxBytes } = {}) => {
    const key = keyOf(resolvedPath, platform);
    const limit = Number.isFinite(executionPoint) ? executionPoint : Number.POSITIVE_INFINITY;
    const possibleUnknown = [...(unknownIndex.get(key) ?? []), ...(unknownIndex.get('*') ?? [])]
      .filter((write) => write.sequence < limit);
    if (possibleUnknown.length > 0) {
      return { kind: 'incomplete', complete: false, reason: possibleUnknown[0].reason, writes: possibleUnknown };
    }
    const chain = (index.get(key) ?? []).filter((write) => write.sequence < limit);
    if (chain.length === 0) return { kind: 'none', complete: true };
    let content = null;
    let last = null;
    for (const write of chain) {
      if (!write.append) content = write.content;
      else if (content !== null) content += write.content;
      else {
        if (typeof readBase !== 'function') {
          return { kind: 'incomplete', complete: false, reason: 'append-base-reader-required', write };
        }
        try {
          const base = readBase(resolvedPath);
          if (base && typeof base === 'object' && base.exists === false) content = '';
          else if (base && typeof base === 'object' && base.exists === true && typeof base.text === 'string') content = base.text;
          else if (typeof base === 'string') content = base;
          else return { kind: 'incomplete', complete: false, reason: 'append-base-unavailable', write };
          content += write.content;
        } catch (error) {
          if (error?.code === 'ENOENT' || error?.code === 'ENOTDIR') content = write.content;
          else return { kind: 'incomplete', complete: false, reason: 'append-base-unreadable', errorCode: asString(error?.code), write };
        }
      }
      last = write;
    }
    const bytes = Buffer.byteLength(content, 'utf8');
    if (Number.isFinite(maxBytes) && bytes > maxBytes) {
      return { kind: 'incomplete', complete: false, reason: 'script-too-large', bytes };
    }
    return { kind: 'content', complete: true, text: content, bytes, via: last.via, writes: chain };
  };

  return {
    writes,
    unknownWrites,
    /** Execution point is the zero-based splitStatements index; writes at that index occur after execution begins. */
    at,
    /** Compatibility lookup: line-based and only valid for statically known contents. */
    lookup(resolvedPath, line, maxBytes) {
      const key = keyOf(resolvedPath, platform);
      const lineLimit = Number.isFinite(line) ? line : Number.POSITIVE_INFINITY;
      const unknown = [...(unknownIndex.get(key) ?? []), ...(unknownIndex.get('*') ?? [])];
      if (unknown.some((write) => write.line <= lineLimit)) return null;
      const chain = index.get(key);
      if (chain === undefined || chain.length === 0) return null;
      const limit = lineLimit;
      let content = null;
      let last = null;
      for (const write of chain) {
        if (write.line > limit) break;
        content = write.append && content !== null ? `${content}${write.content}` : write.content;
        last = write;
      }
      if (content === null || last === null) return null;
      const bytes = Buffer.byteLength(content, 'utf8');
      return { text: content, bytes, via: last.via, tooLarge: Number.isFinite(maxBytes) ? bytes > maxBytes : false };
    },
  };
}
