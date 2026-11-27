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
// 建索引；`evaluate.mjs` 的闭包在 `script-missing` 时回落查这张索引，命中就把写入正文当作该
// 脚本内容送 `scanText`——正文里有风险照拦，找不到对应写入才维持原来的 `script-missing`。
//
// ═══ 边界（刻意不做的事，未知即不算数）═══
//   · 不放宽任何预算：回落的正文同样受 `maxScriptBytes` 约束，文件数/深度预算一字不动；
//   · 不猜内容：只认能静态确定的写法（见 `SOURCE_KINDS`），其余维持 `script-missing`；
//   · 不重实现词法：语句切分、heredoc 提取、分词全部复用 `scan/index.mjs`（`splitStatements` /
//     `extractHeredocs` / `shellWordsOf`），本模块只补「这条语句把正文写到哪个路径」这一层判据；
//   · 不判定裁决：本模块只产出事实（路径 + 正文 + 行号），拦不拦由 `evaluate.mjs` 决定。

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
  if (heredoc !== null) return { text: heredocText(heredoc), via: INLINE_WRITE_KINDS.HEREDOC };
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
export function inlineScriptWritesOf(text, options = {}) {
  const source = asString(text);
  if (source.trim().length === 0) return [];
  const lang = options.lang ?? 'posix';
  let statements;
  let heredocs;
  try {
    statements = splitStatements(source, lang);
    heredocs = extractHeredocs(source, lang);
  } catch {
    return []; // 切分失败：当作没认出任何写入，闭包照旧 fail-closed
  }
  if (!Array.isArray(statements) || statements.length === 0) return [];
  // heredoc 的 `startLine` 是正文首行 ⇒ 开启符所在行是它的前一行
  const heredocByLine = new Map();
  for (const heredoc of Array.isArray(heredocs) ? heredocs : []) {
    const line = Number.isFinite(heredoc?.startLine) ? heredoc.startLine - 1 : null;
    if (line !== null && line > 0) heredocByLine.set(line, heredoc);
  }

  const writes = [];
  for (const statement of statements) {
    const line = Number.isFinite(statement?.line) ? statement.line : 1;
    let words;
    try {
      words = shellWordsOf(asString(statement?.commandText), lang);
    } catch {
      continue;
    }
    if (!Array.isArray(words) || words.length === 0) continue;
    const command = asString(words[0]?.value).toLowerCase();
    if (command.length === 0) continue;
    const targets = command === TEE_COMMAND ? teeTargets(words) : stdoutTargets(words);
    if (targets.length === 0) continue;
    const content = writeContentOf(command, words, heredocByLine.get(line) ?? null);
    if (content === null) continue;
    const cwd = typeof statement?.cwd === 'string' && statement.cwd.length > 0 ? statement.cwd : null;
    for (const target of targets) {
      writes.push({
        path: target.path,
        content: content.text,
        bytes: Buffer.byteLength(content.text, 'utf8'),
        append: target.append,
        via: content.via,
        line,
        cwd,
      });
    }
  }
  return writes;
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
 *   resolve?: (path: string, cwd: string|null) => string}} [options]
 *   `resolve` 由 `evaluate.mjs` 注入（复用 `fs-guard` 的 `resolveToolTarget`），
 *   本模块不复制路径解析口径。
 * @returns {{writes: object[], lookup: (resolvedPath: string, line?: number, maxBytes?: number) =>
 *   {text: string, bytes: number, via: string, tooLarge: boolean} | null}}
 */
export function createInlineScriptWrites(text, options = {}) {
  const resolve = typeof options.resolve === 'function' ? options.resolve : null;
  const platform = asString(options.platform);
  const defaultCwd = typeof options.cwd === 'string' && options.cwd.length > 0 ? options.cwd : null;
  const writes = inlineScriptWritesOf(text, { lang: options.lang });
  const index = new Map();
  for (const write of writes) {
    const resolved = resolve === null ? write.path : asString(resolve(write.path, write.cwd ?? defaultCwd));
    if (resolved.trim().length === 0) continue;
    const key = keyOf(resolved, platform);
    if (!index.has(key)) index.set(key, []);
    index.get(key).push({ ...write, resolved });
  }
  for (const chain of index.values()) chain.sort((left, right) => left.line - right.line);

  return {
    writes,
    /**
     * 查「这条路径在该行之前被写成了什么」。
     *
     * 行序只对**第一层**种子有意义：`python x.py` 与写它的那行都是同一条命令里的语句，行号可比；
     * 闭包内层种子的行号来自**另一份脚本**，与命令行号不同源，`line` 传 `undefined` 表示不设行序
     * （同一条命令里的写入都发生在执行该命令之前，内层脚本运行时写入早已落地）。
     * 多条写入按行序叠（`>>` 追加、`>` 覆盖），取最后一次写入之后的累积正文。
     */
    lookup(resolvedPath, line, maxBytes) {
      const chain = index.get(keyOf(resolvedPath, platform));
      if (chain === undefined || chain.length === 0) return null;
      const limit = Number.isFinite(line) ? line : Number.POSITIVE_INFINITY;
      let content = null;
      let last = null;
      for (const write of chain) {
        if (write.line > limit) break;
        content = write.append && content !== null ? `${content}${write.content}` : write.content;
        last = write;
      }
      if (content === null || last === null) return null;
      const bytes = Buffer.byteLength(content, 'utf8');
      return {
        text: content,
        bytes,
        via: last.via,
        tooLarge: Number.isFinite(maxBytes) ? bytes > maxBytes : false,
      };
    },
  };
}
