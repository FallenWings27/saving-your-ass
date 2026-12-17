// src/core/scan/shell-split.mjs — shell 语句切分、括号/脚本块切分、嵌套命令与 heredoc 提取。
//
// 本文件**不自己扫引号**：引号 / 注释 / 命令替换 / 不透明数据区间一律由
// `common.mjs` 的 `classifyShellText()` 给出（单一词法事实源）。这里只做结构化切分：
//   · `splitStatements()`        → 语句（带行号 / piped / operator / 前导 env / cwd 上下文）
//   · `shellWordsOf()`           → 一条语句的分词
//   · `splitPowerShellBlocks()`  → PowerShell `{ … }` 脚本块与块头
//   · `extractNestedCommands()`  → `$(…)` / 反引号 `` `…` `` 内层命令
//   · `extractHeredocs()`        → heredoc 正文 + **真实目标语言**（供下游递归入 inline 扫描）
//
// 三条设计要点（改动前请先读）：
//
// ① **heredoc 是「不透明数据区间」**。正文里出现一个 `don't` 就能让后续整段被当成
//    未闭合字符串吞掉，从而把 `rm -rf` 藏进「字符串」里。所以 heredoc 正文必须在切分前
//    就被标成 `LEX.data`（`common.mjs` 的 `blocked` 参数），切分器见到 data 直接跳过。
//
// ② **heredoc 发现必须迭代到不动点**。正文里可能含引号，会让「一次全量词法分析」的
//    引号状态与真实语义错位，从而漏掉后续 heredoc。做法：反复「全量词法 → 找第一个
//    仍是 code 的 `<<` → 标区间」，直到没有新 heredoc（上限 `MAX_HEREDOC_PASSES` 次，
//    防止病态输入把耗时拖成平方级）。
//
// ③ **切分产物的 `text` 保留原文逐字**（含引号与转义），`commandText` 只剥「前导 env 赋值
//    与包装器」，`env` 单独成表。下游要扫 `-EncodedCommand` / `-enc` / `-e` 这类原始参数，
//    所以任何一步都不许重写或规范化语句文本。

import {
  LEX,
  SHELL_LANGS,
  classifyShellText,
  executableSpans,
  lineNumberAt,
  lineStartsOf,
  commandNameOf,
  deobfuscateCommandToken,
  normalizeNewlines,
  normalizeUnicode,
  unquoteToken,
} from './common.mjs';
import { languageOfInterpreterName } from '../interpreters.mjs';

// ═══════════════════════════════════════════════════════════════════════════
// 常量
// ═══════════════════════════════════════════════════════════════════════════

/** heredoc 不动点迭代上限（超限即停：宁可少标正文，也不让切分变成平方级）。 */
export const MAX_HEREDOC_PASSES = 16;

/**
 * heredoc / `-c` / `-e` 的真实目标语言：解释器那半边**只**来自 `src/core/interpreters.mjs`
 * （`languageOfInterpreterName()`，版本化别名 `python3.12` / `node18` 与 `python3` / `node` 同语言）。
 * 本表只留「不是解释器但有语言语义的正文生产/消费程序」——数据通道（`cat`/`tee`/`git`/…）与少数
 * 不在解释器档案里的语言名（`pythonw`/`fish`/`wsl`/`ts`/`lua`）；它们不参与裁决，也不会与解释器名单漂移。
 */
const NON_INTERPRETER_LANG = Object.freeze({
  pythonw: 'python', fish: 'posix', wsl: 'posix', ts: 'node', lua: 'other',
  cat: 'data', tee: 'data', git: 'data', jq: 'data', sqlite3: 'data', psql: 'data', mysql: 'data', gh: 'data',
});

/** 正文是要执行的 shell 命令（逐行照扫，不净化）。 */
const HEREDOC_SHELL_PROGRAMS = new Set(['sh', 'bash', 'zsh', 'dash', 'ksh', 'ash', 'fish', 'busybox', 'wsl']);

/** 前导包装器：它们不是真正的命令头，剥掉之后第一个词才是命令。 */
const PREFIX_WRAPPERS = new Set([
  'sudo', 'doas', 'env', 'command', 'exec', 'nohup', 'time', 'nice', 'ionice',
  'stdbuf', 'unbuffer', 'xvfb-run', 'setsid', 'builtin',
]);

/** 改变后续语句工作目录的命令（`cd` / `pushd` / `chdir` / `Set-Location`）。 */
const CWD_COMMANDS = new Set(['cd', 'pushd', 'chdir', 'set-location', 'sl']);

/**
 * 取目录操作数前要跳过的选项旗标（按 shell 族）。
 * `cd -` 的单独 `-` **不在任何集合里**——它表示「上一目录」，必须保持 dynamic。
 *   · cmd        ：`/d`（大小写不敏感，切换盘符）
 *   · posix      ：`-L` / `-P` / `-e` / `-@`（`--` 单列，表示其后第一个操作数就是目录）
 *   · powershell ：`-Path` / `-LiteralPath`（大小写不敏感，另兼容 `-Path:dir` 同词形态）
 */
const CWD_FLAG_SKIP = Object.freeze({
  cmd: new Set(['/d']),
  posix: new Set(['-l', '-p', '-e', '-@']),
  powershell: new Set(['-path', '-literalpath']),
});

const POSIX_ASSIGNMENT = /^([A-Za-z_][A-Za-z0-9_]*)=(.*)$/s;

/** 各 shell 族的转义字符：它把后一个字符钉在当前词里，分词时不能当分隔符。 */
const ESCAPE_CHAR = Object.freeze({ posix: '\\', powershell: '`', cmd: '^' });

/** PowerShell 的 `$env:NAME=value`（只在语句前导位置成立）。 */
const PS_ENV_ASSIGNMENT = /^\$env:([A-Za-z_][A-Za-z0-9_]*)=(.*)$/s;

// ═══════════════════════════════════════════════════════════════════════════
// 分词
// ═══════════════════════════════════════════════════════════════════════════

/**
 * 一条语句的分词（引号感知；引号内的空白不是分隔符）。
 *
 * 每个词都带 `quote`（`'` / `"` / null）、`start` / `end`（相对入参的下标）与
 * `value`（去引号但**未**做转义解码的文本，路径必须保持原样）。
 *
 * @param {string} line
 * @param {'powershell'|'posix'|'cmd'} [lang]
 * @returns {{text: string, value: string, quote: string|null, start: number, end: number}[]}
 */
export function shellWordsOf(line, lang = 'posix') {
  const source = String(line ?? '');
  const effectiveLang = SHELL_LANGS.includes(lang) ? lang : 'posix';
  const escapeChar = ESCAPE_CHAR[effectiveLang];
  const { classes } = classifyShellText(source, effectiveLang);
  const words = [];
  let index = 0;
  while (index < source.length) {
    // 词间只跳过续行转义（`\<LF>` / `` `<LF> `` / `^<LF>`）与空白；
    // 非换行的前导转义（如 `\rm`）本身就是词首字符，必须留给下方词内循环消费。
    if (classes[index] === LEX.code && source[index] === escapeChar && source[index + 1] === '\n') {
      index += 2;
      continue;
    }
    if (classes[index] === LEX.code && /\s/.test(source[index])) {
      index += 1;
      continue;
    }
    const start = index;
    while (index < source.length) {
      if (classes[index] === LEX.code && source[index] === escapeChar && index + 1 < source.length) {
        index += 2;
        continue;
      }
      if (classes[index] === LEX.code && /\s/.test(source[index])) break;
      index += 1;
    }
    const text = source.slice(start, index);
    const unquoted = unquoteToken(text, effectiveLang);
    const quote = text.length > 0 && (text[0] === "'" || text[0] === '"') ? text[0] : null;
    words.push({ text, value: unquoted.text, quote, start, end: index });
  }
  return words;
}

// ── 实参视图（raw / value / isFlag）与 flag 判定 ─────────────────────────────
//
// 语句切分给出的是**原始 token**（`args`）。把这层原始 token 变成「实参视图」属于切分这一侧的事：
// 本模块给出视图，风险规则（在 `shell-commands.mjs`）只消费视图。**flag 判定必须带语言**：
// cmd 的 `/MIR` 是 flag，POSIX 的 `/etc/passwd` 是路径——两者都从 `/` 起头。

/** 试点运行开关（`--dry-run` / `-WhatIf` / `--noop`）：这些不是「已执行」。 */
export const DRY_RUN_FLAGS = Object.freeze(['--dry-run', '--whatif', '-whatif', '--noop', '--no-act']);

/**
 * 一条语句的实参视图：`raw`（逐字）、`value`（去引号、**未**解码转义）、`lower`（比较用）、`isFlag`。
 * @param {{args?: string[]}} statement
 * @param {'powershell'|'posix'|'cmd'} [lang]
 * @returns {{raw: string, value: string, lower: string, isFlag: boolean}[]}
 */
export function argsOf(statement, lang = 'posix') {
  const isCmd = lang === 'cmd';
  return (statement.args ?? []).map((raw) => {
    const value = unquoteToken(raw, lang).text;
    // flag 去混淆后比较（`` -Recur`se ``、`de^l /f`）；路径绝不去混淆。
    const lower = /^[-/]/.test(value) ? deobfuscateCommandToken(value, lang).toLowerCase() : value.toLowerCase();
    const isFlag = (lower.startsWith('-') && lower.length > 1) || (isCmd && /^\/[A-Za-z][A-Za-z0-9:-]*$/.test(lower));
    return { raw, value, lower, isFlag };
  });
}

/** `-rf` / `/fsq` 这种短 flag 拆成字符集合，供 `-r`/`-f` 组合判断。 */
export function shortFlagChars(args) {
  const chars = new Set();
  for (const arg of args) {
    if (arg.isFlag !== true || arg.lower.startsWith('--')) continue;
    for (const char of arg.lower.slice(1).split(/[:\s]/)[0]) if (/[a-z]/.test(char)) chars.add(char);
  }
  return chars;
}

export const hasAnyFlag = (args, names) => args.some((arg) => names.includes(arg.lower));
export const isDryRun = (args) => hasAnyFlag(args, DRY_RUN_FLAGS);
export const positionalTargets = (args) => args.filter((arg) => arg.isFlag !== true);

/** 解释器名（已归一）→ 语言标签；不认识返回 `null`。 */
export function languageOfInterpreter(name) {
  const base = commandNameOf(name);
  if (base.length === 0) return null;
  return languageOfInterpreterName(base) ?? NON_INTERPRETER_LANG[base] ?? null;
}

// ═══════════════════════════════════════════════════════════════════════════
// heredoc
// ═══════════════════════════════════════════════════════════════════════════

/**
 * 在一行里找 heredoc 开启符 `<<` / `<<-`（只认仍是 code 的位置，引号里的 `<<` 不算）。
 * @returns {{index: number, strip: boolean, delimiterStart: number, delimiterEnd: number, quote: string|null}[]}
 */
function heredocOpenersIn(source, classes, lineStart, lineEnd) {
  const openers = [];
  for (let index = lineStart; index < lineEnd; index += 1) {
    if (classes[index] !== LEX.code) continue;
    if (source[index] !== '<' || source[index + 1] !== '<') continue;
    if (source[index + 2] === '<') continue; // `<<<` 是 here-string，不是 heredoc
    if (index > 0 && source[index - 1] === '<') continue;
    let cursor = index + 2;
    const strip = source[cursor] === '-' && source[cursor + 1] !== '=';
    if (strip) cursor += 1;
    while (cursor < lineEnd && (source[cursor] === ' ' || source[cursor] === '\t')) cursor += 1;
    if (cursor >= lineEnd) continue;
    const opener = source[cursor];
    if (opener === "'" || opener === '"') {
      const close = source.indexOf(opener, cursor + 1);
      const stop = close < 0 || close > lineEnd ? lineEnd : close;
      const delimiter = source.slice(cursor + 1, stop).trim();
      if (delimiter.length === 0) continue;
      openers.push({ index, strip, delimiter, delimiterStart: cursor, delimiterEnd: stop + 1, quote: opener });
      continue;
    }
    if (opener === '\\') {
      // `<<\PY`：反斜杠把定界符变成字面量（等价于加引号）
      let stop = cursor + 1;
      while (stop < lineEnd && !/[\s;|&<>()]/.test(source[stop])) stop += 1;
      const delimiter = source.slice(cursor + 1, stop);
      if (delimiter.length === 0) continue;
      openers.push({ index, strip, delimiter, delimiterStart: cursor, delimiterEnd: stop, quote: '\\' });
      continue;
    }
    let stop = cursor;
    while (stop < lineEnd && !/[\s;|&<>()]/.test(source[stop])) stop += 1;
    const delimiter = source.slice(cursor, stop);
    if (delimiter.length === 0 || /^\d+$/.test(delimiter)) continue; // `<<3` 是 fd 复制
    openers.push({ index, strip, delimiter, delimiterStart: cursor, delimiterEnd: stop, quote: null });
  }
  return openers;
}

function normalizeDelimiterLine(line, strip) {
  return strip ? String(line ?? '').replace(/^\t+/, '') : String(line ?? '');
}

/**
 * 这条命令的 stdin 喂给了哪个程序（取最后一个分隔符之后的第一个非赋值词）。
 * @returns {string|null} 已归一的命令名
 */
function stdinProgramOf(textBeforeOpener, lang) {
  const words = shellWordsOf(textBeforeOpener, lang);
  const separators = new Set(['&&', '||', ';', '|', '&']);
  let candidate = null;
  for (const word of words) {
    if (separators.has(word.text)) {
      candidate = null;
      continue;
    }
    if (candidate !== null) continue;
    if (POSIX_ASSIGNMENT.test(word.text)) continue;
    if (PREFIX_WRAPPERS.has(word.text.toLowerCase())) continue;
    candidate = commandNameOf(word.text);
  }
  return candidate;
}

/**
 * heredoc 正文是否经管道进了 shell（`cat <<EOF | bash`）。
 */
function pipedToShellOnLine(line, lang) {
  const words = shellWordsOf(line, lang);
  const pipe = words.findIndex((word) => word.text === '|');
  if (pipe < 0) return false;
  for (const word of words.slice(pipe + 1)) {
    const name = commandNameOf(word.text);
    if (HEREDOC_SHELL_PROGRAMS.has(name)) return true;
  }
  return false;
}

/**
 * 提取 heredoc 及其**真实目标语言**。
 *
 * 返回的每一项都是下游 `scan/index.mjs` 递归入 inline 扫描的输入：
 *
 *   `python - <<'PY'`   → `{ lang: 'python', mode: 'inline', quoted: true }`
 *   `node - <<'JS'`     → `{ lang: 'node',   mode: 'inline', quoted: true }`
 *   `bash <<'SH'`       → `{ lang: 'posix',  mode: 'execute', quoted: true }`
 *   `pwsh <<'PS'`       → `{ lang: 'powershell', mode: 'inline', quoted: true }`
 *   `cat > f <<'EOF'`   → `{ lang: null,     mode: 'data',   quoted: true }`（不递归，纯数据）
 *
 * `quoted: true` 表示定界符被引号/反斜杠保护 ⇒ 正文**不做任何展开**，
 * 正文里的 `$(…)` / 反引号是纯字面量，不得按命令替换执行（否则会误报）。
 * `quoted: false` 时正文仍会做命令替换，下游必须按 posix 展开扫描正文里的 `$(…)`。
 *
 * @param {string} text
 * @param {'powershell'|'posix'|'cmd'} [lang]
 * @returns {{divider: string, delimiter: string, quoted: boolean, strip: boolean, program: string|null,
 *   lang: string|null, mode: 'inline'|'execute'|'data', body: string, startLine: number, endLine: number,
 *   startOffset: number, endOffset: number, spanEnd: number, command: string, pipedToShell: boolean}[]}
 */
export function extractHeredocs(text, lang = 'posix') {
  const source = normalizeNewlines(normalizeUnicode(text));
  const effectiveLang = SHELL_LANGS.includes(lang) ? lang : 'posix';
  if (effectiveLang !== 'posix') return []; // PowerShell 用 @'…'@、cmd 没有 heredoc
  const starts = lineStartsOf(source);
  const blocked = [];
  const found = [];
  let passes = 0;
  while (passes < MAX_HEREDOC_PASSES) {
    passes += 1;
    const { classes } = classifyShellText(source, effectiveLang, { blocked });
    let discovered = false;
    for (let lineIndex = 0; lineIndex < starts.length && !discovered; lineIndex += 1) {
      const lineStart = starts[lineIndex];
      const lineEnd = lineIndex + 1 < starts.length ? starts[lineIndex + 1] - 1 : source.length;
      const openers = heredocOpenersIn(source, classes, lineStart, lineEnd);
      if (openers.length === 0) continue;
      // POSIX：一行多个 heredoc 时，正文按书写顺序紧跟其后
      let bodyFrom = lineIndex + 1;
      const additions = [];
      for (const opener of openers) {
        let terminator = -1;
        for (let next = bodyFrom; next < starts.length; next += 1) {
          const nextStart = starts[next];
          const nextEnd = next + 1 < starts.length ? starts[next + 1] - 1 : source.length;
          const raw = source.slice(nextStart, nextEnd);
          if (normalizeDelimiterLine(raw.trimEnd(), opener.strip) === opener.delimiter) {
            terminator = next;
            break;
          }
        }
        const bodyStart = bodyFrom < starts.length ? starts[bodyFrom] : source.length;
        const terminatorStart = terminator < 0 ? source.length : starts[terminator];
        const terminatorEnd = terminator < 0
          ? source.length
          : (terminator + 1 < starts.length ? starts[terminator + 1] : source.length);
        const command = source.slice(lineStart, lineEnd);
        const program = stdinProgramOf(source.slice(lineStart, opener.index), effectiveLang);
        additions.push({
          divider: opener.strip ? '<<-' : '<<',
          delimiter: opener.delimiter,
          quoted: opener.quote !== null,
          strip: opener.strip,
          program,
          lang: program === null ? null : languageOfInterpreterName(program) ?? NON_INTERPRETER_LANG[program] ?? null,
          body: source.slice(bodyStart, terminatorStart),
          startLine: bodyFrom + 1,
          endLine: terminator < 0 ? starts.length : terminator + 1,
          startOffset: bodyStart,
          endOffset: terminatorStart,
          // 屏蔽区间必须**从 `<<` 本身开始**，而不是从正文开始：
          // 只屏蔽正文的话开启符那段仍是 code，下一轮会把同一个 heredoc 再发现一次，
          // 直到 MAX_HEREDOC_PASSES 耗尽 —— 结果同一个正文被返回 16 次。
          blockStart: opener.index, // 绝对下标：heredocOpenersIn 返回的 index 已经是全文偏移，不能再加 lineStart
          spanEnd: terminatorEnd,
          command,
          pipedToShell: pipedToShellOnLine(command, effectiveLang),
        });
        if (terminator < 0) break;
        bodyFrom = terminator + 1;
      }
      if (additions.length === 0) continue;
      for (const heredoc of additions) blocked.push({ start: heredoc.blockStart, end: heredoc.spanEnd });
      found.push(...additions);
      discovered = true;
    }
    if (!discovered) break;
  }
  blocked.sort((a, b) => a.start - b.start);
  return found
    .map((heredoc) => ({ ...heredoc, mode: heredocModeOf(heredoc) }))
    .sort((a, b) => a.startOffset - b.startOffset);
}

/** heredoc 正文该怎么被下游消费。 */
function heredocModeOf(heredoc) {
  const program = heredoc.program;
  if (program === null) return 'data';
  if (HEREDOC_SHELL_PROGRAMS.has(program) || heredoc.pipedToShell) return 'execute';
  if (heredoc.lang === 'data') return 'data';
  if (heredoc.lang === null) return 'data';
  return 'inline';
}

/**
 * 供 `classifyShellText` 用的不透明区间：**正文起点 → 定界符行结束**。
 *
 * 刻意**不含**开启符那一行：`cat <<'EOT'` 这半行必须保持 `code`，
 * 否则切分时这条语句会被从 `<<` 处切断，命令头信息（`cat` 与重定向目标）全丢。
 * （`extractHeredocs` 内部的不动点循环另用从 `<<` 起的区间来防重复发现，两者用途不同。）
 */
export function heredocBlockedSpans(text, lang = 'posix') {
  return extractHeredocs(text, lang).map((heredoc) => ({ start: heredoc.startOffset, end: heredoc.spanEnd }));
}

// ═══════════════════════════════════════════════════════════════════════════
// 前导 env 赋值 / 包装器 / cwd 上下文
// ═══════════════════════════════════════════════════════════════════════════

/**
 * 剥掉语句前导的 env 赋值与包装器，给出真正的命令文本。
 *
 * `NODE_OPTIONS=--require /tmp/x.js node app.js` ⇒ `env` 收到
 * `{ name: 'NODE_OPTIONS', value: '--require /tmp/x.js', dynamic: false }`，
 * `commandText` 为 `node app.js`。原始 `text` 不变（下游要扫原始参数）。
 *
 * PowerShell 的 `$env:NAME = '…'` 也认，但只在其为**语句前导**时（少见、且语义等价）。
 *
 * @param {string} text
 * @param {'powershell'|'posix'|'cmd'} [lang]
 * @returns {{env: {name: string, value: string, dynamic: boolean, raw: string}[], wrappers: string[], commandText: string}}
 */
export function stripLeadingPrefix(text, lang = 'posix') {
  const source = String(text ?? '');
  const effectiveLang = SHELL_LANGS.includes(lang) ? lang : 'posix';
  const words = shellWordsOf(source, effectiveLang);
  const env = [];
  const wrappers = [];
  let cursor = 0;
  for (let index = 0; index < words.length; index += 1) {
    const word = words[index];
    if (PREFIX_WRAPPERS.has(word.text.toLowerCase())) {
      wrappers.push(word.text.toLowerCase());
      cursor = word.end;
      continue;
    }
    if (effectiveLang === 'powershell') {
      const match = PS_ENV_ASSIGNMENT.exec(word.text);
      if (match !== null) {
        const decoded = unquoteToken(match[2], 'powershell');
        env.push({
          name: match[1],
          value: decoded.text,
          dynamic: decoded.dynamic || /[$(`]/.test(decoded.text),
          raw: word.text,
        });
        cursor = word.end;
        continue;
      }
      break;
    }
    const assignment = POSIX_ASSIGNMENT.exec(word.text);
    if (assignment !== null) {
      const decoded = unquoteToken(assignment[2], effectiveLang);
      env.push({
        name: assignment[1],
        value: decoded.text,
        dynamic: decoded.dynamic || /[$`]/.test(decoded.text) || /%[^%\s]+%/.test(decoded.text),
        raw: word.text,
      });
      cursor = word.end;
      continue;
    }
    break;
  }
  const commandText = source.slice(cursor).trim();
  // `envOnly`：整条语句只有前导 env 赋值、没有命令（`NODE_OPTIONS=...` 单独成句）。
  // 这时不能把赋值本身当命令头交给下游——`$env:PATH="x"` 会被读成命令 `$env:path="x"`，
  // 下游的「命令名 == rm」判据就永远命中不了真实命令。
  return { env, wrappers, commandText, envOnly: commandText.length === 0 && env.length > 0 };
}

/**
 * 从同词形态取 PowerShell 显式路径参数的值：`-Path:dir` / `-LiteralPath:C:\work`。
 * 只认这两类参数的裸 `-Name:value` 写法；返回 null 表示不是这种形态。
 */
function psInlinePathValue(token, lang) {
  const match = /^-(path|literalpath):(.+)$/i.exec(token);
  if (match === null) return null;
  return unquoteToken(match[2], lang).text;
}

/** 语句里 `cd` / `pushd` 的目标（不解析相对路径，交给 `policy.mjs`）。 */
function cwdTargetOf(commandText, lang) {
  const words = shellWordsOf(commandText, lang);
  if (words.length === 0) return null;
  const head = commandNameOf(words[0].text);
  if (!CWD_COMMANDS.has(head)) return null;

  // 跳过已知选项旗标，取第一个真正的目录操作数。`cd -` 的单独 `-` 不在任何跳过集合里，
  // 会被当作目标并由下面的 `/^[-$`%(]/` 判成 dynamic（保持「上一目录」的不可确定性）。
  const effectiveLang = SHELL_LANGS.includes(lang) ? lang : 'posix';
  const flags = CWD_FLAG_SKIP[effectiveLang];
  let index = 1;
  let afterDoubleDash = false;
  while (index < words.length) {
    const raw = words[index].text;
    const lower = raw.toLowerCase();
    // `--` 之后第一个操作数就是目录（POSIX `cd -- -weird` 也仍然由 dynamic 判据兜住）。
    if (effectiveLang === 'posix' && raw === '--') {
      afterDoubleDash = true;
      index += 1;
      break;
    }
    // PowerShell 的 `-Path:dir` / `-LiteralPath:dir` 同词形态：冒号后的内容即目录。
    if (effectiveLang === 'powershell') {
      const inline = psInlinePathValue(raw, effectiveLang);
      if (inline !== null) return { command: head, path: inline, dynamic: inline.length === 0 || /^[-$`%(]/.test(inline) };
    }
    if (!afterDoubleDash && flags.has(lower)) {
      index += 1;
      continue;
    }
    break;
  }
  const target = words[index];
  if (target === undefined) return null;
  const literal = unquoteToken(target.text, effectiveLang);
  const dynamic = literal.dynamic || /^[-$`%(]/.test(literal.text);
  return { command: head, path: literal.text, dynamic };
}

/** `cd` 目标是否已经绝对定位（此时可直接替换 cwd，无需叠加前序）。 */
function isAbsoluteCwdTarget(path) {
  return /^~(?:[\\/]|$)/.test(path)          // ~ / ~/x
    || /^\/[^/]/.test(path) || path === '/'  // posix 绝对 + MSYS /c/...
    || /^[A-Za-z]:[\\/]/.test(path)          // C:\x / C:/x
    || /^\\\\/.test(path);                   // UNC \\server\share
}

/** 驱动器相对路径（`C:foo`）：盘符后没有分隔符，语义歧义，必须 fail-closed。 */
function isDriveRelativeCwdTarget(path) {
  return /^[A-Za-z]:[^\\/]/.test(path);
}

/**
 * 按前序 cwd 的分隔符风格累加一个相对 `cd` 目标，并规范化 `.` / `..`。
 * 前序 `D:\other` + `proj` → `D:\other\proj`；`/c` + `Users/dev` → `/c/Users/dev`；
 * `/a/b` + `..` → `/a`。盘符 / 根目录不会被 `..` 弹出。
 */
function joinRelativeCwd(base, relative) {
  const sep = base.includes('\\') && !base.includes('/') ? '\\' : '/';
  const drive = /^([A-Za-z]:)/.exec(base);
  // 盘符根分隔符必须留在前缀里：`D:\other` 的 `D:\` 不能丢，否则拼出 `D:other\proj`（歧义路径）。
  const prefix = drive !== null
    ? drive[1] + (/[\\/]/.test(base[2] ?? '') ? base[2] : sep)
    : (base.startsWith('/') ? '/' : '');
  const parts = String(base).slice(prefix.length).split(/[\\/]+/).filter((part) => part.length > 0);
  for (const part of String(relative).split(/[\\/]+/)) {
    if (part.length === 0 || part === '.') continue;
    if (part === '..') {
      if (parts.length > 0 && parts[parts.length - 1] !== '..') parts.pop();
      else if (prefix === '') parts.push('..');
      continue;
    }
    parts.push(part);
  }
  return prefix + parts.join(sep);
}

// ═══════════════════════════════════════════════════════════════════════════
// 语句切分
// ═══════════════════════════════════════════════════════════════════════════

/**
 * 把 shell 文本切成语句。
 *
 * 切分点（`operator`）与语义：
 *   posix       ：`\n` `;` `|` `&&` `||` `&` `(` `)` `{` `}`（`>&` / `&>` 里的 `&` **不切**）
 *   powershell  ：`\n` `;` `|` `&&` `{` `}`
 *   cmd         ：`\n` `|` `&` `&&` `||` `(` `)`
 *
 * 引号、`$(…)`、反引号、注释、heredoc 正文全部不切（由 `common.mjs` 的词法位标记）。
 * 续行（posix `\`+换行、powershell 反引号+换行、cmd `^`+换行）不切，行号照常推进。
 *
 * 每条语句的字段：
 *   · `text`        原文逐字（含引号与转义，绝不重写）
 *   · `line`        1 起行号
 *   · `operator`    引入本语句的分隔符（首条为 `null`）
 *   · `piped`       `operator === '|'`（下游据此认「目标来自管道」）
 *   · `env`         前导 env 赋值（`NODE_OPTIONS` / `BASH_ENV` / `PYTHONSTARTUP` / `LD_PRELOAD` …）
 *   · `wrappers`    被剥掉的包装器（`sudo` / `env` / `nohup` …）
 *   · `commandText` 剥掉前导 env 与包装器后的命令（**参数逐字保留**）
 *   · `command`     归一后的命令名（剥路径前缀与 `.exe`/`.cmd`/`.bat`）
 *   · `args`        `commandText` 的原始实参（未解析、未去引号）
 *   · `cwd` / `cwdDynamic`  本语句执行时「由前面的 `cd`/`pushd` 字面量得出的工作目录」
 *
 * @param {string} text
 * @param {'powershell'|'posix'|'cmd'} [lang]
 * @param {{blocked?: {start: number, end: number}[]}} [options] 额外的已知不透明区间
 * @returns {object[]}
 */
export function splitStatements(text, lang = 'posix', options = {}) {
  const source = normalizeNewlines(normalizeUnicode(text));
  const effectiveLang = SHELL_LANGS.includes(lang) ? lang : 'posix';
  const spans = heredocBlockedSpans(source, effectiveLang);
  for (const extra of Array.isArray(options.blocked) ? options.blocked : []) spans.push(extra);
  const { classes } = classifyShellText(source, effectiveLang, { blocked: spans });
  const starts = lineStartsOf(source);
  const out = [];
  let index = 0;
  let statementStart = 0;
  let operator = null;

  /**
   * 收一条语句。`endExclusive` 是语句正文的右开界（**不含分隔符本身**）：
   * 分隔符属于下一条语句的 `operator`，绝不能被并进前一条的正文——
   * 否则 `rm -rf build;` 的实参会变成 `['build', ';']`，`echo hi |` 的实参里会混进 `|`。
   */
  const emit = (endExclusive, nextOperator, nextStart) => {
    const raw = source.slice(statementStart, endExclusive);
    const trimmed = raw.trim();
    if (trimmed.length > 0) {
      const prefix = stripLeadingPrefix(trimmed, effectiveLang);
      const words = shellWordsOf(prefix.commandText, effectiveLang);
      out.push({
        text: trimmed,
        line: lineNumberAt(starts, statementStart + (raw.length - raw.trimStart().length)),
        operator,
        piped: operator === '|',
        env: prefix.env,
        envOnly: prefix.envOnly === true,
        wrappers: prefix.wrappers,
        commandText: prefix.commandText,
        // 只有 env 赋值没有命令时 `command` 必须为空：把 `$env:PATH="x"` 当命令名喂给下游，
        // 「命令名 == rm」这类判据就再也命中不了真实命令了
        command: prefix.envOnly === true ? '' : (words.length > 0 ? commandNameOf(words[0].text, effectiveLang) : ''),
        args: prefix.envOnly === true ? [] : words.slice(1).map((word) => word.text),
      });
    }
    // 下一条语句从分隔符**之后**开始：分隔符只作为 `operator` 记账，绝不留在正文里
    statementStart = nextStart === undefined ? endExclusive : nextStart;
    operator = nextOperator;
  };

  while (index < source.length) {
    const value = classes[index];
    if (value === LEX.data) {
      // heredoc 正文：它既不是命令也不属于上一条语句的正文。
      // 必须在这里**收尾**上一条语句（否则 `cat <<'EOT'` 的 text 会把整个正文吞进去，
      // 下游按行号回溯时看到的就是一段根本不存在的命令文本），并从定界符之后接着切。
      let end = index + 1;
      while (end < source.length && classes[end] === LEX.data) end += 1;
      emit(index, '\n', end);
      index = end;
      continue;
    }
    if (value !== LEX.code) {
      // 引号 / 替换 / 注释：整段跳过（不切分、不改写）
      let end = index + 1;
      while (end < source.length && classes[end] === value) end += 1;
      index = end;
      continue;
    }
    const char = source[index];
    const next = source[index + 1];

    if (effectiveLang === 'powershell') {
      if (char === '`' && next === '\n') {
        index += 2; // 续行：不切分，行号由 `\n` 之后的语句自己算
        continue;
      }
      if (char === '\n' || char === ';' || char === '|' || char === '{' || char === '}') {
        emit(index, char, index + 1);
        index += 1;
        continue;
      }
      if (char === '&' && next === '&') {
        emit(index, '&&', index + 2);
        index += 2;
        continue;
      }
      index += 1;
      continue;
    }

    if (effectiveLang === 'cmd') {
      if (char === '^' && next === '\n') {
        index += 2;
        continue;
      }
      if (char === '\n') {
        emit(index, '\n');
        index += 1;
        continue;
      }
      if (char === '|' && next === '|') {
        emit(index, '||', index + 2);
        index += 2;
        continue;
      }
      if (char === '&' && next === '&') {
        emit(index, '&&', index + 2);
        index += 2;
        continue;
      }
      if (char === '|' || char === '&' || char === '(' || char === ')') {
        emit(index, char, index + 1);
        index += 1;
        continue;
      }
      index += 1;
      continue;
    }

    // posix
    if (char === '\\' && next === '\n') {
      index += 2; // 续行：`rm -rf \` + 换行 + `/x` 是一条命令
      continue;
    }
    if (char === '$' && next === '{') {
      // `${NAME}` / `${NAME:-x}`：花括号属于参数展开，不是 `{ … }` 命令组。
      // 当成分隔符切 ⇒ `X=m` + `r${X} -rf /p` 被切成三条，真正的命令在闸门眼里根本不存在。
      let depth = 0;
      let end = index + 1;
      while (end < source.length) {
        if (source[end] === '{') depth += 1;
        else if (source[end] === '}') {
          depth -= 1;
          if (depth === 0) {
            end += 1;
            break;
          }
        }
        end += 1;
      }
      index = end;
      continue;
    }
    if (char === '\n') {
      emit(index, '\n');
      index += 1;
      continue;
    }
    if (char === ';') {
      const width = next === ';' ? 2 : 1;
      emit(index, source.slice(index, index + width), index + width);
      index += width;
      continue;
    }
    if (char === '|') {
      if (next === '|') {
        emit(index, '||', index + 2);
        index += 2;
        continue;
      }
      emit(index, '|', index + 1);
      index += 1;
      continue;
    }
    if (char === '&' && next === '&') {
      emit(index, '&&', index + 2);
      index += 2;
      continue;
    }
    // `2>&1` / `>&2` / `&>file`：重定向里的 `&` **不是**语句分隔符（都还是一条命令）
    if (char === '&' && (source[index - 1] === '>' || next === '>')) {
      index += next === '>' ? 2 : 1;
      continue;
    }
    if (char === '&' || char === '(' || char === ')' || char === '{' || char === '}') {
      emit(index, char, index + 1);
      index += 1;
      continue;
    }
    index += 1;
  }
  emit(source.length, null, source.length);

  // cwd 传播：`cd /tmp; rm x` 里的 `rm` 必须看到 `/tmp`。只认字面量目标；
  // 动态目标（`cd $X`）把 cwd 置为「未知但已污染」，下游据此 fail-closed。
  // 多跳时相对目标必须**叠加**前序 cwd（不能覆盖），否则 `cd /c && cd Users/dev` 会把
  // `/c` 这跳丢掉，把外部路径误判成工作区内相对路径。
  let cwd = null;
  let cwdDynamic = false;
  for (const statement of out) {
    statement.cwd = cwd;
    statement.cwdDynamic = cwdDynamic;
    const target = cwdTargetOf(statement.commandText, effectiveLang);
    if (target === null) continue;
    if (target.command === 'popd' || target.dynamic || isDriveRelativeCwdTarget(target.path)) {
      cwd = null;
      cwdDynamic = true;
      continue;
    }
    if (isAbsoluteCwdTarget(target.path)) {
      cwd = target.path;
      cwdDynamic = false;
      continue;
    }
    // 相对目标：前序 cwd 已污染（未知）时无法恢复确定性，继续保持 fail-closed。
    if (cwdDynamic) {
      cwd = null;
      continue;
    }
    if (cwd === null || cwd.length === 0) {
      // 单跳兼容：没有前序 cwd 时按原样记录（下游 policy 自己解析相对路径）。
      cwd = target.path;
      continue;
    }
    cwd = joinRelativeCwd(cwd, target.path);
  }
  return out;
}

/**
 * 带 cwd 轨迹的切分（`splitStatements` 的显式版）。
 *
 * `splitStatements` 把「语句执行时的工作目录」直接写在语句本体上（co-located，好读好测）；
 * 本函数额外返回每一跳 `cd`/`pushd`/`popd` 的轨迹，供审计解释「这个路径是怎么落进来的」。
 * `pushd` 的栈**不建模**（`popd` 视为回到未知目录），刻意保守。
 *
 * @param {string} text
 * @param {'powershell'|'posix'|'cmd'} [lang]
 * @returns {{statements: object[], directoryHops: {line: number, command: string, path: string, dynamic: boolean}[]}}
 */
export function splitStatementsWithContext(text, lang = 'posix') {
  const effectiveLang = SHELL_LANGS.includes(lang) ? lang : 'posix';
  const statements = splitStatements(text, effectiveLang);
  const directoryHops = [];
  for (const statement of statements) {
    const target = cwdTargetOf(statement.commandText, effectiveLang);
    if (target === null) continue;
    directoryHops.push({ line: statement.line, command: target.command, path: target.path, dynamic: target.dynamic });
  }
  return { statements, directoryHops };
}

// ═══════════════════════════════════════════════════════════════════════════
// PowerShell 脚本块
// ═══════════════════════════════════════════════════════════════════════════

/**
 * 切出 PowerShell 的 `{ … }` 脚本块（含 `if (…) { … }`、`function f { … }`、`& { … }`）。
 *
 * 事故形状：`if (Test-Path $home) { Remove-Item -Recurse $home }` 整句在一个「语句」里时，
 * 删除动作会被命令头 `if` 遮住。切出块之后，块体是可以独立送扫的完整语句序列。
 *
 * `header` 是块头（`{` 之前、到上一个语句分隔符为止的代码，已归一并压平空白）；
 * `body` 是块内原文（不含花括号）；`parent` 指向外层块的下标（顶层为 `null`）。
 *
 * @param {string} text
 * @returns {{header: string, body: string, line: number, endLine: number, openIndex: number,
 *   closeIndex: number, parent: number|null, depth: number}[]}
 */
export function splitPowerShellBlocks(text) {
  const source = normalizeNewlines(normalizeUnicode(text));
  const { classes } = classifyShellText(source, 'powershell');
  const starts = lineStartsOf(source);
  const stack = [];
  const blocks = [];
  let index = 0;
  while (index < source.length) {
    if (classes[index] !== LEX.code) {
      let end = index + 1;
      while (end < source.length && classes[end] === classes[index]) end += 1;
      index = end;
      continue;
    }
    const char = source[index];
    if (char === '{') {
      let headerStart = index;
      while (headerStart > 0) {
        const previous = source[headerStart - 1];
        if (previous === '\n' || previous === ';' || previous === '|') break;
        if (classes[headerStart - 1] !== LEX.code && previous !== '"' && previous !== "'") {
          // 跳过整段引号/替换区间
          headerStart -= 1;
          continue;
        }
        headerStart -= 1;
      }
      stack.push({ openIndex: index, headerStart });
      index += 1;
      continue;
    }
    if (char === '}' && stack.length > 0) {
      const frame = stack.pop();
      const bodyStart = frame.openIndex + 1;
      const header = source.slice(frame.headerStart, frame.openIndex).trim();
      blocks.push({
        header,
        body: source.slice(bodyStart, index),
        line: lineNumberAt(starts, frame.openIndex),
        endLine: lineNumberAt(starts, index),
        openIndex: frame.openIndex,
        closeIndex: index,
        parent: stack.length > 0 ? stack[stack.length - 1].openIndex : null,
        depth: stack.length,
      });
      index += 1;
      continue;
    }
    index += 1;
  }
  // 未闭合的块也交出去（正文到文件尾）：漏掉它等于把后半段全丢了
  while (stack.length > 0) {
    const frame = stack.pop();
    blocks.push({
      header: source.slice(frame.headerStart, frame.openIndex).trim(),
      body: source.slice(frame.openIndex + 1),
      line: lineNumberAt(starts, frame.openIndex),
      endLine: starts.length,
      openIndex: frame.openIndex,
      closeIndex: source.length,
      parent: stack.length > 0 ? stack[stack.length - 1].openIndex : null,
      depth: stack.length,
      unclosed: true,
    });
  }
  return blocks.sort((a, b) => a.openIndex - b.openIndex);
}

// ═══════════════════════════════════════════════════════════════════════════
// 嵌套命令
// ═══════════════════════════════════════════════════════════════════════════

/**
 * 抽出 `$(…)` / 反引号 `` `…` `` 里的嵌套命令，供下游递归送扫。
 *
 * 嵌套是**逐层递归**处理的：`$(echo $(rm -rf x))` 的外层区间把内层整段包住，
 * 内层由下游把外层 `text` 递归喂回 `scanText` 时再被发现（`maxDepth` 控制层数）。
 *
 * @param {string} text
 * @param {'powershell'|'posix'|'cmd'} [lang]
 * @param {{maxDepth?: number, blocked?: {start: number, end: number}[]}} [options]
 * @returns {{kind: 'substitution'|'backtick', text: string, raw: string, line: number, enclosing: string,
 *   closed: boolean, depth: number}[]}
 */
export function extractNestedCommands(text, lang = 'posix', options = {}) {
  const source = String(text ?? '');
  const maxDepth = Number.isFinite(options.maxDepth) ? Math.max(1, Math.trunc(options.maxDepth)) : 4;
  const out = [];
  // `line` 是 1 起绝对行号：`lineOffset` 是「本层 chunk 首行在原文中的行号 − 1」，
  // 加上 span 之前的换行数就是绝对行号。递进到内层时把内层首行一起传下去，
  // 否则嵌套命令的行号会全部塌成 1（下游据此回指原始命令时就会指错行）。
  const walk = (chunk, depth, lineOffset) => {
    if (depth > maxDepth || chunk.length === 0) return;
    for (const span of executableSpans(chunk, lang, { blocked: depth === 1 ? options.blocked : undefined })) {
      const before = (chunk.slice(0, span.start).match(/\n/g) ?? []).length;
      out.push({
        kind: span.kind,
        text: span.text,
        raw: span.raw,
        line: lineOffset + before + 1,
        enclosing: span.enclosing,
        closed: span.closed,
        depth,
      });
      walk(span.text, depth + 1, lineOffset + before);
    }
  };
  walk(source, 1, 0);
  return out;
}
