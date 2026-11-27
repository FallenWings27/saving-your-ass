// src/core/scan/common.mjs — 扫描器公共词法原语（纯函数、零第三方依赖、零宿主依赖）。
//
// 本文件是 `src/core/scan/` 全部扫描子模块的**单一词法事实源**：
//   · 引号 / 注释 / 命令替换 只在这里分类（`classifyShellText` / `maskSourceCode`），
//     其它模块一律消费它，禁止各自再写一套「差不多」的引号扫描；
//   · Unicode 归一（弯引号 / EN DASH / 全角空白 / 零宽字符）在这里，且**长度与换行数严格保持**，
//     因此任何基于下标的行号映射在归一前后都成立；
//   · 命令名归一与去混淆（PowerShell 反引号、cmd `^`、POSIX 反斜杠）在这里；
//   · MSYS 盘根翻译自包含实现（不 import `policy.mjs`），口径与 `policy.mjs` 一致。
//
// 硬约束：`normalizeUnicode()` 是**等长**变换，`\u2028`/`\u2029` 这类行分隔符刻意映射成空格
// 而非 `\n`，正是为了不改行号。破坏这条会静默错位所有行号。

// ═══════════════════════════════════════════════════════════════════════════
// 0. 常量
// ═══════════════════════════════════════════════════════════════════════════

/** 扫描器认识的语言。 */
export const SCRIPT_LANGS = Object.freeze(['powershell', 'posix', 'cmd', 'python', 'node']);

/** shell 三族（`classifyShellText` 的有效取值）。 */
export const SHELL_LANGS = Object.freeze(['powershell', 'posix', 'cmd']);

/** 词法分类位；`code` 为 `0`，故 `new Uint8Array(n)` 天然表示「整段都是代码」。 */
export const LEX = Object.freeze({
  code: 0, single: 1, double: 2, backtick: 3, substitution: 4, comment: 5, data: 6,
});

export const FINDING_SEVERITIES = Object.freeze(['info', 'low', 'medium', 'high', 'critical']);
export const FINDING_SEVERITY_RANK = Object.freeze({ info: 0, low: 1, medium: 2, high: 3, critical: 4 });

/**
 * Finding 类别闭集。下游模块只许从这里取值：同一风险被叫成三个名字会让
 * `evaluate.mjs` 的「同一处只算一条」失效。
 */
export const FINDING_CATEGORIES = Object.freeze([
  'destructive-delete', 'filesystem-write', 'disk-destroy', 'process-kill', 'power-state',
  'credentials', 'network-egress', 'git-destructive', 'persistence', 'obfuscation', 'nested-exec', 'other',
]);

/** `'0x2000-0x200a,0x3000'` → 码点数组。 */
function codePointList(spec) {
  const out = [];
  for (const part of spec.split(',')) {
    const [from, to] = part.trim().split('-');
    const low = Number.parseInt(from, 16);
    const high = to === undefined ? low : Number.parseInt(to, 16);
    for (let cp = low; cp <= high; cp += 1) out.push(cp);
  }
  return out;
}

const SPACE_CPS = codePointList('a0,1680,180e,2000-200a,200b-200d,202f,205f,2060,3000,feff');
const DASH_CPS = codePointList('2010-2015,2043,2212,2e3a,2e3b,fe58,fe63,ff0d');
const SINGLE_QUOTE_CPS = codePointList('2018-201b,2032,ff07');
const DOUBLE_QUOTE_CPS = codePointList('201c-201f,2033,ff02');

const SPACE_MAP = new Map(SPACE_CPS.map((cp) => [cp, ' ']));
const DASH_MAP = new Map(DASH_CPS.map((cp) => [cp, '-']));
const QUOTE_MAP = new Map([
  ...SINGLE_QUOTE_CPS.map((cp) => [cp, "'"]),
  ...DOUBLE_QUOTE_CPS.map((cp) => [cp, '"']),
  [0xff40, '`'],
]);
const UNICODE_MAP = new Map([...SPACE_MAP, ...DASH_MAP, ...QUOTE_MAP]);

// ═══════════════════════════════════════════════════════════════════════════
// 1. Unicode 归一（等长、不改变行号）
// ═══════════════════════════════════════════════════════════════════════════

function mapCodePoints(text, table) {
  let out = '';
  for (const char of String(text ?? '')) out += table.get(char.codePointAt(0)) ?? char;
  return out;
}

/**
 * 全量归一：空白 → 空格、破折号 → `-`、弯引号 → ASCII 引号。**等长**且换行数不变。
 * 语义上偏保守：全角空白在真实 shell 里其实不是分隔符，归一后 `rm<U+3000>-rf /`
 * 会被当成 `rm -rf /` 而多拦一次——宁可多拦，不可漏拦。
 */
export function normalizeUnicode(text) {
  return mapCodePoints(text, UNICODE_MAP);
}

export function normalizeSpaces(text) {
  return mapCodePoints(text, SPACE_MAP);
}

export function normalizeDashes(text) {
  return mapCodePoints(text, DASH_MAP);
}

export function normalizeQuotes(text) {
  return mapCodePoints(text, QUOTE_MAP);
}

// ═══════════════════════════════════════════════════════════════════════════
// 2. 行号工具
// ═══════════════════════════════════════════════════════════════════════════

/** CRLF / CR → LF。会改变下标，必须在任何区间计算**之前**调用。 */
export function normalizeNewlines(text) {
  return String(text ?? '').replace(/\r\n?/g, '\n');
}

/** 每行起始下标（`starts[0] === 0`）。 */
export function lineStartsOf(text) {
  const source = String(text ?? '');
  const starts = [0];
  for (let at = source.indexOf('\n'); at >= 0; at = source.indexOf('\n', at + 1)) starts.push(at + 1);
  return starts;
}

/** 下标 → 1 起行号（对行表二分）。 */
export function lineNumberAt(starts, index) {
  const list = Array.isArray(starts) && starts.length > 0 ? starts : [0];
  const target = Number.isFinite(index) ? Math.max(0, Math.trunc(index)) : 0;
  let low = 0;
  let high = list.length - 1;
  while (low < high) {
    const mid = (low + high + 1) >> 1;
    if (list[mid] <= target) low = mid;
    else high = mid - 1;
  }
  return low + 1;
}

/** 便利版；大量调用请复用 `lineStartsOf` + `lineNumberAt`。 */
export function lineAt(text, index) {
  return lineNumberAt(lineStartsOf(String(text ?? '')), index);
}

export function countNewlines(text) {
  const source = String(text ?? '');
  let count = 0;
  for (let at = source.indexOf('\n'); at >= 0; at = source.indexOf('\n', at + 1)) count += 1;
  return count;
}

/** 压平空白后的摘要（供 Finding 的 `evidence`）。 */
export function excerpt(text, max = 160) {
  const flat = String(text ?? '').replace(/\s+/g, ' ').trim();
  return flat.length > max ? `${flat.slice(0, Math.max(0, max - 1))}…` : flat;
}

// ═══════════════════════════════════════════════════════════════════════════
// 3. 引号/替换扫描原语
// ═══════════════════════════════════════════════════════════════════════════

function normalizeBlockedSpans(blocked, length) {
  if (!Array.isArray(blocked)) return [];
  const out = [];
  for (const span of blocked) {
    if (span === null || typeof span !== 'object') continue;
    const start = Number(span.start);
    const end = Number(span.end);
    if (!Number.isFinite(start) || !Number.isFinite(end)) continue;
    const from = Math.max(0, Math.min(length, Math.trunc(start)));
    const to = Math.max(0, Math.min(length, Math.trunc(end)));
    if (to > from) out.push({ start: from, end: to });
  }
  return out.sort((a, b) => a.start - b.start || a.end - b.end);
}

/** 词法上的 token 起点：行注释只在这里成立（`foo#bar` 不是注释）。 */
function atTokenStart(source, index) {
  return index === 0 || /[\s;|&(){}<>=]/.test(source[index - 1]);
}

function scanSingleQuoted(source, start, limit, lang) {
  let index = start + 1;
  while (index < limit) {
    if (source[index] === "'") {
      // PowerShell 的 `''` 是转义；POSIX 下扫到同一个收尾
      if (lang === 'powershell' && source[index + 1] === "'") {
        index += 2;
        continue;
      }
      return { end: index + 1, closed: true, contentStart: start + 1, contentEnd: index };
    }
    index += 1;
  }
  const stop = Math.min(limit, index);
  return { end: stop, closed: false, contentStart: start + 1, contentEnd: stop };
}

function scanBacktick(source, start, limit) {
  let index = start + 1;
  while (index < limit) {
    if (source[index] === '\\') {
      index += 2;
      continue;
    }
    if (source[index] === '`') {
      return { kind: 'backtick', start, end: index + 1, closed: true, contentStart: start + 1, contentEnd: index };
    }
    index += 1;
  }
  const stop = Math.min(limit, index);
  return { kind: 'backtick', start, end: stop, closed: false, contentStart: start + 1, contentEnd: stop };
}

/** `$( … )` 平衡扫描；`openIndex` 指向 `(`，返回区间包含前面的 `$`。 */
function scanBalancedParen(source, openIndex, limit, lang = 'posix') {
  let depth = 0;
  let index = openIndex;
  while (index < limit) {
    const char = source[index];
    if (char === '"' || char === "'") {
      const inner = char === "'"
        ? scanSingleQuoted(source, index, limit, lang)
        : scanDoubleQuoted(source, index, limit, lang);
      index = Math.max(index + 1, inner.end);
      continue;
    }
    if (char === '\\') {
      index += 2;
      continue;
    }
    if (char === '(') {
      depth += 1;
      index += 1;
      continue;
    }
    if (char === ')') {
      depth -= 1;
      index += 1;
      if (depth === 0) {
        return { kind: 'substitution', start: openIndex - 1, end: index, closed: true, contentStart: openIndex + 1, contentEnd: index - 1 };
      }
      continue;
    }
    index += 1;
  }
  const stop = Math.min(limit, index);
  return { kind: 'substitution', start: openIndex - 1, end: stop, closed: false, contentStart: openIndex + 1, contentEnd: stop };
}

/**
 * 双引号扫描。POSIX 用 `\` 转义且反引号是命令替换；PowerShell 用反引号转义、`""` 是转义引号；
 * cmd 的双引号里**没有**转义字符（`"C:\"` 就是到反斜杠后的引号收尾）。
 * 引号内仍会执行的内容（`$(…)` / 反引号）单独登记，**绝不**被掩码掉。
 */
function scanDoubleQuoted(source, start, limit, lang) {
  const execs = [];
  let index = start + 1;
  while (index < limit) {
    const char = source[index];
    if (lang === 'cmd') {
      if (char === '"') return { end: index + 1, closed: true, contentStart: start + 1, contentEnd: index, execs };
      index += 1;
      continue;
    }
    if (lang === 'powershell') {
      if (char === '`') {
        index += 2;
        continue;
      }
      if (char === '"' && source[index + 1] === '"') {
        index += 2;
        continue;
      }
    } else {
      if (char === '\\') {
        index += 2;
        continue;
      }
      if (char === '`') {
        const backtick = scanBacktick(source, index, limit);
        backtick.enclosing = 'double';
        execs.push(backtick);
        index = Math.max(index + 1, backtick.end);
        continue;
      }
    }
    if (char === '$' && source[index + 1] === '(') {
      const substitution = scanBalancedParen(source, index + 1, limit, lang);
      substitution.enclosing = 'double';
      execs.push(substitution);
      index = Math.max(index + 1, substitution.end);
      continue;
    }
    if (char === '"') return { end: index + 1, closed: true, contentStart: start + 1, contentEnd: index, execs };
    index += 1;
  }
  const stop = Math.min(limit, index);
  return { end: stop, closed: false, contentStart: start + 1, contentEnd: stop, execs };
}

/** PowerShell here-string `@'…'@` / `@"…"@`：起始引号落在行尾，终止符 `'@` 落在行首。 */
function scanHereString(source, start, limit) {
  const quote = source[start + 1];
  const openerNewline = source.indexOf('\n', start + 2);
  const interpolating = quote === '"';
  if (openerNewline < 0 || openerNewline >= limit) {
    const stop = Math.min(limit, start + 2);
    return { end: stop, closed: false, quote, interpolating, contentStart: start + 2, contentEnd: stop };
  }
  const found = source.indexOf(`\n${quote}@`, openerNewline);
  if (found < 0 || found >= limit) {
    return { end: limit, closed: false, quote, interpolating, contentStart: openerNewline + 1, contentEnd: limit };
  }
  return { end: found + 3, closed: true, quote, interpolating, contentStart: openerNewline + 1, contentEnd: found };
}

// ═══════════════════════════════════════════════════════════════════════════
// 4. shell 词法分类（本仓唯一实现）
// ═══════════════════════════════════════════════════════════════════════════

/**
 * shell 文本的词法分类。产出逐字符分类位 `classes` 与区间视图 `regions`。
 *
 * `options.blocked`：已知的**不透明数据区间**（heredoc 正文）。整段标 `LEX.data`，
 * 既不参与引号配对也不参与语句切分——否则正文里一个 `don't` 就会把后半个文件当成
 * 未闭合字符串吞掉。区间必须与 `source` 同坐标系（即已做过 CRLF → LF）。
 *
 * @param {string} text
 * @param {'powershell'|'posix'|'cmd'} [lang]
 * @param {{blocked?: {start: number, end: number}[]}} [options]
 * @returns {{source: string, lang: string, classes: Uint8Array, regions: object[]}}
 */
export function classifyShellText(text, lang = 'posix', options = {}) {
  const source = String(text ?? '');
  const length = source.length;
  const effectiveLang = SHELL_LANGS.includes(lang) ? lang : 'posix';
  const classes = new Uint8Array(length);
  const regions = [];
  const blocked = normalizeBlockedSpans(options.blocked, length);

  const pushRegion = (region) => {
    regions.push(region);
    const from = Math.max(0, region.start);
    const to = Math.min(length, region.end);
    for (let index = from; index < to; index += 1) classes[index] = region.value;
    return region;
  };
  const quoteRegion = (kind, span, extra) => pushRegion({
    kind, start: span.start, end: span.end, contentStart: span.contentStart, contentEnd: span.contentEnd,
    closed: span.closed, execs: span.execs ?? [], ...extra,
  });
  // 引号里的可执行片段：单独登记，且**不**被掩码（它们真的会执行）
  const pushExecs = (execs) => {
    for (const exec of execs) {
      pushRegion({
        kind: exec.kind, start: exec.start, end: exec.end, contentStart: exec.contentStart,
        contentEnd: exec.contentEnd, closed: exec.closed, enclosing: exec.enclosing,
        quote: null, interpolating: false, execs: [], value: exec.kind === 'backtick' ? LEX.backtick : LEX.substitution,
      });
    }
  };

  let index = 0;
  let blockIndex = 0;
  while (index < length) {
    while (blockIndex < blocked.length && blocked[blockIndex].end <= index) blockIndex += 1;
    if (blockIndex < blocked.length && index >= blocked[blockIndex].start) {
      const span = blocked[blockIndex];
      pushRegion({
        kind: 'data', start: span.start, end: span.end, contentStart: span.start, contentEnd: span.end,
        quote: null, closed: true, interpolating: false, execs: [], value: LEX.data,
      });
      index = span.end;
      blockIndex += 1;
      continue;
    }
    const limit = blockIndex < blocked.length ? blocked[blockIndex].start : length;
    const char = source[index];
    const next = source[index + 1];

    if (effectiveLang === 'powershell') {
      if (char === '<' && next === '#') {
        const close = source.indexOf('#>', index + 2);
        const end = close < 0 || close >= limit ? limit : close + 2;
        pushRegion({ kind: 'comment', start: index, end, contentStart: index + 2, contentEnd: Math.max(index + 2, end - 2), quote: null, closed: close >= 0, interpolating: false, execs: [], value: LEX.comment });
        index = end;
        continue;
      }
      if (char === '#' && atTokenStart(source, index)) {
        const newline = source.indexOf('\n', index);
        const end = newline < 0 || newline > limit ? limit : newline;
        pushRegion({ kind: 'comment', start: index, end, contentStart: index + 1, contentEnd: end, quote: null, closed: true, interpolating: false, execs: [], value: LEX.comment });
        index = end;
        continue;
      }
      if (char === '@' && (next === "'" || next === '"') && (source[index + 2] === '\n' || source[index + 2] === undefined)) {
        const here = scanHereString(source, index, limit);
        pushRegion({ kind: 'quote', start: index, end: here.end, contentStart: here.contentStart, contentEnd: here.contentEnd, quote: here.quote, closed: here.closed, interpolating: here.interpolating, hereString: true, execs: [], value: here.quote === "'" ? LEX.single : LEX.double });
        index = Math.max(index + 1, here.end);
        continue;
      }
      if (char === '`') {
        index += 2; // 反引号转义：两字符都是代码，只是不参与分隔判断
        continue;
      }
      if (char === "'") {
        const span = scanSingleQuoted(source, index, limit, effectiveLang);
        quoteRegion('quote', { ...span, start: index }, { quote: "'", interpolating: false, value: LEX.single });
        index = Math.max(index + 1, span.end);
        continue;
      }
      if (char === '"') {
        const span = scanDoubleQuoted(source, index, limit, effectiveLang);
        quoteRegion('quote', { ...span, start: index }, { quote: '"', interpolating: true, value: LEX.double });
        pushExecs(span.execs);
        index = Math.max(index + 1, span.end);
        continue;
      }
      if (char === '$' && next === '(') {
        const substitution = scanBalancedParen(source, index + 1, limit, effectiveLang);
        substitution.enclosing = 'code';
        pushExecs([substitution]);
        index = Math.max(index + 1, substitution.end);
        continue;
      }
      index += 1;
      continue;
    }

    if (effectiveLang === 'cmd') {
      if (atTokenStart(source, index) && (/^@?rem(?:\s|$)/i.test(source.slice(index, index + 5)) || source.startsWith('::', index))) {
        const newline = source.indexOf('\n', index);
        const end = newline < 0 || newline > limit ? limit : newline;
        pushRegion({ kind: 'comment', start: index, end, contentStart: index, contentEnd: end, quote: null, closed: true, interpolating: false, execs: [], value: LEX.comment });
        index = end;
        continue;
      }
      if (char === '^') {
        index += 2; // cmd 转义：`^` 与后一个字符都留在代码里
        continue;
      }
      if (char === '"') {
        const span = scanDoubleQuoted(source, index, limit, effectiveLang);
        quoteRegion('quote', { ...span, start: index }, { quote: '"', interpolating: false, value: LEX.double });
        pushExecs(span.execs);
        index = Math.max(index + 1, span.end);
        continue;
      }
      index += 1;
      continue;
    }

    // posix
    if (char === '\\') {
      index += 2; // 反斜杠转义（含续行）：两字符都留在代码里
      continue;
    }
    if (char === '#' && atTokenStart(source, index)) {
      const newline = source.indexOf('\n', index);
      const end = newline < 0 || newline > limit ? limit : newline;
      pushRegion({ kind: 'comment', start: index, end, contentStart: index + 1, contentEnd: end, quote: null, closed: true, interpolating: false, execs: [], value: LEX.comment });
      index = end;
      continue;
    }
    if (char === "'") {
      const span = scanSingleQuoted(source, index, limit, effectiveLang);
      quoteRegion('quote', { ...span, start: index }, { quote: "'", interpolating: false, value: LEX.single });
      index = Math.max(index + 1, span.end);
      continue;
    }
    if (char === '"') {
      const span = scanDoubleQuoted(source, index, limit, effectiveLang);
      quoteRegion('quote', { ...span, start: index }, { quote: '"', interpolating: true, value: LEX.double });
      pushExecs(span.execs);
      index = Math.max(index + 1, span.end);
      continue;
    }
    if (char === '`') {
      const backtick = scanBacktick(source, index, limit);
      backtick.enclosing = 'code';
      pushExecs([backtick]);
      index = Math.max(index + 1, backtick.end);
      continue;
    }
    if (char === '$' && next === '(') {
      const substitution = scanBalancedParen(source, index + 1, limit, effectiveLang);
      substitution.enclosing = 'code';
      pushExecs([substitution]);
      index = Math.max(index + 1, substitution.end);
      continue;
    }
    index += 1;
  }

  regions.sort((a, b) => a.start - b.start || a.end - b.end);
  return { source, lang: effectiveLang, classes, regions };
}

/** 引号区间视图（含 here-string）。 */
export function quoteSpans(text, lang = 'posix', options = {}) {
  return classifyShellText(text, lang, options).regions
    .filter((region) => region.kind === 'quote')
    .map((region) => ({
      start: region.start, end: region.end, quote: region.quote, closed: region.closed,
      interpolating: region.interpolating === true, hereString: region.hereString === true,
      contentStart: region.contentStart, contentEnd: region.contentEnd,
    }));
}

/** 可执行区间视图（`$(…)` 与 POSIX 反引号），带 `enclosing`。 */
export function executableSpans(text, lang = 'posix', options = {}) {
  const { source, regions } = classifyShellText(text, lang, options);
  return regions
    .filter((region) => region.kind === 'substitution' || region.kind === 'backtick')
    .map((region) => ({
      kind: region.kind, start: region.start, end: region.end, closed: region.closed,
      enclosing: region.enclosing ?? (region.quote === null ? 'code' : 'double'),
      text: source.slice(region.contentStart, region.contentEnd),
      raw: source.slice(region.start, region.end),
    }));
}

// ═══════════════════════════════════════════════════════════════════════════
// 5. 掩码
// ═══════════════════════════════════════════════════════════════════════════

function maskByClasses(source, classes, shouldMask) {
  let out = '';
  for (let index = 0; index < source.length; index += 1) {
    const char = source[index];
    if (char === '\n' || char === '\r') {
      out += char;
      continue;
    }
    out += shouldMask(classes[index], char) ? ' ' : char;
  }
  return out;
}

const keepQuoteChar = (value, char) => {
  if (value === LEX.single) return char !== "'";
  if (value === LEX.double) return char !== '"';
  return false;
};

/**
 * 把引号内的**字面内容**抹成空格（保留引号本身与换行 ⇒ 下标、行号不变）。
 * 默认**不抹**双引号里的可执行片段（`$(…)` / POSIX 反引号）——抹掉就是给绕过开门
 * （`echo "$(rm -rf /x)"`）。要纯字面视图时传 `{ keepExecutable: false }`。
 */
export function maskQuoted(text, lang = 'posix', options = {}) {
  const source = String(text ?? '');
  const { classes } = classifyShellText(source, lang, options);
  const keepExecutable = options.keepExecutable !== false;
  return maskByClasses(source, classes, (value, char) => {
    if (value === LEX.backtick || value === LEX.substitution) return !keepExecutable;
    return keepQuoteChar(value, char);
  });
}

/** 把注释抹成空格（保留换行）。 */
export function maskComments(text, lang = 'posix', options = {}) {
  const source = String(text ?? '');
  const { classes } = classifyShellText(source, lang, options);
  return maskByClasses(source, classes, (value) => value === LEX.comment);
}

/**
 * 代码视图：引号字面内容 + 注释抹白，可执行片段保留。
 * 「在代码里找关键字，但不被字符串/注释里的字样误触发」的标准入口。
 */
export function maskCode(text, lang = 'posix', options = {}) {
  const source = String(text ?? '');
  const { classes } = classifyShellText(source, lang, options);
  const keepExecutable = options.keepExecutable !== false;
  return maskByClasses(source, classes, (value, char) => {
    if (value === LEX.comment) return true;
    if (value === LEX.backtick || value === LEX.substitution) return !keepExecutable;
    return keepQuoteChar(value, char);
  });
}

/** 表达式起始位的标点（`/` 在这里是正则字面量）。刻意**不含** `)` `]`，那之后是除号。 */
const REGEX_START_PUNCT = /[([{,;:=!&|?~^+\-*%<>]/;
/** 表达式起始位的关键字（`return /x/`）。 */
const REGEX_START_WORD = /\b(?:return|case|throw|in|of|typeof|void|delete|await|yield|new|do|else)[ \t]*$/;

/**
 * 从 `index` 处的 `/` 往后找正则字面量的收尾 `/`；找不到（换行 / EOF 未闭合）返回 `-1`。
 * 跳过 `\` 转义与 `[...]` 字符类：`/a\/b/` 与 `[/]/` 里的 `/` 都不结束正则。
 */
function regexLiteralEnd(source, index) {
  let inClass = false;
  for (let end = index + 1; end < source.length; end += 1) {
    const char = source[end];
    if (char === '\n') return -1;
    if (char === '\\') { end += 1; continue; }
    if (char === '[') inClass = true;
    else if (char === ']') inClass = false;
    else if (char === '/' && !inClass) return end;
  }
  return -1;
}

/**
 * 源码视图（`node` / `python`）：抹掉注释与字符串内容，保留代码与换行。
 *
 * **为什么不能用 `maskCode` 代替**：行注释与块注释是另一套语法（JS 用双斜杠与斜杠星号，Python 用井号）。
 * 拿 shell 规则去扫 JS，`// fs.rmSync('/x')` 里的调用会被当成真代码命中——
 * 这是「注释/字符串里的字样造成误报」的同一个病根，只是语言换了。
 *
 * @param {string} text
 * @param {'node'|'python'} [lang]
 * @returns {string}
 */
export function maskSourceCode(text, lang = 'node') {
  const source = String(text ?? '');
  const out = [];
  let index = 0;
  let code = '';
  // `prev` = 已定型输出里最后一个非空白字符（字面量收尾记为其引号，注释按空白处理）：
  // 判 `/` 是正则还是除号只靠它 + 代码尾巴，不必回看整段输出。
  let prev = '';
  const flush = () => {
    out.push(code);
    code = '';
  };
  while (index < source.length) {
    const char = source[index];
    const next = source[index + 1];
    // 模板字符串 / 普通引号：内容抹白，边界字符保留
    if (char === "'" || char === '"' || (char === '`' && lang === 'node')) {
      let end = index + 1;
      while (end < source.length && source[end] !== char) end += source[end] === '\\' ? 2 : 1;
      flush();
      const stop = Math.min(end, source.length);
      // 换行必须原样留着：多行模板串 / 跨行字符串整段抹成空格会让**后续所有行号上移**
      out.push(char + source.slice(index + 1, stop).replace(/[^\n]/g, ' ') + (stop < source.length ? char : ''));
      prev = char;
      index = stop + 1;
      continue;
    }
    if (lang === 'node' && char === '/' && next === '/') {
      const newline = source.indexOf('\n', index);
      flush();
      const stop = newline < 0 ? source.length : newline;
      out.push(' '.repeat(stop - index));
      index = stop;
      continue;
    }
    if (lang === 'node' && char === '/' && next === '*') {
      const close = source.indexOf('*/', index + 2);
      flush();
      const stop = close < 0 ? source.length : close + 2;
      // 保留注释里的换行，否则行号整体上移
      out.push(source.slice(index, stop).replace(/[^\n]/g, ' '));
      index = stop;
      continue;
    }
    // JS 单行正则字面量：**只在表达式起始位**认（否则 `a / b` 这类除法会被吞掉）。不掩码的话，
    // 正则体里的 `'` / `"` 会被当成字符串开头掩到文件后某个引号，`/[']/` 后面的 `fs.rmSync(…)` 就消失了。
    if (lang === 'node' && char === '/' && (prev === '' || REGEX_START_PUNCT.test(prev) || REGEX_START_WORD.test(code))) {
      const close = regexLiteralEnd(source, index);
      if (close > 0) {
        flush();
        out.push('/' + source.slice(index + 1, close).replace(/[^\n]/g, ' ') + '/');
        prev = '/';
        index = close + 1;
        continue;
      }
    }
    if (lang === 'python' && char === '#') {
      const newline = source.indexOf('\n', index);
      flush();
      const stop = newline < 0 ? source.length : newline;
      out.push(' '.repeat(stop - index));
      index = stop;
      continue;
    }
    code += char;
    if (/\S/.test(char)) prev = char;
    index += 1;
  }
  flush();
  return out.join('');
}

// ═══════════════════════════════════════════════════════════════════════════
// 6. 剥引号与字面量判定
// ═══════════════════════════════════════════════════════════════════════════

/** 剥掉最外层一对引号（纯结构操作，不解码转义）。 */
export function stripQuotes(raw) {
  const text = String(raw ?? '');
  if (text.length >= 2) {
    const first = text[0];
    if ((first === "'" || first === '"' || first === '`') && text[text.length - 1] === first) {
      return { text: text.slice(1, -1), quote: first };
    }
  }
  return { text, quote: null };
}

/**
 * token → 「去引号文本 + 是否被引号包过 + 是否含动态成分」。
 * **不解码转义**：带盘符的 Windows 路径（形如 `"C:\<某个目录>"`）里的反斜杠必须原样保留，
 * 否则路径立刻失真——这就是不能在这里猜「哪个反斜杠是转义」的原因。
 */
export function unquoteToken(raw, lang = 'posix') {
  const text = String(raw ?? '');
  if (text.length === 0) return { text: '', quoted: false, dynamic: false };
  const effectiveLang = SHELL_LANGS.includes(lang) ? lang : 'posix';
  const { regions } = classifyShellText(text, effectiveLang);
  const byStart = new Map();
  for (const region of regions) if (!byStart.has(region.start)) byStart.set(region.start, region);

  let out = '';
  let quoted = false;
  let dynamic = false;
  let index = 0;
  while (index < text.length) {
    const region = byStart.get(index);
    if (region === undefined) {
      if (text[index] === '$') dynamic = true;
      out += text[index];
      index += 1;
      continue;
    }
    if (region.kind === 'quote') {
      quoted = true;
      const inner = text.slice(region.contentStart, region.contentEnd);
      out += region.quote === "'" && effectiveLang === 'powershell' ? inner.replace(/''/g, "'") : inner;
      if (region.interpolating === true && inner.includes('$')) dynamic = true;
      if (Array.isArray(region.execs) && region.execs.length > 0) dynamic = true;
    } else if (region.kind === 'substitution' || region.kind === 'backtick') {
      dynamic = true;
      out += text.slice(region.start, region.end);
    } else if (region.kind !== 'comment') {
      out += text.slice(region.start, region.end);
    }
    index = Math.max(index + 1, region.end);
  }
  if (effectiveLang === 'cmd' && (/%[^%\s]+%/.test(out) || /![^!\s]+!/.test(out))) dynamic = true;
  return { text: out, quoted, dynamic };
}

/**
 * 一个（可带引号的）token 是不是「写死的路径 / 字面量」。
 * 只做字面判定；是否绝对路径、是否禁区由 `policy.mjs` 判。
 */
export function shellTokenLiteral(token, lang = 'posix') {
  const raw = String(token ?? '');
  const { text, quoted, dynamic } = unquoteToken(raw, lang);
  if (raw.length === 0 || text.length === 0) return { literal: false, why: '目标为空' };
  if (dynamic) return { literal: false, why: '含变量或命令替换' };
  if (text.includes('$')) return { literal: false, why: '含变量（$）' };
  if (lang === 'powershell' && text.includes('`')) return { literal: false, why: '含转义（`）' };
  if (/%[^%\s]+%/.test(text) || (lang === 'cmd' && /![^!\s]+!/.test(text))) return { literal: false, why: '含环境变量（%…%）' };
  if (text.startsWith('~')) return { literal: false, why: '以 ~ 开头（家目录展开）' };
  if (/^[(@{]/.test(text)) return { literal: false, why: '是表达式而不是路径' };
  if (/[*?]/.test(text)) return { literal: false, why: '含通配符' };
  if (/(^|[\\/])\.\.?([\\/]|$)/.test(text)) return { literal: false, why: '含 . 或 .. 路径段' };
  return { literal: true, text, quoted };
}

/**
 * 解释器**内联代码正文**（`node -e …` / `python -c …` / `pwsh -Command …` / `bash -c …`）的
 * 「字面量可审 / 内容静态不可见」判定。与 `shellTokenLiteral` 的区别只有一条，但很关键：
 *
 *   · 正文里 `$` 会不会展开**只由外层引号决定**（POSIX 与 PowerShell 的单引号都不展开），
 *     这一点 `unquoteToken` 已按引用族算好，**不得**在去引号后再盲扫 `$`——否则
 *     `pwsh -Command '$PSVersionTable.PSVersion.ToString()'` 这种单引号字面量会被误判成动态；
 *   · `*` / `?` 在正文里是目标语言自己的运算符或普通字符（`print('a*b')`），不是「路径边界
 *     不可确定」的证据，所以这里不做通配符判定。路径目标仍走 `shellTokenLiteral` / 档位判定，
 *     绝不放宽。
 *
 * 唯一补漏：正文最终交给 `cmd` 执行时，`%VAR%` / `!VAR!` 无论外层怎么引用都会被 cmd 展开，
 * 故按动态处理（口径与 `unquoteToken` 的 cmd 分支一致）。
 *
 * @param {string} raw 正文的原始 token（带外层引号）
 * @param {string} [lang] 外层 shell 族（决定引号语义）
 * @param {string|null} [targetLang] 正文最终交给谁执行（`node` / `python` / `powershell` / `cmd` / `posix` / `other`）
 * @returns {{body: string, quoted: boolean, dynamic: boolean}}
 */
export function inlineCodeBody(raw, lang = 'posix', targetLang = null) {
  const { text, quoted, dynamic } = unquoteToken(raw, lang);
  const cmdExpansion = targetLang === 'cmd' && (/%[^%\s]+%/.test(text) || /![^!\s]+!/.test(text));
  return { body: text, quoted, dynamic: dynamic === true || cmdExpansion };
}

/** Python 字面量：`'…'` / `"…"` / `r'…'` / `Path('…')`。f-string、拼接、变量不算。 */
export function pythonLiteral(expr) {
  let text = String(expr ?? '').trim();
  const wrapped = /^(?:pathlib\.)?(?:Pure)?(?:Windows)?Path\s*\(([\s\S]*)\)$/.exec(text);
  if (wrapped !== null) text = wrapped[1].trim();
  const match = /^([rRuU]?)('([^'\\\n]|\\.)*'|"([^"\\\n]|\\.)*")$/.exec(text);
  if (match === null) {
    if (/^[fF]/.test(text)) return { literal: false, why: 'f-string（含插值）' };
    return { literal: false, why: '不是单个字符串字面量（变量 / 拼接 / 调用）' };
  }
  let body = match[2].slice(1, -1);
  if (match[1].toLowerCase() !== 'r') {
    body = body.replace(/\\(.)/g, (_, char) => (char === '\\' || char === "'" || char === '"' ? char : `\\${char}`));
  }
  return { ...shellTokenLiteral(body, 'python'), quoted: true };
}

/** JS 字面量：`'…'` / `"…"` / 无插值模板字符串。 */
export function nodeLiteral(expr) {
  const text = String(expr ?? '').trim();
  const match = /^('([^'\\\n]|\\.)*'|"([^"\\\n]|\\.)*"|`([^`\\$]|\\.|\$(?!\{))*`)$/.exec(text);
  if (match === null) {
    if (text.startsWith('`')) return { literal: false, why: '模板字符串含插值' };
    return { literal: false, why: '不是单个字符串字面量（变量 / 拼接 / 调用）' };
  }
  const body = text.slice(1, -1).replace(/\\(.)/g, (_, char) => (char === '\\' ? '\\' : char));
  return { ...shellTokenLiteral(body, 'node'), quoted: true };
}

/** PowerShell 表达式实参：`'…'`，或不含 `$` / 反引号的 `"…"`。 */
export function powershellExprLiteral(expr) {
  const text = String(expr ?? '').trim();
  if (/^'([^']|'')*'$/.test(text)) return { ...shellTokenLiteral(text.slice(1, -1).replace(/''/g, "'"), 'powershell'), quoted: true };
  if (/^"[^"$`]*"$/.test(text)) return { ...shellTokenLiteral(text.slice(1, -1), 'powershell'), quoted: true };
  return { literal: false, why: '不是单个字符串字面量（变量 / 表达式）' };
}

// ═══════════════════════════════════════════════════════════════════════════
// 7. 去混淆与命令名归一
// ═══════════════════════════════════════════════════════════════════════════

const POWERSHELL_BACKTICK = new Map([
  ['n', '\n'], ['r', '\r'], ['t', '\t'], ['0', '\0'], ['a', '\u0007'],
  ['b', '\b'], ['e', '\u001b'], ['f', '\f'], ['v', '\v'],
]);

/**
 * 去混淆：还原「插进标识符中间也不改变执行语义」的转义（**只用于名字匹配**）。
 *
 *   PowerShell `` Remove-I`tem `` → `Remove-Item`；cmd `de^l` → `del`；POSIX `r\m` → `rm`
 *
 * ⚠️ 刻意偏离真实语义一处：PowerShell 里 `` `t `` 语义是 TAB，本函数一律还原成
 * 「反引号后那个字符本身」。理由：唯一消费者是命令名 / 关键字匹配，
 * 控制字符不可能构成真实命令名，所以把 `` I`tem `` 还原成 `Item` 不误伤真实命令，
 * 却正好封死「把命令名拆开」这条绕过。真实转义语义请用 `decodePowerShellEscapes`。
 */
export function deobfuscateCommandToken(token, lang = 'posix') {
  const text = String(token ?? '');
  const escapeChar = lang === 'powershell' ? '`' : lang === 'cmd' ? '^' : '\\';
  let out = '';
  let index = 0;
  while (index < text.length) {
    const char = text[index];
    if (char !== escapeChar) {
      out += char;
      index += 1;
      continue;
    }
    const next = text[index + 1];
    if (next === undefined) {
      out += char;
      index += 1;
      continue;
    }
    out += next === '\n' ? '' : next; // 续行：词接起来，不留空格
    index += 2;
  }
  return out;
}

/** PowerShell 转义的**真实语义**解码（`` `n `` → 换行 …）。只用于解码证据/正文。 */
export function decodePowerShellEscapes(text) {
  const source = String(text ?? '');
  let out = '';
  let index = 0;
  while (index < source.length) {
    if (source[index] !== '`') {
      out += source[index];
      index += 1;
      continue;
    }
    const next = source[index + 1];
    if (next === undefined) {
      out += '`';
      index += 1;
      continue;
    }
    if (next === '\n') {
      index += 2;
      continue;
    }
    out += POWERSHELL_BACKTICK.get(next) ?? next;
    index += 2;
  }
  return out;
}

/**
 * 整条命令的去混淆副本（**只用于模式匹配，不得再当可执行文本重新切分**）。
 * 引号 / 替换 / 注释区间整段保留：它们内部的转义语义与所在语法相关，统一改写会造出不存在的命令。
 */
export function normalizeShellCommand(text, lang = 'posix') {
  const source = normalizeUnicode(normalizeNewlines(text));
  const effectiveLang = SHELL_LANGS.includes(lang) ? lang : 'posix';
  const { classes } = classifyShellText(source, effectiveLang);
  let out = '';
  let index = 0;
  while (index < source.length) {
    const value = classes[index];
    let end = index + 1;
    while (end < source.length && classes[end] === value) end += 1;
    const piece = source.slice(index, end);
    out += value === LEX.code ? deobfuscateCommandToken(piece, effectiveLang) : piece;
    index = end;
  }
  return out;
}

const COMMAND_SUFFIXES = Object.freeze(['.exe', '.cmd', '.bat']);

/**
 * 命令名归一：剥引号 → 取最后一段路径 → 小写 → 剥 `.exe`/`.cmd`/`.bat`。
 * **不做**转义还原：Windows 路径到处是反斜杠，在这里猜「哪个反斜杠是转义」必然毁掉路径。
 */
export function normalizeCommandName(token) {
  let text = String(token ?? '').trim();
  for (let guard = 0; guard < 3; guard += 1) {
    const quote = text[0];
    if ((quote === '"' || quote === "'" || quote === '`') && text.length >= 2 && text[text.length - 1] === quote) {
      text = text.slice(1, -1).trim();
      continue;
    }
    break;
  }
  // 两种分隔符都要认，且不能依赖当前平台
  const slash = Math.max(text.lastIndexOf('/'), text.lastIndexOf('\\'));
  let name = slash >= 0 ? text.slice(slash + 1) : text;
  if (slash >= 0 && name.length === 0) name = text.slice(0, slash);
  name = name.toLowerCase();
  for (const suffix of COMMAND_SUFFIXES) {
    if (name.endsWith(suffix) && name.length > suffix.length) {
      name = name.slice(0, -suffix.length);
      break;
    }
  }
  return name;
}

/** 命令名归一的组合入口（仅对代码区间去混淆 → 剥词内拼接引号壳 → 归一名）。下游一律用它，不要自己拼两步。 */
export function commandNameOf(token, lang = 'posix') {
  const source = String(token ?? '').trim();
  if (source.length === 0) return '';
  const effectiveLang = SHELL_LANGS.includes(lang) ? lang : 'posix';
  const { classes, regions } = classifyShellText(source, effectiveLang);
  // POSIX 简易 ANSI-C 引号（如 r$''m / $'rm'，无反斜杠转义）：跳过前导 $ 让引号段直接拼接。
  const ansiDollarStarts = new Set();
  if (effectiveLang === 'posix') {
    for (const region of regions) {
      if (region.kind === 'quote' && region.quote === "'" && region.start > 0
          && source[region.start - 1] === '$' && classes[region.start - 1] === LEX.code
          && !source.slice(region.contentStart, region.contentEnd).includes('\\')) {
        ansiDollarStarts.add(region.start - 1);
      }
    }
  }
  let deobfuscated = '';
  let index = 0;
  while (index < source.length) {
    if (ansiDollarStarts.has(index)) {
      index += 1;
      continue;
    }
    const value = classes[index];
    let end = index + 1;
    while (end < source.length && classes[end] === value && !ansiDollarStarts.has(end)) end += 1;
    const piece = source.slice(index, end);
    deobfuscated += value === LEX.code ? deobfuscateCommandToken(piece, effectiveLang) : piece;
    index = end;
  }
  return normalizeCommandName(unquoteToken(deobfuscated, effectiveLang).text);
}

// ═══════════════════════════════════════════════════════════════════════════
// 8. 通用调用点扫描（JS / Python / PowerShell）
// ═══════════════════════════════════════════════════════════════════════════

const NOT_CALL_KEYWORDS = new Set([
  'if', 'for', 'while', 'switch', 'catch', 'function', 'return', 'typeof', 'instanceof',
  'new', 'delete', 'void', 'do', 'else', 'with', 'case', 'when', 'await', 'yield',
]);

function literalVerdict(raw, lang) {
  if (lang === 'python') return pythonLiteral(raw);
  if (lang === 'powershell') return powershellExprLiteral(raw);
  return nodeLiteral(raw);
}

/**
 * 在 `openIndex`（必须指向 `(`）按**顶层逗号**切实参。引号、括号嵌套、模板串都跳过。
 * @returns {{args: string[], end: number} | null} `end` 是配对 `)` 的下标
 */
export function callArgsAt(text, openIndex) {
  const source = String(text ?? '');
  if (source[openIndex] !== '(') return null;
  const args = [];
  let depth = 0;
  let current = '';
  let index = openIndex + 1;
  while (index < source.length) {
    const char = source[index];
    if (char === "'" || char === '"' || char === '`') {
      let end = index + 1;
      while (end < source.length && source[end] !== char) end += source[end] === '\\' ? 2 : 1;
      current += source.slice(index, Math.min(end + 1, source.length));
      index = Math.min(end + 1, source.length);
      continue;
    }
    if (char === '(' || char === '[' || char === '{') depth += 1;
    if (char === ')' || char === ']' || char === '}') {
      if (depth === 0 && char === ')') {
        if (current.trim().length > 0 || args.length > 0) args.push(current.trim());
        return { args, end: index };
      }
      depth -= 1;
    }
    if (char === ',' && depth === 0) {
      args.push(current.trim());
      current = '';
      index += 1;
      continue;
    }
    current += char;
    index += 1;
  }
  return null;
}

/**
 * 实参分档：字面量可以立刻拿去判禁区；动态实参（变量、拼接、f-string、命令替换）
 * 必须 fail-closed 对待，不能默认放行。
 * @returns {{literals: {index: number, text: string, value: string}[], dynamic: {index: number, text: string, why: string}[]}}
 */
export function partitionArgs(args = [], lang = 'node') {
  const literals = [];
  const dynamic = [];
  const list = Array.isArray(args) ? args : [];
  for (let index = 0; index < list.length; index += 1) {
    const raw = String(list[index] ?? '').trim();
    if (raw.length === 0) {
      dynamic.push({ index, text: raw, why: '空实参' });
      continue;
    }
    const verdict = literalVerdict(raw, lang);
    if (verdict.literal === true) literals.push({ index, text: raw, value: verdict.text });
    else dynamic.push({ index, text: raw, why: verdict.why ?? '不是字面量' });
  }
  return { literals, dynamic };
}

/** 调用点左侧的接收者（`fs.rmSync(` 的 `fs`、`fs.promises.rm(` 的 `fs.promises`）。 */
function receiverBefore(text, index) {
  let cursor = index - 1;
  while (cursor >= 0 && /\s/.test(text[cursor])) cursor -= 1;
  if (cursor < 0 || text[cursor] !== '.') return null;
  const end = cursor;
  cursor -= 1;
  while (cursor >= 0 && /[\w$.\]]/.test(text[cursor])) cursor -= 1;
  if (cursor + 1 >= end) return null;
  return text.slice(cursor + 1, end);
}

/**
 * 通用调用点扫描：按名字找 `name(...)` / `receiver.name(...)`，切实参并分档。
 *
 * 匹配在**掩码视图**上进行（字符串与注释里的字样不误命中），实参从原文切出
 * （掩码会把内容抹白，抹白后无法判字面量）。这就是掩码存在的理由。
 * node / python 用 `maskSourceCode`（按各自语言的注释语法），shell 三族用 `maskCode`。
 *
 * @param {string} text
 * @param {Iterable<string>} names 关注的名字（可含 `fs.rmSync` 这类限定名）
 * @param {{lang?: string, argLang?: 'node'|'python'|'powershell', masked?: string, includeDeclarations?: boolean}} [options]
 */
export function scanCallSites(text, names, options = {}) {
  const source = String(text ?? '');
  const wanted = new Set(Array.from(names ?? [], String));
  if (wanted.size === 0 || source.length === 0) return [];
  const lang = SHELL_LANGS.includes(options.lang) ? options.lang : (options.lang === 'python' ? 'python' : 'node');
  const argLang = options.argLang ?? (lang === 'posix' || lang === 'cmd' || lang === 'node' ? 'node' : lang);
  const masked = typeof options.masked === 'string' && options.masked.length === source.length
    ? options.masked
    : (lang === 'python' ? maskSourceCode(source, 'python') : lang === 'node' ? maskSourceCode(source, 'node') : maskCode(source, lang));
  const out = [];
  const pattern = /([A-Za-z_$][\w$]*)\s*\(/g;
  let match = pattern.exec(masked);
  while (match !== null) {
    const name = match[1];
    if (!NOT_CALL_KEYWORDS.has(name)) {
      const receiver = receiverBefore(masked, match.index);
      const qualified = receiver === null ? name : `${receiver}.${name}`;
      const isDeclaration = !options.includeDeclarations
        && /(?:function|def|class)\s+$/.test(masked.slice(Math.max(0, match.index - 12), match.index));
      if (!isDeclaration && (wanted.has(name) || wanted.has(qualified))) {
        const call = callArgsAt(source, match.index + match[0].length - 1);
        if (call !== null) {
          const verdict = partitionArgs(call.args, argLang);
          out.push({
            name, qualified, receiver, index: match.index, line: lineAt(source, match.index),
            args: call.args, literals: verdict.literals, dynamic: verdict.dynamic,
          });
        }
      }
    }
    match = pattern.exec(masked);
  }
  return out;
}

// ═══════════════════════════════════════════════════════════════════════════
// 9. MSYS 盘根翻译（与 policy.mjs 口径一致）
// ═══════════════════════════════════════════════════════════════════════════

/**
 * 是不是 MSYS / Cygwin / WSL 的盘根写法：`/c/…`、`/C`、`/cygdrive/c/…`、`/mnt/c/…`。
 * 单字母首段**就是**盘符根；`/usr`、`/tmp` 这类多字母首段不是。
 */
export function isMsysDrivePath(value) {
  return /^\/(?:cygdrive\/|mnt\/)?[A-Za-z](?:\/|$)/.test(String(value ?? ''));
}

/**
 * MSYS 盘根 → Windows 原生路径：`/c/work/demo` → `C:\work\demo`。
 * 不是盘根写法则返回 `null`（调用方保留原串，绝不擅自改写普通 POSIX 路径）。
 * 口径：盘符大写、分隔符统一 `\`、裸盘根补尾 `\`（`C:` 是「C 盘当前目录」，`C:\` 才是盘根）。
 */
export function msysToWindowsPath(value) {
  const match = /^\/(?:cygdrive\/|mnt\/)?([A-Za-z])(\/.*)?$/.exec(String(value ?? ''));
  if (match === null) return null;
  const drive = `${match[1].toUpperCase()}:`;
  const tail = (match[2] ?? '').replace(/\//g, '\\');
  return tail.length === 0 ? `${drive}\\` : `${drive}${tail}`;
}

/** 分隔符统一成 `/`（只为比较与展示，不用于落盘）。 */
export function normalizePathSeparators(value) {
  return String(value ?? '').replace(/\\/g, '/');
}

// ═══════════════════════════════════════════════════════════════════════════
// 10. Finding 构造与合并
// ═══════════════════════════════════════════════════════════════════════════

function uniqueStrings(values) {
  const out = [];
  const seen = new Set();
  for (const value of Array.isArray(values) ? values : []) {
    const text = String(value ?? '').trim();
    if (text.length === 0 || seen.has(text)) continue;
    seen.add(text);
    out.push(text);
  }
  return out;
}

/**
 * 构造一条 Finding（形状即下游共享契约）：
 * `{ ruleId, severity, category, message, redirectHint, line, targets, dynamic, language, evidence, meta }`
 *
 * - `redirectHint` 是**面向 AI 的安全改道提示**（不是给用户看的代码片段）；
 * - `dynamic: true` 表示目标含变量 / 通配 / 命令替换，下游必须 fail-closed；
 * - `ruleId` 为空即抛错：没有可追溯规则名的 finding 无法验收、无法统计、无法加豁免。
 */
export function createFinding(fields = {}) {
  const ruleId = typeof fields.ruleId === 'string' ? fields.ruleId.trim() : '';
  if (ruleId.length === 0) throw new TypeError('createFinding: ruleId 必须是非空字符串');
  return Object.freeze({
    ruleId,
    severity: FINDING_SEVERITIES.includes(fields.severity) ? fields.severity : 'medium',
    category: FINDING_CATEGORIES.includes(fields.category) ? fields.category : 'other',
    message: typeof fields.message === 'string' ? fields.message : '',
    redirectHint: typeof fields.redirectHint === 'string' ? fields.redirectHint : '',
    line: Number.isFinite(fields.line) && fields.line > 0 ? Math.trunc(fields.line) : 1,
    targets: Object.freeze(uniqueStrings(fields.targets)),
    dynamic: fields.dynamic === true,
    language: typeof fields.language === 'string' && fields.language.length > 0 ? fields.language : null,
    evidence: typeof fields.evidence === 'string' ? fields.evidence : '',
    meta: fields.meta === undefined ? null : fields.meta,
  });
}

/**
 * 合并 Finding：同规则 + 同行 + 同目标视为同一条；按「行号升序、严重度降序」稳定排序，
 * 保证裁决输出可复现（便于测试对比与审计）。
 */
export function mergeFindings(findings = []) {
  const seen = new Set();
  const out = [];
  for (const finding of Array.isArray(findings) ? findings : []) {
    if (finding === null || typeof finding !== 'object') continue;
    const key = [finding.ruleId, finding.line, (finding.targets ?? []).join('\u0000'), finding.dynamic ? '1' : '0'].join('\u0001');
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(finding);
  }
  return out.sort((a, b) => (a.line - b.line) || (FINDING_SEVERITY_RANK[b.severity] - FINDING_SEVERITY_RANK[a.severity]));
}
