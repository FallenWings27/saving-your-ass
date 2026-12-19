// src/core/scan/index.mjs — 静态扫描的统一装配入口（纯函数、零第三方依赖）。
//
// 这一层只做四件事，不做第五件：
//   1. **汇总** 7 个子模块的 Finding（`common` 只提供词法原语，不产出 Finding）；
//   2. **递归**：把 heredoc 正文、解释器内联体、`$( … )`、Node `child_process` 字面量命令、
//      Python `subprocess` 字面量命令，按**真实目标语言**重新喂回本入口（受 `MAX_INLINE_DEPTH` 约束）；
//   3. **预算**：字符数（`MAX_SCAN_CHARS`）与耗时（`MAX_SCAN_MS`）双闸。超预算不是「扫完了」，
//      而是「没扫完」——必须 `overBudget: true` 并补一条 fail-closed 高危 Finding，
//      绝不静默放行（静默放行等于把预算当成逃生门）；
//   4. **摘要**：给下游 `evaluate.mjs` 一个可直接消费的结构（`maxSeverity` / `scriptPaths` /
//      `processTargets` / `stats` 等），让它不必自己再扫一遍、也不必知道 7 个模块怎么拼。
//
// 本文件**不新增任何风险规则**：所有判定都来自 7 个子模块。这里若复制一条「差不多的」规则，
// 单一事实源当场破裂——同一个风险会被两个模块以两种口径各报一次，`evaluate.mjs` 的去重也会失效。

// ── 汇总：7 个子模块的公开面 ────────────────────────────────────────────────────
export * from './common.mjs';
export * from './shell-split.mjs';
export * from './shell-commands.mjs';
export * from './lang-node.mjs';
export * from './lang-python.mjs';
export * from './credentials.mjs';
export * from './process-remote.mjs';
export { scanR5Bypass } from './shell-r5-bypass.mjs';

import {
  FINDING_SEVERITIES,
  SHELL_LANGS,
  createFinding,
  mergeFindings,
  normalizeNewlines,
  normalizeUnicode,
} from './common.mjs';

import {
  extractHeredocs,
  extractNestedCommands,
} from './shell-split.mjs';

import { scanShellCommands, scanShellCommandsAllLangs } from './shell-commands.mjs';

import { extractNodeChildCommands, scanNodeSource } from './lang-node.mjs';

import {
  looksLikePython,
  scanPythonCalls,
  scanPythonText,
} from './lang-python.mjs';

import { scanCredentialText } from './credentials.mjs';

import { extractProcessTargets, scanProcessRemote } from './process-remote.mjs';
import { scanR5Bypass } from './shell-r5-bypass.mjs';
import { scanShellEvasion } from './shell-evasion.mjs';

/** 内联正文由外层 finding 携带、需要按真实语言递归的规则（两层共用同一份闭集）。 */
const INLINE_BODY_RULE_IDS = Object.freeze(['interpreter-inline-code', 'shell-nested-exec']);

// ═══════════════════════════════════════════════════════════════════════════
// 0. 预算与上限
// ═══════════════════════════════════════════════════════════════════════════

/**
 * 单次扫描的字符预算（256 KiB）。
 *
 * 取值理由：正常 AI 工具调用的命令 / 脚本文本远小于此（`tools/pre-execute` 的实参是单条命令或
 * 一份小脚本）；而一次能塞进 256 KiB 的文本，其静态分析耗时已经会影响交互延迟。
 * 超限时**不截断分析**（截断等于给攻击者一个「把危险命令放在 256 KiB 之后」的洞），
 * 而是整段标记 `overBudget` 并补一条 fail-closed 高危 Finding。
 */
export const MAX_SCAN_CHARS = 256 * 1024;

/**
 * 单次扫描的耗时预算（毫秒）。
 *
 * 之所以要有它：某些输入（大量嵌套、超长单行）会让逐层递归的代价非线性上升，
 * 单靠字符数在**构造过的**输入前不够用。到点即停、如实标记 `overBudget`。
 */
export const MAX_SCAN_MS = 2000;

/**
 * 内联脚本递归深度上限。
 *
 * `node -e` 里 `child_process.execSync('python -c "…"')` 可以套很多层。
 * 每层都要重新扫描一遍全文，代价按层数线性上涨；超过上限即补一条 fail-closed 高危 Finding。
 */
export const MAX_INLINE_DEPTH = 8;

/** `MAX_SCAN_CHARS` / `MAX_SCAN_MS` / `MAX_INLINE_DEPTH` 三者超限时的统一规则 id。 */
export const BUDGET_RULE_IDS = Object.freeze({
  chars: 'scan-budget-chars',
  time: 'scan-budget-time',
  depth: 'scan-budget-depth',
});

/** 文件后缀 → 语言标签（`.mjs` 与 `.js` 都是 `node`，因为扫描器只关心语义族）。 */
export const SCRIPT_EXTENSION_LANGS = Object.freeze({
  '.js': 'node', '.mjs': 'node', '.cjs': 'node', '.jsx': 'node', '.ts': 'node', '.mts': 'node', '.cts': 'node', '.tsx': 'node',
  '.py': 'python', '.pyw': 'python', '.pyi': 'python',
  '.ps1': 'powershell', '.psm1': 'powershell', '.psd1': 'powershell',
  '.sh': 'posix', '.bash': 'posix', '.zsh': 'posix', '.ksh': 'posix', '.dash': 'posix', '.ash': 'posix',
  '.bat': 'cmd', '.cmd': 'cmd',
});

/**
 * 脚本路径 → 语言（不认识的后缀返回 `null`，由调用方决定怎么处置）。
 *
 * 只做纯字符串判断：不碰文件系统、不认平台。这样它既能判「远端机器上的 `.sh`」，
 * 也能在**文件还不存在**时判「即将写入的 `.ps1`」——两步文件中介重读正是靠这个。
 *
 * @param {string} filePath
 * @returns {'node'|'python'|'powershell'|'posix'|'cmd'|null}
 */
export function languageOfScriptPath(filePath) {
  const value = String(filePath ?? '').trim().replace(/["']/g, '');
  if (value.length === 0) return null;
  // 取最后一个路径段的最后一个点之后（避免 `a.b/c` 这种目录里带点的误判）
  const segment = value.slice(Math.max(value.lastIndexOf('/'), value.lastIndexOf('\\')) + 1);
  const dot = segment.lastIndexOf('.');
  if (dot <= 0) return null;
  return SCRIPT_EXTENSION_LANGS[segment.slice(dot).toLowerCase()] ?? null;
}

// ═══════════════════════════════════════════════════════════════════════════
// 1. 预算闸
// ═══════════════════════════════════════════════════════════════════════════

/** 扫描时钟（可注入：单测要能证明超时真的会触发，而不是等真实 2 秒）。 */
function createClock(options) {
  const now = typeof options.now === 'function' ? options.now : Date.now;
  return { now, startedAt: now() };
}

function budgetFinding(ruleId, message, redirectHint, line, meta) {
  return createFinding({
    ruleId,
    severity: 'critical',
    category: 'obfuscation',
    message,
    redirectHint,
    line: Number.isFinite(line) && line > 0 ? line : 1,
    dynamic: true,
    language: null,
    evidence: '',
    meta,
  });
}

/** 字符预算判定：超限即返回一条 fail-closed Finding（调用方负责把它并进结果）。 */
function charBudgetFinding(length, depth) {
  if (length <= MAX_SCAN_CHARS) return null;
  return budgetFinding(
    BUDGET_RULE_IDS.chars,
    `待扫文本 ${length} 字符超过单次扫描预算 ${MAX_SCAN_CHARS}：**没有做完整分析**，按不可核实处理`,
    '把命令 / 脚本拆成多次调用，或落成工作区文件后分块审阅；不要指望闸门替你读完一个超大载荷。',
    1,
    { length, limit: MAX_SCAN_CHARS, depth }
  );
}

/**
 * 耗时预算判定。
 *
 * 注意它**不抛出**：抛出去会让调用方拿到异常而不是 `overBudget` 结果，
 * 异常路径上没人记得补 fail-closed Finding——那正好是最危险的「静默放行」。
 */
function timeBudgetFinding(clock, depth) {
  const elapsed = clock.now() - clock.startedAt;
  if (elapsed <= MAX_SCAN_MS) return null;
  return budgetFinding(
    BUDGET_RULE_IDS.time,
    `静态扫描耗时 ${elapsed}ms 超过预算 ${MAX_SCAN_MS}ms：**没有做完整分析**，按不可核实处理`,
    '这类输入通常是刻意构造的深嵌套；先定位来源，再分批审阅，不要直接放行。',
    1,
    { elapsed, limit: MAX_SCAN_MS, depth }
  );
}

function depthBudgetFinding(depth, limit) {
  return budgetFinding(
    BUDGET_RULE_IDS.depth,
    `内联脚本递归深度 ${depth} 超过上限 ${limit}：更深的执行体未做静态分析，按不可核实处理`,
    '不要在一条命令里层层嵌套解释器（`node -e "… python -c \\"…\\""`）；把每一层落成可审阅的文件。',
    1,
    { depth, limit }
  );
}

// ═══════════════════════════════════════════════════════════════════════════
// 2. 语言判定与路由
// ═══════════════════════════════════════════════════════════════════════════

/** 扫描器认识的语言族（与 `SCRIPT_LANGS` 同集合，但显式列出便于穷举）。 */
const SCANNABLE_LANGS = new Set(['node', 'python', 'powershell', 'posix', 'cmd']);

/**
 * 猜一段**没有明确语言标签**的文本该按哪种语言扫。
 *
 * 顺序有讲究：先认 shebang 与确定的源码特征，最后才退回 shell。退回顺序刻意保守——
 * 认不出来时按 POSIX shell 扫（它最通用），同时由 `scanShellCommandsAllLangs` 兜住
 * 「其实这是 PowerShell / cmd」的情况。
 */
function guessLanguage(text, hint) {
  if (SCANNABLE_LANGS.has(hint)) return hint;
  const source = String(text ?? '');
  const shebang = /^#!\s*\S*?\b(node|bun|deno|python[0-9.]*|pwsh|powershell|bash|zsh|sh|dash|ksh)\b/.exec(source);
  if (shebang !== null) {
    const name = shebang[1].toLowerCase();
    if (['node', 'bun', 'deno'].includes(name)) return 'node';
    if (name.startsWith('python')) return 'python';
    if (name === 'pwsh' || name === 'powershell') return 'powershell';
    return 'posix';
  }
  // heredoc 语法是 **shell 独有**的：出现 heredoc 就说明这段文本是一条 shell 命令
  // （`python - <<'PY' … import shutil … PY` 整段里虽有 Python 语句，但它是「shell 命令 + 正文」）。
  // 若在此处判成 python，语言模块会把整段连同 heredoc 外壳当源码再扫一遍，
  // 正文被扫两次、行号还错位一层。这条判据不猜形态，只问一个确定的事实。
  if (extractHeredocs(source, 'posix').length > 0) return 'posix';
  if (looksLikePython(source)) return 'python';
  return 'posix';
}

/** 按语言路由到对应扫描器（`node` / `python` 走语言模块，其余走 shell 模块）。 */
function scanByLanguage(text, lang, options) {
  if (text.trim().length === 0) return [];
  if (lang === 'node') return scanNodeSource(text, { lang: 'node' });
  if (lang === 'python') return scanPythonText(text, { language: 'python' });
  if (SCANNABLE_LANGS.has(lang)) return scanShellCommands(text, { ...options, lang });
  // 认不出的语言：三族 shell 各扫一遍（fail-closed），不去猜
  return scanShellCommandsAllLangs(text, options);
}

// ═══════════════════════════════════════════════════════════════════════════
// 3. 递归展开内联执行体
// ═══════════════════════════════════════════════════════════════════════════

/**
 * Python 源码里**可静态确定**的子进程命令（供递归进 shell 扫描）。
 *
 * `lang-python.mjs` 已把字面量命令切好放在 `meta.commands`（每项带 `text` / `line` / `command`）。
 * 这里只取文本，不重新解析——重新解析等于在装配层复制一份子进程解析逻辑。
 * 动态命令（`subprocess.run(cmd, shell=True)` 里 `cmd` 是变量）**不在这里返回**：
 * 它已由 `python-subprocess` 的 `dynamic: true` 兜底，装配层不该假装能看见它。
 *
 * @param {string} text
 * @returns {string[]}
 */
function pythonChildCommands(text) {
  const out = [];
  for (const record of scanPythonCalls(text)) {
    if (record.kind !== 'exec' || record.dynamic) continue;
    const commands = record.meta?.commands;
    if (!Array.isArray(commands)) continue;
    for (const statement of commands) {
      if (typeof statement?.text === 'string' && statement.text.length > 0) out.push(statement.text);
    }
  }
  return out;
}

/**
 * 子进程字面量命令抽取的**单一事实源**（供 `tools/pre-execute` 等下游装配层使用）。
 *
 * 只做路由、绝不复制扫描器逻辑：
 *   · `node`   → 复用 `lang-node.mjs` 的 `extractNodeChildCommands`（记录形，取其中的 `command` 字符串）；
 *   · `python` → 复用本文件的 `pythonChildCommands`（它本身已消费 `lang-python.mjs` 的 `scanPythonCalls`）；
 *   · 其它语言（含空 / 非字符串输入）→ 空数组。
 *
 * 返回值统一为**命令字符串数组**：下游关心的只是「这条源码静态能确定的子进程命令有哪些」，
 * 行号 / 方法名等细节仍由各自子模块的原始产出承载，装配层不在这里重建第二份口径。
 * 动态命令（变量拼接等）一律不返回——已由各语言模块的 `dynamic: true` 兜底，
 * 假装能看见它们的命令串反而会给下游制造「已核实」的假象。
 *
 * @param {string} text 源码文本
 * @param {string} lang 语言族（'node' | 'python'，其余返回 []）
 * @returns {string[]}
 */
export function extractChildShellCommands(text, lang) {
  if (lang === 'node') {
    return typeof text === 'string'
      ? extractNodeChildCommands(text).map((record) => record.command).filter((command) => typeof command === 'string' && command.length > 0)
      : [];
  }
  if (lang === 'python') {
    return typeof text === 'string' ? pythonChildCommands(text) : [];
  }
  return [];
}

/**
 * 从一次 shell 扫描结果里抽出「还需要按目标语言再扫一遍」的内联执行体。
 *
 * 四个来源，全部来自子模块的既有产出（本文件不自己解析文本）：
 *   · `extractHeredocs`        —— `python - <<'PY' … PY`，带 `lang` + `mode`
 *   · `extractNestedCommands`  —— `$( … )` / 反引号
 *   · `interpreter-inline-code` 的 `meta.inlineBody` + `meta.inlineLang`
 *   · `extractNodeChildCommands` / `extractPythonChildCommands`（由调用方按语言补）
 *
 * @returns {{ text: string, lang: string|null, line: number, via: string }[]}
 */
function inlineBodiesOfShell(text, lang, findings) {
  const out = [];
  // ① ② 只在 shell 族执行：JS 模板反引号与 Python 源码不是 POSIX shell 词法，
  //    对 `node` / `python` 抽 heredoc 或命令替换会把源码按 shell 拆碎，破坏同文件
  //    mkdtempSync 沙盒溯源。`SHELL_LANGS` 只含 posix/powershell/cmd，**绝不**使用
  //    含 node/python 的 `SCANNABLE_LANGS`。
  if (SHELL_LANGS.includes(lang)) {
    // ① heredoc：`mode === 'data'` 是纯数据（`cat > f <<'EOF'`），不是代码，不得递归
    for (const heredoc of extractHeredocs(text, lang === 'cmd' || lang === 'powershell' ? lang : 'posix')) {
      if (heredoc.mode === 'data') continue;
      out.push({
        text: heredoc.body,
        lang: heredoc.lang === 'data' ? null : heredoc.lang,
        line: heredoc.startLine,
        via: `heredoc:${heredoc.program ?? 'unknown'}`,
      });
    }
    // ② 命令替换：按同族 shell 再扫（`$(rm -rf /x)` 的类型由外层决定）
    for (const nested of extractNestedCommands(text, lang)) {
      out.push({ text: nested.text, lang, line: nested.line, via: nested.kind });
    }
  }
  // ③ 解释器内联体：`node -e '…'` / `python -c '…'` / `bash -c '…'`
  for (const finding of findings) {
    if (!INLINE_BODY_RULE_IDS.includes(finding.ruleId)) continue;
    const meta = finding.meta ?? {};
    if (typeof meta.inlineBody !== 'string' || meta.inlineBody.length === 0) continue;
    out.push({
      text: meta.inlineBody,
      lang: typeof meta.inlineLang === 'string' ? meta.inlineLang : null,
      line: finding.line,
      via: finding.ruleId === 'shell-nested-exec' ? 'shell-nested' : 'interpreter-inline',
    });
  }
  return out;
}

/**
 * 内联正文一旦扫出风险，外层的 `interpreter-inline-code` 就不再只是「审计痕迹」。
 *
 * 字面量内联正文本身可审，所以 `shell-commands.mjs` 只给它 `low`；但它是在**没有脚本文件可重读、
 * 没有落盘痕迹**的一行流里跑的，正文里任何一条风险都不该被这层「可审」稀释。口径：
 *
 *   · 正文扫出**任何** finding ⇒ 抬到 `high`（硬红线档）；正文自己更高等级的 finding 照旧各自生效；
 *   · 正文一条 finding 都没有 ⇒ 维持 `low`（这才是「正文无风险即放行」的那一类）。
 *
 * **只抬不降**：这条路径不会压低正文任何 finding 的等级，也不会改变它们的 ruleId。归属按
 * `meta.inlineBody` 与这段正文**逐字相同**匹配，不做模糊归属（同层可能有多条内联调用）。
 *
 * **必须遍历整个数组，命中一条后不得提前 `return`**：同一条命令行上可以出现多条
 * `node -e "同一段危险正文"`（含 `visits` 去重跳过的第二段），早退等于只抬第一条，
 * 后面那些「可审的低等级审计痕迹」会留在 `low` 里被下游当成放行依据。
 *
 * @param {object[]} findings 当前深度的 finding 列表（就地替换元素，绝不修改冻结对象本身）
 * @param {string} bodyText 刚递归扫完的内联正文
 */
function escalateInlineBodyRisk(findings, bodyText) {
  const rankOf = (severity) => FINDING_SEVERITIES.indexOf(severity);
  for (let index = 0; index < findings.length; index += 1) {
    const finding = findings[index];
    if (!INLINE_BODY_RULE_IDS.includes(finding.ruleId) || finding.dynamic === true) continue;
    if (finding.meta?.inlineBody !== bodyText) continue;
    // 已经到 high 及以上：**继续看下一条**，不是结束整个循环
    if (rankOf(finding.severity) >= rankOf('high')) continue;
    findings[index] = Object.freeze({
      ...finding,
      severity: 'high',
      meta: Object.freeze({ ...finding.meta, inlineBodyRisk: true }),
    });
  }
}

// ═══════════════════════════════════════════════════════════════════════════
// 3.5 临时沙盒降级的外层失效条件
// ═══════════════════════════════════════════════════════════════════════════

/**
 * 外层是否**覆写**了 `TMPDIR` / `TEMP` / `TMP`（大小写不敏感）。
 *
 * 这条判定的存在理由：有的 finding 之所以只报 `low`，前提是「删的东西落在系统临时目录里，
 * 与工作区无关，且进程本来就有权删自己刚建的临时件」。这个前提**完全由环境变量决定**——
 * 外层一句 `TMPDIR=C:\Windows\System32 node -e "…"` 就能把「临时目录」指到系统目录，
 * 于是「只动临时件」的假设当场失效，降级必须撤销。
 *
 * 命中口径（刻意只认**赋值**，不认读取）：
 *   · POSIX           `TMPDIR=/x cmd` / `export TMPDIR=/x` / `env -i TMPDIR=/x cmd` / `FOO=1 TMPDIR=/x cmd`
 *   · cmd             `set TEMP=C:\x` / `set "TEMP=C:\x"`
 *   · PowerShell      `$env:TMP = 'C:\x'`（`$` 不在禁前导集里，故与上一条共用同一条正则）
 *   · 源码内覆写       `process.env.TMPDIR = …` / `os.environ['TMPDIR'] = …`
 * 不命中/刻意不收：
 *   · `echo $TEMP` / `$env:TMP`（读，不是覆写）；
 *   · `$env:TMP -eq 'x'` / `TMP == x`（比较，`(?!=)` 排除）；
 *   · `const temp = 1` / `let tmp = []`（声明，不是环境变量——否则 JS/Python 里满屏的
 *     局部变量 `temp` 会把降级全部打掉，那是把一条安全规则做成噪声）；
 *   · `setx TEMP C:\x`（setx 只影响**新**进程，本趟命令仍用旧值，不构成本趟的覆写）。
 *
 * 判定方向刻意保守（宁可多判覆写）：漏判 = 降级被绕过（P0），误判 = 多抬一档（可审噪声）。
 */
const TMP_ENV_ASSIGN = /(?<![A-Za-z0-9_$-])(TMPDIR|TEMP|TMP)[ \t]*=(?!=)/gi;
/** 赋值左侧若是这些声明关键字，说明那是源码局部变量，不是环境变量覆写。 */
const DECLARATION_BEFORE = /(?:\b(?:const|let|var|local|static|final|global|this|self|function)\b)[\s(]*$/;

function hasTmpEnvOverride(text) {
  const source = String(text ?? '');
  if (source.length === 0) return false;
  for (const match of source.matchAll(TMP_ENV_ASSIGN)) {
    const index = match.index ?? 0;
    const before = source.slice(Math.max(0, index - 32), index);
    if (DECLARATION_BEFORE.test(before)) continue;
    return true;
  }
  return false;
}

/**
 * 把「靠临时沙盒降级」的 finding 全部打回 `high` + `dynamic: true`。
 *
 * 只对显式带 `meta.tempSandbox === true` 的 finding 动手：那是子模块（`lang-node` 的临时目录
 * 删除类）主动声明「我之所以低，是因为目标就是临时目录」。声明没了前提，降级就没了依据。
 * 保留原 `meta` 并追加 `tempSandboxInvalidated: true`，让下游能看出「这条是被外层篡改打回的」，
 * 而不是「子模块自己就觉得它 high」。
 *
 * **只抬不降**：已经是 high / critical 的不会被压低（降级同样是伪造证据）。
 *
 * @param {object[]} findings 当前深度的 finding 列表（就地替换元素，绝不修改冻结对象本身）
 */
function invalidateTempSandbox(findings) {
  const highRank = FINDING_SEVERITIES.indexOf('high');
  for (let index = 0; index < findings.length; index += 1) {
    const finding = findings[index];
    if (finding?.meta?.tempSandbox !== true) continue;
    const keepSeverity = FINDING_SEVERITIES.indexOf(finding.severity) >= highRank;
    findings[index] = Object.freeze({
      ...finding,
      severity: keepSeverity ? finding.severity : 'high',
      dynamic: true,
      meta: Object.freeze({ ...finding.meta, tempSandboxInvalidated: true }),
    });
  }
}

/**
 * 在 `depth + 1` 的层级上跑一段递归，结束后把 depth 还原。
 *
 * 用共享可变 state + 进出配对，而不是复制 state：复制的代价是**子层对
 * `overBudget` / `truncated` 的写入全部丢失**（详见 `scanRecursive` 的说明）。
 */
function withDepth(state, run) {
  state.depth += 1;
  try {
    run();
  } finally {
    state.depth -= 1;
  }
}

/**
 * 递归扫描一段文本，并汇总全部 Finding。
 *
 * @param {string} text
 * @param {object} state 递归共享状态（`depth` / `clock` / `visits` / `tmpEnvOverridden` /
 *   `overBudget` / `truncated`）。
 *   **必须是同一个可变对象**：用 `{ ...state }` 传副本会让子层把 `overBudget` 写在副本上，
 *   顶层永远读到 `false`——预算已被击穿却报告「一切正常」，正是本模块明令禁止的静默放行。
 *   同理，`tmpEnvOverridden` 也必须靠共享对象向下传播：外层覆写 `TMPDIR` 后，**更深几层**的
 *   内联正文同样处在被篡改的临时目录语义里，副本传播会让深层降级重新「合法」。
 * @returns {object[]}
 */
function scanRecursive(text, langHint, state, options) {
  const source = String(text ?? '');
  if (source.trim().length === 0) return [];

  // 字符预算：超限 → 整段不扫，只留一条 fail-closed Finding
  const overChars = charBudgetFinding(source.length, state.depth);
  if (overChars !== null) {
    state.overBudget = true;
    return [overChars];
  }
  // 耗时预算：已经到点就别再展开下一层
  const overTime = timeBudgetFinding(state.clock, state.depth);
  if (overTime !== null) {
    state.overBudget = true;
    return [overTime];
  }

  // 外层覆写临时目录环境变量 ⇒ 本层与全部更深层的「临时沙盒降级」前提失效。
  // 放在任何递归之前：同一层里靠前的内联正文也处在被篡改的语义下，不是「先扫先安全」。
  if (state.tmpEnvOverridden !== true && hasTmpEnvOverride(source)) state.tmpEnvOverridden = true;

  const lang = guessLanguage(source, langHint);
  const findings = [];
  findings.push(...scanByLanguage(source, lang, options));
  // R-5 前四类绕过（.NET/CIM、全限定名与间接调用、搬走建链、wsl/perl 跨解释器）：
  // 纯扫描子模块，只往 findings 里加发现；判档仍由 evaluate 的 policy 通道完成。
  findings.push(...scanR5Bypass(source, lang, { existing: findings, cwd: options.cwd }));
  // 命令名混淆 / 写入旁路 / 包装器与其它解释器里的嵌套正文（严重度仍走 classifyTarget / 递归通道）。
  findings.push(...scanShellEvasion(source, lang));
  // 凭据扫描独立于语言族：读凭据 / 外发 / 云同步泄漏在哪一族 shell 里都可能发生
  findings.push(...scanCredentialText(source, { lang: SCANNABLE_LANGS.has(lang) ? lang : 'posix' }));
  // 进程 / 电源 / 计划任务 / 远端：只对 shell 族有意义（node/python 源码由各自模块处理）
  if (lang !== 'node' && lang !== 'python') {
    findings.push(...scanProcessRemote(source, { lang }));
  }

  // 子进程字面量命令：Node / Python 源码里 `execSync('rm -rf /')` 这类要按 shell 再扫一遍
  if (lang === 'node') {
    for (const child of extractNodeChildCommands(source)) {
      withDepth(state, () => findings.push(...scanRecursive(child.command, 'posix', state, options)));
    }
  }
  if (lang === 'python') {
    for (const child of pythonChildCommands(source)) {
      withDepth(state, () => findings.push(...scanRecursive(child, 'posix', state, options)));
    }
  }

  // 内联执行体：按**真实目标语言**递归（heredoc 的 python / node / pwsh 各有各的规则）
  for (const body of inlineBodiesOfShell(source, lang, findings)) {
    if (state.depth + 1 > MAX_INLINE_DEPTH) {
      state.overBudget = true;
      findings.push(depthBudgetFinding(state.depth + 1, MAX_INLINE_DEPTH));
      continue;
    }
    // `visits` 防同一段正文被反复展开（成环时深度上限之外的第二道闸）。
    // 键必须是**完整**语言 + 完整正文：曾经截断成 `text.slice(0, 64)`（并附带长度），
    // 于是一段 `/* …padding… */<危险尾巴>` 只要把前 64 字符对齐、总长对齐，第二段正文就
    // 命中同一个键被整个跳过——递归扫描根本没跑，它的风险也没人看过（P0 绕过）。
    // 值 = 该正文上次递归**是否检出风险**：去重跳过的只是「重复扫描」，不是「重复的风险」，
    // 所以跳过时仍要把本层所有匹配的外层 `interpreter-inline-code` 抬档，绝不因去重而漏抬。
    const key = `${body.lang ?? '?'}\u0000${body.text}`;
    if (state.visits.has(key)) {
      if (state.visits.get(key) === true) escalateInlineBodyRisk(findings, body.text);
      continue;
    }
    // 先占位（false）再递归：正文自己引用自己时，第二次进来看到的是「已访问、暂未见风险」，
    // 不会无限展开，也不会在占位前把同一段正文扫两遍。
    state.visits.set(key, false);
    let bodyFindings = [];
    withDepth(state, () => { bodyFindings = scanRecursive(body.text, body.lang, state, options); });
    const bodyHasRisk = bodyFindings.length > 0;
    state.visits.set(key, bodyHasRisk);
    // 正文扫出风险 ⇒ 外层那条「审计痕迹」抬到硬红线档（正文自己的等级照旧生效，只抬不降）
    if (bodyHasRisk) escalateInlineBodyRisk(findings, body.text);
    findings.push(...bodyFindings);
  }

  // 外层篡改过临时目录环境变量 ⇒ 本层收到的每一条「临时沙盒内删除」降级都必须撤回。
  // 放在出口处：本层自己的 finding 与全部递归回来的 finding 都在 `findings` 里了，一次结清。
  if (state.tmpEnvOverridden === true) invalidateTempSandbox(findings);

  return findings;
}

// ═══════════════════════════════════════════════════════════════════════════
// 4. 摘要构造
// ═══════════════════════════════════════════════════════════════════════════

/** `scriptPaths`：两步文件中介的重读列表（`interpreter-script-file` 的静态路径）。 */
function scriptPathsOf(findings) {
  const out = [];
  for (const finding of findings) {
    if (finding.ruleId !== 'interpreter-script-file') continue;
    const meta = finding.meta ?? {};
    if (typeof meta.scriptPath !== 'string' || meta.scriptPath.length === 0) continue;
    if (!out.some((item) => item.path === meta.scriptPath)) {
      out.push({ path: meta.scriptPath, line: finding.line, interpreter: meta.interpreter ?? null, lang: languageOfScriptPath(meta.scriptPath) });
    }
  }
  return out;
}

/** `processTargets`：只收**本地作用域**的目标（远端目标绝不能被本地进程表回答）。 */
function processTargetsOf(findings) {
  const out = [];
  for (const finding of findings) {
    const meta = finding.meta;
    if (meta === null || typeof meta !== 'object') continue;
    if (meta.scope !== 'local') continue;
    const target = meta.processTarget;
    if (target === null || typeof target !== 'object') continue;
    out.push({ line: finding.line, command: meta.command ?? null, ...target });
  }
  return out;
}

/** 严重度排序：`maxSeverity` 只从 `common.mjs` 的顺序表取，不另建一份。 */
function maxSeverityOf(findings) {
  let worst = null;
  for (const finding of findings) {
    const rank = FINDING_SEVERITIES.indexOf(finding.severity);
    if (rank < 0) continue;
    if (worst === null || rank > FINDING_SEVERITIES.indexOf(worst)) worst = finding.severity;
  }
  return worst;
}

/** 统计口径：下游面板与审计报告共用这一份，避免各算各的。 */
function statsOf(findings, extra) {
  const bySeverity = {};
  const byCategory = {};
  const byRule = {};
  for (const finding of findings) {
    bySeverity[finding.severity] = (bySeverity[finding.severity] ?? 0) + 1;
    byCategory[finding.category] = (byCategory[finding.category] ?? 0) + 1;
    byRule[finding.ruleId] = (byRule[finding.ruleId] ?? 0) + 1;
  }
  return {
    findings: findings.length,
    bySeverity,
    byCategory,
    byRule,
    dynamic: findings.filter((finding) => finding.dynamic).length,
    ...extra,
  };
}

/**
 * 组装最终摘要。
 *
 * 字段即下游契约，**不要随手加**：`evaluate.mjs` 会按这些字段做裁决，
 * 新字段要么被它消费，要么就是在制造没人读的死数据。
 */
function buildSummary(findings, state, language, extra) {
  const merged = mergeFindings(findings);
  const scriptPaths = scriptPathsOf(merged);
  const processTargets = processTargetsOf(merged);
  return Object.freeze({
    findings: merged,
    language,
    overBudget: state.overBudget,
    truncated: state.truncated,
    maxSeverity: maxSeverityOf(merged),
    scriptPaths: Object.freeze(scriptPaths),
    processTargets: Object.freeze(processTargets),
    dynamicCount: merged.filter((finding) => finding.dynamic).length,
    stats: Object.freeze(statsOf(merged, {
      chars: extra.chars ?? 0,
      maxChars: MAX_SCAN_CHARS,
      maxMs: MAX_SCAN_MS,
      maxInlineDepth: MAX_INLINE_DEPTH,
      depth: state.depth,
      elapsedMs: extra.elapsedMs ?? 0,
    })),
  });
}

// ═══════════════════════════════════════════════════════════════════════════
// 5. 公开入口
// ═══════════════════════════════════════════════════════════════════════════

/**
 * 扫描一段**可能包含任何内容**的文本（命令、脚本正文、工具参数）。
 *
 * 与 `scanCommand` 的差别只有一个：`scanText` 按内容猜语言（shebang / 源码特征 / 缺省 posix），
 * `scanCommand` 明确按「这是要交给 shell 执行的命令行」处理。两者共享全部预算与递归逻辑。
 *
 * @param {string} text
 * @param {{lang?: string, now?: () => number, maxChars?: number}} [options]
 *   `now` 是**测试注入点**：单测用它证明耗时预算真的会触发，而不必等真实时间。
 * @returns {{findings: object[], language: string, overBudget: boolean, truncated: boolean,
 *   maxSeverity: string|null, scriptPaths: object[], processTargets: object[], dynamicCount: number,
 *   stats: object}}
 */
export function scanText(text, options = {}) {
  const source = normalizeNewlines(normalizeUnicode(String(text ?? '')));
  const clock = createClock(options);
  const state = { depth: 0, clock, visits: new Map(), tmpEnvOverridden: false, overBudget: false, truncated: false };
  const language = guessLanguage(source, options.lang);
  const findings = scanRecursive(source, language, state, options);
  return buildSummary(findings, state, language, {
    chars: source.length,
    elapsedMs: clock.now() - clock.startedAt,
  });
}

/**
 * 扫描一条**要交给 shell 执行**的命令行。
 *
 * 按 shell 族处理（`posix` / `powershell` / `cmd`），因此启用 heredoc 与命令替换的递归，
 * 并额外把 `scanShellCommandsAllLangs` 作为「语言族不确定」时的兜底。
 *
 * @param {string} command
 * @param {{lang?: 'posix'|'powershell'|'cmd', now?: () => number}} [options]
 * @returns {ReturnType<typeof scanText>}
 */
export function scanCommand(command, options = {}) {
  const lang = ['posix', 'powershell', 'cmd'].includes(options.lang) ? options.lang : 'posix';
  return scanText(command, { ...options, lang });
}
