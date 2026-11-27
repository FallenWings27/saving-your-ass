// src/core/script-closure.mjs — 两步文件中介与脚本闭包读取（fail-closed，零第三方运行依赖）。
// 从 evaluate.mjs 拆出的纯读取层：只做本地脚本路径识别、逐行 cwd 推导、三重预算约束下的闭包 BFS 读取与扫描汇总；
// 不产出四态裁决、不放宽任何预算。依赖严格向下：node:* / scan/index.mjs / policy.mjs / fs-guard.mjs。

import { readFileSync, statSync } from "node:fs";
import { posix, win32 } from "node:path";

import {
  SHELL_LANGS, extractChildShellCommands, languageOfScriptPath, lineNumberAt, lineStartsOf, maskSourceCode,
  scanText, shellWordsOf, splitStatements,
} from "./scan/index.mjs";
import { isDriveRelativePath } from "./policy.mjs";
import { resolveToolTarget } from "./fs-guard.mjs";

// ── 1. 预算常量与原因码（从 evaluate.mjs 原样拆出）─────────────────────────────────

export const DEFAULT_SCRIPT_MAX_BYTES = 256 * 1024;
/** 脚本闭包递归深度上限（`a.sh` → `b.sh` → `c.sh` → `d.sh` → `e.sh` 即越界）。 */
export const DEFAULT_SCRIPT_MAX_DEPTH = 4;
/** 一次裁决里允许读取的脚本文件数上限（防止闭包把钩子拖成文件系统遍历）。 */
export const DEFAULT_SCRIPT_MAX_FILES = 16;

/** 脚本读取失败 / 超预算的原因码（写进 `detail.code`，测试按它断言）。 */
export const SCRIPT_FAILURE_CODES = Object.freeze({
  MISSING: 'script-missing',
  UNREADABLE: 'script-unreadable',
  TOO_LARGE: 'script-too-large',
  FILES_EXCEEDED: 'script-files-exceeded',
  DEPTH_EXCEEDED: 'script-depth-exceeded',
});

/**
 * shell 工具名 → 扫描语言族。名字大小写不敏感，`.exe` / `.cmd` 后缀先剥掉。
 * 只收「确定会把实参当 shell 语义执行」的名字；未知工具一律走 `handled: false`，
 * 绝不去猜一个名字像 shell 的工具（误判比漏判更毁信任）。
 */
export const SHELL_TOOL_LANGS = Object.freeze({
  bash: 'posix', sh: 'posix', zsh: 'posix', dash: 'posix', ksh: 'posix', ash: 'posix',
  pwsh: 'powershell', powershell: 'powershell',
  cmd: 'cmd',
  run_command: 'posix',
  execute_command: 'posix',
  shell: 'posix',
});


// 仅闭包使用的词法常量（`source` / `.` 内建与脚本后缀闭集，从 evaluate.mjs 原样拆出）。
const SOURCE_COMMANDS = Object.freeze(new Set(["source", "."]));
const SCRIPT_EXECUTION_RE = /\.(?:sh|bash|zsh|ksh|dash|ash|py|pyw|ps1|psm1|js|mjs|cjs|bat|cmd)$/i;

/**
 * cmd 的**裸批处理名**（`x.cmd` / `x.bat`）：没有路径分隔符、也没有 `%VAR%` / `!VAR!` 展开。
 *
 * 为什么它可以不经 PATH 静态确定：`cmd /c x.cmd` 按**当前目录**解析相对批处理名，
 * 不像 POSIX 那样先搜 `PATH`。所以纯文件名在这里是可定位的——落点就是该语句的 cwd/工作区根。
 * 含变量的形态是动态目标，一律不进这条分支（越界交给上层 fail-closed）。
 */
const BARE_CMD_BATCH_RE = /^[^%!\\/]+\.(?:bat|cmd)$/i;

function isBareCmdBatchName(scriptPath, shell) {
  return shell === 'cmd' && BARE_CMD_BATCH_RE.test(scriptPath);
}

// ── 2. 内部小工具（原样自 evaluate.mjs 拆出）─────────────────────────────────

function asString(value) {
  return typeof value === "string" ? value : (value === null || value === undefined ? "" : String(value));
}

/** 扫描语言族归一：未知值回退 posix（与 evaluate 的同名函数同源，由本模块导出供上层引用）。 */
export function shellLangOf(value) {
  const text = asString(value).trim().toLowerCase();
  return SHELL_LANGS.includes(text) ? text : "posix";
}

/**
 * 本模块的**语言分流**：`shell` 词法（`posix`/`powershell`/`cmd`）与**非 shell 源码**（`node`/`python`）。
 *
 * 为什么必须显式分流：`splitStatements` 只懂 shell，任何不认识的标签都会被它**回退成 posix**。
 * 把 JS / Python 正文喂进去，源码里的东西就会长出「脚本路径」——
 *   · 多行报错串（`Failed to locate` 后跟一个反斜杠与 `nsync-dsh-to-cc.mjs` 拼成的落点）：
 *     字面量里的反斜杠被当成路径分隔符、`.mjs` 命中脚本后缀；
 *   · 注释里的脚本路径形态（`// scripts/` 后跟 `verify.mjs`）：正斜杠让首词看起来像带分隔符的路径。
 * 于是良性源码被当成「命令要执行的脚本」去读，闭包 ENOENT ⇒ `script-missing` 误拒。
 *
 * 语言集的**正本在 `scan/common.mjs`（`SHELL_LANGS`）**，本模块只引用，绝不复制第二份。
 * 其它标签（含空 / 未知）按 posix 处理：与 `scanText` 的语言回退一致——标签不认识时宁可多读脚本，
 * 也不能因为标签缺失就把本该读的脚本放过去（那是静默放行）。
 *
 * @returns {{shell: string|null, source: string|null}} 二者恰有一个非 `null`
 */
function shellLangBranchOf(lang) {
  const text = asString(lang).trim().toLowerCase();
  if (SHELL_LANGS.includes(text)) return { shell: text, source: null };
  if (text === "node" || text === "python") return { shell: null, source: text };
  return { shell: "posix", source: null };
}

// ── 3. 逐行 cwd 与脚本闭包读取 ───────────────────────────────────────────────

function pathApi(platform) {
  return platform === 'win32' ? win32 : posix;
}

/**
 * 把命令里的目标路径落到工作区（或显式 cwd）上。
 *
 * 命令里的相对路径基准是**执行时的工作目录**，不是进程 cwd：直接交给 `classifyPath`
 * 会按本进程 cwd 解析，把「工作区内的 `src`」判成外部路径。解析本体复用 `fs-guard` 的
 * `resolveToolTarget`（`~` 展开 / MSYS 翻译 / 相对路径基准都在那一处，不复制）。
 *
 * `cwd` 本身也必须交给同一个 `resolveToolTarget`：Windows Git Bash 传进来的 cwd 是 MSYS 形态
 * （`/f/...`），若在这里直接 `path.win32.resolve` 当基准，MSYS 根会被当成「当前盘下的 f 目录」
 * 解析成 `C:\f\...`（实测落成 `H:\f\work\...`，取决于进程所在盘），`~` 也永远展不开。
 */
export function resolveCommandTarget(target, policy, cwd) {
  // 驱动器相对路径（`C:notes.txt`）在 Windows 上按「该盘当前目录」解释，语义歧义。
  // 解析会把这个信号抹掉，所以原样交给 `classifyPath` 按 policy 自己的判据拒。
  if (isDriveRelativePath(target, policy.platform)) return asString(target).trim();
  const raw = asString(cwd).trim();
  if (raw.length === 0) return resolveToolTarget(target, policy);
  // cwd 同样过一遍 `resolveToolTarget`：`/f/...` → `F:\...`、`~/x` 展开、相对 cwd 以工作区为基准。
  // 驱动器相对 cwd 保留原样（同 target 的理由：交给下层判据，别在翻译里抹掉歧义信号）。
  const baseCwd = isDriveRelativePath(raw, policy.platform) ? raw : resolveToolTarget(raw, policy);
  return resolveToolTarget(target, { ...policy, workspaceRoot: baseCwd });
}


export function statementCwdByLine(text, lang) {
  const map = new Map();
  const branch = shellLangBranchOf(lang);
  // 非 shell 源码没有 shell 语句，也不存在 `cd`：按 POSIX 词法切 js/py 只会切出假语句与假 cwd。
  if (branch.shell === null) return map;
  try {
    for (const statement of splitStatements(text, branch.shell)) {
      if (typeof statement?.cwd === 'string' && statement.cwd.length > 0 && !map.has(statement.line)) {
        map.set(statement.line, statement.cwd);
      }
    }
  } catch { /* 切分失败：退化为无 cwd 上下文，仍会 fail-closed */ }
  return map;
}


// ── 2. 两步文件中介：脚本闭包读取（fail-closed） ────────────────────────────────────────

/** 缺省 fs 能力（可被 `options.fsApi` 整体替换：单测用注入夹具，生产用 node:fs）。 */
function createScriptFs(fsApi) {
  const api = fsApi ?? {};
  return {
    readFile: typeof api.readFile === 'function' ? api.readFile
      : (typeof api.readFileSync === 'function' ? api.readFileSync : ((path) => readFileSync(path, 'utf8'))),
    stat: typeof api.stat === 'function' ? api.stat
      : (typeof api.statSync === 'function' ? api.statSync : ((path) => statSync(path))),
  };
}

function errorCode(error) {
  const code = asString(error?.code);
  if (code === 'ENOENT' || code === 'ENOTDIR') return SCRIPT_FAILURE_CODES.MISSING;
  return SCRIPT_FAILURE_CODES.UNREADABLE;
}

/** 读一份脚本正文（带字节预算；任何异常都折算成原因码，不抛给调用方）。 */
function readScriptFile(fs, resolvedPath, maxBytes) {
  try {
    const stat = fs.stat(resolvedPath);
    if (stat !== null && typeof stat === 'object' && Number.isFinite(stat.size) && stat.size > maxBytes) {
      return { ok: false, code: SCRIPT_FAILURE_CODES.TOO_LARGE, size: stat.size };
    }
  } catch (error) {
    return { ok: false, code: errorCode(error) };
  }
  try {
    const raw = fs.readFile(resolvedPath);
    const text = typeof raw === 'string' ? raw : Buffer.isBuffer(raw) ? raw.toString('utf8') : asString(raw);
    const bytes = Buffer.byteLength(text, 'utf8');
    if (bytes > maxBytes) return { ok: false, code: SCRIPT_FAILURE_CODES.TOO_LARGE, size: bytes };
    return { ok: true, text, bytes };
  } catch (error) {
    return { ok: false, code: errorCode(error) };
  }
}

/** 以根或 `.`/`..`/`~`/盘符开头的路径形态。 */
const ROOTED_PATH_RE = /^(?:\.{1,2}[\\/]|[\\/]|~[\\/]|[A-Za-z]:[\\/])/;
/** 调用的首个实参是字符串字面量：`(` + 可选 python 前缀 + 引号 + 正文 + 同款引号 + `,` 或 `)`。 */
const FIRST_LITERAL_ARG_RE = /\(\s*([rRbBuUfF]{0,2})(["'`])((?:\\[\s\S]|(?!\2)[^\\])*)\2(?=\s*[,)])/y;
const SIMPLE_ESCAPES = Object.freeze({ n: "\n", t: "\t", r: "\r", b: "\b", f: "\f", v: "\v", 0: "\0" });

/** 解码字面量转义；python 不认识的转义保留反斜杠（`'.\scripts'`），JS 则丢掉反斜杠。 */
function decodeLiteral(body, lang) {
  return body.replace(/\\(?:x([0-9a-fA-F]{2})|u([0-9a-fA-F]{4})|u\{([0-9a-fA-F]{1,5})\}|([\s\S]))/g, (whole, hex, u4, uv, one) => {
    if (one === undefined) return String.fromCodePoint(Number.parseInt(hex ?? u4 ?? uv, 16));
    if (Object.hasOwn(SIMPLE_ESCAPES, one)) return SIMPLE_ESCAPES[one];
    if (one === "\n") return "";
    return lang === "python" && !"\\'\"".includes(one) ? whole : one;
  });
}

/** 这个字面量像不像「要加载 / 执行的本地脚本」：多行报错串、整句提示语与网络地址都不是。 */
function looksLikeScriptPath(value) {
  if (/[\u0000-\u001f]/.test(value)) return false;
  if (!/[\\/]/.test(value) || !SCRIPT_EXECUTION_RE.test(value)) return false;
  if (/^(?:https?|wss?|ftp|data|node):/i.test(value)) return false;
  return !/\s/.test(value) || ROOTED_PATH_RE.test(value);
}

/**
 * 非执行被调名的**条数上限**（写死的历史基准，棘轮用）。
 *
 * 为什么需要棘轮：`NON_EXEC_CALLEES` 是一条「放过」名单，它每长长一条，`literalScriptRefs`
 * 的覆盖面就窄一分。没有上限时，任何一次「这个也误报了」都能顺手往集合里塞一条，
 * 三个月后这份名单会把真实执行形态一并吃掉，而所有测试依旧全绿。
 * 所以条数上限是写死的常量，不是 `NON_EXEC_CALLEES.size` 的自引用（那会随被测对象一起变，等于没有上限）。
 * 要加名字必须先删名字，或先改这个基准——后者是一次显式的规则变更，会被评审看见。
 */
export const MAX_NON_EXEC_CALLEES = 48;

/**
 * 通用的**标准非执行被调名**：这些函数拿到一个路径字面量时只是读、看、比、拼、打印，从不执行它。
 *
 * 起因（实测）：`fs.existsSync('./missing.sh')` / `console.log('scripts/build.sh')` /
 * `readFileSync('fixtures/nope.js')` / `assert.equal('./demo.mjs', x)` / `new URL('./common.mjs', base)`
 * 都因「首个实参是长得像脚本的字面量」被当成待执行脚本，闭包读不到 ⇒ `script-missing` 误拒。
 * 误拒比漏判更容易让人关掉守卫，所以这一层必须收窄。
 *
 * **只跳过「首实参就是该字面量」的直接调用**，绝不跳过嵌套：
 *   · `console.log(require('./evil.js'))` 内层 `(` 的 callee 仍是 `require`，照旧进闭包；
 *   · `runTool('./evil.sh')` 这类自定义包装不在名单里，照旧进闭包。
 * 名单按「名字本身就是这个动作」取值，刻意不收 `run`/`exec`/`load` 这类**同名即歧义**的词。
 */
export const NON_EXEC_CALLEES = new Set([
  // 文件系统只读探测 / 读取
  "existsSync", "statSync", "lstatSync", "accessSync", "readFileSync", "readFile", "realpathSync",
  // 日志与调试输出（含 Python logging 与 node 的 console.dir/trace）
  "log", "error", "warn", "info", "debug", "dir", "trace",
  // 断言（node:assert 与 expect 风格）
  "equal", "strictEqual", "deepEqual", "deepStrictEqual", "notEqual", "ok", "match", "expect",
  // URL 解析（`new URL('./x.mjs', base)` 只是解析引用，不加载）
  "URL",
  // 路径拼接与解析
  "join", "resolve", "dirname", "basename", "extname", "normalize", "relative", "parse", "isAbsolute",
  // 字符串谓词与变换（`includes('./a.sh')` 之类不是执行）
  "includes", "startsWith", "endsWith", "indexOf", "lastIndexOf", "replace", "replaceAll", "split", "test",
  // Python 内建 / os.path 只读同名
  "print", "exists", "isfile", "isdir", "abspath", "normpath",
]);

/**
 * node / python 源码里「首个实参就是脚本路径」的调用：`require('./x.js')`、`import('./x.mjs')`、
 * `new Worker('./x.js')`、`execFileSync('./x.sh')`、`fork('./x.js')`、`runpy.run_path('./x.py')`、
 * 自定义包装 `run('./x.sh')`。源码不按 shell 切分后，这层覆盖由它承接，缺了就是静默放行。
 * 只认掩码视图里仍是代码的 `(`，注释与字符串内部天然排除。
 */
function literalScriptRefs(source, lang) {
  const masked = maskSourceCode(source, lang);
  const starts = lineStartsOf(source);
  const out = [];
  for (let open = masked.indexOf("("); open >= 0; open = masked.indexOf("(", open + 1)) {
    FIRST_LITERAL_ARG_RE.lastIndex = open;
    const match = FIRST_LITERAL_ARG_RE.exec(source);
    if (match === null) continue;
    const [, prefix, quote, body] = match;
    if (lang !== "python" && prefix !== "") continue;
    if ((quote === "`" && body.includes("${")) || (/f/i.test(prefix) && body.includes("{"))) continue; // 插值：动态
    const path = /r/i.test(prefix) ? body : decodeLiteral(body, lang);
    if (!looksLikeScriptPath(path)) continue;
    // `require` / `import` 的裸包名（`lodash/fp.js`）走依赖解析，不是本地文件。
    const callee = /([\w$]+)\s*$/.exec(masked.slice(Math.max(0, open - 64), open))?.[1];
    // 标准非执行被调名：`fs.existsSync('./x.sh')` 只是探测，不是执行（见 `NON_EXEC_CALLEES`）。
    // 只跳过「首实参就是该字面量」的这一层调用；嵌套里的 `require(...)` 会以**自己的** `(` 再走一遍。
    if (NON_EXEC_CALLEES.has(callee)) continue;
    if ((callee === "require" || callee === "import") && !ROOTED_PATH_RE.test(path)) continue;
    out.push({
      path, line: lineNumberAt(starts, open), lang: languageOfScriptPath(path), interpreter: null, via: "exec", cwd: null,
    });
  }
  return out;
}

/**
 * 命令里「直接执行脚本文件」的路径（`./cleanup.sh` / `scripts/x.py`）。
 * 为什么本文件要单独抽这一层：`scan/index.mjs` 的 `scriptPaths` 只收解释器形态
 * （`bash ./x.sh`、`python x.py`、`pwsh -File x.ps1`）。`./x.sh`（shebang 直执行）不经过解释器，
 * 拿不到任何 `scriptPaths`——若就此放行，`./cleanup.sh` 里藏 `rm -rf ~` 就是一条真实绕过。
 *
 * 本函数**不重新实现语句切分**：切分与去引号全部来自 `scan/shell-split.mjs`，只补一条「首个词是不是
 * 脚本文件」的判据，且只认带路径分隔符的形态（纯文件名要经 PATH 解析，静态不可确定，不猜）。
 *
 * **非 shell 源码（`node` / `python`）不切原文**：源码正文不是 shell 词法，切它只会切出报错串与
 * 注释里的假路径（见 `shellLangBranchOf` 的说明）。这类语言追两路静态可确定的目标：
 *   ① 真实子进程命令（正本是 `scan/index.mjs` 的 `extractChildShellCommands`），每条按 `posix` 再抽直执行，
 *      于是 `execSync('./evil.sh')`、`subprocess.run('sh ./evil.sh', shell=True)` 进闭包；
 *   ② 首个实参是脚本路径字面量的调用（`literalScriptRefs`）：`require` / `import()` / `Worker` / `fork` /
 *      `execFileSync` / `runpy.run_path` 等加载与执行形态同样进闭包并 fail-closed。
 *
 * @returns {{path: string, line: number, lang: string|null, interpreter: string|null,
 *   via: 'exec'|'source', cwd: string|null}[]}
 */
export function directScriptPathsOf(text, lang = 'posix') {
  const branch = shellLangBranchOf(lang);
  if (branch.source !== null) {
    // 子进程命令是独立字符串，行号只能按命令内部算（子命令正本不携带源码行号，
    // 本模块不去重建第二份解析）；闭包诊断里的 `line` 因此是命令内行号，不是源码行号。
    const out = [];
    for (const command of extractChildShellCommands(asString(text), branch.source)) {
      out.push(...directScriptPathsOf(command, 'posix'));
    }
    for (const ref of literalScriptRefs(asString(text), branch.source)) {
      if (!out.some((entry) => entry.path === ref.path)) out.push(ref);
    }
    return out;
  }
  const shell = branch.shell;
  const out = [];
  let statements;
  try {
    statements = splitStatements(asString(text), shell);
  } catch {
    return out;
  }
  for (const statement of statements) {
    let words;
    try {
      words = shellWordsOf(asString(statement?.commandText), shell);
    } catch {
      continue;
    }
    if (!Array.isArray(words) || words.length === 0) continue;
    const command = asString(words[0]?.value);
    const isSource = SOURCE_COMMANDS.has(command.toLowerCase());
    const scriptPath = isSource ? asString(words[1]?.value) : command;
    if (scriptPath.length === 0) continue;
    // 直执行（`./x.sh`）必须带路径分隔符：纯文件名要过 PATH 解析，静态不可确定，不猜。
    // 两个例外都是**静态可确定**的：
    //   ① `source` / `.` 的目标本身就是按 cwd 解析的相对路径；
    //   ② cmd 的裸批处理名（`x.cmd` / `x.bat`，见 `isBareCmdBatchName`）按当前目录解析，不经 PATH。
    if (!isSource && !/[\\/]/.test(scriptPath) && !isBareCmdBatchName(scriptPath, shell)) continue;
    if (!SCRIPT_EXECUTION_RE.test(scriptPath) && !(isSource && /[\\/]/.test(scriptPath))) continue;
    out.push({
      path: scriptPath,
      line: Number.isFinite(statement.line) ? statement.line : 1,
      lang: languageOfScriptPath(scriptPath),
      interpreter: isSource ? command : null,
      via: isSource ? 'source' : 'exec',
      cwd: typeof statement.cwd === 'string' && statement.cwd.length > 0 ? statement.cwd : null,
    });
  }
  return out;
}

/**
 * 种子像不像一条文件路径。
 *
 * `bash <<'EOF'` 被记成 `interpreter-script-file`（`scriptPath` 是重定向标记 `<<EOF`），`bash -` 读 stdin。
 * 两者都不是「要重读的文件」：按文件读只会 ENOENT，把良性 heredoc 判成「脚本读不到」。
 */
function isPlausibleScriptPath(path) {
  const text = asString(path).trim();
  if (text.length === 0 || text === '-') return false;
  if (/^[<>|&]/.test(text)) return false;
  if (text.includes('\u0000')) return false;
  return true;
}

/**
 * 收集一次裁决里的脚本种子：扫描器给的 `scriptPaths` + 直执行脚本 + 解释器内联正文里的脚本。
 *
 * 第三条为什么必须在这里补：`bash -c "./x.sh"` / `cmd /c x.cmd` 的**脚本目标在引号里面**，
 * 扫描器只把它记成 `interpreter-inline-code` 的 `meta.inlineBody`（正文留给递归扫描），
 * 不会产出 `scriptPaths`。不在这里补收，闭包就看不到这个子脚本——
 * 于是「把危险命令写进 `bash -c` 的字符串」成为一条官方放行路径（实测确实全 allow）。
 * 内联正文按它自己的 `meta.inlineLang`（`cmd` / `posix` / …）再走一次 `directScriptPathsOf`，
 * 与「文件里的脚本」共用同一套识别口径，不另写第二份规则。
 */
export function scriptSeedsOf(scan, text, lang, cwdByLine) {
  const seeds = [];
  for (const entry of Array.isArray(scan?.scriptPaths) ? scan.scriptPaths : []) {
    const path = asString(entry?.path);
    if (!isPlausibleScriptPath(path)) continue;
    seeds.push({
      path,
      depth: 0,
      baseCwd: cwdByLine.get(entry.line) ?? null,
      lang: typeof entry.lang === 'string' ? entry.lang : languageOfScriptPath(path),
      interpreter: typeof entry.interpreter === 'string' ? entry.interpreter : null,
      line: Number.isFinite(entry.line) ? entry.line : 1,
    });
  }
  for (const entry of directScriptPathsOf(text, lang)) {
    seeds.push({ ...entry, depth: 0, baseCwd: entry.cwd ?? cwdByLine.get(entry.line) ?? null });
  }
  // ③ 解释器内联正文（`cmd /c x.cmd` / `bash -c "./x.sh"`）：正文里的脚本同样要进闭包。
  for (const finding of Array.isArray(scan?.findings) ? scan.findings : []) {
    if (finding?.ruleId !== 'interpreter-inline-code') continue;
    const meta = finding.meta ?? {};
    if (typeof meta.inlineBody !== 'string' || meta.inlineBody.trim().length === 0) continue;
    const line = Number.isFinite(finding.line) ? finding.line : 1;
    for (const entry of directScriptPathsOf(meta.inlineBody, meta.inlineLang ?? 'posix')) {
      if (!isPlausibleScriptPath(entry.path)) continue;
      seeds.push({ ...entry, depth: 0, baseCwd: entry.cwd ?? cwdByLine.get(line) ?? null, line });
    }
  }
  return seeds;
}

/**
 * 读取脚本闭包并逐份送扫（BFS + 三重预算）。fail-closed 语义：命令确实要执行脚本、而脚本读不到，
 * 结论只能是「不可核实」——静默放行等于把「把危险命令写进 .sh 再执行」变成官方推荐绕过路径。
 */
export function collectScriptClosure(seeds, options) {
  const fs = createScriptFs(options.fsApi);
  const findings = [];
  const processTargets = [];
  const failures = [];
  const scanned = [];
  const visited = new Set();
  const queue = [...seeds];
  let files = 0;
  let bytes = 0;
  let depth = 0;

  while (queue.length > 0) {
    const item = queue.shift();
    const resolved = resolveCommandTarget(item.path, options.policy, item.baseCwd);
    const key = options.policy.platform === 'win32' ? resolved.toLowerCase() : resolved;
    if (visited.has(key)) continue;
    if (item.depth > options.maxDepth) {
      failures.push({ code: SCRIPT_FAILURE_CODES.DEPTH_EXCEEDED, path: resolved, depth: item.depth });
      continue;
    }
    if (files >= options.maxFiles) {
      failures.push({ code: SCRIPT_FAILURE_CODES.FILES_EXCEEDED, path: resolved, files });
      continue;
    }
    visited.add(key);
    files += 1;
    depth = Math.max(depth, item.depth);

    let read = readScriptFile(fs, resolved, options.maxBytes);
    if (read.ok !== true && read.code === SCRIPT_FAILURE_CODES.MISSING && options.inlineWrites) { // 同句先写后跑：按写入正文送扫
      const inline = options.inlineWrites.lookup(resolved, item.depth === 0 ? item.line : undefined, options.maxBytes);
      if (inline !== null) read = inline.tooLarge ? { ok: false, code: SCRIPT_FAILURE_CODES.TOO_LARGE, size: inline.bytes } : { ok: true, text: inline.text, bytes: inline.bytes };
    }
    if (read.ok !== true) {
      failures.push({ code: read.code, path: resolved, size: read.size ?? null });
      continue;
    }
    bytes += read.bytes;
    // 语言标签原样使用：`scanText` 自己会校验 hint（node/python/powershell/posix/cmd），
    // 这里若过一道 shell 归一，Python 脚本正文会被按 shell 扫，`shutil.rmtree` 当场漏掉。
    const lang = typeof item.lang === 'string' && item.lang.length > 0
      ? item.lang
      : (languageOfScriptPath(resolved) ?? 'posix');
    let summary;
    try {
      summary = scanText(read.text, { lang, now: options.now });
    } catch (error) {
      failures.push({ code: SCRIPT_FAILURE_CODES.UNREADABLE, path: resolved, detail: asString(error?.message ?? error) });
      continue;
    }
    findings.push(...summary.findings);
    processTargets.push(...summary.processTargets);
    scanned.push({ path: resolved, bytes: read.bytes, depth: item.depth, lang, findings: summary.findings.length });
    const nestedCwd = pathApi(options.policy.platform).dirname(resolved);
    const nestedMap = statementCwdByLine(read.text, lang);
    for (const seed of scriptSeedsOf(summary, read.text, lang, nestedMap)) {
      queue.push({ ...seed, depth: item.depth + 1, baseCwd: seed.baseCwd ?? nestedCwd });
    }
  }

  return { findings, processTargets, failures, scanned, stats: { files, bytes, depth } };
}
