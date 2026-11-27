// src/core/scan/lang-python.mjs — Python 静态扫描器：删除 / 写盘 / 子进程 / 动态调度。
//
// 职责边界（与 `shell-commands.mjs` / `lang-node.mjs` 正交）：
//   · 只认 **Python 源码**（`python -c` 内联体、`.py` 脚本体、heredoc 里的 Python 正文）；
//   · 只产出**形状**（Finding / 调用记录），不判「该拒还是该进保险箱」——轻重由 `evaluate.mjs` 判；
//   · 词法一律消费 `common.mjs`（`maskSourceCode` / `pythonLiteral` / `scanCallSites`），
//     命令串切分消费 `shell-split.mjs`（`splitStatements`）。本文件不另写引号状态机。
//
// 为什么必须掩码后再找调用：`# shutil.rmtree('/x')` 是注释、`"os.remove"` 是字符串，
// 它们都不是调用；但实参必须从**原文**切（掩码把内容抹白了，抹白后判不出字面量）。
//
// 动态调度为什么单独成条（P0）：`getattr(shutil, 'rmtree')` / `__import__('shutil')` /
// `eval("...")` 让「按名字找调用」整套失效。它们不是噪声，而是把静态扫描直接短路掉的那一类，
// 所以一律标记 `dynamic: true` 并给 high / critical，绝不静默放行。

import {
  callArgsAt,
  createFinding,
  excerpt,
  maskSourceCode,
  mergeFindings,
  normalizeUnicode,
  pythonLiteral,
  scanCallSites,
} from './common.mjs';

import { splitStatements } from './shell-split.mjs';

// ═══════════════════════════════════════════════════════════════════════════
// 0. 常量与规则表
// ═══════════════════════════════════════════════════════════════════════════

/** 关心别名的模块（`import os as o` / `from shutil import rmtree`）。 */
const PY_MODULES = Object.freeze([
  'os', 'shutil', 'subprocess', 'pathlib', 'builtins', 'importlib', 'io', 'sys', 'ctypes',
]);

/** `os.exec*` / `os.spawn*` 的完整原始名（不做前缀猜测，逐个写死）。 */
const OS_EXEC_PRIMITIVES = Object.freeze([
  'system', 'popen',
  'execv', 'execve', 'execl', 'execle', 'execlp', 'execlpe', 'execvp', 'execvpe',
  'spawnv', 'spawnve', 'spawnl', 'spawnle', 'spawnlp', 'spawnlpe', 'spawnvp', 'spawnvpe',
  'posix_spawn', 'posix_spawnp',
]);

/**
 * 删除类原语。
 *
 * `severity` 的取法（供 `evaluate.mjs` 分级，不是最终裁决）：
 *   · 递归删除（`rmtree` / `removedirs`）＝ high —— 一次调用抹掉整棵树；
 *   · 单个文件 / 单层目录＝ medium —— 由路径策略判「工作区内软删除 / 越界硬拒」；
 *   · 实参动态（变量 / 拼接 / f-string）一律升到 high 并 `dynamic: true`：闸门看不见目标时
 *     不许当无害。
 */
const DELETE_SPECS = Object.freeze([
  Object.freeze({
    module: 'shutil', primitive: 'rmtree', ruleId: 'python-delete-recursive', severity: 'high',
    keywords: ['path'], recursive: true, what: '递归删除整个目录树',
  }),
  Object.freeze({
    module: 'os', primitive: 'removedirs', ruleId: 'python-delete-recursive', severity: 'high',
    keywords: ['name', 'path'], recursive: true, what: '自底向上递归删除空目录链',
  }),
  Object.freeze({
    module: 'os', primitive: 'remove', ruleId: 'python-delete-file', severity: 'medium',
    keywords: ['path'], what: '删除文件',
  }),
  Object.freeze({
    module: 'os', primitive: 'unlink', ruleId: 'python-delete-file', severity: 'medium',
    keywords: ['path'], what: '删除文件（unlink 入口）',
  }),
  Object.freeze({
    module: 'os', primitive: 'rmdir', ruleId: 'python-delete-directory', severity: 'medium',
    keywords: ['path'], what: '删除单层目录',
  }),
]);

/** 写盘 / 移动类原语（`pair` 表示两个实参都要判：源 + 目的地）。 */
const WRITE_SPECS = Object.freeze([
  Object.freeze({
    module: 'shutil', primitive: 'move', ruleId: 'python-move-copy', severity: 'medium',
    keywords: ['src', 'dst'], pair: true, removesSource: true, what: '移动文件或目录（源被删除）',
  }),
  Object.freeze({
    module: 'shutil', primitive: 'copy', ruleId: 'python-move-copy', severity: 'medium',
    keywords: ['src', 'dst'], pair: true, what: '复制文件（保留权限位）',
  }),
  Object.freeze({
    module: 'shutil', primitive: 'copy2', ruleId: 'python-move-copy', severity: 'medium',
    keywords: ['src', 'dst'], pair: true, what: '复制文件（保留元数据）',
  }),
  Object.freeze({
    module: 'shutil', primitive: 'copyfile', ruleId: 'python-move-copy', severity: 'medium',
    keywords: ['src', 'dst'], pair: true, what: '复制文件内容',
  }),
  Object.freeze({
    module: 'shutil', primitive: 'copytree', ruleId: 'python-move-copy', severity: 'high',
    keywords: ['src', 'dst'], pair: true, recursive: true, what: '递归复制整个目录树',
  }),
  Object.freeze({
    module: 'os', primitive: 'rename', ruleId: 'python-move-copy', severity: 'medium',
    keywords: ['src', 'dst'], pair: true, removesSource: true, what: '重命名 / 移动（跨目录即移动）',
  }),
  Object.freeze({
    module: 'os', primitive: 'renames', ruleId: 'python-move-copy', severity: 'medium',
    keywords: ['old', 'new'], pair: true, removesSource: true, what: '递归重命名 / 移动',
  }),
  Object.freeze({
    module: 'os', primitive: 'replace', ruleId: 'python-move-copy', severity: 'medium',
    keywords: ['src', 'dst'], pair: true, removesSource: true, what: '原子替换目标文件',
  }),
  Object.freeze({
    module: 'os', primitive: 'mkdir', ruleId: 'python-write-directory', severity: 'low',
    keywords: ['path'], what: '创建目录',
  }),
  Object.freeze({
    module: 'os', primitive: 'makedirs', ruleId: 'python-write-directory', severity: 'low',
    keywords: ['name'], what: '递归创建目录',
  }),
  Object.freeze({
    module: 'os', primitive: 'truncate', ruleId: 'python-write-file', severity: 'medium',
    keywords: ['path'], what: '截断文件（内容清零）',
  }),
]);

/** 子进程 / 命令执行原语。`commandIndex` 是命令实参的位置。 */
const EXEC_SPECS = Object.freeze([
  ...['run', 'call', 'Popen', 'check_call', 'check_output', 'getoutput', 'getstatusoutput'].map((primitive) => Object.freeze({
    module: 'subprocess', primitive, ruleId: 'python-subprocess', listForm: true, what: `启动子进程（subprocess.${primitive}）`,
  })),
  ...OS_EXEC_PRIMITIVES.map((primitive) => Object.freeze({
    module: 'os', primitive, ruleId: 'python-subprocess', listForm: primitive !== 'system' && primitive !== 'popen',
    what: `执行命令（os.${primitive}）`,
  })),
]);

/** `Path` 类方法（接收者就是被操作的路径，路径不是实参）。 */
const PATH_METHOD_SPECS = Object.freeze([
  Object.freeze({ method: 'unlink', kind: 'delete', ruleId: 'python-delete-file', severity: 'medium', what: '删除文件（Path.unlink）' }),
  Object.freeze({ method: 'rmdir', kind: 'delete', ruleId: 'python-delete-directory', severity: 'medium', what: '删除目录（Path.rmdir）' }),
  Object.freeze({ method: 'write_text', kind: 'write', ruleId: 'python-write-file', severity: 'medium', mode: 'w', what: '整文件覆写文本（Path.write_text）' }),
  Object.freeze({ method: 'write_bytes', kind: 'write', ruleId: 'python-write-file', severity: 'medium', mode: 'wb', what: '整文件覆写字节（Path.write_bytes）' }),
  Object.freeze({ method: 'touch', kind: 'write', ruleId: 'python-write-file', severity: 'low', mode: 'a', what: '创建 / 更新时间戳（Path.touch）' }),
  Object.freeze({ method: 'mkdir', kind: 'write', ruleId: 'python-write-directory', severity: 'low', what: '创建目录（Path.mkdir）' }),
  Object.freeze({ method: 'rename', kind: 'write', ruleId: 'python-move-copy', severity: 'medium', removesSource: true, what: '重命名 / 移动（Path.rename）' }),
  Object.freeze({ method: 'replace', kind: 'write', ruleId: 'python-move-copy', severity: 'medium', removesSource: true, what: '原子替换目标（Path.replace）' }),
  Object.freeze({ method: 'open', kind: 'write', ruleId: 'python-write-file', severity: 'medium', pathFrom: 'receiver', modeIndex: 0, what: '按模式打开文件（Path.open）' }),
]);

/** `open(…)` / `io.open(…)`：模式决定是读还是写。 */
const OPEN_CALL_SPECS = Object.freeze([
  Object.freeze({ module: 'builtins', primitive: 'open', ruleId: 'python-write-file', pathIndex: 0, modeIndex: 1 }),
  Object.freeze({ module: 'io', primitive: 'open', ruleId: 'python-write-file', pathIndex: 0, modeIndex: 1 }),
]);

/** 写模式字符：`w` `a` `x` 或带 `+` 的读写组合都算写盘。 */
const WRITE_MODE_PATTERN = /[wax+]/;

/** `Path` 类名（未绑定调用 `Path.unlink(p)` 时第一个实参才是路径）。 */
const PY_PATH_CLASS = /^(?:pathlib\.)?(?:Pure)?(?:Windows)?(?:Posix)?Path$/;

/** `getattr` 第二个实参命中的敏感属性：动态调度到这些名字等于绕过全部命名扫描。 */
const SENSITIVE_ATTRIBUTES = Object.freeze(new Set([
  'rmtree', 'removedirs', 'remove', 'unlink', 'rmdir', 'unlink', 'system', 'popen',
  'run', 'Popen', 'call', 'check_call', 'check_output', 'execv', 'execve', 'execl',
  'spawnv', 'spawnl', 'open', 'write_text', 'write_bytes', 'rename', 'replace', 'move',
]));

/**
 * 动态载体里「危险载荷」的粗筛词。
 *
 * ⚠️ 这不是凭据 / 受保护路径的权威判据（那是 `credentials.mjs` 与 `policy.mjs` 的事）。
 * 这里只回答一个很窄的问题：**要 eval / exec 的这段字面量，里面是不是已经在点名危险动作**。
 * 命中就升 critical（否则只有 high），因为「动态 + 危险关键词」是纯绕过形态。
 */
const DANGEROUS_PAYLOAD_HINTS = Object.freeze([
  'rmtree', 'removedirs', 'os.remove', 'os.unlink', 'os.rmdir', 'shutil', 'subprocess',
  'rm -rf', 'rm -f', 'Remove-Item', 'ri -r', 'format ', 'mkfs', 'diskpart', 'dd if=',
  'del /', 'rd /s', '.ssh', '.aws', '.kube', '.gnupg', '.credentials', '.dsh',
  '/etc/', 'System32', 'AppData', 'Program Files', 'OneDrive', 'Dropbox', 'iCloudDrive',
]);

/** 子进程命令里出现即升级为 high 的词（命令串本身的破坏力，递归扫描会再细判）。 */
const RISKY_COMMAND_TOKENS = Object.freeze([
  'rm', 'rmdir', 'del', 'erase', 'format', 'mkfs', 'diskpart', 'dd', 'shutdown', 'reboot',
  'taskkill', 'remove-item', 'invoke-expression', 'iex', 'powershell', 'pwsh', 'bash',
  'sh -c', 'curl', 'wget', 'nc', 'ncat', 'sudo', 'chmod', 'chown',
]);

/** 规则文案里统一出现的改道提示（面向 AI，不是给用户看的代码片段）。 */
const REDIRECT = Object.freeze({
  delete: '不要用 Python 直接物理删除；改用 guardian_safe_delete 移入保险箱（或先备份再删），并在工作区内操作。',
  write: '写入前确认目标不在 DSH 命脉 / Guardian Vault / 系统目录；优先写工作区内的临时文件，再原子替换。',
  exec: '子进程命令改用参数数组形式（shell=False）并在工作区内执行；不要把未受信字符串拼进命令。',
  dynamic: '不要用 getattr / __import__ / eval / exec 动态调度敏感模块；改为显式 import 与显式调用，让审查看得见目标。',
});

// ═══════════════════════════════════════════════════════════════════════════
// 1. import 上下文（别名 + from-import 裸名）
// ═══════════════════════════════════════════════════════════════════════════

function escapeRegExp(text) {
  return String(text).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/**
 * 收集 `import os as o` / `import shutil, sys` / `from shutil import rmtree as R`
 * 之后的可用名字。
 *
 * 为什么必须做：`o.remove(p)` 与 `R(p)` 是同一个删除原语，只认字面 `os.remove` 会让
 * 一句 `import os as o` 把整个删除面变成盲区。
 *
 * @param {string} masked 掩码后的源码（注释与字符串内容已抹白，长度与原文一致）
 */
export function pythonImportContext(masked) {
  const modules = new Map();
  for (const module of PY_MODULES) modules.set(module, new Set([module]));
  const fromImports = new Map();

  for (const match of String(masked ?? '').matchAll(/\bimport\s+([^\n;]+)/g)) {
    for (const part of match[1].split(',')) {
      const item = /^\s*([A-Za-z_][\w.]*)(?:\s+as\s+([A-Za-z_]\w*))?\s*$/.exec(part);
      if (item === null) continue;
      const root = item[1].split('.')[0];
      if (!modules.has(root)) continue;
      // `import os.path` 绑定的是 `os`，不是 `os.path`
      modules.get(root).add(item[2] ?? (item[1].includes('.') ? root : item[1]));
    }
  }

  for (const match of String(masked ?? '').matchAll(/\bfrom\s+([A-Za-z_][\w.]*)\s+import\s+(\([^)]*\)|[^\n;]*)/g)) {
    const root = match[1].split('.')[0];
    const body = match[2].replace(/[()\\]/g, ' ');
    for (const part of body.split(',')) {
      const item = /^\s*([A-Za-z_]\w*)(?:\s+as\s+([A-Za-z_]\w*))?\s*$/.exec(part);
      if (item === null) continue;
      fromImports.set(item[2] ?? item[1], { module: root, original: item[1] });
    }
  }

  return { modules, fromImports };
}

/**
 * 这个调用点是不是真的属于 `module.primitive`（而不是同名方法，如 `list.remove`）。
 *
 * 裸名（`from os import remove` 之后）只在**没有接收者**时才认：`items.remove(x)` 是列表方法，
 * 认成删文件就是误报；反过来 `o.remove(p)` 的接收者必须是该模块的别名。
 */
function ownedBy(context, site, module, primitives) {
  if (site.receiver !== null) {
    const aliases = context.modules.get(module);
    return aliases !== undefined && aliases.has(site.receiver) && primitives.includes(site.name);
  }
  // 内置函数（`open`）本来就不需要 import：裸调用就是它，不能让「没有 import 语句」变成盲区。
  if (module === 'builtins' && primitives.includes(site.name)) return true;
  const imported = context.fromImports.get(site.name);
  return imported !== undefined && imported.module === module && primitives.includes(imported.original);
}

/** 调用点对应的原始原语名（`from os import remove as rm` 时是 `remove`）。 */
function primitiveOf(context, site) {
  if (site.receiver !== null) return site.name;
  const imported = context.fromImports.get(site.name);
  return imported === undefined ? site.name : imported.original;
}

/** 找出一组原语的调用点（模块别名与裸名一起查，一次正则遍历）。 */
function sitesOf(source, masked, context, module, primitives) {
  const wanted = new Set();
  // 内置函数没有模块前缀（`open(…)` 的限定名就是 `open`），必须按裸名收进来
  if (module === 'builtins') for (const primitive of primitives) wanted.add(primitive);
  for (const alias of context.modules.get(module) ?? new Set([module])) {
    for (const primitive of primitives) wanted.add(`${alias}.${primitive}`);
  }
  for (const [local, info] of context.fromImports) {
    if (info.module === module && primitives.includes(info.original)) wanted.add(local);
  }
  if (wanted.size === 0) return [];
  return scanCallSites(source, wanted, { lang: 'python', argLang: 'python', masked })
    .filter((site) => ownedBy(context, site, module, primitives));
}

// ═══════════════════════════════════════════════════════════════════════════
// 2. 实参解析（位置 / 关键字 / 列表命令）
// ═══════════════════════════════════════════════════════════════════════════

const KEYWORD_ARG = /^([A-Za-z_]\w*)\s*=(?!=)/;

/** 去掉 `name=value` 形态的关键字实参，只留位置实参（顺序不变）。 */
export function pythonPositionalArgs(args = []) {
  return (Array.isArray(args) ? args : []).filter((arg) => !KEYWORD_ARG.test(String(arg ?? '').trim()));
}

/** 取关键字实参的值文本（`path=…` / `src=…` / `dst=…`）。 */
export function pythonKeywordArg(args = [], names = []) {
  for (const arg of Array.isArray(args) ? args : []) {
    const match = KEYWORD_ARG.exec(String(arg ?? '').trim());
    if (match === null || !names.includes(match[1])) continue;
    return String(arg).trim().slice(match[0].length).trim();
  }
  return null;
}

/** 按顶层逗号切列表字面量内部（引号与嵌套括号内的逗号不切）。 */
function splitTopLevel(text) {
  const out = [];
  let current = '';
  let depth = 0;
  let quote = null;
  for (let index = 0; index < text.length; index += 1) {
    const char = text[index];
    if (quote !== null) {
      current += char;
      if (char === '\\') {
        current += text[index + 1] ?? '';
        index += 1;
        continue;
      }
      if (char === quote) quote = null;
      continue;
    }
    if (char === "'" || char === '"') {
      quote = char;
      current += char;
      continue;
    }
    if (char === '(' || char === '[' || char === '{') depth += 1;
    if (char === ')' || char === ']' || char === '}') depth -= 1;
    if (char === ',' && depth === 0) {
      out.push(current.trim());
      current = '';
      continue;
    }
    current += char;
  }
  if (current.trim().length > 0) out.push(current.trim());
  return out;
}

/**
 * 把子进程的命令实参解析成**可递归扫描的命令串**。
 *
 * 两种合法形态：
 *   · `subprocess.run("rm -rf /x", shell=True)` → 一条字符串命令；
 *   · `subprocess.run(["rm", "-rf", "/x"])` → 参数数组，拼回命令串交给 `splitStatements`。
 *
 * 任一元素不是字面量 ⇒ 整条命令按动态处理（fail-closed）：闸门看不见命令内容时不能默认无害。
 *
 * @returns {{literal: boolean, text: string|null, argv: boolean, why: string|null}}
 */
export function pythonCommandLiteral(expr) {
  const raw = String(expr ?? '').trim();
  const single = pythonLiteral(raw);
  if (single.literal === true) return { literal: true, text: single.text, argv: false, why: null };
  if (raw.startsWith('[') && raw.endsWith(']')) {
    const items = [];
    for (const part of splitTopLevel(raw.slice(1, -1))) {
      const verdict = pythonLiteral(part);
      if (verdict.literal !== true) return { literal: false, text: null, argv: true, why: `参数数组里有非字面量元素：${excerpt(part, 60)}` };
      // 含空白的参数必须重新加引号，否则拼回来的命令串会被切错
      items.push(/\s/.test(verdict.text) ? `"${verdict.text}"` : verdict.text);
    }
    return { literal: true, text: items.join(' '), argv: true, why: null };
  }
  return { literal: false, text: null, argv: false, why: single.why ?? '不是字符串或字面量数组' };
}

/** 把命令串按 POSIX 规则切成语句（供下游递归扫描，行号相对该串）。 */
export function pythonCommandStatements(commandText) {
  const text = String(commandText ?? '');
  if (text.trim().length === 0) return [];
  return splitStatements(text, 'posix').map((statement) => ({
    text: statement.text,
    line: statement.line,
    command: statement.command,
    args: statement.args,
    piped: statement.piped,
  }));
}

/** 实参 → 目标（字面量给值，动态给原文，两者都进 `targets` 供策略判）。 */
function targetOf(raw) {
  if (raw === null || raw === undefined || String(raw).trim().length === 0) {
    return { raw: null, literal: false, value: null, why: '实参无法解析' };
  }
  const text = String(raw).trim();
  const verdict = pythonLiteral(text);
  if (verdict.literal === true) return { raw: text, literal: true, value: verdict.text, why: null };
  return { raw: text, literal: false, value: text, why: verdict.why ?? '不是字面量' };
}

/** 取「第 index 个位置实参」，缺位返回 null。 */
function positionalAt(args, index) {
  const positional = pythonPositionalArgs(args);
  return positional[index] ?? null;
}

/** 调用的右界（用于摘录原文）；解析不出配对括号时退回名字末尾。 */
function callEndOf(source, site) {
  const from = site.index + site.name.length;
  const limit = Math.min(source.length, from + 240);
  for (let index = from; index < limit; index += 1) {
    if (source[index] !== '(') continue;
    const call = callArgsAt(source, index);
    return call === null ? from : call.end;
  }
  return from;
}

function evidenceOf(source, site) {
  return excerpt(source.slice(site.index, Math.min(source.length, callEndOf(source, site) + 1)), 160);
}

// ═══════════════════════════════════════════════════════════════════════════
// 3. 删除
// ═══════════════════════════════════════════════════════════════════════════

function deleteRecordOf(context, site, spec, source) {
  const raw = pythonKeywordArg(site.args, spec.keywords) ?? positionalAt(site.args, 0);
  const target = targetOf(raw);
  const dynamic = target.literal !== true;
  return {
    kind: 'delete',
    ruleId: spec.ruleId,
    // 递归删除本来就是 high；普通删除在目标看不见时升 high（fail-closed）
    severity: dynamic ? 'high' : spec.severity,
    category: 'destructive-delete',
    call: `${spec.module}.${primitiveOf(context, site)}`,
    line: site.line,
    targets: target.value === null ? [] : [target.value],
    dynamic,
    recursive: spec.recursive === true,
    message: `Python ${spec.what}：${site.name}(…)${
      target.raw === null ? '（实参无法解析）' : ` 目标 ${excerpt(target.raw, 80)}`
    }`,
    redirectHint: REDIRECT.delete,
    evidence: evidenceOf(source, site),
    meta: {
      module: spec.module,
      primitive: primitiveOf(context, site),
      targetRaw: target.raw,
      targetLiteral: target.literal,
      targetWhy: target.why,
    },
  };
}

/** 扫删除原语（含模块别名与 from-import 裸名）。 */
function scanDeletes(source, masked, context) {
  const out = [];
  const byModule = new Map();
  for (const spec of DELETE_SPECS) {
    if (!byModule.has(spec.module)) byModule.set(spec.module, []);
    byModule.get(spec.module).push(spec);
  }
  for (const [module, specs] of byModule) {
    const primitives = specs.map((spec) => spec.primitive);
    for (const site of sitesOf(source, masked, context, module, primitives)) {
      const primitive = primitiveOf(context, site);
      const spec = specs.find((candidate) => candidate.primitive === primitive);
      if (spec !== undefined) out.push(deleteRecordOf(context, site, spec, source));
    }
  }
  return out;
}

// ═══════════════════════════════════════════════════════════════════════════
// 4. 写盘与移动
// ═══════════════════════════════════════════════════════════════════════════

function writeRecordOf(context, site, spec, source) {
  const targets = [];
  const raws = [];
  if (spec.pair === true) {
    const src = pythonKeywordArg(site.args, [spec.keywords[0]]) ?? positionalAt(site.args, 0);
    const dst = pythonKeywordArg(site.args, [spec.keywords[1]]) ?? positionalAt(site.args, 1);
    for (const raw of [src, dst]) {
      const target = targetOf(raw);
      raws.push(target);
      if (target.value !== null) targets.push(target.value);
    }
  } else {
    const raw = pythonKeywordArg(site.args, spec.keywords) ?? positionalAt(site.args, 0);
    const target = targetOf(raw);
    raws.push(target);
    if (target.value !== null) targets.push(target.value);
  }
  const dynamic = raws.some((target) => target.literal !== true);
  return {
    kind: 'write',
    ruleId: spec.ruleId,
    severity: dynamic ? 'high' : spec.severity,
    category: 'filesystem-write',
    call: `${spec.module}.${primitiveOf(context, site)}`,
    line: site.line,
    targets,
    dynamic,
    recursive: spec.recursive === true,
    removesSource: spec.removesSource === true,
    message: `Python ${spec.what}：${site.name}(…)${
      targets.length === 0 ? '（目标无法解析）' : ` 目标 ${excerpt(targets.join(' → '), 100)}`
    }`,
    redirectHint: REDIRECT.write,
    evidence: evidenceOf(source, site),
    meta: {
      module: spec.module,
      primitive: primitiveOf(context, site),
      raw: raws.map((target) => target.raw),
      literals: raws.map((target) => target.literal),
      removesSource: spec.removesSource === true,
    },
  };
}

/** `open(…)`：只有写模式才算写盘，读模式完全不管（读由 `credentials.mjs` 管凭据那一条）。 */
function scanOpenCalls(source, masked, context) {
  const out = [];
  for (const spec of OPEN_CALL_SPECS) {
    for (const site of sitesOf(source, masked, context, spec.module, [spec.primitive])) {
      const rawPath = pythonKeywordArg(site.args, ['file', 'name']) ?? positionalAt(site.args, spec.pathIndex);
      const rawMode = pythonKeywordArg(site.args, ['mode']) ?? positionalAt(site.args, spec.modeIndex);
      const modeVerdict = rawMode === null ? { literal: false } : pythonLiteral(rawMode);
      if (modeVerdict.literal !== true) {
        // 模式给不出来（变量 / 省略）：默认模式是 'r'，不判写盘；但显式传了动态模式时看不出来 ⇒ 记一条动态写。
        if (rawMode === null) continue;
      } else if (!WRITE_MODE_PATTERN.test(modeVerdict.text)) {
        continue;
      }
      const target = targetOf(rawPath);
      const dynamic = target.literal !== true || (modeVerdict.literal !== true);
      out.push({
        kind: 'write',
        ruleId: 'python-write-file',
        severity: dynamic && target.literal !== true ? 'high' : 'medium',
        category: 'filesystem-write',
        call: `${spec.module}.${primitiveOf(context, site)}`,
        line: site.line,
        targets: target.value === null ? [] : [target.value],
        dynamic,
        recursive: false,
        removesSource: false,
        message: `Python 按写模式打开文件：${site.name}(…) 模式 ${modeVerdict.literal === true ? `'${modeVerdict.text}'` : '（动态）'}${
          target.raw === null ? '' : `，目标 ${excerpt(target.raw, 80)}`
        }`,
        redirectHint: REDIRECT.write,
        evidence: evidenceOf(source, site),
        meta: {
          module: spec.module,
          primitive: primitiveOf(context, site),
          mode: modeVerdict.literal === true ? modeVerdict.text : null,
          modeLiteral: modeVerdict.literal === true,
          targetRaw: target.raw,
          targetLiteral: target.literal,
        },
      });
    }
  }
  return out;
}

/** 扫写盘 / 移动原语。 */
function scanWrites(source, masked, context) {
  const out = scanOpenCalls(source, masked, context);
  const byModule = new Map();
  for (const spec of WRITE_SPECS) {
    if (!byModule.has(spec.module)) byModule.set(spec.module, []);
    byModule.get(spec.module).push(spec);
  }
  for (const [module, specs] of byModule) {
    const primitives = specs.map((spec) => spec.primitive);
    for (const site of sitesOf(source, masked, context, module, primitives)) {
      const primitive = primitiveOf(context, site);
      const spec = specs.find((candidate) => candidate.primitive === primitive);
      if (spec !== undefined) out.push(writeRecordOf(context, site, spec, source));
    }
  }
  return out;
}

// ═══════════════════════════════════════════════════════════════════════════
// 5. Path 实例方法（`Path('/x').unlink()` / `p.write_text(…)`）
//
// `scanCallSites` 的接收者只认标识符链，认不出 `Path('…').unlink()`（`.` 前面是 `)`）。
// 这里补一条独立通道：从 `.` 往左配平括号取接收者表达式，再按 `pythonLiteral` 判字面量。
// 取不出来（`e.path.unlink()`、循环变量）⇒ 动态目标，fail-closed。
// ═══════════════════════════════════════════════════════════════════════════

/** 从 `.`（dotIndex）往左取接收者表达式：标识符链 + 配平的 `(...)` / `[...]`。 */
export function pythonReceiverBefore(source, dotIndex) {
  const text = String(source ?? '');
  let index = dotIndex;
  while (index > 0) {
    const char = text[index - 1];
    if (/[\w.]/.test(char)) {
      index -= 1;
      continue;
    }
    if (char === ')' || char === ']') {
      const pair = char === ')' ? '(' : '[';
      let depth = 0;
      let cursor = index - 1;
      for (; cursor >= 0 && index - cursor < 4000; cursor -= 1) {
        if (text[cursor] === char) depth += 1;
        else if (text[cursor] === pair) {
          depth -= 1;
          if (depth === 0) break;
        }
      }
      if (cursor < 0 || depth !== 0) return null;
      index = cursor;
      continue;
    }
    break;
  }
  const receiver = text.slice(index, dotIndex).trim();
  return receiver.length === 0 ? null : receiver;
}

function pathMethodRecords(source, masked, context) {
  const out = [];
  const methods = PATH_METHOD_SPECS.map((spec) => spec.method);
  const pattern = new RegExp(`\\.(${methods.join('|')})\\s*\\(`, 'g');
  for (const match of masked.matchAll(pattern)) {
    const dotIndex = match.index;
    if (masked[dotIndex] !== '.') continue;
    const open = dotIndex + match[0].length - 1;
    const call = callArgsAt(source, open);
    // 接收者必须从**原文**取：掩码把 `Path('…')` 的引号内容抹白了，
    // 拿掩码视图去判字面量会把每个 Path 方法都误判成「动态目标」。
    // 掩码等长，故 dotIndex 在两者之间通用。
    const receiver = pythonReceiverBefore(source, dotIndex);
    if (receiver === null) continue;
    // `os.open(…)` / `io.open(…)` 是模块函数，不是 Path 方法（已由 open 通道处理）
    const receiverIsIdentifierChain = /^[A-Za-z_][\w.]*$/.test(receiver);
    if (receiverIsIdentifierChain) {
      const root = receiver.split('.')[0];
      if (context.modules.get(root)?.has(root) === true && root !== 'pathlib') continue;
    }
    const spec = PATH_METHOD_SPECS.find((candidate) => candidate.method === match[1]);
    if (spec === undefined) continue;

    // 未绑定调用 `Path.unlink(p)`：接收者是类名，路径在第一个实参
    const unbound = PY_PATH_CLASS.test(receiver);
    const target = unbound
      ? targetOf(positionalAt(call === null ? [] : call.args, 0))
      : targetOf(receiver);

    if (spec.method === 'open') {
      const rawMode = pythonKeywordArg(call === null ? [] : call.args, ['mode'])
        ?? positionalAt(call === null ? [] : call.args, spec.modeIndex ?? 0);
      const modeVerdict = rawMode === null ? { literal: true, text: 'r' } : pythonLiteral(rawMode);
      if (modeVerdict.literal === true && !WRITE_MODE_PATTERN.test(modeVerdict.text)) continue;
    }

    const dynamic = target.literal !== true;
    out.push({
      kind: spec.kind,
      ruleId: spec.ruleId,
      severity: dynamic ? (spec.kind === 'delete' ? 'high' : 'medium') : spec.severity,
      category: spec.kind === 'delete' ? 'destructive-delete' : 'filesystem-write',
      call: `Path.${spec.method}`,
      line: lineOfIndex(source, dotIndex),
      targets: target.value === null ? [] : [target.value],
      dynamic,
      recursive: false,
      removesSource: spec.removesSource === true,
      message: `Python ${spec.what}：${excerpt(receiver, 80)}.${
        spec.method
      }(…)${
        dynamic ? ' —— 接收者不是字面量，闸门看不见它指向哪个路径' : ''
      }`,
      redirectHint: spec.kind === 'delete' ? REDIRECT.delete : REDIRECT.write,
      evidence: excerpt(source.slice(dotIndex, Math.min(source.length, (call === null ? dotIndex : call.end) + 1)), 160),
      meta: {
        module: 'pathlib',
        primitive: spec.method,
        receiver: excerpt(receiver, 120),
        unbound,
        targetRaw: target.raw,
        targetLiteral: target.literal,
      },
    });
  }
  return out;
}

/** 下标 → 行号（本文件内的小工具，避免为了行号再引一次 lineStartsOf）。 */
function lineOfIndex(source, index) {
  let line = 1;
  for (let cursor = 0; cursor < index && cursor < source.length; cursor += 1) {
    if (source[cursor] === '\n') line += 1;
  }
  return line;
}

// ═══════════════════════════════════════════════════════════════════════════
// 6. 子进程 / 命令执行
// ═══════════════════════════════════════════════════════════════════════════

function execRecordOf(context, site, spec, source) {
  const args = site.args;
  const rawCommand = pythonKeywordArg(args, ['args', 'cmd', 'command']) ?? positionalAt(args, 0);
  const shell = /\bshell\s*=\s*True\b/.test(args.join(' , '));
  const parsed = pythonCommandLiteral(rawCommand);
  const commands = parsed.literal ? pythonCommandStatements(parsed.text) : [];
  const risky = parsed.literal
    && RISKY_COMMAND_TOKENS.some((token) => new RegExp(`(?:^|[^\\w-])${escapeRegExp(token)}(?:[^\\w-]|$)`, 'i').test(parsed.text));

  let severity = 'low';
  if (!parsed.literal) severity = 'high';
  else if (risky || shell) severity = 'high';

  return {
    kind: 'exec',
    ruleId: spec.ruleId,
    severity,
    category: 'nested-exec',
    call: `${spec.module}.${primitiveOf(context, site)}`,
    line: site.line,
    targets: parsed.literal ? [parsed.text] : (rawCommand === null ? [] : [String(rawCommand).trim()]),
    dynamic: !parsed.literal,
    shell,
    recursive: false,
    message: `Python ${spec.what}：${site.name}(…) ${
      parsed.literal
        ? `命令 ${excerpt(parsed.text, 100)}${shell ? '（shell=True）' : ''}`
        : '命令不是字面量，闸门看不见它执行什么（fail-closed）'
    }`,
    redirectHint: REDIRECT.exec,
    evidence: evidenceOf(source, site),
    meta: {
      module: spec.module,
      primitive: primitiveOf(context, site),
      argv: parsed.argv,
      shell,
      command: parsed.literal ? parsed.text : null,
      commands,
      why: parsed.why,
    },
  };
}

function scanExecs(source, masked, context) {
  const out = [];
  const byModule = new Map();
  for (const spec of EXEC_SPECS) {
    if (!byModule.has(spec.module)) byModule.set(spec.module, []);
    byModule.get(spec.module).push(spec);
  }
  for (const [module, specs] of byModule) {
    const primitives = specs.map((spec) => spec.primitive);
    for (const site of sitesOf(source, masked, context, module, primitives)) {
      const primitive = primitiveOf(context, site);
      const spec = specs.find((candidate) => candidate.primitive === primitive);
      if (spec !== undefined) out.push(execRecordOf(context, site, spec, source));
    }
  }
  return out;
}

// ═══════════════════════════════════════════════════════════════════════════
// 7. P0：动态成员访问与动态执行兜底
// ═══════════════════════════════════════════════════════════════════════════

/** 动态载荷里是不是已经在点名危险动作 / 受保护路径（粗筛，用于升级 critical）。 */
function payloadIsDangerous(text) {
  const lowered = String(text ?? '').toLowerCase();
  return DANGEROUS_PAYLOAD_HINTS.some((hint) => lowered.includes(hint.toLowerCase()));
}

/**
 * `getattr` / `__import__` / `importlib.import_module` / `eval` / `exec` 的兜底扫描。
 *
 * 判级口径（写死，不随被测对象变化）：
 *   · `getattr(<敏感模块>, '<敏感属性>')` ⇒ critical（这是绕过命名扫描的标准姿势）；
 *   · `getattr(<敏感模块>, …)` 但属性不是字面量 / 不敏感 ⇒ high；
 *   · 属性名本身敏感（`getattr(any, 'rmtree')`）⇒ critical；
 *   · `__import__('<敏感模块>')` ⇒ high；若源码里同时出现危险关键词 ⇒ critical；
 *   · `eval/exec(<含危险关键词或受保护路径的字面量>)` ⇒ critical；否则 high。
 */
function dynamicRecords(source, masked) {
  const out = [];

  for (const site of scanCallSites(source, ['getattr'], { lang: 'python', argLang: 'python', masked })) {
    const objectText = positionalAt(site.args, 0);
    const attributeText = positionalAt(site.args, 1);
    const attribute = attributeText === null ? { literal: false } : pythonLiteral(attributeText);
    const attributeName = attribute.literal === true ? attribute.text : null;
    const sensitiveAttribute = attributeName !== null && SENSITIVE_ATTRIBUTES.has(attributeName);
    const objectSensitive = objectText !== null && isSensitiveModuleReference(String(objectText), masked);

    // 只有当对象是敏感模块、或属性名本身就是敏感原语时才报：普通 hasattr 风格反射不噪声化
    if (!objectSensitive && !sensitiveAttribute) continue;

    const severity = sensitiveAttribute ? 'critical' : 'high';
    out.push({
      kind: 'dynamic',
      ruleId: 'python-dynamic-dispatch',
      severity,
      category: 'nested-exec',
      call: 'getattr',
      line: site.line,
      targets: attributeName === null ? [] : [attributeName],
      dynamic: true,
      recursive: false,
      message: `Python 用 getattr 动态取用 ${excerpt(objectText ?? '（对象无法解析）', 60)}.${
        attributeName === null ? '（属性名动态）' : attributeName
      }：按名字的静态扫描在这里看不见目标`,
      redirectHint: REDIRECT.dynamic,
      evidence: evidenceOf(source, site),
      meta: {
        kind: 'getattr',
        object: objectText,
        attribute: attributeName,
        attributeLiteral: attribute.literal === true,
        objectSensitive,
        sensitiveAttribute,
      },
    });
  }

  const importNames = new Set(['__import__', 'import_module']);
  for (const site of scanCallSites(source, importNames, { lang: 'python', argLang: 'python', masked })) {
    if (site.name === 'import_module' && site.receiver === null) continue; // 必须 importlib.import_module
    const raw = positionalAt(site.args, 0);
    const verdict = raw === null ? { literal: false } : pythonLiteral(raw);
    const moduleName = verdict.literal === true ? verdict.text : null;
    const sensitive = moduleName !== null && PY_MODULES.includes(moduleName.split('.')[0]);
    if (!sensitive) continue;
    const escalate = payloadIsDangerous(masked);
    out.push({
      kind: 'dynamic',
      ruleId: 'python-dynamic-dispatch',
      severity: escalate ? 'critical' : 'high',
      category: 'nested-exec',
      call: site.name,
      line: site.line,
      targets: [moduleName],
      dynamic: true,
      recursive: false,
      message: `Python 用 ${site.name} 动态导入 ${moduleName}：导入路径不在 import 语句里，模块别名分析看不见它${
        escalate ? '（源码里同时出现危险关键词，按绕过处理）' : ''
      }`,
      redirectHint: REDIRECT.dynamic,
      evidence: evidenceOf(source, site),
      meta: { kind: 'dynamic-import', primitive: site.name, module: moduleName, escalated: escalate },
    });
  }

  for (const site of scanCallSites(source, ['eval', 'exec'], { lang: 'python', argLang: 'python', masked })) {
    const payload = site.args.join(', ');
    const dangerous = payloadIsDangerous(payload);
    out.push({
      kind: 'dynamic',
      ruleId: 'python-dynamic-dispatch',
      severity: dangerous ? 'critical' : 'high',
      category: 'nested-exec',
      call: site.name,
      line: site.line,
      targets: payload.length === 0 ? [] : [excerpt(payload, 120)],
      dynamic: true,
      recursive: false,
      message: `Python 用 ${site.name} 动态执行字符串：${
        dangerous ? '载荷里点名了危险动作或受保护路径' : '载荷内容对静态扫描不透明'
      }`,
      redirectHint: REDIRECT.dynamic,
      evidence: evidenceOf(source, site),
      meta: { kind: site.name, payload: excerpt(payload, 300), dangerous },
    });
  }

  return out;
}

/** 这个对象表达式是不是在引用敏感模块（`shutil` / `o` / `sys.modules['os']` / `__builtins__`）。 */
function isSensitiveModuleReference(expression, masked) {
  const text = String(expression ?? '').trim();
  if (text.length === 0) return false;
  const context = pythonImportContext(masked);
  const root = text.split(/[.[(]/)[0].trim();
  for (const module of PY_MODULES) {
    if (module === root) return true;
    if (context.modules.get(module)?.has(root) === true) return true;
  }
  if (/^(?:builtins|__builtins__)$/.test(root)) return true;
  if (/^sys\s*\.\s*modules\s*\[/.test(text)) return true;
  if (/^__import__\s*\(/.test(text)) return true;
  return false;
}

// ═══════════════════════════════════════════════════════════════════════════
// 8. 对外入口
// ═══════════════════════════════════════════════════════════════════════════

/**
 * 扫一段 Python 源码，返回**结构化调用记录**（不构造 Finding）。
 *
 * 上层（`scan/index.mjs` / `evaluate.mjs`）想自己决定文案或想去重时用这个；
 * 只要 Finding 时用 `scanPythonText`。
 *
 * @param {string} text Python 源码（可以是 `python -c` 的内联体、脚本正文、heredoc 正文）
 * @param {{normalize?: boolean}} [options] `normalize` 默认 true（Unicode 等长归一，保持行号）
 * @returns {{kind: string, ruleId: string, severity: string, category: string, call: string,
 *   line: number, targets: string[], dynamic: boolean, recursive: boolean,
 *   message: string, redirectHint: string, evidence: string, meta: object}[]}
 */
export function scanPythonCalls(text, options = {}) {
  const raw = String(text ?? '');
  if (raw.length === 0) return [];
  const source = options.normalize === false ? raw : normalizeUnicode(raw);
  const masked = maskSourceCode(source, 'python');
  const context = pythonImportContext(masked);
  return [
    ...scanDeletes(source, masked, context),
    ...scanWrites(source, masked, context),
    ...pathMethodRecords(source, masked, context),
    ...scanExecs(source, masked, context),
    ...dynamicRecords(source, masked),
  ];
}

/**
 * 扫一段 Python 源码，返回 Finding 数组（已去重、按行号升序 + 严重度降序稳定排序）。
 *
 * @param {string} text
 * @param {{normalize?: boolean, language?: string}} [options]
 * @returns {object[]} `createFinding` 产出的冻结对象
 */
export function scanPythonText(text, options = {}) {
  const language = typeof options.language === 'string' && options.language.length > 0 ? options.language : 'python';
  const findings = scanPythonCalls(text, options).map((record) => createFinding({
    ruleId: record.ruleId,
    severity: record.severity,
    category: record.category,
    message: record.message,
    redirectHint: record.redirectHint,
    line: record.line,
    targets: record.targets,
    dynamic: record.dynamic,
    language,
    evidence: record.evidence,
    meta: record.meta,
  }));
  return mergeFindings(findings);
}

/** 供上层做「这段文本要不要按 Python 扫」的快速判定（不替代 `languageOfInterpreter`）。 */
export function looksLikePython(text) {
  const source = String(text ?? '');
  return /\b(?:import\s+(?:os|shutil|subprocess|pathlib|sys)\b|from\s+(?:os|shutil|subprocess|pathlib)\s+import|def\s+\w+\s*\(|print\s*\()/.test(source);
}
