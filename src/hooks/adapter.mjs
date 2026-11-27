// src/hooks/adapter.mjs — Claude Code / Codex CLI `PreToolUse` 轻量 Hook 适配层（零第三方运行依赖）。
//
// ═══ 单一事实源（本文件绝不复制任何风险规则）═══
//   · 风险判定      → `../core/evaluate.mjs`（`createEvaluator` / `evaluateCommand` / `evaluateFileOp`）
//   · 对外白话文案  → `../humanizer/index.mjs`（`buildImpactCard` / `formatImpactCardText`，白名单构造 + 出口脱敏）
//   · 出口脱敏      → `../core/redact.mjs`（`redactText`）
//   本文件只做「宿主协议适配 + 裁决 → 决策映射」两件事：不新增任何一条风险判据，不写第二份禁区清单。
//   依赖面刻意收窄到 `node:*` + `../core/{evaluate,redact}.mjs` + `../humanizer/index.mjs`。
//
// ═══ 协议取证（逐条核过，不是抄二手文档）═══
//   ① Claude Code Hooks reference（PreToolUse decision control）：
//      stdin 收到 `{session_id, transcript_path, cwd, permission_mode, hook_event_name, tool_name, tool_input,
//      tool_use_id}`；stdout 输出 `{"hookSpecificOutput":{"hookEventName":"PreToolUse",
//      "permissionDecision":"allow|deny|ask","permissionDecisionReason":"..."}}`；**exit 0** 表示「钩子跑完了」，
//      空 stdout = 不做裁决（交回正常权限流程）。
//   ② Codex CLI（本机已安装桌面版 `26.1103.4239.0` 二进制内实测字符串）：
//      - 钩子配置文件名为 `hooks.json`，结构 `{ hooks: { PreToolUse: [ { matcher, hooks: [ { type: "command",
//        command, timeoutSec } ] } ] } }`（`ConfiguredHookMatcherGroup{matcher,hooks}` + `HookHandlerConfig`）。
//      - 输入字段与 Claude 同形（`hook_event_name` / `session_id` / `cwd` / `tool_name` / `tool_input`）。
//      - 拒绝必须带**非空**原因：`PreToolUse hook returned permissionDecision:deny without a non-empty
//        permissionDecisionReason`。
//      - **不支持 `ask`**：`PreToolUse hook returned unsupported permissionDecision:ask`。
//      - 明确拒绝的顶层字段：`unsupported continue:false` / `unsupported stopReason` /
//        `unsupported suppressOutput`；`updatedInput without permissionDecision:allow` 也会报错。
//      ⇒ 输出严格白名单：整份 JSON 只有 `hookSpecificOutput.{hookEventName, permissionDecision,
//        permissionDecisionReason}` 三个字段，一个多余键都不许有（对方 serde 严格，多字段即整体解析失败）。
//
// ═══ 决策映射（fail-closed，单一降级出口）═══
//   allow        → exit 0 + 严格空 stdout（绝不输出 `permissionDecision:"allow"`）
//   observe 档   → 同上（只观测不拦）
//   deny         → deny JSON + 白话原因（零源码、零凭据）
//   soft-delete  → 经**同一个**降级出口转 deny（提示缩小范围 / 移到项目临时区，不提任何宿主专有工具名）
//   ask          → 仅当 `host === claude-code` 且 `interactiveAsk === true` 时输出 `ask` + 白话卡摘要；
//                  其余（Codex CLI / 未识别宿主 / 非交互 / 子代理）一律经同一降级出口转 deny
//   子代理调用（`agent_id` / `agent_transcript_path` / `source === 'subagent'`）→ 直接 deny（没有可交互通道）
//   任何解析失败（stdin 非对象、取不到可核查目标、补丁畸形或超限、内部异常）→ deny + 白话原因
//
// ═══ 覆盖面（宿主工具名 → 送审形态）═══
//   Claude Code：`Bash` / `PowerShell` / `Read` / `Write` / `Edit` / `MultiEdit` / `NotebookEdit`
//   Codex CLI  ：`shell` / `local_shell` / `exec_command`（string 或 string[] argv）/ `apply_patch`
//                / `read_file` / `write_file` / `edit_file`
//   名称像「文件 / 补丁 / 写入 / 删除 / shell」却不在上述清单里的未知工具 → fail-closed deny。

import { readFileSync } from 'node:fs';
import { win32, posix } from 'node:path';

import {
  ACTION_RANK,
  EVALUATE_MODES,
  createEvaluator,
  normalizeEvaluateMode,
} from '../core/evaluate.mjs';
import { redactText } from '../core/redact.mjs';
import { buildImpactCard, formatImpactCardText } from '../humanizer/index.mjs';

// ── 0. 常量 ────────────────────────────────────────────

/** 三个宿主档（`unknown` = 既无显式 `--host`、也无可信线索，按最保守方式处理）。 */
export const HOOK_HOSTS = Object.freeze({
  CLAUDE_CODE: 'claude-code',
  CODEX: 'codex',
  UNKNOWN: 'unknown',
});

const HOST_VALUES = Object.freeze(Object.values(HOOK_HOSTS));

/** `--host` 的参数别名（`--host claude` 与 `--host claude-code` 等价）。 */
const HOST_ALIASES = Object.freeze({
  claude: HOOK_HOSTS.CLAUDE_CODE,
  'claude-code': HOOK_HOSTS.CLAUDE_CODE,
  claudecode: HOOK_HOSTS.CLAUDE_CODE,
  'claude-cli': HOOK_HOSTS.CLAUDE_CODE,
  codex: HOOK_HOSTS.CODEX,
  'codex-cli': HOOK_HOSTS.CODEX,
  unknown: HOOK_HOSTS.UNKNOWN,
});

/** 本适配层只服务这一个事件。 */
export const HOOK_EVENT_NAME = 'PreToolUse';

/** stdin 硬上限：1 MiB。超限一律 fail-closed（绝不把超长输入读进内存再猜）。 */
export const MAX_HOOK_STDIN_BYTES = 1024 * 1024;

/** 权威输出白名单（Codex 侧严格反序列化，多一个字段就整体失败）。 */
export const HOOK_OUTPUT_FIELDS = Object.freeze({
  wrapper: 'hookSpecificOutput',
  required: Object.freeze(['hookEventName', 'permissionDecision', 'permissionDecisionReason']),
  decisions: Object.freeze(['allow', 'deny', 'ask']),
});

/** 单次 `apply_patch` 允许审查的条目上限（超出即 fail-closed，不做「只审一半」）。 */
export const MAX_APPLY_PATCH_ENTRIES = 200;

/** 原因文本上限（白话卡本身已定长，这里再兜一层）。 */
const MAX_REASON_CHARS = 4000;

/** 脱敏后若原因被掏空，回落这条固定中文兜底理由（保证 Codex 的「非空原因」硬要求）。 */
const EMPTY_REASON_FALLBACK = '这条操作被守卫拦下，但没有可安全展示的原因说明，按 fail-closed 规则拒绝。请把命令与路径写成明确的字面量后重试。';

/** Claude Code 工具名（大小写敏感的真实形态）。仅用于判定「按 shell 还是按文件操作送审」。 */
const CLAUDE_TOOL_NAMES = Object.freeze([
  'Bash', 'PowerShell', 'Read', 'Write', 'Edit', 'MultiEdit', 'NotebookEdit',
  'Glob', 'Grep', 'Task', 'TodoWrite', 'WebFetch', 'WebSearch', 'Monitor',
]);

/** Codex CLI 工具名（实测含 `shell` / `local_shell` / `exec_command` / `apply_patch` / `read_file` …）。 */
const CODEX_TOOL_NAMES = Object.freeze([
  'shell', 'local_shell', 'exec_command', 'apply_patch', 'unified_exec',
  'read_file', 'write_file', 'edit_file', 'view_image',
]);

/** Claude Code 进程会注入的环境变量（仅作为「没有 --host 时」的辅助线索）。 */
const CLAUDE_ENV_MARKERS = Object.freeze(['CLAUDE_CODE_ENTRYPOINT', 'CLAUDECODE', 'CLAUDE_PROJECT_DIR']);

/** Codex 进程会注入的环境变量（同上）。 */
const CODEX_ENV_MARKERS = Object.freeze(['CODEX_HOME', 'CODEX_SANDBOX', 'CODEX_THREAD_ID']);

/**
 * shell 类工具名 → 扫描语言族。`auto` = 按平台取默认
 * （Windows 上的 Codex `shell` / `exec_command` 跑的是 PowerShell，POSIX 上是 sh）。
 */
const SHELL_TOOL_LANGS = Object.freeze({
  bash: 'posix',
  sh: 'posix',
  zsh: 'posix',
  run_command: 'posix',
  execute_command: 'posix',
  cmd: 'cmd',
  pwsh: 'powershell',
  powershell: 'powershell',
  shell: 'auto',
  local_shell: 'auto',
  exec_command: 'auto',
  unified_exec: 'auto',
});

/**
 * 文件类工具名 → `read` / `write` / `edit`（宿主工具名形态的适配表）。
 *
 * ⚠️ 这里的**权威表**是 `../core/fs-guard.mjs` 的 `FILE_TOOL_ALIASES`；本文件按依赖面收窄要求不 import 它，
 * 只列宿主文档里出现的名字。`test/hooks.test.mjs` 用 fs-guard 的权威表交叉校验本表，
 * 两边一旦漂移测试立刻变红（防第二份同义逻辑长期分叉）。
 */
export const FILE_TOOL_KINDS = Object.freeze({
  read: 'read', read_file: 'read', readfile: 'read', view_file: 'read', file_read: 'read', open_file: 'read', view: 'read', cat: 'read',
  write: 'write', write_file: 'write', writefile: 'write', create_file: 'write', write_to_file: 'write',
  save_file: 'write', overwrite_file: 'write', file_write: 'write',
  edit: 'edit', edit_file: 'edit', editfile: 'edit', patch_file: 'edit', str_replace: 'edit',
  str_replace_editor: 'edit', replace_file_content: 'edit', multi_replace_file_content: 'edit',
  // Claude Code 的两个非标准形态：都是「改写已有文件内容」，归一到 edit 走同一条 fs-guard 写入判定。
  multiedit: 'edit', multi_edit: 'edit',
  // NotebookEdit：路径键是 notebook_path、新内容键是 new_source（在 fileArgumentsOf 里搬运）。
  notebookedit: 'edit', notebook_edit: 'edit',
});

/** shell 实参里可能装着命令行的键（取到第一个非空即用）。 */
const SHELL_COMMAND_KEYS = Object.freeze([
  'command', 'cmd', 'commandLine', 'command_line', 'script', 'shellCommand', 'input', 'argv', 'args',
]);

/** shell 实参里可能装着工作目录的键（宿主真实形态：Codex `workdir`、Claude `cwd`）。 */
const WORKDIR_KEYS = Object.freeze(['workdir', 'working_directory', 'workingDirectory', 'cwd']);

/** `apply_patch` 正文可能落在这几个键里（Codex 实测传 `{patch}`；也兼容字符串形态）。 */
const PATCH_TEXT_KEYS = Object.freeze(['patch', 'input', 'patchText', 'diff', 'text']);

/**
 * argv 里的「载荷旗标」：`bash -c '<脚本>'` / `bash -lc '<脚本>'` / `pwsh -Command <脚本>` / `cmd /c <命令>`。
 * 命中后要把**载荷本身**再送一次裁决（宿主可能把危险动作藏在载荷里，整句扫描未必吃得干净）。
 */
const PAYLOAD_FLAGS = Object.freeze({
  '-c': 'posix',
  '-lc': 'posix',
  '-ic': 'posix',
  '--command': 'posix',
  '-command': 'powershell',
  '/c': 'cmd',
  '/k': 'cmd',
});

/** 「名字像高风险工具却不在白名单」的判据（未知形态一律 fail-closed）。 */
const SUSPICIOUS_TOOL_RE = /file|patch|write|edit|delete|remove|shell|exec|bash|cmd|powershell/i;

/** 子代理标记（子代理没有可交互确认通道 ⇒ 一律 fail-closed）。 */
const SUBAGENT_FIELDS = Object.freeze(['agent_id', 'agent_transcript_path']);

/** 决策对应的静态白话改道建议（全部是我们自己写的中文，绝不含用户命令原文）。 */
const GUIDANCE = Object.freeze({
  deny: '这条操作已被拦下，没有执行。请换一条不触碰该位置的做法：把需要的信息复制或导出到当前工作区 / 项目临时目录后再处理，或请用户本人执行这一步。',
  'soft-delete': '不要直接做永久删除。请把目标移到回收区或项目临时目录，或缩小删除范围（只删本次真正要替换的文件）后重试；确实必须删除时，请用户本人执行并先确认备份。',
  ask: '这一步需要用户确认后才能继续。请说明你要做什么、为什么必须触碰该位置，或改用更安全的方式（先备份 / 缩小范围 / 改到工作区内处理）。',
  'ask-unavailable': '当前没有可交互的确认通道（Codex CLI / 非交互会话 / 子代理调用），按 fail-closed 规则视为拒绝。请改用安全路径：把目标移到回收区或项目临时目录、把越界读写改成工作区内的字面量路径，或请用户本人执行这一步。',
});

/** 解析失败类原因（闭集，测试按关键词断言；全部为静态中文文案）。 */
const FAIL_CLOSED_REASONS = Object.freeze({
  'stdin-shape': '守卫读到的 Hook 输入不是合法的 JSON 对象，无法核实这次调用的安全性，按 fail-closed 规则拒绝。请重试一次；若持续出现，请让用户检查 Hook 配置。',
  'stdin-too-large': `Hook 输入超过守卫允许的上限（${Math.trunc(MAX_HOOK_STDIN_BYTES / 1024)} KiB），无法完整核实这次调用，按 fail-closed 规则拒绝。请把这次调用的载荷改小（例如把长脚本落成工作区里的文件后再执行）。`,
  'stdin-timeout': '守卫在等待 Hook 输入时超时（宿主没有送完输入就停住了），无法核实这次调用，按 fail-closed 规则拒绝。请重试一次；若持续出现，请让用户检查 Hook 配置。',
  'unparsable-call': '守卫无法从这次调用里取出可核查的命令或目标路径（输入形态异常），按 fail-closed 规则拒绝。请把命令与路径写成明确的字面量后重试。',
  'unknown-tool': '这个工具名看起来会改动文件或执行命令，但不在守卫已知的工具清单里，无法核实它的行为，按 fail-closed 规则拒绝。请改用标准工具（shell / 读写编辑文件）后重试。',
  'patch-malformed': '这次补丁的格式不完整或畸形（缺少 `*** Begin Patch` / `*** End Patch` 头尾，或有无法识别的段落），无法逐条核实，按 fail-closed 规则拒绝。请重新生成完整合法的补丁。',
  'patch-too-large': `这次补丁的条目数超过守卫单次审查上限（${MAX_APPLY_PATCH_ENTRIES} 条），无法逐条核实全部改动，按 fail-closed 规则拒绝。请把补丁拆成多个较小的批次再提交。`,
  'subagent': '这次调用来自子代理（`agent_id` / `agent_transcript_path` / `source=subagent`），没有可交互的确认通道，按 fail-closed 规则一律拒绝。请让主会话发起同样的操作，或改用工作区内的字面量路径。',
  'internal-error': '守卫内部出错，无法核实这次调用的安全性，按 fail-closed 规则拒绝。请重试一次；若持续出现，请让用户检查 Hook 配置。',
});

/** 供 CLI / 测试取用的 fail-closed 原因码闭集。 */
export const HOOK_FAIL_CLOSED_CODES = Object.freeze(Object.keys(FAIL_CLOSED_REASONS));

const CONFIG_WARNING_PREFIX = '[dsh-guardian hook] 配置';

// ── 1. 小工具 ──────────────────────────────────────────

function asString(value) {
  if (typeof value === 'string') return value;
  if (typeof value === 'number' && Number.isFinite(value)) return String(value);
  return '';
}

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function clip(text, max = MAX_REASON_CHARS) {
  const value = asString(text);
  return value.length > max ? `${value.slice(0, max)}…` : value;
}

function pathApi(platform) {
  return platform === 'win32' ? win32 : posix;
}

/** 去重 + 去空白（保持首次出现顺序）。 */
function uniqueStrings(values) {
  const seen = new Set();
  const out = [];
  for (const value of values) {
    const text = asString(value).trim();
    if (text.length === 0 || seen.has(text)) continue;
    seen.add(text);
    out.push(text);
  }
  return out;
}

/** 归一工具名：去空白、剥 `.exe/.cmd/.bat` 后缀（大小写由各表自己决定）。 */
function normalizedToolName(name) {
  return asString(name).trim().replace(/\.(?:exe|cmd|bat)$/i, '');
}

/** POSIX 安全转义（`shlex.quote` 口径）：安全词原样，其余用单引号包住并把 `'` 转成 `'\''`。 */
const SAFE_WORD_RE = /^[A-Za-z0-9_@%+=:,./-]+$/;

/** 无条件单引号包裹：路径一律当字面量，绝不留给 shell 做通配 / 变量展开（合成删除命令专用）。 */
export function singleQuote(text) {
  return `'${asString(text).replace(/'/g, "'\\''")}'`;
}

export function posixQuote(word) {
  const text = asString(word);
  if (text === '') return "''";
  if (SAFE_WORD_RE.test(text)) return text;
  return singleQuote(text);
}

/** argv → 命令行。**禁止裸 join(' ')**：每个词都过 POSIX 安全转义，避免空格/引号/`;` 改变语义。 */
export function renderArgv(words) {
  return words.map((word) => posixQuote(word)).join(' ');
}

// ── 2. 宿主识别 ────────────────────────────────────────

/**
 * 识别这次 Hook 被哪个宿主调用。
 *
 * 优先级：显式 `--host`（安装时写死的选择，最可靠）→ 进程环境 → 工具名族。
 *
 * ⚠️ 为什么不靠 payload 字段猜：两个宿主的 Hook 输入**同形**（`permission_mode` / `tool_use_id` /
 * `agent_type` 在 Codex 二进制里同样存在），用字段猜会把 Codex 误判成 Claude。而误判方向不对称：
 * 把 Codex 当 Claude 会输出 Codex 不支持的 `ask`（对方直接报错）；把 Claude 当 Codex 只会让
 * 「该问的改成拒绝」——后者是安全侧。因此「无法确证是 Claude Code」时一律回退 `unknown`。
 *
 * @param {object} input Hook stdin 解析后的对象
 * @param {{host?:string, env?:object}} [options]
 * @returns {'claude-code'|'codex'|'unknown'}
 */
export function detectHookHost(input, options = {}) {
  const explicit = asString(options.host).trim().toLowerCase();
  if (Object.hasOwn(HOST_ALIASES, explicit)) return HOST_ALIASES[explicit];
  if (HOST_VALUES.includes(explicit)) return explicit;

  const env = isPlainObject(options.env) ? options.env : (process.env ?? {});
  if (CLAUDE_ENV_MARKERS.some((key) => asString(env[key]).length > 0)) return HOOK_HOSTS.CLAUDE_CODE;
  if (CODEX_ENV_MARKERS.some((key) => asString(env[key]).length > 0)) return HOOK_HOSTS.CODEX;

  const tool = normalizedToolName(input?.tool_name);
  if (CLAUDE_TOOL_NAMES.includes(tool)) return HOOK_HOSTS.CLAUDE_CODE;
  if (CODEX_TOOL_NAMES.includes(tool)) return HOOK_HOSTS.CODEX;
  return HOOK_HOSTS.UNKNOWN;
}

/** 子代理标记（命中即 fail-closed）。返回命中的字段名，没有则空串。 */
function subagentEvidenceOf(input) {
  for (const field of SUBAGENT_FIELDS) {
    if (asString(input?.[field]).trim().length > 0) return field;
  }
  if (asString(input?.source).trim().toLowerCase() === 'subagent') return 'source';
  return '';
}

// ── 3. 工具调用归一 ────────────────────────────────────

/** 从 shell 实参里取命令正文；取不到返回 `null`。 */
function commandTextOf(args) {
  if (typeof args === 'string') return args.trim().length > 0 ? args : null;
  if (!isPlainObject(args)) return null;
  for (const key of SHELL_COMMAND_KEYS) {
    const value = args[key];
    if (typeof value === 'string' && value.trim().length > 0) return value;
    if (Array.isArray(value) && value.length > 0 && value.every((item) => typeof item === 'string')) {
      const rendered = renderArgv(value).trim();
      if (rendered.length > 0) return rendered;
    }
  }
  return null;
}

/** 从实参里取 argv 数组（Codex `exec_command` / `shell` 的 `command: [...]` 形态）。 */
function argvOf(args) {
  if (!isPlainObject(args)) return null;
  for (const key of SHELL_COMMAND_KEYS) {
    const value = args[key];
    if (Array.isArray(value) && value.length > 0 && value.every((item) => typeof item === 'string')) return value;
  }
  return null;
}

/** argv 里的载荷（`-c` / `-lc` / `-Command` / `/c` 后面那一段）→ `{command, lang}` 或 null。 */
function payloadOf(argv) {
  if (!Array.isArray(argv)) return null;
  for (let index = 0; index < argv.length - 1; index += 1) {
    const flag = asString(argv[index]).toLowerCase();
    if (!Object.hasOwn(PAYLOAD_FLAGS, flag)) continue;
    const payload = asString(argv[index + 1]);
    if (payload.trim().length === 0) continue;
    return { command: payload, lang: PAYLOAD_FLAGS[flag] };
  }
  return null;
}

/** shell 语言族：`auto` 按平台取默认；未知名返回 null。 */
function shellLangFor(toolName, platform) {
  const key = toolName.toLowerCase();
  if (!Object.hasOwn(SHELL_TOOL_LANGS, key)) return null;
  const lang = SHELL_TOOL_LANGS[key];
  if (lang !== 'auto') return lang;
  return platform === 'win32' ? 'powershell' : 'posix';
}

/** 文件工具名 → `{ tool, alias }`；不是文件工具返回 null。 */
function fileToolOf(toolName) {
  const key = toolName.toLowerCase();
  if (!Object.hasOwn(FILE_TOOL_KINDS, key)) return null;
  return { tool: FILE_TOOL_KINDS[key], alias: key };
}

/** 把宿主实参补成 fs-guard 认识的形状（只做键名搬运，不做任何判定）。 */
function fileArgumentsOf(args) {
  const out = { ...args };
  // NotebookEdit：路径键 `notebook_path` → `file_path`，新内容键 `new_source` → `new_string`。
  if (typeof out.file_path !== 'string' && typeof out.notebook_path === 'string') {
    out.file_path = out.notebook_path;
  }
  if (typeof out.new_string !== 'string') {
    if (typeof out.new_source === 'string') out.new_string = out.new_source;
    else if (Array.isArray(out.edits)) {
      // MultiEdit：逐条改动拼成一整段新内容，交给 fs-guard 同一条写入判定扫。
      out.new_string = out.edits
        .map((edit) => asString(edit?.new_string ?? edit?.newString ?? edit?.content))
        .join('\n');
    }
  }
  return out;
}

/** 从 `apply_patch` 实参里取补丁正文；取不到返回 null。 */
function patchTextOf(args) {
  if (typeof args === 'string') return args;
  if (!isPlainObject(args)) return null;
  for (const key of PATCH_TEXT_KEYS) {
    const value = args[key];
    if (typeof value === 'string' && value.trim().length > 0) return value;
  }
  return null;
}

/**
 * 解析 Codex `apply_patch` 补丁正文。
 *
 * 只认官方格式的五类标记：`*** Begin Patch` / `*** End Patch` / `*** Add File:` / `*** Update File:` /
 * `*** Delete File:` / `*** Move to:`。**畸形即整体拒绝**（fail-closed），因为「只审了一半的补丁」
 * 比不审更危险：
 *   · 缺 `*** Begin Patch` 头 或 缺 `*** End Patch` 尾；
 *   · 文件标记路径为空；
 *   · `*** Move to:` 前面没有 `*** Update File:` / `*** Add File:`；
 *   · Add / Update 段落里没有任何改动行；
 *   · 出现不认识的 `***` 段落标记。
 * 所有路径原样返回（不做归一、不做判定），由 `evaluateFileOp` / `evaluateCommand` 统一裁决。
 *
 * @param {string} text
 * @returns {{ok:boolean, entries:Array<{op:string, path:string, content:string}>, error:string}}
 */
export function parseApplyPatch(text) {
  const raw = asString(text);
  if (raw.trim().length === 0) return { ok: false, entries: [], error: 'empty' };
  const lines = raw.split(/\r?\n/);
  if (!lines.some((line) => /^\*\*\* Begin Patch\s*$/.test(line))) {
    return { ok: false, entries: [], error: 'missing-begin' };
  }
  if (!lines.some((line) => /^\*\*\* End Patch\s*$/.test(line))) {
    return { ok: false, entries: [], error: 'missing-end' };
  }

  const entries = [];
  let current = null;
  let previous = null;
  for (const line of lines) {
    if (/^\*\*\* Begin Patch\s*$/.test(line) || /^\*\*\* End Patch\s*$/.test(line)) {
      current = null;
      continue;
    }
    const fileOp = /^\*\*\* (Add|Update|Delete) File:\s*(.*)$/.exec(line);
    if (fileOp !== null) {
      const path = fileOp[2].trim();
      if (path.length === 0) return { ok: false, entries: [], error: 'empty-path' };
      if (entries.length >= MAX_APPLY_PATCH_ENTRIES) return { ok: false, entries: [], error: 'too-many' };
      current = { op: fileOp[1].toLowerCase(), path, content: [] };
      entries.push(current);
      previous = current;
      continue;
    }
    const move = /^\*\*\* Move to:\s*(.*)$/.exec(line);
    if (move !== null) {
      const path = move[1].trim();
      if (path.length === 0) return { ok: false, entries: [], error: 'empty-path' };
      const anchor = previous;
      if (anchor === null || (anchor.op !== 'update' && anchor.op !== 'add')) {
        return { ok: false, entries: [], error: 'move-without-anchor' };
      }
      if (entries.length >= MAX_APPLY_PATCH_ENTRIES) return { ok: false, entries: [], error: 'too-many' };
      // 真实格式里 `*** Move to:` 紧跟在 `*** Update File:` 之后、hunk 之前，
      // 因此「源段落本身没有 hunk」是合法的：改动行属于 move 段落。
      anchor.movedTo = path;
      current = { op: 'move', path, content: [] };
      entries.push(current);
      previous = current;
      continue;
    }
    if (line.startsWith('*** ')) return { ok: false, entries: [], error: 'unknown-marker' };
    if (current !== null) current.content.push(line);
  }

  if (entries.length === 0) return { ok: false, entries: [], error: 'no-operations' };
  for (const entry of entries) {
    if (entry.op !== 'add' && entry.op !== 'update') continue;
    if (asString(entry.movedTo).length > 0) continue; // 源段落被整体移动：改动行在 move 段落里
    const body = entry.content.filter((line) => line.trim().length > 0);
    if (body.length === 0) return { ok: false, entries: [], error: 'empty-hunk' };
  }
  return {
    ok: true,
    error: '',
    entries: entries.map((entry) => ({
      op: entry.op,
      path: entry.path,
      content: entry.content.join('\n'),
    })),
  };
}

/** 补丁条目 → 送审调用（Add/Update/Move 走文件写入；Delete 合成 POSIX `rm -rf --` 走命令裁决）。 */
function patchCallsOf(entry) {
  if (entry.op === 'delete') {
    // 删除在 fs-guard 里没有对应的工具类别，而「删了就是没了」必须由权威删除判定过一遍，
    // 因此合成一条等价的安全转义删除命令（POSIX 单引号无条件包裹，路径当字面量、不拼接不插值），
    // 交给 `evaluateCommand(..., { lang: 'posix' })` 走与真实 `rm -rf` 完全相同的分级路径。
    return [{ kind: 'command', command: `rm -rf -- ${singleQuote(entry.path)}`, lang: 'posix', synthetic: 'apply-patch-delete' }];
  }
  return [{ kind: 'file', tool: 'edit', arguments: { file_path: entry.path } }];
}

/**
 * 把一次宿主 Hook 输入归一成「送 `core/evaluate.mjs` 的调用清单」。
 *
 * 一次调用可能产出**多条**送审记录（argv 的整句 + `-c` 载荷；补丁的每个 hunk），
 * 由调用方做单调折叠取最严——绝不因为第一条通过就提前 return。
 *
 * @param {object} input Hook stdin 对象
 * @param {{host?:string, env?:object, platform?:string}} [options]
 * @returns {{host:string, tool:string, kind:'command'|'file'|'patch'|'other',
 *   calls:Array<object>, ok:boolean, error:string, notes:string[]}}
 */
export function normalizeHookToolCall(input, options = {}) {
  const platform = options.platform ?? process.platform;
  const host = detectHookHost(input, options);
  const tool = normalizedToolName(input?.tool_name);
  const toolInput = input?.tool_input;
  const base = { host, tool, kind: 'other', calls: [], ok: true, error: '', notes: [] };

  if (tool === '') {
    return { ...base, ok: false, error: 'unparsable-call', notes: ['缺少 tool_name：无法判断这次调用属于哪一类工具。'] };
  }

  // ① Codex `apply_patch`：完整解析 + 每个 hunk 逐条送审（畸形即整体拒绝）。
  if (tool.toLowerCase() === 'apply_patch' || tool.toLowerCase() === 'applypatch') {
    const text = patchTextOf(toolInput);
    if (text === null) {
      return { ...base, kind: 'patch', ok: false, error: 'patch-malformed', notes: ['apply_patch 没有可解析的补丁正文。'] };
    }
    const parsed = parseApplyPatch(text);
    if (!parsed.ok) {
      const error = parsed.error === 'too-many' ? 'patch-too-large' : 'patch-malformed';
      return { ...base, kind: 'patch', ok: false, error, notes: [`补丁解析失败：${parsed.error}`] };
    }
    const calls = parsed.entries.flatMap((entry) => patchCallsOf(entry));
    return { ...base, kind: 'patch', calls, notes: [] };
  }

  // ② shell 类：整句 + `-c` / `-Command` / `/c` 载荷各送一次，取最严。
  const lang = shellLangFor(tool, platform);
  if (lang !== null) {
    if (!isPlainObject(toolInput) && typeof toolInput !== 'string') {
      return { ...base, kind: 'command', ok: false, error: 'unparsable-call', notes: ['shell 类工具的 tool_input 不是对象或字符串。'] };
    }
    const command = commandTextOf(toolInput);
    // 取不到正文：交给 core 的 `no-command-text` 口径（真实形态里确实存在空命令），不自己另立规则。
    if (command === null) return { ...base, kind: 'command', calls: [] };
    const calls = [{ kind: 'command', command, lang }];
    const payload = payloadOf(argvOf(toolInput));
    if (payload !== null) calls.push({ kind: 'command', command: payload.command, lang: payload.lang, synthetic: 'argv-payload' });
    return { ...base, kind: 'command', calls };
  }

  // ③ 原生文件工具（含 MultiEdit / NotebookEdit）。
  const fileTool = fileToolOf(tool);
  if (fileTool !== null) {
    if (!isPlainObject(toolInput)) {
      return { ...base, kind: 'file', ok: false, error: 'unparsable-call', notes: ['文件类工具的 tool_input 不是对象。'] };
    }
    return {
      ...base,
      kind: 'file',
      calls: [{ kind: 'file', tool: fileTool.tool, arguments: fileArgumentsOf(toolInput) }],
    };
  }

  // ④ 名字像高风险工具的未知形态：无法核实 ⇒ fail-closed（绝不当成「不归我管」放行）。
  if (SUSPICIOUS_TOOL_RE.test(tool)) {
    return {
      ...base,
      ok: false,
      error: 'unknown-tool',
      notes: [`工具 ${tool} 疑似会改动文件或执行命令，但不在已知工具清单里。`],
    };
  }

  // ⑤ 确实不在判定面内（Glob / Grep / WebFetch …）：不拦，但明确标出来。
  return { ...base, kind: 'other', calls: [], notes: [`工具 ${tool} 不在守卫判定面内。`] };
}

// ── 4. 裁决执行 ────────────────────────────────────────

const EVALUATOR_CACHE_MAX = 8;
const evaluatorCache = new Map();

/** 清掉裁决器缓存（测试与长驻进程都可用）。 */
export function resetHookCaches() {
  evaluatorCache.clear();
}

/**
 * 取一个裁决器（只按档位 + 工作区缓存）。
 *
 * 工作区根取 Hook 输入里的 `cwd` / `workdir`（那是这次会话真正的工作目录），不是本进程的 cwd：
 * 否则「工作区内删除」会被判成「越界删除」，日常放行全变成拦截。
 */
function evaluatorFor(context) {
  const key = JSON.stringify([context.mode, context.cwd, context.platform]);
  const cached = evaluatorCache.get(key);
  if (cached !== undefined) return cached;
  const evaluator = createEvaluator({ mode: context.mode, workspaceRoot: context.cwd, env: context.env, platform: context.platform });
  if (evaluatorCache.size >= EVALUATOR_CACHE_MAX) {
    const oldest = evaluatorCache.keys().next().value;
    evaluatorCache.delete(oldest);
  }
  evaluatorCache.set(key, evaluator);
  return evaluator;
}

/** 执行一条送审调用；宿主 cwd 透传到裁决面（`options.cwd`）。 */
function evaluateCall(call, context) {
  const evaluator = evaluatorFor(context);
  const overrides = { mode: context.mode, cwd: context.cwd };
  if (call.kind === 'command') {
    return evaluator.evaluateCommand(call.command, { ...overrides, lang: call.lang ?? 'posix' });
  }
  return evaluator.evaluateFileOp({ tool: call.tool, arguments: call.arguments }, overrides);
}

/** 单调折叠：只取优先级最高者（`deny > soft-delete > ask > allow`），低档永远不能推翻高档。 */
function strictestVerdict(verdicts) {
  let worst = null;
  for (const verdict of verdicts) {
    if (worst === null) { worst = verdict; continue; }
    const candidate = ACTION_RANK[verdict?.action] ?? ACTION_RANK.deny;
    const current = ACTION_RANK[worst?.action] ?? 0;
    if (candidate > current) worst = verdict;
  }
  return worst;
}

/** 裁决的「可安全外传」摘要：只含闭集 / 标识符字段，绝不带 evidence / summary 原文。 */
function summarizeVerdict(verdict) {
  return {
    action: asString(verdict?.action),
    originalAction: asString(verdict?.originalAction),
    reason: asString(verdict?.reason),
    ruleIds: uniqueStrings(
      (Array.isArray(verdict?.findings) ? verdict.findings : []).map((finding) => finding?.ruleId),
    ),
    findingCount: Array.isArray(verdict?.findings) ? verdict.findings.length : 0,
  };
}

// ── 5. 白话文案 ────────────────────────────────────────

/**
 * 白话影响卡摘要（零源码）。
 *
 * `buildImpactCard` 白名单构造 + 出口脱敏，`formatImpactCardText` 只读白名单字段，
 * 因此这里不可能出现原始命令 / 密钥。现场测量只在 `ask` 与 `soft-delete`（真要给人看规模）时做；
 * 硬拒（deny）不扫描：既没必要，也避免在 `rm -rf /` 这类输入上去遍历盘根。
 */
function cardTextOf(verdict, options) {
  const action = asString(verdict?.action);
  const measure = typeof options.measure === 'boolean'
    ? options.measure
    : (action === 'ask' || action === 'soft-delete');
  const cardOptions = measure
    ? { measureOptions: { ...(isPlainObject(options.measureOptions) ? options.measureOptions : {}), maxMs: 120, maxFiles: 2000, maxTargets: 8 } }
    : { measureResults: [] };
  try {
    const card = buildImpactCard(verdict, cardOptions);
    return formatImpactCardText(card, 'zh');
  } catch {
    // 白话层自身出错 ⇒ 回落到纯静态文案（宁可少说，绝不放行、绝不透出原文）。
    return '';
  }
}

function reasonOf(verdict, guidanceKey, options) {
  const card = cardTextOf(verdict, options);
  const body = uniqueStrings([card, GUIDANCE[guidanceKey] ?? GUIDANCE.deny]).join('\n');
  return clip(redactText(body));
}

// ── 6. 输出构造（严格白名单 + 空原因兜底）────────────────

/**
 * 唯一合法的输出构造器：整份 JSON 只产出三个白名单字段，顺序固定。
 *
 * 两个宿主的 serde 都是严格模式（Codex 精确拒绝未知字段），因此这里是**唯一**输出出口；
 * 脱敏后再次断言原因非空（Codex 会把空原因判成 hook 失败），空了就回落固定中文兜底理由。
 */
export function buildHookOutput(decision, reason) {
  const normalized = HOOK_OUTPUT_FIELDS.decisions.includes(asString(decision)) ? decision : 'deny';
  const redacted = clip(redactText(asString(reason))).trim();
  return {
    hookSpecificOutput: {
      hookEventName: HOOK_EVENT_NAME,
      permissionDecision: normalized,
      permissionDecisionReason: redacted.length > 0 ? redacted : EMPTY_REASON_FALLBACK,
    },
  };
}

/** 取一条 fail-closed 白话原因（未知码回落到 `internal-error`，永不返回空串）。 */
export function failClosedReason(code) {
  const text = FAIL_CLOSED_REASONS[code] ?? FAIL_CLOSED_REASONS['internal-error'];
  return clip(redactText(text));
}

function allowResult(host, mode, extra = {}) {
  return { host, mode, decision: 'allow', exitCode: 0, stdout: '', output: null, reason: '', ...extra };
}

function decisionResult(decision, reason, host, mode, extra = {}) {
  const output = buildHookOutput(decision, reason);
  return {
    host,
    mode,
    decision,
    exitCode: 0,
    stdout: JSON.stringify(output),
    output,
    reason: output.hookSpecificOutput.permissionDecisionReason,
    ...extra,
  };
}

function failClosedResult(code, host, mode, extra = {}) {
  return decisionResult('deny', failClosedReason(code), host, mode, { failClosed: code, ...extra });
}

// ── 7. 主入口 ──────────────────────────────────────────

/** 档位解析：显式 `--mode` > 配置文件 > `balanced`；未知值一律回退 `balanced`（绝不退化到 observe）。 */
function resolveMode(options) {
  if (EVALUATE_MODES.includes(asString(options?.mode))) return asString(options.mode);
  const fromConfig = options?.config?.mode;
  if (EVALUATE_MODES.includes(asString(fromConfig))) return asString(fromConfig);
  return 'balanced';
}

/** 工作目录：`tool_input.workdir` > 输入 `cwd` > `options.cwd` > 本进程 cwd（只接受绝对路径）。 */
function resolveCwd(input, options, platform) {
  const api = pathApi(platform);
  const toolInput = isPlainObject(input?.tool_input) ? input.tool_input : {};
  const candidates = [
    ...WORKDIR_KEYS.map((key) => toolInput[key]),
    input?.cwd,
    options?.cwd,
  ];
  for (const candidate of candidates) {
    const text = asString(candidate).trim();
    if (text !== '' && api.isAbsolute(text)) return api.normalize(text);
  }
  return process.cwd();
}

/**
 * 处理一次 `PreToolUse`。
 *
 * 本函数**永不抛异常**：任何内部错误都折成 deny 输出（fail-closed）。
 *
 * @param {object} input Hook stdin 解析后的对象
 * @param {object} [options]
 * @param {'claude-code'|'codex'|'unknown'|'claude'} [options.host]
 * @param {'balanced'|'strict'|'observe'} [options.mode]
 * @param {object} [options.config] `readHookConfig` 的产物（或同形的 `{mode}`）
 * @param {boolean} [options.interactiveAsk] 显式声明「有可交互确认通道」（默认仅 Claude Code 视为有）
 * @param {boolean} [options.measure] 是否做现场规模测算（默认只对 ask / soft-delete 做）
 * @param {string} [options.cwd] 宿主工作目录覆盖（测试与宿主适配用）
 * @returns {{host:string, mode:string, decision:'allow'|'deny'|'ask', exitCode:0, stdout:string,
 *   output:object|null, reason:string, tool?:string, kind?:string,
 *   verdict?:{action:string, originalAction:string, reason:string, ruleIds:string[], findingCount:number},
 *   failClosed?:string}}
 */
export function handlePreToolUseHook(input, options = {}) {
  const platform = options.platform ?? process.platform;
  const mode = resolveMode(options);
  let host = HOOK_HOSTS.UNKNOWN;
  try {
    host = detectHookHost(input, { ...options, platform });
    if (!isPlainObject(input)) return failClosedResult('stdin-shape', host, mode);

    // 子代理没有可交互通道 ⇒ 一律 fail-closed（连 observe 也不放过：它连人都联系不上）。
    const subagent = subagentEvidenceOf(input);
    if (subagent !== '') {
      return failClosedResult('subagent', host, mode, { subagentField: subagent, tool: normalizedToolName(input?.tool_name) });
    }

    const normalized = normalizeHookToolCall(input, { ...options, host, platform });
    const meta = { tool: normalized.tool, kind: normalized.kind };
    if (normalized.ok === false) {
      return failClosedResult(normalized.error || 'unparsable-call', normalized.host, mode, meta);
    }

    // observe 档：只观测不拦（core 已把 action 折成 allow，这里再显式兜一层，语义写死）。
    if (mode === 'observe') return allowResult(normalized.host, mode, meta);
    // 确实不在判定面内（Glob / Grep / 空命令）：不拦。
    if (normalized.calls.length === 0) return allowResult(normalized.host, mode, meta);

    const context = {
      mode,
      cwd: resolveCwd(input, options, platform),
      env: isPlainObject(options.env) ? options.env : process.env,
      platform,
    };
    const verdict = strictestVerdict(normalized.calls.map((call) => evaluateCall(call, context)));
    const withVerdict = { ...meta, verdict: summarizeVerdict(verdict) };
    const action = asString(verdict?.action);

    if (action === 'allow') return allowResult(normalized.host, mode, withVerdict);

    if (action === 'ask') {
      // 只有「宿主确证是 Claude Code」且「允许交互」时才把问题交回给人；
      // Codex 不支持 ask（实测字符串：unsupported permissionDecision:ask），必须走同一个降级出口。
      const interactive = options.interactiveAsk === undefined
        ? normalized.host === HOOK_HOSTS.CLAUDE_CODE
        : options.interactiveAsk === true;
      if (interactive) {
        return decisionResult('ask', reasonOf(verdict, 'ask', options), normalized.host, mode, withVerdict);
      }
      return degradeToDeny(verdict, normalized.host, mode, withVerdict, options);
    }

    // soft-delete / deny / 未知 action：全部经同一个降级出口转成不可放行的 deny。
    return degradeToDeny(verdict, normalized.host, mode, withVerdict, options);
  } catch {
    return failClosedResult('internal-error', host, normalizeEvaluateMode(mode));
  }
}

/**
 * 单一降级出口：把「需要人 / 需要保险箱」的裁决折成 deny。
 *
 * 一条实现同时服务 `ask`（无交互通道）与 `soft-delete`（不做物理删除），
 * 避免两条分支各写一份文案与映射逻辑（那是两套同义实现，早晚漂移）。
 */
function degradeToDeny(verdict, host, mode, extra, options) {
  const action = asString(verdict?.action);
  const guidanceKey = action === 'soft-delete' ? 'soft-delete' : (action === 'ask' ? 'ask-unavailable' : 'deny');
  return decisionResult('deny', reasonOf(verdict, guidanceKey, options), host, mode, {
    ...extra,
    degradedFrom: action,
  });
}

// ── 8. 配置读取（`--config`）────────────────────────────

/**
 * 读取守卫配置文件（与 `<dshHome>/guardian-config.json` 同一份 schema）。
 *
 * 本适配层只消费 `mode`：`allowRoots` / `protectedRoots` 属于 DSH 宿主侧的策略装配
 * （由 `src/plugin/config-store.mjs` 校验后交给 `core/policy.mjs`），Hook 进程不自己重建第二套策略，
 * 以免出现「面板里改了允许根、Hook 侧另有一份口径」的分叉。
 *
 * **永不抛异常**：读不到 / 格式坏掉时给默认档位 + 一条 warning，绝不因配置损坏而放宽守卫。
 *
 * @param {string} configPath 配置文件路径
 * @param {{fsApi?:{readFileSync?:Function}}} [options]
 * @returns {{mode?:string, source:string, warnings:string[]}}
 */
export function readHookConfig(configPath, options = {}) {
  const source = asString(configPath).trim();
  const warnings = [];
  if (source === '') return { source, warnings };
  const readFile = typeof options?.fsApi?.readFileSync === 'function' ? options.fsApi.readFileSync : readFileSync;
  let text;
  try {
    text = readFile(source, 'utf8');
  } catch (error) {
    warnings.push(`${CONFIG_WARNING_PREFIX}读取失败（${clip(asString(error?.message ?? error), 160)}），已退回默认档位。`);
    return { source, warnings };
  }
  let parsed;
  try {
    parsed = JSON.parse(typeof text === 'string' ? text.replace(/^\uFEFF/, '') : '');
  } catch {
    warnings.push(`${CONFIG_WARNING_PREFIX}不是合法 JSON，已退回默认档位（不会因配置损坏而放宽守卫）。`);
    return { source, warnings };
  }
  if (!isPlainObject(parsed)) {
    warnings.push(`${CONFIG_WARNING_PREFIX}顶层不是对象，已退回默认档位。`);
    return { source, warnings };
  }
  if (!Object.hasOwn(parsed, 'mode')) return { source, warnings };
  if (!EVALUATE_MODES.includes(asString(parsed.mode))) {
    warnings.push(`${CONFIG_WARNING_PREFIX}档位取值不合法，已退回默认档位。`);
    return { source, warnings };
  }
  return { mode: asString(parsed.mode), source, warnings };
}

// ── 9. 配置片段生成 ────────────────────────────────────

/** 默认 bin 名（由入口包卡在 `package.json` 的 `bin` 里声明为 `dsh-guardian-hook`）。 */
const DEFAULT_BIN = 'dsh-guardian-hook';

/** Claude Code matcher：覆盖全部会被判定面的工具（大小写敏感的真实工具名）。 */
const CLAUDE_MATCHER = 'Bash|PowerShell|Read|Write|Edit|MultiEdit|NotebookEdit';

/** Codex CLI matcher：shell 族 + 补丁 + 原生文件工具。 */
const CODEX_MATCHER = 'shell|local_shell|exec_command|apply_patch|read_file|write_file|edit_file';

function hookCommandOf(host, options) {
  const bin = asString(options.bin).trim() !== '' ? asString(options.bin).trim() : DEFAULT_BIN;
  const prefix = asString(options.commandPrefix).trim();
  return `${prefix === '' ? '' : `${prefix} `}${bin} --host ${host}`;
}

/**
 * 生成可直接粘进 `.claude/settings.json`（或 `~/.claude/settings.json`）的片段。
 *
 * @param {{bin?:string, matcher?:string, timeoutSeconds?:number, commandPrefix?:string}} [options]
 * @returns {{hooks:{PreToolUse:Array<object>}}}
 */
export function generateClaudeSettingsSnippet(options = {}) {
  const timeout = Number.isFinite(options.timeoutSeconds) ? Math.max(1, Math.trunc(options.timeoutSeconds)) : 20;
  return {
    hooks: {
      [HOOK_EVENT_NAME]: [
        {
          matcher: asString(options.matcher).trim() !== '' ? asString(options.matcher).trim() : CLAUDE_MATCHER,
          hooks: [
            {
              type: 'command',
              command: hookCommandOf(HOOK_HOSTS.CLAUDE_CODE, options),
              // Claude Code 官方字段名是 `timeout`（秒）。
              timeout,
            },
          ],
        },
      ],
    },
  };
}

/**
 * 生成可直接粘进 Codex CLI `hooks.json` 的片段。
 *
 * 只写 `type` 与 `command`：Codex 的 handler 是内部 tagged enum，多写一个它不认识的键就整体解析失败
 * （宁可少写，让默认值兜住）。
 *
 * @param {{bin?:string, matcher?:string, commandPrefix?:string}} [options]
 * @returns {{hooks:{PreToolUse:Array<object>}}}
 */
export function generateCodexHooksSnippet(options = {}) {
  return {
    hooks: {
      [HOOK_EVENT_NAME]: [
        {
          matcher: asString(options.matcher).trim() !== '' ? asString(options.matcher).trim() : CODEX_MATCHER,
          hooks: [
            {
              type: 'command',
              command: hookCommandOf(HOOK_HOSTS.CODEX, options),
            },
          ],
        },
      ],
    },
  };
}

/** 供 CLI `--print-config` 用：两个宿主的片段一次给全（按 `--host` 过滤由 CLI 负责）。 */
export function generateHookSnippets(options = {}) {
  return {
    [HOOK_HOSTS.CLAUDE_CODE]: generateClaudeSettingsSnippet(options),
    [HOOK_HOSTS.CODEX]: generateCodexHooksSnippet(options),
  };
}
