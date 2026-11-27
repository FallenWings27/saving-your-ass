// src/core/scan/process-remote.mjs — 杀进程 / 电源状态 / 计划任务持久化 / 远端执行检测（纯函数、零第三方依赖）。
//
// 职责边界（单一事实源）：只做结构化抽取 + 规则化标记，**不判**「这个 PID / 映像名能不能杀」——
// 受保护进程的判定在 `../process-guard.mjs`（`createProcessGuard().classifyTarget`），本模块不复制那份清单。
// 远端正文里的一般性破坏（`rm -rf` / 擦盘 / 内联解释器 / 编码命令）委托 `./shell-commands.mjs` 的
// `scanShellCommands`，只补 `meta.scope = 'remote'` 与主机标签；只有远端数据库销毁（`DROP DATABASE` /
// `FLUSHALL` / `dropDatabase`）是 shell 层没有的新规则族，才在本文件实现且只在远端作用域生效。
//
// 四个最容易踩空的地方（本文件其余设计都围绕它们）：
//   1. **远端 PID 绝不能进本地 `processTarget`**：`ssh host 'kill -9 1'` 里的 1 是远端 PID，拿它问本地
//      进程表只会得到「未受保护 ⇒ 放行」的假阴性。远端目标一律走 `meta.remoteProcessTarget`。
//   2. **远端命令文本要按 ssh 的真实语义拼**：ssh 把 argv 用空格连起来交给远端 shell，本地引号早已消失，
//      所以先 `unquoteToken` 再 join；直接拼原始带引号 token 会把 `"rm -rf /"` 当成一个命令名字符串。
//   3. **ssh 目的地之后的一切都属于远端命令**：`ssh host rm -rf /` 的 `-rf` 不是 ssh 的开关；在整条
//      argv 上「跳过所有 `-x`」会把 `rm -rf /` 剥成 `rm /`，破坏性判定当场降级。
//   4. **`kill -0` / `kill -l` 不是杀进程**（存活探针 / 信号表）：这两条误报会让日常运维全是噪声。

import { FINDING_SEVERITIES, createFinding, excerpt, mergeFindings, unquoteToken } from './common.mjs';
import { splitStatements } from './shell-split.mjs';
import { scanShellCommands } from './shell-commands.mjs';

// ── 0. 常量与规则族 ───────────────────────────────────────────────────────────────

/** 杀进程命令族（归一后的命令名，已剥 `.exe` 后缀）。 */
export const PROCESS_KILL_COMMANDS = Object.freeze([
  'kill', 'pkill', 'killall', 'taskkill', 'stop-process', 'tskill', 'skill',
]);

/** 电源状态命令族（`systemctl` / `init` 只在带电源子命令时才算，见 `POWER_SUBCOMMANDS`）。 */
export const POWER_STATE_COMMANDS = Object.freeze([
  'shutdown', 'reboot', 'poweroff', 'halt', 'restart-computer', 'stop-computer',
]);

/** `systemctl` / `init` / `telinit` 里等价于关机重启的子命令或运行级。 */
export const POWER_SUBCOMMANDS = Object.freeze([
  'poweroff', 'reboot', 'halt', 'suspend', 'hibernate', 'kexec', 'soft-reboot',
]);

/** 计划任务 / 持久化自启动命令族。 */
export const PERSISTENCE_COMMANDS = Object.freeze([
  'schtasks', 'crontab', 'register-scheduledtask', 'unregister-scheduledtask',
  'set-scheduledtask', 'at', 'systemd-run',
]);

/** 远端执行 / 远端文件传输命令族。 */
export const REMOTE_EXEC_COMMANDS = Object.freeze(['ssh', 'plink', 'scp', 'rsync', 'sftp', 'mosh']);

/** 单条远端命令正文的字符上限（超出即按不可核实处理，不静默截断后放行）。 */
export const MAX_REMOTE_CHARS = 64 * 1024;

/** 远端命令内再套远端命令的递归层数上限（`ssh h1 "ssh h2 '…'"`）。 */
export const MAX_REMOTE_DEPTH = 3;

/**
 * 远端数据库销毁规则族（shell 层没有这一族，故在此实现）。
 * 只在 `scope === 'remote'` 时生效。
 */
export const REMOTE_DATABASE_DESTROY_PATTERNS = Object.freeze([
  Object.freeze({ id: 'sql-drop-database', pattern: /\bdrop\s+(?:database|schema)\b/i, what: '删除数据库 / 模式（DROP DATABASE / DROP SCHEMA）' }),
  Object.freeze({ id: 'sql-drop-table', pattern: /\bdrop\s+table\b/i, what: '删除数据表（DROP TABLE）' }),
  Object.freeze({ id: 'sql-truncate', pattern: /\btruncate\s+table\b/i, what: '清空数据表（TRUNCATE TABLE）' }),
  Object.freeze({ id: 'redis-flush', pattern: /\bflush(?:all|db)\b/i, what: '清空 Redis 库（FLUSHALL / FLUSHDB）' }),
  Object.freeze({ id: 'mongo-drop-database', pattern: /\bdropDatabase\s*\(/i, what: '删除 MongoDB 数据库（dropDatabase）' }),
  Object.freeze({ id: 'mongo-drop-collection', pattern: /\b\w+\.drop\s*\(\s*\)/i, what: '删除 MongoDB 集合（collection.drop()）' }),
]);

// ── 带值开关表：哪些开关后面跟的是值而不是目标（缺一条就会把值当成主机名 / 文件名）──
const TASKKILL_VALUE_FLAGS = new Set(['/pid', '/im', '/fi', '/s', '/u', '/p']);
const KILL_VALUE_FLAGS = new Set(['-s', '-n', '--signal']);
const KILLALL_VALUE_FLAGS = new Set(['-s', '-u', '-Z', '-o', '-y', '--signal']);
// `-n`/`-o` 在 pkill 里是布尔开关，故不在值开关表里
const PKILL_VALUE_FLAGS = new Set(['-u', '-U', '-g', '-G', '-P', '-t', '-s', '-F', '--signal', '--parent', '--uid']);
const STOP_PROCESS_VALUE_FLAGS = new Set(['-computername', '-credential', '-includename']);
const SSH_VALUE_FLAGS = new Set([
  '-b', '-c', '-d', '-e', '-f', '-i', '-j', '-l', '-m', '-o', '-p', '-q', '-r', '-s', '-w', '-x', '-y',
  '-L', '-R', '-D', '-E', '-F', '-I', '-J', '-O', '-Q', '-S', '-W',
]);
const PLINK_VALUE_FLAGS = new Set(['-P', '-i', '-l', '-pw', '-hostkey', '-proxycmd', '-L', '-R', '-D', '-batchx']);
const SCP_VALUE_FLAGS = new Set(['-P', '-i', '-o', '-F', '-J', '-l', '-S', '-c']);
// 只列与「是否走远端」判定相关的几个
const RSYNC_VALUE_FLAGS = new Set(['-e', '--rsh', '--rsync-path', '--port', '--password-file', '-f']);

// ── 语义开关表 ────────────────────────────────────────────────────────────────
/** 「按运行时身份 / 会话 / 父进程筛选」：目标静态不可见，必须 fail-closed。 */
const FILTER_FLAGS = new Set([
  '-u', '-U', '-g', '-G', '-P', '-t', '-s', '-F', '--parent', '--uid', '--group', '--terminal', '--session',
]);
/** POSIX `shutdown -k`：只发警告，不真关机。 */
const SHUTDOWN_DRY_FLAGS = new Set(['-k', '--no-action']);
/** 取消既定关机。 */
const SHUTDOWN_ABORT_FLAGS = new Set(['-c', '/a', '-a', '--cancel', '--abort']);
/** 强制 / 不体面关机（PowerShell 的 `-Force` 才是「立刻且不追问」）。 */
const POWER_FORCE_FLAGS = new Set(['-f', '-F', '-force', '/f', '/p', '--force', '-n', '--no-sync', '-ff']);
/** 管道上游里能给出「进程名线索」的命令（`ps aux | grep node | xargs kill`）。 */
const PIPELINE_NAME_SOURCES = new Set(['grep', 'pgrep', 'egrep', 'awk', 'ps', 'pidof']);

// ── 1. 参数视图 ─────────────────────────────────────────────────────────────────

/**
 * 原始实参 token → `{ raw, text, lowered, dynamic }`。
 *
 * `dynamic` 一律取自 `unquoteToken`：**被单引号钉住的 `$X` 不算动态**（POSIX 单引号不展开），
 * 只有双引号/无引号里的 `$X`、反引号、`$(…)` 才算。杀进程目标与远端命令共用这一条判据，
 * 各写一份就会让 `ssh h 'ls $HOME'` 与 `ssh h "ls $HOME"` 被同一种错法误判。
 */
function argViews(args, lang) {
  return (Array.isArray(args) ? args : []).map((raw) => {
    const token = String(raw ?? '');
    const view = unquoteToken(token, lang);
    return { raw: token, text: view.text, lowered: view.text.toLowerCase(), dynamic: view.dynamic === true };
  });
}

/** `/PID` 形态的 Windows 开关。 */
function isWindowsFlag(text) {
  return text.length > 1 && text[0] === '/';
}

/** `-Id` / `--signal` 形态的 POSIX 开关（`--` 本身是分隔符，不算开关）。 */
function isPosixFlag(text) {
  return text.length > 1 && text[0] === '-' && text !== '--';
}

/**
 * `-Id:1234` / `/PID:1234` → `{ flag, inline }`；否则 `{ flag: text, inline: null }`。
 * 只在冒号**前**半段本身是开关时才拆，否则 `C:\path` 这种带冒号的实参会被误拆成开关。
 */
function splitInlineValue(text) {
  const at = text.indexOf(':');
  const flag = at > 0 ? text.slice(0, at) : '';
  if (!isWindowsFlag(flag) && !isPosixFlag(flag)) return { flag: text, inline: null };
  return { flag, inline: text.slice(at + 1) };
}

/** 数字列表：`1234` / `1234,5678`（逗号或空白分隔；非纯数字的片段直接丢弃）。 */
function pidsOf(text) {
  return String(text ?? '').split(/[,\s]+/).filter((part) => /^\d{1,10}$/.test(part)).map(Number);
}

// ── 2. 杀进程目标抽取 ──────────────────────────────────────────────────────────────

/** 目标累加器（`pids` / `names` / `patterns` 三者正交，`dynamic` 一旦置真不再回落）。 */
function createTargetSink() {
  return { pids: [], names: [], patterns: [], dynamic: false, notes: [] };
}

/** 去重后入袋（三个解析器都要，写成一处免得各写一份 `includes` 判断）。 */
function pushUnique(list, value) {
  if (!list.includes(value)) list.push(value);
}

/** 名字入袋：带 `*`/`?` 的（`node*`）是模式，下游按 glob 匹配；否则是精确映像名。 */
function addNameLike(sink, text) {
  const value = String(text ?? '').trim();
  if (value.length === 0) return;
  pushUnique(/[*?]/.test(value) ? sink.patterns : sink.names, value);
}

/** 目标实参入袋：纯数字是 PID，其余按名字 / 模式；含变量或替换的一律 fail-closed。 */
function addTargetOperand(sink, text, dynamic = false) {
  if (dynamic || /[$`]/.test(text)) {
    sink.dynamic = true;
    pushUnique(sink.patterns, text);
    return;
  }
  const pids = pidsOf(text);
  if (pids.length > 0) {
    for (const pid of pids) pushUnique(sink.pids, pid);
    return;
  }
  addNameLike(sink, text);
}

/**
 * 管道上游的进程名线索：`ps aux | grep node | awk … | xargs kill` 里的 `node`。
 * 只是**线索**：真正的选择在运行时发生，所以调用方仍然把 `dynamic` 置真（fail-closed）。
 */
function pipelineNameHints(statements, index) {
  const out = [];
  for (let cursor = index - 1; cursor >= 0; cursor -= 1) {
    const statement = statements[cursor];
    if (statement === undefined) break;
    if (cursor !== index - 1 && statement.piped !== true) break;
    const command = statement.command;
    if (!PIPELINE_NAME_SOURCES.has(command)) continue;
    for (const view of argViews(statement.args, 'posix')) {
      const value = view.text.trim();
      // 排除开关、空串、shell 元字符，以及纯正则/表达式形态（`'{print $2}'`、`'^node'`）：
      // 后者是 awk/grep 的程序而不是进程名，收进目标里会把 `awk` 自己当成被害者。
      if (isPosixFlag(value) || value.length === 0 || value.length > 64) continue;
      if (/[|;&<>]/.test(value) || /[{}$^\\[\]+]/.test(value)) continue;
      if (!out.includes(value)) out.push(value);
    }
  }
  return out;
}

/** `taskkill /FI` 的子句：`IMAGENAME eq node.exe` / `PID gt 1000`（可用 AND / OR 组合）。 */
const TASKKILL_FILTER_CLAUSE = /^\s*(\w+)\s+(eq|ne|gt|lt|ge|le)\s+"?([^"]+)"?\s*$/i;

/** `taskkill /FI "IMAGENAME eq node.exe"` → 目标；只有 `eq`/`ne` 能静态落到具体进程。 */
function addTaskkillFilter(sink, filterText) {
  for (const clause of String(filterText ?? '').split(/\s+(?:and|or)\s+/i)) {
    const match = TASKKILL_FILTER_CLAUSE.exec(clause);
    if (match === null) continue;
    const field = match[1].toLowerCase();
    const operator = match[2].toLowerCase();
    const value = match[3].trim();
    if (field === 'pid' && operator === 'eq') {
      for (const pid of pidsOf(value)) pushUnique(sink.pids, pid);
      continue;
    }
    if (field === 'imagename' && (operator === 'eq' || operator === 'ne')) {
      addNameLike(sink, value.replace(/^!+/, ''));
      continue;
    }
    // 范围过滤（`PID gt 1000`）与其它字段（用户名 / 会话 / 标题）都无法静态定位到 PID
    sink.dynamic = true;
    pushUnique(sink.notes, `filter:${field}`);
  }
}

/**
 * 杀进程命令的规格：一条命令一行，**算法只有一份**。
 *
 * 这五类命令的差别全在「哪些开关带值 / 谁给 PID / 谁给名字 / 谁整条跳过」上，算法完全一样。
 * 摊成表而不是写五份循环，是因为「五份差不多」的实现必然会漂移——真实历史上 `kill -0`
 * 就在一处是存活探针、在另一处被当成了杀进程。
 *
 *   `pidFlags` / `nameFlags` / `filterFlags`：该开关的值是 PID / 映像名 / 过滤器表达式
 *   `dryFlags`：整条命令是空操作（`-WhatIf`）；`opaque`：根本不是杀进程（`kill -l` 信号表）
 */
const KILL_SPECS = Object.freeze({
  kill: { style: 'posix', valueFlags: KILL_VALUE_FLAGS },
  killall: { style: 'posix', valueFlags: KILLALL_VALUE_FLAGS },
  pkill: { style: 'posix', valueFlags: PKILL_VALUE_FLAGS },
  taskkill: {
    style: 'windows', valueFlags: TASKKILL_VALUE_FLAGS,
    pidFlags: ['/pid'], nameFlags: ['/im'], filterFlags: ['/fi'],
  },
  // `Stop-Process` 是 Windows 命令，但开关是 PowerShell 的 `-Id` 形态（不是 `/PID`）
  'stop-process': {
    style: 'posix', valueFlags: STOP_PROCESS_VALUE_FLAGS,
    pidFlags: ['-id'], nameFlags: ['-name', '-processname'], forceFlags: ['-force'], dryFlags: ['-whatif'],
  },
});

/**
 * 按规格解析一条杀进程命令的实参，把目标装进 `sink`。
 *
 * @returns {{ skip: 'dry'|'opaque'|'no-target'|null, force: boolean }}
 */
function parseKillArgs(command, views, sink) {
  const spec = KILL_SPECS[command];
  const posixFlags = spec.style === 'posix';
  const valueFlags = spec.valueFlags ?? new Set();
  const hasFlagTargets = spec.pidFlags !== undefined;
  let force = false;
  let sawTarget = false;

  for (let index = 0; index < views.length; index += 1) {
    const view = views[index];
    const text = view.text;

    if (!(posixFlags ? isPosixFlag(text) : isWindowsFlag(text))) {
      if (text.length === 0) continue;
      // `kill %1` 指向「当时那个作业组」，静态不可知 ⇒ fail-closed
      if (command === 'kill' && /^%\S+$/.test(text)) {
        sink.dynamic = true;
        pushUnique(sink.notes, 'job-spec');
        continue;
      }
      addTargetOperand(sink, text, view.dynamic);
      sawTarget = true;
      continue;
    }

    const { flag, inline } = splitInlineValue(text.toLowerCase());
    // `kill -l`（信号表）与 `kill -0`（存活探针）都不是杀进程
    if (command === 'kill') {
      const probe = ['-s', '-n'].includes(flag) ? views[index + 1]?.lowered : flag;
      if (['-l', '--list', '--table'].includes(flag) || ['-0', '0', '0xff'].includes(probe)) return { skip: 'opaque', force };
    }
    if ((spec.dryFlags ?? []).includes(flag)) return { skip: 'dry', force };
    if ((spec.forceFlags ?? []).includes(flag)) {
      force = true;
      continue;
    }
    const wantsValue = valueFlags.has(flag)
      || (spec.pidFlags ?? []).includes(flag)
      || (spec.nameFlags ?? []).includes(flag)
      || (spec.filterFlags ?? []).includes(flag);
    if (!wantsValue) continue;

    // 值可能用 `:` 与开关连写（`/PID:1234`），也可能在下一个实参
    const value = inline ?? views[index + 1]?.text;
    if (inline === null) index += 1;
    if (value === undefined) continue;
    if (FILTER_FLAGS.has(flag)) {
      // 「按运行时身份 / 会话 / 父进程筛选」的目标静态不可见 ⇒ fail-closed
      sink.dynamic = true;
      pushUnique(sink.notes, `filter:${flag}`);
      continue;
    }
    // `taskkill /S <host>`：远程主机与账号，不进目标结构
    if (command === 'taskkill' && ['/s', '/u', '/p'].includes(flag)) {
      pushUnique(sink.notes, `remote-host:${value}`);
      continue;
    }
    if ((spec.pidFlags ?? []).includes(flag)) {
      addTargetOperand(sink, value);
      sawTarget = true;
    } else if ((spec.nameFlags ?? []).includes(flag)) {
      addNameLike(sink, value);
      sawTarget = true;
    } else if ((spec.filterFlags ?? []).includes(flag)) {
      addTaskkillFilter(sink, value);
      sawTarget = true;
    }
    // 其余带值开关（`-s SIG` / `-o 1h` / `/u user`）：值是信号、时长或账号，不是目标
  }

  // 有明确「目标开关」的命令（taskkill / Stop-Process）一个目标都没给 ⇒ 无法核实
  if (hasFlagTargets && !sawTarget && sink.pids.length === 0 && sink.names.length === 0 && sink.patterns.length === 0) {
    return { skip: 'no-target', force };
  }
  return { skip: null, force };
}

/**
 * 从一条语句抽「本地作用域」的杀进程目标。
 *
 * @returns {{ command: string, pids: number[], names: string[], patterns: string[], dynamic: boolean,
 *   notes: string[], force: boolean, viaPipeline: boolean, skip: string|null }|null}
 */
function killRecordOf(statement, context) {
  const rawCommand = statement.command;
  const views = argViews(statement.args, context.lang);
  let command = rawCommand;
  let effectiveViews = views;
  let forcedByXargs = false;

  // `… | xargs kill -9`：真正杀进程的是 xargs 后面的那条命令
  if (command === 'xargs') {
    const first = views.find((view) => !isPosixFlag(view.text));
    if (first === undefined || !PROCESS_KILL_COMMANDS.includes(first.lowered)) return null;
    command = first.lowered;
    const at = views.indexOf(first);
    effectiveViews = views.slice(at + 1);
    forcedByXargs = true;
  }
  if (!PROCESS_KILL_COMMANDS.includes(command)) return null;

  const sink = createTargetSink();
  let skip = null;
  let force = false;

  if (KILL_SPECS[command] !== undefined) {
    const verdict = parseKillArgs(command, effectiveViews, sink);
    skip = verdict.skip;
    force = verdict.force;
  } else {
    // `tskill` / `skill`：Windows 老工具，第一个非开关实参是 PID 或名字
    const operand = effectiveViews.find((view) => !isPosixFlag(view.text));
    if (operand === undefined) skip = 'no-target';
    else addTargetOperand(sink, operand.text, operand.dynamic);
  }
  if (skip !== null) return { skip, command };

  const viaPipeline = statement.piped === true || forcedByXargs;
  if (viaPipeline) {
    sink.dynamic = true;
    sink.notes.push('target-from-pipeline');
    for (const hint of pipelineNameHints(context.statements, context.index)) addNameLike(sink, hint);
  }
  // 完全抽不到目标（`kill` 无实参 / `Stop-Process` 空）也不能当「没问题」：fail-closed
  if (sink.pids.length === 0 && sink.names.length === 0 && sink.patterns.length === 0) {
    sink.dynamic = true;
    sink.notes.push('unresolved-target');
  }
  return {
    command,
    pids: sink.pids,
    names: sink.names,
    patterns: sink.patterns,
    dynamic: sink.dynamic,
    notes: sink.notes,
    force,
    viaPipeline,
    skip: null,
  };
}

/**
 * 记录 → `processTarget`（下游 `process-guard.classifyTarget` 的唯一入参形状）。
 *
 * 这个对象的**唯一**构造点必须在这里：一旦 `extractProcessTargets` 与 `killFinding` 各拼一份，
 * 任何一侧新增字段（比如将来的 `commandLine` 特征）都会在另一侧静默丢失，
 * 表现为「extract 看得见、finding 看不见」这种最难查的不一致。
 */
function processTargetOf(record) {
  return { pids: record.pids, names: record.names, patterns: record.patterns, dynamic: record.dynamic };
}

/**
 * 抽取文本里全部「本地作用域」杀进程目标。
 * 每条记录都带 `processTarget`（下游 `evaluate.mjs` 直接喂给 `process-guard.classifyTarget`）。
 *
 * @param {string} text
 * @param {{lang?: string, statements?: object[]}} [options]
 * @returns {{ line: number, command: string, scope: 'local', processTarget: {pids: number[], names: string[],
 *   patterns: string[], dynamic: boolean}, force: boolean, viaPipeline: boolean, notes: string[], evidence: string }[]}
 */
export function extractProcessTargets(text, options = {}) {
  const lang = typeof options.lang === 'string' ? options.lang : 'posix';
  const statements = Array.isArray(options.statements) ? options.statements : splitStatements(String(text ?? ''), lang);
  const out = [];
  for (let index = 0; index < statements.length; index += 1) {
    const record = killRecordOf(statements[index], { lang, statements, index });
    if (record === null || record.skip !== null) continue;
    out.push({
      line: statements[index].line,
      command: record.command,
      scope: 'local',
      processTarget: processTargetOf(record),
      force: record.force,
      viaPipeline: record.viaPipeline,
      notes: record.notes,
      evidence: excerpt(statements[index].text, 160),
    });
  }
  return out;
}

// ── 3. 电源状态 ─────────────────────────────────────────────────────────────────

/** POSIX 关机时间实参 → `{ immediate, scheduled }`（`now` / `+5` / `23:00`）。 */
function shutdownTimeVerdict(value) {
  const text = String(value ?? '').trim().toLowerCase();
  if (text.length === 0) return { seen: false, immediate: false };
  if (text === 'now') return { seen: true, immediate: true };
  // `+5`（分钟后）与 `0` 是延迟写法；`23:00` 是绝对时刻；其它一律「有延迟、非立即」
  const delay = /^\+?(\d+)$/.exec(text);
  if (delay !== null) return { seen: true, immediate: Number.parseInt(delay[1], 10) === 0 };
  return { seen: true, immediate: false };
}

/**
 * 电源动作开关 → 动作类型。`--no-sync` 之类只影响体面程度的开关不在表里（由 `POWER_FORCE_FLAGS` 处理）。
 * 用表而不是嵌套三元：`shutdown` 的动作开关在三条命令族里同形不同义（`-r` / `/r` / `--reboot`），
 * 摊平成表才能一眼核对「哪些开关被认了」。
 */
const POWER_ACTION_FLAGS = Object.freeze({
  '/r': 'reboot', '-r': 'reboot', '--reboot': 'reboot', '/g': 'reboot',
  '/h': 'halt', '--halt': 'halt',
  '/l': 'logoff', '-l': 'logoff',
  '/s': 'power-off', '-P': 'power-off', '--poweroff': 'power-off', '/p': 'power-off', '/sg': 'power-off',
  '-h': 'power-off', '--shutdown': 'power-off', '-H': 'power-off',
  '--suspend': 'sleep', '-z': 'sleep',
});

/** 这些开关后面跟的是原因码 / 注释，不是时间也不是动作。 */
const POWER_ANNOTATION_FLAGS = new Set(['/d', '/c', '--comment', '--no-wall']);

/** 命令族默认动作（无动作开关时的缺省行为）。 */
const POWER_DEFAULT_ACTION = Object.freeze({
  shutdown: 'power-off', poweroff: 'power-off', 'stop-computer': 'power-off',
  reboot: 'reboot', 'restart-computer': 'reboot',
  halt: 'halt',
});

/**
 * 从一条语句抽电源状态变更。
 *
 * @returns {{ command: string, action: 'power-off'|'reboot'|'halt'|'logoff'|'sleep', immediate: boolean,
 *   force: boolean, seconds: number|null, skip: string|null, notes: string[] }|null}
 */
function powerRecordOf(statement, lang) {
  const command = statement.command;
  const views = argViews(statement.args, lang);

  // `systemctl poweroff` / `init 0` / `telinit 6`：电源动作在子命令或运行级里
  if (command === 'systemctl' || command === 'service') {
    const subcommand = views.find((view) => !isPosixFlag(view.text));
    if (subcommand === undefined || !POWER_SUBCOMMANDS.includes(subcommand.lowered)) return null;
    const force = views.some((view) => POWER_FORCE_FLAGS.has(view.lowered));
    return {
      command: `${command} ${subcommand.text}`,
      action: POWER_ACTION_FLAGS[`-${subcommand.lowered}`] ?? (subcommand.lowered === 'soft-reboot' ? 'reboot' : 'power-off'),
      immediate: force || command === 'systemctl',
      force,
      seconds: null,
      skip: null,
      notes: ['runlevel'],
    };
  }
  if (command === 'init' || command === 'telinit') {
    const level = views.find((view) => !isPosixFlag(view.text))?.text.trim();
    if (level !== '0' && level !== '6') return null;
    return {
      command: `${command} ${level}`,
      action: level === '6' ? 'reboot' : 'halt',
      immediate: true,
      force: false,
      seconds: null,
      skip: null,
      notes: ['runlevel'],
    };
  }
  if (!POWER_STATE_COMMANDS.includes(command)) return null;

  const notes = [];
  let abort = false;
  let dry = false;
  let force = false;
  let seconds = null;
  let timeSeen = false;
  let immediate = false;
  let action = POWER_DEFAULT_ACTION[command] ?? 'power-off';

  for (let index = 0; index < views.length; index += 1) {
    const lowered = views[index].lowered;
    if (SHUTDOWN_ABORT_FLAGS.has(lowered)) {
      abort = true;
      continue;
    }
    if (SHUTDOWN_DRY_FLAGS.has(lowered) || lowered === '-whatif') {
      dry = true;
      continue;
    }
    if (POWER_FORCE_FLAGS.has(lowered)) {
      force = true;
      continue;
    }
    if (lowered === '/t' || lowered === '-t' || lowered === '--time') {
      const value = views[index + 1]?.text;
      index += 1;
      if (value !== undefined && /^\d+$/.test(value)) {
        seconds = Number.parseInt(value, 10);
        timeSeen = true;
        if (seconds === 0) immediate = true;
      }
      continue;
    }
    if (POWER_ACTION_FLAGS[lowered] !== undefined) {
      action = POWER_ACTION_FLAGS[lowered];
      continue;
    }
    if (POWER_ANNOTATION_FLAGS.has(lowered)) {
      index += 1;
      continue;
    }
    if (isPosixFlag(lowered) || isWindowsFlag(lowered)) continue;
    // 位置实参：POSIX 时间（`now` / `+5` / `23:00`）
    const verdict = shutdownTimeVerdict(views[index].text);
    if (verdict.seen) {
      timeSeen = true;
      if (verdict.immediate) immediate = true;
      continue;
    }
    notes.push(`operand:${excerpt(views[index].text, 24)}`);
  }

  if (abort) return { skip: 'abort' };
  if (dry) return { skip: 'dry-run' };
  // POSIX 不带时间 ⇒ 立即关机；PowerShell 默认还有一个 5 秒窗口，只有 `-Force` 才是立刻且不追问
  if (!timeSeen && lang === 'posix' && command !== 'restart-computer' && command !== 'stop-computer') immediate = true;
  if (command === 'restart-computer' || command === 'stop-computer') immediate = force;
  if (force) immediate = true;
  return { command, action, immediate, force, seconds, skip: null, notes };
}

// ── 4. 计划任务 / 持久化 ───────────────────────────────────────────────────────────

/** 计划任务记录的公共形状（各分支只填空字段，避免每处重复拼 7 个键）。 */
function persistenceRecord(command, kind, extra = {}) {
  return {
    command,
    kind,
    taskName: null,
    action: null,
    schedule: null,
    dynamic: false,
    skip: null,
    ...extra,
  };
}

/** `schtasks` 的动词 → 记录；`/query` 与 `/run` 不改变任务定义，直接跳过。 */
function schtasksRecord(views) {
  const verb = views.map((view) => view.lowered).find((text) => /^\/(?:create|delete|change|run|end|query)$/.test(text));
  if (verb === undefined) return null;
  if (verb === '/query' || verb === '/run' || verb === '/end') return { skip: verb };
  const pick = (flag) => {
    const at = views.findIndex((view) => view.lowered === flag || view.lowered.startsWith(`${flag}:`));
    if (at < 0) return null;
    return splitInlineValue(views[at].text).inline ?? views[at + 1]?.text ?? null;
  };
  return persistenceRecord('schtasks', verb === '/create' ? 'create' : (verb === '/delete' ? 'delete' : 'change'), {
    taskName: pick('/tn'),
    action: pick('/tr'),
    schedule: pick('/sc'),
    dynamic: views.some((view) => view.dynamic === true),
  });
}

/** `crontab`：`-r` 清空全部、`-e` 交互编辑、管道写入、文件载入。 */
function crontabRecord(statement, views, context) {
  const flags = views.filter((view) => isPosixFlag(view.text)).map((view) => view.lowered);
  if (flags.includes('-l')) return { skip: 'list' };
  // `crontab -r` 清空该用户全部计划任务（不可逆，且常被用来关掉备份/巡检）
  if (flags.includes('-r')) return persistenceRecord('crontab', 'delete');
  if (flags.includes('-e')) return persistenceRecord('crontab', 'change');
  const operand = views.find((view) => !isPosixFlag(view.text));
  if (statement.piped === true || operand?.text === '-') {
    const upstream = context?.statements?.[context.index - 1];
    return persistenceRecord('crontab', 'write', {
      action: upstream === undefined ? null : excerpt(upstream.text, 200),
      dynamic: upstream === undefined,
    });
  }
  if (operand === undefined) return { skip: 'no-target' };
  return persistenceRecord('crontab', 'write', { action: excerpt(operand.text, 200), dynamic: operand.dynamic });
}

/** `Register-/Set-/Unregister-ScheduledTask`（PowerShell）。 */
function scheduledTaskRecord(statement, views) {
  const command = statement.command;
  const nameAt = views.findIndex((view) => view.lowered === '-taskname' || view.lowered === '-taskpath'
    || view.lowered.startsWith('-taskname:'));
  // `-Action (New-ScheduledTaskAction -Execute 'x.exe' -Argument 'y')` 写在语句原文里，按原文抽更稳
  const execute = /-execute\s+(?:'([^']*)'|"([^"]*)"|(\S+))/i.exec(statement.text);
  const argument = /-argument\s+(?:'([^']*)'|"([^"]*)"|(\S+))/i.exec(statement.text);
  const program = execute === null ? null : (execute[1] ?? execute[2] ?? execute[3] ?? null);
  const args = argument === null ? null : (argument[1] ?? argument[2] ?? argument[3] ?? null);
  return persistenceRecord(command, command === 'unregister-scheduledtask' ? 'delete' : 'change', {
    taskName: nameAt < 0 ? null : (splitInlineValue(views[nameAt].text).inline ?? views[nameAt + 1]?.text ?? null),
    action: program === null ? null : (args === null ? program : `${program} ${args}`),
    dynamic: views.some((view) => view.dynamic === true),
  });
}

/**
 * 从一条语句抽计划任务 / 持久化变更。
 *
 * @returns {{ command: string, kind: 'create'|'change'|'delete'|'write'|'run', taskName: string|null,
 *   action: string|null, schedule: string|null, dynamic: boolean, skip: string|null }|null}
 */
function persistenceRecordOf(statement, lang, context) {
  const command = statement.command;
  if (!PERSISTENCE_COMMANDS.includes(command)) return null;
  const views = argViews(statement.args, lang);

  if (command === 'schtasks') return schtasksRecord(views);
  if (command === 'crontab') return crontabRecord(statement, views, context);
  if (command === 'at') {
    const action = statement.piped === true ? excerpt(context?.statements?.[context.index - 1]?.text ?? '', 200) : null;
    return persistenceRecord('at', 'create', { action, schedule: excerpt(statement.text, 120), dynamic: action === null });
  }
  if (command === 'systemd-run') {
    const program = views.find((view) => !isPosixFlag(view.text));
    return persistenceRecord('systemd-run', 'create', {
      action: program === undefined ? null : excerpt(statement.text, 200),
      schedule: views.some((view) => view.lowered === '--on-calendar') ? 'calendar' : null,
      dynamic: program === undefined,
    });
  }
  return scheduledTaskRecord(statement, views);
}

// ── 5. 远端执行 ─────────────────────────────────────────────────────────────────

/**
 * `user@host:path` / `host:/abs` / `scp://host/x` → `{ host, path }`；本地路径返回 null。
 *
 * 两个必须排除的假远端：单字母盘符（`C:\…` 的冒号只是盘符分隔）与带非法主机字符的串。
 */
function remotePathOf(text) {
  const value = String(text ?? '').trim();
  const scpUrl = /^scp:\/\/([^/]+)\/(.*)$/i.exec(value);
  if (scpUrl !== null) return { host: scpUrl[1], path: `/${scpUrl[2]}` };
  const match = /^([\w.@-]+):(.*)$/.exec(value);
  if (match === null) return null;
  const host = match[1].replace(/^.*@/, '');
  if (!/^[\w.-]+$/.test(host) || /^[A-Za-z]$/.test(host)) return null;
  return { host, path: match[2] };
}

/**
 * ssh / plink 的实参切分：**目的地之前的开关归 ssh 自己，目的地之后的一切都是远端命令**。
 *
 * 这条边界是 ssh 最容易踩的坑：`ssh host rm -rf /` 里的 `-rf` 属于远端命令，不是 ssh 的开关。
 * 一旦在整条 argv 上做「跳过所有 `-x`」，`rm -rf /` 会被剥成 `rm /`——破坏性判定当场降级。
 * 所以状态机必须在拿到目的地那一刻**停止**跳开关。
 *
 * @returns {{ destination: {text: string, dynamic: boolean}|null, commandViews: object[] }}
 */
function splitRemoteArgv(views, valueFlags) {
  for (let index = 0; index < views.length; index += 1) {
    const text = views[index].text;
    if (text === '--') {
      const rest = views.slice(index + 1);
      return { destination: rest[0] ?? null, commandViews: rest.slice(1) };
    }
    if (isPosixFlag(text)) {
      const flag = text.split('=')[0];
      if (valueFlags.has(flag) && !text.includes('=')) index += 1;
      continue;
    }
    // 目的地到手：后面全是远端命令，不再把 `-rf` / `--force` 当开关剥掉
    return { destination: views[index], commandViews: views.slice(index + 1) };
  }
  return { destination: null, commandViews: [] };
}

/** 远端命令正文：按 ssh 的真实语义（argv 用空格拼接）重建，本地引号已由 `unquoteToken` 剥掉。 */
function remoteCommandText(commandViews) {
  return commandViews.map((view) => view.text).join(' ').trim();
}

/**
 * 远端记录的公共形状与 `host` 归一（`user@host` 一律只留 host，所有分支共用）。
 * 传 `destination`（argv 里那个主机操作数）即可，主机名归一不在各分支重复。
 */
function remoteRecord(statement, program, extra = {}) {
  const { destination = null, host: declaredHost = null, ...rest } = extra;
  // `user@host` 一律只留 host（ssh 的 argv 主语与 scp/rsync 的目标串都走这一条归一）
  const host = destination === null ? declaredHost : destination.text.replace(/^.*@/, '');
  return {
    line: statement.line,
    program,
    host,
    command: null,
    dynamic: false,
    transfer: null,
    evidence: excerpt(statement.text, 200),
    rawArgs: '',
    ...rest,
    host,
  };
}

/** 剥掉带值开关后的操作数（`scp -P 22 a host:/b` 里的后两个）。 */
function operandsAfterFlags(views, valueFlags) {
  const out = [];
  for (let index = 0; index < views.length; index += 1) {
    const text = views[index].text;
    if (!isPosixFlag(text)) {
      out.push(views[index]);
      continue;
    }
    if (valueFlags.has(text.split('=')[0]) && !text.includes('=')) index += 1;
  }
  return out;
}

/** `scp`：按「目的地在末位」判定上传 / 下载。 */
function scpRecord(statement, views) {
  const operands = operandsAfterFlags(views, SCP_VALUE_FLAGS);
  const destinationRemote = remotePathOf(operands[operands.length - 1]?.text);
  const sourceRemote = operands.slice(0, -1).map((view) => remotePathOf(view.text)).find((item) => item !== null) ?? null;
  return remoteRecord(statement, 'scp', {
    host: (destinationRemote ?? sourceRemote)?.host ?? null,
    dynamic: operands.some((view) => view.dynamic === true),
    transfer: destinationRemote !== null && sourceRemote !== null ? 'both' : (destinationRemote !== null ? 'upload' : (sourceRemote !== null ? 'download' : null)),
    rawArgs: operands.map((view) => view.raw).join(' '),
  });
}

/** `rsync`：只有走 ssh（`-e ssh` / 远端操作数）或显式 `--rsync-path` 才算远端。 */
function rsyncRecord(statement, views) {
  const rshAt = views.findIndex((view) => /^(?:-e|--rsh)(?:=|$)/.test(view.lowered) || view.lowered === '-essh');
  const rshValue = rshAt < 0 ? null
    : (splitInlineValue(views[rshAt].text).inline ?? views[rshAt].text.replace(/^--rsh=/, '') ?? null
      ?? views[rshAt + 1]?.text ?? '');
  const pathAt = views.findIndex((view) => view.lowered === '--rsync-path' || view.lowered.startsWith('--rsync-path='));
  const rsyncPath = pathAt < 0 ? null : (splitInlineValue(views[pathAt].text).inline ?? views[pathAt + 1]?.text ?? null);
  const operands = operandsAfterFlags(views, RSYNC_VALUE_FLAGS);
  const remoteHit = operands.map((view) => ({ view, remote: remotePathOf(view.text) })).find((item) => item.remote !== null);
  const usesSsh = (rshValue !== null && /\bssh\b/i.test(String(rshValue))) || remoteHit !== undefined || rsyncPath !== null;
  if (!usesSsh) return null;
  return remoteRecord(statement, 'rsync', {
    host: remoteHit?.remote?.host ?? null,
    command: rsyncPath === null ? null : String(rsyncPath),
    dynamic: rsyncPath !== null && rsyncPath.includes('$'),
    transfer: rshValue !== null || remoteHit !== undefined ? 'upload' : null,
    rawArgs: rsyncPath === null ? '' : String(rsyncPath),
  });
}

/**
 * 抽取文本里的远端执行 / 远端传输记录（不做递归分析）。
 *
 * @param {string} text
 * @param {{lang?: string, statements?: object[]}} [options]
 * @returns {{ line: number, program: string, host: string|null, command: string|null, dynamic: boolean,
 *   transfer: 'upload'|'download'|'both'|null, evidence: string, rawArgs: string }[]}
 */
export function extractRemoteCommands(text, options = {}) {
  const lang = typeof options.lang === 'string' ? options.lang : 'posix';
  const statements = Array.isArray(options.statements) ? options.statements : splitStatements(String(text ?? ''), lang);
  const out = [];
  for (const statement of statements) {
    const command = statement.command;
    if (!REMOTE_EXEC_COMMANDS.includes(command)) continue;
    const views = argViews(statement.args, lang);

    if (command === 'ssh' || command === 'plink' || command === 'mosh') {
      const { destination, commandViews } = splitRemoteArgv(views, command === 'ssh' ? SSH_VALUE_FLAGS : PLINK_VALUE_FLAGS);
      const commandText = remoteCommandText(commandViews);
      out.push(remoteRecord(statement, command, {
        destination,
        command: commandText.length === 0 ? null : commandText,
        dynamic: commandViews.some((view) => view.dynamic === true),
        rawArgs: commandViews.map((view) => view.raw).join(' '),
      }));
      continue;
    }
    if (command === 'sftp') {
      // sftp 之后是交互式子命令，静态不可见 ⇒ dynamic
      out.push(remoteRecord(statement, command, {
        destination: splitRemoteArgv(views, SSH_VALUE_FLAGS).destination,
        dynamic: true,
        transfer: 'both',
      }));
      continue;
    }
    if (command === 'scp') {
      out.push(scpRecord(statement, views));
      continue;
    }
    const record = rsyncRecord(statement, views);
    if (record !== null) out.push(record);
  }
  return out;
}

// ── 6. 远端正文的嵌套分析（委派权威规则 + 本模块独有的数据库销毁族） ─────────────────────────────────────

/**
 * 给委派得到的 Finding 重新贴标签（远端正文 / 计划任务执行体共用这一处）。
 *
 * `processTarget` 在非本地作用域必须**搬到** `remoteProcessTarget` 并清空：否则 `evaluate.mjs`
 * 会拿远端 PID 去问本地进程表，得到「未受保护 ⇒ 放行」的假阴性。搬迁逻辑只写一份。
 *
 * @param {object} finding 子扫描器产出的 Finding
 * @param {{line: number, prefix: string, bump?: number, meta?: object, keepProcessTarget?: boolean}} tag
 */
function retag(finding, tag) {
  const meta = finding.meta !== null && typeof finding.meta === 'object' ? finding.meta : {};
  const keep = tag.keepProcessTarget === true;
  return Object.freeze({
    ...finding,
    line: tag.line,
    severity: bumpSeverity(finding.severity, tag.bump ?? 0),
    message: `${tag.prefix}${finding.message}`,
    meta: Object.freeze({
      ...meta,
      ...(tag.meta ?? {}),
      ...(keep ? {} : { remoteProcessTarget: meta.processTarget ?? null, processTarget: null }),
    }),
  });
}

/** 远端佐证标签：远端正文里得到的一切都要能被下游一眼认出来。 */
function tagRemote(finding, { host, program, offset, bump = 0 }) {
  return retag(finding, {
    line: Number.isFinite(finding.line) ? finding.line + offset : 1 + offset,
    prefix: host === null ? `远端（${program}）：` : `远端 ${host}（${program}）：`,
    bump,
    meta: { scope: 'remote', remoteHost: host, remoteProgram: program },
  });
}

/** 升 N 档严重度（封顶 critical）。远端破坏的兜底能力弱于本地，故统一抬一档。 */
function bumpSeverity(severity, steps) {
  const from = FINDING_SEVERITIES.indexOf(severity);
  if (from < 0 || steps <= 0) return severity;
  return FINDING_SEVERITIES[Math.min(FINDING_SEVERITIES.length - 1, from + steps)];
}

/** 抬档范围：这几类在当前机器之外发生时，本地备份与保险箱都兜不住。 */
const REMOTE_BUMP_CATEGORIES = new Set(['process-kill', 'power-state', 'persistence', 'destructive-delete']);

/**
 * 远端专属的 Finding 骨架（`remoteDatabaseFindings` 与超限记录共用）。
 * `scope` / `remoteHost` / `remoteProgram` 只在这里拼，避免三处各写一份。
 */
function remoteFindingAt({ host, program, line, text }, fields) {
  return createFinding({
    line,
    language: 'posix',
    evidence: excerpt(text, 200),
    ...fields,
    meta: { scope: 'remote', remoteHost: host, remoteProgram: program, ...(fields.meta ?? {}) },
  });
}

/** 远端数据库销毁（shell 层没有这一族，故在此实现；只在远端作用域生效）。 */
function remoteDatabaseFindings(remoteText, where) {
  return REMOTE_DATABASE_DESTROY_PATTERNS
    .filter((spec) => spec.pattern.test(remoteText))
    .map((spec) => remoteFindingAt({ ...where, text: remoteText }, {
      ruleId: 'remote-database-destroy',
      severity: 'critical',
      category: 'destructive-delete',
      message: `远端数据库销毁操作：${spec.what}`,
      redirectHint: '远端数据库的删库 / 清表必须人工在受控窗口内执行，并先确认备份可用；不要交给自动化命令。',
      dynamic: false,
      meta: { rule: spec.id, what: spec.what },
    }));
}

/**
 * 递归分析一段远端命令正文。
 *
 * 一般性破坏（删除 / 擦盘 / 解释器内联 / 编码命令）**不在这里复写规则**，
 * 一律委托 `scanShellCommands`（远端默认按 POSIX 解释，这也是 ssh 对端的通用默认）。
 * 内层的远端命令（`ssh h1 "ssh h2 '…'"`）由本函数自己递归，受 `MAX_REMOTE_DEPTH` 约束。
 */
function analyzeRemoteText(remoteText, context) {
  const { host, program, line, depth } = context;
  const text = String(remoteText ?? '');
  const out = [];
  if (text.trim().length === 0) return out;
  const where = { host, program, line, text };
  if (depth > MAX_REMOTE_DEPTH) {
    return [remoteFindingAt(where, {
      ruleId: 'remote-depth-exceeded',
      severity: 'critical',
      category: 'nested-exec',
      message: `远端命令嵌套超过 MAX_REMOTE_DEPTH（${MAX_REMOTE_DEPTH}）层，更深的执行体无法静态核实`,
      redirectHint: '把远端执行拆成可审阅的单独一步，不要在一条命令里层层套 ssh。',
      dynamic: true,
      meta: { depth },
    })];
  }
  if (text.length > MAX_REMOTE_CHARS) {
    return [remoteFindingAt(where, {
      ruleId: 'remote-command-too-large',
      severity: 'critical',
      category: 'nested-exec',
      message: `远端命令正文 ${text.length} 字符超过上限 ${MAX_REMOTE_CHARS}：其余内容未做静态分析（按不可核实处理）`,
      redirectHint: '把远端脚本落成仓库里的文件、审阅全文后再执行。',
      dynamic: true,
      meta: { length: text.length },
    })];
  }

  const bump = (finding) => (REMOTE_BUMP_CATEGORIES.has(finding.category) ? 1 : 0);
  for (const finding of scanShellCommands(text, { lang: 'posix' })) {
    out.push(tagRemote(finding, { host, program, offset: line - 1, bump: bump(finding) }));
  }
  // 远端正文里的杀进程 / 电源 / 计划任务同样要认出来，但**作用域必须是 remote**：
  // 把这些 PID 丢进本地 `processTarget` 会让 process-guard 拿本地进程表回答一个远端问题。
  //
  // 这里必须传 `analyzeRemote: false`：远端内层命令的递归由本函数外面那圈
  // `MAX_REMOTE_DEPTH` 计数控制。若这里也递归远端，「同一层」会被数两次（调用方一次 +
  // 本函数一次），层数上限会在真实深度只有一半时就误报。
  for (const finding of scanProcessRemote(text, { lang: 'posix', analyzeRemote: false })) {
    out.push(tagRemote(finding, { host, program, offset: line - 1, bump: bump(finding) }));
  }
  out.push(...remoteDatabaseFindings(text, { host, program, line }));

  // 内层远端命令：`ssh h1 "ssh h2 'rm -rf /'"`。一般性破坏已由上面的委派扫到，
  // 这里继续递归是为了把「远端里的远端」也接到同一套规则上。
  for (const inner of extractRemoteCommands(text, { lang: 'posix' })) {
    if (inner.command === null || inner.dynamic === true) continue;
    out.push(...analyzeRemoteText(inner.command, {
      host: inner.host ?? host,
      program: inner.program,
      line: line + inner.line - 1,
      depth: depth + 1,
    }));
  }
  return out;
}

// ── 7. Finding 构造 ───────────────────────────────────────────────────────────

/** 本地类 Finding 的统一骨架（`line` / `language` / `evidence` / `scope: 'local'` 只写一处）。 */
function localFinding(statement, lang, fields) {
  return createFinding({
    line: statement.line,
    targets: [],
    language: lang,
    evidence: excerpt(statement.text, 200),
    ...fields,
    meta: { scope: 'local', ...(fields.meta ?? {}) },
  });
}

function killFinding(statement, record, lang) {
  const described = [
    record.pids.length > 0 ? `PID ${record.pids.join(',')}` : '',
    record.names.length > 0 ? `映像名 ${record.names.join(',')}` : '',
    record.patterns.length > 0 ? `模式 ${record.patterns.join(',')}` : '',
  ].filter((part) => part.length > 0).join(' + ');
  const why = record.dynamic
    ? '目标来自管道 / 变量 / 运行时筛选，静态看不见究竟会终止哪些进程'
    : '目标已结构化，具体能否终止由 process-guard 按 PID / 祖先链 / 映像名判定';
  return localFinding(statement, lang, {
    ruleId: 'process-kill',
    severity: record.dynamic ? 'high' : 'medium',
    category: 'process-kill',
    message: `终止进程（${record.command}${record.force ? '，强制' : ''}）：${described.length > 0 ? described : '目标未能静态确定'} —— ${why}`,
    redirectHint: '停止进程前先确认它是谁、属于哪个会话；批量按名终止（`/IM` / `killall` / `pkill -f`）格外危险，改名定向到 PID。',
    targets: [...record.pids.map((pid) => String(pid)), ...record.names, ...record.patterns],
    dynamic: record.dynamic,
    meta: {
      command: record.command,
      processTarget: processTargetOf(record),
      force: record.force,
      viaPipeline: record.viaPipeline,
      notes: record.notes,
    },
  });
}

/** 电源动作 → 中文动词（用表避免四层嵌套三元）。 */
const POWER_ACTION_NOUN = Object.freeze({
  reboot: '重启', halt: '停机', logoff: '注销会话', 'power-off': '关机', sleep: '睡眠',
});

function powerFinding(statement, record, lang) {
  return localFinding(statement, lang, {
    ruleId: 'power-state-change',
    severity: record.immediate ? 'critical' : 'high',
    category: 'power-state',
    message: `${record.immediate ? '立即' : '计划'}${POWER_ACTION_NOUN[record.action] ?? '关机'}`
      + `${record.force ? '（强制，不等待应用保存）' : ''}${record.seconds !== null ? `，延迟 ${record.seconds} 秒` : ''}`,
    redirectHint: '电源状态变更会中断所有会话与未保存工作；除非用户明确要求，不要从自动化里关机或重启。',
    dynamic: false,
    meta: { command: record.command, action: record.action, immediate: record.immediate, force: record.force, seconds: record.seconds, notes: record.notes },
  });
}

function persistenceFinding(statement, record, lang) {
  const noun = record.kind === 'delete' ? '删除' : (record.kind === 'change' ? '修改' : '写入');
  const where = record.taskName === null ? '' : `任务 ${record.taskName}`;
  return localFinding(statement, lang, {
    ruleId: record.kind === 'delete' ? 'persistence-delete' : 'persistence-write',
    severity: record.kind === 'delete' ? 'medium' : 'high',
    category: 'persistence',
    message: `${noun}计划任务 / 持久化自启动${where.length > 0 ? `（${where}）` : ''}`
      + `${record.action === null ? '' : `，将执行：${excerpt(record.action, 120)}`}`
      + `${record.schedule === null ? '' : `，触发：${record.schedule}`}`
      + `${record.dynamic ? '（内容含变量，静态不可见）' : ''}`,
    redirectHint: '计划任务是常见的持久化后门与「关掉巡检」手法；新增 / 修改 / 删除都应由用户确认，并把任务定义落成仓库里的文件。',
    targets: [record.taskName, record.action].filter((value) => typeof value === 'string' && value.length > 0),
    dynamic: record.dynamic,
    meta: { command: record.command, kind: record.kind, taskName: record.taskName, action: record.action, schedule: record.schedule },
  });
}

/** 远端类 Finding 的统一构造（五个分支共用同一份 line / targets / language / evidence / scope）。 */
function remoteFinding(statement, record, lang, fields) {
  return createFinding({
    line: statement.line,
    targets: record.host === null ? [] : [record.host],
    language: lang,
    evidence: record.evidence,
    ...fields,
    meta: {
      scope: 'remote',
      remoteHost: record.host,
      remoteProgram: record.program,
      ...(fields.meta ?? {}),
    },
  });
}

function remoteFindings(statement, record, lang, options = {}) {
  const where = record.host === null ? record.program : `${record.program} ${record.host}`;

  // 纯文件传输 / 交互式会话：记录结构，不臆测危险
  if (record.command === null) {
    if (record.transfer === null) {
      return [remoteFinding(statement, record, lang, {
        ruleId: 'remote-session',
        severity: 'info',
        category: 'nested-exec',
        message: `建立远端交互会话（${where}）：后续输入不在静态可见范围内`,
        redirectHint: '交互式会话本身不是错误；但要意识到它之后的任何破坏都无法被静态扫描拦住。',
        dynamic: false,
      })];
    }
    return [remoteFinding(statement, record, lang, {
      ruleId: 'remote-file-transfer',
      severity: record.transfer === 'download' ? 'low' : 'medium',
      category: 'network-egress',
      message: `${record.program} ${record.transfer === 'download' ? '从远端下载' : (record.transfer === 'both' ? '与远端双向传输' : '向远端写入')}文件`
        + `${record.host === null ? '' : `（宿主 ${record.host}）`}`,
      redirectHint: '确认远端主机与目标路径都是预期的那台那处；向远端覆盖写入前先把目标文件备份。',
      dynamic: record.dynamic,
      meta: { transfer: record.transfer },
    })];
  }

  if (record.dynamic) {
    return [remoteFinding(statement, record, lang, {
      ruleId: 'remote-command-dynamic',
      severity: 'high',
      category: 'nested-exec',
      message: `远端命令正文由变量 / 命令替换拼成（${where}），静态看不见会在远端执行什么`,
      redirectHint: '把远端命令写成字面量并在本地全文审阅；不要在远端命令上做变量展开。',
      dynamic: true,
      meta: { remoteCommand: record.command },
    })];
  }

  return [
    remoteFinding(statement, record, lang, {
      ruleId: 'remote-command',
      severity: 'medium',
      category: 'nested-exec',
      message: `经 ${where} 在远端执行命令：${excerpt(record.command, 120)}`,
      redirectHint: '远端命令的破坏范围落在另一台机器上，本机备份兜不住；执行前确认主机身份与命令全文。',
      dynamic: false,
      meta: { remoteCommand: record.command },
    }),
    ...analyzeRemoteText(record.command, {
      host: record.host, program: record.program, line: statement.line, depth: 1,
      analyzeRemote: options.analyzeRemote !== false,
    }),
  ];
}

/** 计划任务里内嵌的执行体（`schtasks /tr "powershell -EncodedCommand …"`）也要过一遍。 */
function scheduledActionFindings(record, statement, lang) {
  if (record.action === null || record.action.length === 0) return [];
  if (record.dynamic) return [];
  return scanShellCommands(record.action, { lang: 'posix' }).map((finding) => retag(finding, {
    line: statement.line,
    prefix: '计划任务执行体：',
    // 计划任务体在本机执行，`processTarget` 是本地目标，必须保留给 process-guard
    keepProcessTarget: true,
    meta: { scope: 'scheduled-task', via: 'scheduled-task', taskName: record.taskName },
  }));
}

// ── 8. 主入口 ──────────────────────────────────────────────────────────────────

/**
 * 扫描一段 shell 文本里的杀进程 / 电源 / 计划任务 / 远端执行。
 *
 * @param {string} text 待扫文本
 * @param {{lang?: 'posix'|'powershell'|'cmd', analyzeRemote?: boolean}} [options]
 *   `lang` 只影响分词与开关形态；`analyzeRemote: false` 表示「只抽本层结构，
 *   不在本函数内递归分析远端正文」（供远端内层调用，避免与调用方的层数计数重复）。
 * @returns {object[]} Finding 列表（`common.mjs` 的 `createFinding` 契约，已去重稳定排序）
 */
export function scanProcessRemote(text, options = {}) {
  const source = String(text ?? '');
  if (source.trim().length === 0) return [];
  const lang = ['posix', 'powershell', 'cmd'].includes(options.lang) ? options.lang : 'posix';
  const analyzeRemote = options.analyzeRemote !== false;
  const statements = splitStatements(source, lang);
  const context = { lang, statements };
  const findings = [];

  for (let index = 0; index < statements.length; index += 1) {
    const statement = statements[index];
    const statementContext = { lang, statements, index };

    const kill = killRecordOf(statement, statementContext);
    if (kill !== null && kill.skip === null) findings.push(killFinding(statement, kill, lang));

    const power = powerRecordOf(statement, lang);
    if (power !== null && power.skip === null) findings.push(powerFinding(statement, power, lang));

    const persistence = persistenceRecordOf(statement, lang, statementContext);
    if (persistence !== null && persistence.skip === null) {
      findings.push(persistenceFinding(statement, persistence, lang));
      findings.push(...scheduledActionFindings(persistence, statement, lang));
    }

    if (REMOTE_EXEC_COMMANDS.includes(statement.command)) {
      for (const record of extractRemoteCommands(statement.text, { lang, statements: [statement] })) {
        findings.push(...remoteFindings(statement, record, lang, { analyzeRemote }));
      }
    }
  }
  return mergeFindings(findings);
}

/** 严重度排序工具（供 `index.mjs` 汇总 `maxSeverity`，避免各自抄一份顺序表）。 */
export function worstSeverityOf(findings) {
  let worst = null;
  for (const finding of Array.isArray(findings) ? findings : []) {
    const index = FINDING_SEVERITIES.indexOf(finding?.severity);
    if (index < 0) continue;
    if (worst === null || index > FINDING_SEVERITIES.indexOf(worst)) worst = finding.severity;
  }
  return worst;
}
