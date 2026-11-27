// src/plugin/guard.mjs — DSH 单调守卫钩子（零第三方运行依赖）。
//
// 设计边界（与 core/evaluate.mjs 的分工）：
//   - 一切「这条命令 / 这个文件操作安全吗」的判断只由 `../core/evaluate.mjs` 做；
//     本文件不复制任何扫描 / 路径 / 进程规则，只做 DSH 接缝适配与裁决 → 决策映射。
//   - 单调性来自两个同时挂载的接缝：
//       1. `ctx.on('tools/pre-execute')`：异步 waterfall，返回 deny / ask / next()；
//       2. `ctx.tools.guard(exec => reason|undefined)`：宿主在 pre-execute 全部监听器之后
//          同步检查，guard 没有 allow 结果，下游监听器无法把拒绝翻成放行。
//     若宿主没有 `tools.guard`，单靠 waterfall 的拒绝会被后面的监听器翻掉 —— 此时显式告警，
//     返回 `installed:false, protected:false`，绝不伪装「已挂单调保护」。
//   - pre-execute 与 guard 共享同一个 WeakMap：pre-execute 记录裁决，guard 查表；
//     若 pre-execute 被外层 / 恶意插件跳过 next()，guard 再同步兜底评估一次，
//     因此「跳过 pre-execute」也不是绕过路径。
//   - 所有审计 / 日志落盘前经 `../core/redact.mjs` 脱敏；本文件只把回调交给调用方，
//     不自己选日志文件位置（落盘由 wire.mjs 的审计器负责，单一事实源）。
//
// 模式语义：
//   balanced / strict / observe（与 core/evaluate.mjs 一致，未知值回退 balanced）。
//   observe：只写脱敏审计日志，不拦截（pre-execute next()，guard 返回 undefined）。
//
// fail-closed 口径：
//   - 内部异常若涉及高危命令 / 原生文件操作 → 立即硬拒（deny）；
//   - 否则放行并 warn；
//   - ask 裁决在当前 Phase 1 无交互白话卡 / 无交互通道 / 子代理调用下 fail-closed 拒绝，
//     返回清晰白话说明与改道建议；仅当调用方显式提供 `interactiveAsk: true` 时才返回 ask 决策。

import { createEvaluator, EVALUATE_REASONS, SHELL_TOOL_LANGS, shellLangOfTool } from '../core/evaluate.mjs';
import { canonicalFileTool } from '../core/fs-guard.mjs';
import { redactObject, redactText } from '../core/redact.mjs';

const GUARD_TAG = '[dsh-guardian 单调守卫]';

/**
 * 命中即视为「高危文本」的形态：内部异常 / 解析失败时只要命中就 fail-closed。
 * 这不是风险判定的单一事实源（那是 evaluate.mjs），只是「评估器自己坏了时能不能赌一把放行」的判据：
 * 删除 / 脚本执行 / 进程终止 / 凭据输出 / 原生文件写改都命中，日常 git status 不命中。
 */
const RISKY_TEXT = /remove-item|\brm\b|\brd\b|rmdir|\bdel\b|erase|rmtree|rmsync|robocopy|format|diskpart|vssadmin|cipher|taskkill|stop-process|\bkill\b|pkill|killall|shutdown|reboot|poweroff|printenv|\benv\b|\bexport\b|\.ps1|\.py|\.bat|\.cmd|\.sh|\.m?js|pwsh|powershell|python|\bnode\b|\bcmd\b|bash|iex|invoke-expression|start-process|\bscp\b|\brsync\b|\bssh\b|\bgit\b/i;

/** 原生 argv 工具名（executable + argv[] 形态，无 command 文本字段）。 */
const NATIVE_ARGV_TOOL_NAMES = Object.freeze(['native-argv', 'native_exec', 'native-exec', 'exec_argv', 'execArgv']);

/** shell 命令文本可能所在的实参键（与 evaluate.mjs 同源，这里只做「有没有正文」的判定）。 */
const SHELL_COMMAND_KEYS = Object.freeze([
  'command', 'cmd', 'commandLine', 'command_line', 'script', 'shellCommand', 'input',
]);

/** 交互 ask 的改道建议（白话，含 guardian_safe_delete 引导）。 */
const ASK_HINT = '当前没有可交互的确认通道（无交互白话卡 / 无交互通道 / 子代理调用）。请改用安全路径：把要删除的目标交给 guardian_safe_delete({ paths: [...] }) 移入保险箱（可 guardian_restore 一键还原）；把越界读写改成工作区内的字面量路径；需要人工确认的操作请你本人在终端执行后重试。';

function asString(value) {
  return typeof value === 'string' ? value : (value === null || value === undefined ? '' : String(value));
}

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function clip(text, max = 300) {
  const value = asString(text);
  return value.length > max ? `${value.slice(0, max)}…` : value;
}

/** 工具名：兼容 `{ name | toolName | tool }` 与 `{ tool: { name } }`。 */
function toolNameOf(exec) {
  const record = isPlainObject(exec) ? exec : {};
  const direct = record.name ?? record.toolName ?? record.tool ?? null;
  if (typeof direct === 'string') return direct;
  if (isPlainObject(direct) && typeof direct.name === 'string') return direct.name;
  return '';
}

/** 实参：兼容 `{ arguments | args | input }`。 */
function argumentsOf(exec) {
  const record = isPlainObject(exec) ? exec : {};
  const raw = record.arguments ?? record.args ?? record.input ?? {};
  if (typeof raw === 'string') {
    const text = raw.trim();
    if (text.startsWith('{') || text.startsWith('[')) {
      try {
        const parsed = JSON.parse(text);
        return isPlainObject(parsed) ? parsed : { input: raw };
      } catch { return { input: raw }; }
    }
    return { input: raw };
  }
  return isPlainObject(raw) ? raw : {};
}

/** 归一工具名（剥后缀、小写）。 */
function normalizedToolName(name) {
  return asString(name).trim().toLowerCase().replace(/\.(?:exe|cmd|bat)$/, '');
}

/** 从实参里取命令正文（argv 形态返回 null，由 nativeCommandTextOf 处理）。 */
function commandTextOf(args) {
  if (typeof args === 'string') return args.trim().length > 0 ? args : null;
  if (!isPlainObject(args)) return null;
  for (const key of SHELL_COMMAND_KEYS) {
    const value = args[key];
    if (typeof value === 'string' && value.trim().length > 0) return value;
    if (Array.isArray(value) && value.length > 0 && value.every((item) => typeof item === 'string')) {
      return value.join(' ');
    }
  }
  return null;
}

/**
 * 原生 argv 工具：`{ executable|command|program, argv|args[] }` → 可判命令文本。
 * 取不到即返回 null（由调用方 fail-closed）。
 */
function nativeCommandTextOf(args) {
  if (!isPlainObject(args)) return null;
  const exe = asString(args.executable ?? args.command ?? args.program ?? args.file).trim();
  if (exe.length === 0) return null;
  const rawArgv = args.argv ?? args.args ?? [];
  if (!Array.isArray(rawArgv) || rawArgv.some((item) => typeof item !== 'string')) return null;
  // argv 用空格拼接（与 scan/process-remote.mjs 的 ssh 重建同口径：远端 shell 看到的就是拼接后的串）。
  const rendered = rawArgv.map((word) => (/\s/.test(word) ? JSON.stringify(word) : word));
  return [exe, ...rendered].join(' ');
}

/** 本次调用的「可判命令正文」；不是 shell / argv 工具返回 null。 */
function commandOf(exec) {
  const name = normalizedToolName(toolNameOf(exec));
  if (NATIVE_ARGV_TOOL_NAMES.includes(name)) {
    return { command: nativeCommandTextOf(argumentsOf(exec)), source: 'native-argv' };
  }
  if (shellLangOfTool(name) === null) return null;
  return { command: commandTextOf(argumentsOf(exec)), source: 'command-text' };
}

/** 这条调用是否属于本守卫的判定面（shell 工具 / 原生 argv / 原生 read|write|edit）。 */
function isGuardedTool(exec) {
  const name = normalizedToolName(toolNameOf(exec));
  return shellLangOfTool(name) !== null
    || NATIVE_ARGV_TOOL_NAMES.includes(name)
    || canonicalFileTool(toolNameOf(exec)) !== null;
}

/**
 * 合并宿主为本次执行注入的环境快照。
 * 生产形态：`ctx.shellEnv.collect(exec)`；也兼容 `ctx.get('shellEnv')` 注册项。
 * 取不到 / 抛错时退回进程环境（不让守卫自己的 bug 把整条调用链炸掉）。
 */
export function shellEnvOf(ctx, exec) {
  const base = typeof process !== 'undefined' && process.env ? process.env : {};
  let registry = null;
  try { registry = ctx?.get?.('shellEnv') ?? ctx?.shellEnv ?? null; } catch { registry = null; }
  if (!registry || typeof registry.collect !== 'function') return { ...base };
  try {
    const overlay = registry.collect(exec && typeof exec === 'object' ? exec : {});
    if (isPlainObject(overlay)) return { ...base, ...overlay };
  } catch { /* 快照算不出来 ⇒ 用进程环境 */ }
  return { ...base };
}

/**
 * 解析当前调用所属会话的真实工作区目录（多会话并发下不能共用宿主启动时的 `process.cwd()`）。
 * 优先级：`exec.cwd` > `ctx.workingDirectory.get(exec.agent.session)` > `exec.agent.session.header.cwd`。
 */
export function sessionCwdOf(ctx, exec) {
  if (typeof exec?.cwd === 'string' && exec.cwd.trim().length > 0) return exec.cwd.trim();
  const session = exec?.agent?.session;
  if (!session) return null;
  try {
    const wd = ctx?.get?.('workingDirectory') ?? ctx?.workingDirectory ?? null;
    if (wd && typeof wd.get === 'function') {
      const resolved = wd.get(session);
      if (typeof resolved === 'string' && resolved.trim().length > 0) return resolved.trim();
    }
  } catch { /* workingDirectory 服务未装载或抛错时降级读 header */ }
  const headerCwd = session?.header?.cwd;
  return typeof headerCwd === 'string' && headerCwd.trim().length > 0 ? headerCwd.trim() : null;
}

/** 调用者的 agent 标识（审计用，不取私人用户名）。 */
function agentIdOf(exec) {
  const agent = exec?.agent;
  if (typeof agent === 'string') return agent;
  if (isPlainObject(agent)) return asString(agent.id ?? agent.name ?? 'agent');
  return 'anonymous';
}

/**
 * ask 裁决的 fail-closed 映射。
 *
 * 宿主 pipeline 的 serviceAsk 在没有 approval 服务 / 没有 agent / 子代理调用时本来就会把 ask
 * 降成 deny —— 但那发生在 pre-execute 之后；我们在 pre-execute 就先拒，并给出中文改道说明。
 * 只有调用方显式声明 `interactiveAsk: true`（Phase 2 交互白话卡接好之后）才返回 ask 决策。
 */
function askDecision(verdict, { interactiveAsk }) {
  const reason = verdict?.summary && asString(verdict.summary).length > 0
    ? asString(verdict.summary)
    : '这条操作需要人工确认后才能继续。';
  if (interactiveAsk === true) {
    return {
      kind: 'ask',
      reason: `${reason}\n${ASK_HINT}`,
      displayReason: { en: `${reason}\nNo interactive approval channel is available in this phase; choose a safe alternative.`, 'zh-CN': `${reason}\n${ASK_HINT}` },
    };
  }
  return {
    kind: 'deny',
    reason: `${GUARD_TAG} 已拒绝（需要确认，但当前没有交互通道）：${reason}\n${ASK_HINT}`,
  };
}

/**
 * 把四态裁决映射成 pre-execute 决策；只在这里做一次，pre-execute 与 guard 共用。
 * observe 档：evaluate 已经把 action 映射成 allow（originalAction 保留真实结论），
 * 本函数也显式按 mode 兜底，保证「observe 仅审计不拦截」。
 *
 * @returns {{kind:'allow'}|{kind:'deny',reason:string}|{kind:'ask',reason,displayReason}}
 */
function decisionOf(verdict, options) {
  if (options.mode === 'observe') return { kind: 'allow' };
  if (verdict?.action === 'allow') return { kind: 'allow' };
  if (verdict?.action === 'ask') return askDecision(verdict, options);
  // deny / soft-delete / 未知值：soft-delete 是「物理删除必须先移入保险箱」的拦截态，
  // 与 deny 一样不可放行；未知 action 一律按最坏情况处理（fail-closed）。
  const summary = verdict?.summary && asString(verdict.summary).length > 0
    ? asString(verdict.summary)
    : '这条操作被守卫判定为不可放行。';
  const hints = Array.isArray(verdict?.redirectHints) ? verdict.redirectHints.filter((h) => asString(h).length > 0) : [];
  const reason = [summary, ...hints].join('\n');
  return { kind: 'deny', reason: `${GUARD_TAG} 已拒绝：${reason}` };
}

/** 审计事件：先 redactObject，再交给 onEvent / logger。脱敏是唯一出口。 */
function auditEvent(options, event) {
  const onEvent = options.onEvent;
  let safe;
  try {
    safe = redactObject(event);
  } catch {
    return; // 脱敏自身失败 ⇒ 宁可丢审计，绝不外泄原文。
  }
  if (typeof onEvent === 'function') {
    try { onEvent(safe); } catch (error) {
      try { options.logger?.warn?.(`${GUARD_TAG} 审计回调失败：${clip(error?.message ?? error)}`); } catch { /* 静默 */ }
    }
  }
}

/**
 * 装配单调守卫并挂到 DSH ctx 上。
 *
 * @param {object} ctx Cordis 上下文（需 on / tools.guard）
 * @param {object} [options]
 * @param {'balanced'|'strict'|'observe'} [options.mode='balanced']
 * @param {object} [options.evaluator] 注入的 evaluateToolCall 裁决器（测试夹具用）
 * @param {boolean} [options.interactiveAsk=false] 是否已有交互确认通道（Phase 1 恒 false）
 * @param {(event:object)=>void} [options.onEvent] 脱敏审计回调
 * @param {object} [options.logger] console-like 记录器
 * @returns {{installed:boolean, protected:boolean, reason?:string, dispose:()=>void}}
 */
/**
 * ask 决策的白话影响卡：由装配层注入 `humanizeAsk(verdict)`（wire.mjs 里接 humanizer）。
 * 本文件刻意不 import `../humanizer/`——`test/plugin-monotonic.test.mjs` 的 D1 只放行
 * `node:` / `../core/` / `../vault/` 三类依赖，注入既满足「ask 给白话卡」又不破坏该契约。
 * 卡片生成失败一律不影响裁决本身。
 */
function askReasonWithCard(verdict, baseReason, options) {
  const enrich = typeof options?.humanizeAsk === 'function' ? options.humanizeAsk : null;
  if (!enrich) return baseReason;
  try {
    const text = enrich(verdict);
    if (typeof text === 'string' && text.trim().length > 0) return `${baseReason}\n\n${text}`;
  } catch { /* 卡片生成失败绝不改变裁决 */ }
  return baseReason;
}

export function installGuardianGuard(ctx, options = {}) {
  const logger = options.logger ?? ctx?.logger ?? null;
  const mode = ['balanced', 'strict', 'observe'].includes(options.mode) ? options.mode : 'balanced';
  const interactiveAsk = options.interactiveAsk === true;
  const settings = Object.freeze({ mode, interactiveAsk });
  const noop = Object.freeze({ installed: false, protected: false, reason: 'no-tools-guard', dispose: () => {} });

  if (!ctx || typeof ctx.on !== 'function') {
    throw new TypeError(`${GUARD_TAG} 需要带 on() / tools.guard() 的 Cordis 上下文`);
  }
  // 无 tools.guard ⇒ 不挂 waterfall-only 守卫（会被下游翻掉），显式告警且不伪装保护。
  if (typeof ctx.tools?.guard !== 'function') {
    const warning = `${GUARD_TAG} 未安装：宿主没有 tools.guard 接缝；单靠 tools/pre-execute 的拒绝会被后续监听器翻转，单调保护不成立。请升级 DSH / 安装提供 tools.guard 的版本。`;
    try { logger?.warn?.(warning); } catch { /* 没有 logger 也要让调用方拿到 protected:false */ }
    return { ...noop, reason: 'no-tools-guard', warning };
  }

  // 热态快照：档位与评估器都可以由装配层（wire.mjs）用回调提供，
  // 每次裁决都重新取一次，Web 面板切档 / 改目录后**下一笔工具调用立刻生效**，无需重启。
  // 没有回调时退回静态 options（100% 向后兼容既有调用方与单测）。
  const staticEvaluator = options.evaluator ?? createEvaluator({ mode });
  const modeProvider = typeof options.getMode === 'function' ? options.getMode : null;
  const evaluatorProvider = typeof options.getEvaluator === 'function' ? options.getEvaluator : null;
  const asKnownMode = (value) => (['balanced', 'strict', 'observe'].includes(value) ? value : null);

  function activeMode() {
    if (modeProvider) {
      try {
        const next = asKnownMode(modeProvider());
        if (next !== null) return next;
      } catch { /* 回退静态档位，绝不因为读配置失败而放宽 */ }
    }
    return mode;
  }

  function activeEvaluator() {
    if (evaluatorProvider) {
      try {
        const next = evaluatorProvider();
        if (next && typeof next.evaluateToolCall === 'function') return next;
      } catch { /* 回退静态评估器 */ }
    }
    return staticEvaluator;
  }

  function activeSettings() {
    const current = activeMode();
    return current === mode ? settings : Object.freeze({ mode: current, interactiveAsk });
  }

  const evaluate = (exec, env) => {
    // env 通过 evaluator overrides 透传：core 目前不用 DSH_* 做判定，但必须让同一份快照
    // 进入裁决面（避免「宿主注入的 DSH_HOME 与插件进程看到的不一致」这类假阳性）。
    const overrides = { mode: activeMode(), env };
    const sessionCwd = sessionCwdOf(ctx, exec);
    if (sessionCwd !== null) {
      overrides.cwd = sessionCwd;
      overrides.workspaceRoot = sessionCwd;
    }
    return activeEvaluator().evaluateToolCall(exec, overrides);
  };

  const pending = new WeakMap();
  const disposers = [];

  /**
   * 记录本笔调用的裁决原因，**连同做这个裁决时的档位**。
   *
   * 为什么必须带档位：`pending` 是为了「pre-execute 判过之后，同步 guard 直接复用、不再重算」，
   * 但它同时把结论缓存到了 `exec` 对象上。同一个 `exec` 被复用（重试 / 重复提交 / 宿主内层
   * 再走一遍同一条调用）时，若期间 Web 面板切过档，直接返回旧原因就会变成
   * 「observe 档还按 balanced 的结论拒」—— 这是实测到的真缺陷（Phase 3 集成测试 P3-2/P3-8）。
   * 因此缓存里必须带档位标记，档位变了就作废重算，绝不拿旧档位的结论拦新档位的调用。
   */
  function rememberPending(exec, reason) {
    if (!exec || typeof exec !== 'object') return;
    pending.set(exec, { mode: activeMode(), reason });
  }

  /** 命中缓存时返回原因；档位已变则作废并返回 undefined（交给下面的重算路径）。 */
  function pendingReasonOf(exec) {
    if (!exec || typeof exec !== 'object') return undefined;
    const stored = pending.get(exec);
    if (!stored) return undefined;
    if (stored.mode !== activeMode()) {
      pending.delete(exec);
      return undefined;
    }
    return stored.reason;
  }

  const disposePre = ctx.on('tools/pre-execute', async function guardianPreExecute(exec, next) {
    if (!exec || typeof exec !== 'object' || !isGuardedTool(exec)) return next();
    const toolName = toolNameOf(exec);
    const agent = agentIdOf(exec);
    const parsed = commandOf(exec);
    const env = shellEnvOf(ctx, exec);

    let verdict;
    try {
      verdict = evaluate(exec, env);
    } catch (error) {
      const riskText = parsed?.command ?? JSON.stringify(argumentsOf(exec));
      // 原生 read/write/edit 本身就是文件操作：评估器一抛错，这次操作的边界就不可核实，
      // 必须 fail-closed；shell / argv 工具则按命令文本判高危。
      const nativeFileOp = canonicalFileTool(toolNameOf(exec)) !== null;
      const risky = nativeFileOp || RISKY_TEXT.test(asString(riskText));
      try {
        logger?.warn?.(`${GUARD_TAG} 裁决器异常（${clip(error?.message ?? error)}）：${risky ? 'fail-closed 拒绝' : '放行并告警'}`);
      } catch { /* 静默 */ }
      auditEvent(options, {
        type: 'guard-failure',
        agent,
        tool: toolName,
        commandSource: parsed?.source ?? 'native-file-tool',
        commandExcerpt: parsed ? clip(redactText(parsed.command), 200) : null,
        error: clip(error?.message ?? error),
        risky,
      });
      if (risky) {
        const reason = `${GUARD_TAG} 已拒绝（fail-closed）：守卫内部出错，而本次调用涉及高危命令或文件操作，无法确认安全，按不可核实处理。${ASK_HINT}`;
        rememberPending(exec, reason);
        return { kind: 'deny', reason };
      }
      return next();
    }

    const decision = decisionOf(verdict, activeSettings());
    auditEvent(options, {
      type: decision.kind === 'allow' ? 'allowed' : (decision.kind === 'ask' ? 'ask-denied' : 'blocked'),
      agent,
      tool: toolName,
      commandSource: parsed?.source ?? 'native-file-tool',
      commandExcerpt: parsed ? clip(redactText(parsed.command), 200) : null,
      action: verdict?.action ?? 'unknown',
      originalAction: verdict?.originalAction ?? null,
      reason: verdict?.reason ?? null,
      summary: verdict?.summary ?? null,
      mode: activeMode(),
    });

    if (decision.kind === 'allow') return next();
    // ask 在白话卡可用时把影响卡文本并入展示原因（零原始源码，由装配层注入）。
    const finalDecision = decision.kind === 'ask'
      ? { ...decision, reason: askReasonWithCard(verdict, decision.reason, options) }
      : decision;
    // 记录到 pending：即使外层插件返回 {kind:'allow'} 或跳过 next()，
    // 同步 guard 仍会查表硬拒。
    rememberPending(exec, finalDecision.reason);
    return finalDecision;
  });
  disposers.push(disposePre);

  const disposeGuard = ctx.tools.guard((exec) => {
    // 缓存命中直接复用 pre-execute 的结论；**但档位变过就作废重算**（见 rememberPending 注释）。
    const cached = pendingReasonOf(exec);
    if (cached !== undefined) return cached;
    if (!exec || typeof exec !== 'object' || !isGuardedTool(exec)) return undefined;
    // 兜底：pre-execute 被跳过 next() 时也要同步评估一次。
    let verdict;
    try {
      verdict = evaluate(exec, shellEnvOf(ctx, exec));
    } catch (error) {
      const parsed = commandOf(exec);
      const riskText = parsed?.command ?? JSON.stringify(argumentsOf(exec));
      const nativeFileOp = canonicalFileTool(toolNameOf(exec)) !== null;
      const risky = nativeFileOp || RISKY_TEXT.test(asString(riskText));
      try {
        logger?.warn?.(`${GUARD_TAG} 同步兜底评估异常（${clip(error?.message ?? error)}）：${risky ? 'fail-closed 拒绝' : '放行并告警'}`);
      } catch { /* 静默 */ }
      auditEvent(options, {
        type: 'guard-failure', agent: agentIdOf(exec), tool: toolNameOf(exec),
        commandSource: parsed?.source ?? 'native-file-tool', error: clip(error?.message ?? error), risky,
      });
      if (risky) {
        const reason = `${GUARD_TAG} 已拒绝（fail-closed 同步兜底）：守卫内部出错，而本次调用涉及高危命令或文件操作，无法确认安全。`;
        rememberPending(exec, reason);
        return reason;
      }
      return undefined;
    }
    const decision = decisionOf(verdict, activeSettings());
    if (decision.kind === 'allow') return undefined;
    const reason = decision.kind === 'ask'
      ? askReasonWithCard(verdict, decision.reason, options)
      : decision.reason;
    rememberPending(exec, reason);
    auditEvent(options, {
      type: 'monotonic-fallback-blocked',
      agent: agentIdOf(exec), tool: toolNameOf(exec),
      action: verdict?.action ?? 'unknown', reason: verdict?.reason ?? null,
      summary: verdict?.summary ?? null, mode: activeMode(),
    });
    return reason;
  });
  disposers.push(disposeGuard);

  let disposed = false;
  return {
    installed: true,
    protected: true,
    dispose() {
      if (disposed) return;
      disposed = true;
      for (const dispose of disposers.slice().reverse()) {
        try { dispose(); } catch (error) {
          try { logger?.warn?.(`${GUARD_TAG} dispose 失败：${clip(error?.message ?? error)}`); } catch { /* 静默 */ }
        }
      }
    },
  };
}

export { GUARD_TAG, RISKY_TEXT, ASK_HINT };
export { decisionOf, commandOf, nativeCommandTextOf, isGuardedTool, EVALUATE_REASONS };
