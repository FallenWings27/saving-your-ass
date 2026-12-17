import { createHash } from 'node:crypto';

export const APPROVAL_TIMEOUT_MS = 30_000;

/**
 * 宿主「完全权限 / 免确认」（approval policy = never）下的一次性确认白话拒信。
 *
 * 语义（task-12）：SYA 的安全拒绝不是自家乱拦，而是宿主把确认通道关掉了——
 * 需人工确认的危险操作在这里拿不到「问一次」的机会，只能 fail-closed 拒掉。
 * 文案必须同时给出两条可落地改道，绝不只给一个错误码：
 *   ① 删除类 → guardian_safe_delete 把目标移进保险箱（可 guardian_restore 还原）；
 *   ② 越界读写 → 把目标目录加进允许目录后重试（由本人操作配置，子代理不得自行放宽）。
 * 本常量是白话文案的单一事实源；测试与守卫均比对其中的固定判据串。
 */
export const NEVER_POLICY_REASON = [
  '这次操作被安全守卫拦下了，不是守卫误拦：当前会话是宿主的「完全权限 / 免确认」策略（approval policy = never），确认弹窗被宿主关掉了，守卫无法请你确认，只能按最安全的方式拒绝。',
  '可以这样做：① 如果你要删除文件，请改用 guardian_safe_delete({ paths: [...] }) 把目标移进安全保险箱（可 guardian_restore 一键还原）；② 如果你是读写了工作区外的目录，请把该目录加入允许目录后再重试（由你本人在设置里添加，子代理不得自行放宽）。',
].join('\n');

/** 白话拒信的最小判据串：每条都必须出现在 NEVER_POLICY_REASON 中，缺一即视为文案回退。 */
export const NEVER_POLICY_MARKERS = Object.freeze([
  '完全权限',
  '免确认',
  'never',
  '不是守卫误拦',
  'guardian_safe_delete',
  '允许目录',
  'guardian_restore',
]);

const permissions = new WeakMap();
const MODE_SET = new Set(['balanced', 'strict', 'observe']);

function stable(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(stable).join(',')}]`;
  return `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${stable(value[key])}`).join(',')}}`;
}

function digest(value) {
  return createHash('sha256').update(stable(value), 'utf8').digest('hex');
}

const MAX_CLONE_DEPTH = 64;

function clonePlain(value, ancestors = new WeakSet(), depth = 0) {
  if (depth > MAX_CLONE_DEPTH) {
    const error = new RangeError(`approval fingerprint input exceeds maximum depth (${MAX_CLONE_DEPTH})`);
    error.code = 'APPROVAL_FINGERPRINT_DEPTH_LIMIT';
    throw error;
  }
  if (value === null || ['string', 'number', 'boolean'].includes(typeof value)) return value;
  if (typeof value !== 'object') return String(value);
  if (ancestors.has(value)) {
    const error = new TypeError('approval fingerprint input contains a cycle');
    error.code = 'APPROVAL_FINGERPRINT_CYCLE';
    throw error;
  }
  ancestors.add(value);
  try {
    if (Array.isArray(value)) return value.map((item) => clonePlain(item, ancestors, depth + 1));
    const out = {};
    for (const key of Object.keys(value).sort()) out[key] = clonePlain(value[key], ancestors, depth + 1);
    return out;
  } finally {
    ancestors.delete(value);
  }
}

function scalar(value) {
  return ['string', 'number', 'boolean'].includes(typeof value) ? value : null;
}

function agentIdentity(exec, context) {
  const agent = exec?.agent ?? context?.agent;
  if (typeof agent === 'string') return { id: agent };
  if (!agent || typeof agent !== 'object') return null;
  const parent = agent.parent;
  const parentId = typeof parent === 'object' && parent !== null
    ? scalar(parent.id ?? parent.sessionId) : scalar(parent);
  return {
    id: scalar(agent.id),
    sessionId: scalar(agent.sessionId ?? agent.session?.id),
    origin: scalar(agent.session?.header?.origin),
    parentId,
  };
}

function normalizePath(value) {
  if (typeof value !== 'string') return null;
  const replaced = value.trim().replaceAll('\\', '/').replace(/\/{2,}/g, '/');
  if (!replaced || /(^|\/)\.\.(\/|$)/.test(replaced)) return null;
  return replaced.length > 1 ? replaced.replace(/\/$/, '') : replaced;
}

function closureMembers(verdict) {
  const members = verdict?.executionClosure?.members;
  if (!Array.isArray(members)) return null;
  return members.map((member) => ({
    key: member.canonicalKey ?? member.key ?? member.path ?? null,
    sha256: member.sha256 ?? member.hash ?? null,
  })).sort((a, b) => stable(a).localeCompare(stable(b)));
}

/**
 * 一次调用的目标绑定：core 已静态解析并随 verdict 下发的目标路径（`verdict.targets`）。
 * 只保留与「用户同意的是哪个对象」相关的字段；`path`/`realTarget` 过 `normalizePath`，
 * 解析不出规范形态（含 `..` 穿越）即返回 null —— 绑不住就宁可拒绝，绝不猜。
 */
function targetBinding(verdict) {
  const targets = verdict?.targets;
  if (!Array.isArray(targets) || targets.length === 0) return null;
  const out = [];
  for (const target of targets) {
    if (target === null || typeof target !== 'object') return null;
    const path = normalizePath(target.path);
    if (path === null) return null;
    out.push({
      role: scalar(target.role) ?? null,
      path,
      zone: scalar(target.zone) ?? null,
      realTarget: typeof target.realTarget === 'string' ? normalizePath(target.realTarget) : null,
    });
  }
  return out.sort((a, b) => stable(a).localeCompare(stable(b)));
}

/**
 * 闭包绑定：指纹里「本次同意绑定的实际执行内容」的**显式判别式**（§3.6 第 174–175/177 行）。
 *
 * - `executionClosure` 存在（命令/脚本闭包，c0 的 ExecutionClosure 契约）→
 *   `{ kind: 'script', complete, overBudget, members }`，与 A3 之前的字段口径逐项等价，
 *   有闭包时的行为**一字不改**；
 * - **无闭包**（原生 read/write/edit 的越区 ask：没有脚本要读，天然没有 ExecutionClosure）→
 *   `{ kind: 'none', targets }`。A3 之前这里返回 null，等于「文件类 ask 无处绑定 ⇒ 永远不可确认」
 *   （真机 3183 实测：`write`/`edit` 越区永远 `not-eligible`）。现在给「无闭包」一个显式描述
 *   并**纳入指纹**，同时显式绑 core 已解析的目标路径；内容摘要仍由 `args`（写/改正文都在实参里）
 *   与 `evidenceHash` 覆盖，绑定强度不降低；
 * - 闭包存在但成员表不可解析 → null（fail-closed：形状不对就不可绑）。
 */
function closureBinding(verdict) {
  const closure = verdict?.executionClosure;
  if (closure === undefined || closure === null) {
    const targets = targetBinding(verdict);
    return targets === null ? null : { kind: 'none', targets };
  }
  if (typeof closure !== 'object') return null;
  const members = closureMembers(verdict);
  if (members === null) return null;
  return {
    kind: 'script',
    complete: closure.complete === true,
    overBudget: closure.overBudget === true,
    members,
  };
}

/** 闭包绑定是否「审完了」：无闭包（文件类）只要能绑目标就成立；有闭包必须完整且非超预算。 */
function bindingComplete(binding) {
  return binding !== null && (binding.kind === 'none'
    || (binding.complete === true && binding.overBudget !== true));
}

function rootAndParams(context) {
  const root = context.rootScript ?? context.root?.script ?? context.execution?.rootScript;
  const params = context.normalizedParams ?? context.parameters ?? context.execution?.parameters;
  const dynamic = context.dynamicTarget === true || context.root?.dynamic === true || context.execution?.dynamicTarget === true;
  if (dynamic || typeof root !== 'string' || !root.trim() || params === undefined || params === null) return null;
  const canonicalRoot = normalizePath(root);
  if (!canonicalRoot) return null;
  return { rootScript: canonicalRoot, params: clonePlain(params) };
}

function subagent(exec, context) {
  return Boolean(exec?.parent || exec?.delegationDepth > 0 || exec?.agent?.session?.header?.origin === 'subagent'
    || context?.parent || context?.delegationDepth > 0 || context?.agent?.session?.header?.origin === 'subagent');
}

export function approvalFingerprint({ exec, verdict, context = {} }) {
  const root = rootAndParams(context);
  const binding = closureBinding(verdict);
  const cwd = normalizePath(context.cwd ?? exec?.cwd);
  const mode = context.mode;
  if (!root || !binding || !cwd || !MODE_SET.has(mode)) return null;
  return digest({
    toolName: exec?.name ?? exec?.toolName ?? null,
    args: clonePlain(exec?.arguments ?? exec?.args ?? context.arguments ?? {}),
    callId: exec?.callId ?? null,
    rootCallId: exec?.rootCallId ?? null,
    agent: agentIdentity(exec, context),
    cwd,
    mode,
    env: clonePlain(context.env ?? {}),
    trustedWorkspaceScripts: clonePlain(context.trustedWorkspaceScripts ?? []),
    policy: clonePlain(context.policy ?? {}),
    rootScript: root.rootScript,
    normalizedParams: root.params,
    // 闭包判别式（script / none）本身进指纹：形状一变指纹必变，许可绝不跨形状转移。
    executionClosure: clonePlain(binding),
    evidenceHash: verdict.evidenceHash ?? null,
  });
}

function eligible({ exec, verdict, context, interactiveAsk, service }) {
  const binding = closureBinding(verdict);
  const root = rootAndParams(context);
  return verdict?.action === 'ask'
    && verdict?.confirmable === true
    && context.mode === 'balanced'
    && bindingComplete(binding)
    && root !== null
    && normalizePath(context.cwd ?? exec?.cwd) !== null
    && interactiveAsk === true
    && typeof service?.request === 'function'
    && exec && typeof exec === 'object'
    && Boolean(exec.agent ?? context.agent)
    && !subagent(exec, context);
}

/**
 * 宿主 approval policy=never 的判定（task-12）。
 *
 * 只认「显式策略证据」，不拿一次 `rejected`/`unavailable` 反推——用户手动点拒绝、
 * 超时、无 answerer 都会返回同样的字符串，误标成「宿主关了确认」就是误导下一位执行者。
 * 证据来源限定在适配层已经拿得到的两个输入：context（装配层注入的宿主策略投影）
 * 与 service（ctx.get('approval') 的真服务，rc3 把默认策略放在 config.policy）。
 */
function isNeverPolicy(value) {
  if (value === 'never') return true;
  if (!value || typeof value !== 'object') return false;
  return value.effectivePolicy === 'never' || value.policy === 'never' || value.mode === 'never';
}

function neverPolicyOf(context, service, agent) {
  if ([
    context?.approval,
    context?.approvalPolicy,
    context?.effectivePolicy,
    context?.hostApprovalPolicy,
    service?.config,
  ].some(isNeverPolicy)) return true;
  // rc3 真宿主：per-session override 才是权威 effectivePolicy，config.policy 只是默认值。
  // 服务暴露 effectivePolicy(session) 时现问一次（只读、无副作用），拿不到就当未知，绝不猜测。
  const session = agent?.session;
  if (session !== undefined && session !== null && typeof service?.effectivePolicy === 'function') {
    try { return isNeverPolicy(service.effectivePolicy(session)); } catch { /* 未知 ⇒ 不误标 */ }
  }
  return false;
}

function raceWithTimeout(promise, timeoutMs, signal) {
  const controller = new AbortController();
  const abortFromCaller = () => controller.abort(signal?.reason);
  if (signal?.aborted) abortFromCaller();
  else signal?.addEventListener?.('abort', abortFromCaller, { once: true });
  let timer;
  const timeout = new Promise((resolve) => {
    timer = setTimeout(() => {
      resolve({ kind: 'unavailable', reason: 'timeout' });
      controller.abort(new Error('approval-timeout'));
    }, timeoutMs);
  });
  const aborted = new Promise((resolve) => {
    if (controller.signal.aborted) resolve({ kind: 'cancelled', reason: 'aborted' });
    else controller.signal.addEventListener('abort', () => resolve({ kind: 'cancelled', reason: 'aborted' }), { once: true });
  });
  return Promise.race([Promise.resolve().then(() => promise(controller.signal)), timeout, aborted])
    .finally(() => {
      clearTimeout(timer);
      signal?.removeEventListener?.('abort', abortFromCaller);
    });
}

export function createApprovalAdapter(options = {}) {
  const timeoutMs = Number.isFinite(options.timeoutMs) && options.timeoutMs > 0
    ? Math.min(options.timeoutMs, APPROVAL_TIMEOUT_MS) : APPROVAL_TIMEOUT_MS;
  const state = () => ({
    interactiveAsk: typeof options.getInteractiveAsk === 'function' ? options.getInteractiveAsk() : options.interactiveAsk,
    service: typeof options.getService === 'function' ? options.getService() : options.service,
  });
  return Object.freeze({
    async request(input) {
      const { exec, verdict, context = {} } = input ?? {};
      let current;
      try { current = state(); } catch { return { kind: 'unavailable', reason: 'service-unavailable' }; }
      const agent = exec?.agent ?? context.agent;
      // 宿主「完全权限 / 免确认」：问一次的机会已被宿主关掉。绝不发徒劳的 approval.request，
      // 直接带白话拒信 fail-closed；guard.mjs 会把本 reason 原样透传给用户（task-12）。
      if (neverPolicyOf(context, current.service, agent)) {
        return { kind: 'unavailable', reason: NEVER_POLICY_REASON, policy: 'never' };
      }
      if (!eligible({ exec, verdict, context, ...current })) return { kind: 'unavailable', reason: 'not-eligible' };
      const fingerprint = approvalFingerprint({ exec, verdict, context });
      if (!fingerprint) return { kind: 'unavailable', reason: 'incomplete-fingerprint' };
      const toolName = exec.name ?? exec.toolName;
      const callId = exec.callId;
      let result;
      try {
        // 请求对象除 `agent`/`signal` 外必须是「无损 JSON」：宿主网关
        // (`@deepseek-ai/dsh-api-gateway` `stream-protocol.ts` `projectRemoteEventRequest`)
        // 会把其余自有键整份转发给浏览器，命中 `isRemoteJsonValue` 失败就**同步抛**
        // `api gateway: Remote event request is not lossless JSON data`；`approval` 服务把
        // 这次抛出收敛成 `unavailable`，于是卡连出现的机会都没有（真机实测 0.8ms 落定）。
        // 因此可选键一律用条件展开：值为 `undefined` 的键不得出现在对象上（与宿主
        // `dsh-client-ui-approval` 对 `callId`/`displayReason` 的写法同一口径）。
        result = await raceWithTimeout((signal) => current.service.request({
          agent, toolName,
          ...(callId === undefined ? {} : { callId }),
          reason: context.reason ?? verdict.summary ?? '该操作需要一次性确认。',
          ...(context.displayReason === undefined ? {} : { displayReason: context.displayReason }),
          signal,
        }), timeoutMs, exec.signal);
      } catch {
        return { kind: 'unavailable', reason: 'error' };
      }
      // 策略在等待期间被切到 never（或状态直到 request 后才发现）：用同一判据复验，
      // 命中即把裸 `rejected`/`unavailable` 换成白话拒信，绝不把「用户拒绝」误标成 never。
      if (neverPolicyOf(context, current.service, agent)) {
        return { kind: 'unavailable', reason: NEVER_POLICY_REASON, policy: 'never' };
      }
      if (result?.kind === 'unavailable') return result;
      if (result?.kind === 'cancelled') return result;
      if (result === 'allowed-once') {
        let latest;
        try {
          latest = typeof options.revalidate === 'function' ? await options.revalidate(input) : verdict;
        } catch {
          return { kind: 'unavailable', reason: 'revalidation-error' };
        }
        let latestContext = context;
        if (typeof options.getContext === 'function') {
          try { latestContext = await options.getContext(exec, context); }
          catch { return { kind: 'unavailable', reason: 'revalidation-error' }; }
        }
        const latestFingerprint = approvalFingerprint({ exec, verdict: latest, context: latestContext });
        // 指纹本身已覆盖闭包判别式（`script` 的 complete/overBudget/members 与 `none` 的目标清单），
        // 因此「指纹相等」等价于「执行内容与目标一字未变」。这里再显式复核一次资格，
        // 避免将来有人把某条判据从指纹输入里摘掉时**无提示地**放宽复核强度。
        if (!latestFingerprint || latestFingerprint !== fingerprint || latest?.action !== 'ask'
          || latest?.confirmable !== true || !bindingComplete(closureBinding(latest))) {
          return { kind: 'rejected', reason: 'stale-approval' };
        }
        permissions.set(exec, { fingerprint, action: latest.action, reason: latest.reason ?? null });
        return { kind: 'allowed-once', fingerprint };
      }
      if (result === 'rejected') return { kind: 'rejected', reason: 'rejected' };
      if (result === 'cancelled') return { kind: 'cancelled', reason: 'cancelled' };
      return { kind: 'unavailable', reason: 'unavailable' };
    },
    consume(input) {
      const { exec, verdict, context = {} } = input ?? {};
      if (!exec || typeof exec !== 'object') return { kind: 'deny', reason: 'missing-exec' };
      const permit = permissions.get(exec);
      permissions.delete(exec);
      if (!permit) return { kind: 'deny', reason: 'no-permission' };
      let current;
      try { current = state(); } catch { return { kind: 'deny', reason: 'state-error' }; }
      if (!eligible({ exec, verdict, context, ...current })) return { kind: 'deny', reason: 'not-eligible' };
      const fingerprint = approvalFingerprint({ exec, verdict, context });
      if (fingerprint !== permit.fingerprint || verdict.action !== permit.action || (verdict.reason ?? null) !== permit.reason) {
        return { kind: 'deny', reason: 'stale-permission' };
      }
      return { kind: 'allow', reason: 'allowed-once' };
    },
    clear(exec) { if (exec && typeof exec === 'object') permissions.delete(exec); },
  });
}
