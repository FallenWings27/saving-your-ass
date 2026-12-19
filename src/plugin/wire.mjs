// src/plugin/wire.mjs — 运行时装配（零第三方运行依赖）。
//
// 职责边界：
//   - 本文件是「配置 → 实例 → DSH 接缝」的唯一装配处：policy / processGuard / vault /
//     evaluator / 串行脱敏审计日志 / 单调守卫 / 三保险箱工具都在这里取证并接线。
//   - 一切风险判定仍只在 core/evaluate.mjs；everything-vault 硬红线只在 vault/index.mjs；
//     脱敏只在 core/redact.mjs；单调接缝只在 plugin/guard.mjs；工具契约只在 plugin/tools.mjs。
//     本文件只做传参与生命周期编排，不复制任何一条判定 / 脱敏 / 路径规则。
//   - 审计写失败只 logger.warn，绝不改变裁决结果；写入前统一 redactObject。
//   - dispose() 逆序释放；任一步抛错只收集并 warning，不影响其余释放。
//   - 不 import 宿主包、不读真实进程表（processGuard 可由 options 注入夹具）、不写固定本机路径。

import { appendFileSync, mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { homedir, platform as hostPlatform } from 'node:os';

import { createPolicy } from '../core/policy.mjs';
import { createProcessGuard } from '../core/process-guard.mjs';
import { createEvaluator, EVALUATE_MODES } from '../core/evaluate.mjs';
import { redactObject } from '../core/redact.mjs';
import { createVault, pruneVault } from '../vault/index.mjs';
import { buildImpactCard, formatImpactCardText, humanizeAuditEvent } from '../humanizer/index.mjs';
import { createConfigStore, GUARDIAN_CONFIG_DEFAULTS } from './config-store.mjs';
import { registerGuardianFetchRoutes, registerGuardianHttpRoutes } from './http-api.mjs';
import { evaluateWithSessionCwd, installGuardianGuard, sessionCwdOf } from './guard.mjs';
import { createApprovalAdapter } from './approval.mjs';
import { registerGuardianTools, GUARDIAN_TOOL_NAMES } from './tools.mjs';
import { createGuardianStatusService, GUARDIAN_STATUS_SERVICE } from './status-service.mjs';

const AUDIT_DIR_NAME = 'guardian-audit';
const VAULT_DIR_NAME = 'guardian-vault';
const GUARDIAN_MODES = Object.freeze(['balanced', 'strict', 'observe']);

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function asString(value) {
  return typeof value === 'string' ? value : (value === null || value === undefined ? '' : String(value));
}

function asList(value) {
  if (Array.isArray(value)) return value.filter((item) => typeof item === 'string' && item.trim().length > 0);
  if (typeof value === 'string' && value.trim().length > 0) return [value];
  return [];
}

function normalizeMode(value) {
  return GUARDIAN_MODES.includes(value) ? value : 'balanced';
}

/** 本地日期（审计文件名口径）；注入 now 供测试冻结字节。 */
function dateStampOf(now) {
  const d = now instanceof Date ? now : new Date();
  const year = d.getFullYear();
  const month = String(d.getMonth() + 1).padStart(2, '0');
  const day = String(d.getDate()).padStart(2, '0');
  return `${year}-${month}-${day}`;
}

/**
 * 装配审计写入器：
 *   - 串行 appendFileSync（避免异步交错导致 jsonl 半行）；
 *   - 每条事件先 redactObject；
 *   - 目录 / 写失败只 logger.warn，不抛给裁决主流程。
 */
export function createAuditWriter(options = {}) {
  const logger = options.logger ?? null;
  const dir = asString(options.auditDir);
  const now = typeof options.now === 'function' ? options.now : (() => new Date());
  const fsApi = isPlainObject(options.fsApi) ? options.fsApi : {};
  const mkdir = typeof fsApi.mkdirSync === 'function' ? fsApi.mkdirSync : mkdirSync;
  const append = typeof fsApi.appendFileSync === 'function' ? fsApi.appendFileSync : appendFileSync;
  let currentDay = null;
  let currentPath = null;
  let disposed = false;

  if (dir.length === 0) return Object.freeze({ file: null, write() {}, dispose() {} });

  function warn(error) {
    try { logger?.warn?.('[dsh-guardian] 审计写入失败（不影响裁决）：', error); } catch { /* 静默 */ }
  }

  function pathOf(day) {
    if (currentDay === day && currentPath !== null) return currentPath;
    currentDay = day;
    currentPath = join(dir, `audit-${day}.jsonl`);
    return currentPath;
  }

  function write(event) {
    if (disposed) return;
    let line;
    try {
      line = `${JSON.stringify(redactObject(event))}\n`;
    } catch (error) {
      warn(error);
      return;
    }
    try {
      mkdir(dir, { recursive: true });
    } catch (error) {
      warn(error);
      return;
    }
    try {
      // 每次写前再算一次日期：跨零点自动切文件，不缓存陈旧路径。
      append(pathOf(dateStampOf(now())), line, 'utf8');
    } catch (error) {
      warn(error);
    }
  }

  return Object.freeze({
    get file() { return currentPath; },
    write,
    dispose() { disposed = true; },
  });
}

/**
 * 从 config / env.DSH_HOME / cwd 解析装配输入（不写死本机路径）。
 * 优先级：显式选项 > config > env > 宿主缺省。
 */
function resolveInputs(config = {}, options = {}) {
  const env = isPlainObject(options.env) ? options.env
    : (isPlainObject(config.env) ? config.env : (isPlainObject(globalThis.process?.env) ? globalThis.process.env : {}));
  const cwd = asString(options.cwd) || asString(config.cwd) || asString(globalThis.process?.cwd?.());
  const dshHome = asString(options.dshHome) || asString(config.dshHome) || asString(env.DSH_HOME)
    || join(homedir(), '.dsh');
  const vaultRoot = asString(options.vaultRoot) || asString(config.vaultRoot)
    || join(dshHome, VAULT_DIR_NAME);
  const auditDir = asString(options.auditDir) || asString(config.auditDir)
    || join(dshHome, AUDIT_DIR_NAME);
  const mode = normalizeMode(options.mode ?? config.mode);
  return { env, cwd, dshHome, vaultRoot, auditDir, mode };
}

/**
 * 装配完整运行时（不挂 ctx；供测试与外部复用）。
 *
 * @param {object} [config]
 * @param {object} [options] 夹具注入点（processGuard / now / fsApi / logger / env / cwd / mode）
 */
export function createGuardian(config = {}, options = {}) {
  const cfg = isPlainObject(config) ? config : {};
  const opt = isPlainObject(options) ? options : {};
  const input = resolveInputs(cfg, opt);
  // 审计写失败必须能被宿主/测试观察到：无显式 logger 时回退到注入 ctx.logger。
  const logger = opt.logger ?? cfg.logger ?? opt.ctx?.logger ?? null;
  const platform = opt.platform ?? cfg.platform ?? hostPlatform();
  const mode = input.mode;
  const now = typeof opt.now === 'function' ? opt.now : (() => new Date());
  const fsApi = isPlainObject(opt.fsApi) ? opt.fsApi : {};

  // policy / evaluator 做成可热重建的工厂：Web 面板改档位或目录后，reconfigure() 就地换掉，
  // guard 每次裁决通过 getMode()/getEvaluator() 取最新快照，下一笔工具调用立刻生效。
  const buildPolicy = (allowRoots, protectedRoots) => createPolicy({
    platform,
    env: input.env,
    home: opt.home ?? cfg.home,
    tmp: opt.tmp ?? cfg.tmp,
    workspaceRoot: input.cwd,
    dshHome: input.dshHome,
    allowRoots: [...asList(allowRoots), ...asList(opt.allowRoots)],
    protectedRoots: [...asList(protectedRoots), ...asList(opt.protectedRoots)],
    fsApi,
  });
  const injectedPolicy = isPlainObject(opt.policy) && (
    typeof opt.policy.classifyPath === 'function' || typeof opt.policy.workspaceRoot === 'string'
  ) ? opt.policy : null;
  const policy = injectedPolicy ?? buildPolicy(cfg.allowRoots, cfg.protectedRoots);

  // 测试夹具可注入伪 processGuard；生产也显式构造（listProcesses 仍由 createProcessGuard 管理）。
  // 受控测试沙盒的端口 / profile 豁免不经 Web 面板写入（仅接受插件配置与程序化入口）：config.sandboxPorts / config.sandboxProfiles
  // 与 options.processGuard 上的同名项合并，opt 优先；缺省一个键都不塞 —— createProcessGuard 用
  // Object.hasOwn 判断 opt-in，塞入空数组会把「默认保护全部 profile / 端口」悄悄改成零豁免。
  // config-store 的 CONFIG_FIELDS 不收这两个键，Web 面板无法设置，正是这里要的边界。
  const processGuardOptions = isPlainObject(opt.processGuard) ? { ...opt.processGuard } : {};
  for (const key of ['sandboxPorts', 'sandboxProfiles']) {
    if (!Object.hasOwn(processGuardOptions, key) && Object.hasOwn(cfg, key)) {
      processGuardOptions[key] = cfg[key];
    }
  }
  const processGuard = typeof opt.processGuard?.classifyTarget === 'function'
    ? opt.processGuard
    : createProcessGuard(processGuardOptions);

  /**
   * 保险箱门面工厂：留存天数 / 容量上限 / 受保护根都来自当前生效配置。
   * store.mjs 的并发锁是模块级 Map（按路径），重建门面不会丢在途锁，见 src/vault/store.mjs。
   */
  const buildVault = (nextPolicy, nextRetentionDays, nextMaxSizeGb, nextProtected) => {
    const vault = createVault({
      vaultRoot: input.vaultRoot,
      policy: nextPolicy,
      workspaceRoot: input.cwd,
      dshHome: input.dshHome,
      protectedRoots: [...asList(nextProtected), ...asList(opt.protectedRoots)],
      retentionDays: nextRetentionDays,
      maxSizeBytes: nextMaxSizeGb * (1024 ** 3),
      fsOps: fsApi,
      now,
    });
    try {
      pruneVault(vault);
    } catch (error) {
      try { logger?.warn?.('[dsh-guardian] 保险箱自动清理失败（不影响使用）：', error); } catch { /* 静默 */ }
    }
    return vault;
  };

  const injectedEvaluator = typeof opt.evaluator?.evaluateToolCall === 'function' ? opt.evaluator : null;
  // 受信任工作区脚本白名单同 sandboxPorts/sandboxProfiles 边界：仅程序化入口 / 插件配置显式传入，
  // 绝不进 config-store.mjs CONFIG_FIELDS（Web 面板不可写），缺省不传 → evaluator 零豁免。
  const trustedWorkspaceScripts = Object.hasOwn(opt, 'trustedWorkspaceScripts')
    ? opt.trustedWorkspaceScripts
    : (Object.hasOwn(cfg, 'trustedWorkspaceScripts') ? cfg.trustedWorkspaceScripts : undefined);
  const buildEvaluator = (nextMode, nextPolicy) => injectedEvaluator ?? createEvaluator({
    mode: nextMode,
    policy: nextPolicy,
    processGuard,
    env: input.env,
    workspaceRoot: input.cwd,
    fsApi,
    now,
    ...(trustedWorkspaceScripts !== undefined ? { trustedWorkspaceScripts } : {}),
  });

  // 配置存储：**只在显式开启时**创建——默认创建会给既有单测引入落盘副作用。HTTP API 以它为硬前置（normalizeDeps 缺 getConfig/update 会抛）。
  // 必须先于保险箱构造：启动时要从已持久化配置读取留存 / 容量 / 开关。
  let configStore = null;
  let persistedOnBoot = null;
  const configEnabled = (typeof opt.configPath === 'string' && opt.configPath.length > 0)
    || cfg.enableConfigStore === true;
  if (configEnabled) {
    try {
      const configDefaults = isPlainObject(cfg.defaults) ? cfg.defaults : {
        mode: cfg.mode,
        vaultEnabled: cfg.vaultEnabled,
        vaultRetentionDays: cfg.vaultRetentionDays,
        vaultMaxSizeGb: cfg.vaultMaxSizeGb,
        allowRoots: cfg.allowRoots,
        protectedRoots: cfg.protectedRoots,
      };
      configStore = createConfigStore({
        configPath: opt.configPath ?? cfg.configPath,
        policyOptions: {
          platform,
          env: input.env,
          home: opt.home ?? cfg.home,
          tmp: opt.tmp ?? cfg.tmp,
          workspaceRoot: input.cwd,
          dshHome: input.dshHome,
        },
        defaults: configDefaults,
        logger,
        now,
        fsApi,
        // 落盘成功后同步热重建裁决面：面板切档 / 改目录 / 改保险箱参数，下一笔工具调用立刻生效。
        onChange: (nextConfig) => {
          try {
            reconfigureFromConfig(nextConfig);
          } catch (error) {
            try { logger?.warn?.('[dsh-guardian] 配置已保存但热重载失败（磁盘态仍生效）：', error); } catch { /* 静默 */ }
          }
        },
      });
      // 若磁盘已有持久化配置（source === 'file'），启动时同步应用到内存裁决面，不忽略用户面板已存设定。
      if (configStore.getState()?.source === 'file') persistedOnBoot = configStore.getConfig();
    } catch (error) {
      configStore = null;
      try { logger?.warn?.('[dsh-guardian] 配置存储装配失败（HTTP API 将不装配）：', error); } catch { /* 静默 */ }
    }
  }

  // 启动态：持久化配置 > 显式 cfg > 库级默认（config-store 的 GUARDIAN_CONFIG_DEFAULTS）。
  const bootConfig = persistedOnBoot ?? {};
  const bootRetentionDays = bootConfig.vaultRetentionDays ?? cfg.vaultRetentionDays
    ?? GUARDIAN_CONFIG_DEFAULTS.vaultRetentionDays;
  const bootMaxSizeGb = bootConfig.vaultMaxSizeGb ?? cfg.vaultMaxSizeGb
    ?? GUARDIAN_CONFIG_DEFAULTS.vaultMaxSizeGb;
  const bootAllow = bootConfig.allowRoots ?? cfg.allowRoots;
  const bootProtected = bootConfig.protectedRoots ?? cfg.protectedRoots;
  const bootEnabled = bootConfig.vaultEnabled ?? cfg.vaultEnabled ?? true;
  const bootMode = bootConfig.mode ?? mode;

  // 热态快照：guard / tools / HTTP 每笔调用都读这里，换档 / 改目录 / 改保险箱参数后无需重启。
  const state = {
    mode: normalizeMode(bootMode),
    allowRoots: bootAllow,
    protectedRoots: bootProtected,
    vaultRetentionDays: bootRetentionDays,
    vaultMaxSizeGb: bootMaxSizeGb,
    policy: injectedPolicy ?? buildPolicy(bootAllow, bootProtected),
    evaluator: null,
    vault: null,
    vaultEnabled: bootEnabled !== false,
  };
  state.evaluator = buildEvaluator(state.mode, state.policy);
  try {
    state.vault = buildVault(state.policy, bootRetentionDays, bootMaxSizeGb, bootProtected);
  } catch (error) {
    try { logger?.warn?.('[dsh-guardian] 保险箱装配失败（守卫仍可用，保险箱工具将不可用）：', error); } catch { /* 静默 */ }
  }

  const getMode = () => state.mode;
  const getEvaluator = () => state.evaluator;
  const getVault = () => state.vault;
  const isVaultEnabled = () => state.vaultEnabled;
  const configToPatch = (nextConfig) => ({
    mode: nextConfig?.mode,
    allowRoots: nextConfig?.allowRoots,
    protectedRoots: nextConfig?.protectedRoots,
    vaultRetentionDays: nextConfig?.vaultRetentionDays,
    vaultMaxSizeGb: nextConfig?.vaultMaxSizeGb,
    vaultEnabled: nextConfig?.vaultEnabled,
  });
  const reconfigureFromConfig = (nextConfig) => reconfigure(configToPatch(nextConfig));

  /**
   * 原子热重建：policy / evaluator / mode / vault 一起换；审计器不重建。
   * 任一环节抛错则整体保持旧状态，绝不留下半新半旧的裁决面。
   * 部分 patch 未传入的字段沿用当前已生效热态，绝不静默回退到启动初值。
   * store.mjs 的并发锁是模块级集合，重建门面不会中断在途条目。
   */
  function reconfigure(patch = {}) {
    const next = isPlainObject(patch) ? patch : {};
    const nextMode = next.mode === undefined ? state.mode : normalizeMode(next.mode);
    const nextAllow = next.allowRoots === undefined ? state.allowRoots : next.allowRoots;
    const nextProtected = next.protectedRoots === undefined ? state.protectedRoots : next.protectedRoots;
    const nextRetentionDays = next.vaultRetentionDays === undefined
      ? state.vaultRetentionDays : next.vaultRetentionDays;
    const nextMaxSizeGb = next.vaultMaxSizeGb === undefined
      ? state.vaultMaxSizeGb : next.vaultMaxSizeGb;
    const nextEnabled = next.vaultEnabled === undefined ? state.vaultEnabled : next.vaultEnabled !== false;
    const nextPolicy = injectedPolicy ?? buildPolicy(nextAllow, nextProtected);
    const nextEvaluator = buildEvaluator(nextMode, nextPolicy);
    // 只有保险箱相关参数或策略依赖真变了才重建门面（无谓重建会浪费一次配置快照）。
    const vaultChanged = nextRetentionDays !== state.vaultRetentionDays
      || nextMaxSizeGb !== state.vaultMaxSizeGb
      || nextAllow !== state.allowRoots
      || nextProtected !== state.protectedRoots
      || state.vault === null;
    let nextVault = state.vault;
    if (vaultChanged) {
      nextVault = buildVault(nextPolicy, nextRetentionDays, nextMaxSizeGb, nextProtected);
    }
    state.policy = nextPolicy;
    state.mode = nextMode;
    state.allowRoots = nextAllow;
    state.protectedRoots = nextProtected;
    state.vaultRetentionDays = nextRetentionDays;
    state.vaultMaxSizeGb = nextMaxSizeGb;
    state.evaluator = nextEvaluator;
    state.vault = nextVault;
    state.vaultEnabled = nextEnabled;
    return Object.freeze({
      mode: state.mode,
      allowRoots: asList(nextAllow),
      protectedRoots: asList(nextProtected),
      vaultRetentionDays: nextRetentionDays,
      vaultMaxSizeGb: nextMaxSizeGb,
      vaultEnabled: state.vaultEnabled,
    });
  }

  const audit = createAuditWriter({
    logger,
    auditDir: input.auditDir,
    now,
    fsApi,
  });

  const onEvent = (event) => audit.write(event);

  return Object.freeze({
    config: cfg,
    // 一律走 getter：reconfigure() 之后外部读到的必定是最新态，不会拿到构造时的旧快照。
    get mode() { return state.mode; },
    dshHome: input.dshHome,
    vaultRoot: input.vaultRoot,
    auditDir: input.auditDir,
    cwd: input.cwd,
    get policy() { return state.policy; },
    processGuard,
    // 动态门面：热重载后读到的必定是新 vault，而不是构造时的旧快照。
    get vault() { return state.vault; },
    get vaultEnabled() { return state.vaultEnabled; },
    get evaluator() { return state.evaluator; },
    getMode,
    getEvaluator,
    getVault,
    isVaultEnabled,
    reconfigure,
    configStore,
    audit,
    onEvent,
    logger,
  });
}

/**
 * 把运行时挂到 DSH ctx：单调守卫 + 三个保险箱工具。
 * 返回 { installed, protected, warning?, dispose() }。
 *
 * 无 ctx.tools.guard 时由 installGuardianGuard 如实返回 protected:false 并显式告警；
 * 此处不伪装单调保护，仍注册工具，dispose 逆序释放。
 */
export function applyGuardian(ctx, config = {}, options = {}) {
  // 把 ctx 透传给装配器，审计写失败的 warning 才能落到 ctx.logger。
  const runtime = options.runtime ?? createGuardian(config, { ...options, ctx });
  const logger = runtime.logger;
  const audit = runtime.audit;
  const onEvent = runtime.onEvent;
  const approvalEnv = isPlainObject(options.env) ? options.env
    : (isPlainObject(config.env) ? config.env : (isPlainObject(globalThis.process?.env) ? globalThis.process.env : {}));

  const approvalAdapter = createApprovalAdapter({
    getInteractiveAsk: () => options.interactiveAsk !== false,
    // 审批服务可能在运行期挂载/卸载；探测结果不得缓存成永久事实。
    getService: () => {
      try { return typeof ctx?.get === 'function' ? ctx.get('approval') : ctx?.approval; }
      catch { return null; }
    },
    revalidate: async (input) => evaluateWithSessionCwd(ctx, input.exec, runtime.getEvaluator(), { mode: runtime.mode }),
    getContext: (exec, previous) => ({ ...previous, cwd: sessionCwdOf(ctx, exec) ?? exec?.cwd, mode: runtime.mode, env: { ...approvalEnv }, policy: runtime.policy, rootScript: exec?.arguments?.file_path ?? exec?.arguments?.script ?? exec?.cwd ?? runtime.cwd, normalizedParams: exec?.arguments ?? exec?.args ?? {} }),
  });
  const guard = installGuardianGuard(ctx, {
    mode: runtime.mode,
    evaluator: runtime.evaluator,
    // 热态：面板改档 / 改目录后，下一笔工具调用就按新的裁决面走。
    ...(typeof runtime.getMode === 'function' ? { getMode: runtime.getMode } : {}),
    ...(typeof runtime.getEvaluator === 'function' ? { getEvaluator: runtime.getEvaluator } : {}),
    // ask 的白话影响卡：humanizer 只在装配层引用，guard.mjs 保持 core/vault-only 依赖白名单。
    humanizeAsk: (verdict) => {
      const card = buildImpactCard(verdict);
      return { en: formatImpactCardText(card, 'en'), 'zh-CN': formatImpactCardText(card, 'zh') };
    },
    onEvent,
    logger,
    interactiveAsk: options.interactiveAsk !== false,
    approvalAdapter,
    approvalContextOf: (exec) => ({ cwd: sessionCwdOf(ctx, exec) ?? exec?.cwd, env: { ...approvalEnv }, policy: runtime.policy, rootScript: exec?.arguments?.file_path ?? exec?.arguments?.script ?? exec?.cwd ?? runtime.cwd, normalizedParams: exec?.arguments ?? exec?.args ?? {} }),
  });

  let tools = null;
  let toolsError = null;
  try {
    tools = registerGuardianTools(ctx, {
      vault: runtime.vault,
      getSessionCwd: (exec) => sessionCwdOf(ctx, exec),
      mode: runtime.mode,
      // 动态回调：面板改档 / 改保险箱参数 / 关开关后，下一笔工具调用立刻按新态裁决。
      ...(typeof runtime.getMode === 'function' ? { getMode: runtime.getMode } : {}),
      ...(typeof runtime.getVault === 'function' ? { getVault: runtime.getVault } : {}),
      ...(typeof runtime.isVaultEnabled === 'function' ? { isVaultEnabled: runtime.isVaultEnabled } : {}),
      onEvent,
      logger,
    });
  } catch (error) {
    toolsError = error;
    try { logger?.warn?.('[dsh-guardian] 保险箱工具注册失败：', error); } catch { /* 静默 */ }
  }

  const disposers = [];
  if (typeof guard.dispose === 'function') disposers.push(guard.dispose);
  if (typeof tools === 'function') disposers.push(tools);

  // HTTP API：需要 configStore 就绪；在真实 rc5 宿主中同时兼容两条路径：
  //   1. `connection.fetch.register`（优先，真实 Web 宿主下 `/api` 共享通道已走 connection.admit 鉴权）；
  //   2. `webServer.register({ kind: 'prefix', path: '/api/dsh-guardian' })`（离线/无 connection 宿主兜底）。
  // 装配期绝不读 getOrigin()/port、绝不监听端口（http-api 自己的契约要求）。
  let httpRoutes = null;
  let httpError = null;
  const httpDepsOf = (extra = {}) => ({
    configStore: runtime.configStore,
    // http-api.mjs 的 normalizeDeps 原样返回 deps，所有 vault 读取都在请求处理期内惰性发生；
    // 用 getter 暴露当前门面，不修改 http-api.mjs（已 1179 行，接近封顶）。
    get vault() { return runtime.vault; },
    auditDir: runtime.auditDir,
    onAuditEvent: onEvent,
    humanizeEvent: (event) => humanizeAuditEvent(event),
    getProtection: () => ({
      installed: guard.installed === true,
      protected: guard.protected === true,
      ...(guard.warning ? { warning: guard.warning } : {}),
      ...(guard.reason ? { reason: guard.reason } : {}),
    }),
    ...extra,
  });
  const mountHttp = (webServer, extra = {}) => {
    if (!webServer || typeof webServer.register !== 'function' || !runtime.configStore) return null;
    try {
      const disposeHttp = registerGuardianHttpRoutes(webServer, httpDepsOf(extra));
      httpRoutes = { dispose: disposeHttp };
      return disposeHttp;
    } catch (error) {
      httpError = error;
      try { logger?.warn?.('[dsh-guardian] HTTP API 装配失败（其余能力不受影响）：', error); } catch { /* 静默 */ }
      return null;
    }
  };
  const mountFetch = (connection, extra = {}) => {
    if (!connection?.fetch || typeof connection.fetch.register !== 'function' || !runtime.configStore) return null;
    try {
      const disposeFetch = registerGuardianFetchRoutes(connection, httpDepsOf(extra));
      httpRoutes = { dispose: disposeFetch };
      return disposeFetch;
    } catch (error) {
      httpError = error;
      try { logger?.warn?.('[dsh-guardian] Connection Fetch API 装配失败（其余能力不受影响）：', error); } catch { /* 静默 */ }
      return null;
    }
  };

  if (ctx && typeof ctx.inject === 'function') {
    let fetchMounted = false;
    try {
      ctx.inject(['connection'], (sctx) => {
        const connection = typeof sctx?.get === 'function' ? sctx.get('connection') : sctx?.connection;
        const disposeFetch = mountFetch(connection, { ctx: sctx });
        if (typeof disposeFetch === 'function') {
          fetchMounted = true;
          if (typeof sctx?.effect === 'function') sctx.effect(() => disposeFetch);
        }
      });
    } catch (error) {
      httpError = error;
      try { logger?.warn?.('[dsh-guardian] connection 注入失败（降级尝试 webServer）：', error); } catch { /* 静默 */ }
    }
    try {
      ctx.inject(['webServer'], (sctx) => {
        // 若 connection.fetch 已挂载，无需在 webServer 重复挂第二份路由；否则（如仅装 webServer 的宿主/测试）走 prefix 路由。
        const liveConn = typeof sctx?.get === 'function' ? sctx.get('connection') : undefined;
        if (fetchMounted || typeof liveConn?.fetch?.register === 'function') return;
        const disposeHttp = mountHttp(sctx?.webServer, { ctx: sctx });
        if (typeof disposeHttp === 'function' && typeof sctx?.effect === 'function') sctx.effect(() => disposeHttp);
      });
    } catch (error) {
      httpError = error;
      try { logger?.warn?.('[dsh-guardian] webServer 注入失败（HTTP API 不装配）：', error); } catch { /* 静默 */ }
    }
  } else if (ctx?.connection?.fetch?.register) {
    const disposeFetch = mountFetch(ctx.connection, { ctx });
    if (typeof disposeFetch === 'function') disposers.push(disposeFetch);
  } else if (ctx?.webServer) {
    const disposeHttp = mountHttp(ctx.webServer, { ctx });
    if (typeof disposeHttp === 'function') disposers.push(disposeHttp);
  }

  // 只读 guardianStatus 服务（Mirai Free 同装联动）：零强依赖。
  //   - 只探测 ctx.provide 是否存在且为函数；宿主没提供就静默跳过，不创建服务、不改变任何保护能力。
  //   - **绝不新增 inject**：本服务走 provide 单向输出，不读取任何未声明的宿主服务属性
  //     （Cordis Proxy 下取未声明属性会当场抛 cannot get property；这里连碰都不碰）。
  //   - 注册失败（重复提供 / 宿主实现异常）只 warn，不影响守卫 / 工具 / HTTP 的装配与裁决。
  //   - dispose 时优先调用 ctx.provide 返回的 disposer 清理服务绑定（逆序释放链的最前段）。
  let disposeStatus = null;
  let statusError = null;
  if (typeof ctx?.provide === 'function') {
    try {
      let statusService = null;
      const statusFsApi = isPlainObject(options.fsApi) ? options.fsApi : undefined;
      const statusNow = typeof options.now === 'function' ? options.now : undefined;
      const statusOf = () => {
        if (statusService === null) {
          statusService = createGuardianStatusService({
            getMode: runtime.getMode,
            isProtected: () => guard.protected === true,
            getVault: runtime.getVault,
            auditDir: runtime.auditDir,
            ...(statusFsApi !== undefined ? { fsApi: statusFsApi } : {}),
            ...(statusNow !== undefined ? { now: statusNow } : {}),
            interactiveAsk: options.interactiveAsk !== false,
          });
        }
        return statusService;
      };
      // 暴露一个稳定的只读门面：消费方按 ctx.guardianStatus.snapshot() 取全新冻结快照，
      // 也可直接读 mode/protected/todayCounts/vaultCount/recentHumanEvents/approvalPolicy 六个字段。
      const facade = Object.freeze({
        schemaVersion: statusOf().schemaVersion,
        snapshot: () => statusOf().snapshot(),
        get mode() { return statusOf().mode; },
        get protected() { return statusOf().protected; },
        get todayCounts() { return statusOf().todayCounts; },
        get vaultCount() { return statusOf().vaultCount; },
        get recentHumanEvents() { return statusOf().recentHumanEvents; },
        get approvalPolicy() { return statusOf().approvalPolicy; },
      });
      const maybeDispose = ctx.provide(GUARDIAN_STATUS_SERVICE, facade);
      const unbind = typeof maybeDispose === 'function' ? maybeDispose : null;
      // 即使宿主 provide 不返回 disposer，也在本侧把服务标记 disposed（快照 disposed:true），
      // 让消费方能判「插件已卸载」；宿主侧绑定清理则尽力而为。
      disposeStatus = () => {
        try { statusOf().dispose(); } catch { /* 静默 */ }
        if (typeof unbind === 'function') unbind();
      };
    } catch (error) {
      statusError = error;
      try { logger?.warn?.('[dsh-guardian] guardianStatus 服务装配失败（不影响保护能力）：', error); } catch { /* 静默 */ }
    }
  }

  // 激活回执：**必须是正向的、可被 grep 的**。
  //
  // 为什么非有不可（真宿主装配实测）：本插件第一次装进真实 rc5 宿主时整条没激活，
  // 而当时唯一看出来的办法是日志里那句 `1 entry did not activate`。反过来说，
  // 「日志里没有 did not activate」**并不能**证明插件活着 —— 压根没加载时同样零告警，
  // 于是「装上了吗」这个问题在宿主侧变成不可判定的（假通过）。
  // 故在装配成功的最后一步留一条正向证据，让 `grep '\[dsh-guardian\] 已激活'` 一句话可验。
  // 同时：真实 rc5 宿主未传 `--log-level` 时 `ctx.logger.info` 可能被默认级别过滤，
  // 若仅依赖 logger.info 会让启动控制台静音；但在单测中需保持 stdout 干净、只认 logger，
  // 故当显式传入 options.logger 时只打 logger，真实宿主（无 options.logger 且有 ctx.inject）补打一条 stdout。
  //
  // 降级分支用 warn 且**如实写出原因**：安全工具最不能有的缺陷就是「以为有保护、其实没有」。
  // 日志本身失败绝不影响装配（try 包住）。
  try {
    const banner = guard.protected === true
      ? `[dsh-guardian] 已激活 mode=${runtime.mode} 单调守卫已接管 tools=${GUARDIAN_TOOL_NAMES.length} configStore=${runtime.configStore ? 'on' : 'off'}`
      : `[dsh-guardian] 已激活但未接管 mode=${runtime.mode} reason=${guard.reason ?? 'unknown'} —— 当前不受单调保护`;
    if (guard.protected === true) {
      logger?.info?.(banner);
    } else {
      logger?.warn?.(banner);
    }
    if (!options.logger && typeof ctx?.inject === 'function' && typeof console?.log === 'function') {
      console.log(banner);
    }
  } catch { /* 静默 */ }

  let disposed = false;
  let disposeResult = null;
  return {
    installed: guard.installed === true,
    protected: guard.protected === true,
    ...(guard.warning ? { warning: guard.warning } : {}),
    ...(guard.reason ? { reason: guard.reason } : {}),
    runtime,
    toolNames: [...GUARDIAN_TOOL_NAMES],
    toolsError,
    // 面板与外部调用方需要的两个句柄（无配置存储 / 无 webServer 时为 null）。
    configStore: runtime.configStore,
    httpRoutes,
    ...(httpError ? { httpError } : {}),
    ...(statusError ? { statusError } : {}),
    /**
     * 逆序卸载。**幂等且返回值稳定**：重复调用返回第一次的结果，绝不返回 `undefined`。
     * 理由：`src/index.mjs` 的 `apply()` 把本方法挂到返回的 effect 函数上，调用方（含宿主与
     * 测试）会把它当「卸载报告」读；同一次卸载第二次读回 `undefined` 会让
     * 「dispose 干不干净」变得不可判定（集成测试实测踩到）。
     */
    dispose() {
      if (disposed) return disposeResult ?? [];
      disposed = true;
      const errors = [];
      // guardianStatus 的 provide disposer 先清理（服务绑定是最后挂、最先摘）。
      if (typeof disposeStatus === 'function') {
        try { disposeStatus(); } catch (error) { errors.push(error); }
      }
      for (const disposeOne of disposers.slice().reverse()) {
        try { disposeOne(); } catch (error) { errors.push(error); }
      }
      try { typeof audit.dispose === 'function' && audit.dispose(); } catch (error) { errors.push(error); }
      for (const error of errors) {
        try { logger?.warn?.('[dsh-guardian] dispose 失败：', error); } catch { /* 静默 */ }
      }
      disposeResult = errors;
      return errors;
    },
  };
}

export { GUARDIAN_MODES, normalizeMode, EVALUATE_MODES, AUDIT_DIR_NAME, VAULT_DIR_NAME };
