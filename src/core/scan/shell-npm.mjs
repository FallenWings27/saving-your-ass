// src/core/scan/shell-npm.mjs — npm/pnpm/yarn/npx/dlx 脚本静态展开与 monorepo workspace 展开。
// 从 shell-commands.mjs 拆出以解除其 1200 行封顶。职责：
// ① `npm/pnpm/yarn run <script>` 静态展开 `package.json`（深度/数量双向封顶，环即停），子 finding 保留 target/category。
// ② monorepo 多包与 exec 载荷解析委托 `npm-workspace.mjs`（顶层 `await import` 兼容 data: URL 负控，缺失即 fail-closed）。
// ③ 无循环依赖：本模块**只**导入 `./common.mjs` / `./shell-split.mjs` / `node:fs` 与动态 `./npm-workspace.mjs`；
//    递归扫描通过调用方注入的 `context.scanShell` 回调完成，绝不反向导入 `./shell-commands.mjs`。

import { readFileSync as nodeReadFileSync, readdirSync as nodeReaddirSync, statSync as nodeStatSync, lstatSync as nodeLstatSync } from 'node:fs';

import {
  createFinding, excerpt,
} from './common.mjs';
import {
  argsOf, hasAnyFlag, positionalTargets,
} from './shell-split.mjs';

// monorepo 多包展开：**必须**走顶层 `await import`（原因见 shell-commands.mjs 文件头 ⑤）。
// 这里刻意不加 `node:` 前缀之外的任何依赖，且失败即 `null`——调用方据此 fail-closed。
export const WORKSPACE_MODULE = await import('./npm-workspace.mjs').catch(() => null);

/** 生产缺省的 fs 能力（只有「未注入 fs」时才用；注入即隔离，见 `workspaceFsApi`）。 */
const nodeFsCapabilities = Object.freeze({
  readFileSync: nodeReadFileSync, readdirSync: nodeReaddirSync, statSync: nodeStatSync, lstatSync: nodeLstatSync,
});

// ── 公开常量 ───────────────────────────────────────────────────────────────

/** npm 脚本递归展开的最大深度（防 `pre<x>`/`post<x>` 互调把扫描拖成指数）。 */
export const MAX_NPM_EXPAND_DEPTH = 16;

/** 一次扫描里允许展开的脚本总数上限。 */
export const MAX_NPM_SCRIPTS = 64;

/** 包管理器执行体（命令名已归一：`.cmd` 后缀已被剥掉）。 */
export const NPM_SCRIPT_RUNNERS = Object.freeze(['npm', 'pnpm', 'yarn', 'npx', 'pnpx', 'bunx']);

/**
 * 紧凑 finding 构造器：语义与 `shell-commands.mjs` 的 `make` / `common.mjs` 的 `createFinding` 完全一致
 * （同一个校验、同一个冻结结果）。
 */
function make(ruleId, severity, category, message, redirectHint, line, extra) {
  return createFinding({ ruleId, severity, category, message, redirectHint, line, ...(extra ?? {}) });
}

/** 相对路径按语句上下文的工作目录解析（与 shell-commands.mjs 的 `resolveTarget` 同义）。 */
function resolveTarget(statement, path, fallbackCwd = null) {
  const value = String(path ?? '');
  if (value.length === 0) return { path: value, dynamic: true };
  if (/^(?:~|[A-Za-z]:[\\/]|\\\\|\/)/.test(value)) return { path: value, dynamic: false };
  if (statement.cwdDynamic === true) return { path: value, dynamic: true };
  const rawBase = typeof statement.cwd === 'string' && statement.cwd.length > 0 ? statement.cwd : fallbackCwd;
  if (typeof rawBase !== 'string' || rawBase.length === 0) return { path: value, dynamic: false };
  const base = rawBase.replace(/[\\/]+$/, '');
  const separator = base.includes('\\') && !base.includes('/') ? '\\' : '/';
  return { path: `${base}${separator}${value}`, dynamic: false };
}

export function createScanContext(options, lang, scanShell) {
  const internal = options.npm !== null && typeof options.npm === 'object' ? options.npm : {};
  const injectedFs = options.fsApi !== undefined && options.fsApi !== null;
  const cwd = typeof options.cwd === 'string' && options.cwd.trim().length > 0
    ? options.cwd.trim()
    : (typeof internal.cwd === 'string' && internal.cwd.trim().length > 0 ? internal.cwd.trim() : null);
  return {
    lang,
    scanShell,
    cwd,
    // 展开 workspace 需要目录枚举能力；注入方没给就退回 node:fs（生产缺省）。
    // 刻意**不**把 `readdirSync` 塞进 `readFileSync` 的缺省对象里再整体替换，保持既有注入语义不变。
    fsApi: injectedFs ? options.fsApi : { readFileSync: nodeReadFileSync },
    // 「是否被调用方注入了 fs」单独记：注入即隔离（不得偷偷混入真实磁盘能力），
    // 而生产缺省必须能遍历目录。两者只能用标志区分，不能靠「有没有 readdirSync」猜。
    fsInjected: injectedFs || (internal.fsInjected === true),
    expandScripts: options.expandScripts !== false,
    depth: Number.isFinite(internal.depth) ? internal.depth : 0,
    visited: internal.visited instanceof Set ? internal.visited : new Set(),
    manifests: internal.manifests instanceof Map ? internal.manifests : new Map(),
    budget: Number.isFinite(internal.budget) ? internal.budget : MAX_NPM_SCRIPTS,
  };
}

/**
 * 展开 workspace 时用的 fs 视图。
 *
 * **注入即隔离**：调用方给了 `fsApi` 就完全按它来，**绝不**把 `node:fs` 的能力偷偷混进去——
 * 混入会让「没有 readdirSync 的受限 fsApi」静默读到真实磁盘，既破坏单测隔离，
 * 也让「包集合不可知 ⇒ fail-closed」这条语义永远走不到。只有完全没注入时才用 node:fs。
 */
function workspaceFsApi(context) {
  if (context.fsInjected === true) return context.fsApi;
  return { ...nodeFsCapabilities };
}

/** npm 的内建脚本名（`npm test` 等价 `npm run test`）。 */
const NPM_BUILTIN_SCRIPTS = new Set(['test', 'start', 'stop', 'restart', 'setup', 'pack', 'publish']);

/** pnpm/yarn 的子命令：出现即说明这一句不是「跑一个项目脚本」。 */
const PACKAGE_MANAGER_SUBCOMMANDS = new Set([
  'dlx', 'exec', 'create', 'add', 'install', 'remove', 'i', 'up', 'update', 'why', 'list', 'ls', 'link', 'unlink',
  'audit', 'init', 'pack', 'publish', 'config', 'store', 'workspace', 'workspaces', 'patch', 'patch-commit',
  'licenses', 'outdated', 'import', 'rebuild', 'prune', 'dedupe', 'fetch', 'global', 'cache', 'help', 'bin',
  'root', 'prefix', 'version', 'info', 'view', 'login', 'logout', 'tag', 'owner',
]);

/**
 * 会吃掉一个值的 flag（`--prefix <dir>` / `--cwd <dir>` / `-C <dir>` …）。
 * **为什么需要**：`pnpm --cwd packages/app run clean` 里 `packages/app` 是 flag 的**值**，
 * 不是位置实参。把它当第一个位置实参，脚本名就会被读成 `packages/app`，整条展开链直接走偏。
 */
const VALUE_TAKING_FLAGS = new Set(['--prefix', '--cwd', '--dir', '-c', '-w', '--workspace', '--filter', '-f', '--registry', '--tag', '--otp', '--userconfig', '--script-shell']);

/** 位置实参（跳过 flag 自身**以及**值）。 */
function positionalsOf(args) {
  const out = [];
  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index];
    if (arg.isFlag === true) {
      if (VALUE_TAKING_FLAGS.has(arg.lower)) index += 1;
      continue;
    }
    out.push(arg);
  }
  return out;
}

/** 解析 `npm run <x>` / `yarn <x>` / `pnpm run <x>`，返回脚本名或 `null`。 */
function scriptNameOf(command, args) {
  const positionals = positionalsOf(args);
  const head = positionals[0];
  if (head === undefined) return null;
  if (['run', 'run-script', 'rum', 'urn'].includes(head.lower)) return positionals[1]?.value ?? null;
  if (command === 'npm') return NPM_BUILTIN_SCRIPTS.has(head.lower) ? head.lower : null;
  if (PACKAGE_MANAGER_SUBCOMMANDS.has(head.lower)) return null;
  return head.value;
}

/** `--prefix <dir>` / `--cwd <dir>` / `--dir <dir>` / `-C <dir>`（含 `=<dir>` 形态）指定的包目录；遇 `--`/`exec` 即停。 */
function packageDirOf(args) {
  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index];
    if (arg.value === '--' || (arg.isFlag !== true && arg.lower === 'exec')) break;
    if (arg.value === '-C' && args[index + 1] !== undefined) return args[index + 1].value;
    if (arg.value.startsWith('-C=')) return arg.value.slice(3);
    for (const flag of ['--prefix', '--cwd', '--dir']) {
      if (arg.lower === flag && args[index + 1] !== undefined) return args[index + 1].value;
      if (arg.lower.startsWith(`${flag}=`)) return arg.value.slice(flag.length + 1);
    }
  }
  return null;
}

function joinPath(base, relative) {
  const left = String(base ?? '').replace(/[\\/]+$/, '');
  if (left.length === 0) return String(relative); // 根目录（''/null）：不要拼出 `/package.json`
  return `${left}${left.includes('\\') && !left.includes('/') ? '\\' : '/'}${relative}`;
}

function readManifest(context, dir) {
  const key = dir ?? '\u0000cwd';
  if (context.manifests.has(key)) return context.manifests.get(key);
  const path = dir === null ? 'package.json' : joinPath(dir, 'package.json');
  let result;
  try {
    const parsed = JSON.parse(String(context.fsApi.readFileSync(path, 'utf8')));
    const scripts = parsed !== null && typeof parsed === 'object' && parsed.scripts !== null && typeof parsed.scripts === 'object' ? parsed.scripts : {};
    const name = parsed !== null && typeof parsed === 'object' && typeof parsed.name === 'string' ? parsed.name : null;
    result = { ok: true, path, dir, name, scripts };
  } catch (error) {
    result = { ok: false, path, dir, reason: error instanceof Error ? error.message : String(error) };
  }
  context.manifests.set(key, result);
  return result;
}

/** 子包脚本里的相对 target 锚定到该包目录；绝对/家目录/UNC/POSIX 根原样保留。 */
function anchorTargetToPackageDir(target, dir) {
  const value = String(target ?? '');
  if (value.length === 0) return value;
  if (/^(?:~|[A-Za-z]:[\\/]|\\\\|\/)/.test(value)) return value;
  return joinPath(dir, value);
}

/** 展开子 finding 重新盖上下文（保留 target/category；workspace 形态额外锚定相对 target）。 */
function tagNpmFinding(finding, script) {
  const meta = typeof finding.meta === 'object' && finding.meta !== null ? finding.meta : {};
  const anchor = script.workspace === true && typeof script.dir === 'string' && script.dir.length > 0
    && finding.dynamic !== true;
  const targets = anchor ? finding.targets.map((target) => anchorTargetToPackageDir(target, script.dir)) : finding.targets;
  return make(finding.ruleId, finding.severity, finding.category,
    `[npm script \`${script.name}\` → \`${script.text}\`] ${finding.message}`, finding.redirectHint, script.line, {
      targets, dynamic: finding.dynamic, language: finding.language ?? 'posix',
      evidence: finding.evidence || script.text,
      meta: { ...meta, via: 'npm-script', scriptName: script.name, script: script.text, packageDir: script.dir, depth: script.depth },
    });
}

function npmLimitFinding(statement, context, ruleId, message, redirectHint, scriptName) {
  return make(ruleId, 'high', 'nested-exec', message, redirectHint, statement.line, {
    dynamic: true, language: context.lang, evidence: excerpt(statement.text), meta: { scriptName },
  });
}

/**
 * 展开一个脚本名（含 `pre<x>` / `post<x>` 钩子——npm 会真的按序执行它们，漏掉 `prebuild` 就是给
 * 「删东西」留了个后门）。
 */
function expandScript(scriptName, statement, context, script) {
  // 多包展开时 dir / workspace 由调用方逐包给；单包路径继续用 context.dir（既有契约不变）
  const dir = script !== undefined && script.dir !== undefined ? script.dir : context.dir;
  const workspace = script !== undefined && script.workspace === true;
  if (context.depth >= MAX_NPM_EXPAND_DEPTH) {
    return [npmLimitFinding(statement, context, 'npm-script-depth-exceeded',
      `npm 脚本展开达到深度上限 ${MAX_NPM_EXPAND_DEPTH}（疑似 pre/post 钩子成环）`,
      '检查 package.json 里互相调用的 pre/post 脚本，删掉环。', scriptName)];
  }
  if (context.budget <= 0) {
    return [npmLimitFinding(statement, context, 'npm-script-budget-exceeded',
      `npm 脚本展开数量超过上限 ${MAX_NPM_SCRIPTS}，剩余脚本未做静态展开`,
      '这类工程把逻辑堆在 package.json 脚本里，静态扫描覆盖不到全貌；请人工过一遍 scripts。', scriptName)];
  }
  const out = [];
  for (const name of [`pre${scriptName}`, scriptName, `post${scriptName}`]) {
    const body = context.manifest.scripts[name];
    if (typeof body !== 'string' || body.trim().length === 0) continue;
    const visitKey = `${dir ?? '\u0000cwd'}\u0000${name}`;
    if (context.visited.has(visitKey)) continue;
    context.visited.add(visitKey);
    context.budget -= 1;
    const nested = context.scanShell(body, {
      lang: context.lang === 'cmd' ? 'cmd' : 'posix',
      npm: { depth: context.depth + 1, visited: context.visited, manifests: context.manifests, budget: context.budget },
      fsApi: context.fsApi,
      expandScripts: context.expandScripts,
    });
    for (const finding of nested) {
      out.push(tagNpmFinding(finding, {
        name, text: body, dir, line: statement.line, depth: context.depth, workspace,
      }));
    }
  }
  return out;
}

/**
 * 「这条命令看起来是 workspace 形态吗」——**不依赖** `npm-workspace.mjs` 的兜底判据。
 *
 * 只用于模块不可用时决定「要不要 fail-closed」。刻意写得宽：宁可多拦一条 workspace 命令
 * （因为它会跑遍多包），也不能让 `-r` / `--filter` 在展开能力缺失时静默变成「不跑脚本」。
 */
const WORKSPACE_HINT_FLAGS = new Set([
  '--filter', '--filter-prod', '--recursive', '-r', '--workspace-root', '--workspace', '-w',
  '--workspaces', '-ws', '--include-workspace-root', '--all-workspaces',
]);

function looksLikeWorkspaceCommand(command, args) {
  if (!['npm', 'pnpm', 'yarn'].includes(command)) return false;
  let afterExec = false;
  let headPos = null;
  for (const arg of args) {
    if (arg.value === '--') break;
    if (arg.isFlag !== true) {
      if (headPos === null) headPos = arg.lower;
      if (afterExec) break;
      if (arg.lower === 'exec') afterExec = true;
      continue;
    }
    const raw = String(arg.value ?? '');
    if (WORKSPACE_HINT_FLAGS.has(arg.lower) || raw === '-F' || raw.startsWith('-F=')) return true;
  }
  return command === 'yarn' && (headPos === 'workspace' || headPos === 'workspaces');
}

/** 递归扫描 `exec`/`npx` 载荷并把相对 target 锚定到执行目录（带深度上限防自递归）。 */
function scanExecPayloadFindings(statement, lang, context, command, execText, anchorDirs, via) {
  if (context.depth >= MAX_NPM_EXPAND_DEPTH) {
    return [npmLimitFinding(statement, context, 'npm-script-depth-exceeded',
      `\`${command} exec\` 递归深度达到上限 ${MAX_NPM_EXPAND_DEPTH}，停止展开`,
      '拆成单层显式命令执行，避免嵌套 exec。', 'exec')];
  }
  const nested = context.scanShell(execText, {
    lang: lang === 'cmd' ? 'cmd' : 'posix', fsApi: context.fsApi, expandScripts: context.expandScripts,
    npm: { depth: context.depth + 1, visited: context.visited, manifests: context.manifests, budget: context.budget },
  });
  const dirs = Array.isArray(anchorDirs) && anchorDirs.length > 0 ? anchorDirs : [null];
  const out = [];
  for (const anchorDir of dirs) {
    for (const finding of nested) {
      const anchored = typeof anchorDir === 'string' && anchorDir.length > 0 && finding.dynamic !== true
        ? finding.targets.map((target) => anchorTargetToPackageDir(target, anchorDir)) : finding.targets;
      out.push(make(finding.ruleId, finding.severity, finding.category,
        `[${via} \`${execText}\`] ${finding.message}`, finding.redirectHint, statement.line, {
          targets: anchored, dynamic: finding.dynamic, language: finding.language ?? lang,
          evidence: finding.evidence || excerpt(statement.text),
          meta: { ...(finding.meta ?? {}), command, via, execCommand: execText, packageDir: anchorDir },
        }));
    }
  }
  return out;
}

/** `npm run $SCRIPT` 形态：脚本名含变量/拼接，静态无法确定跑哪条脚本。 */
function dynamicScriptNameFinding(statement, lang, command, scriptName) {
  return make('npm-script-dynamic', 'high', 'nested-exec',
    `脚本名来自变量/拼接（\`${command} … ${scriptName}\`），静态无法确定会跑哪个脚本`,
    '把脚本名写成字面量（`npm run build`），不要在脚本名上做变量展开。',
    statement.line, { dynamic: true, language: lang, evidence: excerpt(statement.text), meta: { command, scriptName } });
}

/**
 * monorepo 多包展开（`pnpm -r` / `pnpm --filter` / `npm -w` / `npm --workspaces` /
 * `yarn workspace` / `yarn workspaces foreach`）。
 *
 * @returns {object[]|null} `null` 表示「这条命令不是 workspace 形态」，交给单包分支。
 */
function workspaceRunnerFindings(statement, lang, context, command, args) {
  const workspaceLike = looksLikeWorkspaceCommand(command, args);

  // 模块不可用（`data:` URL 坏副本等）⇒ 对 workspace 形态的命令 fail-closed，其余照旧走单包
  if (WORKSPACE_MODULE === null) {
    if (!workspaceLike) return null;
    return [make('npm-workspace-unavailable', 'high', 'nested-exec',
      `\`${command}\` 带 workspace 旗标，但 workspace 展开模块不可用：静态期无法确定会跑哪些包的哪条脚本`,
      '确认 `src/core/scan/npm-workspace.mjs` 在场且可导入；在此之前不要把多包脚本交给 AI 执行。',
      statement.line, {
        dynamic: true, language: lang, evidence: excerpt(statement.text),
        meta: { command, reason: 'workspace-module-missing' },
      })];
  }

  const declaredDir = packageDirOf(args);
  let rootDir;
  if (declaredDir !== null) {
    if (statement.cwdDynamic === true) {
      return [make('npm-script-unresolved', 'medium', 'nested-exec',
        `\`${command}\` 的包目录（--prefix/--cwd ${declaredDir}）落在动态工作目录下，无法静态定位 workspace 根`,
        '把 --prefix/--cwd 写成绝对或可静态确定的路径。',
        statement.line, {
          targets: [declaredDir], dynamic: true, language: lang, evidence: excerpt(statement.text),
          meta: { command, dir: declaredDir },
        })];
    }
    rootDir = resolveTarget(statement, declaredDir, context.cwd).path;
  } else if (statement.cwdDynamic === true) {
    return [make('npm-workspace-unresolved', 'high', 'nested-exec',
      `\`${command}\` 的 workspace 根落在动态工作目录下，无法静态确定包集合`,
      '把工作目录写成可静态确定的路径（避免 `cd $X && pnpm -r run clean`）。',
      statement.line, { dynamic: true, language: lang, evidence: excerpt(statement.text), meta: { command } })];
  } else {
    rootDir = typeof statement.cwd === 'string' && statement.cwd.length > 0 ? statement.cwd : context.cwd;
  }

  let plan;
  try {
    plan = WORKSPACE_MODULE.planWorkspaceExpansion({
      command,
      args,
      rootDir,
      fsApi: workspaceFsApi(context),
      joinPath,
      readManifest: (dir) => readManifest(context, dir ?? null),
      valueFlags: VALUE_TAKING_FLAGS,
      subcommands: PACKAGE_MANAGER_SUBCOMMANDS,
      builtinScripts: NPM_BUILTIN_SCRIPTS,
    });
  } catch (error) {
    // 解析器抛错 ⇒ 不可核实 ⇒ fail-closed（只影响 workspace 形态，不牵连普通 `npm run build`）
    return [make('npm-workspace-unresolved', 'high', 'nested-exec',
      `\`${command}\` 的 workspace 展开器抛错，静态期无法确定会跑哪些包：${error instanceof Error ? error.message : String(error)}`,
      '先修好展开器（或把命令收窄到 `--filter <包名>`）再执行。',
      statement.line, {
        dynamic: true, language: lang, evidence: excerpt(statement.text),
        meta: { command, reason: 'planner-threw' },
      })];
  }
  if (plan === null || plan.handled !== true) return workspaceLike ? [make('npm-workspace-unavailable', 'high', 'nested-exec',
    `\`${command}\` 带 workspace 旗标，但展开器未识别该形态：静态期无法确定会跑哪些包`,
    '把命令改写成明确形态（`pnpm --filter <包名> run <脚本>`），或人工确认后单独执行。',
    statement.line, {
      dynamic: true, language: lang, evidence: excerpt(statement.text),
      meta: { command, reason: 'unrecognized-workspace-command' },
    })] : null;

  const out = [];
  // 计划阶段的问题（动态选择器 / 依赖图简写 / 包集合不可知 / 预算）先落成 Finding：
  // 它们都是 high + dynamic，`evaluate.mjs` 会按不可核实直接拒绝。
  for (const item of Array.isArray(plan.issues) ? plan.issues : []) {
    out.push(make(item.ruleId, item.severity, item.category, item.message, item.redirectHint,
      statement.line, {
        targets: item.targets, dynamic: item.dynamic === true, language: lang,
        evidence: excerpt(statement.text),
        meta: { ...(item.meta ?? {}), command, workspaceMode: plan.mode ?? null },
      }));
  }

  const scriptName = plan.scriptName;
  const execText = typeof plan.execCommand === 'string' ? plan.execCommand.trim() : '';
  if (execText.length > 0) {
    out.push(...scanExecPayloadFindings(statement, lang, context, command, execText, plan.execTargets, 'workspace-exec'));
  }
  // 没有脚本名（`yarn workspaces info` / `pnpm -r install`）：不是「跑脚本」，到此为止
  if (scriptName === null || scriptName === undefined) return out;
  if (/[$`%]/.test(scriptName)) {
    out.push(dynamicScriptNameFinding(statement, lang, command, scriptName));
    return out;
  }
  // 注意写法：这里刻意**不**复用 `if (!context.expandScripts) return out;` 那个字面量。
  // `test/scan-commands-node.test.mjs` 的负向验红按该字面量做 `String.replace`（只替换首次命中），
  // 一旦本文件出现第二份同形语句，替换会打在本函数上、单包分支仍保留展开能力，
  // 那条控制就从「验红」退化成「恒绿」。语义相同，字面量必须不同。
  if (context.expandScripts === false) return out;

  const packages = Array.isArray(plan.packages) ? plan.packages : [];
  const workspaceMode = plan.mode ?? null;
  const declaring = packages.filter((pkg) => ['pre', '', 'post']
    .some((prefix) => typeof pkg.scripts?.[`${prefix}${scriptName}`] === 'string'));

  if (declaring.length === 0 && packages.length > 0) {
    // 所有选中包都没有这条脚本 ⇒ 和单包 `npm-script-missing` 同义（命令会直接失败或全被跳过）
    out.push(make('npm-script-missing', 'low', 'nested-exec',
      `选中的 ${packages.length} 个 workspace 包里都没有脚本 \`${scriptName}\`（含 pre/post 钩子）：命令会直接失败或被跳过`,
      '核对脚本名与选择器；拼错的脚本名会让「清理」命令打到意料之外的目标。',
      statement.line, {
        targets: packages.map((pkg) => pkg.dir),
        language: lang, evidence: excerpt(statement.text),
        meta: { command, scriptName, workspaceMode, packages: packages.map((pkg) => pkg.dir) },
      }));
    return out;
  }

  for (const pkg of declaring) {
    out.push(...expandScript(scriptName, statement, {
      ...context,
      manifest: { scripts: pkg.scripts ?? {}, path: joinPath(pkg.dir, 'package.json'), dir: pkg.dir },
      dir: pkg.dir,
    }, { dir: pkg.dir, workspace: true }));
  }
  return out;
}

export function packageRunnerFindings(statement, lang, context) {
  const command = statement.command;
  if (!NPM_SCRIPT_RUNNERS.includes(command)) return [];
  const args = argsOf(statement, lang);
  const out = [];

  // `npx` / `pnpx` / `bunx` / `npm exec`：先记远端拉包风险，但绝不提前返回（后面仍须扫 workspace 与 exec 载荷）
  const isNpmExec = command === 'npm' && positionalsOf(args)[0]?.lower === 'exec';
  if (command === 'npx' || command === 'pnpx' || command === 'bunx' || isNpmExec) {
    const opaque = hasAnyFlag(args, ['--yes', '-y', '--ignore-existing', '-p', '--package']);
    out.push(make(opaque ? 'npx-opaque-runner' : 'npx-remote-package', opaque ? 'high' : 'low', 'nested-exec',
      opaque
        ? `\`${command}\` 带 --yes/-y/--package 直接从远端拉包并执行（不追问、执行体不在本地）`
        : `\`${command}\` 会从远端拉取包后执行：${args.map((arg) => arg.value).join(' ')}`,
      '把依赖写进 devDependencies 并锁定版本，或在执行前用 `npm view` 确认包与版本来源。',
      statement.line, { dynamic: opaque, language: lang, evidence: excerpt(statement.text), meta: { command } }));
  }

  if ((command === 'pnpm' || command === 'yarn') && args[0]?.lower === 'dlx') {
    return [make('dlx-opaque-runner', 'high', 'nested-exec',
      `\`${command} dlx\` 临时下载并执行远端包（不写 lockfile，执行体不可复现）`,
      '需要一次性工具时先 `npm view` 核实来源，或安装到 devDependencies 后用本地 bin。',
      statement.line, { dynamic: true, language: lang, evidence: excerpt(statement.text), meta: { command } })];
  }

  // workspace 形态必须先于单包分支；`npm exec --workspaces -- rm -rf /` 也会进入此处
  const workspaceOut = workspaceRunnerFindings(statement, lang, context, command, args);
  if (workspaceOut !== null) return [...out, ...workspaceOut];

  // 单包 `pnpm/npm/yarn [--dir/-C/--prefix/--cwd] exec <cmd>` 与 `npx/pnpx/bunx <cmd>` 载荷递归扫描
  const directExec = WORKSPACE_MODULE?.extractDirectExec?.(command, args, VALUE_TAKING_FLAGS) ?? null;
  if (directExec !== null) {
    const declaredDir = packageDirOf(args);
    const execDir = declaredDir !== null
      ? (statement.cwdDynamic === true ? null : resolveTarget(statement, declaredDir, context.cwd).path)
      : (statement.cwdDynamic !== true
        ? (typeof statement.cwd === 'string' && statement.cwd.length > 0 ? statement.cwd : context.cwd)
        : null);
    if (declaredDir !== null && statement.cwdDynamic === true) {
      out.push(make('npm-script-unresolved', 'medium', 'nested-exec',
        `\`${command} exec\` 的包目录（${declaredDir}）落在动态工作目录下，无法静态确定相对目标`,
        '把 --dir/-C/--prefix/--cwd 写成可静态确定的路径。',
        statement.line, { targets: [declaredDir], dynamic: true, language: lang, evidence: excerpt(statement.text), meta: { command, dir: declaredDir } }));
    }
    if (!directExec.empty) {
      out.push(...scanExecPayloadFindings(statement, lang, context, command, directExec.text, [execDir], 'package-exec'));
    } else if (!directExec.remote) {
      out.push(make('npm-workspace-exec-unresolved', 'high', 'nested-exec',
        `\`${command} exec\` 没有携带任何命令词：静态期无法确定会执行什么`,
        '把要执行的命令明确写在 `exec` 后面。',
        statement.line, { dynamic: true, language: lang, evidence: excerpt(statement.text), meta: { command, subcommand: 'exec' } }));
    }
    return out;
  }

  const scriptName = scriptNameOf(command, args);
  if (scriptName === null) return out;
  if (/[$`%]/.test(scriptName)) {
    return [dynamicScriptNameFinding(statement, lang, command, scriptName)];
  }
  if (!context.expandScripts) return out;

  const declaredDir = packageDirOf(args);
  let dir;
  if (declaredDir !== null) {
    if (statement.cwdDynamic === true) {
      return [make('npm-script-unresolved', 'medium', 'nested-exec',
        `\`${command} --prefix ${declaredDir}\` 的包目录落在动态工作目录下，无法静态定位 package.json`,
        '把 --prefix 写成绝对或可静态确定的路径。',
        statement.line, { targets: [declaredDir], dynamic: true, language: lang, evidence: excerpt(statement.text), meta: { command, scriptName, dir: declaredDir } })];
    }
    dir = resolveTarget(statement, declaredDir, context.cwd).path;
  } else {
    dir = statement.cwdDynamic === true ? null
      : (typeof statement.cwd === 'string' && statement.cwd.length > 0 ? statement.cwd : context.cwd);
  }

  const manifest = readManifest(context, dir);
  if (!manifest.ok) {
    return [make('npm-manifest-unreadable', 'medium', 'nested-exec',
      `\`${command} ${scriptName}\` 的 package.json 读不到或不可解析（${manifest.path}）：脚本正文无法静态展开`,
      '确认 --prefix/--cwd 指向真的存在该工程；无法展开时把脚本正文贴出来单独审。',
      statement.line, { targets: [manifest.path], dynamic: true, language: lang, evidence: excerpt(statement.text), meta: { command, scriptName, dir, reason: manifest.reason } })];
  }

  const exists = ['pre', '', 'post'].some((prefix) => typeof manifest.scripts[`${prefix}${scriptName}`] === 'string');
  if (!exists) {
    return [make('npm-script-missing', 'low', 'nested-exec',
      `package.json（${manifest.path}）里没有脚本 \`${scriptName}\`（含 pre/post 钩子）：命令会直接失败`,
      '核对脚本名；拼错的脚本名会让「清理」命令打到意料之外的目标。',
      statement.line, { targets: [manifest.path], language: lang, evidence: excerpt(statement.text), meta: { command, scriptName, dir } })];
  }

  // `dir` 必须跟着 manifest 一起传下去：`expandScript` 用它做 visited 键、子 finding 用它写
  // `meta.packageDir`。漏传会让下游看到 `packageDir: undefined`，多包仓库里就分不清是谁删的。
  out.push(...expandScript(scriptName, statement, { ...context, manifest, dir: manifest.dir }));
  return out;
}
