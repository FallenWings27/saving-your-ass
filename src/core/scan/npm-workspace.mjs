// src/core/scan/npm-workspace.mjs — monorepo workspace 声明解析与多包脚本静态展开。
//
// ═══ 为什么单独成文件（改动前请先读）═══
//
// ① **关注点不同**：`shell-commands.mjs` 管「一段 shell 文本里的命令语义」，本文件管
//    「这个仓库的包怎么组织」。把 glob / YAML / 目录遍历塞进词法模块，会让两套规则互相污染，
//    并且把已经 900+ 行的 `shell-commands.mjs` 直接顶到 1,200 行硬线。
//
// ② **零 import**：本文件连 `node:path` 都不引——路径拼接由调用方以 `joinPath` **注入**
//    （`shell-commands.mjs` 里已有唯一实现，再写一份就是第二事实源）；fs 能力全部经 `fsApi`
//    注入。零 import 带来两个好处：能被 `data:` URL 自包含导入（负向验红要拿它做坏副本），
//    并且依赖方向永远是单向的 `shell-commands → npm-workspace`，不存在循环导入。
//
// ③ **只产出「计划」与「问题描述」，不建 Finding**：本文件返回纯数据（plan / issue），
//    行号、语言、证据、Finding 冻结都由 `shell-commands.mjs` 补——那边是 Finding 构造的
//    唯一入口。本文件**也不判禁区**：`dist` 能不能放行是 `policy.mjs` 的事，这里只负责
//    把「哪个包的哪条脚本」静态定位出来。
//
// ④ **fail-closed 是硬语义**：workspace 形态的命令一旦无法静态确定「会跑哪些包」，就必须
//    产出高危 issue（`dynamic: true`），让上层拒绝；**绝不静默退化成「什么都不跑」**——
//    那等于给 `pnpm -r run x` 发了一张免检通行证（`-r` 会跑遍所有包，覆盖面比单包大得多）。
//
// ═══ 支持的形态（与回归用例一一对应）═══
//
//   pnpm  `--filter <sel>` / `-F <sel>`（可重复，支持 `!排除`、`./目录`、`pkg`、`@scope/*`、
//         `...pkg` / `pkg...` 依赖图简写）、`-r` / `--recursive`、`-w` / `--workspace-root`
//   npm   `-w <pkg>` / `--workspace <pkg>` / `--workspace=<pkg>`（可重复）、`--workspaces` / `-ws`、
//         `--include-workspace-root`
//   yarn  `yarn workspace <pkg> [run] <script>`、`yarn workspaces foreach [flags] [run] <script>`、
//         `yarn workspaces run <script>`
//
// ⚠️ `argsOf()`（shell-commands）会把 flag 的 `lower` 归一成小写，所以 `-F` 与 `-f` 的 `lower`
//    都是 `-f`。pnpm 的 filter 短旗标是**大写** `-F`，因此这里对短旗标一律比 `value`
//    （保留原始大小写），而不用 `lower`。写成 `lower === '-f'` 会把 npm 的 `--force` 误当 filter。

/** 一次展开允许覆盖的包数上限（超限即 fail-closed，不静默截断）。 */
export const MAX_WORKSPACE_PACKAGES = 64;

/** 目录遍历允许访问的目录数上限（防病态布局把扫描拖成文件系统遍历）。 */
export const MAX_WORKSPACE_WALK_DIRS = 4096;

/** 目录遍历最大深度（workspace 包目录极少超过 4 层）。 */
export const MAX_WORKSPACE_WALK_DEPTH = 4;

/** 遍历时整棵跳过的目录名（结构性目录：既不是包也不可能含包）。 */
export const WORKSPACE_SKIP_DIRS = Object.freeze(['node_modules', '.git']);

/** workspace 声明文件名（`package.json` 的 `workspaces` 字段优先，其次 pnpm 的 YAML）。 */
export const WORKSPACE_MANIFEST_FILE = 'package.json';
export const WORKSPACE_YAML_FILES = Object.freeze(['pnpm-workspace.yaml', 'pnpm-workspace.yml']);

/**
 * 会「吃掉下一个实参」的 workspace 相关旗标（模块自查用；`shell-commands.mjs` 的
 * `VALUE_TAKING_FLAGS` 是同一口径的超集，两处必须同步——新测试里有交叉断言）。
 */
export const WORKSPACE_VALUE_FLAGS = Object.freeze([
  '--filter', '--filter-prod', '--workspace', '--dir', '--prefix', '--cwd', '--filter-workspace',
  '--reporter', '--log-level', '--loglevel', '--resume-from', '--workspace-concurrency',
  '--from', '--since', '--exclude', '--include', '--jobs',
]);

/** 触发 workspace 展开的旗标（供 `shell-commands` 的降级兜底交叉断言用）。 */
export const WORKSPACE_SELECTOR_FLAGS = Object.freeze([
  '--filter', '-F', '--filter-prod', '--recursive', '-r', '--workspace-root',
  '--workspace', '-w', '--workspaces', '-ws', '--include-workspace-root',
]);

const RUN_KEYWORDS = Object.freeze(['run', 'run-script', 'rum', 'urn']);

// ═══════════════════════════════════════════════════════════════════════════
// 1. 文本与路径小工具（纯字符串，不碰 node:path）
// ═══════════════════════════════════════════════════════════════════════════

/** 目录相对路径归一：反斜杠 → `/`、去 `./`、收多余分隔符、去尾斜杠。 */
export function normalizeRelDir(value) {
  let text = String(value ?? '').trim().replace(/\\/g, '/');
  while (text.startsWith('./')) text = text.slice(2);
  text = text.replace(/\/{2,}/g, '/').replace(/\/+$/, '');
  return text === '.' ? '' : text;
}

/** 选择器/模式里是否有动态成分（变量、命令替换、cmd 的 `%VAR%`）。 */
export function isDynamicSelectorValue(value) {
  const text = String(value ?? '');
  return /\$|`|%[^%\s]+%/.test(text);
}

/**
 * YAML 单行去注释。`#` 只有在行首或前面是空白时才是注释（`a#b` 是值的一部分）；
 * 引号内的 `#` 一律不动。
 */
function stripYamlComment(line) {
  const text = String(line ?? '');
  let quote = null;
  for (let index = 0; index < text.length; index += 1) {
    const char = text[index];
    if (quote !== null) {
      if (char === quote) quote = null;
      continue;
    }
    if (char === "'" || char === '"') {
      quote = char;
      continue;
    }
    if (char === '#' && (index === 0 || /\s/.test(text[index - 1]))) return text.slice(0, index);
  }
  return text;
}

/** 单个 YAML 标量：剥成对引号；未加引号时截断行尾注释。 */
function parseScalar(raw) {
  let text = String(raw ?? '').trim();
  if (text.length === 0) return null;
  const first = text[0];
  if ((first === "'" || first === '"') && text.length >= 2 && text[text.length - 1] === first) {
    text = text.slice(1, -1);
  } else {
    const hash = text.search(/\s#/);
    if (hash >= 0) text = text.slice(0, hash).trim();
  }
  return text.length === 0 ? null : text;
}

/** 行内流式列表 `['a', "b"]`；不是流式列表则返回空数组。 */
function parseFlowList(raw) {
  const text = String(raw ?? '').trim();
  if (!text.startsWith('[') || !text.endsWith(']')) return [];
  const inner = text.slice(1, -1);
  const out = [];
  let current = '';
  let quote = null;
  for (const char of inner) {
    if (quote !== null) {
      if (char === quote) quote = null;
      else current += char;
      continue;
    }
    if (char === "'" || char === '"') {
      quote = char;
      continue;
    }
    if (char === ',') {
      const value = parseScalar(current);
      if (value !== null) out.push(value);
      current = '';
      continue;
    }
    current += char;
  }
  const tail = parseScalar(current);
  if (tail !== null) out.push(tail);
  return out;
}

// ═══════════════════════════════════════════════════════════════════════════
// 2. workspace 声明解析
// ═══════════════════════════════════════════════════════════════════════════

/**
 * 从 `package.json` 解析 `workspaces`。支持两种官方形态：
 *   `"workspaces": ["packages/*"]`
 *   `"workspaces": { "packages": ["packages/*"], "nohoist": [...] }`
 *
 * @returns {{declared: boolean, patterns: string[]}}
 */
export function parsePackageJsonWorkspaces(manifest) {
  const value = manifest !== null && typeof manifest === 'object' ? manifest.workspaces : undefined;
  if (Array.isArray(value)) {
    return { declared: true, patterns: value.filter((item) => typeof item === 'string') };
  }
  if (value !== null && typeof value === 'object' && Array.isArray(value.packages)) {
    return { declared: true, patterns: value.packages.filter((item) => typeof item === 'string') };
  }
  return { declared: value !== undefined && value !== null, patterns: [] };
}

/**
 * 手写最小 `pnpm-workspace.yaml` 解析：只认顶层 `packages:` 键下的列表。
 *
 * 支持（真实仓库里出现过的主流写法，均为纯字符串处理、零 YAML 依赖）：
 *   packages:            ← 块式列表
 *     - 'packages/*'
 *     - "apps/**"
 *     - '!packages/excluded'
 *     - packages/plain
 *   packages: ['packages/*', '!x']   ← 行内流式列表
 *
 * 不认（刻意）：锚点/别名/多文档/嵌套映射——这些在 workspace 声明里没有实际用法，
 * 猜错比不认更危险（会把「读不懂」当成「没有包」）。
 *
 * @returns {{sawPackages: boolean, patterns: string[]}}
 */
export function parsePnpmWorkspaceYaml(text) {
  const patterns = [];
  let sawPackages = false;
  let inBlock = false;
  for (const rawLine of String(text ?? '').split(/\r?\n/)) {
    const line = stripYamlComment(rawLine);
    if (line.trim().length === 0) continue;
    const trimmed = line.trim();
    if (inBlock) {
      if (trimmed.startsWith('-')) {
        const item = parseScalar(trimmed.slice(1));
        if (item !== null) patterns.push(item);
        continue;
      }
      // 非列表项 ⇒ `packages:` 块结束（后面可能是新的顶层键）
      inBlock = false;
    }
    const match = /^packages\s*:\s*(.*)$/.exec(trimmed);
    if (match === null) continue;
    sawPackages = true;
    const inline = match[1].trim();
    if (inline.length === 0) {
      inBlock = true;
      continue;
    }
    const flow = parseFlowList(inline);
    if (flow.length > 0) {
      patterns.push(...flow);
      continue;
    }
    const single = parseScalar(inline);
    if (single !== null) patterns.push(single);
  }
  return { sawPackages, patterns };
}

/** 把 workspace 模式列表编译成 `{negate, regex}`（`!` 前缀表示排除）。 */
export function compileWorkspacePattern(pattern) {
  let text = String(pattern ?? '').trim().replace(/\\/g, '/');
  const negate = text.startsWith('!');
  if (negate) text = text.slice(1);
  while (text.startsWith('./')) text = text.slice(2);
  text = text.replace(/\/+$/, '');
  if (text.length === 0) return null;
  let body = '';
  for (let index = 0; index < text.length; index += 1) {
    const char = text[index];
    if (char === '*') {
      if (text[index + 1] === '*') {
        index += 1;
        if (text[index + 1] === '/') {
          index += 1;
          body += '(?:.*/)?'; // `packages/**/x`：`**/` 可以匹配零层
        } else {
          body += '.*';
        }
        continue;
      }
      body += '[^/]*';
      continue;
    }
    if (char === '?') {
      body += '[^/]';
      continue;
    }
    body += char.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  }
  return { negate, source: text, regex: new RegExp(`^${body}$`) };
}

/**
 * 纯选择器：给定候选目录相对路径与模式列表，返回入选的目录（正模式任一命中、且不被任何
 * 排除模式命中）。抽成纯函数是为了让「glob 语义」不依赖 fs，也便于负向验红。
 *
 * @param {string[]} relDirs
 * @param {string[]} patterns
 * @returns {string[]}
 */
export function resolveWorkspaceSelection(relDirs, patterns) {
  const compiled = (Array.isArray(patterns) ? patterns : [])
    .map(compileWorkspacePattern)
    .filter((item) => item !== null);
  const positives = compiled.filter((item) => item.negate !== true);
  const negatives = compiled.filter((item) => item.negate === true);
  if (positives.length === 0) return [];
  const out = [];
  for (const dir of Array.isArray(relDirs) ? relDirs : []) {
    const rel = normalizeRelDir(dir);
    if (rel.length === 0) continue;
    if (!positives.some((item) => item.regex.test(rel))) continue;
    if (negatives.some((item) => item.regex.test(rel))) continue;
    out.push(rel);
  }
  return out;
}

// ═══════════════════════════════════════════════════════════════════════════
// 3. 目录遍历（类型判定优先 Dirent，其次 lstat，绝不跟随链接）
// ═══════════════════════════════════════════════════════════════════════════

/**
 * 一个目录项是不是「可下钻的普通目录」。
 * `true` / `false` 是确定判定，`null` 表示注入的 fsApi 给不出类型信息。
 * **链接一律不跟**：workspace 里一条指向仓外的 junction 就能让整个包集合跑到工作区外，
 * 静态期没有理由跟着它走。
 */
function entryIsDirectory(entry, dir, name, fsApi, joinPath) {
  if (entry !== null && typeof entry === 'object') {
    if (typeof entry.isSymbolicLink === 'function' && entry.isSymbolicLink() === true) return false;
    if (typeof entry.isDirectory === 'function') return entry.isDirectory() === true;
    if (typeof entry.isFile === 'function') return entry.isFile() !== true;
  }
  const api = fsApi ?? {};
  const target = joinPath(dir, name);
  if (typeof api.lstatSync === 'function') {
    try {
      const stat = api.lstatSync(target);
      if (stat !== null && typeof stat.isSymbolicLink === 'function' && stat.isSymbolicLink() === true) return false;
      return stat !== null && typeof stat.isDirectory === 'function' ? stat.isDirectory() === true : null;
    } catch {
      return false;
    }
  }
  if (typeof api.statSync === 'function') {
    try {
      const stat = api.statSync(target);
      return stat !== null && typeof stat.isDirectory === 'function' ? stat.isDirectory() === true : null;
    } catch {
      return false;
    }
  }
  return null;
}

/**
 * 广度优先列出 rootDir 下的所有子目录（相对路径，`/` 分隔）。
 * 受 `MAX_WORKSPACE_WALK_DIRS` / `MAX_WORKSPACE_WALK_DEPTH` 双封顶。
 *
 * @returns {{ok: boolean, reason?: string, dirs: string[], truncated: boolean}}
 */
export function walkWorkspaceDirs(input) {
  const { rootDir, fsApi, joinPath } = input ?? {};
  if (typeof fsApi?.readdirSync !== 'function') {
    // 没有目录枚举能力 ⇒ 静态期无法确定包集合。调用方必须 fail-closed，不能当成「没有包」。
    return { ok: false, reason: 'no-readdir', dirs: [], truncated: false };
  }
  const dirs = [];
  const queue = [{ dir: rootDir === null || rootDir === undefined ? '.' : rootDir, rel: '', depth: 0 }];
  let visited = 0;
  let truncated = false;
  while (queue.length > 0) {
    if (visited >= MAX_WORKSPACE_WALK_DIRS) {
      truncated = true;
      break;
    }
    const item = queue.shift();
    visited += 1;
    let entries;
    try {
      entries = fsApi.readdirSync(item.dir, { withFileTypes: true });
    } catch {
      continue; // 读不到就跳过这一支；「读不到」不等于「安全」，由上层按 unreadable 处理
    }
    for (const entry of Array.isArray(entries) ? entries : []) {
      const name = typeof entry === 'string' ? entry : String(entry?.name ?? '');
      if (name.length === 0 || WORKSPACE_SKIP_DIRS.includes(name)) continue;
      if (name.startsWith('.') && name !== '.config') continue; // 隐藏目录不是包（.git/.turbo/.next…）
      const isDir = entryIsDirectory(entry, item.dir, name, fsApi, joinPath);
      if (isDir === false) continue;
      const rel = item.rel.length === 0 ? name : `${item.rel}/${name}`;
      dirs.push(rel);
      if (item.depth + 1 < MAX_WORKSPACE_WALK_DEPTH) {
        queue.push({ dir: joinPath(item.dir, name), rel, depth: item.depth + 1 });
      }
    }
  }
  return { ok: true, dirs, truncated };
}

// ═══════════════════════════════════════════════════════════════════════════
// 4. 命令行解析（只认 workspace 形态）
// ═══════════════════════════════════════════════════════════════════════════

/**
 * pnpm 的 filter 短旗标：`-F <sel>` 与 `-F=<sel>` 两种写法。
 *
 * `argsOf()` 把 flag 的 `lower` 归一成小写（`-F` → `-f`），所以这里一律比**原始 `value`**：
 * 比 `lower` 会把 npm 的 `--force` / pnpm 的小写 `-f` 误当 filter。
 * `-F=` 后面为空按「缺失取值」返回 `null`——那意味着多包范围不可知，必须 fail-closed，
 * 不能悄悄退化成「没有选择器」（= 跑遍所有包）。
 */
function shortFilterAt(args, index) {
  const raw = String(args[index]?.value ?? '');
  if (raw === '-F') return { value: args[index + 1] === undefined ? null : args[index + 1].value, next: index + 2 };
  if (!raw.startsWith('-F=')) return null;
  const inline = raw.slice(3);
  return { value: inline.length === 0 ? null : inline, next: index + 1 };
}

/** `flag`（独立）或 `flag=value`（行内）取到的值；不匹配返回 null。 */
function flagValueAt(args, index, flag) {
  const arg = args[index];
  if (arg === undefined) return null;
  const lower = String(arg.lower ?? '');
  if (lower === flag) return { value: args[index + 1] === undefined ? null : args[index + 1].value, next: index + 2 };
  if (lower.startsWith(`${flag}=`)) return { value: String(arg.value ?? '').slice(flag.length + 1), next: index + 1 };
  return null;
}

/**
 * 扫描实参，抽出 workspace 选择器与位置实参。
 *
 * 顺序有讲究：**已知 workspace 旗标必须先于通用「吃值旗标」处理**，否则 `--filter x` 的
 * `x` 会被当成普通值跳过、选择器丢失（那就变成「静默不展开」）。
 */
function parseInvocation(input) {
  const command = String(input.command ?? '');
  const args = Array.isArray(input.args) ? input.args : [];
  const valueFlags = input.valueFlags instanceof Set ? input.valueFlags : new Set();
  const filters = [];
  const workspaceNames = [];
  const positionals = [];
  let recursive = false;
  let workspaceRoot = false;
  let allWorkspaces = false;

  let afterExec = false;
  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index];
    if (arg === undefined) continue;
    // `--` 之后全是子命令载荷，不再解析包管理器自身的 workspace 旗标
    if (String(arg.value ?? '') === '--') break;
    // 局部闭包：`index` 是当前实参下标，抽成模块级函数会把下标搞丢
    const take = (flags) => {
      for (const flag of flags) {
        const hit = flagValueAt(args, index, flag);
        if (hit !== null) return hit;
      }
      return null;
    };
    if (arg.isFlag !== true) {
      // `at` 是它在 `args` 里的下标：`exec` / `dlx` 的子命令载荷必须从**原始 args** 切出来
      // （flag 与引号都只存在于 args 里，positionals 已经把 `-rf` 这类丢掉了）。
      positionals.push({ ...arg, at: index });
      const lowerPos = String(arg.lower ?? '');
      // 已经进了 `exec` 且拿到子命令的第一个词后，后续 `-r`/`-w` 属于子命令（如 `pnpm exec rm -r /`），
      // 绝不能误当成包管理器自身的 workspace 旗标；`npm exec --workspaces -- rm -rf /` 的
      // `--workspaces` 落在 `exec` 与子命令之间，仍能被正常捕获。
      if (afterExec) break;
      if (lowerPos === 'exec') afterExec = true;
      continue;
    }
    const lower = String(arg.lower ?? '');
    const raw = String(arg.value ?? '');

    if (command === 'pnpm') {
      if (lower === '-r' || lower === '--recursive') {
        recursive = true;
        continue;
      }
      if (lower === '-w' || lower === '--workspace-root') {
        workspaceRoot = true;
        continue;
      }
      // pnpm 的 filter 短旗标是**大写** `-F`（`lower` 已被小写成 `-f`，故比 value）；
      // `-F=<sel>` 行内形态同源（见 `shortFilterAt`）。
      const filter = take(['--filter', '--filter-prod']) ?? shortFilterAt(args, index);
      if (filter !== null) {
        filters.push(filter.value === null ? null : String(filter.value));
        index = filter.next - 1;
        continue;
      }
    } else if (command === 'npm') {
      if (lower === '--workspaces' || lower === '-ws' || lower === '--all-workspaces') {
        allWorkspaces = true;
        continue;
      }
      if (lower === '--include-workspace-root') {
        workspaceRoot = true;
        continue;
      }
      const named = take(['--workspace', '-w']);
      if (named !== null) {
        workspaceNames.push(named.value === null ? null : String(named.value));
        index = named.next - 1;
        continue;
      }
    }

    // 通用：会吃值的旗标（含 `--flag=value` 行内形态）——跳过，别让它污染位置实参；
    // `-c` 在 `npm exec -c "cmd"` / `pnpm exec -c` 里不是目录旗标，只有大写 `-C` 才吃目录值。
    if ((lower !== '-c' && valueFlags.has(lower)) || raw === '-C') {
      index += 1;
      continue;
    }
    if (/^[a-z-]+=/.test(lower)) continue; // 其它行内赋值形态：自身就是一个词，不吞下一个
  }

  return { command, filters, workspaceNames, recursive, workspaceRoot, allWorkspaces, positionals };
}

/** 位置实参里按 `run` 关键字找脚本名（`run x` / 直接 `x` 两种写法都认）。 */
function scriptAfterRun(list) {
  if (list.length === 0) return null;
  const head = list[0];
  const rest = RUN_KEYWORDS.includes(String(head?.lower ?? '')) ? list.slice(1) : list;
  return rest[0] === undefined ? null : String(rest[0].value ?? '');
}

/** 这条命令的 workspace 形态（null = 不是 workspace 形态，交给单包分支）。 */
function modeOf(invocation) {
  const { command, positionals } = invocation;
  if (command === 'yarn') {
    const head = String(positionals[0]?.lower ?? '');
    if (head === 'workspace') return 'yarn-workspace';
    if (head === 'workspaces') return 'yarn-workspaces';
    return null;
  }
  if (command === 'pnpm') {
    if (invocation.filters.length > 0) return 'filter';
    if (invocation.recursive) return 'recursive';
    if (invocation.workspaceRoot) return 'workspace-root';
    return null;
  }
  if (invocation.workspaceNames.length > 0) return 'workspace-names';
  if (invocation.allWorkspaces) return 'all';
  if (invocation.workspaceRoot) return 'workspace-root';
  return null;
}

/** 解析这条 workspace 命令要跑哪个脚本（`null` = 不含脚本，例如 `yarn workspaces info`）。 */
function scriptNameOf(invocation, input) {
  const { command, positionals } = invocation;
  if (command === 'yarn') {
    const head = String(positionals[0]?.lower ?? '');
    if (head === 'workspace') return scriptAfterRun(positionals.slice(2));
    if (head === 'workspaces') {
      const second = String(positionals[1]?.lower ?? '');
      if (second === 'foreach') return scriptAfterRun(positionals.slice(2));
      if (RUN_KEYWORDS.includes(second)) return positionals[2] === undefined ? null : String(positionals[2].value ?? '');
      return null; // `yarn workspaces info` / `list`：包管理动作，不是脚本
    }
    return null;
  }
  const head = positionals[0];
  if (head === undefined) return null;
  if (RUN_KEYWORDS.includes(String(head.lower ?? ''))) {
    return positionals[1] === undefined ? null : String(positionals[1].value ?? '');
  }
  // npm：只有内建脚本名可以省略 `run`（`npm test`）
  if (command === 'npm') {
    const builtin = input.builtinScripts;
    return builtin instanceof Set && builtin.has(String(head.lower)) ? String(head.lower) : null;
  }
  // pnpm/yarn：`install`/`add`/`exec` 这类子命令不是脚本
  const subcommands = input.subcommands;
  if (subcommands instanceof Set && subcommands.has(String(head.lower))) return null;
  return String(head.value ?? '');
}

// ═══════════════════════════════════════════════════════════════════════════
// 4.5 `exec` / `dlx` 子命令（载荷必须回传给上层再扫一遍）
// ═══════════════════════════════════════════════════════════════════════════

/** 位置实参里 `exec` / `dlx` 子命令的位置（yarn 要先跳过 `workspace <pkg>` / `workspaces [foreach]`）。 */
function subcommandEntry(invocation) {
  const { command, positionals } = invocation;
  let tail = positionals;
  if (command === 'yarn') {
    const head = String(positionals[0]?.lower ?? '');
    if (head === 'workspace') tail = positionals.slice(2);
    else if (head === 'workspaces') {
      tail = String(positionals[1]?.lower ?? '') === 'foreach' ? positionals.slice(2) : positionals.slice(1);
    }
  }
  const entry = tail[0];
  if (entry === undefined) return null;
  const kind = String(entry.lower ?? '');
  // `… run exec` 里的 `exec` 是脚本名（`run` 是 tail[0]），不会落到这里
  return kind === 'exec' || kind === 'dlx' ? { kind, at: entry.at } : null;
}

/** 剥掉单个引号包裹壳（如 `pnpm -r exec "rm -rf /"`）：交给子 shell 的单串必须按命令正文解析。 */
function stripOuterShellQuotes(raw, value) {
  const trimmedRaw = String(raw ?? '').trim();
  const trimmedVal = String(value ?? '').trim();
  if (trimmedRaw.length >= 2 && (
    (trimmedRaw.startsWith('"') && trimmedRaw.endsWith('"'))
    || (trimmedRaw.startsWith("'") && trimmedRaw.endsWith("'"))
  )) {
    return trimmedVal;
  }
  return trimmedRaw;
}

/** 把 exec 子命令实参重新拼成可递归扫描的 shell 文本；单引号/双引号整串先剥最外层成对引号。 */
function joinExecWords(payloadArgs) {
  if (!Array.isArray(payloadArgs) || payloadArgs.length === 0) return '';
  if (payloadArgs.length === 1) {
    const only = payloadArgs[0];
    return stripOuterShellQuotes(only.raw ?? only.value ?? '', only.value ?? '');
  }
  return payloadArgs.map((arg) => String(arg.raw ?? arg.value ?? '')).join(' ').trim();
}

const EXEC_VALUE_FLAGS = new Set([
  '--workspace', '--filter', '--filter-prod', '--package', '-p',
  '--prefix', '--dir', '--cwd', '--registry', '--tag', '--otp',
  '--userconfig', '--script-shell', '--workspace-concurrency', '--filter-concurrency',
]);

/**
 * 从 `exec` / `npx` / `pnpx` / `bunx` 之后的实参里剥离包管理器自身选项与 `--`，抽出真实子命令正文。
 * 覆盖：`npm exec --workspaces -- rm -rf /`、`npm exec -w app -- rm -rf /`、
 * `npm exec -c "rm -rf /"`、`pnpm -r exec --shell-mode "rm -rf /"`、`npx --yes rm -rf /`。
 */
function extractExecArgs(command, rest) {
  if (!Array.isArray(rest) || rest.length === 0) return '';
  for (let index = 0; index < rest.length; index += 1) {
    const arg = rest[index];
    if (arg === undefined) continue;
    const rawVal = String(arg.value ?? '');
    const lower = String(arg.lower ?? '');
    if (rawVal === '--') return joinExecWords(rest.slice(index + 1));
    if (arg.isFlag !== true) return joinExecWords(rest.slice(index));
    if (lower.startsWith('--call=')) {
      const inline = rawVal.slice(7);
      return stripOuterShellQuotes(inline, inline);
    }
    // `-c` / `--call` 后面紧跟子命令字符串（npm exec -c "cmd" 与 pnpm exec -c "cmd" 同形），跳过旗标即可落到下一个实参
    if (lower === '-c' || lower === '--call') continue;
    if (rawVal === '-F' || rawVal === '-C'
      || (command === 'npm' && lower === '-w')
      || EXEC_VALUE_FLAGS.has(lower)) {
      index += 1;
      continue;
    }
  }
  return '';
}

/**
 * `exec` / `dlx` 的载荷。
 *
 * `pnpm -r exec <cmd>` / `npm -w app exec -- <cmd>` / `npm exec --workspaces -- <cmd>` /
 * `yarn workspaces foreach exec <cmd>` 把 `<cmd>` 交给子 shell 执行：那段文本既不在脚本名位置，
 * 也不在 `package.json` 里，是**唯一必须原样回传给上层再扫一遍**的载荷。
 *
 * `dlx` 的载荷是**包名**而不是命令：只报到 `dlx-opaque-runner`，不递归扫描包体（它不在本地）。
 *
 * @returns {{kind: 'exec'|'dlx', text: string, empty: boolean} | null}
 */
function subcommandPayload(invocation, args) {
  const entry = subcommandEntry(invocation);
  if (entry === null) return null;
  const rest = Array.isArray(args) ? args.slice(entry.at + 1) : [];
  if (entry.kind === 'exec') {
    const text = extractExecArgs(invocation.command, rest);
    return { kind: 'exec', text, empty: text.length === 0 };
  }
  const words = (rest[0] !== undefined && String(rest[0].value ?? '') === '--' ? rest.slice(1) : rest)
    .map((arg) => String(arg.raw ?? arg.value ?? ''));
  const text = words.join(' ').trim();
  return { kind: entry.kind, text, empty: text.length === 0 };
}

/**
 * 单包 / 直接 `exec` / `npx` / `pnpx` / `bunx` 载荷提取（供 `shell-commands.mjs` 在非 workspace 分支调用）。
 * 覆盖：`pnpm exec rm -rf /`、`pnpm --dir packages/app exec rm -rf /`、`pnpm -C packages/app exec "rm -rf /"`、
 * `npm --prefix packages/app exec -- rm -rf /`、`yarn --cwd packages/app exec rm -rf /`、`npx rm -rf /`。
 */
export function extractDirectExec(command, args, valueFlags) {
  const list = Array.isArray(args) ? args : [];
  if (command === 'npx' || command === 'pnpx' || command === 'bunx') {
    const text = extractExecArgs(command, list);
    return { kind: 'exec', text, empty: text.length === 0, remote: true };
  }
  if (!['npm', 'pnpm', 'yarn'].includes(command)) return null;
  const vf = valueFlags instanceof Set ? valueFlags : EXEC_VALUE_FLAGS;
  for (let index = 0; index < list.length; index += 1) {
    const arg = list[index];
    if (arg === undefined) continue;
    const rawVal = String(arg.value ?? '');
    const lower = String(arg.lower ?? '');
    if (rawVal === '--') return null;
    if (arg.isFlag !== true) {
      if (lower !== 'exec') return null;
      const text = extractExecArgs(command, list.slice(index + 1));
      return { kind: 'exec', text, empty: text.length === 0, remote: command === 'npm' };
    }
    if ((lower !== '-c' && (vf.has(lower) || EXEC_VALUE_FLAGS.has(lower))) || rawVal === '-C' || rawVal === '-F') {
      index += 1;
    }
  }
  return null;
}

// ═══════════════════════════════════════════════════════════════════════════
// 5. 选择器求解与计划装配
// ═══════════════════════════════════════════════════════════════════════════

/** 纯数据的问题描述（Finding 由 `shell-commands.mjs` 按行号/语言补齐）。 */
function issue(ruleId, severity, message, redirectHint, extra) {
  const detail = extra ?? {};
  return {
    ruleId,
    severity,
    category: detail.category ?? 'nested-exec',
    message,
    redirectHint,
    dynamic: detail.dynamic === true,
    targets: Array.isArray(detail.targets) ? detail.targets : [],
    meta: detail.meta ?? null,
  };
}

/** 单个选择器 → 命中的包（名称或目录，都支持 glob）。 */
function matchSelector(packages, value) {
  const text = String(value ?? '').trim();
  if (text.length === 0) return { matched: [], graph: false, cleaned: text };
  const body = text.startsWith('!') ? text.slice(1) : text;
  const graph = body.startsWith('...') || body.endsWith('...');
  let core = body;
  if (core.startsWith('...')) core = core.slice(3);
  if (core.endsWith('...')) core = core.slice(0, -3);
  const braced = /^\{(.+)\}$/.exec(core);
  if (braced !== null) core = braced[1];
  const compiled = compileWorkspacePattern(core);
  if (compiled === null) return { matched: [], graph, cleaned: text };
  const matched = [];
  const seen = new Set();
  for (const pkg of Array.isArray(packages) ? packages : []) {
    const nameHit = typeof pkg.name === 'string' && pkg.name.length > 0 && compiled.regex.test(pkg.name);
    const dirHit = compiled.regex.test(normalizeRelDir(pkg.rel));
    if (!nameHit && !dirHit) continue;
    if (seen.has(pkg.dir)) continue;
    seen.add(pkg.dir);
    matched.push(pkg);
  }
  return { matched, graph, cleaned: text };
}

/** 读 workspace 声明：`package.json` 的 `workspaces` 优先，其次 `pnpm-workspace.yaml`。 */
function readWorkspaceConfig(input, rootDir) {
  const readFileSync = typeof input.fsApi?.readFileSync === 'function' ? input.fsApi.readFileSync : null;
  if (readFileSync === null) return { ok: false, reason: 'no-fs', source: null, path: null, patterns: [] };
  const join = typeof input.joinPath === 'function' ? input.joinPath : (base, rel) => `${base}/${rel}`;
  const manifestPath = rootDir === null || rootDir === undefined || rootDir === ''
    ? WORKSPACE_MANIFEST_FILE
    : join(rootDir, WORKSPACE_MANIFEST_FILE);
  let manifestText = null;
  try {
    manifestText = String(readFileSync(manifestPath, 'utf8'));
  } catch {
    manifestText = null;
  }
  if (manifestText !== null) {
    let parsed = null;
    try {
      parsed = JSON.parse(manifestText);
    } catch {
      parsed = null;
    }
    if (parsed !== null && typeof parsed === 'object') {
      const declared = parsePackageJsonWorkspaces(parsed);
      if (declared.patterns.length > 0) {
        return { ok: true, source: WORKSPACE_MANIFEST_FILE, path: manifestPath, patterns: declared.patterns };
      }
    }
  }
  for (const name of WORKSPACE_YAML_FILES) {
    const yamlPath = rootDir === null || rootDir === undefined || rootDir === '' ? name : join(rootDir, name);
    let yamlText = null;
    try {
      yamlText = String(readFileSync(yamlPath, 'utf8'));
    } catch {
      yamlText = null;
    }
    if (yamlText === null) continue;
    const parsed = parsePnpmWorkspaceYaml(yamlText);
    if (parsed.patterns.length > 0) {
      return { ok: true, source: name, path: yamlPath, patterns: parsed.patterns };
    }
    return { ok: false, reason: 'empty-workspace-config', source: name, path: yamlPath, patterns: [] };
  }
  return { ok: false, reason: 'no-workspace-config', source: null, path: null, patterns: [] };
}

/** 遍历 + 模式筛选 + 读 manifest，得到包集合。 */
function collectPackages(input, rootDir, config) {
  const walk = walkWorkspaceDirs({ rootDir, fsApi: input.fsApi, joinPath: input.joinPath });
  if (walk.ok !== true) return { ok: false, reason: walk.reason ?? 'walk-failed', packages: [], truncated: false };
  const accepted = resolveWorkspaceSelection(walk.dirs, config.patterns);
  const readManifest = typeof input.readManifest === 'function' ? input.readManifest : () => ({ ok: false });
  const packages = [];
  let capped = false;
  for (const rel of accepted) {
    if (packages.length >= MAX_WORKSPACE_PACKAGES) {
      capped = true;
      break;
    }
    const dir = rootDir === null || rootDir === undefined || rootDir === '' ? rel : input.joinPath(rootDir, rel);
    const manifest = readManifest(dir);
    if (manifest?.ok !== true) continue; // 目录里没有可读 package.json ⇒ 它不是包，不是「被截断」
    packages.push({
      dir,
      rel,
      name: typeof manifest.name === 'string' && manifest.name.length > 0 ? manifest.name : null,
      scripts: manifest.scripts ?? {},
    });
  }
  // 只有「真的被上限截掉」才算 truncated：`packages/*` 匹配到没有 package.json 的目录是常态，
  // 把那种情况报成「超出预算」就是纯误报。
  return { ok: true, packages, truncated: capped || walk.truncated === true };
}

/** 单包（`--workspace-root`）：只用根 `package.json`。 */
function rootPackage(input, rootDir) {
  const readManifest = typeof input.readManifest === 'function' ? input.readManifest : () => ({ ok: false });
  const manifest = readManifest(rootDir ?? null);
  if (manifest?.ok !== true) return { ok: false, packages: [] };
  return {
    ok: true,
    packages: [{
      dir: rootDir ?? '',
      rel: '',
      name: typeof manifest.name === 'string' && manifest.name.length > 0 ? manifest.name : null,
      scripts: manifest.scripts ?? {},
    }],
  };
}

/**
 * 主入口：把一条包管理器命令解析成「要展开哪些包、跑哪条脚本」的计划。
 *
 * @param {{command: string, args: object[], rootDir?: string|null, fsApi?: object,
 *   joinPath: (base: string, rel: string) => string,
 *   readManifest: (dir: string|null) => {ok: boolean, name?: string, scripts?: object, path?: string},
 *   valueFlags?: Set<string>, subcommands?: Set<string>, builtinScripts?: Set<string>}} input
 * @returns {{handled: boolean, command?: string, mode?: string, scriptName?: string|null,
 *   packages?: object[], issues?: object[], stats?: object}}
 */
export function planWorkspaceExpansion(input) {
  const command = String(input?.command ?? '');
  if (!['npm', 'pnpm', 'yarn'].includes(command)) return { handled: false };
  const invocation = parseInvocation(input ?? {});
  const mode = modeOf(invocation);
  if (mode === null) return { handled: false };

  const rootDir = input.rootDir === undefined ? null : input.rootDir;
  // `exec` / `dlx` 是**子命令**而不是脚本名：必须在 `scriptNameOf` 之前认出来，否则
  // `yarn workspace app exec rm -rf /` 会被当成「跑名为 exec 的脚本」（漏检）。
  const payload = subcommandPayload(invocation, Array.isArray(input?.args) ? input.args : []);
  const scriptName = payload === null ? scriptNameOf(invocation, input ?? {}) : null;
  const issues = [];
  const stats = { workspaceSource: null, declared: 0, matched: 0, truncated: false };

  // 选择器里出现变量/命令替换 ⇒ 静态期不可能知道跑哪些包 ⇒ fail-closed。
  // `yarn workspace <pkg> …` 的包名是**位置实参**（`positionals[1]`），不是 flag——
  // 漏掉它，`yarn workspace $PKG run clean` 的动态选择器就整条看不见。
  const positionSelectors = mode === 'yarn-workspace'
    ? [invocation.positionals[1] === undefined ? null : String(invocation.positionals[1].value ?? '')]
    : [];
  const selectors = [...invocation.filters, ...invocation.workspaceNames, ...positionSelectors];
  const dynamicSelector = selectors.find((value) => value === null || isDynamicSelectorValue(value));
  if (dynamicSelector !== undefined) {
    issues.push(issue('npm-workspace-dynamic-filter', 'high',
      `workspace 选择器含变量/命令替换（\`${String(dynamicSelector ?? '') || '(缺失取值)'}\`），静态无法确定会跑哪些包`,
      '把选择器写成字面量（`--filter @scope/app`），不要在选择器上做变量展开。',
      { dynamic: true, targets: [], meta: { command, selectors: selectors.map((value) => value ?? null), mode } }));
    return { handled: true, command, mode, scriptName, packages: [], issues, stats };
  }

  // 依赖图简写（`pkg...` / `...pkg`）：包本体可以静态定位，但**传递闭包不能** ⇒ 仍要报高危
  const graphSelectors = selectors.filter((value) => {
    const body = String(value).replace(/^!/, '');
    return body.startsWith('...') || body.endsWith('...');
  });

  // `pnpm --filter app dlx <pkg>` / `yarn workspaces foreach dlx <pkg>`：载荷是**远端包名**，
  // 执行体不在本地 ⇒ 与 `shell-commands.mjs` 的 `pnpm dlx` 规则同源，报同一条 id。
  // （包集合与脚本展开对它没有意义，解完选择器即可返回。）
  if (payload !== null && payload.kind === 'dlx') {
    issues.push(issue('dlx-opaque-runner', 'high',
      `\`${command}\` 的 \`dlx\` 子命令${payload.empty ? '' : ` \`${payload.text}\``}：临时下载并执行远端包（不写 lockfile，执行体不可复现）`,
      '需要一次性工具时先 `npm view` 核实来源，或安装到 devDependencies 后用本地 bin。',
      { dynamic: true, targets: [], meta: { command, mode, payload: payload.text || null, subcommand: 'dlx' } }));
    return { handled: true, command, mode, scriptName: null, packages: [], issues, stats };
  }

  // `exec` 后面一个命令词都没有 ⇒ 我们知道这条命令会执行**某个**看不见的执行体 ⇒ fail-closed
  if (payload !== null && payload.kind === 'exec' && payload.empty) {
    issues.push(issue('npm-workspace-exec-unresolved', 'high',
      `\`${command}\` 的 \`exec\` 子命令没有携带任何命令词：静态期无法确定会执行什么`,
      '把要执行的命令写在 `exec` 后面（`pnpm --filter <包名> exec rm -rf dist`），或改用 `run <脚本名>`。',
      { dynamic: true, targets: [], meta: { command, mode, subcommand: 'exec' } }));
    return { handled: true, command, mode, scriptName: null, packages: [], issues, stats };
  }

  let packages = [];
  if (mode === 'workspace-root') {
    const single = rootPackage(input, rootDir);
    if (single.ok !== true) {
      issues.push(issue('npm-workspace-unresolved', 'high',
        `\`${command}\` 要求在工作区根目录跑脚本，但根 package.json 读不到（${rootDir ?? '当前目录'}）：脚本正文无法静态展开`,
        '确认工作目录就是仓库根；删掉该旗标，或改用 `--filter <包名>` 精确指定。',
        { dynamic: true, targets: [], meta: { command, mode, reason: 'manifest-unreadable' } }));
    } else {
      packages = single.packages;
      stats.workspaceSource = WORKSPACE_MANIFEST_FILE;
    }
  } else {
    const config = readWorkspaceConfig(input, rootDir);
    stats.workspaceSource = config.source;
    if (config.ok !== true && config.reason === 'no-workspace-config') {
      // **完全没有 workspace 声明**不是「不可核实」，而是「这个仓库就一个包」：
      // pnpm 在没有 pnpm-workspace.yaml 时把根项目当唯一 workspace 项目，`npm -w` 则直接报错。
      // 两种情况下包集合都是可确定的（至多根包一个），所以按根包展开、不 fail-closed——
      // 否则非 monorepo 仓库里一条普通的 `pnpm -r run build` 会被整片拒掉（典型误报）。
      const single = rootPackage(input, rootDir);
      if (single.ok === true) {
        packages = single.packages;
        stats.workspaceSource = WORKSPACE_MANIFEST_FILE;
        stats.singlePackageFallback = true;
      } else {
        issues.push(issue('npm-workspace-unresolved', 'high',
          `\`${command}\` 既没有 workspace 声明，根 package.json 也读不到（${rootDir ?? '当前目录'}）：脚本正文无法静态展开`,
          '确认工作目录是仓库根；无法展开时把脚本正文贴出来单独审。',
          { dynamic: true, targets: [], meta: { command, mode, reason: 'manifest-unreadable' } }));
        return { handled: true, command, mode, scriptName, packages: [], issues, stats };
      }
    } else if (config.ok !== true) {
      // **有声明但解析不出来**（YAML 里 packages 为空 / 文件存在却读不理）才是 fail-closed：
      // 我们明确看见了一个包集合声明，却没能把它读成清单，覆盖面不可知。
      issues.push(issue('npm-workspace-unresolved', 'high',
        `无法静态确定 workspace 包集合（${config.reason ?? 'unknown'}${config.path === null ? '' : `：${config.path}`}），\`${command}\` 会跑哪些包不可知`,
        '补上 package.json 的 workspaces 或 pnpm-workspace.yaml 的 packages；临时排查可用 `--filter <包名>` 收窄到单个包。',
        { dynamic: true, targets: config.path === null ? [] : [config.path], meta: { command, mode, reason: config.reason ?? null } }));
      return { handled: true, command, mode, scriptName, packages: [], issues, stats };
    } else {
      const collected = collectPackages(input, rootDir, config);
      if (collected.ok !== true) {
        issues.push(issue('npm-workspace-unresolved', 'high',
          `无法枚举 workspace 目录（${collected.reason ?? 'unknown'}）：静态期无法确定包集合，按不可核实处理`,
          '注入可用的 readdirSync（生产缺省即 node:fs），或把命令收窄到 `--filter <包名>`。',
          { dynamic: true, targets: [], meta: { command, mode, reason: collected.reason ?? null } }));
        return { handled: true, command, mode, scriptName, packages: [], issues, stats };
      }
      stats.declared = collected.packages.length;
      stats.truncated = collected.truncated === true;
      packages = collected.packages;
    }
  }

  // 选择器求解（filter / npm -w / yarn workspace）
  const selectorValues = mode === 'filter'
    ? invocation.filters
    : mode === 'workspace-names'
      ? invocation.workspaceNames
      : mode === 'yarn-workspace'
        ? [invocation.positionals[1] === undefined ? null : String(invocation.positionals[1].value ?? '')]
        : [];
  if (selectorValues.length > 0) {
    // 语义对齐 pnpm：**先全部并入正选择器，再统一减去所有 `!排除`**。
    // 按出现顺序逐条加减是错的——`--filter !b --filter a` 在 pnpm 下仍会排除 b，
    // 顺序敏感的实现会因为「排除时集合还是空」把 b 放回来（漏展开一个包）。
    const negativeValues = selectorValues.filter((raw) => String(raw ?? '').trim().startsWith('!'));
    const positiveValues = selectorValues.filter((raw) => !String(raw ?? '').trim().startsWith('!'));
    // pnpm 语义：**只写排除项**时基准集是「全部包」（`pnpm -r --filter "!@scope/b"` = 除 b 之外全跑）；
    // 有空的正选择器时基准是空集。把基准搞反会漏展开整个仓库。
    let selected = positiveValues.length === 0 ? [...packages] : [];
    for (const raw of positiveValues) {
      const { matched } = matchSelector(packages, raw);
      const seen = new Set(selected.map((pkg) => pkg.dir));
      for (const pkg of matched) {
        if (seen.has(pkg.dir)) continue;
        seen.add(pkg.dir);
        selected.push(pkg);
      }
    }
    for (const raw of negativeValues) {
      const { matched } = matchSelector(packages, raw);
      const excluded = new Set(matched.map((pkg) => pkg.dir));
      selected = selected.filter((pkg) => !excluded.has(pkg.dir));
    }
    packages = selected;
  }

  stats.matched = packages.length;

  if (graphSelectors.length > 0) {
    issues.push(issue('npm-workspace-dependency-graph', 'high',
      `选择器使用依赖图简写（${graphSelectors.join(' ')}）：本包之外还会按依赖闭包展开到哪些包，静态期不可确定`,
      '去掉 `...` 简写并显式列出要跑的包（`--filter a --filter b`），或在 CI 里拆成逐包命令。',
      { dynamic: true, targets: graphSelectors.map((value) => String(value)), meta: { command, mode, selectors: graphSelectors.map(String) } }));
  }

  // `pnpm --filter x list` 是只读列举，不是跑脚本：选择器匹配不到只是「没有匹配」，不是风险信号。
  // 只在**要跑脚本**时把「一个包都没选中」报出来（那种情况下命令会直接失败或被静默跳过）。
  if (selectorValues.length > 0 && packages.length === 0 && graphSelectors.length === 0
    && scriptName !== null && scriptName !== undefined) {
    issues.push(issue('npm-workspace-filter-unmatched', 'medium',
      `workspace 选择器没有匹配到任何包（${selectorValues.map((value) => String(value ?? '')).join(' ')}）：这条命令会直接失败，或被 pnpm/npm 跳过`,
      '核对包名与目录（`pnpm -r list --depth -1` 可列全）；拼错的选择器会让「清理」跑在非预期包上。',
      { targets: selectorValues.map((value) => String(value ?? '')), meta: { command, mode } }));
  }

  if (stats.truncated) {
    issues.push(issue('npm-workspace-package-budget', 'high',
      `workspace 包数超过静态展开上限 ${MAX_WORKSPACE_PACKAGES}（或目录遍历上限 ${MAX_WORKSPACE_WALK_DIRS}），剩余包没有做静态分析`,
      `用 \`--filter\` 收窄到要跑的包再执行；不要指望闸门替你读完一个超大 monorepo。`,
      { dynamic: true, targets: [], meta: { command, mode, limit: MAX_WORKSPACE_PACKAGES } }));
  }

  // `exec` 的载荷回传给上层：那段文本要**递归扫一遍**（它不在任何 package.json 里）。
  // `execTargets` 是这次 exec 真正会跑到的包目录——相对 target 要按它们锚定。
  const exec = payload !== null && payload.kind === 'exec'
    ? { execCommand: payload.text, execTargets: packages.map((pkg) => pkg.dir) }
    : {};

  return { handled: true, command, mode, scriptName, packages, issues, stats, ...exec };
}

/** 供上层文档/调试用的模式清单（稳定字符串，测试按它断言）。 */
export const WORKSPACE_MODES = Object.freeze([
  'filter', 'recursive', 'workspace-root', 'workspace-names', 'all', 'yarn-workspace', 'yarn-workspaces',
]);
