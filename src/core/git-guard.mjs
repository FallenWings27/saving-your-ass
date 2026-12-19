// src/core/git-guard.mjs — 破坏性 Git 操作守卫（零第三方运行依赖）。
//
// 本模块回答一个问题：「这条命令里有没有会**不可逆丢掉用户工作/历史/可恢复对象**的 git 动作」，
// 并给出一条面向 AI 的白话安全替代路径。它**不执行**任何东西，也不碰文件系统。
//
// 词法与切分**不在这里重写**：语句切分、`cd` 上下文、前导 `env`/`sudo` 剥离全部来自
// `scan/shell-split.mjs`，引号/注释分类来自 `scan/common.mjs`（两个单一事实源）。
//
// ═══ 设计要点（改动前请先读）═══
//
// ① **`git` 的全局选项必须消费掉，否则子命令会认错**。
//    `git -C /repo -c color.ui=false --no-pager reset --hard` 的子命令是 `reset` 而不是 `-C`；
//    只取 `args[0]` 的实现会把这条命令整条放行。全局选项在 `parseGitGlobalOptions()` 里
//    按 git 自己的语义消费（`-C`/`-c` 可取连写形，`--git-dir=`/`--work-tree=` 等可 `=` 可空格）。
//
// ② **`-c key=value` 与 `--config-env` 本身就是攻击面**。
//    `git -c core.hooksPath=/tmp/evil status` 不改任何配置文件，却让下一次 commit 跑任意脚本。
//    所以敏感执行键在**全局选项层**就要拦，不能只拦 `git config` 子命令。
//
// ③ **放行是白名单式的，不是「没匹配到就拦」**。
//    只读与常规写入类（status/diff/log/show/add/commit/stash/fetch/pull/branch -d/checkout <branch>）
//    必须零误报，否则用户会关掉守卫——这是守卫失效最常见的方式。
//
// ④ **保守边界（刻意放行，写在这里以免后人误以为是漏洞）**：
//    `git checkout <bare-filename>`（不带 `--`）在语法上与分支名不可区分，故放行；
//    需要拦的场景请用 `git checkout -- <path>` 形式，那种形式一定被拦。
//    `git push --force-with-lease` 判为 `warn`（有保护机制，但会改远端历史），非 deny。
//
// 裁决口径：finding 严重度 ≥ high ⇒ `deny`；只有 medium/low ⇒ `warn`；无 finding ⇒ `allow`。

import { commandNameOf, createFinding, excerpt, mergeFindings } from './scan/common.mjs';
import { shellWordsOf, splitStatements } from './scan/shell-split.mjs';

// ═══════════════════════════════════════════════════════════════════════════
// 1. 规则表（闭集：ruleId 只许从这里取值）
// ═══════════════════════════════════════════════════════════════════════════

const HINT_STASH = '请先执行 `git stash push -m "<说明>"` 保存未提交改动，或执行 `git switch -c backup/<日期>` 新建备份分支后再操作。';
const HINT_BRANCH = '请先执行 `git switch -c backup/<日期>` 建一个备份分支指向当前提交，确认无误后再删除原分支。';
const HINT_PUSH = '请先执行 `git push` 常规推送；确需改写远端历史时，先 `git fetch` 并 `git log --graph --oneline origin/<branch>..HEAD` 复核，再人工确认后使用受保护分支策略。';

/**
 * 规则表：`ruleId → { severity, message, hint }`。
 * `hint` 是**面向 AI 的白话安全替代路径**，不是给用户看的原始命令回显。
 */
export const GIT_RULE_TABLE = Object.freeze({
  'git.reset-hard': Object.freeze({
    severity: 'critical',
    message: '`git reset --hard` 会丢弃工作区与暂存区的全部未提交改动',
    hint: HINT_STASH,
  }),
  'git.reset-merge': Object.freeze({
    severity: 'medium',
    message: '`git reset --merge` 可能丢弃未保存的改动（保留已暂存内容语义与 `--hard` 不同，但仍会覆盖工作区）',
    hint: HINT_STASH,
  }),
  'git.clean-force': Object.freeze({
    severity: 'high',
    message: '`git clean -f` 会永久删除未跟踪文件（`-x` 连 `.gitignore` 忽略的文件一起删，无法恢复）',
    hint: '请先执行 `git clean -n -d`（dry-run）确认将被删除的清单，需要保留时先 `git stash push --include-untracked`。',
  }),
  'git.checkout-pathspec': Object.freeze({
    severity: 'high',
    message: '`git checkout -- <path>` / `git checkout .` 会用索引内容覆盖工作区文件，未提交改动直接丢失',
    hint: HINT_STASH,
  }),
  'git.checkout-force': Object.freeze({
    severity: 'high',
    message: '`git checkout -f` / `--force` 会强制覆盖工作区改动',
    hint: HINT_STASH,
  }),
  'git.switch-discard': Object.freeze({
    severity: 'high',
    message: '`git switch --discard-changes` / `-f` 会丢弃工作区改动',
    hint: HINT_STASH,
  }),
  'git.restore-worktree': Object.freeze({
    severity: 'high',
    message: '`git restore` 默认（或 `--worktree`）会用索引内容覆盖工作区文件',
    hint: HINT_STASH,
  }),
  'git.push-force': Object.freeze({
    severity: 'critical',
    message: '`git push --force` / `-f` 会强制改写远端分支历史',
    hint: HINT_PUSH,
  }),
  'git.push-force-lease': Object.freeze({
    severity: 'medium',
    message: '`git push --force-with-lease` 仍会改写远端历史（比 `--force` 安全，但可能覆盖协作者的提交）',
    hint: '先 `git fetch`，确认 `origin/<branch>` 未被他人推进后再推送；能快进就不要强推。',
  }),
  'git.push-plus-refspec': Object.freeze({
    severity: 'high',
    message: '`git push origin +<refspec>` 的 `+` 等价于强推',
    hint: HINT_PUSH,
  }),
  'git.branch-force-delete': Object.freeze({
    severity: 'high',
    message: '`git branch -D` 会强删分支（未合并的提交失去引用，只能靠 reflog 找回）',
    hint: HINT_BRANCH,
  }),
  'git.stash-drop': Object.freeze({
    severity: 'high',
    message: '`git stash drop` 会丢弃一条 stash 记录',
    hint: '丢弃前先 `git stash show -p stash@{0}` 复核内容；需要留档时先 `git stash branch backup/<日期>` 落到分支。',
  }),
  'git.stash-clear': Object.freeze({
    severity: 'critical',
    message: '`git stash clear` 会清空全部 stash 记录',
    hint: '清空前先 `git stash list` 复核，并把需要保留的条目用 `git stash branch backup/<日期> stash@{N}` 落到分支。',
  }),
  'git.reflog-expire': Object.freeze({
    severity: 'high',
    message: '`git reflog expire` 会删掉误操作的最后一道恢复线索（reflog）',
    hint: '误操作后请先用 `git reflog`/`git fsck --lost-found` 找回目标提交，确认无需恢复再考虑清理。',
  }),
  'git.gc-prune-now': Object.freeze({
    severity: 'high',
    message: '`git gc --prune=now` / `--prune=all` 会立刻清除不可达对象（误删分支/提交将无法恢复）',
    hint: '请先确认 `git fsck --lost-found` 没有需要找回的对象；正常空间回收直接 `git gc` 即可。',
  }),
  'git.gc-prune': Object.freeze({
    severity: 'medium',
    message: '`git gc --prune` 会清除不可达对象（默认宽限期较短时风险更高）',
    hint: '若需保留恢复窗口，请用 `git gc --prune=2.weeks.ago` 这类显式宽限期而不是立即清理。',
  }),
  'git.config-exec-key': Object.freeze({
    severity: 'critical',
    message: '改写 git 执行型配置（hooksPath / fsmonitor / sshCommand / pager / editor / diff.external / alias 等）会让 git 执行任意命令',
    hint: 'hooks 请按仓库约定写入 `.git/hooks/*` 并作为可评审的显式文件提交评审，不要用配置项指向外部脚本；需要自定义 SSH 时在会话内用环境变量 `GIT_SSH_COMMAND` 临时指定。',
  }),
  'git.global-option-exec-key': Object.freeze({
    severity: 'critical',
    message: '`git -c core.hooksPath=…`（或 `--config-env`）在单条命令内注入执行型配置',
    hint: '不要用 `-c` 注入执行型配置；如需临时禁用 hooks 请用 `--no-verify` 并说明理由，而不是改指向。',
  }),
  'git.config-edit': Object.freeze({
    severity: 'medium',
    message: '`git config --edit` 以交互方式写入，无法静态审计将要落盘的键值',
    hint: '请用显式 `git config <key> <value>` 形式，让密钥与键名可被评审。',
  }),
});

/** 全部 ruleId（稳定闭集，供下游统计与豁免登记）。 */
export const GIT_RULE_IDS = Object.freeze(Object.keys(GIT_RULE_TABLE));

/** 判为 deny 的严重度门槛（`high` 及以上）。 */
export const DENY_SEVERITY_RANK = 3;

const SEVERITY_RANK = Object.freeze({ info: 0, low: 1, medium: 2, high: 3, critical: 4 });

/**
 * 执行型 git 配置键（小写闭集）。命中即视为「可执行任意命令」的篡改面。
 * 除精确键外，`alias.*` 只在值以 `!` 开头（shell 命令别名）时算执行型，
 * 避免把普通的 `git -c alias.co=checkout` 误判成注入。
 */
export const GIT_EXEC_CONFIG_KEYS = Object.freeze([
  'core.hookspath', 'core.fsmonitor', 'core.sshcommand', 'core.pager', 'core.editor',
  'sequence.editor', 'core.askpass', 'diff.external', 'gpg.program', 'credential.helper',
  'core.gitproxy',
]);

/** 带通配段/仅特定动作的执行型键（小写正则，闭集）。 */
export const GIT_EXEC_CONFIG_PATTERNS = Object.freeze([
  /^filter\.[^.]+\.(?:clean|smudge|process)$/,
  /^difftool\.[^.]+\.cmd$/,
  /^mergetool\.[^.]+\.cmd$/,
  /^remote\.[^.]+\.(?:uploadpack|receivepack)$/,
]);

/**
 * 允许的良性执行型键值（有界放行）。
 *
 * `git -c core.pager=less log`、`git config --global core.editor 'code --wait'` 是日常用法；
 * 只按键名一刀切会把它们误判成注入。这里只对「值是一个简单命令 + 无 shell 元字符的参数」
 * 且首程序在闭集内的形态放行；`core.pager='rm -rf ~/Documents'`、`less; rm -rf ~`、
 * `vim -c '!rm …'` 等仍按执行型配置键拦截。其余键（hooksPath/fsmonitor/sshCommand/filter.* 等）
 * 不做值放行。
 */
const SAFE_EXEC_VALUE_PROGRAMS = Object.freeze({
  'core.pager': new Set([
    'less', 'more', 'most', 'cat', 'bat', 'delta', 'diff-so-fancy', 'vim', 'nvim', 'nano',
    'emacs', 'code', 'cursor', 'git',
  ]),
  'core.editor': new Set([
    'vim', 'nvim', 'vi', 'nano', 'emacs', 'code', 'code-insiders', 'cursor', 'subl',
    'notepad', 'notepad++', 'idea', 'webstorm', 'pycharm', 'goland', 'rustrover',
  ]),
  'sequence.editor': new Set([
    'vim', 'nvim', 'vi', 'nano', 'emacs', 'code', 'code-insiders', 'cursor', 'subl',
    'notepad', 'notepad++',
  ]),
  'core.askpass': new Set([
    'ssh-askpass', 'git-gui--askpass', 'ksshaskpass', 'ssh-askpass-fullscreen', 'ssh-askpass-win',
  ]),
  'diff.external': new Set(['diff', 'meld', 'vimdiff', 'nbdiff', 'kompare', 'code', 'cursor']),
  'gpg.program': new Set(['gpg', 'gpg2']),
  'credential.helper': new Set([
    'manager', 'manager-core', 'store', 'cache', 'osxkeychain', 'wincred', 'libsecret', 'gnome-keyring',
  ]),
});

const SAFE_EXEC_VALUE_SHAPE = /^[A-Za-z0-9_./:@%+=,~-]+(?:\s+[A-Za-z0-9_./:@%+=,~-]+)*$/;

function isSafeExecValue(key, value) {
  if (typeof value !== 'string') return false;
  const allowed = SAFE_EXEC_VALUE_PROGRAMS[key];
  if (allowed === undefined) return false;
  const text = value.trim();
  if (text.length === 0 || !SAFE_EXEC_VALUE_SHAPE.test(text)) return false;
  const program = text.split(/\s+/)[0].split(/[\\/]/).pop().toLowerCase().replace(/\.exe$/, '');
  return allowed.has(program);
}

/** 一个 git 配置键（可带写入值）会不会让 git 执行外部命令。 */
export function isGitExecConfigKey(key, value = null) {
  const normalized = String(key ?? '').trim().toLowerCase();
  if (normalized.length === 0) return false;
  if (normalized.startsWith('alias.')) {
    return typeof value === 'string' && /^\s*!/.test(value);
  }
  if (GIT_EXEC_CONFIG_KEYS.includes(normalized)) return !isSafeExecValue(normalized, value);
  return GIT_EXEC_CONFIG_PATTERNS.some((pattern) => pattern.test(normalized));
}

// ═══════════════════════════════════════════════════════════════════════════
// 2. 全局选项解析
// ═══════════════════════════════════════════════════════════════════════════

/** 需要取值的全局选项（可 `=值` 或空格取值；`-C`/`-c` 另支持连写）。 */
const GLOBAL_VALUE_OPTIONS = Object.freeze([
  '--git-dir', '--work-tree', '--namespace', '--super-prefix', '--config-env',
]);

/** 不取值的全局选项（出现即消费掉一个词）。 */
const GLOBAL_BOOLEAN_OPTIONS = Object.freeze([
  '--no-pager', '--paginate', '-p', '--bare', '--no-replace-objects', '--no-optional-locks',
  '--literal-pathspecs', '--glob-pathspecs', '--noglob-pathspecs', '--icase-pathspecs',
  '--no-advice', '--no-lazy-fetch', '--exec-path', '--html-path', '--man-path', '--info-path',
  '--version', '-v', '--help', '-h',
]);

function parseConfigAssignment(raw) {
  const text = String(raw ?? '');
  const eq = text.indexOf('=');
  if (eq <= 0) return { key: text.trim().toLowerCase(), displayKey: text.trim(), value: null, pair: false };
  return {
    key: text.slice(0, eq).trim().toLowerCase(),
    displayKey: text.slice(0, eq).trim(),
    value: text.slice(eq + 1),
    pair: true,
  };
}

/**
 * 消费子命令**之前**的全部 git 全局选项。
 *
 * @param {string[]} argv 已去引号的参数表（不含 `git` 本身）
 * @returns {{globals: {flag: string, value: string|null}[], configAssignments: object[],
 *   gitDir: string|null, workTree: string|null, namespace: string|null, cwd: string|null,
 *   remainder: string[]}}
 */
export function parseGitGlobalOptions(argv = []) {
  const words = Array.isArray(argv) ? argv.map((word) => String(word ?? '')) : [];
  const globals = [];
  const configAssignments = [];
  let gitDir = null;
  let workTree = null;
  let namespace = null;
  let cwd = null;
  let index = 0;
  const record = (flag, value) => {
    globals.push({ flag, value });
    if (flag === '-C' && value !== null) cwd = value;
    if (flag === '--git-dir' && value !== null) gitDir = value;
    if (flag === '--work-tree' && value !== null) workTree = value;
    if (flag === '--namespace' && value !== null) namespace = value;
    if (flag === '-c' && value !== null) configAssignments.push(parseConfigAssignment(value));
    if (flag === '--config-env' && value !== null) configAssignments.push(parseConfigAssignment(value));
  };

  while (index < words.length) {
    const word = words[index];
    if (word === '--') {
      index += 1; // `git -- <sub>`：后续仍是子命令区，结束全局选项消费
      break;
    }
    // `-C` / `-c`：可连写（`-C/repo`、`-ccolor.ui=false`）
    if (word === '-C' || word === '-c') {
      const value = words[index + 1] ?? null;
      record(word, value);
      index += value === null ? 1 : 2;
      continue;
    }
    if (word.length > 2 && word.startsWith('-C')) {
      record('-C', word.slice(2));
      index += 1;
      continue;
    }
    if (word.length > 2 && word.startsWith('-c')) {
      record('-c', word.slice(2));
      index += 1;
      continue;
    }
    if (!word.startsWith('--')) break;
    const eq = word.indexOf('=');
    const name = eq < 0 ? word : word.slice(0, eq);
    const inline = eq < 0 ? null : word.slice(eq + 1);
    if (GLOBAL_VALUE_OPTIONS.includes(name)) {
      if (inline !== null) {
        record(name, inline);
        index += 1;
        continue;
      }
      const value = words[index + 1] ?? null;
      record(name, value);
      index += value === null ? 1 : 2;
      continue;
    }
    if (GLOBAL_BOOLEAN_OPTIONS.includes(name)) {
      record(name, inline);
      index += 1;
      continue;
    }
    break; // 不认识的 `--xxx`：git 自己会报错，这里把控制权交回调用方
  }

  return { globals, configAssignments, gitDir, workTree, namespace, cwd, remainder: words.slice(index) };
}

// ═══════════════════════════════════════════════════════════════════════════
// 3. 语句 → git 调用
// ═══════════════════════════════════════════════════════════════════════════

function isShortFlagCluster(word) {
  return /^-[A-Za-z]+$/.test(word);
}

/**
 * 从切分好的语句里抽出全部 git 调用（复合命令、`;`、`&&`、`cd` 上下文都已在语句上）。
 * @param {object[]} statements `splitStatements()` 的产物
 * @param {'powershell'|'posix'|'cmd'} lang
 */
function invocationsOfStatements(statements, lang) {
  const out = [];
  for (const statement of statements) {
    const commandText = String(statement?.commandText ?? '');
    if (commandText.length === 0) continue;
    const words = shellWordsOf(commandText, lang);
    if (words.length === 0) continue;
    if (commandNameOf(words[0].text, lang) !== 'git') continue;
    const rawArgs = words.slice(1).map((word) => word.text);
    const argv = words.slice(1).map((word) => word.value);
    const parsed = parseGitGlobalOptions(argv);
    const subcommand = parsed.remainder.length > 0 ? parsed.remainder[0] : null;
    out.push({
      text: statement.text,
      line: Number.isFinite(statement.line) ? statement.line : 1,
      operator: statement.operator ?? null,
      piped: statement.piped === true,
      cwd: statement.cwd ?? null,
      cwdDynamic: statement.cwdDynamic === true,
      lang,
      words: words.map((word) => word.value),
      argv,
      rawArgs,
      globals: parsed.globals,
      configAssignments: parsed.configAssignments,
      gitDir: parsed.gitDir,
      workTree: parsed.workTree,
      namespace: parsed.namespace,
      subcommand: subcommand === null ? null : String(subcommand),
      args: parsed.remainder.slice(1).map((word) => String(word)),
    });
  }
  return out;
}

/**
 * 解析一段 shell 文本里的全部 git 调用。
 * @param {string} text
 * @param {{lang?: string, statements?: object[]}} [options]
 */
export function parseGitInvocations(text, options = {}) {
  const lang = options.lang ?? 'posix';
  const statements = Array.isArray(options.statements) ? options.statements : splitStatements(text, lang);
  return invocationsOfStatements(statements, lang);
}

// ═══════════════════════════════════════════════════════════════════════════
// 4. 子命令分析
// ═══════════════════════════════════════════════════════════════════════════

/** 位置参数是否为「明确指代工作区路径」的形态（刻意保守，见文件头 ④）。 */
function isExplicitPathspec(word) {
  const text = String(word ?? '');
  if (text.length === 0) return false;
  if (text === '.' || text === './' || text === '..' || text === '../') return true;
  if (text.startsWith('./') || text.startsWith('../')) return true;
  if (text.startsWith('.\\') || text.startsWith('..\\')) return true;
  if (text.endsWith('/') || text.endsWith('\\')) return true;
  if (/[*?]/.test(text)) return true;
  return false;
}

function analyzeClean(args) {
  const hits = [];
  let force = false;
  let dryRun = false;
  for (const arg of args) {
    if (arg === '--force') force = true;
    else if (arg === '--dry-run') dryRun = true;
    else if (isShortFlagCluster(arg)) {
      if (arg.includes('f')) force = true;
      if (arg.includes('n')) dryRun = true;
    }
  }
  if (force && !dryRun) hits.push({ ruleId: 'git.clean-force', targets: ['.'] });
  return hits;
}

function analyzeReset(args) {
  const hits = [];
  if (args.includes('--hard')) hits.push({ ruleId: 'git.reset-hard', targets: ['.'] });
  else if (args.includes('--merge')) hits.push({ ruleId: 'git.reset-merge', targets: ['.'] });
  return hits;
}

function analyzeCheckout(args) {
  const hits = [];
  let force = false;
  let afterSeparator = false;
  let sawSeparator = false;
  const positionals = [];
  for (const arg of args) {
    if (afterSeparator) {
      positionals.push(arg);
      continue;
    }
    if (arg === '--') {
      sawSeparator = true;
      afterSeparator = true;
      continue;
    }
    if (arg === '--force') {
      force = true;
      continue;
    }
    if (isShortFlagCluster(arg)) {
      if (arg.includes('f')) force = true;
      continue;
    }
    if (arg.startsWith('-')) continue;
    positionals.push(arg);
  }
  if (force) hits.push({ ruleId: 'git.checkout-force', targets: positionals });
  if (sawSeparator && positionals.length > 0) hits.push({ ruleId: 'git.checkout-pathspec', targets: positionals });
  else if (positionals.length > 0 && isExplicitPathspec(positionals[0])) {
    hits.push({ ruleId: 'git.checkout-pathspec', targets: positionals });
  }
  return hits;
}

function analyzeSwitch(args) {
  const hits = [];
  let discard = false;
  for (const arg of args) {
    if (arg === '--discard-changes') discard = true;
    else if (isShortFlagCluster(arg) && arg.includes('f')) discard = true;
  }
  if (discard) hits.push({ ruleId: 'git.switch-discard', targets: args.filter((arg) => !arg.startsWith('-')) });
  return hits;
}

function analyzeRestore(args) {
  const hits = [];
  let worktree = false;
  let staged = false;
  const targets = [];
  for (const arg of args) {
    if (arg === '--') continue;
    if (arg === '--worktree') worktree = true;
    else if (arg === '--staged') staged = true;
    else if (arg.startsWith('--source')) continue;
    else if (isShortFlagCluster(arg)) {
      if (arg.includes('W')) worktree = true;
      if (arg.includes('S')) staged = true;
    } else if (arg.startsWith('-')) continue;
    else targets.push(arg);
  }
  // 未给 `--staged` 时 git 默认操作工作区；只有 `--staged` 单独出现才是「仅取消暂存」。
  const touchesWorktree = worktree || !staged;
  if (touchesWorktree && targets.length > 0) hits.push({ ruleId: 'git.restore-worktree', targets });
  return hits;
}

function analyzePush(args) {
  const hits = [];
  let force = false;
  let lease = false;
  const refspecs = [];
  for (const arg of args) {
    if (arg === '--force') {
      force = true;
      continue;
    }
    if (arg.startsWith('--force-with-lease') || arg === '--force-if-includes') {
      lease = true;
      continue;
    }
    if (isShortFlagCluster(arg)) {
      if (arg.includes('f')) force = true;
      continue;
    }
    if (arg.startsWith('-')) continue;
    refspecs.push(arg);
  }
  if (force) hits.push({ ruleId: 'git.push-force', targets: refspecs });
  else if (lease) hits.push({ ruleId: 'git.push-force-lease', targets: refspecs });
  const plus = refspecs.filter((refspec) => refspec.startsWith('+'));
  if (plus.length > 0) hits.push({ ruleId: 'git.push-plus-refspec', targets: plus });
  return hits;
}

function analyzeBranch(args) {
  const hits = [];
  let deleting = false;
  let forced = false;
  const names = [];
  for (const arg of args) {
    if (arg === '--delete') deleting = true;
    else if (arg === '--force') forced = true;
    else if (isShortFlagCluster(arg)) {
      if (arg.includes('D')) forced = true;
      if (arg.includes('d') || arg.includes('D')) deleting = true;
      continue;
    } else if (arg.startsWith('-')) continue;
    else names.push(arg);
  }
  if (deleting && forced && names.length > 0) hits.push({ ruleId: 'git.branch-force-delete', targets: names });
  return hits;
}

function analyzeStash(args) {
  const action = args[0] ?? null;
  if (action === 'clear') return [{ ruleId: 'git.stash-clear', targets: ['stash'] }];
  if (action === 'drop') return [{ ruleId: 'git.stash-drop', targets: args.slice(1) }];
  return [];
}

function analyzeReflog(args) {
  if ((args[0] ?? null) === 'expire') return [{ ruleId: 'git.reflog-expire', targets: ['reflog'] }];
  return [];
}

function analyzeGc(args) {
  const hits = [];
  let touched = false;
  for (const arg of args) {
    if (arg === '--prune') {
      touched = true;
      continue;
    }
    const match = /^--prune=(.*)$/.exec(arg);
    if (match === null) continue;
    const value = match[1].toLowerCase();
    touched = true;
    if (value === 'now' || value === 'all') {
      return [{ ruleId: 'git.gc-prune-now', targets: ['gc'] }];
    }
  }
  if (touched) hits.push({ ruleId: 'git.gc-prune', targets: ['gc'] });
  return hits;
}

const CONFIG_READ_VERBS = new Set(['--get', '--get-all', '--get-regexp', '--get-urlmatch', '--list', '-l', '--name-only', '--show-origin']);
const CONFIG_WRITE_VERBS = new Set(['--add', '--replace-all', '--unset', '--unset-all', '--rename-section', '--remove-section', '--edit', '-e']);

function analyzeConfig(args) {
  const hits = [];
  const verbs = [];
  const positionals = [];
  let skipNext = false;
  for (const arg of args) {
    if (skipNext) {
      skipNext = false;
      continue;
    }
    if (arg === '--file' || arg === '-f' || arg === '--blob') {
      skipNext = true;
      continue;
    }
    if (CONFIG_READ_VERBS.has(arg) || CONFIG_WRITE_VERBS.has(arg)) {
      verbs.push(arg);
      continue;
    }
    if (arg.startsWith('-')) continue; // --global / --system / --local / --worktree
    positionals.push(arg);
  }
  if (verbs.includes('--edit') || verbs.includes('-e')) {
    hits.push({ ruleId: 'git.config-edit', targets: positionals });
    return hits;
  }
  const reading = verbs.some((verb) => CONFIG_READ_VERBS.has(verb));
  const writing = verbs.some((verb) => CONFIG_WRITE_VERBS.has(verb)) || (!reading && positionals.length >= 2);
  if (!writing) return hits;
  const key = positionals[0] ?? null;
  if (key !== null && isGitExecConfigKey(key, positionals[1] ?? null)) {
    hits.push({ ruleId: 'git.config-exec-key', targets: [key] });
  }
  return hits;
}

const SUBCOMMAND_ANALYZERS = Object.freeze({
  clean: analyzeClean,
  reset: analyzeReset,
  checkout: analyzeCheckout,
  switch: analyzeSwitch,
  restore: analyzeRestore,
  push: analyzePush,
  branch: analyzeBranch,
  stash: analyzeStash,
  reflog: analyzeReflog,
  gc: analyzeGc,
  config: analyzeConfig,
});

// ═══════════════════════════════════════════════════════════════════════════
// 5. 裁决
// ═══════════════════════════════════════════════════════════════════════════

/** finding 列表 → 裁决（≥high ⇒ deny；仅低档 ⇒ warn；空 ⇒ allow）。 */
export function verdictOfFindings(findings = []) {
  let verdict = 'allow';
  for (const finding of Array.isArray(findings) ? findings : []) {
    const rank = SEVERITY_RANK[finding?.severity] ?? 0;
    if (rank >= DENY_SEVERITY_RANK) return 'deny';
    if (rank > 0) verdict = 'warn';
  }
  return verdict;
}

function findingFor(ruleId, invocation, targets) {
  const rule = GIT_RULE_TABLE[ruleId];
  return createFinding({
    ruleId,
    severity: rule.severity,
    category: 'git-destructive',
    message: rule.message,
    redirectHint: rule.hint,
    line: invocation.line,
    targets,
    evidence: excerpt(invocation.text, 160),
    language: invocation.lang,
    meta: Object.freeze({
      subcommand: invocation.subcommand,
      args: Object.freeze([...invocation.args]),
      cwd: invocation.cwd,
      gitDir: invocation.gitDir,
      workTree: invocation.workTree,
      raw: excerpt(invocation.text, 240),
    }),
  });
}

function findingsForInvocation(invocation) {
  const findings = [];
  // ① 全局选项层注入执行型配置：整条命令立刻判死（连 `git status` 也不例外）
  for (const assignment of invocation.configAssignments) {
    if (isGitExecConfigKey(assignment.key, assignment.value)) {
      findings.push(findingFor('git.global-option-exec-key', invocation, [assignment.displayKey]));
    }
  }
  // ② 子命令层
  const analyzer = invocation.subcommand === null ? null : SUBCOMMAND_ANALYZERS[invocation.subcommand];
  if (analyzer !== undefined && analyzer !== null) {
    for (const hit of analyzer(invocation.args)) {
      findings.push(findingFor(hit.ruleId, invocation, hit.targets.length > 0 ? hit.targets : [invocation.subcommand]));
    }
  }
  return findings;
}

/**
 * 评估一段 shell 文本里的破坏性 Git 操作。
 *
 * @param {string} text 单条或多条（含 `;` / `&&` / 换行）shell 文本
 * @param {{lang?: 'powershell'|'posix'|'cmd', statements?: object[]}} [options]
 * @returns {{verdict: 'allow'|'warn'|'deny', findings: object[], invocations: object[],
 *   redirectHints: string[]}}
 */
export function evaluateGitCommand(text, options = {}) {
  const lang = options.lang ?? 'posix';
  const statements = Array.isArray(options.statements) ? options.statements : splitStatements(text, lang);
  const invocations = invocationsOfStatements(statements, lang);
  const findings = [];
  for (const invocation of invocations) findings.push(...findingsForInvocation(invocation));
  const merged = mergeFindings(findings);
  const redirectHints = [];
  for (const finding of merged) {
    if (finding.redirectHint.length > 0 && !redirectHints.includes(finding.redirectHint)) redirectHints.push(finding.redirectHint);
  }
  return Object.freeze({
    verdict: verdictOfFindings(merged),
    findings: Object.freeze(merged),
    invocations: Object.freeze(invocations),
    redirectHints: Object.freeze(redirectHints),
  });
}

/**
 * 装配一个可复用的守卫对象（给 `tools/pre-execute` 钩子持有，避免每次重建规则表）。
 * @param {{lang?: string}} [options]
 */
export function createGitGuard(options = {}) {
  const lang = options.lang ?? 'posix';
  return Object.freeze({
    rules: GIT_RULE_TABLE,
    ruleIds: GIT_RULE_IDS,
    evaluate: (text, overrides) => evaluateGitCommand(text, { lang, ...(overrides ?? {}) }),
    parse: (text, overrides) => parseGitInvocations(text, { lang, ...(overrides ?? {}) }),
  });
}
