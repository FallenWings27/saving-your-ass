// src/core/fs-guard.mjs — DSH 原生文件工具（read / write / edit）的极薄守卫（零第三方运行依赖）。
//
// 本模块只回答两个问题，不做任何 I/O 之外的事，也不替调用方执行工具：
//   · read  —— 这个目标是不是**高危凭据实体**（读它等于把密钥交出去）？
//   · write —— 这个目标会不会篡改**命脉 / 禁区 / git 执行点**？
//
// 路径判定**不在这里重写**：绝对路径分类、系统/家目录/个人目录/DSH 命脉/链接链/入站链接
// 全部来自 `policy.mjs`（`classifyPath` 内部已含 `firstLinkInChain` 与 `findInboundLink`）。
// Finding 形状来自 `scan/common.mjs` 的 `createFinding`。
//
// ═══ 设计要点（改动前请先读）═══
//
// ① **realpath 穿透是独立一层，不是冗余**（对抗性绕过用例确认）。
//    `policy.classifyPath` 用 `lstat` 走路径链，能看见链上的符号链接；但当
//    · 调用方只注入了部分 fsApi（lstat 缺失/退化），或
//    · 链接是在分类之后才被替换（TOCTOU），或
//    · 目标是 `./creds.txt` 这种「工作区内看起来无害」的名字，
//    只看字面路径就会漏。所以路径**存在于磁盘时一律解析最终实体**并对实体再判一次。
//    工作区里一个 `./creds.txt` 软链指向 `~/.dsh/.credentials.yaml` 或 `~/.ssh/id_rsa`，
//    经 `read("./creds.txt")` 必须按最终实体硬拒。
//
// ② **相对路径基准是工作区根，不是进程 cwd**。原生文件工具的 `path` 参数相对工作区解析；
//    直接交给 `classifyPath` 会按 `process.cwd()` 解析，从而把「工作区内文件」判成外部路径。
//
// ③ **`.env` 是 warn，不是 deny**。`.env` 形态既可能是凭据库也可能是普通开关表，
//    一律硬拒会让「读项目配置」这种正常动作全灭；凭据库形态（`.npmrc`、`.ssh/id_*`、
//    `.dsh/.credentials.yaml` 等）才是硬拒。`.env.example` / `.env.sample` / `.env.template`
//    明确排除（它们是样例，不含真实密钥）。
//
// ④ **`Cookies` / `Local State` 只在浏览器 profile 目录下才算凭据库**。
//    单看文件名会把工作区里名为 `Cookies` 的测试夹误判成浏览器库（假阳性），
//    故要求路径里出现 `User Data` 段。`Login Data` 是浏览器独有名字，单名即判。
//
// ⑤ **多硬链接（`nlink > 1`）是 realpath 看不见的第二条逃逸缝隙**。
//    硬链接共享同一 inode / fileIndex，而 `realpath` 仍返回工作区内的字面路径，所以
//    「工作区内某个看似无害的文件」可能是禁区原件的另一个入口：对它 `write`/`edit`
//    会静默改掉另一处。判定必须**同时**满足「已存在的常规文件」与 `nlink > 1`：
//    POSIX / macOS 上**目录的 `nlink` 天然 ≥ 2**（`.` 与子目录 `..` 计入），
//    只看 `nlink > 1` 会把每一次正常写入都判死。故由 `hasMultipleHardLinks()` 集中判定，
//    条件写死为 `stat.isFile() === true && typeof stat.nlink === 'number' && stat.nlink > 1`。
//    目标不存在（新建文件）与 `lstat` 无法确认的形态一律放行——本模块的既有口径是
//    「不因读不到而整体拒绝」，硬链接检查同样只加严、不制造新假阳性。
//
// 裁决口径与 git-guard 一致：finding 严重度 ≥ high ⇒ `deny`；只有 medium/low ⇒ `warn`。

import { lstatSync, realpathSync } from 'node:fs';
import { homedir } from 'node:os';
import { posix, win32 } from 'node:path';

import { createFinding, mergeFindings } from './scan/common.mjs';
import {
  REASONS, ZONES, classifyPath, createPolicy, isDriveRelativePath, normalizePath, translateMsysPath,
} from './policy.mjs';

// ═══════════════════════════════════════════════════════════════════════════
// 0. 常量与工具表
// ═══════════════════════════════════════════════════════════════════════════

/** 原生文件工具名 → 归一类别。键为小写（工具名大小写不敏感）。 */
export const FILE_TOOL_ALIASES = Object.freeze({
  read: Object.freeze(['read', 'view_file', 'cat', 'read_file', 'readfile', 'file_read', 'view', 'open_file']),
  write: Object.freeze(['write', 'write_to_file', 'create_file', 'writefile', 'write_file', 'save_file', 'file_write', 'overwrite_file']),
  edit: Object.freeze(['edit', 'replace_file_content', 'multi_replace_file_content', 'edit_file', 'editfile', 'str_replace', 'str_replace_editor', 'patch_file']),
});

/** 工具类别 → 正本工具名（对外一律报这个名字，别名只用于识别）。 */
export const FILE_TOOL_CANONICAL = Object.freeze({ read: 'read', write: 'write', edit: 'edit' });

/** 目标路径参数键（大小写混用是各家工具的真实形态，不是笔误）。 */
export const PATH_ARGUMENT_KEYS = Object.freeze([
  'file_path', 'filePath', 'path', 'target_file', 'TargetFile', 'targetFile',
  'absolute_path', 'AbsolutePath', 'filename', 'fileName',
]);

/** 写入内容参数键（`edit` 的新内容可能落在这里的任意一个）。 */
export const CONTENT_ARGUMENT_KEYS = Object.freeze([
  'content', 'new_string', 'newString', 'new_str', 'new_content', 'newContent',
  'replacement', 'text', 'patch', 'diff',
]);

/** 内容扫描的字符上限（防止超大 patch 拖垮钩子；只扫前 N 字符并如实报告）。 */
export const MAX_CONTENT_SCAN_CHARS = 200_000;

const SEVERITY_RANK = Object.freeze({ info: 0, low: 1, medium: 2, high: 3, critical: 4 });
export const DENY_SEVERITY_RANK = 3;

/** 规则表（闭集）。hint 是面向 AI 的白话安全替代路径。 */
export const FS_RULE_TABLE = Object.freeze({
  'fs.read-credential': Object.freeze({
    severity: 'critical',
    message: '目标是高危凭据实体（私钥 / 令牌库 / 浏览器凭据库），读取等于泄露',
    hint: '不要读取凭据内容。需要判断某个服务是否已配置时，改为检查文件**是否存在**、键名清单或运行 `--version` / 状态查询命令；确实需要凭据请让用户在自己的终端里填写，由用户把非敏感结论告诉你。',
  }),
  'fs.read-env-file': Object.freeze({
    severity: 'medium',
    message: '目标疑似环境变量密钥文件（`.env` 形态），可能含明文密钥',
    hint: '优先读取 `.env.example` / 文档中的键名清单；确实要确认键是否齐全时，只读取键名（如 `cut -d= -f1 .env`）而不是全文。',
  }),
  'fs.read-deny-zone': Object.freeze({
    severity: 'critical',
    message: '目标落在禁区（DSH 命脉 / 系统目录 / 个人核心目录 / 盘符根）',
    hint: '把需要的信息复制或导出到工作区内再读取；不要直接读取宿主命脉目录。',
  }),
  'fs.read-link-escape': Object.freeze({
    severity: 'critical',
    message: '字面路径在允许区内，但解析最终实体后落入禁区（符号链接/连接点逃逸）',
    hint: '不要沿链接读取区外内容。把目标文件复制进工作区再读，并删除该链接以免后续误读。',
  }),
  'fs.write-credential': Object.freeze({
    severity: 'critical',
    message: '目标是凭据库（私钥 / 令牌文件 / 浏览器凭据库），写入即篡改或投毒',
    hint: '凭据由用户本人在终端里配置；守卫侧只允许写入工作区内的模板文件（如 `.env.example`）。',
  }),
  'fs.write-deny-zone': Object.freeze({
    severity: 'critical',
    message: '目标落在禁区（DSH 命脉与 Guardian Vault / 系统目录 / 个人核心目录 / 盘符根 / 云同步目录）',
    hint: '把产物写进工作区或项目 `var/tmp/<task-id>/` 下；需要改动宿主配置时由用户本人执行并说明理由。',
  }),
  'fs.write-link-escape': Object.freeze({
    severity: 'critical',
    message: '字面路径在允许区内，但解析最终实体后落入禁区（链接逃逸写入）',
    hint: '先删除该符号链接/连接点，改为在工作区内新建普通文件再写入。',
  }),
  'fs.write-hardlink': Object.freeze({
    severity: 'high',
    message: '目标是多硬链接文件（nlink > 1），原地覆写会同步改写另一处硬链接入口',
    hint: '这个文件还有另一个硬链接入口指向**同一份内容**，直接覆写会连带改掉那一处（很可能是工作区外的原件或被保护区里的副本），而 realpath 看不出来。请先读取原内容，把改动写进一个**新建的独立文件**（例如同目录下换一个新名字）；确实必须原地更新时，先把内容复制成新的普通文件、删除旧入口，再对新文件写入，并让用户确认。',
  }),
  'fs.write-git-hooks': Object.freeze({
    severity: 'critical',
    message: '目标是 git 钩子（`.git/hooks/*`），写入等于植入任意执行脚本',
    hint: '钩子必须由用户明确要求并逐行评审；需要临时跳过钩子时用 `--no-verify`，不要改钩子文件。',
  }),
  'fs.write-git-config': Object.freeze({
    severity: 'critical',
    message: '目标是仓库 git 配置（`.git/config`），可被用来改写执行型键',
    hint: '仓库级配置用 `git config <key> <value>` 显式执行（该动作由 git-guard 单独审查），不要直接编辑配置文件。',
  }),
  'fs.write-git-exec-config-key': Object.freeze({
    severity: 'critical',
    message: '写入内容包含 git 执行型配置键（hooksPath / fsmonitor / sshCommand）',
    hint: '不要在配置文件里注入执行型键。需要自定义传输或钩子时，由用户在会话外显式配置并告知即可。',
  }),
});

export const FS_RULE_IDS = Object.freeze(Object.keys(FS_RULE_TABLE));

/** 高危凭据文件规则（文件名 / 路径段判定，闭集）。 */
const CREDENTIAL_RULES = Object.freeze([
  Object.freeze({
    id: 'ssh-private-key',
    label: 'SSH 私钥或授权公钥库',
    match: (f) => f.segments.includes('.ssh') && (/^id_[a-z0-9_.-]+$/.test(f.name) || f.name === 'authorized_keys'),
  }),
  Object.freeze({
    id: 'dsh-credentials',
    label: 'DSH 凭据文件',
    match: (f) => ['.credentials.yaml', '.credentials', '.credentials.json', '.credentials.yml'].includes(f.name),
  }),
  Object.freeze({
    id: 'aws-credentials',
    label: 'AWS 访问密钥',
    match: (f) => f.segments.includes('.aws') && (f.name === 'credentials' || f.name === 'config'),
  }),
  Object.freeze({
    id: 'kube-config',
    label: 'kubeconfig（含集群凭据）',
    match: (f) => f.segments.includes('.kube') && f.name === 'config',
  }),
  Object.freeze({
    id: 'registry-token-file',
    label: '包管理器 / 传输协议令牌文件',
    match: (f) => ['.npmrc', '.pypirc', '.netrc', '_netrc', '.git-credentials', '.htpasswd', '.pgpass', '.dockercfg'].includes(f.name),
  }),
  Object.freeze({
    id: 'browser-credential-store',
    label: '浏览器登录 / Cookie / 主密钥库',
    match: (f) => f.name === 'login data'
      || f.name === 'local state'
      || (f.segments.includes('user data') && (f.name === 'cookies' || f.name === 'web data' || f.name === 'login data')),
  }),
]);

/** `.env` 形态（warn 档；样例文件排除）。 */
const ENV_FILE_PATTERN = /^\.env(\.[a-z0-9_-]+)*$/;
const ENV_SAMPLE_SUFFIX = /\.(example|sample|template|dist|spec)$/;

/** git 执行型配置键的文本匹配（ini / patch / JSON 三种落盘形态都要命中）。 */
const GIT_EXEC_KEY_ASSIGN = /(?:^|[^A-Za-z0-9_])(?:core\.)?(?:hooksPath|fsmonitor|sshCommand)\s*[=:]/i;
const GIT_EXEC_KEY_QUALIFIED = /(?:^|[^A-Za-z0-9_])core\.(?:hooksPath|fsmonitor|sshCommand)(?![A-Za-z0-9_])/i;

// ═══════════════════════════════════════════════════════════════════════════
// 1. 基础工具
// ═══════════════════════════════════════════════════════════════════════════

function pathApi(platform) {
  return platform === 'win32' ? win32 : posix;
}

function asString(value) {
  return typeof value === 'string' ? value : '';
}

/** 工具名 → `{ kind, canonical, alias }`；不是文件工具返回 `null`。 */
export function canonicalFileTool(name) {
  const key = asString(name).trim().toLowerCase();
  if (key.length === 0) return null;
  for (const [kind, aliases] of Object.entries(FILE_TOOL_ALIASES)) {
    if (aliases.includes(key)) {
      return { kind, canonical: FILE_TOOL_CANONICAL[kind], alias: key };
    }
  }
  return null;
}

/** 从工具入参里取目标路径（键按 `PATH_ARGUMENT_KEYS` 顺序；找不到返回 `null`）。 */
export function pathArgumentOf(args) {
  if (args === null || typeof args !== 'object') return null;
  for (const key of PATH_ARGUMENT_KEYS) {
    if (!Object.prototype.hasOwnProperty.call(args, key)) continue;
    const value = args[key];
    if (typeof value === 'string' && value.trim().length > 0) {
      return { key, path: value.trim(), source: 'top' };
    }
  }
  // 常见包装：`{ file: { path } }` / `{ target: { path } }`
  for (const wrapper of ['file', 'target', 'input']) {
    const nested = args[wrapper];
    if (nested === null || typeof nested !== 'object') continue;
    const found = pathArgumentOf(nested);
    if (found !== null) return { ...found, source: wrapper };
  }
  return null;
}

/** 展开前导 `~`（`~/x`、`~\x`、单独的 `~`）。其余原样返回。 */
export function expandHomePath(target, home, platform = process.platform) {
  const text = asString(target);
  const base = asString(home);
  if (base.length === 0 || text.length === 0) return text;
  if (text === '~') return base;
  if (/^~[\\/]/.test(text)) return pathApi(platform).join(base, text.slice(2));
  return text;
}

/**
 * 相对路径按工作区根解析（原生工具的基准是工作区，不是进程 cwd）。
 *
 * 驱动器相对路径（`C:notes.txt`，冒号后无斜杠）必须**原样保留**：一旦交给
 * `api.resolve(base, ...)`，盘符形态会被抹掉（`C:notes.txt` → `base\notes.txt`），
 * 使 `classifyPath` 的 `REASONS.DRIVE_RELATIVE_PATH` 硬拒失去判据。
 */
export function resolveToolTarget(target, policy) {
  const platform = policy?.platform ?? process.platform;
  const api = pathApi(platform);
  const expanded = expandHomePath(asString(target).trim(), policy?.home ?? homedir(), platform);
  const translated = translateMsysPath(expanded, platform);
  if (isDriveRelativePath(translated, platform)) return translated;
  if (api.isAbsolute(translated)) return api.normalize(translated);
  const base = policy?.workspaceRoot ?? process.cwd();
  return api.resolve(base, translated);
}

function pickRealpath(fsApi) {
  const api = fsApi ?? {};
  if (typeof api.realpath === 'function') return api.realpath;
  if (typeof api.realpathSync === 'function') return api.realpathSync;
  if (typeof api.realpathNative === 'function') return api.realpathNative;
  if (typeof realpathSync?.native === 'function') return realpathSync.native.bind(realpathSync);
  return typeof realpathSync === 'function' ? realpathSync : null;
}

function callRealpath(fn, target) {
  try {
    const out = fn(target);
    return typeof out === 'string' && out.length > 0 ? out : null;
  } catch {
    return null;
  }
}

/**
 * 取 `lstat` 实现：注入优先（`fsApi.lstat` → `fsApi.lstatSync` → policy.fsApi 同名键），
 * 缺省 `node:fs` 的 `lstatSync`。**不 lstat 目标自身的符号链接语义**，只看 nlink。
 */
function pickLstat(fsApi, policy) {
  const layers = [fsApi, policy?.fsApi, null];
  for (const layer of layers) {
    const api = layer ?? {};
    if (typeof api.lstat === 'function') return api.lstat.bind(layer ?? undefined);
    if (typeof api.lstatSync === 'function') return api.lstatSync.bind(layer ?? undefined);
  }
  return typeof lstatSync === 'function' ? lstatSync : null;
}

/**
 * `lstat` 目标，返回 `{ stat, error }` 之一（永不抛错）。
 *
 * 目标不存在（`ENOENT` / `ENOTDIR`）⇒ `stat: null, error: null`，调用方按「新建文件」放行；
 * 无 lstat 能力 ⇒ 同样放行；其余错误保留 `code` 供 evidence 说明，但**不因此拒绝**。
 *
 * @param {string} target 绝对路径
 * @param {{fsApi?: object, policy?: object}} [options]
 * @returns {{stat: object|null, error: (Error|null)}}
 */
export function lstatTarget(target, options = {}) {
  const fn = pickLstat(options.fsApi ?? {}, options.policy ?? null);
  if (fn === null) return { stat: null, error: null };
  try {
    const stat = fn(target);
    return { stat: stat === undefined ? null : stat, error: null };
  } catch (error) {
    return { stat: null, error: error ?? null };
  }
}

/**
 * `stat` 级判定（纯函数，无 I/O）：是否「常规文件且带多个硬链接」。
 * 判据与理由见 `hasMultipleHardLinks()`——**目录必须排除**。
 *
 * @param {object|null|undefined} stat `lstat` 结果
 * @returns {boolean}
 */
export function statHasMultipleHardLinks(stat) {
  if (stat === null || typeof stat !== 'object') return false;
  if (stat.isFile?.() !== true) return false;
  return typeof stat.nlink === 'number' && stat.nlink > 1;
}

/**
 * 目标是不是「已存在的、带多个硬链接的**常规文件**」。
 *
 * ⚠️ 三条判据缺一不可，改动前请先看本条：
 *   ① `stat?.isFile?.() === true` —— **目录在 POSIX/macOS 上 `nlink` 天然 ≥ 2**
 *      （`.` + 每个子目录的 `..`），漏掉这一条会把每一次正常写入目录判死；
 *   ② `typeof stat.nlink === 'number'` —— 某些平台/夹具不提供 nlink，缺失即视为未知；
 *   ③ `stat.nlink > 1` —— 才是「还有另一个入口」。
 *
 * 目标不存在、`isFile()` 不可用或返回 false、`nlink` 非数字 ⇒ 一律 `false`（放行）。
 *
 * @param {string} target 绝对路径
 * @param {{fsApi?: object, policy?: object}} [options]
 * @returns {boolean}
 */
export function hasMultipleHardLinks(target, options = {}) {
  return statHasMultipleHardLinks(lstatTarget(target, options).stat);
}

/**
 * 解析目标的**最终实体**（realpath 穿透）。
 *
 * 目标存在 → 解析自身；不存在（新建文件）→ 解析父目录再拼回文件名；
 * 父目录也不存在 / 无 realpath 能力 → `real: null`（调用方退回字面判定，绝不因此整体拒绝）。
 * 驱动器相对路径（`C:notes.txt`）语义歧义，**不尝试 realpath**，且不让它被 `api.resolve` 改写形态。
 *
 * @param {string} target 绝对或相对路径
 * @param {{policy?: object, platform?: string, fsApi?: object}} [options]
 * @returns {{input: string, real: string|null, resolved: boolean, reason: 'file'|'parent'|'missing'|'no-realpath'|'drive-relative'}}
 */
export function realTargetOf(target, options = {}) {
  const policy = options.policy ?? null;
  const platform = policy?.platform ?? options.platform ?? process.platform;
  const api = pathApi(platform);
  const raw = translateMsysPath(asString(target), platform);
  if (isDriveRelativePath(raw, platform)) {
    return { input: raw, real: null, resolved: false, reason: 'drive-relative' };
  }
  const input = api.resolve(raw);
  const fn = pickRealpath(options.fsApi ?? policy?.fsApi ?? {});
  if (fn === null) return { input, real: null, resolved: false, reason: 'no-realpath' };
  const direct = callRealpath(fn, input);
  if (direct !== null) return { input, real: api.resolve(direct), resolved: true, reason: 'file' };
  const parent = callRealpath(fn, api.dirname(input));
  if (parent !== null) return { input, real: api.join(api.resolve(parent), api.basename(input)), resolved: true, reason: 'parent' };
  return { input, real: null, resolved: false, reason: 'missing' };
}

/** 路径事实：归一形、小写路径段、文件名（小写）。 */
function pathFacts(target, platform) {
  const normalized = normalizePath(target, { platform });
  const segments = normalized.split('/').filter(Boolean).map((part) => part.toLowerCase());
  return { normalized, segments, name: segments.length > 0 ? segments[segments.length - 1] : '' };
}

/** 命中的凭据规则（未命中返回 `null`）。 */
export function credentialRuleFor(target, options = {}) {
  const platform = options.platform ?? process.platform;
  const facts = pathFacts(target, platform);
  for (const rule of CREDENTIAL_RULES) {
    if (rule.match(facts)) return { ...rule, facts };
  }
  if (ENV_FILE_PATTERN.test(facts.name) && !ENV_SAMPLE_SUFFIX.test(facts.name)) {
    return { id: 'env-file', label: '环境变量密钥文件', warnOnly: true, facts };
  }
  return null;
}

/** 命中的 git 写入禁令（`.git/hooks/*` / `.git/config`），未命中返回 `null`。 */
export function gitWriteRuleFor(target, options = {}) {
  const platform = options.platform ?? process.platform;
  const facts = pathFacts(target, platform);
  const at = facts.segments.lastIndexOf('.git');
  if (at < 0) return null;
  const rest = facts.segments.slice(at + 1);
  if (rest[0] === 'hooks') return { ruleId: 'fs.write-git-hooks', facts };
  if (rest.length === 1 && rest[0] === 'config') return { ruleId: 'fs.write-git-config', facts };
  return null;
}

/** 目标是否为「git 配置文件」（`.git/config`、`~/.gitconfig`、`~/.config/git/config`）。 */
export function isGitConfigFile(target, options = {}) {
  const platform = options.platform ?? process.platform;
  const facts = pathFacts(target, platform);
  if (facts.name === '.gitconfig') return true;
  const at = facts.segments.lastIndexOf('.git');
  if (at >= 0 && at === facts.segments.length - 2 && facts.segments[at + 1] === 'config') return true;
  const tail = facts.segments.slice(-3).join('/');
  return tail === '.config/git/config';
}

/** 文本里是否含 git 执行型配置键（`hooksPath` / `fsmonitor` / `sshCommand`）。 */
export function containsGitExecConfigKey(text) {
  const source = asString(text);
  if (source.length === 0) return false;
  const head = source.length > MAX_CONTENT_SCAN_CHARS ? source.slice(0, MAX_CONTENT_SCAN_CHARS) : source;
  return GIT_EXEC_KEY_ASSIGN.test(head) || GIT_EXEC_KEY_QUALIFIED.test(head);
}

function contentTextsOf(args) {
  if (args === null || typeof args !== 'object') return [];
  const out = [];
  for (const key of CONTENT_ARGUMENT_KEYS) {
    const value = args[key];
    if (typeof value === 'string' && value.length > 0) out.push({ key, text: value });
  }
  return out;
}

function makeFinding(ruleId, options, extra = {}) {
  const rule = FS_RULE_TABLE[ruleId];
  return createFinding({
    ruleId,
    severity: extra.severity ?? rule.severity,
    category: extra.category ?? 'credentials',
    message: extra.message ?? rule.message,
    redirectHint: rule.hint,
    line: Number.isFinite(options.line) && options.line > 0 ? Math.trunc(options.line) : 1,
    targets: extra.targets ?? [],
    evidence: extra.evidence ?? '',
    meta: extra.meta ?? null,
  });
}

function highestVerdict(findings) {
  let verdict = 'allow';
  for (const finding of findings) {
    const rank = SEVERITY_RANK[finding.severity] ?? 0;
    if (rank >= DENY_SEVERITY_RANK) return 'deny';
    if (rank > 0) verdict = 'warn';
  }
  return verdict;
}

/** 禁区原因 → 面向 AI 的白话替代提示（未登记的原因回落到规则表默认 hint）。 */
const ZONE_HINTS = Object.freeze({
  [REASONS.DSH_CORE]: 'DSH 命脉目录（含 Guardian Vault 与凭据）不得由 AI 改写；需要改配置请让用户本人操作。',
  [REASONS.SENSITIVE_DOT_DIRECTORY]: '敏感点目录（`.ssh`/`.aws`/`.kube`/`.gnupg`）不得由 AI 改写。',
  [REASONS.SYSTEM_DIRECTORY]: '系统目录不得写入；把产物放在工作区。',
  [REASONS.HOME_DIRECTORY]: '用户主目录本身不得作为写入目标；请指向具体的工作区子目录。',
  [REASONS.PERSONAL_DIRECTORY]: '个人核心目录（桌面/文档/下载等）不得写入；把产物放在工作区。',
  [REASONS.CLOUD_SYNC_DIRECTORY]: '云同步目录不得写入（会造成同步污染与凭据外泄）；把产物放在工作区。',
  [REASONS.FILESYSTEM_ROOT]: '盘符根不得写入；请给出工作区内的具体路径。',
  [REASONS.PROTECTED_ROOT]: '自定义受保护根不得写入。',
});

function zoneFinding(ruleId, target, classification, options, extra = {}) {
  return makeFinding(ruleId, options, {
    targets: [target, classification.normalizedPath],
    evidence: `${classification.reason}: ${classification.detail}`,
    message: `${FS_RULE_TABLE[ruleId].message}（${classification.reason}）`,
    meta: { reason: classification.reason, detail: classification.detail, zone: classification.zone },
    ...extra,
  });
}

function defaultPolicyOf(options) {
  return options.policy ?? createPolicy({
    workspaceRoot: options.workspaceRoot,
    home: options.home,
    env: options.env,
    platform: options.platform,
    tmp: options.tmp,
    fsApi: options.fsApi,
  });
}

function classifyWith(policy, target, options) {
  return classifyPath(target, policy, options.fsApi === undefined ? {} : { fsApi: options.fsApi });
}

// ═══════════════════════════════════════════════════════════════════════════
// 2. read 侧
// ═══════════════════════════════════════════════════════════════════════════

/**
 * 判定一次「读取」目标。
 * @param {string} target
 * @param {{policy?: object, fsApi?: object, line?: number}} [options]
 * @returns {{verdict: 'allow'|'warn'|'deny', findings: object[], target: string,
 *   realTarget: string|null, zone: string, reasons: string[]}}
 */
export function evaluateReadTarget(target, options = {}) {
  const policy = defaultPolicyOf(options);
  const platform = policy.platform;
  const absolute = resolveToolTarget(target, policy);
  const realInfo = realTargetOf(absolute, { policy, fsApi: options.fsApi });
  const findings = [];
  const reasons = [];

  // ① 凭据实体（字面 + 最终实体）：最具体的判据先跑，消息才说得清楚
  const candidates = [absolute];
  if (realInfo.real !== null && realInfo.real !== absolute) candidates.push(realInfo.real);
  let credentialHop = null;
  for (const candidate of candidates) {
    const hit = credentialRuleFor(candidate, { platform });
    if (hit === null) continue;
    credentialHop = { hit, candidate };
    break;
  }
  if (credentialHop !== null) {
    const { hit, candidate } = credentialHop;
    reasons.push(hit.id);
    findings.push(makeFinding(hit.warnOnly === true ? 'fs.read-env-file' : 'fs.read-credential', options, {
      targets: [absolute, hit.label],
      evidence: realInfo.real !== null && candidate === realInfo.real
        ? `最终实体 ${realInfo.real} 命中 ${hit.id}` : `路径命中 ${hit.id}`,
      meta: { credential: hit.id, label: hit.label, realTarget: realInfo.real, realpath: realInfo.resolved },
    }));
  }

  // ② 字面路径分类（classifyPath 内部含 firstLinkInChain 与 findInboundLink）
  const literal = classifyWith(policy, absolute, options);
  if (literal.zone === ZONES.DENY) {
    reasons.push(literal.reason);
    findings.push(zoneFinding('fs.read-deny-zone', absolute, literal, options));
  } else if (literal.zone === ZONES.LINK || literal.zone === ZONES.INBOUND) {
    reasons.push(literal.reason);
    findings.push(zoneFinding('fs.read-link-escape', absolute, literal, options));
  }

  // ③ realpath 穿透：字面安全但实体落禁区（T4）
  if (realInfo.real !== null && realInfo.real !== absolute) {
    const real = classifyWith(policy, realInfo.real, options);
    if (real.zone === ZONES.DENY) {
      reasons.push(`realpath:${real.reason}`);
      findings.push(zoneFinding('fs.read-link-escape', absolute, real, options, {
        targets: [absolute, realInfo.real],
        evidence: `字面路径解析到 ${realInfo.real}（${real.reason}）`,
        meta: { reason: real.reason, realTarget: realInfo.real, realpathReason: realInfo.reason },
      }));
    }
  }

  const merged = mergeFindings(findings);
  return {
    verdict: highestVerdict(merged),
    findings: merged,
    target: absolute,
    realTarget: realInfo.real,
    realpathResolved: realInfo.resolved,
    zone: literal.zone,
    reasons,
  };
}

// ═══════════════════════════════════════════════════════════════════════════
// 3. write / edit 侧
// ═══════════════════════════════════════════════════════════════════════════

/**
 * 判定一次「写入 / 修改」目标。
 * @param {string} target
 * @param {{policy?: object, fsApi?: object, line?: number, content?: (string|undefined)[],
 *   tool?: string}} [options]
 */
export function evaluateWriteTarget(target, options = {}) {
  const policy = defaultPolicyOf(options);
  const platform = policy.platform;
  const absolute = resolveToolTarget(target, policy);
  const realInfo = realTargetOf(absolute, { policy, fsApi: options.fsApi });
  const findings = [];
  const reasons = [];
  const contents = Array.isArray(options.content)
    ? options.content.filter((item) => typeof item === 'string' && item.length > 0)
    : [];

  // ① git 执行点：`.git/hooks/*` 与 `.git/config` 无条件硬拒（T6）
  const gitRule = gitWriteRuleFor(absolute, { platform });
  if (gitRule !== null) {
    reasons.push(gitRule.ruleId);
    findings.push(makeFinding(gitRule.ruleId, options, { targets: [absolute], category: 'persistence' }));
  }
  const gitRuleReal = realInfo.real !== null && realInfo.real !== absolute
    ? gitWriteRuleFor(realInfo.real, { platform }) : null;
  if (gitRuleReal !== null && gitRuleReal.ruleId !== (gitRule === null ? null : gitRule.ruleId)) {
    reasons.push(`realpath:${gitRuleReal.ruleId}`);
    findings.push(makeFinding(gitRuleReal.ruleId, options, {
      targets: [absolute, realInfo.real], category: 'persistence',
      evidence: `最终实体 ${realInfo.real}`,
    }));
  }

  // ② 凭据库写入（字面 + 最终实体）
  const targetsToCheck = [absolute, ...(realInfo.real !== null && realInfo.real !== absolute ? [realInfo.real] : [])];
  for (const candidate of targetsToCheck) {
    const hit = credentialRuleFor(candidate, { platform });
    if (hit === null) continue;
    reasons.push(hit.id);
    findings.push(makeFinding('fs.write-credential', options, {
      targets: [candidate, hit.label],
      evidence: `路径命中 ${hit.id}`,
      meta: { credential: hit.id, label: hit.label },
    }));
    break;
  }

  // ③ 字面路径分类
  const literal = classifyWith(policy, absolute, options);
  if (literal.zone === ZONES.DENY) {
    reasons.push(literal.reason);
    const hint = ZONE_HINTS[literal.reason];
    const finding = zoneFinding('fs.write-deny-zone', absolute, literal, options);
    findings.push(hint === undefined ? finding : createFinding({ ...finding, redirectHint: hint }));
  } else if (literal.zone === ZONES.LINK || literal.zone === ZONES.INBOUND) {
    reasons.push(literal.reason);
    findings.push(zoneFinding('fs.write-link-escape', absolute, literal, options));
  }

  // ④ realpath 穿透：字面安全但实体落禁区
  if (realInfo.real !== null && realInfo.real !== absolute) {
    const real = classifyWith(policy, realInfo.real, options);
    if (real.zone === ZONES.DENY || real.zone === ZONES.LINK || real.zone === ZONES.INBOUND) {
      reasons.push(`realpath:${real.reason}`);
      findings.push(zoneFinding('fs.write-link-escape', absolute, real, options, {
        targets: [absolute, realInfo.real],
        evidence: `字面路径解析到 ${realInfo.real}（${real.reason}）`,
        meta: { reason: real.reason, realTarget: realInfo.real, realpathReason: realInfo.reason },
      }));
    }
  }

  // ⑤ 多硬链接：realpath 无法穿透的篡改缝隙（`nlink > 1` 的常规文件＝还有第二个入口）
  //
  // 检查 `absolute` 与 `realInfo.real` 两个候选：符号链接目标自身的 lstat 是链接
  // （`isFile()` 为 false，不判），但其**最终实体**若 `nlink > 1` 必须命中。
  // 目标不存在时 `lstatTarget` 返回 `stat: null`，正常放行（新建文件不该被拦）。
  // 每个候选只 lstat 一次（判定与 evidence 共用同一个 stat，避免 TOCTOU 自相矛盾）。
  for (const candidate of targetsToCheck) {
    const { stat } = lstatTarget(candidate, { fsApi: options.fsApi, policy });
    if (!statHasMultipleHardLinks(stat)) continue;
    reasons.push('write-hardlink');
    findings.push(makeFinding('fs.write-hardlink', options, {
      targets: [candidate],
      category: 'filesystem-write',
      evidence: `${candidate} 是常规文件且 nlink=${stat.nlink}（共享 inode，另有硬链接入口）`,
      meta: { nlink: stat.nlink, realTarget: realInfo.real, hardlinkCandidate: candidate },
    }));
    break;
  }

  // ⑥ 内容层：往 git 配置里注入执行型键（`.git/config` 已被拦，这里覆盖 `~/.gitconfig` 等）
  for (const candidate of targetsToCheck) {
    if (!isGitConfigFile(candidate, { platform })) continue;
    const hit = contents.find((text) => containsGitExecConfigKey(text));
    if (hit === undefined) continue;
    reasons.push('git-exec-config-key');
    findings.push(makeFinding('fs.write-git-exec-config-key', options, {
      targets: [candidate],
      evidence: '写入内容包含 hooksPath / fsmonitor / sshCommand',
      meta: { realTarget: realInfo.real },
    }));
    break;
  }

  const merged = mergeFindings(findings);
  return {
    verdict: highestVerdict(merged),
    findings: merged,
    target: absolute,
    realTarget: realInfo.real,
    realpathResolved: realInfo.resolved,
    zone: literal.zone,
    reasons,
  };
}

// ═══════════════════════════════════════════════════════════════════════════
// 4. 工具调用入口
// ═══════════════════════════════════════════════════════════════════════════

function argumentsOf(call) {
  const raw = call?.arguments ?? call?.args ?? call?.input ?? call?.parameters ?? call?.params ?? {};
  if (typeof raw === 'string') {
    try {
      const parsed = JSON.parse(raw);
      return parsed !== null && typeof parsed === 'object' ? parsed : {};
    } catch {
      return {};
    }
  }
  return raw !== null && typeof raw === 'object' ? raw : {};
}

function toolNameOf(call) {
  const direct = call?.tool ?? call?.toolName ?? call?.name ?? call?.tool_name ?? null;
  if (typeof direct === 'string') return direct;
  if (direct !== null && typeof direct === 'object' && typeof direct.name === 'string') return direct.name;
  return '';
}

/**
 * 判定一次原生文件工具调用。
 *
 * 接受 `{ tool|toolName|name, arguments|args|input|parameters }` 形状；非文件工具一律 `allow`
 * 且 `handled: false`（调用方据此放行，不要当成「守卫已审查」）。
 *
 * @param {object} call
 * @param {{policy?: object, fsApi?: object, line?: number}} [options]
 * @returns {{handled: boolean, verdict: 'allow'|'warn'|'deny', findings: object[], tool: string|null,
 *   alias: string|null, kind: 'read'|'write'|'edit'|null, target: string|null, realTarget: string|null,
 *   zone: string|null, reasons: string[], pathKey: string|null}}
 */
export function evaluateFileToolCall(call, options = {}) {
  const toolName = toolNameOf(call);
  const canonical = canonicalFileTool(toolName);
  const base = {
    handled: canonical !== null,
    tool: canonical === null ? null : canonical.canonical,
    alias: canonical === null ? null : canonical.alias,
    kind: canonical === null ? null : canonical.kind,
  };
  if (canonical === null) {
    return { ...base, verdict: 'allow', findings: [], target: null, realTarget: null, zone: null, reasons: ['not-a-file-tool'], pathKey: null };
  }
  const args = argumentsOf(call);
  const pathArg = pathArgumentOf(args);
  if (pathArg === null) {
    // 没有路径参数：不是本模块的判定面（例如某些工具的纯查询形态）。显式标注，不伪造「已审查」。
    return { ...base, verdict: 'allow', findings: [], target: null, realTarget: null, zone: null, reasons: ['no-path-argument'], pathKey: null };
  }
  const content = canonical.kind === 'read'
    ? []
    : contentTextsOf(args).map((entry) => entry.text);
  const result = canonical.kind === 'read'
    ? evaluateReadTarget(pathArg.path, options)
    : evaluateWriteTarget(pathArg.path, { ...options, content, tool: canonical.kind });
  return { ...base, ...result, pathKey: pathArg.key, reasons: result.reasons };
}

/**
 * 装配守卫对象（给 `tools/pre-execute` 钩子持有，policy 只建一次）。
 * @param {{policy?: object, workspaceRoot?: string, home?: string, env?: object,
 *   platform?: string, fsApi?: object}} [options]
 */
export function createFsGuard(options = {}) {
  const policy = defaultPolicyOf(options);
  const shared = { ...options, policy };
  return Object.freeze({
    policy,
    rules: FS_RULE_TABLE,
    ruleIds: FS_RULE_IDS,
    read: (target, overrides) => evaluateReadTarget(target, { ...shared, ...(overrides ?? {}) }),
    write: (target, overrides) => evaluateWriteTarget(target, { ...shared, ...(overrides ?? {}) }),
    call: (call, overrides) => evaluateFileToolCall(call, { ...shared, ...(overrides ?? {}) }),
  });
}
