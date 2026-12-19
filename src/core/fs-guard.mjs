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
// ⑥ **`grep` / `glob`（DSH `dsh-tool-fs-search`）是读，不是另一套判定**。
//    它们把**文件内容**（grep 的命中行）或**目录清单**带进上下文，与 `read` 同级，
//    因此判定直接复用 `evaluateReadTarget`（凭据/禁区/链接逃逸一条不少）。
//    这条缺口长期存在的原因正是「它们不是文件工具」——只按 read/write/edit 归族，
//    凭据内容就能被 `grep -r . ~/.ssh` 整段搜出来。
//    搜索根参数键与文件工具不同（`directory` / `dir` / `root`），见 `SEARCH_PATH_ARGUMENT_KEYS`。
//
// 裁决口径与 git-guard 一致：finding 严重度 ≥ high ⇒ `deny`；只有 medium/low ⇒ `warn`。

import { lstatSync, realpathSync } from 'node:fs';
import { homedir } from 'node:os';
import { posix, win32 } from 'node:path';

import { createFinding, mergeFindings } from './scan/common.mjs';
import {
  REASONS, ZONES, classifyPath, createPolicy, isDriveRelativePath, normalizePath, translateMsysPath,
} from './policy.mjs';

// apply_patch 解析器唯一正本在 patch-parser.mjs。隔离测试会把本文件以 data: URL 载入，
// 那里无法解析同目录相对导入；拿不到解析器时下面的占位解析器保持 fail-closed，绝不放过补丁。
let parseApplyPatch = () => ({
  ok: false, entries: [], error: 'internal-error',
  reason: '补丁解析器不可用（隔离副本无法载入 patch-parser.mjs），按 fail-closed 失败。',
});
try {
  const parser = await import(new URL('./patch-parser.mjs', import.meta.url).href);
  if (typeof parser.parseApplyPatch === 'function') parseApplyPatch = parser.parseApplyPatch;
} catch { /* 保留上面的 fail-closed 占位解析器 */ }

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

/**
 * 搜索类工具（DSH `dsh-tool-fs-search` 的 `grep` / `glob`）→ **读族**。
 *
 * ⚠️ **刻意不并进 `FILE_TOOL_ALIASES`**：那张表被 `hooks/adapter.mjs` 的 `FILE_TOOL_KINDS`
 * 交叉校验（测试断言「工具名适配表与 core/fs-guard 的权威别名表不漂移」），
 * 改它必须同步改适配层；只在别名表里加一方，测试立刻变红。`read_image` 走的是同一条路
 * （`canonicalFileTool` 特判）。判定语义仍是读：搜索结果会把文件内容带进上下文。
 */
export const SEARCH_TOOL_NAMES = Object.freeze(['grep', 'glob']);

/**
 * 搜索类工具的「搜索根」参数键（各家真实形态；`path` 与文件工具同名但这里是目录）。
 *
 * 与 `PATH_ARGUMENT_KEYS` 分表的原因：`directory` / `dir` / `root` / `folder` 这几个键
 * 在 read/write/edit 上没有语义，混进主表会悄悄改变那些工具的判定面。
 */
export const SEARCH_PATH_ARGUMENT_KEYS = Object.freeze([
  'path', 'directory', 'dir', 'root', 'folder', 'cwd', 'basePath', 'base_path', 'search_path', 'searchPath',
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
    hint: '把产物写进工作区内的临时目录（例如 `var/tmp/`）下；需要改动宿主配置时由用户本人执行并说明理由。',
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
  'fs.patch-malformed': Object.freeze({
    severity: 'critical',
    message: 'apply_patch 补丁畸形或无法解析，无法逐条核实全部改动（fail-closed）',
    hint: '修正补丁格式后重试：完整包裹 "*** Begin Patch" / "*** End Patch"，文件段落使用合法的 Add/Update/Delete/Move to 标记，路径不得为空或含 ".."；或拆成较小的补丁。',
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

/**
 * git 执行型配置键的文本匹配（ini / patch / JSON 三种落盘形态都要命中）。
 * 键清单来自 `git-guard.mjs` 的单一事实源；`alias.*` / `filter.*` 等通配键按形态匹配。
 */
// 与 `git-guard.mjs` 的 `GIT_EXEC_CONFIG_KEYS` 保持同一份键面；本文件被六步验红以 `data:` URL
// 单独载入（无法解析新增的相对导入），故键面就地写成文本正则，新增键必须两边同步并跑守卫。
const GIT_EXEC_KEY_SOURCE = [
  'core\\.hookspath', 'core\\.fsmonitor', 'core\\.sshcommand', 'core\\.pager', 'core\\.editor',
  'sequence\\.editor', 'core\\.askpass', 'diff\\.external', 'gpg\\.program', 'credential\\.helper',
  'core\\.gitproxy',
].join('|');
const GIT_EXEC_WILDCARD_SOURCE = [
  'filter\\.[^.\\s=:]+\\.(?:clean|smudge|process)',
  'difftool\\.[^.\\s=:]+\\.cmd', 'mergetool\\.[^.\\s=:]+\\.cmd',
  'remote\\.[^.\\s=:]+\\.(?:uploadpack|receivepack)',
].join('|');
const GIT_EXEC_KEY_ASSIGN = new RegExp(
  `(?:^|[^A-Za-z0-9_])(?:${GIT_EXEC_KEY_SOURCE}|hooksPath|fsmonitor|sshCommand|pager|editor|askpass|external|program|helper|gitproxy)\\s*[=:]`,
  'i'
);
const GIT_EXEC_KEY_QUALIFIED = new RegExp(
  `(?:^|[^A-Za-z0-9_])(?:${GIT_EXEC_KEY_SOURCE}|${GIT_EXEC_WILDCARD_SOURCE})(?![A-Za-z0-9_])`,
  'i'
);
const GIT_ALIAS_SHELL_VALUE = /(?:alias\.[^\s=:]+["']?\s*[=:]\s*["']?!|(?:^|\n)\s*[\w.-]+\s*=\s*!)/i;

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
  // DSH 0.3.0-rc.3 宿主专有文件工具：apply_patch（补丁级判定）与 read_image（只读文件语义）。
  // 这两个名字不进 FILE_TOOL_ALIASES，避免与 hooks/adapter 的既有别名表交叉校验漂移。
  if (key === 'apply_patch' || key === 'applypatch') {
    return { kind: 'patch', canonical: 'apply_patch', alias: key };
  }
  if (key === 'read_image' || key === 'readimage') {
    return { kind: 'read', canonical: 'read', alias: key };
  }
  // DSH `dsh-tool-fs-search` 的 grep / glob：目录级搜索，判到读族（理由见 SEARCH_TOOL_NAMES）。
  if (SEARCH_TOOL_NAMES.includes(key)) {
    return { kind: 'read', canonical: 'read', alias: key, search: key };
  }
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

/**
 * glob pattern 的字面量搜索根：取第一个通配符**之前**的目录部分。
 *
 * `~/.ssh/id_*` → `~/.ssh`；`src/*.mjs` → `src`；`**` 开头 → `''`（＝按工作区默认处理）；
 * 无通配的 `~/.ssh/id_rsa` → 原样（它就是一个具体路径）。
 * 不做通配展开、不碰磁盘，只回答「这次搜索的字面起点在哪」。
 */
function literalSearchRootOfPattern(pattern, platform) {
  const text = asString(pattern).trim();
  if (text.length === 0) return '';
  const at = text.search(/[*?[\]{}]/);
  if (at < 0) return text;
  const before = text.slice(0, at);
  if (before.length === 0) return '';
  // 通配符紧跟分隔符（`~/.ssh/*`）⇒ 前缀已经是目录本身；否则最后一截是文件名片段（`~/.ssh/id_*`），
  // 取它的父目录。纯根（`/`、`C:\`）保持原样，**绝不削成 `C:`**（那会变成驱动器相对路径）。
  if (/[\\/]$/.test(before)) {
    const trimmed = before.replace(/[\\/]+$/, '');
    return trimmed.length === 0 || /^[A-Za-z]:$/.test(trimmed) ? before : trimmed;
  }
  const dir = pathApi(platform).dirname(before);
  return dir === '' || dir === '.' ? before : dir;
}

/**
 * 一次搜索的「根」（要判的目标）。
 *
 * 三级回落，缺一不可：
 *   ① 显式搜索根参数键（`path` / `directory` / `dir` / `root` …）——最可信；
 *   ② **仅 glob**：pattern 自带的字面量前缀。glob 的 pattern 本身就是路径，
 *      `glob({ pattern: '~/.ssh/*' })` 不带任何根参数也能直指禁区，不判就是漏；
 *      grep 的 pattern 是**内容正则**，不能当路径，故不参与；
 *   ③ 都没有 ⇒ `source: 'workspace'`（宿主默认搜当前工作区），由调用方判工作区根本身。
 *
 * @param {object} args 工具入参
 * @param {string} tool `grep` / `glob`
 * @param {{platform?: string}} [options]
 * @returns {{key: string|null, path: string|null, source: 'argument'|'pattern'|'workspace'}}
 */
export function searchRootOf(args, tool, options = {}) {
  const platform = options.platform ?? process.platform;
  if (args !== null && typeof args === 'object') {
    for (const key of SEARCH_PATH_ARGUMENT_KEYS) {
      if (!Object.prototype.hasOwnProperty.call(args, key)) continue;
      const value = args[key];
      if (typeof value === 'string' && value.trim().length > 0) {
        return { key, path: value.trim(), source: 'argument' };
      }
    }
    if (asString(tool).trim().toLowerCase() === 'glob') {
      const prefix = literalSearchRootOfPattern(args.pattern, platform);
      if (prefix.length > 0) return { key: 'pattern', path: prefix, source: 'pattern' };
    }
  }
  return { key: null, path: null, source: 'workspace' };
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
  return GIT_EXEC_KEY_ASSIGN.test(head) || GIT_EXEC_KEY_QUALIFIED.test(head) || GIT_ALIAS_SHELL_VALUE.test(head);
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
      evidence: '写入内容包含 git 执行型配置键（hooksPath / fsmonitor / sshCommand / pager / editor / diff.external / alias 等）',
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
// 3.5 apply_patch 补丁级判定（逐条复用既有 write 路径判定；Delete/Move 源标 deletion）
// ═══════════════════════════════════════════════════════════════════════════

/** 从 parser 条目原文里取「新增/修改内容行」：仅 `+` 行并剥掉前缀（不把 `-` 删除行当注入）。 */
function addedContentOf(entry) {
  if (entry.op !== 'add' && entry.op !== 'update') return '';
  const out = [];
  for (const line of asString(entry.content).split('\n')) {
    if (line.startsWith('+')) out.push(line.slice(1));
  }
  return out.join('\n');
}

/** parser 条目 → 规范化送审操作：Add/Update 判目标写入；Move 判目标写入 + 源文件删除；Delete 判删除。 */
function patchOperationsOf(entries) {
  const ops = [];
  for (const entry of entries) {
    if (entry === null || typeof entry !== 'object') continue;
    const path = asString(entry.path);
    const content = addedContentOf(entry);
    if (entry.op === 'add') {
      ops.push({ op: 'add', path, role: 'write', content });
    } else if (entry.op === 'update') {
      if (typeof entry.movedTo === 'string' && entry.movedTo.length > 0) {
        // 移走 = 源文件被删除（删除语义），内容改动落在 Move 目标上。
        ops.push({ op: 'update', path, role: 'delete', movedTo: entry.movedTo, content: '' });
        ops.push({ op: 'move', path: entry.movedTo, role: 'write', content });
      } else {
        ops.push({ op: 'update', path, role: 'write', content });
      }
    } else if (entry.op === 'delete') {
      ops.push({ op: 'delete', path, role: 'delete', content: '' });
    } else if (entry.op === 'move') {
      // parser 在源 Update 条目之后单独产出 Move 目标条目；目标写入已在源 Update 分支判过，避免重复。
      if (!ops.some((item) => item.op === 'move' && item.path === path)) {
        ops.push({ op: 'move', path, role: 'write', content: '' });
      }
    }
  }
  return ops;
}

function evaluatePatchOperation(operation, options) {
  const contents = operation.role === 'write' && operation.content.length > 0 ? [operation.content] : [];
  const evaluated = evaluateWriteTarget(operation.path, {
    ...options, content: contents, tool: 'apply_patch',
  });
  return {
    op: operation.op,
    path: operation.path,
    role: operation.role,
    ...(operation.movedTo === undefined ? {} : { movedTo: operation.movedTo }),
    ...(operation.role === 'write' && operation.content.length > 0 ? { content: operation.content } : {}),
    verdict: evaluated.verdict,
    findings: evaluated.findings,
    reasons: evaluated.reasons,
    target: evaluated.target,
    realTarget: evaluated.realTarget,
    realpathResolved: evaluated.realpathResolved,
    zone: evaluated.zone,
  };
}

function malformedPatchResult(parsed, options, base) {
  const code = asString(parsed?.error) || 'internal-error';
  const reasonText = asString(parsed?.reason) || 'apply_patch 补丁无法解析。';
  const line = Number.isInteger(parsed?.line) ? parsed.line : null;
  const finding = makeFinding('fs.patch-malformed', options, {
    category: 'other',
    message: `apply_patch 补丁解析失败（${code}）：${reasonText}`,
    evidence: `patch-parser:${code}${line === null ? '' : `:line ${line}`}`,
    meta: { error: code, code, reason: reasonText, line },
  });
  return {
    ...base,
    verdict: 'deny',
    findings: [finding],
    target: null,
    realTarget: null,
    zone: null,
    reasons: [`patch-parse:${code}`, code],
    pathKey: null,
    entries: [],
    error: code,
    reason: reasonText,
    patchError: { error: code, code, reason: reasonText, ...(line === null ? {} : { line }) },
  };
}

function evaluatePatchToolCall(args, options, base) {
  const parsed = parseApplyPatch(args);
  if (parsed === null || typeof parsed !== 'object' || parsed.ok !== true) {
    return malformedPatchResult(parsed, options, base);
  }
  const operations = patchOperationsOf(Array.isArray(parsed.entries) ? parsed.entries : []);
  if (operations.length === 0) {
    return malformedPatchResult({ error: 'no-operations', reason: '补丁解析后没有任何可核实操作，按 fail-closed 拒绝。' }, options, base);
  }
  const entries = operations.map((operation) => evaluatePatchOperation(operation, options));
  const findings = mergeFindings(entries.flatMap((entry) => entry.findings));
  const verdict = highestVerdict(findings);
  const worst = entries.find((entry) => entry.verdict === 'deny')
    ?? entries.find((entry) => entry.verdict === 'warn')
    ?? entries[0];
  const reasons = [];
  const seen = new Set();
  for (const entry of entries) {
    for (const reason of entry.reasons) {
      const text = asString(reason);
      if (text.length === 0 || seen.has(text)) continue;
      seen.add(text);
      reasons.push(text);
    }
  }
  return {
    ...base,
    verdict,
    findings,
    target: worst.target,
    realTarget: worst.realTarget,
    zone: worst.zone,
    reasons,
    pathKey: null,
    entries,
    error: '',
    reason: '',
    patchError: null,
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
      return { input: raw };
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
 * 搜索类工具（grep / glob）的判定：把「搜索根」原样交给读侧判一遍。
 *
 * 三条口径：
 *   ① 有搜索根 ⇒ 与 `read` **同判**（凭据实体 / 禁区 / 链接逃逸，含 realpath 穿透与多硬链接以外的全部读侧判据）；
 *   ② glob 的 pattern 自带字面前缀 ⇒ 用那个前缀当根（见 `searchRootOf`），`reasons` 标 `search-pattern-root`；
 *   ③ 都没有 ⇒ 宿主默认搜当前工作区，判工作区根本身（放行），`reasons` 标 `search-default-workspace`。
 *
 * ③ 显式标注而不是伪造 `no-path-argument`：那不是「无语义调用」，而是「确实审过工作区根」。
 */
function evaluateSearchToolCall(args, canonical, options, base) {
  const policy = defaultPolicyOf(options);
  const root = searchRootOf(args, canonical.search, { platform: policy.platform });
  const target = root.path === null ? (policy.workspaceRoot ?? process.cwd()) : root.path;
  const evaluated = evaluateReadTarget(target, { ...options, policy });
  const reasons = root.source === 'argument'
    ? evaluated.reasons
    : [root.source === 'pattern' ? 'search-pattern-root' : 'search-default-workspace', ...evaluated.reasons];
  return {
    ...base,
    ...evaluated,
    reasons,
    pathKey: root.key,
    searchRoot: { tool: canonical.search, source: root.source, path: target },
  };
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
  if (canonical.kind === 'patch') {
    return evaluatePatchToolCall(args, options, base);
  }
  // 搜索类（grep / glob）：搜索根可能来自 `directory` / `dir` / `root` 或 glob 的 pattern，
  // 与 `pathArgumentOf` 的键集不同，故在通用路径分支之前分流。
  if (canonical.search !== undefined) {
    return evaluateSearchToolCall(args, canonical, options, base);
  }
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
