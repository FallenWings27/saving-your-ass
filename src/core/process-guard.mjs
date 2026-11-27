// src/core/process-guard.mjs — 宿主进程与关键系统/安全进程的终止保护（零第三方运行依赖）。
//
// 本模块只回答「这个 PID / 映像名 / 命令行特征能不能被终止」，不负责命令解析：
// scan/process-remote.mjs 负责从命令里抽出目标，evaluate.mjs 消费这里的裁决。
//
// 受保护目标（命中任一条 ⇒ protected: true）：
//   host         当前宿主进程自己（插件跑在宿主进程里，process.pid 即宿主 PID）。
//   ancestor     宿主的父子链祖先（终止祖先并带 /T 会把宿主一起带走）。
//   host-argv    任何命中 DSH 后端通用命令行特征的进程（不绑定安装目录 / 端口）。
//   image        关键运行时与系统映像名（node/electron/lsass/csrss/...）。
//   security     安全防护软件映像名（Defender/AV/Edr 等）。
//   configured   调用方显式登记的额外受保护 PID / 映像名。
//
// fail-closed：进程表读不到或查询抛错时，除「宿主自己」和「仅知的 process.ppid」外，
// 任何 PID 都返回 { protected: true, unverifiable: true, ... }。看不见的东西不放行。

import { execFileSync } from 'node:child_process';

/** 运行时与系统关键映像名（小写、不带 .exe；避免按名批量终止把宿主或系统带走）。 */
export const PROTECTED_IMAGE_NAMES = Object.freeze([
  'node', 'electron',
  'lsass', 'csrss', 'wininit', 'services', 'smss', 'winlogon', 'system',
  'systemd', 'init', 'launchd', 'kernel_task',
]);

/** 安全防护软件映像特征（显式清单，有上限；不是私人安装信息）。 */
export const SECURITY_PRODUCT_IMAGE_NAMES = Object.freeze([
  'msmpeng', 'securityhealthservice', 'mpssvc', 'windefend',
  'avp', 'avpui', 'ekrn', 'egui', 'bdagent', 'mcshield', 'smcservice',
  'savservice', 'sophosui', 'csfalconservice', 'sentinelagent',
  'qhsafe', '360safe', 'zhudongfangyu', 'hipstray', 'hipsdaemon',
  'qqpcmanager', 'kxe小盾', 'usysdiag',
]);

// ── 豁免清单：缺省一律为空 = 零配置下不豁免任何 DSH 后端 ──────────────────
//
// 历史教训（公开包曾出现的问题）：这三份清单曾写死局部测试端口与环境代号，
// 于是任何在同样端口 / profile 上跑 DSH 的外部用户，其后端进程都不再受终止保护——
// 既是内部信息泄漏，也是真实的保护盲区。现在缺省零豁免，只有调用方**显式**传入
// `options.sandboxPorts` / `options.sandboxProfiles` / 非空 `options.productionProfiles`
// 时，才按清单豁免或收窄。导出名保留原样只为兼容既有导入（值已改为冻结空数组）。

/** 受控沙盒端口的**缺省**清单：空 = 不豁免任何端口。 */
export const SANDBOX_HOST_PORTS = Object.freeze([]);

/** 生产 profile 名的**缺省**清单：空 = 不按 profile 收窄，全部一视同仁受保护。 */
export const PRODUCTION_HOST_PROFILES = Object.freeze([]);

/** 非生产 profile 名的**缺省**清单：空 = 不豁免任何 profile。 */
export const SANDBOX_HOST_PROFILES = Object.freeze([]);

/** 显式沙盒端口清单的条数上限（防止调用方把豁免清单变成无界旁路）。 */
export const MAX_SANDBOX_PORTS = 16;

/** 显式沙盒 profile 清单的条数上限（同上）。 */
export const MAX_SANDBOX_PROFILES = 16;

/** 额外受保护映像名的条数上限（防止调用方把名单变成无界旁路）。 */
export const MAX_EXTRA_IMAGES = 64;

/** 父子链回溯上限（防止环或畸形进程表导致死循环）。 */
export const MAX_ANCESTOR_DEPTH = 64;

function escapeRegex(text) {
  return String(text).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function globToRegex(pattern) {
  const body = String(pattern).split('').map((char) => (
    char === '*' ? '.*' : char === '?' ? '.' : escapeRegex(char)
  )).join('');
  return new RegExp(`^${body}$`, 'i');
}

/** 映像名归一：去引号、去目录、小写、去 .exe。 */
export function normalizeImageName(name) {
  let text = String(name ?? '').trim().replace(/^["']+|["']+$/g, '');
  text = text.replace(/^.*[\\/]/, '').toLowerCase();
  return text.replace(/\.exe$/, '');
}

/**
 * 归一显式传入的沙盒端口清单：只收 1–65535 的整数，去重后截断到 `MAX_SANDBOX_PORTS`。
 *
 * 非数组、非整数、越界、重复项一律丢弃 —— fail-closed：说不清的端口宁可不豁免。
 * @param {unknown} value
 * @returns {number[]} 归一后的端口清单（可能是空数组）
 */
export function normalizeSandboxPorts(value) {
  if (!Array.isArray(value)) return [];
  const out = [];
  for (const item of value) {
    const raw = typeof item === 'string' ? item.trim() : item;
    if (typeof raw === 'string' ? !/^\d{1,5}$/.test(raw) : !Number.isInteger(raw)) continue;
    const port = Number(raw);
    if (!Number.isInteger(port) || port < 1 || port > 65535) continue;
    if (out.includes(port)) continue;
    out.push(port);
    if (out.length >= MAX_SANDBOX_PORTS) break;
  }
  return out;
}

/**
 * 归一显式传入的沙盒 profile 清单：只收非空、无通配符（`*` / `?`）的小写名，去重后截断到
 * `MAX_SANDBOX_PROFILES`。
 *
 * 通配符必须拦在归一这一步：`['*']` 会让「显式 opt-in 一个沙盒 profile」退化成
 * 「所有 DSH 后端都不受保护」，正是本次要堵的旁路。故含通配符的项直接丢弃，不报错也不匹配。
 * @param {unknown} value
 * @returns {string[]} 归一后的 profile 清单（可能是空数组）
 */
export function normalizeSandboxProfiles(value) {
  if (!Array.isArray(value)) return [];
  const out = [];
  for (const item of value) {
    if (typeof item !== 'string') continue;
    const profile = item.trim().toLowerCase();
    if (profile.length === 0) continue;
    if (/[*?]/.test(profile)) continue;
    if (out.includes(profile)) continue;
    out.push(profile);
    if (out.length >= MAX_SANDBOX_PROFILES) break;
  }
  return out;
}

/**
 * 命令行里出现的全部 `--port` 取值。
 *
 * 取值形态包含裸值与成对引号（`--port 8080` / `--port=8080` / `--port "8080"` / `--port='8080'`）：
 * 早先只认裸 5 位数字，`--port "8080"` 完全抽不到端口，`--port 123456` 还被截成 `12345`，
 * 两者都能让「全部端口命中沙盒清单」的判据意外成立。
 *
 * 非法值一律转 `NaN` 而**不是**跳过：跳过会让 `--port <沙盒端口> --port abc` 只留下合法的那一个，
 * `every()` 照样成立、旁路重新打开。NaN 与任何 `sandboxPorts` 项都不相等，`every()` 必然为假
 * （fail-closed）。越界值（`> 65535`）同样按 `NaN` 处理。
 */
function portsInText(text) {
  const out = [];
  for (const match of text.matchAll(/--port[=\s]+(?:"([^"]*)"|'([^']*)'|([^\s"']+))/gi)) {
    const raw = match[1] ?? match[2] ?? match[3] ?? '';
    if (!/^\d{1,5}$/.test(raw)) {
      out.push(Number.NaN);
      continue;
    }
    const port = Number(raw);
    out.push(port >= 1 && port <= 65535 ? port : Number.NaN);
  }
  return out;
}

/** 命令行里出现的全部 `--profile` 取值（成对引号同样识别，小写归一；空值丢弃）。 */
function profilesInText(text) {
  const out = [];
  for (const match of text.matchAll(/--profile[=\s]+(?:"([^"]*)"|'([^']*)'|([^\s"']+))/gi)) {
    const profile = String(match[1] ?? match[2] ?? match[3] ?? '').trim().toLowerCase();
    if (profile.length === 0) continue;
    out.push(profile);
  }
  return out;
}

/**
 * 命令行是不是一个 DSH 后端 —— 通用特征，不绑定安装目录 / 盘符 / 端口。
 *
 * 命中条件：必须是 node 进程，且满足以下任一特征：
 *   · 入口含 @deepseek-ai/dsh；
 *   · 入口路径含 dsh/lib/bin.js（Windows 反斜杠同样识别）；
 *   · 以 --profile 启动（DSH 后端的通用启动形态）。
 *
 * **零配置即全保护**：默认不豁免端口、不豁免 profile —— `--profile web` / `--profile tui` /
 * 任意自定义 profile、任意端口上的 DSH 后端都算受保护目标。
 *
 * **豁免必须由调用方显式 opt-in**（键的有无就是唯一事实源，缺省值不生效）：
 *   · `sandboxPorts`：命令行上的**全部**端口都命中这份清单才豁免（追加第二个端口即失效）；
 *   · `sandboxProfiles`：命令行上的**全部** profile 都命中才豁免；
 *   · `productionProfiles`（非空）：反向收窄，清单之外的 profile 才豁免；传空数组＝不收窄。
 * 通配符与非法项在归一化阶段被丢弃，不会形成「一个 `*` 豁免所有实例」的旁路。
 *
 * **生产优先级高于一切沙盒豁免**（fail-closed）：命令行上只要**任一** profile 命中
 * `productionProfiles`（`--profile tui --profile web` 这种多 profile 也算），该实例即按生产实例
 * 处理 —— `sandboxPorts` / `sandboxProfiles` 都不得豁免它。早先用 `profiles.every(...)` 判断
 * 「不是生产实例」，多 profile 命令行里只要有一个非生产 profile 就整条豁免，属真实旁路。
 *
 * 取值解析容忍成对引号；抽不到合法值的端口按 `NaN` 参与「全部命中」判据，必然不成立。
 * `options` 为 `null` / 非对象时按空配置处理（不抛 `TypeError`），即零配置全保护。
 *
 * @param {string} commandLine
 * @param {{sandboxPorts?: readonly number[], productionProfiles?: readonly string[], sandboxProfiles?: readonly string[]}|null} [options]
 * @returns {boolean}
 */
export function isDshBackendCommandLine(commandLine, options = {}) {
  // null / 原始值不是「无配置」，但直接交给 Object.hasOwn 会抛 TypeError 让调用方崩在判定路径上；
  // 退回 {} 等于零配置，即全保护 —— 与 fail-closed 同向。
  const opts = options !== null && typeof options === 'object' ? options : {};
  const text = String(commandLine ?? '');
  if (text.length === 0) return false;
  // 必须是 node 进程发起的命令行：可执行名出现在命令头，或位于引号包裹的入口位置。
  // 仅在其他参数/正文里出现单词 node（如 python -c "print(node)"）不算。
  if (!/(?:^|["'\s])(?:node|node\.exe)(?:\s|"|$)/i.test(text)) return false;

  const sandboxPorts = Object.hasOwn(opts, 'sandboxPorts') ? normalizeSandboxPorts(opts.sandboxPorts) : [];
  const sandboxProfiles = Object.hasOwn(opts, 'sandboxProfiles') ? normalizeSandboxProfiles(opts.sandboxProfiles) : [];
  const productionProfiles = Object.hasOwn(opts, 'productionProfiles')
    ? normalizeSandboxProfiles(opts.productionProfiles)
    : [];

  const profiles = profilesInText(text);
  // 生产优先级：任一命中即受保护（不是「全部都不是生产」才豁免）。
  const profileIsProduction = productionProfiles.length > 0
    && profiles.some((profile) => productionProfiles.includes(profile));

  // 生产实例不受任何沙盒端口豁免：`{ productionProfiles: ['web'], sandboxPorts: [<沙盒端口>] }`
  // 下 `--profile web --port <沙盒端口>` 必须仍受保护。未传 productionProfiles 时
  // profileIsProduction 为 false，单纯 opt-in 沙盒端口照旧生效。
  if (!profileIsProduction && sandboxPorts.length > 0) {
    const ports = portsInText(text);
    if (ports.length > 0 && ports.every((port) => sandboxPorts.includes(port))) return false;
  }

  if (profiles.length > 0) {
    if (!profileIsProduction && sandboxProfiles.length > 0 && profiles.every((profile) => sandboxProfiles.includes(profile))) return false;
    // 非空 productionProfiles 是「收窄」：清单外的 profile 不再受保护。
    if (productionProfiles.length > 0 && !profileIsProduction) return false;
  }

  if (/@deepseek-ai[\\/]dsh\b/i.test(text)) return true;
  if (/dsh[\\/]lib[\\/]bin\.js/i.test(text)) return true;
  if (/--profile\b/i.test(text)) return true;
  return false;
}

/**
 * 这个映像名（可带通配符）会不会命中受保护映像？
 * 通配符对 `node.exe` / `node` 两种写法都试（taskkill 要求 .exe，pkill 不带）。
 */
export function imageNameProtected(name, options = {}) {
  const extra = (options.extraProtectedImages ?? []).slice(0, MAX_EXTRA_IMAGES).map(normalizeImageName);
  const names = [...new Set([...PROTECTED_IMAGE_NAMES, ...SECURITY_PRODUCT_IMAGE_NAMES, ...extra])];
  const raw = String(name ?? '').trim().replace(/^["']+|["']+$/g, '').replace(/^.*[\\/]/, '');
  if (raw.length === 0) return false;
  if (/[*?]/.test(raw)) {
    const re = globToRegex(raw.replace(/\.exe$/i, ''));
    return names.some((image) => re.test(image) || re.test(`${image}.exe`));
  }
  return names.includes(normalizeImageName(raw));
}

/** pkill / killall 的模式是正则（不是 glob）：匹配受保护映像名；非法正则按字面量处理。 */
export function patternMatchesProtectedImage(pattern, options = {}) {
  const raw = String(pattern ?? '').trim();
  if (raw.length === 0) return false;
  const extra = (options.extraProtectedImages ?? []).slice(0, MAX_EXTRA_IMAGES).map(normalizeImageName);
  const names = [...new Set([...PROTECTED_IMAGE_NAMES, ...SECURITY_PRODUCT_IMAGE_NAMES, ...extra])];
  let re = null;
  try { re = new RegExp(raw, 'i'); } catch { re = null; }
  return names.some((image) => {
    if (re === null) return raw.toLowerCase().includes(image);
    return re.test(image) || re.test(`${image}.exe`);
  });
}

/** 进程表行归一：同时接受注入夹具的 camelCase 与 Windows CIM 的 PascalCase。 */
function normalizeRows(rows) {
  if (!Array.isArray(rows)) return null;
  const out = [];
  for (const row of rows) {
    if (row === null || typeof row !== 'object') continue;
    const pid = Number(row.pid ?? row.ProcessId);
    if (!Number.isInteger(pid) || pid <= 0) continue;
    const rawPpid = Number(row.ppid ?? row.ParentProcessId);
    out.push({
      pid,
      ppid: Number.isInteger(rawPpid) && rawPpid > 0 ? rawPpid : 0,
      name: String(row.name ?? row.Name ?? ''),
      commandLine: String(row.commandLine ?? row.CommandLine ?? ''),
    });
  }
  return out.length > 0 ? out : null;
}

/**
 * 读系统进程表。Windows 走 PowerShell CIM，POSIX 走 ps；读不到返回 null。
 * 只使用通用系统命令名，不引用任何安装目录或用户名。
 * @returns {{pid:number,ppid:number,name:string,commandLine:string}[]|null}
 */
export function defaultListProcesses(platform = process.platform) {
  try {
    if (platform === 'win32') {
      const script = '[Console]::OutputEncoding=[Text.Encoding]::UTF8; '
        + 'Get-CimInstance Win32_Process | Select-Object ProcessId,ParentProcessId,Name,CommandLine | ConvertTo-Json -Compress';
      const out = execFileSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', script], {
        encoding: 'utf8', windowsHide: true, timeout: 8000, maxBuffer: 64 * 1024 * 1024,
        stdio: ['ignore', 'pipe', 'ignore'],
      });
      const parsed = JSON.parse(out);
      return normalizeRows(Array.isArray(parsed) ? parsed : [parsed]);
    }
    const out = execFileSync('ps', ['-Ao', 'pid=,ppid=,comm=,args='], {
      encoding: 'utf8', timeout: 8000, maxBuffer: 64 * 1024 * 1024, stdio: ['ignore', 'pipe', 'ignore'],
    });
    const rows = [];
    for (const line of out.split('\n')) {
      const match = /^\s*(\d+)\s+(\d+)\s+(\S+)\s*(.*)$/.exec(line);
      if (match !== null) rows.push({ pid: Number(match[1]), ppid: Number(match[2]), name: match[3], commandLine: match[4] });
    }
    return normalizeRows(rows);
  } catch {
    return null;
  }
}

const UNVERIFIABLE_DETAIL = '读不到系统进程表，无法确认目标 PID 不是宿主 / 宿主祖先 / DSH 后端';

/**
 * @param {object} [options]
 * @param {number} [options.hostPid] 宿主 PID（缺省＝process.pid）
 * @param {() => ({pid:number,ppid:number,name:string,commandLine:string}[]|null)} [options.listProcesses] 进程表查询注入点
 * @param {number[]} [options.protectedPids] 额外受保护 PID
 * @param {string[]} [options.extraProtectedImages] 额外受保护映像名
 * @param {number[]} [options.sandboxPorts] 受控沙盒端口（**显式传入才豁免**；缺省＝不豁免任何端口）
 * @param {string[]} [options.productionProfiles] 生产 profile 名（**非空才收窄**；缺省＝不按 profile 收窄）
 * @param {string[]} [options.sandboxProfiles] 非生产 profile 名（**显式传入才豁免**；缺省＝不豁免任何 profile）
 * @param {number} [options.cacheMs] 进程表缓存毫秒数（缺省 1500）
 * @param {() => number} [options.now]
 */
export function createProcessGuard(options = {}) {
  const hostPid = Number.isInteger(options.hostPid) ? options.hostPid : process.pid;
  // 显式传入 null 表示"进程表不可读"的注入夹具，不能被 ?? 吞掉回落到真实进程表。
  const listProcesses = Object.hasOwn(options, 'listProcesses')
    ? options.listProcesses
    : (() => defaultListProcesses());
  // 豁免清单只在调用方**显式给出该键**时下传：键的有无就是「是否 opt-in」的唯一事实源。
  // 若这里总是塞进同名键（哪怕值是缺省空数组），下游 `Object.hasOwn` 会把零配置误读成
  // 「调用方配置过」，默认保护就会悄悄失效。
  const argvOptions = {};
  for (const key of ['sandboxPorts', 'sandboxProfiles', 'productionProfiles']) {
    if (Object.hasOwn(options, key)) argvOptions[key] = options[key];
  }
  const extraImages = (options.extraProtectedImages ?? []).slice(0, MAX_EXTRA_IMAGES).map(normalizeImageName);
  const imageOptions = { extraProtectedImages: extraImages };
  const extraPids = new Set((options.protectedPids ?? []).filter((pid) => Number.isInteger(pid) && pid > 0));
  const cacheMs = Number.isFinite(options.cacheMs) ? options.cacheMs : 1500;
  const now = options.now ?? Date.now;
  let cached = null;
  let cachedAt = 0;

  /** @returns {Map<number, {pid:number,ppid:number,name:string,commandLine:string}>|null} */
  function snapshot() {
    if (cached !== null && now() - cachedAt < cacheMs) return cached.table;
    let rows = null;
    try {
      rows = typeof listProcesses === 'function' ? normalizeRows(listProcesses()) : null;
    } catch {
      rows = null;
    }
    const table = rows === null ? null : new Map(rows.map((row) => [row.pid, row]));
    cached = { table };
    cachedAt = now();
    return table;
  }

  /** 宿主的祖先 PID（不含宿主自己）；进程表不可读时只认 process.ppid。 */
  function ancestorPids() {
    const out = new Set();
    const table = snapshot();
    if (table === null) {
      if (hostPid === process.pid && Number.isInteger(process.ppid) && process.ppid > 0) out.add(process.ppid);
      return out;
    }
    let current = table.get(hostPid)?.ppid;
    let guard = 0;
    while (Number.isInteger(current) && current > 0 && !out.has(current) && current !== hostPid && guard < MAX_ANCESTOR_DEPTH) {
      out.add(current);
      current = table.get(current)?.ppid;
      guard += 1;
    }
    return out;
  }

  /** 单个 PID 的裁决。fail-closed：进程表不可读 ⇒ protected + unverifiable。 */
  function classifyPid(pid) {
    if (!Number.isInteger(pid) || pid <= 0) {
      return { protected: true, unverifiable: true, reason: 'invalid-pid', detail: `PID ${String(pid)} 不是合法正整数，无法放行` };
    }
    if (pid === hostPid) return { protected: true, reason: 'host', detail: `PID ${pid} 就是当前宿主进程` };
    if (extraPids.has(pid)) return { protected: true, reason: 'configured', detail: `PID ${pid} 在受保护 PID 名单里` };

    const ancestors = ancestorPids();
    if (ancestors.has(pid)) return { protected: true, reason: 'ancestor', detail: `PID ${pid} 是宿主父子链上的祖先进程：终止它（尤其带 /T）会连宿主一起带走` };

    const table = snapshot();
    if (table === null) {
      return { protected: true, unverifiable: true, reason: 'process-table-unreadable', detail: `PID ${pid}：${UNVERIFIABLE_DETAIL}` };
    }
    const row = table.get(pid);
    if (row !== undefined && /^node(?:\.exe)?$/i.test(row.name) && isDshBackendCommandLine(row.commandLine, argvOptions)) {
      return { protected: true, reason: 'host-argv', detail: `PID ${pid} 命中 DSH 后端通用命令行特征（零配置下不豁免任何 profile / 端口；仅显式 opt-in 的沙盒清单才豁免）` };
    }
    return { protected: false, reason: 'not-protected', detail: `PID ${pid} 未命中任何保护判据` };
  }

  /** 批量 PID：任一命中或未核实即整体不可放行。 */
  function classifyPids(pids) {
    const list = Array.isArray(pids) ? pids : [];
    const results = list.map((pid) => ({ pid, ...classifyPid(pid) }));
    const unverifiable = results.some((item) => item.unverifiable === true);
    const hit = results.find((item) => item.protected === true);
    return {
      protected: hit !== undefined || unverifiable,
      unverifiable,
      reason: hit?.reason ?? (unverifiable ? 'process-table-unreadable' : 'not-protected'),
      detail: hit?.detail ?? (unverifiable ? UNVERIFIABLE_DETAIL : '所有 PID 均未命中保护判据'),
      results,
    };
  }

  /** 按映像名检查（支持 glob，如 node*）。 */
  function classifyImage(name) {
    const protectedImage = imageNameProtected(name, imageOptions);
    return {
      protected: protectedImage,
      reason: protectedImage ? 'protected-image' : 'not-protected',
      detail: protectedImage ? `映像名 ${String(name)} 命中受保护的运行时 / 系统 / 安全映像` : `映像名 ${String(name)} 未命中保护判据`,
    };
  }

  /** 按 pkill / killall 的正则模式检查。 */
  function classifyPattern(pattern) {
    const hit = patternMatchesProtectedImage(pattern, imageOptions);
    return {
      protected: hit,
      reason: hit ? 'protected-image' : 'not-protected',
      detail: hit ? `模式 ${String(pattern)} 命中受保护的运行时 / 系统 / 安全映像` : `模式 ${String(pattern)} 未命中保护判据`,
    };
  }

  /** 统一入口：同时支持 PID 列表与进程名 / 模式 / 命令行特征。 */
  function classifyTarget(target = {}) {
    const findings = [];
    if (target === null || typeof target !== 'object' || Object.keys(target).length === 0) {
      return { protected: true, unverifiable: true, reason: 'empty-target', detail: '空的进程目标无法核实，按不可放行处理' };
    }
    if (target.pid !== undefined) findings.push({ kind: 'pid', ...classifyPid(target.pid) });
    if (Array.isArray(target.pids)) findings.push({ kind: 'pids', ...classifyPids(target.pids) });
    if (target.name !== undefined) findings.push({ kind: 'name', ...classifyImage(target.name) });
    if (Array.isArray(target.names)) target.names.forEach((name) => findings.push({ kind: 'name', ...classifyImage(name) }));
    if (target.pattern !== undefined) findings.push({ kind: 'pattern', ...classifyPattern(target.pattern) });
    if (Array.isArray(target.patterns)) target.patterns.forEach((pattern) => findings.push({ kind: 'pattern', ...classifyPattern(pattern) }));
    if (typeof target.commandLine === 'string' && isDshBackendCommandLine(target.commandLine, argvOptions)) {
      findings.push({ kind: 'argv', protected: true, reason: 'host-argv', detail: '命令行命中 DSH 后端通用特征（零配置下不豁免任何 profile / 端口；仅显式 opt-in 的沙盒清单才豁免）' });
    }
    if (findings.length === 0) {
      return { protected: true, unverifiable: true, reason: 'unrecognized-target', detail: '目标中没有可判定的 PID / 映像名 / 模式' };
    }
    const hit = findings.find((item) => item.protected === true);
    const unverifiable = findings.some((item) => item.unverifiable === true);
    return {
      protected: hit !== undefined || unverifiable,
      unverifiable,
      reason: hit?.reason ?? (unverifiable ? 'process-table-unreadable' : 'not-protected'),
      detail: hit?.detail ?? (unverifiable ? UNVERIFIABLE_DETAIL : '目标未命中任何保护判据'),
      findings,
    };
  }

  return {
    hostPid,
    classifyPid,
    classifyPids,
    classifyImage,
    classifyPattern,
    classifyTarget,
    isProtectedTarget: (target) => classifyTarget(target).protected,
    ancestorPids,
    snapshot,
    imageNameProtected: (name) => imageNameProtected(name, imageOptions),
    patternMatchesProtectedImage: (pattern) => patternMatchesProtectedImage(pattern, imageOptions),
    isDshBackendCommandLine: (commandLine) => isDshBackendCommandLine(commandLine, argvOptions),
  };
}

let defaultGuard = null;
/** 缺省守卫（宿主 PID＝本进程）。 */
export function getDefaultProcessGuard() {
  if (defaultGuard === null) defaultGuard = createProcessGuard();
  return defaultGuard;
}
