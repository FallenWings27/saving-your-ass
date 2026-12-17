#!/usr/bin/env node
// src/hooks/cli.mjs — `saving-your-ass-hook`（兼容旧名 `dsh-guardian-hook`）可执行入口（薄 stdin/stdout 包装，零第三方依赖）。
//
// 职责只有四件：读参数 → 有界读 stdin → 调 `./adapter.mjs` → 写 stdout。
// 一切判定都在 `adapter.mjs` → `../core/evaluate.mjs` 那条链上，本文件不复述任何规则。
//
// ═══ 宿主契约（两个宿主都一样）═══
//   · 正常裁决：**exit 0**。`allow` / `observe` 输出**严格空 stdout**（不是 `{}`、不是空行）；
//     `deny` 输出唯一一份白名单 JSON（见 `adapter.mjs` 的 `buildHookOutput`）。
//   · 本文件永不因内部错误返回非 0：非 0 退出码会被 Claude Code 当成「阻塞性错误」、
//     被 Codex 当成 hook 失败，两者都会把一次普通工具调用变成事故。因此所有异常都折成 deny JSON + exit 0。
//   · stdout 只允许「裁决 JSON 或空」，任何提示（配置损坏、未知参数）一律走 stderr。
//
// ═══ 有界读取 ═══
//   stdin 上限 1 MiB、等待上限默认 8 秒（`--stdin-timeout` 可调，0 = 不限）。
//   超限 / 超时 / 空输入 / 非法 JSON 一律 fail-closed 输出 deny，绝不把不确定输入当放行。

import { fileURLToPath } from 'node:url';
import { basename, resolve } from 'node:path';

import {
  HOOK_HOSTS,
  MAX_HOOK_STDIN_BYTES,
  buildHookOutput,
  failClosedReason,
  generateHookSnippets,
  handlePreToolUseHook,
  readHookConfig,
} from './adapter.mjs';

/** stdin 等待上限默认值（毫秒）。宿主写满输入就会关管道，正常情况下远小于这个数。 */
export const HOOK_DEFAULT_STDIN_TIMEOUT_MS = 8000;

const USAGE = `用法: saving-your-ass-hook [选项]（旧名 dsh-guardian-hook 仍可用，为兼容保留）

  --host <name>          宿主：claude-code（别名 claude）/ codex（默认按环境与工具名推断）
  --mode <mode>          档位：balanced（默认）/ strict / observe，覆盖配置文件里的档位
  --config <path>        读取守卫配置文件（只消费其中的 mode）
  --print-config         打印可直接粘贴的 hooks 配置片段后退出（配 --host 只打印该宿主）
  --bin <name>           --print-config 用的命令名（默认 saving-your-ass-hook）
  --stdin-timeout <ms>   等待 stdin 的上限，默认 ${HOOK_DEFAULT_STDIN_TIMEOUT_MS}，0 表示不限
  -h, --help             显示本帮助

本命令是 Hook 进程入口：正常裁决一律 exit 0；allow 输出空 stdout，deny 输出白名单 JSON。
`;

/** `--flag value` 与 `--flag=value` 两种形态都吃。 */
function takeValue(argv, index, inline) {
  if (inline !== undefined) return { value: inline, consumed: 0 };
  const next = argv[index + 1];
  if (typeof next !== 'string' || next.startsWith('--')) return { value: undefined, consumed: 0 };
  return { value: next, consumed: 1 };
}

/**
 * 解析命令行。
 *
 * 未知参数**不阻断**（只记进 `unknown` 由调用方写 stderr）：Hook 装在别人机器上时，
 * 宁可少认一个参数，也不能让一条拼错的参数把用户所有工具调用变成阻塞错误。
 *
 * @param {string[]} argv
 * @returns {{host?:string, mode?:string, configPath:string, printConfig:boolean, help:boolean,
 *   stdinTimeoutMs:number, bin:string, unknown:string[]}}
 */
export function parseCliArgs(argv = []) {
  const args = {
    host: undefined,
    mode: undefined,
    configPath: '',
    printConfig: false,
    help: false,
    stdinTimeoutMs: HOOK_DEFAULT_STDIN_TIMEOUT_MS,
    bin: '',
    unknown: [],
  };
  const list = Array.isArray(argv) ? argv : [];
  for (let index = 0; index < list.length; index += 1) {
    const raw = String(list[index] ?? '');
    const eq = raw.indexOf('=');
    const flag = eq === -1 ? raw : raw.slice(0, eq);
    const inline = eq === -1 ? undefined : raw.slice(eq + 1);
    switch (flag) {
      case '--host': {
        const taken = takeValue(list, index, inline);
        if (taken.value !== undefined) args.host = taken.value;
        index += taken.consumed;
        break;
      }
      case '--mode': {
        const taken = takeValue(list, index, inline);
        if (taken.value !== undefined) args.mode = taken.value;
        index += taken.consumed;
        break;
      }
      case '--config': {
        const taken = takeValue(list, index, inline);
        if (taken.value !== undefined) args.configPath = taken.value;
        index += taken.consumed;
        break;
      }
      case '--bin': {
        const taken = takeValue(list, index, inline);
        if (taken.value !== undefined) args.bin = taken.value;
        index += taken.consumed;
        break;
      }
      case '--stdin-timeout': {
        const taken = takeValue(list, index, inline);
        index += taken.consumed;
        const parsed = Number.parseInt(String(taken.value ?? ''), 10);
        if (Number.isFinite(parsed) && parsed >= 0) args.stdinTimeoutMs = parsed;
        break;
      }
      case '--print-config':
        args.printConfig = true;
        break;
      case '-h':
      case '--help':
        args.help = true;
        break;
      default:
        // 只把「长得像参数的 token」记进 unknown；裸值（例如某个参数被漏写时的取值）静默忽略。
        if (flag.startsWith('-')) args.unknown.push(raw);
        break;
    }
  }
  return args;
}

/**
 * 有界读 stdin。
 *
 * 三个出口分别对应三种「读不到可信输入」：超限、超时、正常读完。
 * 超时后主动 `destroy()` 输入流，避免宿主那头还挂着管道、本进程退不出去。
 *
 * @param {AsyncIterable<Buffer|string>} stream
 * @param {{limit?:number, timeoutMs?:number}} [options]
 * @returns {Promise<{text:string, bytes:number, tooLarge:boolean, timedOut:boolean}>}
 */
export async function readStdinBounded(stream, options = {}) {
  const limit = Number.isFinite(options.limit) ? Math.max(1, Math.trunc(options.limit)) : MAX_HOOK_STDIN_BYTES;
  const timeoutMs = Number.isFinite(options.timeoutMs) ? Math.max(0, Math.trunc(options.timeoutMs)) : 0;
  const chunks = [];
  let bytes = 0;
  let tooLarge = false;

  const reader = (async () => {
    if (stream === null || typeof stream !== 'object' || typeof stream[Symbol.asyncIterator] !== 'function') return;
    for await (const chunk of stream) {
      const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk));
      bytes += buffer.length;
      if (bytes > limit) { tooLarge = true; return; }
      chunks.push(buffer);
    }
  })();
  // 提前挂上 catch：超时后 destroy 会让迭代器以「提前关闭」结束，不该冒成未捕获拒绝。
  const readerSettled = reader.then(() => 'done', () => 'done');

  if (timeoutMs > 0) {
    let timer = null;
    // 定时器在此保持持有事件循环：race 返回后无论读完还是超时都会 clearTimeout，不会拖住进程退出；
    // 若在这里 unref() 放开持有，事件循环可能在本 await 完成前被排空，读取永远悬住（宿主侧表现为假死）。
    const timeout = new Promise((settle) => {
      timer = setTimeout(() => settle('timeout'), timeoutMs);
    });
    const outcome = await Promise.race([readerSettled, timeout]);
    if (timer !== null) clearTimeout(timer);
    if (outcome === 'timeout') {
      try { stream.destroy?.(); } catch { /* 关不掉也不影响结论：按超时 fail-closed */ }
      return { text: '', bytes, tooLarge, timedOut: true };
    }
  } else {
    await readerSettled;
  }

  if (tooLarge) return { text: '', bytes, tooLarge: true, timedOut: false };
  return { text: Buffer.concat(chunks).toString('utf8'), bytes, tooLarge: false, timedOut: false };
}

/** `--print-config` 的宿主过滤：`''` 表示两个宿主都打印。 */
function resolveSnippetKey(host) {
  const text = String(host ?? '').trim().toLowerCase();
  if (text === '' || text === 'all') return '';
  if (text === 'claude' || text === 'claude-code' || text === 'claudecode') return HOOK_HOSTS.CLAUDE_CODE;
  if (text === 'codex' || text === 'codex-cli') return HOOK_HOSTS.CODEX;
  return '';
}

/** 写一行 stderr（任何提示都走这里，绝不出现在 stdout 里污染裁决）。 */
function warn(stderr, message) {
  try { stderr.write(`${message}\n`); } catch { /* stderr 不可写也不影响裁决 */ }
}

/** 把「读不到可信输入」折成 deny（exit 0 + 严格白名单 JSON）。 */
function denyFromStdin(stdout, code) {
  try { stdout.write(JSON.stringify(buildHookOutput('deny', failClosedReason(code)))); } catch { /* 写不出去只能放弃 */ }
}

/**
 * 跑一次 Hook。
 *
 * @param {string[]} argv `process.argv.slice(2)`
 * @param {{stdin?:object, stdout?:object, stderr?:object, env?:object}} [io]
 * @returns {Promise<number>} 退出码（恒为 0，除非 `--help`）
 */
export async function runHookCli(argv = [], io = {}) {
  const stdin = io.stdin ?? process.stdin;
  const stdout = io.stdout ?? process.stdout;
  const stderr = io.stderr ?? process.stderr;

  const args = parseCliArgs(argv);
  for (const flag of args.unknown) warn(stderr, `[dsh-guardian hook] 未知参数已忽略：${flag}`);

  if (args.help) {
    stdout.write(USAGE);
    return 0;
  }

  if (args.printConfig) {
    const snippets = generateHookSnippets({ bin: args.bin });
    const key = resolveSnippetKey(args.host);
    const payload = key === '' ? snippets : snippets[key];
    stdout.write(`${JSON.stringify(payload, null, 2)}\n`);
    return 0;
  }

  const config = args.configPath === ''
    ? { source: '', warnings: [] }
    : readHookConfig(args.configPath);
  for (const message of config.warnings) warn(stderr, message);

  const read = await readStdinBounded(stdin, { limit: MAX_HOOK_STDIN_BYTES, timeoutMs: args.stdinTimeoutMs });
  if (read.tooLarge) { denyFromStdin(stdout, 'stdin-too-large'); return 0; }
  if (read.timedOut) { denyFromStdin(stdout, 'stdin-timeout'); return 0; }
  if (read.text.trim() === '') { denyFromStdin(stdout, 'stdin-shape'); return 0; }

  let input;
  try {
    input = JSON.parse(read.text.replace(/^\uFEFF/, ''));
  } catch {
    denyFromStdin(stdout, 'stdin-shape');
    return 0;
  }

  const result = handlePreToolUseHook(input, {
    host: args.host,
    mode: args.mode,
    config,
  });
  if (result.stdout !== '') stdout.write(result.stdout);
  return 0;
}

/** 本文件被当作 bin 直接执行时可能出现的入口文件名（npm 的 POSIX 符号链接名 = package.json 的 bin 名）。 */
// 只收**本包声明的 bin 名**：`cli.mjs` 这种通用名绝不能进来——否则任何同名脚本 import 本模块时
// 都会误判成「被直接执行」而跑起 CLI 主体（直接执行本文件的情况由同路径比较覆盖）。
const SELF_ENTRY_BASENAMES = new Set(['saving-your-ass-hook', 'dsh-guardian-hook']);

/**
 * `argv[1]` 是否就是本文件（纯函数，供测试直接驱动）。
 * ① 同一路径（Windows 大小写不敏感）；② 入口最后一段是已知 bin 名 —— POSIX 安装时
 * `node_modules/.bin/<name>` 是符号链接，`resolve()` 不跟随链接，只能按名字认。
 */
export function matchesSelfEntry(entry, selfPath, platform = process.platform) {
  if (typeof entry !== 'string' || entry === '') return false;
  const normalize = (value) => {
    const text = resolve(value);
    return platform === 'win32' ? text.toLowerCase() : text;
  };
  if (normalize(entry) === normalize(selfPath)) return true;
  return SELF_ENTRY_BASENAMES.has(basename(entry));
}

/** 本文件是否被直接执行（而不是被 import）。 */
function isMainModule() {
  return matchesSelfEntry(process.argv[1], fileURLToPath(import.meta.url));
}

if (isMainModule()) {
  // 顶层兜底：连 runHookCli 自己都炸了，也要给宿主一份合法 deny，而不是堆栈 + 非 0 退出码。
  runHookCli(process.argv.slice(2))
    .then((code) => { process.exitCode = code; })
    .catch(() => {
      denyFromStdin(process.stdout, 'internal-error');
      process.exitCode = 0;
    });
}
