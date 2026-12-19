// src/core/scan/shell-evasion.mjs — 静态写入原语检查（历史文件名；不再承担混淆/嵌套防御）。
//
// 边界：只检查**静态字面量目标**的写覆盖原语：`truncate` / `tee` / `sed -i` / `cp <空设备> <目标>`。
// 不解析变量拼接、通配命令名、ANSI-C 转义、动态 eval 或 find/xargs/awk/ruby 等嵌套正文——
// 这些属于对蓄意绕过的对抗性防御，不在 dsh-guardian 的威胁模型内：守卫面向诚实但会犯错的
// 工具调用，不是沙箱，也不假定宿主/agent 是对抗者。动态目标交给既有 policy 与人工确认。
//
// 严重度分级与目标档位仍消费 `shell-commands.mjs` 的 `classifyTarget()`，不另建禁区清单。
// 接口名保留 `scanShellEvasion` 以免改动装配层与既有调用；新增代码请按「写入原语检查」理解。

import { createFinding, excerpt, normalizeNewlines, normalizeUnicode, unquoteToken } from './common.mjs';
import { argsOf, splitStatements } from './shell-split.mjs';
import { classifyTarget } from './shell-commands.mjs';

const TIER_SEVERITY = Object.freeze({
  device: 'critical', root: 'critical', system: 'critical', credential: 'critical', home: 'critical',
  important: 'high', absolute: 'high', parent: 'high', relative: 'medium',
});
const SEVERITY_RANK = Object.freeze({ info: 0, low: 1, medium: 2, high: 3, critical: 4 });
const NULL_DEVICES = Object.freeze(new Set(['/dev/null', 'nul', '\\\\.\\nul', '$null', '']));

function worstSeverityOfTiers(tiers, floor = 'medium') {
  let worst = floor;
  for (const tier of tiers) {
    const severity = TIER_SEVERITY[tier] ?? 'medium';
    if (SEVERITY_RANK[severity] > SEVERITY_RANK[worst]) worst = severity;
  }
  return worst;
}

function make(ruleId, severity, category, message, redirectHint, line, extra = {}) {
  return createFinding({ ruleId, severity, category, message, redirectHint, line, ...extra });
}

function nonFlagArgs(args, valueFlags = []) {
  const values = new Set(valueFlags);
  const out = [];
  let afterDoubleDash = false;
  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index];
    if (!afterDoubleDash && (arg.value === '--' || arg.raw === '--')) {
      afterDoubleDash = true;
      continue;
    }
    if (!afterDoubleDash && arg.isFlag) {
      if (values.has(arg.lower)) index += 1;
      continue;
    }
    out.push(arg);
  }
  return out;
}

/**
 * 只保留可静态确定的目标；动态/空目标直接忽略（不猜、不 fail-closed、不制造噪声）。
 * 相对工作区路径也不报：那是正常开发写入，保护区由既有 policy/fs-guard 处理。
 */
function literalTargetPaths(targets, lang) {
  const paths = [];
  for (const arg of targets) {
    const token = unquoteToken(arg.raw, lang);
    if (token.dynamic || token.text.length === 0) continue;
    if (classifyTarget(token.text) === 'relative') continue;
    paths.push(token.text);
  }
  return paths;
}

function writeTargetFindings(statement, lang, command, targets, extra = {}) {
  const paths = literalTargetPaths(targets, lang);
  if (paths.length === 0) return [];
  const tiers = paths.map((path) => classifyTarget(path));
  const severity = worstSeverityOfTiers(tiers);
  return [make('shell-content-truncate', severity, 'filesystem-write',
    `\`${command}\` 会直接改写 / 截断文件内容（不可逆）：${paths.join('  ')}`,
    '写入前确认目标是不是系统 / 配置文件；改配置请读出原文做最小 diff，不要整文件覆写；需要留退路时先备份到工作区。',
    statement.line, {
      targets: paths, dynamic: false, language: lang, evidence: excerpt(statement.text),
      meta: { command, tiers, ...extra },
    })];
}

function writeCommandFindings(statement, lang) {
  const command = statement.command;
  if (!['truncate', 'tee', 'sed', 'gsed', 'cp', 'copy'].includes(command)) return [];
  const args = argsOf(statement, lang);
  if (command === 'truncate') {
    const targets = nonFlagArgs(args, ['-s', '--size', '-r', '--reference']);
    return writeTargetFindings(statement, lang, command, targets, { via: 'truncate' });
  }
  if (command === 'tee') {
    const targets = nonFlagArgs(args).filter((arg) => {
      const value = unquoteToken(arg.raw, lang).text;
      return value !== '-' && !NULL_DEVICES.has(value.toLowerCase());
    });
    return writeTargetFindings(statement, lang, command, targets, { via: 'tee' });
  }
  if (command === 'sed' || command === 'gsed') {
    const inPlace = args.some((arg) => arg.isFlag && (
      arg.lower === '-i' || arg.lower.startsWith('-i') || arg.lower === '--in-place' || arg.lower.startsWith('--in-place=')
    ));
    if (!inPlace) return [];
    const hasExpressionFlag = args.some((arg) => arg.isFlag && (
      arg.lower === '-e' || arg.lower === '-f' || arg.lower.startsWith('--expression') || arg.lower.startsWith('--file')
    ));
    let files = nonFlagArgs(args, ['-e', '-f', '-l', '--expression', '--file', '--line-length']);
    if (!hasExpressionFlag && files.length > 0) files = files.slice(1);
    return writeTargetFindings(statement, lang, command, files, { via: 'sed-in-place' });
  }
  // cp / copy：源里出现空设备 = 把目标清空（`cp /dev/null target` / `copy NUL target`）
  const positional = nonFlagArgs(args, ['-t', '--target-directory', '-S', '--suffix']);
  if (positional.length < 2) return [];
  const values = positional.map((arg) => unquoteToken(arg.raw, lang).text.toLowerCase());
  const hasNullSource = values.slice(0, -1).some((value) => NULL_DEVICES.has(value));
  if (!hasNullSource) return [];
  return writeTargetFindings(statement, lang, command, [positional[positional.length - 1]], { via: 'null-device-copy' });
}

/**
 * 扫一段 shell 文本里的静态写入原语目标。只对 shell 族生效（node/python 源码由各自模块处理）。
 *
 * @param {string} text
 * @param {'posix'|'powershell'|'cmd'} lang
 * @returns {object[]}
 */
export function scanShellEvasion(text, lang) {
  if (!['posix', 'powershell', 'cmd'].includes(lang)) return [];
  const source = normalizeNewlines(normalizeUnicode(String(text ?? '')));
  if (source.trim().length === 0) return [];
  const out = [];
  for (const statement of splitStatements(source, lang)) {
    if (statement.envOnly === true) continue;
    if (typeof statement.commandText !== 'string' || statement.commandText.trim().length === 0) continue;
    out.push(...writeCommandFindings(statement, lang));
  }
  return out;
}
