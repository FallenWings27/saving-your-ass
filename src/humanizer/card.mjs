// src/humanizer/card.mjs — 白话影响卡片与审计事件白话翻译器（零第三方运行依赖）。
//
// 安全铁律（M1）：只白名单构造用户可见字段。
//   - 绝不把 verdict.findings[].evidence / .meta / verdict.summary / .redirectHint
//     或审计事件的 commandExcerpt / error 原文带进任何输出；这些字段可能含原始
//     Shell / Python / Node 命令行文本或明文密钥。
//   - 技术详情只允许 ruleId（收敛成标识符形态）+ 路径 + 分区，且全部经 redactText/redactObject。
//   - 规模口径遵循缰绳 3：status !== 'measured' 或 truncated 时只给「至少 / 未知」，
//     绝不输出精确值当作完整盘点。
//   - 双语文案同表维护（zh/en 相邻存放）；所有查表出口都带**非空兜底**，
//     未知枚举值一律回退到兜底句，绝不让 undefined / 空串 / 原始枚举泄漏到用户眼前。
//   - 仅依赖 ./measure.mjs 与 ../core/redact.mjs 及 node:*。

import { measureTargets, DEFAULT_MEASURE_BUDGETS, formatBytes } from './measure.mjs';
import { redactText, redactObject } from '../core/redact.mjs';

const SCHEMA_CARD = 'dsh-guardian-impact-card/v1';
const SCHEMA_EVENT = 'dsh-guardian-audit-humanized/v1';

/** 动作 → 中文白话动词（闭集，未知动作一律回退为中性表述）。 */
export const ACTION_LABELS = Object.freeze({
  allow: '放行',
  deny: '阻止执行',
  ask: '需要你确认',
  'soft-delete': '建议先移入保险箱',
  unknown: '状态未知',
});

/** 动作 → 英文白话（键集合与 ACTION_LABELS 强制一致；en 分支不得回显 'soft-delete' 等枚举）。 */
const ACTION_LABELS_EN = Object.freeze({
  allow: 'Allowed',
  deny: 'Blocked',
  ask: 'Needs your confirmation',
  'soft-delete': 'Move to the vault first (suggested)',
  unknown: 'Unknown status',
});

/** 路径分区 → 中文白话位置标注（闭集）。 */
export const ZONE_LABELS = Object.freeze({
  deny: '系统保护区域',
  link: '链接指向的区域',
  inbound: '由外部进入的链接区域',
  workspace: '当前工作区',
  cache: '可重新生成的缓存目录',
  external: '当前工作区之外的位置',
  unknown: '未确定区域',
});

/** 路径分区 → 英文白话（键集合与 ZONE_LABELS 强制一致）。 */
const ZONE_LABELS_EN = Object.freeze({
  deny: 'a system-protected area',
  link: 'the area a link points to',
  inbound: 'an area linked in from outside',
  workspace: 'the current workspace',
  cache: 'a regenerable cache directory',
  external: 'a location outside the workspace',
  unknown: 'an undetermined area',
});

/**
 * 裁决原因码 → [中文, English] 白话解释（闭集；未知原因码不回显原文）。
 * 覆盖 `src/core/evaluate.mjs` 的 EVALUATE_REASONS 全部稳定原因码（测试按该常量做全量棘轮）。
 */
const REASON_LABELS = Object.freeze({
  'hard-red-line': ['命中了不可放行的安全红线', 'hit a safety red line that cannot be allowed'],
  'fs-guard-deny': ['文件系统保护规则不允许这一步', 'filesystem protection rules do not allow this step'],
  'deny-zone': ['目标位于系统保护区域', 'the target sits inside a system-protected area'],
  'link-escape': ['路径里的链接会指向受保护范围之外', 'a link in the path would point outside the protected scope'],
  'dynamic-target': ['目标由变量或通配决定，无法事先确定边界', 'the target is decided by variables or wildcards, so its boundary cannot be known in advance'],
  'workspace-physical-delete': ['会在工作区内做永久删除', 'this would permanently delete data inside the workspace'],
  'regenerable-cache': ['目标是可重新生成的缓存', 'the target is a regenerable cache'],
  'outside-workspace': ['目标位于当前工作区之外', 'the target is outside the current workspace'],
  'scan-over-budget': ['待检查的内容超出静态检查预算，未做完整分析', 'the content to inspect exceeds the static scan budget, so the analysis is incomplete'],
  'script-unreadable': ['要执行的脚本读不到，无法确认它做什么', 'the script to run cannot be read, so what it does cannot be confirmed'],
  'script-budget-exceeded': ['脚本闭包超出检查预算，未做完整分析', 'the script closure exceeds the scan budget, so the analysis is incomplete'],
  'script-static-budget-exceeded': ['要加载的本地模块太多，超出检查上限，需要你确认', 'too many local modules are imported to inspect them all, so your confirmation is needed'],
  'git-destructive': ['这一步会改写版本历史或工作区', 'this step would rewrite version history or the working tree'],
  'git-confirm': ['这一步涉及版本控制操作，需要确认', 'this step involves version control and needs your confirmation'],
  'protected-process': ['涉及受保护的系统进程', 'a protected system process is involved'],
  'observe-mode': ['当前处于只观察模式', 'the guard is in observe-only mode'],
  'no-risk-detected': ['未发现硬性风险', 'no hard risk was detected'],
  'no-command-text': ['这条调用没有可执行的正文', 'this call carries no executable body'],
  'not-a-file-or-shell-tool': ['该工具不在守卫的判定范围内', 'this tool is outside the guard decision scope'],
  'custom-analyzer': ['自定义规则要求先确认', 'a custom rule asks for confirmation first'],
  'custom-analyzer-error': ['自定义规则检查失败，按不可核实处理', 'a custom rule failed, so the case is treated as unverifiable'],
  'fs-guard-confirm': ['文件系统保护规则要求先确认', 'filesystem protection rules ask for confirmation first'],
});

const REASON_FALLBACK = Object.freeze({
  zh: '这一步需要守卫先确认，未确认前不执行',
  en: 'the guard needs to confirm this step before anything runs',
});

/** 审计事件类型 → [中文, English]（闭集；未知类型走 EVENT_FALLBACK，绝不出 undefined）。 */
const EVENT_LABELS = Object.freeze({
  'guard-failure': ['守卫检查时出现内部异常，已按最保守方式处理', 'The guard hit an internal error and fell back to the most conservative action'],
  allowed: ['这次操作已放行', 'This call was allowed'],
  'ask-denied': ['这次操作需要确认，未获确认就不执行', 'This call needed confirmation and was not run without it'],
  blocked: ['这次操作已被拦下，没有执行', 'This call was blocked and did not run'],
  'monotonic-fallback-blocked': ['检测到状态倒退，已按最保守方式拦下', 'A state rollback was detected, so the call was blocked conservatively'],
  'config-relaxed': ['配置被放宽了，规则比之前更宽松', 'The configuration was relaxed; rules are now more permissive than before'],
  'vault-restored': ['已把目标从保险箱还原回原位置', 'A target was restored from the vault'],
  'vault-deleted': ['已把目标从保险箱彻底删除', 'A target was permanently deleted from the vault'],
});

const EVENT_FALLBACK = Object.freeze({
  zh: '守卫记录了这次调用',
  en: 'The guard recorded this call',
});

/** commandSource → [中文, English]（未知来源回退到「工具调用 / tool」）。 */
const SOURCE_LABELS = Object.freeze({
  posix: ['命令行调用', 'command-line'],
  powershell: ['命令行调用', 'command-line'],
  cmd: ['命令行调用', 'command-line'],
  'native-file-tool': ['原生文件操作', 'native file operation'],
  other: ['工具调用', 'tool'],
});

const CHOICE_TEXT = Object.freeze({
  vault: {
    id: 'vault',
    label: '移入保险箱',
    labelEn: 'Move to the vault',
    description: '把目标放进可随时还原的安全位置，不做永久删除。',
    descriptionEn: 'Move the target to a restorable safe place instead of deleting it permanently.',
  },
  redirect: {
    id: 'redirect',
    label: '拒绝并改道',
    labelEn: 'Decline and take another route',
    description: '换一种不触碰该位置的做法，先达成你要的目的。',
    descriptionEn: 'Use another approach that does not touch that location.',
  },
  once: {
    id: 'once',
    label: '仅放行一次',
    labelEn: 'Allow once',
    description: '你确认风险后只放行这一次，之后仍按原规则拦截。',
    descriptionEn: 'Allow this one time after you confirm the risk; later calls stay blocked.',
  },
});

const MAX_PATH_CHARS = 500;
const MAX_TEXT_CHARS = 240;
const MAX_LOCATIONS = 20;
const MAX_RULES = 20;

/** 测算是三态 + 读取失败态（R4：读不到属性 ≠ 不存在，绝不把 unreadable 折叠成 missing）。 */
const MEASURE_STATUS = Object.freeze({
  measured: 'measured',
  missing: 'missing',
  unreadable: 'unreadable',
  unknown: 'unknown',
});

/** 目标根自身是链接时的固定白话（R5：绝不以「共 0 个文件，约 0 B」冒充体量）。 */
const LINK_ROOT_TEXT = Object.freeze({
  zh: '目标是链接，未跟随（不会产生文件体积）。',
  en: 'The target is a link; it was not followed and produces no file size.',
});

/** 含命令注入痕迹的伪路径在卡片里的占位（双语各自留白，en 输出不混排中文）。 */
const HIDDEN_PATH = Object.freeze({ zh: '[已隐藏的位置]', en: '[hidden location]' });

const INJECTION_RE = /(?:\$\(|`|;\s*(?:rm|python|node|bash|sh)\b|\brm\s+-[rfRF]{1,2}\b|\bpython\s+-[cC]\b|\bnode\s+-[eE]\b)/;

/** 任意输入规范成字符串（不抛异常）。 */
function asString(value) {
  if (typeof value === 'string') return value;
  if (typeof value === 'number' && Number.isFinite(value)) return String(value);
  return '';
}

/** 安全枚举：不在闭集内的值一律回退，绝不回显未知原文。 */
function safeEnum(value, table, fallback) {
  const key = asString(value);
  return Object.hasOwn(table, key) ? key : fallback;
}

/** 路径白名单化：先脱敏，再阻断含命令注入痕迹的伪路径。 */
function safePath(value, english = false) {
  const text = redactText(asString(value)).trim().slice(0, MAX_PATH_CHARS);
  if (text === '') return '';
  if (text === HIDDEN_PATH.zh || text === HIDDEN_PATH.en) return english ? HIDDEN_PATH.en : text;
  if (INJECTION_RE.test(text)) return english ? HIDDEN_PATH.en : HIDDEN_PATH.zh;
  return text;
}

/** ruleId 收敛成标识符形态；异常形态一律降级，杜绝任意字符串外带。 */
function safeRuleId(value) {
  const text = asString(value).trim();
  return /^[A-Za-z][A-Za-z0-9_-]{0,79}$/.test(text) ? text : 'unknown-rule';
}

/** 自由文本（仅用于我们自己构造的白话文案）：脱敏 + 定长。 */
function safeText(value, max = MAX_TEXT_CHARS) {
  return redactText(asString(value)).slice(0, max);
}

/**
 * 非负整数钳制（R2）：等价于 `Math.max(0, Number(value) || 0)` 再做整数截断，
 * Infinity 也一并归 0。单目标文案与汇总口径共用本函数，
 * 保证「文件数 / 字节数」两处口径一致、永不出现负值或 −0。
 */
function clampCount(value) {
  const n = Number(value);
  return Number.isFinite(n) && n > 0 ? Math.trunc(n) : 0;
}

/** 稳定原因文案：未知原因码不回显原文，只给中性表述（zh/en 各带非空兜底）。 */
function reasonText(reason, english = false) {
  const entry = REASON_LABELS[asString(reason)];
  const text = entry === undefined ? undefined : (english ? entry[1] : entry[0]);
  if (typeof text === 'string' && text !== '') return text;
  return english ? REASON_FALLBACK.en : REASON_FALLBACK.zh;
}

/** 审计事件类型文案：未知类型 / 空标签 / 非字符串一律回退到兜底句（R1：绝不出现 undefined）。 */
function eventLabel(type, english = false) {
  const key = asString(type);
  const entry = Object.hasOwn(EVENT_LABELS, key) ? EVENT_LABELS[key] : EVENT_FALLBACK;
  const text = Array.isArray(entry) ? (english ? entry[1] : entry[0]) : undefined;
  if (typeof text === 'string' && text !== '') return text;
  return english ? EVENT_FALLBACK.en : EVENT_FALLBACK.zh;
}

/** commandSource 文案：未知来源回退「工具调用 / tool」。 */
function sourceLabel(source, english = false) {
  const key = safeEnum(source, SOURCE_LABELS, 'other');
  const entry = SOURCE_LABELS[key] ?? SOURCE_LABELS.other;
  return english ? entry[1] : entry[0];
}

/** 从 verdict 抽取去重后的位置（只读 role/path/zone 三个白名单字段）。 */
function extractLocations(verdict, options) {
  const override = Array.isArray(options?.targets) ? options.targets : null;
  const raw = override ?? (Array.isArray(verdict?.targets) ? verdict.targets : []);
  const out = [];
  const seen = new Set();
  for (const item of raw) {
    if (out.length >= MAX_LOCATIONS) break;
    const path = safePath(typeof item === 'string' ? item : (item?.path ?? item?.target));
    if (path === '' || seen.has(path)) continue;
    seen.add(path);
    const zone = safeEnum(item?.zone, ZONE_LABELS, 'unknown');
    out.push({
      path,
      zone,
      zoneLabel: ZONE_LABELS[zone],
      role: item?.role === 'delete' ? 'delete' : (item?.role === 'script' ? 'script' : 'other'),
      recursive: item?.recursive === true,
    });
  }
  if (out.length === 0 && Array.isArray(verdict?.findings)) {
    for (const finding of verdict.findings) {
      for (const target of (Array.isArray(finding?.targets) ? finding.targets : [])) {
        if (out.length >= MAX_LOCATIONS) break;
        const path = safePath(target);
        if (path === '' || seen.has(path)) continue;
        seen.add(path);
        out.push({ path, zone: 'unknown', zoneLabel: ZONE_LABELS.unknown, role: 'other', recursive: false });
      }
    }
  }
  return out;
}

/** 技术摘要：只有 ruleId + 严重度（不含 message / evidence / meta）。 */
function extractRules(verdict) {
  const out = [];
  const seen = new Set();
  for (const finding of (Array.isArray(verdict?.findings) ? verdict.findings : [])) {
    if (out.length >= MAX_RULES) break;
    const ruleId = safeRuleId(finding?.ruleId);
    if (seen.has(ruleId)) continue;
    seen.add(ruleId);
    const severity = ['info', 'low', 'medium', 'high', 'critical'].includes(finding?.severity)
      ? finding.severity
      : 'medium';
    out.push({ ruleId, severity });
  }
  return out;
}

/**
 * 单目标规模文案（zh/en 成对返回）：未实测 / 读取失败 / 截断只给「至少 / 未知」，
 * 链接目标给「未跟随」说明，绝不伪装完整盘点，也绝不以 0 文件冒充体量。
 */
function scaleTextFor(measure) {
  const status = safeEnum(measure?.status, MEASURE_STATUS, 'unknown');
  const truncated = measure?.truncated === true;
  const fileCount = clampCount(measure?.fileCount);
  const size = formatBytes(clampCount(measure?.totalBytes));

  if (measure?.linkRoot === true) return LINK_ROOT_TEXT;
  if (status === 'unreadable') {
    return {
      zh: '目标或部分内容无法读取，当前无法预先盘点。',
      en: 'The target or part of its content cannot be read, so it cannot be pre-counted right now.',
    };
  }
  if (status !== 'measured') {
    return status === 'missing'
      ? { zh: '目标已不存在，规模未知，无法预先盘点。', en: 'The target no longer exists; its scale is unknown and cannot be pre-counted.' }
      : { zh: '目标无法现场确认，规模未知，无法预先盘点。', en: 'The target cannot be confirmed on the spot; its scale is unknown and cannot be pre-counted.' };
  }
  if (truncated) {
    return {
      zh: `至少 ${fileCount.toLocaleString('zh-CN')} 个文件（已达扫描上限，无法预先盘点全部内容），约 ${size}+。`,
      en: `At least ${fileCount.toLocaleString('en-US')} files (the scan cap was reached, so the full content cannot be pre-counted), about ${size}+.`,
    };
  }
  return {
    zh: `共 ${fileCount.toLocaleString('zh-CN')} 个文件，约 ${size}。`,
    en: `${fileCount.toLocaleString('en-US')} files in total, about ${size}.`,
  };
}

/** 汇总规模：任一目标未实测 / 读取失败 / 截断 ⇒ 整体文案必须出现「至少 / 无法预先盘点」。 */
function buildScale(measures) {
  const items = measures.map((measure) => {
    const status = safeEnum(measure?.status, MEASURE_STATUS, 'unknown');
    const text = scaleTextFor(measure);
    return {
      path: safePath(measure?.path ?? measure?.input),
      status,
      truncated: measure?.truncated === true,
      linkRoot: measure?.linkRoot === true,
      fileCount: clampCount(measure?.fileCount),
      dirCount: clampCount(measure?.dirCount),
      totalBytes: clampCount(measure?.totalBytes),
      text: text.zh,
      textEn: text.en,
    };
  });

  if (items.length === 0) {
    return {
      status: 'unknown',
      fileCount: 0,
      dirCount: 0,
      totalBytes: 0,
      truncated: false,
      linkRoot: false,
      text: '规模未知，无法预先盘点。',
      textEn: 'Scale unknown; it cannot be pre-counted.',
      items: [],
    };
  }

  const fileCount = Math.max(0, items.reduce((sum, item) => sum + item.fileCount, 0));
  const totalBytes = Math.max(0, items.reduce((sum, item) => sum + item.totalBytes, 0));
  const dirCount = Math.max(0, items.reduce((sum, item) => sum + item.dirCount, 0));
  const size = formatBytes(totalBytes);
  const zhFiles = fileCount.toLocaleString('zh-CN');
  const enFiles = fileCount.toLocaleString('en-US');
  const linkRoots = items.filter((item) => item.linkRoot);
  const allLink = linkRoots.length === items.length;
  const allUnreadable = items.every((item) => item.status === 'unreadable');
  const hasUnmeasured = items.some((item) => item.status !== 'measured');
  const hasUnreadable = items.some((item) => item.status === 'unreadable');
  const hasTruncated = items.some((item) => item.truncated);
  const linkNoteZh = linkRoots.length > 0 && !allLink ? `（另有 ${linkRoots.length} 个目标是链接，未跟随）` : '';
  const linkNoteEn = linkRoots.length > 0 && !allLink ? ` (plus ${linkRoots.length} link target(s) that were not followed)` : '';

  let text;
  let textEn;
  if (allLink) {
    text = LINK_ROOT_TEXT.zh;
    textEn = LINK_ROOT_TEXT.en;
  } else if (allUnreadable) {
    // R4：目标根自身读不到时给专属白话，绝不用「至少 0 个文件」冒充已盘点。
    text = '目标或部分内容无法读取，当前无法预先盘点。';
    textEn = 'The target or part of its content cannot be read, so it cannot be pre-counted right now.';
  } else if (hasUnreadable && hasTruncated) {
    text = `至少 ${zhFiles} 个文件（部分已达扫描上限，另有目标或内容无法读取），约 ${size}+。`;
    textEn = `At least ${enFiles} files (part of it hit the scan cap, and other targets or content cannot be read), about ${size}+.`;
  } else if (hasUnmeasured && hasTruncated) {
    text = `至少 ${zhFiles} 个文件（部分已达扫描上限，另有目标无法预先盘点），约 ${size}+。`;
    textEn = `At least ${enFiles} files (part of it hit the scan cap, and other targets cannot be pre-counted), about ${size}+.`;
  } else if (hasTruncated) {
    text = `至少 ${zhFiles} 个文件（已达扫描上限，无法预先盘点全部内容），约 ${size}+。`;
    textEn = `At least ${enFiles} files (the scan cap was reached, so the full content cannot be pre-counted), about ${size}+.`;
  } else if (hasUnreadable) {
    text = `目标或部分内容无法读取，当前无法预先盘点；其余至少 ${zhFiles} 个文件，约 ${size}。`;
    textEn = `The target or part of its content cannot be read, so it cannot be pre-counted right now; the rest is at least ${enFiles} files, about ${size}.`;
  } else if (hasUnmeasured) {
    text = `部分目标无法预先盘点；其余至少 ${zhFiles} 个文件，约 ${size}。`;
    textEn = `Some targets cannot be pre-counted; the rest is at least ${enFiles} files, about ${size}.`;
  } else {
    text = `共 ${zhFiles} 个文件，约 ${size}。`;
    textEn = `${enFiles} files in total, about ${size}.`;
  }

  const status = allLink ? 'measured' : (hasUnreadable ? 'unreadable' : (hasUnmeasured ? 'unknown' : (hasTruncated ? 'truncated' : 'measured')));
  return {
    status,
    fileCount,
    dirCount,
    totalBytes,
    truncated: hasTruncated,
    linkRoot: allLink,
    text: `${text}${linkNoteZh}`,
    textEn: `${textEn}${linkNoteEn}`,
    items,
  };
}

/** 现场测算：外部可注入 measureFn / measureResults 便于夹具测试，默认走唯一权威实现。 */
function collectMeasures(targets, options) {
  if (Array.isArray(options?.measureResults)) return options.measureResults;
  const measureOptions = options?.measureOptions ?? {};
  const fn = typeof options?.measureFn === 'function' ? options.measureFn : measureTargets;
  try {
    return fn(targets, measureOptions);
  } catch {
    return targets.map((target) => ({
      input: asString(target),
      path: asString(target),
      status: 'unknown',
      reason: '测算器异常',
      fileCount: 0,
      dirCount: 0,
      totalBytes: 0,
      truncated: false,
      truncatedReason: null,
    }));
  }
}

/** 操作类型：只用 verdict 的 role / action / ruleId 形态，不读证据原文。 */
function isDeleteVerdict(verdict, locations) {
  if (verdict?.action === 'soft-delete') return true;
  if (locations.some((location) => location.role === 'delete')) return true;
  return (Array.isArray(verdict?.findings) ? verdict.findings : [])
    .some((finding) => /delete/i.test(asString(finding?.ruleId)));
}

/**
 * 构造白话影响卡片。
 * @param {object} verdict evaluateToolCall 的裁决结果
 * @param {object} [options] { targets?, measureFn?, measureResults?, measureOptions? }
 * @returns {object} 只含白名单字段的卡片对象（已整体脱敏，zh/en 双语字段并列）
 */
export function buildImpactCard(verdict, options = {}) {
  const action = safeEnum(verdict?.action, ACTION_LABELS, 'unknown');
  const reason = asString(verdict?.reason);
  const locations = extractLocations(verdict, options);
  const rules = extractRules(verdict);
  const scale = buildScale(collectMeasures(
    locations.map((location) => location.path),
    options,
  ));
  const del = isDeleteVerdict(verdict, locations);
  const choices = del
    ? [
      { ...CHOICE_TEXT.vault, recommended: true },
      { ...CHOICE_TEXT.redirect, recommended: false },
      { ...CHOICE_TEXT.once, recommended: false },
    ]
    : [
      { ...CHOICE_TEXT.redirect, recommended: true },
      { ...CHOICE_TEXT.once, recommended: false },
    ];
  const zoneSummary = [...new Set(locations.map((location) => location.zoneLabel))].slice(0, 3).join('、');
  const zoneSummaryEn = [...new Set(locations.map((location) => ZONE_LABELS_EN[location.zone]))].slice(0, 3).join(', ');
  const headline = `${ACTION_LABELS[action]}：${reasonText(reason)}${zoneSummary ? `，涉及${zoneSummary}` : ''}。`;
  const headlineEn = `${ACTION_LABELS_EN[action]}: ${reasonText(reason, true)}${zoneSummaryEn ? `, touching ${zoneSummaryEn}` : ''}.`;

  const card = {
    schema: SCHEMA_CARD,
    action,
    actionLabel: ACTION_LABELS[action],
    reasonCode: Object.hasOwn(REASON_LABELS, reason) ? reason : 'unclassified',
    headline: safeText(headline, 400),
    // R3：英文标题由同一处构造，formatter 只做挑选，绝不现场拼中文。
    headlineEn: safeText(headlineEn, 400),
    locations,
    rules,
    scale,
    choices,
  };
  // 出口统一脱敏；白名单构造保证 evidence / meta / commandExcerpt 根本不存在。
  return redactObject(card);
}

/** 把卡片渲染成白话文本（只读白名单字段；出口再脱敏一次；en 分支零中文混排）。 */
export function formatImpactCardText(card, locale = 'zh') {
  const english = asString(locale).toLowerCase().startsWith('en');
  const action = safeEnum(card?.action, ACTION_LABELS, 'unknown');
  // 英文只用卡片自带的 en 字段；缺 en 字段时宁可省略该行，也绝不回落到中文原文。
  const headline = english ? safeText(card?.headlineEn, 400) : safeText(card?.headline, 400);
  const lines = [];
  lines.push(english ? `[Impact] ${ACTION_LABELS_EN[action]}` : `【这次操作的影响】${ACTION_LABELS[action]}`);
  if (headline !== '') lines.push(headline);

  const locations = Array.isArray(card?.locations) ? card.locations : [];
  if (locations.length > 0) {
    lines.push(english ? 'Locations:' : '涉及位置：');
    for (const location of locations.slice(0, MAX_LOCATIONS)) {
      const zone = safeEnum(location?.zone, ZONE_LABELS, 'unknown');
      const path = safePath(location?.path, english);
      let role = '';
      if (location?.role === 'delete') role = english ? ' (delete target)' : '（删除目标）';
      else if (location?.role === 'script') role = english ? ' (script)' : '（脚本）';
      lines.push(english
        ? `  • ${path} (${ZONE_LABELS_EN[zone]})${role}`
        : `  • ${path}（${ZONE_LABELS[zone]}）${role}`);
    }
  }

  const rules = Array.isArray(card?.rules) ? card.rules : [];
  if (rules.length > 0) {
    lines.push(english ? 'Matched rules (ids only, no command text):' : '命中规则（仅编号，不含命令原文）：');
    lines.push(`  ${rules.slice(0, MAX_RULES).map((rule) => safeRuleId(rule?.ruleId)).join(english ? ', ' : '、')}`);
  }

  const scaleText = english ? safeText(card?.scale?.textEn, 400) : safeText(card?.scale?.text, 400);
  if (scaleText !== '') lines.push(english ? `Scale: ${scaleText}` : `预计规模：${scaleText}`);

  const choices = Array.isArray(card?.choices) ? card.choices : [];
  if (choices.length > 0) {
    lines.push(english ? 'What you can do:' : '你可以选择：');
    choices.slice(0, 3).forEach((choice, index) => {
      // 文案只认白名单 id，绝不信任调用方塞进来的 label/description 原文。
      const id = safeEnum(choice?.id, CHOICE_TEXT, 'redirect');
      const label = english ? CHOICE_TEXT[id].labelEn : CHOICE_TEXT[id].label;
      const description = english ? CHOICE_TEXT[id].descriptionEn : CHOICE_TEXT[id].description;
      const recommend = choice?.recommended === true ? (english ? ' (recommended)' : '（推荐）') : '';
      lines.push(`  ${index + 1}. ${label}${recommend}${english ? ' - ' : '——'}${description}`);
    });
  }
  return redactText(lines.join('\n'));
}

/** 审计事件白话时间线：只消费白名单字段，commandExcerpt / error / meta 永不进入输出。 */
export function humanizeAuditEvent(event, locale = 'zh') {
  const english = asString(locale).toLowerCase().startsWith('en');
  const type = safeEnum(event?.type, EVENT_LABELS, 'other');
  const action = safeEnum(event?.action, ACTION_LABELS, 'unknown');
  const reason = asString(event?.reason);
  const source = safeEnum(event?.commandSource, SOURCE_LABELS, 'other');
  const where = sourceLabel(source, english);
  const paths = [];
  for (const raw of (Array.isArray(event?.targets) ? event.targets : Array.isArray(event?.paths) ? event.paths : [])) {
    const path = safePath(typeof raw === 'string' ? raw : (raw?.path ?? raw?.target));
    if (path !== '' && !paths.includes(path) && paths.length < MAX_LOCATIONS) paths.push(path);
  }
  const ruleIds = Array.isArray(event?.ruleIds)
    ? event.ruleIds.slice(0, MAX_RULES).map(safeRuleId).filter((id) => id !== 'unknown-rule')
    : [];

  const timeline = [
    { step: 1, label: english ? `Detected a ${where} call` : `检测到一次${where}` },
    // R1：所有事件类型（含 monotonic-fallback-blocked / config-relaxed / vault-* / 未知类型）
    // 一律走 eventLabel 的非空兜底，绝无 undefined。
    { step: 2, label: eventLabel(type, english) },
    {
      step: 3,
      label: paths.length > 0
        ? (english ? `Scope: ${paths.join(', ')}` : `涉及位置：${paths.join('、')}`)
        : (english ? 'No concrete location was recorded' : '未记录到具体位置'),
    },
  ];
  const summary = type === 'config-relaxed'
    ? (english
      ? `${eventLabel(type, true)}.`
      : `${eventLabel(type, false)}。`)
    : (english
      ? `${eventLabel(type, true)}; decision: ${ACTION_LABELS_EN[action]}`
      : `${eventLabel(type, false)}；判定结果：${ACTION_LABELS[action]}。`);

  // 可折叠排错对象：同样白名单构造，绝不带 commandExcerpt / evidence / meta / error 原文。
  const diagnostics = redactObject({
    collapsed: true,
    type: type === 'other' ? 'unknown' : type,
    agent: safeText(event?.agent, 60),
    tool: safeText(event?.tool, 60),
    action,
    sourceKind: source,
    reason: Object.hasOwn(REASON_LABELS, reason) ? reason : 'unclassified',
    ruleIds,
    paths,
  });

  const lines = [
    english ? '[Timeline]' : '【操作时间线】',
    ...timeline.map((entry) => `${entry.step}. ${entry.label}`),
    english ? `Conclusion: ${summary}` : `结论：${summary}`,
    english ? 'Troubleshooting (collapsed):' : '排错信息（已折叠，需要时可展开）：',
    JSON.stringify(diagnostics),
  ];
  return redactObject({
    schema: SCHEMA_EVENT,
    timeline,
    summary: safeText(summary, 400),
    diagnostics,
    text: redactText(lines.join('\n')),
  });
}
