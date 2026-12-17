// src/core/patch-parser.mjs — `apply_patch` 补丁正文解析的单一事实源（纯函数，零第三方依赖）。
//
// ═══ 身份与边界 ═══
//   · 本模块只做一件事：把宿主 `apply_patch` 的补丁正文（Codex / DSH `dsh-tool-fs` 同族格式）
//     拆成**有序操作条目**。不读盘、不判定风险、不归一/解析真实路径、不写第二份禁区规则。
//   · `src/hooks/adapter.mjs`、`src/core/fs-guard.mjs`、`src/core/evaluate.mjs`、`src/plugin/guard.mjs`
//     必须全部从本模块取补丁文本提取与解析能力；禁止在别处另写一份解析器（单一事实源）。
//   · 路径判定（越界、禁区、凭据、软删与确认档位）由 `evaluateFileOp` / `evaluateCommand` 统一裁决。
//
// ═══ 格式与 fail-closed 口径 ═══
//   · 包裹：第一条非空行必须是 `*** Begin Patch`，最后一条非空行必须是 `*** End Patch`；
//     首尾允许空白行，包裹必须成对且只能出现一次。
//   · 文件段落：`*** Add File: <path>` / `*** Update File: <path>` / `*** Delete File: <path>`；
//     `*** Move to: <dest>` 只能出现在处于打开状态的 Update 段落内（每个 Update 至多一次）。
//   · Add 段落：每个内容行必须以 `+` 开头，且至少一行。
//   · Update 段落：hunk 头为 `@@` 或 `@@ <上下文>`；首个 hunk 可省略 `@@` 直接写改动行；
//     改动行以空格（上下文）、`+`（新增）、`-`（删除）开头，空行按空上下文处理；
//     `*** End of File` 只允许出现在已有内容的 hunk 末尾且每个 hunk 至多一次；`*** End of File`
//     之后只能开启新 hunk 或下一个文件段落。每个 hunk 必须至少有一行非空内容；仅移动、无 hunks 的 Update 保持与
//     既有 adapter 行为兼容（源段落由 Move 条目承载目标路径，改动行在移动段落中，见下）。
//   · Delete 段落：不允许携带内容行。
//   · 畸形输入（缺包裹、未知/放错位置的 `***` 标记、空路径、hunk 头畸形、hunk 体畸形、空 hunk、
//     空补丁、目标路径含 `..` 父目录段或控制字符、超限）一律**整体拒绝**，返回 `ok:false`、
//     `entries:[]` 与可读 `reason`；绝不返回「只审一半」的条目，也绝不抛未捕获异常。
//
// ═══ 失败结果形状（兼容既有 adapter / hooks 测试，并补齐可读原因）═══
//   { ok: false, entries: [], error: <闭集错误码>, reason: <可读中文原因>, line?: <1 基行号> }
//   成功：{ ok: true, entries: Array<{op:'add'|'update'|'delete'|'move', path, content, movedTo?}>, error: '', reason: '' }
//   · 条目按补丁出现顺序排列。Move 同时产出紧随源 Update 的两条：先 `update`（源路径，携带该段落
//     的 hunk 原文，并附带 `movedTo` 目标路径）再 `move`（目标路径，`content` 为空串）。
//     `content` 为段落实质行按 `\n` 连接的原文（不剥 `+`/`@@` 前缀），供下游按需扫描。
//
// ═══ 条目上限（防滥用；超限一律 fail-closed：error='too-many'）═══
//   · MAX_APPLY_PATCH_FILES = 200：单次补丁的文件段落数上限（Add/Update/Delete 头合计）。
//   · MAX_APPLY_PATCH_SECTIONS = 200：单次补丁的 `***` 条目段落总数上限（文件段落 + Move 段落，
//     即最终送审条目数上限；MAX_APPLY_PATCH_ENTRIES 为其兼容别名，与既有 adapter 导出同值）。
//   · MAX_APPLY_PATCH_HUNKS = 200：单次补丁的 hunk 总数上限（显式 `@@` 与隐式首 hunk 均计数）。
//   取值理由：单次工具调用的正常批量改动（几十个文件、几十个 hunk）远低于 200；超限后逐条审查、
//   影响卡测算与确认成本线性放大，且在 Hook 1 MiB stdin 上限内可被人为塞入大量条目拖慢扫描。
//   拒绝时提示拆成多个较小批次（不做「只审前 200 条」的半审）。

/** 单次补丁允许的文件段落数上限（Add / Update / Delete 头合计）。 */
export const MAX_APPLY_PATCH_FILES = 200;

/** 单次补丁允许的条目段落总数上限（文件段落 + Move 段落）。 */
export const MAX_APPLY_PATCH_SECTIONS = 200;

/** 单次补丁允许的 hunk 总数上限（显式 `@@` 头与隐式首 hunk 均计数）。 */
export const MAX_APPLY_PATCH_HUNKS = 200;

/** 兼容既有 `src/hooks/adapter.mjs` 导出名：等价于总条目段落上限。 */
export const MAX_APPLY_PATCH_ENTRIES = MAX_APPLY_PATCH_SECTIONS;

/** `apply_patch` 正文可能落在这几个键里（Codex 实测传 `{patch}`；DSH 0.3.0-rc.3 `dsh-tool-fs` 传 `{input}`）。 */
export const PATCH_TEXT_KEYS = Object.freeze(['patch', 'input', 'patchText', 'diff', 'text']);

/** 失败错误码闭集。 */
export const PATCH_PARSE_ERROR_CODES = Object.freeze([
  'empty',
  'missing-input',
  'invalid-input',
  'missing-begin',
  'missing-end',
  'no-operations',
  'empty-path',
  'path-escape',
  'invalid-path',
  'move-without-anchor',
  'duplicate-move',
  'unknown-marker',
  'unexpected-content',
  'invalid-add-line',
  'hunk-header',
  'hunk-body',
  'empty-hunk',
  'too-many',
  'internal-error',
]);

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function clipText(value, max = 120) {
  const text = String(value ?? '');
  return text.length > max ? `${text.slice(0, max)}…` : text;
}

function fail(error, reason, line) {
  const result = { ok: false, entries: [], error, reason };
  if (Number.isInteger(line) && line > 0) result.line = line;
  return result;
}

function tooMany(kind, line) {
  if (kind === 'file') {
    return fail(
      'too-many',
      `单次补丁的文件段落数超过守卫上限（MAX_APPLY_PATCH_FILES=${MAX_APPLY_PATCH_FILES}），无法逐条核实全部改动，按 fail-closed 规则整体拒绝；请把补丁拆成多个较小的批次再提交。`,
      line,
    );
  }
  if (kind === 'hunk') {
    return fail(
      'too-many',
      `单次补丁的 hunk 总数超过守卫上限（MAX_APPLY_PATCH_HUNKS=${MAX_APPLY_PATCH_HUNKS}），无法逐条核实全部改动，按 fail-closed 规则整体拒绝；请把补丁拆成多个较小的批次再提交。`,
      line,
    );
  }
  return fail(
    'too-many',
    `单次补丁的条目段落总数超过守卫上限（MAX_APPLY_PATCH_SECTIONS=${MAX_APPLY_PATCH_SECTIONS}，与 MAX_APPLY_PATCH_ENTRIES 同值），无法逐条核实全部改动，按 fail-closed 规则整体拒绝；请把补丁拆成多个较小的批次再提交。`,
    line,
  );
}

/**
 * 从 `apply_patch` 实参里取补丁正文；取不到或存在歧义返回 null。
 *
 * 兼容字符串形态与对象键 `patch` / `input`（及旧别名 `patchText` / `diff` / `text`）。
 * 多个键同时出现且内容不一致时返回 null（fail-closed）：避免不同宿主/守卫各读一个键导致
 * 「审的是 A、执行的是 B」的键歧义。读取过程永不抛异常。
 *
 * @param {string|object} args
 * @returns {string|null}
 */
export function patchTextOf(args) {
  try {
    if (typeof args === 'string') return args;
    if (!isPlainObject(args)) return null;
    let found = null;
    for (const key of PATCH_TEXT_KEYS) {
      if (!Object.hasOwn(args, key)) continue;
      const value = args[key];
      if (value === undefined) continue;
      // 已识别键出现非字符串值：宿主 schema 本应拒绝，这里按歧义/畸形 fail-closed。
      if (typeof value !== 'string') return null;
      if (value.trim().length === 0) continue;
      if (found === null) {
        found = value;
        continue;
      }
      if (found !== value) return null;
    }
    return found;
  } catch {
    return null;
  }
}

/** 目标路径的纯词法安全检查：只拦明确逃逸/不可见控制字符；绝对路径仍交下游裁决（兼容既有行为）。 */
function pathProblem(path) {
  for (let index = 0; index < path.length; index += 1) {
    const code = path.charCodeAt(index);
    if (code < 0x20 || code === 0x7f) {
      return { code: 'invalid-path', text: '含不可见控制字符（如 NUL / 换行），无法作为可靠路径审查' };
    }
  }
  const segments = path.split(/[\\/]+/);
  if (segments.includes('..')) {
    return { code: 'path-escape', text: '含 ".." 父目录段，可能逃出会话工作区，按 fail-closed 拒绝' };
  }
  return null;
}

/** 段落收尾校验：Update 的每个 hunk 必须非空（纯 Move 无 hunk 兼容既有实现）；Add 至少要有一行 `+` 内容。 */
function closeOperation(operation) {
  if (operation === null) return null;
  if (operation.op === 'update') {
    for (const hunk of operation.hunks) {
      if (!hunk.hasContent) {
        return fail(
          'empty-hunk',
          `第 ${hunk.line} 行开始的 hunk 没有任何上下文（空格）、新增（+）或删除（-）改动行，无法核实改动内容，按 fail-closed 拒绝。`,
          hunk.line,
        );
      }
    }
    if (operation.hunks.length === 0 && operation.movedTo === '') {
      return fail(
        'empty-hunk',
        `第 ${operation.line} 行的 "*** Update File: ${clipText(operation.path)}" 段落没有任何 hunk 改动行，无法核实改动内容，按 fail-closed 拒绝。`,
        operation.line,
      );
    }
    return null;
  }
  if (operation.op === 'add') {
    const hasLine = operation.contentLines.some((line) => line.trim().length > 0);
    if (!hasLine) {
      return fail(
        'empty-hunk',
        `第 ${operation.line} 行的 "*** Add File: ${clipText(operation.path)}" 段落没有任何以 "+" 开头的新增内容行，按 fail-closed 拒绝。`,
        operation.line,
      );
    }
  }
  return null;
}

/**
 * 解析 `apply_patch` 补丁正文（纯函数，永不抛异常）。
 *
 * 可直接传补丁正文字符串，也可传 `{patch}` / `{input}` 实参对象（内部走 `patchTextOf` 单一提取口径）。
 * 失败时 `entries` 恒为空数组（禁止只返回半份条目），并附带闭集 `error`、可读 `reason` 与可选 `line`。
 *
 * @param {string|object} inputOrText 补丁正文，或含 `patch` / `input` 键的实参对象
 * @returns {{ok:boolean, entries:Array<{op:string, path:string, content:string, movedTo?:string}>, error:string, reason:string, line?:number}}
 */
export function parseApplyPatch(inputOrText) {
  try {
    let raw;
    if (typeof inputOrText === 'string') {
      raw = inputOrText;
    } else if (inputOrText === undefined || inputOrText === null) {
      return fail('empty', '补丁正文为空（未提供字符串正文）。');
    } else if (isPlainObject(inputOrText)) {
      const extracted = patchTextOf(inputOrText);
      if (extracted === null) {
        return fail(
          'missing-input',
          'apply_patch 实参里没有可解析的补丁正文字符串：需要 `patch` 或 `input` 等键下为非空字符串，且多个键内容不得互相冲突。',
        );
      }
      raw = extracted;
    } else {
      return fail('invalid-input', `补丁正文必须是字符串（收到 ${typeof inputOrText}）。`);
    }

    if (raw.trim().length === 0) return fail('empty', '补丁正文为空。');

    const lines = raw.split(/\r?\n/);
    let first = 0;
    while (first < lines.length && lines[first].trim().length === 0) first += 1;
    let last = lines.length - 1;
    while (last >= first && lines[last].trim().length === 0) last -= 1;
    if (first > last) return fail('empty', '补丁正文为空（仅含空白行）。');

    if (!/^\s*\*\*\* Begin Patch\s*$/.test(lines[first])) {
      return fail(
        'missing-begin',
        `补丁必须以 "*** Begin Patch" 开头（第 ${first + 1} 行不是该包裹行），无法确认补丁边界，按 fail-closed 拒绝。`,
        first + 1,
      );
    }
    if (last === first) {
      return fail('missing-end', '补丁缺少 "*** End Patch" 结尾行，包裹不成对，按 fail-closed 拒绝。', first + 1);
    }
    if (!/^\s*\*\*\* End Patch\s*$/.test(lines[last])) {
      return fail(
        'missing-end',
        `补丁必须以 "*** End Patch" 结尾（第 ${last + 1} 行不是该包裹行），无法确认补丁边界，按 fail-closed 拒绝。`,
        last + 1,
      );
    }

    const entries = [];
    let fileCount = 0;
    let hunkCount = 0;
    let current = null;

    for (let index = first + 1; index < last; index += 1) {
      const line = lines[index];
      const lineNumber = index + 1;
      const trimmedEnd = line.replace(/\s+$/u, '');

      // ① 文件段落头：`*** Add|Update|Delete File: <path>`
      const fileOp = /^\*\*\* (Add|Update|Delete) File:\s*(.*)$/.exec(line);
      if (fileOp !== null) {
        const op = fileOp[1].toLowerCase();
        const path = fileOp[2].trim();
        if (path.length === 0) {
          return fail('empty-path', `第 ${lineNumber} 行的文件段落头缺少目标路径，按 fail-closed 拒绝。`, lineNumber);
        }
        const problem = pathProblem(path);
        if (problem !== null) {
          return fail(problem.code, `第 ${lineNumber} 行目标路径 "${clipText(path)}" ${problem.text}。`, lineNumber);
        }
        const closed = closeOperation(current);
        if (closed !== null) return closed;
        if (fileCount >= MAX_APPLY_PATCH_FILES) return tooMany('file', lineNumber);
        if (entries.length >= MAX_APPLY_PATCH_SECTIONS) return tooMany('section', lineNumber);
        fileCount += 1;
        if (op === 'add' || op === 'delete') {
          current = { op, path, contentLines: [], line: lineNumber };
        } else {
          current = {
            op: 'update',
            path,
            contentLines: [],
            line: lineNumber,
            movedTo: '',
            hunks: [],
            hunk: null,
          };
        }
        entries.push(current);
        continue;
      }

      // ② Move 段落：只允许出现在打开中的 Update 段落内（每个 Update 至多一次）。
      const move = /^\*\*\* Move to:\s*(.*)$/.exec(line);
      if (move !== null) {
        const dest = move[1].trim();
        if (dest.length === 0) {
          return fail('empty-path', `第 ${lineNumber} 行的 "*** Move to:" 缺少目标路径，按 fail-closed 拒绝。`, lineNumber);
        }
        if (current === null || current.op !== 'update') {
          return fail(
            'move-without-anchor',
            `第 ${lineNumber} 行的 "*** Move to:" 前面没有处于打开状态的 "*** Update File:" 段落，无法确定移动的源文件，按 fail-closed 拒绝。`,
            lineNumber,
          );
        }
        if (current.movedTo.length > 0) {
          return fail(
            'duplicate-move',
            `第 ${lineNumber} 行：同一个 Update 段落只能出现一次 "*** Move to:"。`,
            lineNumber,
          );
        }
        const problem = pathProblem(dest);
        if (problem !== null) {
          return fail(problem.code, `第 ${lineNumber} 行 Move to 目标路径 "${clipText(dest)}" ${problem.text}。`, lineNumber);
        }
        if (entries.length >= MAX_APPLY_PATCH_SECTIONS) return tooMany('section', lineNumber);
        current.movedTo = dest;
        entries.push({ op: 'move', path: dest, contentLines: [], line: lineNumber });
        continue;
      }

      // ③ `*** End of File`：仅作为 Update 段落内 hunk 的结尾锚点。
      if (trimmedEnd === '*** End of File' && current !== null && current.op === 'update') {
        if (current.hunk === null || !current.hunk.hasContent) {
          return fail(
            'empty-hunk',
            `第 ${lineNumber} 行的 "*** End of File" 前没有已写内容的 hunk，按 fail-closed 拒绝。`,
            lineNumber,
          );
        }
        if (current.hunk.eof) {
          return fail(
            'hunk-body',
            `第 ${lineNumber} 行：当前 hunk 已经以 "*** End of File" 结尾，不能重复出现该标记（错位），按 fail-closed 拒绝。`,
            lineNumber,
          );
        }
        current.hunk.eof = true;
        current.contentLines.push(line);
        continue;
      }

      // ④ 其余任何 `*** ` 段落标记（嵌套包裹、Environment ID、未知标记、错位的 End of File 等）。
      if (line.startsWith('*** ')) {
        return fail(
          'unknown-marker',
          `第 ${lineNumber} 行是无法识别或放错位置的 "***" 段落标记（${clipText(trimmedEnd, 80)}），无法逐条核实，按 fail-closed 拒绝。`,
          lineNumber,
        );
      }

      // ⑤ 段落外内容。
      if (current === null) {
        if (line.trim().length === 0) continue;
        return fail(
          'unexpected-content',
          `第 ${lineNumber} 行出现在任何文件段落之外（${clipText(line, 80)}），无法归属到文件改动，按 fail-closed 拒绝。`,
          lineNumber,
        );
      }

      // ⑥ Add 段落：内容行必须以 `+` 开头。
      if (current.op === 'add') {
        if (!line.startsWith('+')) {
          return fail(
            'invalid-add-line',
            `第 ${lineNumber} 行位于 "*** Add File: ${clipText(current.path)}" 段落内，但新增文件的内容行必须以 "+" 开头，按 fail-closed 拒绝。`,
            lineNumber,
          );
        }
        current.contentLines.push(line);
        continue;
      }

      // ⑦ Delete 段落：不允许携带内容行。
      if (current.op === 'delete') {
        if (line.trim().length > 0) {
          return fail(
            'unexpected-content',
            `第 ${lineNumber} 行位于 "*** Delete File: ${clipText(current.path)}" 段落内，但删除段落不允许携带内容行，按 fail-closed 拒绝。`,
            lineNumber,
          );
        }
        continue;
      }

      // ⑧ Update 段落：hunk 头 / hunk 正文。
      if (line.startsWith('@@')) {
        if (!(trimmedEnd === '@@' || trimmedEnd.startsWith('@@ '))) {
          return fail(
            'hunk-header',
            `第 ${lineNumber} 行的 hunk 头畸形（${clipText(trimmedEnd, 80)}）；合法形态只能是 "@@" 或 "@@ 上下文"（如 "@@ class Foo"）。`,
            lineNumber,
          );
        }
        if (current.hunk !== null && !current.hunk.hasContent) {
          return fail(
            'empty-hunk',
            `第 ${lineNumber} 行：上一个 hunk（自第 ${current.hunk.line} 行起）没有任何上下文、新增或删除改动行，按 fail-closed 拒绝。`,
            lineNumber,
          );
        }
        if (hunkCount >= MAX_APPLY_PATCH_HUNKS) return tooMany('hunk', lineNumber);
        hunkCount += 1;
        const hunk = { line: lineNumber, hasContent: false, eof: false };
        current.hunks.push(hunk);
        current.hunk = hunk;
        current.contentLines.push(line);
        continue;
      }

      // 隐式首 hunk：DSH/Codex 允许 Update 段落的第一个 hunk 不写 `@@` 直接写改动行。
      if (current.hunk === null) {
        if (hunkCount >= MAX_APPLY_PATCH_HUNKS) return tooMany('hunk', lineNumber);
        hunkCount += 1;
        const hunk = { line: lineNumber, hasContent: false, eof: false };
        current.hunks.push(hunk);
        current.hunk = hunk;
      }

      if (current.hunk.eof) {
        if (line.trim().length > 0) {
          return fail(
            'hunk-body',
            `第 ${lineNumber} 行位于 "*** End of File" 之后，只能开启新的 "@@" hunk 或下一个文件段落，按 fail-closed 拒绝。`,
            lineNumber,
          );
        }
        current.contentLines.push(line);
        continue;
      }

      if (line.length > 0) {
        const prefix = line[0];
        if (prefix !== ' ' && prefix !== '+' && prefix !== '-') {
          return fail(
            'hunk-body',
            `第 ${lineNumber} 行既不是合法 hunk 头（"@@" / "@@ 上下文"），也不是以空格（上下文）、"+"（新增）、"-"（删除）开头的更新行，按 fail-closed 拒绝。`,
            lineNumber,
          );
        }
        if (line.trim().length > 0) current.hunk.hasContent = true;
      }
      current.contentLines.push(line);
    }

    const closed = closeOperation(current);
    if (closed !== null) return closed;
    if (entries.length === 0) {
      return fail(
        'no-operations',
        '补丁只有 "*** Begin Patch" / "*** End Patch" 包裹，没有任何文件操作（空补丁），按 fail-closed 拒绝。',
        first + 1,
      );
    }

    return {
      ok: true,
      entries: entries.map((entry) => {
        const output = { op: entry.op, path: entry.path, content: entry.contentLines.join('\n') };
        if (entry.op === 'update' && entry.movedTo.length > 0) output.movedTo = entry.movedTo;
        return output;
      }),
      error: '',
      reason: '',
    };
  } catch (error) {
    return fail(
      'internal-error',
      `补丁解析内部异常（已捕获，按 fail-closed 拒绝）：${clipText(error?.message ?? error, 120)}`,
    );
  }
}
