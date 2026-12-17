// src/core/interpreters.mjs — **解释器成交互名单的唯一事实源**（版本化别名 / 语言标签 / 内联与带值旗标）。
//
// 为什么要有这个文件（sya10 冷读 P1 实测）：
//   带版本号的解释器名（`python3.12` / `node18`）原先在三个地方各有一份名单：
//     ① `scan/shell-commands.mjs` 的 `INTERPRETERS`（决定「是不是解释器跑脚本」）
//     ② `scan/shell-split.mjs` 的 `INTERPRETER_LANG`（决定 heredoc / `-c` 正文的目标语言）
//     ③ `evaluate-scripts.mjs` 的 `PLAIN_ROOTED_INVOCATION` 正则（决定「缺失脚本良性化」这条窄豁免）
//   ①只认精确名 ⇒ `python3.12 ./f.mjs` 不进脚本闭包（实测 members=0），「要执行的字节没被审」。
//   三份名单还会各自漂移：加一个版本号要记得改三处，漏一处就静默退回旧行为。
//   现在三处**都只引用本模块**，名单只此一份（结构断言见 `test/scan-interpreters.test.mjs`）。
//
// 导出面（有意保持很小）：
//   · `INTERPRETER_PROFILES`  — 精确名 → `{lang, inline, inlineSubcommands?, scriptSubcommands?, valueFlags?, restAsBody?}`
//   · `VERSIONED_INTERPRETER_FAMILIES` — 族名 → 允许的版本尾巴形态（版本号是开放集，族是闭集）
//   · `MAX_VERSIONED_INTERPRETER_FAMILIES` — 写死的族数上限（不得写成 `.size` 自引用）
//   · `resolveInterpreterName(name)` — 归一后的命令名 → 规范解释器名（不认识返回 `null`）
//   · `languageOfInterpreterName(name)` — 归一后的命令名 → 语言标签（不认识返回 `null`）
//   · `interpreterProfileOf(name)` — 归一后的命令名 → 档案对象（不认识返回 `undefined`）
//
// 三条纪律（改动前请先读）：
//   ① **只做「是不是同一类解释器」的成员判定，不放宽任何裁决**。本模块不碰预算、不碰 deny 判据；
//      内联代码（`python3.12 -c "…"`）、通配/变量脚本路径（`node *.js`、`python $X`）照旧走各自的
//      fail-closed 出口，版本化别名只是让它们**进入被审的那条路**，而不是绕过它。
//   ② **只做收紧，不做语义漂移**：版本化别名从族名继承整份档案（语言、内联旗标、带值旗标），
//      绝不为带版本的名字另配一套内联旗标——那等于第二份名单。
//   ③ **版本号是开放集，族是闭集**：写死版本清单会让未来版本（`python3.14` / `python3.15`）静默退回
//      「不认识 ⇒ members=0」，等于把「守卫默认放行未知版本」写成规则。所以判定的是「哪个族 + 版本形态」：
//      `python3.15` 命中，而 `python33.12` / `python22.7` / `python3.` / `python3.12.1` / `node18evil` 这些
//      **形似错拼**整名落空（不拆成「python3 + 3.12」再放行）。

// 带值旗标表随档案一起搬来（它们与解释器强绑定，拆开就又成了「名单在别处」）。
// 三条纪律：内联/预加载旗标（`-c`/`-e`/`-r`/`--require`/…）**绝不在此列**，否则 `node -r ./evil.js good.js`
// 会把要执行的预加载模块当成「配置取值」静默跳过。
const NODE_VALUE_FLAGS = Object.freeze([
  '-C', '--conditions', '--test-name-pattern', '--test-reporter', '--test-timeout',
  '--max-old-space-size', '--env-file', '--title',
]);
const PYTHON_VALUE_FLAGS = Object.freeze(['-x', '-w', '-q', '--check-hash-based-pycs']);
const POWERSHELL_VALUE_FLAGS = Object.freeze([
  '-executionpolicy', '-ep', '-workingdirectory', '-wd', '-outputformat', '-of',
  '-inputformat', '-if', '-windowstyle', '-w',
]);
const POSIX_SHELL_VALUE_FLAGS = Object.freeze(['-o', '+o']);

/**
 * 精确解释器名 → 档案。**这是唯一一份**：`shell-commands.mjs` 的 `INTERPRETERS`、
 * `shell-split.mjs` 的语言表与 `evaluate-scripts.mjs` 的 §3.5 资格闸全部由它派生，不得再各写一份。
 *
 * `benignMissingEligible: true` = 该档案具备 §3.5 窄豁免资格（`script-missing-benign`，见
 * `evaluate-scripts.mjs` 的 `eligibleBenignMissing`）；**缺省即无资格**（fail-closed），故本文件
 * 不另设「合格名单」集合——档案字段是资格的唯一事实源，逐条样本表在 `test/scan-interpreters.test.mjs`。
 *
 * 资格是**历史资格的逐条抄录**，不是对解释器安全性的判断：main `26f3f02` 的豁免正则
 * `^(?:(?:bash|sh|zsh|dash|ksh|ash|python(?:3)?|python3\.\d+|node|pwsh|powershell)\s+)?…`
 * 共 11 个备选，其中 `python(?:3)?` 展开成 `python`/`python3` 两个精确名、`python3\.\d+` 是版本形态，
 * 所以实际放行的是 **11 个精确名**。扩大这份资格＝降低判据，必须单独裁定、不得随重构搭车。
 *
 * 版本化别名随其**族档案**继承资格（`python3.14` → `python3` 档案 → 有资格；`python2.7` → `python2`
 * 档案 → 无资格，main 上 py2 线一律 `deny script-unreadable`）。族归属唯一由
 * `VERSIONED_INTERPRETER_FAMILIES` 决定，这里不写任何版本名。
 */
export const INTERPRETER_PROFILES = Object.freeze({
  node: { lang: 'node', inline: ['-e', '--eval', '-p', '--print'], valueFlags: NODE_VALUE_FLAGS, benignMissingEligible: true },
  nodejs: { lang: 'node', inline: ['-e', '--eval', '-p', '--print'], valueFlags: NODE_VALUE_FLAGS },
  tsx: { lang: 'node', inline: ['-e', '--eval'], valueFlags: NODE_VALUE_FLAGS },
  'ts-node': { lang: 'node', inline: ['-e', '--eval'], valueFlags: NODE_VALUE_FLAGS },
  tsnode: { lang: 'node', inline: ['-e', '--eval'], valueFlags: NODE_VALUE_FLAGS },
  bun: { lang: 'node', inline: ['-e', '--eval'], valueFlags: NODE_VALUE_FLAGS },
  deno: { lang: 'node', inline: ['eval'], inlineSubcommands: ['eval'], scriptSubcommands: ['run'], valueFlags: NODE_VALUE_FLAGS },
  python: { lang: 'python', inline: ['-c'], valueFlags: PYTHON_VALUE_FLAGS, benignMissingEligible: true },
  python2: { lang: 'python', inline: ['-c'], valueFlags: PYTHON_VALUE_FLAGS },
  python3: { lang: 'python', inline: ['-c'], valueFlags: PYTHON_VALUE_FLAGS, benignMissingEligible: true },
  py: { lang: 'python', inline: ['-c'], valueFlags: PYTHON_VALUE_FLAGS },
  perl: { lang: 'other', inline: ['-e', '-E'] },
  ruby: { lang: 'other', inline: ['-e'] },
  php: { lang: 'other', inline: ['-r'] },
  pwsh: { lang: 'powershell', inline: ['-command', '-c'], scriptSubcommands: ['-file'], valueFlags: POWERSHELL_VALUE_FLAGS, benignMissingEligible: true },
  powershell: { lang: 'powershell', inline: ['-command', '-c'], scriptSubcommands: ['-file'], valueFlags: POWERSHELL_VALUE_FLAGS, benignMissingEligible: true },
  bash: { lang: 'posix', inline: ['-c'], valueFlags: POSIX_SHELL_VALUE_FLAGS, benignMissingEligible: true },
  sh: { lang: 'posix', inline: ['-c'], valueFlags: POSIX_SHELL_VALUE_FLAGS, benignMissingEligible: true },
  zsh: { lang: 'posix', inline: ['-c'], valueFlags: POSIX_SHELL_VALUE_FLAGS, benignMissingEligible: true },
  dash: { lang: 'posix', inline: ['-c'], valueFlags: POSIX_SHELL_VALUE_FLAGS, benignMissingEligible: true },
  ksh: { lang: 'posix', inline: ['-c'], valueFlags: POSIX_SHELL_VALUE_FLAGS, benignMissingEligible: true },
  ash: { lang: 'posix', inline: ['-c'], valueFlags: POSIX_SHELL_VALUE_FLAGS, benignMissingEligible: true },
  // `restAsBody`: /c /k 之后的所有实参都是**内联正文**（cmd 的 `/c` 不是脚本路径）。
  // 同时认 MSYS 的 `//c` / `//k` 双斜杠形态（Git Bash 把 `/c` 翻成路径 `C:/`，命令里写 `//c` 才是真的 `/c`）。
  cmd: { lang: 'cmd', inline: ['/c', '/k', '//c', '//k'], restAsBody: true },
});

/**
 * 带版本号的解释器**族（闭集）**：族名 → 允许的版本尾巴形态。
 *
 * 为什么是「族 + 形态」而不是一份版本号清单（这是被总监实测推翻过一次才改的）：
 *   写死 `['3.11','3.12','3.13']` 这种白名单，会让**未来正常发布的新版本**（`python3.14`、`python3.15`…）
 *   静默退回「不认识 ⇒ 不进闭包 ⇒ members=0」，也就是把「守卫默认放行未知版本」写成了规则。
 *   守卫的方向必须是「不认识的名字按原判处理，认识的名字进被审路径」，而版本号本身是**开放集**；
 *   真正需要闭集的是「哪些**族**会带版本号」——这个列表很短、很稳定、且每一条都能在真机取证。
 *
 * 形态判定（`{1,2}` 段数上限是**形态**约束，不是版本白名单）：
 *   · `python3`  → `\.\d{1,2}\.\d{1,2}` ⇒ `python3.11` / `python3.12` / `python3.14` / `python3.15`；
 *                  但 `python3.`（点后无数）与 `python3.12.1`（三段）都不是真实可执行名，维持不认识。
 *   · `node`     → `\d{2}` ⇒ `node18` / `node20` / `node22` / `node24`，未来 `node26` 同样命中。
 * 族名本身必须**整名锚定**，所以 `python33.12`（族 `python3` 之后跟 `3.12`，中间没有点）、
 * `python22.7`、`python34.1`、`node181` 这类错拼一律落空 —— 不是「当 python3 + 3.12 解」，而是不认识。
 *
 * 取证（2026-12-06 本机实测）：`py --list` → `-V:3.14 *`（默认）/ `-V:3.12` / `-V:3.11`；
 * `python` 解析到 `Python312`。Debian/Ubuntu 侧同时存在 `python3.11/3.12/3.13/3.14`。
 */
export const VERSIONED_INTERPRETER_FAMILIES = Object.freeze({
  // 族归属**按最长族名优先**：`python3.14` 归 `python3`、`python2.7` 归 `python2`，
  // 只有主版本不是 2/3 的（`python4.0`）才落到通用 `python`。族名必须以自己的数字收住版本主号，
  // 否则 `python3.14` 会被通用 `python` 当成「主版本 3、次版本 14」接走 —— 那会让 `python2.7`
  // 也落到通用档案上（py2 线在 main 上是一律 deny，不能借族归属搭便车变成放行）。
  // 通用 `python` 收「主版本.次版本」，主号恒为个位数；写成 `\d{1,2}\.\d{1,2}` 会把 `python33.12`
  // （主版本 `33`）当成合法尾巴 —— 那是形似错拼的放行入口。带数字的族只收**次版本号**（剥掉分隔点后）。
  python: /^\d\.\d{1,2}$/,
  python2: /^\d{1,2}$/,
  python3: /^\d{1,2}$/,
  // Node 的版本化可执行名是 `node<主版本>`：两位（`node18` / `node24` / 未来 `node26`）。
  node: /^\d{2}$/,
});

/**
 * 版本化族上限（写死；2026-12-06 按 `VERSIONED_INTERPRETER_FAMILIES` 实测计数 4 定格）。
 * 注意这条棘轮守的是**族**，不是版本：版本是开放集，写死版本清单反而会把未来版本打回未扫描路径。
 */
export const MAX_VERSIONED_INTERPRETER_FAMILIES = 4;

/** 版本尾巴形态卫兵：版本只允许是数字与点，不含路径分隔符 / 空白 / 字母。 */
const VERSION_TAIL_SHAPE = /^\d+(?:\.\d+){0,2}$/;

function assertFamilies() {
  const familyNames = Object.keys(VERSIONED_INTERPRETER_FAMILIES);
  if (familyNames.length > MAX_VERSIONED_INTERPRETER_FAMILIES) {
    throw new Error(`interpreters: ${familyNames.length} versioned families exceed MAX_VERSIONED_INTERPRETER_FAMILIES=${MAX_VERSIONED_INTERPRETER_FAMILIES}`);
  }
  const profileNames = new Set(Object.keys(INTERPRETER_PROFILES));
  for (const [family, tail] of Object.entries(VERSIONED_INTERPRETER_FAMILIES)) {
    // 族名必须先是已知解释器：族表不能凭空造出一个「解释器」。
    if (!profileNames.has(family)) throw new Error(`interpreters: versioned family "${family}" has no INTERPRETER_PROFILES entry`);
    if (!(tail instanceof RegExp) || tail.flags.includes('g') || tail.flags.includes('y')) {
      throw new Error(`interpreters: versioned family "${family}" tail must be a stateless RegExp`);
    }
    // 形态必须是「尾巴 + 整名锚定」，否则会把族名后面的任意垃圾一起吃掉。
    if (!tail.source.startsWith('^') || !tail.source.endsWith('$')) {
      throw new Error(`interpreters: versioned family "${family}" tail must be anchored (^…$)`);
    }
  }
}

assertFamilies();

/** 按族名长度倒序：`python3` 必须排在 `python` 前面，否则 `python3.12` 会被 `python` 先吃掉尾巴 `3.12`。 */
const FAMILIES_LONGEST_FIRST = Object.keys(VERSIONED_INTERPRETER_FAMILIES).sort((a, b) => b.length - a.length);

function normalizeName(name) {
  if (typeof name !== 'string') return '';
  const trimmed = name.trim();
  if (trimmed.length === 0) return '';
  // 取最后一段路径（`/usr/bin/python3.12` / `C:\Python312\python.exe` 都要落到裸名）。
  const last = trimmed.split(/[\\/]/).pop() ?? '';
  const lower = last.toLowerCase();
  // 解释器名与 shell 命令名不同：Windows 上 `python.exe` 是常态，剥掉 `.exe` 才认得出。
  return lower.endsWith('.exe') ? lower.slice(0, -4) : lower;
}

/**
 * 归一后的命令名 → `{name, base}`；不认识返回 `null`。
 *
 * 判定顺序：① 整名命中精确档案（`python3` 本身）；② 族名 + 版本，**按全名重建后比对**。
 *
 * 为什么必须「重建后比对」而不是「前缀切分后判尾巴」：最长前缀切分把 `python33.12` 切成
 * `python3` + `3.12`、把 `python3.12.1` 切成 `python3` + `3.12.1`，两条都长得像合法尾巴，
 * 结果形似错拼被当成真名放行（实测确实发生过）。改成「族名 + 版本 ⇒ 拼回全名 ⇒ 必须逐字等于原名」，
 * 错拼就没有第二次机会：
 *   · `python3` + `3.14` ⇒ `python3.14` === `python3.14` ✓
 *   · `python33.12`      ⇒ 候选 `python3`+`3.12` 拼回 `python3.12` ≠ `python33.12` ✗（尾巴里的 `3.12`
 *                            还必须以 `.` 起头被切走，`3` 与 `3.12` 之间没有任何合法分隔）
 *   · `python3.12.1`     ⇒ 尾巴 `3.12.1` 与族形态 `\d{1,2}\.\d{1,2}` 不匹配 ✗
 *   · `node`  + `18`     ⇒ `node18` === `node18` ✓；`node181` ⇒ 尾巴 `181` 不匹配 `\d{2}` ✗
 * 族名以数字结尾时（`python3`/`python2`），尾巴必须以 `.` 起头，否则 `python33.12` 会先撞上更长的族。
 */
function interpretName(name) {
  const normalized = normalizeName(name);
  if (normalized.length === 0) return null;
  if (Object.hasOwn(INTERPRETER_PROFILES, normalized)) return { name: normalized, base: normalized };
  for (const family of FAMILIES_LONGEST_FIRST) {
    if (!normalized.startsWith(family)) continue;
    const rest = normalized.slice(family.length);
    // 以数字结尾的族（`python3`）后面必须紧跟 `.`；以字母结尾的族（`node`/`python`）直接把剩余串当版本尾巴。
    const tail = /\d$/.test(family) ? (rest[0] === '.' ? rest.slice(1) : '') : rest;
    if (tail.length === 0 || !VERSION_TAIL_SHAPE.test(tail)) continue;
    if (!VERSIONED_INTERPRETER_FAMILIES[family].test(tail)) continue;
    // 拼回全名再比一次：任何「族名 + 版本」重建不出原名的形态都不是解释器。
    const rebuilt = `${family}${/\d$/.test(family) ? '.' : ''}${tail}`;
    if (rebuilt !== normalized) continue;
    return { name: normalized, base: family };
  }
  return null;
}
/**
 * 归一后的命令名 → 规范解释器名（精确名或版本化别名）。不认识返回 `null`。
 * **只做成员判定**：本函数只回答「这算不算解释器」，不碰任何裁决、预算或放行面。
 * @param {string} name 已经过 `commandNameOf()` 归一的命令名（本函数自己也会再归一一次路径/大小写）
 * @returns {string|null}
 */
export function resolveInterpreterName(name) {
  return interpretName(name)?.name ?? null;
}

/**
 * 归一后的命令名 → 档案。
 * 版本化别名返回**族名那个档案对象本身**（`===`），所以消费方不可能对「同一族的两种写法」产生不同行为。
 * @param {string} name
 * @returns {{lang: string, inline: readonly string[], inlineSubcommands?: readonly string[], scriptSubcommands?: readonly string[], valueFlags?: readonly string[], restAsBody?: boolean}|undefined}
 */
export function interpreterProfileOf(name) {
  const interpreted = interpretName(name);
  if (interpreted === null) return undefined;
  return INTERPRETER_PROFILES[interpreted.base];
}

/**
 * 归一后的命令名 → 语言标签（`node`/`python`/`posix`/`powershell`/`cmd`/`other`），不认识返回 `null`。
 * @param {string} name
 * @returns {string|null}
 */
export function languageOfInterpreterName(name) {
  return interpreterProfileOf(name)?.lang ?? null;
}

/**
 * 版本化别名 → 族名（审计用；非版本化名返回自身归一形，不认识返回 `null`）。
 * @param {string} name
 */
export function baseInterpreterOf(name) {
  return interpretName(name)?.base ?? null;
}

/** 结构化视图（测试与审计用，不参与裁决）：版本尾巴是否被某个族接受。 */
export function isVersionedInterpreterName(name) {
  const interpreted = interpretName(name);
  if (interpreted === null) return false;
  return interpreted.name !== interpreted.base;
}
