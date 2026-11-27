// src/humanizer/index.mjs — 白话层聚合入口（薄门面）。
//
// 统一 re-export 现场测算器与白话卡片／审计翻译器的公共接口，供 hooks 与设置面板单点导入。
// 零第三方依赖；契约随 card.mjs / measure.mjs 公共符号表同步验证。

export {
  measureTargets,
  formatBytes,
  toMeasureFsPath,
  DEFAULT_MEASURE_BUDGETS,
} from './measure.mjs';

export {
  buildImpactCard,
  formatImpactCardText,
  humanizeAuditEvent,
  ACTION_LABELS,
  ZONE_LABELS,
} from './card.mjs';
