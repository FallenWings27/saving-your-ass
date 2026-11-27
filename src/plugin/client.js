(function () {
function detectPackageId() {
  var src = typeof document !== 'undefined' && document.currentScript && typeof document.currentScript.src === 'string' ? document.currentScript.src : '';
  var m = src.match(/\/plugins\/((?:@[^/?#]+\/)?[^/?#]+)\/client\.js|(?:[?,])((?:@[^/?#,&]+\/)?(?:saving-your-ass|dsh-guardian))\/client\.js/);
  if (m) return decodeURIComponent(m[1] || m[2]);
  var entries = typeof window !== 'undefined' && window.__DSH_BOOT__ && Array.isArray(window.__DSH_BOOT__.entries) ? window.__DSH_BOOT__.entries : [];
  for (var i = 0; i < entries.length; i += 1) if (/(?:^|\/)(?:saving-your-ass|dsh-guardian)$/.test(entries[i].id)) return entries[i].id;
  return 'saving-your-ass';
}
var PKG_ID = detectPackageId();
window.__ModuleLoader__.load({
  id: PKG_ID,
  factory: function (require) {
    var module = { exports: {} };
    var exports = module.exports;
    var React = require('react');
    var h = React.createElement;
    var useState = React.useState;
    var useEffect = React.useEffect;

    var API_PREFIX = '/api/dsh-guardian';
    var STYLE_ID = 'dsh-guardian-client-styles';
    var I18N_NS = 'dsh-guardian';

    // I18N_DICT_START: zh/en key sets must stay identical; no copy outside this block.
    var DICT = {
      zh: {
        'settings.title': '安全守卫',
        'app.title': '安全守卫',
        'app.lede': '不用懂代码，也能看清 AI 在你电脑上做了什么。',
        'mode.step': '第一步 · 选择防护档位',
        'mode.question': '给 AI 套几层缰绳？',
        'mode.hint': '选好即刻保存，随时可以改。',
        'mode.group-label': '防护档位',
        'mode.balanced.label': '稳妥默认',
        'mode.balanced.badge': '推荐',
        'mode.balanced.description': '保护个人文件和凭据，缓存清理放行，其他风险操作先放进保险箱。',
        'mode.strict.label': '严防死守',
        'mode.strict.description': '工作区外一律拒绝，工作区内的删除也必须先进保险箱。',
        'mode.observe.label': '仅记录观察',
        'mode.observe.description': '只记录白话日志不拦截，适合换新环境时先试跑排障。',
        'format.unknown-size': '大小未知',
        'format.unknown-time': '时间未知',
        'format.bytes': '字节',
        'format.locale': 'zh-CN',
        'vault.unknown-path': '原位置未记录',
        'vault.entry-meta': '{count} 项 · {size} · {time}',
        'event.verb.blocked': '拦下了风险操作',
        'event.verb.ask-denied': '拦下了需要确认的操作',
        'event.verb.guard-failure': '发现守卫自身异常并已按最坏情况处理',
        'event.verb.monotonic-fallback-blocked': '拦下了绕过检查的操作',
        'event.verb.config-relaxed': '放宽了防护并留下记录',
        'event.verb.vault-restored': '把文件从保险箱还原回原位置',
        'event.verb.vault-deleted': '从保险箱里清掉了这份副本',
        'event.verb.allowed': '放行了日常操作',
        'event.verb.unknown': '记录了安全动态',
        'event.line': '{time} {verb}：{summary}',
        'event.location': '（位置：{where}）',
        'error.request-failed': '请求没有成功。',
        'error.bad-response': '服务器返回的内容不是有效数据。',
        'error.conflict': '{message}（原位置已有内容，未覆盖。）',
        'state.loading': '正在读取…',
        'state.error': '读取失败，请重试。',
        'state.retry': '重试',
        'state.empty': '暂时没有内容。',
        'mode.switch-failed': '切换没有生效：服务端当前档位是「{actual}」，不是「{expected}」。界面已按服务端实际状态回滚。',
        'mode.switched': '已切换为{mode}。',
        'restore.success': '已还原：{path}。',
        'restore.conflict-notice': '原位置已有文件，未覆盖。请选择还原到建议新位置。',
        'dir.empty-path': '请先填写目录路径。',
        'dir.duplicate': '这个目录已经在清单里了。',
        'dir.added-allow': '已加入允许目录。',
        'dir.added-protected': '已加入额外禁区。',
        'dir.removed-allow': '已从允许目录移除。',
        'dir.removed-protected': '已从额外禁区移除。',
        'dir.confirm-remove': '确认移除',
        'common.cancel': '取消',
        'dir.remove': '移除',
        'dir.path-label': '{title}路径',
        'dir.add': '加入清单',
        'dir.empty.allow': '还没有额外允许目录。',
        'dir.empty.protected': '还没有额外禁区。',
        'status.read-failed': '档位状态读取失败：{error}。下面的档位卡片不代表服务器真实状态。',
        'status.unknown-reason': '未知原因',
        'vault.title': '安全保险箱',
        'vault.lede': '被移走的文件都在这里，一键还原，不会悄悄覆盖现有内容。',
        'vault.empty': '保险箱现在没有可还原的项目。',
        'restore.confirm-original': '确认还原到原位置',
        'restore.action': '还原',
        'restore.conflict-title': '原位置已有文件，未覆盖。建议新位置：',
        'restore.suggested': '还原到建议新位置',
        'events.title': '白话拦截动态',
        'events.lede': '这里只说人话；需要排错时再展开技术信息。',
        'events.empty': '最近没有拦截记录，当前很平静。',
        'events.details': '查看技术排错信息',
        'dir.allow.title': '允许 AI 自由整理的目录',
        'dir.allow.lede': '只放你确认可再生的目录，系统会拒绝把禁区加进来。',
        'dir.protected.title': '额外锁死的私密目录',
        'dir.protected.lede': '这些目录即使在允许范围内也会硬拒。',
        'panel.standalone-hint': '提示：本面板同时出现在插件行与设置页，改哪一处都会立即生效。',
        'summary.unavailable': '安全守卫 · 状态暂不可用',
        'summary.loading': '安全守卫 · 正在读取…',
        'summary.ready': '{mode} · 保险箱 {count} 项',
        'vault.settings.title': '保险箱设置',
        'vault.settings.usage': '已存 {count} 项 · 已用 {used} / 上限 {quota} · 留存 {days} 天',
        'vault.settings.enabled': '保险箱已开启',
        'vault.settings.disabled': '保险箱已关闭',
        'vault.settings.toggle.enable': '开启保险箱',
        'vault.settings.toggle.disable': '关闭保险箱',
        'vault.settings.disabled-notice': '关闭保险箱仅停止移入新文件，已有条目仍可列出与还原。',
        'vault.settings.retention-label': '留存天数（1–90）',
        'vault.settings.maxsize-label': '容量上限 GB（0.1–100）',
        'vault.settings.save': '保存设置',
        'vault.settings.saved': '保险箱设置已保存。',
        'vault.settings.toggled': '保险箱已切换为{state}。',
        'vault.settings.bad-retention': '留存天数必须是 1 到 90 的整数。',
        'vault.settings.bad-maxsize': '容量上限必须是 0.1 到 100 的数值。',
        'vault.settings.mismatch': '设置没有按预期生效：服务端当前值不一致。界面已按服务端状态回滚。',
      },
      en: {
        'settings.title': 'Guardian',
        'app.title': 'Security Guardian',
        'app.lede': 'See what AI is doing on your computer without reading a single line of code.',
        'mode.step': 'Step 1 · Choose a protection level',
        'mode.question': 'How tightly should AI be leashed?',
        'mode.hint': 'Saved instantly; you can change it anytime.',
        'mode.group-label': 'Protection levels',
        'mode.balanced.label': 'Balanced (default)',
        'mode.balanced.badge': 'Recommended',
        'mode.balanced.description': 'Protects personal files and credentials, lets cache cleanup through, and sends other risky operations to the vault.',
        'mode.strict.label': 'Strict',
        'mode.strict.description': 'Denies everything outside the workspace; deletions inside it must go through the vault too.',
        'mode.observe.label': 'Observe only',
        'mode.observe.description': 'Logs plain-language activity without blocking; useful for a trial run in a new environment.',
        'format.unknown-size': 'Size unknown',
        'format.unknown-time': 'Time unknown',
        'format.bytes': 'B',
        'format.locale': 'en-US',
        'vault.unknown-path': 'Original location not recorded',
        'vault.entry-meta': '{count} items · {size} · {time}',
        'event.verb.blocked': 'Blocked a risky operation',
        'event.verb.ask-denied': 'Blocked an operation that needed confirmation',
        'event.verb.guard-failure': 'Detected a guardian fault and treated it as worst case',
        'event.verb.monotonic-fallback-blocked': 'Blocked an attempt to bypass the monotonic check',
        'event.verb.config-relaxed': 'Relaxed protection and kept a record',
        'event.verb.vault-restored': 'Restored files from the vault to their original location',
        'event.verb.vault-deleted': 'Purged this copy from the vault',
        'event.verb.allowed': 'Allowed a routine operation',
        'event.verb.unknown': 'Recorded a security event',
        'event.line': '{time} {verb}: {summary}',
        'event.location': ' (at: {where})',
        'error.request-failed': 'The request did not succeed.',
        'error.bad-response': 'The server returned invalid data.',
        'error.conflict': '{message} (The original location already has content; nothing was overwritten.)',
        'state.loading': 'Loading…',
        'state.error': 'Failed to load. Please retry.',
        'state.retry': 'Retry',
        'state.empty': 'Nothing here yet.',
        'mode.switch-failed': 'Switch did not take effect: the server reports {actual}, not {expected}. The interface reverted to the server state.',
        'mode.switched': 'Switched to {mode}.',
        'restore.success': 'Restored: {path}.',
        'restore.conflict-notice': 'The original location already has a file; nothing was overwritten. Choose the suggested location.',
        'dir.empty-path': 'Enter a directory path first.',
        'dir.duplicate': 'This directory is already in the list.',
        'dir.added-allow': 'Added to allowed directories.',
        'dir.added-protected': 'Added to protected directories.',
        'dir.removed-allow': 'Removed from allowed directories.',
        'dir.removed-protected': 'Removed from protected directories.',
        'dir.confirm-remove': 'Confirm removal',
        'common.cancel': 'Cancel',
        'dir.remove': 'Remove',
        'dir.path-label': '{title} path',
        'dir.add': 'Add to list',
        'dir.empty.allow': 'No extra allowed directories yet.',
        'dir.empty.protected': 'No extra protected directories yet.',
        'status.read-failed': 'Failed to read protection status: {error}. The cards below do not reflect the server state.',
        'status.unknown-reason': 'Unknown reason',
        'vault.title': 'Secure vault',
        'vault.lede': 'Moved files live here. Restore in one click; existing content is never overwritten.',
        'vault.empty': 'The vault has no items to restore.',
        'restore.confirm-original': 'Confirm restore to original location',
        'restore.action': 'Restore',
        'restore.conflict-title': 'The original location already has a file; nothing was overwritten. Suggested location:',
        'restore.suggested': 'Restore to suggested location',
        'events.title': 'Plain-language activity',
        'events.lede': 'Plain language first; expand for technical details when troubleshooting.',
        'events.empty': 'No recent blocks - all quiet.',
        'events.details': 'View technical details',
        'dir.allow.title': 'Directories AI may organize',
        'dir.allow.lede': 'Only add directories you can regenerate; protected roots are rejected.',
        'dir.protected.title': 'Additional locked private directories',
        'dir.protected.lede': 'These are hard-denied even inside allowed roots.',
        'panel.standalone-hint': 'Tip: this panel appears both in the plugin row and in Settings; changes apply immediately either way.',
        'summary.unavailable': 'Guardian - status unavailable',
        'summary.loading': 'Guardian - loading…',
        'summary.ready': '{mode} - {count} vault items',
        'vault.settings.title': 'Vault settings',
        'vault.settings.usage': '{count} items stored - {used} used of {quota} - {days} days retention',
        'vault.settings.enabled': 'Vault enabled',
        'vault.settings.disabled': 'Vault disabled',
        'vault.settings.toggle.enable': 'Enable vault',
        'vault.settings.toggle.disable': 'Disable vault',
        'vault.settings.disabled-notice': 'Turning the vault off only stops new files from being moved in; existing items can still be listed and restored.',
        'vault.settings.retention-label': 'Retention days (1-90)',
        'vault.settings.maxsize-label': 'Size limit GB (0.1-100)',
        'vault.settings.save': 'Save settings',
        'vault.settings.saved': 'Vault settings saved.',
        'vault.settings.toggled': 'Vault switched to {state}.',
        'vault.settings.bad-retention': 'Retention must be a whole number from 1 to 90.',
        'vault.settings.bad-maxsize': 'Size limit must be a number from 0.1 to 100.',
        'vault.settings.mismatch': 'Settings did not take effect as expected: the server reports different values. The interface reverted to the server state.',
      },
    };
    // I18N_DICT_END

    function interpolate(template, params) {
      if (!params) return template;
      return template.replace(/\{(\w+)\}/g, function (match, name) {
        return name in params ? String(params[name]) : match;
      });
    }

    function fallbackTranslate(key, params) {
      var template = DICT.zh[key];
      return typeof template === 'string' ? interpolate(template, params) : key;
    }

    function modeInfo(mode, t) {
      var values = ['balanced', 'strict', 'observe'];
      var value = values.indexOf(mode) >= 0 ? mode : values[0];
      return {
        value: value,
        label: t('mode.' + value + '.label'),
        badge: value === 'balanced' ? t('mode.balanced.badge') : '',
        description: t('mode.' + value + '.description'),
      };
    }

    var CSS = [
      '.dsh-guardian-panel {', '  container-type: inline-size;', '  max-width: 960px;', '  margin: 0 auto;',
      '  padding: 24px;', '  color-scheme: inherit;', '  background: transparent;',
      '  font-family: var(--dsw-font-family, system-ui, -apple-system, "Segoe UI", sans-serif);',
      '  --guardian-fallback-surface: #ffffff;', '  --guardian-fallback-fg: #1b1f24;', '  --guardian-fallback-muted: #5b6672;', '  --guardian-fallback-line: #d5dce4;',
      '  --guardian-fallback-accent: #14532d;', '  --guardian-fallback-warn: #8a4b08;', '  --guardian-fallback-danger: #9b1c1c;',
      '  --guardian-surface: var(--dsw-alias-bg-layer-1, var(--guardian-fallback-surface));',
      '  --guardian-fg: var(--dsw-alias-label-primary, var(--guardian-fallback-fg));',
      '  --guardian-muted: var(--dsw-alias-label-secondary, var(--guardian-fallback-muted));',
      '  --guardian-line: var(--dsw-alias-border-l2, var(--guardian-fallback-line));',
      '  --guardian-hover: var(--dsw-alias-interactive-bg-hover, color-mix(in srgb, var(--guardian-fg) 6%, transparent));',
      '  --guardian-accent: var(--dsw-alias-brand-primary, var(--guardian-fallback-accent));', '  --guardian-accent-fill: var(--dsw-alias-state-success-primary, var(--guardian-fallback-accent));',
      '  --guardian-accent-soft: color-mix(in srgb, var(--guardian-accent) 12%, transparent);',
      '  --guardian-warn: var(--dsw-alias-state-warn-label, var(--dsw-alias-state-warn-primary, var(--guardian-fallback-warn)));',
      '  --guardian-warn-soft: color-mix(in srgb, var(--guardian-warn) 14%, transparent);',
      '  --guardian-danger: var(--dsw-alias-state-error-primary, var(--guardian-fallback-danger));',
      '  --guardian-danger-soft: color-mix(in srgb, var(--guardian-danger) 12%, transparent);',
      '  color: var(--guardian-fg);', '  line-height: 1.5;',
      '}',
      '.dsh-guardian-panel *, .dsh-guardian-panel *::before, .dsh-guardian-panel *::after { box-sizing: border-box; }',
      '.dsh-guardian-panel button, .dsh-guardian-panel input {', '  min-height: 36px;', '  padding: 8px 12px;', '  font: inherit;',
      '  border: 1px solid var(--guardian-line);', '  border-radius: 8px;', '  background: var(--guardian-surface);', '  color: var(--guardian-fg);',
      '}',
      '.dsh-guardian-panel button { cursor: pointer; }', '.dsh-guardian-panel button:hover:not(:disabled) { background: var(--guardian-hover); }',
      '.dsh-guardian-panel button:disabled { cursor: not-allowed; opacity: 0.65; }',
      '.dsh-guardian-panel :focus-visible { outline: 3px solid var(--guardian-accent); outline-offset: 2px; }',
      '.dsh-guardian-panel h2, .dsh-guardian-panel h3 { margin: 0; line-height: 1.3; }',
      '.dsh-guardian-panel p { margin: 8px 0 0; overflow-wrap: anywhere; }',
      '.dsh-guardian-panel .guardian-head { display: flex; flex-direction: column; gap: 8px; }',
      '.dsh-guardian-panel .guardian-lede { margin: 0; color: var(--guardian-muted); }',
      '.dsh-guardian-panel .guardian-hero {', '  margin-top: 24px;', '  padding: 24px;', '  border: 2px solid var(--guardian-accent);',
      '  border-radius: 12px;', '  background: var(--guardian-accent-soft);', '}',
      '.dsh-guardian-panel .guardian-hero-label { color: var(--guardian-accent); font-weight: 700; }',
      '.dsh-guardian-panel .guardian-mode-grid { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 12px; margin-top: 16px; }',
      '.dsh-guardian-panel .guardian-mode-card {', '  display: flex;', '  flex-direction: column;', '  align-items: flex-start;',
      '  gap: 8px;', '  min-height: 116px;', '  padding: 16px;', '  text-align: left;',
      '}',
      '.dsh-guardian-panel .guardian-mode-card[data-selected="true"] {', '  border: 2px solid var(--guardian-accent);', '  box-shadow: 0 2px 0 var(--guardian-accent);', '}',
      '.dsh-guardian-panel .guardian-mode-check { min-height: 20px; font-weight: 700; color: var(--guardian-accent); }',
      '.dsh-guardian-panel .guardian-mode-badge { color: var(--guardian-accent); font-weight: 700; }',
      '.dsh-guardian-panel .guardian-section {', '  margin-top: 24px;', '  padding: 16px;', '  border: 1px solid var(--guardian-line);',
      '  background: color-mix(in srgb, var(--guardian-surface) 78%, transparent);', '  border-radius: 12px;', '}',
      '.dsh-guardian-panel .guardian-section h3 { margin-bottom: 8px; }',
      '.dsh-guardian-panel .guardian-list { display: flex; flex-direction: column; gap: 8px; margin: 16px 0 0; padding: 0; list-style: none; }',
      '.dsh-guardian-panel .guardian-list-item { padding: 12px; border: 1px solid var(--guardian-line); border-radius: 8px; background: color-mix(in srgb, var(--guardian-surface) 78%, transparent); }',
      '.dsh-guardian-panel .guardian-row { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }',
      '.dsh-guardian-panel .guardian-actions { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 8px; }',
      '.dsh-guardian-panel .guardian-state { margin-top: 12px; color: var(--guardian-muted); }',
      '.dsh-guardian-panel .guardian-inline-error {', '  margin-top: 8px;', '  padding: 12px;', '  border-left: 4px solid var(--guardian-danger);',
      '  border-radius: 8px;', '  background: var(--guardian-danger-soft);', '  color: var(--guardian-danger);', '}',
      '.dsh-guardian-panel .guardian-inline-warning {', '  margin-top: 8px;', '  padding: 12px;', '  border-left: 4px solid var(--guardian-warn);',
      '  border-radius: 8px;', '  background: var(--guardian-warn-soft);', '  color: var(--guardian-fg);', '}',
      '.dsh-guardian-panel .guardian-success { margin-top: 16px; color: var(--guardian-accent); font-weight: 700; }',
      '.dsh-guardian-panel details { margin-top: 8px; }',
      '.dsh-guardian-panel summary { min-height: 32px; cursor: pointer; color: var(--guardian-muted); }',
      '.dsh-guardian-panel pre { overflow-x: auto; padding: 12px; border-radius: 8px; background: var(--guardian-accent-soft); white-space: pre-wrap; overflow-wrap: anywhere; }',
      '.dsh-guardian-panel .guardian-path { display: block; overflow-wrap: anywhere; color: var(--guardian-muted); }',
      'body[data-ds-dark-theme] .dsh-guardian-panel {', '  --guardian-fallback-surface: #161b22;', '  --guardian-fallback-fg: #e6edf3;',
      '  --guardian-fallback-muted: #a9b4c0;', '  --guardian-fallback-line: #39414b;', '  --guardian-fallback-accent: #6ee7a8;',
      '  --guardian-fallback-warn: #ffc977;', '  --guardian-fallback-danger: #ff9b9b;', '}',
      '@media (prefers-color-scheme: dark) {', '  .dsh-guardian-panel {', '    --guardian-fallback-surface: #161b22;', '    --guardian-fallback-fg: #e6edf3;',
      '    --guardian-fallback-muted: #a9b4c0;', '    --guardian-fallback-line: #39414b;', '    --guardian-fallback-accent: #6ee7a8;',
      '    --guardian-fallback-warn: #ffc977;', '    --guardian-fallback-danger: #ff9b9b;',
      '  }', '}',
      '@media (pointer: coarse) {', '  .dsh-guardian-panel button, .dsh-guardian-panel input { min-height: 44px; }', '  .dsh-guardian-panel summary { min-height: 44px; }', '}',
      '@container (max-width: 420px) {', '  .dsh-guardian-panel { padding: 16px; }', '  .dsh-guardian-panel .guardian-hero { padding: 16px; }',
      '  .dsh-guardian-panel .guardian-mode-grid { grid-template-columns: 1fr; gap: 8px; }',
      '  .dsh-guardian-panel .guardian-row { flex-direction: column; align-items: stretch; gap: 8px; }',
      '  .dsh-guardian-panel .guardian-actions { flex-direction: column; align-items: stretch; gap: 8px; }', '}',
      '@media (prefers-reduced-motion: reduce) {', '  .dsh-guardian-panel *, .dsh-guardian-panel *::before, .dsh-guardian-panel *::after { animation: none !important; transition: none !important; }', '}',
    ].join('\n');

    function asArray(value) {
      return Array.isArray(value) ? value.filter(function (item) { return typeof item === 'string' && item.length > 0; }) : [];
    }

    function safeString(value) {
      if (typeof value === 'string') return value;
      if (value === null || value === undefined) return '';
      return String(value);
    }

    function formatBytes(value, t) {
      var bytes = Number(value);
      if (!Number.isFinite(bytes) || bytes <= 0) return t('format.unknown-size');
      var units = [t('format.bytes'), 'KB', 'MB', 'GB', 'TB'];
      var index = 0;
      while (bytes >= 1024 && index < units.length - 1) {
        bytes /= 1024;
        index += 1;
      }
      return `${bytes.toFixed(bytes >= 10 ? 0 : 1)} ${units[index]}`;
    }

    function formatTime(value, t) {
      var text = safeString(value);
      if (text.length === 0) return t('format.unknown-time');
      var date = new Date(text);
      if (Number.isNaN(date.getTime())) return text;
      return date.toLocaleString(t('format.locale'), { hour12: false });
    }

    // R14：本插件实例（= 本模块一次加载）自己注入的 <style> 节点台账。
    // 只登记「由本实例 appendChild 进来」的节点；宿主或其他实例先注入的同 id 节点一律不认领、不摘除。
    var ownedStyleNodes = [];
    var liveInstances = 0;

    function ensureStyles() {
      var doc = typeof document !== 'undefined' ? document : null;
      if (!doc || typeof doc.createElement !== 'function' || !doc.head || typeof doc.head.appendChild !== 'function') return null;
      var existing = typeof doc.getElementById === 'function' ? doc.getElementById(STYLE_ID) : null;
      if (existing) return null;
      var style = doc.createElement('style');
      style.id = STYLE_ID;
      style.textContent = CSS;
      doc.head.appendChild(style);
      ownedStyleNodes.push(style);
      return style;
    }

    function releaseStyles() {
      while (ownedStyleNodes.length > 0) {
        var style = ownedStyleNodes.pop();
        try {
          var parent = style && style.parentNode ? style.parentNode : null;
          if (parent && typeof parent.removeChild === 'function') parent.removeChild(style);
        } catch (ignored) {
          // 宿主已经把节点摘走（或 head 已换）：卸载不因摘除失败而抛错。
        }
      }
    }

    function normalizeStatus(payload, t, previous) {
      var data = payload && typeof payload === 'object' ? payload : {};
      var config = data.config && typeof data.config === 'object' ? data.config : {};
      var protection = data.protection && typeof data.protection === 'object' ? data.protection : {};
      var vault = data.vault && typeof data.vault === 'object' ? data.vault : {};
      var before = previous && typeof previous === 'object' ? previous : {};
      var retention = config.vaultRetentionDays !== undefined ? config.vaultRetentionDays : vault.retentionDays;
      var maxSize = config.vaultMaxSizeGb !== undefined
        ? config.vaultMaxSizeGb
        : (vault.maxSizeBytes !== undefined ? Number(vault.maxSizeBytes) / (1024 ** 3) : undefined);
      var retentionDays = Number.isFinite(Number(retention)) && Number(retention) > 0
        ? Number(retention)
        : (Number.isFinite(Number(before.vaultRetentionDays)) && Number(before.vaultRetentionDays) > 0 ? Number(before.vaultRetentionDays) : 7);
      var maxSizeGb = Number.isFinite(Number(maxSize)) && Number(maxSize) > 0
        ? Number(maxSize)
        : (Number.isFinite(Number(before.vaultMaxSizeGb)) && Number(before.vaultMaxSizeGb) > 0 ? Number(before.vaultMaxSizeGb) : 5);
      return {
        mode: modeInfo(config.mode || data.mode || before.mode, t).value,
        allowRoots: asArray(config.allowRoots || data.allowRoots || before.allowRoots),
        protectedRoots: asArray(config.protectedRoots || data.protectedRoots || before.protectedRoots),
        protected: !!(data.protected || protection.protected),
        vaultEnabled: config.vaultEnabled !== undefined ? config.vaultEnabled !== false : (before.vaultEnabled !== false),
        vaultRetentionDays: retentionDays,
        vaultMaxSizeGb: maxSizeGb,
        vaultCount: Number(data.vaultCount !== undefined ? data.vaultCount : (vault.count !== undefined ? vault.count : before.vaultCount)) || 0,
        vaultBytes: Number(vault.totalBytes) || 0,
        vaultAvailable: vault.available !== false,
      };
    }

    function normalizeVault(payload, t) {
      var data = payload && typeof payload === 'object' ? payload : {};
      var raw = data.entries || data.items || [];
      if (!Array.isArray(raw)) raw = [];
      return raw.map(function (item, index) {
        var entry = item && typeof item === 'object' ? item : {};
        return {
          entryId: safeString(entry.entryId || entry.id || `entry-${index}`),
          originalPath: safeString(entry.originalPath || entry.targetPath || t('vault.unknown-path')),
          fileCount: Number(entry.fileCount || 0) || 0,
          totalBytes: Number(entry.totalBytes || 0) || 0,
          createdAt: safeString(entry.createdAt || ''),
        };
      }).slice(0, 50);
    }

    // 本地兜底动词键：只在事件没有携带后端 humanizeAuditEvent 产物时使用。
    // 事件类型与 plugin/guard.mjs、plugin/http-api.mjs、vault 还原写出的 type 逐字对齐。
    var EVENT_VERBS = [
      'blocked', 'ask-denied', 'guard-failure', 'monotonic-fallback-blocked',
      'config-relaxed', 'vault-restored', 'vault-deleted', 'allowed',
    ];

    function localTechnical(event) {
      return {
        type: safeString(event.type || ''),
        action: safeString(event.action || ''),
        agent: safeString(event.agent || ''),
        tool: safeString(event.tool || ''),
        mode: safeString(event.mode || ''),
      };
    }

    // R11：单一事实源＝后端 humanizeAuditEvent。readAuditFeed 把它的结果挂在 event.human 上
    // （{ schema, timeline, summary, diagnostics, text }）；也接受宿主把同一份产物平铺成
    // event.text / event.diagnostics / event.summary。原始审计事件自带 summary 但没有 text/diagnostics，
    // 不能据此误判为「后端已翻译」。
    function backendHumanized(event) {
      if (!event || typeof event !== 'object') return null;
      var nested = event.human && typeof event.human === 'object' ? event.human : null;
      var source = nested || event;
      var text = safeString(source.text);
      var summary = safeString(source.summary);
      var diagnostics = source.diagnostics && typeof source.diagnostics === 'object' ? source.diagnostics : null;
      if (!nested && text.length === 0 && !diagnostics) return null;
      var body = nested ? (summary || text) : (text || summary);
      if (body.length === 0) return null;
      return { body: body, diagnostics: diagnostics };
    }

    function humanizeEvent(item, t) {
      var event = item && typeof item === 'object' ? item : {};
      var stamp = formatTime(event.at || event.createdAt || event.timestamp, t);
      var backend = backendHumanized(event);
      var text;
      var technical;
      if (backend) {
        // 后端已翻译：这里只加时间戳，绝不再本地重算动词与位置拼一遍句子。
        text = `${stamp} ${backend.body}`;
        technical = backend.diagnostics || localTechnical(event);
      } else {
        var rawVerb = safeString(event.type || event.action || 'allowed').toLowerCase().replace(/[_\s]+/g, '-');
        var verb = EVENT_VERBS.indexOf(rawVerb) >= 0 ? t('event.verb.' + rawVerb) : t('event.verb.unknown');
        var where = safeString(event.location || event.zoneLabel || event.targetPath || '');
        var summary = safeString(event.message || event.summary || event.reason || verb);
        text = t('event.line', { time: stamp, verb: verb, summary: summary });
        if (where.length > 0) text += t('event.location', { where: where });
        technical = localTechnical(event);
      }
      return { id: safeString(event.id || event.entryId || text), text: text, technical: technical };
    }

    function normalizeEvents(payload) {
      var data = payload && typeof payload === 'object' ? payload : {};
      var raw = data.events || data.items || data.feed || [];
      if (!Array.isArray(raw)) raw = [];
      return raw.slice(0, 20);
    }

    function errorText(error, t) {
      var body = error && error.body && typeof error.body === 'object' ? error.body : null;
      var candidate = body && (body.error || body.message || body.reason || body.hint);
      if (typeof candidate === 'string' && candidate.length > 0) return candidate;
      var message = error && error.message ? safeString(error.message) : t('error.request-failed');
      if (error && error.status === 409) return t('error.conflict', { message: message });
      return message;
    }

    function api(path, options, t) {
      var config = options && typeof options === 'object' ? options : {};
      var method = config.method || 'GET';
      var init = { method: method, credentials: 'same-origin', headers: {} };
      if (method !== 'GET') {
        init.headers['Content-Type'] = 'application/json';
        init.headers['X-DSH-Guardian-UI'] = '1';
        init.body = JSON.stringify(config.body || {});
      }
      return fetch(API_PREFIX + path, init).then(function (response) {
        return response.text().then(function (text) {
          var parsed = null;
          try { parsed = text.length > 0 ? JSON.parse(text) : {}; } catch (error) { parsed = { error: t('error.bad-response') }; }
          if (!response.ok) {
            var failure = new Error(errorText({ status: response.status, body: parsed }, t));
            failure.status = response.status;
            failure.body = parsed;
            throw failure;
          }
          return parsed;
        });
      });
    }

    function getJson(path, t) { return api(path, { method: 'GET' }, t); }

    function postJson(path, body, t) { return api(path, { method: 'POST', body: body }, t); }

    function StateLine(props) {
      var t = props.t || fallbackTranslate;
      if (props.phase === 'loading') {
        return h('p', { className: 'guardian-state', role: 'status', 'data-state': 'loading', 'data-testid': props.testId }, props.loading || t('state.loading'));
      }
      if (props.phase === 'error') {
        return h('div', { className: 'guardian-inline-error', role: 'alert', 'data-state': 'error', 'data-testid': props.testId },
          h('span', { 'aria-hidden': 'true' }, '⚠ '),
          props.error || t('state.error'),
          props.onRetry ? h('button', { type: 'button', onClick: props.onRetry }, t('state.retry')) : null
        );
      }
      if (props.phase === 'empty') {
        return h('p', { className: 'guardian-state', 'data-state': 'empty', 'data-testid': props.testId }, props.empty || t('state.empty'));
      }
      return h('div', { 'data-state': 'success', 'data-testid': props.testId }, props.children);
    }

    function GuardianPanel(props) {
      ensureStyles();
      var slotProps = props && typeof props === 'object' ? props : {};
      var hostT = typeof slotProps.t === 'function' ? slotProps.t : null;
      var t = function (key, params) {
        var value = hostT ? hostT(key, params) : undefined;
        return typeof value === 'string' && value.length > 0 ? value : fallbackTranslate(key, params);
      };
      var statusState = useState({ phase: 'loading', data: normalizeStatus(null, t), error: '' }), status = statusState[0], setStatus = statusState[1];
      var vaultState = useState({ phase: 'loading', entries: [], error: '' }), vault = vaultState[0], setVault = vaultState[1];
      var eventsState = useState({ phase: 'loading', events: [], error: '' }), events = eventsState[0], setEvents = eventsState[1];
      var noticeState = useState({ kind: '', text: '' }), notice = noticeState[0], setNotice = noticeState[1];
      var busyState = useState(''), busy = busyState[0], setBusy = busyState[1];
      var restoreStage = useState(null), restore = restoreStage[0], setRestore = restoreStage[1];
      var conflictState = useState(null), conflict = conflictState[0], setConflict = conflictState[1];
      var directoryConfirm = useState(null), pendingRemove = directoryConfirm[0], setPendingRemove = directoryConfirm[1];
      var directoryError = useState(''), dirError = directoryError[0], setDirError = directoryError[1];
      var modeError = useState(''), modeErr = modeError[0], setModeError = modeError[1];
      var allowInput = useState(''), allowText = allowInput[0], setAllowText = allowInput[1];
      var protectedInput = useState(''), protectedText = protectedInput[0], setProtectedText = protectedInput[1];
      var reloadState = useState(0), reload = reloadState[0], setReload = reloadState[1];
      var vaultErrorState = useState(''), vaultError = vaultErrorState[0], setVaultError = vaultErrorState[1];
      var retentionInput = useState(''), retentionText = retentionInput[0], setRetentionText = retentionInput[1];
      var maxSizeInput = useState(''), maxSizeText = maxSizeInput[0], setMaxSizeText = maxSizeInput[1];
      var localeRevState = useState(0), localeRev = localeRevState[0], setLocaleRev = localeRevState[1];
      var currentMode = status.data.mode;
      var subscribeLocale = slotProps.subscribeLocale;

      useEffect(function () {
        if (typeof subscribeLocale !== 'function') return undefined;
        return subscribeLocale(function () { setLocaleRev(function (value) { return value + 1; }); });
      }, [subscribeLocale]);

      useEffect(function () {
        var active = true;
        setStatus({ phase: 'loading', data: normalizeStatus(null, t, status.data), error: '' });
        getJson('/status', t).then(function (data) {
          if (active) {
            var normalized = normalizeStatus(data, t, status.data);
            setStatus({ phase: 'success', data: normalized, error: '' });
            setRetentionText(String(normalized.vaultRetentionDays));
            setMaxSizeText(String(normalized.vaultMaxSizeGb));
          }
        }, function (error) {
          if (active) setStatus({ phase: 'error', data: normalizeStatus(null, t, status.data), error: errorText(error, t) });
        });
        return function () { active = false; };
      }, [reload]);

      useEffect(function () {
        var active = true;
        setVault({ phase: 'loading', entries: [], error: '' });
        getJson('/vault?limit=50', t).then(function (data) {
          if (active) setVault({ phase: 'success', entries: normalizeVault(data, t), error: '' });
        }, function (error) {
          if (active) setVault({ phase: 'error', entries: [], error: errorText(error, t) });
        });
        return function () { active = false; };
      }, [reload]);

      useEffect(function () {
        var active = true;
        setEvents({ phase: 'loading', events: [], error: '' });
        getJson('/events?limit=20', t).then(function (data) {
          if (active) setEvents({ phase: 'success', events: normalizeEvents(data), error: '' });
        }, function (error) {
          if (active) setEvents({ phase: 'error', events: [], error: errorText(error, t) });
        });
        return function () { active = false; };
      }, [reload]);

      function refresh() {
        setReload(function (value) { return value + 1; });
      }

      function toggleVault() {
        if (busy.length > 0) return;
        var next = !status.data.vaultEnabled;
        setBusy('vault-toggle');
        setVaultError('');
        setNotice({ kind: '', text: '' });
        postJson('/config', { vaultEnabled: next }, t).then(function (data) {
          var payload = data && typeof data === 'object' ? data : {};
          var merged = normalizeStatus(payload, t, status.data);
          if (payload.ok === false || merged.vaultEnabled !== next) {
            setVaultError(t('vault.settings.mismatch'));
            setStatus({ phase: 'success', data: merged, error: '' });
            setRetentionText(String(merged.vaultRetentionDays));
            setMaxSizeText(String(merged.vaultMaxSizeGb));
          } else {
            setStatus({ phase: 'success', data: merged, error: '' });
            setNotice({ kind: 'success', text: t('vault.settings.toggled', { state: next ? t('vault.settings.enabled') : t('vault.settings.disabled') }) });
          }
        }, function (error) {
          setVaultError(errorText(error, t));
        }).then(function () { setBusy(''); });
      }

      function saveVaultSettings() {
        if (busy.length > 0) return;
        var retentionRaw = safeString(retentionText).trim();
        var maxSizeRaw = safeString(maxSizeText).trim();
        if (retentionRaw.length === 0 || maxSizeRaw.length === 0) {
          setVaultError(t('vault.settings.bad-retention'));
          return;
        }
        var retention = Number(retentionRaw);
        var maxSize = Number(maxSizeRaw);
        if (!Number.isInteger(retention) || retention < 1 || retention > 90) {
          setVaultError(t('vault.settings.bad-retention'));
          return;
        }
        if (!Number.isFinite(maxSize) || maxSize < 0.1 || maxSize > 100) {
          setVaultError(t('vault.settings.bad-maxsize'));
          return;
        }
        setBusy('vault-settings');
        setVaultError('');
        setNotice({ kind: '', text: '' });
        postJson('/config', { vaultRetentionDays: retention, vaultMaxSizeGb: maxSize }, t).then(function (data) {
          var payload = data && typeof data === 'object' ? data : {};
          var merged = normalizeStatus(payload, t, status.data);
          if (payload.ok === false || merged.vaultRetentionDays !== retention || merged.vaultMaxSizeGb !== maxSize) {
            setVaultError(t('vault.settings.mismatch'));
            setStatus({ phase: 'success', data: merged, error: '' });
            setRetentionText(String(merged.vaultRetentionDays));
            setMaxSizeText(String(merged.vaultMaxSizeGb));
          } else {
            setStatus({ phase: 'success', data: merged, error: '' });
            setNotice({ kind: 'success', text: t('vault.settings.saved') });
          }
        }, function (error) {
          setVaultError(errorText(error, t));
        }).then(function () { setBusy(''); });
      }

      function chooseMode(nextMode) {
        // 状态读不到时 currentMode 只是本地默认值，不能拿它当「已经就是这个档位」而静默吞掉点击。
        if (busy.length > 0) return;
        if (status.phase === 'success' && nextMode === currentMode) return;
        setBusy('mode:' + nextMode);
        setModeError('');
        setNotice({ kind: '', text: '' });
        postJson('/config', { mode: nextMode }, t).then(function (data) {
          var payload = data && typeof data === 'object' ? data : {};
          var merged = normalizeStatus(payload, t);
          // R12：只认服务端回报的 config.mode。拿不到一致答复＝没切换成功，绝不乐观伪报成功。
          if (payload.ok === false || merged.mode !== nextMode) {
            setModeError(t('mode.switch-failed', { actual: modeInfo(merged.mode, t).label, expected: modeInfo(nextMode, t).label }));
            setStatus({ phase: 'success', data: merged, error: '' });
            setNotice({ kind: '', text: '' });
            refresh();
            return;
          }
          setStatus({ phase: 'success', data: merged, error: '' });
          setNotice({ kind: 'success', text: t('mode.switched', { mode: modeInfo(nextMode, t).label }) });
          refresh();
        }, function (error) {
          // 请求失败（含网络拒绝）：档位停留在上一次的服务端事实，错误就地回显。
          setModeError(errorText(error, t));
          refresh();
        }).then(function () { setBusy(''); });
      }

      function requestRestore(entry, targetPath) {
        if (!entry || busy.length > 0) return;
        setBusy('restore:' + entry.entryId);
        setNotice({ kind: '', text: '' });
        setConflict(null);
        var body = { entryId: entry.entryId };
        if (targetPath) body.targetPath = targetPath;
        postJson('/vault/restore', body, t).then(function (data) {
          var restoredTo = (data && typeof data.targetPath === 'string' && data.targetPath.length > 0)
            ? data.targetPath
            : (targetPath || entry.originalPath);
          setRestore(null);
          setNotice({ kind: 'success', text: t('restore.success', { path: restoredTo }) });
          refresh();
        }, function (error) {
          var bodyError = error && error.body && typeof error.body === 'object' ? error.body : null;
          if (error && error.status === 409 && bodyError && bodyError.suggestedPath) {
            setConflict({ entry: entry, suggestedPath: safeString(bodyError.suggestedPath) });
            setRestore(null);
            setNotice({ kind: 'warning', text: t('restore.conflict-notice') });
          } else {
            setNotice({ kind: 'error', text: errorText(error, t) });
          }
        }).then(function () { setBusy(''); });
      }

      function patchConfig(patch, successText) {
        setBusy('config');
        setDirError('');
        setNotice({ kind: '', text: '' });
        var expectedRoots = Array.isArray(patch.allowRoots) || Array.isArray(patch.protectedRoots);
        return postJson('/config', patch, t).then(function () {
          if (expectedRoots) {
            var nextStatus = normalizeStatus(status.data, t);
            if (Array.isArray(patch.allowRoots)) nextStatus.allowRoots = patch.allowRoots.slice();
            if (Array.isArray(patch.protectedRoots)) nextStatus.protectedRoots = patch.protectedRoots.slice();
            setStatus({ phase: 'success', data: nextStatus, error: '' });
          }
          setPendingRemove(null);
          setNotice({ kind: 'success', text: successText });
          refresh();
        }, function (error) {
          setDirError(errorText(error, t));
        }).then(function () { setBusy(''); });
      }

      function addDirectory(kind, text, setter) {
        var value = safeString(text).trim();
        if (value.length === 0) {
          setDirError(t('dir.empty-path'));
          return;
        }
        var field = kind === 'allow' ? 'allowRoots' : 'protectedRoots';
        var next = status.data[field].slice();
        if (next.indexOf(value) >= 0) {
          setDirError(t('dir.duplicate'));
          return;
        }
        next.push(value);
        var patch = {};
        patch[field] = next;
        setter('');
        patchConfig(patch, t(kind === 'allow' ? 'dir.added-allow' : 'dir.added-protected'));
      }

      function confirmRemove(kind, value) {
        var field = kind === 'allow' ? 'allowRoots' : 'protectedRoots';
        var next = status.data[field].filter(function (item) { return item !== value; });
        var patch = {};
        patch[field] = next;
        patchConfig(patch, t(kind === 'allow' ? 'dir.removed-allow' : 'dir.removed-protected'));
      }

      function directoryGroup(kind, values, text, setter, testId) {
        var title = t(kind === 'allow' ? 'dir.allow.title' : 'dir.protected.title');
        var description = t(kind === 'allow' ? 'dir.allow.lede' : 'dir.protected.lede');
        var buttons = values.map(function (value) {
          var isPending = !!pendingRemove && pendingRemove.kind === kind && pendingRemove.value === value;
          return h('li', { className: 'guardian-list-item', key: `${kind}:${value}` },
            h('span', { className: 'guardian-path' }, value),
            isPending
              ? h('div', { className: 'guardian-actions' },
                  h('button', {
                    type: 'button',
                    'data-testid': `${kind}-confirm:${value}`,
                    onClick: function () { confirmRemove(kind, value); },
                  }, t('dir.confirm-remove')),
                  h('button', { type: 'button', onClick: function () { setPendingRemove(null); } }, t('common.cancel'))
                )
              : h('div', { className: 'guardian-actions' },
                  h('button', {
                    type: 'button',
                    'data-testid': `${kind}-remove:${value}`,
                    onClick: function () { setPendingRemove({ kind: kind, value: value }); },
                  }, t('dir.remove'))
                )
          );
        });
        return h('div', { className: 'guardian-section', 'data-section': kind },
          h('h3', null, title),
          h('p', { className: 'guardian-lede' }, description),
          h('div', { className: 'guardian-row' },
            h('input', {
              type: 'text',
              value: text,
              'aria-label': t('dir.path-label', { title: title }),
              'data-testid': `${kind}-input`,
              onChange: function (event) { setter(event && event.target ? event.target.value : ''); },
            }),
            h('button', {
              type: 'button',
              'data-testid': `${kind}-add`,
              disabled: busy.length > 0,
              onClick: function () { addDirectory(kind, text, setter); },
            }, t('dir.add'))
          ),
          h(StateLine, {
            phase: values.length > 0 ? 'success' : 'empty',
            empty: t(kind === 'allow' ? 'dir.empty.allow' : 'dir.empty.protected'),
            testId: `${kind}-list-state`,
            t: t,
          }, h('ul', { className: 'guardian-list' }, buttons)),
          dirError ? h('p', { className: 'guardian-inline-error', role: 'alert', 'data-testid': `${testId}-error` }, '⚠ ', dirError) : null
        );
      }

      return h('section', { className: 'dsh-guardian-panel', 'data-testid': 'guardian-panel' },
        h('header', { className: 'guardian-head' },
          h('h2', null, t('app.title')),
          h('p', { className: 'guardian-lede' }, t('app.lede'))
        ),
        // 与 R13 同一条纪律：/status 读不到时，档位卡片不代表服务器真实状态，必须当面说清。
        status.phase === 'error' ? h('p', {
          className: 'guardian-inline-error',
          role: 'alert',
          'data-testid': 'status-error',
        }, '⚠ ', t('status.read-failed', { error: status.error || t('status.unknown-reason') })) : null,
        h('div', { className: 'guardian-hero', 'data-testid': 'mode-hero' },
          h('span', { className: 'guardian-hero-label' }, t('mode.step')),
          h('h3', null, t('mode.question')),
          h('p', null, t('mode.hint')),
          h('div', { className: 'guardian-mode-grid', role: 'group', 'aria-label': t('mode.group-label'), 'data-testid': 'mode-grid' },
            ['balanced', 'strict', 'observe'].map(function (value) {
              var item = modeInfo(value, t);
              var selected = value === currentMode;
              return h('button', {
                type: 'button',
                key: item.value,
                className: 'guardian-mode-card',
                'data-mode': item.value,
                'data-selected': selected ? 'true' : 'false',
                'data-role': selected ? 'primary' : 'option',
                'aria-pressed': selected,
                disabled: busy.length > 0,
                'data-testid': `mode-${item.value}`,
                onClick: function () { chooseMode(item.value); },
              },
                h('span', { className: 'guardian-mode-check', 'aria-hidden': 'true' }, selected ? '✓' : ''),
                h('strong', null, item.label),
                h('span', { className: 'guardian-mode-badge' }, item.badge),
                h('span', null, item.description)
              );
            })
          ),
          modeErr ? h('p', { className: 'guardian-inline-error', role: 'alert', 'data-testid': 'mode-error' }, '⚠ ', modeErr) : null
        ),
        notice.text ? h('p', {
          className: notice.kind === 'error' ? 'guardian-inline-error' : (notice.kind === 'warning' ? 'guardian-inline-warning' : 'guardian-success'),
          role: notice.kind === 'error' ? 'alert' : 'status',
          'data-testid': 'notice',
        }, notice.text) : null,
        h('section', { className: 'guardian-section', 'data-section': 'vault' },
          h('h3', null, t('vault.title')),
          h('p', { className: 'guardian-lede' }, t('vault.lede')),
          h('div', { className: 'guardian-row', 'data-testid': 'vault-settings' },
            h('span', { 'data-testid': 'vault-usage' }, t('vault.settings.usage', {
              count: status.data.vaultCount,
              used: formatBytes(status.data.vaultBytes, t),
              quota: status.data.vaultMaxSizeGb + ' GB',
              days: status.data.vaultRetentionDays,
            })),
            h('button', {
              type: 'button',
              'data-testid': 'vault-enabled-toggle',
              'data-enabled': status.data.vaultEnabled ? 'true' : 'false',
              'aria-pressed': status.data.vaultEnabled,
              disabled: busy.length > 0,
              onClick: toggleVault,
            }, status.data.vaultEnabled ? t('vault.settings.toggle.disable') : t('vault.settings.toggle.enable')),
            h('input', {
              type: 'number',
              min: 1,
              max: 90,
              step: 1,
              value: retentionText,
              'aria-label': t('vault.settings.retention-label'),
              'data-testid': 'vault-retention-input',
              onChange: function (event) { setRetentionText(event && event.target ? event.target.value : ''); },
            }),
            h('input', {
              type: 'number',
              min: 0.1,
              max: 100,
              step: 0.1,
              value: maxSizeText,
              'aria-label': t('vault.settings.maxsize-label'),
              'data-testid': 'vault-maxsize-input',
              onChange: function (event) { setMaxSizeText(event && event.target ? event.target.value : ''); },
            }),
            h('button', {
              type: 'button',
              'data-testid': 'vault-settings-save',
              disabled: busy.length > 0,
              onClick: saveVaultSettings,
            }, t('vault.settings.save')),
            !status.data.vaultEnabled ? h('p', {
              className: 'guardian-inline-warning',
              'data-testid': 'vault-disabled-notice',
            }, t('vault.settings.disabled-notice')) : null,
            vaultError ? h('p', {
              className: 'guardian-inline-error',
              role: 'alert',
              'data-testid': 'vault-settings-error',
            }, '⚠ ', vaultError) : null
          ),
          h(StateLine, {
            phase: vault.phase === 'success' && vault.entries.length === 0 ? 'empty' : vault.phase,
            error: vault.error,
            empty: t('vault.empty'),
            onRetry: function () { refresh(); },
            testId: 'vault-state',
            t: t,
          }, h('ul', { className: 'guardian-list' }, vault.entries.map(function (entry) {
            var inConfirm = !!restore && restore.entryId === entry.entryId && !restore.confirmed;
            var inConflict = !!conflict && conflict.entry.entryId === entry.entryId;
            return h('li', { className: 'guardian-list-item', key: entry.entryId, 'data-entry': entry.entryId },
              h('strong', null, entry.originalPath),
              h('span', { className: 'guardian-path' }, t('vault.entry-meta', {
                count: entry.fileCount,
                size: formatBytes(entry.totalBytes, t),
                time: formatTime(entry.createdAt, t),
              })),
              inConfirm ? h('div', { className: 'guardian-actions' },
                h('button', {
                  type: 'button',
                  'data-testid': `restore-confirm:${entry.entryId}`,
                  onClick: function () { setRestore({ entryId: entry.entryId, entry: entry, confirmed: true }); requestRestore(entry, ''); },
                }, t('restore.confirm-original')),
                h('button', { type: 'button', onClick: function () { setRestore(null); } }, t('common.cancel'))
              ) : h('div', { className: 'guardian-actions' },
                h('button', {
                  type: 'button',
                  'data-testid': `restore:${entry.entryId}`,
                  disabled: busy.length > 0,
                  onClick: function () { setRestore({ entryId: entry.entryId, entry: entry, confirmed: false }); setConflict(null); },
                }, t('restore.action'))
              ),
              inConflict ? h('div', { className: 'guardian-inline-warning', 'data-testid': `restore-conflict:${entry.entryId}` },
                h('p', null, t('restore.conflict-title')),
                h('span', { className: 'guardian-path' }, conflict.suggestedPath),
                h('div', { className: 'guardian-actions' },
                  h('button', {
                    type: 'button',
                    'data-testid': `restore-suggested:${entry.entryId}`,
                    disabled: busy.length > 0,
                    onClick: function () { requestRestore(entry, conflict.suggestedPath); },
                  }, t('restore.suggested')),
                  h('button', { type: 'button', onClick: function () { setConflict(null); } }, t('common.cancel'))
                )
              ) : null
            );
          })))
        ),
        h('section', { className: 'guardian-section', 'data-section': 'events' },
          h('h3', null, t('events.title')),
          h('p', { className: 'guardian-lede' }, t('events.lede')),
          h(StateLine, {
            phase: events.phase === 'success' && events.events.length === 0 ? 'empty' : events.phase,
            error: events.error,
            empty: t('events.empty'),
            onRetry: function () { refresh(); },
            testId: 'events-state',
            t: t,
          }, h('ul', { className: 'guardian-list' }, events.events.map(function (rawEvent) {
            var event = humanizeEvent(rawEvent, t);
            return h('li', { className: 'guardian-list-item', key: event.id },
              h('p', null, event.text),
              h('details', { 'data-testid': 'event-details' },
                h('summary', null, t('events.details')),
                h('pre', null, JSON.stringify(event.technical, null, 2))
              )
            );
          })))
        ),
        directoryGroup('allow', status.data.allowRoots, allowText, setAllowText, 'allow-directory'),
        directoryGroup('protected', status.data.protectedRoots, protectedText, setProtectedText, 'protected-directory'),
        slotProps.standalone ? h('p', { className: 'guardian-lede' }, t('panel.standalone-hint')) : null
      );
    }

    // R13：摘要是「服务端实况」，拿不到就明说不可用，绝不伪装成安全的默认值。
    // 两个常量保留为 zh 回退形态（缺 locale 时用），有 locale 时由 t() 动态输出。
    var SUMMARY_UNAVAILABLE = '安全守卫 · 状态暂不可用';
    var SUMMARY_LOADING = '安全守卫 · 正在读取…';

    function SummaryView(props) {
      var slotProps = props && typeof props === 'object' ? props : {};
      var hostT = typeof slotProps.t === 'function' ? slotProps.t : null;
      var t = function (key, params) {
        var value = hostT ? hostT(key, params) : undefined;
        return typeof value === 'string' && value.length > 0 ? value : fallbackTranslate(key, params);
      };
      ensureStyles();
      var summary = useState({ phase: 'loading', mode: '', count: 0, ready: false });
      var localeRevState = useState(0);
      var subscribeLocale = slotProps.subscribeLocale;
      useEffect(function () {
        if (typeof subscribeLocale !== 'function') return undefined;
        return subscribeLocale(function () { localeRevState[1](function (value) { return value + 1; }); });
      }, [subscribeLocale]);
      useEffect(function () {
        var active = true;
        getJson('/status', t).then(function (data) {
          if (!active) return;
          var normalized = normalizeStatus(data, t);
          summary[1]({ phase: 'success', mode: normalized.mode, count: normalized.vaultCount, ready: true });
        }, function () {
          if (active) summary[1]({ phase: 'error', mode: '', count: 0, ready: true });
        });
        return function () { active = false; };
      }, []);
      var state = summary[0];
      var text = t('summary.loading') || SUMMARY_LOADING;
      if (state.phase === 'error') text = t('summary.unavailable') || SUMMARY_UNAVAILABLE;
      else if (state.phase === 'success') text = t('summary.ready', { mode: modeInfo(state.mode, t).label, count: state.count });
      return h('span', {
        'data-testid': 'guardian-summary',
        'data-state': state.phase,
        role: state.phase === 'error' ? 'alert' : 'status',
      }, text);
    }

    function RowConfig(props) {
      var slotProps = props && typeof props === 'object' ? props : {};
      if (slotProps.view === 'summary') return h(SummaryView, slotProps);
      return h(GuardianPanel, slotProps);
    }

    function BundleConfig(props) {
      return h(GuardianPanel, Object.assign({}, props || {}, { standalone: true }));
    }

    function SettingsSection(props) {
      return h(GuardianPanel, props || {});
    }

    function apply(ctx) {
      var logger = ctx && ctx.logger ? ctx.logger : null;
      var disposers = [];
      var disposed = false;
      liveInstances += 1;
      function warn(message, error) {
        try { if (logger && typeof logger.warn === 'function') logger.warn(message, error); } catch (ignored) { /* 不因日志失败阻断 UI */ }
      }
      function remember(dispose) {
        if (typeof dispose === 'function' && disposers.indexOf(dispose) < 0) disposers.push(dispose);
      }
      function registerSlot(name, options, component) {
        try {
          if (!ctx || !ctx.slots || typeof ctx.slots.inject !== 'function' || typeof ctx.slots.register !== 'function') {
            warn(`[dsh-guardian] 无法挂载 ${name}：宿主缺少 slots.inject / slots.register。`);
            return;
          }
          var stop = ctx.slots.inject(name, function () {
            try {
              var disposeOne = ctx.slots.register(Object.assign({ name: name }, options), component);
              remember(disposeOne);
              return disposeOne;
            } catch (error) {
              warn(`[dsh-guardian] 槽位 ${name} 注册失败：`, error);
              return function () {};
            }
          });
          remember(stop);
        } catch (error) {
          warn(`[dsh-guardian] 槽位 ${name} 挂载失败：`, error);
        }
      }

      // locale 绑定：有注入就用宿主词典（live 跟随语言切换），缺失或异常时回退 zh 词典。
      var translate = fallbackTranslate;
      var contextLocale = ctx && ctx.locale && typeof ctx.locale === 'object' ? ctx.locale : null;
      var locale = contextLocale && typeof contextLocale.register === 'function' && typeof contextLocale.bind === 'function' ? contextLocale : null;
      var sectionLabel = function () { return translate('settings.title'); };
      if (locale) {
        try {
          remember(locale.register(I18N_NS, DICT));
          var bound = locale.bind(I18N_NS);
          if (typeof bound === 'function') {
            translate = function (key, params) {
              var value = bound(key, params);
              return typeof value === 'string' && value.length > 0 ? value : fallbackTranslate(key, params);
            };
          }
          sectionLabel = function () { return translate('settings.title'); };
        } catch (error) {
          warn('[dsh-guardian] 本地化注册失败，回退中文标签：', error);
        }
      }

      // 三个槽位的组件统一接收 t：宿主 refresh slot 时用新 t 重渲染；
      // subscribeLocale 让组件在语言切换时无需宿主刷新即可自体重渲染。
      var subscribeLocale = contextLocale && typeof contextLocale.subscribe === 'function'
        ? function (callback) { return contextLocale.subscribe(callback); }
        : null;
      function withT(component) {
        return function (props) {
          var slotProps = Object.assign({}, props || {});
          var hostT = slotProps.t;
          if (typeof hostT === 'function') {
            slotProps.t = function (key, params) {
              var value = hostT(key, params);
              return typeof value === 'string' && value.length > 0 ? value : translate(key, params);
            };
          } else {
            slotProps.t = translate;
          }
          if (subscribeLocale) slotProps.subscribeLocale = subscribeLocale;
          return h(component, slotProps);
        };
      }
      var localeOption = contextLocale ? { locale: I18N_NS } : {};

      registerSlot('plugins.row.config', Object.assign({ key: PKG_ID + '#dsh-guardian' }, localeOption), withT(RowConfig));
      registerSlot('plugins.bundle.config', Object.assign({ key: PKG_ID }, localeOption), withT(BundleConfig));
      registerSlot('settings.section', Object.assign({ id: 'dsh-guardian', order: 75, label: sectionLabel }, localeOption), withT(SettingsSection));

      function dispose() {
        if (disposed) return; // 幂等：Cordis 与旧的 handle.dispose() 调用方式可能各调一次。
        disposed = true;
        for (var i = disposers.length - 1; i >= 0; i -= 1) {
          try { disposers[i](); } catch (error) { warn('[dsh-guardian] 客户端面板卸载失败：', error); }
        }
        disposers.length = 0;
        // R14：引用计数归零（最后一个实例卸载）才摘除本实例注入的 <style>，仍在用的实例保留样式。
        liveInstances -= 1;
        if (liveInstances <= 0) {
          liveInstances = 0;
          releaseStyles();
        }
      }
      // 真 Cordis _execute 只接受函数作为 effect 返回值；暴露 .dispose 兼容旧单测调用方式。
      Object.assign(dispose, { dispose: dispose });
      return dispose;
    }

    exports.apply = apply;
    exports.inject = ['slots', 'locale'];
    exports.API_PREFIX = API_PREFIX;
    return module.exports;
  },
});
})();
