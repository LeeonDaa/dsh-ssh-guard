/**
 * SSH Guard browser half.
 *
 * A compact shield control in the composer tool row opens a session-scoped
 * policy dialog. The dialog talks to the host route registered by `index.js`;
 * it never stores policy in browser state beyond the current page.
 */

window.__ModuleLoader__.load({
  id: 'dsh-ssh-guard',
  factory(require) {
    const React = require('react')
    let ReactDOM = null
    try {
      ReactDOM = require('react-dom')
    } catch {
      ReactDOM = null
    }

    const h = React.createElement
    const NS = 'ssh-guard'
    const DICT = {
      en: {
        button: 'SSH Guard',
        buttonShort: 'SSH',
        title: 'SSH Guard',
        subtitle: 'Guard this session’s remote development environment.',
        close: 'Close',
        save: 'Save policy',
        saving: 'Saving…',
        test: 'Test connection',
        testing: 'Testing…',
        remove: 'Remove policy',
        removing: 'Removing…',
        cancel: 'Cancel',
        protection: 'Protection',
        protectionOn: 'On',
        protectionOff: 'Off',
        protectionHint: 'When on, every remote action is checked and direct SSH through local shell tools is blocked.',
        readOnly: 'Read-only',
        readOnlyHint: 'Disable remote commands and writes; reads and listings stay available.',
        strict: 'Strict allow-list',
        strictHint: 'Remote commands and writes require an explicit allow rule.',
        host: 'Host',
        hostPlaceholder: 'dev.example.com or an SSH alias',
        port: 'Port',
        user: 'User',
        userPlaceholder: 'developer',
        workdir: 'Remote workspace',
        workdirPlaceholder: '/home/developer/project',
        container: 'Container',
        containerPlaceholder: 'Optional container name',
        runtime: 'Container runtime',
        identityFile: 'Identity file',
        identityHint: 'Optional absolute path. Leave blank to use the SSH agent and SSH config.',
        rules: 'Rules',
        rulesHelp: 'One rule per line: kind action pattern. kind is deny, ask or allow; action is exec, read, write or any; pattern is a JavaScript regular expression. Lines starting with # are ignored.',
        rulesPlaceholder: 'deny any /etc/\nallow exec ^(pnpm|npm) (test|build|lint)\nask exec ^git push\\b',
        builtins: 'Built-in rules',
        builtinsHint: 'These are always enforced when protection is on, except that an explicit allow rule may turn a built-in confirmation into an allow.',
        audit: 'Recent guarded actions',
        auditEmpty: 'No guarded remote actions yet.',
        testResult: 'Connection test',
        connected: 'Connected',
        failed: 'Failed',
        saved: 'Policy saved.',
        error: 'SSH Guard error',
        inherited: 'This session inherits a policy. Saving creates a session-specific override.',
        vaultError: 'The policy vault failed authentication.',
        notConfigured: 'No policy is configured for this session yet.',
        on: 'on',
        off: 'off',
        confirmRemove: 'Remove this session’s SSH Guard policy? The remote environment stays untouched.',
        removeHint: 'Removing the policy disables the guarded tools and the bypass tripwire for this session.',
        loading: 'Loading policy…',
        workspace: 'workspace',
        policy: 'policy',
        target: 'target',
        exit: 'exit',
        decision: 'decision',
        action: 'action',
        noRules: 'No user rules. Built-in rules still apply.',
        hostRequired: 'Host, user and workspace are required.',
        invalidPort: 'Port must be an integer between 1 and 65535.',
        removePolicy: 'Remove policy',
        rulesCount: '{count} rule(s)',
      },
      zh: {
        button: 'SSH 守卫',
        buttonShort: 'SSH',
        title: 'SSH 守卫',
        subtitle: '守卫当前会话的远程开发环境。',
        close: '关闭',
        save: '保存策略',
        saving: '保存中…',
        test: '测试连接',
        testing: '测试中…',
        remove: '移除策略',
        removing: '移除中…',
        cancel: '取消',
        protection: '保护开关',
        protectionOn: '开',
        protectionOff: '关',
        protectionHint: '开启后，每个远程操作都会经过策略检查，本地 shell 里的直接 SSH 会被拦截。',
        readOnly: '只读',
        readOnlyHint: '禁止远程命令和写入，仍可读取和列目录。',
        strict: '严格允许列表',
        strictHint: '远程命令和写入必须匹配显式 allow 规则。',
        host: '主机',
        hostPlaceholder: 'dev.example.com 或 SSH 别名',
        port: '端口',
        user: '用户',
        userPlaceholder: 'developer',
        workdir: '远程工作目录',
        workdirPlaceholder: '/home/developer/project',
        container: '容器',
        containerPlaceholder: '可选，容器名',
        runtime: '容器运行时',
        identityFile: '私钥文件',
        identityHint: '可选，绝对路径。留空则使用 SSH agent 和 SSH 配置。',
        rules: '限制规则',
        rulesHelp: '每行一条：类型 动作 模式。类型为 deny、ask、allow；动作为 exec、read、write、any；模式是 JavaScript 正则。# 开头的行会被忽略。',
        rulesPlaceholder: 'deny any /etc/\nallow exec ^(pnpm|npm) (test|build|lint)\nask exec ^git push\\b',
        builtins: '内置规则',
        builtinsHint: '保护开启时始终生效；显式 allow 规则可以把内置的确认规则改为放行。',
        audit: '最近的受控操作',
        auditEmpty: '还没有受控的远程操作。',
        testResult: '连接测试',
        connected: '连接成功',
        failed: '失败',
        saved: '策略已保存。',
        error: 'SSH 守卫错误',
        inherited: '当前会话继承了一份策略。保存会创建当前会话的覆盖配置。',
        vaultError: '策略文件未通过完整性校验。',
        notConfigured: '当前会话还没有配置策略。',
        on: '开',
        off: '关',
        confirmRemove: '移除当前会话的 SSH 守卫策略？远端环境不会被修改。',
        removeHint: '移除策略后，守卫工具和绕过拦截都会停用。',
        loading: '正在加载策略…',
        workspace: '工作目录',
        policy: '策略',
        target: '目标',
        exit: '退出码',
        decision: '结果',
        action: '动作',
        noRules: '没有用户规则，内置规则仍然生效。',
        hostRequired: '主机、用户和工作目录都是必填项。',
        invalidPort: '端口必须是 1 到 65535 之间的整数。',
        removePolicy: '移除策略',
        rulesCount: '{count} 条规则',
      },
    }

    const CSS = `
.dsh-sg-trigger{display:inline-flex;align-items:center;gap:6px;height:32px;padding:0 8px;border:none;border-radius:999px;background:transparent;color:var(--dsw-alias-label-secondary);cursor:pointer;font:inherit;font-size:12px;line-height:1;white-space:nowrap}
.dsh-sg-trigger:hover{background:var(--dsw-alias-bg-layer-2);color:var(--dsw-alias-label-primary)}
.dsh-sg-trigger:focus-visible{outline:2px solid var(--dsw-alias-brand-primary);outline-offset:2px}
.dsh-sg-trigger-icon{display:block;flex:none}
.dsh-sg-dot{width:7px;height:7px;border-radius:50%;background:var(--dsw-alias-state-idle-primary);flex:none}
.dsh-sg-dot[data-state=on]{background:var(--dsw-alias-state-success-primary)}
.dsh-sg-dot[data-state=warn]{background:var(--dsw-alias-state-warn-primary)}
.dsh-sg-dot[data-state=error]{background:var(--dsw-alias-state-error-primary)}
@media (max-width:720px){.dsh-sg-trigger-label{display:none}}
.dsh-sg-overlay{position:fixed;inset:0;z-index:9999;display:flex;align-items:center;justify-content:center;padding:24px;background:color-mix(in srgb,var(--dsw-alias-bg-base) 35%,transparent);backdrop-filter:blur(6px)}
.dsh-sg-panel{box-sizing:border-box;width:min(760px,100%);max-height:min(880px,calc(100vh - 48px));overflow:auto;background:var(--dsw-alias-bg-layer-1);color:var(--dsw-alias-label-primary);border:1px solid var(--dsw-alias-border-l2);border-radius:14px;box-shadow:0 24px 70px color-mix(in srgb,var(--dsw-alias-bg-base) 70%,transparent);padding:20px}
.dsh-sg-header{display:flex;align-items:flex-start;gap:12px;margin-bottom:16px}
.dsh-sg-header-icon{display:grid;place-items:center;width:38px;height:38px;border-radius:10px;background:color-mix(in srgb,var(--dsw-alias-brand-primary) 14%,transparent);color:var(--dsw-alias-brand-primary);flex:none}
.dsh-sg-header-text{min-width:0;flex:1}
.dsh-sg-title{font-size:16px;font-weight:600;line-height:22px;margin:0}
.dsh-sg-subtitle{font-size:12px;line-height:18px;color:var(--dsw-alias-label-secondary);margin:2px 0 0}
.dsh-sg-close{display:grid;place-items:center;width:30px;height:30px;border:none;border-radius:8px;background:transparent;color:var(--dsw-alias-label-secondary);cursor:pointer;flex:none}
.dsh-sg-close:hover{background:var(--dsw-alias-bg-layer-2);color:var(--dsw-alias-label-primary)}
.dsh-sg-notice{border:1px solid var(--dsw-alias-border-l1);background:var(--dsw-alias-bg-layer-2);border-radius:10px;padding:10px 12px;font-size:12px;line-height:18px;color:var(--dsw-alias-label-secondary);margin:0 0 14px}
.dsh-sg-notice[data-tone=warn]{border-color:color-mix(in srgb,var(--dsw-alias-state-warn-primary) 45%,var(--dsw-alias-border-l1));background:color-mix(in srgb,var(--dsw-alias-state-warn-primary) 10%,var(--dsw-alias-bg-layer-2))}
.dsh-sg-notice[data-tone=error]{border-color:color-mix(in srgb,var(--dsw-alias-state-error-primary) 45%,var(--dsw-alias-border-l1));background:color-mix(in srgb,var(--dsw-alias-state-error-primary) 10%,var(--dsw-alias-bg-layer-2))}
.dsh-sg-switch-row{display:flex;align-items:center;gap:12px;padding:10px 12px;border:1px solid var(--dsw-alias-border-l1);border-radius:10px;margin-bottom:14px}
.dsh-sg-switch-copy{flex:1;min-width:0}
.dsh-sg-switch-title{font-size:13px;font-weight:600;line-height:18px}
.dsh-sg-switch-hint{font-size:12px;line-height:17px;color:var(--dsw-alias-label-secondary);margin-top:1px}
.dsh-sg-switch{position:relative;width:38px;height:22px;border-radius:999px;border:1px solid var(--dsw-alias-border-l2);background:var(--dsw-alias-bg-base);cursor:pointer;padding:0;flex:none}
.dsh-sg-switch[aria-checked=true]{background:color-mix(in srgb,var(--dsw-alias-brand-primary) 75%,var(--dsw-alias-bg-base));border-color:var(--dsw-alias-brand-primary)}
.dsh-sg-switch-knob{position:absolute;top:2px;left:2px;width:16px;height:16px;border-radius:50%;background:var(--dsw-alias-label-secondary);transition:transform .15s ease}
.dsh-sg-switch[aria-checked=true] .dsh-sg-switch-knob{transform:translateX(16px);background:var(--dsw-alias-bg-base)}
.dsh-sg-grid{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr);gap:12px}
.dsh-sg-field{display:flex;flex-direction:column;gap:5px;min-width:0}
.dsh-sg-field[data-span=2]{grid-column:1 / -1}
.dsh-sg-label{font-size:12px;font-weight:600;line-height:16px;color:var(--dsw-alias-label-secondary)}
.dsh-sg-input,.dsh-sg-select,.dsh-sg-textarea{box-sizing:border-box;width:100%;border:1px solid var(--dsw-alias-border-l1);border-radius:8px;background:var(--dsw-alias-bg-base);color:var(--dsw-alias-label-primary);font:inherit;font-size:13px;line-height:20px;padding:6px 8px}
.dsh-sg-input:focus,.dsh-sg-select:focus,.dsh-sg-textarea:focus{outline:none;border-color:var(--dsw-alias-brand-primary)}
.dsh-sg-textarea{resize:vertical;min-height:108px;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12px;line-height:19px}
.dsh-sg-help{font-size:11px;line-height:16px;color:var(--dsw-alias-label-secondary)}
.dsh-sg-toggles{display:flex;flex-wrap:wrap;gap:10px;margin:14px 0}
.dsh-sg-toggle{display:flex;align-items:flex-start;gap:8px;padding:9px 11px;border:1px solid var(--dsw-alias-border-l1);border-radius:9px;background:var(--dsw-alias-bg-layer-2);min-width:220px;flex:1}
.dsh-sg-toggle input{margin:2px 0 0;accent-color:var(--dsw-alias-brand-primary)}
.dsh-sg-toggle-copy{min-width:0}
.dsh-sg-toggle-title{font-size:12px;font-weight:600;line-height:17px}
.dsh-sg-toggle-hint{font-size:11px;line-height:15px;color:var(--dsw-alias-label-secondary)}
.dsh-sg-section-title{display:flex;align-items:center;gap:8px;font-size:13px;font-weight:600;line-height:18px;margin:16px 0 6px}
.dsh-sg-section-help{font-size:11px;line-height:16px;color:var(--dsw-alias-label-secondary);margin:0 0 8px}
.dsh-sg-chips{display:flex;flex-wrap:wrap;gap:6px;margin-top:6px}
.dsh-sg-chip{display:inline-flex;align-items:center;gap:6px;max-width:100%;padding:3px 8px;border-radius:999px;border:1px solid var(--dsw-alias-border-l1);background:var(--dsw-alias-bg-layer-2);font-size:11px;line-height:16px;color:var(--dsw-alias-label-secondary)}
.dsh-sg-chip[data-kind=deny]{border-color:color-mix(in srgb,var(--dsw-alias-state-error-primary) 45%,var(--dsw-alias-border-l1));color:var(--dsw-alias-state-error-primary)}
.dsh-sg-chip[data-kind=ask]{border-color:color-mix(in srgb,var(--dsw-alias-state-warn-primary) 45%,var(--dsw-alias-border-l1));color:var(--dsw-alias-state-warn-primary)}
.dsh-sg-chip b{font-weight:600}
.dsh-sg-audit{display:flex;flex-direction:column;gap:5px;max-height:180px;overflow:auto;border:1px solid var(--dsw-alias-border-l1);border-radius:9px;padding:8px}
.dsh-sg-audit-row{display:grid;grid-template-columns:62px 62px minmax(0,1fr);gap:8px;font-size:11px;line-height:16px;color:var(--dsw-alias-label-secondary);align-items:start}
.dsh-sg-audit-row code{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:11px;color:var(--dsw-alias-label-primary);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.dsh-sg-audit-row[data-decision=denied] code{color:var(--dsw-alias-state-error-primary)}
.dsh-sg-result{border:1px solid var(--dsw-alias-border-l1);border-radius:9px;padding:9px 11px;font-size:12px;line-height:18px;margin-top:10px;background:var(--dsw-alias-bg-layer-2)}
.dsh-sg-result[data-tone=ok]{border-color:color-mix(in srgb,var(--dsw-alias-state-success-primary) 45%,var(--dsw-alias-border-l1))}
.dsh-sg-result[data-tone=error]{border-color:color-mix(in srgb,var(--dsw-alias-state-error-primary) 45%,var(--dsw-alias-border-l1));color:var(--dsw-alias-state-error-primary)}
.dsh-sg-result pre{margin:6px 0 0;white-space:pre-wrap;word-break:break-word;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:11px;line-height:16px}
.dsh-sg-footer{display:flex;flex-wrap:wrap;align-items:center;gap:8px;margin-top:18px;padding-top:14px;border-top:1px solid var(--dsw-alias-border-l1)}
.dsh-sg-footer-spacer{flex:1}
.dsh-sg-btn{display:inline-flex;align-items:center;justify-content:center;gap:6px;min-height:32px;padding:0 12px;border-radius:8px;border:1px solid var(--dsw-alias-border-l2);background:transparent;color:var(--dsw-alias-label-primary);font:inherit;font-size:12px;line-height:18px;cursor:pointer;white-space:nowrap}
.dsh-sg-btn:hover{background:var(--dsw-alias-bg-layer-2)}
.dsh-sg-btn:focus-visible{outline:2px solid var(--dsw-alias-brand-primary);outline-offset:2px}
.dsh-sg-btn[data-kind=primary]{background:color-mix(in srgb,var(--dsw-alias-brand-primary) 18%,transparent);border-color:var(--dsw-alias-brand-primary);color:var(--dsw-alias-brand-primary)}
.dsh-sg-btn[data-kind=danger]{border-color:color-mix(in srgb,var(--dsw-alias-state-error-primary) 50%,var(--dsw-alias-border-l2));color:var(--dsw-alias-state-error-primary)}
.dsh-sg-btn:disabled{opacity:.55;cursor:not-allowed}
.dsh-sg-spin{display:inline-block;width:12px;height:12px;border:2px solid currentColor;border-right-color:transparent;border-radius:50%;animation:dsh-sg-spin .7s linear infinite}
@keyframes dsh-sg-spin{to{transform:rotate(360deg)}}
@media (max-width:640px){.dsh-sg-grid{grid-template-columns:minmax(0,1fr)}.dsh-sg-field[data-span=2]{grid-column:auto}.dsh-sg-panel{padding:16px}.dsh-sg-overlay{padding:12px}}
`

    const EMPTY_FORM = Object.freeze({
      enabled: true,
      host: '',
      port: '22',
      user: '',
      workdir: '',
      container: '',
      containerRuntime: 'docker',
      identityFile: '',
      readOnly: false,
      strict: false,
      rulesText: '',
    })

    /**
     * @param {unknown} config stored session config.
     * @returns {typeof EMPTY_FORM} dialog form values.
     */
    function formOf(config) {
      if (typeof config !== 'object' || config === null) return { ...EMPTY_FORM }
      return {
        enabled: config.enabled !== false,
        host: typeof config.host === 'string' ? config.host : '',
        port: typeof config.port === 'number' ? String(config.port) : '22',
        user: typeof config.user === 'string' ? config.user : '',
        workdir: typeof config.workdir === 'string' ? config.workdir : '',
        container: typeof config.container === 'string' ? config.container : '',
        containerRuntime: config.containerRuntime === 'podman' ? 'podman' : 'docker',
        identityFile: typeof config.identityFile === 'string' ? config.identityFile : '',
        readOnly: config.readOnly === true,
        strict: config.strict === true,
        rulesText: Array.isArray(config.rules)
          ? config.rules.map((rule) => `${rule.kind} ${rule.action} ${rule.pattern}`).join('\n')
          : '',
      }
    }

    /**
     * @param {typeof EMPTY_FORM} form dialog values.
     * @returns {object} untrusted payload; the host validates it.
     */
    function bodyOf(form) {
      return {
        enabled: form.enabled === true,
        host: form.host.trim(),
        port: Number(form.port),
        user: form.user.trim(),
        workdir: form.workdir.trim(),
        container: form.container.trim(),
        containerRuntime: form.containerRuntime,
        identityFile: form.identityFile.trim(),
        readOnly: form.readOnly === true,
        strict: form.strict === true,
        rules: form.rulesText,
      }
    }

    /**
     * @param {string} path route path.
     * @param {{ method?: string, body?: unknown, signal?: AbortSignal }} [options] request options.
     * @returns {Promise<any>} parsed response or a thrown message.
     */
    async function api(path, options = {}) {
      const method = options.method ?? 'GET'
      const headers = method === 'GET' ? {} : { 'content-type': 'application/json', 'x-dsh-ssh-guard': '1' }
      const response = await fetch(path, {
        method,
        credentials: 'same-origin',
        headers,
        body: options.body === undefined ? undefined : JSON.stringify(options.body),
        signal: options.signal,
      })
      let data = null
      try {
        data = await response.json()
      } catch {
        data = null
      }
      if (!response.ok) {
        const message = data?.error?.message
        throw new Error(typeof message === 'string' ? message : `HTTP ${response.status}`)
      }
      return data
    }

    /**
     * @param {{ sessionId: string, t: (key: string) => string, locale: any, ctx: any }} props slot props.
     * @returns {import('react').ReactElement} compact trigger and optional dialog.
     */
    function SshGuard(props) {
      const { sessionId, t, locale } = props
      const [open, setOpen] = React.useState(false)
      const [state, setState] = React.useState(null)
      const [form, setForm] = React.useState({ ...EMPTY_FORM })
      const [busy, setBusy] = React.useState('')
      const [message, setMessage] = React.useState(null)
      const [testResult, setTestResult] = React.useState(null)
      const [error, setError] = React.useState(null)

      const reload = React.useCallback(async (signal) => {
        try {
          const next = await api(`/ssh-guard/state?sessionId=${encodeURIComponent(sessionId)}`, { signal })
          if (signal?.aborted) return
          setState(next)
          const effective = next.config ?? next.effective
          setForm(formOf(effective))
          setError(null)
        } catch (failure) {
          if (failure?.name !== 'AbortError') setError(failure instanceof Error ? failure.message : String(failure))
        }
      }, [sessionId])

      React.useEffect(() => {
        const controller = new AbortController()
        void reload(controller.signal)
        return () => controller.abort()
      }, [reload])

      React.useEffect(() => {
        if (!open) return undefined
        const controller = new AbortController()
        void reload(controller.signal)
        return () => controller.abort()
      }, [open, reload])

      const config = state?.config ?? state?.effective ?? null
      const compromised = state?.compromised === true
      const dot = error || compromised
        ? 'error'
        : config === null || config === undefined
          ? 'idle'
          : config.enabled
            ? 'on'
            : 'warn'
      const summary = compromised
        ? t('vaultError')
        : config === null || config === undefined
          ? t('notConfigured')
          : `${config.user}@${config.host} · ${config.enabled ? t('on') : t('off')}`
      const close = React.useCallback(() => setOpen(false), [])

      const save = async () => {
        setBusy('save')
        setMessage(null)
        setError(null)
        try {
          const next = await api('/ssh-guard/config', {
            method: 'POST',
            body: { sessionId, config: bodyOf(form) },
          })
          setState(next)
          setForm(formOf(next.config ?? next.effective))
          setMessage(t('saved'))
        } catch (failure) {
          setError(failure instanceof Error ? failure.message : String(failure))
        } finally {
          setBusy('')
        }
      }

      const test = async () => {
        setBusy('test')
        setMessage(null)
        setError(null)
        setTestResult(null)
        try {
          const result = await api('/ssh-guard/test', {
            method: 'POST',
            body: { sessionId, config: bodyOf(form) },
          })
          setTestResult(result)
        } catch (failure) {
          setError(failure instanceof Error ? failure.message : String(failure))
        } finally {
          setBusy('')
        }
      }

      const remove = async () => {
        if (typeof window !== 'undefined' && typeof window.confirm === 'function' && !window.confirm(t('confirmRemove'))) return
        setBusy('remove')
        setMessage(null)
        setError(null)
        try {
          const next = await api('/ssh-guard/delete', { method: 'POST', body: { sessionId } })
          setState(next)
          setForm({ ...EMPTY_FORM })
        } catch (failure) {
          setError(failure instanceof Error ? failure.message : String(failure))
        } finally {
          setBusy('')
        }
      }

      const trigger = h('button', {
        type: 'button',
        className: 'dsh-sg-trigger',
        onClick: () => setOpen(true),
        title: summary,
        'aria-label': `${t('button')}: ${summary}`,
      },
      h(ShieldIcon, { size: 16 }),
      h('span', { className: 'dsh-sg-trigger-label' }, t('buttonShort')),
      h('span', { className: 'dsh-sg-dot', 'data-state': dot, 'aria-hidden': 'true' }))

      return h(React.Fragment, null,
        h('style', null, CSS),
        trigger,
        open
          ? h(Dialog, {
            t,
            locale,
            state,
            form,
            setForm,
            busy,
            message,
            error,
            testResult,
            onClose: close,
            onSave: save,
            onTest: test,
            onRemove: remove,
          })
          : null)
    }

    /**
     * @param {object} props dialog props.
     * @returns {import('react').ReactElement} dialog tree.
     */
    function Dialog(props) {
      const { t, locale, state, form, setForm, busy, message, error, testResult, onClose, onSave, onTest, onRemove } = props
      const panelRef = React.useRef(null)
      const previousFocus = React.useRef(null)
      const titleId = React.useId()
      const idPrefix = React.useId()
      const activeLocale = locale?.getLocale?.().active ?? browserLanguage()
      const isZh = typeof activeLocale === 'string' && activeLocale.toLowerCase().startsWith('zh')

      React.useEffect(() => {
        previousFocus.current = typeof document === 'undefined' ? null : document.activeElement
        const previousOverflow = typeof document === 'undefined' ? '' : document.body.style.overflow
        if (typeof document !== 'undefined') document.body.style.overflow = 'hidden'
        const focusTimer = setTimeout(() => {
          const first = panelRef.current?.querySelector('input, textarea, select, button')
          if (first !== null && first !== undefined) first.focus()
        }, 0)
        const onKeyDown = (event) => {
          if (event.key === 'Escape') {
            event.preventDefault()
            onClose()
          }
        }
        if (typeof window !== 'undefined') window.addEventListener('keydown', onKeyDown)
        return () => {
          clearTimeout(focusTimer)
          if (typeof window !== 'undefined') window.removeEventListener('keydown', onKeyDown)
          if (typeof document !== 'undefined') document.body.style.overflow = previousOverflow
          previousFocus.current?.focus?.()
        }
      }, [onClose])

      const config = state?.config ?? state?.effective ?? null
      const inherited = state?.inheritedFrom !== null && state?.inheritedFrom !== undefined
      const compromised = state?.compromised === true
      const update = (patch) => setForm((current) => ({ ...current, ...patch }))
      const numberPort = Number(form.port)
      const portInvalid = !Number.isInteger(numberPort) || numberPort < 1 || numberPort > 65_535
      const requiredMissing = form.host.trim() === '' || form.user.trim() === '' || form.workdir.trim() === ''
      const saveDisabled = busy !== '' || portInvalid || requiredMissing
      const customRules = form.rulesText.split('\n').map((line) => line.trim()).filter((line) => line !== '' && !line.startsWith('#'))

      const field = (id, label, control, help, span = 1) => h('div', { className: 'dsh-sg-field', 'data-span': span === 2 ? '2' : undefined },
        h('label', { className: 'dsh-sg-label', htmlFor: `${idPrefix}-${id}` }, label),
        control,
        help === undefined ? null : h('div', { className: 'dsh-sg-help' }, help))

      const input = (id, key, placeholder, extra = {}) => h('input', {
        id: `${idPrefix}-${id}`,
        className: 'dsh-sg-input',
        value: form[key],
        placeholder,
        onChange: (event) => update({ [key]: event.target.value }),
        spellCheck: false,
        ...extra,
      })

      const content = h('div', {
        className: 'dsh-sg-overlay',
        onMouseDown: (event) => {
          if (event.target === event.currentTarget) onClose()
        },
      },
      h('div', {
        ref: panelRef,
        className: 'dsh-sg-panel',
        role: 'dialog',
        'aria-modal': 'true',
        'aria-labelledby': titleId,
      },
      h('div', { className: 'dsh-sg-header' },
        h('div', { className: 'dsh-sg-header-icon' }, h(ShieldIcon, { size: 22 })),
        h('div', { className: 'dsh-sg-header-text' },
          h('h2', { id: titleId, className: 'dsh-sg-title' }, t('title')),
          h('p', { className: 'dsh-sg-subtitle' }, t('subtitle'))),
        h('button', { type: 'button', className: 'dsh-sg-close', 'aria-label': t('close'), onClick: onClose }, h(CloseIcon))),

      h('div', { className: 'dsh-sg-switch-row' },
        h('div', { className: 'dsh-sg-switch-copy' },
          h('div', { className: 'dsh-sg-switch-title' }, `${t('protection')} · ${form.enabled ? t('protectionOn') : t('protectionOff')}`),
          h('div', { className: 'dsh-sg-switch-hint' }, t('protectionHint'))),
        h('button', {
          type: 'button',
          className: 'dsh-sg-switch',
          role: 'switch',
          'aria-checked': form.enabled === true,
          'aria-label': t('protection'),
          onClick: () => update({ enabled: !form.enabled }),
        }, h('span', { className: 'dsh-sg-switch-knob' }))),

      form.enabled === false
        ? h('div', { className: 'dsh-sg-notice', 'data-tone': 'warn' }, t('protectionOff'), ' — ', t('protectionHint'))
        : null,
      inherited ? h('div', { className: 'dsh-sg-notice' }, t('inherited')) : null,
      compromised ? h('div', { className: 'dsh-sg-notice', 'data-tone': 'error' }, `${t('vaultError')} ${state?.loadError ?? ''}`) : null,
      error !== null ? h('div', { className: 'dsh-sg-notice', 'data-tone': 'error' }, `${t('error')}: ${error}`) : null,
      message !== null ? h('div', { className: 'dsh-sg-notice', 'data-tone': 'ok' }, message) : null,

      h('div', { className: 'dsh-sg-grid' },
        field('host', t('host'), input('host', 'host', t('hostPlaceholder')), undefined, 2),
        field('user', t('user'), input('user', 'user', t('userPlaceholder'))),
        field('port', t('port'), input('port', 'port', '22', { inputMode: 'numeric' }), portInvalid ? t('invalidPort') : undefined),
        field('workdir', t('workdir'), input('workdir', 'workdir', t('workdirPlaceholder')), undefined, 2),
        field('container', t('container'), input('container', 'container', t('containerPlaceholder'))),
        field('runtime', t('runtime'), h('select', {
          id: `${idPrefix}-runtime`,
          className: 'dsh-sg-select',
          value: form.containerRuntime,
          onChange: (event) => update({ containerRuntime: event.target.value }),
        }, h('option', { value: 'docker' }, 'Docker'), h('option', { value: 'podman' }, 'Podman'))),
        field('identity', t('identityFile'), input('identity', 'identityFile', '/home/me/.ssh/id_ed25519'), t('identityHint'), 2)),

      h('div', { className: 'dsh-sg-toggles' },
        h('label', { className: 'dsh-sg-toggle' },
          h('input', {
            type: 'checkbox',
            checked: form.readOnly,
            onChange: (event) => update({ readOnly: event.target.checked }),
          }),
          h('span', { className: 'dsh-sg-toggle-copy' },
            h('span', { className: 'dsh-sg-toggle-title' }, t('readOnly')),
            h('span', { className: 'dsh-sg-toggle-hint' }, t('readOnlyHint')))),
        h('label', { className: 'dsh-sg-toggle' },
          h('input', {
            type: 'checkbox',
            checked: form.strict,
            onChange: (event) => update({ strict: event.target.checked }),
          }),
          h('span', { className: 'dsh-sg-toggle-copy' },
            h('span', { className: 'dsh-sg-toggle-title' }, t('strict')),
            h('span', { className: 'dsh-sg-toggle-hint' }, t('strictHint'))))),

      h('div', { className: 'dsh-sg-section-title' }, t('rules')),
      h('p', { className: 'dsh-sg-section-help' }, t('rulesHelp')),
      h('textarea', {
        id: `${idPrefix}-rules`,
        className: 'dsh-sg-textarea',
        value: form.rulesText,
        placeholder: t('rulesPlaceholder'),
        onChange: (event) => update({ rulesText: event.target.value }),
        spellCheck: false,
      }),
      h('div', { className: 'dsh-sg-help' }, customRules.length === 0 ? t('noRules') : t('rulesCount').replace('{count}', String(customRules.length))),

      h('div', { className: 'dsh-sg-section-title' }, t('builtins')),
      h('p', { className: 'dsh-sg-section-help' }, t('builtinsHint')),
      h('div', { className: 'dsh-sg-chips' }, (state?.builtins ?? []).map((builtin) => h('span', {
        key: builtin.id,
        className: 'dsh-sg-chip',
        'data-kind': builtin.kind,
        title: localized(builtin.description, isZh),
      }, h('b', null, builtin.kind), ' ', localized(builtin.title, isZh)))),

      h('div', { className: 'dsh-sg-section-title' }, t('audit')),
      h('div', { className: 'dsh-sg-audit' },
        (state?.audit ?? []).length === 0
          ? h('div', { className: 'dsh-sg-help' }, t('auditEmpty'))
          : (state?.audit ?? []).map((entry, index) => h('div', {
            key: `${entry.time}-${index}`,
            className: 'dsh-sg-audit-row',
            'data-decision': entry.decision,
          },
          h('span', null, new Date(entry.time).toLocaleTimeString()),
          h('span', null, entry.decision),
          h('code', { title: entry.target }, `${entry.action}: ${entry.target}`)))),

      testResult !== null
        ? h('div', { className: 'dsh-sg-result', 'data-tone': testResult.ok ? 'ok' : 'error' },
          h('div', null, `${t('testResult')}: ${testResult.ok ? t('connected') : t('failed')}`),
          h('pre', null, renderProbe(testResult)))
        : null,

      h('div', { className: 'dsh-sg-footer' },
        h('button', { type: 'button', className: 'dsh-sg-btn', onClick: onClose, disabled: busy !== '' }, t('cancel')),
        h('button', { type: 'button', className: 'dsh-sg-btn', 'data-kind': 'danger', onClick: onRemove, disabled: busy !== '' || config === null }, busy === 'remove' ? h('span', { className: 'dsh-sg-spin' }) : null, t('remove')),
        h('div', { className: 'dsh-sg-footer-spacer' }),
        h('button', { type: 'button', className: 'dsh-sg-btn', onClick: onTest, disabled: busy !== '' || requiredMissing || portInvalid }, busy === 'test' ? h('span', { className: 'dsh-sg-spin' }) : null, busy === 'test' ? t('testing') : t('test')),
        h('button', { type: 'button', className: 'dsh-sg-btn', 'data-kind': 'primary', onClick: onSave, disabled: saveDisabled }, busy === 'save' ? h('span', { className: 'dsh-sg-spin' }) : null, busy === 'save' ? t('saving') : t('save')))))

      return typeof document !== 'undefined' && ReactDOM !== null
        ? ReactDOM.createPortal(content, document.body)
        : content
    }

    /**
     * @returns {string} the browser's preferred language tag when available.
     */
    function browserLanguage() {
      if (typeof navigator !== 'undefined' && typeof navigator.language === 'string') return navigator.language
      if (typeof document !== 'undefined' && typeof document.documentElement.lang === 'string') return document.documentElement.lang
      return 'en'
    }

    /**
     * @param {string} language language tag.
     * @returns {boolean} whether the language prefers Chinese text.
     */
    function isChinese(language) {
      return typeof language === 'string' && language.toLowerCase().startsWith('zh')
    }

    /**
     * @param {{ en?: string, zh?: string } | string | undefined} value localized value.
     * @param {boolean} isZh active language.
     * @returns {string} selected text.
     */
    function localized(value, isZh) {
      if (typeof value === 'string') return value
      if (value === null || value === undefined) return ''
      return isZh ? value.zh ?? value.en ?? '' : value.en ?? value.zh ?? ''
    }

    /**
     * @param {object} result test response.
     * @returns {string} human-readable probe output.
     */
    function renderProbe(result) {
      if (result.probe === undefined || result.probe === null) return 'no probe result'
      if (result.probe.ok !== true) {
        const error = result.probe.error
        return `${error?.code ?? 'error'}: ${error?.message ?? 'unknown error'}`
      }
      const host = result.probe.host ?? {}
      const container = result.probe.container
      return [
        `user: ${host.user ?? '?'}`,
        `host: ${host.host ?? '?'}`,
        `pwd: ${host.pwd ?? '?'}`,
        `kernel: ${host.uname ?? '?'}`,
        `container: ${container === null || container === undefined ? 'none' : `${container.containerHost ?? '?'} / ${container.containerPwd ?? '?'}`}`,
        `latency: ${result.probe.latencyMs ?? '?'} ms`,
      ].join('\n')
    }

    /**
     * @param {{ size?: number }} props icon size.
     * @returns {import('react').ReactElement} shield glyph.
     */
    function ShieldIcon(props) {
      const size = props.size ?? 16
      return h('svg', {
        className: 'dsh-sg-trigger-icon',
        width: size,
        height: size,
        viewBox: '0 0 24 24',
        fill: 'none',
        'aria-hidden': 'true',
      },
      h('path', {
        d: 'M12 2.8 20 6v6.4c0 4.7-3.4 8.3-8 10.1-4.6-1.8-8-5.4-8-10.1V6Z',
        stroke: 'currentColor',
        strokeWidth: '1.8',
        strokeLinejoin: 'round',
      }),
      h('path', {
        d: 'M8.4 11.2 10.9 13.7 15.8 8.8',
        stroke: 'currentColor',
        strokeWidth: '1.8',
        strokeLinecap: 'round',
        strokeLinejoin: 'round',
      }))
    }

    /** @returns {import('react').ReactElement} close glyph. */
    function CloseIcon() {
      return h('svg', { width: 16, height: 16, viewBox: '0 0 24 24', fill: 'none', 'aria-hidden': 'true' },
        h('path', { d: 'm6 6 12 12M18 6 6 18', stroke: 'currentColor', strokeWidth: '2', strokeLinecap: 'round' }))
    }

    return {
      inject: ['slots'],
      apply(ctx) {
        const locale = ctx.get('locale')
        if (locale !== undefined) {
          ctx.effect(() => locale.register(NS, 'en', DICT.en), 'ssh-guard: English dictionary')
          ctx.effect(() => locale.register(NS, 'zh', DICT.zh), 'ssh-guard: Chinese dictionary')
        }
        const t = locale !== undefined ? locale.bind(NS) : (key) => (isChinese(browserLanguage()) ? DICT.zh[key] : DICT.en[key]) ?? key

        ctx.slots.inject('conversation.input.left', () => ctx.slots.register({
          name: 'conversation.input.left',
          id: 'ssh-guard',
          order: 60,
          label: () => t('button'),
        }, (props) => h(SshGuard, { ...props, t, locale, ctx })))
      },
    }
  },
})
