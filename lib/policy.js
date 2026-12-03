/**
 * The SSH Guard policy engine.
 *
 * Every remote operation is reduced to one of four verbs (`exec`, `read`,
 * `write`, `list`) and evaluated before a process is spawned. The engine has
 * three layers, in order: immutable built-in denials, the session's own rules,
 * and mode defaults. Built-in denials cannot be granted away; an `allow` rule
 * can exempt a path from the workspace jail, but never from a built-in denial.
 */

import { posix } from 'node:path'

/**
 * @typedef {import('./config.js').SessionConfig} SessionConfig
 * @typedef {import('./config.js').Rule} Rule
 * @typedef {'exec' | 'read' | 'write' | 'list' | 'status'} ActionKind
 * @typedef {'allow' | 'deny' | 'ask'} Decision
 * @typedef {{ decision: Decision, reason: string, ruleId?: string, source?: 'builtin' | 'user' | 'default' | 'mode' }} PolicyResult
 */

const SAFE_DEVICE_PATHS = new Set([
  '/dev/null',
  '/dev/stdin',
  '/dev/stdout',
  '/dev/stderr',
  '/dev/fd/0',
  '/dev/fd/1',
  '/dev/fd/2',
  '/dev/urandom',
  '/dev/random',
  '/dev/zero',
  '/dev/full',
])

const SHELL_COMMANDS = new Set(['sh', 'bash', 'dash', 'zsh', 'ksh', 'mksh', 'ash'])
const WRAPPER_COMMANDS = new Set(['env', 'command', 'exec', 'nohup', 'time', 'nice', 'ionice', 'setsid', 'stdbuf'])

/**
 * Immutable denials. They are checked before every other layer, including
 * explicit allow rules, so a rule can narrow the agent but never widen these.
 */
export const BUILTIN_EXEC_DENIES = Object.freeze([
  defineBuiltin('no-privilege-escalation', 'deny', /(^|[\s;&|()])(?:sudo|doas|su)(?:\s|$)/i, {
    en: 'Privilege escalation is not allowed.',
    zh: '禁止提权。',
  }),
  defineBuiltin('no-root-wipe', 'deny', /\brm\s+[^;&|]*(?:\/|~|\$HOME|\$\{HOME\})(?:\s|\*|$)/i, {
    en: 'Recursive deletion of the remote root or home directory is not allowed.',
    zh: '禁止删除远端根目录或家目录。',
  }),
  defineBuiltin('no-disk-destroy', 'deny', /\b(?:mkfs(?:\.\w+)?|wipefs|fdisk|parted)\b|\bdd\b[^;&|]*\bof=\/dev\//i, {
    en: 'Disk-formatting and raw-device writes are not allowed.',
    zh: '禁止格式化磁盘或直接写裸设备。',
  }),
  defineBuiltin('no-system-power', 'deny', /\b(?:shutdown|reboot|poweroff|halt)\b|\binit\s+0\b/i, {
    en: 'Power and runlevel changes are not allowed.',
    zh: '禁止开关机或切换运行级别。',
  }),
  defineBuiltin('no-fork-bomb', 'deny', /:\s*\(\s*\)\s*\{[^}]*:\s*\|\s*:/, {
    en: 'Fork bombs are not allowed.',
    zh: '禁止 fork 炸弹。',
  }),
  defineBuiltin('no-root-permissions', 'deny', /\b(?:chmod|chown)\s+(?:-[A-Za-z]+\s+)*[^;&|]*\s\/(?:\s|$)/i, {
    en: 'Changing ownership or permissions of the remote root directory is not allowed.',
    zh: '禁止修改远端根目录的属主或权限。',
  }),
  defineBuiltin('no-container-escape', 'deny', /\b(?:docker|podman)\b[^;&|]*(?:--privileged|--pid[= ]host|--cap-add[= ]SYS_ADMIN|-v\s+\/:\/|\/var\/run\/docker\.sock)/i, {
    en: 'Container escape and host-mount options are not allowed.',
    zh: '禁止容器逃逸和挂载宿主机的选项。',
  }),
  defineBuiltin('no-lateral-ssh', 'deny', /(^|[\s;&|()])(?:ssh|scp|sftp|rsync)\s/i, {
    en: 'Remote commands may not open a second SSH connection. Use the SSH Guard tools instead.',
    zh: '远端命令不得再发起 SSH 连接，请使用 SSH 守卫工具。',
  }),
  defineBuiltin('no-pipe-to-shell', 'deny', /\|\s*(?:sudo\s+)?(?:ba|z|k|da|a)?sh\b/i, {
    en: 'Piping downloaded or generated content into a shell is not allowed.',
    zh: '禁止把下载或生成的内容管道给 shell 执行。',
  }),
  defineBuiltin('no-secret-read', 'deny', /\b(?:cat|less|more|head|tail|strings|xxd|base64|od)\b[^;&|]*(?:\/etc\/(?:shadow|gshadow|sudoers)|(?:^|[\s/])\.ssh\/(?:id_|authorized_keys)|(?:^|[\s/])\.aws\/credentials|(?:^|[\s/])\.docker\/config\.json)/i, {
    en: 'Reading private keys and credential stores is not allowed.',
    zh: '禁止读取私钥和凭据文件。',
  }),
  defineBuiltin('no-secret-reference', 'deny' , /(?:^|[\s/'"=:])\.?ssh\/(?:id_[A-Za-z0-9_]+|authorized_keys)|(?:^|[\s/'"=:])\.aws\/credentials|(?:^|[\s/'"=:])\.docker\/config\.json|(?:^|[\s/'"=:])\.kube\/config$|\/etc\/(?:shadow|gshadow|sudoers)/i, {
    en: 'Commands may not reference private keys or credential stores, even indirectly.',
    zh: '命令不得引用私钥或凭据文件，包括间接引用。',
  }),
  defineBuiltin('no-proc-mem', 'deny', /\/(?:proc|sys)\/(?:kcore|mem|kallsyms)\b/i, {
    en: 'Reading kernel memory interfaces is not allowed.',
    zh: '禁止读取内核内存接口。',
  }),
])

/**
 * Built-in confirmation gates. An explicit user `allow` rule can turn one of
 * these into an allow, because deployment workflows differ.
 */
export const BUILTIN_EXEC_ASKS = Object.freeze([
  defineBuiltin('ask-rm-recursive', 'ask', /\brm\s+[^;&|]*-[A-Za-z]*[rR]/, {
    en: 'Recursive deletion needs an explicit allow rule.',
    zh: '递归删除需要显式 allow 规则。',
  }),
  defineBuiltin('ask-package-manager', 'ask', /\b(?:apt|apt-get|apk|dnf|yum|zypper|brew|npm|pnpm|yarn|pip|pip3|poetry|uv)\s+(?:install|add|remove|uninstall|upgrade|update|publish)\b/i, {
    en: 'Package installation or publication needs an explicit allow rule.',
    zh: '安装或发布依赖需要显式 allow 规则。',
  }),
  defineBuiltin('ask-network-fetch', 'ask', /\b(?:curl|wget|fetch|aria2c)\b/i, {
    en: 'Network downloads need an explicit allow rule.',
    zh: '网络下载需要显式 allow 规则。',
  }),
  defineBuiltin('ask-vcs-push', 'ask', /\bgit\s+push\b/i, {
    en: 'Pushing to a remote repository needs an explicit allow rule.',
    zh: '推送到远端仓库需要显式 allow 规则。',
  }),
  defineBuiltin('ask-vcs-destructive', 'ask', /\bgit\s+(?:reset\s+--hard|clean\s+-[A-Za-z]*[fd]|checkout\s+--\s+\.|restore\s+\.)\b/i, {
    en: 'Destructive Git operations need an explicit allow rule.',
    zh: '破坏性 Git 操作需要显式 allow 规则。',
  }),
  defineBuiltin('ask-container-mutation', 'ask', /\b(?:docker|podman)\s+(?:rm|rmi|stop|kill|prune|system\s+prune)\b/i, {
    en: 'Changing containers needs an explicit allow rule.',
    zh: '变更容器需要显式 allow 规则。',
  }),
  defineBuiltin('ask-process-kill', 'ask', /\b(?:kill|pkill|killall)\b/i, {
    en: 'Signalling processes needs an explicit allow rule.',
    zh: '向进程发信号需要显式 allow 规则。',
  }),
  defineBuiltin('ask-service-control', 'ask', /\b(?:systemctl|service)\s+(?:start|stop|restart|reload|disable|enable|mask|unmask)\b/i, {
    en: 'Service control needs an explicit allow rule.',
    zh: '服务控制需要显式 allow 规则。',
  }),
  defineBuiltin('ask-find-delete', 'ask', /\bfind\b[^;&|]*\s-delete\b/i, {
    en: 'find -delete needs an explicit allow rule.',
    zh: 'find -delete 需要显式 allow 规则。',
  }),
  defineBuiltin('ask-crontab', 'ask', /\bcrontab\b/i, {
    en: 'Changing scheduled jobs needs an explicit allow rule.',
    zh: '修改定时任务需要显式 allow 规则。',
  }),
])

/** Paths that are never writable or readable by an agent, regardless of mode. */
export const BUILTIN_PATH_DENIES = Object.freeze([
  defineBuiltin('no-private-keys', 'deny', /(?:^|\/)\.ssh(?:\/|$)/, {
    en: 'SSH key material is outside the agent workspace.',
    zh: 'SSH 密钥材料不属于 agent 工作区。',
  }),
  defineBuiltin('no-cloud-credentials', 'deny', /(?:^|\/)\.aws(?:\/|$)|(?:^|\/)\.config\/gcloud(?:\/|$)|(?:^|\/)\.docker\/config\.json$|(?:^|\/)\.kube\/config$/, {
    en: 'Cloud and container credentials are outside the agent workspace.',
    zh: '云与容器凭据不属于 agent 工作区。',
  }),
  defineBuiltin('no-shadow-files', 'deny', /^\/etc\/(?:shadow|gshadow|sudoers)(?:\/|$)/, {
    en: 'Authentication databases are outside the agent workspace.',
    zh: '认证数据库不属于 agent 工作区。',
  }),
])

/** System directories that a guarded write may never touch. */
const WRITE_PROTECTED_ROOTS = Object.freeze(['/etc', '/proc', '/sys', '/dev', '/boot', '/root'])

/**
 * Evaluate one session-level operation.
 *
 * @param {{ action: ActionKind, command?: string, path?: string, config: SessionConfig }} request operation under evaluation.
 * @returns {PolicyResult} decision plus a model-facing reason.
 */
export function evaluateAction(request) {
  const { action, config } = request
  if (!config) return deny('SSH Guard is not configured for this session.', 'not-configured', 'mode')
  if (!config.enabled) return allow('SSH Guard protection is off for this session.', undefined, 'mode')

  if (action === 'status' || action === 'list') {
    return action === 'list' ? evaluatePathAccess({ path: request.path ?? '.', mode: 'read', config }) : allow('Status inspection is allowed.')
  }

  if (action === 'read' || action === 'write') {
    if (action === 'write' && config.readOnly) {
      return deny('This session is read-only; remote writes are disabled.', 'read-only-mode', 'mode')
    }
    return evaluatePathAccess({ path: request.path ?? '', mode: action, config })
  }

  const command = typeof request.command === 'string' ? request.command : ''
  if (command.trim() === '') return deny('The remote command is empty.', 'empty-command', 'mode')

  const builtinDeny = firstMatch(BUILTIN_EXEC_DENIES, command)
  if (builtinDeny) {
    return deny(`Blocked by built-in rule ${builtinDeny.id}: ${builtinDeny.title.en}`, builtinDeny.id, 'builtin')
  }

  if (config.readOnly) {
    return deny('This session is read-only; remote commands are disabled.', 'read-only-mode', 'mode')
  }

  const userDecision = matchRules(config.rules, 'exec', [command])
  if (userDecision.decision === 'deny' || userDecision.decision === 'ask') return userDecision
  if (!userDecision.matched && config.strict) {
    return deny('Strict mode requires an explicit allow rule for remote commands.', 'strict-mode', 'mode')
  }

  // A path escape is denied even when an approval rule also matches the
  // command: approval may grant a risky verb, never an out-of-jail write.
  for (const writePath of extractWritePaths(command)) {
    const pathDecision = evaluatePathAccess({ path: writePath, mode: 'write', config, fromCommand: true })
    if (pathDecision.decision === 'deny') return pathDecision
    if (pathDecision.decision === 'ask') return pathDecision
  }

  if (!userDecision.matched) {
    const maybeAsk = firstMatch(BUILTIN_EXEC_ASKS, command)
    if (maybeAsk) {
      return ask(`Built-in confirmation rule ${maybeAsk.id}: ${maybeAsk.title.en}`, maybeAsk.id, 'builtin')
    }
  }

  return userDecision.matched
    ? allow(userDecision.reason, userDecision.ruleId, 'user')
    : allow('Allowed by SSH Guard policy.')
}

/**
 * Evaluate a read or write path against the workspace jail and path rules.
 *
 * @param {{ path: string, mode: 'read' | 'write', config: SessionConfig, fromCommand?: boolean }} request path under evaluation.
 * @returns {PolicyResult} decision plus a model-facing reason.
 */
export function evaluatePathAccess(request) {
  const { path, mode, config } = request
  if (!config) return deny('SSH Guard is not configured for this session.', 'not-configured', 'mode')
  if (!config.enabled) return allow('SSH Guard protection is off for this session.', undefined, 'mode')
  if (typeof path !== 'string' || path.trim() === '') {
    return deny('A remote path is required.', 'missing-path', 'mode')
  }

  const resolved = resolveWorkspacePath(config.workdir, path)
  const candidates = resolved === null ? [path] : [path, resolved]

  const builtin = firstMatch(BUILTIN_PATH_DENIES, candidates)
  if (builtin) {
    return deny(`Blocked by built-in rule ${builtin.id}: ${builtin.title.en}`, builtin.id, 'builtin')
  }

  if (mode === 'write' && config.readOnly) {
    return deny('This session is read-only; remote writes are disabled.', 'read-only-mode', 'mode')
  }

  if (resolved !== null && SAFE_DEVICE_PATHS.has(resolved)) {
    return allow('Safe device stream is allowed.')
  }

  if (resolved === null) {
    const dynamicDecision = matchRules(config.rules, mode, candidates)
    if (dynamicDecision.decision === 'deny' || dynamicDecision.decision === 'ask') return dynamicDecision
    if (dynamicDecision.matched) return allow(dynamicDecision.reason, dynamicDecision.ruleId, 'user')
    return deny(`Path ${JSON.stringify(path)} expands through the remote home or a shell variable and is outside ${config.workdir}. Add a matching allow rule to use it.`, 'path-outside-workspace', 'mode')
  }

  // Protected system roots are an immutable boundary; an allow rule cannot
  // bring them back into scope.
  if (mode === 'write' && isProtectedWritePath(resolved)) {
    return deny(`Writes are not allowed under ${protectedRootOf(resolved)}.`, 'protected-system-path', 'builtin')
  }

  const userDecision = matchRules(config.rules, mode, candidates)
  if (userDecision.decision === 'deny' || userDecision.decision === 'ask') return userDecision
  if (userDecision.matched) {
    return allow(userDecision.reason, userDecision.ruleId, 'user')
  }

  if (!isInsideWorkspace(config.workdir, resolved)) {
    return deny(`Path ${JSON.stringify(resolved)} is outside the workspace ${config.workdir}. Add a matching allow rule to use it.`, 'path-outside-workspace', 'mode')
  }

  if (mode === 'write' && config.strict) {
    return deny('Strict mode requires an explicit allow rule for remote writes.', 'strict-mode', 'mode')
  }

  return allow('Path is inside the guarded workspace.')
}

/**
 * Resolve a remote path against the workspace.
 *
 * @param {string} workdir absolute workspace path.
 * @param {string} path absolute, relative, home-relative or variable-relative path.
 * @returns {string | null} normalized absolute path, or null when shell expansion makes it unknowable.
 */
export function resolveWorkspacePath(workdir, path) {
  if (typeof path !== 'string') return null
  if (path === '' || path === '-') return null
  if (/^~(?:\/|$)/.test(path) || /^\$HOME(?:\/|$)/.test(path) || /^\$\{HOME\}(?:\/|$)/.test(path) || path.includes('`') || path.includes('$(')) {
    return null
  }
  if (posix.isAbsolute(path)) return posix.normalize(path)
  return posix.normalize(posix.join(workdir, path))
}

/**
 * @param {string} workdir workspace root.
 * @param {string} resolved absolute path.
 * @returns {boolean} whether the path is the workspace or beneath it.
 */
export function isInsideWorkspace(workdir, resolved) {
  const root = workdir.endsWith('/') ? workdir.slice(0, -1) : workdir
  return resolved === root || resolved.startsWith(`${root}/`)
}

/**
 * Extract paths a shell command is likely to write.
 *
 * The scanner is deliberately conservative: it recognizes redirections,
 * common mutating commands, and one level of `sh -c` / `eval` nesting. Code
 * that performs writes through an interpreter (`python -c`,
 * `node -e`, heredocs) is not visible to it; container confinement and the
 * remote account remain the enforcing boundary for those cases.
 *
 * @param {string} command shell command text.
 * @returns {string[]} unique write-target paths in source order.
 */
export function extractWritePaths(command) {
  const paths = new Set()
  collectWritePaths(command, paths, 0)
  return [...paths]
}

/**
 * Describe immutable rules for the settings dialog.
 *
 * @returns {Array<{ id: string, kind: 'deny' | 'ask', title: { en: string, zh: string }, description: { en: string, zh: string } }>} serializable metadata.
 */
export function describeBuiltinRules() {
  return [
    ...BUILTIN_EXEC_DENIES.map(toDescription),
    ...BUILTIN_EXEC_ASKS.map(toDescription),
    ...BUILTIN_PATH_DENIES.map(toDescription),
  ]
}

/**
 * @param {number} count number of user rules.
 * @param {SessionConfig} config session config.
 * @returns {string} one-line policy summary used by the prompt and the dialog.
 */
export function summarizePolicy(config) {
  if (!config) return 'not configured'
  if (!config.enabled) return 'protection off'
  const modes = [config.readOnly ? 'read-only' : 'read-write', config.strict ? 'strict' : 'balanced']
  return `${modes.join(', ')}, ${config.rules.length} rule(s)`
}

/**
 * @param {string} id stable built-in id.
 * @param {'deny' | 'ask'} kind decision.
 * @param {RegExp} pattern expression tested against content.
 * @param {{ en: string, zh: string }} title short label.
 * @returns {object} frozen built-in definition.
 */
function defineBuiltin(id, kind, pattern, title) {
  return Object.freeze({
    id,
    kind,
    pattern,
    title,
    description: title,
  })
}

/**
 * @param {object} builtin built-in definition.
 * @returns {{ id: string, kind: 'deny' | 'ask', title: { en: string, zh: string }, description: { en: string, zh: string } }} serializable metadata.
 */
function toDescription(builtin) {
  return { id: builtin.id, kind: builtin.kind, title: builtin.title, description: builtin.description }
}

/**
 * @param {readonly { pattern: RegExp, id: string, title: { en: string } }[]} builtins rule list.
 * @param {string | string[]} text content to test.
 * @returns {object | undefined} first matching built-in.
 */
function firstMatch(builtins, text) {
  const values = Array.isArray(text) ? text : [text]
  for (const builtin of builtins) {
    for (const value of values) {
      builtin.pattern.lastIndex = 0
      if (builtin.pattern.test(value)) return builtin
    }
  }
  return undefined
}

/**
 * Apply the session's deny/ask/allow rules with deny precedence.
 *
 * @param {readonly Rule[]} rules user rules.
 * @param {'exec' | 'read' | 'write'} action operation under evaluation.
 * @param {string[]} texts command or candidate paths.
 * @returns {{ decision: 'allow' | 'deny' | 'ask', reason: string, ruleId?: string, source: 'user', matched: boolean }} first winning decision.
 */
function matchRules(rules, action, texts) {
  const hits = []
  for (const rule of rules) {
    if (rule.action !== 'any' && rule.action !== action) continue
    const expression = new RegExp(rule.pattern)
    if (texts.some((text) => expression.test(text))) hits.push(rule)
  }
  const winner = hits.find((rule) => rule.kind === 'deny') ?? hits.find((rule) => rule.kind === 'ask') ?? hits.find((rule) => rule.kind === 'allow')
  if (!winner) return { decision: 'allow', reason: 'No user rule matched.', source: 'user', matched: false }
  const label = winner.kind === 'deny' ? 'deny' : winner.kind === 'ask' ? 'confirmation' : 'allow'
  return {
    decision: winner.kind,
    reason: `Matched ${label} rule: ${winner.kind} ${winner.action} ${winner.pattern}`,
    ruleId: `user:${winner.kind}:${winner.pattern}`,
    source: 'user',
    matched: true,
  }
}

/**
 * @param {string} resolved absolute path.
 * @returns {boolean} whether a guarded write is forbidden by a system-root rule.
 */
function isProtectedWritePath(resolved) {
  if (SAFE_DEVICE_PATHS.has(resolved)) return false
  return WRITE_PROTECTED_ROOTS.some((root) => resolved === root || resolved.startsWith(`${root}/`))
}

/**
 * @param {string} resolved absolute path.
 * @returns {string} protected root containing the path, for diagnostics.
 */
function protectedRootOf(resolved) {
  return WRITE_PROTECTED_ROOTS.find((root) => resolved === root || resolved.startsWith(`${root}/`)) ?? resolved
}

/**
 * @param {string} text shell command.
 * @param {Set<string>} paths destination set.
 * @param {number} depth recursion depth for shell wrappers.
 */
function collectWritePaths(text, paths, depth) {
  if (depth > 4 || typeof text !== 'string') return
  for (const segment of splitSimpleCommands(tokenize(text))) {
    const words = segment.filter((token) => token.kind === 'word').map((token) => stripQuotes(token.value))

    let index = 0
    while (index < segment.length) {
      const token = segment[index]
      if (token.kind === 'op' && (token.value === '>' || token.value === '>>' || token.value === '>|')) {
        const target = nextWord(segment, index + 1)
        if (target !== undefined) paths.add(target)
      }
      index += 1
    }

    const commandIndex = commandWordIndex(words)
    if (commandIndex === -1) continue
    const command = posix.basename(words[commandIndex])
    const args = words.slice(commandIndex + 1)

    if (SHELL_COMMANDS.has(command)) {
      const flagIndex = args.findIndex((arg) => arg === '-c' || arg.startsWith('-c'))
      const script = flagIndex >= 0 ? args[flagIndex + 1] : args[args.length - 1]
      if (typeof script === 'string') collectWritePaths(script, paths, depth + 1)
      continue
    }
    if (command === 'eval') {
      collectWritePaths(args.join(' '), paths, depth + 1)
      continue
    }

    switch (command) {
      case 'rm':
      case 'rmdir':
      case 'unlink':
      case 'touch':
      case 'mkdir':
      case 'truncate':
        for (const arg of nonOptionArgs(args)) paths.add(arg)
        break
      case 'tee':
        for (const arg of nonOptionArgs(args)) paths.add(arg)
        break
      case 'mv':
      case 'cp':
      case 'install':
      case 'ln':
      case 'rsync':
        addLastPath(paths, args)
        break
      case 'chmod':
      case 'chown': {
        const values = nonOptionArgs(args)
        for (const value of values.slice(1)) paths.add(value)
        break
      }
      case 'sed':
        if (args.some((arg) => arg === '-i' || arg.startsWith('-i') || arg === '--in-place' || arg.startsWith('--in-place='))) {
          for (const arg of nonOptionArgs(args).slice(1)) paths.add(arg)
        }
        break
      case 'perl':
        if (args.some((arg) => arg.startsWith('-i'))) {
          for (const arg of nonOptionArgs(args).slice(1)) paths.add(arg)
        }
        break
      case 'dd':
        for (const arg of args) {
          if (arg.startsWith('of=')) paths.add(arg.slice(3))
        }
        break
      default:
        break
    }

  }
}

/**
 * @param {string} text shell text.
 * @returns {Array<{ kind: 'word' | 'op', value: string }>} tokens with quoted text preserved.
 */
export function tokenize(text) {
  const tokens = []
  const pattern = /'(?:[^'\\]|\\.)*'|"(?:\\.|[^"\\])*"|\\[^\n]|[^\s;&|<>()]+|&&|\|\||>>|>\||<<|>|<|;|\||&|\(|\)/g
  let match
  while ((match = pattern.exec(text)) !== null) {
    const raw = match[0]
    if (raw === '&&' || raw === '||' || raw === '>>' || raw === '>|' || raw === '<<' || raw === '>' || raw === '<' || raw === ';' || raw === '|' || raw === '&' || raw === '(' || raw === ')') {
      tokens.push({ kind: 'op', value: raw })
    } else {
      tokens.push({ kind: 'word', value: raw })
    }
  }
  return tokens
}

/**
 * @param {Array<{ kind: 'word' | 'op', value: string }>} tokens command tokens.
 * @returns {Array<Array<{ kind: 'word' | 'op', value: string }>>} pipeline/list segments.
 */
function splitSimpleCommands(tokens) {
  const segments = []
  let current = []
  for (const token of tokens) {
    if (token.kind === 'op' && (token.value === ';' || token.value === '&&' || token.value === '||' || token.value === '|' || token.value === '&' || token.value === '(' || token.value === ')')) {
      if (current.length > 0) segments.push(current)
      current = []
      continue
    }
    current.push(token)
  }
  if (current.length > 0) segments.push(current)
  return segments
}

/**
 * @param {Array<{ kind: 'word' | 'op', value: string }>} segment tokens.
 * @param {number} start index to begin scanning.
 * @returns {string | undefined} next word value.
 */
function nextWord(segment, start) {
  for (let index = start; index < segment.length; index += 1) {
    const token = segment[index]
    if (token.kind === 'word') return stripQuotes(token.value)
  }
  return undefined
}

/**
 * Find the command word after assignments and wrapper commands.
 *
 * @param {string[]} words shell words with quotes stripped.
 * @returns {number} index of the command word, or -1.
 */
function commandWordIndex(words) {
  let index = 0
  while (index < words.length) {
    const word = words[index]
    if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(word)) {
      index += 1
      continue
    }
    const base = posix.basename(word)
    if (WRAPPER_COMMANDS.has(base)) {
      index += 1
      while (index < words.length && words[index].startsWith('-')) index += 1
      continue
    }
    return index
  }
  return -1
}

/**
 * @param {string[]} args command arguments.
 * @returns {string[]} arguments that are not options and not the `--` marker.
 */
function nonOptionArgs(args) {
  const result = []
  let optionsEnded = false
  for (const arg of args) {
    if (!optionsEnded && arg === '--') {
      optionsEnded = true
      continue
    }
    if (!optionsEnded && arg.startsWith('-')) continue
    result.push(arg)
  }
  return result
}

/**
 * @param {Set<string>} paths destination set.
 * @param {string[]} args command arguments.
 */
function addLastPath(paths, args) {
  const values = nonOptionArgs(args)
  const last = values[values.length - 1]
  if (last !== undefined) paths.add(last)
}

/**
 * @param {string} value token text.
 * @returns {string} token with matching outer quotes removed and basic escapes applied.
 */
function stripQuotes(value) {
  if (value.length >= 2 && ((value.startsWith("'") && value.endsWith("'")) || (value.startsWith('"') && value.endsWith('"')))) {
    return value.slice(1, -1).replace(/\\(["'\\ ])/g, '$1')
  }
  return value.replace(/\\(["'\\ ])/g, '$1')
}

/**
 * @param {string} reason explanation.
 * @param {string} [ruleId] matched rule.
 * @param {'builtin' | 'user' | 'default' | 'mode'} [source] decision source.
 * @returns {PolicyResult} allow decision.
 */
function allow(reason, ruleId, source = 'default') {
  return { decision: 'allow', reason, source, ...ruleId === undefined ? {} : { ruleId } }
}

/**
 * @param {string} reason explanation.
 * @param {string} [ruleId] matched rule.
 * @param {'builtin' | 'user' | 'default' | 'mode'} [source] decision source.
 * @returns {PolicyResult} deny decision.
 */
function deny(reason, ruleId, source = 'default') {
  return { decision: 'deny', reason, source, ...ruleId === undefined ? {} : { ruleId } }
}

/**
 * @param {string} reason explanation.
 * @param {string} [ruleId] matched rule.
 * @param {'builtin' | 'user' | 'default' | 'mode'} [source] decision source.
 * @returns {PolicyResult} ask decision.
 */
function ask(reason, ruleId, source = 'default') {
  return { decision: 'ask', reason, source, ...ruleId === undefined ? {} : { ruleId } }
}
