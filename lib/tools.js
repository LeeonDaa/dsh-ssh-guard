/**
 * Agent-facing tools.
 *
 * The tools are intentionally narrow: one execution verb and three file verbs.
 * Configuration is user-only and is never exposed as a tool, so the agent
 * cannot loosen its own policy. Every operation records its outcome in the
 * session audit ring and returns a model-readable text block.
 */

import { existsSync } from 'node:fs'
import { GuardConfigError, GuardDeniedError, GuardError, GuardTransportError } from './errors.js'
import { evaluateAction, summarizePolicy } from './policy.js'
import {
  assertIdentityFile,
  buildRemoteCommand,
  listRemoteDirectory,
  probeRemote,
  readRemoteFile,
  runRemote,
  writeRemoteFile,
} from './ssh.js'

const MAX_COMMAND_LENGTH = 64 * 1024
const MAX_PATH_LENGTH = 4_096
const READ_LIMIT_DEFAULT = 200
const READ_LIMIT_MAX = 2_000

/**
 * Register all five tools as one effect.
 *
 * @param {object} wiring registration dependencies.
 * @param {import('@deepseek-ai/cordis').Context} wiring.ctx host context.
 * @param {ReturnType<import('./config.js').normalizePluginConfig>} wiring.pluginConfig deployment settings.
 * @param {import('./store.js').GuardStore} wiring.store vault.
 * @param {{ resolve: Function }} wiring.resolver remote path resolver.
 * @param {(agent: { id: string } | undefined) => import('./config.js').SessionConfig | undefined} wiring.configFor effective session config.
 * @returns {() => void} disposer that removes every registration.
 */
export function registerTools(wiring) {
  const anyConfig = ({ agent }) => wiring.configFor(agent) !== undefined
  const executableConfig = ({ agent }) => {
    const config = wiring.configFor(agent)
    return config !== undefined && (!config.enabled || !config.readOnly)
  }
  const entries = [
    [execDefinition(wiring), executableConfig],
    [readDefinition(wiring), anyConfig],
    [writeDefinition(wiring), executableConfig],
    [listDefinition(wiring), anyConfig],
    [statusDefinition(wiring), anyConfig],
  ]
  const disposers = entries.map(([definition, when]) => wiring.ctx.tools.register(definition, { when }))
  return () => {
    for (const dispose of disposers) dispose()
  }
}

/**
 * @param {object} wiring registration dependencies.
 * @returns {object} `ssh_exec` definition.
 */
function execDefinition(wiring) {
  return {
    name: 'ssh_exec',
    description: [
      'Run one shell command on the SSH Guard-configured remote development host.',
      'The command runs in the configured workspace, or inside the configured container, and is checked against the session policy before spawning ssh.',
      'Use this instead of a local bash ssh/scp command: direct remote clients are blocked while SSH Guard is on.',
      'Returns exit code, stdout and stderr. A denied command returns an error instead of executing.',
    ].join(' '),
    parameters: {
      type: 'object',
      properties: {
        command: { type: 'string', description: 'Shell command to run on the remote host. It runs with the workspace as cwd.' },
        timeoutMs: { type: 'integer', minimum: 1_000, maximum: 600_000, description: 'Optional local deadline in milliseconds; capped by the deployment limit.' },
      },
      required: ['command'],
      additionalProperties: false,
    },
    output: {
      schema: {
        type: 'object',
        properties: {
          command: { type: 'string' },
          exitCode: { type: 'integer' },
          signal: { type: 'string' },
          stdout: { type: 'string' },
          stderr: { type: 'string' },
          truncated: { type: 'boolean' },
          timedOut: { type: 'boolean' },
          durationMs: { type: 'integer' },
          policy: { type: 'string' },
        },
        required: ['command', 'exitCode', 'stdout', 'stderr', 'truncated', 'timedOut', 'durationMs'],
        additionalProperties: false,
      },
      render: (args, value) => [{ type: 'text', text: renderExecution(args, value) }],
    },
    isConcurrencySafe: () => false,
    presentCall: (args) => ({
      card: 'terminal',
      title: `ssh ${truncate(typeof args?.command === 'string' ? args.command : '', 72)}`,
      description: 'SSH Guard · remote command',
    }),
    presentResult: (_args, result) => ({
      card: 'terminal',
      title: result.isError ? 'ssh_exec denied' : 'ssh_exec',
      output: textOf(result.content),
    }),
    async execute(args, exec) {
      const config = requireConfig(wiring, exec)
      ensureIdentityFile(config)
      const command = readCommand(args?.command)
      const decision = evaluateAction({ action: 'exec', command, config })
      await enforceDecision(wiring, exec, decision, 'exec', command)

      const startedAt = Date.now()
      const timeoutMs = resolveTimeout(args?.timeoutMs, wiring.pluginConfig.commandTimeoutMs)
      const result = await invoke(wiring, {
        config,
        command,
        input: '',
        timeoutMs,
        signal: exec.signal,
      })
      audit(wiring, exec, {
        action: 'exec',
        target: command,
        decision: 'allowed',
        reason: decision.reason,
        exitCode: result.code,
        durationMs: Date.now() - startedAt,
      })
      return {
        command,
        exitCode: result.code,
        signal: result.signal ?? '',
        stdout: result.stdout,
        stderr: result.stderr,
        truncated: result.truncated,
        timedOut: result.timedOut,
        durationMs: result.durationMs,
        policy: summarizePolicy(config),
      }
    },
  }
}

/**
 * @param {object} wiring registration dependencies.
 * @returns {object} `ssh_read_file` definition.
 */
function readDefinition(wiring) {
  return {
    name: 'ssh_read_file',
    description: [
      'Read a text file on the SSH Guard-configured remote development host.',
      'The path is resolved with the workspace path jail and the session rules before the file is read.',
      'Returns the requested line range and the total line count. Use ssh_status for system information.',
    ].join(' '),
    parameters: {
      type: 'object',
      properties: {
        path: { type: 'string', description: 'Absolute remote path or a path relative to the configured workspace.' },
        offset: { type: 'integer', minimum: 1, description: 'First line to return, 1-based. Defaults to 1.' },
        limit: { type: 'integer', minimum: 1, maximum: READ_LIMIT_MAX, description: `Maximum lines to return. Defaults to ${READ_LIMIT_DEFAULT}.` },
      },
      required: ['path'],
      additionalProperties: false,
    },
    output: {
      schema: {
        type: 'object',
        properties: {
          path: { type: 'string' },
          offset: { type: 'integer' },
          totalLines: { type: 'integer' },
          content: { type: 'string' },
          truncated: { type: 'boolean' },
          policy: { type: 'string' },
        },
        required: ['path', 'offset', 'totalLines', 'content', 'truncated'],
        additionalProperties: false,
      },
      render: (args, value) => [{ type: 'text', text: renderRead(args, value) }],
    },
    isConcurrencySafe: () => true,
    presentCall: (args) => ({
      card: 'terminal',
      title: `ssh read ${truncate(typeof args?.path === 'string' ? args.path : '', 72)}`,
      description: 'SSH Guard · remote read',
    }),
    async execute(args, exec) {
      const config = requireConfig(wiring, exec)
      ensureIdentityFile(config)
      const path = readPath(args?.path)
      const offset = readPositiveInteger(args?.offset, 1, 'offset', 1, 100_000_000)
      const limit = readPositiveInteger(args?.limit, READ_LIMIT_DEFAULT, 'limit', 1, READ_LIMIT_MAX)

      const lexical = evaluateAction({ action: 'read', path, config })
      await enforceDecision(wiring, exec, lexical, 'read', path)
      const canonical = await resolvePath(wiring, config, path, exec.signal)
      const decision = evaluateAction({ action: 'read', path: canonical, config })
      await enforceDecision(wiring, exec, decision, 'read', canonical)

      const startedAt = Date.now()
      const result = await readRemoteFile({
        session: config,
        path: canonical,
        offset,
        limit,
        sshBinary: wiring.pluginConfig.sshBinary,
        connectTimeoutMs: wiring.pluginConfig.connectTimeoutMs,
        timeoutMs: resolveTimeout(undefined, wiring.pluginConfig.commandTimeoutMs),
        maxOutputBytes: wiring.pluginConfig.maxReadBytes,
        signal: exec.signal,
      })
      audit(wiring, exec, {
        action: 'read',
        target: canonical,
        decision: 'allowed',
        reason: decision.reason,
        durationMs: Date.now() - startedAt,
      })
      return {
        path: canonical,
        offset,
        totalLines: result.totalLines,
        content: result.content,
        truncated: result.truncated,
        policy: summarizePolicy(config),
      }
    },
  }
}

/**
 * @param {object} wiring registration dependencies.
 * @returns {object} `ssh_write_file` definition.
 */
function writeDefinition(wiring) {
  return {
    name: 'ssh_write_file',
    description: [
      'Write a text file on the SSH Guard-configured remote development host.',
      'The path is resolved and checked against the workspace jail, read-only mode, strict mode and the session rules before anything is written.',
      'Parent directories can be created explicitly. The write is atomic from the agent perspective only after ssh exits successfully.',
    ].join(' '),
    parameters: {
      type: 'object',
      properties: {
        path: { type: 'string', description: 'Absolute remote path or a path relative to the configured workspace.' },
        content: { type: 'string', description: 'Complete new file content.' },
        createDirectories: { type: 'boolean', description: 'Create missing parent directories. Defaults to false.' },
      },
      required: ['path', 'content'],
      additionalProperties: false,
    },
    output: {
      schema: {
        type: 'object',
        properties: {
          path: { type: 'string' },
          bytes: { type: 'integer' },
          policy: { type: 'string' },
        },
        required: ['path', 'bytes'],
        additionalProperties: false,
      },
      render: (_args, value) => [{ type: 'text', text: `Wrote ${readNumber(value, 'bytes', 0)} bytes to ${readStringValue(value, 'path')}.` }],
    },
    isConcurrencySafe: () => false,
    presentCall: (args) => ({
      card: 'diff',
      title: `ssh write ${truncate(typeof args?.path === 'string' ? args.path : '', 72)}`,
      diffs: [{ path: typeof args?.path === 'string' ? args.path : '', oldText: null, newText: typeof args?.content === 'string' ? args.content : '' }],
    }),
    presentResult: (args, result) => ({
      card: 'diff',
      title: result.isError ? 'ssh_write_file denied' : 'remote file written',
      diffs: result.isError ? [] : [{ path: typeof args?.path === 'string' ? args.path : '', oldText: null, newText: typeof args?.content === 'string' ? args.content : '' }],
    }),
    async execute(args, exec) {
      const config = requireConfig(wiring, exec)
      ensureIdentityFile(config)
      const path = readPath(args?.path)
      const content = readContent(args?.content, wiring.pluginConfig.maxWriteBytes)
      const createDirectories = args?.createDirectories === true

      const lexical = evaluateAction({ action: 'write', path, config })
      await enforceDecision(wiring, exec, lexical, 'write', path)
      const canonical = await resolvePath(wiring, config, path, exec.signal)
      const decision = evaluateAction({ action: 'write', path: canonical, config })
      await enforceDecision(wiring, exec, decision, 'write', canonical)

      const startedAt = Date.now()
      const result = await writeRemoteFile({
        session: config,
        path: canonical,
        content,
        createDirectories,
        sshBinary: wiring.pluginConfig.sshBinary,
        connectTimeoutMs: wiring.pluginConfig.connectTimeoutMs,
        timeoutMs: resolveTimeout(undefined, wiring.pluginConfig.commandTimeoutMs),
        maxOutputBytes: wiring.pluginConfig.maxOutputBytes,
        signal: exec.signal,
      })
      audit(wiring, exec, {
        action: 'write',
        target: canonical,
        decision: 'allowed',
        reason: decision.reason,
        durationMs: Date.now() - startedAt,
      })
      return { path: canonical, bytes: result.bytes, policy: summarizePolicy(config) }
    },
  }
}

/**
 * @param {object} wiring registration dependencies.
 * @returns {object} `ssh_list_dir` definition.
 */
function listDefinition(wiring) {
  return {
    name: 'ssh_list_dir',
    description: 'List a directory on the SSH Guard-configured remote development host. The path is checked by the workspace jail and session rules before listing.',
    parameters: {
      type: 'object',
      properties: {
        path: { type: 'string', description: 'Absolute remote path or a path relative to the configured workspace. Defaults to ".".' },
      },
      additionalProperties: false,
    },
    output: {
      schema: {
        type: 'object',
        properties: {
          path: { type: 'string' },
          listing: { type: 'string' },
          truncated: { type: 'boolean' },
          policy: { type: 'string' },
        },
        required: ['path', 'listing', 'truncated'],
        additionalProperties: false,
      },
      render: (_args, value) => [{ type: 'text', text: `${readStringValue(value, 'path')}\n${readStringValue(value, 'listing')}${value?.truncated === true ? '\n[listing truncated]' : ''}` }],
    },
    isConcurrencySafe: () => true,
    presentCall: (args) => ({
      card: 'terminal',
      title: `ssh ls ${truncate(typeof args?.path === 'string' ? args.path : '.', 72)}`,
      description: 'SSH Guard · directory listing',
    }),
    async execute(args, exec) {
      const config = requireConfig(wiring, exec)
      ensureIdentityFile(config)
      const path = typeof args?.path === 'string' && args.path.trim() !== '' ? readPath(args.path) : '.'
      const lexical = evaluateAction({ action: 'list', path, config })
      await enforceDecision(wiring, exec, lexical, 'list', path)
      const canonical = await resolvePath(wiring, config, path, exec.signal)
      const decision = evaluateAction({ action: 'list', path: canonical, config })
      await enforceDecision(wiring, exec, decision, 'list', canonical)

      const startedAt = Date.now()
      const result = await listRemoteDirectory({
        session: config,
        path: canonical,
        sshBinary: wiring.pluginConfig.sshBinary,
        connectTimeoutMs: wiring.pluginConfig.connectTimeoutMs,
        timeoutMs: resolveTimeout(undefined, wiring.pluginConfig.commandTimeoutMs),
        maxOutputBytes: wiring.pluginConfig.maxOutputBytes,
        signal: exec.signal,
      })
      audit(wiring, exec, {
        action: 'list',
        target: canonical,
        decision: 'allowed',
        reason: decision.reason,
        durationMs: Date.now() - startedAt,
      })
      return { path: canonical, listing: result.listing, truncated: result.truncated, policy: summarizePolicy(config) }
    },
  }
}

/**
 * @param {object} wiring registration dependencies.
 * @returns {object} `ssh_status` definition.
 */
function statusDefinition(wiring) {
  return {
    name: 'ssh_status',
    description: [
      'Probe the SSH Guard-configured remote development host and container.',
      'Reports the connected user, host, working directory, kernel and container state without changing anything.',
      'Use this first when a remote operation fails or when you need environment facts.',
    ].join(' '),
    parameters: { type: 'object', properties: {}, additionalProperties: false },
    output: {
      schema: {
        type: 'object',
        properties: {
          ok: { type: 'boolean' },
          host: { type: 'object' },
          container: { type: 'object' },
          latencyMs: { type: 'integer' },
          error: { type: 'object' },
          policy: { type: 'string' },
          workspace: { type: 'string' },
          inheritedFrom: { type: 'string' },
        },
        required: ['ok', 'policy', 'workspace'],
        additionalProperties: false,
      },
      render: (_args, value) => [{ type: 'text', text: renderStatus(value) }],
    },
    isConcurrencySafe: () => true,
    presentCall: () => ({ card: 'terminal', title: 'ssh status', description: 'SSH Guard · connection probe' }),
    async execute(_args, exec) {
      const resolved = requireResolved(wiring, exec)
      const config = resolved.config
      ensureIdentityFile(config)
      const startedAt = Date.now()
      const probe = await probeRemote({
        session: config,
        sshBinary: wiring.pluginConfig.sshBinary,
        connectTimeoutMs: wiring.pluginConfig.connectTimeoutMs,
        timeoutMs: resolveTimeout(undefined, wiring.pluginConfig.statusTimeoutMs),
        maxOutputBytes: wiring.pluginConfig.maxOutputBytes,
        signal: exec.signal,
      })
      audit(wiring, exec, {
        action: 'status',
        target: `${config.user}@${config.host}:${config.port}${config.container === '' ? '' : `/${config.container}`}`,
        decision: probe.ok ? 'allowed' : 'failed',
        reason: probe.ok ? 'probe ok' : probe.error.message,
        durationMs: Date.now() - startedAt,
      })
      return {
        ok: probe.ok,
        ...probe.ok
          ? { host: probe.host, container: probe.container ?? {}, latencyMs: probe.latencyMs }
          : { error: probe.error },
        policy: summarizePolicy(config),
        workspace: config.workdir,
        inheritedFrom: resolved.ownerSessionId === exec.agent?.id ? '' : resolved.ownerSessionId,
      }
    },
  }
}

/**
 * @param {object} wiring registration dependencies.
 * @param {object} exec tool execution.
 * @returns {import('./config.js').SessionConfig} required config.
 */
function requireConfig(wiring, exec) {
  const config = wiring.configFor(exec.agent)
  if (!config) throw new GuardDeniedError('SSH Guard is not configured for this session. Open the SSH Guard button in the composer to configure it.', 'not-configured')
  return config
}

/**
 * @param {object} wiring registration dependencies.
 * @param {object} exec tool execution.
 * @returns {{ config: import('./config.js').SessionConfig, ownerSessionId: string }} effective config and owner.
 */
function requireResolved(wiring, exec) {
  const resolved = wiring.resolveConfig(exec.agent)
  if (!resolved) throw new GuardDeniedError('SSH Guard is not configured for this session. Open the SSH Guard button in the composer to configure it.', 'not-configured')
  return resolved
}

/**
 * @param {import('./config.js').SessionConfig} config session config.
 * @returns {void}
 */
function ensureIdentityFile(config) {
  if (config.identityFile !== '') assertIdentityFile(config.identityFile, (path) => existsSync(path))
}

/**
 * @param {object} wiring registration dependencies.
 * @param {import('./config.js').SessionConfig} config session config.
 * @param {string} path requested path.
 * @param {AbortSignal} [signal] cancellation.
 * @returns {Promise<string>} canonical remote path.
 */
async function resolvePath(wiring, config, path, signal) {
  return await wiring.resolver.resolve({
    session: config,
    path,
    sshBinary: wiring.pluginConfig.sshBinary,
    connectTimeoutMs: wiring.pluginConfig.connectTimeoutMs,
    timeoutMs: resolveTimeout(undefined, wiring.pluginConfig.commandTimeoutMs),
    maxOutputBytes: wiring.pluginConfig.maxOutputBytes,
    signal,
  })
}

/**
 * @param {object} wiring registration dependencies.
 * @param {object} exec tool execution.
 * @param {import('./policy.js').PolicyResult} decision policy outcome.
 * @param {string} action operation name.
 * @param {string} target command or path.
 * @returns {Promise<void>} resolves when the operation may proceed.
 */
async function enforceDecision(wiring, exec, decision, action, target) {
  if (decision.decision === 'allow') return
  if (decision.decision === 'deny') {
    audit(wiring, exec, { action, target, decision: 'denied', reason: decision.reason })
    throw new GuardDeniedError(`SSH Guard denied this operation: ${decision.reason}`, 'policy-denied')
  }
  const outcome = await requestApproval(wiring.ctx, exec, decision)
  if (!outcome.allowed) {
    audit(wiring, exec, { action, target, decision: 'denied', reason: outcome.reason })
    throw new GuardDeniedError(`SSH Guard did not receive approval: ${outcome.reason}`, 'approval-required')
  }
  audit(wiring, exec, { action, target, decision: 'approved', reason: outcome.reason })
}

/**
 * @param {import('@deepseek-ai/cordis').Context} ctx host context.
 * @param {object} exec tool execution.
 * @param {import('./policy.js').PolicyResult} decision ask outcome.
 * @returns {Promise<{ allowed: boolean, reason: string }>} approval result.
 */
async function requestApproval(ctx, exec, decision) {
  const approval = ctx.get('approval')
  if (!approval || !exec.agent) {
    return { allowed: false, reason: 'the session approval service is not available; add an explicit allow rule instead' }
  }
  try {
    const outcome = await approval.request({
      agent: exec.agent,
      toolName: exec.name,
      callId: exec.callId,
      reason: `SSH Guard: ${decision.reason}`,
      signal: exec.signal,
    })
    return outcome === 'allowed-once'
      ? { allowed: true, reason: decision.reason }
      : { allowed: false, reason: `approval outcome: ${String(outcome)}` }
  } catch (error) {
    return { allowed: false, reason: error instanceof Error ? error.message : String(error) }
  }
}

/**
 * @param {object} wiring registration dependencies.
 * @param {object} request invocation.
 * @returns {Promise<import('./ssh.js').ExecutionResult>} settled output.
 */
async function invoke(wiring, request) {
  const { config, command, ...rest } = request
  return await runRemote({
    ...rest,
    session: config,
    command: buildRemoteCommand({ ...config, command }),
    sshBinary: wiring.pluginConfig.sshBinary,
    connectTimeoutMs: wiring.pluginConfig.connectTimeoutMs,
    maxOutputBytes: wiring.pluginConfig.maxOutputBytes,
  })
}

/**
 * @param {object} wiring registration dependencies.
 * @param {object} exec tool execution.
 * @param {{ action: string, target: string, decision: string, reason: string, exitCode?: number, durationMs?: number }} entry audit fields.
 * @returns {void}
 */
function audit(wiring, exec, entry) {
  const sessionId = exec.agent?.id
  if (typeof sessionId !== 'string') return
  wiring.store.recordAudit(sessionId, {
    time: Date.now(),
    action: entry.action,
    target: truncate(entry.target, 2_000),
    decision: entry.decision,
    reason: truncate(entry.reason, 500),
    ...entry.exitCode === undefined ? {} : { exitCode: entry.exitCode },
    ...entry.durationMs === undefined ? {} : { durationMs: entry.durationMs },
  })
}

/**
 * @param {unknown} command candidate command.
 * @returns {string} trimmed command.
 */
function readCommand(command) {
  if (typeof command !== 'string') throw new GuardConfigError('command must be a string', 'invalid-command')
  const text = command.trim()
  if (text === '') throw new GuardConfigError('command must not be empty', 'invalid-command')
  if (text.includes('\0')) throw new GuardConfigError('command must not contain NUL bytes', 'invalid-command')
  if (text.length > MAX_COMMAND_LENGTH) throw new GuardConfigError(`command must be at most ${MAX_COMMAND_LENGTH} characters`, 'invalid-command')
  return text
}

/**
 * @param {unknown} path candidate remote path.
 * @returns {string} trimmed path.
 */
function readPath(path) {
  if (typeof path !== 'string') throw new GuardConfigError('path must be a string', 'invalid-path')
  const text = path.trim()
  if (text === '') throw new GuardConfigError('path must not be empty', 'invalid-path')
  if (text.length > MAX_PATH_LENGTH) throw new GuardConfigError('path is too long', 'invalid-path')
  if (/[\0\r\n]/.test(text)) throw new GuardConfigError('path must not contain control characters', 'invalid-path')
  if (text.startsWith('-')) throw new GuardConfigError('path must not start with "-"', 'invalid-path')
  return text
}

/**
 * @param {unknown} content candidate file content.
 * @param {number} maxBytes deployment write limit.
 * @returns {string} validated content.
 */
function readContent(content, maxBytes) {
  if (typeof content !== 'string') throw new GuardConfigError('content must be a string', 'invalid-content')
  const bytes = Buffer.byteLength(content, 'utf8')
  if (bytes > maxBytes) throw new GuardConfigError(`content is ${bytes} bytes; the limit is ${maxBytes}`, 'content-too-large')
  return content
}

/**
 * @param {unknown} value requested timeout.
 * @param {number} maximum deployment maximum.
 * @returns {number} bounded timeout.
 */
function resolveTimeout(value, maximum) {
  if (typeof value !== 'number' || !Number.isInteger(value) || value < 1_000) return maximum
  return Math.min(value, maximum)
}

/**
 * @param {unknown} value candidate integer.
 * @param {number} fallback value used when absent.
 * @param {string} field field name.
 * @param {number} minimum lower bound.
 * @param {number} maximum upper bound.
 * @returns {number} validated integer.
 */
function readPositiveInteger(value, fallback, field, minimum, maximum) {
  if (value === undefined || value === null) return fallback
  if (typeof value !== 'number' || !Number.isInteger(value) || value < minimum || value > maximum) {
    throw new GuardConfigError(`${field} must be an integer between ${minimum} and ${maximum}`, 'invalid-argument')
  }
  return value
}

/**
 * @param {object} args tool arguments.
 * @param {unknown} value settled result.
 * @returns {string} rendered execution.
 */
function renderExecution(args, value) {
  const lines = [
    `$ ${typeof args?.command === 'string' ? args.command : readStringValue(value, 'command')}`,
    `exit ${readNumber(value, 'exitCode', -1)}${value?.signal ? ` (signal ${value.signal})` : ''}${value?.timedOut === true ? ' [timed out]' : ''}`,
  ]
  const stdout = readStringValue(value, 'stdout')
  const stderr = readStringValue(value, 'stderr')
  if (stdout !== '') lines.push('stdout:', stdout.replace(/\n$/, ''))
  if (stderr !== '') lines.push('stderr:', stderr.replace(/\n$/, ''))
  if (stdout === '' && stderr === '') lines.push('(no output)')
  if (value?.truncated === true) lines.push('[output truncated]')
  return lines.join('\n')
}

/**
 * @param {object} args tool arguments.
 * @param {unknown} value settled result.
 * @returns {string} rendered file content.
 */
function renderRead(args, value) {
  const offset = readNumber(value, 'offset', 1)
  const total = readNumber(value, 'totalLines', 0)
  const content = readStringValue(value, 'content')
  const end = offset + Math.max(0, content === '' ? 0 : content.split('\n').length - 1)
  const header = `${readStringValue(value, 'path')} · lines ${offset}-${end} of ${total}${value?.truncated === true ? ' (truncated)' : ''}`
  return `${header}\n${content}`
}

/**
 * @param {unknown} value status result.
 * @returns {string} rendered status.
 */
function renderStatus(value) {
  if (value?.ok !== true) {
    const error = value?.error
    return `SSH Guard status: failed\n${typeof error?.code === 'string' ? `${error.code}: ` : ''}${typeof error?.message === 'string' ? error.message : 'unknown error'}\n${readStringValue(value, 'workspace')}`
  }
  const host = value.host ?? {}
  const container = value.container
  const lines = [
    'SSH Guard status: connected',
    `user: ${host.user ?? '?'}`,
    `host: ${host.host ?? '?'}`,
    `workspace: ${value.workspace ?? host.pwd ?? '?'}`,
    `kernel: ${host.uname ?? '?'}`,
    `container: ${Object.keys(container).length === 0 ? 'none' : `${container.containerHost ?? host.host ?? '?'} / ${container.containerPwd ?? '?'}`}`,
    `policy: ${value.policy ?? '?'}`,
    `latency: ${value.latencyMs ?? '?'} ms`,
  ]
  if (typeof value.inheritedFrom === 'string' && value.inheritedFrom !== '') lines.push(`config inherited from: ${value.inheritedFrom}`)
  return lines.join('\n')
}

/**
 * @param {unknown} value result value.
 * @param {string} key field name.
 * @returns {string} field text or empty.
 */
function readStringValue(value, key) {
  const field = value?.[key]
  return typeof field === 'string' ? field : ''
}

/**
 * @param {unknown} value result value.
 * @param {string} key field name.
 * @param {number | undefined} fallback fallback.
 * @returns {number} field number or fallback.
 */
function readNumber(value, key, fallback) {
  const field = value?.[key]
  return typeof field === 'number' ? field : fallback
}

/**
 * @param {readonly object[]} content content blocks.
 * @returns {string} text of every text block.
 */
function textOf(content) {
  return content.filter((block) => block?.type === 'text').map((block) => block.text).join('\n')
}

/**
 * @param {string} text source.
 * @param {number} limit maximum length.
 * @returns {string} truncated text.
 */
function truncate(text, limit) {
  return text.length <= limit ? text : `${text.slice(0, Math.max(0, limit - 1))}…`
}
