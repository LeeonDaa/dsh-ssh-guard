/**
 * OpenSSH transport for SSH Guard.
 *
 * The plugin never opens a raw shell on the host side: every remote operation
 * is one `ssh` child process whose remote command is assembled from validated
 * values and POSIX single-quoted arguments. Local option injection is prevented
 * by validating the host and user; remote command injection is prevented by
 * quoting every value that reaches the remote shell.
 */

import { spawn } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { posix } from 'node:path'
import { GuardConfigError, GuardTransportError } from './errors.js'

/**
 * Quote one value for a POSIX shell.
 *
 * @param {string} value raw value.
 * @returns {string} single-quoted argument safe for `sh`.
 */
export function shellQuote(value) {
  return `'${String(value).replaceAll("'", `'\\''`)}'`
}

/**
 * Wrap a command so it runs in the configured workspace and container.
 *
 * @param {{ workdir: string, container: string, containerRuntime: 'docker' | 'podman', command: string }} request target and command.
 * @returns {string} remote shell command.
 */
export function buildRemoteCommand(request) {
  const script = `cd ${shellQuote(request.workdir)} && ${request.command}`
  if (request.container === '') return `sh -lc ${shellQuote(script)}`
  return `${request.containerRuntime} exec -i ${shellQuote(request.container)} sh -lc ${shellQuote(script)}`
}

/**
 * @typedef {object} ExecutionResult
 * @property {number} code process exit code, or -1 when no numeric code was reported.
 * @property {string | null} signal terminating signal.
 * @property {string} stdout captured stdout (possibly truncated).
 * @property {string} stderr captured stderr (possibly truncated).
 * @property {boolean} truncated whether either stream exceeded the capture limit.
 * @property {boolean} timedOut whether the local deadline killed the process.
 * @property {number} durationMs elapsed wall time.
 */

/**
 * Run one remote command through the local `ssh` executable.
 *
 * @param {object} request invocation.
 * @param {import('./config.js').SessionConfig} request.session validated target.
 * @param {string} request.command remote shell command.
 * @param {string | Buffer} [request.input] optional stdin payload.
 * @param {number} request.timeoutMs local deadline.
 * @param {number} request.maxOutputBytes capture limit per stream.
 * @param {string} request.sshBinary local ssh executable.
 * @param {number} request.connectTimeoutMs SSH connection timeout.
 * @param {AbortSignal} [request.signal] caller cancellation.
 * @returns {Promise<ExecutionResult>} settled process output.
 */
export async function runRemote(request) {
  const startedAt = Date.now()
  const args = buildSshArguments(request.session, request.command, request.connectTimeoutMs)
  const child = spawn(request.sshBinary, args, {
    stdio: ['pipe', 'pipe', 'pipe'],
    env: process.env,
  })

  return await new Promise((resolvePromise, rejectPromise) => {
    let settled = false
    let timedOut = false
    let stdoutBytes = 0
    let stderrBytes = 0
    let truncated = false
    const stdoutChunks = []
    const stderrChunks = []

    const finish = (result) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      request.signal?.removeEventListener('abort', onAbort)
      resolvePromise(result)
    }
    const fail = (error) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      request.signal?.removeEventListener('abort', onAbort)
      rejectPromise(error)
    }
    const capture = (chunk, kind) => {
      const bytes = chunk.length
      if (kind === 'stdout') {
        stdoutBytes += bytes
        if (stdoutBytes <= request.maxOutputBytes) stdoutChunks.push(chunk)
        else truncated = true
      } else {
        stderrBytes += bytes
        if (stderrBytes <= request.maxOutputBytes) stderrChunks.push(chunk)
        else truncated = true
      }
    }
    const onAbort = () => {
      child.kill('SIGKILL')
    }

    const timer = setTimeout(() => {
      timedOut = true
      child.kill('SIGKILL')
    }, request.timeoutMs)
    timer.unref?.()

    if (request.signal?.aborted === true) {
      child.kill('SIGKILL')
    } else {
      request.signal?.addEventListener('abort', onAbort, { once: true })
    }

    child.stdout?.on('data', (chunk) => capture(chunk, 'stdout'))
    child.stderr?.on('data', (chunk) => capture(chunk, 'stderr'))
    child.on('error', (error) => {
      fail(new GuardTransportError(`Could not start ${request.sshBinary}: ${error.message}`, 'ssh-spawn-failed', { cause: error }))
    })
    child.on('close', (code, signal) => {
      finish({
        code: typeof code === 'number' ? code : -1,
        signal: signal ?? null,
        stdout: Buffer.concat(stdoutChunks).toString('utf8'),
        stderr: Buffer.concat(stderrChunks).toString('utf8'),
        truncated,
        timedOut,
        durationMs: Date.now() - startedAt,
      })
    })

    if (child.stdin !== null) {
      child.stdin.on('error', (error) => {
        if (error.code !== 'EPIPE') fail(new GuardTransportError(`SSH stdin failed: ${error.message}`, 'ssh-stdin-failed', { cause: error }))
      })
      child.stdin.end(request.input ?? '')
    }
  })
}

/**
 * Build the local argument vector. Host, user and port are validated by
 * `validateSessionConfig`, so no value can be mistaken for an option.
 *
 * @param {import('./config.js').SessionConfig} session validated target.
 * @param {string} remoteCommand remote command text.
 * @param {number} connectTimeoutMs SSH connection timeout.
 * @returns {string[]} `ssh` arguments.
 */
export function buildSshArguments(session, remoteCommand, connectTimeoutMs) {
  const seconds = Math.max(1, Math.ceil(connectTimeoutMs / 1_000))
  const args = [
    '-o', 'BatchMode=yes',
    '-o', `ConnectTimeout=${seconds}`,
    '-o', 'ServerAliveInterval=15',
    '-o', 'ServerAliveCountMax=2',
    '-o', 'StrictHostKeyChecking=accept-new',
    '-o', 'LogLevel=ERROR',
    '-p', String(session.port),
  ]
  if (session.identityFile !== '') args.push('-i', session.identityFile)
  args.push(`${session.user}@${session.host}`)
  args.push(remoteCommand)
  return args
}

/**
 * Build the command that reads one line range and its total line count.
 *
 * @param {string} path absolute remote path.
 * @param {number} offset 1-based first line.
 * @param {number} limit maximum number of lines.
 * @returns {{ command: string, marker: string }} command and its response separator.
 */
export function buildReadCommand(path, offset, limit) {
  const marker = `@@SSHG_BODY_${randomBytes(4).toString('hex')}@@`
  const end = offset + limit - 1
  const command = [
    `awk 'END { print NR }' ${shellQuote(path)}`,
    `printf '\\n${marker}\\n'`,
    `sed -n ${shellQuote(`${offset},${end}p`)} -- ${shellQuote(path)}`,
  ].join('; ')
  return { command, marker }
}

/**
 * Build the command that writes stdin into a remote file.
 *
 * @param {string} path absolute remote path.
 * @param {boolean} createDirectories whether to create missing parent directories.
 * @returns {string} remote shell command.
 */
export function buildWriteCommand(path, createDirectories) {
  const dir = posix.dirname(path)
  const mkdir = createDirectories && dir !== '/' ? `mkdir -p -- ${shellQuote(dir)} && ` : ''
  return `${mkdir}umask 077; cat > ${shellQuote(path)}`
}

/**
 * @param {string} path absolute remote directory.
 * @returns {string} remote listing command.
 */
export function buildListCommand(path) {
  return `LC_ALL=C ls -la -- ${shellQuote(path)}`
}

/**
 * @param {import('./config.js').SessionConfig} session target.
 * @param {string} path absolute remote path.
 * @returns {string} remote canonicalization command.
 */
export function buildCanonicalizeCommand(session, path) {
  void session
  return `realpath -m -- ${shellQuote(path)}`
}

/**
 * Read a remote text file.
 *
 * @param {object} request invocation.
 * @param {import('./config.js').SessionConfig} request.session target.
 * @param {string} request.path absolute canonical path.
 * @param {number} request.offset 1-based first line.
 * @param {number} request.limit maximum lines.
 * @param {string} request.sshBinary local ssh executable.
 * @param {number} request.connectTimeoutMs SSH connection timeout.
 * @param {number} request.timeoutMs local deadline.
 * @param {number} request.maxOutputBytes capture limit.
 * @param {AbortSignal} [request.signal] cancellation.
 * @returns {Promise<{ content: string, totalLines: number, truncated: boolean }>} file slice.
 */
export async function readRemoteFile(request) {
  const { command, marker } = buildReadCommand(request.path, request.offset, request.limit)
  const result = await runRemote({
    session: request.session,
    command: buildRemoteCommand({ ...request.session, command }),
    input: '',
    timeoutMs: request.timeoutMs,
    maxOutputBytes: request.maxOutputBytes,
    sshBinary: request.sshBinary,
    connectTimeoutMs: request.connectTimeoutMs,
    signal: request.signal,
  })
  if (result.code !== 0) {
    throw new GuardTransportError(`Reading ${request.path} failed: ${firstLine(result.stderr) || `exit code ${result.code}`}`, 'ssh-read-failed')
  }
  const [countText, body = ''] = result.stdout.split(marker)
  const totalLines = Number.parseInt(countText.trim(), 10)
  return {
    content: body.replace(/^\n/, '').replace(/\n$/, ''),
    totalLines: Number.isFinite(totalLines) ? totalLines : 0,
    truncated: result.truncated,
  }
}

/**
 * Write a remote text file through stdin.
 *
 * @param {object} request invocation.
 * @param {import('./config.js').SessionConfig} request.session target.
 * @param {string} request.path absolute canonical path.
 * @param {string} request.content file content.
 * @param {boolean} request.createDirectories create missing parent directories.
 * @param {string} request.sshBinary local ssh executable.
 * @param {number} request.connectTimeoutMs SSH connection timeout.
 * @param {number} request.timeoutMs local deadline.
 * @param {number} request.maxOutputBytes capture limit.
 * @param {AbortSignal} [request.signal] cancellation.
 * @returns {Promise<{ bytes: number, stderr: string }>} write outcome.
 */
export async function writeRemoteFile(request) {
  const result = await runRemote({
    session: request.session,
    command: buildRemoteCommand({
      ...request.session,
      command: buildWriteCommand(request.path, request.createDirectories),
    }),
    input: request.content,
    timeoutMs: request.timeoutMs,
    maxOutputBytes: request.maxOutputBytes,
    sshBinary: request.sshBinary,
    connectTimeoutMs: request.connectTimeoutMs,
    signal: request.signal,
  })
  if (result.code !== 0) {
    throw new GuardTransportError(`Writing ${request.path} failed: ${firstLine(result.stderr) || `exit code ${result.code}`}`, 'ssh-write-failed')
  }
  return { bytes: Buffer.byteLength(request.content, 'utf8'), stderr: result.stderr }
}

/**
 * List a remote directory.
 *
 * @param {object} request invocation.
 * @param {import('./config.js').SessionConfig} request.session target.
 * @param {string} request.path absolute canonical path.
 * @param {string} request.sshBinary local ssh executable.
 * @param {number} request.connectTimeoutMs SSH connection timeout.
 * @param {number} request.timeoutMs local deadline.
 * @param {number} request.maxOutputBytes capture limit.
 * @param {AbortSignal} [request.signal] cancellation.
 * @returns {Promise<{ listing: string, truncated: boolean }>} raw listing.
 */
export async function listRemoteDirectory(request) {
  const result = await runRemote({
    session: request.session,
    command: buildRemoteCommand({
      ...request.session,
      command: buildListCommand(request.path),
    }),
    input: '',
    timeoutMs: request.timeoutMs,
    maxOutputBytes: request.maxOutputBytes,
    sshBinary: request.sshBinary,
    connectTimeoutMs: request.connectTimeoutMs,
    signal: request.signal,
  })
  if (result.code !== 0) {
    throw new GuardTransportError(`Listing ${request.path} failed: ${firstLine(result.stderr) || `exit code ${result.code}`}`, 'ssh-list-failed')
  }
  return { listing: result.stdout, truncated: result.truncated }
}

/**
 * Resolve `realpath -m` on the remote host, with a short per-path cache so a
 * read/edit round trip does not pay an extra SSH connection every time.
 *
 * @param {{ ttlMs?: number, maxEntries?: number }} [options] cache tuning.
 * @returns {{ resolve: (request: { session: import('./config.js').SessionConfig, path: string, sshBinary: string, connectTimeoutMs: number, timeoutMs: number, maxOutputBytes: number, signal?: AbortSignal }) => Promise<string>, clear: () => void }} resolver.
 */
export function createPathResolver(options = {}) {
  const ttlMs = options.ttlMs ?? 30_000
  const maxEntries = options.maxEntries ?? 200
  /** @type {Map<string, { value: string, expiresAt: number }>} */
  const cache = new Map()

  return {
    async resolve(request) {
      const key = `${request.session.container}\0${request.session.workdir}\0${request.path}`
      const cached = cache.get(key)
      if (cached && cached.expiresAt > Date.now()) return cached.value
      const result = await runRemote({
        session: request.session,
        command: buildRemoteCommand({
          ...request.session,
          command: buildCanonicalizeCommand(request.session, request.path),
        }),
        input: '',
        timeoutMs: request.timeoutMs,
        maxOutputBytes: request.maxOutputBytes,
        sshBinary: request.sshBinary,
        connectTimeoutMs: request.connectTimeoutMs,
        signal: request.signal,
      })
      const resolved = result.stdout.trim()
      if (result.code !== 0 || resolved === '') {
        throw new GuardTransportError(`Could not resolve ${request.path} on the remote host: ${firstLine(result.stderr) || 'empty realpath output'}`, 'path-resolution-failed')
      }
      cache.set(key, { value: resolved, expiresAt: Date.now() + ttlMs })
      if (cache.size > maxEntries) {
        const oldest = cache.keys().next().value
        if (oldest !== undefined) cache.delete(oldest)
      }
      return resolved
    },
    clear() {
      cache.clear()
    },
  }
}

/**
 * Inspect the SSH target and, when configured, the container.
 *
 * @param {object} request invocation.
 * @param {import('./config.js').SessionConfig} request.session target.
 * @param {string} request.sshBinary local ssh executable.
 * @param {number} request.connectTimeoutMs SSH connection timeout.
 * @param {number} request.timeoutMs local deadline.
 * @param {number} request.maxOutputBytes capture limit.
 * @param {AbortSignal} [request.signal] cancellation.
 * @returns {Promise<{ ok: true, host: object, container: object | null, latencyMs: number } | { ok: false, error: { code: string, message: string } }>} probe outcome.
 */
export async function probeRemote(request) {
  const startedAt = Date.now()
  try {
    const host = await runHostProbe(request)
    let container = null
    if (request.session.container !== '') {
      container = await runContainerProbe(request)
    }
    return { ok: true, host, container, latencyMs: Date.now() - startedAt }
  } catch (error) {
    const guardError = error instanceof GuardTransportError
      ? error
      : new GuardTransportError(error instanceof Error ? error.message : String(error), 'ssh-probe-failed')
    return { ok: false, error: { code: guardError.code, message: guardError.message } }
  }
}

/**
 * @param {object} request probe invocation.
 * @returns {Promise<object>} parsed host fields.
 */
async function runHostProbe(request) {
  const container = request.session.container
  const runtime = request.session.containerRuntime
  const inspect = container === ''
    ? "printf 'containerState=%s\\n' none"
    : `if command -v ${runtime} >/dev/null 2>&1; then printf 'containerState=%s\\n' "$(${runtime} inspect -f '{{.State.Status}}' ${shellQuote(container)} 2>/dev/null || printf unknown)"; else printf 'containerState=cli-missing\\n'; fi`
  const command = [
    "printf 'user=%s\\n' \"$(id -un 2>/dev/null || printf unknown)\"",
    "printf 'host=%s\\n' \"$(hostname 2>/dev/null || printf unknown)\"",
    "printf 'pwd=%s\\n' \"$(pwd)\"",
    "printf 'uname=%s\\n' \"$(uname -srm 2>/dev/null || printf unknown)\"",
    inspect,
  ].join('; ')
  const result = await runRemote({
    session: request.session,
    command: buildRemoteCommand({ ...request.session, container: '', command }),
    input: '',
    timeoutMs: request.timeoutMs,
    maxOutputBytes: request.maxOutputBytes,
    sshBinary: request.sshBinary,
    connectTimeoutMs: request.connectTimeoutMs,
    signal: request.signal,
  })
  if (result.code !== 0) {
    throw new GuardTransportError(`SSH probe failed: ${firstLine(result.stderr) || `exit code ${result.code}`}`, 'ssh-probe-failed')
  }
  return parseKeyValue(result.stdout)
}

/**
 * @param {object} request probe invocation.
 * @returns {Promise<object>} parsed container fields.
 */
async function runContainerProbe(request) {
  const command = [
    "printf 'user=%s\\n' \"$(id -un 2>/dev/null || printf unknown)\"",
    "printf 'containerHost=%s\\n' \"$(hostname 2>/dev/null || printf unknown)\"",
    "printf 'containerPwd=%s\\n' \"$(pwd)\"",
    "printf 'containerUname=%s\\n' \"$(uname -srm 2>/dev/null || printf unknown)\"",
  ].join('; ')
  const result = await runRemote({
    session: request.session,
    command: buildRemoteCommand({ ...request.session, command }),
    input: '',
    timeoutMs: request.timeoutMs,
    maxOutputBytes: request.maxOutputBytes,
    sshBinary: request.sshBinary,
    connectTimeoutMs: request.connectTimeoutMs,
    signal: request.signal,
  })
  if (result.code !== 0) {
    throw new GuardTransportError(`Container probe failed: ${firstLine(result.stderr) || `exit code ${result.code}`}`, 'container-probe-failed')
  }
  return parseKeyValue(result.stdout)
}

/**
 * @param {string} text `key=value` lines.
 * @returns {Record<string, string>} parsed fields.
 */
function parseKeyValue(text) {
  /** @type {Record<string, string>} */
  const result = {}
  for (const line of text.split(/\r?\n/)) {
    const index = line.indexOf('=')
    if (index <= 0) continue
    result[line.slice(0, index)] = line.slice(index + 1)
  }
  return result
}

/**
 * @param {string} text multi-line stderr.
 * @returns {string} first non-empty line.
 */
function firstLine(text) {
  return text.split(/\r?\n/).map((line) => line.trim()).find((line) => line !== '') ?? ''
}

/**
 * Validate that a local identity file is usable before a probe or command.
 * This is a local preflight; it does not read the key.
 *
 * @param {string} path configured identity file.
 * @param {(path: string) => boolean} exists local existence check.
 * @returns {void}
 */
export function assertIdentityFile(path, exists) {
  if (path !== '' && !exists(path)) {
    throw new GuardConfigError(`identityFile does not exist: ${path}`, 'invalid-identity-file')
  }
}
