/**
 * Host HTTP routes used by the composer dialog.
 *
 * The route is owner-authenticated by the Web server. POST requests additionally
 * require a JSON body, a package-specific header, and (when the browser sends
 * one) a same-origin `Origin`, so a cross-site form cannot rewrite the policy.
 */

import { validateSessionConfig } from './config.js'
import { GuardConfigError, GuardError, GuardTransportError } from './errors.js'
import { describeBuiltinRules } from './policy.js'
import { probeRemote } from './ssh.js'

const SESSION_ID_RE = /^[A-Za-z0-9._:-]{1,128}$/
const MAX_BODY_BYTES = 2 * 1024 * 1024

/**
 * Register the `/ssh-guard` HTTP prefix as one effect.
 *
 * @param {import('@deepseek-ai/cordis').Context} ctx host context that owns the route.
 * @param {object} wiring dependencies.
 * @param {import('./store.js').GuardStore} wiring.store vault.
 * @param {ReturnType<import('./config.js').normalizePluginConfig>} wiring.pluginConfig deployment settings.
 * @param {(sessionId: string) => string | undefined} wiring.parentOfSession parent lookup.
 * @param {(sessionId: string) => { config: import('./config.js').SessionConfig, ownerSessionId: string } | undefined} wiring.resolveConfigById effective config lookup.
 * @returns {() => void} route disposer.
 */
export function registerRoutes(ctx, wiring) {
  return ctx.webServer.register({
    kind: 'prefix',
    path: '/ssh-guard',
    auth: 'required',
    handler: async (request, response, peer) => {
      try {
        await handle(ctx, wiring, request, response, peer)
      } catch (error) {
        writeFailure(response, error)
      }
    },
  })
}

/**
 * @param {import('@deepseek-ai/cordis').Context} ctx host context.
 * @param {object} wiring dependencies.
 * @param {import('node:http').IncomingMessage} request incoming request.
 * @param {import('node:http').ServerResponse} response outgoing response.
 * @param {{ principal?: { kind?: string } } | undefined} peer admitted web peer.
 * @returns {Promise<void>} resolves after the response is written.
 */
async function handle(ctx, wiring, request, response, peer) {
  if (peer?.principal !== undefined && peer.principal.kind !== 'owner') {
    writeJson(response, 403, { error: { code: 'forbidden', message: 'SSH Guard is owner-only.' } })
    return
  }
  const url = new URL(request.url ?? '/', 'http://ssh-guard.invalid')
  const method = request.method ?? 'GET'

  if (method === 'GET' && url.pathname === '/ssh-guard/state') {
    const sessionId = readSessionId(url.searchParams.get('sessionId'))
    writeJson(response, 200, buildState(wiring, sessionId))
    return
  }

  if (method === 'POST' && (url.pathname === '/ssh-guard/config' || url.pathname === '/ssh-guard/delete' || url.pathname === '/ssh-guard/test')) {
    assertMutationRequest(request)
    const body = await readJsonBody(request)
    if (url.pathname === '/ssh-guard/config') {
      const sessionId = readSessionId(body.sessionId)
      const config = validateSessionConfig(body.config)
      if (wiring.store.compromised) {
        throw new GuardError('vault-unreadable', 'The vault failed authentication. Delete or restore the vault before saving a policy.')
      }
      await wiring.store.save(sessionId, config)
      writeJson(response, 200, buildState(wiring, sessionId))
      return
    }
    if (url.pathname === '/ssh-guard/delete') {
      const sessionId = readSessionId(body.sessionId)
      await wiring.store.delete(sessionId)
      writeJson(response, 200, buildState(wiring, sessionId))
      return
    }
    const config = body.config === undefined
      ? effectiveConfigForTest(wiring, readSessionId(body.sessionId))
      : validateSessionConfig(body.config)
    const probe = await probeRemote({
      session: config,
      sshBinary: wiring.pluginConfig.sshBinary,
      connectTimeoutMs: wiring.pluginConfig.connectTimeoutMs,
      timeoutMs: wiring.pluginConfig.statusTimeoutMs,
      maxOutputBytes: wiring.pluginConfig.maxOutputBytes,
    })
    writeJson(response, 200, { ok: probe.ok, probe, testedAt: Date.now() })
    return
  }

  if (method === 'GET' && url.pathname === '/ssh-guard/audit') {
    const sessionId = readSessionId(url.searchParams.get('sessionId'))
    writeJson(response, 200, { sessionId, audit: wiring.store.getAudit(sessionId).slice().reverse() })
    return
  }

  writeJson(response, 404, { error: { code: 'not-found', message: 'Unknown SSH Guard route.' } })
}

/**
 * @param {object} wiring dependencies.
 * @param {string} sessionId session id.
 * @returns {object} dialog state.
 */
function buildState(wiring, sessionId) {
  const own = wiring.store.get(sessionId) ?? null
  const resolved = wiring.resolveConfigById(sessionId)
  return {
    sessionId,
    config: own,
    effective: resolved?.config ?? null,
    inheritedFrom: resolved && resolved.ownerSessionId !== sessionId ? resolved.ownerSessionId : null,
    builtins: describeBuiltinRules(),
    defaults: { port: 22, containerRuntime: 'docker', enabled: true, readOnly: false, strict: false },
    audit: wiring.store.getAudit(sessionId).slice(-30).reverse(),
    compromised: wiring.store.compromised,
    loadError: wiring.store.loadError === null ? null : wiring.store.loadError.message,
    serverTime: Date.now(),
  }
}

/**
 * @param {object} wiring dependencies.
 * @param {string} sessionId session id.
 * @returns {import('./config.js').SessionConfig} stored or inherited config.
 */
function effectiveConfigForTest(wiring, sessionId) {
  const resolved = wiring.resolveConfigById(sessionId)
  if (!resolved) throw new GuardConfigError('No policy is saved for this session yet; save it before testing.', 'not-configured')
  return resolved.config
}

/**
 * @param {string | null | undefined} value query or body value.
 * @returns {string} validated session id.
 */
function readSessionId(value) {
  if (typeof value !== 'string' || !SESSION_ID_RE.test(value)) {
    throw new GuardConfigError('A valid sessionId is required.', 'invalid-session-id')
  }
  return value
}

/**
 * @param {import('node:http').IncomingMessage} request incoming request.
 * @returns {void}
 */
function assertMutationRequest(request) {
  const contentType = request.headers['content-type'] ?? ''
  if (!String(contentType).toLowerCase().startsWith('application/json')) {
    throw new GuardConfigError('Content-Type must be application/json.', 'invalid-content-type')
  }
  if (request.headers['x-dsh-ssh-guard'] !== '1') {
    throw new GuardConfigError('Missing the x-dsh-ssh-guard request header.', 'csrf-rejected')
  }
  const origin = request.headers.origin
  if (origin !== undefined) {
    let originHost
    try {
      originHost = new URL(String(origin)).host
    } catch {
      throw new GuardConfigError('Invalid Origin header.', 'csrf-rejected')
    }
    if (originHost !== request.headers.host) throw new GuardConfigError('Cross-origin SSH Guard requests are rejected.', 'csrf-rejected')
  }
}

/**
 * @param {import('node:http').IncomingMessage} request incoming request.
 * @returns {Promise<Record<string, unknown>>} parsed JSON object.
 */
async function readJsonBody(request) {
  let size = 0
  const chunks = []
  for await (const chunk of request) {
    size += chunk.length
    if (size > MAX_BODY_BYTES) {
      request.destroy()
      throw new GuardConfigError('Request body is too large.', 'body-too-large')
    }
    chunks.push(chunk)
  }
  const text = Buffer.concat(chunks).toString('utf8')
  if (text.trim() === '') return {}
  try {
    const parsed = JSON.parse(text)
    if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
      throw new Error('JSON body must be an object')
    }
    return parsed
  } catch (error) {
    throw new GuardConfigError(`Invalid JSON body: ${error instanceof Error ? error.message : String(error)}`, 'invalid-json')
  }
}

/**
 * @param {import('node:http').ServerResponse} response outgoing response.
 * @param {number} status HTTP status.
 * @param {unknown} data JSON value.
 * @returns {void}
 */
function writeJson(response, status, data) {
  const body = JSON.stringify(data)
  response.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
  })
  response.end(body)
}

/**
 * @param {import('node:http').ServerResponse} response outgoing response.
 * @param {unknown} error failure.
 * @returns {void}
 */
function writeFailure(response, error) {
  if (error instanceof GuardTransportError) {
    writeJson(response, 502, { error: { code: error.code, message: error.message } })
    return
  }
  if (error instanceof GuardConfigError) {
    writeJson(response, 400, { error: { code: error.code, message: error.message } })
    return
  }
  if (error instanceof GuardError) {
    writeJson(response, 400, { error: { code: error.code, message: error.message } })
    return
  }
  writeJson(response, 500, { error: { code: 'internal-error', message: 'SSH Guard hit an unexpected failure.' } })
}
