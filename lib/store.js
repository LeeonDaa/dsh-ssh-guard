/**
 * Durable per-session configuration with tamper evidence and an in-memory
 * audit ring.
 *
 * The vault is a single JSON document authenticated with an HMAC key kept
 * beside it. `sessions.json` is written atomically and never contains a secret
 * from the SSH target; `vault.key` exists only to detect a policy edit that did
 * not go through this store. Tamper evidence is not tamper proof: the same OS
 * account can read both files. Container confinement and the remote account
 * remain the enforcing boundary.
 */

import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto'
import { chmod, mkdir, readFile, rename, unlink, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import { validateSessionConfig } from './config.js'
import { GuardError } from './errors.js'

const VAULT_FORMAT = 'dsh-ssh-guard/vault/v1'
const SESSION_ID_RE = /^[A-Za-z0-9._:-]{1,128}$/

/**
 * @typedef {import('./config.js').SessionConfig} SessionConfig
 * @typedef {{ time: number, action: string, target: string, decision: string, reason: string, exitCode?: number, durationMs?: number }} AuditEntry
 */

/**
 * Read and write the guard vault.
 */
export class GuardStore {
  /**
   * @param {{ dataDir: string, auditLimit: number, logger?: { warn?: (message: string) => void } }} options store location and limits.
   */
  constructor(options) {
    this.dataDir = options.dataDir
    this.auditLimit = options.auditLimit
    this.logger = options.logger
    this.file = join(options.dataDir, 'sessions.json')
    this.keyFile = join(options.dataDir, 'vault.key')
    /** @type {Map<string, SessionConfig>} */
    this.sessions = new Map()
    /** @type {Map<string, AuditEntry[]>} */
    this.audit = new Map()
    /** @type {Error | null} */
    this.loadError = null
    this.loaded = false
    this.writeChain = Promise.resolve()
  }

  /**
   * Load and verify the vault. A missing file is an empty vault; a file that
   * fails authentication rejects and leaves `loadError` set.
   *
   * @returns {Promise<void>} resolves after the vault is ready.
   */
  async load() {
    if (this.loaded) return
    this.loaded = true
    let text
    try {
      text = await readFile(this.file, 'utf8')
    } catch (error) {
      if (isMissingFile(error)) return
      this.recordLoadFailure(error)
      throw new GuardError('vault-unreadable', `SSH Guard could not read its vault: ${this.loadError.message}`, { cause: error })
    }

    try {
      const parsed = JSON.parse(text)
      if (parsed?.format !== VAULT_FORMAT || typeof parsed.payload !== 'object' || parsed.payload === null || typeof parsed.sig !== 'string') {
        throw new GuardError('vault-invalid', 'The SSH Guard vault has an unsupported format.')
      }
      const key = await this.readKey()
      verifySignature(key, parsed.payload, parsed.sig)
      const sessions = parsed.payload.sessions
      if (typeof sessions !== 'object' || sessions === null || Array.isArray(sessions)) {
        throw new GuardError('vault-invalid', 'The SSH Guard vault has no session table.')
      }
      const next = new Map()
      for (const [id, record] of Object.entries(sessions)) {
        if (!SESSION_ID_RE.test(id)) throw new GuardError('vault-invalid', `The SSH Guard vault contains an invalid session id: ${JSON.stringify(id)}`)
        next.set(id, validateSessionConfig(record, typeof record?.updatedAt === 'number' ? record.updatedAt : Date.now()))
      }
      this.sessions = next
    } catch (error) {
      this.recordLoadFailure(error)
      throw new GuardError('vault-unreadable', `SSH Guard could not verify its vault: ${this.loadError.message}`, { cause: error })
    }
  }

  /**
   * @param {unknown} error load failure.
   * @returns {void}
   */
  recordLoadFailure(error) {
    this.loadError = error instanceof Error ? error : new Error(String(error))
    this.logger?.warn?.(`dsh-ssh-guard: vault load failed: ${this.loadError.message}`)
  }

  /**
   * @param {string} sessionId session id.
   * @returns {SessionConfig | undefined} the session's own record.
   */
  get(sessionId) {
    assertSessionId(sessionId)
    return this.sessions.get(sessionId)
  }

  /**
   * Resolve a session's record, following subagent and fork parent links.
   *
   * @param {string} sessionId session id.
   * @param {(id: string) => string | undefined} [parentOf] parent lookup.
   * @returns {{ config: SessionConfig, ownerSessionId: string } | undefined} effective record and its owner.
   */
  resolve(sessionId, parentOf) {
    let current = sessionId
    for (let depth = 0; depth < 8; depth += 1) {
      const config = this.get(current)
      if (config) return { config, ownerSessionId: current }
      const parent = parentOf?.(current)
      if (parent === undefined || parent === '') return undefined
      current = parent
    }
    return undefined
  }

  /**
   * Persist one session's config.
   *
   * @param {string} sessionId session id.
   * @param {SessionConfig} config normalized config.
   * @returns {Promise<SessionConfig>} the stored record.
   */
  async save(sessionId, config) {
    assertSessionId(sessionId)
    return await this.enqueueWrite(async () => {
      const next = new Map(this.sessions)
      next.set(sessionId, config)
      await this.writeVault(next)
      this.sessions = next
      return config
    })
  }

  /**
   * Remove one session's config.
   *
   * @param {string} sessionId session id.
   * @returns {Promise<boolean>} whether a record existed.
   */
  async delete(sessionId) {
    assertSessionId(sessionId)
    return await this.enqueueWrite(async () => {
      if (!this.sessions.has(sessionId)) return false
      const next = new Map(this.sessions)
      next.delete(sessionId)
      await this.writeVault(next)
      this.sessions = next
      return true
    })
  }

  /**
   * Append one bounded audit entry.
   *
   * @param {string} sessionId session id.
   * @param {AuditEntry} entry settled operation.
   * @returns {void}
   */
  recordAudit(sessionId, entry) {
    if (!SESSION_ID_RE.test(sessionId)) return
    const entries = this.audit.get(sessionId) ?? []
    entries.push(entry)
    if (entries.length > this.auditLimit) entries.splice(0, entries.length - this.auditLimit)
    this.audit.set(sessionId, entries)
  }

  /**
   * @param {string} sessionId session id.
   * @returns {AuditEntry[]} audit entries, newest last.
   */
  getAudit(sessionId) {
    return [...(this.audit.get(sessionId) ?? [])]
  }

  /**
   * @returns {boolean} whether a verified vault was loaded.
   */
  get compromised() {
    return this.loadError !== null
  }

  /**
   * @param {() => Promise<unknown>} operation write operation.
   * @returns {Promise<any>} operation result after earlier writes settle.
   */
  async enqueueWrite(operation) {
    const next = this.writeChain.then(operation, operation)
    this.writeChain = next.then(() => undefined, () => undefined)
    return await next
  }

  /**
   * @param {Map<string, SessionConfig>} sessions complete session table.
   * @returns {Promise<void>} resolves after the vault is durable.
   */
  async writeVault(sessions) {
    const key = await this.ensureKey()
    const payload = { version: 1, sessions: Object.fromEntries(sessions) }
    const sig = sign(key, payload)
    const document = JSON.stringify({ format: VAULT_FORMAT, payload, sig }, null, 2)
    await mkdir(this.dataDir, { recursive: true, mode: 0o700 })
    const temporary = `${this.file}.tmp-${process.pid}-${randomBytes(4).toString('hex')}`
    try {
      await writeFile(temporary, `${document}\n`, { mode: 0o600 })
      await rename(temporary, this.file)
    } catch (error) {
      await unlink(temporary).catch(() => undefined)
      throw new GuardError('vault-write-failed', `SSH Guard could not save its vault: ${error instanceof Error ? error.message : String(error)}`, { cause: error })
    }
  }

  /**
   * @returns {Promise<Buffer>} the HMAC key, created on first use.
   */
  async ensureKey() {
    try {
      return await this.readKey()
    } catch (error) {
      if (!isMissingFile(error)) throw error
    }
    await mkdir(this.dataDir, { recursive: true, mode: 0o700 })
    const key = randomBytes(32)
    try {
      await writeFile(this.keyFile, key, { mode: 0o600, flag: 'wx' })
      return key
    } catch (error) {
      if (isAlreadyExists(error)) return await this.readKey()
      throw new GuardError('vault-key-failed', `SSH Guard could not create its vault key: ${error instanceof Error ? error.message : String(error)}`, { cause: error })
    }
  }

  /**
   * @returns {Promise<Buffer>} the existing HMAC key.
   */
  async readKey() {
    const key = await readFile(this.keyFile)
    if (key.length !== 32) throw new GuardError('vault-key-invalid', 'The SSH Guard vault key has an unexpected length.')
    await chmod(this.keyFile, 0o600).catch(() => undefined)
    return key
  }
}

/**
 * @param {string} sessionId candidate id.
 * @returns {void}
 */
function assertSessionId(sessionId) {
  if (typeof sessionId !== 'string' || !SESSION_ID_RE.test(sessionId)) {
    throw new GuardError('invalid-session-id', `Invalid session id: ${JSON.stringify(sessionId)}`)
  }
}

/**
 * @param {Buffer} key HMAC key.
 * @param {object} payload vault payload.
 * @returns {string} hexadecimal signature.
 */
function sign(key, payload) {
  return createHmac('sha256', key).update(JSON.stringify(payload)).digest('hex')
}

/**
 * @param {Buffer} key HMAC key.
 * @param {object} payload vault payload.
 * @param {string} signature stored hexadecimal signature.
 * @returns {void}
 */
function verifySignature(key, payload, signature) {
  const expected = Buffer.from(sign(key, payload), 'hex')
  const actual = Buffer.from(signature, 'hex')
  if (expected.length !== actual.length || !timingSafeEqual(expected, actual)) {
    throw new GuardError('vault-tampered', 'The SSH Guard vault failed authentication. Restore it or remove the policy file before using guarded SSH again.')
  }
}

/**
 * @param {unknown} error filesystem error.
 * @returns {boolean} whether the error means the file is absent.
 */
function isMissingFile(error) {
  return typeof error === 'object' && error !== null && 'code' in error && error.code === 'ENOENT'
}

/**
 * @param {unknown} error filesystem error.
 * @returns {boolean} whether the error means the file already exists.
 */
function isAlreadyExists(error) {
  return typeof error === 'object' && error !== null && 'code' in error && error.code === 'EEXIST'
}
