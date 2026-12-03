/**
 * Configuration parsing and validation for SSH Guard.
 *
 * Two independent layers exist. The Loader row configures deployment-wide
 * limits and defaults; the per-session config (edited by the composer button)
 * names the target host and the rules the agent must obey there. Both layers
 * reject malformed input before anything reaches a process spawn.
 */

import { homedir } from 'node:os'
import { isAbsolute, join, normalize, posix, resolve } from 'node:path'
import { GuardConfigError } from './errors.js'

const RULE_KINDS = new Set(['deny', 'allow', 'ask'])
const RULE_ACTIONS = new Set(['exec', 'read', 'write', 'any'])
const CONTAINER_RUNTIMES = new Set(['docker', 'podman'])
const MAX_RULES = 200
const MAX_PATTERN_LENGTH = 300

const HOST_RE = /^[A-Za-z0-9._:%[\]-]+$/
const USER_RE = /^[A-Za-z0-9._-]+$/
const CONTAINER_RE = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/
const SSH_BINARY_RE = /^[A-Za-z0-9._-]+$/
const PROTECTED_WORKDIR_ROOTS = Object.freeze(['/etc', '/proc', '/sys', '/dev', '/boot', '/root'])

/** Deployment-wide defaults; every value is replaceable through the Loader row. */
export const PLUGIN_DEFAULTS = Object.freeze({
  maxOutputBytes: 256 * 1024,
  maxReadBytes: 256 * 1024,
  maxWriteBytes: 512 * 1024,
  commandTimeoutMs: 120_000,
  connectTimeoutMs: 15_000,
  statusTimeoutMs: 30_000,
  auditLimit: 60,
})

/**
 * Resolve and validate the deployment-wide plugin configuration.
 *
 * @param {unknown} raw the Loader row `config` value.
 * @param {{ env?: Record<string, string | undefined> }} [options] environment used to locate DSH home in tests.
 * @returns {typeof PLUGIN_DEFAULTS & { dataDir: string, sshBinary: string }} frozen resolved settings.
 */
export function normalizePluginConfig(raw, options = {}) {
  const input = isRecord(raw) ? raw : {}
  const env = options.env ?? process.env
  const dataDir = readDataDir(input.dataDir, env)
  const sshBinary = readSshBinary(input.sshBinary)
  const maxOutputBytes = readInteger(input.maxOutputBytes, 'maxOutputBytes', PLUGIN_DEFAULTS.maxOutputBytes, 1_024, 16 * 1024 * 1024)
  const maxReadBytes = readInteger(input.maxReadBytes, 'maxReadBytes', PLUGIN_DEFAULTS.maxReadBytes, 1_024, 16 * 1024 * 1024)
  const maxWriteBytes = readInteger(input.maxWriteBytes, 'maxWriteBytes', PLUGIN_DEFAULTS.maxWriteBytes, 1_024, 16 * 1024 * 1024)
  const commandTimeoutMs = readInteger(input.commandTimeoutMs, 'commandTimeoutMs', PLUGIN_DEFAULTS.commandTimeoutMs, 5_000, 600_000)
  const connectTimeoutMs = readInteger(input.connectTimeoutMs, 'connectTimeoutMs', PLUGIN_DEFAULTS.connectTimeoutMs, 1_000, 60_000)
  const statusTimeoutMs = readInteger(input.statusTimeoutMs, 'statusTimeoutMs', PLUGIN_DEFAULTS.statusTimeoutMs, 3_000, 120_000)
  const auditLimit = readInteger(input.auditLimit, 'auditLimit', PLUGIN_DEFAULTS.auditLimit, 1, 500)
  if (maxReadBytes > maxOutputBytes) {
    throw new GuardConfigError('maxReadBytes must not exceed maxOutputBytes', 'invalid-plugin-config')
  }
  return Object.freeze({
    dataDir,
    sshBinary,
    maxOutputBytes,
    maxReadBytes,
    maxWriteBytes,
    commandTimeoutMs,
    connectTimeoutMs,
    statusTimeoutMs,
    auditLimit,
  })
}

/**
 * Validate one session's target and policy and return a normalized record.
 *
 * @param {unknown} input untrusted JSON from the settings dialog.
 * @param {number} [now] timestamp written as `updatedAt`, injectable for tests.
 * @returns {SessionConfig} normalized record safe to persist.
 */
export function validateSessionConfig(input, now = Date.now()) {
  if (!isRecord(input)) throw new GuardConfigError('session config must be an object', 'invalid-session-config')

  const enabled = readBoolean(input.enabled, 'enabled', true)
  const readOnly = readBoolean(input.readOnly, 'readOnly', false)
  const strict = readBoolean(input.strict, 'strict', false)
  const host = readHost(input.host)
  const user = readUser(input.user)
  const port = readPort(input.port)
  const workdir = readWorkdir(input.workdir)
  const container = readContainer(input.container)
  const containerRuntime = readContainerRuntime(input.containerRuntime, container)
  const identityFile = readIdentityFile(input.identityFile)
  const rules = readRules(input.rules)

  return {
    version: 1,
    enabled,
    host,
    port,
    user,
    workdir,
    container,
    containerRuntime,
    identityFile,
    strict,
    readOnly,
    rules,
    updatedAt: now,
  }
}

/**
 * Parse the dialog's line-oriented rule text.
 *
 * Each non-comment line is `kind action pattern`, where pattern is a
 * JavaScript regular expression and may contain spaces.
 *
 * @param {string} text rule editor content.
 * @returns {Rule[]} validated rules in input order.
 */
export function parseRulesText(text) {
  if (typeof text !== 'string') throw new GuardConfigError('rules must be a string', 'invalid-rules')
  const rules = []
  const lines = text.split(/\r?\n/)
  for (let index = 0; index < lines.length; index += 1) {
    const line = lines[index].trim()
    if (line === '' || line.startsWith('#')) continue
    const match = line.match(/^(\S+)\s+(\S+)\s+(.+)$/)
    if (!match) {
      throw new GuardConfigError(`rules line ${index + 1} must be "kind action pattern"`, 'invalid-rule-syntax')
    }
    rules.push(validateRule({ kind: match[1], action: match[2], pattern: match[3].trim() }, index + 1))
    if (rules.length > MAX_RULES) {
      throw new GuardConfigError(`at most ${MAX_RULES} rules are allowed`, 'invalid-rules')
    }
  }
  return rules
}

/**
 * Serialize rules into the dialog's line-oriented syntax.
 *
 * @param {readonly Rule[]} rules normalized rules.
 * @returns {string} editor text.
 */
export function formatRulesText(rules) {
  return rules.map((rule) => `${rule.kind} ${rule.action} ${rule.pattern}`).join('\n')
}

/**
 * Validate one rule object and precompile its expression to fail early.
 *
 * @param {unknown} input rule record.
 * @param {number} [line] rule editor line for diagnostics.
 * @returns {Rule} normalized rule.
 */
export function validateRule(input, line) {
  if (!isRecord(input)) throw new GuardConfigError(ruleWhere(line, 'rule must be an object'), 'invalid-rule')
  const kind = readString(input.kind, ruleWhere(line, 'kind'))
  const action = readString(input.action, ruleWhere(line, 'action'))
  const pattern = readString(input.pattern, ruleWhere(line, 'pattern'))
  if (!RULE_KINDS.has(kind)) throw new GuardConfigError(ruleWhere(line, 'kind must be deny, allow or ask'), 'invalid-rule')
  if (!RULE_ACTIONS.has(action)) throw new GuardConfigError(ruleWhere(line, 'action must be exec, read, write or any'), 'invalid-rule')
  if (pattern.length > MAX_PATTERN_LENGTH) {
    throw new GuardConfigError(ruleWhere(line, `pattern must be at most ${MAX_PATTERN_LENGTH} characters`), 'invalid-rule')
  }
  try {
    new RegExp(pattern)
  } catch (error) {
    throw new GuardConfigError(ruleWhere(line, `invalid regular expression: ${error instanceof Error ? error.message : String(error)}`), 'invalid-rule')
  }
  return { kind, action, pattern }
}

/**
 * @typedef {object} Rule
 * @property {'deny' | 'allow' | 'ask'} kind decision contributed by the rule.
 * @property {'exec' | 'read' | 'write' | 'any'} action operation the rule covers.
 * @property {string} pattern JavaScript regular-expression source.
 */

/**
 * @typedef {object} SessionConfig
 * @property {1} version schema generation.
 * @property {boolean} enabled whether guard enforcement and the bypass tripwire are active.
 * @property {string} host SSH destination host or configured alias.
 * @property {number} port SSH port.
 * @property {string} user remote account name.
 * @property {string} workdir absolute remote workspace path; also the path-jail root.
 * @property {string} container optional container name; empty runs on the host.
 * @property {'docker' | 'podman'} containerRuntime container CLI used when `container` is set.
 * @property {string} identityFile optional local private-key path; empty uses the SSH agent and config.
 * @property {boolean} strict when true, execution and writes need an explicit allow rule.
 * @property {boolean} readOnly when true, execution and writes are refused.
 * @property {Rule[]} rules user-ordered policy rules.
 * @property {number} updatedAt last save time.
 */

/**
 * @param {unknown} value candidate value.
 * @returns {value is Record<string, unknown>} whether the value is a plain object.
 */
function isRecord(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

/**
 * @param {string | undefined} value explicit plugin data directory.
 * @param {Record<string, string | undefined>} env environment used for the default.
 * @returns {string} absolute data directory.
 */
function readDataDir(value, env) {
  if (value === undefined || value === null || value === '') {
    const home = env.DSH_HOME?.trim() || join(homedir(), '.dsh')
    return resolve(home, 'ssh-guard')
  }
  const text = readString(value, 'dataDir')
  if (!isAbsolute(text)) throw new GuardConfigError('dataDir must be an absolute path', 'invalid-plugin-config')
  return normalize(text)
}

/**
 * @param {unknown} value configured ssh executable.
 * @returns {string} executable name or absolute path.
 */
function readSshBinary(value) {
  if (value === undefined || value === null || value === '') return 'ssh'
  const text = readString(value, 'sshBinary')
  if (text.includes('/') || text.includes('\\')) {
    if (!isAbsolute(text)) throw new GuardConfigError('sshBinary with a path must be absolute', 'invalid-plugin-config')
    return normalize(text)
  }
  if (!SSH_BINARY_RE.test(text)) {
    throw new GuardConfigError('sshBinary must be a command name or an absolute path', 'invalid-plugin-config')
  }
  return text
}

/**
 * @param {unknown} value candidate.
 * @param {string} field field name for diagnostics.
 * @param {number} fallback value used when the field is absent.
 * @param {number} minimum accepted value.
 * @param {number} maximum accepted value.
 * @returns {number} validated integer.
 */
function readInteger(value, field, fallback, minimum, maximum) {
  if (value === undefined || value === null || value === '') return fallback
  const number = typeof value === 'string' ? Number(value) : value
  if (typeof number !== 'number' || !Number.isInteger(number)) {
    throw new GuardConfigError(`${field} must be an integer`, 'invalid-plugin-config')
  }
  if (number < minimum || number > maximum) {
    throw new GuardConfigError(`${field} must be between ${minimum} and ${maximum}`, 'invalid-plugin-config')
  }
  return number
}

/**
 * @param {unknown} value candidate boolean.
 * @param {string} field field name for diagnostics.
 * @param {boolean} fallback value used when the field is absent.
 * @returns {boolean} validated boolean.
 */
function readBoolean(value, field, fallback) {
  if (value === undefined || value === null) return fallback
  if (typeof value !== 'boolean') throw new GuardConfigError(`${field} must be a boolean`, 'invalid-session-config')
  return value
}

/**
 * @param {unknown} value candidate host.
 * @returns {string} validated SSH destination host.
 */
function readHost(value) {
  const text = readString(value, 'host')
  if (text.length > 255) throw new GuardConfigError('host must be at most 255 characters', 'invalid-host')
  if (text.startsWith('-')) throw new GuardConfigError('host must not start with "-"', 'invalid-host')
  if (!HOST_RE.test(text)) throw new GuardConfigError('host contains characters that are not valid in an SSH destination', 'invalid-host')
  return text
}

/**
 * @param {unknown} value candidate user.
 * @returns {string} validated remote account name.
 */
function readUser(value) {
  const text = readString(value, 'user')
  if (text.length > 64) throw new GuardConfigError('user must be at most 64 characters', 'invalid-user')
  if (text.startsWith('-') || !USER_RE.test(text)) {
    throw new GuardConfigError('user must match [A-Za-z0-9._-] and must not start with "-"', 'invalid-user')
  }
  return text
}

/**
 * @param {string} value path text.
 * @returns {string} path without a trailing slash, retaining the root.
 */
function stripTrailingSlash(value) {
  if (value === '/') return '/'
  return value.replace(/\/+$/, '')
}

/**
 * @param {unknown} value candidate port.
 * @returns {number} validated TCP port.
 */
function readPort(value) {
  const number = typeof value === 'string' ? Number(value) : value === undefined ? 22 : value
  if (typeof number !== 'number' || !Number.isInteger(number) || number < 1 || number > 65_535) {
    throw new GuardConfigError('port must be an integer between 1 and 65535', 'invalid-port')
  }
  return number
}

/**
 * @param {unknown} value candidate workspace path.
 * @returns {string} normalized absolute POSIX path.
 */
function readWorkdir(value) {
  const text = readString(value, 'workdir').trim()
  if (text.length > 4_096) throw new GuardConfigError('workdir is too long', 'invalid-workdir')
  if (!posix.isAbsolute(text)) throw new GuardConfigError('workdir must be an absolute remote path', 'invalid-workdir')
  if (text === '/') throw new GuardConfigError('workdir must not be the remote root directory', 'invalid-workdir')
  if (/[\0\r\n]/.test(text)) throw new GuardConfigError('workdir must not contain control characters', 'invalid-workdir')
  const normalized = stripTrailingSlash(posix.normalize(text))
  if (normalized !== stripTrailingSlash(text)) {
    throw new GuardConfigError('workdir must not contain "." or ".." segments or repeated slashes', 'invalid-workdir')
  }
  if (PROTECTED_WORKDIR_ROOTS.some((root) => normalized === root || normalized.startsWith(`${root}/`))) {
    throw new GuardConfigError(`workdir must not be under ${PROTECTED_WORKDIR_ROOTS.join(', ')}`, 'invalid-workdir')
  }
  return normalized
}

/**
 * @param {unknown} value candidate container name.
 * @returns {string} validated container name, or empty when execution runs on the host.
 */
function readContainer(value) {
  if (value === undefined || value === null || value === '') return ''
  const text = readString(value, 'container').trim()
  if (text === '') return ''
  if (text.startsWith('-') || !CONTAINER_RE.test(text)) {
    throw new GuardConfigError('container must match [A-Za-z0-9][A-Za-z0-9_.-]{0,127}', 'invalid-container')
  }
  return text
}

/**
 * @param {unknown} value candidate runtime.
 * @param {string} container container name; an empty one ignores the runtime.
 * @returns {'docker' | 'podman'} selected container CLI.
 */
function readContainerRuntime(value, container) {
  if (value === undefined || value === null || value === '') return 'docker'
  const text = readString(value, 'containerRuntime')
  if (!CONTAINER_RUNTIMES.has(text)) throw new GuardConfigError('containerRuntime must be docker or podman', 'invalid-container-runtime')
  if (container === '') return text
  return text
}

/**
 * @param {unknown} value candidate private-key path.
 * @returns {string} validated absolute path or empty.
 */
function readIdentityFile(value) {
  if (value === undefined || value === null || value === '') return ''
  const text = readString(value, 'identityFile').trim()
  if (text === '') return ''
  if (!isAbsolute(text)) throw new GuardConfigError('identityFile must be an absolute local path', 'invalid-identity-file')
  if (/[\0\r\n]/.test(text)) throw new GuardConfigError('identityFile must not contain control characters', 'invalid-identity-file')
  return normalize(text)
}

/**
 * @param {unknown} value rules as a dialog string or a template array.
 * @returns {Rule[]} validated rules.
 */
function readRules(value) {
  if (value === undefined || value === null) return []
  if (typeof value === 'string') return parseRulesText(value)
  if (!Array.isArray(value)) throw new GuardConfigError('rules must be a string or an array', 'invalid-rules')
  if (value.length > MAX_RULES) throw new GuardConfigError(`at most ${MAX_RULES} rules are allowed`, 'invalid-rules')
  return value.map((rule) => validateRule(rule))
}

/**
 * @param {unknown} value candidate string.
 * @param {string} field field name for diagnostics.
 * @returns {string} trimmed non-empty string.
 */
function readString(value, field) {
  if (typeof value !== 'string') throw new GuardConfigError(`${field} must be a string`, 'invalid-session-config')
  if (value.trim() === '') throw new GuardConfigError(`${field} must not be empty`, 'invalid-session-config')
  return value
}

/**
 * @param {number | undefined} line rule editor line for diagnostics.
 * @param {string} message failure detail.
 * @returns {string} message prefixed with the line number when available.
 */
function ruleWhere(line, message) {
  return line === undefined ? message : `rules line ${line}: ${message}`
}
