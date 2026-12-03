/**
 * The bypass tripwire.
 *
 * Guarded tools are only useful if the agent cannot step around them with a
 * local shell. This guard denies shell-like tool calls that would start a
 * second SSH client, reach the configured container, or touch the policy
 * vault. It is a guardrail: it recognizes command shapes, not every possible
 * indirection, and the remote account plus container remain the real limit.
 */

import { posix } from 'node:path'
import { tokenize } from './policy.js'

const REMOTE_CLIENTS = new Set(['ssh', 'scp', 'sftp', 'rsync'])
const SHELLS = new Set(['sh', 'bash', 'dash', 'zsh', 'ksh', 'mksh', 'ash'])
const WRAPPERS = new Set(['env', 'command', 'exec', 'nohup', 'time', 'nice', 'ionice', 'setsid', 'stdbuf', 'sudo'])

/**
 * Install the guard on the plugin context.
 *
 * @param {object} request wiring.
 * @param {import('@deepseek-ai/cordis').Context} request.ctx host context.
 * @param {(agent: { id: string } | undefined) => import('./config.js').SessionConfig | undefined} request.configFor effective config lookup.
 * @param {{ dataDir: string, compromised: boolean }} request.store vault state.
 * @returns {() => void} disposer that lifts the guard.
 */
export function installBypassGuard(request) {
  return request.ctx.tools.guard((execution) => {
    if (execution.name.startsWith('ssh_')) return undefined
    const text = extractText(execution.arguments)
    if (text === '') return undefined

    if (touchesVault(text, request.store.dataDir)) {
      return denial('the SSH Guard policy vault is not accessible to the agent; use the SSH Guard dialog to change it')
    }

    const config = request.configFor(execution.agent)
    if (request.store.compromised) {
      if (hasRemoteClient(text)) {
        return denial('the SSH Guard vault could not be verified, so direct SSH access is blocked until the policy is repaired')
      }
      return undefined
    }
    if (!config || !config.enabled) return undefined

    if (hasRemoteClient(text)) {
      return denial(`direct SSH access through ${execution.name} is blocked while SSH Guard is on; use the ssh_exec, ssh_read_file, ssh_write_file, ssh_list_dir or ssh_status tools`)
    }
    if (reachesContainer(text, config)) {
      return denial(`direct access to container ${JSON.stringify(config.container)} through ${execution.name} is blocked; use the SSH Guard tools`)
    }
    return undefined
  })
}

/**
 * @param {string} text shell-like text.
 * @returns {boolean} whether a segment starts with an SSH client.
 */
export function hasRemoteClient(text) {
  return commandWords(text).some((word) => REMOTE_CLIENTS.has(word))
}

/**
 * @param {string} text shell-like text.
 * @param {import('./config.js').SessionConfig} config session config.
 * @returns {boolean} whether a command addresses the guarded container.
 */
export function reachesContainer(text, config) {
  if (config.container === '') return false
  for (const words of commandWordsWithArgs(text)) {
    const command = words[0]
    if (command !== 'docker' && command !== 'podman') continue
    if (!words.some((word) => word === config.container || word.startsWith(`${config.container}:`))) continue
    if (words.some((word) => word === 'exec' || word === 'cp' || word === 'attach')) return true
  }
  return false
}

/**
 * Flatten tool arguments into searchable text.
 *
 * @param {unknown} value tool arguments.
 * @returns {string} concatenated strings.
 */
export function extractText(value) {
  if (typeof value === 'string') return value
  if (Array.isArray(value)) return value.map((item) => extractText(item)).join('\n')
  if (typeof value === 'object' && value !== null) {
    return Object.values(value).map((item) => extractText(item)).join('\n')
  }
  return ''
}

/**
 * @param {string} text shell-like text.
 * @param {string} dataDir vault directory.
 * @returns {boolean} whether the text names the vault or its key.
 */
export function touchesVault(text, dataDir) {
  const normalized = text.replaceAll('\\', '/')
  const directory = dataDir.replaceAll('\\', '/')
  if (normalized.includes(directory)) return true
  const namesVault = normalized.includes('sessions.json') || normalized.includes('vault.key')
  if (!namesVault) return false
  const base = directory.split('/').filter(Boolean).pop() ?? ''
  if (base !== '' && normalized.includes(base)) return true
  return /(?:^|[\s/'"`])sessions\.json(?:$|[\s'"`])/.test(normalized)
    && /(?:^|[\s/'"`])vault\.key(?:$|[\s'"`])/.test(normalized)
}

/**
 * Extract first words of simple commands, including one level of shell
 * wrappers.
 *
 * @param {string} text shell text.
 * @returns {string[]} command basenames.
 */
function commandWords(text) {
  return commandWordsWithArgs(text).map((words) => words[0])
}

/**
 * Extract simple commands with their arguments, including shell `-c`
 * wrappers.
 *
 * @param {string} text shell text.
 * @returns {string[][]} command words per simple command.
 */
function commandWordsWithArgs(text) {
  /** @type {string[][]} */
  const result = []
  collect(text, result, 0)
  return result
}

/**
 * @param {string} text shell text.
 * @param {string[][]} result destination.
 * @param {number} depth recursion depth.
 * @returns {void}
 */
function collect(text, result, depth) {
  if (depth > 4) return
  for (const segment of splitSimpleCommands(tokenize(text))) {
    const words = segment.filter((token) => token.kind === 'word').map((token) => stripQuotes(token.value))
    const commandIndex = commandWordIndex(words)
    if (commandIndex === -1) continue
    const command = posix.basename(words[commandIndex])
    const args = words.slice(commandIndex + 1)
    result.push([command, ...args])
    if (SHELLS.has(command)) {
      const flagIndex = args.findIndex((arg) => arg === '-c' || arg.startsWith('-c'))
      const script = flagIndex >= 0 ? args[flagIndex + 1] : undefined
      if (typeof script === 'string') collect(script, result, depth + 1)
    } else if (command === 'eval') {
      collect(args.join(' '), result, depth + 1)
    }
  }
}

/**
 * @param {Array<{ kind: 'word' | 'op', value: string }>} tokens command tokens.
 * @returns {Array<Array<{ kind: 'word' | 'op', value: string }>>} simple commands.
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
 * @param {string[]} words shell words.
 * @returns {number} command word index after assignments and wrappers.
 */
function commandWordIndex(words) {
  let index = 0
  while (index < words.length) {
    const word = words[index]
    if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(word)) {
      index += 1
      continue
    }
    if (WRAPPERS.has(posix.basename(word))) {
      index += 1
      while (index < words.length && words[index].startsWith('-')) index += 1
      continue
    }
    return index
  }
  return -1
}

/**
 * @param {string} value token text.
 * @returns {string} token with matching outer quotes removed.
 */
function stripQuotes(value) {
  if (value.length >= 2 && ((value.startsWith("'") && value.endsWith("'")) || (value.startsWith('"') && value.endsWith('"')))) {
    return value.slice(1, -1).replace(/\\(["'\\ ])/g, '$1')
  }
  return value.replace(/\\(["'\\ ])/g, '$1')
}

/**
 * @param {string} reason operator-facing explanation.
 * @returns {{ reason: string, info: { name: string, code: string } }} guard denial.
 */
function denial(reason) {
  return { reason: `SSH Guard: ${reason}.`, info: { name: 'SSH_GUARD_BYPASS', code: 'SSH_GUARD_BYPASS' } }
}
