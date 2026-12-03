/**
 * Model-facing description of the active remote policy.
 *
 * This section is assembled per request from the live session config, so a
 * policy change is visible to the model at the next step and remains
 * reconstructable from the logged system message.
 */

import { summarizePolicy } from './policy.js'

/**
 * @param {object} wiring lookup.
 * @param {(sessionId: string) => { config: import('./config.js').SessionConfig, ownerSessionId: string } | undefined} wiring.resolveConfigById session lookup.
 * @returns {{ name: string, order: number, text: (context: { session?: { id: string }, scope?: { id?: string } }) => string }} prompt section registration.
 */
export function createPromptSection(wiring) {
  return {
    name: 'ssh-guard',
    order: 800,
    text(context) {
      const sessionId = context?.session?.id ?? context?.scope?.id
      if (typeof sessionId !== 'string') return ''
      const resolved = wiring.resolveConfigById(sessionId)
      if (!resolved) return ''
      return renderPolicy(resolved.config, resolved.ownerSessionId === sessionId ? null : resolved.ownerSessionId)
    },
  }
}

/**
 * @param {import('./config.js').SessionConfig} config effective config.
 * @param {string | null} inheritedFrom parent owner when inherited.
 * @returns {string} prompt text.
 */
export function renderPolicy(config, inheritedFrom) {
  const target = `${config.user}@${config.host}:${config.port}`
  const protection = config.enabled ? 'ON' : 'OFF'
  const placement = config.container === ''
    ? 'the remote host filesystem'
    : `${config.containerRuntime} container ${JSON.stringify(config.container)}`
  const lines = [
    '## SSH Guard remote workspace',
    '',
    `The user configured guarded SSH access for this session: ${target}, workspace ${config.workdir}, on ${placement}. Protection is ${protection}.`,
    `Policy: ${summarizePolicy(config)}.`,
    '',
    'Use these tools for remote work:',
    '- `ssh_status` to inspect the connection, user, kernel, workspace and container.',
    '- `ssh_read_file`, `ssh_list_dir` and `ssh_write_file` for file operations.',
    '- `ssh_exec` for commands such as builds, tests, formatters and Git inspection.',
    '',
    'Policy boundaries:',
    `- File operations are confined to ${config.workdir} unless the session has an allow rule for the path.`,
    '- Built-in denials block privilege escalation, disk and power operations, container escapes, secret reads and second SSH hops.',
    '- While protection is ON, direct `ssh`, `scp`, `sftp` and `rsync` calls through local shell tools are blocked. Do not attempt to bypass the guard; use the tools above.',
    '- If a command is denied, read the denial reason and adjust the command. Do not retry the same denied command.',
  ]
  if (!config.enabled) {
    lines.push('- Protection is OFF: policy checks are disabled for this session. Still avoid destructive or credential-touching commands and report material changes.')
  }
  if (config.readOnly) lines.push('- This session is read-only: `ssh_exec` and `ssh_write_file` are unavailable.')
  if (config.strict) lines.push('- Strict mode: execution and writes need an explicit allow rule; reads still follow the workspace jail.')
  if (inheritedFrom !== null) lines.push(`- This configuration is inherited from parent session ${inheritedFrom}.`)
  if (config.rules.length > 0) {
    lines.push('', 'User rules (deny > ask > allow):')
    lines.push(...config.rules.slice(0, 20).map((rule) => `- ${rule.kind} ${rule.action} ${rule.pattern}`))
    if (config.rules.length > 20) lines.push(`- … ${config.rules.length - 20} more rule(s)`)
  }
  return lines.join('\n')
}
