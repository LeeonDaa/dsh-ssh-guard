/**
 * SSH Guard host half.
 *
 * One Host plugin registers per-session tools, a model-facing policy section, a
 * bypass tripwire and the Web routes behind the composer dialog. Configuration
 * is user-owned: no agent tool can create or relax a policy.
 */

import { normalizePluginConfig } from './lib/config.js'
import { GuardError } from './lib/errors.js'
import { installBypassGuard } from './lib/bypass.js'
import { createPromptSection } from './lib/prompt.js'
import { registerRoutes } from './lib/routes.js'
import { createPathResolver } from './lib/ssh.js'
import { GuardStore } from './lib/store.js'
import { registerTools } from './lib/tools.js'

export const name = 'dsh-ssh-guard'

/**
 * Only the tool and prompt registries are hard dependencies. The Web carrier
 * and the approval service are optional so the plugin still loads in a headless
 * profile and in deployments without interactive approval.
 */
export const inject = ['tools', 'systemPrompt']

/**
 * Activate the plugin.
 *
 * @param {import('@deepseek-ai/cordis').Context} ctx host context.
 * @param {unknown} rawConfig Loader row `config` value.
 * @returns {Promise<void>} resolves after registrations are installed.
 */
export async function apply(ctx, rawConfig) {
  const pluginConfig = normalizePluginConfig(rawConfig)
  const logger = {
    warn: (message) => ctx.logger?.warn?.(message),
    info: (message) => ctx.logger?.info?.(message),
  }
  const store = new GuardStore({
    dataDir: pluginConfig.dataDir,
    auditLimit: pluginConfig.auditLimit,
    logger,
  })

  try {
    await store.load()
  } catch (error) {
    logger.warn?.(`dsh-ssh-guard: ${error instanceof GuardError ? error.message : String(error)}; guarded tools stay unavailable and direct SSH commands are blocked until the vault is repaired`)
  }

  const agents = ctx.get('agents')
  const parentOfSession = (sessionId) => {
    try {
      const agent = agents?.get?.(sessionId)
      const parent = agent?.session?.header?.parentSession
      return typeof parent === 'string' && parent !== '' ? parent : undefined
    } catch {
      return undefined
    }
  }
  const resolveConfigById = (sessionId) => store.resolve(sessionId, parentOfSession)
  const configFor = (agent) => {
    if (agent === undefined || typeof agent.id !== 'string') return undefined
    return resolveConfigById(agent.id)?.config
  }
  const resolver = createPathResolver()

  ctx.effect(() => registerTools({
    ctx,
    pluginConfig,
    store,
    resolver,
    configFor,
    resolveConfig: (agent) => {
      if (agent === undefined || typeof agent.id !== 'string') return undefined
      return resolveConfigById(agent.id)
    },
  }), 'ssh-guard: tools')

  ctx.effect(() => installBypassGuard({ ctx, configFor, store }), 'ssh-guard: bypass tripwire')

  ctx.effect(() => ctx.systemPrompt.section(createPromptSection({ resolveConfigById })), 'ssh-guard: policy prompt')

  ctx.inject(['webServer'], (webCtx) => {
    webCtx.effect(() => registerRoutes(webCtx, {
      store,
      pluginConfig,
      parentOfSession,
      resolveConfigById,
    }), 'ssh-guard: settings routes')
  })
}
