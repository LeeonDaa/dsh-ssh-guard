import assert from 'node:assert/strict'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { apply } from '../index.js'

test('host plugin activates tools, prompt, guard and routes without a session', async () => {
  const root = await mkdtemp(join(tmpdir(), 'ssh-guard-index-'))
  try {
    const tools = []
    const sections = []
    const guards = []
    const routes = []
    const effects = []
    const ctx = {
      logger: { warn() {}, info() {} },
      tools: {
        register(definition) {
          tools.push(definition)
          return () => {}
        },
        guard(fn) {
          guards.push(fn)
          return () => {}
        },
      },
      systemPrompt: {
        section(section) {
          sections.push(section)
          return () => {}
        },
      },
      get(name) {
        if (name === 'agents') return undefined
        return undefined
      },
      effect(callback) {
        effects.push(callback)
        const dispose = callback()
        return () => dispose?.()
      },
      inject(deps, callback) {
        assert.deepEqual(deps, ['webServer'])
        callback(ctx)
      },
      webServer: {
        register(route) {
          routes.push(route)
          return () => {}
        },
      },
    }
    await apply(ctx, { dataDir: root, sshBinary: 'ssh' })
    assert.deepEqual(tools.map((tool) => tool.name), ['ssh_exec', 'ssh_read_file', 'ssh_write_file', 'ssh_list_dir', 'ssh_status'])
    assert.equal(sections.length, 1)
    assert.equal(sections[0].name, 'ssh-guard')
    assert.equal(guards.length, 1)
    assert.equal(routes.length, 1)
    assert.equal(routes[0].path, '/ssh-guard')
    assert.equal(effects.length, 4)
  } finally {
    await rm(root, { recursive: true, force: true })
  }
})
