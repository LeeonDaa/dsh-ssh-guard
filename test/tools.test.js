import assert from 'node:assert/strict'
import { chmod, mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { normalizePluginConfig, validateSessionConfig } from '../lib/config.js'
import { GuardDeniedError } from '../lib/errors.js'
import { createPathResolver } from '../lib/ssh.js'
import { GuardStore } from '../lib/store.js'
import { registerTools } from '../lib/tools.js'

async function harness(options = {}) {
  const root = await mkdtemp(join(tmpdir(), 'ssh-guard-tools-'))
  const work = join(root, 'work')
  await mkdir(work, { recursive: true })
  const ssh = join(root, 'fake-ssh')
  await writeFile(ssh, `#!/usr/bin/env node
const fs = require('node:fs')
const { spawnSync } = require('node:child_process')
const args = process.argv.slice(2)
const remote = args[args.length - 1]
let input = ''
try { input = fs.readFileSync(0, 'utf8') } catch {}
const result = spawnSync('sh', ['-c', remote], { input, encoding: 'utf8' })
if (result.stdout) process.stdout.write(result.stdout)
if (result.stderr) process.stderr.write(result.stderr)
process.exit(typeof result.status === 'number' ? result.status : 1)
`, { mode: 0o755 })
  await chmod(ssh, 0o755)
  const config = validateSessionConfig({
    host: 'fake.example.com',
    user: 'leon',
    port: 22,
    workdir: work,
    rules: options.rules ?? '',
    readOnly: options.readOnly === true,
  })
  const store = new GuardStore({ dataDir: root, auditLimit: 20 })
  await store.load()
  await store.save('session-a', config)
  const pluginConfig = normalizePluginConfig({ dataDir: root, sshBinary: ssh, statusTimeoutMs: 5_000 })
  const definitions = new Map()
  const activationOptions = new Map()
  const ctx = {
    tools: {
      register(definition, registrationOptions = {}) {
        definitions.set(definition.name, definition)
        activationOptions.set(definition.name, registrationOptions)
        return () => {}
      },
      guard() {
        return () => {}
      },
    },
    get(name) {
      if (name === 'approval') return options.approval
      return undefined
    },
  }
  const configFor = (agent) => (agent?.id === 'session-a' ? config : undefined)
  registerTools({
    ctx,
    pluginConfig,
    store,
    resolver: createPathResolver(),
    configFor,
    resolveConfig: (agent) => (agent?.id === 'session-a' ? { config, ownerSessionId: 'session-a' } : undefined),
  })
  return {
    root,
    work,
    config,
    store,
    definitions,
    activationOptions,
    ctx,
    exec(name, args, overrides = {}) {
      return {
        name,
        callId: 'call-1',
        arguments: args,
        agent: { id: 'session-a' },
        signal: new AbortController().signal,
        ...overrides,
      }
    },
    cleanup: () => rm(root, { recursive: true, force: true }),
  }
}

test('registers the five guarded tools with availability predicates', async () => {
  const h = await harness()
  try {
    assert.deepEqual([...h.definitions.keys()], ['ssh_exec', 'ssh_read_file', 'ssh_write_file', 'ssh_list_dir', 'ssh_status'])
    for (const [name, definition] of h.definitions) {
      assert.equal(typeof definition.execute, 'function', name)
      assert.equal(typeof definition.description, 'string', name)
      assert.equal(definition.parameters.type, 'object', name)
      assert.equal(typeof h.activationOptions.get(name).when, 'function', name)
      assert.equal(h.activationOptions.get(name).when({ agent: { id: 'session-a' } }), true, name)
      assert.equal(h.activationOptions.get(name).when({ agent: { id: 'other' } }), false, name)
    }
  } finally {
    await h.cleanup()
  }
})

test('read-only sessions hide execution and write tools', async () => {
  const h = await harness({ readOnly: true })
  try {
    assert.equal(h.activationOptions.get('ssh_exec').when({ agent: { id: 'session-a' } }), false)
    assert.equal(h.activationOptions.get('ssh_write_file').when({ agent: { id: 'session-a' } }), false)
    assert.equal(h.activationOptions.get('ssh_read_file').when({ agent: { id: 'session-a' } }), true)
  } finally {
    await h.cleanup()
  }
})

test('ssh_exec runs a command, renders output and records audit', async () => {
  const h = await harness()
  try {
    const definition = h.definitions.get('ssh_exec')
    const value = await definition.execute({ command: 'printf "hello\\n"' }, h.exec('ssh_exec', { command: 'printf "hello\\n"' }))
    assert.equal(value.exitCode, 0)
    assert.equal(value.stdout, 'hello\n')
    assert.equal(value.timedOut, false)
    const rendered = definition.output.render({ command: 'printf "hello\\n"' }, value)
    assert.equal(rendered[0].text.includes('hello'), true)
    assert.equal(rendered[0].text.includes('exit 0'), true)
    assert.equal(h.store.getAudit('session-a').length, 1)
    assert.equal(h.store.getAudit('session-a')[0].action, 'exec')
  } finally {
    await h.cleanup()
  }
})

test('ssh_exec refuses built-in denials and path escapes before spawning', async () => {
  const h = await harness()
  try {
    const definition = h.definitions.get('ssh_exec')
    await assert.rejects(definition.execute({ command: 'sudo id' }, h.exec('ssh_exec', { command: 'sudo id' })), GuardDeniedError)
    await assert.rejects(definition.execute({ command: 'echo x > /tmp/escape' }, h.exec('ssh_exec', { command: 'echo x > /tmp/escape' })), GuardDeniedError)
    await assert.rejects(definition.execute({ command: '' }, h.exec('ssh_exec', { command: '' })), /must not be empty/)
  } finally {
    await h.cleanup()
  }
})

test('ask rules use the approval service when available', async () => {
  const h = await harness({ rules: 'ask exec ^touch ' })
  const outcomes = []
  const approval = {
    async request(request) {
      outcomes.push(request)
      return 'allowed-once'
    },
  }
  const ctx = h.ctx
  ctx.get = (name) => (name === 'approval' ? approval : undefined)
  // Re-register is not needed: execute resolves ctx.get at call time.
  try {
    const definition = h.definitions.get('ssh_exec')
    const value = await definition.execute({ command: 'touch .approved' }, h.exec('ssh_exec', { command: 'touch .approved' }))
    assert.equal(value.exitCode, 0)
    assert.equal(outcomes.length, 1)
    assert.match(outcomes[0].reason, /SSH Guard/)
  } finally {
    await h.cleanup()
  }
})

test('approval rejection leaves the command unexecuted', async () => {
  const h = await harness({ rules: 'ask exec ^touch ' })
  h.ctx.get = (name) => (name === 'approval' ? { request: async () => 'rejected' } : undefined)
  try {
    const definition = h.definitions.get('ssh_exec')
    await assert.rejects(definition.execute({ command: 'touch .denied' }, h.exec('ssh_exec', { command: 'touch .denied' })), /did not receive approval/)
  } finally {
    await h.cleanup()
  }
})

test('file tools read, write and list through the guarded transport', async () => {
  const h = await harness()
  try {
    await writeFile(join(h.work, 'hello.txt'), 'one\ntwo\nthree\n', 'utf8')
    const read = await h.definitions.get('ssh_read_file').execute({ path: 'hello.txt', offset: 2, limit: 2 }, h.exec('ssh_read_file', { path: 'hello.txt' }))
    assert.equal(read.totalLines, 3)
    assert.equal(read.content, 'two\nthree')
    assert.equal(read.path, join(h.work, 'hello.txt'))

    const write = await h.definitions.get('ssh_write_file').execute({ path: 'nested/new.txt', content: 'x\n', createDirectories: true }, h.exec('ssh_write_file', { path: 'nested/new.txt', content: 'x\n' }))
    assert.equal(write.bytes, 2)
    assert.equal(await readFile(join(h.work, 'nested/new.txt'), 'utf8'), 'x\n')

    const list = await h.definitions.get('ssh_list_dir').execute({ path: '.' }, h.exec('ssh_list_dir', { path: '.' }))
    assert.match(list.listing, /hello\.txt/)
    assert.match(list.listing, /nested/)
  } finally {
    await h.cleanup()
  }
})

test('file tools refuse paths outside the jail', async () => {
  const h = await harness()
  try {
    await assert.rejects(h.definitions.get('ssh_read_file').execute({ path: '/etc/os-release' }, h.exec('ssh_read_file', { path: '/etc/os-release' })), GuardDeniedError)
    await assert.rejects(h.definitions.get('ssh_write_file').execute({ path: '/tmp/x', content: 'x' }, h.exec('ssh_write_file', { path: '/tmp/x', content: 'x' })), GuardDeniedError)
  } finally {
    await h.cleanup()
  }
})

test('ssh_status reports the probe without changing the remote filesystem', async () => {
  const h = await harness()
  try {
    const status = await h.definitions.get('ssh_status').execute({}, h.exec('ssh_status', {}))
    assert.equal(status.ok, true)
    assert.equal(status.host.pwd, h.work)
    assert.deepEqual(status.container, {})
    assert.match(status.policy, /balanced/)
  } finally {
    await h.cleanup()
  }
})
