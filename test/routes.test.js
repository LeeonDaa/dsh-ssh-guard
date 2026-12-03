import assert from 'node:assert/strict'
import { chmod, mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { normalizePluginConfig, validateSessionConfig } from '../lib/config.js'
import { registerRoutes } from '../lib/routes.js'
import { GuardStore } from '../lib/store.js'

function request(method, path, body, headers = {}) {
  const text = body === undefined ? '' : JSON.stringify(body)
  return {
    method,
    url: path,
    headers: {
      host: '127.0.0.1:3080',
      ...(body === undefined ? {} : { 'content-type': 'application/json', 'x-dsh-ssh-guard': '1' }),
      ...headers,
    },
    async *[Symbol.asyncIterator]() {
      if (text !== '') yield Buffer.from(text)
    },
  }
}

function response() {
  return {
    status: 0,
    headers: {},
    text: '',
    writeHead(status, headers) {
      this.status = status
      this.headers = headers
    },
    end(text) {
      this.text = text
    },
  }
}

async function harness() {
  const root = await mkdtemp(join(tmpdir(), 'ssh-guard-routes-'))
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
  const store = new GuardStore({ dataDir: root, auditLimit: 20 })
  await store.load()
  const pluginConfig = normalizePluginConfig({ dataDir: root, sshBinary: ssh, statusTimeoutMs: 5_000 })
  const routes = []
  const ctx = {
    webServer: {
      register(route) {
        routes.push(route)
        return () => {}
      },
    },
  }
  registerRoutes(ctx, {
    store,
    pluginConfig,
    parentOfSession: () => undefined,
    resolveConfigById: (sessionId) => store.resolve(sessionId),
  })
  return {
    root,
    work,
    ssh,
    store,
    route: routes[0],
    cleanup: () => rm(root, { recursive: true, force: true }),
  }
}

function sessionConfig(work) {
  return validateSessionConfig({
    host: 'fake.example.com',
    user: 'leon',
    port: 22,
    workdir: work,
    container: '',
  })
}

test('state reports an empty policy and built-in metadata', async () => {
  const h = await harness()
  try {
    const res = response()
    await h.route.handler(request('GET', '/ssh-guard/state?sessionId=session-a'), res, { principal: { kind: 'owner' } })
    assert.equal(res.status, 200)
    const data = JSON.parse(res.text)
    assert.equal(data.config, null)
    assert.ok(data.builtins.length > 0)
    assert.equal(data.compromised, false)
  } finally {
    await h.cleanup()
  }
})

test('saving a policy persists it and returns the new state', async () => {
  const h = await harness()
  try {
    const res = response()
    await h.route.handler(request('POST', '/ssh-guard/config', { sessionId: 'session-a', config: sessionConfig(h.work) }), res, { principal: { kind: 'owner' } })
    assert.equal(res.status, 200)
    const data = JSON.parse(res.text)
    assert.equal(data.config.host, 'fake.example.com')
    assert.equal(data.config.workdir, h.work)
    assert.equal(h.store.get('session-a').port, 22)

    const audit = response()
    await h.route.handler(request('GET', '/ssh-guard/audit?sessionId=session-a'), audit, { principal: { kind: 'owner' } })
    assert.equal(audit.status, 200)
    assert.deepEqual(JSON.parse(audit.text).audit, [])
  } finally {
    await h.cleanup()
  }
})

test('invalid policy and CSRF failures return structured 400s', async () => {
  const h = await harness()
  try {
    const invalid = response()
    await h.route.handler(request('POST', '/ssh-guard/config', { sessionId: 'session-a', config: { host: '-oProxyCommand=sh', user: 'u', workdir: '/w' } }), invalid, { principal: { kind: 'owner' } })
    assert.equal(invalid.status, 400)
    assert.equal(JSON.parse(invalid.text).error.code, 'invalid-host')

    const missingHeader = response()
    await h.route.handler(request('POST', '/ssh-guard/config', { sessionId: 'session-a', config: sessionConfig(h.work) }, { 'x-dsh-ssh-guard': '' }), missingHeader, { principal: { kind: 'owner' } })
    assert.equal(missingHeader.status, 400)
    assert.equal(JSON.parse(missingHeader.text).error.code, 'csrf-rejected')

    const crossOrigin = response()
    await h.route.handler(request('POST', '/ssh-guard/config', { sessionId: 'session-a', config: sessionConfig(h.work) }, { origin: 'https://evil.example' }), crossOrigin, { principal: { kind: 'owner' } })
    assert.equal(crossOrigin.status, 400)
    assert.equal(JSON.parse(crossOrigin.text).error.code, 'csrf-rejected')

    const foreignPeer = response()
    await h.route.handler(request('GET', '/ssh-guard/state?sessionId=session-a'), foreignPeer, { principal: { kind: 'viewer' } })
    assert.equal(foreignPeer.status, 403)
  } finally {
    await h.cleanup()
  }
})

test('test route probes through the fake ssh transport', async () => {
  const h = await harness()
  try {
    const res = response()
    await h.route.handler(request('POST', '/ssh-guard/test', { sessionId: 'session-a', config: sessionConfig(h.work) }), res, { principal: { kind: 'owner' } })
    assert.equal(res.status, 200)
    const data = JSON.parse(res.text)
    assert.equal(data.ok, true)
    assert.equal(data.probe.ok, true)
    assert.equal(data.probe.host.pwd, h.work)
  } finally {
    await h.cleanup()
  }
})

test('delete removes the session policy and unknown routes return 404', async () => {
  const h = await harness()
  try {
    const save = response()
    await h.route.handler(request('POST', '/ssh-guard/config', { sessionId: 'session-a', config: sessionConfig(h.work) }), save, { principal: { kind: 'owner' } })
    assert.equal(save.status, 200)

    const remove = response()
    await h.route.handler(request('POST', '/ssh-guard/delete', { sessionId: 'session-a' }), remove, { principal: { kind: 'owner' } })
    assert.equal(remove.status, 200)
    assert.equal(JSON.parse(remove.text).config, null)

    const unknown = response()
    await h.route.handler(request('GET', '/ssh-guard/nope'), unknown, { principal: { kind: 'owner' } })
    assert.equal(unknown.status, 404)
  } finally {
    await h.cleanup()
  }
})
