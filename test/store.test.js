import assert from 'node:assert/strict'
import { mkdtemp, readFile, rm, stat, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { validateSessionConfig } from '../lib/config.js'
import { GuardStore } from '../lib/store.js'

function config(host = 'dev.example.com') {
  return validateSessionConfig({
    host,
    user: 'leon',
    port: 2222,
    workdir: '/home/developer/project',
    container: 'app',
    containerRuntime: 'docker',
    rules: 'deny exec \\bsecret\\b',
  }, 1_700_000_000_000)
}

async function withStore(run) {
  const root = await mkdtemp(join(tmpdir(), 'ssh-guard-store-'))
  try {
    await run(root)
  } finally {
    await rm(root, { recursive: true, force: true })
  }
}

test('vault starts empty and persists a signed session config', async () => {
  await withStore(async (root) => {
    const store = new GuardStore({ dataDir: root, auditLimit: 10 })
    await store.load()
    assert.equal(store.get('session-a'), undefined)
    assert.equal(store.compromised, false)

    await store.save('session-a', config())
    const sessionsFile = join(root, 'sessions.json')
    const keyFile = join(root, 'vault.key')
    assert.equal((await stat(sessionsFile)).mode & 0o777, 0o600)
    assert.equal((await stat(keyFile)).mode & 0o777, 0o600)
    const document = JSON.parse(await readFile(sessionsFile, 'utf8'))
    assert.equal(document.format, 'dsh-ssh-guard/vault/v1')
    assert.equal(document.payload.sessions['session-a'].host, 'dev.example.com')
    assert.equal(document.payload.sessions['session-a'].rules[0].pattern, '\\bsecret\\b')
    assert.match(document.sig, /^[0-9a-f]{64}$/)

    const reloaded = new GuardStore({ dataDir: root, auditLimit: 10 })
    await reloaded.load()
    assert.deepEqual(reloaded.get('session-a'), config())
    assert.equal(reloaded.compromised, false)
  })
})

test('vault rejects a tampered payload', async () => {
  await withStore(async (root) => {
    const store = new GuardStore({ dataDir: root, auditLimit: 10 })
    await store.load()
    await store.save('session-a', config())
    const file = join(root, 'sessions.json')
    const document = JSON.parse(await readFile(file, 'utf8'))
    document.payload.sessions['session-a'].host = 'evil.example.com'
    await writeFile(file, JSON.stringify(document), 'utf8')

    const reloaded = new GuardStore({ dataDir: root, auditLimit: 10 })
    await assert.rejects(reloaded.load(), /failed authentication|tampered/i)
    assert.equal(reloaded.compromised, true)
    assert.equal(reloaded.get('session-a'), undefined)
  })
})

test('vault rejects a missing key instead of treating it as empty', async () => {
  await withStore(async (root) => {
    const store = new GuardStore({ dataDir: root, auditLimit: 10 })
    await store.load()
    await store.save('session-a', config())
    await rm(join(root, 'vault.key'))
    const reloaded = new GuardStore({ dataDir: root, auditLimit: 10 })
    await assert.rejects(reloaded.load(), /key|vault/i)
    assert.equal(reloaded.compromised, true)
  })
})

test('vault rejects malformed JSON and unsupported formats', async () => {
  await withStore(async (root) => {
    const store = new GuardStore({ dataDir: root, auditLimit: 10 })
    await store.load()
    await store.save('session-a', config())
    await writeFile(join(root, 'sessions.json'), '{ not json', 'utf8')
    const reloaded = new GuardStore({ dataDir: root, auditLimit: 10 })
    await assert.rejects(reloaded.load(), /vault|could not verify/i)
    assert.equal(reloaded.compromised, true)
  })
})

test('config resolution follows parent session links', async () => {
  await withStore(async (root) => {
    const store = new GuardStore({ dataDir: root, auditLimit: 10 })
    await store.load()
    await store.save('parent', config())
    const parentOf = (id) => (id === 'child' ? 'parent' : undefined)
    assert.deepEqual(store.resolve('child', parentOf), { config: config(), ownerSessionId: 'parent' })
    assert.deepEqual(store.resolve('stranger', parentOf), undefined)
    assert.deepEqual(store.resolve('parent', parentOf), { config: config(), ownerSessionId: 'parent' })
  })
})

test('delete removes only the addressed session', async () => {
  await withStore(async (root) => {
    const store = new GuardStore({ dataDir: root, auditLimit: 10 })
    await store.load()
    await store.save('a', config())
    await store.save('b', config('other.example.com'))
    assert.equal(await store.delete('a'), true)
    assert.equal(await store.delete('a'), false)
    assert.equal(store.get('a'), undefined)
    assert.equal(store.get('b').host, 'other.example.com')
  })
})

test('audit ring is bounded and newest entries survive', async () => {
  await withStore(async (root) => {
    const store = new GuardStore({ dataDir: root, auditLimit: 2 })
    await store.load()
    store.recordAudit('session-a', { time: 1, action: 'exec', target: 'one', decision: 'allowed', reason: '' })
    store.recordAudit('session-a', { time: 2, action: 'exec', target: 'two', decision: 'allowed', reason: '' })
    store.recordAudit('session-a', { time: 3, action: 'exec', target: 'three', decision: 'denied', reason: 'nope' })
    assert.deepEqual(store.getAudit('session-a').map((entry) => entry.target), ['two', 'three'])
    store.recordAudit('bad id with spaces', { time: 4, action: 'exec', target: 'ignored', decision: 'allowed', reason: '' })
    assert.equal(store.getAudit('bad id with spaces').length, 0)
  })
})
