import assert from 'node:assert/strict'
import test from 'node:test'
import { validateSessionConfig } from '../lib/config.js'
import { extractText, hasRemoteClient, installBypassGuard, reachesContainer, touchesVault } from '../lib/bypass.js'

const config = validateSessionConfig({
  host: 'dev.example.com',
  user: 'leon',
  workdir: '/home/developer/project',
  container: 'app',
  containerRuntime: 'docker',
})

test('remote client detection follows command words and wrappers', () => {
  assert.equal(hasRemoteClient('ssh dev.example.com'), true)
  assert.equal(hasRemoteClient('scp a b'), true)
  assert.equal(hasRemoteClient('echo ssh'), false)
  assert.equal(hasRemoteClient("bash -c 'ssh dev.example.com'"), true)
  assert.equal(hasRemoteClient('sudo ssh dev.example.com'), true)
  assert.equal(hasRemoteClient('pnpm test'), false)
})

test('container access detection needs a docker exec/cp/attach command', () => {
  assert.equal(reachesContainer('docker exec -it app bash', config), true)
  assert.equal(reachesContainer('podman cp app:/x ./x', config), true)
  assert.equal(reachesContainer('docker ps', config), false)
  assert.equal(reachesContainer('docker exec other bash', config), false)
})

test('vault detection needs the guard directory, not just a generic basename', () => {
  assert.equal(touchesVault('cat /home/developer/.dsh/ssh-guard/sessions.json', '/home/developer/.dsh/ssh-guard'), true)
  assert.equal(touchesVault('cat ssh-guard/vault.key', '/home/developer/.dsh/ssh-guard'), true)
  assert.equal(touchesVault('cat sessions.json', '/home/developer/.dsh/ssh-guard'), false)
  assert.equal(touchesVault('cat src/app.js', '/home/developer/.dsh/ssh-guard'), false)
})

test('text extraction walks nested tool arguments', () => {
  assert.equal(extractText({ command: 'ls', nested: { text: 'ssh host' } }), 'ls\nssh host')
})

test('the guard blocks direct remote access, container access and vault edits', () => {
  let guard
  const ctx = { tools: { guard(fn) { guard = fn; return () => {}; } } }
  installBypassGuard({ ctx, configFor: () => config, store: { dataDir: '/home/developer/.dsh/ssh-guard', compromised: false } })
  assert.equal(typeof guard, 'function')

  assert.equal(guard({ name: 'bash', arguments: { command: 'ssh dev.example.com' }, agent: { id: 's' } }).info.code, 'SSH_GUARD_BYPASS')
  assert.equal(guard({ name: 'terminal_send', arguments: { text: 'docker exec -it app bash' }, agent: { id: 's' } }).info.code, 'SSH_GUARD_BYPASS')
  assert.equal(guard({ name: 'write', arguments: { path: '/home/developer/.dsh/ssh-guard/sessions.json', content: 'x' }, agent: { id: 's' } }).info.code, 'SSH_GUARD_BYPASS')
  assert.equal(guard({ name: 'ssh_exec', arguments: { command: 'ssh other' }, agent: { id: 's' } }), undefined)
  assert.equal(guard({ name: 'bash', arguments: { command: 'pnpm test' }, agent: { id: 's' } }), undefined)
})

test('the guard is inactive when protection is off or the session is unconfigured', () => {
  let guard
  const ctx = { tools: { guard(fn) { guard = fn; return () => {}; } } }
  installBypassGuard({ ctx, configFor: () => undefined, store: { dataDir: '/tmp/vault', compromised: false } })
  assert.equal(guard({ name: 'bash', arguments: { command: 'ssh host' }, agent: { id: 's' } }), undefined)

  installBypassGuard({ ctx, configFor: () => ({ ...config, enabled: false }), store: { dataDir: '/tmp/vault', compromised: false } })
  assert.equal(guard({ name: 'bash', arguments: { command: 'ssh host' }, agent: { id: 's' } }), undefined)
})

test('a compromised vault fails closed for direct remote clients', () => {
  let guard
  const ctx = { tools: { guard(fn) { guard = fn; return () => {}; } } }
  installBypassGuard({ ctx, configFor: () => undefined, store: { dataDir: '/tmp/vault', compromised: true } })
  const denial = guard({ name: 'bash', arguments: { command: 'ssh host' }, agent: { id: 's' } })
  assert.equal(denial.info.code, 'SSH_GUARD_BYPASS')
  assert.match(denial.reason, /vault could not be verified/)
})
