import assert from 'node:assert/strict'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import {
  formatRulesText,
  normalizePluginConfig,
  parseRulesText,
  validateSessionConfig,
} from '../lib/config.js'

const BASE = {
  host: 'dev.example.com',
  user: 'leon',
  workdir: '/home/developer/project',
  port: 2222,
  container: 'app',
  containerRuntime: 'podman',
  identityFile: '/home/developer/.ssh/id_ed25519',
  rules: 'deny exec \\bsecret\\b\nallow write ^/tmp/safe',
}

test('session config fills defaults and normalizes values', () => {
  const config = validateSessionConfig(BASE, 1234)
  assert.equal(config.host, 'dev.example.com')
  assert.equal(config.port, 2222)
  assert.equal(config.container, 'app')
  assert.equal(config.containerRuntime, 'podman')
  assert.equal(config.enabled, true)
  assert.equal(config.readOnly, false)
  assert.equal(config.strict, false)
  assert.equal(config.rules.length, 2)
  assert.deepEqual(config.rules[0], { kind: 'deny', action: 'exec', pattern: '\\bsecret\\b' })
  assert.equal(config.updatedAt, 1234)
})

test('session config accepts a trailing slash workdir and string port', () => {
  const config = validateSessionConfig({ ...BASE, workdir: '/home/developer/project/', port: '2222' })
  assert.equal(config.workdir, '/home/developer/project')
  assert.equal(config.port, 2222)
})

test('session config rejects options masquerading as host or user', () => {
  assert.throws(() => validateSessionConfig({ ...BASE, host: '-oProxyCommand=sh' }), /host must not start with "-"/)
  assert.throws(() => validateSessionConfig({ ...BASE, host: 'dev host' }), /host contains characters/)
  assert.throws(() => validateSessionConfig({ ...BASE, user: '-root' }), /user must match/)
  assert.throws(() => validateSessionConfig({ ...BASE, user: 'a b' }), /user must match/)
})

test('session config rejects unusable targets', () => {
  assert.throws(() => validateSessionConfig({ ...BASE, port: 0 }), /port must be an integer/)
  assert.throws(() => validateSessionConfig({ ...BASE, port: 65_536 }), /port must be an integer/)
  assert.throws(() => validateSessionConfig({ ...BASE, port: '22x' }), /port must be an integer/)
  assert.throws(() => validateSessionConfig({ ...BASE, workdir: 'relative/path' }), /workdir must be an absolute/)
  assert.throws(() => validateSessionConfig({ ...BASE, workdir: '/' }), /workdir must not be the remote root/)
  assert.throws(() => validateSessionConfig({ ...BASE, workdir: '/etc/project' }), /workdir must not be under/)
  assert.throws(() => validateSessionConfig({ ...BASE, workdir: '/home/developer/../etc' }), /workdir must not contain/)
  assert.throws(() => validateSessionConfig({ ...BASE, container: '-app' }), /container must match/)
  assert.throws(() => validateSessionConfig({ ...BASE, containerRuntime: 'nerdctl' }), /containerRuntime must be docker or podman/)
  assert.throws(() => validateSessionConfig({ ...BASE, identityFile: 'id_ed25519' }), /identityFile must be an absolute/)
})

test('session config validates rule expressions', () => {
  assert.throws(() => validateSessionConfig({ ...BASE, rules: 'deny exec (' }), /invalid regular expression/)
  assert.throws(() => validateSessionConfig({ ...BASE, rules: 'block exec foo' }), /kind must be deny, allow or ask/)
  assert.throws(() => validateSessionConfig({ ...BASE, rules: 'deny everything foo' }), /action must be exec, read, write or any/)
  assert.throws(() => validateSessionConfig({ ...BASE, rules: 'deny exec' }), /must be "kind action pattern"/)
})

test('rule text parser ignores comments and preserves spaces in patterns', () => {
  const rules = parseRulesText(`
# comment
deny any \\bsecret file\\b
allow exec ^pnpm (test|build)$
`)
  assert.deepEqual(rules, [
    { kind: 'deny', action: 'any', pattern: '\\bsecret file\\b' },
    { kind: 'allow', action: 'exec', pattern: '^pnpm (test|build)$' },
  ])
  assert.equal(formatRulesText(rules), 'deny any \\bsecret file\\b\nallow exec ^pnpm (test|build)$')
})

test('plugin config resolves DSH_HOME and validates limits', async () => {
  const root = await mkdtemp(join(tmpdir(), 'ssh-guard-config-'))
  try {
    const config = normalizePluginConfig({}, { env: { DSH_HOME: root } })
    assert.equal(config.dataDir, join(root, 'ssh-guard'))
    assert.equal(config.sshBinary, 'ssh')
    assert.equal(config.commandTimeoutMs, 120_000)
    assert.throws(() => normalizePluginConfig({ dataDir: 'relative' }), /dataDir must be an absolute/)
    assert.throws(() => normalizePluginConfig({ maxOutputBytes: 10 }), /maxOutputBytes must be between/)
    assert.throws(() => normalizePluginConfig({ commandTimeoutMs: 2_000 }), /commandTimeoutMs must be between/)
    assert.throws(() => normalizePluginConfig({ sshBinary: 'bin/ssh' }), /sshBinary with a path must be absolute/)
    assert.throws(() => normalizePluginConfig({ sshBinary: 'ssh --evil' }), /sshBinary must be a command name/)
    assert.throws(() => normalizePluginConfig({ maxReadBytes: 300_000, maxOutputBytes: 200_000 }), /must not exceed/)
    const absolute = normalizePluginConfig(
      { dataDir: root, sshBinary: '/usr/bin/ssh', maxOutputBytes: 8_192, maxReadBytes: 4_096 },
      { env: {} },
    )
    assert.equal(absolute.dataDir, root)
    assert.equal(absolute.sshBinary, '/usr/bin/ssh')
  } finally {
    await rm(root, { recursive: true, force: true })
  }
})
