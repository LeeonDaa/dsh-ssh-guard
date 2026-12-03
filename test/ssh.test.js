import assert from 'node:assert/strict'
import { chmod, mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import {
  buildReadCommand,
  buildRemoteCommand,
  buildSshArguments,
  createPathResolver,
  listRemoteDirectory,
  probeRemote,
  readRemoteFile,
  runRemote,
  shellQuote,
  writeRemoteFile,
} from '../lib/ssh.js'
import { validateSessionConfig } from '../lib/config.js'

async function fakeTarget() {
  const root = await mkdtemp(join(tmpdir(), 'ssh-guard-ssh-'))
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
  const session = validateSessionConfig({
    host: 'fake.example.com',
    user: 'leon',
    workdir: work,
    port: 22,
  })
  return {
    root,
    work,
    ssh,
    session,
    options: {
      session,
      sshBinary: ssh,
      connectTimeoutMs: 5_000,
      timeoutMs: 10_000,
      maxOutputBytes: 64 * 1024,
    },
    cleanup: () => rm(root, { recursive: true, force: true }),
  }
}

test('shell quoting preserves spaces and quotes', () => {
  assert.equal(shellQuote('plain'), "'plain'")
  assert.equal(shellQuote("a'b"), "'a'\\''b'")
  assert.equal(shellQuote('a b'), "'a b'")
})

test('remote command wrapping runs in the workspace or container', () => {
  assert.equal(
    buildRemoteCommand({ workdir: '/home/developer/project', container: '', containerRuntime: 'docker', command: 'pnpm test' }),
    "sh -lc 'cd '\\''/home/developer/project'\\'' && pnpm test'",
  )
  assert.equal(
    buildRemoteCommand({ workdir: '/work', container: 'app', containerRuntime: 'podman', command: 'ls' }),
    "podman exec -i 'app' sh -lc 'cd '\\''/work'\\'' && ls'",
  )
})

test('ssh arguments use the validated destination and hardening flags', () => {
  const session = validateSessionConfig({
    host: 'dev.example.com',
    user: 'leon',
    port: 2222,
    workdir: '/home/developer/project',
    identityFile: '/home/developer/.ssh/id_ed25519',
  })
  const args = buildSshArguments(session, 'echo ok', 15_000)
  assert.deepEqual(args.slice(-4), ['-i', '/home/developer/.ssh/id_ed25519', 'leon@dev.example.com', 'echo ok'])
  assert.ok(args.includes('BatchMode=yes'))
  assert.ok(args.includes('StrictHostKeyChecking=accept-new'))
  assert.ok(args.includes('ConnectTimeout=15'))
})

test('read command contains a unique body marker', () => {
  const first = buildReadCommand('/home/developer/project/a.txt', 2, 3)
  const second = buildReadCommand('/home/developer/project/a.txt', 2, 3)
  assert.match(first.command, /sed -n '2,4p'/)
  assert.notEqual(first.marker, second.marker)
})

test('fake ssh executes read, write, list and status operations', async () => {
  const target = await fakeTarget()
  try {
    await writeFile(join(target.work, 'hello.txt'), 'one\ntwo\nthree\nfour\n', 'utf8')
    const read = await readRemoteFile({
      ...target.options,
      path: join(target.work, 'hello.txt'),
      offset: 2,
      limit: 2,
    })
    assert.equal(read.totalLines, 4)
    assert.equal(read.content, 'two\nthree')
    assert.equal(read.truncated, false)

    const write = await writeRemoteFile({
      ...target.options,
      path: join(target.work, 'nested', 'new.txt'),
      content: 'written through stdin\n',
      createDirectories: true,
    })
    assert.equal(write.bytes, Buffer.byteLength('written through stdin\n'))
    assert.equal(await readFile(join(target.work, 'nested', 'new.txt'), 'utf8'), 'written through stdin\n')

    const listing = await listRemoteDirectory({ ...target.options, path: target.work })
    assert.match(listing.listing, /hello\.txt/)
    assert.match(listing.listing, /nested/)

    const probe = await probeRemote(target.options)
    assert.equal(probe.ok, true)
    assert.equal(probe.container, null)
    assert.equal(probe.host.pwd, target.work)
    assert.equal(typeof probe.host.user, 'string')
  } finally {
    await target.cleanup()
  }
})

test('path resolver asks the remote host for realpath', async () => {
  const target = await fakeTarget()
  try {
    const resolver = createPathResolver({ ttlMs: 60_000 })
    const resolved = await resolver.resolve({
      ...target.options,
      path: join(target.work, 'missing', '..', 'hello.txt'),
    })
    assert.equal(resolved, join(target.work, 'hello.txt'))
    resolver.clear()
  } finally {
    await target.cleanup()
  }
})

test('runRemote reports a local timeout', async () => {
  const target = await fakeTarget()
  try {
    const result = await runRemote({
      ...target.options,
      command: "sh -lc 'sleep 5'",
      input: '',
      timeoutMs: 100,
    })
    assert.equal(result.timedOut, true)
  } finally {
    await target.cleanup()
  }
})

test('runRemote truncates output beyond the capture limit', async () => {
  const target = await fakeTarget()
  try {
    const result = await runRemote({
      ...target.options,
      command: "sh -lc 'yes a | head -c 5000'",
      input: '',
      timeoutMs: 5_000,
      maxOutputBytes: 1_000,
    })
    assert.equal(result.truncated, true)
    assert.equal(result.stdout.length <= 1_000, true)
  } finally {
    await target.cleanup()
  }
})
