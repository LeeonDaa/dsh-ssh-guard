import assert from 'node:assert/strict'
import test from 'node:test'

function reactStub() {
  return {
    createElement: (type, props, ...children) => ({ type, props, children }),
    Fragment: 'fragment',
    useState: (initial) => [initial, () => {}],
    useEffect: () => {},
    useCallback: (callback) => callback,
    useRef: (initial) => ({ current: initial }),
    useId: () => 'test-id',
    useMemo: (factory) => factory(),
  }
}

test('client module registers the composer control and both dictionaries', async () => {
  let definition
  globalThis.window = {
    __ModuleLoader__: {
      load(candidate) {
        definition = candidate
      },
    },
  }
  await import('../client.js')
  assert.equal(definition.id, 'dsh-ssh-guard')
  const plugin = definition.factory((specifier) => {
    if (specifier === 'react') return reactStub()
    if (specifier === 'react-dom') return { createPortal: (node) => node }
    throw new Error(`unexpected module: ${specifier}`)
  })
  assert.deepEqual(plugin.inject, ['slots'])

  const registrations = []
  const dictionaries = []
  const locale = {
    getLocale: () => ({ active: 'en', locales: [], revision: 1 }),
    register: (ns, id, dict) => {
      dictionaries.push({ ns, id, dict })
      return () => {}
    },
    bind: (ns) => (key) => `${ns}.${key}`,
  }
  const ctx = {
    get: (name) => (name === 'locale' ? locale : undefined),
    effect: (callback) => {
      const disposer = callback()
      return () => disposer?.()
    },
    slots: {
      inject: (key, callback) => {
        assert.equal(key, 'conversation.input.left')
        return callback()
      },
      register: (options, component) => {
        registrations.push({ options, component })
        return () => {}
      },
    },
  }
  plugin.apply(ctx)
  assert.equal(dictionaries.length, 2)
  assert.deepEqual(dictionaries.map((entry) => entry.id).sort(), ['en', 'zh'])
  assert.equal(registrations.length, 1)
  assert.equal(registrations[0].options.name, 'conversation.input.left')
  assert.equal(registrations[0].options.id, 'ssh-guard')
  assert.equal(typeof registrations[0].component, 'function')

  delete globalThis.window
})
