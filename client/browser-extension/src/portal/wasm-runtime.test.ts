import assert from 'node:assert/strict'
import { test } from 'node:test'
import { TimeoutError } from '../shared/netbird-errors.ts'
import type { GoConstructor, NetBirdClientConstructor, NetBirdGlobals } from '../shared/netbird-types.ts'
import { bootRuntime, instantiateFromUrl, waitUntil } from './wasm-runtime.ts'

const instance = {} as WebAssembly.Instance
const clientCtor = function () {} as unknown as NetBirdClientConstructor

type RunBehaviour = (globals: NetBirdGlobals) => Promise<void>

/** A Go class whose run() mimics main(): it defines NetBirdClient (or not) and then blocks or exits. */
function goClass(globals: NetBirdGlobals, behaviour: RunBehaviour): GoConstructor {
  return class {
    importObject = {}
    run() {
      return behaviour(globals)
    }
  }
}

const defineAndBlock: RunBehaviour = (g) => {
  g.NetBirdClient = clientCtor
  return new Promise(() => {})
}

const quick = { loadTimeoutMs: 50, readyTimeoutMs: 50, pollIntervalMs: 2 }

test('bootRuntime returns the NetBirdClient constructor the Go program defined', async () => {
  const globals: NetBirdGlobals = {}
  globals.Go = goClass(globals, defineAndBlock)
  const runtime = await bootRuntime({ globals, instantiate: async () => instance, ...quick })
  assert.equal(runtime.NetBirdClient, clientCtor)
})

test('bootRuntime waits for a constructor that appears after run() returns control', async () => {
  const globals: NetBirdGlobals = {}
  globals.Go = goClass(globals, (g) => {
    setTimeout(() => (g.NetBirdClient = clientCtor), 15)
    return new Promise(() => {})
  })
  const runtime = await bootRuntime({ globals, instantiate: async () => instance, ...quick })
  assert.equal(runtime.NetBirdClient, clientCtor)
})

test('bootRuntime fails clearly when wasm_exec.js did not define Go', async () => {
  await assert.rejects(bootRuntime({ globals: {}, instantiate: async () => instance, ...quick }), /did not define Go/)
})

test('bootRuntime refuses a second load in the same tab', async () => {
  const globals: NetBirdGlobals = { NetBirdClient: clientCtor }
  globals.Go = goClass(globals, defineAndBlock)
  await assert.rejects(bootRuntime({ globals, instantiate: async () => instance, ...quick }), /once per tab/)
})

test('bootRuntime times out when the module never finishes loading', async () => {
  const globals: NetBirdGlobals = {}
  globals.Go = goClass(globals, defineAndBlock)
  await assert.rejects(
    bootRuntime({ globals, instantiate: () => new Promise(() => {}), ...quick }),
    (e) => e instanceof TimeoutError && /Loading netbird\.wasm/.test(e.message),
  )
})

test('bootRuntime propagates an instantiate failure', async () => {
  const globals: NetBirdGlobals = {}
  globals.Go = goClass(globals, defineAndBlock)
  await assert.rejects(bootRuntime({ globals, instantiate: () => Promise.reject(new Error('CSP blocked')), ...quick }), /CSP blocked/)
})

test('bootRuntime times out when NetBirdClient never appears', async () => {
  const globals: NetBirdGlobals = {}
  globals.Go = goClass(globals, () => new Promise(() => {}))
  await assert.rejects(
    bootRuntime({ globals, instantiate: async () => instance, ...quick }),
    (e) => e instanceof TimeoutError && /NetBirdClient/.test(e.message),
  )
})

test('bootRuntime reports a Go program that exits or throws before it is ready', async () => {
  const exits: NetBirdGlobals = {}
  exits.Go = goClass(exits, () => Promise.resolve())
  await assert.rejects(bootRuntime({ globals: exits, instantiate: async () => instance, ...quick }), /exited/)

  const throws: NetBirdGlobals = {}
  throws.Go = goClass(throws, () => Promise.reject(new Error('unreachable')))
  await assert.rejects(bootRuntime({ globals: throws, instantiate: async () => instance, ...quick }), /stopped: unreachable/)
})

test('runtime.exited resolves when Go ends after a successful boot', async () => {
  const globals: NetBirdGlobals = {}
  let end: () => void = () => {}
  globals.Go = goClass(globals, (g) => {
    g.NetBirdClient = clientCtor
    return new Promise<void>((resolve) => (end = resolve))
  })
  const runtime = await bootRuntime({ globals, instantiate: async () => instance, ...quick })
  end()
  assert.match((await runtime.exited).message, /exited/)
})

test('waitUntil returns true at once, true when it flips, false on timeout', async () => {
  assert.equal(await waitUntil(() => true, 10, 2), true)
  let n = 0
  assert.equal(await waitUntil(() => ++n > 3, 200, 2), true)
  assert.equal(await waitUntil(() => false, 20, 2), false)
})

const stubResponse = (ok: boolean, status = 200) =>
  ({ ok, status, arrayBuffer: async () => new ArrayBuffer(4) }) as unknown as Response
const source = { instance } as WebAssembly.WebAssemblyInstantiatedSource

test('instantiateFromUrl prefers streaming and fetches once', async () => {
  let fetches = 0
  const run = instantiateFromUrl('x://wasm', {
    fetch: async () => (fetches++, stubResponse(true)),
    instantiateStreaming: async () => source,
    instantiate: async () => assert.fail('buffered path must not run'),
  })
  assert.equal(await run({}), instance)
  assert.equal(fetches, 1)
})

test('instantiateFromUrl falls back to a buffered fetch when streaming fails', async () => {
  const run = instantiateFromUrl('x://wasm', {
    fetch: async () => stubResponse(true),
    instantiateStreaming: async () => {
      throw new TypeError('Incorrect response MIME type')
    },
    instantiate: async () => source,
  })
  assert.equal(await run({}), instance)
})

test('instantiateFromUrl uses the buffered path when streaming is unavailable', async () => {
  const run = instantiateFromUrl('x://wasm', { fetch: async () => stubResponse(true), instantiate: async () => source })
  assert.equal(await run({}), instance)
})

test('instantiateFromUrl reports an HTTP failure', async () => {
  const run = instantiateFromUrl('x://wasm', {
    fetch: async () => stubResponse(false, 404),
    instantiate: async () => source,
  })
  await assert.rejects(run({}), /HTTP 404/)
})
