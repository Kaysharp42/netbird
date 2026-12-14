import { TimeoutError, withTimeout } from '../shared/netbird-errors.ts'
import type { NetBirdClientConstructor, NetBirdGlobals } from '../shared/netbird-types.ts'

const WASM_PATH = 'wasm/netbird.wasm'
const DEFAULT_LOAD_TIMEOUT_MS = 120_000
const DEFAULT_READY_TIMEOUT_MS = 30_000
const DEFAULT_POLL_INTERVAL_MS = 25

export interface WasmRuntime {
  NetBirdClient: NetBirdClientConstructor
  /** Resolves, never rejects, if the Go program ends. Calls into it hang or fail after that. */
  exited: Promise<Error>
}

export interface BootOptions {
  globals: NetBirdGlobals
  instantiate(importObject: WebAssembly.Imports): Promise<WebAssembly.Instance>
  loadTimeoutMs?: number
  readyTimeoutMs?: number
  pollIntervalMs?: number
}

function describe(e: unknown): string {
  return e instanceof Error ? e.message : String(e)
}

/** Polls `predicate` until it is true or `timeoutMs` passes. */
export async function waitUntil(predicate: () => boolean, timeoutMs: number, intervalMs: number): Promise<boolean> {
  const deadline = Date.now() + timeoutMs
  while (!predicate()) {
    if (Date.now() >= deadline) return false
    await new Promise((resolve) => setTimeout(resolve, intervalMs))
  }
  return true
}

/**
 * Instantiates the module and runs the Go program. main() (main.go:44-49) sets
 * the NetBirdClient global and then blocks forever; there is no other readiness
 * signal, so readiness is "the global is a function".
 */
export async function bootRuntime(options: BootOptions): Promise<WasmRuntime> {
  const { globals } = options
  if (globals.NetBirdClient !== undefined) {
    throw new Error('NetBirdClient is already defined: the WASM module must be loaded once per tab')
  }
  if (globals.Go === undefined) {
    throw new Error('wasm_exec.js did not define Go: portal.html must load wasm/wasm_exec.js before portal.js')
  }

  const go = new globals.Go()
  const instance = await withTimeout(
    options.instantiate(go.importObject),
    options.loadTimeoutMs ?? DEFAULT_LOAD_TIMEOUT_MS,
    'Loading netbird.wasm',
  )

  // run() resolves only when the Go program exits; it executes main() synchronously first.
  const exited = go.run(instance).then(
    () => new Error('The NetBird runtime exited'),
    (e: unknown) => new Error(`The NetBird runtime stopped: ${describe(e)}`),
  )
  const ready = waitUntil(
    () => typeof globals.NetBirdClient === 'function',
    options.readyTimeoutMs ?? DEFAULT_READY_TIMEOUT_MS,
    options.pollIntervalMs ?? DEFAULT_POLL_INTERVAL_MS,
  )

  const outcome = await Promise.race([ready, exited])
  if (outcome instanceof Error) throw outcome
  const NetBirdClient = globals.NetBirdClient
  if (!outcome || typeof NetBirdClient !== 'function') {
    throw new TimeoutError('Waiting for NetBirdClient', options.readyTimeoutMs ?? DEFAULT_READY_TIMEOUT_MS)
  }
  return { NetBirdClient, exited }
}

interface FetchDeps {
  fetch: (url: string) => Promise<Response>
  instantiateStreaming?: (source: Promise<Response>, imports: WebAssembly.Imports) => Promise<WebAssembly.WebAssemblyInstantiatedSource>
  instantiate: (bytes: BufferSource, imports: WebAssembly.Imports) => Promise<WebAssembly.WebAssemblyInstantiatedSource>
}

/** Streams the module into the compiler, falling back to a buffered fetch (for example on a wrong MIME type). */
export function instantiateFromUrl(url: string, deps: FetchDeps): BootOptions['instantiate'] {
  return async (importObject) => {
    if (deps.instantiateStreaming) {
      try {
        return (await deps.instantiateStreaming(deps.fetch(url), importObject)).instance
      } catch {
        // A genuine compile or CSP error fails the buffered path below with the same message.
      }
    }
    const response = await deps.fetch(url)
    if (!response.ok) throw new Error(`Fetching ${WASM_PATH} failed: HTTP ${response.status}`)
    return (await deps.instantiate(await response.arrayBuffer(), importObject)).instance
  }
}

let cached: Promise<WasmRuntime> | undefined

/**
 * Loads the runtime once per tab. A failure is cached too: after go.run() has
 * started a second instance in the same tab is not safe, so reload the tab to retry.
 */
export function loadRuntime(): Promise<WasmRuntime> {
  cached ??= bootRuntime({
    globals: globalThis as unknown as NetBirdGlobals,
    instantiate: instantiateFromUrl(chrome.runtime.getURL(WASM_PATH), {
      fetch: (url) => fetch(url),
      instantiateStreaming: (source, imports) => WebAssembly.instantiateStreaming(source, imports),
      instantiate: (bytes, imports) => WebAssembly.instantiate(bytes, imports),
    }),
  })
  return cached
}
