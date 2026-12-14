// Test-only helpers for the portal modules. Not imported by any entry point.

import type { KeyValueStore } from './identity.ts'

/** In-memory KeyValueStore. Every write is appended to `log`, which tests may share to check ordering. */
export function memoryStore(initial: Record<string, unknown> = {}, log: string[] = []) {
  const data = new Map(Object.entries(initial))
  const store: KeyValueStore = {
    get: async (key) => data.get(key),
    set: async (key, value) => void (log.push(`set ${key}`), data.set(key, structuredClone(value))),
    remove: async (keys) => void (log.push(`remove ${keys.join(',')}`), keys.forEach((k) => data.delete(k))),
  }
  return { store, data, log }
}
