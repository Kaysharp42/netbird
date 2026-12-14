import assert from 'node:assert/strict'
import { test } from 'node:test'
import { resetCredentials, revokeOtherOrigins, StorageKey } from './storage.ts'

test('storage keys equal their names', () => {
  for (const [name, value] of Object.entries(StorageKey)) assert.equal(name, value)
})

test('F-9: reset clears local and session secrets and revokes old management, relay and IdP grants', async (t) => {
  const keep = 'https://new.example/*'
  const origins = new Set([keep, 'https://old.example/*', 'https://relay.example/*', 'https://idp.example/*'])
  function area() {
    const keys = new Set(['managementURL', 'peerIdentity', 'authTokens'])
    return { keys, remove: async (names: string[]) => names.forEach((name) => keys.delete(name)) }
  }
  const storage = { local: area(), session: area() }
  const permissions = {
    getAll: async () => ({ origins: [...origins] }),
    remove: async (grant: { origins: string[] }) => grant.origins.every((origin) => origins.delete(origin)),
  }
  Object.assign(globalThis, { chrome: { storage, permissions } })
  t.after(() => { Reflect.deleteProperty(globalThis, 'chrome') })
  await resetCredentials()
  assert.ok(await revokeOtherOrigins(keep))
  assert.deepEqual([...origins], [keep])
  assert.deepEqual([...storage.local.keys], ['managementURL'])
  assert.deepEqual([...storage.session.keys], ['managementURL'])
})
