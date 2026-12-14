import assert from 'node:assert/strict'
import { test } from 'node:test'
import { PORTAL_LOCK_NAME, acquirePortalLock, type LockManagerLike } from './portal-lock.ts'

/** Models navigator.locks.request with ifAvailable: the callback gets null when the lock is taken. */
function fakeLocks(): { locks: LockManagerLike; names: string[] } {
  let held = false
  const names: string[] = []
  const locks: LockManagerLike = {
    request(name, _options, callback) {
      names.push(name)
      if (held) return callback(null)
      held = true
      return callback({}).finally(() => {
        held = false
      })
    },
  }
  return { locks, names }
}

const tick = () => new Promise((resolve) => setTimeout(resolve, 0))

test('the first tab gets the lock and a second one is refused', async () => {
  const { locks, names } = fakeLocks()
  const first = await acquirePortalLock(locks)
  assert.equal(first.acquired, true)
  const second = await acquirePortalLock(locks)
  assert.equal(second.acquired, false)
  assert.deepEqual(names, [PORTAL_LOCK_NAME, PORTAL_LOCK_NAME])
})

test('releasing the lock lets another tab take it', async () => {
  const { locks } = fakeLocks()
  const first = await acquirePortalLock(locks)
  assert.ok(first.acquired)
  first.release()
  await tick()
  assert.equal((await acquirePortalLock(locks)).acquired, true)
})

test('an error from the lock manager rejects', async () => {
  const locks: LockManagerLike = { request: () => Promise.reject(new Error('SecurityError')) }
  await assert.rejects(acquirePortalLock(locks), /SecurityError/)
})
