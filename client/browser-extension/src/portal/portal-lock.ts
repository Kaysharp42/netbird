export const PORTAL_LOCK_NAME = 'netbird-portal'

/** The part of LockManager the portal uses, so tests can supply a fake. */
export interface LockManagerLike {
  request(name: string, options: { ifAvailable: true }, callback: (lock: object | null) => Promise<void>): Promise<unknown>
}

export type PortalLock = { acquired: true; release(): void } | { acquired: false }

/**
 * Takes the portal lock without waiting. While held (until release() or the
 * tab goes away) no other portal tab can run a client, so one peer identity is
 * never driven from two WASM instances (docs/identity-design.md, "Concurrent starts").
 */
export function acquirePortalLock(locks: LockManagerLike): Promise<PortalLock> {
  return new Promise((resolve, reject) => {
    locks
      .request(PORTAL_LOCK_NAME, { ifAvailable: true }, (lock) => {
        if (lock === null) {
          resolve({ acquired: false })
          return Promise.resolve()
        }
        return new Promise<void>((release) => resolve({ acquired: true, release: () => release() }))
      })
      .catch(reject)
  })
}
