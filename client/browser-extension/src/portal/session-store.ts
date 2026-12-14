import type { SSOFlow } from '../shared/netbird-types.ts'
import { originPattern } from '../shared/settings.ts'
import { IDENTITY_KEYS, revokeOtherOrigins, StorageKey, withStorageLock } from '../shared/storage.ts'
import { chromeLocalStore, parseStoredIdentity, type KeyValueStore, type StoredIdentity } from './identity.ts'

export function sameIdentity(owner: StoredIdentity, raw: unknown): boolean {
  const parsed = parseStoredIdentity(raw)
  if (!parsed.ok) return false
  const other = parsed.value
  return owner.managementURL === other.managementURL && owner.kind === other.kind && owner.subject === other.subject &&
    owner.identity.wireguardKey === other.identity.wireguardKey && owner.identity.authKey === other.identity.authKey &&
    owner.identity.sshKey === other.identity.sshKey
}

export interface Grant {
  token: string
  endpoint: string
  clientID: string
  audience: string
  device: boolean
}

export function grantFor(flow: SSOFlow, token?: string): Grant | undefined {
  if (!token) return undefined
  return { token, endpoint: flow.tokenEndpoint, clientID: flow.clientID, audience: flow.audience, device: flow.kind === 'device' }
}

type Lock = <T>(work: () => Promise<T>) => Promise<T>
const key = StorageKey.authTokens

export class SessionStore {
  readonly local: KeyValueStore
  readonly session: KeyValueStore
  readonly lock: Lock
  private readonly revoke: typeof revokeOtherOrigins

  constructor(local: KeyValueStore, session: KeyValueStore, lock: Lock, revoke: typeof revokeOtherOrigins) {
    this.local = local
    this.session = session
    this.lock = lock
    this.revoke = revoke
  }

  async check(owner: StoredIdentity): Promise<void> {
    if (await this.local.get(StorageKey.managementURL) !== owner.managementURL ||
        !sameIdentity(owner, await this.local.get(StorageKey.peerIdentity))) throw new Error('Device changed')
  }

  async load(owner: StoredIdentity): Promise<Grant | undefined> {
    return this.lock(async () => {
      await this.check(owner)
      const persistent = await this.local.get(StorageKey.staySignedIn) === true
      await (persistent ? this.session : this.local).remove([key])
      const raw = await (persistent ? this.local : this.session).get(key) as Record<string, unknown> | undefined
      if (raw === undefined) return
      if (raw?.v !== 1 || raw.managementURL !== owner.managementURL || raw.subject !== owner.subject || raw.kind !== owner.kind) {
        await this.clear()
        throw new Error('Session owner changed')
      }
      const grant = raw.grant as Partial<Grant> | undefined
      if (!grant) return
      const { token, endpoint, clientID, audience, device } = grant
      if (typeof token === 'string' && token && typeof endpoint === 'string' && typeof clientID === 'string' &&
          typeof audience === 'string' && typeof device === 'boolean') return { token, endpoint, clientID, audience, device }
      await this.clear()
    })
  }

  async save(owner: StoredIdentity, deadline: number | null, grant: Grant | undefined, signal: AbortSignal): Promise<void> {
    await this.lock(async () => {
      await this.check(owner)
      const persistent = await this.local.get(StorageKey.staySignedIn) === true
      signal.throwIfAborted()
      const { managementURL, subject, kind } = owner
      await (persistent ? this.local : this.session).set(key, { v: 1, managementURL, subject, kind, deadline, grant })
      await (persistent ? this.session : this.local).remove([key])
    })
  }

  async staySignedIn(enabled: boolean): Promise<void> {
    await this.lock(async () => {
      if ((await this.local.get(StorageKey.staySignedIn) === true) === enabled) return
      const [from, to] = enabled ? [this.session, this.local] : [this.local, this.session]
      const record = await from.get(key)
      if (record !== undefined) await to.set(key, record)
      else await to.remove([key])
      await from.remove([key])
      await this.local.set(StorageKey.staySignedIn, enabled)
    })
  }

  async clear(forget = false): Promise<void> {
    await Promise.all([this.local.remove(forget ? IDENTITY_KEYS : [key]), this.session.remove(IDENTITY_KEYS)])
  }

  async signOut(forget: boolean): Promise<void> {
    await this.lock(async () => {
      await this.clear(forget)
      const url = await this.local.get(StorageKey.managementURL)
      if (!await this.revoke(typeof url === 'string' ? originPattern(url) : null)) throw new Error('Host permissions remain')
    })
  }
}

export const chromeSessions = new SessionStore(chromeLocalStore, {
  get: async (name) => (await chrome.storage.session.get(name))[name],
  set: (name, value) => chrome.storage.session.set({ [name]: value }),
  remove: (keys) => chrome.storage.session.remove([...keys]),
}, withStorageLock, revokeOtherOrigins)
