export const StorageKey = {
  managementURL: 'managementURL',
  deviceName: 'deviceName',
  peerIdentity: 'peerIdentity',
  authTokens: 'authTokens',
  staySignedIn: 'staySignedIn',
} as const

export type StorageKey = (typeof StorageKey)[keyof typeof StorageKey]

export interface LocalStorageShape {
  [StorageKey.managementURL]?: string
  [StorageKey.deviceName]?: string
  [StorageKey.staySignedIn]?: boolean
  [StorageKey.peerIdentity]?: unknown
  [StorageKey.authTokens]?: unknown
}

/** Keys that tie this browser profile to one peer on one management server. */
export const IDENTITY_KEYS = [StorageKey.peerIdentity, StorageKey.authTokens] as const

export async function resetCredentials(): Promise<void> {
  await Promise.all([removeLocal(IDENTITY_KEYS), chrome.storage.session.remove([...IDENTITY_KEYS])])
}

// Serialize options resets with portal writes, including refresh token rotation.
export function withStorageLock<T>(work: () => Promise<T>): Promise<T> {
  return navigator.locks.request('netbird-credentials', work)
}

export async function revokeOtherOrigins(keep: string | null): Promise<boolean> {
  const { origins = [] } = await chrome.permissions.getAll()
  const stale = origins.filter((pattern) => pattern !== keep)
  return !stale.length || chrome.permissions.remove({ origins: stale })
}

export const DEFAULT_DEVICE_NAME = 'NetBird Edge Extension'

export async function getLocal<K extends keyof LocalStorageShape>(
  key: K,
): Promise<LocalStorageShape[K]> {
  const items = await chrome.storage.local.get(key)
  return items[key] as LocalStorageShape[K]
}

export async function setLocal(items: LocalStorageShape): Promise<void> {
  await chrome.storage.local.set(items)
}

export async function removeLocal(keys: readonly (keyof LocalStorageShape)[]): Promise<void> {
  await chrome.storage.local.remove([...keys])
}
