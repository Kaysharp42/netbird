export const StorageKey = {
  managementURL: 'managementURL',
  deviceName: 'deviceName',
  peerIdentity: 'peerIdentity',
  authTokens: 'authTokens',
} as const

export type StorageKey = (typeof StorageKey)[keyof typeof StorageKey]

export interface LocalStorageShape {
  [StorageKey.managementURL]?: string
  [StorageKey.deviceName]?: string
  // Shapes are defined by the identity and auth tasks (M1); unused until then.
  [StorageKey.peerIdentity]?: unknown
  [StorageKey.authTokens]?: unknown
}

/** Keys that tie this browser profile to one peer on one management server. */
export const IDENTITY_KEYS = [StorageKey.peerIdentity, StorageKey.authTokens] as const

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
