export const StorageKey = {
  managementURL: 'managementURL',
  deviceName: 'deviceName',
} as const

export type StorageKey = (typeof StorageKey)[keyof typeof StorageKey]

export interface LocalStorageShape {
  [StorageKey.managementURL]?: string
  [StorageKey.deviceName]?: string
}

export const DEFAULT_DEVICE_NAME = 'NetBird Edge Extension'

export async function getLocal<K extends keyof LocalStorageShape>(
  key: K,
): Promise<LocalStorageShape[K]> {
  const items = await chrome.storage.local.get(key)
  return items[key] as LocalStorageShape[K]
}
