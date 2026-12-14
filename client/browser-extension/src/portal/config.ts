import { DEFAULT_DEVICE_NAME, StorageKey } from '../shared/storage.ts'

export interface PortalConfig {
  /** Undefined when nothing usable is stored. There is deliberately no default. */
  managementURL: string | undefined
  deviceName: string
}

/** Pure part of loadPortalConfig: accepts only a parseable http(s) URL and a non-empty device name. */
export function parsePortalConfig(items: Record<string, unknown>): PortalConfig {
  const rawUrl = items[StorageKey.managementURL]
  let managementURL: string | undefined
  if (typeof rawUrl === 'string') {
    try {
      const url = new URL(rawUrl.trim())
      if (url.protocol === 'https:' || url.protocol === 'http:') managementURL = rawUrl.trim()
    } catch {
      // Not a URL: treated as not configured.
    }
  }
  const rawName = items[StorageKey.deviceName]
  const deviceName = typeof rawName === 'string' && rawName.trim() !== '' ? rawName.trim() : DEFAULT_DEVICE_NAME
  return { managementURL, deviceName }
}

export async function loadPortalConfig(): Promise<PortalConfig> {
  return parsePortalConfig(await chrome.storage.local.get([StorageKey.managementURL, StorageKey.deviceName]))
}
