import { normalizeManagementURL } from '../shared/settings.ts'
import { DEFAULT_DEVICE_NAME, StorageKey } from '../shared/storage.ts'

export interface PortalConfig {
  /** Undefined when nothing usable is stored. There is deliberately no default. */
  managementURL: string | undefined
  deviceName: string
  /** Why a stored management URL was refused, for display. Undefined when none is stored or it is usable. */
  invalid: string | undefined
}

/**
 * Pure part of loadPortalConfig. The stored URL goes through the same
 * normalization as the options page, so a plain http URL left by a dev build
 * is refused in a release build (F-1, TM-29) and the portal never sends
 * credentials in cleartext.
 */
export function parsePortalConfig(items: Record<string, unknown>, opts: { allowHttp: boolean }): PortalConfig {
  const rawUrl = items[StorageKey.managementURL]
  let managementURL: string | undefined
  let invalid: string | undefined
  if (typeof rawUrl === 'string' && rawUrl.trim() !== '') {
    const normalized = normalizeManagementURL(rawUrl, opts)
    if (normalized.ok) managementURL = normalized.value
    else invalid = `The saved management URL cannot be used: ${normalized.error}`
  }
  const rawName = items[StorageKey.deviceName]
  const deviceName = typeof rawName === 'string' && rawName.trim() !== '' ? rawName.trim() : DEFAULT_DEVICE_NAME
  return { managementURL, deviceName, invalid }
}

export async function loadPortalConfig(): Promise<PortalConfig> {
  return parsePortalConfig(await chrome.storage.local.get([StorageKey.managementURL, StorageKey.deviceName]), { allowHttp: __DEV__ })
}
