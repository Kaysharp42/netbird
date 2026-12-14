import type { NetBirdStatus } from './netbird-types.ts'

/**
 * online: management, signal and (when any are configured) a relay are up.
 * offline: neither management nor signal is connected.
 * partial: anything in between.
 * Derived from the service flags because the WASM client leaves daemonStatus empty.
 */
export type ConnectionState = 'online' | 'partial' | 'offline'

export interface StatusSummary {
  state: ConnectionState
  managementConnected: boolean
  signalConnected: boolean
  relaysAvailable: number
  relaysTotal: number
  peersConnected: number
  peersTotal: number
  ip: string
  fqdn: string
  errors: string[]
}

/** Tolerates missing fields: the shape comes from Go and may change between builds. */
export function summarizeStatus(status: Partial<NetBirdStatus>): StatusSummary {
  const managementConnected = status.management?.connected === true
  const signalConnected = status.signal?.connected === true
  const relaysTotal = status.relays?.total ?? 0
  const relaysAvailable = status.relays?.available ?? 0

  let state: ConnectionState = 'partial'
  if (!managementConnected && !signalConnected) state = 'offline'
  else if (managementConnected && signalConnected && (relaysTotal === 0 || relaysAvailable > 0)) state = 'online'

  const errors = [
    status.management?.error,
    status.signal?.error,
    ...(status.relays?.details ?? []).map((r) => r.error),
  ].filter((e): e is string => typeof e === 'string' && e !== '')

  return {
    state,
    managementConnected,
    signalConnected,
    relaysAvailable,
    relaysTotal,
    peersConnected: status.peers?.connected ?? 0,
    peersTotal: status.peers?.total ?? 0,
    ip: status.netbirdIp ?? '',
    fqdn: status.fqdn ?? '',
    errors,
  }
}
