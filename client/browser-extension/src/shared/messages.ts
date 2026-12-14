// Skeleton of the message protocol between the portal and the sandboxed
// renderer (M2). Everything the renderer sends is untrusted, so the portal must
// run it through a parse function and use only the returned value. T2.1 owns the
// final protocol; this covers the one request type M0 can already express.
import type { NetBirdError } from './netbird-errors.ts'
import { checkRequestUrl } from './netbird-request.ts'

export const PROTOCOL_VERSION = 1
const MAX_URL_LENGTH = 8192

export interface FetchRequestMessage {
  v: typeof PROTOCOL_VERSION
  type: 'fetch'
  id: number
  url: string
}

export type FetchResultMessage = {
  v: typeof PROTOCOL_VERSION
  type: 'fetch-result'
  id: number
} & (
  | { ok: true; status: number; statusText: string; headers: [string, string][]; body: string; truncated: boolean }
  | { ok: false; error: NetBirdError }
)

/** Returns a fresh, normalized message, or undefined for anything that is not a well-formed fetch request. */
export function parseFetchRequest(data: unknown): FetchRequestMessage | undefined {
  if (typeof data !== 'object' || data === null || Array.isArray(data)) return undefined
  const { v, type, id, url } = data as Record<string, unknown>
  if (v !== PROTOCOL_VERSION || type !== 'fetch') return undefined
  if (typeof id !== 'number' || !Number.isSafeInteger(id) || id < 0) return undefined
  if (typeof url !== 'string' || url.length > MAX_URL_LENGTH) return undefined
  const checked = checkRequestUrl(url)
  if (!checked.ok) return undefined
  return { v: PROTOCOL_VERSION, type: 'fetch', id, url: checked.url }
}
