import type { NetBirdError } from './netbird-errors.ts'
import type { ProxyResponse } from './netbird-types.ts'

export const BODY_PREVIEW_BYTES = 64 * 1024

export type UrlCheck = { ok: true; url: string } | { ok: false; error: NetBirdError }

/** Accepts only absolute http(s) URLs without embedded credentials. */
export function checkRequestUrl(input: string): UrlCheck {
  const invalid = (message: string): UrlCheck => ({ ok: false, error: { code: 'invalid_argument', message } })
  let url: URL
  try {
    url = new URL(input.trim())
  } catch {
    return invalid('Enter an absolute URL such as http://host.example/')
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return invalid('Only http and https URLs are supported')
  if (url.hostname === '') return invalid('The URL has no host')
  if (url.username !== '' || url.password !== '') return invalid('URLs with a user name or password are not supported')
  return { ok: true, url: url.href }
}

export interface BodyPreview {
  text: string
  /** UTF-8 size of the whole body, not of `text`. */
  totalBytes: number
  truncated: boolean
}

/** Cuts `body` to at most `maxBytes` of UTF-8 without splitting a character. */
export function previewBody(body: string, maxBytes: number = BODY_PREVIEW_BYTES): BodyPreview {
  const bytes = new TextEncoder().encode(body)
  if (bytes.length <= maxBytes) return { text: body, totalBytes: bytes.length, truncated: false }
  let end = maxBytes
  // Back up over continuation bytes (10xxxxxx) so the cut lands on a character boundary.
  while (end > 0 && (bytes[end]! & 0xc0) === 0x80) end--
  return { text: new TextDecoder().decode(bytes.subarray(0, end)), totalBytes: bytes.length, truncated: true }
}

export interface ResponseView {
  status: number
  statusText: string
  headers: [name: string, value: string][]
  body: BodyPreview
}

/** Shapes a proxyRequest result for display. Headers are sorted by name. */
export function toResponseView(response: ProxyResponse, maxBytes: number = BODY_PREVIEW_BYTES): ResponseView {
  return {
    status: response.status,
    statusText: response.statusText,
    headers: Object.entries(response.headers ?? {}).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)),
    body: previewBody(typeof response.body === 'string' ? response.body : '', maxBytes),
  }
}
