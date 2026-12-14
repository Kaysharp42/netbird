import { DEFAULT_DEVICE_NAME } from './storage.ts'

export type Result<T> = { ok: true; value: T } | { ok: false; error: string }

export const MAX_DEVICE_NAME_LENGTH = 64

const HTTPS_HINT = 'Enter the full address, for example https://netbird.example.com'

/**
 * Normalizes a management URL to its origin (scheme://host[:port]).
 *
 * Paths are rejected rather than kept: the WASM client dials /management and
 * /signal at the root of the host (client/grpc/dialer_js.go), so a path prefix
 * would never be honored and would silently point at the wrong place. A default
 * port is dropped, an explicit one is kept. Plain http is accepted only when
 * allowHttp is set, which is true for dev builds only.
 */
export function normalizeManagementURL(
  input: string,
  opts: { allowHttp: boolean },
): Result<string> {
  const text = input.trim()
  if (text === '') return fail('Enter the management URL.')
  if (/\s/.test(text)) return fail('The management URL must not contain spaces.')

  let url: URL
  try {
    url = new URL(text)
  } catch {
    return fail(`That is not a valid URL. ${HTTPS_HINT}`)
  }

  if (url.protocol === 'http:') {
    if (!opts.allowHttp) return fail('The management URL must use https://.')
  } else if (url.protocol !== 'https:') {
    return fail(`The management URL must use https://. ${HTTPS_HINT}`)
  }
  if (url.username !== '' || url.password !== '') {
    return fail('The management URL must not contain a username or password.')
  }
  if (text.includes('?') || text.includes('#')) {
    return fail('The management URL must not contain a query or fragment.')
  }
  if (url.pathname !== '/') {
    return fail('The management URL must not contain a path. Use only the address, for example https://netbird.example.com')
  }
  if (url.hostname === '' || url.hostname.includes('*')) {
    return fail('The management URL needs a valid host name.')
  }
  return { ok: true, value: url.origin }
}

/**
 * Builds the host permission pattern for a normalized management URL. Chrome
 * matches every port when the pattern has none, so the port is included only
 * when the URL has a non-default one, which keeps the grant as narrow as the
 * URL. Returns null for anything that is not a normalized http(s) origin.
 */
export function originPattern(normalizedURL: string): string | null {
  let url: URL
  try {
    url = new URL(normalizedURL)
  } catch {
    return null
  }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') return null
  if (url.hostname === '' || url.hostname.includes('*')) return null
  return `${url.protocol}//${url.host}/*`
}

export function validateDeviceName(input: string): Result<string> {
  const name = input.trim()
  if (name === '') return fail('Enter a device name.')
  if (Array.from(name).length > MAX_DEVICE_NAME_LENGTH) {
    return fail(`The device name must be at most ${MAX_DEVICE_NAME_LENGTH} characters.`)
  }
  if (/\p{Cc}/u.test(name)) return fail('The device name must not contain control characters.')
  return { ok: true, value: name }
}

export function deviceNameOrDefault(saved: string | undefined): string {
  return saved && saved.trim() !== '' ? saved : DEFAULT_DEVICE_NAME
}

export interface SavePlan {
  /** A different management URL was already saved: identity and tokens must be wiped. */
  reset: boolean
  /** Permission pattern of the previous management origin to revoke, if any. */
  staleOrigin: string | null
}

/** Decides what saving nextURL means given the currently saved URL. Both are normalized. */
export function planSave(savedURL: string | undefined, nextURL: string): SavePlan {
  if (!savedURL || savedURL === nextURL) return { reset: false, staleOrigin: null }
  const stale = originPattern(savedURL)
  return { reset: true, staleOrigin: stale !== originPattern(nextURL) ? stale : null }
}

function fail(error: string): { ok: false; error: string } {
  return { ok: false, error }
}
