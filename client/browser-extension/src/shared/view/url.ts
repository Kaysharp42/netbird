// Strict URL validation shared by the document parser and action mapper.
// Mirrors docs/portal-protocol.md "Authority before I/O": HTTP(S) only, no
// userinfo, controls, whitespace, backslashes, malformed escapes, trailing dot,
// zone IDs, ambiguous authority/ports, or blocked local/metadata destinations.

import { MAX_URL_BYTES, utf8Bytes } from './types.ts'
import type { ViewRejectCode } from './types.ts'

export type UrlResult =
  | { readonly ok: true; readonly url: URL; readonly canonical: string }
  | { readonly ok: false; readonly code: ViewRejectCode }

function failure(code: ViewRejectCode): { readonly ok: false; readonly code: ViewRejectCode } {
  return { ok: false, code }
}

const FORBIDDEN_RAW = /[\u0000-\u0020\u007f-\u009f\u2028\u2029\ufeff\\<>"`{}|]/u

function isHexDigit(ch: string): boolean {
  return (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F')
}

function hasBadPercentEscape(raw: string): boolean {
  for (let i = 0; i < raw.length; i++) {
    if (raw.charCodeAt(i) !== 0x25) continue
    if (i + 2 >= raw.length || !isHexDigit(raw[i + 1]!) || !isHexDigit(raw[i + 2]!)) return true
  }
  return false
}

function validPort(port: string): boolean {
  if (!/^[1-9][0-9]{0,4}$/.test(port)) return false
  const n = Number(port)
  return n >= 1 && n <= 65535
}

function parseIPv4Canonical(host: string): [number, number, number, number] | null {
  const parts = host.split('.')
  if (parts.length !== 4) return null
  const octets: number[] = []
  for (const part of parts) {
    if (!/^(?:0|[1-9][0-9]{0,2})$/.test(part)) return null
    const n = Number(part)
    if (n > 255) return null
    octets.push(n)
  }
  return [octets[0]!, octets[1]!, octets[2]!, octets[3]!]
}

function isNumericIPv4Label(label: string): boolean {
  return /^(?:0[xX][0-9a-fA-F]+|[0-9]+)$/.test(label)
}

function isValidHostname(host: string): boolean {
  if (host.length === 0 || host.length > 253) return false
  if (host.endsWith('.')) return false
  const labels = host.split('.')
  for (const label of labels) {
    if (label.length === 0 || label.length > 63) return false
    if (!/^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?$/.test(label)) return false
  }
  return true
}

function parseIPv4Text(part: string): [number, number, number, number] | null {
  return parseIPv4Canonical(part)
}

function parseIPv6Groups(part: string, allowV4: boolean): number[] | null {
  if (part === '') return []
  const segments = part.split(':')
  const out: number[] = []
  for (let i = 0; i < segments.length; i++) {
    const seg = segments[i]!
    if (seg === '') return null
    if (seg.includes('.')) {
      if (!allowV4 || i !== segments.length - 1) return null
      const v4 = parseIPv4Text(seg)
      if (!v4) return null
      out.push((v4[0] << 8) | v4[1], (v4[2] << 8) | v4[3])
      continue
    }
    if (!/^[0-9a-fA-F]{1,4}$/.test(seg)) return null
    out.push(parseInt(seg, 16))
  }
  return out
}

export function parseIPv6(input: string): number[] | null {
  if (input.length === 0 || !/^[0-9a-fA-F:.]+$/.test(input)) return null
  const firstDouble = input.indexOf('::')
  if (firstDouble !== -1 && input.indexOf('::', firstDouble + 2) !== -1) return null
  if (input.includes(':::')) return null

  if (firstDouble === -1) {
    const groups = parseIPv6Groups(input, true)
    if (!groups || groups.length !== 8) return null
    return groups
  }

  const leftText = input.slice(0, firstDouble)
  const rightText = input.slice(firstDouble + 2)
  if (leftText.startsWith(':') || rightText.endsWith(':')) return null
  const left = parseIPv6Groups(leftText, false)
  const right = parseIPv6Groups(rightText, true)
  if (!left || !right) return null
  if (left.length + right.length >= 8) return null
  const zeros = new Array<number>(8 - left.length - right.length).fill(0)
  return [...left, ...zeros, ...right]
}

function blockedIPv4(a: number, b: number, c: number, d: number): boolean {
  if (a === 0) return true // unspecified and "this network"
  if (a === 127) return true // loopback
  if (a === 169 && b === 254) return true // link-local, covers cloud metadata
  if (a >= 224) return true // multicast, reserved, broadcast 255.255.255.255
  if (a === 100 && b === 100 && c === 100 && d === 200) return true // Alibaba metadata
  return false
}

function blockedIPv6(h: readonly number[]): boolean {
  if (h.every((x) => x === 0)) return true // ::
  if (h[0] === 0 && h[1] === 0 && h[2] === 0 && h[3] === 0 && h[4] === 0 && h[5] === 0 && h[6] === 0 && h[7] === 1) return true
  if ((h[0]! & 0xffc0) === 0xfe80) return true // link-local fe80::/10
  if ((h[0]! & 0xffc0) === 0xfec0) return true // deprecated site-local
  if ((h[0]! & 0xff00) === 0xff00) return true // multicast
  if (
    h[0] === 0xfd00 &&
    h[1] === 0x0ec2 &&
    h[2] === 0 &&
    h[3] === 0 &&
    h[4] === 0 &&
    h[5] === 0 &&
    h[6] === 0 &&
    h[7] === 0x0254
  ) {
    return true // AWS IPv6 metadata fd00:ec2::254
  }
  if (
    h[0] === 0xfd20 &&
    h[1] === 0x00ce &&
    h[2] === 0 &&
    h[3] === 0 &&
    h[4] === 0 &&
    h[5] === 0 &&
    h[6] === 0 &&
    h[7] === 0x0254
  ) {
    return true // GCP IPv6 metadata fd20:ce::254
  }

  const embedded = (hi: number, lo: number): boolean => {
    return blockedIPv4((hi >> 8) & 0xff, hi & 0xff, (lo >> 8) & 0xff, lo & 0xff)
  }
  // ::ffff:a.b.c.d (IPv4-mapped), ::a.b.c.d (IPv4-compatible), 64:ff9b::a.b.c.d (NAT64).
  if (h[0] === 0 && h[1] === 0 && h[2] === 0 && h[3] === 0 && h[4] === 0 && (h[5] === 0 || h[5] === 0xffff)) {
    return embedded(h[6]!, h[7]!)
  }
  // ::ffff:0:a.b.c.d (IPv4-translated, RFC 2765).
  if (h[0] === 0 && h[1] === 0 && h[2] === 0 && h[3] === 0 && h[4] === 0xffff && h[5] === 0) {
    return embedded(h[6]!, h[7]!)
  }
  // 64:ff9b::a.b.c.d (well-known NAT64 prefix).
  if (h[0] === 0x0064 && h[1] === 0xff9b && h[2] === 0 && h[3] === 0 && h[4] === 0 && h[5] === 0) {
    return embedded(h[6]!, h[7]!)
  }
  // 64:ff9b:1::/48 (local-use NAT64, RFC 8215) embeds IPv4 per RFC 6052
  // for /48: first 16 bits in hextet 3, then the u octet, then 16 bits in
  // the low byte of hextet 4 and high byte of hextet 5.
  if (h[0] === 0x0064 && h[1] === 0xff9b && h[2] === 0x0001) {
    return embedded(h[3]!, ((h[4]! & 0xff) << 8) | (h[5]! >> 8))
  }
  return false
}

function blockedHostname(hostname: string): boolean {
  const host = hostname.toLowerCase()
  if (host === 'localhost' || host.endsWith('.localhost')) return true
  if (host === 'localhost.localdomain' || host === 'ip6-localhost' || host === 'ip6-loopback') return true
  if (host === 'local' || host.endsWith('.local')) return true
  if (host === 'metadata.google.internal' || host === 'metadata.goog' || host === 'metadata' || host === 'instance-data') return true
  if (host.endsWith('.ec2.internal') && host.startsWith('instance-data')) return true
  return false
}

export function isBlockedParsedHost(hostname: string): boolean {
  if (hostname.startsWith('[') && hostname.endsWith(']')) {
    const groups = parseIPv6(hostname.slice(1, -1))
    return !groups || blockedIPv6(groups)
  }
  if (hostname.includes(':')) {
    const groups = parseIPv6(hostname)
    return !groups || blockedIPv6(groups)
  }
  const v4 = /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/.test(hostname) ? parseIPv4Canonical(hostname) : null
  if (v4) return blockedIPv4(v4[0], v4[1], v4[2], v4[3])
  // Any numeric-looking final label that is not canonical dotted IPv4 is a
  // shortened, integer, hex or zero-padded alias; block it rather than guess.
  const labels = hostname.split('.')
  if (isNumericIPv4Label(labels[labels.length - 1] ?? '')) return true
  return blockedHostname(hostname)
}

type AuthorityResult =
  | { readonly ok: true }
  | { readonly ok: false; readonly code: 'invalid_url' | 'unsupported_scheme' }

function validateAuthority(authority: string): AuthorityResult {
  const bad = (code: 'invalid_url' | 'unsupported_scheme' = 'invalid_url'): AuthorityResult => ({ ok: false, code })
  if (authority.length === 0) return bad()
  if (authority.includes('@') || authority.includes('%')) return bad()
  if (!/^[\x21-\x7e]+$/.test(authority)) return bad()

  let host: string
  let port: string | undefined

  if (authority.startsWith('[')) {
    const close = authority.indexOf(']')
    if (close < 0) return bad()
    const inner = authority.slice(1, close)
    if (!parseIPv6(inner)) return bad()
    const rest = authority.slice(close + 1)
    if (rest !== '') {
      if (!rest.startsWith(':')) return bad()
      port = rest.slice(1)
      if (!validPort(port)) return bad()
    }
    return { ok: true }
  }

  if (authority.includes('[') || authority.includes(']')) return bad()
  const colonCount = (authority.match(/:/g) ?? []).length
  if (colonCount > 1) return bad()
  if (colonCount === 1) {
    const idx = authority.indexOf(':')
    host = authority.slice(0, idx)
    port = authority.slice(idx + 1)
    if (!validPort(port)) return bad()
  } else {
    host = authority
  }
  if (host.length === 0) return bad()
  if (!/^[A-Za-z0-9.-]+$/.test(host)) return bad()
  if (host.startsWith('.') || host.endsWith('.') || host.includes('..')) return bad()

  const labels = host.split('.')
  const last = labels[labels.length - 1]!
  if (labels.some((label) => label.length === 0) || host.length > 253) return bad()
  if (isNumericIPv4Label(last)) {
    // Reject shortened, integer, hex and zero-padded IPv4 forms before URL parsing.
    if (!parseIPv4Canonical(host)) return bad()
  } else if (!isValidHostname(host)) {
    return bad()
  }
  return { ok: true }
}

function validateParsed(parsed: URL): UrlResult {
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return failure('unsupported_scheme')
  if (parsed.username !== '' || parsed.password !== '') return failure('invalid_url')
  if (parsed.hostname === '') return failure('invalid_url')
  if (parsed.hostname.endsWith('.')) return failure('invalid_url')
  if (parsed.port !== '' && !validPort(parsed.port)) return failure('invalid_url')
  if (!/^[\x21-\x7e]+$/.test(parsed.hostname)) return failure('invalid_url')
  if (isBlockedParsedHost(parsed.hostname)) return failure('blocked_destination')
  if (utf8Bytes(parsed.href) > MAX_URL_BYTES) return failure('invalid_url')
  return { ok: true, url: parsed, canonical: parsed.href }
}

function validateAbsolute(raw: string, base?: URL): UrlResult {
  if (raw.length === 0) return failure('invalid_url')
  if (utf8Bytes(raw) > MAX_URL_BYTES) return failure('invalid_url')
  if (FORBIDDEN_RAW.test(raw)) return failure('invalid_url')
  if (/\s/u.test(raw)) return failure('invalid_url')
  if (hasBadPercentEscape(raw)) return failure('invalid_url')

  const scheme = /^([A-Za-z][A-Za-z0-9+.-]*):/.exec(raw)
  let authority: string | null = null

  if (scheme) {
    const name = scheme[1]!.toLowerCase()
    if (name !== 'http' && name !== 'https') return failure('unsupported_scheme')
    const after = raw.slice(scheme[0].length)
    if (!after.startsWith('//')) return failure('invalid_url')
    authority = after.slice(2).split(/[/?#]/, 1)[0] ?? ''
  } else if (raw.startsWith('//')) {
    authority = raw.slice(2).split(/[/?#]/, 1)[0] ?? ''
  }

  if (authority !== null) {
    const checked = validateAuthority(authority)
    if (!checked.ok) return failure(checked.code)
  }

  let parsed: URL
  try {
    parsed = base ? new URL(raw, base) : new URL(raw)
  } catch {
    return failure('invalid_url')
  }
  const checked = validateParsed(parsed)
  if (!checked.ok) return checked

  // Reject parser disagreement by reparsing the canonical serialization.
  let again: URL
  try {
    again = new URL(checked.canonical)
  } catch {
    return failure('invalid_url')
  }
  if (again.href !== checked.canonical) return failure('invalid_url')
  if (again.protocol !== checked.url.protocol || again.hostname !== checked.url.hostname || again.port !== checked.url.port) {
    return failure('invalid_url')
  }
  return checked
}

/** Validates the configured document URL. It must be an absolute http(s) URL. */
export function validateDocumentUrl(input: string): UrlResult {
  if (typeof input !== 'string') return failure('invalid_url')
  return validateAbsolute(input)
}

/** Resolves a link/image/form target against the document URL and enforces same-origin. */
export function resolveSameOriginReference(raw: string, documentUrl: URL): UrlResult {
  if (typeof raw !== 'string') return failure('invalid_url')
  const target = validateAbsolute(raw, documentUrl)
  if (!target.ok) return target
  if (documentUrl.protocol === 'https:' && target.url.protocol === 'http:') return failure('downgrade')
  const targetOrigin = `${target.url.protocol}//${target.url.hostname}:${target.url.port || (target.url.protocol === 'https:' ? '443' : '80')}`
  const docOrigin = `${documentUrl.protocol}//${documentUrl.hostname}:${documentUrl.port || (documentUrl.protocol === 'https:' ? '443' : '80')}`
  if (targetOrigin !== docOrigin) return failure('cross_origin')
  if (target.url.hash !== '' || target.url.href.endsWith('#')) {
    const stripped = new URL(target.url.href)
    stripped.hash = ''
    if (utf8Bytes(stripped.href) > MAX_URL_BYTES) return failure('invalid_url')
    return { ok: true, url: stripped, canonical: stripped.href }
  }
  return target
}
