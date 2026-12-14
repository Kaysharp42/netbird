// Response policy checks for static views. Any control the portal cannot honor
// is rejected rather than stripped or reinterpreted (docs/portal-protocol.md).

import {
  MAX_HEADER_NAME_BYTES,
  MAX_HEADER_PAIRS,
  MAX_HEADER_TOTAL_BYTES,
  MAX_HEADER_VALUE_BYTES,
} from './types.ts'
import type { ResponseMetadata, ViewRejectCode } from './types.ts'

export type DocumentKind = 'html' | 'plain'

export interface CheckedHeaders {
  readonly kind: DocumentKind
  readonly contentLength: number | null
}

export type HeaderResult =
  | { readonly ok: true; readonly headers: CheckedHeaders }
  | { readonly ok: false; readonly code: ViewRejectCode }

const HEADER_NAME_TOKEN = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/
const PRINTABLE_VALUE = /^[\x21-\x7e](?:[\x20-\x7e]*[\x21-\x7e])?$/

const POLICY_HEADERS = new Set([
  'content-security-policy',
  'content-security-policy-report-only',
  'x-content-security-policy',
  'x-webkit-csp',
  'x-frame-options',
  'cross-origin-opener-policy',
  'cross-origin-embedder-policy',
  'cross-origin-resource-policy',
  'origin-agent-cluster',
  'permissions-policy',
  'feature-policy',
  'x-permitted-cross-domain-policies',
  'require-sri-for',
  'content-integrity',
  'x-content-integrity',
  'integrity',
  'strict-transport-security',
  'alt-svc',
  'public-key-pins',
  'public-key-pins-report-only',
  'expect-ct',
  'clear-site-data',
  'refresh',
  'link',
  'nel',
  'report-to',
  'reporting-endpoints',
  'x-xss-protection',
  'x-dns-prefetch-control',
])

const CONTENT_TYPE = /^text\/(html|plain)(?:\s*;\s*charset\s*=\s*(?:"utf-8"|utf-8))$/i

function reject(code: ViewRejectCode): { readonly ok: false; readonly code: ViewRejectCode } {
  return { ok: false, code }
}

function validateHeaderPair(pair: unknown): { name: string; value: string } | null {
  if (!Array.isArray(pair) || pair.length !== 2) return null
  const name = pair[0]
  const value = pair[1]
  if (typeof name !== 'string' || typeof value !== 'string') return null
  if (name.length === 0 || name.length > MAX_HEADER_NAME_BYTES) return null
  if (!HEADER_NAME_TOKEN.test(name)) return null
  if (value.length > MAX_HEADER_VALUE_BYTES) return null
  if (value !== '' && !PRINTABLE_VALUE.test(value)) return null
  return { name: name.toLowerCase(), value }
}

export function checkResponseHeaders(metadata: ResponseMetadata): HeaderResult {
  if (typeof metadata !== 'object' || metadata === null) return reject('invalid_response')
  if (typeof metadata.status !== 'number' || !Number.isInteger(metadata.status)) return reject('invalid_response')
  if (metadata.status !== 200) return reject('unsupported_status')
  if (!Array.isArray(metadata.headers)) return reject('invalid_response')
  if (metadata.headers.length > MAX_HEADER_PAIRS) return reject('invalid_header')

  const fields = new Map<string, string[]>()
  let total = 0
  for (const raw of metadata.headers) {
    const pair = validateHeaderPair(raw)
    if (!pair) return reject('invalid_header')
    total += pair.name.length + 2 + pair.value.length + 2
    if (total > MAX_HEADER_TOTAL_BYTES) return reject('invalid_header')
    const existing = fields.get(pair.name)
    if (existing) existing.push(pair.value)
    else fields.set(pair.name, [pair.value])
  }

  for (const name of fields.keys()) {
    if (POLICY_HEADERS.has(name)) return reject('policy_header')
  }
  const referrer = fields.get('referrer-policy')
  if (referrer) {
    if (referrer.length !== 1 || referrer[0]!.toLowerCase() !== 'no-referrer') return reject('policy_header')
  }

  const contentType = fields.get('content-type')
  if (!contentType || contentType.length !== 1) return reject('unsupported_content_type')
  const contentTypeMatch = CONTENT_TYPE.exec(contentType[0]!)
  if (!contentTypeMatch) return reject('unsupported_content_type')
  const kind: DocumentKind = contentTypeMatch[1]!.toLowerCase() === 'html' ? 'html' : 'plain'

  const nosniff = fields.get('x-content-type-options')
  if (!nosniff) return reject('missing_nosniff')
  if (nosniff.length !== 1 || nosniff[0]!.toLowerCase() !== 'nosniff') return reject('invalid_nosniff')

  const disposition = fields.get('content-disposition')
  if (disposition) {
    if (disposition.length !== 1) return reject('unsupported_disposition')
    const value = disposition[0]!.toLowerCase()
    if (value.startsWith('attachment')) return reject('attachment_disposition')
    if (value !== 'inline') return reject('unsupported_disposition')
  }

  const encoding = fields.get('content-encoding')
  if (encoding) {
    if (encoding.length !== 1 || encoding[0]!.toLowerCase() !== 'identity') return reject('unsupported_encoding')
  }
  if (fields.has('transfer-encoding')) return reject('unsupported_encoding')

  let contentLength: number | null = null
  const lengthField = fields.get('content-length')
  if (lengthField) {
    if (lengthField.length !== 1) return reject('invalid_header')
    const rawLength = lengthField[0]!
    if (!/^(?:0|[1-9][0-9]{0,9})$/.test(rawLength)) return reject('invalid_header')
    contentLength = Number(rawLength)
    if (!Number.isSafeInteger(contentLength)) return reject('invalid_header')
  }

  return { ok: true, headers: { kind, contentLength } }
}
