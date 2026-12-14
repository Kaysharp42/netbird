// parseDocument: response policy checks, strict UTF-8 decoding, bounded HTML
// parsing or plain-text chunking, closed view validation and serialization.

import { checkResponseHeaders } from './headers.ts'
import { parseHtml, splitUtf8 } from './html.ts'
import {
  MAX_DOCUMENT_BYTES,
  MAX_FORM_NAME_BYTES,
  MAX_FORM_NAMES,
  MAX_RECORDS,
  MAX_SERIALIZED_BYTES,
  MAX_STRING_BYTES,
  reject,
  utf8Bytes,
} from './types.ts'
import type { ParseResult, PortalAction, ResponseMetadata, ViewRecord, ViewRejectCode } from './types.ts'
import { validateDocumentUrl } from './url.ts'

function hasLoneSurrogate(text: string): boolean {
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i)
    if (c >= 0xd800 && c <= 0xdbff) {
      const next = text.charCodeAt(i + 1)
      if (!(next >= 0xdc00 && next <= 0xdfff)) return true
      i++
    } else if (c >= 0xdc00 && c <= 0xdfff) {
      return true
    }
  }
  return false
}

function boundedUtf8Length(text: string, maxBytes: number): number | null {
  let bytes = 0
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i)
    if (c < 0x80) bytes += 1
    else if (c < 0x800) bytes += 2
    else if (c >= 0xd800 && c <= 0xdbff) {
      const next = text.charCodeAt(i + 1)
      if (!(next >= 0xdc00 && next <= 0xdfff)) return null
      bytes += 4
      i++
    } else if (c >= 0xdc00 && c <= 0xdfff) return null
    else bytes += 3
    if (bytes > maxBytes) return null
  }
  return bytes
}

function decodeBody(body: unknown): { ok: true; text: string; bytes: number } | { ok: false; code: ViewRejectCode } {
  if (typeof body === 'string') {
    if (body.length > MAX_DOCUMENT_BYTES) return { ok: false, code: 'too_large' }
    if (hasLoneSurrogate(body)) return { ok: false, code: 'invalid_utf8' }
    const length = boundedUtf8Length(body, MAX_DOCUMENT_BYTES)
    if (length === null) return { ok: false, code: 'too_large' }
    const encoded = new TextEncoder().encode(body)
    const text = body.startsWith('\ufeff') ? body.slice(1) : body
    return { ok: true, text, bytes: encoded.length }
  }
  if (!(body instanceof Uint8Array)) return { ok: false, code: 'invalid_response' }
  if (body.length > MAX_DOCUMENT_BYTES) return { ok: false, code: 'too_large' }
  let text: string
  try {
    text = new TextDecoder('utf-8', { fatal: true }).decode(body)
  } catch {
    return { ok: false, code: 'invalid_utf8' }
  }
  return { ok: true, text, bytes: body.length }
}

function verifyView(records: readonly ViewRecord[], actions: ReadonlyMap<number, PortalAction>): ViewRejectCode | null {
  if (records.length > MAX_RECORDS) return 'too_many_records'
  const seen = new Set<number>()
  for (const record of records) {
    if (record.kind === 'text') {
      if (utf8Bytes(record.text) > MAX_STRING_BYTES) return 'string_too_long'
      continue
    }
    if (record.kind === 'link') {
      if (utf8Bytes(record.text) > MAX_STRING_BYTES) return 'string_too_long'
    } else if (record.kind === 'image') {
      if (utf8Bytes(record.alt) > MAX_STRING_BYTES) return 'string_too_long'
    } else if (record.kind === 'form') {
      if (record.names.length > MAX_FORM_NAMES) return 'too_many_form_names'
      const names = new Set<string>()
      for (const name of record.names) {
        if (name.length === 0 || name.length > MAX_FORM_NAME_BYTES || !/^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/.test(name)) {
          return 'invalid_form_name'
        }
        if (names.has(name)) return 'duplicate_form_name'
        names.add(name)
      }
    } else {
      return 'invalid_response'
    }
    const key = record.key
    if (!Number.isInteger(key) || key <= 0 || key > 0xffffffff) return 'serialization_limit'
    if (seen.has(key)) return 'serialization_limit'
    const action = actions.get(key)
    if (!action || action.kind !== record.kind) return 'serialization_limit'
    seen.add(key)
  }
  if (seen.size !== actions.size) return 'serialization_limit'
  return null
}

function buildView(records: readonly ViewRecord[], actions: ReadonlyMap<number, PortalAction>): ParseResult {
  const invalid = verifyView(records, actions)
  if (invalid) return reject(invalid)
  const serialized = JSON.stringify(records)
  if (utf8Bytes(serialized) > MAX_SERIALIZED_BYTES) return reject('serialization_limit')
  return { ok: true, view: { records, serialized }, actions }
}

/**
 * Parses response metadata and a UTF-8 document body into a closed static view.
 * Never fetches resources, builds a live DOM, or rewrites markup.
 */
export function parseDocument(
  metadata: ResponseMetadata,
  body: Uint8Array | string,
  documentUrl: string,
): ParseResult {
  const headers = checkResponseHeaders(metadata)
  if (!headers.ok) return reject(headers.code)

  const document = validateDocumentUrl(documentUrl)
  if (!document.ok) return reject('invalid_document_url')

  const decoded = decodeBody(body)
  if (!decoded.ok) return reject(decoded.code)

  if (headers.headers.contentLength !== null && headers.headers.contentLength !== decoded.bytes) {
    return reject('content_length_mismatch')
  }

  if (headers.headers.kind === 'plain') {
    const records: ViewRecord[] = splitUtf8(decoded.text, MAX_STRING_BYTES).map((text) => ({ kind: 'text', text }))
    return buildView(records, new Map())
  }

  if (decoded.text.includes('\u0000')) return reject('malformed_markup')
  const parsed = parseHtml(decoded.text, document.url)
  if ('error' in parsed) return reject(parsed.error)
  return buildView(parsed.records, parsed.actions)
}
