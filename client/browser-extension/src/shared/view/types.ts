// Closed static view contract from docs/portal-protocol.md (T2.3).
// View records never contain URLs; action targets live in a separate portal map
// indexed by the same unique positive uint32 keys.

export const MAX_DOCUMENT_BYTES = 2 * 1024 * 1024
export const MAX_RECORDS = 2048
export const MAX_STRING_BYTES = 8192
export const MAX_SERIALIZED_BYTES = 2 * 1024 * 1024
export const MAX_FORM_NAMES = 32
export const MAX_FORM_NAME_BYTES = 64
export const MAX_URL_BYTES = 8192
export const MAX_HEADER_PAIRS = 100
export const MAX_HEADER_NAME_BYTES = 128
export const MAX_HEADER_VALUE_BYTES = 8192
export const MAX_HEADER_TOTAL_BYTES = 32 * 1024

export interface ResponseMetadata {
  readonly status: number
  readonly headers: readonly (readonly [string, string])[]
}

export type ViewRecord =
  | { readonly kind: 'text'; readonly text: string }
  | { readonly kind: 'link'; readonly text: string; readonly key: number }
  | { readonly kind: 'image'; readonly alt: string; readonly key: number }
  | { readonly kind: 'form'; readonly key: number; readonly names: readonly string[] }

export type PortalAction =
  | { readonly kind: 'link'; readonly method: 'GET'; readonly url: string }
  | { readonly kind: 'image'; readonly url: string }
  | { readonly kind: 'form'; readonly method: 'GET' | 'POST'; readonly url: string }

export interface ClosedView {
  readonly records: readonly ViewRecord[]
  /** UTF-8 JSON array of records, at most MAX_SERIALIZED_BYTES bytes. */
  readonly serialized: string
}

export type ViewRejectCode =
  | 'invalid_response'
  | 'unsupported_status'
  | 'invalid_header'
  | 'unsupported_content_type'
  | 'missing_nosniff'
  | 'invalid_nosniff'
  | 'attachment_disposition'
  | 'unsupported_disposition'
  | 'unsupported_encoding'
  | 'policy_header'
  | 'content_length_mismatch'
  | 'invalid_document_url'
  | 'too_large'
  | 'invalid_utf8'
  | 'malformed_markup'
  | 'malformed_entity'
  | 'active_content'
  | 'policy_control'
  | 'unsupported_markup'
  | 'unsupported_attribute'
  | 'unsafe_attribute'
  | 'unsupported_form_input'
  | 'unsupported_form_method'
  | 'invalid_form_name'
  | 'duplicate_form_name'
  | 'too_many_form_names'
  | 'invalid_url'
  | 'unsupported_scheme'
  | 'blocked_destination'
  | 'cross_origin'
  | 'downgrade'
  | 'too_many_records'
  | 'string_too_long'
  | 'serialization_limit'

export type ParseResult =
  | {
      readonly ok: true
      readonly view: ClosedView
      /** Validated portal action metadata keyed by the record key. */
      readonly actions: ReadonlyMap<number, PortalAction>
    }
  | { readonly ok: false; readonly code: ViewRejectCode }

export function reject(code: ViewRejectCode): { readonly ok: false; readonly code: ViewRejectCode } {
  return { ok: false, code }
}

export function utf8Bytes(text: string): number {
  return new TextEncoder().encode(text).length
}
