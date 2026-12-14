// Public surface of the bounded static view module (T2.3).

export { parseDocument } from './document.ts'
export { validateDocumentUrl, resolveSameOriginReference, parseIPv6, isBlockedParsedHost } from './url.ts'
export {
  MAX_DOCUMENT_BYTES,
  MAX_RECORDS,
  MAX_STRING_BYTES,
  MAX_SERIALIZED_BYTES,
  MAX_FORM_NAMES,
  MAX_FORM_NAME_BYTES,
  MAX_URL_BYTES,
  MAX_HEADER_PAIRS,
  MAX_HEADER_NAME_BYTES,
  MAX_HEADER_VALUE_BYTES,
  MAX_HEADER_TOTAL_BYTES,
} from './types.ts'
export type {
  ResponseMetadata,
  ViewRecord,
  PortalAction,
  ClosedView,
  ViewRejectCode,
  ParseResult,
} from './types.ts'
