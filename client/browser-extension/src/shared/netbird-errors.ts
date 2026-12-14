// Error normalization and timeouts for calls into the Go WASM client. Go
// rejects with plain strings, and a call can also hang forever, so every call
// goes through withTimeout and every failure through normalizeError.

export type NetBirdErrorCode =
  | 'wasm_load'
  | 'create_failed'
  | 'start_failed'
  | 'stop_failed'
  | 'status_failed'
  | 'request_failed'
  | 'invalid_argument'
  | 'not_started'
  | 'already_started'
  | 'timeout'
  | 'unknown'

export interface NetBirdError {
  code: NetBirdErrorCode
  message: string
}

const MAX_MESSAGE_LENGTH = 500
// Shorter strings would mangle unrelated text when redacted.
const MIN_SECRET_LENGTH = 4

export class TimeoutError extends Error {
  constructor(label: string, ms: number) {
    super(`${label} timed out after ${ms} ms`)
    this.name = 'TimeoutError'
  }
}

/** Rejects with TimeoutError if `promise` has not settled after `ms`. The call itself cannot be cancelled. */
export function withTimeout<T>(promise: PromiseLike<T>, ms: number, label: string): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new TimeoutError(label, ms)), ms)
  })
  return Promise.race([promise, timeout]).finally(() => clearTimeout(timer))
}

function messageOf(e: unknown): string {
  if (typeof e === 'string') return e
  if (e instanceof Error) return e.message
  if (typeof e === 'object' && e !== null && 'message' in e && typeof e.message === 'string') return e.message
  return 'unknown error'
}

function redact(message: string, secrets: readonly string[]): string {
  let out = message
  for (const secret of secrets) {
    if (secret.length >= MIN_SECRET_LENGTH) out = out.split(secret).join('[redacted]')
  }
  return out
}

function classify(message: string): NetBirdErrorCode | undefined {
  if (/client not started/i.test(message)) return 'not_started'
  if (/client already started/i.test(message)) return 'already_started'
  if (/deadline exceeded|Client\.Timeout|timed out/i.test(message)) return 'timeout'
  if (/^(error: )?(URL is required|request parameter must be an object)/.test(message)) return 'invalid_argument'
  return undefined
}

/**
 * Turns anything thrown or rejected into a NetBirdError. `fallback` names the
 * operation that failed. Any secret passed in `secrets` is removed from the
 * message, which is also truncated.
 */
export function normalizeError(e: unknown, fallback: NetBirdErrorCode, secrets: readonly string[] = []): NetBirdError {
  const raw = redact(messageOf(e), secrets)
  const message = raw.length > MAX_MESSAGE_LENGTH ? `${raw.slice(0, MAX_MESSAGE_LENGTH)}...` : raw
  if (e instanceof TimeoutError) return { code: 'timeout', message }
  return { code: classify(message) ?? fallback, message }
}
