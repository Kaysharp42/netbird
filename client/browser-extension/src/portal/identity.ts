import type { NetBirdIdentity } from '../shared/netbird-types.ts'
import { IDENTITY_KEYS, StorageKey } from '../shared/storage.ts'

/** Which JWT the owner subject was read from. Subjects of an access token and an ID token are not comparable. */
export type TokenKind = 'access' | 'id'

/**
 * The one record under `peerIdentity` (TM-20): the peer keys, bound to the
 * management server and to the user who enrolled them. Bearer credential:
 * never log or display it.
 */
export interface StoredIdentity {
  v: 1
  managementURL: string
  /** `sub` claim of the token that enrolled the peer. Binding only, never authorization. */
  subject: string
  kind: TokenKind
  /** Display only. */
  email?: string
  /** IdP/control endpoints last learned from getSSOFlow; seeded on reconnect. Not secret. */
  protectedEndpoints?: string[]
  identity: NetBirdIdentity
}

export type ParsedIdentity = { ok: true; value: StoredIdentity } | { ok: false; reason: 'absent' | 'corrupt' }

/** The part of chrome.storage.local this module needs, so tests can supply a fake. */
export interface KeyValueStore {
  get(key: string): Promise<unknown>
  set(key: string, value: unknown): Promise<void>
  remove(keys: readonly string[]): Promise<void>
}

export const chromeLocalStore: KeyValueStore = {
  get: async (key) => (await chrome.storage.local.get(key))[key],
  set: (key, value) => chrome.storage.local.set({ [key]: value }),
  remove: (keys) => chrome.storage.local.remove([...keys]),
}

const MAX_TEXT = 2048
export const MAX_PROTECTED_ENDPOINTS = 16
const MAX_PEM = 16 * 1024
// 32 bytes, standard base64 with padding: the WireGuard key and the Ed25519 seed.
const KEY_32_BYTES = /^[A-Za-z0-9+/]{43}=$/
const PEM = /^-----BEGIN [A-Z ]+-----[\s\S]*-----END [A-Z ]+-----\s*$/

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v)
}

function boundedText(v: unknown): string | undefined {
  return typeof v === 'string' && v !== '' && v.length <= MAX_TEXT ? v : undefined
}

function parseProtectedEndpoints(v: unknown): string[] | undefined {
  if (!Array.isArray(v) || v.length > MAX_PROTECTED_ENDPOINTS) return undefined
  const endpoints: string[] = []
  for (const item of v) {
    if (typeof item !== 'string' || item.length === 0 || item.length > MAX_TEXT) return undefined
    if (/[^\x21-\x7e]/.test(item)) return undefined
    endpoints.push(item)
  }
  return endpoints
}

/** Shape check only; Go's Identity.Validate parses the keys themselves. Returns a fresh object. */
export function parseIdentity(v: unknown): NetBirdIdentity | undefined {
  if (!isRecord(v) || v.version !== 1) return undefined
  const { wireguardKey, authKey, sshKey } = v
  if (typeof wireguardKey !== 'string' || !KEY_32_BYTES.test(wireguardKey)) return undefined
  if (typeof authKey !== 'string' || !KEY_32_BYTES.test(authKey)) return undefined
  if (typeof sshKey !== 'string' || sshKey.length > MAX_PEM || !PEM.test(sshKey)) return undefined
  return { version: 1, wireguardKey, authKey, sshKey }
}

/** Validates a stored value. Anything that is not exactly a version 1 record is corrupt (TM-50). */
export function parseStoredIdentity(raw: unknown): ParsedIdentity {
  if (raw === undefined) return { ok: false, reason: 'absent' }
  if (!isRecord(raw) || raw.v !== 1) return { ok: false, reason: 'corrupt' }
  const managementURL = boundedText(raw.managementURL)
  const subject = boundedText(raw.subject)
  const identity = parseIdentity(raw.identity)
  if (managementURL === undefined || subject === undefined || identity === undefined) return { ok: false, reason: 'corrupt' }
  if (raw.kind !== 'access' && raw.kind !== 'id') return { ok: false, reason: 'corrupt' }
  const value: StoredIdentity = { v: 1, managementURL, subject, kind: raw.kind, identity }
  if (raw.email !== undefined) {
    const email = boundedText(raw.email)
    if (email === undefined) return { ok: false, reason: 'corrupt' }
    value.email = email
  }
  if (raw.protectedEndpoints !== undefined) {
    const endpoints = parseProtectedEndpoints(raw.protectedEndpoints)
    if (endpoints === undefined) return { ok: false, reason: 'corrupt' }
    if (endpoints.length > 0) value.protectedEndpoints = endpoints
  }
  return { ok: true, value }
}

export type WipeReason = 'corrupt' | 'url-changed' | 'owner-changed' | 'token-kind-changed'

export type IdentityDecision =
  | { action: 'reuse'; record: StoredIdentity }
  | { action: 'generate'; reason: 'none' | WipeReason }

export interface SignInContext {
  managementURL: string
  kind: TokenKind
  subject: string
}

/**
 * TM-37: whether the stored identity may be used for this sign-in. Anything
 * that cannot be proven to belong to this user on this server is replaced,
 * including a different token kind (the subjects cannot be compared).
 */
export function decideIdentity(raw: unknown, ctx: SignInContext): IdentityDecision {
  const parsed = parseStoredIdentity(raw)
  if (!parsed.ok) return { action: 'generate', reason: parsed.reason === 'absent' ? 'none' : 'corrupt' }
  const record = parsed.value
  if (record.managementURL !== ctx.managementURL) return { action: 'generate', reason: 'url-changed' }
  if (record.kind !== ctx.kind) return { action: 'generate', reason: 'token-kind-changed' }
  if (record.subject !== ctx.subject) return { action: 'generate', reason: 'owner-changed' }
  return { action: 'reuse', record }
}

const NEW_DEVICE = 'A new device will be registered for this sign-in.'

const WIPE_NOTICES: Record<WipeReason, string> = {
  corrupt: `The saved device identity was unreadable and has been replaced. ${NEW_DEVICE}`,
  'url-changed': `The saved device identity belonged to a different server and has been replaced. ${NEW_DEVICE}`,
  'owner-changed': `The saved device identity belonged to a different user and has been replaced. ${NEW_DEVICE}`,
  'token-kind-changed': `The server's sign-in settings changed, so the saved device identity could not be matched to you and has been replaced. ${NEW_DEVICE}`,
}

export interface Availability {
  canReconnect: boolean
  email?: string
  notice?: string
}

/** What the saved record means for the portal before any sign-in: can it reconnect, or will sign-in replace it. */
export function assessStored(raw: unknown, managementURL: string): Availability {
  const parsed = parseStoredIdentity(raw)
  if (!parsed.ok) {
    return parsed.reason === 'absent'
      ? { canReconnect: false }
      : { canReconnect: false, notice: 'The saved device identity is unreadable. Signing in replaces it with a new device.' }
  }
  if (parsed.value.managementURL !== managementURL) {
    return { canReconnect: false, notice: 'The saved device identity belongs to a different server. Signing in replaces it with a new device.' }
  }
  return parsed.value.email === undefined ? { canReconnect: true } : { canReconnect: true, email: parsed.value.email }
}

export async function loadStoredIdentity(store: KeyValueStore): Promise<ParsedIdentity> {
  return parseStoredIdentity(await store.get(StorageKey.peerIdentity))
}

/** One helper owns the key list (TM-23): the identity and anything bound to it, such as T1.9's tokens. */
export function wipeIdentity(store: KeyValueStore): Promise<void> {
  return store.remove(IDENTITY_KEYS)
}

export interface ResolvedIdentity {
  identity: NetBirdIdentity
  /** Set when a stored identity was thrown away: tell the user. */
  notice?: string
}

/**
 * Returns the identity to start with for an interactive sign-in. A mismatch
 * wipes the old record before anything else, then a fresh identity is
 * generated, validated for shape and persisted, so a failed start still leaves
 * the registered key on disk for the next attempt.
 */
export async function resolveIdentity(
  store: KeyValueStore,
  generate: () => Promise<unknown>,
  ctx: SignInContext & { email?: string; protectedEndpoints?: string[] },
): Promise<ResolvedIdentity> {
  const decision = decideIdentity(await store.get(StorageKey.peerIdentity), ctx)
  if (decision.action === 'reuse') {
    const { record } = decision
    let changed = false
    const next = { ...record }
    if (ctx.email !== undefined && ctx.email !== record.email) {
      next.email = ctx.email
      changed = true
    }
    if (ctx.protectedEndpoints?.length && !sameEndpoints(ctx.protectedEndpoints, record.protectedEndpoints)) {
      next.protectedEndpoints = [...ctx.protectedEndpoints]
      changed = true
    }
    if (changed) await store.set(StorageKey.peerIdentity, next)
    return { identity: record.identity }
  }

  await wipeIdentity(store)
  const identity = parseIdentity(await generate())
  if (identity === undefined) throw new Error('The NetBird runtime returned an unusable device identity')
  const record: StoredIdentity = { v: 1, managementURL: ctx.managementURL, subject: ctx.subject, kind: ctx.kind, identity }
  if (ctx.email !== undefined && ctx.email.length <= MAX_TEXT) record.email = ctx.email
  if (ctx.protectedEndpoints?.length) record.protectedEndpoints = [...ctx.protectedEndpoints]
  await store.set(StorageKey.peerIdentity, record)
  return decision.reason === 'none' ? { identity } : { identity, notice: WIPE_NOTICES[decision.reason] }
}

function sameEndpoints(a: string[], b: string[] | undefined): boolean {
  return b !== undefined && a.length === b.length && a.every((value, i) => value === b[i])
}
