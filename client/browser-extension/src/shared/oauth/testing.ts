// Test-only helpers for the oauth modules. Not imported by any entry point.

/** Builds an unsigned JWT-shaped string with the given payload. */
export function makeJwt(claims: Record<string, unknown>): string {
  const b64 = (s: string) => Buffer.from(s).toString('base64url')
  return `${b64('{"alg":"RS256"}')}.${b64(JSON.stringify(claims))}.c2ln`
}
