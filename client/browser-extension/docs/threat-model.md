# Threat model and privilege boundaries (T0.7)

Status: review of M0 at `2cd31c1a4` plus the Go identity change `c1e796983`. The SSO
exports landed in `0127417de` while this was written; they are covered only where
they change a control (TM-30 to TM-34), full review is T1.5. Cite controls as
`TM-n`. No code was changed for this note.

## 1. Assets

| Asset | Where it lives | Impact if lost |
| --- | --- | --- |
| Peer identity (WireGuard key, Ed25519 auth seed, SSH key) | WASM memory, later `chrome.storage.local` | Bearer credential: logs in as the peer until the session expires, no JWT needed (identity-design §5). Rotation means a new peer. |
| SSO JWT (access or ID token) | Memory during sign-in and `extendAuthSession` | Enrolls or re-authenticates a peer as the user until `exp`. |
| OIDC refresh token | `chrome.storage.*` (T3.2) | Mints new JWTs for weeks; worst secret we hold. |
| OAuth `state`, PKCE verifier, device code | `chrome.storage.session` / memory | Login CSRF or code injection during one sign-in. |
| Setup key (M0 dev path) | Typed into portal, memory only | Enrolls arbitrary peers in the account. |
| Management URL, device name | `chrome.storage.local` | Not secret. Integrity matters: a swapped URL sends identity and JWT to another server. |
| Tunneled content, site cookies, form data | Portal memory, renderer DOM, cookie jar (M2) | Internal data; session cookies for internal apps. |
| Network map (peer IPs, FQDNs, routes) | `status()`, `getSyncResponse()` | Internal topology. AGENTS.md: keep out of logs above debug. |

## 2. Trust boundaries

1. **Privileged extension pages** (portal, options, popup) on `chrome-extension://<id>`.
   Full `chrome.*`, storage, granted host permissions. Run only our bundled code.
2. **Go WASM inside the portal.** Same privilege as the portal; trusted code, but
   fed by management (network map, provider config) and by portal JS.
3. **Service worker.** Privileged, short-lived, holds no state (keep it that way).
4. **Sandboxed renderer (M2).** Manifest sandbox page in an iframe without
   `allow-same-origin`: opaque origin (`event.origin === "null"`), no `chrome.*`,
   runs **untrusted site HTML/JS**. Everything it sends is attacker-controlled.
5. **Management server.** Trusted for peer config and SSO provider config, but
   reached over a network; its answers are still parsed defensively.
6. **IdP** (Entra or embedded). Trusted to authenticate; its redirects and token
   responses are network input.
7. **Internal sites through the tunnel.** Untrusted content; may be compromised or
   simply hostile to other internal apps.
8. **Other extensions and web pages.** Untrusted. Today they cannot frame our
   pages (no `web_accessible_resources`) and we register no external listeners.
9. **Local disk / profile directory.** `chrome.storage.local` is unencrypted
   LevelDB under the user profile. Anyone running as the user, a backup, or a
   copied profile reads it. Out of reach for extension-only defenses.
10. **Build and supply chain.** npm devDeps, Go toolchain (`wasm_exec.js`), store
    publishing account.

## 3. Threats and controls

L = likelihood, I = impact (H/M/L). "Control" names the TM item from section 4.

| # | Boundary | Threat | L | I | Control |
| --- | --- | --- | --- | --- | --- |
| T1 | Renderer → portal | Site JS forges or fuzzes messages (bad types, huge payloads, unknown types) to crash or steer the portal. | H | M | TM-1..4 |
| T2 | Renderer → portal | Site JS navigates its own frame to an attacker page (or a form posts out), which then receives responses the portal posts with `targetOrigin "*"`. | M | H | TM-5, TM-6, TM-12 |
| T3 | Renderer escape | Site code ends up in a privileged context: `srcdoc`/`blob:` frame in the portal, `allow-same-origin`, `allow-popups-to-escape-sandbox`, eval of renderer data in the portal. | L | H | TM-7..10 |
| T4 | Confused deputy | Site A's JS asks the portal to fetch site B; the portal attaches B's cookies and returns B's body. Browser CORS and SameSite do not apply because the portal is the network stack. | H | H | TM-13, TM-14 |
| T5 | Confused deputy | Requests to loopback, link-local (cloud metadata via an exit node), or the WASM's own services; header smuggling (`Host`, `Cookie`, `Proxy-*`). | M | M | TM-15, TM-16 |
| T6 | Exfiltration | Renderer loads public URLs directly (`img`, CSS, popup), leaking internal URLs, Referer, or data to the internet. | M | M | TM-11, TM-12 |
| T7 | Response handling | `Set-Cookie`, auth headers, or tunneled HTML reach the renderer or a privileged DOM unsanitized (`innerHTML`). | M | H | TM-17, TM-18 |
| T8 | Storage at rest | Profile copy or same-user malware reads identity and refresh token. | M | H | TM-20..24, section 6 |
| T9 | Logs | Keys, JWTs, setup keys, cookies, site bodies end up in console, errors shown in UI, or crash dumps. | M | H | TM-25..28 |
| T10 | OAuth | Login CSRF / code injection (state), code interception (PKCE), open redirect URI, secret-bearing config, wrong-audience token, insecure endpoints from management. | M | H | TM-30..36 |
| T11 | Account switch | User B signs in on a profile whose identity belongs to user A: identity-only login succeeds first, so the JWT is ignored and B uses A's peer (identity-design §4). | M | H | TM-37 |
| T12 | Management switch | Identity or JWT sent to a new or mistyped management server; plain `http` management in a release build. | M | H | TM-38, TM-39, TM-29 |
| T13 | Multiple portals | Two WASM instances drive one peer and fight over its sync stream; reset in options while the portal still runs the old peer. | M | M | TM-40, TM-41 |
| T14 | Permissions | Over-broad grants persist after reset; dev `http://*/*` shipped; other extensions message us. | L | M | TM-42..45 |
| T15 | Supply chain | Compromised npm devDep or esbuild binary injects code; `wasm_exec.js` mismatched or swapped; no remote code allowed by MV3 but build is the soft spot. | L | H | TM-46..48 |
| T16 | Update / ID | Extension ID changes (unpacked without `key`, store republish): storage orphaned, redirect URI breaks; a stolen store account ships a malicious update. | M | H | TM-49, TM-50 |

### Decisions taken here

- **Destination policy (T4/T5).** The portal does *not* try to restrict requests to
  "NetBird-routed" hosts: it cannot resolve names in JS, and the Go netstack only
  dials through the tunnel anyway, so NetBird ACLs and routes are the real
  boundary. It does enforce: http(s) only, no userinfo, no loopback /
  unspecified / link-local / multicast IP literals, and never a fallback to the
  browser's own `fetch` when the tunnel fails. Origin isolation between internal
  sites is enforced by the portal (TM-13/14), because that is what CORS would
  have done.
- **Go error logs naming the management host** (`shared/management/client/grpc.go:169`,
  `client/internal/auth/auth.go:72`, error level). Accepted for the extension: the
  host is user-entered, not secret, and the output only reaches the local devtools
  console with no log shipping. Do not patch shared Go code for this in the fork;
  if the Go changes go upstream, raise it separately as an AGENTS.md cleanup.
- **Renderer network**: none. All renderer traffic goes through the portal
  (TM-11). Public CDNs used by internal apps load through the tunnel or fail.

## 4. Checklist

R = required, F = forbidden. Owner tasks must meet every item that applies.

Renderer and messaging (T2.1, T2.4, T2.6)
- **TM-1 R** Every message from the renderer is run through a schema parser that returns a fresh object; only that object is used. Size limits on every string, array, and body chunk.
- **TM-2 R** Accept a renderer message only if `event.source === iframe.contentWindow` of the current renderer instance *and* `event.origin === "null"`. Origin alone is never enough.
- **TM-3 R** Unknown `type`, unknown `v`, or failed parse: drop and count it. Never a default branch that acts. Never fail open.
- **TM-4 R** Request IDs are portal-scoped; a renderer cannot cancel or read another document's request.
- **TM-5 R** After a one-time handshake (portal-generated nonce), traffic uses a transferred `MessageChannel` port, never `postMessage(data, "*")` with response data.
- **TM-6 R** Any `load` of the renderer iframe after the first is a navigation: close the port, abort its requests, rebuild the renderer.
- **TM-7 F** `allow-same-origin`, `allow-top-navigation*`, `allow-popups-to-escape-sandbox` on the renderer iframe or in the manifest sandbox CSP.
- **TM-8 F** Rendering site HTML in an extension page, `srcdoc`, or a `blob:`/`data:` frame created by the portal. Site HTML only ever lives inside `renderer.html`.
- **TM-9 F** `eval`, `new Function`, `setTimeout(string)`, or `import()` of anything derived from renderer or site data in privileged pages.
- **TM-10 F** Any `chrome.*`, `runtime.onMessage`, or storage access reachable from the renderer; no `web_accessible_resources` for extension pages.
- **TM-11 R** Sandbox CSP keeps `connect-src 'none'` and adds `default-src 'self' blob: data:`, `form-action 'none'`, `base-uri 'none'`, `frame-src blob: data:` (or `'none'`). Any loosening goes through a T2.9 review.
- **TM-12 R** Drop `allow-popups` unless a fixture needs it; route `window.open` and `target=_blank` through the portal instead.

Request layer (T2.1, T2.2, T2.5)
- **TM-13 R** Each renderer document has a virtual origin (scheme/host/port of its tunneled URL). Cross-origin fetch/XHR from it are sent without cookies or stored auth headers, and the body is returned only if the response passes a CORS check against that virtual origin.
- **TM-14 R** Cookie jar is per host with Domain/Path/Secure/HttpOnly/SameSite/expiry honored, lives only in the portal, and is cleared on sign-out and reset. `document.cookie` in the renderer sees non-HttpOnly cookies of its own origin only.
- **TM-15 R** Destination check per "Destination policy" above, in the portal *and* in the Go streaming API (defense in depth).
- **TM-16 R** Renderer cannot set `Host`, `Cookie`, `Origin`, `Referer`, `Connection`, `Content-Length`, `Transfer-Encoding`, `Proxy-*`, `Sec-*`; the portal sets `Origin`/`Referer` from the virtual origin.
- **TM-17 F** Forwarding `Set-Cookie`, `Set-Cookie2`, `Authorization`, or `Proxy-Authenticate` response/request headers to the renderer.
- **TM-18 F** `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, or `href`/`src` with unchecked schemes in privileged pages for any remote, Go, or storage data. `textContent` and `createElement` only (as `portal/main.ts:14` already does).
- **TM-19 R** Hard caps and timeouts on every Go call and stream (existing `withTimeout` pattern); abort on navigation and tab close.

Storage (T1.8, T1.9, T3.2)
- **TM-20 R** Identity and refresh token stored as one record bound to `{managementURL, ownerSub}`; mismatch on load means reset, not reuse.
- **TM-21 F** Any secret in `chrome.storage.sync`, `localStorage`, IndexedDB outside T3.2's design, URLs, or `chrome.storage.session` with access level raised above `TRUSTED_CONTEXTS`.
- **TM-22 F** Persisting JWTs/access tokens, setup keys, PKCE verifiers beyond one sign-in, or cookie jars (M2 jar is memory-only).
- **TM-23 R** Reset and sign-out wipe every secret key (local and session), stop the client, and revoke non-management host permissions; one helper owns the key list.
- **TM-24 R** Corrupt or partial stored identity is an error that offers "reset device"; never regenerate silently.

Logging and errors (all tasks)
- **TM-25 F** Keys, seeds, PEM, JWTs, refresh tokens, setup keys, cookies, `code`/`state`/verifier, or response bodies in `console.*`, Go logs at any level, thrown messages, or UI error text.
- **TM-26 R** Errors carrying user input pass through `normalizeError(..., secrets)` or an equivalent redaction; Go errors name the field, never the value.
- **TM-27 R** Hostnames and peer IPs only at debug in our own logging; production builds default Go `logLevel` to `warn` or higher.
- **TM-28 F** `statusDetail`, `statusSummary`, `getSyncResponse`, `startCapture`/`capture` wired to production UI or console output.
- **TM-29 R** Release builds reject `http:` management, token, device, and authorize URLs everywhere they are read, not only where they are entered.

OAuth (T1.3, T1.6, T1.7, T1.9)
- **TM-30 R** Reject any provider config with a client secret (Go `ssoflow.go:146,180` does); no JS option supplies one.
- **TM-31 R** `state` ≥128 bits from `crypto.getRandomValues`, single use, compared before reading `code`; PKCE `S256` only.
- **TM-32 R** Redirect is exactly `chrome.identity.getRedirectURL()`; the returned URL is parsed and its origin and path compared exactly; an `error` param aborts.
- **TM-33 R** Authorize, token, and device endpoints from management must be `https:` (Go does not check scheme today); host permission for the IdP origin is requested per exact origin under a user gesture.
- **TM-34 R** Token selection per `useIDToken`; `aud` checked against audience or client ID; `exp` checked; ID-token flow sends and checks `nonce`. Claims are display/binding only, never authorization.
- **TM-35 R** Device flow: `verification_uri` must be `https:`, polling respects `interval`/`slow_down`, stops on `expires_in`, abort, or tab close.
- **TM-36 R** Refresh token rotation: write the new token before using the new JWT; on `invalid_grant` wipe it and require interactive sign-in.

Identity and lifecycle (T1.8, T1.9)
- **TM-37 R** On every interactive sign-in compare the JWT `sub` (not email) with the stored owner; mismatch wipes identity before `NetBirdClient` is created.
- **TM-38 R** Every Go entry point (`new NetBirdClient`, `getSSOFlow`) receives a non-empty, validated management URL; never let Go fall back to its default server.
- **TM-39 R** A management URL change stops the running client before wiping (see TM-41).
- **TM-40 R** Only the portal runs WASM, guarded by the `netbird-portal` Web Lock; options and popup never construct a client.
- **TM-41 R** The portal reacts to identity/URL changes in storage by stopping its client.

Permissions and packaging (T3.1, T3.4)
- **TM-42 R** Host permissions requested only for exact origins (management, relay, IdP), each from a user gesture, and removed on reset.
- **TM-43 F** `proxy`, `webRequest`, `<all_urls>`, `tabs`, `scripting`, content scripts, required (non-optional) host permissions.
- **TM-44 R** Release artifacts come from a non-dev build: no `http://*/*`, `__DEV__ === false`, no sourcemaps; the packager asserts this.
- **TM-45 R** `externally_connectable: { "ids": [], "matches": [] }` once a runtime message listener exists; no `onMessageExternal`.

Supply chain and updates (T3.3, T3.4)
- **TM-46 R** `npm ci` from the committed lockfile; exact devDep versions; no runtime npm dependencies in the bundle without review.
- **TM-47 R** `wasm_exec.js` comes from the same Go toolchain that built `netbird.wasm`; the build records Go version and SHA-256 of both files.
- **TM-48 F** Remote code or remote config: no script, WASM, or CSS loaded from the network; no analytics.
- **TM-49 R** Stable extension ID (manifest `key` for unpacked, store ID otherwise) documented with the redirect URI.
- **TM-50 R** Storage records carry a schema version; an update that cannot read a record resets it rather than guessing.

## 5. Findings in committed M0 code

| ID | Where | Severity | Finding | Fix in |
| --- | --- | --- | --- | --- |
| F-1 | `src/portal/config.ts:16` | Medium | Portal accepts an `http:` management URL from storage in every build; options allows it only in dev. A value left by a dev build (or future managed policy) makes a release portal send setup key/JWT and later identity over cleartext. Breaks TM-29. Reuse `normalizeManagementURL(raw, { allowHttp: __DEV__ })`. | T0.8 carry-over, else T1.8 |
| F-2 | `src/portal/main.ts:247-249` | Medium (M1) | Storage changes refresh the displayed config but do not stop a running client. Changing the URL in options (`src/options/main.ts:95`) wipes identity while the portal keeps the old peer on the old server. Breaks TM-39/41. Low today since no identity is stored. | T1.9 |
| F-3 | `manifest.json:25` | Medium (M2) | Sandbox CSP has `connect-src 'none'` but no `default-src`, `form-action`, `base-uri`, `frame-src`; `allow-popups` present. Renderer is empty now, so not exploitable yet. TM-11/12. | T2.4 |
| F-4 | `src/shared/netbird-request.ts:52`, `src/shared/messages.ts:23` | Medium (M2) | All response headers, including `set-cookie`, are passed through and the M2 result message is shaped to carry them to the renderer. TM-17. | T2.1 / T2.5 |
| F-5 | `src/shared/netbird-request.ts:17-20`, `src/shared/messages.ts:34` | Low | Request URL check allows loopback, link-local, and unspecified IP literals. TM-15. | T2.1 |
| F-6 | `src/shared/messages.ts:28` | Info | Parser validates shape well but the source/origin/port checks (TM-2, TM-5) are not designed yet. Parser API is a good base. | T2.1 / T2.4 |
| F-7 | `manifest.json:24` | Low | Extension-page CSP sets only `script-src`/`object-src`. Add `default-src 'self'`, `frame-src 'self'`, `base-uri 'none'`, `form-action 'none'`; `connect-src https: wss:` (dev adds `http: ws:`) since hosts are runtime. Defense in depth against a future XSS. | T3.1 |
| F-8 | `scripts/build.mjs:27,50`; `package.json:9-11` | Low | Dev builds add `http://*/*` and enable http management; nothing stops a dev `dist/` from being zipped. TM-44. | T3.4 |
| F-9 | `src/shared/storage.ts:19`, `src/options/main.ts:95,103-109` | Low | Reset wipes only `peerIdentity`/`authTokens` in local storage and revokes only the old management origin. Future keys (owner, deadline, session-storage OAuth state) and relay/IdP grants must join one wipe list. TM-23/42. | T1.9 / T3.2 |
| F-10 | `scripts/build-wasm.mjs:28-31,56` | Low | `wasm_exec.js` copied from whatever GOROOT is active, no version/hash recorded. Matches the built WASM in practice but is unverifiable. TM-47. | T3.3 |
| F-11 | `manifest.json` (no `key`) | Low | Extension ID not stable for unpacked builds; PKCE redirect URI depends on it. Known in PLAN. TM-49. | T3.4 (before T1.6 testing) |
| F-12 | `manifest.json` (no `externally_connectable`) | Info | Harmless while no runtime listeners exist. Add with the first listener. TM-45. | T2.4 / T3.1 |
| F-13 | Go `client/embed/ssoflow.go` (`0127417de`) | Low | Endpoints from management are not scheme-checked. Extension must enforce TM-33; consider a Go check in T1.5. | T1.5 / T1.6 |

Checked and fine: no `innerHTML` anywhere (portal builds DOM with `textContent`,
`portal/main.ts:14-24`); credentials kept in memory, cleared from the input on
submit, and redacted from errors (`netbird-client.ts:80,97,110`); empty management
URL refused before Go (`netbird-client.ts:82`); Web Lock enforces one portal
(`portal-lock.ts`); permission request runs inside the gesture and save is refused
when denied (`options/main.ts:81-94`); WASM and `wasm_exec.js` are bundled, not
remote; no `web_accessible_resources`, content scripts, `proxy`, or `webRequest`;
exact devDep pins with a lockfile. Go `identity.go` validation errors name the
field only, reject all-zero keys, and never regenerate a partial identity;
`Identity` is exclusive with `PrivateKey` and `ConfigPath` before any config is
written. The WASM constructor log (`client/wasm/cmd/main.go:988-989`) now logs
`hasIdentity` at info and the management URL at debug, as the design asked.

## 6. Storage recommendation for T3.2

| Data | Area | Why |
| --- | --- | --- |
| Management URL, device name, storage schema version | `local` | Not secret; needed before sign-in. |
| Identity record `{v, managementURL, ownerSub, identity}` | `local` | Stable peer is the M1 goal; it has to survive restarts. |
| Session deadline, owner email (display) | `local`, inside the identity record | Not secret; wiped with it. |
| Refresh token | `session` by default; `local` only with an explicit "Stay signed in on this device" toggle | Biggest long-lived secret. Session storage dies with the browser, which limits the profile-copy window; identity-only restart (identity-design open question 3) still avoids an SSO prompt while the peer session is valid. |
| JWT / access token | Memory only | Short-lived, re-obtainable. |
| OAuth `state`, PKCE verifier, device code | `session`, deleted after the exchange | Must survive a service-worker or popup reload during one sign-in, nothing longer. |
| Cookie jar, tunneled content | Memory only (portal) | Dies with the portal tab. |

Passphrase wrapping (PBKDF2 or Argon2-in-WASM → AES-GCM over the identity and
refresh token): protects only against offline copies of the profile directory. It
does not stop same-user malware (it can read memory or keylog), costs a prompt on
every portal open, and a forgotten passphrase means a new peer. A non-extractable
WebCrypto key in IndexedDB is not worth it: a profile copy takes IndexedDB too.
Recommendation: ship without wrapping, rely on short peer login expiration on the
account and the session-only refresh token default, and document the at-rest risk
as equivalent to the desktop `config.json`. Add wrapping later as opt-in only if
the user's policy requires at-rest protection.

## Decisions for the user

1. Refresh token in `session` by default with an opt-in "stay signed in" (above), or
   always `local`?
2. Passphrase wrapping: skip for now (recommended) or required?
3. Accept the Go error logs that print the management host (`grpc.go:169`,
   `auth.go:72`) for the extension, not fixing shared code in the fork?
4. Renderer has no direct network access, so internal apps that pull public CDN
   assets must get them through the tunnel (exit node) or break. Acceptable?
