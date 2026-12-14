# NetBird Edge Extension: Design and Plan

Status: draft for review. Branch `feat/edge-extension`, fork `Kaysharp42/netbird`.
No code exists yet; this document is the agreement point before scaffolding.

## Goal

Reach NetBird-only HTTP services from a dedicated Edge profile on a machine with
no NetBird client installed, signing in with the organization's SSO identity.

Concretely: open Edge, use one profile, see the extension, sign in through the
IdP, and load an internal site that only exists inside the NetBird network.

## Non-goals

- System-wide VPN or routing normal Edge tabs through NetBird. Extensions
  cannot do this (see Constraints).
- Direct peer-to-peer connections. The browser build of the client is
  relay-only today (`client/iface/iface_new_js.go` binds `NewRelayBindJS`).
- Replacing the desktop agent. A machine with the agent installed already has
  everything the extension offers, with better performance and full routing.
- Arbitrary sites at parity with a normal tab. The extension hosts its own
  browser view; complex SPAs may need per-app work.

## Constraints (verified in this tree)

### Browser platform

- MV3 extensions have no socket or listener API. `chrome.sockets` was Chrome
  Apps only; `chrome.vpnProvider` is ChromeOS only.
- `chrome.proxy` points Edge at a real network endpoint (`host:port`). An
  extension cannot be that endpoint, so it cannot intercept normal tab
  navigation or be the browser's proxy.
- The extension can only fetch content through its own code and render it in
  its own pages.
- MV3 forbids remote code: `netbird.wasm` and `wasm_exec.js` must ship inside
  the package. Extension pages need `wasm-unsafe-eval` in the CSP.
- Service workers are terminated when idle. They cannot own a long-lived WASM
  instance.

### Existing NetBird browser client (`client/wasm`)

- Compiles `client/embed` to WebAssembly. Exposes a JS constructor
  `NetBirdClient` with: `start`, `stop`, `ping`, `pingtcp`,
  `detectSSHServerType`, `createSSHConnection`, `proxyRequest`,
  `createRDPProxy`, `createVNCProxy`, `dialWebSocket`, `status`,
  `statusSummary`, `statusDetail`, `getSyncResponse`, `setLogLevel`,
  `startCapture`, `capture`, `stopCapture`.
- Options accepted: `jwtToken`, `setupKey`, `privateKey`, `managementURL`,
  `logLevel`, `deviceName`, `disableIPv6`, `lazyConnectionEnabled`.
- `proxyRequest` (`client/wasm/internal/http/http.go`) buffers the full
  response, caps body at 1 MiB, 30 s timeout, treats body as a string, keeps
  only the first value per response header. Not enough for real pages.
- `dialWebSocket` (`client/wasm/internal/websocket/websocket.go`) dials a
  WebSocket through the netstack. Reusable for the portal WebSocket shim.
- State is in-memory in WASM. A new client with only `jwtToken` generates a
  new WireGuard and SSH identity every time (`client/embed/embed.go`,
  `CreateInMemoryConfig`), which would register a new peer per browser session.
- `Options.validateCredentials` allows exactly one of `SetupKey`, `JWTToken`,
  `PrivateKey`, so an SSO token cannot currently be combined with a persisted
  peer identity.

### SSO in NetBird (`client/internal/auth`, management gRPC)

- Management exposes the OAuth provider configuration over gRPC:
  `GetPKCEAuthorizationFlow` and `GetDeviceAuthorizationFlow`
  (`management/internals/shared/grpc/server.go`). Both use `EncryptedMessage`
  keyed by the peer's WireGuard public key, which is why the extension cannot
  call them with plain `fetch` and needs a helper from the WASM module.
- PKCE config: authorization endpoint, token endpoint, client ID, optional
  client secret, audience, scope, redirect URLs, use-ID-token flag, prompt
  policy. Desktop binds a localhost callback from the configured redirect URLs
  (`client/internal/auth/pkce_flow.go`). The extension cannot bind a localhost
  port; it must use `chrome.identity.launchWebAuthFlow` with
  `https://<extension-id>.chromiumapp.org/`, which must exist in the IdP app's
  allowed redirect URIs, or use device flow.
- Device flow config: device authorization endpoint, token endpoint, client
  ID, audience, scope, use-ID-token flag
  (`client/internal/auth/device_flow.go`). It needs no redirect URI and works
  as long as the IdP app has device authorization enabled.
- With the hosted/embedded IdP (`oAuthConfigProvider` set in the management
  server), PKCE config returns the CLI client ID and `GetCLIRedirectURLs()`,
  and device flow config returns the hosted device and token endpoints. In
  that case redirect URI allowlisting is a server-side or account-side setting,
  not something the extension can assume.
- After registration the peer identity is its WireGuard key. The SSO sign-in
  produces a JWT used to register or re-authenticate that peer. SSO sessions
  have a deadline; extending one takes a fresh JWT via
  `Engine.ExtendAuthSession` (`client/internal/engine_authsession.go`), which
  the WASM client does not expose today.
- Client secret: the extension is a public client. If the management config
  carries a PKCE client secret, the browser flow must not embed it. Only public
  clients (no secret) are supported; reject the flow with a clear error
  otherwise.

## Architecture

### Components

1. **Portal tab** (`portal.html`, extension page). Owns the browser view and
   the WASM runtime for now. Loads `wasm_exec.js` and `netbird.wasm`, holds the
   `NetBirdClient` instance, and renders an address bar plus the tunneled page.
   A tab is a predictable lifetime: the session lives while the portal tab is
   open, and dies with it. This avoids MV3 service-worker and offscreen-document
   lifecycle tricks.
2. **Sandboxed renderer** (`iframe sandbox="allow-scripts allow-forms
   allow-modals allow-popups"`, no `allow-same-origin`, no
   `allow-top-navigation`). Tunneled HTML and site JS run here, in an opaque
   origin with no `chrome.*` access. It talks to the portal only over
   `postMessage`.
3. **Bootstrap shim** injected into the sandboxed document before any site
   script runs. Replaces `fetch`, `XMLHttpRequest`, and `WebSocket` with
   forwarded implementations that send requests to the portal over
   `postMessage` and receive streamed responses back. Intercepts link clicks
   and form submits so navigation stays in the portal.
4. **Portal request layer**. Rewrites URLs in HTML and CSS (including
   `srcset`, inline style, `url()`, `@import`), maintains a per-site cookie
   jar, strips site CSP, follows or surfaces redirects, and calls the WASM
   request API. Needs binary-safe streaming responses.
5. **Popup and options pages**. Sign in/out, connection status, management URL
   configuration, device name, clear profile state. They talk to the portal tab
   (or open it) rather than owning a client.
6. **Service worker**. Minimal: action click opens or focuses the portal tab,
   optional context menu. No durable state.

State in `chrome.storage.local`: management URL, device name, persisted peer
identity (WireGuard key, SSH key), OIDC refresh token when the IdP issues one.
`chrome.storage.session` for in-flight OAuth state and verifier.

### SSO flow

Proposed flow, reusing the same provider config the desktop client uses:

1. Portal asks WASM for the SSO provider config:
   `getSSOFlow({ managementURL, privateKey })` calls
   `GetPKCEAuthorizationFlow`, falls back to `GetDeviceAuthorizationFlow` on
   `NotFound`/`Unimplemented` (same order as desktop `GetOAuthFlow`), returns
   JSON. No secret is sent back to JS.
2. PKCE path (preferred when the redirect URI is allowed):
   - Generate `state` and code verifier in the extension, compute S256
     challenge.
   - Build the authorize URL with `code_challenge`, `audience`, `scope`, and
     the prompt policy (`prompt=login` or `max_age=0` unless
     `DisablePromptLogin`).
   - `chrome.identity.launchWebAuthFlow({ url, interactive: true })` with
     redirect `chrome.identity.getRedirectURL()`
     (`https://<extension-id>.chromiumapp.org/`).
   - Verify `state`, exchange `code` at the token endpoint with
     `code_verifier`, `client_id`, `redirect_uri` using extension `fetch`
     (host permission for the IdP origin required).
   - Pick access token or ID token per `useIDToken`; validate `aud` against
     `audience` (or `client_id` when audience empty), as desktop does. Decode
     the email claim for display only.
3. Device flow path (no redirect URI needed):
   - POST device endpoint with `client_id`, `audience`, `scope`.
   - Open `verification_uri_complete` in a tab, show the user code.
   - Poll the token endpoint at the returned `interval` for
     `urn:ietf:params:oauth:grant-type:device_code`, handling
     `authorization_pending`, `slow_down`, `expired_token`, `access_denied`.
4. Pass the resulting JWT to `new NetBirdClient({ jwtToken, identity,
   managementURL, deviceName, disableIPv6 })` and call `start()`. The identity
   is the persisted peer key pair, so the peer shown in the dashboard stays the
   same across sessions.
5. Persist the identity and, when issued, the OIDC refresh token. Track the
   management SSO session deadline. Before or after expiry, obtain a fresh JWT
   (refresh grant, or interactive SSO prompt if the IdP requires it) and call
   `extendAuthSession(jwt)`. If the session is past recovery, prompt a full
   SSO sign-in. Desktop's `sessionExtend` flag on the PKCE request flow and
   account-matching checks should be mirrored.
6. Sign out clears stored tokens and identity and stops the client. A reset
   action deletes the peer identity so the next sign-in enrolls a fresh device.

### Setup flow and management URL

The extension has no default management URL and never ships the organization's
URL. On first run the setup page asks for it, the same value passed to
`netbird up --management-url`:

1. Management URL field (for example `https://netbird.<company>.com`).
   Required, `https` only (plain `http` allowed only in local dev builds),
   validated by URL parsing, trailing slash stripped. Saved in
   `chrome.storage.local` together with the device name (default
   `NetBird Edge Extension`, editable). Nothing else is asked at this step.
2. On save, request optional host permissions for the management origin. The
   WASM client reaches management over WebSocket gRPC on that host
   (`client/grpc/dialer_js.go`, `/management` and `/signal`), and the portal
   needs browser `fetch` for the IdP token and device endpoints. Because the
   hostname is private, the manifest cannot list it up front: use
   `chrome.permissions.request()` from the options/portal page user gesture.
   Relay URLs arrive later in the management sync response and are requested
   the same way when first seen. IdP origins returned by `getSSOFlow`
   (`login.microsoftonline.com` and friends) are requested too, or listed in
   `host_permissions` if fixed.
3. After saving, "Continue" generates the peer identity (WireGuard and SSH
   keys) if absent and calls `getSSOFlow` for that URL. Unreachable host, TLS
   failure, or missing SSO provider are surfaced as clear errors; success moves
   to the SSO step (PKCE or device code).
4. Editing the management URL later is an explicit reset: stop the client and
   clear tokens and peer identity, so a peer enrolled on one management server
   is never reused against another.
5. Optional managed prefill (M3): Edge extension policy can supply the
   management URL (and lock it read-only) through `chrome.storage.managed` once
   the extension ID is fixed. Not needed for MVP.

### Microsoft Entra ID

The organization signs in with Microsoft, so Entra ID is the expected IdP. The
extension does not hardcode Microsoft endpoints: management already returns the
configured authorization, device, and token endpoints through the gRPC calls
above, and the extension uses whatever it receives. Desktop NetBird can already
sign in against Entra through management, so the extension reuses that same
configuration.

What differs from the desktop client is the OAuth client surface:

- PKCE: Entra must accept the extension redirect URI
  `https://<extension-id>.chromiumapp.org/` on the NetBird client app
  registration (and the NetBird PKCE flow config). Extension ID must be stable
  (manifest `key` for unpacked builds, store ID once published). The app
  registration is a public client (no secret) or the management config carries
  no secret; the extension rejects a secret-bearing config.
- Device flow: Entra requires "Allow public client flows" on the app
  registration and NetBird management configured with the device authorization
  flow. Then no redirect URI change is needed. The admin enablement is a single
  toggle on the existing app registration.
- Conditional Access and MFA policies apply to the Microsoft sign-in normally,
  whether the user signs in through `launchWebAuthFlow` or the device code page.
  If policy blocks the extension user agent or the public client, that shows up
  as a sign-in error and is an admin-side policy change, not extension code.
- Token audience and ID-token selection follow the management-provided config
  (`audience`, `useIDToken`), same validation desktop performs.

Both flows stay in scope. At runtime the extension asks management for the PKCE
flow first and falls back to device flow, with a "use device code" option like
desktop's `forceDeviceAuth`. Admin checklist for Entra, one of:

1. Enable device authorization flow for the existing NetBird client app and
   allow public client flows on the app registration. No redirect URI changes.
2. Register `https://<extension-id>.chromiumapp.org/` as a redirect URI on
   the NetBird client app and keep the PKCE flow configured.

Prerequisites that depend on the IdP deployment (see Open questions):

- For PKCE: the IdP application must allow the extension redirect URI
  `https://<extension-id>.chromiumapp.org/`. Extension ID must be stable
  (manifest `key` for unpacked builds, store ID once published).
- For device flow: the IdP application must have device authorization enabled.
  For the hosted/embedded IdP, the management server already returns device
  endpoints; whether token polling accepts the CLI client from a browser origin
  must be tested.
- The IdP OAuth client must be public (no client secret). Token endpoints must
  accept browser extension origins (host permissions cover CORS in MV3, but
  verify per IdP).

### Go changes needed (`client/embed`, `client/wasm`)

Keep these minimal and, where sensible, propose upstream separately because
they are generally useful to any browser embedder:

1. Separate "authentication credential" from "peer identity" in
   `embed.Options`: allow a JWT (or setup key) together with an existing
   WireGuard/SSH key pair and an export/import of the identity/config, so SSO
   login reuses one peer across browser sessions.
2. WASM exports: `getSSOFlow`, `extendAuthSession`, and session deadline in
   status or a dedicated call.
3. Streaming, binary-safe request API for the portal: `Uint8Array` bodies,
   multiple header values, incremental chunk delivery for HTML/subresources
   and SSE, abort support, configurable timeout. Keep `proxyRequest` as the
   simple one-shot helper.
4. Reuse existing `dialWebSocket` for the portal WebSocket shim; confirm it can
   connect via the extension origin and grants host permission for the target.
5. Validate that hostnames passed by the portal resolve through NetBird DNS in
   the netstack dialer (`NSDialer.Dial` -> `wgbackend.NetstackNet.Dial`), and
   that relay-only transport from an extension page works under MV3 CSP.

### Extension stack

TypeScript, MV3, Vite or esbuild, no UI framework needed for the shell. Build
step compiles `client/wasm` with `GOOS=js GOARCH=wasm` and copies
`netbird.wasm` plus Go's `wasm_exec.js` into the extension bundle. Target
Edge (Chromium), so the same build loads in Chrome for testing. Node 24 and npm
are available on this machine.

## Security notes

- Tunneled site code must never run in an extension-privileged context. The
  sandboxed iframe without `allow-same-origin` is mandatory; the portal must
  treat all messages from it as untrusted (validate request shape and URL,
  never eval, never expose chrome APIs to it).
- Peer private key and refresh token in `chrome.storage.local` are readable by
  anyone with access to the Edge profile directory. Acceptable for a prototype;
  document the risk. Extension-only cannot use OS keystores or hardware binding
  without a native helper, which is out of scope by requirement.
- Least privilege manifest: no `proxy`, no `webRequest`, no `<all_urls>` if
  avoidable. Host permissions for management, signal, relay, and IdP origins.
  Relay and signal hostnames can come from management at runtime; options page
  can request optional host permissions after sign-in shows the needed origins.
- Never log tokens, JWTs, private keys, or site content above debug. No remote
  code, no remote scripts, no analytics in the first version.

## Milestones

### M0: Extension shell and WASM smoke test

- Scaffold MV3 extension, WASM build wired into bundle.
- Setup form takes the management URL and stores it; portal tab loads WASM,
  creates `NetBirdClient` with that `managementURL`, connects with a setup key
  or a pasted JWT, shows status from `status()`.
- Fetch one small internal HTTP URL through `proxyRequest` and display it.
- Proves: CSP/WASM loading, host permissions for management/signal/relay,
  relay-only connectivity from an extension origin, DNS behavior, basic tab
  lifetime. No Go feature work yet.

### M1: SSO and stable peer identity

- Go: identity export/import with JWT credentials; `getSSOFlow`;
  `extendAuthSession`; session deadline surfaced.
- Extension: sign-in page, PKCE via `launchWebAuthFlow`, device flow fallback,
  token exchange, refresh and session extension, sign-out, configurable
  management URL and device name.
- Acceptance: fresh Edge profile with no NetBird client, user enters the
  management URL, signs in through Entra SSO, peer appears in the dashboard
  under the extension device name, status connected, reload keeps the same
  peer, expiry path prompts and extends, changing the management URL resets
  the peer.

### M2: Portal browsing MVP for a target app

- Go: streaming binary request API.
- Extension: address bar, sandboxed renderer, HTML/CSS rewriting, fetch/XHR
  and WebSocket shims, cookie jar, forms and link handling, downloads to blob
  URLs, basic error and loading states.
- Acceptance: a named internal app (to be chosen) loads and completes a real
  user flow in the portal, with site JS confined to the sandbox.

### M3: Hardening, packaging, tests

- Threat model review, message validation, permission minimization, storage
  decision, logout and reset paths.
- Unit tests for URL rewriting, cookie jar, OAuth helpers, and request layer;
  manual matrix for IdP flows and session expiry.
- Edge Add-ons packaging requirements: bundled WASM, CSP, permission
  justifications, stable extension ID for redirect URI.
- Decide upstream contribution split. Per `AGENTS.md`, new features touching
  client auth and WASM embed need an agreed discussion/issue first; keep Go
  changes as small independent PRs and the extension in the fork or a new
  component after agreement.

## Open questions

1. **Entra setup for the extension.** The IdP is Microsoft Entra ID. Still
   unknown: whether NetBird is cloud-hosted or self-hosted, whether the Entra
   app registration already has device authorization flow ("Allow public client
   flows"), and whether an admin can register the extension redirect URI on it.
   The extension discovers the rest from management at runtime. M0/M1 do not
   block on this: both flows are implemented and the runtime picks what
   management returns; the smoke test can use whichever flow the account
   already supports. The management URL is entered by the user during setup
   (same value as `netbird up --management-url`), so the code needs neither the
   private hostname nor a built-in default.
2. **First target site or app (not shared).** The internal domain is private
   and stays out of the repository, configs, fixtures, and tests. The portal is
   domain-agnostic: any hostname typed in the address bar resolves through
   NetBird DNS and renders in the portal. Development and automated tests use
   placeholder hosts (`.internal.example`, `.test`) and a local fixture site;
   acceptance on the real site is done interactively by the user. Still useful
   to know its rough shape (static pages, forms, SPA, embedded SSO) to size M2,
   without naming it.
3. **Where the Go changes live.** New WASM exports and the identity change in
   `client/embed` are generally useful. Propose them upstream as small PRs
   (after a discussion), or carry them only on the fork for now?
4. **Distribution.** Unpacked/sideloaded extension for a small team, or Edge
   Add-ons store listing? Store listing affects extension ID stability,
   review timeline, and permissions justification.
5. **Session policy.** SSO login expiration configured on the management
   account, and whether Entra issues refresh tokens for the NetBird client
   scope. Determines how often interactive re-login is required.

## Development testing without the private domain

- Unit and integration tests target placeholder origins and a small local
  fixture web app (static HTML, CSS, forms, fetch calls, a WebSocket echo)
  served from a peer or a local netstack test harness.
- The extension settings accept any management URL and device name, and no
  hostname, tenant ID, or extension ID is committed. A local `dev.config.json`
  ignored by git can hold personal values.
- For end-to-end verification against the real management, the user builds
  with their own management URL, signs in with Entra, and tests a chosen
  internal URL interactively. Logs redact hostnames and tokens by default.
