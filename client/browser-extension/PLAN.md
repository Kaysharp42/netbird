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
   jar, preserves site policies, checks each redirect, and calls the WASM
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

[Portal protocol](docs/portal-protocol.md) governs implementation. Block content
whose security policies cannot be enforced. Active site scripts and general
renderer networking remain gated pending a compatibility decision and review.
Static fixture success alone does not establish private-app compatibility.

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

## Subagent model policy

Use only `opencode-go/deepseek-v4.1-flash` (DeepSeek V4.1 Flash 1214) for all
tasks, reviews, retries and follow-ups, including fixes to completed work.
The owner listings in the task breakdown reflect this rule; DeepSeek owns
every task.

| Model reference | Used for |
| --- | --- |
| `opencode-go/deepseek-v4.1-flash` (DeepSeek V4.1 Flash 1214) | Every task: boilerplate, fixtures, docs, architecture, implementation, reviews and milestone gates |

Delegation rules:

- Spawn subagents with `opencode-go/deepseek-v4.1-flash`. The prompt carries
  the task ID, scope, file boundaries, acceptance criteria, relevant constraints
  and any partial work from interrupted attempts.
- A separate DeepSeek reviewer checks the design or diff before the milestone
  gate for every task touching credentials, tokens, permissions, sandbox
  messaging or Go auth code.
- Stop and report when a task is blocked by unavailable tools, missing
  permissions or an unresolved design decision; do not switch to an unlisted
  model.
- Review findings are fixed by the task owner, then confirmed by the reviewer.
- The orchestrating session coordinates, dispatches tasks and may make trivial
  mechanical edits; substantive work goes through assigned subagent tasks.

## Task breakdown

Each task lists its owner model (short name and exact reference), what "done"
means, and dependencies. Task IDs are grouped by milestone.

### M0: Extension shell and WASM smoke test

- **T0.1 WASM build recipe.**
  - Owner: deepseek flash 1214 (`opencode-go/deepseek-v4.1-flash`).
  - Work: determine Go version needed for `GOOS=js GOARCH=wasm`, locate
    `wasm_exec.js`, build `client/wasm/cmd`, record binary size and any build
    tags or flags.
  - Done when: a repeatable script builds `netbird.wasm` and copies
    `wasm_exec.js`, with the recipe documented.
  - Deps: none.
- **T0.2 Extension scaffold and bundler.**
  - Owner: DeepSeek V4.1 Flash 1214 (`opencode-go/deepseek-v4.1-flash`).
  - Work: MV3 `manifest.json` (portal, options, popup, service worker),
    TypeScript + Vite/esbuild build that bundles the WASM output and
    `wasm_exec.js`, CSP with `wasm-unsafe-eval`, dev and prod builds.
  - Done when: `npm run build` produces a loadable unpacked extension and a
    blank portal page opens in Edge without CSP errors.
  - Deps: T0.1.
- **T0.3 Management URL setup page.**
  - Owner: DeepSeek V4.1 Flash 1214 (`opencode-go/deepseek-v4.1-flash`).
  - Work: https-only URL validation and normalization, device name field,
    `chrome.storage.local` persistence, explicit reset on URL change, and
    `chrome.permissions.request()` for the management origin from the page
    gesture.
  - Done when: invalid URLs are rejected, a valid URL persists across restart,
    and the permission prompt shows the expected origin.
  - Deps: T0.2.
- **T0.4 Portal WASM runtime and bridge skeleton.**
  - Owner: DeepSeek V4.1 Flash 1214 (`opencode-go/deepseek-v4.1-flash`).
  - Work: load `wasm_exec.js` and `netbird.wasm` in the portal tab, construct
    `NetBirdClient` with stored options, typed promise/message bridge, clean
    stop on tab close.
  - Done when: the portal reports client creation and `status()` results and
    the bridge handles errors instead of hanging.
  - Deps: T0.2.
- **T0.5 Connectivity smoke test.**
  - Owner: DeepSeek V4.1 Flash 1214 (`opencode-go/deepseek-v4.1-flash`).
  - Work: connect with a setup key or pasted JWT against a test management
    server, show connection status, call `proxyRequest` for one URL and render
    the response. Diagnose host permission, relay, and netstack DNS issues.
  - Done when: a real internal HTTP response is displayed in the portal and
    findings are recorded in the plan (especially DNS resolution and origin
    permissions for relay).
  - Deps: T0.3, T0.4.
- **T0.6 Local fixture web app.**
  - Owner: deepseek flash 1214 (`opencode-go/deepseek-v4.1-flash`).
  - Work: small static site with placeholder hosts, HTML, CSS, image, form,
    fetch call, binary asset, cookie endpoint, and WebSocket echo, runnable
    locally or from a peer.
  - Done when: fixture serves locally and is used by later tests without any
    real hostnames.
  - Deps: none (can run in parallel with T0.2 to T0.5).
- **T0.7 Threat model and privilege boundary review.**
  - Owner: DeepSeek V4.1 Flash 1214 (`opencode-go/deepseek-v4.1-flash`).
  - Work: review the extension architecture before M2: extension page versus
    sandboxed renderer, message validation, storage of keys and tokens,
    permission minimization, no site code in privileged context.
  - Done when: a written checklist of required controls and forbidden patterns
    exists and M0 code is checked against it.
  - Deps: T0.2, T0.4.
- **T0.8 M0 gate review.**
  - Owner: DeepSeek V4.1 Flash 1214 (`opencode-go/deepseek-v4.1-flash`).
  - Work: review M0 diffs and smoke test evidence, confirm M0 acceptance, list
    carry-over issues for M1.
  - Done when: M0 signed off or blocking findings filed with owners.
  - Deps: T0.5, T0.6, T0.7.

### M1: SSO and stable peer identity

- **T1.1 Identity and credential API design.**
  - Owner: DeepSeek V4.1 Flash 1214 (`opencode-go/deepseek-v4.1-flash`).
  - Work: design the split between auth credential (JWT or setup key) and
    persisted peer identity (WireGuard key, SSH key) for `client/embed`,
    including export/import shape and stable peer semantics; decide unchanged
    upstream-compatible defaults.
  - Done when: a short design note with function signatures and edge cases
    (key rotation, mismatched management URL, invalid keys) is reviewed.
  - Deps: none (can start alongside M0).
- **T1.2 Embed identity export/import with JWT credentials.**
  - Owner: DeepSeek V4.1 Flash 1214 (`opencode-go/deepseek-v4.1-flash`).
  - Work: implement T1.1 in `client/embed`, keep existing behavior when no
    identity is supplied, add unit tests that SSO login reuses one peer key
    across two starts and a fresh peer when no identity exists.
  - Done when: `go test` on touched packages passes and tests assert peer key
    stability through real config state.
  - Deps: T1.1.
- **T1.3 WASM `getSSOFlow` export.**
  - Owner: DeepSeek V4.1 Flash 1214 (`opencode-go/deepseek-v4.1-flash`).
  - Work: add JS API that takes management URL and identity key, retrieves
    `GetPKCEAuthorizationFlow` with `GetDeviceAuthorizationFlow` fallback,
    returns JSON without any client secret, and maps not-configured/network
    errors clearly. Add Go tests where feasible.
  - Done when: extension can obtain provider config for both flows against a
    test management server and a secret-bearing config is rejected.
  - Deps: T1.1 (for identity input), T0.5.
- **T1.4 WASM `extendAuthSession` and session deadline.**
  - Owner: DeepSeek V4.1 Flash 1214 (`opencode-go/deepseek-v4.1-flash`).
  - Work: expose `embed.Client` method over `ExtendAuthSession`, add JS call
    taking fresh JWT, surface session expiry deadline through status or a
    dedicated call.
  - Done when: a refreshed JWT extends the peer session without dropping the
    tunnel and a rejected JWT returns a structured error.
  - Deps: T1.2.
- **T1.5 Go auth changes review.**
  - Owner: DeepSeek V4.1 Flash 1214 (`opencode-go/deepseek-v4.1-flash`).
  - Work: review T1.2 to T1.4 for credential confusion, secret exposure, state
    leaks, missing tests, and AGENTS.md conventions.
  - Done when: findings fixed by owners and confirmed; Go tests, `go fmt`, and
    lint pass on touched packages.
  - Deps: T1.2, T1.3, T1.4.
- **T1.6 PKCE flow module.**
  - Owner: DeepSeek V4.1 Flash 1214 (`opencode-go/deepseek-v4.1-flash`).
  - Work: state/verifier/challenge generation, authorize URL per provider
    config (audience, scope, prompt policy, login hint), S256, `state`
    verification, code exchange via fetch with `redirect_uri`
    `chrome.identity.getRedirectURL()`, token selection per `useIDToken`,
    audience validation, email decode for display, unit tests.
  - Done when: mock-IdP tests pass and all error paths (state mismatch, IdP
    error, token exchange failure) surface clear messages.
  - Deps: T1.3.
- **T1.7 Device code flow module.**
  - Owner: deepseek flash 1214 (`opencode-go/deepseek-v4.1-flash`).
  - Work: device code request, open verification URL in a tab, show user code,
    polling at server interval, handle `authorization_pending`, `slow_down`,
    `expired_token`, `access_denied`, token selection and audience check.
  - Done when: mock device endpoint tests pass and polling stops on abort or
    completion.
  - Deps: T1.3.
- **T1.8 Sign-in orchestration and identity storage.**
  - Owner: DeepSeek V4.1 Flash 1214 (`opencode-go/deepseek-v4.1-flash`).
  - Work: sign-in page flow (getSSOFlow, choose PKCE or device, forced device
    option, errors, progress), generate and persist identity, start
    `NetBirdClient` with JWT and identity, show connected status.
  - Done when: end-to-end flow works against a mock IdP and management server
    and against the real Entra setup when credentials are available.
  - Deps: T1.2, T1.3, T1.6, T1.7.
- **T1.9 Token and session lifecycle.**
  - Owner: DeepSeek V4.1 Flash 1214 (`opencode-go/deepseek-v4.1-flash`).
  - Work: persist refresh token and session deadline, refresh and call
    `extendAuthSession`, prompt re-login when past recovery, mirror desktop's
    session-extend and account-matching behavior, sign-out and reset paths.
  - Done when: simulated expiry extends in place, expired peer prompts full
    sign-in, sign-out and management URL change leave no usable tokens or
    identity.
  - Deps: T1.4, T1.8.
- **T1.10 SSO tests, mock IdP fixture, and Entra runbook.**
  - Owner: deepseek flash 1214 (`opencode-go/deepseek-v4.1-flash`).
  - Work: unit tests for token parsing and expiry helpers, mock OAuth/device
    server fixture, and a step-by-step manual verification runbook for Entra
    (device flow toggle or redirect URI registration, placeholders only).
  - Done when: tests run in CI script and the runbook covers PKCE, device
    flow, MFA prompt, and error cases.
  - Deps: T1.6, T1.7.
- **T1.11 M1 security and gate review.**
  - Owner: DeepSeek V4.1 Flash 1214 (`opencode-go/deepseek-v4.1-flash`).
  - Work: review token storage, logging, logout, permission scope, OAuth
    validation, and Go auth diffs; verify M1 acceptance criteria.
  - Done when: M1 signed off or blocking findings fixed and rechecked.
  - Deps: T1.5, T1.9, T1.10.

### M2: Portal browsing MVP for a target app

- **T2.1 Portal request protocol design.**
  - Owner: DeepSeek V4.1 Flash 1214 (`opencode-go/deepseek-v4.1-flash`).
  - Work: spec the JS/Go request protocol for streaming binary responses:
    request IDs, headers with multiple values, body types, chunk framing,
    abort, timeouts, SSE/WebSocket separation, error shape, message validation
    rules between sandbox and portal.
  - Done when: protocol note exists with examples and limits, reviewed by
    security checklist from T0.7.
  - Deps: T0.7.
- **T2.2 Go WASM streaming binary request API.**
  - Owner: DeepSeek V4.1 Flash 1214 (`opencode-go/deepseek-v4.1-flash`).
  - Work: implement the protocol in `client/wasm`, binary-safe request and
    response chunks, abort, multi-value headers, configurable timeout, keep
    `proxyRequest` compatible, add Go tests.
  - Done when: large binary and SSE-style responses stream through the bridge
    without full buffering and abort releases resources.
  - Deps: T2.1.
- **T2.3 Bounded HTML parser and closed static view builder.**
  - Owner: DeepSeek V4.1 Flash 1214 (`opencode-go/deepseek-v4.1-flash`).
  - Work: per `docs/portal-protocol.md`, parse explicit UTF-8 HTML without a
    live DOM or resource loading; enforce MIME/nosniff/disposition and reject
    CSP, framing, integrity or isolation policies and active/unsupported
    markup; emit the bounded closed view records (text, link, image, form)
    with validated portal action keys. No HTML rewriting, CSS, scripts or raw
    HTML output; thorough unit tests with placeholder hosts.
  - Done when: supported fixture documents produce only validated view records,
    unsupported pages fail closed, and no site URL reaches the renderer.
  - Deps: T2.1.
- **T2.4 Sandboxed static renderer and bootstrap handshake.**
  - Owner: DeepSeek V4.1 Flash 1214 (`opencode-go/deepseek-v4.1-flash`).
  - Work: packaged sandboxed iframe lifecycle, nonce-bound MessageChannel
    handshake, strict message validation, `createElement`/`textContent`
    rendering of the closed view, packaged link/form intents, image blob
    lifecycle and cleanup. No site JavaScript, dynamic markup, fetch/XHR/WS
    shims or renderer-selected URLs in the static MVP.
  - Done when: fixture views render with zero `chrome.*` access, intents stay
    in the portal, malformed or replayed messages are rejected, and supported
    browser behavior is verified in Edge before enabling.
  - Deps: T2.2, T2.3, T0.7.
- **T2.5 Portal request layer, cookies, and redirects.**
  - Owner: DeepSeek V4.1 Flash 1214 (`opencode-go/deepseek-v4.1-flash`).
  - Work: wire portal to the Go streaming API, per-site cookie jar with
    attributes, redirect handling, auth headers, caching headers policy,
    request cancellation on navigation, and a reviewed save-only download path
    or explicit denial.
  - Done when: fixture login flow sets and sends cookies, redirects work
    without leaking tunneled URLs, and navigation cancels stale requests.
  - Deps: T2.2, T2.3.
- **T2.6 WebSocket adapter (gated; not in the static MVP).**
  - Owner: DeepSeek V4.1 Flash 1214 (`opencode-go/deepseek-v4.1-flash`).
  - Work: only after a separately reviewed packaged-adapter architecture
    approves WebSocket use, bridge that packaged functionality to the WASM
    WebSocket transport per `docs/portal-protocol.md` (bounded handshake,
    reads, frames, cancellation, cleanup). Otherwise keep the renderer without
    WebSocket access and record the task as deferred.
  - Done when: either a reviewed packaged adapter passes bounded text/binary
    tests and cleanup, or the static MVP explicitly denies WebSockets.
  - Deps: T2.4, T2.5.
- **T2.7 Portal UI shell.**
  - Owner: deepseek flash 1214 (`opencode-go/deepseek-v4.1-flash`).
  - Work: address bar, back/forward/reload, loading and error states,
    connection indicator, sign-in and settings entry points, accessible
    labels.
  - Done when: basic navigation works with fixture pages and states match
    portal request layer events.
  - Deps: T2.5.
- **T2.8 Extended fixture app.**
  - Owner: deepseek flash 1214 (`opencode-go/deepseek-v4.1-flash`).
  - Work: add login/cookie flow, streaming endpoint, binary asset, WebSocket
    echo, frames or multipart form to T0.6 fixture, with placeholder names.
  - Done when: fixture covers every M2 feature and runs from the test harness.
  - Deps: T0.6.
- **T2.9 M2 security review.**
  - Owner: DeepSeek V4.1 Flash 1214 (`opencode-go/deepseek-v4.1-flash`).
  - Work: audit sandbox escapes, message validation, URL handling, CSP
    stripping risks, cookie isolation, secret leakage in errors/logs,
    download handling.
  - Done when: findings fixed and confirmed; security checklist updated.
  - Deps: T2.4, T2.5, T2.6, T2.7.
- **T2.10 Fixture end-to-end script and private-site acceptance runbook.**
  - Owner: deepseek flash 1214 (`opencode-go/deepseek-v4.1-flash`).
  - Work: scripted fixture walkthrough against the built extension and a
    user-run acceptance checklist for the private site (no domain or data
    recorded, results reported back only as pass/fail notes).
  - Done when: fixture walkthrough passes and acceptance checklist is ready
    for the user.
  - Deps: T2.8, T2.9.

### M3: Hardening, packaging, tests

- **T3.1 Permissions audit and managed policy prefill.**
  - Owner: DeepSeek V4.1 Flash 1214 (`opencode-go/deepseek-v4.1-flash`).
  - Work: audit manifest and optional host permissions, remove unneeded
    capabilities, add `chrome.storage.managed` support to prefill and lock
    the management URL when policy exists.
  - Done when: manifest has no `proxy` or `webRequest`, optional requests are
    minimal and justified, and managed prefill works with a test policy file.
  - Deps: T2.4.
- **T3.2 Storage protection for keys and tokens.**
  - Owner: DeepSeek V4.1 Flash 1214 (`opencode-go/deepseek-v4.1-flash`).
  - Work: implement the storage decision from T0.7/T1.11, strict separation
    of session and local storage, wipe routines, no secrets in logs or crash
    reports, optional passphrase wrapping if approved.
  - Done when: stored data matches the documented threat model and reset
    leaves no recoverable secrets.
  - Deps: T1.11, T2.9.
- **T3.3 Test suite and CI build script.**
  - Owner: DeepSeek V4.1 Flash 1214 (`opencode-go/deepseek-v4.1-flash`).
  - Work: consolidate unit tests (rewriting, cookies, OAuth helpers, request
    bridge), extension build plus WASM build script, lint and typecheck
    commands.
  - Done when: one command builds and runs all tests from a clean checkout on
    this machine.
  - Deps: T1.10, T2.10.
- **T3.4 Edge Add-ons packaging assets.**
  - Owner: deepseek flash 1214 (`opencode-go/deepseek-v4.1-flash`).
  - Work: icons, manifest metadata, store descriptions, permission
    justifications, privacy wording, stable extension key or ID instructions.
  - Done when: a zip of the production build installs in Edge and all listing
    text fields are drafted.
  - Deps: T3.1.
- **T3.5 Upstream contribution split.**
  - Owner: DeepSeek V4.1 Flash 1214 (`opencode-go/deepseek-v4.1-flash`).
  - Work: decide which Go changes go upstream, draft the discussion/issue
    required by `AGENTS.md`, split Go changes into small independent PRs.
  - Done when: a discussion draft and PR split list exist; no upstream PR is
    opened before user approval.
  - Deps: T1.5, T2.2.
- **T3.6 Final review against plan and conventions.**
  - Owner: DeepSeek V4.1 Flash 1214 (`opencode-go/deepseek-v4.1-flash`).
  - Work: full diff review, verify AGENTS.md conventions on touched Go code
    (`go fmt`, lint, tests), check milestone acceptance, unresolved risks,
    and open questions in this plan.
  - Done when: final report lists shipped scope, known gaps, and any
    remaining user actions (Entra admin toggle and private-site acceptance).
  - Deps: T3.2, T3.3, T3.4, T3.5.
- **T3.7 User acceptance checklist execution.**
  - Owner: deepseek flash 1214 (`opencode-go/deepseek-v4.1-flash`) prepares
    the checklist and records pass/fail notes supplied by the user; the user
    runs the checks.
  - Done when: real management URL setup, Entra SSO sign-in, session
    reconnect, and private-site load are recorded as pass or fail without
    committing private hostnames or content.
  - Deps: T2.10, T3.6.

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
6. **TLS trust for internal sites.** The WASM client ships only the embedded
   ISRG (Let's Encrypt) roots. Internal apps using a private CA need a reviewed
   explicit trust option; until then HTTPS sites with other chains fail closed.
   See `docs/portal-protocol.md` "TLS trust".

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
