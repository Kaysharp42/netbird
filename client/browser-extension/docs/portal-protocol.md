# Portal protocol v2 (T2.1)

Proposed T2.2–T2.9 contract. The [threat model](threat-model.md) takes
precedence over [PLAN M2](../PLAN.md): **never strip site policies or run
downloaded code**. Static same-origin views with packaged handlers cannot
satisfy active-app acceptance. Deny unsupported operations.

The portal owns the client, policy, generations, history, cookies and handles.
Replace `messages.ts` v1; never expose `toResponseView`, raw responses or Go
errors (F-4). Keep `proxyRequest` unchanged, never a fallback (30 s, buffered
1 MiB, string body, first header value, implicit redirects).

## Go ↔ portal: one HTTP exchange

On the started client all fields are required. Portal IDs are increasing
positive safe integers across HTTP and WS, independent of renderer IDs.
Never reuse or wrap.

```ts
type Fields = [name: string, value: string][]
type Method = 'GET' | 'HEAD' | 'POST' | 'PUT' | 'PATCH' | 'DELETE'
type Request = {
  id: number; method: Method; url: string; headers: Fields
  body: Uint8Array | null; timeoutMs: number
}
type Head = { status: number; headers: Fields }
type Part = { done: false; seq: number; bytes: Uint8Array } | { done: true; seq: number }
type Failure = {
  code: 'invalid_argument' | 'blocked' | 'busy' | 'not_connected' |
        'timeout' | 'aborted' | 'network' | 'tls' | 'protocol' |
        'too_large' | 'unsupported' | 'closed'
  phase: 'validate' | 'dial' | 'headers' | 'body' | 'write' | 'close'
}
interface PortalHTTP {
  openRequest(request: Request): Promise<Head>
  readRequest(id: number): Promise<Part>
  abortRequest(id: number): void
}
```

1. Validate and snapshot input, reserve the ID and install cancellation
   **before returning the promise**, including during DNS and TLS. Reject
   duplicate opens without touching the original. Do I/O off the JS callback;
   never block the JS event loop. Copy exact bytes with `js.CopyBytesToGo/JS`,
   never strings, base64, JSON or views into WASM memory. Only fixed,
   non-shared, attached, whole-buffer `Uint8Array`s. `null` means absent;
   empty bytes mean a supplied empty body. GET/HEAD require `null`. Uploads
   are bounded, buffered and replayable, not streaming.
2. Use the `embed.Client.NewHTTPClient` netstack transport with request context,
   no browser fetch, proxy, ambient credentials, jar or automatic decompression.
   Send `Accept-Encoding: identity`; reject other content codings. Perform
   exactly one `Transport.RoundTrip` (no redirect handling, including malformed
   Location, no retry on a new path). Disable connection reuse across exchanges.
   Return final status 200–599, including HTTP errors and 3xx, after headers,
   before waiting for body. No upgrade, informational data or trailers exposed;
   reject declared trailers and fail on unexpected trailers at EOF.
3. Only read on demand. One pending read per ID; concurrent read rejects
   `busy` without consuming credit. One read returns one nonempty chunk or EOF,
   `seq` starting at 0 and increasing by one per chunk. Don't wait to fill a
   chunk. If data and EOF/error arrive together, deliver data then EOF/error
   on the next pull. HEAD, 204, 205 and 304 yield immediate EOF on first pull.
   Short bodies, framing failures and excess bytes over budget are errors,
   never successful truncation. At the cap probe for EOF with at most one
   extra byte. Reject oversized declared bodies before delivery where applicable.
4. On EOF, failure, timeout, abort or client stop, atomically retire the
   operation, cancel context, interrupt I/O, close body/connection and release
   buffers, timers and JS references. First terminal transition wins; settle
   each pending promise once. Abort is synchronous cancellation, idempotent
   even for unknown IDs; subsequent reads reject `closed`. If idle between
   pulls, portal timers surface timeout and cancel even without another read.
   Reject promises with **only** `Failure`, never throw raw strings or return
   partial success. Map unknown errors to `network` at the current phase.
   No URL, reason phrase, header, close reason, body or exception text in
   errors, logs or metrics; UI uses fixed local strings (TM-19, TM-25–28).

### Budgets

Both ends enforce byte caps (UTF-8) before allocation where possible.
Reject nonintegers, overflow and out-of-range values.

| Resource | Inclusive maximum / deadline |
| --- | --- |
| Raw and canonical URL | 8192 each |
| Header block each way, including generated fields | 100 pairs, 128/name, 8192/value, 32 KiB total counting `name: value\r\n`; cap wire headers too |
| HTTP | 8 live per client including navigation, 4 MiB upload each, 64 KiB/chunk, 64 MiB total response each, 2 MiB document, 8 MiB per buffered XHR or image |
| Portal retained site buffers | 32 MiB total including uploads, decoded images, view and pending downloads; reserve before use, no waiting queue |
| `timeoutMs` | 1–300000, portal normally 30000; absolute from open, including backpressure; whole redirect chain shares deadline |
| HTTP headers / no progress | 15000 ms to headers, 30000 ms idle after headers, reset only by delivered bytes; earlier deadline wins |
| SSE | ordinary GET with `accept: text/event-stream`, 300000 ms total, same idle and byte limits |

Go and portal watchdogs independently abort. Capacity errors: `busy`; size:
`too_large`. SSE requires 200 UTF-8 `text/event-stream`. Decode incrementally
across chunks, 64 KiB/event, no automatic reconnect.

### TLS trust

WASM has no system root store. Go verifies HTTPS through the embedded ISRG
Root X1/X2 (Let's Encrypt) trust store only. Certificates from other public CAs
or from an internal/private CA fail closed with `tls`; this is a known v2
limitation, not a browser fallback. Internal sites need a certificate chain to
an ISRG root, or a separately reviewed explicit private-CA trust option before
that path is enabled.

## Authority before I/O (TM-13, TM-15, F-5)

* Only a trusted portal address-bar action can authorize a new exact origin
  for the active view. Display the canonical destination in portal chrome.
  Bind the generation to `(scheme, canonical ASCII host, effective port)` and
  final document URL. Never take the initiator, base, credentials, permission
  or a user-gesture claim from a message. Recheck after each async boundary.
* Parse relative references against that URL in the portal, then validate the
  absolute serialization. HTTP(S) only; WS(S) only for WS, mapped to HTTP(S)
  for origin, cookie and port comparison. No mixed content or downgrade.
  Cleartext sites require explicit portal selection as HTTP; never relax
  management/IdP HTTPS. No browser host grants for sites. Reject userinfo
  (including empty `@`), controls, whitespace, backslashes, malformed escapes,
  empty host, trailing dot, zone IDs, ambiguous authority or port outside
  1–65535. Fragments stay local; reject WS fragments. Reject all other schemes,
  including extension, file, javascript, data and blob URLs from content.
* Replace `checkRequestUrl` as the sole gate. In **both** portal and Go check
  canonical scheme/host/port, disallow noncanonical numeric aliases at Go
  entry, parse IPs and unmap IPv4-mapped IPv6 before checking. Deny localhost
  and subdomains, loopback, unspecified, link-local, multicast, broadcast,
   local client/service addresses, configured control-plane/IdP endpoints and
   metadata destinations (including 169.254.169.254, 100.100.100.200 and fd00:ec2::254).
  Reject URL parser disagreement. Test shortened, integer and hex IPv4 too.
  Go must check the actual netstack destination at dial, including DNS answers,
  and dial that checked address without a second lookup, preserving original
  Host, SNI and certificate verification. Resolve protected endpoint hostnames
  through the same netstack resolver and deny target answers that share their
  addresses, so aliases and CNAMEs cannot bypass a blocked hostname. Seed saved
  IdP endpoints before reconnect and keep a malformed refresh from clearing a
  last-good list. If the dialer cannot enforce this, block that path pending a
  checked dialer. No system DNS or direct fallback. Private overlay addresses
  are expected; routes and NetBird ACLs still apply.
* v2 **denies cross-origin before DNS**, even credentialless, for fetch/XHR,
  SSE, assets, forms, redirects and WS. No CORS emulation, opaque response,
  `no-cors` escape or inferred trust from sibling domains, shared IPs or ACAO.

### Headers, cookies and redirects (TM-14, TM-16–17, F-4)

Use lowercase ASCII token names and printable ASCII values without surrounding
whitespace or controls. Preserve repeated fields as separate pairs in per-name
order (`Header.Add`, not `Set`); never comma-split `set-cookie`. Reject
ambiguous singleton fields, conflicting framing or invalid policy metadata.
Renderer request allowlist: one each of `accept`, `content-type`; no other
fields. Portal adds only virtual `origin` for unsafe methods and WS, and
eligible `cookie`; omit Referer entirely. Go accepts only this combined list,
generates authority, framing, encoding and WS handshake fields itself.
No renderer Host, Origin, Referer, Cookie, Authorization, Proxy-*, Sec-*,
hop-by-hop or method override. No HTTP auth replay or NetBird credentials.
Only `content-type`, `content-length`, `cache-control` and `last-modified`
may be copied into a fresh renderer head after policy checks. Never forward
Set-Cookie/2, auth/challenge fields, Location or raw response metadata.
No shared cache, persistent history, service worker cache or speculative loads.

* Memory-only jar partitioned by signed-in session **and exact virtual origin**,
  then host/path/name. Parse each Set-Cookie independently. Host-only cookies
  only in v2; reject Domain cookies rather than widening scope. Apply default
  directory path and boundary-aware path match, Secure over HTTPS/WSS only,
  HttpOnly, prefix rules, Max-Age before Expires, deletion and expiry before
  use. SameSite defaults Lax; None requires Secure. Only same-origin requests
  are eligible; on switches from another origin withhold cookies for the
  entire initial chain. Never upgrade a cross-site initiation on redirect.
  Reject unsupported attributes/invalid cookies, insecure Secure overwrites
  and malformed prefixes. Max 4096 bytes per cookie, 50 per origin, 200
  total; discard expired first, reject new excess. Send longest path first,
  then earliest creation. `omit` disables both sending and storing.
* Apply eligible cookies once on accepted headers, including intermediate
  redirects, only while generation/session still matches. Never expose a jar
  RPC or inject cookies into the opaque DOM. `document.cookie` is unsupported
  (even non-HttpOnly); apps needing it fail closed. Any future projection
  requires separate review and at most own-origin, path-matched non-HttpOnly
  values. Wipe on logout, reset, owner/management change, expiry or teardown.
* Portal alone follows 301/302/303/307/308 with exactly one valid Location,
  resolved against the current hop. Close the prior body, check policy and
  destination anew before the next open, use a fresh Go ID, rebuild headers
  and recompute cookies. Reject cycles, more than five follows, missing or
  duplicate Location, other 3xx and unsupported redirect modes. 301/302 POST
  and 303 except HEAD become GET without body or entity fields; otherwise
  preserve method and exact bytes. Never replay a non-replayable upload.
  On blocked redirect return `blocked`, no target or body. No auth forwarding.

## Packaged renderer and navigation (TM-7–12, TM-18, TM-48, F-3)

Frame only the packaged manifest sandbox page `renderer.html` with
`sandbox="allow-scripts"` and `referrerpolicy="no-referrer"`. Proposed release
CSP values (single lines in the manifest):

```text
extension_pages: default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; object-src 'none'; frame-src 'self'; connect-src 'self' https: wss:; base-uri 'none'; form-action 'none'
sandbox: sandbox allow-scripts; default-src 'none'; script-src 'self'; style-src 'none'; img-src blob:; connect-src 'none'; object-src 'none'; frame-src 'none'; worker-src 'none'; base-uri 'none'; form-action 'none'
```

No same-origin, forms, modals, popups, downloads or top-navigation tokens.
No WAR exposure, extension messaging or storage. Verify the bundled bootstrap
loads under opaque-origin CSP in Edge: the current module script may require
CORS. Prefer a single packaged classic bundle; if blocked, stop rather than
adding remote sources, unsafe-eval, inline exceptions or extension privileges.
[Edge MV3](https://learn.microsoft.com/en-us/microsoft-edge/extensions/developer-guide/migrate-your-extension-from-manifest-v2-to-v3#remotely-hosted-code)
requires packaged code and discusses sandboxed evaluation. A separate
[sandbox CSP](https://developer.chrome.com/docs/extensions/reference/manifest/sandbox)
could technically permit inline scripts. That proves neither store approval
for remote apps nor network isolation:
JS can attempt self-navigation; CSP `connect-src` and patched APIs cannot
prevent it. No site JS, event attributes, dynamic imports, WASM, eval, remote
CSS or code-like configuration, including code reconstructed from tunnel
bytes. Exercise shims with **packaged** fixture code only.

Before rendering, check all response policies and the full document with a
bounded, non-fetching parser (no live DOM or resource-loading `DOMParser`).
Reject documents with CSP headers or meta, framing restrictions (including
X-Frame-Options), integrity requirements, isolation policies or other controls
that cannot be honored. Never remove, relax or reinterpret them as permission.
Respect MIME, nosniff, disposition and referrer restrictions. Support only
explicit UTF-8 `text/plain` or `text/html` documents. Reject active/unknown
markup, frames, SVG, plugins, scripts, styles, CSS imports/URLs, base, refresh,
preloads, `srcset` and unsupported encodings. No raw HTML insertion anywhere.

Use a closed view format: UTF-8 JSON array of flat records, each exactly
`{kind:"text",text}`, `{kind:"link",text,key}`, `{kind:"image",alt,key}` or
`{kind:"form",key,names}`. At most 2048 records, 8192 bytes/string, 2 MiB
serialized; keys are unique positive uint32 portal indices into this
generation's validated actions. Forms support up to 32 unique ASCII token
names (64 bytes each), text inputs only. Build DOM with `createElement` and
`textContent` in the sandbox; buttons, no live URL attributes or native forms.
Image keys allow only validated same-origin PNG/JPEG, checked MIME, signature
and dimensions (4 megapixels maximum) before decode. Create image blob URLs
only in renderer and revoke on replacement/teardown. No `srcdoc`, blob or
data documents. Deny downloads until a reviewed save-only path exists:
navigation attachment only, explicit portal confirmation, bounded octet-stream
blob and generated safe filename on a portal `download` anchor. Revoke after
use or teardown. Never navigate to the blob or give its URL to the renderer.

Links (including `_blank`) and form actions are intents. Require confirmation
in trusted portal UI showing destination and method before dispatch; no
`window.open`. Encode validated fields as UTF-8 application/x-www-form-urlencoded
for GET query or POST body. No arbitrary navigation URL in messages. Keep
history in portal memory (50 GET entries maximum), no virtual URLs in extension
location, history state or logs. Back/forward/reload revalidate, never replay
POST. On accepted navigation revoke old generation **before** starting the
new request; no result goes back to the initiating document. On failure show
a fixed portal error, no raw preview.

## Document channel (TM-1, TM-2, TM-3, TM-4, TM-5, TM-6, F-6)

1. Create a fresh iframe and generation per document. Install listeners before
   insertion. Put 32 random bytes (`crypto.getRandomValues`, 64 lowercase hex)
   in the packaged URL fragment as a one-use bootstrap nonce, never a site URL
   or credential. Bootstrap creates a `MessageChannel`, retains port1 and sends
   `{v:2,type:"hello",nonce}` with port2 to `parent` using the exact packaged
   parent origin from the extension resource URL, never `"null"` or `*`.
2. Accept once within 5 s only if `event.source === currentIframe.contentWindow`,
   `event.origin === "null"`, current generation, matching nonce, exact schema
   and exactly one port. Require both hello and first packaged frame load in
   either order before sending `{v:2,type:"ready"}` on the port. Consume nonce,
   detach window message listener. Bootstrap replies `{v:2,type:"ack"}` on
   port1 within 5 s. No site data before ack. No window messages thereafter.
3. Port events do **not** authenticate via `source`/`origin`. Check the captured
   port identity, live generation and state on every message and completion.
   Never transfer additional ports. Any subsequent iframe load, handshake
   timeout, `messageerror`, frame removal, pagehide, session loss or client stop
   invalidates the generation, closes ports, cancels all HTTP/WS and timers,
   clears mappings and destroys the frame. Rebuild only with a fresh packaged
   frame and nonce. Never reply to a potentially navigated WindowProxy.

Static views may request only portal-keyed images, confirmed navigation or
form submission, and flow control for those operations. Reject renderer-selected
fetches and WebSockets before dialing. The fetch, XHR, SSE and WebSocket
contracts below are reserved for separately reviewed packaged functionality.

Parse `{v:2,type:<literal>,...listed fields}` into fresh records both ways.
Exact own fields, dense bounded arrays, no coercion or shared memory.
Transfer exact byte buffers with `postMessage(msg,[bytes.buffer])`.
Drop and count malformed, stale, unknown, duplicate or out-of-state messages
without action; close on three violations or over 256 messages/s per direction
per document (pace legitimate senders). Structured clone occurs before parsing;
these limits cannot make hostile JS safe to execute.

| Direction | type | Fields |
| --- | --- | --- |
| portal → frame | `view` | `size` (serialized view bytes); reserves local ID 0 |
| frame → portal | `fetch` | `id, url, method, headers, body, credentials` as HTTP above but URL may be relative, credentials `omit` or `same-origin` |
| frame → portal | `image` | `id, key` |
| frame → portal | `navigate` | `key, fields` (ordered `[name,value][]`, empty for link, exact form names/order, 4096 bytes/value) |
| portal → frame | `head` | `id, status, headers` (filtered; fetch/image only) |
| frame → portal | `pull` | `id, seq` |
| portal → frame | `chunk` | `id, seq, bytes` |
| portal → frame | `end` | `id, seq` |
| frame → portal | `abort` | `id` |
| portal → frame | `error` | `id, code` (Failure code only) |

IDs increase from 1 to uint32 max per port across fetch/image/WS. Map
`(generation,id)` to private Go ID. After `head` or `view`, each demand-driven
`pull` grants one `chunk` or `end`, sequential from zero, one outstanding.
ID 0 carries only the portal's validated view; validate again before display.
`end` or `error` is terminal. Cancellation sends `abort`, stops I/O and returns
`error:aborted` if live. Ignore late results. Async XHR buffers `fetch` within
cap; EventSource uses SSE fetch. Deny sync XHR, reconnect and unsupported
modes locally. Never fall back to browser APIs.

## WebSocket (T2.6)

Keep `dialWebSocket(url, protocols?, timeoutMs?)` compatible. It reads before
handlers attach and lacks bounds, Origin, protocol reporting and abort. Reuse
its dial and buffered handshake bytes behind this new API or reject `unsupported`.

```ts
interface PortalWS {
  openSocket(r: {id:number; url:string; protocols:string[]; origin:string;
                 cookie:string|null; timeoutMs:number}): Promise<{protocol:string}>
  readSocket(id:number): Promise<
    {kind:'message'; seq:number; data:string|Uint8Array} |
    {kind:'close'; code:number; reason:string; clean:boolean}>
  writeSocket(id:number, data:string|Uint8Array): Promise<void>
  closeSocket(id:number, code:number, reason:string): Promise<void>
  abortSocket(id:number): void
}
```

Same reservation, abort, failures, destination checks and cleanup as HTTP.
Only mapped same-origin WS with virtual HTTP Origin and eligible jar cookies.
No handshake redirects, compression, auth challenges or cookie mutations
(reject Set-Cookie). Require validated upgrade and selected offered protocol
or empty if none offered. At most 8 distinct ASCII tokens of 128 bytes each.
Two sockets/client; 15 s dial, 10 s write, 5 s close, 60 s idle, 5 min total.
Cap frame and reassembled message **before allocation** at 1 MiB, 64 MiB
per direction per socket. Validate text UTF-8, handle ping/pong and close in
Go; bound buffering to one complete pending message, close on overflow.

Same envelope, every message includes `id`. Additional fields:
* Frame → portal: `ws-open(url,protocols)`, `ws-pull(seq)`,
  `ws-send(seq,data)`, `ws-close(code,reason)`.
* Portal → frame: `ws-opened(protocol)`, `ws-message(seq,data)`,
  `ws-sent(seq)`, `ws-closed(code,reason,clean)`.

After open, independent zero-based sequences, one outstanding pull and one
unacknowledged send. Ack after successful write only. `data` is string or
bytes, including empty. `closeSocket` initiates graceful close, resolves
after close frame write; portal drains to peer close with one reader, no more
sends. Client code 1000 or 3000–4999, reason ≤123 UTF-8 bytes. Echo valid
peer close, report missing code as 1005 locally only. Deliver one terminal
`ws-closed` on observed close; reads discover peer close on next credit,
shim keeps one pull pending. On failure or `abort`, emit terminal `error`
instead; shim dispatches error then synthetic unclean close 1006 with empty
reason, never writes 1006 on wire. Force-close on deadline or generation loss.

## Examples and release checks

* Page: `https://app.test/` → openRequest with id 41 → 200 → readRequest(41)
  to EOF → validate view → hello + load → ready/ack → view → pull(0,0), chunk, pull(0,1), end.
* Form: navigate(key=7, fields=[["name","A B"]]) → confirm → POST `/save`
  with `name=A+B` → 303, store Secure HttpOnly cookie → GET `/home` in new job.
* Packaged adapter only: id 1 GET `/me`, same-origin → add matching cookie → filtered head
  (no Set-Cookie) → pull(1,0) → chunk `[0,255]` → pull(1,1) → end.
* XHR: fetch id 2 GET `https://other.test/` → error `blocked`, zero dials.
* Packaged adapter only: ws-open id 3 `wss://app.test/echo` → ws-opened → ws-pull seq 0 →
  ws-send seq 0 `"hi"` → ws-sent and ws-message `"hi"` → ws-close 1000 → ws-closed.

Before enabling, verify binary digests, SSE before EOF, exact limits, abort
races, DNS pinning, redirect and cookie isolation, WS framing and cleanup.
In Edge test opaque bootstrap, nonce replay, second load, malformed messages,
zero direct egress and no secrets in errors. Clone allocation remains a DoS risk.

**User decisions:** Does a static same-origin form flow suffice, or does the
target require active JS, CSS, cross-site SSO, uploads beyond cap or downloads?
Confirm distribution channel before revisiting active apps. Missing guarded
dialing, unsupported policies or failed isolation tests block affected paths.
