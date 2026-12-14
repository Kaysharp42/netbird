# Local fixture web app

Tiny dependency-free web app used by browser-extension tests and manual checks
for the portal (fetch through the NetBird tunnel, sandboxed renderer, HTML/CSS
rewriting, cookies, redirects, binary responses, WebSocket). It serves only
relative URLs and contains no real hostnames; placeholder names such as
`app.internal.example` or `fixture.internal.example` appear only in docs and
comments.

## Run

Node v24, no `npm install` needed.

```powershell
node client/browser-extension/fixture/server.mjs
```

Environment variables:

- `FIXTURE_PORT`: listen port, default `8080` (`0` picks an ephemeral port).
- `FIXTURE_HOST`: bind address, default `127.0.0.1`. Use `0.0.0.0` to reach it
  from a peer over the tunnel (for example `http://app.internal.example:8080/`
  in portal checks; that hostname is a placeholder, not a real service).
- `FIXTURE_ALLOWED_ORIGIN`: exact `Origin` allowed by `/cors`, default unset
  (no cross-origin access). Set to a placeholder origin such as
  `http://portal.internal.example` to simulate allowed cross-origin requests.

## Test

```powershell
node --test client/browser-extension/fixture/test.mjs
```

The test starts the server on `127.0.0.1` with an ephemeral port and checks
every route, including WebSocket text/binary echo, ping/pong, close, and
fragmented messages.

## Routes

| Route | Method | Purpose / what it exercises |
| --- | --- | --- |
| `/` | GET | HTML page linking `/style.css`, PNG and SVG images, a relative link (`form`), an absolute-path link (`/form`), GET and POST forms, and an inline script that calls `fetch('/api/echo?from=page')`. Exercises HTML/CSS/image rewriting, link resolution, forms, and fetch shimming. |
| `/style.css` | GET | Stylesheet with `@import url("/theme.css")` and `url("/img/bg.svg")`. Exercises CSS URL and import rewriting. |
| `/theme.css` | GET | Imported stylesheet target for `/style.css`. |
| `/img/logo.png` | GET | Valid 16x16 RGB PNG generated in code. Exercises binary image responses. |
| `/img/bg.svg` | GET | Small SVG background image. Exercises SVG image responses. |
| `/api/echo` | any | JSON echo of `method`, `path`, `query`, `headers`, and UTF-8 `body`. Exercises fetch/XHR request and response plumbing. Body limit 8 MiB. |
| `/form` | GET, POST | Renders query parameters (GET) or `application/x-www-form-urlencoded` body fields (POST), HTML-escaped. Rejects other content types with 415 and other methods with 405. Exercises navigation and form submission. |
| `/binary?size=N` | GET, HEAD | Returns `N` deterministic bytes (`byte[i] = i & 0xff`) as `application/octet-stream` with an explicit `Content-Length`. Default 2 MiB (`2097152`), maximum 64 MiB (`67108864`). Invalid sizes return 400. Exercises binary-safe streaming and downloads. |
| `/cookie/set` | GET | Sets `fixture_cookie=1; HttpOnly; Path=/; SameSite=Lax` and redirects 302 to `/cookie/check`. Exercises cookie jar storage and redirect following. |
| `/cookie/check` | GET | HTML page reporting `Cookie present: yes` or `Cookie present: no`. Exercises cookie replay. |
| `/cookie/scoped` | GET | 302 to `/sub/check`, setting `fixture_strict=1; Path=/; SameSite=Strict` and `fixture_sub=1; Path=/sub; SameSite=Lax`. Exercises cookie path scoping. |
| `/cookie/multi` | GET | Sets two cookies in separate `Set-Cookie` headers (`fixture_one`, `fixture_two`) and sends `X-Multi` twice (`one`, `two`). Exercises multi-value headers. |
| `/sub/check` | GET | HTML page listing received cookies and whether `fixture_strict` and `fixture_sub` arrived. Exercises path-scoped cookie replay. |
| `/login` | GET, POST | GET renders a login form; POST accepts `application/x-www-form-urlencoded` with a non-empty `user`, sets `fixture_session` (`HttpOnly; Path=/; SameSite=Lax`), and 303 redirects to `/account`. Empty users return 400, other content types 415. Exercises login flows. |
| `/account` | GET | Requires the `fixture_session` cookie (otherwise 302 to `/login`) and shows the signed-in user plus a logout form. Exercises auth-gated navigation. |
| `/logout` | POST | Clears `fixture_session` with `Max-Age=0` and 303 redirects to `/login`. Exercises cookie clearing. |
| `/stream` | GET | Sends 10 plain-text chunks (`chunk 0`..`chunk 9`) 100 ms apart with chunked transfer encoding. Exercises streaming responses. |
| `/sse` | GET | `text/event-stream` response sending 5 events (`event 1`..`event 5`) 50 ms apart, then closing. Exercises EventSource streaming. |
| `/slow?ms=N` | GET | Delays response headers by `N` ms (default 1000, maximum 30000) before returning `slept Nms`. Exercises slow responses and timeouts. |
| `/large?size=N` | GET, HEAD | Same deterministic binary payload as `/binary`, with `Content-Disposition: attachment; filename="fixture.bin"`. Exercises download handling. |
| `/upload` | GET, POST | GET renders a `multipart/form-data` form; POST parses the multipart body manually and returns JSON `{ files: [{ filename, size, sha256 }] }`. Exercises multipart form submission. |
| `/frames` | GET | HTML page with a same-origin iframe (`/frame-child`) and a relative link (`form`) with `target="_blank"`. Exercises frames and new-tab link handling. |
| `/frame-child` | GET | HTML page loaded inside the `/frames` iframe. |
| `/spa` (and `/spa/*`) | GET | SPA-style HTML page using `history.pushState` and fetching `/api/echo?from=spa` with header `X-Fixture-Header` and `credentials: 'include'`. Exercises history and credentialed fetch shimming. |
| `/markup` | GET | HTML page with inline `<script>`, inline `style` attribute, `<base href="/img/">`, `srcset` images, and inline CSS with `@import` and `url()`. Exercises HTML/CSS rewriting. |
| `/refresh` | GET | HTML page with `<meta http-equiv="refresh" content="0; url=/">`. Exercises meta refresh rewriting. |
| `/cors` | GET, POST, OPTIONS | Returns `Access-Control-Allow-Origin` only when the request `Origin` matches `FIXTURE_ALLOWED_ORIGIN`; handles `OPTIONS` preflight with allowed methods and echoes requested headers. Exercises cross-origin behavior. |
| `/redirect?to=/path` | GET | 302 to a normalized same-origin path only. Rejects absolute URLs, protocol-relative URLs (`//...`), backslashes, and control characters with 400. Exercises redirect handling and open-redirect protection. |
| `/ws` | WebSocket | Echoes text and binary frames, replies to ping with pong, handles fragmented messages, and completes the close handshake. Max message size 16 MiB. Plain HTTP GET returns 426. Exercises the WebSocket shim. |
| anything else | any | 404 plain text. |
