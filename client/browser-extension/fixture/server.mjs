import http from 'node:http';
import crypto from 'node:crypto';
import zlib from 'node:zlib';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const DEFAULT_PORT = 8080;
const DEFAULT_HOST = '127.0.0.1';
const BINARY_DEFAULT_SIZE = 2 * 1024 * 1024;
const BINARY_MAX_SIZE = 64 * 1024 * 1024;
const ECHO_MAX_BODY = 8 * 1024 * 1024;
const FORM_MAX_BODY = 1 * 1024 * 1024;
const UPLOAD_MAX_BODY = 16 * 1024 * 1024;
const WS_MAX_MESSAGE = 16 * 1024 * 1024;
const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
// Reserved .invalid base used only to parse request URLs, never resolved.
const BASE_URL = 'http://fixture.invalid';
const COOKIE_NAME = 'fixture_cookie';
const COOKIE_VALUE = '1';
const SESSION_COOKIE = 'fixture_session';
const STREAM_CHUNKS = 10;
const STREAM_INTERVAL_MS = 100;
const SSE_EVENTS = 5;
const SSE_INTERVAL_MS = 50;
const SLOW_DEFAULT_MS = 1000;
const SLOW_MAX_MS = 30000;
const SUB_COOKIE_NAMES = ['fixture_strict', 'fixture_sub'];

const HOME_HTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Fixture home</title>
<link rel="stylesheet" href="/style.css">
</head>
<body>
<h1>Local fixture app</h1>
<p>
  <img src="/img/logo.png" alt="Fixture logo" width="16" height="16">
  <img src="/img/bg.svg" alt="Fixture background" width="32" height="32">
</p>
<nav>
  <ul>
    <li><a href="form">Relative link to form</a></li>
    <li><a href="/form">Absolute-path link to form</a></li>
    <li><a href="/cookie/set">Cookie set and check</a></li>
    <li><a href="/redirect?to=%2Fform">Same-origin redirect</a></li>
  </ul>
</nav>
<form method="get" action="/form">
  <label for="get-q">GET query</label>
  <input id="get-q" name="q" value="hello">
  <button type="submit">Submit GET</button>
</form>
<form method="post" action="/form">
  <label for="post-name">POST name</label>
  <input id="post-name" name="name" value="fixture">
  <button type="submit">Submit POST</button>
</form>
<h2>fetch('/api/echo?from=page')</h2>
<pre id="fetch-result">loading...</pre>
<script>
(async () => {
  const out = document.getElementById('fetch-result');
  try {
    const response = await fetch('/api/echo?from=page');
    const data = await response.json();
    out.textContent = JSON.stringify(data, null, 2);
  } catch (error) {
    out.textContent = 'fetch failed: ' + error;
  }
})();
</script>
</body>
</html>
`;

const LOGIN_HTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Fixture login</title>
</head>
<body>
<h1>Fixture login</h1>
<form method="post" action="/login">
  <label for="login-user">User</label>
  <input id="login-user" name="user" value="fixture-user">
  <button type="submit">Sign in</button>
</form>
<p><a href="/account">Account</a></p>
<p><a href="/">Back to fixture home</a></p>
</body>
</html>
`;

const UPLOAD_HTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Fixture upload</title>
</head>
<body>
<h1>Fixture upload</h1>
<form method="post" action="/upload" enctype="multipart/form-data">
  <label for="upload-note">Note</label>
  <input id="upload-note" name="note" value="fixture">
  <label for="upload-file">Files</label>
  <input id="upload-file" type="file" name="file" multiple>
  <button type="submit">Upload</button>
</form>
<p><a href="/">Back to fixture home</a></p>
</body>
</html>
`;

const FRAMES_HTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Fixture frames</title>
</head>
<body>
<h1>Fixture frames</h1>
<iframe src="/frame-child" title="Fixture frame" width="320" height="120"></iframe>
<p><a href="form" target="_blank" rel="noopener">Open relative form link in new tab</a></p>
<p><a href="/">Back to fixture home</a></p>
</body>
</html>
`;

const FRAME_CHILD_HTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Fixture frame child</title>
</head>
<body>
<h1>Fixture frame child</h1>
<p>This page is loaded inside an iframe.</p>
</body>
</html>
`;

const SPA_HTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Fixture SPA</title>
</head>
<body>
<h1>Fixture SPA</h1>
<button id="spa-next" type="button">Push another history state</button>
<pre id="spa-result">loading...</pre>
<script>
document.getElementById('spa-next').addEventListener('click', () => {
  history.pushState({ view: 'spa-2' }, '', '/spa/step-2');
});
history.pushState({ view: 'spa-1' }, '', '/spa/step-1');
(async () => {
  const out = document.getElementById('spa-result');
  try {
    const response = await fetch('/api/echo?from=spa', {
      credentials: 'include',
      headers: { 'X-Fixture-Header': 'spa-client' },
    });
    out.textContent = JSON.stringify(await response.json(), null, 2);
  } catch (error) {
    out.textContent = 'fetch failed: ' + error;
  }
})();
</script>
</body>
</html>
`;

const MARKUP_HTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Fixture markup</title>
<base href="/img/">
<style>
@import url("/theme.css");
.markup-box {
  background-image: url("/img/bg.svg");
  padding: 0.5rem;
}
</style>
</head>
<body>
<h1 style="color: #123456; background-image: url('/img/bg.svg')">Markup features</h1>
<div class="markup-box" style="border: 1px solid #123456">Inline style attribute</div>
<p>
  <img src="logo.png" srcset="logo.png 1x, bg.svg 2x" alt="Relative images" width="16" height="16">
</p>
<p><a href="../form">Relative link resolved via base</a></p>
<pre id="inline-result">loading...</pre>
<script>
document.getElementById('inline-result').textContent = 'inline script ran';
</script>
</body>
</html>
`;

const REFRESH_HTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="refresh" content="0; url=/">
<title>Refreshing</title>
</head>
<body>
<p>Refreshing to <a href="/">fixture home</a>.</p>
</body>
</html>
`;

const STYLE_CSS = `@import url("/theme.css");
body {
  font-family: system-ui, sans-serif;
  margin: 2rem;
  background-color: #f5f5f5;
  background-image: url("/img/bg.svg");
}
`;

const THEME_CSS = `h1 {
  color: #123456;
}
`;

const BG_SVG = `<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64" viewBox="0 0 64 64"><rect width="64" height="64" fill="#123456"/><circle cx="32" cy="32" r="20" fill="#abcdef"/></svg>
`;

const LOGO_PNG = buildLogoPng();

function escapeHtml(value) {
  return String(value)
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function crc32(buf) {
  let crc = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    crc ^= buf[i];
    for (let j = 0; j < 8; j++) {
      crc = (crc >>> 1) ^ (0xedb88320 & -(crc & 1));
    }
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function pngChunk(type, data) {
  const typeBuf = Buffer.from(type, 'ascii');
  const lengthBuf = Buffer.alloc(4);
  lengthBuf.writeUInt32BE(data.length, 0);
  const crcBuf = Buffer.alloc(4);
  crcBuf.writeUInt32BE(crc32(Buffer.concat([typeBuf, data])), 0);
  return Buffer.concat([lengthBuf, typeBuf, data, crcBuf]);
}

function buildLogoPng() {
  const width = 16;
  const height = 16;
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8;
  ihdr[9] = 2;
  ihdr[10] = 0;
  ihdr[11] = 0;
  ihdr[12] = 0;

  const stride = 1 + width * 3;
  const raw = Buffer.alloc(stride * height);
  for (let y = 0; y < height; y++) {
    const row = y * stride;
    raw[row] = 0;
    for (let x = 0; x < width; x++) {
      const offset = row + 1 + x * 3;
      raw[offset] = (x * 16) & 0xff;
      raw[offset + 1] = (y * 16) & 0xff;
      raw[offset + 2] = 128;
    }
  }

  const signature = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  return Buffer.concat([
    signature,
    pngChunk('IHDR', ihdr),
    pngChunk('IDAT', zlib.deflateSync(raw)),
    pngChunk('IEND', Buffer.alloc(0)),
  ]);
}

function sendBuffer(res, status, contentType, body, extraHeaders = {}) {
  res.writeHead(status, {
    'Content-Type': contentType,
    'Content-Length': String(body.length),
    ...extraHeaders,
  });
  if (res.req && res.req.method === 'HEAD') {
    res.end();
    return;
  }
  res.end(body);
}

function sendText(res, status, contentType, body, extraHeaders = {}) {
  sendBuffer(res, status, contentType, Buffer.from(body, 'utf8'), extraHeaders);
}

function sendHtml(res, status, html, extraHeaders = {}) {
  sendText(res, status, 'text/html; charset=utf-8', html, extraHeaders);
}

function methodNotAllowed(res, allow) {
  sendText(res, 405, 'text/plain; charset=utf-8', 'Method Not Allowed\n', { Allow: allow });
}

function readBody(req, limit) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    let settled = false;
    req.on('data', (chunk) => {
      if (settled) return;
      total += chunk.length;
      if (total > limit) {
        settled = true;
        const err = new Error('Request body too large');
        err.statusCode = 413;
        req.resume();
        reject(err);
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (settled) return;
      settled = true;
      resolve(Buffer.concat(chunks));
    });
    req.on('error', (err) => {
      if (settled) return;
      settled = true;
      reject(err);
    });
  });
}

function renderFormPage(method, params) {
  const rows = [...params.entries()]
    .map(([key, value]) => `<dt>${escapeHtml(key)}</dt><dd>${escapeHtml(value)}</dd>`)
    .join('\n');
  const fields = rows.length > 0 ? `<dl>\n${rows}\n</dl>` : '<p>No fields.</p>';
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Form result</title>
</head>
<body>
<h1>Form result</h1>
<p>Method: ${escapeHtml(method)}</p>
${fields}
<p><a href="/">Back to fixture home</a></p>
</body>
</html>
`;
}

function parseCookieHeader(header) {
  const cookies = new Map();
  if (typeof header !== 'string') return cookies;
  for (const part of header.split(';')) {
    const eq = part.indexOf('=');
    if (eq === -1) continue;
    const name = part.slice(0, eq).trim();
    const value = part.slice(eq + 1).trim();
    if (name) cookies.set(name, value);
  }
  return cookies;
}

function renderCookiePage(present, value) {
  const detail = present
    ? `<p>${escapeHtml(COOKIE_NAME)}=${escapeHtml(value ?? '')}</p>`
    : '';
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Cookie check</title>
</head>
<body>
<h1>Cookie check</h1>
<p>Cookie present: ${present ? 'yes' : 'no'}</p>
${detail}
<p><a href="/cookie/set">Set cookie</a></p>
<p><a href="/">Back to fixture home</a></p>
</body>
</html>
`;
}

function encodeSessionUser(user) {
  return Buffer.from(user, 'utf8').toString('base64url');
}

function decodeSessionUser(value) {
  if (typeof value !== 'string' || value.length === 0) return null;
  let user;
  try {
    user = Buffer.from(value, 'base64url').toString('utf8');
  } catch {
    return null;
  }
  if (user.length === 0 || encodeSessionUser(user) !== value) return null;
  return user;
}

function renderAccountPage(user) {
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Fixture account</title>
</head>
<body>
<h1>Fixture account</h1>
<p>Signed in as ${escapeHtml(user)}</p>
<form method="post" action="/logout">
  <button type="submit">Sign out</button>
</form>
<p><a href="/">Back to fixture home</a></p>
</body>
</html>
`;
}

function renderSubCookiePage(cookies) {
  const presence = SUB_COOKIE_NAMES.map(
    (name) => `<p>${name} present: ${cookies.has(name) ? 'yes' : 'no'}</p>`,
  ).join('\n');
  const pairs = [...cookies.entries()]
    .map(([name, value]) => `${escapeHtml(name)}=${escapeHtml(value)}`)
    .join(', ');
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Sub cookie check</title>
</head>
<body>
<h1>Sub cookie check</h1>
${presence}
<p>Cookies received: ${pairs.length > 0 ? pairs : 'none'}</p>
<p><a href="/cookie/scoped">Set scoped cookies</a></p>
<p><a href="/">Back to fixture home</a></p>
</body>
</html>
`;
}

function normalizeSameOriginPath(raw) {
  if (typeof raw !== 'string' || raw.length === 0) return null;
  if (!raw.startsWith('/') || raw.startsWith('//')) return null;
  if (raw.includes('\\')) return null;
  if (/[\u0000-\u001f\u007f]/.test(raw)) return null;
  let parsed;
  try {
    parsed = new URL(raw, BASE_URL);
  } catch {
    return null;
  }
  if (parsed.origin !== BASE_URL) return null;
  return parsed.pathname + parsed.search + parsed.hash;
}

function buildBinary(size) {
  const data = Buffer.allocUnsafe(size);
  for (let i = 0; i < size; i++) data[i] = i & 0xff;
  return data;
}

function resolveBinarySize(rawSize) {
  if (rawSize === null) return { size: BINARY_DEFAULT_SIZE };
  if (!/^\d+$/.test(rawSize)) {
    return { error: 'Invalid size: expected a non-negative integer\n' };
  }
  const parsed = Number(rawSize);
  if (!Number.isSafeInteger(parsed) || parsed > BINARY_MAX_SIZE) {
    return { error: `Invalid size: maximum is ${BINARY_MAX_SIZE}\n` };
  }
  return { size: parsed };
}

function parseMultipartBoundary(contentType) {
  const match = /boundary=(?:"([^"]+)"|([^;\s]+))/i.exec(contentType);
  return match ? match[1] || match[2] : null;
}

function parseMultipartFiles(body, boundary) {
  const delimiter = Buffer.from(`--${boundary}`);
  const nextDelimiter = Buffer.from(`\r\n--${boundary}`);
  const files = [];
  let pos = body.indexOf(delimiter);
  if (pos === -1) return null;

  while (pos !== -1) {
    let after = pos + delimiter.length;
    if (body[after] === 0x2d && body[after + 1] === 0x2d) break;
    if (body[after] !== 0x0d || body[after + 1] !== 0x0a) return null;
    after += 2;

    const next = body.indexOf(nextDelimiter, after);
    if (next === -1) return null;
    const part = body.subarray(after, next);
    const headerEnd = part.indexOf('\r\n\r\n');
    if (headerEnd === -1) return null;

    const headerText = part.subarray(0, headerEnd).toString('utf8');
    const content = part.subarray(headerEnd + 4);
    const disposition = headerText
      .split('\r\n')
      .find((line) => /^content-disposition:/i.test(line));
    if (!disposition) return null;

    const filenameMatch =
      /;\s*filename="((?:[^"\\]|\\.)*)"/i.exec(disposition) ||
      /;\s*filename=([^;\s]+)/i.exec(disposition);
    if (filenameMatch) {
      const filename = filenameMatch[1].replace(/\\(.)/g, '$1');
      if (filename !== '') {
        files.push({
          filename,
          size: content.length,
          sha256: crypto.createHash('sha256').update(content).digest('hex'),
        });
      }
    }
    pos = next + 2;
  }
  return files;
}

async function handleRequest(req, res) {
  const url = new URL(req.url ?? '/', BASE_URL);
  const pathname = url.pathname;

  if (pathname === '/') {
    if (req.method !== 'GET' && req.method !== 'HEAD') return methodNotAllowed(res, 'GET, HEAD');
    return sendHtml(res, 200, HOME_HTML);
  }

  if (pathname === '/style.css' || pathname === '/theme.css') {
    if (req.method !== 'GET' && req.method !== 'HEAD') return methodNotAllowed(res, 'GET, HEAD');
    return sendText(res, 200, 'text/css; charset=utf-8', pathname === '/style.css' ? STYLE_CSS : THEME_CSS);
  }

  if (pathname === '/img/logo.png') {
    if (req.method !== 'GET' && req.method !== 'HEAD') return methodNotAllowed(res, 'GET, HEAD');
    return sendBuffer(res, 200, 'image/png', LOGO_PNG);
  }

  if (pathname === '/img/bg.svg') {
    if (req.method !== 'GET' && req.method !== 'HEAD') return methodNotAllowed(res, 'GET, HEAD');
    return sendText(res, 200, 'image/svg+xml; charset=utf-8', BG_SVG);
  }

  if (pathname === '/login') {
    if (req.method === 'GET' || req.method === 'HEAD') return sendHtml(res, 200, LOGIN_HTML);
    if (req.method === 'POST') {
      const contentType = String(req.headers['content-type'] || '').split(';')[0].trim().toLowerCase();
      if (contentType !== 'application/x-www-form-urlencoded') {
        return sendText(res, 415, 'text/plain; charset=utf-8', 'Unsupported Media Type: expected application/x-www-form-urlencoded\n');
      }
      const body = await readBody(req, FORM_MAX_BODY);
      const params = new URLSearchParams(body.toString('utf8'));
      const user = (params.get('user') ?? '').trim();
      if (user.length === 0) {
        return sendText(res, 400, 'text/plain; charset=utf-8', 'Invalid login: user must be non-empty\n');
      }
      res.writeHead(303, {
        'Set-Cookie': `${SESSION_COOKIE}=${encodeSessionUser(user)}; HttpOnly; Path=/; SameSite=Lax`,
        Location: '/account',
        'Content-Length': '0',
      });
      res.end();
      return;
    }
    return methodNotAllowed(res, 'GET, HEAD, POST');
  }

  if (pathname === '/account') {
    if (req.method !== 'GET' && req.method !== 'HEAD') return methodNotAllowed(res, 'GET, HEAD');
    const cookies = parseCookieHeader(req.headers.cookie);
    const user = decodeSessionUser(cookies.get(SESSION_COOKIE));
    if (user === null) {
      res.writeHead(302, { Location: '/login', 'Content-Length': '0' });
      res.end();
      return;
    }
    return sendHtml(res, 200, renderAccountPage(user));
  }

  if (pathname === '/logout') {
    if (req.method !== 'POST') return methodNotAllowed(res, 'POST');
    res.writeHead(303, {
      'Set-Cookie': `${SESSION_COOKIE}=; HttpOnly; Path=/; SameSite=Lax; Max-Age=0`,
      Location: '/login',
      'Content-Length': '0',
    });
    res.end();
    return;
  }

  if (pathname === '/api/echo') {
    const body = await readBody(req, ECHO_MAX_BODY);
    const payload = {
      method: req.method,
      path: pathname,
      query: Object.fromEntries(url.searchParams),
      headers: req.headers,
      body: body.toString('utf8'),
    };
    return sendText(res, 200, 'application/json; charset=utf-8', JSON.stringify(payload));
  }

  if (pathname === '/form') {
    if (req.method === 'GET' || req.method === 'HEAD') {
      return sendHtml(res, 200, renderFormPage('GET', url.searchParams));
    }
    if (req.method === 'POST') {
      const contentType = String(req.headers['content-type'] || '').split(';')[0].trim().toLowerCase();
      if (contentType !== 'application/x-www-form-urlencoded') {
        return sendText(res, 415, 'text/plain; charset=utf-8', 'Unsupported Media Type: expected application/x-www-form-urlencoded\n');
      }
      const body = await readBody(req, FORM_MAX_BODY);
      return sendHtml(res, 200, renderFormPage('POST', new URLSearchParams(body.toString('utf8'))));
    }
    return methodNotAllowed(res, 'GET, HEAD, POST');
  }

  if (pathname === '/upload') {
    if (req.method === 'GET' || req.method === 'HEAD') return sendHtml(res, 200, UPLOAD_HTML);
    if (req.method === 'POST') {
      const contentType = String(req.headers['content-type'] || '');
      if (!/^multipart\/form-data/i.test(contentType)) {
        return sendText(res, 415, 'text/plain; charset=utf-8', 'Unsupported Media Type: expected multipart/form-data\n');
      }
      const boundary = parseMultipartBoundary(contentType);
      if (!boundary) {
        return sendText(res, 400, 'text/plain; charset=utf-8', 'Invalid multipart form: missing boundary\n');
      }
      const body = await readBody(req, UPLOAD_MAX_BODY);
      const files = parseMultipartFiles(body, boundary);
      if (files === null) {
        return sendText(res, 400, 'text/plain; charset=utf-8', 'Invalid multipart form body\n');
      }
      return sendText(res, 200, 'application/json; charset=utf-8', JSON.stringify({ files }));
    }
    return methodNotAllowed(res, 'GET, HEAD, POST');
  }

  if (pathname === '/frames') {
    if (req.method !== 'GET' && req.method !== 'HEAD') return methodNotAllowed(res, 'GET, HEAD');
    return sendHtml(res, 200, FRAMES_HTML);
  }

  if (pathname === '/frame-child') {
    if (req.method !== 'GET' && req.method !== 'HEAD') return methodNotAllowed(res, 'GET, HEAD');
    return sendHtml(res, 200, FRAME_CHILD_HTML);
  }

  if (pathname === '/spa' || pathname.startsWith('/spa/')) {
    if (req.method !== 'GET' && req.method !== 'HEAD') return methodNotAllowed(res, 'GET, HEAD');
    return sendHtml(res, 200, SPA_HTML);
  }

  if (pathname === '/markup') {
    if (req.method !== 'GET' && req.method !== 'HEAD') return methodNotAllowed(res, 'GET, HEAD');
    return sendHtml(res, 200, MARKUP_HTML);
  }

  if (pathname === '/refresh') {
    if (req.method !== 'GET' && req.method !== 'HEAD') return methodNotAllowed(res, 'GET, HEAD');
    return sendHtml(res, 200, REFRESH_HTML);
  }

  if (pathname === '/stream') {
    if (req.method !== 'GET' && req.method !== 'HEAD') return methodNotAllowed(res, 'GET, HEAD');
    res.writeHead(200, {
      'Content-Type': 'text/plain; charset=utf-8',
      'Cache-Control': 'no-store',
    });
    if (req.method === 'HEAD') {
      res.end();
      return;
    }
    let index = 0;
    let timer = null;
    const stop = () => {
      if (timer !== null) {
        clearTimeout(timer);
        timer = null;
      }
    };
    res.on('close', stop);
    const sendNext = () => {
      if (res.destroyed || res.writableEnded) return;
      res.write(`chunk ${index}\n`);
      index += 1;
      if (index >= STREAM_CHUNKS) {
        res.end();
        return;
      }
      timer = setTimeout(sendNext, STREAM_INTERVAL_MS);
    };
    sendNext();
    return;
  }

  if (pathname === '/sse') {
    if (req.method !== 'GET' && req.method !== 'HEAD') return methodNotAllowed(res, 'GET, HEAD');
    res.writeHead(200, {
      'Content-Type': 'text/event-stream; charset=utf-8',
      'Cache-Control': 'no-cache',
      Connection: 'keep-alive',
    });
    if (req.method === 'HEAD') {
      res.end();
      return;
    }
    let index = 0;
    let timer = null;
    const stop = () => {
      if (timer !== null) {
        clearTimeout(timer);
        timer = null;
      }
    };
    res.on('close', stop);
    const sendEvent = () => {
      if (res.destroyed || res.writableEnded) return;
      const id = index + 1;
      res.write(`id: ${id}\nevent: message\ndata: event ${id}\n\n`);
      index += 1;
      if (index >= SSE_EVENTS) {
        res.end();
        return;
      }
      timer = setTimeout(sendEvent, SSE_INTERVAL_MS);
    };
    sendEvent();
    return;
  }

  if (pathname === '/slow') {
    if (req.method !== 'GET' && req.method !== 'HEAD') return methodNotAllowed(res, 'GET, HEAD');
    const rawMs = url.searchParams.get('ms');
    let ms = SLOW_DEFAULT_MS;
    if (rawMs !== null) {
      if (!/^\d+$/.test(rawMs)) {
        return sendText(res, 400, 'text/plain; charset=utf-8', 'Invalid ms: expected a non-negative integer\n');
      }
      ms = Number(rawMs);
      if (!Number.isSafeInteger(ms) || ms > SLOW_MAX_MS) {
        return sendText(res, 400, 'text/plain; charset=utf-8', `Invalid ms: maximum is ${SLOW_MAX_MS}\n`);
      }
    }
    const timer = setTimeout(() => {
      if (res.destroyed) return;
      sendText(res, 200, 'text/plain; charset=utf-8', `slept ${ms}ms\n`);
    }, ms);
    res.on('close', () => clearTimeout(timer));
    return;
  }

  if (pathname === '/binary' || pathname === '/large') {
    if (req.method !== 'GET' && req.method !== 'HEAD') return methodNotAllowed(res, 'GET, HEAD');
    const { size, error } = resolveBinarySize(url.searchParams.get('size'));
    if (error) {
      return sendText(res, 400, 'text/plain; charset=utf-8', error);
    }
    const headers = {
      'Content-Type': 'application/octet-stream',
      'Content-Length': String(size),
      'Cache-Control': 'no-store',
    };
    if (pathname === '/large') {
      headers['Content-Disposition'] = 'attachment; filename="fixture.bin"';
    }
    res.writeHead(200, headers);
    if (req.method === 'HEAD') {
      res.end();
      return;
    }
    res.end(buildBinary(size));
  }

  if (pathname === '/cookie/set') {
    if (req.method !== 'GET' && req.method !== 'HEAD') return methodNotAllowed(res, 'GET, HEAD');
    res.writeHead(302, {
      'Set-Cookie': `${COOKIE_NAME}=${COOKIE_VALUE}; HttpOnly; Path=/; SameSite=Lax`,
      Location: '/cookie/check',
      'Content-Length': '0',
    });
    res.end();
    return;
  }

  if (pathname === '/cookie/check') {
    if (req.method !== 'GET' && req.method !== 'HEAD') return methodNotAllowed(res, 'GET, HEAD');
    const cookies = parseCookieHeader(req.headers.cookie);
    const present = cookies.has(COOKIE_NAME);
    return sendHtml(res, 200, renderCookiePage(present, cookies.get(COOKIE_NAME)));
  }

  if (pathname === '/cookie/scoped') {
    if (req.method !== 'GET' && req.method !== 'HEAD') return methodNotAllowed(res, 'GET, HEAD');
    res.writeHead(302, {
      'Set-Cookie': [
        'fixture_strict=1; Path=/; SameSite=Strict',
        'fixture_sub=1; Path=/sub; SameSite=Lax',
      ],
      Location: '/sub/check',
      'Content-Length': '0',
    });
    res.end();
    return;
  }

  if (pathname === '/sub/check') {
    if (req.method !== 'GET' && req.method !== 'HEAD') return methodNotAllowed(res, 'GET, HEAD');
    return sendHtml(res, 200, renderSubCookiePage(parseCookieHeader(req.headers.cookie)));
  }

  if (pathname === '/cookie/multi') {
    if (req.method !== 'GET' && req.method !== 'HEAD') return methodNotAllowed(res, 'GET, HEAD');
    return sendText(res, 200, 'text/plain; charset=utf-8', 'Cookies set\n', {
      'Set-Cookie': [
        'fixture_one=1; Path=/; SameSite=Lax',
        'fixture_two=2; Path=/; HttpOnly; SameSite=Strict',
      ],
      'X-Multi': ['one', 'two'],
    });
  }

  if (pathname === '/cors') {
    const allowedOrigin = process.env.FIXTURE_ALLOWED_ORIGIN || '';
    const requestOrigin = typeof req.headers.origin === 'string' ? req.headers.origin : '';
    const allowed = allowedOrigin !== '' && requestOrigin === allowedOrigin;
    const corsHeaders = { Vary: 'Origin' };
    if (allowed) {
      corsHeaders['Access-Control-Allow-Origin'] = allowedOrigin;
      corsHeaders['Access-Control-Allow-Credentials'] = 'true';
    }
    if (req.method === 'OPTIONS') {
      if (allowed) {
        corsHeaders['Access-Control-Allow-Methods'] = 'GET, POST, OPTIONS';
        corsHeaders['Access-Control-Allow-Headers'] =
          typeof req.headers['access-control-request-headers'] === 'string' &&
          req.headers['access-control-request-headers'].length > 0
            ? req.headers['access-control-request-headers']
            : 'Content-Type, X-Fixture-Header';
        corsHeaders['Access-Control-Max-Age'] = '600';
      }
      res.writeHead(204, corsHeaders);
      res.end();
      return;
    }
    if (req.method !== 'GET' && req.method !== 'POST') {
      return methodNotAllowed(res, 'GET, POST, OPTIONS');
    }
    const body = await readBody(req, ECHO_MAX_BODY);
    const payload = {
      method: req.method,
      origin: requestOrigin,
      allowed,
      body: body.toString('utf8'),
    };
    return sendText(res, 200, 'application/json; charset=utf-8', JSON.stringify(payload), corsHeaders);
  }

  if (pathname === '/redirect') {
    if (req.method !== 'GET' && req.method !== 'HEAD') return methodNotAllowed(res, 'GET, HEAD');
    const target = normalizeSameOriginPath(url.searchParams.get('to'));
    if (target === null) {
      return sendText(res, 400, 'text/plain; charset=utf-8', 'Invalid redirect target: expected a same-origin path starting with /\n');
    }
    res.writeHead(302, { Location: target, 'Content-Length': '0' });
    res.end();
    return;
  }

  if (pathname === '/ws') {
    return sendText(res, 426, 'text/plain; charset=utf-8', 'Upgrade Required: connect with WebSocket\n', {
      Upgrade: 'websocket',
      Connection: 'Upgrade',
    });
  }

  return sendText(res, 404, 'text/plain; charset=utf-8', 'Not Found\n');
}

function handleError(res, err) {
  if (res.headersSent) {
    res.destroy();
    return;
  }
  const status = err && err.statusCode ? err.statusCode : 500;
  if (status === 500) console.error(err);
  const message = status === 500 ? 'Internal fixture server error\n' : `${err.message}\n`;
  sendText(res, status, 'text/plain; charset=utf-8', message);
}

function encodeWsFrame(opcode, payload) {
  const length = payload.length;
  let headerLength;
  if (length < 126) headerLength = 2;
  else if (length < 65536) headerLength = 4;
  else headerLength = 10;

  const frame = Buffer.allocUnsafe(headerLength + length);
  frame[0] = 0x80 | (opcode & 0x0f);
  if (length < 126) {
    frame[1] = length;
  } else if (length < 65536) {
    frame[1] = 126;
    frame.writeUInt16BE(length, 2);
  } else {
    frame[1] = 127;
    frame.writeBigUInt64BE(BigInt(length), 2);
  }
  payload.copy(frame, headerLength);
  return frame;
}

function attachWebSocket(socket, head) {
  let buffer = Buffer.alloc(0);
  let closed = false;
  let fragments = [];
  let fragmentOpcode = null;
  let fragmentLength = 0;

  function sendFrame(opcode, payload) {
    if (closed || socket.destroyed) return;
    socket.write(encodeWsFrame(opcode, payload));
  }

  function finishWithClose(payload) {
    if (closed) return;
    closed = true;
    if (!socket.destroyed) {
      socket.write(encodeWsFrame(0x8, payload));
      socket.end();
    }
  }

  function protocolError(code, reason) {
    const reasonBuf = Buffer.from(reason, 'utf8');
    const payload = Buffer.alloc(2 + reasonBuf.length);
    payload.writeUInt16BE(code, 0);
    reasonBuf.copy(payload, 2);
    finishWithClose(payload);
  }

  function handleFrame(fin, opcode, payload) {
    if (opcode >= 0x8) {
      if (!fin) return protocolError(1002, 'control frames must not be fragmented');
      if (payload.length > 125) return protocolError(1002, 'control frame too large');
      if (opcode === 0x8) {
        if (payload.length === 1) return protocolError(1002, 'invalid close payload');
        finishWithClose(payload);
        return;
      }
      if (opcode === 0x9) {
        sendFrame(0xa, payload);
        return;
      }
      if (opcode === 0xa) return;
      return protocolError(1002, 'unknown control opcode');
    }

    if (opcode === 0x0) {
      if (fragmentOpcode === null) return protocolError(1002, 'unexpected continuation frame');
      fragmentLength += payload.length;
      if (fragmentLength > WS_MAX_MESSAGE) return protocolError(1009, 'message too large');
      fragments.push(payload);
      if (!fin) return;
      const message = Buffer.concat(fragments);
      const messageOpcode = fragmentOpcode;
      fragments = [];
      fragmentOpcode = null;
      fragmentLength = 0;
      sendFrame(messageOpcode, message);
      return;
    }

    if (opcode === 0x1 || opcode === 0x2) {
      if (fragmentOpcode !== null) return protocolError(1002, 'new data frame during fragmented message');
      if (fin) {
        sendFrame(opcode, payload);
        return;
      }
      fragmentOpcode = opcode;
      fragments = [payload];
      fragmentLength = payload.length;
      return;
    }

    return protocolError(1002, 'unknown opcode');
  }

  function processFrames() {
    while (!closed) {
      if (buffer.length < 2) return;
      const byte0 = buffer[0];
      const byte1 = buffer[1];
      const fin = (byte0 & 0x80) !== 0;
      const rsv = byte0 & 0x70;
      const opcode = byte0 & 0x0f;
      const masked = (byte1 & 0x80) !== 0;
      let payloadLength = byte1 & 0x7f;
      let offset = 2;

      if (rsv !== 0) return protocolError(1002, 'RSV bits are not supported');
      if (payloadLength === 126) {
        if (buffer.length < offset + 2) return;
        payloadLength = buffer.readUInt16BE(offset);
        offset += 2;
      } else if (payloadLength === 127) {
        if (buffer.length < offset + 8) return;
        const bigLength = buffer.readBigUInt64BE(offset);
        offset += 8;
        if (bigLength > BigInt(WS_MAX_MESSAGE)) return protocolError(1009, 'message too large');
        payloadLength = Number(bigLength);
      }
      if (payloadLength > WS_MAX_MESSAGE) return protocolError(1009, 'message too large');
      if (!masked) return protocolError(1002, 'client frames must be masked');
      if (buffer.length < offset + 4 + payloadLength) return;

      const maskKey = buffer.subarray(offset, offset + 4);
      offset += 4;
      const payload = Buffer.from(buffer.subarray(offset, offset + payloadLength));
      for (let i = 0; i < payload.length; i++) payload[i] ^= maskKey[i & 3];
      buffer = buffer.subarray(offset + payloadLength);
      handleFrame(fin, opcode, payload);
    }
  }

  function feed(chunk) {
    if (closed || !chunk || chunk.length === 0) return;
    buffer = buffer.length === 0 ? Buffer.from(chunk) : Buffer.concat([buffer, chunk]);
    processFrames();
  }

  socket.on('data', feed);
  socket.on('error', () => {
    closed = true;
  });
  socket.on('close', () => {
    closed = true;
    buffer = Buffer.alloc(0);
    fragments = [];
    fragmentOpcode = null;
    fragmentLength = 0;
  });

  if (head && head.length > 0) feed(head);
}

function handleUpgrade(req, socket, head) {
  let pathname = '';
  try {
    pathname = new URL(req.url ?? '/', BASE_URL).pathname;
  } catch {
    pathname = '';
  }
  const key = req.headers['sec-websocket-key'];
  const upgrade = String(req.headers.upgrade || '').toLowerCase();
  const connectionTokens = String(req.headers.connection || '')
    .toLowerCase()
    .split(',')
    .map((token) => token.trim());
  const valid =
    req.method === 'GET' &&
    pathname === '/ws' &&
    upgrade === 'websocket' &&
    connectionTokens.includes('upgrade') &&
    typeof key === 'string' &&
    key.length > 0 &&
    req.headers['sec-websocket-version'] === '13';

  if (!valid) {
    const status = pathname === '/ws' ? '400 Bad Request' : '404 Not Found';
    socket.write(`HTTP/1.1 ${status}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`);
    socket.destroy();
    return;
  }

  const accept = crypto.createHash('sha1').update(key + WS_GUID).digest('base64');
  socket.write(
    `HTTP/1.1 101 Switching Protocols\r\n` +
      `Upgrade: websocket\r\n` +
      `Connection: Upgrade\r\n` +
      `Sec-WebSocket-Accept: ${accept}\r\n\r\n`,
  );
  attachWebSocket(socket, head);
}

export function createServer() {
  const server = http.createServer((req, res) => {
    handleRequest(req, res).catch((err) => handleError(res, err));
  });
  server.on('upgrade', (req, socket, head) => {
    try {
      handleUpgrade(req, socket, head);
    } catch {
      socket.destroy();
    }
  });
  return server;
}

function parsePort(raw) {
  if (raw === undefined || raw === '') return DEFAULT_PORT;
  if (!/^\d+$/.test(raw)) throw new Error(`Invalid FIXTURE_PORT: ${raw}`);
  const port = Number(raw);
  if (!Number.isInteger(port) || port > 65535) throw new Error(`Invalid FIXTURE_PORT: ${raw}`);
  return port;
}

const isMain =
  process.argv[1] !== undefined && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isMain) {
  let port;
  try {
    port = parsePort(process.env.FIXTURE_PORT);
  } catch (err) {
    console.error(err.message);
    process.exit(1);
  }
  const host = process.env.FIXTURE_HOST || DEFAULT_HOST;
  const server = createServer();
  server.on('error', (err) => {
    console.error(`Fixture server error: ${err.message}`);
    process.exitCode = 1;
  });
  server.listen(port, host, () => {
    const address = server.address();
    const listenHost = address && typeof address === 'object' ? address.address : host;
    const listenPort = address && typeof address === 'object' ? address.port : port;
    console.log(`Fixture server listening on http://${listenHost}:${listenPort}`);
  });
}
