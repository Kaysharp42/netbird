import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
import crypto from 'node:crypto';
import zlib from 'node:zlib';
import { createServer } from './server.mjs';

const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
const DEFAULT_BINARY_SIZE = 2 * 1024 * 1024;
const MAX_BINARY_SIZE = 64 * 1024 * 1024;

let server;
let port;

before(async () => {
  server = createServer();
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  port = server.address().port;
});

after(async () => {
  await new Promise((resolve) => {
    server.close(() => resolve());
    server.closeAllConnections?.();
  });
});

function request(path, { method = 'GET', headers = {}, body, onData } = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        host: '127.0.0.1',
        port,
        path,
        method,
        headers,
        agent: false,
      },
      (res) => {
        const chunks = [];
        res.on('data', (chunk) => {
          chunks.push(chunk);
          if (onData) onData(chunk);
        });
        res.on('end', () => {
          const buf = Buffer.concat(chunks);
          resolve({
            status: res.statusCode,
            headers: res.headers,
            rawHeaders: res.rawHeaders,
            body: buf,
            text: () => buf.toString('utf8'),
          });
        });
      },
    );
    req.on('error', reject);
    if (body !== undefined) req.write(body);
    req.end();
  });
}

function buildMultipart(parts, boundary = 'fixture-boundary-123') {
  const chunks = [];
  for (const part of parts) {
    chunks.push(Buffer.from(`--${boundary}\r\n`));
    const filename = part.filename !== undefined ? `; filename="${part.filename}"` : '';
    let headers = `Content-Disposition: form-data; name="${part.name}"${filename}\r\n`;
    if (part.contentType) headers += `Content-Type: ${part.contentType}\r\n`;
    chunks.push(Buffer.from(headers + '\r\n'));
    chunks.push(Buffer.isBuffer(part.data) ? part.data : Buffer.from(part.data, 'utf8'));
    chunks.push(Buffer.from('\r\n'));
  }
  chunks.push(Buffer.from(`--${boundary}--\r\n`));
  return { boundary, body: Buffer.concat(chunks) };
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

function assertBinaryPattern(buf) {
  for (let i = 0; i < buf.length; i++) {
    if (buf[i] !== (i & 0xff)) {
      assert.fail(`byte ${i} is ${buf[i]}, expected ${i & 0xff}`);
    }
  }
}

function encodeClientFrame(opcode, payload, fin = true) {
  const length = payload.length;
  let headerLength = 2;
  if (length >= 126 && length < 65536) headerLength += 2;
  else if (length >= 65536) headerLength += 8;

  const maskKey = crypto.randomBytes(4);
  const frame = Buffer.alloc(headerLength + 4 + length);
  frame[0] = (fin ? 0x80 : 0) | (opcode & 0x0f);
  let offset = 2;
  if (length < 126) {
    frame[1] = 0x80 | length;
  } else if (length < 65536) {
    frame[1] = 0x80 | 126;
    frame.writeUInt16BE(length, offset);
    offset += 2;
  } else {
    frame[1] = 0x80 | 127;
    frame.writeBigUInt64BE(BigInt(length), offset);
    offset += 8;
  }
  maskKey.copy(frame, offset);
  offset += 4;
  for (let i = 0; i < length; i++) {
    frame[offset + i] = payload[i] ^ maskKey[i & 3];
  }
  return frame;
}

function parseServerFrame(buf) {
  if (buf.length < 2) return null;
  const byte0 = buf[0];
  const byte1 = buf[1];
  const fin = (byte0 & 0x80) !== 0;
  const opcode = byte0 & 0x0f;
  const masked = (byte1 & 0x80) !== 0;
  if (masked) throw new Error('server frame must not be masked');
  let length = byte1 & 0x7f;
  let offset = 2;
  if (length === 126) {
    if (buf.length < offset + 2) return null;
    length = buf.readUInt16BE(offset);
    offset += 2;
  } else if (length === 127) {
    if (buf.length < offset + 8) return null;
    const big = buf.readBigUInt64BE(offset);
    if (big > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error('server frame length too large');
    length = Number(big);
    offset += 8;
  }
  if (buf.length < offset + length) return null;
  return {
    fin,
    opcode,
    payload: Buffer.from(buf.subarray(offset, offset + length)),
    rest: buf.subarray(offset + length),
  };
}

function connectWs(path = '/ws') {
  return new Promise((resolve, reject) => {
    const socket = net.connect(port, '127.0.0.1');
    const key = crypto.randomBytes(16).toString('base64');
    const expectedAccept = crypto.createHash('sha1').update(key + WS_GUID).digest('base64');
    let upgraded = false;
    let responseBuf = Buffer.alloc(0);
    let frameBuf = Buffer.alloc(0);
    let closed = false;
    const frames = [];
    const waiters = [];
    const closeWaiters = [];
    let api;

    function deliverFrame(frame) {
      const waiter = waiters.shift();
      if (waiter) waiter.resolve(frame);
      else frames.push(frame);
    }

    function processFrames() {
      while (true) {
        const parsed = parseServerFrame(frameBuf);
        if (!parsed) return;
        frameBuf = parsed.rest;
        deliverFrame({ fin: parsed.fin, opcode: parsed.opcode, payload: parsed.payload });
      }
    }

    function failAll(err) {
      while (waiters.length > 0) waiters.shift().reject(err);
    }

    api = {
      send(opcode, payload = Buffer.alloc(0), fin = true) {
        socket.write(encodeClientFrame(opcode, payload, fin));
      },
      sendText(text, fin = true) {
        api.send(0x1, Buffer.from(text, 'utf8'), fin);
      },
      sendBinary(buf, fin = true) {
        api.send(0x2, buf, fin);
      },
      ping(payload = Buffer.alloc(0)) {
        api.send(0x9, payload);
      },
      close(code = 1000, reason = '') {
        const reasonBuf = Buffer.from(reason, 'utf8');
        const payload = Buffer.alloc(2 + reasonBuf.length);
        payload.writeUInt16BE(code, 0);
        reasonBuf.copy(payload, 2);
        api.send(0x8, payload);
      },
      nextFrame(timeoutMs = 3000) {
        if (frames.length > 0) return Promise.resolve(frames.shift());
        return new Promise((resolveFrame, rejectFrame) => {
          let timer;
          const waiter = {
            resolve: (frame) => {
              clearTimeout(timer);
              resolveFrame(frame);
            },
            reject: (err) => {
              clearTimeout(timer);
              rejectFrame(err);
            },
          };
          timer = setTimeout(() => {
            const index = waiters.indexOf(waiter);
            if (index !== -1) waiters.splice(index, 1);
            rejectFrame(new Error('timed out waiting for WebSocket frame'));
          }, timeoutMs);
          waiters.push(waiter);
        });
      },
      waitClosed(timeoutMs = 3000) {
        if (closed) return Promise.resolve();
        return new Promise((resolveClose, rejectClose) => {
          const timer = setTimeout(
            () => rejectClose(new Error('timed out waiting for WebSocket close')),
            timeoutMs,
          );
          closeWaiters.push(() => {
            clearTimeout(timer);
            resolveClose();
          });
        });
      },
      terminate() {
        socket.destroy();
      },
    };

    socket.on('connect', () => {
      socket.write(
        [
          `GET ${path} HTTP/1.1`,
          `Host: 127.0.0.1:${port}`,
          'Upgrade: websocket',
          'Connection: Upgrade',
          `Sec-WebSocket-Key: ${key}`,
          'Sec-WebSocket-Version: 13',
          '',
          '',
        ].join('\r\n'),
      );
    });

    socket.on('data', (chunk) => {
      if (!upgraded) {
        responseBuf = Buffer.concat([responseBuf, chunk]);
        const headerEnd = responseBuf.indexOf('\r\n\r\n');
        if (headerEnd === -1) return;
        const head = responseBuf.subarray(0, headerEnd).toString('utf8');
        const rest = responseBuf.subarray(headerEnd + 4);
        const lines = head.split('\r\n');
        if (!lines[0].startsWith('HTTP/1.1 101 ')) {
          reject(new Error(`unexpected handshake response: ${lines[0]}`));
          socket.destroy();
          return;
        }
        const headers = new Map();
        for (const line of lines.slice(1)) {
          const colon = line.indexOf(':');
          if (colon === -1) continue;
          headers.set(line.slice(0, colon).trim().toLowerCase(), line.slice(colon + 1).trim());
        }
        if (headers.get('sec-websocket-accept') !== expectedAccept) {
          reject(new Error('Sec-WebSocket-Accept mismatch'));
          socket.destroy();
          return;
        }
        upgraded = true;
        if (rest.length > 0) {
          frameBuf = Buffer.concat([frameBuf, rest]);
          processFrames();
        }
        resolve(api);
        return;
      }
      frameBuf = Buffer.concat([frameBuf, chunk]);
      processFrames();
    });

    socket.on('error', (err) => {
      if (!upgraded) reject(err);
      else failAll(err);
    });

    socket.on('close', () => {
      closed = true;
      while (closeWaiters.length > 0) closeWaiters.shift()();
    });
  });
}

test('GET / serves page with stylesheet, images, links, forms, and fetch script', async () => {
  const res = await request('/');
  assert.equal(res.status, 200);
  assert.match(res.headers['content-type'], /^text\/html/);
  const html = res.text();
  assert.match(html, /<link[^>]+rel="stylesheet"[^>]+href="\/style\.css"/);
  assert.match(html, /<img[^>]+src="\/img\/logo\.png"/);
  assert.match(html, /<img[^>]+src="\/img\/bg\.svg"/);
  assert.match(html, /<a[^>]+href="form"/);
  assert.match(html, /<a[^>]+href="\/form"/);
  assert.match(html, /<form[^>]+method="get"[^>]+action="\/form"/);
  assert.match(html, /<form[^>]+method="post"[^>]+action="\/form"/);
  assert.match(html, /fetch\('\/api\/echo\?from=page'\)/);
  assert.doesNotMatch(html, /https?:\/\//);
});

test('GET /style.css references image and imports theme stylesheet', async () => {
  const res = await request('/style.css');
  assert.equal(res.status, 200);
  assert.match(res.headers['content-type'], /^text\/css/);
  const css = res.text();
  assert.match(css, /@import\s+url\("\/theme\.css"\)/);
  assert.match(css, /url\("\/img\/bg\.svg"\)/);

  const imported = await request('/theme.css');
  assert.equal(imported.status, 200);
  assert.match(imported.headers['content-type'], /^text\/css/);
  assert.ok(imported.body.length > 0);
});

test('GET /img/logo.png serves a valid 16x16 RGB PNG', async () => {
  const res = await request('/img/logo.png');
  assert.equal(res.status, 200);
  assert.equal(res.headers['content-type'], 'image/png');
  const buf = res.body;
  assert.ok(buf.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])));

  let offset = 8;
  let sawIhdr = false;
  let sawIend = false;
  const idat = [];
  while (offset < buf.length) {
    assert.ok(offset + 12 <= buf.length, 'PNG chunk header fits');
    const length = buf.readUInt32BE(offset);
    const type = buf.toString('ascii', offset + 4, offset + 8);
    const data = buf.subarray(offset + 8, offset + 8 + length);
    const crc = buf.readUInt32BE(offset + 8 + length);
    assert.equal(crc, crc32(Buffer.concat([Buffer.from(type, 'ascii'), data])), `CRC for ${type}`);
    if (type === 'IHDR') {
      sawIhdr = true;
      assert.equal(data.length, 13);
      assert.equal(data.readUInt32BE(0), 16);
      assert.equal(data.readUInt32BE(4), 16);
      assert.equal(data[8], 8);
      assert.equal(data[9], 2);
      assert.equal(data[10], 0);
      assert.equal(data[11], 0);
      assert.equal(data[12], 0);
    } else if (type === 'IDAT') {
      idat.push(data);
    } else if (type === 'IEND') {
      sawIend = true;
    }
    offset += 12 + length;
  }
  assert.equal(offset, buf.length);
  assert.ok(sawIhdr && sawIend);
  assert.ok(idat.length > 0);
  const raw = zlib.inflateSync(Buffer.concat(idat));
  const stride = 1 + 16 * 3;
  assert.equal(raw.length, stride * 16);
  for (let y = 0; y < 16; y++) {
    assert.equal(raw[y * stride], 0, 'filter byte is none');
  }
});

test('GET /img/bg.svg serves an SVG image', async () => {
  const res = await request('/img/bg.svg');
  assert.equal(res.status, 200);
  assert.match(res.headers['content-type'], /^image\/svg\+xml/);
  const svg = res.text();
  assert.match(svg, /^<svg\b/);
  assert.match(svg, /<rect\b/);
  assert.match(svg, /<\/svg>\s*$/);
});

test('GET and POST /api/echo echo request details', async () => {
  const getRes = await request('/api/echo?alpha=1&beta=two', {
    headers: { 'x-fixture-header': 'present' },
  });
  assert.equal(getRes.status, 200);
  assert.match(getRes.headers['content-type'], /^application\/json/);
  const getData = JSON.parse(getRes.text());
  assert.equal(getData.method, 'GET');
  assert.equal(getData.path, '/api/echo');
  assert.deepEqual(getData.query, { alpha: '1', beta: 'two' });
  assert.equal(getData.headers['x-fixture-header'], 'present');
  assert.equal(getData.body, '');

  const postRes = await request('/api/echo?x=1', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: '{"hello":"world"}',
  });
  assert.equal(postRes.status, 200);
  const postData = JSON.parse(postRes.text());
  assert.equal(postData.method, 'POST');
  assert.equal(postData.path, '/api/echo');
  assert.deepEqual(postData.query, { x: '1' });
  assert.equal(postData.headers['content-type'], 'application/json');
  assert.equal(postData.body, '{"hello":"world"}');
});

test('/form renders GET query and POST urlencoded body with escaping', async () => {
  const getRes = await request('/form?q=hello%20world&tag=a%3Cb');
  assert.equal(getRes.status, 200);
  assert.match(getRes.headers['content-type'], /^text\/html/);
  const getHtml = getRes.text();
  assert.match(getHtml, /Method: GET/);
  assert.match(getHtml, /hello world/);
  assert.match(getHtml, /a&lt;b/);
  assert.ok(!getHtml.includes('a<b'));

  const postBody = 'name=Alice&note=%3Cscript%3E';
  const postRes = await request('/form', {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded; charset=utf-8' },
    body: postBody,
  });
  assert.equal(postRes.status, 200);
  const postHtml = postRes.text();
  assert.match(postHtml, /Method: POST/);
  assert.match(postHtml, /Alice/);
  assert.match(postHtml, /&lt;script&gt;/);
  assert.ok(!postHtml.includes('<script>'));

  const badType = await request('/form', {
    method: 'POST',
    headers: { 'content-type': 'text/plain' },
    body: 'name=Alice',
  });
  assert.equal(badType.status, 415);

  const del = await request('/form', { method: 'DELETE' });
  assert.equal(del.status, 405);
  assert.equal(del.headers.allow, 'GET, HEAD, POST');
});

test('/binary returns deterministic bytes, default size, and rejects invalid sizes', async () => {
  const custom = await request('/binary?size=1000');
  assert.equal(custom.status, 200);
  assert.equal(custom.headers['content-type'], 'application/octet-stream');
  assert.equal(custom.headers['content-length'], '1000');
  assert.equal(custom.body.length, 1000);
  assertBinaryPattern(custom.body);

  const def = await request('/binary');
  assert.equal(def.status, 200);
  assert.equal(def.headers['content-type'], 'application/octet-stream');
  assert.equal(def.headers['content-length'], String(DEFAULT_BINARY_SIZE));
  assert.equal(def.body.length, DEFAULT_BINARY_SIZE);
  assert.equal(def.body[0], 0);
  assert.equal(def.body[255], 255);
  assert.equal(def.body[256], 0);
  assert.equal(def.body[DEFAULT_BINARY_SIZE - 1], (DEFAULT_BINARY_SIZE - 1) & 0xff);
  assertBinaryPattern(def.body);

  const zero = await request('/binary?size=0');
  assert.equal(zero.status, 200);
  assert.equal(zero.headers['content-length'], '0');
  assert.equal(zero.body.length, 0);

  for (const bad of ['-1', '1.5', 'abc', '67108865', '9007199254740992', '']) {
    const res = await request(`/binary?size=${bad}`);
    assert.equal(res.status, 400, `size=${JSON.stringify(bad)} should be rejected`);
  }

  const head = await request(`/binary?size=${MAX_BINARY_SIZE}`, { method: 'HEAD' });
  assert.equal(head.status, 200);
  assert.equal(head.headers['content-type'], 'application/octet-stream');
  assert.equal(head.headers['content-length'], String(MAX_BINARY_SIZE));
  assert.equal(head.body.length, 0);
});

test('/cookie/set redirects and /cookie/check reports presence', async () => {
  const set = await request('/cookie/set');
  assert.equal(set.status, 302);
  assert.equal(set.headers.location, '/cookie/check');
  const setCookies = set.headers['set-cookie'];
  assert.ok(Array.isArray(setCookies));
  assert.equal(setCookies.length, 1);
  const cookieHeader = setCookies[0];
  assert.match(cookieHeader, /^fixture_cookie=1;/);
  assert.match(cookieHeader, /HttpOnly/);
  assert.match(cookieHeader, /Path=\//);
  assert.match(cookieHeader, /SameSite=Lax/);
  const cookiePair = cookieHeader.split(';')[0];

  const withCookie = await request('/cookie/check', {
    headers: { cookie: `other=x; ${cookiePair}` },
  });
  assert.equal(withCookie.status, 200);
  assert.match(withCookie.headers['content-type'], /^text\/html/);
  assert.match(withCookie.text(), /Cookie present: yes/);
  assert.match(withCookie.text(), /fixture_cookie=1/);

  const withoutCookie = await request('/cookie/check');
  assert.equal(withoutCookie.status, 200);
  assert.match(withoutCookie.text(), /Cookie present: no/);
});

test('/redirect only allows normalized same-origin paths', async () => {
  const ok = await request('/redirect?to=%2Fform%3Fq%3D1');
  assert.equal(ok.status, 302);
  assert.equal(ok.headers.location, '/form?q=1');

  const withHash = await request('/redirect?to=%2Fform%23section');
  assert.equal(withHash.status, 302);
  assert.equal(withHash.headers.location, '/form#section');

  const normalized = await request('/redirect?to=%2Fa%2F..%2Fform');
  assert.equal(normalized.status, 302);
  assert.equal(normalized.headers.location, '/form');

  const root = await request('/redirect?to=%2F');
  assert.equal(root.status, 302);
  assert.equal(root.headers.location, '/');

  for (const bad of [
    '',
    'http://fixture.invalid/x',
    'https://fixture.invalid/',
    '//fixture.invalid/x',
    '/\\fixture.invalid',
    'form',
    'javascript:alert(1)',
  ]) {
    const res = await request(`/redirect?to=${encodeURIComponent(bad)}`);
    assert.equal(res.status, 400, `target ${JSON.stringify(bad)} should be rejected`);
  }

  const missing = await request('/redirect');
  assert.equal(missing.status, 400);
});

test('GET /ws without upgrade returns 426, unknown route returns 404', async () => {
  const wsHttp = await request('/ws');
  assert.equal(wsHttp.status, 426);
  assert.match(wsHttp.headers.upgrade || '', /websocket/i);

  const missing = await request('/does-not-exist');
  assert.equal(missing.status, 404);
});

test('/ws echoes text, binary, ping, fragmented messages, and closes cleanly', async () => {
  const ws = await connectWs();
  try {
    ws.sendText('hello fixture');
    const text = await ws.nextFrame();
    assert.equal(text.opcode, 0x1);
    assert.equal(text.fin, true);
    assert.equal(text.payload.toString('utf8'), 'hello fixture');

    const small = Buffer.from([0, 1, 2, 3, 254, 255]);
    ws.sendBinary(small);
    const smallEcho = await ws.nextFrame();
    assert.equal(smallEcho.opcode, 0x2);
    assert.ok(smallEcho.payload.equals(small));

    const text300 = 'x'.repeat(300);
    ws.sendText(text300);
    const echo300 = await ws.nextFrame();
    assert.equal(echo300.opcode, 0x1);
    assert.equal(echo300.payload.toString('utf8'), text300);

    const big = Buffer.alloc(70000);
    for (let i = 0; i < big.length; i++) big[i] = i & 0xff;
    ws.sendBinary(big);
    const bigEcho = await ws.nextFrame();
    assert.equal(bigEcho.opcode, 0x2);
    assert.ok(bigEcho.payload.equals(big));

    ws.ping(Buffer.from('ping-payload'));
    const pong = await ws.nextFrame();
    assert.equal(pong.opcode, 0xa);
    assert.equal(pong.payload.toString('utf8'), 'ping-payload');

    ws.sendText('frag-', false);
    ws.send(0x0, Buffer.from('mented'), true);
    const fragmentEcho = await ws.nextFrame();
    assert.equal(fragmentEcho.opcode, 0x1);
    assert.equal(fragmentEcho.fin, true);
    assert.equal(fragmentEcho.payload.toString('utf8'), 'frag-mented');

    ws.close(1000, 'bye');
    const closeFrame = await ws.nextFrame();
    assert.equal(closeFrame.opcode, 0x8);
    assert.ok(closeFrame.payload.length >= 2);
    assert.equal(closeFrame.payload.readUInt16BE(0), 1000);
    await ws.waitClosed();
  } finally {
    ws.terminate();
  }
});

test('/login, /account, and /logout manage a session cookie', async () => {
  const loginPage = await request('/login');
  assert.equal(loginPage.status, 200);
  assert.match(loginPage.headers['content-type'], /^text\/html/);
  assert.match(loginPage.text(), /<form[^>]+method="post"[^>]+action="\/login"/);
  assert.match(loginPage.text(), /name="user"/);

  const noSession = await request('/account');
  assert.equal(noSession.status, 302);
  assert.equal(noSession.headers.location, '/login');

  const login = await request('/login', {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: 'user=alice',
  });
  assert.equal(login.status, 303);
  assert.equal(login.headers.location, '/account');
  const setCookies = login.headers['set-cookie'];
  assert.ok(Array.isArray(setCookies) && setCookies.length === 1);
  assert.match(setCookies[0], /^fixture_session=[^;]+;/);
  assert.match(setCookies[0], /HttpOnly/);
  assert.match(setCookies[0], /SameSite=Lax/);
  assert.match(setCookies[0], /Path=\//);
  const cookiePair = setCookies[0].split(';')[0];

  const account = await request('/account', { headers: { cookie: cookiePair } });
  assert.equal(account.status, 200);
  assert.match(account.text(), /Signed in as alice/);
  assert.match(account.text(), /<form[^>]+method="post"[^>]+action="\/logout"/);

  const emptyUser = await request('/login', {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: 'user=',
  });
  assert.equal(emptyUser.status, 400);

  const badType = await request('/login', {
    method: 'POST',
    headers: { 'content-type': 'text/plain' },
    body: 'user=alice',
  });
  assert.equal(badType.status, 415);

  const logout = await request('/logout', {
    method: 'POST',
    headers: { cookie: cookiePair },
  });
  assert.equal(logout.status, 303);
  assert.equal(logout.headers.location, '/login');
  const cleared = logout.headers['set-cookie'];
  assert.ok(Array.isArray(cleared) && cleared.length === 1);
  assert.match(cleared[0], /^fixture_session=;/);
  assert.match(cleared[0], /Max-Age=0/);
  assert.match(cleared[0], /Path=\//);
  assert.match(cleared[0], /HttpOnly/);

  const afterLogout = await request('/account', { headers: { cookie: 'fixture_session=' } });
  assert.equal(afterLogout.status, 302);
  assert.equal(afterLogout.headers.location, '/login');
});

test('/cookie/scoped sets Strict and Path=/sub cookies, /sub/check reports them', async () => {
  const set = await request('/cookie/scoped');
  assert.equal(set.status, 302);
  assert.equal(set.headers.location, '/sub/check');
  const cookies = set.headers['set-cookie'];
  assert.ok(Array.isArray(cookies) && cookies.length === 2);
  const strict = cookies.find((c) => c.startsWith('fixture_strict='));
  const sub = cookies.find((c) => c.startsWith('fixture_sub='));
  assert.ok(strict, 'strict cookie is set');
  assert.match(strict, /SameSite=Strict/);
  assert.match(strict, /Path=\//);
  assert.ok(sub, 'sub cookie is set');
  assert.match(sub, /Path=\/sub/);

  const both = await request('/sub/check', {
    headers: { cookie: 'fixture_strict=1; fixture_sub=1' },
  });
  assert.equal(both.status, 200);
  assert.match(both.text(), /fixture_strict present: yes/);
  assert.match(both.text(), /fixture_sub present: yes/);

  const onlyRoot = await request('/sub/check', { headers: { cookie: 'fixture_strict=1' } });
  assert.equal(onlyRoot.status, 200);
  assert.match(onlyRoot.text(), /fixture_strict present: yes/);
  assert.match(onlyRoot.text(), /fixture_sub present: no/);
  assert.match(onlyRoot.text(), /Cookies received: fixture_strict=1/);
});

test('/stream sends 10 chunks 100 ms apart with chunked transfer', async () => {
  const started = Date.now();
  let dataEvents = 0;
  const res = await request('/stream', {
    onData: () => {
      dataEvents += 1;
    },
  });
  const elapsed = Date.now() - started;
  assert.equal(res.status, 200);
  assert.match(res.headers['content-type'], /^text\/plain/);
  assert.equal(res.headers['content-length'], undefined);
  assert.match(res.headers['transfer-encoding'] || '', /chunked/i);
  const lines = res.text().split('\n').filter(Boolean);
  assert.equal(lines.length, 10);
  assert.deepEqual(
    lines,
    Array.from({ length: 10 }, (_, i) => `chunk ${i}`),
  );
  assert.ok(dataEvents >= 2, `expected multiple data events, got ${dataEvents}`);
  assert.ok(elapsed >= 700, `expected stream to take ~900 ms, took ${elapsed} ms`);
});

test('/sse streams 5 events and closes', async () => {
  const res = await request('/sse');
  assert.equal(res.status, 200);
  assert.match(res.headers['content-type'], /^text\/event-stream/);
  assert.equal(res.headers['cache-control'], 'no-cache');
  const blocks = res.text().split('\n\n').filter((block) => block.trim().length > 0);
  assert.equal(blocks.length, 5);
  blocks.forEach((block, index) => {
    assert.match(block, new RegExp(`id: ${index + 1}`));
    assert.match(block, new RegExp(`data: event ${index + 1}`));
  });
});

test('/slow delays response headers and validates ms', async () => {
  const started = Date.now();
  const res = await request('/slow?ms=150');
  const elapsed = Date.now() - started;
  assert.equal(res.status, 200);
  assert.equal(res.text(), 'slept 150ms\n');
  assert.ok(elapsed >= 120, `expected delay >= 120 ms, took ${elapsed} ms`);

  for (const bad of ['-1', 'abc', '30001']) {
    const invalid = await request(`/slow?ms=${bad}`);
    assert.equal(invalid.status, 400, `ms=${JSON.stringify(bad)} should be rejected`);
  }
});

test('/large serves attachment binary with deterministic bytes', async () => {
  const res = await request('/large?size=4096');
  assert.equal(res.status, 200);
  assert.equal(res.headers['content-type'], 'application/octet-stream');
  assert.equal(res.headers['content-disposition'], 'attachment; filename="fixture.bin"');
  assert.equal(res.headers['content-length'], '4096');
  assert.equal(res.body.length, 4096);
  assertBinaryPattern(res.body);

  const head = await request('/large?size=4096', { method: 'HEAD' });
  assert.equal(head.status, 200);
  assert.equal(head.headers['content-disposition'], 'attachment; filename="fixture.bin"');
  assert.equal(head.headers['content-length'], '4096');
  assert.equal(head.body.length, 0);

  const bad = await request('/large?size=nope');
  assert.equal(bad.status, 400);
});

test('/upload serves a multipart form and parses files with sizes and sha256', async () => {
  const form = await request('/upload');
  assert.equal(form.status, 200);
  assert.match(form.text(), /<form[^>]+method="post"[^>]+action="\/upload"[^>]+enctype="multipart\/form-data"/);

  const textContent = Buffer.from('hello upload\n', 'utf8');
  const binaryContent = Buffer.from([0, 1, 2, 3, 254, 255]);
  const { boundary, body } = buildMultipart([
    { name: 'note', data: 'ignored text field' },
    { name: 'file', filename: 'hello.txt', contentType: 'text/plain', data: textContent },
    { name: 'file', filename: 'data.bin', contentType: 'application/octet-stream', data: binaryContent },
  ]);
  const res = await request('/upload', {
    method: 'POST',
    headers: { 'content-type': `multipart/form-data; boundary=${boundary}` },
    body,
  });
  assert.equal(res.status, 200);
  assert.match(res.headers['content-type'], /^application\/json/);
  const data = JSON.parse(res.text());
  assert.deepEqual(data.files, [
    {
      filename: 'hello.txt',
      size: textContent.length,
      sha256: crypto.createHash('sha256').update(textContent).digest('hex'),
    },
    {
      filename: 'data.bin',
      size: binaryContent.length,
      sha256: crypto.createHash('sha256').update(binaryContent).digest('hex'),
    },
  ]);

  const badType = await request('/upload', {
    method: 'POST',
    headers: { 'content-type': 'text/plain' },
    body: 'not multipart',
  });
  assert.equal(badType.status, 415);

  const malformed = await request('/upload', {
    method: 'POST',
    headers: { 'content-type': 'multipart/form-data; boundary=fixture-boundary-123' },
    body: '--fixture-boundary-123\r\nContent-Disposition: form-data; name="file"; filename="a.txt"\r\n\r\nabc',
  });
  assert.equal(malformed.status, 400);
});

test('/frames contains same-origin iframe and relative target=_blank link', async () => {
  const res = await request('/frames');
  assert.equal(res.status, 200);
  assert.match(res.headers['content-type'], /^text\/html/);
  const html = res.text();
  assert.match(html, /<iframe[^>]+src="\/frame-child"/);
  assert.match(html, /<a[^>]+href="form"[^>]+target="_blank"/);

  const child = await request('/frame-child');
  assert.equal(child.status, 200);
  assert.match(child.headers['content-type'], /^text\/html/);
  assert.match(child.text(), /Fixture frame child/);
});

test('/spa pushes history state and fetches /api/echo with custom header and credentials', async () => {
  const res = await request('/spa');
  assert.equal(res.status, 200);
  const html = res.text();
  assert.match(html, /history\.pushState\(/);
  assert.match(html, /fetch\('\/api\/echo\?from=spa'/);
  assert.match(html, /'X-Fixture-Header': 'spa-client'/);
  assert.match(html, /credentials:\s*'include'/);

  const pushed = await request('/spa/step-1');
  assert.equal(pushed.status, 200);
  assert.match(pushed.text(), /history\.pushState\(/);
});

test('/markup exercises inline script/style, base href, srcset, and CSS import/url', async () => {
  const res = await request('/markup');
  assert.equal(res.status, 200);
  const html = res.text();
  assert.match(html, /<base href="\/img\/">/);
  assert.match(html, /<script>[\s\S]*<\/script>/);
  assert.match(html, /<h1 style="[^"]*url\('\/img\/bg\.svg'\)"/);
  assert.match(html, /<img[^>]+srcset="logo\.png 1x, bg\.svg 2x"/);
  assert.match(html, /@import\s+url\("\/theme\.css"\)/);
  assert.match(html, /url\("\/img\/bg\.svg"\)/);
});

test('/refresh serves a meta refresh to /', async () => {
  const res = await request('/refresh');
  assert.equal(res.status, 200);
  assert.match(res.headers['content-type'], /^text\/html/);
  assert.match(res.text(), /<meta http-equiv="refresh" content="0; url=\/">/);
});

test('/cookie/multi sends multiple Set-Cookie and repeated X-Multi headers', async () => {
  const res = await request('/cookie/multi');
  assert.equal(res.status, 200);
  const cookies = res.headers['set-cookie'];
  assert.ok(Array.isArray(cookies) && cookies.length === 2);
  assert.match(cookies[0], /^fixture_one=1;/);
  assert.match(cookies[1], /^fixture_two=2;/);
  assert.match(cookies[1], /HttpOnly/);
  assert.match(cookies[1], /SameSite=Strict/);
  const multi = [];
  for (let i = 0; i < res.rawHeaders.length; i += 2) {
    if (res.rawHeaders[i].toLowerCase() === 'x-multi') multi.push(res.rawHeaders[i + 1]);
  }
  assert.deepEqual(multi, ['one', 'two']);
});

async function withAllowedOrigin(value, fn) {
  const previous = process.env.FIXTURE_ALLOWED_ORIGIN;
  if (value === undefined) delete process.env.FIXTURE_ALLOWED_ORIGIN;
  else process.env.FIXTURE_ALLOWED_ORIGIN = value;
  try {
    await fn();
  } finally {
    if (previous === undefined) delete process.env.FIXTURE_ALLOWED_ORIGIN;
    else process.env.FIXTURE_ALLOWED_ORIGIN = previous;
  }
}

test('/cors returns no Allow-Origin by default', async () => {
  await withAllowedOrigin(undefined, async () => {
    const res = await request('/cors', { headers: { origin: 'http://origin.invalid' } });
    assert.equal(res.status, 200);
    assert.equal(res.headers['access-control-allow-origin'], undefined);

    const preflight = await request('/cors', {
      method: 'OPTIONS',
      headers: {
        origin: 'http://origin.invalid',
        'access-control-request-method': 'POST',
      },
    });
    assert.equal(preflight.status, 204);
    assert.equal(preflight.headers['access-control-allow-origin'], undefined);
  });
});

test('/cors allows matching Origin and handles OPTIONS preflight', async () => {
  await withAllowedOrigin('http://origin.invalid', async () => {
    const allowed = await request('/cors', {
      headers: { origin: 'http://origin.invalid' },
    });
    assert.equal(allowed.status, 200);
    assert.equal(allowed.headers['access-control-allow-origin'], 'http://origin.invalid');
    assert.equal(allowed.headers['access-control-allow-credentials'], 'true');
    assert.equal(JSON.parse(allowed.text()).allowed, true);

    const denied = await request('/cors', {
      headers: { origin: 'http://other.invalid' },
    });
    assert.equal(denied.status, 200);
    assert.equal(denied.headers['access-control-allow-origin'], undefined);
    assert.equal(JSON.parse(denied.text()).allowed, false);

    const preflight = await request('/cors', {
      method: 'OPTIONS',
      headers: {
        origin: 'http://origin.invalid',
        'access-control-request-method': 'POST',
        'access-control-request-headers': 'X-Fixture-Header',
      },
    });
    assert.equal(preflight.status, 204);
    assert.equal(preflight.headers['access-control-allow-origin'], 'http://origin.invalid');
    assert.match(preflight.headers['access-control-allow-methods'], /POST/);
    assert.match(preflight.headers['access-control-allow-headers'], /X-Fixture-Header/i);
  });
});
