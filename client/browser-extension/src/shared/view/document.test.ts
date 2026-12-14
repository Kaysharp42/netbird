import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  MAX_DOCUMENT_BYTES,
  MAX_FORM_NAMES,
  MAX_RECORDS,
  MAX_SERIALIZED_BYTES,
  MAX_STRING_BYTES,
  isBlockedParsedHost,
  parseDocument,
} from './index.ts'
import type { ParseResult, ResponseMetadata, ViewRecord, ViewRejectCode } from './index.ts'

const DOC = 'https://app.internal.example/page'
const encoder = new TextEncoder()

function htmlHeaders(extra: [string, string][] = []): ResponseMetadata {
  return {
    status: 200,
    headers: [
      ['content-type', 'text/html; charset=utf-8'],
      ['x-content-type-options', 'nosniff'],
      ...extra,
    ],
  }
}

function parseHtml(html: string, extra: [string, string][] = [], documentUrl = DOC): ParseResult {
  return parseDocument(htmlHeaders(extra), encoder.encode(html), documentUrl)
}

function assertOk(result: ParseResult) {
  assert.equal(result.ok, true, result.ok ? '' : `rejected with ${result.code}`)
  if (!result.ok) throw new Error('unreachable')
  return result
}

function assertReject(result: ParseResult, code?: ViewRejectCode): ViewRejectCode {
  assert.equal(result.ok, false, 'expected rejection')
  if (result.ok) throw new Error('unreachable')
  assert.ok(result.code.length > 0)
  if (code) assert.equal(result.code, code)
  return result.code
}

function linkResult(href: string, documentUrl = DOC): ParseResult {
  return parseHtml(`<p><a href="${href}">x</a></p>`, [], documentUrl)
}

test('supported static HTML page produces only closed records and no URLs', () => {
  const html = `<!DOCTYPE html>
<!-- ignored comment -->
<html><head><title>Home &amp; Docs</title></head><body>
<h1>Welcome</h1>
<p>Hello <span>world</span><br>second line</p>
<div><ul><li>One</li><li>Two</li></ul><ol><li>Three</li></ol></div>
<code>x = 1 &lt; 2</code>
<pre>line 1
  line 2</pre>
<hr>
</body></html>`
  const result = assertOk(parseHtml(html))
  assert.deepEqual(result.view.records, [
    { kind: 'text', text: 'Home & Docs' },
    { kind: 'text', text: 'Welcome' },
    { kind: 'text', text: 'Hello world' },
    { kind: 'text', text: 'second line' },
    { kind: 'text', text: 'One' },
    { kind: 'text', text: 'Two' },
    { kind: 'text', text: 'Three' },
    { kind: 'text', text: 'x = 1 < 2' },
    { kind: 'text', text: 'line 1\n  line 2' },
  ])
  assert.equal(result.actions.size, 0)
  assert.deepEqual(JSON.parse(result.view.serialized), result.view.records)
  assert.ok(!result.view.serialized.includes('app.internal.example'))
  assert.ok(!result.view.serialized.includes('https://'))
})

test('plain text stays text, never markup, and is not entity-decoded', () => {
  const body = '<script>alert(1)</script>\n&amp; <b>x</b>'
  const result = assertOk(
    parseDocument(
      {
        status: 200,
        headers: [
          ['content-type', 'text/plain; charset=utf-8'],
          ['x-content-type-options', 'nosniff'],
        ],
      },
      encoder.encode(body),
      DOC,
    ),
  )
  assert.deepEqual(result.view.records, [{ kind: 'text', text: body }])
  assert.equal(result.actions.size, 0)
})

test('links relative, absolute, protocol-relative and fragment references resolve same-origin', () => {
  const html = `<p>
    <a href="/a">Relative</a>
    <a href="https://app.internal.example/b?x=1&amp;y=2">Absolute</a>
    <a href="next#frag">Next</a>
    <a href="//app.internal.example/proto">Protocol relative</a>
    <a href="/q?a=1&b=2">Bare ampersand</a>
    <a href="https://APP.INTERNAL.EXAMPLE/upper">Uppercase host</a>
  </p>`
  const result = assertOk(parseHtml(html))
  assert.deepEqual(result.view.records, [
    { kind: 'link', text: 'Relative', key: 1 },
    { kind: 'link', text: 'Absolute', key: 2 },
    { kind: 'link', text: 'Next', key: 3 },
    { kind: 'link', text: 'Protocol relative', key: 4 },
    { kind: 'link', text: 'Bare ampersand', key: 5 },
    { kind: 'link', text: 'Uppercase host', key: 6 },
  ])
  assert.deepEqual(result.actions.get(1), { kind: 'link', method: 'GET', url: 'https://app.internal.example/a' })
  assert.deepEqual(result.actions.get(2), {
    kind: 'link',
    method: 'GET',
    url: 'https://app.internal.example/b?x=1&y=2',
  })
  assert.deepEqual(result.actions.get(3), { kind: 'link', method: 'GET', url: 'https://app.internal.example/next' })
  assert.deepEqual(result.actions.get(4), { kind: 'link', method: 'GET', url: 'https://app.internal.example/proto' })
  assert.deepEqual(result.actions.get(5), {
    kind: 'link',
    method: 'GET',
    url: 'https://app.internal.example/q?a=1&b=2',
  })
  assert.deepEqual(result.actions.get(6), {
    kind: 'link',
    method: 'GET',
    url: 'https://app.internal.example/upper',
  })
  assert.ok(!result.view.serialized.includes('app.internal.example'))
  assert.ok(!result.view.serialized.includes('https://'))
})

test('document URL validation and http documents', () => {
  assertReject(parseHtml('<p>x</p>', [], 'http://localhost/'), 'invalid_document_url')
  assertReject(parseHtml('<p>x</p>', [], 'ftp://app.internal.example/'), 'invalid_document_url')
  assertReject(parseHtml('<p>x</p>', [], 'https://user@app.internal.example/'), 'invalid_document_url')
  assertReject(parseHtml('<p>x</p>', [], 'https://127.0.0.1/'), 'invalid_document_url')
  assertReject(parseHtml('<p>x</p>', [], '/relative'), 'invalid_document_url')
  const httpDoc = assertOk(parseHtml('<a href="/x">x</a>', [], 'http://app.internal.example/page'))
  assert.deepEqual(httpDoc.actions.get(1), { kind: 'link', method: 'GET', url: 'http://app.internal.example/x' })
  assertReject(parseHtml('<a href="https://app.internal.example/x">x</a>', [], 'http://app.internal.example/page'), 'cross_origin')
})

test('cross-origin, unsafe schemes and authority edge cases are rejected', () => {
  const cases: [string, ViewRejectCode][] = [
    ['https://other.internal.example/x', 'cross_origin'],
    ['//other.internal.example/x', 'cross_origin'],
    ['http://app.internal.example/x', 'downgrade'],
    ['https://app.internal.example:8443/x', 'cross_origin'],
    ['https://OTHER.INTERNAL.EXAMPLE/x', 'cross_origin'],
    ['javascript:alert(1)', 'unsupported_scheme'],
    ['data:text/html,x', 'unsupported_scheme'],
    ['blob:https://app.internal.example/x', 'unsupported_scheme'],
    ['extension://abcdef/x', 'unsupported_scheme'],
    ['file:///etc/passwd', 'unsupported_scheme'],
    ['mailto:a@app.internal.example', 'unsupported_scheme'],
    ['ftp://app.internal.example/x', 'unsupported_scheme'],
    ['ws://app.internal.example/x', 'unsupported_scheme'],
    ['http://user@app.internal.example/x', 'invalid_url'],
    ['http://@app.internal.example/x', 'invalid_url'],
    ['http://app.internal.example\\x', 'invalid_url'],
    ['/a b', 'invalid_url'],
    ['/a\tb', 'invalid_url'],
    ['/a%zz', 'invalid_url'],
    ['/a%2', 'invalid_url'],
    ['https://app.internal.example./x', 'invalid_url'],
    ['https://app.internal.example:0443/x', 'invalid_url'],
    ['https://app.internal.example:/x', 'invalid_url'],
    ['https://app.internal.example:0/x', 'invalid_url'],
    ['https://app.internal.example:65536/x', 'invalid_url'],
    ['https://app.internal.example:80:80/x', 'invalid_url'],
    ['http:relative-no-slashes', 'invalid_url'],
    ['', 'invalid_url'],
    ['https://app.internal.example/a?x=&lt;', 'invalid_url'],
  ]
  for (const [href, code] of cases) {
    assertReject(linkResult(href), code)
  }
})

test('loopback, link-local, metadata, noncanonical numeric aliases and zones are rejected', () => {
  const cases: [string, ViewRejectCode][] = [
    ['https://localhost/', 'blocked_destination'],
    ['https://app.localhost/', 'blocked_destination'],
    ['https://127.0.0.1/', 'blocked_destination'],
    ['https://127.1/', 'invalid_url'],
    ['https://2130706433/', 'invalid_url'],
    ['https://0x7f000001/', 'invalid_url'],
    ['https://0177.0.0.1/', 'invalid_url'],
    ['https://0.0.0.0/', 'blocked_destination'],
    ['https://169.254.169.254/latest', 'blocked_destination'],
    ['https://100.100.100.200/', 'blocked_destination'],
    ['https://224.0.0.1/', 'blocked_destination'],
    ['https://255.255.255.255/', 'blocked_destination'],
    ['https://[::1]/', 'blocked_destination'],
    ['https://[::]/', 'blocked_destination'],
    ['https://[::ffff:127.0.0.1]/', 'blocked_destination'],
    ['https://[::ffff:169.254.169.254]/', 'blocked_destination'],
    ['https://[::ffff:0:127.0.0.1]/', 'blocked_destination'],
    ['https://[::ffff:0:169.254.169.254]/', 'blocked_destination'],
    ['https://[::ffff:0:100.100.100.200]/', 'blocked_destination'],
    ['https://[64:ff9b:1::127.0.0.1]/', 'blocked_destination'],
    ['https://[64:ff9b:1:7f00:0:100::]/', 'blocked_destination'],
    ['https://[64:ff9b:1:a9fe:a9:fe00::]/', 'blocked_destination'],
    ['https://[fe80::1]/', 'blocked_destination'],
    ['https://[febf::1]/', 'blocked_destination'],
    ['https://[fec0::1]/', 'blocked_destination'],
    ['https://[ff02::1]/', 'blocked_destination'],
    ['https://[fd00:ec2::254]/', 'blocked_destination'],
    ['https://[fd20:ce::254]/', 'blocked_destination'],
    ['https://[fe80::1%25eth0]/', 'invalid_url'],
    ['https://metadata.google.internal/', 'blocked_destination'],
    ['https://metadata.goog/', 'blocked_destination'],
    ['https://service.local/', 'blocked_destination'],
  ]
  for (const [href, code] of cases) {
    assertReject(linkResult(href), code)
  }
})

test('metadata destinations are rejected for document URLs and all action references', () => {
  const urls = [
    'https://169.254.169.254/latest/meta-data/',
    'https://100.100.100.200/latest/',
    'https://[fd00:ec2::254]/latest/',
    'https://[fd20:ce::254]/computeMetadata/',
    'https://metadata.google.internal/computeMetadata/',
    'https://metadata.goog/computeMetadata/',
  ]
  for (const url of urls) {
    assertReject(parseHtml('<p>x</p>', [], url), 'invalid_document_url')
    assertReject(parseHtml(`<a href="${url}">x</a>`), 'blocked_destination')
    assertReject(parseHtml(`<img src="${url}image.png">`), 'blocked_destination')
    assertReject(parseHtml(`<form action="${url}submit"><input name="x"></form>`), 'blocked_destination')
  }
})

test('isBlockedParsedHost fails closed on noncanonical numeric IPv4 aliases', () => {
  for (const host of [
    '127.0.0.1',
    '127.1',
    '2130706433',
    '0x7f000001',
    '0177.0.0.1',
    '1.2.3.4.5',
    'public.123',
    '::1',
    '[::ffff:0:127.0.0.1]',
    '[fd20:ce::254]',
  ]) {
    assert.equal(isBlockedParsedHost(host), true, host)
  }
  assert.equal(isBlockedParsedHost('app.internal.example'), false)
  assert.equal(isBlockedParsedHost('8.8.8.8'), false)
})

test('empty fragments are stripped from resolved link, image and form actions', () => {
  const links = assertOk(parseHtml('<a href="#">self</a><a href="/x#">x</a>'))
  assert.deepEqual(links.actions.get(1), { kind: 'link', method: 'GET', url: DOC })
  assert.deepEqual(links.actions.get(2), { kind: 'link', method: 'GET', url: 'https://app.internal.example/x' })

  const image = assertOk(parseHtml('<img src="/logo.png#" alt="logo">'))
  assert.deepEqual(image.actions.get(1), { kind: 'image', url: 'https://app.internal.example/logo.png' })

  const form = assertOk(parseHtml('<form action="/submit#"><input name="q"></form>'))
  assert.deepEqual(form.actions.get(1), { kind: 'form', method: 'GET', url: 'https://app.internal.example/submit' })

  const formSelf = assertOk(parseHtml('<form action="#"><input name="q"></form>'))
  assert.deepEqual(formSelf.actions.get(1), { kind: 'form', method: 'GET', url: DOC })

  const defaultWithEmptyFragment = assertOk(parseHtml('<form><input name="q"></form>', [], DOC + '#'))
  assert.deepEqual(defaultWithEmptyFragment.actions.get(1), { kind: 'form', method: 'GET', url: DOC })
})

test('response headers enforce status, content type, nosniff, disposition, encodings and policies', () => {
  const body = encoder.encode('<p>x</p>')
  const base: [string, string][] = [
    ['content-type', 'text/html; charset=utf-8'],
    ['x-content-type-options', 'nosniff'],
  ]
  const run = (status: number, headers: [string, string][]): ParseResult =>
    parseDocument({ status, headers }, body, DOC)

  assertReject(run(204, base), 'unsupported_status')
  assertReject(run(302, base), 'unsupported_status')
  assertReject(run(404, base), 'unsupported_status')
  assertReject(parseDocument({ status: 200.5, headers: base }, body, DOC), 'invalid_response')
  assertReject(parseDocument({ status: 200, headers: 'x' as never }, body, DOC), 'invalid_response')
  assertReject(run(200, [base[1]!]), 'unsupported_content_type')

  for (const contentType of [
    'text/html',
    'text/html; charset=latin1',
    'text/html; charset=utf8',
    'text/html; charset=utf-8; foo=bar',
    'application/xhtml+xml; charset=utf-8',
    'text/html; charset=utf-16',
    'text/html; charset=utf-8, text/html; charset=utf-8',
    '',
  ]) {
    assertReject(run(200, [['content-type', contentType], base[1]!]), 'unsupported_content_type')
  }
  assertReject(run(200, [...base, ['content-type', 'text/html; charset=utf-8']]), 'unsupported_content_type')
  assertOk(run(200, [['content-type', 'TEXT/HTML; CHARSET="UTF-8"'], base[1]!]))
  assertOk(
    parseDocument(
      { status: 200, headers: [['content-type', 'text/plain; charset=utf-8'], base[1]!] },
      encoder.encode('x'),
      DOC,
    ),
  )

  assertReject(run(200, [base[0]!]), 'missing_nosniff')
  assertReject(run(200, [base[0]!, ['x-content-type-options', 'nosniff'], ['x-content-type-options', 'nosniff']]), 'invalid_nosniff')
  assertReject(run(200, [base[0]!, ['x-content-type-options', 'sniff']]), 'invalid_nosniff')
  assertOk(run(200, [...base, ['content-disposition', 'inline']]))
  assertReject(run(200, [...base, ['content-disposition', 'attachment']]), 'attachment_disposition')
  assertReject(run(200, [...base, ['content-disposition', 'attachment; filename="a.html"']]), 'attachment_disposition')
  assertReject(run(200, [...base, ['content-disposition', 'inline; filename="a.html"']]), 'unsupported_disposition')
  assertReject(run(200, [...base, ['content-disposition', 'form-data']]), 'unsupported_disposition')
  assertReject(run(200, [...base, ['content-disposition', 'inline'], ['content-disposition', 'inline']]), 'unsupported_disposition')

  assertOk(run(200, [...base, ['content-encoding', 'identity']]))
  for (const encoding of ['gzip', 'br', 'deflate', 'identity, gzip', '']) {
    assertReject(run(200, [...base, ['content-encoding', encoding]]), 'unsupported_encoding')
  }
  assertReject(run(200, [...base, ['content-encoding', 'identity'], ['content-encoding', 'identity']]), 'unsupported_encoding')
  assertReject(run(200, [...base, ['transfer-encoding', 'chunked']]), 'unsupported_encoding')

  assertOk(run(200, [...base, ['content-length', String(body.length)]]))
  assertReject(run(200, [...base, ['content-length', String(body.length + 1)]]), 'content_length_mismatch')
  assertReject(run(200, [...base, ['content-length', '012']]), 'invalid_header')
  assertReject(run(200, [...base, ['content-length', 'abc']]), 'invalid_header')
  assertReject(run(200, [...base, ['content-length', '1'], ['content-length', '1']]), 'invalid_header')

  const policyHeaders: [string, string][] = [
    ['content-security-policy', "default-src 'none'"],
    ['content-security-policy-report-only', "default-src 'none'"],
    ['x-frame-options', 'DENY'],
    ['cross-origin-opener-policy', 'same-origin'],
    ['cross-origin-embedder-policy', 'require-corp'],
    ['cross-origin-resource-policy', 'same-origin'],
    ['origin-agent-cluster', '?1'],
    ['permissions-policy', 'camera=()'],
    ['feature-policy', "camera 'none'"],
    ['require-sri-for', 'script'],
    ['content-integrity', 'sha256-abc'],
    ['strict-transport-security', 'max-age=31536000'],
    ['alt-svc', 'h2=":443"'],
    ['refresh', '0; url=/x'],
    ['link', '</style.css>; rel=preload'],
    ['clear-site-data', '"cache"'],
    ['report-to', '{"group":"x"}'],
    ['x-xss-protection', '1; mode=block'],
  ]
  for (const [name, value] of policyHeaders) {
    assertReject(run(200, [...base, [name, value]]), 'policy_header')
  }
  assertOk(run(200, [...base, ['referrer-policy', 'no-referrer']]))
  assertReject(run(200, [...base, ['referrer-policy', 'unsafe-url']]), 'policy_header')
  assertReject(
    run(200, [...base, ['referrer-policy', 'no-referrer'], ['referrer-policy', 'no-referrer']]),
    'policy_header',
  )

  assertOk(run(200, [...base, ['set-cookie', 'sid=1; HttpOnly'], ['cache-control', 'no-store'], ['x-custom', 'ok']]))
  assertOk(run(200, [...base, ['x-empty', '']]))
  assertReject(run(200, [...base, ['Bad Name', 'x']]), 'invalid_header')
  assertReject(run(200, [...base, ['x-a', ' leading']]), 'invalid_header')
  assertReject(run(200, [...base, ['x-a', 'trailing ']]), 'invalid_header')
  assertReject(run(200, [...base, ['x-a', 'bad\nvalue']]), 'invalid_header')
  assertReject(run(200, [...base, ['x-a', 'tab\tvalue']]), 'invalid_header')
  assertReject(run(200, [...base, ['x-' + 'a'.repeat(200), 'x']]), 'invalid_header')
  assertReject(run(200, [...base, ['x-a', 'a'.repeat(8193)]]), 'invalid_header')
  const many: [string, string][] = [...base]
  for (let i = 0; i < 101; i++) many.push([`x-${i}`, 'v'])
  assertReject(run(200, many), 'invalid_header')
  const huge: [string, string][] = [...base]
  for (let i = 0; i < 5; i++) huge.push([`x-h${i}`, 'a'.repeat(8000)])
  assertReject(run(200, huge), 'invalid_header')
})

test('active, policy and unsupported markup fails closed', () => {
  const cases: [string, ViewRejectCode][] = [
    ['<script>alert(1)</script>', 'active_content'],
    ['<style>p{color:red}</style>', 'active_content'],
    ['<svg><text>x</text></svg>', 'active_content'],
    ['<iframe src="/x"></iframe>', 'active_content'],
    ['<frame src="/x">', 'active_content'],
    ['<object data="/x"></object>', 'active_content'],
    ['<embed src="/x">', 'active_content'],
    ['<template><p>x</p></template>', 'active_content'],
    ['<noscript><p>x</p></noscript>', 'active_content'],
    ['<math><mi>x</mi></math>', 'active_content'],
    ['<canvas></canvas>', 'active_content'],
    ['<video src="/x"></video>', 'active_content'],
    ['<marquee>x</marquee>', 'active_content'],
    ['<base href="/x/">', 'policy_control'],
    ['<meta charset="utf-8">', 'policy_control'],
    ['<meta http-equiv="Content-Security-Policy" content="default-src \'none\'">', 'policy_control'],
    ['<meta http-equiv="refresh" content="0;url=https://other.internal.example/">', 'policy_control'],
    ['<link rel="stylesheet" href="/x.css">', 'policy_control'],
    ['<link rel="preload" href="/x.js">', 'policy_control'],
    ['<unknown>x</unknown>', 'unsupported_markup'],
    ['<section>x</section>', 'unsupported_markup'],
    ['<strong>x</strong>', 'unsupported_markup'],
    ['<p class="x">x</p>', 'unsupported_attribute'],
    ['<p title="x">x</p>', 'unsupported_attribute'],
    ['<div id="x">x</div>', 'unsupported_attribute'],
    ['<p style="color:red">x</p>', 'unsafe_attribute'],
    ['<p onclick="alert(1)">x</p>', 'unsafe_attribute'],
    ['<img src="/x.png" onerror="alert(1)">', 'unsafe_attribute'],
    ['<img src="/x.png" srcset="/x.png 2x">', 'unsafe_attribute'],
    ['<img src="/x.png" integrity="sha256-abc">', 'unsafe_attribute'],
    ['<a href="/x" onclick="x()">x</a>', 'unsafe_attribute'],
    ['<a href="/x" target="_blank">x</a>', 'unsupported_attribute'],
    ['<form action="/x" enctype="multipart/form-data"></form>', 'unsupported_attribute'],
    ['<a href="javascript:alert(1)">x</a>', 'unsupported_scheme'],
    ['<img src="data:image/png;base64,AAAA">', 'unsupported_scheme'],
    ['<img src="blob:https://app.internal.example/x">', 'unsupported_scheme'],
    ['<input type="text" name="x">', 'unsupported_form_input'],
  ]
  for (const [html, code] of cases) {
    assertReject(parseHtml(html), code)
  }
})

test('malformed markup, comments, doctypes and entities fail closed', () => {
  const malformed = [
    '<p>unclosed',
    '<p><div></p></div>',
    '</p>',
    '<p/>',
    '<br></br>',
    '<p class=x>',
    '<p class="x>',
    '<p class="x" class="y">x</p>',
    '<p <b>x</b>',
    '< p>x</p>',
    '<!-- unclosed',
    '<!-- bad -- comment --><p>x</p>',
    '<?xml version="1.0"?><p>x</p>',
    '<![CDATA[x]]>',
    '<!DOCTYPE svg><p>x</p>',
    '<!DOCTYPE html><!DOCTYPE html><p>x</p>',
    '<p><></p>',
    '<p>x</p><',
    '<p>\u0000</p>',
    '<div>'.repeat(257) + '</div>'.repeat(257),
  ]
  for (const html of malformed) {
    assertReject(parseHtml(html), 'malformed_markup')
  }

  const badEntities = [
    '<p>&bogus;</p>',
    '<p>&amp</p>',
    '<p>&nbsp</p>',
    '<p>&#xZZ;</p>',
    '<p>&#;</p>',
    '<p>&#99999999;</p>',
    '<p>&#0;</p>',
    '<p>&#xD800;</p>',
    '<p>&#x1F;</p>',
    '<p>&constructor;</p>',
    '<p>&toString;</p>',
    '<p>&valueOf;</p>',
    '<p>&hasOwnProperty;</p>',
    '<img src="/x.png" alt="&constructor;">',
    '<img src="/x.png" alt="&toString;">',
    '<a href="/a?x=1&amp=2">x</a>',
  ]
  for (const html of badEntities) {
    assertReject(parseHtml(html), 'malformed_entity')
  }

  const accepted = assertOk(parseHtml('<p>Tom & Jerry R&D &#x1F600; &quot;ok&quot; &apos;x&apos;</p>'))
  assert.deepEqual(accepted.view.records, [{ kind: 'text', text: 'Tom & Jerry R&D 😀 "ok" \'x\'' }])
  const bareUnknown = assertOk(parseHtml('<p>&constructor</p><img src="/x.png" alt="&valueOf">'))
  assert.equal(bareUnknown.view.records[0]?.kind, 'text')
  assert.deepEqual(bareUnknown.view.records[1], { kind: 'image', alt: '&valueOf', key: 1 })
  assertOk(parseHtml('<!doctype html><p>x</p>'))
  assertOk(parseHtml('<div>'.repeat(256) + '</div>'.repeat(256)))
})

test('HTML entities become text, never markup; malformed UTF-8 is rejected', () => {
  const result = assertOk(parseHtml('<p>&lt;script&gt;alert(1)&lt;/script&gt;</p>'))
  assert.deepEqual(result.view.records, [{ kind: 'text', text: '<script>alert(1)</script>' }])
  assert.deepEqual(JSON.parse(result.view.serialized), [{ kind: 'text', text: '<script>alert(1)</script>' }])

  const quote = assertOk(parseHtml('<p>He said &quot;hi&quot; &amp; left</p>'))
  assert.deepEqual(JSON.parse(quote.view.serialized), [{ kind: 'text', text: 'He said "hi" & left' }])

  assertReject(
    parseDocument(htmlHeaders(), Uint8Array.from([0x3c, 0x70, 0x3e, 0xff, 0x3c, 0x2f, 0x70, 0x3e]), DOC),
    'invalid_utf8',
  )
  assertReject(parseDocument(htmlHeaders(), '<p>\ud800</p>', DOC), 'invalid_utf8')
  assertOk(parseDocument(htmlHeaders(), Uint8Array.from([0xef, 0xbb, 0xbf, 0x3c, 0x70, 0x3e, 0x78, 0x3c, 0x2f, 0x70, 0x3e]), DOC))
  assertOk(parseHtml('\ufeff<p>x</p>'))
})

test('forms allow only GET/POST and text inputs with unique ASCII token names', () => {
  const html = `<form action="/submit" method="POST">
    <label>Name <input name="user"></label>
    <input type="text" name="note">
    <button type="submit">Send</button>
  </form>`
  const result = assertOk(parseHtml(html))
  assert.deepEqual(result.view.records, [
    { kind: 'form', key: 1, names: ['user', 'note'] },
    { kind: 'text', text: 'Name' },
    { kind: 'text', text: 'Send' },
  ])
  assert.deepEqual(result.actions.get(1), { kind: 'form', method: 'POST', url: 'https://app.internal.example/submit' })
  assert.ok(!result.view.serialized.includes('/submit'))
  assert.ok(!result.view.serialized.includes('app.internal.example'))

  const defaults = assertOk(parseHtml('<form><input name="q"><input type="TEXT" name="page"></form>', [], DOC + '#part'))
  assert.deepEqual(defaults.view.records[0], { kind: 'form', key: 1, names: ['q', 'page'] })
  assert.deepEqual(defaults.actions.get(1), { kind: 'form', method: 'GET', url: DOC })

  const getLower = assertOk(parseHtml('<form action="search" method="get"><input name="q"></form>'))
  assert.deepEqual(getLower.actions.get(1), { kind: 'form', method: 'GET', url: 'https://app.internal.example/search' })

  const inputs = (names: string[]) => names.map((name) => `<input name="${name}">`).join('')
  const maxNames = Array.from({ length: MAX_FORM_NAMES }, (_, i) => `n${i}`)
  const maxResult = assertOk(parseHtml(`<form>${inputs(maxNames)}</form>`))
  assert.deepEqual((maxResult.view.records[0] as Extract<ViewRecord, { kind: 'form' }>).names, maxNames)
  assertReject(parseHtml(`<form>${inputs([...maxNames, 'extra'])}</form>`), 'too_many_form_names')
  assertReject(parseHtml('<form><input name="a"><input name="a"></form>'), 'duplicate_form_name')

  for (const name of ['', 'a b', 'a/b', 'a:b', 'naïve', 'a'.repeat(65)]) {
    assertReject(parseHtml(`<form><input name="${name}"></form>`), 'invalid_form_name')
  }
  assertOk(parseHtml(`<form><input name="${'a'.repeat(64)}"></form>`))
  assertOk(parseHtml('<form><input name="a.b-c_d~"></form>'))
})

test('unsupported form inputs, methods, nesting and actions are rejected', () => {
  for (const type of ['password', 'hidden', 'file', 'checkbox', 'radio', 'submit', 'email', 'number', 'search', 'image', 'reset', 'button']) {
    assertReject(parseHtml(`<form><input type="${type}" name="x"></form>`), 'unsupported_form_input')
  }
  assertReject(parseHtml('<form><input></form>'), 'invalid_form_name')
  assertReject(parseHtml('<form><input name="x" value="v"></form>'), 'unsupported_attribute')
  assertReject(parseHtml('<form method="dialog"><input name="x"></form>'), 'unsupported_form_method')
  assertReject(parseHtml('<form method="put"><input name="x"></form>'), 'unsupported_form_method')
  assertReject(parseHtml('<form><form><input name="x"></form></form>'), 'unsupported_markup')
  assertReject(parseHtml('<form><button type="button">x</button></form>'), 'unsupported_form_input')
  assertReject(parseHtml('<form><button name="go">x</button></form>'), 'unsupported_attribute')
  assertReject(parseHtml('<button type="submit">x</button>'), 'unsupported_markup')
  assertReject(parseHtml('<form action="https://other.internal.example/save"><input name="x"></form>'), 'cross_origin')
  assertReject(parseHtml('<form action="https://127.0.0.1/save"><input name="x"></form>'), 'blocked_destination')
  assertReject(parseHtml('<form action="javascript:alert(1)"><input name="x"></form>'), 'unsupported_scheme')
  assertReject(parseHtml('<form action=""><input name="x"></form>'), 'invalid_url')
})

test('images resolve same-origin and reject srcset, cross-origin, blocked and unsafe sources', () => {
  const result = assertOk(
    parseHtml(
      '<img src="/logo.png"><img src="https://app.internal.example/a.jpg" alt="A &amp; B"><img src="icons/x.png" alt="">',
    ),
  )
  assert.deepEqual(result.view.records, [
    { kind: 'image', alt: '', key: 1 },
    { kind: 'image', alt: 'A & B', key: 2 },
    { kind: 'image', alt: '', key: 3 },
  ])
  assert.deepEqual(result.actions.get(1), { kind: 'image', url: 'https://app.internal.example/logo.png' })
  assert.deepEqual(result.actions.get(2), { kind: 'image', url: 'https://app.internal.example/a.jpg' })
  assert.deepEqual(result.actions.get(3), { kind: 'image', url: 'https://app.internal.example/icons/x.png' })
  assert.ok(!result.view.serialized.includes('logo.png'))

  assertReject(parseHtml('<img>'), 'unsupported_markup')
  assertReject(parseHtml('<img src="/x.png" width="10">'), 'unsupported_attribute')
  assertReject(parseHtml('<a href="/x"><img src="/x.png"></a>'), 'unsupported_markup')
  assertOk(parseHtml('<form action="/x"><img src="/x.png" alt="x"></form>'))
  assertReject(parseHtml('<img src="https://other.internal.example/x.png">'), 'cross_origin')
  assertReject(parseHtml('<img src="//other.internal.example/x.png">'), 'cross_origin')
  assertReject(parseHtml('<img src="https://127.0.0.1/x.png">'), 'blocked_destination')
  assertReject(parseHtml('<img src="data:image/png;base64,AAAA">'), 'unsupported_scheme')
  assertReject(parseHtml(`<img src="/x.png" alt="${'a'.repeat(MAX_STRING_BYTES + 1)}">`), 'string_too_long')
})

test('size, record and string bounds are enforced; long text is chunked', () => {
  assertReject(parseDocument(htmlHeaders(), new Uint8Array(MAX_DOCUMENT_BYTES + 1), DOC), 'too_large')
  assertReject(parseDocument(htmlHeaders(), 'a'.repeat(MAX_DOCUMENT_BYTES + 1), DOC), 'too_large')
  assertReject(parseDocument(htmlHeaders(), 42 as never, DOC), 'invalid_response')

  const longText = 'a'.repeat(MAX_STRING_BYTES * 2 + 5)
  const chunked = assertOk(parseHtml(`<p>${longText}</p>`))
  assert.equal(chunked.view.records.length, 3)
  assert.deepEqual(
    chunked.view.records.map((record) => (record.kind === 'text' ? record.text.length : -1)),
    [MAX_STRING_BYTES, MAX_STRING_BYTES, 5],
  )
  assert.equal(
    chunked.view.records.map((record) => (record.kind === 'text' ? record.text : '')).join(''),
    longText,
  )

  const euros = '€'.repeat(3000)
  const split = assertOk(parseHtml(`<p>${euros}</p>`))
  assert.ok(split.view.records.length >= 2)
  for (const record of split.view.records) {
    assert.equal(record.kind, 'text')
    if (record.kind === 'text') {
      assert.ok(encoder.encode(record.text).length <= MAX_STRING_BYTES)
      assert.ok(!record.text.includes('\ufffd'))
    }
  }
  assert.equal(split.view.records.map((record) => (record.kind === 'text' ? record.text : '')).join(''), euros)

  assertReject(parseHtml(`<a href="/x">${'a'.repeat(MAX_STRING_BYTES + 1)}</a>`), 'string_too_long')

  const overLimit = Array.from({ length: MAX_RECORDS + 1 }, () => '<p>x</p>').join('')
  assertReject(parseHtml(overLimit), 'too_many_records')
  const atLimit = Array.from({ length: MAX_RECORDS }, () => '<p>x</p>').join('')
  assert.equal(assertOk(parseHtml(atLimit)).view.records.length, MAX_RECORDS)

  const serializedBomb = '"'.repeat(1_200_000)
  const bomb = parseDocument(
    {
      status: 200,
      headers: [
        ['content-type', 'text/plain; charset=utf-8'],
        ['x-content-type-options', 'nosniff'],
      ],
    },
    encoder.encode(serializedBomb),
    DOC,
  )
  assertReject(bomb, 'serialization_limit')
  assert.ok(encoder.encode(serializedBomb).length < MAX_SERIALIZED_BYTES)
})

test('keys are unique positive uint32 portal indices with validated action metadata', () => {
  const html = `<p><a href="/one">One</a></p>
    <img src="/i.png" alt="pic">
    <form action="/f" method="post"><input name="a"><button>Go</button></form>
    <p><a href="/two">Two</a></p>`
  const result = assertOk(parseHtml(html))
  const records = result.view.records
  assert.equal(records.length, 5)
  assert.deepEqual(records, [
    { kind: 'link', text: 'One', key: 1 },
    { kind: 'image', alt: 'pic', key: 2 },
    { kind: 'form', key: 3, names: ['a'] },
    { kind: 'text', text: 'Go' },
    { kind: 'link', text: 'Two', key: 4 },
  ])
  assert.deepEqual(
    records.map((record) => (record.kind === 'text' ? 0 : record.key)),
    [1, 2, 3, 0, 4],
  )
  const keys = records.flatMap((record) => (record.kind === 'text' ? [] : [record.key]))
  assert.equal(new Set(keys).size, keys.length)
  assert.ok(keys.every((key) => Number.isInteger(key) && key > 0 && key <= 0xffffffff))
  assert.equal(result.actions.size, keys.length)
  assert.deepEqual([...result.actions.keys()].sort((a, b) => a - b), keys.sort((a, b) => a - b))
  assert.deepEqual(result.actions.get(4), { kind: 'link', method: 'GET', url: 'https://app.internal.example/two' })
  assert.equal(JSON.parse(result.view.serialized).length, records.length)
  assert.ok(!result.view.serialized.includes('https://'))
  for (const record of records) {
    if (record.kind === 'text') assert.deepEqual(Object.keys(record).sort(), ['kind', 'text'])
    if (record.kind === 'link') assert.deepEqual(Object.keys(record).sort(), ['key', 'kind', 'text'])
    if (record.kind === 'image') assert.deepEqual(Object.keys(record).sort(), ['alt', 'key', 'kind'])
    if (record.kind === 'form') assert.deepEqual(Object.keys(record).sort(), ['key', 'kind', 'names'])
  }
})
