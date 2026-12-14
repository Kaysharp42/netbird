// Bounded, deterministic HTML tokenizer and stack parser. No DOM, DOMParser,
// resource loading or rewriting. Unsupported or active markup fails closed and
// only closed view records with portal action keys are emitted.

import {
  MAX_FORM_NAME_BYTES,
  MAX_FORM_NAMES,
  MAX_RECORDS,
  MAX_STRING_BYTES,
} from './types.ts'
import type { PortalAction, ViewRecord, ViewRejectCode } from './types.ts'
import { resolveSameOriginReference } from './url.ts'

const MAX_TAG_DEPTH = 256

const ACTIVE_TAGS = new Set([
  'script',
  'style',
  'svg',
  'math',
  'iframe',
  'frame',
  'frameset',
  'object',
  'embed',
  'applet',
  'template',
  'noscript',
  'noembed',
  'noframes',
  'xmp',
  'plaintext',
  'listing',
  'canvas',
  'audio',
  'video',
  'source',
  'track',
  'picture',
  'portal',
  'fencedframe',
  'marquee',
  'keygen',
])

const POLICY_TAGS = new Set(['meta', 'base', 'link'])

const SUPPORTED_TAGS = new Set([
  'html',
  'head',
  'body',
  'title',
  'h1',
  'h2',
  'h3',
  'h4',
  'h5',
  'h6',
  'p',
  'br',
  'div',
  'span',
  'ul',
  'ol',
  'li',
  'code',
  'pre',
  'hr',
  'a',
  'img',
  'form',
  'label',
  'button',
  'input',
])

const VOID_TAGS = new Set(['br', 'hr', 'img', 'input'])
const BLOCK_TAGS = new Set([
  'html',
  'head',
  'body',
  'title',
  'h1',
  'h2',
  'h3',
  'h4',
  'h5',
  'h6',
  'p',
  'div',
  'ul',
  'ol',
  'li',
  'pre',
])

const ALLOWED_ATTRIBUTES: Readonly<Record<string, ReadonlySet<string>>> = {
  a: new Set(['href']),
  img: new Set(['src', 'alt']),
  form: new Set(['action', 'method']),
  input: new Set(['type', 'name']),
  button: new Set(['type']),
}

const UNSAFE_ATTRIBUTES = new Set([
  'style',
  'srcdoc',
  'srcset',
  'formaction',
  'integrity',
  'nonce',
  'http-equiv',
  'crossorigin',
  'ping',
  'background',
  'poster',
  'actiontype',
  'xmlns',
  'xlink:href',
  'dynsrc',
  'lowsrc',
  'usemap',
  'ismap',
  'longdesc',
])

const FORM_NAME = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/

const ENTITIES: ReadonlyMap<string, string> = new Map([
  ['amp', '&'],
  ['lt', '<'],
  ['gt', '>'],
  ['quot', '"'],
  ['apos', "'"],
  ['nbsp', '\u00a0'],
])

class ParseReject extends Error {
  code: ViewRejectCode

  constructor(code: ViewRejectCode) {
    super(code)
    this.name = 'ParseReject'
    this.code = code
  }
}

type DecodeResult = { ok: true; text: string } | { ok: false }

function decodeEntities(raw: string): DecodeResult {
  if (!raw.includes('&')) return { ok: true, text: raw }
  let out = ''
  let i = 0
  while (i < raw.length) {
    const ch = raw[i]!
    if (ch !== '&') {
      out += ch
      i++
      continue
    }
    if (i + 1 >= raw.length) {
      out += '&'
      break
    }
    const next = raw[i + 1]!
    if (next === '#') {
      let j = i + 2
      let basis = 10
      if (raw[j] === 'x' || raw[j] === 'X') {
        basis = 16
        j++
      }
      const digitsStart = j
      while (j < raw.length) {
        const c = raw[j]!
        const isDigit = basis === 16 ? /[0-9a-fA-F]/.test(c) : c >= '0' && c <= '9'
        if (!isDigit) break
        j++
      }
      if (j === digitsStart || raw[j] !== ';') return { ok: false }
      const digits = raw.slice(digitsStart, j)
      if (digits.length > 8) return { ok: false }
      const cp = parseInt(digits, basis)
      if (!Number.isInteger(cp) || cp <= 0 || cp > 0x10ffff) return { ok: false }
      if (cp >= 0xd800 && cp <= 0xdfff) return { ok: false }
      if ((cp < 0x20 && cp !== 0x09 && cp !== 0x0a && cp !== 0x0c && cp !== 0x0d) || (cp >= 0x7f && cp <= 0x9f)) {
        return { ok: false }
      }
      out += String.fromCodePoint(cp)
      i = j + 1
      continue
    }
    if (/[A-Za-z]/.test(next)) {
      let j = i + 1
      while (j < raw.length && /[A-Za-z0-9]/.test(raw[j]!)) j++
      const name = raw.slice(i + 1, j)
      if (raw[j] === ';') {
        const value = ENTITIES.get(name)
        if (value === undefined) return { ok: false }
        out += value
        i = j + 1
        continue
      }
      // Missing semicolon on a known entity is malformed; unknown bare names
      // such as query text `&b=2` stay literal.
      if (ENTITIES.has(name)) return { ok: false }
      out += '&'
      i++
      continue
    }
    out += '&'
    i++
  }
  return { ok: true, text: out }
}

function normalizeWhitespace(text: string): string {
  return text.replace(/[ \t\r\n\f]+/g, ' ').replace(/^ +| +$/g, '')
}

function utf8LengthOfCodePoint(cp: number): number {
  if (cp <= 0x7f) return 1
  if (cp <= 0x7ff) return 2
  if (cp <= 0xffff) return 3
  return 4
}

export function splitUtf8(text: string, maxBytes: number): string[] {
  if (text.length === 0) return []
  const chunks: string[] = []
  let start = 0
  let bytes = 0
  let i = 0
  while (i < text.length) {
    const cp = text.codePointAt(i)!
    const units = cp > 0xffff ? 2 : 1
    const width = utf8LengthOfCodePoint(cp)
    if (bytes + width > maxBytes && i > start) {
      chunks.push(text.slice(start, i))
      start = i
      bytes = 0
    }
    bytes += width
    i += units
  }
  if (i > start) chunks.push(text.slice(start, i))
  return chunks
}

function isAsciiWhitespace(ch: string): boolean {
  return ch === ' ' || ch === '\t' || ch === '\r' || ch === '\n' || ch === '\f'
}

function isNameStart(ch: string): boolean {
  return (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z')
}

function isNameChar(ch: string): boolean {
  return isNameStart(ch) || (ch >= '0' && ch <= '9') || ch === '-'
}

interface FormState {
  readonly key: number
  readonly names: string[]
  readonly seen: Set<string>
}

export interface HtmlBuildResult {
  readonly records: ViewRecord[]
  readonly actions: Map<number, PortalAction>
}

export class HtmlParser {
  readonly source: string
  readonly documentUrl: URL
  index = 0
  records: ViewRecord[] = []
  actions = new Map<number, PortalAction>()
  nextKey = 1
  stack: string[] = []
  pending = ''
  preDepth = 0
  openLink: { readonly url: string; text: string } | null = null
  currentForm: FormState | null = null
  doctypeSeen = false

  constructor(source: string, documentUrl: URL) {
    this.source = source
    this.documentUrl = documentUrl
  }

  fail(code: ViewRejectCode): never {
    throw new ParseReject(code)
  }

  addRecord(record: ViewRecord): void {
    if (this.records.length >= MAX_RECORDS) this.fail('too_many_records')
    this.records.push(record)
  }

  allocKey(): number {
    const key = this.nextKey
    if (key <= 0 || key > 0xffffffff) this.fail('too_many_records')
    this.nextKey = key + 1
    return key
  }

  push(tag: string): void {
    if (this.stack.length >= MAX_TAG_DEPTH) this.fail('malformed_markup')
    this.stack.push(tag)
  }

  appendText(decoded: string): void {
    if (this.openLink) this.openLink.text += decoded
    else this.pending += decoded
  }

  emitTextRecords(text: string): void {
    for (const chunk of splitUtf8(text, MAX_STRING_BYTES)) {
      this.addRecord({ kind: 'text', text: chunk })
    }
  }

  flushPending(): void {
    if (this.pending === '') return
    const preserve = this.preDepth > 0
    const raw = this.pending
    this.pending = ''
    const text = preserve ? raw : normalizeWhitespace(raw)
    if (text === '') return
    this.emitTextRecords(text)
  }

  decode(raw: string): string {
    const decoded = decodeEntities(raw)
    if (!decoded.ok) this.fail('malformed_entity')
    return decoded.text
  }

  parseName(): string {
    const source = this.source
    if (this.index >= source.length || !isNameStart(source[this.index]!)) this.fail('malformed_markup')
    const start = this.index
    this.index++
    while (this.index < source.length && isNameChar(source[this.index]!)) this.index++
    return source.slice(start, this.index).toLowerCase()
  }

  skipWhitespace(): void {
    while (this.index < this.source.length && isAsciiWhitespace(this.source[this.index]!)) this.index++
  }

  parseAttributes(): { attrs: Map<string, string>; selfClosing: boolean } {
    const source = this.source
    const attrs = new Map<string, string>()
    let selfClosing = false
    while (true) {
      this.skipWhitespace()
      if (this.index >= source.length) this.fail('malformed_markup')
      const ch = source[this.index]!
      if (ch === '>') {
        this.index++
        break
      }
      if (ch === '/') {
        if (source[this.index + 1] !== '>') this.fail('malformed_markup')
        this.index += 2
        selfClosing = true
        break
      }
      if (!isNameStart(ch)) this.fail('malformed_markup')
      const nameStart = this.index
      this.index++
      while (this.index < source.length && (isNameChar(source[this.index]!) || source[this.index] === '_')) {
        this.index++
      }
      const rawName = source.slice(nameStart, this.index)
      this.skipWhitespace()
      if (source[this.index] !== '=') this.fail('malformed_markup')
      this.index++
      this.skipWhitespace()
      const quote = source[this.index]
      if (quote !== '"' && quote !== "'") this.fail('malformed_markup')
      this.index++
      const valueStart = this.index
      while (this.index < source.length && source[this.index] !== quote) {
        if (source[this.index] === '<') this.fail('malformed_markup')
        this.index++
      }
      if (this.index >= source.length) this.fail('malformed_markup')
      const rawValue = source.slice(valueStart, this.index)
      this.index++
      const name = rawName.toLowerCase()
      if (attrs.has(name)) this.fail('malformed_markup')
      attrs.set(name, this.decode(rawValue))
    }
    return { attrs, selfClosing }
  }

  validateAttributes(tag: string, attrs: Map<string, string>): void {
    const allowed = ALLOWED_ATTRIBUTES[tag]
    for (const name of attrs.keys()) {
      if (allowed?.has(name)) continue
      if (name.startsWith('on') || UNSAFE_ATTRIBUTES.has(name)) this.fail('unsafe_attribute')
      this.fail('unsupported_attribute')
    }
  }

  resolveReference(raw: string): string {
    const resolved = resolveSameOriginReference(raw, this.documentUrl)
    if (!resolved.ok) this.fail(resolved.code)
    return resolved.canonical
  }

  parseComment(): void {
    const end = this.source.indexOf('-->', this.index + 4)
    if (end < 0) this.fail('malformed_markup')
    const inner = this.source.slice(this.index + 4, end)
    if (inner.includes('--') || inner.endsWith('-')) this.fail('malformed_markup')
    this.index = end + 3
  }

  parseDoctype(): void {
    if (this.doctypeSeen) this.fail('malformed_markup')
    const source = this.source
    const keywordEnd = this.index + 9
    if (source.slice(this.index, keywordEnd).toLowerCase() !== '<!doctype') this.fail('malformed_markup')
    if (keywordEnd >= source.length || !isAsciiWhitespace(source[keywordEnd]!)) this.fail('malformed_markup')
    this.index = keywordEnd
    this.skipWhitespace()
    if (source.slice(this.index, this.index + 4).toLowerCase() !== 'html') this.fail('malformed_markup')
    this.index += 4
    this.skipWhitespace()
    if (source[this.index] !== '>') this.fail('malformed_markup')
    this.index++
    this.doctypeSeen = true
  }

  handleStartTag(tag: string, attrs: Map<string, string>, selfClosing: boolean): void {
    if (this.openLink !== null && tag !== 'span' && tag !== 'code') this.fail('unsupported_markup')
    if (selfClosing && !VOID_TAGS.has(tag)) this.fail('malformed_markup')

    switch (tag) {
      case 'a': {
        const href = attrs.get('href')
        if (href === undefined) this.fail('unsupported_markup')
        const url = this.resolveReference(href)
        this.flushPending()
        this.push(tag)
        this.openLink = { url, text: '' }
        return
      }
      case 'img': {
        const src = attrs.get('src')
        if (src === undefined) this.fail('unsupported_markup')
        const alt = attrs.get('alt') ?? ''
        if (new TextEncoder().encode(alt).length > MAX_STRING_BYTES) this.fail('string_too_long')
        const url = this.resolveReference(src)
        this.flushPending()
        const key = this.allocKey()
        this.actions.set(key, { kind: 'image', url })
        this.addRecord({ kind: 'image', alt, key })
        return
      }
      case 'form': {
        if (this.currentForm !== null) this.fail('unsupported_markup')
        const actionValue = attrs.get('action')
        let actionUrl: string
        if (actionValue === undefined) {
          const base = new URL(this.documentUrl.href)
          base.hash = ''
          actionUrl = base.href
        } else {
          actionUrl = this.resolveReference(actionValue)
        }
        let method: 'GET' | 'POST' = 'GET'
        const methodValue = attrs.get('method')
        if (methodValue !== undefined) {
          const lower = methodValue.toLowerCase()
          if (lower === 'get') method = 'GET'
          else if (lower === 'post') method = 'POST'
          else this.fail('unsupported_form_method')
        }
        this.flushPending()
        const key = this.allocKey()
        this.actions.set(key, { kind: 'form', method, url: actionUrl })
        const names: string[] = []
        this.addRecord({ kind: 'form', key, names })
        this.push(tag)
        this.currentForm = { key, names, seen: new Set() }
        return
      }
      case 'input': {
        if (this.currentForm === null) this.fail('unsupported_form_input')
        const typeValue = attrs.get('type')
        if (typeValue !== undefined && typeValue.toLowerCase() !== 'text') this.fail('unsupported_form_input')
        const name = attrs.get('name')
        if (name === undefined) this.fail('invalid_form_name')
        if (name.length === 0 || name.length > MAX_FORM_NAME_BYTES || !FORM_NAME.test(name)) this.fail('invalid_form_name')
        if (this.currentForm.seen.has(name)) this.fail('duplicate_form_name')
        if (this.currentForm.names.length >= MAX_FORM_NAMES) this.fail('too_many_form_names')
        this.currentForm.seen.add(name)
        this.currentForm.names.push(name)
        return
      }
      case 'button': {
        if (this.currentForm === null) this.fail('unsupported_markup')
        const typeValue = attrs.get('type')
        if (typeValue !== undefined && typeValue.toLowerCase() !== 'submit') this.fail('unsupported_form_input')
        this.flushPending()
        this.push(tag)
        return
      }
      case 'pre': {
        this.flushPending()
        this.push(tag)
        this.preDepth++
        return
      }
      case 'br': {
        if (this.preDepth > 0) this.pending += '\n'
        else this.flushPending()
        return
      }
      case 'hr': {
        this.flushPending()
        return
      }
      default: {
        if (BLOCK_TAGS.has(tag)) this.flushPending()
        this.push(tag)
      }
    }
  }

  handleEndTag(tag: string): void {
    switch (tag) {
      case 'a': {
        const link = this.openLink
        if (!link) this.fail('malformed_markup')
        const text = normalizeWhitespace(link.text)
        if (new TextEncoder().encode(text).length > MAX_STRING_BYTES) this.fail('string_too_long')
        const key = this.allocKey()
        this.actions.set(key, { kind: 'link', method: 'GET', url: link.url })
        this.addRecord({ kind: 'link', text, key })
        this.openLink = null
        this.stack.pop()
        return
      }
      case 'form': {
        this.flushPending()
        this.currentForm = null
        this.stack.pop()
        return
      }
      case 'pre': {
        this.flushPending()
        this.preDepth--
        this.stack.pop()
        return
      }
      case 'button': {
        this.flushPending()
        this.stack.pop()
        return
      }
      default: {
        if (BLOCK_TAGS.has(tag)) this.flushPending()
        this.stack.pop()
      }
    }
  }

  run(): HtmlBuildResult {
    const source = this.source
    while (this.index < source.length) {
      const lt = source.indexOf('<', this.index)
      if (lt < 0) {
        const decoded = this.decode(source.slice(this.index))
        this.appendText(decoded)
        this.index = source.length
        break
      }
      if (lt > this.index) {
        const decoded = this.decode(source.slice(this.index, lt))
        this.appendText(decoded)
        this.index = lt
      }
      if (source.startsWith('<!--', this.index)) {
        this.parseComment()
        continue
      }
      if (source.startsWith('<!', this.index)) {
        if (source.slice(this.index, this.index + 9).toLowerCase() === '<!doctype') {
          this.parseDoctype()
          continue
        }
        this.fail('malformed_markup')
      }
      if (source.startsWith('<?', this.index)) this.fail('malformed_markup')
      if (source.startsWith('</', this.index)) {
        this.index += 2
        const tag = this.parseName()
        this.skipWhitespace()
        if (source[this.index] !== '>') this.fail('malformed_markup')
        this.index++
        if (ACTIVE_TAGS.has(tag)) this.fail('active_content')
        if (POLICY_TAGS.has(tag)) this.fail('policy_control')
        if (!SUPPORTED_TAGS.has(tag)) this.fail('unsupported_markup')
        if (VOID_TAGS.has(tag)) this.fail('malformed_markup')
        if (this.stack.length === 0 || this.stack[this.stack.length - 1] !== tag) this.fail('malformed_markup')
        this.handleEndTag(tag)
        continue
      }
      this.index++
      const tag = this.parseName()
      if (ACTIVE_TAGS.has(tag)) this.fail('active_content')
      if (POLICY_TAGS.has(tag)) this.fail('policy_control')
      if (!SUPPORTED_TAGS.has(tag)) this.fail('unsupported_markup')
      const { attrs, selfClosing } = this.parseAttributes()
      this.validateAttributes(tag, attrs)
      this.handleStartTag(tag, attrs, selfClosing)
    }

    if (this.stack.length !== 0 || this.openLink !== null || this.currentForm !== null) this.fail('malformed_markup')
    this.flushPending()
    return { records: this.records, actions: this.actions }
  }
}

export function parseHtml(source: string, documentUrl: URL): HtmlBuildResult | { readonly error: ViewRejectCode } {
  try {
    return new HtmlParser(source, documentUrl).run()
  } catch (error) {
    if (error instanceof ParseReject) return { error: error.code }
    throw error
  }
}
