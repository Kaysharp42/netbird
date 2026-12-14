#!/usr/bin/env node
// Bundles the extension into dist/. Usage: node scripts/build.mjs [--watch] [--wasm-if-missing]
import { execFileSync } from 'node:child_process'
import { cpSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import * as esbuild from 'esbuild'

const here = dirname(fileURLToPath(import.meta.url))
const root = resolve(here, '..')
const src = join(root, 'src')
const dist = join(root, 'dist')
const wasmDir = join(root, 'public', 'wasm')
const watch = process.argv.includes('--watch')

const entries = ['portal', 'options', 'popup', 'background', 'renderer']

if (process.argv.includes('--wasm-if-missing') && !existsSync(join(wasmDir, 'netbird.wasm'))) {
  execFileSync(process.execPath, [join(here, 'build-wasm.mjs')], { stdio: 'inherit' })
}

// Plain http management URLs (a local test server) are allowed in dev builds only.
const dev = watch || process.argv.includes('--dev')

function copyStatic() {
  const manifest = JSON.parse(readFileSync(join(root, 'manifest.json'), 'utf8'))
  if (dev) manifest.optional_host_permissions = [...manifest.optional_host_permissions, 'http://*/*']
  writeFileSync(join(dist, 'manifest.json'), JSON.stringify(manifest, null, 2) + '\n')
  for (const name of entries) {
    const html = join(src, name, `${name}.html`)
    if (existsSync(html)) cpSync(html, join(dist, `${name}.html`))
  }
  if (existsSync(wasmDir)) {
    cpSync(wasmDir, join(dist, 'wasm'), { recursive: true })
  } else {
    console.warn('warning: public/wasm is missing, run "npm run build:wasm"; the portal cannot load WASM')
  }
}

rmSync(dist, { recursive: true, force: true })
mkdirSync(dist, { recursive: true })
copyStatic()

const options = {
  entryPoints: Object.fromEntries(entries.map((n) => [n, join(src, n, 'main.ts')])),
  outdir: dist,
  bundle: true,
  format: 'esm',
  target: 'chrome110',
  define: { __DEV__: String(dev) },
  sourcemap: watch ? 'inline' : false,
  minify: !watch,
  logLevel: 'info',
}

if (watch) {
  const ctx = await esbuild.context(options)
  await ctx.watch()
  console.log('watching src/ (static files and WASM are copied once at start)')
} else {
  await esbuild.build(options)
  console.log(`built ${readdirSync(dist).join(', ')}`)
}
