#!/usr/bin/env node
// Builds client/wasm/cmd to public/wasm/netbird.wasm and copies Go's wasm_exec.js.
// Usage: node scripts/build-wasm.mjs [--release]
import { execFileSync } from 'node:child_process'
import { existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const here = dirname(fileURLToPath(import.meta.url))
const extensionDir = resolve(here, '..')
const repoRoot = resolve(extensionDir, '..', '..')
const outDir = join(extensionDir, 'public', 'wasm')
const release = process.argv.includes('--release')

function run(cmd, args, opts = {}) {
  try {
    return execFileSync(cmd, args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'inherit'], ...opts }).trim()
  } catch (err) {
    console.error(`Failed to run: ${cmd} ${args.join(' ')}`)
    process.exit(1)
  }
}

const goEnv = (name) => run('go', ['env', name])
const goVersion = run('go', ['version'])
const goroot = goEnv('GOROOT')

const wasmExec = [
  join(goroot, 'lib', 'wasm', 'wasm_exec.js'),
  join(goroot, 'misc', 'wasm', 'wasm_exec.js'),
].find(existsSync)
if (!wasmExec) {
  console.error(`wasm_exec.js not found under GOROOT: ${goroot}`)
  process.exit(1)
}

mkdirSync(outDir, { recursive: true })
const outWasm = join(outDir, 'netbird.wasm')
const outExec = join(outDir, 'wasm_exec.js')

const env = { ...process.env, GOOS: 'js', GOARCH: 'wasm', CGO_ENABLED: '0' }
const args = ['build']
if (release) args.push('-trimpath', '-ldflags', '-s -w')
args.push('-o', outWasm, './client/wasm/cmd')

console.log(`Go: ${goVersion}`)
console.log(`Building ${release ? 'release' : 'debug'} WASM: GOOS=js GOARCH=wasm go ${args.join(' ')}`)
try {
  execFileSync('go', args, { cwd: repoRoot, env, stdio: 'inherit' })
} catch {
  console.error('go build failed')
  process.exit(1)
}

// GOROOT's wasm_exec.js is read-only; copyFileSync would keep that attribute and break rebuilds on Windows.
writeFileSync(outExec, readFileSync(wasmExec))
console.log(`wasm_exec.js: ${wasmExec}`)
console.log(`netbird.wasm: ${outWasm} (${statSync(outWasm).size} bytes)`)
