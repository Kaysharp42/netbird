# NetBird Portal (Edge extension)

MV3 extension that hosts the NetBird WASM client in a tab. See [PLAN.md](PLAN.md)
for the design. This is the M0 scaffold: the pages are placeholders.

## Build

Requires Node 18+ (developed on Node 24) and Go (for the WASM build, see
[docs/build-wasm.md](docs/build-wasm.md)).

```sh
cd client/browser-extension
npm install
npm run build        # builds the WASM first if missing, then bundles to dist/
```

| Script | What it does |
| --- | --- |
| `npm run build:wasm` | Builds `public/wasm/netbird.wasm` and copies `wasm_exec.js` (`-- --release` for a stripped build). |
| `npm run build` | `build:wasm` if `public/wasm/netbird.wasm` is missing, then `build:ext`. |
| `npm run build:ext` | Bundles TypeScript and copies the manifest, pages and `public/wasm/*` to `dist/`. |
| `npm run dev` | Rebuilds the bundle on `src/` changes (static files and WASM are copied once at start). |
| `npm run typecheck` | `tsc --noEmit`. |
| `npm test` | Runs `src/**/*.test.ts` with the Node test runner. |

Do not run `npm` from a `\\server\share` path on Windows: `cmd.exe` rejects UNC
working directories, and native tools (`esbuild`, `tsc`) may fail to spawn from a
network share. Use a mapped drive or a local checkout.

## Load in Edge

1. Open `edge://extensions`.
2. Turn on **Developer mode**.
3. Click **Load unpacked** and select `client/browser-extension/dist`.
4. After a rebuild, click **Reload** on the extension card.

## Layout

- `manifest.json`: MV3 manifest, copied to `dist/`. Permissions are `storage` and
  `identity`; management, relay and IdP origins are requested at runtime through
  `optional_host_permissions`. No `proxy`, `webRequest` or broad host access.
- `src/portal`, `src/options`, `src/popup`, `src/background`, `src/renderer`: one
  entry point each (`main.ts` plus the page HTML). The renderer is a sandboxed
  page reserved for M2.
- `src/shared`: typed storage keys and the future message protocol.
- `public/wasm/`: generated WASM and `wasm_exec.js` (gitignored), copied to
  `dist/wasm/`. `wasm_exec.js` is loaded as a separate script so the CSP
  (`script-src 'self' 'wasm-unsafe-eval'`) holds.
