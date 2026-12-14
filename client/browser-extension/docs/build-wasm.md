# Building the NetBird WASM client

`scripts/build-wasm.mjs` builds `client/wasm/cmd` to `public/wasm/netbird.wasm`
and copies the matching Go runtime `wasm_exec.js` to `public/wasm/wasm_exec.js`.
It has no dependencies and works on Windows and Linux with Node 18+.

## Go version

- `go.mod` declares `go 1.26.0` and `toolchain go1.26.10`.
- The build was verified with `go1.26.10 windows/amd64` (auto-downloaded by
  `GOTOOLCHAIN=auto`).
- `wasm_exec.js` must match the Go toolchain that built the WASM binary.

## Commands

From `client/browser-extension`:

```sh
node scripts/build-wasm.mjs            # debug build
node scripts/build-wasm.mjs --release  # stripped release build
```

Equivalent Go commands run from the repository root:

Debug (same flags as `.github/workflows/wasm-build-validation.yml`):

```sh
GOOS=js GOARCH=wasm CGO_ENABLED=0 go build -o client/browser-extension/public/wasm/netbird.wasm ./client/wasm/cmd
```

Release (stripped, matches `.goreleaser.yaml` `-s -w` without the version ldflags):

```sh
GOOS=js GOARCH=wasm CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o client/browser-extension/public/wasm/netbird.wasm ./client/wasm/cmd
```

## Output sizes

Recorded on 2026-12-14 with Go 1.26.10:

| Build | Bytes | Approx MiB |
| --- | --- | --- |
| Debug | 63,621,651 | 60.7 |
| Release (`-trimpath -ldflags "-s -w"`) | 61,112,790 | 58.3 |

CI's WASM validation job fails if the binary exceeds 70,000 KiB (73,400,320
bytes); both builds are within that limit.

## wasm_exec.js location

`wasm_exec.js` is copied from the active toolchain's `GOROOT`:

1. `$(go env GOROOT)/lib/wasm/wasm_exec.js` (Go 1.24+), falling back to
2. `$(go env GOROOT)/misc/wasm/wasm_exec.js` (older Go).

For the Go 1.26.10 auto-downloaded toolchain on this machine:

```text
C:\Users\kaysharp\go\pkg\mod\golang.org\toolchain@v0.0.1-go1.26.10.windows-amd64\lib\wasm\wasm_exec.js
```

## Flags, tags, ldflags

- Environment: `GOOS=js`, `GOARCH=wasm`, `CGO_ENABLED=0`.
- Build tags: none on the command; `client/wasm/cmd/main.go` carries
  `//go:build js`. The browser/relay-only behavior comes from the existing
  `_js` source files in `client/iface` and `client/embed`.
- Debug: no ldflags, matching the repository's WASM CI build.
- Release: `-trimpath -ldflags "-s -w"`. The upstream GoReleaser config also
  injects `-X .../version.version`, `main.commit`, `main.date`,
  `main.builtBy`; those are release metadata and are not required here.
- No `-tags` flag is passed. `GOARCH=wasm` implicitly satisfies `wasm`
  build constraints used in files such as `client/internal/ipcauth`.

Outputs under `public/wasm/` are ignored by git (see `.gitignore`).
