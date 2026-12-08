# Agent Pantry context

## Build and test

Run `./scripts/verify` from the repository root. It checks Go formatting, builds all packages, runs `go vet ./...`, and runs `go test ./...`, including integration tests in `test/`. The Go version is declared in `go.mod`.

For a Windows cross-build, run `make windows`. The Makefile defines that target. Changes to security-sensitive parsing, framing, filesystem writes, or cookie decoding also need the matching checks listed in `AGENTS.md`.

## Layout

- `cmd/agentpantry/`: CLI entry point and commands.
- `internal/`: implementation packages. Main areas include source and sink flows, transport, cookie and vault readers, policy, secret handling, config, and state.
- `test/`: cross-package integration tests.
- `docs/`: operating, security, and configuration guides.
- `examples/`: copyable configuration examples.

## Traps

- Never run `source` or `sink` against real browser profiles or real user config during development. Use temporary directories and fixtures.
- Chromium cookie databases must be copied while locked through `internal/dbcopy`. Do not read the live database directly.
- Linux Chromium may need Secret Service. Its fallback key is fixed. Firefox cookies are plaintext. Windows Chromium decryption uses DPAPI. Chrome app-bound `v20` cookies require the CDP reader.
- Preserve the session-salt handshake and per-session HKDF keys, strict replay counters, deny-wins policy, and `0600` key and secret files.
- SQLite uses the pure-Go `modernc.org/sqlite` driver. Keep cgo out of the build.
- Windows implementations use paired `*_windows.go` and `*_other.go` files. Keep both sides compiling.
