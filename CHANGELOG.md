# Changelog

## Unreleased

### Security

- Config loading rejects unknown keys inside `[domains]` or `[secret_names]`,
  case variants of those sections and their list keys, and unknown keys that
  match the policy typo checks. Invalid domain entries and empty secret names
  also fail validation. Unrelated unknown keys can still produce warnings. (#119)
- DevTools discovery rejects redirects and bounds target-list responses.
  WebSocket replies have a size limit, and reads and writes have deadlines. (#116)
- Chromium CBC cookie decoding checks every PKCS#7 padding byte. (#118)
- `run` reserves more environment names, including `HOME`, Git and SSH helper
  variables, CA bundle overrides, and names ending in `_PROXY`. (#120)

### Added

- `install-service` on Windows registers the logon task itself through
  `schtasks /create /xml`: current user, not elevated, restart on failure
  (three attempts, one minute apart), no execution time limit, hidden. Task
  names are unchanged, so installing replaces an existing task. The Windows
  path has not yet been run on a Windows host.
- `install-service -print` prints the systemd unit or task definition without
  installing. `-status` and `-uninstall` report on and remove the unit or task
  on Linux and Windows. The Linux output names `loginctl enable-linger`.
- `source` and `sink` accept `--detach-console`, which the installed Windows
  task passes so the daemon releases its console window.

### Changed

- `install-service` on Windows no longer prints an elevated `schtasks /sc
  onlogon /rl highest` command. Use `-print` to see the task definition.
- Building from source now requires Go 1.27.4, the floor set by tailscale.com
  1.106.1. (#115)
- CI pins GitHub Actions and golangci-lint, uses read-only workflow permissions
  for CI and fuzz jobs, and adds scheduled fuzzing. `make vuln` and `make gosec`
  use pinned tool versions with the project's Go toolchain. (#115)
- `install-service` gives a non-default config a systemd user unit or Windows
  task name based on its filename and absolute path. Before starting the new
  unit or task, check whether the old role-based entry is still needed.
  In v0.8.0 that entry used the default config path even when the installer
  received a different path.
  See the [service upgrade instructions](docs/operating.md#service-installation-and-upgrades).
  (#120)

### Fixed

- CDP leaves unspecified SameSite unset. It also leaves SameSite unset for
  insecure cookies marked `None`. The Playwright storage-state format requires
  a value, so it writes `Lax` in those cases. Duplicate localStorage rows count
  once toward the item cap, and unread DevTools pages are reported by count. (#116)
- Chromium cookie-store writes prune old snapshots on a best-effort basis.
  Pruning keeps the current snapshot, the recorded first snapshot, and up to
  three other recent snapshots. (#118)
- KeePass skips entries in the Recycle Bin and caches empty results. A retry
  after a failed 1Password poll can reuse successful fetches for unchanged,
  still-selected items. The snapshot updates only after a successful poll.
  On Unix, `run` also forwards SIGHUP and SIGQUIT to the child. (#120)
- SQLite connections opened through the shared URI helpers wait up to 5 seconds
  on busy locks. The sidecar prepares each write statement once per transaction
  and reuses it across rows.
  The sink listener retries accept errors with backoff and gives handlers
  up to 30 seconds to finish during shutdown. On non-Windows platforms,
  private atomic writes try to sync the parent directory after rename. (#121)

## v0.8.0 - 2026-11-18

### Security
- Release binaries now build with the go1.26.11 toolchain (v0.7.0 shipped on
  go1.25.13). This resolves GO-2026-6809 in `crypto/x509` and GO-2026-6859 in
  `net/http`, both flagged by govulncheck.

### Changed
- Building from source now requires Go 1.26.6 or newer (v0.7.0 required 1.25).
  The `modernc.org/sqlite` 1.60 dependency moved the floor to 1.26, and the
  `tailscale.com` LocalAPI client raised it to 1.26.6. With Go's automatic
  toolchain download, `go install` fetches go1.26.11 on its own.

### Added
- Tagged 1Password service-account secret source with pinned vault identity, isolated CLI calls, transactional polling, confirmed name release, private token checks, dry-run disclosure and doctor diagnostics.
- Optional Tailscale identity gates for sink and pairing listeners, `tailnet:` / `tailnet6:` binds, and LocalAPI doctor checks. Sync still requires the PSK.
- Pin `tailscale.com` v1.102.5 (LocalAPI client only). See Changed for the Go version floor it sets.
- `verify` checks whether a running browser still has a working session for one
  domain by loading a page in that browser and classifying what came back. It
  reports `ok`, `challenge`, `empty`, or `off_domain`, with the marker that
  decided it. It exits 0 for ok, 1 for challenge, empty, or off_domain, and 2
  when the check could not run (usage errors, a page that failed to load, an
  unreachable lane). This is the check behind `website_authentication`,
  which `source --dry-run` can only report as `not_verified` because a plan
  reads metadata. A cookie count cannot answer the question: clearance cookies
  are bound to the browser that earned them, so a fresh value replayed from
  another client is still refused. `-domain` is required so the command cannot
  steer an authenticated browser outside the domain under test, and the final
  URL is held to the same scope, so an expired session bounced to an external
  sign-in reports `off_domain` instead of `ok`. The tab it opens is closed again,
  the DevTools HTTP calls refuse redirects and carry timeouts, and printed URLs
  have their query string and fragment removed.
- `status -all` summarizes every per-profile config in `<config dir>/profiles`,
  so a deployment that captures per browser profile no longer reports
  `last sync: never` from the canonical config alone. A sink using the default
  store path reports it as unresolved instead of reporting a zero count.
  A store that exists but cannot be read, or a relative `sidecar_path`, is
  flagged in the row note instead of being omitted.
- `agentpantry source --dry-run [--json]` prints a read-only disclosure plan before capture: the route (`tcp`, `stdio`, or `peerless`), key presence and mode, one row per browser (kind, profile, read mechanism, store, `capture_localstorage`, `account_identity: unknown`), the effective deny-wins domain and secret-name policy, secret source enablement, and the local files a real run would write. It reads config and file metadata only: no key, cookie, localStorage, or secret value is read, nothing is dialed, and no salt, frame, state, or receipt is written. `status` separates `config_readiness` from `capture_coverage` (`not_measured`) and `website_authentication` (`not_verified`). The command exits 1 when the config is not ready.
- `agentpantry run -- <cmd>` injects synced secrets into a child process environment for that process only (memory-only; deny-wins `[secret_names]`; refuses `PATH`/`LD_PRELOAD` and other loader vars).
- Hash-chained local sync receipts (`receipts verify` / `receipts show`): opt-in JSONL provenance of each send/apply with payload digests only (no cookie or secret values), a signed monotonic `seq`, a `receipts.head` tip pointer, and a configured per-node identity (default: hostname).
- `agentpantry pair` bootstraps the long-lived PSK with a one-time SPAKE2 short code, as an alternative to copying `psk.key`. The pairing listener defaults to `127.0.0.1:8787` (not the sink `peer` bind). The session-salt handshake and HKDF session keys are unchanged.

### Fixed
- Isolate exported-name state by resolved real config path and bind it to config, host, receipt identity and peer. PSKs are excluded so key rotation preserves pending revocations without storing a candidate-key oracle. Hold a single-writer advisory lock and replay deletion tombstones for 7 days after reconnect or restart. Cap tombstones at 1,000 entries and state reads at 4 MiB, and validate existing Windows lock ACLs. Legacy shared state is display-only. State never contains secret values or key-derived material.
- A secret name produced by more than one source (`secrets_dir` and KeePass), or repeated within one source, no longer silently overwrites by reader order. The cycle's secret read now fails like an unreadable source: no secret diff, the sink keeps what it has, cookies and storage still sync, and stderr names the colliding secret and the sources involved (never values). The check runs before the `[secret_names]` filter.
- A listener bind with an empty host (for example `:9443`) was treated as
  loopback, although it listens on every interface. `doctor` and the startup
  wide-bind warnings now flag it.
- `scripts/cut-release.sh` exits nonzero before installing when the GitHub
  release never becomes visible, instead of installing a binary whose
  publication is unconfirmed. `make package` now stops at the first failing
  archive step.

## v0.7.0 - 2026-08-26

### Added
- `rotate-key -key <path>` selects which key file to rotate or finish,
  overriding config `key_path` and the default `psk.key`. Grace-window
  semantics (`.old` until `-finish`) are unchanged. Use it when the key was
  created with `keygen -out` at a non-default path.
- `restore --to desktop-app=codex|claude --dry-run` adds a read-only inspection
  contract for desktop app profiles. It reports the OS-specific profile
  candidate, profile lock state, Chromium cookie-store candidate, domain and
  cookie counts, and the selected injection method without opening or writing
  the app database. Actual restore and `--verify` fail closed because no
  supported injection/read-back bridge or encryption compatibility check is
  available. Refusals include stop-app, offline inspection, backup, and recovery
  guidance. Linux, macOS, and Windows profile candidates and the offline restore
  safety gate are documented separately in the README.
- `storagestate` surface: writes a Playwright/Puppeteer `storageState` JSON file
  (`browser.newContext({ storageState })`), so a headless or headed automation
  browser wakes up authenticated without replaying a login. Available as a
  `restore` target (`--to storagestate=<path>`) and as a sink adapter
  (`type = "storagestate"`) for live keep-fresh sync. It seeds from its own file
  so a restart keeps rows the source has not re-sent, preserves any existing
  `origins` (localStorage) verbatim, refuses to overwrite a file that is not
  valid `storageState` JSON, and writes mode 0600. Cookie values are never
  logged. `doctor` validates the adapter's target directory. See
  `examples/sink-storagestate.toml`.
- `localStorage` capture and restore. A `kind = "cdp"` source with
  `capture_localstorage = true` mirrors `localStorage` for policy-permitted
  origins into the same AES-256-GCM frame as cookies and secrets, so a restored
  Playwright/Puppeteer session carries web-storage tokens alongside cookies.
  Capture is opt-in and off by default, CDP-only (disk profiles cannot be read
  safely), non-intrusive (reads open tabs, never navigates), gated by the domain
  allow list on each origin's host, and size-capped with counted drops. It lands
  in the `storagestate` surface (`origins[].localStorage`) and a new sidecar
  `localstorage` table, so live sync and `restore --to storagestate=` both carry
  it. `inventory` reports item/origin counts, `status` reports the last-sent
  localStorage count, and `doctor` fails `capture_localstorage` on a non-cdp
  browser. localStorage values are never logged. `sessionStorage`, IndexedDB, and
  service worker state stay out of scope. See `docs/threat-model.md` for the
  capture threat delta and `docs/specs/2026-07-14-localstorage-sync.md`.
- `restore --to cdp=` now writes captured `localStorage` into a running Chromium
  via `DOMStorage`, best-effort and without navigating the operator's browser
  (an origin with no live frame is rejected by Chrome and skipped, counted). See
  `docs/specs/2026-07-14-live-chrome-restore.md`.
- `agentpantry browser` launches a dedicated automation Chrome (throwaway
  profile, loopback debugging port, `--headless=new` optional, launched with
  `--disable-blink-features=AutomationControlled` so `navigator.webdriver` stays
  unset). Headed mode opens one startup tab per distinct storage origin.
  Headless mode starts with a single `about:blank` target, waits for loopback
  CDP, creates one temporary target per distinct validated HTTP or HTTPS storage
  origin through the CDP HTTP target endpoint, seeds each origin's `localStorage`
  after that frame is ready, closes only those temporary targets, and leaves the
  original `about:blank` page for attachment. Cookies-only and empty-storage
  headless runs create no origin targets. The command sets cookies browser-wide
  and hands the DevTools endpoint back (`--keep-open` for a scraper to attach).
  Because it owns the browser it seeds `localStorage` reliably, unlike the
  best-effort `restore --to cdp=` path. `--domains`, `--profile`, `--port`,
  `--chrome`, and `--verify` flags. Never touches a real user profile. Values are
  never logged.

### Fixed
- Updated the Go toolchain to 1.25.13, resolving newly detected standard-library
  vulnerabilities that blocked release packaging.
- `agentpantry browser --headless` no longer fails on Chrome 151 when the backup
  has multiple storage origins. Chrome 151 rejects multiple headless startup
  targets with "Multiple targets are not supported in headless mode". Headless
  launches now use one `about:blank` startup target and create origin targets
  over CDP after the debugging port is ready.
- CDP target polling during web storage restore now caps `/json` response bodies
  at 1 MiB and fails closed when oversized, preventing unbounded memory allocation
  on unresponsive or hostile DevTools ports while maintaining retry timing.
- Read-only SQLite openers (`OpenSidecarReadOnly` and temporary Chromium cookie DB
  readers) now format connections as percent-encoded `file:` URIs with `?mode=ro`,
  ensuring `modernc.org/sqlite` enforces true read-only semantics (`SQLITE_READONLY`)
  across Linux and Windows paths including UNC shares.
- `keygen --out <path>` replacing an existing key file now revokes any unfinished
  rotation grace key (`<path>.old`) and outputs an explicit 3-step checklist to
  stop existing sink sessions, distribute the replacement key, and restart persistent
  sources.
- The Chromium cookie store sink surface now preserves existing `creation_utc`
  timestamps on cookie updates, stamps Chrome-epoch timestamps on new rows, and
  creates a private (`0600`) timestamped pre-transaction snapshot (`Cookies.bak.<timestamp>`)
  before writes so failed transactions leave a usable backup.
- Windows Chromium profile discovery walks up to 3 ancestor directories to locate
  `Local State` and fails with an explicit error naming the cookie path if absent,
  preventing incorrect path guessing.

## v0.6.0 - 2026-07-08

### Added
- `agentpantry restore` can materialize cookies from a sidecar backup into
  Netscape `cookies.txt`, a Chromium profile cookie DB, or a running loopback
  Chrome DevTools target with `--to cdp=http://127.0.0.1:PORT`. CDP restore
  writes through `Storage.setCookies`, skips expired cookies with a safe count,
  and supports `--verify` readback with per-domain expected vs present counts
  and cookie names only. Cookie values never appear in any output, including
  CDP protocol errors.
- Source configs can set `peer = "none"` for local script-driven deployments:
  `doctor` skips peer reachability and reports the local topology as OK, while
  the long-running source loop rejects the sentinel and sink configs still fail
  validation.
- `agentpantry source --once` runs the startup sync path once over TCP or
  `--stdio`, persists source state, then exits 0 on success without starting the
  watcher or resync timer.
- Source-side KeePass secret reader: `keepass_path`/`keepass_keyfile`/`keepass_pass_file`/`keepass_tag`
  read tagged vault entries as named secrets, replacing the need for a plaintext `secrets_dir`.
  `agentpantry doctor` validates the unlock and reports the tagged entry count.
- `make install` builds a version-stamped binary into `$(PREFIX)/bin` (default
  `~/.local/bin`), and `scripts/cut-release.sh vX.Y.Z` cuts a release end to end:
  verify, tag, push, wait for the published release, install the live binary, and
  confirm the running version matches the tag.

### Security
- Bumped the Go toolchain to 1.25.12, resolving GO-2026-5856 in the `crypto/tls`
  standard library flagged by govulncheck.

## v0.5.0 - 2026-06-27

### Added
- `agentpantry inventory` reads a sidecar backup store and summarizes what it actually contains, including total cookies, persistent vs session-only counts, per-host counts, near-expiry auth cookies, `--store`, `--expiry-days`, and `--json` output for downstream tools and dashboards.
- The `source` role can warn on cookies nearing expiry: set `warn_expiry_days = N` to print a per-cookie stderr advisory (host, name, expiry date) on startup for any synced cookie expiring within N days. The sync stays read-only and never blocks; this only makes a looming re-auth visible. True auto-refresh is out of scope for read-only sync.
- The sink sidecar surface path is configurable with `sidecar_path`. Set it to give each profile its own store instead of juggling `XDG_CONFIG_HOME` to avoid identity collisions. Symlinks are still rejected.

### Fixed
- The CDP source now reads cookies with `Storage.getCookies` instead of `Network.getAllCookies`, so partitioned (CHIPS, `Partitioned` attribute) cookies are included. The old method silently dropped them, which lost a real `claude.ai` session cookie.
- The Linux Chromium disk reader no longer emits mis-decrypted garbage: a value that decrypts to non-printable bytes (a profile whose key lives in an unsupported keystore, e.g. an xdg portal) is excluded, and a single aggregated stderr warning suggests preferring a CDP source. Genuinely valid values are unaffected.

### Changed
- README now leads with a recorded terminal demo (`docs/assets/agentpantry-setup.svg`, reproducible from `agentpantry-setup.cast`) of the four-command agent-machine setup (init, keygen, doctor, status), and adds `CODE_OF_CONDUCT.md`.
- README adoption pass: a "What it does" overview, "Why not something else?" and "What agentpantry is not" sections, a website link and release badge in the header, an issue-template chooser config, and a no-PII checklist item in the PR template.

## v0.4.1 - 2026-06-16

### Added
- `agentpantry sink` warns at startup when the bind address exposes the sink beyond loopback, mirroring the existing `doctor` check at the moment it matters.
- `keygen` now tells the operator to delete the `psk.key.bak.<timestamp>` backup once a rotation is confirmed, since it holds retired key material.

### Changed
- go.mod now pins `toolchain go1.25.11`, so from-source installs (`go install ...@latest`) build with the patched standard library instead of whatever Go 1.25.x the machine happens to have. Release binaries were already built with 1.25.11.
- SECURITY.md's key rotation guidance now describes the `rotate-key` dual-key grace-window flow introduced in v0.4.0, with `keygen` documented as the stop-the-world fallback.
- CI's test jobs now run `scripts/verify` (plus `go test -race`) so the build/vet/test gate is defined in exactly one place.
- CI pins `govulncheck` and `gosec` to tagged versions instead of `@latest`, so the security and vuln gates are reproducible.
- `scripts/verify` now gofmt-gates the tree, and a new `.gitattributes` forces LF on source files so the gate is consistent across platforms (including the Windows CI job).

### Fixed
- The CDP cookie reader sets a read deadline, so a hung or crashed DevTools target fails the sync cycle instead of wedging it.

## v0.4.0 - 2026-06-09

### Added
- `agentpantry rotate-key` rotates the pre-shared key with a dual-key grace window: the sink preserves the old key as `psk.key.old`, accepts new connections under either key (new key tried first, warning logged on old-key sessions), and `rotate-key -finish` retires the old key. A running sink picks the rotation up per connection, no restart needed. `doctor` shows the in-progress window as a WARN row and `status` reports `rotation_in_progress`.

### Fixed
- The release workflow installs syft as a prebuilt binary; `go run syft@latest` broke the v0.3.0 tag build when syft's minimum Go version passed the pinned toolchain.

## v0.3.0 - 2026-06-09

### Added
- `agentpantry help` (and `-h`/`--help`) prints a command list with one-line descriptions; an unknown subcommand is now named in the error instead of only printing the usage line.
- Config loading now reports unknown or misplaced config keys: `doctor` shows them as WARN rows, and `source`, `sink`, and `status` print a stderr warning, so a typo like `alow` or a key placed under the wrong table no longer silently disables syncing.
- `hermes` adapter that writes an Agent Pantry-owned Hermes bundle directory with `cookies.txt`, `secrets/<name>`, and an `agentpantry.json` manifest for Hermes Agent launch wrappers or plugins.
- GitHub tag release workflow that builds platform archives, publishes checksums, generates a source SPDX SBOM, and requests artifact provenance attestations.
- Copyable example configs for Chromium, Firefox, CDP, Hermes Agent, GitHub CLI, OpenClaw, and SSH stdio transport.
- Contributor docs, issue templates, PR template, and Dependabot config for Go modules and GitHub Actions.

### Changed
- `agentpantry init` now writes a commented starter config that walks through each field (including a `[[browsers]]` skeleton and the domain allow list), and refuses to overwrite an existing config unless `-force` is passed.
- `agentpantry keygen` now backs up an existing key by default before replacing it, making pre-shared-key rotation safer.
- Private file writes (adapter outputs, secrets, state, config, key) are now atomic: staged in a same-directory 0600 temp file, fsynced, and renamed into place, so a crash mid-write can no longer truncate or destroy merged credential files, and a freshly written secret never inherits a pre-existing file's looser mode.
- Transport frame cap lowered from 64 MiB to 8 MiB, bounding the allocation an unauthenticated peer can force per frame.
- The TCP sink now serves connections concurrently (bounded at 32, surface writes serialized) and drops peers that fail to send an authenticated frame within 30 seconds, so one stalled or unauthenticated connection can no longer block all other sources.
- Key handling hardened: generation refuses symlinked key paths (before any backup copy is taken), loading checks permissions on the opened descriptor instead of a separate stat, rejects oversized key files instead of silently truncating them, and rejects non-regular files (a FIFO at the key path previously hung the process).
- `doctor` now delegates key validation to the same loader the runtime uses, so its verdict can no longer diverge from runtime behavior.
- Secret-directory sink writes now report real I/O failures (disk full, permissions) instead of silently counting them as skipped; unsafe names and planted symlinks are still skipped without failing the sync.
- The sidecar surface refuses a symlinked database path.

### Fixed
- `examples/source-chromium.toml` placed `secrets_dir` after the `[domains]` table header, so TOML parsed it as `domains.secrets_dir` and secret syncing silently never started for anyone who copied the example. The key now sits at the top level where it belongs (and the new unknown-key warnings would have flagged it).
- Windows: sink adapters and `doctor` no longer reject every output directory and key file due to Unix permission checks that are meaningless on Windows (Go reports synthesized 0777/0666 modes there). The full test suite now passes on Windows.

## v0.2.1 - 2026-06-03

### Changed
- BREAKING (transport): the connection now begins with a session-salt handshake and derives a per-session AES key (HKDF) from the pre-shared key, so a frame captured from one session can no longer be replayed into another. Source and sink must both run this version or newer.
- Release packaging now gates archives on tests, vet, gosec, and govulncheck before cross-building.
- CDP sources now require loopback HTTP and WebSocket endpoints; remote DevTools endpoints are rejected because they grant full browser control.
- Runtime PSK loading now rejects group/world-readable key files on Unix-like systems instead of only warning in `doctor`.
- Sink secret and adapter writes now tighten existing output file modes, refuse existing symlink targets, and reject shared-writable adapter output directories.
- Source secret reads now skip symlinks and non-regular files.

### Added
- `make gosec` and a CI security job, with documented suppressions only for intentional operator-selected paths, Chromium compatibility crypto, and bounded conversions.
- `agentpantry version` command with JSON output for release and support diagnostics.
- `make package` release packaging target that cross-builds Linux, macOS, and Windows archives with checksums.
- Windows sink real-Chrome re-encrypt surface: a Windows sink can write synced cookies into a real Chrome Cookies store as `v10` AES-256-GCM, encrypted with the sink's own DPAPI-unwrapped key. Best used against a not-running, pre-app-bound, or dedicated automation profile (an app-bound v127+ profile may prefer v20).
- GitHub Actions CI (go test -race, vet, Windows cross-build, golangci-lint, govulncheck) and a `.golangci.yml` config.
- SECURITY.md and a threat-model document (what the pre-shared key protects, operator responsibilities, and the plaintext-sidecar / no-forward-secrecy tradeoffs).
- Source auto-reconnect with capped exponential backoff (1s..30s): a sink restart or network blip recovers in-process, resending full state on reconnect.
- Periodic resync (`resync_seconds`, 0 = off) so a missed filesystem event does not cause drift; `kind=cdp` sources default to a 60s poll since they have no file to watch.
- Secret-name allow/deny policy (`[secret_names]`) mirroring the cookie domain policy.
- Fuzz targets for the wire payload, transport open path, Netscape parser, and the v10/v11 cookie decoders; a `Makefile` with `vuln` (govulncheck) and `fuzz` targets.
- `[[adapters]]` config block declaring per-CLI sink adapters layered on top of the `surfaces` list.
- Netscape `cookies.txt` cookie adapter (curl, wget, yt-dlp format) that seeds from its own file on start so a sink restart does not drop rows, and rewrites the whole file mode 0600 on each apply.
- `gh` hosts adapter that writes the GitHub token into the GitHub CLI `hosts.yml`, merge-only so other hosts survive and upsert-only so a transient missing secret never logs you out.
- `openclaw` auth-profiles adapter that merges provider profiles into an OpenClaw `auth-profiles.json` (object keyed by `<provider>:default`), merge-only and upsert-only, skipping any secret whose value is not valid profile JSON.
- Secrets bus: sync a secrets directory from source to sink (one file per secret), with strict secret-name sanitization on the sink.
- Real-Chrome re-encrypt surface: the sink can write synced cookies into an existing Chrome Cookies SQLite, re-encrypted with the sink's own keyring key. Schema is introspected so it tolerates Chrome version differences. Targets a not-running profile.
- `wire.Payload` envelope carrying cookies and secrets in one encrypted frame.
- `secrets_dir` config field and `chrome` / `secrets` sink surfaces.
- `doctor` command that reports specific setup failures (key, role, peer, surfaces) and, on a source, peer reachability, exiting non-zero when any check fails.
- Persisted last-sync state surfaced by `status`: the time of the last successful sync plus the cookie and secret counts in the last frame sent.
- `--stdio` transport mode on `source` and `sink` so the link can ride an SSH channel instead of a TCP listener.
- Firefox source reader: a `kind = "firefox"` browser entry reads plaintext cookies from a profile's `cookies.sqlite` (no keyring needed); a pure-Firefox source skips the keyring check in `doctor`.
- Windows Chromium source support: decrypts `v10` AES-256-GCM cookies using the DPAPI-unwrapped key from `Local State`. `install-service` on Windows prints a Scheduled Task registration command.
- App-bound Chrome (v127+, `v20` cookies) support via the DevTools Protocol: a `kind = "cdp"` browser exports cookies from a Chrome launched with `--remote-debugging-port` (Chrome decrypts its own cookies), with a `url` config field and a `doctor` reachability check.

## v0.1.0

### Added
- Linux Chromium cookie sync (source) to a plaintext sidecar SQLite (sink).
- Transport-agnostic AES-256-GCM framed push with replay protection.
- Opt-in domain allow/deny policy.
- systemd user unit generation.
