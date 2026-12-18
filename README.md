# Agent Pantry

Agent Pantry is a Go CLI for syncing browser sessions and named secrets between two machines you control. The source applies your domain and secret-name policies. The sink receives changes over an encrypted connection and writes them to the local stores you configure.

[Install](#install) · [Platform support](#platform-support) · [Compare with agentcookie](#agent-pantry-vs-agentcookie) · [Threat model](docs/threat-model.md) · [Project website](https://brigade.tools/agentpantry)

<p align="center">
  <img src="https://shieldcn.dev/github/ci/escoffier-labs/agentpantry.svg?branch=master&workflow=ci.yml" alt="CI status">
  <img src="https://shieldcn.dev/github/release/escoffier-labs/agentpantry.svg" alt="Latest release">
  <img src="https://shieldcn.dev/badge/go-1.27.4%2B-00ADD8.svg?logo=go&logoColor=white" alt="Go 1.27.4+">
  <img src="https://shieldcn.dev/badge/license-MIT-green.svg" alt="MIT license">
</p>

## Agent Pantry vs agentcookie

**agentcookie** features a Chrome workflow from a Mac to a Linux host over Tailscale, with cookie policies on both machines. It also documents Mac-to-Mac sync, Firefox-family sources, and a per-CLI secrets bus for API keys and bearer tokens. [agentcookie README](https://github.com/mvanhorn/agentcookie/blob/155a64b9e47221b86689c03e34ee55190ef44ef4/README.md)

**Agent Pantry** is a good fit if you keep secrets in KeePass or 1Password and want to select tagged entries under a separate secret-name policy. Each optional sync receipt records counts and a payload digest. The chain uses HMAC with a key derived from the shared secret, so either peer can create and verify receipts. On macOS, Agent Pantry supports Firefox and CDP and has no native Keychain reader. [Secret sources](docs/configuring-sources.md) · [HMAC receipt verification](#record-a-receipt) · [Platform support](#platform-support)

### Where BrigadeStack fits

BrigadeStack helps coding agents hand off project work. If you want the next agent to know which tests passed or which files still need attention, use a BrigadeStack handoff. Agent Pantry handles the separate job of syncing the data your policies allow. If you use both projects, `brigade pantry doctor` checks the Agent Pantry installation and configuration. [BrigadeStack handoffs](https://github.com/escoffier-labs/brigadestack#quick-start-with-a-shared-handoff) · [Pantry health commands](https://github.com/escoffier-labs/brigadestack/blob/94c890888342bdd1100136e47c7c0f6c14328554/src/brigade/cli/pantry.py)

## Install

```bash
go install github.com/escoffier-labs/agentpantry/cmd/agentpantry@latest
# or via Brigade
brigade add pantry
```

```bash
agentpantry init
agentpantry keygen
agentpantry doctor
agentpantry status
```

## How it works

Agent Pantry encrypts data in transit with AES-256-GCM. Before applying a change, the sink checks the frame’s authenticity and rejects repeated or out-of-order counters. The default SQLite sidecar stores plaintext, so anyone with read access to that file can read its contents.

```mermaid
flowchart TD
  accTitle: Agent Pantry sync and trust boundaries
  accDescr: The source filters changes by policy. The sink verifies encrypted frames before applying them to local stores.
  source["Source machine"] --> policy["Apply domain and secret-name policies"]
  policy -->|"AES-256-GCM over the connection"| sink["Sink checks authenticity and replay counter"]
  sink --> stores["Configured local stores"]
```

| # | Stage | The question it answers | Where in the code |
|---|---|---|---|
| 1 | [Capture](#1-capture) | What gets read on the daily driver? | `internal/vault`, `internal/ffvault`, `internal/cdpvault`, `internal/secretsrc`, `internal/keepass` |
| 2 | [Filter](#2-filter) | What is allowed to leave? | `internal/policy`, `internal/cookie`, `internal/secret`, `internal/webstorage`, `internal/source` |
| 3 | [Seal and carry](#3-seal-and-carry) | How does it travel, and who can open it? | `internal/transport`, `internal/pair`, `internal/keyfile` |
| 4 | [Land](#4-land) | Where does it end up on the agent machine? | `internal/sink`, `internal/surface`, `internal/receipt` |
| 5 | [Use](#5-use) | How does the agent actually use it? | `cmd/agentpantry`, `internal/runenv`, `internal/browser` |

The source role runs stages 1 to 3 on the daily driver. The sink role runs stages 3 and 4 on the agent machine. Stage 5 is a set of sink-side commands.

## 1. Capture

*What gets read on the daily driver?*

```mermaid
flowchart LR
  A["Browser profile"] --> B["Copy locked DB"]
  B --> C["Decrypt per platform"]
  C --> F["Snapshot"]
  D["CDP port"] --> F
  E["Secrets dir or KeePass"] --> F
```

### Copy the locked cookie store

The Chromium and Firefox cookie databases are copied to a private temp file before reading, so a running browser's lock never blocks the source. The temp copy is removed after the read.

Source: `internal/dbcopy/dbcopy.go`

### Decrypt per platform

Linux Chromium values decrypt with the passphrase from the freedesktop Secret Service, falling back to the fixed `peanuts` key. Windows Chromium uses the DPAPI-unwrapped key from the profile's `Local State`. Firefox cookies are plaintext.

Source: `internal/vault/linux_chromium.go`, `internal/vault/windows_chromium.go`, `internal/ffvault/firefox.go`

### Ask Chrome directly for app-bound cookies

For Chrome 127+ `v20` cookies the key is no longer recoverable from `Local State`. A `kind = "cdp"` browser entry connects to a loopback DevTools port, and Chrome does its own decryption. With `capture_localstorage = true` the same connection also reads `localStorage` from tabs that are already open, without navigating them.

Source: `internal/cdpvault/cdp.go`

### Read named secrets

Each regular, non-hidden file in `secrets_dir` becomes one secret. Dotfiles such as `.env` are skipped. KeePass entries become secrets only when they carry the `keepass_tag` tag, which defaults to `agentpantry`.

Source: `internal/secretsrc/secretsrc.go`, `internal/keepass/keepass.go`

An optional `[onepassword]` source reads tagged items from a service-account
vault through the `op` CLI. It requires a private token file; see [source
configuration](docs/configuring-sources.md#1password-service-account).

The live cookie database is never opened directly.

## 2. Filter

*What is allowed to leave?*

```mermaid
flowchart LR
  A["Snapshot"] --> B["Domain policy"]
  A --> C["Secret-name policy"]
  B --> D["Diff vs last snapshot"]
  C --> D
  D --> E["Sealed frame"]
```

### Apply the domain policy

A cookie host must match `domains.allow` and must not match `domains.deny`. An empty allow list permits nothing. `localStorage` origins pass through the same policy, and non-http(s) origins are dropped.

Source: `internal/policy/domain.go`, `internal/source/source.go`

### Apply the secret-name policy

`[secret_names]` takes exact names. Deny overrides allow. An empty allow list permits every secret in the configured `secrets_dir` or tagged KeePass entry set, because configuring that source is the opt-in.

Source: `internal/policy/names.go`

### Send only the difference

The source diffs each snapshot against the last one it sent, so only changes move. An unreadable cookie row defers deletion of that slot. A missing `localStorage` item is eligible for deletion after at least one storage reader is configured and all configured storage readers fully observe its origin. A closed tab, a failed capture, or a capture cap can defer deletion until a complete read. Domain policy can still remove previously synced entries after a partial capture or when storage readers are removed.

The source omits new browser entries whose keys exceed the remaining space in its 4 MiB state file. It retains prior keys for affected hosts or origins and still sends pending revocations. The bound state file preserves saved keys across restarts. If a frame write succeeds and the state save fails, the running source retains the metadata across reconnects. A reconnect resends current readable entries that fit. See [persistent source deletion baselines](docs/threat-model.md#persistent-source-deletion-baselines) for the limits of recovery without a sink acknowledgement.

Source: `internal/cookie/diff.go`, `internal/secret/diff.go`, `internal/webstorage/diff.go`

### Preview with a dry-run plan

`agentpantry source --dry-run` prints what a config would read and where it would send it. It uses the config and file metadata only. It does not load the key, read a cookie, or contact the peer.

Source: `cmd/agentpantry/sourceplan.go`

An empty `domains.allow` list syncs no cookies, and a `domains.deny` match wins over any allow match.

## 3. Seal and carry

*How does it travel, and who can open it?*

```mermaid
flowchart LR
  A["Pre-shared key"] --> B["Per-connection salt"]
  B --> C["HKDF session key"]
  C --> D["AES-256-GCM frame"]
  D --> E["TCP or stdio over SSH"]
  E --> F["Sink checks counter"]
```

### Share one key

Both ends hold the same 32-byte pre-shared key, stored hex-encoded in a `0600` file. `keygen` writes it, or `pair` derives it from a one-time `XXXX-XXXX` short code with SPAKE2. Compare the confirmation fingerprint printed on both ends before the first sync.

Source: `internal/keyfile/keyfile.go`, `internal/pair/pair.go`

### Start each connection with a fresh salt

Every connection begins with a random 16-byte salt. Over TCP the sink issues it. Over `--stdio` the source does. The session key is HKDF-SHA256 of the pre-shared key and that salt, so a frame captured in one session fails to open in another.

Source: `internal/transport/handshake.go`, `internal/transport/envelope.go`

### Seal each payload as a frame

The payload is one JSON object holding cookie, secret, and `localStorage` diffs. It is sealed with AES-256-GCM as `counter || nonce || ciphertext`, with the counter bound as additional data, then written length-prefixed. Frames are capped at 8 MiB.

Source: `internal/transport/envelope.go`, `internal/transport/frame.go`, `internal/wire/wire.go`

### Carry it over TCP or SSH

A TCP source reconnects with capped backoff from 1s to 30s. For a tunnel, pipe it: `agentpantry source --stdio | ssh sink.example agentpantry sink --stdio`. Over TCP the sink serves at most 32 concurrent connections and waits 30 seconds for the first authenticated frame.

Source: `cmd/agentpantry/main.go`

### Rotate the key without downtime

`rotate-key` on the sink keeps the previous key as `psk.key.old`, and the sink accepts either key until `rotate-key -finish` retires the old one. Details are in [docs/key-management.md](docs/key-management.md).

Source: `internal/transport/fallback.go`, `internal/keyfile/keyfile.go`

A frame with an equal or lower counter is rejected.

## 4. Land

*Where does it end up on the agent machine?*

```mermaid
flowchart LR
  A["Sink opens frame"] --> B["Sidecar SQLite"]
  A --> C["Chrome store"]
  A --> D["Secrets dir"]
  A --> E["Adapters"]
  A --> F["Receipt"]
```

### Write the surfaces

The `surfaces` list in the sink config selects destinations. `sidecar` is the default: a plaintext SQLite database holding the current cookie set. `chrome` re-encrypts cookies into a Chrome Cookies store that is not running. `secrets` writes one file per secret.

The `chrome` surface keeps taking backups if it cannot verify which first snapshot to protect. It pauses pruning and warns on stderr. If backups start accumulating, check the file ending in `.agentpantry-first-backup` beside the database. Its contents should be the filename of the first snapshot you intend to keep.

Source: `internal/sink/sink.go`, `internal/surface/sidecar.go`, `internal/surface/chromestore.go`, `internal/surface/secretdir.go`

### Write the native files tools already read

`[[adapters]]` blocks add `netscape` (curl-style `cookies.txt`), `storagestate` (Playwright and Puppeteer), `gh` (GitHub CLI `hosts.yml`), `openclaw` (`auth-profiles.json`), and `hermes` (an Agent Pantry bundle directory). `gh` and `openclaw` are merge-only and upsert-only, so a missing secret never deletes a working login.

Source: `internal/surface/netscape.go`, `internal/surface/storagestate.go`, `internal/surface/ghhosts.go`, `internal/surface/openclawauth.go`, `internal/surface/hermes.go`

### Record a receipt

With `[receipts] enabled = true`, each send or apply appends one JSON line to a hash-chained log with an HMAC bound to the pre-shared key. Receipts hold counts and a digest, never values. `agentpantry receipts verify` walks the chain.

Before appending to a nonempty log, the writer authenticates its tip and tail. If either file is damaged or the tip is missing, follow the [receipt recovery steps](docs/operating.md#recover-a-missing-receipt-tip).

Source: `internal/receipt/receipt.go`

Files the sink writes for the sidecar, secrets, adapters, and receipts are mode `0600`.

## 5. Use

*How does the agent actually use it?*

```mermaid
flowchart LR
  A["Sidecar and secrets_dir"] --> B["run: env injection"]
  A --> C["restore: file or CDP"]
  A --> D["browser: signed-in Chrome"]
  A --> E["inventory, status, doctor"]
  A --> F["verify: lane still signed in?"]
```

### Inject secrets into one process

`agentpantry run -- <command>` reads the synced secrets, applies the deny-wins `[secret_names]` policy, and starts the command with the permitted values in its environment. Nothing is written to a staging file. Loader variables such as `PATH` and `LD_PRELOAD` are refused, as are `HOME`, proxy variables and the git, SSH and CA bundle overrides ([full list](docs/operating.md)).

Source: `cmd/agentpantry/run.go`, `internal/runenv/runenv.go`

### Restore into a tool's format

`agentpantry restore --to` writes a sidecar backup into `netscape=`, `chromium=`, `storagestate=`, or a loopback `cdp=` target. `desktop-app=` targets are inspection-only and need `--dry-run`.

Source: `cmd/agentpantry/main.go`, `cmd/agentpantry/desktopapp.go`

### Launch a signed-in automation browser

`agentpantry browser` starts Chrome on a loopback debugging port, and loads cookies and `localStorage` from the sidecar. It stops Chrome when it returns. Pass `--keep-open` to leave the endpoint up for a scraper to attach. The profile is a throwaway directory unless you pass `--profile`.

Source: `internal/browser/browser.go`, `cmd/agentpantry/main.go`

### Check what is there

`inventory` summarizes a sidecar by host and near-expiry cookies, `status` prints role, peer, surfaces, and last sync, and `doctor` validates the key, config, and role-specific setup. None of them print values.

Source: `internal/doctor/doctor.go`, `cmd/agentpantry/main.go`

### Check that a lane is still signed in

`agentpantry verify -lane http://127.0.0.1:9224 -domain example.com https://example.com/` opens one tab in that browser, reads the title, final URL, and how much text came back, then closes the tab. It exits 0 for `ok`, 1 for `challenge`, `empty`, or `off_domain`, and 2 when the check could not run. Cookie counts cannot answer this: a clearance cookie only works in the browser that earned it. `-domain` is required and also holds the final URL, so an expired session that bounces to an external sign-in reports `off_domain`. `status -all` summarizes every per-profile config under `profiles/`.

Source: `internal/lane/lane.go`, `cmd/agentpantry/verify.go`

## Quickstart

On the sink (agent machine):

```bash
agentpantry init --role sink
agentpantry keygen          # or: agentpantry pair --role sink --bind <sink-address>:8787
# copy ~/.config/agentpantry/psk.key to the source machine
# pair listens on 127.0.0.1:8787 unless you pass --bind. That flag only moves
# the one-time pairing listener; it does not change where the sink listens.
# edit config.toml: set peer to the sink's bind address, reachable from the
# source, e.g. over your VPN
agentpantry doctor
agentpantry sink
```

On the source (daily driver):

```bash
agentpantry init --role source
# copy the psk.key from the sink into ~/.config/agentpantry/psk.key
# or: agentpantry pair --role source --code ABCD-EFGH --peer <sink-address>
# edit config.toml: set peer to the sink address, add a [[browsers]] block and domains.allow
agentpantry doctor
agentpantry source
```

`init` writes a commented config and refuses to overwrite an existing one unless you pass `--force`. `doctor` validates the result and warns about misspelled config keys. Browser kinds, Windows notes, and app-bound Chrome are covered in [docs/configuring-sources.md](docs/configuring-sources.md). Copyable configs live in `examples/`.

### Platform support

| Platform | Chromium file reader | Other supported source readers |
|---|---|---|
| Linux | Yes, using the Secret Service or fixed `peanuts` fallback | Firefox and CDP |
| Windows | Pre-app-bound (v10) cookies only, using DPAPI and the profile's `Local State`. App-bound (v20) cookies from Chrome 127 and later are skipped, so use CDP for those | Firefox and CDP |
| macOS | No Keychain reader is implemented | Firefox and CDP only |

## Reference

### What can touch your sessions

Every path that reads, writes, or exposes cookies and secrets, and what limits it.

| Path | Reads values? | Writes values? | Guard |
|---|---|---|---|
| Source read: Chromium and Firefox stores | Yes | No, only a private temp copy that is removed | `domains.allow` and `domains.deny`, explicit `cookie_path` |
| Source read: CDP (`kind = "cdp"`) | Yes, including `localStorage` when enabled | No | Loopback URL only, `capture_localstorage` is off by default |
| Source read: `secrets_dir` and KeePass | Yes | No | `[secret_names]`, KeePass tag opt-in, `0600` key file |
| Source read: 1Password service-account vault | Yes, tagged fields | No | Pinned vault, tag selection, private token file, bounded `op` calls |
| Wire (TCP or `--stdio`) | Sealed only | Sealed only | Pre-shared key, per-connection HKDF key, strict counter |
| Sink sidecar | Read by `inventory`, `restore`, `browser` | Yes, plaintext | Mode `0600`, sink bind defaults to loopback |
| Sink `chrome` surface | No | Yes, re-encrypted | Opt-in, intended for a profile that is not running |
| Sink `secrets` surface | Read by `run` | Yes, one file per secret | Mode `0600`, names with path separators or `..` skipped |
| Adapter `netscape` | No | Yes, `cookies.txt` | Mode `0600` |
| Adapter `storagestate` | No | Yes, cookies and `localStorage` | Mode `0600`, seeds from its own file on restart |
| Adapter `gh` | No | Yes, token in `hosts.yml` | Merge-only, upsert-only |
| Adapter `openclaw` | No | Yes, profiles in `auth-profiles.json` | Merge-only, invalid JSON values skipped |
| Adapter `hermes` | No | Yes, bundle directory | Agent Pantry owns the subtree |
| `run` | Yes, `secrets_dir` | Child environment only, never a file | Deny-wins policy, loader variables refused |
| `restore` | Yes, sidecar | Yes, to one explicit target | Domain narrowing, loopback-only `cdp=`, refuses to overwrite a non-`storageState` file, `desktop-app=` refuses writes |
| `browser` | Yes, sidecar | Yes, into the Chrome it launches | Loopback port, throwaway profile by default |
| `verify` | Title, final host, and text length of one page | No | Loopback lane, `-domain` scope on the start and final URL, tab closed, no cookie values, headers, or body text printed |
| `inventory`, `status`, `doctor` | `inventory` opens the sidecar | No | Print no values, `inventory` never creates a store |
| Receipts | No | Counts and digests only | HMAC chain, mode `0600`, no values |

### Commands

- `init`: write a commented starter config (`-role source|sink`).
- `keygen`: generate the pre-shared key both endpoints share.
- `pair`: bootstrap the key with a one-time SPAKE2 short code.
- `rotate-key`: rotate the pre-shared key in place, and `-finish` retires the old key.
- `source`: run on the daily driver, watch browsers, and push sealed diffs.
- `sink`: run on the agent machine, receive diffs, and apply them to surfaces.
- `doctor`: validate the config, key, and role-specific setup.
- `status`: print the active role, peer, surfaces, and last sync. `-all` summarizes every per-profile config.
- `verify`: check that a running lane browser still has a working session for one domain.
- `inventory`: summarize a backup store with per-host counts and near-expiry cookies.
- `restore`: materialize cookies from a sidecar backup into one target.
- `browser`: launch an automation Chrome pre-seeded with a session.
- `run`: inject synced secrets into a child process environment.
- `receipts`: show or verify the local hash-chained sync receipt log.
- `fleet`: render, check, and create keys for every profile's config from one `profiles.toml`.
- `install-service`: install a systemd user unit, or print a task command on Windows.
- `version`: print version and build metadata.

### Detail docs

- [Configuring sources and browsers](docs/configuring-sources.md): browser kinds, Windows, app-bound Chrome over CDP
- [Operating](docs/operating.md): doctor, receipts, status, `status -all`, `verify`, inventory, run, restore, desktop app inspection, stdio, source dry-run plan, reliability, release packaging
- [Fleet](docs/fleet.md): one `profiles.toml` for every profile, `fleet render`, `fleet check` drift classes, `fleet keys`
- [Key management and pairing](docs/key-management.md): session handshake, short-code pairing, rotating the pre-shared key
- [Surfaces, secrets, and adapters](docs/surfaces-and-adapters.md): surfaces, named secrets, `localStorage`, the automation browser, adapter config
- [Design notes](docs/design-notes.md): the original overview and "Why not something else?"
- [Threat model](docs/threat-model.md): what is protected, operator duties, known limits

## What agentpantry is not

Agent Pantry is not a password manager, a hosted service, a daemon, or a
credential-harvesting tool.

It does not:

- store or generate your passwords, or hand out credentials on request
- sync a cookie until you add its domain to `domains.allow`
- run in the background as a system service unless you install one yourself
- log cookie values, token values, pre-shared keys, or secret contents
- reach out to any network it was not configured to dial
- pull sessions off machines you do not control

It moves your own authenticated state between your own machines, and only the
state you explicitly allow.

## Security

- Domains are opt-in. No cookie syncs until its domain is in `domains.allow`.
  An empty allow list permits nothing, and a `domains.deny` entry overrides any
  allow match. The `[secret_names]` policy applies to secrets from a configured
  directory, tagged KeePass entries, and tagged 1Password items.
- The sidecar SQLite is plaintext, mode 0600. Treat the sink like a secret
  store: anyone who can read that file can impersonate the synced sessions.
- The pre-shared key file is written 0600 and must be kept off shared storage.
- Cookie values are never logged. Cookie names and hosts may appear in stderr
  expiry warnings during sync and in `inventory --json` near-expiry output.
  The configured sink surfaces determine where values are stored on disk.
- Transport is AES-256-GCM with a shared key. Run it over Tailscale, Twingate,
  a LAN you trust, or an SSH tunnel.
- The sink defaults to loopback. Both `doctor` and `agentpantry sink` startup
  warn when the bind address exposes the sink beyond loopback, except for a
  Tailscale address with `[tailnet]` enforcement configured.

### Tailscale identity gate

On the sink, `peer = "tailnet:8787"` resolves this node's Tailscale IPv4 at
startup. `tailnet6:8787` selects IPv6. Resolution requires a running local
Tailscale daemon and never falls back to a wildcard. Add identity selectors:

```toml
[tailnet]
allow_nodes = ["nXXXXXXCNTRL"]
allow_tags = []
allow_user_ids = []
allow_loopback = false
```

The presence of `[tailnet]` enforces identity checks before the sink sends its
salt, including on explicit IP binds. At least one nonblank selector is required.
Stable node IDs select individual nodes. Tags require tight Tailscale `tagOwners`.
Numeric UserIDs (quoted decimal strings) allow every untagged device of that user.
Tagged devices never match a UserID. Names do not authorize connections.
`doctor` checks LocalAPI, Running state, the self bind, selectors, and offline or
missing allowed nodes. Without `[tailnet]`, every reachable tailnet member can
reach the pre-auth surface.

`pair -role sink -bind tailnet:8788 -config <sink-config>` uses the same gate
before SPAKE2 attempt accounting and preflights it before printing the code.
Denied connections receive no bytes. `allow_loopback = true` explicitly bypasses
identity checks only when both socket addresses are loopback: it trusts every
local process and any SSH tunnel terminating locally, without verifying a
Tailscale identity. `--stdio` is unchanged. The PSK remains mandatory for sync.
Restrict the sink port to the source tag with a Tailscale grant or ACL as well.

## Acknowledgements

Hat tip to [agentcookie](https://github.com/mvanhorn/agentcookie) for the spark.

Secret-source removals survive restart when the source retains its [bound real-path state file](docs/configuring-sources.md#secret-removal-across-restarts).
