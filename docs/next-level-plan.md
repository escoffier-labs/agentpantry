# Agent Pantry: next-level plan (Linux and Windows)

Status: Phase 1 research and recommendations. Nothing in this document is
implemented. A later session implements it slice by slice.

Platform scope: Linux and Windows are first-class. No slice adds macOS work.
Section 7 lists the two places where a slice could affect existing macOS
behaviour.

## 1. Executive summary

Agent Pantry should become the boring, auditable way to keep a fleet of agent
lane browsers logged in from a Windows or Linux daily driver: continuous, not
daily; opt-in per domain and per profile; every sync and every health check
leaving a value-free record; and an agent able to ask "is my session good?" and
"give me a seeded browser" through MCP without ever seeing a cookie. It should
not become a second browser, a sync-everything product, or a password manager.
Executor Browse is the broader product (IndexedDB, OPFS, history, bidirectional
sync, its own browser plane). Pantry's advantage is the narrow one: domain
allowlists with deny-wins, receipts, named secrets plus `run`, dry-run restore,
and the operator's own Chrome. The plan keeps that shape and closes the gaps
that make the current deployment a daily snapshot.

Top three moves:

1. **Make the real two-host deployment work and stay working (slices 1 to 4).**
   One checked-in `profiles.toml` renders every per-profile config; a real
   Windows task installer; continuous `source` on the Windows host; scheduled
   `verify` with staleness alerting; receipts on. This also has to solve a
   blocker the repo docs do not mention: Chrome 136+ ignores
   `--remote-debugging-port` on the default user data directory, so the
   documented CDP source cannot attach to an unmodified daily-driver Chrome.
2. **Give agents a value-free MCP surface (slice 5).** `agentpantry mcp` over
   stdio with status, inventory, verify, restore dry-run, and browser launch,
   scoped to the profiles named in its config.
3. **Raise session fidelity in the order sites need it (slices 6 to 8).**
   Encrypt sidecar values at rest, fix closed-origin localStorage for lane
   profiles, then add IndexedDB. OPFS, reverse sync and history are deferred or
   rejected with reasons in section 4.

## 2. Security invariants (non-negotiable)

Every slice below is designed against these, and none of them is loosened:

- Domain allowlist is opt-in. An empty allow list syncs nothing. Deny wins.
  New surfaces (IndexedDB, OPFS, anything else) are gated by the same
  `policy.Domain` and each needs its own explicit capture flag.
- Cookie, storage and secret values are never logged or printed.
- CDP endpoints are loopback-only.
- Key, secret, state, receipt and sidecar files are 0600 (owner-only ACL on
  Windows).
- Receipts carry counts and digests only.
- MCP and every other tool surface expose no values.
- Nothing dials a network peer it was not configured to dial.
- Session-salt handshake with HKDF per-session keys, strictly increasing replay
  counters, and the dual-key rotation window stay as they are.

## 3. Findings

### 3.1 Tool gaps (verified in this repository at `d8e6d59`)

| # | Gap | Evidence |
|---|---|---|
| T1 | `install-service` on Windows only prints a `schtasks /create ... /sc onlogon /rl highest` command. Nothing registers, starts, queries or removes the task, and `/rl highest` requests elevation the source does not need. | `internal/service/windows.go`, `cmdInstallService` in `cmd/agentpantry/main.go` |
| T2 | The CDP source docs tell the operator to start Chrome with `--remote-debugging-port=9222`. Since Chrome 136 that switch is ignored for the default user data directory ([Chrome blog, March 2025](https://developer.chrome.com/blog/remote-debugging-port)). No doc, example or `doctor` check mentions this. | `docs/configuring-sources.md`, `examples/source-cdp.toml` |
| T3 | No fleet or profile definition. `status -all` reads a directory of per-profile configs, but nothing generates them, so every deployment hand-rolls or scripts them. | `statusAll` in `cmd/agentpantry/status.go` |
| T4 | `status -all` reports a cookie count only per profile. `inventory` does list storage, but the fleet view cannot show a storage-empty capture. | `profileSummary` in `cmd/agentpantry/status.go` |
| T5 | `verify` is one-shot and manual. There is no scheduled mode, no result history, no staleness check and no alert hook. | `cmd/agentpantry/verify.go`, `internal/lane` |
| T6 | Receipts are off unless `[receipts] enabled = true`. | `internal/config/config.go` |
| T7 | Sidecar values are plaintext SQLite (0600). The sidecar has no schema version marker, which any migration needs. | `internal/surface/sidecar.go` |
| T8 | localStorage is captured only from open tabs. Restoring into a running browser is best effort for origins with no open tab. | `ReadStorage` in `internal/cdpvault/cdp.go`, `docs/surfaces-and-adapters.md` |
| T9 | No IndexedDB, OPFS, sessionStorage, service worker or cache support; the localStorage spec lists them as out of scope. | `docs/specs/2026-07-14-localstorage-sync.md` |
| T10 | The stream is one-way with no acknowledgement and no capability exchange. An older sink silently drops unknown payload fields, and the source still advances its baseline. Harmless for localStorage today, not for larger surfaces. | `internal/wire/wire.go`, `internal/sink/sink.go`, `internal/source/source.go` |
| T11 | No MCP server. The only related design is the unimplemented loopback secret API proposal. | `docs/proposals/2026-08-08-loopback-secret-api.md` |
| T12 | No reverse direction. A sink has `sidecar`, `chrome` and `secrets` surfaces; pushing into a live browser exists only as the manual `restore --to cdp=`. | `internal/config/config.go`, `cmd/agentpantry/restore.go` |
| T13 | CDP capture calls `Storage.getCookies` with no `browserContextId`, so it reads the default browser context only. Behaviour with several Chrome profiles in one process is untested. | `internal/cdpvault/cdp.go` |

### 3.2 Deployment gaps

The deployed wrappers and configs are not in this repository, so the items
below are the operator's report, not something this session could check. What
was checked is whether the tool makes each one easy to get wrong today.

| Reported defect | What the tool contributes | Fixed by |
|---|---|---|
| Continuous sync off (`peer: none`), daily 03:10 one-shot captures on the Linux host; Windows source never participates | `peer = "none"` and `-once -stdio` are supported modes with an example (`examples/source-local-none.toml`); nothing makes the continuous Windows path easier (T1, T2) | Slices 1, 2, 3 |
| One PSK shared by all profiles | `key_path` is per config, so per-profile keys are possible, but nothing generates or checks them | Slice 1 |
| Two cookie stores, no canonical one | `sidecar_path` defaults to `<config dir>/sidecar.db`; per-profile configs sharing a config dir share that file unless each sets it | Slices 1, 4 |
| Wrapper knows 7 profiles, about 19 directories exist, `lumiere-jobs` orphaned | No definition of "the set of profiles" (T3) | Slices 1, 4 |
| Restore wrapper port map knows 4 profiles | Ports are flags on `browser`, `restore` and `verify`, not profile data | Slice 1 |
| Capture metadata has cookie counts only | T4 | Slice 4 |
| Expiry reporting is bespoke SQL | `inventory -json -expiry-days` already reports this; the wrapper predates or ignores it | Slice 4 |
| No scheduled `verify`, failures alert nobody | T5 | Slice 4 |
| Receipts disabled | T6 | Slice 1 |
| Plaintext sidecar | T7 | Slice 6 |

### 3.3 CDP and Chrome facts that drive the design

Sources: the [Chrome DevTools Protocol definition](https://github.com/ChromeDevTools/devtools-protocol/blob/master/json/browser_protocol.json)
(read at protocol 1.3 tip), the Chrome blog posts linked inline, and
[Playwright's storageState reference](https://playwright.dev/docs/api/class-browsercontext).

- **App-bound cookies (`v20`, Windows, Chrome 127+).** Chrome ties the cookie
  key to the application identity through a SYSTEM-level service; another
  process running as the user cannot decrypt it without elevation or injection
  ([Google Security Blog, July 2024](https://security.googleblog.com/2024/07/improving-security-of-chrome-cookies-on.html)).
  Pantry's DPAPI reader therefore covers `v10` values only, and `v20` must go
  through CDP, where Chrome decrypts for the client. This matches the code.
- **Reaching CDP on a daily-driver Chrome.** Three routes exist:
  1. `--remote-debugging-port` plus a non-default `--user-data-dir`. Required
     since Chrome 136; the switch is ignored on the default directory, and a
     non-default directory uses a different encryption key (same Chrome blog
     post as T2). No prompt. This is the only unattended route.
  2. Chrome 144+ remote debugging toggle at `chrome://inspect/#remote-debugging`.
     It works on the default profile, but Chrome shows a permission dialog on
     every connection request and an automation banner while connected
     ([Chrome blog, December 2025](https://developer.chrome.com/blog/chrome-devtools-mcp-debug-your-browser-session)).
     Pantry opens a new websocket per capture, so today this would prompt on
     every resync.
  3. Offline file reads. On Windows these stop at `v10`.
- **Cookies** come from `Storage.getCookies`, a browser-level call that needs no
  tab and no navigation and returns every cookie in the context.
- **localStorage.** `DOMStorage.getDOMStorageItems` takes a `storageId`
  (`securityOrigin` or `storageKey`, plus `isLocalStorage`). Pantry instead
  evaluates `window.localStorage` in each open page. Whether
  `getDOMStorageItems` answers for an origin with no live frame is not stated in
  the protocol definition; Pantry's own docs call the write side best effort in
  that case. Treat closed-origin access over CDP as unreliable until the spike
  in slice 7 says otherwise.
- **IndexedDB.** `IndexedDB.requestDatabaseNames`, `requestDatabase` and
  `requestData` enumerate and page through object stores, addressed by
  `securityOrigin`, `storageKey` or `storageBucket`. `requestData` returns
  entries as `Runtime.RemoteObject` previews, which is an inspection format and
  not a lossless export, and the domain has clear and delete commands but no
  write command. A faithful round trip therefore has to run script inside the
  origin (`Runtime.evaluate`), which is what Playwright does: its storage state
  gained an `indexedDB` option in v1.51.
- **OPFS.** `FileSystem.getDirectory` (experimental) lists a bucket's directory.
  File bytes are only reachable from script in the origin through
  `navigator.storage.getDirectory()`. Playwright added an `opfs` storage-state
  option in v1.63.
- **What needs an open tab.** Anything script-based (localStorage as Pantry
  reads it, IndexedDB values, OPFS bytes) needs an execution context in that
  origin: a tab, or a frame Pantry creates. Without navigating the user's
  browser, the reachable origins are exactly the origins of currently open page
  targets. Cookies are the exception.
- **Offline profile files.** Chrome keeps localStorage in a LevelDB under
  `Local Storage/leveldb` and IndexedDB in per-origin LevelDB directories with a
  Chrome-specific key comparator plus separate blob files. These are not covered
  by cookie encryption. This paragraph is from prior knowledge of Chromium's
  layout, not from a source fetched in this session, and the formats are
  internal and unversioned for outside readers; the slices treat offline
  parsing as a spike, not a commitment.
- **Device Bound Session Credentials.** agentcookie's README reports that
  Google account cookies are device-bound and stop working on the sink within
  minutes, and recommends signing the sink browser in directly. Pantry cannot
  fix this; `verify` is how it gets detected (section 5.7).

### 3.4 Competitor evaluation

Executor Browse sources: [product page](https://executor.sh/browse),
[SKILL.md](https://executor.sh/browse/SKILL.md),
[privacy policy](https://executor.sh/privacy),
[companion guide](https://github.com/UsefulSoftwareCo/executor-browse/blob/main/docs/companion.md),
[README](https://github.com/UsefulSoftwareCo/executor-browse/blob/main/README.md)
and `src/protocol.rs` in the same repository.
agentcookie source: its [README](https://github.com/mvanhorn/agentcookie/blob/main/README.md).

| Capability | Who | What they do | Verdict for Pantry | Reasoning |
|---|---|---|---|---|
| Per-Identity encrypted sync buckets | Executor | Each Identity has its own key and encrypted store; headless uses one isolated profile per Identity | **Adapt** | Pantry's unit is already one config, one key, one sidecar per profile. Slice 1 makes that the generated default; slice 6 adds at-rest encryption per profile. No new "Identity" object. |
| Cookies + localStorage | Executor, agentcookie | Both sync these; Executor moves them as one version per site | **Have** | Pantry already does both, per cookie and per key. |
| IndexedDB | Executor | Synced (`native-idb` capability) | **Adapt, opt-in** (slice 8) | Some sites keep auth tokens in IndexedDB (Playwright calls out Firebase Authentication). Per-origin opt-in with caps, never by default. |
| OPFS | Executor | Synced with chunked range transfer | **Defer** (slice 10, spike only) | Rarely auth state, unbounded size, needs a chunked wire. No known lane needs it. |
| History, bookmarks, tabs, cross-device search | Executor | Synced; privacy policy lists URLs, titles, visit times, bookmark folders | **Reject** (section 4, F) | High privacy cost, no session-health benefit, and not allowlist-shaped. |
| Bidirectional sync, per-site conflict versions | Executor | Whole-site versions; `sq conflicts` to restore or dismiss | **Adapt narrowly, later** (slice 9) | Refresh-back for explicitly listed domains with a three-way rule. No conflict-version store. |
| Headless Chromium | Executor | Bundled headless target that stays online | **Have** | `agentpantry browser -headless -keep-open` on the operator's own Chrome. |
| MCP agent surface | Executor | `sq mcp` over stdio or loopback HTTP; `browser_*` tools drive tabs | **Adapt** (slice 5) | Take stdio MCP. Reject browser-driving tools: Pantry reports health and launches a seeded browser; the agent drives it with its own tooling. |
| Per-Identity scoped tokens | Executor | `sq tokens create NAME --allow ID`; without `--allow` a token covers all Identities | **Adapt** (section 4, G) | Scope comes from which profiles an MCP config names and from per-profile PSKs. No bearer tokens while MCP is stdio-only. |
| iroh P2P pairing, no peer address | Executor | Encrypted P2P; relays can see IP and timing metadata | **Reject** | Conflicts with "dials only configured peers". Tailscale or SSH stdio already cover NAT. |
| Extension-based capture | Executor | Extension with broad site permissions | **Reject for now** | It is the second browser plane Pantry avoids. Revisit only if route 1 and route 2 in section 3.3 both fail on Windows. |
| Firefox-family sources | agentcookie | Zen, Firefox, LibreWolf, Floorp cookie reads | **Mostly have** | Pantry reads Firefox `cookies.sqlite` via `cookie_path`. The gap is named discovery of forks, which is a doc and a small lookup table; folded into slice 3. |
| Per-CLI secrets bus | agentcookie | Manifest-driven bearer token and API key delivery per CLI | **Have, different shape** | Named secrets, `gh`/`openclaw`/`hermes` adapters and `run`. A generic manifest adapter is not justified by a known consumer; listed as an open question. |
| Pull mode for sinks that cannot accept inbound | agentcookie | `GET /pull`, `sink --pull-from` | **Have** | SSH stdio transport covers it (`examples/stdio-ssh.md`). |
| Blocklist (sync-all) policy | agentcookie | `policy: blocklist` | **Reject** | Violates allowlist opt-in. |

Where Pantry is already stronger and must stay so: domain opt-in with deny-wins
(Executor is sync-all with per-site exclusions; agentcookie documents a
sync-all blocklist as its featured setup), HMAC-chained receipts, named secrets
with `run`, explicit dry-run restore, and no second browser plane. Executor's
own SKILL.md warns that an agent token "can grant control of signed-in
accounts"; Pantry's MCP surface must not be able to earn that warning.

## 4. Answers to the plan questions

**A. IndexedDB and OPFS.** IndexedDB: capture over CDP from open origins first,
by evaluating a bounded export script in each allowed open page (slice 8). No
offline profile parsing in the first cut. Restore goes into Pantry-owned
browsers (`browser`, and `restore --to storagestate=` using Playwright's
`indexedDB` shape), where Pantry can create the origin target, exactly as it
does for localStorage today. The unit of sync is the whole database for an
origin (digest-compared, replaced atomically), not per record: per-record diffs
need a stable encoding of structured-clone keys and buy little for auth-sized
stores. Caps: 1 MiB per database, 16 databases per origin, 4 MiB per payload so
a frame stays under the 8 MiB transport cap; anything over a cap is skipped,
counted, and marks the origin incomplete. Deletion mirrors localStorage: a
database delete is sent only when the origin was observed completely in this
pass and the database was previously delivered; a failed, capped or closed
origin defers deletes. Wire: new optional `idb` field (H). OPFS: defer. It
needs chunked transfer and has no demonstrated auth use; slice 10 is a spike
with an exit criterion.

**B. localStorage fidelity.** Inherent: on the user's daily-driver browser,
Pantry will not navigate or open tabs, so a closed origin's localStorage is not
reachable through script. Honestly fixable, in order of value: (1) for
Pantry-owned or headless lane profiles, an opt-in brief-tab capture that opens
`about:blank`-parented targets for allowlisted origins, reads, and closes them
(slice 7); (2) a spike on `DOMStorage.getDOMStorageItems` by `storageKey` with
no live frame, which if it works removes the open-tab limit for reads without
navigation; (3) restore into a running browser for closed origins stays best
effort and is reported as such in the restore summary, with the owned `browser`
path as the reliable one. Offline LevelDB reads of `Local Storage/leveldb` are
possible in principle but add a dependency and track an internal format; not
recommended unless the spike in (2) fails and a real lane needs it.

**C. Bidirectional sync.** Do not make the pair symmetric. Add an opt-in
refresh-back path (slice 9): a second, separately keyed config pair in the
opposite direction, restricted to its own short domain allowlist, applying
cookies only. Conflict rule is three-way, per cookie: the daily driver accepts
a returned cookie only if its current value digest still equals the digest it
last sent for that cookie. If the user's browser has moved on, the daily driver
wins and the receipt counts a conflict. Deletes never travel backward. This
needs no clock comparison and no conflict-version store, and echo loops stop
because an accepted value equals the next capture. It is a mode of deployment
(`[refresh_back]` in the profile definition) and a new `cdp` sink surface, not
a flag on existing pairs. Executor's whole-site versions with a conflict review
command are simpler to reason about per site but need a version store, a review
UX and bidirectional trust on every pair; that is too much machinery for the
one case that matters here (an agent's refreshed session token reaching the
laptop). Ship it after slices 1 to 8, and only if the operator confirms the
need (open question 5).

**D. MCP surface.** `agentpantry mcp -config <mcp.toml>`, stdio only in the
first version. Tools, all value-free:

| Tool | Arguments | Returns |
|---|---|---|
| `pantry_profiles` | none | Profiles this server may see: name, lane URL, allowed domain count |
| `pantry_status` | `profile` | Last sync time, per-surface counts, receipt chain OK, staleness flag |
| `pantry_inventory` | `profile`, `domain?` | Per-domain cookie and storage counts, earliest expiry; names only where `inventory` already prints them |
| `pantry_verify` | `profile`, `domain`, `url` | `ok`, `challenge`, `empty`, `off_domain`, or `unable`; final URL host; never title text beyond what `verify` prints today |
| `pantry_restore_plan` | `profile`, `target`, `domains?` | The existing `restore --dry-run --json` summary |
| `pantry_restore` | `profile`, `target`, `domains?` | Applies only targets listed under `allow_restore` in the config; off by default |
| `pantry_browser_launch` | `profile`, `headless?` | Loopback CDP URL of a seeded browser, and a handle |
| `pantry_browser_stop` | `handle` | Confirmation |

Guardrails: the config lists profiles explicitly (no wildcard); every tool
re-checks the profile's own domain policy; `url` for verify must be inside an
allowed domain; restore targets are limited to `cdp=` loopback and paths under
a configured directory; no tool takes or returns a secret name's value, a
cookie value, a header or page text; launch count and verify rate are capped;
every call appends a value-free line to an MCP audit log using the receipt
chain format. `run` is deliberately absent: an agent that can call `run`
through MCP can read any allowed secret by choosing the command. Loopback HTTP
with bearer tokens is a later option and only with the loopback secret API
proposal's token handling.

**E. Encrypted sidecar.** Encrypt the value columns, not the file (slice 6).
AES-256-GCM from the standard library, one random nonce per value, row identity
as associated data, and a per-sidecar data key. The data key is wrapped by DPAPI
on Windows (`internal/wincrypto` has the unwrap half today; the slice adds
the protect call), by the Secret Service on Linux when
one is present (existing `internal/vault/secretservice.go` plumbing), and
otherwise stored as a 0600 key file beside the PSK, which protects backups and
copied databases but not a same-user attacker; the threat model must say so.
Hosts, names, paths and expiry stay in clear so `inventory`, `status` and MCP
work without unwrapping anything. Rejected: SQLCipher through CGo (breaks the
pure-Go rule and Windows cross-compilation), and whole-file `age` or AEAD
(the sidecar is queried in place by `browser`, `restore` and `inventory`;
whole-file encryption means decrypting to a temp file or to memory on every
read; `age` remains a good fit for a future export or backup file). Migration:
add `PRAGMA user_version`; version 2 adds `value_enc` columns; `agentpantry
sidecar encrypt` rewrites in one transaction and `sidecar decrypt` reverses it;
readers accept both versions; the sink writes whichever version the file is at;
new sidecars are created encrypted once the slice ships.

**F. History, bookmarks, tabs.** No. Agents get little from them that a search
engine or the site itself does not provide, they are the most privacy-sensitive
data in the profile, URLs and titles are themselves the sensitive values (so
"no values in receipts or MCP" cannot hold for a surface whose point is to be
read), and allowlist-gating by domain reduces history to "pages I visited on
sites I already let the agent log into". If an operator later wants "which
allowed domains have I visited recently" as a hint for what to verify, that is
a count per allowed domain and can be added to `inventory` without a new
surface.

**G. Scoped authorization.** Keep one PSK per profile, which is config-possible
today, and make it the generated default rather than inventing a keyring file.
`agentpantry fleet` (slice 1) creates a key per profile on first render, never
overwrites one, and `fleet check` fails if two profiles share a key digest.
Rotation stays per profile through the existing `rotate-key` and
`rotate-key -finish`; `fleet rotate <profile>` is a thin wrapper that runs the
right config. A single keyring file would put every profile's key behind one
file read and make per-profile rotation a rewrite of shared state, which is the
opposite of what scoping is for. Compared with Executor: its scoped token
limits which Identities an agent may drive, and defaults to all Identities when
`--allow` is omitted. Pantry's equivalent is two-layered and default-deny: the
PSK scopes what a source can send into a profile, and the MCP config's explicit
profile list scopes what an agent can ask about.

**H. Wire and versioning.**

| Proposal | Payload change |
|---|---|
| Slices 1 to 7 | None |
| Slice 8, IndexedDB | New optional `idb` field |
| Slice 9, refresh-back | None (ordinary cookie diffs on a separate pair) |
| Slice 10, OPFS | New chunked field or frame type; decided by the spike |
| Per-surface capture counts (slice 4) | None; counts are computed locally and written to state and receipts |

Rules: fields stay additive and `omitempty`, so old sources keep working with
new sinks. The stream is one-way with no acknowledgement (T10), so there is
nothing to negotiate with. Instead a source only emits a new field when its
config names the capability (`peer_capabilities = ["idb"]`, rendered by
`fleet` from the sink's declared version), and a new sink counts and receipts
any unknown top-level field it dropped, so a mismatch shows up in `status`
rather than passing silently. No frame format change, no handshake change, both
salt directions untouched. Upgrade order is always sink first.

## 5. Proposed slices, in priority order

Effort: S is up to about two days, M about a week, L more than a week, for one
implementer. Every slice ends with `./scripts/verify`; slices touching
`_windows.go` pairs add `make windows`; slices touching parsers, framing or
file writes add `make gosec`, `make vuln` and the relevant fuzz target.

### Slice 1. Fleet definition and renderer (P0, M)

- **Problem.** T3 and most of section 3.2: configs are regenerated by script
  from a hard-coded list, with a shared PSK, shared sidecar and a profile set
  that no tool knows.
- **Design.** New `agentpantry fleet` command reading one checked-in
  `profiles.toml` (schema in section 6.2). `fleet render -host <name> -out <dir>`
  writes one config per profile for that host, deterministic and byte-stable.
  `fleet check` validates the definition and compares it with a rendered
  directory and with what exists on disk: missing configs, extra profile
  directories, shared key digests, shared sidecar paths, port collisions,
  receipts off, empty allowlists. `fleet keys` creates missing per-profile key
  files (0600) and never overwrites. Rendered configs carry a header naming the
  definition digest so drift is detectable. No secrets live in `profiles.toml`.
- **Files.** New `internal/fleet`; `cmd/agentpantry/fleet.go`; `internal/config`
  (reuse `Config` marshalling; add lane fields only if needed for render);
  `examples/fleet/profiles.toml`; docs.
- **Wire.** None.
- **Acceptance.** Golden-file render tests for a Linux and a Windows host;
  `fleet check` exits non-zero for each drift class above with a fixture per
  class; rendering twice yields identical bytes; a rendered config loads through
  `config.Load` and passes `doctor` in a temp dir; a fuzz target for the
  definition parser.
- **Risks.** Schema churn once real profiles are loaded; keep the schema small
  and versioned (`version = 1`).
- **Linux/Windows.** Paths render per host OS (`%LOCALAPPDATA%\agentpantry\...`
  versus XDG). Path-join tests run on both in CI.

### Slice 2. Real Windows task installer and service lifecycle (P0, M)

- **Problem.** T1. Printing a command is not an installer, and an elevated
  logon task is more privilege than a per-user Chrome reader needs.
- **Design.** `install-service` on Windows registers the task itself through
  the Task Scheduler XML interface (`schtasks /create /xml` with a rendered
  definition, executed by the binary), as the current user, least privilege,
  logon trigger, restart on failure (three attempts, one minute apart), no
  execution time limit, run only when the user is logged on, hidden window.
  Add `install-service -print` (today's behaviour), `-uninstall`, and
  `-status`. On Linux add `-uninstall` and `-status` for symmetry and
  `loginctl enable-linger` guidance in the output. A scheduled task, not a
  Windows service: Chrome's profile, DPAPI and the loopback CDP port belong to
  the interactive user session, and a session-0 service running as SYSTEM or a
  service account cannot use the user's DPAPI scope and should not be reaching
  into a user's browser.
- **Files.** `internal/service/windows.go` (XML renderer),
  new `internal/service/install_windows.go` and `install_other.go`,
  `internal/service/systemd.go`, `cmd/agentpantry/main.go`, docs.
- **Wire.** None.
- **Acceptance.** Golden XML test; `make windows`; on the Windows host:
  install, log off and on, confirm the task is running, kill the process and
  confirm restart, uninstall and confirm removal; task name unchanged for
  existing configs so upgrades replace rather than duplicate.
- **Risks.** `schtasks` output is localized; parse exit codes, not text.
- **Linux/Windows.** Windows-focused. Linux unit rendering is unchanged.

### Slice 3. Windows daily-driver CDP capture that survives Chrome 136+ (P0, M)

- **Problem.** T2 and T13. The documented way to expose CDP no longer works on
  a default-profile Chrome, and `v20` cookies cannot be read any other way.
- **Design.** Three parts. (a) Document and support route 1 from section 3.3 as
  the reference: the daily driver runs from a dedicated non-default user data
  directory with `--remote-debugging-address=127.0.0.1 --remote-debugging-port=<port>`.
  Ship `agentpantry chrome-shortcut` (Windows) that writes a Start Menu shortcut
  with those flags for a named profile from the fleet definition; it never
  moves or copies an existing profile. (b) `doctor` gains a CDP reachability
  check that distinguishes "port closed", "Chrome running on the default data
  directory, debugging switch ignored (Chrome 136+)", and "reachable but not
  loopback". (c) Spike, time-boxed to two days: hold one long-lived browser
  websocket per source so route 2 (Chrome 144+ toggle) costs one permission
  prompt per Chrome start instead of one per resync; adopt only if the prompt
  behaviour is confirmed on the Windows host. Also in this slice: test
  `Storage.getCookies` against a Chrome with two profiles open and document the
  result; and add a small name-to-path table for Firefox forks (Zen, LibreWolf,
  Floorp) on Linux and Windows.
- **Files.** `internal/cdpvault/cdp.go`, `internal/doctor`,
  `cmd/agentpantry/source.go`, new `cmd/agentpantry/chromeshortcut_windows.go`
  and `_other.go`, `internal/ffvault`, `docs/configuring-sources.md`,
  `examples/source-cdp.toml`.
- **Wire.** None.
- **Acceptance.** Unit tests for each `doctor` classification against a fake
  DevTools server; on the Windows host, a continuous source captures a non-empty
  allowlisted cookie set from the daily-driver Chrome after a reboot with no
  manual step beyond launching Chrome from the shortcut; loopback validation
  tests still reject non-loopback URLs.
- **Risks.** Moving the daily driver to a non-default data directory is a
  one-time re-login for the operator (open question 1). Chrome may tighten
  remote debugging again; `doctor` must fail loudly rather than capture
  nothing.
- **Linux/Windows.** Linux Chrome has the same 136+ rule; the same doc and
  `doctor` check apply. The shortcut helper is Windows-only.

### Slice 4. Health loop: per-surface counts, scheduled verify, staleness, alerts (P0, M)

- **Problem.** T4, T5, T6. A storage-empty capture looks healthy, nothing runs
  `verify`, and nobody is told when a capture or a session fails.
- **Design.** (a) Source state and `status` record per-surface counts for the
  last capture and the last non-empty capture (cookies, localStorage items and
  origins, secrets, later IndexedDB), plus skipped and incomplete counts.
  `status -all -json` reports them per profile. (b) `agentpantry verify -all
  -fleet profiles.toml` runs each profile's declared checks against its lane,
  appends one value-free JSON line per check to `verify.jsonl` (0600, same
  chain format as receipts), and exits non-zero if any check fails. (c)
  `agentpantry health -fleet profiles.toml` evaluates: configured implies
  captured within `max_capture_age`, captured implies verified within
  `max_verify_age`, receipt chain valid, no profile directory outside the
  definition. Output is JSON plus exit code. (d) Alerting is a hook, not a
  network client: `health -on-fail <command>` runs an operator-supplied command
  with the JSON on stdin. The reference deployment wires that to systemd
  `OnFailure=` and a mail or webhook script the operator owns. Pantry itself
  dials nothing.
- **Files.** `internal/state`, `internal/source`, `cmd/agentpantry/status.go`,
  `cmd/agentpantry/verify.go`, `internal/lane`, `internal/receipt` (reuse the
  chain writer), new `cmd/agentpantry/health.go`.
- **Wire.** None.
- **Acceptance.** State round-trip and fuzz tests with the new fields, and old
  state files still load; a capture with cookies and zero storage items for a
  profile with `capture_localstorage = true` is flagged by `health`; an
  orphaned configured profile (the `lumiere-jobs` case) and an undeclared
  profile directory each fail `health` in fixtures; `verify.jsonl` contains no
  title, URL path or body text; hook receives JSON and its exit status is
  ignored for Pantry's own exit code.
- **Risks.** Verify probes load real pages and can trip rate limits; default
  schedule is every six hours with jitter, per-check override.
- **Linux/Windows.** `verify` and `health` run on the Linux sink host in the
  reference design. Source-side counts are written on Windows; state path
  handling already has a Windows implementation.

### Slice 5. MCP server (P1, M)

- **Problem.** T11. Agents cannot self-serve session health; operators run CLI
  commands for them.
- **Design.** As in section 4, D. Implement the stdio JSON-RPC subset MCP needs
  (initialize, tools/list, tools/call) directly on `encoding/json`, or adopt
  the official Go SDK if it is pure Go and stable at implementation time; decide
  by dependency review. Tool handlers call the same internal functions as the
  CLI commands so the no-values property has one implementation. Config:

  ```toml
  # mcp.toml
  fleet = "/home/agent/pantry/profiles.toml"
  profiles = ["work-github", "work-linear"]
  allow_restore = []            # e.g. ["cdp"]; empty means plan only
  allow_browser_launch = true
  max_browsers = 2
  audit_path = "/home/agent/.local/state/agentpantry/mcp-audit.jsonl"
  ```
- **Files.** New `internal/mcp`, `cmd/agentpantry/mcp.go`; refactor
  `cmdStatus`, `cmdInventory`, `cmdVerify`, restore dry-run and `browser` to
  return structs before printing.
- **Wire.** None.
- **Acceptance.** A transcript test drives every tool over a pipe; a
  canary test seeds a sidecar with known cookie, storage and secret values and
  asserts none of those byte strings appears in any tool result, error or audit
  line; calls for a profile outside `profiles` return a not-found error
  indistinguishable from a nonexistent profile; verify with an off-allowlist
  URL is refused before any page load; fuzz the request decoder.
- **Risks.** A launched browser's CDP URL gives the agent full control of a
  seeded browser. That is already true of `browser -keep-open`; the MCP config
  makes it an explicit per-server permission.
- **Linux/Windows.** Runs wherever the sink runs. Stdio has no platform split.

### Slice 6. Encrypted sidecar values (P1, M)

- **Problem.** T7.
- **Design.** As in section 4, E.
- **Files.** `internal/surface/sidecar.go`, new `internal/surface/sidecarkey_*.go`
  (Windows DPAPI, Linux Secret Service, file fallback), `internal/wincrypto`,
  `internal/vault/secretservice.go`, `cmd/agentpantry` (`sidecar encrypt`,
  `sidecar decrypt`, `doctor` check), `docs/threat-model.md`, README claims.
- **Wire.** None.
- **Acceptance.** Round-trip tests for both schema versions; a version 1 file
  opened by the new binary still reads and is not rewritten until `sidecar
  encrypt`; tampering with a ciphertext, or moving one to another row, fails
  authentication; after `encrypt`, a raw scan of the database file finds none of
  the fixture values; `inventory` works with the key absent; interrupted
  migration leaves a valid version 1 file; `make windows`, gosec, fuzz the row
  decoder.
- **Risks.** External tools that read `sidecar.db` directly stop seeing values
  (open question 3). Losing the wrapped key loses the sidecar, which is
  recoverable by a resync from the source and must be documented as such.
- **Linux/Windows.** Windows uses DPAPI user scope. Linux headless hosts
  usually have no Secret Service, so the reference deployment uses the key-file
  fallback and says what that does and does not protect.

### Slice 7. Closed-origin localStorage for lane profiles (P2, S to M)

- **Problem.** T8.
- **Design.** As in section 4, B. A per-browser flag `capture_closed_origins =
  true`, refused unless the browser entry is also marked `owned = true`, opens
  a background target per allowlisted origin, reads, closes, with a per-pass
  origin budget. Precede it with the `DOMStorage.getDOMStorageItems` spike; if
  that works with no frame, prefer it and drop the tab opening. Restore
  summaries state per origin whether the write was confirmed or best effort.
- **Files.** `internal/cdpvault/cdp.go`, `internal/config`, `internal/source`,
  `cmd/agentpantry/restore.go`, docs.
- **Wire.** None.
- **Acceptance.** Fake-CDP tests: no target is ever created without both
  flags; created targets are always closed, including on error and
  cancellation; an origin that fails to load defers deletes; the daily-driver
  example config cannot enable the flag.
- **Risks.** Loading an origin runs its scripts and can itself change session
  state. Opt-in, owned browsers only.
- **Linux/Windows.** No split.

### Slice 8. IndexedDB, opt-in (P2, L)

- **Problem.** T9, for sites whose auth state lives in IndexedDB.
- **Design.** As in section 4, A. New `internal/idbstore` model alongside
  `internal/webstorage` (origin, database name, version, opaque serialized
  body, digest). `capture_indexeddb = ["https://app.example.com"]` per browser
  lists origins explicitly; domain policy still applies on both ends. Sidecar
  gets an `indexeddb` table (encrypted body under slice 6). Receipts gain
  IndexedDB upsert and delete counts and digests. `browser` and
  `restore --to storagestate=` restore it.
- **Files.** `internal/cdpvault`, new `internal/idbstore`, `internal/wire`,
  `internal/source`, `internal/sink`, `internal/surface/sidecar.go`,
  `internal/receipt`, `internal/state`, `internal/browser`,
  `cmd/agentpantry/restore.go`, `docs/threat-model.md`.
- **Wire.** New optional `idb` field, gated by `peer_capabilities` (H).
- **Acceptance.** Old sink plus new source with the capability unset sends no
  `idb` field; new sink counts a dropped unknown field; caps enforced with
  skipped counts and deferred deletes; export and import round-trip strings,
  numbers, dates, ArrayBuffers and nested objects in a real headless Chromium
  integration test, and anything not representable is skipped and counted, not
  mangled; wire fuzz target extended.
- **Risks.** Structured-clone fidelity (Blobs, CryptoKeys are not exportable;
  non-extractable keys by design cannot move). Database version mismatches on
  restore. Size.
- **Linux/Windows.** No split.

### Slice 9. Refresh-back (P3, L, gated on operator need)

- **Problem.** T12. An agent that refreshes a session leaves the laptop holding
  a stale one.
- **Design.** As in section 4, C. New sink surface `cdp` that applies cookie
  upserts to a loopback browser, used on the daily driver by a second pair. The
  three-way check needs the daily driver's own source state for that profile
  (digest of the last value it sent), read-only.
- **Files.** `internal/surface` (new `cdp` surface), `internal/sink`,
  `internal/state` (read-only digest lookup), `internal/fleet`,
  `internal/receipt` (conflict count), docs and threat model.
- **Wire.** None.
- **Acceptance.** Three-way table test: unchanged accepts, changed rejects and
  counts, never-sent rejects; deletes on the reverse pair are dropped and
  counted; a forward capture after an accepted refresh produces an empty diff;
  reverse allowlist empty means nothing applies.
- **Risks.** This lets the agent host write into the user's real browser. It
  must have its own key, its own allowlist, and be off by default.
- **Linux/Windows.** The reverse sink runs on Windows; needs slice 3's CDP
  reachability.

### Slice 10. OPFS spike (P3, S, spike only)

- **Problem.** Executor syncs OPFS; Pantry does not know whether any lane needs
  it.
- **Design.** Measure OPFS usage for the fleet's allowlisted origins with
  `Storage.getUsageAndQuota` and `FileSystem.getDirectory` on a lane browser.
  Exit criterion: if no allowlisted origin keeps auth-relevant data there,
  close the question and record it in the surfaces doc. If one does, write a
  separate spec for chunked transfer.
- **Files.** A script under `test/` or a doc; no product code.
- **Wire.** None in the spike.
- **Acceptance.** A written result with per-origin byte counts and no file
  contents.
- **Risks.** None beyond time.
- **Linux/Windows.** Run on the Linux lane host.

## 6. Deployment reference design

This section is the contract for the later `examples/fleet/` artifacts
(definition, units, task installer, scripts, runbook).

### 6.1 Topology

```
Windows source host (daily driver)             Linux sink host (agents)
  Chrome, one non-default user data dir          agentpantry-sink@<profile>   (systemd user, one per profile)
    per synced profile, loopback CDP port        sidecar per profile          (canonical store)
  agentpantry source, one scheduled task         lane browser per profile     (agentpantry browser, from sidecar)
    per profile, continuous                      agentpantry-verify.timer     (verify -all, then health)
  dials the sink over Tailscale     ───────►     agentpantry mcp              (stdio, started by the agent)
```

One profile is one config, one PSK, one sink listener and port, one sidecar,
one receipt log on each side. The sink keeps its Tailscale identity gate.
Continuous sync means the sink always holds the latest state the laptop
produced before it slept, which is the honest version of "works while the
laptop sleeps": sessions that expire while the laptop is off are caught by
`verify`, not prevented.

### 6.2 One definition

`profiles.toml` is checked in. It holds no secrets.

```toml
version = 1

[hosts.source]
os = "windows"
[hosts.sink]
os = "linux"
address = "sink.tailnet.example:0"     # port comes from each profile

[defaults]
receipts = true
resync_seconds = 300
max_capture_age = "36h"                # laptop may sleep overnight
max_verify_age = "8h"

[[profile]]
name = "work-github"
source_cdp_port = 9222
sink_port = 7801
lane_cdp_port = 9401
allow = ["github.com"]
deny = []
capture_localstorage = true
secret_names = ["GH_TOKEN"]
verify = [{ domain = "github.com", url = "https://github.com/settings/profile" }]
```

`fleet render` produces `profiles/<name>.toml` for each host. Rendered files
are build output: never edited, never regenerated by another script. Each
profile has its own allowlist; a shared list is expressed with a named
`[allowlists.<name>]` table that profiles reference, so sharing is visible in
the definition.

> **Amended by Slice 1 (implementation).** The schema above is implemented as
> written, with these additions. The full reference is [docs/fleet.md](fleet.md).
>
> - **`home` is required on every host** (`home = 'C:\Users\alice'`,
>   `home = "/home/agent"`). The renderer writes absolute paths, and a Windows
>   host's configs are rendered on Linux, where `%LOCALAPPDATA%` and `~` cannot
>   be expanded for the target account. This is the one change that makes the
>   example above invalid as written.
> - `role` on a host is optional when the table is named `source` or `sink`,
>   and required otherwise. Version 1 takes exactly one host of each role.
> - Optional `bind` and `[hosts.<name>.tailnet]` on the sink host, because a
>   sink config needs a listen address and, on a tailnet, identity selectors.
>   `address` stays the name the source dials.
> - Optional `enabled = false` on a profile parks it without making its key and
>   directories look like strays to `fleet check`.
> - A profile references a shared list with `allowlist = "<name>"`.
> - `lane_cdp_port`, `verify`, `max_capture_age` and `max_verify_age` are
>   parsed, validated and covered by the definition digest, but no rendered
>   config key carries them yet: `internal/config` has no lane or health
>   fields, and Slices 3 and 4 own adding them.
> - On a Windows sink the sidecar renders to
>   `%LOCALAPPDATA%\agentpantry\data\<name>\sidecar.db`; 6.3 gives no Windows
>   sidecar path because the reference deployment's sink is Linux.

### 6.3 Paths

| Item | Linux sink | Windows source |
|---|---|---|
| Rendered configs | `~/.config/agentpantry/profiles/<name>.toml` | `%LOCALAPPDATA%\agentpantry\profiles\<name>.toml` |
| Keys | `~/.config/agentpantry/keys/<name>.key` (0600) | `%LOCALAPPDATA%\agentpantry\keys\<name>.key` (owner-only ACL) |
| Sidecar (canonical store) | `~/.local/share/agentpantry/<name>/sidecar.db` | none |
| Receipts, verify log | `~/.local/state/agentpantry/<name>/` | `%LOCALAPPDATA%\agentpantry\state\<name>\` |
| Lane browser profile | `~/.local/share/agentpantry/<name>/chrome/` | none |

Canonical store: the per-profile sidecar on the sink is the only store of
record. The top-level `sidecar.db` and the per-profile backup databases are
retired during cutover (6.8). Backups, if wanted, are copies of the sidecar
made by the operator's backup system, not a second writer.

### 6.4 Keys

`fleet keys` on the sink creates one key per profile. Each key reaches the
Windows host through the existing SPAKE2 `pair` flow, one profile at a time, or
by an operator-controlled copy over SSH. `fleet check` fails on any shared key
digest. Rotation is per profile with `rotate-key`, then `rotate-key -finish`
once the source has reconnected on the new key.

### 6.5 Install: Linux sink (systemd user)

```sh
install -m 0755 agentpantry ~/.local/bin/agentpantry
agentpantry fleet check  -fleet profiles.toml
agentpantry fleet keys   -fleet profiles.toml -host sink
agentpantry fleet render -fleet profiles.toml -host sink -out ~/.config/agentpantry/profiles
loginctl enable-linger "$USER"
systemctl --user daemon-reload
for p in $(agentpantry fleet list -fleet profiles.toml); do
  systemctl --user enable --now "agentpantry-sink@$p.service"
done
systemctl --user enable --now agentpantry-verify.timer
```

Units shipped under `examples/fleet/systemd/`:

- `agentpantry-sink@.service`: `ExecStart=%h/.local/bin/agentpantry sink -config
  %h/.config/agentpantry/profiles/%i.toml`, `Restart=on-failure`, `RestartSec=5`,
  `UMask=0077`, `NoNewPrivileges=yes`.
- `agentpantry-lane@.service` (optional): `agentpantry browser -config ...
  -headless -keep-open -profile ... -port ...` for lanes that should stay up.
- `agentpantry-verify.service` (oneshot): `agentpantry verify -all -fleet ...`
  then `agentpantry health -fleet ... -on-fail %h/.config/agentpantry/alert`,
  with `OnFailure=agentpantry-alert.service`.
- `agentpantry-verify.timer`: `OnCalendar=*-*-* 00/6:00:00`,
  `RandomizedDelaySec=20m`, `Persistent=true`.

`fleet list` and the templated unit name are new in slices 1 and 2; today's
`install-service` derives one unit name per config and stays supported.

### 6.6 Install: Windows source (scheduled task)

```powershell
$dir = "$env:LOCALAPPDATA\agentpantry"
Copy-Item agentpantry.exe "$dir\bin\agentpantry.exe"
& "$dir\bin\agentpantry.exe" fleet render -fleet profiles.toml -host source -out "$dir\profiles"
# per profile: receive the key (pair), create the Chrome shortcut, install the task
& "$dir\bin\agentpantry.exe" pair -role source -config "$dir\profiles\work-github.toml" -code <code-from-sink>
& "$dir\bin\agentpantry.exe" chrome-shortcut -fleet profiles.toml -profile work-github
& "$dir\bin\agentpantry.exe" doctor -config "$dir\profiles\work-github.toml"
& "$dir\bin\agentpantry.exe" install-service -config "$dir\profiles\work-github.toml"
& "$dir\bin\agentpantry.exe" install-service -config "$dir\profiles\work-github.toml" -status
```

The task runs as the logged-on user at logon, not elevated, restarts on
failure, and has no time limit. The operator launches Chrome from the generated
shortcut; if Chrome is not running or was started without the debugging port,
the source backs off and `doctor` names the cause. `pair` flags and the
`chrome-shortcut`, `-status` and `fleet` commands are as specified in slices 1
to 3; exact flag names are fixed at implementation.

### 6.7 Health contract

For every profile in the definition, `health` asserts:

1. A rendered config exists on both hosts and matches the definition digest.
2. The sink received a frame within `max_capture_age`, and the last capture's
   per-surface counts are non-zero for every surface the profile enables.
3. Every declared verify check ran within `max_verify_age` and returned `ok`.
4. Receipts are enabled and the chain verifies.
5. No profile directory, sidecar or key exists that the definition does not
   name.

Any failure exits non-zero and invokes the alert hook with a value-free JSON
report. A profile the operator wants parked is marked `enabled = false` in the
definition, which removes it from 2 and 3 but keeps it visible.

### 6.8 Cutover from the daily-snapshot setup

1. Write `profiles.toml` for all existing profile directories (about 19),
   marking unused ones `enabled = false`. `fleet check` must pass.
2. Install the sink side (6.5) next to the old wrapper. New sidecars live at the
   new paths, so nothing is overwritten.
3. Install one Windows profile (6.6). Confirm a receipt on both sides and an
   `ok` verify.
4. Roll out the remaining profiles.
5. Disable the 03:10 timer and the backup and restore wrappers. Archive the old
   top-level sidecar and per-profile backups, then delete them after one week of
   green `health`.

### 6.9 Upgrade and rollback

- Upgrade order: sink binary first, then source. A newer sink always accepts an
  older source.
- Keep the previous binary as `agentpantry.prev` on both hosts. Rollback is:
  stop units or task, swap the binary, start. Rendered configs from the newer
  `fleet` remain valid because rendering never emits a key the older binary
  rejects unless a capability was enabled; disable `peer_capabilities` and
  re-render before rolling back past the slice that introduced it.
- Sidecar encryption (slice 6) is the one stateful step: run `sidecar decrypt`
  before rolling back to a binary older than slice 6, or delete the sidecar and
  let the source resync.
- After any upgrade: `fleet check`, `doctor` per profile, `health`.

## 7. Non-goals

- New macOS work of any kind: no Keychain reader, no launchd installer, no
  macOS UX. Two regression risks to watch: slice 2 touches `install-service`
  dispatch, and slice 6 adds per-OS key wrapping; on macOS both must fall
  through to today's behaviour (print-only install guidance, 0600 key file).
- A hosted service, relay, or daemon-by-default. MCP is stdio and started by
  the agent; alerting is a local hook.
- Password-manager territory: no password, passkey or payment data capture, no
  autofill, no general secret vault beyond named secrets.
- A second browser plane, a browser extension, or browser-driving MCP tools.
- History, bookmarks and tabs.
- P2P discovery or any transport that contacts hosts not named in config.
- Sync-all or blocklist policy modes.

## 8. Open questions for the operator

1. **Daily-driver data directory.** Is moving each synced Windows Chrome
   profile to a non-default `--user-data-dir` (one re-login per site)
   acceptable? If not, slice 3 depends on the Chrome 144+ toggle spike and will
   show a permission prompt at least once per Chrome start.
2. **How many Windows Chrome profiles feed the fleet,** and do they live in one
   Chrome user data directory today? One directory with several profiles
   depends on the T13 test.
3. **Does anything read `sidecar.db` directly** (scripts, the bespoke expiry
   SQL, other tools)? Slice 6 hides values from such readers.
4. **Alert destination.** What should the `-on-fail` hook call: mail, a
   webhook, a BrigadeStack handoff?
5. **Is refresh-back needed?** Name the sites where an agent refreshing a
   session has actually logged the laptop out. Without examples, slice 9 stays
   unbuilt.
6. **Which lanes need IndexedDB?** Name origins where cookies plus localStorage
   restore but the session is still logged out. That list sizes slice 8 and
   decides whether slice 10 is worth running.
7. **Linux sink key wrapping.** Is a 0600 key file beside the sidecar
   acceptable on the headless sink, or should the data key come from
   `systemd-creds` or another host secret store?
8. **MCP restore.** Should any agent be allowed to apply a restore
   (`allow_restore`), or is plan-only plus browser launch enough?
9. **Generic secrets manifest adapter.** Is there a CLI consumer that the
   `gh`, `openclaw` and `hermes` adapters and `run` do not cover?
