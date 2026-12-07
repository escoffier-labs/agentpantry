# agentpantry threat model

agentpantry mirrors a user's own authenticated browser sessions and secrets from
a source machine to a sink machine they also control. This document states what
the design protects, what the operator must do for those guarantees to hold, and
what is explicitly out of scope.

## What is protected

- **Channel confidentiality, integrity, and authentication.** Every frame is
  AES-256-GCM. Both ends load the same pre-shared key (`keygen` or `pair`,
  stored `0600`). An attacker on the network path cannot read, modify, or forge
  frames without the key.
- **Cross-session replay.** Each connection begins with a random session salt; the
  per-session AES key is derived via HKDF(preSharedKey, salt). A frame captured
  from one session fails authentication on another. Over TCP the sink issues a
  fresh salt per connection, so an attacker cannot force salt reuse.
- **In-session replay / reordering.** A monotonic per-frame counter (bound as AEAD
  additional data) is rejected if it does not advance.
- **Opt-in scope.** Cookies sync only for domains in the allow list (empty allow
  = nothing). Secrets sync only from the configured `secrets_dir`, optionally
  narrowed by a secret-name allow/deny policy. Config loading rejects unknown
  keys in `[domains]` and `[secret_names]`, and case variants of the section
  names or their `allow` and `deny` keys. For other unknown keys, the typo
  check folds case and removes `-` and `_` from the first dotted component,
  then rejects names within two edits of either policy
  section name. It also splits each unknown key component on `-` and `_`
  and rejects the key if a resulting word exactly matches a policy word such as
  `allow`, `denylist`, or `blocked`. The `[tailnet]` and `[onepassword]` tables have
  their own checks. A list under an unrelated unknown key such as
  `[cookies] exclude` still receives a warning from `doctor`.
  Domain entries use lowercase ASCII host names with labels of letters,
  digits, `-` and `_` separated by single dots, with
  at most one leading dot and no trailing dot, wildcard, scheme, port or path.
  Internationalized names are written in punycode. An IPv4 address is written
  as four plain decimal parts (`127.0.0.1`, never `127.1` or `0x7f000001`).
  An IPv6 literal is accepted
  with or without brackets, in the form a browser stores it: compressed,
  lowercase, no zone, and hex for an IPv4-mapped address (`::ffff:7f00:1`).
  Secret-name entries must be non-empty and
  otherwise remain exact, case-sensitive names.
- **localStorage is opt-in and narrow.** `localStorage` capture is off by
  default, enabled per browser with `capture_localstorage` on a `kind = "cdp"`
  source only (disk profiles cannot be read safely while the browser holds the
  lock). Each item's origin is checked against the same deny-wins domain allow
  list before it is captured or sent, and a non-http(s) origin is dropped.
  Values are session secrets and are never logged, on either end or in CDP error
  text.
- **On-disk perms.** The pre-shared key, plaintext sidecar, secret files,
  receipt logs, and adapter outputs are `0600`; directories `0700`.
- **Sync receipts attest event and digest, not confidentiality.** When
  `[receipts]` is enabled, each successful send or apply appends one JSON line
  with timestamp, this node's configured identity (default: hostname), event
  type, a value-free payload digest, a monotonic `seq`, the previous receipt
  hash, and an HMAC derived from the PSK. A `0600` tip file beside the log
  (`receipts.head`) stores the last seq and hash so a deleted or truncated log
  fails `receipts verify`. The transport is PSK-only: identity is asserted by
  the writer, not proven (`source_id` and `sink_id` both name this node). Receipts never contain cookie values, secret values,
  or localStorage values. They do not authenticate against a compromised
  signer key, and they do not keep synced material confidential. `payload_hash`
  is hashed, not confidential: hosts and secret names in the summary are
  guessable by recomputation.
- **Desktop app targets fail closed.** `desktop-app=codex|claude --dry-run`
  reads profile, lock, and cookie-path metadata only. It does not open the app's
  cookie database. Actual restore and read-back verification are rejected until
  agentpantry has a supported injection bridge or can prove that the app is
  stopped, its schema and encryption are compatible, a private backup can be
  made, and read-back verification is available. The refusal directs the
  operator to stop the app, inspect with `--dry-run`, leave the profile
  unchanged, retain the sidecar, and use an existing supported target.
- **The source plan is read-only.** `source --dry-run` builds its report from
  the parsed config and `stat` metadata. It does not load the key, read or
  decrypt cookie, localStorage, or secret values, query the keyring, contact a
  CDP endpoint or the peer, send a salt or frame, or write state or receipts.
  It reports account identity as unknown and never treats a cookie count as a
  working login. No transport, policy, or file-mode invariant changes.
- **Ephemeral env injection is memory-only for one child.** `agentpantry run`
  loads already-synced named secrets into memory, re-filters them with
  deny-wins `[secret_names]`, and starts one command with those values in the
  environment. It never writes values to a staging file and adds no network
  listener. Loader and interpreter variables (`PATH`, `LD_PRELOAD`,
  `NODE_OPTIONS`, `PYTHONPATH`, and similar) are refused so a synced name
  cannot hijack the child. `HOME`, names ending in `_PROXY`, the git and SSH
  helper variables and the CA bundle variables are refused for the same
  reason: they redirect what the child executes, where it connects or which
  certificates it trusts. On Unix, SIGINT, SIGTERM, SIGHUP and SIGQUIT to the
  wrapper are
  forwarded to the child so a signaled wrapper does not leave a secret-bearing
  process running. On Windows, signals are not forwarded. Handshake, PSK, and
  frame crypto are unchanged.

## Operator responsibilities

These are required for the guarantees above to hold:

- **Bind the sink to loopback** (`127.0.0.1`) or to a trusted private network
  (for example a VPN such as Tailscale/WireGuard or an SSH tunnel). The default
  is loopback; `doctor` and `agentpantry sink` startup both warn on a wider
  bind.
- **Keep the pre-shared key secret.** Anyone with the key can send frames to the
  sink. Copy it over a secure channel, or bootstrap it with `pair` and then
  keep it `0600`.
- **Treat a pairing code as a one-time password.** Share it out of band, do not
  reuse it, and compare the printed confirmation fingerprint on both ends
  before the first sync. The pairing listener defaults to loopback
  (`127.0.0.1:8787`) and does not inherit the sink `peer` bind; pass `-bind`
  to widen. Run it on loopback or a trusted private network.
- **Treat a CDP debugging port as sensitive.** `kind = "cdp"` requires launching
  Chrome with `--remote-debugging-port`, which grants full browser control to
  anything that can reach it; bind it to loopback only.
- **Prefer `run` over disk when the consumer can take env vars.** Keep
  `[secret_names]` deny-wins tight; `run` has no bypass flags. Do not log child
  argv in a way that echoes secret values (names are fine). A compromised sink
  account still sees whatever was synced, whether via files or env.

## Key lifecycle checklist

One consolidated pass over the transport pre-shared key (PSK) and its derived
session keys, from creation to retirement. Each row states what the code
actually does today. Where a property is not implemented, the row says so
instead of implying it. This checklist covers transport keys only. Browser and
vault keys (the Secret Service passphrase or "peanuts" fallback for Linux
Chromium, the DPAPI-unwrapped AES key from `Local State` on Windows, the 0600
key file for a KeePassXC-backed secret store) are separate key material with
their own lifecycles and are out of scope here.

| Stage | What the code does | Operator action |
|---|---|---|
| **PSK generation** | `agentpantry keygen` writes a random 32-byte key (`crypto/rand`) as 64 hex chars to `psk.key` (default `$XDG_CONFIG_HOME/agentpantry/psk.key`, or `~/.config/agentpantry/psk.key` when `XDG_CONFIG_HOME` is unset), mode 0600, via an atomic same-directory temp-file write that refuses symlinked paths. With `--backup` (the default) an existing key is first copied to `psk.key.bak.<UTC timestamp>`, also 0600. `agentpantry pair` is an additive alternative that derives the same 32-byte file via SPAKE2 (see Pairing below) and writes it through the same `keyfile` path. (`internal/keyfile`, `internal/privfile`, `internal/pair`, `cmd/agentpantry`) | Generate on the sink with `keygen` and copy the file, or run `pair` on both ends and compare confirmation fingerprints. Both ends load the same file. |
| **File permissions** | Key, old-key, and backup files are created with mode 0600 (the temp file is created 0600, then renamed, with no window at a looser mode). Parent directories are created 0700. On non-Windows, `Load` rejects a key file whose mode grants any group/other bits, checked on the open descriptor. Windows does not enforce Unix 0600 semantics, and the load-time mode check is skipped there. (`internal/keyfile/keyfile.go`) | Keep the key at 0600 and off shared storage. `doctor` verifies that the key exists and is 32 bytes, plus mode 0600 on non-Windows. |
| **Rotation window** | `agentpantry rotate-key` (sink) preserves the current key at `psk.key.old` (0600) and writes a fresh key. A second rotation is refused while one is in progress. The sink re-reads the key files per connection, so a running sink picks up the rotation without a restart and accepts new connections under either key. It tries the new key first, and the first authenticated frame pins the session to that key. An old-key session logs a warning. `rotate-key -finish` deletes `psk.key.old` and ends the window. (`internal/keyfile`, `internal/transport/fallback.go`, `cmd/agentpantry`) | Finish promptly: until `-finish`, a holder of the old key is still accepted. `doctor` and `status` show a rotation in progress. |
| **Session-key lifetime** | Each connection opens with a fresh random 16-byte salt. Over TCP the sink issues it, while over `--stdio` the source does. The connection derives a per-session 32-byte AES-256-GCM key via HKDF-SHA256(PSK, salt, info `"agentpantry/v1 session"`). The key lives only inside that connection's sealer/opener and is dropped when the connection closes. A new connection means a new salt and a new key. During a rotation both candidate session keys are derived from the same salt. Pairing does not change this path: after `pair` writes `psk.key`, sync still uses `SendSalt`/`RecvSalt` and the same HKDF info string. (`internal/transport/handshake.go`, `envelope.go`, `internal/pair`) | None. Never make the salt static or reuse a session key. |
| **Zeroization** | **Not implemented.** Neither the PSK, the derived session keys, nor browser/vault keys are overwritten in memory. They are ordinary Go byte slices released to the garbage collector when no longer referenced. There are no zeroize/wipe calls in the codebase. | Do not rely on memory scrubbing. Protect key material at rest (0600, host access control) and assume key bytes may persist in process memory while the process runs. |
| **Recovery** | There is no escrow or recovery path for a lost PSK. `keygen` on the sink is the blunt recovery path: stop or close existing sink sessions, redistribute the replacement PSK, then restart persistent sources (they load the key once at startup). Unlike `rotate-key`, the sink accepts only the new key from that moment, so sources still holding the old key stop authenticating. (`cmd/agentpantry`, docs/key-management.md "Rotating the pre-shared key") | On suspected exposure, prefer `rotate-key` for zero-downtime rotation, finish it promptly, and delete any `psk.key.bak.*` files: they are live retired key material. |

Explicit limitations that follow from the above (detailed in the tradeoffs
section below): no forward secrecy, because the PSK is long-lived. Old-key
acceptance lasts for the rotation grace window. `--stdio` gets session
separation from the salt but relies on the surrounding channel (for example
SSH) for replay protection. Retired key material on disk (`psk.key.old`,
`psk.key.bak.*`) stays sensitive until the operator deletes it. Pairing
establishes the PSK; it does not add forward secrecy to later sync sessions.

## Pairing (SPAKE2 short code)

`agentpantry pair` is an optional setup phase that runs **before** a durable
PSK exists on both ends. It is not a replacement for the session-salt
handshake and is not used again once `psk.key` has been written.

- **What happens.** The sink generates an 8-character Crockford code (40 bits,
  `XXXX-XXXX`), listens on a dedicated TCP address, and waits. The source
  dials that address and both sides run SPAKE2 (RFC 9382, Edwards25519) with
  the code as the password and fixed identities
  `agentpantry/v1 pair-source` / `agentpantry/v1 pair-sink`. The SPAKE2 shared
  secret is mapped to a 32-byte PSK via HKDF-SHA256 with info
  `"agentpantry/v1 pair-psk"` (distinct from `"agentpantry/v1 session"`).
  Built-in SPAKE2 confirmation MACs must verify before either side writes
  `psk.key`. Both ends then print `SHA-256(PSK)[:8]` as a hyphenated hex
  fingerprint for operator compare.
- **Limits during the window.** The sink accepts at most three failed SPAKE2
  *code* attempts (idle or stray TCP connects do not count). That attempt
  cap is a hard bound: a new exchange is not started when
  `failures + inFlight >= 3`; those connections are closed as stray and do
  not count. At most four concurrent exchanges are a secondary DoS limit.
  Connections beyond either cap are closed without a SPAKE2 attempt. The
  listener defaults to `127.0.0.1:8787`
  and does not inherit the sink config `peer` (an explicit `-bind` is
  required to widen; an empty host such as `:8787` is treated as
  all-interfaces). Each pairing TCP exchange is deadline-bounded (2s to the
  first byte, then 30s), and the listener expires after two minutes by
  default. Pairing frames are length-prefixed and capped at 1 KiB (separate
  from the 8 MiB sync frame cap). A wrong code fails confirmation and does
  not write a key. Pairing refuses to start while a `rotate-key` grace file
  (`psk.key.old`) exists. Re-pairing an existing key backs it up like
  `keygen` (`psk.key.bak.*`) and is bootstrap/recovery, not a substitute
  for `rotate-key`.
- **Peer validation.** SPAKE2 detects a password mismatch. The sink verifies
  the initiator confirmation MAC before sending its own (RFC 9382 ordering).
  That does not by itself prove the operator paired with the intended
  machine if the code was shared with the wrong peer. Compare the
  confirmation fingerprints before the first `source`/`sink` sync. This is a
  new check the file-copy PSK path does not need, because copying one file
  cannot silently agree a different key with a third party who also has the
  code.
- **After pairing.** Tear down the pairing listener (the command exits).
  Steady-state sync never sends the short code again. Session salts and
  per-session HKDF keys continue to work exactly as in the checklist above,
  including the `--stdio` salt-direction inversion.

Newly exposed residual risks (also listed under tradeoffs): online guessing
of the short code during the pairing window, pairing MitM if the operator
mistypes or shares the code with the wrong host, and a new pre-auth protocol
surface on the pairing bind address. The resulting artifact is still a
long-lived PSK, so pairing does not add forward secrecy.

## Not protected / tradeoffs

- **The plaintext sidecar is cleartext at rest** on the sink. Treat the sink as a
  secret store; restrict access to the sink account. The real-Chrome re-encrypt
  surface avoids cleartext cookies but the secrets and adapter outputs may still
  be cleartext on disk by design (tools need to read them).
- **Enabling `localStorage` capture widens what leaves the source browser.** When
  turned on, a broader class of in-browser secrets (auth tokens, refresh tokens,
  device IDs) is mirrored, not just cookies. It is opt-in, off by default,
  CDP-only, and gated by the domain allow list so the blast radius stays
  deliberate. Captured `localStorage` is cleartext at rest in the sidecar and the
  storageState file, like cookies. `sessionStorage`, IndexedDB, service worker
  state, and cache remain out of scope.
- **A compromised source or sink host** sees the synced sessions. agentpantry
  protects the link, not a compromised endpoint.
- **Desktop app detection is heuristic.** The default Codex and Claude profile
  paths follow each OS user-config convention. A Chromium cookie filename does
  not establish encryption compatibility, and an absent Electron singleton
  lock does not prove the app is stopped. The current adapter reports those
  limits and performs no app write.
- **Short-code pairing is guessable during its window.** The code has 40 bits
  of entropy. The sink locks after three failed SPAKE2 code attempts (and
  will not start another exchange once in-flight plus already-failed
  attempts reach that cap), runs at most four exchanges at once as a DoS
  limit, and expires the listener after two minutes, and pairing should
  stay on loopback or a trusted private network. An attacker who can
  reach the pairing bind and guess the code
  before lockout becomes the peer; compare confirmation fingerprints and
  re-pair (or `rotate-key`) if the code or fingerprint was exposed.
- **Pairing MitM if the code is shared with the wrong machine.** SPAKE2
  confirmation fails on a password mismatch, but two honest peers that both
  received the same code will agree a PSK. The printed fingerprint is the
  operator check that the intended pair succeeded.
- **Pre-auth pairing listener.** `pair --role sink` is a short-lived
  unauthenticated TCP accept loop (attempt-capped, TTL-bounded, 1 KiB frames).
  It is a distinct pre-auth surface from the sync sink's 32 connection slots.
- **Pre-auth connection slots on the sink.** The sink serves at most 32 concurrent
  TCP connections, each held up to 30 seconds waiting for the first
  authenticated frame before the connection is closed. A peer that can reach the
  bind address without the PSK can occupy all slots for that window and delay
  legitimate sources from connecting. This is a residual availability risk, not a
  confidentiality breach; keep the sink on loopback or a trusted private
  network (see operator responsibilities above).
- **Cookie names and hosts may appear in logs.** The source warns on stderr when
  synced cookies are near expiry (`cookie name@host expires ...`). `inventory
  --json` includes `name` and `host` for near-expiry rows. Cookie values and
  `localStorage` values are never logged. Sync receipts hash identifiers into
  `payload_hash` and store only that digest (`payload_hash` is hashed, not
  confidential). They still leak that a sync happened, when, and the asserted
  local identity.
- **No forward secrecy.** The pre-shared key is long-lived; if it leaks, past
  captured ciphertext from the same key is at risk (the session salt separates
  sessions but is derived from the same long-lived key). Rotation is
  operator-driven via `agentpantry rotate-key` on the sink: it writes a fresh
  key and preserves the previous one beside it, the sink accepts new
  connections under either key, and `rotate-key -finish` retires the old key
  once the source has been updated. During that grace window a holder of the
  old key is still accepted, so finish promptly; `doctor` and `status` surface
  the in-progress state. Rotation does not protect ciphertext already captured
  under the old key. The preserved old-key file is 0600 and removed by
  `-finish`.
- **`--stdio` replay protection relies on the underlying channel.** Over a one-way
  pipe the source issues the salt, which gives session-key separation but not
  standalone replay protection; run it inside an authenticated, integrity-
  protected channel such as SSH.
- **Not a password manager.** Secrets are relayed and written to the surfaces you
  enable; agentpantry is not a vault of record.
- **Ephemeral env injection is visible to local inspectors.** Any local process
  that can `ptrace`, read `/proc/<pid>/environ`, or inspect the child on Windows
  while it runs can see the injected values. The wrapper holds secret bytes in
  memory for the invocation; zeroization is not implemented (same as PSK and
  session keys). `run` does not shrink secrets already written by the on-disk
  `secrets` surface.

## Tailnet identity gate

The optional `[tailnet]` policy adds network peer authentication bound to the
Tailscale node key before any agentpantry byte is sent by the sink or pairing
listener. It does not replace the PSK: a compromised allowed node still needs
the PSK to sync. A compromised local tailscaled defeats the gate, which is why
the PSK stays mandatory. Pairing still uses the one-time SPAKE2 code.

The shared CGNAT range `100.64.0.0/10` alone proves no Tailscale identity. The gate
requires the accepted socket's local IP to be a current self Tailscale address,
then binds WhoIs Node.Addresses to the exact remote IP, including IPv4-mapped
normalization. Remote addresses must be in that CGNAT range or
`fd7a:115c:a1e0::/48`. Missing fields, errors, malformed addresses and timeouts
all deny. LocalAPI must be reachable and Running before listening or printing a
pairing code. Lookups have a three-second deadline, a global four-lookup limit
independent of sink connection slots, and singleflight coalescing for identical
remote IP:port pairs.
Shared lookups have a three-second context independent of callers. Each caller
can cancel its own wait, and ingress is checked separately for each connection.
There is no positive cache. Only successful WhoIs results with an unauthorized
identity or a remote-address mismatch are cached as denials for 15 seconds in a
bounded map. Capacity, timeout, cancellation, transport and ingress failures
deny that connection without entering the cache.
Revocation and tag changes affect the next lookup. Denials close with zero bytes
and produce at most one generic stderr line per second with remote IP and known
StableID, never a mutable name as the primary identifier. Pairing denials consume
no code attempts. A maximum of four pending pairing connections authorize
concurrently, so one slow peer cannot block accepting another peer.

Prefer StableIDs for individual nodes. Tags are role identities and are safe only
with tight `tagOwners`. A numeric UserID authorizes every untagged device of that
user. Tagged nodes cannot match UserIDs. Mutable node names, MagicDNS names and
login names never authorize connections. Operators should restrict the sink port
to the source tag using a Tailscale grant or ACL as defense in depth.

`allow_loopback = true` is an explicit bypass on a loopback listener for loopback
peers. It trusts every local process and any SSH tunnel terminating locally and
does not verify Tailscale identity. Doctor and startup report this bypass.
Stdio has no network peer and retains its existing salt direction. PSK checks,
per-connection salt plus HKDF, strictly monotonic replay counters, deny-wins
domain and secret-name policy, 0600 file modes, and the dual-key rotation grace
window are unchanged.

## 1Password CLI source

The service-account token has the same handling class as a KeePass key file.
Use a dedicated read-only account limited to one dedicated vault. All vaults
readable by that account are in the token's blast radius. Exact tag matching is
selection inside the pinned vault. It cannot restrict the account permissions.

The token is opened once per poll. Unix uses a no-follow, nonblocking open and
checks the descriptor for a regular file, current-user ownership and private
mode bits. Windows rejects reparse points and checks the opened handle's owner
and DACL. Only the current user, SYSTEM and Administrators may receive grants.
The file is read with a size bound, allowing rotation between polls.

Each child receives only the token, private config directory and private HOME.
Windows also receives APPDATA, LOCALAPPDATA, TEMP and TMP pointing into that
directory, and SystemRoot. Nothing else is inherited. Every invocation passes
`--cache=false`. Its working directory and config directory are a private
per-poll directory removed after the poll. Windows installs a protected DACL.

A same-UID process can inspect the child's token environment and can already
read the token file. Tokens and secret values can enter core or crash dumps.
Go provides no zeroization guarantee. Operators must control same-UID processes
and crash collection. No raw child stdout, stderr, exit text or crash output is
returned in diagnostics. Errors use fixed categories and token text is redacted
before error classification.

The canonical CLI binary is trusted with the token. Identity pinning and binary
and parent-directory permission checks detect replacement between calls. These
checks do not eliminate same-UID modification, privileged tampering or the race
between checking a path and executing it. A source restart accepts a newly
validated binary. CLI versions older than 2.18.0 are rejected.

Output, per-value, item-count, inventory and time limits bound a poll below the
8 MiB transport frame cap. Any failed list/get or parse discards the candidate
cache and inventory. Only a complete successful read commits new state. The
source's existing unavailable-reader and cross-source collision behavior keeps
the sink's last set. A rate limit postpones requests for one polling window.
An empty selection after a non-empty successful poll fails the reader and keeps
the prior inventory. Names claimed by a new item retain the old value until
the old item has been absent under that name on 2 successful polls during the
reader lifetime. This delays
intentional revocation. Renames retain the old name during confirmation.

Unix timeout and output-limit cancellation kill the process group. A descendant
that calls `setsid()` can leave the group and outlive that kill. The Unix control
bounds the original process group. The Windows Job Object covers the whole tree.
Windows
starts a suspended child, assigns it to a kill-on-close Job Object, then resumes
it. Assignment failure terminates the suspended child. Closing the job kills
its descendants. Windows uses ACLs and Job Objects in place of Unix modes and
process groups. Windows tests require a Windows runner for execution.

Session salt, HKDF keys, replay counters, deny-wins policies, 0600 secret files
and the sink's dual-key rotation window are unchanged.

## Persistent source deletion baselines

Source deletion state is specific to one config. `a.toml.state.json` and
`b.toml.state.json` remain separate even when the configs share a directory.
The 0600 JSON contains sync status, identity metadata, exported secret names,
and secret deletion expiry times. It also contains exported cookie host/name/path
keys and exported localStorage origin/key-name pairs so the source can delete
those entries after a reconnect or restart. The file contains no entry values
or PSK bytes. Names and browser keys can reveal which credentials and sites
are configured, so the file remains trusted local metadata.

Both the state filename and bound config identity use the fully resolved real
config path. The source resolves it before loading the config, follows symlinks
and uses the final opened-handle path on Windows. Retargeting a config alias
cannot reuse its former target's deletion baseline. Renames and moves get fresh
identity and cannot delete exports from the old path.

The binding includes resolved config path, hostname, receipt identity and
configured sink peer. The PSK is deliberately excluded. Transport key rotation
must preserve revocations pending for the same source and destination. No PSK
fingerprint is stored, avoiding an offline candidate-key oracle. Old fingerprint
fields are ignored and disappear after the next successful state commit. Any
mismatch invalidates the file's secret and browser deletion baselines. It logs
once per source process and rewrites the file only after the next
successful secret commit. Missing, corrupt, legacy and mismatched state cannot
authorize baseline deletes. Loading reads at most 4 MiB plus one overflow byte.
Larger state is invalid and cannot supply a baseline. The source reserves
space for existing browser keys and the candidate secret metadata before
admitting new browser keys within the same 4 MiB limit. It omits new entries
that do not fit and defers absence-based deletion for affected cookie hosts
or storage origins. Other pending revocations can still proceed. If the
remaining metadata exceeds the state limit, or the whole frame exceeds the
transport limit, the source can send a delete-only frame and retain the prior
baseline for retry. The old shared `state.json` is read only for status display
and is never migrated as deletion authority.

The source holds an exclusive nonblocking advisory lock on a sibling `.lock`
file before reading any baseline. Windows checks existing lock-file ownership
and DACL grants against the current user, SYSTEM and Administrators, even when
the file predates startup. A broader ACL is rejected. Unix uses `flock` and Windows uses
`LockFileEx`. The lock survives reconnect resets and is held until source exit.
All baseline reads and read-modify-write commits happen under that lock. A
second cooperating source for the same config fails fast. Lock files are never
unlinked by the application. OS handle cleanup releases the lock on a crash.

After restart or reconnect, restored names stay separate from an empty value
snapshot. All current values are upserted again, including empty ones, and
missing names are deleted after a fully successful secret read. Removing a
secret source or untagging entries therefore revokes their sink values across
restarts. Reader errors, cross-source collisions and the 1Password
empty-selection error suppress the entire secret diff, including tombstone
replays.

The browser baseline survives incomplete observations and can authorize a
delete after a later complete observation of absence. Zero configured storage
readers provide no observation of absence. Domain policy denial can revoke a
tracked entry in either case. A failed stream write leaves prior keys in the
baseline. A successful delete write followed by a state commit removes the
corresponding keys. The bounded tombstone replay described below applies to
secret names.

When the source saves a secret deletion, it records a names-only tombstone
expiring 7 days after the send that created it. Full resends on reconnect or
restart replay unexpired tombstones. Tombstones are capped at
1,000 entries. On overflow the oldest first-send deadlines are dropped, with a
warning naming the count. Those evicted names lose their remaining retry window. Replays keep the original
expiry. Reappearing permitted names clear their tombstones.

The source promotes new keys only after the complete length prefix and sealed
payload have been written without a stream error. A short write leaves an
incomplete frame. A write error can also be ambiguous if the full frame
reached the sink before the error, so the source grants no new deletion
authority on any write error. The source reports a state save failure after
a complete stream write and retains the new metadata in memory under the
same writer lease and binding. It uses that metadata on reconnect and can
persist it or its successor on a later cycle.

The protocol has no sink acknowledgement. A successful stream write
establishes that the local writer accepted the full frame. The sink can still
fail before applying it, so the source cannot prove ownership of a same-key
sink entry from the write alone. If the source exits or crashes after a write
and before the new baseline reaches disk, or an ambiguous write error follows
sink apply, newly applied entries may lack a source record for later
revocation. Recording new authority before writing would let an unsent upsert
authorize deletion of an independent same-key sink entry. These cases can
require operator cleanup. Secret tombstones provide a bounded retry window for
lost deletes on reconnect or restart. State binding, writer exclusion and
tombstones preserve session salt, replay protection, deny-wins policy,
secret-file permissions and dual-key rotation.
