# Fleet: one definition for every profile

A deployment that syncs several browser profiles has one config, key, sink
listener, sidecar, and receipt log per profile, on each machine. `agentpantry
fleet` generates all of the configs from one checked-in file and reports where
a machine has drifted from it.

The definition is `profiles.toml`. It holds no secrets: keys are files created
by `fleet keys`, and the definition only decides where they live. A copyable
definition is in [`examples/fleet/profiles.toml`](../examples/fleet/profiles.toml).

## Commands

Every subcommand takes `-fleet <path>` (default `profiles.toml`).

```sh
agentpantry fleet list   -fleet profiles.toml
agentpantry fleet keys   -fleet profiles.toml -host sink
agentpantry fleet render -fleet profiles.toml -host sink -out ~/.config/agentpantry/profiles
agentpantry fleet check  -fleet profiles.toml -host sink
```

| Command | What it does | Exit status |
|---|---|---|
| `fleet list [-all]` | Prints enabled profile names, one per line. `-all` adds parked profiles. | 0, or 2 if the definition is invalid |
| `fleet render -host <name> -out <dir>` | Writes `<dir>/<profile>.toml` for every enabled profile, mode `0600`. Files whose bytes already match are left alone. It never deletes a file. | 0, or 2 on any error |
| `fleet check -host <name> [-dir <dir>] [-disk=false] [-json]` | Validates the definition, compares it with the rendered directory, and inspects key files and per-profile directories. | 0 clean, 1 drift, 2 could not run |
| `fleet keys -host <name> [-dir <dir>]` | Creates each enabled profile's missing key file, mode `0600`. | 0, 1 if an existing key file is unusable, 2 on any error |

`fleet check` exits 2, not 0, when a key or profile directory exists but cannot
be listed.

`fleet render` refuses a definition with a port collision, receipts off, or an
enabled profile with no allow entries, so those faults are never deployed.

### Rendering for another machine

Paths in a rendered config follow the target host's `os`, not the machine doing
the rendering. Rendering a Windows host's configs on Linux produces
`C:\Users\...` paths, and the reverse produces `/home/...` paths, so one
machine can render for the whole fleet:

```sh
agentpantry fleet render -fleet profiles.toml -host source -out ./rendered/source
```

Copy the directory to the host's profiles directory (see [Paths](#paths)).
`fleet check -host source -dir ./rendered/source` on the rendering machine
compares the configs only, and prints a note that key files and profile
directories were not inspected. Run `fleet check -host source` on the host
itself for the full check.

`fleet keys` and `fleet check` without `-dir` use the host's own directories,
so they refuse to run for a host whose `os` is not this machine's.

### Keys

`fleet keys` creates a key with an exclusive create: if anything already exists
at `<keys>/<profile>.key`, including an empty file or a symlink, it is left
untouched and reported as `exists` or `UNUSABLE`. It never prints key material.

Run it on one side, normally the sink, then carry each profile's key to the
other side with `agentpantry pair` or an operator-controlled copy. See
[Key management](key-management.md).

## Drift classes

`fleet check` prints one `DRIFT <class>: <profile>: <detail>` line per finding
and exits 1 if there is any. `-json` prints `{"ok": ..., "report": {...}}` with
the same findings. Findings name profiles, paths, and ports. They never carry a
key, a key digest, or a synced value.

| Class | Meaning |
|---|---|
| `missing-config` | An enabled profile has no `<profile>.toml` in the rendered directory. |
| `stale-config` | A rendered config's bytes differ from what the definition renders now: edited by hand, rendered from an older definition, or not written by `fleet render`. |
| `extra-profile` | A config, key file, or per-profile directory exists for a name the definition does not contain, or a config exists for a parked profile. |
| `shared-key` | Two configs name the same `key_path`, or two key files hold the same key. |
| `shared-sidecar` | Two sink configs write the same sidecar file. |
| `port-collision` | Two profiles use the same port on one host, in the definition or in the rendered configs. |
| `receipts-off` | `defaults.receipts` is not `true`, or a rendered config has receipts disabled. |
| `empty-allowlist` | An enabled profile has no allow entries and would sync nothing. |

Each rendered config starts with a header:

```toml
# fleet-definition-sha256: <64 hex digits>
# fleet-host: sink
# fleet-profile: work-github
```

The digest covers the definition's meaning, so comments, key order, and line
endings do not change it, and any change to a value does. `fleet check` uses it
to say whether a stale config came from a different definition or was edited
after rendering.

## Definition reference

```toml
version = 1
```

`version` is required and must be `1`. Unknown keys, and keys spelled with
uppercase letters, are errors.

### `[hosts.<name>]`

Exactly one source host and one sink host.

| Key | Required | Meaning |
|---|---|---|
| `os` | yes | `"linux"` or `"windows"`. Selects path syntax and layout. |
| `role` | unless the table is named `source` or `sink` | `"source"` or `"sink"`. |
| `home` | yes | Absolute home directory of the account that runs agentpantry on that host, in that host's syntax: `/home/agent` or `'C:\Users\alice'`. Environment variables and `~` are not expanded. |
| `address` | sink only, required | Host name or IP the source dials. No port, or the placeholder `:0`; the port is each profile's `sink_port`. Bracket an IPv6 literal: `[fd7a::1]`. |
| `bind` | sink only | Listen host. Default `127.0.0.1`. `"tailnet"` listens on the Tailscale IPv4 address and requires the `tailnet` table below. |
| `[hosts.<name>.tailnet]` | sink only | Copied into every sink config's `[tailnet]` table. |

### `[defaults]`

| Key | Meaning |
|---|---|
| `receipts` | Must be `true`; `false` or absent is `receipts-off` drift. |
| `resync_seconds` | Source resync interval, rendered into source configs. |
| `max_capture_age`, `max_verify_age` | Go durations such as `"36h"`. Validated and covered by the digest. No rendered config key carries them yet. |

### `[allowlists.<name>]`

A shared domain list with `allow` and `deny`. A profile opts in with
`allowlist = "<name>"`.

### `[[profile]]`

| Key | Required | Meaning |
|---|---|---|
| `name` | yes | Lowercase letters, digits, `.`, `_`, `-`; unique. It becomes a file and directory name on both hosts. |
| `enabled` | no | `false` parks the profile: nothing is rendered and no key is created, but its existing key and directories are not reported as `extra-profile`. Ports are still reserved. |
| `source_cdp_port` | if enabled | Loopback DevTools port of the daily-driver browser. Rendered as a `cdp` browser at `http://127.0.0.1:<port>`. |
| `sink_port` | if enabled | The sink listener port and the port the source dials. |
| `lane_cdp_port` | if `verify` is set | DevTools port of the lane browser on the sink. Checked for collisions; no rendered config key carries it yet. |
| `allowlist` | no | Name of a shared `[allowlists.<name>]`. |
| `allow`, `deny` | no | Domains for this profile, added to the shared list's. Deny wins over every allow entry. |
| `capture_localstorage` | no | Rendered on the source's browser entry. |
| `secret_names` | no | Named secrets to sync. Adds a secrets directory on the source and the `secrets` surface on the sink. |
| `verify` | no | `{ domain, url }` session checks. The URL must be `http` or `https` with a host inside that domain. Validated; no rendered config key carries them yet. |

## Paths

`fleet render` writes these paths into configs, and `fleet keys` and
`fleet check` use them as defaults.

| Item | Linux | Windows |
|---|---|---|
| Rendered configs | `<home>/.config/agentpantry/profiles/<name>.toml` | `<home>\AppData\Local\agentpantry\profiles\<name>.toml` |
| Keys | `<home>/.config/agentpantry/keys/<name>.key` | `<home>\AppData\Local\agentpantry\keys\<name>.key` |
| Sidecar (sink) | `<home>/.local/share/agentpantry/<name>/sidecar.db` | `<home>\AppData\Local\agentpantry\data\<name>\sidecar.db` |
| Synced secrets (sink) | `<home>/.local/share/agentpantry/<name>/secrets` | `<home>\AppData\Local\agentpantry\data\<name>\secrets` |
| Secret files (source) | `<home>/.config/agentpantry/secrets/<name>` | `<home>\AppData\Local\agentpantry\secrets\<name>` |
| Receipts | `<home>/.local/state/agentpantry/<name>/receipts.jsonl` | `<home>\AppData\Local\agentpantry\state\<name>\receipts.jsonl` |

A rendered config is an ordinary config: run it with `-config <path>`, and
check it with `agentpantry doctor -config <path>`.
