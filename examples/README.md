# Agent Pantry Examples

These examples are starting points. Copy the one closest to your setup into
`~/.config/agentpantry/config.toml`, edit paths and domains, then run
`agentpantry doctor` before starting the source or sink.

Use the same `psk.key` on both machines. Generate it on one side with
`agentpantry keygen` and copy it over a secure channel, or bootstrap it with
`agentpantry pair` and compare confirmation fingerprints. Keep the file mode
`0600`.

## Files

- `source-chromium.toml`: Linux Chromium-family source.
- `source-firefox.toml`: Firefox source.
- `source-cdp.toml`: Chrome DevTools Protocol source for app-bound Chrome.
- `source-local-none.toml`: source-side doctor config for local script-driven captures.
- `source-onepassword.toml`: source with a tagged 1Password service-account vault.
- `source-keepass-receipts.toml`: source with KeePass secrets and local receipts.
- `sink-tailnet.toml`: sink bound to its Tailscale IPv4 address with identity selectors.
- `sink-hermes.toml`: Sink with the default sidecar plus a Hermes Agent bundle.
- `sink-storagestate.toml`: Sink that keeps a Playwright/Puppeteer `storageState` file fresh for a scraping or job-hunting browser.
- `sink-gh-openclaw.toml`: Sink adapters for GitHub CLI and OpenClaw.
- `fleet/profiles.toml`: fleet definition that `agentpantry fleet render` turns into one config per profile and host. See [docs/fleet.md](../docs/fleet.md).
- `stdio-ssh.md`: Source-to-sink transport over SSH stdio.
