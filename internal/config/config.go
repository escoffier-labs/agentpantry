package config

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/BurntSushi/toml"
	"github.com/escoffier-labs/agentpantry/internal/onepassword"
	"github.com/escoffier-labs/agentpantry/internal/policy"
	"github.com/escoffier-labs/agentpantry/internal/privfile"
	"github.com/escoffier-labs/agentpantry/internal/tailnet"
)

// PeerNone is the case-sensitive source-only sentinel for local, externally
// scheduled deployments that do not use a network peer.
const PeerNone = "none"

// BrowserRef names a browser profile and its cookie store path.
type BrowserRef struct {
	Kind       string `toml:"kind"` // "chromium" | "firefox" | "cdp"
	Profile    string `toml:"profile"`
	CookiePath string `toml:"cookie_path"`
	URL        string `toml:"url"` // cdp: DevTools base URL, e.g. http://127.0.0.1:9222
	// CaptureLocalStorage, cdp only, also mirrors localStorage for permitted
	// origins. Off by default: it widens what leaves the source browser.
	CaptureLocalStorage bool `toml:"capture_localstorage"`
}

// AdapterRef declares a per-CLI or per-harness adapter sink surface.
type AdapterRef struct {
	Type     string            `toml:"type"`     // "netscape" | "storagestate" | "gh" | "openclaw" | "hermes"
	Path     string            `toml:"path"`     // target file, or hermes bundle directory
	Secret   string            `toml:"secret"`   // gh: secret Name holding the token
	Host     string            `toml:"host"`     // gh: default "github.com"
	User     string            `toml:"user"`     // gh: optional user field
	Profiles map[string]string `toml:"profiles"` // openclaw: secretName -> profileKey
}

// Config is the on-disk configuration for either role.
type Config struct {
	OnePassword     *onepassword.Config `toml:"onepassword,omitempty"`
	Tailnet         *tailnet.Policy     `toml:"tailnet,omitempty"`
	Role            string              `toml:"role"` // "source" | "sink"
	Peer            string              `toml:"peer"` // dial target (source) or bind addr (sink)
	KeyPath         string              `toml:"key_path"`
	Surfaces        []string            `toml:"surfaces"`
	Browsers        []BrowserRef        `toml:"browsers"`
	SecretsDir      string              `toml:"secrets_dir"`       // source: read from; sink: write to
	KeepassPath     string              `toml:"keepass_path"`      // source: read tagged KeePass entries as named secrets
	KeepassKeyfile  string              `toml:"keepass_keyfile"`   // key file unlocking the vault (0600)
	KeepassPassFile string              `toml:"keepass_pass_file"` // optional: file holding the DB password (0600)
	KeepassTag      string              `toml:"keepass_tag"`       // export only entries with this tag (default "agentpantry")
	Adapters        []AdapterRef        `toml:"adapters"`
	Domains         policy.Domain       `toml:"domains"`
	SecretNames     policy.Names        `toml:"secret_names"`
	ResyncSeconds   int                 `toml:"resync_seconds"`   // source: periodic resync (0 = off)
	WarnExpiryDays  int                 `toml:"warn_expiry_days"` // source: warn on cookies expiring within N days (0 = off)
	SidecarPath     string              `toml:"sidecar_path"`     // sink: override the sidecar.db path (default: config dir)
	Receipts        Receipts            `toml:"receipts"`         // optional local hash-chained sync receipts
}

// Receipts configures the optional append-only sync receipt log.
type Receipts struct {
	Enabled  bool   `toml:"enabled"`
	Path     string `toml:"path"`     // default: receipts.jsonl beside the config file
	Identity string `toml:"identity"` // this node; default: hostname
}

// Peerless reports whether the config declares the source-only local deployment
// sentinel. Other roles must still treat "none" as an invalid peer value.
func (c Config) Peerless() bool {
	return c.Role == "source" && c.Peer == PeerNone
}

// Dir returns the config directory, honoring XDG_CONFIG_HOME.
func Dir() string {
	if x := os.Getenv("XDG_CONFIG_HOME"); x != "" {
		return filepath.Join(x, "agentpantry")
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".config", "agentpantry")
}

// Default returns a config with safe defaults for the given role.
func Default(role string) Config {
	c := Config{
		Role:     role,
		KeyPath:  filepath.Join(Dir(), "psk.key"),
		Surfaces: []string{"sidecar"},
		Domains:  policy.Domain{},
	}
	c.Peer = "127.0.0.1:8787"
	return c
}

func Load(path string) (Config, error) {
	c, _, err := LoadChecked(path)
	return c, err
}

// LoadChecked parses path and also returns the names of any keys the config
// schema does not recognize, so a misspelled or misplaced key (for example
// secret_dir for secrets_dir) surfaces instead of being silently ignored.
// Unknown keys that look like a domain or secret-name policy are not returned
// as warnings: they are load errors, because ignoring one leaves a deny list
// empty.
func LoadChecked(path string) (Config, []string, error) {
	var c Config
	md, err := toml.DecodeFile(path, &c)
	if err != nil {
		return c, nil, err
	}
	// TOML field matching is case-insensitive. Reject security-section typos
	// explicitly, even when the decoder would otherwise recognize them.
	for _, k := range md.Keys() {
		if len(k) > 0 && strings.EqualFold(k[0], "onepassword") {
			if k[0] != "onepassword" {
				return c, nil, fmt.Errorf("section must be exactly [onepassword]")
			}
			if len(k) == 2 {
				switch k[1] {
				case "vault", "tag", "field", "token_file", "op_path", "poll_seconds", "max_items", "max_value_bytes":
				default:
					return c, nil, fmt.Errorf("unknown onepassword key: %s", k.String())
				}
			}
		}
		if len(k) > 0 && strings.EqualFold(k[0], "tailnet") && k[0] != "tailnet" {
			return c, nil, fmt.Errorf("section must be exactly [tailnet]: %s", k[0])
		}
		for _, section := range []string{"domains", "secret_names"} {
			if len(k) > 0 && strings.EqualFold(k[0], section) && k[0] != section {
				return c, nil, fmt.Errorf("section must be exactly [%s]: %s", section, k[0])
			}
			// The decoder matches field names without regard to case, so deny
			// and DENY in one section would both decode into the same list and
			// the survivor would depend on map order.
			if len(k) == 2 && k[0] == section {
				for _, list := range []string{"allow", "deny"} {
					if strings.EqualFold(k[1], list) && k[1] != list {
						return c, nil, fmt.Errorf("key must be exactly %s inside [%s]: %s", list, section, k[1])
					}
				}
			}
		}
		if len(k) == 1 {
			// Case-folded so Allow_Nodes or ALLOW_NODES cannot slip past as an
			// unknown-key warning and leave the sink ungated.
			switch strings.ToLower(k[0]) {
			case "allow_nodes", "allow_tags", "allow_user_ids", "allow_loopback":
				return c, nil, fmt.Errorf("%s must be inside [tailnet]", k[0])
			}
		}
	}
	var unknown []string
	for _, k := range md.Undecoded() {
		unknown = append(unknown, k.String())
	}
	for _, k := range md.Undecoded() {
		if err := policyTypo(k); err != nil {
			return c, unknown, err
		}
	}
	if err := c.Domains.Validate(); err != nil {
		return c, unknown, err
	}
	if err := c.SecretNames.Validate(); err != nil {
		return c, unknown, err
	}
	if c.Tailnet != nil {
		if err := c.Tailnet.Validate(); err != nil {
			return c, unknown, err
		}
		for _, k := range unknown {
			if k == "tailnet" || strings.HasPrefix(k, "tailnet.") {
				return c, unknown, fmt.Errorf("unknown tailnet key: %s", k)
			}
		}
	}
	if c.OnePassword != nil {
		if err := c.OnePassword.Validate(); err != nil {
			return c, unknown, err
		}
		for _, k := range unknown {
			if strings.HasPrefix(k, "onepassword.") {
				return c, unknown, fmt.Errorf("unknown onepassword key: %s", k)
			}
		}
	}
	return c, unknown, nil
}

// KeepassTagOrDefault returns the tag gating which vault entries sync,
// defaulting to "agentpantry" so an operator opts entries in explicitly.
func (c Config) KeepassTagOrDefault() string {
	if c.KeepassTag != "" {
		return c.KeepassTag
	}
	return "agentpantry"
}

// WriteTemplate writes a commented starter config for role. The uncommented
// values parse back to Default(role); the comments walk a new user through the
// fields the quickstart tells them to fill in.
func WriteTemplate(path, role string) error {
	keyPath := filepath.Join(Dir(), "psk.key")
	var body string
	switch role {
	case "source":
		body = fmt.Sprintf(`# agentpantry source config (runs on your daily driver).
# Edit the values below, then run `+"`agentpantry doctor`"+` to validate.

role = "source"

# Where to send sealed frames: the sink machine's host:port.
peer = "127.0.0.1:8787"

# Pre-shared key. Generate it on the sink with `+"`agentpantry keygen`"+` and
# copy the file here over a secure channel. Both ends need the same 0600 file.
key_path = %q

# Optional: mirror a directory of named secret files (one file = one secret).
#secrets_dir = "/home/you/.config/agentpantry/source-secrets"

# Optional: read named secrets from an encrypted KeePass vault instead of (or
# alongside) secrets_dir. Only entries tagged keepass_tag are exported
# (entry Title -> secret name, Password -> value); untagging an entry
# propagates as a delete on the sink. keepass_keyfile must be 0600.
# keepass_pass_file is only needed when the vault also has a master password.
#keepass_path = "/home/you/vault.kdbx"
#keepass_keyfile = "/home/you/.config/agentpantry/vault.key"
#keepass_pass_file = "/home/you/.config/agentpantry/vault.pass"
#keepass_tag = "agentpantry"

# Optional: periodic full re-sync in seconds, in addition to file events.
#resync_seconds = 300

# Optional: warn on stderr when a synced cookie expires within this many days
# (0 = off). The sync is read-only and cannot renew a session; this just makes a
# looming re-auth visible.
#warn_expiry_days = 7

# At least one browser to read cookies from.
# kind: "chromium" (Chrome, Chromium, Brave, Edge), "firefox", or "cdp".
#[[browsers]]
#kind = "chromium"
#profile = "Default"
#cookie_path = "/home/you/.config/chromium/Default/Cookies"

# App-bound Chrome (127+): read cookies over a loopback DevTools port instead of
# the on-disk Cookies store (see README). Launch Chrome with
# --remote-debugging-port=9222 and point url at that endpoint.
#[[browsers]]
#kind = "cdp"
#url  = "http://127.0.0.1:9222"

# Domains are opt-in: nothing syncs until it matches an allow entry.
# A deny entry overrides any allow match.
[domains]
allow = []
deny = []

# Optional: restrict which secret names sync (empty allow permits all).
[secret_names]
allow = []
deny = []

# Optional: append-only hash-chained sync receipts (JSON Lines). Records that
# a sync happened and over what digest. Cookie and secret values are never
# written. Verify with `+"`agentpantry receipts verify`"+`.
# identity names this node (default: hostname); it is asserted, not proven.
#[receipts]
#enabled = true
#path = ""
#identity = ""
`, keyPath)
	case "sink":
		body = fmt.Sprintf(`# agentpantry sink config (runs on the agent machine).
# Edit the values below, then run `+"`agentpantry doctor`"+` to validate.

role = "sink"

# Address to listen on. Keep it loopback or a trusted VPN interface.
peer = "127.0.0.1:8787"

# Pre-shared key. Generate it here with `+"`agentpantry keygen`"+`, then copy
# the file to the source machine over a secure channel.
key_path = %q

# Surfaces this sink writes to: "sidecar" (default), "secrets", "chrome".
surfaces = ["sidecar"]

# Optional: override where the sidecar surface writes its DB. Defaults to
# sidecar.db in the config dir. Set this to give each profile its own store
# without juggling XDG_CONFIG_HOME.
#sidecar_path = "/home/agent/.local/share/agentpantry/sidecar.db"

# Required by the "secrets" surface: where synced secrets are written.
#secrets_dir = "/home/agent/.config/agentpantry/secrets"

# Optional adapters write synced data where existing tools already look.
# See the examples/ directory for netscape, gh, openclaw, and hermes.
#[[adapters]]
#type = "netscape"
#path = "/home/agent/.config/agentpantry/cookies.txt"

# Optional: append-only hash-chained sync receipts (JSON Lines). Records that
# a sync happened and over what digest. Cookie and secret values are never
# written. Verify with `+"`agentpantry receipts verify`"+`.
# identity names this node (default: hostname); it is asserted, not proven.
#[receipts]
#enabled = true
#path = ""
#identity = ""
`, keyPath)
	default:
		return fmt.Errorf("role must be source or sink")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return privfile.Write(path, []byte(body))
}

func Save(path string, c Config) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data, err := Marshal(c)
	if err != nil {
		return err
	}
	return privfile.Write(path, data)
}

// Marshal encodes c as TOML, byte for byte what Save writes.
func Marshal(c Config) ([]byte, error) {
	var buf bytes.Buffer
	if err := toml.NewEncoder(&buf).Encode(c); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// policyTypo returns an error when an undecoded key looks like a misspelled or
// misplaced [domains] or [secret_names] policy. Those sections are deny-wins
// security controls, and a policy that fails to load must not degrade to a
// warning with an empty deny list.
func policyTypo(k toml.Key) error {
	// A quoted key such as "domains.deny" is one segment; split it so it is
	// judged like the dotted form it was meant to be.
	var parts []string
	for _, seg := range k {
		parts = append(parts, strings.Split(seg, ".")...)
	}
	if len(parts) == 0 {
		return nil
	}
	// A key inside the real [tailnet] or [onepassword] table is validated by
	// that section's own strict checks. A quoted top-level key such as
	// "tailnet.deny" is not inside the table, so it is judged here.
	if len(k) > 1 && (k[0] == "tailnet" || k[0] == "onepassword") {
		return nil
	}
	first := parts[0]
	if first == "domains" || first == "secret_names" {
		return fmt.Errorf("unknown %s key: %s", first, k.String())
	}
	folded := strings.NewReplacer("-", "", "_", "").Replace(strings.ToLower(first))
	for section, target := range map[string]string{"domains": "domains", "secret_names": "secretnames"} {
		if editDistance(folded, target) <= 2 {
			return fmt.Errorf("unknown key %s looks like a misspelling of [%s]", k.String(), section)
		}
	}
	// Any other unknown key that names an allow, deny or block list was meant
	// as policy (deny_domains, blocked_domains, [policy] deny), and it is not
	// one the loader reads.
	for _, part := range parts {
		for _, word := range strings.FieldsFunc(strings.ToLower(part), func(r rune) bool { return r == '_' || r == '-' }) {
			if policyWords[word] {
				return fmt.Errorf("unknown key %s: an allow or deny list is only read as allow or deny inside [domains] or [secret_names]", k.String())
			}
		}
	}
	return nil
}

// policyWords are the words that mark an unknown key as an attempted policy list.
var policyWords = map[string]bool{
	"allow": true, "allowed": true, "allowlist": true,
	"deny": true, "denied": true, "denylist": true,
	"block": true, "blocked": true, "blocklist": true,
}

// editDistance is the Levenshtein distance between two short ASCII strings.
func editDistance(a, b string) int {
	prev := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		cur := make([]int, len(b)+1)
		cur[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
		}
		prev = cur
	}
	return prev[len(b)]
}
