// Package fleet reads one checked-in profiles.toml and derives every
// per-profile config from it: the set of profiles, their ports, key files,
// sidecars and receipt logs. The definition holds no secrets.
package fleet

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/BurntSushi/toml"
	"github.com/escoffier-labs/agentpantry/internal/policy"
	"github.com/escoffier-labs/agentpantry/internal/tailnet"
)

// Version is the only definition schema version this build reads.
const Version = 1

// maxDefinitionBytes bounds a definition file. A fleet of hundreds of profiles
// is a few tens of kilobytes.
const maxDefinitionBytes = 1 << 20

const (
	RoleSource = "source"
	RoleSink   = "sink"

	OSLinux   = "linux"
	OSWindows = "windows"
)

// Definition is the parsed, validated profiles.toml.
type Definition struct {
	Version    int                      `toml:"version" json:"version"`
	Hosts      map[string]Host          `toml:"hosts" json:"hosts"`
	Defaults   Defaults                 `toml:"defaults" json:"defaults"`
	Allowlists map[string]policy.Domain `toml:"allowlists" json:"allowlists"`
	Profiles   []Profile                `toml:"profile" json:"profiles"`
}

// Host is one machine in the fleet. Paths rendered for a host use that host's
// OS conventions regardless of the OS doing the rendering.
type Host struct {
	OS string `toml:"os" json:"os"`
	// Role is source or sink. It defaults to the table name when that name is
	// itself "source" or "sink".
	Role string `toml:"role" json:"role"`
	// Home is the absolute home directory of the account that runs agentpantry
	// on this host, in the host's own path syntax.
	Home string `toml:"home" json:"home"`
	// Address (sink only) is the host name sources dial. The port comes from
	// each profile's sink_port.
	Address string `toml:"address" json:"address"`
	// Bind (sink only) is the listen host. Default 127.0.0.1.
	Bind string `toml:"bind" json:"bind"`
	// Tailnet (sink only) is copied into every rendered sink config.
	Tailnet *tailnet.Policy `toml:"tailnet" json:"tailnet,omitempty"`
}

// Defaults apply to every profile.
type Defaults struct {
	Receipts      bool `toml:"receipts" json:"receipts"`
	ResyncSeconds int  `toml:"resync_seconds" json:"resync_seconds"`
	// MaxCaptureAge and MaxVerifyAge are validated here and consumed by the
	// health checks; they are not part of a rendered config.
	MaxCaptureAge string `toml:"max_capture_age" json:"max_capture_age"`
	MaxVerifyAge  string `toml:"max_verify_age" json:"max_verify_age"`
}

// VerifyCheck declares one session check for a profile's lane browser.
type VerifyCheck struct {
	Domain string `toml:"domain" json:"domain"`
	URL    string `toml:"url" json:"url"`
}

// Profile is one synced browser profile: one config, key, sink listener,
// sidecar and receipt log on each side.
type Profile struct {
	Name string `toml:"name" json:"name"`
	// Enabled false parks a profile: nothing is rendered for it, but its name,
	// directories and key stay known to the definition.
	Enabled             *bool         `toml:"enabled" json:"enabled,omitempty"`
	SourceCDPPort       int           `toml:"source_cdp_port" json:"source_cdp_port"`
	SinkPort            int           `toml:"sink_port" json:"sink_port"`
	LaneCDPPort         int           `toml:"lane_cdp_port" json:"lane_cdp_port"`
	Allowlist           string        `toml:"allowlist" json:"allowlist"`
	Allow               []string      `toml:"allow" json:"allow"`
	Deny                []string      `toml:"deny" json:"deny"`
	CaptureLocalStorage bool          `toml:"capture_localstorage" json:"capture_localstorage"`
	SecretNames         []string      `toml:"secret_names" json:"secret_names"`
	Verify              []VerifyCheck `toml:"verify" json:"verify"`
}

// IsEnabled reports whether the profile is rendered and expected to run.
func (p Profile) IsEnabled() bool { return p.Enabled == nil || *p.Enabled }

// nameRE is deliberately narrow: a name becomes a file name, a directory name
// and a service instance name on both Linux and Windows.
var nameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// reservedWindowsNames cannot be used as a file stem on Windows.
var reservedWindowsNames = map[string]bool{
	"con": true, "prn": true, "aux": true, "nul": true,
	"com1": true, "com2": true, "com3": true, "com4": true, "com5": true, "com6": true, "com7": true, "com8": true, "com9": true,
	"lpt1": true, "lpt2": true, "lpt3": true, "lpt4": true, "lpt5": true, "lpt6": true, "lpt7": true, "lpt8": true, "lpt9": true,
}

func validName(kind, name string) error {
	if !nameRE.MatchString(name) {
		return fmt.Errorf("%s name %q must match %s", kind, name, nameRE)
	}
	if strings.HasSuffix(name, ".") {
		return fmt.Errorf("%s name %q must not end in a dot", kind, name)
	}
	stem, _, _ := strings.Cut(name, ".")
	if reservedWindowsNames[stem] {
		return fmt.Errorf("%s name %q is a reserved device name on Windows", kind, name)
	}
	return nil
}

// Load reads and parses a definition file.
func Load(path string) (*Definition, error) {
	f, err := os.Open(path) // #nosec G304 -- the definition path is operator-selected.
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxDefinitionBytes+1))
	if err != nil {
		return nil, err
	}
	return Parse(data)
}

// Parse decodes and validates a definition. It is strict: an unknown or
// miscased key is an error, because a silently ignored deny list or port would
// render a fleet that differs from what the file appears to say.
func Parse(data []byte) (*Definition, error) {
	if len(data) > maxDefinitionBytes {
		return nil, fmt.Errorf("definition is larger than %d bytes", maxDefinitionBytes)
	}
	var d Definition
	md, err := toml.NewDecoder(bytes.NewReader(data)).Decode(&d)
	if err != nil {
		return nil, err
	}
	// The decoder matches field names without regard to case, so deny and DENY
	// would both decode into the same list. Every key and name in a definition
	// is lowercase, which makes that impossible.
	for _, k := range md.Keys() {
		for _, seg := range k {
			if seg != strings.ToLower(seg) {
				return nil, fmt.Errorf("key %s must be lowercase", k.String())
			}
		}
	}
	if undecoded := md.Undecoded(); len(undecoded) > 0 {
		keys := make([]string, 0, len(undecoded))
		for _, k := range undecoded {
			keys = append(keys, k.String())
		}
		sort.Strings(keys)
		return nil, fmt.Errorf("unknown key(s): %s", strings.Join(keys, ", "))
	}
	if !md.IsDefined("version") {
		return nil, errors.New("version is required (version = 1)")
	}
	if err := d.validate(); err != nil {
		return nil, err
	}
	return &d, nil
}

func (d *Definition) validate() error {
	if d.Version != Version {
		return fmt.Errorf("unsupported definition version %d (this build reads version %d)", d.Version, Version)
	}
	if err := d.validateHosts(); err != nil {
		return err
	}
	if d.Defaults.ResyncSeconds < 0 {
		return errors.New("defaults.resync_seconds must not be negative")
	}
	for key, v := range map[string]string{"max_capture_age": d.Defaults.MaxCaptureAge, "max_verify_age": d.Defaults.MaxVerifyAge} {
		if v == "" {
			continue
		}
		if dur, err := time.ParseDuration(v); err != nil || dur <= 0 {
			return fmt.Errorf("defaults.%s %q is not a positive duration such as \"36h\"", key, v)
		}
	}
	for _, name := range sortedKeys(d.Allowlists) {
		if err := validName("allowlist", name); err != nil {
			return err
		}
		if err := d.Allowlists[name].Validate(); err != nil {
			return fmt.Errorf("allowlists.%s: %w", name, err)
		}
	}
	if len(d.Profiles) == 0 {
		return errors.New("definition has no [[profile]] entries")
	}
	seen := map[string]bool{}
	for i := range d.Profiles {
		p := &d.Profiles[i]
		if err := validName("profile", p.Name); err != nil {
			return err
		}
		if seen[p.Name] {
			return fmt.Errorf("profile %q is defined twice", p.Name)
		}
		seen[p.Name] = true
		if err := d.validateProfile(*p); err != nil {
			return fmt.Errorf("profile %q: %w", p.Name, err)
		}
	}
	return nil
}

func (d *Definition) validateHosts() error {
	roles := map[string]string{}
	for _, name := range sortedKeys(d.Hosts) {
		h := d.Hosts[name]
		if err := validName("host", name); err != nil {
			return err
		}
		if h.Role == "" && (name == RoleSource || name == RoleSink) {
			h.Role = name
		}
		if h.Role != RoleSource && h.Role != RoleSink {
			return fmt.Errorf("hosts.%s: role must be %q or %q", name, RoleSource, RoleSink)
		}
		if other, dup := roles[h.Role]; dup {
			return fmt.Errorf("hosts.%s and hosts.%s are both %s hosts; version %d supports one of each", other, name, h.Role, Version)
		}
		roles[h.Role] = name
		if h.OS != OSLinux && h.OS != OSWindows {
			return fmt.Errorf("hosts.%s: os must be %q or %q", name, OSLinux, OSWindows)
		}
		home, err := cleanHome(h.OS, h.Home)
		if err != nil {
			return fmt.Errorf("hosts.%s: %w", name, err)
		}
		h.Home = home
		switch h.Role {
		case RoleSource:
			if h.Address != "" || h.Bind != "" || h.Tailnet != nil {
				return fmt.Errorf("hosts.%s: address, bind and tailnet belong to the sink host", name)
			}
		case RoleSink:
			host, err := dialHost(h.Address)
			if err != nil {
				return fmt.Errorf("hosts.%s: %w", name, err)
			}
			h.Address = host
			if h.Bind == "" {
				h.Bind = "127.0.0.1"
			}
			if strings.ContainsAny(h.Bind, " \t/") || strings.HasPrefix(h.Bind, "[") {
				return fmt.Errorf("hosts.%s: bind %q must be a bare host or IP without a port", name, h.Bind)
			}
			if _, _, err := net.SplitHostPort(net.JoinHostPort(h.Bind, "1")); err != nil {
				return fmt.Errorf("hosts.%s: bind %q must be a bare host or IP without a port", name, h.Bind)
			}
			if (h.Bind == "tailnet" || h.Bind == "tailnet6") && h.Tailnet == nil {
				// The sink refuses to start a tailnet listener without one.
				return fmt.Errorf("hosts.%s: bind %q needs [hosts.%s.tailnet] identity selectors", name, h.Bind, name)
			}
			if h.Tailnet != nil {
				if err := h.Tailnet.Validate(); err != nil {
					return fmt.Errorf("hosts.%s: %w", name, err)
				}
			}
		}
		d.Hosts[name] = h
	}
	for _, role := range []string{RoleSource, RoleSink} {
		if _, ok := roles[role]; !ok {
			return fmt.Errorf("definition needs one %s host under [hosts.<name>]", role)
		}
	}
	return nil
}

// dialHost returns the host part of a sink address. The port comes from each
// profile, so an address may carry no port or the placeholder port 0 only.
func dialHost(address string) (string, error) {
	if address == "" {
		return "", errors.New("address is required on the sink host")
	}
	host := address
	if strings.HasPrefix(address, "[") && strings.HasSuffix(address, "]") {
		// A bracketed IPv6 literal with no port.
		host = address[1 : len(address)-1]
		// netip accepts what the dialer does: scoped and IPv4-mapped forms too.
		if ip, err := netip.ParseAddr(host); err != nil || !ip.Is6() {
			return "", fmt.Errorf("address %q is not a bracketed IPv6 literal", address)
		}
	} else if h, port, err := net.SplitHostPort(address); err == nil {
		if port != "0" {
			return "", fmt.Errorf("address %q must not carry a port (use host or host:0); each profile's sink_port supplies it", address)
		}
		host = h
	} else if strings.Contains(address, ":") {
		return "", fmt.Errorf("address %q is not host or host:0 (bracket an IPv6 literal)", address)
	}
	// A bracket left in the host, such as in a zone, cannot be dialed.
	if host == "" || strings.ContainsAny(host, " \t/[]") {
		return "", fmt.Errorf("address %q has no usable host", address)
	}
	return host, nil
}

func validPort(key string, port int, required bool) error {
	if port == 0 && !required {
		return nil
	}
	if port < 1 || port > 65535 {
		return fmt.Errorf("%s must be a port between 1 and 65535, got %d", key, port)
	}
	return nil
}

func (d *Definition) validateProfile(p Profile) error {
	enabled := p.IsEnabled()
	if err := validPort("source_cdp_port", p.SourceCDPPort, enabled); err != nil {
		return err
	}
	if err := validPort("sink_port", p.SinkPort, enabled); err != nil {
		return err
	}
	if err := validPort("lane_cdp_port", p.LaneCDPPort, false); err != nil {
		return err
	}
	if p.Allowlist != "" {
		if _, ok := d.Allowlists[p.Allowlist]; !ok {
			return fmt.Errorf("allowlist %q is not defined under [allowlists.%s]", p.Allowlist, p.Allowlist)
		}
	}
	if err := d.Domains(p).Validate(); err != nil {
		return err
	}
	if err := (policy.Names{Allow: p.SecretNames}).Validate(); err != nil {
		return err
	}
	for _, v := range p.Verify {
		if err := (policy.Domain{Allow: []string{v.Domain}}).Validate(); err != nil {
			return fmt.Errorf("verify: %w", err)
		}
		u, err := url.Parse(v.URL)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" {
			return fmt.Errorf("verify: url for %s must be an http(s) URL", v.Domain)
		}
		if !(policy.Domain{Allow: []string{v.Domain}}).Permit(u.Hostname()) {
			return fmt.Errorf("verify: url host %s is outside domain %s", u.Hostname(), v.Domain)
		}
		if p.LaneCDPPort == 0 {
			return errors.New("verify checks need lane_cdp_port")
		}
	}
	return nil
}

// Domains returns a profile's effective domain policy: the referenced shared
// allowlist first, then the profile's own entries, without duplicates.
func (d *Definition) Domains(p Profile) policy.Domain {
	shared := d.Allowlists[p.Allowlist]
	return policy.Domain{
		Allow: mergeUnique(shared.Allow, p.Allow),
		Deny:  mergeUnique(shared.Deny, p.Deny),
	}
}

func mergeUnique(lists ...[]string) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, list := range lists {
		for _, s := range list {
			if !seen[s] {
				seen[s] = true
				out = append(out, s)
			}
		}
	}
	return out
}

// Host returns the named host.
func (d *Definition) Host(name string) (Host, error) {
	h, ok := d.Hosts[name]
	if !ok {
		return Host{}, fmt.Errorf("host %q is not in the definition (hosts: %s)", name, strings.Join(sortedKeys(d.Hosts), ", "))
	}
	return h, nil
}

// hostByRole returns the name and entry of the single host with role.
func (d *Definition) hostByRole(role string) (string, Host) {
	for _, name := range sortedKeys(d.Hosts) {
		if d.Hosts[name].Role == role {
			return name, d.Hosts[name]
		}
	}
	return "", Host{}
}

// Names returns profile names in definition order. Parked profiles are
// included only when all is set.
func (d *Definition) Names(all bool) []string {
	var out []string
	for _, p := range d.Profiles {
		if all || p.IsEnabled() {
			out = append(out, p.Name)
		}
	}
	return out
}

// Digest identifies the definition's meaning, not its bytes: it is the SHA-256
// of the normalized definition, so comments, key order and line endings (a
// CRLF checkout on the Windows host) do not change it.
func (d *Definition) Digest() string {
	canonical, err := json.Marshal(d)
	if err != nil {
		// Definition holds only strings, numbers, bools, slices and maps.
		panic("fleet: definition is not encodable: " + err.Error())
	}
	sum := sha256.Sum256(append([]byte("agentpantry-fleet-definition-v1\n"), canonical...))
	return hex.EncodeToString(sum[:])
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
