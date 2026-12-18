package fleet

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"

	"github.com/escoffier-labs/agentpantry/internal/config"
	"github.com/escoffier-labs/agentpantry/internal/keyfile"
)

// Drift classes. Each names one way a deployment can disagree with its
// definition.
const (
	ClassMissingConfig  = "missing-config"
	ClassStaleConfig    = "stale-config"
	ClassExtraProfile   = "extra-profile"
	ClassSharedKey      = "shared-key"
	ClassSharedSidecar  = "shared-sidecar"
	ClassPortCollision  = "port-collision"
	ClassReceiptsOff    = "receipts-off"
	ClassEmptyAllowlist = "empty-allowlist"
)

// Classes lists every drift class in report order.
var Classes = []string{
	ClassMissingConfig, ClassStaleConfig, ClassExtraProfile, ClassSharedKey,
	ClassSharedSidecar, ClassPortCollision, ClassReceiptsOff, ClassEmptyAllowlist,
}

// Finding is one drift. Detail names profiles, paths and ports only; it never
// carries a key, a key digest, or a cookie or secret value.
type Finding struct {
	Class   string `json:"class"`
	Profile string `json:"profile,omitempty"`
	Detail  string `json:"detail"`
}

func (f Finding) String() string {
	if f.Profile == "" {
		return f.Class + ": " + f.Detail
	}
	return f.Class + ": " + f.Profile + ": " + f.Detail
}

// Lint reports the drift classes visible in the definition alone: colliding
// ports, receipts off and enabled profiles that would sync nothing.
func (d *Definition) Lint() []Finding {
	var out []Finding
	if !d.Defaults.Receipts {
		out = append(out, Finding{Class: ClassReceiptsOff, Detail: "defaults.receipts is not true; every sync should leave a receipt"})
	}
	type use struct{ profile, field string }
	source, sink := map[int][]use{}, map[int][]use{}
	for _, p := range d.Profiles {
		if p.SourceCDPPort != 0 {
			source[p.SourceCDPPort] = append(source[p.SourceCDPPort], use{p.Name, "source_cdp_port"})
		}
		if p.SinkPort != 0 {
			sink[p.SinkPort] = append(sink[p.SinkPort], use{p.Name, "sink_port"})
		}
		if p.LaneCDPPort != 0 {
			sink[p.LaneCDPPort] = append(sink[p.LaneCDPPort], use{p.Name, "lane_cdp_port"})
		}
		if p.IsEnabled() && len(d.Domains(p).Allow) == 0 {
			out = append(out, Finding{Class: ClassEmptyAllowlist, Profile: p.Name, Detail: "no allow entries, so the profile syncs nothing; add domains or set enabled = false"})
		}
	}
	for _, side := range []struct {
		role string
		used map[int][]use
	}{{RoleSource, source}, {RoleSink, sink}} {
		ports := make([]int, 0, len(side.used))
		for port := range side.used {
			ports = append(ports, port)
		}
		sort.Ints(ports)
		for _, port := range ports {
			uses := side.used[port]
			if len(uses) < 2 {
				continue
			}
			var names, parts []string
			for _, u := range uses {
				names = append(names, u.profile)
				parts = append(parts, u.profile+" ("+u.field+")")
			}
			out = append(out, Finding{
				Class:   ClassPortCollision,
				Profile: strings.Join(mergeUnique(names), ", "),
				Detail:  fmt.Sprintf("port %d on the %s host is used by %s", port, side.role, strings.Join(parts, ", ")),
			})
		}
	}
	return out
}

// CheckOptions selects what Check compares the definition with.
type CheckOptions struct {
	// Host is the definition host whose deployment is checked.
	Host string
	// Dir is the rendered config directory. Empty means the host's own
	// profiles directory.
	Dir string
	// Disk also inspects key files and per-profile directories on this
	// machine. It is skipped when the host's path syntax is not this
	// machine's, because the host's paths do not exist here.
	Disk bool
}

// Report is the result of Check.
type Report struct {
	Host     string    `json:"host"`
	Dir      string    `json:"dir"`
	Digest   string    `json:"definition_sha256"`
	Profiles int       `json:"profiles"`
	Findings []Finding `json:"findings"`
	// Notes explain checks that did not run. They are not drift.
	Notes []string `json:"notes"`
}

// Check validates the definition and compares it with a rendered directory
// and, optionally, with the key files and profile directories on this machine.
func (d *Definition) Check(opts CheckOptions) (Report, error) {
	host, err := d.Host(opts.Host)
	if err != nil {
		return Report{}, err
	}
	layout := host.Layout()
	native := (host.OS == OSWindows) == (runtime.GOOS == "windows")
	dir := opts.Dir
	if dir == "" {
		if !native {
			return Report{}, fmt.Errorf("host %q is a %s host; pass -dir to check a rendered directory on this machine", opts.Host, host.OS)
		}
		dir = layout.ProfilesDir
	}
	rep := Report{Host: opts.Host, Dir: dir, Digest: d.Digest(), Findings: []Finding{}, Notes: []string{}}
	rep.Profiles = len(d.Names(false))
	findings := d.Lint()

	want, err := d.render(opts.Host)
	if err != nil {
		return Report{}, err
	}
	onDisk, err := readConfigs(dir)
	if err != nil {
		return Report{}, err
	}
	expected := map[string]bool{}
	for _, r := range want {
		expected[r.Profile] = true
		got, ok := onDisk[r.Profile]
		switch {
		case !ok:
			findings = append(findings, Finding{ClassMissingConfig, r.Profile, "no rendered config at " + filepath.Join(dir, r.File)})
		case !bytes.Equal(got, r.Data):
			detail := "differs from what the definition renders (edited after render, or rendered by another version); render again"
			if found := headerValue(got, headerDigest); found == "" {
				detail = "has no fleet header, so it was not written by fleet render; render again"
			} else if found != rep.Digest {
				detail = "was rendered from a different definition; render again"
			}
			findings = append(findings, Finding{ClassStaleConfig, r.Profile, detail})
		}
	}
	known := map[string]bool{}
	for _, name := range d.Names(true) {
		known[name] = true
	}
	names := sortedKeys(onDisk)
	for _, name := range names {
		if expected[name] {
			continue
		}
		detail := "config for a profile the definition does not name"
		if known[name] {
			detail = "config present for a parked profile (enabled = false)"
		}
		findings = append(findings, Finding{ClassExtraProfile, name, detail + ": " + filepath.Join(dir, name+".toml")})
	}

	disk := opts.Disk && native
	if opts.Disk && !native {
		rep.Notes = append(rep.Notes, fmt.Sprintf("key files and profile directories not inspected: %s is a %s host and its paths do not exist on this machine", opts.Host, host.OS))
	}
	findings = append(findings, checkConfigs(dir, names, onDisk, host.OS, disk)...)
	if disk {
		extra, err := extraOnDisk(layout, known)
		if err != nil {
			return Report{}, err
		}
		findings = append(findings, extra...)
	}

	seen := map[string]bool{}
	for _, f := range findings {
		// The same fault can be visible in the definition and in the config
		// rendered from it; report it once.
		key := f.Class + "\x00" + f.Profile
		if seen[key] {
			continue
		}
		seen[key] = true
		rep.Findings = append(rep.Findings, f)
	}
	order := map[string]int{}
	for i, c := range Classes {
		order[c] = i
	}
	sort.SliceStable(rep.Findings, func(i, j int) bool {
		a, b := rep.Findings[i], rep.Findings[j]
		if a.Class != b.Class {
			return order[a.Class] < order[b.Class]
		}
		return a.Profile < b.Profile
	})
	return rep, nil
}

// readConfigs returns the bytes of every <name>.toml directly inside dir. A
// missing directory is an empty one: every expected config is then missing.
func readConfigs(dir string) (map[string][]byte, error) {
	out := map[string][]byte{}
	// ReadDir, not Glob: dir is an operator path and may contain glob
	// metacharacters.
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".toml") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, e.Name())) // #nosec G304 -- dir is the operator-selected rendered directory.
		if err != nil {
			return nil, err
		}
		out[strings.TrimSuffix(e.Name(), ".toml")] = data
	}
	return out, nil
}

// checkConfigs inspects every config actually present in dir, whether or not
// the definition names it, for the faults that make profiles interfere with
// each other.
func checkConfigs(dir string, names []string, data map[string][]byte, hostOS string, disk bool) []Finding {
	var out []Finding
	fold := func(s string) string {
		if hostOS == OSWindows {
			return strings.ToLower(s)
		}
		return s
	}
	keyPaths, keyDigests := map[string][]string{}, map[[sha256.Size]byte][]string{}
	sidecars, ports := map[string][]string{}, map[string][]string{}
	for _, name := range names {
		c, _, err := config.LoadChecked(filepath.Join(dir, name+".toml"))
		if err != nil {
			out = append(out, Finding{ClassStaleConfig, name, "config does not load: " + err.Error()})
			continue
		}
		if !c.Receipts.Enabled {
			out = append(out, Finding{ClassReceiptsOff, name, "[receipts] enabled is not true in the rendered config"})
		}
		if len(c.Domains.Allow) == 0 {
			out = append(out, Finding{ClassEmptyAllowlist, name, "[domains] allow is empty in the rendered config"})
		}
		keyPaths[fold(c.KeyPath)] = append(keyPaths[fold(c.KeyPath)], name)
		if disk {
			// keyfile.Load is the runtime's own reader. A key that is missing
			// or invalid is doctor's finding, not a shared key.
			if key, err := keyfile.Load(c.KeyPath); err == nil {
				sum := sha256.Sum256(key)
				keyDigests[sum] = append(keyDigests[sum], name)
			}
		}
		switch c.Role {
		case RoleSink:
			for _, s := range c.Surfaces {
				if s == "sidecar" {
					// An unset sidecar_path is the one default file every
					// such config shares.
					path := c.SidecarPath
					if path != "" && disk {
						// The config's paths are this machine's: two
						// spellings of one file are one sidecar.
						path = filepath.Clean(path)
					}
					sidecars[fold(path)] = append(sidecars[fold(path)], name)
				}
			}
			if _, port, err := net.SplitHostPort(c.Peer); err == nil {
				// Any bind host: one machine cannot reuse a port safely.
				key := portKey("sink listener port", "", port)
				ports[key] = append(ports[key], name)
			}
		case RoleSource:
			for _, b := range c.Browsers {
				if b.Kind == "cdp" {
					key := "source CDP endpoint " + b.URL
					if u, err := url.Parse(b.URL); err == nil && u.Port() != "" {
						key = portKey("source CDP endpoint", strings.ToLower(u.Hostname()), u.Port())
					}
					ports[key] = append(ports[key], name)
				}
			}
		}
	}
	shared := map[string]bool{}
	for _, path := range sortedKeys(keyPaths) {
		if group := mergeUnique(keyPaths[path]); len(group) > 1 {
			shared[strings.Join(group, ", ")] = true
			out = append(out, Finding{ClassSharedKey, strings.Join(group, ", "), "configs name the same key_path; each profile needs its own key"})
		}
	}
	var digestGroups []string
	for _, group := range keyDigests {
		if joined := strings.Join(mergeUnique(group), ", "); len(group) > 1 && !shared[joined] {
			digestGroups = append(digestGroups, joined)
		}
	}
	sort.Strings(digestGroups)
	for _, joined := range digestGroups {
		out = append(out, Finding{ClassSharedKey, joined, "key files hold the same key; each profile needs its own key"})
	}
	for _, path := range sortedKeys(sidecars) {
		if group := mergeUnique(sidecars[path]); len(group) > 1 {
			where := path
			if where == "" {
				where = "the default sidecar.db in the config directory"
			}
			out = append(out, Finding{ClassSharedSidecar, strings.Join(group, ", "), "sinks write the same sidecar: " + where})
		}
	}
	for _, what := range sortedKeys(ports) {
		if group := mergeUnique(ports[what]); len(group) > 1 {
			out = append(out, Finding{ClassPortCollision, strings.Join(group, ", "), what + " is used by more than one rendered config"})
		}
	}
	return out
}

// extraOnDisk reports per-profile directories and key files on this machine
// that no profile in the definition, enabled or parked, accounts for. A
// directory that does not exist holds nothing; one that cannot be listed is an
// error, because an uninspected deployment must not pass as clean.
func extraOnDisk(layout Layout, known map[string]bool) ([]Finding, error) {
	var out []Finding
	list := func(root string) ([]os.DirEntry, error) {
		entries, err := os.ReadDir(root)
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		if err != nil {
			return nil, fmt.Errorf("cannot inspect %s: %w", root, err)
		}
		return entries, nil
	}
	for _, root := range []string{layout.DataDir, layout.StateDir, layout.SourceSecretsDir} {
		entries, err := list(root)
		if err != nil {
			return nil, err
		}
		for _, e := range entries {
			if e.IsDir() && !known[e.Name()] {
				out = append(out, Finding{ClassExtraProfile, e.Name(), "profile directory the definition does not name: " + filepath.Join(root, e.Name())})
			}
		}
	}
	entries, err := list(layout.KeysDir)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		name, ok := strings.CutSuffix(e.Name(), ".key")
		if ok && !e.IsDir() && !known[name] {
			out = append(out, Finding{ClassExtraProfile, name, "key file the definition does not name: " + filepath.Join(layout.KeysDir, e.Name())})
		}
	}
	return out, nil
}

// portKey names a listener or endpoint so that two spellings of the same
// port collide: a zero-padded port, or localhost against 127.0.0.1.
func portKey(what, host, port string) string {
	if n, err := strconv.Atoi(port); err == nil {
		port = strconv.Itoa(n)
	}
	if ip := net.ParseIP(host); host == "localhost" || (ip != nil && ip.IsLoopback()) {
		host = "loopback"
	}
	return what + " " + net.JoinHostPort(host, port)
}
