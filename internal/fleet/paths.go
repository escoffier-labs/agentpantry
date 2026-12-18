package fleet

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// Paths are built by string, never with path/filepath: a definition is rendered
// for a host whose OS may differ from the one running the renderer, and the
// result must use the target host's separators.

var windowsDriveRE = regexp.MustCompile(`^[A-Za-z]:\\`)

func separator(os string) string {
	if os == OSWindows {
		return `\`
	}
	return "/"
}

// join joins path elements with the separator of the given host OS.
func join(os string, elem ...string) string {
	return strings.Join(elem, separator(os))
}

// cleanHome validates an absolute home directory in the host's own syntax and
// strips trailing separators.
func cleanHome(os, home string) (string, error) {
	if home == "" {
		return "", errors.New("home is required (the absolute home directory of the account running agentpantry)")
	}
	if strings.ContainsAny(home, "\x00\r\n") {
		return "", errors.New("home contains a control character")
	}
	switch os {
	case OSWindows:
		home = strings.ReplaceAll(home, "/", `\`)
		if !windowsDriveRE.MatchString(home) {
			return "", fmt.Errorf("home %q must be an absolute Windows path such as C:\\Users\\name", home)
		}
		if trimmed := strings.TrimRight(home, `\`); len(trimmed) > 2 {
			home = trimmed
		}
	default:
		if !strings.HasPrefix(home, "/") || strings.Contains(home, `\`) {
			return "", fmt.Errorf("home %q must be an absolute path such as /home/name", home)
		}
		if trimmed := strings.TrimRight(home, "/"); trimmed != "" {
			home = trimmed
		}
	}
	for _, seg := range strings.Split(home, separator(os)) {
		if seg == ".." || seg == "." {
			return "", fmt.Errorf("home %q must not contain . or .. segments", home)
		}
	}
	return home, nil
}

// Layout is where agentpantry files live on one host.
type Layout struct {
	os string
	// ProfilesDir holds the rendered configs, one <name>.toml per profile.
	ProfilesDir string
	// KeysDir holds one <name>.key per profile.
	KeysDir string
	// DataDir holds one directory per profile: sidecar, secrets, lane browser.
	DataDir string
	// StateDir holds one directory per profile: receipts and verify logs.
	StateDir string
	// SourceSecretsDir holds one directory of named secret files per profile.
	SourceSecretsDir string
}

// Layout returns the host's directories: XDG defaults under home on Linux,
// %LOCALAPPDATA%\agentpantry on Windows.
func (h Host) Layout() Layout {
	if h.OS == OSWindows {
		base := join(h.OS, h.Home, "AppData", "Local", "agentpantry")
		return Layout{
			os:               h.OS,
			ProfilesDir:      join(h.OS, base, "profiles"),
			KeysDir:          join(h.OS, base, "keys"),
			DataDir:          join(h.OS, base, "data"),
			StateDir:         join(h.OS, base, "state"),
			SourceSecretsDir: join(h.OS, base, "secrets"),
		}
	}
	cfg := join(h.OS, h.Home, ".config", "agentpantry")
	return Layout{
		os:               h.OS,
		ProfilesDir:      join(h.OS, cfg, "profiles"),
		KeysDir:          join(h.OS, cfg, "keys"),
		DataDir:          join(h.OS, h.Home, ".local", "share", "agentpantry"),
		StateDir:         join(h.OS, h.Home, ".local", "state", "agentpantry"),
		SourceSecretsDir: join(h.OS, cfg, "secrets"),
	}
}

func (l Layout) Config(profile string) string { return join(l.os, l.ProfilesDir, profile+".toml") }
func (l Layout) Key(profile string) string    { return join(l.os, l.KeysDir, profile+".key") }
func (l Layout) Sidecar(profile string) string {
	return join(l.os, l.DataDir, profile, "sidecar.db")
}
func (l Layout) SinkSecrets(profile string) string {
	return join(l.os, l.DataDir, profile, "secrets")
}
func (l Layout) SourceSecrets(profile string) string {
	return join(l.os, l.SourceSecretsDir, profile)
}
func (l Layout) Receipts(profile string) string {
	return join(l.os, l.StateDir, profile, "receipts.jsonl")
}
