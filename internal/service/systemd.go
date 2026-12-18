package service

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// UnitFileName returns the systemd user unit file name for a role.
func UnitFileName(role string) string {
	return "agentpantry-" + role + ".service"
}

// UnitFileNameForConfig gives non-default profiles their own unit name.
func UnitFileNameForConfig(role, configPath, defaultPath string) string {
	return "agentpantry-" + role + profileSuffix(configPath, defaultPath) + ".service"
}

// profileSuffix is empty for the default config. For any other config it is
// "-<name>-<hash>": the readable part comes from the file name, and the hash
// of the whole cleaned path keeps two configs with the same file name (or
// names that sanitize alike) from sharing, and overwriting, one unit.
func profileSuffix(configPath, defaultPath string) string {
	if filepath.Clean(configPath) == filepath.Clean(defaultPath) {
		return ""
	}
	name := strings.TrimSuffix(filepath.Base(configPath), ".toml")
	var safe strings.Builder
	for _, r := range name {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-' {
			safe.WriteRune(r)
		}
	}
	safeName := safe.String()
	if safeName == "" {
		safeName = "profile"
	}
	sum := sha256.Sum256([]byte(filepath.Clean(configPath)))
	return fmt.Sprintf("-%s-%x", safeName, sum[:4])
}

// quoteSystemdArg renders path as one double-quoted ExecStart word. Control
// characters become C escapes, which systemd decodes inside quotes, so a
// newline in a path cannot end the line and start a new directive. systemd
// expands $VAR in arguments but not in the executable word, so "$" is doubled
// only for an argument.
func quoteSystemdArg(path string, executable bool) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range path {
		switch {
		case r == '\\':
			b.WriteString(`\\`)
		case r == '"':
			b.WriteString(`\"`)
		case r == '%':
			b.WriteString("%%")
		case r == '$' && !executable:
			b.WriteString("$$")
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r < 0x20 || r == 0x7f:
			fmt.Fprintf(&b, `\x%02x`, r)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

// SystemdUnit renders a systemd user unit for the given role and paths.
func SystemdUnit(role, binPath, configPath string) string {
	return fmt.Sprintf(`[Unit]
Description=agentpantry %s
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=%s %s --config %s
Restart=on-failure
RestartSec=5

[Install]
WantedBy=default.target
`, role, quoteSystemdArg(binPath, true), role, quoteSystemdArg(configPath, false))
}

// SystemctlRunner runs "systemctl --user" with args and returns its exit code.
type SystemctlRunner func(args ...string) (exitCode int, err error)

// SystemctlUser is the SystemctlRunner for the calling user's manager. Its
// output is discarded: callers act on the exit code only.
func SystemctlUser(args ...string) (int, error) {
	return exitCode(exec.Command("systemctl", append([]string{"--user"}, args...)...)) // #nosec G204 -- fixed binary; arguments are fixed verbs and a generated unit name.
}

func exitCode(cmd *exec.Cmd) (int, error) {
	err := cmd.Run()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return exit.ExitCode(), nil
	}
	if err != nil {
		return -1, err
	}
	return 0, nil
}

// UnitStatus is what systemd reports about an installed unit.
type UnitStatus struct {
	Enabled, Active bool
	// Known is false when systemctl could not be run at all.
	Known bool
}

// QueryUnit asks systemd whether unit is enabled and active.
func QueryUnit(run SystemctlRunner, unit string) UnitStatus {
	enabled, err := run("is-enabled", "--quiet", unit)
	if err != nil {
		return UnitStatus{}
	}
	active, err := run("is-active", "--quiet", unit)
	if err != nil {
		return UnitStatus{}
	}
	return UnitStatus{Enabled: enabled == 0, Active: active == 0, Known: true}
}

// RemoveUnit stops and disables unit, deletes its file and reloads systemd.
// It reports false when the unit file does not exist. A unit that is still
// active after being stopped is left in place.
func RemoveUnit(run SystemctlRunner, unitPath, unit string) (bool, error) {
	if _, err := os.Lstat(unitPath); errors.Is(err, os.ErrNotExist) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	// A unit that was written but never enabled makes this exit non-zero, so
	// the check that matters is whether anything is still running.
	if _, err := run("disable", "--now", unit); err == nil {
		if code, err := run("is-active", "--quiet", unit); err == nil && code == 0 {
			return false, fmt.Errorf("%s is still active after systemctl --user disable --now; the unit file was left in place", unit)
		}
	}
	if err := os.Remove(unitPath); err != nil {
		return false, err
	}
	_, _ = run("daemon-reload")
	return true, nil
}

// LingerEnabled reports whether the user's systemd manager outlives their
// sessions. known is false when loginctl could not answer.
func LingerEnabled(username string) (enabled, known bool) {
	out, err := exec.Command("loginctl", "show-user", username, "--property=Linger", "--value").Output() // #nosec G204 -- fixed binary; the argument is the current user's name.
	if err != nil {
		return false, false
	}
	switch strings.TrimSpace(string(out)) {
	case "yes":
		return true, true
	case "no":
		return false, true
	}
	return false, false
}

// LingerGuidance explains how to keep a user unit running without a session.
func LingerGuidance(username string) string {
	if username == "" {
		username = `"$USER"`
	}
	return "a user unit stops at logout and does not start at boot unless lingering is on:\n  loginctl enable-linger " + username + "\n"
}
