package service

import (
	"crypto/sha256"
	"fmt"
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
