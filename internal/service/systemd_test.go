package service

import (
	"strings"
	"testing"
)

func TestSystemdUnitContents(t *testing.T) {
	unit := SystemdUnit("source", "/usr/local/bin/agentpantry", "/home/u/.config/agentpantry/config.toml")
	for _, want := range []string{
		"Description=agentpantry source",
		`ExecStart="/usr/local/bin/agentpantry" source --config "/home/u/.config/agentpantry/config.toml"`,
		"Restart=on-failure",
		"WantedBy=default.target",
	} {
		if !strings.Contains(unit, want) {
			t.Errorf("unit missing %q\n---\n%s", want, unit)
		}
	}
}

func TestSystemdUnitEscapesPaths(t *testing.T) {
	unit := SystemdUnit("sink", `/opt/Agent Pantry/$bin%/agentpantry`, `/srv/ap/Profiles/a "b"\x%$.toml`)
	want := `ExecStart="/opt/Agent Pantry/$bin%%/agentpantry" sink --config "/srv/ap/Profiles/a \"b\"\\x%%$$.toml"`
	if !strings.Contains(unit, want) {
		t.Fatalf("unit missing escaped ExecStart %q:\n%s", want, unit)
	}
}

func TestSystemdUnitEscapesControlCharacters(t *testing.T) {
	unit := SystemdUnit("sink", "/opt/agentpantry", "/srv/ap/x\nExecStartPre=/bin/false\r\t\x01.toml")
	want := `--config "/srv/ap/x\nExecStartPre=/bin/false\r\t\x01.toml"`
	if !strings.Contains(unit, want) {
		t.Fatalf("unit missing escaped config path %q:\n%s", want, unit)
	}
	for _, line := range strings.Split(unit, "\n") {
		if strings.HasPrefix(line, "ExecStartPre=") {
			t.Fatalf("a newline in the config path started a new directive:\n%s", unit)
		}
	}
}

func TestProfileUnitFileName(t *testing.T) {
	def := "/default/config.toml"
	got := UnitFileNameForConfig("source", "/profiles/work (personal).toml", def)
	if !strings.HasPrefix(got, "agentpantry-source-workpersonal-") || !strings.HasSuffix(got, ".service") {
		t.Fatalf("got %q", got)
	}
	if again := UnitFileNameForConfig("source", "/profiles/./work (personal).toml", def); again != got {
		t.Fatalf("the same config must always get the same unit: %q then %q", got, again)
	}
	// Same file name in another directory, a name that sanitizes alike, and
	// names with no usable characters must each get their own unit.
	seen := map[string]string{}
	for _, path := range []string{
		"/profiles/work (personal).toml", "/other/work (personal).toml", "/profiles/workpersonal.toml",
		"/profiles/\u00e9.toml", "/profiles/\u00fc.toml",
	} {
		name := UnitFileNameForConfig("source", path, def)
		if prev, dup := seen[name]; dup {
			t.Fatalf("%q and %q share the unit name %q", prev, path, name)
		}
		seen[name] = path
		for _, r := range strings.TrimSuffix(name, ".service") {
			safe := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-'
			if !safe {
				t.Fatalf("unit name %q has an unsafe character %q", name, r)
			}
		}
	}
	if got := UnitFileNameForConfig("source", "/default/config.toml", "/default/config.toml"); got != "agentpantry-source.service" {
		t.Fatalf("default got %q", got)
	}
}

func TestUnitFileName(t *testing.T) {
	if got := UnitFileName("sink"); got != "agentpantry-sink.service" {
		t.Fatalf("got %q", got)
	}
}
