package service

import (
	"os"
	"path/filepath"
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

// fakeSystemctl records calls and answers with scripted exit codes per verb.
type fakeSystemctl struct {
	calls []string
	exit  map[string]int
}

func (f *fakeSystemctl) run(args ...string) (int, error) {
	f.calls = append(f.calls, strings.Join(args, " "))
	return f.exit[args[0]], nil
}

func TestRemoveUnit(t *testing.T) {
	unit := "agentpantry-sink.service"
	path := filepath.Join(t.TempDir(), unit)

	f := &fakeSystemctl{}
	if removed, err := RemoveUnit(f.run, path, unit); err != nil || removed || len(f.calls) != 0 {
		t.Fatalf("a missing unit must be a no-op: removed=%v err=%v calls=%v", removed, err, f.calls)
	}

	if err := os.WriteFile(path, []byte("[Unit]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// is-active exits 0 while the unit is still running: keep the file.
	f = &fakeSystemctl{exit: map[string]int{"disable": 1}}
	if removed, err := RemoveUnit(f.run, path, unit); err == nil || removed {
		t.Fatalf("a unit that is still active must not be removed: removed=%v err=%v", removed, err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("unit file must be left in place: %v", err)
	}

	// Without the user bus every verb fails with 1: nothing was stopped and
	// nothing is known, so the file stays.
	f = &fakeSystemctl{exit: map[string]int{"disable": 1, "is-active": 1}}
	if removed, err := RemoveUnit(f.run, path, unit); err == nil || removed {
		t.Fatalf("an unreachable manager must not remove the unit: removed=%v err=%v", removed, err)
	}
	broken := func(...string) (int, error) { return -1, os.ErrNotExist }
	if removed, err := RemoveUnit(broken, path, unit); err == nil || removed {
		t.Fatalf("a systemctl that cannot run must not remove the unit: removed=%v err=%v", removed, err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("unit file must be left in place: %v", err)
	}

	f = &fakeSystemctl{exit: map[string]int{"is-active": 3}}
	removed, err := RemoveUnit(f.run, path, unit)
	if err != nil || !removed {
		t.Fatalf("removed=%v err=%v", removed, err)
	}
	want := []string{"disable --now " + unit, "is-active --quiet " + unit, "daemon-reload"}
	if strings.Join(f.calls, "|") != strings.Join(want, "|") {
		t.Fatalf("calls %v, want %v", f.calls, want)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("unit file must be gone: %v", err)
	}
}

func TestQueryUnit(t *testing.T) {
	f := &fakeSystemctl{exit: map[string]int{"is-active": 3}}
	if st := QueryUnit(f.run, "x.service"); !st.Known || !st.Enabled || st.Active {
		t.Fatalf("got %+v", st)
	}
	broken := func(...string) (int, error) { return -1, os.ErrNotExist }
	if st := QueryUnit(broken, "x.service"); st.Known {
		t.Fatalf("a systemctl that cannot run must be unknown, got %+v", st)
	}
}

func TestLingerGuidance(t *testing.T) {
	if got := LingerGuidance("chef"); !strings.Contains(got, "loginctl enable-linger chef\n") {
		t.Fatalf("got %q", got)
	}
	if got := LingerGuidance(""); !strings.Contains(got, `loginctl enable-linger "$USER"`) {
		t.Fatalf("got %q", got)
	}
}
