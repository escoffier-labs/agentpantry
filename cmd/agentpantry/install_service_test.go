package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/escoffier-labs/agentpantry/internal/service"
)

func TestLegacyUnitRunsConfig(t *testing.T) {
	unit := "[Unit]\nDescription=agentpantry sink\n\n[Service]\nExecStart=/usr/local/bin/agentpantry sink --config /srv/ap/sink.toml\nRestart=on-failure\n"
	cases := []struct {
		name, unit, cfg string
		want            bool
	}{
		{"same config", unit, "/srv/ap/sink.toml", true},
		{"trailing carriage return", "ExecStart=/bin/agentpantry sink --config /srv/ap/sink.toml\r\n", "/srv/ap/sink.toml", true},
		{"longer path sharing a prefix", "ExecStart=/bin/agentpantry sink --config /srv/ap/sink.toml.old\n", "/srv/ap/sink.toml", false},
		{"path only as a suffix of another", "ExecStart=/bin/agentpantry sink --config /srv/srv/ap/sink.toml\n", "/srv/ap/sink.toml", false},
		{"path outside ExecStart", "Description=uses --config /srv/ap/sink.toml\nExecStart=/bin/agentpantry sink --config /etc/other.toml\n", "/srv/ap/sink.toml", false},
		{"empty unit", "", "/srv/ap/sink.toml", false},
	}
	for _, tc := range cases {
		if got := legacyUnitRunsConfig(tc.unit, tc.cfg); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestShellQuote(t *testing.T) {
	cases := map[string]string{
		"/srv/ap/.config/systemd/user/agentpantry-sink.service": "'/srv/ap/.config/systemd/user/agentpantry-sink.service'",
		"/srv/John Smith/x.service":                             "'/srv/John Smith/x.service'",
		"/srv/o'brien/x.service":                                `'/srv/o'\''brien/x.service'`,
	}
	for in, want := range cases {
		if got := shellQuote(in); got != want {
			t.Errorf("shellQuote(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestInstallServicePrintWritesNothing(t *testing.T) {
	bin := buildBin(t)
	cfg := filepath.Join(t.TempDir(), "sink.toml")
	if code, _, stderr := runCmd(t, bin, "init", "--role", "sink", "--config", cfg); code != 0 {
		t.Fatalf("init failed: %s", stderr)
	}
	code, stdout, stderr := runCmd(t, bin, "install-service", "--config", cfg, "-print")
	if code != 0 {
		t.Fatalf("install-service -print exit %d: %s", code, stderr)
	}
	want := []string{"[Service]", "ExecStart=", " sink --config "}
	if runtime.GOOS == "windows" {
		want = []string{"<LogonTrigger>", "<RunLevel>LeastPrivilege</RunLevel>", "sink --config "}
	}
	for _, w := range want {
		if !strings.Contains(stdout, w) {
			t.Errorf("-print output missing %q:\n%s", w, stdout)
		}
	}
	if strings.Contains(stdout, "wrote ") || strings.Contains(stdout, "registered ") {
		t.Errorf("-print must not install anything:\n%s", stdout)
	}
}

func TestInstallServiceModesAreExclusive(t *testing.T) {
	bin := buildBin(t)
	cfg := filepath.Join(t.TempDir(), "sink.toml")
	if code, _, stderr := runCmd(t, bin, "init", "--role", "sink", "--config", cfg); code != 0 {
		t.Fatalf("init failed: %s", stderr)
	}
	for _, flags := range [][]string{{"-print", "-status"}, {"-uninstall", "-status"}, {"-print", "-uninstall"}} {
		code, _, stderr := runCmd(t, bin, append([]string{"install-service", "--config", cfg}, flags...)...)
		if code == 0 || !strings.Contains(stderr, "mutually exclusive") {
			t.Errorf("%v: exit %d, stderr %q", flags, code, stderr)
		}
	}
	if code, _, stderr := runCmd(t, bin, "install-service", "--config", cfg, "status"); code == 0 || !strings.Contains(stderr, "unexpected argument") {
		t.Errorf("a stray word must not fall through to an install: exit %d, stderr %q", code, stderr)
	}
}

func TestSystemdUnitLifecycle(t *testing.T) {
	unitDir := filepath.Join(t.TempDir(), "systemd", "user")
	cfg, def := "/srv/ap/sink.toml", "/srv/ap/config.toml"
	var calls []string
	active := 3
	systemctl := func(args ...string) (int, error) {
		calls = append(calls, strings.Join(args, " "))
		if args[0] == "is-active" {
			return active, nil
		}
		return 0, nil
	}
	run := func(mode serviceMode) error {
		return systemdUnit(mode, "sink", "/usr/local/bin/agentpantry", cfg, def, unitDir, systemctl)
	}
	unitPath := filepath.Join(unitDir, service.UnitFileNameForConfig("sink", cfg, def))

	if err := run(serviceStatus); err == nil || !strings.Contains(err.Error(), "not installed") {
		t.Fatalf("status before install: %v", err)
	}
	if err := run(servicePrint); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(unitDir); !os.IsNotExist(err) {
		t.Fatalf("-print must not create %s: %v", unitDir, err)
	}
	if err := run(serviceInstall); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(unitPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != service.SystemdUnit("sink", "/usr/local/bin/agentpantry", cfg) {
		t.Fatalf("installed unit changed:\n%s", body)
	}
	if len(calls) != 0 {
		t.Fatalf("install must not run systemctl, ran %v", calls)
	}
	if err := run(serviceStatus); err == nil || !strings.Contains(err.Error(), "not active") {
		t.Fatalf("status of a stopped unit: %v", err)
	}
	active = 0
	if err := run(serviceStatus); err != nil {
		t.Fatalf("status of a running unit: %v", err)
	}
	active = 3
	calls = nil
	if err := run(serviceUninstall); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(unitPath); !os.IsNotExist(err) {
		t.Fatalf("uninstall must remove %s: %v", unitPath, err)
	}
	if len(calls) == 0 || !strings.HasPrefix(calls[0], "disable --now ") {
		t.Fatalf("uninstall must stop the unit first, ran %v", calls)
	}
	if err := run(serviceUninstall); err != nil {
		t.Fatalf("a second uninstall must be a no-op: %v", err)
	}
}
