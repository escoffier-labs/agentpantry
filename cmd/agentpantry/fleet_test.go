package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"

	"github.com/escoffier-labs/agentpantry/internal/fleet"
)

// fleetFixture is a deployed two-profile sink under a temp home: definition
// written, keys created, configs rendered, per-profile directories present.
type fleetFixture struct {
	def      string // definition path
	text     string // definition contents
	profiles string
	keys     string
	data     string
}

func fleetDefinition(home string) string {
	osName := "linux"
	if runtime.GOOS == "windows" {
		osName = "windows"
	}
	return `version = 1

[hosts.source]
os = "` + osName + `"
home = '` + filepath.Join(home, "source") + `'

[hosts.sink]
os = "` + osName + `"
home = '` + filepath.Join(home, "sink") + `'
address = "127.0.0.1"

[defaults]
receipts = true
resync_seconds = 300

[[profile]]
name = "alpha"
source_cdp_port = 9222
sink_port = 7801
allow = ["example.com"]

[[profile]]
name = "beta"
source_cdp_port = 9223
sink_port = 7802
allow = ["example.org"]
`
}

func runFleetCmd(args ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	code := runFleet(args, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func newFleetFixture(t *testing.T) fleetFixture {
	t.Helper()
	home := t.TempDir()
	fx := fleetFixture{def: filepath.Join(home, "profiles.toml"), text: fleetDefinition(home)}
	if err := os.WriteFile(fx.def, []byte(fx.text), 0o644); err != nil {
		t.Fatal(err)
	}
	d, err := fleet.Parse([]byte(fx.text))
	if err != nil {
		t.Fatal(err)
	}
	host, err := d.Host("sink")
	if err != nil {
		t.Fatal(err)
	}
	layout := host.Layout()
	fx.profiles, fx.keys, fx.data = layout.ProfilesDir, layout.KeysDir, layout.DataDir
	if code, _, stderr := runFleetCmd("keys", "-fleet", fx.def, "-host", "sink"); code != fleetExitOK {
		t.Fatalf("fleet keys exit %d: %s", code, stderr)
	}
	if code, _, stderr := runFleetCmd("render", "-fleet", fx.def, "-host", "sink", "-out", fx.profiles); code != fleetExitOK {
		t.Fatalf("fleet render exit %d: %s", code, stderr)
	}
	for _, name := range []string{"alpha", "beta"} {
		if err := os.MkdirAll(filepath.Join(fx.data, name), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return fx
}

// redefine rewrites the definition, as an operator editing profiles.toml
// without rendering again would.
func (fx fleetFixture) redefine(t *testing.T, old, new string) {
	t.Helper()
	if !strings.Contains(fx.text, old) {
		t.Fatalf("definition does not contain %q", old)
	}
	if err := os.WriteFile(fx.def, []byte(strings.Replace(fx.text, old, new, 1)), 0o644); err != nil {
		t.Fatal(err)
	}
}

// editConfig rewrites one rendered config in place.
func (fx fleetFixture) editConfig(t *testing.T, profile, old, new string) {
	t.Helper()
	path := filepath.Join(fx.profiles, profile+".toml")
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), old) {
		t.Fatalf("%s does not contain %q", path, old)
	}
	if err := os.WriteFile(path, []byte(strings.Replace(string(b), old, new, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
}

// checkClasses runs fleet check --json and returns the exit code and the
// distinct drift classes it reported.
func (fx fleetFixture) checkClasses(t *testing.T) (int, []string, string) {
	t.Helper()
	code, stdout, stderr := runFleetCmd("check", "-fleet", fx.def, "-host", "sink", "-json")
	if stderr != "" {
		t.Fatalf("fleet check stderr: %s", stderr)
	}
	var payload struct {
		OK     bool `json:"ok"`
		Report struct {
			Findings []fleet.Finding `json:"findings"`
		} `json:"report"`
	}
	if err := json.Unmarshal([]byte(stdout), &payload); err != nil {
		t.Fatalf("fleet check --json: %v\n%s", err, stdout)
	}
	if payload.OK != (code == fleetExitOK) {
		t.Errorf("ok = %v with exit code %d", payload.OK, code)
	}
	seen := map[string]bool{}
	for _, f := range payload.Report.Findings {
		seen[f.Class] = true
	}
	classes := make([]string, 0, len(seen))
	for c := range seen {
		classes = append(classes, c)
	}
	sort.Strings(classes)
	return code, classes, stdout
}

func TestFleetCheckCleanDeploymentExitsZero(t *testing.T) {
	fx := newFleetFixture(t)
	code, classes, stdout := fx.checkClasses(t)
	if code != fleetExitOK || len(classes) != 0 {
		t.Fatalf("exit %d, classes %v\n%s", code, classes, stdout)
	}
	code, stdout, _ = runFleetCmd("check", "-fleet", fx.def, "-host", "sink")
	if code != fleetExitOK || !strings.Contains(stdout, "ok: no drift") {
		t.Fatalf("exit %d\n%s", code, stdout)
	}
}

// TestFleetCheckDriftClasses breaks a clean deployment one way per case and
// requires a non-zero exit naming exactly the expected drift classes.
func TestFleetCheckDriftClasses(t *testing.T) {
	for _, tc := range []struct {
		name  string
		drift func(t *testing.T, fx fleetFixture)
		want  []string
	}{
		{"missing config", func(t *testing.T, fx fleetFixture) {
			if err := os.Remove(filepath.Join(fx.profiles, "beta.toml")); err != nil {
				t.Fatal(err)
			}
		}, []string{fleet.ClassMissingConfig}},
		{"extra profile directory", func(t *testing.T, fx fleetFixture) {
			if err := os.MkdirAll(filepath.Join(fx.data, "ghost"), 0o700); err != nil {
				t.Fatal(err)
			}
		}, []string{fleet.ClassExtraProfile}},
		{"extra profile key", func(t *testing.T, fx fleetFixture) {
			if err := os.WriteFile(filepath.Join(fx.keys, "ghost.key"), []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, []string{fleet.ClassExtraProfile}},
		{"extra profile config", func(t *testing.T, fx fleetFixture) {
			b, err := os.ReadFile(filepath.Join(fx.profiles, "beta.toml"))
			if err != nil {
				t.Fatal(err)
			}
			// A leftover config for a profile since removed from the definition.
			ghost := strings.NewReplacer("beta", "ghost", "7802", "7899").Replace(string(b))
			if err := os.WriteFile(filepath.Join(fx.profiles, "ghost.toml"), []byte(ghost), 0o600); err != nil {
				t.Fatal(err)
			}
		}, []string{fleet.ClassExtraProfile}},
		{"shared key digest", func(t *testing.T, fx fleetFixture) {
			// Two key files, two paths, one key: the "copied alpha.key to
			// beta.key" deployment.
			b, err := os.ReadFile(filepath.Join(fx.keys, "alpha.key"))
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(fx.keys, "beta.key"), b, 0o600); err != nil {
				t.Fatal(err)
			}
		}, []string{fleet.ClassSharedKey}},
		{"shared key path", func(t *testing.T, fx fleetFixture) {
			fx.editConfig(t, "beta", "beta.key", "alpha.key")
		}, []string{fleet.ClassSharedKey, fleet.ClassStaleConfig}},
		{"shared sidecar path", func(t *testing.T, fx fleetFixture) {
			// TOML basic strings escape the Windows separator.
			sep := strings.ReplaceAll(string(filepath.Separator), `\`, `\\`)
			fx.editConfig(t, "beta", "beta"+sep+"sidecar.db", "alpha"+sep+"sidecar.db")
		}, []string{fleet.ClassSharedSidecar, fleet.ClassStaleConfig}},
		{"port collision in definition", func(t *testing.T, fx fleetFixture) {
			fx.redefine(t, "sink_port = 7802", "sink_port = 7801")
		}, []string{fleet.ClassPortCollision, fleet.ClassStaleConfig}},
		{"port collision in rendered configs", func(t *testing.T, fx fleetFixture) {
			fx.editConfig(t, "beta", ":7802", ":7801")
		}, []string{fleet.ClassPortCollision, fleet.ClassStaleConfig}},
		{"shared sidecar path, spelled differently", func(t *testing.T, fx fleetFixture) {
			sep := strings.ReplaceAll(string(filepath.Separator), `\\`, `\\\\`)
			fx.editConfig(t, "beta", "beta"+sep+"sidecar.db", "beta"+sep+".."+sep+"alpha"+sep+"sidecar.db")
		}, []string{fleet.ClassSharedSidecar, fleet.ClassStaleConfig}},
		{"port collision, zero-padded port", func(t *testing.T, fx fleetFixture) {
			fx.editConfig(t, "beta", ":7802", ":07801")
		}, []string{fleet.ClassPortCollision, fleet.ClassStaleConfig}},
		{"receipts off in definition", func(t *testing.T, fx fleetFixture) {
			fx.redefine(t, "receipts = true", "receipts = false")
		}, []string{fleet.ClassReceiptsOff, fleet.ClassStaleConfig}},
		{"receipts off in rendered config", func(t *testing.T, fx fleetFixture) {
			fx.editConfig(t, "beta", "enabled = true", "enabled = false")
		}, []string{fleet.ClassReceiptsOff, fleet.ClassStaleConfig}},
		{"empty allowlist in definition", func(t *testing.T, fx fleetFixture) {
			fx.redefine(t, `allow = ["example.org"]`, "allow = []")
		}, []string{fleet.ClassEmptyAllowlist, fleet.ClassStaleConfig}},
		{"empty allowlist in rendered config", func(t *testing.T, fx fleetFixture) {
			fx.editConfig(t, "beta", `allow = ["example.org"]`, "allow = []")
		}, []string{fleet.ClassEmptyAllowlist, fleet.ClassStaleConfig}},
		{"stale config", func(t *testing.T, fx fleetFixture) {
			fx.redefine(t, `allow = ["example.org"]`, `allow = ["example.org", "example.net"]`)
		}, []string{fleet.ClassStaleConfig}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := newFleetFixture(t)
			tc.drift(t, fx)
			code, classes, stdout := fx.checkClasses(t)
			if code != fleetExitDrift {
				t.Errorf("exit code %d, want %d", code, fleetExitDrift)
			}
			want := append([]string(nil), tc.want...)
			sort.Strings(want)
			if strings.Join(classes, ",") != strings.Join(want, ",") {
				t.Errorf("classes %v, want %v\n%s", classes, want, stdout)
			}
		})
	}
}

func TestFleetCheckOutputNeverCarriesKeyMaterial(t *testing.T) {
	fx := newFleetFixture(t)
	key, err := os.ReadFile(filepath.Join(fx.keys, "alpha.key"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fx.keys, "beta.key"), key, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, extra := range [][]string{nil, {"-json"}} {
		code, stdout, stderr := runFleetCmd(append([]string{"check", "-fleet", fx.def, "-host", "sink"}, extra...)...)
		if code != fleetExitDrift {
			t.Fatalf("exit %d", code)
		}
		if strings.Contains(stdout+stderr, strings.TrimSpace(string(key))) {
			t.Fatal("fleet check printed key material")
		}
	}
}

func TestFleetRenderRefusesDefinitionFaults(t *testing.T) {
	fx := newFleetFixture(t)
	fx.redefine(t, "sink_port = 7802", "sink_port = 7801")
	out := filepath.Join(t.TempDir(), "out")
	code, _, stderr := runFleetCmd("render", "-fleet", fx.def, "-host", "sink", "-out", out)
	if code != fleetExitCannotRun || !strings.Contains(stderr, fleet.ClassPortCollision) {
		t.Fatalf("exit %d, stderr %q", code, stderr)
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Fatalf("render wrote into %s despite refusing: %v", out, err)
	}
}

func TestFleetKeysNeverOverwrites(t *testing.T) {
	fx := newFleetFixture(t)
	before, err := os.ReadFile(filepath.Join(fx.keys, "alpha.key"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(fx.keys, "beta.key")); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := runFleetCmd("keys", "-fleet", fx.def, "-host", "sink")
	if code != fleetExitOK {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	if !strings.Contains(stdout, "exists ") || !strings.Contains(stdout, "created ") {
		t.Errorf("output:\n%s", stdout)
	}
	after, err := os.ReadFile(filepath.Join(fx.keys, "alpha.key"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("fleet keys rewrote an existing key")
	}
	if strings.Contains(stdout+stderr, strings.TrimSpace(string(after))) {
		t.Fatal("fleet keys printed key material")
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(filepath.Join(fx.keys, "beta.key"))
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Errorf("new key mode %v, want 0600", info.Mode().Perm())
		}
	}
}

func TestFleetUsageErrors(t *testing.T) {
	fx := newFleetFixture(t)
	for _, args := range [][]string{
		nil,
		{"nope"},
		{"render", "-fleet", fx.def},
		{"render", "-fleet", fx.def, "-host", "nohost", "-out", t.TempDir()},
		{"check", "-fleet", fx.def},
		{"check", "-fleet", filepath.Join(t.TempDir(), "missing.toml"), "-host", "sink"},
		{"keys", "-fleet", fx.def},
		{"list", "-fleet", fx.def, "stray"},
	} {
		if code, _, _ := runFleetCmd(args...); code != fleetExitCannotRun {
			t.Errorf("fleet %v: exit %d, want %d", args, code, fleetExitCannotRun)
		}
	}
	code, stdout, _ := runFleetCmd("list", "-fleet", fx.def)
	if code != fleetExitOK || stdout != "alpha\nbeta\n" {
		t.Errorf("fleet list: exit %d, %q", code, stdout)
	}
}

// The real binary, not runFleet: drift must reach the process exit status.
func TestFleetCheckBinaryExitCode(t *testing.T) {
	bin := buildBin(t)
	fx := newFleetFixture(t)
	if code, stdout, stderr := runCmd(t, bin, "fleet", "check", "-fleet", fx.def, "-host", "sink"); code != 0 {
		t.Fatalf("clean: exit %d\n%s%s", code, stdout, stderr)
	}
	if err := os.Remove(filepath.Join(fx.profiles, "alpha.toml")); err != nil {
		t.Fatal(err)
	}
	code, stdout, _ := runCmd(t, bin, "fleet", "check", "-fleet", fx.def, "-host", "sink")
	if code != fleetExitDrift || !strings.Contains(stdout, "DRIFT "+fleet.ClassMissingConfig+": alpha") {
		t.Fatalf("drift: exit %d\n%s", code, stdout)
	}
}

// A directory fleet check cannot list is not an empty one: the check reports
// that it could not run instead of passing.
func TestFleetCheckUnreadableDirectoryCannotRun(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs POSIX permission bits and a non-root user")
	}
	fx := newFleetFixture(t)
	if err := os.Chmod(fx.keys, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(fx.keys, 0o700) })
	code, _, stderr := runFleetCmd("check", "-fleet", fx.def, "-host", "sink")
	if code != fleetExitCannotRun || !strings.Contains(stderr, "cannot inspect") {
		t.Fatalf("exit %d, stderr %q", code, stderr)
	}
}
