package fleet

import (
	"bytes"
	"flag"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/BurntSushi/toml"
	"github.com/escoffier-labs/agentpantry/internal/config"
	"github.com/escoffier-labs/agentpantry/internal/doctor"
)

var update = flag.Bool("update", false, "rewrite golden files")

func loadTestdata(t *testing.T) *Definition {
	t.Helper()
	d, err := Load(filepath.Join("testdata", "profiles.toml"))
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// The example shipped to operators and the golden input are the same file.
func TestExampleMatchesGoldenInput(t *testing.T) {
	example, err := os.ReadFile(filepath.Join("..", "..", "examples", "fleet", "profiles.toml"))
	if err != nil {
		t.Fatal(err)
	}
	input, err := os.ReadFile(filepath.Join("testdata", "profiles.toml"))
	if err != nil {
		t.Fatal(err)
	}
	// Compare meaning, not bytes: the example may be checked out with CRLF.
	a, err := Parse(example)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Parse(input)
	if err != nil {
		t.Fatal(err)
	}
	if a.Digest() != b.Digest() {
		t.Fatal("examples/fleet/profiles.toml and testdata/profiles.toml have diverged")
	}
}

// TestRenderGolden pins the rendered bytes for a Linux host and a Windows
// host. It runs on both OSes in CI, so a separator leaking from the rendering
// machine into either host's output fails on one of them.
func TestRenderGolden(t *testing.T) {
	d := loadTestdata(t)
	for _, host := range []string{"sink", "source"} {
		t.Run(host+"-"+d.Hosts[host].OS, func(t *testing.T) {
			files, err := d.Render(host)
			if err != nil {
				t.Fatal(err)
			}
			if len(files) != 2 {
				t.Fatalf("rendered %d files, want 2 (the parked profile renders nothing)", len(files))
			}
			dir := filepath.Join("testdata", "golden", host)
			for _, f := range files {
				path := filepath.Join(dir, f.File)
				if *update {
					if err := os.MkdirAll(dir, 0o755); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(path, f.Data, 0o644); err != nil {
						t.Fatal(err)
					}
					continue
				}
				want, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(f.Data, want) {
					t.Errorf("%s differs from golden (run go test ./internal/fleet -update)\n--- got\n%s\n--- want\n%s", f.File, f.Data, want)
				}
				if bytes.Contains(f.Data, []byte("\r")) {
					t.Errorf("%s contains a carriage return", f.File)
				}
			}
			entries, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != len(files) {
				t.Errorf("golden dir %s has %d files, render produced %d", dir, len(entries), len(files))
			}
		})
	}
}

func TestRenderTwiceIsByteStable(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "profiles.toml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"sink", "source"} {
		// Two independent parses, so map iteration order inside one
		// Definition cannot hide nondeterminism.
		var runs [2][]Rendered
		for i := range runs {
			d, err := Parse(raw)
			if err != nil {
				t.Fatal(err)
			}
			if runs[i], err = d.Render(host); err != nil {
				t.Fatal(err)
			}
		}
		if len(runs[0]) != len(runs[1]) {
			t.Fatalf("%s: %d files then %d", host, len(runs[0]), len(runs[1]))
		}
		for i := range runs[0] {
			if runs[0][i].File != runs[1][i].File || !bytes.Equal(runs[0][i].Data, runs[1][i].Data) {
				t.Errorf("%s: %s differs between two renders", host, runs[0][i].File)
			}
		}
	}

	// On disk too: a second render into the same directory changes nothing.
	d := loadTestdata(t)
	files, err := d.Render("sink")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	first, err := WriteDir(dir, files)
	if err != nil {
		t.Fatal(err)
	}
	second, err := WriteDir(dir, files)
	if err != nil {
		t.Fatal(err)
	}
	for i := range first {
		if !first[i].Changed || second[i].Changed {
			t.Errorf("%s: changed first=%v second=%v, want true then false", first[i].Path, first[i].Changed, second[i].Changed)
		}
		got, err := os.ReadFile(first[i].Path)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, files[i].Data) {
			t.Errorf("%s on disk differs from the render", first[i].Path)
		}
		if runtime.GOOS != "windows" {
			info, err := os.Stat(first[i].Path)
			if err != nil {
				t.Fatal(err)
			}
			if info.Mode().Perm() != 0o600 {
				t.Errorf("%s mode %v, want 0600", first[i].Path, info.Mode().Perm())
			}
		}
	}
}

// The digest names the definition's meaning: comments, key order and CRLF line
// endings keep it, any change to a rendered value moves it.
func TestDigestIgnoresFormattingOnly(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "profiles.toml"))
	if err != nil {
		t.Fatal(err)
	}
	base, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	crlf, err := Parse(append([]byte("# a comment\r\n"), bytes.ReplaceAll(raw, []byte("\n"), []byte("\r\n"))...))
	if err != nil {
		t.Fatal(err)
	}
	if base.Digest() != crlf.Digest() {
		t.Error("CRLF line endings and a comment changed the digest")
	}
	changed, err := Parse(bytes.Replace(raw, []byte("sink_port = 7801"), []byte("sink_port = 7811"), 1))
	if err != nil {
		t.Fatal(err)
	}
	if base.Digest() == changed.Digest() {
		t.Error("changing a port did not change the digest")
	}
	files, err := base.Render("sink")
	if err != nil {
		t.Fatal(err)
	}
	if got := headerValue(files[0].Data, headerDigest); got != base.Digest() {
		t.Errorf("header digest %q, want %q", got, base.Digest())
	}
}

// crossDefinition swaps the usual roles: a Linux source and a Windows sink.
const crossDefinition = `version = 1
[hosts.rocinante]
os = "linux"
role = "source"
home = "/home/op/"
[hosts.gandalf]
os = "windows"
role = "sink"
home = "D:/Users/svc"
address = "gandalf.example"
[defaults]
receipts = true
[[profile]]
name = "a"
source_cdp_port = 9222
sink_port = 7801
allow = ["example.com"]
secret_names = ["TOKEN"]
`

// renderedPaths decodes a rendered config and returns every filesystem path in
// it.
func renderedPaths(t *testing.T, data []byte) (config.Config, []string) {
	t.Helper()
	var c config.Config
	if _, err := toml.Decode(string(data), &c); err != nil {
		t.Fatal(err)
	}
	var paths []string
	for _, p := range []string{c.KeyPath, c.SidecarPath, c.SecretsDir, c.Receipts.Path} {
		if p != "" {
			paths = append(paths, p)
		}
	}
	return c, paths
}

// TestPathsFollowTheHostNotTheRenderer runs on Linux and Windows in CI. Either
// way a Windows host gets backslash paths and a Linux host gets slash paths.
func TestPathsFollowTheHostNotTheRenderer(t *testing.T) {
	for _, tc := range []struct {
		name, raw, host, prefix, wrong string
		paths                          int
	}{
		{"windows source", "", "source", `C:\Users\alice\AppData\Local\agentpantry\`, "/", 3},
		{"linux sink", "", "sink", "/home/agent/", `\`, 4},
		{"windows sink", crossDefinition, "gandalf", `D:\Users\svc\AppData\Local\agentpantry\`, "/", 4},
		{"linux source", crossDefinition, "rocinante", "/home/op/", `\`, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := loadTestdata(t)
			if tc.raw != "" {
				var err error
				if d, err = Parse([]byte(tc.raw)); err != nil {
					t.Fatal(err)
				}
			}
			files, err := d.Render(tc.host)
			if err != nil {
				t.Fatal(err)
			}
			_, paths := renderedPaths(t, files[0].Data)
			if len(paths) != tc.paths {
				t.Fatalf("got %d paths %q, want %d", len(paths), paths, tc.paths)
			}
			for _, p := range paths {
				if !strings.HasPrefix(p, tc.prefix) || strings.Contains(p, tc.wrong) {
					t.Errorf("path %q: want prefix %q and no %q", p, tc.prefix, tc.wrong)
				}
			}
		})
	}
}

func TestJoinAndLayout(t *testing.T) {
	if got := join(OSWindows, `C:\a`, "b", "c.toml"); got != `C:\a\b\c.toml` {
		t.Errorf("windows join = %q", got)
	}
	if got := join(OSLinux, "/a", "b", "c.toml"); got != "/a/b/c.toml" {
		t.Errorf("linux join = %q", got)
	}
	win := Host{OS: OSWindows, Home: `C:\Users\alice`}.Layout()
	lin := Host{OS: OSLinux, Home: "/home/agent"}.Layout()
	for got, want := range map[string]string{
		win.Config("p"):        `C:\Users\alice\AppData\Local\agentpantry\profiles\p.toml`,
		win.Key("p"):           `C:\Users\alice\AppData\Local\agentpantry\keys\p.key`,
		win.Receipts("p"):      `C:\Users\alice\AppData\Local\agentpantry\state\p\receipts.jsonl`,
		win.Sidecar("p"):       `C:\Users\alice\AppData\Local\agentpantry\data\p\sidecar.db`,
		win.SourceSecrets("p"): `C:\Users\alice\AppData\Local\agentpantry\secrets\p`,
		lin.Config("p"):        "/home/agent/.config/agentpantry/profiles/p.toml",
		lin.Key("p"):           "/home/agent/.config/agentpantry/keys/p.key",
		lin.Sidecar("p"):       "/home/agent/.local/share/agentpantry/p/sidecar.db",
		lin.SinkSecrets("p"):   "/home/agent/.local/share/agentpantry/p/secrets",
		lin.Receipts("p"):      "/home/agent/.local/state/agentpantry/p/receipts.jsonl",
	} {
		if got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

func TestCleanHome(t *testing.T) {
	for _, tc := range []struct{ os, in, want string }{
		{OSLinux, "/home/a/", "/home/a"},
		{OSLinux, "/", "/"},
		{OSWindows, `C:\Users\a\`, `C:\Users\a`},
		{OSWindows, "C:/Users/a", `C:\Users\a`},
		{OSWindows, `C:\`, `C:\`},
	} {
		got, err := cleanHome(tc.os, tc.in)
		if err != nil || got != tc.want {
			t.Errorf("cleanHome(%s, %q) = %q, %v; want %q", tc.os, tc.in, got, err, tc.want)
		}
	}
	for _, tc := range []struct{ os, in string }{
		{OSLinux, ""}, {OSLinux, "home/a"}, {OSLinux, `C:\Users\a`}, {OSLinux, "/home/../etc"}, {OSLinux, "~"},
		{OSWindows, "/home/a"}, {OSWindows, `Users\a`}, {OSWindows, `C:\Users\..\a`}, {OSWindows, "%LOCALAPPDATA%"},
		{OSLinux, "/home/a\nb"},
	} {
		if got, err := cleanHome(tc.os, tc.in); err == nil {
			t.Errorf("cleanHome(%s, %q) = %q, want an error", tc.os, tc.in, got)
		}
	}
}

// nativeDefinition is a two-profile fleet whose hosts both live under dir on
// this machine, so rendered paths exist here.
func nativeDefinition(dir string, cdpPort int) string {
	osName := OSLinux
	if runtime.GOOS == "windows" {
		osName = OSWindows
	}
	return `version = 1
[hosts.source]
os = "` + osName + `"
home = '` + filepath.Join(dir, "source") + `'
[hosts.sink]
os = "` + osName + `"
home = '` + filepath.Join(dir, "sink") + `'
address = "127.0.0.1"
[defaults]
receipts = true
resync_seconds = 300
[[profile]]
name = "alpha"
source_cdp_port = ` + strconv.Itoa(cdpPort) + `
sink_port = 7801
lane_cdp_port = 9401
allow = ["example.com"]
secret_names = ["TOKEN"]
verify = [{ domain = "example.com", url = "https://example.com/account" }]
[[profile]]
name = "beta"
source_cdp_port = 9223
sink_port = 7802
allow = ["example.org"]
`
}

// TestRenderedConfigLoadsAndPassesDoctor is the end-to-end claim: fleet keys
// plus fleet render give a config that config.Load accepts and doctor passes.
func TestRenderedConfigLoadsAndPassesDoctor(t *testing.T) {
	dir := t.TempDir()
	// doctor resolves the default config dir for its sidecar check.
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(dir, "xdg"))
	// The source's doctor check fetches /json from the loopback CDP port.
	cdp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("[]")) }))
	defer cdp.Close()
	_, cdpPort, err := net.SplitHostPort(cdp.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, _ := strconv.Atoi(cdpPort)
	d, err := Parse([]byte(nativeDefinition(dir, port)))
	if err != nil {
		t.Fatal(err)
	}
	for _, hostName := range []string{"sink", "source"} {
		host, _ := d.Host(hostName)
		layout := host.Layout()
		if _, err := d.EnsureKeys(layout.KeysDir); err != nil {
			t.Fatal(err)
		}
		files, err := d.Render(hostName)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := WriteDir(layout.ProfilesDir, files); err != nil {
			t.Fatal(err)
		}
		// The directories an operator provisions: named secrets on the source,
		// the per-profile data directory on the sink.
		for _, p := range []string{layout.SourceSecrets("alpha"), filepath.Dir(layout.Sidecar("alpha"))} {
			if err := os.MkdirAll(p, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		for _, name := range d.Names(false) {
			path := layout.Config(name)
			c, unknown, err := config.LoadChecked(path)
			if err != nil {
				t.Fatalf("%s %s: config.LoadChecked: %v", hostName, name, err)
			}
			if len(unknown) != 0 {
				t.Errorf("%s %s: unknown keys %v", hostName, name, unknown)
			}
			if loaded, err := config.Load(path); err != nil || loaded.Role != host.Role {
				t.Fatalf("%s %s: config.Load role %q, err %v", hostName, name, loaded.Role, err)
			}
			if !c.Receipts.Enabled || len(c.Domains.Allow) == 0 {
				t.Errorf("%s %s: receipts %v, allow %v", hostName, name, c.Receipts.Enabled, c.Domains.Allow)
			}
			if name == "beta" && hostName == "source" {
				// beta's CDP port has no browser behind it in this test.
				continue
			}
			for _, ck := range doctor.Run(c) {
				if ck.Status == doctor.Fail {
					t.Errorf("%s %s: doctor [FAIL] %s: %s", hostName, name, ck.Name, ck.Detail)
				}
			}
		}
	}
}

func TestEnsureKeysNeverOverwrites(t *testing.T) {
	d := loadTestdata(t)
	dir := filepath.Join(t.TempDir(), "keys")
	first, err := d.EnsureKeys(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(first) != 2 {
		t.Fatalf("%d results, want 2 (no key for the parked profile)", len(first))
	}
	keys := map[string][]byte{}
	for _, r := range first {
		if !r.Created || r.Problem != "" {
			t.Errorf("%s: created %v problem %q", r.Profile, r.Created, r.Problem)
		}
		b, err := os.ReadFile(r.Path)
		if err != nil {
			t.Fatal(err)
		}
		keys[r.Path] = b
		if runtime.GOOS != "windows" {
			info, _ := os.Stat(r.Path)
			if info.Mode().Perm() != 0o600 {
				t.Errorf("%s mode %v, want 0600", r.Path, info.Mode().Perm())
			}
		}
	}
	if bytes.Equal(keys[first[0].Path], keys[first[1].Path]) {
		t.Fatal("two profiles got the same key")
	}
	// A junk file where a key should be is reported and left alone.
	junk := first[1].Path
	if err := os.WriteFile(junk, []byte("not a key"), 0o600); err != nil {
		t.Fatal(err)
	}
	second, err := d.EnsureKeys(dir)
	if err != nil {
		t.Fatal(err)
	}
	if second[0].Created || second[0].Problem != "" {
		t.Errorf("existing key: created %v problem %q", second[0].Created, second[0].Problem)
	}
	if second[1].Created || second[1].Problem == "" {
		t.Errorf("junk key: created %v problem %q", second[1].Created, second[1].Problem)
	}
	if got, _ := os.ReadFile(first[0].Path); !bytes.Equal(got, keys[first[0].Path]) {
		t.Error("existing key was rewritten")
	}
	if got, _ := os.ReadFile(junk); string(got) != "not a key" {
		t.Error("junk file was rewritten")
	}
}

func TestParseRejects(t *testing.T) {
	good, err := os.ReadFile(filepath.Join("testdata", "profiles.toml"))
	if err != nil {
		t.Fatal(err)
	}
	replace := func(old, new string) string {
		if !strings.Contains(string(good), old) {
			t.Fatalf("testdata no longer contains %q", old)
		}
		return strings.Replace(string(good), old, new, 1)
	}
	for name, tc := range map[string]struct{ input, want string }{
		"no version":              {replace("version = 1\n", ""), "version is required"},
		"future version":          {replace("version = 1", "version = 2"), "unsupported definition version"},
		"unknown key":             {replace("receipts = true", "receipts = true\nreciepts = true"), "unknown key"},
		"unknown profile key":     {replace(`allowlist = "google"`, `allowlist = "google"`+"\n"+`denylist = ["x.com"]`), "unknown key"},
		"miscased key":            {replace("deny = []", "Deny = []"), "must be lowercase"},
		"bad os":                  {replace(`os = "linux"`, `os = "darwin"`), "os must be"},
		"relative home":           {replace(`home = "/home/agent"`, `home = "agent"`), "absolute path"},
		"address with port":       {replace("example:0", "example:8787"), "must not carry a port"},
		"two sinks":               {replace("[hosts.source]", "[hosts.other]\nos = \"linux\"\nrole = \"sink\"\nhome = \"/h\"\naddress = \"x\"\n[hosts.source]"), "both sink hosts"},
		"no role":                 {replace("[hosts.source]", "[hosts.laptop]"), "role must be"},
		"source with address":     {replace(`home = 'C:\Users\alice'`, `home = 'C:\Users\alice'`+"\naddress = \"x\""), "belong to the sink host"},
		"tailnet bind, no policy": {replace("[hosts.sink.tailnet]\nallow_tags = [\"tag:agentpantry-source\"]\n", ""), "identity selectors"},
		"bad ipv6 address":        {replace("sink.tailnet.example:0", "[not-an-ip]"), "bracketed IPv6"},
		"empty tailnet":           {replace(`allow_tags = ["tag:agentpantry-source"]`, ""), "identity selector"},
		"bad duration":            {replace(`"36h"`, `"soon"`), "positive duration"},
		"bad name":                {replace(`name = "work-github"`, `name = "Work GitHub"`), "must match"},
		"path in name":            {replace(`name = "work-github"`, `name = "../etc"`), "must match"},
		"reserved name":           {replace(`name = "work-github"`, `name = "nul"`), "reserved device name"},
		"duplicate name":          {replace(`name = "personal-mail"`, `name = "work-github"`), "defined twice"},
		"missing port":            {replace("sink_port = 7801\n", ""), "sink_port must be a port"},
		"port out of range":       {replace("sink_port = 7801", "sink_port = 70000"), "sink_port must be a port"},
		"unknown allowlist":       {replace(`allowlist = "google"`, `allowlist = "nope"`), "is not defined"},
		"bad domain":              {replace(`allow = ["github.com"]`, `allow = ["https://github.com/x"]`), "github.com"},
		"empty secret name":       {replace(`["GH_TOKEN"]`, `[""]`), "secret"},
		"verify off domain":       {replace("https://github.com/settings/profile", "https://example.com/"), "outside domain"},
		"verify without lane":     {replace("lane_cdp_port = 9401\n", ""), "need lane_cdp_port"},
		"no profiles":             {"version = 1\n[hosts.source]\nos=\"linux\"\nhome=\"/a\"\n[hosts.sink]\nos=\"linux\"\nhome=\"/b\"\naddress=\"x\"\n", "no [[profile]]"},
		"not toml":                {"version = ", ""},
		"secret-looking field":    {replace("[defaults]", "[defaults]\npsk = \"00\""), "unknown key"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Parse([]byte(tc.input))
			if err == nil {
				t.Fatal("Parse accepted it")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %q does not mention %q", err, tc.want)
			}
		})
	}
}

func TestSharedAllowlistMergesAndDenyWins(t *testing.T) {
	d := loadTestdata(t)
	var mail Profile
	for _, p := range d.Profiles {
		if p.Name == "personal-mail" {
			mail = p
		}
	}
	pol := d.Domains(mail)
	if got := strings.Join(pol.Allow, ","); got != "accounts.google.com,mail.google.com,calendar.google.com" {
		t.Errorf("allow = %s", got)
	}
	if !pol.Permit("mail.google.com") || !pol.Permit("calendar.google.com") {
		t.Error("shared and own allow entries should both permit")
	}
	if pol.Permit("ads.google.com") || pol.Permit("github.com") {
		t.Error("the shared deny entry must win, and another profile's domain must not leak in")
	}
}

func TestListNames(t *testing.T) {
	d := loadTestdata(t)
	if got := strings.Join(d.Names(false), ","); got != "work-github,personal-mail" {
		t.Errorf("enabled = %s", got)
	}
	if got := strings.Join(d.Names(true), ","); got != "work-github,personal-mail,old-jobs" {
		t.Errorf("all = %s", got)
	}
}

// FuzzParse feeds arbitrary bytes to the definition parser. Whatever it
// accepts must render deterministically, for every host, into TOML the config
// loader's decoder reads, with only the host's own path separators.
func FuzzParse(f *testing.F) {
	if seed, err := os.ReadFile(filepath.Join("testdata", "profiles.toml")); err == nil {
		f.Add(seed)
	}
	f.Add([]byte(crossDefinition))
	f.Add([]byte(nativeDefinition("/tmp/x", 9222)))
	f.Add([]byte("version = 1\n[hosts.source]\nos = \"windows\"\nhome = 'C:\\'\n[[profile]]\nname = \"a\"\nenabled = false\n"))
	f.Add([]byte("[[profile]]\nname = 1"))
	f.Fuzz(func(t *testing.T, input []byte) {
		if len(input) > 16384 {
			return
		}
		d, err := Parse(input)
		if err != nil {
			return
		}
		digest := d.Digest()
		if again, err := Parse(input); err != nil || again.Digest() != digest {
			t.Fatalf("second parse: digest changed or failed: %v", err)
		}
		_ = d.Lint()
		for name, host := range d.Hosts {
			first, err := d.render(name)
			if err != nil {
				t.Fatalf("accepted definition does not render for %s: %v", name, err)
			}
			second, _ := d.render(name)
			for i, r := range first {
				if !bytes.Equal(r.Data, second[i].Data) {
					t.Fatalf("%s/%s: render is not deterministic", name, r.File)
				}
				if r.File != filepath.Base(r.File) || strings.ContainsAny(r.File, `/\`) {
					t.Fatalf("file name %q escapes the output directory", r.File)
				}
				var c config.Config
				if _, err := toml.Decode(string(r.Data), &c); err != nil {
					t.Fatalf("%s/%s: rendered config does not decode: %v", name, r.File, err)
				}
				if err := c.Domains.Validate(); err != nil {
					t.Fatalf("%s/%s: rendered domain policy is invalid: %v", name, r.File, err)
				}
				wrong := `\`
				if host.OS == OSWindows {
					wrong = "/"
				}
				for _, p := range []string{c.KeyPath, c.SidecarPath, c.SecretsDir, c.Receipts.Path} {
					if strings.Contains(p, wrong) {
						t.Fatalf("%s/%s: path %q has the wrong separator for a %s host", name, r.File, p, host.OS)
					}
				}
			}
		}
	})
}

func TestDialHost(t *testing.T) {
	for in, want := range map[string]string{
		"sink.example":       "sink.example",
		"sink.example:0":     "sink.example",
		"[fd7a::1]":          "fd7a::1",
		"[fd7a::1]:0":        "fd7a::1",
		"100.64.0.1":         "100.64.0.1",
		"[fe80::1%eth0]":     "fe80::1%eth0",
		"[fe80::1%eth0]:0":   "fe80::1%eth0",
		"[::ffff:192.0.2.1]": "::ffff:192.0.2.1",
	} {
		if got, err := dialHost(in); err != nil || got != want {
			t.Errorf("dialHost(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"", "fd7a::1", "sink.example:8787", "[fd7a::1]:8787", "[127.0.0.1]", "a b", "[fe80::1%eth0]]", "[fe80::1%[eth0]", "[[fd7a::1]]", "[fe80::1%eth0]]:0"} {
		if got, err := dialHost(in); err == nil {
			t.Errorf("dialHost(%q) = %q, want an error", in, got)
		}
	}
}

func TestPortKeyFoldsSpellings(t *testing.T) {
	if portKey("p", "localhost", "9222") != portKey("p", "127.0.0.1", "09222") {
		t.Error("localhost:9222 and 127.0.0.1:09222 should be one endpoint")
	}
	if portKey("p", "::1", "9222") != portKey("p", "127.0.0.1", "9222") {
		t.Error("::1 and 127.0.0.1 are both loopback")
	}
	if portKey("p", "10.0.0.1", "9222") == portKey("p", "10.0.0.2", "9222") {
		t.Error("different remote hosts are different endpoints")
	}
}
