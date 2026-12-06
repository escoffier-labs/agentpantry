package config

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/escoffier-labs/agentpantry/internal/policy"
)

func TestSaveLoadRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.toml")
	in := Default("source")
	in.Peer = "198.51.100.5:8787"
	in.Domains.Allow = []string{"github.com"}
	if err := Save(path, in); err != nil {
		t.Fatal(err)
	}
	out, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if out.Role != "source" || out.Peer != "198.51.100.5:8787" {
		t.Fatalf("round trip mismatch: %+v", out)
	}
	if len(out.Domains.Allow) != 1 || out.Domains.Allow[0] != "github.com" {
		t.Fatalf("domains lost: %+v", out.Domains)
	}
}

func TestPeerNoneRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.toml")
	in := Default("source")
	in.Peer = "none"
	if err := Save(path, in); err != nil {
		t.Fatal(err)
	}
	out, unknown, err := LoadChecked(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(unknown) != 0 {
		t.Fatalf("peer sentinel must be a known config value, got unknown %v", unknown)
	}
	if out.Peer != "none" {
		t.Fatalf("peer sentinel lost: %q", out.Peer)
	}
}

func TestSaveTightensExistingPerms(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(path, []byte("role = \"source\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := Save(path, Default("source")); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("config file must be tightened to 0600, got %v", info.Mode().Perm())
		}
	}
}

func TestDefaultSinkBindsLoopback(t *testing.T) {
	c := Default("sink")
	if c.Peer != "127.0.0.1:8787" {
		t.Fatalf("sink default must bind loopback, got %q", c.Peer)
	}
	if len(c.Surfaces) != 1 || c.Surfaces[0] != "sidecar" {
		t.Fatalf("default surface must be sidecar, got %v", c.Surfaces)
	}
}

func TestSecretsDirRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.toml")
	in := Default("source")
	in.SecretsDir = "/home/u/.config/agentpantry/secrets"
	if err := Save(path, in); err != nil {
		t.Fatal(err)
	}
	out, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if out.SecretsDir != in.SecretsDir {
		t.Fatalf("secrets dir lost: %q", out.SecretsDir)
	}
}

func TestAdaptersRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.toml")
	in := Default("sink")
	in.Adapters = []AdapterRef{
		{Type: "netscape", Path: "/tmp/cookies.txt"},
		{Type: "gh", Path: "/tmp/hosts.yml", Secret: "gh_token", Host: "github.com", User: "octocat"},
		{Type: "openclaw", Path: "/tmp/auth.json", Profiles: map[string]string{"anthropic_secret": "anthropic:default"}},
		{Type: "hermes", Path: "/tmp/.hermes/agentpantry"},
	}
	if err := Save(path, in); err != nil {
		t.Fatal(err)
	}
	out, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Adapters) != 4 {
		t.Fatalf("want 4 adapters, got %d", len(out.Adapters))
	}
	if out.Adapters[1].Secret != "gh_token" || out.Adapters[2].Profiles["anthropic_secret"] != "anthropic:default" || out.Adapters[3].Path != "/tmp/.hermes/agentpantry" {
		t.Fatalf("adapter fields lost: %+v", out.Adapters)
	}
}

func TestBrowserURLRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.toml")
	in := Default("source")
	in.Browsers = []BrowserRef{{Kind: "cdp", Profile: "chrome", URL: "http://127.0.0.1:9222"}}
	if err := Save(path, in); err != nil {
		t.Fatal(err)
	}
	out, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Browsers) != 1 || out.Browsers[0].URL != "http://127.0.0.1:9222" {
		t.Fatalf("URL field lost: %+v", out.Browsers)
	}
}

func TestSecretNamesRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.toml")
	in := Default("source")
	in.SecretNames = policy.Names{Allow: []string{"gh_token"}, Deny: []string{"aws"}}
	if err := Save(path, in); err != nil {
		t.Fatal(err)
	}
	out, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(out.SecretNames.Allow) != 1 || len(out.SecretNames.Deny) != 1 || out.SecretNames.Deny[0] != "aws" {
		t.Fatalf("secret_names lost: %+v", out.SecretNames)
	}
}

func TestResyncSecondsRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.toml")
	in := Default("source")
	in.ResyncSeconds = 90
	if err := Save(path, in); err != nil {
		t.Fatal(err)
	}
	out, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if out.ResyncSeconds != 90 {
		t.Fatalf("resync_seconds lost: %d", out.ResyncSeconds)
	}
}

func TestWarnExpiryDaysRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.toml")
	in := Default("source")
	in.WarnExpiryDays = 14
	if err := Save(path, in); err != nil {
		t.Fatal(err)
	}
	out, _, err := LoadChecked(path)
	if err != nil {
		t.Fatal(err)
	}
	if out.WarnExpiryDays != 14 {
		t.Fatalf("warn_expiry_days lost: %d", out.WarnExpiryDays)
	}
}

func TestSidecarPathRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.toml")
	in := Default("sink")
	in.SidecarPath = "/home/agent/.local/share/agentpantry/sidecar.db"
	if err := Save(path, in); err != nil {
		t.Fatal(err)
	}
	out, unknown, err := LoadChecked(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(unknown) != 0 {
		t.Fatalf("sidecar_path must be a known key, got unknown %v", unknown)
	}
	if out.SidecarPath != in.SidecarPath {
		t.Fatalf("sidecar_path lost: %q", out.SidecarPath)
	}
}

func TestReceiptsSectionRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.toml")
	body := `role = "sink"
peer = "127.0.0.1:8787"

[receipts]
enabled = true
path = "receipts.jsonl"
identity = "kitchen-sink"
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	out, unknown, err := LoadChecked(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(unknown) != 0 {
		t.Fatalf("receipts keys must be known, got %v", unknown)
	}
	if !out.Receipts.Enabled || out.Receipts.Path != "receipts.jsonl" || out.Receipts.Identity != "kitchen-sink" {
		t.Fatalf("receipts section lost: %+v", out.Receipts)
	}
}

func TestLoadCheckedReportsUnknownKeys(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.toml")
	body := `role = "source"
peer = "127.0.0.1:8787"
alow_typo = ["github.com"]

[domains]
allow = ["github.com"]
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	_, unknown, err := LoadChecked(path)
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]bool{}
	for _, k := range unknown {
		found[k] = true
	}
	if len(unknown) != 1 || !found["alow_typo"] {
		t.Fatalf("only non-policy unknown keys may be reported for review, got %v", unknown)
	}
}

func TestLoadCheckedRejectsUnknownPolicyKeysAndSectionCase(t *testing.T) {
	for _, body := range []string{
		"[domains]\nallow = []\ndenny = [\"bank.com\"]\n",
		"[secret_names]\nallow = []\ndenny = [\"aws\"]\n",
		"[Domains]\nallow = []\n",
		"[SECRET_NAMES]\nallow = []\n",
	} {
		path := filepath.Join(t.TempDir(), "config.toml")
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := LoadChecked(path); err == nil {
			t.Errorf("LoadChecked(%q) must reject policy typo", body)
		}
	}
}

func TestLoadCheckedValidatesPolicyEntries(t *testing.T) {
	for _, body := range []string{
		"[domains]\ndeny = [\"GitHub.com\"]\n",
		"[secret_names]\ndeny = [\"\"]\n",
	} {
		path := filepath.Join(t.TempDir(), "config.toml")
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := LoadChecked(path); err == nil {
			t.Errorf("LoadChecked(%q) must reject malformed policy entry", body)
		}
	}
}

func TestLoadCheckedExamples(t *testing.T) {
	paths, err := filepath.Glob(filepath.Join("..", "..", "examples", "*.toml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range paths {
		t.Run(filepath.Base(path), func(t *testing.T) {
			if _, unknown, err := LoadChecked(path); err != nil || len(unknown) != 0 {
				t.Fatalf("LoadChecked() error = %v, unknown = %v", err, unknown)
			}
		})
	}
}

func TestLoadCheckedCleanConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.toml")
	if err := Save(path, Default("sink")); err != nil {
		t.Fatal(err)
	}
	_, unknown, err := LoadChecked(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(unknown) != 0 {
		t.Fatalf("clean config must report no unknown keys, got %v", unknown)
	}
}

func TestWriteTemplateParsesToDefaults(t *testing.T) {
	for _, role := range []string{"source", "sink"} {
		path := filepath.Join(t.TempDir(), "config.toml")
		if err := WriteTemplate(path, role); err != nil {
			t.Fatal(err)
		}
		got, unknown, err := LoadChecked(path)
		if err != nil {
			t.Fatalf("%s template must be valid TOML: %v", role, err)
		}
		if len(unknown) != 0 {
			t.Fatalf("%s template has unknown keys: %v", role, unknown)
		}
		want := Default(role)
		if got.Role != want.Role || got.Peer != want.Peer || got.KeyPath != want.KeyPath {
			t.Fatalf("%s template mismatch: got %+v want %+v", role, got, want)
		}
		body, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(body, []byte("#")) {
			t.Fatalf("%s template must carry guidance comments", role)
		}
	}
	srcPath := filepath.Join(t.TempDir(), "config.toml")
	if err := WriteTemplate(srcPath, "source"); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(srcPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(body, []byte("[[browsers]]")) || !bytes.Contains(body, []byte("allow")) {
		t.Fatal("source template must show a [[browsers]] skeleton and the domain allow list")
	}
}

func TestLoadCheckedInvalidTOML(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(path, []byte("role = \"source\"\npeer = [unclosed"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, unknown, err := LoadChecked(path)
	if err == nil {
		t.Fatal("invalid TOML must return an error")
	}
	if len(unknown) != 0 {
		t.Fatalf("invalid TOML must not report unknown keys, got %v", unknown)
	}
}

func TestWriteTemplateInvalidRole(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.toml")
	if err := WriteTemplate(path, "gateway"); err == nil {
		t.Fatal("invalid role must return an error")
	}
	if _, statErr := os.Stat(path); !os.IsNotExist(statErr) {
		t.Fatal("invalid role must not write a config file")
	}
}

func TestSaveRefusesSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("orig"), 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "config.toml")
	if err := os.Symlink(target, path); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if err := Save(path, Config{Role: "sink"}); err == nil {
		t.Fatal("must refuse to write config through a symlink")
	}
	body, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != "orig" {
		t.Fatalf("symlink target was overwritten: %q", body)
	}
}

func TestKeepassRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.toml")
	in := Default("source")
	in.KeepassPath = "/home/u/vault.kdbx"
	in.KeepassKeyfile = "/home/u/.config/agentpantry/vault.key"
	in.KeepassPassFile = "/home/u/.config/agentpantry/vault.pass"
	in.KeepassTag = "prod"
	if err := Save(path, in); err != nil {
		t.Fatal(err)
	}
	out, unknown, err := LoadChecked(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(unknown) != 0 {
		t.Fatalf("keepass_* must be known keys, got unknown %v", unknown)
	}
	if out.KeepassPath != in.KeepassPath || out.KeepassKeyfile != in.KeepassKeyfile ||
		out.KeepassPassFile != in.KeepassPassFile || out.KeepassTag != in.KeepassTag {
		t.Fatalf("keepass fields lost: %+v", out)
	}
}

func TestKeepassTagOrDefault(t *testing.T) {
	var c Config
	if got := c.KeepassTagOrDefault(); got != "agentpantry" {
		t.Fatalf("empty tag must default to agentpantry, got %q", got)
	}
	c.KeepassTag = "prod"
	if got := c.KeepassTagOrDefault(); got != "prod" {
		t.Fatalf("explicit tag must win, got %q", got)
	}
}

// A policy that is misspelled anywhere, not just inside the exact section, must
// fail the load: each of these used to load with a warning and an empty deny.
func TestLoadCheckedRejectsMisspelledOrMisplacedPolicy(t *testing.T) {
	for name, body := range map[string]string{
		"section missing s":      "[domain]\ndeny = [\"bank.com\"]\n",
		"section transposed":     "[domians]\ndeny = [\"bank.com\"]\n",
		"section extra char":     "[domains2]\ndenny = [\"bank.com\"]\n",
		"hyphenated section":     "[secret-names]\ndeny = [\"aws\"]\n",
		"singular section":       "[secret_name]\ndeny = [\"aws\"]\n",
		"joined section":         "[secretnames]\ndeny = [\"aws\"]\n",
		"plural section":         "[secrets_names]\ndeny = [\"aws\"]\n",
		"top-level deny":         "deny = [\"bank.com\"]\n\n[domains]\nallow = [\"com\"]\n",
		"top-level allow":        "ALLOW = [\"bank.com\"]\n",
		"dotted misspelled":      "domain.deny = [\"bank.com\"]\n\n[domains]\nallow = [\"com\"]\n",
		"quoted dotted key":      "\"domains.deny\" = [\"bank.com\"]\n",
		"deny in unknown table":  "[policy]\ndeny = [\"bank.com\"]\n",
		"case variant deny":      "[domains]\nallow = [\"github.com\"]\nDENY = [\"evil.com\"]\n",
		"duplicate deny by case": "[domains]\nallow = [\"github.com\"]\ndeny = [\"bank.com\"]\nDENY = [\"evil.com\"]\n",
		"case variant allow":     "[secret_names]\nAllow = [\"aws\"]\n",
		"deny_domains":           "deny_domains = [\"bank.com\"]\n\n[domains]\nallow = [\"com\"]\n",
		"domains_deny":           "domains_deny = [\"bank.com\"]\n",
		"blocked_domains":        "blocked_domains = [\"bank.com\"]\n",
		"deny list in table":     "[policy]\ndeny_domains = [\"bank.com\"]\n",
		"block in table":         "[cookies]\nblock = [\"bank.com\"]\n",
		"hyphenated allow list":  "secret-allow-list = [\"aws\"]\n",
		"quoted tailnet deny":    "\"tailnet.deny\" = [\"bank.com\"]\n",
		"deny before section":    "deny.domains = [\"bank.com\"]\n",
		"deny in the middle":     "foo.deny.bar = [\"bank.com\"]\n",
		"deny under a table":     "[foo]\ndeny.bar = [\"bank.com\"]\n",
		"suffix deny":            "secret_names_deny = [\"aws\"]\n",
		"denylist":               "denylist = [\"bank.com\"]\n\n[domains]\nallow = [\"com\"]\n",
		"trailing underscore":    "deny_ = [\"bank.com\"]\n",
		"quoted onepassword key": "\"onepassword.deny\" = [\"aws\"]\n",
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.toml")
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, _, err := LoadChecked(path); err == nil {
				t.Fatalf("LoadChecked(%q) must fail, not warn", body)
			}
		})
	}
}

// Unknown keys that have nothing to do with policy stay warnings.
func TestLoadCheckedStillWarnsOnUnrelatedUnknownKeys(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.toml")
	body := "secret_dir = \"/tmp/x\"\nresync = 5\n\n[extras]\ncolor = \"blue\"\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	_, unknown, err := LoadChecked(path)
	if err != nil {
		t.Fatalf("unrelated unknown keys must not fail the load: %v", err)
	}
	if len(unknown) == 0 {
		t.Fatal("unrelated unknown keys must still be reported")
	}
}
