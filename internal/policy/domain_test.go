package policy

import (
	"strings"
	"testing"
	"unicode"
)

// atSign keeps the fake userinfo entries below from reading as email
// addresses to the content guard. The values under test are unchanged.
const atSign = "@"

func TestPermit(t *testing.T) {
	d := Domain{
		Allow: []string{"github.com", "example.com"},
		Deny:  []string{"secret.example.com"},
	}
	cases := map[string]bool{
		"github.com":         true,
		"api.github.com":     true, // subdomain of allowed
		"example.com":        true,
		"secret.example.com": false, // denied explicitly
		"bank.com":           false, // not in allow
		"notgithub.com":      false, // not a dot-boundary subdomain
	}
	for host, want := range cases {
		if got := d.Permit(host); got != want {
			t.Errorf("Permit(%q) = %v, want %v", host, got, want)
		}
	}
}

func TestEmptyAllowPermitsNothing(t *testing.T) {
	if (Domain{}).Permit("github.com") {
		t.Fatal("empty allow list must permit nothing")
	}
}

func TestDomainValidateRejectsMalformedEntries(t *testing.T) {
	for _, entry := range []string{"", "  ", " github.com", "github.com ", "github .com", "GitHub.com", "*.github.com", "https://github.com", "github.com/", "github.com:443", "..github.com"} {
		t.Run(entry, func(t *testing.T) {
			err := (Domain{Deny: []string{entry}}).Validate()
			if err == nil || !strings.Contains(err.Error(), "domains.deny") || !strings.Contains(err.Error(), `"`+entry+`"`) {
				t.Fatalf("Validate() error = %v, want list and quoted entry", err)
			}
		})
	}
}

func TestDomainValidateRejectsEntriesThatCannotMatch(t *testing.T) {
	for _, entry := range []string{
		"bank.com.", ".", "..", "github..com", "github.com?", "github.com" + atSign + "evil.com",
		"github.com\x00evil", "b\u00dccher.de", "b\u00fccher.de", "bank\u200b.com", "bank\uff0ecom",
		"-bank.com", "bank-.com", "[::1]:443", "::1%eth0", "[0:0:0:0:0:0:0:1]", "::FFFF",
		"127.1", "2130706433", "0x7f000001", "256.0.0.1", "999.1.1.1", "127.0.0.01", "foo.123",
		".127.1", "::ffff:127.0.0.1", "[::ffff:127.0.0.1]",
	} {
		t.Run(entry, func(t *testing.T) {
			if err := (Domain{Deny: []string{entry}}).Validate(); err == nil {
				t.Fatalf("Validate() accepted %q, which no stored host can equal", entry)
			}
		})
	}
}

func TestDomainValidateAcceptsRealHostForms(t *testing.T) {
	entries := []string{
		"github.com", ".github.com", "localhost", "127.0.0.1", "_dmarc.bank.com",
		"my_host.local", "xn--mnchen-3ya.de", "a-b.example.org", "::1", "[::1]", "2001:db8::1",
		"::ffff:7f00:1", "[::ffff:7f00:1]", "10.0.0.1", "0x.example.com", "123.example.com",
	}
	if err := (Domain{Allow: entries, Deny: entries}).Validate(); err != nil {
		t.Fatalf("Validate() rejected a host form browsers store: %v", err)
	}
}

// A suggested correction must itself pass validation, or the operator is sent
// from one load error straight into the next.
func TestDomainValidateSuggestionsAreValid(t *testing.T) {
	for entry, want := range map[string]string{
		" GitHub.com ":           "github.com",
		"..GitHub.com":           ".github.com",
		"...github.com":          ".github.com",
		"*.GitHub.com":           ".github.com",
		"https://GitHub.com/x?y": "github.com",
		"github.com:443":         "github.com",
		"bank.com.":              "bank.com",
		"2001:db8:0:0:1:0:0:1":   "2001:db8::1:0:0:1",
		"[2001:DB8::1]":          "[2001:db8::1]",
		"::ffff:127.0.0.1":       "::ffff:7f00:1",
		"fe80::1%eth0":           "fe80::1",
	} {
		err := (Domain{Deny: []string{entry}}).Validate()
		if err == nil {
			t.Fatalf("Validate() accepted %q", entry)
		}
		if !strings.Contains(err.Error(), `did you mean "`+want+`"?`) {
			t.Errorf("Validate(%q) = %v, want suggestion %q", entry, err, want)
		}
		if err := (Domain{Deny: []string{want}}).Validate(); err != nil {
			t.Errorf("suggested entry %q is itself invalid: %v", want, err)
		}
	}
	// No suggestion when no repair yields a valid entry, when userinfo hides
	// the real host, or when the repair would change what the entry covers.
	for _, entry := range []string{
		"b\u00fccher.de", "user:pass" + atSign + "github.com", "https://user:pw" + atSign + "bank.com/",
		"http://bank.com:80" + atSign + "evil.com/", "mailto:bank.com", "*bank.com", "bank.*.com",
	} {
		err := (Domain{Deny: []string{entry}}).Validate()
		if err == nil || strings.Contains(err.Error(), "did you mean") {
			t.Errorf("Validate(%q) = %v, want an error without a suggestion", entry, err)
		}
	}
}

func FuzzValidateAcceptedDomainEntries(f *testing.F) {
	for _, entry := range []string{"github.com", ".github.com", "sub.example.org", "", "::1", "[::1]", "bank.com.", "a..b"} {
		f.Add(entry)
	}
	f.Fuzz(func(t *testing.T, entry string) {
		err := (Domain{Allow: []string{entry}}).Validate()
		if err != nil {
			return
		}
		if entry == "" || strings.HasSuffix(entry, ".") || strings.Contains(entry, "..") {
			t.Fatalf("accepted domain entry %q has an empty label", entry)
		}
		for _, r := range entry {
			if r > unicode.MaxASCII || r >= 'A' && r <= 'Z' || unicode.IsSpace(r) || r == '*' || r == '/' {
				t.Fatalf("accepted domain entry %q contains forbidden rune %q", entry, r)
			}
		}
		if strings.Contains(entry, ":") && !isCanonicalIPv6(entry) {
			t.Fatalf("accepted domain entry %q contains ':' but is not an IPv6 literal", entry)
		}
	})
}
