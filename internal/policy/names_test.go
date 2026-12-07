package policy

import (
	"strings"
	"testing"
)

func TestNamesPermit(t *testing.T) {
	d := Names{Deny: []string{"bad"}}
	if !d.Permit("anything") {
		t.Fatal("empty allow must permit all")
	}
	if d.Permit("bad") {
		t.Fatal("deny must block")
	}
	a := Names{Allow: []string{"gh_token"}, Deny: []string{"gh_token"}}
	if a.Permit("gh_token") {
		t.Fatal("deny overrides allow")
	}
	w := Names{Allow: []string{"gh_token"}}
	if !w.Permit("gh_token") || w.Permit("other") {
		t.Fatal("non-empty allow is a whitelist")
	}
}

func TestNamesValidateRejectsOnlyEmptyEntries(t *testing.T) {
	for _, policy := range []Names{{Allow: []string{""}}, {Deny: []string{""}}} {
		err := policy.Validate()
		if err == nil || !strings.Contains(err.Error(), "secret_names.") || !strings.Contains(err.Error(), `""`) {
			t.Fatalf("Validate() error = %v, want list and quoted entry", err)
		}
	}
	if err := (Names{Allow: []string{" GitHub:Token/* ", "  "}, Deny: []string{"Case-Sensitive"}}).Validate(); err != nil {
		t.Fatalf("exact secret names should accept punctuation, case, and whitespace: %v", err)
	}
}
