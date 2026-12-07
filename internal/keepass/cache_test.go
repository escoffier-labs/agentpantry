package keepass

import (
	"context"
	"testing"
)

func TestReadSecretsCachesEmptyResult(t *testing.T) {
	vault, key := writeTestVault(t, t.TempDir(), "", []testEntry{{"UNTAGGED", "v", ""}})
	r := &Reader{Path: vault, Keyfile: key, Tag: "agentpantry"}
	for range 2 {
		got, err := r.ReadSecrets(context.Background())
		if err != nil || len(got) != 0 {
			t.Fatalf("empty read: %v %v", got, err)
		}
	}
	if r.decodes != 1 {
		t.Fatalf("empty result should be cached, got %d decodes", r.decodes)
	}
}
