package source

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/escoffier-labs/agentpantry/internal/policy"
	"github.com/escoffier-labs/agentpantry/internal/transport"
)

func watchCalls(v *countingVault) int {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.calls
}

func waitForCalls(t *testing.T, v *countingVault, want int, what string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for watchCalls(v) < want {
		if time.Now().After(deadline) {
			t.Fatalf("%s: got %d sync(s), want at least %d", what, watchCalls(v), want)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func startWatch(t *testing.T, v *countingVault, paths []string) {
	t.Helper()
	sealer, err := transport.NewSealer(make([]byte, 32), make([]byte, 16))
	if err != nil {
		t.Fatal(err)
	}
	syncer := &Syncer{
		Vaults: []CookieReader{v},
		Policy: policy.Domain{Allow: []string{"github.com"}},
		Sealer: sealer,
		Out:    &bytes.Buffer{},
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- syncer.Watch(ctx, paths, 20*time.Millisecond, 0) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil && err != context.Canceled {
			t.Errorf("Watch returned %v", err)
		}
	})
}

// A store reached through a symlink is written in the target's directory, so
// the watch has to cover that directory as well as the link's.
func TestWatchFollowsSymlinkedStore(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating symlinks needs extra privilege on Windows")
	}
	realDir, linkDir := t.TempDir(), t.TempDir()
	target := filepath.Join(realDir, "Cookies")
	if err := os.WriteFile(target, []byte("init"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(linkDir, "Cookies")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	v := &countingVault{}
	startWatch(t, v, []string{link})
	waitForCalls(t, v, 1, "initial sync")
	if err := os.WriteFile(target, []byte("changed"), 0o600); err != nil {
		t.Fatal(err)
	}
	waitForCalls(t, v, 2, "write through the symlink target")
}

// One configured store whose directory does not exist yet must not stop the
// initial sync or the watches on the stores that do exist.
func TestWatchSkipsMissingDirectory(t *testing.T) {
	dir := t.TempDir()
	present := filepath.Join(dir, "Cookies")
	if err := os.WriteFile(present, []byte("init"), 0o600); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(dir, "no-such-profile", "Cookies")
	v := &countingVault{}
	startWatch(t, v, []string{missing, present})
	waitForCalls(t, v, 1, "initial sync")
	if err := os.WriteFile(present, []byte("changed"), 0o600); err != nil {
		t.Fatal(err)
	}
	waitForCalls(t, v, 2, "event on the store that exists")
}
