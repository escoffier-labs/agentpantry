package source

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestWatchTracksReplacedFilesAndDatabaseSidecars(t *testing.T) {
	for _, name := range []string{"existing", "missing"} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			watched := filepath.Join(dir, "Cookies")
			write := func(path string) {
				t.Helper()
				if err := os.WriteFile(path, []byte("fixture"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if name == "existing" {
				write(watched)
			}
			ctx, cancel := context.WithCancel(context.Background())
			syncs := make(chan struct{}, 16)
			s := Syncer{AfterSync: func(bool, int, int, int) { syncs <- struct{}{} }}
			done := make(chan error, 1)
			go func() {
				done <- s.Watch(ctx, []string{watched, filepath.Join(dir, "Other.db")}, 15*time.Millisecond, 0)
			}()
			t.Cleanup(func() {
				cancel()
				if err, ok := <-done; ok && !errors.Is(err, context.Canceled) {
					t.Errorf("Watch returned %v", err)
				}
			})
			wait := func(event string) {
				t.Helper()
				select {
				case <-syncs:
				case err := <-done:
					close(done)
					t.Fatalf("%s: Watch returned %v", event, err)
				case <-time.After(2 * time.Second):
					t.Fatalf("%s: no sync", event)
				}
			}
			wait("initial")
			write(filepath.Join(dir, "unrelated"))
			select {
			case <-syncs:
				t.Fatal("an unrelated sibling triggered a sync")
			case <-time.After(80 * time.Millisecond):
			}
			for range 2 {
				temp := filepath.Join(dir, "temp")
				write(temp)
				if err := os.Rename(temp, watched); err != nil {
					t.Fatal(err)
				}
				wait("rename-replace")
			}
			for _, suffix := range []string{"-wal", "-journal"} {
				write(watched + suffix)
				wait(suffix)
			}
		})
	}
}
