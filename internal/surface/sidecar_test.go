package surface

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/escoffier-labs/agentpantry/internal/cookie"
	_ "modernc.org/sqlite"
)

func countRows(t *testing.T, path string) int {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM cookies`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestSidecarWriterWaitsForReader(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sidecar.db")
	writer, err := NewSidecar(path)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	if err := writer.Apply(cookie.Diff{Upserts: []cookie.Cookie{{Host: "a.com", Name: "x", Path: "/", Value: "old"}}}); err != nil {
		t.Fatal(err)
	}
	reader, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	tx, err := reader.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	var value string
	if err := tx.QueryRow(`SELECT value FROM cookies WHERE host='a.com'`).Scan(&value); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		done <- writer.Apply(cookie.Diff{Upserts: []cookie.Cookie{{Host: "b.com", Name: "y", Path: "/", Value: "new"}}})
	}()
	select {
	case err := <-done:
		t.Fatalf("writer unexpectedly completed while reader held transaction: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("writer commit while reader held transaction: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("writer did not complete after reader released transaction")
	}
}

func BenchmarkSidecarApply(b *testing.B) {
	path := filepath.Join(b.TempDir(), "sidecar.db")
	s, err := NewSidecar(path)
	if err != nil {
		b.Fatal(err)
	}
	defer s.Close()
	upserts := make([]cookie.Cookie, 5000)
	for j := range upserts {
		upserts[j] = cookie.Cookie{Host: "example.com", Name: fmt.Sprintf("cookie-%d", j), Path: "/", Value: "value"}
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := s.Apply(cookie.Diff{Upserts: upserts}); err != nil {
			b.Fatal(err)
		}
	}
}

func TestSidecarApplyUpsertThenDelete(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sidecar.db")
	s, err := NewSidecar(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	c := cookie.Cookie{Host: "a.com", Name: "x", Path: "/", Value: "1", IsSecure: true}
	if err := s.Apply(cookie.Diff{Upserts: []cookie.Cookie{c}}); err != nil {
		t.Fatal(err)
	}
	if n := countRows(t, path); n != 1 {
		t.Fatalf("after upsert want 1 row, got %d", n)
	}

	// Re-upsert same key with new value must not duplicate.
	c.Value = "2"
	if err := s.Apply(cookie.Diff{Upserts: []cookie.Cookie{c}}); err != nil {
		t.Fatal(err)
	}
	if n := countRows(t, path); n != 1 {
		t.Fatalf("after re-upsert want 1 row, got %d", n)
	}

	if err := s.Apply(cookie.Diff{Deletes: []string{cookie.Key(c)}}); err != nil {
		t.Fatal(err)
	}
	if n := countRows(t, path); n != 0 {
		t.Fatalf("after delete want 0 rows, got %d", n)
	}
}

func TestOpenSidecarReadOnly(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sidecar.db")

	// Missing store: a not-exist error the caller can detect.
	if _, err := OpenSidecarReadOnly(path); !os.IsNotExist(err) {
		t.Fatalf("missing store want IsNotExist, got %v", err)
	}

	// Seed a real store, then read it back read-only.
	w, err := NewSidecar(path)
	if err != nil {
		t.Fatal(err)
	}
	c := cookie.Cookie{Host: "a.com", Name: "x", Path: "/", Value: "1", ExpiresUTC: 0}
	if err := w.Apply(cookie.Diff{Upserts: []cookie.Cookie{c}}); err != nil {
		t.Fatal(err)
	}
	w.Close()

	r, err := OpenSidecarReadOnly(path)
	if err != nil {
		t.Fatalf("open read-only: %v", err)
	}
	defer r.Close()
	got, err := r.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Host != "a.com" || got[0].Name != "x" {
		t.Fatalf("List returned %+v, want one a.com/x cookie", got)
	}

	// A regular SQLite file without a cookies table is not a sidecar store, and
	// opening it must not create the schema (read-only).
	other := filepath.Join(dir, "other.db")
	if err := os.WriteFile(other, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenSidecarReadOnly(other); err == nil {
		t.Fatal("want error opening a non-sidecar file")
	}
	if info, _ := os.Stat(other); info.Size() != 0 {
		t.Fatalf("read-only open mutated a non-store file: size %d", info.Size())
	}
}

// TestOpenSidecarReadOnlyRejectsWrites pins issue #68: a plain path+"?mode=ro"
// DSN is writable under modernc.org/sqlite; the read-only opener must use a
// file: URI so SQLite returns SQLITE_READONLY (8) and the store stays unchanged.
func TestOpenSidecarReadOnlyRejectsWrites(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sidecar.db")
	w, err := NewSidecar(path)
	if err != nil {
		t.Fatal(err)
	}
	seed := cookie.Cookie{Host: "a.com", Name: "x", Path: "/", Value: "1"}
	if err := w.Apply(cookie.Diff{Upserts: []cookie.Cookie{seed}}); err != nil {
		t.Fatal(err)
	}
	w.Close()

	r, err := OpenSidecarReadOnly(path)
	if err != nil {
		t.Fatalf("open read-only: %v", err)
	}
	defer r.Close()

	write := cookie.Cookie{Host: "evil.com", Name: "y", Path: "/", Value: "2"}
	err = r.Apply(cookie.Diff{Upserts: []cookie.Cookie{write}})
	if err == nil {
		t.Fatal("Apply through OpenSidecarReadOnly succeeded; want SQLITE_READONLY")
	}
	if !strings.Contains(err.Error(), "readonly") && !strings.Contains(err.Error(), "(8)") {
		t.Fatalf("want SQLITE_READONLY (8) in error, got %v", err)
	}
	if n := countRows(t, path); n != 1 {
		t.Fatalf("store changed after rejected write: count=%d want 1", n)
	}
}

func TestOpenSidecarReadOnlyRefusesSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "elsewhere.db")
	s, err := NewSidecar(target) // a real store behind the link
	if err != nil {
		t.Fatal(err)
	}
	s.Close() // release the handle so Windows can clean up the temp dir
	link := filepath.Join(dir, "link.db")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if _, err := OpenSidecarReadOnly(link); err == nil {
		t.Fatal("must refuse to open a sidecar through a symlink")
	}
}

func TestNewSidecarRefusesSymlinkPath(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "elsewhere.db")
	if err := os.WriteFile(target, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "sidecar.db")
	if err := os.Symlink(target, path); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if _, err := NewSidecar(path); err == nil {
		t.Fatal("must refuse to open the sidecar DB through a symlink")
	}
}
