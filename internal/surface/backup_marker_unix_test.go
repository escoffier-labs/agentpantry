//go:build !windows

package surface

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestPruneCookieBackupsPreservesSnapshotsWithSymlinkMarker(t *testing.T) {
	path, backups := backupPruningFixture(t)
	target := path + ".record"
	writeBackupFixture(t, target, filepath.Base(backups[0])+"\n")
	if err := os.Symlink(target, path+firstBackupMarker); err != nil {
		t.Fatal(err)
	}
	pruneCookieBackups(path, backups[len(backups)-1])
	assertBackupFixturesRemain(t, backups)
}

func TestReadFirstBackupMarkerRejectsSpecialFileReplacement(t *testing.T) {
	for _, kind := range []string{"fifo", "symlink"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			marker := filepath.Join(dir, "marker")
			writeBackupFixture(t, marker, "Cookies.bak.20261201T100000Z\n")
			info, err := os.Lstat(marker)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(marker, filepath.Join(dir, "old-marker")); err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "fifo":
				if err := unix.Mkfifo(marker, 0o600); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				if err := os.Symlink(filepath.Join(dir, "old-marker"), marker); err != nil {
					t.Fatal(err)
				}
			}
			if name := readFirstBackupMarker(marker, info); name != "" {
				t.Fatalf("accepted replacement marker: %q", name)
			}
		})
	}
}
