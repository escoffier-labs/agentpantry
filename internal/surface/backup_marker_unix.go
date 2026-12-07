//go:build !windows

package surface

import (
	"os"

	"golang.org/x/sys/unix"
)

func statBackupMarker(path string) (os.FileInfo, error) {
	return os.Lstat(path)
}

func openBackupMarker(path string) (*os.File, error) {
	// A FIFO substituted after Lstat must not block before f.Stat.
	return os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0) // #nosec G304 -- fixed marker suffix beside the configured store.
}

func regularBackupMarker(info os.FileInfo) bool {
	return info.Mode().IsRegular()
}
