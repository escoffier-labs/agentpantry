//go:build !windows

package privfile

import "os"

func syncParentDir(path string) {
	dir, err := os.Open(path) // #nosec G304 -- path is the destination's parent directory and only used for best-effort fsync.
	if err != nil {
		return
	}
	defer dir.Close()
	_ = dir.Sync()
}
