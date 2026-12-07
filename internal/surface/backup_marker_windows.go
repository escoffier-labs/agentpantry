package surface

import (
	"os"
	"syscall"
)

func statBackupMarker(path string) (os.FileInfo, error) {
	// Lstat loads file identity lazily on Windows. Capture it from a handle
	// so comparison with the read handle can detect a replacement.
	f, err := openBackupMarker(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return f.Stat()
}

func openBackupMarker(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.FILE_FLAG_OPEN_REPARSE_POINT, 0) // #nosec G304 -- fixed marker suffix beside the configured store.
}

func regularBackupMarker(info os.FileInfo) bool {
	attrs, ok := info.Sys().(*syscall.Win32FileAttributeData)
	return ok && attrs.FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT == 0 && info.Mode().IsRegular()
}
