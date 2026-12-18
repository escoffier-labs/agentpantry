package keyfile

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/escoffier-labs/agentpantry/internal/privfile"
)

const keyLen = 32

// Generate writes a new random 32-byte key as hex to path with 0600.
func Generate(path string) error {
	_, err := GenerateWithBackup(path, false)
	return err
}

// GenerateWithBackup writes a new random 32-byte key as hex to path with 0600.
// When backup is true and path already exists, it first copies the existing key
// beside the original as path.bak.<UTC timestamp>, also mode 0600.
func GenerateWithBackup(path string, backup bool) (string, error) {
	key := make([]byte, keyLen)
	if _, err := rand.Read(key); err != nil {
		return "", err
	}
	return WriteWithBackup(path, key, backup)
}

// GenerateNew writes a new random 32-byte key as hex to path with 0600 only
// when nothing exists there. It reports false and leaves path untouched when
// anything, including a symlink, is already present: the exclusive create is
// the check, so two callers cannot both win and an existing key is never
// replaced.
func GenerateNew(path string) (bool, error) {
	key := make([]byte, keyLen)
	if _, err := rand.Read(key); err != nil {
		return false, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return false, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- key path is intentionally operator-selected.
	if errors.Is(err, os.ErrExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	_, err = f.Write([]byte(hex.EncodeToString(key)))
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		// Only the file this call created is removed.
		_ = os.Remove(path)
		return false, err
	}
	return true, nil
}

// WriteWithBackup writes a caller-supplied 32-byte key as hex to path with 0600,
// using the same atomic symlink-refusing path as Generate. Pairing uses this to
// persist a SPAKE2-derived PSK without inventing a second write primitive.
// When backup is true and path already exists, it first copies the existing key
// beside the original as path.bak.<UTC timestamp>, also mode 0600.
func WriteWithBackup(path string, key []byte, backup bool) (string, error) {
	if len(key) != keyLen {
		return "", fmt.Errorf("key must be %d bytes, got %d", keyLen, len(key))
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", err
	}
	// Refuse a symlinked key path up front, before backupExisting can copy the
	// symlink's target into a backup file.
	if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("refusing symlinked key path %s", path)
	} else if err != nil && !os.IsNotExist(err) {
		return "", err
	}
	backupPath := ""
	if backup {
		var err error
		backupPath, err = backupExisting(path, time.Now().UTC())
		if err != nil {
			return "", err
		}
	}
	// Atomic, symlink-refusing write: the key is 0600 from birth (no window
	// where it inherits a pre-existing file's looser mode) and a crash cannot
	// leave a truncated key file.
	if err := privfile.Write(path, []byte(hex.EncodeToString(key))); err != nil {
		return "", err
	}
	return backupPath, nil
}

func backupExisting(path string, now time.Time) (string, error) {
	info, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if info.IsDir() {
		return "", fmt.Errorf("cannot back up key path %s: is a directory", path)
	}
	in, err := os.Open(path) // #nosec G304 -- key path is intentionally operator-selected.
	if err != nil {
		return "", err
	}
	defer func() { _ = in.Close() }()
	backupPath, out, err := createBackup(path, now)
	if err != nil {
		return "", err
	}
	copied := false
	defer func() {
		_ = out.Close()
		if !copied {
			_ = os.Remove(backupPath)
		}
	}()
	if _, err := io.Copy(out, in); err != nil {
		return "", err
	}
	if err := out.Chmod(0o600); err != nil {
		return "", err
	}
	copied = true
	return backupPath, nil
}

func createBackup(path string, now time.Time) (string, *os.File, error) {
	base := fmt.Sprintf("%s.bak.%s", path, now.Format("20060102T150405Z"))
	for i := 0; i < 100; i++ {
		backupPath := base
		if i > 0 {
			backupPath = fmt.Sprintf("%s.%d", base, i)
		}
		out, err := os.OpenFile(backupPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- backup path is derived from the operator-selected key path.
		if errors.Is(err, os.ErrExist) {
			continue
		}
		return backupPath, out, err
	}
	return "", nil, fmt.Errorf("could not create unique backup path for %s", path)
}

// OldKeyPath returns the well-known grace-window path holding path's
// previous key during a rotation.
func OldKeyPath(path string) string {
	return path + ".old"
}

// Rotate preserves the current key at OldKeyPath(path) and writes a fresh key
// to path. The sink accepts both keys until FinishRotation removes the old
// one. A second rotation is refused while one is in progress. If the process
// dies between the two writes, the old-key file equals the current key and
// the grace window is a harmless no-op.
func Rotate(path string) (string, error) {
	current, err := Load(path)
	if err != nil {
		return "", fmt.Errorf("load current key: %w", err)
	}
	oldPath := OldKeyPath(path)
	if _, err := os.Lstat(oldPath); err == nil {
		return "", fmt.Errorf("rotation already in progress: old key exists at %s (run rotate-key --finish first)", oldPath)
	} else if !os.IsNotExist(err) {
		return "", err
	}
	if err := privfile.Write(oldPath, []byte(hex.EncodeToString(current))); err != nil {
		return "", fmt.Errorf("preserve old key: %w", err)
	}
	if err := Generate(path); err != nil {
		return "", fmt.Errorf("write new key: %w", err)
	}
	return oldPath, nil
}

// FinishRotation removes OldKeyPath(path), ending the grace window.
func FinishRotation(path string) error {
	oldPath := OldKeyPath(path)
	if _, err := os.Lstat(oldPath); os.IsNotExist(err) {
		return fmt.Errorf("no rotation in progress: no old key at %s", oldPath)
	} else if err != nil {
		return err
	}
	return os.Remove(oldPath)
}

// Load reads and decodes the hex key, validating its length.
func Load(path string) ([]byte, error) {
	// Stat (not open) first: opening a FIFO blocks until a writer appears, so a
	// non-regular file at the key path would hang instead of erroring. Symlinks
	// to a regular file are allowed on read; only the write path refuses them.
	if info, err := os.Stat(path); err != nil {
		return nil, err
	} else if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("key path %s is not a regular file", path)
	}
	f, err := os.Open(path) // #nosec G304 -- key path is intentionally operator-selected.
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	if runtime.GOOS != "windows" {
		// Check permissions on the open descriptor so the file we validated is
		// provably the file we read (no stat-then-open race).
		info, err := f.Stat()
		if err != nil {
			return nil, err
		}
		if info.Mode().Perm()&0o077 != 0 {
			return nil, fmt.Errorf("key perms %v are too open, want 0600", info.Mode().Perm())
		}
	}
	// A valid key file is 64 hex chars plus whitespace. Reject anything larger
	// instead of silently truncating it into a plausible-looking key.
	const maxKeyFile = 4096
	raw, err := io.ReadAll(io.LimitReader(f, maxKeyFile+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxKeyFile {
		return nil, fmt.Errorf("key file %s is larger than %d bytes", path, maxKeyFile)
	}
	key, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil {
		return nil, fmt.Errorf("key not valid hex: %w", err)
	}
	if len(key) != keyLen {
		return nil, fmt.Errorf("key must be %d bytes, got %d", keyLen, len(key))
	}
	return key, nil
}
