package surface

import (
	"database/sql"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/escoffier-labs/agentpantry/internal/cookie"
	"github.com/escoffier-labs/agentpantry/internal/dbcopy"
	"github.com/escoffier-labs/agentpantry/internal/privfile"
	"github.com/escoffier-labs/agentpantry/internal/vault"
	_ "modernc.org/sqlite"
)

var chromeWarnOnce sync.Once

// ChromeStore re-encrypts cookies with the sink's keyring key and writes them
// into an existing Chrome-schema Cookies SQLite. Targets a not-running profile.
type ChromeStore struct {
	applyMu             sync.Mutex // serializes each snapshot with its write transaction
	markerWarningActive bool       // guarded by applyMu
	db                  *sql.DB
	path                string
	encrypt             func(plaintext string) ([]byte, error)
	cols                map[string]string // present column name -> upper-cased declared type
}

// NewChromeStoreEnc opens an existing Chrome-schema Cookies SQLite and writes
// cookies whose values are encrypted by the supplied encryptor (platform- and
// scheme-specific). Targets a not-running profile.
func NewChromeStoreEnc(cookiePath string, encrypt func(string) ([]byte, error)) (*ChromeStore, error) {
	if _, err := os.Stat(cookiePath); err != nil {
		return nil, fmt.Errorf("chrome cookie store not found at %s: %w", cookiePath, err)
	}
	warnIfChromeRunning(cookiePath)

	db, err := sql.Open("sqlite", cookiePath)
	if err != nil {
		return nil, err
	}
	cols, err := introspectCookieColumns(db)
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	if len(cols) == 0 {
		_ = db.Close()
		return nil, fmt.Errorf("no cookies table in %s", cookiePath)
	}
	return &ChromeStore{db: db, path: cookiePath, encrypt: encrypt, cols: cols}, nil
}

// NewChromeStore wires the Linux v11 AES-128-CBC encryptor from a keyring
// passphrase provider.
func NewChromeStore(cookiePath string, kp KeyProvider) (*ChromeStore, error) {
	pass, err := kp.Passphrase()
	if err != nil {
		return nil, err
	}
	return NewChromeStoreEnc(cookiePath, func(v string) ([]byte, error) {
		return vault.EncryptValue(v, pass)
	})
}

func (s *ChromeStore) Close() error { return s.db.Close() }

func introspectCookieColumns(db *sql.DB) (map[string]string, error) {
	rows, err := db.Query(`PRAGMA table_info(cookies)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	cols := map[string]string{}
	for rows.Next() {
		var cid, notnull, pk int
		var name, ctype string
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			return nil, err
		}
		cols[name] = strings.ToUpper(ctype)
	}
	return cols, rows.Err()
}

func (s *ChromeStore) mappedValues(c cookie.Cookie) (map[string]interface{}, error) {
	enc, err := s.encrypt(c.Value)
	if err != nil {
		return nil, err
	}
	persistent := 0
	if c.ExpiresUTC > 0 {
		persistent = 1
	}
	return map[string]interface{}{
		"host_key":                c.Host,
		"name":                    c.Name,
		"value":                   "",
		"encrypted_value":         enc,
		"path":                    c.Path,
		"expires_utc":             c.ExpiresUTC,
		"is_secure":               b2i(c.IsSecure),
		"is_httponly":             b2i(c.IsHTTPOnly),
		"samesite":                c.SameSite,
		"has_expires":             persistent,
		"is_persistent":           persistent,
		"creation_utc":            int64(0),
		"last_access_utc":         int64(0),
		"last_update_utc":         int64(0),
		"priority":                1,
		"source_scheme":           2,
		"source_port":             -1,
		"top_frame_site_key":      "",
		"source_type":             0,
		"has_cross_site_ancestor": 0,
	}, nil
}

func zeroForType(t string) interface{} {
	switch {
	case strings.Contains(t, "INT"):
		return 0
	case strings.Contains(t, "BLOB"):
		return []byte{}
	default:
		return ""
	}
}

// backupCookiesDB copies path beside itself as path.bak.<UTC timestamp> with
// private mode, using dbcopy for the file copy and privfile for the 0600 write.
// Returns the backup path. The backup captures pre-transaction content so a
// later write failure still leaves a readable SQLite snapshot.
func backupCookiesDB(path string) (string, error) {
	tmp, cleanup, err := dbcopy.ToTemp(path)
	if err != nil {
		return "", fmt.Errorf("backup cookies db: %w", err)
	}
	defer cleanup()

	data, err := os.ReadFile(tmp) // #nosec G304 -- temp path from dbcopy.ToTemp
	if err != nil {
		return "", fmt.Errorf("read cookies backup temp: %w", err)
	}

	now := time.Now().UTC()
	base := fmt.Sprintf("%s.bak.%s", path, now.Format("20060102T150405Z"))
	name := func(i int) string {
		if i == 0 {
			return base
		}
		return fmt.Sprintf("%s.%d", base, i)
	}
	// Take the counter after the highest one in use for this second, never the
	// first free one: pruning frees low counters, and reusing them would make a
	// newer snapshot sort as older than its neighbours.
	next := 0
	for i := 0; i < maxBackupsPerSecond; i++ {
		if _, err := os.Lstat(name(i)); err == nil {
			next = i + 1
		} else if !os.IsNotExist(err) {
			return "", err
		}
	}
	if next >= maxBackupsPerSecond {
		return "", fmt.Errorf("could not create unique backup path for %s", path)
	}
	backupPath := name(next)
	if err := privfile.Write(backupPath, data); err != nil {
		return "", fmt.Errorf("write cookies backup: %w", err)
	}
	return backupPath, nil
}

// maxBackupsPerSecond bounds the counter appended to same-second snapshots.
const maxBackupsPerSecond = 100

// cookieBackupName matches the part after "<base>.bak." in names written by
// backupCookiesDB: a UTC second, plus a counter when several land in one second.
var cookieBackupName = regexp.MustCompile(`^(\d{8}T\d{6}Z)(?:\.([1-9]\d?))?$`)

// firstBackupMarker is the suffix of the file that records which snapshot was
// the first one taken. Its name is not a snapshot name, so it is never pruned.
const firstBackupMarker = ".agentpantry-first-backup"

const maxFirstBackupMarker = 512

func readFirstBackupMarker(path string, before os.FileInfo) string {
	if !regularBackupMarker(before) || before.Size() > maxFirstBackupMarker {
		return ""
	}
	f, err := openBackupMarker(path)
	if err != nil {
		return ""
	}
	defer f.Close()

	opened, err := f.Stat()
	if err != nil || !regularBackupMarker(opened) || !sameBackupMarker(before, opened) {
		return ""
	}
	name := readBackupMarkerName(f)
	after, err := statBackupMarker(path)
	if err != nil || !regularBackupMarker(after) || !sameBackupMarker(opened, after) {
		return ""
	}
	return name
}

func sameBackupMarker(a, b os.FileInfo) bool {
	return a.Size() == b.Size() && a.ModTime().Equal(b.ModTime()) && os.SameFile(a, b)
}

func readBackupMarkerName(r io.Reader) string {
	// Read one extra byte to detect growth instead of accepting a truncated
	// record whose prefix happens to name a listed backup.
	raw, err := io.ReadAll(io.LimitReader(r, maxFirstBackupMarker+1))
	if err != nil || len(raw) > maxFirstBackupMarker {
		return ""
	}
	return strings.TrimSpace(string(raw))
}

// pruneCookieBackups bounds the snapshots backupCookiesDB leaves beside path.
// It keeps the snapshot this call just made, the first snapshot ever taken,
// which holds the profile as it was before this tool wrote to it, and the
// three newest of the rest.
//
// The first snapshot is protected by name, recorded once in
// "<base>.agentpantry-first-backup", not by its place in the ordering: a clock that steps
// backwards produces snapshots that sort before it. When the record does not
// exist yet (first write, or snapshots left by an earlier version) the oldest
// snapshot by name is recorded. An unusable record or one that does not name
// a listed snapshot stops pruning.
//
// Only names in the exact shape this package writes are considered, so a
// manual copy such as Cookies.bak.orig is never touched. A copy named
// Cookies.bak.<UTC second> by hand has that shape and is treated as one of
// the tool's. Age comes from the name, not the mtime, so a touched or
// restored file cannot change which snapshots survive. Best effort: a failure
// to list, record or remove never fails the write. The return value reports
// whether a marker problem prevented pruning.
func pruneCookieBackups(path, newBackup string) (markerBlocked bool) {
	const keepNewest = 3 // besides the new snapshot and the first one
	dir := filepath.Dir(path)
	prefix := filepath.Base(path) + ".bak."
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false
	}

	type backup struct {
		name  string
		stamp string
		seq   int
		info  os.FileInfo
	}
	var backups []backup
	for _, entry := range entries {
		rest, ok := strings.CutPrefix(entry.Name(), prefix)
		if !ok {
			continue
		}
		m := cookieBackupName.FindStringSubmatch(rest)
		if m == nil {
			continue
		}
		info, err := os.Lstat(filepath.Join(dir, entry.Name()))
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		seq, _ := strconv.Atoi(m[2]) // "" is the first snapshot of its second
		backups = append(backups, backup{name: entry.Name(), stamp: m[1], seq: seq, info: info})
	}
	if len(backups) == 0 {
		return false
	}
	sort.Slice(backups, func(i, j int) bool {
		if backups[i].stamp != backups[j].stamp {
			return backups[i].stamp < backups[j].stamp
		}
		return backups[i].seq < backups[j].seq
	})

	markerPath := path + firstBackupMarker
	first := ""
	if info, err := statBackupMarker(markerPath); err == nil {
		first = readFirstBackupMarker(markerPath, info)
	} else if os.IsNotExist(err) {
		first = backups[0].name
		if privfile.Write(markerPath, []byte(first+"\n")) != nil {
			return true // without the record, prune nothing rather than guess later
		}
	} else {
		return true
	}

	current := filepath.Base(newBackup)
	var rest []backup
	firstListed := false
	for _, b := range backups {
		if b.name == first {
			firstListed = true
		} else if b.name != current {
			rest = append(rest, b)
		}
	}
	// Only a marker that names a listed regular snapshot can protect it.
	if !firstListed {
		return true
	}
	if len(rest) <= keepNewest {
		return false
	}
	for _, old := range rest[:len(rest)-keepNewest] {
		candidate := filepath.Join(dir, old.name)
		// Remove only the file that was listed: not something swapped in since.
		if info, err := os.Lstat(candidate); err == nil && info.Mode().IsRegular() && os.SameFile(info, old.info) {
			_ = os.Remove(candidate)
		}
	}
	return false
}

// stampTimestamps gives new rows real creation/access/update times. Apply's
// conflict update omits creation_utc, so existing rows keep their original
// creation time while access and update advance.
func stampTimestamps(mapped map[string]interface{}) {
	now := cookie.ExpiresFromUnix(time.Now().Unix())
	mapped["creation_utc"] = now
	mapped["last_access_utc"] = now
	mapped["last_update_utc"] = now
}

func (s *ChromeStore) Apply(d cookie.Diff) error {
	if len(d.Upserts) == 0 && len(d.Deletes) == 0 {
		return nil
	}
	s.applyMu.Lock()
	defer s.applyMu.Unlock()

	// Offline-profile safety (#39 / #26 alignment): snapshot the Cookies DB
	// before any mutation. A failed write must leave this backup intact.
	// Pruning runs here, not after commit, so a write that fails every cycle
	// cannot fill the profile directory. The snapshot taken here and the
	// first one ever taken are never pruned.
	backup, err := backupCookiesDB(s.path)
	if err != nil {
		return err
	}
	markerBlocked := pruneCookieBackups(s.path, backup)
	if markerBlocked && !s.markerWarningActive {
		fmt.Fprintln(os.Stderr, "agentpantry: backup pruning paused. Check the .agentpantry-first-backup marker beside the cookie database. Snapshots will accumulate until it names a verified backup.")
	}
	s.markerWarningActive = markerBlocked

	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	for _, c := range d.Upserts {
		mapped, err := s.mappedValues(c)
		if err != nil {
			return err
		}
		stampTimestamps(mapped)
		var colNames, placeholders, updates []string
		var args []interface{}
		for col, typ := range s.cols {
			quoted := "\"" + strings.ReplaceAll(col, "\"", "\"\"") + "\""
			colNames = append(colNames, quoted)
			placeholders = append(placeholders, "?")
			if col != "creation_utc" {
				updates = append(updates, quoted+"=excluded."+quoted)
			}
			if v, ok := mapped[col]; ok {
				args = append(args, v)
			} else {
				args = append(args, zeroForType(typ))
			}
		}
		q := fmt.Sprintf("INSERT INTO cookies(%s) VALUES(%s) ON CONFLICT DO UPDATE SET %s", // #nosec G201 -- values are parameterized; identifiers are quoted from SQLite schema introspection.
			strings.Join(colNames, ","), strings.Join(placeholders, ","), strings.Join(updates, ","))
		if _, err := tx.Exec(q, args...); err != nil {
			return err
		}
	}
	for _, k := range d.Deletes {
		host, name, path := keyParts(k)
		if _, err := tx.Exec(`DELETE FROM cookies WHERE host_key=? AND name=? AND path=?`, host, name, path); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// warnIfChromeRunning logs once if a SingletonLock suggests Chrome is live.
func warnIfChromeRunning(cookiePath string) {
	dir := filepath.Dir(cookiePath)
	for _, c := range []string{
		filepath.Join(dir, "SingletonLock"),
		filepath.Join(filepath.Dir(dir), "SingletonLock"),
	} {
		if _, err := os.Lstat(c); err == nil {
			chromeWarnOnce.Do(func() {
				fmt.Fprintln(os.Stderr, "agentpantry: a Chrome SingletonLock is present; the target profile may be running. Writing a live profile is unsupported and Chrome may ignore or overwrite these cookies.")
			})
			return
		}
	}
}
