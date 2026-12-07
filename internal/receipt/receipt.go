// Package receipt writes and verifies local hash-chained sync receipts.
//
// Each record is one JSON line: timestamp, source/sink identity, event type,
// a value-free content digest of the synced payload, the previous record's
// hash, and an HMAC. Cookie, secret, and localStorage values are never
// written — only counts and identifiers used to form the digest.
package receipt

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/escoffier-labs/agentpantry/internal/config"
	"github.com/escoffier-labs/agentpantry/internal/cookie"
	"github.com/escoffier-labs/agentpantry/internal/privfile"
	"github.com/escoffier-labs/agentpantry/internal/secret"
	"github.com/escoffier-labs/agentpantry/internal/webstorage"
	"github.com/escoffier-labs/agentpantry/internal/wire"
	"golang.org/x/crypto/hkdf"
)

const (
	// SchemaVersion is the current receipt record version.
	SchemaVersion = 1

	// EventSend is written by a source after a non-empty frame is sent.
	EventSend = "sync.send"
	// EventApply is written by a sink after a non-empty frame is applied.
	EventApply = "sync.apply"

	// GenesisPrev is prev_hash for the first record in a log.
	GenesisPrev = "0000000000000000000000000000000000000000000000000000000000000000"

	maxLine    = 256 * 1024
	macInfo    = "agentpantry/v1 receipt mac"
	hashHexLen = 64
	filePerm   = 0o600
	dirPerm    = 0o700
)

// Record is one append-only JSON line. It never carries cookie, secret, or
// localStorage values — only identities, event metadata, and digests.
type Record struct {
	V           int    `json:"v"`
	Seq         int    `json:"seq"`
	TS          string `json:"ts"`
	Role        string `json:"role"`
	SourceID    string `json:"source_id"`
	SinkID      string `json:"sink_id"`
	Event       string `json:"event"`
	PayloadHash string `json:"payload_hash"`
	PrevHash    string `json:"prev_hash"`
	Sig         string `json:"sig"`
}

// signBody is the canonical encoding covered by Sig. Field order is load-bearing.
type signBody struct {
	V           int    `json:"v"`
	Seq         int    `json:"seq"`
	TS          string `json:"ts"`
	Role        string `json:"role"`
	SourceID    string `json:"source_id"`
	SinkID      string `json:"sink_id"`
	Event       string `json:"event"`
	PayloadHash string `json:"payload_hash"`
	PrevHash    string `json:"prev_hash"`
}

// tipFile is the 0600 pointer stored beside the log so a deleted or truncated
// chain cannot verify as intact.
type tipFile struct {
	Seq  int    `json:"seq"`
	Hash string `json:"hash"`
	Sig  string `json:"sig"`
}

type tipBody struct {
	Seq  int    `json:"seq"`
	Hash string `json:"hash"`
}

// summary is the canonical, value-free description hashed into payload_hash.
type summary struct {
	CookieUpserts  int      `json:"cookie_upserts"`
	CookieDeletes  int      `json:"cookie_deletes"`
	CookieSlots    []string `json:"cookie_slots"`
	SecretUpserts  int      `json:"secret_upserts"`
	SecretDeletes  int      `json:"secret_deletes"`
	SecretNames    []string `json:"secret_names"`
	StorageUpserts int      `json:"storage_upserts"`
	StorageDeletes int      `json:"storage_deletes"`
	StorageSlots   []string `json:"storage_slots"`
}

// Log is an append-only receipt file bound to a MAC key.
type Log struct {
	Path     string
	Key      []byte
	Role     string
	SourceID string
	SinkID   string
	Now      func() time.Time

	mu sync.Mutex
}

// ResolvePath returns the receipt file path: an explicit config path, or
// receipts.jsonl beside cfgPath, or receipts.jsonl in the default config dir.
func ResolvePath(c config.Config, cfgPath string) string {
	if c.Receipts.Path != "" {
		return c.Receipts.Path
	}
	if cfgPath != "" {
		return filepath.Join(filepath.Dir(cfgPath), "receipts.jsonl")
	}
	return filepath.Join(config.Dir(), "receipts.jsonl")
}

// HeadPath returns the tip-pointer path beside the log (`receipts.jsonl` →
// `receipts.head`).
func HeadPath(logPath string) string {
	if strings.HasSuffix(logPath, ".jsonl") {
		return strings.TrimSuffix(logPath, ".jsonl") + ".head"
	}
	return logPath + ".head"
}

// Identity returns the configured per-node identity, or the hostname when
// unset. The transport is PSK-only, so this string is asserted, not proven.
func Identity(c config.Config) string {
	if s := strings.TrimSpace(c.Receipts.Identity); s != "" {
		return s
	}
	h, err := os.Hostname()
	if err != nil {
		return "agentpantry"
	}
	h = strings.TrimSpace(h)
	if h == "" {
		return "agentpantry"
	}
	return h
}

// DeriveMACKey returns a 32-byte HMAC key from the 32-byte transport PSK.
func DeriveMACKey(psk []byte) ([]byte, error) {
	if len(psk) != 32 {
		return nil, fmt.Errorf("receipt key must be 32 bytes, got %d", len(psk))
	}
	r := hkdf.New(sha256.New, psk, nil, []byte(macInfo))
	out := make([]byte, 32)
	if _, err := io.ReadFull(r, out); err != nil {
		return nil, err
	}
	return out, nil
}

// PayloadHash returns the hex SHA-256 of a canonical value-free summary of p.
func PayloadHash(p wire.Payload) (string, error) {
	s := summarize(p)
	raw, err := json.Marshal(s)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

func summarize(p wire.Payload) summary {
	s := summary{
		CookieUpserts:  len(p.Cookies.Upserts),
		CookieDeletes:  len(p.Cookies.Deletes),
		SecretUpserts:  len(p.Secrets.Upserts),
		SecretDeletes:  len(p.Secrets.Deletes),
		StorageUpserts: len(p.Storage.Upserts),
		StorageDeletes: len(p.Storage.Deletes),
	}
	slots := make([]string, 0, len(p.Cookies.Upserts)+len(p.Cookies.Deletes))
	for _, c := range p.Cookies.Upserts {
		slots = append(slots, cookie.Key(c))
	}
	slots = append(slots, p.Cookies.Deletes...)
	sort.Strings(slots)
	s.CookieSlots = slots

	names := make([]string, 0, len(p.Secrets.Upserts)+len(p.Secrets.Deletes))
	for _, sec := range p.Secrets.Upserts {
		names = append(names, secret.Key(sec))
	}
	names = append(names, p.Secrets.Deletes...)
	sort.Strings(names)
	s.SecretNames = names

	stSlots := make([]string, 0, len(p.Storage.Upserts)+len(p.Storage.Deletes))
	for _, it := range p.Storage.Upserts {
		stSlots = append(stSlots, webstorage.Key(it))
	}
	stSlots = append(stSlots, p.Storage.Deletes...)
	sort.Strings(stSlots)
	s.StorageSlots = stSlots
	return s
}

func (l *Log) now() time.Time {
	if l.Now != nil {
		return l.Now()
	}
	return time.Now().UTC()
}

// Append writes one receipt for a successful non-empty sync event.
// Previous keys authenticate existing state during rotation. New records and
// tips are always signed with l.Key.
func (l *Log) Append(event string, p wire.Payload, previousKeys ...[]byte) error {
	if l.Path == "" {
		return errors.New("receipt path is empty")
	}
	if event == "" {
		return errors.New("receipt event is empty")
	}
	payloadHash, err := PayloadHash(p)
	if err != nil {
		return err
	}
	macKey, err := DeriveMACKey(l.Key)
	if err != nil {
		return err
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	keys := append([][]byte{l.Key}, previousKeys...)
	end, checkpoint, err := lastState(l.Path, keys)
	if err != nil {
		return err
	}
	if end.seq == math.MaxInt {
		return errors.New("receipt sequence exhausted")
	}
	rec := Record{
		V:           SchemaVersion,
		Seq:         end.seq + 1,
		TS:          l.now().UTC().Format(time.RFC3339),
		Role:        l.Role,
		SourceID:    l.SourceID,
		SinkID:      l.SinkID,
		Event:       event,
		PayloadHash: payloadHash,
		PrevHash:    end.hash,
	}
	sig, err := sign(macKey, rec)
	if err != nil {
		return err
	}
	rec.Sig = sig
	line, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	if len(line) > maxLine {
		return fmt.Errorf("receipt line exceeds %d bytes", maxLine)
	}
	if err := os.MkdirAll(filepath.Dir(l.Path), dirPerm); err != nil {
		return err
	}
	headPath := HeadPath(l.Path)
	// Initialize the tip or catch it up before writing another record. If
	// this append is interrupted too, the tip can still lag by only one.
	if checkpoint {
		if err := writeTip(headPath, macKey, end.seq, end.hash); err != nil {
			return err
		}
	}
	if err := appendLine(l.Path, line); err != nil {
		return err
	}
	return writeTip(headPath, macKey, rec.Seq, recordHash(line))
}

func sign(macKey []byte, rec Record) (string, error) {
	body := signBody{
		V:           rec.V,
		Seq:         rec.Seq,
		TS:          rec.TS,
		Role:        rec.Role,
		SourceID:    rec.SourceID,
		SinkID:      rec.SinkID,
		Event:       rec.Event,
		PayloadHash: rec.PayloadHash,
		PrevHash:    rec.PrevHash,
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return "", err
	}
	mac := hmac.New(sha256.New, macKey)
	_, _ = mac.Write(raw)
	return hex.EncodeToString(mac.Sum(nil)), nil
}

func verifySig(keys [][]byte, rec Record) error {
	var last error
	for _, key := range keys {
		macKey, err := DeriveMACKey(key)
		if err != nil {
			last = err
			continue
		}
		want, err := sign(macKey, rec)
		if err != nil {
			last = err
			continue
		}
		if hmac.Equal([]byte(rec.Sig), []byte(want)) {
			return nil
		}
		last = errors.New("signature mismatch")
	}
	if last == nil {
		return errors.New("signature mismatch")
	}
	return last
}

func recordHash(line []byte) string {
	sum := sha256.Sum256(line)
	return hex.EncodeToString(sum[:])
}

type chainEnd struct {
	seq      int
	hash     string
	prevHash string
}

func lastState(path string, keys [][]byte) (chainEnd, bool, error) {
	end := chainEnd{hash: GenesisPrev}
	previous, last, err := lastLines(path)
	if err != nil {
		return end, false, err
	}
	tip, err := readTip(HeadPath(path))
	switch {
	case errors.Is(err, os.ErrNotExist):
		if last != nil {
			return end, false, errors.New("receipt tip missing")
		}
		return end, true, nil
	case err != nil:
		return end, false, err
	}

	if last != nil {
		if len(bytes.TrimSpace(last)) == 0 {
			return end, false, errors.New("receipt tail: empty line")
		}
		rec, err := parseRecord(last)
		if err != nil {
			return end, false, fmt.Errorf("receipt tail: %w", err)
		}
		prev := end
		if previous != nil {
			rec, err := parseRecord(previous)
			if err != nil {
				return end, false, fmt.Errorf("preceding receipt: %w", err)
			}
			prev = chainEnd{seq: rec.Seq, hash: recordHash(previous)}
		}
		if err := verifyRecord(keys, rec, prev); err != nil {
			return end, false, err
		}
		end = chainEnd{seq: rec.Seq, hash: recordHash(last), prevHash: rec.PrevHash}
	}

	if err := checkTip(keys, tip, end); err != nil {
		return end, false, err
	}
	return end, tip.Seq < end.seq, nil
}

// lastLines reads at most two records and one preceding delimiter. A nil last
// line denotes an absent or zero-byte log. A blank line is a non-nil slice.
func lastLines(path string) (previous, last []byte, err error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, nil, fmt.Errorf("refusing symlinked receipt path %s", path)
	}
	if !info.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("receipt path %s is not a regular file", path)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return nil, nil, fmt.Errorf("receipt perms %v are too open, want 0600", info.Mode().Perm())
	}
	if info.Size() == 0 {
		return nil, nil, nil
	}
	f, err := os.Open(path) // #nosec G304 -- receipt path is operator-selected.
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = f.Close() }()

	readN := min(info.Size(), 2*(maxLine+1)+1)
	offset := info.Size() - readN
	buf := make([]byte, readN)
	if _, err := f.ReadAt(buf, offset); err != nil {
		return nil, nil, err
	}
	if buf[len(buf)-1] != '\n' {
		return nil, nil, fmt.Errorf("receipt log %s does not end with a newline", path)
	}
	buf = buf[:len(buf)-1]
	i := bytes.LastIndexByte(buf, '\n')
	last = buf[i+1:]
	if i >= 0 {
		j := bytes.LastIndexByte(buf[:i], '\n')
		previous = buf[j+1 : i]
	}
	if len(last) > maxLine || len(previous) > maxLine {
		return nil, nil, fmt.Errorf("receipt line exceeds %d bytes", maxLine)
	}
	return previous, last, nil
}

func appendLine(path string, line []byte) error {
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing symlinked receipt path %s", path)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("receipt path %s is not a regular file", path)
		}
		if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
			return fmt.Errorf("receipt perms %v are too open, want 0600", info.Mode().Perm())
		}
	} else if !os.IsNotExist(err) {
		return err
	}

	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, filePerm) // #nosec G304 -- receipt path is operator-selected.
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	if runtime.GOOS != "windows" {
		info, err := f.Stat()
		if err != nil {
			return err
		}
		if info.Mode().Perm()&0o077 != 0 {
			return fmt.Errorf("receipt perms %v are too open, want 0600", info.Mode().Perm())
		}
	}
	if _, err := f.Write(append(line, '\n')); err != nil {
		return err
	}
	return f.Sync()
}

// Verify walks path and checks schema, seq, prev_hash links, HMAC, and the
// external tip pointer. A missing log with no tip is an empty chain. A missing
// or truncated log that still has a tip fails.
func Verify(path string, keys ...[]byte) (int, error) {
	if len(keys) == 0 {
		return 0, errors.New("receipt verify requires at least one key")
	}
	headPath := HeadPath(path)
	f, err := os.Open(path) // #nosec G304 -- receipt path is operator-selected.
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if _, tipErr := os.Lstat(headPath); tipErr == nil {
				return 0, errors.New("receipt log missing but tip is present")
			}
			return 0, nil
		}
		return 0, err
	}
	defer func() { _ = f.Close() }()
	if runtime.GOOS != "windows" {
		info, err := f.Stat()
		if err != nil {
			return 0, err
		}
		if !info.Mode().IsRegular() {
			return 0, fmt.Errorf("receipt path %s is not a regular file", path)
		}
		if info.Mode().Perm()&0o077 != 0 {
			return 0, fmt.Errorf("receipt perms %v are too open, want 0600", info.Mode().Perm())
		}
	}

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), maxLine+1)
	end := chainEnd{hash: GenesisPrev}
	for sc.Scan() {
		line := sc.Bytes()
		if len(bytes.TrimSpace(line)) == 0 {
			return end.seq, fmt.Errorf("receipt %d: empty line", end.seq+1)
		}
		rec, err := parseRecord(line)
		if err != nil {
			return end.seq, fmt.Errorf("receipt %d: %w", end.seq+1, err)
		}
		if err := verifyRecord(keys, rec, end); err != nil {
			return end.seq, err
		}
		end = chainEnd{seq: rec.Seq, hash: recordHash(line), prevHash: rec.PrevHash}
	}
	if err := sc.Err(); err != nil {
		return end.seq, err
	}
	tip, err := readTip(headPath)
	if errors.Is(err, os.ErrNotExist) {
		if end.seq == 0 {
			return 0, nil
		}
		return end.seq, errors.New("receipt tip missing")
	}
	if err != nil {
		return end.seq, err
	}
	return end.seq, checkTip(keys, tip, end)
}

func verifyRecord(keys [][]byte, rec Record, prev chainEnd) error {
	if prev.seq == math.MaxInt || rec.Seq != prev.seq+1 {
		return fmt.Errorf("receipt %d: seq %d does not follow %d", rec.Seq, rec.Seq, prev.seq)
	}
	if rec.PrevHash != prev.hash {
		return fmt.Errorf("receipt %d: prev_hash mismatch", rec.Seq)
	}
	if err := verifySig(keys, rec); err != nil {
		return fmt.Errorf("receipt %d: %w", rec.Seq, err)
	}
	return nil
}

func parseRecord(line []byte) (Record, error) {
	var rec Record
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rec); err != nil {
		return Record{}, err
	}
	if rec.V != SchemaVersion {
		return Record{}, fmt.Errorf("unsupported schema version %d", rec.V)
	}
	if rec.Seq < 1 {
		return Record{}, errors.New("seq must be >= 1")
	}
	if rec.TS == "" || rec.Role == "" || rec.Event == "" {
		return Record{}, errors.New("missing required fields")
	}
	if rec.SourceID == "" || rec.SinkID == "" {
		return Record{}, errors.New("missing source or sink identity")
	}
	if err := checkHex("payload_hash", rec.PayloadHash); err != nil {
		return Record{}, err
	}
	if err := checkHex("prev_hash", rec.PrevHash); err != nil {
		return Record{}, err
	}
	if err := checkHex("sig", rec.Sig); err != nil {
		return Record{}, err
	}
	return rec, nil
}

func checkHex(name, s string) error {
	if len(s) != hashHexLen {
		return fmt.Errorf("%s must be %d hex chars", name, hashHexLen)
	}
	if _, err := hex.DecodeString(s); err != nil {
		return fmt.Errorf("%s is not valid hex", name)
	}
	return nil
}

// ReadAll returns every well-formed record in path. It does not verify the
// chain; use Verify for integrity.
func ReadAll(path string) ([]Record, error) {
	f, err := os.Open(path) // #nosec G304 -- receipt path is operator-selected.
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), maxLine+1)
	var out []Record
	for sc.Scan() {
		line := sc.Bytes()
		if len(bytes.TrimSpace(line)) == 0 {
			return out, fmt.Errorf("receipt %d: empty line", len(out)+1)
		}
		rec, err := parseRecord(line)
		if err != nil {
			return out, fmt.Errorf("receipt %d: %w", len(out)+1, err)
		}
		out = append(out, rec)
	}
	return out, sc.Err()
}

// ContainsSensitive reports whether raw receipt bytes include any of the
// provided secret material. Used by tests to pin the no-values invariant.
func ContainsSensitive(raw []byte, values ...string) bool {
	for _, v := range values {
		if v == "" {
			continue
		}
		if bytes.Contains(raw, []byte(v)) {
			return true
		}
	}
	return false
}

// FormatLine renders one record for human show output (metadata only).
func FormatLine(rec Record) string {
	return fmt.Sprintf("%s  %s  %s  source=%s sink=%s  payload=%s  prev=%s",
		rec.TS, rec.Role, rec.Event, rec.SourceID, rec.SinkID,
		shortHash(rec.PayloadHash), shortHash(rec.PrevHash))
}

func shortHash(h string) string {
	if len(h) <= 16 {
		return h
	}
	return h[:16] + "…"
}

func writeTip(path string, macKey []byte, seq int, hash string) error {
	sig, err := signTip(macKey, seq, hash)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(tipFile{Seq: seq, Hash: hash, Sig: sig})
	if err != nil {
		return err
	}
	return privfile.Write(path, append(raw, '\n'))
}

func signTip(macKey []byte, seq int, hash string) (string, error) {
	raw, err := json.Marshal(tipBody{Seq: seq, Hash: hash})
	if err != nil {
		return "", err
	}
	mac := hmac.New(sha256.New, macKey)
	_, _ = mac.Write(raw)
	return hex.EncodeToString(mac.Sum(nil)), nil
}

func readTip(path string) (tipFile, error) {
	var tip tipFile
	info, err := os.Lstat(path)
	if err != nil {
		return tip, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return tip, fmt.Errorf("refusing symlinked receipt tip %s", path)
	}
	if !info.Mode().IsRegular() {
		return tip, fmt.Errorf("receipt tip %s is not a regular file", path)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return tip, fmt.Errorf("receipt tip perms %v are too open, want 0600", info.Mode().Perm())
	}
	raw, err := os.ReadFile(path) // #nosec G304 -- tip path is derived from the operator-selected receipt path.
	if err != nil {
		return tip, err
	}
	dec := json.NewDecoder(bytes.NewReader(bytes.TrimSpace(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&tip); err != nil {
		return tip, fmt.Errorf("receipt tip: %w", err)
	}
	if err := checkHex("tip.hash", tip.Hash); err != nil {
		return tip, err
	}
	if err := checkHex("tip.sig", tip.Sig); err != nil {
		return tip, err
	}
	if tip.Seq < 0 {
		return tip, errors.New("receipt tip seq must be >= 0")
	}
	return tip, nil
}

func verifyTipSig(keys [][]byte, tip tipFile) error {
	var last error
	for _, key := range keys {
		macKey, err := DeriveMACKey(key)
		if err != nil {
			last = err
			continue
		}
		want, err := signTip(macKey, tip.Seq, tip.Hash)
		if err != nil {
			last = err
			continue
		}
		if hmac.Equal([]byte(tip.Sig), []byte(want)) {
			return nil
		}
		last = errors.New("receipt tip signature mismatch")
	}
	if last == nil {
		return errors.New("receipt tip signature mismatch")
	}
	return last
}

func checkTip(keys [][]byte, tip tipFile, end chainEnd) error {
	if err := verifyTipSig(keys, tip); err != nil {
		return err
	}
	if tip.Seq == end.seq && tip.Hash == end.hash {
		return nil
	}
	if tip.Seq > end.seq {
		return fmt.Errorf("receipt tip seq %d is ahead of log seq %d (log truncated?)", tip.Seq, end.seq)
	}
	// One-record crash window: the authenticated tail was synced, but the
	// tip still identifies the preceding receipt (or genesis).
	if tip.Seq == end.seq-1 && tip.Hash == end.prevHash {
		return nil
	}
	return errors.New("receipt tip mismatch")
}

// CheckPath is the doctor helper: when receipts are enabled, the target
// directory must be writable or creatable and an existing file must be a
// regular 0600 path (not a symlink).
func CheckPath(path string, writable func(dir string) bool) error {
	if path == "" {
		return errors.New("receipts.enabled is set but path is empty")
	}
	info, err := os.Lstat(path)
	if err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing symlinked receipt path %s", path)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("receipt path %s is not a regular file", path)
		}
		if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
			return fmt.Errorf("receipt perms %v are too open, want 0600", info.Mode().Perm())
		}
		return nil
	}
	if !os.IsNotExist(err) {
		return err
	}
	if writable != nil && !writable(filepath.Dir(path)) {
		return fmt.Errorf("receipt dir not writable: %s", filepath.Dir(path))
	}
	return nil
}
