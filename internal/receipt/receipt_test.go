package receipt

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/escoffier-labs/agentpantry/internal/config"
	"github.com/escoffier-labs/agentpantry/internal/cookie"
	"github.com/escoffier-labs/agentpantry/internal/secret"
	"github.com/escoffier-labs/agentpantry/internal/webstorage"
	"github.com/escoffier-labs/agentpantry/internal/wire"
)

func testKey(t *testing.T) []byte {
	t.Helper()
	k, err := hex.DecodeString(strings.Repeat("ab", 32))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func testPayload() wire.Payload {
	return wire.Payload{
		Cookies: cookie.Diff{
			Upserts: []cookie.Cookie{{Host: "example.com", Name: "sid", Path: "/", Value: "cookie-secret-value"}},
			Deletes: []string{cookie.Key(cookie.Cookie{Host: "example.com", Name: "old", Path: "/"})},
		},
		Secrets: secret.Diff{
			Upserts: []secret.Secret{{Name: "api_token", Value: "super-secret-token"}},
			Deletes: []string{"retired"},
		},
		Storage: webstorage.Diff{
			Upserts: []webstorage.Item{{Origin: "https://example.com", Key: "session", Value: "localstorage-secret"}},
		},
	}
}

func testLog(t *testing.T, now time.Time) *Log {
	t.Helper()
	return &Log{
		Path:     filepath.Join(t.TempDir(), "receipts.jsonl"),
		Key:      testKey(t),
		Role:     "source",
		SourceID: "source",
		SinkID:   "127.0.0.1:8787",
		Now:      func() time.Time { return now },
	}
}

func TestAppendChainsAndVerify(t *testing.T) {
	now := time.Date(2026, 8, 28, 12, 0, 0, 0, time.UTC)
	log := testLog(t, now)
	p := testPayload()
	if err := log.Append(EventSend, p); err != nil {
		t.Fatal(err)
	}
	if err := log.Append(EventSend, p); err != nil {
		t.Fatal(err)
	}
	n, err := Verify(log.Path, log.Key)
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("got %d records, want 2", n)
	}
	recs, err := ReadAll(log.Path)
	if err != nil {
		t.Fatal(err)
	}
	if recs[0].PrevHash != GenesisPrev {
		t.Fatalf("genesis prev_hash: %s", recs[0].PrevHash)
	}
	if recs[1].PrevHash == GenesisPrev || recs[1].PrevHash == recs[0].PrevHash {
		t.Fatalf("second prev_hash must point at first record, got %s", recs[1].PrevHash)
	}
	if recs[0].Event != EventSend || recs[0].Role != "source" {
		t.Fatalf("record metadata: %+v", recs[0])
	}
	if recs[0].SourceID != "source" || recs[0].SinkID != "127.0.0.1:8787" {
		t.Fatalf("identities: %+v", recs[0])
	}
	if recs[0].Seq != 1 || recs[1].Seq != 2 {
		t.Fatalf("seq: %d, %d", recs[0].Seq, recs[1].Seq)
	}
	if recs[0].PayloadHash != recs[1].PayloadHash {
		t.Fatal("same payload must produce the same content hash")
	}
}

func TestReceiptsNeverContainValues(t *testing.T) {
	log := testLog(t, time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	p := testPayload()
	if err := log.Append(EventApply, p); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(log.Path)
	if err != nil {
		t.Fatal(err)
	}
	if ContainsSensitive(raw, "cookie-secret-value", "super-secret-token", "localstorage-secret") {
		t.Fatalf("receipt file leaked secret material:\n%s", raw)
	}
	// Identifiers (names/hosts) are hashed into payload_hash, not stored.
	if bytesContainsAny(raw, "cookie-secret-value", "super-secret-token", "localstorage-secret", `"value"`) {
		t.Fatalf("receipt must not store values or a value field:\n%s", raw)
	}
}

func bytesContainsAny(raw []byte, needles ...string) bool {
	s := string(raw)
	for _, n := range needles {
		if strings.Contains(s, n) {
			return true
		}
	}
	return false
}

func TestPayloadHashIgnoresValuesAndIsStable(t *testing.T) {
	a := testPayload()
	b := testPayload()
	b.Cookies.Upserts[0].Value = "different-cookie"
	b.Secrets.Upserts[0].Value = "different-secret"
	b.Storage.Upserts[0].Value = "different-storage"
	ha, err := PayloadHash(a)
	if err != nil {
		t.Fatal(err)
	}
	hb, err := PayloadHash(b)
	if err != nil {
		t.Fatal(err)
	}
	if ha != hb {
		t.Fatal("payload hash must ignore cookie/secret/storage values")
	}
	c := a
	c.Cookies.Upserts[0].Name = "other"
	hc, err := PayloadHash(c)
	if err != nil {
		t.Fatal(err)
	}
	if ha == hc {
		t.Fatal("renaming a cookie slot must change the payload hash")
	}
}

func TestVerifyDetectsBrokenChain(t *testing.T) {
	log := testLog(t, time.Unix(1, 0).UTC())
	p := testPayload()
	if err := log.Append(EventSend, p); err != nil {
		t.Fatal(err)
	}
	if err := log.Append(EventSend, p); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(log.Path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
	var rec Record
	if err := json.Unmarshal([]byte(lines[1]), &rec); err != nil {
		t.Fatal(err)
	}
	rec.PrevHash = GenesisPrev
	// Resign so the failure is the chain link, not the MAC.
	macKey, err := DeriveMACKey(log.Key)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := sign(macKey, rec)
	if err != nil {
		t.Fatal(err)
	}
	rec.Sig = sig
	tampered, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(log.Path, []byte(lines[0]+"\n"+string(tampered)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(log.Path, log.Key); err == nil || !strings.Contains(err.Error(), "prev_hash") {
		t.Fatalf("want prev_hash mismatch, got %v", err)
	}
}

func TestVerifyDetectsBadSignature(t *testing.T) {
	log := testLog(t, time.Unix(2, 0).UTC())
	if err := log.Append(EventSend, testPayload()); err != nil {
		t.Fatal(err)
	}
	other := make([]byte, 32)
	other[0] = 0xff
	if _, err := Verify(log.Path, other); err == nil {
		t.Fatal("foreign key must fail verify")
	}
	raw, err := os.ReadFile(log.Path)
	if err != nil {
		t.Fatal(err)
	}
	var rec Record
	if err := json.Unmarshal(bytesTrimNL(raw), &rec); err != nil {
		t.Fatal(err)
	}
	rec.TS = "2099-01-01T00:00:00Z"
	body, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(log.Path, append(body, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(log.Path, log.Key); err == nil || !strings.Contains(err.Error(), "signature") {
		t.Fatalf("want signature mismatch, got %v", err)
	}
}

func bytesTrimNL(b []byte) []byte {
	return []byte(strings.TrimRight(string(b), "\n"))
}

func TestVerifyAcceptsOldKeyDuringRotation(t *testing.T) {
	log := testLog(t, time.Unix(3, 0).UTC())
	if err := log.Append(EventSend, testPayload()); err != nil {
		t.Fatal(err)
	}
	old := log.Key
	newKey := make([]byte, 32)
	newKey[31] = 0x01
	log.Key = newKey
	log.Now = func() time.Time { return time.Unix(4, 0).UTC() }
	if err := log.Append(EventSend, testPayload(), old); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(log.Path, newKey, old); err != nil {
		t.Fatalf("rotation window must accept either key: %v", err)
	}
}

func TestVerifyEmptyAndMissing(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "nope.jsonl")
	n, err := Verify(missing, testKey(t))
	if err != nil || n != 0 {
		t.Fatalf("missing file: n=%d err=%v", n, err)
	}
	empty := filepath.Join(dir, "empty.jsonl")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	n, err = Verify(empty, testKey(t))
	if err != nil || n != 0 {
		t.Fatalf("empty file: n=%d err=%v", n, err)
	}
}

func TestAppendRefusesSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink semantics differ on windows")
	}
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "receipts.jsonl")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	log := &Log{Path: link, Key: testKey(t), Role: "sink", SourceID: "source", SinkID: "peer"}
	if err := log.Append(EventApply, testPayload()); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("want symlink refusal, got %v", err)
	}
}

func TestAppendCreatesPrivateFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix modes are not enforced on windows")
	}
	log := testLog(t, time.Unix(5, 0).UTC())
	if err := log.Append(EventSend, testPayload()); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(log.Path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("want 0600, got %v", info.Mode().Perm())
	}
}

func TestParseRejectsUnknownFields(t *testing.T) {
	line := []byte(`{"v":1,"seq":1,"ts":"2026-01-01T00:00:00Z","role":"source","source_id":"s","sink_id":"k","event":"sync.send","payload_hash":"` + strings.Repeat("a", 64) + `","prev_hash":"` + GenesisPrev + `","sig":"` + strings.Repeat("b", 64) + `","value":"nope"}`)
	if _, err := parseRecord(line); err == nil {
		t.Fatal("unknown fields must be rejected so values cannot be smuggled in")
	}
}

func TestVerifyFailsWhenLogRemoved(t *testing.T) {
	log := testLog(t, time.Unix(6, 0).UTC())
	if err := log.Append(EventSend, testPayload()); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(log.Path); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(log.Path, log.Key); err == nil || !strings.Contains(err.Error(), "missing") {
		t.Fatalf("rm of log must fail verify while tip remains, got %v", err)
	}
}

func TestVerifyFailsWhenLogTruncated(t *testing.T) {
	log := testLog(t, time.Unix(7, 0).UTC())
	p := testPayload()
	for i := 0; i < 3; i++ {
		if err := log.Append(EventSend, p); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(log.Path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
	if err := os.WriteFile(log.Path, []byte(lines[0]+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(log.Path, log.Key); err == nil || !strings.Contains(err.Error(), "tip") {
		t.Fatalf("head-truncation must fail tip check, got %v", err)
	}
}

func TestVerifyAcceptsOneRecordCrashWindow(t *testing.T) {
	log := testLog(t, time.Unix(10, 0).UTC())
	p := testPayload()
	if err := log.Append(EventSend, p); err != nil {
		t.Fatal(err)
	}
	prevTip, err := os.ReadFile(HeadPath(log.Path))
	if err != nil {
		t.Fatal(err)
	}
	if err := log.Append(EventSend, p); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(HeadPath(log.Path), prevTip, 0o600); err != nil {
		t.Fatal(err)
	}
	n, err := Verify(log.Path, log.Key)
	if err != nil {
		t.Fatalf("crash window must verify: %v", err)
	}
	if n != 2 {
		t.Fatalf("got %d records, want 2", n)
	}
	if err := log.Append(EventSend, p); err != nil {
		t.Fatal(err)
	}
	n, err = Verify(log.Path, log.Key)
	if err != nil {
		t.Fatalf("next append must repair tip: %v", err)
	}
	if n != 3 {
		t.Fatalf("got %d records, want 3", n)
	}
	tip, err := readTip(HeadPath(log.Path))
	if err != nil {
		t.Fatal(err)
	}
	if tip.Seq != 3 {
		t.Fatalf("repaired tip seq %d, want 3", tip.Seq)
	}
}

func TestAppendRefusesWhenTipAheadOfLog(t *testing.T) {
	log := testLog(t, time.Unix(11, 0).UTC())
	p := testPayload()
	for i := 0; i < 3; i++ {
		if err := log.Append(EventSend, p); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(log.Path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
	if err := os.WriteFile(log.Path, []byte(lines[0]+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	err = log.Append(EventSend, p)
	if err == nil || !strings.Contains(err.Error(), "truncated") {
		t.Fatalf("append after tail truncation must refuse, got %v", err)
	}
	if _, err := Verify(log.Path, log.Key); err == nil {
		t.Fatal("truncated log must still fail verify")
	}
}

func TestAppendRefusesNonemptyLogWithoutTip(t *testing.T) {
	for _, tc := range []struct {
		name   string
		suffix string
	}{
		{name: "valid log"},
		{name: "blank final line", suffix: "\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			log := testLog(t, time.Unix(12, 0).UTC())
			p := testPayload()
			if err := log.Append(EventSend, p); err != nil {
				t.Fatal(err)
			}
			original, err := os.ReadFile(log.Path)
			if err != nil {
				t.Fatal(err)
			}
			if tc.suffix != "" {
				original = append(original, tc.suffix...)
				if err := os.WriteFile(log.Path, original, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			tipPath := HeadPath(log.Path)
			if err := os.Remove(tipPath); err != nil {
				t.Fatal(err)
			}

			if err := log.Append(EventSend, p); err == nil || !strings.Contains(err.Error(), "tip missing") {
				t.Errorf("append must report the missing tip, got %v", err)
			}
			after, err := os.ReadFile(log.Path)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(after, original) {
				t.Error("append changed the original log")
			}
			if _, err := os.Lstat(tipPath); !os.IsNotExist(err) {
				t.Errorf("tip must remain absent, got %v", err)
			}
		})
	}
}

func TestAppendRejectsInvalidReceiptState(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*testing.T, *Log, []byte)
		want string
	}{
		{
			name: "invalid tip authentication",
			edit: func(t *testing.T, log *Log, raw []byte) {
				tip, err := readTip(HeadPath(log.Path))
				if err != nil {
					t.Fatal(err)
				}
				body, err := json.Marshal(tipFile{Seq: tip.Seq, Hash: tip.Hash, Sig: GenesisPrev})
				if err != nil {
					t.Fatal(err)
				}
				writeReceiptFixture(t, HeadPath(log.Path), body)
			},
			want: "tip signature",
		},
		{
			name: "current tip points to a different hash",
			edit: func(t *testing.T, log *Log, raw []byte) {
				writeReceiptTipFixture(t, log, 2, GenesisPrev)
			},
			want: "tip mismatch",
		},
		{
			name: "lagging tip points to a different hash",
			edit: func(t *testing.T, log *Log, raw []byte) {
				writeReceiptTipFixture(t, log, 1, GenesisPrev)
			},
			want: "tip mismatch",
		},
		{
			name: "tip more than one record behind",
			edit: func(t *testing.T, log *Log, raw []byte) {
				writeReceiptTipFixture(t, log, 0, GenesisPrev)
			},
			want: "tip mismatch",
		},
		{
			name: "tail fails authentication in crash window",
			edit: func(t *testing.T, log *Log, raw []byte) {
				first, tail, _ := bytes.Cut(raw, []byte("\n"))
				writeReceiptTipFixture(t, log, 1, recordHash(first))
				changedTail := bytes.Replace(tail, []byte(EventSend), []byte(EventApply), 1)
				writeReceiptFixture(t, log.Path, bytes.Join([][]byte{first, changedTail}, []byte("\n")))
			},
			want: "signature mismatch",
		},
		{
			name: "tail no longer links to preceding bytes",
			edit: func(t *testing.T, log *Log, raw []byte) {
				first, tail, _ := bytes.Cut(raw, []byte("\n"))
				writeReceiptTipFixture(t, log, 1, recordHash(first))
				writeReceiptFixture(t, log.Path, bytes.Join([][]byte{first, tail}, []byte(" \n")))
			},
			want: "prev_hash mismatch",
		},
		{
			name: "blank final line with valid genesis tip",
			edit: func(t *testing.T, log *Log, raw []byte) {
				writeReceiptTipFixture(t, log, 0, GenesisPrev)
				writeReceiptFixture(t, log.Path, append(raw, '\n'))
			},
			want: "empty line",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			log := testLog(t, time.Unix(12, 0).UTC())
			p := testPayload()
			for i := 0; i < 2; i++ {
				if err := log.Append(EventSend, p); err != nil {
					t.Fatal(err)
				}
			}
			tc.edit(t, log, readReceiptFixture(t, log.Path))
			headPath := HeadPath(log.Path)
			beforeLog := readReceiptFixture(t, log.Path)
			beforeTip := readReceiptFixture(t, headPath)
			if err := log.Append(EventSend, p); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("Append: got %v, want %q", err, tc.want)
			}
			if !bytes.Equal(beforeLog, readReceiptFixture(t, log.Path)) {
				t.Error("Append changed the log")
			}
			if !bytes.Equal(beforeTip, readReceiptFixture(t, headPath)) {
				t.Error("Append changed the tip")
			}
		})
	}
}

func TestAppendGenesisStates(t *testing.T) {
	for _, state := range []string{"zero-byte log", "interrupted genesis", "first-record crash window"} {
		t.Run(state, func(t *testing.T) {
			log := testLog(t, time.Unix(12, 0).UTC())
			p := testPayload()
			want := 1
			switch state {
			case "zero-byte log":
				writeReceiptFixture(t, log.Path, nil)
			case "interrupted genesis":
				writeReceiptTipFixture(t, log, 0, GenesisPrev)
			case "first-record crash window":
				if err := log.Append(EventSend, p); err != nil {
					t.Fatal(err)
				}
				writeReceiptTipFixture(t, log, 0, GenesisPrev)
				if n, err := Verify(log.Path, log.Key); err != nil || n != 1 {
					t.Fatalf("first-record crash window: Verify = %d, %v", n, err)
				}
				want = 2
			}
			if err := log.Append(EventSend, p); err != nil {
				t.Fatal(err)
			}
			if n, err := Verify(log.Path, log.Key); err != nil || n != want {
				t.Fatalf("Verify = %d, %v, want %d receipts", n, err, want)
			}
		})
	}
}

func readReceiptFixture(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func writeReceiptFixture(t *testing.T, path string, raw []byte) {
	t.Helper()
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func writeReceiptTipFixture(t *testing.T, log *Log, seq int, hash string) {
	t.Helper()
	key, err := DeriveMACKey(log.Key)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeTip(HeadPath(log.Path), key, seq, hash); err != nil {
		t.Fatal(err)
	}
}

func TestVerifyAndReadAllRejectBlankLines(t *testing.T) {
	log := testLog(t, time.Unix(8, 0).UTC())
	if err := log.Append(EventSend, testPayload()); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(log.Path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(log.Path, append(raw, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(log.Path, log.Key); err == nil || !strings.Contains(err.Error(), "empty line") {
		t.Fatalf("Verify must reject blank lines, got %v", err)
	}
	if _, err := ReadAll(log.Path); err == nil || !strings.Contains(err.Error(), "empty line") {
		t.Fatalf("ReadAll must reject blank lines, got %v", err)
	}
}

func TestIdentityPrefersConfigThenHostname(t *testing.T) {
	if got := Identity(config.Config{Receipts: config.Receipts{Identity: " pantry-a "}}); got != "pantry-a" {
		t.Fatalf("configured identity: %q", got)
	}
	got := Identity(config.Config{})
	host, err := os.Hostname()
	if err != nil || strings.TrimSpace(host) == "" {
		if got != "agentpantry" {
			t.Fatalf("hostname fallback: %q", got)
		}
		return
	}
	if got != strings.TrimSpace(host) {
		t.Fatalf("default identity: got %q want hostname %q", got, host)
	}
}

func TestHeadPath(t *testing.T) {
	if HeadPath("receipts.jsonl") != "receipts.head" {
		t.Fatalf("HeadPath: %s", HeadPath("receipts.jsonl"))
	}
}

func TestResolvePath(t *testing.T) {
	c := config.Config{}
	cfg := filepath.Join("cfgdir", "config.toml")
	got := ResolvePath(c, cfg)
	if got != filepath.Join("cfgdir", "receipts.jsonl") {
		t.Fatalf("default beside config: %s", got)
	}
	c.Receipts.Path = filepath.Join("var", "receipts.jsonl")
	if ResolvePath(c, cfg) != c.Receipts.Path {
		t.Fatal("explicit path must win")
	}
}

func TestCheckPath(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "receipts.jsonl")
	if err := CheckPath(path, func(string) bool { return true }); err != nil {
		t.Fatal(err)
	}
	if err := CheckPath(path, func(string) bool { return false }); err == nil {
		t.Fatal("unwritable parent of a missing file must fail")
	}
	if err := os.WriteFile(path, []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := CheckPath(path, func(string) bool { return false }); err != nil {
		t.Fatalf("existing regular file must pass: %v", err)
	}
}
