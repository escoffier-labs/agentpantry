package source

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/escoffier-labs/agentpantry/internal/cdpvault"
	"github.com/escoffier-labs/agentpantry/internal/cookie"
	"github.com/escoffier-labs/agentpantry/internal/secret"
	"github.com/escoffier-labs/agentpantry/internal/state"
	"github.com/escoffier-labs/agentpantry/internal/vault"
	"github.com/escoffier-labs/agentpantry/internal/webstorage"
	"github.com/escoffier-labs/agentpantry/internal/wire"
	"github.com/gorilla/websocket"
)

type fixtureKeyProvider struct{}

func (fixtureKeyProvider) Passphrase() (string, error) { return "fixture", nil }

func TestIncompleteCookieObservation(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "Cookies")
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	exec := func(query string) {
		t.Helper()
		if _, err := db.Exec(query); err != nil {
			t.Fatal(err)
		}
	}
	exec(`CREATE TABLE cookies(host_key TEXT, name TEXT, value TEXT, encrypted_value BLOB,
		path TEXT, expires_utc INTEGER, is_secure INTEGER, is_httponly INTEGER, samesite INTEGER)`)
	exec(`INSERT INTO cookies VALUES
		('github.com', 'unreadable', 'fixture', X'', '/', 0, 1, 0, 0),
		('github.com', 'gone', 'fixture', X'', '/', 0, 1, 0, 0),
		('sub.github.com', 'revoked', 'fixture', X'', '/', 0, 1, 0, 0)`)
	v := &vault.LinuxChromium{CookiePath: dbPath, KeyProvider: fixtureKeyProvider{}}
	s := newStorageSyncer(t, &staticStorage{}, new([]int))
	s.Vaults = []CookieReader{v}
	var payloads []wire.Payload
	s.AfterPayload = func(p wire.Payload) { payloads = append(payloads, p) }
	sync := func() {
		t.Helper()
		if err := s.SyncOnce(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	key := func(host, name string) string {
		return cookie.Key(cookie.Cookie{Host: host, Name: name, Path: "/"})
	}
	sync()
	exec(`DELETE FROM cookies WHERE name = 'gone'`)
	exec(`UPDATE cookies SET encrypted_value = X'763131' WHERE name != 'gone'`)
	s.Policy.Deny = []string{"sub.github.com"}
	sync()
	deletes := payloads[len(payloads)-1].Cookies.Deletes
	sort.Strings(deletes)
	want := []string{key("github.com", "gone"), key("sub.github.com", "revoked")}
	if !reflect.DeepEqual(deletes, want) {
		t.Errorf("partial read deletes = %q, want %q", deletes, want)
	}
	exec(`DELETE FROM cookies`)
	sync()
	if len(payloads) != 3 || !reflect.DeepEqual(payloads[2].Cookies.Deletes, []string{key("github.com", "unreadable")}) {
		t.Error("complete read did not delete the previously unreadable cookie")
	}
}

func TestIncompleteStorageObservation(t *testing.T) {
	for _, mode := range []string{"closed", "no_websocket", "page_failure", "storage_denied", "malformed_entry", "cap", "policy_revoked"} {
		t.Run(mode, func(t *testing.T) {
			var cycle atomic.Int32
			mux := http.NewServeMux()
			mux.HandleFunc("/json", func(w http.ResponseWriter, r *http.Request) {
				pages := []map[string]string{}
				if cycle.Load() != 1 || (mode != "closed" && mode != "policy_revoked") {
					page := map[string]string{"type": "page"}
					if cycle.Load() != 1 || mode != "no_websocket" {
						page["webSocketDebuggerUrl"] = "ws://" + r.Host + "/page"
					}
					pages = append(pages, page)
				}
				_ = json.NewEncoder(w).Encode(pages)
			})
			mux.HandleFunc("/page", func(w http.ResponseWriter, r *http.Request) {
				upgrader := websocket.Upgrader{}
				conn, err := upgrader.Upgrade(w, r, nil)
				if err != nil {
					return
				}
				defer conn.Close()
				var cmd struct{ ID int }
				if conn.ReadJSON(&cmd) != nil {
					return
				}
				capture := map[string]any{"o": "https://github.com", "e": [][2]string{}}
				switch cycle.Load() {
				case 0:
					capture["e"] = [][2]string{{"keep", "fixture"}}
				case 1:
					switch mode {
					case "page_failure":
						_ = conn.WriteJSON(map[string]any{"id": cmd.ID, "error": map[string]int{"code": -32000}})
						return
					case "storage_denied":
						delete(capture, "e")
					case "malformed_entry":
						capture["e"] = [][]any{{"bad", nil}}
					case "cap":
						capture["e"] = [][2]string{{"keep", strings.Repeat("x", 256*1024+1)}, {"new", "fixture"}}
					}
				}
				raw, _ := json.Marshal(capture)
				_ = conn.WriteJSON(map[string]any{
					"id": cmd.ID, "result": map[string]any{"result": map[string]string{"value": string(raw)}},
				})
			})
			server := httptest.NewServer(mux)
			defer server.Close()
			ctx := t.Context()
			s := newStorageSyncer(t, &cdpvault.CDP{BaseURL: server.URL}, new([]int))
			var payloads []wire.Payload
			s.AfterPayload = func(p wire.Payload) { payloads = append(payloads, p) }
			key := webstorage.Key(webstorage.Item{Origin: "https://github.com", Key: "keep"})
			for i := int32(0); i < 3; i++ {
				cycle.Store(i)
				if i == 1 && mode == "policy_revoked" {
					s.Policy.Deny = []string{"github.com"}
				}
				if err := s.SyncOnce(ctx); err != nil {
					t.Fatal(err)
				}
				switch {
				case i == 0:
					if len(payloads) != 1 || len(payloads[0].Storage.Upserts) != 1 {
						t.Fatal("initial observation did not send the fixture")
					}
				case i == 1 && mode == "policy_revoked":
					if len(payloads) != 2 || !slices.Equal(payloads[1].Storage.Deletes, []string{key}) {
						t.Fatal("domain denial did not delete the previously synced item")
					}
				case i == 1:
					for _, p := range payloads {
						if len(p.Storage.Deletes) != 0 {
							t.Error("incomplete observation emitted a delete")
						}
					}
					if mode == "cap" && (len(payloads) != 2 || len(payloads[1].Storage.Upserts) != 1 || payloads[1].Storage.Upserts[0].Key != "new") {
						t.Error("cap suppressed an observed upsert")
					}
				}
			}
			if mode == "policy_revoked" {
				if len(payloads) != 2 {
					t.Error("domain denial sent a duplicate delete")
				}
				return
			}
			last := payloads[len(payloads)-1]
			if !slices.Contains(last.Storage.Deletes, key) {
				t.Error("complete empty observation did not delete the retained item")
			}
		})
	}
}

type partialCookieReader struct {
	cookies    []cookie.Cookie
	unreadable map[string]struct{}
}

func (r *partialCookieReader) ReadCookies(context.Context) ([]cookie.Cookie, error) {
	return r.cookies, nil
}

func (r *partialCookieReader) ReadCookiesWithUnreadable(context.Context) ([]cookie.Cookie, map[string]struct{}, error) {
	return r.cookies, r.unreadable, nil
}

type partialStorageReader struct {
	staticStorage
	coverage map[string]struct{}
}

func (r *partialStorageReader) ReadStorageWithCoverage(context.Context) ([]webstorage.Item, map[string]struct{}, error) {
	return r.items, r.coverage, r.err
}

func TestBrowserDeletionBaseline(t *testing.T) {
	for _, mode := range []string{"reconnect", "restart", "restart_before_partial", "failed_delete", "deny"} {
		t.Run(mode, func(t *testing.T) {
			const origin = "https://github.com"
			const coveredOrigin = "https://sub.github.com"
			const value = "private-browser-value-fixture"
			keepCookie := cookie.Cookie{Host: "github.com", Name: "keep", Path: "/", Value: value}
			goneCookie := cookie.Cookie{Host: "github.com", Name: "gone", Path: "/", Value: value}
			keepItem := webstorage.Item{Origin: origin, Key: "keep", Value: value}
			goneItem := webstorage.Item{Origin: coveredOrigin, Key: "gone", Value: value}
			keepCookieKey, keepItemKey := cookie.Key(keepCookie), webstorage.Key(keepItem)
			cookies := &partialCookieReader{cookies: []cookie.Cookie{keepCookie, goneCookie}}
			storage := &partialStorageReader{staticStorage: staticStorage{items: []webstorage.Item{keepItem, goneItem}}}
			otherCookies := &partialCookieReader{}
			otherStorage := &partialStorageReader{}
			path := filepath.Join(t.TempDir(), "state.json")
			binding := testBinding(t, path)
			// Matching state written before browser deletion keys were added.
			if err := state.Save(path, state.State{Binding: &binding}); err != nil {
				t.Fatal(err)
			}
			var payloads []wire.Payload
			newSyncer := func() *Syncer {
				s := newStorageSyncer(t, storage, new([]int))
				s.StatePath, s.Binding = path, binding
				s.Vaults = []CookieReader{cookies, otherCookies}
				s.Storage = []StorageReader{storage, otherStorage, &staticStorage{}}
				s.AfterPayload = func(p wire.Payload) { payloads = append(payloads, p) }
				t.Cleanup(func() { _ = s.Close() })
				return s
			}
			s := newSyncer()
			sync := func() {
				t.Helper()
				if err := s.SyncOnce(t.Context()); err != nil {
					t.Fatal(err)
				}
			}
			restart := func() {
				t.Helper()
				if err := s.Close(); err != nil {
					t.Fatal(err)
				}
				s = newSyncer()
			}
			assertDeletes := func(cookies, items []string) {
				t.Helper()
				if len(payloads) != 1 {
					t.Fatalf("got %d frames, want one delete frame", len(payloads))
				}
				p := payloads[0]
				if len(p.Cookies.Upserts)+len(p.Storage.Upserts) != 0 || !slices.Equal(p.Cookies.Deletes, cookies) || !slices.Equal(p.Storage.Deletes, items) {
					t.Fatalf("got cookie deletes %q and storage deletes %q, want %q and %q, with no upserts", p.Cookies.Deletes, p.Storage.Deletes, cookies, items)
				}
				payloads = nil
			}

			sync()
			if len(payloads) != 1 || len(payloads[0].Cookies.Upserts) != 2 || len(payloads[0].Storage.Upserts) != 2 {
				t.Fatal("initial sync did not upsert the fixtures")
			}
			payloads = nil
			if mode == "restart_before_partial" {
				restart()
			}
			cookies.cookies = nil
			otherCookies.unreadable = map[string]struct{}{
				keepCookieKey: {},
				cookie.Key(cookie.Cookie{Host: "github.com", Name: "never-exported", Path: "/"}): {},
			}
			storage.items = nil
			storage.coverage = map[string]struct{}{origin: {}, coveredOrigin: {}}
			otherStorage.coverage = map[string]struct{}{coveredOrigin: {}}
			sync()
			assertDeletes([]string{cookie.Key(goneCookie)}, []string{webstorage.Key(goneItem)})

			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(raw), value) {
				t.Fatal("source state contains a browser value")
			}
			var persisted state.State
			if err := json.Unmarshal(raw, &persisted); err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(persisted.ExportedCookieKeys, []string{keepCookieKey}) || !slices.Equal(persisted.ExportedStorageKeys, []string{keepItemKey}) {
				t.Fatal("state should contain only the delivered, unresolved deletion keys")
			}
			switch mode {
			case "restart":
				restart()
			default:
				s.Reset()
			}
			sync()
			if len(payloads) != 0 {
				t.Fatal("incomplete observation after reconnect emitted a payload")
			}

			if mode == "deny" {
				s.Policy.Deny = []string{"github.com"}
			} else {
				otherCookies.unreadable = nil
				otherStorage.coverage = storage.coverage
			}
			if mode == "failed_delete" {
				out := s.Out
				failure := errors.New("fixture write failure")
				s.Out = errWriter{err: failure}
				if err := s.SyncOnce(t.Context()); !errors.Is(err, failure) {
					t.Fatalf("got %v, want failed stream write", err)
				}
				s.Out = out
				restart()
			}
			sync()
			assertDeletes([]string{keepCookieKey}, []string{keepItemKey})
			sync()
			if len(payloads) != 0 {
				t.Fatal("committed deletions were repeated")
			}
		})
	}
}

func TestOversizedBrowserBaselineBlocksSend(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	storage := &staticStorage{items: []webstorage.Item{{Origin: "https://github.com", Key: strings.Repeat("k", state.MaxStateBytes)}}}
	var sent []int
	s := newStorageSyncer(t, storage, &sent)
	s.StatePath, s.Binding = path, testBinding(t, path)
	t.Cleanup(func() { _ = s.Close() })
	if err := s.SyncOnce(t.Context()); err == nil || !strings.Contains(err.Error(), "source state exceeds 4 MiB limit") {
		t.Fatalf("expected the state size limit, got %v", err)
	}
	if s.Out.(*bytes.Buffer).Len() != 0 {
		t.Fatal("oversized state reached the stream")
	}
}

func TestOversizedStorageDoesNotStarveSecretRevocation(t *testing.T) {
	const origin = "https://github.com"
	keep := webstorage.Item{Origin: origin, Key: "keep"}
	small := webstorage.Item{Origin: origin, Key: "small"}
	huge := webstorage.Item{Origin: origin, Key: strings.Repeat("\x01", state.MaxStateBytes/6)}
	path := filepath.Join(t.TempDir(), "state.json")
	reader := &staticStorage{items: []webstorage.Item{keep}}
	s := newStorageSyncer(t, reader, new([]int))
	s.StatePath, s.Binding = path, testBinding(t, path)
	s.Secrets = []SecretReader{fakeSecrets{ss: []secret.Secret{{Name: "OLD", Value: "fixture"}}}}
	t.Cleanup(func() { _ = s.Close() })
	out := s.Out.(*bytes.Buffer)
	if err := s.SyncOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	out.Reset()

	reader.items = []webstorage.Item{huge, small}
	s.Secrets = nil
	if err := s.SyncOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	p := decodePayload(t, out)
	if !slices.Equal(p.Secrets.Deletes, []string{"OLD"}) || !slices.Equal(p.Storage.Upserts, []webstorage.Item{small}) || len(p.Storage.Deletes) != 0 {
		t.Fatal("oversized key interfered with the revocation, admissible upsert, or prior browser authority")
	}
	if err := s.SyncOnce(t.Context()); err == nil || !strings.Contains(err.Error(), "source state exceeds 4 MiB limit") {
		t.Fatalf("expected an oversized-only diagnostic, got %v", err)
	}
	if out.Len() != 0 {
		t.Fatal("oversized-only cycle sent a frame")
	}
	st, err := state.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(st.ExportedStorageKeys, []string{webstorage.Key(keep), webstorage.Key(small)}) || len(st.Tombstones) != 1 || st.Tombstones[0].Name != "OLD" {
		t.Fatal("state lost prior authority or recorded an omitted key")
	}

	// An absent storage reader is not evidence of absence. A later complete
	// observation can still revoke the key retained through the oversized read.
	s.Storage = nil
	s.Reset()
	if err := s.SyncOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	p = decodePayload(t, out)
	if len(p.Storage.Deletes) != 0 {
		t.Fatal("an unconfigured storage reader authorized deletes")
	}
	reader.items = []webstorage.Item{small}
	s.Storage = []StorageReader{reader}
	if err := s.SyncOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	p = decodePayload(t, out)
	if !slices.Equal(p.Storage.Deletes, []string{webstorage.Key(keep)}) {
		t.Fatal("complete observation failed to delete the previously retained key")
	}
}

func TestCapacityFallbackSendsRevocationsWithoutAdvancingBaseline(t *testing.T) {
	for _, mode := range []string{"crowded-baseline", "oversized-frame"} {
		t.Run(mode, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "state.json")
			reader := &staticStorage{}
			s := newStorageSyncer(t, reader, new([]int))
			s.StatePath, s.Binding = path, testBinding(t, path)
			t.Cleanup(func() { _ = s.Close() })
			st := state.State{Binding: &s.Binding, ExportedSecrets: []string{"OLD"}}
			if mode == "crowded-baseline" {
				// A legacy writer could fill the file without leaving room
				// to turn one exported name into its larger tombstone.
				item := webstorage.Item{Origin: "https://github.com", Key: "legacy"}
				st.ExportedStorageKeys = []string{webstorage.Key(item)}
				if err := state.Save(path, st); err != nil {
					t.Fatal(err)
				}
				info, err := os.Stat(path)
				if err != nil {
					t.Fatal(err)
				}
				st.ExportedStorageKeys[0] += strings.Repeat("k", state.MaxStateBytes-int(info.Size()))
				s.Storage = nil
			} else {
				reader.items = []webstorage.Item{{Origin: "https://github.com", Key: "fits-state", Value: strings.Repeat("v", 8<<20)}}
			}
			if err := state.Save(path, st); err != nil {
				t.Fatal(err)
			}
			if err := s.SyncOnce(t.Context()); err != nil {
				t.Fatal(err)
			}
			p := decodePayload(t, s.Out.(*bytes.Buffer))
			if !slices.Equal(p.Secrets.Deletes, []string{"OLD"}) || !p.Storage.IsEmpty() {
				t.Fatal("capacity fallback did not send a revocation-only frame")
			}
			got, err := state.Load(path)
			if err != nil || !slices.Equal(got.ExportedSecrets, st.ExportedSecrets) || !slices.Equal(got.ExportedStorageKeys, st.ExportedStorageKeys) {
				t.Fatal("fallback changed prior deletion authority")
			}
		})
	}
}

type frameWriteFunc func([]byte) (int, error)

func (f frameWriteFunc) Write(p []byte) (int, error) { return f(p) }

func TestReconnectAfterFrameAndStateFailure(t *testing.T) {
	for _, mode := range []string{"save-failure", "partial-write", "full-write-with-error", "short-write"} {
		t.Run(mode, func(t *testing.T) {
			const value = "synthetic-value-not-for-state"
			item := webstorage.Item{Origin: "https://github.com", Key: "new", Value: value}
			c := cookie.Cookie{Host: "github.com", Name: "new", Path: "/", Value: value}
			path := filepath.Join(t.TempDir(), "state.json")
			reader := &staticStorage{items: []webstorage.Item{item}}
			cookies := &partialCookieReader{cookies: []cookie.Cookie{c}}
			s := newStorageSyncer(t, reader, new([]int))
			s.StatePath, s.Binding = path, testBinding(t, path)
			s.Vaults = []CookieReader{cookies}
			s.Secrets = []SecretReader{fakeSecrets{ss: []secret.Secret{{Name: "NEW", Value: value}}}}
			t.Cleanup(func() { _ = s.Close() })
			if err := state.Save(path, state.State{Binding: &s.Binding}); err != nil {
				t.Fatal(err)
			}
			var out bytes.Buffer
			calls := 0
			failure := errors.New("fixture write failure")
			s.Out = frameWriteFunc(func(p []byte) (int, error) {
				calls++
				if calls == 1 {
					return out.Write(p)
				}
				switch mode {
				case "partial-write":
					n, _ := out.Write(p[:len(p)/2])
					return n, failure
				case "full-write-with-error":
					n, _ := out.Write(p)
					return n, failure
				case "short-write":
					return out.Write(p[:len(p)/2])
				}
				if err := os.Rename(path, path+".old"); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(path, 0700); err != nil {
					t.Fatal(err)
				}
				return out.Write(p)
			})
			err := s.SyncOnce(t.Context())
			switch mode {
			case "partial-write":
				if err != failure {
					t.Fatalf("expected known stream failure, got %v", err)
				}
			case "full-write-with-error":
				if !errors.Is(err, failure) || !strings.Contains(err.Error(), "delivery uncertain") {
					t.Fatalf("expected ambiguous delivery, got %v", err)
				}
			case "short-write":
				if !errors.Is(err, io.ErrShortWrite) {
					t.Fatalf("expected short write, got %v", err)
				}
			case "save-failure":
				if err == nil || !strings.Contains(err.Error(), "persist source state") {
					t.Fatalf("expected state save failure, got %v", err)
				}
			}
			if mode == "save-failure" {
				p := decodePayload(t, &out)
				if len(p.Cookies.Upserts) != 1 || len(p.Storage.Upserts) != 1 || len(p.Secrets.Upserts) != 1 {
					t.Fatal("save failed before the complete frame was written")
				}
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(path+".old", path); err != nil {
					t.Fatal(err)
				}
			}
			out.Reset()
			s.Out = &out
			s.Reset()
			reader.items, cookies.cookies, s.Secrets = nil, nil, nil
			if err := s.SyncOnce(t.Context()); err != nil {
				t.Fatal(err)
			}
			if mode == "save-failure" {
				p := decodePayload(t, &out)
				if !slices.Equal(p.Storage.Deletes, []string{webstorage.Key(item)}) ||
					!slices.Equal(p.Cookies.Deletes, []string{cookie.Key(c)}) || !slices.Equal(p.Secrets.Deletes, []string{"NEW"}) {
					t.Fatal("reconnect lost revocations after a successful stream write")
				}
			}
			if out.Len() != 0 {
				t.Fatal("failed stream write authorized a new deletion")
			}
			raw, err := os.ReadFile(path)
			if err != nil || bytes.Contains(raw, []byte(value)) {
				t.Fatal("state unreadable or contains a value")
			}
		})
	}
}

func TestReconnectDiscardsBrowserKeysFromRejectedState(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	cookies := &partialCookieReader{cookies: []cookie.Cookie{{Host: "github.com", Name: "a", Path: "/"}}}
	storage := &staticStorage{items: []webstorage.Item{{Origin: "https://github.com", Key: "a"}}}
	s := newStorageSyncer(t, storage, new([]int))
	s.StatePath, s.Binding = path, testBinding(t, path)
	s.Vaults = []CookieReader{cookies}
	t.Cleanup(func() { _ = s.Close() })
	if err := s.SyncOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := state.Save(path, state.State{Binding: bindingPtr(testBinding(t, path+".other"))}); err != nil {
		t.Fatal(err)
	}
	cookies.cookies, storage.items = nil, nil
	s.Reset()
	s.AfterPayload = func(p wire.Payload) {
		if len(p.Storage.Deletes) != 0 || len(p.Cookies.Deletes) != 0 {
			t.Error("rejected state authorized browser deletes")
		}
	}
	if err := s.SyncOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func TestCookieReaderRemovedBeforeConfirmation(t *testing.T) {
	c := cookie.Cookie{Host: "github.com", Name: "a", Path: "/"}
	s := newStorageSyncer(t, &staticStorage{}, new([]int))
	s.Vaults = []CookieReader{&partialCookieReader{cookies: []cookie.Cookie{c}}}
	if err := s.SyncOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	s.Vaults = nil
	s.Reset()
	var deletes []string
	s.AfterPayload = func(p wire.Payload) { deletes = append(deletes, p.Cookies.Deletes...) }
	if err := s.SyncOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(deletes) != 0 {
		t.Fatal("removing the reader was treated as confirmation of deletion")
	}
	s.Policy.Deny = []string{"github.com"}
	if err := s.SyncOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(deletes, []string{cookie.Key(c)}) {
		t.Fatal("explicit policy denial did not revoke the retained cookie")
	}
}
