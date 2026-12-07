package source

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/escoffier-labs/agentpantry/internal/cdpvault"
	"github.com/escoffier-labs/agentpantry/internal/cookie"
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
