package source

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/escoffier-labs/agentpantry/internal/cookie"
	"github.com/escoffier-labs/agentpantry/internal/policy"
	"github.com/escoffier-labs/agentpantry/internal/secret"
	"github.com/escoffier-labs/agentpantry/internal/state"
	"github.com/escoffier-labs/agentpantry/internal/transport"
	"github.com/escoffier-labs/agentpantry/internal/webstorage"
	"github.com/escoffier-labs/agentpantry/internal/wire"
	"github.com/fsnotify/fsnotify"
)

// CookieReader yields a complete inventory on success unless it also reports
// unreadable slots.
type CookieReader interface {
	ReadCookies(ctx context.Context) ([]cookie.Cookie, error)
}

type cookieReaderWithUnreadable interface {
	ReadCookiesWithUnreadable(context.Context) ([]cookie.Cookie, map[string]struct{}, error)
}

// SecretReader yields the current secrets from one source.
type SecretReader interface {
	ReadSecrets(ctx context.Context) ([]secret.Secret, error)
}

// KindedSecretReader is an optional extension of SecretReader. A reader that
// implements it names itself (for example "secrets_dir" or "keepass") so a
// secret name collision can say which sources produced the name.
type KindedSecretReader interface {
	SecretReader
	Kind() string
}

// StorageReader yields a complete inventory on success unless it also reports
// which origins it fully observed.
type StorageReader interface {
	ReadStorage(ctx context.Context) ([]webstorage.Item, error)
}

type storageReaderWithCoverage interface {
	ReadStorageWithCoverage(context.Context) ([]webstorage.Item, map[string]struct{}, error)
}

// Syncer turns successive vault, secret, and localStorage reads into sealed
// payload frames.
type Syncer struct {
	Vaults       []CookieReader
	Secrets      []SecretReader
	Storage      []StorageReader
	Policy       policy.Domain
	SecretPolicy policy.Names
	Sealer       *transport.Sealer
	Out          io.Writer

	// StatePath is config-specific status and deletion metadata without values.
	StatePath             string
	Binding               state.Binding
	stateLock             *state.Lock
	lockedPath            string
	lockedBinding         state.Binding
	bindingMismatchWarned bool
	fullResend            bool
	Clock                 state.Clock

	// AfterSync, if set, is called at the end of each successful SyncOnce.
	// sent reports whether a frame was written; cookies/secrets/storage are the
	// upsert counts in that frame (0 when nothing was sent).
	AfterSync func(sent bool, cookies, secrets, storage int)

	// AfterPayload, if set, is called after a non-empty frame is written.
	AfterPayload func(p wire.Payload)

	baselineLoaded bool
	baselineNames  []string
	diskState      state.State
	stateUsable    bool
	cookieKeys     []string
	storageKeys    []string

	prev        cookie.Snapshot
	prevSecrets secret.Snapshot
	prevStorage webstorage.Snapshot
}

// Reset clears the previous snapshots so the next SyncOnce resends full state.
// Used after a (re)connect, since the peer starts a fresh session.
func (s *Syncer) Reset() {
	s.prev = cookie.Snapshot{}
	s.prevSecrets = secret.Snapshot{}
	s.prevStorage = webstorage.Snapshot{}
	s.baselineLoaded = false
	s.baselineNames = nil
	s.fullResend = true
}

// OpenState acquires the writer lease before any source read or network write.
// Call Close at process exit. Reset preserves the lock across reconnects.
func (s *Syncer) OpenState() error {
	if s.stateLock != nil {
		if s.lockedPath != s.StatePath || s.lockedBinding != s.Binding {
			return fmt.Errorf("source state path or identity changed while writer lock is held")
		}
		return nil
	}
	if s.StatePath == "" {
		return nil
	}
	if !s.Binding.Valid() {
		return fmt.Errorf("source state requires a valid identity binding")
	}
	lock, err := state.Acquire(s.StatePath)
	if err != nil {
		return err
	}
	s.stateLock = lock
	s.lockedPath = s.StatePath
	s.lockedBinding = s.Binding
	return nil
}
func (s *Syncer) Close() error {
	if s.stateLock == nil {
		return nil
	}
	err := s.stateLock.Close()
	s.stateLock = nil
	s.cookieKeys = nil
	s.storageKeys = nil
	s.Reset()
	return err
}

// loadBaseline keeps names separate from snapshots. Empty snapshots force every
// current secret to be upserted after startup or reconnect, even an empty value.
func (s *Syncer) loadBaseline() {
	if s.baselineLoaded {
		return
	}
	s.baselineLoaded = true
	s.fullResend = true
	if s.StatePath == "" {
		return
	}
	// Only a matching state file may restore browser deletion authority here.
	s.cookieKeys = nil
	s.storageKeys = nil
	st, err := state.Load(s.StatePath)
	s.stateUsable = err == nil
	if err != nil {
		fmt.Fprintf(os.Stderr, "agentpantry: warning: source state %q could not be loaded; no secret deletion baseline or browser deletion baseline\n", s.StatePath)
		s.diskState = state.State{}
		return
	}
	if st.Binding == nil || *st.Binding != s.Binding {
		if _, statErr := os.Stat(s.StatePath); !os.IsNotExist(statErr) {
			s.stateUsable = false
			if !s.bindingMismatchWarned {
				fmt.Fprintf(os.Stderr, "agentpantry: warning: source state %q identity binding mismatch; no secret deletion baseline or browser deletion baseline\n", s.StatePath)
				s.bindingMismatchWarned = true
			}
		}

		s.diskState = state.State{}
		return
	}
	s.diskState = st
	s.baselineNames = append([]string(nil), st.ExportedSecrets...)
	s.cookieKeys = st.ExportedCookieKeys
	s.storageKeys = st.ExportedStorageKeys
}

// Backoff returns a capped exponential delay for reconnect attempt n (0-based):
// 1s, 2s, 4s, 8s, 16s, then 30s.
func Backoff(attempt int) time.Duration {
	const base = time.Second
	const maxDelay = 30 * time.Second
	if attempt >= 5 {
		return maxDelay
	}
	d := base << attempt
	if d <= 0 || d > maxDelay {
		return maxDelay
	}
	return d
}

// filterSecrets keeps only secrets whose name the policy permits.
func filterSecrets(in []secret.Secret, p policy.Names) []secret.Secret {
	out := in[:0]
	for _, s := range in {
		if p.Permit(s.Name) {
			out = append(out, s)
		}
	}
	return out
}

// readerKind labels reader i for collision reports.
func readerKind(r SecretReader, i int) string {
	if k, ok := r.(KindedSecretReader); ok {
		return k.Kind()
	}
	return fmt.Sprintf("reader#%d", i)
}

// secretCollisions reports every secret name produced more than once, either
// by different readers or repeatedly by one. perReader[i] holds what reader i
// returned and kinds[i] labels it. The result is one human-readable string per
// colliding name, sorted by name, listing the producing reader kinds once per
// occurrence. It carries names and kinds only, never values.
func secretCollisions(perReader [][]secret.Secret, kinds []string) []string {
	owners := make(map[string][]string)
	for i, ss := range perReader {
		for _, s := range ss {
			owners[s.Name] = append(owners[s.Name], kinds[i])
		}
	}
	var names []string
	for name, o := range owners {
		if len(o) > 1 {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	out := make([]string, 0, len(names))
	for _, name := range names {
		// %q keeps a hostile file name or entry title from forging log lines.
		out = append(out, fmt.Sprintf("%q (%s)", name, strings.Join(owners[name], ", ")))
	}
	return out
}

// reconcileBrowserKeys keeps delivered slots until a complete observation or
// policy change permits deletion. A deferred slot can retain a same-session
// comparison value, which never enters the state file or survives Reset.
func reconcileBrowserKeys[T any](delivered []string, current, previous map[string]T, canDelete func(string) bool) (keys, deletes []string) {
	for key := range current {
		keys = append(keys, key)
	}
	for _, key := range delivered {
		if _, observed := current[key]; observed {
			continue
		}
		if canDelete(key) {
			deletes = append(deletes, key)
			continue
		}
		keys = append(keys, key)
		if old, sent := previous[key]; sent {
			current[key] = old
		}
	}
	slices.Sort(keys)
	slices.Sort(deletes)
	return slices.Compact(keys), slices.Compact(deletes)
}

// SyncOnce performs a single read-diff-send cycle.
func (s *Syncer) SyncOnce(ctx context.Context) error {
	if err := s.OpenState(); err != nil {
		return err
	}
	s.loadBaseline()
	var allCookies []cookie.Cookie
	unreadable := make(map[string]struct{})
	for _, v := range s.Vaults {
		var cs []cookie.Cookie
		var err error
		if r, ok := v.(cookieReaderWithUnreadable); ok {
			var skipped map[string]struct{}
			cs, skipped, err = r.ReadCookiesWithUnreadable(ctx)
			for key := range skipped {
				unreadable[key] = struct{}{}
			}
		} else {
			cs, err = v.ReadCookies(ctx)
		}
		if err != nil {
			return err
		}
		for _, c := range cs {
			if s.Policy.Permit(c.Host) {
				allCookies = append(allCookies, c)
			}
		}
	}
	curCookies := cookie.NewSnapshot(allCookies)
	cookieKeys, cookieDeletes := reconcileBrowserKeys(s.cookieKeys, curCookies.Cookies, s.prev.Cookies, func(key string) bool {
		host, _, _ := strings.Cut(key, "\x00")
		_, skipped := unreadable[key]
		return !s.Policy.Permit(host) || (len(s.Vaults) > 0 && !skipped)
	})
	cookieDiff := curCookies.DiffFrom(s.prev)
	cookieDiff.Deletes = cookieDeletes

	var allSecrets []secret.Secret
	perReader := make([][]secret.Secret, 0, len(s.Secrets))
	kinds := make([]string, 0, len(s.Secrets))
	secretsUnavailable := false
	for i, r := range s.Secrets {
		ss, err := r.ReadSecrets(ctx)
		if err != nil {
			secretsUnavailable = true
			break
		}
		perReader = append(perReader, ss)
		kinds = append(kinds, readerKind(r, i))
		allSecrets = append(allSecrets, ss...)
	}

	// Check for duplicate names BEFORE the [secret_names] policy filter, so a
	// collision is reported even when one copy would be filtered out: the
	// ambiguity is in the source configuration and would resurface the moment
	// the policy changes, and last-writer-wins would otherwise pick a value by
	// reader order.
	var collisions []string
	if !secretsUnavailable {
		collisions = secretCollisions(perReader, kinds)
	}

	var secretDiff secret.Diff
	var newDeletes []string
	secretsCommitted := false
	var curSecrets secret.Snapshot
	if len(collisions) > 0 {
		// Same unavailable semantics as a failed read: no secret diff, so the
		// sink keeps what it has and no deletes are sent. Cookies still proceed.
		fmt.Fprintf(os.Stderr, "agentpantry: secret name collision across sources, leaving synced secrets untouched this cycle: %s\n", strings.Join(collisions, "; "))
	} else if secretsUnavailable {
		// A source secrets read failed (e.g. a vanished/unmounted dir). Leave the
		// already-synced secrets on the sink untouched this cycle instead of
		// emitting deletes for everything. Cookies still proceed.
		fmt.Fprintln(os.Stderr, "agentpantry: secrets source unavailable this cycle, leaving synced secrets untouched")
	} else {
		curSecrets = secret.NewSnapshot(filterSecrets(allSecrets, s.SecretPolicy))
		secretDiff = curSecrets.DiffFrom(s.prevSecrets)
		for _, name := range s.baselineNames {
			if _, present := curSecrets.Secrets[name]; !present {
				secretDiff.Deletes = append(secretDiff.Deletes, name)
			}
		}
		newDeletes = append([]string(nil), secretDiff.Deletes...)
		if s.fullResend {
			deleted := map[string]bool{}
			for _, name := range secretDiff.Deletes {
				deleted[name] = true
			}
			for _, tomb := range s.diskState.Tombstones {
				if _, present := curSecrets.Secrets[tomb.Name]; !present && tomb.ExpiresUnix > s.now().Unix() && !deleted[tomb.Name] {
					secretDiff.Deletes = append(secretDiff.Deletes, tomb.Name)
					deleted[tomb.Name] = true
				}
			}
		}
		sort.Strings(secretDiff.Deletes)
		secretsCommitted = true
	}

	var allItems []webstorage.Item
	var coverage []map[string]struct{}
	storageComplete := len(s.Storage) > 0
	for _, r := range s.Storage {
		var items []webstorage.Item
		var err error
		if reader, ok := r.(storageReaderWithCoverage); ok {
			var origins map[string]struct{}
			items, origins, err = reader.ReadStorageWithCoverage(ctx)
			coverage = append(coverage, origins)
		} else {
			items, err = r.ReadStorage(ctx)
		}
		if err != nil {
			storageComplete = false
			allItems = nil
			fmt.Fprintln(os.Stderr, "agentpantry: localStorage source unavailable this cycle")
			break
		}
		allItems = append(allItems, items...)
	}
	permitted := allItems[:0]
	for _, it := range allItems {
		if host, ok := webstorage.OriginHost(it.Origin); ok && s.Policy.Permit(host) {
			permitted = append(permitted, it)
		}
	}
	curStorage := webstorage.NewSnapshot(permitted)
	storageKeys, storageDeletes := reconcileBrowserKeys(s.storageKeys, curStorage.Items, s.prevStorage.Items, func(key string) bool {
		origin, _, _ := strings.Cut(key, "\x00")
		if host, ok := webstorage.OriginHost(origin); !ok || !s.Policy.Permit(host) {
			return true
		}
		if !storageComplete {
			return false
		}
		// Any contributing reader without coverage can still hold the item.
		for _, origins := range coverage {
			if _, complete := origins[origin]; !complete {
				return false
			}
		}
		return true
	})
	storageDiff := curStorage.DiffFrom(s.prevStorage)
	storageDiff.Deletes = storageDeletes

	p := wire.Payload{Cookies: cookieDiff, Secrets: secretDiff, Storage: storageDiff}
	st := s.diskState
	st.ExportedCookieKeys = cookieKeys
	st.ExportedStorageKeys = storageKeys
	droppedTombstones := 0
	now := s.now().Unix()
	st.LastSyncUnix = now
	if !p.IsEmpty() {
		st.LastSentUnix = now
		st.Cookies = len(cookieDiff.Upserts)
		st.Secrets = len(secretDiff.Upserts)
		st.Storage = len(storageDiff.Upserts)
	}
	if secretsCommitted {
		tombs := map[string]state.Tombstone{}
		for _, tomb := range st.Tombstones {
			if _, present := curSecrets.Secrets[tomb.Name]; !present && tomb.ExpiresUnix > now {
				tombs[tomb.Name] = tomb
			}
		}
		for _, name := range newDeletes {
			if _, exists := tombs[name]; !exists {
				tombs[name] = state.Tombstone{Name: name, ExpiresUnix: now + int64(state.TombstoneTTL/time.Second)}
			}
		}
		st.Tombstones = nil
		for _, tomb := range tombs {
			st.Tombstones = append(st.Tombstones, tomb)
		}
		st.Tombstones, droppedTombstones = state.CapTombstones(st.Tombstones)
		st.ExportedSecrets = make([]string, 0, len(curSecrets.Secrets))
		for name := range curSecrets.Secrets {
			st.ExportedSecrets = append(st.ExportedSecrets, name)
		}
		sort.Strings(st.ExportedSecrets)
	}
	// An invalid state file is replaced only after a fully successful secret
	// read. Check the size before sending and publish the state after writing.
	var save func() error
	if s.StatePath != "" && (s.stateUsable || secretsCommitted) {
		binding := s.Binding
		st.Binding = &binding
		var err error
		save, err = state.PrepareSave(s.StatePath, st)
		if err != nil {
			return fmt.Errorf("persist source state: %w", err)
		}
	}

	commitPrev := func() error {
		if save != nil {
			if err := save(); err != nil {
				return fmt.Errorf("persist source state: %w", err)
			}
			s.diskState = st
			s.stateUsable = true
		}
		s.cookieKeys, s.storageKeys = cookieKeys, storageKeys
		state.WarnDroppedTombstones(droppedTombstones)
		s.prev = curCookies
		if secretsCommitted {
			s.prevSecrets = curSecrets
			s.baselineNames = nil
			s.fullResend = false
		}
		s.prevStorage = curStorage
		return nil
	}

	if p.IsEmpty() {
		if err := commitPrev(); err != nil {
			return err
		}
		s.afterSync(false, 0, 0, 0)
		return nil
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return err
	}
	frame, err := s.Sealer.Seal(raw)
	if err != nil {
		return err
	}
	if err := transport.WriteFrame(s.Out, frame); err != nil {
		return err
	}
	if err := commitPrev(); err != nil {
		return err
	}
	s.afterSync(true, len(cookieDiff.Upserts), len(secretDiff.Upserts), len(storageDiff.Upserts))
	if s.AfterPayload != nil {
		s.AfterPayload(p)
	}
	return nil
}

func (s *Syncer) now() time.Time {
	if s.Clock != nil {
		return s.Clock.Now()
	}
	return time.Now()
}

func (s *Syncer) afterSync(sent bool, cookies, secrets, storage int) {
	if s.AfterSync != nil {
		s.AfterSync(sent, cookies, secrets, storage)
	}
}

// Watch runs an initial sync, then re-syncs on debounced events for paths and,
// if resync > 0, on a periodic ticker (covers missed events and file-less cdp
// sources).
func (s *Syncer) Watch(ctx context.Context, paths []string, debounce, resync time.Duration) error {
	w, err := fsnotify.NewWatcher()
	if err != nil {
		return err
	}
	defer w.Close()
	for _, p := range paths {
		if err := w.Add(p); err != nil {
			return err
		}
	}

	if err := s.SyncOnce(ctx); err != nil {
		return err
	}

	var resyncC <-chan time.Time
	if resync > 0 {
		tk := time.NewTicker(resync)
		defer tk.Stop()
		resyncC = tk.C
	}

	var timer *time.Timer
	var timerC <-chan time.Time
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case _, ok := <-w.Events:
			if !ok {
				return nil
			}
			if timer == nil {
				timer = time.NewTimer(debounce)
				timerC = timer.C
			} else {
				timer.Reset(debounce)
			}
		case err, ok := <-w.Errors:
			if !ok {
				return nil
			}
			return err
		case <-timerC:
			if err := s.SyncOnce(ctx); err != nil {
				return err
			}
		case <-resyncC:
			if err := s.SyncOnce(ctx); err != nil {
				return err
			}
		}
	}
}
