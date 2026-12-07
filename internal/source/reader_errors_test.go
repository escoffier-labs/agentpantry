package source

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/escoffier-labs/agentpantry/internal/cookie"
	"github.com/escoffier-labs/agentpantry/internal/policy"
	"github.com/escoffier-labs/agentpantry/internal/secret"
	"github.com/escoffier-labs/agentpantry/internal/transport"
	"github.com/escoffier-labs/agentpantry/internal/webstorage"
)

type failingVault struct{ err error }

func (v failingVault) ReadCookies(context.Context) ([]cookie.Cookie, error) { return nil, v.err }

func TestCookieReadFailureLeavesCookiesAndSendsOtherDiffs(t *testing.T) {
	const marker = "private-reader-error-text"
	cause := errors.New(marker)
	readErr := fmt.Errorf("read failed: %w", cause)
	sealer, _ := transport.NewSealer(make([]byte, 32), make([]byte, 16))
	var buf bytes.Buffer
	vault := fakeVault{cs: []cookie.Cookie{{Host: "example.com", Name: "sid", Value: "fixture"}}}
	storage := &staticStorage{items: []webstorage.Item{{Origin: "https://example.com", Key: "k", Value: "fixture"}}}
	s := Syncer{
		Vaults: []CookieReader{vault},
		Policy: policy.Domain{Allow: []string{"example.com"}},
		Sealer: sealer,
		Out:    &buf,
	}
	ctx := context.Background()
	if err := s.SyncOnce(ctx); err != nil {
		t.Fatal(err)
	}
	buf.Reset()
	s.Vaults = []CookieReader{fakeVault{}, failingVault{readErr}}
	s.Secrets = []SecretReader{fakeSecrets{ss: []secret.Secret{{Name: "fixture", Value: "example"}}}}
	s.Storage = []StorageReader{storage}
	err := s.SyncOnce(ctx)
	if !errors.Is(err, ErrSourceUnavailable) || !errors.Is(err, readErr) || strings.Contains(err.Error(), marker) {
		t.Fatal("expected a sanitized error that still wraps the read failure")
	}
	p := decodePayload(t, &buf)
	if !p.Cookies.IsEmpty() || len(p.Secrets.Upserts) != 1 || len(p.Storage.Upserts) != 1 {
		t.Fatal("expected only secret and storage changes during cookie read failure")
	}
	s.Vaults = []CookieReader{vault}
	if err := s.SyncOnce(ctx); err != nil || buf.Len() != 0 {
		t.Fatalf("recovering with the same contents should send nothing, got %v and %d bytes", err, buf.Len())
	}
}

func TestWatchContinuesAfterInitialCookieReadFailure(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	calls := 0
	s := Syncer{Vaults: []CookieReader{cookieReaderFunc(func(context.Context) ([]cookie.Cookie, error) {
		calls++
		if calls == 1 {
			return nil, errors.New("unavailable")
		}
		cancel()
		return nil, nil
	})}}
	if err := s.Watch(ctx, nil, 0, 10*time.Millisecond); !errors.Is(err, context.Canceled) || calls != 2 {
		t.Fatalf("Watch returned %v after %d reads", err, calls)
	}
}

type cookieReaderFunc func(context.Context) ([]cookie.Cookie, error)

func (f cookieReaderFunc) ReadCookies(ctx context.Context) ([]cookie.Cookie, error) { return f(ctx) }

func TestDescribeReadErrorOmitsWrappedErrorText(t *testing.T) {
	const marker = "private-reader-error-text"
	err := fmt.Errorf("%s: %w", marker, errors.New(marker))
	if got := describeReadError("reader#1", err); got != "reader#1: read failed (*errors.errorString)" || strings.Contains(got, marker) {
		t.Fatal("expected reader name and innermost type without any error text")
	}
}

func TestDescribeReadErrorFollowsJoinedPrimaryError(t *testing.T) {
	primary := fmt.Errorf("read: %w", errors.New("private-reader-error-text"))
	if got := describeReadError("reader#1", errors.Join(primary, errors.New("cleanup"))); got != "reader#1: read failed (*errors.errorString)" {
		t.Fatal("expected the joined error's primary leaf type")
	}
}
