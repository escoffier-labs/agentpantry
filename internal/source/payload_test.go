package source

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/escoffier-labs/agentpantry/internal/secret"
	"github.com/escoffier-labs/agentpantry/internal/transport"
	"github.com/escoffier-labs/agentpantry/internal/wire"
)

type failAfterFirstFrame struct {
	writes int
	err    error
}

func (w *failAfterFirstFrame) Write(p []byte) (int, error) {
	w.writes++
	if w.writes > 2 {
		return 0, w.err
	}
	return len(p), nil
}

func TestSplitPayloadCommitWaitsForAllFrames(t *testing.T) {
	sealer, _ := transport.NewSealer(make([]byte, 32), make([]byte, 16))
	broken := &failAfterFirstFrame{err: errors.New("write failed")}
	var hooks int
	s := Syncer{Sealer: sealer, Out: broken, AfterPayload: func(wire.Payload) { hooks++ }}
	value := strings.Repeat("x", 5<<20)
	s.Secrets = []SecretReader{fakeSecrets{ss: []secret.Secret{{Name: "a", Value: value}, {Name: "b", Value: value}}}}
	if err := s.SyncOnce(context.Background()); !errors.Is(err, broken.err) || hooks != 1 || len(s.prevSecrets.Secrets) != 0 {
		t.Fatalf("first write should fire its hook without committing the snapshots, got %v and %d hooks", err, hooks)
	}
	s.Out = io.Discard
	if err := s.SyncOnce(context.Background()); err != nil || hooks != 3 || len(s.prevSecrets.Secrets) != 2 {
		t.Fatalf("retry should resend both chunks and commit, got %v and %d cumulative hooks", err, hooks)
	}
}

func TestOversizedSingleItemPreservesPreviouslySentValue(t *testing.T) {
	sealer, _ := transport.NewSealer(make([]byte, 32), make([]byte, 16))
	var upserts int
	s := Syncer{Sealer: sealer, Out: io.Discard, AfterPayload: func(p wire.Payload) { upserts += len(p.Secrets.Upserts) }}
	ctx := context.Background()
	s.Secrets = []SecretReader{fakeSecrets{ss: []secret.Secret{{Name: "old", Value: "original"}}}}
	if err := s.SyncOnce(ctx); err != nil {
		t.Fatal(err)
	}
	oversized := strings.Repeat("x", 8<<20)
	s.Secrets = []SecretReader{fakeSecrets{ss: []secret.Secret{
		{Name: "old", Value: oversized}, {Name: "new", Value: oversized}, {Name: "fits", Value: "fixture"},
	}}}
	if err := s.SyncOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if len(s.prevSecrets.Secrets) != 2 || s.prevSecrets.Secrets["old"].Value != "original" || upserts != 2 {
		t.Fatal("oversized secrets should leave the prior snapshot entries intact")
	}
}
