package test

import (
	"context"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/escoffier-labs/agentpantry/internal/policy"
	"github.com/escoffier-labs/agentpantry/internal/sink"
	"github.com/escoffier-labs/agentpantry/internal/source"
	"github.com/escoffier-labs/agentpantry/internal/transport"
	"github.com/escoffier-labs/agentpantry/internal/webstorage"
	"github.com/escoffier-labs/agentpantry/internal/wire"
)

type fixtureStorage []webstorage.Item

func (r fixtureStorage) ReadStorage(context.Context) ([]webstorage.Item, error) { return r, nil }

func TestOversizedPayloadArrivesInSeveralFrames(t *testing.T) {
	items := fixtureStorage{
		{Origin: "https://example.com", Key: "first", Value: strings.Repeat(`"`, 3<<20)},
		{Origin: "https://example.com", Key: "second", Value: strings.Repeat("b", 3<<20)},
	}
	key := make([]byte, 32)
	pr, pw := newPipe()
	defer pr.Close()
	defer pw.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var applied []wire.Payload
	done := make(chan error, 1)
	go func() {
		defer pr.Close()
		salt, err := transport.RecvSalt(pr)
		if err != nil {
			done <- err
			return
		}
		opener, err := transport.NewOpener(key, salt)
		if err != nil {
			done <- err
			return
		}
		srv := sink.Server{Opener: opener, AfterApply: func(p wire.Payload) { applied = append(applied, p) }}
		done <- srv.Serve(ctx, pr)
	}()
	salt, err := transport.SendSalt(pw)
	if err != nil {
		t.Fatal(err)
	}
	sealer, err := transport.NewSealer(key, salt)
	if err != nil {
		t.Fatal(err)
	}
	var sent []wire.Payload
	s := source.Syncer{
		Storage:      []source.StorageReader{items},
		Policy:       policy.Domain{Allow: []string{"example.com"}},
		Sealer:       sealer,
		Out:          pw,
		AfterPayload: func(p wire.Payload) { sent = append(sent, p) },
	}
	if err := s.SyncOnce(ctx); err != nil {
		t.Fatal(err)
	}
	_ = pw.Close()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("sink never finished reading the frames")
	}
	if len(sent) != 2 || !reflect.DeepEqual(sent, applied) {
		t.Fatalf("send/apply hooks disagree or did not split: sent %d, applied %d", len(sent), len(applied))
	}
	got := map[string]string{}
	for _, p := range applied {
		for _, item := range p.Storage.Upserts {
			got[item.Key] = item.Value
		}
	}
	for _, item := range items {
		if got[item.Key] != item.Value {
			t.Fatalf("sink did not receive the full value for %q", item.Key)
		}
	}
}
