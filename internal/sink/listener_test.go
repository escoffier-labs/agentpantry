package sink

import (
	"context"
	"errors"
	"net"
	"sync"
	"testing"
	"time"
)

type acceptResult struct {
	conn net.Conn
	err  error
}
type fakeListener struct {
	results chan acceptResult
	closed  chan struct{}
	once    sync.Once
}

func newFakeListener() *fakeListener {
	return &fakeListener{results: make(chan acceptResult, 4), closed: make(chan struct{})}
}
func (l *fakeListener) Accept() (net.Conn, error) {
	select {
	case r := <-l.results:
		return r.conn, r.err
	case <-l.closed:
		return nil, net.ErrClosed
	}
}
func (l *fakeListener) Close() error   { l.once.Do(func() { close(l.closed) }); return nil }
func (l *fakeListener) Addr() net.Addr { return fakeAddr("fake") }

type fakeAddr string

func (a fakeAddr) Network() string { return "fake" }
func (a fakeAddr) String() string  { return string(a) }

func TestServeListenerRetriesTemporaryAcceptError(t *testing.T) {
	ln := newFakeListener()
	client, server := net.Pipe()
	defer client.Close()
	ln.results <- acceptResult{err: errors.New("temporary accept failure")}
	ln.results <- acceptResult{conn: server}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	var handled sync.WaitGroup
	handled.Add(1)
	go func() { done <- ServeListener(ctx, ln, 1, nil, func(net.Conn) { handled.Done() }) }()
	select {
	case <-time.After(2 * time.Second):
		t.Fatal("handler was not reached after transient Accept error")
	case <-handledDone(&handled):
	}
	cancel()
	_ = ln.Close()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ServeListener did not stop")
	}
}

func handledDone(wg *sync.WaitGroup) <-chan struct{} {
	ch := make(chan struct{})
	go func() { wg.Wait(); close(ch) }()
	return ch
}

func TestServeListenerCancellationClosesAndWaitsForHandler(t *testing.T) {
	ln := newFakeListener()
	client, server := net.Pipe()
	defer client.Close()
	ln.results <- acceptResult{conn: server}
	ctx, cancel := context.WithCancel(context.Background())
	started, exited := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- ServeListener(ctx, ln, 1, nil, func(c net.Conn) { close(started); var b [1]byte; _, _ = c.Read(b[:]); close(exited) })
	}()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("handler did not start")
	}
	cancel()
	select {
	case <-exited:
	case <-time.After(2 * time.Second):
		t.Fatal("connection was not closed on cancellation")
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("cancellation must return nil, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ServeListener did not return after its handler exited")
	}
}

// A handler that is still running must hold ServeListener open: the caller
// closes the surfaces as soon as it returns.
func TestServeListenerDoesNotReturnWhileHandlerRuns(t *testing.T) {
	ln := newFakeListener()
	client, server := net.Pipe()
	defer client.Close()
	ln.results <- acceptResult{conn: server}
	ctx, cancel := context.WithCancel(context.Background())
	started, release := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- ServeListener(ctx, ln, 1, nil, func(net.Conn) { close(started); <-release })
	}()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("handler did not start")
	}
	cancel()
	select {
	case <-done:
		t.Fatal("ServeListener returned while its handler was still running")
	case <-time.After(200 * time.Millisecond):
	}
	close(release)
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("cancellation must return nil, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ServeListener did not return after its handler exited")
	}
}

func TestServeListenerRejectsInvalidLimit(t *testing.T) {
	if err := ServeListener(context.Background(), newFakeListener(), 0, nil, func(net.Conn) {}); err == nil {
		t.Fatal("limit 0 must fail")
	}
	if err := ServeListener(context.Background(), newFakeListener(), -1, nil, func(net.Conn) {}); err == nil {
		t.Fatal("negative limit must fail")
	}
}
