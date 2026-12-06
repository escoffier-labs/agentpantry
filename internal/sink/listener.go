package sink

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"time"
)

// handlerDrainTimeout bounds how long shutdown waits for in-flight handlers
// after closing their connections. A handler in the middle of applying a
// payload finishes that apply before it sees the closed connection, so the
// bound has to cover one full apply. The caller closes the surfaces once
// ServeListener returns.
const handlerDrainTimeout = 30 * time.Second

// acceptBackoffMax caps the retry delay after a failed Accept.
const acceptBackoffMax = time.Second

// ServeListener gates accepted connections before invoking any protocol handler.
// The authorization lookup limiter is independent of this connection bound.
func ServeListener(ctx context.Context, ln net.Listener, limit int, authorize func(context.Context, net.Conn) error, handle func(net.Conn)) error {
	if limit < 1 {
		return fmt.Errorf("connection limit must be at least 1, got %d", limit)
	}
	slots := make(chan struct{}, limit)
	var mu sync.Mutex
	connections := make(map[net.Conn]struct{})
	var handlers sync.WaitGroup
	stopWatch := make(chan struct{})
	closeConnections := func() {
		mu.Lock()
		defer mu.Unlock()
		for conn := range connections {
			_ = conn.Close()
		}
	}
	go func() {
		select {
		case <-ctx.Done():
			_ = ln.Close()
			closeConnections()
		case <-stopWatch:
		}
	}()
	shutdown := func() {
		close(stopWatch)
		_ = ln.Close()
		closeConnections()
		done := make(chan struct{})
		go func() { handlers.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(handlerDrainTimeout):
			fmt.Fprintf(os.Stderr, "agentpantry: sink: handlers still running %s after shutdown; an apply may be cut short\n", handlerDrainTimeout)
		}
	}
	backoff := 5 * time.Millisecond
	acceptWarned := false
	for {
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
			shutdown()
			return nil
		}
		conn, err := ln.Accept()
		if err != nil {
			<-slots
			if ctx.Err() != nil {
				shutdown()
				return nil
			}
			if errors.Is(err, net.ErrClosed) {
				shutdown()
				return err
			}
			timer := time.NewTimer(backoff)
			select {
			case <-timer.C:
			case <-ctx.Done():
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				shutdown()
				return nil
			}
			if backoff < acceptBackoffMax {
				backoff *= 2
				if backoff > acceptBackoffMax {
					backoff = acceptBackoffMax
				}
			}
			// One line per failure streak, once it has outlasted the short
			// retries, so a listener that stays broken is visible in the log.
			if backoff == acceptBackoffMax && !acceptWarned {
				acceptWarned = true
				fmt.Fprintf(os.Stderr, "agentpantry: sink: accept keeps failing, retrying every %s: %v\n", acceptBackoffMax, err)
			}
			continue
		}
		backoff = 5 * time.Millisecond
		acceptWarned = false
		mu.Lock()
		connections[conn] = struct{}{}
		handlers.Add(1)
		mu.Unlock()
		go func() {
			defer handlers.Done()
			defer func() { <-slots }()
			defer func() { _ = conn.Close(); mu.Lock(); delete(connections, conn); mu.Unlock() }()
			if authorize != nil && authorize(ctx, conn) != nil {
				return
			}
			handle(conn)
		}()
	}
}
