package sink

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"
)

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
		case <-time.After(5 * time.Second):
		}
	}
	backoff := 5 * time.Millisecond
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
			if backoff < time.Second {
				backoff *= 2
				if backoff > time.Second {
					backoff = time.Second
				}
			}
			continue
		}
		backoff = 5 * time.Millisecond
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
