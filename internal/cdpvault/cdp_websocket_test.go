package cdpvault

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/escoffier-labs/agentpantry/internal/cookie"
	"github.com/gorilla/websocket"
)

func TestCDPWebsocketReadLimit(t *testing.T) {
	server := fakeCDPSinglePageServer(t, func(conn *websocket.Conn) {
		var cmd struct {
			ID int `json:"id"`
		}
		if err := conn.ReadJSON(&cmd); err != nil {
			return
		}
		payload := []byte(`{"id":1,"result":{"cookies":[]},"padding":"` + strings.Repeat("x", maxCDPWebsocketMessageBytes) + `"}`)
		_ = conn.WriteMessage(websocket.TextMessage, payload)
	})
	defer server.Close()

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	_, err := (&CDP{BaseURL: server.URL}).ReadCookies(ctx)
	if !errors.Is(err, websocket.ErrReadLimit) {
		t.Fatal("expected the oversized websocket response to hit the read limit")
	}
}

func TestCDPWebsocketWriteDeadline(t *testing.T) {
	release := make(chan struct{})
	server := fakeCDPSinglePageServer(t, func(_ *websocket.Conn) {
		// Keep the websocket connected without reading any commands.
		select {
		case <-release:
		case <-time.After(3 * time.Second):
		}
	})
	defer server.Close()
	defer close(release)

	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	_, err := (&CDP{BaseURL: server.URL}).WriteCookies(ctx, []cookie.Cookie{{
		Name: "test", Host: "example.com", SameSite: 1, Value: strings.Repeat("x", 16<<20),
	}})
	var opErr *net.OpError
	if !errors.As(err, &opErr) || opErr.Op != "write" || !opErr.Timeout() {
		t.Fatal("expected the blocked cookie write to time out at the caller's deadline")
	}
}

func TestCDPWebsocketWithholdsPeerCloseReason(t *testing.T) {
	const reason = "fixture browser message"
	server := fakeCDPSinglePageServer(t, func(conn *websocket.Conn) {
		var cmd struct{}
		if err := conn.ReadJSON(&cmd); err != nil {
			return
		}
		_ = conn.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.ClosePolicyViolation, reason), time.Now().Add(time.Second))
	})
	defer server.Close()

	_, err := (&CDP{BaseURL: server.URL}).ReadCookies(t.Context())
	var closeErr *websocket.CloseError
	if !errors.As(err, &closeErr) || closeErr.Code != websocket.ClosePolicyViolation {
		t.Fatal("expected the websocket close code")
	}
	if strings.Contains(err.Error(), reason) {
		t.Error("websocket error exposed the peer's close reason")
	}
}
