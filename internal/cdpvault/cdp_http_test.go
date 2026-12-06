package cdpvault

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestCDPDiscoveryHTTPGuards(t *testing.T) {
	discoverers := map[string]func(*CDP, context.Context) error{
		"single": func(c *CDP, ctx context.Context) error {
			_, err := c.wsURL(ctx)
			return err
		},
		"all_pages": func(c *CDP, ctx context.Context) error {
			_, err := c.pageWSURLs(ctx)
			return err
		},
	}
	for name, discover := range discoverers {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			t.Run("refuses_redirect", func(t *testing.T) {
				destination := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					t.Error("redirect destination received a request")
					fmt.Fprint(w, `[{"type":"page","webSocketDebuggerUrl":"ws://127.0.0.1:1/page"}]`)
				}))
				defer destination.Close()
				location := strings.Replace(destination.URL, "127.0.0.1", "localhost", 1)
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					http.Redirect(w, r, location, http.StatusFound)
				}))
				defer server.Close()

				if err := discover(&CDP{BaseURL: server.URL}, t.Context()); err == nil {
					t.Fatal("expected the redirect response to be rejected")
				}
			})

			t.Run("rejects_oversized_body", func(t *testing.T) {
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					fmt.Fprint(w, `[{"type":"page","webSocketDebuggerUrl":"ws://127.0.0.1:1/page"}]`+
						strings.Repeat(" ", maxCDPJSONResponseBytes))
				}))
				defer server.Close()

				if err := discover(&CDP{BaseURL: server.URL}, t.Context()); !errors.Is(err, errCDPJSONResponseTooLarge) {
					t.Fatal("expected the oversized response to be rejected")
				}
			})

			t.Run("times_out_without_response", func(t *testing.T) {
				server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
					<-r.Context().Done()
				}))
				defer server.Close()
				ctx, cancel := context.WithTimeout(t.Context(), 35*time.Second)
				defer cancel()

				err := discover(&CDP{BaseURL: server.URL}, ctx)
				var timeout net.Error
				if ctx.Err() != nil || !errors.As(err, &timeout) || !timeout.Timeout() {
					t.Fatal("expected the HTTP client to time out before the caller's deadline")
				}
			})
		})
	}
}
