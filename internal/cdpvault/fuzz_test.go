package cdpvault

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/netip"
	"net/url"
	"testing"
)

func FuzzValidateLoopbackURL(f *testing.F) {
	for _, seed := range []string{
		"http://localhost:9222/json",
		"https://127.0.0.2/json",
		"ws://[::1]:9222/devtools/page/1",
		"wss://[::ffff:127.0.0.1]/devtools/page/1",
		"http://localhost@example.com/json",
		"http://localhost.example.com/json",
		"http://192.0.2.1/json",
		"file://localhost/json",
		"//localhost/json",
		"%",
		"",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		if ValidateLoopbackURL(raw, "http", "https", "ws", "wss") != nil {
			return
		}
		parsed, err := url.Parse(raw)
		if err != nil {
			t.Fatal("accepted an unparsable URL")
		}
		switch parsed.Scheme {
		case "http", "https", "ws", "wss":
		default:
			t.Fatal("accepted a URL with a disallowed scheme")
		}
		host := parsed.Hostname()
		if host == "localhost" {
			return
		}
		addr, err := netip.ParseAddr(host)
		if err != nil || !addr.Unmap().IsLoopback() {
			t.Fatal("accepted a URL with a non-loopback host")
		}
	})
}

func FuzzDecodeLimitedJSON(f *testing.F) {
	for _, seed := range []string{
		`[{"id":"page","type":"page","webSocketDebuggerUrl":"ws://127.0.0.1:9222/page"}]`,
		`[{"id":null,"type":4}]`,
		`[] []`,
		`[]`,
		"",
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		var targets []cdpTarget
		err := decodeLimitedJSON(bytes.NewReader(data), &targets)
		if len(data) > maxCDPJSONResponseBytes && !errors.Is(err, errCDPJSONResponseTooLarge) {
			t.Error("missing size-limit error for an oversized body")
		}
		if err == nil && !json.Valid(data) {
			t.Error("accepted malformed JSON")
		}
	})
}
