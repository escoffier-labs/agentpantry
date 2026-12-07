package main

import "testing"

func TestLegacyUnitRunsConfig(t *testing.T) {
	unit := "[Unit]\nDescription=agentpantry sink\n\n[Service]\nExecStart=/usr/local/bin/agentpantry sink --config /srv/ap/sink.toml\nRestart=on-failure\n"
	cases := []struct {
		name, unit, cfg string
		want            bool
	}{
		{"same config", unit, "/srv/ap/sink.toml", true},
		{"trailing carriage return", "ExecStart=/bin/agentpantry sink --config /srv/ap/sink.toml\r\n", "/srv/ap/sink.toml", true},
		{"longer path sharing a prefix", "ExecStart=/bin/agentpantry sink --config /srv/ap/sink.toml.old\n", "/srv/ap/sink.toml", false},
		{"path only as a suffix of another", "ExecStart=/bin/agentpantry sink --config /srv/srv/ap/sink.toml\n", "/srv/ap/sink.toml", false},
		{"path outside ExecStart", "Description=uses --config /srv/ap/sink.toml\nExecStart=/bin/agentpantry sink --config /etc/other.toml\n", "/srv/ap/sink.toml", false},
		{"empty unit", "", "/srv/ap/sink.toml", false},
	}
	for _, tc := range cases {
		if got := legacyUnitRunsConfig(tc.unit, tc.cfg); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestShellQuote(t *testing.T) {
	cases := map[string]string{
		"/srv/ap/.config/systemd/user/agentpantry-sink.service": "'/srv/ap/.config/systemd/user/agentpantry-sink.service'",
		"/srv/John Smith/x.service":                             "'/srv/John Smith/x.service'",
		"/srv/o'brien/x.service":                                `'/srv/o'\''brien/x.service'`,
	}
	for in, want := range cases {
		if got := shellQuote(in); got != want {
			t.Errorf("shellQuote(%q) = %q, want %q", in, got, want)
		}
	}
}
