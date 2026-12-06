package test

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestIdleSourceReconnectsAndResendsAfterSinkRestart(t *testing.T) {
	bin := agentpantryCLI(t)
	dir := t.TempDir()
	addr := freeTCPAddr(t)
	key := filepath.Join(dir, "psk.key")
	writeKey(t, key)
	srcSecrets := filepath.Join(dir, "source-secrets")
	if err := os.Mkdir(srcSecrets, 0o700); err != nil {
		t.Fatal(err)
	}
	const name, value = "fixture", "synthetic-value"
	if err := os.WriteFile(filepath.Join(srcSecrets, name), []byte(value), 0o600); err != nil {
		t.Fatal(err)
	}
	srcCfg := filepath.Join(dir, "source.toml")
	writeConfig(t, srcCfg, fmt.Sprintf(`
role = "source"
peer = %q
key_path = %q
secrets_dir = %q
resync_seconds = 0
`, addr, key, srcSecrets))

	startSink := func(label string) (*runningProcess, string) {
		t.Helper()
		sinkCfg := filepath.Join(dir, label+".toml")
		dst := filepath.Join(dir, label+"-secrets")
		writeConfig(t, sinkCfg, fmt.Sprintf(`
role = "sink"
peer = %q
key_path = %q
surfaces = ["secrets"]
secrets_dir = %q
`, addr, key, dst))
		p := startSinkProcess(t, bin, sinkCfg, addr)
		t.Cleanup(func() { p.stop(t) })
		return p, filepath.Join(dst, name)
	}
	first, firstFile := startSink("first")
	ctx, cancel := context.WithCancel(context.Background())
	var out bytes.Buffer
	cmd := exec.CommandContext(ctx, bin, "source", "--config", srcCfg)
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatal(err)
	}
	src := &runningProcess{cancel: cancel, done: make(chan error, 1), out: &out}
	go func() { src.done <- cmd.Wait() }()
	t.Cleanup(func() { src.stop(t) })

	if got := waitForFile(t, firstFile); got != value {
		t.Fatal("first sink got an incorrect fixture value")
	}
	first.stop(t)

	// Restart with a fresh destination while the source stays idle. Nothing
	// changes in its watched directory and its resync ticker is disabled.
	_, secondFile := startSink("second")
	if got := waitForFile(t, secondFile); got != value {
		t.Fatal("replacement sink did not receive the full fixture value")
	}
}
