//go:build unix

package runenv

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"
)

func TestInvokeSignaledExitCode(t *testing.T) {
	helper := buildTermSelfHelper(t)
	code, err := Invoke([]string{helper}, os.Environ())
	if err != nil {
		t.Fatal(err)
	}
	want := 128 + int(syscall.SIGTERM)
	if code != want {
		t.Fatalf("signaled child: want exit %d (128+SIGTERM), got %d", want, code)
	}
}

// TestInvokeForwardsSIGTERM is race-free by construction: Invoke arms
// signal.Notify before cmd.Start, and this test sends SIGTERM only after the
// child pid file exists (Start has returned).
func TestInvokeForwardsSIGTERM(t *testing.T) {
	testForwardedSignal(t, syscall.SIGTERM)
}

func TestInvokeForwardsSIGHUP(t *testing.T) {
	testForwardedSignal(t, syscall.SIGHUP)
}

func TestInvokeForwardsSIGQUIT(t *testing.T) {
	testForwardedSignal(t, syscall.SIGQUIT)
}

func testForwardedSignal(t *testing.T, forwarded syscall.Signal) {
	t.Helper()
	helper := buildHelper(t)
	args := []string{"-sleep", filepath.Join(t.TempDir(), "child.pid")}
	if forwarded == syscall.SIGQUIT {
		helper = buildSignalAwareHelper(t)
		args = []string{filepath.Join(t.TempDir(), "child.pid")}
	}
	pidFile := args[len(args)-1]
	errCh := make(chan struct {
		code int
		err  error
	}, 1)
	go func() {
		code, err := Invoke(append([]string{helper}, args...), os.Environ())
		errCh <- struct {
			code int
			err  error
		}{code, err}
	}()

	var childPID int
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		b, err := os.ReadFile(pidFile)
		if err == nil && len(b) > 0 {
			childPID, err = strconv.Atoi(string(b))
			if err == nil && childPID > 0 {
				break
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	if childPID <= 0 {
		t.Fatal("child did not write pid file")
	}

	if err := syscall.Kill(os.Getpid(), forwarded); err != nil {
		t.Fatalf("signal wrapper: %v", err)
	}

	select {
	case got := <-errCh:
		if got.err != nil {
			t.Fatal(got.err)
		}
		want := 128 + int(forwarded)
		if got.code != want {
			t.Fatalf("forwarded SIGTERM: want exit %d, got %d", want, got.code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Invoke did not return after SIGTERM")
	}

	if err := syscall.Kill(childPID, 0); err == nil {
		t.Fatalf("secret-bearing child pid %d still running", childPID)
	}
}

func buildSignalAwareHelper(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	src := filepath.Join(dir, "main.go")
	body := `package main
import ("os"; "os/signal"; "strconv"; "syscall")
func main() {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGQUIT)
	_ = os.WriteFile(os.Args[1], []byte(strconv.Itoa(os.Getpid())), 0600)
	<-ch
	os.Exit(128 + int(syscall.SIGQUIT))
}
`
	if err := os.WriteFile(src, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "signal-aware")
	cmd := exec.Command("go", "build", "-buildvcs=false", "-o", bin, src)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("helper build: %v\n%s", err, out)
	}
	return bin
}

func buildTermSelfHelper(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	src := filepath.Join(dir, "main.go")
	body := `package main
import ("syscall"; "time")
func main() {
	_ = syscall.Kill(syscall.Getpid(), syscall.SIGTERM)
	time.Sleep(10 * time.Second)
}
`
	if err := os.WriteFile(src, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "termself")
	cmd := exec.Command("go", "build", "-buildvcs=false", "-o", bin, src)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("helper build: %v\n%s", err, out)
	}
	return bin
}
