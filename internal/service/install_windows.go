//go:build windows

package service

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"

	"golang.org/x/sys/windows"
)

// NewTaskScheduler returns a TaskScheduler that runs the system's schtasks.
func NewTaskScheduler() (TaskScheduler, error) {
	// The full path keeps a schtasks.exe earlier on PATH from being run.
	dir, err := windows.GetSystemDirectory()
	if err != nil {
		return TaskScheduler{}, err
	}
	bin := filepath.Join(dir, "schtasks.exe")
	run := func(args []string, stdout, stderr io.Writer) (int, error) {
		cmd := exec.Command(bin, args...) // #nosec G204 -- fixed system binary; arguments are a generated task name and a temp file path.
		cmd.Stdout = stdout
		cmd.Stderr = stderr
		err := cmd.Run()
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return exit.ExitCode(), nil
		}
		if err != nil {
			return -1, err
		}
		return 0, nil
	}
	return TaskScheduler{Run: run, Stdout: os.Stdout, Stderr: os.Stderr}, nil
}

// CurrentTaskUser returns the account name and SID the task is registered for.
func CurrentTaskUser() (account, sid string, err error) {
	u, err := user.Current()
	if err != nil {
		return "", "", err
	}
	return u.Username, u.Uid, nil
}
