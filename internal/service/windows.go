package service

import (
	"encoding/binary"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// WindowsTaskName is the Scheduled Task name for a role.
func WindowsTaskName(role string) string { return "agentpantry-" + role }

// WindowsTaskNameForConfig gives non-default profiles their own task name, so
// registering a second profile does not replace the first one's task.
func WindowsTaskNameForConfig(role, configPath, defaultPath string) string {
	return WindowsTaskName(role) + profileSuffix(configPath, defaultPath)
}

// WindowsTask describes the per-user logon task that runs a role.
//
// agentpantry runs as a Scheduled Task in the user's interactive session, not
// as a Windows service: the Chrome profile, the user's DPAPI scope and the
// loopback DevTools port belong to that session, and a session-0 service
// cannot use them.
type WindowsTask struct {
	Name       string
	Role       string
	BinPath    string
	ConfigPath string
	// Account is the DOMAIN\user name the logon trigger is scoped to.
	Account string
	// SID identifies the principal. Account is used when it is empty.
	SID string
}

// DetachConsoleFlag is passed to the role by the installed task so the daemon
// releases the console window Task Scheduler opens for an interactive task.
const DetachConsoleFlag = "--detach-console"

// taskText rejects text that cannot be written to the task definition as is.
func taskText(field, s string) error {
	if s == "" {
		return fmt.Errorf("task %s is empty", field)
	}
	if !utf8.ValidString(s) {
		return fmt.Errorf("task %s must be valid UTF-8", field)
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f || r == 0xfffe || r == 0xffff {
			return fmt.Errorf("task %s contains a control character", field)
		}
	}
	return nil
}

func xmlText(s string) string {
	var b strings.Builder
	// EscapeText only fails when the writer does.
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

// WindowsTaskXML renders the Task Scheduler definition for t: started at the
// user's own logon, run with the user's standard (non-elevated) token only
// while that user is logged on, restarted up to three times one minute apart
// when it fails, never stopped for running long, and hidden.
func WindowsTaskXML(t WindowsTask) (string, error) {
	if t.Role != "source" && t.Role != "sink" {
		return "", errors.New("task role must be source or sink")
	}
	for _, f := range []struct{ name, value string }{
		{"name", t.Name}, {"binary path", t.BinPath}, {"config path", t.ConfigPath}, {"account", t.Account},
	} {
		if err := taskText(f.name, f.value); err != nil {
			return "", err
		}
	}
	if strings.ContainsAny(t.Name, `\/`) {
		return "", errors.New("task name must not contain a path separator")
	}
	// The config path is one quoted word of the action's argument string. A
	// quote would end the word, and a trailing backslash would escape the
	// closing quote.
	if strings.Contains(t.ConfigPath, `"`) || strings.HasSuffix(t.ConfigPath, `\`) {
		return "", errors.New(`task config path must not contain '"' or end with '\'`)
	}
	principal := t.SID
	if principal == "" {
		principal = t.Account
	} else if err := taskText("SID", principal); err != nil {
		return "", err
	}
	arguments := fmt.Sprintf(`%s --config "%s" %s`, t.Role, t.ConfigPath, DetachConsoleFlag)
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>%s</Description>
    <URI>\%s</URI>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
      <UserId>%s</UserId>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>%s</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>LeastPrivilege</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>false</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>true</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>7</Priority>
    <RestartOnFailure>
      <Interval>PT1M</Interval>
      <Count>3</Count>
    </RestartOnFailure>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>%s</Command>
      <Arguments>%s</Arguments>
    </Exec>
  </Actions>
</Task>
`, xmlText("agentpantry "+t.Role), xmlText(t.Name), xmlText(t.Account), xmlText(principal),
		xmlText(t.BinPath), xmlText(arguments)), nil
}

// EncodeTaskXML returns definition as UTF-16LE with a byte order mark, the
// encoding its XML declaration names and Task Scheduler itself exports.
func EncodeTaskXML(definition string) []byte {
	units := utf16.Encode([]rune(definition))
	out := make([]byte, 0, 2+2*len(units))
	out = append(out, 0xff, 0xfe)
	for _, u := range units {
		out = binary.LittleEndian.AppendUint16(out, u)
	}
	return out
}

// SchtasksRunner runs schtasks with args and returns its exit code. The exit
// code is the only result that is interpreted: schtasks prints localized
// text, so stdout and stderr are passed to the operator and never parsed.
type SchtasksRunner func(args []string, stdout, stderr io.Writer) (exitCode int, err error)

// TaskScheduler registers, removes and queries tasks through schtasks.
type TaskScheduler struct {
	Run    SchtasksRunner
	Stdout io.Writer
	Stderr io.Writer
}

// Install registers t for the current user, replacing a task of the same name.
func (s TaskScheduler) Install(t WindowsTask) error {
	definition, err := WindowsTaskXML(t)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp("", "agentpantry-task-*.xml")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name()) // #nosec G703 -- the name comes from os.CreateTemp.
	if _, err := f.Write(EncodeTaskXML(definition)); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	code, err := s.Run([]string{"/create", "/tn", t.Name, "/xml", f.Name(), "/f"}, io.Discard, s.Stderr)
	if err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("schtasks /create exited %d", code)
	}
	return nil
}

// Registered reports whether a task with this name exists. schtasks exits
// non-zero both when the task is missing and when the query itself fails, and
// only its localized text tells the two apart, so both read as not registered.
func (s TaskScheduler) Registered(name string) (bool, error) {
	code, err := s.Run([]string{"/query", "/tn", name}, io.Discard, io.Discard)
	if err != nil {
		return false, err
	}
	return code == 0, nil
}

// Describe writes schtasks' own verbose report of the task to Stdout.
func (s TaskScheduler) Describe(name string) error {
	code, err := s.Run([]string{"/query", "/tn", name, "/v", "/fo", "list"}, s.Stdout, s.Stderr)
	if err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("schtasks /query exited %d", code)
	}
	return nil
}

// Uninstall ends the task's running instance and deletes the task. It reports
// false when no task with this name was registered.
func (s TaskScheduler) Uninstall(name string) (bool, error) {
	registered, err := s.Registered(name)
	if err != nil || !registered {
		return false, err
	}
	// Ending fails when no instance is running, which is fine.
	if _, err := s.Run([]string{"/end", "/tn", name}, io.Discard, io.Discard); err != nil {
		return false, err
	}
	code, err := s.Run([]string{"/delete", "/tn", name, "/f"}, io.Discard, s.Stderr)
	if err != nil {
		return false, err
	}
	if code != 0 {
		return false, fmt.Errorf("schtasks /delete exited %d", code)
	}
	return true, nil
}
