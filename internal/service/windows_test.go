package service

import (
	"bytes"
	"encoding/xml"
	"flag"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"unicode/utf16"
)

var update = flag.Bool("update", false, "rewrite golden files")

func goldenTask() WindowsTask {
	return WindowsTask{
		Name:       "agentpantry-source",
		Role:       "source",
		BinPath:    `C:\Users\chef\AppData\Local\agentpantry\bin\agentpantry.exe`,
		ConfigPath: `C:\Users\chef\AppData\Local\agentpantry\profiles\work & <play>.toml`,
		Account:    `KITCHEN\chef`,
		SID:        "S-1-5-21-1004336348-1177238915-682003330-1001",
	}
}

func TestWindowsTaskXMLGolden(t *testing.T) {
	got, err := WindowsTaskXML(goldenTask())
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join("testdata", "task_source.golden.xml")
	if *update {
		if err := os.WriteFile(path, []byte(got), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// A checkout may convert line endings; the renderer always writes "\n".
	if got != strings.ReplaceAll(string(want), "\r\n", "\n") {
		t.Fatalf("task definition differs from %s (run with -update after reviewing):\n%s", path, got)
	}
}

// taskDoc is the part of the definition the installer's guarantees rest on.
type taskDoc struct {
	XMLName  xml.Name `xml:"http://schemas.microsoft.com/windows/2004/02/mit/task Task"`
	Triggers struct {
		Logon []struct {
			UserID string `xml:"UserId"`
		} `xml:"LogonTrigger"`
		Boot []struct{} `xml:"BootTrigger"`
	} `xml:"Triggers"`
	Principal struct {
		UserID    string `xml:"UserId"`
		LogonType string `xml:"LogonType"`
		RunLevel  string `xml:"RunLevel"`
	} `xml:"Principals>Principal"`
	Settings struct {
		Hidden                     string `xml:"Hidden"`
		ExecutionTimeLimit         string `xml:"ExecutionTimeLimit"`
		DisallowStartIfOnBatteries string `xml:"DisallowStartIfOnBatteries"`
		StopIfGoingOnBatteries     string `xml:"StopIfGoingOnBatteries"`
		RestartInterval            string `xml:"RestartOnFailure>Interval"`
		RestartCount               string `xml:"RestartOnFailure>Count"`
	} `xml:"Settings"`
	Exec struct {
		Command   string `xml:"Command"`
		Arguments string `xml:"Arguments"`
	} `xml:"Actions>Exec"`
}

func parseTask(t *testing.T, definition string) taskDoc {
	t.Helper()
	dec := xml.NewDecoder(strings.NewReader(definition))
	// The string is already decoded; the declaration names the file encoding.
	dec.CharsetReader = func(_ string, r io.Reader) (io.Reader, error) { return r, nil }
	var doc taskDoc
	if err := dec.Decode(&doc); err != nil {
		t.Fatalf("task definition is not well-formed: %v\n%s", err, definition)
	}
	return doc
}

func TestWindowsTaskXMLSettings(t *testing.T) {
	task := goldenTask()
	definition, err := WindowsTaskXML(task)
	if err != nil {
		t.Fatal(err)
	}
	doc := parseTask(t, definition)
	if len(doc.Triggers.Logon) != 1 || doc.Triggers.Logon[0].UserID != task.Account || len(doc.Triggers.Boot) != 0 {
		t.Errorf("want one logon trigger scoped to %q, got %+v", task.Account, doc.Triggers)
	}
	if doc.Principal.UserID != task.SID || doc.Principal.LogonType != "InteractiveToken" || doc.Principal.RunLevel != "LeastPrivilege" {
		t.Errorf("principal must be the current user, interactive and not elevated, got %+v", doc.Principal)
	}
	s := doc.Settings
	if s.Hidden != "true" || s.ExecutionTimeLimit != "PT0S" || s.RestartInterval != "PT1M" || s.RestartCount != "3" ||
		s.DisallowStartIfOnBatteries != "false" || s.StopIfGoingOnBatteries != "false" {
		t.Errorf("unexpected settings %+v", s)
	}
	if doc.Exec.Command != task.BinPath {
		t.Errorf("command %q, want %q", doc.Exec.Command, task.BinPath)
	}
	if want := `source --config "` + task.ConfigPath + `" --detach-console`; doc.Exec.Arguments != want {
		t.Errorf("arguments %q, want %q", doc.Exec.Arguments, want)
	}
}

func TestWindowsTaskXMLFallsBackToAccount(t *testing.T) {
	task := goldenTask()
	task.SID = ""
	definition, err := WindowsTaskXML(task)
	if err != nil {
		t.Fatal(err)
	}
	if got := parseTask(t, definition).Principal.UserID; got != task.Account {
		t.Fatalf("principal %q, want %q", got, task.Account)
	}
}

func TestWindowsTaskXMLRejectsUnsafeInput(t *testing.T) {
	cases := map[string]func(*WindowsTask){
		"role":                     func(w *WindowsTask) { w.Role = "doctor" },
		"empty account":            func(w *WindowsTask) { w.Account = "" },
		"empty binary":             func(w *WindowsTask) { w.BinPath = "" },
		"quote in config":          func(w *WindowsTask) { w.ConfigPath = `C:\cfg\a" --stdio "b.toml` },
		"config trailing slash":    func(w *WindowsTask) { w.ConfigPath = `C:\cfg\` },
		"newline in config":        func(w *WindowsTask) { w.ConfigPath = "C:\\cfg\\a\nb.toml" },
		"control in binary":        func(w *WindowsTask) { w.BinPath = "C:\\bin\\a\x01.exe" },
		"invalid UTF-8 in config":  func(w *WindowsTask) { w.ConfigPath = "C:\\cfg\\\xff.toml" },
		"path separator in name":   func(w *WindowsTask) { w.Name = `Microsoft\Windows\x` },
		"control character in SID": func(w *WindowsTask) { w.SID = "S-1-5\n" },
	}
	for name, mutate := range cases {
		task := goldenTask()
		mutate(&task)
		if definition, err := WindowsTaskXML(task); err == nil {
			t.Errorf("%s: want an error, got\n%s", name, definition)
		}
	}
}

func TestEncodeTaskXML(t *testing.T) {
	in := "<a>caf\u00e9 \U0001F36A</a>"
	got := EncodeTaskXML(in)
	if !bytes.HasPrefix(got, []byte{0xff, 0xfe}) || len(got)%2 != 0 {
		t.Fatalf("want UTF-16LE with a byte order mark, got % x", got)
	}
	units := make([]uint16, 0, len(got)/2)
	for i := 2; i < len(got); i += 2 {
		units = append(units, uint16(got[i])|uint16(got[i+1])<<8)
	}
	if back := string(utf16.Decode(units)); back != in {
		t.Fatalf("round trip gave %q", back)
	}
}

// fakeSchtasks records every call and answers with scripted exit codes.
type fakeSchtasks struct {
	calls [][]string
	exit  map[string]int
	xml   []byte
}

func (f *fakeSchtasks) run(args []string, stdout, stderr io.Writer) (int, error) {
	f.calls = append(f.calls, args)
	for i, a := range args {
		if a == "/xml" {
			f.xml, _ = os.ReadFile(args[i+1])
		}
	}
	// Localized text the caller must never depend on.
	_, _ = io.WriteString(stdout, "ERFOLGREICH: \u00dcbersetzter Text\n")
	_, _ = io.WriteString(stderr, "FEHLER: \u00dcbersetzter Text\n")
	return f.exit[args[0]], nil
}

func TestTaskSchedulerInstall(t *testing.T) {
	f := &fakeSchtasks{}
	task := goldenTask()
	if err := (TaskScheduler{Run: f.run, Stdout: io.Discard, Stderr: io.Discard}).Install(task); err != nil {
		t.Fatal(err)
	}
	if len(f.calls) != 1 {
		t.Fatalf("want one schtasks call, got %v", f.calls)
	}
	args := f.calls[0]
	xmlPath := args[4]
	if want := []string{"/create", "/tn", task.Name, "/xml", xmlPath, "/f"}; !reflect.DeepEqual(args, want) {
		t.Fatalf("args %v, want %v", args, want)
	}
	for _, a := range args {
		if strings.EqualFold(a, "/rl") || strings.EqualFold(a, "/ru") || strings.EqualFold(a, "/rp") {
			t.Fatalf("install must not ask for a run level or credentials: %v", args)
		}
	}
	definition, _ := WindowsTaskXML(task)
	if !bytes.Equal(f.xml, EncodeTaskXML(definition)) {
		t.Fatal("schtasks was not given the rendered definition as UTF-16")
	}
	if _, err := os.Stat(xmlPath); !os.IsNotExist(err) {
		t.Fatalf("the temporary definition %s must be removed, stat: %v", xmlPath, err)
	}
}

func TestTaskSchedulerInstallFailure(t *testing.T) {
	f := &fakeSchtasks{exit: map[string]int{"/create": 1}}
	err := (TaskScheduler{Run: f.run, Stdout: io.Discard, Stderr: io.Discard}).Install(goldenTask())
	if err == nil || !strings.Contains(err.Error(), "exited 1") {
		t.Fatalf("want the exit code in the error, got %v", err)
	}
}

func TestTaskSchedulerUninstall(t *testing.T) {
	f := &fakeSchtasks{exit: map[string]int{"/end": 1}}
	s := TaskScheduler{Run: f.run, Stdout: io.Discard, Stderr: io.Discard}
	removed, err := s.Uninstall("agentpantry-source")
	if err != nil || !removed {
		t.Fatalf("removed=%v err=%v", removed, err)
	}
	want := [][]string{
		{"/query", "/tn", "agentpantry-source"},
		{"/end", "/tn", "agentpantry-source"},
		{"/delete", "/tn", "agentpantry-source", "/f"},
	}
	if !reflect.DeepEqual(f.calls, want) {
		t.Fatalf("calls %v, want %v", f.calls, want)
	}

	missing := &fakeSchtasks{exit: map[string]int{"/query": 1}}
	removed, err = TaskScheduler{Run: missing.run, Stdout: io.Discard, Stderr: io.Discard}.Uninstall("agentpantry-source")
	if err != nil || removed || len(missing.calls) != 1 {
		t.Fatalf("an unregistered task must be left alone: removed=%v err=%v calls=%v", removed, err, missing.calls)
	}

	stuck := &fakeSchtasks{exit: map[string]int{"/delete": 1}}
	if removed, err = (TaskScheduler{Run: stuck.run, Stdout: io.Discard, Stderr: io.Discard}).Uninstall("agentpantry-source"); err == nil || removed {
		t.Fatalf("a failed delete must be an error: removed=%v err=%v", removed, err)
	}
}

func TestTaskSchedulerStatusUsesExitCodeOnly(t *testing.T) {
	var out bytes.Buffer
	f := &fakeSchtasks{}
	s := TaskScheduler{Run: f.run, Stdout: &out, Stderr: io.Discard}
	if ok, err := s.Registered("agentpantry-sink"); err != nil || !ok {
		t.Fatalf("registered=%v err=%v", ok, err)
	}
	if out.Len() != 0 {
		t.Fatalf("the existence check must not print schtasks output: %q", out.String())
	}
	if err := s.Describe("agentpantry-sink"); err != nil || !strings.Contains(out.String(), "ERFOLGREICH") {
		t.Fatalf("describe must pass schtasks output through: err=%v out=%q", err, out.String())
	}
	f.exit = map[string]int{"/query": 1}
	if ok, err := s.Registered("agentpantry-sink"); err != nil || ok {
		t.Fatalf("exit 1 must read as not registered: registered=%v err=%v", ok, err)
	}
}

func TestWindowsTaskNameForConfig(t *testing.T) {
	def := "/default/config.toml"
	if got := WindowsTaskNameForConfig("source", def, def); got != "agentpantry-source" {
		t.Fatalf("default config must keep the plain task name, got %q", got)
	}
	work := WindowsTaskNameForConfig("source", "/a/work.toml", def)
	other := WindowsTaskNameForConfig("source", "/b/work.toml", def)
	if work == other || work == "agentpantry-source" || !strings.HasPrefix(work, "agentpantry-source-work-") {
		t.Fatalf("profiles must get distinct task names, got %q and %q", work, other)
	}
}
