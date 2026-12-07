package service

import (
	"strings"
	"testing"
)

func TestWindowsTaskCommand(t *testing.T) {
	cmd := WindowsTaskCommand(WindowsTaskName("source"), "source", `C:\bin\agentpantry.exe`, `C:\cfg\config.toml`)
	for _, want := range []string{"schtasks", "agentpantry-source", `C:\bin\agentpantry.exe`, "source", `C:\cfg\config.toml`} {
		if !strings.Contains(cmd, want) {
			t.Errorf("task command missing %q\n%s", want, cmd)
		}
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
	if cmd := WindowsTaskCommand(work, "source", `C:\bin\agentpantry.exe`, `C:\a\work.toml`); !strings.Contains(cmd, `/tn "`+work+`"`) {
		t.Fatalf("task command must register the profile's own name:\n%s", cmd)
	}
}
