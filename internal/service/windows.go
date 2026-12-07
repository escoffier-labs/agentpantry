package service

import "fmt"

// WindowsTaskName is the Scheduled Task name for a role.
func WindowsTaskName(role string) string { return "agentpantry-" + role }

// WindowsTaskNameForConfig gives non-default profiles their own task name, so
// registering a second profile does not replace the first one's task.
func WindowsTaskNameForConfig(role, configPath, defaultPath string) string {
	return WindowsTaskName(role) + profileSuffix(configPath, defaultPath)
}

// WindowsTaskCommand renders a schtasks command registering a logon-triggered
// task that runs the role. agentpantry is a console app, so a Scheduled Task
// (not an SCM service) is used.
func WindowsTaskCommand(taskName, role, binPath, configPath string) string {
	return fmt.Sprintf(`schtasks /create /tn "%s" /sc onlogon /rl highest /f ^
  /tr "\"%s\" %s --config \"%s\""`,
		taskName, binPath, role, configPath)
}
