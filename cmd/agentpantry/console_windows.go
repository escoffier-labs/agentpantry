//go:build windows

package main

import "golang.org/x/sys/windows"

// detachConsole releases the console window Task Scheduler opens for an
// interactive task. Windows destroys a console once no process is attached.
func detachConsole() {
	_, _, _ = windows.NewLazySystemDLL("kernel32.dll").NewProc("FreeConsole").Call()
}
