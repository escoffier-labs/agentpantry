package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime"

	"github.com/escoffier-labs/agentpantry/internal/fleet"
)

// Exit codes for fleet. A script can tell "the deployment has drifted" (1)
// from "the check never ran" (2).
const (
	fleetExitOK        = 0
	fleetExitDrift     = 1 // fleet check found drift, or fleet keys found an unusable key
	fleetExitCannotRun = 2 // usage error, unreadable or invalid definition
)

const fleetUsage = `usage: agentpantry fleet <subcommand> [flags]

subcommands:
  render  write one config per profile for a host (-host, -out)
  check   validate the definition and compare it with a rendered directory
  keys    create missing per-profile key files; never overwrites
  list    print profile names, one per line

Every subcommand reads the fleet definition named by -fleet (default
profiles.toml). Run 'agentpantry fleet <subcommand> -h' for flags.
`

func cmdFleet(args []string) error {
	os.Exit(runFleet(args, os.Stdout, os.Stderr))
	return nil
}

func runFleet(args []string, stdout, stderr io.Writer) int {
	if len(args) < 1 {
		fmt.Fprint(stderr, fleetUsage)
		return fleetExitCannotRun
	}
	switch args[0] {
	case "render":
		return fleetRender(args[1:], stdout, stderr)
	case "check":
		return fleetCheck(args[1:], stdout, stderr)
	case "keys":
		return fleetKeys(args[1:], stdout, stderr)
	case "list":
		return fleetList(args[1:], stdout, stderr)
	case "help", "-h", "--help":
		fmt.Fprint(stdout, fleetUsage)
		return fleetExitOK
	default:
		fmt.Fprintf(stderr, "unknown fleet subcommand %q\n\n%s", args[0], fleetUsage)
		return fleetExitCannotRun
	}
}

// fleetFlags parses a subcommand's flags and loads the definition. A false ok
// means code is the exit status to return.
func fleetFlags(fs *flag.FlagSet, args []string, stderr io.Writer) (def *fleet.Definition, code int, ok bool) {
	fs.SetOutput(stderr)
	path := fs.String("fleet", "profiles.toml", "fleet definition path")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil, fleetExitOK, false
		}
		return nil, fleetExitCannotRun, false
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "error: unexpected argument %q\n", fs.Arg(0))
		return nil, fleetExitCannotRun, false
	}
	def, err := fleet.Load(*path)
	if err != nil {
		fmt.Fprintf(stderr, "error: fleet definition %s: %v\n", *path, err)
		return nil, fleetExitCannotRun, false
	}
	return def, fleetExitOK, true
}

func fleetRender(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("fleet render", flag.ContinueOnError)
	host := fs.String("host", "", "definition host to render configs for (required)")
	out := fs.String("out", "", "directory to write <profile>.toml files into (required)")
	def, code, ok := fleetFlags(fs, args, stderr)
	if !ok {
		return code
	}
	if *host == "" || *out == "" {
		fmt.Fprintln(stderr, "error: -host and -out are required")
		return fleetExitCannotRun
	}
	files, err := def.Render(*host)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return fleetExitCannotRun
	}
	results, err := fleet.WriteDir(*out, files)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return fleetExitCannotRun
	}
	for _, r := range results {
		verb := "unchanged"
		if r.Changed {
			verb = "wrote"
		}
		fmt.Fprintf(stdout, "%-9s %s\n", verb, r.Path)
	}
	fmt.Fprintf(stdout, "rendered %d profile(s) for host %s from definition %s\n", len(results), *host, def.Digest())
	return fleetExitOK
}

func fleetCheck(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("fleet check", flag.ContinueOnError)
	host := fs.String("host", "", "definition host whose deployment is checked (required)")
	dir := fs.String("dir", "", "rendered config directory (default: the host's own profiles directory)")
	disk := fs.Bool("disk", true, "also inspect key files and per-profile directories on this machine")
	jsonOut := fs.Bool("json", false, "machine-readable JSON output")
	def, code, ok := fleetFlags(fs, args, stderr)
	if !ok {
		return code
	}
	if *host == "" {
		fmt.Fprintln(stderr, "error: -host is required")
		return fleetExitCannotRun
	}
	rep, err := def.Check(fleet.CheckOptions{Host: *host, Dir: *dir, Disk: *disk})
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return fleetExitCannotRun
	}
	if *jsonOut {
		b, err := json.MarshalIndent(map[string]any{"ok": len(rep.Findings) == 0, "report": rep}, "", "  ")
		if err != nil {
			fmt.Fprintln(stderr, "error:", err)
			return fleetExitCannotRun
		}
		fmt.Fprintln(stdout, string(b))
	} else {
		fmt.Fprintf(stdout, "fleet:    %d profile(s), host %s, definition %s\nrendered: %s\n", rep.Profiles, rep.Host, rep.Digest, rep.Dir)
		for _, n := range rep.Notes {
			fmt.Fprintln(stdout, "note:", n)
		}
		for _, f := range rep.Findings {
			fmt.Fprintln(stdout, "DRIFT", f.String())
		}
		if len(rep.Findings) == 0 {
			fmt.Fprintln(stdout, "ok: no drift")
		} else {
			fmt.Fprintf(stdout, "%d drift finding(s)\n", len(rep.Findings))
		}
	}
	if len(rep.Findings) > 0 {
		return fleetExitDrift
	}
	return fleetExitOK
}

func fleetKeys(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("fleet keys", flag.ContinueOnError)
	host := fs.String("host", "", "definition host whose key directory is filled (required)")
	dir := fs.String("dir", "", "key directory (default: the host's own keys directory)")
	def, code, ok := fleetFlags(fs, args, stderr)
	if !ok {
		return code
	}
	if *host == "" {
		fmt.Fprintln(stderr, "error: -host is required")
		return fleetExitCannotRun
	}
	h, err := def.Host(*host)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return fleetExitCannotRun
	}
	keysDir := *dir
	if keysDir == "" {
		if (h.OS == fleet.OSWindows) != (runtime.GOOS == "windows") {
			fmt.Fprintf(stderr, "error: host %q is a %s host; run fleet keys on that host, or pass -dir\n", *host, h.OS)
			return fleetExitCannotRun
		}
		keysDir = h.Layout().KeysDir
	}
	results, err := def.EnsureKeys(keysDir)
	for _, r := range results {
		switch {
		case r.Created:
			fmt.Fprintf(stdout, "created   %s\n", r.Path)
		case r.Problem != "":
			fmt.Fprintf(stdout, "UNUSABLE  %s (left untouched: %s)\n", r.Path, r.Problem)
			code = fleetExitDrift
		default:
			fmt.Fprintf(stdout, "exists    %s\n", r.Path)
		}
	}
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return fleetExitCannotRun
	}
	return code
}

func fleetList(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("fleet list", flag.ContinueOnError)
	all := fs.Bool("all", false, "include parked profiles (enabled = false)")
	def, code, ok := fleetFlags(fs, args, stderr)
	if !ok {
		return code
	}
	for _, name := range def.Names(*all) {
		fmt.Fprintln(stdout, name)
	}
	return fleetExitOK
}
