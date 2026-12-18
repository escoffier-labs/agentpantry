package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/escoffier-labs/agentpantry/internal/config"
	"github.com/escoffier-labs/agentpantry/internal/keyfile"
	"github.com/escoffier-labs/agentpantry/internal/receipt"
	"github.com/escoffier-labs/agentpantry/internal/service"
	"github.com/escoffier-labs/agentpantry/internal/state"
	"github.com/escoffier-labs/agentpantry/internal/wire"
)

var (
	version   = "dev"
	commit    = "unknown"
	buildDate = "unknown"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	cmd := os.Args[1]
	args := os.Args[2:]
	var err error
	switch cmd {
	case "init":
		err = cmdInit(args)
	case "keygen":
		err = cmdKeygen(args)
	case "pair":
		err = cmdPair(args)
	case "source":
		err = cmdSource(args)
	case "sink":
		err = cmdSink(args)
	case "install-service":
		err = cmdInstallService(args)
	case "doctor":
		err = cmdDoctor(args)
	case "status":
		err = cmdStatus(args)
	case "inventory":
		err = cmdInventory(args)
	case "verify":
		err = cmdVerify(args)
	case "restore":
		err = cmdRestore(args)
	case "browser":
		err = cmdBrowser(args)
	case "run":
		err = cmdRun(args)
	case "version":
		err = cmdVersion(args)
	case "rotate-key":
		err = cmdRotateKey(args)
	case "receipts":
		err = cmdReceipts(args)
	case "help", "-h", "--help":
		fmt.Print(usageText)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", cmd)
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

const usageText = `agentpantry - secure browser session and secret sync for AI agents

usage: agentpantry <command> [flags]

commands:
  init             write a commented starter config (-role source|sink)
  keygen           generate the pre-shared key both endpoints share
  pair             bootstrap the PSK with a one-time SPAKE2 short code
  rotate-key       rotate the pre-shared key in place; -finish retires the old key
  source           run on the daily driver: watch browsers, push sealed diffs
  sink             run on the agent machine: receive diffs, apply to surfaces
  doctor           validate the config, key, and role-specific setup
  status           print the active role, peer, surfaces, and last sync
  inventory        summarize a backup store: per-host counts and near-expiry
  verify           check that a running lane browser still has a working session
  restore          materialize cookies from a sidecar backup to one target
  browser          launch an automation Chrome pre-seeded with a session
  run              inject synced secrets into a child process environment
  receipts         show or verify the local hash-chained sync receipt log
  install-service  install a systemd user unit or Windows logon task (-print, -status, -uninstall)
  version          print version and build metadata

Run 'agentpantry <command> -h' for command flags.
Quickstart: https://github.com/escoffier-labs/agentpantry#quickstart
`

func usage() {
	fmt.Fprint(os.Stderr, usageText)
	os.Exit(2)
}

func cmdVersion(args []string) error {
	fs := flag.NewFlagSet("version", flag.ExitOnError)
	jsonOut := fs.Bool("json", false, "machine-readable JSON output")
	if err := fs.Parse(args); err != nil {
		return err
	}

	payload := map[string]string{
		"version":    version,
		"commit":     commit,
		"build_date": buildDate,
		"go_version": runtime.Version(),
		"os":         runtime.GOOS,
		"arch":       runtime.GOARCH,
	}
	if *jsonOut {
		b, err := json.MarshalIndent(payload, "", "  ")
		if err != nil {
			return err
		}
		fmt.Println(string(b))
		return nil
	}

	fmt.Printf("agentpantry %s\ncommit: %s\nbuilt:  %s\ngo:     %s\nos/arch: %s/%s\n",
		version, commit, buildDate, runtime.Version(), runtime.GOOS, runtime.GOARCH)
	return nil
}

func cmdInit(args []string) error {
	fs := flag.NewFlagSet("init", flag.ExitOnError)
	role := fs.String("role", "source", "source or sink")
	out := fs.String("config", filepath.Join(config.Dir(), "config.toml"), "config path")
	force := fs.Bool("force", false, "overwrite an existing config")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *role != "source" && *role != "sink" {
		return fmt.Errorf("role must be source or sink")
	}
	if !*force {
		// Stat-then-write is racy, but init is a single-operator command
		// guarding against accidental overwrite, not a concurrent writer.
		if _, err := os.Stat(*out); err == nil {
			return fmt.Errorf("config already exists at %s (pass -force to overwrite)", *out)
		}
	}
	if err := config.WriteTemplate(*out, *role); err != nil {
		return err
	}
	fmt.Printf("wrote %s config to %s\nedit it, then run `agentpantry doctor` to validate\n", *role, *out)
	return nil
}

func cmdKeygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	out := fs.String("out", filepath.Join(config.Dir(), "psk.key"), "key path")
	backup := fs.Bool("backup", true, "back up an existing key before replacing it")
	if err := fs.Parse(args); err != nil {
		return err
	}
	_, existedErr := os.Stat(*out)
	replaced := existedErr == nil
	backupPath, err := keyfile.GenerateWithBackup(*out, *backup)
	if err != nil {
		return err
	}
	oldPath := keyfile.OldKeyPath(*out)
	if err := os.Remove(oldPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("revoke unfinished rotation key %s: %w", oldPath, err)
	}
	if backupPath != "" {
		fmt.Printf("backed up previous PSK to %s\n", backupPath)
		fmt.Println("delete the backup once the rotation is confirmed; it is live key history, especially if you rotated because the old key may have been exposed")
	}
	fmt.Printf("wrote 32-byte PSK to %s\n", *out)
	if replaced {
		// Source loads the PSK once before its reconnect loop; each sink
		// connection retains its opener, while new connections load this key.
		fmt.Printf(`blunt keygen recovery checklist (the sink accepts only this key from now on):
  1. stop existing sink sessions (or close their connections)
  2. distribute the replacement PSK (%s) to peer machines over a secure channel
  3. restart persistent sources (they load the PSK once at startup)
`, *out)
		return nil
	}
	fmt.Println("copy this file to the peer")
	return nil
}

func cmdRotateKey(args []string) error {
	fs := flag.NewFlagSet("rotate-key", flag.ExitOnError)
	cfgPath := fs.String("config", filepath.Join(config.Dir(), "config.toml"), "config path")
	keyFlag := fs.String("key", "", "key path (overrides config key_path and the default)")
	finish := fs.Bool("finish", false, "retire the old key, ending the grace window")
	if err := fs.Parse(args); err != nil {
		return err
	}
	// Resolve the key path from the config when one exists; otherwise rotate
	// the default key location, mirroring keygen's default. An explicit -key
	// wins over both.
	keyPath := filepath.Join(config.Dir(), "psk.key")
	if _, statErr := os.Stat(*cfgPath); statErr == nil {
		c, err := loadConfigWarn(*cfgPath)
		if err != nil {
			return err
		}
		if c.KeyPath != "" {
			keyPath = c.KeyPath
		}
		if c.Role == "source" {
			fmt.Fprintln(os.Stderr, "warning: rotation is meant to run on the sink, which accepts both keys during the grace window; a source holds only one key")
		}
	}
	if *keyFlag != "" {
		keyPath = *keyFlag
	}
	if *finish {
		if err := keyfile.FinishRotation(keyPath); err != nil {
			return err
		}
		fmt.Printf("rotation finished: removed %s; only the current key is accepted now\n", keyfile.OldKeyPath(keyPath))
		return nil
	}
	oldPath, err := keyfile.Rotate(keyPath)
	if err != nil {
		return err
	}
	finishCmd := "agentpantry rotate-key -finish"
	if *keyFlag != "" {
		finishCmd = "agentpantry rotate-key -key " + keyPath + " -finish"
	}
	fmt.Printf(`rotated PSK at %s
old key preserved at %s

the sink accepts both keys for new connections, so sync keeps working:
  1. copy the new %s to the source machine
  2. restart the source (or let it reconnect)
  3. run '%s' here to retire %s
`, keyPath, oldPath, keyPath, finishCmd, oldPath)
	return nil
}

func loadConfig(args []string) (config.Config, error) {
	fs := flag.NewFlagSet("cfg", flag.ExitOnError)
	path := fs.String("config", filepath.Join(config.Dir(), "config.toml"), "config path")
	if err := fs.Parse(args); err != nil {
		return config.Config{}, err
	}
	return loadConfigWarn(*path)
}

// loadConfigWarn loads path and prints a stderr warning for each config key
// the schema does not recognize, so a typo or a key placed under the wrong
// section is not silently ignored.
func loadConfigWarn(path string) (config.Config, error) {
	c, _, err := loadConfigWarnKeys(path)
	return c, err
}

// loadConfigWarnKeys is loadConfigWarn that also returns the unknown keys.
func loadConfigWarnKeys(path string) (config.Config, []string, error) {
	c, unknown, err := config.LoadChecked(path)
	if err != nil {
		return c, nil, err
	}
	for _, k := range unknown {
		fmt.Fprintf(os.Stderr, "warning: unknown config key %q ignored (check spelling and section placement)\n", k)
	}
	return c, unknown, nil
}

// statePath isolates every config, including profiles sharing a directory.
func statePath(cfgPath string) (string, error) {
	return state.PathForConfig(cfgPath)
}

// handshakeTimeout bounds the per-connection salt exchange so a stuck or
// malicious peer cannot wedge the sink's accept loop.
const handshakeTimeout = 10 * time.Second

// sidecarDBPath returns the sidecar surface DB path: the configured override
// when set, otherwise sidecar.db in the config dir. Letting each sink pin its
// own store avoids the per-profile XDG_CONFIG_HOME juggling that otherwise
// collides identities.
func sidecarDBPath(c config.Config) string {
	if c.SidecarPath != "" {
		return c.SidecarPath
	}
	return filepath.Join(config.Dir(), "sidecar.db")
}

func cmdInstallService(args []string) error {
	fs := flag.NewFlagSet("install-service", flag.ExitOnError)
	configPathFlag := fs.String("config", filepath.Join(config.Dir(), "config.toml"), "config path")
	printOnly := fs.Bool("print", false, "print the systemd unit or Windows task definition instead of installing it")
	uninstall := fs.Bool("uninstall", false, "stop and remove the installed unit or task")
	status := fs.Bool("status", false, "report whether the unit or task is installed and running")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("install-service: unexpected argument %q", fs.Arg(0))
	}
	modes := 0
	for _, set := range []bool{*printOnly, *uninstall, *status} {
		if set {
			modes++
		}
	}
	if modes > 1 {
		return errors.New("install-service: -print, -uninstall and -status are mutually exclusive")
	}
	c, err := loadConfigWarn(*configPathFlag)
	if err != nil {
		return err
	}
	if c.Role != "source" && c.Role != "sink" {
		return fmt.Errorf("role must be source or sink")
	}
	cfgPath, err := filepath.Abs(*configPathFlag)
	if err != nil {
		return err
	}
	defaultCfgPath, err := filepath.Abs(filepath.Join(config.Dir(), "config.toml"))
	if err != nil {
		return err
	}
	bin, err := os.Executable()
	if err != nil {
		return err
	}
	mode := serviceInstall
	switch {
	case *printOnly:
		mode = servicePrint
	case *uninstall:
		mode = serviceUninstall
	case *status:
		mode = serviceStatus
	}
	if runtime.GOOS == "windows" {
		return windowsTask(mode, c.Role, bin, cfgPath, defaultCfgPath)
	}
	if mode != servicePrint && mode != serviceInstall && runtime.GOOS != "linux" {
		return fmt.Errorf("install-service: -uninstall and -status are supported on Linux and Windows, not %s", runtime.GOOS)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	return systemdUnit(mode, c.Role, bin, cfgPath, defaultCfgPath, filepath.Join(home, ".config", "systemd", "user"), service.SystemctlUser)
}

type serviceMode int

const (
	serviceInstall serviceMode = iota
	servicePrint
	serviceUninstall
	serviceStatus
)

// windowsTask installs, prints, removes or reports the per-user logon task.
func windowsTask(mode serviceMode, role, bin, cfgPath, defaultCfgPath string) error {
	taskName := service.WindowsTaskNameForConfig(role, cfgPath, defaultCfgPath)
	if mode == serviceInstall || mode == servicePrint {
		account, sid, err := service.CurrentTaskUser()
		if err != nil {
			return err
		}
		task := service.WindowsTask{Name: taskName, Role: role, BinPath: bin, ConfigPath: cfgPath, Account: account, SID: sid}
		if mode == servicePrint {
			definition, err := service.WindowsTaskXML(task)
			if err != nil {
				return err
			}
			fmt.Print(definition)
			fmt.Fprintf(os.Stderr, "save the definition as UTF-16 and register it without elevation with:\n  schtasks /create /tn %q /xml <file> /f\n", taskName)
			return nil
		}
		sched, err := service.NewTaskScheduler()
		if err != nil {
			return err
		}
		if err := sched.Install(task); err != nil {
			return fmt.Errorf("%w. If an earlier version registered %q from an elevated prompt, delete it there once (schtasks /delete /tn %q /f) and run install-service again", err, taskName, taskName)
		}
		fmt.Printf("registered scheduled task %q for %s: starts at logon, not elevated, restarts on failure\nstart it now with:\n  schtasks /run /tn %q\n", taskName, account, taskName)
		if legacy := service.WindowsTaskName(role); legacy != taskName {
			// The old name is still the right one for the default profile, so
			// this only says how to check; it never deletes that task.
			fmt.Fprintf(os.Stderr, "note: an earlier version may have registered this profile as %q. Check that task's action with:\n  schtasks /query /tn %q /v /fo list\nand delete it only if the action uses --config %s\n",
				legacy, legacy, cfgPath)
		}
		return nil
	}
	sched, err := service.NewTaskScheduler()
	if err != nil {
		return err
	}
	if mode == serviceUninstall {
		removed, err := sched.Uninstall(taskName)
		if err != nil {
			return err
		}
		if removed {
			fmt.Printf("removed scheduled task %q\n", taskName)
		} else {
			fmt.Printf("scheduled task %q is not registered\n", taskName)
		}
		return nil
	}
	registered, err := sched.Registered(taskName)
	if err != nil {
		return err
	}
	if !registered {
		return fmt.Errorf("scheduled task %q is not registered", taskName)
	}
	fmt.Printf("scheduled task %q is registered\n", taskName)
	return sched.Describe(taskName)
}

// systemdUnit installs, prints, removes or reports the systemd user unit.
func systemdUnit(mode serviceMode, role, bin, cfgPath, defaultCfgPath, unitDir string, systemctl service.SystemctlRunner) error {
	unitName := service.UnitFileNameForConfig(role, cfgPath, defaultCfgPath)
	unitPath := filepath.Join(unitDir, unitName)
	username := ""
	if u, err := user.Current(); err == nil {
		username = u.Username
	}
	switch mode {
	case serviceUninstall:
		removed, err := service.RemoveUnit(systemctl, unitPath, unitName)
		if err != nil {
			return err
		}
		if removed {
			fmt.Printf("stopped and removed %s\n", unitPath)
		} else {
			fmt.Printf("%s is not installed\n", unitPath)
		}
		return nil
	case serviceStatus:
		if _, err := os.Lstat(unitPath); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("%s is not installed", unitPath)
			}
			return err
		}
		fmt.Printf("unit:    %s\n", unitPath)
		st := service.QueryUnit(systemctl, unitName)
		if !st.Known {
			fmt.Println("enabled: unknown (systemctl --user could not be run)\nactive:  unknown")
		} else {
			fmt.Printf("enabled: %s\nactive:  %s\n", yesNo(st.Enabled), yesNo(st.Active))
		}
		linger, known := service.LingerEnabled(username)
		switch {
		case !known:
			fmt.Println("linger:  unknown")
		case linger:
			fmt.Println("linger:  yes")
		default:
			fmt.Print("linger:  no\n" + service.LingerGuidance(shellQuote(username)))
		}
		if st.Known && !st.Active {
			return fmt.Errorf("%s is not active", unitName)
		}
		return nil
	}
	// The unit file is UTF-8 text. A path that is not would be written with
	// replacement characters and point somewhere else.
	if !utf8.ValidString(bin) || !utf8.ValidString(cfgPath) {
		return fmt.Errorf("install-service: the binary and config paths must be valid UTF-8")
	}
	unit := service.SystemdUnit(role, bin, cfgPath)
	if mode == servicePrint {
		fmt.Print(unit)
		return nil
	}
	if err := os.MkdirAll(unitDir, 0o700); err != nil { // #nosec G703 -- unitDir is fixed under the current user's home directory.
		return err
	}
	if err := os.WriteFile(unitPath, []byte(unit), 0o600); err != nil { // #nosec G703 -- role is validated, and the unit name is built only from [A-Za-z0-9_-] plus a hex hash, so it has no path separator.
		return err
	}
	fmt.Printf("wrote %s\nenable with:\n  systemctl --user daemon-reload\n  systemctl --user enable --now %s\n",
		unitPath, unitName)
	if username != "" {
		fmt.Print(service.LingerGuidance(shellQuote(username)))
	} else {
		fmt.Print(service.LingerGuidance(""))
	}
	// Earlier versions wrote every profile to the role's default unit name. If
	// that unit still runs this config, enabling the new one would start a
	// second daemon on it.
	if legacy := service.UnitFileName(role); legacy != unitName {
		if old, rerr := os.ReadFile(filepath.Join(unitDir, legacy)); rerr == nil && legacyUnitRunsConfig(string(old), cfgPath) { // #nosec G304 G703 -- fixed unit name under the user's systemd directory.
			fmt.Fprintf(os.Stderr, "warning: %s already runs this config under its old name. Stop it first, or two daemons will share the config:\n  systemctl --user disable --now %s\n  rm %s\n",
				legacy, legacy, shellQuote(filepath.Join(unitDir, legacy)))
		}
	}
	return nil
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

// legacyUnitRunsConfig reports whether a unit written by an earlier version
// starts the daemon on cfgPath. Those versions wrote the ExecStart line
// unquoted and ended it with "--config <path>", so the path is compared as the
// whole tail of that line: a config that merely shares a prefix is not a match.
func legacyUnitRunsConfig(unit, cfgPath string) bool {
	for _, line := range strings.Split(unit, "\n") {
		line = strings.TrimRight(line, " \t\r")
		if strings.HasPrefix(line, "ExecStart=") && strings.HasSuffix(line, " --config "+cfgPath) {
			return true
		}
	}
	return false
}

// shellQuote single-quotes s for a POSIX shell command that a person will paste.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func signalCtx() context.Context {
	ctx, cancel := context.WithCancel(context.Background())
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGINT, syscall.SIGTERM)
	go func() { <-ch; cancel() }()
	return ctx
}

func receiptHook(c config.Config, cfgPath, event string) func(wire.Payload) {
	if !c.Receipts.Enabled {
		return nil
	}
	id := receipt.Identity(c)
	log := &receipt.Log{
		Path:     receipt.ResolvePath(c, cfgPath),
		Role:     c.Role,
		SourceID: id,
		SinkID:   id,
	}
	var mu sync.Mutex
	return func(p wire.Payload) {
		mu.Lock()
		defer mu.Unlock()
		keys, err := loadReceiptKeys(c)
		if err != nil {
			fmt.Fprintln(os.Stderr, "warning: could not write receipt:", err)
			return
		}
		log.Key = keys[0]
		if err := log.Append(event, p, keys[1:]...); err != nil {
			fmt.Fprintln(os.Stderr, "warning: could not write receipt:", err)
		}
	}
}

func cmdReceipts(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: agentpantry receipts verify|show [flags]")
	}
	switch args[0] {
	case "verify":
		return cmdReceiptsVerify(args[1:])
	case "show":
		return cmdReceiptsShow(args[1:])
	default:
		return fmt.Errorf("unknown receipts subcommand %q (want verify or show)", args[0])
	}
}

func receiptsFlags(name string, args []string) (config.Config, string, string, error) {
	fs := flag.NewFlagSet(name, flag.ExitOnError)
	cfgPath := fs.String("config", filepath.Join(config.Dir(), "config.toml"), "config path")
	path := fs.String("path", "", "receipt log path (overrides config)")
	if err := fs.Parse(args); err != nil {
		return config.Config{}, "", "", err
	}
	c, err := loadConfigWarn(*cfgPath)
	if err != nil {
		return config.Config{}, "", "", err
	}
	p := *path
	if p == "" {
		p = receipt.ResolvePath(c, *cfgPath)
	}
	return c, *cfgPath, p, nil
}

func loadReceiptKeys(c config.Config) ([][]byte, error) {
	key, err := keyfile.Load(c.KeyPath)
	if err != nil {
		return nil, err
	}
	keys := [][]byte{key}
	if old, err := keyfile.Load(keyfile.OldKeyPath(c.KeyPath)); err == nil {
		keys = append(keys, old)
	}
	return keys, nil
}

func cmdReceiptsVerify(args []string) error {
	c, _, path, err := receiptsFlags("receipts verify", args)
	if err != nil {
		return err
	}
	keys, err := loadReceiptKeys(c)
	if err != nil {
		return err
	}
	n, err := receipt.Verify(path, keys...)
	if err != nil {
		return err
	}
	fmt.Printf("ok: %d receipt(s), chain intact\n", n)
	return nil
}

func cmdReceiptsShow(args []string) error {
	fs := flag.NewFlagSet("receipts show", flag.ExitOnError)
	cfgPath := fs.String("config", filepath.Join(config.Dir(), "config.toml"), "config path")
	pathFlag := fs.String("path", "", "receipt log path (overrides config)")
	last := fs.Int("last", 10, "number of most recent receipts to show")
	jsonOut := fs.Bool("json", false, "machine-readable JSON output")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *last < 0 {
		return fmt.Errorf("-last must not be negative")
	}
	c, err := loadConfigWarn(*cfgPath)
	if err != nil {
		return err
	}
	path := *pathFlag
	if path == "" {
		path = receipt.ResolvePath(c, *cfgPath)
	}
	recs, err := receipt.ReadAll(path)
	if err != nil {
		return err
	}
	if *last > 0 && len(recs) > *last {
		recs = recs[len(recs)-*last:]
	}
	if *jsonOut {
		b, err := json.MarshalIndent(recs, "", "  ")
		if err != nil {
			return err
		}
		fmt.Println(string(b))
		return nil
	}
	if len(recs) == 0 {
		fmt.Println("no receipts")
		return nil
	}
	for _, rec := range recs {
		fmt.Println(receipt.FormatLine(rec))
	}
	return nil
}
