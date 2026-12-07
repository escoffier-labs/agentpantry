package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/escoffier-labs/agentpantry/internal/config"
	"github.com/escoffier-labs/agentpantry/internal/cookie"
	"github.com/escoffier-labs/agentpantry/internal/doctor"
	"github.com/escoffier-labs/agentpantry/internal/keyfile"
	"github.com/escoffier-labs/agentpantry/internal/receipt"
	"github.com/escoffier-labs/agentpantry/internal/state"
	"github.com/escoffier-labs/agentpantry/internal/surface"
)

func cmdDoctor(args []string) error {
	fs := flag.NewFlagSet("doctor", flag.ExitOnError)
	cfgPath := fs.String("config", filepath.Join(config.Dir(), "config.toml"), "config path")
	timeout := fs.Duration("timeout", 3*time.Second, "peer reachability dial timeout")
	skipNet := fs.Bool("no-net", false, "skip the peer reachability check")
	jsonOut := fs.Bool("json", false, "machine-readable JSON output")
	if err := fs.Parse(args); err != nil {
		return err
	}

	if _, statErr := os.Stat(*cfgPath); errors.Is(statErr, os.ErrNotExist) {
		if *jsonOut {
			printDoctorJSON(map[string]any{
				"configured":  false,
				"config_path": *cfgPath,
				"checks": []any{
					map[string]any{"name": "config", "status": "FAIL", "detail": "config missing: " + *cfgPath},
				},
				"fail_count":      1,
				"warn_count":      0,
				"skipped_network": *skipNet,
			})
			os.Exit(2)
		}
		return fmt.Errorf("load config: open %s: no such file or directory", *cfgPath)
	}

	c, unknown, err := config.LoadChecked(*cfgPath)
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}
	if c.Receipts.Enabled && c.Receipts.Path == "" {
		c.Receipts.Path = receipt.ResolvePath(c, *cfgPath)
	}
	checks := doctor.Run(c)
	for _, k := range unknown {
		checks = append(checks, doctor.Check{
			Name:   "config-key",
			Status: doctor.Warn,
			Detail: fmt.Sprintf("unknown key %q ignored (check spelling and section placement)", k),
		})
	}
	if c.Role == "source" && !*skipNet {
		if c.Peerless() {
			checks = append(checks, doctor.Peerless())
		} else {
			checks = append(checks, doctor.PeerReachable(c.Peer, *timeout))
		}
	}
	if *jsonOut {
		printDoctorJSON(doctorPayload(*cfgPath, c, checks, *skipNet))
		if doctor.HasFail(checks) {
			return fmt.Errorf("doctor found problems")
		}
		return nil
	}
	for _, ck := range checks {
		fmt.Printf("[%-4s] %s: %s\n", ck.Status, ck.Name, ck.Detail)
	}
	if doctor.HasFail(checks) {
		return fmt.Errorf("doctor found problems")
	}
	return nil
}

func doctorPayload(cfgPath string, c config.Config, checks []doctor.Check, skippedNetwork bool) map[string]any {
	rows := make([]map[string]any, 0, len(checks))
	failCount := 0
	warnCount := 0
	for _, ck := range checks {
		status := ck.Status.String()
		switch ck.Status {
		case doctor.Fail:
			failCount++
		case doctor.Warn:
			warnCount++
		}
		rows = append(rows, map[string]any{
			"name":   ck.Name,
			"status": status,
			"detail": ck.Detail,
		})
	}
	surfaces := c.Surfaces
	if surfaces == nil {
		surfaces = []string{}
	}
	allow := c.Domains.Allow
	if allow == nil {
		allow = []string{}
	}
	deny := c.Domains.Deny
	if deny == nil {
		deny = []string{}
	}
	secretAllow := c.SecretNames.Allow
	if secretAllow == nil {
		secretAllow = []string{}
	}
	secretDeny := c.SecretNames.Deny
	if secretDeny == nil {
		secretDeny = []string{}
	}
	return map[string]any{
		"configured":      true,
		"config_path":     cfgPath,
		"role":            c.Role,
		"peer":            c.Peer,
		"surfaces":        surfaces,
		"browser_count":   len(c.Browsers),
		"adapter_count":   len(c.Adapters),
		"allow":           allow,
		"deny":            deny,
		"secret_allow":    secretAllow,
		"secret_deny":     secretDeny,
		"resync_seconds":  c.ResyncSeconds,
		"checks":          rows,
		"fail_count":      failCount,
		"warn_count":      warnCount,
		"skipped_network": skippedNetwork,
	}
}

func printDoctorJSON(payload map[string]any) {
	b, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
	fmt.Println(string(b))
}

// cmdStatus reports the active configuration. With -all it summarizes every
// per-profile config instead, because a deployment that captures per browser
// profile keeps the real state in those files: reporting only the canonical
// config shows "never synced" on a box that synced this morning.
func cmdStatus(args []string) error {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	cfgPath := fs.String("config", filepath.Join(config.Dir(), "config.toml"), "config path")
	jsonOut := fs.Bool("json", false, "machine-readable JSON output")
	all := fs.Bool("all", false, "summarize every per-profile config instead of the canonical one")
	profilesDir := fs.String("profiles", filepath.Join(config.Dir(), "profiles"), "directory of per-profile configs used by -all")
	if err := fs.Parse(args); err != nil {
		return err
	}

	if *all {
		return statusAll(*profilesDir, *jsonOut)
	}

	if _, statErr := os.Stat(*cfgPath); errors.Is(statErr, os.ErrNotExist) {
		fmt.Fprintln(os.Stderr, "unwired: no config at", *cfgPath)
		os.Exit(2)
	}

	c, err := loadConfigWarn(*cfgPath)
	if err != nil {
		return err // -> main exits 1
	}

	_, keyErr := os.Stat(c.KeyPath)
	keyPresent := keyErr == nil
	_, oldKeyErr := os.Stat(keyfile.OldKeyPath(c.KeyPath))
	rotationInProgress := oldKeyErr == nil

	st, _ := state.LoadForDisplay(*cfgPath)
	lastSync := "never"
	if st.LastSyncUnix > 0 {
		lastSync = time.Unix(st.LastSyncUnix, 0).Format(time.RFC3339)
	}

	if *jsonOut {
		allow := c.Domains.Allow
		if allow == nil {
			allow = []string{}
		}
		deny := c.Domains.Deny
		if deny == nil {
			deny = []string{}
		}
		surfaces := c.Surfaces
		if surfaces == nil {
			surfaces = []string{}
		}
		payload := map[string]any{
			"role":                 c.Role,
			"configured":           true,
			"peer":                 c.Peer,
			"key_present":          keyPresent,
			"surfaces":             surfaces,
			"browsers":             len(c.Browsers),
			"allow":                allow,
			"deny":                 deny,
			"last_sync":            lastSync,
			"last_cookies":         st.Cookies,
			"last_secrets":         st.Secrets,
			"last_storage":         st.Storage,
			"rotation_in_progress": rotationInProgress,
		}
		b, err := json.MarshalIndent(payload, "", "  ")
		if err != nil {
			return err
		}
		fmt.Println(string(b))
		return nil
	}

	fmt.Printf("role:     %s\npeer:     %s\nkey:      %s\nsurfaces: %v\nbrowsers: %d\nallow:    %v\ndeny:     %v\n",
		c.Role, c.Peer, c.KeyPath, c.Surfaces, len(c.Browsers), c.Domains.Allow, c.Domains.Deny)
	if rotationInProgress {
		fmt.Printf("rotation: in progress (old key at %s)\n", keyfile.OldKeyPath(c.KeyPath))
	}
	fmt.Printf("last sync: %s (cookies %d, secrets %d, localStorage %d)\n", lastSync, st.Cookies, st.Secrets, st.Storage)
	return nil
}

// profileSummary is one per-profile config as reported by `status -all`.
type profileSummary struct {
	Profile   string   `json:"profile"`
	Role      string   `json:"role"`
	Peer      string   `json:"peer"`
	Lanes     []string `json:"lanes,omitempty"`
	Surfaces  []string `json:"surfaces,omitempty"`
	Adapters  int      `json:"adapters"`
	Domains   int      `json:"domains"`
	Store     string   `json:"store,omitempty"`
	StoreNote string   `json:"store_note,omitempty"`
	Cookies   *int     `json:"cookies,omitempty"`
	Updated   string   `json:"updated,omitempty"`
}

// summarizeProfiles reads every *.toml in dir. It reports a store only when the
// config names one: a sink that relies on the default path resolves it against
// its own XDG config dir, which cannot be inferred from another process, and
// guessing would reproduce the misleading count this command exists to fix.
func summarizeProfiles(dir string) ([]profileSummary, error) {
	// ReadDir, not Glob: dir is an operator path and may contain glob
	// metacharacters, which Glob would interpret as a pattern.
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var paths []string
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".toml") {
			continue
		}
		paths = append(paths, filepath.Join(dir, e.Name()))
	}
	sort.Strings(paths)
	out := make([]profileSummary, 0, len(paths))
	for _, path := range paths {
		c, err := loadConfigWarn(path)
		if err != nil {
			out = append(out, profileSummary{
				Profile:   strings.TrimSuffix(filepath.Base(path), ".toml"),
				StoreNote: "unreadable: " + err.Error(),
			})
			continue
		}
		p := profileSummary{
			Profile:  strings.TrimSuffix(filepath.Base(path), ".toml"),
			Role:     c.Role,
			Peer:     c.Peer,
			Surfaces: c.Surfaces,
			Adapters: len(c.Adapters),
			Domains:  len(c.Domains.Allow),
		}
		for _, b := range c.Browsers {
			laneDesc := b.Kind
			switch {
			case b.URL != "":
				laneDesc += " " + b.URL
			case b.CookiePath != "":
				laneDesc += " " + b.CookiePath
			}
			p.Lanes = append(p.Lanes, laneDesc)
		}
		if c.SidecarPath != "" {
			p.Store = c.SidecarPath
			switch {
			case !filepath.IsAbs(c.SidecarPath):
				// The sink opens sidecar_path as written (sidecarDBPath), so a
				// relative path resolves against that process's working
				// directory, which cannot be known from here.
				p.StoreNote = "relative path (resolved against the sink's working directory, not checked)"
			default:
				info, statErr := os.Stat(c.SidecarPath)
				switch {
				case statErr == nil:
					p.Updated = info.ModTime().UTC().Format(time.RFC3339)
					sc, openErr := surface.OpenSidecarReadOnly(c.SidecarPath)
					if openErr != nil {
						p.StoreNote = "store unreadable: " + openErr.Error()
						break
					}
					cookies, listErr := sc.List()
					_ = sc.Close()
					if listErr != nil {
						p.StoreNote = "store unreadable: " + listErr.Error()
						break
					}
					n := len(cookies)
					p.Cookies = &n
				case !errors.Is(statErr, os.ErrNotExist):
					p.StoreNote = "store unreadable: " + statErr.Error()
				}
			}
		} else if c.Role == "sink" {
			p.StoreNote = "default path (not resolved from here)"
		}
		out = append(out, p)
	}
	return out, nil
}

func statusAll(dir string, jsonOut bool) error {
	rows, err := summarizeProfiles(dir)
	if err != nil {
		return err
	}
	if len(rows) == 0 {
		fmt.Fprintf(os.Stderr, "no per-profile configs in %s\n", dir)
		os.Exit(2)
	}
	if jsonOut {
		payload := map[string]any{
			"profiles_dir": dir,
			"count":        len(rows),
			"profiles":     rows,
		}
		b, err := json.MarshalIndent(payload, "", "  ")
		if err != nil {
			return err
		}
		fmt.Println(string(b))
		return nil
	}
	fmt.Printf("profiles: %d in %s\n", len(rows), dir)
	for _, r := range rows {
		detail := ""
		switch {
		case len(r.Lanes) > 0:
			detail = "lane " + strings.Join(r.Lanes, ", ")
		case r.Store != "":
			detail = "store " + r.Store
			if r.StoreNote != "" {
				detail += " (" + r.StoreNote + ")"
			}
		case r.Role == "sink" && r.StoreNote != "":
			detail = r.StoreNote + fmt.Sprintf(" (%d adapter(s))", r.Adapters)
		case r.StoreNote != "":
			detail = r.StoreNote
		}
		cookies := "-"
		if r.Cookies != nil {
			cookies = fmt.Sprintf("%d cookies", *r.Cookies)
		}
		updated := r.Updated
		if updated == "" {
			updated = "-"
		}
		fmt.Printf("  %-26s %-7s %-34s %-12s %s\n",
			r.Profile, r.Role, detail, cookies, updated)
	}
	return nil
}

// cmdInventory summarizes the contents of a sidecar backup store: how many
// cookies it holds, the per-host breakdown, the session vs persistent split,
// and which auth cookies are near expiry. status reports config and a last-sync
// count; this reads the actual store so you can see what a backup contains
// without poking the SQLite schema by hand.
func cmdInventory(args []string) error {
	fs := flag.NewFlagSet("inventory", flag.ExitOnError)
	defStore := filepath.Join(config.Dir(), "sidecar.db")
	store := fs.String("store", defStore, "path to a sidecar.db store")
	jsonOut := fs.Bool("json", false, "machine-readable JSON output")
	expiryDays := fs.Int("expiry-days", 14, "near-expiry window in days")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *expiryDays < 0 {
		return fmt.Errorf("-expiry-days must not be negative")
	}

	// Read-only: inventory reports on existing backups and must not create a
	// store on a typo or mutate an operator-supplied file.
	sc, err := surface.OpenSidecarReadOnly(*store)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			fmt.Fprintln(os.Stderr, "no sidecar store at", *store)
			os.Exit(2)
		}
		return err
	}
	defer sc.Close()
	cookies, err := sc.List()
	if err != nil {
		return err
	}

	now := time.Now()
	within := time.Duration(*expiryDays) * 24 * time.Hour
	sessionOnly := 0
	hostCount := map[string]int{}
	for _, c := range cookies {
		if c.ExpiresUTC <= 0 {
			sessionOnly++
		}
		hostCount[c.Host]++
	}
	near := cookie.NearExpiry(cookies, within, now)

	storageItems, err := sc.ListStorage()
	if err != nil {
		return err
	}
	storageOrigins := map[string]struct{}{}
	for _, it := range storageItems {
		storageOrigins[it.Origin] = struct{}{}
	}

	type hostStat struct {
		Host  string
		Count int
	}
	hosts := make([]hostStat, 0, len(hostCount))
	for h, n := range hostCount {
		hosts = append(hosts, hostStat{h, n})
	}
	sort.Slice(hosts, func(i, j int) bool {
		if hosts[i].Count != hosts[j].Count {
			return hosts[i].Count > hosts[j].Count
		}
		return hosts[i].Host < hosts[j].Host
	})

	if *jsonOut {
		hostList := make([]map[string]any, 0, len(hosts))
		for _, h := range hosts {
			hostList = append(hostList, map[string]any{"host": h.Host, "count": h.Count})
		}
		nearList := make([]map[string]any, 0, len(near))
		for _, c := range near {
			nearList = append(nearList, map[string]any{
				"host":    c.Host,
				"name":    c.Name,
				"expires": time.Unix(cookie.ExpiresUnix(c.ExpiresUTC), 0).UTC().Format(time.RFC3339),
			})
		}
		payload := map[string]any{
			"store":                *store,
			"total":                len(cookies),
			"persistent":           len(cookies) - sessionOnly,
			"session_only":         sessionOnly,
			"hosts":                hostList,
			"near_expiry_days":     *expiryDays,
			"near_expiry":          nearList,
			"localstorage_items":   len(storageItems),
			"localstorage_origins": len(storageOrigins),
		}
		b, err := json.MarshalIndent(payload, "", "  ")
		if err != nil {
			return err
		}
		fmt.Println(string(b))
		return nil
	}

	fmt.Printf("store:    %s\ncookies:  %d (%d persistent, %d session)\nhosts:    %d\n",
		*store, len(cookies), len(cookies)-sessionOnly, sessionOnly, len(hosts))
	for _, h := range hosts {
		fmt.Printf("  %5d  %s\n", h.Count, h.Host)
	}
	fmt.Printf("localStorage: %d item(s) across %d origin(s)\n", len(storageItems), len(storageOrigins))
	if len(near) == 0 {
		fmt.Printf("near-expiry (within %dd): none\n", *expiryDays)
	} else {
		fmt.Printf("near-expiry (within %dd):\n", *expiryDays)
		for _, c := range near {
			fmt.Printf("  %s  %s @ %s\n",
				time.Unix(cookie.ExpiresUnix(c.ExpiresUTC), 0).UTC().Format("2006-01-02"),
				c.Name, c.Host)
		}
	}
	return nil
}
