package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"time"

	"github.com/escoffier-labs/agentpantry/internal/cdpvault"
	"github.com/escoffier-labs/agentpantry/internal/config"
	"github.com/escoffier-labs/agentpantry/internal/cookie"
	"github.com/escoffier-labs/agentpantry/internal/ffvault"
	"github.com/escoffier-labs/agentpantry/internal/keepass"
	"github.com/escoffier-labs/agentpantry/internal/keyfile"
	"github.com/escoffier-labs/agentpantry/internal/onepassword"
	"github.com/escoffier-labs/agentpantry/internal/policy"
	"github.com/escoffier-labs/agentpantry/internal/receipt"
	"github.com/escoffier-labs/agentpantry/internal/secretsrc"
	"github.com/escoffier-labs/agentpantry/internal/source"
	"github.com/escoffier-labs/agentpantry/internal/state"
	"github.com/escoffier-labs/agentpantry/internal/transport"
)

func buildVaults(c config.Config) ([]source.CookieReader, []string, error) {
	var vs []source.CookieReader
	var paths []string
	for _, b := range c.Browsers {
		switch b.Kind {
		case "chromium":
			vs = append(vs, newChromiumReader(b))
		case "firefox":
			vs = append(vs, &ffvault.Firefox{Profile: b.Profile, CookiePath: b.CookiePath})
		case "cdp":
			if err := cdpvault.ValidateLoopbackURL(b.URL, "http", "https"); err != nil {
				return nil, nil, fmt.Errorf("cdp browser %q must use a loopback URL: %w", b.Profile, err)
			}
			vs = append(vs, &cdpvault.CDP{BaseURL: b.URL})
		default:
			return nil, nil, fmt.Errorf("unsupported browser kind %q (supported: chromium, firefox, cdp)", b.Kind)
		}
		// cdp has no local file to watch; it syncs at startup and on other
		// browsers' file events.
		if b.Kind != "cdp" {
			paths = append(paths, b.CookiePath)
		}
	}
	return vs, paths, nil
}

// defaultCDPResync is the periodic resync a cdp source falls back to when
// resync_seconds is unset, because a DevTools endpoint has no file to watch.
const defaultCDPResync = 60 * time.Second

func cmdSource(args []string) error {
	fs := flag.NewFlagSet("source", flag.ExitOnError)
	cfgPath := fs.String("config", filepath.Join(config.Dir(), "config.toml"), "config path")
	stdio := fs.Bool("stdio", false, "stream frames to stdout instead of dialing the peer")
	once := fs.Bool("once", false, "sync once, then close the connection and exit")
	dryRun := fs.Bool("dry-run", false, "print a read-only plan of what this source would capture and where it would send it, then exit")
	jsonOut := fs.Bool("json", false, "machine-readable JSON output for -dry-run")
	detach := fs.Bool("detach-console", false, "Windows: release the console window (set by the installed scheduled task)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *detach {
		detachConsole()
	}
	if *jsonOut && !*dryRun {
		return errors.New("-json is only supported with -dry-run")
	}

	resolved, err := state.ResolveConfig(*cfgPath)
	if err != nil {
		return err
	}
	*cfgPath = resolved
	c, unknown, err := loadConfigWarnKeys(*cfgPath)
	if err != nil {
		return err
	}
	// The plan branches before the key is loaded, cookies or secrets are read,
	// the peer is dialed, a salt is sent, or state is written.
	if *dryRun {
		return runSourcePlan(os.Stdout, *cfgPath, c, *stdio, *once, *jsonOut, unknown)
	}
	if c.Peerless() {
		return errors.New("peerless config is for external-scheduler/doctor use and cannot run the sync loop because operators drive capture with explicit per-profile -config pairs")
	}
	key, err := keyfile.Load(c.KeyPath)
	if err != nil {
		return err
	}
	binding, err := state.NewBinding(*cfgPath, receipt.Identity(c), c.Peer)
	if err != nil {
		return err
	}
	syncer := &source.Syncer{StatePath: binding.ConfigPath + ".state.json", Binding: binding}
	if err = syncer.OpenState(); err != nil {
		return err
	}
	defer func() { _ = syncer.Close() }()
	vs, paths, err := buildVaults(c)
	if err != nil {
		return err
	}
	// Advisory near-expiry check on startup. Read-only sync cannot renew a
	// session; this only surfaces a looming re-auth and never blocks syncing.
	if c.WarnExpiryDays > 0 {
		within := time.Duration(c.WarnExpiryDays) * 24 * time.Hour
		warnSourceExpiry(context.Background(), vs, c.Domains, within, time.Now())
	}
	var secretReaders []source.SecretReader
	if c.SecretsDir != "" {
		secretReaders = append(secretReaders, &secretsrc.DirReader{Dir: c.SecretsDir})
		if _, statErr := os.Stat(c.SecretsDir); statErr == nil {
			paths = append(paths, c.SecretsDir)
		}
	}
	if c.KeepassPath != "" {
		secretReaders = append(secretReaders, &keepass.Reader{
			Path:     c.KeepassPath,
			Keyfile:  c.KeepassKeyfile,
			PassFile: c.KeepassPassFile,
			Tag:      c.KeepassTagOrDefault(),
		})
		if _, statErr := os.Stat(c.KeepassPath); statErr == nil {
			paths = append(paths, c.KeepassPath) // a vault save triggers a resync
		}
	}

	if c.OnePassword != nil {
		secretReaders = append(secretReaders, &onepassword.Reader{Config: *c.OnePassword})
	}

	var storageReaders []source.StorageReader
	for _, b := range c.Browsers {
		if !b.CaptureLocalStorage {
			continue
		}
		if b.Kind != "cdp" {
			return fmt.Errorf("capture_localstorage is only supported for kind = \"cdp\" browsers, not %q", b.Kind)
		}
		storageReaders = append(storageReaders, &cdpvault.CDP{BaseURL: b.URL})
	}

	resync := time.Duration(c.ResyncSeconds) * time.Second
	if c.OnePassword != nil && resync == 0 {
		resync = time.Duration(c.OnePassword.PollSeconds) * time.Second
	}
	hasCDP := false
	for _, b := range c.Browsers {
		if b.Kind == "cdp" {
			hasCDP = true
		}
	}
	if hasCDP && resync == 0 && !*once {
		resync = defaultCDPResync
		fmt.Fprintf(os.Stderr, "agentpantry: cdp source detected, defaulting resync to %ds\n", int(defaultCDPResync.Seconds()))
	}

	syncer.Vaults = vs
	syncer.Secrets = secretReaders
	syncer.Storage = storageReaders
	syncer.Policy = c.Domains
	syncer.SecretPolicy = c.SecretNames
	syncer.AfterPayload = receiptHook(c, *cfgPath, receipt.EventSend)

	ctx := signalCtx()
	syncOnce := func() error {
		syncer.Reset()
		return syncer.SyncOnce(ctx)
	}

	if *stdio {
		salt, serr := transport.SendSalt(os.Stdout)
		if serr != nil {
			return serr
		}
		sealer, serr := transport.NewSealer(key, salt)
		if serr != nil {
			return serr
		}
		syncer.Sealer = sealer
		syncer.Out = os.Stdout
		if *once {
			fmt.Fprintf(os.Stderr, "source: syncing once from %d store(s), streaming frame to stdout\n", len(paths))
			return syncOnce()
		}
		fmt.Fprintf(os.Stderr, "source: watching %d store(s), streaming frames to stdout\n", len(paths))
		return syncer.Watch(ctx, paths, 500*time.Millisecond, resync)
	}

	// TCP: reconnect with capped backoff so a sink restart or blip recovers.
	if *once {
		fmt.Printf("source: syncing once from %d store(s), pushing to %s\n", len(paths), c.Peer)
		conn, derr := net.Dial("tcp", c.Peer)
		if derr != nil {
			return derr
		}
		defer func() { _ = conn.Close() }()
		if err := conn.SetReadDeadline(time.Now().Add(handshakeTimeout)); err != nil {
			return err
		}
		salt, herr := transport.RecvSalt(conn)
		if herr != nil {
			return herr
		}
		if err := conn.SetReadDeadline(time.Time{}); err != nil {
			return err
		}
		sealer, serr := transport.NewSealer(key, salt)
		if serr != nil {
			return serr
		}
		syncer.Sealer = sealer
		syncer.Out = conn
		return syncOnce()
	}

	fmt.Printf("source: watching %d store(s), pushing to %s\n", len(paths), c.Peer)
	attempt := 0
	for {
		if ctx.Err() != nil {
			return nil
		}
		conn, derr := net.Dial("tcp", c.Peer)
		if derr != nil {
			if !sleepCtx(ctx, source.Backoff(attempt)) {
				return nil
			}
			attempt++
			continue
		}
		if err := conn.SetReadDeadline(time.Now().Add(handshakeTimeout)); err != nil {
			_ = conn.Close()
			return err
		}
		salt, herr := transport.RecvSalt(conn)
		if herr != nil {
			_ = conn.Close()
			if !sleepCtx(ctx, source.Backoff(attempt)) {
				return nil
			}
			attempt++
			continue
		}
		if err := conn.SetReadDeadline(time.Time{}); err != nil {
			_ = conn.Close()
			return err
		}
		sealer, serr := transport.NewSealer(key, salt)
		if serr != nil {
			_ = conn.Close()
			return serr
		}
		syncer.Sealer = sealer
		syncer.Out = conn
		syncer.Reset()
		attempt = 0
		werr := syncer.Watch(ctx, paths, 500*time.Millisecond, resync)
		_ = conn.Close()
		if ctx.Err() != nil {
			return nil
		}
		fmt.Fprintln(os.Stderr, "source: connection lost, reconnecting:", werr)
		if !sleepCtx(ctx, source.Backoff(attempt)) {
			return nil
		}
		attempt++
	}
}

// warnNearExpiry writes one advisory line per cookie expiring within the window
// and returns how many it named. The sync is read-only and cannot renew a
// session, so this only makes a looming re-auth visible; true auto-refresh
// (re-navigating the site to renew the cookie) is a future feature outside the
// read-only sync scope. Returns 0 and writes nothing when nothing is due.
func warnNearExpiry(w io.Writer, cookies []cookie.Cookie, within time.Duration, now time.Time) int {
	due := cookie.NearExpiry(cookies, within, now)
	days := int(within / (24 * time.Hour))
	for _, c := range due {
		when := time.Unix(cookie.ExpiresUnix(c.ExpiresUTC), 0).UTC().Format("2006-01-02")
		fmt.Fprintf(w, "warning: cookie %s@%s expires %s (within %dd); re-auth needed\n", c.Name, c.Host, when, days)
	}
	return len(due)
}

// warnSourceExpiry does a one-shot read of the source vaults and warns about any
// cookies expiring within the configured window. It is advisory and never blocks
// syncing: read errors are reported and skipped.
func warnSourceExpiry(ctx context.Context, vaults []source.CookieReader, p policy.Domain, within time.Duration, now time.Time) {
	for _, v := range vaults {
		cs, err := v.ReadCookies(ctx)
		if err != nil {
			fmt.Fprintln(os.Stderr, "warning: could not read cookies for expiry check:", err)
			continue
		}
		var permitted []cookie.Cookie
		for _, c := range cs {
			if p.Permit(c.Host) {
				permitted = append(permitted, c)
			}
		}
		warnNearExpiry(os.Stderr, permitted, within, now)
	}
}

// sleepCtx waits d or until ctx is done; returns false if ctx was cancelled.
func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
