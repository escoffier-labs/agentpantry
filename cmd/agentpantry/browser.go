package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/escoffier-labs/agentpantry/internal/browser"
	"github.com/escoffier-labs/agentpantry/internal/cdpvault"
	"github.com/escoffier-labs/agentpantry/internal/cookie"
	"github.com/escoffier-labs/agentpantry/internal/policy"
	"github.com/escoffier-labs/agentpantry/internal/surface"
	"github.com/escoffier-labs/agentpantry/internal/webstorage"
)

// cookieWriter is the narrow CDP cookie surface used by writeBrowserCookies.
type cookieWriter interface {
	WriteCookies(ctx context.Context, cookies []cookie.Cookie) (int, error)
	ReadCookies(ctx context.Context) ([]cookie.Cookie, error)
}

type cookieReader interface {
	ReadCookies(ctx context.Context) ([]cookie.Cookie, error)
}

const browserCookieReplayTimeout = 10 * time.Second

const browserVerifyTimeout = 30 * time.Second

// cookieReplayWarning reports a non-fatal retry failure without exposing CDP
// transport details, which may contain browser session information.
type cookieReplayWarning struct{}

func (*cookieReplayWarning) Error() string {
	return "cookie replay after storage hydration failed"
}

// cookieReplaySlot identifies a replay slot after Chromium's domain-cookie
// canonicalization. It is intentionally local to replay matching: cookie.Key
// preserves host-only versus domain-cookie semantics for other callers.
func cookieReplaySlot(ck cookie.Cookie) string {
	ck.Host = strings.TrimPrefix(ck.Host, ".")
	return cookie.Key(ck)
}

// writeBrowserCookies applies cookies through writer, runs hydrate, then replays
// only slots no longer present. This restores cookies Chrome omitted from the
// first bulk set without overwriting values a site rotated while hydrating.
func writeBrowserCookies(restoreCtx, signalCtx context.Context, writer cookieWriter, cookies []cookie.Cookie, hydrate func() error) (int, error) {
	if len(cookies) == 0 {
		return 0, hydrate()
	}
	skipped, err := writer.WriteCookies(restoreCtx, cookies)
	if err != nil {
		return 0, err
	}
	if err := hydrate(); err != nil {
		return 0, err
	}
	replayCtx, cancelReplay := context.WithTimeout(signalCtx, browserCookieReplayTimeout)
	defer cancelReplay()
	if err := signalCtx.Err(); err != nil {
		return skipped, err
	}
	present, err := writer.ReadCookies(replayCtx)
	if err != nil {
		if signalErr := signalCtx.Err(); signalErr != nil {
			return skipped, signalErr
		}
		return skipped, &cookieReplayWarning{}
	}
	presentSlots := make(map[string]struct{}, len(present))
	for _, ck := range present {
		presentSlots[cookieReplaySlot(ck)] = struct{}{}
	}
	backupSlots := make(map[string]struct{}, len(cookies))
	for _, ck := range cookies {
		backupSlots[cookieReplaySlot(ck)] = struct{}{}
	}
	missingSlots := make(map[string]struct{}, len(backupSlots))
	for slot := range backupSlots {
		if _, exists := presentSlots[slot]; !exists {
			missingSlots[slot] = struct{}{}
		}
	}
	missing := make([]cookie.Cookie, 0, len(cookies))
	for _, ck := range cookies {
		if _, exists := missingSlots[cookieReplaySlot(ck)]; exists {
			missing = append(missing, ck)
		}
	}
	if len(missing) == 0 {
		return skipped, nil
	}
	if _, err := writer.WriteCookies(replayCtx, missing); err != nil {
		if signalErr := signalCtx.Err(); signalErr != nil {
			return skipped, signalErr
		}
		return skipped, &cookieReplayWarning{}
	}
	return skipped, nil
}

func readBrowserVerifyCookies(signalCtx context.Context, reader cookieReader) ([]cookie.Cookie, error) {
	verifyCtx, cancelVerify := context.WithTimeout(signalCtx, browserVerifyTimeout)
	defer cancelVerify()
	return reader.ReadCookies(verifyCtx)
}

// distinctStorageOrigins returns the sorted unique origins in items, so the
// launch helper can open a tab on each one (giving it a live frame for
// localStorage).
func distinctStorageOrigins(items []webstorage.Item) []string {
	seen := map[string]struct{}{}
	var out []string
	for _, it := range canonicalStorageItems(items) {
		if _, ok := seen[it.Origin]; ok {
			continue
		}
		seen[it.Origin] = struct{}{}
		out = append(out, it.Origin)
	}
	sort.Strings(out)
	return out
}

// browserRestoreTimeout returns the outer restore budget for cmdBrowser.
// Cookie write, target creation, and serial per-origin frame lookup + seed
// share one context; scale 30s base + 20s per distinct origin, capped at 5m.
func browserRestoreTimeout(originCount int) time.Duration {
	const (
		base      = 30 * time.Second
		perOrigin = 20 * time.Second
		maxBudget = 5 * time.Minute
	)
	if originCount <= 0 {
		return base
	}
	// Cap before multiply so math.MaxInt (and other huge counts) cannot overflow.
	maxOrigins := int((maxBudget - base) / perOrigin)
	if originCount > maxOrigins {
		return maxBudget
	}
	return base + time.Duration(originCount)*perOrigin
}

func handleBrowserRestoreAndCleanup(restoreErr, cleanupErr error, warnf func(string, ...any)) error {
	if restoreErr != nil && cleanupErr != nil {
		return errors.Join(restoreErr, fmt.Errorf("close bootstrap targets: %w", cleanupErr))
	}
	if restoreErr != nil {
		return restoreErr
	}
	if cleanupErr != nil {
		warnf("warning: unable to close bootstrap browser targets\n")
	}
	return nil
}

func cmdBrowser(args []string) error {
	fs := flag.NewFlagSet("browser", flag.ExitOnError)
	sidecarPath := fs.String("sidecar", "", "path to a sidecar.db store")
	cfgPath := fs.String("config", "", "sink config path used to derive the sidecar path and domains")
	domainList := fs.String("domains", "", "comma-separated domain suffixes to restore")
	headless := fs.Bool("headless", false, "launch with --headless=new instead of a headed window")
	profile := fs.String("profile", "", "user-data-dir for the automation profile (default: a throwaway temp dir)")
	port := fs.Int("port", 9222, "loopback remote debugging port")
	chromeBin := fs.String("chrome", "", "path to a Chrome/Chromium binary (default: search PATH)")
	keepOpen := fs.Bool("keep-open", false, "leave the browser running until interrupted, for a scraper to attach")
	verify := fs.Bool("verify", false, "read cookies back through CDP and report expected vs present")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if (*sidecarPath == "") == (*cfgPath == "") {
		return fmt.Errorf("pass exactly one of -sidecar or -config")
	}
	domains, err := parseRestoreDomains(*domainList)
	if err != nil {
		return err
	}

	store := *sidecarPath
	var configuredDomains policy.Domain
	if *cfgPath != "" {
		c, cerr := loadConfigWarn(*cfgPath)
		if cerr != nil {
			return cerr
		}
		store = sidecarDBPath(c)
		configuredDomains = c.Domains
	}

	sc, err := surface.OpenSidecarReadOnly(store)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			fmt.Fprintln(os.Stderr, "no sidecar store at", store)
			os.Exit(2)
		}
		return err
	}
	defer sc.Close()
	cookies, err := sc.List()
	if err != nil {
		return err
	}
	cookies = narrowRestoreCookies(cookies, domains, configuredDomains)
	cookies, _ = skipExpiredRestoreCookies(cookies, time.Now())
	items, err := sc.ListStorage()
	if err != nil {
		return err
	}
	storage := canonicalStorageItems(narrowRestoreStorage(items, domains, configuredDomains))
	storageOrigins := distinctStorageOrigins(storage)

	// A throwaway automation profile unless the operator names one. Never a real
	// user profile.
	profileDir := *profile
	cleanup := func() {}
	if profileDir == "" {
		d, terr := os.MkdirTemp("", "agentpantry-chrome-")
		if terr != nil {
			return terr
		}
		profileDir = d
		cleanup = func() { _ = os.RemoveAll(d) }
	}
	defer cleanup()

	ctx := signalCtx()
	base, stop, err := browser.Launch(ctx, browser.Options{
		BinaryPath: *chromeBin,
		ProfileDir: profileDir,
		Port:       *port,
		Headless:   *headless,
		OpenURLs:   storageOrigins, // headed tabs; headless hydrates origins through CDP
	})
	if err != nil {
		return err
	}
	defer func() { _ = stop() }()

	if err := browser.WaitForCDP(ctx, base, 20*time.Second); err != nil {
		return err
	}

	rctx, cancel := context.WithTimeout(ctx, browserRestoreTimeout(len(storageOrigins)))
	defer cancel()
	cdp := &cdpvault.CDP{BaseURL: base}
	var written int
	var bootstrapIDs []string
	cookieSkipped, err := writeBrowserCookies(rctx, ctx, cdp, cookies, func() error {
		var err error
		if *headless {
			if len(storage) > 0 {
				bootstrapIDs, err = cdp.OpenStorageOrigins(rctx, storageOrigins)
				if err != nil {
					return err
				}
			}
			// Bind hydration to the bootstrap target IDs OpenStorageOrigins
			// returned; never resolve an arbitrary same-origin page.
			written, err = cdp.WriteStorageViaTargets(rctx, storage, bootstrapIDs)
		} else {
			// Headed mode opens a tab per origin at launch, then seeds each frame.
			written, err = cdp.WriteStorageViaFrames(rctx, storage)
		}
		if err != nil {
			return err
		}
		return nil
	})
	var replayWarning *cookieReplayWarning
	if errors.As(err, &replayWarning) {
		fmt.Fprintln(os.Stderr, "warning: cookie replay after storage hydration failed")
		err = nil
	}
	var cleanupErr error
	if len(bootstrapIDs) > 0 {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 5*time.Second)
		cleanupErr = cdp.CloseTargets(cleanupCtx, bootstrapIDs)
		cleanupCancel()
	}
	if resultErr := handleBrowserRestoreAndCleanup(err, cleanupErr, func(format string, args ...any) {
		fmt.Fprintf(os.Stderr, format, args...)
	}); resultErr != nil {
		return resultErr
	}
	fmt.Printf("browser ready at %s\nrestored %d cookie(s) (%d expired skipped), wrote %d of %d localStorage item(s)\n",
		base, len(cookies), cookieSkipped, written, len(storage))

	if *verify {
		present, verr := readBrowserVerifyCookies(ctx, cdp)
		if verr != nil {
			return fmt.Errorf("verify readback: %w", verr)
		}
		rows, missing := restoreVerifyRows(cookies, present)
		printRestoreVerify(rows)
		if missing > 0 {
			return fmt.Errorf("verify failed: %d expected cookie(s) absent", missing)
		}
	}

	if *keepOpen {
		fmt.Printf("keeping the browser open; attach a scraper to %s. Ctrl-C to stop.\n", base)
		<-ctx.Done()
	}
	return nil
}
