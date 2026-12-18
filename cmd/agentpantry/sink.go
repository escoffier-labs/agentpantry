package main

import (
	"flag"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/escoffier-labs/agentpantry/internal/config"
	"github.com/escoffier-labs/agentpantry/internal/doctor"
	"github.com/escoffier-labs/agentpantry/internal/keyfile"
	"github.com/escoffier-labs/agentpantry/internal/receipt"
	"github.com/escoffier-labs/agentpantry/internal/sink"
	"github.com/escoffier-labs/agentpantry/internal/surface"
	"github.com/escoffier-labs/agentpantry/internal/transport"
)

// authTimeout bounds the wait for a connection's first authenticated frame.
// The source syncs immediately after connecting, so a legitimate peer
// authenticates well within this; anyone else is reaped.
const authTimeout = 30 * time.Second

// maxSinkConns caps concurrently served sink connections.
const maxSinkConns = 32

// newSinkOpener derives a per-session opener, re-reading the key files so a
// key rotation takes effect for new connections without a sink restart.
// During a rotation grace window (a psk.key.old beside the key) frames are
// accepted under either key, new key first, and an old-key session logs a
// reminder to finish the rotation.
func newSinkOpener(keyPath string, salt []byte) (sink.FrameOpener, error) {
	key, err := keyfile.Load(keyPath)
	if err != nil {
		return nil, fmt.Errorf("load key: %w", err)
	}
	oldPath := keyfile.OldKeyPath(keyPath)
	if _, statErr := os.Lstat(oldPath); statErr != nil {
		return transport.NewOpener(key, salt)
	}
	oldKey, err := keyfile.Load(oldPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "warning: rotation in progress but old key at %s is unusable (%v); accepting only the current key\n", oldPath, err)
		return transport.NewOpener(key, salt)
	}
	fo, err := transport.NewFallbackOpener(key, oldKey, salt)
	if err != nil {
		return nil, err
	}
	fo.OnFallback = func() {
		fmt.Fprintln(os.Stderr, "sink: WARN peer authenticated with the pre-rotation key; update the source's key, then run 'agentpantry rotate-key -finish'")
	}
	return fo, nil
}

func cmdSink(args []string) error {
	fs := flag.NewFlagSet("sink", flag.ExitOnError)
	cfgPath := fs.String("config", filepath.Join(config.Dir(), "config.toml"), "config path")
	stdio := fs.Bool("stdio", false, "read frames from stdin instead of listening on a port")
	detach := fs.Bool("detach-console", false, "Windows: release the console window (set by the installed scheduled task)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *detach {
		detachConsole()
	}
	c, err := loadConfigWarn(*cfgPath)
	if err != nil {
		return err
	}
	// Fail fast on an unusable key, but load per session below so rotation
	// takes effect without a restart.
	if _, err := keyfile.Load(c.KeyPath); err != nil {
		return err
	}

	var cookieSurfaces []sink.CookieSurface
	var secretSurfaces []sink.SecretSurface
	var storageSurfaces []sink.StorageSurface
	var closers []func() error

	for _, name := range c.Surfaces {
		switch name {
		case "sidecar":
			sc, err := surface.NewSidecar(sidecarDBPath(c))
			if err != nil {
				return err
			}
			cookieSurfaces = append(cookieSurfaces, sc)
			storageSurfaces = append(storageSurfaces, sc)
			closers = append(closers, sc.Close)
		case "chrome":
			if len(c.Browsers) == 0 {
				return fmt.Errorf("chrome surface requires a [[browsers]] entry with cookie_path")
			}
			cs, closeFn, err := newChromeSurface(c.Browsers[0].CookiePath)
			if err != nil {
				return err
			}
			cookieSurfaces = append(cookieSurfaces, cs)
			closers = append(closers, closeFn)
		case "secrets":
			if c.SecretsDir == "" {
				return fmt.Errorf("secrets surface requires secrets_dir in config")
			}
			sd, err := surface.NewSecretDir(c.SecretsDir)
			if err != nil {
				return err
			}
			secretSurfaces = append(secretSurfaces, sd)
		default:
			return fmt.Errorf("unknown surface %q", name)
		}
	}
	for _, a := range c.Adapters {
		switch a.Type {
		case "netscape":
			ns, err := surface.NewNetscape(a.Path)
			if err != nil {
				return err
			}
			cookieSurfaces = append(cookieSurfaces, ns)
		case "storagestate":
			ss, err := surface.NewStorageState(a.Path)
			if err != nil {
				return err
			}
			cookieSurfaces = append(cookieSurfaces, ss)
			storageSurfaces = append(storageSurfaces, ss)
		case "gh":
			gh, err := surface.NewGHHosts(a.Path, a.Secret, a.Host, a.User)
			if err != nil {
				return err
			}
			secretSurfaces = append(secretSurfaces, gh)
		case "openclaw":
			oc, err := surface.NewOpenClawAuth(a.Path, a.Profiles)
			if err != nil {
				return err
			}
			secretSurfaces = append(secretSurfaces, oc)
		case "hermes":
			h, err := surface.NewHermesBundle(a.Path)
			if err != nil {
				return err
			}
			cookieSurfaces = append(cookieSurfaces, h)
			secretSurfaces = append(secretSurfaces, h)
		default:
			return fmt.Errorf("unknown adapter type %q", a.Type)
		}
	}
	defer func() {
		for _, cl := range closers {
			if err := cl(); err != nil {
				fmt.Fprintln(os.Stderr, "warning: close failed:", err)
			}
		}
	}()

	ctx := signalCtx()

	if *stdio {
		// Close stdin on signal so a blocking read (handshake or frame) unblocks.
		go func() {
			<-ctx.Done()
			_ = os.Stdin.Close()
		}()
		// One-way pipe: the source issued the salt as the first frame.
		salt, herr := transport.RecvSalt(os.Stdin)
		if herr != nil {
			return fmt.Errorf("handshake: %w", herr)
		}
		opener, oerr := newSinkOpener(c.KeyPath, salt)
		if oerr != nil {
			return oerr
		}
		srv := &sink.Server{Opener: opener, CookieSurfaces: cookieSurfaces, SecretSurfaces: secretSurfaces, StorageSurfaces: storageSurfaces, AfterApply: receiptHook(c, *cfgPath, receipt.EventApply)}
		fmt.Fprintf(os.Stderr, "sink: reading frames from stdin, surfaces %v\n", c.Surfaces)
		return srv.Serve(ctx, os.Stdin)
	}

	// Mirror doctor's bind check at the moment it matters: a wide bind hands
	// the network an unauthenticated pre-auth surface (connection slots, frame
	// allocations, key probing) even though frames still require the PSK.
	bind, authorize, selfBind, err := prepareTailnet(ctx, c.Peer, c.Tailnet)
	if err != nil {
		return err
	}
	if !doctor.IsLoopbackBind(bind) && !selfBind {
		fmt.Fprintf(os.Stderr, "warning: binding %s exposes the sink beyond loopback\n", c.Peer)
	}

	ln, err := net.Listen("tcp", bind)
	if err != nil {
		return err
	}
	defer func() { _ = ln.Close() }()
	fmt.Printf("sink: listening on %s, surfaces %v\n", c.Peer, c.Surfaces)

	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	var applyMu sync.Mutex
	return sink.ServeListener(ctx, ln, maxSinkConns, authorize, func(conn net.Conn) {
		// Issue a fresh per-connection salt so frames from one session cannot
		// be replayed into another, and so a reconnecting source is not
		// rejected. Bound the handshake write so a stuck peer is reaped.
		if err := conn.SetWriteDeadline(time.Now().Add(handshakeTimeout)); err != nil {
			fmt.Fprintln(os.Stderr, "handshake deadline failed:", err)
			return
		}
		salt, herr := transport.SendSalt(conn)
		if herr != nil {
			fmt.Fprintln(os.Stderr, "handshake failed:", herr)
			return
		}
		if err := conn.SetWriteDeadline(time.Time{}); err != nil { // clear; Serve is a long-lived stream
			return
		}
		opener, oerr := newSinkOpener(c.KeyPath, salt)
		if oerr != nil {
			fmt.Fprintln(os.Stderr, "session setup failed:", oerr)
			return
		}
		srv := &sink.Server{
			Opener:          opener,
			CookieSurfaces:  cookieSurfaces,
			SecretSurfaces:  secretSurfaces,
			StorageSurfaces: storageSurfaces,
			AuthTimeout:     authTimeout,
			ApplyMu:         &applyMu,
			AfterApply:      receiptHook(c, *cfgPath, receipt.EventApply),
		}
		if err := srv.Serve(ctx, conn); err != nil {
			fmt.Fprintln(os.Stderr, "connection ended:", err)
		}
	})
}
