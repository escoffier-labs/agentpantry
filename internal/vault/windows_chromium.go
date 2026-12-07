//go:build windows

package vault

import (
	"context"
	"fmt"
	"os"
	"path/filepath"

	"github.com/escoffier-labs/agentpantry/internal/cookie"
	"github.com/escoffier-labs/agentpantry/internal/dbcopy"
	"github.com/escoffier-labs/agentpantry/internal/sqluri"
	"github.com/escoffier-labs/agentpantry/internal/wincrypto"
)

// WindowsChromium reads a Chromium-family cookie store on Windows (pre-app-bound).
type WindowsChromium struct {
	Profile    string
	CookiePath string
	// LocalStatePath overrides the default discovery (the "Local State" file in
	// the User Data dir above the profile).
	LocalStatePath string
}

func (v *WindowsChromium) Name() string { return "chromium-win:" + v.Profile }

// localStateMaxLevels is the number of ancestor directories checked for
// "Local State", sized to the verified Windows Chrome layout:
//
//	<User Data>/<Profile>/Network/Cookies   <- cookiePath
//	<User Data>/Local State                 <- discovery target
//
// Starting at Dir(cookiePath) (= Network), discovery checks that directory
// and walks up localStateMaxLevels-1 parents (Network -> Profile -> User Data).
// That is 3 directories checked including Network, and 2 parent traversals.
// No path is guessed when the file is absent.
const localStateMaxLevels = 3

// localStatePath discovers the Chrome "Local State" file for a cookie store.
// It walks at most localStateMaxLevels ancestor directories of cookiePath and
// never returns a guessed path: if no file is found, it returns an error
// containing "Local State not found within N levels of <cookiePath>".
func localStatePath(cookiePath string) (string, error) {
	dir := filepath.Dir(cookiePath)
	for i := 0; i < localStateMaxLevels; i++ {
		cand := filepath.Join(dir, "Local State")
		if _, err := os.Stat(cand); err == nil {
			return cand, nil
		}
		dir = filepath.Dir(dir)
	}
	return "", fmt.Errorf("Local State not found within %d levels of %s", localStateMaxLevels, cookiePath)
}

// WindowsChromeKey returns the profile's AES key (DPAPI-unwrapped) used for v10
// AES-256-GCM cookie values. Used by the Windows sink re-encrypt surface.
func WindowsChromeKey(cookiePath string) ([]byte, error) {
	path, err := localStatePath(cookiePath)
	if err != nil {
		return nil, err
	}
	b, err := os.ReadFile(path) // #nosec G304 -- Chrome cookie store path is intentionally operator-selected.
	if err != nil {
		return nil, fmt.Errorf("read Local State: %w", err)
	}
	wrapped, err := wincrypto.ParseLocalStateKey(b)
	if err != nil {
		return nil, err
	}
	return wincrypto.UnwrapDPAPI(wrapped)
}

func (v *WindowsChromium) key() ([]byte, error) {
	if v.LocalStatePath != "" {
		b, err := os.ReadFile(v.LocalStatePath)
		if err != nil {
			return nil, fmt.Errorf("read Local State: %w", err)
		}
		wrapped, err := wincrypto.ParseLocalStateKey(b)
		if err != nil {
			return nil, err
		}
		return wincrypto.UnwrapDPAPI(wrapped)
	}
	return WindowsChromeKey(v.CookiePath)
}

func (v *WindowsChromium) ReadCookies(ctx context.Context) ([]cookie.Cookie, error) {
	cs, _, err := v.ReadCookiesWithUnreadable(ctx)
	return cs, err
}

// ReadCookiesWithUnreadable also returns the slots of rows present in the
// store whose values could not be read.
func (v *WindowsChromium) ReadCookiesWithUnreadable(ctx context.Context) ([]cookie.Cookie, map[string]struct{}, error) {
	key, err := v.key()
	if err != nil {
		return nil, nil, err
	}
	tmp, cleanup, err := dbcopy.ToTemp(v.CookiePath)
	if err != nil {
		return nil, nil, err
	}
	defer cleanup()

	db, err := sqluri.OpenReadOnly(tmp)
	if err != nil {
		return nil, nil, err
	}
	defer db.Close()

	rows, err := db.QueryContext(ctx, `SELECT host_key, name, value, encrypted_value,
		path, expires_utc, is_secure, is_httponly, samesite FROM cookies`)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()

	var out []cookie.Cookie
	unreadable := make(map[string]struct{})
	skipped := 0
	for rows.Next() {
		var (
			host, name, plain, path    string
			enc                        []byte
			expires                    int64
			secure, httpOnly, samesite int
		)
		if err := rows.Scan(&host, &name, &plain, &enc, &path, &expires, &secure, &httpOnly, &samesite); err != nil {
			return nil, nil, err
		}
		value := plain
		if len(enc) > 0 {
			dv, derr := wincrypto.DecryptV10GCM(enc, key)
			if derr != nil {
				// app-bound (v20) or otherwise undecryptable: skip until phase 7.
				skipped++
				unreadable[cookie.Key(cookie.Cookie{Host: host, Name: name, Path: path})] = struct{}{}
				continue
			}
			value = dv
		}
		out = append(out, cookie.Cookie{
			Host: host, Name: name, Value: value, Path: path,
			ExpiresUTC: expires, IsSecure: secure != 0,
			IsHTTPOnly: httpOnly != 0, SameSite: samesite,
		})
	}
	if skipped > 0 {
		fmt.Fprintf(os.Stderr, "agentpantry: skipped %d cookie(s) not decryptable as v10 (app-bound v20 needs phase 7)\n", skipped)
	}
	return out, unreadable, rows.Err()
}
