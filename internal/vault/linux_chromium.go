package vault

import (
	"context"
	"fmt"
	"os"

	"github.com/escoffier-labs/agentpantry/internal/cookie"
	"github.com/escoffier-labs/agentpantry/internal/dbcopy"
	"github.com/escoffier-labs/agentpantry/internal/sqluri"
)

// LinuxChromium reads a Chromium-family cookie store on Linux.
type LinuxChromium struct {
	Profile     string
	CookiePath  string
	KeyProvider KeyProvider
}

func (v *LinuxChromium) Name() string { return "chromium:" + v.Profile }

func (v *LinuxChromium) ReadCookies(ctx context.Context) ([]cookie.Cookie, error) {
	cs, _, err := v.ReadCookiesWithUnreadable(ctx)
	return cs, err
}

// ReadCookiesWithUnreadable also returns the slots of rows present in the
// store whose values could not be read.
func (v *LinuxChromium) ReadCookiesWithUnreadable(ctx context.Context) ([]cookie.Cookie, map[string]struct{}, error) {
	pass, err := v.KeyProvider.Passphrase()
	if err != nil {
		return nil, nil, fmt.Errorf("keyring passphrase: %w", err)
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
	var skipped int
	var garbage int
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
			value, err = DecryptValue(enc, pass)
			if err != nil {
				// A single undecryptable row (wrong keyring passphrase or a
				// foreign row) must not abort the whole sync. Skip it and
				// continue. Never log the cookie value.
				skipped++
				unreadable[cookie.Key(cookie.Cookie{Host: host, Name: name, Path: path})] = struct{}{}
				continue
			}
			if !looksDecrypted([]byte(value)) {
				// The value decrypted without error but is non-printable,
				// which means the offline key did not actually match (e.g. an
				// xdg portal keystore the reader cannot reach). Exclude it
				// rather than ship garbage downstream. Never log the value.
				garbage++
				unreadable[cookie.Key(cookie.Cookie{Host: host, Name: name, Path: path})] = struct{}{}
				continue
			}
		}
		out = append(out, cookie.Cookie{
			Host: host, Name: name, Value: value, Path: path,
			ExpiresUTC: expires, IsSecure: secure != 0,
			IsHTTPOnly: httpOnly != 0, SameSite: samesite,
		})
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	if skipped > 0 {
		fmt.Fprintf(os.Stderr, "agentpantry: skipped %d cookie(s) that failed to decrypt (wrong keyring passphrase, an unsupported keystore such as xdg portal, or foreign rows). If every cookie is skipped, prefer a CDP source.\n", skipped)
	}
	if garbage > 0 {
		fmt.Fprintf(os.Stderr, "warning: %d cookie value(s) decrypted to non-printable bytes; the profile may use an unsupported keystore (e.g. xdg portal). Prefer a CDP source.\n", garbage)
	}
	return out, unreadable, nil
}
