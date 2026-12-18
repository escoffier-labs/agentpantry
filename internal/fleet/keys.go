package fleet

import (
	"fmt"
	"path/filepath"

	"github.com/escoffier-labs/agentpantry/internal/keyfile"
)

// KeyResult says what EnsureKeys did for one profile.
type KeyResult struct {
	Profile string
	Path    string
	Created bool
	// Problem is set when a file already at Path is not a usable key. It is
	// left untouched either way.
	Problem string
}

// EnsureKeys creates a private key file in dir for every enabled profile that
// has none. An existing file is never replaced or rewritten, valid or not.
func (d *Definition) EnsureKeys(dir string) ([]KeyResult, error) {
	var out []KeyResult
	for _, name := range d.Names(false) {
		path := filepath.Join(dir, name+".key")
		created, err := keyfile.GenerateNew(path)
		if err != nil {
			return out, fmt.Errorf("profile %q: %w", name, err)
		}
		r := KeyResult{Profile: name, Path: path, Created: created}
		if !created {
			if _, err := keyfile.Load(path); err != nil {
				r.Problem = err.Error()
			}
		}
		out = append(out, r)
	}
	return out, nil
}
