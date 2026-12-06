package source

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/escoffier-labs/agentpantry/internal/transport"
	"github.com/escoffier-labs/agentpantry/internal/wire"
)

// Seal adds an 8-byte counter, a 12-byte AES-GCM nonce and a 16-byte tag.
const maxPayloadSize = transport.MaxFrameSize - (8 + 12 + 16)

type payloadResult struct {
	sent                      bool
	cookies, secrets, storage int
	skipped                   []wire.Payload
}

func (s *Syncer) sendPayload(ctx context.Context, p wire.Payload, result *payloadResult) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if p.IsEmpty() {
		return nil
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return err
	}
	if len(raw) > maxPayloadSize {
		count := len(p.Cookies.Upserts) + len(p.Cookies.Deletes) +
			len(p.Secrets.Upserts) + len(p.Secrets.Deletes) +
			len(p.Storage.Upserts) + len(p.Storage.Deletes)
		if count == 1 {
			// The item is retried every cycle, so report it once, not each time.
			line := oversizedItemLine(p)
			if s.oversizedNow == nil {
				s.oversizedNow = map[string]bool{}
			}
			s.oversizedNow[line] = true
			if !s.oversizedWarned[line] {
				fmt.Fprint(os.Stderr, line)
			}
			result.skipped = append(result.skipped, p)
			return nil
		}
		left, right := splitPayload(p, count/2)
		if err := s.sendPayload(ctx, left, result); err != nil {
			return err
		}
		return s.sendPayload(ctx, right, result)
	}
	frame, err := s.Sealer.Seal(raw)
	if err != nil {
		return err
	}
	if err := transport.WriteFrame(s.Out, frame); err != nil {
		return err
	}
	result.sent = true
	result.cookies += len(p.Cookies.Upserts)
	result.secrets += len(p.Secrets.Upserts)
	result.storage += len(p.Storage.Upserts)
	if s.AfterPayload != nil {
		s.AfterPayload(p)
	}
	return nil
}

// Bisect in wire field order. Each child is encoded independently so escaping
// and envelope overhead count toward its actual frame size.
func splitPayload(p wire.Payload, first int) (left, right wire.Payload) {
	left.Cookies.Upserts, right.Cookies.Upserts = splitItems(p.Cookies.Upserts, &first)
	left.Cookies.Deletes, right.Cookies.Deletes = splitItems(p.Cookies.Deletes, &first)
	left.Secrets.Upserts, right.Secrets.Upserts = splitItems(p.Secrets.Upserts, &first)
	left.Secrets.Deletes, right.Secrets.Deletes = splitItems(p.Secrets.Deletes, &first)
	left.Storage.Upserts, right.Storage.Upserts = splitItems(p.Storage.Upserts, &first)
	left.Storage.Deletes, right.Storage.Deletes = splitItems(p.Storage.Deletes, &first)
	return left, right
}

func splitItems[T any](items []T, remaining *int) ([]T, []T) {
	cut := min(len(items), *remaining)
	*remaining -= cut
	switch cut {
	case 0:
		return nil, items
	case len(items):
		return items, nil
	default:
		return items[:cut:cut], items[cut:]
	}
}

func oversizedItemLine(p wire.Payload) string {
	const warning = "agentpantry: skipping oversized %s %q until it fits in one frame\n"
	switch {
	case len(p.Cookies.Upserts) != 0:
		item := p.Cookies.Upserts[0]
		return fmt.Sprintf(warning, "cookie", item.Host+" "+item.Name)
	case len(p.Cookies.Deletes) != 0:
		host, rest, _ := strings.Cut(p.Cookies.Deletes[0], "\x00")
		name, _, _ := strings.Cut(rest, "\x00")
		return fmt.Sprintf(warning, "cookie deletion", host+" "+name)
	case len(p.Secrets.Upserts) != 0:
		return fmt.Sprintf(warning, "secret", p.Secrets.Upserts[0].Name)
	case len(p.Secrets.Deletes) != 0:
		return fmt.Sprintf(warning, "secret deletion", p.Secrets.Deletes[0])
	case len(p.Storage.Upserts) != 0:
		item := p.Storage.Upserts[0]
		return fmt.Sprintf(warning, "localStorage item", item.Origin+" "+item.Key)
	case len(p.Storage.Deletes) != 0:
		origin, key, _ := strings.Cut(p.Storage.Deletes[0], "\x00")
		return fmt.Sprintf(warning, "localStorage deletion", origin+" "+key)
	}
	return ""
}

// keepPrevious undoes the candidate snapshot change for an unsent item.
func keepPrevious[T any](current, previous map[string]T, key string) {
	if old, ok := previous[key]; ok {
		current[key] = old
	} else {
		delete(current, key)
	}
}
