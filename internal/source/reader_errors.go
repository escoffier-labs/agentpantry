package source

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
)

// ErrSourceUnavailable indicates a cookie read failed while the other sources
// were still processed.
var ErrSourceUnavailable = errors.New("cookie source unavailable")

type readerUnavailable struct {
	description string
	cause       error
}

func (e *readerUnavailable) Error() string   { return e.description }
func (e *readerUnavailable) Unwrap() []error { return []error{ErrSourceUnavailable, e.cause} }

func describeReadError(reader string, err error) string {
	var timeout net.Error
	var pathErr *fs.PathError
	switch {
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &timeout) && timeout.Timeout():
		return reader + ": timed out"
	case errors.Is(err, context.Canceled):
		return reader + ": canceled"
	case errors.As(err, &pathErr):
		category := "I/O error"
		switch {
		case errors.Is(pathErr, fs.ErrNotExist):
			category = "not found"
		case errors.Is(pathErr, fs.ErrPermission):
			category = "permission denied"
		}
		return fmt.Sprintf("%s: %q %q: %s", reader, pathErr.Op, pathErr.Path, category)
	default:
		for {
			inner := errors.Unwrap(err)
			// Readers may join a primary error with cleanup failures.
			if joined, ok := err.(interface{ Unwrap() []error }); ok {
				if causes := joined.Unwrap(); len(causes) > 0 {
					inner = causes[0]
				}
			}
			if inner == nil {
				return fmt.Sprintf("%s: read failed (%T)", reader, err)
			}
			err = inner
		}
	}
}
