package transport

import (
	"encoding/binary"
	"fmt"
	"io"
)

// maxFrame caps a single frame to guard against malicious length prefixes.
// The length prefix is read before the frame authenticates, so this bounds
// the allocation an unauthenticated peer can force; 8 MiB is far above any
// realistic cookie/secret diff while keeping that exposure small.
const maxFrame = 8 << 20 // 8 MiB

// CheckFrameSize reports whether a sealed payload fits in one frame.
func CheckFrameSize(size int) error {
	if size > maxFrame {
		return fmt.Errorf("frame size %d exceeds max %d", size, maxFrame)
	}
	return nil
}

// WriteFrame writes a uint32 big-endian length prefix then the payload.
func WriteFrame(w io.Writer, payload []byte) error {
	if err := CheckFrameSize(len(payload)); err != nil {
		return err
	}
	n := uint32(len(payload)) // #nosec G115 -- len is bounded by maxFrame well below uint32 max.
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], n)
	if n, err := w.Write(hdr[:]); err != nil {
		return err
	} else if n != len(hdr) {
		return io.ErrShortWrite
	}
	if n, err := w.Write(payload); err != nil {
		if n == len(payload) {
			return fmt.Errorf("complete frame write reported an error, delivery uncertain: %w", err)
		}
		return err
	} else if n != len(payload) {
		return io.ErrShortWrite
	}
	return nil
}

// ReadFrame reads one length-prefixed payload.
func ReadFrame(r io.Reader) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n > maxFrame {
		return nil, fmt.Errorf("frame size %d exceeds max %d", n, maxFrame)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}
