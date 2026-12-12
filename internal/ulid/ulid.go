// Package ulid generates and validates the agent protocol's ULID identifiers (26-character Crockford Base32).
// IDs generated within the same millisecond increase monotonically; spool delivery order is batch_id order.
package ulid

import (
	"crypto/rand"
	"encoding/binary"
	"regexp"
	"sync"
	"time"
)

const alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

var pattern = regexp.MustCompile(`^[0-9A-HJKMNP-TV-Z]{26}$`)

var (
	mu       sync.Mutex
	lastMS   uint64
	lastRand [10]byte
)

// New generates a new ULID for time t.
func New(t time.Time) string {
	ms := uint64(t.UnixMilli())
	mu.Lock()
	defer mu.Unlock()
	var r [10]byte
	if ms <= lastMS {
		// Same (or earlier) millisecond: increment the previous random part by one.
		ms = lastMS
		r = lastRand
		for i := len(r) - 1; i >= 0; i-- {
			r[i]++
			if r[i] != 0 {
				break
			}
		}
	} else {
		if _, err := rand.Read(r[:]); err != nil {
			panic("ulid: crypto/rand: " + err.Error())
		}
	}
	lastMS, lastRand = ms, r

	var id [16]byte
	id[0] = byte(ms >> 40)
	id[1] = byte(ms >> 32)
	id[2] = byte(ms >> 24)
	id[3] = byte(ms >> 16)
	id[4] = byte(ms >> 8)
	id[5] = byte(ms)
	copy(id[6:], r[:])
	return encode(id)
}

func encode(id [16]byte) string {
	hi := binary.BigEndian.Uint64(id[:8])
	lo := binary.BigEndian.Uint64(id[8:])
	out := make([]byte, 26)
	for i := 25; i >= 0; i-- {
		out[i] = alphabet[lo&31]
		lo = lo>>5 | hi<<59
		hi >>= 5
	}
	return string(out)
}

// Valid reports whether s matches the agent protocol's Ulid pattern.
func Valid(s string) bool { return pattern.MatchString(s) }
