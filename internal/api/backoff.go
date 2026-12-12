package api

import (
	"math/rand/v2"
	"time"
)

// Backoff implements protocol §4.3: 2 s base, doubled on each attempt, capped (default 5 min), full jitter.
// Each loop keeps its own counter.
type Backoff struct {
	Base time.Duration
	Max  time.Duration
	n    int
}

// NewBackoff returns a counter with the protocol defaults.
func NewBackoff() *Backoff { return &Backoff{Base: 2 * time.Second, Max: 5 * time.Minute} }

// Next returns the next wait duration: rand(0, min(Max, Base·2^n)).
func (b *Backoff) Next() time.Duration { return b.NextCapped(b.Max) }

// NextCapped is like Next but overrides the cap for this attempt (e.g. 30 min on unknown_agent).
func (b *Backoff) NextCapped(max time.Duration) time.Duration {
	ceil := b.Base
	for i := 0; i < b.n && ceil < max; i++ {
		ceil *= 2
	}
	if ceil > max {
		ceil = max
	}
	b.n++
	return time.Duration(rand.Int64N(int64(ceil) + 1))
}

// Reset is called on the first successful response.
func (b *Backoff) Reset() { b.n = 0 }
