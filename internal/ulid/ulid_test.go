package ulid

import (
	"testing"
	"time"
)

func TestEncodeKnownValue(t *testing.T) {
	// Example from the oklog/ulid docs: time.Unix(1000000, 0) → time part "0000XSNJG0".
	var id [16]byte
	ms := uint64(1000000 * 1000)
	for i := 0; i < 6; i++ {
		id[i] = byte(ms >> (40 - 8*i))
	}
	got := encode(id)
	if got[:10] != "0000XSNJG0" {
		t.Fatalf("time part = %s, want 0000XSNJG0", got[:10])
	}
}

func TestNewIsValidAndMonotonic(t *testing.T) {
	now := time.Unix(1796502880, 0)
	prev := ""
	for i := 0; i < 1000; i++ {
		id := New(now)
		if !Valid(id) {
			t.Fatalf("invalid ULID %q", id)
		}
		if id <= prev {
			t.Fatalf("not monotonic: %s <= %s", id, prev)
		}
		prev = id
	}
}
