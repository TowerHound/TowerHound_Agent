package accesslog

import (
	"container/heap"
	"hash/maphash"
	"math"
	"math/bits"
	"sort"
)

// TopK counts the most frequent keys in bounded memory (Space-Saving): it tracks at most Cap keys; a new key takes
// the place of the least counted one and inherits its count. Counts of reported keys are upper bounds whose error is
// at most the count of the evicted key; with Cap well above the number reported, the heavy hitters are exact in
// practice. P is per-key data that is reset on eviction.
type TopK[P any] struct {
	Cap  int
	idx  map[string]*tkEntry[P]
	heap tkHeap[P]
}

type tkEntry[P any] struct {
	Key   string
	Count int64
	Data  P
	pos   int
}

type tkHeap[P any] []*tkEntry[P]

func (h tkHeap[P]) Len() int           { return len(h) }
func (h tkHeap[P]) Less(i, j int) bool { return h[i].Count < h[j].Count }
func (h tkHeap[P]) Swap(i, j int)      { h[i], h[j] = h[j], h[i]; h[i].pos = i; h[j].pos = j }
func (h *tkHeap[P]) Push(x any)        { e := x.(*tkEntry[P]); e.pos = len(*h); *h = append(*h, e) }
func (h *tkHeap[P]) Pop() any {
	old := *h
	e := old[len(old)-1]
	*h = old[:len(old)-1]
	return e
}

// NewTopK returns an empty counter.
func NewTopK[P any](capacity int) *TopK[P] {
	return &TopK[P]{Cap: capacity, idx: make(map[string]*tkEntry[P], capacity)}
}

// Add counts n for key and returns its per-key data for the caller to update.
func (t *TopK[P]) Add(key string, n int64) *P {
	if e, ok := t.idx[key]; ok {
		e.Count += n
		heap.Fix(&t.heap, e.pos)
		return &e.Data
	}
	if len(t.heap) < t.Cap {
		e := &tkEntry[P]{Key: key, Count: n}
		heap.Push(&t.heap, e)
		t.idx[key] = e
		return &e.Data
	}
	e := t.heap[0]
	delete(t.idx, e.Key)
	var zero P
	e.Key, e.Count, e.Data = key, e.Count+n, zero
	t.idx[key] = e
	heap.Fix(&t.heap, 0)
	return &e.Data
}

// Item is a reported key.
type Item[P any] struct {
	Key   string
	Count int64
	Data  P
}

// Top returns the n most counted keys, highest first (ties by key, so the output is stable).
func (t *TopK[P]) Top(n int) []Item[P] {
	out := make([]Item[P], 0, len(t.heap))
	for _, e := range t.heap {
		out = append(out, Item[P]{Key: e.Key, Count: e.Count, Data: e.Data})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Key < out[j].Key
	})
	if len(out) > n {
		out = out[:n]
	}
	return out
}

// Len is the number of tracked keys.
func (t *TopK[P]) Len() int { return len(t.heap) }

// hllP is the HyperLogLog precision: 2^10 registers (1 KiB), standard error ≈ 3.3 %.
const hllP = 10

var hllSeed = maphash.MakeSeed()

// HLL estimates the number of distinct keys.
type HLL struct{ reg [1 << hllP]uint8 }

// Add records a key.
func (h *HLL) Add(key string) {
	x := maphash.String(hllSeed, key)
	i := x >> (64 - hllP)
	rank := uint8(bits.LeadingZeros64(x<<hllP|1<<(hllP-1))) + 1
	if rank > h.reg[i] {
		h.reg[i] = rank
	}
}

// Estimate returns the distinct count (with the small-range correction).
func (h *HLL) Estimate() int64 {
	const m = float64(1 << hllP)
	sum, zeros := 0.0, 0
	for _, r := range h.reg {
		sum += math.Ldexp(1, -int(r))
		if r == 0 {
			zeros++
		}
	}
	est := 0.7213 / (1 + 1.079/m) * m * m / sum
	if est <= 2.5*m && zeros > 0 {
		est = m * math.Log(m/float64(zeros))
	}
	return int64(math.Round(est))
}
