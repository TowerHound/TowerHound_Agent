// Package iplist reads the list of known bad addresses (agent protocol §21): a signed file the API hands out, and the
// setting from the panel that says whether this server uses it and which addresses it never applies to.
//
// The list is the one WordPress sites get, with the same signature. This package changes nothing on the server; the agent
// hands the ranges to the firewall.
package iplist

import (
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/firewall"
	"github.com/TowerHound/TowerHound_Agent/internal/trust"
)

// SignedPrefix keeps the signature of a list apart from everything else the same key signs.
const SignedPrefix = "towerhound-site-ips-v1\n"

const (
	// MaxAge is how long a list is used after it was made: addresses change hands.
	MaxAge = 30 * 24 * time.Hour
	// MaxExempt is the most entries all exempt lists may hold together.
	MaxExempt = 20000

	maxCompressed = 3 << 20
	maxUnpacked   = 4 << 20
	maxHead       = 16 << 10

	// The limits of the signing service, checked here as well: a stolen key must not be enough to close a server to
	// everybody, or to make it refuse every list that follows. IPv6 is counted in networks of /48.
	maxCovered4 = 1 << 25
	maxCovered6 = 1 << 24
	// maxAhead is for clocks that differ.
	maxAhead = 48 * time.Hour
)

// Codes of a list that cannot be used (heartbeat ip_list.error).
const (
	ErrSignature = "signature"
	ErrFormat    = "format"
	ErrOlder     = "older"
	ErrTooLarge  = "too_large"
)

// Error says why a list cannot be used.
type Error struct{ Code, Message string }

func (e *Error) Error() string { return e.Message }

func fail(code, format string, a ...any) *Error { return &Error{code, fmt.Sprintf(format, a...)} }

// Signed is a list as the API sends it and as it is stored on the server.
type Signed struct {
	KeyID string `json:"key_id"`
	List  string `json:"list"` // base64
	Sig   string `json:"sig"`  // base64
}

// Source is where addresses of the list come from. The licences want it to be shown.
type Source struct {
	Name   string `json:"name"`
	URL    string `json:"url"`
	Notice string `json:"notice"`
}

// List is a verified list.
type List struct {
	Version  int64
	IssuedAt int64
	Sources  []Source
	Ranges   []firewall.Range
}

// Expired reports whether the list is too old to be used.
func (l *List) Expired(now time.Time) bool { return now.Sub(time.Unix(l.IssuedAt, 0)) > MaxAge }

// Open checks the signature and reads the list. Nothing is unpacked before the signature is verified.
func Open(s Signed, keys trust.KeySet, now time.Time) (*List, *Error) {
	pub, ok := keys[s.KeyID]
	if !ok {
		return nil, fail(ErrSignature, "key_id %q is not known to this agent", s.KeyID)
	}
	if len(s.List) > base64.StdEncoding.EncodedLen(maxCompressed) {
		return nil, fail(ErrTooLarge, "the list is larger than %d bytes", maxCompressed)
	}
	packed, err := base64.StdEncoding.Strict().DecodeString(s.List)
	if err != nil {
		return nil, fail(ErrFormat, "the list is not valid base64")
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(s.Sig)
	if err != nil || !ed25519.Verify(pub, append([]byte(SignedPrefix), packed...), sig) {
		return nil, fail(ErrSignature, "signature verification failed (key_id %s)", s.KeyID)
	}
	zr, err := gzip.NewReader(bytes.NewReader(packed))
	if err != nil {
		return nil, fail(ErrFormat, "the list cannot be unpacked")
	}
	b, err := io.ReadAll(io.LimitReader(zr, maxUnpacked+1))
	if err != nil || len(b) > maxUnpacked {
		return nil, fail(ErrFormat, "the list cannot be unpacked or is too large")
	}
	l, lerr := decode(b)
	if lerr != nil {
		return nil, lerr
	}
	if lerr = l.plausible(now); lerr != nil {
		return nil, lerr
	}
	return l, nil
}

// plausible refuses what no list of TowerHound looks like. A version is the day it was made and two more digits.
func (l *List) plausible(now time.Time) *Error {
	latest := now.Add(maxAhead).UTC()
	if y, m, d := latest.Date(); l.IssuedAt > latest.Unix() || l.Version > (int64(y)*10000+int64(m)*100+int64(d))*100+99 {
		return fail(ErrFormat, "version %d of %s is ahead of the clock", l.Version, time.Unix(l.IssuedAt, 0).UTC().Format(time.DateOnly))
	}
	var covered4, covered6 uint64
	for _, r := range l.Ranges {
		lo, hi := r.Lo.AsSlice(), r.Hi.AsSlice()
		if r.Lo.Is4() {
			covered4 += uint64(binary.BigEndian.Uint32(hi)) - uint64(binary.BigEndian.Uint32(lo)) + 1
		} else {
			covered6 += binary.BigEndian.Uint64(hi)>>16 - binary.BigEndian.Uint64(lo)>>16 + 1
		}
	}
	if covered4 > maxCovered4 || covered6 > maxCovered6 {
		return fail(ErrFormat, "the list covers too large a part of the internet")
	}
	return nil
}

// decode reads one line of JSON followed by the ranges: first and last address in network byte order.
func decode(b []byte) (*List, *Error) {
	head, body, ok := bytes.Cut(b, []byte("\n"))
	var h struct {
		V        int      `json:"v"`
		Version  int64    `json:"version"`
		IssuedAt int64    `json:"issued_at"`
		IPv4     int      `json:"ipv4"`
		IPv6     int      `json:"ipv6"`
		Sources  []Source `json:"sources"`
	}
	if !ok || len(head) > maxHead || json.Unmarshal(head, &h) != nil || h.V != 1 || h.Version < 1 || h.IssuedAt < 1 {
		return nil, fail(ErrFormat, "the head of the list cannot be read")
	}
	if h.IPv4 < 0 || h.IPv6 < 0 || h.IPv4 > maxUnpacked || h.IPv6 > maxUnpacked || len(body) != h.IPv4*8+h.IPv6*32 {
		return nil, fail(ErrFormat, "the length of the list is not what its head says")
	}
	if h.IPv4+h.IPv6 > firewall.MaxList {
		return nil, fail(ErrTooLarge, "the list has %d ranges, at most %d can be loaded", h.IPv4+h.IPv6, firewall.MaxList)
	}
	l := &List{Version: h.Version, IssuedAt: h.IssuedAt, Sources: h.Sources, Ranges: make([]firewall.Range, 0, h.IPv4+h.IPv6)}
	for i := range h.IPv4 + h.IPv6 {
		size := 4
		if i >= h.IPv4 {
			size = 16
		}
		lo, _ := netip.AddrFromSlice(body[:size])
		hi, _ := netip.AddrFromSlice(body[size : 2*size])
		body = body[2*size:]
		if hi.Less(lo) || i > 0 && i != h.IPv4 && !l.Ranges[i-1].Hi.Less(lo) {
			return nil, fail(ErrFormat, "the ranges of the list are not sorted or overlap")
		}
		l.Ranges = append(l.Ranges, firewall.Range{Lo: lo, Hi: hi})
	}
	return l, nil
}

// Policy is the args object of the ip_list command.
type Policy struct {
	// Version identifies the setting (sha256 computed by the API); the agent reports it back in the heartbeat.
	Version string `json:"version"`
	Enabled bool   `json:"enabled"`
	Exempt  Exempt `json:"exempt"`
}

// Exempt lists the addresses and networks the list is never applied to.
type Exempt struct {
	Panel  []string `json:"panel"`  // where the users of the panel open it from
	Server []string `json:"server"` // the server's own address as the API sees it
	Allow  []string `json:"allow"`  // the user's allow list for this server
}

var versionPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// ParsePolicy decodes and validates ip_list args. Unknown fields are rejected (protocol §6.4).
func ParsePolicy(raw []byte) (*Policy, error) {
	var p struct {
		Policy
		Enabled *bool `json:"enabled"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("args: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("args: extra data")
	}
	if !versionPattern.MatchString(p.Version) {
		return nil, errors.New("version must be a sha256")
	}
	if p.Enabled == nil {
		return nil, errors.New("enabled must be true or false")
	}
	p.Policy.Enabled = *p.Enabled
	if _, err := p.Exempt.Ranges(); err != nil {
		return nil, err
	}
	return &p.Policy, nil
}

// Ranges returns the exempt addresses. An IPv6 address stands for its /64: clients change the lower half all the time.
func (e Exempt) Ranges() ([]firewall.Range, error) {
	all := slices.Concat(e.Panel, e.Server, e.Allow)
	if len(all) > MaxExempt {
		return nil, fmt.Errorf("at most %d exempt entries", MaxExempt)
	}
	return Ranges(all)
}

// Ranges reads addresses and networks.
func Ranges(all []string) ([]firewall.Range, error) {
	out := make([]firewall.Range, 0, len(all))
	for _, s := range all {
		if !strings.Contains(s, "/") {
			a, err := netip.ParseAddr(s)
			if err != nil || a.Zone() != "" {
				return nil, fmt.Errorf("exempt: %q is not an address or network", s)
			}
			out = append(out, AddrRange(a))
			continue
		}
		p, err := netip.ParsePrefix(s)
		if err != nil || p.Addr().Is4In6() {
			return nil, fmt.Errorf("exempt: %q is not an address or network", s)
		}
		if p.Addr().Is6() && p.Bits() > 64 {
			p = netip.PrefixFrom(p.Addr(), 64)
		}
		out = append(out, firewall.PrefixRange(p))
	}
	return out, nil
}

// AddrRange returns an address, or the /64 an IPv6 address is in.
func AddrRange(a netip.Addr) firewall.Range {
	a = a.Unmap().WithZone("")
	bits := a.BitLen()
	if a.Is6() {
		bits = 64
	}
	return firewall.PrefixRange(netip.PrefixFrom(a, bits))
}

// Encode is the opposite of Open without the signature. The agent never needs it; tests and measurements do.
func Encode(l *List) []byte {
	v4 := slices.IndexFunc(l.Ranges, func(r firewall.Range) bool { return r.Lo.Is6() })
	if v4 < 0 {
		v4 = len(l.Ranges)
	}
	head, _ := json.Marshal(map[string]any{"v": 1, "version": l.Version, "issued_at": l.IssuedAt, "ipv4": v4, "ipv6": len(l.Ranges) - v4, "sources": l.Sources})
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	_, _ = zw.Write(append(head, '\n'))
	for _, r := range l.Ranges {
		_ = binary.Write(zw, binary.BigEndian, append(r.Lo.AsSlice(), r.Hi.AsSlice()...))
	}
	_ = zw.Close()
	return b.Bytes()
}
