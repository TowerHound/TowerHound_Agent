package iplist

import (
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/firewall"
	"github.com/TowerHound/TowerHound_Agent/internal/trust"
)

var (
	seed, _ = hex.DecodeString("404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f")
	key     = ed25519.NewKeyFromSeed(seed)
	clock   = time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	keys    = trust.KeySet{"rules-test-1": key.Public().(ed25519.PublicKey)}
)

func sign(prefix string, packed []byte) Signed {
	return Signed{KeyID: "rules-test-1", List: base64.StdEncoding.EncodeToString(packed),
		Sig: base64.StdEncoding.EncodeToString(ed25519.Sign(key, append([]byte(prefix), packed...)))}
}

func pack(s string) []byte {
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	_, _ = zw.Write([]byte(s))
	_ = zw.Close()
	return b.Bytes()
}

func rng(lo, hi string) firewall.Range {
	return firewall.Range{Lo: netip.MustParseAddr(lo), Hi: netip.MustParseAddr(hi)}
}

func example() *List {
	return &List{Version: 2026122902, IssuedAt: 1798531200, Sources: []Source{{"Example", "https://list.example", "CC BY 4.0"}},
		Ranges: []firewall.Range{rng("198.51.100.1", "198.51.100.1"), rng("203.0.113.0", "203.0.113.255"), rng("2001:db8::", "2001:db8:0:1::")}}
}

func TestOpen(t *testing.T) {
	l, err := Open(sign(SignedPrefix, Encode(example())), keys, clock)
	if err != nil {
		t.Fatal(err)
	}
	if l.Version != 2026122902 || len(l.Ranges) != 3 || l.Ranges[1] != example().Ranges[1] || l.Ranges[2] != example().Ranges[2] || l.Sources[0] != example().Sources[0] {
		t.Fatalf("%+v", l)
	}
	made := time.Unix(l.IssuedAt, 0)
	if l.Expired(made.Add(MaxAge)) || !l.Expired(made.Add(MaxAge+time.Second)) {
		t.Fatal("wrong age limit")
	}
}

func TestOpenRefuses(t *testing.T) {
	good := sign(SignedPrefix, Encode(example()))
	unknown := good
	unknown.KeyID = "cmd-2026-a"
	otherSig := good
	otherSig.Sig = sign(SignedPrefix, pack("other")).Sig
	unsorted := example()
	unsorted.Ranges[0], unsorted.Ranges[1] = unsorted.Ranges[1], unsorted.Ranges[0]
	overlap := example()
	overlap.Ranges[0].Hi = netip.MustParseAddr("203.0.113.0")
	backwards := example()
	backwards.Ranges[0] = rng("198.51.100.9", "198.51.100.1")
	future := example()
	future.IssuedAt = clock.Add(49 * time.Hour).Unix()
	number := example()
	number.Version = 2027010200
	most4 := example()
	most4.Ranges = []firewall.Range{rng("11.0.0.0", "13.0.0.0")}
	most6 := example()
	most6.Ranges = []firewall.Range{rng("2001::", "2001:0100::")}
	everything := example()
	everything.Ranges = []firewall.Range{rng("0.0.0.0", "255.255.255.255"), rng("::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")}
	head := `{"v":1,"version":1,"issued_at":1,"ipv4":1,"ipv6":0,"sources":[]}` + "\n"
	for name, c := range map[string]struct {
		s    Signed
		code string
	}{
		"unknown key":       {unknown, ErrSignature},
		"wrong signature":   {otherSig, ErrSignature},
		"rules package":     {sign("towerhound-site-rules-v1\n", Encode(example())), ErrSignature},
		"no signature":      {Signed{KeyID: "rules-test-1", List: good.List}, ErrSignature},
		"not base64":        {Signed{KeyID: "rules-test-1", List: "*"}, ErrFormat},
		"too long":          {Signed{KeyID: "rules-test-1", List: strings.Repeat("A", 5<<20)}, ErrTooLarge},
		"not gzip":          {sign(SignedPrefix, []byte("x")), ErrFormat},
		"unpacks too large": {sign(SignedPrefix, pack(strings.Repeat("a", maxUnpacked+1))), ErrFormat},
		"no head":           {sign(SignedPrefix, pack("abc")), ErrFormat},
		"other format":      {sign(SignedPrefix, pack(strings.Replace(head, `"v":1`, `"v":2`, 1)+"\x01\x02\x03\x04\x01\x02\x03\x04")), ErrFormat},
		"short body":        {sign(SignedPrefix, pack(head+"\x01\x02\x03\x04")), ErrFormat},
		"negative count":    {sign(SignedPrefix, pack(strings.Replace(head, `"ipv6":0`, `"ipv6":-1`, 1))), ErrFormat},
		"overflow":          {sign(SignedPrefix, pack(strings.Replace(head, `"ipv4":1`, `"ipv4":2305843009213693952`, 1))), ErrFormat},
		"unsorted":          {sign(SignedPrefix, Encode(unsorted)), ErrFormat},
		"overlap":           {sign(SignedPrefix, Encode(overlap)), ErrFormat},
		"made tomorrow":     {sign(SignedPrefix, Encode(future)), ErrFormat},
		"version ahead":     {sign(SignedPrefix, Encode(number)), ErrFormat},
		"too much IPv4":     {sign(SignedPrefix, Encode(most4)), ErrFormat},
		"too much IPv6":     {sign(SignedPrefix, Encode(most6)), ErrFormat},
		"everything":        {sign(SignedPrefix, Encode(everything)), ErrFormat},
		"backwards":         {sign(SignedPrefix, Encode(backwards)), ErrFormat},
	} {
		if _, err := Open(c.s, keys, clock); err == nil || err.Code != c.code {
			t.Errorf("%s: %v, want %s", name, err, c.code)
		}
	}
}

func TestOpenLimitsTheRanges(t *testing.T) {
	l := &List{Version: 1, IssuedAt: 1}
	for i := range firewall.MaxList + 1 {
		a := netip.AddrFrom4([4]byte{byte(1 + i>>16), byte(i >> 8), byte(i), 1})
		l.Ranges = append(l.Ranges, firewall.Range{Lo: a, Hi: a})
	}
	if _, err := Open(sign(SignedPrefix, Encode(l)), keys, clock); err == nil || err.Code != ErrTooLarge {
		t.Fatalf("%v", err)
	}
	l.Ranges = l.Ranges[1:]
	if got, err := Open(sign(SignedPrefix, Encode(l)), keys, clock); err != nil || len(got.Ranges) != firewall.MaxList {
		t.Fatalf("%v", err)
	}
}

func TestOpenTakesWhatTheSigningServiceMaySign(t *testing.T) {
	l := example()
	l.Version, l.IssuedAt = 2027010199, clock.Add(47*time.Hour).Unix()
	l.Ranges = []firewall.Range{rng("11.0.0.0", "12.255.255.255"), rng("2001::", "2001:ff:ffff:ffff:ffff:ffff:ffff:ffff")}
	if _, err := Open(sign(SignedPrefix, Encode(l)), keys, clock); err != nil {
		t.Fatal(err)
	}
}

func TestParsePolicy(t *testing.T) {
	version := strings.Repeat("ab", 32)
	p, err := ParsePolicy([]byte(`{"version":"` + version + `","enabled":true,"exempt":{"panel":["198.51.100.7"],"server":["2001:db8::1:2"],"allow":["203.0.113.0/24","2001:db8:1::/48","::ffff:192.0.2.1"]}}`))
	if err != nil || !p.Enabled || p.Version != version {
		t.Fatalf("%+v %v", p, err)
	}
	rs, _ := p.Exempt.Ranges()
	var got []string
	for _, r := range rs {
		got = append(got, r.String())
	}
	if want := "198.51.100.7 2001:db8::/64 203.0.113.0/24 2001:db8:1::/48 192.0.2.1"; strings.Join(got, " ") != want {
		t.Errorf("got %v", got)
	}
	exempt := `"exempt":{"panel":[],"server":[],"allow":[]}`
	if p, err := ParsePolicy([]byte(`{"version":"` + version + `","enabled":false,` + exempt + `}`)); err != nil || p.Enabled {
		t.Errorf("off: %+v %v", p, err)
	}
	for name, js := range map[string]string{
		"no version":    `{"enabled":true,` + exempt + `}`,
		"short version": `{"version":"ab","enabled":true,` + exempt + `}`,
		"no enabled":    `{"version":"` + version + `",` + exempt + `}`,
		"unknown field": `{"version":"` + version + `","enabled":true,"ports":"22",` + exempt + `}`,
		"extra data":    `{"version":"` + version + `","enabled":true,` + exempt + `} {}`,
		"bad address":   `{"version":"` + version + `","enabled":true,"exempt":{"panel":["host.example"],"server":[],"allow":[]}}`,
		"bad network":   `{"version":"` + version + `","enabled":true,"exempt":{"panel":[],"server":[],"allow":["10.0.0.0/33"]}}`,
		"zone":          `{"version":"` + version + `","enabled":true,"exempt":{"panel":["fe80::1%eth0"],"server":[],"allow":[]}}`,
	} {
		if _, err := ParsePolicy([]byte(js)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
