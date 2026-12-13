package release

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/TowerHound/TowerHound_Agent/internal/trust"
)

type vectors struct {
	Keys struct {
		Release struct {
			KeyID     string `json:"key_id"`
			PublicKey string `json:"public_key"`
			SeedHex   string `json:"seed_hex"`
		} `json:"release"`
	} `json:"keys"`
	Release struct {
		PayloadJSON string   `json:"payload_json"`
		Envelope    Envelope `json:"envelope"`
	} `json:"release"`
}

func loadVectors(t *testing.T) (vectors, ed25519.PrivateKey, trust.KeySet) {
	t.Helper()
	b, err := os.ReadFile("../api/testdata/test-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	seed, _ := hex.DecodeString(v.Keys.Release.SeedHex)
	priv := ed25519.NewKeyFromSeed(seed)
	pub, _ := base64.StdEncoding.DecodeString(v.Keys.Release.PublicKey)
	return v, priv, trust.KeySet{v.Keys.Release.KeyID: ed25519.PublicKey(pub)}
}

func TestVectorEnvelopeVerifies(t *testing.T) {
	v, priv, keys := loadVectors(t)
	m, body, err := Verify(v.Release.Envelope, keys, nil)
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != v.Release.PayloadJSON || m.Version != "0.2.0" || m.Artifacts["linux-amd64"].Size != 10485760 {
		t.Fatalf("unexpected manifest %+v", m)
	}
	// Re-encoding the parsed manifest gives the same bytes, so Seal reproduces the vector signature.
	enc, err := Encode(*m)
	if err != nil || string(enc) != v.Release.PayloadJSON {
		t.Fatalf("Encode differs:\n%s\n%s", enc, v.Release.PayloadJSON)
	}
	env, err := Seal(priv, v.Keys.Release.KeyID, enc)
	if err != nil || env.ManifestSig != v.Release.Envelope.ManifestSig || env.Manifest != v.Release.Envelope.Manifest {
		t.Fatalf("Seal differs from the vector: %+v %v", env, err)
	}
}

func TestVerifyRejects(t *testing.T) {
	v, priv, keys := loadVectors(t)
	good := v.Release.Envelope
	mutate := func(f func(*Envelope)) Envelope { e := good; f(&e); return e }
	reseal := func(edit func(string) string) Envelope {
		b, _ := base64.StdEncoding.DecodeString(good.Manifest)
		env, err := Seal(priv, good.KeyID, []byte(edit(string(b))))
		if err != nil {
			t.Fatal(err)
		}
		return env
	}
	tampered, _ := base64.StdEncoding.DecodeString(good.Manifest)
	tampered = []byte(strings.Replace(string(tampered), "e13fe146", "000fe146", 1))
	otherKey := ed25519.NewKeyFromSeed(make([]byte, 32))
	foreign, _ := Seal(otherKey, good.KeyID, tampered)

	cases := map[string]struct {
		env     Envelope
		revoked map[string]bool
		want    string
	}{
		"unknown key":       {mutate(func(e *Envelope) { e.KeyID = "rel-other" }), nil, "not embedded"},
		"revoked key":       {good, map[string]bool{good.KeyID: true}, "revoked"},
		"tampered manifest": {mutate(func(e *Envelope) { e.Manifest = base64.StdEncoding.EncodeToString(tampered) }), nil, "does not verify"},
		"foreign signer":    {foreign, nil, "does not verify"},
		"short signature":   {mutate(func(e *Envelope) { e.ManifestSig = "AAAA" }), nil, "malformed"},
		"wrong product":     {reseal(func(s string) string { return strings.Replace(s, `"towerhound-agent"`, `"other"`, 1) }), nil, "not towerhound-agent"},
		"http artifact":     {reseal(func(s string) string { return strings.Replace(s, "https://", "http://", 1) }), nil, "https"},
		"bad version":       {reseal(func(s string) string { return strings.Replace(s, `"version":"0.2.0"`, `"version":"0.2"`, 1) }), nil, "MAJOR.MINOR.PATCH"},
		"bad sha":           {reseal(func(s string) string { return strings.Replace(s, "e13fe146", "E13FE146", 1) }), nil, "sha256"},
	}
	for name, c := range cases {
		_, _, err := Verify(c.env, keys, c.revoked)
		if err == nil || !IsVerifyError(err) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want error containing %q", name, err, c.want)
		}
	}
}

func TestCompareVersions(t *testing.T) {
	ordered := []string{"0.1.0-dev", "0.1.0-rc.1", "0.1.0-rc.2", "0.1.0-rc.10", "0.1.0", "0.1.1", "0.2.0", "0.10.0", "1.0.0-alpha", "1.0.0"}
	for i := range ordered {
		for j := range ordered {
			want := cmpInt(i, j)
			if got := CompareStrings(ordered[i], ordered[j]); got != want {
				t.Errorf("Compare(%s, %s) = %d, want %d", ordered[i], ordered[j], got, want)
			}
		}
	}
	for _, bad := range []string{"", "1", "1.2", "1.2.x", "01.2.3", "1.2.3-", "1.2.3-a..b"} {
		if _, err := ParseVersion(bad); err == nil {
			t.Errorf("ParseVersion(%q) accepted", bad)
		}
	}
	if CompareStrings("1.0.0+build.5", "1.0.0") != 0 {
		t.Error("build metadata must not affect precedence")
	}
}
