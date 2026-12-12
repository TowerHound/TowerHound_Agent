package identity

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

func TestSaveLoadAndFingerprint(t *testing.T) {
	seed, _ := hex.DecodeString("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	k, err := FromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	// Protocol §5.1 example and test vector keys.agent.public_key.
	if got := k.PublicKeyBase64(); got != "A6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg=" {
		t.Fatalf("public_key = %s", got)
	}
	if got := k.Fingerprint(); got != "sha256:56475aa75463474c0285df5dbf2bcab73da651358839e9b77481b2eab107708c" {
		t.Fatalf("fingerprint = %s", got)
	}
	p := filepath.Join(t.TempDir(), "agent.key")
	if err := k.Save(p); err != nil {
		t.Fatal(err)
	}
	st, _ := os.Stat(p)
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %o", st.Mode().Perm())
	}
	k2, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if k2.PublicKeyBase64() != k.PublicKeyBase64() {
		t.Fatal("loaded key differs")
	}
	os.Chmod(p, 0o644)
	if _, err := Load(p); err == nil {
		t.Fatal("a 0644 key file should have been rejected")
	}
}
