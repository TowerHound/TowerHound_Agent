//go:build dev

package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/TowerHound/TowerHound_Agent/internal/packages"
	"github.com/TowerHound/TowerHound_Agent/internal/trust"
)

func TestComposerRecord(t *testing.T) {
	dir := t.TempDir()
	in := func(name string) string { return filepath.Join(dir, name) }
	for name, phar := range map[string]string{
		"another version": "const VERSION = '2.11.1';",
		"no version":      "const BRANCH_ALIAS_VERSION = '2.11.4';",
		"two versions":    "const VERSION = '2.11.4'; const VERSION = '2.11.1';",
	} {
		_ = os.WriteFile(in("composer.phar"), []byte(phar), 0o600)
		if err := run([]string{"composer", "-version", "2.11.4", "-out", in("record.json"), in("composer.phar")}, &bytes.Buffer{}); err == nil {
			t.Errorf("%s: accepted", name)
		}
		if _, err := os.Stat(in("record.json")); err == nil {
			t.Errorf("%s: a record was written", name)
		}
	}
	_ = os.WriteFile(in("composer.phar"), []byte("<?php public const VERSION = '2.11.4';"), 0o600)
	if err := run([]string{"composer", "-version", "2.11.4", "-out", in("record.json"), in("composer.phar")}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	body, _ := os.ReadFile(in("record.json"))
	seed, _ := hex.DecodeString("404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f") // rel-test-1, public
	seal := func(prefix string) error {
		_ = os.WriteFile(in("sig"), ed25519.Sign(ed25519.NewKeyFromSeed(seed), append([]byte(prefix), body...)), 0o600)
		return run([]string{"composer-seal", "-record", in("record.json"), "-sig", in("sig"), "-key-id", "rel-test-1", "-out", in("composer.json")}, &bytes.Buffer{})
	}
	if err := seal("towerhound-release-v1\n"); err == nil {
		t.Error("the prefix of an agent release was accepted")
	}
	if err := seal(packages.ReleasePrefix); err != nil {
		t.Fatal(err)
	}
	var s packages.Signed
	b, _ := os.ReadFile(in("composer.json"))
	if err := json.Unmarshal(b, &s); err != nil {
		t.Fatal(err)
	}
	if r, err := packages.OpenRelease(&s, trust.ReleaseKeys); err != nil || r.URL != "https://get.towerhound.com/composer/2.11.4/composer.phar" {
		t.Errorf("%+v %v", r, err)
	}
}
