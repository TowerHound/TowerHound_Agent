package packages

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/trust"
)

var (
	releaseKey = ed25519.NewKeyFromSeed([]byte(strings.Repeat("r", 32)))
	blockKey   = ed25519.NewKeyFromSeed([]byte(strings.Repeat("b", 32)))
	testKeys   = struct{ release, block trust.KeySet }{
		trust.KeySet{"rel-test": releaseKey.Public().(ed25519.PublicKey)}, trust.KeySet{"rules-test": blockKey.Public().(ed25519.PublicKey)},
	}
	clock = time.Date(2027, 1, 10, 12, 0, 0, 0, time.UTC)
)

func sign(t *testing.T, key ed25519.PrivateKey, id, prefix string, record any) *Signed {
	t.Helper()
	b, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	return &Signed{KeyID: id, Record: base64.StdEncoding.EncodeToString(b), Sig: base64.StdEncoding.EncodeToString(ed25519.Sign(key, append([]byte(prefix), b...)))}
}

func block(t *testing.T, version int64, at time.Time, lowest string) *Signed {
	t.Helper()
	return sign(t, blockKey, "rules-test", BlockPrefix, Block{V: 1, Version: version, IssuedAt: at.Unix(), MinVersion: lowest})
}

func composerRelease(t *testing.T, version, url string, phar []byte) *Signed {
	t.Helper()
	return sign(t, releaseKey, "rel-test", ReleasePrefix, ComposerRelease{V: 1, Version: version, ReleasedAt: clock.Unix(), URL: url, SHA256: digest(phar), Size: int64(len(phar))})
}

// composerOf returns a Composer whose API answers with *rec.
func composerOf(t *testing.T, rec **Records) *Composer {
	t.Helper()
	dir := t.TempDir()
	return &Composer{StateFile: filepath.Join(dir, "state", "composer.json"), Dir: filepath.Join(dir, "composer"), ReleaseKeys: testKeys.release, BlockKeys: testKeys.block,
		HTTP: http.DefaultClient, Warn: func(msg string, err error) { t.Log(msg, err) },
		Fetch: func(context.Context) (*Records, error) {
			if *rec == nil {
				return nil, errors.New("offline")
			}
			return *rec, nil
		}}
}

func TestComposerRecords(t *testing.T) {
	phar := []byte("#!/usr/bin/env php\n")
	downloads := 0
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { downloads++; _, _ = w.Write(phar) }))
	defer srv.Close()
	good := composerRelease(t, "2.11.4", srv.URL+"/composer.phar", phar)
	var rec *Records
	c := composerOf(t, &rec)
	c.HTTP = srv.Client()
	ready := func(now time.Time) string {
		t.Helper()
		_, _, err := c.Ready(t.Context(), now)
		return code(err)
	}
	if got := ready(clock); got != CodeComposer {
		t.Errorf("without records: %q", got)
	}
	rec = &Records{Release: good, Block: block(t, 2027011000, clock, "2.11.4")}
	file, version, err := c.Ready(t.Context(), clock)
	if err != nil || version != "2.11.4" || downloads != 1 {
		t.Fatalf("%v %s %d", err, version, downloads)
	}
	if st, _ := os.Stat(file); st.Mode().Perm() != 0o644 {
		t.Errorf("mode %v: the owner of the site must be able to read it", st.Mode())
	}
	if v, b := c.Info(clock); v != "2.11.4" || b != 2027011000 {
		t.Errorf("info: %s %d", v, b)
	}
	// A changed program is noticed and replaced before it runs.
	_ = os.WriteFile(file, []byte("evil"), 0o644)
	if got := ready(clock); got != "" || downloads != 2 {
		t.Errorf("changed file: %q, %d downloads", got, downloads)
	}

	c.Revoked = func() map[string]bool { return map[string]bool{"rel-test": true} }
	if got := ready(clock); got != CodeComposer {
		t.Errorf("revoked release key: %q", got)
	}
	c.Revoked = nil

	// Without the API the stored records go on, for 7 days.
	rec = nil
	if got := ready(clock.Add(7 * 24 * time.Hour)); got != "" {
		t.Errorf("7 days without the API: %q", got)
	}
	if got := ready(clock.Add(7*24*time.Hour + time.Second)); got != CodeComposer {
		t.Errorf("more than 7 days: %q", got)
	}

	// The version is blocked, and a later record lets it run again.
	rec = &Records{Block: block(t, 2027011001, clock, "2.11.5")}
	if got := ready(clock); got != CodeComposer {
		t.Errorf("blocked version: %q", got)
	}
	rec = &Records{Block: block(t, 2027011000, clock, "2.11.4")} // the record from before
	if got := ready(clock); got != CodeComposer {
		t.Errorf("older record: %q", got)
	}
	rec = &Records{Block: block(t, 2027011002, clock, "2.11.4")}
	if got := ready(clock); got != "" {
		t.Errorf("a later record may lower the limit: %q", got)
	}
	// Never below what this agent knows to be unsafe.
	rec = &Records{Release: composerRelease(t, "2.11.3", srv.URL, phar), Block: block(t, 2027011003, clock, "2.2.0")}
	if got := ready(clock); got != CodeComposer {
		t.Errorf("2.11.3: %q", got)
	}
}

func TestComposerRecordsRefused(t *testing.T) {
	ok := Block{V: 1, Version: 2027011000, IssuedAt: clock.Unix(), MinVersion: "2.11.4"}
	change := func(fn func(*Block)) Block { b := ok; fn(&b); return b }
	tampered := sign(t, blockKey, "rules-test", BlockPrefix, ok)
	tampered.Record = base64.StdEncoding.EncodeToString([]byte(`{"v":1,"version":2027011000,"issued_at":1,"min_version":"2.0.0"}`))
	for name, s := range map[string]*Signed{
		"prefix of the address list": sign(t, blockKey, "rules-test", "towerhound-site-ips-v1\n", ok),
		"prefix of a release":        sign(t, blockKey, "rules-test", ReleasePrefix, ok),
		"another key":                sign(t, releaseKey, "rules-test", BlockPrefix, ok),
		"unknown key":                sign(t, blockKey, "rules-other", BlockPrefix, ok),
		"changed after signing":      tampered,
		"made 3 days ahead":          sign(t, blockKey, "rules-test", BlockPrefix, change(func(b *Block) { b.IssuedAt = clock.Add(72 * time.Hour).Unix() })),
		"numbered 3 days ahead":      sign(t, blockKey, "rules-test", BlockPrefix, change(func(b *Block) { b.Version = 2027011300 })),
		"no version":                 sign(t, blockKey, "rules-test", BlockPrefix, change(func(b *Block) { b.MinVersion = "latest" })),
		"unknown field":              sign(t, blockKey, "rules-test", BlockPrefix, map[string]any{"v": 1, "version": 2027011000, "issued_at": clock.Unix(), "min_version": "2.11.4", "url": "https://x"}),
	} {
		if _, err := OpenBlock(s, testKeys.block, clock); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := OpenBlock(sign(t, blockKey, "rules-test", BlockPrefix, change(func(b *Block) { b.IssuedAt = clock.Add(47 * time.Hour).Unix() })), testKeys.block, clock); err != nil {
		t.Errorf("a clock 47 hours behind: %v", err)
	}
	// The key of the block record is on a server: it must not be enough to bring a program.
	r := ComposerRelease{V: 1, Version: "2.11.4", URL: "https://get.example/composer.phar", SHA256: digest(nil), Size: 1}
	if _, err := OpenRelease(sign(t, blockKey, "rules-test", ReleasePrefix, r), testKeys.release); err == nil {
		t.Error("release signed with the key of the block record")
	}
	r.URL = "http://get.example/composer.phar"
	if _, err := OpenRelease(sign(t, releaseKey, "rel-test", ReleasePrefix, r), testKeys.release); err == nil {
		t.Error("release without https")
	}
}
