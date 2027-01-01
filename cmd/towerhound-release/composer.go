package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/packages"
	"github.com/TowerHound/TowerHound_Agent/internal/trust"
)

// cmdComposer writes the record of a Composer version, which is then signed like a release manifest.
func cmdComposer(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("composer", flag.ContinueOnError)
	ver := fs.String("version", "", "Composer version")
	base := fs.String("base-url", "https://get.towerhound.com", "download host")
	out := fs.String("out", "", "output file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *ver == "" || *out == "" || fs.NArg() != 1 {
		return errors.New(usage)
	}
	b, err := os.ReadFile(fs.Arg(0))
	if err != nil {
		return err
	}
	sum := sha256.Sum256(b)
	r := packages.ComposerRelease{V: 1, Version: *ver, ReleasedAt: time.Now().Unix(),
		URL: strings.TrimRight(*base, "/") + "/composer/" + *ver + "/composer.phar", SHA256: hex.EncodeToString(sum[:]), Size: int64(len(b))}
	body, err := json.Marshal(r)
	if err != nil {
		return err
	}
	if err := os.WriteFile(*out, body, 0o644); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "%s: Composer %s, %d bytes, sha256 %s\n", *out, r.Version, r.Size, r.SHA256)
	return nil
}

// cmdComposerSeal combines the record with its signature and checks the result with the release keys of this build.
func cmdComposerSeal(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("composer-seal", flag.ContinueOnError)
	record := fs.String("record", "", "record file")
	sigFile := fs.String("sig", "", "raw 64-byte Ed25519 signature")
	keyID := fs.String("key-id", "", "release key ID")
	out := fs.String("out", "", "output file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *record == "" || *sigFile == "" || *keyID == "" || *out == "" {
		return errors.New(usage)
	}
	body, err := os.ReadFile(*record)
	if err != nil {
		return err
	}
	sig, err := os.ReadFile(*sigFile)
	if err != nil {
		return err
	}
	s := &packages.Signed{KeyID: *keyID, Record: base64.StdEncoding.EncodeToString(body), Sig: base64.StdEncoding.EncodeToString(sig)}
	r, err := packages.OpenRelease(s, trust.ReleaseKeys)
	if err != nil {
		return err
	}
	b, _ := json.Marshal(s)
	if err := os.WriteFile(*out, append(b, '\n'), 0o644); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "signature OK (key %s): Composer %s\n", *keyID, r.Version)
	return nil
}
