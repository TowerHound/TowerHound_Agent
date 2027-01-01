// towerhound-release: release tooling for the agent (not part of the agent binary).
//
//	manifest  write the release manifest for built binaries
//	seal      combine a manifest and its detached signature into release.json (the envelope)
//	verify    check release.json against the embedded release keys (or -key) and, optionally, the binaries
//	composer  write the record of a Composer version; composer-seal adds its signature (scripts/release/composer.sh)
//	sign-test sign with a raw seed: tests only, never with a production key
//
// Production signing happens outside this tool with OpenSSL and the passphrase-protected key (scripts/release/sign.sh),
// so the private key never passes through Go code or CI.
package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/engine"
	"github.com/TowerHound/TowerHound_Agent/internal/release"
	"github.com/TowerHound/TowerHound_Agent/internal/trust"
)

const usage = `usage:
  towerhound-release manifest -version V [-channel stable|beta] [-min-from V] [-base-url URL] [-revoke ID,...] -out FILE BINARY...
  towerhound-release seal -manifest FILE -sig FILE -key-id ID -out FILE
  towerhound-release verify [-key ID=BASE64]... [-dir DIR] RELEASE_JSON
  towerhound-release composer -version V [-base-url URL] -out FILE COMPOSER_PHAR
  towerhound-release composer-seal -record FILE -sig FILE -key-id ID -out FILE
  towerhound-release sign-test -manifest FILE -seed-hex HEX -key-id ID -out FILE
`

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "towerhound-release:", err)
		os.Exit(1)
	}
}

func run(args []string, stdout io.Writer) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	switch args[0] {
	case "manifest":
		return cmdManifest(args[1:], stdout)
	case "seal":
		return cmdSeal(args[1:], false)
	case "sign-test":
		return cmdSeal(args[1:], true)
	case "composer":
		return cmdComposer(args[1:], stdout)
	case "composer-seal":
		return cmdComposerSeal(args[1:], stdout)
	case "verify":
		return cmdVerify(args[1:], stdout)
	}
	return errors.New(usage)
}

func cmdManifest(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("manifest", flag.ContinueOnError)
	ver := fs.String("version", "", "release version (semver)")
	channel := fs.String("channel", "stable", "stable|beta")
	minFrom := fs.String("min-from", "", "oldest agent version that may self-update to this release")
	base := fs.String("base-url", "https://get.towerhound.com", "download host")
	revoke := fs.String("revoke", "", "comma-separated release key IDs to revoke")
	out := fs.String("out", "", "output file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *ver == "" || *out == "" || fs.NArg() == 0 {
		return errors.New(usage)
	}
	if _, err := release.ParseVersion(*ver); err != nil {
		return fmt.Errorf("-version: %w", err)
	}
	if *channel != "stable" && *channel != "beta" {
		return errors.New("-channel must be stable or beta")
	}
	if *minFrom == "" {
		*minFrom = "0.0.0"
	}
	m := release.Manifest{V: 1, Product: release.Product, Version: *ver, Channel: *channel, ReleasedAt: time.Now().Unix(),
		ScannerVersion: engine.Pinned().Version, MinFromVersion: *minFrom, Artifacts: map[string]release.Artifact{}, RevokeKeyIDs: []string{}}
	if *revoke != "" {
		m.RevokeKeyIDs = strings.Split(*revoke, ",")
	}
	for _, f := range fs.Args() {
		name := filepath.Base(f)
		plat, ok := strings.CutPrefix(name, "towerhound-agent-")
		if !ok || (plat != "linux-amd64" && plat != "linux-arm64") {
			return fmt.Errorf("%s: binaries must be named towerhound-agent-linux-amd64|arm64", f)
		}
		b, err := os.ReadFile(f)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(b)
		m.Artifacts[plat] = release.Artifact{URL: strings.TrimRight(*base, "/") + "/agent/" + *ver + "/" + name,
			SHA256: hex.EncodeToString(sum[:]), Size: int64(len(b))}
	}
	body, err := release.Encode(m)
	if err != nil {
		return err
	}
	if err := os.WriteFile(*out, body, 0o644); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "%s: towerhound-agent %s (%s), scanner engine %s, %d artifacts\n", *out, m.Version, m.Channel, m.ScannerVersion, len(m.Artifacts))
	return nil
}

func cmdSeal(args []string, test bool) error {
	fs := flag.NewFlagSet("seal", flag.ContinueOnError)
	manifest := fs.String("manifest", "", "manifest.json")
	sigFile := fs.String("sig", "", "raw 64-byte Ed25519 signature over the signed message")
	seedHex := fs.String("seed-hex", "", "test seed (sign-test only)")
	keyID := fs.String("key-id", "", "release key ID")
	out := fs.String("out", "", "output release.json")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *manifest == "" || *keyID == "" || *out == "" || (test && *seedHex == "") || (!test && *sigFile == "") {
		return errors.New(usage)
	}
	body, err := os.ReadFile(*manifest)
	if err != nil {
		return err
	}
	var env release.Envelope
	if test {
		seed, err := hex.DecodeString(*seedHex)
		if err != nil || len(seed) != ed25519.SeedSize {
			return errors.New("-seed-hex must be 32 bytes of hex")
		}
		if env, err = release.Seal(ed25519.NewKeyFromSeed(seed), *keyID, body); err != nil {
			return err
		}
	} else {
		sig, err := os.ReadFile(*sigFile)
		if err != nil {
			return err
		}
		if len(sig) != ed25519.SignatureSize {
			return fmt.Errorf("%s: %d bytes, an Ed25519 signature has 64", *sigFile, len(sig))
		}
		var m release.Manifest
		if err := json.Unmarshal(body, &m); err != nil {
			return err
		}
		env = release.Envelope{Version: m.Version, KeyID: *keyID, Manifest: base64.StdEncoding.EncodeToString(body),
			ManifestSig: base64.StdEncoding.EncodeToString(sig)}
	}
	b, _ := json.Marshal(env)
	return os.WriteFile(*out, append(b, '\n'), 0o644)
}

type keyFlags []string

func (k *keyFlags) String() string     { return strings.Join(*k, ",") }
func (k *keyFlags) Set(v string) error { *k = append(*k, v); return nil }

func cmdVerify(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	var keys keyFlags
	fs.Var(&keys, "key", "ID=BASE64 public key (default: the release keys embedded in this build)")
	dir := fs.String("dir", "", "directory holding the binaries; their size and SHA-256 are checked")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New(usage)
	}
	ks := trust.ReleaseKeys
	if len(keys) > 0 {
		ks = trust.KeySet{}
		for _, kv := range keys {
			id, b64, ok := strings.Cut(kv, "=")
			pub, err := base64.StdEncoding.DecodeString(b64)
			if !ok || err != nil || len(pub) != ed25519.PublicKeySize {
				return fmt.Errorf("-key %q: want ID=BASE64 of a 32-byte key", kv)
			}
			ks[id] = ed25519.PublicKey(pub)
		}
	}
	if len(ks) == 0 {
		return errors.New("no release keys: this build embeds none; pass -key ID=BASE64")
	}
	raw, err := os.ReadFile(fs.Arg(0))
	if err != nil {
		return err
	}
	var env release.Envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return err
	}
	m, _, err := release.Verify(env, ks, nil)
	if err != nil {
		return err
	}
	if env.Version != m.Version {
		return fmt.Errorf("envelope version %q differs from the signed version %q", env.Version, m.Version)
	}
	fmt.Fprintf(stdout, "signature OK (key %s): towerhound-agent %s, channel %s, scanner engine %s, min_from %s\n",
		env.KeyID, m.Version, m.Channel, m.ScannerVersion, m.MinFromVersion)
	for plat, a := range m.Artifacts {
		line := fmt.Sprintf("  %s %s %d bytes sha256 %s", plat, a.URL, a.Size, a.SHA256)
		if *dir != "" {
			b, err := os.ReadFile(filepath.Join(*dir, "towerhound-agent-"+plat))
			if err != nil {
				return err
			}
			sum := sha256.Sum256(b)
			if int64(len(b)) != a.Size || hex.EncodeToString(sum[:]) != a.SHA256 {
				return fmt.Errorf("%s: local binary does not match the manifest", plat)
			}
			line += " (local file matches)"
		}
		fmt.Fprintln(stdout, line)
	}
	return nil
}
