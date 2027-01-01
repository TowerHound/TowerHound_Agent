package packages

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/fsutil"
	"github.com/TowerHound/TowerHound_Agent/internal/release"
	"github.com/TowerHound/TowerHound_Agent/internal/trust"
)

// Composer is updated apart from the agent, with two signed records. A release record brings a new version; its key is
// offline. A block record says which versions must not run any more; its key is at the signing service, so that it can be
// made at once. It only takes away: it cannot bring a program.
const (
	ReleasePrefix = "towerhound-composer-release-v1\n"
	BlockPrefix   = "towerhound-composer-block-v1\n"

	// MinComposer is the oldest version that ever runs. Earlier ones execute commands from a prepared composer.json even
	// with --no-plugins and --no-scripts (GHSA-9hpw-685q-356f, GHSA-jhfp-4ppm-crmm). A block record cannot go below it.
	MinComposer = "2.11.4"

	// blockLife: a block record is renewed every day. Without this limit, keeping it from the agent would be enough to
	// go on using a version that must not run.
	blockLife = 7 * 24 * time.Hour
	maxAhead  = 48 * time.Hour // for clocks that differ
	maxPhar   = 16 << 20
	maxRecord = 16 << 10
)

// Signed is a record as the API sends it and as it is stored on the server.
type Signed struct {
	KeyID  string `json:"key_id"`
	Record string `json:"record"` // base64
	Sig    string `json:"sig"`    // base64
}

// Records is the answer of GET /packages/composer.
type Records struct {
	Release *Signed `json:"release"`
	Block   *Signed `json:"block"`
}

// ComposerRelease is a Composer version the agent may download.
type ComposerRelease struct {
	V          int    `json:"v"`
	Version    string `json:"version"`
	ReleasedAt int64  `json:"released_at"`
	URL        string `json:"url"`
	SHA256     string `json:"sha256"`
	Size       int64  `json:"size"`
}

// Block says which Composer versions may run.
type Block struct {
	V          int    `json:"v"`
	Version    int64  `json:"version"` // day it was made and two more digits: 2027010100
	IssuedAt   int64  `json:"issued_at"`
	MinVersion string `json:"min_version"`
}

var (
	composerVersion = regexp.MustCompile(`^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$`)
	sha256Hex       = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// open checks the signature, which covers the prefix, and decodes the record.
func (s *Signed) open(prefix string, keys trust.KeySet, out any) error {
	pub, ok := keys[s.KeyID]
	if !ok {
		return fmt.Errorf("key_id %q is not known to this agent", s.KeyID)
	}
	if len(s.Record) > maxRecord {
		return errors.New("the record is too large")
	}
	body, err := base64.StdEncoding.Strict().DecodeString(s.Record)
	if err != nil {
		return errors.New("the record is not valid base64")
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(s.Sig)
	if err != nil || !ed25519.Verify(pub, append([]byte(prefix), body...), sig) {
		return fmt.Errorf("signature verification failed (key_id %s)", s.KeyID)
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return errors.New("the record cannot be read")
	}
	return nil
}

// OpenRelease verifies a release record.
func OpenRelease(s *Signed, keys trust.KeySet) (*ComposerRelease, error) {
	var r ComposerRelease
	if err := s.open(ReleasePrefix, keys, &r); err != nil {
		return nil, err
	}
	u, err := url.Parse(r.URL)
	if r.V != 1 || !composerVersion.MatchString(r.Version) || !sha256Hex.MatchString(r.SHA256) || r.Size < 1 || r.Size > maxPhar ||
		err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return nil, errors.New("the record of the Composer version is not valid")
	}
	return &r, nil
}

// OpenBlock verifies a block record. Whether it is too old is asked separately: it may have been stored a while ago.
func OpenBlock(s *Signed, keys trust.KeySet, now time.Time) (*Block, error) {
	var b Block
	if err := s.open(BlockPrefix, keys, &b); err != nil {
		return nil, err
	}
	if b.V != 1 || b.Version < 1 || b.IssuedAt < 1 || !composerVersion.MatchString(b.MinVersion) {
		return nil, errors.New("the record of blocked Composer versions is not valid")
	}
	// A record far ahead would make the agent refuse every one that follows.
	latest := now.Add(maxAhead).UTC()
	if y, m, d := latest.Date(); b.IssuedAt > latest.Unix() || b.Version > (int64(y)*10000+int64(m)*100+int64(d))*100+99 {
		return nil, fmt.Errorf("record %d of blocked Composer versions is ahead of the clock", b.Version)
	}
	return &b, nil
}

func (b *Block) expired(now time.Time) bool { return now.Sub(time.Unix(b.IssuedAt, 0)) > blockLife }

// Composer keeps the program and its records.
type Composer struct {
	StateFile   string // records and the highest number of a block record seen
	Dir         string // the program; readable for every user of the server
	ReleaseKeys trust.KeySet
	BlockKeys   trust.KeySet
	// Revoked are release keys that are not trusted any more; nil = none.
	Revoked func() map[string]bool
	// Fetch asks the API for the current records.
	Fetch func(context.Context) (*Records, error)
	HTTP  *http.Client
	// Warn is called for a record that is not accepted.
	Warn func(msg string, err error)
}

// composerState is the file on disk. Highest outlives the record: an older one is never accepted again.
type composerState struct {
	Highest int64 `json:"highest"`
	Records
}

func (c *Composer) openRelease(s *Signed) (*ComposerRelease, error) {
	if c.Revoked != nil && c.Revoked()[s.KeyID] {
		return nil, fmt.Errorf("release key %s was revoked", s.KeyID)
	}
	return OpenRelease(s, c.ReleaseKeys)
}

func (c *Composer) load() composerState {
	var s composerState
	if b, err := os.ReadFile(c.StateFile); err == nil {
		_ = json.Unmarshal(b, &s)
	}
	return s
}

// Info returns the version that is installed and the number of the block record, for the heartbeat.
func (c *Composer) Info(now time.Time) (version string, block int64) {
	s := c.load()
	if s.Block != nil {
		if b, err := OpenBlock(s.Block, c.BlockKeys, now); err == nil {
			block = b.Version
		}
	}
	if s.Release != nil {
		if r, err := c.openRelease(s.Release); err == nil {
			if _, err := os.Stat(c.file(r.Version)); err == nil {
				version = r.Version
			}
		}
	}
	return version, block
}

func (c *Composer) file(version string) string {
	return filepath.Join(c.Dir, "composer-"+version+".phar")
}

// Ready returns a Composer that may run now. It asks for new records first and goes on with the stored ones when the API
// does not answer. The digest of the program is checked every time.
func (c *Composer) Ready(ctx context.Context, now time.Time) (file, version string, perr *Error) {
	s := c.load()
	if rec, err := c.Fetch(ctx); err != nil {
		c.Warn("cannot ask for the current Composer records; using the stored ones", err)
	} else {
		c.accept(&s, rec, now)
	}
	if s.Block == nil {
		return "", "", fail(CodeComposer, "there is no record of blocked Composer versions yet")
	}
	block, err := OpenBlock(s.Block, c.BlockKeys, now)
	if err != nil {
		return "", "", fail(CodeComposer, "%v", err)
	}
	if block.Version < s.Highest {
		return "", "", fail(CodeComposer, "the record of blocked Composer versions is older than one seen before")
	}
	if block.expired(now) {
		return "", "", fail(CodeComposer, "the record of blocked Composer versions was not renewed for 7 days")
	}
	if s.Release == nil {
		return "", "", fail(CodeComposer, "TowerHound has not released a Composer version yet")
	}
	r, err := c.openRelease(s.Release)
	if err != nil {
		return "", "", fail(CodeComposer, "%v", err)
	}
	for _, lowest := range []string{MinComposer, block.MinVersion} {
		if older(r.Version, lowest) {
			return "", "", fail(CodeComposer, "Composer %s must not be used any more, %s is the oldest that may", r.Version, lowest)
		}
	}
	file = c.file(r.Version)
	if err := c.check(file, r); err != nil {
		if err := c.download(ctx, file, r); err != nil {
			return "", "", fail(CodeComposer, "Composer %s could not be downloaded: %v", r.Version, err)
		}
	}
	return file, r.Version, nil
}

// accept takes over the records that are valid and stores them.
func (c *Composer) accept(s *composerState, rec *Records, now time.Time) {
	changed := false
	if rec.Block != nil {
		if b, err := OpenBlock(rec.Block, c.BlockKeys, now); err != nil {
			c.Warn("record of blocked Composer versions not accepted", err)
		} else if b.Version < s.Highest {
			c.Warn("record of blocked Composer versions not accepted", fmt.Errorf("number %d is older than %d", b.Version, s.Highest))
		} else if s.Block == nil || *s.Block != *rec.Block {
			s.Block, s.Highest, changed = rec.Block, b.Version, true
		}
	}
	if rec.Release != nil && (s.Release == nil || *s.Release != *rec.Release) {
		if _, err := c.openRelease(rec.Release); err != nil {
			c.Warn("record of a Composer version not accepted", err)
		} else {
			s.Release, changed = rec.Release, true
		}
	}
	if !changed {
		return
	}
	b, err := json.Marshal(s)
	if err == nil {
		err = os.MkdirAll(filepath.Dir(c.StateFile), 0o700)
	}
	if err == nil {
		err = fsutil.WriteFileAtomic(c.StateFile, b, 0o600)
	}
	if err != nil {
		c.Warn("cannot store the Composer records", err)
	}
}

func older(a, b string) bool { return release.CompareStrings(a, b) < 0 }

func (c *Composer) check(file string, r *ComposerRelease) error {
	f, err := os.Open(file)
	if err != nil {
		return err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, r.Size+1))
	if err != nil {
		return err
	}
	return r.matches(b)
}

func (r *ComposerRelease) matches(b []byte) error {
	if sum := sha256.Sum256(b); int64(len(b)) != r.Size || hex.EncodeToString(sum[:]) != r.SHA256 {
		return errors.New("the file is not the one that was signed")
	}
	return nil
}

func (c *Composer) download(ctx context.Context, file string, r *ComposerRelease) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, r.URL, nil)
	if err != nil {
		return err
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, r.Size+1))
	if err != nil {
		return err
	}
	if err := r.matches(b); err != nil {
		return err
	}
	if err := os.MkdirAll(c.Dir, 0o755); err != nil {
		return err
	}
	if err := os.Chmod(c.Dir, 0o755); err != nil { // the umask may have taken the site users' access
		return err
	}
	if err := fsutil.WriteFileAtomic(file, b, 0o644); err != nil {
		return err
	}
	if err := os.Chmod(file, 0o644); err != nil {
		return err
	}
	old, _ := filepath.Glob(filepath.Join(c.Dir, "composer-*.phar"))
	for _, f := range old {
		if f != file && strings.HasPrefix(filepath.Base(f), "composer-") {
			_ = os.Remove(f)
		}
	}
	return nil
}
