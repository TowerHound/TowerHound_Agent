package packages

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"
)

const (
	// maxFile is the largest composer.lock or installed.json read, as in the inventory.
	maxFile = 16 << 20
	// maxManifest is the largest composer.json. People write it, and root reads it as a whole.
	maxManifest = 1 << 20
	// maxLocked is the most packages a lock file may have.
	maxLocked = 10_000
	// readTime is how long root works on the files of a project.
	readTime = 10 * time.Second
)

// Locked is a package of composer.lock or vendor/composer/installed.json.
type Locked struct {
	Version string
	Type    string
	Dev     bool
	Private bool // not from packagist.org
}

// Lock is what such a file says.
type Lock struct {
	Packages map[string]Locked
	// Dev: installed.json only: the packages for development are installed as well.
	Dev bool
	// Hash is the content hash: what composer.json said when the file was written.
	Hash string
}

var errLock = errors.New("unexpected format")

// versionPattern also takes branches ("dev-main"), which the inventory leaves out.
var versionPattern = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z._+/#-]{0,99}$`)

// nameList is a list of packages in a file or an answer nobody vouches for.
type nameList []string

func (l *nameList) UnmarshalJSON(b []byte) error {
	*l = nil
	dec := json.NewDecoder(bytes.NewReader(b))
	t, err := dec.Token()
	if err != nil || t == nil {
		return err
	}
	if t != json.Delim('[') {
		return errLock
	}
	for dec.More() {
		var s string
		if len(*l) >= maxLocked {
			return errLock
		}
		if err := dec.Decode(&s); err != nil {
			return err
		}
		*l = append(*l, s)
	}
	return nil
}

// ParseLock reads composer.lock or installed.json as a token stream, one package at a time: a hostile file costs no more
// memory than its size. Names and versions are checked, since they are sent to the panel.
func ParseLock(ctx context.Context, b []byte) (*Lock, error) {
	l := &Lock{Packages: map[string]Locked{}, Dev: true}
	dec := json.NewDecoder(bytes.NewReader(b))
	devNames := map[string]bool{}
	found := false
	list := func(dev bool) error {
		if t, err := dec.Token(); err != nil || t != json.Delim('[') {
			return errLock
		}
		for dec.More() {
			if err := ctx.Err(); err != nil {
				return err
			}
			var p struct {
				Name    string `json:"name"`
				Version string `json:"version"`
				Type    string `json:"type"`
				Notify  string `json:"notification-url"`
			}
			if err := dec.Decode(&p); err != nil {
				return err
			}
			name := strings.ToLower(p.Name)
			if !ValidName(name) || !versionPattern.MatchString(p.Version) || len(l.Packages) >= maxLocked {
				return errLock
			}
			l.Packages[name] = Locked{Version: p.Version, Type: p.Type, Dev: dev, Private: !strings.HasPrefix(p.Notify, "https://packagist.org/")}
		}
		_, err := dec.Token()
		return err
	}
	if t := bytes.TrimLeft(b, " \t\r\n"); len(t) > 0 && t[0] == '[' { // installed.json of Composer 1
		return l, list(false)
	}
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil, errLock
	}
	for dec.More() {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		t, err := dec.Token()
		if err != nil {
			return nil, err
		}
		switch t {
		case "packages", "packages-dev":
			found = true
			err = list(t == "packages-dev")
		case "content-hash":
			err = dec.Decode(&l.Hash)
		case "dev":
			err = dec.Decode(&l.Dev) // true or false: anything else could take many times its size in memory
		case "dev-package-names":
			var names nameList
			err = dec.Decode(&names)
			for _, n := range names {
				devNames[strings.ToLower(n)] = true
			}
			if len(devNames) > maxLocked {
				return nil, errLock
			}
		default:
			var skip json.RawMessage
			err = dec.Decode(&skip)
		}
		if err != nil {
			return nil, err
		}
	}
	if _, err := dec.Token(); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) || !found {
		return nil, errLock
	}
	for n, p := range l.Packages {
		if devNames[n] {
			p.Dev = true
			l.Packages[n] = p
		}
	}
	return l, nil
}

// keepHash puts the content hash of the old lock file into the new one. composer.json did not change, but Composer worked on
// a copy without the project's own policy, which counts.
func keepHash(next []byte, was, now string) []byte {
	if was == now || !contentHash.MatchString(was) || !contentHash.MatchString(now) {
		return next
	}
	return bytes.Replace(next, []byte(`"content-hash": "`+now+`"`), []byte(`"content-hash": "`+was+`"`), 1)
}

var contentHash = regexp.MustCompile(`^[0-9a-f]{32}$`)

func (l *Lock) private() []string {
	var out []string
	for n, p := range l.Packages {
		if p.Private {
			out = append(out, n)
		}
	}
	slices.Sort(out)
	return out
}

// Change is one package whose version changes. From is empty for a new package, To for one that is removed.
type Change struct {
	Name string `json:"name"`
	From string `json:"from,omitempty"`
	To   string `json:"to,omitempty"`
	Dev  bool   `json:"dev,omitempty"`
}

// diff lists what is different in to, by name. Without dev the packages for development are left out.
func diff(from, to *Lock, dev bool) []Change {
	out := []Change{}
	for _, n := range slices.Sorted(maps.Keys(from.Packages)) {
		a := from.Packages[n]
		b, ok := to.Packages[n]
		if ok && !dev && b.Dev {
			ok = false // not installed
		}
		if !ok && !dev && a.Dev {
			continue
		}
		if a.Version != b.Version || !ok {
			out = append(out, Change{Name: n, From: a.Version, To: b.Version, Dev: a.Dev && (b.Dev || !ok)})
			if !ok {
				out[len(out)-1].To = ""
			}
		}
	}
	for n, b := range to.Packages {
		if _, ok := from.Packages[n]; !ok && (dev || !b.Dev) {
			out = append(out, Change{Name: n, To: b.Version, Dev: b.Dev})
		}
	}
	slices.SortFunc(out, func(a, b Change) int { return cmp.Compare(a.Name, b.Name) })
	return out
}
