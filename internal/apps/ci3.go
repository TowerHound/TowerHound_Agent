package apps

import (
	"bytes"
	"context"
	"embed"
	"path"
	"slices"
	"strings"
	"sync"
	"time"
)

// Core compares system/ of a CodeIgniter 3 project with the official release of the same version.
type Core struct {
	Version string `json:"version"`
	// Known: the checksums of this release are built in; nothing is compared otherwise.
	Known   bool    `json:"known"`
	Changes Changes `json:"changes"` // PHP files with other content than the official one, or that are not part of it
}

//go:embed ci3_system.txt
var ci3Data embed.FS

// ci3Releases maps a release to its files below system/ and their checksums (scripts/ci3-checksums.sh).
var ci3Releases = sync.OnceValue(func() map[string]map[string]string {
	out := map[string]map[string]string{}
	b, _ := ci3Data.ReadFile("ci3_system.txt")
	file := ""
	for line := range strings.Lines(string(b)) {
		line = strings.TrimRight(line, "\n")
		rest, ok := strings.CutPrefix(line, " ")
		if !ok {
			file = line
			continue
		}
		f := strings.Fields(rest)
		for _, version := range f[1:] {
			if out[version] == nil {
				out[version] = map[string]string{}
			}
			out[version][file] = f[0]
		}
	}
	return out
})

const (
	maxCoreFile    = 2 << 20
	maxCoreEntries = 5_000
)

// checkCore compares system/ with the official release. handled are the files that need no other check; young tells
// that a differing file changed so recently that an update may still be running. Missing files are no finding: unused
// drivers are often deleted.
func checkCore(ctx context.Context, dirFD int, settle time.Duration) (core *Core, handled map[string]bool, young bool) {
	b, err := readFile(dirFD, "system/core/CodeIgniter.php", maxCoreBytes)
	if err != nil {
		return nil, nil, false // installed by Composer: a package like any other
	}
	m := ciVersion.FindSubmatch(b)
	if m == nil {
		return nil, nil, false
	}
	core = &Core{Version: string(m[1]), Changes: newChanges(nil)}
	release := ci3Releases()[core.Version]
	if core.Known = release != nil; !core.Known {
		return core, nil, false
	}
	handled = map[string]bool{}
	var diff []changed
	entries := 0
	var walk func(rel string, depth int) bool
	walk = func(rel string, depth int) bool {
		var dirs, files []string
		ok := eachEntry(dirFD, path.Join("system", rel), maxCoreEntries, func(name string, typ entryType) {
			entries++
			if typ == entryDir {
				dirs = append(dirs, path.Join(rel, name))
			} else if typ == entryFile && phpFile.MatchString(name) {
				files = append(files, path.Join(rel, name))
			}
		})
		if !ok || entries > maxCoreEntries || depth > maxFileDepth || ctx.Err() != nil {
			return false
		}
		slices.Sort(files)
		for _, f := range files {
			want, known := release[f]
			if !known && translation(f) {
				continue // the watch over changed files covers it
			}
			full := "system/" + f
			got, at, err := coreDigest(dirFD, full)
			if err != nil {
				continue
			}
			handled[full] = true
			if !known || got.String() != want {
				diff = append(diff, changed{path: full, added: !known, hash: got, at: at})
				young = young || time.Since(at) < settle && !at.After(time.Now())
			}
		}
		for _, d := range dirs {
			if !walk(d, depth+1) {
				return false
			}
		}
		return true
	}
	if !walk("", 0) {
		core.Known = false
		return core, nil, false
	}
	core.Changes = newChanges(diff)
	return core, handled, young
}

// translation: the framework comes in English only; other languages are added as system/language/<name>/*_lang.php.
func translation(f string) bool {
	parts := strings.Split(f, "/")
	return len(parts) == 3 && parts[0] == "language" && parts[1] != "english" && strings.HasSuffix(parts[2], "_lang.php")
}

// coreDigest leaves out carriage returns: an upload in text mode adds them.
func coreDigest(dirFD int, rel string) (digest, time.Time, error) {
	f, st, err := openFile(dirFD, rel)
	if err != nil {
		return digest{}, time.Time{}, err
	}
	f.Close()
	b, err := readFile(dirFD, rel, maxCoreFile)
	if err != nil && err != errTooLarge {
		return digest{}, time.Time{}, err
	}
	return digestOf(bytes.ReplaceAll(b, []byte{'\r'}, nil)), changeTime(st), nil
}
