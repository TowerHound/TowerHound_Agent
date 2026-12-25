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
	maxCoreFile = 2 << 20
	// maxCoreEntries bounds the PHP files and directories compared; a release has about 200. The watch over changed files
	// covers the rest.
	maxCoreEntries = 5_000
)

// checkCore compares system/ with the official release. handled are the files that need no other check; young tells
// that a differing file changed so recently that an update may still be running; complete that all files were compared.
// Missing files are no finding: unused drivers are often deleted.
func (a *auditor) checkCore(ctx context.Context, dirFD int) (core *Core, handled map[fileKey]bool, young, complete bool) {
	b, err := readFile(dirFD, "system/core/CodeIgniter.php", maxCoreBytes)
	if err != nil {
		return nil, nil, false, false // installed by Composer: a package like any other
	}
	m := ciVersion.FindSubmatch(b)
	if m == nil {
		return nil, nil, false, false
	}
	var diff tally
	core = &Core{Version: string(m[1]), Changes: diff.changes()}
	release := ci3Releases()[core.Version]
	if core.Known = release != nil; !core.Known {
		return core, nil, false, false
	}
	handled = map[fileKey]bool{}
	entries := 0
	complete = true
	var walk func(rel string, depth int)
	walk = func(rel string, depth int) {
		var dirs, files []string
		complete = eachEntry(dirFD, path.Join("system", rel), maxEntries, func(name string, typ entryType) {
			if entries >= maxCoreEntries {
				return
			}
			if typ == entryDir && depth < maxFileDepth {
				dirs = append(dirs, name)
				entries++
			} else if typ == entryFile && phpFile.MatchString(name) {
				files = append(files, name)
				entries++
			}
		}) && complete
		slices.Sort(files)
		for _, name := range files {
			if a.rest(ctx); ctx.Err() != nil {
				return
			}
			f := path.Join(rel, name)
			want, known := release[f]
			if !known && translation(f) {
				continue // the watch over changed files covers it
			}
			full := "system/" + f
			got, at, err := coreDigest(dirFD, full)
			if err != nil {
				continue
			}
			k := keyOf(full)
			handled[k] = true
			if !known || got.String() != want {
				diff.add(full, k, !known, got, at)
				young = young || time.Since(at) < a.lim.Settle && !at.After(time.Now())
			}
		}
		for _, name := range dirs {
			walk(path.Join(rel, name), depth+1)
		}
	}
	walk("", 0)
	core.Changes = diff.changes()
	return core, handled, young, complete && entries < maxCoreEntries && ctx.Err() == nil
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
