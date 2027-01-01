package packages

import (
	"bufio"
	"bytes"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
)

// Owner is the user the worker runs as.
type Owner struct {
	Name   string
	UID    uint32
	GID    uint32 // primary group in /etc/passwd
	Groups []uint32
	Home   string
}

// webUsers run the web server itself on some servers, which makes them the owner of every site.
var webUsers = map[string]bool{"www-data": true, "apache": true, "nginx": true, "www": true, "http": true}

const (
	defaultUIDMin = 1000
	defaultUIDMax = 60000
)

// findOwner returns the user all files of the project belong to. It never comes from the panel. singleSite is asked for a
// user of the web server: several sites that share one are kept apart by open_basedir only, which does not exist on the
// command line.
func findOwner(root string, stat func(string) (*syscall.Stat_t, error), singleSite func() bool) (*Owner, *Error) {
	var uid uint32
	for i, name := range []string{".", "composer.json", "composer.lock", "vendor"} {
		st, err := stat(name)
		if err != nil {
			if name == "vendor" {
				continue // not installed yet
			}
			return nil, fail(CodeLockMissing, "the project has no %s", name)
		}
		want := uint32(syscall.S_IFREG)
		if name == "." || name == "vendor" {
			want = syscall.S_IFDIR
		}
		if st.Mode&syscall.S_IFMT != want {
			return nil, fail(CodeUnsupported, "%s is a link or not a regular entry", name)
		}
		if i == 0 {
			uid = st.Uid
		} else if st.Uid != uid {
			return nil, fail(CodeOwnerMismatch, "%s belongs to another user than the project directory", name)
		}
	}
	o := lookupUser(root, uid)
	if o == nil {
		return nil, fail(CodeOwnerMismatch, "the owner of the project (uid %d) is not a user of this server", uid)
	}
	if uid == 0 {
		return nil, fail(CodeOwnerMismatch, "the project belongs to root")
	}
	lowest, highest := uidRange(root)
	if uid > highest {
		// "nobody" for one: what belongs to it belongs to anybody.
		return nil, fail(CodeOwnerMismatch, "the project belongs to %s, which is not a regular user", o.Name)
	}
	if uid < lowest {
		if !webUsers[o.Name] {
			return nil, fail(CodeOwnerMismatch, "the project belongs to the system account %s", o.Name)
		}
		if !singleSite() {
			return nil, fail(CodeOwnerMismatch, "the project belongs to %s, which serves more than one site", o.Name)
		}
	}
	return o, nil
}

// lookupUser reads /etc/passwd and /etc/group; nil for a user that is not listed there.
func lookupUser(root string, uid uint32) *Owner {
	var o *Owner
	eachLine(filepath.Join(root, "/etc/passwd"), func(f []string) bool {
		if len(f) < 7 {
			return true
		}
		u, err1 := strconv.ParseUint(f[2], 10, 32)
		g, err2 := strconv.ParseUint(f[3], 10, 32)
		if err1 != nil || err2 != nil || uint32(u) != uid {
			return true
		}
		o = &Owner{Name: f[0], UID: uid, GID: uint32(g), Groups: []uint32{uint32(g)}, Home: f[5]}
		return false
	})
	if o == nil {
		return nil
	}
	eachLine(filepath.Join(root, "/etc/group"), func(f []string) bool {
		if len(f) < 4 || !slices.Contains(strings.Split(f[3], ","), o.Name) {
			return true
		}
		if g, err := strconv.ParseUint(f[2], 10, 32); err == nil && !slices.Contains(o.Groups, uint32(g)) {
			o.Groups = append(o.Groups, uint32(g))
		}
		return true
	})
	slices.Sort(o.Groups)
	return o
}

// eachLine calls fn with the fields of each line of a passwd-like file until it returns false.
func eachLine(file string, fn func(fields []string) bool) {
	b, err := os.ReadFile(file)
	if err != nil {
		return
	}
	for line := range strings.Lines(string(b)) {
		if !fn(strings.Split(strings.TrimRight(line, "\r\n"), ":")) {
			return
		}
	}
}

// uidRange are the first and the last id of regular users (/etc/login.defs).
func uidRange(root string) (lowest, highest uint32) {
	lowest, highest = defaultUIDMin, defaultUIDMax
	f, err := os.Open(filepath.Join(root, "/etc/login.defs"))
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(io.LimitReader(f, 1<<20))
	for sc.Scan() {
		w := bytes.Fields(sc.Bytes())
		if len(w) < 2 {
			continue
		}
		n, err := strconv.ParseUint(string(w[1]), 10, 32)
		if err != nil || n == 0 {
			continue
		}
		switch string(w[0]) {
		case "UID_MIN":
			lowest = uint32(n)
		case "UID_MAX":
			highest = min(uint32(n), unmapped-1)
		}
	}
	return
}
