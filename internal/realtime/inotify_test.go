package realtime

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/TowerHound/TowerHound_Agent/internal/scanner"
)

// These tests use the inotify of the kernel they run on.

// seen is a sink that remembers what it got.
type seen struct {
	mu    sync.Mutex
	files []string
	trees []string
	gone  []string
}

func (s *seen) file(_ place, p string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.files = append(s.files, p)
}
func (s *seen) tree(p string)      { s.mu.Lock(); defer s.mu.Unlock(); s.trees = append(s.trees, p) }
func (s *seen) held()              {}
func (s *seen) lost(reason string) { s.mu.Lock(); defer s.mu.Unlock(); s.gone = append(s.gone, reason) }

func (s *seen) has(p string) func() bool {
	return func() bool { s.mu.Lock(); defer s.mu.Unlock(); return slices.Contains(s.files, p) }
}

type treeBench struct {
	*treeWatcher
	seen *seen
	home string
	lay  layout
	done chan error
}

func newTreeBench(t *testing.T, limit int, dirs ...string) *treeBench {
	t.Helper()
	home, _ := filepath.EvalSymlinks(t.TempDir())
	b := &treeBench{seen: &seen{}, home: home, done: make(chan error, 1)}
	for _, d := range append(dirs, ".towerhound/var") {
		b.mkdir(d)
	}
	b.lay = userLayout(home, []string{filepath.Join(home, ".towerhound")}, nil)
	var err error
	if b.treeWatcher, err = openTreeWatcher(b.seen); err != nil {
		t.Fatal(err)
	}
	if limit > 0 {
		b.limit = limit
	}
	t.Cleanup(b.close)
	return b
}

func (b *treeBench) mkdir(name string) string {
	p := filepath.Join(b.home, name)
	os.MkdirAll(p, 0o755)
	return p
}

func (b *treeBench) put(name string) string {
	p := filepath.Join(b.home, name)
	os.WriteFile(p, []byte(p), 0o644)
	return p
}

func (b *treeBench) start(t *testing.T) []Unwatched {
	t.Helper()
	not, err := b.refresh(b.lay, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { b.done <- b.run(ctx) }()
	return not
}

// watched returns the watched directories below home, and checks that the tree is sound.
func (b *treeBench) watched(t *testing.T) []string {
	t.Helper()
	b.treeWatcher.mu.Lock()
	defer b.treeWatcher.mu.Unlock()
	var out []string
	for wd, n := range b.nodes {
		if n.wd != wd || n.parent != nil && n.parent.below[n.name] != n {
			t.Fatalf("broken node %+v", n)
		}
		if p := n.path(); p != "" {
			out = append(out, strings.TrimPrefix(strings.TrimPrefix(p, b.home), "/"))
		}
	}
	slices.Sort(out)
	return out
}

func TestTreeWatcher(t *testing.T) {
	b := newTreeBench(t, 0, "public_html/wp-content/cache", "mail/new", "tmp", "logs")
	if not := b.start(t); len(not) != 0 {
		t.Fatalf("%+v", not)
	}
	if got := b.watched(t); !slices.Equal(got, []string{"", "public_html", "public_html/wp-content", "public_html/wp-content/cache"}) {
		t.Fatalf("%q", got)
	}
	waitFor(t, "written file", b.seen.has(b.put("public_html/a.php")))

	// Moved into place from a directory that is not watched.
	os.Rename(b.put("tmp/upload"), filepath.Join(b.home, "public_html/b.php"))
	waitFor(t, "moved file", b.seen.has(filepath.Join(b.home, "public_html/b.php")))

	// New directories, with files that are there before they can be watched.
	for i := range 50 {
		b.mkdir(fmt.Sprintf("public_html/new%d/x/y", i))
		b.put(fmt.Sprintf("public_html/new%d/x/y/c.php", i))
	}
	for i := range 50 {
		waitFor(t, "file in a new directory", b.seen.has(filepath.Join(b.home, fmt.Sprintf("public_html/new%d/x/y/c.php", i))))
	}

	// A renamed directory: files are found under the new path, also further down.
	os.Rename(filepath.Join(b.home, "public_html/new1"), filepath.Join(b.home, "public_html/wp-content/moved"))
	time.Sleep(3 * readPause)
	waitFor(t, "file below a renamed directory", b.seen.has(b.put("public_html/wp-content/moved/x/y/d.php")))
	b.seen.mu.Lock()
	if !slices.Contains(b.seen.trees, filepath.Join(b.home, "public_html/wp-content/moved")) {
		t.Errorf("the renamed directory is not read: %q", b.seen.trees)
	}
	b.seen.mu.Unlock()

	// A directory that comes from where nothing is watched is watched as a whole and read.
	b.mkdir("tmp/shell/deep")
	os.Rename(filepath.Join(b.home, "tmp/shell"), filepath.Join(b.home, "public_html/shell"))
	waitFor(t, "a directory moved in", func() bool { return slices.Contains(b.watched(t), "public_html/shell/deep") })
	waitFor(t, "file below it", b.seen.has(b.put("public_html/shell/deep/e.php")))

	// Moved out of the watched part, its watches are given up.
	os.Rename(filepath.Join(b.home, "public_html/shell"), filepath.Join(b.home, "tmp/shell"))
	waitFor(t, "a directory moved out", func() bool {
		b.put("public_html/tick.txt")
		b.treeWatcher.mu.Lock()
		defer b.treeWatcher.mu.Unlock()
		return !slices.ContainsFunc(slices.Collect(func(yield func(string) bool) {
			for _, n := range b.nodes {
				if !yield(n.name) {
					return
				}
			}
		}), func(name string) bool { return name == "shell" || name == "deep" })
	})
	before := len(b.watched(t))
	os.RemoveAll(filepath.Join(b.home, "public_html/new2"))
	waitFor(t, "deleted directories", func() bool { return len(b.watched(t)) == before-3 })

	// What the agent writes itself and what is not of interest raises nothing.
	b.put(".towerhound/var/x.php")
	b.put("tmp/x.php")
	b.put("mail/new/x.php")
	b.put("public_html/wp-content/cache/page.html")
	waitFor(t, "code in a cache directory", b.seen.has(b.put("public_html/wp-content/cache/x.php")))
	b.seen.mu.Lock()
	defer b.seen.mu.Unlock()
	for _, f := range b.seen.files {
		f = strings.TrimPrefix(f, b.home)
		if strings.Contains(f, "/.towerhound/") || strings.Contains(f, "/tmp/") || strings.Contains(f, "/mail/") || strings.HasSuffix(f, "page.html") {
			t.Errorf("%s was reported", f)
		}
	}
	if len(b.seen.gone) != 0 {
		t.Errorf("lost: %q", b.seen.gone)
	}
}

func TestTreeWatcherLimit(t *testing.T) {
	b := newTreeBench(t, 4, "a/1", "a/2", "b/1", "b/2")
	not := b.start(t)
	// The upper directories come first.
	if got := b.watched(t); len(got) != 4 || !slices.Contains(got, "a") || !slices.Contains(got, "b") {
		t.Fatalf("%q", got)
	}
	if f := b.folders(); f.Watched != 4 || f.Limit != 4 || f.LeftOut != 3 || len(not) != 3 || not[0].Reason != "too many directories" {
		t.Fatalf("%+v %+v", f, not)
	}
	// A directory that appears later counts as well.
	b.mkdir("c")
	waitFor(t, "another one", func() bool { return b.folders().LeftOut == 4 })
	// Moving a watched one needs no further watch.
	os.Rename(filepath.Join(b.home, "a"), filepath.Join(b.home, "z"))
	waitFor(t, "a renamed directory", func() bool { return slices.Contains(b.watched(t), "z") })

	// The limit was raised: the next try watches all of them, and the files in there have raised no events.
	missed := b.put("c/x.php")
	b.treeWatcher.mu.Lock()
	b.limit = 100
	b.now = func() time.Time { return time.Now().Add(retryLimited) }
	b.treeWatcher.mu.Unlock()
	if not, err := b.refresh(b.lay, nil); err != nil || len(not) != 0 {
		t.Fatal(not, err)
	}
	if f := b.folders(); f.LeftOut != 0 || f.Watched != 8 || !b.seen.has(missed)() {
		t.Fatalf("%+v %q", f, b.watched(t))
	}
}

func TestTreeWatcherAfterLostEvents(t *testing.T) {
	b := newTreeBench(t, 0, "public_html/old", "public_html/gone")
	if _, err := b.refresh(b.lay, nil); err != nil {
		t.Fatal(err)
	}
	// What happens now is lost, and the kernel says so.
	b.mkdir("public_html/new")
	file := b.put("public_html/new/x.php")
	os.Rename(filepath.Join(b.home, "public_html/old"), filepath.Join(b.home, "public_html/renamed"))
	os.RemoveAll(filepath.Join(b.home, "public_html/gone"))
	buf := make([]byte, 64<<10)
	b.group.Read(buf)
	if err := b.event(-1, syscall.IN_Q_OVERFLOW, ""); err != nil {
		t.Fatal(err)
	}
	if len(b.seen.gone) != 1 {
		t.Fatal("no catch-up scan was asked for")
	}
	if _, err := b.refresh(b.lay, nil); err != nil {
		t.Fatal(err)
	}
	if got := b.watched(t); !slices.Equal(got, []string{"", "public_html", "public_html/new", "public_html/renamed"}) || !b.seen.has(file)() {
		t.Fatalf("%q %q", got, b.seen.files)
	}
	b.refresh(b.lay, nil)
	b.refresh(b.lay, nil)
	if n := len(b.nodes); n != 4 {
		t.Fatalf("%d nodes are left", n)
	}
}

func TestTreeWatcherUnreadableAndGone(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root reads everything")
	}
	b := newTreeBench(t, 0, "public_html/closed")
	os.Chmod(filepath.Join(b.home, "public_html/closed"), 0)
	defer os.Chmod(filepath.Join(b.home, "public_html/closed"), 0o755)
	not := b.start(t)
	if len(not) != 1 || not[0].Path != filepath.Join(b.home, "public_html/closed") || b.folders().LeftOut != 0 {
		t.Fatalf("%+v", not)
	}
	os.Chmod(filepath.Join(b.home, "public_html/closed"), 0o755)
	os.Rename(b.home, b.home+".old")
	defer os.Rename(b.home+".old", b.home)
	if _, err := b.refresh(b.lay, nil); err == nil {
		t.Fatal("the home directory is not there")
	}
}

func TestTreeWatcherRootRemoved(t *testing.T) {
	b := newTreeBench(t, 0, "public_html")
	b.start(t)
	os.RemoveAll(b.home)
	select {
	case err := <-b.done:
		if !errors.Is(err, errRootGone) {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("still watching")
	}
}

func TestTreeWatcherNetworkFileSystems(t *testing.T) {
	b := newTreeBench(t, 0, "public_html", "share/x")
	share := filepath.Join(b.home, "share")
	not, err := b.refresh(b.lay, []mount{{"/", "xfs"}, {share, "nfs4"}})
	if err != nil || len(not) != 1 || not[0].Path != share || len(b.watched(t)) != 2 {
		t.Fatal(not, err, b.watched(t))
	}
	if _, err := b.refresh(b.lay, []mount{{"/", "xfs"}, {filepath.Dir(b.home), "nfs4"}}); !errors.Is(err, errNoLocalFS) {
		t.Fatal(err)
	}
}

// userService runs the service without root on a home directory, with the fake engine.
func userService(t *testing.T, prepare func(home string, o *Options)) *serviceBench {
	t.Helper()
	b := &serviceBench{f: &fakeLauncher{}, done: make(chan error, 1)}
	b.home, _ = filepath.EvalSymlinks(t.TempDir())
	os.MkdirAll(filepath.Join(b.home, "bob", "public_html"), 0o755)
	o := Options{
		Home: filepath.Join(b.home, "bob"), Own: []string{filepath.Join(b.home, "bob", ".towerhound")}, Dir: filepath.Join(b.home, "bob", ".towerhound", "var", "realtime"),
		Engine: scanner.Engine{Dir: t.TempDir()}, Log: quiet(), launch: b.f, recorded: b.f.recorded, window: 50 * time.Millisecond, allowAny: true,
	}
	if prepare != nil {
		prepare(o.Home, &o)
	}
	var err error
	if b.Service, err = New(o); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	b.stop = cancel
	go func() { b.done <- b.Run(ctx, nil) }()
	t.Cleanup(func() { cancel(); b.wg.Wait() })
	return b
}

func TestServiceWithoutRoot(t *testing.T) {
	var old string
	b := userService(t, func(home string, _ *Options) {
		old = filepath.Join(home, "public_html", "old.php")
		os.WriteFile(old, []byte("bad, written while the agent was not running"), 0o644)
	})
	waitFor(t, "on", func() bool {
		st := b.Status()
		return st.State == StateOn && st.Folders != nil && st.Folders.Watched == 2
	})
	waitFor(t, "catch-up scan at the start", b.hasFound(old))
	waitFor(t, "a file with a hit", b.hasFound(b.put("public_html/bad.php")))
	waitFor(t, "a file in a new directory", b.hasFound(b.put("public_html/a/b/bad.php")))

	// Moved in from a place that is not watched, with its files.
	b.put("tmp/kit/deep/bad.php")
	os.Rename(filepath.Join(b.home, "bob", "tmp", "kit"), filepath.Join(b.home, "bob", "public_html", "kit"))
	waitFor(t, "a file in a directory moved in", b.hasFound(filepath.Join(b.home, "bob", "public_html", "kit", "deep", "bad.php")))
	checked, _, _, _ := b.f.snapshot()
	if len(checked) > 6 { // each of the four, some of them twice; never the agent's own copies again
		t.Errorf("%d files were checked", len(checked))
	}
	b.stop()
	if err := <-b.done; err != nil {
		t.Fatal(err)
	}
}

func TestServiceOverTheLimitIsNotOn(t *testing.T) {
	b := userService(t, func(home string, o *Options) {
		os.MkdirAll(filepath.Join(home, "public_html", "a", "b"), 0o755)
		o.watches = 3
	})
	waitFor(t, "limit", func() bool {
		st := b.Status()
		return st.State == StateError && st.Reason == ReasonWatchLimit && st.Folders.LeftOut == 1 && len(st.Unwatched) == 1
	})
	// The rest is watched all the same.
	waitFor(t, "a file with a hit", b.hasFound(b.put("public_html/a/bad.php")))
}

func TestUserLayout(t *testing.T) {
	home, _ := filepath.EvalSymlinks(t.TempDir())
	l := userLayout(home, []string{filepath.Join(home, ".towerhound")}, nil)
	for dir, want := range map[string]interest{
		"": watchAll, "public_html": watchAll, "example.com/mail": watchAll, "public_html/tmp": watchCode,
		"mail/x": watchNothing, "tmp": watchNothing, ".trash": watchNothing, ".towerhound/var/realtime": watchNothing, ".towerhound-x": watchAll,
	} {
		if pl := l.dir(filepath.Join(home, dir)); pl.interest != want {
			t.Errorf("%s: %d", dir, pl.interest)
		}
	}
	if pl := l.dir(filepath.Dir(home)); pl.interest != watchNothing {
		t.Error("above the home directory")
	}
	if got := l.accountsIn(""); !slices.Equal(got, []string{home}) {
		t.Errorf("%q", got)
	}
}

// An administrator can name a directory in policy.toml that holds the agent's own files.
func TestLayoutLeavesOutTheAgent(t *testing.T) {
	srv, _ := filepath.EvalSymlinks(t.TempDir())
	own := filepath.Join(srv, "towerhound")
	os.MkdirAll(own, 0o755)
	os.Symlink(own, filepath.Join(srv, "link"))
	l := readLayout([]string{filepath.Join(srv, "link"), "/no/such/directory"}, []string{srv})
	for dir, want := range map[string]interest{"site": watchAll, "towerhound/realtime/quick/files": watchNothing, "towerhound-x": watchAll} {
		if pl := l.dir(filepath.Join(srv, dir)); pl.interest != want {
			t.Errorf("%s: %d", dir, pl.interest)
		}
	}
}

func TestClassifyWithoutRoot(t *testing.T) {
	if state, reason := Classify(fmt.Errorf("x: %w", errWatchLimit)); state != StateError || reason != ReasonWatchLimit {
		t.Error(state, reason)
	}
	if support, reason := UserSupport(t.TempDir()); support != ModeFull || reason != "" {
		t.Error(support, reason)
	}
}

// exchange lets two names trade places in one step.
func exchange(t *testing.T, a, b string) {
	t.Helper()
	number := map[string]uintptr{"amd64": 316, "arm64": 276}[runtime.GOARCH] // renameat2
	if number == 0 {
		t.Skip("the number of the system call is not known here")
	}
	pa, _ := syscall.BytePtrFromString(a)
	pb, _ := syscall.BytePtrFromString(b)
	const here, both = -100, 2 // AT_FDCWD, RENAME_EXCHANGE
	at := here
	_, _, errno := syscall.Syscall6(number, uintptr(at), uintptr(unsafe.Pointer(pa)), uintptr(at), uintptr(unsafe.Pointer(pb)), both, 0)
	switch errno {
	case 0:
	case syscall.EINVAL, syscall.ENOSYS:
		t.Skip("not supported here")
	default:
		t.Fatal(errno)
	}
}

// onDisk returns the directories below home that are to be watched.
func (b *treeBench) onDisk() []string {
	out := []string{""}
	filepath.WalkDir(filepath.Join(b.home, "public_html"), func(p string, e os.DirEntry, err error) error {
		if err == nil && e.IsDir() {
			out = append(out, strings.TrimPrefix(p, b.home+"/"))
		}
		return nil
	})
	slices.Sort(out)
	return out
}

func TestTreeWatcherDirectoriesTradePlaces(t *testing.T) {
	b := newTreeBench(t, 0, "public_html/a/in-a", "public_html/b/in-b/deep", "tmp/new/in-new")
	b.start(t)
	at := func(name string) string { return filepath.Join(b.home, name) }
	follows := func(what string) {
		t.Helper()
		waitFor(t, what, func() bool { return slices.Equal(b.watched(t), b.onDisk()) })
		time.Sleep(3 * readPause)
		if got, want := b.watched(t), b.onDisk(); !slices.Equal(got, want) {
			t.Fatalf("%s: %q is watched, not %q", what, got, want)
		}
	}
	exchange(t, at("public_html/a"), at("public_html/b"))
	follows("in one directory")
	for _, name := range []string{"public_html/a/1.php", "public_html/a/in-b/deep/2.php", "public_html/b/3.php", "public_html/b/in-a/4.php"} {
		waitFor(t, name, b.seen.has(b.put(name)))
	}
	exchange(t, at("public_html/a/in-b"), at("public_html/b"))
	follows("on different levels")
	exchange(t, at("public_html/a"), at("tmp/new"))
	follows("with one that is not watched")
	waitFor(t, "file below it", b.seen.has(b.put("public_html/a/in-new/5.php")))
	os.WriteFile(at("public_html/file"), nil, 0o644)
	exchange(t, at("public_html/a"), at("public_html/file"))
	follows("with a file")
	waitFor(t, "file below that", b.seen.has(b.put("public_html/file/in-new/6.php")))
}

// Whatever is moved where, in the end exactly the directories on the disk are watched, under their names.
func TestTreeWatcherFollowsAnyMove(t *testing.T) {
	seed := uint64(time.Now().UnixNano())
	r := rand.New(rand.NewPCG(seed, 0))
	b := newTreeBench(t, 0, "public_html/a/b/c", "public_html/d/e", "public_html/f", "tmp/g/h")
	b.start(t)
	exchange(t, filepath.Join(b.home, "public_html/a"), filepath.Join(b.home, "public_html/d")) // skips where it cannot
	for round := range 40 {
		for range 1 + r.IntN(12) {
			dirs := append(b.onDisk()[2:], "tmp/g", "tmp/g/h")
			if len(dirs) < 4 {
				b.mkdir(fmt.Sprintf("public_html/more%d/x/y", r.Int()))
				continue
			}
			from, to := dirs[r.IntN(len(dirs))], dirs[r.IntN(len(dirs))]
			_, inside := under(from, to)
			_, around := under(to, from)
			if inside || around || from == to {
				continue
			}
			a, z := filepath.Join(b.home, from), filepath.Join(b.home, to)
			switch _, err := os.Stat(a); {
			case err != nil:
				b.mkdir(from)
			case r.IntN(3) == 0:
				os.Rename(a, filepath.Join(z, fmt.Sprintf("n%d", r.IntN(4))))
			default:
				if _, err := os.Stat(z); err == nil {
					exchange(t, a, z)
				}
			}
		}
		// Give up after a while, but say what is wrong.
		for end := time.Now().Add(5 * time.Second); !slices.Equal(b.watched(t), b.onDisk()); time.Sleep(5 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("seed %d, round %d: %q is watched, not %q", seed, round, b.watched(t), b.onDisk())
			}
		}
	}
}

// A directory that is moved while another one is read can end up in the wrong place of the tree.
func TestTreeWatcherGivesUpWhatIsNotThere(t *testing.T) {
	b := newTreeBench(t, 0, "public_html/a/b", "tmp/away")
	if _, err := b.refresh(b.lay, nil); err != nil {
		t.Fatal(err)
	}
	b.treeWatcher.mu.Lock()
	wd, err := b.watch(filepath.Join(b.home, "tmp/away"))
	if err != nil {
		t.Fatal(err)
	}
	a := b.roots[0].below["public_html"].below["a"]
	b.nodes[wd] = &dirNode{wd: wd, name: "away", parent: a}
	a.below["away"] = b.nodes[wd]
	b.treeWatcher.mu.Unlock()
	if got := b.watched(t); slices.Equal(got, b.onDisk()) {
		t.Fatalf("%q", got)
	}
	if err := b.adopt(a.parent, "a", true, &gaps{}); err != nil {
		t.Fatal(err)
	}
	if got, want := b.watched(t), b.onDisk(); !slices.Equal(got, want) {
		t.Fatalf("%q is watched, not %q", got, want)
	}
	b.treeWatcher.mu.Lock()
	defer b.treeWatcher.mu.Unlock()
	b.dropLoose()
	b.dropLoose()
	if b.nodes[wd] != nil {
		t.Fatal("the watch is still there")
	}
}

func TestTreeWatcherSeesNewLinks(t *testing.T) {
	b := newTreeBench(t, 0, "public_html", "tmp")
	b.start(t)
	p := filepath.Join(b.home, "public_html", "linked.php")
	if err := os.Link(b.put("tmp/upload"), p); err != nil {
		t.Skip(err)
	}
	waitFor(t, "a link to an existing file", b.seen.has(p))
}

func TestTreeWatcherDirectoryCanBeReadAgain(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root reads everything")
	}
	b := newTreeBench(t, 0, "public_html/closed/below")
	file, closed := b.put("public_html/closed/below/a.php"), filepath.Join(b.home, "public_html/closed")
	os.Chmod(closed, 0)
	defer os.Chmod(closed, 0o755)
	now := time.Now()
	b.now = func() time.Time { return now }
	b.start(t)
	again := func(after time.Duration) int {
		b.treeWatcher.mu.Lock()
		now = now.Add(after)
		b.treeWatcher.mu.Unlock()
		not, err := b.refresh(b.lay, nil)
		if err != nil {
			t.Fatal(err)
		}
		return len(not)
	}
	if n := again(retryReadable); n != 1 {
		t.Fatalf("%d directories are not watched", n)
	}
	os.Chmod(closed, 0o755)
	if n := again(retryReadable); n != 0 {
		t.Fatalf("%d directories are not watched", n)
	}
	waitFor(t, "a file from before", b.seen.has(file))
	waitFor(t, "a new file", b.seen.has(b.put("public_html/closed/below/b.php")))
}
