package realtime

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/scanner"
)

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if cond() {
			return
		}
	}
	t.Fatalf("timed out: %s", what)
}

func testLayout() layout {
	l := layout{bases: []base{{"/home", baseHomes}, {"/var/www", baseWeb}, {"/var/www/vhosts", baseVhosts}, {"/srv/sites", baseExtra}}}
	l.sort()
	return l
}

func TestLayout(t *testing.T) {
	l := testLayout()
	for _, c := range []struct {
		dir, account string
		want         interest
	}{
		{"/home/bob/public_html", "/home/bob", watchAll},
		{"/home/bob", "/home/bob", watchAll},
		{"/home/bob/mail/new", "/home/bob", watchNothing},
		{"/home/bob/Maildir/new", "/home/bob", watchNothing},
		{"/home/bob/public_html/mail", "/home/bob", watchAll}, // a folder of the site
		{"/home/bob/tmp", "/home/bob", watchNothing},
		{"/home/bob/public_html/wp-content/cache/x", "/home/bob", watchCode},
		{"/home/bob/public_html/app/et-cache", "/home/bob", watchCode},
		{"/home/virtfs/bob/home/bob/public_html", "", watchNothing},
		{"/home", "/home", watchNothing},
		{"/homes/bob", "", watchNothing},
		{"/var/www", "/var/www", watchAll},
		{"/var/www/html/tmp", "/var/www/html", watchCode}, // Joomla keeps it inside the site
		{"/var/www/vhosts/example.com/httpdocs", "/var/www/vhosts/example.com", watchAll},
		{"/var/www/vhosts/example.com/logs", "/var/www/vhosts/example.com", watchNothing},
		{"/var/www/vhosts/system/example.com/logs", "", watchNothing},
		{"/srv/sites/a/b", "/srv/sites", watchAll},
		{"/etc", "", watchNothing},
	} {
		if got := l.dir(c.dir); got.interest != c.want || got.account != c.account {
			t.Errorf("%s: %+v, want %s %d", c.dir, got, c.account, c.want)
		}
	}
	if !watchCode.wants("a.PHP") || !watchCode.wants("x.php.jpg") || watchCode.wants("a.html") || !watchAll.wants("a.html") || watchNothing.wants("a.php") {
		t.Error("wants")
	}
	if got := l.scanRoots(); !slices.Equal(got, []string{"/home/", "/srv/sites/", "/var/www/"}) {
		t.Errorf("scan roots %v", got)
	}
	for p, want := range map[string]bool{"/tmp/phpAbC": true, "/home/bob/tmp/php1": true, "/home/bob/public_html/a.txt": true, "/home/bob/mail/cur/1": false, "/var/log/syslog": false} {
		if l.mayMoveIn(p) != want {
			t.Errorf("mayMoveIn(%s) != %v", p, want)
		}
	}
	if !l.parent("/home") || !l.parent("/var") || l.parent("/home/bob") || l.parent("/ho") {
		t.Error("parent")
	}
}

func TestListable(t *testing.T) {
	for p, want := range map[string]bool{
		"/a/b.php": true, "/a/\u00fc \"'$(x)\\.php": true, "/a/\xff.php": false, "/a/b\nc.php": false, "/a/b\rc": false, "/a/b\tc": false, "a/b": false,
		"/" + strings.Repeat("a", 4096): false,
	} {
		if listable(p) != want {
			t.Errorf("%q: %v", p, !want)
		}
	}
}

func TestMounts(t *testing.T) {
	all := parseMounts(`22 1 253:0 / / rw,relatime shared:1 - xfs /dev/vda1 rw
30 22 0:26 / /proc rw - proc proc rw
40 22 253:16 / /home rw - ext4 /dev/vdb rw
41 40 253:0 /usr /home/virtfs/bob/usr ro - xfs /dev/vda1 rw
42 40 0:50 / /home/bob/nfs\040share rw - nfs4 nas:/x rw
43 22 253:32 / /srv rw - ext4 /dev/vdc rw
44 43 253:48 / /srv rw - xfs /dev/vdd rw
45 22 253:64 / /var/www2 rw - xfs /dev/vde rw
`)
	got := testLayout().watchedMounts(all)
	want := []mount{{"/", "xfs"}, {"/srv", "xfs"}, {"/home/bob/nfs share", "nfs4"}, {"/home", "ext4"}}
	slices.SortFunc(got, func(a, b mount) int { return strings.Compare(a.Dir, b.Dir) })
	slices.SortFunc(want, func(a, b mount) int { return strings.Compare(a.Dir, b.Dir) })
	if !slices.Equal(got, want) {
		t.Fatalf("%+v", got)
	}
}

// rawEvent encodes an event like the kernel does.
func rawEvent(mask uint64, fs fsID, handle, name string, fd int) []byte {
	var info []byte
	if name != "" {
		info = append(info, fs[:]...)
		info = binary.NativeEndian.AppendUint32(info, uint32(len(handle)-4))
		info = append(info, handle...)
		info = append(info, name...)
		info = append(info, 0)
		for len(info)%4 != 0 {
			info = append(info, 0)
		}
		head := []byte{fanInfoDFIDName, 0}
		info = append(binary.NativeEndian.AppendUint16(head, uint16(len(info)+4)), info...)
	}
	b := binary.NativeEndian.AppendUint32(nil, uint32(fanMetadataLen+len(info)))
	b = append(b, fanMetadataVersion, 0)
	b = binary.NativeEndian.AppendUint16(b, fanMetadataLen)
	b = binary.NativeEndian.AppendUint64(b, mask)
	b = binary.NativeEndian.AppendUint32(b, uint32(int32(fd)))
	b = binary.NativeEndian.AppendUint32(b, 1)
	return append(b, info...)
}

func TestParseEvents(t *testing.T) {
	fs := fsID{1, 2, 3, 4, 5, 6, 7, 8}
	raw := append(rawEvent(fanCloseWrite, fs, "\x01\x00\x00\x00handle", "a b.php", -1), rawEvent(fanOverflow, fsID{}, "", "", -1)...)
	raw = append(raw, rawEvent(fanCloseWrite, fsID{}, "", "", 7)...)
	var got []event
	if err := parseEvents(raw, func(e event) { got = append(got, e) }); err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || got[0].Name != "a b.php" || got[0].Handle != "\x01\x00\x00\x00handle" || got[0].FS != fs || got[1].Mask != fanOverflow || got[2].FD != 7 {
		t.Fatalf("%+v", got)
	}
	// Cut off or damaged data is an error, never a panic.
	for i := range raw {
		_ = parseEvents(raw[:i], func(event) {})
		bad := bytes.Clone(raw)
		bad[i] ^= 0xff
		_ = parseEvents(bad, func(event) {})
	}
}

func TestQueue(t *testing.T) {
	var q queue
	for i := range 10 {
		q.add("big", fmt.Sprintf("/b/%d", i))
	}
	q.add("big", "/b/0")
	q.add("small", "/s/0")
	if q.files != 11 {
		t.Fatalf("%d files", q.files)
	}
	first := q.take(6, 4, nil)
	if len(first) != 5 { // four of the big account, then the small one's only file
		t.Fatalf("%v", first)
	}
	// One long path takes up more than a few short ones.
	q.add("long", "/l/"+strings.Repeat("x", 1000))
	if a, n := q.largest(); a != "long" || n != q.size("long") || n < 1000 {
		t.Fatal(a, n)
	}
	if got := q.take(9, 9, func(a string) bool { return a == "big" }); len(got) != 1 || got[0].account != "long" || !q.has("big") {
		t.Fatalf("%v", got)
	}
	if n := q.drop("big"); n != 6 {
		t.Fatal(n)
	}
	if q.files != 0 || q.bytes != 0 || len(q.order) != 0 || len(q.take(5, 5, nil)) != 0 {
		t.Fatalf("%+v", q)
	}
}

func TestFileFilter(t *testing.T) {
	dir, _ := filepath.EvalSymlinks(t.TempDir())
	write := func(name string, size int, mode os.FileMode) string {
		p := filepath.Join(dir, name)
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, make([]byte, size), 0o644); err != nil {
			t.Fatal(err)
		}
		os.Chmod(p, mode)
		return p
	}
	os.Symlink("/etc/passwd", filepath.Join(dir, "link.php"))
	write("real/a.php", 100, 0o644)
	os.Symlink("real", filepath.Join(dir, "linked"))
	os.WriteFile(filepath.Join(dir, "ignore_file_ext"), []byte("# endings\n.bak\n"), 0o644)
	// The path of something on this server covers nothing but that; other patterns match anywhere.
	os.WriteFile(filepath.Join(dir, "ignore_paths"), []byte("\n/skipped/.*\\.php$\n[\n/usr/local/tool\n/usr/bin\n^/usr/local/gone(/|$)\n"+dir+"/own\n"), 0o644)
	f := readFileFilter(dir)
	for p, want := range map[string]bool{
		write("a.php", 100, 0o644):                true,
		write("small", 24, 0o644):                 false,
		write("large", 2047<<10+1, 0o644):         false,
		write("just", 2047<<10, 0o644):            true,
		write("none", 100, 0):                     true, // its mode can change without an event
		write("line\nbreak", 100, 0o644):          true,
		write("skipped/a.php", 100, 0o644):        false,
		write("skipped/a.js", 100, 0o644):         true,
		write("own/a.php", 100, 0o644):            false,
		write("usr/local/tool/a.php", 100, 0o644): true,
		write("usr/bin/a.php", 100, 0o644):        true,
		write("usr/local/gone/a.php", 100, 0o644): true, // the engine is somewhere else (user mode)
		write("x.BAK", 100, 0o644):                false,
		filepath.Join(dir, "link.php"):            false,
		filepath.Join(dir, "linked", "a.php"):     false,
		filepath.Join(dir, "real", "a.php"):       true,
		filepath.Join(dir, "real", "gone.php"):    false,
		filepath.Join(dir, "real"):                false,
		"/etc/passwd":                             true, // of any owner
	} {
		if os.Getuid() == 0 && want {
			continue
		}
		if f.keep(p, dirCheck{}) != want {
			t.Errorf("%s: want %v", p, want)
		}
	}
}

// fakeLauncher plays the scanner engine. The test files contain their own path; a check gets copies and knows them by
// that. Files with "bad" in their content are hits, "poison" makes a check fail and "stuck" a report.
type fakeLauncher struct {
	mu     sync.Mutex
	checks [][]string
	found  [][]string
	broken bool
	full   bool // no disk space: the engine stops after it has found something
	block  chan struct{}
	site   string                     // no check may see a path in it
	lists  map[string]map[string]bool // files with hits by list: what the scans on record found
}

func (f *fakeLauncher) recorded(_ context.Context, list string) (map[string]bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.lists[list], nil
}

func (f *fakeLauncher) run(ctx context.Context, j job) ([]byte, error) {
	b, err := os.ReadFile(j.args[len(j.args)-1])
	if err != nil {
		return nil, err
	}
	list := strings.Split(strings.TrimSpace(string(b)), "\n")
	f.mu.Lock()
	block := f.block
	f.mu.Unlock()
	if block != nil && j.weight < 50 {
		select {
		case <-block:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if j.kind == "report" {
		if strings.Contains(string(b), "stuck") {
			return nil, errors.New("timeout")
		}
		f.found = append(f.found, list)
		files := map[string]bool{}
		for _, p := range list {
			if c, _ := os.ReadFile(p); strings.Contains(string(c), "bad") {
				files[p] = true
			}
		}
		if f.lists == nil {
			f.lists = map[string]map[string]bool{}
		}
		f.lists[j.args[len(j.args)-1]] = files
		return nil, nil
	}
	if !j.silent || j.args[0] != "--hook-scan" || j.memory == "" {
		return nil, errors.New("a check must be silent and limited")
	}
	var contents, hits []string
	for _, p := range list {
		if f.site != "" && strings.HasPrefix(p, f.site) {
			panic("a check got a path of a site")
		}
		c, err := os.ReadFile(p)
		if err != nil {
			panic(err)
		}
		contents = append(contents, string(c))
		if strings.Contains(string(c), "bad") {
			hits = append(hits, "sig\t"+p+"\tx\t1")
		}
	}
	f.checks = append(f.checks, contents)
	if f.broken || strings.Contains(strings.Join(contents, "\n"), "poison") {
		return nil, errors.New("engine failed")
	}
	if len(hits) == 0 && f.full {
		return []byte("1 scanner: OK\n"), errors.New("exit status 3")
	}
	if len(hits) == 0 {
		return []byte("1 scanner: OK\n"), nil
	}
	os.MkdirAll(filepath.Join(j.work, "sess"), 0o700)
	os.WriteFile(filepath.Join(j.work, "sess", "hook.hits.log"), []byte(strings.Join(hits, "\n")+"\n"), 0o600)
	if f.full {
		return []byte("2 scanner: ERROR no_space\n"), errors.New("exit status 3")
	}
	return []byte("0 scanner: sig " + list[0] + "\n"), nil
}

func (f *fakeLauncher) snapshot() (checked, found []string, rounds, reports int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Concat(f.checks...), slices.Concat(f.found...), len(f.checks), len(f.found)
}

type pipeBench struct {
	*pipeline
	f    *fakeLauncher
	site string
	lost []string // accounts
	mu   sync.Mutex
}

func newPipeBench(t *testing.T) *pipeBench {
	t.Helper()
	dir, _ := filepath.EvalSymlinks(t.TempDir())
	b := &pipeBench{f: &fakeLauncher{}, site: filepath.Join(dir, "site")}
	os.MkdirAll(filepath.Join(dir, "work"), 0o700)
	os.MkdirAll(b.site, 0o755)
	b.pipeline = newPipeline(filepath.Join(dir, "work"), b.f, quiet())
	b.window = 20 * time.Millisecond
	b.filter = func() fileFilter { return fileFilter{any: true} }
	b.pipeline.lost = func(_, a string) { b.mu.Lock(); defer b.mu.Unlock(); b.lost = append(b.lost, a) }
	b.f.site = b.site
	b.pipeline.recorded = b.f.recorded
	return b
}

func (b *pipeBench) start(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { b.run(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
}

func (b *pipeBench) write(account, name string) string {
	p := filepath.Join(b.site, account, name)
	os.MkdirAll(filepath.Dir(p), 0o755)
	os.WriteFile(p, []byte(p), 0o644)
	b.add(account, p)
	return p
}

func TestOnlyHitsAreReported(t *testing.T) {
	b := newPipeBench(t)
	b.start(t)
	b.write("a", "one.php")
	bad := b.write("b", "bad.php")
	b.write("b", "two.php")
	waitFor(t, "report", func() bool { _, _, _, n := b.f.snapshot(); return n == 1 })
	checked, found, rounds, _ := b.f.snapshot()
	if len(checked) != 3 || rounds != 1 || !slices.Equal(found, []string{bad}) {
		t.Fatalf("checked %v in %d rounds, reported %v", checked, rounds, found)
	}
	waitFor(t, "no lists left", func() bool { l, _ := filepath.Glob(filepath.Join(b.dir, "*.list")); return len(l) == 0 })
	if st := b.snapshot(); st.Checked != 3 || st.Hits != 1 || st.Waiting != 0 {
		t.Fatalf("%+v", st)
	}
}

func TestDeletedAndReplacedFilesAreSkipped(t *testing.T) {
	b := newPipeBench(t)
	b.window = time.Hour
	gone, link, pipe := b.write("a", "gone.php"), b.write("a", "link.php"), b.write("a", "pipe.php")
	b.write("a", "moved/x.php")
	late, latePipe := b.write("a", "late.php"), b.write("a", "late-pipe.php")
	kept := b.write("a", "kept.php")
	os.Remove(gone)
	os.Remove(link)
	os.Symlink("/etc/passwd", link)
	os.Remove(pipe)
	syscall.Mkfifo(pipe, 0o644)
	b.closeWindow()
	// These change after the window.
	os.Remove(late)
	os.Symlink("/etc/passwd", late)
	os.Remove(latePipe)
	syscall.Mkfifo(latePipe, 0o644)
	os.Rename(filepath.Join(b.site, "a", "moved"), filepath.Join(b.site, "a", "old"))
	os.Symlink("old", filepath.Join(b.site, "a", "moved"))
	b.start(t)
	waitFor(t, "round", func() bool { _, _, n, _ := b.f.snapshot(); return n == 1 })
	if checked, _, _, _ := b.f.snapshot(); !slices.Equal(checked, []string{kept}) {
		t.Fatalf("checked %q", checked)
	}
	waitFor(t, "no copies left", func() bool { l, _ := filepath.Glob(filepath.Join(b.dir, "*", "files")); return len(l) == 0 })
}

func TestFilesThatCannotBeReadAreTriedAgain(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root reads everything")
	}
	b := newPipeBench(t)
	waiting := func() int { b.pipeline.mu.Lock(); defer b.pipeline.mu.Unlock(); return len(b.denied) }
	file, below, gone := b.write("a", "bad.php"), b.write("b", "closed/bad.php"), b.write("a", "gone.php")
	os.Chmod(file, 0)
	os.Chmod(gone, 0)
	os.Chmod(filepath.Dir(below), 0)
	defer os.Chmod(filepath.Dir(below), 0o755)
	b.start(t)
	waitFor(t, "three files put aside", func() bool { return waiting() == 3 })
	b.retryDenied()
	if waiting() != 3 {
		t.Fatal("they still cannot be read")
	}
	os.Remove(gone)
	os.Chmod(file, 0o644)
	os.Chmod(filepath.Dir(below), 0o755)
	b.retryDenied()
	waitFor(t, "both files", func() bool {
		_, found, _, _ := b.f.snapshot()
		return slices.Contains(found, file) && slices.Contains(found, below)
	})
	if checked, _, _, _ := b.f.snapshot(); waiting() != 0 || slices.Contains(checked, gone) {
		t.Fatalf("%d are waiting, checked %q", waiting(), checked)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.lost) != 0 {
		t.Fatalf("lost %q", b.lost)
	}
}

// Files of root: one that everybody may read is checked, one that only root may read waits without a round, a report or a
// catch-up scan.
func TestFilesOfRootWithoutRoot(t *testing.T) {
	var st syscall.Stat_t
	if os.Getuid() == 0 || syscall.Lstat("/etc/shadow", &st) != nil || st.Uid != 0 {
		t.Skip("needs files of root and another user")
	}
	b := newPipeBench(t)
	b.filter = func() fileFilter { return fileFilter{} }
	b.start(t)
	b.add("a", "/etc/shadow")
	b.add("a", "/etc/passwd")
	waitFor(t, "round", func() bool { return b.snapshot().Checked == 1 })
	for range 5 {
		b.retryDenied()
		time.Sleep(2 * b.window)
	}
	b.pipeline.mu.Lock()
	waiting := len(b.denied)
	b.pipeline.mu.Unlock()
	b.mu.Lock()
	defer b.mu.Unlock()
	if s := b.snapshot(); waiting != 1 || s.Rounds != 1 || s.Failed != 0 || s.Waiting != 0 || b.isFailing() || len(b.lost) != 0 {
		t.Fatalf("%d are waiting, %+v, lost %q", waiting, s, b.lost)
	}
}

func TestTooManyFilesThatCannotBeRead(t *testing.T) {
	b := newPipeBench(t)
	for i := range maxDenied + 1 {
		b.deny(item{account: "a", path: fmt.Sprint("/", i)})
	}
	b.deny(item{account: "a", path: "/0"}) // is known
	if len(b.denied) != maxDenied || !slices.Equal(b.lost, []string{"a"}) {
		t.Fatalf("%d are waiting, lost %q", len(b.denied), b.lost)
	}
}

func TestFilesWithNamesTheEngineCannotRecord(t *testing.T) {
	b := newPipeBench(t)
	b.start(t)
	p := b.write("a", "bad\nname.php")
	waitFor(t, "hit", func() bool { return b.snapshot().Hits == 1 })
	if got := b.unrecorded(); !slices.Equal(got, []string{p}) {
		t.Fatalf("%q", got)
	}
	os.Rename(p, filepath.Join(filepath.Dir(p), "bad.php"))
	if got := b.unrecorded(); len(got) != 0 {
		t.Fatalf("%q is gone", got)
	}
}

// A file that changes between a check and the scan on record must not disappear silently.
func TestFilesTheScanOnRecordMisses(t *testing.T) {
	b := newPipeBench(t)
	var mu sync.Mutex
	hide := true
	bad := filepath.Join(b.site, "a", "bad.php")
	b.pipeline.recorded = func(ctx context.Context, list string) (map[string]bool, error) {
		files, err := b.f.recorded(ctx, list)
		mu.Lock()
		defer mu.Unlock()
		if hide {
			files = maps.Clone(files)
			delete(files, bad)
		}
		return files, err
	}
	// Another file of the list is recorded; that does not cover this one.
	b.write("a", "bad.php")
	other := b.write("a", "bad2.php")
	b.start(t)
	waitFor(t, "missed again and again", func() bool {
		b.pipeline.mu.Lock()
		defer b.pipeline.mu.Unlock()
		m := b.pipeline.missed[bad]
		return m != nil && m.times == missedTries+1
	})
	if got := b.unrecorded(); !slices.Equal(got, []string{bad}) {
		t.Fatalf("%q", got)
	}
	if _, found, _, _ := b.f.snapshot(); !slices.Contains(found, other) {
		t.Fatalf("%q", found)
	}
	time.Sleep(5 * b.window)
	if _, _, _, reports := b.f.snapshot(); reports != missedTries+1 {
		t.Fatalf("%d scans on record without a change", reports)
	}
	mu.Lock()
	hide = false
	mu.Unlock()
	b.add("a", bad)
	waitFor(t, "recorded", func() bool { return len(b.unrecorded()) == 0 })
}

func TestMissedFilesThatWereCleanedUp(t *testing.T) {
	b := newPipeBench(t)
	now := time.Now()
	b.now = func() time.Time { return now }
	p := b.write("a", "bad.php")
	it := []item{{"a", p}}
	miss := func() { b.pipeline.mu.Lock(); defer b.pipeline.mu.Unlock(); b.compare(it, nil) }
	miss()
	b.checked(it, nil, lane{})
	if got := b.unrecorded(); len(got) != 0 {
		t.Fatalf("%q was cleaned up", got)
	}
	os.Remove(p)
	miss()
	if got := b.unrecorded(); len(got) != 0 {
		t.Fatalf("%q was deleted", got)
	}
	// Once is an accident. An account where it goes on is reported for a day, whatever the files look like now.
	miss()
	if got := b.unrecorded(); !slices.Equal(got, []string{p}) {
		t.Fatalf("%q", got)
	}
	now = now.Add(missedFor)
	if got := b.unrecorded(); len(got) != 0 || len(b.missed) != 0 || len(b.misses) != 0 {
		t.Fatalf("%q", got)
	}
	for i := range maxMissed + 10 {
		b.compare([]item{{"a", fmt.Sprint("/x/", i)}}, nil)
	}
	if len(b.missed) != maxMissed {
		t.Fatal(len(b.missed))
	}
}

// One account with very many files must not push out those of another one, neither from the report nor from memory.
func TestMissedFilesAreSharedOutAmongAccounts(t *testing.T) {
	b := newPipeBench(t)
	now := time.Now()
	b.now = func() time.Time { now = now.Add(time.Second); return now }
	hit := func(account, name string) string {
		p := filepath.Join(b.site, account, name)
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, []byte(p), 0o644)
		b.hits([]item{{account, p}})
		return p
	}
	quietFile := hit("quiet", "bad\n.php")
	for i := range maxNameless + 1 {
		hit("loud", fmt.Sprintf("bad\n%d.php", i))
	}
	got := b.unrecorded()
	if len(got) != maxNameless || !slices.Contains(got, quietFile) {
		t.Fatalf("%d files, that of the other account in it: %v", len(got), slices.Contains(got, quietFile))
	}
	for i := range maxMissed + 1 {
		hit("loud", fmt.Sprintf("more\n%d.php", i))
	}
	newest := filepath.Join(b.site, "loud", fmt.Sprintf("more\n%d.php", maxMissed))
	if len(b.missed) != maxMissed || b.missed[quietFile] == nil || b.missed[newest] == nil {
		t.Fatalf("%d files remembered, quiet %v, newest %v", len(b.missed), b.missed[quietFile] != nil, b.missed[newest] != nil)
	}
	if got := b.unrecorded(); len(got) != maxNameless || !slices.Contains(got, quietFile) || !slices.Contains(got, newest) {
		t.Fatalf("%q", got)
	}
}

// With some control panels a customer has one account per domain; many domains are still one share.
func TestMissedFilesAreSharedOutAmongOwners(t *testing.T) {
	b := newPipeBench(t)
	now := time.Now()
	add := func(owner, account, file string) {
		now = now.Add(time.Second)
		b.missed[file] = &missed{account: account, owner: owner, seen: now}
		if len(b.missed) > maxMissed {
			b.forgetOne(b.missed[file])
		}
	}
	add("1001", "/v/one", "/v/one/a")
	add("1002", "/v/two", "/v/two/a")
	add("1002", "/v/two", "/v/two/b")
	for i := range 2 * maxMissed {
		account := fmt.Sprint("/v/many", i%(maxMissed/2))
		add("1003", account, fmt.Sprint(account, "/", i))
	}
	for _, f := range []string{"/v/one/a", "/v/two/a", "/v/two/b"} {
		if b.missed[f] == nil {
			t.Errorf("%s was forgotten", f)
		}
	}
	if len(b.missed) != maxMissed {
		t.Error(len(b.missed))
	}
}

func TestInTurn(t *testing.T) {
	got := inTurn([]string{"a1", "a2", "a3", "b1", "c1", "b2"}, func(f string) string { return f[:1] })
	if want := []string{"a1", "b1", "c1", "a2", "b2", "a3"}; !slices.Equal(got, want) {
		t.Fatalf("%q", got)
	}
	if got := inTurn(nil, nil); len(got) != 0 {
		t.Fatalf("%q", got)
	}
}

func TestRecordedFiles(t *testing.T) {
	r := runner{
		"--json-report list":          `{"schema_version":"1.2","type":"report_list","active":[],"stopped":[],"reports":[{"scan_id":"261230-1928.2","path":"/w/found-b.list"},{"scan_id":"261230-1928.1","path":"/w/found-a.list"}]}`,
		"--json-report 261230-1928.1": `{"schema_version":"1.2","type":"scan","reports":[{"scan_id":"261230-1928.1","completed_epoch":1,"hits":[{"file":"/s/a b.php"},{"file":"/s/a\\xE9.php"}]}]}`,
	}
	got, err := recordedFiles(t.Context(), r, "/w/found-a.list")
	if err != nil || len(got) != 2 || !got["/s/a b.php"] || !got[`/s/a\xE9.php`] { // paths on the disk, not as the API knows them
		t.Fatalf("%v %v", got, err)
	}
	if got, err := recordedFiles(t.Context(), r, "/w/found-c.list"); err != nil || len(got) != 0 { // all files were gone
		t.Fatalf("%v %v", got, err)
	}
	if _, err := recordedFiles(t.Context(), r, "/w/found-b.list"); err == nil {
		t.Fatal("an unreadable report is no empty one")
	}
}

type runner map[string]string

func (r runner) Run(_ context.Context, args ...string) ([]byte, error) {
	if out, ok := r[strings.Join(args, " ")]; ok {
		return []byte(out), nil
	}
	return nil, errors.New("no such report")
}

func TestRoundsAreLimitedInBytes(t *testing.T) {
	b := newPipeBench(t)
	var items []item
	for i := range 5 {
		p := b.write("a", fmt.Sprintf("%d.php", i))
		os.WriteFile(p, make([]byte, 1000), 0o644)
		items = append(items, item{"a", p})
	}
	dir := filepath.Join(b.dir, "files")
	copied, rest, err := b.copy(items, dir, 2500)
	if err != nil || len(copied) != 3 || len(rest) != 2 {
		t.Fatalf("%d copied, %d left, %v", len(copied), len(rest), err)
	}
	// A disk that is full is not the fault of a file.
	if _, _, err := b.copy(items, "/proc/none", 2500); err == nil {
		t.Fatal("no error")
	}
}

func TestBulkDoesNotDelayNewFiles(t *testing.T) {
	b := newPipeBench(t)
	b.f.block = make(chan struct{})
	b.start(t)
	for i := range bulkFrom + 1 {
		b.write("restore", fmt.Sprintf("%d.php", i))
	}
	waitFor(t, "bulk running", func() bool { b.mu.Lock(); defer b.mu.Unlock(); return b.snapshot().Waiting == 0 })
	bad := b.write("other", "bad.php")
	waitFor(t, "quick report", func() bool { _, found, _, _ := b.f.snapshot(); return slices.Contains(found, bad) })
	close(b.f.block)
	waitFor(t, "bulk done", func() bool { return b.snapshot().Checked == bulkFrom+2 })
}

func TestPoisonFileIsIsolated(t *testing.T) {
	b := newPipeBench(t)
	b.start(t)
	for i := range 40 {
		b.write("a", fmt.Sprintf("%d.php", i))
	}
	b.write("a", "poison.php")
	bad := b.write("a", "bad.php")
	waitFor(t, "all others checked", func() bool { st := b.snapshot(); return st.Checked == 41 && st.Failed == 1 })
	waitFor(t, "report", func() bool { _, found, _, _ := b.f.snapshot(); return slices.Contains(found, bad) })
	if len(b.lost) != 0 {
		t.Fatal("one bad file is no reason for a catch-up scan")
	}
	if !b.isFailing() {
		t.Fatal("a file could not be checked, and nobody hears of it")
	}
}

// An account whose files make the engine fail again and again must not hold up the others.
func TestAccountsThatFailAreCheckedApart(t *testing.T) {
	b := newPipeBench(t)
	b.window = time.Hour
	for i := range 30 {
		b.write("evil", fmt.Sprintf("poison%d.php", i))
	}
	bad := b.write("good", "bad.php")
	b.closeWindow()
	b.start(t)
	waitFor(t, "file of the other account", func() bool { _, found, _, _ := b.f.snapshot(); return slices.Contains(found, bad) })
	waitFor(t, "all sorted out", func() bool { st := b.snapshot(); return st.Failed == 30 && st.Waiting == 0 })
	b.pipeline.mu.Lock()
	evil, good := b.isApart("evil"), b.isApart("good")
	b.pipeline.mu.Unlock()
	if !evil || good || len(b.lost) != 0 {
		t.Fatalf("evil %v, good %v, lost %v", evil, good, b.lost)
	}
	// From now on they share no round.
	_, _, before, _ := b.f.snapshot()
	b.write("evil", "poison.php")
	b.write("good", "two.php")
	b.closeWindow()
	waitFor(t, "last round", func() bool { st := b.snapshot(); return st.Failed == 31 && st.Waiting == 0 })
	waitFor(t, "both rounds", func() bool { _, _, n, _ := b.f.snapshot(); return n >= before+2 })
	b.f.mu.Lock()
	for _, round := range b.f.checks[before:] {
		if len(round) != 1 {
			t.Errorf("%q", round)
		}
	}
	b.f.mu.Unlock()
	b.pipeline.mu.Lock()
	for _, q := range []*queue{&b.quick, &b.bulk} {
		q.add("evil", "/evil")
		q.add("good", "/good")
	}
	if got := append(b.nextQuick(), b.nextBulk()...); !slices.Equal(got, []item{{"good", "/good"}, {"good", "/good"}}) {
		t.Errorf("%v", got)
	}
	if got := b.nextApart(); !slices.Equal(got, []item{{"evil", "/evil"}, {"evil", "/evil"}}) {
		t.Errorf("%v", got)
	}
	b.pipeline.mu.Unlock()
	// After an hour without a failure it is one of the others again.
	b.pipeline.mu.Lock()
	b.pipeline.now = func() time.Time { return time.Now().Add(apartFor + time.Minute) }
	items := b.nextApart()
	evil = b.isApart("evil")
	b.pipeline.mu.Unlock()
	if evil || len(items) != 0 {
		t.Fatal("still apart")
	}
}

func TestReportsThatFailDoNotHoldUpOthers(t *testing.T) {
	b := newPipeBench(t)
	b.write("evil", "bad-stuck.php")
	bad := b.write("good", "bad.php")
	b.start(t)
	waitFor(t, "report of the other account", func() bool { _, found, _, _ := b.f.snapshot(); return slices.Contains(found, bad) })
	waitFor(t, "failure", func() bool {
		b.pipeline.mu.Lock()
		defer b.pipeline.mu.Unlock()
		a := b.reports["evil"]
		return a != nil && a.tries == 2 && !a.busy
	})
	later := time.Now()
	for try := 3; try <= reportTries; try++ {
		b.pipeline.mu.Lock()
		later = later.Add(reportRetry + time.Second)
		at := later
		b.pipeline.now = func() time.Time { return at }
		b.pipeline.mu.Unlock()
		signal(b.wakeRetry)
		waitFor(t, "next try", func() bool {
			b.pipeline.mu.Lock()
			defer b.pipeline.mu.Unlock()
			return b.reports["evil"].tries == try%reportTries
		})
	}
	waitFor(t, "catch-up of this account", func() bool { b.mu.Lock(); defer b.mu.Unlock(); return slices.Equal(b.lost, []string{"evil"}) })
	if !b.isFailing() {
		t.Fatal("malware could not be reported, and nobody hears of it")
	}
}

func TestQueuedFilesOfOneAccountDoNotHoldUpWalks(t *testing.T) {
	b := newPipeBench(t)
	b.limit = accountShare * 1000
	many := make([]string, 20)
	for i := range many {
		many[i] = fmt.Sprintf("/a/%d", i)
	}
	if err := b.addBulk(t.Context(), "a", many); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if b.addBulk(ctx, "a", []string{"/a/x"}) == nil {
		t.Fatal("more than its share")
	}
	if err := b.addBulk(t.Context(), "b", []string{"/b/x"}); err != nil {
		t.Fatal(err)
	}
	b.bulk.drop("a")
	b.moreRoom()
	if err := b.addBulk(t.Context(), "a", []string{"/a/x"}); err != nil {
		t.Fatal(err)
	}
}

func TestBrokenEngineStops(t *testing.T) {
	b := newPipeBench(t)
	b.f.broken = true
	b.start(t)
	for i := range 90 {
		b.write("a", fmt.Sprintf("%d.php", i))
	}
	waitFor(t, "catch-up", func() bool { b.mu.Lock(); defer b.mu.Unlock(); return len(b.lost) == 1 })
	if _, _, rounds, _ := b.f.snapshot(); rounds > 3*(maxFailing+1) || !b.isFailing() {
		t.Fatalf("%d rounds", rounds)
	}
}

// A check that ends with an error says nothing about the files without a hit, whatever its output.
func TestFilesOfAFailedCheckAreNotClean(t *testing.T) {
	b := newPipeBench(t)
	b.f.full = true
	b.start(t)
	for i := range 20 {
		b.write("a", fmt.Sprintf("%d.php", i))
	}
	bad := b.write("a", "bad.php")
	waitFor(t, "report", func() bool { _, found, _, _ := b.f.snapshot(); return slices.Contains(found, bad) })
	waitFor(t, "catch-up", func() bool { b.mu.Lock(); defer b.mu.Unlock(); return len(b.lost) > 0 })
	st := b.snapshot()
	if st.Checked != 0 || !b.isFailing() {
		t.Fatalf("files of failed checks were taken for clean: %+v", st)
	}
	_, found, _, _ := b.f.snapshot()
	if len(found) != 1 || st.Hits != 1 {
		t.Fatalf("reported: %v, %d hits", found, st.Hits)
	}
}

// Without space for the list of files the engine does not even start. What the last round found is no result of this one.
func TestHitsOfAnEarlierRoundAreNotUsed(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can write everywhere")
	}
	b := newPipeBench(t)
	l := lane{name: "quick", workers: 1, timeout: time.Minute}
	dir := filepath.Join(b.dir, l.name, "files")
	os.MkdirAll(dir, 0o700)
	os.WriteFile(copyName(dir, 0), []byte("bad"), 0o600)
	files := []item{{account: "a", path: "/a/1.php"}}
	if hits, err := b.scan(t.Context(), dir, files, l); err != nil || len(hits) != 1 {
		t.Fatalf("%v, %v", hits, err)
	}
	os.Chmod(b.dir, 0o500)
	defer os.Chmod(b.dir, 0o700)
	if hits, err := b.scan(t.Context(), dir, files, l); err == nil || len(hits) != 0 {
		t.Fatalf("%v, %v", hits, err)
	}
}

func TestQueueLimitDropsTheBusiestAccount(t *testing.T) {
	b := newPipeBench(t)
	b.window, b.limit = time.Hour, 5000
	small := b.write("small", "one.php")
	for i := range 100 {
		b.write("flood", fmt.Sprintf("%d.php", i))
	}
	if len(b.lost) == 0 || b.snapshot().Dropped == 0 {
		t.Fatal("nothing was dropped")
	}
	if _, ok := b.open.accounts["small"].paths[small]; !ok || slices.Contains(b.lost, "small") {
		t.Fatal("the other account lost its file")
	}
}

func TestReportsAreLimitedPerAccount(t *testing.T) {
	b := newPipeBench(t)
	now := time.Now()
	b.now = func() time.Time { return now }
	takeFound := func() ([]item, time.Duration) {
		items, wait := b.pipeline.takeFound(false)
		if len(items) > 0 {
			b.reports[items[0].account].busy = false
		}
		return items, wait
	}
	for i := range reportBurst {
		b.found.add("a", fmt.Sprintf("/a/%d", i))
		if items, _ := takeFound(); len(items) != 1 {
			t.Fatalf("report %d: %v", i, items)
		}
	}
	b.found.add("a", "/a/x")
	b.found.add("a", "/a/y")
	b.found.add("b", "/b/x")
	if items, _ := takeFound(); len(items) != 1 || items[0].account != "b" {
		t.Fatalf("%v", items)
	}
	if items, wait := takeFound(); len(items) != 0 || wait != reportEvery {
		t.Fatalf("%v %v", items, wait)
	}
	now = now.Add(reportEvery)
	if items, _ := takeFound(); len(items) != 2 {
		t.Fatalf("%v", items)
	}
	now = now.Add(reportEvery * (reportBurst + 1))
	takeFound()
	if len(b.reports) != 0 {
		t.Fatal("idle accounts are not forgotten")
	}
}

// fakeKernel delivers events through a pipe and resolves handles from a table.
type fakeKernel struct {
	noFull, none bool
	out          *os.File
	mu           sync.Mutex
	paths        map[string]string
	marks        []string
	markErr      error
	asked        int
}

func (k *fakeKernel) Open(full bool) (*os.File, error) {
	if k.none || full && k.noFull {
		return nil, errUnsupportedMode
	}
	r, w, err := os.Pipe()
	k.out = w
	return r, err
}

func (k *fakeKernel) Mark(_ *os.File, _ bool, dir string) error {
	k.marks = append(k.marks, dir)
	return k.markErr
}
func (k *fakeKernel) StatFS(string) (fsID, error) { return fsID{1}, nil }
func (k *fakeKernel) DirPath(_, h string) (string, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.asked++
	if p, ok := k.paths[h]; ok {
		return p, nil
	}
	return "", syscall.ESTALE
}

func (k *fakeKernel) set(h, p string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.paths["\x01\x00\x00\x00"+h] = p
}
func (k *fakeKernel) send(mask uint64, h, name string) {
	k.out.Write(rawEvent(mask, fsID{1}, "\x01\x00\x00\x00"+h, name, -1))
}

type serviceBench struct {
	*Service
	k    *fakeKernel
	f    *fakeLauncher
	home string
	done chan error
	stop context.CancelFunc
}

func startService(t *testing.T, k *fakeKernel, prepare ...func(home string)) *serviceBench {
	t.Helper()
	return startServiceWith(t, k, func(b *serviceBench, _ *Options) {
		for _, f := range prepare {
			f(b.home)
		}
	})
}

func startServiceWith(t *testing.T, k *fakeKernel, prepare func(*serviceBench, *Options)) *serviceBench {
	t.Helper()
	dir, _ := filepath.EvalSymlinks(t.TempDir())
	b := &serviceBench{k: k, f: &fakeLauncher{}, home: filepath.Join(dir, "home"), done: make(chan error, 1)}
	k.paths = map[string]string{}
	os.MkdirAll(filepath.Join(b.home, "bob", "public_html"), 0o755)
	b.f.site = b.home
	o := Options{
		Dir: filepath.Join(dir, "work"), Engine: scanner.Engine{Dir: dir}, Log: quiet(), kernel: k, launch: b.f, recorded: b.f.recorded, window: 30 * time.Millisecond, allowAny: true,
		layout:  func([]string) layout { return layout{bases: []base{{b.home, baseHomes}}} },
		mounts:  func() ([]mount, error) { return []mount{{"/", "ext4"}}, nil },
		monitor: func(string) bool { return false },
	}
	prepare(b, &o)
	var err error
	if b.Service, err = New(o); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	b.stop = cancel
	go func() { b.done <- b.Run(ctx, nil) }()
	t.Cleanup(cancel)
	return b
}

func (b *serviceBench) put(name string) string {
	p := filepath.Join(b.home, "bob", name)
	os.MkdirAll(filepath.Dir(p), 0o755)
	os.WriteFile(p, []byte(p), 0o644)
	return p
}

func (b *serviceBench) hasFound(p string) func() bool {
	return func() bool { _, found, _, _ := b.f.snapshot(); return slices.Contains(found, p) }
}

func TestServiceFullMode(t *testing.T) {
	k := &fakeKernel{}
	b := startService(t, k)
	waitFor(t, "started", func() bool { return b.Status().State == StateOn })
	waitFor(t, "catch-up scan at the start", func() bool { return b.Status().CatchUp.Finished > 0 })

	// A written and a moved file.
	k.set("d1", filepath.Join(b.home, "bob", "public_html"))
	k.set("log", "/var/log")
	p1, p2 := b.put("public_html/bad1.php"), b.put("public_html/bad2.php")
	k.send(fanCloseWrite, "log", "syslog")
	k.send(fanCloseWrite, "d1", "bad1.php")
	k.send(fanMovedTo, "d1", "bad2.php")
	k.send(fanCloseWrite, "gone", "x.php")
	waitFor(t, "written file", b.hasFound(p1))
	waitFor(t, "moved file", b.hasFound(p2))

	// A directory was moved: its content is read, and known handles get their new path.
	p3 := b.put("public_html/new/deep/bad3.php")
	os.Symlink("/etc", filepath.Join(b.home, "bob", "public_html/new/etc"))
	k.send(fanMovedTo|fanOnDir, "d1", "new")
	waitFor(t, "file in a moved directory", b.hasFound(p3))
	os.Rename(filepath.Join(b.home, "bob", "public_html"), filepath.Join(b.home, "bob", "www"))
	k.set("d1", filepath.Join(b.home, "bob", "www"))
	k.set("home", filepath.Join(b.home, "bob"))
	k.send(fanMovedTo|fanOnDir, "home", "www")
	p4 := b.put("www/bad4.php")
	k.send(fanCloseWrite, "d1", "bad4.php")
	waitFor(t, "file under the new path", b.hasFound(p4))

	// Many files in a moved directory go through the bulk queue.
	for i := range 300 {
		b.put(fmt.Sprintf("old/%d.php", i))
	}
	before := b.Status().Stats.Checked
	k.send(fanMovedTo|fanOnDir, "home", "old")
	waitFor(t, "large directory", func() bool { return b.Status().Stats.Checked >= before+300 })

	// An account that was moved into place.
	p5 := filepath.Join(b.home, "ann", "public_html", "bad5.php")
	os.MkdirAll(filepath.Dir(p5), 0o755)
	os.WriteFile(p5, []byte(p5), 0o644)
	k.set("homes", b.home)
	k.send(fanMovedTo|fanOnDir, "homes", "ann")
	waitFor(t, "file of a moved account", b.hasFound(p5))

	// An overflow asks for another catch-up scan; it waits for its turn.
	k.out.Write(rawEvent(fanOverflow, fsID{}, "", "", -1))
	finished := b.Status().CatchUp.Finished
	waitFor(t, "catch-up needed", func() bool { return b.Status().CatchUp.Needed })
	time.Sleep(50 * time.Millisecond)
	if st := b.Status().CatchUp; !st.Needed || st.Finished != finished {
		t.Fatal("two catch-up scans within an hour")
	}
	b.stop()
	if err := <-b.done; err != nil {
		t.Fatal(err)
	}
}

// openFile is a file as an event of limited mode delivers it.
type openFile struct {
	fd int
	id inode
}

func openForEvent(t *testing.T, p string) openFile {
	t.Helper()
	fd, err := syscall.Open(p, syscall.O_RDONLY|syscall.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		t.Fatal(err)
	}
	return openFile{fd, inode{uint64(st.Dev), st.Ino}}
}

// released reports whether the file was closed. That its number is in use does not tell: the next file that is opened gets
// it, and for a moment that can be the same file again, when it is scanned. So this is for waitFor.
func (f openFile) released() bool {
	var st syscall.Stat_t
	return syscall.Fstat(f.fd, &st) != nil || inode{uint64(st.Dev), st.Ino} != f.id
}

func TestServiceLimitedMode(t *testing.T) {
	before := scratchOutside
	scratchOutside = nil // the test itself runs in /tmp
	defer func() { scratchOutside = before }()
	k := &fakeKernel{noFull: true}
	b := startService(t, k)
	waitFor(t, "started", func() bool { return b.Status().State == StateLimited })
	// It would find the files below on its own, while they are still held.
	waitFor(t, "catch-up scan at the start", func() bool { return b.Status().CatchUp.Finished > 0 })
	send := func(f openFile) { k.out.Write(rawEvent(fanCloseWrite, fsID{}, "", "", f.fd)) }
	held := func() bool {
		b.watch.mu.Lock()
		n := len(b.watch.held)
		b.watch.mu.Unlock()
		b.pipe.mu.Lock()
		defer b.pipe.mu.Unlock()
		return n == 1 && b.pipe.armed // its window has started
	}
	b.pipe.window = time.Hour // the test ends it
	// Written to the account's tmp and moved into the site before the window ends: found under its final path.
	tmp := b.put("tmp/upload1")
	os.WriteFile(tmp, []byte("bad"), 0o644)
	upload, mail := openForEvent(t, tmp), openForEvent(t, b.put("mail/new/1"))
	send(upload)
	send(mail)
	waitFor(t, "upload held", held)
	waitFor(t, "mail released at once", mail.released)
	final := filepath.Join(b.home, "bob", "public_html", "bad.php")
	if err := os.Rename(tmp, final); err != nil {
		t.Fatal(err)
	}
	if upload.released() {
		t.Error("the file was not kept open until the window ended")
	}
	b.pipe.closeWindow()
	waitFor(t, "upload released", upload.released)
	waitFor(t, "final path", b.hasFound(final))
	// Deleted files are dropped.
	gone := b.put("public_html/bad-gone.php")
	deleted := openForEvent(t, gone)
	send(deleted)
	waitFor(t, "deleted file held", held)
	os.Remove(gone)
	b.pipe.closeWindow()
	waitFor(t, "deleted file released", deleted.released)
	// The window also ends on its own.
	b.pipe.window = 10 * time.Millisecond
	late := b.put("public_html/bad-late.php")
	written := openForEvent(t, late)
	send(written)
	waitFor(t, "file of a window that ended on its own", b.hasFound(late))
	waitFor(t, "its release", written.released)
	if b.hasFound(gone)() {
		t.Error("a deleted file was scanned")
	}
	// Too many open files end the window early and ask for a catch-up scan.
	b.watch.mu.Lock()
	b.watch.heldLimit = 2
	b.watch.mu.Unlock()
	b.pipe.window = time.Hour
	for i := range 2 {
		send(openForEvent(t, b.put(fmt.Sprintf("public_html/%d.php", i))))
	}
	waitFor(t, "catch-up", func() bool { return b.Status().CatchUp.Needed })
	b.stop()
	<-b.done
}

func TestUnsupported(t *testing.T) {
	b := startService(t, &fakeKernel{none: true})
	if state, reason := Classify(<-b.done); state != StateUnsupported || reason != ReasonKernel {
		t.Fatal(state, reason)
	}
	b = startService(t, &fakeKernel{markErr: os.NewSyscallError("fanotify_mark", syscall.EPERM)})
	if state, reason := Classify(<-b.done); state != StateUnsupported || reason != ReasonPermission {
		t.Fatal(state, reason)
	}
	b = startService(t, &fakeKernel{markErr: syscall.ENODEV})
	if state, reason := Classify(<-b.done); state != StateUnsupported || reason != ReasonFileSystem {
		t.Fatal(state, reason)
	}
	if st := b.Status(); len(st.Unwatched) != 1 {
		t.Fatalf("%+v", st)
	}
}

func TestCatchUp(t *testing.T) {
	old := time.Now().Add(-72 * time.Hour)
	var recent, other, private string
	b := startService(t, &fakeKernel{}, func(home string) {
		put := func(name string) string {
			p := filepath.Join(home, name)
			os.MkdirAll(filepath.Dir(p), 0o755)
			os.WriteFile(p, []byte(p), 0o644)
			return p
		}
		recent = put("bob/public_html/a/b/bad.php")
		other = put("ann/public_html/one.php")
		private = put("bob/mail/new/bad-mail")
		os.Symlink(filepath.Join(home, "ann"), filepath.Join(home, "eve"))
	})
	waitFor(t, "recent file", b.hasFound(recent))
	waitFor(t, "end", func() bool { return b.Status().CatchUp.Finished > 0 })
	waitFor(t, "other file", func() bool { checked, _, _, _ := b.f.snapshot(); return slices.Contains(checked, other) })
	checked, _, _, _ := b.f.snapshot()
	if len(checked) != 2 || slices.Contains(checked, private) {
		t.Fatalf("%q", checked)
	}
	if got := b.layout().accountsIn(""); !slices.Equal(got, []string{filepath.Join(b.home, "ann"), filepath.Join(b.home, "bob")}) {
		t.Fatalf("accounts %q", got)
	}

	// Only what changed since then, by either date.
	os.Chtimes(recent, old, old)
	k := &walk{since: time.Now().Add(-time.Hour), filter: fileFilter{any: true}}
	if !k.changed(recent) {
		t.Error("the inode changed just now")
	}
	k.since = time.Now().Add(time.Hour)
	if k.changed(recent) {
		t.Error("nothing changed since then")
	}

	// With the monitor of the engine its daily scan does not run; a scan of two days takes its place.
	var days int
	b.catch.mu.Lock()
	b.catch.sweep = func(_ context.Context, d int, _ bool, _ []string) []string { days = d; return nil }
	b.catch.st.Started -= 25 * 3600
	b.catch.st.Finished = 0
	b.catch.mu.Unlock()
	b.opts.monitor = func(string) bool { return true }
	b.Refresh(nil)
	waitFor(t, "catch-up instead of the daily scan", func() bool { return b.Status().CatchUp.Finished > 0 })
	if days != 2 || !b.Status().DailySkipped {
		t.Fatalf("days %d", days)
	}
}

func TestCatchUpOfSingleAccounts(t *testing.T) {
	file := filepath.Join(t.TempDir(), "c.json")
	c := newCatchUp(file, quiet())
	c.every = 0
	type call struct {
		all      bool
		accounts []string
	}
	calls := make(chan call)
	answer := make(chan []string)
	c.sweep = func(_ context.Context, _ int, all bool, accounts []string) []string {
		calls <- call{all, accounts}
		return <-answer
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	c.request("x", "/a", 1)
	c.request("x", "/b", 1)
	go func() { c.run(ctx); close(done) }()
	if got := <-calls; got.all || !slices.Equal(got.accounts, []string{"/a", "/b"}) {
		t.Fatalf("%+v", got)
	}
	// One of them could not be read, and another one was lost meanwhile.
	c.request("y", "/c", 1)
	answer <- []string{"/b"}
	if got := <-calls; got.all || !slices.Equal(got.accounts, []string{"/c", "/b"}) {
		t.Fatalf("%+v", got)
	}
	if st := c.state(); !st.Failed || !st.Needed {
		t.Fatalf("%+v", st)
	}
	c.request("z", "", 1)
	answer <- nil
	if got := <-calls; !got.all {
		t.Fatalf("%+v", got)
	}
	answer <- nil
	waitFor(t, "end", func() bool { st := c.state(); return !st.Needed && !st.Failed && st.Finished > 0 })
	cancel()
	<-done

	// A scan that was due when the agent stopped is not forgotten; then it is for everything.
	c.request("x", "/a", 2)
	again := newCatchUp(file, quiet())
	if st := again.state(); !st.Needed || st.Days != 2 || !again.all {
		t.Fatalf("%+v", st)
	}
}

// walkBench reads directories without a kernel and without rounds.
func walkBench(t *testing.T, accounts ...string) (*Service, string) {
	t.Helper()
	dir, _ := filepath.EvalSymlinks(t.TempDir())
	home := filepath.Join(dir, "home")
	for _, a := range accounts {
		os.MkdirAll(filepath.Join(home, a), 0o755)
	}
	s, err := New(Options{
		Dir: filepath.Join(dir, "work"), Engine: scanner.Engine{Dir: dir}, Log: quiet(), kernel: &fakeKernel{}, launch: &fakeLauncher{}, window: time.Hour, allowAny: true,
		mounts: func() ([]mount, error) {
			return []mount{{"/", "ext4"}, {filepath.Join(home, "bob", "drive"), "fuse.x"}}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	s.lay = layout{bases: []base{{home, baseHomes}}}
	return s, home
}

func TestWalkOfDeepAndWideDirectories(t *testing.T) {
	s, home := walkBench(t, "bob")
	bob := filepath.Join(home, "bob")
	want := map[string]bool{}
	put := func(name string, wanted bool) {
		p := filepath.Join(bob, name)
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, []byte(p), 0o644)
		if wanted {
			want[p] = true
		}
	}
	put("site/"+strings.Repeat("d/", 100)+"deep.php", true)
	put("site/"+strings.Repeat("e/", maxWalkDepth+3)+"deep.php", true)
	put("site/zz/last.php", true)
	put("site/a.php", true)
	put("drive/x.php", false) // on another machine
	for i := range 3 * walkEntries {
		put(fmt.Sprintf("site/wide/%d/x.txt", i), i%2 == 0)
		if i%2 != 0 {
			os.Remove(filepath.Join(bob, fmt.Sprintf("site/wide/%d/x.txt", i)))
		}
	}
	if err := s.walks.walk(t.Context(), part{bob, []string{bob}}, time.Time{}); err != nil {
		t.Fatal(err)
	}
	set := s.pipe.bulk.accounts[bob]
	if set == nil {
		set = s.pipe.open.accounts[bob]
	}
	for p := range want {
		if _, ok := set.paths[p]; !ok {
			t.Errorf("missed %s", p)
		}
	}
	if len(set.paths) != len(want) {
		t.Errorf("%d files, want %d", len(set.paths), len(want))
	}
}

// The files of one account wait for their turn; a directory of another one is read all the same.
func TestWalksOfOneAccountDoNotHoldUpOthers(t *testing.T) {
	s, home := walkBench(t, "big", "small")
	s.pipe.limit = accountShare * 1000
	for i := range 2 * walkBatch {
		os.WriteFile(filepath.Join(home, "big", fmt.Sprintf("%d.php", i)), []byte("x"), 0o644)
	}
	p := filepath.Join(home, "small", "x.php")
	os.WriteFile(p, []byte("x"), 0o644)
	s.pipe.limit = 1 << 20
	s.pipe.bulk.add(filepath.Join(home, "big"), strings.Repeat("x", 1<<19)) // its share is used up
	ctx, cancel := context.WithCancel(t.Context())
	s.ctx = ctx
	for range walkers / 2 {
		s.tree(filepath.Join(home, "big"))
	}
	s.tree(filepath.Join(home, "small"))
	waitFor(t, "file of the other account", func() bool {
		s.pipe.mu.Lock()
		defer s.pipe.mu.Unlock()
		return s.pipe.open.has(filepath.Join(home, "small"))
	})
	s.walks.mu.Lock()
	_, waits := s.walks.pending[filepath.Join(home, "big")]
	s.walks.mu.Unlock()
	if !waits {
		t.Error("the large one is not waiting")
	}
	cancel()
	s.wg.Wait()
}

func TestTooManyWalksOfOneAccount(t *testing.T) {
	s, home := walkBench(t, "bob", "ann")
	for range walkers {
		s.walks.open <- struct{}{}
	}
	ctx, cancel := context.WithCancel(t.Context())
	s.ctx = ctx
	for i := range maxOwnWalks + 1 {
		s.tree(filepath.Join(home, "bob", fmt.Sprint(i)))
	}
	if !slices.Equal(s.catch.accounts, []string{filepath.Join(home, "bob")}) {
		t.Fatalf("%q", s.catch.accounts)
	}
	if !s.walks.add(ctx, &s.wg, filepath.Join(home, "ann", "x")) {
		t.Fatal("no room for another account")
	}
	cancel()
	s.wg.Wait()
}

func TestOpenReal(t *testing.T) {
	dir, _ := filepath.EvalSymlinks(t.TempDir())
	os.MkdirAll(filepath.Join(dir, "real"), 0o755)
	os.WriteFile(filepath.Join(dir, "real", "f"), []byte("x"), 0o644)
	os.Symlink("real", filepath.Join(dir, "link"))
	os.Symlink("f", filepath.Join(dir, "real", "l"))
	syscall.Mkfifo(filepath.Join(dir, "real", "p"), 0o644)
	for p, want := range map[string]bool{"real/f": true, "real/l": false, "real/p": false, "link/f": false, "real": false, "none": false} {
		f, _, err := openReal(filepath.Join(dir, p), syscall.S_IFREG)
		if (err == nil) != want {
			t.Errorf("%s: %v", p, err)
		}
		if f != nil {
			f.Close()
		}
	}
	f, _, err := openReal(filepath.Join(dir, "real"), syscall.S_IFDIR)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
}

func TestUnitArguments(t *testing.T) {
	l := &systemdLauncher{engine: scanner.Engine{Dir: "/opt/engine/"}, run_: "/usr/bin/systemd-run", ctl: "/usr/bin/systemctl"}
	argv := strings.Join(l.argv("u", job{args: []string{"-f", "/x.list"}, timeout: time.Minute, memory: "512M", weight: 20, nice: 19,
		private: []string{"tmp"}, work: "/w", readOnly: []string{"/home"}, offline: true, silent: true}, []string{"-p", "StandardOutput=file:/f/out"}), " ")
	for _, want := range []string{"--wait", "--unit=u", "MemoryMax=512M", "RuntimeMaxSec=60", "KillSignal=SIGKILL", "BindPaths=/w/tmp:/opt/engine/tmp",
		"ReadOnlyPaths=-/home", "PrivateNetwork=yes", "StandardOutput=file:/f/out", "ReadWritePaths=/opt/engine", "/opt/engine/scanner -f /x.list"} {
		if !strings.Contains(argv, want) {
			t.Errorf("%s is missing in %s", want, argv)
		}
	}
}

func TestVerdict(t *testing.T) {
	for out, want := range map[string][2]bool{
		"0 x: SIG /p\n": {true, true}, "note\n1 x: OK\n": {false, true}, "": {false, false}, "failed": {false, false}, "10 x": {false, false},
	} {
		if hit, ok := verdict([]byte(out)); hit != want[0] || ok != want[1] {
			t.Errorf("%q: %v %v", out, hit, ok)
		}
	}
}

// The engine exits with 2 after a scan with hits. That is no failure: the scan would be filed again and again.
func TestExitCodeOfAScanWithHits(t *testing.T) {
	dir := t.TempDir()
	run := func(code string) error {
		// Stands in for systemd-run, which passes on the exit code of the service.
		script := filepath.Join(dir, "systemd-run-"+code)
		if err := os.WriteFile(script, []byte("#!/bin/sh\nexit "+code+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		l := &systemdLauncher{engine: scanner.Engine{Dir: dir}, run_: script, ctl: "/bin/true", files: filepath.Join(dir, "units")}
		_, err := l.run(t.Context(), job{kind: "report", timeout: time.Minute, readOnly: []string{"/srv/with space"}})
		return err
	}
	for _, code := range []string{"0", "2"} {
		if err := run(code); err != nil {
			t.Errorf("exit %s: %v", code, err)
		}
	}
	if run("1") == nil {
		t.Error("exit 1 is a failure")
	}
}

func TestUnitSkipsPathsThatNeedQuoting(t *testing.T) {
	l := &systemdLauncher{engine: scanner.Engine{Dir: "/opt/engine"}, run_: "systemd-run"}
	argv := strings.Join(l.argv("u", job{readOnly: []string{"/home", "/srv/with space"}}, nil), "|")
	if !strings.Contains(argv, "|ReadOnlyPaths=-/home|") || strings.Contains(argv, "space") {
		t.Error(argv)
	}
}

// A customer with many domains has one account per domain, but only one turn for slow reports.
func TestOwnerOf(t *testing.T) {
	dir := t.TempDir()
	if got := readUsers().ownerOf(filepath.Join(dir, "gone")); got != filepath.Join(dir, "gone") {
		t.Fatal(got)
	}
	want := strconv.Itoa(os.Getuid())
	if os.Getuid() == 0 {
		want = dir // not a customer
	}
	if got := readUsers().ownerOf(dir); got != want {
		t.Fatalf("%q, want %q", got, want)
	}

	b := newPipeBench(t)
	one, two := filepath.Join(dir, "one"), filepath.Join(dir, "two")
	os.Mkdir(one, 0o755)
	os.Mkdir(two, 0o755)
	b.slow[readUsers().ownerOf(one)] = time.Now()
	if !b.retries(one) || b.retries(two) != (os.Getuid() != 0) || b.retries("/elsewhere") {
		t.Fatal("wrong accounts are filed apart")
	}
	b.slow[readUsers().ownerOf(one)] = time.Now().Add(-apartFor)
	if b.retries(one) || len(b.slow) != 0 {
		t.Fatal("still filed apart")
	}
}

// A scan whose record cannot be read is filed again.
func TestUnreadableRecord(t *testing.T) {
	b := newPipeBench(t)
	var calls atomic.Int32
	b.pipeline.recorded = func(ctx context.Context, list string) (map[string]bool, error) {
		if calls.Add(1) == 1 {
			return nil, errors.New("broken report")
		}
		return b.f.recorded(ctx, list)
	}
	b.write("a", "bad.php")
	b.start(t)
	waitFor(t, "second scan on record", func() bool { return calls.Load() == 2 })
	if got := b.unrecorded(); len(got) != 0 {
		t.Fatalf("%q", got)
	}
	b.pipeline.mu.Lock()
	defer b.pipeline.mu.Unlock()
	if len(b.misses) != 0 || len(b.slow) == 0 {
		t.Fatalf("not counted as a failed scan: %v %v", b.misses, b.slow)
	}
}
