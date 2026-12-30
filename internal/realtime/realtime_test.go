package realtime

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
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
		"/a/b.php": true, "/a/\u00fc \"'$(x)\\.php": true, "/a/\xff.php": true, "/a/b\nc.php": false, "/a/b\rc": false, "/a/b\tc": false, "a/b": false,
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
	first := q.take(6, 4)
	if len(first) != 5 { // four of the big account, then the small one's only file
		t.Fatalf("%v", first)
	}
	if a, n := q.largest(); a != "big" || n != 6 {
		t.Fatal(a, n)
	}
	q.drop("big")
	if q.files != 0 || q.bytes != 0 || len(q.order) != 0 || len(q.take(5, 5)) != 0 {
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
	f := fileFilter{ignoreExt: []string{".bak"}}
	for p, want := range map[string]bool{
		write("a.php", 100, 0o644):             true,
		write("small", 24, 0o644):              false,
		write("large", 2047<<10+1, 0o644):      false,
		write("just", 2047<<10, 0o644):         true,
		write("none", 100, 0):                  false,
		write("x.BAK", 100, 0o644):             false,
		filepath.Join(dir, "link.php"):         false,
		filepath.Join(dir, "linked", "a.php"):  false,
		filepath.Join(dir, "real", "a.php"):    true,
		filepath.Join(dir, "real", "gone.php"): false,
		filepath.Join(dir, "real"):             false,
		"/etc/passwd":                          false, // belongs to root
	} {
		if os.Getuid() == 0 && want {
			continue
		}
		if f.keep(p, dirCheck{}) != want {
			t.Errorf("%s: want %v", p, want)
		}
	}
}

// fakeLauncher plays the scanner engine: files with "bad" in their name are hits, "poison" makes it fail.
type fakeLauncher struct {
	mu     sync.Mutex
	checks [][]string
	found  [][]string
	other  []job
	broken bool
	block  chan struct{}
}

func (f *fakeLauncher) run(ctx context.Context, j job) ([]byte, error) {
	if j.kind == "catch-up" {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.other = append(f.other, j)
		return nil, nil
	}
	b, err := os.ReadFile(j.args[len(j.args)-1])
	if err != nil {
		return nil, err
	}
	files := strings.Split(strings.TrimSpace(string(b)), "\n")
	f.mu.Lock()
	block := f.block
	f.mu.Unlock()
	if block != nil && j.weight < 100 {
		select {
		case <-block:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if j.kind == "report" {
		f.found = append(f.found, files)
		return nil, nil
	}
	if !j.silent || j.args[0] != "--hook-scan" || j.memory == "" {
		return nil, errors.New("a check must be silent and limited")
	}
	f.checks = append(f.checks, files)
	if f.broken || strings.Contains(string(b), "poison") {
		return nil, errors.New("engine failed")
	}
	var hits []string
	for _, p := range files {
		if strings.Contains(p, "bad") {
			hits = append(hits, "sig\t"+p+"\tx\t1")
		}
	}
	if len(hits) == 0 {
		return []byte("1 scanner: OK\n"), nil
	}
	os.MkdirAll(filepath.Join(j.work, "sess"), 0o700)
	os.WriteFile(filepath.Join(j.work, "sess", "hook.hits.log"), []byte(strings.Join(hits, "\n")+"\n"), 0o600)
	return []byte("0 scanner: sig " + files[0] + "\n"), nil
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
	lost []string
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
	b.pipeline.lost = func(r string) { b.mu.Lock(); defer b.mu.Unlock(); b.lost = append(b.lost, r) }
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
	os.WriteFile(p, []byte("content"), 0o644)
	b.add(account, p)
	return p
}

func TestOnlyHitsAreReported(t *testing.T) {
	b := newPipeBench(t)
	b.start(t)
	b.write("a", "one.php")
	bad := b.write("b", "bad.php")
	other := b.write("b", "two.php")
	waitFor(t, "report", func() bool { _, _, _, n := b.f.snapshot(); return n == 1 })
	checked, found, rounds, _ := b.f.snapshot()
	slices.Sort(found)
	if len(checked) != 3 || rounds != 1 || !slices.Equal(found, []string{bad, other}) {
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
	gone := b.write("a", "gone.php")
	link := b.write("a", "link.php")
	b.write("a", "line\nbreak.php")
	os.Remove(gone)
	os.Remove(link)
	os.Symlink("/etc/passwd", link)
	kept := b.write("a", "kept.php")
	b.closeWindow()
	b.start(t)
	waitFor(t, "round", func() bool { _, _, n, _ := b.f.snapshot(); return n == 1 })
	if checked, _, _, _ := b.f.snapshot(); !slices.Equal(checked, []string{kept}) {
		t.Fatalf("checked %q", checked)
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
	if len(b.lost) != 0 || b.isFailing() {
		t.Fatal("one bad file is no reason for a catch-up scan")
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
	if _, _, rounds, _ := b.f.snapshot(); rounds > maxFailing || !b.isFailing() {
		t.Fatalf("%d rounds", rounds)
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
	if _, ok := b.open.accounts["small"][small]; !ok {
		t.Fatal("the other account lost its file")
	}
}

func TestReportsAreLimitedPerAccount(t *testing.T) {
	b := newPipeBench(t)
	now := time.Now()
	b.now = func() time.Time { return now }
	for i := range reportBurst {
		b.found.add("a", fmt.Sprintf("/a/%d", i))
		if items, _ := b.takeFound(); len(items) != 1 {
			t.Fatalf("report %d: %v", i, items)
		}
	}
	b.found.add("a", "/a/x")
	b.found.add("a", "/a/y")
	b.found.add("b", "/b/x")
	if items, _ := b.takeFound(); len(items) != 1 || items[0].account != "b" {
		t.Fatalf("%v", items)
	}
	if items, wait := b.takeFound(); len(items) != 0 || wait != reportEvery {
		t.Fatalf("%v %v", items, wait)
	}
	now = now.Add(reportEvery)
	if items, _ := b.takeFound(); len(items) != 2 {
		t.Fatalf("%v", items)
	}
	now = now.Add(reportEvery * (reportBurst + 1))
	b.takeFound()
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

func startService(t *testing.T, k *fakeKernel) *serviceBench {
	t.Helper()
	dir, _ := filepath.EvalSymlinks(t.TempDir())
	b := &serviceBench{k: k, f: &fakeLauncher{}, home: filepath.Join(dir, "home"), done: make(chan error, 1)}
	k.paths = map[string]string{}
	os.MkdirAll(filepath.Join(b.home, "bob", "public_html"), 0o755)
	var err error
	b.Service, err = New(Options{
		Dir: filepath.Join(dir, "work"), Engine: scanner.Engine{Dir: dir}, Log: quiet(), kernel: k, launch: b.f, window: 30 * time.Millisecond, allowAny: true,
		layout:  func([]string) layout { return layout{bases: []base{{b.home, baseHomes}}} },
		mounts:  func() ([]mount, error) { return []mount{{"/", "ext4"}}, nil },
		monitor: func(string) bool { return false },
	})
	if err != nil {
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
	os.WriteFile(p, []byte("content"), 0o644)
	return p
}

func (b *serviceBench) hasFound(p string) func() bool {
	return func() bool { _, found, _, _ := b.f.snapshot(); return slices.Contains(found, p) }
}

func TestServiceFullMode(t *testing.T) {
	k := &fakeKernel{}
	b := startService(t, k)
	waitFor(t, "started", func() bool { return b.Status().State == StateOn })
	waitFor(t, "catch-up scan at the start", func() bool { b.f.mu.Lock(); defer b.f.mu.Unlock(); return len(b.f.other) == 1 })
	if got := b.f.other[0].args; !slices.Equal(got, []string{"-r", b.home + "/", "1"}) {
		t.Fatalf("catch-up %v", got)
	}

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

	// An overflow asks for another catch-up scan; it waits for its turn.
	k.out.Write(rawEvent(fanOverflow, fsID{}, "", "", -1))
	waitFor(t, "catch-up needed", func() bool { return b.Status().CatchUp.Needed })
	if len(b.f.other) != 1 {
		t.Fatal("two catch-up scans within an hour")
	}
	b.stop()
	if err := <-b.done; err != nil {
		t.Fatal(err)
	}
}

func TestServiceLimitedMode(t *testing.T) {
	before := scratchOutside
	scratchOutside = nil // the test itself runs in /tmp
	defer func() { scratchOutside = before }()
	k := &fakeKernel{noFull: true}
	b := startService(t, k)
	waitFor(t, "started", func() bool { return b.Status().State == StateLimited })
	open := func(p string) int {
		fd, err := syscall.Open(p, syscall.O_RDONLY|syscall.O_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		return fd
	}
	// Written to the account's tmp and moved into the site before the window ends: found under its final path.
	tmp := b.put("tmp/upload1")
	fd := open(tmp)
	mail := open(b.put("mail/new/1"))
	b.pipe.window = 200 * time.Millisecond
	k.out.Write(rawEvent(fanCloseWrite, fsID{}, "", "", fd))
	k.out.Write(rawEvent(fanCloseWrite, fsID{}, "", "", mail))
	waitFor(t, "held", func() bool { b.watch.mu.Lock(); defer b.watch.mu.Unlock(); return len(b.watch.held) == 1 })
	final := filepath.Join(b.home, "bob", "public_html", "bad.php")
	if err := os.Rename(tmp, final); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "final path", b.hasFound(final))
	for _, fd := range []int{fd, mail} {
		if err := syscall.Fstat(fd, &syscall.Stat_t{}); !errors.Is(err, syscall.EBADF) {
			t.Error("the file is still open")
		}
	}
	// Deleted files are dropped.
	gone := b.put("public_html/bad-gone.php")
	fd = open(gone)
	k.out.Write(rawEvent(fanCloseWrite, fsID{}, "", "", fd))
	os.Remove(gone)
	waitFor(t, "released", func() bool { return syscall.Fstat(fd, &syscall.Stat_t{}) != nil })
	if b.hasFound(gone)() {
		t.Error("a deleted file was scanned")
	}
	// Too many open files end the window early and ask for a catch-up scan.
	b.watch.mu.Lock()
	b.watch.heldLimit = 2
	b.watch.mu.Unlock()
	b.pipe.window = time.Hour
	for i := range 2 {
		k.out.Write(rawEvent(fanCloseWrite, fsID{}, "", "", open(b.put(fmt.Sprintf("public_html/%d.php", i)))))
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

func TestDailyScanSkippedByMonitor(t *testing.T) {
	k := &fakeKernel{}
	b := startService(t, k)
	waitFor(t, "first catch-up", func() bool { return b.Status().CatchUp.Finished > 0 })
	b.opts.monitor = func(string) bool { return true }
	b.catch.mu.Lock()
	b.catch.st.Started -= 25 * 3600
	b.catch.mu.Unlock()
	b.Refresh(nil)
	waitFor(t, "catch-up instead of the daily scan", func() bool { b.f.mu.Lock(); defer b.f.mu.Unlock(); return len(b.f.other) == 2 })
	if got := b.f.other[1].args[2]; got != "2" || !b.Status().DailySkipped {
		t.Fatalf("days %s", got)
	}
}

func TestCatchUpSurvivesRestart(t *testing.T) {
	file := filepath.Join(t.TempDir(), "c.json")
	c := newCatchUp(file, &fakeLauncher{}, quiet())
	c.request("x", 2)
	if st := newCatchUp(file, &fakeLauncher{}, quiet()).state(); !st.Needed || st.Days != 2 {
		t.Fatalf("%+v", st)
	}
}

func TestUnitArguments(t *testing.T) {
	l := &systemdLauncher{engine: scanner.Engine{Dir: "/opt/engine/"}, run_: "/usr/bin/systemd-run", ctl: "/usr/bin/systemctl"}
	argv := strings.Join(l.argv("u", job{args: []string{"-f", "/x.list"}, timeout: time.Minute, memory: "512M", weight: 20, nice: 19,
		private: []string{"tmp"}, work: "/w", readOnly: []string{"/home"}, offline: true, silent: true}), " ")
	for _, want := range []string{"--wait", "--unit=u", "MemoryMax=512M", "RuntimeMaxSec=60", "KillSignal=SIGKILL", "BindPaths=/w/tmp:/opt/engine/tmp",
		"ReadOnlyPaths=-/home", "PrivateNetwork=yes", "ReadWritePaths=/opt/engine", "/opt/engine/scanner -f /x.list"} {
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
		l := &systemdLauncher{engine: scanner.Engine{Dir: dir}, run_: script, ctl: "/bin/true"}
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
	argv := strings.Join(l.argv("u", job{readOnly: []string{"/home", "/srv/with space"}}), "|")
	if !strings.Contains(argv, "|ReadOnlyPaths=-/home|") || strings.Contains(argv, "space") {
		t.Error(argv)
	}
}
