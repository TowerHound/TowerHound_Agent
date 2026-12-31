package realtime

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// owners plays the users of files and directories, which only root could set: the user of the longest path that holds p.
func owners(uids map[string]uint32) func(string) (uint32, bool) {
	return func(p string) (uint32, bool) {
		for at := p; ; at = filepath.Dir(at) {
			if uid, ok := uids[at]; ok {
				return uid, true
			}
			if at == "/" {
				return 0, true
			}
		}
	}
}

// someUsers are the users of the tests. As usual some have ids to give away: 5001 has 100000 to 165535.
var someUsers = parseUsers(strings.Split(`root:x:0:0:root:/root:/bin/sh
www-data:x:33:33::/var/www:/bin/false
deploy:x:900:900::/srv:/bin/sh
bob:x:1001:1001::/home/bob:/bin/sh
eve:x:1002:1002::/:/bin/sh
old:x:1003:1003::/:/bin/sh
web1:x:5001:5001::/:/bin/sh
web2:x:5002:5002::/:/bin/sh
web3:x:5003:5003::/:/bin/sh
web4:x:5004:5004::/:/bin/sh
a:x:6001:6001::/:/bin/sh
b:x:6002:6002::/:/bin/sh
c:x:6003:6003::/:/bin/sh
broken`, "\n"), strings.Split("root:700000:65536\nweb1:100000:65536\n5002:165536:65536\nnobody:300000:9\nweb3:x:9\nweb4:4294967290:65536\n", "\n"))

func TestUsers(t *testing.T) {
	for uid, want := range map[uint32]uint32{
		0: 0, 33: 33, 5001: 5001, 100000: 5001, 165535: 5001, 165536: 5002, 231071: 5002, 1<<32 - 1: 5004,
		99999: 0, 231072: 0, 300000: 0, 700000: 0, 7000: 0,
	} {
		if user, ok := someUsers.real(uid); ok != (want != 0 || uid == 0) || ok && user != want || !ok && user != uid {
			t.Errorf("%d: %d %v, want %d", uid, user, ok, want)
		}
	}
	if _, ok := readUsers().real(0); !ok {
		t.Error("root is not known")
	}
}

func TestAccountsInSharedDirectories(t *testing.T) {
	l := testLayout()
	l.users = someUsers
	l.uid = owners(map[string]uint32{
		"/home/bob": 1001, "/home/bob/public_html/uploads": 33,
		"/var/www/vhosts/example.com": 1002, "/var/www/vhosts/example.org": 1002, "/var/www/vhosts/old.com/httpdocs": 1003,
		"/var/www/clients/client1/web1/web": 5001, "/var/www/clients/client1/web1/tmp": 5001, "/var/www/clients/client1/web1/web/uploads": 33,
		"/var/www/clients/client1/web1/web/log": 0, "/var/www/clients/client1/web1/web/log/x.php": 5001,
		"/var/www/clients/client2/web2/web": 5002, "/var/www/clients/client2/web2/web/uploads": 33,
		"/var/www/html/index.php": 33, "/var/www/index.php": 33,
		"/srv/sites": 900, "/srv/sites/a": 6001, "/srv/sites/all/b": 6002, "/srv/sites/all/c.php": 6003,
		// Ids lent to a user, and such that nobody has.
		"/var/www/clients/client1/web1/web/lent.php": 100007, "/var/www/clients/client1/web1/web/no.php": 7000, "/var/www/clients/client1/web1/web/no2.php": 7001,
		"/var/www/clients/client1/web1/private": 100008, "/var/www/clients/client1/web1/private/own.php": 5001,
		"/var/www/clients/client4/web4": 7004, "/var/www/clients/client4/web4/33.php": 33, "/var/www/clients/client4/web4/no.php": 7005,
		"/var/www/clients/client5/web4": 7004, "/var/www/html/no.php": 7006, "/srv/sites/7000": 7000,
	})
	for p, want := range map[string]string{
		// One account per user or domain, whoever writes the files.
		"/home/bob/public_html/a.php":                "/home/bob",
		"/home/bob/public_html/uploads/a.php":        "/home/bob",
		"/var/www/vhosts/example.com/httpdocs/a.php": "/var/www/vhosts/example.com",
		"/var/www/vhosts/example.org/httpdocs/a.php": "/var/www/vhosts/example.org",
		"/var/www/vhosts/old.com/httpdocs/a.php":     "/var/www/vhosts/old.com//1003",
		// One directory for all customers.
		"/var/www/clients/client1/web1/web/a.php":         "/var/www/clients//5001",
		"/var/www/clients/client1/web1/tmp/a.php":         "/var/www/clients//5001",
		"/var/www/clients/client1/web1/web/log/x.php":     "/var/www/clients//5001",
		"/var/www/clients/client1/web1/web/uploads/a.php": "/var/www/clients//5001//33",
		"/var/www/clients/client2/web2/web/a.php":         "/var/www/clients//5002",
		"/var/www/clients/client2/web2/web/uploads/a.php": "/var/www/clients//5002//33",
		"/var/www/html/index.php":                         "/var/www/html//33",
		"/var/www/index.php":                              "/var/www//33",
		"/var/www/clients/client1/web1/web/lent.php":      "/var/www/clients//5001",
		"/var/www/clients/client1/web1/private/a.php":     "/var/www/clients//5001",
		"/var/www/clients/client1/web1/private/own.php":   "/var/www/clients//5001",
		"/var/www/clients/client1/web1/web/no.php":        "/var/www/clients//5001//?",
		"/var/www/clients/client1/web1/web/no2.php":       "/var/www/clients//5001//?",
		"/var/www/clients/client4/web4/a.php":             "/var/www/clients//./client4/web4",
		"/var/www/clients/client4/web4/no.php":            "/var/www/clients//./client4/web4",
		"/var/www/clients/client4/web4/33.php":            "/var/www/clients//./client4/web4//33",
		"/var/www/clients/client5/web4/a.php":             "/var/www/clients//./client5/web4",
		"/var/www/html/no.php":                            "/var/www/html//?",
		"/srv/sites/7000/a.php":                           "/srv/sites//./7000",
		// A root from policy.toml that belongs to a user.
		"/srv/sites/a/a.php":     "/srv/sites//6001",
		"/srv/sites/all/b/a.php": "/srv/sites//6002",
		"/srv/sites/all/c.php":   "/srv/sites//6003",
		"/srv/sites/all/d.php":   "/srv/sites//900",
	} {
		if got := l.accountOf(l.dir(filepath.Dir(p)), p); got != want {
			t.Errorf("%s: %s, want %s", p, got, want)
		}
	}
	for p, want := range map[string]string{
		"/home/bob/public_html/uploads":            "/home/bob",
		"/var/www/clients":                         "/var/www/clients",
		"/var/www/clients/client1/web1":            "/var/www/clients", // nobody's
		"/var/www/clients/client1/web1/web":        "/var/www/clients//5001",
		"/var/www/clients/client1/web1/web/log/up": "/var/www/clients//5001",
		"/srv/sites/all":                           "/srv/sites",
		"/srv/sites/all/b/c":                       "/srv/sites//6002",
	} {
		if got := l.accountOfDir(l.dir(p), p); got != want {
			t.Errorf("%s: %s, want %s", p, got, want)
		}
	}
	for account, want := range map[string][3]string{
		"/srv/sites//6001":      {"/srv/sites", "6001", "/srv/sites//6001"},
		"/srv/sites//6001//33":  {"/srv/sites", "6001", "/srv/sites//6001"},
		"/srv/sites//./x/y//33": {"/srv/sites", "/srv/sites//./x/y", "/srv/sites//./x/y"},
		"/srv/sites//?":         {"/srv/sites", "/srv/sites//?", "/srv/sites//?"},
		"/nowhere/bob":          {"/nowhere/bob", "/nowhere/bob", "/nowhere/bob"},
	} {
		if dir, _ := splitAccount(account); dir != want[0] || someUsers.ownerOf(account) != want[1] || customer(account) != want[2] {
			t.Errorf("%s: %q %q %q", account, dir, someUsers.ownerOf(account), customer(account))
		}
	}
}

// The same with the users of real files.
func TestAccountsOfRealUsers(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("needs root")
	}
	dir, _ := filepath.EvalSymlinks(t.TempDir())
	put := func(name string, uid int) string {
		p := filepath.Join(dir, name)
		os.MkdirAll(filepath.Dir(p), 0o755)
		if strings.HasSuffix(name, "/") {
			os.MkdirAll(p, 0o755)
		} else {
			os.WriteFile(p, []byte("x"), 0o644)
		}
		if err := os.Lchown(p, uid, uid); err != nil {
			t.Fatal(err)
		}
		return p
	}
	put("clients/client1/web1/web/", 5001)
	put("clients/client2/web2/web/", 5002)
	put("clients/client3/web3/web/", 100005) // lent to 5001
	put("bob/", 1001)
	l := layout{bases: []base{{dir, baseWeb}}, users: someUsers}
	for name, c := range map[string]struct {
		uid  int
		want string
	}{
		"clients/client1/web1/web/a.php": {5001, "/clients//5001"},
		"clients/client2/web2/web/a.php": {5002, "/clients//5002"},
		"clients/client2/web2/web/b.php": {33, "/clients//5002//33"},
		"clients/client3/web3/web/a.php": {100006, "/clients//5001"},
		"clients/client3/web3/web/b.php": {7000, "/clients//5001//?"},
		"clients/c.php":                  {5003, "/clients//5003"},
		"bob/a.php":                      {33, "/bob"},
	} {
		p := put(name, c.uid)
		if got := l.accountOf(l.dir(filepath.Dir(p)), p); got != dir+c.want {
			t.Errorf("%s: %s, want %s", name, got, dir+c.want)
		}
	}
	for uid, want := range map[int]string{1001: "1001", 5001: "5001", 100005: "5001", 7000: dir + "/bob"} {
		put("bob/", uid)
		if got := someUsers.ownerOf(dir + "/bob"); got != want {
			t.Errorf("home directory of %d: %s, want %s", uid, got, want)
		}
	}
}

// changing plays a customer who gives his directory and the files in it to another of the ids lent to him all the time, and
// some files to ids of nobody.
func changing(dir string, uids map[string]uint32) func(string) (uint32, bool) {
	other := owners(uids)
	var n atomic.Uint32
	return func(p string) (uint32, bool) {
		uid, ok := other(p)
		if _, in := under(p, dir); in && uid == uids[dir] {
			if i := n.Add(1); p != dir && i%2 == 0 {
				uid = 1000000 + i
			} else {
				uid = 100000 + i%65536
			}
		}
		return uid, ok
	}
}

// swapLauncher is an engine that hangs until its time is up on a pipe, and a customer who puts pipes in the place of the
// files whenever a scan on record starts.
type swapLauncher struct {
	*fakeLauncher
	evil string // directory
	mu   sync.Mutex
	hung int
}

func (s *swapLauncher) run(ctx context.Context, j job) ([]byte, error) {
	if j.kind != "report" {
		return s.fakeLauncher.run(ctx, j)
	}
	b, _ := os.ReadFile(j.args[len(j.args)-1])
	if strings.Contains(string(b), s.evil+"/") {
		time.Sleep(300 * time.Millisecond) // the time others wait for it
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	files, _ := filepath.Glob(filepath.Join(s.evil, "*.php"))
	for _, f := range files {
		os.Rename(f, f+".kept")
		syscall.Mkfifo(f, 0o644)
	}
	defer func() {
		for _, f := range files {
			os.Rename(f+".kept", f)
		}
	}()
	for f := range strings.Lines(string(b)) {
		if st, err := os.Lstat(strings.TrimSuffix(f, "\n")); err == nil && !st.Mode().IsRegular() {
			s.hung++
			return nil, errors.New("timeout")
		}
	}
	return s.fakeLauncher.run(ctx, j)
}

// A customer who makes every scan on record of his files hang must not keep those of others off the record, also when all
// sites are below one directory and he gives his own to another id all the time.
func TestSwappedFilesInSharedDirectories(t *testing.T) {
	for name, c := range map[string]struct {
		kind baseKind
		base string
	}{"hosting panel": {baseWeb, "."}, "root of policy.toml": {baseExtra, "clients"}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			k := &fakeKernel{}
			var evil, good string
			s := &swapLauncher{}
			b := startServiceWith(t, k, func(b *serviceBench, o *Options) {
				evil, good = filepath.Join(b.home, "clients/client1/web1/web"), filepath.Join(b.home, "clients/client2/web2/web")
				os.MkdirAll(evil, 0o755)
				os.MkdirAll(good, 0o755)
				l := layout{bases: []base{{filepath.Join(b.home, c.base), c.kind}}, users: someUsers, uid: changing(evil, map[string]uint32{evil: 5001, good: 5002})}
				o.layout = func([]string) layout { return l }
				s.fakeLauncher, s.evil = b.f, evil
				o.launch = s
			})
			waitFor(t, "started", func() bool { return b.Status().State == StateOn })
			k.set("evil", evil)
			k.set("good", good)
			write := func(dir, name string) string {
				p := filepath.Join(dir, name)
				os.WriteFile(p, []byte("bad"), 0o644)
				return p
			}
			for i := range 45 {
				write(evil, fmt.Sprintf("%d.php", i))
				k.send(fanCloseWrite, "evil", fmt.Sprintf("%d.php", i))
			}
			for i := range 4 {
				p := write(good, fmt.Sprintf("shell%d.php", i))
				k.send(fanCloseWrite, "good", filepath.Base(p))
				waitFor(t, "file of the other customer", func() bool {
					b.f.mu.Lock()
					defer b.f.mu.Unlock()
					for _, l := range b.f.lists {
						if l[p] {
							return true
						}
					}
					return false
				})
				for i := range 45 {
					k.send(fanCloseWrite, "evil", fmt.Sprintf("%d.php", i))
				}
			}
			waitFor(t, "a scan that hangs", func() bool { s.mu.Lock(); defer s.mu.Unlock(); return s.hung > 0 })
			b.stop()
			<-b.done
		})
	}
}

// Many files of one customer push those of another one neither out of the report nor out of memory.
func TestMissedFilesInSharedDirectories(t *testing.T) {
	b := newPipeBench(t)
	now := time.Now()
	b.now = func() time.Time { now = now.Add(time.Second); return now }
	loud, silent := filepath.Join(b.site, "client1"), filepath.Join(b.site, "client2")
	os.MkdirAll(loud, 0o755)
	os.MkdirAll(silent, 0o755)
	for _, kind := range []baseKind{baseWeb, baseExtra} {
		clear(b.missed)
		l := layout{bases: []base{{b.site, kind}}, users: someUsers, uid: changing(loud, map[string]uint32{loud: 5001, silent: 5002, filepath.Join(loud, "up"): 33})}
		if kind == baseWeb {
			l.bases[0].path = filepath.Dir(b.site)
		}
		hit := func(dir, name string) string {
			p := filepath.Join(dir, name)
			os.MkdirAll(filepath.Dir(p), 0o755)
			os.WriteFile(p, []byte("bad"), 0o644)
			b.hits([]item{{l.accountOf(l.dir(filepath.Dir(p)), p), p}})
			return p
		}
		one := hit(silent, "a\n.php")
		for i := range 25 {
			hit(loud, fmt.Sprintf("a\n%d.php", i))
		}
		if got := b.unrecorded(); len(got) != maxNameless || !slices.Contains(got, one) {
			t.Fatalf("%d files, that of the other customer in it: %v", len(got), slices.Contains(got, one))
		}
		for i := range maxMissed + 100 {
			hit(loud, fmt.Sprintf([]string{"b\n%d.php", "up/b\n%d.php"}[i%2], i))
		}
		if got := b.unrecorded(); len(b.missed) != maxMissed || len(got) != maxNameless || !slices.Contains(got, one) {
			t.Fatalf("%d remembered, %d in the report, that of the other customer in it: %v", len(b.missed), len(got), slices.Contains(got, one))
		}
	}
}

// sharedBench is a server with the sites of two customers below one directory.
func sharedBench(t *testing.T) (s *Service, clients string, put func(name string) string) {
	s, home := walkBench(t)
	clients = filepath.Join(home, "clients")
	put = func(name string) string {
		p := filepath.Join(clients, name)
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, []byte(p), 0o644)
		return p
	}
	put("client1/web1/web/a.php")
	put("client1/web1/tmp/a.php")
	put("client2/web2/web/b.php")
	put("loose.php")
	s.lay = layout{bases: []base{{home, baseWeb}}, users: someUsers, uid: owners(map[string]uint32{
		filepath.Join(clients, "client1/web1/web"): 5001, filepath.Join(clients, "client1/web1/tmp"): 5001,
		filepath.Join(clients, "client1/web1/web/up"): 33,
		filepath.Join(clients, "client2/web2/web"):    5002, filepath.Join(clients, "loose.php"): 5003,
	})}
	return s, clients, put
}

// queued returns the files that wait, by account.
func queued(s *Service) map[string][]string {
	s.pipe.mu.Lock()
	defer s.pipe.mu.Unlock()
	out := map[string][]string{}
	for _, q := range []*queue{&s.pipe.open, &s.pipe.bulk} {
		for a, set := range q.accounts {
			for p := range set.paths {
				out[a] = append(out[a], filepath.Base(p))
			}
			slices.Sort(out[a])
		}
	}
	return out
}

func TestCatchUpOfSharedDirectories(t *testing.T) {
	s, clients, put := sharedBench(t)
	put("client1/web1/web/up/u.php")
	want := map[string][]string{
		clients + "//5001": {"a.php", "a.php"}, clients + "//5001//33": {"u.php"}, clients + "//5002": {"b.php"}, clients + "//5003": {"loose.php"},
	}
	if failed := s.sweep(t.Context(), 1, true, nil); len(failed) != 0 {
		t.Fatal(failed)
	}
	if got := queued(s); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("%v, want %v", got, want)
	}

	// Only what one customer missed.
	s.pipe.bulk = queue{}
	s.pipe.lost("x", clients+"//5001//33")
	if !slices.Equal(s.catch.accounts, []string{clients + "//5001"}) {
		t.Fatal(s.catch.accounts)
	}
	s.sweep(t.Context(), 1, false, s.catch.accounts)
	if got := queued(s); len(got) != 2 || got[clients+"//5001"] == nil || got[clients+"//5001//33"] == nil {
		t.Fatal(got)
	}

	// One with more directories than are remembered.
	s.pipe.bulk = queue{}
	uid, top := s.lay.uid, filepath.Join(clients, "many")
	s.lay.uid = func(p string) (uint32, bool) {
		if strings.HasPrefix(p, top+"/") {
			return 5004, true
		}
		return uid(p)
	}
	for i := range maxOwnWalks + 2 {
		put(fmt.Sprintf("many/%d/m.php", i))
	}
	if failed := s.sweep(t.Context(), 1, true, nil); len(failed) != 0 {
		t.Fatal(failed)
	}
	if got := queued(s); len(got) != 5 || len(got[clients+"//5004"]) != maxOwnWalks+2 || len(got[clients+"//5001"]) != 2 {
		t.Fatal(len(got), len(got[clients+"//5004"]))
	}
}

// A customer whose share of the queue is used up holds up neither the catch-up scan nor the moved directories of others.
func TestWalksInSharedDirectoriesDoNotWaitForOthers(t *testing.T) {
	s, clients, put := sharedBench(t)
	s.pipe.limit = 1 << 20
	s.pipe.bulk.add(clients+"//5001", strings.Repeat("x", 1<<19))
	ctx, cancel := context.WithCancel(t.Context())
	s.ctx = ctx
	done := make(chan struct{})
	go func() { s.sweep(ctx, 1, true, nil); close(done) }()
	has := func(account string) func() bool { return func() bool { return queued(s)[clients+account] != nil } }
	waitFor(t, "catch-up of the other customer", has("//5002"))
	select {
	case <-done:
		t.Error("the first one is not waiting")
	default:
	}

	s.pipe.mu.Lock()
	s.pipe.bulk.drop(clients + "//5002")
	s.pipe.mu.Unlock()
	for i := range maxOwnWalks + 1 {
		s.tree(filepath.Join(clients, "client1/web1/web", fmt.Sprint(i)))
	}
	put("client2/web2/web/new/n.php")
	s.tree(filepath.Join(clients, "client2/web2/web/new"))
	waitFor(t, "moved directory of the other customer", has("//5002"))
	s.pipe.mu.Lock()
	s.pipe.open.drop(clients + "//5002")
	s.pipe.mu.Unlock()
	s.tree(clients) // with all of them in it
	waitFor(t, "directory with sites of several customers", has("//5002"))
	cancel()
	<-done
	s.wg.Wait()
}

// The owner of a root from policy.toml gets two walks at most, however many directories are moved in it.
func TestWalksOfTheOwnerOfASharedDirectory(t *testing.T) {
	s, clients, put := sharedBench(t)
	s.lay = layout{bases: []base{{clients, baseExtra}}, users: someUsers, uid: owners(map[string]uint32{clients: 900})}
	s.pipe.limit = 1 << 20
	s.pipe.bulk.add(clients+"//900", strings.Repeat("x", 1<<19))
	ctx, cancel := context.WithCancel(t.Context())
	s.ctx = ctx
	for i := range 2 * walkers {
		put(fmt.Sprintf("%d/0.php", i))
		if i == 0 {
			for n := range bulkFrom + 1 {
				put(fmt.Sprintf("0/%d.php", n)) // this one waits for room
			}
		}
		s.tree(filepath.Join(clients, fmt.Sprint(i)))
	}
	waitFor(t, "all but one waiting", func() bool {
		s.walks.mu.Lock()
		defer s.walks.mu.Unlock()
		return len(s.walks.pending) == 1 && len(s.walks.pending[clients+"//900"]) == 2*walkers-1
	})
	if n := len(s.walks.open); n != 1 {
		t.Errorf("%d walks at once", n)
	}
	cancel()
	s.wg.Wait()
}

// Without /etc/subuid the names stay as few: one for the directory and one for the files in it.
func TestIdsOfNobody(t *testing.T) {
	l := testLayout()
	l.users = parseUsers([]string{"root:x:0:0:::", "web2:x:5002:5002:::"}, nil)
	l.uid = changing("/var/www/clients/client1", map[string]uint32{"/var/www/clients/client1": 5001})
	names := map[string]bool{}
	for i := range 1000 {
		p := fmt.Sprintf("/var/www/clients/client1/%d.php", i)
		names[l.accountOf(l.dir(filepath.Dir(p)), p)] = true
	}
	if len(names) != 1 || !names["/var/www/clients//./client1"] {
		t.Fatal(names)
	}
}
