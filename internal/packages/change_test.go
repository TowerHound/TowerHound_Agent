package packages

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/apps"
)

// installer stands for Composer: update writes lockB, install fills the vendor directory from composer.lock.
const installer = `
echo "$@" >> "$LOG"
case "$*" in
*--no-install*) cat > composer.lock <<'E'
` + lockB + `
E
;;
*)
V="$COMPOSER_VENDOR_DIR"
mkdir -p "$V/composer" "$V/acme/lib" "$V/acme/new/database/migrations"
grep -o '"name":"acme/lib","version":"[^"]*"' "$(dirname "$COMPOSER")/composer.lock" > "$V/acme/lib/version"
echo '<?php' > "$V/acme/new/database/migrations/2027_new.php"
cp "$(dirname "$COMPOSER")/composer.lock" "$V/composer/installed.json"
case "$*" in *--no-autoloader*) ;; *) echo "$V" > "$V/autoload.php";; esac
;;
esac
`

// changeBench is a bench with an installed project and a site that serves it.
type changeBench struct {
	*bench
	home   string
	log    string
	status func() int // what the site answers
	asked  []string
	n      int
}

func newChangeBench(t *testing.T) *changeBench {
	t.Helper()
	log := filepath.Join(t.TempDir(), "composer.args")
	c := &changeBench{bench: newBench(t, phpScript(t, "80301", "LOG="+log+installer)), log: log, status: func() int { return 200 }}
	c.home = filepath.Dir(c.project)
	c.wait, c.free = time.Millisecond, func(string) int64 { return 100 << 30 }
	c.Sites = func(context.Context) []apps.Site { return []apps.Site{{Name: "shop.example", Root: c.project}} }
	c.Ask = func(_ context.Context, s apps.Site, uri string) int {
		c.asked = append(c.asked, s.Name+uri)
		return c.status()
	}
	c.install(t)
	return c
}

// install puts the packages of lockA in place.
func (c *changeBench) install(t *testing.T) {
	t.Helper()
	write(t, c.project, "composer.lock", lockA)
	write(t, c.project, "vendor/composer/installed.json", lockA)
	write(t, c.project, "vendor/composer/autoload_real.php", "<?php $loader->setClassMapAuthoritative(true);")
	write(t, c.project, "vendor/autoload.php", "<?php // old")
	write(t, c.project, "vendor/acme/lib/version", "1.0.0")
	write(t, c.project, "vendor/acme/lib/read only/file", "x")
	write(t, c.project, "vendor/.htaccess", "Deny from all")
	if err := os.MkdirAll(filepath.Join(c.project, "vendor/bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(filepath.Join(c.project, "vendor/bin/tool"))
	if err := os.Symlink("../acme/lib/version", filepath.Join(c.project, "vendor/bin/tool")); err != nil {
		t.Fatal(err)
	}
	for dir, mode := range map[string]os.FileMode{"vendor": 0o750, "vendor/acme/lib/read only": 0o555} {
		if err := os.Chmod(filepath.Join(c.project, dir), mode); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		_ = filepath.WalkDir(c.home, func(p string, d os.DirEntry, _ error) error {
			if d != nil && d.IsDir() {
				_ = os.Chmod(p, 0o700)
			}
			return nil
		})
	})
}

func id(n int) string { return fmt.Sprintf("01ARZ3NDEKTSV4RRFFQ69G%04d", n) }

func (c *changeBench) next() string { c.n++; return id(c.n) }

// preview makes a plan and returns the arguments to apply it.
func (c *changeBench) preview(t *testing.T) ApplyArgs {
	t.Helper()
	res, perr := c.Plan(t.Context(), c.next(), Args{Path: c.project, Operation: OpUpdate, Packages: []string{"acme/lib"}, PHP: "8.3"}, nil)
	if perr != nil {
		t.Fatal(perr)
	}
	return ApplyArgs{PlanID: res.PlanID, Digest: res.Digest}
}

// state is "old" or "new" when vendor and composer.lock fit together and nothing is left behind.
func (c *changeBench) state(t *testing.T) string {
	t.Helper()
	for _, dir := range []string{c.project, c.home} {
		if left, _ := filepath.Glob(filepath.Join(strings.ReplaceAll(dir, "[", "?"), ".th-*")); len(left) > 0 {
			t.Errorf("left behind: %v", left)
		}
	}
	read := func(name string) string { b, _ := os.ReadFile(filepath.Join(c.project, name)); return string(b) }
	lock, version := read("composer.lock"), read("vendor/acme/lib/version")
	if st, err := os.Stat(filepath.Join(c.project, "vendor")); err != nil || st.Mode().Perm() != 0o750 {
		t.Errorf("vendor: %v %v", st, err)
	}
	if got := read("vendor/.htaccess"); got != "Deny from all" {
		t.Errorf("vendor/.htaccess: %q", got)
	}
	switch {
	case lock == lockA && version == "1.0.0" && read("vendor/bin/tool") == "1.0.0" && read("vendor/acme/lib/read only/file") == "x":
		return "old"
	case strings.TrimSpace(lock) == lockB && strings.Contains(version, "1.0.1"):
		return "new"
	}
	return fmt.Sprintf("mixed: lock %.60q, version %q", lock, version)
}

func TestApplyAndRollback(t *testing.T) {
	c := newChangeBench(t)
	a := c.preview(t)
	a.Check = "/login?x=1"
	change := c.next()
	res, perr := c.Apply(t.Context(), change, a, nil)
	if perr != nil {
		t.Fatal(perr)
	}
	if got := c.state(t); got != "new" {
		t.Fatal(got)
	}
	if res.ChangeID != change || res.Unchecked != "" || !res.Migrations || res.BackupUntil < time.Now().Add(13*24*time.Hour).Unix() || len(res.Pages) != 2 ||
		res.Pages[0].Before != 200 || res.Pages[0].After != 200 || res.Pages[1].Path != "/login?x=1" {
		t.Errorf("%+v", res)
	}
	args, _ := os.ReadFile(c.log)
	lines := strings.Split(strings.TrimSpace(string(args)), "\n")
	if len(lines) != 3 || !strings.Contains(lines[1], "--no-autoloader") || !strings.Contains(lines[2], "--classmap-authoritative") || strings.Contains(lines[1], "--no-dev") {
		t.Errorf("Composer: %q", lines)
	}
	for _, l := range lines[1:] {
		if !strings.Contains(l, "--no-plugins --no-scripts") || !strings.Contains(l, "--working-dir="+c.project) {
			t.Errorf("Composer: %q", l)
		}
	}
	// What is stored is for root only.
	for _, f := range []string{"", "change.json", "before.lock", "after.lock", "output.log", backupName} {
		if st, err := os.Stat(filepath.Join(c.changes(), change, f)); err != nil || st.Mode().Perm()&0o077 != 0 {
			t.Errorf("%s: %v %v", f, st, err)
		}
	}

	// And back. Every change of the project in between makes the backup useless.
	write(t, c.project, "composer.lock", lockB+" ")
	if _, perr := c.Rollback(t.Context(), c.next(), RollbackArgs{ChangeID: change}); code(perr) != CodeChanged {
		t.Errorf("rollback over another lock file: %v", perr)
	}
	write(t, c.project, "composer.lock", lockB+"\n")
	res, perr = c.Rollback(t.Context(), c.next(), RollbackArgs{ChangeID: change})
	if perr != nil {
		b, _ := os.ReadFile(filepath.Join(c.changes(), id(c.n), "output.log"))
		t.Fatalf("%v\n%s", perr, b)
	}
	if got := c.state(t); got != "old" {
		t.Error(got)
	}
	if res.BackupUntil != 0 || res.Migrations {
		t.Errorf("%+v", res)
	}
	if st, err := os.Stat(filepath.Join(c.project, "vendor/acme/lib/read only")); err != nil || st.Mode().Perm() != 0o555 {
		t.Errorf("mode of a directory: %v %v", st, err)
	}
	if _, perr := c.Rollback(t.Context(), c.next(), RollbackArgs{ChangeID: change}); code(perr) != CodeBackupGone {
		t.Errorf("a second rollback: %v", perr)
	}
}

// TestApplyStale: what is applied is exactly what was shown.
func TestApplyStale(t *testing.T) {
	c := newChangeBench(t)
	a := c.preview(t)
	dir := filepath.Join(c.Dir, a.PlanID)
	lock, _ := os.ReadFile(filepath.Join(dir, "composer.lock"))
	body, _ := os.ReadFile(filepath.Join(dir, "plan.json"))
	try := func(name string, a ApplyArgs) {
		t.Helper()
		if _, perr := c.Apply(t.Context(), c.next(), a, nil); code(perr) != CodeStale {
			t.Errorf("%s: %v", name, perr)
		}
		_ = os.WriteFile(filepath.Join(dir, "composer.lock"), lock, 0o600)
		_ = os.WriteFile(filepath.Join(dir, "plan.json"), body, 0o600)
		write(t, c.project, "composer.lock", lockA)
		write(t, c.project, "composer.json", `{"require":{"acme/lib":"^1.0"},"config":{"vendor-dir":"vendor","policy":false},"scripts":{"post-update-cmd":"evil"}}`)
	}
	try("another digest", ApplyArgs{a.PlanID, digest([]byte("x")), ""})
	try("no such plan", ApplyArgs{id(99), a.Digest, ""})
	try("a path as id", ApplyArgs{"../changes", a.Digest, ""})
	_ = os.WriteFile(filepath.Join(dir, "composer.lock"), []byte(lockA), 0o600)
	try("another lock file in the plan", a)
	_ = os.WriteFile(filepath.Join(dir, "plan.json"), []byte(strings.Replace(string(body), "8.3", "8.2", 1)), 0o600)
	try("another plan", a)
	write(t, c.project, "composer.lock", lockA+" ")
	try("composer.lock changed", a)
	write(t, c.project, "composer.json", `{"require":{}}`)
	try("composer.json changed", a)
	var p plan
	_ = json.Unmarshal(body, &p)
	p.CreatedAt, p.ExpiresAt = p.CreatedAt-7200, p.ExpiresAt-7200
	old, _ := json.Marshal(p)
	_ = os.WriteFile(filepath.Join(dir, "plan.json"), old, 0o600)
	try("too old", ApplyArgs{a.PlanID, digest(old), ""})
	if got := c.state(t); got != "old" {
		t.Error(got)
	}
	// Nothing of this counts as an update.
	if _, err := os.Stat(c.limitsFile()); err == nil {
		t.Error("a refused update was counted")
	}
	// composer.lock can also change while the packages are prepared.
	c.box.around = func(w *worker, run func() int) int {
		if w.job.Step == stepPlace {
			write(t, c.project, "composer.lock", lockA+"  ")
		}
		return run()
	}
	if _, perr := c.Apply(t.Context(), c.next(), a, nil); code(perr) != CodeStale {
		t.Errorf("changed during the preparation: %v", perr)
	}
	if b, _ := os.ReadFile(filepath.Join(c.project, "vendor/acme/lib/version")); string(b) != "1.0.0" {
		t.Error("vendor was replaced")
	}
}

// TestBrokenSite: the earlier packages come back by themselves, even when nothing more can be stored or counted.
func TestBrokenSite(t *testing.T) {
	c := newChangeBench(t)
	c.status = func() int {
		if b, _ := os.ReadFile(filepath.Join(c.project, "vendor/acme/lib/version")); strings.Contains(string(b), "1.0.1") {
			return 500
		}
		return 302
	}
	now := time.Now()
	for i := range dailyServer - 1 {
		if perr := take(c.limitsFile(), id(1000+i), fmt.Sprint("/p", i), now); perr != nil {
			t.Fatal(perr)
		}
	}
	res, perr := c.Apply(t.Context(), c.next(), c.preview(t), nil)
	if code(perr) != CodeRolledBack || res == nil || len(res.Pages) != 1 || res.Pages[0].Before != 302 || res.Pages[0].After != 500 || res.Pages[0].Restored != 302 {
		t.Fatalf("%+v %v", res, perr)
	}
	if got := c.state(t); got != "old" {
		t.Error(got)
	}
	if left, _ := filepath.Glob(filepath.Join(c.changes(), "*", backupName)); len(left) > 0 {
		t.Errorf("a backup nobody needs: %v", left)
	}
	if _, perr := c.Apply(t.Context(), c.next(), c.preview(t), nil); code(perr) != CodeDailyLimit {
		t.Errorf("update 21: %v", perr)
	}
}

// TestBusySite: one failure is no broken site, and a site that was broken before cannot be broken by the update.
func TestBusySite(t *testing.T) {
	c := newChangeBench(t)
	answers := []int{200, 503, 200, 200}
	c.status = func() int { s := answers[0]; answers = answers[1:]; return s }
	if _, perr := c.Apply(t.Context(), c.next(), c.preview(t), nil); perr != nil || c.state(t) != "new" {
		t.Errorf("%v", perr)
	}
	c = newChangeBench(t)
	c.status = func() int { return 500 }
	res, perr := c.Apply(t.Context(), c.next(), c.preview(t), nil)
	if perr != nil || c.state(t) != "new" || res.Pages[0].Before != 500 || res.Pages[0].After != 500 {
		t.Errorf("%+v %v", res, perr)
	}
}

// stopped is the panic that stands for the end of the agent's process.
type stopped struct{}

// TestStoppedAtEveryStep ends the agent before, in the middle of and after every run of the worker and starts it again. The
// site has one set of packages or the other, complete, and nothing is left behind.
func TestStoppedAtEveryStep(t *testing.T) {
	for _, kind := range []string{"update", "broken site", "rollback", "no vendor"} {
		for _, when := range []string{"before", "middle", "after"} {
			for at := 1; ; at++ {
				name := fmt.Sprintf("%s, %s run %d", kind, when, at)
				c := newChangeBench(t)
				a := c.preview(t)
				change := c.next()
				if kind == "rollback" {
					if _, perr := c.Apply(t.Context(), change, a, nil); perr != nil {
						t.Fatal(name, perr)
					}
				}
				if kind == "broken site" {
					c.status = func() int {
						if b, _ := os.ReadFile(filepath.Join(c.project, "vendor/acme/lib/version")); strings.Contains(string(b), "1.0.1") {
							return 500
						}
						return 200
					}
				}
				if kind == "no vendor" {
					_ = os.Chmod(filepath.Join(c.project, "vendor/acme/lib/read only"), 0o700)
					_ = os.RemoveAll(filepath.Join(c.project, "vendor"))
				}
				runs, last := 0, ""
				c.box.around = func(w *worker, run func() int) int {
					if runs++; runs != at {
						return run()
					}
					last = w.job.Step
					switch when {
					case "middle":
						switch w.job.Step {
						case stepPlace:
							if w.job.Swap {
								if err := w.swap(w.vendor()); err != nil {
									t.Fatal(name, err)
								}
							}
						case stepInstall:
							write(t, w.job.Stage, "half/file", "x")
						case stepRemove:
							_ = os.Remove(filepath.Join(w.job.Stage, "autoload.php"))
						}
					case "after":
						run()
					}
					panic(stopped{})
				}
				if !stops(func() {
					if kind == "rollback" {
						_, _ = c.Rollback(t.Context(), c.next(), RollbackArgs{ChangeID: change})
					} else {
						_, _ = c.Apply(t.Context(), c.next(), a, nil)
					}
				}) {
					if at < 5 {
						t.Errorf("%s: only %d steps", kind, at-1)
					}
					break
				}
				name += " (" + last + ")"
				c.box.around = nil
				// The next process of the agent.
				next := &Planner{Dir: c.Dir, Composer: c.Composer, Root: c.Root, sandbox: c.box, Scanner: c.Scanner, Sites: c.Sites, OwnAddrs: c.OwnAddrs,
					Ask: c.Ask, Log: slog.New(slog.DiscardHandler), wait: c.wait, free: c.free}
				list, pending := next.Recover(t.Context())
				if pending || len(list) != 1 {
					t.Errorf("%s: %+v, pending %v", name, list, pending)
					continue
				}
				if kind == "no vendor" {
					_, err := os.Stat(filepath.Join(c.project, "vendor"))
					lock, _ := os.ReadFile(filepath.Join(c.project, "composer.lock"))
					left, _ := filepath.Glob(filepath.Join(c.project, ".th-*"))
					stays := list[0].Err == nil
					if stays != (err == nil) || stays == (string(lock) == lockA) || len(left) > 0 {
						t.Errorf("%s: vendor %v, left %v, %v", name, err, left, list[0].Err)
					}
					continue
				}
				want, undone := "old", list[0].Err != nil
				if undone == (kind == "rollback") {
					want = "new"
				}
				if got := c.state(t); got != want {
					t.Errorf("%s: %s, want %s (%v)", name, got, want, list[0].Err)
				}
				if kind == "rollback" {
					// The backup is used up with the rollback and stays without it.
					was, err := readRecord(filepath.Join(c.changes(), change))
					_, backup := os.Stat(filepath.Join(c.changes(), change, backupName))
					if err != nil || (was.State == stateReverted) == undone || (backup == nil) != undone {
						t.Errorf("%s: the update is %q, backup %v", name, was.State, backup)
					}
				}
				if kind == "broken site" && !undone {
					t.Errorf("%s: the broken packages stay", name)
				}
				if again, pending := next.Recover(t.Context()); len(again) > 0 || pending {
					t.Errorf("%s: recovered twice: %v", name, again)
				}
			}
		}
	}
}

func stops(fn func()) (yes bool) {
	defer func() {
		if r := recover(); r != nil {
			if _, yes = r.(stopped); !yes {
				panic(r)
			}
		}
	}()
	fn()
	return false
}

// TestUndoOverAnotherLock: when composer.lock was changed by hand after the swap, nothing is thrown away.
func TestUndoOverAnotherLock(t *testing.T) {
	c := newChangeBench(t)
	first := true
	c.status = func() int {
		if first {
			first = false
			return 200
		}
		write(t, c.project, "composer.lock", "{}")
		return 500
	}
	_, perr := c.Apply(t.Context(), c.next(), c.preview(t), nil)
	if code(perr) != CodeUndoFailed {
		t.Fatal(perr)
	}
	old, _ := filepath.Glob(filepath.Join(strings.ReplaceAll(c.project, "[", "?"), ".th-*/acme/lib/version"))
	if len(old) != 1 {
		t.Error("the earlier packages are gone")
	}
}

// TestFailedUndo: the agent tries again to put the earlier packages back, but not when somebody repaired the site or a day later.
func TestFailedUndo(t *testing.T) {
	for name, try := range map[string]struct {
		works bool // the site works with the new packages by now
		fits  bool // composer.lock is again one of the two
		age   time.Duration
		want  string // the packages in place
		left  int    // earlier packages in the project
	}{
		"still broken, lock file as before":     {fits: true, want: "old"},
		"repaired with the new packages":        {works: true, fits: true, want: "new"},
		"repaired with another lock file":       {works: true, want: "new"},
		"broken for ten days":                   {fits: true, age: 240 * time.Hour, want: "new", left: 1},
		"broken for ten days, other lock file":  {age: 240 * time.Hour, want: "new", left: 1},
		"works and is ten days old":             {works: true, fits: true, age: 240 * time.Hour, want: "new"},
		"still broken with the other lock file": {want: "pending", left: 1},
	} {
		t.Run(name, func(t *testing.T) {
			c := newChangeBench(t)
			version := func() string {
				b, _ := os.ReadFile(filepath.Join(c.project, "vendor/acme/lib/version"))
				if strings.Contains(string(b), "1.0.1") {
					return "new"
				}
				return "old"
			}
			c.status = func() int {
				if version() == "old" {
					return 200
				}
				write(t, c.project, "composer.lock", "{}")
				return 500
			}
			change := c.next()
			_, perr := c.Apply(t.Context(), change, c.preview(t), nil)
			if code(perr) != CodeUndoFailed || strings.Contains(perr.Message, "are back") {
				t.Fatal(perr)
			}
			c.status = func() int {
				if try.works || version() == "old" {
					return 200
				}
				return 500
			}
			if try.fits {
				write(t, c.project, "composer.lock", lockB+"\n")
			}
			age(t, c, change, try.age)

			list, pending := c.Recover(t.Context())
			left, _ := filepath.Glob(filepath.Join(strings.ReplaceAll(c.project, "[", "?"), ".th-*"))
			if len(left) != try.left {
				t.Errorf("left: %v", left)
			}
			if try.want == "pending" {
				if !pending || version() != "new" {
					t.Errorf("%+v, pending %v, %s", list, pending, version())
				}
				return
			}
			if pending || len(list) != 1 || list[0].Err == nil || version() != try.want {
				t.Fatalf("%+v, pending %v, %s", list, pending, version())
			}
			if again, pending := c.Recover(t.Context()); len(again) > 0 || pending {
				t.Errorf("tried again: %+v", again)
			}
			if _, err := os.Stat(filepath.Join(c.changes(), change, backupName)); (err == nil) != (try.want == "new") {
				t.Errorf("backup: %v", err)
			}
		})
	}
}

// TestOtherPageStillBroken: the home page works, the address the person named does not. That is no repaired site.
func TestOtherPageStillBroken(t *testing.T) {
	for _, away := range []bool{false, true} {
		c := newChangeBench(t)
		broken := func() bool {
			b, _ := os.ReadFile(filepath.Join(c.project, "vendor/acme/lib/version"))
			return strings.Contains(string(b), "1.0.1")
		}
		spoil := !away
		c.Ask = func(_ context.Context, _ apps.Site, uri string) int {
			if uri != "/login" || !broken() {
				return 200
			}
			if spoil {
				write(t, c.project, "composer.lock", "{}")
			}
			return 500
		}
		a, change := c.preview(t), c.next()
		a.Check = "/login"
		if away {
			c.box.around = func(w *worker, run func() int) int {
				if code := run(); w.job.Step != stepPlace {
					return code
				}
				panic(stopped{})
			}
			if !stops(func() { _, _ = c.Apply(t.Context(), change, a, nil) }) {
				t.Fatal("not stopped")
			}
			c.box.around = nil
			c.Planner.mu = sync.Mutex{}
			age(t, c, change, 48*time.Hour)
		} else {
			if _, perr := c.Apply(t.Context(), change, a, nil); code(perr) != CodeUndoFailed {
				t.Fatal(perr)
			}
			// The lock file is still another one: nothing can be put back, and nothing may be deleted.
			spoil = false
			if list, pending := c.Recover(t.Context()); !pending || len(list) > 0 {
				t.Errorf("%+v, pending %v", list, pending)
			}
			if old, _ := filepath.Glob(filepath.Join(strings.ReplaceAll(c.project, "[", "?"), ".th-*/acme/lib/version")); len(old) != 1 {
				t.Error("the earlier packages are gone")
			}
			write(t, c.project, "composer.lock", lockB+"\n")
		}
		if list, pending := c.Recover(t.Context()); pending || len(list) != 1 || list[0].Err == nil || c.state(t) != "old" {
			t.Errorf("away %v: %+v, pending %v, %s", away, list, pending, c.state(t))
		}
	}
}

// TestOnlyLockLeft: vendor is the earlier one again, but composer.lock cannot be written. The message must not send anybody to
// the directory with the new packages.
func TestOnlyLockLeft(t *testing.T) {
	for _, later := range []time.Duration{0, 48 * time.Hour} {
		c := newChangeBench(t)
		c.status = func() int {
			if b, _ := os.ReadFile(filepath.Join(c.project, "vendor/acme/lib/version")); strings.Contains(string(b), "1.0.1") {
				return 500
			}
			return 200
		}
		c.box.around = func(w *worker, run func() int) int {
			if w.job.Step == stepPlace && !w.job.Carry {
				write(t, w.lockTemp(), "in the way", "x")
			}
			return run()
		}
		change := c.next()
		_, perr := c.Apply(t.Context(), change, c.preview(t), nil)
		if code(perr) != CodeUndoFailed || !strings.Contains(perr.Message, onlyLock) || strings.Contains(perr.Message, ".th-") {
			t.Fatal(perr)
		}
		if later == 0 {
			c.box.around = nil
			_ = os.RemoveAll(c.lockTemps(t))
		}
		age(t, c, change, later)
		list, pending := c.Recover(t.Context())
		if pending || len(list) != 1 || list[0].Err == nil {
			t.Fatalf("%+v, pending %v", list, pending)
		}
		if later == 0 {
			if got := c.state(t); got != "old" {
				t.Error(got)
			}
			continue
		}
		version, _ := os.ReadFile(filepath.Join(c.project, "vendor/acme/lib/version"))
		left, _ := filepath.Glob(filepath.Join(strings.ReplaceAll(c.project, "[", "?"), ".th-*"))
		if string(version) != "1.0.0" || len(left) > 0 || !strings.Contains(list[0].Err.Message, onlyLock) {
			t.Errorf("version %s, left %v, %v", version, left, list[0].Err)
		}
	}
}

// lockTemps is the unfinished composer.lock of a change.
func (c *changeBench) lockTemps(t *testing.T) string {
	t.Helper()
	found, _ := filepath.Glob(filepath.Join(strings.ReplaceAll(c.project, "[", "?"), ".th-*.lock"))
	if len(found) != 1 {
		t.Fatal(found)
	}
	return found[0]
}

// age makes a change older.
func age(t *testing.T, c *changeBench, change string, by time.Duration) {
	t.Helper()
	rec, err := readRecord(filepath.Join(c.changes(), change))
	if err != nil {
		t.Fatal(err)
	}
	rec.At -= int64(by.Seconds())
	if perr := rec.save(rec.State); perr != nil {
		t.Fatal(perr)
	}
}

// TestStoppedForDays: the agent stopped right after the swap. Days later a site that works keeps the new packages.
func TestStoppedForDays(t *testing.T) {
	for works, want := range map[bool]string{true: "new", false: "old"} {
		c := newChangeBench(t)
		a, change := c.preview(t), c.next()
		c.box.around = func(w *worker, run func() int) int {
			code := run()
			if w.job.Step == stepPlace {
				panic(stopped{})
			}
			return code
		}
		if !stops(func() { _, _ = c.Apply(t.Context(), change, a, nil) }) {
			t.Fatal("not stopped")
		}
		c.box.around = nil
		c.Planner.mu = sync.Mutex{}
		c.status = func() int {
			if works {
				return 200
			}
			return 500
		}
		age(t, c, change, 48*time.Hour)
		list, pending := c.Recover(t.Context())
		if pending || len(list) != 1 || (list[0].Err == nil) != works || c.state(t) != want {
			t.Fatalf("site works %v: %+v, pending %v, %s", works, list, pending, c.state(t))
		}
		if works {
			if list[0].Outcome.BackupUntil == 0 {
				t.Error("no backup")
			}
			if _, perr := c.Rollback(t.Context(), c.next(), RollbackArgs{ChangeID: change}); perr != nil || c.state(t) != "old" {
				t.Errorf("rollback: %v", perr)
			}
		}
	}
}

// TestRollbackNeedsSpace: the worker reads a copy of the backup.
func TestRollbackNeedsSpace(t *testing.T) {
	c := newChangeBench(t)
	change := c.next()
	if _, perr := c.Apply(t.Context(), change, c.preview(t), nil); perr != nil {
		t.Fatal(perr)
	}
	free := c.free
	c.free = func(dir string) int64 {
		if strings.HasPrefix(dir, c.Dir) {
			return freeRollback
		}
		return free(dir)
	}
	if _, perr := c.Rollback(t.Context(), c.next(), RollbackArgs{ChangeID: change}); code(perr) != CodeDiskFull || c.state(t) != "new" {
		t.Errorf("%v, %s", perr, c.state(t))
	}
	c.free = free
	if _, perr := c.Rollback(t.Context(), c.next(), RollbackArgs{ChangeID: change}); perr != nil || c.state(t) != "old" {
		t.Errorf("%v, %s", perr, c.state(t))
	}
}

// TestRollbackKeepsWhatWasAdded: what somebody put into vendor after the update is in no backup.
func TestRollbackKeepsWhatWasAdded(t *testing.T) {
	c := newChangeBench(t)
	change := c.next()
	if _, perr := c.Apply(t.Context(), change, c.preview(t), nil); perr != nil {
		t.Fatal(perr)
	}
	for file, name := range map[string]string{"own/code/a.txt": "own/code", "own/notes.txt": "own/notes.txt", "Shell.PHP": "vendor/shell.php"} {
		write(t, c.project, "vendor/"+file, "x")
		_, perr := c.Rollback(t.Context(), c.next(), RollbackArgs{ChangeID: change})
		if code(perr) != CodeVendorOwn || !slices.Equal(perr.Packages, []string{name}) {
			t.Errorf("%s: %+v", file, perr)
		}
		if c.state(t) != "new" {
			t.Error(c.state(t))
		}
		_ = os.RemoveAll(filepath.Join(c.project, "vendor", strings.Split(file, "/")[0]))
	}
	write(t, c.project, "vendor/.gitignore", "*")
	if _, perr := c.Rollback(t.Context(), c.next(), RollbackArgs{ChangeID: change}); perr != nil || c.state(t) != "old" {
		t.Fatalf("%v", perr)
	}
	if b, _ := os.ReadFile(filepath.Join(c.project, "vendor/.gitignore")); string(b) != "*" {
		t.Error("a small file was not taken over")
	}
}

func TestLooseFiles(t *testing.T) {
	dir := t.TempDir()
	for _, f := range []string{"autoload.php", ".htaccess", "README.md", "phpinfo.txt", "acme/lib/a.php"} {
		write(t, dir, f, "x")
	}
	if got := looseFiles(dir); len(got) > 0 {
		t.Errorf("%v", got)
	}
	want := []string{"vendor/.user.ini", "vendor/a.php", "vendor/b.php5", "vendor/c.phtml", "vendor/d.php.jpg", "vendor/dump.sql", "vendor/e.phar", "vendor/link"}
	for _, f := range []string{".user.ini", "a.php", "b.php5", "c.pHtml", "d.php.jpg", "e.phar"} {
		write(t, dir, f, "x")
	}
	write(t, dir, "dump.sql", strings.Repeat("x", maxCarrySize+1))
	if err := os.Symlink("/etc", filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	if got := looseFiles(dir); !slices.Equal(got, want) {
		t.Errorf("%v", got)
	}
	to := t.TempDir()
	if err := carry(dir, to); err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(to)
	if len(entries) != 3 {
		t.Errorf("taken over: %v", entries)
	}
}

func TestRefused(t *testing.T) {
	for name, try := range map[string]struct {
		change func(t *testing.T, c *changeBench)
		want   string
	}{
		"sparse file of 200 GB": {func(t *testing.T, c *changeBench) {
			f, err := os.Create(filepath.Join(c.project, "vendor/acme/lib/huge"))
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			if err := f.Truncate(200 << 30); err != nil {
				t.Skip(err)
			}
		}, CodeTooLarge},
		"package put there by hand":     {func(t *testing.T, c *changeBench) { write(t, c.project, "vendor/own/code/a.php", "<?php") }, CodeVendorOwn},
		"PHP file at the top of vendor": {func(t *testing.T, c *changeBench) { write(t, c.project, "vendor/shell.php", "<?php") }, CodeVendorOwn},
		"no space for the backup": {func(_ *testing.T, c *changeBench) {
			c.free = func(dir string) int64 {
				if strings.HasPrefix(dir, c.Dir) {
					return 5 << 30
				}
				return 100 << 30
			}
		}, CodeDiskFull},
		"no space for the backup to grow": {func(_ *testing.T, c *changeBench) {
			c.free = func(dir string) int64 {
				if strings.HasPrefix(dir, c.Dir) {
					return 5<<30 + 10
				}
				return 100 << 30
			}
		}, CodeDiskFull},
		"no space for the project": {func(_ *testing.T, c *changeBench) { c.free = func(string) int64 { return 1 << 29 } }, CodeDiskFull},
		"deployed with git":        {func(t *testing.T, c *changeBench) { write(t, c.project, ".git/HEAD", "x") }, CodeDeployed},
		"other packages than planned": {func(t *testing.T, c *changeBench) {
			c.box.around = func(w *worker, run func() int) int {
				code := run()
				if w.job.Step == stepAutoload {
					write(t, w.job.Stage, "composer/installed.json", strings.Replace(lockB, "1.0.1", "6.6.6", 1))
				}
				return code
			}
		}, CodeFailed},
		"backup that does not end": {func(_ *testing.T, c *changeBench) {
			c.free = func(string) int64 { return 5<<30 + 1<<20 }
			c.box.endless = true
		}, CodeDiskFull},
		"directory of the new packages replaced": {func(t *testing.T, c *changeBench) {
			c.box.around = func(w *worker, run func() int) int {
				code := run()
				if w.job.Step == stepOpen {
					_ = os.RemoveAll(w.job.Stage)
					_ = os.Symlink("/etc", w.job.Stage)
				}
				return code
			}
		}, CodeChanged},
	} {
		t.Run(name, func(t *testing.T) {
			c := newChangeBench(t)
			a := c.preview(t)
			try.change(t, c)
			change := c.next()
			_, perr := c.Apply(t.Context(), change, a, nil)
			if code(perr) != try.want {
				t.Fatalf("%v, want %s", perr, try.want)
			}
			if got := c.state(t); got != "old" {
				t.Error(got)
			}
			if left, _ := filepath.Glob(filepath.Join(c.changes(), "*", backupName)); len(left) > 0 {
				t.Errorf("backup left: %v", left)
			}
			if name == "package put there by hand" && !slices.Equal(perr.Packages, []string{"own/code"}) {
				t.Errorf("names: %v", perr.Packages)
			}
		})
	}
}

func TestDailyLimit(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "state", "limits.json")
	now := time.Now()
	n := 0
	ask := func(path string, at time.Time) string { n++; return code(take(file, id(n), path, at)) }
	for range dailyProject {
		if got := ask("/a", now); got != "" {
			t.Fatal(got)
		}
	}
	if got := ask("/a", now); got != CodeDailyLimit {
		t.Errorf("project: %q", got)
	}
	if got := code(take(file, id(1), "/z", now)); got != CodeDailyLimit {
		t.Errorf("the same command twice: %q", got)
	}
	for i := range dailyServer - dailyProject {
		if got := ask(fmt.Sprint("/p", i), now); got != "" {
			t.Fatal(i, got)
		}
	}
	// Neither a clock that is turned back nor one a little ahead frees anything.
	for _, at := range []time.Time{now, now.Add(23 * time.Hour), now.Add(-48 * time.Hour)} {
		if got := ask("/new", at); got != CodeDailyLimit {
			t.Errorf("server, %v: %q", at.Sub(now), got)
		}
	}
	if got := ask("/a", now.Add(dailyTime+time.Second)); got != "" {
		t.Errorf("a day later: %q", got)
	}
	// Who cannot count refuses.
	if err := os.WriteFile(file, []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := ask("/a", now); got != CodeDailyLimit {
		t.Errorf("a broken file: %q", got)
	}
	_ = os.Remove(file)
	if err := os.Chmod(filepath.Dir(file), 0o500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(filepath.Dir(file), 0o700)
	if got := ask("/a", now); got != CodeDailyLimit {
		t.Errorf("a directory that cannot be written: %q", got)
	}
}

// TestPruneChanges: three backups of a project, two weeks, and never one of a change that is not finished.
func TestPruneChanges(t *testing.T) {
	p := &Planner{Dir: t.TempDir()}
	now := time.Now()
	add := func(n int, path, state string, age time.Duration, backup bool) {
		dir := filepath.Join(p.changes(), id(n))
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		r := &record{V: 1, ID: id(n), Path: path, At: now.Add(-age).Unix(), Stage: stageName(), dir: dir}
		if perr := r.save(state); perr != nil {
			t.Fatal(perr)
		}
		if backup {
			write(t, dir, backupName, "x")
		}
	}
	for i := 1; i <= 5; i++ {
		add(i, "/a", stateDone, time.Duration(i)*time.Hour, true)
	}
	add(6, "/b", stateDone, 15*24*time.Hour, true)
	add(7, "/b", statePlacing, 15*24*time.Hour, true)
	add(8, "/b", stateFailed, time.Hour, false)
	p.Prune(now)
	var left []string
	entries, _ := os.ReadDir(p.changes())
	for _, e := range entries {
		left = append(left, e.Name())
	}
	if want := []string{id(1), id(2), id(3), id(7), id(8)}; !slices.Equal(left, want) {
		t.Errorf("%v, want %v", left, want)
	}
}

func TestPages(t *testing.T) {
	status := map[string]int{"www.shop.example/": 301, "shop.example/": 200, "multi.example/my%20shop%20100%25/": 404, "blog.example/": 0}
	p := &Planner{Ask: func(_ context.Context, s apps.Site, uri string) int { return status[s.Name+uri] }}
	pr := &project{Project: &apps.Project{Path: "/home/bob/my shop 100%"}, sites: []apps.Site{
		{Name: "www.shop.example", Root: "/home/bob/my shop 100%/public"}, {Name: "shop.example", Root: "/home/bob/my shop 100%/public"},
		{Name: "multi.example", Root: "/home/bob"}, {Name: "other.example", Root: "/home/eve"}, {Name: "blog.example", Root: "/home/bob/my shop 100%"},
	}}
	got := ""
	for _, pg := range p.pages(t.Context(), pr, "") {
		got += fmt.Sprintf("%s%s=%d ", pg.Host, pg.Path, pg.Before)
	}
	if got != "shop.example/=200 multi.example/my shop 100%/=404 blog.example/=0 " {
		t.Error(got)
	}
}

func TestFrozenOPcache(t *testing.T) {
	root := t.TempDir()
	o := &Owner{Name: "bob"}
	if frozen(root, "8.3", o) {
		t.Error("without any file")
	}
	write(t, root, "etc/php/8.3/fpm/conf.d/10-opcache.ini", "; opcache.validate_timestamps=1\nopcache.validate_timestamps = 0\n")
	if !frozen(root, "8.3", o) || frozen(root, "8.2", o) {
		t.Error("php.ini")
	}
	write(t, root, "etc/php/8.3/fpm/pool.d/bob.conf", "[bob]\nuser = bob\nphp_admin_value[opcache.validate_timestamps] = 1\n")
	if frozen(root, "8.3", o) {
		t.Error("the pool has the last word")
	}
	write(t, root, "etc/php/8.3/fpm/pool.d/eve.conf", "[eve]\nuser = eve\nphp_admin_flag[opcache.validate_timestamps] = off\n")
	if frozen(root, "8.3", o) {
		t.Error("the pool of another user")
	}
}

func TestLoaderOf(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "composer/autoload_psr4.php", "<?php return array('A\\\\' => array($vendorDir . '/acme/a/src'), 'App\\\\' => array($baseDir . '/app'));")
	write(t, dir, "composer/autoload_classmap.php", "<?php return array('Composer\\\\InstalledVersions' => $vendorDir . '/composer/InstalledVersions.php');")
	write(t, dir, "composer/autoload_real.php", "<?php")
	if l := loaderOf(dir); l != (loader{}) {
		t.Errorf("%+v", l)
	}
	write(t, dir, "composer/autoload_classmap.php", "<?php return array('A\\\\X' => $vendorDir . '/acme/a/src/X.php');")
	write(t, dir, "composer/autoload_real.php", "<?php $loader->setApcuPrefix('x');")
	if l := loaderOf(dir); l != (loader{Optimize: true, APCu: true}) {
		t.Errorf("%+v", l)
	}
}

func TestValidCheck(t *testing.T) {
	for s, want := range map[string]bool{"/": true, "/login?a=b&c=%20": true, "//evil.example/": false, "http://evil.example/": false, "login": false,
		"/a b": false, "/a\r\nHost: x": false, "/a#b": false, "": false, "/" + strings.Repeat("a", 500): false} {
		if ValidCheck(s) != want {
			t.Errorf("%.40q: %v", s, !want)
		}
	}
}
