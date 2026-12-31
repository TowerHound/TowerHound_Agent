package realtime

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/scanner"
)

// userEngine installs a stand-in for the engine that works in its own directory like the real one: script is its body.
func userEngine(t *testing.T, script string) (*processLauncher, string) {
	t.Helper()
	dir := t.TempDir()
	e := scanner.Engine{Dir: dir}
	for _, d := range []string{"sigs", "tmp", "sess", "pub/bob/sess", "pub/bob/tmp", "pub/bob/quar"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	os.WriteFile(filepath.Join(dir, "sigs", "list"), []byte("signatures"), 0o600)
	os.WriteFile(filepath.Join(dir, "pub", "bob", "event_log"), nil, 0o600)
	if err := os.WriteFile(e.Bin(), []byte("#!/bin/sh\ncd \"$(dirname \"$0\")\" || exit 9\n"+script), 0o750); err != nil {
		t.Fatal(err)
	}
	return newProcessLauncher(e, "/home/bob"), dir
}

func userJob(t *testing.T) job {
	return job{kind: "check", work: t.TempDir(), timeout: 10 * time.Second, nice: 5}
}

func TestProcessLauncherKeepsRunsOffTheRecord(t *testing.T) {
	l, dir := userEngine(t, `
cat sigs/list; echo " $HOME $1"
echo x > tmp/a; echo x > pub/bob/tmp/b; echo hit > pub/bob/sess/hits; echo log >> pub/bob/event_log; echo q > pub/bob/quar/q
exit 2
`)
	j := userJob(t)
	j.args, j.private, j.silent = []string{"--first"}, []string{"tmp", "sess"}, true
	out, err := l.run(t.Context(), j)
	if err != nil || string(out) != "signatures /home/bob --first\n" { // exit code 2: there are hits
		t.Fatalf("%q %v", out, err)
	}
	if b, _ := os.ReadFile(filepath.Join(j.work, "sess", "hits")); string(b) != "hit\n" {
		t.Errorf("hits: %q", b)
	}
	for _, name := range []string{"tmp/a", "pub/bob/tmp/b", "pub/bob/sess/hits"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err == nil {
			t.Errorf("%s was written to the installed engine", name)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "pub", "bob", "event_log")); len(b) != 0 {
		t.Errorf("log: %q", b)
	}
	if _, err := os.Stat(filepath.Join(dir, "pub", "bob", "quar", "q")); err != nil {
		t.Error("the quarantine is the one of the installed engine")
	}
	// The next round starts empty.
	if _, err := l.run(t.Context(), j); err != nil {
		t.Fatal(err)
	}
}

func TestProcessLauncherRecordsAReport(t *testing.T) {
	l, dir := userEngine(t, "echo s > pub/bob/sess/session.1; echo log >> pub/bob/event_log; echo t > pub/bob/tmp/t\n")
	os.Remove(filepath.Join(dir, "pub", "bob", "sess"))
	j := userJob(t)
	j.private = []string{"tmp"}
	if _, err := l.run(t.Context(), j); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]bool{"sess/session.1": true, "event_log": true, "tmp/t": false} {
		if b, _ := os.ReadFile(filepath.Join(dir, "pub", "bob", name)); (len(b) > 0) != want {
			t.Errorf("%s: %q", name, b)
		}
	}
}

func TestProcessLauncherFailures(t *testing.T) {
	l, dir := userEngine(t, "echo broken >&2; exit 1\n")
	if _, err := l.run(t.Context(), userJob(t)); err == nil || !strings.Contains(err.Error(), "broken") {
		t.Error(err)
	}
	os.RemoveAll(filepath.Join(dir, "pub", "bob"))
	if _, err := l.run(t.Context(), userJob(t)); err == nil {
		t.Error("the engine is not set up for this user")
	}
}

func TestProcessLauncherEndsTheWholeRun(t *testing.T) {
	alive := filepath.Join(t.TempDir(), "alive")
	l, _ := userEngine(t, "(while :; do echo x >> "+alive+"; sleep 0.05; done) & sleep 60\n")
	ended := func(what string) {
		t.Helper()
		before, _ := os.Stat(alive)
		time.Sleep(200 * time.Millisecond)
		after, _ := os.Stat(alive)
		if before == nil || after.Size() != before.Size() {
			t.Errorf("%s: a child is still running", what)
		}
	}
	j := userJob(t)
	j.timeout, j.silent = 300*time.Millisecond, true
	if _, err := l.run(t.Context(), j); err == nil || !strings.Contains(err.Error(), "did not finish") {
		t.Error(err)
	}
	ended("timeout")
	j.timeout = time.Minute
	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()
	if _, err := l.run(ctx, j); err == nil {
		t.Error("cancelled")
	}
	ended("cancelled")
}

func TestProcessLauncherRunsOneAtATime(t *testing.T) {
	lock := filepath.Join(t.TempDir(), "lock")
	l, _ := userEngine(t, "mkdir "+lock+" || exit 1; sleep 0.1; rmdir "+lock+"\n")
	errs := make(chan error)
	for range 4 {
		j := userJob(t)
		go func() { _, err := l.run(context.Background(), j); errs <- err }()
	}
	for range 4 {
		if err := <-errs; err != nil {
			t.Error(err)
		}
	}
}
