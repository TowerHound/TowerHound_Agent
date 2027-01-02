package unitio

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestFiles(t *testing.T) {
	parent := filepath.Join(t.TempDir(), "units")
	for range 2 { // the second time over what a stopped agent left behind
		f, err := New(parent, "a", strings.NewReader("question"))
		if err != nil {
			t.Fatal(err)
		}
		args := strings.Join(f.Args(), " ")
		for _, want := range []string{"StandardInput=file:" + parent + "/a/in", "StandardOutput=file:" + parent + "/a/out", "StandardError=file:" + parent + "/a/log"} {
			if !strings.Contains(args, want) {
				t.Errorf("no %s in %s", want, args)
			}
		}
		if b, err := os.ReadFile(f.path("in")); err != nil || string(b) != "question" {
			t.Errorf("%q %v", b, err)
		}
		if b, err := os.ReadFile(f.path("out")); err != nil || len(b) != 0 {
			t.Errorf("an old answer is still there: %q %v", b, err)
		}
		for _, name := range []string{"", "in", "out", "log"} {
			if st, err := os.Stat(f.path(name)); err != nil || st.Mode().Perm()&0o077 != 0 {
				t.Errorf("%q: others can read it: %v %v", name, st.Mode(), err)
			}
		}
		write(t, f, "out", "answer")
		write(t, f, "log", "warning")
		var out, log bytes.Buffer
		if err := f.Copy(&out, 100, &log); err != nil || out.String() != "answer" || log.String() != "warning" {
			t.Errorf("%q %q %v", &out, &log, err)
		}
	}
	old, young := filepath.Join(parent, "old"), filepath.Join(parent, "young")
	for _, dir := range []string{old, young} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chtimes(old, time.Time{}, time.Now().Add(-leftover-time.Minute)); err != nil {
		t.Fatal(err)
	}
	f, err := New(parent, "b", nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(f.Args(), " "), "StandardInput=null") {
		t.Error(f.Args())
	}
	if _, err := os.Stat(old); err == nil {
		t.Error("the files of an agent that is gone stay")
	}
	if _, err := os.Stat(young); err != nil {
		t.Error("the files of another run are gone")
	}
	f.Remove()
	if _, err := os.Stat(f.dir); err == nil {
		t.Error("the files stay")
	}
}

func TestWatch(t *testing.T) {
	f, err := New(t.TempDir(), "a", nil)
	if err != nil {
		t.Fatal(err)
	}
	stopped := make(chan struct{})
	end := f.Watch(10, func() { stopped <- struct{}{} })
	defer end()
	write(t, f, "out", "12345")
	select {
	case <-stopped:
		t.Fatal("stopped too early")
	case <-time.After(500 * time.Millisecond):
	}
	write(t, f, "log", "678901")
	for range 2 { // the first try can fail
		select {
		case <-stopped:
		case <-time.After(5 * time.Second):
			t.Fatal("it may write without an end")
		}
	}
	go func() { // a try that is under way
		for range stopped {
		}
	}()
}

// A service can make its files as large as it likes without writing anything.
func TestCopyEnds(t *testing.T) {
	f, err := New(t.TempDir(), "a", nil)
	if err != nil {
		t.Fatal(err)
	}
	write(t, f, "out", "answer")
	write(t, f, "log", "warning")
	for _, name := range []string{"log", "out"} {
		if err := os.Truncate(f.path(name), 1<<42); err != nil {
			t.Skip(err) // not every file system takes it
		}
		var out, log bytes.Buffer
		start := time.Now()
		if err := f.Copy(&out, 1<<20, &log); !errors.Is(err, ErrTooLarge) {
			t.Errorf("%s: %v", name, err)
		}
		if took := time.Since(start); took > 5*time.Second || out.Len() > 1<<20 || log.Len() > MaxLog {
			t.Errorf("%s: %s, %d and %d bytes", name, took, out.Len(), log.Len())
		}
		if !strings.HasPrefix(out.String(), "answer") || !strings.HasPrefix(log.String(), "warning") {
			t.Errorf("%s: the beginning is missing", name)
		}
	}
}

func write(t *testing.T, f *Files, name, content string) {
	t.Helper()
	if err := os.WriteFile(f.path(name), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}
