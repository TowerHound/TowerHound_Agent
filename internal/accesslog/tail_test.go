package accesslog

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type collector struct{ lines []string }

func (c *collector) add(l []byte) { c.lines = append(c.lines, string(l)) }

func appendFile(t *testing.T, p, s string) {
	t.Helper()
	f, err := os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(s); err != nil {
		t.Fatal(err)
	}
	f.Close()
}

func read(t *testing.T, fl *Follower, c *collector) Stats {
	t.Helper()
	st, err := fl.Read(1<<30, 1<<30, c.add)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func TestFollowerStartsAtEnd(t *testing.T) {
	p := filepath.Join(t.TempDir(), "access_log")
	appendFile(t, p, "old 1\nold 2\n")
	fl := NewFollower(p, nil)
	defer fl.Close()
	c := &collector{}
	read(t, fl, c)
	appendFile(t, p, "new 1\nnew")
	read(t, fl, c)
	appendFile(t, p, " 2\n")
	read(t, fl, c)
	if got := strings.Join(c.lines, "|"); got != "new 1|new 2" {
		t.Fatalf("lines %q", got)
	}
}

func TestFollowerRenameRotation(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "access.log")
	appendFile(t, p, "")
	fl := NewFollower(p, nil)
	defer fl.Close()
	c := &collector{}
	read(t, fl, c)
	appendFile(t, p, "a\n")
	read(t, fl, c)
	appendFile(t, p, "b\n") // written after the last read, before rotation
	if err := os.Rename(p, p+".1"); err != nil {
		t.Fatal(err)
	}
	appendFile(t, p, "c\n")
	st := read(t, fl, c)
	if !st.Rotated {
		t.Fatal("rotation not seen")
	}
	if got := strings.Join(c.lines, "|"); got != "a|b|c" {
		t.Fatalf("lines %q", got)
	}
}

func TestFollowerCopyTruncate(t *testing.T) {
	p := filepath.Join(t.TempDir(), "access_log")
	appendFile(t, p, "")
	fl := NewFollower(p, nil)
	defer fl.Close()
	c := &collector{}
	read(t, fl, c)
	appendFile(t, p, "a\nb\n")
	read(t, fl, c)
	if err := os.Truncate(p, 0); err != nil { // copytruncate / Plesk statistics
		t.Fatal(err)
	}
	appendFile(t, p, "c\n")
	st := read(t, fl, c)
	if !st.Truncated {
		t.Fatal("truncation not seen")
	}
	if got := strings.Join(c.lines, "|"); got != "a|b|c" {
		t.Fatalf("lines %q", got)
	}
}

func TestFollowerDeletedAndRecreated(t *testing.T) {
	p := filepath.Join(t.TempDir(), "access_log")
	appendFile(t, p, "")
	fl := NewFollower(p, nil)
	defer fl.Close()
	c := &collector{}
	read(t, fl, c)
	appendFile(t, p, "a\n")
	read(t, fl, c)
	appendFile(t, p, "b\n")
	os.Remove(p)
	read(t, fl, c) // finishes the deleted file
	if fl.f != nil {
		t.Fatal("descriptor of a deleted file kept open")
	}
	appendFile(t, p, "c\n")
	read(t, fl, c)
	if got := strings.Join(c.lines, "|"); got != "a|b|c" {
		t.Fatalf("lines %q", got)
	}
}

func TestFollowerResumesFromPosition(t *testing.T) {
	p := filepath.Join(t.TempDir(), "access_log")
	appendFile(t, p, "")
	fl := NewFollower(p, nil)
	c := &collector{}
	read(t, fl, c)
	appendFile(t, p, "a\n")
	read(t, fl, c)
	pos := fl.Pos
	fl.Close()
	appendFile(t, p, "b\n") // while the agent was stopped
	fl2 := NewFollower(p, &pos)
	defer fl2.Close()
	read(t, fl2, c)
	if got := strings.Join(c.lines, "|"); got != "a|b" {
		t.Fatalf("lines %q", got)
	}
}

func TestFollowerOversizedLines(t *testing.T) {
	p := filepath.Join(t.TempDir(), "access_log")
	appendFile(t, p, "")
	fl := NewFollower(p, nil)
	defer fl.Close()
	c := &collector{}
	read(t, fl, c)
	big := strings.Repeat("x", MaxLineBytes+10)
	appendFile(t, p, "a\n"+big+"\nb\n"+big[:MaxLineBytes-5])
	st := read(t, fl, c)
	appendFile(t, p, big+"\nc\r\n") // the partial line grows past the limit
	st2 := read(t, fl, c)
	if st.Oversized+st2.Oversized != 2 {
		t.Fatalf("oversized %d+%d", st.Oversized, st2.Oversized)
	}
	if got := strings.Join(c.lines, "|"); got != "a|b|c" {
		t.Fatalf("lines %q", got)
	}
}

func TestFollowerBudgetAndBacklog(t *testing.T) {
	p := filepath.Join(t.TempDir(), "access_log")
	appendFile(t, p, "")
	fl := NewFollower(p, nil)
	defer fl.Close()
	c := &collector{}
	read(t, fl, c)
	appendFile(t, p, strings.Repeat("0123456789\n", 100)) // 1100 bytes
	st, _ := fl.Read(550, 1<<20, c.add)
	if st.Bytes != 550 || len(c.lines) != 50 {
		t.Fatalf("budget: %d bytes, %d lines", st.Bytes, len(c.lines))
	}
	fl.Read(1<<20, 1<<20, c.add)
	if len(c.lines) != 100 {
		t.Fatalf("rest: %d lines", len(c.lines))
	}
	appendFile(t, p, strings.Repeat("0123456789\n", 100)+"tail") // backlog larger than maxBehind
	st, _ = fl.Read(1<<20, 500, c.add)
	if st.Skipped != 1104 || len(c.lines) != 100 {
		t.Fatalf("skip: %d bytes skipped, %d lines", st.Skipped, len(c.lines))
	}
	appendFile(t, p, " end\nnext\n") // the skipped partial line is dropped, not glued to garbage
	fl.Read(1<<20, 1<<20, c.add)
	if c.lines[len(c.lines)-1] != "next" || len(c.lines) != 101 {
		t.Fatalf("after skip: %q", c.lines[100:])
	}
}
