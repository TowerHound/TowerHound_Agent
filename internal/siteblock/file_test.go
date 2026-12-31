package siteblock

import (
	"os"
	"path/filepath"
	"testing"
)

func write(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func text(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestReplaceKeepsModeAndLeavesNothingBehind(t *testing.T) {
	path := filepath.Join(t.TempDir(), ".htaccess")
	write(t, path, "old\n", 0o604)
	c, err := read(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.replace([]byte("new\n")); err != nil {
		t.Fatal(err)
	}
	info, _ := os.Stat(path)
	if text(t, path) != "new\n" || info.Mode().Perm() != 0o604 {
		t.Fatalf("%q %v", text(t, path), info.Mode())
	}
	if files, _ := os.ReadDir(filepath.Dir(path)); len(files) != 1 {
		t.Fatalf("left behind: %v", files)
	}
}

func TestReplaceGivesUpWhenTheFileChanged(t *testing.T) {
	for _, existed := range []bool{true, false} {
		path := filepath.Join(t.TempDir(), ".htaccess")
		if existed {
			write(t, path, "old\n", 0o644)
		}
		c, err := read(path)
		if err != nil {
			t.Fatal(err)
		}
		write(t, path, "the site wrote this\n", 0o644)
		if err := c.replace([]byte("new\n")); err != errChanged || text(t, path) != "the site wrote this\n" {
			t.Fatalf("existed %v: %v %q", existed, err, text(t, path))
		}
		if files, _ := os.ReadDir(filepath.Dir(path)); len(files) != 1 {
			t.Fatalf("left behind: %v", files)
		}
	}
}

func TestReadRefusesWhatIsNoPlainFile(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	write(t, target, "x\n", 0o644)
	link, hard, folder := filepath.Join(dir, "link"), filepath.Join(dir, "hard"), filepath.Join(dir, "folder")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(folder, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{link, folder} {
		if _, err := read(path); err != errNotOurs {
			t.Errorf("%s: %v", path, err)
		}
	}
	if err := os.Link(target, hard); err != nil {
		t.Fatal(err)
	}
	if _, err := read(hard); err != errNotOurs {
		t.Errorf("hard link: %v", err)
	}
	write(t, filepath.Join(dir, "big"), string(make([]byte, maxFile+1)), 0o644)
	if _, err := read(filepath.Join(dir, "big")); err == nil {
		t.Error("a huge file was accepted")
	}
}

func TestClean(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".htaccess")
	block := func(created bool) string { return string(render([]string{"203.0.113.7"}, testToken, created)) }
	for _, c := range []struct {
		content string
		removed bool
		left    string // "" = no file
	}{
		{block(false) + "RewriteEngine On\n", true, "RewriteEngine On\n"},
		{block(true) + "RewriteEngine On\n", true, "RewriteEngine On\n"}, // the site added rules of its own
		{block(true), true, ""},
		{"RewriteEngine On\n", false, "RewriteEngine On\n"},
	} {
		write(t, path, c.content, 0o644)
		removed, err := clean(path)
		if err != nil || removed != c.removed {
			t.Fatalf("%q: %v %v", c.content, removed, err)
		}
		if _, err := os.Stat(path); os.IsNotExist(err) != (c.left == "") {
			t.Fatalf("%q: %v", c.content, err)
		} else if c.left != "" && text(t, path) != c.left {
			t.Fatalf("%q: %q", c.content, text(t, path))
		}
	}
	// An empty file of the site is not one of the agent.
	write(t, path, block(false), 0o644)
	if removed, err := clean(path); err != nil || !removed || text(t, path) != "" {
		t.Fatalf("%v %v", removed, err)
	}
	if removed, err := clean(filepath.Join(dir, "none")); err != nil || removed {
		t.Fatalf("%v %v", removed, err)
	}
	// A link is only a problem while the block is behind it.
	link := filepath.Join(dir, "link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := clean(link); err != nil {
		t.Fatal(err)
	}
	write(t, path, block(false), 0o644)
	if _, err := clean(link); err != errNotOurs {
		t.Fatal(err)
	}
}
