package realtime

import (
	"context"
	"io/fs"
	"os"
	"path"
	"syscall"
	"time"
)

const (
	maxWalks     = 10000  // moved directories waiting to be read
	maxWalkDirs  = 200000 // directories read below one of them
	maxWalkDepth = 64
	walkSlice    = 50 * time.Millisecond
)

// walk reads a directory that was moved into place and queues the files in it. Links are never followed.
func (s *Service) walk(ctx context.Context, root string) {
	l := s.layout()
	starts := []string{root}
	if l.dir(root).interest == watchNothing { // the parent of accounts or sites was moved
		starts = nil
		for _, b := range l.bases {
			if _, ok := under(b.path, root); ok {
				starts = append(starts, b.path)
			}
		}
	}
	filter := s.pipe.filter()
	var small []item // a few files go through the window like written ones, more go into the bulk queue
	big := false
	emit := func(it item) error {
		small = append(small, it)
		if !big && len(small) <= bulkFrom {
			return nil
		}
		big = true
		if len(small) < 500 {
			return nil
		}
		err := s.pipe.addBulk(ctx, small)
		small = nil
		return err
	}
	type node struct {
		dir   string
		depth int
	}
	var stack []node
	for _, d := range starts {
		stack = append(stack, node{d, 0})
	}
	seen := 0
	worked := time.Now()
	for len(stack) > 0 {
		n := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if seen++; seen > maxWalkDirs || n.depth > maxWalkDepth {
			s.log.Warn("a moved directory is too large to be read as a whole", "path", root)
			s.lost("a moved directory is too large")
			break
		}
		pl := l.dir(n.dir)
		if pl.interest == watchNothing && !l.parent(n.dir) {
			continue
		}
		files, dirs := readDir(n.dir, pl.interest)
		here := dirCheck{n.dir: true}
		for _, name := range files {
			if p := path.Join(n.dir, name); filter.keep(p, here) {
				if emit(item{pl.account, p}) != nil {
					return
				}
			}
		}
		for _, name := range dirs {
			stack = append(stack, node{path.Join(n.dir, name), n.depth + 1})
		}
		if d := time.Since(worked); d > walkSlice {
			if !pause(ctx, d) {
				return
			}
			worked = time.Now()
		}
	}
	if big {
		_ = s.pipe.addBulk(ctx, small)
		return
	}
	for _, it := range small {
		s.pipe.add(it.account, it.path)
	}
}

// readDir returns the names of the files of interest and of the directories in dir. It returns nothing when dir is not
// at that path any more or a part of the path is a link.
func readDir(dir string, in interest) (files, dirs []string) {
	f, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil
	}
	defer f.Close()
	if p, err := os.Readlink("/proc/self/fd/" + itoa(int(f.Fd()))); err != nil || p != dir {
		return nil, nil
	}
	for {
		entries, err := f.ReadDir(1024)
		for _, e := range entries {
			switch {
			case e.IsDir():
				dirs = append(dirs, e.Name())
			case e.Type()&fs.ModeType == 0 && in.wants(e.Name()):
				files = append(files, e.Name())
			}
		}
		if err != nil {
			return files, dirs
		}
	}
}
