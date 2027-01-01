package command

import (
	"bufio"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/scanner"
)

// The engine's daily job deletes scan reports by their age, but a file can wait longer than that for a decision, and
// without the report it can be neither quarantined nor cleaned (treatFile). The reports that are still needed are
// therefore given a new time before they get old; the job deletes the rest as before.

const (
	reportRenewAfter = 12 * time.Hour // less than a day, the shortest time that the job can be set to
	copyLeftAfter    = 24 * time.Hour // no clean command takes that long
)

// scanReport is a report with the detections in it that can still be decided about.
type scanReport struct {
	path      string
	modified  time.Time
	completed int64
	open      []string // signature and file, as in the report
}

// KeepReports renews the reports that the panel can still name in a command: for each detection whose file is in its
// place or in the quarantine the latest report that has it, and every one of them should several have ended in the same
// second. Returns how many were renewed.
func (x *Executor) KeepReports(ctx context.Context, now time.Time) (int, error) {
	dir, err := x.Engine.SessionDir()
	var entries []os.DirEntry
	if err == nil {
		entries, err = os.ReadDir(x.Root + dir)
	}
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil // no scan so far
	}
	if err != nil {
		return 0, err
	}
	list, err := scanner.ReadList(ctx, x.runner())
	if err != nil {
		return 0, err
	}
	completed := map[string]int64{}
	for _, group := range [][]scanner.ScanSummary{list.Stopped, list.Reports} {
		for _, s := range group {
			completed[s.ScanID] = s.CompletedEpoch
		}
	}

	waiting := map[string]bool{} // files the panel can still have a question about
	for _, orig := range x.quarantineInfos() {
		waiting[orig] = true
	}
	isWaiting := func(file string) bool {
		w, known := waiting[file]
		if !known {
			w = x.exists(file)
			waiting[file] = w
		}
		return w
	}
	var errs []error
	var reports []scanReport
	latest := map[string]int64{}
	for _, e := range entries {
		id, ok := strings.CutPrefix(strings.TrimSuffix(e.Name(), ".gz"), "session.tsv.")
		if !ok || !scanner.ValidScanID(id) || !e.Type().IsRegular() {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue // deleted meanwhile
		}
		r := scanReport{path: filepath.Join(x.Root+dir, e.Name()), modified: info.ModTime(), completed: completed[id]}
		if r.open, err = openDetections(r.path, isWaiting); err != nil {
			errs = append(errs, err)
			continue
		}
		for _, d := range r.open {
			if at, known := latest[d]; !known || r.completed > at {
				latest[d] = r.completed
			}
		}
		reports = append(reports, r)
	}

	renewed := 0
	for _, r := range reports {
		if now.Sub(r.modified) < reportRenewAfter {
			continue
		}
		for _, d := range r.open {
			if latest[d] != r.completed {
				continue
			}
			if err := os.Chtimes(r.path, now, now); err != nil {
				errs = append(errs, err)
			} else {
				renewed++
			}
			break
		}
	}
	return renewed, errors.Join(errs...)
}

// openDetections returns the detections in a report whose files are waiting. A line has the signature, the file and, if
// the scan has moved it, its place in the quarantine.
func openDetections(path string, waiting func(file string) bool) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var r io.Reader = f
	if strings.HasSuffix(path, ".gz") {
		if r, err = gzip.NewReader(f); err != nil {
			return nil, err
		}
	}
	var open []string
	lines := bufio.NewReader(r)
	for {
		line, err := lines.ReadString('\n')
		if fields := strings.SplitN(strings.TrimSuffix(line, "\n"), "\t", 3); !strings.HasPrefix(line, "#") && len(fields) > 1 && waiting(fields[1]) {
			open = append(open, fields[0]+"\t"+fields[1])
		}
		if errors.Is(err, io.EOF) {
			return open, nil
		}
		if err != nil {
			return nil, err
		}
	}
}

// RemoveLeftCopies deletes the private copies of clean commands that were killed. They are in the quarantine, where
// nothing else deletes old files.
func (x *Executor) RemoveLeftCopies(now time.Time) error {
	dirs, err := filepath.Glob(filepath.Join(x.Root+x.Engine.QuarantineDir(), ".clean-*"))
	if err != nil {
		return err
	}
	var errs []error
	for _, d := range dirs {
		if st, err := os.Lstat(d); err == nil && st.IsDir() && now.Sub(st.ModTime()) > copyLeftAfter {
			errs = append(errs, os.RemoveAll(d))
		}
	}
	return errors.Join(errs...)
}
