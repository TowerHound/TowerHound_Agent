package system

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

// programDirs are where packages put programs and libraries.
var programDirs = []string{"/usr/", "/lib/", "/lib64/", "/bin/", "/sbin/", "/opt/"}

// Limits of reading memory maps. A process decides how many lines its map has and how long the paths in it are, and the
// processes of a service can belong to anybody, a site under PHP-FPM for example. 65,530 mappings, which is as many as the
// kernel allows by default, are about 9 MB.
const (
	maxMapLine  = 8 << 10 // longer than any path of a package
	maxMapBytes = 32 << 20
	// The processes of one service cannot use up the time of the others.
	maxUnitTime = 2 * time.Second
	maxMapsTime = 20 * time.Second // for all services
)

var errMapLimit = errors.New("the memory map is too long")

// OldServices lists the service units that wanted accepts and whose processes still run code from a file that is gone,
// because an update replaced it. Processes outside these units are not looked at. skipped are the units with a process whose
// map was over a limit: they may run old code as well.
func OldServices(root string, wanted func(unit string) bool) (old, skipped []string) {
	return oldServices(root, wanted, maxMapBytes, maxUnitTime, maxMapsTime)
}

func oldServices(root string, wanted func(unit string) bool, maxBytes int64, unitTime, allTime time.Duration) (old, skipped []string) {
	old = []string{}
	left := map[string]time.Duration{} // time left per unit
	end := time.Now().Add(allTime)
	procs, _ := filepath.Glob(root + "/proc/[0-9]*")
	lines := bufio.NewReaderSize(nil, maxMapLine)
	for _, dir := range procs {
		if _, err := strconv.Atoi(filepath.Base(dir)); err != nil {
			continue
		}
		unit := unitOf(dir)
		if unit == "" || !wanted(unit) || slices.Contains(old, unit) {
			continue
		}
		f, err := os.Open(dir + "/maps")
		if err != nil {
			continue // it has ended
		}
		if _, ok := left[unit]; !ok {
			left[unit] = unitTime
		}
		started := time.Now()
		deadline := started.Add(left[unit])
		if deadline.After(end) {
			deadline = end
		}
		lines.Reset(f)
		found, err := usesOldCode(lines, maxBytes, deadline)
		f.Close()
		left[unit] -= time.Since(started)
		if found {
			old = append(old, unit)
		} else if errors.Is(err, errMapLimit) && !slices.Contains(skipped, unit) {
			skipped = append(skipped, unit)
		}
	}
	skipped = slices.DeleteFunc(skipped, func(unit string) bool { return slices.Contains(old, unit) })
	slices.Sort(old)
	slices.Sort(skipped)
	if len(old) > MaxServices {
		old = old[:MaxServices]
	}
	return old, skipped
}

// unitOf returns the service a process belongs to. The kernel keeps this, a process cannot claim it.
func unitOf(proc string) string {
	b, err := os.ReadFile(proc + "/cgroup")
	if err != nil {
		return ""
	}
	for line := range strings.Lines(string(b)) {
		f := strings.SplitN(strings.TrimSpace(line), ":", 3)
		if len(f) != 3 || f[1] != "" && f[1] != "name=systemd" || !strings.HasPrefix(f[2], "/system.slice/") {
			continue
		}
		for part := range strings.SplitSeq(f[2], "/") {
			if strings.HasSuffix(part, ".service") {
				return part
			}
		}
	}
	return ""
}

// usesOldCode reads a memory map line by line and never holds more than one line. A line that does not fit into the buffer
// is passed over: no package has a path that long.
func usesOldCode(maps *bufio.Reader, maxBytes int64, deadline time.Time) (bool, error) {
	var read int64
	long := false // the rest of a line that did not fit
	for {
		line, err := maps.ReadSlice('\n')
		if read += int64(len(line)); read > maxBytes || time.Now().After(deadline) {
			return false, errMapLimit
		}
		if err == nil && !long && oldCode(line) {
			return true, nil
		}
		long = errors.Is(err, bufio.ErrBufferFull)
		if errors.Is(err, io.EOF) {
			return false, nil
		}
		if err != nil && !long {
			return false, err // it has ended
		}
	}
}

// oldCode reports whether a line of a memory map is code of a package whose file is gone:
// "7f0-7f1 r-xp 00026000 08:01 123    /usr/lib/libssl.so.3 (deleted)".
func oldCode(line []byte) bool {
	line, gone := bytes.CutSuffix(bytes.TrimRight(line, "\n"), []byte(" (deleted)"))
	if !gone {
		return false
	}
	f := bytes.SplitN(line, []byte(" "), 3)
	i := bytes.IndexByte(line, '/')
	return len(f) == 3 && i > 0 && bytes.Contains(f[1], []byte("x")) &&
		slices.ContainsFunc(programDirs, func(d string) bool { return bytes.HasPrefix(line[i:], []byte(d)) })
}
