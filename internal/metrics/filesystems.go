package metrics

import (
	"bufio"
	"bytes"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// MaxFilesystems is the per-sample and inventory limit (protocol §14.2).
const MaxFilesystems = 32

// diskFSTypes are the file systems that hold data on a disk; everything else (tmpfs, overlay, squashfs, network
// file systems, pseudo file systems) is skipped.
var diskFSTypes = map[string]bool{
	"ext2": true, "ext3": true, "ext4": true, "xfs": true, "btrfs": true, "zfs": true, "f2fs": true, "jfs": true, "reiserfs": true,
}

// skippedMountPrefixes are trees whose mounts are never reported (pseudo file systems, snaps, container storage).
var skippedMountPrefixes = []string{"/proc", "/sys", "/dev", "/run", "/snap", "/var/lib/docker", "/var/lib/containers"}

// Mount is a mount point that qualifies for disk metrics.
type Mount struct {
	Path   string
	FSType string
}

// ParseMountinfo returns the qualifying mount points of /proc/self/mountinfo in mount order: disk file systems
// only, outside the skipped trees, and only the first mount of each device (bind mounts are dropped).
func ParseMountinfo(b []byte) []Mount {
	var out []Mount
	seenDev := map[string]bool{}
	seenPath := map[string]bool{}
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		// 36 35 98:0 /mnt1 /mnt2 rw,noatime master:1 - ext3 /dev/root rw,errors=continue
		left, right, ok := strings.Cut(sc.Text(), " - ")
		if !ok {
			continue
		}
		lf, rf := strings.Fields(left), strings.Fields(right)
		if len(lf) < 5 || len(rf) < 1 {
			continue
		}
		dev, path, fstype := lf[2], unescapeMount(lf[4]), rf[0]
		if !diskFSTypes[fstype] || skippedMount(path) || seenDev[dev] {
			continue
		}
		seenDev[dev] = true
		if seenPath[path] || len(path) > 4096 {
			continue
		}
		seenPath[path] = true
		out = append(out, Mount{Path: path, FSType: fstype})
		if len(out) == MaxFilesystems {
			break
		}
	}
	return out
}

// ForeignMounts returns the mount points whose file system holds no data on a local disk (network, FUSE and pseudo file
// systems): reading below them can hang or leave the server.
func (h Host) ForeignMounts() map[string]bool {
	out := map[string]bool{}
	b, err := h.read("/proc/self/mountinfo")
	if err != nil {
		return out
	}
	for line := range strings.Lines(string(b)) {
		left, right, _ := strings.Cut(line, " - ")
		lf, rf := strings.Fields(left), strings.Fields(right)
		if len(lf) >= 5 && len(rf) >= 1 {
			// A later mount on the same path hides the earlier one.
			out[unescapeMount(lf[4])] = !diskFSTypes[rf[0]]
		}
	}
	return out
}

func skippedMount(p string) bool {
	for _, pre := range skippedMountPrefixes {
		if p == pre || strings.HasPrefix(p, pre+"/") {
			return true
		}
	}
	return false
}

// unescapeMount decodes the octal escapes mountinfo uses for space, tab, newline and backslash (\040 …).
func unescapeMount(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if v, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(v))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// Mounts reads /proc/self/mountinfo.
func (h Host) Mounts() []Mount {
	b, err := h.read("/proc/self/mountinfo")
	if err != nil {
		return nil
	}
	return ParseMountinfo(b)
}

// StatFS is the statfs call; replaceable in tests.
type StatFS func(path string) (syscall.Statfs_t, error)

// statfsTimeout bounds one statfs call: a hung device must not stall the sampling loop.
const statfsTimeout = 5 * time.Second

// FilesystemUsage builds the filesystem entry from statfs values.
func FilesystemUsage(m Mount, st syscall.Statfs_t) Filesystem {
	frsize := uint64(st.Frsize)
	if frsize == 0 {
		frsize = uint64(st.Bsize)
	}
	fs := Filesystem{
		Mount: m.Path, FSType: m.FSType,
		TotalBytes:     st.Blocks * frsize,
		UsedBytes:      sub(st.Blocks, st.Bfree) * frsize,
		AvailableBytes: st.Bavail * frsize,
	}
	if st.Files > 0 { // btrfs reports no inode counts
		total, used := st.Files, sub(st.Files, st.Ffree)
		fs.InodesTotal, fs.InodesUsed = &total, &used
	}
	return fs
}

// statWithTimeout runs statfs in a goroutine; a call that does not return in time is abandoned.
func statWithTimeout(stat StatFS, path string) (syscall.Statfs_t, bool) {
	type res struct {
		st  syscall.Statfs_t
		err error
	}
	ch := make(chan res, 1)
	go func() {
		st, err := stat(path)
		ch <- res{st, err}
	}()
	select {
	case r := <-ch:
		return r.st, r.err == nil
	case <-time.After(statfsTimeout):
		return syscall.Statfs_t{}, false
	}
}

func realStatfs(path string) (syscall.Statfs_t, error) {
	var st syscall.Statfs_t
	err := syscall.Statfs(path, &st)
	return st, err
}
