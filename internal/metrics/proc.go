package metrics

import (
	"bufio"
	"bytes"
	"errors"
	"math"
	"os"
	"runtime"
	"strconv"
	"strings"
)

// Host reads /proc and /sys. Root is a fake root in tests; empty in production.
type Host struct {
	Root string
}

func (h Host) path(s string) string { return h.Root + s }

func (h Host) read(s string) ([]byte, error) { return os.ReadFile(h.path(s)) }

// CPUTimes are the aggregate counters of the /proc/stat "cpu" line, in clock ticks.
type CPUTimes struct {
	User, Nice, System, Idle, Iowait, IRQ, SoftIRQ, Steal uint64
}

// Total is user+nice+system+idle+iowait+irq+softirq+steal (guest time is already counted in user).
func (c CPUTimes) Total() uint64 {
	return c.User + c.Nice + c.System + c.Idle + c.Iowait + c.IRQ + c.SoftIRQ + c.Steal
}

// ParseCPUTimes reads the "cpu" line of /proc/stat.
func ParseCPUTimes(stat []byte) (CPUTimes, error) {
	sc := bufio.NewScanner(bytes.NewReader(stat))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 5 || f[0] != "cpu" {
			continue
		}
		var v [8]uint64
		for i := 0; i < len(v) && i+1 < len(f); i++ {
			n, err := strconv.ParseUint(f[i+1], 10, 64)
			if err != nil {
				return CPUTimes{}, errors.New("malformed cpu line in /proc/stat")
			}
			v[i] = n
		}
		return CPUTimes{v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7]}, nil
	}
	return CPUTimes{}, errors.New("no cpu line in /proc/stat")
}

// CPUPercents are the shares of the window between two readings. ok is false when the total did not advance
// (e.g. CPU hotplug reset the counters). Single counters that step back (iowait is known to on some kernels)
// count as zero for the window.
func CPUPercents(prev, cur CPUTimes) (usage, iowait, steal float64, ok bool) {
	if cur.Total() <= prev.Total() {
		return 0, 0, 0, false
	}
	dt := float64(cur.Total() - prev.Total())
	didle, dio, dsteal := float64(sub(cur.Idle, prev.Idle)), float64(sub(cur.Iowait, prev.Iowait)), float64(sub(cur.Steal, prev.Steal))
	pct := func(v float64) float64 { return round2(min(max(100*v/dt, 0), 100)) }
	return pct(dt - didle - dio), pct(dio), pct(dsteal), true
}

func sub(a, b uint64) uint64 {
	if a < b {
		return 0
	}
	return a - b
}

func round2(v float64) float64 { return math.Round(v*100) / 100 }

// CPUTimes reads /proc/stat.
func (h Host) CPUTimes() (CPUTimes, error) {
	b, err := h.read("/proc/stat")
	if err != nil {
		return CPUTimes{}, err
	}
	return ParseCPUTimes(b)
}

// Cores returns the number of online logical CPUs (/sys/devices/system/cpu/online, e.g. "0-7,9").
func (h Host) Cores() int {
	if b, err := h.read("/sys/devices/system/cpu/online"); err == nil {
		if n := countCPUList(strings.TrimSpace(string(b))); n > 0 {
			return min(n, 65535)
		}
	}
	return max(runtime.NumCPU(), 1)
}

func countCPUList(s string) int {
	n := 0
	for part := range strings.SplitSeq(s, ",") {
		if part == "" {
			continue
		}
		lo, hi, isRange := strings.Cut(part, "-")
		a, err := strconv.Atoi(lo)
		if err != nil {
			return 0
		}
		b := a
		if isRange {
			if b, err = strconv.Atoi(hi); err != nil || b < a {
				return 0
			}
		}
		n += b - a + 1
	}
	return n
}

// Load reads the first three fields of /proc/loadavg.
func (h Host) Load() (l1, l5, l15 float64, err error) {
	b, err := h.read("/proc/loadavg")
	if err != nil {
		return 0, 0, 0, err
	}
	f := strings.Fields(string(b))
	if len(f) < 3 {
		return 0, 0, 0, errors.New("malformed /proc/loadavg")
	}
	var v [3]float64
	for i := range v {
		if v[i], err = strconv.ParseFloat(f[i], 64); err != nil {
			return 0, 0, 0, errors.New("malformed /proc/loadavg")
		}
		v[i] = min(max(v[i], 0), 999999)
	}
	return v[0], v[1], v[2], nil
}

// ParseMeminfo builds the memory section from /proc/meminfo (values in kB). Kernels without MemAvailable
// (before 3.14) fall back to MemFree + Buffers + Cached.
func ParseMeminfo(b []byte) (Memory, error) {
	kv := map[string]uint64{}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		k, rest, ok := strings.Cut(sc.Text(), ":")
		if !ok {
			continue
		}
		f := strings.Fields(rest)
		if len(f) == 0 {
			continue
		}
		if v, err := strconv.ParseUint(f[0], 10, 64); err == nil {
			kv[k] = v
		}
	}
	total, ok := kv["MemTotal"]
	if !ok || total == 0 {
		return Memory{}, errors.New("no MemTotal in /proc/meminfo")
	}
	avail, ok := kv["MemAvailable"]
	if !ok {
		avail = kv["MemFree"] + kv["Buffers"] + kv["Cached"]
	}
	avail = min(avail, total)
	swapUsed := uint64(0)
	if kv["SwapTotal"] > kv["SwapFree"] {
		swapUsed = kv["SwapTotal"] - kv["SwapFree"]
	}
	return Memory{TotalBytes: total * 1024, AvailableBytes: avail * 1024, SwapTotalBytes: kv["SwapTotal"] * 1024, SwapUsedBytes: swapUsed * 1024}, nil
}

// Memory reads /proc/meminfo.
func (h Host) Memory() (Memory, error) {
	b, err := h.read("/proc/meminfo")
	if err != nil {
		return Memory{}, err
	}
	return ParseMeminfo(b)
}

// Uptime reads the first field of /proc/uptime, rounded down.
func (h Host) Uptime() (int64, error) {
	b, err := h.read("/proc/uptime")
	if err != nil {
		return 0, err
	}
	f := strings.Fields(string(b))
	if len(f) == 0 {
		return 0, errors.New("malformed /proc/uptime")
	}
	v, err := strconv.ParseFloat(f[0], 64)
	if err != nil || v < 0 {
		return 0, errors.New("malformed /proc/uptime")
	}
	return int64(v), nil
}
