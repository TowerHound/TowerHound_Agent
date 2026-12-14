package metrics

import (
	"bufio"
	"bytes"
	"os"
	"sort"
	"strconv"
	"strings"
)

// MaxInterfaces is the per-sample and inventory limit (protocol §14.2).
const MaxInterfaces = 32

// virtualPrefixes are interfaces that never count: container and bridge plumbing whose traffic is already counted
// on the physical interface.
var virtualPrefixes = []string{"veth", "docker", "br-", "virbr", "cni", "flannel", "cali"}

// NetCounters are the /proc/net/dev counters of one interface.
type NetCounters struct {
	RxBytes, RxPackets, RxErrors, RxDropped uint64
	TxBytes, TxPackets, TxErrors, TxDropped uint64
}

// ParseNetDev reads /proc/net/dev.
func ParseNetDev(b []byte) map[string]NetCounters {
	out := map[string]NetCounters{}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		name, rest, ok := strings.Cut(sc.Text(), ":")
		if !ok {
			continue
		}
		name = strings.TrimSpace(name)
		f := strings.Fields(rest)
		if name == "" || len(f) < 16 {
			continue
		}
		var v [16]uint64
		bad := false
		for i := range v {
			n, err := strconv.ParseUint(f[i], 10, 64)
			if err != nil {
				bad = true
				break
			}
			v[i] = n
		}
		if bad {
			continue
		}
		// receive: bytes packets errs drop fifo frame compressed multicast | transmit: bytes packets errs drop …
		out[name] = NetCounters{RxBytes: v[0], RxPackets: v[1], RxErrors: v[2], RxDropped: v[3],
			TxBytes: v[8], TxPackets: v[9], TxErrors: v[10], TxDropped: v[11]}
	}
	return out
}

func isVirtual(name string) bool {
	if name == "lo" {
		return true
	}
	for _, p := range virtualPrefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

// SelectInterfaces picks the interfaces whose traffic is reported, sorted by name (protocol §14.2): interfaces
// backed by a device and bond interfaces, without bond members (their traffic is the bond's) and without loopback
// and container/bridge plumbing. If nothing qualifies (OpenVZ venet0, LXC), every interface except loopback and that
// plumbing. Either way the same traffic is not counted twice.
func (h Host) SelectInterfaces(names []string) []string {
	var picked, fallback []string
	for _, n := range names {
		if isVirtual(n) || len(n) > 32 {
			continue
		}
		fallback = append(fallback, n)
		base := h.path("/sys/class/net/" + n)
		if exists(base + "/master/bonding") {
			continue // bond member
		}
		if exists(base+"/device") || exists(base+"/bonding") {
			picked = append(picked, n)
		}
	}
	if len(picked) == 0 {
		picked = fallback
	}
	sort.Strings(picked)
	if len(picked) > MaxInterfaces {
		picked = picked[:MaxInterfaces]
	}
	return picked
}

func exists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// NetDev reads /proc/net/dev.
func (h Host) NetDev() map[string]NetCounters {
	b, err := h.read("/proc/net/dev")
	if err != nil {
		return nil
	}
	return ParseNetDev(b)
}

// delta returns cur - prev, or nil when the counter went backwards (reboot, interface recreated, wrap-around).
func delta(prev, cur uint64) *uint64 {
	if cur < prev {
		return nil
	}
	d := cur - prev
	return &d
}

// InterfaceDelta builds the network entry from two readings. A nil prev (first reading of the interface) or a nil
// period leaves every counter null.
func InterfaceDelta(name string, prev *NetCounters, cur NetCounters, period *int64) Interface {
	out := Interface{Interface: name, PeriodSeconds: period}
	if prev == nil || period == nil {
		out.PeriodSeconds = nil
		return out
	}
	out.RxBytes, out.TxBytes = delta(prev.RxBytes, cur.RxBytes), delta(prev.TxBytes, cur.TxBytes)
	out.RxPackets, out.TxPackets = delta(prev.RxPackets, cur.RxPackets), delta(prev.TxPackets, cur.TxPackets)
	out.RxErrors, out.TxErrors = delta(prev.RxErrors, cur.RxErrors), delta(prev.TxErrors, cur.TxErrors)
	out.RxDropped, out.TxDropped = delta(prev.RxDropped, cur.RxDropped), delta(prev.TxDropped, cur.TxDropped)
	return out
}
