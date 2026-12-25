package metrics

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Limits of the ports section (protocol §15.2).
const (
	MaxListeners       = 256
	MaxConnectionPorts = 256
	MaxTopSources      = 5
)

// ProcessScanBudget bounds the /proc/<pid>/fd walk that finds the process names of listening sockets; listeners not
// resolved in time are sent without a name.
const ProcessScanBudget = 2 * time.Second

// Default ephemeral port range (net.ipv4.ip_local_port_range) when /proc/sys cannot be read.
const (
	defaultEphemeralLow  = 32768
	defaultEphemeralHigh = 60999
)

// Kernel socket states in /proc/net/tcp* and udp* (include/net/tcp_states.h).
const (
	stateSynSent = 0x02
	stateClose   = 0x07 // also an unconnected UDP socket
	stateListen  = 0x0A
)

// tcpStateNames are the inbound connection states the summary counts; SYN_SENT (outbound) and LISTEN are left out.
var tcpStateNames = map[int]string{
	0x01: "established",
	0x03: "syn_recv",
	0x04: "fin_wait1",
	0x05: "fin_wait2",
	0x06: "time_wait",
	0x07: "close",
	0x08: "close_wait",
	0x09: "last_ack",
	0x0B: "closing",
	0x0C: "syn_recv", // NEW_SYN_RECV: a request socket, shown as SYN_RECV by ss
}

// Socket is one line of /proc/net/{tcp,tcp6,udp,udp6}.
type Socket struct {
	Protocol string // tcp | udp
	Local    netip.AddrPort
	Remote   netip.AddrPort
	State    int
	Inode    uint64
}

// ParseProcNet parses a /proc/net/tcp-style table. IPv4-mapped IPv6 addresses (dual-stack sockets) are unmapped to
// IPv4. Malformed lines are skipped.
func ParseProcNet(b []byte, protocol string) []Socket {
	var out []Socket
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	first := true
	for sc.Scan() {
		if first { // header
			first = false
			continue
		}
		f := strings.Fields(sc.Text())
		if len(f) < 10 {
			continue
		}
		local, ok1 := parseHexAddrPort(f[1])
		remote, ok2 := parseHexAddrPort(f[2])
		st, err1 := strconv.ParseUint(f[3], 16, 8)
		inode, err2 := strconv.ParseUint(f[9], 10, 64)
		if !ok1 || !ok2 || err1 != nil || err2 != nil {
			continue
		}
		out = append(out, Socket{
			Protocol: protocol,
			Local:    netip.AddrPortFrom(local.Addr().Unmap(), local.Port()),
			Remote:   netip.AddrPortFrom(remote.Addr().Unmap(), remote.Port()),
			State:    int(st),
			Inode:    inode,
		})
	}
	return out
}

// parseHexAddrPort reads "0100007F:0CEA" (IPv4) or a 32-digit IPv6 address. The kernel prints each 32-bit word of the
// address as a native-endian integer, the port in host order.
func parseHexAddrPort(s string) (netip.AddrPort, bool) {
	addrHex, portHex, ok := strings.Cut(s, ":")
	if !ok || (len(addrHex) != 8 && len(addrHex) != 32) {
		return netip.AddrPort{}, false
	}
	port, err := strconv.ParseUint(portHex, 16, 16)
	if err != nil {
		return netip.AddrPort{}, false
	}
	raw := make([]byte, len(addrHex)/2)
	for i := 0; i < len(addrHex); i += 8 {
		w, err := strconv.ParseUint(addrHex[i:i+8], 16, 32)
		if err != nil {
			return netip.AddrPort{}, false
		}
		binary.NativeEndian.PutUint32(raw[i/2:], uint32(w))
	}
	addr, _ := netip.AddrFromSlice(raw)
	return netip.AddrPortFrom(addr, uint16(port)), true
}

// EphemeralRange reads net.ipv4.ip_local_port_range.
func (h Host) EphemeralRange() (lo, hi int) {
	b, err := h.read("/proc/sys/net/ipv4/ip_local_port_range")
	if err == nil {
		f := strings.Fields(string(b))
		if len(f) == 2 {
			l, e1 := strconv.Atoi(f[0])
			u, e2 := strconv.Atoi(f[1])
			if e1 == nil && e2 == nil && l > 0 && u >= l && u <= 65535 {
				return l, u
			}
		}
	}
	return defaultEphemeralLow, defaultEphemeralHigh
}

// Sockets reads the four socket tables; a missing table (IPv6 disabled) is skipped.
func (h Host) Sockets() []Socket {
	var out []Socket
	for _, t := range []struct{ file, proto string }{{"tcp", "tcp"}, {"tcp6", "tcp"}, {"udp", "udp"}, {"udp6", "udp"}} {
		if b, err := h.read("/proc/net/" + t.file); err == nil {
			out = append(out, ParseProcNet(b, t.proto)...)
		}
	}
	return out
}

type listenerKey struct {
	proto string
	addr  netip.Addr
	port  uint16
}

// BuildPorts turns the socket tables into the ports section, without process names. inodes maps every listener to
// the socket inodes behind it (several with SO_REUSEPORT). Unconnected UDP sockets on ephemeral ports are client
// sockets (resolver, NTP), not listeners.
func BuildPorts(sockets []Socket, ephemeralLo, ephemeralHi int) (*Ports, map[listenerKey][]uint64) {
	inodes := map[listenerKey][]uint64{}
	tcpPorts := map[uint16][]netip.Addr{}
	var keys []listenerKey
	for _, s := range sockets {
		var listening bool
		switch s.Protocol {
		case "tcp":
			listening = s.State == stateListen
		case "udp":
			p := int(s.Local.Port())
			listening = s.State == stateClose && s.Remote.Port() == 0 && s.Local.Port() != 0 && (p < ephemeralLo || p > ephemeralHi)
		}
		if !listening || s.Local.Port() == 0 {
			continue
		}
		k := listenerKey{s.Protocol, s.Local.Addr(), s.Local.Port()}
		if _, ok := inodes[k]; !ok {
			keys = append(keys, k)
			inodes[k] = nil
			if s.Protocol == "tcp" {
				tcpPorts[k.port] = append(tcpPorts[k.port], k.addr)
			}
		}
		if s.Inode != 0 {
			inodes[k] = append(inodes[k], s.Inode)
		}
	}

	type agg struct {
		total   int
		states  map[string]int
		remotes map[netip.Addr]int // remote address → connections
	}
	conns := map[uint16]*agg{}
	for _, s := range sockets {
		if s.Protocol != "tcp" || s.State == stateListen || s.State == stateSynSent {
			continue
		}
		name, ok := tcpStateNames[s.State]
		if !ok || !inbound(s, tcpPorts[s.Local.Port()]) {
			continue
		}
		a := conns[s.Local.Port()]
		if a == nil {
			a = &agg{states: map[string]int{}, remotes: map[netip.Addr]int{}}
			conns[s.Local.Port()] = a
		}
		a.total++
		a.states[name]++
		a.remotes[s.Remote.Addr()]++
	}

	out := &Ports{Listeners: []Listener{}, Connections: []PortConnections{}}
	// Over the limit, exposed listeners stay: they are the ones severity is about.
	sort.Slice(keys, func(i, j int) bool {
		li, lj := keys[i].addr.IsLoopback(), keys[j].addr.IsLoopback()
		if li != lj {
			return !li
		}
		return lessKey(keys[i], keys[j])
	})
	if len(keys) > MaxListeners {
		for _, k := range keys[MaxListeners:] {
			delete(inodes, k)
		}
		keys, out.Truncated = keys[:MaxListeners], true
	}
	sort.Slice(keys, func(i, j int) bool { return lessKey(keys[i], keys[j]) })
	for _, k := range keys {
		out.Listeners = append(out.Listeners, Listener{Protocol: k.proto, Address: k.addr.String(), Port: int(k.port)})
	}

	for port, a := range conns {
		pc := PortConnections{Protocol: "tcp", Port: int(port), Total: a.total, States: a.states, Sources: len(a.remotes), TopSources: []SourceCount{}}
		// Loopback clients (the host talking to itself) are counted in sources but never listed.
		var top []netip.Addr
		for r := range a.remotes {
			if !r.IsLoopback() && !r.IsUnspecified() {
				top = append(top, r)
			}
		}
		sort.Slice(top, func(i, j int) bool {
			if a.remotes[top[i]] != a.remotes[top[j]] {
				return a.remotes[top[i]] > a.remotes[top[j]]
			}
			return top[i].Less(top[j])
		})
		for _, r := range top[:min(len(top), MaxTopSources)] {
			pc.TopSources = append(pc.TopSources, SourceCount{Address: r.String(), Connections: a.remotes[r]})
		}
		out.Connections = append(out.Connections, pc)
	}
	if len(out.Connections) > MaxConnectionPorts {
		sort.Slice(out.Connections, func(i, j int) bool { return out.Connections[i].Total > out.Connections[j].Total })
		out.Connections, out.Truncated = out.Connections[:MaxConnectionPorts], true
	}
	sort.Slice(out.Connections, func(i, j int) bool { return out.Connections[i].Port < out.Connections[j].Port })
	return out, inodes
}

// inbound reports whether a TCP socket was accepted by one of the listeners on its local port: the listener is bound
// to every interface, or to the socket's local address.
func inbound(s Socket, listeners []netip.Addr) bool {
	for _, a := range listeners {
		if a.IsUnspecified() || a == s.Local.Addr() {
			return true
		}
	}
	return false
}

func lessKey(a, b listenerKey) bool {
	if a.proto != b.proto {
		return a.proto < b.proto
	}
	if a.port != b.port {
		return a.port < b.port
	}
	return a.addr.Less(b.addr)
}

// ProcessNames finds the process that owns each wanted socket inode by walking /proc/<pid>/fd, and returns
// inode → name (/proc/<pid>/comm). It stops when every inode is found or the budget runs out; complete is false when
// the budget ran out first. Without root only the agent user's own processes can be read; the others stay unnamed.
func (h Host) ProcessNames(wanted map[uint64]bool, budget time.Duration) (found map[uint64]string, complete bool) {
	found = map[uint64]string{}
	if len(wanted) == 0 {
		return found, true
	}
	deadline := time.Now().Add(budget)
	procDir := h.path("/proc")
	entries, err := os.ReadDir(procDir)
	if err != nil {
		return found, false
	}
	for _, e := range entries {
		pid := e.Name()
		if pid[0] < '0' || pid[0] > '9' {
			continue
		}
		if len(found) == len(wanted) {
			break
		}
		if time.Now().After(deadline) {
			return found, false
		}
		fdDir := filepath.Join(procDir, pid, "fd")
		fds, err := os.ReadDir(fdDir)
		if err != nil {
			continue // another user's process, or it exited
		}
		var name string
		for _, fd := range fds {
			link, err := os.Readlink(filepath.Join(fdDir, fd.Name()))
			if err != nil || !strings.HasPrefix(link, "socket:[") {
				continue
			}
			ino, err := strconv.ParseUint(strings.TrimSuffix(link[len("socket:["):], "]"), 10, 64)
			if err != nil || !wanted[ino] {
				continue
			}
			if _, done := found[ino]; done {
				continue
			}
			if name == "" {
				b, err := os.ReadFile(filepath.Join(procDir, pid, "comm"))
				if err != nil {
					break
				}
				name = CleanProcessName(b)
				if name == "" {
					break
				}
			}
			found[ino] = name
		}
	}
	return found, true
}

// PortOwners returns the names of the programs that listen on the given TCP ports, on any address but loopback. A
// program that cannot be found is "".
func (h Host) PortOwners(ports []uint16) map[uint16][]string {
	inodes := map[uint64]uint16{}
	wanted := map[uint64]bool{}
	for _, s := range h.Sockets() {
		if s.Protocol == "tcp" && s.State == stateListen && !s.Local.Addr().IsLoopback() && slices.Contains(ports, s.Local.Port()) {
			inodes[s.Inode], wanted[s.Inode] = s.Local.Port(), true
		}
	}
	names, _ := h.ProcessNames(wanted, ProcessScanBudget)
	out := map[uint16][]string{}
	for ino, p := range inodes {
		if !slices.Contains(out[p], names[ino]) {
			out[p] = append(out[p], names[ino])
		}
	}
	return out
}

// CleanProcessName trims the comm newline and replaces control characters and invalid UTF-8 with "?".
func CleanProcessName(b []byte) string {
	s := strings.TrimRight(string(b), "\n")
	var sb strings.Builder
	for len(s) > 0 {
		r, size := utf8.DecodeRuneInString(s)
		switch {
		case r == utf8.RuneError && size == 1, r < 0x20, r == 0x7f:
			sb.WriteByte('?')
		default:
			sb.WriteString(s[:size])
		}
		s = s[size:]
	}
	return strings.TrimSpace(sb.String()) // comm is at most 15 bytes: at most 45 after replacement
}
