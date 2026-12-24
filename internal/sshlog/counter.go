package sshlog

import (
	"net/netip"
	"sort"
	"time"
)

// Limits (protocol §19.2).
const (
	MaxTopSources  = 50    // addresses sent per period
	maxSources     = 20000 // addresses counted one by one per period; attempts of further ones only add to the total
	maxConnections = 20000
	connectionLife = 10 * time.Minute // longer than any login may take (LoginGraceTime, 2 minutes by default)
	maxAge         = 24 * time.Hour   // older lines (a backlog after a long stop) are not counted
	futureLimit    = 5 * time.Minute
)

// Source is a remote address with its failed logins in the period.
type Source struct {
	Address  string `json:"address"`
	Attempts int64  `json:"attempts"`
	FirstAt  int64  `json:"first_at"`
	LastAt   int64  `json:"last_at"`
}

type sourceCount struct{ attempts, first, last int64 }

// connection is what one TCP connection was counted for. sshd writes several lines about the same failed login.
type connection struct {
	seen time.Time
	// presumed: counted once because the login did not succeed, before any rejected password was logged.
	presumed bool
}

// counter sums failed logins until flush. One failed login is one rejected password; a connection that named a user and
// ended without any password being rejected counts once.
type counter struct {
	attempts    int64
	sources     map[netip.Addr]*sourceCount
	overflow    bool
	connections map[netip.AddrPort]connection
}

func newCounter() *counter {
	return &counter{sources: map[netip.Addr]*sourceCount{}, connections: map[netip.AddrPort]connection{}}
}

func (c *counter) add(e event, now time.Time) {
	if e.at.Before(now.Add(-maxAge)) {
		return
	}
	if e.at.After(now.Add(futureLimit)) {
		e.at = now
	}
	conn, known := c.connections[e.source]
	if known && e.at.Sub(conn.seen) > connectionLife {
		known, conn = false, connection{} // the port was used again
	}
	n := e.rejected
	switch {
	case n == 0 && known: // already counted
	case n == 0:
		n, conn.presumed = 1, true
	case conn.presumed:
		n, conn.presumed = n-1, false
	}
	conn.seen = e.at
	if !known && len(c.connections) >= maxConnections {
		c.connections = map[netip.AddrPort]connection{}
	}
	c.connections[e.source] = conn
	if n <= 0 {
		return
	}
	c.attempts += n
	addr, at := e.source.Addr(), e.at.Unix()
	s := c.sources[addr]
	if s == nil {
		if len(c.sources) >= maxSources {
			c.overflow = true
			return
		}
		s = &sourceCount{first: at, last: at}
		c.sources[addr] = s
	}
	s.attempts += n
	s.first, s.last = min(s.first, at), max(s.last, at)
}

// flush returns the sums since the previous flush: the addresses with the most attempts first.
func (c *counter) flush(now time.Time) (attempts int64, sources int, top []Source, truncated bool) {
	top = make([]Source, 0, len(c.sources))
	for a, s := range c.sources {
		top = append(top, Source{Address: a.String(), Attempts: s.attempts, FirstAt: s.first, LastAt: s.last})
	}
	sort.Slice(top, func(i, j int) bool {
		if top[i].Attempts != top[j].Attempts {
			return top[i].Attempts > top[j].Attempts
		}
		return top[i].Address < top[j].Address
	})
	attempts, sources, truncated = c.attempts, len(top), c.overflow || len(top) > MaxTopSources
	top = top[:min(len(top), MaxTopSources)]
	c.attempts, c.sources, c.overflow = 0, map[netip.Addr]*sourceCount{}, false
	for k, conn := range c.connections {
		if now.Sub(conn.seen) > connectionLife {
			delete(c.connections, k)
		}
	}
	return attempts, sources, top, truncated
}
