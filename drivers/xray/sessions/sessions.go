// Package sessions keeps an in-memory map "user → live connections" of an
// Xray server, built from Xray's access log. The Xray driver uses it to
// find the sockets to destroy when a user is revoked (ADR-0015,
// package killsessions).
//
// Privacy: the access log contains client IP addresses. The driver must
// never let Xray write it to disk. Xray's `log.access` is left empty (the
// access log then goes to Xray's stdout) or pointed at a FIFO, and the
// agent reads that stream with Tracker.Run. Lines are parsed in memory and
// discarded; only (inbound tag, client ip:port) per user is kept, and only
// while the connection is alive. `log.error` must likewise be a pipe or
// "none" (rejection messages also carry client addresses), and the
// agent's own logs must not print the parsed lines. If Xray runs under
// systemd, its stdout must not be connected to journald, which persists
// to /var/log/journal.
//
// The access log records only connection opens. Closed connections are
// removed by Prune, which the driver calls with the set of live sockets
// (killsessions.List); entries are never aged out by time alone, because a
// long-lived stream is exactly what revocation must catch.
package sessions

import (
	"bufio"
	"io"
	"net/netip"
	"strings"
	"sync"
)

// Conn is one client connection to an inbound.
type Conn struct {
	Inbound string         // inbound tag
	Remote  netip.AddrPort // client address as seen by the server
}

// Tracker maps users (Xray `email`) to their live connections.
// It is safe for concurrent use.
type Tracker struct {
	mu sync.Mutex
	// A (inbound, remote) pair belongs to at most one user at a time;
	// a new connection reusing the pair replaces the old owner.
	conns map[Conn]string
	max   int
}

// New returns a tracker holding at most maxConns connections (0 = no
// limit). When full, new connections are not recorded and Observe
// reports false; the driver should Prune and alert.
func New(maxConns int) *Tracker {
	return &Tracker{conns: make(map[Conn]string), max: maxConns}
}

// Observe parses one access-log line and records an accepted TCP
// connection that carries a user. It reports whether the line was
// recorded.
func (t *Tracker) Observe(line string) bool {
	c, user, ok := ParseAccess(line)
	if !ok {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, exists := t.conns[c]; !exists && t.max > 0 && len(t.conns) >= t.max {
		return false
	}
	t.conns[c] = user
	return true
}

// Run feeds every line of r (Xray stdout or an access-log FIFO) to
// Observe until r ends.
func (t *Tracker) Run(r io.Reader) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 4096), 64<<10)
	for sc.Scan() {
		t.Observe(sc.Text())
	}
	return sc.Err()
}

// Conns returns the recorded connections of user.
func (t *Tracker) Conns(user string) []Conn {
	t.mu.Lock()
	defer t.mu.Unlock()
	var out []Conn
	for c, u := range t.conns {
		if u == user {
			out = append(out, c)
		}
	}
	return out
}

// Forget drops all connections of user (after they were killed).
func (t *Tracker) Forget(user string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for c, u := range t.conns {
		if u == user {
			delete(t.conns, c)
		}
	}
}

// Prune drops connections for which alive returns false and returns how
// many were dropped.
func (t *Tracker) Prune(alive func(Conn) bool) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	n := 0
	for c := range t.conns {
		if !alive(c) {
			delete(t.conns, c)
			n++
		}
	}
	return n
}

// Len returns the number of recorded connections.
func (t *Tracker) Len() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.conns)
}

// ParseAccess parses an Xray access-log line of the form
//
//	[date time ]from [tcp:]IP:PORT accepted DEST [INBOUND -> OUTBOUND] email: USER
//
// ("->" or ">>" between the tags). Only accepted TCP connections with an
// email and an inbound tag are returned.
func ParseAccess(line string) (c Conn, user string, ok bool) {
	i := strings.Index(line, "from ")
	if i < 0 {
		return Conn{}, "", false
	}
	rest := line[i+len("from "):]
	src, rest, ok := strings.Cut(rest, " ")
	if !ok || !strings.HasPrefix(rest, "accepted ") {
		return Conn{}, "", false
	}
	if strings.HasPrefix(src, "udp:") {
		return Conn{}, "", false
	}
	src = strings.TrimPrefix(src, "tcp:")
	remote, err := netip.ParseAddrPort(src)
	if err != nil {
		return Conn{}, "", false
	}
	_, detour, ok := strings.Cut(rest, " [")
	if !ok {
		return Conn{}, "", false
	}
	detour, rest, ok = strings.Cut(detour, "]")
	if !ok {
		return Conn{}, "", false
	}
	inbound := detour
	for _, sep := range []string{" -> ", " >> "} {
		if in, _, found := strings.Cut(detour, sep); found {
			inbound = in
			break
		}
	}
	_, user, ok = strings.Cut(rest, " email: ")
	user = strings.TrimSpace(user)
	if !ok || user == "" || inbound == "" {
		return Conn{}, "", false
	}
	return Conn{Inbound: inbound, Remote: netip.AddrPortFrom(remote.Addr().Unmap(), remote.Port())}, user, true
}
