// Package killsessions forcibly closes live TCP connections of a proxy
// engine (Xray) by asking the kernel to destroy their sockets.
//
// Removing a user through the Xray API only stops new connections; the
// user's established sessions keep working until they go idle (ADR-0015). The first Xray driver therefore
// revokes live sessions by destroying the server-side sockets through
// netlink SOCK_DIAG (inet_diag) SOCK_DESTROY, the same mechanism as
// `ss -K`. It needs Linux with CONFIG_INET_DIAG_DESTROY and CAP_NET_ADMIN.
//
// Only TCP is supported. Transports where one TCP connection carries
// several users (XHTTP or gRPC behind a CDN, mux) and UDP transports cannot
// be revoked this way; see CONTROL_PLANE §11a.
package killsessions

import (
	"errors"
	"fmt"
	"net/netip"
)

// ErrUnsupported is returned when the platform or the kernel cannot
// destroy sockets (non-Linux build, or a kernel without
// CONFIG_INET_DIAG_DESTROY). A caller must never treat it as success:
// the sessions are still alive.
var ErrUnsupported = errors.New("killsessions: socket destroy is not supported")

// Target selects the server-side TCP sockets of one client connection.
type Target struct {
	// LocalPort is the port of the engine's inbound (the server side).
	LocalPort uint16
	// Remote is the client address and port as seen by the server.
	// IPv4-mapped IPv6 addresses are treated as IPv4.
	Remote netip.AddrPort
}

// Result reports what Kill did. A failed or unsupported call may still
// have destroyed some sockets; the counts are always meaningful.
type Result struct {
	// Killed is the number of sockets destroyed.
	Killed int
	// NotFound is the number of targets without a live socket (the
	// connection had already closed).
	NotFound int
	// Failed is the number of sockets the kernel refused to destroy.
	Failed int
}

func (r Result) String() string {
	return fmt.Sprintf("killed=%d not_found=%d failed=%d", r.Killed, r.NotFound, r.Failed)
}

// Kill destroys every live TCP socket that matches one of targets.
// It returns ErrUnsupported (errors.Is) when the kernel cannot destroy
// sockets, and a joined error of per-socket failures otherwise.
func Kill(targets []Target) (Result, error) {
	if len(targets) == 0 {
		return Result{}, nil
	}
	t, err := openTransport()
	if err != nil {
		return Result{Failed: len(targets)}, err
	}
	defer t.close()
	return kill(t, targets)
}

// List returns the client endpoints of all live TCP connections whose
// local port is one of ports. The session tracker uses it to forget
// connections that have closed.
func List(ports []uint16) ([]Target, error) {
	t, err := openTransport()
	if err != nil {
		return nil, err
	}
	defer t.close()
	return list(t, ports)
}

// sockID is the kernel's inet_diag_sockid, in host representation.
type sockID struct {
	family uint8 // afInet or afInet6
	sport  uint16
	dport  uint16
	src    [16]byte
	dst    [16]byte
	ifidx  uint32
	cookie [2]uint32
}

func (s sockID) remote() netip.AddrPort {
	var a netip.Addr
	if s.family == afInet {
		a = netip.AddrFrom4([4]byte(s.dst[:4]))
	} else {
		a = netip.AddrFrom16(s.dst).Unmap()
	}
	return netip.AddrPortFrom(a, s.dport)
}

// transport is the kernel interface; the Linux implementation speaks
// netlink, tests use a fake.
type transport interface {
	// dump lists TCP sockets of one address family that are not
	// listening and not in TIME_WAIT.
	dump(family uint8) ([]sockID, error)
	// destroy destroys one socket. It returns errNoSocket if the socket
	// is gone and errNotSupported if the kernel cannot destroy sockets.
	destroy(id sockID) error
	close()
}

var (
	errNoSocket     = errors.New("no such socket")
	errNotSupported = errors.New("kernel lacks CONFIG_INET_DIAG_DESTROY")
)

const (
	afInet  = 2
	afInet6 = 10
)

func normalize(t Target) Target {
	return Target{LocalPort: t.LocalPort, Remote: netip.AddrPortFrom(t.Remote.Addr().Unmap(), t.Remote.Port())}
}

func dumpAll(t transport) ([]sockID, error) {
	var all []sockID
	for _, fam := range []uint8{afInet, afInet6} {
		ids, err := t.dump(fam)
		if err != nil {
			return nil, fmt.Errorf("killsessions: dump family %d: %w", fam, err)
		}
		all = append(all, ids...)
	}
	return all, nil
}

func kill(t transport, targets []Target) (Result, error) {
	want := make(map[Target]bool, len(targets))
	for _, tg := range targets {
		want[normalize(tg)] = false
	}
	var res Result
	ids, err := dumpAll(t)
	if err != nil {
		res.Failed = len(want)
		return res, err
	}
	var errs []error
	for _, id := range ids {
		k := Target{LocalPort: id.sport, Remote: id.remote()}
		if _, ok := want[k]; !ok {
			continue
		}
		want[k] = true
		switch err := t.destroy(id); {
		case err == nil:
			res.Killed++
		case errors.Is(err, errNoSocket):
			// Closed between dump and destroy: nothing left to revoke.
		case errors.Is(err, errNotSupported):
			res.Failed++
			return finish(res, want), fmt.Errorf("%w: %w", ErrUnsupported, err)
		default:
			res.Failed++
			errs = append(errs, fmt.Errorf("killsessions: destroy port %d: %w", id.sport, err))
		}
	}
	return finish(res, want), errors.Join(errs...)
}

// finish counts the targets that matched no socket.
func finish(res Result, want map[Target]bool) Result {
	for _, seen := range want {
		if !seen {
			res.NotFound++
		}
	}
	return res
}

func list(t transport, ports []uint16) ([]Target, error) {
	pset := make(map[uint16]bool, len(ports))
	for _, p := range ports {
		pset[p] = true
	}
	ids, err := dumpAll(t)
	if err != nil {
		return nil, err
	}
	var out []Target
	for _, id := range ids {
		if pset[id.sport] {
			out = append(out, Target{LocalPort: id.sport, Remote: id.remote()})
		}
	}
	return out, nil
}
