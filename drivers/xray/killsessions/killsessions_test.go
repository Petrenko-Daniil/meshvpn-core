package killsessions

import (
	"errors"
	"net/netip"
	"testing"
)

type fakeTransport struct {
	socks     []sockID
	destroyed []sockID
	// errFor returns the destroy error for a socket (nil = success).
	errFor func(sockID) error
}

func (f *fakeTransport) dump(family uint8) ([]sockID, error) {
	var out []sockID
	for _, s := range f.socks {
		if s.family == family {
			out = append(out, s)
		}
	}
	return out, nil
}

func (f *fakeTransport) destroy(id sockID) error {
	if f.errFor != nil {
		if err := f.errFor(id); err != nil {
			return err
		}
	}
	f.destroyed = append(f.destroyed, id)
	return nil
}

func (f *fakeTransport) close() {}

func v4(local uint16, remote string) sockID {
	ap := netip.MustParseAddrPort(remote)
	id := sockID{family: afInet, sport: local, dport: ap.Port()}
	a := ap.Addr().As4()
	copy(id.dst[:], a[:])
	return id
}

func v6(local uint16, remote string) sockID {
	ap := netip.MustParseAddrPort(remote)
	id := sockID{family: afInet6, sport: local, dport: ap.Port()}
	id.dst = ap.Addr().As16()
	return id
}

func tg(local uint16, remote string) Target {
	return Target{LocalPort: local, Remote: netip.MustParseAddrPort(remote)}
}

func TestKillMatchesOnlyTargets(t *testing.T) {
	f := &fakeTransport{socks: []sockID{
		v4(18001, "198.51.100.7:40000"),
		v4(18001, "198.51.100.7:40001"), // same client, other connection: keep
		v4(18002, "198.51.100.7:40000"), // other inbound: keep
		v6(18001, "[::ffff:198.51.100.8]:40002"),
		v6(18001, "[2001:db8::1]:40003"),
	}}
	res, err := kill(f, []Target{
		tg(18001, "198.51.100.7:40000"),
		tg(18001, "198.51.100.8:40002"), // matches the v4-mapped socket
		tg(18001, "[2001:db8::1]:40003"),
		tg(18001, "198.51.100.9:1"), // already closed
	})
	if err != nil {
		t.Fatal(err)
	}
	if res != (Result{Killed: 3, NotFound: 1}) {
		t.Fatalf("result = %v", res)
	}
	if len(f.destroyed) != 3 {
		t.Fatalf("destroyed %d sockets", len(f.destroyed))
	}
}

// Without CONFIG_INET_DIAG_DESTROY the kernel answers EOPNOTSUPP; Kill
// must report ErrUnsupported, never success.
func TestKillUnsupportedKernel(t *testing.T) {
	f := &fakeTransport{
		socks:  []sockID{v4(18001, "198.51.100.7:40000"), v4(18001, "198.51.100.7:40001")},
		errFor: func(sockID) error { return errNotSupported },
	}
	res, err := kill(f, []Target{tg(18001, "198.51.100.7:40000"), tg(18001, "198.51.100.7:40001")})
	if !errors.Is(err, ErrUnsupported) {
		t.Fatalf("err = %v, want ErrUnsupported", err)
	}
	if res.Killed != 0 || res.Failed == 0 {
		t.Fatalf("result = %v, want no kills and a failure", res)
	}
}

func TestKillPartialFailure(t *testing.T) {
	denied := errors.New("operation not permitted")
	f := &fakeTransport{
		socks: []sockID{v4(18001, "198.51.100.7:40000"), v4(18001, "198.51.100.7:40001")},
		errFor: func(id sockID) error {
			if id.dport == 40001 {
				return denied
			}
			return nil
		},
	}
	res, err := kill(f, []Target{tg(18001, "198.51.100.7:40000"), tg(18001, "198.51.100.7:40001")})
	if !errors.Is(err, denied) || errors.Is(err, ErrUnsupported) {
		t.Fatalf("err = %v", err)
	}
	if res != (Result{Killed: 1, Failed: 1}) {
		t.Fatalf("result = %v", res)
	}
}

func TestKillSocketVanished(t *testing.T) {
	f := &fakeTransport{
		socks:  []sockID{v4(18001, "198.51.100.7:40000")},
		errFor: func(sockID) error { return errNoSocket },
	}
	res, err := kill(f, []Target{tg(18001, "198.51.100.7:40000")})
	if err != nil || res != (Result{}) {
		t.Fatalf("res=%v err=%v", res, err)
	}
}

func TestList(t *testing.T) {
	f := &fakeTransport{socks: []sockID{v4(18001, "198.51.100.7:40000"), v4(22, "198.51.100.7:40001")}}
	got, err := list(f, []uint16{18001})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0] != tg(18001, "198.51.100.7:40000") {
		t.Fatalf("list = %v", got)
	}
}
