//go:build linux

package killsessions

import (
	"errors"
	"net"
	"net/netip"
	"syscall"
	"testing"
	"time"
)

// TestKillLoopback destroys the server side of a real loopback TCP
// connection. It needs CAP_NET_ADMIN; without it the test is skipped.
// On a kernel without CONFIG_INET_DIAG_DESTROY it checks ErrUnsupported.
func TestKillLoopback(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			accepted <- c
		}
	}()
	client, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.Close() }()
	server := <-accepted
	defer func() { _ = server.Close() }()

	local := netip.MustParseAddrPort(ln.Addr().String()).Port()
	remote := netip.MustParseAddrPort(client.LocalAddr().String())

	live, err := List([]uint16{local})
	if err != nil {
		t.Fatal(err)
	}
	if len(live) != 1 || live[0].Remote != remote {
		t.Fatalf("List = %v, want one entry for %v", live, remote)
	}

	res, err := Kill([]Target{{LocalPort: local, Remote: remote}})
	switch {
	case errors.Is(err, syscall.EPERM), errors.Is(err, syscall.EACCES):
		t.Skipf("no CAP_NET_ADMIN: %v (%v)", err, res)
	case errors.Is(err, ErrUnsupported):
		if res.Killed != 0 {
			t.Fatalf("unsupported but killed=%d", res.Killed)
		}
		t.Skipf("kernel lacks INET_DIAG_DESTROY: %v", err)
	case err != nil:
		t.Fatal(err)
	}
	if res.Killed != 1 {
		t.Fatalf("result = %v", res)
	}
	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, err = client.Read(make([]byte, 1))
	var ne net.Error
	if err == nil || errors.As(err, &ne) && ne.Timeout() {
		t.Fatalf("client read after kill = %v, want reset or EOF", err)
	}
}
