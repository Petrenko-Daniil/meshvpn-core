package sessions

import (
	"net/netip"
	"strings"
	"testing"
)

func TestParseAccess(t *testing.T) {
	cases := []struct {
		line    string
		ok      bool
		inbound string
		remote  string
		user    string
	}{
		{"2026/12/11 20:27:01.123456 from 198.51.100.7:40000 accepted tcp:127.0.0.1:18080 [vless-in -> direct] email: u_1", true, "vless-in", "198.51.100.7:40000", "u_1"},
		{"2026/12/11 20:27:01 from tcp:198.51.100.7:40001 accepted tcp:example.com:443 [reality-in >> direct] email: u_2", true, "reality-in", "198.51.100.7:40001", "u_2"},
		{"from tcp:[2001:db8::1]:40002 accepted tcp:example.com:443 [in -> out] email: u_3", true, "in", "[2001:db8::1]:40002", "u_3"},
		{"from tcp:[::ffff:198.51.100.8]:40003 accepted tcp:example.com:443 [in] email: u_4", true, "in", "198.51.100.8:40003", "u_4"},
		{"from udp:198.51.100.7:40000 accepted udp:192.0.2.1:53 [in -> out] email: u_1", false, "", "", ""},
		{"from 198.51.100.7:40000 rejected  proxy/vless/encoding: invalid request user id", false, "", "", ""},
		{"from 198.51.100.7:40000 accepted tcp:127.0.0.1:18080 [vless-in -> direct]", false, "", "", ""},
		{"from 198.51.100.7:40000 accepted tcp:127.0.0.1:18080 email: u_1", false, "", "", ""},
		{"[Warning] core: Xray 26.11.9 started", false, "", "", ""},
	}
	for _, c := range cases {
		conn, user, ok := ParseAccess(c.line)
		if ok != c.ok {
			t.Errorf("%q: ok=%v", c.line, ok)
			continue
		}
		if !ok {
			continue
		}
		if conn.Inbound != c.inbound || conn.Remote != netip.MustParseAddrPort(c.remote) || user != c.user {
			t.Errorf("%q: got %v %q", c.line, conn, user)
		}
	}
}

func TestTracker(t *testing.T) {
	tr := New(0)
	log := strings.Join([]string{
		"from tcp:198.51.100.7:40000 accepted tcp:127.0.0.1:18080 [a -> direct] email: alice",
		"from tcp:198.51.100.7:40001 accepted tcp:127.0.0.1:18080 [a -> direct] email: alice",
		"from tcp:198.51.100.9:40000 accepted tcp:127.0.0.1:18080 [b -> direct] email: bob",
		"noise",
	}, "\n")
	if err := tr.Run(strings.NewReader(log)); err != nil {
		t.Fatal(err)
	}
	if got := len(tr.Conns("alice")); got != 2 {
		t.Fatalf("alice has %d conns", got)
	}
	// Port reuse by another user moves ownership.
	tr.Observe("from tcp:198.51.100.7:40001 accepted tcp:127.0.0.1:18080 [a -> direct] email: bob")
	if len(tr.Conns("alice")) != 1 || len(tr.Conns("bob")) != 2 {
		t.Fatalf("after reuse alice=%v bob=%v", tr.Conns("alice"), tr.Conns("bob"))
	}
	dead := netip.MustParseAddrPort("198.51.100.9:40000")
	if n := tr.Prune(func(c Conn) bool { return c.Remote != dead }); n != 1 {
		t.Fatalf("pruned %d", n)
	}
	tr.Forget("bob")
	if tr.Len() != 1 || len(tr.Conns("alice")) != 1 {
		t.Fatalf("len=%d", tr.Len())
	}
}

func TestTrackerCap(t *testing.T) {
	tr := New(1)
	if !tr.Observe("from 198.51.100.7:1 accepted tcp:x:1 [a] email: u") {
		t.Fatal("first rejected")
	}
	if tr.Observe("from 198.51.100.7:2 accepted tcp:x:1 [a] email: u") {
		t.Fatal("over cap accepted")
	}
}
