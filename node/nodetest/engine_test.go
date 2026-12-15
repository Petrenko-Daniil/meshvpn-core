package nodetest_test

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"meshvpn.local/core/node"
	"meshvpn.local/core/node/nodetest"
)

var (
	keyA = strings.Repeat("a", 32) + ":0"
	keyB = strings.Repeat("b", 32) + ":0"
	keyC = strings.Repeat("c", 32) + ":1"

	uuidOld = node.Credential{UUID: "00000000-0000-4000-8000-000000000001"}
	uuidNew = node.Credential{UUID: "00000000-0000-4000-8000-000000000002"}
	uuidB   = node.Credential{UUID: "00000000-0000-4000-8000-000000000003"}
	pwA     = node.Credential{Password: "pw-a"} //nolint:gosec // fake
)

func baseNode() node.DesiredNode {
	return node.DesiredNode{
		NodeID:     strings.Repeat("1", 64),
		Generation: 1,
		Inbounds: []node.Inbound{
			{
				Tag:        "in-rv",
				Transport:  node.RealityVision,
				ListenPort: 443,
				Params: node.TransportParams{Reality: &node.RealityParams{
					Dest: "www.example.com:443", ServerNames: []string{"www.example.com"},
					PrivateKey: "reality/0", ShortIDs: []string{"0a"},
				}},
				Users: []node.User{
					{Key: keyA, Creds: []node.Credential{uuidOld}},
					{Key: keyB, Creds: []node.Credential{uuidB}},
				},
			},
			{
				Tag:        "in-hy2",
				Transport:  node.Hysteria2,
				ListenPort: 443, // UDP; coexists with Reality on TCP/443
				Params:     node.TransportParams{Hysteria2: &node.Hysteria2Params{Cert: "hy2/tls"}},
				Users:      []node.User{{Key: keyA, Creds: []node.Credential{pwA}}},
			},
		},
	}
}

func mustAdd(t *testing.T, eng *nodetest.Engine, key, inbound string, cred node.Credential) {
	t.Helper()
	if err := eng.AddSession(node.SessionInfo{UserKey: key, Inbound: inbound, RemoteFamily: node.AddrFamilyIPv4}, cred); err != nil {
		t.Fatalf("AddSession(%s, %s): %v", key, inbound, err)
	}
}

func sessionsOf(t *testing.T, eng *nodetest.Engine) []node.SessionInfo {
	t.Helper()
	s, err := eng.Sessions(context.Background())
	if err != nil {
		t.Fatalf("Sessions(): %v", err)
	}
	return s
}

func TestFakeEngineAtomicity(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	eng := nodetest.New()
	defer func() { _ = eng.Close() }()

	if err := eng.AddSession(node.SessionInfo{UserKey: keyA, Inbound: "in-rv"}, uuidOld); !errors.Is(err, nodetest.ErrUnauthorized) {
		t.Fatalf("AddSession before Apply = %v, want ErrUnauthorized", err)
	}
	if err := eng.Apply(ctx, baseNode()); err != nil {
		t.Fatalf("Apply(): %v", err)
	}
	mustAdd(t, eng, keyA, "in-rv", uuidOld)
	if err := eng.AddSession(node.SessionInfo{UserKey: keyA, Inbound: "in-rv"}, uuidB); !errors.Is(err, nodetest.ErrUnauthorized) {
		t.Fatalf("AddSession with another slot's cred = %v, want ErrUnauthorized", err)
	}

	boom := errors.New("apply failed")
	eng.FailNextApply(boom)
	if err := eng.Apply(ctx, node.DesiredNode{}); !errors.Is(err, boom) {
		t.Fatalf("Apply() = %v, want %v", err, boom)
	}
	bad := baseNode()
	bad.Generation = 2
	bad.Inbounds[1].Transport = node.XHTTP // TCP/443 now conflicts with Reality
	if err := eng.Apply(ctx, bad); !errors.Is(err, node.ErrInvalidNode) {
		t.Fatalf("Apply(bad) = %v, want ErrInvalidNode", err)
	}
	got, ok := eng.Applied()
	if !ok || got.Generation != 1 || eng.ApplyCount() != 1 || len(sessionsOf(t, eng)) != 1 {
		t.Fatalf("failed Apply changed state: gen=%d ok=%v count=%d", got.Generation, ok, eng.ApplyCount())
	}
}

func TestFakeEngineGraceAndRevocation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	eng := nodetest.New()
	defer func() { _ = eng.Close() }()

	d := baseNode()
	if err := eng.Apply(ctx, d); err != nil {
		t.Fatalf("Apply(): %v", err)
	}
	mustAdd(t, eng, keyA, "in-rv", uuidOld)
	mustAdd(t, eng, keyB, "in-rv", uuidB)
	mustAdd(t, eng, keyA, "in-hy2", pwA)

	// Grace window: slot A holds old and new creds; nothing is killed.
	d.Generation = 2
	d.Inbounds[0].Users[0].Creds = []node.Credential{uuidOld, uuidNew}
	if err := eng.Apply(ctx, d); err != nil {
		t.Fatalf("Apply(grace): %v", err)
	}
	mustAdd(t, eng, keyA, "in-rv", uuidNew)
	if n := len(sessionsOf(t, eng)); n != 4 {
		t.Fatalf("sessions during grace = %d, want 4", n)
	}

	// Grace ends: only sessions of the old cred die; slot B is removed from
	// in-rv; slot A on in-hy2 is untouched.
	d.Generation = 3
	d.Inbounds[0].Users = []node.User{{Key: keyA, Creds: []node.Credential{uuidNew}}}
	if err := eng.Apply(ctx, d); err != nil {
		t.Fatalf("Apply(grace end): %v", err)
	}
	s := sessionsOf(t, eng)
	if len(s) != 2 || s[0].Inbound != "in-hy2" || s[1].Inbound != "in-rv" || s[1].UserKey != keyA {
		t.Fatalf("sessions after grace end = %+v, want A on in-hy2 and A (new cred) on in-rv", s)
	}

	// Replacing a credential without grace kills its sessions; removing an
	// inbound kills all of its sessions.
	d.Generation = 4
	d.Inbounds[1].Users[0].Creds = []node.Credential{{Password: "pw-a2"}}
	d.Inbounds[0].Users = append(d.Inbounds[0].Users, node.User{Key: keyC, Creds: []node.Credential{uuidB}})
	if err := eng.Apply(ctx, d); err != nil {
		t.Fatalf("Apply(rotate): %v", err)
	}
	if s := sessionsOf(t, eng); len(s) != 1 || s[0].Inbound != "in-rv" {
		t.Fatalf("sessions after rotation = %+v, want only A on in-rv", s)
	}
	mustAdd(t, eng, keyC, "in-rv", uuidB)
	d.Generation = 5
	d.Inbounds = d.Inbounds[1:]
	if err := eng.Apply(ctx, d); err != nil {
		t.Fatalf("Apply(remove inbound): %v", err)
	}
	if s := sessionsOf(t, eng); len(s) != 0 {
		t.Fatalf("sessions after inbound removal = %+v, want none", s)
	}

	mustAdd(t, eng, keyA, "in-hy2", node.Credential{Password: "pw-a2"})
	if killed, err := eng.KillSessions(ctx, keyA); err != nil || killed != 1 {
		t.Fatalf("KillSessions() = (%d, %v), want (1, nil)", killed, err)
	}
}

func TestFakeEngineAWGPeerChangeRevokes(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	eng := nodetest.New()
	defer func() { _ = eng.Close() }()

	peer := node.Credential{
		AWGPublicKey: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
		AllowedAddrs: []netip.Prefix{netip.MustParsePrefix("10.66.0.2/32")},
	}
	d := baseNode()
	d.Inbounds = []node.Inbound{{
		Tag: "in-awg", Transport: node.AmneziaWG, ListenPort: 51820,
		Params: node.TransportParams{AWG: &node.AWGParams{
			PrivateKey: "awg/0", Pool4: netip.MustParsePrefix("10.66.0.0/16"),
			Addr4: netip.MustParseAddr("10.66.0.1"), MTU: 1380,
		}},
		Users: []node.User{{Key: keyA, Creds: []node.Credential{peer}}},
	}}
	if err := eng.Apply(ctx, d); err != nil {
		t.Fatalf("Apply(): %v", err)
	}
	mustAdd(t, eng, keyA, "in-awg", peer)

	d = d.Clone()
	d.Generation = 2
	d.Inbounds[0].Users[0].Creds[0].AllowedAddrs[0] = netip.MustParsePrefix("10.66.0.3/32")
	if err := eng.Apply(ctx, d); err != nil {
		t.Fatalf("Apply(): %v", err)
	}
	if s := sessionsOf(t, eng); len(s) != 0 {
		t.Fatalf("peer with changed address kept sessions: %+v", s)
	}
}

func TestFakeEngineClosedErrors(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	eng := nodetest.New()
	if err := eng.Close(); err != nil {
		t.Fatalf("Close() error: %v", err)
	}
	if err := eng.Apply(ctx, baseNode()); !errors.Is(err, node.ErrEngineClosed) {
		t.Fatalf("Apply after Close = %v, want ErrEngineClosed", err)
	}
	if err := eng.AddSession(node.SessionInfo{UserKey: keyA, Inbound: "in-rv"}, uuidOld); !errors.Is(err, node.ErrEngineClosed) {
		t.Fatalf("AddSession after Close = %v, want ErrEngineClosed", err)
	}
	if _, err := eng.KillSessions(ctx, keyA); !errors.Is(err, node.ErrEngineClosed) {
		t.Fatalf("KillSessions after Close = %v, want ErrEngineClosed", err)
	}
	if _, err := eng.Sessions(ctx); !errors.Is(err, node.ErrEngineClosed) {
		t.Fatalf("Sessions after Close = %v, want ErrEngineClosed", err)
	}
}
