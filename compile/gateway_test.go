package compile

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"strings"
	"testing"

	"meshvpn.local/core/bundle"
	"meshvpn.local/core/cbor"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/extsub"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
)

var (
	resA = bytes.Repeat([]byte{0x7a}, 16)
	resB = bytes.Repeat([]byte{0x7b}, 16)
)

func ssEndpoint(ref byte) extsub.ExternalEndpoint {
	return extsub.ExternalEndpoint{
		Ref: bytes.Repeat([]byte{ref}, 16), Protocol: "shadowsocks", Host: "203.0.113.7", Port: 8388,
		Creds: map[string]extsub.Scalar{"method": extsub.Text("aes-128-gcm"), "password": extsub.Text("example-password")},
	}
}

func TestExtDerivations(t *testing.T) {
	seen := map[string]bool{}
	for _, s := range []uint16{0, 1, 65534} {
		for _, r := range [][]byte{resA, resB} {
			ids := [][]byte{ExtExitRef(r, s), ExtExitInboundRef(r, s), ExtExitPathID(r, s)}
			for _, id := range ids {
				if len(id) != 16 || seen[string(id)] {
					t.Fatalf("ref %x: length or collision", id)
				}
				seen[string(id)] = true
			}
			a := ExtExitAddr(r, s)
			if !a.Is6() || a.As16()[0] != 0xfd {
				t.Fatalf("ext_addr %s is not an fd00::/8 address", a)
			}
			tag := ExtOutboundTag(r, s)
			if tag != "ext-"+hex.EncodeToString(ExtExitRef(r, s)) || len(tag) > 64 {
				t.Fatalf("tag %q", tag)
			}
		}
	}
}

func raw(t *testing.T, v any) cbor.RawMessage {
	t.Helper()
	b, err := cbor.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestGatewaySeats checks the delivery conditions of spec/bundle §4.2.3.
func TestGatewaySeats(t *testing.T) {
	gw := idOf("gateway")
	ent := func(typ uint8, id []byte) oplog.EntityKey { return oplog.EntityKey{Type: typ, ID: string(id)} }
	st := &oplog.State{Entities: map[oplog.EntityKey]map[uint64]cbor.RawMessage{
		ent(oplog.EntityNode, gw):                     {oplog.NodeRoles: raw(t, []string{"entry"})},
		ent(oplog.EntityResource, resA):               {oplog.ResourceKind: raw(t, uint64(1)), oplog.ResourceProvider: raw(t, "prov"), oplog.ResourceExitTrust: raw(t, uint64(70))},
		ent(oplog.EntityResource, resB):               {oplog.ResourceKind: raw(t, uint64(1)), oplog.ResourceDelivery: raw(t, uint64(2))},
		ent(oplog.EntitySeatLease, []byte("lease-0")): {oplog.SeatBeneficiary: raw(t, userU1)},
		ent(oplog.EntitySeatLease, []byte("lease-4")): {oplog.SeatNotAfter: raw(t, uint64(1000))},
	}}
	holder := oplog.Holder{Kind: oplog.HolderNode, ID: gw}
	seat := func(r []byte, idx uint64, lease string, compiled bool, h oplog.Holder) oplog.SeatView {
		return oplog.SeatView{Resource: r, SeatIdx: idx, Epoch: 3, LeaseID: []byte(lease), State: oplog.SeatActive, Holder: h, Compiled: compiled}
	}
	proj := &oplog.SeatProjection{Seats: []oplog.SeatView{
		seat(resA, 0, "lease-0", true, holder),  // delivered
		seat(resA, 1, "lease-1", false, holder), // revoked / released: not compiled
		seat(resA, 2, "lease-2", true, oplog.Holder{Kind: oplog.HolderDevice, ID: []byte("dev"), HasSlot: true}),
		seat(resA, 3, "lease-3", true, oplog.Holder{Kind: oplog.HolderNode, ID: idOf("gone")}),
		seat(resA, 4, "lease-4", true, holder), // not_after passed
		seat(resB, 0, "lease-b", true, holder), // direct delivery
	}}
	snap := &extsub.ExternalSubSnapshot{Version: 1, ResourceID: resA, Health: extsub.HealthActive,
		Endpoints: []extsub.ExternalEndpoint{ssEndpoint(1)}}
	snaps := map[string]*extsub.ExternalSubSnapshot{string(resA): snap, string(resB): {Version: 1, ResourceID: resB, Health: extsub.HealthActive, Endpoints: snap.Endpoints}}
	got := must(GatewaySeats(st, proj, snaps, 2000))
	if len(got) != 1 || got[0].Seat != 0 || got[0].Epoch != 3 || !bytes.Equal(got[0].Gateway, gw) ||
		!bytes.Equal(got[0].Beneficiary, userU1) || got[0].ExitTrust != 70 {
		t.Fatalf("delivered seats = %+v", got)
	}
	if want := must(extsub.ProviderDomainID("prov", resA)); !bytes.Equal(got[0].Provider, want) {
		t.Fatalf("provider id %x, want %x", got[0].Provider, want)
	}
	for _, h := range []uint8{extsub.HealthQuotaExhausted, extsub.HealthExpired, extsub.HealthBannedSuspected, extsub.HealthDeadSuspected} {
		bad := *snap
		bad.Health = h
		if got := must(GatewaySeats(st, proj, map[string]*extsub.ExternalSubSnapshot{string(resA): &bad}, 2000)); len(got) != 0 {
			t.Fatalf("health %d delivered %d seats", h, len(got))
		}
	}
	if got := must(GatewaySeats(st, proj, nil, 2000)); len(got) != 0 {
		t.Fatal("delivered without a snapshot")
	}
}

func fixtureSeats() []GatewaySeat {
	pid := must(extsub.ProviderDomainID("prov", resA))
	return []GatewaySeat{
		{Resource: resA, Seat: 0, Epoch: 1, Gateway: nodeE, Beneficiary: userU1, Provider: pid, Endpoints: []extsub.ExternalEndpoint{ssEndpoint(1), ssEndpoint(2)}},
		{Resource: resA, Seat: 1, Epoch: 1, Gateway: nodeX, Provider: pid, Endpoints: []extsub.ExternalEndpoint{ssEndpoint(1)}},
	}
}

// TestGatewayDeviceView projects seats on gateway E into device views: a
// logical exit with an inner SOCKS5 inbound and the path E → exit is emitted
// only for devices of the user holding the seat's beneficiary lease, with
// reserve standing and no provider data in the bytes. A non-holder's view has
// no trace of the exit, unassigned pool seats are not emitted, and a seat on X
// (no entry in the bucket) is not offered.
func TestGatewayDeviceView(t *testing.T) {
	f := newFixture(t)
	st := f.state(t, f.ops)
	in := fixtureView()
	pidA := must(extsub.ProviderDomainID("prov", resA))
	pidB := must(extsub.ProviderDomainID("prov-b", resB))
	in.Gateway = append(fixtureSeats(),
		GatewaySeat{Resource: resB, Seat: 0, Epoch: 1, Gateway: nodeE, Beneficiary: userU2, Provider: pidB, Endpoints: []extsub.ExternalEndpoint{ssEndpoint(3)}},
		GatewaySeat{Resource: resB, Seat: 1, Epoch: 1, Gateway: nodeE, Beneficiary: nil, Provider: pidB, Endpoints: []extsub.ExternalEndpoint{ssEndpoint(4)}},
	)
	refA0 := ExtExitRef(resA, 0)
	refA1 := ExtExitRef(resA, 1)
	refB0 := ExtExitRef(resB, 0)
	refB1 := ExtExitRef(resB, 1)

	assertNoTrace := func(t *testing.T, v *bundle.ClientView, res []byte, seat uint16, pid []byte) {
		t.Helper()
		ref := ExtExitRef(res, seat)
		pathID := ExtExitPathID(res, seat)
		addr := ExtExitAddr(res, seat).AsSlice()
		for _, n := range v.Nodes {
			if bytes.Equal(n.Ref, ref) || bytes.Equal(n.Overlay, addr) || (len(pid) > 0 && bytes.Equal(n.Provider, pid)) {
				t.Fatalf("non-holder view contains exit node for %x/%d: %+v", res, seat, n)
			}
		}
		for _, p := range v.Paths {
			if bytes.Equal(p.ID, pathID) || bytes.Equal(p.Exit, ref) {
				t.Fatalf("non-holder view contains path for %x/%d: %+v", res, seat, p)
			}
		}
		enc := must(v.Encode())
		for _, leak := range [][]byte{ref, pathID, addr} {
			if bytes.Contains(enc, leak) {
				t.Fatalf("non-holder view leaks %x", leak)
			}
		}
		if len(pid) > 0 && bytes.Contains(enc, pid) {
			t.Fatalf("non-holder view leaks provider id %x", pid)
		}
	}

	// u1 holds (resA, 0) across both devices devA and devB; u1 does not hold resB.
	for _, dev := range [][]byte{devA, devB} {
		v, _, err := DeviceBundle(st, f.sec, dev, in, tNow)
		if err != nil {
			t.Fatal(err)
		}
		var ext *bundle.LogicalNode
		for i := range v.Nodes {
			switch {
			case bytes.Equal(v.Nodes[i].Ref, refA0):
				ext = &v.Nodes[i]
			case bytes.Equal(v.Nodes[i].Ref, refA1):
				t.Fatal("seat on a gateway without an entry in the bucket was offered")
			}
		}
		if ext == nil || ext.Standing != bundle.StandingReserve || ext.Caps&CapExit == 0 || len(ext.Inbounds) != 1 ||
			ext.Inbounds[0].Transport.Protocol != ExtExitProtocol || ext.Inbounds[0].Port != ExtExitPort ||
			!bytes.Equal(ext.Overlay, ExtExitAddr(resA, 0).AsSlice()) || !bytes.Equal(ext.Provider, pidA) {
			t.Fatalf("device %s: ext node %+v", dev, ext)
		}
		var found bool
		for _, p := range v.Paths {
			if bytes.Equal(p.ID, ExtExitPathID(resA, 0)) {
				found = bytes.Equal(p.Entry, nodeE) && bytes.Equal(p.Exit, refA0) && len(p.Hops) == 1 && bytes.Equal(p.Hops[0], refA0)
			}
		}
		if !found {
			t.Fatalf("device %s: no path E → ext", dev)
		}
		assertNoTrace(t, v, resB, 0, pidB)
		assertNoTrace(t, v, resB, 1, pidB)
		enc := must(v.Encode())
		for _, leak := range [][]byte{[]byte("203.0.113.7"), {203, 0, 113, 7}, []byte("example-password"), resA, resB} {
			if bytes.Contains(enc, leak) {
				t.Fatalf("view leaks %q", leak)
			}
		}
	}

	// u2 (devD) holds (resB, 0); must see no trace of resA or unassigned (resB, 1).
	vD, _, err := DeviceBundle(st, f.sec, devD, in, tNow)
	if err != nil {
		t.Fatal(err)
	}
	var foundB0 bool
	for _, n := range vD.Nodes {
		if bytes.Equal(n.Ref, refB0) {
			foundB0 = true
		}
		if bytes.Equal(n.Ref, refB1) {
			t.Fatal("unassigned pool seat offered")
		}
	}
	if !foundB0 {
		t.Fatal("holder u2 did not receive its own exit (resB, 0)")
	}
	assertNoTrace(t, vD, resA, 0, pidA)
	assertNoTrace(t, vD, resA, 1, pidA)

	// u4 (devF) holds no seat at all; must see no trace of resA or resB.
	vF, _, err := DeviceBundle(st, f.sec, devF, in, tNow)
	if err != nil {
		t.Fatal(err)
	}
	assertNoTrace(t, vF, resA, 0, pidA)
	assertNoTrace(t, vF, resA, 1, pidA)
	assertNoTrace(t, vF, resB, 0, pidB)
	assertNoTrace(t, vF, resB, 1, pidB)
}

// TestGatewayNodeRoundTrip seals the NodeExtOutbound of E, opens it as the
// node does and compiles the node's ExtOutbounds; expiry and revocation
// (no delivered seat) remove the outbound.
func TestGatewayNodeRoundTrip(t *testing.T) {
	f := newFixture(t)
	st := f.state(t, f.ops)
	seats := fixtureSeats()
	notAfter := hlc.New((tNow+3600)*1000, 0).Uint64()
	xs := must(ExtOutbounds(seats, nodeE, notAfter))
	if len(xs) != 1 || xs[0].OutboundTag != ExtOutboundTag(resA, 0) || xs[0].NotAfter != notAfter || len(xs[0].Endpoints) != 2 {
		t.Fatalf("ext outbounds of E: %+v", xs)
	}
	sk, pk := boxKeys(crypto.GenerateBoxKey(rand.Reader))
	netID := bytes.Repeat([]byte{9}, 32)
	box := must(bundle.SealNodeExtCreds(rand.Reader, pk, netID, nodeE, 7, xs[0]))
	opened, err := bundle.OpenNodeExtCreds(sk[:], &box, netID, nodeE, 7)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bundle.OpenNodeExtCreds(sk[:], &box, netID, nodeE, 8); bundle.Code(err) != bundle.CodeNodeExtCredsOpenFailed {
		t.Fatalf("replay under another seq: %v", err)
	}
	ns := must(NodeSlots(st, f.sec, nodeE, tNow))
	compileE := func(now int64, ext []*extsub.NodeExtOutbound) DesiredNodeOutput {
		return must(DesiredNodeWithNext(NodeInput{
			State: st, NodeID: nodeE, Generation: 7, Slots: ns, NodeKeys: f.keys[string(nodeE)],
			Now: now, Overlay: fixtureOverlay(), ProbeSink: fixtureSink, Ext: ext,
		}))
	}
	out := compileE(tNow, []*extsub.NodeExtOutbound{opened})
	d := out.Desired
	if len(d.ExtOutbounds) != 1 {
		t.Fatalf("ext outbounds %v", d.ExtOutbounds)
	}
	x := d.ExtOutbounds[0]
	if x.Tag != ExtOutboundTag(resA, 0) || x.ExitAddr != ExtExitAddr(resA, 0) || x.ExitPort != ExtExitPort ||
		len(x.Endpoints) != 2 || x.Endpoints[0].Creds["password"] != "example-password" || x.NotAfter != tNow+3600 {
		t.Fatalf("ext outbound %+v", x)
	}
	if out.NextChangeAt == 0 || out.NextChangeAt > tNow+3600 {
		t.Fatalf("next change %d does not cover the ext expiry", out.NextChangeAt)
	}
	if s := d.String() + x.String() + x.Endpoints[0].String(); strings.Contains(s, "example-password") || strings.Contains(s, "203.0.113.7") {
		t.Fatalf("redaction leaks: %s", s)
	}
	if d := compileE(tNow+3601, []*extsub.NodeExtOutbound{opened}).Desired; len(d.ExtOutbounds) != 0 {
		t.Fatal("expired ext outbound kept")
	}
	// Revocation: the seat is no longer delivered, so E gets no NodeExtCreds.
	if xs := must(ExtOutbounds(nil, nodeE, notAfter)); len(xs) != 0 {
		t.Fatal("ext outbound without a delivered seat")
	}
	// A seat not_after earlier than the bundle shortens the projection.
	seats[0].NotAfter = tNow + 60
	if xs := must(ExtOutbounds(seats, nodeE, notAfter)); xs[0].NotAfter != hlc.New((tNow+60)*1000, 0).Uint64() {
		t.Fatalf("not_after %d", xs[0].NotAfter)
	}
}

func boxKeys(sk crypto.BoxPrivateKey, pk crypto.BoxPublicKey, err error) (crypto.BoxPrivateKey, crypto.BoxPublicKey) {
	if err != nil {
		panic(err)
	}
	return sk, pk
}
