package compile

import (
	"bytes"
	"crypto/sha256"
	"net/netip"
	"slices"
	"testing"

	"meshvpn.local/core/bundle"
	"meshvpn.local/core/cbor"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/creds"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/node"
	"meshvpn.local/core/oplog"
)

// The fixture network. Every key and secret is a fake, low-entropy constant;
// addresses are documentation ranges.
//
//	entry E (192.0.2.10): reality-vision, xhttp, hysteria2, awg; bucket "default"
//	exit  X (198.51.100.20): reality-vision without a bucket; probe sink
//	u1: dA slot 0; dB slot 1 rotated to c_d = 1 with 24h grace; dC slot 2 revoked
//	u2: cred_gen 1 with 1h grace; dD slot 0 (manual)
//	u3: suspended, dE slot 0
//	u4: dF slot 0, its AWG lease loses an address conflict to u1 slot 0
const (
	tChange = 1_765_000_000 // Unix seconds of the rotations
	tNow    = tChange + 600 // inside every grace window
	tLater  = tChange + 200_000
)

var (
	master  = bytes.Repeat([]byte{0x42}, 32)
	nodeE   = idOf("node E")
	nodeX   = idOf("node X")
	userU1  = bytes.Repeat([]byte{0xa1}, 16)
	userU2  = bytes.Repeat([]byte{0xa2}, 16)
	userU3  = bytes.Repeat([]byte{0xa3}, 16)
	userU4  = bytes.Repeat([]byte{0xa4}, 16)
	devA    = []byte("dev-A")
	devB    = []byte("dev-B")
	devC    = []byte("dev-C")
	devD    = []byte("dev-D")
	devE    = []byte("dev-E")
	devF    = []byte("dev-F")
	bucket  = []byte("default")
	pool4   = netip.MustParsePrefix("10.77.0.0/16")
	pool6   = netip.MustParsePrefix("fd6d:6573:6876::/64")
	overlay = "100.64.0.0/10"
)

func idOf(s string) []byte { h := sha256.Sum256([]byte(s)); return h[:] }

func rep(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }

type fixture struct {
	chain *chain.Chain
	owner crypto.PrivateKey
	head  chain.Hash
	sec   IssuerSecrets
	keys  map[string]map[uint64][]byte // K_N[g] per node
	ops   [][]byte
	meta  Meta
}

func testKey(t testing.TB, i byte) crypto.PrivateKey {
	k, err := crypto.NewKeyFromSeed(bytes.Repeat([]byte{i}, crypto.SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func keyDef(k crypto.PrivateKey, role uint8, weight uint16, scopes ...string) *chain.KeyDef {
	pub := k.Public()
	return &chain.KeyDef{Type: chain.KeyTypeEd25519, Public: pub[:], Role: role, Weight: weight, Scopes: scopes}
}

func newChain(t testing.TB) (*chain.Chain, chain.Hash, crypto.PrivateKey) {
	root, owner := testKey(t, 1), testKey(t, 2)
	c := chain.New()
	add := func(a *chain.AUM) chain.Hash {
		if err := a.Sign(root); err != nil {
			t.Fatal(err)
		}
		raw, _ := a.Encode()
		if out, err := c.Add(raw); err != nil || out != chain.Accepted {
			t.Fatalf("chain: %v %v", out, err)
		}
		h, _ := a.Hash()
		return h
	}
	g := add(&chain.AUM{Version: 1, Kind: chain.KindGenesis, Key: keyDef(root, chain.RoleRoot, 100, chain.ScopeChain),
		Params: &chain.Params{NetworkName: "compile", ChainThreshold: 100}, Created: 1})
	h := add(&chain.AUM{Version: 1, Kind: chain.KindAddKey, Prev: g[:], Created: 2,
		Key: keyDef(owner, chain.RoleAdmin, 10, "awg:lease", "network:write", "nodes:revoke", "nodes:write", "users:write")})
	return c, h, owner
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func (f *fixture) op(t testing.TB, typ uint8, id []byte, action uint8, unixSec uint64, flds map[uint64]any) []byte {
	t.Helper()
	netID, _ := f.chain.NetworkID()
	pub := f.owner.Public()
	kid := chain.KeyIDOf(chain.KeyTypeEd25519, pub[:])
	o := &oplog.Op{Version: 1, Network: netID[:], Seq: 1, TrustHead: f.head[:],
		Time:   hlc.New(int64(unixSec)*1000, 0).Uint64(), //nolint:gosec // test constants
		Author: oplog.SignerID{Key: kid[:]},
		Body:   oplog.OpBody{Entity: oplog.EntityRef{Type: typ, ID: id}, Action: action}}
	if action == oplog.ActionPut {
		o.Body.Fields = map[uint64]cbor.RawMessage{}
		for k, v := range flds {
			o.Body.Fields[k] = must(cbor.Marshal(v))
		}
	}
	if err := o.Sign(f.owner); err != nil {
		t.Fatal(err)
	}
	raw := must(o.Encode())
	f.ops = append(f.ops, raw)
	return raw
}

func (f *fixture) put(t testing.TB, typ uint8, id []byte, at uint64, flds map[uint64]any) {
	f.op(t, typ, id, oplog.ActionPut, at, flds)
}

func endpoint(ref string, addr string, port uint64, profile string, bkt []byte) map[uint64]any {
	e := map[uint64]any{1: []byte(ref), 2: netip.MustParseAddr(addr).AsSlice(), 3: port, 4: []byte(profile)}
	if bkt != nil {
		e[5] = bkt
	}
	return e
}

func (f *fixture) uid(_ testing.TB, nodeID, user []byte) []byte {
	return must(creds.UID(f.sec.PseudoSecret, nodeID, user))
}

// newFixture builds the fixture network as signed oplog ops.
func newFixture(t testing.TB) *fixture {
	c, head, owner := newChain(t)
	netID, _ := c.NetworkID()
	f := &fixture{chain: c, owner: owner, head: head, meta: Meta{
		CredGen: map[string]Change{}, SlotGen: map[string]Change{}, Leases: map[string]LeaseOp{},
		NodeAWG: map[string]LeaseOp{},
	}}
	f.sec = IssuerSecrets{
		PseudoSecret: must(creds.PseudoSecret(master, netID[:])),
		CredSecrets:  map[uint64][]byte{0: must(creds.CredSecret(master, netID[:], 0))},
	}
	f.keys = map[string]map[uint64][]byte{}
	for _, n := range [][]byte{nodeE, nodeX} {
		f.keys[string(n)] = map[uint64][]byte{0: must(creds.NodeKey(f.sec.CredSecrets[0], n))}
	}
	const t0 = tChange - 86_400
	f.put(t, oplog.EntityNetwork, netID[:], t0, map[uint64]any{1: "compile", 2: overlay})
	f.put(t, oplog.EntityTransportProfile, []byte("p-vision"), t0, map[uint64]any{1: "vless",
		2: map[string]any{"security": "reality", "sni": "www.example.com", "flow": "xtls-rprx-vision"}})
	f.put(t, oplog.EntityTransportProfile, []byte("p-xhttp"), t0, map[uint64]any{1: "vless",
		2: map[string]any{"security": "reality", "sni": "www.example.com", "network": "xhttp", "path": "/x7", "mode": "packet-up",
			"dest": "www.example.com:443"}})
	f.put(t, oplog.EntityTransportProfile, []byte("p-hy2"), t0, map[uint64]any{1: "hysteria2",
		2: map[string]any{"sni": "www.example.org"}})
	f.put(t, oplog.EntityTransportProfile, []byte("p-awg"), t0, map[uint64]any{1: "awg",
		2: map[string]any{"mtu": uint64(1380)}})
	f.put(t, oplog.EntityTransportProfile, []byte("p-trojan"), t0, map[uint64]any{1: "trojan"}) // not served: skipped
	f.put(t, oplog.EntityNode, nodeE, t0, map[uint64]any{
		1: rep(0x01), 2: rep(0x02), 3: []any{"entry"}, 4: netip.MustParseAddr("100.64.0.1").AsSlice(),
		5: []any{
			endpoint("e-awg", "192.0.2.10", 51820, "p-awg", bucket),
			endpoint("e-hy2", "192.0.2.10", 443, "p-hy2", bucket),
			endpoint("e-trojan", "192.0.2.10", 8443, "p-trojan", bucket),
			endpoint("e-vision", "192.0.2.10", 443, "p-vision", bucket),
			endpoint("e-xhttp", "192.0.2.10", 2053, "p-xhttp", bucket),
		},
		6: "EU", 7: []any{"fast"},
		8:  map[uint64]any{1: rep(0x11), 2: []any{[]byte{0xab, 0xcd}, []byte{0xab, 0xcd, 0xef, 0x01}}},
		9:  map[uint64]any{1: rep(0x22), 2: bytes.Repeat([]byte{0x30}, 44)},
		10: map[uint64]any{1: rep(0x33), 2: pool4.String(), 3: pool6.String(), 4: map[string]any{"Jc": uint64(4), "Jmin": uint64(40), "Jmax": uint64(70), "S1": uint64(15), "S2": uint64(30), "H1": uint64(11), "H2": uint64(22), "H3": uint64(33), "H4": uint64(44)}},
	})
	{
		o := must(oplog.Decode(f.ops[len(f.ops)-1]))
		h := must(o.Hash())
		f.meta.NodeAWG[string(nodeE)] = LeaseOp{HLC: o.Time, Author: o.Author.Key, OpHash: h[:]}
	}
	f.put(t, oplog.EntityNode, nodeX, t0, map[uint64]any{
		1: rep(0x03), 2: rep(0x04), 3: []any{"exit"}, 4: netip.MustParseAddr("100.64.0.2").AsSlice(),
		5: []any{endpoint("x-vision", "198.51.100.20", 443, "p-vision", nil)},
		6: "NL",
		8: map[uint64]any{1: rep(0x44), 2: []any{[]byte{0x01}}},
	})
	// Users.
	f.put(t, oplog.EntityUser, userU1, t0, map[uint64]any{1: "u1", 2: uint64(1), 3: uint64(0)})
	f.meta.CredGen[string(userU1)] = Change{At: t0}
	f.put(t, oplog.EntityUser, userU2, t0, map[uint64]any{1: "u2", 2: uint64(1)})
	f.put(t, oplog.EntityUser, userU2, tChange, map[uint64]any{3: uint64(1), 4: uint64(3600)})
	f.meta.CredGen[string(userU2)] = Change{At: tChange, Grace: 3600}
	f.put(t, oplog.EntityUser, userU3, t0, map[uint64]any{1: "u3", 2: uint64(2), 3: uint64(0)})
	f.put(t, oplog.EntityUser, userU4, t0, map[uint64]any{1: "u4", 2: uint64(1), 3: uint64(0)})
	// Devices.
	dev := func(id, user []byte, slot uint64, manual bool) {
		fl := map[uint64]any{1: user, 3: uint64(3), 5: slot, 6: uint64(0)}
		if manual {
			fl[7] = true
		} else {
			fl[2] = rep(0x50 + byte(slot)) //nolint:gosec // G115: small test slots
		}
		f.put(t, oplog.EntityDevice, id, t0, fl)
		f.meta.SlotGen[string(id)] = Change{At: t0}
	}
	dev(devA, userU1, 0, false)
	dev(devB, userU1, 1, false)
	dev(devC, userU1, 2, false)
	dev(devD, userU2, 0, true)
	dev(devE, userU3, 0, false)
	dev(devF, userU4, 0, false)
	f.put(t, oplog.EntityDevice, devB, tChange, map[uint64]any{6: uint64(1), 8: uint64(86_400)})
	f.meta.SlotGen[string(devB)] = Change{At: tChange, Grace: 86_400}
	f.op(t, oplog.EntityDevice, devC, oplog.ActionRevoke, tChange, nil)
	// AWG leases on E.
	pool := must(creds.NewPool(pool4, pool6))
	u1E, u2E, u4E := f.uid(t, nodeE, userU1), f.uid(t, nodeE, userU2), f.uid(t, nodeE, userU4)
	var taken []netip.Addr
	lease := func(uid []byte, d, cd uint64, at uint64, ip netip.Addr) {
		id := oplog.AwgLeaseID(nodeE, uid, d, cd)
		raw := f.op(t, oplog.EntityAwgLease, id[:], oplog.ActionPut, at,
			map[uint64]any{1: nodeE, 2: uid, 3: d, 4: cd, 5: ip.AsSlice()})
		o := must(oplog.Decode(raw))
		h := must(o.Hash())
		f.meta.Leases[string(id[:])] = LeaseOp{HLC: o.Time, Author: o.Author.Key, OpHash: h[:]}
	}
	alloc := func(uid []byte, d, cd uint64) netip.Addr {
		a := must(pool.Allocate(taken, uid, d, cd))
		taken = append(taken, a.IPv4)
		return a.IPv4
	}
	a0 := alloc(u1E, 0, 0)
	lease(u1E, 0, 0, t0, a0)
	lease(u1E, 1, 0, t0, alloc(u1E, 1, 0))
	lease(u1E, 1, 1, tChange, alloc(u1E, 1, 1))
	lease(u2E, 0, 0, t0, alloc(u2E, 0, 0))
	lease(u4E, 0, 0, tChange, a0) // conflict: loses to u1 slot 0 (earlier HLC)
	return f
}

// state evaluates raws and decodes the state with the fixture meta.
func (f *fixture) state(t testing.TB, raws [][]byte) *State {
	t.Helper()
	s := oplog.NewSet()
	for _, r := range raws {
		if _, err := s.Add(r); err != nil {
			t.Fatal(err)
		}
	}
	ev := oplog.NewEvaluator(f.chain, s, hlc.New((tLater+86_400)*1000, 0))
	st := ev.State()
	return must(FromOplog(st, f.meta))
}

func fixtureOverlay() *Overlay {
	return &Overlay{
		Nodes: []OverlayNode{
			{ID: nodeE, PublicKey: rep(0x61), ListenPort: 51900, KeepaliveSec: 25},
			{ID: nodeX, PublicKey: rep(0x62), ListenPort: 51900, Endpoint: netip.MustParseAddrPort("198.51.100.20:51900")},
		},
		Chains: []Chain{{Entry: nodeE, Exit: nodeX}},
	}
}

var fixtureSink = &bundle.ProbeSink{Port: 8080}

func fixtureView() ViewInput {
	return ViewInput{
		Variant: bundle.VariantLogical, Bucket: bucket,
		Paths:       []bundle.ModelPath{{ID: []byte("path-ex"), Entry: nodeE, Exit: nodeX, Hops: [][]byte{nodeX}}},
		ExitClasses: []bundle.ExitClass{{Name: "generic", Exits: [][]byte{nodeX}}},
		Tactics: bundle.Tactics{
			SoftExpiryMs: 259_200_000,
			Probe:        bundle.ProbeBudget{HandshakesPerHour: 30, BytesPerHour: 1 << 20, ParallelTLSPerSNI: 1, StaggerMs: 250, NewTLSIntervalMs: 60_000},
			Switching:    bundle.Switching{UpgradeGainPPM: 150_000, UpgradeHoldMs: 300_000, MinPathLifeMs: 600_000, FreezeMs: 10_000, MaxHops: 3},
		},
		ProbeSink: fixtureSink,
	}
}

// compiled is every output of the fixture at one time.
type compiled struct {
	slots   map[string]*bundle.NodeSlots
	desired map[string]node.DesiredNode
	views   map[string]*bundle.ClientView
	creds   map[string]*bundle.DeviceCreds
	subs    map[string]*Subscription
}

func compileAll(t testing.TB, f *fixture, st *State, now int64) compiled {
	t.Helper()
	out := compiled{
		slots: map[string]*bundle.NodeSlots{}, desired: map[string]node.DesiredNode{},
		views: map[string]*bundle.ClientView{}, creds: map[string]*bundle.DeviceCreds{}, subs: map[string]*Subscription{},
	}
	for _, n := range [][]byte{nodeE, nodeX} {
		ns := must(NodeSlots(st, f.sec, n, now))
		out.slots[string(n)] = ns
		out.desired[string(n)] = must(DesiredNode(NodeInput{
			State: st, NodeID: n, Generation: 7, BundleDigest: [32]byte{7}, Slots: ns,
			NodeKeys: f.keys[string(n)], Now: now, Overlay: fixtureOverlay(), ProbeSink: fixtureSink,
		}))
	}
	for _, d := range [][]byte{devA, devB, devD} {
		v, c, err := DeviceBundle(st, f.sec, d, fixtureView(), now)
		if err != nil {
			t.Fatalf("device %s: %v", d, err)
		}
		out.views[string(d)], out.creds[string(d)] = v, c
		out.subs[string(d)] = must(Subscribe(v, c))
	}
	return out
}

func inbound(d node.DesiredNode, tag string) *node.Inbound {
	i := slices.IndexFunc(d.Inbounds, func(in node.Inbound) bool { return in.Tag == tag })
	if i < 0 {
		return nil
	}
	return &d.Inbounds[i]
}
