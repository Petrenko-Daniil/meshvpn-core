package creds

import (
	"bytes"
	"net/netip"
	"reflect"
	"slices"
	"testing"

	"pgregory.net/rapid"
)

func genN(n int) *rapid.Generator[[]byte] { return rapid.SliceOfN(rapid.Byte(), n, n) }

func genInt() *rapid.Generator[uint64] { return rapid.Uint64Range(0, MaxInt) }

// ok returns v and panics on err; rapid reports the panic as a failure
// with the minimised input.
func ok[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// Different labels and different generations never give the same secret,
// and every derivation is a pure function of its inputs.
func TestPropSecretDomainSeparation(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		m, n := genN(MasterSecretSize).Draw(t, "master"), genN(NetworkIDSize).Draw(t, "network")
		g1, g2 := genInt().Draw(t, "g1"), genInt().Draw(t, "g2")
		cs1 := ok(CredSecret(m, n, g1))
		ss1 := ok(SubSecret(m, n, g1))
		ps := ok(PseudoSecret(m, n))
		if !bytes.Equal(cs1, ok(CredSecret(m, n, g1))) {
			t.Fatal("CredSecret is not deterministic")
		}
		all := [][]byte{cs1, ss1, ps}
		if g1 != g2 {
			all = append(all, ok(CredSecret(m, n, g2)), ok(SubSecret(m, n, g2)))
		}
		assertDistinct(t, all)
	})
}

// cred_N is injective in (node, uid, d, c, c_d, s) for practical purposes,
// and node keys of different nodes differ.
func TestPropCredSeparation(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		cs := genN(SecretSize).Draw(t, "cred_secret")
		n1, n2 := genN(NodeIDSize).Draw(t, "node1"), genN(NodeIDSize).Draw(t, "node2")
		uid := genN(UIDSize).Draw(t, "uid")
		d, c, cd, s := genInt().Draw(t, "d"), genInt().Draw(t, "c"), genInt().Draw(t, "c_d"), genInt().Draw(t, "s")
		k1 := ok(NodeKey(cs, n1))
		all := [][]byte{ok(Cred(k1, uid, d, c, cd, s))}
		if d < MaxInt {
			all = append(all, ok(Cred(k1, uid, d+1, c, cd, s)))
		}
		if c < MaxInt {
			all = append(all, ok(Cred(k1, uid, d, c+1, cd, s)))
		}
		if cd < MaxInt {
			all = append(all, ok(Cred(k1, uid, d, c, cd+1, s)))
		}
		if s < MaxInt {
			all = append(all, ok(Cred(k1, uid, d, c, cd, s+1)))
		}
		if !bytes.Equal(n1, n2) {
			all = append(all, ok(Cred(ok(NodeKey(cs, n2)), uid, d, c, cd, s)))
		}
		assertDistinct(t, all)
	})
}

// Different device slots of one user never share a credential, an engine
// user key or an AWG address: up to the pool capacity, the author's
// allocation gives every peer (uid, d, c_d) its own IPv4, and the computed
// IPv6 addresses differ as well.
func TestPropSlotsNeverShare(t *testing.T) {
	pool, err := ParsePool("10.77.0.0/16", "fd6d:6573:6876::/64")
	if err != nil {
		t.Fatal(err)
	}
	rapid.Check(t, func(t *rapid.T) {
		kn := genN(SecretSize).Draw(t, "node_key")
		uid := genN(UIDSize).Draw(t, "uid")
		c, s := genInt().Draw(t, "c"), genInt().Draw(t, "s")
		base := rapid.Uint64Range(0, MaxInt-64).Draw(t, "d_base")
		slots := rapid.IntRange(1, 12).Draw(t, "slots")
		gens := rapid.IntRange(1, 3).Draw(t, "slot_gens")
		var creds [][]byte
		var taken []netip.Addr
		keys := map[string]bool{}
		v6 := map[netip.Addr]bool{}
		for i := range slots {
			d := base + uint64(i) //nolint:gosec // G115: small
			key := ok(EngineUserKey(uid, d))
			if keys[key] {
				t.Fatalf("engine user key %q repeats", key)
			}
			keys[key] = true
			for cd := range uint64(gens) { //nolint:gosec // G115: small
				creds = append(creds, ok(Cred(kn, uid, d, c, cd, s)))
				a := ok(pool.Allocate(taken, uid, d, cd))
				if slices.Contains(taken, a.IPv4) {
					t.Fatalf("slot (%d, %d) got a taken IPv4 %v", d, cd, a.IPv4)
				}
				if v6[a.IPv6] {
					t.Fatalf("slot (%d, %d) repeats IPv6 %v", d, cd, a.IPv6)
				}
				taken = append(taken, a.IPv4)
				v6[a.IPv6] = true
			}
		}
		assertDistinct(t, creds)
	})
}

// Every protocol (and SS-2022 method) gets its own subkey.
func TestPropProtoKeysDistinct(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		cr := genN(CredSize).Draw(t, "cred")
		var keys [][]byte
		for _, p := range Protocols {
			if p == SS2022 {
				for m := range ssMethods {
					keys = append(keys, ok(ProtoKey(cr, p, m)))
				}
				continue
			}
			keys = append(keys, ok(ProtoKey(cr, p, "")))
		}
		assertDistinct(t, keys)
	})
}

func assertDistinct(t *rapid.T, bs [][]byte) {
	for i := range bs {
		for j := i + 1; j < len(bs); j++ {
			if bytes.Equal(bs[i], bs[j]) {
				t.Fatalf("outputs %d and %d are equal: %x", i, j, bs[i])
			}
		}
	}
}

func genState(t *rapid.T) WindowState {
	return WindowState{
		Now:        rapid.Int64Range(0, 1000).Draw(t, "now"),
		Interval:   rapid.SampledFrom([]int64{0, 1, 7, 24, 100}).Draw(t, "interval"),
		SoftExpiry: rapid.Int64Range(0, 300).Draw(t, "soft_expiry"),
		G:          rapid.Uint64Range(0, 3).Draw(t, "g"),
		GRotatedAt: rapid.Int64Range(0, 1000).Draw(t, "g_rotated_at"),
		GGrace:     rapid.Int64Range(0, 500).Draw(t, "g_grace"),
		C:          rapid.Uint64Range(0, 3).Draw(t, "c"),
		CChangedAt: rapid.Int64Range(0, 1000).Draw(t, "c_changed_at"),
		CGrace:     rapid.Int64Range(0, 500).Draw(t, "c_grace"),

		CD:          rapid.Uint64Range(0, 3).Draw(t, "c_d"),
		CDChangedAt: rapid.Int64Range(0, 1000).Draw(t, "c_d_changed_at"),
		CDGrace:     rapid.Int64Range(0, 500).Draw(t, "c_d_grace"),
	}
}

// For non-AWG protocols the installed set is exactly the set Accept accepts;
// AWG only ever uses s = 0. The set is constant until NextChangeAt and
// differs at NextChangeAt.
func TestPropWindowSetMatchesAccept(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		st := genState(t)
		p := rapid.SampledFrom(Protocols).Draw(t, "protocol")
		ws := ok(InstalledSet(st, p))
		in := make(map[Tuple]bool, len(ws.Tuples))
		for _, tu := range ws.Tuples {
			in[tu] = true
			if p == AWG && tu.S != 0 {
				t.Fatalf("awg tuple with slot: %v", tu)
			}
		}
		if p == AWG {
			wantLen := 1
			if st.prevSlotGenOpen() {
				wantLen = 2
			}
			if len(ws.Tuples) != wantLen {
				t.Fatalf("awg tuple count %d, want %d", len(ws.Tuples), wantLen)
			}
			for _, tu := range ws.Tuples {
				if tu.G != st.G || tu.C != st.C {
					t.Fatalf("awg tuple %v does not use current (g=%d, c=%d)", tu, st.G, st.C)
				}
			}
		} else {
			maxS := uint64(st.Now)/max(uint64(st.Interval), 1) + 3 //nolint:gosec // G115: non-negative
			for g := range st.G + 2 {
				for c := range st.C + 2 {
					for cd := range st.CD + 2 {
						for s := range maxS {
							tu := Tuple{g, c, cd, s}
							if r := ok(Accept(st, tu)); (r == ReasonOK) != in[tu] {
								t.Fatalf("tuple %v: Accept=%s, installed=%v", tu, r, in[tu])
							}
						}
					}
				}
			}
		}
		if !ws.HasNext {
			return
		}
		if ws.NextChangeAt <= st.Now {
			t.Fatalf("NextChangeAt %d <= Now %d", ws.NextChangeAt, st.Now)
		}
		before, at := st, st
		before.Now, at.Now = ws.NextChangeAt-1, ws.NextChangeAt
		if !reflect.DeepEqual(ok(InstalledSet(before, p)).Tuples, ws.Tuples) {
			t.Fatal("set changed before NextChangeAt")
		}
		if reflect.DeepEqual(ok(InstalledSet(at, p)).Tuples, ws.Tuples) {
			t.Fatal("set did not change at NextChangeAt")
		}
	})
}

// Allocation never returns a reserved or taken IPv4, and Resolve does not
// depend on the order of leases.
func TestPropAWGAllocateAndResolve(t *testing.T) {
	pool, err := ParsePool("10.77.0.0/16", "fd6d:6573:6876::/64")
	if err != nil {
		t.Fatal(err)
	}
	rapid.Check(t, func(t *rapid.T) {
		n := rapid.IntRange(1, 12).Draw(t, "peers")
		var taken []netip.Addr
		var leases []Lease
		for i := range n {
			uid := genN(UIDSize).Draw(t, "uid")
			d := rapid.Uint64Range(0, 2).Draw(t, "d")
			cd := rapid.Uint64Range(0, 2).Draw(t, "c_d")
			a := ok(pool.Allocate(taken, uid, d, cd))
			if slices.Contains(taken, a.IPv4) || pool.checkV4(a.IPv4) != nil {
				t.Fatalf("bad allocation %v (taken %v)", a.IPv4, taken)
			}
			ip := a.IPv4
			if len(taken) > 0 && rapid.Bool().Draw(t, "steal") {
				ip = rapid.SampledFrom(taken).Draw(t, "stolen") // concurrent pin of a held address
			}
			taken = append(taken, a.IPv4)
			leases = append(leases, Lease{
				OpHash: genN(32).Draw(t, "op_hash"), HLC: uint64(rapid.IntRange(0, 3).Draw(t, "hlc")), //nolint:gosec // G115: small
				Author: genN(32).Draw(t, "author"), UID: uid, D: d, CD: cd, IPv4: ip,
				Tombstone: i > 0 && rapid.Bool().Draw(t, "tombstone"),
				Anchored:  rapid.Bool().Draw(t, "anchored"),
			})
		}
		inst1, conf1 := must2(t, pool, leases)
		perm := rapid.Permutation(leases).Draw(t, "perm")
		inst2, conf2 := must2(t, pool, perm)
		if !reflect.DeepEqual(inst1, inst2) || !reflect.DeepEqual(conf1, conf2) {
			t.Fatal("Resolve depends on lease order")
		}
		// Compute each peer's LWW winner to verify anchored beats unanchored in conflicts.
		winners := map[Peer]Lease{}
		for _, l := range leases {
			var peer Peer
			copy(peer.UID[:], l.UID)
			peer.D, peer.CD = l.D, l.CD
			cur, ok := winners[peer]
			if !ok || compareLWW(leaseKey{l.HLC, l.Author, l.OpHash}, leaseKey{cur.HLC, cur.Author, cur.OpHash}) > 0 {
				winners[peer] = l
			}
		}
		for _, c := range conf1 {
			if !winners[c.LostTo].Anchored && winners[c.Peer].Anchored {
				t.Fatalf("unanchored peer %v beat anchored peer %v on %v", c.LostTo, c.Peer, c.IPv4)
			}
		}
		seen := map[netip.Addr]bool{}
		for _, e := range inst1 {
			if seen[e.IPv4] {
				t.Fatalf("address %v installed twice", e.IPv4)
			}
			seen[e.IPv4] = true
		}
	})
}

func must2(t *rapid.T, p Pool, ls []Lease) ([]Installed, []Conflict) {
	i, c, err := p.Resolve(ls)
	if err != nil {
		t.Fatal(err)
	}
	return i, c
}
