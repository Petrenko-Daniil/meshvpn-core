package creds

import (
	"bytes"
	"encoding/base64"
	"math"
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

// TestPropNodeAndDeriveFormats verifies determinism, distinctness, exact field
// population and encoding formats for NodeID, SS2022ServerPSK, AWGPresharedKey,
// and Derive across every protocol and method.
func TestPropNodeAndDeriveFormats(t *testing.T) {
	methods := []string{"2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305"}
	tagGen := rapid.StringMatching(`^[A-Za-z0-9._-]{1,64}$`)
	rapid.Check(t, func(rt *rapid.T) {
		k1 := genN(Ed25519PublicKeySize).Draw(rt, "k1")
		k2 := genN(Ed25519PublicKeySize).Draw(rt, "k2")
		n1 := ok(NodeID(k1))
		if !bytes.Equal(n1, ok(NodeID(k1))) || len(n1) != NodeIDSize {
			rt.Fatal("NodeID not deterministic or wrong size")
		}
		if !bytes.Equal(k1, k2) && bytes.Equal(n1, ok(NodeID(k2))) {
			rt.Fatal("NodeID collided for distinct keys")
		}

		kn := genN(SecretSize).Draw(rt, "node_key")
		m1 := rapid.SampledFrom(methods).Draw(rt, "m1")
		m2 := rapid.SampledFrom(methods).Draw(rt, "m2")
		tag1 := tagGen.Draw(rt, "tag1")
		tag2 := tagGen.Draw(rt, "tag2")
		psk1 := ok(SS2022ServerPSK(kn, m1, tag1))
		if psk1 != ok(SS2022ServerPSK(kn, m1, tag1)) {
			rt.Fatal("SS2022ServerPSK not deterministic")
		}
		rawPSK, err := base64.StdEncoding.DecodeString(psk1)
		if err != nil || len(rawPSK) != ok(SS2022KeySize(m1)) {
			rt.Fatalf("SS2022ServerPSK decoded len=%d err=%v", len(rawPSK), err)
		}
		if (m1 != m2 || tag1 != tag2) && psk1 == ok(SS2022ServerPSK(kn, m2, tag2)) {
			rt.Fatal("SS2022ServerPSK collided")
		}

		cr := genN(CredSize).Draw(rt, "cred")
		awgPSK := ok(AWGPresharedKey(cr))
		rawAWGPSK, err := base64.StdEncoding.DecodeString(awgPSK)
		if err != nil || len(rawAWGPSK) != 32 {
			rt.Fatalf("AWGPresharedKey decoded len=%d err=%v", len(rawAWGPSK), err)
		}
		awgCred := ok(Derive(cr, AWG, ""))
		if awgPSK == awgCred.PrivateKey || awgPSK == awgCred.PublicKey {
			rt.Fatal("AWGPresharedKey equals AWG keypair component")
		}

		for _, p := range Protocols {
			switch p {
			case VLESS, VMess:
				d := ok(Derive(cr, p, ""))
				if d.UUID == "" || d.Password != "" || d.PSK != "" || d.PrivateKey != "" || d.PublicKey != "" {
					rt.Fatalf("unexpected fields set for %s: %+v", p, d)
				}
				if len(d.UUID) != 36 || d.UUID[14] != '4' || !bytes.ContainsAny([]byte{d.UUID[19]}, "89ab") {
					rt.Fatalf("invalid UUIDv4 format for %s: %q", p, d.UUID)
				}
			case Trojan, Hysteria2, Naive:
				d := ok(Derive(cr, p, ""))
				if d.Password == "" || d.UUID != "" || d.PSK != "" || d.PrivateKey != "" || d.PublicKey != "" {
					rt.Fatalf("unexpected fields set for %s: %+v", p, d)
				}
				pw, err := base64.RawURLEncoding.DecodeString(d.Password)
				if err != nil || len(pw) != 24 {
					rt.Fatalf("invalid password for %s: len=%d err=%v", p, len(pw), err)
				}
			case SS2022:
				for _, m := range methods {
					d := ok(Derive(cr, p, m))
					if d.PSK == "" || d.UUID != "" || d.Password != "" || d.PrivateKey != "" || d.PublicKey != "" {
						rt.Fatalf("unexpected fields set for %s/%s: %+v", p, m, d)
					}
					b, err := base64.StdEncoding.DecodeString(d.PSK)
					if err != nil || len(b) != ok(SS2022KeySize(m)) {
						rt.Fatalf("invalid PSK for %s/%s: len=%d err=%v", p, m, len(b), err)
					}
				}
			case AWG:
				if awgCred.PrivateKey == "" || awgCred.PublicKey == "" || awgCred.UUID != "" || awgCred.Password != "" || awgCred.PSK != "" {
					rt.Fatalf("unexpected fields set for awg: %+v", awgCred)
				}
				priv, err := base64.StdEncoding.DecodeString(awgCred.PrivateKey)
				if err != nil || len(priv) != 32 || priv[0]&7 != 0 || priv[31]&192 != 64 {
					rt.Fatalf("invalid clamped AWG private key: len=%d err=%v", len(priv), err)
				}
				pub, err := base64.StdEncoding.DecodeString(awgCred.PublicKey)
				if err != nil || len(pub) != 32 {
					rt.Fatalf("invalid AWG public key: len=%d err=%v", len(pub), err)
				}
				privOnly := ok(AWGPrivateKey(cr))
				if !bytes.Equal(privOnly, priv) {
					rt.Fatalf("AWGPrivateKey mismatch: got %x, want %x", privOnly, priv)
				}
			}
		}

		// Oversized integers (> MaxInt) must fail with ErrBadInteger.
		m := genN(MasterSecretSize).Draw(rt, "master")
		netID := genN(NetworkIDSize).Draw(rt, "network")
		if _, err := CredSecret(m, netID, MaxInt+1); Code(err) != ErrBadInteger.Code {
			rt.Fatalf("CredSecret(MaxInt+1): got %v, want %s", err, ErrBadInteger.Code)
		}
		if _, err := SubSecret(m, netID, MaxInt+1); Code(err) != ErrBadInteger.Code {
			rt.Fatalf("SubSecret(MaxInt+1): got %v, want %s", err, ErrBadInteger.Code)
		}
		uid := genN(UIDSize).Draw(rt, "uid")
		if _, err := Cred(kn, uid, MaxInt+1, 0, 0, 0); Code(err) != ErrBadInteger.Code {
			rt.Fatalf("Cred(MaxInt+1): got %v, want %s", err, ErrBadInteger.Code)
		}
	})
}

// TestPropWindowBoundaries checks sorting/uniqueness, current-tuple acceptance,
// AWG independence from g/c/slot parameters, reason priority order, negative
// state rejection, and boundary behavior near MaxInt64.
func TestPropWindowBoundaries(t *testing.T) {
	rapid.Check(t, func(rt *rapid.T) {
		st := genState(rt)
		p := rapid.SampledFrom(Protocols).Draw(rt, "proto")
		ws := ok(InstalledSet(st, p))

		// Tuples are strictly sorted (sorted and duplicate-free).
		for i := 1; i < len(ws.Tuples); i++ {
			if compareTuples(ws.Tuples[i-1], ws.Tuples[i]) >= 0 {
				rt.Fatalf("tuples not strictly sorted at %d: %+v vs %+v", i, ws.Tuples[i-1], ws.Tuples[i])
			}
		}

		// Current tuple is always accepted and present.
		var curSlot uint64
		if st.Interval > 0 {
			curSlot = uint64(st.Now) / uint64(st.Interval) //nolint:gosec // G115: non-negative
		}
		cur := Tuple{G: st.G, C: st.C, CD: st.CD, S: curSlot}
		if r := ok(Accept(st, cur)); r != ReasonOK {
			rt.Fatalf("current tuple %v rejected: %s", cur, r)
		}
		if p == AWG {
			cur.S = 0
		}
		if !slices.Contains(ws.Tuples, cur) {
			rt.Fatalf("current tuple %v missing from installed set", cur)
		}

		// AWG installed set is independent of g, c, interval, and soft_expiry windows.
		awg1 := ok(InstalledSet(st, AWG))
		alt := st
		alt.GRotatedAt = rapid.Int64Range(0, math.MaxInt64).Draw(rt, "alt_gr")
		alt.GGrace = rapid.Int64Range(0, math.MaxInt64).Draw(rt, "alt_gg")
		alt.CChangedAt = rapid.Int64Range(0, math.MaxInt64).Draw(rt, "alt_cr")
		alt.CGrace = rapid.Int64Range(0, math.MaxInt64).Draw(rt, "alt_cg")
		alt.Interval = rapid.Int64Range(0, 1000).Draw(rt, "alt_iv")
		alt.SoftExpiry = rapid.Int64Range(0, 1000).Draw(rt, "alt_se")
		awg2 := ok(InstalledSet(alt, AWG))
		if !reflect.DeepEqual(awg1, awg2) {
			rt.Fatalf("AWG InstalledSet depended on non-slot window fields: %+v vs %+v", awg1, awg2)
		}

		// Reason priority order: secret_gen > cred_gen > slot_gen > slot.
		badAll := Tuple{G: st.G + 2, C: st.C + 2, CD: st.CD + 2, S: curSlot + 5}
		if r := ok(Accept(st, badAll)); r != ReasonSecretGen {
			rt.Fatalf("badAll reason=%s, want secret_gen", r)
		}
		badFromC := Tuple{G: st.G, C: st.C + 2, CD: st.CD + 2, S: curSlot + 5}
		if r := ok(Accept(st, badFromC)); r != ReasonCredGen {
			rt.Fatalf("badFromC reason=%s, want cred_gen", r)
		}
		badFromCD := Tuple{G: st.G, C: st.C, CD: st.CD + 2, S: curSlot + 5}
		if r := ok(Accept(st, badFromCD)); r != ReasonSlotGen {
			rt.Fatalf("badFromCD reason=%s, want slot_gen", r)
		}
		badS := Tuple{G: st.G, C: st.C, CD: st.CD, S: curSlot + 5}
		if r := ok(Accept(st, badS)); r != ReasonSlot {
			rt.Fatalf("badS reason=%s, want slot", r)
		}

		// Negative time fields are rejected.
		neg := st
		neg.Now = -1
		if _, err := Accept(neg, cur); Code(err) != ErrBadInteger.Code {
			rt.Fatalf("negative Now: got %v, want %s", err, ErrBadInteger.Code)
		}
		if _, err := InstalledSet(neg, p); Code(err) != ErrBadInteger.Code {
			rt.Fatalf("InstalledSet negative Now: got %v, want %s", err, ErrBadInteger.Code)
		}

		// Near-MaxInt64 grace must not overflow or panic.
		hi := WindowState{
			Now:        math.MaxInt64 - rapid.Int64Range(1, 20).Draw(rt, "hi_now_off"),
			Interval:   rapid.SampledFrom([]int64{0, 7}).Draw(rt, "hi_iv"),
			SoftExpiry: 10,
			G:          1, GRotatedAt: math.MaxInt64 - rapid.Int64Range(1, 10).Draw(rt, "hi_gr_off"), GGrace: rapid.Int64Range(1, 50).Draw(rt, "hi_gg"),
			C: 1, CChangedAt: math.MaxInt64 - rapid.Int64Range(1, 10).Draw(rt, "hi_cr_off"), CGrace: rapid.Int64Range(1, 50).Draw(rt, "hi_cg"),
			CD: 1, CDChangedAt: math.MaxInt64 - rapid.Int64Range(1, 10).Draw(rt, "hi_cdr_off"), CDGrace: rapid.Int64Range(1, 50).Draw(rt, "hi_cdg"),
		}
		hws := ok(InstalledSet(hi, p))
		if hws.HasNext && hws.NextChangeAt <= hi.Now {
			rt.Fatalf("near-max NextChangeAt %d <= Now %d", hws.NextChangeAt, hi.Now)
		}
		if hws.HasNext && hws.NextChangeAt < math.MaxInt64 {
			before, at := hi, hi
			before.Now, at.Now = hws.NextChangeAt-1, hws.NextChangeAt
			if !reflect.DeepEqual(ok(InstalledSet(before, p)).Tuples, hws.Tuples) {
				rt.Fatal("near-max set changed before NextChangeAt")
			}
			if reflect.DeepEqual(ok(InstalledSet(at, p)).Tuples, hws.Tuples) {
				rt.Fatal("near-max set did not change at NextChangeAt")
			}
		}
	})
}

// TestPropAWGResolveDetails checks sorting, idempotency on duplicate leases,
// IPv6 consistency, conflict cross-references, and tombstone exclusion.
func TestPropAWGResolveDetails(t *testing.T) {
	pool, err := ParsePool("10.77.0.0/16", "fd6d:6573:6876::/64")
	if err != nil {
		t.Fatal(err)
	}
	rapid.Check(t, func(rt *rapid.T) {
		n := rapid.IntRange(1, 12).Draw(rt, "peers")
		var taken []netip.Addr
		var leases []Lease
		for i := range n {
			uid := genN(UIDSize).Draw(rt, "uid")
			d := rapid.Uint64Range(0, 2).Draw(rt, "d")
			cd := rapid.Uint64Range(0, 2).Draw(rt, "c_d")
			a := ok(pool.Allocate(taken, uid, d, cd))
			// Verify Allocate picked the smallest non-reserved, unused counter.
			for k := range a.IPv4Counter {
				host, cand := pool.v4Candidate(uid, d, cd, k)
				if !v4Reserved(host) && !slices.Contains(taken, cand) {
					rt.Fatalf("Allocate skipped usable counter %d (%v), chose %d (%v)", k, cand, a.IPv4Counter, a.IPv4)
				}
			}
			ip := a.IPv4
			if len(taken) > 0 && rapid.Bool().Draw(rt, "steal") {
				ip = rapid.SampledFrom(taken).Draw(rt, "stolen")
			}
			taken = append(taken, a.IPv4)
			leases = append(leases, Lease{
				OpHash: genN(32).Draw(rt, "op_hash"), HLC: uint64(rapid.IntRange(0, 3).Draw(rt, "hlc")), //nolint:gosec // G115: small
				Author: genN(32).Draw(rt, "author"), UID: uid, D: d, CD: cd, IPv4: ip,
				Tombstone: i > 0 && rapid.Bool().Draw(rt, "tombstone"),
				Anchored:  rapid.Bool().Draw(rt, "anchored"),
			})
		}
		inst, conf := must2(rt, pool, leases)

		// Duplicate leases are idempotent.
		duped := append(slices.Clone(leases), leases...)
		inst2, conf2 := must2(rt, pool, duped)
		if !reflect.DeepEqual(inst, inst2) || !reflect.DeepEqual(conf, conf2) {
			rt.Fatal("duplicate leases changed Resolve output")
		}

		// Installed sorted strictly by Peer, valid IPv4/IPv6.
		byPeer := map[Peer]Installed{}
		for i, e := range inst {
			if i > 0 && comparePeers(inst[i-1].Peer, e.Peer) >= 0 {
				rt.Fatalf("installed not strictly sorted at %d", i)
			}
			if err := pool.checkV4(e.IPv4); err != nil {
				rt.Fatalf("installed unusable IPv4 %v: %v", e.IPv4, err)
			}
			wantV6, _ := pool.IPv6(e.Peer.UID[:], e.Peer.D, e.Peer.CD)
			if e.IPv6 != wantV6 {
				rt.Fatalf("installed IPv6=%v, want %v", e.IPv6, wantV6)
			}
			byPeer[e.Peer] = e
		}

		// Compute LWW winners to verify tombstones never appear.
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
		for peer, l := range winners {
			if l.Tombstone {
				if _, exists := byPeer[peer]; exists {
					rt.Fatalf("tombstoned peer %v installed", peer)
				}
			}
		}

		// Conflicts strictly sorted, not installed, and LostTo holds the same IPv4.
		for i, c := range conf {
			if i > 0 && comparePeers(conf[i-1].Peer, c.Peer) >= 0 {
				rt.Fatalf("conflicts not strictly sorted at %d", i)
			}
			if _, exists := byPeer[c.Peer]; exists {
				rt.Fatalf("conflicting peer %v also installed", c.Peer)
			}
			if winners[c.Peer].Tombstone {
				rt.Fatalf("tombstoned peer %v reported as conflict", c.Peer)
			}
			win, exists := byPeer[c.LostTo]
			if !exists || win.IPv4 != c.IPv4 {
				rt.Fatalf("conflict %+v references missing/mismatched LostTo %+v", c, win)
			}
		}
	})
}

func TestZeroGraceWithWriterClockAhead(t *testing.T) {
	st := WindowState{Now: 100, G: 1, C: 1, CD: 1, GRotatedAt: 160, CChangedAt: 160, CDChangedAt: 160}
	for prev, reason := range map[Tuple]Reason{
		{C: 1, CD: 1}: ReasonSecretGen,
		{G: 1, CD: 1}: ReasonCredGen,
		{G: 1, C: 1}:  ReasonSlotGen,
	} {
		if got := ok(Accept(st, prev)); got != reason {
			t.Errorf("%+v: %s, want %s", prev, got, reason)
		}
	}
	for _, p := range Protocols {
		ws := ok(InstalledSet(st, p))
		if ws.HasNext || !slices.Equal(ws.Tuples, []Tuple{{G: 1, C: 1, CD: 1}}) {
			t.Errorf("%s window: %+v", p, ws)
		}
	}
	st.CDGrace = 1
	if got := ok(InstalledSet(st, AWG)); len(got.Tuples) != 2 || got.NextChangeAt != 161 {
		t.Errorf("positive grace: %+v", got)
	}
}
