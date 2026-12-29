package chain

import "testing"

func TestPinStopsRetiredRootFork(t *testing.T) {
	old := newTestKey(t, 1, RoleRoot, 100, ScopeChain)
	recovery := newTestKey(t, 2, RoleRecovery, 100, ScopeChain)
	next := newTestKey(t, 3, RoleRoot, 100, ScopeChain)
	gen := signedAUM(t, &AUM{Version: 1, Kind: KindGenesis, Key: &old.def,
		Params: &Params{ChainThreshold: 100}}, old)
	net := mustHash(t, gen)
	grant := signedAUM(t, &AUM{Version: 1, Kind: KindAddKey, Prev: net[:], Key: &recovery.def}, old)
	parent := mustHash(t, grant)
	rotate := signedAUM(t, &AUM{Version: 1, Kind: KindAddKey, Prev: parent[:], Key: &next.def}, recovery)
	rotated := mustHash(t, rotate)
	remove := func(prev Hash, victim, signer testKey) []byte {
		kid := victim.id()
		return signedAUM(t, &AUM{Version: 1, Kind: KindRemoveKey, Prev: prev[:],
			KeyID: kid[:], Revoke: &RevokeSpec{Mode: RevokeFull}}, signer)
	}
	retire := remove(rotated, old, next)
	pin := TrustedCheckpoint{NetworkID: net, Head: mustHash(t, retire)}
	extend := signedAUM(t, &AUM{Version: 1, Kind: KindNoOp, Prev: pin.Head[:]}, next)
	// At the old parent a RemoveKey beats the equally weighted AddKey.
	rewrite := remove(parent, recovery, old)
	fork := mustHash(t, rewrite)

	for _, order := range []string{"before pin", "after pin"} {
		t.Run(order, func(t *testing.T) {
			c := New()
			add := func(raw []byte) {
				t.Helper()
				if _, err := c.Add(raw); err != nil {
					t.Fatal(err)
				}
			}
			for _, raw := range [][]byte{gen, grant, rotate, retire, extend} {
				add(raw)
			}
			if order == "before pin" {
				add(rewrite)
				if h, _ := c.Head(); h != fork {
					t.Fatal("attack must win under the unpinned rule")
				}
			}
			if err := c.Pin(pin); err != nil {
				t.Fatal(err)
			}
			add(rewrite)
			// A signature merged at an earlier fork can change weight too.
			add(withSigners(t, rewrite, recovery))
			if h, _ := c.Head(); h != mustHash(t, extend) {
				t.Fatal("earlier fork displaced the pinned history")
			}
			if got := c.SignerStatus(fork, old.id()); got != StatusUnknownTrustHead {
				t.Fatalf("fork authorized: %s", got)
			}
			if got := c.SignerStatus(parent, old.id()); got != StatusRevokedFull {
				t.Fatalf("lost removal: %s", got)
			}
			if _, err := c.Add(withSigners(t, extend, old)); err != nil {
				t.Fatal(err)
			}
			if sigs, _ := c.Signatures(mustHash(t, extend)); len(sigs) != 1 {
				t.Fatal("retired key contributed to a descendant")
			}
			// §3.6 still resolves competing descendants.
			child := remove(pin.Head, recovery, next)
			add(child)
			if h, _ := c.Head(); h != mustHash(t, child) {
				t.Fatal("pin froze fork choice below the checkpoint")
			}
		})
	}
}

func TestPinRequiresConsistentAdvance(t *testing.T) {
	root := newTestKey(t, 1, RoleRoot, 100, ScopeChain)
	gen := signedAUM(t, &AUM{Version: 1, Kind: KindGenesis, Key: &root.def,
		Params: &Params{ChainThreshold: 100}}, root)
	net := mustHash(t, gen)
	c := New()
	if err := c.Pin(TrustedCheckpoint{NetworkID: net, Head: net}); err == nil {
		t.Fatal("pin without history")
	}
	if _, err := c.Add(gen); err != nil {
		t.Fatal(err)
	}
	child := func(parent Hash, n uint64) Hash {
		raw := signedAUM(t, &AUM{Version: 1, Kind: KindNoOp, Prev: parent[:], Created: n}, root)
		if _, err := c.Add(raw); err != nil {
			t.Fatal(err)
		}
		return mustHash(t, raw)
	}
	a, b := child(net, 1), child(net, 2)
	next := child(a, 3)
	h, other := Hash{1}, Hash{2}
	p := TrustedCheckpoint{NetworkID: net, Head: a, CoveredOps: []Hash{h}}
	for range 2 {
		if err := c.Pin(p); err != nil {
			t.Fatal(err)
		}
	}
	p.CoveredOps[0] = other
	for _, bad := range []TrustedCheckpoint{
		{NetworkID: Hash{42}, Head: next, CoveredOps: []Hash{h}},
		{NetworkID: net, Head: Hash{42}, CoveredOps: []Hash{h}},
		{NetworkID: net, Head: net, CoveredOps: []Hash{h}},
		{NetworkID: net, Head: b, CoveredOps: []Hash{h}},
		{NetworkID: net, Head: a, CoveredOps: []Hash{h, other}},
		{NetworkID: net, Head: next},
		{NetworkID: net, Head: next, CoveredOps: []Hash{other, h}},
		{NetworkID: net, Head: next, CoveredOps: []Hash{h, h}},
	} {
		if err := c.Pin(bad); err == nil {
			t.Fatalf("accepted invalid checkpoint %+v", bad)
		}
		if got, ok := c.PinnedHead(); !ok || got != a || !c.CoversOp(h) || c.CoversOp(other) {
			t.Fatal("pin mutated")
		}
	}
	if err := c.Pin(TrustedCheckpoint{NetworkID: net, Head: next, CoveredOps: []Hash{h, other}}); err != nil {
		t.Fatal(err)
	}
	if got, _ := c.PinnedHead(); got != next || !c.CoversOp(other) {
		t.Fatal("checkpoint did not advance")
	}
}
