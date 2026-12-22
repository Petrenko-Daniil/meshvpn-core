package chain

import (
	"bytes"
	"testing"

	"meshvpn.local/core/cbor"
)

// Null in a required byte-string or array field is not the encoder's form of
// any value and must be rejected (ADR-0016), although the generic record
// codec round-trips it.
func TestDecodeRejectsNullRequired(t *testing.T) {
	root := newTestKey(t, 1, RoleRoot, 100, ScopeChain)
	prev := make([]byte, 32)
	nullScopes := root.def
	nullScopes.Scopes = nil
	nullPublic := root.def
	nullPublic.Public = nil
	for name, a := range map[string]*AUM{
		"keydef-scopes": {Version: 1, Kind: KindAddKey, Prev: prev, Key: &nullScopes},
		"keydef-public": {Version: 1, Kind: KindAddKey, Prev: prev, Key: &nullPublic},
		"update-scopes": {Version: 1, Kind: KindUpdateKey, Prev: prev, KeyID: prev, Update: &KeyUpdate{Weight: 1}},
		"checkpoint-keys": {Version: 1, Kind: KindCheckpoint, Prev: prev,
			Checkpoint: &ChainState{Params: Params{ChainThreshold: 1}}},
	} {
		t.Run(name, func(t *testing.T) {
			raw, err := a.Encode()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := Decode(raw); Code(err) != cbor.CodeNonCanonicalRecord {
				t.Fatalf("Decode: %v, want %s", err, cbor.CodeNonCanonicalRecord)
			}
		})
	}
}

func TestDecodeRejectsMalformedArrayPairs(t *testing.T) {
	root := newTestKey(t, 1, RoleRoot, 100, ScopeChain)
	prev := make([]byte, 32)
	sig := make([]byte, 64)
	cases := map[string]map[uint64]any{
		"sig-1-elem": {1: uint64(1), 2: uint64(KindNoOp), 3: prev, 10: uint64(1), 23: [][]byte{prev}},
		"sig-3-elem": {1: uint64(1), 2: uint64(KindNoOp), 3: prev, 10: uint64(1), 23: [][3][]byte{{prev, sig, prev}}},
		"revoked-1-elem": {1: uint64(1), 2: uint64(KindCheckpoint), 3: prev, 10: uint64(1),
			9: map[uint64]any{1: map[uint64]any{1: "n", 2: uint64(1)}, 2: []any{root.def}, 3: [][]byte{prev}}},
		"revoked-3-elem": {1: uint64(1), 2: uint64(KindCheckpoint), 3: prev, 10: uint64(1),
			9: map[uint64]any{1: map[uint64]any{1: "n", 2: uint64(1)}, 2: []any{root.def}, 3: [][]any{{prev, uint64(1), uint64(2)}}}},
	}
	for name, m := range cases {
		t.Run(name, func(t *testing.T) {
			raw, err := cbor.Marshal(m)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := Decode(raw); err == nil {
				t.Fatalf("Decode accepted malformed %s", name)
			}
		})
	}
}

func TestStateImmutable(t *testing.T) {
	root := newTestKey(t, 1, RoleRoot, 100, ScopeChain)
	admin := newTestKey(t, 2, RoleAdmin, 10, "users:write")
	c := New()
	g := &AUM{Version: 1, Kind: KindGenesis, Key: &root.def, Params: &Params{NetworkName: "n", ChainThreshold: 100}, Created: 1}
	if err := g.Sign(root.priv); err != nil {
		t.Fatal(err)
	}
	rawG, err := g.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Add(rawG); err != nil {
		t.Fatal(err)
	}
	gh, _ := g.Hash()

	add := &AUM{Version: 1, Kind: KindAddKey, Prev: gh[:], Key: &admin.def, Created: 2}
	if err := add.Sign(root.priv); err != nil {
		t.Fatal(err)
	}
	rawAdd, err := add.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Add(rawAdd); err != nil {
		t.Fatal(err)
	}
	ah, _ := add.Hash()

	cpOp := bytes.Repeat([]byte{0x11}, 32)
	digest := bytes.Repeat([]byte{0x22}, 32)
	anch := &AUM{Version: 1, Kind: KindAnchorLog, Prev: ah[:], LogAnchor: &LogAnchor{CheckpointOp: bytes.Clone(cpOp), StateDigest: bytes.Clone(digest)}, Created: 3}
	if err := anch.Sign(root.priv); err != nil {
		t.Fatal(err)
	}
	rawAnch, err := anch.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Add(rawAnch); err != nil {
		t.Fatal(err)
	}
	head, _ := c.Head()
	st, _ := c.State(head)

	kd, ok := st.Key(admin.id())
	if !ok {
		t.Fatal("missing admin key")
	}
	kd.Scopes[0] = ScopeChain
	kd.Public[0] ^= 0xff

	la := st.LogAnchor()
	la.CheckpointOp[0] ^= 0xff
	la.StateDigest[0] ^= 0xff

	kd2, _ := st.Key(admin.id())
	if kd2.HasScope(ScopeChain) {
		t.Fatal("mutating returned KeyDef.Scopes escalated admin to chain:*")
	}
	if !bytes.Equal(kd2.Public, admin.def.Public) {
		t.Fatal("mutating returned KeyDef.Public corrupted chain state")
	}
	if !bytes.Equal(st.LogAnchor().CheckpointOp, cpOp) || !bytes.Equal(st.LogAnchor().StateDigest, digest) {
		t.Fatal("mutating returned LogAnchor corrupted chain state")
	}
}
