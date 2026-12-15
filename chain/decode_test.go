package chain

import (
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
