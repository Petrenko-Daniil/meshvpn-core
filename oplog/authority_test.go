package oplog

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"meshvpn.local/core/cbor"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/hlc"
	"pgregory.net/rapid"
)

// listFixture has two chains: before, where the admins owner and second are
// active, and after, which extends it with a full revocation of second.
type listFixture struct {
	before, after         *chain.Chain
	net, head             chain.Hash
	owner, second, issuer crypto.PrivateKey
}

func newListFixture(t testing.TB) *listFixture {
	f := &listFixture{owner: testKey(t, 2), second: testKey(t, 4), issuer: testKey(t, 5)}
	root := testKey(t, 1)
	var raws [][]byte
	add := func(a *chain.AUM) chain.Hash {
		if err := a.Sign(root); err != nil {
			t.Fatal(err)
		}
		raw, err := a.Encode()
		if err != nil {
			t.Fatal(err)
		}
		raws = append(raws, raw)
		h, _ := a.Hash()
		return h
	}
	f.net = add(&chain.AUM{Version: 1, Kind: chain.KindGenesis, Key: keyDef(root, chain.RoleRoot, 100, chain.ScopeChain),
		Params: &chain.Params{NetworkName: "list", ChainThreshold: 100}, Created: 1})
	h1 := add(&chain.AUM{Version: 1, Kind: chain.KindAddKey, Prev: f.net[:], Created: 2,
		Key: keyDef(f.owner, chain.RoleAdmin, 10, "network:write")})
	f.head = add(&chain.AUM{Version: 1, Kind: chain.KindAddKey, Prev: h1[:], Created: 3,
		Key: keyDef(f.second, chain.RoleAdmin, 10, "network:write")})
	pub := f.second.Public()
	kid := chain.KeyIDOf(chain.KeyTypeEd25519, pub[:])
	add(&chain.AUM{Version: 1, Kind: chain.KindRemoveKey, Prev: f.head[:], Created: 4, KeyID: kid[:],
		Revoke: &chain.RevokeSpec{Mode: chain.RevokeFull}})
	build := func(raws [][]byte) *chain.Chain {
		c := chain.New()
		for i, raw := range raws {
			if out, err := c.Add(raw); err != nil || out != chain.Accepted {
				t.Fatalf("aum %d: %v %v", i, out, err)
			}
		}
		return c
	}
	f.before, f.after = build(raws[:3]), build(raws)
	return f
}

// listOp builds a signed AuthorityList op with one authority at url.
func (f *listFixture) listOp(t interface{ Fatal(...any) }, signer crypto.PrivateKey, ms int64, url string) []byte {
	entries, err := cbor.Marshal([]AuthorityEntry{{
		NodeID: bytes.Repeat([]byte{7}, 32), SignKey: bytes.Repeat([]byte{8}, 32),
		URLs: []AuthorityURL{{URL: url}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	pub := signer.Public()
	kid := chain.KeyIDOf(chain.KeyTypeEd25519, pub[:])
	op := &Op{Version: 1, Network: f.net[:], Seq: 1, TrustHead: f.head[:], Time: hlc.New(ms, 0).Uint64(),
		Author: SignerID{Key: kid[:]},
		Body: OpBody{Entity: EntityRef{Type: EntityAuthorityList, ID: f.net[:]}, Action: ActionPut,
			Fields: map[uint64]cbor.RawMessage{AuthorityListEntries: entries}}}
	if err := op.Sign(signer); err != nil {
		t.Fatal(err)
	}
	raw, err := op.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// TestPropertyAuthorityListAnyOrder: once the chain is final and every list
// has been delivered again, a recipient holds the greatest acceptable list,
// whatever it received before, in any order, with duplicates, and whenever the
// revocation of an author reached it.
func TestPropertyAuthorityListAnyOrder(t *testing.T) {
	f := newListFixture(t)
	now := hlc.New(1000, 0)
	rapid.Check(t, func(t *rapid.T) {
		n := rapid.IntRange(1, 8).Draw(t, "n")
		raws := make([][]byte, n)
		for i := range raws {
			signer := f.owner
			switch rapid.IntRange(0, 5).Draw(t, "signer") {
			case 0, 1:
				signer = f.second
			case 2:
				signer = f.issuer // not a chain key
			}
			ms := rapid.SampledFrom([]int64{1, 2, 3, 4, 400_000}).Draw(t, "ms") // ties and one in the future
			raws[i] = f.listOp(t, signer, ms, fmt.Sprintf("https://192.0.2.1/%d", i))
		}

		var want *AuthorityList
		var wantKey orderKey
		for _, raw := range raws {
			l, _, err := AcceptAuthorityList(f.after, raw, nil, now)
			if err != nil {
				continue
			}
			op, _ := Decode(raw)
			if k := op.orderKey(l.Hash); want == nil || k.compare(wantKey) > 0 {
				want, wantKey = l, k
			}
		}

		var stored []byte
		deliver := func(c *chain.Chain, raw []byte) {
			l, result, err := AcceptAuthorityList(c, raw, stored, now)
			switch {
			case err != nil:
				if Code(err) == "" {
					t.Fatalf("error without a code: %v", err)
				}
			case result == ListAccepted:
				stored = l.Raw
			case !bytes.Equal(stored, raw):
				t.Fatalf("unchanged for another op")
			}
		}
		early := rapid.SliceOfN(rapid.SampledFrom(raws), 0, 2*n).Draw(t, "early")
		for _, raw := range early {
			deliver(f.before, raw)
		}
		for _, raw := range rapid.Permutation(raws).Draw(t, "late") {
			deliver(f.after, raw)
		}
		if want == nil {
			return // nothing acceptable: a revoked stored list stays usable
		}
		got, err := ParseAuthorityList(stored)
		if err != nil || got.Hash != want.Hash {
			t.Fatalf("stored list is not the greatest acceptable one (%v)", err)
		}
	})
}

func TestAuthorityURLRedaction(t *testing.T) {
	f := newListFixture(t)
	l, err := ParseAuthorityList(f.listOp(t, f.owner, 1, "https://192.0.2.1:8443/verysecretpath"))
	if err != nil {
		t.Fatal(err)
	}
	var log strings.Builder
	slog.New(slog.NewTextHandler(&log, nil)).Info("list", "url", l.Entries[0].URLs[0])
	for _, s := range []string{fmt.Sprintf("%v %+v %#v", l.Entries, l.Entries, l.Entries), log.String()} {
		if strings.Contains(s, "verysecretpath") || strings.Contains(s, hex.EncodeToString([]byte("verysecretpath"))) {
			t.Fatalf("secret path printed: %s", s)
		}
	}
}
