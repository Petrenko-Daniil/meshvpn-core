package oplog

import (
	"encoding/hex"
	"slices"
	"testing"

	"meshvpn.local/core/chain"
	"meshvpn.local/core/hlc"
	"meshvpn.local/spec/vectors"
)

func TestVectorsAuthorityList(t *testing.T) {
	vectors.MustLoad(t, "oplog/authority_list").Run(t, func(t *testing.T, c vectors.Case) {
		var kind string
		c.MustInput(t, "kind", &kind)
		var aums []vectors.Hex
		c.MustInput(t, "aums", &aums)
		ch := loadChain(t, aums)
		switch kind {
		case "accept":
			var raw, stored vectors.Hex
			var now uint64
			c.MustInput(t, "op", &raw)
			c.MustInput(t, "now", &now)
			if c.HasInput("stored") {
				c.MustInput(t, "stored", &stored)
			}
			list, result, err := AcceptAuthorityList(ch, raw, stored, hlc.FromUint64(now))
			if want, ok := c.ExpectError(); ok {
				if Code(err) != want {
					t.Fatalf("error %q (%v), want %q", Code(err), err, want)
				}
				return
			}
			var wantResult string
			var wantHash vectors.Hex
			c.MustExpect(t, "result", &wantResult)
			c.MustExpect(t, "op_hash", &wantHash)
			if err != nil || result != wantResult || hex.EncodeToString(list.Hash[:]) != wantHash.String() {
				t.Fatalf("result %q %v, want %q", result, err, wantResult)
			}
		case "usable":
			var raw vectors.Hex
			c.MustInput(t, "op", &raw)
			var want []vectors.Hex
			c.MustExpect(t, "node_ids", &want)
			list, err := ParseAuthorityList(raw)
			if err != nil {
				t.Fatal(err)
			}
			got := UsableAuthorityEntries(ch, list.Entries)
			if len(got) != len(want) {
				t.Fatalf("%d usable entries, want %d", len(got), len(want))
			}
			for i := range got {
				if hex.EncodeToString(got[i].NodeID) != want[i].String() {
					t.Errorf("entry %d: %x, want %s", i, got[i].NodeID, want[i])
				}
			}
		case "state":
			checkAuthorityState(t, c, ch)
		default:
			t.Fatalf("unknown kind %q", kind)
		}
	})
}

// checkAuthorityState runs a validate-format case and checks that the list an
// authority attaches is the one of the materialised state, in every order.
func checkAuthorityState(t *testing.T, c vectors.Case, ch *chain.Chain) {
	var ops []vectors.Hex
	var now uint64
	var orders [][]int
	c.MustInput(t, "ops", &ops)
	c.MustInput(t, "now", &now)
	c.MustInput(t, "orders", &orders)
	var want []string
	var wantState, wantDigest vectors.Hex
	c.MustExpect(t, "statuses", &want)
	c.MustExpect(t, "state", &wantState)
	c.MustExpect(t, "digest", &wantDigest)
	natural := make([]int, len(ops))
	for i := range natural {
		natural[i] = i
	}
	var attached Hash
	for n, order := range append([][]int{natural}, orders...) {
		raws := make([]vectors.Hex, len(order))
		for i, j := range order {
			raws[i] = ops[j]
		}
		statuses, st, _ := evaluate(t, ch, raws, now)
		if n == 0 && !slices.Equal(statuses, want) {
			t.Fatalf("statuses %v, want %v", statuses, want)
		}
		if hex.EncodeToString(st) != wantState.String() {
			t.Fatalf("order %v: state %x", order, st)
		}
		s := NewSet()
		for _, r := range raws {
			_, _ = s.Add(r)
		}
		e := NewEvaluator(ch, s, hlc.FromUint64(now))
		d, err := e.State().Digest()
		if err != nil || hex.EncodeToString(d[:]) != wantDigest.String() {
			t.Fatalf("digest %x, want %s (%v)", d, wantDigest, err)
		}
		netID, _ := ch.NetworkID()
		winner := e.State().Winners[EntityKey{EntityAuthorityList, string(netID[:])}][AuthorityListEntries]
		list, ok := e.AuthorityList()
		if !ok || list.Hash != winner.OpHash {
			t.Fatalf("attached list is not the winner of the state")
		}
		if n > 0 && list.Hash != attached {
			t.Fatalf("order %v attaches another list", order)
		}
		attached = list.Hash
	}
}
