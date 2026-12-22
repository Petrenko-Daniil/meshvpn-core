package meshctl

import (
	"bytes"
	"testing"

	"meshvpn.local/core/cbor"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/oplog"
)

// TestFilterNodeOpsDropsAwgLease checks that node bundles never carry AwgLease
// history (issue #27): own-node leases are not sent either, the node gets its
// addresses only through NodeSlots.
func TestFilterNodeOpsDropsAwgLease(t *testing.T) {
	nodeA := bytes.Repeat([]byte{0xA1}, 32)
	nodeB := bytes.Repeat([]byte{0xB2}, 32)
	uid := bytes.Repeat([]byte{0x11}, 16)
	key, err := crypto.NewKeyFromSeed(bytes.Repeat([]byte{7}, crypto.SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	pub := key.Public()
	author := oplog.SignerID{Key: pub[:]}

	raw := func(typ uint8, id []byte, fields map[uint64]any) []byte {
		t.Helper()
		op := &oplog.Op{
			Version:   1,
			Network:   bytes.Repeat([]byte{0x01}, 32),
			TrustHead: bytes.Repeat([]byte{0x02}, 32),
			Seq:       1,
			Time:      1,
			Author:    author,
			Body: oplog.OpBody{
				Entity: oplog.EntityRef{Type: typ, ID: id},
				Action: oplog.ActionPut,
			},
		}
		op.Body.Fields = map[uint64]cbor.RawMessage{}
		for k, v := range fields {
			b, err := cbor.Marshal(v)
			if err != nil {
				t.Fatal(err)
			}
			op.Body.Fields[k] = b
		}
		if err := op.Sign(key); err != nil {
			t.Fatal(err)
		}
		out, err := op.Encode()
		if err != nil {
			t.Fatal(err)
		}
		return out
	}

	set := oplog.NewSet()
	nodeOp := raw(oplog.EntityNode, nodeA, map[uint64]any{
		oplog.NodeSignKey: bytes.Repeat([]byte{0x31}, 32),
		oplog.NodeBoxKey:  bytes.Repeat([]byte{0x32}, 32),
		oplog.NodeRoles:   []string{"trusted"},
	})
	idOwn := oplog.AwgLeaseID(nodeA, uid, 0, 0)
	idOther := oplog.AwgLeaseID(nodeB, uid, 0, 0)
	leaseOwn := raw(oplog.EntityAwgLease, idOwn[:],
		map[uint64]any{oplog.AwgLeaseNode: nodeA, oplog.AwgLeaseUID: uid,
			oplog.AwgLeaseSlot: uint64(0), oplog.AwgLeaseSlotGen: uint64(0), oplog.AwgLeaseIPv4: []byte{10, 0, 0, 2}})
	leaseOther := raw(oplog.EntityAwgLease, idOther[:],
		map[uint64]any{oplog.AwgLeaseNode: nodeB, oplog.AwgLeaseUID: uid,
			oplog.AwgLeaseSlot: uint64(0), oplog.AwgLeaseSlotGen: uint64(0), oplog.AwgLeaseIPv4: []byte{10, 0, 0, 3}})
	for _, r := range [][]byte{nodeOp, leaseOwn, leaseOther} {
		if _, err := set.Add(r); err != nil {
			t.Fatalf("add op: %v", err)
		}
	}

	got := filterNodeOps(set)
	if len(got) != 1 {
		t.Fatalf("expected only the Node op, got %d ops", len(got))
	}
	op, err := oplog.Decode(got[0])
	if err != nil {
		t.Fatalf("decode kept op: %v", err)
	}
	if op.Body.Entity.Type != oplog.EntityNode {
		t.Fatalf("kept op type = %d, want EntityNode", op.Body.Entity.Type)
	}
}
