package sync

import (
	"bytes"
	"crypto/sha512"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"filippo.io/edwards25519"

	"meshvpn.local/core/cbor"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/env"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
)

type testFixture struct {
	netID     chain.Hash
	head      chain.Hash
	root      crypto.PrivateKey
	admin     crypto.PrivateKey
	admin2    crypto.PrivateKey
	noScope   crypto.PrivateKey
	aumRaw    [][]byte
	adminKID  chain.KeyID
	admin2KID chain.KeyID
}

func makeKey(t testing.TB, seedByte byte) crypto.PrivateKey {
	t.Helper()
	k, err := crypto.NewKeyFromSeed(bytes.Repeat([]byte{seedByte}, crypto.SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func makeKeyDef(k crypto.PrivateKey, role uint8, weight uint16, scopes ...string) *chain.KeyDef {
	pub := k.Public()
	if scopes == nil {
		scopes = []string{}
	}
	return &chain.KeyDef{
		Type:   chain.KeyTypeEd25519,
		Public: pub[:],
		Role:   role,
		Weight: weight,
		Scopes: scopes,
	}
}

func newTestFixture(t testing.TB) *testFixture {
	t.Helper()
	root := makeKey(t, 1)
	admin := makeKey(t, 2)
	admin2 := makeKey(t, 3)
	noScope := makeKey(t, 4)

	gen := &chain.AUM{
		Version: 1,
		Kind:    chain.KindGenesis,
		Key:     makeKeyDef(root, chain.RoleRoot, 100, chain.ScopeChain),
		Params:  &chain.Params{NetworkName: "sync-test", ChainThreshold: 100},
		Created: 1000,
	}
	if err := gen.Sign(root); err != nil {
		t.Fatal(err)
	}
	genRaw, _ := gen.Encode()
	netID, _ := gen.Hash()

	add1 := &chain.AUM{
		Version: 1,
		Kind:    chain.KindAddKey,
		Prev:    netID[:],
		Key:     makeKeyDef(admin, chain.RoleAdmin, 10, "network:write", "nodes:revoke", "nodes:write", "users:write"),
		Created: 1001,
	}
	if err := add1.Sign(root); err != nil {
		t.Fatal(err)
	}
	add1Raw, _ := add1.Encode()
	h1, _ := add1.Hash()

	add2 := &chain.AUM{
		Version: 1,
		Kind:    chain.KindAddKey,
		Prev:    h1[:],
		Key:     makeKeyDef(admin2, chain.RoleAdmin, 10, "nodes:write", "users:write"),
		Created: 1002,
	}
	if err := add2.Sign(root); err != nil {
		t.Fatal(err)
	}
	add2Raw, _ := add2.Encode()
	h2, _ := add2.Hash()

	add3 := &chain.AUM{
		Version: 1,
		Kind:    chain.KindAddKey,
		Prev:    h2[:],
		Key:     makeKeyDef(noScope, chain.RoleService, 10),
		Created: 1003,
	}
	if err := add3.Sign(root); err != nil {
		t.Fatal(err)
	}
	add3Raw, _ := add3.Encode()
	h3, _ := add3.Hash()

	p1 := admin.Public()
	p2 := admin2.Public()
	return &testFixture{
		netID:     netID,
		head:      h3,
		root:      root,
		admin:     admin,
		admin2:    admin2,
		noScope:   noScope,
		aumRaw:    [][]byte{genRaw, add1Raw, add2Raw, add3Raw},
		adminKID:  chain.KeyIDOf(chain.KeyTypeEd25519, p1[:]),
		admin2KID: chain.KeyIDOf(chain.KeyTypeEd25519, p2[:]),
	}
}

func (f *testFixture) loadStore(t testing.TB) *MemStore {
	t.Helper()
	st := NewMemStore()
	for _, raw := range f.aumRaw {
		if _, _, err := st.AddAUM(raw); err != nil {
			t.Fatalf("AddAUM: %v", err)
		}
	}
	return st
}

func (f *testFixture) makeOp(t testing.TB, signer crypto.PrivateKey, inc, seq uint64, prev []byte, ts int64, entityID string, val string, deps ...[]byte) ([]byte, oplog.Hash) {
	t.Helper()
	pub := signer.Public()
	kid := chain.KeyIDOf(chain.KeyTypeEd25519, pub[:])
	vRaw, err := cbor.Marshal(val)
	if err != nil {
		t.Fatal(err)
	}
	op := &oplog.Op{
		Version:      1,
		Network:      f.netID[:],
		Author:       oplog.SignerID{Key: kid[:], Incarnation: inc},
		Seq:          seq,
		PrevByAuthor: prev,
		TrustHead:    f.head[:],
		Time:         hlc.New(ts, 0).Uint64(),
		Body: oplog.OpBody{
			Entity: oplog.EntityRef{Type: oplog.EntityUser, ID: []byte(entityID)},
			Action: oplog.ActionPut,
			Fields: map[uint64]cbor.RawMessage{oplog.UserDisplayName: vRaw},
		},
		Deps: deps,
	}
	if err := op.Sign(signer); err != nil {
		t.Fatal(err)
	}
	raw, err := op.Encode()
	if err != nil {
		t.Fatal(err)
	}
	h, err := op.Hash()
	if err != nil {
		t.Fatal(err)
	}
	return raw, h
}

func signWithNonce(t testing.TB, k crypto.PrivateKey, msg []byte, nonceTag string) [crypto.SignatureSize]byte {
	t.Helper()
	h := sha512.Sum512(k.Seed())
	a, err := edwards25519.NewScalar().SetBytesWithClamping(h[:32])
	if err != nil {
		t.Fatal(err)
	}
	rIn := sha512.New()
	rIn.Write([]byte(nonceTag))
	rIn.Write(msg)
	rScalar, err := edwards25519.NewScalar().SetUniformBytes(rIn.Sum(nil))
	if err != nil {
		t.Fatal(err)
	}
	R := new(edwards25519.Point).ScalarBaseMult(rScalar)
	pub := k.Public()
	kIn := sha512.New()
	kIn.Write(R.Bytes())
	kIn.Write(pub[:])
	kIn.Write(msg)
	kScalar, err := edwards25519.NewScalar().SetUniformBytes(kIn.Sum(nil))
	if err != nil {
		t.Fatal(err)
	}
	S := new(edwards25519.Scalar).MultiplyAdd(kScalar, a, rScalar)
	var out [crypto.SignatureSize]byte
	copy(out[:32], R.Bytes())
	copy(out[32:], S.Bytes())
	if !crypto.Verify(pub, msg, out) {
		t.Fatal("signWithNonce produced invalid signature")
	}
	return out
}

func makeOpCopy(t testing.TB, rawOp []byte, signer crypto.PrivateKey, nonceTag string) []byte {
	t.Helper()
	op, err := oplog.Decode(rawOp)
	if err != nil {
		t.Fatal(err)
	}
	h, err := op.Hash()
	if err != nil {
		t.Fatal(err)
	}
	pub := signer.Public()
	kid := chain.KeyIDOf(chain.KeyTypeEd25519, pub[:])
	sig := signWithNonce(t, signer, oplog.SigMsg(h), nonceTag)
	op.Signatures = []chain.Signature{{KeyID: kid[:], Sig: sig[:]}}
	out, err := op.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestSubmitOpIdempotencyAndValidation(t *testing.T) {
	f := newTestFixture(t)
	st := f.loadStore(t)
	clk := &fakeClock{now: 10_000}
	acceptedCount := 0
	auth := NewAuthority(AuthorityConfig{
		NetworkID:   f.netID,
		AuthorityID: [32]byte{9},
		Store:       st,
		Clock:       clk,
		OnAccepted:  func(oplog.Hash) { acceptedCount++ },
	})
	adminCaller := Caller{Role: CallerAdmin, ID: "admin-1"}

	op1Raw, op1Hash := f.makeOp(t, f.admin, 1, 1, nil, 10_000, "u1", "Alice")

	// 1. Unauthorized/forbidden callers rejected before decoding.
	if _, err := auth.SubmitOp(Caller{Role: CallerAnonymous}, &SubmitOpRequest{Version: 1, NetworkID: f.netID[:], Op: op1Raw}); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("anon caller: got %v, want ErrUnauthorized", err)
	}
	if _, err := auth.SubmitOp(Caller{Role: CallerNode}, &SubmitOpRequest{Version: 1, NetworkID: f.netID[:], Op: op1Raw}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("node caller: got %v, want ErrForbidden", err)
	}

	// 2. First submit -> accepted.
	resp, err := auth.SubmitOp(adminCaller, &SubmitOpRequest{Version: 1, NetworkID: f.netID[:], Op: op1Raw})
	if err != nil {
		t.Fatalf("SubmitOp 1: %v", err)
	}
	if resp.Status != SubmitAccepted || !bytes.Equal(resp.OpHash, op1Hash[:]) || acceptedCount != 1 {
		t.Fatalf("resp1 = %+v, accepted=%d", resp, acceptedCount)
	}

	// 3. Re-submit exact bytes -> duplicate, does not re-trigger OnAccepted.
	resp, err = auth.SubmitOp(adminCaller, &SubmitOpRequest{Version: 1, NetworkID: f.netID[:], Op: op1Raw})
	if err != nil {
		t.Fatalf("SubmitOp dup: %v", err)
	}
	if resp.Status != SubmitDuplicate || acceptedCount != 1 {
		t.Fatalf("resp dup = %+v, accepted=%d", resp, acceptedCount)
	}

	// 4. Re-submit same op_hash with an extra non-author signature (admin + root):
	// storage rule reduces field 23 to the single author pair, so copy count stays 1.
	op1Decoded, _ := oplog.Decode(op1Raw)
	if err := op1Decoded.Sign(f.root); err != nil {
		t.Fatal(err)
	}
	op1MultiSig, _ := op1Decoded.Encode()
	resp, err = auth.SubmitOp(adminCaller, &SubmitOpRequest{Version: 1, NetworkID: f.netID[:], Op: op1MultiSig})
	if err != nil {
		t.Fatalf("SubmitOp multisig dup: %v", err)
	}
	if resp.Status != SubmitDuplicate || acceptedCount != 1 {
		t.Fatalf("multisig dup status = %d, accepted=%d", resp.Status, acceptedCount)
	}
	if copies, ok := st.GetOps(op1Hash); !ok || len(copies) != 1 {
		t.Fatalf("expected 1 normalized copy after stripping non-author sig, got %d (ok=%v)", len(copies), ok)
	}

	// 4b. Re-submit same op_hash with a second distinct valid author signature copy ->
	// merges copy, returns duplicate, and fires OnAccepted (sync trigger for new copy under status 2).
	op1Copy2 := makeOpCopy(t, op1Raw, f.admin, "alt-copy-2")
	resp, err = auth.SubmitOp(adminCaller, &SubmitOpRequest{Version: 1, NetworkID: f.netID[:], Op: op1Copy2})
	if err != nil {
		t.Fatalf("SubmitOp copy2 dup: %v", err)
	}
	if resp.Status != SubmitDuplicate || acceptedCount != 2 {
		t.Fatalf("copy2 dup status = %d, accepted=%d", resp.Status, acceptedCount)
	}
	if copies, ok := st.GetOps(op1Hash); !ok || len(copies) != 2 {
		t.Fatalf("expected 2 merged author copies, got %d (ok=%v)", len(copies), ok)
	}

	// 5. Stored (deferred evaluation) op: future timestamp passes storage rule -> Status=4 (stored).
	opFuture, opFutureHash := f.makeOp(t, f.admin, 1, 2, op1Hash[:], 10_000+oplog.MaxFutureMs+10_000, "u2", "Future")
	resp, err = auth.SubmitOp(adminCaller, &SubmitOpRequest{Version: 1, NetworkID: f.netID[:], Op: opFuture})
	if err != nil {
		t.Fatalf("SubmitOp future: %v", err)
	}
	if resp.Status != SubmitStored || resp.Reason != "future" || !bytes.Equal(resp.OpHash, opFutureHash[:]) {
		t.Fatalf("future resp = %+v", resp)
	}
	if !st.HasOp(opFutureHash) || st.OpCount() != 2 {
		t.Fatalf("stored (future) op must be persisted in store, count=%d", st.OpCount())
	}

	// 6. Rejected op (storage rule): bad signature.
	opBadSigRaw, opBadSigHash := f.makeOp(t, f.admin, 1, 3, opFutureHash[:], 10_000, "u2", "Bob")
	opBadSig, _ := oplog.Decode(opBadSigRaw)
	opBadSig.Signatures[0].Sig[0] ^= 0xff
	corruptedRaw, _ := opBadSig.Encode()
	resp, err = auth.SubmitOp(adminCaller, &SubmitOpRequest{Version: 1, NetworkID: f.netID[:], Op: corruptedRaw})
	if err != nil {
		t.Fatalf("SubmitOp bad sig: %v", err)
	}
	if resp.Status != SubmitRejected || resp.Reason != "bad_signature" || !bytes.Equal(resp.OpHash, opBadSigHash[:]) {
		t.Fatalf("bad sig resp = %+v", resp)
	}
	if st.HasOp(opBadSigHash) {
		t.Fatalf("bad_signature op must not be stored")
	}

	// 6b. Rejected op (storage rule): unknown author key.
	unknownKey := makeKey(t, 77)
	opUnknownAuth, opUnknownHash := f.makeOp(t, unknownKey, 1, 1, nil, 10_000, "u2b", "Unknown")
	resp, err = auth.SubmitOp(adminCaller, &SubmitOpRequest{Version: 1, NetworkID: f.netID[:], Op: opUnknownAuth})
	if err != nil || resp.Status != SubmitRejected || resp.Reason != "unknown_author" {
		t.Fatalf("unknown_author resp = %+v, err=%v", resp, err)
	}
	if st.HasOp(opUnknownHash) {
		t.Fatalf("unknown_author op must not be stored")
	}

	// 6c. Rejected op (storage rule): Seq >= 2^63 -> bad_integer.
	opBigSeqRaw, _ := f.makeOp(t, f.admin, 1, 1<<63, opFutureHash[:], 10_000, "u2c", "BigSeq")
	resp, err = auth.SubmitOp(adminCaller, &SubmitOpRequest{Version: 1, NetworkID: f.netID[:], Op: opBigSeqRaw})
	if err != nil || resp.Status != SubmitRejected || resp.Reason != "bad_integer" {
		t.Fatalf("bad_integer resp = %+v, err=%v", resp, err)
	}

	// 7. Stored (deferred evaluation) op: no_scope passes storage rule -> Status=4 (stored).
	opNoScope, opNoScopeHash := f.makeOp(t, f.noScope, 1, 1, nil, 10_000, "u3", "Carol")
	resp, err = auth.SubmitOp(adminCaller, &SubmitOpRequest{Version: 1, NetworkID: f.netID[:], Op: opNoScope})
	if err != nil || resp.Status != SubmitStored || resp.Reason != "no_scope" {
		t.Fatalf("no_scope resp = %+v, err=%v", resp, err)
	}
	if !st.HasOp(opNoScopeHash) {
		t.Fatalf("no_scope op must be stored for later evaluation")
	}

	// 8. Accompanying AUM atomicity: if second AUM fails, neither AUM is committed.
	newAdmin := makeKey(t, 5)
	goodAUM := &chain.AUM{
		Version: 1,
		Kind:    chain.KindAddKey,
		Prev:    f.head[:],
		Key:     makeKeyDef(newAdmin, chain.RoleAdmin, 10, "users:write"),
		Created: 2000,
	}
	_ = goodAUM.Sign(f.root)
	goodAUMRaw, _ := goodAUM.Encode()
	goodAUMHash, _ := goodAUM.Hash()

	badAUM := &chain.AUM{
		Version: 1,
		Kind:    chain.KindNoOp,
		Prev:    goodAUMHash[:],
		Created: 2001,
	}
	_ = badAUM.Sign(f.admin) // insufficient weight (10 < 100)
	badAUMRaw, _ := badAUM.Encode()

	resp, err = auth.SubmitOp(adminCaller, &SubmitOpRequest{
		Version:   1,
		NetworkID: f.netID[:],
		Op:        opFuture, // decodes cleanly -> OpHash == opFutureHash
		AUMs:      [][]byte{goodAUMRaw, badAUMRaw},
	})
	if err != nil {
		t.Fatalf("SubmitOp bad AUM: %v", err)
	}
	if resp.Status != SubmitRejected || resp.Reason != "insufficient_weight" || !bytes.Equal(resp.OpHash, opFutureHash[:]) {
		t.Fatalf("bad AUM resp = %+v", resp)
	}
	if _, _, _, ok := st.GetAUM(goodAUMHash); ok {
		t.Fatal("first accompanying AUM leaked into store after second AUM failed")
	}

	// 8b. Invalid AUM + un-decodable Op bytes -> Status=3 with 32 zero OpHash.
	resp, err = auth.SubmitOp(adminCaller, &SubmitOpRequest{
		Version:   1,
		NetworkID: f.netID[:],
		Op:        []byte{0xa1, 0x01, 0x01}, // valid CBOR map, not a valid Op
		AUMs:      [][]byte{goodAUMRaw, badAUMRaw},
	})
	if err != nil {
		t.Fatalf("SubmitOp bad AUM + bad Op: %v", err)
	}
	if resp.Status != SubmitRejected || resp.Reason != "insufficient_weight" || !bytes.Equal(resp.OpHash, make([]byte, 32)) {
		t.Fatalf("bad AUM + undecodable Op resp = %+v", resp)
	}

	// 8c. Valid AUM + Op rejected by storage rule -> AUM MUST be rolled back.
	resp, err = auth.SubmitOp(adminCaller, &SubmitOpRequest{
		Version:   1,
		NetworkID: f.netID[:],
		Op:        corruptedRaw,
		AUMs:      [][]byte{goodAUMRaw},
	})
	if err != nil {
		t.Fatalf("SubmitOp good AUM + bad_signature Op: %v", err)
	}
	if resp.Status != SubmitRejected || resp.Reason != "bad_signature" {
		t.Fatalf("good AUM + bad_signature resp = %+v", resp)
	}
	if _, _, _, ok := st.GetAUM(goodAUMHash); ok {
		t.Fatal("staged AUM was not rolled back when Op failed storage rule")
	}

	// 8d. Valid AUM + malformed Op bytes -> HTTP 400 bad_op and staged AUM discarded.
	reqBadOp, _ := (&SubmitOpRequest{
		Version:   1,
		NetworkID: f.netID[:],
		Op:        []byte{0xa1, 0x01, 0x01},
		AUMs:      [][]byte{goodAUMRaw},
	}).Encode()
	if status, _ := auth.HandleSubmitOpRaw(adminCaller, reqBadOp); status != HTTPStatusBadRequest {
		t.Fatalf("good AUM + malformed Op status = %d, want 400", status)
	}
	if _, _, _, ok := st.GetAUM(goodAUMHash); ok {
		t.Fatal("staged AUM was not discarded when Op failed decode")
	}

	// 9. Accompanying valid AUM allows op referencing new TrustHead.
	pubNew := newAdmin.Public()
	kidNew := chain.KeyIDOf(chain.KeyTypeEd25519, pubNew[:])
	vRaw, _ := cbor.Marshal("Dave")
	opNewHead := &oplog.Op{
		Version:   1,
		Network:   f.netID[:],
		Author:    oplog.SignerID{Key: kidNew[:], Incarnation: 1},
		Seq:       1,
		TrustHead: goodAUMHash[:],
		Time:      hlc.New(10_000, 0).Uint64(),
		Body: oplog.OpBody{
			Entity: oplog.EntityRef{Type: oplog.EntityUser, ID: []byte("u4")},
			Action: oplog.ActionPut,
			Fields: map[uint64]cbor.RawMessage{oplog.UserDisplayName: vRaw},
		},
	}
	_ = opNewHead.Sign(newAdmin)
	opNewHeadRaw, _ := opNewHead.Encode()
	resp, err = auth.SubmitOp(adminCaller, &SubmitOpRequest{
		Version:   1,
		NetworkID: f.netID[:],
		Op:        opNewHeadRaw,
		AUMs:      [][]byte{goodAUMRaw},
	})
	if err != nil || resp.Status != SubmitAccepted {
		t.Fatalf("SubmitOp with accompanying AUM: resp=%+v err=%v", resp, err)
	}
	if head, _ := st.ChainHead(); head != goodAUMHash {
		t.Fatalf("chain head = %x, want %x", head, goodAUMHash)
	}

	// 10. Raw size limits & wrong network.
	big := make([]byte, MaxSubmitOpRequestBytes+1)
	if status, _ := auth.HandleSubmitOpRaw(adminCaller, big); status != HTTPStatusPayloadTooLarge {
		t.Fatalf("oversize body status = %d, want 413", status)
	}
	otherNet := crypto.Sum([]byte("other"))
	badNetReq, _ := (&SubmitOpRequest{Version: 1, NetworkID: otherNet[:], Op: op1Raw}).Encode()
	if status, _ := auth.HandleSubmitOpRaw(adminCaller, badNetReq); status != HTTPStatusBadRequest {
		t.Fatalf("wrong network status = %d, want 400", status)
	}

	// 11. Wrong network inside Op (while request NetworkID matches) -> 422 rejected, AUM rolled back.
	opWrongNet := &oplog.Op{
		Version:   1,
		Network:   otherNet[:],
		Author:    oplog.SignerID{Key: f.adminKID[:], Incarnation: 1},
		Seq:       1,
		TrustHead: f.head[:],
		Time:      hlc.New(10_000, 0).Uint64(),
		Body: oplog.OpBody{
			Entity: oplog.EntityRef{Type: oplog.EntityUser, ID: []byte("u-wn")},
			Action: oplog.ActionPut,
			Fields: map[uint64]cbor.RawMessage{oplog.UserDisplayName: vRaw},
		},
	}
	_ = opWrongNet.Sign(f.admin)
	opWrongNetRaw, _ := opWrongNet.Encode()
	extraKey2 := makeKey(t, 6)
	rollbackAUM := &chain.AUM{
		Version: 1,
		Kind:    chain.KindAddKey,
		Prev:    goodAUMHash[:],
		Key:     makeKeyDef(extraKey2, chain.RoleAdmin, 10, "users:write"),
		Created: 2005,
	}
	_ = rollbackAUM.Sign(f.root)
	rollbackAUMRaw, _ := rollbackAUM.Encode()
	rollbackAUMHash, _ := rollbackAUM.Hash()
	reqWrongNetOp, _ := (&SubmitOpRequest{
		Version:   1,
		NetworkID: f.netID[:],
		Op:        opWrongNetRaw,
		AUMs:      [][]byte{rollbackAUMRaw},
	}).Encode()
	status, respBytes := auth.HandleSubmitOpRaw(adminCaller, reqWrongNetOp)
	if status != HTTPStatusUnprocessableEntity {
		t.Fatalf("wrong-net Op status = %d, want 422", status)
	}
	decResp, dErr := DecodeSubmitOpResponse(respBytes)
	if dErr != nil || decResp.Status != SubmitRejected || decResp.Reason != CodeWrongNetwork {
		t.Fatalf("wrong-net Op resp = %+v, err=%v", decResp, dErr)
	}
	if _, _, _, ok := st.GetAUM(rollbackAUMHash); ok {
		t.Fatal("staged AUM leaked after Op wrong_network rejection")
	}

	// 12. Key removed later in chain: storage rule STILL accepts ops signed by a
	// previously declared key (evaluation returns author_revoked -> Status=4 stored).
	revAUM := &chain.AUM{
		Version: 1,
		Kind:    chain.KindRemoveKey,
		Prev:    goodAUMHash[:],
		KeyID:   bytes.Clone(kidNew[:]),
		Revoke:  &chain.RevokeSpec{Mode: chain.RevokeFull},
		Created: 2010,
	}
	_ = revAUM.Sign(f.root)
	revAUMRaw, _ := revAUM.Encode()
	if _, _, err := st.AddAUM(revAUMRaw); err != nil {
		t.Fatalf("AddAUM revoke: %v", err)
	}
	opByRemoved := &oplog.Op{
		Version:      1,
		Network:      f.netID[:],
		Author:       oplog.SignerID{Key: kidNew[:], Incarnation: 1},
		Seq:          2,
		PrevByAuthor: opNewHeadHash(opNewHead),
		TrustHead:    goodAUMHash[:],
		Time:         hlc.New(10_000, 0).Uint64(),
		Body: oplog.OpBody{
			Entity: oplog.EntityRef{Type: oplog.EntityUser, ID: []byte("u5")},
			Action: oplog.ActionPut,
			Fields: map[uint64]cbor.RawMessage{oplog.UserDisplayName: vRaw},
		},
	}
	_ = opByRemoved.Sign(newAdmin)
	opByRemovedRaw, _ := opByRemoved.Encode()
	resp, err = auth.SubmitOp(adminCaller, &SubmitOpRequest{Version: 1, NetworkID: f.netID[:], Op: opByRemovedRaw})
	if err != nil || resp.Status != SubmitStored || resp.Reason != "author_revoked" {
		t.Fatalf("removed key op resp = %+v, err=%v", resp, err)
	}
}

func opNewHeadHash(op *oplog.Op) []byte {
	h, _ := op.Hash()
	return bytes.Clone(h[:])
}

func TestSyncDigestAndSyncOpsPagination(t *testing.T) {
	f := newTestFixture(t)
	st := f.loadStore(t)
	clk := &fakeClock{now: 20_000}
	auth := NewAuthority(AuthorityConfig{
		NetworkID:          f.netID,
		AuthorityID:        [32]byte{1},
		Store:              st,
		Clock:              clk,
		IncludeStateDigest: true,
	})
	peerCaller := Caller{Role: CallerPeerAuthority, ID: "peer-1"}

	// Create 5 ops for admin (seq 1..5) and 2 for admin2 (seq 1..2).
	var prev []byte
	var allHashes []oplog.Hash
	for seq := uint64(1); seq <= 5; seq++ {
		raw, h := f.makeOp(t, f.admin, 1, seq, prev, int64(19_000+seq), fmt.Sprintf("u%d", seq), fmt.Sprintf("User%d", seq))
		if _, _, err := st.PutOp(raw); err != nil {
			t.Fatal(err)
		}
		hCopy := h
		prev = hCopy[:]
		allHashes = append(allHashes, h)
	}
	prev = nil
	for seq := uint64(1); seq <= 2; seq++ {
		raw, h := f.makeOp(t, f.admin2, 1, seq, prev, int64(19_100+seq), fmt.Sprintf("v%d", seq), fmt.Sprintf("VUser%d", seq))
		if _, _, err := st.PutOp(raw); err != nil {
			t.Fatal(err)
		}
		hCopy := h
		prev = hCopy[:]
		allHashes = append(allHashes, h)
	}

	// Paginate ModeSummary with Limit=1 across 2 authors.
	var gotAuthors []AuthorFrontier
	var cur []byte
	for {
		resp, err := auth.SyncDigest(peerCaller, &SyncDigestRequest{
			Version: 1, NetworkID: f.netID[:], Mode: DigestSummary, Cursor: cur, Limit: 1,
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(resp.StateDigest) != 32 || resp.OpCount != 7 {
			t.Fatalf("unexpected summary header: %+v", resp)
		}
		gotAuthors = append(gotAuthors, resp.Authors...)
		if len(resp.NextCursor) == 0 {
			break
		}
		cur = resp.NextCursor
	}
	if len(gotAuthors) != 2 {
		t.Fatalf("authors = %d, want 2", len(gotAuthors))
	}

	// Paginate ModeHashes with Limit=3.
	var gotHashes []oplog.Hash
	cur = nil
	for {
		resp, err := auth.SyncDigest(peerCaller, &SyncDigestRequest{
			Version: 1, NetworkID: f.netID[:], Mode: DigestHashes, Cursor: cur, Limit: 3,
		})
		if err != nil {
			t.Fatal(err)
		}
		for _, h := range resp.Hashes {
			gotHashes = append(gotHashes, oplog.Hash(h.OpHash))
		}
		if len(resp.NextCursor) == 0 {
			break
		}
		cur = resp.NextCursor
	}
	if len(gotHashes) != 7 {
		t.Fatalf("hashes = %d, want 7", len(gotHashes))
	}

	// Paginate ModeChain with Limit=2 across 4 AUMs.
	var gotChain []ChainDigestEntry
	cur = nil
	for {
		resp, err := auth.SyncDigest(peerCaller, &SyncDigestRequest{
			Version: 1, NetworkID: f.netID[:], Mode: DigestChain, Cursor: cur, Limit: 2,
		})
		if err != nil {
			t.Fatal(err)
		}
		gotChain = append(gotChain, resp.ChainEntries...)
		if len(resp.NextCursor) == 0 {
			break
		}
		cur = resp.NextCursor
	}
	if len(gotChain) != 4 {
		t.Fatalf("chain entries = %d, want 4", len(gotChain))
	}

	// SyncOps: request AUMs in reverse order + MissingID + Ranges with MaxOps=2 pagination.
	missingID := crypto.Sum([]byte("missing-op"))
	reqAUMs := [][]byte{
		bytes.Clone(f.head[:]),
		bytes.Clone(f.netID[:]),
	}
	slices.SortFunc(reqAUMs, bytes.Compare)

	ranges := []AuthorRange{
		{Key: bytes.Clone(f.adminKID[:]), Incarnation: 1, AfterSeq: 1},
		{Key: bytes.Clone(f.admin2KID[:]), Incarnation: 1, AfterSeq: 0},
	}
	slices.SortFunc(ranges, func(a, b AuthorRange) int {
		return compareKeyInc(a.Key, a.Incarnation, b.Key, b.Incarnation)
	})

	req := &SyncOpsRequest{
		Version:   1,
		NetworkID: f.netID[:],
		AUMIDs:    reqAUMs,
		OpIDs:     [][]byte{missingID[:]},
		Ranges:    ranges,
		MaxOps:    2,
	}
	var collectedAUMs, collectedOps, collectedMissing [][]byte
	for {
		resp, err := auth.SyncOps(peerCaller, req)
		if err != nil {
			t.Fatalf("SyncOps: %v", err)
		}
		collectedAUMs = append(collectedAUMs, resp.AUMs...)
		collectedOps = append(collectedOps, resp.Ops...)
		collectedMissing = append(collectedMissing, resp.MissingIDs...)
		if len(resp.NextCursor) == 0 {
			break
		}
		req = &SyncOpsRequest{
			Version:   1,
			NetworkID: f.netID[:],
			Cursor:    resp.NextCursor,
			MaxOps:    2,
		}
	}
	if len(collectedAUMs) != 2 {
		t.Fatalf("collected AUMs = %d, want 2", len(collectedAUMs))
	}
	// First returned AUM must be Genesis (parent before child).
	firstAUM, _ := chain.Decode(collectedAUMs[0])
	if firstAUM.Kind != chain.KindGenesis {
		t.Fatalf("first returned AUM kind = %d, want KindGenesis (%d)", firstAUM.Kind, chain.KindGenesis)
	}
	if len(collectedOps) != 6 { // 4 from admin (seq 2..5) + 2 from admin2 (seq 1..2)
		t.Fatalf("collected ops = %d, want 6", len(collectedOps))
	}
	if len(collectedMissing) != 1 || !bytes.Equal(collectedMissing[0], missingID[:]) {
		t.Fatalf("missing IDs = %x, want %x", collectedMissing, missingID)
	}
	_ = allHashes
}

type directTransport struct {
	peers map[env.NodeID]*Authority
	drop  map[oplog.Hash]bool // if non-nil, simulate withholding these ops
}

func (dt *directTransport) SyncDigest(peer env.NodeID, req *SyncDigestRequest, cb func(*SyncDigestResponse, error)) {
	auth := dt.peers[peer]
	resp, err := auth.SyncDigest(Caller{Role: CallerPeerAuthority, ID: "syncer"}, req)
	cb(resp, err)
}

func (dt *directTransport) SyncOps(peer env.NodeID, req *SyncOpsRequest, cb func(*SyncOpsResponse, error)) {
	auth := dt.peers[peer]
	resp, err := auth.SyncOps(Caller{Role: CallerPeerAuthority, ID: "syncer"}, req)
	if err == nil && resp != nil && len(dt.drop) > 0 {
		var kept [][]byte
		for _, raw := range resp.Ops {
			op, dErr := oplog.Decode(raw)
			if dErr == nil {
				h, _ := op.Hash()
				if dt.drop[h] {
					resp.MissingIDs = append(resp.MissingIDs, bytes.Clone(h[:]))
					continue
				}
			}
			kept = append(kept, raw)
		}
		resp.Ops = kept
		slices.SortFunc(resp.MissingIDs, bytes.Compare)
		resp.MissingIDs = slices.CompactFunc(resp.MissingIDs, bytes.Equal)
	}
	cb(resp, err)
}

func TestPeerSessionFastPathAndEquivocationFallback(t *testing.T) {
	f := newTestFixture(t)
	clk := &fakeClock{now: 30_000}

	stA := f.loadStore(t)
	stB := NewMemStore()
	// Give B only Genesis initially so chain reconciliation runs too.
	if _, _, err := stB.AddAUM(f.aumRaw[0]); err != nil {
		t.Fatal(err)
	}

	authA := NewAuthority(AuthorityConfig{NetworkID: f.netID, AuthorityID: [32]byte{1}, Store: stA, Clock: clk})
	dt := &directTransport{peers: map[env.NodeID]*Authority{"A": authA}}

	op1, h1 := f.makeOp(t, f.admin, 1, 1, nil, 25_000, "u1", "A")
	op2, h2 := f.makeOp(t, f.admin, 1, 2, h1[:], 25_001, "u2", "B")
	_, _, _ = stA.PutOp(op1)
	_, _, _ = stA.PutOp(op2)

	// Reconcile B <- A: pulls 3 missing AUMs + 2 ops via fast-path AuthorRange.
	var res Result
	ps := NewPeerSession(f.netID, "A", stB, dt)
	ps.Start(func(r Result) { res = r })
	if res.Err != nil || !res.Converged || res.AUMsAdded != 3 || res.OpsAdded != 2 {
		t.Fatalf("unexpected sync result: %+v", res)
	}

	// Second sync is a 1-RTT no-op.
	ps2 := NewPeerSession(f.netID, "A", stB, dt)
	ps2.Start(func(r Result) { res = r })
	if res.Err != nil || !res.Converged || res.AUMsAdded != 0 || res.OpsAdded != 0 {
		t.Fatalf("expected 1-RTT no-op, got %+v", res)
	}

	// Now create equivocation at seq=2 on A vs B: both have MaxSeq=2, ContiguousSeq=2,
	// so fast-path ranges do not fire and exact bucket/hash fallback must reconcile them!
	op2Equiv, _ := f.makeOp(t, f.admin, 1, 2, h1[:], 25_002, "u2", "B-equiv")
	_, _, _ = stA.PutOp(op2Equiv)
	ps3 := NewPeerSession(f.netID, "A", stB, dt)
	ps3.directHashes = 0 // exercise ModeBuckets -> ModeHashes(prefix) fallback path
	ps3.Start(func(r Result) { res = r })
	if res.Err != nil || !res.Converged || res.OpsAdded != 1 {
		t.Fatalf("equivocation fallback failed: %+v", res)
	}
	dA, _ := stA.OpsDigest()
	dB, _ := stB.OpsDigest()
	if dA != dB {
		t.Fatalf("digests differ after equivocation sync: %x vs %x", dA, dB)
	}
	_ = h2
}

func TestWithholdingDetection(t *testing.T) {
	f := newTestFixture(t)
	clk := &fakeClock{now: 40_000}
	stA := f.loadStore(t)
	stB := f.loadStore(t)

	op1, h1 := f.makeOp(t, f.admin, 1, 1, nil, 35_000, "u1", "One")
	op2, h2 := f.makeOp(t, f.admin, 1, 2, h1[:], 35_001, "u2", "Two")
	_, _, _ = stA.PutOp(op1)
	_, _, _ = stA.PutOp(op2)

	// Case 1: Peer advertises h2 in SyncDigest but drops it in SyncOps.
	authA := NewAuthority(AuthorityConfig{NetworkID: f.netID, AuthorityID: [32]byte{1}, Store: stA, Clock: clk})
	dt := &directTransport{
		peers: map[env.NodeID]*Authority{"A": authA},
		drop:  map[oplog.Hash]bool{h2: true},
	}
	var res Result
	NewPeerSession(f.netID, "A", stB, dt).Start(func(r Result) { res = r })
	if res.Converged || len(res.WithheldIDs) != 1 || !bytes.Equal(res.WithheldIDs[0], h2[:]) {
		t.Fatalf("expected withheld %x, got %+v", h2, res)
	}

	// Case 2: Cross-authority digest audit flags lagging/withholding authority C.
	digA, _ := stA.OpsDigest()
	digB, _ := stB.OpsDigest()
	headA, _ := stA.ChainHead()
	headB, _ := stB.ChainHead()

	audit := AuditDigests([]AuthorityDigest{
		{AuthorityID: "a1", ChainHead: headA, OpsDigest: digA, OpCount: 2},
		{AuthorityID: "a2", ChainHead: headA, OpsDigest: digA, OpCount: 2},
		{AuthorityID: "a3", ChainHead: headB, OpsDigest: digB, OpCount: 1},
	})
	if audit.Converged || len(audit.Outliers) != 1 || audit.Outliers[0].AuthorityID != "a3" || audit.Outliers[0].Reason != "lagging_ops" {
		t.Fatalf("unexpected audit result: %+v", audit)
	}
}

type testMemStorage struct {
	data map[string][]byte
}

func newTestMemStorage() *testMemStorage { return &testMemStorage{data: map[string][]byte{}} }
func (s *testMemStorage) Get(k string) ([]byte, bool) {
	v, ok := s.data[k]
	if !ok {
		return nil, false
	}
	return bytes.Clone(v), true
}
func (s *testMemStorage) Put(k string, v []byte) { s.data[k] = bytes.Clone(v) }
func (s *testMemStorage) Delete(k string)        { delete(s.data, k) }
func (s *testMemStorage) Keys(prefix string) []string {
	var out []string
	for k := range s.data {
		if strings.HasPrefix(k, prefix) {
			out = append(out, k)
		}
	}
	slices.Sort(out)
	return out
}
func (s *testMemStorage) Apply(b *env.Batch) error {
	for _, op := range b.Ops {
		if op.Delete {
			delete(s.data, op.Key)
		} else {
			s.data[op.Key] = bytes.Clone(op.Val)
		}
	}
	return nil
}
func (s *testMemStorage) Sync() error { return nil }

func TestMaxCopiesCappingAndPersistence(t *testing.T) {
	f := newTestFixture(t)
	mem := newTestMemStorage()
	st, err := OpenStorageStore(mem)
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range f.aumRaw {
		if _, _, err := st.AddAUM(raw); err != nil {
			t.Fatal(err)
		}
	}
	clk := &fakeClock{now: 10_000}
	auth := NewAuthority(AuthorityConfig{NetworkID: f.netID, AuthorityID: [32]byte{1}, Store: st, Clock: clk})
	caller := Caller{Role: CallerAdmin, ID: "admin"}

	baseRaw, opHash := f.makeOp(t, f.admin, 1, 1, nil, 10_000, "u1", "Alice")
	var allSigs [][]byte
	for i := range 6 {
		cp := makeOpCopy(t, baseRaw, f.admin, fmt.Sprintf("copy-%d", i))
		dec, _ := oplog.Decode(cp)
		allSigs = append(allSigs, dec.Signatures[0].Sig)
		resp, err := auth.SubmitOp(caller, &SubmitOpRequest{Version: 1, NetworkID: f.netID[:], Op: cp})
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 && resp.Status != SubmitAccepted {
			t.Fatalf("first copy status = %d, want 1", resp.Status)
		}
		if i > 0 && resp.Status != SubmitDuplicate {
			t.Fatalf("copy %d status = %d, want 2", i, resp.Status)
		}
	}

	gotCopies, ok := st.GetOps(opHash)
	if !ok || len(gotCopies) != MaxCopiesPerOp {
		t.Fatalf("stored copies = %d, want %d", len(gotCopies), MaxCopiesPerOp)
	}
	slices.SortFunc(allSigs, bytes.Compare)
	wantCH, err := CopiesHash(allSigs[:MaxCopiesPerOp])
	if err != nil {
		t.Fatal(err)
	}
	gotCH, ok := st.CopiesHash(opHash)
	if !ok || gotCH != wantCH {
		t.Fatalf("copies_hash = %x, want %x", gotCH, wantCH)
	}

	// Reopen from env.Storage and verify exact convergence of kept copies and ops_digest.
	digBefore, _ := st.OpsDigest()
	reopened, err := OpenStorageStore(mem)
	if err != nil {
		t.Fatal(err)
	}
	digAfter, _ := reopened.OpsDigest()
	if digBefore != digAfter {
		t.Fatalf("ops_digest changed across reopen: %x vs %x", digBefore, digAfter)
	}
	reopenedCopies, _ := reopened.GetOps(opHash)
	if len(reopenedCopies) != MaxCopiesPerOp {
		t.Fatalf("reopened copies = %d, want %d", len(reopenedCopies), MaxCopiesPerOp)
	}
}

func TestHealthAnonymousAndAuthenticated(t *testing.T) {
	f := newTestFixture(t)
	st := f.loadStore(t)
	auth := NewAuthority(AuthorityConfig{
		NetworkID:   f.netID,
		AuthorityID: [32]byte{7},
		Store:       st,
		Clock:       &fakeClock{now: 123_456},
	})

	for _, anon := range []Caller{{Role: CallerAnonymous}, {Role: CallerDevice, ID: "dev-1"}} {
		status, body := auth.HandleHealthRaw(anon)
		if status != HTTPStatusOK {
			t.Fatalf("anon health status = %d", status)
		}
		dec, err := DecodeHealthResponse(body)
		if err != nil {
			t.Fatalf("DecodeHealthResponse anon: %v", err)
		}
		if !dec.OK || len(dec.NetworkID) != 0 || dec.TimeHLC != 0 || dec.ProtoMin != 0 {
			t.Fatalf("anon health leaked state: %+v", dec)
		}
	}

	for _, mTLS := range []Caller{
		{Role: CallerAdmin, ID: "adm"},
		{Role: CallerPeerAuthority, ID: "peer"},
		{Role: CallerNode, ID: "node"},
	} {
		status, body := auth.HandleHealthRaw(mTLS)
		if status != HTTPStatusOK {
			t.Fatalf("mTLS health status = %d", status)
		}
		dec, err := DecodeHealthResponse(body)
		if err != nil {
			t.Fatalf("DecodeHealthResponse mTLS: %v", err)
		}
		if !dec.OK || !bytes.Equal(dec.NetworkID, f.netID[:]) || dec.ProtoMin != 1 || dec.ProtoMax != 1 {
			t.Fatalf("mTLS health missing metadata: %+v", dec)
		}
	}
}

func TestSyncOpsPagingInvariants(t *testing.T) {
	f := newTestFixture(t)
	st := f.loadStore(t)
	auth := NewAuthority(AuthorityConfig{
		NetworkID:   f.netID,
		AuthorityID: [32]byte{1},
		Store:       st,
		Clock:       &fakeClock{now: 50_000},
	})
	peer := Caller{Role: CallerPeerAuthority, ID: "p1"}

	// Store op1 with 3 copies and op2 with 2 copies.
	op1Base, h1 := f.makeOp(t, f.admin, 1, 1, nil, 50_000, "u1", "One")
	op2Base, h2 := f.makeOp(t, f.admin, 1, 2, h1[:], 50_001, "u2", "Two")
	for i := range 3 {
		_, _, _ = st.PutOp(makeOpCopy(t, op1Base, f.admin, fmt.Sprintf("p1-%d", i)))
	}
	for i := range 2 {
		_, _, _ = st.PutOp(makeOpCopy(t, op2Base, f.admin, fmt.Sprintf("p2-%d", i)))
	}

	// 1. Ranges paging with MaxOps=1 and MaxBytes=1:
	// First record (all 3 copies of op1) MUST be returned on page 1 without splitting,
	// and all 2 copies of op2 on page 2.
	resp1, err := auth.SyncOps(peer, &SyncOpsRequest{
		Version:   1,
		NetworkID: f.netID[:],
		Ranges:    []AuthorRange{{Key: bytes.Clone(f.adminKID[:]), Incarnation: 1, AfterSeq: 0}},
		MaxOps:    1,
		MaxBytes:  1,
	})
	if err != nil {
		t.Fatalf("SyncOps range page 1: %v", err)
	}
	if len(resp1.Ops) != 3 || len(resp1.NextCursor) == 0 {
		t.Fatalf("range page 1 ops=%d cursorLen=%d, want 3 ops + cursor", len(resp1.Ops), len(resp1.NextCursor))
	}
	resp2, err := auth.SyncOps(peer, &SyncOpsRequest{
		Version:   1,
		NetworkID: f.netID[:],
		Cursor:    resp1.NextCursor,
		MaxOps:    1,
		MaxBytes:  1,
	})
	if err != nil {
		t.Fatalf("SyncOps range page 2: %v", err)
	}
	if len(resp2.Ops) != 2 || len(resp2.NextCursor) != 0 {
		t.Fatalf("range page 2 ops=%d cursorLen=%d, want 2 ops + empty cursor", len(resp2.Ops), len(resp2.NextCursor))
	}

	// Now also test OpIDs forward progress with MaxBytes=1 on multi-copy op1.
	opIDsPage1, err := auth.SyncOps(peer, &SyncOpsRequest{
		Version:   1,
		NetworkID: f.netID[:],
		OpIDs:     [][]byte{bytes.Clone(h1[:])},
		MaxOps:    1,
		MaxBytes:  1,
	})
	if err != nil {
		t.Fatalf("SyncOps OpIDs MaxBytes=1: %v", err)
	}
	if len(opIDsPage1.Ops) != 3 {
		t.Fatalf("OpIDs MaxBytes=1 page 1 ops=%d, want 3 (all copies of op1)", len(opIDsPage1.Ops))
	}

	// 2. MissingIDs computed per page across OpIDs.
	missLow := oplog.Hash{}
	missLow[0] = 0x00
	missHigh := oplog.Hash{}
	missHigh[0] = 0xff
	// Force deterministic IDs distinct from h1/h2 and strictly sorted.
	reqIDs := [][]byte{bytes.Clone(missLow[:]), bytes.Clone(h1[:]), bytes.Clone(h2[:]), bytes.Clone(missHigh[:])}
	slices.SortFunc(reqIDs, bytes.Compare)

	// Find positions of missLow and missHigh relative to h1/h2; use MaxOps=1 so page 1 stops after the first present op.
	page1, err := auth.SyncOps(peer, &SyncOpsRequest{
		Version:   1,
		NetworkID: f.netID[:],
		OpIDs:     reqIDs,
		MaxOps:    1,
	})
	if err != nil {
		t.Fatalf("SyncOps OpIDs page 1: %v", err)
	}
	if len(page1.NextCursor) == 0 {
		t.Fatal("expected NextCursor after OpIDs page 1")
	}
	// missHigh (0xff...) is after h1/h2 unless both h1,h2 start with 0xff, so it must NOT be examined on page 1.
	for _, m := range page1.MissingIDs {
		if bytes.Equal(m, missHigh[:]) {
			t.Fatalf("missHigh reported on page 1 before being examined")
		}
	}
	if !slices.ContainsFunc(page1.MissingIDs, func(b []byte) bool { return bytes.Equal(b, missLow[:]) }) {
		t.Fatalf("missLow was examined on page 1 before first present op, missing_ids=%x", page1.MissingIDs)
	}
	page2, err := auth.SyncOps(peer, &SyncOpsRequest{
		Version:   1,
		NetworkID: f.netID[:],
		Cursor:    page1.NextCursor,
		MaxOps:    10,
	})
	if err != nil {
		t.Fatalf("SyncOps OpIDs page 2: %v", err)
	}
	if !slices.ContainsFunc(page2.MissingIDs, func(b []byte) bool { return bytes.Equal(b, missHigh[:]) }) {
		t.Fatalf("missHigh should be reported on page 2, missing_ids=%x", page2.MissingIDs)
	}
}

func TestPeerSessionCopyReconciliation(t *testing.T) {
	f := newTestFixture(t)
	clk := &fakeClock{now: 30_000}
	stA := f.loadStore(t)
	stB := f.loadStore(t)

	op1Base, h1 := f.makeOp(t, f.admin, 1, 1, nil, 25_000, "u1", "Shared")
	for i := range 6 {
		cp := makeOpCopy(t, op1Base, f.admin, fmt.Sprintf("recon-%d", i))
		if i < 3 {
			_, _, _ = stA.PutOp(cp)
		} else {
			_, _, _ = stB.PutOp(cp)
		}
	}

	dA0, _ := stA.OpsDigest()
	dB0, _ := stB.OpsDigest()
	if dA0 == dB0 {
		t.Fatal("expected distinct OpsDigest before copy reconciliation")
	}

	authA := NewAuthority(AuthorityConfig{NetworkID: f.netID, AuthorityID: [32]byte{1}, Store: stA, Clock: clk})
	authB := NewAuthority(AuthorityConfig{NetworkID: f.netID, AuthorityID: [32]byte{2}, Store: stB, Clock: clk})
	dt := &directTransport{peers: map[env.NodeID]*Authority{"A": authA, "B": authB}}

	var res Result
	psB := NewPeerSession(f.netID, "A", stB, dt)
	psB.directHashes = 0 // exercise ModeBuckets -> ModeHashes(OpDigestEntry)
	psB.Start(func(r Result) { res = r })
	if res.Err != nil {
		t.Fatalf("B <- A sync failed: %v", res.Err)
	}

	psA := NewPeerSession(f.netID, "B", stA, dt)
	psA.directHashes = 0
	psA.Start(func(r Result) { res = r })
	if res.Err != nil || !res.Converged {
		t.Fatalf("A <- B sync failed: %+v", res)
	}

	dA1, _ := stA.OpsDigest()
	dB1, _ := stB.OpsDigest()
	if dA1 != dB1 {
		t.Fatalf("OpsDigest mismatch after bidirectional copy sync: %x vs %x", dA1, dB1)
	}
	cA, _ := stA.GetOps(h1)
	cB, _ := stB.GetOps(h1)
	if len(cA) != MaxCopiesPerOp || !slices.EqualFunc(cA, cB, bytes.Equal) {
		t.Fatalf("kept copies mismatch: lenA=%d lenB=%d", len(cA), len(cB))
	}
}

type countingTransport struct {
	inner     Transport
	opsCalls  int
	requested map[oplog.Hash]int
}

func (ct *countingTransport) SyncDigest(peer env.NodeID, req *SyncDigestRequest, cb func(*SyncDigestResponse, error)) {
	ct.inner.SyncDigest(peer, req, cb)
}

func (ct *countingTransport) SyncOps(peer env.NodeID, req *SyncOpsRequest, cb func(*SyncOpsResponse, error)) {
	ct.opsCalls++
	if ct.requested == nil {
		ct.requested = map[oplog.Hash]int{}
	}
	for _, id := range req.OpIDs {
		if len(id) == crypto.HashSize {
			ct.requested[oplog.Hash(id)]++
		}
	}
	ct.inner.SyncOps(peer, req, cb)
}

func TestNegativeCacheSkipsJunkAndInvalidatesOnChainChange(t *testing.T) {
	f := newTestFixture(t)
	clk := &fakeClock{now: 40_000}

	// Build an extra key that only peer A knows initially.
	lateKey := makeKey(t, 44)
	lateAUM := &chain.AUM{
		Version: 1,
		Kind:    chain.KindAddKey,
		Prev:    f.head[:],
		Key:     makeKeyDef(lateKey, chain.RoleAdmin, 10, "users:write"),
		Created: 2000,
	}
	_ = lateAUM.Sign(f.root)
	lateAUMRaw, _ := lateAUM.Encode()
	lateHead, _ := lateAUM.Hash()

	stPeer := f.loadStore(t)
	_, _, _ = stPeer.AddAUM(lateAUMRaw)
	stLocal := f.loadStore(t)

	// 1. Valid op by lateKey (unknown_author on stLocal until lateAUM arrives).
	pubLate := lateKey.Public()
	kidLate := chain.KeyIDOf(chain.KeyTypeEd25519, pubLate[:])
	vRaw, _ := cbor.Marshal("LateUser")
	opLate := &oplog.Op{
		Version:   1,
		Network:   f.netID[:],
		Author:    oplog.SignerID{Key: kidLate[:], Incarnation: 1},
		Seq:       1,
		TrustHead: lateHead[:],
		Time:      hlc.New(40_000, 0).Uint64(),
		Body: oplog.OpBody{
			Entity: oplog.EntityRef{Type: oplog.EntityUser, ID: []byte("u-late")},
			Action: oplog.ActionPut,
			Fields: map[uint64]cbor.RawMessage{oplog.UserDisplayName: vRaw},
		},
	}
	_ = opLate.Sign(lateKey)
	opLateRaw, _ := opLate.Encode()
	opLateHash, _ := opLate.Hash()
	_, _, _ = stPeer.PutOp(opLateRaw)

	// 2. Permanent junk op (wrong_network) stuffed directly into stPeer (seq=2 so fast-path Ranges doesn't mask ModeHashes/OpIDs).
	otherNet := crypto.Sum([]byte("foreign-net"))
	dummyPrev := crypto.Sum([]byte("dummy-prev"))
	opWrongNet := &oplog.Op{
		Version:      1,
		Network:      otherNet[:],
		Author:       oplog.SignerID{Key: f.adminKID[:], Incarnation: 1},
		Seq:          2,
		PrevByAuthor: dummyPrev[:],
		TrustHead:    f.head[:],
		Time:         hlc.New(40_000, 0).Uint64(),
		Body: oplog.OpBody{
			Entity: oplog.EntityRef{Type: oplog.EntityUser, ID: []byte("u-badnet")},
			Action: oplog.ActionPut,
			Fields: map[uint64]cbor.RawMessage{oplog.UserDisplayName: vRaw},
		},
	}
	_ = opWrongNet.Sign(f.admin)
	opWrongNetRaw, _ := opWrongNet.Encode()
	opWrongNetHash, _ := opWrongNet.Hash()
	_, _, _ = stPeer.PutOp(opWrongNetRaw)

	// 3. Bad signature op stuffed directly into stPeer.
	opBadSigRaw, opBadSigHash := f.makeOp(t, f.admin, 1, 3, dummyPrev[:], 40_000, "u-badsig", "BadSig")
	opBadSigDec, _ := oplog.Decode(opBadSigRaw)
	opBadSigDec.Signatures[0].Sig[0] ^= 0x55
	opBadSigCorrupt, _ := opBadSigDec.Encode()
	_, _, _ = stPeer.PutOp(opBadSigCorrupt)

	// Use a transport that serves stPeer's ops WITHOUT pulling lateAUM first, so
	// we specifically test op-level negative caching and chain-change invalidation.
	authPeer := NewAuthority(AuthorityConfig{NetworkID: f.netID, AuthorityID: [32]byte{1}, Store: stPeer, Clock: clk})
	ct := &countingTransport{inner: &directTransport{peers: map[env.NodeID]*Authority{"P": authPeer}}}
	nc := NewNegativeCache(DefaultNegativeCacheCap)

	// Round 1: Run op sync directly (skipping chain sync by matching hashes via startOpSync).
	// Simpler: test PeerSession with identical chain head? No, let's test PeerSession where stPeer only has wrongNet+badSig first, or test nc directly via PeerSession!
	// Even better: temporarily give stLocal the same chain head for badSig + wrongNet, then add lateAUM.
	stPeerClean := f.loadStore(t)
	_, _, _ = stPeerClean.PutOp(opWrongNetRaw)
	_, _, _ = stPeerClean.PutOp(opBadSigCorrupt)
	authClean := NewAuthority(AuthorityConfig{NetworkID: f.netID, AuthorityID: [32]byte{1}, Store: stPeerClean, Clock: clk})
	ct.inner = &directTransport{peers: map[env.NodeID]*Authority{"P": authClean}}

	var res Result
	ps1 := NewPeerSession(f.netID, "P", stLocal, ct).WithNegativeCache(nc)
	ps1.Start(func(r Result) { res = r })
	if res.Err != nil || res.Converged {
		t.Fatalf("round 1 unexpected result: %+v", res)
	}
	if ct.requested[opWrongNetHash] != 1 || ct.requested[opBadSigHash] != 1 {
		t.Fatalf("round 1 expected 1 fetch each, got %+v", ct.requested)
	}

	// Round 2: chain unchanged -> neither junk op is requested again!
	ps2 := NewPeerSession(f.netID, "P", stLocal, ct).WithNegativeCache(nc)
	ps2.Start(func(r Result) { res = r })
	if res.Err != nil || res.Converged {
		t.Fatalf("round 2 unexpected result: %+v", res)
	}
	if ct.requested[opWrongNetHash] != 1 || ct.requested[opBadSigHash] != 1 {
		t.Fatalf("round 2 re-requested cached junk ops: %+v", ct.requested)
	}

	// Now add lateAUM to local chain and switch peer to authPeer (which also has opLate).
	// ChainTreeDigest changes -> NegChain (bad_signature) is dropped, NegPermanent (wrong_network) stays!
	if _, _, err := stLocal.AddAUM(lateAUMRaw); err != nil {
		t.Fatal(err)
	}
	ct.inner = &directTransport{peers: map[env.NodeID]*Authority{"P": authPeer}}
	ps3 := NewPeerSession(f.netID, "P", stLocal, ct).WithNegativeCache(nc)
	ps3.Start(func(r Result) { res = r })
	if res.Err != nil {
		t.Fatalf("round 3 error: %v", res.Err)
	}
	if !stLocal.HasOp(opLateHash) {
		t.Fatalf("expected opLate to be fetched and stored after chain change")
	}
	if ct.requested[opWrongNetHash] != 1 {
		t.Fatalf("wrong_network (NegPermanent) should stay cached across chain changes, count=%d", ct.requested[opWrongNetHash])
	}
	if ct.requested[opBadSigHash] != 2 {
		t.Fatalf("bad_signature (NegChain) should have been dropped on chain change and re-checked once, count=%d", ct.requested[opBadSigHash])
	}

	// LRU eviction test with capacity=2.
	smallNC := NewNegativeCache(2)
	td := crypto.Sum([]byte("tree"))
	k1, k2, k3 := oplog.Hash{1}, oplog.Hash{2}, oplog.Hash{3}
	ch := crypto.Sum([]byte("c"))
	smallNC.Add(k1, ch, NegPermanent, td)
	smallNC.Add(k2, ch, NegPermanent, td)
	_ = smallNC.Contains(k1, ch, td) // touch k1 so k2 is LRU
	smallNC.Add(k3, ch, NegPermanent, td)
	if smallNC.Len() != 2 || smallNC.Contains(k2, ch, td) || !smallNC.Contains(k1, ch, td) || !smallNC.Contains(k3, ch, td) {
		t.Fatalf("LRU eviction failed")
	}
}

func TestStoreChainPathAndOplogState(t *testing.T) {
	empty := NewMemStore()
	if _, err := empty.ChainPath(chain.Hash{1}); err == nil {
		t.Fatal("expected error for unknown head")
	}
	if _, err := empty.OplogState(hlc.New(10_000, 0)); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("empty OplogState err = %v, want ErrUnavailable", err)
	}

	f := newTestFixture(t)
	st := f.loadStore(t)
	path, err := st.ChainPath(f.head)
	if err != nil {
		t.Fatalf("ChainPath: %v", err)
	}
	if len(path) != len(f.aumRaw) {
		t.Fatalf("ChainPath len = %d, want %d", len(path), len(f.aumRaw))
	}
	for i := range f.aumRaw {
		if !bytes.Equal(path[i], f.aumRaw[i]) {
			t.Fatalf("ChainPath[%d] differs from input AUM", i)
		}
	}

	rawOp, opHash := f.makeOp(t, f.admin, 1, 1, nil, 10_000, "u1", "Alice")
	if _, _, err := st.PutOp(rawOp); err != nil {
		t.Fatal(err)
	}
	ost, err := st.OplogState(hlc.New(10_000, 0))
	if err != nil {
		t.Fatalf("OplogState: %v", err)
	}
	ek := oplog.EntityKey{Type: oplog.EntityUser, ID: "u1"}
	if _, ok := ost.Entities[ek]; !ok {
		t.Fatalf("user u1 missing from materialized OplogState")
	}
	w, ok := ost.Winners[ek][oplog.UserDisplayName]
	if !ok || w.OpHash != opHash {
		t.Fatalf("unexpected field winner: %+v (ok=%v)", w, ok)
	}
}

func TestHandleRawResultSurfacesRetryAfter(t *testing.T) {
	f := newTestFixture(t)
	st := f.loadStore(t)
	clk := &fakeClock{now: 10_000}
	rl := NewRateLimiter(clk, RateLimits{
		Health:        RateLimitRule{RatePerMin: 2, Burst: 1},
		SubmitOpAdmin: RateLimitRule{RatePerMin: 2, Burst: 1},
	})
	auth := NewAuthority(AuthorityConfig{
		NetworkID:   f.netID,
		AuthorityID: [32]byte{1},
		Store:       st,
		Clock:       clk,
		RateLimiter: rl,
	})
	anon := Caller{Role: CallerAnonymous, ID: "ip:192.0.2.1"}
	if r := auth.HandleHealthRawResult(anon); r.Status != HTTPStatusOK || r.RetryAfter != 0 {
		t.Fatalf("first health = %+v", r)
	}
	r := auth.HandleHealthRawResult(anon)
	if r.Status != HTTPStatusTooManyRequests || r.RetryAfter != 30 {
		t.Fatalf("rate-limited health = %+v, want status 429 retryAfter 30", r)
	}
	er, err := DecodeErrorResponse(r.Body)
	if err != nil || er.Code != CodeRateLimited {
		t.Fatalf("error response = (%+v, %v)", er, err)
	}
	// Backward-compatible HandleHealthRaw still works.
	if stCode, _ := auth.HandleHealthRaw(anon); stCode != HTTPStatusTooManyRequests {
		t.Fatalf("HandleHealthRaw status = %d, want 429", stCode)
	}

	admin := Caller{Role: CallerAdmin, ID: "adm-1"}
	rawOp, _ := f.makeOp(t, f.admin, 1, 1, nil, 10_000, "u1", "Alice")
	reqBytes, _ := (&SubmitOpRequest{Version: 1, NetworkID: f.netID[:], Op: rawOp}).Encode()
	if sr := auth.HandleSubmitOpRawResult(admin, reqBytes); sr.Status != HTTPStatusOK {
		t.Fatalf("first SubmitOp = %+v", sr)
	}
	sr2 := auth.HandleSubmitOpRawResult(admin, reqBytes)
	if sr2.Status != HTTPStatusTooManyRequests || sr2.RetryAfter != 30 {
		t.Fatalf("rate-limited SubmitOp = %+v, want status 429 retryAfter 30", sr2)
	}
}
