package sync

import (
	"bytes"
	"errors"
	"fmt"
	"runtime"
	"slices"
	gosync "sync"
	"testing"

	"meshvpn.local/core/cbor"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
)

func uncachedEval(t testing.TB, st *MemStore, now hlc.Timestamp) (*oplog.State, crypto.Hash) {
	t.Helper()
	st.mu.RLock()
	defer st.mu.RUnlock()
	ost := oplog.NewEvaluator(st.chain, st.opSet, now).State()
	dig, err := ost.Digest()
	if err != nil {
		t.Fatalf("uncached Digest: %v", err)
	}
	return ost, dig
}

func assertStateEqual(t testing.TB, got, want *oplog.State) {
	t.Helper()
	gotEnc, err := got.Encode()
	if err != nil {
		t.Fatalf("got.Encode: %v", err)
	}
	wantEnc, err := want.Encode()
	if err != nil {
		t.Fatalf("want.Encode: %v", err)
	}
	if !bytes.Equal(gotEnc, wantEnc) {
		t.Fatalf("encoded OplogState mismatch")
	}
	if len(got.Winners) != len(want.Winners) {
		t.Fatalf("Winners len = %d, want %d", len(got.Winners), len(want.Winners))
	}
	for ek, wMap := range want.Winners {
		gMap, ok := got.Winners[ek]
		if !ok || len(gMap) != len(wMap) {
			t.Fatalf("Winners[%+v] len = %d (ok=%v), want %d", ek, len(gMap), ok, len(wMap))
		}
		for f, ww := range wMap {
			gw, ok := gMap[f]
			if !ok {
				t.Fatalf("Winners[%+v][%d] missing", ek, f)
			}
			if gw.Time != ww.Time || gw.OpHash != ww.OpHash || gw.MaxDepTime != ww.MaxDepTime ||
				!bytes.Equal(gw.Author, ww.Author) || len(gw.Deps) != len(ww.Deps) {
				t.Fatalf("Winners[%+v][%d] = %+v, want %+v", ek, f, gw, ww)
			}
			for i := range ww.Deps {
				if gw.Deps[i] != ww.Deps[i] {
					t.Fatalf("Winners[%+v][%d].Deps[%d] mismatch", ek, f, i)
				}
			}
		}
	}
}

func TestIngestOpSizeLimit(t *testing.T) {
	f := newTestFixture(t)
	st := f.loadStore(t)
	// Keep the CBOR text length header the same width when sizing the signed op.
	makeOp := func(n int) ([]byte, oplog.Hash) {
		return f.makeOp(t, f.admin, 1, 1, nil, 1000, "u", string(bytes.Repeat([]byte{'a'}, n)))
	}
	probe, _ := makeOp(1024)
	padding := MaxSingleOpBytes - (len(probe) - 1024)
	atLimit, h := makeOp(padding)
	over, overHash := makeOp(padding + 1)
	if len(atLimit) != MaxSingleOpBytes || len(over) != MaxSingleOpBytes+1 {
		t.Fatalf("unexpected signed sizes %d and %d", len(atLimit), len(over))
	}
	if res, err := st.IngestOp(f.netID, atLimit); err != nil || !res.Added || !st.HasOp(h) {
		t.Fatalf("at limit: %+v, %v", res, err)
	}
	res, err := st.IngestOp(f.netID, over)
	if err != nil || res.RejectReason != CodePayloadTooLarge || !errors.Is(res.DecodeErr, ErrPayloadTooLarge) ||
		res.Added || st.HasOp(overHash) {
		t.Fatalf("over limit: %+v, %v", res, err)
	}
}

func TestMemStoreOplogStateCacheHitAndDigestReuse(t *testing.T) {
	empty := NewMemStore()
	if _, err := empty.OplogState(hlc.New(10_000, 0)); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("empty OplogState err = %v, want ErrUnavailable", err)
	}
	if dig, err := empty.StateDigest(hlc.New(10_000, 0)); err != nil || dig != (crypto.Hash{}) {
		t.Fatalf("empty StateDigest = (%x, %v), want zero hash and nil err", dig, err)
	}
	if empty.stateEvalCount != 0 {
		t.Fatalf("empty stateEvalCount = %d, want 0", empty.stateEvalCount)
	}

	f := newTestFixture(t)
	st := f.loadStore(t)
	raw1, _ := f.makeOp(t, f.admin, 1, 1, nil, 10_000, "u1", "Alice")
	if _, _, err := st.PutOp(raw1); err != nil {
		t.Fatal(err)
	}

	now := hlc.New(10_000, 0)
	ost1, err := st.OplogState(now)
	if err != nil {
		t.Fatalf("OplogState 1: %v", err)
	}
	if st.stateEvalCount != 1 {
		t.Fatalf("after first OplogState: stateEvalCount = %d, want 1", st.stateEvalCount)
	}

	// Repeated OplogState at same and later valid timestamps hits cache.
	ost2, err := st.OplogState(now)
	if err != nil {
		t.Fatalf("OplogState 2: %v", err)
	}
	ost3, err := st.OplogState(hlc.New(50_000, 7))
	if err != nil {
		t.Fatalf("OplogState 3: %v", err)
	}
	if st.stateEvalCount != 1 {
		t.Fatalf("after cached OplogState calls: stateEvalCount = %d, want 1", st.stateEvalCount)
	}
	wantSt, wantDig := uncachedEval(t, st, now)
	assertStateEqual(t, ost1, wantSt)
	assertStateEqual(t, ost2, wantSt)
	assertStateEqual(t, ost3, wantSt)

	// StateDigest reuses cached OplogState without re-running Evaluator, and caches digest.
	dig1, err := st.StateDigest(now)
	if err != nil {
		t.Fatalf("StateDigest 1: %v", err)
	}
	dig2, err := st.StateDigest(hlc.New(60_000, 0))
	if err != nil {
		t.Fatalf("StateDigest 2: %v", err)
	}
	if st.stateEvalCount != 1 {
		t.Fatalf("after StateDigest calls: stateEvalCount = %d, want 1", st.stateEvalCount)
	}
	if dig1 != wantDig || dig2 != wantDig {
		t.Fatalf("StateDigest = %x / %x, want %x", dig1, dig2, wantDig)
	}

	// Reverse order: StateDigest first, then OplogState reuses cached state.
	st2 := f.loadStore(t)
	if _, _, err := st2.PutOp(raw1); err != nil {
		t.Fatal(err)
	}
	digA, err := st2.StateDigest(now)
	if err != nil {
		t.Fatalf("st2 StateDigest: %v", err)
	}
	ostA, err := st2.OplogState(now)
	if err != nil {
		t.Fatalf("st2 OplogState: %v", err)
	}
	if st2.stateEvalCount != 1 {
		t.Fatalf("st2 stateEvalCount = %d, want 1", st2.stateEvalCount)
	}
	if digA != wantDig {
		t.Fatalf("st2 StateDigest = %x, want %x", digA, wantDig)
	}
	assertStateEqual(t, ostA, wantSt)
}

func TestMemStoreOplogStateCacheNoMutableLeak(t *testing.T) {
	f := newTestFixture(t)
	st := f.loadStore(t)

	raw1, h1 := f.makeOp(t, f.admin, 1, 1, nil, 10_000, "u1", "Alice")
	raw2, h2 := f.makeOp(t, f.admin, 1, 2, h1[:], 10_100, "u2", "Bob", h1[:])
	// Also revoke a device entity so Revoked map is populated.
	pub := f.admin.Public()
	kid := chain.KeyIDOf(chain.KeyTypeEd25519, pub[:])
	revOp := &oplog.Op{
		Version:      1,
		Network:      f.netID[:],
		Author:       oplog.SignerID{Key: kid[:], Incarnation: 1},
		Seq:          3,
		PrevByAuthor: h2[:],
		TrustHead:    f.head[:],
		Time:         hlc.New(10_200, 0).Uint64(),
		Body: oplog.OpBody{
			Entity: oplog.EntityRef{Type: oplog.EntityDevice, ID: []byte("dev1")},
			Action: oplog.ActionRevoke,
		},
	}
	if err := revOp.Sign(f.admin); err != nil {
		t.Fatal(err)
	}
	revRaw, err := revOp.Encode()
	if err != nil {
		t.Fatal(err)
	}

	for _, raw := range [][]byte{raw1, raw2, revRaw} {
		if _, _, err := st.PutOp(raw); err != nil {
			t.Fatal(err)
		}
	}

	now := hlc.New(11_000, 0)
	wantSt, wantDig := uncachedEval(t, st, now)

	got1, err := st.OplogState(now)
	if err != nil {
		t.Fatal(err)
	}

	// Mutate every mutable field on the returned *oplog.State.
	ek1 := oplog.EntityKey{Type: oplog.EntityUser, ID: "u1"}
	ek2 := oplog.EntityKey{Type: oplog.EntityUser, ID: "u2"}
	ekDev := oplog.EntityKey{Type: oplog.EntityDevice, ID: "dev1"}
	got1.Network[0] ^= 0xff
	got1.Entities[ek1][oplog.UserDisplayName][0] ^= 0xff
	got1.Entities[ek1][999] = cbor.RawMessage{0x01}
	delete(got1.Entities, ek2)
	delete(got1.Revoked, ekDev)
	got1.Revoked[ek1] = true
	w2 := got1.Winners[ek2][oplog.UserDisplayName]
	w2.Author[0] ^= 0xff
	w2.Deps[0][0] ^= 0xff
	w2.Fields[oplog.UserDisplayName][0] ^= 0xff
	delete(got1.Winners, ek1)

	// Cached state and digest must remain completely untouched and still hit cache.
	got2, err := st.OplogState(now)
	if err != nil {
		t.Fatal(err)
	}
	dig, err := st.StateDigest(now)
	if err != nil {
		t.Fatal(err)
	}
	if st.stateEvalCount != 1 {
		t.Fatalf("stateEvalCount = %d, want 1", st.stateEvalCount)
	}
	assertStateEqual(t, got2, wantSt)
	if dig != wantDig {
		t.Fatalf("StateDigest corrupted after caller mutation: got %x, want %x", dig, wantDig)
	}
}

func TestMemStoreOplogStateCacheInvalidateOnMutations(t *testing.T) {
	f := newTestFixture(t)
	mem := newTestMemStorage()
	st, err := OpenStorageStore(mem)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddAUMsAtomic(f.aumRaw); err != nil {
		t.Fatal(err)
	}

	now := hlc.New(10_000, 0)
	if _, err := st.OplogState(now); err != nil {
		t.Fatal(err)
	}
	if st.stateEvalCount != 1 {
		t.Fatalf("initial stateEvalCount = %d, want 1", st.stateEvalCount)
	}

	// 1. PutOp invalidates cache; duplicate PutOp does not.
	raw1, h1 := f.makeOp(t, f.admin, 1, 1, nil, 10_000, "u1", "Alice")
	if _, added, err := st.PutOp(raw1); err != nil || !added {
		t.Fatalf("PutOp 1 = (%v, %v)", added, err)
	}
	stAfterPut, err := st.OplogState(now)
	if err != nil {
		t.Fatal(err)
	}
	if st.stateEvalCount != 2 {
		t.Fatalf("after PutOp: stateEvalCount = %d, want 2", st.stateEvalCount)
	}
	if _, ok := stAfterPut.Entities[oplog.EntityKey{Type: oplog.EntityUser, ID: "u1"}]; !ok {
		t.Fatal("u1 missing after PutOp")
	}

	if _, added, err := st.PutOp(raw1); err != nil || added {
		t.Fatalf("duplicate PutOp = (%v, %v)", added, err)
	}
	if _, err := st.OplogState(now); err != nil {
		t.Fatal(err)
	}
	if st.stateEvalCount != 2 {
		t.Fatalf("duplicate PutOp should not invalidate cache: stateEvalCount = %d, want 2", st.stateEvalCount)
	}

	// 2. IngestOp invalidates cache; duplicate IngestOp does not.
	raw2, h2 := f.makeOp(t, f.admin, 1, 2, h1[:], 10_100, "u2", "Bob")
	if res, err := st.IngestOp(f.netID, raw2); err != nil || !res.Added {
		t.Fatalf("IngestOp 2 = (%+v, %v)", res, err)
	}
	stAfterIngest, err := st.OplogState(now)
	if err != nil {
		t.Fatal(err)
	}
	if st.stateEvalCount != 3 {
		t.Fatalf("after IngestOp: stateEvalCount = %d, want 3", st.stateEvalCount)
	}
	if _, ok := stAfterIngest.Entities[oplog.EntityKey{Type: oplog.EntityUser, ID: "u2"}]; !ok {
		t.Fatal("u2 missing after IngestOp")
	}

	if res, err := st.IngestOp(f.netID, raw2); err != nil || res.Added {
		t.Fatalf("duplicate IngestOp = (%+v, %v)", res, err)
	}
	if _, err := st.OplogState(now); err != nil {
		t.Fatal(err)
	}
	if st.stateEvalCount != 3 {
		t.Fatalf("duplicate IngestOp should not invalidate cache: stateEvalCount = %d, want 3", st.stateEvalCount)
	}

	// 3. SubmitAndCommitOp invalidates cache; duplicate SubmitAndCommitOp does not.
	raw3, _ := f.makeOp(t, f.admin2, 1, 1, nil, 10_200, "u3", "Carol")
	if res, err := st.SubmitAndCommitOp(f.netID, nil, raw3, now); err != nil || res.Status != SubmitAccepted {
		t.Fatalf("SubmitAndCommitOp 3 = (%+v, %v)", res, err)
	}
	stAfterSubmit, err := st.OplogState(now)
	if err != nil {
		t.Fatal(err)
	}
	if st.stateEvalCount != 4 {
		t.Fatalf("after SubmitAndCommitOp: stateEvalCount = %d, want 4", st.stateEvalCount)
	}
	if _, ok := stAfterSubmit.Entities[oplog.EntityKey{Type: oplog.EntityUser, ID: "u3"}]; !ok {
		t.Fatal("u3 missing after SubmitAndCommitOp")
	}

	if res, err := st.SubmitAndCommitOp(f.netID, nil, raw3, now); err != nil || res.Status != SubmitDuplicate {
		t.Fatalf("duplicate SubmitAndCommitOp = (%+v, %v)", res, err)
	}
	if _, err := st.OplogState(now); err != nil {
		t.Fatal(err)
	}
	if st.stateEvalCount != 4 {
		t.Fatalf("duplicate SubmitAndCommitOp should not invalidate cache: stateEvalCount = %d, want 4", st.stateEvalCount)
	}

	// 4. AddAUM (RevokeFull of admin2) invalidates cache and drops u3 from materialized state.
	digBeforeRevoke, err := st.StateDigest(now)
	if err != nil {
		t.Fatal(err)
	}
	revokeAdmin2 := &chain.AUM{
		Version: 1,
		Kind:    chain.KindRemoveKey,
		Prev:    f.head[:],
		KeyID:   f.admin2KID[:],
		Revoke:  &chain.RevokeSpec{Mode: chain.RevokeFull},
		Created: 2000,
	}
	if err := revokeAdmin2.Sign(f.root); err != nil {
		t.Fatal(err)
	}
	revokeRaw, err := revokeAdmin2.Encode()
	if err != nil {
		t.Fatal(err)
	}
	revokeHash, err := revokeAdmin2.Hash()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.AddAUM(revokeRaw); err != nil {
		t.Fatal(err)
	}

	stAfterRevoke, err := st.OplogState(now)
	if err != nil {
		t.Fatal(err)
	}
	digAfterRevoke, err := st.StateDigest(now)
	if err != nil {
		t.Fatal(err)
	}
	if st.stateEvalCount != 5 {
		t.Fatalf("after AddAUM revoke: stateEvalCount = %d, want 5", st.stateEvalCount)
	}
	if _, ok := stAfterRevoke.Entities[oplog.EntityKey{Type: oplog.EntityUser, ID: "u3"}]; ok {
		t.Fatal("u3 should be dropped after admin2 full revocation")
	}
	if digAfterRevoke == digBeforeRevoke {
		t.Fatal("StateDigest did not change after AddAUM full revocation")
	}

	// 5. AddAUMsAtomic invalidates cache.
	noop := &chain.AUM{
		Version: 1,
		Kind:    chain.KindNoOp,
		Prev:    revokeHash[:],
		Created: 2001,
	}
	if err := noop.Sign(f.root); err != nil {
		t.Fatal(err)
	}
	noopRaw, err := noop.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddAUMsAtomic([][]byte{noopRaw}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.OplogState(now); err != nil {
		t.Fatal(err)
	}
	if st.stateEvalCount != 6 {
		t.Fatalf("after AddAUMsAtomic: stateEvalCount = %d, want 6", st.stateEvalCount)
	}

	// 6. Reload via OpenStorageStore produces identical state/digest and caches cleanly.
	reloaded, err := OpenStorageStore(mem)
	if err != nil {
		t.Fatal(err)
	}
	reloadedSt, err := reloaded.OplogState(now)
	if err != nil {
		t.Fatal(err)
	}
	reloadedDig, err := reloaded.StateDigest(now)
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.stateEvalCount != 1 {
		t.Fatalf("reloaded stateEvalCount = %d, want 1", reloaded.stateEvalCount)
	}
	if reloadedDig != digAfterRevoke {
		t.Fatalf("reloaded StateDigest = %x, want %x", reloadedDig, digAfterRevoke)
	}
	assertStateEqual(t, reloadedSt, stAfterRevoke)
	_ = h2
}

func TestMemStoreOplogStateCacheInvalidateOnFutureWindow(t *testing.T) {
	f := newTestFixture(t)
	st := f.loadStore(t)

	const baseMs = int64(10_000)
	const thresholdMs = baseMs + 5_000
	futureOpMs := thresholdMs + oplog.MaxFutureMs

	rawNow, h1 := f.makeOp(t, f.admin, 1, 1, nil, baseMs, "u-now", "Present")
	rawFuture, _ := f.makeOp(t, f.admin, 1, 2, h1[:], futureOpMs, "u-future", "Deferred")
	if _, _, err := st.PutOp(rawNow); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.PutOp(rawFuture); err != nil {
		t.Fatal(err)
	}

	ekNow := oplog.EntityKey{Type: oplog.EntityUser, ID: "u-now"}
	ekFuture := oplog.EntityKey{Type: oplog.EntityUser, ID: "u-future"}

	// Before threshold: future op is deferred.
	tBefore := hlc.New(baseMs, 0)
	ostBefore, err := st.OplogState(tBefore)
	if err != nil {
		t.Fatal(err)
	}
	digBefore, err := st.StateDigest(tBefore)
	if err != nil {
		t.Fatal(err)
	}
	if st.stateEvalCount != 1 {
		t.Fatalf("stateEvalCount = %d, want 1", st.stateEvalCount)
	}
	if _, ok := ostBefore.Entities[ekNow]; !ok {
		t.Fatal("u-now missing before threshold")
	}
	if _, ok := ostBefore.Entities[ekFuture]; ok {
		t.Fatal("u-future must be deferred before threshold")
	}

	// Just below threshold (last logical tick of thresholdMs-1): still cache HIT.
	tJustBefore := hlc.New(thresholdMs-1, hlc.MaxLogical)
	if _, err := st.OplogState(tJustBefore); err != nil {
		t.Fatal(err)
	}
	if dig, err := st.StateDigest(tJustBefore); err != nil || dig != digBefore {
		t.Fatalf("digest just before threshold = (%x, %v), want %x", dig, err, digBefore)
	}
	if st.stateEvalCount != 1 {
		t.Fatalf("just before threshold should hit cache: stateEvalCount = %d, want 1", st.stateEvalCount)
	}

	// At exact threshold: future op becomes valid -> cache MISS and updated state.
	tAt := hlc.New(thresholdMs, 0)
	ostAt, err := st.OplogState(tAt)
	if err != nil {
		t.Fatal(err)
	}
	digAt, err := st.StateDigest(tAt)
	if err != nil {
		t.Fatal(err)
	}
	if st.stateEvalCount != 2 {
		t.Fatalf("at threshold should miss cache: stateEvalCount = %d, want 2", st.stateEvalCount)
	}
	if _, ok := ostAt.Entities[ekFuture]; !ok {
		t.Fatal("u-future must become visible at threshold")
	}
	if digAt == digBefore {
		t.Fatal("StateDigest must change once future op enters window")
	}
	wantAt, wantDigAt := uncachedEval(t, st, tAt)
	assertStateEqual(t, ostAt, wantAt)
	if digAt != wantDigAt {
		t.Fatalf("StateDigest at threshold = %x, want %x", digAt, wantDigAt)
	}

	// After threshold: cache HIT.
	if _, err := st.OplogState(hlc.New(thresholdMs+60_000, 42)); err != nil {
		t.Fatal(err)
	}
	if st.stateEvalCount != 2 {
		t.Fatalf("after threshold should hit cache: stateEvalCount = %d, want 2", st.stateEvalCount)
	}

	// Moving now backward across the threshold invalidates cache and hides u-future again.
	ostBack, err := st.OplogState(tJustBefore)
	if err != nil {
		t.Fatal(err)
	}
	digBack, err := st.StateDigest(tJustBefore)
	if err != nil {
		t.Fatal(err)
	}
	if st.stateEvalCount != 3 {
		t.Fatalf("moving now backward across threshold should miss cache: stateEvalCount = %d, want 3", st.stateEvalCount)
	}
	if _, ok := ostBack.Entities[ekFuture]; ok {
		t.Fatal("u-future must be deferred again when now moves back below threshold")
	}
	if digBack != digBefore {
		t.Fatalf("StateDigest moving back = %x, want %x", digBack, digBefore)
	}
}

func TestMemStoreOplogStateCacheInvalidateOnKeyNotAfter(t *testing.T) {
	f := newTestFixture(t)
	st := f.loadStore(t)

	expKey := makeKey(t, 42)
	notAfter := hlc.New(20_000, 5)
	kd := makeKeyDef(expKey, chain.RoleAdmin, 10, "users:write")
	kd.NotAfter = notAfter.Uint64()

	addExp := &chain.AUM{
		Version: 1,
		Kind:    chain.KindAddKey,
		Prev:    f.head[:],
		Key:     kd,
		Created: 1500,
	}
	if err := addExp.Sign(f.root); err != nil {
		t.Fatal(err)
	}
	addExpRaw, err := addExp.Encode()
	if err != nil {
		t.Fatal(err)
	}
	expHead, err := addExp.Hash()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.AddAUM(addExpRaw); err != nil {
		t.Fatal(err)
	}

	makeExpOp := func(seq uint64, prev []byte, ts hlc.Timestamp, id, name string) ([]byte, oplog.Hash) {
		pub := expKey.Public()
		kid := chain.KeyIDOf(chain.KeyTypeEd25519, pub[:])
		vRaw, err := cbor.Marshal(name)
		if err != nil {
			t.Fatal(err)
		}
		op := &oplog.Op{
			Version:      1,
			Network:      f.netID[:],
			Author:       oplog.SignerID{Key: kid[:], Incarnation: 1},
			Seq:          seq,
			PrevByAuthor: prev,
			TrustHead:    expHead[:],
			Time:         ts.Uint64(),
			Body: oplog.OpBody{
				Entity: oplog.EntityRef{Type: oplog.EntityUser, ID: []byte(id)},
				Action: oplog.ActionPut,
				Fields: map[uint64]cbor.RawMessage{oplog.UserDisplayName: vRaw},
			},
		}
		if err := op.Sign(expKey); err != nil {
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

	// Valid op (op.Time <= NotAfter) and expired op (op.Time > NotAfter).
	expRaw1, expH1 := makeExpOp(1, nil, hlc.New(15_000, 0), "u-ok", "BeforeExpiry")
	if _, _, err := st.PutOp(expRaw1); err != nil {
		t.Fatal(err)
	}
	expRaw2, _ := makeExpOp(2, expH1[:], notAfter+1, "u-exp", "AfterExpiry")
	if _, _, err := st.PutOp(expRaw2); err != nil {
		t.Fatal(err)
	}

	// Before NotAfter: evaluates once.
	ost1, err := st.OplogState(hlc.New(15_000, 0))
	if err != nil {
		t.Fatal(err)
	}
	if st.stateEvalCount != 1 {
		t.Fatalf("stateEvalCount = %d, want 1", st.stateEvalCount)
	}
	if _, ok := ost1.Entities[oplog.EntityKey{Type: oplog.EntityUser, ID: "u-ok"}]; !ok {
		t.Fatal("u-ok missing")
	}
	if _, ok := ost1.Entities[oplog.EntityKey{Type: oplog.EntityUser, ID: "u-exp"}]; ok {
		t.Fatal("u-exp should be rejected as key_expired")
	}

	// Exact NotAfter (inclusive): still cache HIT.
	if _, err := st.OplogState(notAfter); err != nil {
		t.Fatal(err)
	}
	if st.stateEvalCount != 1 {
		t.Fatalf("at exact NotAfter should hit cache: stateEvalCount = %d, want 1", st.stateEvalCount)
	}

	// Crossing NotAfter (notAfter + 1): invalidates cache and re-evaluates.
	ost2, err := st.OplogState(notAfter + 1)
	if err != nil {
		t.Fatal(err)
	}
	if st.stateEvalCount != 2 {
		t.Fatalf("crossing NotAfter should invalidate cache: stateEvalCount = %d, want 2", st.stateEvalCount)
	}
	want2, wantDig2 := uncachedEval(t, st, notAfter+1)
	assertStateEqual(t, ost2, want2)
	if dig2, err := st.StateDigest(notAfter + 1); err != nil || dig2 != wantDig2 {
		t.Fatalf("StateDigest after NotAfter = (%x, %v), want %x", dig2, err, wantDig2)
	}

	// Further after NotAfter: cache HIT.
	if _, err := st.OplogState(hlc.New(30_000, 0)); err != nil {
		t.Fatal(err)
	}
	if st.stateEvalCount != 2 {
		t.Fatalf("past NotAfter should hit cache: stateEvalCount = %d, want 2", st.stateEvalCount)
	}

	// Moving back to <= NotAfter invalidates cache again.
	if _, err := st.OplogState(notAfter); err != nil {
		t.Fatal(err)
	}
	if st.stateEvalCount != 3 {
		t.Fatalf("moving back across NotAfter should invalidate cache: stateEvalCount = %d, want 3", st.stateEvalCount)
	}
}

func TestMemStoreOplogStateCacheEquivalence(t *testing.T) {
	f := newTestFixture(t)
	st := f.loadStore(t)

	// Add an expiring key and several ops across different future thresholds.
	expKey := makeKey(t, 77)
	notAfter := hlc.New(25_000, 0)
	kd := makeKeyDef(expKey, chain.RoleAdmin, 10, "users:write")
	kd.NotAfter = notAfter.Uint64()
	addExp := &chain.AUM{
		Version: 1,
		Kind:    chain.KindAddKey,
		Prev:    f.head[:],
		Key:     kd,
		Created: 1200,
	}
	if err := addExp.Sign(f.root); err != nil {
		t.Fatal(err)
	}
	rawAUM, _ := addExp.Encode()
	if _, _, err := st.AddAUM(rawAUM); err != nil {
		t.Fatal(err)
	}

	opTimes := []int64{
		5_000,
		10_000,
		oplog.MaxFutureMs + 12_000,
		oplog.MaxFutureMs + 25_000,
		oplog.MaxFutureMs + 40_000,
	}
	var prev []byte
	for i, ts := range opTimes {
		raw, h := f.makeOp(t, f.admin, 1, uint64(i+1), prev, ts, fmt.Sprintf("u-%d", i), fmt.Sprintf("v-%d", i))
		hc := h
		prev = hc[:]
		if _, _, err := st.PutOp(raw); err != nil {
			t.Fatal(err)
		}
	}

	// Query in non-monotonic order across all boundaries.
	queries := []hlc.Timestamp{
		hlc.Timestamp(0),
		hlc.New(11_999, hlc.MaxLogical),
		hlc.New(12_000, 0),
		hlc.New(24_999, hlc.MaxLogical),
		hlc.New(25_000, 0),
		hlc.New(25_000, 1),
		hlc.New(39_999, hlc.MaxLogical),
		hlc.New(40_000, 0),
		hlc.New(100_000, 0),
		hlc.New(12_000, 0),
		hlc.New(0, 0),
		hlc.New(40_000, 12),
	}
	for _, q := range queries {
		gotSt, err := st.OplogState(q)
		if err != nil {
			t.Fatalf("OplogState(%v): %v", q, err)
		}
		gotDig, err := st.StateDigest(q)
		if err != nil {
			t.Fatalf("StateDigest(%v): %v", q, err)
		}
		wantSt, wantDig := uncachedEval(t, st, q)
		assertStateEqual(t, gotSt, wantSt)
		if gotDig != wantDig {
			t.Fatalf("StateDigest(%v) = %x, want %x", q, gotDig, wantDig)
		}
	}
}

func TestMemStoreOplogStateCacheConcurrent(t *testing.T) {
	f := newTestFixture(t)
	st := f.loadStore(t)

	// Pre-populate ops to ingest concurrently.
	const numOps = 24
	rawOps := make([][]byte, numOps)
	var prev []byte
	for i := range numOps {
		raw, h := f.makeOp(t, f.admin, 1, uint64(i+1), prev, 10_000+int64(i*100), fmt.Sprintf("u-%d", i%8), fmt.Sprintf("val-%d", i))
		hc := h
		prev = hc[:]
		rawOps[i] = raw
	}

	var wg gosync.WaitGroup
	// Writer goroutine ingesting ops.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for _, raw := range rawOps {
			if _, err := st.IngestOp(f.netID, raw); err != nil {
				t.Errorf("IngestOp: %v", err)
				return
			}
		}
	}()

	// Concurrent reader goroutines calling OplogState (mutating their clones) and StateDigest.
	for g := range 6 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := range 40 {
				now := hlc.New(10_000+int64((id+i)*500), uint16(i))
				ost, err := st.OplogState(now)
				if err != nil {
					t.Errorf("OplogState: %v", err)
					return
				}
				// Mutate returned clone to verify no shared state races.
				if len(ost.Network) > 0 {
					ost.Network[0] ^= 0xaa
				}
				ost.Entities[oplog.EntityKey{Type: oplog.EntityUser, ID: "mut"}] = map[uint64]cbor.RawMessage{1: {0x01}}
				ost.Revoked[oplog.EntityKey{Type: oplog.EntityUser, ID: "mut"}] = true

				if _, err := st.StateDigest(now); err != nil {
					t.Errorf("StateDigest: %v", err)
					return
				}
			}
		}(g)
	}
	wg.Wait()

	finalNow := hlc.New(50_000, 0)
	gotSt, err := st.OplogState(finalNow)
	if err != nil {
		t.Fatal(err)
	}
	gotDig, err := st.StateDigest(finalNow)
	if err != nil {
		t.Fatal(err)
	}
	wantSt, wantDig := uncachedEval(t, st, finalNow)
	assertStateEqual(t, gotSt, wantSt)
	if gotDig != wantDig {
		t.Fatalf("final StateDigest = %x, want %x", gotDig, wantDig)
	}
}

func populateBenchmarkStore(b *testing.B, numOps, numEntities int) (*MemStore, hlc.Timestamp) {
	b.Helper()
	f := newTestFixture(b)
	st := f.loadStore(b)
	var prev []byte
	for i := range numOps {
		raw, h := f.makeOp(
			b,
			f.admin,
			1,
			uint64(i+1),
			prev,
			10_000+int64(i),
			fmt.Sprintf("user-%03d", i%numEntities),
			fmt.Sprintf("display-%d", i),
		)
		hc := h
		prev = hc[:]
		if _, _, err := st.PutOp(raw); err != nil {
			b.Fatal(err)
		}
	}
	return st, hlc.New(20_000, 0)
}

func BenchmarkMemStoreOplogState(b *testing.B) {
	st, now := populateBenchmarkStore(b, 200, 50)
	// Warm the cache once before timing repeated calls.
	if _, err := st.OplogState(now); err != nil {
		b.Fatal(err)
	}
	evalsBefore := st.stateEvalCount

	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		ost, err := st.OplogState(now)
		if err != nil {
			b.Fatal(err)
		}
		if len(ost.Entities) != 50 {
			b.Fatalf("unexpected entity count %d", len(ost.Entities))
		}
	}
	b.StopTimer()
	if st.stateEvalCount != evalsBefore {
		b.Fatalf("expected zero re-evaluations on repeated OplogState, got %d", st.stateEvalCount-evalsBefore)
	}
}

func BenchmarkMemStoreStateDigest(b *testing.B) {
	st, now := populateBenchmarkStore(b, 200, 50)
	// Warm the cache and digest once before timing repeated calls.
	if _, err := st.StateDigest(now); err != nil {
		b.Fatal(err)
	}
	evalsBefore := st.stateEvalCount

	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		dig, err := st.StateDigest(now)
		if err != nil {
			b.Fatal(err)
		}
		if dig == (crypto.Hash{}) {
			b.Fatal("unexpected zero digest")
		}
	}
	b.StopTimer()
	if st.stateEvalCount != evalsBefore {
		b.Fatalf("expected zero re-evaluations on repeated StateDigest, got %d", st.stateEvalCount-evalsBefore)
	}
}

// TestMemStoreStateCacheNearZeroTime checks that the validity bounds never build
// a negative HLC physical time when now or op times are at or near zero, and
// that cached results match a fresh evaluation at those boundaries.
func TestMemStoreStateCacheNearZeroTime(t *testing.T) {
	f := newTestFixture(t)
	st := f.loadStore(t)

	// Op times: 0 and 1000 are far below the future window (threshold < 0),
	// MaxFutureMs gives threshold == 0, and MaxFutureMs+5000 gives threshold == 5000.
	opTimes := []int64{0, 1_000, oplog.MaxFutureMs, oplog.MaxFutureMs + 5_000}
	var prev []byte
	for i, ts := range opTimes {
		raw, h := f.makeOp(t, f.admin, 1, uint64(i+1), prev, ts, fmt.Sprintf("z-%d", i), fmt.Sprintf("zv-%d", i))
		hc := h
		prev = hc[:]
		if _, _, err := st.PutOp(raw); err != nil {
			t.Fatalf("PutOp(time=%d): %v", ts, err)
		}
	}

	queries := []hlc.Timestamp{
		hlc.New(0, 0),
		hlc.New(0, hlc.MaxLogical),
		hlc.New(1, 0),
		hlc.New(4_999, hlc.MaxLogical),
		hlc.New(5_000, 0),
		hlc.New(0, 0),
	}
	for _, q := range queries {
		gotSt, err := st.OplogState(q)
		if err != nil {
			t.Fatalf("OplogState(%v): %v", q, err)
		}
		gotDig, err := st.StateDigest(q)
		if err != nil {
			t.Fatalf("StateDigest(%v): %v", q, err)
		}
		wantSt, wantDig := uncachedEval(t, st, q)
		assertStateEqual(t, gotSt, wantSt)
		if gotDig != wantDig {
			t.Fatalf("StateDigest(%v) = %x, want %x", q, gotDig, wantDig)
		}
	}

	// The op at time 0 is valid at now=0, so its entity must be present there.
	st0, err := st.OplogState(hlc.New(0, 0))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := st0.Entities[oplog.EntityKey{Type: oplog.EntityUser, ID: "z-0"}]; !ok {
		t.Fatal("z-0 (time 0) missing at now=0")
	}
	// At now=0 the op at MaxFutureMs+5000 is still deferred (window opens at 5000).
	if _, ok := st0.Entities[oplog.EntityKey{Type: oplog.EntityUser, ID: "z-3"}]; ok {
		t.Fatal("z-3 must be deferred at now=0")
	}
	st5, err := st.OplogState(hlc.New(5_000, 0))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := st5.Entities[oplog.EntityKey{Type: oplog.EntityUser, ID: "z-3"}]; !ok {
		t.Fatal("z-3 must be visible at now=5000")
	}
}

// TestMemStoreStateCacheBackwardsNowMatchesFresh moves now backwards inside a
// cached validity interval and checks that every answer equals a fresh
// evaluation with the evaluator directly.
func TestMemStoreStateCacheBackwardsNowMatchesFresh(t *testing.T) {
	f := newTestFixture(t)
	st := f.loadStore(t)

	const baseMs = int64(10_000)
	const thresholdMs = baseMs + 5_000
	futureOpMs := thresholdMs + oplog.MaxFutureMs

	rawNow, h1 := f.makeOp(t, f.admin, 1, 1, nil, baseMs, "b-now", "Present")
	rawFuture, _ := f.makeOp(t, f.admin, 1, 2, h1[:], futureOpMs, "b-future", "Deferred")
	if _, _, err := st.PutOp(rawNow); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.PutOp(rawFuture); err != nil {
		t.Fatal(err)
	}

	// Fill the cache at a late time, then walk backwards through the same
	// interval and past the window boundary.
	seq := []hlc.Timestamp{
		hlc.New(thresholdMs+100, 0),
		hlc.New(thresholdMs+1, 0),
		hlc.New(thresholdMs, 0),
		hlc.New(thresholdMs-1, hlc.MaxLogical),
		hlc.New(baseMs, 0),
		hlc.New(0, 0),
	}
	if _, err := st.OplogState(seq[0]); err != nil {
		t.Fatal(err)
	}
	fillEvals := st.stateEvalCount
	for _, q := range seq {
		gotSt, err := st.OplogState(q)
		if err != nil {
			t.Fatalf("OplogState(%v): %v", q, err)
		}
		gotDig, err := st.StateDigest(q)
		if err != nil {
			t.Fatalf("StateDigest(%v): %v", q, err)
		}
		wantSt, wantDig := uncachedEval(t, st, q)
		assertStateEqual(t, gotSt, wantSt)
		if gotDig != wantDig {
			t.Fatalf("StateDigest(%v) = %x, want %x", q, gotDig, wantDig)
		}
	}
	// Only the step that leaves the cached interval (thresholdMs-1, below the
	// window's lower bound) re-evaluates; the others are cache hits.
	if got := st.stateEvalCount - fillEvals; got != 1 {
		t.Fatalf("re-evaluations on backwards walk = %d, want 1", got)
	}
}

func makeRevokeOp(t *testing.T, f *testFixture, signer crypto.PrivateKey, inc, seq uint64, prev []byte, tsMs int64, entType uint8, entID string, deps ...[]byte) ([]byte, oplog.Hash) {
	t.Helper()
	pub := signer.Public()
	kid := chain.KeyIDOf(chain.KeyTypeEd25519, pub[:])
	op := &oplog.Op{
		Version:      1,
		Network:      f.netID[:],
		Author:       oplog.SignerID{Key: kid[:], Incarnation: inc},
		Seq:          seq,
		PrevByAuthor: prev,
		Deps:         deps,
		TrustHead:    f.head[:],
		Time:         hlc.New(tsMs, 0).Uint64(),
		Body: oplog.OpBody{
			Entity: oplog.EntityRef{Type: entType, ID: []byte(entID)},
			Action: oplog.ActionRevoke,
		},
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

func TestMemStoreOplogStateSnapshotImmutabilityAndIncrementalRevoke(t *testing.T) {
	f := newTestFixture(t)
	st := f.loadStore(t)

	raw1, h1 := f.makeOp(t, f.admin, 1, 1, nil, 10_000, "u1", "Alice")
	raw2, h2 := f.makeOp(t, f.admin, 1, 2, h1[:], 10_100, "u2", "Bob")
	for _, raw := range [][]byte{raw1, raw2} {
		if _, _, err := st.PutOp(raw); err != nil {
			t.Fatal(err)
		}
	}

	now := hlc.New(11_000, 0)
	snap1, err := st.OplogStateSnapshot(now)
	if err != nil {
		t.Fatal(err)
	}
	snap1Again, err := st.OplogStateSnapshot(now)
	if err != nil {
		t.Fatal(err)
	}
	if snap1 != snap1Again {
		t.Fatal("repeated OplogStateSnapshot calls returned different pointers")
	}
	dig1, err := st.StateDigest(now)
	if err != nil {
		t.Fatal(err)
	}
	enc1, err := snap1.Encode()
	if err != nil {
		t.Fatal(err)
	}

	// Mutating the defensive clone from OplogState must not affect the cached snapshot.
	clone1, err := st.OplogState(now)
	if err != nil {
		t.Fatal(err)
	}
	if clone1 == snap1 {
		t.Fatal("OplogState returned the cached snapshot pointer directly")
	}
	ek1 := oplog.EntityKey{Type: oplog.EntityUser, ID: "u1"}
	ek2 := oplog.EntityKey{Type: oplog.EntityUser, ID: "u2"}
	clone1.Network[0] ^= 0xff
	clone1.Entities[ek1][oplog.UserDisplayName][0] ^= 0xff
	delete(clone1.Entities, ek2)
	clone1.Revoked[ek1] = true
	gotEnc1, err := snap1.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotEnc1, enc1) {
		t.Fatal("mutating OplogState clone corrupted cached snapshot")
	}

	// Unreferenced invalid (future) revoke keeps the exact same snapshot pointer and digest.
	futureMs := int64(11_000) + oplog.MaxFutureMs + 5_000
	revFutureRaw, hRevFuture := makeRevokeOp(t, f, f.admin, 1, 3, h2[:], futureMs, oplog.EntityDevice, "dev-future")
	if _, _, err := st.PutOp(revFutureRaw); err != nil {
		t.Fatal(err)
	}
	evalsBefore := st.stateEvalCount
	snapFuture, err := st.OplogStateSnapshot(now)
	if err != nil {
		t.Fatal(err)
	}
	if snapFuture != snap1 {
		t.Fatal("invalid future revoke should reuse immutable base snapshot pointer")
	}
	digFuture, err := st.StateDigest(now)
	if err != nil {
		t.Fatal(err)
	}
	if digFuture != dig1 {
		t.Fatalf("digest changed for deferred future revoke: %x vs %x", digFuture, dig1)
	}
	if st.stateEvalCount != evalsBefore+1 {
		t.Fatalf("stateEvalCount = %d, want %d", st.stateEvalCount, evalsBefore+1)
	}

	// Valid unreferenced revoke (with PrevByAuthor pointing to an already-evaluated op)
	// publishes a new snapshot copy-on-write without mutating snap1.
	revDevRaw, hRevDev := makeRevokeOp(t, f, f.admin, 1, 4, hRevFuture[:], 11_000, oplog.EntityDevice, "dev-1")
	if _, _, err := st.PutOp(revDevRaw); err != nil {
		t.Fatal(err)
	}
	// Put a device first via a separate author so revocation removes it from Entities/Winners.
	putDevOp := &oplog.Op{
		Version:   1,
		Network:   f.netID[:],
		Author:    oplog.SignerID{Key: func() []byte { p := f.admin2.Public(); k := chain.KeyIDOf(chain.KeyTypeEd25519, p[:]); return k[:] }(), Incarnation: 1},
		Seq:       1,
		TrustHead: f.head[:],
		Time:      hlc.New(10_500, 0).Uint64(),
		Body: oplog.OpBody{
			Entity: oplog.EntityRef{Type: oplog.EntityDevice, ID: []byte("dev-2")},
			Action: oplog.ActionPut,
			Fields: map[uint64]cbor.RawMessage{
				oplog.DeviceUser: func() cbor.RawMessage { b, _ := cbor.Marshal([]byte("u1")); return b }(),
			},
		},
	}
	if err := putDevOp.Sign(f.admin2); err != nil {
		t.Fatal(err)
	}
	putDevRaw, err := putDevOp.Encode()
	if err != nil {
		t.Fatal(err)
	}
	putDevHash, err := putDevOp.Hash()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.PutOp(putDevRaw); err != nil {
		t.Fatal(err)
	}
	snapWithDev, err := st.OplogStateSnapshot(now)
	if err != nil {
		t.Fatal(err)
	}
	encWithDev, err := snapWithDev.Encode()
	if err != nil {
		t.Fatal(err)
	}
	ekDev2 := oplog.EntityKey{Type: oplog.EntityDevice, ID: "dev-2"}
	if _, ok := snapWithDev.Entities[ekDev2]; !ok {
		t.Fatal("dev-2 missing before revoke")
	}

	// Revoke dev-2: must take incremental path and leave snapWithDev untouched.
	revDev2Raw, hRevDev2 := makeRevokeOp(t, f, f.admin, 1, 5, hRevDev[:], 11_000, oplog.EntityDevice, "dev-2")
	if _, _, err := st.PutOp(revDev2Raw); err != nil {
		t.Fatal(err)
	}
	snapAfterRev, err := st.OplogStateSnapshot(now)
	if err != nil {
		t.Fatal(err)
	}
	if snapAfterRev == snapWithDev {
		t.Fatal("expected new snapshot pointer after valid revoke")
	}
	if !snapAfterRev.Revoked[ekDev2] {
		t.Fatal("dev-2 should be revoked in snapAfterRev")
	}
	if _, ok := snapAfterRev.Entities[ekDev2]; ok {
		t.Fatal("dev-2 should be removed from Entities in snapAfterRev")
	}
	if _, ok := snapAfterRev.Winners[ekDev2]; ok {
		t.Fatal("dev-2 should be removed from Winners in snapAfterRev")
	}
	// Old snapshot must remain completely unchanged.
	encWithDevAfter, err := snapWithDev.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(encWithDevAfter, encWithDev) {
		t.Fatal("previously published snapshot was mutated by subsequent revoke")
	}
	if snapWithDev.Revoked[ekDev2] {
		t.Fatal("previously published snapshot Revoked map was mutated")
	}
	wantAfterRev, wantDigAfterRev := uncachedEval(t, st, now)
	assertStateEqual(t, snapAfterRev, wantAfterRev)
	gotDigAfterRev, err := st.StateDigest(now)
	if err != nil {
		t.Fatal(err)
	}
	if gotDigAfterRev != wantDigAfterRev {
		t.Fatalf("StateDigest after incremental revoke = %x, want %x", gotDigAfterRev, wantDigAfterRev)
	}

	// Advancing now past future revoke's MaxFutureMs boundary activates dev-future.
	later := hlc.New(futureMs-oplog.MaxFutureMs, 0)
	snapLater, err := st.OplogStateSnapshot(later)
	if err != nil {
		t.Fatal(err)
	}
	wantLater, wantDigLater := uncachedEval(t, st, later)
	assertStateEqual(t, snapLater, wantLater)
	if !snapLater.Revoked[oplog.EntityKey{Type: oplog.EntityDevice, ID: "dev-future"}] {
		t.Fatal("dev-future must be revoked once now crosses MaxFutureMs")
	}
	if gotDigLater, err := st.StateDigest(later); err != nil || gotDigLater != wantDigLater {
		t.Fatalf("StateDigest(later) = (%x, %v), want %x", gotDigLater, err, wantDigLater)
	}

	// Adding a pending op whose hash is referenced by another pending op's PrevByAuthor
	// (with a mismatched seq) must fall back to full replay and match fresh evaluation.
	badRevRaw, hBadRev := makeRevokeOp(t, f, f.admin, 1, 6, hRevDev2[:], 11_000, oplog.EntityDevice, "dev-3")
	// Craft a child op with wrong PrevByAuthor pointing to badRevRaw while both are pending.
	depRevRaw, _ := makeRevokeOp(t, f, f.admin, 1, 99, hBadRev[:], 11_000, oplog.EntityDevice, "dev-4", putDevHash[:])
	// First insert child (seq=99, prev=hBadRev), then parent (seq=6): parent invalidates child.
	if _, _, err := st.PutOp(depRevRaw); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.PutOp(badRevRaw); err != nil {
		t.Fatal(err)
	}
	snapBadPrev, err := st.OplogStateSnapshot(later)
	if err != nil {
		t.Fatal(err)
	}
	wantBadPrev, wantDigBadPrev := uncachedEval(t, st, later)
	assertStateEqual(t, snapBadPrev, wantBadPrev)
	if gotDig, err := st.StateDigest(later); err != nil || gotDig != wantDigBadPrev {
		t.Fatalf("StateDigest(badPrev) = (%x, %v), want %x", gotDig, err, wantDigBadPrev)
	}

	// Verify snap1 was never mutated throughout the entire sequence.
	finalEnc1, err := snap1.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(finalEnc1, enc1) {
		t.Fatal("initial snapshot snap1 changed after subsequent mutations")
	}
}

func TestMemStoreOplogStateSnapshotConcurrent(t *testing.T) {
	f := newTestFixture(t)
	st := f.loadStore(t)

	// Seed baseline ops so snapshots have content from the start.
	var prev []byte
	var seq uint64
	for i := range 20 {
		seq++
		raw, h := f.makeOp(t, f.admin, 1, seq, prev, 10_000+int64(i), fmt.Sprintf("u-%d", i), fmt.Sprintf("User %d", i))
		if _, _, err := st.PutOp(raw); err != nil {
			t.Fatal(err)
		}
		prev = h[:]
	}

	baseNow := hlc.New(20_000, 0)
	if _, err := st.OplogStateSnapshot(baseNow); err != nil {
		t.Fatal(err)
	}

	type captured struct {
		st  *oplog.State
		enc []byte
	}
	var (
		wg        gosync.WaitGroup
		mu        gosync.Mutex
		snaps     []captured
		done      = make(chan struct{})
		readerErr = make(chan error, 8)
	)

	for r := range 4 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; ; i++ {
				select {
				case <-done:
					return
				default:
				}
				now := hlc.New(20_000+int64((i+id)%5), 0)
				snap, err := st.OplogStateSnapshot(now)
				if err != nil {
					readerErr <- err
					return
				}
				// Read every map reachable from snap concurrently with writers.
				for _, fields := range snap.Entities {
					for _, raw := range fields {
						_ = len(raw)
					}
				}
				for _, v := range snap.Revoked {
					_ = v
				}
				for _, wm := range snap.Winners {
					for _, w := range wm {
						_ = len(w.Author) + len(w.Deps)
					}
				}
				if i%10 == 0 {
					mu.Lock()
					need := len(snaps) < 64
					mu.Unlock()
					if need {
						enc, err := snap.Encode()
						if err != nil {
							readerErr <- err
							return
						}
						mu.Lock()
						if len(snaps) < 64 {
							snaps = append(snaps, captured{st: snap, enc: enc})
						}
						mu.Unlock()
					}
				}
			}
		}(r)
	}

	// Writer interleaves Put, valid Revoke, invalid future Revoke, and duplicate copies.
	for i := range 30 {
		seq++
		switch i % 3 {
		case 0:
			raw, h := makeRevokeOp(t, f, f.admin, 1, seq, prev, 15_000+int64(i), oplog.EntityUser, fmt.Sprintf("u-%d", i%20))
			if _, _, err := st.PutOp(raw); err != nil {
				t.Fatal(err)
			}
			prev = h[:]
		case 1:
			raw, h := makeRevokeOp(t, f, f.admin, 1, seq, prev, 20_000+oplog.MaxFutureMs+10_000+int64(i), oplog.EntityDevice, fmt.Sprintf("df-%d", i))
			if _, _, err := st.PutOp(raw); err != nil {
				t.Fatal(err)
			}
			prev = h[:]
		default:
			raw, h := f.makeOp(t, f.admin, 1, seq, prev, 15_000+int64(i), fmt.Sprintf("new-%d", i), "New")
			if _, _, err := st.PutOp(raw); err != nil {
				t.Fatal(err)
			}
			// Re-put duplicate to exercise no-op path.
			if _, _, err := st.PutOp(raw); err != nil {
				t.Fatal(err)
			}
			prev = h[:]
		}
	}
	close(done)
	wg.Wait()
	close(readerErr)
	for err := range readerErr {
		t.Fatalf("concurrent reader error: %v", err)
	}

	// Every snapshot captured during concurrent mutations must still encode identically.
	for i, c := range snaps {
		gotEnc, err := c.st.Encode()
		if err != nil {
			t.Fatalf("snapshot[%d].Encode: %v", i, err)
		}
		if !bytes.Equal(gotEnc, c.enc) {
			t.Fatalf("snapshot[%d] mutated after publication", i)
		}
	}

	// Final state must exactly match fresh full evaluation.
	gotFinal, err := st.OplogStateSnapshot(baseNow)
	if err != nil {
		t.Fatal(err)
	}
	wantFinal, wantDig := uncachedEval(t, st, baseNow)
	assertStateEqual(t, gotFinal, wantFinal)
	if gotDig, err := st.StateDigest(baseNow); err != nil || gotDig != wantDig {
		t.Fatalf("final StateDigest = (%x, %v), want %x", gotDig, err, wantDig)
	}
}

func TestMemStoreDigestsConcurrent(t *testing.T) {
	f := newTestFixture(t)
	st := f.loadStore(t)

	// Empty store with genesis head: digests should succeed and be deterministic.
	initOpsDig, err := st.OpsDigest()
	if err != nil {
		t.Fatalf("initial OpsDigest: %v", err)
	}
	wantInitOps, err := OpsDigest(nil)
	if err != nil {
		t.Fatalf("OpsDigest(nil): %v", err)
	}
	if initOpsDig != wantInitOps {
		t.Fatalf("initial OpsDigest = %x, want %x", initOpsDig, wantInitOps)
	}

	const baseline = 16
	var prev []byte
	var seq uint64
	for i := range baseline {
		seq++
		raw, h := f.makeOp(t, f.admin, 1, seq, prev, 10_000+int64(i*100), fmt.Sprintf("base-%d", i), fmt.Sprintf("v-%d", i))
		if _, _, err := st.PutOp(raw); err != nil {
			t.Fatal(err)
		}
		prev = h[:]
	}

	// Prepare additional ops, including one whose physical time creates a future-op
	// boundary so concurrent StateDigest callers observe distinct *oplog.State values.
	const extra = 32
	extraOps := make([][]byte, extra)
	for i := range extra {
		seq++
		ts := int64(12_000 + i*100)
		if i == extra/2 {
			ts = 20_000 + oplog.MaxFutureMs + 50_000
		}
		raw, h := f.makeOp(t, f.admin, 1, seq, prev, ts, fmt.Sprintf("u-%d", i%10), fmt.Sprintf("val-%d", i))
		extraOps[i] = raw
		prev = h[:]
	}

	// Warm caches before launching concurrent readers and writer.
	warmNow := hlc.New(20_000, 0)
	if _, err := st.OpsDigest(); err != nil {
		t.Fatal(err)
	}
	if _, err := st.StateDigest(warmNow); err != nil {
		t.Fatal(err)
	}

	var wg gosync.WaitGroup
	errCh := make(chan error, 16)
	done := make(chan struct{})

	// Writer continuously invalidates both caches with new ops and duplicates.
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer close(done)
		for i, raw := range extraOps {
			if i%2 == 0 {
				if _, _, err := st.PutOp(raw); err != nil {
					errCh <- fmt.Errorf("PutOp[%d]: %w", i, err)
					return
				}
			} else {
				if _, err := st.IngestOp(f.netID, raw); err != nil {
					errCh <- fmt.Errorf("IngestOp[%d]: %w", i, err)
					return
				}
			}
			// Re-ingest duplicate to exercise no-op path.
			if i%4 == 0 {
				if _, _, err := st.PutOp(raw); err != nil {
					errCh <- fmt.Errorf("PutOp dup[%d]: %w", i, err)
					return
				}
			}
		}
	}()

	// Readers call OpsDigest and StateDigest across both sides of the future-op window.
	futureNow := hlc.New(20_000+oplog.MaxFutureMs+60_000, 0)
	for g := range 8 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; ; i++ {
				select {
				case <-done:
					return
				default:
				}
				if _, err := st.OpsDigest(); err != nil {
					errCh <- fmt.Errorf("reader %d OpsDigest: %w", id, err)
					return
				}
				now := warmNow
				if (id+i)%3 == 0 {
					now = futureNow
				}
				if _, err := st.StateDigest(now); err != nil {
					errCh <- fmt.Errorf("reader %d StateDigest: %w", id, err)
					return
				}
				if _, err := st.OplogStateSnapshot(now); err != nil {
					errCh <- fmt.Errorf("reader %d OplogStateSnapshot: %w", id, err)
					return
				}
			}
		}(g)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	// Verify steady-state parallel reads all return the exact expected digests.
	entries, err := st.OpDigestEntries()
	if err != nil {
		t.Fatal(err)
	}
	wantOpsDig, err := OpsDigest(entries)
	if err != nil {
		t.Fatal(err)
	}
	_, wantWarmStateDig := uncachedEval(t, st, warmNow)
	_, wantFutureStateDig := uncachedEval(t, st, futureNow)

	errCh = make(chan error, 8)
	for g := range 8 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := range 200 {
				gotOps, err := st.OpsDigest()
				if err != nil {
					errCh <- err
					return
				}
				if gotOps != wantOpsDig {
					errCh <- fmt.Errorf("OpsDigest = %x, want %x", gotOps, wantOpsDig)
					return
				}
				now := warmNow
				want := wantWarmStateDig
				if (id+i)%2 == 1 {
					now = futureNow
					want = wantFutureStateDig
				}
				gotState, err := st.StateDigest(now)
				if err != nil {
					errCh <- err
					return
				}
				if gotState != want {
					errCh <- fmt.Errorf("StateDigest(%d) = %x, want %x", now, gotState, want)
					return
				}
			}
		}(g)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
}

func BenchmarkMemStoreOpsDigestParallel(b *testing.B) {
	st, _ := populateBenchmarkStore(b, 1000, 1000)
	want, err := st.OpsDigest()
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			got, err := st.OpsDigest()
			if err != nil {
				b.Fatal(err)
			}
			if got != want {
				b.Fatalf("OpsDigest = %x, want %x", got, want)
			}
		}
	})
}

func BenchmarkMemStoreStateDigestParallel(b *testing.B) {
	st, now := populateBenchmarkStore(b, 1000, 1000)
	want, err := st.StateDigest(now)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			got, err := st.StateDigest(now)
			if err != nil {
				b.Fatal(err)
			}
			if got != want {
				b.Fatalf("StateDigest = %x, want %x", got, want)
			}
		}
	})
}

// BenchmarkMemStoreStateDigestContention measures parallel read throughput
// (OpsDigest + OpCount) while StateDigest repeatedly recomputes the digest of a
// 1,000-entity materialized state.
func BenchmarkMemStoreStateDigestContention(b *testing.B) {
	st, now := populateBenchmarkStore(b, 1000, 1000)
	wantOps, err := st.OpsDigest()
	if err != nil {
		b.Fatal(err)
	}
	wantState, err := st.StateDigest(now)
	if err != nil {
		b.Fatal(err)
	}

	done := make(chan struct{})
	var wg gosync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-done:
				return
			default:
			}
			st.mu.Lock()
			st.cachedStateDigestOK = false
			st.mu.Unlock()
			got, err := st.StateDigest(now)
			if err != nil {
				b.Error(err)
				return
			}
			if got != wantState {
				b.Errorf("StateDigest = %x, want %x", got, wantState)
				return
			}
		}
	}()

	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			got, err := st.OpsDigest()
			if err != nil {
				b.Fatal(err)
			}
			if got != wantOps {
				b.Fatalf("OpsDigest = %x, want %x", got, wantOps)
			}
			_ = st.OpCount()
		}
	})
	b.StopTimer()
	close(done)
	wg.Wait()
}

// Both concurrent batches contain the same operations in opposite orders.
// Readers can observe either complete batch, never an intermediate frontier.
func TestConcurrentBatchAndPrefixDigests(t *testing.T) {
	f := newTestFixture(t)
	st := f.loadStore(t)
	const count = 64
	ops, _ := makeChainOps(t, f, f.admin, 1, 1, nil, count, "batch")
	reversed := slices.Clone(ops)
	slices.Reverse(reversed)
	limits := []AuthorPrefixLimit{{Key: f.adminKID, Incarnation: 1, MaxSeq: count}}
	now := hlc.New(200_000, 0)
	before, err := st.OplogStateSnapshot(now)
	if err != nil {
		t.Fatal(err)
	}
	start := make(chan struct{})
	var wg gosync.WaitGroup
	added := make(chan int, 2)
	for _, batch := range [][][]byte{ops, reversed} {
		wg.Go(func() {
			<-start
			results, err := st.IngestOps(f.netID, batch)
			if err != nil {
				t.Error(err)
				return
			}
			n := 0
			for _, r := range results {
				if r.Added {
					n++
				}
			}
			added <- n
		})
	}
	for range 4 {
		wg.Go(func() {
			<-start
			for range 100 {
				_, n, ok := st.PrefixOpsDigest(limits)
				if !ok || (n != 0 && n != count) {
					t.Errorf("partial prefix digest: %d, ok=%t", n, ok)
					return
				}
				af, n, ok := st.AuthorPrefixFrontier(f.adminKID, 1, count)
				if ok && (n != count || af.ContiguousSeq != count) {
					t.Errorf("partial author frontier: %d/%d", af.ContiguousSeq, n)
					return
				}
				snap, err := st.OplogStateSnapshot(now)
				if err != nil || (len(snap.Entities) != 0 && len(snap.Entities) != count) {
					t.Errorf("partial snapshot or error: %v", err)
					return
				}
				runtime.Gosched()
			}
		})
	}
	close(start)
	wg.Wait()
	close(added)
	total := 0
	for n := range added {
		total += n
	}
	digest, n, ok := st.PrefixOpsDigest(limits)
	want, err := st.OpsDigest()
	if total != count || !ok || n != count || err != nil || digest != want || len(before.Entities) != 0 {
		t.Fatalf("batch mismatch: %d added, %d in prefix, err=%v", total, n, err)
	}
}
