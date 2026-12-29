package sync

import (
	"encoding/hex"
	"testing"

	"meshvpn.local/core/chain"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
)

func TestPinnedStoreRetainsEvidenceAcrossRestart(t *testing.T) {
	f := newTestFixture(t)
	db := newTestMemStorage()
	open := func() *MemStore {
		t.Helper()
		s, err := OpenStorageStore(db)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	st := open()
	if _, err := st.AddAUMsAtomic(f.aumRaw); err != nil {
		t.Fatal(err)
	}
	remove := func(prev chain.Hash, mode chain.RevokeMode) chain.Hash {
		t.Helper()
		a := &chain.AUM{Version: 1, Kind: chain.KindRemoveKey, Prev: prev[:],
			KeyID: f.adminKID[:], Revoke: &chain.RevokeSpec{Mode: mode}}
		if err := a.Sign(f.root); err != nil {
			t.Fatal(err)
		}
		raw, err := a.Encode()
		if err != nil {
			t.Fatal(err)
		}
		_, h, err := st.AddAUM(raw)
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	now := hlc.New(2000, 0)
	retired := remove(f.head, chain.RevokeForward)
	approved, good := f.makeOp(t, f.admin, 1, 1, nil, 1000, "approved", "kept")
	attack, bad := f.makeOp(t, f.admin, 1, 1, nil, 1000, "forged", "substitute")
	dep, _ := f.makeOp(t, f.admin2, 1, 1, nil, 1100, "dependent", "requires substitute", bad[:])
	for _, raw := range [][]byte{dep, attack} {
		if result, err := st.IngestOp(f.netID, raw); err != nil || !result.Added {
			t.Fatalf("ingest: %+v, %v", result, err)
		}
	}
	check := func(want ...string) {
		t.Helper()
		state, err := st.OplogStateSnapshot(now)
		if err != nil || len(state.Entities) != len(want) {
			t.Fatalf("state = %+v, %v, want %v", state, err, want)
		}
		for _, id := range want {
			if _, ok := state.Entities[oplog.EntityKey{Type: oplog.EntityUser, ID: id}]; !ok {
				t.Fatalf("missing %s", id)
			}
		}
		_, wantDigest := uncachedEval(t, st, now)
		if got, err := st.StateDigest(now); err != nil || got != wantDigest {
			t.Fatalf("stale digest %x, %v, want %x", got, err, wantDigest)
		}
	}
	check("forged", "dependent") // prime the draft caches at the same head
	cp := chain.TrustedCheckpoint{NetworkID: f.netID, Head: retired, CoveredOps: []chain.Hash{good}}
	if err := st.Pin(cp); err != nil {
		t.Fatal(err)
	}
	check()
	if !st.HasOp(bad) || st.SignerStatus(f.head, f.adminKID) != chain.StatusRevokedForward {
		t.Fatal("lost evidence or failed to enforce the removal")
	}
	st = open()
	check()
	late, err := st.SubmitAndCommitOp(f.netID, nil, approved, now)
	if err != nil || late.Status != SubmitAccepted {
		t.Fatalf("late approved copy: %+v, %v", late, err)
	}
	fresh, _ := f.makeOp(t, f.admin, 2, 1, nil, 800, "forged", "new incarnation")
	result, err := st.SubmitAndCommitOp(f.netID, nil, fresh, now)
	if err != nil || result.Status != SubmitStored || result.Reason != "author_revoked" {
		t.Fatalf("backdated submission: %+v, %v", result, err)
	}
	check("approved")
	if err := st.Pin(chain.TrustedCheckpoint{NetworkID: f.netID, Head: f.head, CoveredOps: cp.CoveredOps}); err == nil {
		t.Fatal("accepted rollback after restart")
	}
	st = open()
	check("approved")

	// Losing the referenced AUM must not silently reopen in draft mode.
	key := "aum/" + hex.EncodeToString(retired[:])
	raw, _ := db.Get(key)
	db.Delete(key)
	if reopened, err := OpenStorageStore(db); err == nil || reopened != nil {
		t.Fatal("opened without checkpoint history")
	}
	db.Put(key, raw)
	remove(retired, chain.RevokeFull)
	check()
}

func TestPinnedStoreRejectsCorruptCheckpoint(t *testing.T) {
	db := newTestMemStorage()
	db.Put(localPinKey, []byte{0xa0})
	if st, err := OpenStorageStore(db); err == nil || st != nil {
		t.Fatal("corrupt local pin allowed an unpinned restart")
	}
}
