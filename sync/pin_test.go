package sync

import (
	"bytes"
	"encoding/hex"
	"errors"
	"testing"

	"meshvpn.local/core/cbor"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/env"
)

func pinBytes(t *testing.T, network, head chain.Hash) []byte {
	t.Helper()
	raw, err := cbor.Marshal(chain.TrustedCheckpoint{NetworkID: network, Head: head})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func openReplica(t *testing.T, db env.Storage) *MemStore {
	t.Helper()
	st, err := OpenStorageStore(db)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func refuseReplica(t *testing.T, db env.Storage) {
	t.Helper()
	if st, err := OpenStorageStore(db); err == nil || st != nil {
		t.Fatal("expected startup to fail without returning a store")
	}
}

func TestAuthorityPinConflictAndRestart(t *testing.T) {
	f := newTestFixture(t)
	db := newTestMemStorage()
	st := openReplica(t, db)
	hashes, err := st.AddAUMsAtomic(f.aumRaw)
	if err != nil {
		t.Fatal(err)
	}
	// A removal beats the last AddKey at the same weight.
	fork := &chain.AUM{Version: 1, Kind: chain.KindRemoveKey, Prev: hashes[2][:],
		KeyID: f.adminKID[:], Revoke: &chain.RevokeSpec{Mode: chain.RevokeFull}}
	if err := fork.Sign(f.root); err != nil {
		t.Fatal(err)
	}
	raw, err := fork.Encode()
	if err != nil {
		t.Fatal(err)
	}
	forkHead, _ := fork.Hash()
	pin := pinBytes(t, f.netID, f.head)
	// The fork arrives first: without a pin it wins, and the pin undoes it.
	if _, err := st.AddAUMsAtomic([][]byte{raw}); err != nil {
		t.Fatal(err)
	}
	if got, _ := st.ChainHead(); got != forkHead {
		t.Fatal("fork must win without a pin")
	}
	unpinned := st
	db.Put(ChainPinKey, pin)
	st = openReplica(t, db)
	// Identical replicated records can now yield different authorizations.
	tr := &directTransport{peers: map[env.NodeID]*Authority{
		"old": NewAuthority(AuthorityConfig{NetworkID: f.netID, Store: unpinned}),
	}}
	if r := syncRound(f, st, nil, tr, "old"); r.Err != nil || r.Converged || r.PeerHead != forkHead {
		t.Fatalf("sync against unpinned fork = %+v", r)
	}
	if _, err := st.AddAUMsAtomic([][]byte{raw}); err != nil {
		t.Fatal(err)
	}
	for _, replica := range []*MemStore{st, openReplica(t, db)} {
		a := NewAuthority(AuthorityConfig{Store: replica, NetworkID: f.netID})
		if got := a.Health(Caller{Role: CallerAdmin}).ChainHead; !bytes.Equal(got, f.head[:]) {
			t.Fatalf("authority selected %x", got)
		}
		if replica.SignerStatus(forkHead, f.adminKID) != chain.StatusUnknownTrustHead {
			t.Fatal("losing branch authorized")
		}
	}
	for _, bad := range [][]byte{
		pinBytes(t, f.netID, forkHead),
		pinBytes(t, f.netID, hashes[2]),
		pinBytes(t, chain.Hash{1}, f.head),
		pinBytes(t, f.netID, chain.Hash{2}),
		{0xa0}, nil,
	} {
		db.Put(ChainPinKey, bad)
		refuseReplica(t, db)
		if saved, _ := db.Get(localPinKey); !bytes.Equal(saved, pin) {
			t.Fatal("failed admission replaced the installed pin")
		}
	}
	db.Delete(ChainPinKey)
	refuseReplica(t, db)
	db.Put(ChainPinKey, pin)
	db.Delete(localPinKey)
	db.Delete(ChainPinKey)
	if got, _ := openReplica(t, db).ChainHead(); got != forkHead {
		t.Fatal("unpinned replica should use ordinary fork choice")
	}
}

type pinSyncFailure struct{ env.Storage }

func (pinSyncFailure) Sync() error { return errors.New("uncertain write") }

func TestPinRestoreAndAdvance(t *testing.T) {
	f := newTestFixture(t)
	db := newTestMemStorage()
	hashes, err := openReplica(t, db).AddAUMsAtomic(f.aumRaw)
	if err != nil {
		t.Fatal(err)
	}
	db.Put(ChainPinKey, pinBytes(t, f.netID, hashes[1]))
	refuseReplica(t, pinSyncFailure{db})
	if got, ok := openReplica(t, db).PinnedHead(); !ok || got != hashes[1] {
		t.Fatal("pin not recovered")
	}
	pin := pinBytes(t, f.netID, f.head)
	db.Put(ChainPinKey, pin)
	if got, ok := openReplica(t, db).PinnedHead(); !ok || got != f.head {
		t.Fatal("pin did not advance")
	}
	db.Put(localPinKey, []byte{0xa0})
	refuseReplica(t, db)
	db.Delete(localPinKey)
	if got, ok := openReplica(t, db).PinnedHead(); !ok || got != f.head {
		t.Fatal("did not reinstall pin from independent configuration")
	}
	db.Delete("aum/" + hex.EncodeToString(f.head[:]))
	refuseReplica(t, db)
	empty := newTestMemStorage()
	empty.Put(ChainPinKey, pin)
	refuseReplica(t, empty)
}

func TestReloadCannotSkipUnreadableRecord(t *testing.T) {
	db := newTestMemStorage()
	db.Put("op/unreadable", nil)
	refuseReplica(t, unreadableOp{db})
}

type unreadableOp struct{ env.Storage }

func (s unreadableOp) Get(key string) ([]byte, bool) {
	if key == "op/unreadable" {
		return nil, false
	}
	return s.Storage.Get(key)
}
