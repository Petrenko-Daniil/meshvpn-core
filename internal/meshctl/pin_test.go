package meshctl

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"meshvpn.local/core/chain"
	"meshvpn.local/core/sync"
)

func TestManualPin(t *testing.T) {
	dir, admin := initKeysTestState(t)
	const now = 1_700_000_001_000
	run := func(args ...string) string {
		t.Helper()
		out, stderr, err := runCLI(t, now, nil, append([]string{"--state-dir", dir, "--no-passphrase", "--json"}, args...)...)
		if err != nil {
			t.Fatalf("%v: %v %s", args, err, stderr)
		}
		return out
	}
	before := chainHeadOf(t, dir, now)
	run("key", "revoke", "--id", admin)
	want := chainHeadOf(t, dir, now)
	var result struct {
		Head string `json:"chain_head"`
		File string `json:"file"`
	}
	if err := json.Unmarshal([]byte(run("pin")), &result); err != nil || result.Head != want {
		t.Fatalf("pin = %+v, %v", result, err)
	}
	run("pin")
	w, err := OpenWorkspace(dir, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	ch, err := w.Chain()
	if err != nil {
		t.Fatal(err)
	}
	head, ok := ch.PinnedHead()
	if !ok || head.String() != want {
		t.Fatal("workspace rebuild lost pin")
	}
	// Simulate copying just the file to an already synced authority.
	db := newFileStorage(t.TempDir())
	st, err := sync.OpenStorageStore(db)
	if err != nil {
		t.Fatal(err)
	}
	path, err := w.Store.ChainPath(head)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddAUMsAtomic(path); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(result.File)
	if err != nil {
		t.Fatal(err)
	}
	db.Put(sync.ChainPinKey, raw)
	if err := db.Sync(); err != nil {
		t.Fatal(err)
	}
	st, err = sync.OpenStorageStore(db)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := st.PinnedHead(); !ok || got != head {
		t.Fatal("authority did not install the operator's pin")
	}
	kid, _ := hex.DecodeString(admin)
	if st.SignerStatus(head, chain.KeyID(kid)) != chain.StatusNotAuthorized {
		t.Fatal("revoked admin authorized at pin")
	}
	parent, _ := hex.DecodeString(before)
	if st.SignerStatus(chain.Hash(parent), chain.KeyID(kid)) != chain.StatusValid {
		t.Fatal("pin changed historical forward-revocation semantics")
	}
}
