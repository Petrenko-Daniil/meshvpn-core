package meshctl

import (
	"encoding/hex"
	"path/filepath"
	"testing"

	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
)

func TestEvalStateUsesCurrentTimeForReplicatedRevocation(t *testing.T) {
	const base = int64(1700000000000)
	dir := filepath.Join(t.TempDir(), "state")
	_, _, _, device, _ := setupExportTestNetwork(t, dir, base)
	id, err := hex.DecodeString(device)
	if err != nil {
		t.Fatal(err)
	}
	later := base + 3600000
	if _, _, err := runCLI(t, later, nil, "--state-dir", dir, "--offline", "device", "revoke", "--id", device); err != nil {
		t.Fatal(err)
	}
	// Model a replica that has received this op but has not signed since base.
	now := base
	w, err := OpenWorkspace(dir, func() int64 { return now }, nil)
	if err != nil {
		t.Fatal(err)
	}
	w.HLC = hlc.NewClock(w.Now, hlc.WithStart(hlc.New(base, 0)))
	key := oplog.EntityKey{Type: oplog.EntityDevice, ID: string(id)}
	check := func(want bool) {
		t.Helper()
		last := w.HLC.Last()
		_, _, st, err := w.EvalState()
		if err != nil {
			t.Fatal(err)
		}
		if st.Revoked[key] != want || w.HLC.Last() != last {
			t.Fatalf("revoked=%v, want %v, HLC %v -> %v", st.Revoked[key], want, last, w.HLC.Last())
		}
	}
	check(false)
	now = later
	check(true)
	now = base
	w.HLC = hlc.NewClock(w.Now, hlc.WithStart(hlc.New(later, 0)))
	check(true)
}
