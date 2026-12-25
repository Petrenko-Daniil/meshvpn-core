package meshctl

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"meshvpn.local/core/cbor"
	"meshvpn.local/core/oplog"
)

func TestExternalGenerationsCountsAbsentSecretGenAsZero(t *testing.T) {
	// A resource and a seat without secret_gen are generation 0, not "no data".
	st := &oplog.State{Entities: map[oplog.EntityKey]map[uint64]cbor.RawMessage{
		{Type: oplog.EntityResource, ID: "res"}:   {},
		{Type: oplog.EntitySeatLease, ID: "seat"}: {},
	}}
	if previous, stale := externalGenerations(st, 1); !previous || stale {
		t.Fatalf("gen 1: previous=%v stale=%v, want previous only", previous, stale)
	}
	if previous, stale := externalGenerations(st, 2); previous || !stale {
		t.Fatalf("gen 2: previous=%v stale=%v, want stale only", previous, stale)
	}
	// Entities of other types never count.
	st.Entities = map[oplog.EntityKey]map[uint64]cbor.RawMessage{{Type: oplog.EntityUser, ID: "u"}: {}}
	if previous, stale := externalGenerations(st, 2); previous || stale {
		t.Fatal("non-source entity counted as external data")
	}
}

func TestRotationGraceWindowNeedsForce(t *testing.T) {
	dir, _ := initKeysTestState(t)
	now := int64(1_700_000_010_000)
	rotate := func(extra ...string) error {
		t.Helper()
		now += 1000
		args := append([]string{"--state-dir", dir, "--offline", "authority", "secrets", "rotate"}, extra...)
		_, _, err := runCLI(t, now, nil, args...)
		return err
	}
	gen := func() uint64 {
		t.Helper()
		w, err := OpenWorkspace(dir, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		return w.Config.Rotation.SecretGen
	}
	if err := rotate("--grace-sec", "3600"); err != nil || gen() != 1 {
		t.Fatalf("first rotation: gen=%d err=%v", gen(), err)
	}
	// A retry after a failed export must not silently drop generation 1.
	err := rotate()
	if err == nil || !strings.Contains(err.Error(), "still in its grace window") || !strings.Contains(err.Error(), "--force") {
		t.Fatalf("rotation during grace: err=%v", err)
	}
	if gen() != 1 {
		t.Fatal("refused rotation changed the generation")
	}
	if err := rotate("--force"); err != nil || gen() != 2 {
		t.Fatalf("forced rotation: gen=%d err=%v", gen(), err)
	}
}

func TestRotationSecretGenFlag(t *testing.T) {
	dir, _ := initKeysTestState(t)
	now := int64(1_700_000_010_000)
	rotate := func(extra ...string) error {
		t.Helper()
		now += 1000
		args := append([]string{"--state-dir", dir, "--offline", "authority", "secrets", "rotate"}, extra...)
		_, _, err := runCLI(t, now, nil, args...)
		return err
	}
	gen := func() uint64 {
		t.Helper()
		w, err := OpenWorkspace(dir, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		return w.Config.Rotation.SecretGen
	}
	if err := rotate("--secret-gen", "0"); err == nil || gen() != 0 {
		t.Fatalf("generation 0 accepted: err=%v gen=%d", err, gen())
	}
	if err := rotate("--secret-gen", "7"); err != nil || gen() != 7 {
		t.Fatalf("explicit generation: gen=%d err=%v", gen(), err)
	}
	if err := rotate("--secret-gen", "7"); err == nil || gen() != 7 {
		t.Fatalf("reused generation accepted: err=%v gen=%d", err, gen())
	}
	if err := rotate("--secret-gen", "3"); err == nil || gen() != 7 {
		t.Fatalf("lower generation accepted: err=%v gen=%d", err, gen())
	}
	if err := rotate("--secret-gen", "9223372036854775808"); err == nil || gen() != 7 {
		t.Fatalf("out-of-range generation accepted: err=%v gen=%d", err, gen())
	}
	if err := rotate(); err != nil || gen() != 8 {
		t.Fatalf("default increment: gen=%d err=%v", gen(), err)
	}
}

func TestStateLockExcludesOtherHolders(t *testing.T) {
	dir := t.TempDir()
	unlock, err := lockStateDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	acquired := make(chan func(), 1)
	go func() {
		u, err := lockStateDir(dir)
		if err != nil {
			t.Error(err)
		}
		acquired <- u
	}()
	select {
	case <-acquired:
		t.Fatal("second holder acquired the state lock while it was held")
	case <-time.After(200 * time.Millisecond):
	}
	unlock()
	u := <-acquired
	u()
	if _, err := os.Stat(filepath.Join(dir, stateLockName)); err != nil {
		t.Fatal("lock file missing")
	}
}
