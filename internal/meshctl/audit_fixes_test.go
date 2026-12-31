package meshctl

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"meshvpn.local/core/crypto"
	"meshvpn.local/core/oplog"
)

// TestDeviceAddNeverReusesRetiredSlot: credentials do not depend on
// device_id, so a new device must not take the (d, c_d) of a revoked
// device of the same user.
func TestDeviceAddNeverReusesRetiredSlot(t *testing.T) {
	nowMs := int64(1_700_000_000_000)
	stateDir := filepath.Join(t.TempDir(), "state")
	_, _, userIDHex, devIDHex, _ := setupExportTestNetwork(t, stateDir, nowMs)
	nowMs += 10_000
	if _, errOut, err := runCLI(t, nowMs, nil, "--state-dir", stateDir, "--offline", "device", "revoke", "--id", devIDHex); err != nil {
		t.Fatalf("revoke: %v\n%s", err, errOut)
	}
	add := func(extra ...string) (uint64, error) {
		t.Helper()
		nowMs += 1000
		_, pub, _ := crypto.GenerateBoxKey(rand.Reader)
		args := append([]string{"--state-dir", stateDir, "--json", "--offline", "device", "add",
			"--user", userIDHex, "--box-key", hex.EncodeToString(pub[:])}, extra...)
		out, errOut, err := runCLI(t, nowMs, nil, args...)
		if err != nil {
			return 0, err
		}
		var resp struct {
			Slot uint64 `json:"slot"`
		}
		if err := json.Unmarshal([]byte(out), &resp); err != nil {
			t.Fatalf("device add output %q (%s): %v", out, errOut, err)
		}
		return resp.Slot, nil
	}

	if slot, err := add(); err != nil || slot == 0 {
		t.Fatalf("auto slot = %d (%v): reuses the revoked device's slot 0", slot, err)
	}
	if _, err := add("--slot", "0"); err == nil || !strings.Contains(err.Error(), "retired") {
		t.Fatalf("explicit --slot 0 --slot-gen 0 of a revoked device: %v", err)
	}
	if _, err := add("--slot", "0", "--slot-gen", "1", "--slot-grace", "60"); err == nil || !strings.Contains(err.Error(), "retired") {
		t.Fatalf("--slot-grace that reopens the revoked c_d: %v", err)
	}
	if slot, err := add("--slot", "0", "--slot-gen", "1"); err != nil || slot != 0 {
		t.Fatalf("--slot 0 --slot-gen 1: slot %d, %v", slot, err)
	}
	if _, err := add("--slot", "0", "--slot-gen", "2"); err == nil || !strings.Contains(err.Error(), "already used") {
		t.Fatalf("--slot of a live device: %v", err)
	}
}

func TestEditsPreserveSuspensionAndGeneration(t *testing.T) {
	now := int64(1_700_000_000_000)
	dir := filepath.Join(t.TempDir(), "state")
	_, _, user, device, _ := setupExportTestNetwork(t, dir, now)
	now += 10_000
	run := func(args ...string) error {
		now += 1000
		_, _, err := runCLI(t, now, nil, append([]string{"--state-dir", dir, "--offline"}, args...)...)
		return err
	}
	userArgs := []string{"user", "add", "--id", user, "--name", "edited"}
	deviceArgs := []string{"device", "add", "--id", device, "--user", user, "--slot", "0", "--manual"}
	if err := run(append(userArgs, "--status", "suspended", "--cred-gen", "2")...); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		deviceArgs,
		append(deviceArgs, "--slot-gen", "1", "--slot-grace", "600"),
		{"device", "add", "--id", device, "--user", user, "--slot", "0", "--box-key", strings.Repeat("12", 32)},
	} {
		if err := run(args...); err == nil || !strings.Contains(err.Error(), "recipient") {
			t.Fatalf("changed recipient without retiring the old credentials: %v", err)
		}
	}
	if err := run(append(deviceArgs, "--slot-gen", "3")...); err != nil {
		t.Fatal(err)
	}
	if err := run(userArgs...); err != nil {
		t.Fatal(err)
	}
	// A label edit without an explicit slot must not move the device.
	if err := run("device", "add", "--id", device, "--user", user, "--manual", "--label", "edited"); err != nil {
		t.Fatal(err)
	}
	w, err := OpenWorkspace(dir, func() int64 { return now }, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, _, state, err := w.EvalState()
	if err != nil {
		t.Fatal(err)
	}
	uid, _ := hex.DecodeString(user)
	did, _ := hex.DecodeString(device)
	u := state.Entities[oplog.EntityKey{Type: oplog.EntityUser, ID: string(uid)}]
	d := state.Entities[oplog.EntityKey{Type: oplog.EntityDevice, ID: string(did)}]
	if fieldUintOr(d, oplog.DeviceSlot, 1) != 0 || len(state.RetiredSlots[string(did)]) != 0 {
		t.Error("metadata edit moved the device to another slot")
	}
	if fieldUintOr(u, oplog.UserStatus, 0) != UserStatusSuspended || fieldUintOr(u, oplog.UserCredGen, 0) != 2 || fieldUintOr(d, oplog.DeviceSlotGen, 0) != 3 {
		t.Error("metadata edit rolled back access controls")
	}
	for _, args := range [][]string{
		append(userArgs, "--cred-gen", "1"),
		append(userArgs, "--cred-gen", "2", "--cred-grace", "600"),
		append(deviceArgs, "--slot-gen", "0"),
		append(deviceArgs, "--slot-gen", "3", "--slot-grace", "600"),
	} {
		if err := run(args...); err == nil {
			t.Errorf("allowed credential rollback or grace restart: %v", args)
		}
	}
}
