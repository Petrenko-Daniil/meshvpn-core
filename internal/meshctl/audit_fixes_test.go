package meshctl

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"meshvpn.local/core/crypto"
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
