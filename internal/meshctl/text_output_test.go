package meshctl

import (
	"encoding/json"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Hashes in text output are plain 64-hex, the same strings as in --json
// output; crypto.Hash implements Stringer, so "%x" on it printed the hex of
// the hex string (128 chars). Found in the MVP acceptance run (issue #6).
func TestTextOutputHashesAreSingleHex(t *testing.T) {
	nowMs := int64(1_700_000_000_000)
	dir := t.TempDir()
	jsonDir, textDir := filepath.Join(dir, "json"), filepath.Join(dir, "text")

	out, errOut, err := runCLI(t, nowMs, nil, "--state-dir", jsonDir, "--json", "init", "--name", "n", "--no-passphrase")
	if err != nil {
		t.Fatalf("init --json: %v\n%s", err, errOut)
	}
	var info struct {
		NetworkID string `json:"network_id"`
	}
	if err := json.Unmarshal([]byte(out), &info); err != nil || len(info.NetworkID) != 64 {
		t.Fatalf("init json network_id = %q (%v)", info.NetworkID, err)
	}

	out, errOut, err = runCLI(t, nowMs, nil, "--state-dir", textDir, "init", "--name", "n", "--no-passphrase")
	if err != nil {
		t.Fatalf("init: %v\n%s", err, errOut)
	}
	m := regexp.MustCompile(`network_id:\s+(\S+)`).FindStringSubmatch(out)
	if m == nil || len(m[1]) != 64 {
		t.Fatalf("init text network_id = %v, want 64 hex chars\n%s", m, out)
	}

	nowMs += 1000
	out, errOut, err = runCLI(t, nowMs, nil, "--state-dir", textDir, "--offline",
		"profile", "add", "--id", "p", "--protocol", "vless", "--param", "security=reality", "--param", "sni=www.example.com")
	if err != nil {
		t.Fatalf("profile add: %v\n%s", err, errOut)
	}
	op := regexp.MustCompile(`^op ([0-9a-f]+): stored locally`).FindStringSubmatch(strings.TrimSpace(out))
	if op == nil || len(op[1]) != 64 {
		t.Fatalf("offline op line = %q, want a 64-hex op hash", out)
	}

	out, errOut, err = runCLI(t, nowMs, nil, "--state-dir", textDir, "--offline", "status")
	if err != nil {
		t.Fatalf("status: %v\n%s", err, errOut)
	}
	if !strings.Contains(out, "("+m[1]+")") {
		t.Fatalf("status network line does not carry the network_id %s:\n%s", m[1], out)
	}
	for _, f := range regexp.MustCompile(`(chain_head|ops_digest)=([0-9a-f]+)`).FindAllStringSubmatch(out, -1) {
		if len(f[2]) != 64 {
			t.Fatalf("status %s has %d hex chars, want 64:\n%s", f[1], len(f[2]), out)
		}
	}
}
