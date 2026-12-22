package meshctl

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestCLIUsabilityFlagsAndHints(t *testing.T) {
	nowMs := int64(1_700_000_000_000)
	dir := t.TempDir()
	stateDir := filepath.Join(dir, "state")

	// init with unpinned authority warns on stderr.
	_, errOut, err := runCLI(t, nowMs, nil,
		"--state-dir", stateDir, "init", "--offline", "--name", "usable",
		"--authority", "https://192.0.2.10:8443", "--no-passphrase")
	if err != nil {
		t.Fatalf("init: %v\n%s", err, errOut)
	}
	if !strings.Contains(errOut, "WARNING: authority https://192.0.2.10:8443 has no pinned sign_key or node_id") {
		t.Fatalf("expected unpinned-authority warning from init, got:\n%s", errOut)
	}

	// authority add without pin warns on stderr.
	_, errOut, err = runCLI(t, nowMs, nil,
		"--state-dir", stateDir, "authority", "add", "--url", "https://192.0.2.11:8443")
	if err != nil {
		t.Fatalf("authority add: %v\n%s", err, errOut)
	}
	if !strings.Contains(errOut, "WARNING: authority https://192.0.2.11:8443 has no pinned sign_key or node_id") {
		t.Fatalf("expected unpinned-authority warning from authority add, got:\n%s", errOut)
	}
	if _, _, err := runCLI(t, nowMs, nil,
		"--state-dir", stateDir, "authority", "remove", "--url", "https://192.0.2.11:8443"); err != nil {
		t.Fatalf("authority remove: %v", err)
	}

	// Missing flags give actionable next steps.
	if _, _, err := runCLI(t, nowMs, nil, "--state-dir", stateDir, "--offline", "device", "add", "--no-passphrase"); err == nil ||
		!strings.Contains(err.Error(), "meshctl user add") {
		t.Fatalf("device add missing --user: want hint to run user add, got %v", err)
	}
	if _, _, err := runCLI(t, nowMs, nil, "--state-dir", stateDir, "--offline", "device", "add", "--user", strings.Repeat("aa", 16)); err == nil ||
		!strings.Contains(err.Error(), "meshvpn keygen") || !strings.Contains(err.Error(), "--manual") {
		t.Fatalf("device add missing --box-key: want hint for keygen/--manual, got %v", err)
	}
	if _, _, err := runCLI(t, nowMs, nil, "--state-dir", stateDir, "--offline", "node", "add"); err == nil ||
		!strings.Contains(err.Error(), "meshd init-keys") {
		t.Fatalf("node add missing --sign-key: want hint for meshd init-keys, got %v", err)
	}
	if _, _, err := runCLI(t, nowMs, nil, "--state-dir", stateDir, "authority", "add"); err == nil ||
		!strings.Contains(err.Error(), "--url") {
		t.Fatalf("authority add missing --url: got %v", err)
	}
	if _, _, err := runCLI(t, nowMs, nil, "--state-dir", stateDir, "bundle", "export"); err == nil ||
		!strings.Contains(err.Error(), "device add") {
		t.Fatalf("bundle export missing --id: got %v", err)
	}
	if _, _, err := runCLI(t, nowMs, nil, "--state-dir", stateDir, "sub", "export"); err == nil ||
		!strings.Contains(err.Error(), "user add") {
		t.Fatalf("sub export missing --user: got %v", err)
	}

	// Text output of user add, device add, and node add includes created IDs.
	nowMs += 1000
	userOut, errOut, err := runCLI(t, nowMs, nil, "--state-dir", stateDir, "--offline", "user", "add", "--no-passphrase", "--name", "alice")
	if err != nil {
		t.Fatalf("user add: %v\n%s", err, errOut)
	}
	um := regexp.MustCompile(`user_id:\s+([0-9a-f]{32})`).FindStringSubmatch(userOut)
	if um == nil {
		t.Fatalf("user add text output missing 32-hex user_id:\n%s", userOut)
	}
	userIDHex := um[1]

	// device add accepts --no-passphrase consistently with init.
	nowMs += 1000
	boxKey := make([]byte, 32)
	if _, err := rand.Read(boxKey); err != nil {
		t.Fatal(err)
	}
	devOut, errOut, err := runCLI(t, nowMs, nil, "--state-dir", stateDir, "--offline",
		"device", "add", "--no-passphrase", "--user", userIDHex, "--kind", "linux", "--label", "laptop",
		"--box-key", hex.EncodeToString(boxKey))
	if err != nil {
		t.Fatalf("device add --no-passphrase: %v\n%s", err, errOut)
	}
	dm := regexp.MustCompile(`device_id:\s+([0-9a-f]{32})`).FindStringSubmatch(devOut)
	if dm == nil {
		t.Fatalf("device add text output missing 32-hex device_id:\n%s", devOut)
	}
	devIDHex := dm[1]

	// node add text output prints node_id.
	nowMs += 1000
	signPriv, _, err := GenerateEd25519Key(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signPub := signPriv.Public()
	nodeBox := make([]byte, 32)
	if _, err := rand.Read(nodeBox); err != nil {
		t.Fatal(err)
	}
	nodeOut, errOut, err := runCLI(t, nowMs, nil, "--state-dir", stateDir, "--offline",
		"node", "add", "--no-passphrase", "--sign-key", hex.EncodeToString(signPub[:]),
		"--box-key", hex.EncodeToString(nodeBox), "--role", "authority,entry,exit")
	if err != nil {
		t.Fatalf("node add: %v\n%s", err, errOut)
	}
	if !regexp.MustCompile(`node_id:\s+[0-9a-f]{64}`).MatchString(nodeOut) {
		t.Fatalf("node add text output missing 64-hex node_id:\n%s", nodeOut)
	}

	// device invite refuses unpinned authority unless --webpki is given, with actionable guidance.
	_, _, err = runCLI(t, nowMs, nil, "--state-dir", stateDir, "device", "invite", "--no-passphrase", "--device", devIDHex)
	if err == nil {
		t.Fatal("expected device invite to refuse unpinned authority")
	}
	for _, want := range []string{"has no pinned sign_key or node_id", "meshd init-keys", "--sign-key", "--authority", "--webpki"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("device invite error %q missing %q", err.Error(), want)
		}
	}

	// --no-passphrase combined with --passphrase-file is rejected on non-init commands too.
	passFile := filepath.Join(dir, "pass.txt")
	if err := os.WriteFile(passFile, []byte("test-pass\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := runCLI(t, nowMs, nil, "--state-dir", stateDir, "--offline",
		"device", "add", "--no-passphrase", "--passphrase-file", passFile,
		"--user", userIDHex, "--manual"); err == nil || !strings.Contains(err.Error(), "cannot be combined") {
		t.Fatalf("device add --no-passphrase --passphrase-file: want conflict error, got %v", err)
	}

	// --no-passphrase ignores MESHCTL_PASSPHRASE and fails cleanly on encrypted keys.
	encDir := filepath.Join(dir, "enc")
	if _, errOut, err := runCLI(t, nowMs, nil, "--state-dir", encDir, "--passphrase-file", passFile, "init", "--offline", "--name", "enc"); err != nil {
		t.Fatalf("encrypted init: %v\n%s", err, errOut)
	}
	t.Setenv("MESHCTL_PASSPHRASE", "test-pass")
	_, _, encErr := runCLI(t, nowMs, nil, "--state-dir", encDir, "--offline", "user", "add", "--no-passphrase", "--name", "bob")
	if !errors.Is(encErr, ErrPassphraseRequired) {
		t.Fatalf("expected ErrPassphraseRequired with --no-passphrase on encrypted state, got %v", encErr)
	}
	if !strings.Contains(encErr.Error(), "--passphrase-file") || !strings.Contains(encErr.Error(), "MESHCTL_PASSPHRASE") {
		t.Fatalf("ErrPassphraseRequired should explain what to pass, got %q", encErr.Error())
	}
}
