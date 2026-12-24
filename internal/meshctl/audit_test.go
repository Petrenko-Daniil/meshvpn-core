package meshctl

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"meshvpn.local/core/creds"
	"meshvpn.local/core/extsub"
	"meshvpn.local/core/oplog"
)

func TestSecretFilesRefuseOverwriteAndMode0600(t *testing.T) {
	nowMs := int64(1_700_000_000_000)
	dir := t.TempDir()
	stateDir := filepath.Join(dir, "state")

	_, _, _, devIDHex, _ := setupExportTestNetwork(t, stateDir, nowMs)
	nowMs += 10_000

	w, err := OpenWorkspace(stateDir, func() int64 { return nowMs }, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	owner, err := LoadOwnerSecrets(stateDir, nil, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	ownerPath := filepath.Join(stateDir, "owner.key")
	origOwnerRaw, err := os.ReadFile(ownerPath) //nolint:gosec // G304: test temp file
	if err != nil {
		t.Fatal(err)
	}

	// SaveOwnerSecrets must refuse to overwrite an existing owner.key.
	if _, err := SaveOwnerSecrets(stateDir, rand.Reader, owner, nil, io.Discard); !errors.Is(err, os.ErrExist) {
		t.Fatalf("SaveOwnerSecrets overwrite: want os.ErrExist, got %v", err)
	}
	afterOwnerRaw, err := os.ReadFile(ownerPath) //nolint:gosec // G304: test temp file
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(origOwnerRaw, afterOwnerRaw) {
		t.Fatal("SaveOwnerSecrets modified existing owner.key on refusal")
	}

	// SaveAdminKey must refuse to overwrite an existing key file, including case-varied KeyID.
	adminRec, err := LoadAdminKey(stateDir, w.Config.ActiveAdmin, nil, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	adminPath := filepath.Join(stateDir, "keys", strings.ToLower(adminRec.KeyID)+".key")
	origAdminRaw, err := os.ReadFile(adminPath) //nolint:gosec // G304: test temp file
	if err != nil {
		t.Fatal(err)
	}
	upperRec := *adminRec
	upperRec.KeyID = strings.ToUpper(adminRec.KeyID)
	if _, err := SaveAdminKey(stateDir, rand.Reader, &upperRec, nil); !errors.Is(err, os.ErrExist) {
		t.Fatalf("SaveAdminKey uppercase overwrite: want os.ErrExist, got %v", err)
	}
	afterAdminRaw, err := os.ReadFile(adminPath) //nolint:gosec // G304: test temp file
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(origAdminRaw, afterAdminRaw) {
		t.Fatal("SaveAdminKey modified existing key file on refusal")
	}

	// SaveAdminKey with uppercase KeyID for a brand-new key must write lowercase so LoadAdminKey finds it.
	newPriv, newKID, err := GenerateEd25519Key(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	newPub := newPriv.Public()
	newKeyHex := hex.EncodeToString(newKID[:])
	newRec := &AdminKeyRecord{
		Version: 1,
		KeyID:   strings.ToUpper(newKeyHex),
		Role:    1,
		Weight:  10,
		Scopes:  DefaultAdminScopes,
		Label:   "upper-test",
		Public:  bytes.Clone(newPub[:]),
		Seed:    newPriv.Seed(),
	}
	savedPath, err := SaveAdminKey(stateDir, rand.Reader, newRec, nil)
	if err != nil {
		t.Fatalf("SaveAdminKey uppercase new key: %v", err)
	}
	if filepath.Base(savedPath) != newKeyHex+".key" {
		t.Fatalf("SaveAdminKey saved %s, want lowercase %s.key", filepath.Base(savedPath), newKeyHex)
	}
	assertMode0600(t, savedPath)
	if _, err := LoadAdminKey(stateDir, newKeyHex, nil, io.Discard); err != nil {
		t.Fatalf("LoadAdminKey failed for lowercase id after uppercase save: %v", err)
	}

	// Exported secret files (--out) must never overwrite existing files.
	sentinel := []byte("do-not-overwrite-sentinel\n")
	writeSentinel := func(name string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, sentinel, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	assertUnchanged := func(p string) {
		t.Helper()
		got, err := os.ReadFile(p) //nolint:gosec // G304: test temp file
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, sentinel) {
			t.Fatalf("%s was overwritten: got %q", p, got)
		}
	}

	secOut := writeSentinel("auth-secrets.json")
	if _, _, err := runCLI(t, nowMs, nil, "--state-dir", stateDir, "authority", "secrets", "export", "--out", secOut); !errors.Is(err, os.ErrExist) {
		t.Fatalf("authority secrets export overwrite: want os.ErrExist, got %v", err)
	}
	assertUnchanged(secOut)

	// Symlink target must also not be overwritten.
	t.Run("symlink_target_not_overwritten", func(t *testing.T) {
		linkTarget := writeSentinel("symlink-target.json")
		linkPath := filepath.Join(dir, "symlink.json")
		if err := os.Symlink(linkTarget, linkPath); err != nil {
			if runtime.GOOS == "windows" {
				t.Skipf("symlink creation unavailable on Windows: %v", err)
			}
			t.Fatal(err)
		}
		if _, _, err := runCLI(t, nowMs, nil, "--state-dir", stateDir, "authority", "secrets", "export", "--out", linkPath); !errors.Is(err, os.ErrExist) {
			t.Fatalf("authority secrets export symlink overwrite: want os.ErrExist, got %v", err)
		}
		assertUnchanged(linkTarget)
	})

	// Add an authority so invite can run.
	authPriv, _, err := GenerateEd25519Key(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	authPub := authPriv.Public()
	if _, errOut, err := runCLI(t, nowMs, nil, "--state-dir", stateDir,
		"authority", "add", "--url", "https://198.51.100.20:8443", "--sign-key", hex.EncodeToString(authPub[:])); err != nil {
		t.Fatalf("authority add: %v\n%s", err, errOut)
	}
	invOut := writeSentinel("invite.json")
	if _, _, err := runCLI(t, nowMs, nil, "--state-dir", stateDir, "device", "invite", "--device", devIDHex, "--out", invOut); !errors.Is(err, os.ErrExist) {
		t.Fatalf("device invite overwrite: want os.ErrExist, got %v", err)
	}
	assertUnchanged(invOut)

	// bundle export --out refusing overwrite must NOT bump BundleSeq.
	mock := &mockExporter{bundleOut: []byte("bundle-data"), subOut: []byte("sub-data")}
	bundleOut := writeSentinel("out.bundle")
	if _, _, err := runCLI(t, nowMs, mock, "--state-dir", stateDir, "bundle", "export", "--audience", "device", "--id", devIDHex, "--out", bundleOut); !errors.Is(err, os.ErrExist) {
		t.Fatalf("bundle export overwrite: want os.ErrExist, got %v", err)
	}
	assertUnchanged(bundleOut)
	wAfterBundle, err := OpenWorkspace(stateDir, func() int64 { return nowMs }, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if len(wAfterBundle.Config.BundleSeq) != 0 {
		t.Fatalf("BundleSeq mutated on failed bundle export write: %v", wAfterBundle.Config.BundleSeq)
	}

	subOut := writeSentinel("out.sub")
	userHex := strings.Repeat("00", 16)
	if _, _, err := runCLI(t, nowMs, mock, "--state-dir", stateDir, "sub", "export", "--user", userHex, "--out", subOut); !errors.Is(err, os.ErrExist) {
		t.Fatalf("sub export overwrite: want os.ErrExist, got %v", err)
	}
	assertUnchanged(subOut)

	// Ensure no leftover .tmp-* files exist.
	for _, scanDir := range []string{dir, stateDir, filepath.Join(stateDir, "keys")} {
		entries, err := os.ReadDir(scanDir)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), ".tmp-") {
				t.Fatalf("leftover temp file %s in %s", e.Name(), scanDir)
			}
		}
	}
}

func TestInitPreexistingOwnerKeyAndPartialFailure(t *testing.T) {
	nowMs := int64(1_700_000_000_000)
	dir := t.TempDir()

	// 1. --no-passphrase combined with --passphrase-file must fail cleanly.
	passFile := filepath.Join(dir, "pass.txt")
	if err := os.WriteFile(passFile, []byte("runtime-test-passphrase\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	conflictDir := filepath.Join(dir, "conflict")
	if _, _, err := runCLI(t, nowMs, nil,
		"--state-dir", conflictDir, "--passphrase-file", passFile,
		"init", "--name", "n", "--no-passphrase"); err == nil {
		t.Fatal("expected error when combining --no-passphrase with --passphrase-file")
	}
	if _, err := os.Stat(conflictDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("init conflict created state dir %s", conflictDir)
	}

	// 2. Pre-existing owner.key without config.json must fail before creating config.json or store/.
	staleDir := filepath.Join(dir, "stale")
	if err := os.MkdirAll(staleDir, 0o700); err != nil {
		t.Fatal(err)
	}
	staleOwner := []byte("preexisting-owner-key-sentinel")
	if err := os.WriteFile(filepath.Join(staleDir, "owner.key"), staleOwner, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := runCLI(t, nowMs, nil, "--state-dir", staleDir, "init", "--name", "n", "--no-passphrase"); !errors.Is(err, os.ErrExist) {
		t.Fatalf("init with existing owner.key: want os.ErrExist, got %v", err)
	}
	gotOwner, err := os.ReadFile(filepath.Join(staleDir, "owner.key")) //nolint:gosec // G304: test temp file
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotOwner, staleOwner) {
		t.Fatal("init modified pre-existing owner.key")
	}
	if _, err := os.Stat(filepath.Join(staleDir, "config.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("init left config.json behind when owner.key already existed")
	}
	if _, err := os.Stat(filepath.Join(staleDir, "store")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("init left store/ behind when owner.key already existed")
	}

	// 3. Failure in SaveAdminKey during init must roll back config.json, store/, and owner.key.
	failDir := filepath.Join(dir, "fail-admin")
	if err := os.MkdirAll(failDir, 0o700); err != nil {
		t.Fatal(err)
	}
	blocker := filepath.Join(failDir, "keys")
	if err := os.WriteFile(blocker, []byte("blocker"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := runCLI(t, nowMs, nil, "--state-dir", failDir, "init", "--name", "n", "--no-passphrase"); err == nil {
		t.Fatal("expected init to fail when keys path is a regular file")
	}
	for _, leftover := range []string{"config.json", "store", "owner.key"} {
		if _, err := os.Stat(filepath.Join(failDir, leftover)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("init partial failure left %s behind", leftover)
		}
	}
	if _, err := os.Stat(blocker); err != nil {
		t.Fatalf("init rollback removed pre-existing blocker file: %v", err)
	}
}

func TestKeyAddPartialFailureAndFlags(t *testing.T) {
	nowMs := int64(1_700_000_000_000)
	stateDir := filepath.Join(t.TempDir(), "state")

	if _, errOut, err := runCLI(t, nowMs, nil, "--state-dir", stateDir, "init", "--name", "keyfail", "--no-passphrase"); err != nil {
		t.Fatalf("init: %v\n%s", err, errOut)
	}
	nowMs += 1000

	// --public-key with --set-active must fail clearly without touching chain.
	extPriv, _, err := GenerateEd25519Key(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	extPub := extPriv.Public()
	if _, _, err := runCLI(t, nowMs, nil, "--state-dir", stateDir,
		"key", "add", "--public-key", hex.EncodeToString(extPub[:]), "--set-active"); err == nil {
		t.Fatal("expected error when combining --public-key and --set-active")
	}

	// Capture chain head before failed key add.
	wBefore, err := OpenWorkspace(stateDir, func() int64 { return nowMs }, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	headBefore, _ := wBefore.Store.ChainHead()

	// Make keys/ unreadable/unwritable by moving it aside and placing a regular file blocker.
	keysDir := filepath.Join(stateDir, "keys")
	keysBackup := filepath.Join(stateDir, "keys.bak")
	if err := os.Rename(keysDir, keysBackup); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keysDir, []byte("blocker"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := runCLI(t, nowMs, nil, "--state-dir", stateDir, "key", "add", "--label", "should-fail"); err == nil {
		t.Fatal("expected key add to fail when keys dir is blocked")
	}
	if err := os.Remove(keysDir); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(keysBackup, keysDir); err != nil {
		t.Fatal(err)
	}

	wAfter, err := OpenWorkspace(stateDir, func() int64 { return nowMs }, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	headAfter, _ := wAfter.Store.ChainHead()
	if headAfter != headBefore {
		t.Fatalf("failed key add mutated chain head from %x to %x", headBefore, headAfter)
	}
}

func TestDangerousOpsWrongInput(t *testing.T) {
	nowMs := int64(1_700_000_000_000)
	stateDir := filepath.Join(t.TempDir(), "state")

	out, errOut, err := runCLI(t, nowMs, nil, "--state-dir", stateDir, "--json", "init", "--name", "danger", "--no-passphrase")
	if err != nil {
		t.Fatalf("init: %v\n%s", err, errOut)
	}
	var initInfo struct {
		AdminKeyID string `json:"admin_key_id"`
	}
	if err := json.Unmarshal([]byte(out), &initInfo); err != nil {
		t.Fatal(err)
	}
	nowMs += 1000

	// key revoke wrong inputs.
	if _, _, err := runCLI(t, nowMs, nil, "--state-dir", stateDir, "key", "revoke"); err == nil {
		t.Fatal("key revoke without --id should fail")
	}
	if _, _, err := runCLI(t, nowMs, nil, "--state-dir", stateDir, "key", "revoke", "--id", initInfo.AdminKeyID, "extra"); err == nil {
		t.Fatal("key revoke with extra arg should fail")
	}
	_, unknownKID, err := GenerateEd25519Key(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := runCLI(t, nowMs, nil, "--state-dir", stateDir, "key", "revoke", "--id", hex.EncodeToString(unknownKID[:])); err == nil {
		t.Fatal("key revoke on unknown key should fail")
	}

	// Revoke a newly added key, then ensure double-revoke fails.
	out, errOut, err = runCLI(t, nowMs, nil, "--state-dir", stateDir, "--json", "key", "add", "--label", "temp")
	if err != nil {
		t.Fatalf("key add: %v\n%s", err, errOut)
	}
	var added struct {
		KeyID string `json:"key_id"`
	}
	if err := json.Unmarshal([]byte(out), &added); err != nil {
		t.Fatal(err)
	}
	nowMs += 1000
	if _, errOut, err := runCLI(t, nowMs, nil, "--state-dir", stateDir, "key", "revoke", "--id", added.KeyID); err != nil {
		t.Fatalf("key revoke: %v\n%s", err, errOut)
	}
	nowMs += 1000
	if _, _, err := runCLI(t, nowMs, nil, "--state-dir", stateDir, "key", "revoke", "--id", added.KeyID); err == nil {
		t.Fatal("second key revoke should fail")
	}

	// key grant-res extra arg must fail.
	if _, _, err := runCLI(t, nowMs, nil, "--state-dir", stateDir, "key", "grant-res", "--id", initInfo.AdminKeyID, "extra"); err == nil {
		t.Fatal("key grant-res with extra arg should fail")
	}

	// Revoking active_admin must warn on stderr.
	_, revErrOut, err := runCLI(t, nowMs, nil, "--state-dir", stateDir, "key", "revoke", "--id", initInfo.AdminKeyID)
	if err != nil {
		t.Fatalf("revoke active_admin: %v\n%s", err, revErrOut)
	}
	if !strings.Contains(revErrOut, "WARNING") {
		t.Fatalf("expected WARNING on stderr when revoking active_admin, got %q", revErrOut)
	}

	// Fresh workspace for device revoke tests.
	devDir := filepath.Join(t.TempDir(), "dev-state")
	nowMs += 1000
	nodeIDHex, _, _, devIDHex, _ := setupExportTestNetwork(t, devDir, nowMs)
	nowMs += 1000

	wBefore, err := OpenWorkspace(devDir, func() int64 { return nowMs }, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	opsBefore := wBefore.Store.OpCount()

	if _, _, err := runCLI(t, nowMs, nil, "--state-dir", devDir, "--offline", "device", "revoke"); err == nil {
		t.Fatal("device revoke without --id should fail")
	}
	if _, _, err := runCLI(t, nowMs, nil, "--state-dir", devDir, "--offline", "device", "revoke", "--id", devIDHex, "extra"); err == nil {
		t.Fatal("device revoke with extra arg should fail")
	}
	missingDev := make([]byte, 16)
	if _, err := io.ReadFull(rand.Reader, missingDev); err != nil {
		t.Fatal(err)
	}
	if _, _, err := runCLI(t, nowMs, nil, "--state-dir", devDir, "--offline", "device", "revoke", "--id", hex.EncodeToString(missingDev)); err == nil {
		t.Fatal("device revoke for unknown device should fail")
	}

	wAfterUnknown, err := OpenWorkspace(devDir, func() int64 { return nowMs }, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if wAfterUnknown.Store.OpCount() != opsBefore {
		t.Fatalf("failed device revoke added an op: before=%d after=%d", opsBefore, wAfterUnknown.Store.OpCount())
	}

	// First revoke succeeds, second revoke fails without adding another op.
	if _, errOut, err := runCLI(t, nowMs, nil, "--state-dir", devDir, "--offline", "device", "revoke", "--id", devIDHex); err != nil {
		t.Fatalf("device revoke: %v\n%s", err, errOut)
	}
	wAfterFirst, err := OpenWorkspace(devDir, func() int64 { return nowMs }, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	opsAfterFirst := wAfterFirst.Store.OpCount()

	nowMs += 1000
	if _, _, err := runCLI(t, nowMs, nil, "--state-dir", devDir, "--offline", "device", "revoke", "--id", devIDHex); err == nil {
		t.Fatal("second device revoke should fail")
	}
	wAfterSecond, err := OpenWorkspace(devDir, func() int64 { return nowMs }, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if wAfterSecond.Store.OpCount() != opsAfterFirst {
		t.Fatalf("duplicate device revoke added an op: before=%d after=%d", opsAfterFirst, wAfterSecond.Store.OpCount())
	}

	// node revoke: same wrong-input, idempotency and materialized-state checks as device revoke.
	if _, _, err := runCLI(t, nowMs, nil, "--state-dir", devDir, "--offline", "node", "revoke"); err == nil {
		t.Fatal("node revoke without --id should fail")
	}
	if _, _, err := runCLI(t, nowMs, nil, "--state-dir", devDir, "--offline", "node", "revoke", "--id", nodeIDHex, "extra"); err == nil {
		t.Fatal("node revoke with extra arg should fail")
	}
	missingNode := make([]byte, 16)
	if _, err := io.ReadFull(rand.Reader, missingNode); err != nil {
		t.Fatal(err)
	}
	if _, _, err := runCLI(t, nowMs, nil, "--state-dir", devDir, "--offline", "node", "revoke", "--id", hex.EncodeToString(missingNode)); err == nil {
		t.Fatal("node revoke for unknown node should fail")
	}

	wAfterUnknownNode, err := OpenWorkspace(devDir, func() int64 { return nowMs }, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	opsBeforeNode := wAfterUnknownNode.Store.OpCount()

	nowMs += 1000
	if _, errOut, err := runCLI(t, nowMs, nil, "--state-dir", devDir, "--offline", "node", "revoke", "--id", nodeIDHex); err != nil {
		t.Fatalf("node revoke: %v\n%s", err, errOut)
	}
	wAfterFirstNode, err := OpenWorkspace(devDir, func() int64 { return nowMs }, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	opsAfterFirstNode := wAfterFirstNode.Store.OpCount()
	if opsAfterFirstNode != opsBeforeNode+1 {
		t.Fatalf("node revoke did not add exactly one op: before=%d after=%d", opsBeforeNode, opsAfterFirstNode)
	}

	nowMs += 1000
	if _, _, err := runCLI(t, nowMs, nil, "--state-dir", devDir, "--offline", "node", "revoke", "--id", nodeIDHex); err == nil {
		t.Fatal("second node revoke should fail")
	}
	wAfterSecondNode, err := OpenWorkspace(devDir, func() int64 { return nowMs }, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if wAfterSecondNode.Store.OpCount() != opsAfterFirstNode {
		t.Fatalf("duplicate node revoke added an op: before=%d after=%d", opsAfterFirstNode, wAfterSecondNode.Store.OpCount())
	}
	_, _, matNode, err := wAfterSecondNode.EvalState()
	if err != nil {
		t.Fatal(err)
	}
	nodeIDBytes, err := hex.DecodeString(nodeIDHex)
	if err != nil {
		t.Fatal(err)
	}
	if !matNode.Revoked[oplog.EntityKey{Type: oplog.EntityNode, ID: string(nodeIDBytes)}] {
		t.Fatalf("expected node to be revoked in materialized oplog state")
	}

	// authority secrets export extra arg must fail.
	secOut := filepath.Join(t.TempDir(), "s.json")
	if _, _, err := runCLI(t, nowMs, nil, "--state-dir", devDir, "authority", "secrets", "export", "--out", secOut, "extra"); err == nil {
		t.Fatal("authority secrets export with extra arg should fail")
	}
}

func TestSecretsNotPrintedOrLogged(t *testing.T) {
	nowMs := int64(1_700_000_000_000)
	dir := t.TempDir()
	stateDir := filepath.Join(dir, "state")
	passBuf := make([]byte, 16)
	if _, err := io.ReadFull(rand.Reader, passBuf); err != nil {
		t.Fatal(err)
	}
	passStr := hex.EncodeToString(passBuf)
	passFile := filepath.Join(dir, "pass.txt")
	if err := os.WriteFile(passFile, []byte(passStr+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var transcript strings.Builder
	initOut, initErr, err := runCLI(t, nowMs, nil, "--state-dir", stateDir, "--passphrase-file", passFile, "init", "--name", "secret-audit", "--recovery", "2")
	if err != nil {
		t.Fatalf("init: %v\n%s", err, initErr)
	}
	transcript.WriteString(initOut)
	transcript.WriteString(initErr)

	owner, err := LoadOwnerSecrets(stateDir, []byte(passStr), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	w, err := OpenWorkspace(stateDir, func() int64 { return nowMs }, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	netID, err := w.NetworkID()
	if err != nil {
		t.Fatal(err)
	}
	adminRec, err := LoadAdminKey(stateDir, w.Config.ActiveAdmin, []byte(passStr), io.Discard)
	if err != nil {
		t.Fatal(err)
	}

	credSec, _ := creds.CredSecret(owner.MasterSecret, netID[:], 0)
	pseudoSec, _ := creds.PseudoSecret(owner.MasterSecret, netID[:])
	subSec, _ := creds.SubSecret(owner.MasterSecret, netID[:], 0)
	extsubSec, _ := extsub.Secret(owner.MasterSecret, netID[:], 0)

	secrets := []string{
		passStr,
		hex.EncodeToString(owner.RootSeed),
		hex.EncodeToString(owner.MasterSecret),
		hex.EncodeToString(adminRec.Seed),
		hex.EncodeToString(credSec),
		hex.EncodeToString(pseudoSec),
		hex.EncodeToString(subSec),
		hex.EncodeToString(extsubSec),
	}
	for _, rs := range owner.RecoverySeed {
		secrets = append(secrets, hex.EncodeToString(rs))
	}

	nowMs += 1000
	out, errOut, err := runCLI(t, nowMs, nil, "--state-dir", stateDir, "--passphrase-file", passFile, "key", "add", "--label", "k2", "--json")
	if err != nil {
		t.Fatalf("key add: %v\n%s", err, errOut)
	}
	transcript.WriteString(out)
	transcript.WriteString(errOut)
	var addResp struct {
		KeyID string `json:"key_id"`
	}
	if err := json.Unmarshal([]byte(out), &addResp); err != nil {
		t.Fatal(err)
	}
	k2Rec, err := LoadAdminKey(stateDir, addResp.KeyID, []byte(passStr), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	secrets = append(secrets, hex.EncodeToString(k2Rec.Seed))

	nowMs += 1000
	out, errOut, err = runCLI(t, nowMs, nil, "--state-dir", stateDir, "--passphrase-file", passFile, "key", "grant-res", "--id", addResp.KeyID)
	if err != nil {
		t.Fatalf("key grant-res: %v\n%s", err, errOut)
	}
	transcript.WriteString(out)
	transcript.WriteString(errOut)

	secOut := filepath.Join(dir, "auth-sec.json")
	out, errOut, err = runCLI(t, nowMs, nil, "--state-dir", stateDir, "--passphrase-file", passFile, "authority", "secrets", "export", "--out", secOut)
	if err != nil {
		t.Fatalf("authority secrets export: %v\n%s", err, errOut)
	}
	transcript.WriteString(out)
	transcript.WriteString(errOut)

	nowMs += 1000
	out, errOut, err = runCLI(t, nowMs, nil, "--state-dir", stateDir, "--passphrase-file", passFile, "key", "revoke", "--id", addResp.KeyID)
	if err != nil {
		t.Fatalf("key revoke: %v\n%s", err, errOut)
	}
	transcript.WriteString(out)
	transcript.WriteString(errOut)

	all := strings.ToLower(transcript.String())
	for _, s := range secrets {
		if strings.Contains(all, strings.ToLower(s)) {
			t.Fatalf("CLI output leaked secret material")
		}
	}

	// Ensure String/GoString redact all secrets including recovery seeds.
	for _, formatted := range []string{owner.String(), owner.GoString(), adminRec.String(), adminRec.GoString()} {
		lf := strings.ToLower(formatted)
		for _, s := range secrets {
			if strings.Contains(lf, strings.ToLower(s)) {
				t.Fatalf("formatted struct leaked secret material")
			}
		}
	}
}

func TestFileStorageSyncValidatesBeforeWrite(t *testing.T) {
	root := filepath.Join(t.TempDir(), "store")
	fst := newFileStorage(root)
	fst.Put("valid/entry", []byte("data"))
	fst.Put("../escape", []byte("bad"))
	if err := fst.Sync(); err == nil {
		t.Fatal("expected Sync to fail on invalid key")
	}
	if _, err := os.Stat(filepath.Join(root, "valid", "entry")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("Sync wrote valid/entry before validating the rest of the batch")
	}
}
