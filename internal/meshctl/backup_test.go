package meshctl

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBackupRestoreVerifiesAndRestoresWorkspace(t *testing.T) {
	source, _ := initKeysTestState(t)
	backup := filepath.Join(t.TempDir(), "state.meshbackup")
	pass := []byte("correct horse battery staple")
	if err := BackupState(source, backup, bytes.NewReader(bytes.Repeat([]byte{7}, 64)), pass); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "restored")
	if err := RestoreState(backup, target, []byte("wrong"), nil); err == nil {
		t.Fatal("wrong passphrase accepted")
	}
	if err := RestoreState(backup, target, pass, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenWorkspace(target, nil, nil); err != nil {
		t.Fatal(err)
	}
	if ids, err := ListAdminKeys(target); err != nil || len(ids) != 1 {
		t.Fatalf("admin keys=%v err=%v", ids, err)
	}
	if err := RestoreState(backup, target, pass, nil); err == nil {
		t.Fatal("existing target overwritten")
	}
	data, err := os.ReadFile(backup) //nolint:gosec // test temp dir
	if err != nil {
		t.Fatal(err)
	}
	data[len(data)/2] ^= 0x40
	corrupt := filepath.Join(t.TempDir(), "corrupt.meshbackup")
	if err := os.WriteFile(corrupt, data, 0600); err != nil { //nolint:gosec // test temp dir
		t.Fatal(err)
	}
	if err := RestoreState(corrupt, filepath.Join(t.TempDir(), "bad"), pass, nil); err == nil {
		t.Fatal("tampered backup accepted")
	}
}

// initEncryptedBackupState creates a state directory whose owner.key and admin
// key are encrypted with passA, and returns the state dir and its admin key id.
func initEncryptedBackupState(t *testing.T, passA []byte) (stateDir, adminKeyID string) {
	t.Helper()
	stateDir = filepath.Join(t.TempDir(), "state")
	passFile := filepath.Join(t.TempDir(), "pass")
	if err := os.WriteFile(passFile, append(bytes.Clone(passA), '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	out, errOut, err := runCLI(t, 1_700_000_000_000, nil, "--state-dir", stateDir, "--json", "--passphrase-file", passFile, "init", "--name", "backup-enc")
	if err != nil {
		t.Fatalf("init: %v\n%s", err, errOut)
	}
	var info struct {
		AdminKeyID string `json:"admin_key_id"`
	}
	if err := json.Unmarshal([]byte(out), &info); err != nil {
		t.Fatal(err)
	}
	return stateDir, info.AdminKeyID
}

func assertNoBackupFile(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("backup file must not be written on failure, stat err=%v", err)
	}
}

func TestBackupRefusesWrongPassphrase(t *testing.T) {
	passA := []byte("state passphrase A")
	stateDir, _ := initEncryptedBackupState(t, passA)
	out := filepath.Join(t.TempDir(), "wrong.meshbackup")
	err := BackupState(stateDir, out, bytes.NewReader(bytes.Repeat([]byte{7}, 64)), []byte("another passphrase"))
	if err == nil {
		t.Fatal("backup with a passphrase that does not open owner.key succeeded")
	}
	assertNoBackupFile(t, out)
}

func TestBackupRefusesAdminKeyWithOtherPassphrase(t *testing.T) {
	passA := []byte("state passphrase A")
	passB := []byte("other passphrase B")
	stateDir, adminID := initEncryptedBackupState(t, passA)
	rec, err := LoadAdminKey(stateDir, adminID, passA, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	// Re-seal this one admin key under passB; owner.key stays under passA.
	if _, err := saveAdminKeyOverwrite(stateDir, bytes.NewReader(bytes.Repeat([]byte{9}, 64)), rec, passB); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "mixed.meshbackup")
	err = BackupState(stateDir, out, bytes.NewReader(bytes.Repeat([]byte{7}, 64)), passA)
	if err == nil {
		t.Fatal("backup with an admin key under another passphrase succeeded")
	}
	assertNoBackupFile(t, out)
}

func TestBackupRefusesMissingOwnerKey(t *testing.T) {
	passA := []byte("state passphrase A")
	stateDir, _ := initEncryptedBackupState(t, passA)
	if err := os.Remove(filepath.Join(stateDir, "owner.key")); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "noowner.meshbackup")
	if err := BackupState(stateDir, out, bytes.NewReader(bytes.Repeat([]byte{7}, 64)), passA); err == nil {
		t.Fatal("backup without owner.key succeeded")
	}
	assertNoBackupFile(t, out)
}

func TestBackupEncryptedSuccessRoundTripsThroughRestore(t *testing.T) {
	passA := []byte("state passphrase A")
	stateDir, adminID := initEncryptedBackupState(t, passA)
	out := filepath.Join(t.TempDir(), "good.meshbackup")
	if err := BackupState(stateDir, out, bytes.NewReader(bytes.Repeat([]byte{7}, 64)), passA); err != nil {
		t.Fatal(err)
	}
	assertMode0600(t, out)
	target := filepath.Join(t.TempDir(), "restored")
	if err := RestoreState(out, target, passA, io.Discard); err != nil {
		t.Fatalf("restore of verified backup: %v", err)
	}
	if _, err := LoadOwnerSecrets(target, passA, io.Discard); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadAdminKey(target, adminID, passA, io.Discard); err != nil {
		t.Fatal(err)
	}
	// The verified backup must not leave staging directories behind.
	entries, err := os.ReadDir(filepath.Dir(out))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.Name() != filepath.Base(out) {
			t.Fatalf("unexpected leftover %s", e.Name())
		}
	}
}

func TestBackupVerifiesBeforeCreatingDestination(t *testing.T) {
	source, _ := initKeysTestState(t)
	dir := filepath.Join(t.TempDir(), "new")
	out := filepath.Join(dir, "encrypted.bak")
	backup := func() error {
		return BackupState(source, out, bytes.NewReader(bytes.Repeat([]byte{7}, 64)), []byte("example"))
	}
	bad := filepath.Join(source, "store", "aum", "bad")
	if err := os.WriteFile(bad, []byte("bad record"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := backup(); err == nil || !strings.Contains(err.Error(), "aum/bad") {
		t.Fatalf("invalid archived log: %v", err)
	}
	assertNoBackupFile(t, dir)
	if err := os.Remove(bad); err != nil {
		t.Fatal(err)
	}
	if err := backup(); err != nil {
		t.Fatal(err)
	}
	assertMode0600(t, out)
}

func TestBackupReplicaIdentity(t *testing.T) {
	for _, tc := range []string{"missing log", "missing op", "wrong owner", "wrong config", "wrong sequence", "interrupted write"} {
		t.Run(tc, func(t *testing.T) {
			dir, _ := initKeysTestState(t)
			w, err := OpenWorkspace(dir, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			switch tc {
			case "missing log":
				err = os.RemoveAll(filepath.Join(dir, "store"))
			case "missing op":
				err = os.RemoveAll(filepath.Join(dir, "store", "op"))
			case "wrong owner":
				other, _ := initKeysTestState(t)
				var data []byte
				data, err = os.ReadFile(filepath.Join(other, "owner.key")) //nolint:gosec // test temp dir
				if err == nil {
					err = writeFile0600(filepath.Join(dir, "owner.key"), data)
				}
			case "wrong config":
				w.Config.NetworkID = strings.Repeat("12", 32)
				err = w.SaveConfig()
			case "wrong sequence":
				author := w.Config.Authors[w.Config.ActiveAdmin]
				author.Seq++
				w.Config.Authors[w.Config.ActiveAdmin] = author
				err = w.SaveConfig()
			case "interrupted write":
				err = writeFile0600(filepath.Join(dir, "store", "aum", ".tmp-leftover"), []byte{1})
			}
			if err != nil {
				t.Fatal(err)
			}
			dest := filepath.Join(t.TempDir(), "backup")
			pass := []byte("example")
			err = BackupState(dir, dest, bytes.NewReader(bytes.Repeat([]byte{7}, 64)), pass)
			if tc == "interrupted write" {
				if err != nil {
					t.Fatal(err)
				}
				if err := RestoreState(dest, filepath.Join(t.TempDir(), "restored"), pass, nil); err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil {
				t.Error("verified an inconsistent backup")
			}
			if tc != "wrong owner" {
				if _, err := OpenWorkspace(dir, nil, nil); err == nil {
					t.Error("opened an inconsistent replica")
				}
			}
			if err := verifyStateKeys(dir, pass, nil); err == nil {
				t.Error("restore accepted an inconsistent workspace")
			}
		})
	}
}
