package meshctl

import (
	"bytes"
	"os"
	"path/filepath"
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
