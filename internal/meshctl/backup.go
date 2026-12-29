package meshctl

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"meshvpn.local/core/env"
	"meshvpn.local/core/oplog"
	"meshvpn.local/core/sync"
)

const maxBackupSize = 256 << 20

// BackupState writes a passphrase-encrypted snapshot of a meshctl state directory.
func BackupState(dir, output string, rnd io.Reader, passphrase []byte) error {
	if len(passphrase) == 0 {
		return fmt.Errorf("backup requires a non-empty passphrase")
	}
	// WalkDir does not follow a symlink at the root and would silently
	// archive nothing. Resolve the workspace itself, never links inside it.
	dir, err := filepath.EvalSymlinks(filepath.Clean(dir))
	if err != nil {
		return fmt.Errorf("resolve backup state directory: %w", err)
	}
	var payload bytes.Buffer
	defer func() { zeroBytes(payload.Bytes()) }()
	tw := tar.NewWriter(&payload)
	err = filepath.WalkDir(dir, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if path == dir {
			return nil
		}
		rel, relErr := filepath.Rel(dir, path)
		if relErr != nil {
			return relErr
		}
		if rel == stateLockName || (runtime.GOOS == "windows" && strings.EqualFold(rel, stateLockName)) {
			return nil // runtime lock file, not state
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("state contains symlink %s", path)
		}
		if entry.IsDir() {
			return nil
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("state contains non-regular file %s", path)
		}
		f, err := os.Open(path) //nolint:gosec // path comes from walking the operator's own state directory
		if err != nil {
			return err
		}
		defer func() { _ = f.Close() }()
		h := &tar.Header{Name: filepath.ToSlash(rel), Mode: 0600, Size: info.Size(), Typeflag: tar.TypeReg}
		if err := tw.WriteHeader(h); err != nil {
			return err
		}
		_, err = io.Copy(tw, io.LimitReader(f, maxBackupSize+1))
		return err
	})
	if err != nil {
		_ = tw.Close()
		return fmt.Errorf("read state: %w", err)
	}
	if payload.Len() > maxBackupSize {
		return fmt.Errorf("state exceeds backup size limit")
	}
	if err := tw.Close(); err != nil {
		return err
	}
	sealed, err := sealEnvelope(rnd, payload.Bytes(), passphrase)
	if err != nil {
		return err
	}
	// Verify the exact bytes about to be written: open them with the same
	// passphrase and run the restore checks on the result. Nothing is written
	// unless this succeeds.
	plain, err := unsealBackup(sealed, passphrase)
	if err != nil {
		return fmt.Errorf("backup verification failed: %w", err)
	}
	defer zeroBytes(plain)
	if err := verifyBackupPayload(plain, passphrase); err != nil {
		return fmt.Errorf("backup verification failed: %w", err)
	}
	return writeFile0600Exclusive(output, sealed)
}

// unsealBackup authenticates and decrypts a backup envelope and returns the
// plain tar payload. Unencrypted envelopes are rejected.
func unsealBackup(raw, passphrase []byte) ([]byte, error) {
	if len(passphrase) == 0 {
		return nil, fmt.Errorf("backup requires a non-empty passphrase")
	}
	plain, encrypted, err := openEnvelope(raw, passphrase)
	if err != nil {
		return nil, err
	}
	if !encrypted {
		return nil, fmt.Errorf("backup is not encrypted")
	}
	if len(plain) > maxBackupSize {
		return nil, fmt.Errorf("backup exceeds size limit")
	}
	return plain, nil
}

// stageBackupPayload extracts a decrypted backup payload into a new staging
// directory created inside parent, then verifies it: the workspace must open,
// owner.key must decrypt with passphrase, and every admin key must decrypt
// with passphrase. Only restore stages plaintext on disk. The caller owns
// the returned directory and must remove it.
func stageBackupPayload(parent string, plain []byte, passphrase []byte, warn io.Writer) (string, error) {
	stage, err := os.MkdirTemp(parent, ".meshctl-restore-*")
	if err != nil {
		return "", err
	}
	if err := extractBackupPayload(stage, plain); err != nil {
		_ = os.RemoveAll(stage)
		return "", err
	}
	if err := verifyStateKeys(stage, passphrase, warn); err != nil {
		_ = os.RemoveAll(stage)
		return "", err
	}
	return stage, nil
}

// walkBackup checks entry names and sizes identically for verification and restore.
func walkBackup(plain []byte, visit func(string, int64, io.Reader) error) error {
	tr := tar.NewReader(bytes.NewReader(plain))
	seen := map[string]bool{}
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		name := filepath.ToSlash(filepath.Clean(filepath.FromSlash(h.Name)))
		if name == "." || !filepath.IsLocal(name) || name != h.Name || seen[name] || h.Typeflag != tar.TypeReg || h.Size < 0 || h.Size > maxBackupSize {
			return fmt.Errorf("invalid backup entry %q", h.Name)
		}
		seen[name] = true
		if err := visit(name, h.Size, tr); err != nil {
			return err
		}
	}
}

func extractBackupPayload(stage string, plain []byte) error {
	return walkBackup(plain, func(name string, size int64, tr io.Reader) error {
		p := filepath.Join(stage, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), dirMode); err != nil { //nolint:gosec // p is validated above to stay inside the staging directory
			return err
		}
		f, err := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY, keyFileMode) //nolint:gosec // p is validated above to stay inside the staging directory
		if err != nil {
			return err
		}
		_, cpErr := io.CopyN(f, tr, size)
		closeErr := f.Close()
		if cpErr != nil {
			return cpErr
		}
		return closeErr
	})
}

// backupStore lets the normal replica loader check the archived log in memory.
type backupStore map[string][]byte

func (s backupStore) Get(key string) ([]byte, bool) {
	v, ok := s[key]
	return bytes.Clone(v), ok
}
func (s backupStore) Keys(prefix string) []string {
	var keys []string
	for k := range s {
		if strings.HasPrefix(k, prefix) {
			keys = append(keys, k)
		}
	}
	slices.Sort(keys)
	return keys
}
func (s backupStore) Put(key string, v []byte) { s[key] = bytes.Clone(v) }
func (s backupStore) Delete(key string)        { delete(s, key) }
func (s backupStore) Sync() error              { return nil }
func (s backupStore) Apply(b *env.Batch) error {
	if b != nil {
		for _, op := range b.Ops {
			if op.Delete {
				s.Delete(op.Key)
			} else {
				s.Put(op.Key, op.Val)
			}
		}
	}
	return nil
}

// verifyBackupPayload uses only the authenticated archive. The destination
// directory may be on removable storage or watched by a sync client.
func verifyBackupPayload(plain, passphrase []byte) error {
	store := backupStore{}
	var config *Config
	var ownerID string
	err := walkBackup(plain, func(name string, _ int64, r io.Reader) error {
		if strings.HasPrefix(name, "store/") {
			// Match fileStorage.Keys after an interrupted atomic write.
			if strings.HasPrefix(filepath.Base(name), ".tmp-") {
				return nil
			}
			data, err := io.ReadAll(r)
			if err != nil {
				return err
			}
			store[strings.TrimPrefix(name, "store/")] = data
			return nil
		}
		if name != "config.json" && name != "owner.key" && !(strings.HasPrefix(name, "keys/") && strings.HasSuffix(name, ".key")) { //nolint:staticcheck // reads better as a validity condition
			return nil
		}
		raw, err := io.ReadAll(r)
		if err != nil {
			return err
		}
		defer zeroBytes(raw)
		switch name {
		case "config.json":
			config, err = decodeConfig(raw)
		case "owner.key":
			o, openErr := decodeOwnerSecrets(name, raw, passphrase, nil)
			if openErr != nil {
				return openErr
			}
			ownerID = o.NetworkID
			zeroOwnerSecrets(o)
		default:
			id := strings.TrimSuffix(strings.TrimPrefix(name, "keys/"), ".key")
			if _, err := hex.DecodeString(id); len(id) != 64 || err != nil || id != strings.ToLower(id) {
				return fmt.Errorf("invalid admin key filename %q", name)
			}
			rec, openErr := decodeAdminKey(id, raw, passphrase, nil)
			if openErr != nil {
				return fmt.Errorf("admin key %s: %w", id, openErr)
			}
			zeroBytes(rec.Seed)
		}
		return err
	})
	if err != nil {
		return err
	}
	if config == nil || ownerID == "" {
		return errors.New("missing config.json or owner.key")
	}
	replica, err := sync.OpenStorageStore(store)
	if err != nil {
		return err
	}
	return verifyBackupReplica(replica, config, ownerID)
}

// Opening a fresh, empty replica succeeds. A backup must instead recover
// the operator's network and the signed tips tracked by its config.
func verifyBackupReplica(replica *sync.MemStore, cfg *Config, ownerID string) error {
	id, ok := replica.NetworkID()
	if !ok || !strings.EqualFold(cfg.NetworkID, id.String()) || !strings.EqualFold(ownerID, id.String()) {
		return errors.New("missing Genesis or inconsistent backup network IDs")
	}
	for _, author := range cfg.Authors {
		if author.Seq == 0 {
			continue
		}
		h, err := hex.DecodeString(author.LastOpHash)
		if err != nil || len(h) != len(oplog.Hash{}) || !replica.HasOp(oplog.Hash(h)) {
			return errors.New("backup is missing a recorded author operation")
		}
	}
	return nil
}

// verifyStateKeys checks that a state directory can be used with passphrase:
// the workspace opens, owner.key decrypts, and all admin keys decrypt.
func verifyStateKeys(dir string, passphrase []byte, warn io.Writer) error {
	w, err := OpenWorkspace(dir, nil, nil)
	if err != nil {
		return fmt.Errorf("backup verification failed: %w", err)
	}
	owner, err := LoadOwnerSecrets(dir, passphrase, warn)
	if err != nil {
		return fmt.Errorf("backup verification failed: %w", err)
	}
	zeroOwnerSecrets(owner)
	if err := verifyBackupReplica(w.Store, w.Config, owner.NetworkID); err != nil {
		return fmt.Errorf("backup verification failed: %w", err)
	}
	ids, err := ListAdminKeys(dir)
	if err != nil {
		return fmt.Errorf("backup verification failed: %w", err)
	}
	for _, id := range ids {
		rec, err := LoadAdminKey(dir, id, passphrase, warn)
		if err != nil {
			return fmt.Errorf("backup verification failed: admin key %s: %w", id, err)
		}
		zeroBytes(rec.Seed)
	}
	return nil
}

// RestoreState authenticates, extracts, and verifies a backup before installing it.
// The target must not already exist.
func RestoreState(input, target string, passphrase []byte, warn io.Writer) error {
	if len(passphrase) == 0 {
		return fmt.Errorf("restore requires a non-empty passphrase")
	}
	raw, err := os.ReadFile(input) //nolint:gosec // the operator names the backup file to restore
	if err != nil {
		return err
	}
	plain, err := unsealBackup(raw, passphrase)
	if err != nil {
		return err
	}
	parent := filepath.Dir(target)
	stage, err := stageBackupPayload(parent, plain, passphrase, warn)
	zeroBytes(plain)
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(stage) }() //nolint:gosec // stage is the directory this call created
	if _, err := os.Lstat(target); err == nil {
		return fmt.Errorf("restore target already exists: %s", target)
	} else if !os.IsNotExist(err) {
		return err
	}
	return os.Rename(stage, target) //nolint:gosec // target is the operator-chosen restore destination; stage was created by this call
}

func (a *App) cmdBackup(ctx context.Context, g *globalOpts, args []string) error {
	fs := flag.NewFlagSet("meshctl backup", flag.ContinueOnError)
	g.register(fs)
	out := fs.String("out", "", "encrypted backup output file")
	if help, err := parseSubFlags(fs, a.Stderr, args); err != nil || help {
		return err
	}
	if *out == "" || fs.NArg() != 0 {
		return &exitCodeError{code: 2, msg: "usage: meshctl backup --out FILE"}
	}
	pass, err := g.resolvePassphrase()
	if err != nil {
		return err
	}
	defer zeroBytes(pass)
	if len(pass) == 0 {
		return fmt.Errorf("backup requires --passphrase-file or MESHCTL_PASSPHRASE")
	}
	dir, err := g.resolvedStateDir()
	if err != nil {
		return err
	}
	unlock, err := lockStateDirContext(ctx, dir, false)
	if err != nil {
		return err
	}
	defer unlock()

	if _, err := OpenWorkspace(dir, a.Now, a.Rand); err != nil {
		return err
	}
	if err := BackupState(dir, *out, a.Rand, pass); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(a.Stdout, "Encrypted state backup written to %s\n", *out)
	return nil
}

func (a *App) cmdRestore(g *globalOpts, args []string) error {
	fs := flag.NewFlagSet("meshctl restore", flag.ContinueOnError)
	g.register(fs)
	in := fs.String("in", "", "encrypted backup input file")
	if help, err := parseSubFlags(fs, a.Stderr, args); err != nil || help {
		return err
	}
	if *in == "" || fs.NArg() != 0 {
		return &exitCodeError{code: 2, msg: "usage: meshctl restore --in FILE --state-dir NEW_DIR"}
	}
	pass, err := g.resolvePassphrase()
	if err != nil {
		return err
	}
	defer zeroBytes(pass)
	if len(pass) == 0 {
		return fmt.Errorf("restore requires --passphrase-file or MESHCTL_PASSPHRASE")
	}
	target, err := g.resolvedStateDir()
	if err != nil {
		return err
	}
	if err := RestoreState(*in, target, pass, a.Stderr); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(a.Stdout, "Verified state backup restored to %s\n", target)
	return nil
}
