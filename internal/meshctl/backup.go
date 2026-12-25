package meshctl

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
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
	stage, err := stageBackupPayload(filepath.Dir(output), plain, passphrase, io.Discard)
	zeroBytes(plain)
	if err != nil {
		return err
	}
	_ = os.RemoveAll(stage)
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
// with passphrase. This is the single verification shared by backup and
// restore. The caller owns the returned directory and must remove it.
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

func extractBackupPayload(stage string, plain []byte) error {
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
		if name == "." || strings.HasPrefix(name, "../") || filepath.IsAbs(name) || name != h.Name || seen[name] || h.Typeflag != tar.TypeReg || h.Size < 0 || h.Size > maxBackupSize {
			return fmt.Errorf("invalid backup entry %q", h.Name)
		}
		seen[name] = true
		p := filepath.Join(stage, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), dirMode); err != nil { //nolint:gosec // p is validated above to stay inside the staging directory
			return err
		}
		f, err := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY, keyFileMode) //nolint:gosec // p is validated above to stay inside the staging directory
		if err != nil {
			return err
		}
		_, cpErr := io.CopyN(f, tr, h.Size)
		closeErr := f.Close()
		if cpErr != nil {
			return cpErr
		}
		if closeErr != nil {
			return closeErr
		}
	}
}

// verifyStateKeys checks that a state directory can be used with passphrase:
// the workspace opens, owner.key decrypts, and all admin keys decrypt.
func verifyStateKeys(dir string, passphrase []byte, warn io.Writer) error {
	if _, err := OpenWorkspace(dir, nil, nil); err != nil {
		return fmt.Errorf("backup verification failed: %w", err)
	}
	if _, err := LoadOwnerSecrets(dir, passphrase, warn); err != nil {
		return fmt.Errorf("backup verification failed: %w", err)
	}
	ids, err := ListAdminKeys(dir)
	if err != nil {
		return fmt.Errorf("backup verification failed: %w", err)
	}
	for _, id := range ids {
		if _, err := LoadAdminKey(dir, id, passphrase, warn); err != nil {
			return fmt.Errorf("backup verification failed: admin key %s: %w", id, err)
		}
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
