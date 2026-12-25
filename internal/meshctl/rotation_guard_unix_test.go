//go:build !windows

package meshctl

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestResImportWaitsForLockWhenStateDirCreatedAfterLaunch(t *testing.T) {
	tmp := t.TempDir()
	fifo := filepath.Join(tmp, "sub.fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatalf("Mkfifo: %v", err)
	}
	stateDir := filepath.Join(tmp, "late-state")

	ctx, cancel := context.WithTimeout(context.Background(), 800*time.Millisecond)
	defer cancel()

	importErr := make(chan error, 1)
	go func() {
		app := &App{
			Stdin:  strings.NewReader(""),
			Stdout: io.Discard,
			Stderr: io.Discard,
			Now:    func() int64 { return 1_700_000_020_000 },
			Rand:   rand.Reader,
		}
		importErr <- app.Execute(ctx, []string{
			"--state-dir", stateDir, "--offline", "res", "import", "--label", "late", "--file", fifo,
		})
	}()

	// Open write end of FIFO so cmdResImport enters readSubscriptionFile and blocks
	// waiting for EOF while stateDir still does not exist.
	wf, err := os.OpenFile(fifo, os.O_WRONLY, 0) //nolint:gosec // G304: test temp fifo
	if err != nil {
		t.Fatalf("open fifo writer: %v", err)
	}
	if _, err := wf.WriteString(sampleFakeSubContent()); err != nil {
		_ = wf.Close()
		t.Fatalf("write fifo: %v", err)
	}

	// Initialize stateDir while cmdResImport is blocked before locking, then hold
	// an exclusive lock on stateDir before closing the FIFO.
	if _, errOut, err := runCLI(t, 1_700_000_010_000, nil, "--state-dir", stateDir, "init", "--name", "late", "--no-passphrase"); err != nil {
		_ = wf.Close()
		t.Fatalf("init: %v\n%s", err, errOut)
	}
	ux, err := lockStateDirContext(context.Background(), stateDir, true)
	if err != nil {
		_ = wf.Close()
		t.Fatal(err)
	}
	defer ux()

	if err := wf.Close(); err != nil {
		t.Fatalf("close fifo writer: %v", err)
	}

	gotErr := <-importErr
	if !errors.Is(gotErr, context.DeadlineExceeded) {
		t.Fatalf("res import bypassed lock for late-created stateDir: err=%v, want DeadlineExceeded", gotErr)
	}
}

func TestStateLockRejectsFIFO(t *testing.T) {
	dir := t.TempDir()
	if err := syscall.Mkfifo(filepath.Join(dir, stateLockName), 0o600); err != nil {
		t.Fatal(err)
	}
	if unlock, err := lockStateDirContext(t.Context(), dir, true); err == nil {
		unlock()
		t.Fatal("accepted a FIFO as the workspace lock")
	}
}

func TestSigningReadsPassphraseOnceBeforeLock(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	const now = 1_700_000_000_000
	_, _, user, _, _ := setupExportTestNetwork(t, dir, now)
	w, err := OpenWorkspace(dir, func() int64 { return now }, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	admin, err := w.ResolveAdminKey("", nil, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	pass := []byte("fifo-test-passphrase")
	if _, err := saveAdminKeyOverwrite(dir, rand.Reader, admin, pass); err != nil {
		t.Fatal(err)
	}
	for i, args := range [][]string{
		{"res", "import", "--label", "fifo", "--file", writeTempSubFile(t, sampleFakeSubContent())},
		{"res", "assign", "--res", "fifo", "--seat", "0", "--user", user},
		{"res", "release", "--res", "fifo", "--seat", "0"},
		{"user", "add", "--name", "fifo-user"},
	} {
		t.Run(strings.Join(args[:2], "-"), func(t *testing.T) {
			fifo := filepath.Join(t.TempDir(), "pass")
			if err := syscall.Mkfifo(fifo, 0o600); err != nil {
				t.Fatal(err)
			}
			app := &App{Stdout: io.Discard, Stderr: io.Discard, Rand: rand.Reader,
				Now: func() int64 { return now + 10_000 + int64(i)*1000 }}
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			result := make(chan error, 1)
			go func() {
				result <- app.Execute(ctx, append([]string{"--state-dir", dir, "--offline", "--passphrase-file", fifo}, args...))
			}()

			// Wait for the reader, then unlink before sending EOF. Any second
			// open fails immediately instead of hanging the test.
			var writer *os.File
			for {
				writer, err = os.OpenFile(fifo, os.O_WRONLY|syscall.O_NONBLOCK, 0) //nolint:gosec // test FIFO
				if !errors.Is(err, syscall.ENXIO) {
					break
				}
				select {
				case err := <-result:
					t.Fatalf("command returned before reading passphrase: %v", err)
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				case <-time.After(time.Millisecond):
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = writer.Close() }()
			if err := os.Remove(fifo); err != nil {
				t.Fatal(err)
			}
			lockCtx, stop := context.WithTimeout(ctx, time.Second)
			defer stop()
			unlock, err := lockStateDirContext(lockCtx, dir, true)
			if err != nil {
				t.Fatalf("workspace locked while waiting for passphrase: %v", err)
			}
			unlock()
			if _, err := writer.Write(pass); err != nil {
				t.Fatal(err)
			}
			if err := writer.Close(); err != nil {
				t.Fatal(err)
			}
			if err := <-result; err != nil {
				t.Fatal(err)
			}
		})
	}
}
