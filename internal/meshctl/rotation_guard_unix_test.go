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
