package meshctl

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"meshvpn.local/core/cbor"
	"meshvpn.local/core/oplog"
)

func TestExternalGenerationsCountsAbsentSecretGenAsZero(t *testing.T) {
	// A resource and a seat without secret_gen are generation 0, not "no data".
	st := &oplog.State{Entities: map[oplog.EntityKey]map[uint64]cbor.RawMessage{
		{Type: oplog.EntityResource, ID: "res"}:   {},
		{Type: oplog.EntitySeatLease, ID: "seat"}: {},
	}}
	if previous, stale := externalGenerations(st, 1); !previous || stale {
		t.Fatalf("gen 1: previous=%v stale=%v, want previous only", previous, stale)
	}
	if previous, stale := externalGenerations(st, 2); previous || !stale {
		t.Fatalf("gen 2: previous=%v stale=%v, want stale only", previous, stale)
	}
	// Entities of other types never count.
	st.Entities = map[oplog.EntityKey]map[uint64]cbor.RawMessage{{Type: oplog.EntityUser, ID: "u"}: {}}
	if previous, stale := externalGenerations(st, 2); previous || stale {
		t.Fatal("non-source entity counted as external data")
	}
}

func TestRotationGraceWindowNeedsForce(t *testing.T) {
	dir, _ := initKeysTestState(t)
	now := int64(1_700_000_010_000)
	rotate := func(extra ...string) error {
		t.Helper()
		now += 1000
		args := append([]string{"--state-dir", dir, "--offline", "authority", "secrets", "rotate"}, extra...)
		_, _, err := runCLI(t, now, nil, args...)
		return err
	}
	gen := func() uint64 {
		t.Helper()
		w, err := OpenWorkspace(dir, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		return w.Config.Rotation.SecretGen
	}
	if err := rotate("--grace-sec", "3600"); err != nil || gen() != 1 {
		t.Fatalf("first rotation: gen=%d err=%v", gen(), err)
	}
	// A retry after a failed export must not silently drop generation 1.
	err := rotate()
	if err == nil || !strings.Contains(err.Error(), "still in its grace window") || !strings.Contains(err.Error(), "--force") {
		t.Fatalf("rotation during grace: err=%v", err)
	}
	if gen() != 1 {
		t.Fatal("refused rotation changed the generation")
	}
	if err := rotate("--force"); err != nil || gen() != 2 {
		t.Fatalf("forced rotation: gen=%d err=%v", gen(), err)
	}
}

func TestRotationSecretGenFlag(t *testing.T) {
	dir, _ := initKeysTestState(t)
	now := int64(1_700_000_010_000)
	rotate := func(extra ...string) error {
		t.Helper()
		now += 1000
		args := append([]string{"--state-dir", dir, "--offline", "authority", "secrets", "rotate"}, extra...)
		_, _, err := runCLI(t, now, nil, args...)
		return err
	}
	gen := func() uint64 {
		t.Helper()
		w, err := OpenWorkspace(dir, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		return w.Config.Rotation.SecretGen
	}
	if err := rotate("--secret-gen", "0"); err == nil || gen() != 0 {
		t.Fatalf("generation 0 accepted: err=%v gen=%d", err, gen())
	}
	if err := rotate("--secret-gen", "7"); err != nil || gen() != 7 {
		t.Fatalf("explicit generation: gen=%d err=%v", gen(), err)
	}
	if err := rotate("--secret-gen", "7"); err == nil || gen() != 7 {
		t.Fatalf("reused generation accepted: err=%v gen=%d", err, gen())
	}
	if err := rotate("--secret-gen", "3"); err == nil || gen() != 7 {
		t.Fatalf("lower generation accepted: err=%v gen=%d", err, gen())
	}
	if err := rotate("--secret-gen", "9223372036854775808"); err == nil || gen() != 7 {
		t.Fatalf("out-of-range generation accepted: err=%v gen=%d", err, gen())
	}
	if err := rotate(); err != nil || gen() != 8 {
		t.Fatalf("default increment: gen=%d err=%v", gen(), err)
	}
}

func TestStateLockExcludesOtherHolders(t *testing.T) {
	dir := t.TempDir()
	unlock, err := lockStateDirContext(context.Background(), dir, true)
	if err != nil {
		t.Fatal(err)
	}
	acquired := make(chan func(), 1)
	go func() {
		u, err := lockStateDirContext(context.Background(), dir, true)
		if err != nil {
			t.Error(err)
		}
		acquired <- u
	}()
	select {
	case <-acquired:
		t.Fatal("second holder acquired the state lock while it was held")
	case <-time.After(200 * time.Millisecond):
	}
	unlock()
	u := <-acquired
	u()
	if _, err := os.Stat(filepath.Join(dir, stateLockName)); err != nil {
		t.Fatal("lock file missing")
	}
}

func TestStateLockContextAndSharedAccess(t *testing.T) {
	dir := t.TempDir()
	u1, err := lockStateDirContext(context.Background(), dir, false)
	if err != nil {
		t.Fatal(err)
	}
	u2, err := lockStateDirContext(context.Background(), dir, false)
	if err != nil {
		t.Fatalf("concurrent shared lock failed: %v", err)
	}

	// Exclusive lock must respect context deadline instead of blocking forever.
	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()
	if _, err := lockStateDirContext(ctx, dir, true); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("exclusive lock while shared held: got err=%v, want DeadlineExceeded", err)
	}
	u1()
	u2()

	// Exclusive lock succeeds once readers unlock, and blocks readers respecting ctx.
	ux, err := lockStateDirContext(context.Background(), dir, true)
	if err != nil {
		t.Fatal(err)
	}
	ctx2, cancel2 := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel2()
	if _, err := lockStateDirContext(ctx2, dir, false); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("shared lock while exclusive held: got err=%v, want DeadlineExceeded", err)
	}
	ux()
}

func TestStateLockPostCommandStateDirAndBackup(t *testing.T) {
	dir, _ := initKeysTestState(t)
	now := int64(1_700_000_010_000)

	// Passing --state-dir AFTER the command must still lock that state dir.
	ux, err := lockStateDirContext(context.Background(), dir, true)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()
	app := &App{
		Stdin:  strings.NewReader(""),
		Stdout: io.Discard,
		Stderr: io.Discard,
		Now:    func() int64 { return now },
		Rand:   rand.Reader,
	}
	if err := app.Execute(ctx, []string{"authority", "secrets", "rotate", "--state-dir", dir}); !errors.Is(err, context.DeadlineExceeded) {
		ux()
		t.Fatalf("post-command --state-dir did not lock target dir: err=%v", err)
	}
	ux()

	// Once released, post-command --state-dir rotate succeeds.
	if err := app.Execute(context.Background(), []string{"authority", "secrets", "rotate", "--state-dir", dir}); err != nil {
		t.Fatalf("post-command --state-dir rotate failed: %v", err)
	}

	// BackupState with a trailing slash must skip .meshctl.lock and succeed while shared lock is held.
	backupPath := filepath.Join(t.TempDir(), "state.meshbackup")
	pass := []byte("backup-passphrase")
	if err := BackupState(dir+string(os.PathSeparator), backupPath, rand.Reader, pass); err != nil {
		t.Fatalf("BackupState with trailing slash: %v", err)
	}
	raw, err := os.ReadFile(backupPath) //nolint:gosec // test temp dir
	if err != nil {
		t.Fatal(err)
	}
	plain, encrypted, err := openEnvelope(raw, pass)
	if err != nil || !encrypted {
		t.Fatalf("openEnvelope: err=%v encrypted=%v", err, encrypted)
	}
	tr := tar.NewReader(bytes.NewReader(plain))
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if hdr.Name == stateLockName {
			t.Fatalf("backup archive unexpectedly included %s", stateLockName)
		}
	}
}

func TestLongLivedNetworkCommandsDoNotHoldStateLock(t *testing.T) {
	dir, _ := initKeysTestState(t)
	now := int64(1_700_000_010_000)

	// Start a stub TLS server whose handler acquires an exclusive lock on dir
	// during the HTTP request. If status or sync push kept the lock across HTTP
	// calls, the handler's lock attempt would time out and fail the request.
	var lockCheckErr error
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 200*time.Millisecond)
		defer cancel()
		u, err := lockStateDirContext(ctx, dir, true)
		if err != nil {
			lockCheckErr = err
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		u()
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	if _, _, err := runCLI(t, now, nil, "--state-dir", dir, "authority", "add", "--url", srv.URL); err != nil {
		t.Fatal(err)
	}

	app := &App{
		Stdin:   strings.NewReader(""),
		Stdout:  io.Discard,
		Stderr:  io.Discard,
		Now:     func() int64 { return now },
		Rand:    rand.Reader,
		RootCAs: srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs,
	}

	_ = app.Execute(context.Background(), []string{"--state-dir", dir, "status"})
	if lockCheckErr != nil {
		t.Fatalf("status held state lock across HTTP I/O: %v", lockCheckErr)
	}
	_ = app.Execute(context.Background(), []string{"--state-dir", dir, "sync", "push"})
	if lockCheckErr != nil {
		t.Fatalf("sync push held state lock across HTTP I/O: %v", lockCheckErr)
	}
}

func TestConcurrentInitSerializesNewStateDir(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "fresh")
	now := int64(1_700_000_010_000)

	const workers = 4
	errs := make(chan error, workers)
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			app := &App{
				Stdin:  strings.NewReader(""),
				Stdout: io.Discard,
				Stderr: io.Discard,
				Now:    func() int64 { return now },
				Rand:   rand.Reader,
			}
			errs <- app.Execute(context.Background(), []string{"init", "--state-dir", dir, "--name", "race", "--no-passphrase"})
		}()
	}
	wg.Wait()
	close(errs)

	var okCount, existsCount int
	for err := range errs {
		switch {
		case err == nil:
			okCount++
		case errors.Is(err, os.ErrExist):
			existsCount++
		default:
			t.Fatalf("unexpected concurrent init error: %v", err)
		}
	}
	if okCount != 1 || existsCount != workers-1 {
		t.Fatalf("concurrent init outcomes: ok=%d exists=%d, want 1 and %d", okCount, existsCount, workers-1)
	}
	if _, err := OpenWorkspace(dir, func() int64 { return now }, rand.Reader); err != nil {
		t.Fatalf("workspace corrupted after concurrent init: %v", err)
	}
	if _, err := json.Marshal(SecretRotation{}); err != nil {
		t.Fatal(err)
	}
}
