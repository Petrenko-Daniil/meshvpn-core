package meshctl

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	fxcbor "github.com/fxamacker/cbor/v2"

	"meshvpn.local/core/cbor"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/extsub"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
)

func mustTestCBOR(t *testing.T, v any) cbor.RawMessage {
	t.Helper()
	b, err := cbor.Marshal(v)
	if err != nil {
		t.Fatalf("cbor.Marshal(%T): %v", v, err)
	}
	return cbor.RawMessage(b)
}

func TestExternalGenerationsRequiresLiveSealedCiphertext(t *testing.T) {
	sealed := bytes.Repeat([]byte{0xaa}, extsub.MinWireSize)
	shortSealed := bytes.Repeat([]byte{0xaa}, extsub.MinWireSize-1)

	// Records without sealed ciphertext, revoked resources, or released/cooldown
	// leases must not count as generation 0.
	revResID := bytes.Repeat([]byte{0x11}, extsub.ResourceIDSize)
	revResKey := oplog.EntityKey{Type: oplog.EntityResource, ID: string(revResID)}

	st := &oplog.State{
		Entities: map[oplog.EntityKey]map[uint64]cbor.RawMessage{
			{Type: oplog.EntityResource, ID: "res-empty"}: {},
			{Type: oplog.EntityResource, ID: "res-short-sealed"}: {
				oplog.ResourceKind:         mustTestCBOR(t, ResourceKindExtSub),
				oplog.ResourceSourceKind:   mustTestCBOR(t, ResourceSourceInline),
				oplog.ResourceSourceSealed: mustTestCBOR(t, shortSealed),
				oplog.ResourceSecretGen:    mustTestCBOR(t, uint64(0)),
			},
			{Type: oplog.EntityResource, ID: "res-node-traffic"}: {
				oplog.ResourceKind:         mustTestCBOR(t, ResourceKindNodeTraffic),
				oplog.ResourceSourceSealed: mustTestCBOR(t, sealed),
				oplog.ResourceSecretGen:    mustTestCBOR(t, uint64(0)),
			},
			{Type: oplog.EntityResource, ID: "missing-src-kind"}: {
				oplog.ResourceKind:         mustTestCBOR(t, ResourceKindExtSub),
				oplog.ResourceSourceSealed: mustTestCBOR(t, sealed),
			},
			{Type: oplog.EntityResource, ID: "missing-res-kind"}: {
				oplog.ResourceSourceKind:   mustTestCBOR(t, ResourceSourceInline),
				oplog.ResourceSourceSealed: mustTestCBOR(t, sealed),
			},
			revResKey: {
				oplog.ResourceKind:         mustTestCBOR(t, ResourceKindExtSub),
				oplog.ResourceSourceKind:   mustTestCBOR(t, ResourceSourceInline),
				oplog.ResourceSourceSealed: mustTestCBOR(t, sealed),
				oplog.ResourceSecretGen:    mustTestCBOR(t, uint64(0)),
			},
			{Type: oplog.EntitySeatLease, ID: "seat-no-profile-active"}: {
				oplog.SeatState: mustTestCBOR(t, uint64(oplog.SeatActive)),
			},
			{Type: oplog.EntitySeatLease, ID: "seat-released-no-gen"}: {
				oplog.SeatState: mustTestCBOR(t, uint64(oplog.SeatReleased)),
			},
			{Type: oplog.EntitySeatLease, ID: "seat-cooldown-no-gen"}: {
				oplog.SeatState: mustTestCBOR(t, uint64(oplog.SeatCooldown)),
			},
			{Type: oplog.EntitySeatLease, ID: "seat-released-with-sealed"}: {
				oplog.SeatState:         mustTestCBOR(t, uint64(oplog.SeatReleased)),
				oplog.SeatProfileSealed: mustTestCBOR(t, sealed),
				oplog.SeatSecretGen:     mustTestCBOR(t, uint64(0)),
			},
			{Type: oplog.EntitySeatLease, ID: "seat-cooldown-with-sealed"}: {
				oplog.SeatState:         mustTestCBOR(t, uint64(oplog.SeatCooldown)),
				oplog.SeatProfileSealed: mustTestCBOR(t, sealed),
				oplog.SeatSecretGen:     mustTestCBOR(t, uint64(0)),
			},
			{Type: oplog.EntitySeatLease, ID: "seat-missing-state"}: {
				oplog.SeatProfileSealed: mustTestCBOR(t, sealed),
				oplog.SeatSecretGen:     mustTestCBOR(t, uint64(0)),
			},
			{Type: oplog.EntitySeatLease, ID: "seat-of-revoked-resource"}: {
				oplog.SeatResource:      mustTestCBOR(t, revResID),
				oplog.SeatState:         mustTestCBOR(t, uint64(oplog.SeatActive)),
				oplog.SeatProfileSealed: mustTestCBOR(t, sealed),
				oplog.SeatSecretGen:     mustTestCBOR(t, uint64(0)),
			},
			{Type: oplog.EntityUser, ID: "u"}: {},
		},
		Revoked: map[oplog.EntityKey]bool{revResKey: true},
	}
	projection := &oplog.SeatProjection{Seats: []oplog.SeatView{
		{LeaseID: []byte("seat-no-profile-active"), Compiled: true},
		{LeaseID: []byte("seat-released-with-sealed")},
		{LeaseID: []byte("seat-cooldown-with-sealed")},
	}}
	if previous, stale := externalGenerations(st, projection, 1); previous || stale {
		t.Fatalf("unsealed/revoked/released records counted at gen 1: previous=%v stale=%v", previous, stale)
	}
	if previous, stale := externalGenerations(st, projection, 2); previous || stale {
		t.Fatalf("unsealed/revoked/released records counted at gen 2: previous=%v stale=%v", previous, stale)
	}

	// A non-revoked ext_sub Resource with source_sealed and omitted secret_gen
	// defaults to generation 0, matching server/extsub/authfetch.
	stRes := &oplog.State{Entities: map[oplog.EntityKey]map[uint64]cbor.RawMessage{
		{Type: oplog.EntityResource, ID: "sealed-source-id"}: {
			oplog.ResourceKind:         mustTestCBOR(t, ResourceKindExtSub),
			oplog.ResourceSourceKind:   mustTestCBOR(t, ResourceSourceInline),
			oplog.ResourceSourceSealed: mustTestCBOR(t, sealed),
		},
	}}
	if previous, stale := externalGenerations(stRes, projection, 1); !previous || stale {
		t.Fatalf("sealed resource without secret_gen at gen 1: previous=%v stale=%v, want previous only", previous, stale)
	}
	if previous, stale := externalGenerations(stRes, projection, 2); previous || !stale {
		t.Fatalf("sealed resource without secret_gen at gen 2: previous=%v stale=%v, want stale only", previous, stale)
	}

	// Active and draining SeatLeases with profile_sealed count at their secret_gen.
	for _, state := range []uint8{oplog.SeatActive, oplog.SeatDraining} {
		stSeat := &oplog.State{Entities: map[oplog.EntityKey]map[uint64]cbor.RawMessage{
			{Type: oplog.EntitySeatLease, ID: "seat"}: {
				oplog.SeatState:         mustTestCBOR(t, uint64(state)),
				oplog.SeatProfileSealed: mustTestCBOR(t, sealed),
				oplog.SeatSecretGen:     mustTestCBOR(t, uint64(0)),
			},
		}}
		live := &oplog.SeatProjection{Seats: []oplog.SeatView{{LeaseID: []byte("seat"), State: state, Compiled: true}}}
		if previous, stale := externalGenerations(stSeat, live, 1); !previous || stale {
			t.Fatalf("state=%d sealed seat at gen 1: previous=%v stale=%v, want previous only", state, previous, stale)
		}
		if previous, stale := externalGenerations(stSeat, live, 2); previous || !stale {
			t.Fatalf("state=%d sealed seat at gen 2: previous=%v stale=%v, want stale only", state, previous, stale)
		}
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
	dir, _ := initKeysTestState(t)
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
	dir, _ := initKeysTestState(t)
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

	// Windows may preserve another spelling for the same lock file.
	if runtime.GOOS == "windows" {
		if err := os.Rename(filepath.Join(dir, stateLockName), filepath.Join(dir, strings.ToUpper(stateLockName))); err != nil {
			t.Fatal(err)
		}
	}
	// BackupState with a trailing slash must skip .meshctl.lock and succeed while shared lock is held.
	unlock, err := lockStateDirContext(t.Context(), dir, false)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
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
		if strings.EqualFold(hdr.Name, stateLockName) {
			t.Fatalf("backup archive unexpectedly included %s", stateLockName)
		}
	}
}

func TestLongLivedNetworkCommandsDoNotHoldStateLock(t *testing.T) {
	dir, _ := initKeysTestState(t)
	now := int64(1_700_000_010_000)

	// Start a stub TLS server whose handler acquires an exclusive lock on targetDir
	// during the HTTP request. If status, sync push, or init kept the lock across
	// HTTP calls, the handler's lock attempt would time out and fail the request.
	var lockTargetMu sync.Mutex
	lockTarget := dir
	var lockCheckErr error
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 200*time.Millisecond)
		defer cancel()
		lockTargetMu.Lock()
		target := lockTarget
		lockTargetMu.Unlock()
		u, err := lockStateDirContext(ctx, target, true)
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

	freshInitDir := filepath.Join(t.TempDir(), "fresh-init")
	lockTargetMu.Lock()
	lockTarget = freshInitDir
	lockCheckErr = nil
	lockTargetMu.Unlock()
	_ = app.Execute(context.Background(), []string{
		"init", "--state-dir", freshInitDir, "--name", "net-init", "--no-passphrase", "--authority", srv.URL,
	})
	if lockCheckErr != nil {
		t.Fatalf("init held state lock across post-save HTTP I/O: %v", lockCheckErr)
	}
	if _, err := OpenWorkspace(freshInitDir, func() int64 { return now }, rand.Reader); err != nil {
		t.Fatalf("init workspace missing after online submit attempt: %v", err)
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

// initFailRand passes rand.Reader calls until config.json exists inside stateDir
// (which happens only after cmdInit holds the exclusive lock), signals lockedCh,
// waits for proceedCh, and then fails so cmdInit runs its rollback defer.
type initFailRand struct {
	stateDir  string
	lockedCh  chan struct{}
	proceedCh chan struct{}
	once      sync.Once
}

func (r *initFailRand) Read(p []byte) (int, error) {
	if _, err := os.Stat(filepath.Join(r.stateDir, "config.json")); err == nil {
		r.once.Do(func() { close(r.lockedCh) })
		<-r.proceedCh
		return 0, errors.New("injected rng failure")
	}
	return rand.Reader.Read(p)
}

func TestCmdInitRollbackRemovesLockWhileLockedAndSerializesWaiters(t *testing.T) {
	t.Run("non-init waiter never acquires lock on deleted inode", func(t *testing.T) {
		tmp := t.TempDir()
		dir := filepath.Join(tmp, "fresh")
		passFile := filepath.Join(tmp, "pass")
		if err := os.WriteFile(passFile, []byte("init-passphrase\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		lockedCh := make(chan struct{})
		proceedCh := make(chan struct{})
		app1 := &App{
			Stdin:  strings.NewReader(""),
			Stdout: io.Discard,
			Stderr: io.Discard,
			Now:    func() int64 { return 1_700_000_010_000 },
			Rand:   &initFailRand{stateDir: dir, lockedCh: lockedCh, proceedCh: proceedCh},
		}

		err1Ch := make(chan error, 1)
		go func() {
			err1Ch <- app1.Execute(context.Background(), []string{
				"init", "--state-dir", dir, "--name", "fail", "--passphrase-file", passFile,
			})
		}()

		<-lockedCh

		type lockRes struct {
			unlock func()
			err    error
		}
		waiterCh := make(chan lockRes, 1)
		go func() {
			u, err := lockStateDirContext(context.Background(), dir, true)
			waiterCh <- lockRes{unlock: u, err: err}
		}()

		// Give waiter goroutine time to open .meshctl.lock and block in flock/LockFileEx.
		time.Sleep(100 * time.Millisecond)
		close(proceedCh)

		if err1 := <-err1Ch; err1 == nil {
			t.Fatal("expected init to fail on injected rng failure")
		}
		res2 := <-waiterCh
		if res2.err == nil {
			res2.unlock()
			t.Fatal("waiter acquired state lock on deleted lockfile inode")
		}
		if !errors.Is(res2.err, os.ErrNotExist) {
			t.Fatalf("waiter lock error = %v, want os.ErrNotExist", res2.err)
		}
		if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("failed init left state dir behind: %v", err)
		}
	})

	t.Run("concurrent init waiters serialize cleanly after rollback", func(t *testing.T) {
		tmp := t.TempDir()
		dir := filepath.Join(tmp, "fresh")
		passFile := filepath.Join(tmp, "pass")
		if err := os.WriteFile(passFile, []byte("init-passphrase\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		lockedCh := make(chan struct{})
		proceedCh := make(chan struct{})
		now := int64(1_700_000_010_000)
		app1 := &App{
			Stdin:  strings.NewReader(""),
			Stdout: io.Discard,
			Stderr: io.Discard,
			Now:    func() int64 { return now },
			Rand:   &initFailRand{stateDir: dir, lockedCh: lockedCh, proceedCh: proceedCh},
		}

		err1Ch := make(chan error, 1)
		go func() {
			err1Ch <- app1.Execute(context.Background(), []string{
				"init", "--state-dir", dir, "--name", "fail", "--passphrase-file", passFile,
			})
		}()

		<-lockedCh

		const waiters = 2
		waiterErrs := make(chan error, waiters)
		var wg sync.WaitGroup
		for range waiters {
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
				waiterErrs <- app.Execute(context.Background(), []string{
					"init", "--state-dir", dir, "--name", "retry", "--no-passphrase",
				})
			}()
		}

		time.Sleep(100 * time.Millisecond)
		close(proceedCh)

		if err1 := <-err1Ch; err1 == nil {
			t.Fatal("expected first init to fail")
		}
		wg.Wait()
		close(waiterErrs)

		var okCount, existsCount int
		for err := range waiterErrs {
			switch {
			case err == nil:
				okCount++
			case errors.Is(err, os.ErrExist):
				existsCount++
			default:
				t.Fatalf("unexpected waiter init error: %v", err)
			}
		}
		if okCount != 1 || existsCount != waiters-1 {
			t.Fatalf("waiter init outcomes: ok=%d exists=%d, want 1 and %d", okCount, existsCount, waiters-1)
		}
		if _, err := OpenWorkspace(dir, func() int64 { return now }, rand.Reader); err != nil {
			t.Fatalf("workspace corrupted after rollback + retry: %v", err)
		}
	})
}

func TestSubcommandLockingHonorsFlagSetSemantics(t *testing.T) {
	now := int64(1_700_000_010_000)

	newApp := func() *App {
		return &App{
			Stdin:  strings.NewReader(""),
			Stdout: io.Discard,
			Stderr: io.Discard,
			Now:    func() int64 { return now },
			Rand:   rand.Reader,
		}
	}

	t.Run("flag value -h still acquires exclusive lock", func(t *testing.T) {
		dir, _ := initKeysTestState(t)
		ux, err := lockStateDirContext(context.Background(), dir, true)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
		defer cancel()
		err = newApp().Execute(ctx, []string{"--offline", "user", "add", "--state-dir", dir, "--name", "-h"})
		ux()
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("user add --name -h did not wait for lock: err=%v", err)
		}
		w, err := OpenWorkspace(dir, func() int64 { return now }, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, st, err := w.EvalState(); err != nil {
			t.Fatal(err)
		} else if countUsers(st) != 0 {
			t.Fatalf("user add --name -h mutated state without lock")
		}
		if err := newApp().Execute(context.Background(), []string{"--offline", "user", "add", "--state-dir", dir, "--name", "-h"}); err != nil {
			t.Fatalf("user add --name -h after unlock: %v", err)
		}
	})

	t.Run("flag value --state-dir does not shadow real --state-dir", func(t *testing.T) {
		dir, _ := initKeysTestState(t)
		ux, err := lockStateDirContext(context.Background(), dir, true)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
		defer cancel()
		err = newApp().Execute(ctx, []string{"--offline", "user", "add", "--name", "--state-dir", "--state-dir", dir})
		ux()
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("user add --name --state-dir did not lock %s: err=%v", dir, err)
		}
		w, err := OpenWorkspace(dir, func() int64 { return now }, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, st, err := w.EvalState(); err != nil {
			t.Fatal(err)
		} else if countUsers(st) != 0 {
			t.Fatalf("user add --name --state-dir mutated state without lock")
		}
	})

	t.Run("empty post-command --state-dir resolves DefaultStateDir under lock", func(t *testing.T) {
		realDir, _ := initKeysTestState(t)
		dummyDir := t.TempDir()
		t.Setenv("MESHCTL_STATE_DIR", realDir)

		ux, err := lockStateDirContext(context.Background(), realDir, true)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
		defer cancel()
		err = newApp().Execute(ctx, []string{
			"--state-dir", dummyDir, "--offline", "authority", "secrets", "rotate", "--state-dir", "",
		})
		ux()
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("rotate with empty post-command --state-dir did not lock DefaultStateDir: err=%v", err)
		}
		w, err := OpenWorkspace(realDir, func() int64 { return now }, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if w.Config.Rotation.SecretGen != 0 {
			t.Fatalf("SecretGen changed to %d without lock", w.Config.Rotation.SecretGen)
		}
		if err := newApp().Execute(context.Background(), []string{
			"--state-dir", dummyDir, "--offline", "authority", "secrets", "rotate", "--state-dir", "",
		}); err != nil {
			t.Fatalf("rotate with empty post-command --state-dir after unlock: %v", err)
		}
		w, err = OpenWorkspace(realDir, func() int64 { return now }, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if w.Config.Rotation.SecretGen != 1 {
			t.Fatalf("SecretGen = %d, want 1", w.Config.Rotation.SecretGen)
		}
	})

	t.Run("missing directory is not skipped by lockStateDirContext", func(t *testing.T) {
		missing := filepath.Join(t.TempDir(), "does-not-exist")
		if _, err := lockStateDirContext(context.Background(), missing, true); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("lockStateDirContext on missing dir: err=%v, want os.ErrNotExist", err)
		}
		err := newApp().Execute(context.Background(), []string{"--offline", "user", "add", "--state-dir", missing, "--name", "alice"})
		if !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("user add on missing dir: err=%v, want os.ErrNotExist", err)
		}
	})

	t.Run("concurrent mutating commands serialize load-modify-save", func(t *testing.T) {
		dir, _ := initKeysTestState(t)
		out, errOut, err := runCLI(t, now, nil, "--state-dir", dir, "--offline", "--json", "user", "add", "--name", "alice")
		if err != nil {
			t.Fatalf("user add: %v\n%s", err, errOut)
		}
		var u struct {
			UserID string `json:"user_id"`
		}
		if err := json.Unmarshal([]byte(out), &u); err != nil {
			t.Fatal(err)
		}

		const workers = 4
		var seqCounter atomic.Int64
		errs := make(chan error, workers)
		var wg sync.WaitGroup
		for i := range workers {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				app := &App{
					Stdin:  strings.NewReader(""),
					Stdout: io.Discard,
					Stderr: io.Discard,
					Now:    func() int64 { return now + seqCounter.Add(1)*10 },
					Rand:   rand.Reader,
				}
				errs <- app.Execute(context.Background(), []string{
					"--state-dir", dir, "--offline", "device", "add", "--user", u.UserID, "--manual", "--label", string(rune('a' + idx)), //nolint:gosec // idx is a tiny loop index
				})
			}(i)
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			if err != nil {
				t.Fatalf("concurrent device add failed: %v", err)
			}
		}

		w, err := OpenWorkspace(dir, func() int64 { return now }, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		_, _, st, err := w.EvalState()
		if err != nil {
			t.Fatal(err)
		}
		slots := map[uint64]bool{}
		for ek, f := range st.Entities {
			if ek.Type != oplog.EntityDevice {
				continue
			}
			slots[fieldUintOr(f, oplog.DeviceSlot, 999)] = true
		}
		if len(slots) != workers {
			t.Fatalf("got %d distinct device slots, want %d: %v", len(slots), workers, slots)
		}
		for i := uint64(0); i < workers; i++ {
			if !slots[i] {
				t.Fatalf("missing slot %d in %v", i, slots)
			}
		}
	})

	t.Run("backup and restore support post-command --state-dir and backup uses shared lock", func(t *testing.T) {
		dir, _ := initKeysTestState(t)
		passFile := filepath.Join(t.TempDir(), "pass")
		if err := os.WriteFile(passFile, []byte("backup-passphrase\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		backupFile := filepath.Join(t.TempDir(), "state.meshbackup")

		ux, err := lockStateDirContext(context.Background(), dir, true)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
		defer cancel()
		err = newApp().Execute(ctx, []string{"backup", "--state-dir", dir, "--passphrase-file", passFile, "--out", backupFile})
		ux()
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("backup with post-command --state-dir did not acquire shared lock: err=%v", err)
		}

		if err := newApp().Execute(context.Background(), []string{"backup", "--state-dir", dir, "--passphrase-file", passFile, "--out", backupFile}); err != nil {
			t.Fatalf("backup failed: %v", err)
		}
		restored := filepath.Join(t.TempDir(), "restored")
		if err := newApp().Execute(context.Background(), []string{"restore", "--in", backupFile, "--passphrase-file", passFile, "--state-dir", restored}); err != nil {
			t.Fatalf("restore with post-command --state-dir failed: %v", err)
		}
		if _, err := OpenWorkspace(restored, func() int64 { return now }, rand.Reader); err != nil {
			t.Fatalf("restored workspace invalid: %v", err)
		}
	})
}

func countUsers(st *oplog.State) int {
	n := 0
	for ek := range st.Entities {
		if ek.Type == oplog.EntityUser {
			n++
		}
	}
	return n
}

func TestSecretRotationKeepsPrevExtsubAfterLocalRevocationAndRelease(t *testing.T) {
	state := filepath.Join(t.TempDir(), "state")
	now := int64(1_700_000_000_000)
	_, _, userHex, _, _ := setupExportTestNetwork(t, state, now)
	now += 10_000

	run := func(args ...string) string {
		t.Helper()
		now += 1000
		out, errOut, err := runCLI(t, now, nil, append([]string{"--state-dir", state, "--offline"}, args...)...)
		if err != nil {
			t.Fatalf("%v failed: %v\nstderr: %s", args, err, errOut)
		}
		return out
	}
	export := func(name string) exportedAuthoritySecrets {
		t.Helper()
		path := filepath.Join(t.TempDir(), name)
		run("authority", "secrets", "export", "--out", path)
		raw, err := os.ReadFile(path) //nolint:gosec // G304: test temp dir
		if err != nil {
			t.Fatal(err)
		}
		var doc exportedAuthoritySecrets
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		return doc
	}

	// 1. Import resource R0 at gen 0, assign seat 0 (sealing profile_sealed at gen 0).
	subFile := writeTempSubFile(t, sampleFakeSubContent())
	impOut := run("--json", "res", "import", "--label", "r0", "--file", subFile, "--capacity", "2")
	var imp struct {
		ResourceID string `json:"resource_id"`
	}
	if err := json.Unmarshal([]byte(impOut), &imp); err != nil {
		t.Fatal(err)
	}
	res0ID, err := hex.DecodeString(imp.ResourceID)
	if err != nil {
		t.Fatal(err)
	}
	run("res", "assign", "--res", imp.ResourceID, "--seat", "0", "--user", userHex)

	// Also add an unsealed active SeatLease on a Resource without source_sealed (e.g.
	// assigned on a machine without owner.key), plus a SeatLease later released.
	w, err := OpenWorkspace(state, func() int64 { return now }, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	netID, err := w.NetworkID()
	if err != nil {
		t.Fatal(err)
	}
	adminRec, err := w.ResolveAdminKey("", nil, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	adminPriv, err := adminRec.PrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	pub := adminPriv.Public()
	kid := chain.KeyIDOf(chain.KeyTypeEd25519, pub[:])
	ch, err := w.Chain()
	if err != nil {
		t.Fatal(err)
	}
	head, _ := ch.Head()
	set, err := w.OpSet()
	if err != nil {
		t.Fatal(err)
	}
	signAndPut := func(body oplog.OpBody, deps [][]byte) oplog.Hash {
		t.Helper()
		now += 1000
		inc, seq, prev, nErr := w.NextAuthorSeq(kid, true)
		if nErr != nil {
			t.Fatal(nErr)
		}
		ts := hlc.New(now, 0)
		_, rawOp, opHash, sErr := SignAndValidateOp(ch, set, netID, adminRec, inc, seq, prev, head, ts, body, deps)
		if sErr != nil {
			t.Fatal(sErr)
		}
		if _, _, pErr := w.Store.PutOp(rawOp); pErr != nil {
			t.Fatal(pErr)
		}
		if rErr := w.RecordAuthorOp(kid, inc, seq, opHash, ts.Uint64()); rErr != nil {
			t.Fatal(rErr)
		}
		if _, aErr := set.Add(rawOp); aErr != nil {
			t.Fatal(aErr)
		}
		return opHash
	}

	// Revoke R0 via ActionRevoke, and release seat 0 of R0.
	run("res", "release", "--res", imp.ResourceID, "--seat", "0")
	// Reload workspace after CLI call before signing another op.
	w, err = OpenWorkspace(state, func() int64 { return now }, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ch, set, _, err = w.EvalState()
	if err != nil {
		t.Fatal(err)
	}
	head, _ = ch.Head()

	signAndPut(oplog.OpBody{
		Entity: oplog.EntityRef{Type: oplog.EntityResource, ID: res0ID},
		Action: oplog.ActionRevoke,
	}, nil)

	// Add an ext_sub resource without source_sealed and an active SeatLease without profile_sealed.
	unsealedResID, unsealedResBody, err := BuildResourcePutBody(ResourceSpec{
		ID:       bytes.Repeat([]byte{0x44}, extsub.ResourceIDSize),
		Label:    "no-source",
		Kind:     ResourceKindExtSub,
		Delivery: ResourceDeliveryGateway,
	})
	if err != nil {
		t.Fatal(err)
	}
	unsealedResHash := signAndPut(unsealedResBody, nil)
	_, _, _, stNow, err := w.EvalAtNow()
	if err != nil {
		t.Fatal(err)
	}
	gwNodeID, err := resolveGatewayNode(stNow, "")
	if err != nil {
		t.Fatal(err)
	}
	userIDBytes, err := hex.DecodeString(userHex)
	if err != nil {
		t.Fatal(err)
	}
	_, unsealedSeatBody, err := BuildSeatLeaseAssignBody(SeatLeaseAssignSpec{
		ResourceID:  unsealedResID,
		SeatIdx:     0,
		LeaseEpoch:  0,
		HolderKind:  oplog.HolderNode,
		HolderID:    gwNodeID,
		State:       oplog.SeatActive,
		Beneficiary: userIDBytes,
	})
	if err != nil {
		t.Fatal(err)
	}
	signAndPut(unsealedSeatBody, [][]byte{unsealedResHash[:]})

	// Local revocations do not rule out generation-zero sources on the authority.
	doc0 := export("gen0.json")
	run("authority", "secrets", "rotate")
	doc1 := export("gen1.json")
	if doc1.SecretGen != 1 {
		t.Fatalf("SecretGen = %d, want 1", doc1.SecretGen)
	}
	if doc1.PrevExtsubSecretHex != doc0.ExtsubSecretHex {
		t.Fatal("lost the generation-zero external key after local revocation")
	}

	// Now assign seat 1 on unsealedRes at gen 1 (creating active profile_sealed at gen 1),
	// then rotate to gen 2: gen 1 must remain available even after release.
	now += 1000
	run("res", "assign", "--res", hex.EncodeToString(unsealedResID), "--seat", "1", "--user", userHex)
	run("authority", "secrets", "rotate")
	doc2Active := export("gen2-active.json")
	if doc2Active.PrevExtsubSecretHex != doc1.ExtsubSecretHex {
		t.Fatalf("active gen-1 profile_sealed did not export gen-1 PrevExtsubSecretHex")
	}
	run("res", "release", "--res", hex.EncodeToString(unsealedResID), "--seat", "1")
	doc2Released := export("gen2-released.json")
	if doc2Released.PrevExtsubSecretHex != doc1.ExtsubSecretHex {
		t.Fatal("lost the generation-one external key after local release")
	}
}

func TestRotationKeepsPreviousKeyForInactiveSeatProfiles(t *testing.T) {
	for _, reason := range []string{"expiry", "revoked holder", "over capacity"} {
		t.Run(reason, func(t *testing.T) {
			dir := t.TempDir()
			state := filepath.Join(dir, "state")
			now := int64(1_700_000_000_000)
			node, _, user, _, _ := setupExportTestNetwork(t, state, now)
			now += 10_000
			run := func(args ...string) string {
				t.Helper()
				_, stderr, err := runCLI(t, now, nil, append([]string{"--state-dir", state, "--offline"}, args...)...)
				if err != nil {
					t.Fatalf("%v: %v", args, err)
				}
				return stderr
			}
			check := func() {
				t.Helper()
				file := filepath.Join(t.TempDir(), "export.json")
				run("authority", "secrets", "export", "--out", file)
				raw, err := os.ReadFile(file) //nolint:gosec // test-owned path
				if err != nil {
					t.Fatal(err)
				}
				var fields map[string]json.RawMessage
				if err := json.Unmarshal(raw, &fields); err != nil {
					t.Fatal(err)
				}
				if _, got := fields["prev_extsub_secret_hex"]; !got {
					t.Error("missing previous external key")
				}
			}

			// Only the profile uses generation zero. The source already uses one.
			run("res", "import", "--label", "test", "--file", writeTempSubFile(t, sampleFakeSubContent()), "--secret-gen", "1", "--capacity", "5")
			seat := "0"
			if reason == "over capacity" {
				seat = "4"
			}
			now += 1000
			run("res", "assign", "--res", "test", "--seat", seat, "--user", user, "--not-after", "1700000020")
			if reason == "over capacity" {
				// The seat is shed once the capacity drops below it.
				now += 1000
				lowerResourceCapacity(t, state, now, 4)
			}
			run("authority", "secrets", "rotate")
			now = 1_700_000_019_999
			check()
			switch reason {
			case "expiry":
				now++
			case "revoked holder":
				run("node", "revoke", "--id", node)
			}
			check()
			if strings.Contains(run("authority", "secrets", "rotate"), "predates") {
				t.Error("inactive profile caused stale-generation warning")
			}
		})
	}
}

func TestLateCommandCannotRecreateLockDuringInitRollback(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	unlock, _, err := lockInitDirContext(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	err = os.Remove(filepath.Join(dir, stateLockName))
	unlock()
	if err != nil {
		t.Fatal(err)
	}

	// Start a fresh command between CloseHandle and RemoveDirectory.
	for _, exclusive := range []bool{false, true} {
		u, err := lockStateDirContext(t.Context(), dir, exclusive)
		if err == nil {
			u()
			t.Fatal("late command recreated the lock during rollback")
		}
		if !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
	}
	if err := os.Remove(dir); err != nil {
		t.Fatalf("rollback left a directory blocking restore: %v", err)
	}
}

func TestInitRollbackAllowsRestore(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "new")
	passFile := filepath.Join(dir, "pass")
	pass := []byte("rollback-test")
	if err := os.WriteFile(passFile, pass, 0o600); err != nil {
		t.Fatal(err)
	}
	source, _ := initKeysTestState(t)
	backup := filepath.Join(dir, "backup")
	if err := BackupState(source, backup, rand.Reader, pass); err != nil {
		t.Fatal(err)
	}
	r := &initFailRand{stateDir: target, lockedCh: make(chan struct{}), proceedCh: make(chan struct{})}
	close(r.proceedCh)
	app := &App{Rand: r, Stdout: io.Discard, Stderr: io.Discard}
	// A trailing dot denotes the same directory but cannot itself be removed on Unix.
	stateArg := target + string(os.PathSeparator) + "."
	err := app.Execute(t.Context(), []string{"--offline", "init", "--state-dir", stateArg, "--passphrase-file", passFile})
	if err == nil || !strings.Contains(err.Error(), "injected rng failure") {
		t.Fatalf("expected injected failure, got %v", err)
	}
	if err := RestoreState(backup, target, pass, nil); err != nil {
		t.Fatalf("restore after failed init: %v", err)
	}
}

func TestInitDanglingStateDir(t *testing.T) {
	dir := t.TempDir()
	link := filepath.Join(dir, "state")
	if err := os.Symlink(filepath.Join(dir, "missing"), link); err != nil {
		t.Skip(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	unlock, _, err := lockInitDirContext(ctx, link)
	if err == nil {
		unlock()
		t.Fatal("locked dangling symlink")
	}
	if !strings.Contains(err.Error(), "symlink") || !strings.Contains(err.Error(), link) {
		t.Fatalf("want error identifying dangling state symlink, got %v", err)
	}
}

func TestStateLockNeverCreatesSymlinkTarget(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "missing")
	if err := os.Symlink(target, filepath.Join(dir, stateLockName)); err != nil {
		t.Skip(err)
	}
	if unlock, err := lockStateDirContext(t.Context(), dir, true); err == nil {
		unlock()
		t.Fatal("locked through a symlink")
	}
	if _, err := os.Lstat(target); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("lock created symlink target: %v", err)
	}
}

func TestBackupThroughStateDirSymlink(t *testing.T) {
	state, _ := initKeysTestState(t)
	dir := t.TempDir()
	link := filepath.Join(dir, "link")
	if err := os.Symlink(state, link); err != nil {
		t.Skip(err)
	}
	backup := filepath.Join(dir, "backup")
	pass := []byte("backup-test")
	if err := BackupState(link, backup, rand.Reader, pass); err != nil {
		t.Fatal(err)
	}
	if err := RestoreState(backup, filepath.Join(dir, "restored"), pass, nil); err != nil {
		t.Fatalf("restore from linked state directory: %v", err)
	}
}

// lowerResourceCapacity signs a capacity change of the only resource of state.
func lowerResourceCapacity(t *testing.T, state string, now int64, capacity uint64) {
	t.Helper()
	w, err := OpenWorkspace(state, func() int64 { return now }, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	netID, err := w.NetworkID()
	if err != nil {
		t.Fatal(err)
	}
	adminRec, err := w.ResolveAdminKey("", nil, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	priv, err := adminRec.PrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	pub := priv.Public()
	kid := chain.KeyIDOf(chain.KeyTypeEd25519, pub[:])
	ch, set, st, err := w.EvalState()
	if err != nil {
		t.Fatal(err)
	}
	var id []byte
	for k := range st.Entities {
		if k.Type == oplog.EntityResource {
			id = []byte(k.ID)
		}
	}
	raw, err := marshalField(capacity)
	if err != nil {
		t.Fatal(err)
	}
	inc, seq, prev, err := w.NextAuthorSeq(kid, true)
	if err != nil {
		t.Fatal(err)
	}
	head, _ := ch.Head()
	ts := hlc.New(now, 0)
	body := oplog.OpBody{
		Entity: oplog.EntityRef{Type: oplog.EntityResource, ID: id},
		Action: oplog.ActionPut,
		Fields: map[uint64]fxcbor.RawMessage{oplog.ResourceCapacity: raw},
	}
	_, rawOp, opHash, err := SignAndValidateOp(ch, set, netID, adminRec, inc, seq, prev, head, ts, body, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := w.Store.PutOp(rawOp); err != nil {
		t.Fatal(err)
	}
	if err := w.RecordAuthorOp(kid, inc, seq, opHash, ts.Uint64()); err != nil {
		t.Fatal(err)
	}
}
