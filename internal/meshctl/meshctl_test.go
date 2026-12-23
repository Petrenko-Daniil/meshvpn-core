package meshctl

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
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
	"sync/atomic"
	"testing"

	"meshvpn.local/core/bundle"
	"meshvpn.local/core/cbor"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/creds"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/env"
	"meshvpn.local/core/extsub"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
	"meshvpn.local/core/sync"
)

type fixedClock struct {
	nowMs atomic.Int64
}

func (c *fixedClock) Now() int64                            { return c.nowMs.Load() }
func (c *fixedClock) AfterFunc(_ int64, _ func()) env.Timer { return nil }

type stubAuthority struct {
	t        *testing.T
	netID    chain.Hash
	nodeID   [32]byte
	signPriv crypto.PrivateKey
	signPub  crypto.PublicKey
	store    *sync.MemStore
	clock    *fixedClock
	auth     *sync.Authority
	server   *httptest.Server
	failCode atomic.Int32 // if != 0, return this HTTP status with ErrorResponse
	reqCount atomic.Int32
}

func newStubAuthority(t *testing.T, netID chain.Hash, seedByte byte, nowMs int64, initialAUMs [][]byte) *stubAuthority {
	t.Helper()
	priv, err := crypto.NewKeyFromSeed(bytes.Repeat([]byte{seedByte}, crypto.SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	pub := priv.Public()
	nidBytes, err := creds.NodeID(pub[:])
	if err != nil {
		t.Fatal(err)
	}
	var nid [32]byte
	copy(nid[:], nidBytes)

	st := sync.NewMemStore()
	for _, raw := range initialAUMs {
		if _, _, err := st.AddAUM(raw); err != nil {
			t.Fatalf("seed stub authority AUM: %v", err)
		}
	}
	clk := &fixedClock{}
	clk.nowMs.Store(nowMs)
	auth := sync.NewAuthority(sync.AuthorityConfig{
		NetworkID:   netID,
		AuthorityID: nid,
		Store:       st,
		Clock:       clk,
	})

	cert, err := BuildEd25519Cert(priv)
	if err != nil {
		t.Fatal(err)
	}

	s := &stubAuthority{
		t:        t,
		netID:    netID,
		nodeID:   nid,
		signPriv: priv,
		signPub:  pub,
		store:    st,
		clock:    clk,
		auth:     auth,
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(s.serveHTTP))
	srv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		ClientAuth:   tls.RequestClientCert,
		Certificates: []tls.Certificate{cert},
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	s.server = srv
	return s
}

func (s *stubAuthority) endpoint() AuthorityEndpoint {
	return AuthorityEndpoint{
		URL:     s.server.URL,
		SignKey: hex.EncodeToString(s.signPub[:]),
		NodeID:  hex.EncodeToString(s.nodeID[:]),
	}
}

func (s *stubAuthority) authenticateCaller(r *http.Request) sync.Caller {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return sync.Caller{Role: sync.CallerAnonymous, ID: r.RemoteAddr}
	}
	pub, ok := r.TLS.PeerCertificates[0].PublicKey.(ed25519.PublicKey)
	if !ok || len(pub) != ed25519.PublicKeySize {
		return sync.Caller{Role: sync.CallerAnonymous, ID: r.RemoteAddr}
	}
	kid := chain.KeyIDOf(chain.KeyTypeEd25519, pub)
	head, hasHead := s.store.ChainHead()
	if !hasHead {
		return sync.Caller{Role: sync.CallerAnonymous, ID: hex.EncodeToString(kid[:])}
	}
	cs, ok := s.store.ChainState(head)
	if !ok {
		return sync.Caller{Role: sync.CallerAnonymous, ID: hex.EncodeToString(kid[:])}
	}
	if _, active := cs.Key(kid); active {
		return sync.Caller{Role: sync.CallerAdmin, ID: hex.EncodeToString(kid[:])}
	}
	return sync.Caller{Role: sync.CallerAnonymous, ID: hex.EncodeToString(kid[:])}
}

func (s *stubAuthority) authenticateBootstrapSubmitOp(r *http.Request, body []byte) (sync.Caller, bool) {
	if _, hasHead := s.store.ChainHead(); hasHead {
		return sync.Caller{}, false
	}
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return sync.Caller{}, false
	}
	pub, ok := r.TLS.PeerCertificates[0].PublicKey.(ed25519.PublicKey)
	if !ok || len(pub) != ed25519.PublicKeySize {
		return sync.Caller{}, false
	}
	req, err := sync.DecodeSubmitOpRequest(body)
	if err != nil || !bytes.Equal(req.NetworkID, s.netID[:]) || len(req.AUMs) == 0 {
		return sync.Caller{}, false
	}
	ch := chain.New()
	for i, rawAUM := range req.AUMs {
		a, err := chain.Decode(rawAUM)
		if err != nil {
			return sync.Caller{}, false
		}
		if i == 0 {
			ah, err := a.Hash()
			if err != nil || a.Kind != chain.KindGenesis || ah != s.netID {
				return sync.Caller{}, false
			}
		}
		if _, err := ch.Add(rawAUM); err != nil {
			return sync.Caller{}, false
		}
	}
	head, ok := ch.Head()
	if !ok {
		return sync.Caller{}, false
	}
	cs, ok := ch.State(head)
	if !ok {
		return sync.Caller{}, false
	}
	kid := chain.KeyIDOf(chain.KeyTypeEd25519, pub)
	if _, active := cs.Key(kid); !active {
		return sync.Caller{}, false
	}
	return sync.Caller{Role: sync.CallerAdmin, ID: hex.EncodeToString(kid[:])}, true
}

func (s *stubAuthority) serveHTTP(w http.ResponseWriter, r *http.Request) {
	s.reqCount.Add(1)
	if fc := int(s.failCode.Load()); fc != 0 {
		er := &sync.ErrorResponse{Version: sync.ProtocolVersion, Code: sync.CodeUnavailable, Detail: "simulated outage"}
		b, _ := er.Encode()
		w.Header().Set("Content-Type", contentTypeCBOR)
		w.WriteHeader(fc)
		_, _ = w.Write(b)
		return
	}

	caller := s.authenticateCaller(r)
	switch {
	case r.Method == http.MethodGet && r.URL.Path == sync.PathHealth:
		status, body := s.auth.HandleHealthRaw(caller)
		w.Header().Set("Content-Type", contentTypeCBOR)
		w.WriteHeader(status)
		_, _ = w.Write(body) //nolint:gosec // G705: binary CBOR response with application/cbor content type
	case r.Method == http.MethodPost && (r.URL.Path == sync.PathSubmitOp || r.URL.Path == sync.PathSyncDigest || r.URL.Path == sync.PathSyncOps):
		if r.Header.Get("Content-Type") != contentTypeCBOR {
			er := &sync.ErrorResponse{Version: sync.ProtocolVersion, Code: sync.CodeUnsupportedMediaType}
			b, _ := er.Encode()
			w.Header().Set("Content-Type", contentTypeCBOR)
			w.WriteHeader(http.StatusUnsupportedMediaType)
			_, _ = w.Write(b)
			return
		}
		raw, err := io.ReadAll(io.LimitReader(r.Body, sync.MaxSubmitOpRequestBytes+1))
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if r.URL.Path == sync.PathSubmitOp && caller.Role == sync.CallerAnonymous {
			if bootCaller, ok := s.authenticateBootstrapSubmitOp(r, raw); ok {
				caller = bootCaller
			}
		}
		var status int
		var body []byte
		switch r.URL.Path {
		case sync.PathSubmitOp:
			status, body = s.auth.HandleSubmitOpRaw(caller, raw)
		case sync.PathSyncDigest:
			status, body = s.auth.HandleSyncDigestRaw(caller, raw)
		case sync.PathSyncOps:
			status, body = s.auth.HandleSyncOpsRaw(caller, raw)
		}
		w.Header().Set("Content-Type", contentTypeCBOR)
		w.WriteHeader(status)
		_, _ = w.Write(body) //nolint:gosec // G705: binary CBOR response with application/cbor content type
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func runCLI(t *testing.T, nowMs int64, exp Exporter, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	var outBuf, errBuf bytes.Buffer
	app := &App{
		Stdin:    strings.NewReader(""),
		Stdout:   &outBuf,
		Stderr:   &errBuf,
		Now:      func() int64 { return nowMs },
		Rand:     rand.Reader,
		Exporter: exp,
	}
	err = app.Execute(context.Background(), args)
	return outBuf.String(), errBuf.String(), err
}

func assertMode0600(t *testing.T, path string) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}
	if runtime.GOOS == "windows" {
		return
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("file %s mode = %04o, want 0600", path, got)
	}
}

func TestKeyringEncryptedAndPlain(t *testing.T) {
	dir := t.TempDir()
	passFile := filepath.Join(dir, "pass.txt")
	if err := os.WriteFile(passFile, []byte("correct horse battery staple\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	stateDir := filepath.Join(dir, "state-enc")

	// Encrypted init via --passphrase-file
	out, errOut, err := runCLI(t, 1_700_000_000_000, nil,
		"--state-dir", stateDir, "--passphrase-file", passFile,
		"init", "--name", "enc-net")
	if err != nil {
		t.Fatalf("init encrypted failed: %v\nstderr: %s", err, errOut)
	}
	if strings.Contains(errOut, "WARNING") {
		t.Fatalf("unexpected plain warning when passphrase was given: %s", errOut)
	}
	ownerPath := filepath.Join(stateDir, "owner.key")
	assertMode0600(t, ownerPath)
	assertMode0600(t, filepath.Join(stateDir, "config.json"))

	// Ensure wrong / missing passphrase fails.
	if _, err := LoadOwnerSecrets(stateDir, nil, io.Discard); !errors.Is(err, ErrPassphraseRequired) {
		t.Fatalf("expected ErrPassphraseRequired, got %v", err)
	}
	if _, err := LoadOwnerSecrets(stateDir, []byte("wrong-pass"), io.Discard); err == nil {
		t.Fatalf("expected decryption error with wrong passphrase")
	}
	pass, err := ResolvePassphrase(passFile)
	if err != nil {
		t.Fatal(err)
	}
	owner, err := LoadOwnerSecrets(stateDir, pass, io.Discard)
	if err != nil {
		t.Fatalf("load encrypted owner secrets: %v", err)
	}

	// Ensure secrets are redacted in String/GoString and absent from CLI output.
	if strings.Contains(owner.String(), hex.EncodeToString(owner.MasterSecret)) ||
		strings.Contains(owner.String(), hex.EncodeToString(owner.RootSeed)) {
		t.Fatalf("OwnerSecrets.String leaked secrets: %s", owner.String())
	}
	if strings.Contains(out, hex.EncodeToString(owner.RootSeed)) ||
		strings.Contains(out, hex.EncodeToString(owner.MasterSecret)) {
		t.Fatalf("init stdout leaked secret material")
	}

	// Key add + revoke with encrypted keyring.
	out, errOut, err = runCLI(t, 1_700_000_001_000, nil,
		"--state-dir", stateDir, "--passphrase-file", passFile,
		"key", "add", "--label", "ops-admin", "--json")
	if err != nil {
		t.Fatalf("key add failed: %v\nstderr: %s", err, errOut)
	}
	var addResp struct {
		KeyID   string `json:"key_id"`
		KeyFile string `json:"key_file"`
	}
	if err := json.Unmarshal([]byte(out), &addResp); err != nil {
		t.Fatal(err)
	}
	assertMode0600(t, addResp.KeyFile)

	if _, errOut, err = runCLI(t, 1_700_000_002_000, nil,
		"--state-dir", stateDir, "--passphrase-file", passFile,
		"key", "revoke", "--id", addResp.KeyID, "--mode", "forward"); err != nil {
		t.Fatalf("key revoke failed: %v\nstderr: %s", err, errOut)
	}

	// Plain 0600 owner key must emit a warning.
	plainDir := filepath.Join(dir, "state-plain")
	_, plainErrOut, err := runCLI(t, 1_700_000_000_000, nil,
		"--state-dir", plainDir, "init", "--name", "plain-net", "--no-passphrase")
	if err != nil {
		t.Fatalf("plain init failed: %v\nstderr: %s", err, plainErrOut)
	}
	if !strings.Contains(plainErrOut, "WARNING:") || !strings.Contains(plainErrOut, "0600") {
		t.Fatalf("expected plain key warning on stderr, got %q", plainErrOut)
	}
	assertMode0600(t, filepath.Join(plainDir, "owner.key"))
}

func TestCLICommandsAgainstStubAuthority(t *testing.T) {
	nowMs := int64(1_700_000_000_000)
	stateDir := filepath.Join(t.TempDir(), "state")

	// 1. Initialize network locally.
	out, errOut, err := runCLI(t, nowMs, nil,
		"--state-dir", stateDir, "--json", "init", "--name", "test-mesh", "--no-passphrase")
	if err != nil {
		t.Fatalf("init failed: %v\nstderr: %s", err, errOut)
	}
	var initInfo struct {
		NetworkID  string `json:"network_id"`
		AdminKeyID string `json:"admin_key_id"`
		NetworkOp  string `json:"network_op"`
	}
	if err := json.Unmarshal([]byte(out), &initInfo); err != nil {
		t.Fatalf("parse init json: %v", err)
	}

	w, err := OpenWorkspace(stateDir, func() int64 { return nowMs }, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	netID, _ := w.NetworkID()
	head, _ := w.Store.ChainHead()
	initialAUMs, _, err := w.ChainPath(head)
	if err != nil {
		t.Fatal(err)
	}

	// 2. Start an ADR-0031 TLS 1.3 Ed25519 mTLS authority stub seeded with the init chain.
	authStub := newStubAuthority(t, netID, 42, nowMs, initialAUMs)
	ep := authStub.endpoint()
	if _, errOut, err := runCLI(t, nowMs, nil,
		"--state-dir", stateDir,
		"authority", "add", "--url", ep.URL, "--sign-key", ep.SignKey, "--node-id", ep.NodeID); err != nil {
		t.Fatalf("authority add failed: %v\nstderr: %s", err, errOut)
	}

	// 3. profile add
	nowMs += 1000
	out, errOut, err = runCLI(t, nowMs, nil,
		"--state-dir", stateDir, "--json",
		"profile", "add",
		"--id", "reality-main",
		"--protocol", "vless",
		"--param", "security=reality",
		"--param", "sni=www.example.com",
		"--param", "fp=chrome")
	if err != nil {
		t.Fatalf("profile add failed: %v\nstderr: %s", err, errOut)
	}
	var profResp map[string]any
	if err := json.Unmarshal([]byte(out), &profResp); err != nil {
		t.Fatal(err)
	}
	if profResp["status"] != "accepted" {
		t.Fatalf("profile add status = %v, want accepted", profResp["status"])
	}

	// 4. node add
	nowMs += 1000
	nodeSignPriv, _, err := GenerateEd25519Key(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	nodeSignPub := nodeSignPriv.Public()
	_, nodeBoxPub, err := crypto.GenerateBoxKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, realityPub, err := crypto.GenerateBoxKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, awgPub, err := crypto.GenerateBoxKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hy2Cert := bytes.Repeat([]byte{0xab}, 32)
	expectedNodeID, _ := creds.NodeID(nodeSignPub[:])

	out, errOut, err = runCLI(t, nowMs, nil,
		"--state-dir", stateDir, "--json",
		"node", "add",
		"--sign-key", hex.EncodeToString(nodeSignPub[:]),
		"--box-key", hex.EncodeToString(nodeBoxPub[:]),
		"--role", "entry,exit",
		"--overlay", "100.64.0.1",
		"--endpoint", "ref=ep1,addr=192.0.2.10,port=443,profile=reality-main,bucket=default",
		"--region", "EU",
		"--tag", "vps,eu",
		"--reality-key", hex.EncodeToString(realityPub[:]),
		"--reality-short-id", "0102",
		"--hy2-cert-sha256", hex.EncodeToString(hy2Cert),
		"--awg-key", hex.EncodeToString(awgPub[:]),
		"--awg-ipv4-pool", "10.77.0.0/16",
		"--awg-ipv6-pool", "fd6d:6573:6876::/64",
		"--awg-obfs", "jc=4", "--awg-obfs", "jmin=8", "--awg-obfs", "jmax=50")
	if err != nil {
		t.Fatalf("node add failed: %v\nstderr: %s", err, errOut)
	}
	var nodeResp struct {
		Status string `json:"status"`
		NodeID string `json:"node_id"`
	}
	if err := json.Unmarshal([]byte(out), &nodeResp); err != nil {
		t.Fatal(err)
	}
	if nodeResp.Status != "accepted" || nodeResp.NodeID != hex.EncodeToString(expectedNodeID) {
		t.Fatalf("unexpected node add response: %+v", nodeResp)
	}

	// 5. user add
	nowMs += 1000
	out, errOut, err = runCLI(t, nowMs, nil,
		"--state-dir", stateDir, "--json",
		"user", "add", "--name", "Alice")
	if err != nil {
		t.Fatalf("user add failed: %v\nstderr: %s", err, errOut)
	}
	var userResp struct {
		Status string `json:"status"`
		UserID string `json:"user_id"`
	}
	if err := json.Unmarshal([]byte(out), &userResp); err != nil {
		t.Fatal(err)
	}
	if userResp.Status != "accepted" || len(userResp.UserID) != 32 {
		t.Fatalf("unexpected user add response: %+v", userResp)
	}

	// 6. device add (native slot 0 + manual slot 1)
	nowMs += 1000
	_, devBoxPub, _ := crypto.GenerateBoxKey(rand.Reader)
	out, errOut, err = runCLI(t, nowMs, nil,
		"--state-dir", stateDir, "--json",
		"device", "add",
		"--user", userResp.UserID,
		"--box-key", hex.EncodeToString(devBoxPub[:]),
		"--kind", "android",
		"--label", "alice-phone")
	if err != nil {
		t.Fatalf("device add failed: %v\nstderr: %s", err, errOut)
	}
	var dev1Resp struct {
		Status   string `json:"status"`
		DeviceID string `json:"device_id"`
		Slot     uint64 `json:"slot"`
	}
	if err := json.Unmarshal([]byte(out), &dev1Resp); err != nil {
		t.Fatal(err)
	}
	if dev1Resp.Status != "accepted" || dev1Resp.Slot != 0 {
		t.Fatalf("unexpected device 1 response: %+v", dev1Resp)
	}

	nowMs += 1000
	out, errOut, err = runCLI(t, nowMs, nil,
		"--state-dir", stateDir, "--json",
		"device", "add",
		"--user", userResp.UserID,
		"--manual",
		"--kind", "openwrt",
		"--label", "alice-router")
	if err != nil {
		t.Fatalf("manual device add failed: %v\nstderr: %s", err, errOut)
	}
	var dev2Resp struct {
		Status   string `json:"status"`
		DeviceID string `json:"device_id"`
		Slot     uint64 `json:"slot"`
	}
	if err := json.Unmarshal([]byte(out), &dev2Resp); err != nil {
		t.Fatal(err)
	}
	if dev2Resp.Status != "accepted" || dev2Resp.Slot != 1 {
		t.Fatalf("expected auto-allocated slot 1, got %+v", dev2Resp)
	}

	// 7. device revoke
	nowMs += 1000
	out, errOut, err = runCLI(t, nowMs, nil,
		"--state-dir", stateDir, "--json",
		"device", "revoke", "--id", dev1Resp.DeviceID)
	if err != nil {
		t.Fatalf("device revoke failed: %v\nstderr: %s", err, errOut)
	}
	var revResp struct {
		Status string `json:"status"`
		OpHash string `json:"op_hash"`
	}
	if err := json.Unmarshal([]byte(out), &revResp); err != nil {
		t.Fatal(err)
	}
	if revResp.Status != "accepted" {
		t.Fatalf("device revoke status = %q, want accepted", revResp.Status)
	}

	// 8. status
	out, errOut, err = runCLI(t, nowMs, nil, "--state-dir", stateDir, "--json", "status")
	if err != nil {
		t.Fatalf("status failed: %v\nstderr: %s", err, errOut)
	}
	var stOut struct {
		Authorities []AuthorityStatus `json:"authorities"`
		Diverged    bool              `json:"diverged"`
	}
	if err := json.Unmarshal([]byte(out), &stOut); err != nil {
		t.Fatal(err)
	}
	if len(stOut.Authorities) != 1 || !stOut.Authorities[0].OK || stOut.Diverged {
		t.Fatalf("unexpected status output: %+v", stOut)
	}

	// 9. Verify every op on the authority decodes & validates cleanly with core/oplog!
	if got := authStub.store.OpCount(); got != 6 {
		t.Fatalf("authority stored %d ops, want 6 (profile, node, user, 2x device, revoke)", got)
	}
	ch := chain.New()
	for _, raw := range initialAUMs {
		if _, err := ch.Add(raw); err != nil {
			t.Fatal(err)
		}
	}
	set := oplog.NewSet()
	for _, h := range authStub.store.OpHashes() {
		copies, ok := authStub.store.GetOps(h)
		if !ok || len(copies) == 0 {
			t.Fatalf("missing copies for %x", h)
		}
		op, err := oplog.Decode(copies[0])
		if err != nil {
			t.Fatalf("oplog.Decode failed for %x: %v", h, err)
		}
		if _, err := set.Add(copies[0]); err != nil {
			t.Fatalf("set.Add failed for %x: %v", h, err)
		}
		ev := oplog.NewEvaluator(ch, set, hlc.New(nowMs, 0))
		if st := ev.Status(op); st != oplog.StatusOK {
			t.Fatalf("op %x status = %q, want ok", h, st)
		}
	}
	mat := oplog.NewEvaluator(ch, set, hlc.New(nowMs, 0)).State()
	dev1Bytes, _ := hex.DecodeString(dev1Resp.DeviceID)
	if !mat.Revoked[oplog.EntityKey{Type: oplog.EntityDevice, ID: string(dev1Bytes)}] {
		t.Fatalf("expected device 1 to be revoked in materialized oplog state")
	}
	if _, exists := mat.Entities[oplog.EntityKey{Type: oplog.EntityNode, ID: string(expectedNodeID)}]; !exists {
		t.Fatalf("expected node to exist in materialized oplog state")
	}
}

func TestAuthorityFailoverAndAUMPropagation(t *testing.T) {
	nowMs := int64(1_700_000_000_000)
	stateDir := filepath.Join(t.TempDir(), "state")
	if _, errOut, err := runCLI(t, nowMs, nil,
		"--state-dir", stateDir, "init", "--name", "failover-net", "--no-passphrase"); err != nil {
		t.Fatalf("init failed: %v\nstderr: %s", err, errOut)
	}

	w, err := OpenWorkspace(stateDir, func() int64 { return nowMs }, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	netID, _ := w.NetworkID()
	head, _ := w.Store.ChainHead()
	initialAUMs, _, err := w.ChainPath(head)
	if err != nil {
		t.Fatal(err)
	}

	// Add a second admin key locally (creates a new AUM not yet on A3).
	out, errOut, err := runCLI(t, nowMs+10, nil,
		"--state-dir", stateDir, "--json", "key", "add", "--label", "admin2", "--set-active")
	if err != nil {
		t.Fatalf("key add failed: %v\nstderr: %s", err, errOut)
	}
	var keyAddOut struct {
		KeyID string `json:"key_id"`
	}
	if err := json.Unmarshal([]byte(out), &keyAddOut); err != nil {
		t.Fatal(err)
	}

	// A1: returns 503 Unavailable.
	a1 := newStubAuthority(t, netID, 11, nowMs, initialAUMs)
	a1.failCode.Store(http.StatusServiceUnavailable)

	// A2: closed/unreachable.
	a2 := newStubAuthority(t, netID, 12, nowMs, initialAUMs)
	a2.server.Close()

	// A3: live, seeded only with initialAUMs (missing admin2 AUM!).
	// Connect using the first admin key for mTLS while signing the op with admin2?
	// Wait: A3 must accept mTLS from admin2 only after receiving admin2's AUM, OR if
	// A3 already trusts admin1 for mTLS while op is signed by admin2! Let's test:
	// First test failover when A3 trusts the active key (standard seeded chain).
	w2, _ := OpenWorkspace(stateDir, func() int64 { return nowMs }, rand.Reader)
	newHead, _ := w2.Store.ChainHead()
	fullAUMs, _, _ := w2.ChainPath(newHead)
	a3 := newStubAuthority(t, netID, 13, nowMs, fullAUMs)

	out, errOut, err = runCLI(t, nowMs+20, nil,
		"--state-dir", stateDir,
		"--authority", a1.endpoint().URL+"|signkey="+a1.endpoint().SignKey,
		"--authority", a2.endpoint().URL+"|signkey="+a2.endpoint().SignKey,
		"--authority", a3.endpoint().URL+"|signkey="+a3.endpoint().SignKey,
		"--json",
		"user", "add", "--name", "Bob")
	if err != nil {
		t.Fatalf("expected failover to A3 to succeed, got %v\nstderr: %s", err, errOut)
	}
	var uOut struct {
		Authority string `json:"authority"`
		Status    string `json:"status"`
	}
	if err := json.Unmarshal([]byte(out), &uOut); err != nil {
		t.Fatal(err)
	}
	if uOut.Authority != a3.server.URL || uOut.Status != "accepted" {
		t.Fatalf("expected submission to %s, got %+v", a3.server.URL, uOut)
	}
	if a1.reqCount.Load() == 0 {
		t.Fatalf("expected A1 to be tried before failing over to A3")
	}

	// Test missing AUM propagation when signing with admin1 for an op while A4 is behind on chain.
	a4 := newStubAuthority(t, netID, 14, nowMs, initialAUMs[:1]) // Genesis only -> admin1 AUM missing!
	// Temporarily sign with root (active at Genesis) via key record to verify SubmitOp carries missing AUMs!
	owner, err := LoadOwnerSecrets(stateDir, nil, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	rootPriv, _ := owner.RootKey()
	rootPub := rootPriv.Public()
	rootKID := chain.KeyIDOf(chain.KeyTypeEd25519, rootPub[:])
	// Save root key as an AdminKeyRecord under keys/ just to test SubmitOp AUM upload with mTLS.
	rootRec := &AdminKeyRecord{
		Version: 1,
		KeyID:   hex.EncodeToString(rootKID[:]),
		Role:    chain.RoleRoot,
		Weight:  100,
		Scopes:  DefaultRootScopes,
		Public:  bytes.Clone(rootPub[:]),
		Seed:    rootPriv.Seed(),
	}
	if _, err := SaveAdminKey(stateDir, rand.Reader, rootRec, nil); err != nil {
		t.Fatal(err)
	}
	client, err := NewAuthorityClient(ClientConfig{ClientKey: &rootPriv})
	if err != nil {
		t.Fatal(err)
	}
	body, _ := BuildUserPutBody(bytes.Repeat([]byte{0x55}, 16), "Carol", UserStatusActive, 0, 0)
	// Sign with admin2 (whose AddKey AUM is NOT on A4 yet), submit over mTLS authenticated as root!
	admin2Rec, err := w2.ResolveAdminKey(keyAddOut.KeyID, nil, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	ch2, _ := w2.Chain()
	set2, _ := w2.OpSet()
	_, rawOp, _, err := SignAndValidateOp(ch2, set2, netID, admin2Rec, 123, 1, nil, newHead, hlc.New(nowMs+30, 0), body, nil)
	if err != nil {
		t.Fatal(err)
	}
	outcome, err := client.SubmitWithFailover(context.Background(), w2, []AuthorityEndpoint{a4.endpoint()}, netID, newHead, rawOp)
	if err != nil {
		t.Fatalf("SubmitWithFailover with missing AUMs failed: %v", err)
	}
	if outcome.Response.Status != sync.SubmitAccepted {
		t.Fatalf("expected SubmitAccepted on A4 after AUM staging, got %d (%s)", outcome.Response.Status, outcome.Response.Reason)
	}
	a4Head, _ := a4.store.ChainHead()
	if a4Head != newHead {
		t.Fatalf("A4 chain head did not advance to %x, got %x", newHead, a4Head)
	}
}

func TestClockSkewAndRemoteAheadIncarnation(t *testing.T) {
	nowMs := int64(1_700_000_000_000)
	stateDir := filepath.Join(t.TempDir(), "state")
	if _, errOut, err := runCLI(t, nowMs, nil,
		"--state-dir", stateDir, "init", "--name", "skew-net", "--no-passphrase"); err != nil {
		t.Fatal(err, errOut)
	}
	w, _ := OpenWorkspace(stateDir, func() int64 { return nowMs }, rand.Reader)
	netID, _ := w.NetworkID()
	head, _ := w.Store.ChainHead()
	aums, _, _ := w.ChainPath(head)

	// Skewed authority (+3 minutes).
	skewAuth := newStubAuthority(t, netID, 21, nowMs+180_000, aums)
	_, _, err := runCLI(t, nowMs, nil,
		"--state-dir", stateDir,
		"--authority", skewAuth.endpoint().URL+"|signkey="+skewAuth.endpoint().SignKey,
		"user", "add", "--name", "Skewed")
	if err == nil || !strings.Contains(err.Error(), "clock skew") {
		t.Fatalf("expected clock skew refusal, got %v", err)
	}

	// Normal authority that already has a higher Seq for the same incarnation.
	aheadAuth := newStubAuthority(t, netID, 22, nowMs, aums)
	adminRec, _ := w.ResolveAdminKey("", nil, io.Discard)
	adminPriv, _ := adminRec.PrivateKey()
	pub := adminPriv.Public()
	kid := chain.KeyIDOf(chain.KeyTypeEd25519, pub[:])
	curInc := w.Config.Authors[adminRec.KeyID].Incarnation
	// Seed aheadAuth with Seq=2 for the same incarnation while local workspace only saw Seq=1.
	ch, _ := w.Chain()
	body, _ := BuildUserPutBody(bytes.Repeat([]byte{0x77}, 16), "RemoteOp", UserStatusActive, 0, 0)
	netOpBytes, _ := w.Store.GetOps(w.Store.OpHashes()[0])
	_, _ = aheadAuth.store.SubmitAndCommitOp(netID, nil, netOpBytes[0], hlc.New(nowMs, 0))
	netOpDec, _ := oplog.Decode(netOpBytes[0])
	netOpHash, _ := netOpDec.Hash()
	_, raw2, _, err := SignAndValidateOp(ch, oplog.NewSet(), netID, adminRec, curInc, 2, netOpHash[:], head, hlc.New(nowMs+100, 0), body, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := aheadAuth.store.SubmitAndCommitOp(netID, nil, raw2, hlc.New(nowMs+100, 0)); err != nil {
		t.Fatal(err)
	}

	out, errOut, err := runCLI(t, nowMs+200, nil,
		"--state-dir", stateDir,
		"--authority", aheadAuth.endpoint().URL+"|signkey="+aheadAuth.endpoint().SignKey,
		"--json",
		"user", "add", "--name", "LocalAfterRestore")
	if err != nil {
		t.Fatalf("user add after remote ahead failed: %v\nstderr: %s", err, errOut)
	}
	var resp struct {
		Seq         uint64 `json:"seq"`
		Incarnation uint64 `json:"incarnation"`
	}
	if err := json.Unmarshal([]byte(out), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Seq != 1 || resp.Incarnation == curInc {
		t.Fatalf("expected rotation to new incarnation with seq=1, got seq=%d inc=%d (old=%d) for kid=%x",
			resp.Seq, resp.Incarnation, curInc, kid[:4])
	}
}

type mockExporter struct {
	bundleOut []byte
	subOut    []byte
	gotBundle BundleExportRequest
	gotSub    SubExportRequest
}

func (m *mockExporter) ExportBundle(_ context.Context, req BundleExportRequest) ([]byte, error) {
	m.gotBundle = req
	return m.bundleOut, nil
}

func (m *mockExporter) ExportSubscription(_ context.Context, req SubExportRequest) ([]byte, error) {
	m.gotSub = req
	return m.subOut, nil
}

func TestBundleAndSubExportInterface(t *testing.T) {
	nowMs := int64(1_700_000_000_000)
	stateDir := filepath.Join(t.TempDir(), "state")
	if _, errOut, err := runCLI(t, nowMs, nil,
		"--state-dir", stateDir, "init", "--name", "export-net", "--no-passphrase"); err != nil {
		t.Fatal(err, errOut)
	}

	userHex := strings.Repeat("aa", 16)
	devHex := strings.Repeat("bb", 16)

	// Explicit UnimplementedExporter returns clear "not implemented yet" error.
	_, _, err := runCLI(t, nowMs, UnimplementedExporter{},
		"--state-dir", stateDir, "bundle", "export", "--audience", "device", "--id", devHex)
	if !errors.Is(err, ErrNotImplemented) || !strings.Contains(err.Error(), "not implemented yet") {
		t.Fatalf("expected ErrNotImplemented for bundle export, got %v", err)
	}
	_, _, err = runCLI(t, nowMs, UnimplementedExporter{},
		"--state-dir", stateDir, "sub", "export", "--user", userHex, "--format", "singbox")
	if !errors.Is(err, ErrNotImplemented) || !strings.Contains(err.Error(), "not implemented yet") {
		t.Fatalf("expected ErrNotImplemented for sub export, got %v", err)
	}

	// Default (nil) exporter uses CompileExporter and fails on missing device rather than ErrNotImplemented.
	_, _, err = runCLI(t, nowMs, nil,
		"--state-dir", stateDir, "bundle", "export", "--audience", "device", "--id", devHex)
	if err == nil || errors.Is(err, ErrNotImplemented) {
		t.Fatalf("expected real compile error for unknown device when Exporter is nil, got %v", err)
	}

	// Mock Exporter exercises wiring + 0600 file output.
	mock := &mockExporter{bundleOut: []byte("bundle-bytes"), subOut: []byte("vless://mock")}
	bundleFile := filepath.Join(t.TempDir(), "out.bundle")
	subFile := filepath.Join(t.TempDir(), "out.sub")

	if _, errOut, err := runCLI(t, nowMs, mock,
		"--state-dir", stateDir, "bundle", "export",
		"--audience", "device", "--id", devHex, "--out", bundleFile); err != nil {
		t.Fatalf("mock bundle export failed: %v\nstderr: %s", err, errOut)
	}
	assertMode0600(t, bundleFile)
	gotB, _ := os.ReadFile(bundleFile) //nolint:gosec // G304: test temp file
	if string(gotB) != "bundle-bytes" || mock.gotBundle.Seq != 1 {
		t.Fatalf("unexpected bundle export result: %q seq=%d", gotB, mock.gotBundle.Seq)
	}

	if _, errOut, err := runCLI(t, nowMs, mock,
		"--state-dir", stateDir, "sub", "export",
		"--user", userHex, "--format", "singbox", "--out", subFile); err != nil {
		t.Fatalf("mock sub export failed: %v\nstderr: %s", err, errOut)
	}
	assertMode0600(t, subFile)
	gotS, _ := os.ReadFile(subFile) //nolint:gosec // G304: test temp file
	if string(gotS) != "vless://mock" || mock.gotSub.Format != "singbox" {
		t.Fatalf("unexpected sub export result: %q format=%s", gotS, mock.gotSub.Format)
	}
}

func TestStatusDivergenceAndUnhealthy(t *testing.T) {
	nowMs := int64(1_700_000_000_000)
	stateDir := filepath.Join(t.TempDir(), "state")
	if _, errOut, err := runCLI(t, nowMs, nil,
		"--state-dir", stateDir, "init", "--name", "status-net", "--no-passphrase"); err != nil {
		t.Fatal(err, errOut)
	}
	w, _ := OpenWorkspace(stateDir, func() int64 { return nowMs }, rand.Reader)
	netID, _ := w.NetworkID()
	head, _ := w.Store.ChainHead()
	aums, _, _ := w.ChainPath(head)

	a1 := newStubAuthority(t, netID, 31, nowMs, aums)
	a2 := newStubAuthority(t, netID, 32, nowMs, aums)

	// Submit one op only to a1 so a1 and a2 diverge on ops_digest.
	netOpBytes, _ := w.Store.GetOps(w.Store.OpHashes()[0])
	if _, err := a1.store.SubmitAndCommitOp(netID, nil, netOpBytes[0], hlc.New(nowMs, 0)); err != nil {
		t.Fatal(err)
	}

	out, errOut, err := runCLI(t, nowMs, nil,
		"--state-dir", stateDir,
		"--authority", a1.endpoint().URL+"|signkey="+a1.endpoint().SignKey,
		"--authority", a2.endpoint().URL+"|signkey="+a2.endpoint().SignKey,
		"status")
	if err != nil {
		t.Fatalf("status with live diverged authorities failed: %v\nstderr: %s", err, errOut)
	}
	if !strings.Contains(errOut, "differing") || !strings.Contains(out, "status=OK") {
		t.Fatalf("expected divergence warning on stderr, got out=%q err=%q", out, errOut)
	}

	// Unhealthy authority causes non-zero exit code.
	a2.failCode.Store(http.StatusServiceUnavailable)
	_, _, err = runCLI(t, nowMs, nil,
		"--state-dir", stateDir,
		"--authority", a1.endpoint().URL+"|signkey="+a1.endpoint().SignKey,
		"--authority", a2.endpoint().URL+"|signkey="+a2.endpoint().SignKey,
		"status")
	if err == nil {
		t.Fatalf("expected status to return error when an authority is unhealthy")
	}

	// Offline status succeeds cleanly.
	out, _, err = runCLI(t, nowMs, nil, "--state-dir", stateDir, "--offline", "status")
	if err != nil || !strings.Contains(out, "Local:") {
		t.Fatalf("offline status failed: err=%v out=%q", err, out)
	}
}

func TestOfflineSigningKeyListAndHelp(t *testing.T) {
	nowMs := int64(1_700_000_000_000)
	stateDir := filepath.Join(t.TempDir(), "state")
	if _, errOut, err := runCLI(t, nowMs, nil,
		"--state-dir", stateDir, "init", "--name", "offline-net", "--no-passphrase"); err != nil {
		t.Fatal(err, errOut)
	}

	// Offline profile add starts a fresh incarnation with seq=1.
	out, errOut, err := runCLI(t, nowMs+1000, nil,
		"--state-dir", stateDir, "--offline", "--json",
		"profile", "add", "--id", "hy2", "--protocol", "hysteria2", "--param", "sni=www.example.com")
	if err != nil {
		t.Fatalf("offline profile add failed: %v\nstderr: %s", err, errOut)
	}
	var profOut struct {
		Seq    uint64 `json:"seq"`
		Status string `json:"status"`
	}
	if err := json.Unmarshal([]byte(out), &profOut); err != nil {
		t.Fatal(err)
	}
	if profOut.Seq != 1 || profOut.Status != "local_only" {
		t.Fatalf("expected seq=1 local_only, got %+v", profOut)
	}

	// key list, authority add/list/remove.
	out, _, err = runCLI(t, nowMs, nil, "--state-dir", stateDir, "key", "list")
	if err != nil || !strings.Contains(out, "(active)") {
		t.Fatalf("key list failed: err=%v out=%q", err, out)
	}
	if _, _, err := runCLI(t, nowMs, nil, "--state-dir", stateDir, "authority", "add", "--url", "https://192.0.2.50:8443"); err != nil {
		t.Fatal(err)
	}
	out, _, err = runCLI(t, nowMs, nil, "--state-dir", stateDir, "authority", "list")
	if err != nil || !strings.Contains(out, "https://192.0.2.50:8443") {
		t.Fatalf("authority list failed: err=%v out=%q", err, out)
	}
	if _, _, err := runCLI(t, nowMs, nil, "--state-dir", stateDir, "authority", "remove", "--url", "https://192.0.2.50:8443"); err != nil {
		t.Fatal(err)
	}
	out, _, err = runCLI(t, nowMs, nil, "--state-dir", stateDir, "authority", "list")
	if err != nil || strings.Contains(out, "192.0.2.50") {
		t.Fatalf("expected authority to be removed, got %q", out)
	}

	// Help texts work and are English.
	for _, helpArgs := range [][]string{
		{"--help"},
		{"help"},
		{"profile", "--help"},
		{"node", "--help"},
		{"user", "--help"},
		{"device", "--help"},
		{"bundle", "--help"},
		{"sub", "--help"},
	} {
		_, hErrOut, hErr := runCLI(t, nowMs, nil, helpArgs...)
		if hErr != nil {
			t.Fatalf("help %v failed: %v", helpArgs, hErr)
		}
		if !strings.Contains(hErrOut, "Usage:") {
			t.Fatalf("help %v missing Usage: %q", helpArgs, hErrOut)
		}
	}
}

func setupExportTestNetwork(t *testing.T, stateDir string, nowMs int64) (nodeIDHex string, nodeBoxPriv crypto.BoxPrivateKey, userIDHex, devIDHex string, devBoxPriv crypto.BoxPrivateKey) {
	t.Helper()
	if _, errOut, err := runCLI(t, nowMs, nil,
		"--state-dir", stateDir, "init", "--name", "export-real-net", "--no-passphrase"); err != nil {
		t.Fatalf("init failed: %v\nstderr: %s", err, errOut)
	}

	nowMs += 1000
	if _, errOut, err := runCLI(t, nowMs, nil,
		"--state-dir", stateDir, "profile", "add",
		"--id", "reality-main",
		"--protocol", "vless",
		"--param", "security=reality",
		"--param", "sni=www.example.com"); err != nil {
		t.Fatalf("profile add vless failed: %v\nstderr: %s", err, errOut)
	}
	nowMs += 1000
	if _, errOut, err := runCLI(t, nowMs, nil,
		"--state-dir", stateDir, "profile", "add",
		"--id", "awg-main",
		"--protocol", "awg",
		"--param", "mtu=1360"); err != nil {
		t.Fatalf("profile add awg failed: %v\nstderr: %s", err, errOut)
	}

	nowMs += 1000
	nodeSignPriv, _, err := GenerateEd25519Key(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	nodeSignPub := nodeSignPriv.Public()
	var nodeBoxPub crypto.BoxPublicKey
	nodeBoxPriv, nodeBoxPub, err = crypto.GenerateBoxKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, realityPub, _ := crypto.GenerateBoxKey(rand.Reader)
	_, awgPub, _ := crypto.GenerateBoxKey(rand.Reader)
	out, errOut, err := runCLI(t, nowMs, nil,
		"--state-dir", stateDir, "--json",
		"node", "add",
		"--sign-key", hex.EncodeToString(nodeSignPub[:]),
		"--box-key", hex.EncodeToString(nodeBoxPub[:]),
		"--role", "entry,exit",
		"--overlay", "100.64.0.10",
		"--endpoint", "ref=ep1,addr=192.0.2.10,port=443,profile=reality-main,bucket=default",
		"--endpoint", "ref=ep-awg,addr=192.0.2.10,port=51820,profile=awg-main,bucket=default",
		"--region", "EU",
		"--reality-key", hex.EncodeToString(realityPub[:]),
		"--reality-short-id", "0102",
		"--awg-key", hex.EncodeToString(awgPub[:]),
		"--awg-ipv6-pool", "fd6d:6573:6876::/64",
		"--awg-obfs", "jc=4", "--awg-obfs", "jmin=8", "--awg-obfs", "jmax=50")
	if err != nil {
		t.Fatalf("node add failed: %v\nstderr: %s", err, errOut)
	}
	var nodeResp struct {
		NodeID string `json:"node_id"`
	}
	if err := json.Unmarshal([]byte(out), &nodeResp); err != nil {
		t.Fatal(err)
	}

	nowMs += 1000
	out, errOut, err = runCLI(t, nowMs, nil,
		"--state-dir", stateDir, "--json", "user", "add", "--name", "Alice")
	if err != nil {
		t.Fatalf("user add failed: %v\nstderr: %s", err, errOut)
	}
	var userResp struct {
		UserID string `json:"user_id"`
	}
	if err := json.Unmarshal([]byte(out), &userResp); err != nil {
		t.Fatal(err)
	}

	nowMs += 1000
	var devBoxPub crypto.BoxPublicKey
	devBoxPriv, devBoxPub, err = crypto.GenerateBoxKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	out, errOut, err = runCLI(t, nowMs, nil,
		"--state-dir", stateDir, "--json",
		"device", "add",
		"--user", userResp.UserID,
		"--box-key", hex.EncodeToString(devBoxPub[:]),
		"--kind", "linux",
		"--label", "alice-laptop")
	if err != nil {
		t.Fatalf("device add failed: %v\nstderr: %s", err, errOut)
	}
	var devResp struct {
		DeviceID string `json:"device_id"`
	}
	if err := json.Unmarshal([]byte(out), &devResp); err != nil {
		t.Fatal(err)
	}
	return nodeResp.NodeID, nodeBoxPriv, userResp.UserID, devResp.DeviceID, devBoxPriv
}

func TestBundleExportDeviceAndNodeReal(t *testing.T) {
	nowMs := int64(1_700_000_000_000)
	stateDir := filepath.Join(t.TempDir(), "state")
	nodeIDHex, nodeBoxPriv, _, devIDHex, devBoxPriv := setupExportTestNetwork(t, stateDir, nowMs)
	nowMs += 10_000

	w, err := OpenWorkspace(stateDir, func() int64 { return nowMs }, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	netID, err := w.NetworkID()
	if err != nil {
		t.Fatal(err)
	}
	nodeIDBytes, _ := hex.DecodeString(nodeIDHex)
	devIDBytes, _ := hex.DecodeString(devIDHex)

	// Export device bundle using default CompileExporter (nil passed to runCLI).
	devBundlePath := filepath.Join(t.TempDir(), "device.bundle")
	if _, errOut, err := runCLI(t, nowMs, nil,
		"--state-dir", stateDir, "bundle", "export",
		"--audience", "device", "--id", devIDHex, "--ttl", "1h", "--out", devBundlePath); err != nil {
		t.Fatalf("device bundle export failed: %v\nstderr: %s", err, errOut)
	}
	assertMode0600(t, devBundlePath)
	rawDevBundle, err := os.ReadFile(devBundlePath) //nolint:gosec // G304: test temp file
	if err != nil {
		t.Fatal(err)
	}
	verifiedDev, err := bundle.Verify(
		rawDevBundle,
		bundle.Recipient{
			NetworkID: netID[:],
			Kind:      bundle.AudienceDevice,
			ID:        devIDBytes,
			BoxKey:    devBoxPriv[:],
		},
		nil,
		uint64(hlc.New(nowMs+1000, 0)),
	)
	if err != nil {
		t.Fatalf("verify exported device bundle: %v", err)
	}
	if verifiedDev.View == nil || len(verifiedDev.View.Entries) == 0 {
		t.Fatalf("expected non-empty view.entries, got %+v", verifiedDev.View)
	}
	if verifiedDev.Creds == nil || len(verifiedDev.Creds.Creds) == 0 {
		t.Fatalf("expected non-empty sealed Creds")
	}

	// Export node bundle using default CompileExporter.
	nodeBundlePath := filepath.Join(t.TempDir(), "node.bundle")
	if _, errOut, err := runCLI(t, nowMs, nil,
		"--state-dir", stateDir, "bundle", "export",
		"--audience", "node", "--id", nodeIDHex, "--ttl", "1h", "--out", nodeBundlePath); err != nil {
		t.Fatalf("node bundle export failed: %v\nstderr: %s", err, errOut)
	}
	assertMode0600(t, nodeBundlePath)
	rawNodeBundle, err := os.ReadFile(nodeBundlePath) //nolint:gosec // G304: test temp file
	if err != nil {
		t.Fatal(err)
	}
	verifiedNode, err := bundle.Verify(
		rawNodeBundle,
		bundle.Recipient{
			NetworkID: netID[:],
			Kind:      bundle.AudienceNode,
			ID:        nodeIDBytes,
			BoxKey:    nodeBoxPriv[:],
		},
		nil,
		uint64(hlc.New(nowMs+1000, 0)),
	)
	if err != nil {
		t.Fatalf("verify exported node bundle: %v", err)
	}
	if verifiedNode.Bundle.NodeSlots == nil || len(verifiedNode.Bundle.NodeSlots.Slots) != 1 {
		t.Fatalf("expected 1 NodeSlots slot for node, got %+v", verifiedNode.Bundle.NodeSlots)
	}
	if len(verifiedNode.Bundle.Ops) == 0 {
		t.Fatalf("expected Ops in node bundle")
	}

	// A published AuthorityList reaches the sealed device view and no node
	// bundle written to a file (ADR-0042).
	exportWithAuthorityList(t, w, nowMs, netID, devIDBytes, devBoxPriv[:], nodeIDBytes, nodeBoxPriv[:])
	if len(verifiedNode.NodeKeys) == 0 {
		t.Fatalf("expected opened NodeKeys in verified node bundle")
	}
}

func TestBundleExportBadInput(t *testing.T) {
	nowMs := int64(1_700_000_000_000)
	stateDir := filepath.Join(t.TempDir(), "state")
	if _, errOut, err := runCLI(t, nowMs, nil,
		"--state-dir", stateDir, "init", "--name", "bad-export-net", "--no-passphrase"); err != nil {
		t.Fatal(err, errOut)
	}
	nowMs += 10_000

	valid16 := strings.Repeat("aa", 16)
	cases := []struct {
		name    string
		args    []string
		wantErr string
	}{
		{
			name:    "invalid audience",
			args:    []string{"--audience", "router", "--id", valid16},
			wantErr: "invalid audience",
		},
		{
			name:    "empty id",
			args:    []string{"--audience", "device"},
			wantErr: "id:",
		},
		{
			name:    "non-hex id",
			args:    []string{"--audience", "device", "--id", "zz"},
			wantErr: "id:",
		},
		{
			name:    "zero ttl",
			args:    []string{"--audience", "device", "--id", valid16, "--ttl", "0s"},
			wantErr: "not_after must be greater than created",
		},
		{
			name:    "negative ttl",
			args:    []string{"--audience", "device", "--id", valid16, "--ttl", "-1h"},
			wantErr: "not_after must be greater than created",
		},
		{
			name:    "wrong node id length",
			args:    []string{"--audience", "node", "--id", valid16},
			wantErr: "node_id must be 32 bytes",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			args := append([]string{"--state-dir", stateDir, "bundle", "export"}, tc.args...)
			_, _, err := runCLI(t, nowMs, nil, args...)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing %q, got %v", tc.wantErr, err)
			}
		})
	}
}

func TestSubExportReal(t *testing.T) {
	nowMs := int64(1_700_000_000_000)
	stateDir := filepath.Join(t.TempDir(), "state")
	_, _, userIDHex, devIDHex, _ := setupExportTestNetwork(t, stateDir, nowMs)
	nowMs += 10_000

	tests := []struct {
		format string
		args   []string
		outOut bool
		check  func(t *testing.T, raw []byte)
	}{
		{
			format: "links",
			args:   []string{"--user", userIDHex, "--format", "links"},
			check: func(t *testing.T, raw []byte) {
				decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
				if err != nil {
					t.Fatalf("decode base64 links output: %v\nraw: %q", err, raw)
				}
				for _, want := range []string{"vless://", "192.0.2.10:443", "security=reality", "flow=xtls-rprx-vision"} {
					if !strings.Contains(string(decoded), want) {
						t.Fatalf("links output missing %q: %q", want, decoded)
					}
				}
			},
		},
		{
			format: "xray",
			args:   []string{"--user", userIDHex, "--device", devIDHex, "--format", "xray"},
			check: func(t *testing.T, raw []byte) {
				var doc struct {
					Inbounds  []map[string]any `json:"inbounds"`
					Outbounds []map[string]any `json:"outbounds"`
					Routing   map[string]any   `json:"routing"`
				}
				if err := json.Unmarshal(raw, &doc); err != nil {
					t.Fatalf("decode xray json: %v\nraw: %s", err, raw)
				}
				if len(doc.Inbounds) != 1 || len(doc.Outbounds) < 2 || doc.Routing["domainStrategy"] != "AsIs" {
					t.Fatalf("unexpected xray profile: %s", raw)
				}
				s := string(raw)
				for _, want := range []string{`"protocol": "vless"`, `"security": "reality"`, `"realitySettings"`, `"publicKey"`, `"shortId"`, `"192.0.2.10"`} {
					if !strings.Contains(s, want) {
						t.Fatalf("xray output missing %q:\n%s", want, s)
					}
				}
			},
		},
		{
			format: "singbox",
			args:   []string{"--user", userIDHex, "--device", devIDHex, "--format", "singbox"},
			check: func(t *testing.T, raw []byte) {
				var doc struct {
					Outbounds []map[string]any `json:"outbounds"`
				}
				if err := json.Unmarshal(raw, &doc); err != nil {
					t.Fatalf("decode singbox json: %v\nraw: %s", err, raw)
				}
				if len(doc.Outbounds) == 0 {
					t.Fatalf("expected non-empty singbox outbounds: %s", raw)
				}
				s := string(raw)
				for _, want := range []string{`"type": "tun"`, `"type": "vless"`, `"reality"`, `"192.0.2.10"`} {
					if !strings.Contains(s, want) {
						t.Fatalf("singbox output missing %q:\n%s", want, s)
					}
				}
			},
		},
		{
			format: "clash",
			args:   []string{"--user", userIDHex, "--device", devIDHex, "--format", "clash"},
			check: func(t *testing.T, raw []byte) {
				s := string(raw)
				for _, want := range []string{
					"proxies:", "proxy-groups:", "rules:",
					"type: vless", "reality-opts:", "public-key:", "short-id:",
					"type: wireguard", "amnezia-wg-option:", "jc: 4",
					"192.0.2.10",
				} {
					if !strings.Contains(s, want) {
						t.Fatalf("clash output missing %q:\n%s", want, s)
					}
				}
			},
		},
		{
			format: "awg",
			args:   []string{"--user", userIDHex, "--device", devIDHex, "--format", "awg"},
			outOut: true,
			check: func(t *testing.T, raw []byte) {
				for _, want := range []string{"[Interface]", "PrivateKey = ", "[Peer]", "PublicKey = ", "Jc = 4"} {
					if !strings.Contains(string(raw), want) {
						t.Fatalf("awg output missing %q: %q", want, raw)
					}
				}
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.format, func(t *testing.T) {
			args := append([]string{"--state-dir", stateDir, "sub", "export"}, tc.args...)
			var got []byte
			if tc.outOut {
				outFile := filepath.Join(t.TempDir(), tc.format+".out")
				args = append(args, "--out", outFile)
				if _, errOut, err := runCLI(t, nowMs, nil, args...); err != nil {
					t.Fatalf("sub export %s failed: %v\nstderr: %s", tc.format, err, errOut)
				}
				assertMode0600(t, outFile)
				var err error
				got, err = os.ReadFile(outFile) //nolint:gosec // G304: test temp file
				if err != nil {
					t.Fatal(err)
				}
			} else {
				out, errOut, err := runCLI(t, nowMs, nil, args...)
				if err != nil {
					t.Fatalf("sub export %s failed: %v\nstderr: %s", tc.format, err, errOut)
				}
				got = []byte(out)
			}
			tc.check(t, got)
		})
	}

	// Unsupported formats fail clearly listing all supported formats.
	_, _, err := runCLI(t, nowMs, nil,
		"--state-dir", stateDir, "sub", "export", "--user", userIDHex, "--format", "unknown")
	if err == nil || !strings.Contains(err.Error(), "supported: links, xray, singbox, clash, awg") {
		t.Fatalf("unknown format: want error listing all supported formats, got %v", err)
	}
	// The help text advertises all supported formats including xray and clash.
	_, helpOut, err := runCLI(t, nowMs, nil, "sub", "export", "-h")
	if err != nil || !strings.Contains(helpOut, "links, xray, singbox, clash, awg") {
		t.Fatalf("sub export help does not list all supported formats (err %v):\n%s", err, helpOut)
	}
	_, subHelpOut, err := runCLI(t, nowMs, nil, "sub", "--help")
	if err != nil || !strings.Contains(subHelpOut, "links|xray|singbox|clash|awg") {
		t.Fatalf("sub help does not list all supported formats (err %v):\n%s", err, subHelpOut)
	}
}

func TestSubExportAWGIndex(t *testing.T) {
	nowMs := int64(1_700_000_000_000)
	stateDir := filepath.Join(t.TempDir(), "state")
	_, _, userIDHex, devIDHex, _ := setupExportTestNetwork(t, stateDir, nowMs)
	nowMs += 10_000

	// Add a second node with an AWG endpoint on port 51821.
	nodeSignPriv, _, err := GenerateEd25519Key(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	nodeSignPub := nodeSignPriv.Public()
	_, nodeBoxPub, err := crypto.GenerateBoxKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, awgPub, err := crypto.GenerateBoxKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, errOut, err := runCLI(t, nowMs, nil,
		"--state-dir", stateDir, "--json",
		"node", "add",
		"--sign-key", hex.EncodeToString(nodeSignPub[:]),
		"--box-key", hex.EncodeToString(nodeBoxPub[:]),
		"--role", "entry,exit",
		"--overlay", "100.64.0.11",
		"--endpoint", "ref=ep-awg2,addr=192.0.2.11,port=51821,profile=awg-main,bucket=default",
		"--region", "US",
		"--awg-key", hex.EncodeToString(awgPub[:]),
		"--awg-ipv6-pool", "fd6d:6573:6877::/64",
		"--awg-obfs", "jc=5", "--awg-obfs", "jmin=9", "--awg-obfs", "jmax=60"); err != nil {
		t.Fatalf("second node add failed: %v\nstderr: %s", err, errOut)
	}
	nowMs += 1000

	// Default export returns exactly one [Interface] section.
	firstOut, errOut, err := runCLI(t, nowMs, nil,
		"--state-dir", stateDir, "sub", "export",
		"--user", userIDHex, "--device", devIDHex, "--format", "awg")
	if err != nil {
		t.Fatalf("sub export awg default failed: %v\nstderr: %s", err, errOut)
	}
	if n := strings.Count(firstOut, "[Interface]"); n != 1 {
		t.Fatalf("default awg export emitted %d [Interface] sections, want 1:\n%s", n, firstOut)
	}

	// Selecting index 0 matches default; index 1 returns the other AWG entry.
	idx0Out, errOut, err := runCLI(t, nowMs, nil,
		"--state-dir", stateDir, "sub", "export",
		"--user", userIDHex, "--device", devIDHex, "--format", "awg", "--awg-index", "0")
	if err != nil {
		t.Fatalf("sub export awg index 0 failed: %v\nstderr: %s", err, errOut)
	}
	if idx0Out != firstOut {
		t.Fatalf("--awg-index 0 differs from default:\n0:\n%s\ndefault:\n%s", idx0Out, firstOut)
	}
	idx1Out, errOut, err := runCLI(t, nowMs, nil,
		"--state-dir", stateDir, "sub", "export",
		"--user", userIDHex, "--device", devIDHex, "--format", "awg", "--awg-index", "1")
	if err != nil {
		t.Fatalf("sub export awg index 1 failed: %v\nstderr: %s", err, errOut)
	}
	if n := strings.Count(idx1Out, "[Interface]"); n != 1 {
		t.Fatalf("awg export index 1 emitted %d [Interface] sections, want 1:\n%s", n, idx1Out)
	}
	if idx1Out == firstOut {
		t.Fatalf("awg export index 0 and 1 are identical:\n%s", idx1Out)
	}
	if !strings.Contains(firstOut+idx1Out, "192.0.2.10:51820") || !strings.Contains(firstOut+idx1Out, "192.0.2.11:51821") {
		t.Fatalf("expected both endpoints across indices 0 and 1:\n0:\n%s\n1:\n%s", firstOut, idx1Out)
	}

	// Out-of-range, negative, and non-awg indices fail clearly.
	if _, _, err := runCLI(t, nowMs, nil,
		"--state-dir", stateDir, "sub", "export",
		"--user", userIDHex, "--device", devIDHex, "--format", "awg", "--awg-index", "2"); err == nil || !strings.Contains(err.Error(), "out of range (have 2)") {
		t.Fatalf("want out of range error for index 2, got %v", err)
	}
	if _, _, err := runCLI(t, nowMs, nil,
		"--state-dir", stateDir, "sub", "export",
		"--user", userIDHex, "--device", devIDHex, "--format", "awg", "--awg-index", "-1"); err == nil || !strings.Contains(err.Error(), ">= 0") {
		t.Fatalf("want negative index error, got %v", err)
	}
	if _, _, err := runCLI(t, nowMs, nil,
		"--state-dir", stateDir, "sub", "export",
		"--user", userIDHex, "--device", devIDHex, "--format", "links", "--awg-index", "1"); err == nil || !strings.Contains(err.Error(), `only supported for format "awg"`) {
		t.Fatalf("want format mismatch error, got %v", err)
	}
}

func TestSyncPushAndAuthoritySecretsExport(t *testing.T) {
	nowMs := int64(1_700_000_000_000)
	stateDir := filepath.Join(t.TempDir(), "state")

	// 1. Initialize network locally (before any authority exists).
	if _, errOut, err := runCLI(t, nowMs, nil,
		"--state-dir", stateDir, "init", "--name", "push-mesh", "--no-passphrase"); err != nil {
		t.Fatalf("init failed: %v\nstderr: %s", err, errOut)
	}
	nowMs += 1000
	if _, errOut, err := runCLI(t, nowMs, nil,
		"--state-dir", stateDir, "--offline",
		"profile", "add", "--id", "vless-main", "--protocol", "vless",
		"--param", "security=reality", "--param", "sni=www.example.com"); err != nil {
		t.Fatalf("offline profile add failed: %v\nstderr: %s", err, errOut)
	}
	nowMs += 1000
	if _, errOut, err := runCLI(t, nowMs, nil,
		"--state-dir", stateDir, "--offline",
		"user", "add", "--name", "Alice"); err != nil {
		t.Fatalf("offline user add failed: %v\nstderr: %s", err, errOut)
	}

	w, err := OpenWorkspace(stateDir, func() int64 { return nowMs }, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	netID, err := w.NetworkID()
	if err != nil {
		t.Fatal(err)
	}

	// 2. Test authority secrets export (gen 0 and gen 2), verifying 0600 & zero secret leakage.
	owner, err := LoadOwnerSecrets(stateDir, nil, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	wantCred0, _ := creds.CredSecret(owner.MasterSecret, netID[:], 0)
	wantPseudo, _ := creds.PseudoSecret(owner.MasterSecret, netID[:])
	wantSub0, _ := creds.SubSecret(owner.MasterSecret, netID[:], 0)
	wantExtsub0, _ := extsub.Secret(owner.MasterSecret, netID[:], 0)

	// Missing --out must fail (never print secrets to stdout).
	if _, _, err := runCLI(t, nowMs, nil, "--state-dir", stateDir, "authority", "secrets", "export"); err == nil {
		t.Fatal("expected error when --out is omitted")
	}

	secPath := filepath.Join(t.TempDir(), "authority-secrets.json")
	out, errOut, err := runCLI(t, nowMs, nil,
		"--state-dir", stateDir, "--json",
		"authority", "secrets", "export", "--out", secPath)
	if err != nil {
		t.Fatalf("authority secrets export failed: %v\nstderr: %s", err, errOut)
	}
	assertMode0600(t, secPath)
	for _, secretHex := range []string{
		hex.EncodeToString(wantCred0),
		hex.EncodeToString(wantPseudo),
		hex.EncodeToString(wantSub0),
		hex.EncodeToString(wantExtsub0),
		hex.EncodeToString(owner.MasterSecret),
	} {
		if strings.Contains(out, secretHex) || strings.Contains(errOut, secretHex) {
			t.Fatalf("authority secrets export leaked secret material to stdout/stderr")
		}
	}
	secRaw, err := os.ReadFile(secPath) //nolint:gosec // G304: test temp file
	if err != nil {
		t.Fatal(err)
	}
	var secDoc struct {
		Version         uint8  `json:"version"`
		NetworkID       string `json:"network_id"`
		SecretGen       uint64 `json:"secret_gen"`
		CredSecretHex   string `json:"cred_secret_hex"`
		PseudoSecretHex string `json:"pseudo_secret_hex"`
		SubSecretHex    string `json:"sub_secret_hex"`
		ExtsubSecretHex string `json:"extsub_secret_hex"`
	}
	if err := json.Unmarshal(secRaw, &secDoc); err != nil {
		t.Fatalf("decode exported secrets: %v", err)
	}
	if secDoc.Version != 1 || secDoc.NetworkID != hex.EncodeToString(netID[:]) || secDoc.SecretGen != 0 ||
		secDoc.CredSecretHex != hex.EncodeToString(wantCred0) ||
		secDoc.PseudoSecretHex != hex.EncodeToString(wantPseudo) ||
		secDoc.SubSecretHex != hex.EncodeToString(wantSub0) ||
		secDoc.ExtsubSecretHex != hex.EncodeToString(wantExtsub0) {
		t.Fatalf("exported secrets mismatch: %+v", secDoc)
	}
	if s := (exportedAuthoritySecrets{NetworkID: secDoc.NetworkID, CredSecretHex: secDoc.CredSecretHex, ExtsubSecretHex: secDoc.ExtsubSecretHex}).String(); strings.Contains(s, secDoc.CredSecretHex) || strings.Contains(s, secDoc.ExtsubSecretHex) {
		t.Fatalf("exportedAuthoritySecrets.String leaked secret")
	}

	// 3. Start TWO httptest authorities:
	//    - authEmpty: completely empty (no AUMs, no ops)
	//    - authPartial: has chain AUMs, missing Network op and offline ops
	head, _ := w.Store.ChainHead()
	initialAUMs, _, err := w.ChainPath(head)
	if err != nil {
		t.Fatal(err)
	}
	authEmpty := newStubAuthority(t, netID, 61, nowMs, nil)
	authPartial := newStubAuthority(t, netID, 62, nowMs, initialAUMs)

	for _, ep := range []AuthorityEndpoint{authEmpty.endpoint(), authPartial.endpoint()} {
		if _, errOut, err := runCLI(t, nowMs, nil,
			"--state-dir", stateDir,
			"authority", "add", "--url", ep.URL, "--sign-key", ep.SignKey, "--node-id", ep.NodeID); err != nil {
			t.Fatalf("authority add failed: %v\nstderr: %s", err, errOut)
		}
	}

	// --offline sync push must fail clearly.
	if _, _, err := runCLI(t, nowMs, nil, "--state-dir", stateDir, "--offline", "sync", "push"); err == nil {
		t.Fatal("expected error for --offline sync push")
	}

	// 4. Run meshctl sync push -> both authorities receive all AUMs and all 3 ops (Network, Profile, User).
	pushOut, pushErr, err := runCLI(t, nowMs, nil, "--state-dir", stateDir, "--json", "sync", "push")
	if err != nil {
		t.Fatalf("sync push failed: %v\nstderr: %s\nstdout: %s", err, pushErr, pushOut)
	}
	var pushResp struct {
		OK          bool                  `json:"ok"`
		Authorities []AuthorityPushResult `json:"authorities"`
	}
	if err := json.Unmarshal([]byte(pushOut), &pushResp); err != nil {
		t.Fatalf("decode sync push json: %v\nraw: %s", err, pushOut)
	}
	if !pushResp.OK || len(pushResp.Authorities) != 2 {
		t.Fatalf("unexpected sync push resp: %+v", pushResp)
	}
	if pushResp.Authorities[0].AUMsSent != len(initialAUMs) || pushResp.Authorities[0].Accepted != 3 {
		t.Fatalf("expected authEmpty to receive %d AUMs and 3 ops, got %+v", len(initialAUMs), pushResp.Authorities[0])
	}
	if pushResp.Authorities[1].AUMsSent != 0 || pushResp.Authorities[1].Accepted != 3 {
		t.Fatalf("expected authPartial to receive 0 AUMs and 3 ops, got %+v", pushResp.Authorities[1])
	}

	localOpsDig, _ := w.Store.OpsDigest()
	for i, st := range []*sync.MemStore{authEmpty.store, authPartial.store} {
		if st.OpCount() != 3 {
			t.Fatalf("authority %d op count = %d, want 3", i, st.OpCount())
		}
		gotDig, _ := st.OpsDigest()
		if gotDig != localOpsDig {
			t.Fatalf("authority %d ops_digest = %x, want %x", i, gotDig, localOpsDig)
		}
		gotHead, _ := st.ChainHead()
		if gotHead != head {
			t.Fatalf("authority %d chain_head = %x, want %x", i, gotHead, head)
		}
	}

	// 5. Second sync push is a no-op (up_to_date).
	pushOut2, pushErr2, err := runCLI(t, nowMs, nil, "--state-dir", stateDir, "--json", "sync", "push")
	if err != nil {
		t.Fatalf("second sync push failed: %v\nstderr: %s", err, pushErr2)
	}
	var pushResp2 struct {
		OK          bool                  `json:"ok"`
		Authorities []AuthorityPushResult `json:"authorities"`
	}
	if err := json.Unmarshal([]byte(pushOut2), &pushResp2); err != nil {
		t.Fatal(err)
	}
	for _, ar := range pushResp2.Authorities {
		if !ar.UpToDate {
			t.Fatalf("expected second sync push to report up_to_date, got %+v", ar)
		}
	}
}

func exportWithAuthorityList(t *testing.T, w *Workspace, nowMs int64, netID chain.Hash, devID, devSK, nodeID, nodeSK []byte) {
	t.Helper()
	ch, set, _, err := w.EvalState()
	if err != nil {
		t.Fatal(err)
	}
	head, _ := ch.Head()
	aums, _, err := w.ChainPath(head)
	if err != nil {
		t.Fatal(err)
	}
	admin, err := w.ResolveAdminKey("", nil, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	owner, err := LoadOwnerSecrets(w.Dir, nil, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	entries, err := marshalField([]oplog.AuthorityEntry{{
		NodeID: bytes.Repeat([]byte{1}, 32), SignKey: bytes.Repeat([]byte{2}, 32),
		URLs: []oplog.AuthorityURL{{URL: "https://192.0.2.1:8443"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	ts := hlc.New(nowMs, 0)
	_, listRaw, _, err := SignAndValidateOp(ch, set, netID, admin, 1, 1, nil, head, ts, oplog.OpBody{
		Entity: oplog.EntityRef{Type: oplog.EntityAuthorityList, ID: netID[:]}, Action: oplog.ActionPut,
		Fields: map[uint64]cbor.RawMessage{oplog.AuthorityListEntries: entries},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := set.Add(listRaw); err != nil {
		t.Fatal(err)
	}
	signer, err := admin.PrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	for _, aud := range []struct {
		kind   uint8
		id, sk []byte
	}{{bundle.AudienceDevice, devID, devSK}, {bundle.AudienceNode, nodeID, nodeSK}} {
		raw, err := CompileExporter{Rand: rand.Reader}.ExportBundle(context.Background(), BundleExportRequest{
			NetworkID: netID, Audience: bundle.Audience{Kind: aud.kind, ID: aud.id}, ChainAUMs: aums, ChainHead: head,
			OpSet: set, State: oplog.NewEvaluator(ch, set, ts).State(), MasterKey: owner.MasterSecret, Signer: signer,
			Seq: 100, CreatedHLC: ts.Uint64(), NotAfterHLC: hlc.New(nowMs+3_600_000, 0).Uint64(),
		})
		if err != nil {
			t.Fatal(err)
		}
		v, err := bundle.Verify(raw, bundle.Recipient{NetworkID: netID[:], Kind: aud.kind, ID: aud.id, BoxKey: aud.sk}, nil, ts.Uint64())
		if err != nil {
			t.Fatal(err)
		}
		want := listRaw
		if aud.kind == bundle.AudienceNode {
			want = nil
		}
		if !bytes.Equal(v.AuthorityList(), want) {
			t.Fatalf("audience %d: authority list %x, want %x", aud.kind, v.AuthorityList(), want)
		}
		for _, o := range v.Bundle.Ops {
			op, err := oplog.Decode(o)
			if err != nil {
				t.Fatal(err)
			}
			if op.Body.Entity.Type == oplog.EntityAuthorityList {
				t.Fatalf("audience %d: list op in Ops", aud.kind)
			}
		}
	}
}
