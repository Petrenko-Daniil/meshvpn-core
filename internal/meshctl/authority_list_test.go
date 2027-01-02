package meshctl

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"meshvpn.local/core/authurl"
	"meshvpn.local/core/creds"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
	"meshvpn.local/core/sync"
)

const (
	testBasePathA = "/AbCdEfGhIjKlMnOpQrStUv"
	testBasePathB = "/ZyXwVuTsRqPoNmLkJiHgFe"
)

func addTestAuthorityNode(t *testing.T, stateDir string, nowMs int64, seedByte byte, roles string) (nodeIDHex, signKeyHex string) {
	t.Helper()
	signPriv, err := crypto.NewKeyFromSeed(bytes.Repeat([]byte{seedByte}, crypto.SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	_, boxPub, err := crypto.GenerateBoxKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signPub := signPriv.Public()
	args := []string{
		"--state-dir", stateDir, "--offline", "--json",
		"node", "add",
		"--sign-key", hex.EncodeToString(signPub[:]),
		"--box-key", hex.EncodeToString(boxPub[:]),
	}
	if roles != "" {
		args = append(args, "--role", roles)
	}
	out, errOut, err := runCLI(t, nowMs, nil, args...)
	if err != nil {
		t.Fatalf("node add: %v\n%s", err, errOut)
	}
	var resp struct {
		NodeID string `json:"node_id"`
	}
	if err := json.Unmarshal([]byte(out), &resp); err != nil {
		t.Fatal(err)
	}
	return resp.NodeID, hex.EncodeToString(signPub[:])
}

func TestAuthorityAddPathAndRedaction(t *testing.T) {
	stateDir, _ := initKeysTestState(t)
	nowMs := int64(1_700_000_010_000)
	run := func(args ...string) (string, string, error) {
		return runCLI(t, nowMs, nil, append([]string{"--state-dir", stateDir}, args...)...)
	}

	rawURL := "https://192.0.2.10:8443" + testBasePathA
	// Reject invalid AuthorityList URLs and never leak the secret path.
	for _, bad := range []string{
		rawURL + "/",
		rawURL + "?q=1",
		rawURL + "#frag",
		"https://user:pass@192.0.2.10:8443" + testBasePathA,
		"https://192.0.2.10:8443/bad%20path" + testBasePathA,
	} {
		_, _, err := run("authority", "add", "--url", bad)
		if err == nil {
			t.Fatalf("expected error for invalid URL %q", bad)
		}
		if strings.Contains(err.Error(), testBasePathA) {
			t.Fatalf("error leaked secret path: %v", err)
		}
	}

	// Unpinned add warns with path redacted and prints redacted output.
	out, errOut, err := run("authority", "add", "--url", rawURL)
	if err != nil {
		t.Fatalf("authority add with path: %v\n%s", err, errOut)
	}
	if strings.Contains(out, testBasePathA) || strings.Contains(errOut, testBasePathA) {
		t.Fatalf("authority add leaked secret path: stdout=%q stderr=%q", out, errOut)
	}
	if !strings.Contains(out, "https://192.0.2.10:8443") || !strings.Contains(errOut, "https://192.0.2.10:8443") {
		t.Fatalf("expected redacted origin in output: stdout=%q stderr=%q", out, errOut)
	}

	// Config retains the full URL including the path.
	w, err := OpenWorkspace(stateDir, func() int64 { return nowMs }, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if len(w.Config.Authorities) != 1 || w.Config.Authorities[0].URL != rawURL {
		t.Fatalf("config did not preserve full URL: %+v", w.Config.Authorities)
	}

	// Re-add with sign-key and --json.
	pin := strings.Repeat("b", 64)
	out, errOut, err = run("--json", "authority", "add", "--url", rawURL, "--sign-key", pin, "--webpki")
	if err != nil {
		t.Fatalf("authority add json: %v\n%s", err, errOut)
	}
	if strings.Contains(out, testBasePathA) || strings.Contains(errOut, testBasePathA) {
		t.Fatalf("authority add --json leaked path: %q / %q", out, errOut)
	}
	var added AuthorityEndpoint
	if err := json.Unmarshal([]byte(out), &added); err != nil {
		t.Fatal(err)
	}
	if added.URL != "https://192.0.2.10:8443" || !added.WebPKI {
		t.Fatalf("unexpected added endpoint: %+v", added)
	}

	// List in text and JSON redacts the path.
	out, _, err = run("authority", "list")
	if err != nil || strings.Contains(out, testBasePathA) || !strings.Contains(out, "https://192.0.2.10:8443") {
		t.Fatalf("authority list text: err=%v out=%q", err, out)
	}
	out, _, err = run("--json", "authority", "list")
	if err != nil || strings.Contains(out, testBasePathA) || !strings.Contains(out, "https://192.0.2.10:8443") {
		t.Fatalf("authority list json: err=%v out=%q", err, out)
	}

	// Remove not-found error and remove success both redact.
	missingURL := "https://192.0.2.99:8443" + testBasePathB
	_, _, err = run("authority", "remove", "--url", missingURL)
	if err == nil || strings.Contains(err.Error(), testBasePathB) {
		t.Fatalf("authority remove error leaked path: %v", err)
	}
	out, _, err = run("authority", "remove", "--url", rawURL)
	if err != nil || strings.Contains(out, testBasePathA) || !strings.Contains(out, "https://192.0.2.10:8443") {
		t.Fatalf("authority remove text: err=%v out=%q", err, out)
	}
}

func TestAuthorityPublishAndInviteFromPublishedList(t *testing.T) {
	nowMs := int64(1_700_000_000_000)
	stateDir := filepath.Join(t.TempDir(), "state")
	_, _, _, devIDHex, _ := setupExportTestNetwork(t, stateDir, nowMs)
	nowMs += 10_000

	nid1, sk1 := addTestAuthorityNode(t, stateDir, nowMs, 11, "authority")
	nowMs += 1000
	nid2, sk2 := addTestAuthorityNode(t, stateDir, nowMs, 12, "authority")
	nowMs += 1000

	// Configure two authorities (three URLs; node 1 gets two URLs added out of order).
	u1b := "https://198.51.100.12:8443" + testBasePathB
	u1a := "https://198.51.100.11:8443" + testBasePathA
	u2 := "https://198.51.100.20:8443"
	for _, args := range [][]string{
		{"authority", "add", "--url", u1b, "--sign-key", sk1},
		{"authority", "add", "--url", u1a, "--sign-key", sk1, "--node-id", nid1},
		{"authority", "add", "--url", u2, "--sign-key", sk2, "--webpki"},
	} {
		if _, errOut, err := runCLI(t, nowMs, nil, append([]string{"--state-dir", stateDir}, args...)...); err != nil {
			t.Fatalf("add %v: %v\n%s", args, err, errOut)
		}
	}

	// Publish offline; output must redact secret paths and warn on u2 having no secret path.
	out, errOut, err := runCLI(t, nowMs, nil, "--state-dir", stateDir, "--offline", "--json", "authority", "publish")
	if err != nil {
		t.Fatalf("authority publish: %v\n%s", err, errOut)
	}
	if strings.Contains(out, testBasePathA) || strings.Contains(out, testBasePathB) ||
		strings.Contains(errOut, testBasePathA) || strings.Contains(errOut, testBasePathB) {
		t.Fatalf("authority publish leaked secret path: stdout=%q stderr=%q", out, errOut)
	}
	if !strings.Contains(errOut, "no secret base path") || !strings.Contains(errOut, "https://198.51.100.20:8443") {
		t.Fatalf("expected missing secret path warning for u2, got %q", errOut)
	}

	// Verify the published AuthorityList op in the workspace.
	w, err := OpenWorkspace(stateDir, func() int64 { return nowMs }, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ch, _, ev, _, err := w.EvalAtNow()
	if err != nil {
		t.Fatal(err)
	}
	list, ok := ev.AuthorityList()
	if !ok {
		t.Fatal("expected published AuthorityList in workspace")
	}
	if len(list.Entries) != 2 {
		t.Fatalf("expected 2 entries, got %d", len(list.Entries))
	}
	if bytes.Compare(list.Entries[0].NodeID, list.Entries[1].NodeID) >= 0 {
		t.Fatal("entries are not strictly ascending by node_id")
	}
	if _, res, err := oplog.AcceptAuthorityList(ch, list.Raw, nil, hlc.New(nowMs, 0)); err != nil || res != oplog.ListAccepted {
		t.Fatalf("AcceptAuthorityList: res=%q err=%v", res, err)
	}
	// Check grouping & sorting of node 1's URLs and WebPKI flag on node 2.
	for _, en := range list.Entries {
		switch hex.EncodeToString(en.NodeID) {
		case nid1:
			if len(en.URLs) != 2 || en.URLs[0].URL != u1a || en.URLs[1].URL != u1b {
				t.Fatalf("node1 URLs = %+v", en.URLs)
			}
			if en.URLs[0].WebPKI || en.URLs[1].WebPKI {
				t.Fatalf("node1 URLs should not have webpki: %+v", en.URLs)
			}
		case nid2:
			if len(en.URLs) != 1 || en.URLs[0].URL != u2 || !en.URLs[0].WebPKI {
				t.Fatalf("node2 URLs = %+v", en.URLs)
			}
		default:
			t.Fatalf("unexpected entry node_id %x", en.NodeID)
		}
	}

	// Mutate local config to a completely different URL; device invite must
	// still use the published AuthorityList (including full secret paths!).
	if _, errOut, err := runCLI(t, nowMs, nil, "--state-dir", stateDir, "authority", "remove", "--url", u2); err != nil {
		t.Fatalf("remove u2: %v\n%s", err, errOut)
	}
	invOut, errOut, err := runCLI(t, nowMs, nil, "--state-dir", stateDir, "device", "invite", "--device", devIDHex)
	if err != nil {
		t.Fatalf("device invite: %v\n%s", err, errOut)
	}
	var inv Invite
	if err := json.Unmarshal([]byte(decodeInviteURI(t, strings.TrimSpace(invOut))), &inv); err != nil {
		t.Fatal(err)
	}
	if len(inv.Authorities) != 3 {
		t.Fatalf("expected 3 authorities from published list, got %+v", inv.Authorities)
	}
	foundU1A := false
	foundU2 := false
	for _, a := range inv.Authorities {
		if a.URL == u1a && a.PinKey == sk1 && a.PinID == nid1 && !a.WebPKI {
			foundU1A = true
		}
		if a.URL == u2 && a.WebPKI && a.PinKey == "" && a.PinID == "" {
			foundU2 = true
		}
	}
	if !foundU1A || !foundU2 {
		t.Fatalf("invite authorities mismatch: %+v", inv.Authorities)
	}

	// Explicit --authority override bypasses the published list.
	overrideURL := "https://203.0.113.5:8443" + testBasePathA
	invOut, errOut, err = runCLI(t, nowMs, nil, "--state-dir", stateDir,
		"--authority", overrideURL+"|signkey="+sk1,
		"device", "invite", "--device", devIDHex)
	if err != nil {
		t.Fatalf("device invite override: %v\n%s", err, errOut)
	}
	inv = Invite{}
	if err := json.Unmarshal([]byte(decodeInviteURI(t, strings.TrimSpace(invOut))), &inv); err != nil {
		t.Fatal(err)
	}
	if len(inv.Authorities) != 1 || inv.Authorities[0].URL != overrideURL {
		t.Fatalf("expected override authority, got %+v", inv.Authorities)
	}
}

func TestAuthorityPublishValidationErrors(t *testing.T) {
	nowMs := int64(1_700_000_000_000)
	stateDir, _ := initKeysTestState(t)
	nid, sk := addTestAuthorityNode(t, stateDir, nowMs, 21, "authority")
	wrongSK := strings.Repeat("c", 64)
	baseURL := "https://192.0.2.50:8443" + testBasePathA

	// No authorities configured.
	if _, _, err := runCLI(t, nowMs, nil, "--state-dir", stateDir, "--offline", "authority", "publish"); err == nil {
		t.Fatal("expected error with no authorities")
	}
	// Unpinned authority.
	if _, _, err := runCLI(t, nowMs, nil, "--state-dir", stateDir, "--offline", "--authority", baseURL, "authority", "publish"); err == nil ||
		strings.Contains(err.Error(), testBasePathA) {
		t.Fatalf("expected redacted unpinned error, got %v", err)
	}
	// Mismatched sign_key vs local Node entity.
	if _, _, err := runCLI(t, nowMs, nil, "--state-dir", stateDir, "--offline",
		"--authority", baseURL+"|nodeid="+nid+"|signkey="+wrongSK, "authority", "publish"); err == nil ||
		!strings.Contains(err.Error(), "does not match") || strings.Contains(err.Error(), testBasePathA) {
		t.Fatalf("expected redacted mismatch error, got %v", err)
	}
	// More than 4 URLs for one node.
	var eps []AuthorityEndpoint
	for i := range 5 {
		eps = append(eps, AuthorityEndpoint{
			URL:     "https://192.0.2.50:" + string(rune('1'+i)) + "443" + testBasePathA,
			SignKey: sk,
			NodeID:  nid,
		})
	}
	if _, err := BuildAuthorityListEntries(eps, nil); err == nil || !strings.Contains(err.Error(), "limit of 4") {
		t.Fatalf("expected >4 URLs error, got %v", err)
	}
}

func TestAuthorityClientSecretPathAndRedactedErrors(t *testing.T) {
	nowMs := int64(1_700_000_000_000)
	stateDir, _ := initKeysTestState(t)
	w, err := OpenWorkspace(stateDir, func() int64 { return nowMs }, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	netID, _ := w.NetworkID()
	head, _ := w.Store.ChainHead()
	aums, _, _ := w.ChainPath(head)

	// Wrap a stubAuthority behind a secret base path using authurl.Classify.
	priv, err := crypto.NewKeyFromSeed(bytes.Repeat([]byte{41}, crypto.SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	pub := priv.Public()
	nidBytes, _ := creds.NodeID(pub[:])
	var nid [32]byte
	copy(nid[:], nidBytes)

	st := sync.NewMemStore()
	for _, raw := range aums {
		if _, _, err := st.AddAUM(raw); err != nil {
			t.Fatal(err)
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
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		class, endpoint := authurl.Classify(authurl.ListenerMain, r.URL.EscapedPath(), []string{testBasePathA}, nil)
		if class != authurl.ClassAPI {
			http.NotFound(rw, r)
			return
		}
		if r.Method == http.MethodGet && endpoint == sync.PathHealth {
			status, body := auth.HandleHealthRaw(sync.Caller{Role: sync.CallerAdmin})
			rw.Header().Set("Content-Type", contentTypeCBOR)
			rw.WriteHeader(status)
			_, _ = rw.Write(body)
			return
		}
		http.NotFound(rw, r)
	}))
	srv.TLS = testServerTLS(cert)
	srv.StartTLS()
	defer srv.Close()

	ep := AuthorityEndpoint{
		URL:     srv.URL + testBasePathA,
		SignKey: hex.EncodeToString(pub[:]),
		NodeID:  hex.EncodeToString(nid[:]),
	}
	out, errOut, err := runCLI(t, nowMs, nil,
		"--state-dir", stateDir, "--authority", ep.URL+"|signkey="+ep.SignKey, "--json", "status")
	if err != nil {
		t.Fatalf("status with secret path failed: %v\n%s", err, errOut)
	}
	if strings.Contains(out, testBasePathA) || strings.Contains(errOut, testBasePathA) {
		t.Fatalf("status leaked secret path: stdout=%q stderr=%q", out, errOut)
	}
	var stOut struct {
		Authorities []AuthorityStatus `json:"authorities"`
	}
	if err := json.Unmarshal([]byte(out), &stOut); err != nil {
		t.Fatal(err)
	}
	if len(stOut.Authorities) != 1 || !stOut.Authorities[0].OK || stOut.Authorities[0].URL != srv.URL {
		t.Fatalf("unexpected authority status: %+v", stOut.Authorities)
	}

	// Unreachable authority with a secret path must redact *url.Error.
	badEP := AuthorityEndpoint{
		URL:     "https://127.0.0.1:1" + testBasePathB,
		SignKey: ep.SignKey,
	}
	out, errOut, err = runCLI(t, nowMs, nil,
		"--state-dir", stateDir, "--authority", badEP.URL+"|signkey="+badEP.SignKey, "--json", "status")
	if err == nil {
		t.Fatal("expected status error for unreachable authority")
	}
	if strings.Contains(out, testBasePathB) || strings.Contains(errOut, testBasePathB) || strings.Contains(err.Error(), testBasePathB) {
		t.Fatalf("status error leaked secret path: stdout=%q stderr=%q err=%v", out, errOut, err)
	}

	// Unit check for redactURLError preserving errors.Is / errors.As.
	rawErr := &url.Error{Op: "Get", URL: "https://192.0.2.1:8443" + testBasePathA + "/v1/health", Err: context.DeadlineExceeded}
	red := redactURLError(rawErr)
	if strings.Contains(red.Error(), testBasePathA) {
		t.Fatalf("redactURLError leaked path: %v", red)
	}
	if !errors.Is(red, context.DeadlineExceeded) {
		t.Fatalf("redactURLError lost wrapped error: %v", red)
	}
	var ue *url.Error
	if !errors.As(red, &ue) || ue.URL != "https://192.0.2.1:8443" {
		t.Fatalf("redactURLError url.Error = %+v", ue)
	}
}

func TestStatusAnonymousAndAuthenticatedDigestComparison(t *testing.T) {
	nowMs := int64(1_700_000_000_000)
	stateDir := filepath.Join(t.TempDir(), "state")
	if _, errOut, err := runCLI(t, nowMs, nil,
		"--state-dir", stateDir, "init", "--name", "anon-status", "--no-passphrase"); err != nil {
		t.Fatal(err, errOut)
	}
	w, _ := OpenWorkspace(stateDir, func() int64 { return nowMs }, rand.Reader)
	netID, _ := w.NetworkID()
	head, _ := w.Store.ChainHead()
	aums, _, _ := w.ChainPath(head)

	a1 := newStubAuthority(t, netID, 51, nowMs, aums)
	// a2 responds with anonymous Health (no ChainHead / OpsDigest).
	priv2, _ := crypto.NewKeyFromSeed(bytes.Repeat([]byte{52}, crypto.SeedSize))
	pub2 := priv2.Public()
	cert2, _ := BuildEd25519Cert(priv2)
	anonSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		body, err := (&sync.HealthResponse{Version: sync.ProtocolVersion, OK: true}).Encode()
		if err != nil {
			rw.WriteHeader(http.StatusInternalServerError)
			return
		}
		rw.Header().Set("Content-Type", contentTypeCBOR)
		rw.WriteHeader(http.StatusOK)
		_, _ = rw.Write(body)
	}))
	anonSrv.TLS = testServerTLS(cert2)
	anonSrv.StartTLS()
	defer anonSrv.Close()

	out, errOut, err := runCLI(t, nowMs, nil,
		"--state-dir", stateDir,
		"--authority", a1.endpoint().URL+"|signkey="+a1.endpoint().SignKey,
		"--authority", anonSrv.URL+"|signkey="+hex.EncodeToString(pub2[:]),
		"--json", "status")
	if err != nil {
		t.Fatalf("status failed: %v\n%s", err, errOut)
	}
	var stOut struct {
		Diverged bool `json:"diverged"`
	}
	if err := json.Unmarshal([]byte(out), &stOut); err != nil {
		t.Fatal(err)
	}
	if stOut.Diverged {
		t.Fatalf("anonymous health without digest must not trigger false divergence: %s", out)
	}
}

func TestDoctorChecksAndRedaction(t *testing.T) {
	nowMs := int64(1_700_000_000_000)
	stateDir, _ := initKeysTestState(t)
	run := func(args ...string) (string, string, error) {
		return runCLI(t, nowMs, nil, append([]string{"--state-dir", stateDir}, args...)...)
	}

	// Empty config -> warns no authorities configured.
	out, _, err := run("--json", "doctor")
	if err != nil {
		t.Fatalf("doctor empty: %v", err)
	}
	var rep DoctorReport
	if err := json.Unmarshal([]byte(out), &rep); err != nil || !rep.OK {
		t.Fatalf("doctor empty report = %q err=%v", out, err)
	}
	if findCheck(rep, "authority_paths").Status != "warn" {
		t.Fatalf("expected authority_paths warn, got %+v", rep.Checks)
	}

	// Add an authority node and a non-authority node.
	nid1, sk1 := addTestAuthorityNode(t, stateDir, nowMs, 61, "authority")
	nowMs += 1000
	_, skNoRole := addTestAuthorityNode(t, stateDir, nowMs, 62, "exit")
	nowMs += 1000

	// 1. URL without a secret path -> warn; no published list -> warn; unmatched node -> warn.
	noPathURL := "https://192.0.2.70:8443"
	if _, _, err := run("authority", "add", "--url", noPathURL, "--sign-key", skNoRole); err != nil {
		t.Fatal(err)
	}
	out, _, err = run("--json", "doctor")
	if err != nil {
		t.Fatalf("doctor warn: %v", err)
	}
	_ = json.Unmarshal([]byte(out), &rep)
	if !rep.OK {
		t.Fatalf("warnings should keep ok=true: %+v", rep)
	}
	if findCheck(rep, "authority_paths").Status != "warn" {
		t.Fatalf("expected warn for missing secret path, got %+v", rep.Checks)
	}
	if findCheck(rep, "authority_list").Status != "warn" {
		t.Fatalf("expected warn for unpublished list, got %+v", rep.Checks)
	}
	if findCheck(rep, "authority_nodes").Status != "warn" {
		t.Fatalf("expected warn for non-authority node, got %+v", rep.Checks)
	}

	// 2. Replace with valid authority URL + secret path + authority node and publish -> all ok!
	if _, errOut, err := run("authority", "remove", "--url", noPathURL); err != nil {
		t.Fatalf("remove noPathURL: %v\n%s", err, errOut)
	}
	goodURL := "https://192.0.2.71:8443" + testBasePathA
	if _, _, err := run("authority", "add", "--url", goodURL, "--sign-key", sk1, "--node-id", nid1); err != nil {
		t.Fatal(err)
	}
	if _, errOut, err := run("--offline", "authority", "publish"); err != nil {
		t.Fatalf("publish: %v\n%s", err, errOut)
	}
	out, _, err = run("--json", "doctor")
	if err != nil {
		t.Fatalf("doctor ok: %v", err)
	}
	if strings.Contains(out, testBasePathA) {
		t.Fatalf("doctor leaked secret path: %s", out)
	}
	_ = json.Unmarshal([]byte(out), &rep)
	for _, c := range rep.Checks {
		if c.Status != "ok" {
			t.Fatalf("expected all ok after matching publish, got %+v", rep.Checks)
		}
	}

	// 3. Change local config without re-publishing -> list/config mismatch warning, path still redacted.
	secondURL := "https://192.0.2.72:8443" + testBasePathB
	if _, _, err := run("authority", "add", "--url", secondURL, "--sign-key", sk1, "--node-id", nid1); err != nil {
		t.Fatal(err)
	}
	out, errOut, err := run("doctor")
	if err != nil {
		t.Fatalf("doctor mismatch: %v\n%s", err, errOut)
	}
	if strings.Contains(out, testBasePathA) || strings.Contains(out, testBasePathB) {
		t.Fatalf("doctor text leaked secret path: %s", out)
	}
	if !strings.Contains(out, "[WARN] authority_list:") || !strings.Contains(out, "differs") {
		t.Fatalf("expected list/config mismatch warning, got:\n%s", out)
	}

	// 4. Short path warns; invalid URL in config fails doctor with exit code 1.
	shortURL := "https://192.0.2.73:8443/short"
	if _, _, err := run("authority", "add", "--url", shortURL, "--sign-key", sk1, "--node-id", nid1); err != nil {
		t.Fatal(err)
	}
	out, _, err = run("--json", "doctor")
	if err != nil {
		t.Fatalf("doctor short path: %v", err)
	}
	if strings.Contains(out, "/short") {
		t.Fatalf("doctor leaked short path: %s", out)
	}
	_ = json.Unmarshal([]byte(out), &rep)
	if findCheck(rep, "authority_paths").Status != "warn" {
		t.Fatalf("expected warn for short base path, got %+v", rep.Checks)
	}

	w, err := OpenWorkspace(stateDir, func() int64 { return nowMs }, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	w.Config.Authorities = append(w.Config.Authorities, AuthorityEndpoint{
		URL:     "https://192.0.2.74:8443" + testBasePathA + "?bad=1",
		SignKey: sk1,
	})
	if err := w.SaveConfig(); err != nil {
		t.Fatal(err)
	}
	out, errOut, err = run("--json", "doctor")
	if exitCode(err) != 1 {
		t.Fatalf("expected exit code 1 for invalid URL in config, got %v", err)
	}
	if strings.Contains(out, testBasePathA) || strings.Contains(errOut, testBasePathA) {
		t.Fatalf("doctor error leaked secret path: %s / %s", out, errOut)
	}
}

func testServerTLS(cert tls.Certificate) *tls.Config {
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		ClientAuth:   tls.RequestClientCert,
		Certificates: []tls.Certificate{cert},
	}
}

func findCheck(rep DoctorReport, name string) DoctorCheck {
	for _, c := range rep.Checks {
		if c.Name == name {
			return c
		}
	}
	return DoctorCheck{}
}
