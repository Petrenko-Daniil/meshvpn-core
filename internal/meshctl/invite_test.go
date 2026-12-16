package meshctl

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"meshvpn.local/core/creds"
	"meshvpn.local/core/sync"
	"meshvpn.local/spec/vectors"
)

// TestVectorsAuthorityInviteEncode runs the encode cases of
// spec/vectors/authority/invite.json against the meshctl encoder.
func TestVectorsAuthorityInviteEncode(t *testing.T) {
	ran := 0
	vectors.MustLoad(t, "authority/invite").Run(t, func(t *testing.T, c vectors.Case) {
		var kind string
		c.MustInput(t, "kind", &kind)
		if kind != "encode" {
			t.Skip("parse cases are covered by client/enroll")
		}
		ran++
		var inv Invite
		c.MustInput(t, "invite", &inv)
		gotJSON, err := EncodeInviteJSON(&inv)
		if err != nil {
			t.Fatalf("EncodeInviteJSON: %v", err)
		}
		var wantJSON, wantURI, wantTok string
		c.MustExpect(t, "json", &wantJSON)
		c.MustExpect(t, "uri", &wantURI)
		c.MustExpect(t, "bundle_token", &wantTok)
		if string(gotJSON) != wantJSON {
			t.Fatalf("json mismatch:\n got  %s\n want %s", gotJSON, wantJSON)
		}
		gotURI, err := EncodeInviteURI(&inv)
		if err != nil {
			t.Fatal(err)
		}
		if gotURI != wantURI {
			t.Fatalf("uri mismatch:\n got  %s\n want %s", gotURI, wantURI)
		}
		tok, _ := base64.RawURLEncoding.DecodeString(inv.BundleToken)
		if hex.EncodeToString(tok) != wantTok {
			t.Fatalf("bundle_token = %x, want %s", tok, wantTok)
		}
		if strings.Contains(inv.String(), inv.BundleToken) {
			t.Fatal("String() leaks bundle_token")
		}
	})
	if ran == 0 {
		t.Fatal("no encode cases in authority/invite")
	}
}

func TestDeviceInviteCLI(t *testing.T) {
	nowMs := int64(1_700_000_000_000)
	stateDir := filepath.Join(t.TempDir(), "state")
	_, _, userIDHex, devIDHex, _ := setupExportTestNetwork(t, stateDir, nowMs)
	nowMs += 10_000

	// No authority configured: the invite would be useless.
	if _, _, err := runCLI(t, nowMs, nil, "--state-dir", stateDir, "device", "invite", "--device", devIDHex); err == nil ||
		!strings.Contains(err.Error(), "no authorities configured") {
		t.Fatalf("want 'no authorities configured', got %v", err)
	}

	// An unpinned authority needs --webpki.
	if _, errOut, err := runCLI(t, nowMs, nil, "--state-dir", stateDir, "authority", "add", "--url", "https://auth.example.net"); err != nil {
		t.Fatalf("authority add: %v\n%s", err, errOut)
	}
	if _, _, err := runCLI(t, nowMs, nil, "--state-dir", stateDir, "device", "invite", "--device", devIDHex); err == nil ||
		!strings.Contains(err.Error(), "--webpki") {
		t.Fatalf("want unpinned-authority error, got %v", err)
	}
	out, errOut, err := runCLI(t, nowMs, nil, "--state-dir", stateDir, "device", "invite", "--device", devIDHex, "--webpki")
	if err != nil {
		t.Fatalf("invite --webpki: %v\n%s", err, errOut)
	}
	if !strings.Contains(decodeInviteURI(t, strings.TrimSpace(out)), `{"url":"https://auth.example.net","webpki":true}`) {
		t.Fatalf("webpki authority missing in %s", out)
	}
	if _, _, err := runCLI(t, nowMs, nil, "--state-dir", stateDir, "authority", "remove", "--url", "https://auth.example.net"); err != nil {
		t.Fatal(err)
	}

	signKey := strings.Repeat("a7", 32)
	nodeID := strings.Repeat("d9", 32)
	if _, errOut, err := runCLI(t, nowMs, nil, "--state-dir", stateDir, "authority", "add",
		"--url", "https://198.51.100.10:8443", "--sign-key", signKey, "--node-id", nodeID); err != nil {
		t.Fatalf("authority add: %v\n%s", err, errOut)
	}

	outFile := filepath.Join(t.TempDir(), "invite.json")
	out, errOut, err = runCLI(t, nowMs, nil, "--state-dir", stateDir, "--json",
		"device", "invite", "--device", devIDHex, "--out", outFile)
	if err != nil {
		t.Fatalf("device invite: %v\n%s", err, errOut)
	}
	var resp struct {
		DeviceID string `json:"device_id"`
		UserID   string `json:"user_id"`
		File     string `json:"file"`
		URI      string `json:"uri"`
	}
	if err := json.Unmarshal([]byte(out), &resp); err != nil {
		t.Fatalf("json output %q: %v", out, err)
	}
	if resp.DeviceID != devIDHex || resp.UserID != userIDHex || resp.File != outFile {
		t.Fatalf("unexpected output %+v", resp)
	}
	assertMode0600(t, outFile)
	fileJSON, err := os.ReadFile(outFile) //nolint:gosec // G304: test temp file
	if err != nil {
		t.Fatal(err)
	}
	if got := decodeInviteURI(t, resp.URI); got != strings.TrimSpace(string(fileJSON)) {
		t.Fatalf("URI and file disagree:\n uri  %s\n file %s", got, fileJSON)
	}

	var inv Invite
	if err := json.Unmarshal(fileJSON, &inv); err != nil {
		t.Fatal(err)
	}
	w, err := OpenWorkspace(stateDir, func() int64 { return nowMs }, nil)
	if err != nil {
		t.Fatal(err)
	}
	netID, _ := w.NetworkID()
	owner, err := LoadOwnerSecrets(stateDir, nil, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	subSec, err := creds.SubSecret(owner.MasterSecret, netID[:], 0)
	if err != nil {
		t.Fatal(err)
	}
	userID, _ := hex.DecodeString(userIDHex)
	devID, _ := hex.DecodeString(devIDHex)
	_, wantTok, err := sync.BundleToken(subSec, userID, devID)
	if err != nil {
		t.Fatal(err)
	}
	want := Invite{
		Version: 1, NetworkID: hex.EncodeToString(netID[:]), DeviceID: devIDHex, BundleToken: wantTok,
		Authorities: []InviteAuthority{{URL: "https://198.51.100.10:8443", PinKey: signKey, PinID: nodeID}},
	}
	wantJSON, _ := EncodeInviteJSON(&want)
	if string(fileJSON) != string(wantJSON)+"\n" {
		t.Fatalf("invite mismatch:\n got  %s\n want %s", fileJSON, wantJSON)
	}

	// The text form prints only the URI.
	out, _, err = runCLI(t, nowMs, nil, "--state-dir", stateDir, "device", "invite", devIDHex)
	if err != nil || strings.TrimSpace(out) != resp.URI {
		t.Fatalf("text output %q (%v), want %q", out, err, resp.URI)
	}

	// A manual device (no box_key) cannot receive sealed bundles.
	out, errOut, err = runCLI(t, nowMs, nil, "--state-dir", stateDir, "--json", "--offline",
		"device", "add", "--user", userIDHex, "--manual", "--label", "router")
	if err != nil {
		t.Fatalf("device add --manual: %v\n%s", err, errOut)
	}
	var manual struct {
		DeviceID string `json:"device_id"`
	}
	_ = json.Unmarshal([]byte(out), &manual)
	if _, _, err := runCLI(t, nowMs, nil, "--state-dir", stateDir, "device", "invite", "--device", manual.DeviceID); err == nil ||
		!strings.Contains(err.Error(), "manual device") {
		t.Fatalf("want manual-device error, got %v", err)
	}

	// Unknown and revoked devices fail.
	if _, _, err := runCLI(t, nowMs, nil, "--state-dir", stateDir, "device", "invite", "--device", "ee"); err == nil ||
		!strings.Contains(err.Error(), "not found") {
		t.Fatalf("want not-found error, got %v", err)
	}
	if _, errOut, err := runCLI(t, nowMs+1000, nil, "--state-dir", stateDir, "--offline", "device", "revoke", "--id", devIDHex); err != nil {
		t.Fatalf("revoke: %v\n%s", err, errOut)
	}
	if _, _, err := runCLI(t, nowMs+2000, nil, "--state-dir", stateDir, "device", "invite", "--device", devIDHex); err == nil ||
		!strings.Contains(err.Error(), "revoked") {
		t.Fatalf("want revoked error, got %v", err)
	}
}

func decodeInviteURI(t *testing.T, uri string) string {
	t.Helper()
	payload, ok := strings.CutPrefix(uri, InviteURIPrefix)
	if !ok {
		t.Fatalf("not an invite URI: %q", uri)
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(payload)
	if err != nil {
		t.Fatalf("decode %q: %v", uri, err)
	}
	return string(raw)
}
