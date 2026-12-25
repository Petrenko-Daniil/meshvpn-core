package meshctl

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"meshvpn.local/core/crypto"
)

// initKeysTestState creates a plaintext workspace and returns its state dir and
// the active admin key id.
func initKeysTestState(t *testing.T) (stateDir, adminKeyID string) {
	t.Helper()
	stateDir = filepath.Join(t.TempDir(), "state")
	out, errOut, err := runCLI(t, 1_700_000_000_000, nil, "--state-dir", stateDir, "--json", "init", "--name", "keys-test", "--no-passphrase")
	if err != nil {
		t.Fatalf("init: %v\n%s", err, errOut)
	}
	var info struct {
		AdminKeyID string `json:"admin_key_id"`
	}
	if err := json.Unmarshal([]byte(out), &info); err != nil {
		t.Fatal(err)
	}
	return stateDir, info.AdminKeyID
}

// exitCode returns the exit code carried by err, or -1 if it is not an exitCodeError.
func exitCode(err error) int {
	var ec *exitCodeError
	if errors.As(err, &ec) {
		return ec.code
	}
	return -1
}

func chainHeadOf(t *testing.T, stateDir string, nowMs int64) string {
	t.Helper()
	w, err := OpenWorkspace(stateDir, func() int64 { return nowMs }, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	head, _ := w.Store.ChainHead()
	return hex.EncodeToString(head[:])
}

func TestKeyAddRejectsBadInput(t *testing.T) {
	stateDir, _ := initKeysTestState(t)
	nowMs := int64(1_700_000_001_000)
	before := chainHeadOf(t, stateDir, nowMs)

	zeroPub := hex.EncodeToString(make([]byte, crypto.PublicKeySize))
	cases := map[string][]string{
		"unknown role":               {"key", "add", "--role", "owner"},
		"weight overflow":            {"key", "add", "--weight", "70000"},
		"public key not hex":         {"key", "add", "--public-key", strings.Repeat("z", 64)},
		"public key short":           {"key", "add", "--public-key", "abcd"},
		"public key zero":            {"key", "add", "--public-key", zeroPub},
		"set-active external":        {"key", "add", "--public-key", zeroPub, "--set-active"},
		"root authority-issuer excl": {"key", "add", "--root", "--authority-issuer"},
		"bare role root no scope":    {"key", "add", "--role", "root"},
		"bare role root set-active":  {"key", "add", "--role", "root", "--scopes", "chain:*", "--set-active"},
		"root shortcut set-active":   {"key", "add", "--root", "--set-active"},
	}
	for name, args := range cases {
		t.Run(name, func(t *testing.T) {
			full := append([]string{"--state-dir", stateDir}, args...)
			if _, _, err := runCLI(t, nowMs, nil, full...); err == nil {
				t.Fatalf("expected error for %v", args)
			}
		})
	}
	if after := chainHeadOf(t, stateDir, nowMs); after != before {
		t.Fatal("rejected key add changed the chain head")
	}
	if ids, err := ListAdminKeys(stateDir); err != nil || len(ids) != 1 {
		t.Fatalf("rejected key add left key files behind: ids=%v err=%v", ids, err)
	}
}

func TestKeyAddServiceAndIssuerAndActive(t *testing.T) {
	stateDir, _ := initKeysTestState(t)
	nowMs := int64(1_700_000_002_000)

	// Generated service key with an empty scope list is stored with [] scopes.
	out, errOut, err := runCLI(t, nowMs, nil, "--state-dir", stateDir, "--json",
		"key", "add", "--role", "service", "--scopes", " , ", "--label", "svc")
	if err != nil {
		t.Fatalf("service key add: %v\n%s", err, errOut)
	}
	var svc struct {
		KeyID   string `json:"key_id"`
		KeyFile string `json:"key_file"`
	}
	if err := json.Unmarshal([]byte(out), &svc); err != nil {
		t.Fatal(err)
	}
	rec, err := LoadAdminKey(stateDir, svc.KeyID, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Scopes == nil || len(rec.Scopes) != 0 || rec.Label != "svc" {
		t.Fatalf("service record scopes=%#v label=%q", rec.Scopes, rec.Label)
	}
	nowMs += 1000

	// Authority-issuer shortcut uses the fixed issuer scopes and weight 0.
	out, errOut, err = runCLI(t, nowMs, nil, "--state-dir", stateDir, "--json", "key", "add", "--authority-issuer")
	if err != nil {
		t.Fatalf("authority-issuer key add: %v\n%s", err, errOut)
	}
	var issuer struct {
		KeyID string `json:"key_id"`
	}
	if err := json.Unmarshal([]byte(out), &issuer); err != nil {
		t.Fatal(err)
	}
	issuerRec, err := LoadAdminKey(stateDir, issuer.KeyID, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if issuerRec.Weight != 0 || strings.Join(issuerRec.Scopes, ",") != strings.Join(AuthorityIssuerScopes, ",") {
		t.Fatalf("issuer weight=%d scopes=%v", issuerRec.Weight, issuerRec.Scopes)
	}
	nowMs += 1000

	// --set-active on a generated key records it as the active admin.
	out, errOut, err = runCLI(t, nowMs, nil, "--state-dir", stateDir, "--json", "key", "add", "--set-active")
	if err != nil {
		t.Fatalf("set-active key add: %v\n%s", err, errOut)
	}
	var active struct {
		KeyID string `json:"key_id"`
	}
	if err := json.Unmarshal([]byte(out), &active); err != nil {
		t.Fatal(err)
	}
	w, err := OpenWorkspace(stateDir, func() int64 { return nowMs }, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.EqualFold(w.Config.ActiveAdmin, active.KeyID) {
		t.Fatalf("active_admin = %s, want %s", w.Config.ActiveAdmin, active.KeyID)
	}
}

func TestKeyAddRootVariants(t *testing.T) {
	stateDir, _ := initKeysTestState(t)
	nowMs := int64(1_700_000_002_000)

	// --root shortcut produces a usable root key: weight 100, chain:* scope.
	out, errOut, err := runCLI(t, nowMs, nil, "--state-dir", stateDir, "--json", "key", "add", "--root", "--label", "root-2")
	if err != nil {
		t.Fatalf("root shortcut key add: %v\n%s", err, errOut)
	}
	var rootShortcut struct {
		KeyID string `json:"key_id"`
	}
	if err := json.Unmarshal([]byte(out), &rootShortcut); err != nil {
		t.Fatal(err)
	}
	rec, err := LoadAdminKey(stateDir, rootShortcut.KeyID, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Weight != 100 || !strings.Contains(strings.Join(rec.Scopes, ","), "chain:*") {
		t.Fatalf("root shortcut weight=%d scopes=%v", rec.Weight, rec.Scopes)
	}
	nowMs += 1000

	// --role root (no --root shortcut) with an explicit chain:* scope is
	// also accepted, and stores the scope the caller asked for.
	out, errOut, err = runCLI(t, nowMs, nil, "--state-dir", stateDir, "--json",
		"key", "add", "--role", "root", "--scopes", "chain:*", "--weight", "50", "--label", "root-3")
	if err != nil {
		t.Fatalf("bare role root key add: %v\n%s", err, errOut)
	}
	var bareRoot struct {
		KeyID string `json:"key_id"`
	}
	if err := json.Unmarshal([]byte(out), &bareRoot); err != nil {
		t.Fatal(err)
	}
	rec2, err := LoadAdminKey(stateDir, bareRoot.KeyID, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if rec2.Weight != 50 || strings.Join(rec2.Scopes, ",") != "chain:*" {
		t.Fatalf("bare role root weight=%d scopes=%v", rec2.Weight, rec2.Scopes)
	}
}

func TestKeyAddWrongPassphraseLeavesNoTrace(t *testing.T) {
	stateDir := filepath.Join(t.TempDir(), "enc")
	passFile := filepath.Join(t.TempDir(), "pass.txt")
	if err := os.WriteFile(passFile, []byte("right-pass\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	nowMs := int64(1_700_000_000_000)
	if _, errOut, err := runCLI(t, nowMs, nil, "--state-dir", stateDir, "--passphrase-file", passFile, "init", "--name", "enc"); err != nil {
		t.Fatalf("init: %v\n%s", err, errOut)
	}
	wrong := filepath.Join(t.TempDir(), "wrong.txt")
	if err := os.WriteFile(wrong, []byte("wrong-pass\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	before := chainHeadOf(t, stateDir, nowMs)
	nowMs += 1000
	if _, _, err := runCLI(t, nowMs, nil, "--state-dir", stateDir, "--passphrase-file", wrong, "key", "add", "--label", "x"); err == nil {
		t.Fatal("key add with wrong passphrase must fail")
	}
	if after := chainHeadOf(t, stateDir, nowMs); after != before {
		t.Fatal("wrong passphrase key add mutated chain")
	}
	if ids, _ := ListAdminKeys(stateDir); len(ids) != 1 {
		t.Fatalf("wrong passphrase left key files: %v", ids)
	}
}

func TestKeyRevokeInputErrors(t *testing.T) {
	stateDir, adminID := initKeysTestState(t)
	nowMs := int64(1_700_000_003_000)

	cases := map[string][]string{
		"bad mode":   {"key", "revoke", "--id", adminID, "--mode", "soft"},
		"non-hex id": {"key", "revoke", "--id", strings.Repeat("q", 64)},
		"short id":   {"key", "revoke", "--id", "abcd"},
		"id and arg": {"key", "revoke", "--id", adminID, adminID},
	}
	for name, args := range cases {
		t.Run(name, func(t *testing.T) {
			full := append([]string{"--state-dir", stateDir}, args...)
			if _, _, err := runCLI(t, nowMs, nil, full...); err == nil {
				t.Fatalf("expected error for %v", args)
			}
		})
	}

	// Revoking the active admin with --json reports the key and mode, and
	// succeeds with a warning on stderr.
	out, errOut, err := runCLI(t, nowMs, nil, "--state-dir", stateDir, "--json", "key", "revoke", "--id", adminID, "--mode", "full")
	if err != nil {
		t.Fatalf("revoke active admin: %v\n%s", err, errOut)
	}
	if !strings.Contains(errOut, "configured as active_admin") {
		t.Fatalf("missing active_admin warning: %q", errOut)
	}
	var resp struct {
		Mode string `json:"mode"`
	}
	if err := json.Unmarshal([]byte(out), &resp); err != nil || resp.Mode != "full" {
		t.Fatalf("revoke json = %q err=%v", out, err)
	}
}

func TestKeyGrantResPaths(t *testing.T) {
	stateDir, adminID := initKeysTestState(t)
	nowMs := int64(1_700_000_004_000)

	// Mutually exclusive forms and too many positionals are usage errors.
	usage := map[string][]string{
		"id and arg":      {"key", "grant-res", "--id", adminID, adminID},
		"two positionals": {"key", "grant-res", adminID, adminID},
	}
	for name, args := range usage {
		t.Run(name, func(t *testing.T) {
			full := append([]string{"--state-dir", stateDir}, args...)
			_, _, err := runCLI(t, nowMs, nil, full...)
			if exitCode(err) != 2 {
				t.Fatalf("want exit code 2, got %v", err)
			}
		})
	}

	// Malformed and unknown ids fail before any chain mutation.
	before := chainHeadOf(t, stateDir, nowMs)
	if _, _, err := runCLI(t, nowMs, nil, "--state-dir", stateDir, "key", "grant-res", "--id", "xyz"); err == nil {
		t.Fatal("grant-res with malformed id must fail")
	}
	unknown := strings.Repeat("c", 64)
	if _, _, err := runCLI(t, nowMs, nil, "--state-dir", stateDir, "key", "grant-res", "--id", unknown); err == nil || !strings.Contains(err.Error(), "not active") {
		t.Fatalf("grant-res unknown key: got %v", err)
	}
	if after := chainHeadOf(t, stateDir, nowMs); after != before {
		t.Fatal("failed grant-res changed chain")
	}

	// Success via the active admin default, in JSON, returns the merged scopes.
	nowMs += 1000
	out, errOut, err := runCLI(t, nowMs, nil, "--state-dir", stateDir, "--json", "key", "grant-res")
	if err != nil {
		t.Fatalf("grant-res: %v\n%s", err, errOut)
	}
	var resp struct {
		KeyID  string   `json:"key_id"`
		Scopes []string `json:"scopes"`
	}
	if err := json.Unmarshal([]byte(out), &resp); err != nil {
		t.Fatal(err)
	}
	if !strings.EqualFold(resp.KeyID, adminID) {
		t.Fatalf("key_id = %s, want %s", resp.KeyID, adminID)
	}
	for _, s := range ResourceAdminScopes {
		if !containsString(resp.Scopes, s) {
			t.Fatalf("scope %s missing from %v", s, resp.Scopes)
		}
	}
	// The cached local key record mirrors the chain scopes.
	rec, err := LoadAdminKey(stateDir, adminID, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(rec.Scopes, ",") != strings.Join(resp.Scopes, ",") {
		t.Fatalf("local record scopes %v != chain scopes %v", rec.Scopes, resp.Scopes)
	}
}

func containsString(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

func TestAuthorityCommandErrorsAndUpserts(t *testing.T) {
	stateDir, _ := initKeysTestState(t)
	nowMs := int64(1_700_000_005_000)
	run := func(args ...string) (string, string, error) {
		return runCLI(t, nowMs, nil, append([]string{"--state-dir", stateDir}, args...)...)
	}

	if _, _, err := run("authority"); exitCode(err) != 2 {
		t.Fatalf("bare authority: want exit 2, got %v", err)
	}
	if _, _, err := run("authority", "bogus"); exitCode(err) != 2 {
		t.Fatalf("unknown subcommand: want exit 2, got %v", err)
	}
	if _, errOut, err := run("authority", "help"); err != nil || !strings.Contains(errOut, "Usage") {
		t.Fatalf("authority help: err=%v out=%q", err, errOut)
	}
	if _, _, err := run("authority", "add"); err == nil {
		t.Fatal("authority add without url must fail")
	}
	if _, _, err := run("authority", "add", "--url", "http://insecure.example"); err == nil {
		t.Fatal("authority add with non-https url must fail")
	}
	if _, _, err := run("authority", "add", "--url", "https://192.0.2.60:8443", "--sign-key", "nothex"); err == nil {
		t.Fatal("authority add with bad sign-key must fail")
	}
	if _, _, err := run("authority", "add", "--url", "https://192.0.2.60:8443", "--node-id", "00"); err == nil {
		t.Fatal("authority add with short node-id must fail")
	}
	if _, _, err := run("authority", "remove"); err == nil {
		t.Fatal("authority remove without url must fail")
	}

	// Re-adding the same URL replaces the entry instead of duplicating it.
	url := "https://192.0.2.60:8443"
	if _, errOut, err := run("authority", "add", url); err != nil {
		t.Fatalf("first add: %v\n%s", err, errOut)
	}
	nowMs += 1000
	pin := strings.Repeat("a", 64)
	// Flags after the positional URL must be refused, not silently dropped.
	if _, _, err := run("authority", "add", url, "--sign-key", pin); exitCode(err) != 2 {
		t.Fatalf("trailing flag after URL: want exit 2, got %v", err)
	}
	if _, errOut, err := run("authority", "add", "--sign-key", pin, url); err != nil {
		t.Fatalf("second add: %v\n%s", err, errOut)
	}
	out, _, err := run("--json", "authority", "list")
	if err != nil {
		t.Fatal(err)
	}
	var list []AuthorityEndpoint
	if err := json.Unmarshal([]byte(out), &list); err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].SignKey != pin {
		t.Fatalf("authority list after upsert = %+v", list)
	}

	// Removing a URL that is not configured is an error and keeps the entry.
	nowMs += 1000
	if _, _, err := run("authority", "remove", "--url", "https://192.0.2.99:8443"); err == nil {
		t.Fatal("removing unknown authority must fail")
	}
	out, _, err = run("--json", "authority", "list")
	if err != nil || !strings.Contains(out, url) {
		t.Fatalf("known authority lost after failed remove: err=%v out=%s", err, out)
	}
}

func TestSmallCLIParsers(t *testing.T) {
	if _, err := parseCapacityMode("bogus"); err == nil {
		t.Fatal("parseCapacityMode bogus must fail")
	}
	if v, err := parseCapacityMode(" 3 "); err != nil || v != ResourceCapacityUnlimited {
		t.Fatalf("parseCapacityMode 3 = %d err=%v", v, err)
	}
	if _, err := parseRebindPolicy("sometimes"); err == nil {
		t.Fatal("parseRebindPolicy bogus must fail")
	}
	if v, err := parseRebindPolicy("manual"); err != nil || v != ResourceRebindManualOnly {
		t.Fatalf("parseRebindPolicy manual = %d err=%v", v, err)
	}
	if _, err := parseDeviceKind("toaster"); err == nil {
		t.Fatal("parseDeviceKind bogus must fail")
	}
	if v, err := parseDeviceKind("OpenWrt"); err != nil || v != DeviceKindOpenWrt {
		t.Fatalf("parseDeviceKind openwrt = %d err=%v", v, err)
	}

	for _, bad := range []string{"novalue", "=x"} {
		if _, _, err := parseParamKV(bad); err == nil {
			t.Fatalf("parseParamKV(%q) must fail", bad)
		}
	}
	if _, _, err := parseParamKV("k=hex:zz"); err == nil {
		t.Fatal("parseParamKV bad hex must fail")
	}
	if k, v, err := parseParamKV("n=42"); err != nil || k != "n" || v != uint64(42) {
		t.Fatalf("parseParamKV n=42 = %q %v %v", k, v, err)
	}

	if _, err := parseParamsJSON(`{"a": -1}`); err == nil {
		t.Fatal("negative number must be rejected")
	}
	if _, err := parseParamsJSON(`{"a": [1]}`); err == nil {
		t.Fatal("array value must be rejected")
	}
	if _, err := parseParamsJSON(`{"a": "hex:0g"}`); err == nil {
		t.Fatal("bad hex value must be rejected")
	}
	if _, err := parseParamsJSON(`{not json`); err == nil {
		t.Fatal("malformed json must be rejected")
	}
	if m, err := parseParamsJSON(`{"s":"x","b":true,"n":7,"h":"hex:0a"}`); err != nil || len(m) != 4 {
		t.Fatalf("valid params: m=%v err=%v", m, err)
	}

	if _, err := parseDeps([]string{"short"}); err == nil {
		t.Fatal("parseDeps short hex must fail")
	}
	if deps, err := parseDeps(nil); err != nil || deps != nil {
		t.Fatalf("parseDeps nil = %v %v", deps, err)
	}

	if _, err := parseEndpointFlag("ref=r,addr=192.0.2.1,port=0,profile=p"); err == nil {
		t.Fatal("port 0 must be rejected")
	}
	if _, err := parseEndpointFlag("ref=r,addr=not-an-ip,port=443,profile=p"); err == nil {
		t.Fatal("bad addr must be rejected")
	}
	if _, err := parseEndpointFlag("ref=r,addr=192.0.2.1,port=443,profile=p,weird=1"); err == nil {
		t.Fatal("unknown field must be rejected")
	}
	if ep, err := parseEndpointFlag("ref=r,addr=192.0.2.1,port=443,profile=p,bucket=-"); err != nil || ep.Bucket != nil {
		t.Fatalf("bucket=- should clear bucket: ep=%+v err=%v", ep, err)
	}

	if got := submitStatusLabel(255); got != "status(255)" {
		t.Fatalf("submitStatusLabel unknown = %q", got)
	}
}
