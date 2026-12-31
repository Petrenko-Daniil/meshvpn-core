package meshctl

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"meshvpn.local/core/bundle"
	"meshvpn.local/core/cbor"
	"meshvpn.local/core/compile"
	"meshvpn.local/core/creds"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
)

// TestFilterNodeOpsDropsAwgLease checks that node bundles never carry AwgLease
// history (issue #27): own-node leases are not sent either, the node gets its
// addresses only through NodeSlots.
func TestFilterNodeOpsDropsAwgLease(t *testing.T) {
	nodeA := bytes.Repeat([]byte{0xA1}, 32)
	nodeB := bytes.Repeat([]byte{0xB2}, 32)
	uid := bytes.Repeat([]byte{0x11}, 16)
	key, err := crypto.NewKeyFromSeed(bytes.Repeat([]byte{7}, crypto.SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	pub := key.Public()
	author := oplog.SignerID{Key: pub[:]}

	raw := func(typ uint8, id []byte, fields map[uint64]any) []byte {
		t.Helper()
		op := &oplog.Op{
			Version:   1,
			Network:   bytes.Repeat([]byte{0x01}, 32),
			TrustHead: bytes.Repeat([]byte{0x02}, 32),
			Seq:       1,
			Time:      1,
			Author:    author,
			Body: oplog.OpBody{
				Entity: oplog.EntityRef{Type: typ, ID: id},
				Action: oplog.ActionPut,
			},
		}
		op.Body.Fields = map[uint64]cbor.RawMessage{}
		for k, v := range fields {
			b, err := cbor.Marshal(v)
			if err != nil {
				t.Fatal(err)
			}
			op.Body.Fields[k] = b
		}
		if err := op.Sign(key); err != nil {
			t.Fatal(err)
		}
		out, err := op.Encode()
		if err != nil {
			t.Fatal(err)
		}
		return out
	}

	set := oplog.NewSet()
	nodeOp := raw(oplog.EntityNode, nodeA, map[uint64]any{
		oplog.NodeSignKey: bytes.Repeat([]byte{0x31}, 32),
		oplog.NodeBoxKey:  bytes.Repeat([]byte{0x32}, 32),
		oplog.NodeRoles:   []string{"trusted"},
	})
	idOwn := oplog.AwgLeaseID(nodeA, uid, 0, 0)
	idOther := oplog.AwgLeaseID(nodeB, uid, 0, 0)
	leaseOwn := raw(oplog.EntityAwgLease, idOwn[:],
		map[uint64]any{oplog.AwgLeaseNode: nodeA, oplog.AwgLeaseUID: uid,
			oplog.AwgLeaseSlot: uint64(0), oplog.AwgLeaseSlotGen: uint64(0), oplog.AwgLeaseIPv4: []byte{10, 0, 0, 2}})
	leaseOther := raw(oplog.EntityAwgLease, idOther[:],
		map[uint64]any{oplog.AwgLeaseNode: nodeB, oplog.AwgLeaseUID: uid,
			oplog.AwgLeaseSlot: uint64(0), oplog.AwgLeaseSlotGen: uint64(0), oplog.AwgLeaseIPv4: []byte{10, 0, 0, 3}})
	for _, r := range [][]byte{nodeOp, leaseOwn, leaseOther} {
		if _, err := set.Add(r); err != nil {
			t.Fatalf("add op: %v", err)
		}
	}

	for _, typ := range []uint8{
		oplog.EntityUser, oplog.EntityDevice, oplog.EntityAuthorityList,
		oplog.EntitySeatLease, oplog.EntityResource, oplog.EntityResourcePolicy,
		oplog.EntityQuotaPool, oplog.EntityGroup, 255,
	} {
		if _, err := set.Add(raw(typ, uid, map[uint64]any{1: uid})); err != nil {
			t.Fatalf("add type %d: %v", typ, err)
		}
	}
	got := filterNodeOps(set)
	if len(got) != 1 {
		t.Fatalf("expected only the Node op, got %d ops", len(got))
	}
	op, err := oplog.Decode(got[0])
	if err != nil {
		t.Fatalf("decode kept op: %v", err)
	}
	if op.Body.Entity.Type != oplog.EntityNode {
		t.Fatalf("kept op type = %d, want EntityNode", op.Body.Entity.Type)
	}
}

func setupAWGExportNetwork(t *testing.T, stateDir string, nowMs int64, ipv4Pool, ipv6Pool string) (nodeIDHex, userIDHex, devIDHex string, devBoxPriv crypto.BoxPrivateKey) {
	t.Helper()
	if _, errOut, err := runCLI(t, nowMs, nil,
		"--state-dir", stateDir, "init", "--name", "awg-export-net", "--no-passphrase"); err != nil {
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
	_, nodeBoxPub, err := crypto.GenerateBoxKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, realityPub, _ := crypto.GenerateBoxKey(rand.Reader)
	_, awgPub, _ := crypto.GenerateBoxKey(rand.Reader)

	nodeArgs := []string{
		"--state-dir", stateDir, "--json",
		"node", "add",
		"--sign-key", hex.EncodeToString(nodeSignPub[:]),
		"--box-key", hex.EncodeToString(nodeBoxPub[:]),
		"--role", "entry,exit",
		"--overlay", "100.64.0.10",
		"--endpoint", "ref=ep-vless,addr=192.0.2.10,port=443,profile=reality-main,bucket=default",
		"--endpoint", "ref=ep-awg,addr=192.0.2.10,port=51820,profile=awg-main,bucket=default",
		"--region", "EU",
		"--reality-key", hex.EncodeToString(realityPub[:]),
		"--reality-short-id", "0102",
		"--awg-key", hex.EncodeToString(awgPub[:]),
		"--awg-obfs", "jc=4", "--awg-obfs", "jmin=8", "--awg-obfs", "jmax=50",
	}
	if ipv4Pool != "" {
		nodeArgs = append(nodeArgs, "--awg-ipv4-pool", ipv4Pool)
	}
	if ipv6Pool != "" {
		nodeArgs = append(nodeArgs, "--awg-ipv6-pool", ipv6Pool)
	}
	out, errOut, err := runCLI(t, nowMs, nil, nodeArgs...)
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
	return nodeResp.NodeID, userResp.UserID, devResp.DeviceID, devBoxPriv
}

func TestBundleExportDeviceWarnsOnOmittedAWGWithoutLease(t *testing.T) {
	nowMs := int64(1_700_000_000_000)
	stateDir := filepath.Join(t.TempDir(), "state")
	nodeIDHex, _, devIDHex, devBoxPriv := setupAWGExportNetwork(
		t, stateDir, nowMs, "10.77.0.0/16", "fd6d:6573:6876::/64",
	)
	_ = nodeIDHex
	nowMs += 10_000

	w, err := OpenWorkspace(stateDir, func() int64 { return nowMs }, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	netID, err := w.NetworkID()
	if err != nil {
		t.Fatal(err)
	}
	devID, _ := hex.DecodeString(devIDHex)

	// Export to stdout: warning must go to stderr so binary CBOR on stdout stays valid.
	var stdout, stderr bytes.Buffer
	app := &App{
		Stdin:  bytes.NewReader(nil),
		Stdout: &stdout,
		Stderr: &stderr,
		Now:    func() int64 { return nowMs },
		Rand:   rand.Reader,
	}
	if err := app.Execute(t.Context(), []string{
		"--state-dir", stateDir, "--no-passphrase",
		"bundle", "export", "--audience", "device", "--id", devIDHex, "--ttl", "1h",
	}); err != nil {
		t.Fatalf("bundle export failed: %v\nstderr: %s", err, stderr.String())
	}

	verified, err := bundle.Verify(
		stdout.Bytes(),
		bundle.Recipient{
			NetworkID: netID[:],
			Kind:      bundle.AudienceDevice,
			ID:        devID,
			BoxKey:    devBoxPriv[:],
		},
		nil,
		uint64(hlc.New(nowMs+1000, 0)),
	)
	if err != nil {
		t.Fatalf("verify exported bundle: %v", err)
	}
	if len(verified.View.Entries) != 2 {
		t.Fatalf("view entries = %d, want 2 (vless + awg)", len(verified.View.Entries))
	}
	if len(verified.Creds.Creds) != 1 || string(verified.Creds.Creds[0].Target) != "ep-vless" {
		t.Fatalf("creds = %+v, want only ep-vless when no AwgLease is present locally", verified.Creds.Creds)
	}
	errText := stderr.String()
	for _, want := range []string{"WARNING:", "omitted 1 AWG entry (ep-awg)", "AwgLease", "authority", "meshvpn bundle update"} {
		if !strings.Contains(errText, want) {
			t.Fatalf("stderr missing %q:\n%s", want, errText)
		}
	}

	// Once a valid AwgLease exists in the local workspace store, AWG is
	// included and no omission warning is emitted.
	nowMs += 5000
	w, err = OpenWorkspace(stateDir, func() int64 { return nowMs }, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	owner, err := LoadOwnerSecrets(stateDir, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer zeroOwnerSecrets(owner)
	pseudoSec, err := creds.PseudoSecret(owner.MasterSecret, netID[:])
	if err != nil {
		t.Fatal(err)
	}
	defer zeroBytes(pseudoSec)
	credSec, err := creds.CredSecret(owner.MasterSecret, netID[:], 0)
	if err != nil {
		t.Fatal(err)
	}
	defer zeroBytes(credSec)

	ch, set, st, err := w.EvalState()
	if err != nil {
		t.Fatal(err)
	}
	head, ok := ch.Head()
	if !ok {
		t.Fatal("missing chain head")
	}
	compState, err := compile.FromOplog(st, compile.MetaFromOplog(st))
	if err != nil {
		t.Fatal(err)
	}
	acts, err := compile.PlanLeases(compState, compile.IssuerSecrets{
		PseudoSecret: pseudoSec,
		CredSecrets:  map[uint64][]byte{0: credSec},
	}, nowMs/1000, compile.LeasePlanOptions{})
	if err != nil || len(acts) != 1 {
		t.Fatalf("PlanLeases = %d actions, err=%v (want 1)", len(acts), err)
	}
	body, err := acts[0].Body()
	if err != nil {
		t.Fatal(err)
	}
	adminRec, err := w.ResolveAdminKey("", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	kidBytes, _ := hex.DecodeString(adminRec.KeyID)
	var kid [32]byte
	copy(kid[:], kidBytes)
	inc, seq, prev, err := w.NextAuthorSeq(kid, false)
	if err != nil {
		t.Fatal(err)
	}
	ts := w.HLC.Now()
	if ts.Uint64() <= acts[0].MinHLC {
		ts, _ = w.HLC.Observe(hlc.FromUint64(acts[0].MinHLC))
	}
	_, rawOp, opHash, err := SignAndValidateOp(ch, set, netID, adminRec, inc, seq, prev, head, ts, body, acts[0].Deps)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := w.Store.PutOp(rawOp); err != nil {
		t.Fatal(err)
	}
	if err := w.RecordAuthorOp(kid, inc, seq, opHash, ts.Uint64()); err != nil {
		t.Fatal(err)
	}

	outPath := filepath.Join(t.TempDir(), "with-lease.bundle")
	_, errOut, err := runCLI(t, nowMs+1000, nil,
		"--state-dir", stateDir, "--no-passphrase",
		"bundle", "export", "--audience", "device", "--id", devIDHex, "--ttl", "1h", "--out", outPath)
	if err != nil {
		t.Fatalf("bundle export with lease failed: %v\nstderr: %s", err, errOut)
	}
	if strings.Contains(errOut, "omitted") || strings.Contains(errOut, "AwgLease") {
		t.Fatalf("unexpected AWG omission warning when lease is present:\n%s", errOut)
	}
	rawWithLease, err := os.ReadFile(outPath) //nolint:gosec // G304: test temp file
	if err != nil {
		t.Fatal(err)
	}
	verifiedWithLease, err := bundle.Verify(
		rawWithLease,
		bundle.Recipient{
			NetworkID: netID[:],
			Kind:      bundle.AudienceDevice,
			ID:        devID,
			BoxKey:    devBoxPriv[:],
		},
		nil,
		uint64(hlc.New(nowMs+2000, 0)),
	)
	if err != nil {
		t.Fatalf("verify bundle with lease: %v", err)
	}
	if len(verifiedWithLease.Creds.Creds) != 2 {
		t.Fatalf("creds with lease = %d, want 2 (vless + awg)", len(verifiedWithLease.Creds.Creds))
	}
	var sawAWG bool
	for _, nc := range verifiedWithLease.Creds.Creds {
		if string(nc.Target) == "ep-awg" {
			sawAWG = true
			if !bytes.Equal(nc.Addr4, acts[0].IPv4.AsSlice()) {
				t.Fatalf("awg addr4 = %v, want %v", nc.Addr4, acts[0].IPv4.AsSlice())
			}
		}
	}
	if !sawAWG {
		t.Fatalf("missing ep-awg credential when lease is present: %+v", verifiedWithLease.Creds.Creds)
	}
}

func TestBundleExportDeviceIPv6OnlyAWGNoWarning(t *testing.T) {
	nowMs := int64(1_700_000_000_000)
	stateDir := filepath.Join(t.TempDir(), "state")
	_, _, devIDHex, _ := setupAWGExportNetwork(
		t, stateDir, nowMs, "", "fd6d:6573:6876::/64",
	)
	outPath := filepath.Join(t.TempDir(), "v6.bundle")
	_, errOut, err := runCLI(t, nowMs+10_000, nil,
		"--state-dir", stateDir, "--no-passphrase",
		"bundle", "export", "--audience", "device", "--id", devIDHex, "--ttl", "1h", "--out", outPath)
	if err != nil {
		t.Fatalf("bundle export failed: %v\nstderr: %s", err, errOut)
	}
	if strings.Contains(errOut, "omitted") || strings.Contains(errOut, "AwgLease") {
		t.Fatalf("unexpected AWG omission warning for IPv6-only pool:\n%s", errOut)
	}
}

func TestBundleExportHelpMentionsAwgLease(t *testing.T) {
	_, errOut, err := runCLI(t, 1_700_000_000_000, nil, "bundle", "export", "--help")
	if err != nil {
		t.Fatalf("bundle export --help failed: %v", err)
	}
	if !strings.Contains(errOut, "AwgLease") {
		t.Fatalf("bundle export --help does not explain AwgLease limitation:\n%s", errOut)
	}
}

func TestBundleExportRequiresCurrentIssuerGrant(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	now := int64(1_700_000_000_000)
	node, _, _, device, _ := setupExportTestNetwork(t, dir, now)
	now += 10_000
	run := func(args ...string) (string, error) {
		t.Helper()
		now += 1000
		out, _, err := runCLI(t, now, nil, append([]string{"--state-dir", dir, "--offline", "--json"}, args...)...)
		return out, err
	}
	for _, scopes := range []string{"users:write", "bundle:issue"} {
		out, err := run("key", "add", "--role", "service", "--scopes", scopes)
		if err != nil {
			t.Fatal(err)
		}
		var key struct {
			ID string `json:"key_id"`
		}
		if err := json.Unmarshal([]byte(out), &key); err != nil {
			t.Fatal(err)
		}
		if scopes == "bundle:issue" {
			if _, err := run("key", "revoke", "--id", key.ID, "--mode", "forward"); err != nil {
				t.Fatal(err)
			}
		}
		for _, aud := range []struct{ kind, id string }{{"node", node}, {"device", device}} {
			_, err := run("--admin-key", key.ID, "bundle", "export", "--audience", aud.kind, "--id", aud.id)
			if err == nil || !strings.Contains(err.Error(), "bundle:issue") {
				t.Fatalf("export %s with %s: %v", aud.kind, scopes, err)
			}
		}
	}
}
