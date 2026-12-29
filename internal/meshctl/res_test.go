package meshctl

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"pgregory.net/rapid"

	"meshvpn.local/core/chain"
	"meshvpn.local/core/creds"
	"meshvpn.local/core/extsub"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
)

const (
	testFakeUUID = "11111111-2222-4333-8444-555555555551"
	testFakePass = "fake-sub-secret-do-not-print-9999"
)

func sampleFakeSubContent() string {
	return strings.Join([]string{
		"vless://" + testFakeUUID + "@edge1.example.net:443?security=tls&sni=edge1.example.net#EU-Test-1",
		"hy2://" + testFakePass + "@192.0.2.20:443?sni=edge2.example.net#EU-Test-2",
	}, "\n") + "\n"
}

func writeTempSubFile(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "sub.txt")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatalf("write temp sub file: %v", err)
	}
	return p
}

func TestDefaultAdminScopesAndKeyGrantRes(t *testing.T) {
	for _, want := range []string{"res:lease", "res:policy", "res:write"} {
		if !slices.Contains(DefaultAdminScopes, want) {
			t.Fatalf("DefaultAdminScopes missing %q: %v", want, DefaultAdminScopes)
		}
	}
	if !slices.IsSorted(DefaultAdminScopes) {
		t.Fatalf("DefaultAdminScopes not sorted byte-ascending: %v", DefaultAdminScopes)
	}

	// Simulate an existing network whose active admin key lacks res:* scopes.
	nowMs := int64(1_700_000_000_000)
	dir := t.TempDir()
	_, errOut, err := runCLI(t, nowMs, nil, "--state-dir", dir, "init", "--name", "legacy-net", "--no-passphrase")
	if err != nil {
		t.Fatalf("init: %v\n%s", err, errOut)
	}

	nowMs += 1000
	legacyScopes := "awg:lease,bundle:issue,network:write,nodes:revoke,nodes:write,users:secrets,users:write"
	out, errOut, err := runCLI(t, nowMs, nil, "--state-dir", dir, "--json",
		"key", "add", "--role", "admin", "--label", "legacy-admin", "--scopes", legacyScopes, "--set-active")
	if err != nil {
		t.Fatalf("key add legacy: %v\n%s", err, errOut)
	}
	var added struct {
		KeyID string `json:"key_id"`
	}
	if err := json.Unmarshal([]byte(out), &added); err != nil {
		t.Fatalf("parse key add json: %v", err)
	}

	subPath := writeTempSubFile(t, sampleFakeSubContent())

	// Without res:write, res import must fail with no_scope.
	nowMs += 1000
	_, _, err = runCLI(t, nowMs, nil, "--state-dir", dir, "--offline",
		"res", "import", "--label", "partner-a", "--file", subPath)
	if err == nil || !strings.Contains(err.Error(), "no_scope") {
		t.Fatalf("expected no_scope before key grant-res, got: %v", err)
	}

	// Grant res:* scopes via root key UpdateKey AUM.
	nowMs += 1000
	out, errOut, err = runCLI(t, nowMs, nil, "--state-dir", dir, "--json", "key", "grant-res")
	if err != nil {
		t.Fatalf("key grant-res: %v\n%s", err, errOut)
	}
	var granted struct {
		KeyID   string   `json:"key_id"`
		AUMHash string   `json:"aum_hash"`
		Scopes  []string `json:"scopes"`
	}
	if err := json.Unmarshal([]byte(out), &granted); err != nil {
		t.Fatalf("parse grant-res json: %v", err)
	}
	if granted.KeyID != added.KeyID || len(granted.AUMHash) != 64 {
		t.Fatalf("unexpected grant-res response: %+v", granted)
	}
	for _, s := range ResourceAdminScopes {
		if !slices.Contains(granted.Scopes, s) {
			t.Fatalf("granted scopes missing %q: %v", s, granted.Scopes)
		}
	}

	// Now res import must succeed with the updated admin key.
	nowMs += 1000
	_, errOut, err = runCLI(t, nowMs, nil, "--state-dir", dir, "--offline", "--json",
		"res", "import", "--label", "partner-a", "--file", subPath)
	if err != nil {
		t.Fatalf("res import after grant-res: %v\n%s", err, errOut)
	}

	// Help text must document how existing networks grant resource scopes.
	for _, args := range [][]string{{"key", "help"}, {"res", "help"}} {
		_, errOut, err = runCLI(t, nowMs, nil, args...)
		if err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		if !strings.Contains(errOut, "grant-res") || !strings.Contains(errOut, "res:write") {
			t.Fatalf("%v help missing grant-res/res:write guidance:\n%s", args, errOut)
		}
	}
}

type memLogFixture struct {
	ch       *chain.Chain
	set      *oplog.Set
	netID    chain.Hash
	head     chain.Hash
	master   []byte
	adminRec *AdminKeyRecord
	adminKID chain.KeyID
	inc      uint64
	seq      uint64
	lastHash []byte
	nowMs    int64
	nodeID   []byte
	userA    []byte
	userB    []byte
	devA     []byte
	devASlot uint64
}

func newMemLogFixture(t *testing.T) *memLogFixture {
	t.Helper()
	nowMs := int64(1_700_000_000_000)
	initRes, err := InitNetwork(rand.Reader, hlc.New(nowMs, 0), "res-test", "100.64.0.0/10", "admin", 0)
	if err != nil {
		t.Fatalf("InitNetwork: %v", err)
	}
	ch := chain.New()
	if _, err := ch.Add(initRes.GenesisAUM); err != nil {
		t.Fatal(err)
	}
	if _, err := ch.Add(initRes.AdminAUM); err != nil {
		t.Fatal(err)
	}
	head, _ := ch.Head()
	set := oplog.NewSet()
	if _, err := set.Add(initRes.NetworkOpRaw); err != nil {
		t.Fatal(err)
	}
	f := &memLogFixture{
		ch:       ch,
		set:      set,
		netID:    initRes.NetworkID,
		head:     head,
		master:   initRes.Owner.MasterSecret,
		adminRec: initRes.AdminKey,
		adminKID: initRes.AdminKeyID,
		inc:      initRes.NetworkOp.Author.Incarnation,
		seq:      initRes.NetworkOp.Seq,
		lastHash: bytes.Clone(initRes.NetworkOpID[:]),
		nowMs:    nowMs,
	}

	// Add a gateway node, two users, and a device for userA.
	nodeSignPriv, _, err := GenerateEd25519Key(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	nodeSignPub := nodeSignPriv.Public()
	boxPub := bytes.Repeat([]byte{0x22}, 32)
	nid, nodeBody, err := BuildNodePutBody(NodeSpec{
		SignKey: nodeSignPub[:],
		BoxKey:  boxPub,
		Roles:   []string{"entry", "exit"},
		Overlay: []byte{100, 64, 0, 1},
	})
	if err != nil {
		t.Fatal(err)
	}
	f.nodeID = nid
	f.addOp(t, nodeBody, nil)

	f.userA = bytes.Repeat([]byte{0xaa}, 16)
	f.userB = bytes.Repeat([]byte{0xbb}, 16)
	uaBody, err := BuildUserPutBody(f.userA, "alice", UserStatusActive, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	f.addOp(t, uaBody, nil)
	ubBody, err := BuildUserPutBody(f.userB, "bob", UserStatusActive, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	f.addOp(t, ubBody, nil)

	f.devA = bytes.Repeat([]byte{0xd1}, 16)
	f.devASlot = 0
	devBody, err := BuildDevicePutBody(DeviceSpec{
		ID:     f.devA,
		UserID: f.userA,
		BoxKey: bytes.Repeat([]byte{0x33}, 32),
		Kind:   DeviceKindLinux,
		Label:  "alice-laptop",
		Slot:   f.devASlot,
	})
	if err != nil {
		t.Fatal(err)
	}
	f.addOp(t, devBody, nil)
	return f
}

func (f *memLogFixture) addOp(t testing.TB, body oplog.OpBody, deps [][]byte) (oplog.Hash, []byte) {
	t.Helper()
	f.nowMs += 1000
	f.seq++
	ts := hlc.New(f.nowMs, 0)
	_, raw, h, err := SignAndValidateOp(f.ch, f.set, f.netID, f.adminRec, f.inc, f.seq, f.lastHash, f.head, ts, body, deps)
	if err != nil {
		t.Fatalf("SignAndValidateOp: %v", err)
	}
	if _, err := f.set.Add(raw); err != nil {
		t.Fatalf("set.Add: %v", err)
	}
	f.lastHash = bytes.Clone(h[:])
	return h, raw
}

func (f *memLogFixture) eval() (*oplog.Evaluator, *oplog.State) {
	ev := oplog.NewEvaluator(f.ch, f.set, hlc.New(f.nowMs, 0))
	return ev, ev.State()
}

func TestResourceAndSeatOpBuilders(t *testing.T) {
	f := newMemLogFixture(t)
	kid := bytes.Clone(f.adminKID[:])
	nonce := bytes.Repeat([]byte{0x19}, 16)
	derivedID := oplog.CreatorID(oplog.LabelResourceID, kid, nonce)

	extSec, err := extsub.Secret(f.master, f.netID[:], 0)
	if err != nil {
		t.Fatal(err)
	}
	sealedSrc, err := extsub.SealItem(rand.Reader, extsub.ItemContext{
		Secret:     extSec,
		NetworkID:  f.netID[:],
		ResourceID: derivedID,
		Gen:        0,
		Kind:       extsub.KindSource,
	}, &extsub.ExternalSourcePayload{
		Version:    1,
		InlineData: []byte(sampleFakeSubContent()),
		FileName:   "sub.txt",
	})
	if err != nil {
		t.Fatal(err)
	}
	zero := uint64(0)
	cd := uint64(30)
	et := uint64(75)
	ms := uint64(2)
	sp := uint64(86400)
	badTrust := uint64(101)
	badPeriod := uint64(0)

	t.Run("BuildResourcePutBody table", func(t *testing.T) {
		cases := []struct {
			name    string
			spec    ResourceSpec
			wantErr string
		}{
			{
				name: "valid creator-derived inline gateway resource",
				spec: ResourceSpec{
					CreatorKey:          kid,
					IDNonce:             nonce,
					Label:               "partner-eu",
					Provider:            "example-provider",
					Kind:                ResourceKindExtSub,
					SourceKind:          ResourceSourceInline,
					SourceSealed:        sealedSrc,
					SecretGen:           &zero,
					SourceGen:           &zero,
					Delivery:            ResourceDeliveryGateway,
					CapacityMode:        ResourceCapacityFixed,
					Capacity:            2,
					RebindPolicy:        ResourceRebindAfterCooldown,
					CooldownSec:         &cd,
					Status:              ResourceStatusActive,
					Tags:                []string{"region:eu", "tier:backup"},
					ExitTrust:           &et,
					MaxSourcesPerPeriod: &ms,
					SourcePeriodSec:     &sp,
				},
			},
			{
				name: "valid explicit 16-byte id without creator",
				spec: ResourceSpec{
					ID:    bytes.Repeat([]byte{0x44}, 16),
					Label: "explicit-res",
					Kind:  ResourceKindExtSub,
				},
			},
			{
				name:    "empty fields rejected",
				spec:    ResourceSpec{ID: bytes.Repeat([]byte{0x44}, 16)},
				wantErr: "at least one field",
			},
			{
				name:    "bad id length",
				spec:    ResourceSpec{ID: []byte{1, 2, 3}, Label: "x"},
				wantErr: "16 bytes",
			},
			{
				name:    "half creator fields",
				spec:    ResourceSpec{ID: derivedID, CreatorKey: kid, Label: "x"},
				wantErr: "id_nonce",
			},
			{
				name:    "mismatched creator id",
				spec:    ResourceSpec{ID: bytes.Repeat([]byte{0x99}, 16), CreatorKey: kid, IDNonce: nonce, Label: "x"},
				wantErr: "CreatorID",
			},
			{
				name:    "label too long",
				spec:    ResourceSpec{ID: derivedID, Label: strings.Repeat("a", 65)},
				wantErr: "exceeds 64",
			},
			{
				name:    "invalid provider charset",
				spec:    ResourceSpec{ID: derivedID, Provider: "BAD PROVIDER!"},
				wantErr: "invalid provider",
			},
			{
				name:    "short source_sealed",
				spec:    ResourceSpec{ID: derivedID, SourceSealed: []byte("short")},
				wantErr: "at least 40",
			},
			{
				name:    "capacity with unlimited",
				spec:    ResourceSpec{ID: derivedID, CapacityMode: ResourceCapacityUnlimited, Capacity: 4},
				wantErr: "unlimited",
			},
			{
				name:    "invalid tag",
				spec:    ResourceSpec{ID: derivedID, Tags: []string{"UPPER"}},
				wantErr: "invalid tag",
			},
			{
				name:    "exit_trust over 100",
				spec:    ResourceSpec{ID: derivedID, ExitTrust: &badTrust},
				wantErr: "exit_trust",
			},
			{
				name:    "source_period_sec zero",
				spec:    ResourceSpec{ID: derivedID, SourcePeriodSec: &badPeriod},
				wantErr: "source_period_sec",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				id, body, err := BuildResourcePutBody(tc.spec)
				if tc.wantErr != "" {
					if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
						t.Fatalf("got err=%v, want substring %q", err, tc.wantErr)
					}
					return
				}
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if len(id) != 16 {
					t.Fatalf("expected 16-byte id, got %d", len(id))
				}
				f.addOp(t, body, nil)
			})
		}
	})

	// Verify sealed source decrypts back to original inline payload.
	_, st := f.eval()
	rf := st.Entities[oplog.EntityKey{Type: oplog.EntityResource, ID: string(derivedID)}]
	var gotPayload extsub.ExternalSourcePayload
	if err := extsub.OpenItem(extsub.ItemContext{
		Secret:     extSec,
		NetworkID:  f.netID[:],
		ResourceID: derivedID,
		Gen:        0,
		Kind:       extsub.KindSource,
	}, fieldBytesOr(rf, oplog.ResourceSourceSealed), &gotPayload); err != nil {
		t.Fatalf("OpenItem source_sealed: %v", err)
	}
	if string(gotPayload.InlineData) != sampleFakeSubContent() || gotPayload.FileName != "sub.txt" {
		t.Fatalf("round-trip source payload mismatch: %+v", gotPayload)
	}

	t.Run("BuildResourceTombstoneBody", func(t *testing.T) {
		if _, err := BuildResourceTombstoneBody([]byte{1, 2}); err == nil {
			t.Fatal("expected error for short resource_id")
		}
		expID := bytes.Repeat([]byte{0x44}, 16)
		tb, err := BuildResourceTombstoneBody(expID)
		if err != nil {
			t.Fatalf("BuildResourceTombstoneBody: %v", err)
		}
		f.addOp(t, tb, nil)
		_, st2 := f.eval()
		if _, exists := st2.Entities[oplog.EntityKey{Type: oplog.EntityResource, ID: string(expID)}]; exists {
			t.Fatal("tombstoned resource should not exist in state")
		}
	})

	t.Run("BuildSeatLeaseAssignBody and ReleaseBody table", func(t *testing.T) {
		slot0 := uint64(0)
		loan0 := uint64(0)
		fakeProf := bytes.Repeat([]byte{0x55}, 48)
		cases := []struct {
			name    string
			spec    SeatLeaseAssignSpec
			wantErr string
		}{
			{
				name: "valid gateway seat",
				spec: SeatLeaseAssignSpec{
					ResourceID:    derivedID,
					SeatIdx:       0,
					LeaseEpoch:    0,
					HolderKind:    oplog.HolderNode,
					HolderID:      f.nodeID,
					Beneficiary:   f.userA,
					ProfileSealed: fakeProf,
					SecretGen:     &zero,
					SourceGen:     &zero,
				},
			},
			{
				name: "valid direct seat",
				spec: SeatLeaseAssignSpec{
					ResourceID:  derivedID,
					SeatIdx:     1,
					LeaseEpoch:  0,
					HolderKind:  oplog.HolderDevice,
					HolderID:    f.devA,
					Slot:        &slot0,
					Beneficiary: f.userA,
				},
			},
			{
				name: "short resource_id",
				spec: SeatLeaseAssignSpec{
					ResourceID: []byte{1},
					HolderKind: oplog.HolderNode,
					HolderID:   f.nodeID,
				},
				wantErr: "16 bytes",
			},
			{
				name: "seat_idx out of range",
				spec: SeatLeaseAssignSpec{
					ResourceID: derivedID,
					SeatIdx:    extsub.MaxSeatIdx + 1,
					HolderKind: oplog.HolderNode,
					HolderID:   f.nodeID,
				},
				wantErr: "seat_idx",
			},
			{
				name: "node holder with slot rejected",
				spec: SeatLeaseAssignSpec{
					ResourceID: derivedID,
					HolderKind: oplog.HolderNode,
					HolderID:   f.nodeID,
					Slot:       &slot0,
				},
				wantErr: "slot must be omitted",
			},
			{
				name: "device holder without slot rejected",
				spec: SeatLeaseAssignSpec{
					ResourceID: derivedID,
					HolderKind: oplog.HolderDevice,
					HolderID:   f.devA,
				},
				wantErr: "slot is required",
			},
			{
				name: "node holder_id wrong len",
				spec: SeatLeaseAssignSpec{
					ResourceID: derivedID,
					HolderKind: oplog.HolderNode,
					HolderID:   []byte("short"),
				},
				wantErr: "32 bytes",
			},
			{
				name: "profile_sealed without secret_gen",
				spec: SeatLeaseAssignSpec{
					ResourceID:    derivedID,
					HolderKind:    oplog.HolderNode,
					HolderID:      f.nodeID,
					ProfileSealed: fakeProf,
				},
				wantErr: "together",
			},
			{
				name: "loan_of_epoch >= lease_epoch",
				spec: SeatLeaseAssignSpec{
					ResourceID:  derivedID,
					LeaseEpoch:  0,
					HolderKind:  oplog.HolderNode,
					HolderID:    f.nodeID,
					LoanOfEpoch: &loan0,
				},
				wantErr: "loan_of_epoch",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				lid, body, err := BuildSeatLeaseAssignBody(tc.spec)
				if tc.wantErr != "" {
					if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
						t.Fatalf("got err=%v, want substring %q", err, tc.wantErr)
					}
					return
				}
				if err != nil {
					t.Fatalf("unexpected err: %v", err)
				}
				wantID := oplog.SeatLeaseID(tc.spec.ResourceID, tc.spec.SeatIdx, tc.spec.LeaseEpoch)
				if lid != wantID {
					t.Fatalf("lease_id %x != want %x", lid[:], wantID[:])
				}
				ev, stCur := f.eval()
				plan, err := PlanSeatAssign(ev, stCur, f.set, tc.spec.ResourceID, tc.spec.SeatIdx, hlc.New(f.nowMs+1000, 0).Uint64())
				if err != nil {
					t.Fatalf("PlanSeatAssign: %v", err)
				}
				if plan.Epoch != tc.spec.LeaseEpoch || len(plan.Deps) == 0 {
					t.Fatalf("unexpected plan: %+v", plan)
				}
				f.addOp(t, body, plan.Deps)
			})
		}

		// Test release builder validation and planning (cooldown = 30s on derivedID).
		if _, _, err := BuildSeatLeaseReleaseBody(SeatLeaseReleaseSpec{LeaseID: []byte{1}}); err == nil {
			t.Fatal("expected error for short lease_id")
		}
		if _, _, err := BuildSeatLeaseReleaseBody(SeatLeaseReleaseSpec{
			ResourceID: derivedID, SeatIdx: 0, LeaseEpoch: 0, State: oplog.SeatActive,
		}); err == nil {
			t.Fatal("expected error for invalid release state SeatActive")
		}

		ev, stCur := f.eval()
		relPlan, err := PlanSeatRelease(ev, stCur, f.set, derivedID, 0, f.nowMs+1000, 0)
		if err != nil {
			t.Fatalf("PlanSeatRelease: %v", err)
		}
		if relPlan.State != oplog.SeatCooldown || relPlan.CooldownUntil == 0 {
			t.Fatalf("expected cooldown release plan, got %+v", relPlan)
		}
		_, relBody, err := BuildSeatLeaseReleaseBody(SeatLeaseReleaseSpec{
			LeaseID:       relPlan.LeaseID[:],
			State:         relPlan.State,
			CooldownUntil: relPlan.CooldownUntil,
		})
		if err != nil {
			t.Fatalf("BuildSeatLeaseReleaseBody: %v", err)
		}
		f.addOp(t, relBody, relPlan.Deps)

		// Assigning during cooldown must be blocked by PlanSeatAssign.
		ev, stCur = f.eval()
		if _, err := PlanSeatAssign(ev, stCur, f.set, derivedID, 0, hlc.New(f.nowMs+5_000, 0).Uint64()); err == nil {
			t.Fatal("expected PlanSeatAssign to block during cooldown")
		}

		// Advance past 30s cooldown and reassign seat 0 -> epoch 1.
		f.nowMs += 31_000
		ev, stCur = f.eval()
		plan2, err := PlanSeatAssign(ev, stCur, f.set, derivedID, 0, hlc.New(f.nowMs+1000, 0).Uint64())
		if err != nil {
			t.Fatalf("PlanSeatAssign after cooldown: %v", err)
		}
		if plan2.Epoch != 1 || len(plan2.Deps) < 2 {
			t.Fatalf("expected epoch 1 with >=2 anchoring deps (resource + release), got %+v", plan2)
		}
		_, body2, err := BuildSeatLeaseAssignBody(SeatLeaseAssignSpec{
			ResourceID:  derivedID,
			SeatIdx:     0,
			LeaseEpoch:  plan2.Epoch,
			HolderKind:  oplog.HolderNode,
			HolderID:    f.nodeID,
			Beneficiary: f.userB,
		})
		if err != nil {
			t.Fatal(err)
		}
		h2, _ := f.addOp(t, body2, plan2.Deps)
		ev, _ = f.eval()
		proj := ev.Seats()
		v, ok := proj.Seat(derivedID, 0)
		if !ok || v.Epoch != 1 || v.HolderOp != h2 || !v.Compiled || v.Sources != 1 {
			t.Fatalf("unexpected seat 0 view after rebind: %+v alarms=%+v", v, proj.Alarms)
		}
	})
}

func TestResCommandsEndToEnd(t *testing.T) {
	nowMs := int64(1_700_000_000_000)
	dir := t.TempDir()

	// Initialize network.
	initOut, errOut, err := runCLI(t, nowMs, nil, "--state-dir", dir, "--json", "init", "--name", "res-cli-net", "--no-passphrase")
	if err != nil {
		t.Fatalf("init: %v\n%s", err, errOut)
	}
	var initInfo struct {
		NetworkID string `json:"network_id"`
	}
	if err := json.Unmarshal([]byte(initOut), &initInfo); err != nil {
		t.Fatal(err)
	}
	netIDBytes, _ := hex.DecodeString(initInfo.NetworkID)
	netID := chain.Hash(netIDBytes)

	// Start in-memory stub authority and register it so commands sign and push ops online.
	w, err := OpenWorkspace(dir, func() int64 { return nowMs }, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	head, _ := w.Store.ChainHead()
	aums, _, err := w.ChainPath(head)
	if err != nil {
		t.Fatal(err)
	}
	auth := newStubAuthority(t, netID, 0x77, nowMs, aums)
	ep := auth.endpoint()
	_, errOut, err = runCLI(t, nowMs, nil, "--state-dir", dir, "authority", "add",
		"--url", ep.URL, "--sign-key", ep.SignKey, "--node-id", ep.NodeID)
	if err != nil {
		t.Fatalf("authority add: %v\n%s", err, errOut)
	}

	// Add a gateway node (using 192.0.2.10 documentation IP).
	nowMs += 1000
	gwPriv, _, err := GenerateEd25519Key(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	gwPub := gwPriv.Public()
	gwNodeID, err := creds.NodeID(gwPub[:])
	if err != nil {
		t.Fatal(err)
	}
	gwBoxHex := hex.EncodeToString(bytes.Repeat([]byte{0x42}, 32))
	_, errOut, err = runCLI(t, nowMs, nil, "--state-dir", dir, "--json",
		"node", "add",
		"--sign-key", hex.EncodeToString(gwPub[:]),
		"--box-key", gwBoxHex,
		"--role", "entry,exit",
		"--overlay", "100.64.0.10",
		"--region", "EU")
	if err != nil {
		t.Fatalf("node add: %v\n%s", err, errOut)
	}

	// Add two active users (alice, bob) and one suspended user (mallory).
	addUser := func(name, status string) string {
		nowMs += 1000
		auth.clock.nowMs.Store(nowMs)
		out, eOut, e := runCLI(t, nowMs, nil, "--state-dir", dir, "--json",
			"user", "add", "--name", name, "--status", status)
		if e != nil {
			t.Fatalf("user add %s: %v\n%s", name, e, eOut)
		}
		var u struct {
			UserID string `json:"user_id"`
		}
		if e := json.Unmarshal([]byte(out), &u); e != nil {
			t.Fatal(e)
		}
		return u.UserID
	}
	aliceID := addUser("alice", "active")
	bobID := addUser("bob", "active")
	malloryID := addUser("mallory", "suspended")

	// Add a device for alice (for direct delivery test).
	nowMs += 1000
	auth.clock.nowMs.Store(nowMs)
	devOut, errOut, err := runCLI(t, nowMs, nil, "--state-dir", dir, "--json",
		"device", "add", "--user", aliceID, "--box-key", hex.EncodeToString(bytes.Repeat([]byte{0x51}, 32)),
		"--kind", "linux", "--label", "alice-pc")
	if err != nil {
		t.Fatalf("device add: %v\n%s", err, errOut)
	}
	var devInfo struct {
		DeviceID string `json:"device_id"`
	}
	if err := json.Unmarshal([]byte(devOut), &devInfo); err != nil {
		t.Fatal(err)
	}

	// Table test: res import (valid gateway, valid direct, invalid empty file, missing flags).
	subFile := writeTempSubFile(t, sampleFakeSubContent())
	badSubFile := writeTempSubFile(t, "not a valid subscription\n")

	var gwResID, directResID string
	importCases := []struct {
		name    string
		args    []string
		wantErr string
		check   func(t *testing.T, out string)
	}{
		{
			name: "import gateway inline resource (json)",
			args: []string{"--json", "res", "import", "--label", "partner-eu", "--file", subFile,
				"--provider", "example-prov", "--capacity", "2", "--cooldown-sec", "60", "--tag", "region:eu"},
			check: func(t *testing.T, out string) {
				var r struct {
					ResourceID string `json:"resource_id"`
					Label      string `json:"label"`
					Delivery   string `json:"delivery"`
					Format     string `json:"format"`
					Endpoints  int    `json:"endpoints"`
					Status     string `json:"status"`
				}
				if err := json.Unmarshal([]byte(out), &r); err != nil {
					t.Fatalf("decode import json: %v\n%s", err, out)
				}
				if len(r.ResourceID) != 32 || r.Label != "partner-eu" || r.Delivery != "gateway" || r.Endpoints != 2 || r.Status != "accepted" {
					t.Fatalf("unexpected import output: %+v", r)
				}
				gwResID = r.ResourceID
			},
		},
		{
			name: "import direct inline resource (text)",
			args: []string{"res", "import", "--label", "direct-eu", "--file", subFile,
				"--delivery", "direct", "--min-dwell-sec", "0", "--capacity", "1"},
			check: func(t *testing.T, out string) {
				if !strings.Contains(out, "endpoints=2") || !strings.Contains(out, "delivery=direct") {
					t.Fatalf("unexpected text import output:\n%s", out)
				}
			},
		},
		{
			name:    "import invalid subscription rejected",
			args:    []string{"res", "import", "--label", "bad", "--file", badSubFile},
			wantErr: "parse subscription file",
		},
		{
			name:    "import missing label rejected",
			args:    []string{"res", "import", "--file", subFile},
			wantErr: "--label is required",
		},
	}
	for _, tc := range importCases {
		t.Run(tc.name, func(t *testing.T) {
			nowMs += 1000
			auth.clock.nowMs.Store(nowMs)
			fullArgs := append([]string{"--state-dir", dir}, tc.args...)
			out, eOut, err := runCLI(t, nowMs, nil, fullArgs...)
			// Security invariant: credentials must NEVER appear in stdout or stderr.
			for _, secret := range []string{testFakeUUID, testFakePass} {
				if strings.Contains(out, secret) || strings.Contains(eOut, secret) {
					t.Fatalf("credential %q leaked in output!\nstdout:\n%s\nstderr:\n%s", secret, out, eOut)
				}
			}
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("got err=%v, want substring %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected err: %v\n%s", err, eOut)
			}
			if tc.check != nil {
				tc.check(t, out)
			}
		})
	}

	// res list (JSON and text)
	t.Run("res list", func(t *testing.T) {
		out, eOut, err := runCLI(t, nowMs, nil, "--state-dir", dir, "--json", "res", "list")
		if err != nil {
			t.Fatalf("res list --json: %v\n%s", err, eOut)
		}
		var list []struct {
			ResourceID string `json:"resource_id"`
			Label      string `json:"label"`
			Delivery   string `json:"delivery"`
		}
		if err := json.Unmarshal([]byte(out), &list); err != nil {
			t.Fatalf("decode list json: %v", err)
		}
		if len(list) != 2 {
			t.Fatalf("expected 2 resources, got %d: %+v", len(list), list)
		}
		for _, item := range list {
			if item.Label == "direct-eu" {
				directResID = item.ResourceID
			}
		}
		if directResID == "" {
			t.Fatal("direct-eu resource not found in list")
		}
		textOut, eOut, err := runCLI(t, nowMs, nil, "--state-dir", dir, "res", "list")
		if err != nil {
			t.Fatalf("res list text: %v\n%s", err, eOut)
		}
		if !strings.Contains(textOut, "partner-eu") || !strings.Contains(textOut, "direct-eu") {
			t.Fatalf("res list text missing labels:\n%s", textOut)
		}
		if strings.Contains(textOut, testFakeUUID) || strings.Contains(textOut, testFakePass) {
			t.Fatalf("credentials leaked in res list:\n%s", textOut)
		}
	})

	// res assign: validation and assignment for gateway and direct delivery.
	assignCases := []struct {
		name    string
		args    []string
		wantErr string
		check   func(t *testing.T, out string)
	}{
		{
			name:    "assign missing --user rejected (owner separation requirement)",
			args:    []string{"res", "assign", "--res", gwResID, "--seat", "0"},
			wantErr: "--user is required",
		},
		{
			name:    "assign missing --seat rejected",
			args:    []string{"res", "assign", "--res", gwResID, "--user", aliceID},
			wantErr: "--seat is required",
		},
		{
			name:    "assign suspended user rejected",
			args:    []string{"res", "assign", "--res", gwResID, "--seat", "0", "--user", malloryID},
			wantErr: "suspended",
		},
		{
			name:    "assign beyond fixed capacity rejected",
			args:    []string{"res", "assign", "--res", gwResID, "--seat", "2", "--user", aliceID},
			wantErr: "resource capacity",
		},
		{
			name: "assign gateway seat 0 to alice (pushed to authority)",
			args: []string{"--json", "res", "assign", "--res", gwResID, "--seat", "0", "--user", aliceID},
			check: func(t *testing.T, out string) {
				var r struct {
					SeatIdx     uint64 `json:"seat_idx"`
					LeaseEpoch  uint64 `json:"lease_epoch"`
					Delivery    string `json:"delivery"`
					HolderKind  string `json:"holder_kind"`
					HolderID    string `json:"holder_id"`
					Beneficiary string `json:"beneficiary"`
					Status      string `json:"status"`
				}
				if err := json.Unmarshal([]byte(out), &r); err != nil {
					t.Fatalf("decode assign json: %v\n%s", err, out)
				}
				if r.SeatIdx != 0 || r.LeaseEpoch != 0 || r.Delivery != "gateway" || r.HolderKind != "node" ||
					r.HolderID != hex.EncodeToString(gwNodeID) || r.Beneficiary != aliceID || r.Status != "accepted" {
					t.Fatalf("unexpected gateway assign output: %+v", r)
				}
			},
		},
		{
			name:    "reassign already active seat 0 to bob rejected",
			args:    []string{"res", "assign", "--res", gwResID, "--seat", "0", "--user", bobID},
			wantErr: "already active",
		},
		{
			name: "assign direct seat 0 to alice (auto-select device)",
			args: []string{"--json", "res", "assign", "--res", directResID, "--seat", "0", "--user", "alice"},
			check: func(t *testing.T, out string) {
				var r struct {
					Delivery    string `json:"delivery"`
					HolderKind  string `json:"holder_kind"`
					HolderID    string `json:"holder_id"`
					Beneficiary string `json:"beneficiary"`
				}
				if err := json.Unmarshal([]byte(out), &r); err != nil {
					t.Fatalf("decode direct assign json: %v", err)
				}
				if r.Delivery != "direct" || r.HolderKind != "device" || r.HolderID != devInfo.DeviceID || r.Beneficiary != aliceID {
					t.Fatalf("unexpected direct assign: %+v", r)
				}
			},
		},
	}
	for _, tc := range assignCases {
		t.Run(tc.name, func(t *testing.T) {
			nowMs += 1000
			auth.clock.nowMs.Store(nowMs)
			fullArgs := append([]string{"--state-dir", dir}, tc.args...)
			out, eOut, err := runCLI(t, nowMs, nil, fullArgs...)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("got err=%v, want substring %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected err: %v\n%s", err, eOut)
			}
			if tc.check != nil {
				tc.check(t, out)
			}
		})
	}

	// Verify res status shows seat 0 assigned to alice, epoch 0, sources=0/2.
	t.Run("res status before release", func(t *testing.T) {
		out, eOut, err := runCLI(t, nowMs, nil, "--state-dir", dir, "--json", "res", "status", "--res", gwResID)
		if err != nil {
			t.Fatalf("res status: %v\n%s", err, eOut)
		}
		var stOut struct {
			Resources []struct {
				ResourceID string `json:"resource_id"`
				Seats      []struct {
					SeatIdx         uint64 `json:"seat_idx"`
					Epoch           uint64 `json:"epoch"`
					State           string `json:"state"`
					Compiled        bool   `json:"compiled"`
					Beneficiary     string `json:"beneficiary"`
					BeneficiaryName string `json:"beneficiary_name"`
					SourcesUsed     uint64 `json:"sources_used"`
					MaxSources      uint64 `json:"max_sources_per_period"`
				} `json:"seats"`
			} `json:"resources"`
		}
		if err := json.Unmarshal([]byte(out), &stOut); err != nil {
			t.Fatalf("decode status json: %v", err)
		}
		if len(stOut.Resources) != 1 || len(stOut.Resources[0].Seats) != 1 {
			t.Fatalf("unexpected status structure: %+v", stOut)
		}
		s := stOut.Resources[0].Seats[0]
		if s.SeatIdx != 0 || s.Epoch != 0 || s.State != "active" || !s.Compiled ||
			s.Beneficiary != aliceID || s.BeneficiaryName != "alice" || s.SourcesUsed != 0 || s.MaxSources != 2 {
			t.Fatalf("unexpected seat status: %+v", s)
		}

		// Also verify text status output.
		textOut, eOut, err := runCLI(t, nowMs, nil, "--state-dir", dir, "res", "status")
		if err != nil {
			t.Fatalf("res status text: %v\n%s", err, eOut)
		}
		if !strings.Contains(textOut, "sources=0/2") || !strings.Contains(textOut, "alice") {
			t.Fatalf("unexpected status text:\n%s", textOut)
		}
	})

	// Release seat 0 -> enters 60s cooldown.
	t.Run("res release and cooldown enforcement", func(t *testing.T) {
		nowMs += 1000
		auth.clock.nowMs.Store(nowMs)
		out, eOut, err := runCLI(t, nowMs, nil, "--state-dir", dir, "--json",
			"res", "release", "--res", gwResID, "--seat", "0")
		if err != nil {
			t.Fatalf("res release: %v\n%s", err, eOut)
		}
		var rel struct {
			State         string `json:"state"`
			CooldownUntil uint64 `json:"cooldown_until"`
			Status        string `json:"status"`
		}
		if err := json.Unmarshal([]byte(out), &rel); err != nil {
			t.Fatalf("decode release json: %v", err)
		}
		if rel.State != "cooldown" || rel.CooldownUntil == 0 || rel.Status != "accepted" {
			t.Fatalf("unexpected release result: %+v", rel)
		}

		// Releasing an already released/cooldown seat must fail.
		nowMs += 1000
		auth.clock.nowMs.Store(nowMs)
		if _, _, err := runCLI(t, nowMs, nil, "--state-dir", dir, "res", "release", "--res", gwResID, "--seat", "0"); err == nil {
			t.Fatal("expected error releasing seat already in cooldown")
		}

		// Status during cooldown must report cooldown remaining and compiled=false.
		stOut, eOut, err := runCLI(t, nowMs, nil, "--state-dir", dir, "--json", "res", "status", "--res", gwResID)
		if err != nil {
			t.Fatalf("res status during cooldown: %v\n%s", err, eOut)
		}
		if !strings.Contains(stOut, `"state": "cooldown"`) || !strings.Contains(stOut, `"compiled": false`) || !strings.Contains(stOut, `"cooldown_remaining_sec"`) {
			t.Fatalf("expected cooldown status, got:\n%s", stOut)
		}

		// Assigning during cooldown (only 10s later, cooldown is 60s) must fail.
		nowMs += 10_000
		auth.clock.nowMs.Store(nowMs)
		_, _, err = runCLI(t, nowMs, nil, "--state-dir", dir, "res", "assign", "--res", gwResID, "--seat", "0", "--user", bobID)
		if err == nil || !strings.Contains(err.Error(), "cooldown") {
			t.Fatalf("expected cooldown error during cooldown window, got: %v", err)
		}

		// Advance past 60s cooldown -> assign to bob succeeds with epoch 1, sources=1/2.
		nowMs += 55_000
		auth.clock.nowMs.Store(nowMs)
		assignOut, eOut, err := runCLI(t, nowMs, nil, "--state-dir", dir, "--json",
			"res", "assign", "--res", gwResID, "--seat", "0", "--user", bobID)
		if err != nil {
			t.Fatalf("res assign after cooldown: %v\n%s", err, eOut)
		}
		var asg struct {
			LeaseEpoch  uint64 `json:"lease_epoch"`
			Beneficiary string `json:"beneficiary"`
			Status      string `json:"status"`
		}
		if err := json.Unmarshal([]byte(assignOut), &asg); err != nil {
			t.Fatal(err)
		}
		if asg.LeaseEpoch != 1 || asg.Beneficiary != bobID || asg.Status != "accepted" {
			t.Fatalf("unexpected re-assign output: %+v", asg)
		}

		// Verify status reports epoch 1, bob, sources=1/2, and authority replica matches.
		textOut, eOut, err := runCLI(t, nowMs, nil, "--state-dir", dir, "res", "status", "--res", gwResID)
		if err != nil {
			t.Fatalf("res status after re-assign: %v\n%s", err, eOut)
		}
		if !strings.Contains(textOut, "epoch=1") || !strings.Contains(textOut, "bob") || !strings.Contains(textOut, "sources=1/2") {
			t.Fatalf("unexpected status text after re-assign:\n%s", textOut)
		}
	})
}

// TestPropertyAssignReleaseAssignCooldownAndSingleActive verifies via rapid
// that across arbitrary sequences of assign -> release -> assign operations,
// clock advances, and adversarial early-rebind injections:
//  1. Evaluator.Seats() NEVER yields two active leases for a seat;
//  2. Cooldown is strictly respected both by PlanSeatAssign and by Evaluator.Seats();
//  3. Successful rebinds monotonically advance lease_epoch and strictly isolate
//     the assigned beneficiary.
func TestPropertyAssignReleaseAssignCooldownAndSingleActive(t *testing.T) {
	rapid.Check(t, func(rt *rapid.T) {
		nowMs := int64(1_700_000_000_000)
		initRes, err := InitNetwork(rand.Reader, hlc.New(nowMs, 0), "prop-net", "100.64.0.0/10", "admin", 0)
		if err != nil {
			rt.Fatal(err)
		}
		ch := chain.New()
		if _, err := ch.Add(initRes.GenesisAUM); err != nil {
			rt.Fatal(err)
		}
		if _, err := ch.Add(initRes.AdminAUM); err != nil {
			rt.Fatal(err)
		}
		head, _ := ch.Head()
		set := oplog.NewSet()
		if _, err := set.Add(initRes.NetworkOpRaw); err != nil {
			rt.Fatal(err)
		}

		inc := initRes.NetworkOp.Author.Incarnation
		seq := initRes.NetworkOp.Seq
		lastHash := bytes.Clone(initRes.NetworkOpID[:])
		addOp := func(body oplog.OpBody, deps [][]byte, ts hlc.Timestamp) (oplog.Hash, []byte) {
			seq++
			_, raw, h, err := SignAndValidateOp(ch, set, initRes.NetworkID, initRes.AdminKey, inc, seq, lastHash, head, ts, body, deps)
			if err != nil {
				rt.Fatalf("SignAndValidateOp: %v", err)
			}
			if _, err := set.Add(raw); err != nil {
				rt.Fatalf("set.Add: %v", err)
			}
			lastHash = bytes.Clone(h[:])
			return h, raw
		}

		// Create gateway node and 3 users.
		nodePriv, _, err := GenerateEd25519Key(rand.Reader)
		if err != nil {
			rt.Fatal(err)
		}
		nodePub := nodePriv.Public()
		nodeID, nodeBody, err := BuildNodePutBody(NodeSpec{
			SignKey: nodePub[:],
			BoxKey:  bytes.Repeat([]byte{0x21}, 32),
			Roles:   []string{"entry", "exit"},
			Overlay: []byte{100, 64, 1, 1},
		})
		if err != nil {
			rt.Fatal(err)
		}
		nowMs += 1000
		addOp(nodeBody, nil, hlc.New(nowMs, 0))

		users := make([][]byte, 3)
		for i := range users {
			users[i] = bytes.Repeat([]byte{byte(0x10 + i)}, 16)
			ub, err := BuildUserPutBody(users[i], fmt.Sprintf("user-%d", i), UserStatusActive, 0, 0)
			if err != nil {
				rt.Fatal(err)
			}
			nowMs += 1000
			addOp(ub, nil, hlc.New(nowMs, 0))
		}

		cooldownSecInt := rapid.Int64Range(1, 300).Draw(rt, "cooldown_sec")
		cooldownSec := uint64(cooldownSecInt) //nolint:gosec // G115: drawn from 1..300
		maxSources := rapid.Uint64Range(1, 5).Draw(rt, "max_sources")
		sourcePeriodSec := uint64(3600)
		resID := oplog.CreatorID(oplog.LabelResourceID, initRes.AdminKeyID[:], bytes.Repeat([]byte{0x7a}, 16))
		resID, resBody, err := BuildResourcePutBody(ResourceSpec{
			ID:                  resID,
			CreatorKey:          initRes.AdminKeyID[:],
			IDNonce:             bytes.Repeat([]byte{0x7a}, 16),
			Label:               "prop-sub",
			Kind:                ResourceKindExtSub,
			SourceKind:          ResourceSourceInline,
			SourceSealed:        bytes.Repeat([]byte{0x99}, 48),
			Delivery:            ResourceDeliveryGateway,
			CapacityMode:        ResourceCapacityFixed,
			Capacity:            2,
			RebindPolicy:        ResourceRebindAfterCooldown,
			CooldownSec:         &cooldownSec,
			Status:              ResourceStatusActive,
			MaxSourcesPerPeriod: &maxSources,
			SourcePeriodSec:     &sourcePeriodSec,
		})
		if err != nil {
			rt.Fatal(err)
		}
		nowMs += 1000
		resCreateHash, _ := addOp(resBody, nil, hlc.New(nowMs, 0))

		// Track expected state for seat 0 across assign -> release -> assign cycles.
		var (
			hasLease       bool
			active         bool
			curEpoch       uint64
			curUser        []byte
			curReleaseHash oplog.Hash
			releaseTimeMs  int64
			cooldownEndMs  int64
			advEpochSeq    uint64
		)

		checkInvariants := func() {
			ev := oplog.NewEvaluator(ch, set, hlc.New(nowMs, 0))
			st := ev.State()
			proj := ev.Seats()

			// Invariant 1: at most one SeatView per (resource, seat_idx), never two active leases.
			seen := map[string]int{}
			for _, sv := range proj.Seats {
				k := fmt.Sprintf("%x:%d", sv.Resource, sv.SeatIdx)
				seen[k]++
				if seen[k] > 1 {
					rt.Fatalf("duplicate SeatView for %s", k)
				}
			}

			v, ok := proj.Seat(resID, 0)
			if !hasLease {
				if ok {
					rt.Fatalf("unexpected seat view before first assign: %+v", v)
				}
				return
			}
			if !ok {
				rt.Fatal("missing seat 0 view after assign")
			}
			if v.Epoch != curEpoch {
				rt.Fatalf("seat 0 epoch=%d, want %d", v.Epoch, curEpoch)
			}
			if active {
				if v.State != oplog.SeatActive || !v.Compiled {
					rt.Fatalf("expected active compiled seat, got state=%d compiled=%v", v.State, v.Compiled)
				}
				lf := st.Entities[oplog.EntityKey{Type: oplog.EntitySeatLease, ID: string(v.LeaseID)}]
				if gotUser := fieldBytesOr(lf, oplog.SeatBeneficiary); !bytes.Equal(gotUser, curUser) {
					rt.Fatalf("seat beneficiary=%x, want %x", gotUser, curUser)
				}
			} else if v.Compiled || v.State == oplog.SeatActive {
				rt.Fatalf("released/cooldown seat must not be active or compiled: %+v", v)
			}
		}

		steps := rapid.IntRange(4, 18).Draw(rt, "steps")
		for range steps {
			action := rapid.SampledFrom([]string{"assign", "release", "advance", "adversarial_early_assign"}).Draw(rt, "action")
			switch action {
			case "advance":
				deltaSec := rapid.Int64Range(1, cooldownSecInt+60).Draw(rt, "delta_sec")
				nowMs += deltaSec * 1000

			case "assign":
				nowMs += 1000
				user := rapid.SampledFrom(users).Draw(rt, "user")
				ev := oplog.NewEvaluator(ch, set, hlc.New(nowMs, 0))
				st := ev.State()
				plan, planErr := PlanSeatAssign(ev, st, set, resID, 0, hlc.New(nowMs, 0).Uint64())
				if hasLease && active {
					if planErr == nil {
						rt.Fatal("PlanSeatAssign must reject assigning an already active seat")
					}
					break
				}
				if hasLease && !active && nowMs < cooldownEndMs {
					if planErr == nil {
						rt.Fatalf("PlanSeatAssign must reject during cooldown (now=%d < end=%d)", nowMs, cooldownEndMs)
					}
					break
				}
				if planErr != nil {
					rt.Fatalf("unexpected PlanSeatAssign error when assignable: %v", planErr)
				}
				_, body, err := BuildSeatLeaseAssignBody(SeatLeaseAssignSpec{
					ResourceID:  resID,
					SeatIdx:     0,
					LeaseEpoch:  plan.Epoch,
					HolderKind:  oplog.HolderNode,
					HolderID:    nodeID,
					Beneficiary: user,
				})
				if err != nil {
					rt.Fatal(err)
				}
				ts := hlc.New(nowMs, 0)
				seq++
				_, raw, h, err := SignAndValidateOp(ch, set, initRes.NetworkID, initRes.AdminKey, inc, seq, lastHash, head, ts, body, plan.Deps)
				if err != nil {
					rt.Fatalf("SignAndValidateOp assign: %v", err)
				}
				if vErr := VerifySeatAssignment(ch, set, raw, h, resID, 0, plan.Epoch, ts); vErr != nil {
					// Only source budget exhaustion may reject a post-cooldown assign.
					if !strings.Contains(vErr.Error(), oplog.AlarmSeatSourceBudget) {
						rt.Fatalf("unexpected projection rejection: %v", vErr)
					}
					// Roll back seq since op was not committed.
					seq--
					break
				}
				if _, err := set.Add(raw); err != nil {
					rt.Fatal(err)
				}
				lastHash = bytes.Clone(h[:])
				hasLease = true
				active = true
				curEpoch = plan.Epoch
				curUser = user

			case "release":
				nowMs += 1000
				ev := oplog.NewEvaluator(ch, set, hlc.New(nowMs, 0))
				st := ev.State()
				plan, planErr := PlanSeatRelease(ev, st, set, resID, 0, nowMs, 0)
				if !hasLease || !active {
					if planErr == nil {
						rt.Fatal("PlanSeatRelease must reject unassigned or already-released seat")
					}
					break
				}
				if planErr != nil {
					rt.Fatalf("unexpected PlanSeatRelease error: %v", planErr)
				}
				_, body, err := BuildSeatLeaseReleaseBody(SeatLeaseReleaseSpec{
					LeaseID:       plan.LeaseID[:],
					State:         plan.State,
					CooldownUntil: plan.CooldownUntil,
				})
				if err != nil {
					rt.Fatal(err)
				}
				relHash, _ := addOp(body, plan.Deps, hlc.New(nowMs, 0))
				active = false
				curReleaseHash = relHash
				releaseTimeMs = nowMs
				cooldownEndMs = releaseTimeMs + cooldownSecInt*1000

			case "adversarial_early_assign":
				// Even if an op bypasses PlanSeatAssign during cooldown,
				// Evaluator.Seats() must block it with seat_rebind_blocked
				// and never yield an active lease during cooldown.
				if !hasLease || active || nowMs+1000 >= cooldownEndMs {
					break
				}
				nowMs += 1000
				advEpochSeq++
				tryEpoch := curEpoch + 1000 + advEpochSeq
				user := rapid.SampledFrom(users).Draw(rt, "adv_user")
				_, body, err := BuildSeatLeaseAssignBody(SeatLeaseAssignSpec{
					ResourceID:  resID,
					SeatIdx:     0,
					LeaseEpoch:  tryEpoch,
					HolderKind:  oplog.HolderNode,
					HolderID:    nodeID,
					Beneficiary: user,
				})
				if err != nil {
					rt.Fatal(err)
				}
				deps := sortUniqueDeps([][]byte{bytes.Clone(resCreateHash[:]), bytes.Clone(curReleaseHash[:])})
				advHash, _ := addOp(body, deps, hlc.New(nowMs, 0))
				ev := oplog.NewEvaluator(ch, set, hlc.New(nowMs, 0))
				proj := ev.Seats()
				foundAlarm := false
				for _, al := range proj.Alarms {
					if al.Op == advHash && al.Code == oplog.AlarmSeatRebindBlocked {
						foundAlarm = true
					}
				}
				if !foundAlarm {
					rt.Fatalf("expected seat_rebind_blocked alarm for early assign during cooldown; alarms=%+v", proj.Alarms)
				}
			}

			checkInvariants()
		}
	})
}
