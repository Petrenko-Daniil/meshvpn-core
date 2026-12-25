package meshctl

import (
	"bytes"
	"crypto/ecdh"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"meshvpn.local/core/bundle"
	"meshvpn.local/core/compile"
	"meshvpn.local/core/creds"
	"meshvpn.local/core/extsub"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/node"
	"meshvpn.local/core/oplog"
	"meshvpn.local/core/sync"
)

func TestSecretRotationDrill(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	now := int64(1_700_000_000_000)
	nodeHex, nodeBox, userHex, deviceHex, deviceBox := setupExportTestNetwork(t, state, now)
	now += 10_000
	nodeID, _ := hex.DecodeString(nodeHex)
	deviceID, _ := hex.DecodeString(deviceHex)
	userID, _ := hex.DecodeString(userHex)
	w, err := OpenWorkspace(state, func() int64 { return now }, nil)
	if err != nil {
		t.Fatal(err)
	}
	netID, err := w.NetworkID()
	if err != nil {
		t.Fatal(err)
	}
	_, _, st, err := w.EvalState()
	if err != nil {
		t.Fatal(err)
	}
	model, err := compile.FromOplog(st, compile.MetaFromOplog(st))
	if err != nil {
		t.Fatal(err)
	}

	// Each command opens the workspace afresh, including after restore.
	run := func(args ...string) string {
		t.Helper()
		out, _, err := runCLI(t, now, nil, append([]string{"--state-dir", state, "--offline"}, args...)...)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	export := func(name string, flags ...string) exportedAuthoritySecrets {
		t.Helper()
		path := filepath.Join(dir, name)
		args := []string{"--state-dir", state, "--json", "authority", "secrets", "export", "--out", path}
		out, stderr, err := runCLI(t, now, nil, append(args, flags...)...)
		if err != nil {
			t.Fatal(err)
		}
		if slices.Contains(flags, "--drop-prev-extsub") && !strings.Contains(stderr, "WARNING: --drop-prev-extsub") {
			t.Fatal("missing external key removal warning")
		}
		assertMode0600(t, path)
		raw, err := os.ReadFile(path) //nolint:gosec // test-owned path
		if err != nil {
			t.Fatal(err)
		}
		var doc exportedAuthoritySecrets
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		for _, secret := range []string{doc.CredSecretHex, doc.SubSecretHex, doc.PseudoSecretHex, doc.ExtsubSecretHex, doc.PrevCredSecretHex, doc.PrevSubSecretHex, doc.PrevExtsubSecretHex} {
			if secret != "" && strings.Contains(out+stderr, secret) {
				t.Fatal("authority export leaked a secret")
			}
		}
		return doc
	}
	verify := func(audience, id string, recipient bundle.Recipient) *bundle.Verified {
		t.Helper()
		raw := run("bundle", "export", "--audience", audience, "--id", id)
		v, err := bundle.Verify([]byte(raw), recipient, nil, hlc.New(now, 0).Uint64())
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	device := func() *bundle.Verified {
		return verify("device", deviceHex, bundle.Recipient{NetworkID: netID[:], Kind: bundle.AudienceDevice, ID: deviceID, BoxKey: deviceBox[:]})
	}
	server := func() *bundle.Verified {
		return verify("node", nodeHex, bundle.Recipient{NetworkID: netID[:], Kind: bundle.AudienceNode, ID: nodeID, BoxKey: nodeBox[:]})
	}

	old := export("initial.json")
	before := device()
	rotated := uint64(now / 1000) //nolint:gosec // current time is positive
	out := run("--json", "authority", "secrets", "rotate", "--grace-sec", "60")
	var r SecretRotation
	if json.Unmarshal([]byte(out), &r) != nil || r != (SecretRotation{SecretGen: 1, GRotatedAt: rotated, GGrace: 60}) {
		t.Fatal("incorrect rotation metadata")
	}
	assertMode0600(t, filepath.Join(state, "config.json"))
	current := export("transition.json")
	if current.SecretGen != 1 || current.GRotatedAt != rotated || current.GGrace != 60 ||
		current.PrevCredSecretHex != old.CredSecretHex || current.PrevSubSecretHex != old.SubSecretHex ||
		current.CredSecretHex == old.CredSecretHex || current.SubSecretHex == old.SubSecretHex ||
		current.ExtsubSecretHex == old.ExtsubSecretHex || current.PseudoSecretHex != old.PseudoSecretHex {
		t.Fatal("incorrect authority transition")
	}
	// The local journal has no external sources. Another admin's source
	// at the authority still needs generation zero, even after grace.
	if old.PrevExtsubSecretHex != "" || current.PrevExtsubSecretHex != old.ExtsubSecretHex {
		t.Fatal("incorrect previous external key with no local sources")
	}
	wantDropped := current
	wantDropped.PrevExtsubSecretHex = ""
	if export("dropped.json", "--drop-prev-extsub") != wantDropped {
		t.Fatal("opt-out must remove only the previous external key")
	}
	override := export("future.json", "--secret-gen", "2")
	if override.PrevExtsubSecretHex != current.ExtsubSecretHex || override.PrevCredSecretHex != "" || override.PrevSubSecretHex != "" {
		t.Fatal("override must include only the preceding external key")
	}
	if export("override.json", "--secret-gen", "0") != old {
		t.Fatal("explicit export override inherited the current window")
	}
	after := device()
	if after.Bundle.Seq != before.Bundle.Seq+1 || bytes.Equal(before.Creds.BundleToken, after.Creds.BundleToken) {
		t.Fatal("device sequence or capability did not advance")
	}
	sub, _ := hex.DecodeString(current.SubSecretHex)
	rawToken, encoded, err := sync.BundleToken(sub, userID, deviceID)
	if err != nil || !bytes.Equal(rawToken, after.Creds.BundleToken) {
		t.Fatal("device capability does not match authority generation")
	}
	invitePath := filepath.Join(dir, "invite.json")
	run("--authority", "https://auth.example.net", "device", "invite", "--device", deviceHex, "--webpki", "--out", invitePath)
	inviteRaw, err := os.ReadFile(invitePath) //nolint:gosec // test-owned path
	var inv Invite
	if err != nil || json.Unmarshal(inviteRaw, &inv) != nil || inv.BundleToken != encoded {
		t.Fatal("invite does not match the current device capability")
	}
	wantSub, err := compile.RenderSubscription(after.View, after.Creds, "links")
	if err != nil || run("sub", "export", "--user", userHex, "--device", deviceHex) != string(wantSub) {
		t.Fatal("offline subscription does not match rotated device")
	}

	pass := filepath.Join(dir, "pass")
	if err := os.WriteFile(pass, []byte("drill passphrase"), 0600); err != nil {
		t.Fatal(err)
	}
	backup := filepath.Join(dir, "backup")
	run("--passphrase-file", pass, "backup", "--out", backup)
	state = filepath.Join(dir, "restored")
	run("--passphrase-file", pass, "restore", "--in", backup)
	now += 59_000
	if export("restored.json") != current || !bytes.Equal(device().CredsRaw, after.CredsRaw) {
		t.Fatal("restore changed rotation state")
	}
	transition := server()
	ns := transition.Bundle.NodeSlots
	if ns == nil || ns.SecretGen != 1 || ns.GRotatedAt != rotated || ns.GGrace != 60 || len(transition.NodeKeys) != 2 {
		t.Fatal("missing node transition")
	}
	keys := make(map[uint64][]byte)
	for i, k := range transition.NodeKeys {
		sec, _ := hex.DecodeString([]string{old.CredSecretHex, current.CredSecretHex}[i])
		kn, err := creds.NodeKey(sec, nodeID)
		if err != nil || k.Generation != uint64(i) || !bytes.Equal(kn, k.Key[:]) {
			t.Fatal("node key does not match authority generation")
		}
		keys[k.Generation] = k.Key[:]
	}
	// Recompile the same bundle offline at the deadline, without a refresh.
	check := func(grace bool) {
		t.Helper()
		d, err := compile.DesiredNode(compile.NodeInput{
			State: model, NodeID: nodeID, Generation: transition.Bundle.Seq,
			Slots: ns, NodeKeys: keys, Now: now / 1000,
		})
		if err != nil {
			t.Fatal(err)
		}
		checkDeviceCredentials(t, d, before.Creds, grace, false)
		checkDeviceCredentials(t, d, after.Creds, true, true)
	}
	check(true)
	now += 1000
	check(false)
	expired := export("expired.json")
	if expired.PrevExtsubSecretHex != old.ExtsubSecretHex {
		t.Fatal("credential grace expiry dropped the previous external key")
	}
	if expired.PrevCredSecretHex != "" || expired.PrevSubSecretHex != "" || expired.SubSecretHex != current.SubSecretHex {
		t.Fatal("authority grace did not end at the deadline")
	}
	fresh := server()
	if len(fresh.NodeKeys) != 1 || fresh.NodeKeys[0] != transition.NodeKeys[1] {
		t.Fatal("expired generation still delivered")
	}
	run("authority", "secrets", "rotate")
	immediate := export("immediate.json")
	if immediate.PrevExtsubSecretHex != current.ExtsubSecretHex {
		t.Fatal("immediate cutover must keep exactly the preceding external key")
	}
	if immediate.SecretGen != 2 || immediate.PrevCredSecretHex != "" || immediate.PrevSubSecretHex != "" || len(server().NodeKeys) != 1 {
		t.Fatal("zero grace should cut over immediately")
	}
}

func checkDeviceCredentials(t *testing.T, d node.DesiredNode, dc *bundle.DeviceCreds, vless, awg bool) {
	t.Helper()
	if len(dc.Creds) != 2 || len(d.Inbounds) != 2 {
		t.Fatal("expected VLESS and AWG")
	}
	for _, c := range dc.Creds {
		i := slices.IndexFunc(d.Inbounds, func(in node.Inbound) bool { return in.Tag == compile.InboundTag(c.Target) })
		if i < 0 || len(d.Inbounds[i].Users) != 1 || d.Inbounds[i].Users[0].Key != c.User {
			t.Fatal("missing or changed user slot")
		}
		installed := d.Inbounds[i].Users[0].Creds
		switch d.Inbounds[i].Transport {
		case node.RealityVision:
			ok := slices.ContainsFunc(installed, func(k node.Credential) bool {
				return strings.ReplaceAll(k.UUID, "-", "") == hex.EncodeToString(c.Secret)
			})
			if ok != vless {
				t.Fatal("unexpected VLESS acceptance")
			}
		case node.AmneziaWG:
			priv, err := ecdh.X25519().NewPrivateKey(c.Secret)
			if err != nil {
				t.Fatal(err)
			}
			pub := base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes())
			if len(installed) != 1 || (installed[0].AWGPublicKey == pub) != awg {
				t.Fatal("unexpected AWG acceptance")
			}
		default:
			t.Fatal("unexpected protocol")
		}
	}
}

func TestSecretRotationRejectsInvalidRequests(t *testing.T) {
	dir, admin := initKeysTestState(t)
	const now = 1_700_000_010_000
	if _, _, err := runCLI(t, now, nil, "--state-dir", dir, "key", "add", "--set-active", "--scopes", "users:write"); err != nil {
		t.Fatal(err)
	}
	reject := func(id string, args ...string) {
		t.Helper()
		path := filepath.Join(dir, "config.json")
		before, err := os.ReadFile(path) //nolint:gosec // test-owned path
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := runCLI(t, now, nil, append([]string{"--state-dir", dir, "--admin-key", id, "authority", "secrets", "rotate"}, args...)...); err == nil {
			t.Fatal("unexpected rotation success")
		}
		after, err := os.ReadFile(path) //nolint:gosec // test-owned path
		if err != nil || !bytes.Equal(before, after) {
			t.Fatal("failed rotation changed config")
		}
	}
	reject("")
	reject(admin, "extra")
	reject(admin, "--grace-sec", "-1")
	reject(admin, "--grace-sec", "9223372036854775808")
	w, err := OpenWorkspace(dir, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	w.Config.Rotation = SecretRotation{SecretGen: 1, GRotatedAt: now/1000 + 1}
	if err := w.SaveConfig(); err != nil {
		t.Fatal(err)
	}
	reject(admin)
	w.Config.Rotation = SecretRotation{SecretGen: math.MaxInt64}
	if err := w.SaveConfig(); err != nil {
		t.Fatal(err)
	}
	reject(admin)

	w.Config.Rotation = SecretRotation{}
	if err := w.SaveConfig(); err != nil {
		t.Fatal(err)
	}
	other, _ := initKeysTestState(t)
	wrongOwner, err := os.ReadFile(filepath.Join(other, "owner.key")) //nolint:gosec // test-owned path
	if err != nil {
		t.Fatal(err)
	}
	if err := writeFile0600(filepath.Join(dir, "owner.key"), wrongOwner); err != nil {
		t.Fatal(err)
	}
	reject(admin)
}

func TestSecretRotationExternalSources(t *testing.T) {
	dir, _ := initKeysTestState(t)
	now := int64(1_700_000_010_000)
	run := func(args ...string) string {
		t.Helper()
		now += 1000
		_, stderr, err := runCLI(t, now, nil, append([]string{"--state-dir", dir, "--offline"}, args...)...)
		if err != nil {
			t.Fatal(err)
		}
		return stderr
	}
	export := func() exportedAuthoritySecrets {
		t.Helper()
		path := filepath.Join(t.TempDir(), "authority.json")
		run("authority", "secrets", "export", "--out", path)
		data, err := os.ReadFile(path) //nolint:gosec // test-owned path
		var d exportedAuthoritySecrets
		if err != nil || json.Unmarshal(data, &d) != nil {
			t.Fatal("failed to read authority secrets")
		}
		return d
	}
	file := writeTempSubFile(t, sampleFakeSubContent())
	run("res", "import", "--label", "original", "--file", file)
	first := export()
	run("authority", "secrets", "rotate")
	second := export()
	if second.PrevExtsubSecretHex != first.ExtsubSecretHex || second.PrevCredSecretHex != "" || second.PrevSubSecretHex != "" {
		t.Fatal("source key retention must be independent of credential grace")
	}
	run("res", "import", "--label", "new", "--file", file)
	if !strings.Contains(run("authority", "secrets", "rotate"), "external subscription data") {
		t.Fatal("missing warning for sources outside the two supported generations")
	}
	if export().PrevExtsubSecretHex != second.ExtsubSecretHex {
		t.Fatal("new source did not use the rotated generation")
	}
}

func TestResAssignSealsProfileWithCurrentSecretGen(t *testing.T) {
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

	subFile := writeTempSubFile(t, sampleFakeSubContent())
	impOut := run("--json", "res", "import", "--label", "old-res", "--file", subFile, "--capacity", "2")
	var imp struct {
		ResourceID string `json:"resource_id"`
	}
	if err := json.Unmarshal([]byte(impOut), &imp); err != nil {
		t.Fatal(err)
	}
	resID, err := hex.DecodeString(imp.ResourceID)
	if err != nil {
		t.Fatal(err)
	}

	// Rotate twice so generation 0 is compromised/obsolete while the Resource remains at secret_gen=0.
	run("authority", "secrets", "rotate")
	run("authority", "secrets", "rotate")

	assignOut := run("--json", "res", "assign", "--res", imp.ResourceID, "--seat", "0", "--user", userHex)
	var asg struct {
		LeaseID    string `json:"lease_id"`
		LeaseEpoch uint64 `json:"lease_epoch"`
	}
	if err := json.Unmarshal([]byte(assignOut), &asg); err != nil {
		t.Fatal(err)
	}
	leaseID, err := hex.DecodeString(asg.LeaseID)
	if err != nil {
		t.Fatal(err)
	}

	w, err := OpenWorkspace(state, func() int64 { return now }, nil)
	if err != nil {
		t.Fatal(err)
	}
	if w.Config.Rotation.SecretGen != 2 {
		t.Fatalf("workspace secret_gen = %d, want 2", w.Config.Rotation.SecretGen)
	}
	_, _, _, st, err := w.EvalAtNow()
	if err != nil {
		t.Fatal(err)
	}
	lf := st.Entities[oplog.EntityKey{Type: oplog.EntitySeatLease, ID: string(leaseID)}]
	if gotGen := fieldUintOr(lf, oplog.SeatSecretGen, 0); gotGen != 2 {
		t.Fatalf("SeatLease.secret_gen = %d, want 2 (current rotation gen)", gotGen)
	}
	sealedProf := fieldBytesOr(lf, oplog.SeatProfileSealed)
	if len(sealedProf) < extsub.MinWireSize {
		t.Fatalf("missing or short SeatLease.profile_sealed (%d bytes)", len(sealedProf))
	}

	netID, err := w.NetworkID()
	if err != nil {
		t.Fatal(err)
	}
	owner, err := LoadOwnerSecrets(state, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer zeroOwnerSecrets(owner)

	oldSec, err := extsub.Secret(owner.MasterSecret, netID[:], 0)
	if err != nil {
		t.Fatal(err)
	}
	defer zeroBytes(oldSec)
	curSec, err := extsub.Secret(owner.MasterSecret, netID[:], 2)
	if err != nil {
		t.Fatal(err)
	}
	defer zeroBytes(curSec)

	var prof extsub.DeviceProfile
	if err := extsub.OpenItem(extsub.ItemContext{
		Secret:     oldSec,
		NetworkID:  netID[:],
		ResourceID: resID,
		Gen:        0,
		Kind:       extsub.KindProfile,
	}, sealedProf, &prof); !errors.Is(err, extsub.ErrAuthFailed) {
		t.Fatalf("OpenItem with compromised gen 0 succeeded or gave unexpected err: %v", err)
	}
	if err := extsub.OpenItem(extsub.ItemContext{
		Secret:     curSec,
		NetworkID:  netID[:],
		ResourceID: resID,
		Gen:        2,
		Kind:       extsub.KindProfile,
	}, sealedProf, &prof); err != nil {
		t.Fatalf("OpenItem with current gen 2: %v", err)
	}
	wantHWID, err := extsub.DefaultHWID(curSec, resID, 0, 0, asg.LeaseEpoch)
	if err != nil {
		t.Fatal(err)
	}
	if prof.HWID != wantHWID || prof.DeviceOS != "Linux" || prof.DeviceModel != "server-gw" {
		t.Fatalf("unexpected decrypted profile: %+v (want HWID %s)", prof, wantHWID)
	}
}
