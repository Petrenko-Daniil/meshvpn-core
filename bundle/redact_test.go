package bundle

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"meshvpn.local/core/chain"
)

func TestRedaction(t *testing.T) {
	t.Parallel()

	credSecret := bytes.Repeat([]byte{0xaa}, 16)
	bundleToken := bytes.Repeat([]byte{0xbb}, BundleTokenSize)
	boxKey := bytes.Repeat([]byte{0xcc}, 32)
	var nodeKeyBytes [NodeKeySize]byte
	copy(nodeKeyBytes[:], bytes.Repeat([]byte{0xdd}, NodeKeySize))
	credsRaw := []byte("raw-plaintext-creds-secret-payload")

	secrets := []string{
		hex.EncodeToString(credSecret),
		string(credSecret),
		hex.EncodeToString(bundleToken),
		hex.EncodeToString(boxKey),
		hex.EncodeToString(nodeKeyBytes[:]),
		hex.EncodeToString(credsRaw),
		string(credsRaw),
	}

	nc := NodeCred{
		Target: []byte("t1"),
		Secret: credSecret,
		User:   "00112233445566778899aabbccddeeff:0",
		Addr4:  []byte{10, 77, 0, 2},
	}
	dc := DeviceCreds{
		Version:     1,
		DeviceID:    []byte("dev-1"),
		Creds:       []NodeCred{nc},
		BundleToken: bundleToken,
	}
	nk := NodeKey{Generation: 3, Key: nodeKeyBytes}
	rec := Recipient{
		NetworkID: bytes.Repeat([]byte{0x11}, 32),
		Kind:      AudienceDevice,
		ID:        []byte("dev-1"),
		BoxKey:    boxKey,
	}
	ns := &NodeSlots{
		SecretGen:  3,
		GRotatedAt: 1765411200,
		GGrace:     3600,
		Slots: []NodeSlot{{
			UID:     bytes.Repeat([]byte{0x22}, 16),
			Slot:    0,
			CredGen: 1,
			SlotGen: 2,
		}},
	}
	ver := &Verified{
		Result:     ResultOK,
		Bundle:     &NetworkBundle{NodeSlots: ns},
		BundleHash: Hash(bytes.Repeat([]byte{0x33}, 32)),
		ChainHead:  Hash(bytes.Repeat([]byte{0x44}, 32)),
		Issuer:     chain.KeyID(bytes.Repeat([]byte{0x55}, 32)),
		Creds:      &dc,
		CredsRaw:   credsRaw,
		NodeKeys:   []NodeKey{nk},
	}
	vf := ViewFixture{
		Version: 1,
		View:    ClientView{Version: 1, DeviceID: []byte("dev-1"), Bucket: []byte("default")},
		Creds:   dc,
	}

	var logs bytes.Buffer
	for _, h := range []slog.Handler{slog.NewTextHandler(&logs, nil), slog.NewJSONHandler(&logs, nil)} {
		l := slog.New(h)
		l.Info("redact",
			"node_cred", nc,
			"device_creds", dc,
			"node_key", nk,
			"recipient", rec,
			"verified", ver,
			"fixture", vf,
			"node_slots", ns,
		)
	}

	outputs := map[string]string{
		"slog":  logs.String(),
		"nc%v":  fmt.Sprintf("%v %#v", nc, nc),
		"dc%v":  fmt.Sprintf("%v %#v", dc, dc),
		"nk%v":  fmt.Sprintf("%v %#v", nk, nk),
		"rec%v": fmt.Sprintf("%v %#v", rec, rec),
		"ver%v": fmt.Sprintf("%v %#v", ver, ver),
		"vf%v":  fmt.Sprintf("%v %#v", vf, vf),
		"ns%v":  fmt.Sprintf("%v %#v", ns, ns),
	}
	for name, out := range outputs {
		for _, s := range secrets {
			if strings.Contains(out, s) {
				t.Errorf("%s leaked secret %q: %s", name, s, out)
			}
		}
	}
	for _, name := range []string{"nc%v", "dc%v", "nk%v", "rec%v", "vf%v"} {
		if !strings.Contains(outputs[name], redacted) {
			t.Errorf("%s missing %q marker: %s", name, redacted, outputs[name])
		}
	}
	if !strings.Contains(outputs["ns%v"], "secret_gen=3") || !strings.Contains(outputs["ns%v"], "slots=1") {
		t.Errorf("NodeSlots summary missing expected fields: %s", outputs["ns%v"])
	}
}
