package bundle

import (
	"bytes"
	"encoding/json"
	"testing"

	"meshvpn.local/core/crypto"
	"meshvpn.local/spec/vectors"
)

func seedBundleRecords(f *testing.F) {
	f.Helper()
	for _, c := range vectors.MustLoad(f, "bundle/encoding").Cases {
		var record string
		c.MustInput(f, "record", &record)
		var kind uint8
		switch record {
		case "NetworkBundle":
			kind = 0
		case "ClientView":
			kind = 1
		case "DeviceCreds":
			kind = 2
		case "ViewFixture":
			kind = 3
		case "EdgeSnapshot":
			kind = 4
		default:
			continue
		}
		var raw vectors.Hex
		c.MustInput(f, "cbor", &raw)
		f.Add(kind, []byte(raw))
	}
	for _, c := range vectors.MustLoad(f, "bundle/clientview").Cases {
		var record string
		var raw vectors.Hex
		c.MustInput(f, "record", &record)
		c.MustInput(f, "cbor", &raw)
		switch record {
		case "ClientView":
			f.Add(uint8(1), []byte(raw))
		case "ViewFixture":
			f.Add(uint8(3), []byte(raw))
		}
	}
	for _, c := range vectors.MustLoad(f, "bundle/verify").Cases {
		var raw vectors.Hex
		c.MustInput(f, "bundle", &raw)
		f.Add(uint8(0), []byte(raw))
	}
	for _, c := range vectors.MustLoad(f, "devicepop/view").Cases {
		if !c.HasInput("view_cbor") {
			continue
		}
		var raw vectors.Hex
		c.MustInput(f, "view_cbor", &raw)
		f.Add(uint8(1), []byte(raw))
	}
}

func assertBundleRoundTrip(t *testing.T, name string, raw []byte, enc func() ([]byte, error)) {
	t.Helper()
	got, err := enc()
	if err != nil {
		t.Fatalf("%s re-encode failed: %v", name, err)
	}
	if !bytes.Equal(got, raw) {
		t.Fatalf("%s re-encode mismatch: got %x, want %x", name, got, raw)
	}
}

// FuzzDecodeBundle checks bundle record decoders and static/view checks for
// panics, determinism and canonical round-trip on arbitrary bytes.
func FuzzDecodeBundle(f *testing.F) {
	seedBundleRecords(f)
	f.Fuzz(func(t *testing.T, kind uint8, raw []byte) {
		switch kind % 5 {
		case 0:
			b1, err1 := DecodeBundle(raw)
			b2, err2 := DecodeBundle(raw)
			if (err1 == nil) != (err2 == nil) || Code(err1) != Code(err2) {
				t.Fatalf("non-deterministic DecodeBundle: %v vs %v", err1, err2)
			}
			if err1 != nil {
				if Code(err1) == "" {
					t.Fatalf("DecodeBundle error without code: %v", err1)
				}
				return
			}
			assertBundleRoundTrip(t, "NetworkBundle", raw, b1.Encode)
			if b1.NodeSlots != nil {
				_ = CheckNodeSlots(b1.NodeSlots, b1.NodeKeys)
			}
			_, _ = b1.Hash()
			_ = checkOps(b1.Ops)
			_ = b2
		case 1:
			v1, err1 := DecodeClientView(raw)
			v2, err2 := DecodeClientView(raw)
			if (err1 == nil) != (err2 == nil) || Code(err1) != Code(err2) {
				t.Fatalf("non-deterministic DecodeClientView: %v vs %v", err1, err2)
			}
			if err1 != nil {
				if Code(err1) == "" {
					t.Fatalf("DecodeClientView error without code: %v", err1)
				}
				return
			}
			assertBundleRoundTrip(t, "ClientView", raw, v1.Encode)
			cErr1 := CheckView(v1)
			cErr2 := CheckView(v2)
			if Code(cErr1) != Code(cErr2) {
				t.Fatalf("non-deterministic CheckView: %v vs %v", cErr1, cErr2)
			}
			if cErr1 == nil {
				_ = Effective(v1, 0)
				_ = Effective(v1, 1<<62)
			}
		case 2:
			c1, err1 := DecodeDeviceCreds(raw)
			_, err2 := DecodeDeviceCreds(raw)
			if (err1 == nil) != (err2 == nil) || Code(err1) != Code(err2) {
				t.Fatalf("non-deterministic DecodeDeviceCreds: %v vs %v", err1, err2)
			}
			if err1 != nil {
				if Code(err1) == "" {
					t.Fatalf("DecodeDeviceCreds error without code: %v", err1)
				}
				return
			}
			assertBundleRoundTrip(t, "DeviceCreds", raw, c1.Encode)
			_ = EffectiveCreds(c1, 0)
			_ = EffectiveCreds(c1, 1<<62)
		case 3:
			vf1, err1 := DecodeViewFixture(raw)
			_, err2 := DecodeViewFixture(raw)
			if (err1 == nil) != (err2 == nil) || Code(err1) != Code(err2) {
				t.Fatalf("non-deterministic DecodeViewFixture: %v vs %v", err1, err2)
			}
			if err1 != nil {
				if Code(err1) == "" {
					t.Fatalf("DecodeViewFixture error without code: %v", err1)
				}
				return
			}
			assertBundleRoundTrip(t, "ViewFixture", raw, vf1.Encode)
			_, _ = CheckFixture(raw, vf1.View.DeviceID)
		case 4:
			s1, err1 := DecodeEdgeSnapshot(raw)
			_, err2 := DecodeEdgeSnapshot(raw)
			if (err1 == nil) != (err2 == nil) || Code(err1) != Code(err2) {
				t.Fatalf("non-deterministic DecodeEdgeSnapshot: %v vs %v", err1, err2)
			}
			if err1 != nil {
				if Code(err1) == "" {
					t.Fatalf("DecodeEdgeSnapshot error without code: %v", err1)
				}
				return
			}
			assertBundleRoundTrip(t, "EdgeSnapshot", raw, s1.Encode)
			_, _ = s1.Hash()
		}
	})
}

type verifyTarget struct {
	r     Recipient
	local *Local
	now   uint64
}

// FuzzVerify checks Verify for panics, determinism and canonical round-trip
// using recipients and local states loaded from spec/vectors/bundle/verify.
func FuzzVerify(f *testing.F) {
	var targets []verifyTarget
	for _, c := range vectors.MustLoad(f, "bundle/verify").Cases {
		var raw, pinned, aud vectors.Hex
		var kind uint8
		var now uint64
		c.MustInput(f, "bundle", &raw)
		c.MustInput(f, "pinned_network_id", &pinned)
		c.MustInput(f, "audience_kind", &kind)
		c.MustInput(f, "audience_id", &aud)
		c.MustInput(f, "now", &now)
		r := Recipient{NetworkID: pinned, Kind: kind, ID: aud}
		for _, k := range []string{"device_sk", "node_sk"} {
			if c.HasInput(k) {
				var sk vectors.Hex
				c.MustInput(f, k, &sk)
				r.BoxKey = sk
			}
		}
		var local *Local
		if c.HasInput("local") {
			var lj localJSON
			c.MustInput(f, "local", &lj)
			local = &Local{Seq: lj.Seq, BundleHash: Hash(lj.BundleHash)}
			for _, h := range lj.Chain {
				local.Chain = append(local.Chain, Hash(h))
			}
		}
		idx := len(targets)
		targets = append(targets, verifyTarget{r: r, local: local, now: now})
		f.Add(uint8(idx), []byte(raw)) //nolint:gosec // vector suite has far fewer than 256 cases
	}
	if len(targets) == 0 {
		f.Fatal("no bundle/verify vectors loaded")
	}
	f.Fuzz(func(t *testing.T, sel uint8, raw []byte) {
		tg := targets[int(sel)%len(targets)]
		v1, err1 := Verify(raw, tg.r, tg.local, tg.now)
		v2, err2 := Verify(raw, tg.r, tg.local, tg.now)
		if (err1 == nil) != (err2 == nil) || Code(err1) != Code(err2) || ChainCode(err1) != ChainCode(err2) {
			t.Fatalf("non-deterministic Verify: %v vs %v", err1, err2)
		}
		if err1 != nil {
			if Code(err1) == "" {
				t.Fatalf("Verify error without code: %v", err1)
			}
			return
		}
		if v1.Result != v2.Result || v1.BundleHash != v2.BundleHash || v1.ChainHead != v2.ChainHead {
			t.Fatalf("non-deterministic Verify output")
		}
		assertBundleRoundTrip(t, "Verified.Bundle", raw, v1.Bundle.Encode)
	})
}

type sealedTarget struct {
	kind       string
	sk         []byte
	networkID  []byte
	recipID    []byte
	gen        uint64
	resourceID []byte
	seatIdx    uint16
}

// FuzzSealedView checks OpenDeviceView, OpenDeviceCreds, OpenNodeKey and
// OpenNodeExtCreds for panics and determinism on arbitrary box bytes.
func FuzzSealedView(f *testing.F) {
	var targets []sealedTarget
	add := func(tg sealedTarget, box []byte) {
		idx := len(targets)
		targets = append(targets, tg)
		f.Add(uint8(idx), box) //nolint:gosec // vector suite has far fewer than 256 cases
	}
	for _, c := range vectors.MustLoad(f, "devicepop/view").Cases {
		if !c.HasInput("sealed") || !c.HasInput("device_sk") {
			continue
		}
		var sk, nid, devID, box vectors.Hex
		var seq uint64
		c.MustInput(f, "device_sk", &sk)
		c.MustInput(f, "network_id", &nid)
		c.MustInput(f, "device_id", &devID)
		c.MustInput(f, "seq", &seq)
		c.MustInput(f, "sealed", &box)
		add(sealedTarget{kind: PurposeDeviceView, sk: sk, networkID: nid, recipID: devID, gen: seq}, box)
	}
	for _, c := range vectors.MustLoad(f, "bundle/encoding").Cases {
		var record string
		c.MustInput(f, "record", &record)
		switch record {
		case "sealedbox":
			var box, nid, rid, sk vectors.Hex
			var gen uint64
			c.MustInput(f, "box", &box)
			c.MustInput(f, "network_id", &nid)
			c.MustInput(f, "device_id", &rid)
			c.MustInput(f, "device_sk", &sk)
			c.MustInput(f, "seq", &gen)
			add(sealedTarget{kind: PurposeDeviceCreds, sk: sk, networkID: nid, recipID: rid, gen: gen}, box)
		case "k-node-box":
			var box, nid, rid, sk vectors.Hex
			var gen uint64
			c.MustInput(f, "box", &box)
			c.MustInput(f, "network_id", &nid)
			c.MustInput(f, "node_id", &rid)
			c.MustInput(f, "node_sk", &sk)
			c.MustInput(f, "generation", &gen)
			add(sealedTarget{kind: PurposeKNode, sk: sk, networkID: nid, recipID: rid, gen: gen}, box)
		case "node-ext-creds-box":
			var box, nid, rid, sk vectors.Hex
			var seq uint64
			c.MustInput(f, "box", &box)
			c.MustInput(f, "network_id", &nid)
			c.MustInput(f, "node_id", &rid)
			c.MustInput(f, "node_sk", &sk)
			c.MustInput(f, "seq", &seq)
			var meta struct {
				ResourceID vectors.Hex `json:"resource_id"`
				SeatIdx    uint16      `json:"seat_idx"`
			}
			_ = json.Unmarshal(c.Expect["outbound"], &meta)
			add(sealedTarget{
				kind: PurposeNodeExtCreds, sk: sk, networkID: nid, recipID: rid, gen: seq,
				resourceID: meta.ResourceID, seatIdx: meta.SeatIdx,
			}, box)
		}
	}
	if len(targets) == 0 {
		f.Fatal("no sealed box vectors loaded")
	}
	// Also seed a truncated and a zero-key box edge case.
	f.Add(uint8(0), make([]byte, crypto.BoxOverhead-1))
	f.Add(uint8(0), make([]byte, crypto.BoxOverhead))
	f.Fuzz(func(t *testing.T, sel uint8, box []byte) {
		tg := targets[int(sel)%len(targets)]
		switch tg.kind {
		case PurposeDeviceView:
			pt1, err1 := OpenDeviceView(tg.sk, box, tg.networkID, tg.recipID, tg.gen)
			pt2, err2 := OpenDeviceView(tg.sk, box, tg.networkID, tg.recipID, tg.gen)
			if Code(err1) != Code(err2) || !bytes.Equal(pt1, pt2) {
				t.Fatalf("non-deterministic OpenDeviceView: %v vs %v", err1, err2)
			}
			if err1 == nil {
				if v, err := DecodeClientView(pt1); err == nil {
					_ = CheckView(v)
				}
			}
		case PurposeDeviceCreds:
			_, pt1, err1 := OpenDeviceCreds(tg.sk, box, tg.networkID, tg.recipID, tg.gen)
			_, pt2, err2 := OpenDeviceCreds(tg.sk, box, tg.networkID, tg.recipID, tg.gen)
			if Code(err1) != Code(err2) || !bytes.Equal(pt1, pt2) {
				t.Fatalf("non-deterministic OpenDeviceCreds: %v vs %v", err1, err2)
			}
		case PurposeKNode:
			nk := &NodeKeyBox{Generation: tg.gen, Box: box}
			k1, err1 := OpenNodeKey(tg.sk, nk, tg.networkID, tg.recipID)
			k2, err2 := OpenNodeKey(tg.sk, nk, tg.networkID, tg.recipID)
			if Code(err1) != Code(err2) || k1 != k2 {
				t.Fatalf("non-deterministic OpenNodeKey: %v vs %v", err1, err2)
			}
		case PurposeNodeExtCreds:
			xb := &NodeExtCredBox{ResourceID: tg.resourceID, SeatIdx: tg.seatIdx, Box: box}
			_, err1 := OpenNodeExtCreds(tg.sk, xb, tg.networkID, tg.recipID, tg.gen)
			_, err2 := OpenNodeExtCreds(tg.sk, xb, tg.networkID, tg.recipID, tg.gen)
			if Code(err1) != Code(err2) {
				t.Fatalf("non-deterministic OpenNodeExtCreds: %v vs %v", err1, err2)
			}
		}
	})
}

func TestCheckViewEmptyHops(t *testing.T) {
	v := &ClientView{
		Version:  1,
		DeviceID: []byte("d1"),
		Bucket:   []byte("b1"),
		Entries:  []EntryPoint{{Ref: []byte("e1"), Node: []byte("n1"), Bucket: []byte("b1"), Address: []byte{192, 0, 2, 1}, Port: 443}},
		Nodes:    []LogicalNode{{Ref: []byte("n1"), Overlay: []byte{198, 51, 100, 1}}},
		Paths:    []CandidatePath{{ID: []byte("p1"), Entry: []byte("n1"), Exit: []byte("n1"), Hops: [][]byte{}}},
		Tactics:  Tactics{Switching: Switching{MaxHops: 2}},
	}
	if got := Code(CheckView(v)); got != CodeBadPath {
		t.Fatalf("CheckView(empty hops) = %q, want %q", got, CodeBadPath)
	}
}
