package oplog

import (
	"encoding/binary"
	"fmt"
	"testing"

	"meshvpn.local/core/cbor"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/hlc"
)

const benchScaleDevices = 10_000

func benchDeviceOps(tb testing.TB, n int) (*chain.Chain, [][]byte, hlc.Timestamp) {
	tb.Helper()
	f := newPropFixture(tb)
	netID, _ := f.chain.NetworkID()
	pub := f.owner.Public()
	kid := chain.KeyIDOf(chain.KeyTypeEd25519, pub[:])
	now := hlc.New(int64(1_765_000_000)*1000, 0)
	t0 := hlc.New(int64(1_764_900_000)*1000, 0).Uint64()

	raws := make([][]byte, 0, n)
	var prev []byte
	for i := range n {
		userID := make([]byte, 16)
		binary.BigEndian.PutUint64(userID[8:], uint64(i+1)) //nolint:gosec // i >= 0
		devID := fmt.Appendf(nil, "dev-%08d", i)
		fields := map[uint64]cbor.RawMessage{
			DeviceUser:    mustMarshal(tb, userID),
			DeviceKind:    mustMarshal(tb, uint64(3)),
			DeviceSlot:    mustMarshal(tb, uint64(0)),
			DeviceSlotGen: mustMarshal(tb, uint64(0)),
			DeviceManual:  mustMarshal(tb, true),
		}
		op := &Op{
			Version:      1,
			Network:      netID[:],
			Author:       SignerID{Key: kid[:]},
			Seq:          uint64(i + 1), //nolint:gosec // i >= 0
			PrevByAuthor: prev,
			TrustHead:    f.head[:],
			Time:         t0 + uint64(i), //nolint:gosec // i >= 0
			Body: OpBody{
				Entity: EntityRef{Type: EntityDevice, ID: devID},
				Action: ActionPut,
				Fields: fields,
			},
		}
		if err := op.Sign(f.owner); err != nil {
			tb.Fatal(err)
		}
		h, err := op.Hash()
		if err != nil {
			tb.Fatal(err)
		}
		prev = h[:]
		raw, err := op.Encode()
		if err != nil {
			tb.Fatal(err)
		}
		raws = append(raws, raw)
	}
	return f.chain, raws, now
}

func mustMarshal(tb testing.TB, v any) cbor.RawMessage {
	tb.Helper()
	b, err := cbor.Marshal(v)
	if err != nil {
		tb.Fatal(err)
	}
	return b
}

// BenchmarkReplay10k replays 10k signed device Put ops into a Set and
// evaluates the materialised State.
func BenchmarkReplay10k(b *testing.B) {
	c, raws, now := benchDeviceOps(b, benchScaleDevices)
	b.ResetTimer()
	for b.Loop() {
		s := NewSet()
		for _, raw := range raws {
			if _, err := s.Add(raw); err != nil {
				b.Fatal(err)
			}
		}
		if st := NewEvaluator(c, s, now).State(); len(st.Entities) != benchScaleDevices {
			b.Fatalf("got %d entities, want %d", len(st.Entities), benchScaleDevices)
		}
	}
}

// BenchmarkState10k evaluates an already decoded 10k set in full: what adding
// one op cost a store before Replay.
func BenchmarkState10k(b *testing.B) {
	c, raws, now := benchDeviceOps(b, benchScaleDevices)
	s := NewSet()
	for _, raw := range raws {
		if _, err := s.Add(raw); err != nil {
			b.Fatal(err)
		}
	}
	for b.Loop() {
		NewEvaluator(c, s, now).State()
	}
}

// BenchmarkReplayCold10k is the first evaluation with NewReplay.
func BenchmarkReplayCold10k(b *testing.B) {
	c, raws, now := benchDeviceOps(b, benchScaleDevices)
	s := NewSet()
	for _, raw := range raws {
		if _, err := s.Add(raw); err != nil {
			b.Fatal(err)
		}
	}
	for b.Loop() {
		NewReplay(c, s, now)
	}
}
