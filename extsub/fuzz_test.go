package extsub

import (
	"bytes"
	"testing"

	"meshvpn.local/spec/vectors"
)

func recordKindOf(name string) (uint8, bool) {
	switch name {
	case "ExternalSourcePayload":
		return 0, true
	case "DeviceProfile":
		return 1, true
	case "ExternalSubSnapshotEnvelope":
		return 2, true
	case "ExternalSubSnapshot":
		return 3, true
	case "NodeExtOutbound":
		return 4, true
	case "PaceState":
		return 5, true
	case "SeatUsage":
		return 6, true
	case "MonState":
		return 7, true
	case "SeatDrain":
		return 8, true
	default:
		return 0, false
	}
}

func newRecordByKind(kind uint8) Record {
	switch kind % 9 {
	case 0:
		return &ExternalSourcePayload{}
	case 1:
		return &DeviceProfile{}
	case 2:
		return &ExternalSubSnapshotEnvelope{}
	case 3:
		return &ExternalSubSnapshot{}
	case 4:
		return &NodeExtOutbound{}
	case 5:
		return &PaceState{}
	case 6:
		return &SeatUsage{}
	case 7:
		return &MonState{}
	default:
		return &SeatDrain{}
	}
}

// FuzzDecode checks extsub CBOR record decoders and OpenSnapshot/Open for
// panics, determinism and canonical round-trip on arbitrary bytes.
func FuzzDecode(f *testing.F) {
	var (
		seedSecret = bytes.Repeat([]byte{0x11}, 32)
		seedNetID  = bytes.Repeat([]byte{0x22}, 32)
		seedResID  = bytes.Repeat([]byte{0x33}, 16)
	)
	for _, c := range vectors.MustLoad(f, "extsub/encoding").Cases {
		var name string
		var raw vectors.Hex
		c.MustInput(f, "record", &name)
		c.MustInput(f, "cbor", &raw)
		if kind, ok := recordKindOf(name); ok {
			f.Add(kind, []byte(raw))
		}
	}
	for _, c := range vectors.MustLoad(f, "extsub/item").Cases {
		if c.HasInput("envelope") {
			var env vectors.Hex
			c.MustInput(f, "envelope", &env)
			f.Add(uint8(2), []byte(env))
		}
		if c.HasInput("wire") {
			var wire vectors.Hex
			c.MustInput(f, "wire", &wire)
			f.Add(uint8(9), []byte(wire))
		}
	}
	f.Fuzz(func(t *testing.T, kind uint8, raw []byte) {
		r1 := newRecordByKind(kind)
		r2 := newRecordByKind(kind)
		err1 := Decode(raw, r1)
		err2 := Decode(raw, r2)
		if (err1 == nil) != (err2 == nil) || Code(err1) != Code(err2) {
			t.Fatalf("non-deterministic Decode (kind %d): %v vs %v", kind%9, err1, err2)
		}
		if err1 == nil {
			enc, err := Encode(r1)
			if err != nil {
				t.Fatalf("Encode failed (kind %d): %v", kind%9, err)
			}
			if !bytes.Equal(enc, raw) {
				t.Fatalf("re-encode mismatch (kind %d): got %x, want %x", kind%9, enc, raw)
			}
		} else if Code(err1) == "" {
			t.Fatalf("Decode error without code (kind %d): %v", kind%9, err1)
		}
		if kind%9 == 2 {
			_, _, _ = OpenSnapshot(func(uint64) ([]byte, error) { return seedSecret, nil }, seedNetID, seedResID, raw)
		}
		if kind >= 9 {
			_, _ = Open(ItemContext{
				Secret: seedSecret, NetworkID: seedNetID, ResourceID: seedResID, Gen: 1, Kind: KindSnapshot,
			}, raw)
		}
	})
}
