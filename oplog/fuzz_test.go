package oplog

import (
	"bytes"
	"errors"
	"io/fs"
	"testing"

	"meshvpn.local/spec/vectors"
)

// FuzzDecode checks Decode, Set.Add and entity body validation for panics,
// determinism and canonical round-trip on arbitrary bytes.
func FuzzDecode(f *testing.F) {
	for _, c := range vectors.MustLoad(f, "oplog/encoding").Cases {
		var raw vectors.Hex
		c.MustInput(f, "op", &raw)
		f.Add([]byte(raw))
	}
	for _, suiteName := range []string{"oplog/validate", "oplog/merge", "oplog/resources", "oplog/seats"} {
		s, err := vectors.Load(suiteName)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			f.Fatal(err)
		}
		for _, c := range s.Cases {
			var ops []vectors.Hex
			c.MustInput(f, "ops", &ops)
			for _, op := range ops {
				f.Add([]byte(op))
			}
		}
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		op1, err1 := Decode(raw)
		op2, err2 := Decode(raw)
		if (err1 == nil) != (err2 == nil) || Code(err1) != Code(err2) {
			t.Fatalf("non-deterministic Decode: %v vs %v", err1, err2)
		}
		if err1 != nil {
			if Code(err1) == "" {
				t.Fatalf("Decode error without code: %v", err1)
			}
			if _, sErr := NewSet().Add(raw); sErr == nil || Code(sErr) != Code(err1) {
				t.Fatalf("Set.Add error %v disagrees with Decode error %v", sErr, err1)
			}
			return
		}
		enc, err := op1.Encode()
		if err != nil {
			t.Fatalf("Encode failed: %v", err)
		}
		if !bytes.Equal(enc, raw) {
			t.Fatalf("re-encode mismatch: got %x, want %x", enc, raw)
		}
		h1, err := op1.Hash()
		if err != nil {
			t.Fatalf("Hash failed: %v", err)
		}
		h2, err := op2.Hash()
		if err != nil || h1 != h2 {
			t.Fatalf("non-deterministic Hash: %x vs %x (%v)", h1, h2, err)
		}
		b1 := bodyOK(op1)
		b2 := bodyOK(op2)
		if b1 != b2 {
			t.Fatalf("non-deterministic bodyOK: %v vs %v", b1, b2)
		}
		if hSet, sErr := NewSet().Add(raw); sErr != nil || hSet != h1 {
			t.Fatalf("Set.Add = (%x, %v), want (%x, nil)", hSet, sErr, h1)
		}
	})
}
