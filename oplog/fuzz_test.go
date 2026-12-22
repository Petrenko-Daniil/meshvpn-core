package oplog

import (
	"bytes"
	"errors"
	"io/fs"
	"testing"

	"meshvpn.local/core/hlc"
	"meshvpn.local/spec/vectors"
)

// FuzzDecode checks Decode, Set.Add, entity body validation, and Evaluator
// state/seat projection for panics, determinism and canonical round-trip on
// arbitrary bytes.
func FuzzDecode(f *testing.F) {
	for _, c := range vectors.MustLoad(f, "oplog/encoding").Cases {
		var raw vectors.Hex
		c.MustInput(f, "op", &raw)
		f.Add([]byte(raw))
	}
	for _, suiteName := range []string{"oplog/validate", "oplog/merge", "oplog/resources", "oplog/seats", "oplog/seat_limits"} {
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
	fix := newPropFixture(f)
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
		u1, err := op1.Unsigned()
		if err != nil {
			t.Fatalf("Unsigned failed: %v", err)
		}
		u2, err := op2.Unsigned()
		if err != nil || !bytes.Equal(u1, u2) {
			t.Fatalf("non-deterministic Unsigned: %x vs %x (%v)", u1, u2, err)
		}
		h1, err := op1.Hash()
		if err != nil {
			t.Fatalf("Hash failed: %v", err)
		}
		h2, err := op2.Hash()
		if err != nil || h1 != h2 {
			t.Fatalf("non-deterministic Hash: %x vs %x (%v)", h1, h2, err)
		}
		if !bytes.Equal(SigMsg(h1), SigMsg(h2)) {
			t.Fatal("non-deterministic SigMsg")
		}
		b1 := bodyOK(op1)
		b2 := bodyOK(op2)
		if b1 != b2 {
			t.Fatalf("non-deterministic bodyOK: %v vs %v", b1, b2)
		}
		s := NewSet()
		if hSet, sErr := s.Add(raw); sErr != nil || hSet != h1 {
			t.Fatalf("Set.Add = (%x, %v), want (%x, nil)", hSet, sErr, h1)
		}
		// Duplicate add is a no-op.
		if hSet2, sErr := s.Add(raw); sErr != nil || hSet2 != h1 || s.Len() != 1 {
			t.Fatalf("duplicate Set.Add = (%x, %v), len=%d", hSet2, sErr, s.Len())
		}
		if copies, ok := s.Copies(h1); !ok || len(copies) != 1 || !bytes.Equal(copies[0], raw) {
			t.Fatalf("Set.Copies mismatch: ok=%v len=%d", ok, len(copies))
		}
		// Evaluator, State and Seats must be deterministic and never panic.
		ev1 := NewEvaluator(fix.chain, s, hlc.New(1000, 0))
		ev2 := NewEvaluator(fix.chain, s, hlc.New(1000, 0))
		if ev1.Status(op1) != ev2.Status(op2) {
			t.Fatalf("non-deterministic Status: %q vs %q", ev1.Status(op1), ev2.Status(op2))
		}
		d1, err := ev1.State().Digest()
		if err != nil {
			t.Fatalf("State.Digest failed: %v", err)
		}
		d2, err := ev2.State().Digest()
		if err != nil || d1 != d2 {
			t.Fatalf("non-deterministic State.Digest: %x vs %x (%v)", d1, d2, err)
		}
		pd1, err := ev1.Seats().Digest()
		if err != nil {
			t.Fatalf("Seats.Digest failed: %v", err)
		}
		pd2, err := ev2.Seats().Digest()
		if err != nil || pd1 != pd2 {
			t.Fatalf("non-deterministic Seats.Digest: %x vs %x (%v)", pd1, pd2, err)
		}
	})
}
