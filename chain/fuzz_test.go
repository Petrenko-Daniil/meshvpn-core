package chain

import (
	"bytes"
	"testing"

	"meshvpn.local/spec/vectors"
)

// FuzzDecode checks Decode, Hash, Unsigned, Encode round-trip and Chain.Add
// consistency for panics and determinism on arbitrary bytes.
func FuzzDecode(f *testing.F) {
	enc := vectors.MustLoad(f, "chain/encoding")
	for _, c := range enc.Cases {
		if c.HasInput("public") {
			continue
		}
		var signed vectors.Hex
		c.MustExpect(f, "signed", &signed)
		f.Add([]byte(signed))
	}
	errs := vectors.MustLoad(f, "chain/encoding_errors")
	for _, c := range errs.Cases {
		var raw vectors.Hex
		c.MustInput(f, "cbor", &raw)
		f.Add([]byte(raw))
	}
	for _, suite := range []string{"chain/validate", "chain/fork", "chain/revoke"} {
		for _, c := range vectors.MustLoad(f, suite).Cases {
			var aums []vectors.Hex
			c.MustInput(f, "aums", &aums)
			for _, a := range aums {
				f.Add([]byte(a))
			}
		}
	}

	f.Fuzz(func(t *testing.T, raw []byte) {
		a1, err1 := Decode(raw)
		a2, err2 := Decode(raw)
		if (err1 == nil) != (err2 == nil) || Code(err1) != Code(err2) {
			t.Fatalf("non-deterministic Decode: %v vs %v", err1, err2)
		}
		if err1 != nil {
			if Code(err1) == "" {
				t.Fatalf("Decode error without code: %v", err1)
			}
			ch := New()
			if _, aErr := ch.Add(raw); aErr == nil || Code(aErr) != Code(err1) {
				t.Fatalf("Chain.Add error %v disagrees with Decode error %v", aErr, err1)
			}
			return
		}
		enc1, err := a1.Encode()
		if err != nil {
			t.Fatalf("Encode failed: %v", err)
		}
		if !bytes.Equal(enc1, raw) {
			t.Fatalf("re-encode mismatch: got %x, want %x", enc1, raw)
		}
		u1, err := a1.Unsigned()
		if err != nil {
			t.Fatalf("Unsigned failed: %v", err)
		}
		u2, err := a2.Unsigned()
		if err != nil || !bytes.Equal(u1, u2) {
			t.Fatalf("non-deterministic Unsigned: %x vs %x (%v)", u1, u2, err)
		}
		h1, err := a1.Hash()
		if err != nil {
			t.Fatalf("Hash failed: %v", err)
		}
		h2, err := a2.Hash()
		if err != nil || h1 != h2 {
			t.Fatalf("non-deterministic Hash: %x vs %x (%v)", h1, h2, err)
		}
		if !bytes.Equal(SigMsg(h1), SigMsg(h2)) {
			t.Fatal("non-deterministic SigMsg")
		}
		// Add on a fresh chain must be deterministic and preserve stored bytes.
		c1, c2 := New(), New()
		o1, e1 := c1.Add(raw)
		o2, e2 := c2.Add(raw)
		if o1 != o2 || (e1 == nil) != (e2 == nil) || Code(e1) != Code(e2) {
			t.Fatalf("non-deterministic Chain.Add: (%v,%v) vs (%v,%v)", o1, e1, o2, e2)
		}
		if e1 != nil {
			if Code(e1) == "" {
				t.Fatalf("Chain.Add error without code: %v", e1)
			}
			if _, ok := c1.Head(); ok {
				t.Fatal("failed Chain.Add set a head")
			}
			return
		}
		st, ok := c1.State(h1)
		if !ok {
			t.Fatalf("accepted AUM %x missing from State", h1)
		}
		if _, err := st.Encode(); err != nil {
			t.Fatalf("State.Encode failed: %v", err)
		}
		stored, ok := c1.Encoded(h1)
		if !ok {
			t.Fatalf("accepted AUM %x missing from Encoded", h1)
		}
		if _, err := Decode(stored); err != nil {
			t.Fatalf("stored AUM fails Decode: %v", err)
		}
	})
}
