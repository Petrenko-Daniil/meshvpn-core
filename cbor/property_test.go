package cbor

import (
	"bytes"
	"errors"
	"reflect"
	"testing"

	"pgregory.net/rapid"
)

func genBytes() *rapid.Generator[[]byte] {
	return rapid.Custom(func(t *rapid.T) []byte {
		b := rapid.SliceOfN(rapid.Byte(), 0, 40).Draw(t, "bytes")
		if b == nil {
			b = []byte{}
		}
		return b
	})
}

func genKey() *rapid.Generator[any] {
	return rapid.OneOf(
		rapid.Map(rapid.Uint64(), func(n uint64) any { return n }),
		rapid.Map(rapid.Int64Max(-1), func(n int64) any { return n }),
		rapid.Map(rapid.StringN(0, 8, -1), func(s string) any { return s }),
		rapid.Map(genBytes(), func(b []byte) any { return ByteString(b) }),
	)
}

// genValue generates values in the shape Unmarshal produces for `any`.
func genValue(depth int) *rapid.Generator[any] {
	scalars := []*rapid.Generator[any]{
		rapid.Map(rapid.Uint64(), func(n uint64) any { return n }),
		rapid.Map(rapid.Uint64Range(0, 300), func(n uint64) any { return n }),
		rapid.Map(rapid.Int64Max(-1), func(n int64) any { return n }),
		rapid.Map(genBytes(), func(b []byte) any { return b }),
		rapid.Map(rapid.StringN(0, 30, -1), func(s string) any { return s }),
		rapid.Map(rapid.Bool(), func(b bool) any { return b }),
		rapid.Just[any](nil),
	}
	if depth <= 0 {
		return rapid.OneOf(scalars...)
	}
	array := rapid.Custom(func(t *rapid.T) any {
		xs := rapid.SliceOfN(genValue(depth-1), 0, 5).Draw(t, "array")
		out := make([]any, len(xs))
		copy(out, xs)
		return out
	})
	m := rapid.Custom(func(t *rapid.T) any {
		n := rapid.IntRange(0, 5).Draw(t, "n")
		out := make(map[any]any, n)
		for range n {
			out[genKey().Draw(t, "key")] = genValue(depth-1).Draw(t, "val")
		}
		return out
	})
	return rapid.OneOf(append(scalars, array, m)...)
}

func TestPropertyRoundTrip(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		v := genValue(3).Draw(t, "v")
		b, err := Marshal(v)
		if err != nil {
			t.Fatalf("Marshal: %v", err)
		}
		if err := Validate(b); err != nil {
			t.Fatalf("Marshal output not canonical: %v", err)
		}
		var back any
		if err := Unmarshal(b, &back); err != nil {
			t.Fatalf("Unmarshal(%x): %v", b, err)
		}
		if !reflect.DeepEqual(back, v) {
			t.Fatalf("decode(encode(v)) = %#v, want %#v", back, v)
		}
		b2, err := Marshal(back)
		if err != nil || !bytes.Equal(b, b2) {
			t.Fatalf("encode not deterministic: %x vs %x (%v)", b, b2, err)
		}
	})
}

func genRecord(depth int) *rapid.Generator[*testRecord] {
	return rapid.Custom(func(t *rapid.T) *testRecord {
		r := &testRecord{
			A: rapid.Uint64().Draw(t, "a"),
			B: rapid.StringN(0, 10, -1).Draw(t, "b"),
		}
		if c := rapid.SliceOfN(rapid.Byte(), 0, 8).Draw(t, "c"); len(c) > 0 {
			r.C = c
		}
		if depth > 0 && rapid.Bool().Draw(t, "hasChild") {
			r.Child = genRecord(depth-1).Draw(t, "child")
		}
		n := rapid.IntRange(0, 4).Draw(t, "nUnknown")
		for range n {
			k := rapid.Uint64Min(5).Draw(t, "ukey")
			raw, err := Marshal(genValue(2).Draw(t, "uval"))
			if err != nil {
				t.Fatalf("Marshal unknown value: %v", err)
			}
			if r.Unknown == nil {
				r.Unknown = Unknown{}
			}
			r.Unknown[k] = raw
		}
		return r
	})
}

func TestPropertyRecordRoundTrip(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		r := genRecord(2).Draw(t, "r")
		b, err := Marshal(r)
		if err != nil {
			t.Fatalf("Marshal: %v", err)
		}
		var back testRecord
		if err := Unmarshal(b, &back); err != nil {
			t.Fatalf("Unmarshal(%x): %v", b, err)
		}
		if !reflect.DeepEqual(&back, r) {
			t.Fatalf("decode(encode(r)) = %+v, want %+v", back, *r)
		}
		b2, err := Marshal(back)
		if err != nil || !bytes.Equal(b, b2) {
			t.Fatalf("re-encode differs: %x vs %x (%v)", b, b2, err)
		}
	})
}

// genRecordMap generates canonical CBOR maps that look like testRecord but
// may break its schema: missing required fields, explicit empty optional
// fields, nulls, wrong types, nested children and unknown fields.
func genRecordMap(depth int) *rapid.Generator[map[any]any] {
	return rapid.Custom(func(t *rapid.T) map[any]any {
		m := map[any]any{}
		vals := []*rapid.Generator[any]{
			rapid.Just[any](nil),
			rapid.Just[any](uint64(0)),
			rapid.Map(rapid.Uint64(), func(n uint64) any { return n }),
			rapid.Just[any](""),
			rapid.Map(rapid.StringN(1, 5, -1), func(s string) any { return s }),
			rapid.Just[any]([]byte{}),
			rapid.Map(rapid.SliceOfN(rapid.Byte(), 1, 4), func(b []byte) any { return b }),
		}
		if depth > 0 {
			vals = append(vals, rapid.Map(genRecordMap(depth-1), func(c map[any]any) any { return c }))
		}
		// Schema-typed values for keys 1..4 keep acceptance frequent.
		typed := map[uint64]*rapid.Generator[any]{
			1: rapid.Map(rapid.Uint64(), func(n uint64) any { return n }),
			2: rapid.Map(rapid.StringN(0, 5, -1), func(s string) any { return s }),
			3: rapid.Map(rapid.SliceOfN(rapid.Byte(), 0, 4), func(b []byte) any { return b }),
		}
		if depth > 0 {
			typed[4] = vals[len(vals)-1]
		}
		for k := uint64(1); k <= 6; k++ {
			switch rapid.IntRange(0, 3).Draw(t, "how") {
			case 0: // absent
			case 1:
				m[k] = rapid.OneOf(vals...).Draw(t, "any")
			default:
				if g, ok := typed[k]; ok {
					m[k] = g.Draw(t, "typed")
				} else {
					m[k] = rapid.OneOf(vals...).Draw(t, "unknown")
				}
			}
		}
		return m
	})
}

// Whatever record bytes the decoder accepts re-encode to exactly the input.
func TestPropertyAcceptedRecordReencodesExactly(t *testing.T) {
	accepted := 0
	rapid.Check(t, func(t *rapid.T) {
		b, err := Marshal(genRecordMap(2).Draw(t, "m"))
		if err != nil {
			t.Fatalf("Marshal map: %v", err)
		}
		var r testRecord
		if err := Unmarshal(b, &r); err != nil {
			return
		}
		accepted++
		out, err := Marshal(r)
		if err != nil || !bytes.Equal(out, b) {
			t.Fatalf("accepted %x but re-encoded %x (%v)", b, out, err)
		}
	})
	if accepted == 0 {
		t.Fatal("generator never produced an acceptable record")
	}
}

// An older node that knows only field 1 must forward newer records unchanged.
func TestPropertyOlderNodeForwardsUnchanged(t *testing.T) {
	type oldRecord struct {
		A       uint64  `cbor:"1,keyasint"`
		Unknown Unknown `cbor:"-"`
	}
	rapid.Check(t, func(t *rapid.T) {
		r := genRecord(2).Draw(t, "r")
		b, err := Marshal(r)
		if err != nil {
			t.Fatalf("Marshal: %v", err)
		}
		var old oldRecord
		if err := Unmarshal(b, &old); err != nil {
			t.Fatalf("old Unmarshal: %v", err)
		}
		fwd, err := Marshal(old)
		if err != nil || !bytes.Equal(fwd, b) {
			t.Fatalf("forwarded %x, want %x (%v)", fwd, b, err)
		}
	})
}

// Anything Validate accepts is round-trip stable; random input never panics.
func TestPropertyValidateImpliesStable(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		b := rapid.SliceOfN(rapid.Byte(), 0, 24).Draw(t, "b")
		if Validate(b) == nil && !RoundTripStable(b) {
			t.Fatalf("valid but not stable: %x", b)
		}
	})
}

func FuzzValidate(f *testing.F) {
	f.Add([]byte{0xa2, 0x01, 0x01, 0x02, 0x01})
	f.Add([]byte{0x9f, 0x01, 0xff})
	f.Fuzz(func(t *testing.T, b []byte) {
		if Validate(b) == nil && !RoundTripStable(b) {
			t.Fatalf("valid but not stable: %x", b)
		}
	})
}

func TestRecordRejectsNullInKnownField(t *testing.T) {
	type rec struct {
		Public  []byte  `cbor:"1,keyasint"`
		Unknown Unknown `cbor:"-"`
	}
	var r rec
	// {1: null}
	err := Unmarshal([]byte{0xa1, 0x01, 0xf6}, &r)
	var e *Error
	if !errors.As(err, &e) || e.Code != CodeNonCanonicalRecord {
		t.Fatalf("want %s, got %v", CodeNonCanonicalRecord, err)
	}
}
