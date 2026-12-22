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

// genValidRecordMap generates canonical CBOR maps that conform to testRecord,
// including edge values (zero A, empty B), optional fields, nested children
// and arbitrary unknown fields.
func genValidRecordMap(depth int) *rapid.Generator[map[any]any] {
	return rapid.Custom(func(t *rapid.T) map[any]any {
		m := map[any]any{
			uint64(1): rapid.OneOf(
				rapid.Just[any](uint64(0)),
				rapid.Map(rapid.Uint64(), func(n uint64) any { return n }),
			).Draw(t, "a"),
			uint64(2): rapid.OneOf(
				rapid.Just[any](""),
				rapid.Map(rapid.StringN(1, 5, -1), func(s string) any { return s }),
			).Draw(t, "b"),
		}
		if rapid.Bool().Draw(t, "hasC") {
			m[uint64(3)] = rapid.SliceOfN(rapid.Byte(), 1, 4).Draw(t, "c")
		}
		if depth > 0 && rapid.Bool().Draw(t, "hasChild") {
			m[uint64(4)] = genValidRecordMap(depth-1).Draw(t, "child")
		}
		nUnknown := rapid.IntRange(0, 3).Draw(t, "nUnknown")
		for range nUnknown {
			k := rapid.Uint64Min(5).Draw(t, "ukey")
			m[k] = genValue(1).Draw(t, "uval")
		}
		return m
	})
}

func mutateRecordMap(t *rapid.T, m map[any]any, depth int) {
	maxKind := 5
	if depth > 0 {
		maxKind = 6
	}
	switch rapid.IntRange(0, maxKind).Draw(t, "mutation") {
	case 0: // missing required field A
		delete(m, uint64(1))
	case 1: // missing required field B
		delete(m, uint64(2))
	case 2: // explicit empty optional field C
		m[uint64(3)] = []byte{}
	case 3: // null in a known field
		k := rapid.Uint64Range(1, 4).Draw(t, "nullKey")
		m[k] = nil
	case 4: // wrong type in a known field
		switch rapid.IntRange(1, 4).Draw(t, "wrongKey") {
		case 1:
			m[uint64(1)] = "wrong"
		case 2:
			m[uint64(2)] = uint64(1)
		case 3:
			m[uint64(3)] = "wrong"
		case 4:
			m[uint64(4)] = uint64(1)
		}
	case 5: // non-unsigned-integer key
		k := rapid.OneOf(
			rapid.Map(rapid.Int64Max(-1), func(n int64) any { return n }),
			rapid.Just[any]("bad"),
			rapid.Map(genBytes(), func(b []byte) any { return ByteString(b) }),
		).Draw(t, "badKey")
		m[k] = genValue(0).Draw(t, "badVal")
	case 6: // invalid nested child
		child := genValidRecordMap(depth-1).Draw(t, "badChild")
		mutateRecordMap(t, child, depth-1)
		m[uint64(4)] = child
	}
}

// genRecordMap generates canonical CBOR maps that look like testRecord:
// most are valid records and roughly a third break its schema via missing
// required fields, explicit empty optional fields, nulls, wrong types,
// invalid nested children, or non-unsigned-integer keys.
func genRecordMap(depth int) *rapid.Generator[map[any]any] {
	return rapid.Custom(func(t *rapid.T) map[any]any {
		m := genValidRecordMap(depth).Draw(t, "valid")
		if rapid.IntRange(0, 2).Draw(t, "mutate") == 0 {
			mutateRecordMap(t, m, depth)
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

func TestRecordErrorDeterministic(t *testing.T) {
	type rec struct {
		A       uint64  `cbor:"1,keyasint"`
		B       uint64  `cbor:"2,keyasint"`
		C       uint64  `cbor:"3,keyasint"`
		D       []byte  `cbor:"4,keyasint"`
		Unknown Unknown `cbor:"-"`
	}
	// {1: 0, 2: 0, 3: 0, 4: null, -17: 7}
	raw := []byte("\xa5\x01\x00\x02\x00\x03\x00\x04\xf6\x30\x07")
	for range 64 {
		var r rec
		if got := ErrorCode(Unmarshal(raw, &r)); got != CodeRecordKey {
			t.Fatalf("got %q, want %q", got, CodeRecordKey)
		}
	}
	// {1: 0, 2: null, 3: 0, 4: null}
	rawNulls := []byte("\xa4\x01\x00\x02\xf6\x03\x00\x04\xf6")
	var first string
	for i := range 64 {
		var r rec
		err := Unmarshal(rawNulls, &r)
		if err == nil {
			t.Fatal("expected error for null in known fields")
		}
		if i == 0 {
			first = err.Error()
		} else if err.Error() != first {
			t.Fatalf("non-deterministic error: %q vs %q", first, err.Error())
		}
	}
}
