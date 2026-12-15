package cbor

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"reflect"
	"slices"
	"strconv"
	"testing"

	"meshvpn.local/spec/vectors"
)

// testRecord is the "testrecord" schema of spec/vectors/cbor/canonical.json.
type testRecord struct {
	A       uint64      `cbor:"1,keyasint"`
	B       string      `cbor:"2,keyasint"`
	C       []byte      `cbor:"3,keyasint,omitempty"`
	Child   *testRecord `cbor:"4,keyasint,omitempty"`
	Unknown Unknown     `cbor:"-"`
}

func (r testRecord) MarshalCBOR() ([]byte, error) {
	type plain testRecord
	return MarshalRecord(plain(r))
}

func (r *testRecord) UnmarshalCBOR(b []byte) error {
	type plain testRecord
	return UnmarshalRecord(b, (*plain)(r))
}

func TestVectors(t *testing.T) {
	suite := vectors.MustLoad(t, "cbor/canonical")
	suite.Run(t, func(t *testing.T, c vectors.Case) {
		switch {
		case c.HasInput("schema"):
			runRecordCase(t, c)
		case c.HasInput("value"):
			runValueCase(t, c)
		default:
			runNegativeCase(t, c)
		}
	})
}

// TestRecordVectors checks schema canonicality of records.
func TestRecordVectors(t *testing.T) {
	suite := vectors.MustLoad(t, "cbor/records")
	suite.Run(t, runRecordCase)
}

func runValueCase(t *testing.T, c vectors.Case) {
	var tv typedValue
	c.MustInput(t, "value", &tv)
	var want vectors.Hex
	c.MustExpect(t, "cbor", &want)
	v, err := tv.build()
	if err != nil {
		t.Fatal(err)
	}
	got, err := Marshal(v)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("Marshal = %x, want %s", got, want)
	}
	var back any
	if err := Unmarshal(want, &back); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if !reflect.DeepEqual(back, v) {
		t.Fatalf("Unmarshal = %#v, want %#v", back, v)
	}
	if !RoundTripStable(want) {
		t.Fatal("RoundTripStable = false")
	}
}

func runNegativeCase(t *testing.T, c vectors.Case) {
	var in vectors.Hex
	c.MustInput(t, "cbor", &in)
	code, ok := c.ExpectError()
	if !ok {
		t.Fatal("negative case without expect.error")
	}
	if err := Validate(in); ErrorCode(err) != code {
		t.Fatalf("Validate error = %v, want code %q", err, code)
	}
	var v any
	if err := Unmarshal(in, &v); ErrorCode(err) != code {
		t.Fatalf("Unmarshal error = %v, want code %q", err, code)
	}
	if RoundTripStable(in) {
		t.Fatal("RoundTripStable = true for invalid input")
	}
}

func runRecordCase(t *testing.T, c vectors.Case) {
	var schema string
	c.MustInput(t, "schema", &schema)
	if schema != "testrecord" {
		t.Fatalf("unknown schema %q", schema)
	}
	var in vectors.Hex
	c.MustInput(t, "cbor", &in)
	var r testRecord
	err := Unmarshal(in, &r)
	if code, ok := c.ExpectError(); ok {
		if ErrorCode(err) != code {
			t.Fatalf("Unmarshal error = %v, want code %q", err, code)
		}
		return
	}
	if err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	var known struct {
		A uint64 `json:"a"`
		B string `json:"b"`
		C string `json:"c"`
	}
	c.MustExpect(t, "known", &known)
	if r.A != known.A || r.B != known.B || hex.EncodeToString(r.C) != known.C {
		t.Fatalf("known fields = %d %q %x, want %+v", r.A, r.B, r.C, known)
	}
	var wantKeys []uint64
	c.MustExpect(t, "unknown_keys", &wantKeys)
	var gotKeys []uint64
	for k := range r.Unknown {
		gotKeys = append(gotKeys, k)
	}
	slices.Sort(gotKeys)
	if !slices.Equal(gotKeys, wantKeys) {
		t.Fatalf("unknown keys = %v, want %v", gotKeys, wantKeys)
	}
	var want vectors.Hex
	c.MustExpect(t, "cbor", &want)
	out, err := Marshal(r)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	if !bytes.Equal(out, want) {
		t.Fatalf("re-encoded = %x, want %s", out, want)
	}
	out, err = Marshal(&r)
	if err != nil || !bytes.Equal(out, want) {
		t.Fatalf("re-encoded via pointer = %x, %v", out, err)
	}
}

// typedValue is the typed value notation of the vector suite.
type typedValue map[string]json.RawMessage

func (tv typedValue) build() (any, error) {
	if len(tv) != 1 {
		return nil, fmt.Errorf("typed value must have one key, got %v", tv)
	}
	for kind, raw := range tv {
		switch kind {
		case "uint":
			var n json.Number
			if err := json.Unmarshal(raw, &n); err != nil {
				var s string
				if err := json.Unmarshal(raw, &s); err != nil {
					return nil, err
				}
				n = json.Number(s)
			}
			return strconv.ParseUint(n.String(), 10, 64)
		case "nint":
			var n int64
			err := json.Unmarshal(raw, &n)
			return n, err
		case "bytes":
			var h vectors.Hex
			err := json.Unmarshal(raw, &h)
			return []byte(h), err
		case "text":
			var s string
			err := json.Unmarshal(raw, &s)
			return s, err
		case "bool":
			var b bool
			err := json.Unmarshal(raw, &b)
			return b, err
		case "null":
			return nil, nil
		case "array":
			var elems []typedValue
			if err := json.Unmarshal(raw, &elems); err != nil {
				return nil, err
			}
			out := make([]any, 0, len(elems))
			for _, e := range elems {
				v, err := e.build()
				if err != nil {
					return nil, err
				}
				out = append(out, v)
			}
			return out, nil
		case "map":
			var pairs [][2]typedValue
			if err := json.Unmarshal(raw, &pairs); err != nil {
				return nil, err
			}
			out := make(map[any]any, len(pairs))
			for _, p := range pairs {
				k, err := p[0].build()
				if err != nil {
					return nil, err
				}
				if b, ok := k.([]byte); ok {
					k = ByteString(b)
				}
				v, err := p[1].build()
				if err != nil {
					return nil, err
				}
				out[k] = v
			}
			return out, nil
		}
		return nil, fmt.Errorf("unknown typed value kind %q", kind)
	}
	panic("unreachable")
}

func TestMarshalRejectsFloat(t *testing.T) {
	type withFloat struct {
		F float64 `cbor:"1,keyasint"`
	}
	for _, v := range []any{1.0, float32(0), math.NaN(), []any{uint64(1), 2.5}, withFloat{F: 1}, map[uint64]any{1: 0.5}} {
		if _, err := Marshal(v); ErrorCode(err) != CodeFloat {
			t.Errorf("Marshal(%#v) error = %v, want float", v, err)
		}
	}
}

func TestUnmarshalStrictWithoutUnknownHolder(t *testing.T) {
	type strict struct {
		A uint64 `cbor:"1,keyasint"`
	}
	var s strict
	if err := Unmarshal([]byte{0xa2, 0x01, 0x01, 0x02, 0x01}, &s); err == nil {
		t.Fatal("unknown field silently dropped")
	}
	if err := Unmarshal([]byte{0xa1, 0x01, 0x07}, &s); err != nil || s.A != 7 {
		t.Fatalf("got %+v, %v", s, err)
	}
}

// plainRecord has an Unknown field but no CBOR methods: the top-level API
// handles it by reflection.
type plainRecord struct {
	A       uint64  `cbor:"1,keyasint"`
	Unknown Unknown `cbor:"-"`
}

func TestPlainRecordTopLevel(t *testing.T) {
	in := []byte{0xa2, 0x01, 0x01, 0x18, 0x63, 0x40} // {1: 1, 99: h''}
	var r plainRecord
	if err := Unmarshal(in, &r); err != nil {
		t.Fatal(err)
	}
	if r.A != 1 || len(r.Unknown) != 1 || !bytes.Equal(r.Unknown[99], []byte{0x40}) {
		t.Fatalf("got %+v", r)
	}
	out, err := Marshal(r)
	if err != nil || !bytes.Equal(out, in) {
		t.Fatalf("Marshal = %x, %v", out, err)
	}
}

func TestMarshalRecordRejectsBadUnknown(t *testing.T) {
	for name, r := range map[string]plainRecord{
		"collides":      {A: 1, Unknown: Unknown{1: RawMessage{0x01}}},
		"non-canonical": {A: 1, Unknown: Unknown{2: RawMessage{0x18, 0x01}}},
		"float":         {A: 1, Unknown: Unknown{2: RawMessage{0xf9, 0x3c, 0x00}}},
	} {
		if _, err := Marshal(r); err == nil {
			t.Errorf("%s: Marshal succeeded", name)
		}
	}
}

func TestErrorsIs(t *testing.T) {
	err := Validate([]byte{0xf9, 0x3c, 0x00})
	if !errors.Is(err, ErrFloat) || errors.Is(err, ErrTag) {
		t.Fatalf("errors.Is mismatch for %v", err)
	}
}
