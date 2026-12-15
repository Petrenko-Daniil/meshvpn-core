package oplog

import (
	"bytes"
	"errors"

	"meshvpn.local/core/cbor"
	"meshvpn.local/core/chain"
)

// Error is a decode or validation result with a stable code of
// spec/oplog/README.md §2 and §6.
type Error struct {
	Code string
}

func (e *Error) Error() string { return "oplog: " + e.Code }

// Code returns the vector code of err: an oplog code, a core/cbor code, or
// "" if err is nil or neither.
func Code(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return cbor.ErrorCode(err)
}

func fail(code string) error { return &Error{Code: code} }

// Decode parses a signed op and runs the decode checks of README §2. A
// failing op is rejected (not stored).
func Decode(raw []byte) (*Op, error) {
	if err := cbor.Validate(raw); err != nil {
		return nil, err
	}
	var g any
	if err := cbor.Unmarshal(raw, &g); err != nil {
		return nil, err
	}
	if err := checkRecord("Op", g); err != nil {
		return nil, err
	}
	// Field 23 is required: decode it without omitempty so that an empty
	// list reaches the bad_value check instead of failing the round trip.
	var d wireOp
	if err := cbor.Unmarshal(raw, &d); err != nil {
		return nil, err
	}
	op := Op(d)
	if err := staticChecks(&op); err != nil {
		return nil, err
	}
	if out, err := op.Encode(); err != nil || !bytes.Equal(out, raw) {
		return nil, &cbor.Error{Code: cbor.CodeNonCanonicalRecord, Offset: -1, Detail: "op does not re-encode"}
	}
	return &op, nil
}

type fieldType int

const (
	tUint fieldType = iota
	tBytes
	tAny
	tBytesList
	tSigs
	tFields
	tSignerID
	tOpBody
	tEntityRef
)

type fieldSpec struct {
	num uint64
	typ fieldType
	req bool
}

// schemas lists the fields of each record in ascending order; the first
// failing field gives the code.
var schemas = map[string][]fieldSpec{
	"Op": {{1, tUint, true}, {2, tBytes, true}, {3, tSignerID, true}, {4, tUint, true}, {5, tBytes, false},
		{6, tBytes, true}, {7, tUint, true}, {8, tAny, false}, {9, tOpBody, true}, {10, tBytesList, false},
		{23, tSigs, true}},
	"SignerID":  {{1, tBytes, true}, {2, tUint, true}},
	"OpBody":    {{1, tEntityRef, true}, {2, tUint, true}, {3, tFields, false}},
	"EntityRef": {{1, tUint, true}, {2, tBytes, true}},
}

var recordOf = map[fieldType]string{tSignerID: "SignerID", tOpBody: "OpBody", tEntityRef: "EntityRef"}

func uintKeyed(v any) (map[any]any, bool) {
	m, ok := v.(map[any]any)
	if !ok {
		return nil, false
	}
	for k := range m {
		if _, ok := k.(uint64); !ok {
			return nil, false
		}
	}
	return m, true
}

func checkRecord(name string, v any) error {
	m, ok := uintKeyed(v)
	if !ok {
		return fail("type")
	}
	for _, f := range schemas[name] {
		x, present := m[f.num]
		if !present {
			if f.req {
				return fail("missing_field")
			}
			continue
		}
		if err := checkType(f.typ, x); err != nil {
			return err
		}
		if !f.req && f.typ != tAny && isEmpty(x) {
			return fail("non_canonical_record")
		}
	}
	return nil
}

func checkType(t fieldType, v any) error {
	if v == nil {
		return fail("type")
	}
	ok := true
	switch t {
	case tUint:
		_, ok = v.(uint64)
	case tBytes:
		_, ok = v.([]byte)
	case tBytesList:
		var l []any
		if l, ok = v.([]any); ok {
			for _, x := range l {
				if _, b := x.([]byte); !b {
					ok = false
				}
			}
		}
	case tSigs:
		var l []any
		if l, ok = v.([]any); ok {
			for _, p := range l {
				pair, isList := p.([]any)
				if !isList || len(pair) != 2 {
					ok = false
					continue
				}
				for _, x := range pair {
					if _, b := x.([]byte); !b {
						ok = false
					}
				}
			}
		}
	case tFields:
		_, ok = uintKeyed(v)
	case tSignerID, tOpBody, tEntityRef:
		return checkRecord(recordOf[t], v)
	case tAny:
	}
	if !ok {
		return fail("type")
	}
	return nil
}

func isEmpty(v any) bool {
	switch x := v.(type) {
	case uint64:
		return x == 0
	case []byte:
		return len(x) == 0
	case string:
		return x == ""
	case []any:
		return len(x) == 0
	case map[any]any:
		return len(x) == 0
	case bool:
		return !x
	}
	return false
}

func strictlyAscending(xs [][]byte) bool {
	for i := 1; i < len(xs); i++ {
		if bytes.Compare(xs[i-1], xs[i]) >= 0 {
			return false
		}
	}
	return true
}

func staticChecks(op *Op) error {
	if op.Version != 1 {
		return fail("bad_version")
	}
	l32 := [][]byte{op.Network, op.TrustHead, op.Author.Key}
	if op.PrevByAuthor != nil {
		l32 = append(l32, op.PrevByAuthor)
	}
	l32 = append(l32, op.Deps...)
	kids := make([][]byte, 0, len(op.Signatures))
	for _, s := range op.Signatures {
		kids = append(kids, s.KeyID)
		if len(s.Sig) != 64 {
			return fail("bad_length")
		}
	}
	l32 = append(l32, kids...)
	for _, b := range l32 {
		if len(b) != 32 {
			return fail("bad_length")
		}
	}
	if n := len(op.Body.Entity.ID); n < 1 || n > 32 {
		return fail("bad_length")
	}
	if op.Seq < 1 || op.Body.Action < 1 || op.Body.Entity.Type < 1 ||
		(op.PrevByAuthor != nil) != (op.Seq > 1) || len(op.Signatures) == 0 {
		return fail("bad_value")
	}
	if !strictlyAscending(op.Deps) || !strictlyAscending(kids) {
		return fail("bad_order")
	}
	return nil
}

// wireOp is Op with field 23 always encoded, used only for decoding.
type wireOp struct {
	Version      uint8             `cbor:"1,keyasint"`
	Network      []byte            `cbor:"2,keyasint"`
	Author       SignerID          `cbor:"3,keyasint"`
	Seq          uint64            `cbor:"4,keyasint"`
	PrevByAuthor []byte            `cbor:"5,keyasint,omitempty"`
	TrustHead    []byte            `cbor:"6,keyasint"`
	Time         uint64            `cbor:"7,keyasint"`
	Delegation   cbor.RawMessage   `cbor:"8,keyasint,omitempty"`
	Body         OpBody            `cbor:"9,keyasint"`
	Deps         [][]byte          `cbor:"10,keyasint,omitempty"`
	Signatures   []chain.Signature `cbor:"23,keyasint"`
	Unknown      cbor.Unknown      `cbor:"-"`
}
