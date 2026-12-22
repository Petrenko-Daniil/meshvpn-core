// Package cbor is the canonical CBOR codec for MeshVPN signed records
// (docs/CONTROL_PLANE.md §2).
//
// Encoding follows RFC 8949 §4.2 Core Deterministic Encoding: shortest heads,
// definite lengths, map keys sorted bytewise by their encodings. On top of
// that the record profile forbids floating-point values, tags and simple
// values other than false/true/null. The decoder accepts only input that is
// already in this canonical form (see Validate), so for every accepted input
// decode followed by encode reproduces the input byte for byte — the property
// signatures and hashes rely on.
//
// For records this holds against the schema too: a record is accepted only in
// the form its encoder produces, so a missing required field, an explicit
// empty omitempty field or null in a known field is rejected with
// CodeNonCanonicalRecord. Every non-omitempty field is therefore required.
//
// Records are Go structs with integer keys:
//
//	type KeyDef struct {
//		Type    uint8          `cbor:"1,keyasint"`
//		Public  []byte         `cbor:"2,keyasint"`
//		Label   string         `cbor:"6,keyasint,omitempty"`
//		Unknown cbor.Unknown   `cbor:"-"`
//	}
//
// # Unknown fields
//
// A record written by a newer version may carry fields an older node does not
// know. They must be kept and re-encoded unchanged, otherwise the record's
// hash and signatures break when the older node forwards it.
//
// Design: a record struct holds a field of type Unknown (tagged `cbor:"-"`),
// a map from integer key to the raw encoded value. Decoding a record first
// reads the map as key → raw value, splits keys into those named by the
// struct tags and the rest, decodes the known part strictly into the struct
// and stores the rest in Unknown. Encoding does the reverse: encode the
// struct, merge Unknown back and re-sort canonically. Because input is
// required to be canonical, the result is byte-identical.
//
// The top-level Marshal/Unmarshal detect an Unknown field by reflection. A
// record type that is nested inside another record must implement
// Marshaler/Unmarshaler with MarshalRecord/UnmarshalRecord (see
// MarshalRecord), so that its unknown fields are preserved too. Structs
// without an Unknown field are decoded strictly: an unknown key is an error
// rather than silent data loss.
//
// Record maps use unsigned integer keys only (also for unknown fields);
// anything else is rejected with CodeRecordKey.
package cbor

import (
	"bytes"
	"errors"
	"fmt"
	"reflect"

	fx "github.com/fxamacker/cbor/v2"
)

// RawMessage is an encoded CBOR data item.
type RawMessage = fx.RawMessage

// ByteString is a byte string usable as a Go map key (decoding into any
// produces it for byte-string map keys).
type ByteString = fx.ByteString

// Unknown holds the record fields this version does not know: integer key →
// raw canonical encoding of the value.
type Unknown map[uint64]RawMessage

var (
	encMode fx.EncMode
	decMode fx.DecMode
)

func init() {
	eo := fx.CoreDetEncOptions()
	eo.IndefLength = fx.IndefLengthForbidden
	eo.TagsMd = fx.TagsForbidden
	var err error
	if encMode, err = eo.EncMode(); err != nil {
		panic(err)
	}
	do := fx.DecOptions{
		DupMapKey:         fx.DupMapKeyEnforcedAPF,
		IndefLength:       fx.IndefLengthForbidden,
		TagsMd:            fx.TagsForbidden,
		MaxNestedLevels:   MaxDepth + 1,
		ExtraReturnErrors: fx.ExtraDecErrorUnknownField,
		UTF8:              fx.UTF8RejectInvalid,
	}
	if decMode, err = do.DecMode(); err != nil {
		panic(err)
	}
}

// Marshal encodes v canonically. It fails with ErrFloat if v contains a
// floating-point value, and with ErrTag for values that need a tag (e.g.
// big integers beyond 64 bits).
func Marshal(v any) ([]byte, error) {
	if rv, ok := recordValue(v); ok {
		return marshalRecord(rv)
	}
	return marshalPlain(v)
}

func marshalPlain(v any) ([]byte, error) {
	b, err := encMode.Marshal(v)
	if err != nil {
		return nil, convertErr(err)
	}
	if err := Validate(b); err != nil {
		return nil, err
	}
	return b, nil
}

// Unmarshal decodes canonical CBOR into v. Non-canonical input is rejected
// (see Validate). If v points to a struct with an Unknown field, unknown
// record fields are stored there; otherwise unknown fields are an error.
func Unmarshal(b []byte, v any) error {
	if err := Validate(b); err != nil {
		return err
	}
	if rv, ok := recordValue(v); ok && reflect.TypeOf(v).Kind() == reflect.Pointer {
		return unmarshalRecord(b, rv)
	}
	return convertErr(decMode.Unmarshal(b, v))
}

// RoundTripStable reports whether b is accepted by the decoder and
// re-encodes to exactly b when decoded into a generic value.
func RoundTripStable(b []byte) bool {
	var v any
	if err := Unmarshal(b, &v); err != nil {
		return false
	}
	out, err := Marshal(v)
	return err == nil && bytes.Equal(out, b)
}

// MarshalRecord encodes a record struct (or pointer to one) that has an
// Unknown field. It is meant for MarshalCBOR methods of nested record
// types, which must pass a value of a method-less defined type to avoid
// recursion:
//
//	func (k KeyDef) MarshalCBOR() ([]byte, error) {
//		type plain KeyDef
//		return cbor.MarshalRecord(plain(k))
//	}
//
//	func (k *KeyDef) UnmarshalCBOR(b []byte) error {
//		type plain KeyDef
//		return cbor.UnmarshalRecord(b, (*plain)(k))
//	}
func MarshalRecord(v any) ([]byte, error) {
	rv, ok := recordValue(v)
	if !ok {
		return nil, fmt.Errorf("cbor: MarshalRecord: %T is not a struct with an Unknown field", v)
	}
	return marshalRecord(rv)
}

// UnmarshalRecord decodes a record into v, a pointer to a struct with an
// Unknown field. See MarshalRecord.
func UnmarshalRecord(b []byte, v any) error {
	rv, ok := recordValue(v)
	if !ok || reflect.TypeOf(v).Kind() != reflect.Pointer {
		return fmt.Errorf("cbor: UnmarshalRecord: %T is not a pointer to a struct with an Unknown field", v)
	}
	if err := Validate(b); err != nil {
		return err
	}
	return unmarshalRecord(b, rv)
}

func marshalRecord(rv reflect.Value) ([]byte, error) {
	info := recordInfoOf(rv.Type())
	unknown := rv.Field(info.unknownIdx).Interface().(Unknown)
	known, err := marshalPlain(rv.Interface())
	if err != nil {
		return nil, err
	}
	if len(unknown) == 0 {
		return known, nil
	}
	var m map[uint64]RawMessage
	if err := decMode.Unmarshal(known, &m); err != nil {
		return nil, fmt.Errorf("cbor: record %s does not encode as an integer-keyed map: %w", rv.Type(), err)
	}
	for k, raw := range unknown {
		if info.known[k] {
			return nil, fmt.Errorf("cbor: record %s: unknown field %d collides with a known field", rv.Type(), k)
		}
		if _, dup := m[k]; dup {
			return nil, fmt.Errorf("cbor: record %s: unknown field %d collides with an encoded field", rv.Type(), k)
		}
		if err := Validate(raw); err != nil {
			return nil, fmt.Errorf("cbor: record %s: unknown field %d: %w", rv.Type(), k, err)
		}
		m[k] = raw
	}
	return marshalPlain(m)
}

func unmarshalRecord(b []byte, rv reflect.Value) error {
	info := recordInfoOf(rv.Type())
	var all map[any]RawMessage
	if err := decMode.Unmarshal(b, &all); err != nil {
		return &Error{Code: CodeType, Offset: -1, Detail: fmt.Sprintf("record %s must be a map: %v", rv.Type(), err)}
	}
	known := make(map[uint64]RawMessage, len(all))
	var unknown Unknown
	// Check non-unsigned-integer keys before per-field rules so error
	// reporting does not depend on Go map iteration order.
	for k := range all {
		if _, ok := k.(uint64); !ok {
			return &Error{Code: CodeRecordKey, Offset: -1, Detail: fmt.Sprintf("record %s has non-unsigned-integer key %v", rv.Type(), k)}
		}
	}
	var nullKey uint64
	hasNull := false
	for k, raw := range all {
		key := k.(uint64)
		if info.known[key] {
			// ADR-0016: null is never the encoder's form of a known field
			// (absent optional fields are omitted). Nil slices and maps
			// re-encode as null, so the round-trip check below would not
			// catch this case.
			if len(raw) == 1 && raw[0] == 0xf6 {
				if !hasNull || key < nullKey {
					nullKey, hasNull = key, true
				}
				continue
			}
			known[key] = raw
			continue
		}
		if unknown == nil {
			unknown = make(Unknown)
		}
		unknown[key] = raw
	}
	if hasNull {
		return &Error{Code: CodeNonCanonicalRecord, Offset: -1, Detail: fmt.Sprintf("record %s has null in known field %d", rv.Type(), nullKey)}
	}
	kb, err := encMode.Marshal(known)
	if err != nil {
		return convertErr(err)
	}
	// Decode the known part strictly into a fresh value so that nested
	// structs without an Unknown field still reject unknown fields.
	fresh := reflect.New(rv.Type())
	if err := decMode.Unmarshal(kb, fresh.Interface()); err != nil {
		return convertErr(err)
	}
	fresh.Elem().Field(info.unknownIdx).Set(reflect.ValueOf(unknown))
	// Canonical CBOR is not enough: a missing required field, an explicit
	// empty omitempty field or a null in a known field decode fine but
	// re-encode differently. Accept a record only in the form the encoder
	// produces (ADR-0016, amendment 2026-12-11).
	re, err := marshalRecord(fresh.Elem())
	if err != nil {
		return err
	}
	if !bytes.Equal(re, b) {
		return &Error{Code: CodeNonCanonicalRecord, Offset: -1, Detail: fmt.Sprintf("record %s re-encodes as %x, not as the input", rv.Type(), re)}
	}
	rv.Set(fresh.Elem())
	return nil
}

var unknownType = reflect.TypeFor[Unknown]()

// recordValue returns the struct value behind v if it is a struct (or
// pointer to one) with a field of type Unknown and no CBOR methods of its
// own (those handle themselves).
func recordValue(v any) (reflect.Value, bool) {
	rv := reflect.ValueOf(v)
	if !rv.IsValid() {
		return reflect.Value{}, false
	}
	if _, ok := v.(fx.Marshaler); ok {
		return reflect.Value{}, false
	}
	if _, ok := v.(fx.Unmarshaler); ok {
		return reflect.Value{}, false
	}
	if rv.Kind() == reflect.Pointer {
		if rv.IsNil() {
			return reflect.Value{}, false
		}
		rv = rv.Elem()
	}
	if rv.Kind() != reflect.Struct || recordInfoOf(rv.Type()) == nil {
		return reflect.Value{}, false
	}
	return rv, true
}

// convertErr maps decoder/encoder errors to *Error where a code applies.
func convertErr(err error) error {
	if err == nil {
		return nil
	}
	var e *Error
	if errors.As(err, &e) {
		return err
	}
	var ute *fx.UnmarshalTypeError
	if errors.As(err, &ute) {
		return &Error{Code: CodeType, Offset: -1, Detail: err.Error()}
	}
	var uf *fx.UnknownFieldError
	if errors.As(err, &uf) {
		return &Error{Code: CodeType, Offset: -1, Detail: "unknown field in a struct without an Unknown holder: " + err.Error()}
	}
	return err
}
