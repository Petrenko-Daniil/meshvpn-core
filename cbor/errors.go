package cbor

import (
	"errors"
	"fmt"
)

// Error codes. They are part of the specification: the reference vectors in
// spec/vectors/cbor/canonical.json name them in expect.error.
const (
	CodeFloat              = "float"
	CodeIndefiniteLength   = "indefinite_length"
	CodeDuplicateKey       = "duplicate_key"
	CodeKeyOrder           = "key_order"
	CodeKeyType            = "key_type"
	CodeIntRange           = "int_range"
	CodeNonMinimal         = "non_minimal"
	CodeTag                = "tag"
	CodeSimpleValue        = "simple_value"
	CodeInvalidUTF8        = "invalid_utf8"
	CodeTrailingBytes      = "trailing_bytes"
	CodeTruncated          = "truncated"
	CodeMalformed          = "malformed"
	CodeNesting            = "nesting"
	CodeRecordKey          = "record_key"
	CodeNonCanonicalRecord = "non_canonical_record"
	CodeType               = "type"
)

// Error is returned for input that is not canonical CBOR of the MeshVPN
// profile, or that does not fit the destination type.
type Error struct {
	Code   string // one of the Code* constants
	Offset int    // byte offset of the offending item, -1 if unknown
	Detail string
}

func (e *Error) Error() string {
	if e.Offset >= 0 {
		return fmt.Sprintf("cbor: %s at offset %d: %s", e.Code, e.Offset, e.Detail)
	}
	return fmt.Sprintf("cbor: %s: %s", e.Code, e.Detail)
}

// Is makes errors.Is(err, ErrFloat) etc. match any *Error with the same code.
func (e *Error) Is(target error) bool {
	var t *Error
	return errors.As(target, &t) && t.Code == e.Code
}

// Sentinels for errors.Is.
var (
	ErrFloat              = &Error{Code: CodeFloat, Offset: -1}
	ErrIndefiniteLength   = &Error{Code: CodeIndefiniteLength, Offset: -1}
	ErrDuplicateKey       = &Error{Code: CodeDuplicateKey, Offset: -1}
	ErrKeyOrder           = &Error{Code: CodeKeyOrder, Offset: -1}
	ErrKeyType            = &Error{Code: CodeKeyType, Offset: -1}
	ErrIntRange           = &Error{Code: CodeIntRange, Offset: -1}
	ErrNonMinimal         = &Error{Code: CodeNonMinimal, Offset: -1}
	ErrTag                = &Error{Code: CodeTag, Offset: -1}
	ErrSimpleValue        = &Error{Code: CodeSimpleValue, Offset: -1}
	ErrInvalidUTF8        = &Error{Code: CodeInvalidUTF8, Offset: -1}
	ErrTrailingBytes      = &Error{Code: CodeTrailingBytes, Offset: -1}
	ErrTruncated          = &Error{Code: CodeTruncated, Offset: -1}
	ErrMalformed          = &Error{Code: CodeMalformed, Offset: -1}
	ErrNesting            = &Error{Code: CodeNesting, Offset: -1}
	ErrRecordKey          = &Error{Code: CodeRecordKey, Offset: -1}
	ErrNonCanonicalRecord = &Error{Code: CodeNonCanonicalRecord, Offset: -1}
	ErrType               = &Error{Code: CodeType, Offset: -1}
)

// ErrorCode returns the code of err if it is (or wraps) an *Error, else "".
func ErrorCode(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}
