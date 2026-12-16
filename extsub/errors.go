package extsub

import (
	"errors"

	"meshvpn.local/core/cbor"
)

// Error codes of spec/extsub §6. Decoding errors also carry the codes of
// core/cbor (see Code).
const (
	CodeBadLength  = "bad_length"
	CodeBadInteger = "bad_integer"
	CodeBadValue   = "bad_value"
	CodeBadOrder   = "bad_order"
	CodeBadVersion = "bad_version"
	CodeAuthFailed = "auth_failed"
)

// Error is an extsub error with a vector code.
type Error struct {
	Code   string
	Detail string
}

func (e *Error) Error() string {
	if e.Detail != "" {
		return "extsub: " + e.Code + ": " + e.Detail
	}
	return "extsub: " + e.Code
}

// Is matches any *Error with the same code.
func (e *Error) Is(target error) bool {
	var t *Error
	return errors.As(target, &t) && t.Code == e.Code
}

// Sentinels for errors.Is.
var (
	ErrBadLength  = &Error{Code: CodeBadLength}
	ErrBadInteger = &Error{Code: CodeBadInteger}
	ErrBadValue   = &Error{Code: CodeBadValue}
	ErrBadOrder   = &Error{Code: CodeBadOrder}
	ErrBadVersion = &Error{Code: CodeBadVersion}
	ErrAuthFailed = &Error{Code: CodeAuthFailed}
)

func fail(code, detail string) error { return &Error{Code: code, Detail: detail} }

// Code returns the vector code of err: an extsub code, a core/cbor code, or
// "" for nil and foreign errors.
func Code(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return cbor.ErrorCode(err)
}
