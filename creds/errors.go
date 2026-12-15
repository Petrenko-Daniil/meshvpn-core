package creds

import "errors"

// Error is a derivation failure with a stable code from spec/vectors/creds.
type Error struct {
	Code string
}

func (e *Error) Error() string { return "creds: " + e.Code }

// Errors returned by this package. Code(err) gives their vector code.
var (
	ErrBadLength       = &Error{Code: "bad_length"}       // a fixed-size input has the wrong length
	ErrBadInteger      = &Error{Code: "bad_integer"}      // an integer does not fit in int64
	ErrUnknownProtocol = &Error{Code: "unknown_protocol"} // protocol name is not known
	ErrUnknownMethod   = &Error{Code: "unknown_method"}   // SS-2022 method unknown, or a method given for a protocol without methods
	ErrBadTag          = &Error{Code: "bad_tag"}          // inbound tag is not 1..64 chars of [A-Za-z0-9._-]
	ErrBadPrefix       = &Error{Code: "bad_prefix"}       // AWG pool is not an IPv4 /16 plus an IPv6 /64
	ErrBadAddr         = &Error{Code: "bad_addr"}         // pinned IPv4 outside the pool or reserved
	ErrPoolExhausted   = &Error{Code: "pool_exhausted"}   // no free IPv4 left in the pool
)

// Code returns the vector error code of err, or "" if err is nil or not a
// creds error.
func Code(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}
