package chain

import (
	"errors"

	"meshvpn.local/core/cbor"
)

// Error is a validation failure of an AUM with a stable code from
// CONTROL_PLANE §3.5 (as in spec/vectors/chain).
type Error struct {
	Code string
}

func (e *Error) Error() string { return "chain: " + e.Code }

// Validation errors, in the order of the checks of §3.5. Decoding errors are
// *cbor.Error values with the codes of core/cbor.
var (
	ErrBadVersion         = &Error{Code: "bad_version"}
	ErrBadKind            = &Error{Code: "bad_kind"}
	ErrBadFields          = &Error{Code: "bad_fields"}
	ErrBadLength          = &Error{Code: "bad_length"}
	ErrBadValue           = &Error{Code: "bad_value"}
	ErrUnsupportedKeyType = &Error{Code: "unsupported_key_type"}
	ErrKeyNotAdmissible   = &Error{Code: "key_not_admissible"}
	ErrBadGenesis         = &Error{Code: "bad_genesis"}
	ErrBadPrev            = &Error{Code: "bad_prev"}
	ErrBadSignature       = &Error{Code: "bad_signature"}
	ErrInsufficientWeight = &Error{Code: "insufficient_weight"}
	ErrDuplicateKey       = &Error{Code: "duplicate_key"}
	ErrKeyRevoked         = &Error{Code: "key_revoked"}
	ErrAlreadyRevoked     = &Error{Code: "already_revoked"}
	ErrUnknownKey         = &Error{Code: "unknown_key"}
	ErrBadCheckpoint      = &Error{Code: "bad_checkpoint"}
	ErrUnmanageable       = &Error{Code: "unmanageable"}
)

// Code returns the vector error code of err: a chain code, a core/cbor
// decoding code, or "" if err is nil or neither.
func Code(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return cbor.ErrorCode(err)
}
