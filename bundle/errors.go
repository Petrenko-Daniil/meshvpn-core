package bundle

import (
	"errors"

	"meshvpn.local/core/cbor"
)

// Verification result codes of README §6. Decoding errors carry the codes of
// core/cbor (see Code).
const (
	CodeBadVersion         = "bad_version"
	CodeBadLength          = "bad_length"
	CodeBadValue           = "bad_value"
	CodeBadFields          = "bad_fields"
	CodeWrongNetwork       = "wrong_network"
	CodeWrongAudience      = "wrong_audience"
	CodeBadChain           = "bad_chain"
	CodeBadChainHead       = "bad_chain_head"
	CodeBadSignature       = "bad_signature"
	CodeUnauthorizedIssuer = "unauthorized_issuer"
	CodeExpired            = "expired"
	CodeBadOp              = "bad_op"
	CodeOpsOrder           = "ops_order"
	CodeBadSnapshot        = "bad_snapshot"
	CodeBadOrder           = "bad_order"
	CodeDuplicateRef       = "duplicate_ref"
	CodeEntryNotInBucket   = "entry_not_in_bucket"
	CodeUnknownRef         = "unknown_ref"
	CodeBadPath            = "bad_path"
	CodeCredsOpenFailed    = "creds_open_failed" //nolint:gosec // error code constant, not a credential
	CodeBadCreds           = "bad_creds"
	CodeViewOpenFailed     = "view_open_failed"
	CodeBadView            = "bad_view"
	CodeNodeKeyOpenFailed  = "node_key_open_failed"
	CodeBadNodeKey         = "bad_node_key"
	CodeBadNodeSlots       = "bad_node_slots"
	// CodeNodeExtCredsOpenFailed and CodeBadNodeExtCreds are the README
	// §6.5 codes (ADR-0032).
	CodeNodeExtCredsOpenFailed = "node_ext_creds_open_failed" //nolint:gosec // error code constant, not a credential
	CodeBadNodeExtCreds        = "bad_node_ext_creds"         //nolint:gosec // error code constant, not a credential
	CodeStaleChain             = "stale_chain"
	CodeChainDiverged          = "chain_diverged"
	CodeRollback               = "rollback"
	CodeSeqConflict            = "seq_conflict"
)

// Chain detail codes of README §6 step 4 that core/chain does not produce.
const (
	ChainEmpty           = "empty"
	ChainGenesisMismatch = "genesis_mismatch"
	ChainNotLinear       = "not_linear"
	ChainInvalidPin      = "invalid_pin"
)

// Error is a verification failure with a stable code of README §6. For
// CodeBadChain, ChainCode is the detail code (ChainEmpty, ChainGenesisMismatch,
// ChainNotLinear, or the core/chain or core/cbor code of the first bad AUM).
type Error struct {
	Code      string
	ChainCode string
	Detail    string
}

func (e *Error) Error() string {
	s := "bundle: " + e.Code
	if e.ChainCode != "" {
		s += " (" + e.ChainCode + ")"
	}
	if e.Detail != "" {
		s += ": " + e.Detail
	}
	return s
}

func fail(code string) error { return &Error{Code: code} }

func failf(code, detail string) error { return &Error{Code: code, Detail: detail} }

// Code returns the vector code of err: a bundle code, a core/cbor decoding
// code, or "" if err is nil or neither.
func Code(err error) string {
	if err == nil {
		return ""
	}
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return cbor.ErrorCode(err)
}

// ChainCode returns the bad_chain detail code of err, or "".
func ChainCode(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.ChainCode
	}
	return ""
}
