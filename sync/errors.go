package sync

import (
	"errors"
	"fmt"

	"meshvpn.local/core/cbor"
)

// HTTP status codes used by authority endpoints (spec/proto/authority/README.md §6.3).
const (
	HTTPStatusOK                   = 200
	HTTPStatusBadRequest           = 400
	HTTPStatusUnauthorized         = 401
	HTTPStatusForbidden            = 403
	HTTPStatusNotFound             = 404
	HTTPStatusPayloadTooLarge      = 413
	HTTPStatusUnsupportedMediaType = 415
	HTTPStatusUnprocessableEntity  = 422
	HTTPStatusTooManyRequests      = 429
	HTTPStatusServiceUnavailable   = 503
)

// Error codes defined by spec/proto/authority/README.md §3, §5, §6.3.
const (
	CodeBadCBOR              = "bad_cbor"
	CodeNonCanonicalRecord   = "non_canonical_record"
	CodeMissingField         = "missing_field"
	CodeBadVersion           = "bad_version"
	CodeBadLength            = "bad_length"
	CodeBadValue             = "bad_value"
	CodeBadFields            = "bad_fields"
	CodeBadOrder             = "bad_order"
	CodeWrongNetwork         = "wrong_network"
	CodeBadOp                = "bad_op"
	CodeBadFormat            = "bad_format"
	CodeUnauthorized         = "unauthorized"
	CodePopRequired          = "pop_required"
	CodePopExpired           = "pop_expired"
	CodePopInvalid           = "pop_invalid"
	CodeForbidden            = "forbidden"
	CodeDeviceRevoked        = "device_revoked"
	CodeAccessDisabled       = "access_disabled"
	CodeNotFound             = "not_found"
	CodePayloadTooLarge      = "payload_too_large"
	CodeUnsupportedMediaType = "unsupported_media_type"
	CodeRejected             = "rejected"
	CodeRateLimited          = "rate_limited"
	CodeUnavailable          = "unavailable"
	CodeBadInteger           = "bad_integer"
	CodeEmptyBucket          = "empty_bucket"
	CodeEmptyFrontier        = "empty_frontier"
	CodeUnknownAuthor        = "unknown_author"
	CodeBadSignature         = "bad_signature"
	CodeNoCopies             = "no_copies"
)

// Error is a protocol or validation failure with a stable spec error code.
type Error struct {
	Code       string
	Detail     string
	HTTPStatus int
	RetryAfter int // seconds, set when Code == CodeRateLimited
}

func (e *Error) Error() string {
	if e.Detail != "" {
		return fmt.Sprintf("sync: %s: %s", e.Code, e.Detail)
	}
	return "sync: " + e.Code
}

// Is allows errors.Is matching against sentinel *Error values by Code.
func (e *Error) Is(target error) bool {
	var t *Error
	return errors.As(target, &t) && t.Code == e.Code
}

func fail(code string, status int, detail string) error {
	return &Error{Code: code, HTTPStatus: status, Detail: detail}
}

// Sentinels for common validation and protocol errors.
var (
	ErrMissingField       = &Error{Code: CodeMissingField, HTTPStatus: HTTPStatusBadRequest}
	ErrNonCanonicalRecord = &Error{Code: CodeNonCanonicalRecord, HTTPStatus: HTTPStatusBadRequest}
	ErrBadVersion         = &Error{Code: CodeBadVersion, HTTPStatus: HTTPStatusBadRequest}
	ErrBadLength          = &Error{Code: CodeBadLength, HTTPStatus: HTTPStatusBadRequest}
	ErrBadValue           = &Error{Code: CodeBadValue, HTTPStatus: HTTPStatusBadRequest}
	ErrBadFields          = &Error{Code: CodeBadFields, HTTPStatus: HTTPStatusBadRequest}
	ErrBadOrder           = &Error{Code: CodeBadOrder, HTTPStatus: HTTPStatusBadRequest}
	ErrWrongNetwork       = &Error{Code: CodeWrongNetwork, HTTPStatus: HTTPStatusBadRequest}
	ErrBadOp              = &Error{Code: CodeBadOp, HTTPStatus: HTTPStatusBadRequest}
	ErrUnauthorized       = &Error{Code: CodeUnauthorized, HTTPStatus: HTTPStatusUnauthorized}
	ErrPopRequired        = &Error{Code: CodePopRequired, HTTPStatus: HTTPStatusUnauthorized}
	ErrPopExpired         = &Error{Code: CodePopExpired, HTTPStatus: HTTPStatusUnauthorized}
	ErrPopInvalid         = &Error{Code: CodePopInvalid, HTTPStatus: HTTPStatusUnauthorized}
	ErrForbidden          = &Error{Code: CodeForbidden, HTTPStatus: HTTPStatusForbidden}
	// ErrDeviceRevoked and ErrAccessDisabled are answered only to a device
	// that has proven possession of its key (spec/proto/authority §4.4).
	ErrDeviceRevoked   = &Error{Code: CodeDeviceRevoked, HTTPStatus: HTTPStatusForbidden}
	ErrAccessDisabled  = &Error{Code: CodeAccessDisabled, HTTPStatus: HTTPStatusForbidden}
	ErrNotFound        = &Error{Code: CodeNotFound, HTTPStatus: HTTPStatusNotFound}
	ErrPayloadTooLarge = &Error{Code: CodePayloadTooLarge, HTTPStatus: HTTPStatusPayloadTooLarge}
	ErrRejected        = &Error{Code: CodeRejected, HTTPStatus: HTTPStatusUnprocessableEntity}
	ErrRateLimited     = &Error{Code: CodeRateLimited, HTTPStatus: HTTPStatusTooManyRequests}
	ErrUnavailable     = &Error{Code: CodeUnavailable, HTTPStatus: HTTPStatusServiceUnavailable}
	ErrBadInteger      = &Error{Code: CodeBadInteger, HTTPStatus: HTTPStatusBadRequest}
	ErrEmptyBucket     = &Error{Code: CodeEmptyBucket, HTTPStatus: HTTPStatusBadRequest}
	ErrEmptyFrontier   = &Error{Code: CodeEmptyFrontier, HTTPStatus: HTTPStatusBadRequest}
	ErrUnknownAuthor   = &Error{Code: CodeUnknownAuthor, HTTPStatus: HTTPStatusUnprocessableEntity}
	ErrBadSignature    = &Error{Code: CodeBadSignature, HTTPStatus: HTTPStatusUnprocessableEntity}
	ErrNoCopies        = &Error{Code: CodeNoCopies, HTTPStatus: HTTPStatusBadRequest}
)

// Code returns the stable spec error code of err (a sync code, a core/cbor
// code, or "" if err is nil or has neither).
func Code(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return cbor.ErrorCode(err)
}

// HTTPStatusOf returns the HTTP status associated with err, defaulting to
// HTTPStatusBadRequest for cbor errors and HTTPStatusServiceUnavailable otherwise.
func HTTPStatusOf(err error) int {
	var e *Error
	if errors.As(err, &e) && e.HTTPStatus != 0 {
		return e.HTTPStatus
	}
	if cbor.ErrorCode(err) != "" {
		return HTTPStatusBadRequest
	}
	return HTTPStatusServiceUnavailable
}
