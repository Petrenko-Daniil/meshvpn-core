package sync

import (
	"bytes"
	"math"

	"meshvpn.local/core/cbor"
)

// ProtocolVersion is the v1 wire protocol version.
const ProtocolVersion uint8 = 1

// Control-plane endpoint paths (spec/proto/authority/README.md §4).
const (
	PathSubmitOp           = "/v1/ops"
	PathSyncDigest         = "/v1/sync/digest"
	PathSyncOps            = "/v1/sync/ops"
	PathGetBundle          = "/v1/bundle"
	PathGetBundleChallenge = "/v1/bundle/challenge"
	PathGetSubscription    = "/v1/sub"
	PathHealth             = "/v1/health"
)

// SubmitOpResponse status values.
const (
	SubmitAccepted  uint8 = 1
	SubmitDuplicate uint8 = 2
	SubmitRejected  uint8 = 3
	SubmitStored    uint8 = 4
)

// SyncDigestRequest mode values.
const (
	DigestSummary uint8 = 1
	DigestBuckets uint8 = 2
	DigestHashes  uint8 = 3
	DigestChain   uint8 = 4
)

// Audience kind values.
const (
	AudienceDevice uint8 = 1
	AudienceNode   uint8 = 2
)

// GetBundleResponse status values.
const (
	BundleOK          uint8 = 1
	BundleNotModified uint8 = 2
	BundleStale       uint8 = 3
)

// SubmitOpRequest is the request payload of POST /v1/ops.
type SubmitOpRequest struct {
	Version   uint8        `cbor:"1,keyasint"`
	NetworkID []byte       `cbor:"2,keyasint"`
	Op        []byte       `cbor:"3,keyasint"`
	AUMs      [][]byte     `cbor:"4,keyasint,omitempty"`
	Unknown   cbor.Unknown `cbor:"-"`
}

// SubmitOpResponse is the response payload of POST /v1/ops.
type SubmitOpResponse struct {
	Version uint8        `cbor:"1,keyasint"`
	Status  uint8        `cbor:"2,keyasint"`
	OpHash  []byte       `cbor:"3,keyasint"`
	Reason  string       `cbor:"4,keyasint,omitempty"`
	Unknown cbor.Unknown `cbor:"-"`
}

// SyncDigestRequest is the request payload of POST /v1/sync/digest.
type SyncDigestRequest struct { //nolint:revive // spec wire record name
	Version   uint8        `cbor:"1,keyasint"`
	NetworkID []byte       `cbor:"2,keyasint"`
	Mode      uint8        `cbor:"3,keyasint"`
	Prefix    []byte       `cbor:"4,keyasint,omitempty"`
	Cursor    []byte       `cbor:"5,keyasint,omitempty"`
	Limit     uint32       `cbor:"6,keyasint,omitempty"`
	Unknown   cbor.Unknown `cbor:"-"`
}

// SyncDigestResponse is the response payload of POST /v1/sync/digest.
type SyncDigestResponse struct { //nolint:revive // spec wire record name
	Version         uint8              `cbor:"1,keyasint"`
	NetworkID       []byte             `cbor:"2,keyasint"`
	ChainHead       []byte             `cbor:"3,keyasint"`
	ChainTreeDigest []byte             `cbor:"4,keyasint"`
	OpsDigest       []byte             `cbor:"5,keyasint"`
	OpCount         uint64             `cbor:"6,keyasint"`
	StateDigest     []byte             `cbor:"7,keyasint,omitempty"`
	Authors         []AuthorFrontier   `cbor:"8,keyasint,omitempty"`
	Buckets         []BucketDigest     `cbor:"9,keyasint,omitempty"`
	Hashes          []OpDigestEntry    `cbor:"10,keyasint,omitempty"`
	ChainEntries    []ChainDigestEntry `cbor:"11,keyasint,omitempty"`
	NextCursor      []byte             `cbor:"12,keyasint,omitempty"`
	Unknown         cbor.Unknown       `cbor:"-"`
}

// AuthorFrontier summarizes one author incarnation's ops on an authority.
type AuthorFrontier struct {
	Key           []byte       `cbor:"1,keyasint"`
	Incarnation   uint64       `cbor:"2,keyasint"`
	ContiguousSeq uint64       `cbor:"3,keyasint"`
	MaxSeq        uint64       `cbor:"4,keyasint"`
	MaxHLC        uint64       `cbor:"5,keyasint"`
	FrontierHash  []byte       `cbor:"6,keyasint"`
	Unknown       cbor.Unknown `cbor:"-"`
}

// BucketDigest summarizes ops whose op_hash begins with Prefix.
type BucketDigest struct {
	Prefix  []byte       `cbor:"1,keyasint"`
	Count   uint64       `cbor:"2,keyasint"`
	Hash    []byte       `cbor:"3,keyasint"`
	Unknown cbor.Unknown `cbor:"-"`
}

// ChainDigestEntry summarizes one accepted AUM and its normalized signatures.
type ChainDigestEntry struct {
	AUMHash  []byte       `cbor:"1,keyasint"`
	SigsHash []byte       `cbor:"2,keyasint"`
	Unknown  cbor.Unknown `cbor:"-"`
}

// OpDigestEntry summarizes one op and the digest of its stored signature copies.
type OpDigestEntry struct {
	OpHash     []byte       `cbor:"1,keyasint"`
	CopiesHash []byte       `cbor:"2,keyasint"`
	Unknown    cbor.Unknown `cbor:"-"`
}

// SyncOpsRequest is the request payload of POST /v1/sync/ops.
type SyncOpsRequest struct { //nolint:revive // spec wire record name
	Version   uint8         `cbor:"1,keyasint"`
	NetworkID []byte        `cbor:"2,keyasint"`
	AUMIDs    [][]byte      `cbor:"3,keyasint,omitempty"`
	OpIDs     [][]byte      `cbor:"4,keyasint,omitempty"`
	Ranges    []AuthorRange `cbor:"5,keyasint,omitempty"`
	MaxOps    uint32        `cbor:"6,keyasint,omitempty"`
	MaxBytes  uint32        `cbor:"7,keyasint,omitempty"`
	Cursor    []byte        `cbor:"8,keyasint,omitempty"`
	Unknown   cbor.Unknown  `cbor:"-"`
}

// AuthorRange requests ops for (Key, Incarnation) with Seq > AfterSeq.
type AuthorRange struct {
	Key         []byte       `cbor:"1,keyasint"`
	Incarnation uint64       `cbor:"2,keyasint"`
	AfterSeq    uint64       `cbor:"3,keyasint"`
	Unknown     cbor.Unknown `cbor:"-"`
}

// SyncOpsResponse is the response payload of POST /v1/sync/ops.
type SyncOpsResponse struct { //nolint:revive // spec wire record name
	Version    uint8        `cbor:"1,keyasint"`
	NetworkID  []byte       `cbor:"2,keyasint"`
	AUMs       [][]byte     `cbor:"3,keyasint,omitempty"`
	Ops        [][]byte     `cbor:"4,keyasint,omitempty"`
	MissingIDs [][]byte     `cbor:"5,keyasint,omitempty"`
	NextCursor []byte       `cbor:"6,keyasint,omitempty"`
	Unknown    cbor.Unknown `cbor:"-"`
}

// GetBundleRequest is the request payload of POST /v1/bundle.
type GetBundleRequest struct {
	Version         uint8        `cbor:"1,keyasint"`
	NetworkID       []byte       `cbor:"2,keyasint"`
	Audience        Audience     `cbor:"3,keyasint"`
	KnownSeq        uint64       `cbor:"4,keyasint,omitempty"`
	KnownBundleHash []byte       `cbor:"5,keyasint,omitempty"`
	KnownChainHead  []byte       `cbor:"6,keyasint,omitempty"`
	KnownOpsDigest  []byte       `cbor:"7,keyasint,omitempty"`
	KnownOpCount    uint64       `cbor:"8,keyasint,omitempty"`
	Pop             *BundlePop   `cbor:"9,keyasint,omitempty"`
	Unknown         cbor.Unknown `cbor:"-"`
}

// BundlePop carries a device's single-use X25519 proof of possession for
// GetBundle (ADR-0036, spec/proto/authority/README.md §4.4, §5.4.1).
type BundlePop struct {
	ChallengeID []byte       `cbor:"1,keyasint"`
	Proof       []byte       `cbor:"2,keyasint"`
	Unknown     cbor.Unknown `cbor:"-"`
}

// Audience identifies the recipient of a NetworkBundle.
type Audience struct {
	Kind    uint8        `cbor:"1,keyasint"`
	ID      []byte       `cbor:"2,keyasint"`
	Unknown cbor.Unknown `cbor:"-"`
}

// GetBundleResponse is the response payload of POST /v1/bundle.
type GetBundleResponse struct {
	Version   uint8        `cbor:"1,keyasint"`
	Status    uint8        `cbor:"2,keyasint"`
	ChainHead []byte       `cbor:"3,keyasint"`
	OpsDigest []byte       `cbor:"4,keyasint"`
	Bundle    []byte       `cbor:"5,keyasint,omitempty"`
	Seq       uint64       `cbor:"6,keyasint,omitempty"`
	Unknown   cbor.Unknown `cbor:"-"`
}

// GetBundleChallengeRequest is the request payload of POST /v1/bundle/challenge.
type GetBundleChallengeRequest struct {
	Version   uint8        `cbor:"1,keyasint"`
	NetworkID []byte       `cbor:"2,keyasint"`
	DeviceID  []byte       `cbor:"3,keyasint"`
	Unknown   cbor.Unknown `cbor:"-"`
}

// GetBundleChallengeResponse is the response payload of POST /v1/bundle/challenge.
type GetBundleChallengeResponse struct {
	Version     uint8        `cbor:"1,keyasint"`
	ChallengeID []byte       `cbor:"2,keyasint"`
	Box         []byte       `cbor:"3,keyasint"`
	ExpiresAt   uint64       `cbor:"4,keyasint"`
	Unknown     cbor.Unknown `cbor:"-"`
}

// HealthResponse is the response payload of GET /v1/health.
type HealthResponse struct {
	Version     uint8        `cbor:"1,keyasint"`
	OK          bool         `cbor:"2,keyasint"`
	NetworkID   []byte       `cbor:"3,keyasint,omitempty"`
	AuthorityID []byte       `cbor:"4,keyasint,omitempty"`
	TimeHLC     uint64       `cbor:"5,keyasint,omitempty"`
	ChainHead   []byte       `cbor:"6,keyasint,omitempty"`
	OpsDigest   []byte       `cbor:"7,keyasint,omitempty"`
	ProtoMin    uint16       `cbor:"8,keyasint,omitempty"`
	ProtoMax    uint16       `cbor:"9,keyasint,omitempty"`
	Unknown     cbor.Unknown `cbor:"-"`
}

// ErrorResponse is returned on HTTP 4xx/5xx by CBOR endpoints.
type ErrorResponse struct {
	Version uint8        `cbor:"1,keyasint"`
	Code    string       `cbor:"2,keyasint"`
	Message string       `cbor:"3,keyasint,omitempty"`
	Detail  string       `cbor:"4,keyasint,omitempty"`
	Unknown cbor.Unknown `cbor:"-"`
}

// CBOR methods for nested record types keep unknown fields intact.

// MarshalCBOR implements cbor.Marshaler.
func (a AuthorFrontier) MarshalCBOR() ([]byte, error) {
	type plain AuthorFrontier
	return cbor.MarshalRecord(plain(a))
}

// UnmarshalCBOR implements cbor.Unmarshaler.
func (a *AuthorFrontier) UnmarshalCBOR(b []byte) error {
	type plain AuthorFrontier
	return cbor.UnmarshalRecord(b, (*plain)(a))
}

// MarshalCBOR implements cbor.Marshaler.
func (b BucketDigest) MarshalCBOR() ([]byte, error) {
	type plain BucketDigest
	return cbor.MarshalRecord(plain(b))
}

// UnmarshalCBOR implements cbor.Unmarshaler.
func (b *BucketDigest) UnmarshalCBOR(raw []byte) error {
	type plain BucketDigest
	return cbor.UnmarshalRecord(raw, (*plain)(b))
}

// MarshalCBOR implements cbor.Marshaler.
func (c ChainDigestEntry) MarshalCBOR() ([]byte, error) {
	type plain ChainDigestEntry
	return cbor.MarshalRecord(plain(c))
}

// UnmarshalCBOR implements cbor.Unmarshaler.
func (c *ChainDigestEntry) UnmarshalCBOR(b []byte) error {
	type plain ChainDigestEntry
	return cbor.UnmarshalRecord(b, (*plain)(c))
}

// MarshalCBOR implements cbor.Marshaler.
func (o OpDigestEntry) MarshalCBOR() ([]byte, error) {
	type plain OpDigestEntry
	return cbor.MarshalRecord(plain(o))
}

// UnmarshalCBOR implements cbor.Unmarshaler.
func (o *OpDigestEntry) UnmarshalCBOR(b []byte) error {
	type plain OpDigestEntry
	return cbor.UnmarshalRecord(b, (*plain)(o))
}

// MarshalCBOR implements cbor.Marshaler.
func (r AuthorRange) MarshalCBOR() ([]byte, error) {
	type plain AuthorRange
	return cbor.MarshalRecord(plain(r))
}

// UnmarshalCBOR implements cbor.Unmarshaler.
func (r *AuthorRange) UnmarshalCBOR(b []byte) error {
	type plain AuthorRange
	return cbor.UnmarshalRecord(b, (*plain)(r))
}

// MarshalCBOR implements cbor.Marshaler.
func (a Audience) MarshalCBOR() ([]byte, error) {
	type plain Audience
	return cbor.MarshalRecord(plain(a))
}

// UnmarshalCBOR implements cbor.Unmarshaler.
func (a *Audience) UnmarshalCBOR(b []byte) error {
	type plain Audience
	return cbor.UnmarshalRecord(b, (*plain)(a))
}

// MarshalCBOR implements cbor.Marshaler.
func (p BundlePop) MarshalCBOR() ([]byte, error) {
	type plain BundlePop
	return cbor.MarshalRecord(plain(p))
}

// UnmarshalCBOR implements cbor.Unmarshaler.
func (p *BundlePop) UnmarshalCBOR(b []byte) error {
	type plain BundlePop
	return cbor.UnmarshalRecord(b, (*plain)(p))
}

// Encode methods validate and marshal each record in canonical CBOR.

// Encode validates and marshals r as canonical CBOR.
func (r *SubmitOpRequest) Encode() ([]byte, error) {
	return encodeRecord(r, r.validateSemantic)
}

// Encode validates and marshals r as canonical CBOR.
func (r *SubmitOpResponse) Encode() ([]byte, error) {
	return encodeRecord(r, r.validateSemantic)
}

// Encode validates and marshals r as canonical CBOR.
func (r *SyncDigestRequest) Encode() ([]byte, error) {
	return encodeRecord(r, r.validateSemantic)
}

// Encode validates and marshals r as canonical CBOR.
func (r *SyncDigestResponse) Encode() ([]byte, error) {
	return encodeRecord(r, r.validateSemantic)
}

// Encode validates and marshals r as canonical CBOR.
func (r *SyncOpsRequest) Encode() ([]byte, error) {
	return encodeRecord(r, r.validateSemantic)
}

// Encode validates and marshals r as canonical CBOR.
func (r *SyncOpsResponse) Encode() ([]byte, error) {
	return encodeRecord(r, r.validateSemantic)
}

// Encode validates and marshals r as canonical CBOR.
func (r *GetBundleRequest) Encode() ([]byte, error) {
	return encodeRecord(r, r.validateSemantic)
}

// Encode validates and marshals r as canonical CBOR.
func (r *GetBundleResponse) Encode() ([]byte, error) {
	return encodeRecord(r, r.validateSemantic)
}

// Encode validates and marshals r as canonical CBOR.
func (r *GetBundleChallengeRequest) Encode() ([]byte, error) {
	return encodeRecord(r, r.validateSemantic)
}

// Encode validates and marshals r as canonical CBOR.
func (r *GetBundleChallengeResponse) Encode() ([]byte, error) {
	return encodeRecord(r, r.validateSemantic)
}

// Encode validates and marshals r as canonical CBOR.
func (r *HealthResponse) Encode() ([]byte, error) {
	return encodeRecord(r, r.validateSemantic)
}

// Encode validates and marshals r as canonical CBOR.
func (r *ErrorResponse) Encode() ([]byte, error) {
	return encodeRecord(r, r.validateSemantic)
}

func encodeRecord(v any, validate func() error) ([]byte, error) {
	if err := validate(); err != nil {
		return nil, err
	}
	return cbor.Marshal(v)
}

// Decode functions parse canonical CBOR and enforce §3 validation order.

// DecodeSubmitOpRequest decodes and validates a canonical CBOR SubmitOpRequest.
func DecodeSubmitOpRequest(raw []byte) (*SubmitOpRequest, error) {
	var out SubmitOpRequest
	if err := decodeRecord(raw, "SubmitOpRequest", &out, out.validateSemantic); err != nil {
		return nil, err
	}
	return &out, nil
}

// DecodeSubmitOpResponse decodes and validates a canonical CBOR SubmitOpResponse.
func DecodeSubmitOpResponse(raw []byte) (*SubmitOpResponse, error) {
	var out SubmitOpResponse
	if err := decodeRecord(raw, "SubmitOpResponse", &out, out.validateSemantic); err != nil {
		return nil, err
	}
	return &out, nil
}

// DecodeSyncDigestRequest decodes and validates a canonical CBOR SyncDigestRequest.
func DecodeSyncDigestRequest(raw []byte) (*SyncDigestRequest, error) {
	var out SyncDigestRequest
	if err := decodeRecord(raw, "SyncDigestRequest", &out, out.validateSemantic); err != nil {
		return nil, err
	}
	return &out, nil
}

// DecodeSyncDigestResponse decodes and validates a canonical CBOR SyncDigestResponse.
func DecodeSyncDigestResponse(raw []byte) (*SyncDigestResponse, error) {
	var out SyncDigestResponse
	if err := decodeRecord(raw, "SyncDigestResponse", &out, out.validateSemantic); err != nil {
		return nil, err
	}
	return &out, nil
}

// DecodeSyncOpsRequest decodes and validates a canonical CBOR SyncOpsRequest.
func DecodeSyncOpsRequest(raw []byte) (*SyncOpsRequest, error) {
	var out SyncOpsRequest
	if err := decodeRecord(raw, "SyncOpsRequest", &out, out.validateSemantic); err != nil {
		return nil, err
	}
	return &out, nil
}

// DecodeSyncOpsResponse decodes and validates a canonical CBOR SyncOpsResponse.
func DecodeSyncOpsResponse(raw []byte) (*SyncOpsResponse, error) {
	var out SyncOpsResponse
	if err := decodeRecord(raw, "SyncOpsResponse", &out, out.validateSemantic); err != nil {
		return nil, err
	}
	return &out, nil
}

// DecodeGetBundleRequest decodes and validates a canonical CBOR GetBundleRequest.
func DecodeGetBundleRequest(raw []byte) (*GetBundleRequest, error) {
	var out GetBundleRequest
	if err := decodeRecord(raw, "GetBundleRequest", &out, out.validateSemantic); err != nil {
		return nil, err
	}
	return &out, nil
}

// DecodeGetBundleResponse decodes and validates a canonical CBOR GetBundleResponse.
func DecodeGetBundleResponse(raw []byte) (*GetBundleResponse, error) {
	var out GetBundleResponse
	if err := decodeRecord(raw, "GetBundleResponse", &out, out.validateSemantic); err != nil {
		return nil, err
	}
	return &out, nil
}

// DecodeGetBundleChallengeRequest decodes and validates a canonical CBOR GetBundleChallengeRequest.
func DecodeGetBundleChallengeRequest(raw []byte) (*GetBundleChallengeRequest, error) {
	var out GetBundleChallengeRequest
	if err := decodeRecord(raw, "GetBundleChallengeRequest", &out, out.validateSemantic); err != nil {
		return nil, err
	}
	return &out, nil
}

// DecodeGetBundleChallengeResponse decodes and validates a canonical CBOR GetBundleChallengeResponse.
func DecodeGetBundleChallengeResponse(raw []byte) (*GetBundleChallengeResponse, error) {
	var out GetBundleChallengeResponse
	if err := decodeRecord(raw, "GetBundleChallengeResponse", &out, out.validateSemantic); err != nil {
		return nil, err
	}
	return &out, nil
}

// DecodeHealthResponse decodes and validates a canonical CBOR HealthResponse.
func DecodeHealthResponse(raw []byte) (*HealthResponse, error) {
	var out HealthResponse
	if err := decodeRecord(raw, "HealthResponse", &out, out.validateSemantic); err != nil {
		return nil, err
	}
	return &out, nil
}

// DecodeErrorResponse decodes and validates a canonical CBOR ErrorResponse.
func DecodeErrorResponse(raw []byte) (*ErrorResponse, error) {
	var out ErrorResponse
	if err := decodeRecord(raw, "ErrorResponse", &out, out.validateSemantic); err != nil {
		return nil, err
	}
	return &out, nil
}

func decodeRecord(raw []byte, schemaName string, dst any, validate func() error) error {
	if err := cbor.Validate(raw); err != nil {
		return err
	}
	var generic any
	if err := cbor.Unmarshal(raw, &generic); err != nil {
		return err
	}
	if err := checkRecord(schemaName, generic); err != nil {
		return err
	}
	if err := cbor.Unmarshal(raw, dst); err != nil {
		return err
	}
	return validate()
}

// Generic schema validation (matches spec/proto/authority/README.md §3 order).

type fieldKind uint8

const (
	fkU8 fieldKind = iota
	fkU16
	fkU32
	fkU64
	fkBool
	fkBytes
	fkText
	fkAuthorFrontier
	fkBucketDigest
	fkChainDigestEntry
	fkOpDigestEntry
	fkAuthorRange
	fkAudience
	fkBundlePop
)

type fieldRule struct {
	num   uint64
	kind  fieldKind
	slice bool
	req   bool
}

var wireSchemas = map[string][]fieldRule{
	"SubmitOpRequest": {
		{1, fkU8, false, true},
		{2, fkBytes, false, true},
		{3, fkBytes, false, true},
		{4, fkBytes, true, false},
	},
	"SubmitOpResponse": {
		{1, fkU8, false, true},
		{2, fkU8, false, true},
		{3, fkBytes, false, true},
		{4, fkText, false, false},
	},
	"SyncDigestRequest": {
		{1, fkU8, false, true},
		{2, fkBytes, false, true},
		{3, fkU8, false, true},
		{4, fkBytes, false, false},
		{5, fkBytes, false, false},
		{6, fkU32, false, false},
	},
	"SyncDigestResponse": {
		{1, fkU8, false, true},
		{2, fkBytes, false, true},
		{3, fkBytes, false, true},
		{4, fkBytes, false, true},
		{5, fkBytes, false, true},
		{6, fkU64, false, true},
		{7, fkBytes, false, false},
		{8, fkAuthorFrontier, true, false},
		{9, fkBucketDigest, true, false},
		{10, fkOpDigestEntry, true, false},
		{11, fkChainDigestEntry, true, false},
		{12, fkBytes, false, false},
	},
	"AuthorFrontier": {
		{1, fkBytes, false, true},
		{2, fkU64, false, true},
		{3, fkU64, false, true},
		{4, fkU64, false, true},
		{5, fkU64, false, true},
		{6, fkBytes, false, true},
	},
	"BucketDigest": {
		{1, fkBytes, false, true},
		{2, fkU64, false, true},
		{3, fkBytes, false, true},
	},
	"ChainDigestEntry": {
		{1, fkBytes, false, true},
		{2, fkBytes, false, true},
	},
	"OpDigestEntry": {
		{1, fkBytes, false, true},
		{2, fkBytes, false, true},
	},
	"SyncOpsRequest": {
		{1, fkU8, false, true},
		{2, fkBytes, false, true},
		{3, fkBytes, true, false},
		{4, fkBytes, true, false},
		{5, fkAuthorRange, true, false},
		{6, fkU32, false, false},
		{7, fkU32, false, false},
		{8, fkBytes, false, false},
	},
	"AuthorRange": {
		{1, fkBytes, false, true},
		{2, fkU64, false, true},
		{3, fkU64, false, true},
	},
	"SyncOpsResponse": {
		{1, fkU8, false, true},
		{2, fkBytes, false, true},
		{3, fkBytes, true, false},
		{4, fkBytes, true, false},
		{5, fkBytes, true, false},
		{6, fkBytes, false, false},
	},
	"GetBundleRequest": {
		{1, fkU8, false, true},
		{2, fkBytes, false, true},
		{3, fkAudience, false, true},
		{4, fkU64, false, false},
		{5, fkBytes, false, false},
		{6, fkBytes, false, false},
		{7, fkBytes, false, false},
		{8, fkU64, false, false},
		{9, fkBundlePop, false, false},
	},
	"BundlePop": {
		{1, fkBytes, false, true},
		{2, fkBytes, false, true},
	},
	"Audience": {
		{1, fkU8, false, true},
		{2, fkBytes, false, true},
	},
	"GetBundleResponse": {
		{1, fkU8, false, true},
		{2, fkU8, false, true},
		{3, fkBytes, false, true},
		{4, fkBytes, false, true},
		{5, fkBytes, false, false},
		{6, fkU64, false, false},
	},
	"GetBundleChallengeRequest": {
		{1, fkU8, false, true},
		{2, fkBytes, false, true},
		{3, fkBytes, false, true},
	},
	"GetBundleChallengeResponse": {
		{1, fkU8, false, true},
		{2, fkBytes, false, true},
		{3, fkBytes, false, true},
		{4, fkU64, false, true},
	},
	"HealthResponse": {
		{1, fkU8, false, true},
		{2, fkBool, false, true},
		{3, fkBytes, false, false},
		{4, fkBytes, false, false},
		{5, fkU64, false, false},
		{6, fkBytes, false, false},
		{7, fkBytes, false, false},
		{8, fkU16, false, false},
		{9, fkU16, false, false},
	},
	"ErrorResponse": {
		{1, fkU8, false, true},
		{2, fkText, false, true},
		{3, fkText, false, false},
		{4, fkText, false, false},
	},
}

var nestedRecordName = map[fieldKind]string{
	fkAuthorFrontier:   "AuthorFrontier",
	fkBucketDigest:     "BucketDigest",
	fkChainDigestEntry: "ChainDigestEntry",
	fkOpDigestEntry:    "OpDigestEntry",
	fkAuthorRange:      "AuthorRange",
	fkAudience:         "Audience",
	fkBundlePop:        "BundlePop",
}

func checkRecord(name string, v any) error {
	rawMap, ok := v.(map[any]any)
	if !ok {
		return &cbor.Error{Code: cbor.CodeType, Offset: -1, Detail: name + " must be a map"}
	}
	m := make(map[uint64]any, len(rawMap))
	for k, val := range rawMap {
		num, isUint := k.(uint64)
		if !isUint {
			return &cbor.Error{Code: cbor.CodeRecordKey, Offset: -1, Detail: name + " has non-unsigned-integer key"}
		}
		m[num] = val
	}
	for _, f := range wireSchemas[name] {
		val, present := m[f.num]
		if !present {
			if f.req {
				return fail(CodeMissingField, HTTPStatusBadRequest, name+" missing required field")
			}
			continue
		}
		if val == nil {
			return fail(CodeNonCanonicalRecord, HTTPStatusBadRequest, name+" field is null")
		}
		if err := checkFieldValue(f, val); err != nil {
			return err
		}
		if !f.req && isEmptyOptional(val) {
			return fail(CodeNonCanonicalRecord, HTTPStatusBadRequest, name+" optional field is empty")
		}
	}
	return nil
}

func checkFieldValue(f fieldRule, val any) error {
	if f.slice {
		arr, ok := val.([]any)
		if !ok {
			return &cbor.Error{Code: cbor.CodeType, Offset: -1, Detail: "expected array"}
		}
		elemRule := fieldRule{kind: f.kind}
		for _, elem := range arr {
			if elem == nil {
				return fail(CodeNonCanonicalRecord, HTTPStatusBadRequest, "null array element")
			}
			if err := checkFieldValue(elemRule, elem); err != nil {
				return err
			}
		}
		return nil
	}
	switch f.kind {
	case fkU8:
		n, ok := val.(uint64)
		if !ok || n > math.MaxUint8 {
			return &cbor.Error{Code: cbor.CodeType, Offset: -1, Detail: "expected u8"}
		}
	case fkU16:
		n, ok := val.(uint64)
		if !ok || n > math.MaxUint16 {
			return &cbor.Error{Code: cbor.CodeType, Offset: -1, Detail: "expected u16"}
		}
	case fkU32:
		n, ok := val.(uint64)
		if !ok || n > math.MaxUint32 {
			return &cbor.Error{Code: cbor.CodeType, Offset: -1, Detail: "expected u32"}
		}
	case fkU64:
		if _, ok := val.(uint64); !ok {
			return &cbor.Error{Code: cbor.CodeType, Offset: -1, Detail: "expected u64"}
		}
	case fkBool:
		if _, ok := val.(bool); !ok {
			return &cbor.Error{Code: cbor.CodeType, Offset: -1, Detail: "expected bool"}
		}
	case fkBytes:
		if _, ok := val.([]byte); !ok {
			return &cbor.Error{Code: cbor.CodeType, Offset: -1, Detail: "expected bytes"}
		}
	case fkText:
		if _, ok := val.(string); !ok {
			return &cbor.Error{Code: cbor.CodeType, Offset: -1, Detail: "expected text"}
		}
	default:
		return checkRecord(nestedRecordName[f.kind], val)
	}
	return nil
}

func isEmptyOptional(v any) bool {
	switch x := v.(type) {
	case bool:
		return !x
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
	default:
		return false
	}
}

// Semantic validators (order: version -> lengths -> values -> fields -> order).

func check32(b []byte) bool { return len(b) == 32 }

func strictlyAscendingBytes(xs [][]byte) bool {
	for i := 1; i < len(xs); i++ {
		if bytes.Compare(xs[i-1], xs[i]) >= 0 {
			return false
		}
	}
	return true
}

func compareKeyInc(k1 []byte, i1 uint64, k2 []byte, i2 uint64) int {
	if c := bytes.Compare(k1, k2); c != 0 {
		return c
	}
	if i1 < i2 {
		return -1
	}
	if i1 > i2 {
		return 1
	}
	return 0
}

func (r *SubmitOpRequest) validateSemantic() error {
	if r.Version != ProtocolVersion {
		return ErrBadVersion
	}
	if !check32(r.NetworkID) || len(r.Op) == 0 {
		return ErrBadLength
	}
	for _, a := range r.AUMs {
		if len(a) == 0 {
			return ErrBadLength
		}
	}
	return nil
}

func (r *SubmitOpResponse) validateSemantic() error {
	if r.Version != ProtocolVersion {
		return ErrBadVersion
	}
	if !check32(r.OpHash) {
		return ErrBadLength
	}
	if r.Status < SubmitAccepted || r.Status > SubmitStored {
		return ErrBadValue
	}
	if (r.Status == SubmitRejected || r.Status == SubmitStored) != (r.Reason != "") {
		return ErrBadFields
	}
	return nil
}

func (r *SyncDigestRequest) validateSemantic() error {
	if r.Version != ProtocolVersion {
		return ErrBadVersion
	}
	if !check32(r.NetworkID) {
		return ErrBadLength
	}
	if r.Prefix != nil && (len(r.Prefix) < 1 || len(r.Prefix) > 4) {
		return ErrBadLength
	}
	if r.Mode < DigestSummary || r.Mode > DigestChain {
		return ErrBadValue
	}
	if len(r.Prefix) > 0 && r.Mode != DigestBuckets && r.Mode != DigestHashes {
		return ErrBadFields
	}
	return nil
}

func (r *SyncDigestResponse) validateSemantic() error {
	if r.Version != ProtocolVersion {
		return ErrBadVersion
	}
	if !check32(r.NetworkID) || !check32(r.ChainHead) || !check32(r.ChainTreeDigest) || !check32(r.OpsDigest) {
		return ErrBadLength
	}
	if r.StateDigest != nil && !check32(r.StateDigest) {
		return ErrBadLength
	}
	for _, a := range r.Authors {
		if !check32(a.Key) || !check32(a.FrontierHash) {
			return ErrBadLength
		}
	}
	for _, b := range r.Buckets {
		if len(b.Prefix) < 1 || len(b.Prefix) > 4 || !check32(b.Hash) {
			return ErrBadLength
		}
	}
	for _, h := range r.Hashes {
		if !check32(h.OpHash) || !check32(h.CopiesHash) {
			return ErrBadLength
		}
	}
	for _, ce := range r.ChainEntries {
		if !check32(ce.AUMHash) || !check32(ce.SigsHash) {
			return ErrBadLength
		}
	}
	for _, a := range r.Authors {
		if a.MaxSeq < a.ContiguousSeq ||
			a.Incarnation > math.MaxInt64 ||
			a.ContiguousSeq > math.MaxInt64 ||
			a.MaxSeq > math.MaxInt64 ||
			a.MaxHLC > math.MaxInt64 {
			return ErrBadValue
		}
	}
	for _, b := range r.Buckets {
		if b.Count < 1 {
			return ErrBadValue
		}
	}
	modes := 0
	if len(r.Authors) > 0 {
		modes++
	}
	if len(r.Buckets) > 0 {
		modes++
	}
	if len(r.Hashes) > 0 {
		modes++
	}
	if len(r.ChainEntries) > 0 {
		modes++
	}
	if modes > 1 {
		return ErrBadFields
	}
	for i := 1; i < len(r.Authors); i++ {
		if compareKeyInc(r.Authors[i-1].Key, r.Authors[i-1].Incarnation, r.Authors[i].Key, r.Authors[i].Incarnation) >= 0 {
			return ErrBadOrder
		}
	}
	for i := 1; i < len(r.Buckets); i++ {
		if bytes.Compare(r.Buckets[i-1].Prefix, r.Buckets[i].Prefix) >= 0 {
			return ErrBadOrder
		}
	}
	for i := 1; i < len(r.Hashes); i++ {
		if bytes.Compare(r.Hashes[i-1].OpHash, r.Hashes[i].OpHash) >= 0 {
			return ErrBadOrder
		}
	}
	for i := 1; i < len(r.ChainEntries); i++ {
		if bytes.Compare(r.ChainEntries[i-1].AUMHash, r.ChainEntries[i].AUMHash) >= 0 {
			return ErrBadOrder
		}
	}
	return nil
}

func (r *SyncOpsRequest) validateSemantic() error {
	if r.Version != ProtocolVersion {
		return ErrBadVersion
	}
	if !check32(r.NetworkID) {
		return ErrBadLength
	}
	for _, h := range r.AUMIDs {
		if !check32(h) {
			return ErrBadLength
		}
	}
	for _, h := range r.OpIDs {
		if !check32(h) {
			return ErrBadLength
		}
	}
	for _, ar := range r.Ranges {
		if !check32(ar.Key) {
			return ErrBadLength
		}
	}
	for _, ar := range r.Ranges {
		if ar.Incarnation > math.MaxInt64 || ar.AfterSeq > math.MaxInt64 {
			return ErrBadValue
		}
	}
	if len(r.AUMIDs) == 0 && len(r.OpIDs) == 0 && len(r.Ranges) == 0 && len(r.Cursor) == 0 {
		return ErrBadFields
	}
	if !strictlyAscendingBytes(r.AUMIDs) || !strictlyAscendingBytes(r.OpIDs) {
		return ErrBadOrder
	}
	for i := 1; i < len(r.Ranges); i++ {
		if compareKeyInc(r.Ranges[i-1].Key, r.Ranges[i-1].Incarnation, r.Ranges[i].Key, r.Ranges[i].Incarnation) >= 0 {
			return ErrBadOrder
		}
	}
	return nil
}

func (r *SyncOpsResponse) validateSemantic() error {
	if r.Version != ProtocolVersion {
		return ErrBadVersion
	}
	if !check32(r.NetworkID) {
		return ErrBadLength
	}
	for _, a := range r.AUMs {
		if len(a) == 0 {
			return ErrBadLength
		}
	}
	for _, o := range r.Ops {
		if len(o) == 0 {
			return ErrBadLength
		}
	}
	for _, h := range r.MissingIDs {
		if !check32(h) {
			return ErrBadLength
		}
	}
	if !strictlyAscendingBytes(r.MissingIDs) {
		return ErrBadOrder
	}
	return nil
}

func (r *GetBundleRequest) validateSemantic() error {
	if r.Version != ProtocolVersion {
		return ErrBadVersion
	}
	if !check32(r.NetworkID) || len(r.Audience.ID) < 1 || len(r.Audience.ID) > 64 {
		return ErrBadLength
	}
	for _, h := range [][]byte{r.KnownBundleHash, r.KnownChainHead, r.KnownOpsDigest} {
		if h != nil && !check32(h) {
			return ErrBadLength
		}
	}
	if r.Pop != nil && (len(r.Pop.ChallengeID) != 16 || len(r.Pop.Proof) != 32) {
		return ErrBadLength
	}
	if r.Audience.Kind != AudienceDevice && r.Audience.Kind != AudienceNode {
		return ErrBadValue
	}
	if r.KnownSeq > math.MaxInt64 || r.KnownOpCount > math.MaxInt64 {
		return ErrBadValue
	}
	if r.Audience.Kind == AudienceNode && r.Pop != nil {
		return ErrBadFields
	}
	return nil
}

func (r *GetBundleResponse) validateSemantic() error {
	if r.Version != ProtocolVersion {
		return ErrBadVersion
	}
	if !check32(r.ChainHead) || !check32(r.OpsDigest) {
		return ErrBadLength
	}
	if r.Bundle != nil && len(r.Bundle) == 0 {
		return ErrBadLength
	}
	if r.Status < BundleOK || r.Status > BundleStale {
		return ErrBadValue
	}
	if (r.Status == BundleOK) != (len(r.Bundle) > 0) {
		return ErrBadFields
	}
	return nil
}

func (r *GetBundleChallengeRequest) validateSemantic() error {
	if r.Version != ProtocolVersion {
		return ErrBadVersion
	}
	if !check32(r.NetworkID) || len(r.DeviceID) < 1 || len(r.DeviceID) > 64 {
		return ErrBadLength
	}
	return nil
}

func (r *GetBundleChallengeResponse) validateSemantic() error {
	if r.Version != ProtocolVersion {
		return ErrBadVersion
	}
	if len(r.ChallengeID) != 16 || len(r.Box) != 80 {
		return ErrBadLength
	}
	if r.ExpiresAt < 1 || r.ExpiresAt > math.MaxInt64 {
		return ErrBadValue
	}
	return nil
}

func (r *HealthResponse) validateSemantic() error {
	if r.Version != ProtocolVersion {
		return ErrBadVersion
	}
	for _, b := range [][]byte{r.NetworkID, r.AuthorityID, r.ChainHead, r.OpsDigest} {
		if len(b) > 0 && !check32(b) {
			return ErrBadLength
		}
	}
	if r.ProtoMin > 0 && r.ProtoMax > 0 && (r.ProtoMin < 1 || r.ProtoMax < r.ProtoMin) {
		return ErrBadValue
	}
	present := 0
	if len(r.NetworkID) > 0 {
		present++
	}
	if len(r.AuthorityID) > 0 {
		present++
	}
	if r.TimeHLC > 0 {
		present++
	}
	if len(r.ChainHead) > 0 {
		present++
	}
	if len(r.OpsDigest) > 0 {
		present++
	}
	if r.ProtoMin > 0 {
		present++
	}
	if r.ProtoMax > 0 {
		present++
	}
	if present != 0 && present != 7 {
		return ErrBadFields
	}
	return nil
}

func (r *ErrorResponse) validateSemantic() error {
	if r.Version != ProtocolVersion {
		return ErrBadVersion
	}
	if len(r.Code) == 0 {
		return ErrBadLength
	}
	return nil
}
