package extsub

import (
	"fmt"

	"meshvpn.local/core/cbor"
)

// Health of a subscription snapshot (spec/extsub §4.3, ADR-0032 §12).
const (
	HealthActive          uint8 = 1
	HealthDegraded        uint8 = 2
	HealthQuotaExhausted  uint8 = 3
	HealthExpired         uint8 = 4
	HealthBannedSuspected uint8 = 5
	HealthDeadSuspected   uint8 = 6
)

// Snapshot warning bits (ExternalSubSnapshot.Warnings).
const (
	WarnPlainHTTPSource     uint64 = 1 << 0
	WarnInsecureTLSAllowed  uint64 = 1 << 1
	WarnTruncatedEndpoints  uint64 = 1 << 2
	WarnUnsupportedByEngine uint64 = 1 << 3
)

// Bounds of ExternalSubSnapshot.UpdateIntervalS and MaxEndpoints (§4.3, §5.1).
const (
	MinUpdateIntervalS = 900
	MaxUpdateIntervalS = 86400
	MaxEndpoints       = 256
	MaxLabelRunes      = 64
)

// Protocols allowed in ExternalEndpoint.Protocol.
var Protocols = []string{"vless", "vmess", "trojan", "shadowsocks", "hysteria2", "tuic", "wireguard", "awg"}

// ExternalSourcePayload is the plaintext of Resource.source_sealed (§4.1).
type ExternalSourcePayload struct {
	Version     uint8             `cbor:"1,keyasint" json:"version"`
	URL         string            `cbor:"2,keyasint,omitempty" json:"url"`
	InlineData  []byte            `cbor:"3,keyasint,omitempty" json:"inline_data"`
	UserAgent   string            `cbor:"4,keyasint,omitempty" json:"user_agent"`
	ExtraHeader map[string]string `cbor:"5,keyasint,omitempty" json:"extra_header"`
	FileName    string            `cbor:"6,keyasint,omitempty" json:"file_name"`
	Unknown     cbor.Unknown      `cbor:"-" json:"-"`
}

// DeviceProfile is the plaintext of SeatLease.profile_sealed (§4.2).
type DeviceProfile struct {
	Version     uint8        `cbor:"1,keyasint" json:"version"`
	HWID        string       `cbor:"2,keyasint" json:"hwid"`
	UserAgent   string       `cbor:"3,keyasint,omitempty" json:"user_agent"`
	DeviceOS    string       `cbor:"4,keyasint,omitempty" json:"device_os"`
	OSVersion   string       `cbor:"5,keyasint,omitempty" json:"os_version"`
	DeviceModel string       `cbor:"6,keyasint,omitempty" json:"device_model"`
	Unknown     cbor.Unknown `cbor:"-" json:"-"`
}

// ExternalSubSnapshotEnvelope is the StateRecord value of res/<id>/snap (§4.3).
type ExternalSubSnapshotEnvelope struct {
	Version    uint8        `cbor:"1,keyasint" json:"version"`
	SecretGen  uint64       `cbor:"2,keyasint" json:"secret_gen"`
	Ciphertext []byte       `cbor:"3,keyasint" json:"ciphertext"`
	Unknown    cbor.Unknown `cbor:"-" json:"-"`
}

// ExternalSubSnapshot is the plaintext of the snapshot envelope (§4.3).
type ExternalSubSnapshot struct {
	Version          uint8              `cbor:"1,keyasint" json:"version"`
	ResourceID       []byte             `cbor:"2,keyasint" json:"resource_id"`
	FetchedAt        uint64             `cbor:"3,keyasint" json:"fetched_at"`
	Health           uint8              `cbor:"4,keyasint" json:"health"`
	ETag             string             `cbor:"5,keyasint,omitempty" json:"etag"`
	UpdateIntervalS  uint32             `cbor:"6,keyasint,omitempty" json:"update_interval_s"`
	QuotaUpload      uint64             `cbor:"7,keyasint,omitempty" json:"quota_upload"`
	QuotaDownload    uint64             `cbor:"8,keyasint,omitempty" json:"quota_download"`
	QuotaTotal       uint64             `cbor:"9,keyasint,omitempty" json:"quota_total"`
	ExpireAt         uint64             `cbor:"10,keyasint,omitempty" json:"expire_at"`
	Endpoints        []ExternalEndpoint `cbor:"11,keyasint" json:"endpoints"`
	SkippedInvalid   uint32             `cbor:"12,keyasint,omitempty" json:"skipped_invalid"`
	SourceGen        uint64             `cbor:"13,keyasint,omitempty" json:"source_gen"`
	ObservedCapacity uint16             `cbor:"14,keyasint,omitempty" json:"observed_capacity"`
	Warnings         uint64             `cbor:"15,keyasint,omitempty" json:"warnings"`
	Unsupported      uint32             `cbor:"16,keyasint,omitempty" json:"unsupported"`
	Unknown          cbor.Unknown       `cbor:"-" json:"-"`
}

// ExternalEndpoint is one validated, deduplicated endpoint of a
// subscription (§4.3). It is the output record of the parser.
type ExternalEndpoint struct {
	Ref         []byte            `cbor:"1,keyasint" json:"ref"`
	Label       string            `cbor:"2,keyasint,omitempty" json:"label"`
	Protocol    string            `cbor:"3,keyasint" json:"protocol"`
	Host        string            `cbor:"4,keyasint" json:"host"`
	ResolvedIPs [][]byte          `cbor:"5,keyasint,omitempty" json:"resolved_ips"`
	Port        uint16            `cbor:"6,keyasint" json:"port"`
	Transport   map[string]Scalar `cbor:"7,keyasint,omitempty" json:"transport"`
	Creds       map[string]Scalar `cbor:"8,keyasint" json:"creds"`
	RegionHint  string            `cbor:"9,keyasint,omitempty" json:"region_hint"`
	Unknown     cbor.Unknown      `cbor:"-" json:"-"`
}

// NodeExtOutbound is the plaintext of NetworkBundle field 16 NodeExtCreds (§4.4).
type NodeExtOutbound struct {
	Version      uint8              `cbor:"1,keyasint" json:"version"`
	ResourceID   []byte             `cbor:"2,keyasint" json:"resource_id"`
	SeatIdx      uint16             `cbor:"3,keyasint" json:"seat_idx"`
	LeaseEpoch   uint64             `cbor:"4,keyasint" json:"lease_epoch"`
	Provider     []byte             `cbor:"5,keyasint" json:"provider"`
	OutboundTag  string             `cbor:"6,keyasint" json:"outbound_tag"`
	Endpoints    []ExternalEndpoint `cbor:"7,keyasint" json:"endpoints"`
	NotAfter     uint64             `cbor:"8,keyasint" json:"not_after"`
	Profile      *DeviceProfile     `cbor:"9,keyasint,omitempty" json:"profile"`
	AllowedUsers []string           `cbor:"10,keyasint" json:"allowed_users"`
	Unknown      cbor.Unknown       `cbor:"-" json:"-"`
}

// Pace modes (PaceState.Mode).
const (
	PaceFree    uint8 = 1
	PaceShare   uint8 = 2
	PacePaced   uint8 = 3
	PaceReserve uint8 = 4
)

// PaceState is the StateRecord pace/<id> (§4.5).
type PaceState struct {
	Version    uint8        `cbor:"1,keyasint" json:"version"`
	ResourceID []byte       `cbor:"2,keyasint" json:"resource_id"`
	ComputedAt uint64       `cbor:"3,keyasint" json:"computed_at"`
	Mode       uint8        `cbor:"4,keyasint" json:"mode"`
	UsedBytes  uint64       `cbor:"5,keyasint" json:"used_bytes"`
	Forecast   uint64       `cbor:"6,keyasint,omitempty" json:"forecast"`
	SharePPM   uint32       `cbor:"7,keyasint,omitempty" json:"share_ppm"`
	Allowances []Allowance  `cbor:"8,keyasint,omitempty" json:"allowances"`
	PeriodEnd  uint64       `cbor:"9,keyasint" json:"period_end"`
	Unknown    cbor.Unknown `cbor:"-" json:"-"`
}

// Allowance is one consumer's token bucket in PaceState.
type Allowance struct {
	Consumer []byte       `cbor:"1,keyasint" json:"consumer"`
	RateBps  uint64       `cbor:"2,keyasint" json:"rate_bps"`
	BurstB   uint64       `cbor:"3,keyasint" json:"burst_b"`
	Unknown  cbor.Unknown `cbor:"-" json:"-"`
}

// SeatUsage is the StateRecord usage/res/<id>/<period>/<seat> (§4.5).
type SeatUsage struct {
	Version    uint8         `cbor:"1,keyasint" json:"version"`
	Up         uint64        `cbor:"2,keyasint" json:"up"`
	Down       uint64        `cbor:"3,keyasint" json:"down"`
	Probe      uint64        `cbor:"4,keyasint,omitempty" json:"probe"`
	Consumers  []ConsumerUse `cbor:"5,keyasint,omitempty" json:"consumers"`
	LastActive uint64        `cbor:"6,keyasint,omitempty" json:"last_active"`
	Unknown    cbor.Unknown  `cbor:"-" json:"-"`
}

// ConsumerUse is one consumer's usage in SeatUsage.
type ConsumerUse struct {
	Consumer []byte       `cbor:"1,keyasint" json:"consumer"`
	Bytes    uint64       `cbor:"2,keyasint" json:"bytes"`
	Demand   uint64       `cbor:"3,keyasint,omitempty" json:"demand"`
	Unknown  cbor.Unknown `cbor:"-" json:"-"`
}

// MonState is the StateRecord mon/<id>/<seat> (§4.5).
type MonState struct {
	Version  uint8        `cbor:"1,keyasint" json:"version"`
	Tier     uint8        `cbor:"2,keyasint" json:"tier"`
	Profile  uint8        `cbor:"3,keyasint" json:"profile"`
	RTTp50Ms uint32       `cbor:"4,keyasint,omitempty" json:"rtt_p50_ms"`
	RTTp95Ms uint32       `cbor:"5,keyasint,omitempty" json:"rtt_p95_ms"`
	Success  uint32       `cbor:"6,keyasint,omitempty" json:"success"`
	Goodput  uint64       `cbor:"7,keyasint,omitempty" json:"goodput"`
	ProbeBPH uint64       `cbor:"8,keyasint,omitempty" json:"probe_bph"`
	Unknown  cbor.Unknown `cbor:"-" json:"-"`
}

// SeatDrain is the StateRecord seat/<id>/<seat> (§4.5).
type SeatDrain struct {
	Version    uint8        `cbor:"1,keyasint" json:"version"`
	LeaseEpoch uint64       `cbor:"2,keyasint" json:"lease_epoch"`
	Holder     []byte       `cbor:"3,keyasint" json:"holder"`
	DrainedAt  uint64       `cbor:"4,keyasint" json:"drained_at"`
	Unknown    cbor.Unknown `cbor:"-" json:"-"`
}

// Scalar is a transport or credential value: text, bytes, an unsigned
// integer or a bool. Any other CBOR type is rejected with the code "type".
type Scalar struct{ v any }

// Text constructs a string Scalar.
func Text(s string) Scalar { return Scalar{s} }

// Bytes constructs a byte-slice Scalar.
func Bytes(b []byte) Scalar { return Scalar{append([]byte{}, b...)} }

// Uint constructs an unsigned-integer Scalar.
func Uint(u uint64) Scalar { return Scalar{u} }

// Bool constructs a boolean Scalar.
func Bool(b bool) Scalar { return Scalar{b} }

// Value returns the underlying value (string, []byte, uint64 or bool).
func (s Scalar) Value() any { return s.v }

// MarshalCBOR implements cbor.Marshaler.
func (s Scalar) MarshalCBOR() ([]byte, error) {
	switch s.v.(type) {
	case string, []byte, uint64, bool:
		return cbor.Marshal(s.v)
	}
	return nil, fmt.Errorf("extsub: Scalar holds %T", s.v)
}

// UnmarshalCBOR implements cbor.Unmarshaler.
func (s *Scalar) UnmarshalCBOR(b []byte) error {
	if len(b) == 0 {
		return &cbor.Error{Code: cbor.CodeTruncated, Offset: -1}
	}
	var err error
	switch b[0] >> 5 {
	case 0:
		var u uint64
		err = cbor.Unmarshal(b, &u)
		s.v = u
	case 2:
		var x []byte
		err = cbor.Unmarshal(b, &x)
		s.v = x
	case 3:
		var x string
		err = cbor.Unmarshal(b, &x)
		s.v = x
	default:
		switch b[0] {
		case 0xf4:
			s.v = false
		case 0xf5:
			s.v = true
		default:
			return &cbor.Error{Code: cbor.CodeType, Offset: -1, Detail: "scalar is not text, bytes, uint or bool"}
		}
	}
	return err
}

// CBOR methods keep unknown fields of every record, nested or not, and fill
// required lists and maps so that they encode as empty rather than null.

// MarshalCBOR implements cbor.Marshaler.
func (x ExternalSourcePayload) MarshalCBOR() ([]byte, error) {
	type plain ExternalSourcePayload
	return cbor.MarshalRecord(plain(x))
}

// UnmarshalCBOR implements cbor.Unmarshaler.
func (x *ExternalSourcePayload) UnmarshalCBOR(b []byte) error {
	type plain ExternalSourcePayload
	return cbor.UnmarshalRecord(b, (*plain)(x))
}

// MarshalCBOR implements cbor.Marshaler.
func (x DeviceProfile) MarshalCBOR() ([]byte, error) {
	type plain DeviceProfile
	return cbor.MarshalRecord(plain(x))
}

// UnmarshalCBOR implements cbor.Unmarshaler.
func (x *DeviceProfile) UnmarshalCBOR(b []byte) error {
	type plain DeviceProfile
	return cbor.UnmarshalRecord(b, (*plain)(x))
}

// MarshalCBOR implements cbor.Marshaler.
func (x ExternalSubSnapshotEnvelope) MarshalCBOR() ([]byte, error) {
	type plain ExternalSubSnapshotEnvelope
	p := plain(x)
	if p.Ciphertext == nil {
		p.Ciphertext = []byte{}
	}
	return cbor.MarshalRecord(p)
}

// UnmarshalCBOR implements cbor.Unmarshaler.
func (x *ExternalSubSnapshotEnvelope) UnmarshalCBOR(b []byte) error {
	type plain ExternalSubSnapshotEnvelope
	return cbor.UnmarshalRecord(b, (*plain)(x))
}

// MarshalCBOR implements cbor.Marshaler.
func (x ExternalSubSnapshot) MarshalCBOR() ([]byte, error) {
	type plain ExternalSubSnapshot
	p := plain(x)
	if p.ResourceID == nil {
		p.ResourceID = []byte{}
	}
	if p.Endpoints == nil {
		p.Endpoints = []ExternalEndpoint{}
	}
	return cbor.MarshalRecord(p)
}

// UnmarshalCBOR implements cbor.Unmarshaler.
func (x *ExternalSubSnapshot) UnmarshalCBOR(b []byte) error {
	type plain ExternalSubSnapshot
	return cbor.UnmarshalRecord(b, (*plain)(x))
}

// MarshalCBOR implements cbor.Marshaler.
func (x ExternalEndpoint) MarshalCBOR() ([]byte, error) {
	type plain ExternalEndpoint
	p := plain(x)
	if p.Ref == nil {
		p.Ref = []byte{}
	}
	if p.Creds == nil {
		p.Creds = map[string]Scalar{}
	}
	return cbor.MarshalRecord(p)
}

// UnmarshalCBOR implements cbor.Unmarshaler.
func (x *ExternalEndpoint) UnmarshalCBOR(b []byte) error {
	type plain ExternalEndpoint
	return cbor.UnmarshalRecord(b, (*plain)(x))
}

// MarshalCBOR implements cbor.Marshaler.
func (x NodeExtOutbound) MarshalCBOR() ([]byte, error) {
	type plain NodeExtOutbound
	p := plain(x)
	if p.ResourceID == nil {
		p.ResourceID = []byte{}
	}
	if p.Provider == nil {
		p.Provider = []byte{}
	}
	if p.Endpoints == nil {
		p.Endpoints = []ExternalEndpoint{}
	}
	if p.AllowedUsers == nil {
		p.AllowedUsers = []string{}
	}
	return cbor.MarshalRecord(p)
}

// UnmarshalCBOR implements cbor.Unmarshaler.
func (x *NodeExtOutbound) UnmarshalCBOR(b []byte) error {
	type plain NodeExtOutbound
	return cbor.UnmarshalRecord(b, (*plain)(x))
}

// MarshalCBOR implements cbor.Marshaler.
func (x PaceState) MarshalCBOR() ([]byte, error) {
	type plain PaceState
	p := plain(x)
	if p.ResourceID == nil {
		p.ResourceID = []byte{}
	}
	return cbor.MarshalRecord(p)
}

// UnmarshalCBOR implements cbor.Unmarshaler.
func (x *PaceState) UnmarshalCBOR(b []byte) error {
	type plain PaceState
	return cbor.UnmarshalRecord(b, (*plain)(x))
}

// MarshalCBOR implements cbor.Marshaler.
func (x Allowance) MarshalCBOR() ([]byte, error) {
	type plain Allowance
	p := plain(x)
	if p.Consumer == nil {
		p.Consumer = []byte{}
	}
	return cbor.MarshalRecord(p)
}

// UnmarshalCBOR implements cbor.Unmarshaler.
func (x *Allowance) UnmarshalCBOR(b []byte) error {
	type plain Allowance
	return cbor.UnmarshalRecord(b, (*plain)(x))
}

// MarshalCBOR implements cbor.Marshaler.
func (x SeatUsage) MarshalCBOR() ([]byte, error) {
	type plain SeatUsage
	return cbor.MarshalRecord(plain(x))
}

// UnmarshalCBOR implements cbor.Unmarshaler.
func (x *SeatUsage) UnmarshalCBOR(b []byte) error {
	type plain SeatUsage
	return cbor.UnmarshalRecord(b, (*plain)(x))
}

// MarshalCBOR implements cbor.Marshaler.
func (x ConsumerUse) MarshalCBOR() ([]byte, error) {
	type plain ConsumerUse
	p := plain(x)
	if p.Consumer == nil {
		p.Consumer = []byte{}
	}
	return cbor.MarshalRecord(p)
}

// UnmarshalCBOR implements cbor.Unmarshaler.
func (x *ConsumerUse) UnmarshalCBOR(b []byte) error {
	type plain ConsumerUse
	return cbor.UnmarshalRecord(b, (*plain)(x))
}

// MarshalCBOR implements cbor.Marshaler.
func (x MonState) MarshalCBOR() ([]byte, error) {
	type plain MonState
	return cbor.MarshalRecord(plain(x))
}

// UnmarshalCBOR implements cbor.Unmarshaler.
func (x *MonState) UnmarshalCBOR(b []byte) error {
	type plain MonState
	return cbor.UnmarshalRecord(b, (*plain)(x))
}

// MarshalCBOR implements cbor.Marshaler.
func (x SeatDrain) MarshalCBOR() ([]byte, error) {
	type plain SeatDrain
	p := plain(x)
	if p.Holder == nil {
		p.Holder = []byte{}
	}
	return cbor.MarshalRecord(p)
}

// UnmarshalCBOR implements cbor.Unmarshaler.
func (x *SeatDrain) UnmarshalCBOR(b []byte) error {
	type plain SeatDrain
	return cbor.UnmarshalRecord(b, (*plain)(x))
}
