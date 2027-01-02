package bundle

import (
	"fmt"
	"reflect"
	"strings"

	"meshvpn.local/core/cbor"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/crypto"
)

// Hash is a BLAKE2b-256 digest (bundle_hash, aum_hash, network_id).
type Hash = crypto.Hash

// Audience kinds (Audience.Kind).
const (
	AudienceDevice uint8 = 1
	AudienceNode   uint8 = 2
)

// Sealed box purposes (README §5).
const (
	PurposeDeviceCreds = "device-creds"
	PurposeKNode       = "k-node"
	// PurposeDeviceView seals the ClientView of a device bundle (README §5.4).
	PurposeDeviceView = "device-view"
	// PurposePopChallenge seals the GetBundle PoP nonce (ADR-0036, authority
	// spec §5.4.1).
	PurposePopChallenge = "pop-challenge"
	// PurposeNodeExtCreds seals the external outbound of a gateway seat
	// (README §5.3, ADR-0032).
	PurposeNodeExtCreds = "node-ext-creds" //nolint:gosec // G101: domain-separation label, not a credential
)

// Standing values of LogicalNode.Standing (README §4.2, ADR-0032 §7).
const (
	StandingNormal  uint8 = 1
	StandingReserve uint8 = 2
)

// MaxExitTrust is the largest LogicalNode.ExitTrust (README §4.2).
const MaxExitTrust = 100

// ResourceIDSize is the size of NodeExtCredBox.ResourceID.
const ResourceIDSize = 16

// ScopeBundleIssue is the chain scope that lets a key sign bundles (README
// §6 step 5; v0-draft scope, §10).
const ScopeBundleIssue = "bundle:issue"

// MaxGeneration is the largest secret generation of a NodeKeyBox.
const MaxGeneration = 1<<63 - 1

// NodeKeySize is the size of K_N[g].
const NodeKeySize = 32

// BundleTokenSize is the size of DeviceCreds.BundleToken.
const BundleTokenSize = 24

// NetworkBundle is the signed state of the network for one recipient
// (README §4.1). Field names in the json tags are the names used by the
// vectors; they carry no JSON encoding contract.
type NetworkBundle struct {
	Version   uint8    `cbor:"1,keyasint" json:"version"`
	NetworkID []byte   `cbor:"2,keyasint" json:"network_id"`
	Audience  Audience `cbor:"3,keyasint" json:"audience"`
	Seq       uint64   `cbor:"4,keyasint" json:"seq"`
	Created   uint64   `cbor:"5,keyasint" json:"created"`
	NotAfter  uint64   `cbor:"6,keyasint" json:"not_after"`
	Chain     [][]byte `cbor:"7,keyasint" json:"chain"`
	ChainHead []byte   `cbor:"8,keyasint" json:"chain_head"`
	Ops       [][]byte `cbor:"9,keyasint,omitempty" json:"ops"`
	Snapshots [][]byte `cbor:"10,keyasint,omitempty" json:"snapshots"`
	// LegacyView is the retired plaintext ClientView (field 11, ADR-0036). It is
	// never reused: a bundle carrying it is rejected with bad_fields.
	LegacyView  *ClientView  `cbor:"11,keyasint,omitempty" json:"legacy_view"`
	DeviceCreds []byte       `cbor:"12,keyasint,omitempty" json:"device_creds"`
	Mirrors     []string     `cbor:"13,keyasint,omitempty" json:"mirrors"`
	NodeKeys    []NodeKeyBox `cbor:"14,keyasint,omitempty" json:"node_keys"`
	NodeSlots   *NodeSlots   `cbor:"15,keyasint,omitempty" json:"node_slots"`
	// NodeExtCreds are the sealed external outbounds of the gateway seats
	// this node holds (README §4.1, §5.3), sorted by (ResourceID, SeatIdx).
	NodeExtCreds []NodeExtCredBox `cbor:"16,keyasint,omitempty" json:"node_ext_creds,omitempty"`
	// SealedView is the sealed ClientView of a device bundle (README §5.4,
	// ADR-0036), signed over its ciphertext.
	SealedView []byte `cbor:"17,keyasint,omitempty" json:"sealed_view"`
	// AuthorityList is the signed AuthorityList op (ADR-0042) of a node
	// bundle returned over mTLS; a bundle written to a file omits it.
	AuthorityList []byte            `cbor:"18,keyasint,omitempty" json:"authority_list,omitempty"`
	Signatures    []chain.Signature `cbor:"23,keyasint" json:"signatures"`
	Unknown       cbor.Unknown      `cbor:"-" json:"-"`
}

// NodeKeyBox carries K_N[g] sealed for a node (README §5.2).
type NodeKeyBox struct {
	Generation uint64       `cbor:"1,keyasint" json:"generation"`
	Box        []byte       `cbor:"2,keyasint" json:"box"`
	Unknown    cbor.Unknown `cbor:"-" json:"-"`
}

// NodeExtCredBox carries the sealed NodeExtOutbound of one gateway seat
// (README §4.1, §5.3).
type NodeExtCredBox struct {
	ResourceID []byte       `cbor:"1,keyasint" json:"resource_id"`
	SeatIdx    uint16       `cbor:"2,keyasint" json:"seat_idx"`
	Box        []byte       `cbor:"3,keyasint" json:"box"`
	Unknown    cbor.Unknown `cbor:"-" json:"-"`
}

// NodeSlots is the node's acceptance-window input, computed by the issuer
// (README §4.1.1). Unlike the rest of the bundle schema, times here are Unix
// seconds and durations are seconds.
type NodeSlots struct {
	SecretGen  uint64       `cbor:"1,keyasint" json:"secret_gen"`
	GRotatedAt uint64       `cbor:"2,keyasint,omitempty" json:"g_rotated_at"`
	GGrace     uint64       `cbor:"3,keyasint,omitempty" json:"g_grace"`
	Slots      []NodeSlot   `cbor:"4,keyasint" json:"slots"`
	Unknown    cbor.Unknown `cbor:"-" json:"-"`
}

// NodeSlot is one device slot (uid_N, d) served by a node (README §4.1.1).
type NodeSlot struct {
	UID         []byte        `cbor:"1,keyasint" json:"uid"`
	Slot        uint64        `cbor:"2,keyasint" json:"slot"`
	CredGen     uint64        `cbor:"3,keyasint" json:"cred_gen"`
	CChangedAt  uint64        `cbor:"4,keyasint,omitempty" json:"c_changed_at"`
	CGrace      uint64        `cbor:"5,keyasint,omitempty" json:"c_grace"`
	SlotGen     uint64        `cbor:"6,keyasint" json:"slot_gen"`
	CdChangedAt uint64        `cbor:"7,keyasint,omitempty" json:"c_d_changed_at"`
	CdGrace     uint64        `cbor:"8,keyasint,omitempty" json:"c_d_grace"`
	Interval    uint64        `cbor:"9,keyasint,omitempty" json:"interval"`
	SoftExpiry  uint64        `cbor:"10,keyasint,omitempty" json:"soft_expiry"`
	AWG         []NodeAwgPeer `cbor:"11,keyasint,omitempty" json:"awg"`
	Unknown     cbor.Unknown  `cbor:"-" json:"-"`
}

// NodeAwgPeer is the resolved AWG lease of peer (uid_N, d, SlotGen) on a node.
type NodeAwgPeer struct {
	SlotGen uint64       `cbor:"1,keyasint" json:"slot_gen"`
	IPv4    []byte       `cbor:"2,keyasint,omitempty" json:"ipv4"`
	IPv6    []byte       `cbor:"3,keyasint,omitempty" json:"ipv6"`
	Unknown cbor.Unknown `cbor:"-" json:"-"`
}

// Audience names the recipient of a bundle.
type Audience struct {
	Kind    uint8        `cbor:"1,keyasint" json:"kind"`
	ID      []byte       `cbor:"2,keyasint" json:"id"`
	Unknown cbor.Unknown `cbor:"-" json:"-"`
}

// ClientView is the per-device projection (README §4.2).
type ClientView struct {
	Version       uint8           `cbor:"1,keyasint" json:"version"`
	DeviceID      []byte          `cbor:"2,keyasint" json:"device_id"`
	Bucket        []byte          `cbor:"3,keyasint" json:"bucket"`
	Entries       []EntryPoint    `cbor:"4,keyasint" json:"entries"`
	Nodes         []LogicalNode   `cbor:"5,keyasint" json:"nodes"`
	Paths         []CandidatePath `cbor:"6,keyasint,omitempty" json:"paths"`
	Edges         []EdgeEstimate  `cbor:"7,keyasint,omitempty" json:"edges"`
	ExitClasses   []ExitClass     `cbor:"8,keyasint,omitempty" json:"exit_classes"`
	Tactics       Tactics         `cbor:"9,keyasint" json:"tactics"`
	ProbeSink     *ProbeSink      `cbor:"10,keyasint,omitempty" json:"probe_sink"`
	AuthorityList []byte          `cbor:"11,keyasint,omitempty" json:"authority_list,omitempty"`
	Unknown       cbor.Unknown    `cbor:"-" json:"-"`
}

// ProbeSink is the in-tunnel HTTP probe target of exit nodes (README §4.2.1).
type ProbeSink struct {
	Address []byte       `cbor:"1,keyasint,omitempty" json:"address"`
	Port    uint16       `cbor:"2,keyasint" json:"port"`
	Paths   []string     `cbor:"3,keyasint,omitempty" json:"paths"`
	Unknown cbor.Unknown `cbor:"-" json:"-"`
}

// DefaultProbePaths is the standard probe-sink path set assumed when
// ProbeSink.Paths is omitted (README §4.2.1).
var DefaultProbePaths = []string{"/bytes/<n>", "/generate_204", "/hold", "/ping"}

// EffectivePaths returns Paths, or a copy of DefaultProbePaths when omitted.
func (p *ProbeSink) EffectivePaths() []string {
	if len(p.Paths) > 0 {
		return append([]string(nil), p.Paths...)
	}
	return append([]string(nil), DefaultProbePaths...)
}

// Target returns the address the client dials through a path whose exit is
// exit: Address when present, otherwise the exit's overlay address.
func (p *ProbeSink) Target(exit *LogicalNode) []byte {
	if len(p.Address) > 0 {
		return append([]byte(nil), p.Address...)
	}
	return append([]byte(nil), exit.Overlay...)
}

// EntryPoint is a public inbound of an entry node, given only to its bucket.
type EntryPoint struct {
	Ref       []byte       `cbor:"1,keyasint" json:"ref"`
	Node      []byte       `cbor:"2,keyasint" json:"node"`
	Bucket    []byte       `cbor:"3,keyasint" json:"bucket"`
	Address   []byte       `cbor:"4,keyasint" json:"address"`
	Port      uint16       `cbor:"5,keyasint" json:"port"`
	Transport Transport    `cbor:"6,keyasint" json:"transport"`
	NotAfter  uint64       `cbor:"7,keyasint,omitempty" json:"not_after"`
	Unknown   cbor.Unknown `cbor:"-" json:"-"`
}

// LogicalNode is an overlay identity; it has no field for a public address.
type LogicalNode struct {
	Ref      []byte           `cbor:"1,keyasint" json:"ref"`
	Overlay  []byte           `cbor:"2,keyasint" json:"overlay"`
	Inbounds []OverlayInbound `cbor:"3,keyasint,omitempty" json:"inbounds"`
	Region   string           `cbor:"4,keyasint,omitempty" json:"region"`
	Caps     uint64           `cbor:"5,keyasint,omitempty" json:"caps"`
	Tags     []string         `cbor:"6,keyasint,omitempty" json:"tags"`
	// Provider is the opaque provider failure-domain id of a gateway exit
	// (ADR-0032 §10); omitted for native nodes.
	Provider []byte `cbor:"7,keyasint,omitempty" json:"provider,omitempty"`
	// Standing is StandingReserve for a seat whose beneficiary is this
	// device's user (ADR-0032 §7); omitted means StandingNormal.
	Standing uint8 `cbor:"8,keyasint,omitempty" json:"standing,omitempty"`
	// ExitTrust is 1..MaxExitTrust; omitted means unknown.
	ExitTrust uint8        `cbor:"9,keyasint,omitempty" json:"exit_trust,omitempty"`
	Unknown   cbor.Unknown `cbor:"-" json:"-"`
}

// OverlayInbound listens only on a node's overlay address.
type OverlayInbound struct {
	Ref       []byte       `cbor:"1,keyasint" json:"ref"`
	Port      uint16       `cbor:"2,keyasint" json:"port"`
	Transport Transport    `cbor:"3,keyasint" json:"transport"`
	Unknown   cbor.Unknown `cbor:"-" json:"-"`
}

// Transport is a protocol name with engine parameters.
type Transport struct {
	Protocol string            `cbor:"1,keyasint" json:"protocol"`
	Params   map[string]Scalar `cbor:"2,keyasint,omitempty" json:"params"`
	Unknown  cbor.Unknown      `cbor:"-" json:"-"`
}

// CandidatePath is an issued path, in either projection variant.
type CandidatePath struct {
	ID       []byte       `cbor:"1,keyasint" json:"id"`
	Entry    []byte       `cbor:"2,keyasint" json:"entry"`
	Exit     []byte       `cbor:"3,keyasint" json:"exit"`
	Hops     [][]byte     `cbor:"4,keyasint,omitempty" json:"hops"`
	Token    []byte       `cbor:"5,keyasint,omitempty" json:"token"`
	Estimate *Estimate    `cbor:"6,keyasint,omitempty" json:"estimate"`
	NotAfter uint64       `cbor:"7,keyasint,omitempty" json:"not_after"`
	Unknown  cbor.Unknown `cbor:"-" json:"-"`
}

// EdgeEstimate is a filtered node-to-node estimate.
type EdgeEstimate struct {
	From     []byte       `cbor:"1,keyasint" json:"from"`
	To       []byte       `cbor:"2,keyasint" json:"to"`
	Estimate Estimate     `cbor:"3,keyasint" json:"estimate"`
	Unknown  cbor.Unknown `cbor:"-" json:"-"`
}

// Estimate is a soft-state cost estimate.
type Estimate struct {
	RTTp50      uint32       `cbor:"1,keyasint" json:"rtt_p50_ms"`
	RTTp95      uint32       `cbor:"2,keyasint,omitempty" json:"rtt_p95_ms"`
	LossPPM     uint32       `cbor:"3,keyasint,omitempty" json:"loss_ppm"`
	GoodputKbps uint32       `cbor:"4,keyasint,omitempty" json:"goodput_kbps"`
	FreezePPM   uint32       `cbor:"5,keyasint,omitempty" json:"freeze_ppm"`
	NotAfter    uint64       `cbor:"6,keyasint" json:"not_after"`
	Unknown     cbor.Unknown `cbor:"-" json:"-"`
}

// ExitClass lists the exits allowed for a traffic class.
type ExitClass struct {
	Name    string       `cbor:"1,keyasint" json:"name"`
	Exits   [][]byte     `cbor:"2,keyasint" json:"exits"`
	Unknown cbor.Unknown `cbor:"-" json:"-"`
}

// Tactics are client tactics parameters as data.
type Tactics struct {
	SoftExpiryMs uint64        `cbor:"1,keyasint" json:"soft_expiry_ms"`
	Probe        ProbeBudget   `cbor:"2,keyasint" json:"probe"`
	Switching    Switching     `cbor:"3,keyasint" json:"switching"`
	Classes      []ClassPolicy `cbor:"4,keyasint,omitempty" json:"classes"`
	WarmStandby  bool          `cbor:"5,keyasint,omitempty" json:"warm_standby"`
	FirstHop     []string      `cbor:"6,keyasint,omitempty" json:"first_hop"`
	Nesting      []Pair        `cbor:"7,keyasint,omitempty" json:"nesting"`
	Unknown      cbor.Unknown  `cbor:"-" json:"-"`
}

// ProbeBudget limits active probing.
type ProbeBudget struct {
	HandshakesPerHour uint32       `cbor:"1,keyasint" json:"handshakes_per_hour"`
	BytesPerHour      uint64       `cbor:"2,keyasint" json:"bytes_per_hour"`
	ParallelTLSPerSNI uint32       `cbor:"3,keyasint" json:"parallel_tls_per_sni"`
	StaggerMs         uint32       `cbor:"4,keyasint" json:"stagger_ms"`
	NewTLSIntervalMs  uint64       `cbor:"5,keyasint" json:"new_tls_interval_ms"`
	Unknown           cbor.Unknown `cbor:"-" json:"-"`
}

// Switching holds path switching parameters.
type Switching struct {
	UpgradeGainPPM uint32       `cbor:"1,keyasint" json:"upgrade_gain_ppm"`
	UpgradeHoldMs  uint64       `cbor:"2,keyasint" json:"upgrade_hold_ms"`
	MinPathLifeMs  uint64       `cbor:"3,keyasint" json:"min_path_life_ms"`
	FreezeMs       uint64       `cbor:"4,keyasint" json:"freeze_ms"`
	MaxHops        uint8        `cbor:"5,keyasint" json:"max_hops"`
	Unknown        cbor.Unknown `cbor:"-" json:"-"`
}

// ClassPolicy is the policy of one traffic class.
type ClassPolicy struct {
	Name     string       `cbor:"1,keyasint" json:"name"`
	PinMs    uint64       `cbor:"2,keyasint" json:"pin_ms"`
	MaxRTTMs uint32       `cbor:"3,keyasint,omitempty" json:"max_rtt_ms"`
	NeedsUDP bool         `cbor:"4,keyasint,omitempty" json:"needs_udp"`
	MaxHops  uint8        `cbor:"5,keyasint,omitempty" json:"max_hops"`
	Unknown  cbor.Unknown `cbor:"-" json:"-"`
}

// DeviceCreds is the plaintext of the device-creds sealed box (README §4.3).
type DeviceCreds struct {
	Version     uint8        `cbor:"1,keyasint" json:"version"`
	DeviceID    []byte       `cbor:"2,keyasint" json:"device_id"`
	Creds       []NodeCred   `cbor:"3,keyasint" json:"creds"`
	BundleToken []byte       `cbor:"4,keyasint,omitempty" json:"bundle_token"`
	Unknown     cbor.Unknown `cbor:"-" json:"-"`
}

// NodeCred is the device's credential for one entry point or overlay inbound.
type NodeCred struct {
	Target   []byte       `cbor:"1,keyasint" json:"target"`
	Secret   []byte       `cbor:"2,keyasint" json:"secret"`
	User     string       `cbor:"3,keyasint,omitempty" json:"user"`
	Addr4    []byte       `cbor:"4,keyasint,omitempty" json:"addr4"`
	Addr6    []byte       `cbor:"5,keyasint,omitempty" json:"addr6"`
	NotAfter uint64       `cbor:"6,keyasint,omitempty" json:"not_after"`
	Unknown  cbor.Unknown `cbor:"-" json:"-"`
}

// EdgeSnapshot is a node-signed edge measurement (README §4.4).
type EdgeSnapshot struct {
	Version    uint8             `cbor:"1,keyasint" json:"version"`
	NetworkID  []byte            `cbor:"2,keyasint" json:"network_id"`
	Node       []byte            `cbor:"3,keyasint" json:"node"`
	Created    uint64            `cbor:"4,keyasint" json:"created"`
	Edges      []SnapshotEdge    `cbor:"5,keyasint" json:"edges"`
	Signatures []chain.Signature `cbor:"23,keyasint" json:"signatures"`
	Unknown    cbor.Unknown      `cbor:"-" json:"-"`
}

// SnapshotEdge is one measured edge of an EdgeSnapshot.
type SnapshotEdge struct {
	To       []byte       `cbor:"1,keyasint" json:"to"`
	Estimate Estimate     `cbor:"2,keyasint" json:"estimate"`
	Link     string       `cbor:"3,keyasint,omitempty" json:"link"`
	Unknown  cbor.Unknown `cbor:"-" json:"-"`
}

// ViewFixture is the unsigned milestone A/A2 debugging source (README §4.5).
// It must never be accepted from a network channel.
type ViewFixture struct {
	Version uint8        `cbor:"1,keyasint" json:"version"`
	View    ClientView   `cbor:"2,keyasint" json:"view"`
	Creds   DeviceCreds  `cbor:"3,keyasint" json:"creds"`
	Unknown cbor.Unknown `cbor:"-" json:"-"`
}

// Scalar is a Transport parameter value: text, bytes, an unsigned integer or
// a bool. Any other CBOR type is rejected with the code "type".
type Scalar struct{ v any }

// Text constructs a string Scalar.
func Text(s string) Scalar { return Scalar{s} }

// Bytes constructs a byte-slice Scalar.
func Bytes(b []byte) Scalar { return Scalar{append([]byte{}, b...)} }

// Uint constructs an unsigned-integer Scalar.
func Uint(u uint64) Scalar { return Scalar{u} }

// Bool constructs a boolean Scalar.
func Bool(b bool) Scalar { return Scalar{b} }

// Value returns the underlying scalar value.
func (s Scalar) Value() any { return s.v }

// MarshalCBOR implements cbor.Marshaler.
func (s Scalar) MarshalCBOR() ([]byte, error) {
	switch s.v.(type) {
	case string, []byte, uint64, bool:
		return cbor.Marshal(s.v)
	}
	return nil, fmt.Errorf("bundle: Scalar holds %T", s.v)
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
			return &cbor.Error{Code: cbor.CodeType, Offset: -1, Detail: "transport parameter is not text, bytes, uint or bool"}
		}
	}
	return err
}

// Pair is an [outer, inner] protocol pair of Tactics.Nesting.
type Pair [2]string

// MarshalCBOR implements cbor.Marshaler.
func (p Pair) MarshalCBOR() ([]byte, error) { return cbor.Marshal([]string{p[0], p[1]}) }

// UnmarshalCBOR implements cbor.Unmarshaler.
func (p *Pair) UnmarshalCBOR(b []byte) error {
	var s []string
	if err := cbor.Unmarshal(b, &s); err != nil {
		return err
	}
	if len(s) != 2 {
		return &cbor.Error{Code: cbor.CodeType, Offset: -1, Detail: "nesting pair must have 2 elements"}
	}
	*p = Pair{s[0], s[1]}
	return nil
}

// fillRequired replaces nil slices and maps of required (non-omitempty)
// fields of the struct behind ptr with empty ones, so a required list is
// encoded as [] rather than null.
func fillRequired(ptr any) {
	rv := reflect.ValueOf(ptr).Elem()
	t := rv.Type()
	for i := range t.NumField() {
		f := t.Field(i)
		tag := f.Tag.Get("cbor")
		if !f.IsExported() || tag == "-" || strings.Contains(tag, "omitempty") {
			continue
		}
		fv := rv.Field(i)
		switch fv.Kind() {
		case reflect.Slice:
			if fv.IsNil() {
				fv.Set(reflect.MakeSlice(fv.Type(), 0, 0))
			}
		case reflect.Map:
			if fv.IsNil() {
				fv.Set(reflect.MakeMap(fv.Type()))
			}
		}
	}
}

// CBOR methods keep unknown fields of nested records (see core/cbor).

// MarshalCBOR implements cbor.Marshaler.
func (x NetworkBundle) MarshalCBOR() ([]byte, error) {
	type plain NetworkBundle
	p := plain(x)
	fillRequired(&p)
	return cbor.MarshalRecord(p)
}

// UnmarshalCBOR implements cbor.Unmarshaler.
func (x *NetworkBundle) UnmarshalCBOR(b []byte) error {
	type plain NetworkBundle
	return cbor.UnmarshalRecord(b, (*plain)(x))
}

// MarshalCBOR implements cbor.Marshaler.
func (x NodeKeyBox) MarshalCBOR() ([]byte, error) {
	type plain NodeKeyBox
	p := plain(x)
	fillRequired(&p)
	return cbor.MarshalRecord(p)
}

// UnmarshalCBOR implements cbor.Unmarshaler.
func (x *NodeKeyBox) UnmarshalCBOR(b []byte) error {
	type plain NodeKeyBox
	return cbor.UnmarshalRecord(b, (*plain)(x))
}

// MarshalCBOR implements cbor.Marshaler.
func (x NodeExtCredBox) MarshalCBOR() ([]byte, error) {
	type plain NodeExtCredBox
	p := plain(x)
	fillRequired(&p)
	return cbor.MarshalRecord(p)
}

// UnmarshalCBOR implements cbor.Unmarshaler.
func (x *NodeExtCredBox) UnmarshalCBOR(b []byte) error {
	type plain NodeExtCredBox
	return cbor.UnmarshalRecord(b, (*plain)(x))
}

// MarshalCBOR implements cbor.Marshaler.
func (x NodeSlots) MarshalCBOR() ([]byte, error) {
	type plain NodeSlots
	p := plain(x)
	if p.Slots == nil {
		p.Slots = []NodeSlot{}
	}
	return cbor.MarshalRecord(p)
}

// UnmarshalCBOR implements cbor.Unmarshaler.
func (x *NodeSlots) UnmarshalCBOR(b []byte) error {
	type plain NodeSlots
	return cbor.UnmarshalRecord(b, (*plain)(x))
}

// MarshalCBOR implements cbor.Marshaler.
func (x NodeSlot) MarshalCBOR() ([]byte, error) {
	type plain NodeSlot
	p := plain(x)
	if p.UID == nil {
		p.UID = []byte{}
	}
	return cbor.MarshalRecord(p)
}

// UnmarshalCBOR implements cbor.Unmarshaler.
func (x *NodeSlot) UnmarshalCBOR(b []byte) error {
	type plain NodeSlot
	return cbor.UnmarshalRecord(b, (*plain)(x))
}

// MarshalCBOR implements cbor.Marshaler.
func (x NodeAwgPeer) MarshalCBOR() ([]byte, error) {
	type plain NodeAwgPeer
	return cbor.MarshalRecord(plain(x))
}

// UnmarshalCBOR implements cbor.Unmarshaler.
func (x *NodeAwgPeer) UnmarshalCBOR(b []byte) error {
	type plain NodeAwgPeer
	return cbor.UnmarshalRecord(b, (*plain)(x))
}

// MarshalCBOR implements cbor.Marshaler.
func (x Audience) MarshalCBOR() ([]byte, error) {
	type plain Audience
	p := plain(x)
	fillRequired(&p)
	return cbor.MarshalRecord(p)
}

// UnmarshalCBOR implements cbor.Unmarshaler.
func (x *Audience) UnmarshalCBOR(b []byte) error {
	type plain Audience
	return cbor.UnmarshalRecord(b, (*plain)(x))
}

// MarshalCBOR implements cbor.Marshaler.
func (x ClientView) MarshalCBOR() ([]byte, error) {
	type plain ClientView
	p := plain(x)
	fillRequired(&p)
	return cbor.MarshalRecord(p)
}

// UnmarshalCBOR implements cbor.Unmarshaler.
func (x *ClientView) UnmarshalCBOR(b []byte) error {
	type plain ClientView
	return cbor.UnmarshalRecord(b, (*plain)(x))
}

// MarshalCBOR implements cbor.Marshaler.
func (p ProbeSink) MarshalCBOR() ([]byte, error) {
	type plain ProbeSink
	v := plain(p)
	fillRequired(&v)
	return cbor.MarshalRecord(v)
}

// UnmarshalCBOR implements cbor.Unmarshaler.
func (p *ProbeSink) UnmarshalCBOR(b []byte) error {
	type plain ProbeSink
	return cbor.UnmarshalRecord(b, (*plain)(p))
}

// MarshalCBOR implements cbor.Marshaler.
func (x EntryPoint) MarshalCBOR() ([]byte, error) {
	type plain EntryPoint
	p := plain(x)
	fillRequired(&p)
	return cbor.MarshalRecord(p)
}

// UnmarshalCBOR implements cbor.Unmarshaler.
func (x *EntryPoint) UnmarshalCBOR(b []byte) error {
	type plain EntryPoint
	return cbor.UnmarshalRecord(b, (*plain)(x))
}

// MarshalCBOR implements cbor.Marshaler.
func (x LogicalNode) MarshalCBOR() ([]byte, error) {
	type plain LogicalNode
	p := plain(x)
	fillRequired(&p)
	return cbor.MarshalRecord(p)
}

// UnmarshalCBOR implements cbor.Unmarshaler.
func (x *LogicalNode) UnmarshalCBOR(b []byte) error {
	type plain LogicalNode
	return cbor.UnmarshalRecord(b, (*plain)(x))
}

// MarshalCBOR implements cbor.Marshaler.
func (x OverlayInbound) MarshalCBOR() ([]byte, error) {
	type plain OverlayInbound
	p := plain(x)
	fillRequired(&p)
	return cbor.MarshalRecord(p)
}

// UnmarshalCBOR implements cbor.Unmarshaler.
func (x *OverlayInbound) UnmarshalCBOR(b []byte) error {
	type plain OverlayInbound
	return cbor.UnmarshalRecord(b, (*plain)(x))
}

// MarshalCBOR implements cbor.Marshaler.
func (x Transport) MarshalCBOR() ([]byte, error) {
	type plain Transport
	p := plain(x)
	fillRequired(&p)
	return cbor.MarshalRecord(p)
}

// UnmarshalCBOR implements cbor.Unmarshaler.
func (x *Transport) UnmarshalCBOR(b []byte) error {
	type plain Transport
	return cbor.UnmarshalRecord(b, (*plain)(x))
}

// MarshalCBOR implements cbor.Marshaler.
func (x CandidatePath) MarshalCBOR() ([]byte, error) {
	type plain CandidatePath
	p := plain(x)
	fillRequired(&p)
	return cbor.MarshalRecord(p)
}

// UnmarshalCBOR implements cbor.Unmarshaler.
func (x *CandidatePath) UnmarshalCBOR(b []byte) error {
	type plain CandidatePath
	return cbor.UnmarshalRecord(b, (*plain)(x))
}

// MarshalCBOR implements cbor.Marshaler.
func (x EdgeEstimate) MarshalCBOR() ([]byte, error) {
	type plain EdgeEstimate
	p := plain(x)
	fillRequired(&p)
	return cbor.MarshalRecord(p)
}

// UnmarshalCBOR implements cbor.Unmarshaler.
func (x *EdgeEstimate) UnmarshalCBOR(b []byte) error {
	type plain EdgeEstimate
	return cbor.UnmarshalRecord(b, (*plain)(x))
}

// MarshalCBOR implements cbor.Marshaler.
func (x Estimate) MarshalCBOR() ([]byte, error) {
	type plain Estimate
	p := plain(x)
	fillRequired(&p)
	return cbor.MarshalRecord(p)
}

// UnmarshalCBOR implements cbor.Unmarshaler.
func (x *Estimate) UnmarshalCBOR(b []byte) error {
	type plain Estimate
	return cbor.UnmarshalRecord(b, (*plain)(x))
}

// MarshalCBOR implements cbor.Marshaler.
func (x ExitClass) MarshalCBOR() ([]byte, error) {
	type plain ExitClass
	p := plain(x)
	fillRequired(&p)
	return cbor.MarshalRecord(p)
}

// UnmarshalCBOR implements cbor.Unmarshaler.
func (x *ExitClass) UnmarshalCBOR(b []byte) error {
	type plain ExitClass
	return cbor.UnmarshalRecord(b, (*plain)(x))
}

// MarshalCBOR implements cbor.Marshaler.
func (x Tactics) MarshalCBOR() ([]byte, error) {
	type plain Tactics
	p := plain(x)
	fillRequired(&p)
	return cbor.MarshalRecord(p)
}

// UnmarshalCBOR implements cbor.Unmarshaler.
func (x *Tactics) UnmarshalCBOR(b []byte) error {
	type plain Tactics
	return cbor.UnmarshalRecord(b, (*plain)(x))
}

// MarshalCBOR implements cbor.Marshaler.
func (x ProbeBudget) MarshalCBOR() ([]byte, error) {
	type plain ProbeBudget
	p := plain(x)
	fillRequired(&p)
	return cbor.MarshalRecord(p)
}

// UnmarshalCBOR implements cbor.Unmarshaler.
func (x *ProbeBudget) UnmarshalCBOR(b []byte) error {
	type plain ProbeBudget
	return cbor.UnmarshalRecord(b, (*plain)(x))
}

// MarshalCBOR implements cbor.Marshaler.
func (x Switching) MarshalCBOR() ([]byte, error) {
	type plain Switching
	p := plain(x)
	fillRequired(&p)
	return cbor.MarshalRecord(p)
}

// UnmarshalCBOR implements cbor.Unmarshaler.
func (x *Switching) UnmarshalCBOR(b []byte) error {
	type plain Switching
	return cbor.UnmarshalRecord(b, (*plain)(x))
}

// MarshalCBOR implements cbor.Marshaler.
func (x ClassPolicy) MarshalCBOR() ([]byte, error) {
	type plain ClassPolicy
	p := plain(x)
	fillRequired(&p)
	return cbor.MarshalRecord(p)
}

// UnmarshalCBOR implements cbor.Unmarshaler.
func (x *ClassPolicy) UnmarshalCBOR(b []byte) error {
	type plain ClassPolicy
	return cbor.UnmarshalRecord(b, (*plain)(x))
}

// MarshalCBOR implements cbor.Marshaler.
func (x DeviceCreds) MarshalCBOR() ([]byte, error) {
	type plain DeviceCreds
	p := plain(x)
	fillRequired(&p)
	return cbor.MarshalRecord(p)
}

// UnmarshalCBOR implements cbor.Unmarshaler.
func (x *DeviceCreds) UnmarshalCBOR(b []byte) error {
	type plain DeviceCreds
	return cbor.UnmarshalRecord(b, (*plain)(x))
}

// MarshalCBOR implements cbor.Marshaler.
func (x NodeCred) MarshalCBOR() ([]byte, error) {
	type plain NodeCred
	p := plain(x)
	if p.Target == nil {
		p.Target = []byte{}
	}
	if p.Secret == nil {
		p.Secret = []byte{}
	}
	return cbor.MarshalRecord(p)
}

// UnmarshalCBOR implements cbor.Unmarshaler.
func (x *NodeCred) UnmarshalCBOR(b []byte) error {
	type plain NodeCred
	return cbor.UnmarshalRecord(b, (*plain)(x))
}

// MarshalCBOR implements cbor.Marshaler.
func (x EdgeSnapshot) MarshalCBOR() ([]byte, error) {
	type plain EdgeSnapshot
	p := plain(x)
	fillRequired(&p)
	return cbor.MarshalRecord(p)
}

// UnmarshalCBOR implements cbor.Unmarshaler.
func (x *EdgeSnapshot) UnmarshalCBOR(b []byte) error {
	type plain EdgeSnapshot
	return cbor.UnmarshalRecord(b, (*plain)(x))
}

// MarshalCBOR implements cbor.Marshaler.
func (x SnapshotEdge) MarshalCBOR() ([]byte, error) {
	type plain SnapshotEdge
	p := plain(x)
	fillRequired(&p)
	return cbor.MarshalRecord(p)
}

// UnmarshalCBOR implements cbor.Unmarshaler.
func (x *SnapshotEdge) UnmarshalCBOR(b []byte) error {
	type plain SnapshotEdge
	return cbor.UnmarshalRecord(b, (*plain)(x))
}

// MarshalCBOR implements cbor.Marshaler.
func (x ViewFixture) MarshalCBOR() ([]byte, error) {
	type plain ViewFixture
	p := plain(x)
	fillRequired(&p)
	return cbor.MarshalRecord(p)
}

// UnmarshalCBOR implements cbor.Unmarshaler.
func (x *ViewFixture) UnmarshalCBOR(b []byte) error {
	type plain ViewFixture
	return cbor.UnmarshalRecord(b, (*plain)(x))
}
