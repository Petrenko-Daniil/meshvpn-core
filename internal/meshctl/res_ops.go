package meshctl

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"

	"meshvpn.local/core/cbor"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/extsub"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
)

// Resource enum constants matching spec/oplog/README.md §5.
const (
	ResourceKindExtSub      uint64 = 1
	ResourceKindNodeTraffic uint64 = 2

	ResourceSourceHTTPURL uint64 = 1
	ResourceSourceInline  uint64 = 2

	ResourceDeliveryGateway uint64 = 1
	ResourceDeliveryDirect  uint64 = 2

	ResourceCapacityFixed     uint64 = 1
	ResourceCapacityUnknown   uint64 = 2
	ResourceCapacityUnlimited uint64 = 3

	ResourceRebindNever         uint64 = 1
	ResourceRebindManualOnly    uint64 = 2
	ResourceRebindAfterCooldown uint64 = 3

	ResourceStatusActive  uint64 = 1
	ResourceStatusPaused  uint64 = 2
	ResourceStatusDrained uint64 = 3
)

// ResourceSpec configures a Resource Put operation (spec/oplog/README.md §5).
type ResourceSpec struct {
	ID                  []byte   // optional 16-byte resource_id; derived when CreatorKey+IDNonce are set
	CreatorKey          []byte   // optional 32-byte key_id; must be paired with IDNonce
	IDNonce             []byte   // optional 16-byte nonce; must be paired with CreatorKey
	Label               string   // optional on partial Put, 1..64 bytes when set
	Provider            string   // optional [a-z0-9._-]{1,64}
	Kind                uint64   // 0 (omit) | 1 ext_sub | 2 node_traffic
	SourceKind          uint64   // 0 (omit) | 1 http_url | 2 inline
	SourceSealed        []byte   // optional >= 40 bytes AEAD ciphertext
	SecretGen           *uint64  // optional 0..2^63-1
	SourceGen           *uint64  // optional 0..2^63-1
	Delivery            uint64   // 0 (omit -> default gateway) | 1 gateway | 2 direct
	CapacityMode        uint64   // 0 (omit) | 1 fixed | 2 unknown | 3 unlimited
	Capacity            uint64   // 0 (omit) | 1..65535 (forbidden with unlimited)
	RebindPolicy        uint64   // 0 (omit) | 1 never | 2 manual_only | 3 after_cooldown
	CooldownSec         *uint64  // optional 0..2^63-1
	MinDwellSec         *uint64  // optional 0..2^63-1
	Status              uint64   // 0 (omit) | 1 active | 2 paused | 3 drained
	AllowInsecureTLS    bool     // written only when true
	Tags                []string // optional tags [a-z0-9._:-]{1,64}
	ExitTrust           *uint64  // optional 0..100
	MaxSourcesPerPeriod *uint64  // optional 0..65535
	SourcePeriodSec     *uint64  // optional 1..2^63-1
}

// BuildResourcePutBody constructs the OpBody for a Resource Put and returns
// its 16-byte resource_id.
func BuildResourcePutBody(spec ResourceSpec) ([]byte, oplog.OpBody, error) {
	hasCreator := len(spec.CreatorKey) > 0 || len(spec.IDNonce) > 0
	resID := bytes.Clone(spec.ID)
	if hasCreator {
		if len(spec.CreatorKey) != crypto.HashSize {
			return nil, oplog.OpBody{}, fmt.Errorf("creator_key must be 32 bytes, got %d", len(spec.CreatorKey))
		}
		if len(spec.IDNonce) != extsub.ResourceIDSize {
			return nil, oplog.OpBody{}, fmt.Errorf("id_nonce must be 16 bytes, got %d", len(spec.IDNonce))
		}
		derived := oplog.CreatorID(oplog.LabelResourceID, spec.CreatorKey, spec.IDNonce)
		if len(resID) > 0 && !bytes.Equal(resID, derived) {
			return nil, oplog.OpBody{}, errors.New("resource_id does not match CreatorID(creator_key, id_nonce)")
		}
		resID = derived
	}
	if len(resID) != extsub.ResourceIDSize {
		return nil, oplog.OpBody{}, fmt.Errorf("resource_id must be 16 bytes, got %d", len(resID))
	}

	fields := map[uint64]cbor.RawMessage{}
	setField := func(id uint64, v any) error {
		raw, err := marshalField(v)
		if err != nil {
			return err
		}
		fields[id] = raw
		return nil
	}

	if spec.Label != "" {
		if len(spec.Label) > 64 {
			return nil, oplog.OpBody{}, fmt.Errorf("resource label exceeds 64 bytes (%d)", len(spec.Label))
		}
		if err := setField(oplog.ResourceLabel, spec.Label); err != nil {
			return nil, oplog.OpBody{}, err
		}
	}
	if spec.Provider != "" {
		if !validProviderName(spec.Provider) {
			return nil, oplog.OpBody{}, fmt.Errorf("invalid provider %q (expected [a-z0-9._-]{1,64})", spec.Provider)
		}
		if err := setField(oplog.ResourceProvider, spec.Provider); err != nil {
			return nil, oplog.OpBody{}, err
		}
	}
	if spec.Kind != 0 {
		if spec.Kind != ResourceKindExtSub && spec.Kind != ResourceKindNodeTraffic {
			return nil, oplog.OpBody{}, fmt.Errorf("invalid resource kind %d (expected 1 or 2)", spec.Kind)
		}
		if err := setField(oplog.ResourceKind, spec.Kind); err != nil {
			return nil, oplog.OpBody{}, err
		}
	}
	if spec.SourceKind != 0 {
		if spec.SourceKind != ResourceSourceHTTPURL && spec.SourceKind != ResourceSourceInline {
			return nil, oplog.OpBody{}, fmt.Errorf("invalid source_kind %d (expected 1 or 2)", spec.SourceKind)
		}
		if err := setField(oplog.ResourceSourceKind, spec.SourceKind); err != nil {
			return nil, oplog.OpBody{}, err
		}
	}
	if len(spec.SourceSealed) > 0 {
		if len(spec.SourceSealed) < extsub.MinWireSize {
			return nil, oplog.OpBody{}, fmt.Errorf("source_sealed must be at least %d bytes, got %d", extsub.MinWireSize, len(spec.SourceSealed))
		}
		if err := setField(oplog.ResourceSourceSealed, bytes.Clone(spec.SourceSealed)); err != nil {
			return nil, oplog.OpBody{}, err
		}
	}
	if spec.SecretGen != nil {
		if *spec.SecretGen > math.MaxInt64 {
			return nil, oplog.OpBody{}, errors.New("secret_gen exceeds 2^63-1")
		}
		if err := setField(oplog.ResourceSecretGen, *spec.SecretGen); err != nil {
			return nil, oplog.OpBody{}, err
		}
	}
	if spec.SourceGen != nil {
		if *spec.SourceGen > math.MaxInt64 {
			return nil, oplog.OpBody{}, errors.New("source_gen exceeds 2^63-1")
		}
		if err := setField(oplog.ResourceSourceGen, *spec.SourceGen); err != nil {
			return nil, oplog.OpBody{}, err
		}
	}
	if spec.Delivery != 0 {
		if spec.Delivery != ResourceDeliveryGateway && spec.Delivery != ResourceDeliveryDirect {
			return nil, oplog.OpBody{}, fmt.Errorf("invalid delivery %d (expected 1=gateway or 2=direct)", spec.Delivery)
		}
		if err := setField(oplog.ResourceDelivery, spec.Delivery); err != nil {
			return nil, oplog.OpBody{}, err
		}
	}
	if spec.CapacityMode != 0 {
		if spec.CapacityMode < ResourceCapacityFixed || spec.CapacityMode > ResourceCapacityUnlimited {
			return nil, oplog.OpBody{}, fmt.Errorf("invalid capacity_mode %d (expected 1..3)", spec.CapacityMode)
		}
		if err := setField(oplog.ResourceCapacityMode, spec.CapacityMode); err != nil {
			return nil, oplog.OpBody{}, err
		}
	}
	if spec.Capacity != 0 {
		if spec.CapacityMode == ResourceCapacityUnlimited {
			return nil, oplog.OpBody{}, errors.New("capacity cannot be set when capacity_mode is unlimited")
		}
		if spec.Capacity > 65535 {
			return nil, oplog.OpBody{}, fmt.Errorf("capacity %d exceeds 65535", spec.Capacity)
		}
		if err := setField(oplog.ResourceCapacity, spec.Capacity); err != nil {
			return nil, oplog.OpBody{}, err
		}
	}
	if hasCreator {
		if err := setField(oplog.ResourceCreatorKey, bytes.Clone(spec.CreatorKey)); err != nil {
			return nil, oplog.OpBody{}, err
		}
		if err := setField(oplog.ResourceIDNonce, bytes.Clone(spec.IDNonce)); err != nil {
			return nil, oplog.OpBody{}, err
		}
	}
	if spec.RebindPolicy != 0 {
		if spec.RebindPolicy < ResourceRebindNever || spec.RebindPolicy > ResourceRebindAfterCooldown {
			return nil, oplog.OpBody{}, fmt.Errorf("invalid rebind_policy %d (expected 1..3)", spec.RebindPolicy)
		}
		if err := setField(oplog.ResourceRebindPolicy, spec.RebindPolicy); err != nil {
			return nil, oplog.OpBody{}, err
		}
	}
	if spec.CooldownSec != nil {
		if *spec.CooldownSec > math.MaxInt64 {
			return nil, oplog.OpBody{}, errors.New("cooldown_sec exceeds 2^63-1")
		}
		if err := setField(oplog.ResourceCooldownSec, *spec.CooldownSec); err != nil {
			return nil, oplog.OpBody{}, err
		}
	}
	if spec.MinDwellSec != nil {
		if *spec.MinDwellSec > math.MaxInt64 {
			return nil, oplog.OpBody{}, errors.New("min_dwell_sec exceeds 2^63-1")
		}
		if err := setField(oplog.ResourceMinDwellSec, *spec.MinDwellSec); err != nil {
			return nil, oplog.OpBody{}, err
		}
	}
	if spec.AllowInsecureTLS {
		if err := setField(oplog.ResourceAllowInsecureTLS, true); err != nil {
			return nil, oplog.OpBody{}, err
		}
	}
	if spec.Status != 0 {
		if spec.Status < ResourceStatusActive || spec.Status > ResourceStatusDrained {
			return nil, oplog.OpBody{}, fmt.Errorf("invalid resource status %d (expected 1..3)", spec.Status)
		}
		if err := setField(oplog.ResourceStatus, spec.Status); err != nil {
			return nil, oplog.OpBody{}, err
		}
	}
	if len(spec.Tags) > 0 {
		tags := normalizeStringSet(spec.Tags)
		for _, t := range tags {
			if !validResourceTag(t) {
				return nil, oplog.OpBody{}, fmt.Errorf("invalid tag %q (expected [a-z0-9._:-]{1,64})", t)
			}
		}
		if err := setField(oplog.ResourceTags, tags); err != nil {
			return nil, oplog.OpBody{}, err
		}
	}
	if spec.ExitTrust != nil {
		if *spec.ExitTrust > 100 {
			return nil, oplog.OpBody{}, fmt.Errorf("exit_trust %d exceeds 100", *spec.ExitTrust)
		}
		if err := setField(oplog.ResourceExitTrust, *spec.ExitTrust); err != nil {
			return nil, oplog.OpBody{}, err
		}
	}
	if spec.MaxSourcesPerPeriod != nil {
		if *spec.MaxSourcesPerPeriod > 65535 {
			return nil, oplog.OpBody{}, fmt.Errorf("max_sources_per_period %d exceeds 65535", *spec.MaxSourcesPerPeriod)
		}
		if err := setField(oplog.ResourceMaxSourcesPerPeriod, *spec.MaxSourcesPerPeriod); err != nil {
			return nil, oplog.OpBody{}, err
		}
	}
	if spec.SourcePeriodSec != nil {
		if *spec.SourcePeriodSec < 1 || *spec.SourcePeriodSec > math.MaxInt64 {
			return nil, oplog.OpBody{}, fmt.Errorf("source_period_sec %d must be in 1..2^63-1", *spec.SourcePeriodSec)
		}
		if err := setField(oplog.ResourceSourcePeriodSec, *spec.SourcePeriodSec); err != nil {
			return nil, oplog.OpBody{}, err
		}
	}
	if len(fields) == 0 {
		return nil, oplog.OpBody{}, errors.New("resource Put requires at least one field")
	}

	return resID, oplog.OpBody{
		Entity: oplog.EntityRef{Type: oplog.EntityResource, ID: resID},
		Action: oplog.ActionPut,
		Fields: fields,
	}, nil
}

// BuildResourceTombstoneBody constructs the OpBody for a Resource Tombstone.
func BuildResourceTombstoneBody(resourceID []byte) (oplog.OpBody, error) {
	if len(resourceID) != extsub.ResourceIDSize {
		return oplog.OpBody{}, fmt.Errorf("resource_id must be 16 bytes, got %d", len(resourceID))
	}
	return oplog.OpBody{
		Entity: oplog.EntityRef{Type: oplog.EntityResource, ID: bytes.Clone(resourceID)},
		Action: oplog.ActionTombstone,
	}, nil
}

// SeatLeaseAssignSpec configures a SeatLease assignment Put (spec/oplog/README.md §5).
type SeatLeaseAssignSpec struct {
	ResourceID    []byte  // 16 bytes, required
	SeatIdx       uint64  // 0..65534
	LeaseEpoch    uint64  // 0..2^63-1
	HolderKind    uint64  // oplog.HolderDevice (1) or oplog.HolderNode (2)
	HolderID      []byte  // device_id (1..32 bytes) or node_id (32 bytes)
	Slot          *uint64 // Device.slot; required iff HolderKind == oplog.HolderDevice
	State         uint8   // defaults to oplog.SeatActive (1) when 0
	Beneficiary   []byte  // optional 16-byte user_id whose seat this is
	ProfileSealed []byte  // optional >= 40 bytes; must be paired with SecretGen
	SecretGen     *uint64 // required iff ProfileSealed is non-empty
	SourceGen     *uint64 // optional Resource.source_gen
	NotAfter      uint64  // optional Unix seconds
	LoanOfEpoch   *uint64 // optional (< LeaseEpoch)
}

// BuildSeatLeaseAssignBody validates spec, derives the deterministic 32-byte
// lease_id (spec/oplog §5.2), and builds the SeatLease Put OpBody.
func BuildSeatLeaseAssignBody(spec SeatLeaseAssignSpec) (oplog.Hash, oplog.OpBody, error) {
	if len(spec.ResourceID) != extsub.ResourceIDSize {
		return oplog.Hash{}, oplog.OpBody{}, fmt.Errorf("resource_id must be 16 bytes, got %d", len(spec.ResourceID))
	}
	if spec.SeatIdx > extsub.MaxSeatIdx {
		return oplog.Hash{}, oplog.OpBody{}, fmt.Errorf("seat_idx %d exceeds %d", spec.SeatIdx, extsub.MaxSeatIdx)
	}
	if spec.LeaseEpoch > math.MaxInt64 {
		return oplog.Hash{}, oplog.OpBody{}, errors.New("lease_epoch exceeds 2^63-1")
	}
	switch spec.HolderKind {
	case oplog.HolderDevice:
		if len(spec.HolderID) < 1 || len(spec.HolderID) > 32 {
			return oplog.Hash{}, oplog.OpBody{}, fmt.Errorf("device holder_id length %d must be 1..32 bytes", len(spec.HolderID))
		}
		if spec.Slot == nil {
			return oplog.Hash{}, oplog.OpBody{}, errors.New("slot is required for device holder")
		}
		if *spec.Slot > math.MaxInt64 {
			return oplog.Hash{}, oplog.OpBody{}, errors.New("slot exceeds 2^63-1")
		}
	case oplog.HolderNode:
		if len(spec.HolderID) != crypto.HashSize {
			return oplog.Hash{}, oplog.OpBody{}, fmt.Errorf("node holder_id must be 32 bytes, got %d", len(spec.HolderID))
		}
		if spec.Slot != nil {
			return oplog.Hash{}, oplog.OpBody{}, errors.New("slot must be omitted for node holder")
		}
	default:
		return oplog.Hash{}, oplog.OpBody{}, fmt.Errorf("invalid holder_kind %d (expected 1=device or 2=node)", spec.HolderKind)
	}
	state := spec.State
	if state == 0 {
		state = oplog.SeatActive
	}
	if state < oplog.SeatActive || state > oplog.SeatDraining {
		return oplog.Hash{}, oplog.OpBody{}, fmt.Errorf("invalid seat state %d (expected 1..4)", state)
	}
	if len(spec.Beneficiary) > 0 && len(spec.Beneficiary) != extsub.ResourceIDSize {
		return oplog.Hash{}, oplog.OpBody{}, fmt.Errorf("beneficiary user_id must be 16 bytes, got %d", len(spec.Beneficiary))
	}
	if (len(spec.ProfileSealed) > 0) != (spec.SecretGen != nil) {
		return oplog.Hash{}, oplog.OpBody{}, errors.New("profile_sealed and secret_gen must be set together")
	}
	if len(spec.ProfileSealed) > 0 {
		if len(spec.ProfileSealed) < extsub.MinWireSize {
			return oplog.Hash{}, oplog.OpBody{}, fmt.Errorf("profile_sealed must be at least %d bytes, got %d", extsub.MinWireSize, len(spec.ProfileSealed))
		}
		if *spec.SecretGen > math.MaxInt64 {
			return oplog.Hash{}, oplog.OpBody{}, errors.New("secret_gen exceeds 2^63-1")
		}
	}
	if spec.SourceGen != nil && *spec.SourceGen > math.MaxInt64 {
		return oplog.Hash{}, oplog.OpBody{}, errors.New("source_gen exceeds 2^63-1")
	}
	if spec.NotAfter > math.MaxInt64 {
		return oplog.Hash{}, oplog.OpBody{}, errors.New("not_after exceeds 2^63-1")
	}
	if spec.LoanOfEpoch != nil && *spec.LoanOfEpoch >= spec.LeaseEpoch {
		return oplog.Hash{}, oplog.OpBody{}, fmt.Errorf("loan_of_epoch %d must be less than lease_epoch %d", *spec.LoanOfEpoch, spec.LeaseEpoch)
	}

	leaseID := oplog.SeatLeaseID(spec.ResourceID, spec.SeatIdx, spec.LeaseEpoch)
	fields := map[uint64]cbor.RawMessage{}
	setField := func(id uint64, v any) error {
		raw, err := marshalField(v)
		if err != nil {
			return err
		}
		fields[id] = raw
		return nil
	}

	if err := setField(oplog.SeatResource, bytes.Clone(spec.ResourceID)); err != nil {
		return oplog.Hash{}, oplog.OpBody{}, err
	}
	if err := setField(oplog.SeatIdx, spec.SeatIdx); err != nil {
		return oplog.Hash{}, oplog.OpBody{}, err
	}
	if err := setField(oplog.SeatEpoch, spec.LeaseEpoch); err != nil {
		return oplog.Hash{}, oplog.OpBody{}, err
	}
	if err := setField(oplog.SeatHolderKind, spec.HolderKind); err != nil {
		return oplog.Hash{}, oplog.OpBody{}, err
	}
	if err := setField(oplog.SeatHolderID, bytes.Clone(spec.HolderID)); err != nil {
		return oplog.Hash{}, oplog.OpBody{}, err
	}
	if spec.Slot != nil {
		if err := setField(oplog.SeatSlot, *spec.Slot); err != nil {
			return oplog.Hash{}, oplog.OpBody{}, err
		}
	}
	if err := setField(oplog.SeatState, uint64(state)); err != nil {
		return oplog.Hash{}, oplog.OpBody{}, err
	}
	if len(spec.ProfileSealed) > 0 {
		if err := setField(oplog.SeatProfileSealed, bytes.Clone(spec.ProfileSealed)); err != nil {
			return oplog.Hash{}, oplog.OpBody{}, err
		}
		if err := setField(oplog.SeatSecretGen, *spec.SecretGen); err != nil {
			return oplog.Hash{}, oplog.OpBody{}, err
		}
	}
	if len(spec.Beneficiary) > 0 {
		if err := setField(oplog.SeatBeneficiary, bytes.Clone(spec.Beneficiary)); err != nil {
			return oplog.Hash{}, oplog.OpBody{}, err
		}
	}
	if spec.SourceGen != nil {
		if err := setField(oplog.SeatSourceGen, *spec.SourceGen); err != nil {
			return oplog.Hash{}, oplog.OpBody{}, err
		}
	}
	if spec.NotAfter > 0 {
		if err := setField(oplog.SeatNotAfter, spec.NotAfter); err != nil {
			return oplog.Hash{}, oplog.OpBody{}, err
		}
	}
	if spec.LoanOfEpoch != nil {
		if err := setField(oplog.SeatLoanOfEpoch, *spec.LoanOfEpoch); err != nil {
			return oplog.Hash{}, oplog.OpBody{}, err
		}
	}

	return leaseID, oplog.OpBody{
		Entity: oplog.EntityRef{Type: oplog.EntitySeatLease, ID: bytes.Clone(leaseID[:])},
		Action: oplog.ActionPut,
		Fields: fields,
	}, nil
}

// SeatLeaseReleaseSpec configures a SeatLease release or cooldown Put.
type SeatLeaseReleaseSpec struct {
	LeaseID       []byte // 32 bytes; if empty, derived from ResourceID+SeatIdx+LeaseEpoch
	ResourceID    []byte // 16 bytes (used when LeaseID is empty)
	SeatIdx       uint64 // used when LeaseID is empty
	LeaseEpoch    uint64 // used when LeaseID is empty
	State         uint8  // oplog.SeatCooldown (2) or oplog.SeatReleased (3); 0 picks Cooldown if CooldownUntil>0 else Released
	CooldownUntil uint64 // optional HLC uint64 lower bound for the next epoch
}

// BuildSeatLeaseReleaseBody builds a partial SeatLease Put moving a lease to
// cooldown or released state.
func BuildSeatLeaseReleaseBody(spec SeatLeaseReleaseSpec) (oplog.Hash, oplog.OpBody, error) {
	var leaseID oplog.Hash
	if len(spec.LeaseID) > 0 {
		if len(spec.LeaseID) != crypto.HashSize {
			return oplog.Hash{}, oplog.OpBody{}, fmt.Errorf("lease_id must be 32 bytes, got %d", len(spec.LeaseID))
		}
		copy(leaseID[:], spec.LeaseID)
	} else {
		if len(spec.ResourceID) != extsub.ResourceIDSize {
			return oplog.Hash{}, oplog.OpBody{}, fmt.Errorf("resource_id must be 16 bytes, got %d", len(spec.ResourceID))
		}
		if spec.SeatIdx > extsub.MaxSeatIdx {
			return oplog.Hash{}, oplog.OpBody{}, fmt.Errorf("seat_idx %d exceeds %d", spec.SeatIdx, extsub.MaxSeatIdx)
		}
		if spec.LeaseEpoch > math.MaxInt64 {
			return oplog.Hash{}, oplog.OpBody{}, errors.New("lease_epoch exceeds 2^63-1")
		}
		leaseID = oplog.SeatLeaseID(spec.ResourceID, spec.SeatIdx, spec.LeaseEpoch)
	}

	state := spec.State
	if state == 0 {
		if spec.CooldownUntil > 0 {
			state = oplog.SeatCooldown
		} else {
			state = oplog.SeatReleased
		}
	}
	if state != oplog.SeatCooldown && state != oplog.SeatReleased {
		return oplog.Hash{}, oplog.OpBody{}, fmt.Errorf("release state must be cooldown (2) or released (3), got %d", state)
	}
	if spec.CooldownUntil > math.MaxInt64 {
		return oplog.Hash{}, oplog.OpBody{}, errors.New("cooldown_until exceeds 2^63-1")
	}

	fields := map[uint64]cbor.RawMessage{}
	stRaw, err := marshalField(uint64(state))
	if err != nil {
		return oplog.Hash{}, oplog.OpBody{}, err
	}
	fields[oplog.SeatState] = stRaw
	if spec.CooldownUntil > 0 {
		cuRaw, err := marshalField(spec.CooldownUntil)
		if err != nil {
			return oplog.Hash{}, oplog.OpBody{}, err
		}
		fields[oplog.SeatCooldownUntil] = cuRaw
	}

	return leaseID, oplog.OpBody{
		Entity: oplog.EntityRef{Type: oplog.EntitySeatLease, ID: bytes.Clone(leaseID[:])},
		Action: oplog.ActionPut,
		Fields: fields,
	}, nil
}

// BuildSeatLeaseTombstoneBody constructs the OpBody for a SeatLease Tombstone.
func BuildSeatLeaseTombstoneBody(leaseID []byte) (oplog.OpBody, error) {
	if len(leaseID) != crypto.HashSize {
		return oplog.OpBody{}, fmt.Errorf("lease_id must be 32 bytes, got %d", len(leaseID))
	}
	return oplog.OpBody{
		Entity: oplog.EntityRef{Type: oplog.EntitySeatLease, ID: bytes.Clone(leaseID)},
		Action: oplog.ActionTombstone,
	}, nil
}

// SeatAssignPlan holds the derived epoch, lease_id, anchoring Deps, and HLC
// lower bound for assigning a seat per spec/oplog/README.md §5.4.
type SeatAssignPlan struct {
	Epoch      uint64
	LeaseID    oplog.Hash
	Deps       [][]byte
	MaxDepTime uint64
}

// PlanSeatAssign computes the next lease_epoch, deterministic lease_id, and
// anchoring Deps for (resourceID, seatIdx) against ev/st/set at candidate
// timestamp atHLC (0 skips time-based cooldown/dwell pre-checks).
func PlanSeatAssign(ev *oplog.Evaluator, st *oplog.State, set *oplog.Set, resourceID []byte, seatIdx, atHLC uint64) (*SeatAssignPlan, error) {
	if len(resourceID) != extsub.ResourceIDSize {
		return nil, fmt.Errorf("resource_id must be 16 bytes, got %d", len(resourceID))
	}
	if seatIdx > extsub.MaxSeatIdx {
		return nil, fmt.Errorf("seat_idx %d exceeds %d", seatIdx, extsub.MaxSeatIdx)
	}
	resKey := oplog.EntityKey{Type: oplog.EntityResource, ID: string(resourceID)}
	resFields, ok := st.Entities[resKey]
	if !ok {
		return nil, fmt.Errorf("resource %x not found", resourceID)
	}
	if fieldUintOr(resFields, oplog.ResourceKind, 0) != ResourceKindExtSub {
		return nil, fmt.Errorf("resource %x is not an ext_sub resource", resourceID)
	}
	capMode := fieldUintOr(resFields, oplog.ResourceCapacityMode, ResourceCapacityUnknown)
	// A seat at or past the capacity would be shed, never compiled (spec/oplog
	// §5.4); the defaults match that projection.
	if capMode == ResourceCapacityFixed || capMode == ResourceCapacityUnknown {
		var def uint64
		if capMode == ResourceCapacityUnknown {
			def = 4
		}
		capacity := fieldUintOr(resFields, oplog.ResourceCapacity, def)
		if seatIdx >= capacity {
			return nil, fmt.Errorf("seat %d exceeds resource capacity %d", seatIdx, capacity)
		}
	}

	resDeps, maxDepTime, err := resourceAnchorDeps(st, resourceID)
	if err != nil {
		return nil, err
	}

	proj := ev.Seats()
	cur, hasSeat := proj.Seat(resourceID, seatIdx)
	if !hasSeat {
		leaseID := oplog.SeatLeaseID(resourceID, seatIdx, 0)
		return &SeatAssignPlan{
			Epoch:      0,
			LeaseID:    leaseID,
			Deps:       resDeps,
			MaxDepTime: maxDepTime,
		}, nil
	}

	if cur.State == oplog.SeatActive || cur.State == oplog.SeatDraining {
		return nil, fmt.Errorf("seat %d of resource %x is already %s (epoch %d); release it first",
			seatIdx, resourceID, seatStateName(cur.State), cur.Epoch)
	}

	rebind := fieldUintOr(resFields, oplog.ResourceRebindPolicy, ResourceRebindAfterCooldown)
	if rebind == ResourceRebindNever {
		return nil, fmt.Errorf("cannot rebind seat %d of resource %x: rebind_policy is never", seatIdx, resourceID)
	}

	relHash, relTime, err := findReleaseOp(ev, st, set, cur.LeaseID)
	if err != nil {
		return nil, fmt.Errorf("seat %d epoch %d release op: %w", seatIdx, cur.Epoch, err)
	}

	// Pre-check cooldown and min_dwell when a candidate timestamp is supplied.
	if atHLC > 0 {
		leaseFields := st.Entities[oplog.EntityKey{Type: oplog.EntitySeatLease, ID: string(cur.LeaseID)}]
		cooldownUntil := fieldUintOr(leaseFields, oplog.SeatCooldownUntil, 0)
		if atHLC < cooldownUntil {
			remMs := int64(cooldownUntil>>16) - int64(atHLC>>16)
			if remMs < 0 {
				remMs = 0
			}
			return nil, fmt.Errorf("seat %d is in cooldown (%ds remaining)", seatIdx, (remMs+999)/1000)
		}
		cooldownSec := fieldUintOr(resFields, oplog.ResourceCooldownSec, 0)
		if (atHLC >> 16) < satAddSec(relTime>>16, cooldownSec) {
			needMs := satAddSec(relTime>>16, cooldownSec)
			remMs := needMs - (atHLC >> 16)
			return nil, fmt.Errorf("seat %d resource cooldown_sec (%ds) active (%ds remaining)", seatIdx, cooldownSec, (remMs+999)/1000)
		}
		if !seatHolderGone(st, cur.Holder) {
			delivery := fieldUintOr(resFields, oplog.ResourceDelivery, ResourceDeliveryGateway)
			dwellDef := uint64(0)
			if delivery == ResourceDeliveryDirect {
				dwellDef = 604800
			}
			minDwell := fieldUintOr(resFields, oplog.ResourceMinDwellSec, dwellDef)
			if holderTime, ok := opTimeInSet(set, cur.HolderOp); ok && (atHLC>>16) < satAddSec(holderTime>>16, minDwell) {
				remMs := satAddSec(holderTime>>16, minDwell) - (atHLC >> 16)
				return nil, fmt.Errorf("seat %d min_dwell_sec (%ds) not elapsed (%ds remaining)", seatIdx, minDwell, (remMs+999)/1000)
			}
		}
	}

	nextEpoch := cur.Epoch + 1
	if nextEpoch > math.MaxInt64 {
		return nil, errors.New("lease_epoch overflow")
	}
	deps := append(resDeps, bytes.Clone(relHash[:]))
	deps = sortUniqueDeps(deps)
	if relTime > maxDepTime {
		maxDepTime = relTime
	}

	return &SeatAssignPlan{
		Epoch:      nextEpoch,
		LeaseID:    oplog.SeatLeaseID(resourceID, seatIdx, nextEpoch),
		Deps:       deps,
		MaxDepTime: maxDepTime,
	}, nil
}

// SeatReleasePlan holds the parameters and Deps for releasing a seat.
type SeatReleasePlan struct {
	Epoch         uint64
	LeaseID       oplog.Hash
	State         uint8
	CooldownUntil uint64
	Deps          [][]byte
	MaxDepTime    uint64
}

// PlanSeatRelease computes the release state, cooldown_until HLC, and causal
// Deps for releasing the current active/draining epoch of (resourceID, seatIdx).
func PlanSeatRelease(ev *oplog.Evaluator, st *oplog.State, set *oplog.Set, resourceID []byte, seatIdx uint64, nowMs int64, extraCooldownSec uint64) (*SeatReleasePlan, error) {
	if len(resourceID) != extsub.ResourceIDSize {
		return nil, fmt.Errorf("resource_id must be 16 bytes, got %d", len(resourceID))
	}
	if seatIdx > extsub.MaxSeatIdx {
		return nil, fmt.Errorf("seat_idx %d exceeds %d", seatIdx, extsub.MaxSeatIdx)
	}
	resKey := oplog.EntityKey{Type: oplog.EntityResource, ID: string(resourceID)}
	resFields, ok := st.Entities[resKey]
	if !ok {
		return nil, fmt.Errorf("resource %x not found", resourceID)
	}

	proj := ev.Seats()
	cur, hasSeat := proj.Seat(resourceID, seatIdx)
	if !hasSeat {
		return nil, fmt.Errorf("seat %d of resource %x is not assigned", seatIdx, resourceID)
	}
	if cur.State == oplog.SeatReleased || cur.State == oplog.SeatCooldown {
		return nil, fmt.Errorf("seat %d of resource %x is already %s (epoch %d)",
			seatIdx, resourceID, seatStateName(cur.State), cur.Epoch)
	}

	resDeps, maxDepTime, err := resourceAnchorDeps(st, resourceID)
	if err != nil {
		return nil, err
	}
	deps := append(resDeps, bytes.Clone(cur.HolderOp[:]))
	deps = sortUniqueDeps(deps)
	if ht, ok := opTimeInSet(set, cur.HolderOp); ok && ht > maxDepTime {
		maxDepTime = ht
	}

	resCooldown := fieldUintOr(resFields, oplog.ResourceCooldownSec, 0)
	cooldownSec := max(resCooldown, extraCooldownSec)

	baseMs := nowMs
	if depMs := int64(maxDepTime >> 16); depMs > baseMs { //nolint:gosec // G115: 48-bit physical ms fits in int64
		baseMs = depMs
	}
	state := oplog.SeatReleased
	var cooldownUntil uint64
	if cooldownSec > 0 {
		state = oplog.SeatCooldown
		if cooldownSec > uint64(hlc.MaxPhysical-baseMs)/1000 {
			return nil, errors.New("cooldown duration overflows HLC range")
		}
		cooldownUntil = hlc.New(baseMs+int64(cooldownSec)*1000, 0).Uint64() //nolint:gosec // G115: range checked above
	}

	var leaseID oplog.Hash
	copy(leaseID[:], cur.LeaseID)
	return &SeatReleasePlan{
		Epoch:         cur.Epoch,
		LeaseID:       leaseID,
		State:         state,
		CooldownUntil: cooldownUntil,
		Deps:          deps,
		MaxDepTime:    maxDepTime,
	}, nil
}

// VerifySeatAssignment evaluates rawOp on top of set and asserts that
// Evaluator.Seats() promotes opHash to the current epoch without raising an
// alarm (such as seat_rebind_blocked, seat_source_budget, or seat_conflict).
func VerifySeatAssignment(ch *chain.Chain, set *oplog.Set, rawOp []byte, opHash oplog.Hash, resourceID []byte, seatIdx, wantEpoch uint64, now hlc.Timestamp) error {
	tmp := oplog.NewSet()
	if set != nil {
		tmp.Merge(set)
	}
	if _, err := tmp.Add(rawOp); err != nil {
		return fmt.Errorf("oplog add: %w", err)
	}
	ev := oplog.NewEvaluator(ch, tmp, now)
	proj := ev.Seats()
	for _, al := range proj.Alarms {
		if al.Op == opHash {
			return fmt.Errorf("seat assignment rejected by projection: %s", al.Code)
		}
	}
	v, ok := proj.Seat(resourceID, seatIdx)
	if !ok || v.HolderOp != opHash || v.Epoch != wantEpoch {
		return fmt.Errorf("seat assignment did not become current epoch %d for resource %x seat %d", wantEpoch, resourceID, seatIdx)
	}
	return nil
}

func resourceAnchorDeps(st *oplog.State, resourceID []byte) ([][]byte, uint64, error) {
	resKey := oplog.EntityKey{Type: oplog.EntityResource, ID: string(resourceID)}
	winners := st.Winners[resKey]
	kindWin, ok := winners[oplog.ResourceKind]
	if !ok {
		return nil, 0, fmt.Errorf("resource %x has no winning kind op for anchoring", resourceID)
	}
	deps := [][]byte{bytes.Clone(kindWin.OpHash[:])}
	maxTime := kindWin.Time
	if cw, hasCreator := winners[oplog.ResourceCreatorKey]; hasCreator && cw.OpHash != kindWin.OpHash {
		deps = append(deps, bytes.Clone(cw.OpHash[:]))
		if cw.Time > maxTime {
			maxTime = cw.Time
		}
	}
	return sortUniqueDeps(deps), maxTime, nil
}

func findReleaseOp(ev *oplog.Evaluator, st *oplog.State, set *oplog.Set, leaseID []byte) (oplog.Hash, uint64, error) {
	lk := oplog.EntityKey{Type: oplog.EntitySeatLease, ID: string(leaseID)}
	if w, ok := st.Winners[lk][oplog.SeatState]; ok {
		var s uint64
		if raw, has := w.Fields[oplog.SeatState]; has && unmarshalCBOR(raw, &s) == nil {
			if s == uint64(oplog.SeatCooldown) || s == uint64(oplog.SeatReleased) {
				return w.OpHash, w.Time, nil
			}
		}
	}
	// Fallback: scan valid ops in set for the latest release Put of leaseID
	// (covers cases where the lease entity was subsequently tombstoned).
	var bestHash oplog.Hash
	var bestTime uint64
	found := false
	for _, h := range set.Hashes() {
		if !ev.Valid(h) {
			continue
		}
		copies, ok := set.Copies(h)
		if !ok || len(copies) == 0 {
			continue
		}
		op, err := oplog.Decode(copies[0])
		if err != nil {
			continue
		}
		if op.Body.Action != oplog.ActionPut || op.Body.Entity.Type != oplog.EntitySeatLease || !bytes.Equal(op.Body.Entity.ID, leaseID) {
			continue
		}
		raw, has := op.Body.Fields[oplog.SeatState]
		if !has {
			continue
		}
		var s uint64
		if unmarshalCBOR(raw, &s) != nil || (s != uint64(oplog.SeatCooldown) && s != uint64(oplog.SeatReleased)) {
			continue
		}
		if !found || op.Time > bestTime || (op.Time == bestTime && bytes.Compare(h[:], bestHash[:]) > 0) {
			bestHash = h
			bestTime = op.Time
			found = true
		}
	}
	if !found {
		return oplog.Hash{}, 0, errors.New("no valid release/cooldown op found for previous epoch")
	}
	return bestHash, bestTime, nil
}

func opTimeInSet(set *oplog.Set, h oplog.Hash) (uint64, bool) {
	if set == nil {
		return 0, false
	}
	copies, ok := set.Copies(h)
	if !ok || len(copies) == 0 {
		return 0, false
	}
	op, err := oplog.Decode(copies[0])
	if err != nil {
		return 0, false
	}
	return op.Time, true
}

func seatHolderGone(st *oplog.State, h oplog.Holder) bool {
	switch h.Kind {
	case oplog.HolderDevice:
		f, ok := st.Entities[oplog.EntityKey{Type: oplog.EntityDevice, ID: string(h.ID)}]
		if !ok {
			return true
		}
		raw, ok := f[oplog.DeviceSlot]
		if !ok {
			return true
		}
		var slot uint64
		if err := unmarshalCBOR(raw, &slot); err != nil {
			return true
		}
		return slot != h.Slot
	default:
		_, ok := st.Entities[oplog.EntityKey{Type: oplog.EntityNode, ID: string(h.ID)}]
		return !ok
	}
}

func sortUniqueDeps(deps [][]byte) [][]byte {
	slices.SortFunc(deps, bytes.Compare)
	return slices.CompactFunc(deps, bytes.Equal)
}

func satAddSec(ms, sec uint64) uint64 {
	if sec > (math.MaxUint64-ms)/1000 {
		return math.MaxUint64
	}
	return ms + 1000*sec
}

func fieldUintOr(fields map[uint64]cbor.RawMessage, id, def uint64) uint64 {
	raw, ok := fields[id]
	if !ok {
		return def
	}
	var v uint64
	if err := unmarshalCBOR(raw, &v); err != nil {
		return def
	}
	return v
}

func fieldStringOr(fields map[uint64]cbor.RawMessage, id uint64, def string) string {
	raw, ok := fields[id]
	if !ok {
		return def
	}
	var v string
	if err := unmarshalCBOR(raw, &v); err != nil {
		return def
	}
	return v
}

func fieldBytesOr(fields map[uint64]cbor.RawMessage, id uint64) []byte {
	raw, ok := fields[id]
	if !ok {
		return nil
	}
	var v []byte
	if err := unmarshalCBOR(raw, &v); err != nil {
		return nil
	}
	return v
}

func fieldStringsOr(fields map[uint64]cbor.RawMessage, id uint64) []string {
	raw, ok := fields[id]
	if !ok {
		return nil
	}
	var v []string
	if err := unmarshalCBOR(raw, &v); err != nil {
		return nil
	}
	return v
}

func validProviderName(s string) bool {
	if len(s) < 1 || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		alnum := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
		if !alnum && strings.IndexByte("._-", c) < 0 {
			return false
		}
	}
	return true
}

func validResourceTag(s string) bool {
	if len(s) < 1 || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		alnum := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
		if !alnum && strings.IndexByte("._:-", c) < 0 {
			return false
		}
	}
	return true
}

func seatStateName(s uint8) string {
	switch s {
	case oplog.SeatActive:
		return "active"
	case oplog.SeatCooldown:
		return "cooldown"
	case oplog.SeatReleased:
		return "released"
	case oplog.SeatDraining:
		return "draining"
	default:
		return fmt.Sprintf("state(%d)", s)
	}
}

func holderKindName(k uint64) string {
	switch k {
	case oplog.HolderDevice:
		return "device"
	case oplog.HolderNode:
		return "node"
	default:
		return fmt.Sprintf("kind(%d)", k)
	}
}

func resourceKindName(k uint64) string {
	switch k {
	case ResourceKindExtSub:
		return "ext_sub"
	case ResourceKindNodeTraffic:
		return "node_traffic"
	default:
		return fmt.Sprintf("kind(%d)", k)
	}
}

func resourceSourceKindName(k uint64) string {
	switch k {
	case ResourceSourceHTTPURL:
		return "http_url"
	case ResourceSourceInline:
		return "inline"
	default:
		return "none"
	}
}

func resourceDeliveryName(d uint64) string {
	switch d {
	case ResourceDeliveryGateway:
		return "gateway"
	case ResourceDeliveryDirect:
		return "direct"
	default:
		return fmt.Sprintf("delivery(%d)", d)
	}
}

func resourceCapModeName(m uint64) string {
	switch m {
	case ResourceCapacityFixed:
		return "fixed"
	case ResourceCapacityUnknown:
		return "unknown"
	case ResourceCapacityUnlimited:
		return "unlimited"
	default:
		return fmt.Sprintf("mode(%d)", m)
	}
}

func resourceStatusName(s uint64) string {
	switch s {
	case ResourceStatusActive:
		return "active"
	case ResourceStatusPaused:
		return "paused"
	case ResourceStatusDrained:
		return "drained"
	default:
		return fmt.Sprintf("status(%d)", s)
	}
}

func resourceRebindName(r uint64) string {
	switch r {
	case ResourceRebindNever:
		return "never"
	case ResourceRebindManualOnly:
		return "manual_only"
	case ResourceRebindAfterCooldown:
		return "after_cooldown"
	default:
		return fmt.Sprintf("rebind(%d)", r)
	}
}
