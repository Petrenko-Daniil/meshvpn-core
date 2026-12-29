package oplog

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"strings"

	"meshvpn.local/core/cbor"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/crypto"
)

// Entity types of the resource layer (README §5, ADR-0032, ADR-0033).
const (
	EntityResource       uint8 = 7
	EntitySeatLease      uint8 = 8
	EntityGroup          uint8 = 9
	EntityResourcePolicy uint8 = 10
	EntityQuotaPool      uint8 = 11
)

// Field ids of the resource layer and the ADR-0033 fields of User and Node
// (README §5).
const (
	NodeGroups    uint64 = 11
	NodeExitTrust uint64 = 12

	UserGroups uint64 = 5
	UserTags   uint64 = 6

	ResourceLabel               uint64 = 1
	ResourceProvider            uint64 = 2
	ResourceKind                uint64 = 3
	ResourceSourceKind          uint64 = 4
	ResourceSourceSealed        uint64 = 5
	ResourceSecretGen           uint64 = 6
	ResourceSourceGen           uint64 = 7
	ResourceDelivery            uint64 = 8
	ResourceCapacityMode        uint64 = 9
	ResourceCapacity            uint64 = 10
	ResourceOwnerUser           uint64 = 11
	ResourcePoolSeats           uint64 = 12
	ResourceCreatorKey          uint64 = 13
	ResourceIDNonce             uint64 = 14
	ResourceLifetime            uint64 = 15
	ResourcePeriod              uint64 = 16
	ResourceQuotaBytes          uint64 = 17
	ResourceExpireAt            uint64 = 18
	ResourceCoherence           uint64 = 19
	ResourceHomeCohort          uint64 = 20
	ResourceRebindPolicy        uint64 = 21
	ResourceCooldownSec         uint64 = 22
	ResourceMinDwellSec         uint64 = 23
	ResourceAllocatorNode       uint64 = 24
	ResourceFetcherNode         uint64 = 25
	ResourceRefreshSec          uint64 = 26
	ResourceAllowInsecureTLS    uint64 = 27
	ResourceStatus              uint64 = 28
	ResourceTags                uint64 = 29
	ResourceMonitor             uint64 = 30
	ResourcePacing              uint64 = 31
	ResourceLoan                uint64 = 32
	ResourceExitTrust           uint64 = 33
	ResourceMaxSourcesPerPeriod uint64 = 34
	ResourceSourcePeriodSec     uint64 = 35

	SeatResource      uint64 = 1
	SeatIdx           uint64 = 2
	SeatEpoch         uint64 = 3
	SeatHolderKind    uint64 = 4
	SeatHolderID      uint64 = 5
	SeatSlot          uint64 = 6
	SeatState         uint64 = 7
	SeatCooldownUntil uint64 = 8
	SeatProfileSealed uint64 = 9
	SeatSecretGen     uint64 = 10
	SeatBeneficiary   uint64 = 11
	SeatSourceGen     uint64 = 12
	SeatNotAfter      uint64 = 13
	SeatLoanOfEpoch   uint64 = 14

	GroupName uint64 = 1
	GroupKind uint64 = 2
	GroupRank uint64 = 3
	GroupTags uint64 = 4

	PolicyLabel       uint64 = 1
	PolicyResources   uint64 = 2
	PolicySubjects    uint64 = 3
	PolicyRole        uint64 = 4
	PolicyEffect      uint64 = 5
	PolicyPriority    uint64 = 6
	PolicyMaxSeats    uint64 = 7
	PolicyClasses     uint64 = 8
	PolicyShrinkOrder uint64 = 9
	PolicyLend        uint64 = 10
	PolicyNotAfter    uint64 = 11
	PolicyCreatorKey  uint64 = 12
	PolicyIDNonce     uint64 = 13

	PoolLabel          uint64 = 1
	PoolResources      uint64 = 2
	PoolSide           uint64 = 3
	PoolParent         uint64 = 4
	PoolMembers        uint64 = 5
	PoolGuaranteedPPM  uint64 = 6
	PoolCeilPPM        uint64 = 7
	PoolWeight         uint64 = 8
	PoolWeightMode     uint64 = 9
	PoolMemberCapBytes uint64 = 10
	PoolSlack          uint64 = 11
	PoolCreatorKey     uint64 = 12
	PoolIDNonce        uint64 = 13
)

// SeatLease holder kinds and states (README §5).
const (
	HolderDevice uint64 = 1
	HolderNode   uint64 = 2

	SeatActive   uint8 = 1
	SeatCooldown uint8 = 2
	SeatReleased uint8 = 3
	SeatDraining uint8 = 4
)

// Labels of the creator-derived ids (README §5.2).
const (
	LabelResourceID = "resource-id"
	LabelPolicyID   = "policy-id"
	LabelPoolID     = "pool-id"
	LabelUserID     = "user-id"
	LabelDeviceID   = "device-id"
)

// createScope is the narrower scope of ADR-0041's addendum: it authorizes
// only (User, Put) and (Device, Put), and only self-created (README §5.2,
// §6 steps 3, 8c).
const createScope = "users:create"

// ownSuffix qualifies a res:* scope to entities the author owns (README §5.3).
const ownSuffix = "@own"

// authorityLabelPrefix starts the Label of an authority issuer key (README §5.2).
const authorityLabelPrefix = "authority "

// SeatLeaseID returns the deterministic SeatLease entity id (README §5.2):
// BLAKE2b-256(L("seat-lease") || lp(resource_id) || u64(seat_idx) || u64(lease_epoch)).
func SeatLeaseID(resourceID []byte, seatIdx, epoch uint64) Hash {
	msg := lpBytes(label("seat-lease"), resourceID)
	msg = binary.BigEndian.AppendUint64(msg, seatIdx)
	msg = binary.BigEndian.AppendUint64(msg, epoch)
	return crypto.Sum(msg)
}

// CreatorID returns a creator-derived 16-byte entity id (README §5.2):
// BLAKE2b-256(L(label) || lp(creator_key) || lp(id_nonce))[0:16], with label
// one of LabelResourceID, LabelPolicyID, LabelPoolID.
func CreatorID(lbl string, creatorKey, nonce []byte) []byte {
	h := crypto.Sum(lpBytes(lpBytes(label(lbl), creatorKey), nonce))
	return bytes.Clone(h[:16])
}

// AuthorityNode returns the node_id of an authority issuer key: a key with
// Role service and Label "authority " followed by 64 lowercase hex digits.
func AuthorityNode(kd chain.KeyDef) ([]byte, bool) {
	if kd.Role != chain.RoleService || !strings.HasPrefix(kd.Label, authorityLabelPrefix) {
		return nil, false
	}
	h := kd.Label[len(authorityLabelPrefix):]
	if len(h) != 64 {
		return nil, false
	}
	for i := 0; i < len(h); i++ {
		if c := h[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return nil, false
		}
	}
	id, err := hex.DecodeString(h)
	return id, err == nil
}

// --- field checks (README §5, §5.3, §6 step 7c) ---

const maxU32 = 1<<32 - 1

func textBytes(lo, hi int) fieldCheck {
	return func(v any) bool { s, ok := v.(string); return ok && len(s) >= lo && len(s) <= hi }
}

func charsetText(lo, hi int, ok func(c byte) bool) fieldCheck {
	return func(v any) bool {
		s, isText := v.(string)
		if !isText || len(s) < lo || len(s) > hi {
			return false
		}
		for i := 0; i < len(s); i++ {
			if !ok(s[i]) {
				return false
			}
		}
		return true
	}
}

func lowerAlnum(c byte) bool { return c >= 'a' && c <= 'z' || c >= '0' && c <= '9' }

// isTag matches [a-z0-9._:-]{1,64}.
var isTag = charsetText(1, 64, func(c byte) bool { return lowerAlnum(c) || strings.IndexByte("._:-", c) >= 0 })

// providerName matches [a-z0-9._-]{1,64}.
var providerName = charsetText(1, 64, func(c byte) bool { return lowerAlnum(c) || strings.IndexByte("._-", c) >= 0 })

// homeCohort matches [A-Z]{2}(/AS[1-9][0-9]{0,9})?.
func homeCohort(v any) bool {
	s, ok := v.(string)
	if !ok || len(s) < 2 || !upper(s[0]) || !upper(s[1]) {
		return false
	}
	if len(s) == 2 {
		return true
	}
	rest := s[2:]
	if !strings.HasPrefix(rest, "/AS") {
		return false
	}
	num := rest[3:]
	if len(num) < 1 || len(num) > 10 || num[0] == '0' {
		return false
	}
	for i := 0; i < len(num); i++ {
		if num[i] < '0' || num[i] > '9' {
			return false
		}
	}
	return true
}

func upper(c byte) bool { return c >= 'A' && c <= 'Z' }

func bytesMin(lo int) fieldCheck {
	return func(v any) bool { b, ok := v.([]byte); return ok && len(b) >= lo }
}

// bytesList is an array of byte strings of lo..hi bytes, strictly ascending.
func bytesList(lo, hi int) fieldCheck {
	return func(v any) bool {
		l, ok := v.([]any)
		if !ok {
			return false
		}
		bs := make([][]byte, 0, len(l))
		for _, x := range l {
			b, ok := x.([]byte)
			if !ok || len(b) < lo || len(b) > hi {
				return false
			}
			bs = append(bs, b)
		}
		return strictlyAscending(bs)
	}
}

// tagList is an array of tags, strictly ascending.
func tagList(v any) bool {
	l, ok := v.([]any)
	if !ok {
		return false
	}
	bs := make([][]byte, 0, len(l))
	for _, x := range l {
		if !isTag(x) {
			return false
		}
		bs = append(bs, []byte(x.(string)))
	}
	return strictlyAscending(bs)
}

// uintList is an array of uint64 0..2^63-1, strictly ascending.
func uintList(v any) bool {
	l, ok := v.([]any)
	if !ok {
		return false
	}
	var prev uint64
	for i, x := range l {
		n, ok := x.(uint64)
		if !ok || n > maxInt || i > 0 && n <= prev {
			return false
		}
		prev = n
	}
	return true
}

// shrinkOrder is an array of uints 1..255 without duplicates, in any order.
func shrinkOrder(v any) bool {
	l, ok := v.([]any)
	if !ok {
		return false
	}
	seen := map[uint64]bool{}
	for _, x := range l {
		n, ok := x.(uint64)
		if !ok || n < 1 || n > 255 || seen[n] {
			return false
		}
		seen[n] = true
	}
	return true
}

// record checks a §5.3 record: a uint-keyed map whose known fields pass
// their checks; unknown keys are ignored.
func record(checks map[uint64]fieldCheck, extra func(m map[any]any) bool) fieldCheck {
	return func(v any) bool {
		m, ok := uintKeyed(v)
		if !ok {
			return false
		}
		for f, c := range checks {
			if x, has := m[f]; has && !c(x) {
				return false
			}
		}
		return extra == nil || extra(m)
	}
}

func has(m map[any]any, f uint64) bool { _, ok := m[f]; return ok }

var (
	u32 = uintIn(0, maxU32)
	ppm = uintIn(0, 1_000_000)

	selector = record(map[uint64]fieldCheck{1: bytesList(1, 32), 2: bytesList(16, 16), 3: bytesList(1, 32),
		4: bytesList(16, 16), 5: tagList, 6: uintIn(1, 3)}, nil)
	resourceSelector = record(map[uint64]fieldCheck{1: bytesList(16, 16), 2: tagList, 3: uintList}, nil)
	period           = record(map[uint64]fieldCheck{1: u63, 2: uintIn(1, 3), 3: uintIn(1, 366)},
		func(m map[any]any) bool {
			if !has(m, 1) || !has(m, 2) {
				return false
			}
			unit := m[uint64(2)].(uint64)
			return has(m, 3) == (unit == 2 || unit == 3)
		})
	lendParams = record(map[uint64]fieldCheck{1: isBool, 2: selector, 3: isBool, 4: u32, 5: u63,
		6: uintIn(1, 2), 7: u32},
		func(m map[any]any) bool {
			ret, _ := m[uint64(6)].(uint64)
			return has(m, 7) == (ret == 2)
		})
	tierParams    = record(map[uint64]fieldCheck{1: u32, 2: u32, 3: u32, 4: u32, 5: u63}, nil)
	monitorParams = record(map[uint64]fieldCheck{1: uintIn(1, 2), 2: tierParams, 3: tierParams, 4: tierParams}, nil)
	pacingParams  = record(map[uint64]fieldCheck{1: ppm, 2: ppm, 3: ppm, 4: ppm, 5: uintIn(1, 2), 6: ppm,
		7: uintIn(1, maxU32), 8: uintIn(1, maxU32)},
		func(m map[any]any) bool {
			get := func(f, def uint64) uint64 {
				if n, ok := m[f].(uint64); ok {
					return n
				}
				return def
			}
			lo, tg, hi, cp := get(1, 700000), get(2, 750000), get(3, 850000), get(4, 950000)
			return lo <= tg && tg <= hi && hi <= cp
		})
	loanParams = record(map[uint64]fieldCheck{1: isBool, 2: u32, 3: u32, 4: u32, 5: u32, 6: u32}, nil)
)

var resourceFieldChecks = map[uint8]map[uint64]fieldCheck{
	EntityResource: {
		ResourceLabel: textBytes(1, 64), ResourceProvider: providerName, ResourceKind: uintIn(1, 2),
		ResourceSourceKind: uintIn(1, 2), ResourceSourceSealed: bytesMin(40), ResourceSecretGen: u63,
		ResourceSourceGen: u63, ResourceDelivery: uintIn(1, 2), ResourceCapacityMode: uintIn(1, 3),
		ResourceCapacity: uintIn(1, 65535), ResourceOwnerUser: bytesLen(16, 16), ResourcePoolSeats: uintIn(0, 65535),
		ResourceCreatorKey: key32, ResourceIDNonce: bytesLen(16, 16), ResourceLifetime: uintIn(1, 3),
		ResourcePeriod: period, ResourceQuotaBytes: u63, ResourceExpireAt: u63, ResourceCoherence: uintIn(1, 3),
		ResourceHomeCohort: homeCohort, ResourceRebindPolicy: uintIn(1, 3), ResourceCooldownSec: u63,
		ResourceMinDwellSec: u63, ResourceAllocatorNode: key32, ResourceFetcherNode: key32,
		ResourceRefreshSec: uintIn(900, 86400), ResourceAllowInsecureTLS: isBool, ResourceStatus: uintIn(1, 3),
		ResourceTags: tagList, ResourceMonitor: monitorParams, ResourcePacing: pacingParams, ResourceLoan: loanParams,
		ResourceExitTrust: uintIn(0, 100), ResourceMaxSourcesPerPeriod: uintIn(0, 65535),
		ResourceSourcePeriodSec: uintIn(1, maxInt),
	},
	EntitySeatLease: {
		SeatResource: bytesLen(16, 16), SeatIdx: uintIn(0, 65534), SeatEpoch: u63, SeatHolderKind: uintIn(1, 2),
		SeatHolderID: idRef, SeatSlot: u63, SeatState: uintIn(1, 4), SeatCooldownUntil: u63,
		SeatProfileSealed: bytesMin(40), SeatSecretGen: u63, SeatBeneficiary: bytesLen(16, 16), SeatSourceGen: u63,
		SeatNotAfter: u63, SeatLoanOfEpoch: u63,
	},
	EntityGroup: {GroupName: textBytes(1, 64), GroupKind: uintIn(1, 2), GroupRank: uintIn(0, 65535), GroupTags: tagList},
	EntityResourcePolicy: {
		PolicyLabel: textBytes(1, 64), PolicyResources: resourceSelector, PolicySubjects: selector,
		PolicyRole: uintIn(1, 3), PolicyEffect: uintIn(1, 2), PolicyPriority: uintIn(0, 65535),
		PolicyMaxSeats: uintIn(1, 65535), PolicyClasses: textList(true), PolicyShrinkOrder: shrinkOrder,
		PolicyLend: lendParams, PolicyNotAfter: u63, PolicyCreatorKey: key32, PolicyIDNonce: bytesLen(16, 16),
	},
	EntityQuotaPool: {
		PoolLabel: textBytes(1, 64), PoolResources: resourceSelector, PoolSide: uintIn(1, 2),
		PoolParent: bytesLen(16, 16), PoolMembers: selector, PoolGuaranteedPPM: ppm, PoolCeilPPM: ppm,
		PoolWeight: uintIn(1, 65535), PoolWeightMode: uintIn(1, 3), PoolMemberCapBytes: u63,
		PoolSlack: uintIn(1, 2), PoolCreatorKey: key32, PoolIDNonce: bytesLen(16, 16),
	},
}

func init() {
	for t, m := range resourceFieldChecks {
		fieldChecks[t] = m
	}
	fieldChecks[EntityUser][UserGroups] = bytesList(16, 16)
	fieldChecks[EntityUser][UserTags] = tagList
	fieldChecks[EntityUser][UserCreatorKey] = key32
	fieldChecks[EntityUser][UserIDNonce] = bytesLen(16, 16)
	fieldChecks[EntityDevice][DeviceCreatorKey] = key32
	fieldChecks[EntityDevice][DeviceIDNonce] = bytesLen(16, 16)
	fieldChecks[EntityNode][NodeGroups] = bytesList(16, 16)
	fieldChecks[EntityNode][NodeExitTrust] = uintIn(0, 100)
}

// creatorFields gives, per creator-derived entity type, the creator_key and
// id_nonce field ids and the derivation label (README §5.2). User and Device
// ids are only derived this way for ops carrying these fields (ADR-0041
// addendum, the "users:create" scope); `meshctl` keeps issuing plain random
// ids for people, as before.
var creatorFields = map[uint8]struct {
	key, nonce uint64
	label      string
}{
	EntityResource:       {ResourceCreatorKey, ResourceIDNonce, LabelResourceID},
	EntityResourcePolicy: {PolicyCreatorKey, PolicyIDNonce, LabelPolicyID},
	EntityQuotaPool:      {PoolCreatorKey, PoolIDNonce, LabelPoolID},
	EntityUser:           {UserCreatorKey, UserIDNonce, LabelUserID},
	EntityDevice:         {DeviceCreatorKey, DeviceIDNonce, LabelDeviceID},
}

// idLen16 are the entity types whose ids are 16 bytes (README §6 step 7b).
var idLen16 = map[uint8]bool{EntityResource: true, EntityGroup: true, EntityResourcePolicy: true, EntityQuotaPool: true}

// resourceBodyOK runs §6 steps 7d and 7e for entity types 7..11; vals are
// the decoded known fields (already type-checked by step 7c).
func resourceBodyOK(id []byte, etype uint8, vals map[uint64]any) bool {
	in := func(f uint64) bool { _, ok := vals[f]; return ok }
	u := func(f uint64) uint64 { n, _ := vals[f].(uint64); return n }
	switch etype {
	case EntityResource:
		if in(ResourcePoolSeats) && !in(ResourceOwnerUser) {
			return false
		}
		if in(ResourceCapacity) && in(ResourceCapacityMode) && u(ResourceCapacityMode) == 3 {
			return false
		}
		if in(ResourceRefreshSec) && in(ResourceSourceKind) && u(ResourceSourceKind) == 2 {
			return false
		}
	case EntitySeatLease:
		if in(SeatHolderKind) != in(SeatHolderID) {
			return false
		}
		named := in(SeatResource) && in(SeatIdx) && in(SeatEpoch) && in(SeatState)
		if in(SeatHolderKind) && !named {
			return false
		}
		if in(SeatSlot) != (in(SeatHolderKind) && u(SeatHolderKind) == HolderDevice) {
			return false
		}
		if in(SeatProfileSealed) != in(SeatSecretGen) {
			return false
		}
		if in(SeatLoanOfEpoch) && (!in(SeatEpoch) || u(SeatLoanOfEpoch) >= u(SeatEpoch)) {
			return false
		}
		if in(SeatHolderKind) && u(SeatHolderKind) == HolderNode && len(vals[SeatHolderID].([]byte)) != 32 {
			return false
		}
		if in(SeatResource) && in(SeatIdx) && in(SeatEpoch) {
			want := SeatLeaseID(vals[SeatResource].([]byte), u(SeatIdx), u(SeatEpoch))
			return bytes.Equal(id, want[:])
		}
	case EntityQuotaPool:
		if in(PoolGuaranteedPPM) && in(PoolCeilPPM) && u(PoolCeilPPM) < u(PoolGuaranteedPPM) {
			return false
		}
	}
	if cf, ok := creatorFields[etype]; ok {
		if in(cf.key) != in(cf.nonce) {
			return false
		}
		if in(cf.key) && !bytes.Equal(id, CreatorID(cf.label, vals[cf.key].([]byte), vals[cf.nonce].([]byte))) {
			return false
		}
	}
	return true
}

// --- step 8 ---

func decodeField(op *Op, f uint64) (any, bool) {
	raw, ok := op.Body.Fields[f]
	if !ok {
		return nil, false
	}
	var v any
	if err := cbor.Unmarshal(raw, &v); err != nil {
		return nil, false
	}
	return v, true
}

func (op *Op) isPutOf(etype uint8, id []byte) bool {
	return op.Body.Action == ActionPut && op.Body.Entity.Type == etype && bytes.Equal(op.Body.Entity.ID, id)
}

// depOps returns the ops named by op's Deps (all valid at step 8).
func (e *Evaluator) depOps(op *Op) []*Op {
	out := make([]*Op, 0, len(op.Deps))
	for _, d := range op.Deps {
		if cs, ok := e.set.ops[Hash(d)]; ok {
			out = append(out, cs[0].op)
		}
	}
	return out
}

// seatIdentity returns fields 1..3 of a SeatLease op or of a Put of the
// same entity among its Deps (README §6 step 8a).
func seatIdentity(op *Op, deps []*Op) (resource []byte, ok bool) {
	try := func(o *Op) ([]byte, bool) {
		r, ok1 := decodeField(o, SeatResource)
		_, ok2 := decodeField(o, SeatIdx)
		_, ok3 := decodeField(o, SeatEpoch)
		b, ok4 := r.([]byte)
		return b, ok1 && ok2 && ok3 && ok4
	}
	if op.Body.Action == ActionPut {
		if r, ok := try(op); ok {
			return r, true
		}
	}
	for _, d := range deps {
		if d.isPutOf(EntitySeatLease, op.Body.Entity.ID) {
			if r, ok := try(d); ok {
				return r, true
			}
		}
	}
	return nil, false
}

// depsPutWith reports whether deps contain a Put of (etype, id) whose
// field f equals want.
func depsPutWith(deps []*Op, etype uint8, id []byte, f uint64, want []byte) bool {
	for _, d := range deps {
		if d.isPutOf(etype, id) {
			if v, ok := decodeField(d, f); ok {
				if b, ok := v.([]byte); ok && bytes.Equal(b, want) {
					return true
				}
			}
		}
	}
	return false
}

// ownerOK runs §6 step 8a for an author holding only the @own scope.
func (e *Evaluator) ownerOK(op *Op, deps []*Op) bool {
	b := &op.Body
	author := op.Author.Key
	switch b.Entity.Type {
	case EntitySeatLease:
		r, ok := seatIdentity(op, deps)
		return ok && depsPutWith(deps, EntityResource, r, ResourceCreatorKey, author)
	case EntityResource, EntityResourcePolicy, EntityQuotaPool:
		cf := creatorFields[b.Entity.Type]
		created := false
		if b.Action == ActionPut {
			if v, ok := decodeField(op, cf.key); ok {
				kb, _ := v.([]byte)
				created = bytes.Equal(kb, author)
			}
		}
		if !created && !depsPutWith(deps, b.Entity.Type, b.Entity.ID, cf.key, author) {
			return false
		}
		if b.Entity.Type == EntityResource {
			return true
		}
		sel, ok := decodeField(op, PolicyResources) // same id (2) for QuotaPool
		if !ok {
			return true
		}
		m, _ := uintKeyed(sel)
		if has(m, 2) || has(m, 3) {
			return false
		}
		ids, _ := m[uint64(1)].([]any)
		for _, x := range ids {
			id, _ := x.([]byte)
			if !depsPutWith(deps, EntityResource, id, ResourceCreatorKey, author) {
				return false
			}
		}
		return true
	}
	return true
}

// allocatorOK runs §6 step 8b for a SeatLease op of an issuer key of node.
func allocatorOK(op *Op, deps []*Op, node []byte) bool {
	r, ok := seatIdentity(op, deps)
	return ok && depsPutWith(deps, EntityResource, r, ResourceAllocatorNode, node)
}

// contentAuth runs §6 step 8 and returns "" or the failing code.
func (e *Evaluator) contentAuth(op *Op, kd chain.KeyDef, ownOnly, createOnly bool) string {
	etype := op.Body.Entity.Type
	if !ownOnly && !createOnly && etype != EntitySeatLease {
		return ""
	}
	deps := e.depOps(op)
	if ownOnly && !e.ownerOK(op, deps) {
		return "not_owner"
	}
	if createOnly && !e.createOK(op, deps) {
		return "not_creator"
	}
	if etype == EntitySeatLease {
		if node, ok := AuthorityNode(kd); ok && !allocatorOK(op, deps, node) {
			return "not_allocator"
		}
	}
	return ""
}

// hasScope reports whether kd holds scope, or its @own variant for res:*
// scopes (§6 step 3); ownOnly is true when only the @own variant is held.
func hasScope(kd *chain.KeyDef, scope string) (ok, ownOnly bool) {
	if kd.HasScope(scope) {
		return true, false
	}
	if strings.HasPrefix(scope, "res:") && kd.HasScope(scope+ownSuffix) {
		return true, true
	}
	return false, false
}

// allowsCreateScope checks the scope exception in README §5. User groups
// and tags require users:write even on creation or when clearing a list.
func allowsCreateScope(body OpBody) bool {
	if body.Action != ActionPut {
		return false
	}
	switch body.Entity.Type {
	case EntityUser:
		_, groups := body.Fields[UserGroups]
		_, tags := body.Fields[UserTags]
		return !groups && !tags
	case EntityDevice:
		return true
	default:
		return false
	}
}

// createOK runs §6 step 8c for an author holding only the "users:create"
// scope: the op must carry creator_key = Author.Key (so Entity.ID matches
// the derivation of §5.2, already checked at step 7e by resourceBodyOK), and
// a Device additionally needs its named User's own creation Put (by the same
// author) among Deps.
func (e *Evaluator) createOK(op *Op, deps []*Op) bool {
	cf, ok := creatorFields[op.Body.Entity.Type]
	if !ok {
		return false
	}
	v, ok := decodeField(op, cf.key)
	if !ok {
		return false
	}
	key, ok := v.([]byte)
	if !ok || !bytes.Equal(key, op.Author.Key) {
		return false
	}
	if op.Body.Entity.Type != EntityDevice {
		return true
	}
	v, ok = decodeField(op, DeviceUser)
	if !ok {
		return false
	}
	userID, ok := v.([]byte)
	if !ok {
		return false
	}
	return depsPutWith(deps, EntityUser, userID, creatorFields[EntityUser].key, op.Author.Key)
}
