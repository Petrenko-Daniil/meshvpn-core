package oplog

import (
	"bytes"
	"encoding/binary"

	"meshvpn.local/core/authurl"
	"meshvpn.local/core/cbor"
	"meshvpn.local/core/crypto"
)

// Entity field ids (README §5).
const (
	NetworkName          uint64 = 1
	NetworkOverlayPrefix uint64 = 2

	NodeSignKey   uint64 = 1
	NodeBoxKey    uint64 = 2
	NodeRoles     uint64 = 3
	NodeOverlay   uint64 = 4
	NodeEndpoints uint64 = 5
	NodeRegion    uint64 = 6
	NodeTags      uint64 = 7
	NodeReality   uint64 = 8
	NodeHysteria2 uint64 = 9
	NodeAWG       uint64 = 10

	ProfileProtocol uint64 = 1
	ProfileParams   uint64 = 2

	UserDisplayName uint64 = 1
	UserStatus      uint64 = 2
	UserCredGen     uint64 = 3
	UserCredGrace   uint64 = 4
	UserCreatorKey  uint64 = 7
	UserIDNonce     uint64 = 8

	DeviceUser       uint64 = 1
	DeviceBoxKey     uint64 = 2
	DeviceKind       uint64 = 3
	DeviceLabel      uint64 = 4
	DeviceSlot       uint64 = 5
	DeviceSlotGen    uint64 = 6
	DeviceManual     uint64 = 7
	DeviceSlotGrace  uint64 = 8
	DeviceCreatorKey uint64 = 9
	DeviceIDNonce    uint64 = 10

	AwgLeaseNode    uint64 = 1
	AwgLeaseUID     uint64 = 2
	AwgLeaseSlot    uint64 = 3
	AwgLeaseSlotGen uint64 = 4
	AwgLeaseIPv4    uint64 = 5

	AuthorityListEntries uint64 = 1
)

// maxInt is the largest counter value allowed in fields (2^63-1).
const maxInt = 1<<63 - 1

// AwgLeaseID returns the deterministic entity id of the AWG lease of peer
// (uid_N, d, c_d) on node (README §5, ADR-0030):
// BLAKE2b-256(L("awg-lease") || lp(node_id) || lp(uid_N) || u64(d) || u64(c_d)).
// Callers pass a 32-byte node_id and a 16-byte uid_N.
func AwgLeaseID(nodeID, uid []byte, slot, slotGen uint64) Hash {
	msg := lpBytes(lpBytes(label("awg-lease"), nodeID), uid)
	msg = binary.BigEndian.AppendUint64(msg, slot)
	msg = binary.BigEndian.AppendUint64(msg, slotGen)
	return crypto.Sum(msg)
}

func lpBytes(dst, b []byte) []byte {
	dst = binary.BigEndian.AppendUint16(dst, uint16(len(b))) //nolint:gosec // G115: callers pass short ids
	return append(dst, b...)
}

type fieldCheck func(v any) bool

func isText(v any) bool { _, ok := v.(string); return ok }

func isBool(v any) bool { _, ok := v.(bool); return ok }

func u63(v any) bool { n, ok := v.(uint64); return ok && n <= maxInt }

func bytesLen(lo, hi int) fieldCheck {
	return func(v any) bool { b, ok := v.([]byte); return ok && len(b) >= lo && len(b) <= hi }
}

func nonEmptyText(v any) bool { s, ok := v.(string); return ok && s != "" }

func key32(v any) bool { b, ok := v.([]byte); return ok && len(b) == 32 }

func idRef(v any) bool { b, ok := v.([]byte); return ok && len(b) >= 1 && len(b) <= 32 }

func addr(v any) bool { b, ok := v.([]byte); return ok && (len(b) == 4 || len(b) == 16) }

func uintIn(lo, hi uint64) fieldCheck {
	return func(v any) bool { n, ok := v.(uint64); return ok && n >= lo && n <= hi }
}

func textList(nonEmpty bool) fieldCheck {
	return func(v any) bool {
		l, ok := v.([]any)
		if !ok {
			return false
		}
		bs := make([][]byte, 0, len(l))
		for _, x := range l {
			s, ok := x.(string)
			if !ok || nonEmpty && s == "" {
				return false
			}
			bs = append(bs, []byte(s))
		}
		return strictlyAscending(bs)
	}
}

func endpoints(v any) bool {
	l, ok := v.([]any)
	if !ok {
		return false
	}
	refs := make([][]byte, 0, len(l))
	for _, x := range l {
		m, ok := uintKeyed(x)
		if !ok {
			return false
		}
		for _, f := range []uint64{1, 2, 3, 4} {
			if _, has := m[f]; !has {
				return false
			}
		}
		if b, has := m[uint64(5)]; has && !idRef(b) {
			return false
		}
		if !idRef(m[uint64(1)]) || !addr(m[uint64(2)]) || !uintIn(1, 65535)(m[uint64(3)]) || !idRef(m[uint64(4)]) {
			return false
		}
		refs = append(refs, m[uint64(1)].([]byte))
	}
	return strictlyAscending(refs)
}

// transportRecord checks a public transport record of a Node (README §5,
// ADR-0030): uint keys, field 1 a 32-byte key, the optional fields given by
// opt; other keys are ignored.
func transportRecord(opt map[uint64]fieldCheck) fieldCheck {
	return func(v any) bool {
		m, ok := uintKeyed(v)
		if !ok || !key32(m[uint64(1)]) {
			return false
		}
		for f, c := range opt {
			if x, has := m[f]; has && !c(x) {
				return false
			}
		}
		return true
	}
}

func shortIDs(v any) bool {
	l, ok := v.([]any)
	if !ok || len(l) == 0 {
		return false
	}
	bs := make([][]byte, 0, len(l))
	for _, x := range l {
		b, ok := x.([]byte)
		if !ok || len(b) < 1 || len(b) > 8 {
			return false
		}
		bs = append(bs, b)
	}
	return strictlyAscending(bs)
}

func nonEmptyParams(v any) bool { m, ok := v.(map[any]any); return ok && len(m) > 0 && params(v) }

var (
	realityPub   = transportRecord(map[uint64]fieldCheck{2: shortIDs})
	hysteria2Pub = transportRecord(map[uint64]fieldCheck{2: bytesLen(1, 256)})
	awgPub       = transportRecord(map[uint64]fieldCheck{2: nonEmptyText, 3: nonEmptyText, 4: nonEmptyParams})
)

func params(v any) bool {
	m, ok := v.(map[any]any)
	if !ok {
		return false
	}
	for k, x := range m {
		if _, ok := k.(string); !ok {
			return false
		}
		switch x.(type) {
		case string, []byte, bool, uint64:
		default:
			return false
		}
	}
	return true
}

var fieldChecks = map[uint8]map[uint64]fieldCheck{
	EntityNetwork: {NetworkName: isText, NetworkOverlayPrefix: isText},
	EntityNode: {NodeSignKey: key32, NodeBoxKey: key32, NodeRoles: textList(true), NodeOverlay: addr,
		NodeEndpoints: endpoints, NodeRegion: isText, NodeTags: textList(false),
		NodeReality: realityPub, NodeHysteria2: hysteria2Pub, NodeAWG: awgPub},
	EntityTransportProfile: {ProfileProtocol: nonEmptyText, ProfileParams: params},
	EntityUser:             {UserDisplayName: isText, UserStatus: uintIn(1, 2), UserCredGen: u63, UserCredGrace: u63},
	EntityDevice: {DeviceUser: idRef, DeviceBoxKey: key32, DeviceKind: uintIn(1, 4), DeviceLabel: isText,
		DeviceSlot: u63, DeviceSlotGen: u63, DeviceManual: isBool, DeviceSlotGrace: u63},
	EntityAwgLease: {AwgLeaseNode: key32, AwgLeaseUID: bytesLen(16, 16), AwgLeaseSlot: u63,
		AwgLeaseSlotGen: u63, AwgLeaseIPv4: bytesLen(4, 4)},
	EntityAuthorityList: {AuthorityListEntries: authorityEntries},
}

func authorityEntries(v any) bool {
	entries, ok := v.([]any)
	if !ok || len(entries) < 1 || len(entries) > 32 {
		return false
	}
	var prev []byte
	for _, item := range entries {
		m, ok := uintKeyed(item)
		if !ok || !key32(m[uint64(1)]) || !key32(m[uint64(2)]) || !authorityURLs(m[uint64(3)]) {
			return false
		}
		node, _ := m[uint64(1)].([]byte)
		if prev != nil && bytes.Compare(prev, node) >= 0 {
			return false
		}
		prev = node
	}
	return true
}

func authorityURLs(v any) bool {
	urls, ok := v.([]any)
	if !ok || len(urls) < 1 || len(urls) > 4 {
		return false
	}
	var prev string
	for _, item := range urls {
		m, ok := uintKeyed(item)
		if !ok {
			return false
		}
		s, ok := m[uint64(1)].(string)
		if !ok || !authurl.Valid(s) || prev >= s {
			return false
		}
		// An optional field with its zero value is never written.
		if w, has := m[uint64(2)]; has && w != true {
			return false
		}
		prev = s
	}
	return true
}

// bodyOK runs README §6 step 7. The entity type and action are already
// known to be supported (step 3).
func bodyOK(op *Op) bool {
	b := &op.Body
	if (b.Action == ActionPut) != (b.Fields != nil) {
		return false
	}
	if b.Entity.Type == EntityNetwork && !bytes.Equal(b.Entity.ID, op.Network) {
		return false
	}
	if b.Entity.Type == EntityAuthorityList && (!bytes.Equal(b.Entity.ID, op.Network) ||
		len(op.Deps) != 0 || b.Fields[AuthorityListEntries] == nil) {
		return false
	}
	if (b.Entity.Type == EntityAwgLease || b.Entity.Type == EntitySeatLease) && len(b.Entity.ID) != 32 {
		return false
	}
	if idLen16[b.Entity.Type] && len(b.Entity.ID) != 16 {
		return false
	}
	checks := fieldChecks[b.Entity.Type]
	vals := make(map[uint64]any, len(b.Fields))
	for f, raw := range b.Fields {
		c, known := checks[f]
		if !known {
			continue
		}
		var v any
		if err := cbor.Unmarshal(raw, &v); err != nil || !c(v) {
			return false
		}
		vals[f] = v
	}
	switch b.Entity.Type {
	case EntityUser:
		if _, hasGrace := vals[UserCredGrace]; hasGrace {
			if _, hasGen := vals[UserCredGen]; !hasGen {
				return false
			}
		}
		return resourceBodyOK(b.Entity.ID, b.Entity.Type, vals)
	case EntityDevice:
		if _, hasGrace := vals[DeviceSlotGrace]; hasGrace {
			if _, hasGen := vals[DeviceSlotGen]; !hasGen {
				return false
			}
		}
		return resourceBodyOK(b.Entity.ID, b.Entity.Type, vals)
	case EntityAwgLease:
		return leaseIDOK(b.Entity.ID, vals)
	case EntityResource, EntitySeatLease, EntityGroup, EntityResourcePolicy, EntityQuotaPool:
		return resourceBodyOK(b.Entity.ID, b.Entity.Type, vals)
	}
	return true
}

// leaseIDOK checks Entity.ID = lease_id when a Put carries all four
// identity fields; partial updates only need the 32-byte id.
func leaseIDOK(id []byte, vals map[uint64]any) bool {
	node, ok1 := vals[AwgLeaseNode].([]byte)
	uid, ok2 := vals[AwgLeaseUID].([]byte)
	slot, ok3 := vals[AwgLeaseSlot].(uint64)
	gen, ok4 := vals[AwgLeaseSlotGen].(uint64)
	if !ok1 || !ok2 || !ok3 || !ok4 {
		return true
	}
	want := AwgLeaseID(node, uid, slot, gen)
	return bytes.Equal(id, want[:])
}
