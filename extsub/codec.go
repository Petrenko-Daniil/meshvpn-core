package extsub

import (
	"bytes"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"meshvpn.local/core/cbor"
)

// Record is one of the spec/extsub §4 records.
type Record interface {
	// walk appends the record and its nested records in pre-order.
	walk(out []node) []node
}

type node struct {
	version *uint8 // nil for records without a version field
	check   func() error
}

// Decode decodes a canonical record into r (a pointer to a §4 record) and
// applies the spec/extsub §6 checks in order: canonical CBOR and schema,
// then Version of every record, then the value rules in pre-order.
func Decode(b []byte, r Record) error {
	if err := cbor.Unmarshal(b, r); err != nil {
		return err
	}
	return Validate(r)
}

// Validate applies the version and value rules of spec/extsub §6.
func Validate(r Record) error {
	nodes := r.walk(nil)
	for _, n := range nodes {
		if n.version != nil && *n.version != 1 {
			return fail(CodeBadVersion, "version is not 1")
		}
	}
	for _, n := range nodes {
		if err := n.check(); err != nil {
			return err
		}
	}
	return nil
}

// Encode validates r and returns its canonical encoding.
func Encode(r Record) ([]byte, error) {
	if err := Validate(r); err != nil {
		return nil, err
	}
	return cbor.Marshal(r)
}

var (
	hwidRE = regexp.MustCompile(`^[0-9A-Fa-f-]{16,64}$`)
	tagRE  = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
)

func badLen(what string) error   { return fail(CodeBadLength, what) }
func badValue(what string) error { return fail(CodeBadValue, what) }

func ascending[T any](xs []T, key func(T) []byte) bool {
	for i := 1; i < len(xs); i++ {
		if bytes.Compare(key(xs[i-1]), key(xs[i])) >= 0 {
			return false
		}
	}
	return true
}

func (x *ExternalSourcePayload) walk(out []node) []node {
	return append(out, node{&x.Version, func() error {
		if x.URL != "" && !strings.HasPrefix(x.URL, "https://") && !strings.HasPrefix(x.URL, "http://") {
			return badValue("source URL scheme is not http(s)")
		}
		return nil
	}})
}

func (x *DeviceProfile) walk(out []node) []node {
	return append(out, node{&x.Version, func() error {
		if !hwidRE.MatchString(x.HWID) {
			return badValue("HWID is not 16..64 hex/UUID characters")
		}
		return nil
	}})
}

func (x *ExternalSubSnapshotEnvelope) walk(out []node) []node {
	return append(out, node{&x.Version, func() error {
		if x.SecretGen > MaxInt {
			return badValue("secret_gen above 2^63-1")
		}
		if len(x.Ciphertext) < MinWireSize {
			return badLen("snapshot ciphertext shorter than 40 bytes")
		}
		return nil
	}})
}

func refOf(e ExternalEndpoint) []byte { return e.Ref }

func (x *ExternalSubSnapshot) walk(out []node) []node {
	out = append(out, node{&x.Version, func() error {
		if len(x.ResourceID) != ResourceIDSize {
			return badLen("resource_id is 16 bytes")
		}
		if x.Health < HealthActive || x.Health > HealthDeadSuspected {
			return badValue("health outside 1..6")
		}
		if x.UpdateIntervalS != 0 && (x.UpdateIntervalS < MinUpdateIntervalS || x.UpdateIntervalS > MaxUpdateIntervalS) {
			return badValue("update_interval_s outside 900..86400")
		}
		if x.SourceGen > MaxInt {
			return badValue("source_gen above 2^63-1")
		}
		if len(x.Endpoints) > MaxEndpoints {
			return badValue("more than 256 endpoints")
		}
		if !ascending(x.Endpoints, refOf) {
			return fail(CodeBadOrder, "endpoints not strictly ascending by ref")
		}
		return nil
	}})
	for i := range x.Endpoints {
		out = x.Endpoints[i].walk(out)
	}
	return out
}

func (x *ExternalEndpoint) walk(out []node) []node {
	return append(out, node{nil, func() error {
		if len(x.Ref) != 16 {
			return badLen("endpoint ref is 16 bytes")
		}
		if !slices.Contains(Protocols, x.Protocol) || x.Host == "" || x.Port == 0 {
			return badValue("endpoint protocol, host or port")
		}
		if utf8.RuneCountInString(x.Label) > MaxLabelRunes {
			return badValue("endpoint label longer than 64 runes")
		}
		for _, ip := range x.ResolvedIPs {
			if len(ip) != 4 && len(ip) != 16 {
				return badLen("resolved IP is 4 or 16 bytes")
			}
		}
		return nil
	}})
}

func (x *NodeExtOutbound) walk(out []node) []node {
	out = append(out, node{&x.Version, func() error {
		if len(x.ResourceID) != ResourceIDSize || len(x.Provider) != ProviderIDSize {
			return badLen("resource_id and provider are 16 bytes")
		}
		if x.SeatIdx > MaxSeatIdx || x.LeaseEpoch > MaxInt || !tagRE.MatchString(x.OutboundTag) {
			return badValue("seat_idx, lease_epoch or outbound_tag")
		}
		for _, u := range x.AllowedUsers {
			if !validUserKey(u) {
				return badValue("allowed_users entry is not <uid hex>:<d>")
			}
		}
		if !ascending(x.Endpoints, refOf) {
			return fail(CodeBadOrder, "endpoints not strictly ascending by ref")
		}
		if !ascending(x.AllowedUsers, func(s string) []byte { return []byte(s) }) {
			return fail(CodeBadOrder, "allowed_users not strictly ascending bytewise")
		}
		return nil
	}})
	for i := range x.Endpoints {
		out = x.Endpoints[i].walk(out)
	}
	if x.Profile != nil {
		out = x.Profile.walk(out)
	}
	return out
}

func (x *PaceState) walk(out []node) []node {
	out = append(out, node{&x.Version, func() error {
		if len(x.ResourceID) != ResourceIDSize {
			return badLen("resource_id is 16 bytes")
		}
		if x.Mode < PaceFree || x.Mode > PaceReserve {
			return badValue("pace mode outside 1..4")
		}
		if !ascending(x.Allowances, func(a Allowance) []byte { return a.Consumer }) {
			return fail(CodeBadOrder, "allowances not strictly ascending by consumer")
		}
		return nil
	}})
	for i := range x.Allowances {
		a := &x.Allowances[i]
		out = append(out, node{nil, func() error { return checkConsumer(a.Consumer) }})
	}
	return out
}

func validUserKey(s string) bool {
	h, ds, ok := strings.Cut(s, ":")
	if !ok || len(h) != 32 {
		return false
	}
	for i := range len(h) {
		c := h[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	if ds == "" || (len(ds) > 1 && ds[0] == '0') {
		return false
	}
	for i := range len(ds) {
		if ds[i] < '0' || ds[i] > '9' {
			return false
		}
	}
	_, err := strconv.ParseUint(ds, 10, 63)
	return err == nil
}

func checkConsumer(c []byte) error {
	if len(c) < 1 || len(c) > 32 {
		return badLen("consumer is 1..32 bytes")
	}
	return nil
}

func (x *SeatUsage) walk(out []node) []node {
	out = append(out, node{&x.Version, func() error {
		if !ascending(x.Consumers, func(c ConsumerUse) []byte { return c.Consumer }) {
			return fail(CodeBadOrder, "consumers not strictly ascending")
		}
		return nil
	}})
	for i := range x.Consumers {
		c := &x.Consumers[i]
		out = append(out, node{nil, func() error { return checkConsumer(c.Consumer) }})
	}
	return out
}

func (x *MonState) walk(out []node) []node {
	return append(out, node{&x.Version, func() error {
		if x.Tier < 1 || x.Tier > 3 || x.Profile < 1 || x.Profile > 2 {
			return badValue("tier or profile out of range")
		}
		return nil
	}})
}

func (x *SeatDrain) walk(out []node) []node {
	return append(out, node{&x.Version, func() error {
		if x.LeaseEpoch > MaxInt {
			return badValue("lease_epoch above 2^63-1")
		}
		if len(x.Holder) < 1 || len(x.Holder) > 32 {
			return badLen("holder is 1..32 bytes")
		}
		return nil
	}})
}

// StateRecord keys of the resource layer (spec/extsub §1). id is the
// 16-byte resource_id, rendered as lowercase hex.

// SnapKey returns "res/<id>/snap".
func SnapKey(id []byte) string { return "res/" + hexID(id) + "/snap" }

// PaceKey returns "pace/<id>".
func PaceKey(id []byte) string { return "pace/" + hexID(id) }

// UsageKey returns "usage/res/<id>/<period>/<seat>".
func UsageKey(id []byte, period uint64, seat uint16) string {
	return "usage/res/" + hexID(id) + "/" + strconv.FormatUint(period, 10) + "/" + strconv.FormatUint(uint64(seat), 10)
}

// MonKey returns "mon/<id>/<seat>".
func MonKey(id []byte, seat uint16) string {
	return "mon/" + hexID(id) + "/" + strconv.FormatUint(uint64(seat), 10)
}

// SeatKey returns "seat/<id>/<seat>".
func SeatKey(id []byte, seat uint16) string {
	return "seat/" + hexID(id) + "/" + strconv.FormatUint(uint64(seat), 10)
}

func hexID(id []byte) string {
	const digits = "0123456789abcdef"
	var b strings.Builder
	b.Grow(2 * len(id))
	for _, c := range id {
		b.WriteByte(digits[c>>4])
		b.WriteByte(digits[c&15])
	}
	return b.String()
}
