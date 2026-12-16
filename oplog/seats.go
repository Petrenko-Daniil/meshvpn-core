package oplog

import (
	"bytes"
	"cmp"
	"math"
	"slices"

	"meshvpn.local/core/cbor"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/crypto"
)

// Seat alarm codes (README §5.4).
const (
	AlarmSeatConflict      = "seat_conflict"
	AlarmSeatRebindBlocked = "seat_rebind_blocked"
	AlarmSeatSourceBudget  = "seat_source_budget"
)

// Holder is the holder of a seat epoch: (holder_kind, holder_id, slot or
// none). Slot is meaningful only when HasSlot is true.
type Holder struct {
	Kind    uint64
	ID      []byte
	Slot    uint64
	HasSlot bool
}

// MarshalCBOR encodes the holder as [kind, id] or [kind, id, slot].
func (h Holder) MarshalCBOR() ([]byte, error) {
	a := []any{h.Kind, h.ID}
	if h.HasSlot {
		a = append(a, h.Slot)
	}
	return cbor.Marshal(a)
}

func (h Holder) compare(o Holder) int {
	if c := cmp.Compare(h.Kind, o.Kind); c != 0 {
		return c
	}
	if c := bytes.Compare(h.ID, o.ID); c != 0 {
		return c
	}
	if h.HasSlot != o.HasSlot {
		if !h.HasSlot {
			return -1
		}
		return 1
	}
	return cmp.Compare(h.Slot, o.Slot)
}

// SeatView is the current epoch of one seat (README §5.4).
type SeatView struct {
	Resource []byte
	SeatIdx  uint64
	Epoch    uint64
	LeaseID  []byte
	HolderOp Hash
	State    uint8
	Holder   Holder
	// Compiled is true iff credentials of this seat are compiled for the
	// holder; a seat that is not Compiled has no holder.
	Compiled bool
	Sources  uint64
}

// SeatAlarm is one alarm of the seat projection.
type SeatAlarm struct {
	Resource []byte
	SeatIdx  uint64
	Code     string
	Op       Hash
}

// SeatProjection is the seat projection of README §5.4.
type SeatProjection struct {
	Network []byte
	Seats   []SeatView // sorted by (Resource, SeatIdx)
	Alarms  []SeatAlarm
}

type seatViewRecord struct {
	Resource []byte `cbor:"1,keyasint"`
	SeatIdx  uint64 `cbor:"2,keyasint"`
	Epoch    uint64 `cbor:"3,keyasint"`
	LeaseID  []byte `cbor:"4,keyasint"`
	HolderOp []byte `cbor:"5,keyasint"`
	State    uint8  `cbor:"6,keyasint"`
	Holder   Holder `cbor:"7,keyasint"`
	Compiled bool   `cbor:"8,keyasint"`
	Sources  uint64 `cbor:"9,keyasint"`
}

type seatAlarmRecord struct {
	_        struct{} `cbor:",toarray"`
	Resource []byte
	SeatIdx  uint64
	Code     string
	Op       []byte
}

type seatProjectionRecord struct {
	Network []byte            `cbor:"1,keyasint"`
	Seats   []seatViewRecord  `cbor:"2,keyasint"`
	Alarms  []seatAlarmRecord `cbor:"3,keyasint,omitempty"`
}

// Encode returns the canonical CBOR of the SeatProjection record.
func (p *SeatProjection) Encode() ([]byte, error) {
	r := seatProjectionRecord{Network: p.Network, Seats: []seatViewRecord{}}
	for _, v := range p.Seats {
		r.Seats = append(r.Seats, seatViewRecord{Resource: v.Resource, SeatIdx: v.SeatIdx, Epoch: v.Epoch,
			LeaseID: v.LeaseID, HolderOp: bytes.Clone(v.HolderOp[:]), State: v.State, Holder: v.Holder,
			Compiled: v.Compiled, Sources: v.Sources})
	}
	for _, a := range p.Alarms {
		r.Alarms = append(r.Alarms, seatAlarmRecord{Resource: a.Resource, SeatIdx: a.SeatIdx, Code: a.Code,
			Op: bytes.Clone(a.Op[:])})
	}
	return cbor.Marshal(r)
}

// Digest returns projection_digest = BLAKE2b-256(Encode()).
func (p *SeatProjection) Digest() (Hash, error) {
	b, err := p.Encode()
	if err != nil {
		return Hash{}, err
	}
	return crypto.Sum(b), nil
}

// Seat returns the view of seat (resource, idx), if it has a current epoch.
func (p *SeatProjection) Seat(resource []byte, idx uint64) (SeatView, bool) {
	i, ok := slices.BinarySearchFunc(p.Seats, SeatView{Resource: resource, SeatIdx: idx}, compareSeat)
	if !ok {
		return SeatView{}, false
	}
	return p.Seats[i], true
}

func compareSeat(a, b SeatView) int {
	if c := bytes.Compare(a.Resource, b.Resource); c != 0 {
		return c
	}
	return cmp.Compare(a.SeatIdx, b.SeatIdx)
}

// --- computation ---

type assignment struct {
	h        Hash
	op       *Op
	holder   Holder
	anchored bool
}

// compare is the conflict order of README §5.4.
func (a *assignment) compare(b *assignment) int {
	if a.anchored != b.anchored {
		if a.anchored {
			return -1
		}
		return 1
	}
	if c := cmp.Compare(a.op.Time, b.op.Time); c != 0 {
		return c
	}
	if c := bytes.Compare(a.h[:], b.h[:]); c != 0 {
		return c
	}
	return a.holder.compare(b.holder)
}

type seatEpoch struct {
	id            string
	resource      []byte
	seatIdx       uint64
	num           uint64
	asg           []*assignment
	hop           *assignment
	state         uint8
	cooldownUntil uint64
	links         map[string]*validOp // epoch id P -> link(E, P)
	decided       bool
}

type validOp struct {
	h  Hash
	op *Op
}

type resourceParams struct {
	delivery, rebind, cooldownSec, minDwellSec uint64
	maxSources, sourcePeriodSec                uint64
	capMode, capacity, status                  uint64
	loanEnabled                                bool
	creatorKey                                 []byte
}

func visibleField(fields map[uint64]cbor.RawMessage, f uint64) (any, bool) {
	raw, ok := fields[f]
	if !ok {
		return nil, false
	}
	var v any
	if err := cbor.Unmarshal(raw, &v); err != nil {
		return nil, false
	}
	return v, true
}

func visibleUint(fields map[uint64]cbor.RawMessage, f, def uint64) uint64 {
	if v, ok := visibleField(fields, f); ok {
		if n, ok := v.(uint64); ok {
			return n
		}
	}
	return def
}

func paramsOf(fields map[uint64]cbor.RawMessage) resourceParams {
	p := resourceParams{
		delivery:        visibleUint(fields, ResourceDelivery, 1),
		rebind:          visibleUint(fields, ResourceRebindPolicy, 3),
		cooldownSec:     visibleUint(fields, ResourceCooldownSec, 0),
		maxSources:      visibleUint(fields, ResourceMaxSourcesPerPeriod, 2),
		sourcePeriodSec: visibleUint(fields, ResourceSourcePeriodSec, 2592000),
		capMode:         visibleUint(fields, ResourceCapacityMode, 2),
		status:          visibleUint(fields, ResourceStatus, 1),
	}
	dwell := uint64(0)
	if p.delivery == 2 {
		dwell = 604800
	}
	p.minDwellSec = visibleUint(fields, ResourceMinDwellSec, dwell)
	capDef := uint64(0)
	if p.capMode == 2 {
		capDef = 4
	}
	p.capacity = visibleUint(fields, ResourceCapacity, capDef)
	if v, ok := visibleField(fields, ResourceLoan); ok {
		if m, ok := uintKeyed(v); ok {
			p.loanEnabled, _ = m[uint64(1)].(bool)
		}
	}
	if v, ok := visibleField(fields, ResourceCreatorKey); ok {
		p.creatorKey, _ = v.([]byte)
	}
	return p
}

// satAdd returns a + 1000*sec, saturating at math.MaxUint64.
func satAdd(a, sec uint64) uint64 {
	if sec > (math.MaxUint64-a)/1000 {
		return math.MaxUint64
	}
	return a + 1000*sec
}

func phys(t uint64) uint64 { return t >> 16 }

func (e *Evaluator) validOps() []validOp {
	var out []validOp
	for _, h := range e.set.Hashes() {
		if e.Valid(h) {
			out = append(out, validOp{h: h, op: e.set.ops[h][0].op})
		}
	}
	return out
}

func fieldUint(op *Op, f uint64) (uint64, bool) {
	v, ok := decodeField(op, f)
	if !ok {
		return 0, false
	}
	n, ok := v.(uint64)
	return n, ok
}

func fieldBytes(op *Op, f uint64) []byte {
	v, _ := decodeField(op, f)
	b, _ := v.([]byte)
	return b
}

// Seats computes the seat projection of README §5.4.
func (e *Evaluator) Seats() *SeatProjection {
	st := e.State()
	ops := e.validOps()
	byHash := make(map[Hash]*Op, len(ops))
	for _, v := range ops {
		byHash[v.h] = v.op
	}
	hasSeats := func(r []byte) bool {
		f, ok := st.Entities[EntityKey{EntityResource, string(r)}]
		return ok && visibleUint(f, ResourceKind, 0) == 1
	}

	// Release ops (op hash -> entity id) and epochs.
	releaseOf := map[Hash]string{}
	epochs := map[string]*seatEpoch{}
	for _, v := range ops {
		op := v.op
		if op.Body.Action != ActionPut || op.Body.Entity.Type != EntitySeatLease {
			continue
		}
		if s, ok := fieldUint(op, SeatState); ok && (s == uint64(SeatCooldown) || s == uint64(SeatReleased)) {
			releaseOf[v.h] = string(op.Body.Entity.ID)
		}
		kind, ok := fieldUint(op, SeatHolderKind)
		if !ok {
			continue
		}
		res := fieldBytes(op, SeatResource)
		if !hasSeats(res) {
			continue
		}
		a := &assignment{h: v.h, op: op, holder: Holder{Kind: kind, ID: fieldBytes(op, SeatHolderID)}}
		a.holder.Slot, a.holder.HasSlot = fieldUint(op, SeatSlot)
		a.anchored = anchored(op, byHash, res)
		id := string(op.Body.Entity.ID)
		ep := epochs[id]
		if ep == nil {
			idx, _ := fieldUint(op, SeatIdx)
			num, _ := fieldUint(op, SeatEpoch)
			ep = &seatEpoch{id: id, resource: res, seatIdx: idx, num: num, links: map[string]*validOp{}}
			epochs[id] = ep
		}
		ep.asg = append(ep.asg, a)
	}

	type seatKey struct {
		res string
		idx uint64
	}
	seats := map[seatKey][]*seatEpoch{}
	for _, ep := range epochs {
		slices.SortFunc(ep.asg, (*assignment).compare)
		ep.hop = ep.asg[0]
		ep.state = SeatReleased
		if f, ok := st.Entities[EntityKey{EntitySeatLease, ep.id}]; ok {
			ep.state = uint8(visibleUint(f, SeatState, uint64(SeatReleased))) //nolint:gosec // G115: 1..4 by step 7c
			ep.cooldownUntil = visibleUint(f, SeatCooldownUntil, 0)
		}
		k := seatKey{string(ep.resource), ep.seatIdx}
		seats[k] = append(seats[k], ep)
	}
	for _, ep := range epochs {
		for _, d := range ep.hop.op.Deps {
			pid, ok := releaseOf[Hash(d)]
			if !ok || pid == ep.id {
				continue
			}
			p := epochs[pid]
			if p == nil || !bytes.Equal(p.resource, ep.resource) || p.seatIdx != ep.seatIdx {
				continue
			}
			l := &validOp{h: Hash(d), op: byHash[Hash(d)]}
			if cur, has := ep.links[pid]; !has || cur.op.orderKey(cur.h).compare(l.op.orderKey(l.h)) < 0 {
				ep.links[pid] = l
			}
		}
	}

	netID, _ := e.chain.NetworkID()
	proj := &SeatProjection{Network: netID[:]}
	nowSec := uint64(max(e.now.Physical(), 0)) / 1000 //nolint:gosec // G115: clamped to >= 0
	for _, eps := range seats {
		slices.SortFunc(eps, func(a, b *seatEpoch) int { return a.hop.compare(b.hop) })
		rf := st.Entities[EntityKey{EntityResource, string(eps[0].resource)}]
		w := &seatWalk{e: e, st: st, p: paramsOf(rf), eps: eps, proj: proj}
		if view, ok := w.run(); ok {
			shed := (w.p.capMode == 1 || w.p.capMode == 2) && view.SeatIdx >= w.p.capacity
			view.Compiled = (view.State == SeatActive || view.State == SeatDraining) && !w.gone(w.cur) &&
				w.p.status == 1 && !shed
			if f, ok := st.Entities[EntityKey{EntitySeatLease, w.cur.id}]; ok {
				if na, ok := visibleField(f, SeatNotAfter); ok {
					if n, _ := na.(uint64); n <= nowSec {
						view.Compiled = false
					}
				}
			}
			proj.Seats = append(proj.Seats, view)
		}
	}
	slices.SortFunc(proj.Seats, compareSeat)
	slices.SortFunc(proj.Alarms, func(a, b SeatAlarm) int {
		if c := bytes.Compare(a.Resource, b.Resource); c != 0 {
			return c
		}
		if c := cmp.Compare(a.SeatIdx, b.SeatIdx); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Code, b.Code); c != 0 {
			return c
		}
		return bytes.Compare(a.Op[:], b.Op[:])
	})
	return proj
}

// anchored reports whether an assignment's Deps contain a Put of (7, r)
// carrying field 3 and its Time exceeds the Time of every op in its Deps.
func anchored(op *Op, byHash map[Hash]*Op, r []byte) bool {
	found := false
	for _, d := range op.Deps {
		dop := byHash[Hash(d)]
		if dop == nil || dop.Time >= op.Time {
			return false
		}
		if dop.isPutOf(EntityResource, r) {
			if _, ok := dop.Body.Fields[ResourceKind]; ok {
				found = true
			}
		}
	}
	return found
}

type seatWalk struct {
	e     *Evaluator
	st    *State
	p     resourceParams
	eps   []*seatEpoch // sorted by conflict order of their holder ops
	proj  *SeatProjection
	chain []*seatEpoch
	cur   *seatEpoch
}

func (w *seatWalk) alarm(ep *seatEpoch, code string, h Hash) {
	w.proj.Alarms = append(w.proj.Alarms, SeatAlarm{Resource: ep.resource, SeatIdx: ep.seatIdx, Code: code, Op: h})
}

func (w *seatWalk) decide(ep *seatEpoch, code string) {
	ep.decided = true
	w.alarm(ep, code, ep.hop.h)
}

func (w *seatWalk) gone(ep *seatEpoch) bool {
	h := ep.hop.holder
	switch h.Kind {
	case HolderDevice:
		f, ok := w.st.Entities[EntityKey{EntityDevice, string(h.ID)}]
		if !ok {
			return true
		}
		v, ok := visibleField(f, DeviceSlot)
		n, isUint := v.(uint64)
		return !ok || !isUint || n != h.Slot
	default:
		_, ok := w.st.Entities[EntityKey{EntityNode, string(h.ID)}]
		return !ok
	}
}

// sources counts chain epochs other than the first whose phys(Time) is
// greater than phys(t) - 1000*source_period_sec.
func (w *seatWalk) sources(t uint64) uint64 {
	var k uint64
	for _, c := range w.chain[1:] {
		if satAdd(phys(c.hop.op.Time), w.p.sourcePeriodSec) > phys(t) {
			k++
		}
	}
	return k
}

func (w *seatWalk) run() (SeatView, bool) {
	// Step 1: assignments of one epoch.
	for _, ep := range w.eps {
		for _, a := range ep.asg[1:] {
			if a.holder.compare(ep.hop.holder) != 0 {
				w.alarm(ep, AlarmSeatConflict, a.h)
			}
		}
	}
	// Step 2: root.
	for _, ep := range w.eps {
		if len(ep.links) > 0 {
			continue
		}
		if w.cur == nil {
			w.cur = ep
			ep.decided = true
		} else {
			w.decide(ep, AlarmSeatConflict)
		}
	}
	if w.cur == nil {
		for _, ep := range w.eps {
			w.decide(ep, AlarmSeatConflict)
		}
		return SeatView{}, false
	}
	w.chain = []*seatEpoch{w.cur}
	// Step 3: successors.
	for w.cur.state == SeatCooldown || w.cur.state == SeatReleased {
		var next []*seatEpoch
		for _, n := range w.eps {
			if n.decided || n.links[w.cur.id] == nil {
				continue
			}
			if code := w.check(n); code != "" {
				w.decide(n, code)
				continue
			}
			next = append(next, n)
		}
		if len(next) == 0 {
			break
		}
		// w.eps is in conflict order, so next is too.
		next[0].decided = true
		for _, n := range next[1:] {
			w.decide(n, AlarmSeatConflict)
		}
		w.chain = append(w.chain, next[0])
		w.cur = next[0]
	}
	// Step 4: leftovers.
	for _, ep := range w.eps {
		if ep.decided {
			continue
		}
		if ep.links[w.cur.id] != nil {
			w.decide(ep, AlarmSeatRebindBlocked)
		} else {
			w.decide(ep, AlarmSeatConflict)
		}
	}
	c := w.cur
	return SeatView{Resource: c.resource, SeatIdx: c.seatIdx, Epoch: c.num, LeaseID: []byte(c.id),
		HolderOp: c.hop.h, State: c.state, Holder: c.hop.holder, Sources: w.sources(c.hop.op.Time)}, true
}

// check runs steps 3a-3f for successor n of cur; it returns "" or the alarm.
func (w *seatWalk) check(n *seatEpoch) string {
	cur, l := w.cur, n.links[w.cur.id]
	tn := n.hop.op.Time
	if n.num <= cur.num {
		return AlarmSeatRebindBlocked
	}
	_, isReturn := fieldUint(cur.hop.op, SeatLoanOfEpoch)
	if isReturn {
		if len(w.chain) < 2 || n.hop.holder.compare(w.chain[len(w.chain)-2].hop.holder) != 0 {
			return AlarmSeatRebindBlocked
		}
	}
	loanOf, isLoan := fieldUint(n.hop.op, SeatLoanOfEpoch)
	if isLoan {
		ls, _ := fieldUint(l.op, SeatState)
		if !w.p.loanEnabled || isReturn || loanOf != cur.num || ls != uint64(SeatReleased) {
			return AlarmSeatRebindBlocked
		}
	}
	special := isLoan || isReturn
	if !special {
		switch w.p.rebind {
		case 1:
			return AlarmSeatRebindBlocked
		case 2:
			if !w.manualAuthor(n.hop.op) {
				return AlarmSeatRebindBlocked
			}
		}
	}
	if tn < cur.cooldownUntil {
		return AlarmSeatRebindBlocked
	}
	if !special && phys(tn) < satAdd(phys(l.op.Time), w.p.cooldownSec) {
		return AlarmSeatRebindBlocked
	}
	curGone := w.gone(cur)
	if !special && !curGone && phys(tn) < satAdd(phys(cur.hop.op.Time), w.p.minDwellSec) {
		return AlarmSeatRebindBlocked
	}
	if !curGone && w.sources(tn) >= w.p.maxSources {
		return AlarmSeatSourceBudget
	}
	return ""
}

// manualAuthor reports whether the author of op may rebind a manual_only
// seat: res:write at its TrustHead, or res:write@own on its own resource.
func (w *seatWalk) manualAuthor(op *Op) bool {
	cst, ok := w.e.chain.State(chain.Hash(op.TrustHead))
	if !ok {
		return false
	}
	kd, ok := cst.Key(chain.KeyID(op.Author.Key))
	if !ok {
		return false
	}
	if kd.HasScope("res:write") {
		return true
	}
	return kd.HasScope("res:write"+ownSuffix) && w.p.creatorKey != nil && bytes.Equal(w.p.creatorKey, op.Author.Key)
}
