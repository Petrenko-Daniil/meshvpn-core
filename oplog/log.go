package oplog

import (
	"bytes"
	"slices"

	"meshvpn.local/core/cbor"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/hlc"
)

// MaxFutureMs is Δ of CONTROL_PLANE §4.5: ops further ahead of now wait.
const MaxFutureMs = 300_000

// StatusOK is the status of an op copy that passes every check.
const StatusOK = "ok"

// scopes maps (entity type, action) to the scope it needs (README §5).
var scopes = map[[2]uint8]string{
	{EntityNetwork, ActionPut}:                "network:write",
	{EntityAuthorityList, ActionPut}:          "network:write",
	{EntityNode, ActionPut}:                   "nodes:write",
	{EntityNode, ActionTombstone}:             "nodes:write",
	{EntityNode, ActionRevoke}:                "nodes:revoke",
	{EntityTransportProfile, ActionPut}:       "nodes:write",
	{EntityTransportProfile, ActionTombstone}: "nodes:write",
	{EntityUser, ActionPut}:                   "users:write",
	{EntityUser, ActionTombstone}:             "users:write",
	{EntityDevice, ActionPut}:                 "users:write",
	{EntityDevice, ActionTombstone}:           "users:write",
	{EntityDevice, ActionRevoke}:              "users:write",
	{EntityAwgLease, ActionPut}:               "awg:lease",
	{EntityAwgLease, ActionTombstone}:         "awg:lease",
	{EntityResource, ActionPut}:               "res:write",
	{EntityResource, ActionTombstone}:         "res:write",
	{EntityResource, ActionRevoke}:            "res:write",
	{EntitySeatLease, ActionPut}:              "res:lease",
	{EntitySeatLease, ActionTombstone}:        "res:lease",
	{EntityGroup, ActionPut}:                  "users:write",
	{EntityGroup, ActionTombstone}:            "users:write",
	{EntityResourcePolicy, ActionPut}:         "res:policy",
	{EntityResourcePolicy, ActionTombstone}:   "res:policy",
	{EntityQuotaPool, ActionPut}:              "res:policy",
	{EntityQuotaPool, ActionTombstone}:        "res:policy",
}

type opCopy struct {
	op  *Op
	raw string
}

// Set is a set of decoded op copies, keyed by op_hash. Copies of one op that
// differ only in field 23 are kept side by side. The zero value is not
// usable; call NewSet.
type Set struct {
	ops map[Hash][]opCopy
	// added lists the op_hash of every copy stored, in Add order, so that a
	// Replay can see what changed since it last looked.
	added []Hash
}

// NewSet returns an empty set.
func NewSet() *Set { return &Set{ops: map[Hash][]opCopy{}} }

// Add decodes raw and adds it. It returns the op_hash, or a decode error (the
// op is then not stored). Adding the same bytes twice is a no-op.
func (s *Set) Add(raw []byte) (Hash, error) {
	op, err := Decode(raw)
	if err != nil {
		return Hash{}, err
	}
	h, err := op.Hash()
	if err != nil {
		return Hash{}, err
	}
	s.addDecoded(op, h, raw)
	return h, nil
}

// AddDecoded stores an already-decoded op along with its precomputed hash and
// canonical encoded bytes, avoiding a second CBOR decode and BLAKE2b hash.
// Callers must guarantee that h == op.Hash() and raw is the canonical encoding
// of op. Adding the same bytes twice is a no-op.
func (s *Set) AddDecoded(op *Op, h Hash, raw []byte) {
	s.addDecoded(op, h, raw)
}

func (s *Set) addDecoded(op *Op, h Hash, raw []byte) {
	rawStr := string(raw)
	for _, c := range s.ops[h] {
		if c.raw == rawStr {
			return
		}
	}
	s.added = append(s.added, h)
	s.ops[h] = append(s.ops[h], opCopy{op: op, raw: rawStr})
	slices.SortFunc(s.ops[h], func(a, b opCopy) int { return bytes.Compare([]byte(a.raw), []byte(b.raw)) })
}

// Merge adds every copy of o to s.
func (s *Set) Merge(o *Set) {
	for _, h := range o.Hashes() {
		for _, c := range o.ops[h] {
			if _, err := s.Add([]byte(c.raw)); err != nil {
				panic("oplog: a stored copy no longer decodes: " + err.Error())
			}
		}
	}
}

// Hashes returns the op hashes of s in ascending order.
func (s *Set) Hashes() []Hash {
	out := make([]Hash, 0, len(s.ops))
	for h := range s.ops {
		out = append(out, h)
	}
	slices.SortFunc(out, func(a, b Hash) int { return bytes.Compare(a[:], b[:]) })
	return out
}

// Copies returns all stored raw copies of op h in ascending byte order.
func (s *Set) Copies(h Hash) ([][]byte, bool) {
	cs, ok := s.ops[h]
	if !ok || len(cs) == 0 {
		return nil, false
	}
	out := make([][]byte, len(cs))
	for i, c := range cs {
		out[i] = []byte(c.raw)
	}
	return out, true
}

// Len returns the number of distinct ops.
func (s *Set) Len() int { return len(s.ops) }

// Evaluator validates the ops of a set against a chain at a given now
// (README §6) and computes the state (README §7). It is a pure function of
// its inputs; build a new one when any of them changes.
type Evaluator struct {
	chain *chain.Chain
	set   *Set
	now   hlc.Timestamp
	head  chain.Hash
	valid map[Hash]bool
}

// NewEvaluator returns an evaluator over c, s and now. c must have a head.
func NewEvaluator(c *chain.Chain, s *Set, now hlc.Timestamp) *Evaluator {
	head, _ := c.Head()
	return &Evaluator{chain: c, set: s, now: now, head: head, valid: map[Hash]bool{}}
}

// Valid reports whether op h is in the set and one of its copies is ok.
func (e *Evaluator) Valid(h Hash) bool { return e.validIn(h, map[Hash]bool{}) }

func (e *Evaluator) validIn(h Hash, stack map[Hash]bool) bool {
	if v, ok := e.valid[h]; ok {
		return v
	}
	copies, ok := e.set.ops[h]
	if !ok || stack[h] {
		return false
	}
	stack[h] = true
	v := false
	for _, c := range copies {
		if e.check(c.op, h, stack) == StatusOK {
			v = true
			break
		}
	}
	delete(stack, h)
	e.valid[h] = v
	return v
}

// Status returns the status of one decoded copy: StatusOK or the code of
// the first failing check of README §6.
func (e *Evaluator) Status(op *Op) string {
	h, err := op.Hash()
	if err != nil {
		return "bad_body"
	}
	return e.check(op, h, map[Hash]bool{h: true})
}

func (e *Evaluator) check(op *Op, h Hash, stack map[Hash]bool) string {
	kd, ownOnly, createOnly, code := e.checkSigner(op, h)
	if code != StatusOK {
		return code
	}
	if op.PrevByAuthor != nil {
		if prev, ok := e.set.ops[Hash(op.PrevByAuthor)]; ok {
			p := prev[0].op
			if !bytes.Equal(p.Author.Key, op.Author.Key) || p.Author.Incarnation != op.Author.Incarnation ||
				p.Seq+1 != op.Seq {
				return "bad_prev"
			}
		}
	}
	for _, d := range op.Deps {
		if !e.validIn(Hash(d), stack) {
			return "missing_deps"
		}
	}
	if code := e.checkTimeBody(op); code != StatusOK {
		return code
	}
	if code := e.contentAuth(op, kd, ownOnly, createOnly); code != "" {
		return code
	}
	return StatusOK
}

// checkSigner runs steps 1 to 3 of README §6: what depends only on the op and
// the chain. ownOnly is true when the signer holds only the @own scope;
// createOnly is true when the signer holds only "users:create" for a
// (User, Put) or (Device, Put) op (ADR-0041 addendum).
func (e *Evaluator) checkSigner(op *Op, h Hash) (kd chain.KeyDef, ownOnly, createOnly bool, code string) {
	netID, _ := e.chain.NetworkID()
	if !bytes.Equal(op.Network, netID[:]) {
		return kd, false, false, "wrong_network"
	}
	if op.Delegation != nil {
		return kd, false, false, "unsupported_delegation"
	}
	th := chain.Hash(op.TrustHead)
	kid := chain.KeyID(op.Author.Key)
	status := e.chain.SignerStatus(th, kid)
	if status == chain.StatusUnknownTrustHead {
		return kd, false, false, "unknown_trust_head"
	}
	st, _ := e.chain.State(th)
	kd, ok := st.Key(kid)
	if !ok {
		return kd, false, false, "not_authorized"
	}
	if !e.signed(op, h, kid, kd) {
		return kd, false, false, "bad_signature"
	}
	if status == chain.StatusRevokedFull {
		return kd, false, false, "author_revoked"
	}
	if kd.NotAfter != 0 && op.Time > kd.NotAfter {
		return kd, false, false, "key_expired"
	}
	action := [2]uint8{op.Body.Entity.Type, op.Body.Action}
	scope, ok := scopes[action]
	if !ok {
		return kd, false, false, "unsupported_body"
	}
	scoped, ownOnly := hasScope(&kd, scope)
	if !scoped {
		if kd.HasScope(createScope) && allowsCreateScope(op.Body) {
			return kd, false, true, StatusOK
		}
		return kd, false, false, "no_scope"
	}
	return kd, ownOnly, false, StatusOK
}

// checkTimeBody runs steps 6 and 7 of README §6.
func (e *Evaluator) checkTimeBody(op *Op) string {
	if hlc.FromUint64(op.Time).Physical() > e.now.Physical()+MaxFutureMs {
		return "future"
	}
	if !bodyOK(op) {
		return "bad_body"
	}
	return StatusOK
}

func (e *Evaluator) signed(op *Op, h Hash, kid chain.KeyID, kd chain.KeyDef) bool {
	pk, err := crypto.PublicKeyFromBytes(kd.Public)
	if err != nil {
		return false
	}
	for _, p := range op.Signatures {
		if bytes.Equal(p.KeyID, kid[:]) {
			return crypto.Verify(pk, SigMsg(h), crypto.Signature(p.Sig))
		}
	}
	return false
}

// EntityKey names an entity in the state.
type EntityKey struct {
	Type uint8
	ID   string
}

type register struct {
	key    orderKey
	value  cbor.RawMessage
	winner FieldWinner
}

type slotEvent struct {
	key orderKey
	op  *Op
}

type entityAcc struct {
	slots   []slotEvent
	revoked bool
	tomb    *orderKey
	fields  map[uint64]register
}

// FieldWinner records the winning Put op metadata for a visible field in State.
type FieldWinner struct {
	Time   uint64
	Author []byte
	OpHash Hash
	Fields map[uint64]cbor.RawMessage
	// Deps are the op's Deps (strictly ascending) and MaxDepTime is the
	// largest Time among them (0 without Deps). They let consumers check
	// the AwgLease HLC lower bound (README §5.1) without the op set.
	Deps       []Hash
	MaxDepTime uint64
}

// State is the materialised state of README §7.
type State struct {
	Network  []byte
	Entities map[EntityKey]map[uint64]cbor.RawMessage
	Revoked  map[EntityKey]bool
	// Winners maps visible fields to the winning Put op's metadata.
	// Populated by Evaluator.State; ignored by Encode and Digest.
	Winners map[EntityKey]map[uint64]FieldWinner
	// RetiredSlots records previous credential coordinates by device ID.
	// Like Winners this is derived from valid ops, outside Encode and Digest.
	RetiredSlots map[string][]RetiredSlot
	// RevokedDevices keeps the last registered fields of revoked devices by
	// device ID, so an authority can recognise one that proves possession of
	// its key and tell it that it was revoked. Outside Encode and Digest.
	RevokedDevices map[string]map[uint64]cbor.RawMessage
}

// RetiredSlot identifies a slot and its highest generation before removal.
type RetiredSlot struct {
	User          string
	Slot, SlotGen uint64
}

// Replay the device's valid changes in register order. Looking only at LWW
// winners loses the old slot when a later Put overwrites it, including
// after a tombstone or a permanent revoke.
func (a *entityAcc) retiredSlots() []RetiredSlot {
	slices.SortFunc(a.slots, func(x, y slotEvent) int { return x.key.compare(y.key) })
	var retired []RetiredSlot
	var cur RetiredSlot
	var peak uint64
	retire := func() {
		if cur.User != "" {
			retired = append(retired, RetiredSlot{cur.User, cur.Slot, peak})
		}
		peak = 0
	}
	for _, event := range a.slots {
		op := event.op
		if op.Body.Action == ActionTombstone {
			retire()
			cur = RetiredSlot{}
			continue
		}
		next := cur
		if u := fieldBytes(op, DeviceUser); u != nil {
			next.User = string(u)
		}
		if slot, ok := fieldUint(op, DeviceSlot); ok {
			next.Slot = slot
		}
		if g, ok := fieldUint(op, DeviceSlotGen); ok {
			next.SlotGen = g
		}
		if next.User != cur.User || next.Slot != cur.Slot {
			retire()
		}
		cur = next
		peak = max(peak, cur.SlotGen)
	}
	if a.revoked {
		retire()
	}
	return retired
}

// State computes the state from the valid ops of the set.
func (e *Evaluator) State() *State {
	acc := map[EntityKey]*entityAcc{}
	for _, h := range e.set.Hashes() {
		if e.Valid(h) {
			e.fold(acc, h)
		}
	}
	return e.materialize(acc)
}

// fold merges the valid op h into acc and returns its entity. The merge is
// commutative and associative (maximum by order key, monotone revoke), so
// folding ops one at a time in any order gives the same accumulator.
func (e *Evaluator) fold(acc map[EntityKey]*entityAcc, h Hash) EntityKey {
	op := e.set.ops[h][0].op
	k := EntityKey{op.Body.Entity.Type, string(op.Body.Entity.ID)}
	a := acc[k]
	if a == nil {
		a = &entityAcc{fields: map[uint64]register{}}
		acc[k] = a
	}
	ok := op.orderKey(h)
	if k.Type == EntityDevice && op.Body.Action != ActionRevoke {
		a.slots = append(a.slots, slotEvent{ok, op})
	}
	switch op.Body.Action {
	case ActionRevoke:
		a.revoked = true
	case ActionTombstone:
		if a.tomb == nil || a.tomb.compare(ok) < 0 {
			a.tomb = &ok
		}
	case ActionPut:
		fw := FieldWinner{
			Time:   op.Time,
			Author: bytes.Clone(op.Author.Key),
			OpHash: h,
			Fields: op.Body.Fields,
		}
		for _, d := range op.Deps {
			dh := Hash(d)
			fw.Deps = append(fw.Deps, dh)
			if cs, ok := e.set.ops[dh]; ok && cs[0].op.Time > fw.MaxDepTime {
				fw.MaxDepTime = cs[0].op.Time
			}
		}
		for f, v := range op.Body.Fields {
			if cur, has := a.fields[f]; !has || cur.key.compare(ok) < 0 {
				a.fields[f] = register{key: ok, value: v, winner: fw}
			}
		}
	}
	return k
}

func (e *Evaluator) materialize(acc map[EntityKey]*entityAcc) *State {
	netID, _ := e.chain.NetworkID()
	st := &State{
		Network:      netID[:],
		Entities:     map[EntityKey]map[uint64]cbor.RawMessage{},
		Revoked:      map[EntityKey]bool{},
		Winners:      map[EntityKey]map[uint64]FieldWinner{},
		RetiredSlots: map[string][]RetiredSlot{},

		RevokedDevices: map[string]map[uint64]cbor.RawMessage{},
	}
	for k, a := range acc {
		a.publish(st, k)
	}
	return st
}

// publish writes the visible part of entity k into st, which must not hold
// Entities or Winners entries for k yet.
func (a *entityAcc) publish(st *State, k EntityKey) {
	if len(a.slots) > 1 || (a.revoked && len(a.slots) > 0) {
		if retired := a.retiredSlots(); len(retired) != 0 {
			st.RetiredSlots[k.ID] = retired
		}
	}
	if a.revoked {
		st.Revoked[k] = true
		if k.Type == EntityDevice && len(a.fields) > 0 {
			fields := make(map[uint64]cbor.RawMessage, len(a.fields))
			for f, r := range a.fields {
				fields[f] = r.value
			}
			st.RevokedDevices[k.ID] = fields
		}
		return
	}
	vis := map[uint64]cbor.RawMessage{}
	win := map[uint64]FieldWinner{}
	for f, r := range a.fields {
		if a.tomb == nil || r.key.compare(*a.tomb) > 0 {
			vis[f] = r.value
			win[f] = r.winner
		}
	}
	if len(vis) > 0 {
		st.Entities[k] = vis
		st.Winners[k] = win
	}
}

type stateRecord struct {
	Network  []byte        `cbor:"1,keyasint"`
	Entities []entityState `cbor:"2,keyasint"`
	Revoked  []revokedRef  `cbor:"3,keyasint,omitempty"`
}

type entityState struct {
	Type   uint8                      `cbor:"1,keyasint"`
	ID     []byte                     `cbor:"2,keyasint"`
	Fields map[uint64]cbor.RawMessage `cbor:"3,keyasint"`
}

type revokedRef struct {
	_    struct{} `cbor:",toarray"`
	Type uint8
	ID   []byte
}

func sortedKeys[V any](m map[EntityKey]V) []EntityKey {
	out := make([]EntityKey, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.SortFunc(out, func(a, b EntityKey) int {
		if a.Type != b.Type {
			return int(a.Type) - int(b.Type)
		}
		return bytes.Compare([]byte(a.ID), []byte(b.ID))
	})
	return out
}

// Encode returns the canonical CBOR of the State record.
func (s *State) Encode() ([]byte, error) {
	r := stateRecord{Network: s.Network, Entities: []entityState{}}
	for _, k := range sortedKeys(s.Entities) {
		r.Entities = append(r.Entities, entityState{Type: k.Type, ID: []byte(k.ID), Fields: s.Entities[k]})
	}
	for _, k := range sortedKeys(s.Revoked) {
		r.Revoked = append(r.Revoked, revokedRef{Type: k.Type, ID: []byte(k.ID)})
	}
	return cbor.Marshal(r)
}

// Digest returns state_digest = BLAKE2b-256(Encode()).
func (s *State) Digest() (Hash, error) {
	b, err := s.Encode()
	if err != nil {
		return Hash{}, err
	}
	return crypto.Sum(b), nil
}
