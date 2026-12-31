package bundle

import (
	"encoding/binary"
	"math"

	"meshvpn.local/core/cbor"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/creds"
	"meshvpn.local/core/crypto"
)

// Domain labels of the signed messages (README §3).
const (
	labelBundle       = "bundle"
	labelEdgeSnapshot = "edge-snapshot"
)

// label returns L(name) = lp("meshvpn/v1/" || name).
func label(name string) []byte {
	s := "meshvpn/v1/" + name
	if len(s) > math.MaxUint16 {
		panic("bundle: label exceeds uint16 length")
	}
	out := make([]byte, 0, 2+len(s))
	out = binary.BigEndian.AppendUint16(out, uint16(len(s))) //nolint:gosec // length checked against math.MaxUint16 above
	return append(out, s...)
}

func sigMsg(lbl string, h Hash) []byte { return append(label(lbl), h[:]...) }

// SigMsg returns the message Ed25519 signs for a bundle: L("bundle") || bundle_hash.
func SigMsg(h Hash) []byte { return sigMsg(labelBundle, h) }

// SnapshotSigMsg returns L("edge-snapshot") || snapshot_hash.
func SnapshotSigMsg(h Hash) []byte { return sigMsg(labelEdgeSnapshot, h) }

// withoutField23 returns the canonical encoding of record raw without field
// 23. raw must be a canonical map with unsigned integer keys.
func withoutField23(raw []byte) ([]byte, error) {
	var m map[uint64]cbor.RawMessage
	if err := cbor.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	delete(m, 23)
	return cbor.Marshal(m)
}

// DecodeBundle decodes a NetworkBundle and runs README §6 step 1 (canonical
// encoding and schema, versions, lengths, values, fields by audience).
func DecodeBundle(raw []byte) (*NetworkBundle, error) {
	var b NetworkBundle
	if err := cbor.Unmarshal(raw, &b); err != nil {
		return nil, err
	}
	if err := checkStatic(&b); err != nil {
		return nil, err
	}
	return &b, nil
}

// DecodeClientView decodes a standalone ClientView and runs §6 step 1 on it.
func DecodeClientView(raw []byte) (*ClientView, error) {
	var v ClientView
	if err := cbor.Unmarshal(raw, &v); err != nil {
		return nil, err
	}
	if err := checkStatic(&v); err != nil {
		return nil, err
	}
	return &v, nil
}

// DecodeDeviceCreds decodes a DeviceCreds plaintext and runs §6 step 1 on it.
func DecodeDeviceCreds(raw []byte) (*DeviceCreds, error) {
	var c DeviceCreds
	if err := cbor.Unmarshal(raw, &c); err != nil {
		return nil, err
	}
	if err := checkStatic(&c); err != nil {
		return nil, err
	}
	return &c, nil
}

// DecodeViewFixture decodes a ViewFixture and runs §6 step 1 on it.
func DecodeViewFixture(raw []byte) (*ViewFixture, error) {
	var f ViewFixture
	if err := cbor.Unmarshal(raw, &f); err != nil {
		return nil, err
	}
	if err := checkStatic(&f); err != nil {
		return nil, err
	}
	return &f, nil
}

// DecodeEdgeSnapshot decodes an EdgeSnapshot and runs §6 step 1 on it. Its
// Version is checked by Verify (bad_snapshot), not here.
func DecodeEdgeSnapshot(raw []byte) (*EdgeSnapshot, error) {
	var s EdgeSnapshot
	if err := cbor.Unmarshal(raw, &s); err != nil {
		return nil, err
	}
	if err := checkStatic(&s); err != nil {
		return nil, err
	}
	return &s, nil
}

// Encode returns the canonical CBOR of b (field 23 included).
func (b *NetworkBundle) Encode() ([]byte, error) { return cbor.Marshal(b) }

// Unsigned returns the canonical CBOR of b without field 23.
func (b *NetworkBundle) Unsigned() ([]byte, error) {
	raw, err := b.Encode()
	if err != nil {
		return nil, err
	}
	return withoutField23(raw)
}

// Hash returns bundle_hash = BLAKE2b-256(Unsigned()).
func (b *NetworkBundle) Hash() (Hash, error) {
	u, err := b.Unsigned()
	if err != nil {
		return Hash{}, err
	}
	return crypto.Sum(u), nil
}

// Sign appends the signature of key over SigMsg(b.Hash()); the key_id is that
// of an Ed25519 chain key with key's public key.
func (b *NetworkBundle) Sign(key crypto.PrivateKey) error {
	h, err := b.Hash()
	if err != nil {
		return err
	}
	pub := key.Public()
	kid := chain.KeyIDOf(chain.KeyTypeEd25519, pub[:])
	sig := key.Sign(SigMsg(h))
	b.Signatures = append(b.Signatures, chain.Signature{KeyID: kid[:], Sig: sig[:]})
	return nil
}

// Encode returns the canonical CBOR of v.
func (v *ClientView) Encode() ([]byte, error) { return cbor.Marshal(v) }

// Encode returns the canonical CBOR of c.
func (c *DeviceCreds) Encode() ([]byte, error) { return cbor.Marshal(c) }

// Encode returns the canonical CBOR of f.
func (f *ViewFixture) Encode() ([]byte, error) { return cbor.Marshal(f) }

// Encode returns the canonical CBOR of s (field 23 included).
func (s *EdgeSnapshot) Encode() ([]byte, error) { return cbor.Marshal(s) }

// Unsigned returns the canonical CBOR of s without field 23.
func (s *EdgeSnapshot) Unsigned() ([]byte, error) {
	raw, err := s.Encode()
	if err != nil {
		return nil, err
	}
	return withoutField23(raw)
}

// Hash returns snapshot_hash = BLAKE2b-256(Unsigned()).
func (s *EdgeSnapshot) Hash() (Hash, error) {
	u, err := s.Unsigned()
	if err != nil {
		return Hash{}, err
	}
	return crypto.Sum(u), nil
}

// ---- static checks (README §6 step 1b-1e) -------------------------------------------

// tree collects the records of a decoded record tree by type.
type tree struct {
	bundles   []*NetworkBundle
	audiences []*Audience
	views     []*ClientView
	fixtures  []*ViewFixture
	creds     []*DeviceCreds
	nodeCreds []*NodeCred
	entries   []*EntryPoint
	nodes     []*LogicalNode
	inbounds  []*OverlayInbound
	paths     []*CandidatePath
	edges     []*EdgeEstimate
	estimates []*Estimate
	classes   []*ExitClass
	switching []*Switching
	policies  []*ClassPolicy
	sinks     []*ProbeSink
	nodeKeys  []*NodeKeyBox
	nodeSlots []*NodeSlots
	slots     []*NodeSlot
	awgPeers  []*NodeAwgPeer
	extCreds  []*NodeExtCredBox
}

func (t *tree) addView(v *ClientView) {
	t.views = append(t.views, v)
	for i := range v.Entries {
		t.entries = append(t.entries, &v.Entries[i])
	}
	for i := range v.Nodes {
		n := &v.Nodes[i]
		t.nodes = append(t.nodes, n)
		for j := range n.Inbounds {
			t.inbounds = append(t.inbounds, &n.Inbounds[j])
		}
	}
	for i := range v.Paths {
		p := &v.Paths[i]
		t.paths = append(t.paths, p)
		if p.Estimate != nil {
			t.estimates = append(t.estimates, p.Estimate)
		}
	}
	for i := range v.Edges {
		t.edges = append(t.edges, &v.Edges[i])
		t.estimates = append(t.estimates, &v.Edges[i].Estimate)
	}
	for i := range v.ExitClasses {
		t.classes = append(t.classes, &v.ExitClasses[i])
	}
	t.switching = append(t.switching, &v.Tactics.Switching)
	for i := range v.Tactics.Classes {
		t.policies = append(t.policies, &v.Tactics.Classes[i])
	}
	if v.ProbeSink != nil {
		t.sinks = append(t.sinks, v.ProbeSink)
	}
}

func (t *tree) addCreds(c *DeviceCreds) {
	t.creds = append(t.creds, c)
	for i := range c.Creds {
		t.nodeCreds = append(t.nodeCreds, &c.Creds[i])
	}
}

func collect(rec any) *tree {
	t := &tree{}
	switch r := rec.(type) {
	case *NetworkBundle:
		t.bundles = append(t.bundles, r)
		t.audiences = append(t.audiences, &r.Audience)
		for i := range r.NodeKeys {
			t.nodeKeys = append(t.nodeKeys, &r.NodeKeys[i])
		}
		for i := range r.NodeExtCreds {
			t.extCreds = append(t.extCreds, &r.NodeExtCreds[i])
		}
		if r.NodeSlots != nil {
			t.nodeSlots = append(t.nodeSlots, r.NodeSlots)
			for i := range r.NodeSlots.Slots {
				sl := &r.NodeSlots.Slots[i]
				t.slots = append(t.slots, sl)
				for j := range sl.AWG {
					t.awgPeers = append(t.awgPeers, &sl.AWG[j])
				}
			}
		}
	case *ClientView:
		t.addView(r)
	case *DeviceCreds:
		t.addCreds(r)
	case *ViewFixture:
		t.fixtures = append(t.fixtures, r)
		t.addView(&r.View)
		t.addCreds(&r.Creds)
	case *EdgeSnapshot:
		for i := range r.Edges {
			t.estimates = append(t.estimates, &r.Edges[i].Estimate)
		}
	}
	return t
}

func lenIn(b []byte, lo, hi int) bool { return len(b) >= lo && len(b) <= hi }

func isAddr(b []byte) bool { return len(b) == 4 || len(b) == 16 }

const maxPPM = 1_000_000

// checkStatic runs README §6 step 1b-1e on a decoded record tree.
func checkStatic(rec any) error {
	t := collect(rec)
	// 1b: versions.
	for _, b := range t.bundles {
		if b.Version != 1 {
			return fail(CodeBadVersion)
		}
	}
	for _, v := range t.views {
		if v.Version != 1 {
			return fail(CodeBadVersion)
		}
	}
	for _, f := range t.fixtures {
		if f.Version != 1 {
			return fail(CodeBadVersion)
		}
	}
	for _, c := range t.creds {
		if c.Version != 1 {
			return fail(CodeBadVersion)
		}
	}
	// 1c: lengths.
	ok := true
	ref := func(b []byte) { ok = ok && lenIn(b, 1, 32) }
	for _, b := range t.bundles {
		ok = ok && len(b.NetworkID) == 32 && len(b.ChainHead) == 32
	}
	for _, a := range t.audiences {
		ok = ok && lenIn(a.ID, 1, 64)
	}
	for _, v := range t.views {
		ok = ok && lenIn(v.DeviceID, 1, 64) && lenIn(v.Bucket, 1, 32)
	}
	for _, e := range t.entries {
		ref(e.Ref)
		ref(e.Node)
		ok = ok && isAddr(e.Address)
	}
	for _, n := range t.nodes {
		ref(n.Ref)
		ok = ok && isAddr(n.Overlay)
		if n.Provider != nil {
			ref(n.Provider)
		}
	}
	for _, i := range t.inbounds {
		ref(i.Ref)
	}
	for _, p := range t.paths {
		ref(p.ID)
		ref(p.Entry)
		ref(p.Exit)
		for _, h := range p.Hops {
			ref(h)
		}
		if p.Token != nil {
			ok = ok && lenIn(p.Token, 1, 64)
		}
	}
	for _, e := range t.edges {
		ref(e.From)
		ref(e.To)
	}
	for _, c := range t.classes {
		for _, x := range c.Exits {
			ref(x)
		}
	}
	for _, c := range t.nodeCreds {
		ref(c.Target)
		if c.Addr4 != nil {
			ok = ok && len(c.Addr4) == 4
		}
		if c.Addr6 != nil {
			ok = ok && len(c.Addr6) == 16
		}
	}
	for _, c := range t.creds {
		if c.BundleToken != nil {
			ok = ok && len(c.BundleToken) == BundleTokenSize
		}
	}
	for _, sl := range t.slots {
		ok = ok && len(sl.UID) == 16
	}
	for _, p := range t.awgPeers {
		if p.IPv4 != nil {
			ok = ok && len(p.IPv4) == 4
		}
		if p.IPv6 != nil {
			ok = ok && len(p.IPv6) == 16
		}
	}
	for _, s := range t.sinks {
		if s.Address != nil {
			ok = ok && isAddr(s.Address)
		}
	}
	for _, x := range t.extCreds {
		ok = ok && len(x.ResourceID) == ResourceIDSize
	}
	if !ok {
		return fail(CodeBadLength)
	}
	// 1d: values.
	for _, b := range t.bundles {
		ok = ok && b.Seq >= 1 && b.NotAfter > b.Created
	}
	for _, a := range t.audiences {
		ok = ok && (a.Kind == AudienceDevice || a.Kind == AudienceNode)
	}
	for _, e := range t.entries {
		ok = ok && e.Port != 0
	}
	for _, i := range t.inbounds {
		ok = ok && i.Port != 0
	}
	for _, c := range t.creds {
		if c.BundleToken != nil {
			ok = ok && len(c.BundleToken) == BundleTokenSize
		}
	}
	for _, sl := range t.slots {
		ok = ok && len(sl.UID) == 16
	}
	for _, p := range t.awgPeers {
		if p.IPv4 != nil {
			ok = ok && len(p.IPv4) == 4
		}
		if p.IPv6 != nil {
			ok = ok && len(p.IPv6) == 16
		}
	}
	for _, s := range t.sinks {
		ok = ok && s.Port != 0
		for _, p := range s.Paths {
			ok = ok && len(p) >= 2 && p[0] == '/'
		}
	}
	for _, k := range t.nodeKeys {
		ok = ok && k.Generation <= MaxGeneration
	}
	for _, ns := range t.nodeSlots {
		ok = ok && ns.SecretGen <= MaxGeneration && ns.GRotatedAt <= MaxGeneration && ns.GGrace <= MaxGeneration
	}
	for _, sl := range t.slots {
		ok = ok && sl.Slot <= MaxGeneration && sl.CredGen <= MaxGeneration &&
			sl.CChangedAt <= MaxGeneration && sl.CGrace <= MaxGeneration &&
			sl.SlotGen <= MaxGeneration && sl.CdChangedAt <= MaxGeneration &&
			sl.CdGrace <= MaxGeneration && sl.Interval <= MaxGeneration &&
			sl.SoftExpiry <= MaxGeneration &&
			(sl.Interval == 0 || creds.TimerWindow(sl.Interval, sl.SoftExpiry) <= creds.MaxTimerWindow)
	}
	for _, p := range t.awgPeers {
		ok = ok && p.SlotGen <= MaxGeneration
	}
	for _, e := range t.estimates {
		ok = ok && e.LossPPM <= maxPPM && e.FreezePPM <= maxPPM
	}
	for _, s := range t.switching {
		ok = ok && s.MaxHops >= 1 && s.MaxHops <= 4
	}
	for _, p := range t.policies {
		ok = ok && p.MaxHops <= 4 // 0 = absent
	}
	for _, c := range t.classes {
		ok = ok && len(c.Exits) > 0
	}
	for _, n := range t.nodes {
		ok = ok && n.Standing <= StandingReserve && n.ExitTrust <= MaxExitTrust // 0 = omitted
	}
	if !ok {
		return fail(CodeBadValue)
	}
	// 1e: fields by audience.
	for _, b := range t.bundles {
		switch b.Audience.Kind {
		case AudienceDevice:
			if b.LegacyView != nil || b.SealedView == nil || b.DeviceCreds == nil || b.Snapshots != nil ||
				b.NodeKeys != nil || b.NodeSlots != nil || b.NodeExtCreds != nil || b.AuthorityList != nil {
				return fail(CodeBadFields)
			}
			if len(b.SealedView) < crypto.BoxOverhead {
				return fail(CodeBadLength)
			}
		case AudienceNode:
			if b.LegacyView != nil || b.SealedView != nil || b.DeviceCreds != nil {
				return fail(CodeBadFields)
			}
		}
	}
	return nil
}
