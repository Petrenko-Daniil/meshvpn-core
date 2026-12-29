package bundle

import (
	"bytes"
	"slices"

	"meshvpn.local/core/cbor"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/extsub"
)

// Recipient is what the receiver of a bundle knows about itself (README §6).
type Recipient struct {
	NetworkID []byte // pinned network_id
	Kind      uint8  // AudienceDevice or AudienceNode
	ID        []byte // device_id or node_id
	// BoxKey is the X25519 private key: device_sk for a device, node_sk for a
	// node (needed only when the bundle carries NodeKeys). Any length other
	// than 32 makes every open fail.
	BoxKey []byte
}

// Local is the state of the bundle the recipient currently uses for this
// (network_id, audience).
type Local struct {
	Seq        uint64
	BundleHash Hash
	Chain      []Hash // aum_hash path from Genesis to the local head
}

// Results of a successful Verify.
const (
	ResultOK        = "ok"        // the bundle replaces the local one
	ResultDuplicate = "duplicate" // the bundle is the local one; no change
)

// NodeKey is an opened K_N[g].
type NodeKey struct {
	Generation uint64
	Key        [NodeKeySize]byte
}

// Verified is a bundle that passed README §6.
type Verified struct {
	Result     string // ResultOK or ResultDuplicate
	Bundle     *NetworkBundle
	BundleHash Hash
	ChainHead  Hash
	ChainPath  []Hash       // aum_hash path of Bundle.Chain
	Issuer     chain.KeyID  // key_id of the first authorized valid signature
	View       *ClientView  // device audience: the opened and checked ClientView (§6.1)
	Creds      *DeviceCreds // device audience: opened credentials
	CredsRaw   []byte       // device audience: their plaintext encoding
	NodeKeys   []NodeKey    // node audience with field 14
	// ExtOutbounds are the opened NodeExtCreds (node audience with field
	// 16), in the order of the field. They hold provider credentials.
	ExtOutbounds []*extsub.NodeExtOutbound
}

// Verify runs README §6 on raw for recipient r at time now (an HLC value).
// local is nil for a recipient without a bundle. The first failing check
// gives the error (Code, ChainCode). A bundle that fails only step 8
// (anti-rollback) still has valid AUMs and ops; Verify reports the step 8
// error and the caller may merge them from DecodeBundle(raw).
func Verify(raw []byte, r Recipient, local *Local, now uint64) (*Verified, error) {
	return verify(raw, r, local, now, chain.New(), nil)
}

// VerifyPinned additionally enforces an independently provisioned checkpoint
// even on first import. Use the returned chain for oplog evaluation, including
// AcceptAuthorityList, so the same policy applies to relayed records.
func VerifyPinned(raw []byte, r Recipient, local *Local, now uint64, pin chain.TrustedCheckpoint) (*Verified, *chain.Chain, error) {
	c := chain.New()
	v, err := verify(raw, r, local, now, c, &pin)
	if err != nil {
		return nil, nil, err
	}
	return v, c, nil
}

func verify(raw []byte, r Recipient, local *Local, now uint64, c *chain.Chain, pin *chain.TrustedCheckpoint) (*Verified, error) {
	// 1. decode and static checks.
	b, err := DecodeBundle(raw)
	if err != nil {
		return nil, err
	}
	// 2. network.
	if !bytes.Equal(b.NetworkID, r.NetworkID) {
		return nil, fail(CodeWrongNetwork)
	}
	// 3. audience.
	// For a device bundle, ClientView.DeviceID is checked after decryption (§6.1 step 3).
	if b.Audience.Kind != r.Kind || !bytes.Equal(b.Audience.ID, r.ID) {
		return nil, fail(CodeWrongAudience)
	}
	// 4. chain.
	state, path, err := checkChain(b, c)
	if err != nil {
		return nil, err
	}
	// checkChain requires a linear path, so finding the pin in c proves
	// that the bundle's head descends from it.
	if pin != nil {
		if err := c.Pin(*pin); err != nil {
			return nil, chainErr(ChainInvalidPin)
		}
	}
	out := &Verified{Bundle: b, ChainPath: path, ChainHead: path[len(path)-1]}
	// 5. issuer.
	// DecodeBundle already verified that raw is canonical and re-encodes
	// identically to b, so strip field 23 directly instead of re-encoding b.
	unsigned, err := withoutField23(raw)
	if err != nil {
		return nil, err
	}
	out.BundleHash = crypto.Sum(unsigned)
	msg := SigMsg(out.BundleHash)
	found, failed := false, false
	for _, s := range b.Signatures {
		if len(s.KeyID) != len(chain.KeyID{}) {
			continue
		}
		kid := chain.KeyID(s.KeyID)
		kd, ok := state.Key(kid)
		if !ok || !kd.HasScope(ScopeBundleIssue) {
			continue
		}
		if !verifySig(kd.Public, msg, s.Sig) {
			failed = true
		} else if !found {
			found, out.Issuer = true, kid
		}
	}
	if !found {
		if failed {
			return nil, fail(CodeBadSignature)
		}
		return nil, fail(CodeUnauthorizedIssuer)
	}
	// 6. freshness.
	if now > b.NotAfter {
		return nil, fail(CodeExpired)
	}
	// 7. content.
	if err := checkOps(b.Ops); err != nil {
		return nil, err
	}
	for _, raw := range b.Snapshots {
		s, err := DecodeEdgeSnapshot(raw)
		if err != nil {
			return nil, failf(CodeBadSnapshot, err.Error())
		}
		if s.Version != 1 || !bytes.Equal(s.NetworkID, b.NetworkID) {
			return nil, fail(CodeBadSnapshot)
		}
	}
	switch b.Audience.Kind {
	case AudienceDevice:
		// 7c, README §6.1: open the sealed view, then its step 1-4 checks.
		vpt, err := OpenDeviceView(r.BoxKey, b.SealedView, b.NetworkID, b.Audience.ID, b.Seq)
		if err != nil {
			return nil, err
		}
		view, err := DecodeClientView(vpt)
		if err != nil {
			return nil, failf(CodeBadView, err.Error())
		}
		if !bytes.Equal(view.DeviceID, b.Audience.ID) {
			return nil, fail(CodeWrongAudience)
		}
		if err := CheckView(view); err != nil {
			return nil, err
		}
		out.View = view
		// 7c, README §6.2.
		c, pt, err := OpenDeviceCreds(r.BoxKey, b.DeviceCreds, b.NetworkID, b.Audience.ID, b.Seq)
		if err != nil {
			return nil, err
		}
		if err := CheckCreds(c, view, b.Audience.ID); err != nil {
			return nil, err
		}
		out.Creds, out.CredsRaw = c, pt
	case AudienceNode:
		if b.NodeKeys != nil {
			for i := 1; i < len(b.NodeKeys); i++ {
				if b.NodeKeys[i-1].Generation >= b.NodeKeys[i].Generation {
					return nil, fail(CodeBadOrder)
				}
			}
			for i := range b.NodeKeys {
				k, err := OpenNodeKey(r.BoxKey, &b.NodeKeys[i], b.NetworkID, b.Audience.ID)
				if err != nil {
					return nil, err
				}
				out.NodeKeys = append(out.NodeKeys, NodeKey{Generation: b.NodeKeys[i].Generation, Key: k})
			}
		}
		if b.NodeSlots != nil {
			if err := CheckNodeSlots(b.NodeSlots, b.NodeKeys); err != nil {
				return nil, err
			}
		}
		if b.NodeExtCreds != nil {
			ext, err := OpenAllNodeExtCreds(r.BoxKey, b)
			if err != nil {
				return nil, err
			}
			out.ExtOutbounds = ext
		}
	}
	// 8. anti-rollback.
	out.Result = ResultOK
	if local != nil {
		if len(local.Chain) == 0 || !slices.Contains(path, local.Chain[len(local.Chain)-1]) {
			if slices.Contains(local.Chain, out.ChainHead) {
				return nil, fail(CodeStaleChain)
			}
			return nil, fail(CodeChainDiverged)
		}
		switch {
		case b.Seq < local.Seq:
			return nil, fail(CodeRollback)
		case b.Seq == local.Seq && out.BundleHash != local.BundleHash:
			return nil, fail(CodeSeqConflict)
		case b.Seq == local.Seq:
			out.Result = ResultDuplicate
		}
	}
	return out, nil
}

// AuthorityList returns the bytes of the signed AuthorityList op the bundle
// carries: ClientView field 11 for a device, field 18 for a node, nil when the
// field is absent (keep the stored list). Verification does not look inside;
// check it with oplog.AcceptAuthorityList against the bundle's chain.
func (v *Verified) AuthorityList() []byte {
	if v.View != nil {
		return v.View.AuthorityList
	}
	return v.Bundle.AuthorityList
}

func verifySig(pub, msg, sig []byte) bool {
	pk, err := crypto.PublicKeyFromBytes(pub)
	if err != nil {
		return false
	}
	s, err := crypto.SignatureFromBytes(sig)
	if err != nil {
		return false
	}
	return crypto.Verify(pk, msg, s)
}

func chainErr(detail string) error { return &Error{Code: CodeBadChain, ChainCode: detail} }

// checkChain runs README §6 step 4 on an empty chain and returns the state
// at ChainHead and the aum_hash path of Chain.
func checkChain(b *NetworkBundle, c *chain.Chain) (*chain.State, []Hash, error) {
	if len(b.Chain) == 0 {
		return nil, nil, chainErr(ChainEmpty)
	}
	path := make([]Hash, 0, len(b.Chain))
	for i, raw := range b.Chain {
		a, err := chain.Decode(raw)
		if err != nil {
			return nil, nil, chainErr(chain.Code(err))
		}
		h, err := a.Hash()
		if err != nil {
			return nil, nil, chainErr(chain.Code(err))
		}
		if i == 0 && !bytes.Equal(h[:], b.NetworkID) {
			return nil, nil, chainErr(ChainGenesisMismatch)
		}
		if i > 0 && !bytes.Equal(a.Prev, path[i-1][:]) {
			return nil, nil, chainErr(ChainNotLinear)
		}
		if _, err := c.Add(raw); err != nil {
			return nil, nil, chainErr(chain.Code(err))
		}
		path = append(path, h)
	}
	head := path[len(path)-1]
	if !bytes.Equal(head[:], b.ChainHead) {
		return nil, nil, fail(CodeBadChainHead)
	}
	st, ok := c.State(head)
	if !ok {
		return nil, nil, fail(CodeBadChainHead)
	}
	return st, path, nil
}

// checkOps runs README §6 step 7a: every op is a canonical record with
// unsigned integer keys, and ops are strictly ascending by op_hash. Op
// signatures and application are core/oplog's job.
func checkOps(ops [][]byte) error {
	hashes := make([][]byte, len(ops))
	for i, raw := range ops {
		if len(raw) == 0 || raw[0]>>5 != 5 {
			return fail(CodeBadOp)
		}
		var m map[uint64]cbor.RawMessage
		if err := cbor.Unmarshal(raw, &m); err != nil {
			return failf(CodeBadOp, err.Error())
		}
		u, err := withoutField23(raw)
		if err != nil {
			return failf(CodeBadOp, err.Error())
		}
		h := crypto.Sum(u)
		hashes[i] = h[:]
	}
	if !strictlyUp(hashes) {
		return fail(CodeOpsOrder)
	}
	return nil
}

// OpenAllNodeExtCreds runs README §6.5 on the NodeExtCreds of node bundle b
// with the node's X25519 private key sk.
func OpenAllNodeExtCreds(sk []byte, b *NetworkBundle) ([]*extsub.NodeExtOutbound, error) {
	xs := b.NodeExtCreds
	for i := 1; i < len(xs); i++ {
		if c := bytes.Compare(xs[i-1].ResourceID, xs[i].ResourceID); c > 0 || c == 0 && xs[i-1].SeatIdx >= xs[i].SeatIdx {
			return nil, fail(CodeBadOrder)
		}
	}
	out := make([]*extsub.NodeExtOutbound, 0, len(xs))
	for i := range xs {
		o, err := OpenNodeExtCreds(sk, &xs[i], b.NetworkID, b.Audience.ID, b.Seq)
		if err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, nil
}

// CheckNodeSlots runs the node-slot checks of README §6.4 on a NodeSlots that
// passed step 1.
func CheckNodeSlots(ns *NodeSlots, nodeKeys []NodeKeyBox) error {
	if ns == nil {
		return nil
	}
	for i := 1; i < len(ns.Slots); i++ {
		a, b := ns.Slots[i-1], ns.Slots[i]
		c := bytes.Compare(a.UID, b.UID)
		if c > 0 || c == 0 && a.Slot >= b.Slot {
			return fail(CodeBadOrder)
		}
	}
	for _, sl := range ns.Slots {
		for i := 1; i < len(sl.AWG); i++ {
			if sl.AWG[i-1].SlotGen >= sl.AWG[i].SlotGen {
				return fail(CodeBadOrder)
			}
		}
	}
	for _, sl := range ns.Slots {
		for _, p := range sl.AWG {
			okGen := p.SlotGen == sl.SlotGen || sl.SlotGen >= 1 && p.SlotGen == sl.SlotGen-1
			if !okGen || len(p.IPv4) == 0 && len(p.IPv6) == 0 {
				return fail(CodeBadNodeSlots)
			}
		}
	}
	if len(nodeKeys) > 0 {
		maxGen := nodeKeys[0].Generation
		for _, nk := range nodeKeys[1:] {
			if nk.Generation > maxGen {
				maxGen = nk.Generation
			}
		}
		if ns.SecretGen != maxGen {
			return fail(CodeBadNodeSlots)
		}
	}
	return nil
}
