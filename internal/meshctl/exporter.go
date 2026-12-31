package meshctl

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"slices"
	"strings"

	"meshvpn.local/core/bundle"
	"meshvpn.local/core/cbor"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/compile"
	"meshvpn.local/core/creds"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
	"meshvpn.local/core/sync"
)

// ErrNotImplemented is returned by UnimplementedExporter when core/compile is not wired.
var ErrNotImplemented = errors.New("not implemented yet: core/compile is not available")

// SupportedSubscriptionFormats lists the formats `meshctl sub export` renders,
// matching spec/proto/authority/README.md §4.5 and core/compile.SubscriptionFormats.
var SupportedSubscriptionFormats = slices.Clone(compile.SubscriptionFormats)

// BundleExportRequest carries the inputs needed by core/compile to build and sign
// an offline NetworkBundle (ADR-0027, spec/bundle/README.md).
type BundleExportRequest struct {
	Rotation    SecretRotation
	NetworkID   chain.Hash
	Audience    bundle.Audience
	ChainAUMs   [][]byte
	ChainHead   chain.Hash
	OpSet       *oplog.Set
	State       *oplog.State
	MasterKey   []byte
	Signer      crypto.PrivateKey
	Seq         uint64
	CreatedHLC  uint64
	NotAfterHLC uint64
	Bucket      []byte
	// Warn, if non-nil, receives human-readable warnings produced during
	// export (for example, AWG entries omitted for lack of a local AwgLease).
	Warn io.Writer
}

// SubExportRequest carries the inputs needed by core/compile to render a
// third-party subscription payload (spec/proto/authority/README.md §4.5).
type SubExportRequest struct {
	SecretGen uint64
	NetworkID chain.Hash
	UserID    []byte
	DeviceID  []byte
	Format    string
	// AWGIndex selects the 0-based AmneziaWG entry (in view entry ref order)
	// when Format is "awg". Must be 0 for other formats.
	AWGIndex   int
	State      *oplog.State
	MasterKey  []byte
	NowUnixSec uint64
}

// Exporter compiles offline bundles and third-party subscriptions.
// It defines the boundary between meshctl and core/compile.
type Exporter interface {
	ExportBundle(ctx context.Context, req BundleExportRequest) ([]byte, error)
	ExportSubscription(ctx context.Context, req SubExportRequest) ([]byte, error)
}

// CompileExporter implements Exporter using core/compile and core/bundle.
type CompileExporter struct {
	Rand io.Reader
}

// ExportBundle compiles, seals, signs, and encodes an offline NetworkBundle.
func (e CompileExporter) ExportBundle(ctx context.Context, req BundleExportRequest) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if req.Audience.Kind != bundle.AudienceDevice && req.Audience.Kind != bundle.AudienceNode {
		return nil, fmt.Errorf("bundle export: invalid audience kind %d", req.Audience.Kind)
	}
	if len(req.Audience.ID) < 1 || len(req.Audience.ID) > 64 {
		return nil, fmt.Errorf("bundle export: audience id length %d must be 1..64 bytes", len(req.Audience.ID))
	}
	if req.State == nil {
		return nil, errors.New("bundle export: nil materialized state")
	}
	if len(req.ChainAUMs) == 0 {
		return nil, errors.New("bundle export: empty chain")
	}
	if len(req.MasterKey) != creds.MasterSecretSize {
		return nil, errors.New("bundle export: 32-byte master_secret is required (ensure owner.key is unlocked)")
	}
	if req.Seq < 1 {
		return nil, errors.New("bundle export: seq must be >= 1")
	}
	if req.NotAfterHLC <= req.CreatedHLC {
		return nil, errors.New("bundle export: not_after must be greater than created")
	}
	if len(req.Signer.Seed()) != crypto.SeedSize {
		return nil, errors.New("bundle export: invalid signing key")
	}

	ch, err := exportChain(req)
	if err != nil {
		return nil, err
	}

	rnd := e.Rand
	if rnd == nil {
		rnd = rand.Reader
	}

	if err := req.Rotation.validate(); err != nil {
		return nil, err
	}
	gen := req.Rotation.SecretGen
	credSec, err := creds.CredSecret(req.MasterKey, req.NetworkID[:], gen)
	if err != nil {
		return nil, fmt.Errorf("bundle export: cred_secret: %w", err)
	}
	defer zeroBytes(credSec)

	pseudoSec, err := creds.PseudoSecret(req.MasterKey, req.NetworkID[:])
	if err != nil {
		return nil, fmt.Errorf("bundle export: pseudo_secret: %w", err)
	}
	defer zeroBytes(pseudoSec)

	subSec, err := creds.SubSecret(req.MasterKey, req.NetworkID[:], gen)
	if err != nil {
		return nil, fmt.Errorf("bundle export: sub_secret: %w", err)
	}
	defer zeroBytes(subSec)

	compState, err := compile.FromOplog(req.State, compile.MetaFromOplog(req.State))
	if err != nil {
		return nil, fmt.Errorf("bundle export: %w", err)
	}
	sec := compile.IssuerSecrets{
		PseudoSecret: pseudoSec,
		CredSecrets:  map[uint64][]byte{gen: credSec},
		SecretGen:    gen,
		GRotatedAt:   req.Rotation.GRotatedAt,
		GGrace:       req.Rotation.GGrace,
	}
	nowSec := hlcPhysicalSec(req.CreatedHLC)

	var nb *bundle.NetworkBundle
	switch req.Audience.Kind {
	case bundle.AudienceDevice:
		nb, err = exportDeviceBundle(rnd, req, ch, compState, sec, subSec, nowSec)
	case bundle.AudienceNode:
		if req.Rotation.inGrace(nowSec) {
			prev, err := creds.CredSecret(req.MasterKey, req.NetworkID[:], gen-1)
			if err != nil {
				return nil, err
			}
			defer zeroBytes(prev)
			sec.CredSecrets[gen-1] = prev
		}
		nb, err = exportNodeBundle(rnd, req, compState, sec, nowSec)
	}
	if err != nil {
		return nil, err
	}
	if err := nb.Sign(req.Signer); err != nil {
		return nil, fmt.Errorf("bundle export: sign: %w", err)
	}
	return nb.Encode()
}

func exportDeviceBundle(
	rnd io.Reader,
	req BundleExportRequest,
	ch *chain.Chain,
	compState *compile.State,
	sec compile.IssuerSecrets,
	subSec []byte,
	nowSec int64,
) (*bundle.NetworkBundle, error) {
	devID := req.Audience.ID
	ek := oplog.EntityKey{Type: oplog.EntityDevice, ID: string(devID)}
	if req.State.Revoked[ek] {
		return nil, fmt.Errorf("bundle export: device %x is revoked", devID)
	}
	fields, ok := req.State.Entities[ek]
	if !ok {
		return nil, fmt.Errorf("bundle export: device %x not found", devID)
	}
	var boxPubRaw, userID []byte
	if raw, has := fields[oplog.DeviceBoxKey]; has {
		if err := cbor.Unmarshal(raw, &boxPubRaw); err != nil {
			return nil, fmt.Errorf("bundle export: decode device box_key: %w", err)
		}
	}
	if raw, has := fields[oplog.DeviceUser]; has {
		if err := cbor.Unmarshal(raw, &userID); err != nil {
			return nil, fmt.Errorf("bundle export: decode device user: %w", err)
		}
	}
	if len(boxPubRaw) != crypto.BoxKeySize || !compState.HasNativeSlot(devID) {
		return nil, fmt.Errorf("bundle export: device %x needs an active native slot and a valid box_key", devID)
	}
	var boxPK crypto.BoxPublicKey
	copy(boxPK[:], boxPubRaw)

	bucket := req.Bucket
	if len(bucket) == 0 {
		bucket = []byte("default")
	}
	var list []byte
	if req.OpSet != nil {
		if l, ok := oplog.NewEvaluator(ch, req.OpSet, hlc.FromUint64(req.CreatedHLC)).AuthorityList(); ok {
			list = l.Raw
		}
	}
	view, dc, err := compile.DeviceBundle(compState, sec, devID, compile.ViewInput{
		Variant:       bundle.VariantLogical,
		Bucket:        bucket,
		Tactics:       defaultTactics(),
		AuthorityList: list,
	}, nowSec)
	if err != nil {
		return nil, fmt.Errorf("bundle export: %w", err)
	}
	warnOmittedAWG(req.Warn, view, dc)
	if len(userID) == creds.UserIDSize {
		tokRaw, _, err := sync.BundleToken(subSec, userID, devID)
		if err != nil {
			return nil, fmt.Errorf("bundle export: bundle_token: %w", err)
		}
		dc.BundleToken = tokRaw
	}
	sealed, err := bundle.SealDeviceCreds(rnd, boxPK, req.NetworkID[:], req.Seq, dc)
	if err != nil {
		return nil, fmt.Errorf("bundle export: seal device creds: %w", err)
	}
	sealedView, err := bundle.SealDeviceView(rnd, boxPK, req.NetworkID[:], req.Seq, view)
	if err != nil {
		return nil, fmt.Errorf("bundle export: seal device view: %w", err)
	}
	return &bundle.NetworkBundle{
		Version:     1,
		NetworkID:   bytes.Clone(req.NetworkID[:]),
		Audience:    bundle.Audience{Kind: bundle.AudienceDevice, ID: bytes.Clone(devID)},
		Seq:         req.Seq,
		Created:     req.CreatedHLC,
		NotAfter:    req.NotAfterHLC,
		Chain:       req.ChainAUMs,
		ChainHead:   bytes.Clone(req.ChainHead[:]),
		SealedView:  sealedView,
		DeviceCreds: sealed,
	}, nil
}

func exportNodeBundle(
	rnd io.Reader,
	req BundleExportRequest,
	compState *compile.State,
	sec compile.IssuerSecrets,
	nowSec int64,
) (*bundle.NetworkBundle, error) {
	nodeID := req.Audience.ID
	if len(nodeID) != creds.NodeIDSize {
		return nil, fmt.Errorf("bundle export: node_id must be %d bytes", creds.NodeIDSize)
	}
	ek := oplog.EntityKey{Type: oplog.EntityNode, ID: string(nodeID)}
	if req.State.Revoked[ek] {
		return nil, fmt.Errorf("bundle export: node %x is revoked", nodeID)
	}
	fields, ok := req.State.Entities[ek]
	if !ok {
		return nil, fmt.Errorf("bundle export: node %x not found", nodeID)
	}
	var boxPubRaw []byte
	if raw, has := fields[oplog.NodeBoxKey]; has {
		if err := cbor.Unmarshal(raw, &boxPubRaw); err != nil {
			return nil, fmt.Errorf("bundle export: decode node box_key: %w", err)
		}
	}
	if len(boxPubRaw) != crypto.BoxKeySize {
		return nil, fmt.Errorf("bundle export: node %x has no valid 32-byte box_key", nodeID)
	}
	var boxPK crypto.BoxPublicKey
	copy(boxPK[:], boxPubRaw)

	slots, err := compile.NodeSlots(compState, sec, nodeID, nowSec)
	if err != nil {
		return nil, fmt.Errorf("bundle export: node slots: %w", err)
	}
	var keys []bundle.NodeKeyBox
	for _, gen := range slices.Sorted(maps.Keys(sec.CredSecrets)) {
		kn, err := creds.NodeKey(sec.CredSecrets[gen], nodeID)
		if err != nil {
			return nil, fmt.Errorf("bundle export: node key: %w", err)
		}
		nk, err := bundle.SealNodeKey(rnd, boxPK, req.NetworkID[:], nodeID, gen, [bundle.NodeKeySize]byte(kn))
		zeroBytes(kn)
		if err != nil {
			return nil, fmt.Errorf("bundle export: seal node key: %w", err)
		}
		keys = append(keys, nk)
	}

	return &bundle.NetworkBundle{
		Version:   1,
		NetworkID: bytes.Clone(req.NetworkID[:]),
		Audience:  bundle.Audience{Kind: bundle.AudienceNode, ID: bytes.Clone(nodeID)},
		Seq:       req.Seq,
		Created:   req.CreatedHLC,
		NotAfter:  req.NotAfterHLC,
		Chain:     req.ChainAUMs,
		ChainHead: bytes.Clone(req.ChainHead[:]),
		Ops:       filterNodeOps(req.OpSet),
		NodeKeys:  keys,
		NodeSlots: slots,
	}, nil
}

// exportChain checks the issuer against the exact path sent to the
// recipient. A local key file may outlive its grant or its issuing scope.
func exportChain(req BundleExportRequest) (*chain.Chain, error) {
	c := chain.New()
	var prev chain.Hash
	for i, raw := range req.ChainAUMs {
		a, err := chain.Decode(raw)
		if err != nil {
			return nil, err
		}
		if i > 0 && !bytes.Equal(a.Prev, prev[:]) {
			return nil, errors.New("bundle export: chain is not linear")
		}
		if _, err := c.Add(raw); err != nil {
			return nil, fmt.Errorf("bundle export: chain: %w", err)
		}
		prev, err = a.Hash()
		if err != nil {
			return nil, err
		}
	}
	netID, ok := c.NetworkID()
	if !ok || netID != req.NetworkID || !bytes.Equal(req.State.Network, netID[:]) || prev != req.ChainHead {
		return nil, errors.New("bundle export: inconsistent network or chain head")
	}
	state, _ := c.State(prev)
	pub := req.Signer.Public()
	key, ok := state.Key(chain.KeyIDOf(chain.KeyTypeEd25519, pub[:]))
	if !ok || !key.HasScope(bundle.ScopeBundleIssue) || (key.NotAfter != 0 && req.CreatedHLC > key.NotAfter) {
		return nil, errors.New("bundle export: signer needs an active bundle:issue grant")
	}
	return c, nil
}

func filterNodeOps(set *oplog.Set) [][]byte {
	if set == nil {
		return nil
	}
	var out [][]byte
	for _, h := range set.Hashes() {
		copies, ok := set.Copies(h)
		if !ok || len(copies) == 0 {
			continue
		}
		op, err := oplog.Decode(copies[0])
		if err != nil {
			continue
		}
		// Nodes receive pseudonymous slots separately. Default to excluding
		// new authority-only entities, including resources and seat leases.
		switch op.Body.Entity.Type {
		case oplog.EntityNetwork, oplog.EntityNode, oplog.EntityTransportProfile:
			out = append(out, copies[0])
		}
	}
	return out
}

// ExportSubscription compiles third-party client subscription output using core/compile.
func (CompileExporter) ExportSubscription(ctx context.Context, req SubExportRequest) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(req.UserID) != creds.UserIDSize {
		return nil, fmt.Errorf("sub export: user_id must be 16 bytes, got %d", len(req.UserID))
	}
	if len(req.DeviceID) > 32 {
		return nil, fmt.Errorf("sub export: device_id length %d exceeds 32 bytes", len(req.DeviceID))
	}
	format := req.Format
	if format == "" {
		format = "links"
	}
	if err := checkSubFormat(format); err != nil {
		return nil, err
	}
	if err := checkSubAWGIndex(format, req.AWGIndex); err != nil {
		return nil, err
	}
	if req.State == nil {
		return nil, errors.New("sub export: nil materialized state")
	}
	if len(req.MasterKey) != creds.MasterSecretSize {
		return nil, errors.New("sub export: 32-byte master_secret is required (ensure owner.key is unlocked)")
	}
	if req.NowUnixSec > math.MaxInt64 {
		return nil, creds.ErrBadInteger
	}

	compState, err := compile.FromOplog(req.State, compile.MetaFromOplog(req.State))
	if err != nil {
		return nil, fmt.Errorf("sub export: %w", err)
	}
	deviceID, err := resolveSubDeviceID(compState, req.UserID, req.DeviceID)
	if err != nil {
		return nil, fmt.Errorf("sub export: %w", err)
	}

	credSec, err := creds.CredSecret(req.MasterKey, req.NetworkID[:], req.SecretGen)
	if err != nil {
		return nil, fmt.Errorf("sub export: cred_secret: %w", err)
	}
	defer zeroBytes(credSec)

	pseudoSec, err := creds.PseudoSecret(req.MasterKey, req.NetworkID[:])
	if err != nil {
		return nil, fmt.Errorf("sub export: pseudo_secret: %w", err)
	}
	defer zeroBytes(pseudoSec)

	sec := compile.IssuerSecrets{
		PseudoSecret: pseudoSec,
		CredSecrets:  map[uint64][]byte{req.SecretGen: credSec},
		SecretGen:    req.SecretGen,
	}
	view, dc, err := compile.DeviceBundle(compState, sec, deviceID, compile.ViewInput{
		Variant: bundle.VariantLogical,
		Bucket:  []byte("default"),
		Tactics: defaultTactics(),
	}, int64(req.NowUnixSec))
	if err != nil {
		return nil, fmt.Errorf("sub export: %w", err)
	}
	var raw []byte
	if format == "awg" {
		raw, err = compile.RenderAWG(view, dc, req.AWGIndex)
	} else {
		raw, err = compile.RenderSubscription(view, dc, format)
	}
	if err != nil {
		return nil, fmt.Errorf("sub export: %w", err)
	}
	return raw, nil
}

// checkSubFormat rejects formats meshctl cannot render, listing the supported ones.
func checkSubFormat(format string) error {
	if !slices.Contains(SupportedSubscriptionFormats, format) {
		return fmt.Errorf("sub export: unsupported format %q (supported: %s)", format, strings.Join(SupportedSubscriptionFormats, ", "))
	}
	return nil
}

func checkSubAWGIndex(format string, index int) error {
	if index < 0 {
		return fmt.Errorf("sub export: awg index %d must be >= 0", index)
	}
	if index != 0 && format != "awg" {
		return fmt.Errorf("sub export: awg-index is only supported for format \"awg\", got %q", format)
	}
	return nil
}

func resolveSubDeviceID(st *compile.State, userID, deviceID []byte) ([]byte, error) {
	if len(deviceID) > 0 {
		for _, d := range st.Devices {
			if bytes.Equal(d.ID, deviceID) {
				if !bytes.Equal(d.User, userID) {
					return nil, fmt.Errorf("device %x does not belong to user %x", deviceID, userID)
				}
				return deviceID, nil
			}
		}
		return nil, compile.ErrNoDevice
	}
	var candidates []compile.Device
	for _, d := range st.Devices {
		if bytes.Equal(d.User, userID) {
			candidates = append(candidates, d)
		}
	}
	if len(candidates) == 0 {
		return nil, fmt.Errorf("user %x has no active devices", userID)
	}
	slices.SortFunc(candidates, func(a, b compile.Device) int {
		return cmp.Or(cmp.Compare(a.Slot, b.Slot), bytes.Compare(a.ID, b.ID))
	})
	return candidates[0].ID, nil
}

func hlcPhysicalSec(t uint64) int64 {
	p := hlc.FromUint64(t).Physical()
	if p <= 0 {
		return 0
	}
	return p / 1000
}

// warnOmittedAWG reports AWG entries present in view whose credentials were
// omitted from dc. Per ADR-0018 and ADR-0030, AWG IPv4 tunnel addresses are
// pinned by authority-allocated AwgLease ops and nodes never install unleased
// peers, so offline export intentionally omits AWG credentials when the local
// workspace has no active AwgLease for the device.
func warnOmittedAWG(w io.Writer, view *bundle.ClientView, dc *bundle.DeviceCreds) {
	if w == nil || view == nil || dc == nil {
		return
	}
	hasCred := make(map[string]struct{}, len(dc.Creds))
	for _, c := range dc.Creds {
		hasCred[string(c.Target)] = struct{}{}
	}
	var omitted []string
	for _, e := range view.Entries {
		if e.Transport.Protocol != compile.ProtoAWG {
			continue
		}
		if _, ok := hasCred[string(e.Ref)]; ok {
			continue
		}
		omitted = append(omitted, formatEntryRef(e.Ref))
	}
	if len(omitted) == 0 {
		return
	}
	noun := "entry"
	if len(omitted) != 1 {
		noun = "entries"
	}
	_, _ = fmt.Fprintf(
		w,
		"WARNING: omitted %d AWG %s (%s) from offline device bundle: "+
			"AWG IPv4 addresses require an AwgLease op allocated by an authority (ADR-0018, ADR-0030), "+
			"which is not present in the local meshctl workspace; "+
			"enroll online or run 'meshvpn bundle update' against an authority to receive AWG credentials\n",
		len(omitted), noun, strings.Join(omitted, ", "),
	)
}

func formatEntryRef(b []byte) string {
	for _, c := range b {
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '.' || c == '_' || c == '-' || c == '/' || c == ':'
		if !ok {
			return hex.EncodeToString(b)
		}
	}
	return string(b)
}

func defaultTactics() bundle.Tactics {
	return bundle.Tactics{
		SoftExpiryMs: 72 * 3600 * 1000,
		Probe: bundle.ProbeBudget{
			HandshakesPerHour: 12,
			BytesPerHour:      10 << 20,
			ParallelTLSPerSNI: 2,
			StaggerMs:         250,
			NewTLSIntervalMs:  60_000,
		},
		Switching: bundle.Switching{
			UpgradeGainPPM: 150_000,
			UpgradeHoldMs:  300_000,
			MinPathLifeMs:  600_000,
			FreezeMs:       15_000,
			MaxHops:        3,
		},
	}
}

// UnimplementedExporter validates request shape and returns ErrNotImplemented.
type UnimplementedExporter struct{}

// ExportBundle returns ErrNotImplemented.
func (UnimplementedExporter) ExportBundle(_ context.Context, req BundleExportRequest) ([]byte, error) {
	if req.Audience.Kind != bundle.AudienceDevice && req.Audience.Kind != bundle.AudienceNode {
		return nil, fmt.Errorf("bundle export: invalid audience kind %d", req.Audience.Kind)
	}
	if len(req.Audience.ID) < 1 || len(req.Audience.ID) > 64 {
		return nil, fmt.Errorf("bundle export: audience id length %d must be 1..64 bytes", len(req.Audience.ID))
	}
	return nil, fmt.Errorf("bundle export: %w", ErrNotImplemented)
}

// ExportSubscription returns ErrNotImplemented.
func (UnimplementedExporter) ExportSubscription(_ context.Context, req SubExportRequest) ([]byte, error) {
	if len(req.UserID) != 16 {
		return nil, fmt.Errorf("sub export: user_id must be 16 bytes, got %d", len(req.UserID))
	}
	if len(req.DeviceID) > 32 {
		return nil, fmt.Errorf("sub export: device_id length %d exceeds 32 bytes", len(req.DeviceID))
	}
	if err := checkSubFormat(req.Format); err != nil {
		return nil, err
	}
	if err := checkSubAWGIndex(req.Format, req.AWGIndex); err != nil {
		return nil, err
	}
	return nil, fmt.Errorf("sub export: %w", ErrNotImplemented)
}
