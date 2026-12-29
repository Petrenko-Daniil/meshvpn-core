package meshctl

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"net/netip"
	"slices"

	"meshvpn.local/core/authurl"
	"meshvpn.local/core/cbor"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/creds"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
)

// Default scopes per CONTROL_PLANE.md §3.3 and spec/proto/authority/README.md §2.4.
var (
	DefaultRootScopes   = []string{"bundle:issue", "chain:*"}
	ResourceAdminScopes = []string{"res:lease", "res:policy", "res:write"}
	DefaultAdminScopes  = []string{
		"awg:lease",
		"bundle:issue",
		"network:write",
		"nodes:revoke",
		"nodes:write",
		"res:lease",
		"res:policy",
		"res:write",
		"users:secrets",
		"users:write",
	}
	AuthorityIssuerScopes = []string{"awg:lease", "bundle:issue"}
)

// DeviceKind constants matching spec/oplog/README.md §5.
const (
	DeviceKindAndroid uint64 = 1
	DeviceKindWindows uint64 = 2
	DeviceKindLinux   uint64 = 3
	DeviceKindOpenWrt uint64 = 4
)

// UserStatus constants matching spec/oplog/README.md §5.
const (
	UserStatusActive    uint64 = 1
	UserStatusSuspended uint64 = 2
)

func unmarshalCBOR(raw []byte, dst any) error {
	return cbor.Unmarshal(raw, dst)
}

func marshalField(v any) (cbor.RawMessage, error) {
	b, err := cbor.Marshal(v)
	if err != nil {
		return nil, err
	}
	return cbor.RawMessage(b), nil
}

// EndpointSpec describes a Node endpoint (spec/oplog/README.md §5).
type EndpointSpec struct {
	Ref     []byte `cbor:"1,keyasint"`
	Address []byte `cbor:"2,keyasint"`
	Port    uint16 `cbor:"3,keyasint"`
	Profile []byte `cbor:"4,keyasint"`
	Bucket  []byte `cbor:"5,keyasint,omitempty"`
}

// RealityPubSpec describes Node.reality public parameters (ADR-0030).
type RealityPubSpec struct {
	PublicKey []byte   `cbor:"1,keyasint"`
	ShortIDs  [][]byte `cbor:"2,keyasint,omitempty"`
}

// Hysteria2PubSpec describes Node.hysteria2 public parameters (ADR-0030).
type Hysteria2PubSpec struct {
	CertSHA256 []byte `cbor:"1,keyasint"`
	PublicKey  []byte `cbor:"2,keyasint,omitempty"`
}

// AWGPubSpec describes Node.awg public parameters (ADR-0030).
type AWGPubSpec struct {
	PublicKey []byte         `cbor:"1,keyasint"`
	IPv4Pool  string         `cbor:"2,keyasint,omitempty"`
	IPv6Pool  string         `cbor:"3,keyasint,omitempty"`
	Obfs      map[string]any `cbor:"4,keyasint,omitempty"`
}

// NodeSpec configures a Node Put operation.
type NodeSpec struct {
	ID        []byte
	SignKey   []byte
	BoxKey    []byte
	Roles     []string
	Overlay   []byte
	Endpoints []EndpointSpec
	Region    string
	Tags      []string
	Reality   *RealityPubSpec
	Hysteria2 *Hysteria2PubSpec
	AWG       *AWGPubSpec
}

// DeviceSpec configures a Device Put operation.
type DeviceSpec struct {
	ID        []byte
	UserID    []byte
	BoxKey    []byte
	Kind      uint64
	Label     string
	Slot      uint64
	SlotGen   uint64
	Manual    bool
	SlotGrace uint64
}

// InitResult summarizes a newly created network.
type InitResult struct {
	NetworkID    chain.Hash
	RootKeyID    chain.KeyID
	AdminKeyID   chain.KeyID
	RecoveryIDs  []chain.KeyID
	GenesisAUM   []byte
	AdminAUM     []byte
	ExtraAUMs    [][]byte
	NetworkOpRaw []byte
	NetworkOp    *oplog.Op
	NetworkOpID  oplog.Hash
	Owner        *OwnerSecrets
	AdminKey     *AdminKeyRecord
}

// InitNetwork generates root/admin/master secrets and builds Genesis, AddKey(admin),
// optional AddKey(recovery), and the initial Network Put Op, validating them
// with core/chain and core/oplog.
func InitNetwork(rnd io.Reader, ts hlc.Timestamp, networkName, overlayPrefix, adminLabel string, recoveryCount int) (*InitResult, error) {
	if networkName == "" {
		return nil, errors.New("network name cannot be empty")
	}
	if overlayPrefix != "" {
		if _, err := netip.ParsePrefix(overlayPrefix); err != nil {
			return nil, fmt.Errorf("invalid overlay prefix %q: %w", overlayPrefix, err)
		}
	}
	if recoveryCount < 0 || recoveryCount > 10 {
		return nil, fmt.Errorf("recovery key count %d out of range (0..10)", recoveryCount)
	}

	rootPriv, rootKID, err := GenerateEd25519Key(rnd)
	if err != nil {
		return nil, fmt.Errorf("generate root key: %w", err)
	}
	adminPriv, adminKID, err := GenerateEd25519Key(rnd)
	if err != nil {
		return nil, fmt.Errorf("generate admin key: %w", err)
	}
	masterSecret := make([]byte, 32)
	if _, err := io.ReadFull(rnd, masterSecret); err != nil {
		return nil, fmt.Errorf("generate master_secret: %w", err)
	}

	rootPub := rootPriv.Public()
	adminPub := adminPriv.Public()
	rootScopes := slices.Clone(DefaultRootScopes)
	slices.Sort(rootScopes)
	adminScopes := slices.Clone(DefaultAdminScopes)
	slices.Sort(adminScopes)

	ch := chain.New()
	genAUM := &chain.AUM{
		Version: 1,
		Kind:    chain.KindGenesis,
		Key: &chain.KeyDef{
			Type:   chain.KeyTypeEd25519,
			Public: rootPub[:],
			Role:   chain.RoleRoot,
			Weight: 100,
			Scopes: rootScopes,
			Label:  "root",
		},
		Params:  &chain.Params{NetworkName: networkName, ChainThreshold: 100},
		Created: ts.Uint64(),
	}
	if err := genAUM.Sign(rootPriv); err != nil {
		return nil, err
	}
	genRaw, err := genAUM.Encode()
	if err != nil {
		return nil, err
	}
	if _, err := ch.Add(genRaw); err != nil {
		return nil, fmt.Errorf("validate genesis AUM: %w", err)
	}
	netID, err := genAUM.Hash()
	if err != nil {
		return nil, err
	}

	prevHash := netID
	addAdminAUM := &chain.AUM{
		Version: 1,
		Kind:    chain.KindAddKey,
		Prev:    bytes.Clone(prevHash[:]),
		Key: &chain.KeyDef{
			Type:   chain.KeyTypeEd25519,
			Public: adminPub[:],
			Role:   chain.RoleAdmin,
			Weight: 10,
			Scopes: adminScopes,
			Label:  adminLabel,
		},
		Created: ts.Uint64(),
	}
	if err := addAdminAUM.Sign(rootPriv); err != nil {
		return nil, err
	}
	adminRaw, err := addAdminAUM.Encode()
	if err != nil {
		return nil, err
	}
	if _, err := ch.Add(adminRaw); err != nil {
		return nil, fmt.Errorf("validate add-admin AUM: %w", err)
	}
	prevHash, err = addAdminAUM.Hash()
	if err != nil {
		return nil, err
	}

	var recoverySeeds [][]byte
	var recoveryIDs []chain.KeyID
	var extraAUMs [][]byte
	for i := range recoveryCount {
		recPriv, recKID, err := GenerateEd25519Key(rnd)
		if err != nil {
			return nil, fmt.Errorf("generate recovery key %d: %w", i, err)
		}
		recPub := recPriv.Public()
		recAUM := &chain.AUM{
			Version: 1,
			Kind:    chain.KindAddKey,
			Prev:    bytes.Clone(prevHash[:]),
			Key: &chain.KeyDef{
				Type:   chain.KeyTypeEd25519,
				Public: recPub[:],
				Role:   chain.RoleRecovery,
				Weight: 50,
				Scopes: slices.Clone(rootScopes),
				Label:  fmt.Sprintf("recovery-%d", i+1),
			},
			Created: ts.Uint64(),
		}
		if err := recAUM.Sign(rootPriv); err != nil {
			return nil, err
		}
		recRaw, err := recAUM.Encode()
		if err != nil {
			return nil, err
		}
		if _, err := ch.Add(recRaw); err != nil {
			return nil, fmt.Errorf("validate recovery AUM: %w", err)
		}
		prevHash, err = recAUM.Hash()
		if err != nil {
			return nil, err
		}
		recoverySeeds = append(recoverySeeds, recPriv.Seed())
		recoveryIDs = append(recoveryIDs, recKID)
		extraAUMs = append(extraAUMs, recRaw)
	}

	fields := map[uint64]cbor.RawMessage{}
	nameRaw, err := marshalField(networkName)
	if err != nil {
		return nil, err
	}
	fields[oplog.NetworkName] = nameRaw
	if overlayPrefix != "" {
		pfxRaw, err := marshalField(overlayPrefix)
		if err != nil {
			return nil, err
		}
		fields[oplog.NetworkOverlayPrefix] = pfxRaw
	}

	inc, err := randomUint63(rnd)
	if err != nil {
		return nil, err
	}
	netOp := &oplog.Op{
		Version: 1,
		Network: bytes.Clone(netID[:]),
		Author: oplog.SignerID{
			Key:         bytes.Clone(adminKID[:]),
			Incarnation: inc,
		},
		Seq:       1,
		TrustHead: bytes.Clone(prevHash[:]),
		Time:      ts.Uint64(),
		Body: oplog.OpBody{
			Entity: oplog.EntityRef{
				Type: oplog.EntityNetwork,
				ID:   bytes.Clone(netID[:]),
			},
			Action: oplog.ActionPut,
			Fields: fields,
		},
	}
	if err := netOp.Sign(adminPriv); err != nil {
		return nil, err
	}
	netOpRaw, err := netOp.Encode()
	if err != nil {
		return nil, err
	}
	if err := validateOpAgainstChain(ch, oplog.NewSet(), netOpRaw, ts); err != nil {
		return nil, fmt.Errorf("validate initial network op: %w", err)
	}
	netOpHash, err := netOp.Hash()
	if err != nil {
		return nil, err
	}

	return &InitResult{
		NetworkID:    netID,
		RootKeyID:    rootKID,
		AdminKeyID:   adminKID,
		RecoveryIDs:  recoveryIDs,
		GenesisAUM:   genRaw,
		AdminAUM:     adminRaw,
		ExtraAUMs:    extraAUMs,
		NetworkOpRaw: netOpRaw,
		NetworkOp:    netOp,
		NetworkOpID:  netOpHash,
		Owner: &OwnerSecrets{
			Version:      1,
			NetworkID:    hex.EncodeToString(netID[:]),
			RootSeed:     rootPriv.Seed(),
			MasterSecret: masterSecret,
			RecoverySeed: recoverySeeds,
		},
		AdminKey: &AdminKeyRecord{
			Version: 1,
			KeyID:   hex.EncodeToString(adminKID[:]),
			Role:    chain.RoleAdmin,
			Weight:  10,
			Scopes:  adminScopes,
			Label:   adminLabel,
			Public:  bytes.Clone(adminPub[:]),
			Seed:    adminPriv.Seed(),
		},
	}, nil
}

// BuildAddKeyAUM creates and signs an AddKey AUM using rootPriv.
func BuildAddKeyAUM(ch *chain.Chain, rootPriv crypto.PrivateKey, def *chain.KeyDef, ts hlc.Timestamp) ([]byte, chain.Hash, error) {
	head, ok := ch.Head()
	if !ok {
		return nil, chain.Hash{}, errors.New("chain has no Genesis")
	}
	sortedScopes := slices.Clone(def.Scopes)
	slices.Sort(sortedScopes)
	sortedScopes = slices.Compact(sortedScopes)
	if sortedScopes == nil {
		sortedScopes = []string{}
	}
	kd := *def
	kd.Scopes = sortedScopes
	aum := &chain.AUM{
		Version: 1,
		Kind:    chain.KindAddKey,
		Prev:    bytes.Clone(head[:]),
		Key:     &kd,
		Created: ts.Uint64(),
	}
	if err := aum.Sign(rootPriv); err != nil {
		return nil, chain.Hash{}, err
	}
	raw, err := aum.Encode()
	if err != nil {
		return nil, chain.Hash{}, err
	}
	if _, err := ch.Add(raw); err != nil {
		return nil, chain.Hash{}, fmt.Errorf("chain reject: %w", err)
	}
	h, err := aum.Hash()
	return raw, h, err
}

// BuildUpdateKeyAUM creates and signs an UpdateKey AUM using rootPriv,
// replacing the target key's weight and scopes (CONTROL_PLANE.md §3.4).
func BuildUpdateKeyAUM(ch *chain.Chain, rootPriv crypto.PrivateKey, target chain.KeyID, weight uint16, scopes []string, ts hlc.Timestamp) ([]byte, chain.Hash, error) {
	head, ok := ch.Head()
	if !ok {
		return nil, chain.Hash{}, errors.New("chain has no Genesis")
	}
	sortedScopes := normalizeStringSet(scopes)
	if sortedScopes == nil {
		sortedScopes = []string{}
	}
	aum := &chain.AUM{
		Version: 1,
		Kind:    chain.KindUpdateKey,
		Prev:    bytes.Clone(head[:]),
		KeyID:   bytes.Clone(target[:]),
		Update: &chain.KeyUpdate{
			Weight: weight,
			Scopes: sortedScopes,
		},
		Created: ts.Uint64(),
	}
	if err := aum.Sign(rootPriv); err != nil {
		return nil, chain.Hash{}, err
	}
	raw, err := aum.Encode()
	if err != nil {
		return nil, chain.Hash{}, err
	}
	if _, err := ch.Add(raw); err != nil {
		return nil, chain.Hash{}, fmt.Errorf("chain reject: %w", err)
	}
	h, err := aum.Hash()
	return raw, h, err
}

// BuildRemoveKeyAUM creates and signs a RemoveKey AUM using rootPriv.
func BuildRemoveKeyAUM(ch *chain.Chain, rootPriv crypto.PrivateKey, target chain.KeyID, mode chain.RevokeMode, ts hlc.Timestamp) ([]byte, chain.Hash, error) {
	head, ok := ch.Head()
	if !ok {
		return nil, chain.Hash{}, errors.New("chain has no Genesis")
	}
	aum := &chain.AUM{
		Version: 1,
		Kind:    chain.KindRemoveKey,
		Prev:    bytes.Clone(head[:]),
		KeyID:   bytes.Clone(target[:]),
		Revoke:  &chain.RevokeSpec{Mode: mode},
		Created: ts.Uint64(),
	}
	if err := aum.Sign(rootPriv); err != nil {
		return nil, chain.Hash{}, err
	}
	raw, err := aum.Encode()
	if err != nil {
		return nil, chain.Hash{}, err
	}
	if _, err := ch.Add(raw); err != nil {
		return nil, chain.Hash{}, fmt.Errorf("chain reject: %w", err)
	}
	h, err := aum.Hash()
	return raw, h, err
}

// BuildProfilePutBody constructs the OpBody for a TransportProfile Put.
func BuildProfilePutBody(id []byte, protocol string, params map[string]any) (oplog.OpBody, error) {
	if len(id) < 1 || len(id) > 32 {
		return oplog.OpBody{}, fmt.Errorf("profile id length %d must be 1..32 bytes", len(id))
	}
	if protocol == "" {
		return oplog.OpBody{}, errors.New("profile protocol is required")
	}
	fields := map[uint64]cbor.RawMessage{}
	pRaw, err := marshalField(protocol)
	if err != nil {
		return oplog.OpBody{}, err
	}
	fields[oplog.ProfileProtocol] = pRaw
	if params != nil {
		if err := validateScalarMap(params); err != nil {
			return oplog.OpBody{}, fmt.Errorf("profile params: %w", err)
		}
		mRaw, err := marshalField(params)
		if err != nil {
			return oplog.OpBody{}, err
		}
		fields[oplog.ProfileParams] = mRaw
	}
	return oplog.OpBody{
		Entity: oplog.EntityRef{Type: oplog.EntityTransportProfile, ID: bytes.Clone(id)},
		Action: oplog.ActionPut,
		Fields: fields,
	}, nil
}

// BuildNodePutBody constructs the OpBody for a Node Put.
func BuildNodePutBody(spec NodeSpec) ([]byte, oplog.OpBody, error) {
	if err := crypto.ValidatePublicKey(spec.SignKey); err != nil {
		return nil, oplog.OpBody{}, fmt.Errorf("invalid sign_key: %w", err)
	}
	if len(spec.BoxKey) != crypto.BoxKeySize {
		return nil, oplog.OpBody{}, fmt.Errorf("box_key must be 32 bytes, got %d", len(spec.BoxKey))
	}
	nodeID := bytes.Clone(spec.ID)
	if len(nodeID) == 0 {
		var err error
		nodeID, err = creds.NodeID(spec.SignKey)
		if err != nil {
			return nil, oplog.OpBody{}, err
		}
	}
	if len(nodeID) < 1 || len(nodeID) > 32 {
		return nil, oplog.OpBody{}, fmt.Errorf("node_id length %d must be 1..32 bytes", len(nodeID))
	}

	fields := map[uint64]cbor.RawMessage{}
	var err error
	if fields[oplog.NodeSignKey], err = marshalField(spec.SignKey); err != nil {
		return nil, oplog.OpBody{}, err
	}
	if fields[oplog.NodeBoxKey], err = marshalField(spec.BoxKey); err != nil {
		return nil, oplog.OpBody{}, err
	}
	if len(spec.Roles) > 0 {
		roles := normalizeStringSet(spec.Roles)
		for _, r := range roles {
			if r == "" {
				return nil, oplog.OpBody{}, errors.New("node role cannot be empty")
			}
		}
		if fields[oplog.NodeRoles], err = marshalField(roles); err != nil {
			return nil, oplog.OpBody{}, err
		}
	}
	if len(spec.Overlay) > 0 {
		if len(spec.Overlay) != 4 && len(spec.Overlay) != 16 {
			return nil, oplog.OpBody{}, fmt.Errorf("overlay address must be 4 or 16 bytes, got %d", len(spec.Overlay))
		}
		if fields[oplog.NodeOverlay], err = marshalField(spec.Overlay); err != nil {
			return nil, oplog.OpBody{}, err
		}
	}
	if len(spec.Endpoints) > 0 {
		eps := slices.Clone(spec.Endpoints)
		for i := range eps {
			if len(eps[i].Ref) < 1 || len(eps[i].Ref) > 32 {
				return nil, oplog.OpBody{}, fmt.Errorf("endpoint ref length %d must be 1..32 bytes", len(eps[i].Ref))
			}
			if len(eps[i].Address) != 4 && len(eps[i].Address) != 16 {
				return nil, oplog.OpBody{}, fmt.Errorf("endpoint %q address must be 4 or 16 bytes", string(eps[i].Ref))
			}
			if eps[i].Port == 0 {
				return nil, oplog.OpBody{}, fmt.Errorf("endpoint %q port must be 1..65535", string(eps[i].Ref))
			}
			if len(eps[i].Profile) < 1 || len(eps[i].Profile) > 32 {
				return nil, oplog.OpBody{}, fmt.Errorf("endpoint %q profile length must be 1..32 bytes", string(eps[i].Ref))
			}
			if len(eps[i].Bucket) > 32 {
				return nil, oplog.OpBody{}, fmt.Errorf("endpoint %q bucket length %d exceeds 32 bytes", string(eps[i].Ref), len(eps[i].Bucket))
			}
		}
		slices.SortFunc(eps, func(a, b EndpointSpec) int { return bytes.Compare(a.Ref, b.Ref) })
		for i := 1; i < len(eps); i++ {
			if bytes.Equal(eps[i-1].Ref, eps[i].Ref) {
				return nil, oplog.OpBody{}, fmt.Errorf("duplicate endpoint ref %q", string(eps[i].Ref))
			}
		}
		if fields[oplog.NodeEndpoints], err = marshalField(eps); err != nil {
			return nil, oplog.OpBody{}, err
		}
	}
	if spec.Region != "" {
		if fields[oplog.NodeRegion], err = marshalField(spec.Region); err != nil {
			return nil, oplog.OpBody{}, err
		}
	}
	if len(spec.Tags) > 0 {
		tags := normalizeStringSet(spec.Tags)
		if fields[oplog.NodeTags], err = marshalField(tags); err != nil {
			return nil, oplog.OpBody{}, err
		}
	}
	if spec.Reality != nil {
		if len(spec.Reality.PublicKey) != 32 {
			return nil, oplog.OpBody{}, errors.New("reality public_key must be 32 bytes")
		}
		rp := RealityPubSpec{PublicKey: bytes.Clone(spec.Reality.PublicKey)}
		if len(spec.Reality.ShortIDs) > 0 {
			sids := make([][]byte, len(spec.Reality.ShortIDs))
			for i, s := range spec.Reality.ShortIDs {
				if len(s) < 1 || len(s) > 8 {
					return nil, oplog.OpBody{}, fmt.Errorf("reality short_id length %d must be 1..8 bytes", len(s))
				}
				sids[i] = bytes.Clone(s)
			}
			slices.SortFunc(sids, bytes.Compare)
			sids = slices.CompactFunc(sids, bytes.Equal)
			rp.ShortIDs = sids
		}
		if fields[oplog.NodeReality], err = marshalField(rp); err != nil {
			return nil, oplog.OpBody{}, err
		}
	}
	if spec.Hysteria2 != nil {
		if len(spec.Hysteria2.CertSHA256) != 32 {
			return nil, oplog.OpBody{}, errors.New("hysteria2 cert_sha256 must be 32 bytes")
		}
		if len(spec.Hysteria2.PublicKey) > 256 {
			return nil, oplog.OpBody{}, errors.New("hysteria2 public_key exceeds 256 bytes")
		}
		if fields[oplog.NodeHysteria2], err = marshalField(spec.Hysteria2); err != nil {
			return nil, oplog.OpBody{}, err
		}
	}
	if spec.AWG != nil {
		if len(spec.AWG.PublicKey) != 32 {
			return nil, oplog.OpBody{}, errors.New("awg public_key must be 32 bytes")
		}
		if spec.AWG.IPv4Pool != "" {
			pfx, err := netip.ParsePrefix(spec.AWG.IPv4Pool)
			if err != nil || !pfx.Addr().Is4() || pfx.Bits() != 16 {
				return nil, oplog.OpBody{}, fmt.Errorf("awg ipv4_pool %q must be an IPv4 /16 CIDR", spec.AWG.IPv4Pool)
			}
		}
		if spec.AWG.IPv6Pool != "" {
			pfx, err := netip.ParsePrefix(spec.AWG.IPv6Pool)
			if err != nil || !pfx.Addr().Is6() || pfx.Bits() != 64 {
				return nil, oplog.OpBody{}, fmt.Errorf("awg ipv6_pool %q must be an IPv6 /64 CIDR", spec.AWG.IPv6Pool)
			}
		}
		if len(spec.AWG.Obfs) > 0 {
			if err := validateScalarMap(spec.AWG.Obfs); err != nil {
				return nil, oplog.OpBody{}, fmt.Errorf("awg obfs: %w", err)
			}
		}
		if fields[oplog.NodeAWG], err = marshalField(spec.AWG); err != nil {
			return nil, oplog.OpBody{}, err
		}
	}
	return nodeID, oplog.OpBody{
		Entity: oplog.EntityRef{Type: oplog.EntityNode, ID: nodeID},
		Action: oplog.ActionPut,
		Fields: fields,
	}, nil
}

// BuildUserPutBody constructs the OpBody for a User Put.
func BuildUserPutBody(userID []byte, displayName string, status, credGen, credGrace uint64) (oplog.OpBody, error) {
	if len(userID) < 1 || len(userID) > 32 {
		return oplog.OpBody{}, fmt.Errorf("user_id length %d must be 1..32 bytes", len(userID))
	}
	if status != UserStatusActive && status != UserStatusSuspended {
		return oplog.OpBody{}, fmt.Errorf("invalid user status %d (expected 1=active or 2=suspended)", status)
	}
	if credGen > math.MaxInt64 || credGrace > math.MaxInt64 {
		return oplog.OpBody{}, errors.New("cred_gen/cred_grace exceeds 2^63-1")
	}
	fields := map[uint64]cbor.RawMessage{}
	var err error
	if fields[oplog.UserDisplayName], err = marshalField(displayName); err != nil {
		return oplog.OpBody{}, err
	}
	if fields[oplog.UserStatus], err = marshalField(status); err != nil {
		return oplog.OpBody{}, err
	}
	if fields[oplog.UserCredGen], err = marshalField(credGen); err != nil {
		return oplog.OpBody{}, err
	}
	if credGrace > 0 {
		if fields[oplog.UserCredGrace], err = marshalField(credGrace); err != nil {
			return oplog.OpBody{}, err
		}
	}
	return oplog.OpBody{
		Entity: oplog.EntityRef{Type: oplog.EntityUser, ID: bytes.Clone(userID)},
		Action: oplog.ActionPut,
		Fields: fields,
	}, nil
}

// BuildDevicePutBody constructs the OpBody for a Device Put.
func BuildDevicePutBody(spec DeviceSpec) (oplog.OpBody, error) {
	if len(spec.ID) < 1 || len(spec.ID) > 32 {
		return oplog.OpBody{}, fmt.Errorf("device_id length %d must be 1..32 bytes", len(spec.ID))
	}
	if len(spec.UserID) < 1 || len(spec.UserID) > 32 {
		return oplog.OpBody{}, fmt.Errorf("user_id length %d must be 1..32 bytes", len(spec.UserID))
	}
	if spec.Kind < DeviceKindAndroid || spec.Kind > DeviceKindOpenWrt {
		return oplog.OpBody{}, fmt.Errorf("invalid device kind %d (must be 1..4)", spec.Kind)
	}
	if !spec.Manual && len(spec.BoxKey) != crypto.BoxKeySize {
		return oplog.OpBody{}, fmt.Errorf("box_key must be 32 bytes for non-manual device, got %d", len(spec.BoxKey))
	}
	if len(spec.BoxKey) != 0 && len(spec.BoxKey) != crypto.BoxKeySize {
		return oplog.OpBody{}, fmt.Errorf("box_key must be 32 bytes, got %d", len(spec.BoxKey))
	}
	if spec.Slot > math.MaxInt64 || spec.SlotGen > math.MaxInt64 || spec.SlotGrace > math.MaxInt64 {
		return oplog.OpBody{}, errors.New("slot/slot_gen/slot_grace exceeds 2^63-1")
	}

	fields := map[uint64]cbor.RawMessage{}
	var err error
	if fields[oplog.DeviceUser], err = marshalField(spec.UserID); err != nil {
		return oplog.OpBody{}, err
	}
	if len(spec.BoxKey) > 0 {
		if fields[oplog.DeviceBoxKey], err = marshalField(spec.BoxKey); err != nil {
			return oplog.OpBody{}, err
		}
	}
	if fields[oplog.DeviceKind], err = marshalField(spec.Kind); err != nil {
		return oplog.OpBody{}, err
	}
	if fields[oplog.DeviceLabel], err = marshalField(spec.Label); err != nil {
		return oplog.OpBody{}, err
	}
	if fields[oplog.DeviceSlot], err = marshalField(spec.Slot); err != nil {
		return oplog.OpBody{}, err
	}
	if fields[oplog.DeviceSlotGen], err = marshalField(spec.SlotGen); err != nil {
		return oplog.OpBody{}, err
	}
	if fields[oplog.DeviceManual], err = marshalField(spec.Manual); err != nil {
		return oplog.OpBody{}, err
	}
	if spec.SlotGrace > 0 {
		if fields[oplog.DeviceSlotGrace], err = marshalField(spec.SlotGrace); err != nil {
			return oplog.OpBody{}, err
		}
	}
	return oplog.OpBody{
		Entity: oplog.EntityRef{Type: oplog.EntityDevice, ID: bytes.Clone(spec.ID)},
		Action: oplog.ActionPut,
		Fields: fields,
	}, nil
}

// BuildAuthorityListEntries resolves configured authority endpoints into
// validated, sorted AuthorityEntry records suitable for AuthorityList (ADR-0042).
// Entries are sorted strictly ascending by NodeID and each entry's URLs strictly
// ascending by URL. All errors redact URL paths.
func BuildAuthorityListEntries(eps []AuthorityEndpoint, st *oplog.State) ([]oplog.AuthorityEntry, error) {
	if len(eps) == 0 {
		return nil, errors.New("no authorities configured (run 'meshctl authority add' first)")
	}

	type accEntry struct {
		nodeID  [32]byte
		signKey [32]byte
		urls    map[string]bool
	}
	byNode := map[[32]byte]*accEntry{}

	for _, ep := range eps {
		redacted := authurl.Redact(ep.URL)
		if !authurl.Valid(ep.URL) {
			return nil, fmt.Errorf("authority %s: URL is not valid for AuthorityList (https, no trailing slash, query, fragment, userinfo, or percent-encoding, <= %d bytes)", redacted, authurl.MaxURLLen)
		}
		if ep.SignKey == "" && ep.NodeID == "" {
			return nil, fmt.Errorf("authority %s: sign_key or node_id is required to publish AuthorityList", redacted)
		}

		var (
			nodeID  []byte
			signKey []byte
			err     error
		)
		if ep.SignKey != "" {
			signKey, err = decodeHexLen(ep.SignKey, 32)
			if err != nil {
				return nil, fmt.Errorf("authority %s: sign_key: %w", redacted, err)
			}
		}
		if ep.NodeID != "" {
			nodeID, err = decodeHexLen(ep.NodeID, 32)
			if err != nil {
				return nil, fmt.Errorf("authority %s: node_id: %w", redacted, err)
			}
		}

		if len(nodeID) == 0 {
			if found, ok := findNodeIDBySignKey(st, signKey); ok {
				nodeID = found
			} else {
				nodeID, err = creds.NodeID(signKey)
				if err != nil {
					return nil, fmt.Errorf("authority %s: derive node_id from sign_key: %w", redacted, err)
				}
			}
		}
		if len(signKey) == 0 {
			found, err := findNodeSignKeyByID(st, nodeID)
			if err != nil {
				return nil, fmt.Errorf("authority %s: %w", redacted, err)
			}
			signKey = found
		}
		if st != nil {
			ek := oplog.EntityKey{Type: oplog.EntityNode, ID: string(nodeID)}
			if st.Revoked[ek] {
				return nil, fmt.Errorf("authority %s: node %x is revoked", redacted, nodeID)
			}
			if fields, ok := st.Entities[ek]; ok {
				if raw, has := fields[oplog.NodeSignKey]; has {
					var nodeSK []byte
					if err := unmarshalCBOR(raw, &nodeSK); err == nil && len(nodeSK) == 32 && !bytes.Equal(nodeSK, signKey) {
						return nil, fmt.Errorf("authority %s: sign_key does not match node %x in local state", redacted, nodeID)
					}
				}
			}
		}

		var nid [32]byte
		var sk [32]byte
		copy(nid[:], nodeID)
		copy(sk[:], signKey)

		acc, exists := byNode[nid]
		if !exists {
			acc = &accEntry{nodeID: nid, signKey: sk, urls: map[string]bool{}}
			byNode[nid] = acc
		} else if acc.signKey != sk {
			return nil, fmt.Errorf("authority %s: conflicting sign_key for node %x", redacted, nid)
		}
		if prevWebPKI, dup := acc.urls[ep.URL]; dup && prevWebPKI != ep.WebPKI {
			return nil, fmt.Errorf("authority %s: conflicting webpki setting for duplicate URL on node %x", redacted, nid)
		}
		acc.urls[ep.URL] = ep.WebPKI
	}

	if len(byNode) > 32 {
		return nil, fmt.Errorf("authority list has %d entries, exceeding limit of 32", len(byNode))
	}
	entries := make([]oplog.AuthorityEntry, 0, len(byNode))
	for _, acc := range byNode {
		if len(acc.urls) > 4 {
			return nil, fmt.Errorf("authority node %x has %d URLs, exceeding limit of 4", acc.nodeID, len(acc.urls))
		}
		urls := make([]oplog.AuthorityURL, 0, len(acc.urls))
		for u, webpki := range acc.urls {
			urls = append(urls, oplog.AuthorityURL{URL: u, WebPKI: webpki})
		}
		slices.SortFunc(urls, func(a, b oplog.AuthorityURL) int {
			return bytes.Compare([]byte(a.URL), []byte(b.URL))
		})
		entries = append(entries, oplog.AuthorityEntry{
			NodeID:  bytes.Clone(acc.nodeID[:]),
			SignKey: bytes.Clone(acc.signKey[:]),
			URLs:    urls,
		})
	}
	slices.SortFunc(entries, func(a, b oplog.AuthorityEntry) int {
		return bytes.Compare(a.NodeID, b.NodeID)
	})
	return entries, nil
}

// BuildAuthorityListBody validates entries per spec/oplog/README.md §5.5 and
// constructs the OpBody for an AuthorityList Put.
func BuildAuthorityListBody(netID chain.Hash, entries []oplog.AuthorityEntry) (oplog.OpBody, error) {
	if len(entries) < 1 || len(entries) > 32 {
		return oplog.OpBody{}, fmt.Errorf("authority list must have 1..32 entries, got %d", len(entries))
	}
	var prevNode []byte
	for i, en := range entries {
		if len(en.NodeID) != 32 {
			return oplog.OpBody{}, fmt.Errorf("authority entry %d: node_id must be 32 bytes", i)
		}
		if len(en.SignKey) != 32 {
			return oplog.OpBody{}, fmt.Errorf("authority entry %d: sign_key must be 32 bytes", i)
		}
		if prevNode != nil && bytes.Compare(prevNode, en.NodeID) >= 0 {
			return oplog.OpBody{}, fmt.Errorf("authority entries must be strictly ascending by node_id")
		}
		prevNode = en.NodeID
		if len(en.URLs) < 1 || len(en.URLs) > 4 {
			return oplog.OpBody{}, fmt.Errorf("authority node %x must have 1..4 URLs, got %d", en.NodeID, len(en.URLs))
		}
		var prevURL string
		for _, u := range en.URLs {
			if !authurl.Valid(u.URL) {
				return oplog.OpBody{}, fmt.Errorf("authority %s: invalid URL for AuthorityList", authurl.Redact(u.URL))
			}
			if prevURL != "" && prevURL >= u.URL {
				return oplog.OpBody{}, fmt.Errorf("authority node %x URLs must be strictly ascending", en.NodeID)
			}
			prevURL = u.URL
		}
	}
	raw, err := marshalField(entries)
	if err != nil {
		return oplog.OpBody{}, err
	}
	return oplog.OpBody{
		Entity: oplog.EntityRef{Type: oplog.EntityAuthorityList, ID: bytes.Clone(netID[:])},
		Action: oplog.ActionPut,
		Fields: map[uint64]cbor.RawMessage{oplog.AuthorityListEntries: raw},
	}, nil
}

func findNodeIDBySignKey(st *oplog.State, signKey []byte) ([]byte, bool) {
	if st == nil {
		return nil, false
	}
	var found []byte
	for ek, fields := range st.Entities {
		if ek.Type != oplog.EntityNode || st.Revoked[ek] || len(ek.ID) != 32 {
			continue
		}
		raw, ok := fields[oplog.NodeSignKey]
		if !ok {
			continue
		}
		var sk []byte
		if err := unmarshalCBOR(raw, &sk); err == nil && bytes.Equal(sk, signKey) {
			if found == nil || bytes.Compare([]byte(ek.ID), found) < 0 {
				found = []byte(ek.ID)
			}
		}
	}
	return found, found != nil
}

func findNodeSignKeyByID(st *oplog.State, nodeID []byte) ([]byte, error) {
	if st == nil {
		return nil, fmt.Errorf("node %x not found (no local state)", nodeID)
	}
	ek := oplog.EntityKey{Type: oplog.EntityNode, ID: string(nodeID)}
	if st.Revoked[ek] {
		return nil, fmt.Errorf("node %x is revoked", nodeID)
	}
	fields, ok := st.Entities[ek]
	if !ok {
		return nil, fmt.Errorf("node %x not found in local state", nodeID)
	}
	raw, ok := fields[oplog.NodeSignKey]
	if !ok {
		return nil, fmt.Errorf("node %x has no sign_key in local state", nodeID)
	}
	var sk []byte
	if err := unmarshalCBOR(raw, &sk); err != nil || len(sk) != 32 {
		return nil, fmt.Errorf("node %x has invalid sign_key in local state", nodeID)
	}
	return sk, nil
}

// BuildDeviceRevokeBody constructs the OpBody for a Device Revoke.
func BuildDeviceRevokeBody(deviceID []byte) (oplog.OpBody, error) {
	if len(deviceID) < 1 || len(deviceID) > 32 {
		return oplog.OpBody{}, fmt.Errorf("device_id length %d must be 1..32 bytes", len(deviceID))
	}
	return oplog.OpBody{
		Entity: oplog.EntityRef{Type: oplog.EntityDevice, ID: bytes.Clone(deviceID)},
		Action: oplog.ActionRevoke,
	}, nil
}

// BuildNodeRevokeBody constructs the OpBody for a Node Revoke.
func BuildNodeRevokeBody(nodeID []byte) (oplog.OpBody, error) {
	if len(nodeID) < 1 || len(nodeID) > 32 {
		return oplog.OpBody{}, fmt.Errorf("node_id length %d must be 1..32 bytes", len(nodeID))
	}
	return oplog.OpBody{
		Entity: oplog.EntityRef{Type: oplog.EntityNode, ID: bytes.Clone(nodeID)},
		Action: oplog.ActionRevoke,
	}, nil
}

// NextUserDeviceSlot returns the lowest slot index d for userID that no
// device of the user in st holds or ever held: credentials derive from
// (user, d, c_d) and not from device_id, so the slot of a revoked or
// tombstoned device (st.RetiredSlots) is never reused.
func NextUserDeviceSlot(st *oplog.State, userID []byte) uint64 {
	if st == nil {
		return 0
	}
	used := map[uint64]bool{}
	for _, s := range userDeviceSlots(st, userID) {
		used[s.slot] = true
	}
	var d uint64
	for used[d] {
		d++
	}
	return d
}

type userDeviceSlot struct {
	device  string
	slot    uint64
	slotGen uint64
	retired bool
}

// userDeviceSlots lists the slots of the live and retired devices of
// userID in st. Reserve slot zero conservatively for incomplete records.
func userDeviceSlots(st *oplog.State, userID []byte) []userDeviceSlot {
	var out []userDeviceSlot
	scan := func(ek oplog.EntityKey, fields map[uint64]cbor.RawMessage) {
		if ek.Type != oplog.EntityDevice {
			return
		}
		uRaw, ok := fields[oplog.DeviceUser]
		if !ok {
			return
		}
		var uid []byte
		if err := unmarshalCBOR(uRaw, &uid); err != nil || !bytes.Equal(uid, userID) {
			return
		}
		s := userDeviceSlot{device: ek.ID}
		if raw, ok := fields[oplog.DeviceSlot]; ok {
			if err := unmarshalCBOR(raw, &s.slot); err != nil {
				return
			}
		}
		if raw, ok := fields[oplog.DeviceSlotGen]; ok {
			if err := unmarshalCBOR(raw, &s.slotGen); err != nil {
				return
			}
		}
		out = append(out, s)
	}
	for ek, fields := range st.Entities {
		scan(ek, fields)
	}
	for id, slots := range st.RetiredSlots {
		for _, s := range slots {
			if s.User == string(userID) {
				out = append(out, userDeviceSlot{device: id, slot: s.Slot, slotGen: s.SlotGen, retired: true})
			}
		}
	}
	return out
}

// CheckUserDeviceSlot checks an explicitly chosen slot d for a new or
// updated device deviceID of userID: no other live device of the user may
// hold d, and slotGen must be above every c_d a retired device of the user
// held on d (above it by two with a slot grace, whose window reopens
// slotGen - 1).
func CheckUserDeviceSlot(st *oplog.State, userID, deviceID []byte, slot, slotGen, slotGrace uint64) error {
	if st == nil {
		return nil
	}
	if st.Revoked[oplog.EntityKey{Type: oplog.EntityDevice, ID: string(deviceID)}] {
		return fmt.Errorf("device %x is revoked", deviceID)
	}
	for _, s := range userDeviceSlots(st, userID) {
		if s.slot != slot {
			continue
		}
		if !s.retired {
			if s.device != string(deviceID) {
				return fmt.Errorf("slot %d is already used by device %x of this user", slot, s.device)
			}
			continue
		}
		need := s.slotGen + 1 // slot_gen <= 2^63-1 (spec/oplog §5): no overflow
		if slotGrace > 0 {
			need++
		}
		if slotGen < need {
			return fmt.Errorf("slot %d held slot_gen %d of retired device %x: its credentials must not return; use --slot-gen %d or more (without --slot-grace: %d)",
				slot, s.slotGen, s.device, s.slotGen+2, s.slotGen+1)
		}
	}
	return nil
}

// SignAndValidateOp builds, signs, encodes, decodes, and evaluates an Op against ch and set.
func SignAndValidateOp(
	ch *chain.Chain,
	set *oplog.Set,
	netID chain.Hash,
	signer *AdminKeyRecord,
	inc uint64,
	seq uint64,
	prevByAuthor []byte,
	trustHead chain.Hash,
	ts hlc.Timestamp,
	body oplog.OpBody,
	deps [][]byte,
) (*oplog.Op, []byte, oplog.Hash, error) {
	if seq < 1 || seq > math.MaxInt64 {
		return nil, nil, oplog.Hash{}, fmt.Errorf("invalid op seq %d", seq)
	}
	if inc > math.MaxInt64 {
		return nil, nil, oplog.Hash{}, fmt.Errorf("invalid incarnation %d", inc)
	}
	if ts.Uint64() > math.MaxInt64 {
		return nil, nil, oplog.Hash{}, fmt.Errorf("hlc %d exceeds 2^63-1", ts.Uint64())
	}
	priv, err := signer.PrivateKey()
	if err != nil {
		return nil, nil, oplog.Hash{}, fmt.Errorf("load signing key: %w", err)
	}
	pub := priv.Public()
	kid := chain.KeyIDOf(chain.KeyTypeEd25519, pub[:])

	var sortedDeps [][]byte
	if len(deps) > 0 {
		sortedDeps = make([][]byte, len(deps))
		for i, d := range deps {
			if len(d) != crypto.HashSize {
				return nil, nil, oplog.Hash{}, fmt.Errorf("dep %d must be 32 bytes", i)
			}
			sortedDeps[i] = bytes.Clone(d)
		}
		slices.SortFunc(sortedDeps, bytes.Compare)
		sortedDeps = slices.CompactFunc(sortedDeps, bytes.Equal)
	}

	op := &oplog.Op{
		Version: 1,
		Network: bytes.Clone(netID[:]),
		Author: oplog.SignerID{
			Key:         bytes.Clone(kid[:]),
			Incarnation: inc,
		},
		Seq:          seq,
		PrevByAuthor: bytes.Clone(prevByAuthor),
		TrustHead:    bytes.Clone(trustHead[:]),
		Time:         ts.Uint64(),
		Body:         body,
		Deps:         sortedDeps,
	}
	if err := op.Sign(priv); err != nil {
		return nil, nil, oplog.Hash{}, err
	}
	raw, err := op.Encode()
	if err != nil {
		return nil, nil, oplog.Hash{}, err
	}
	if err := validateOpAgainstChain(ch, set, raw, ts); err != nil {
		return nil, nil, oplog.Hash{}, err
	}
	h, err := op.Hash()
	if err != nil {
		return nil, nil, oplog.Hash{}, err
	}
	return op, raw, h, nil
}

func validateOpAgainstChain(ch *chain.Chain, existing *oplog.Set, raw []byte, now hlc.Timestamp) error {
	decoded, err := oplog.Decode(raw)
	if err != nil {
		return fmt.Errorf("oplog decode (%s): %w", oplog.Code(err), err)
	}
	tmp := oplog.NewSet()
	if existing != nil {
		tmp.Merge(existing)
	}
	if _, err := tmp.Add(raw); err != nil {
		return fmt.Errorf("oplog add (%s): %w", oplog.Code(err), err)
	}
	ev := oplog.NewEvaluator(ch, tmp, now)
	if st := ev.Status(decoded); st != oplog.StatusOK {
		return fmt.Errorf("oplog validation failed: %s", st)
	}
	return nil
}

func normalizeStringSet(in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s != "" {
			out = append(out, s)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func validateScalarMap(m map[string]any) error {
	for k, v := range m {
		if k == "" {
			return errors.New("empty parameter key")
		}
		switch v.(type) {
		case string, []byte, bool, uint64:
		default:
			return fmt.Errorf("parameter %q has unsupported type %T (must be string, bytes, uint64, or bool)", k, v)
		}
	}
	return nil
}

// On an existing user or slot the initial generation default must not
// undo a rotation. Even writing the same value again would move the start
// of its grace window (spec/oplog §5).
func guardGenerationEdit(body oplog.OpBody, current map[uint64]cbor.RawMessage, field uint64, flag string, explicit bool, grace uint64) error {
	old := fieldUintOr(current, field, 0)
	next := fieldUintOr(body.Fields, field, 0)
	if explicit && next < old {
		return fmt.Errorf("--%s cannot decrease from %d to %d", flag, old, next)
	}
	if !explicit || (current[field] != nil && next == old) {
		if grace != 0 {
			return fmt.Errorf("grace requires increasing --%s", flag)
		}
		delete(body.Fields, field)
	}
	return nil
}
