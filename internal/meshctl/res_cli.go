package meshctl

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"meshvpn.local/core/cbor"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/extsub"
	"meshvpn.local/core/extsub/parse"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
)

func (a *App) cmdRes(ctx context.Context, g *globalOpts, args []string) error {
	if len(args) == 0 {
		a.printResHelp()
		return &exitCodeError{code: 2, msg: "usage: meshctl res <import|list|assign|release|status> [flags]"}
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "import":
		return a.cmdResImport(ctx, g, rest)
	case "list":
		return a.cmdResList(ctx, g, rest)
	case "assign":
		return a.cmdResAssign(ctx, g, rest)
	case "release":
		return a.cmdResRelease(ctx, g, rest)
	case "status":
		return a.cmdResStatus(ctx, g, rest)
	case "-h", "--help", "help":
		a.printResHelp()
		return nil
	default:
		return &exitCodeError{code: 2, msg: fmt.Sprintf("unknown res subcommand %q", sub)}
	}
}

func (a *App) printResHelp() {
	_, _ = fmt.Fprint(a.Stderr, `Usage: meshctl res <import|list|assign|release|status> [flags]

Subcommands:
  import    Import an inline third-party subscription file as a Resource
  list      List external subscription resources in the local log state
  assign    Assign a seat of a resource to a user (admin-only, gateway delivery by default)
  release   Release (or enter cooldown on) an assigned seat
  status    Show seats, holders, beneficiaries, epochs, cooldowns, and source budget usage

Access control:
  Only administrators with res:write / res:lease manage resources and assign seats
  to users (allocator_node is left unset by default).

Existing networks:
  Networks initialized before resource scopes were added must grant res:write,
  res:lease, and res:policy using the root key, then run 'meshctl sync push':
    meshctl key grant-res [--id <admin-key-id>]
  (or add a new admin key with 'meshctl key add --set-active').
`)
}

func (a *App) cmdResImport(ctx context.Context, g *globalOpts, args []string) error {
	fs := flag.NewFlagSet("meshctl res import", flag.ContinueOnError)
	g.register(fs)
	label := fs.String("label", "", "non-secret resource label, 1..64 bytes (required)")
	filePath := fs.String("file", "", "path to inline subscription file (required)")
	provider := fs.String("provider", "", "optional provider failure-domain label ([a-z0-9._-]{1,64})")
	deliveryStr := fs.String("delivery", "gateway", "seat delivery method: gateway (default) or direct")
	capModeStr := fs.String("capacity-mode", "", "capacity mode: fixed, unknown, or unlimited (defaults to fixed if --capacity is set, else unknown)")
	capacity := fs.Uint64("capacity", 0, "seat capacity (1..65535; omitted for unlimited)")
	rebindStr := fs.String("rebind-policy", "after_cooldown", "rebind policy: never, manual_only, or after_cooldown")
	cooldownSec := fs.Uint64("cooldown-sec", 0, "cooldown duration in seconds before a seat can be reassigned")
	minDwellSec := fs.Uint64("min-dwell-sec", 0, "minimum dwell duration in seconds (default: 0 for gateway, 604800 for direct)")
	maxSources := fs.Uint64("max-sources", 0, "per-seat source budget per period (default: 2)")
	sourcePeriodSec := fs.Uint64("source-period-sec", 0, "source budget window in seconds (default: 2592000)")
	exitTrust := fs.Int("exit-trust", -1, "exit trust level 0..100 (optional)")
	allowInsecure := fs.Bool("allow-insecure-tls", false, "allow endpoints with TLS verification disabled")
	secretGen := fs.Uint64("secret-gen", 0, "override the local secret generation for extsub_secret[g]")
	var tagsFlag stringSliceFlag
	fs.Var(&tagsFlag, "tag", "resource tag [a-z0-9._:-]{1,64} (repeatable or comma-separated)")
	fs.Usage = func() {
		_, _ = fmt.Fprintln(a.Stderr, "Usage: meshctl res import --label <label> --file <path> [flags]")
		_, _ = fmt.Fprintln(a.Stderr, "Parses and validates the subscription file with core/extsub/parse, seals it under extsub_secret[g], and writes a Resource Put op. Credentials are never printed.")
		fs.PrintDefaults()
	}
	if help, err := parseSubFlags(fs, a.Stderr, args); err != nil || help {
		return err
	}
	visited := visitedFlags(fs)

	if strings.TrimSpace(*label) == "" {
		return &exitCodeError{code: 2, msg: "--label is required"}
	}
	if strings.TrimSpace(*filePath) == "" {
		return &exitCodeError{code: 2, msg: "--file is required"}
	}
	delivery, err := parseDelivery(*deliveryStr)
	if err != nil {
		return &exitCodeError{code: 2, msg: err.Error()}
	}
	rebind, err := parseRebindPolicy(*rebindStr)
	if err != nil {
		return &exitCodeError{code: 2, msg: err.Error()}
	}
	var capMode uint64
	switch {
	case *capModeStr != "":
		capMode, err = parseCapacityMode(*capModeStr)
		if err != nil {
			return &exitCodeError{code: 2, msg: err.Error()}
		}
	case visited["capacity"] && *capacity > 0:
		capMode = ResourceCapacityFixed
	default:
		capMode = ResourceCapacityUnknown
	}
	if capMode == ResourceCapacityUnlimited && *capacity > 0 {
		return &exitCodeError{code: 2, msg: "--capacity cannot be set when --capacity-mode is unlimited"}
	}
	if *exitTrust < -1 || *exitTrust > 100 {
		return &exitCodeError{code: 2, msg: "--exit-trust must be in 0..100"}
	}
	if *secretGen > math.MaxInt64 {
		return &exitCodeError{code: 2, msg: "--secret-gen exceeds 2^63-1"}
	}

	raw, err := readSubscriptionFile(*filePath)
	if err != nil {
		return err
	}
	defer zeroBytes(raw)

	dir, err := g.resolvedStateDir()
	if err != nil {
		return err
	}
	pass, err := g.resolvePassphrase()
	if err != nil {
		return err
	}
	defer zeroBytes(pass)

	unlock, err := lockStateDirContext(ctx, dir, true)
	if err != nil {
		return err
	}
	defer unlock()

	w, err := OpenWorkspace(dir, a.Now, a.Rand)
	if err != nil {
		return err
	}

	if !visited["secret-gen"] {
		*secretGen = w.Config.Rotation.SecretGen
	}
	var forbidden []netip.Prefix
	if w.Config.OverlayPrefix != "" {
		if pfx, pErr := netip.ParsePrefix(w.Config.OverlayPrefix); pErr == nil {
			forbidden = append(forbidden, pfx)
		}
	}
	parsed, err := parse.Parse(raw, parse.Options{
		AllowInsecureTLS:  *allowInsecure,
		ForbiddenPrefixes: forbidden,
	})
	if err != nil {
		return fmt.Errorf("parse subscription file: %w", err)
	}
	if len(parsed.Endpoints) == 0 {
		return fmt.Errorf("subscription file contains no valid endpoints (format=%s unsupported=%d skipped_invalid=%d)",
			parsed.Format, len(parsed.Unsupported), len(parsed.Errors))
	}

	netID, err := w.NetworkID()
	if err != nil {
		return err
	}
	owner, err := LoadOwnerSecrets(dir, pass, a.Stderr)
	if err != nil {
		return fmt.Errorf("load owner secrets to derive extsub_secret: %w", err)
	}
	defer zeroOwnerSecrets(owner)

	extsubSec, err := extsub.Secret(owner.MasterSecret, netID[:], *secretGen)
	if err != nil {
		return fmt.Errorf("derive extsub_secret: %w", err)
	}
	defer zeroBytes(extsubSec)

	adminRec, err := w.ResolveAdminKey(g.adminKey, pass, a.Stderr)
	if err != nil {
		return err
	}
	adminPriv, err := adminRec.PrivateKey()
	if err != nil {
		return err
	}
	pub := adminPriv.Public()
	kid := chain.KeyIDOf(chain.KeyTypeEd25519, pub[:])

	nonce := make([]byte, extsub.ResourceIDSize)
	if _, err := io.ReadFull(a.Rand, nonce); err != nil {
		return fmt.Errorf("generate id_nonce: %w", err)
	}
	resID := oplog.CreatorID(oplog.LabelResourceID, kid[:], nonce)

	payload := &extsub.ExternalSourcePayload{
		Version:    1,
		InlineData: raw,
		FileName:   filepath.Base(*filePath),
	}
	sealed, err := extsub.SealItem(a.Rand, extsub.ItemContext{
		Secret:     extsubSec,
		NetworkID:  netID[:],
		ResourceID: resID,
		Gen:        *secretGen,
		Kind:       extsub.KindSource,
	}, payload)
	if err != nil {
		return fmt.Errorf("seal inline source: %w", err)
	}

	zeroGen := uint64(0)
	spec := ResourceSpec{
		ID:               resID,
		CreatorKey:       bytes.Clone(kid[:]),
		IDNonce:          nonce,
		Label:            *label,
		Provider:         *provider,
		Kind:             ResourceKindExtSub,
		SourceKind:       ResourceSourceInline,
		SourceSealed:     sealed,
		SecretGen:        secretGen,
		SourceGen:        &zeroGen,
		Delivery:         delivery,
		CapacityMode:     capMode,
		Capacity:         *capacity,
		RebindPolicy:     rebind,
		Status:           ResourceStatusActive,
		AllowInsecureTLS: *allowInsecure,
		Tags:             splitCommaFlags(tagsFlag),
	}
	if visited["cooldown-sec"] {
		spec.CooldownSec = cooldownSec
	}
	if visited["min-dwell-sec"] {
		spec.MinDwellSec = minDwellSec
	}
	if visited["max-sources"] {
		spec.MaxSourcesPerPeriod = maxSources
	}
	if visited["source-period-sec"] {
		spec.SourcePeriodSec = sourcePeriodSec
	}
	if *exitTrust >= 0 {
		v := uint64(*exitTrust)
		spec.ExitTrust = &v
	}

	resID, body, err := BuildResourcePutBody(spec)
	if err != nil {
		return err
	}

	details := map[string]any{
		"entity":          "resource",
		"resource_id":     hex.EncodeToString(resID),
		"label":           *label,
		"delivery":        resourceDeliveryName(delivery),
		"source_kind":     resourceSourceKindName(ResourceSourceInline),
		"format":          string(parsed.Format),
		"endpoints":       len(parsed.Endpoints),
		"unsupported":     len(parsed.Unsupported),
		"skipped_invalid": len(parsed.Errors),
		"truncated":       parsed.Truncated,
	}
	if err := a.signAndSubmit(ctx, g, body, nil, details); err != nil {
		return err
	}
	if !g.jsonOut {
		_, _ = fmt.Fprintf(a.Stdout, "Imported resource %q (%x): delivery=%s format=%s endpoints=%d unsupported=%d skipped=%d\n",
			*label, resID, resourceDeliveryName(delivery), parsed.Format,
			len(parsed.Endpoints), len(parsed.Unsupported), len(parsed.Errors))
	}
	return nil
}

func (a *App) cmdResList(ctx context.Context, g *globalOpts, args []string) error {
	fs := flag.NewFlagSet("meshctl res list", flag.ContinueOnError)
	g.register(fs)
	if help, err := parseSubFlags(fs, a.Stderr, args); err != nil || help {
		return err
	}

	dir, err := g.resolvedStateDir()
	if err != nil {
		return err
	}
	unlock, err := lockStateDirContext(ctx, dir, false)
	if err != nil {
		return err
	}
	defer unlock()

	w, err := OpenWorkspace(dir, a.Now, a.Rand)
	if err != nil {
		return err
	}
	_, _, ev, st, err := w.EvalAtNow()
	if err != nil {
		return err
	}
	proj := ev.Seats()

	type resListItem struct {
		ResourceID   string   `json:"resource_id"`
		Label        string   `json:"label"`
		Provider     string   `json:"provider,omitempty"`
		Kind         string   `json:"kind"`
		SourceKind   string   `json:"source_kind"`
		SourceGen    uint64   `json:"source_gen"`
		Delivery     string   `json:"delivery"`
		CapacityMode string   `json:"capacity_mode"`
		Capacity     uint64   `json:"capacity,omitempty"`
		Status       string   `json:"status"`
		ActiveSeats  int      `json:"active_seats"`
		TotalSeats   int      `json:"total_seats"`
		Tags         []string `json:"tags,omitempty"`
	}

	resIDs := sortedResourceIDs(st)
	items := make([]resListItem, 0, len(resIDs))
	for _, rid := range resIDs {
		fields := st.Entities[oplog.EntityKey{Type: oplog.EntityResource, ID: string(rid)}]
		capMode := fieldUintOr(fields, oplog.ResourceCapacityMode, ResourceCapacityUnknown)
		capDef := uint64(0)
		if capMode == ResourceCapacityUnknown {
			capDef = 4
		}
		capVal := uint64(0)
		if capMode != ResourceCapacityUnlimited {
			capVal = fieldUintOr(fields, oplog.ResourceCapacity, capDef)
		}
		var active, total int
		for _, sv := range proj.Seats {
			if !bytes.Equal(sv.Resource, rid) {
				continue
			}
			total++
			if sv.State == oplog.SeatActive || sv.State == oplog.SeatDraining {
				active++
			}
		}
		items = append(items, resListItem{
			ResourceID:   hex.EncodeToString(rid),
			Label:        fieldStringOr(fields, oplog.ResourceLabel, ""),
			Provider:     fieldStringOr(fields, oplog.ResourceProvider, ""),
			Kind:         resourceKindName(fieldUintOr(fields, oplog.ResourceKind, 0)),
			SourceKind:   resourceSourceKindName(fieldUintOr(fields, oplog.ResourceSourceKind, 0)),
			SourceGen:    fieldUintOr(fields, oplog.ResourceSourceGen, 0),
			Delivery:     resourceDeliveryName(fieldUintOr(fields, oplog.ResourceDelivery, ResourceDeliveryGateway)),
			CapacityMode: resourceCapModeName(capMode),
			Capacity:     capVal,
			Status:       resourceStatusName(fieldUintOr(fields, oplog.ResourceStatus, ResourceStatusActive)),
			ActiveSeats:  active,
			TotalSeats:   total,
			Tags:         fieldStringsOr(fields, oplog.ResourceTags),
		})
	}

	if g.jsonOut {
		return a.writeJSON(items)
	}
	if len(items) == 0 {
		_, _ = fmt.Fprintln(a.Stdout, "No resources.")
		return nil
	}
	for _, it := range items {
		capStr := it.CapacityMode
		if it.CapacityMode != "unlimited" {
			capStr = fmt.Sprintf("%s(%d)", it.CapacityMode, it.Capacity)
		}
		_, _ = fmt.Fprintf(a.Stdout, "%s  label=%q kind=%s delivery=%s source=%s capacity=%s status=%s seats=%d/%d\n",
			it.ResourceID, it.Label, it.Kind, it.Delivery, it.SourceKind, capStr, it.Status, it.ActiveSeats, it.TotalSeats)
	}
	return nil
}

func (a *App) cmdResAssign(ctx context.Context, g *globalOpts, args []string) error {
	fs := flag.NewFlagSet("meshctl res assign", flag.ContinueOnError)
	g.register(fs)
	resRef := fs.String("res", "", "resource_id (32 hex) or unique resource label (required)")
	seatIdx := fs.Uint64("seat", 0, "seat index 0..65534 (required)")
	userRef := fs.String("user", "", "user_id (32 hex) or unique active user display_name (required)")
	gatewayHex := fs.String("gateway", "", "gateway node_id (64 hex) for gateway delivery (auto-selected if omitted)")
	deviceHex := fs.String("device", "", "device_id hex for direct delivery (auto-selected if user has one device)")
	notAfter := fs.Uint64("not-after", 0, "optional expiry timestamp in Unix seconds")
	fs.Usage = func() {
		_, _ = fmt.Fprintln(a.Stderr, "Usage: meshctl res assign --res <id|label> --seat <n> --user <user-id|name> [--gateway <node-id>] [--device <device-id>] [--not-after <unix-sec>]")
		_, _ = fmt.Fprintln(a.Stderr, "Assigns a resource seat exclusively to the specified user (gateway delivery by default).")
		fs.PrintDefaults()
	}
	if help, err := parseSubFlags(fs, a.Stderr, args); err != nil || help {
		return err
	}
	visited := visitedFlags(fs)
	if strings.TrimSpace(*resRef) == "" {
		return &exitCodeError{code: 2, msg: "--res is required"}
	}
	if !visited["seat"] {
		return &exitCodeError{code: 2, msg: "--seat is required"}
	}
	if strings.TrimSpace(*userRef) == "" {
		return &exitCodeError{code: 2, msg: "--user is required (seats must be explicitly assigned to a user by an admin)"}
	}

	dir, err := g.resolvedStateDir()
	if err != nil {
		return err
	}
	pass, err := g.resolvePassphrase()
	if err != nil {
		return err
	}
	defer zeroBytes(pass)

	unlock, err := lockStateDirContext(ctx, dir, true)
	if err != nil {
		return err
	}
	defer unlock()

	w, err := OpenWorkspace(dir, a.Now, a.Rand)
	if err != nil {
		return err
	}
	_, set, ev, st, err := w.EvalAtNow()
	if err != nil {
		return err
	}

	resID, resFields, err := resolveResource(st, *resRef)
	if err != nil {
		return err
	}
	userID, err := resolveActiveUser(st, *userRef)
	if err != nil {
		return err
	}

	delivery := fieldUintOr(resFields, oplog.ResourceDelivery, ResourceDeliveryGateway)
	var holderKind uint64
	var holderID []byte
	var slotPtr *uint64
	switch delivery {
	case ResourceDeliveryGateway:
		if *deviceHex != "" {
			return &exitCodeError{code: 2, msg: "--device cannot be used with a gateway-delivery resource"}
		}
		holderKind = oplog.HolderNode
		holderID, err = resolveGatewayNode(st, *gatewayHex)
		if err != nil {
			return err
		}
	case ResourceDeliveryDirect:
		if *gatewayHex != "" {
			return &exitCodeError{code: 2, msg: "--gateway cannot be used with a direct-delivery resource"}
		}
		holderKind = oplog.HolderDevice
		var slot uint64
		holderID, slot, err = resolveUserDevice(st, userID, *deviceHex)
		if err != nil {
			return err
		}
		slotPtr = &slot
	default:
		return fmt.Errorf("resource %x has unsupported delivery mode %d", resID, delivery)
	}

	candidateHLC := w.HLC.Last()
	if wall := hlc.New(a.Now(), 0); wall > candidateHLC {
		candidateHLC = wall
	}
	plan, err := PlanSeatAssign(ev, st, set, resID, *seatIdx, candidateHLC.Uint64())
	if err != nil {
		return err
	}

	sourceGen := fieldUintOr(resFields, oplog.ResourceSourceGen, 0)
	assignSpec := SeatLeaseAssignSpec{
		ResourceID:  resID,
		SeatIdx:     *seatIdx,
		LeaseEpoch:  plan.Epoch,
		HolderKind:  holderKind,
		HolderID:    holderID,
		Slot:        slotPtr,
		State:       oplog.SeatActive,
		Beneficiary: userID,
		SourceGen:   &sourceGen,
		NotAfter:    *notAfter,
	}

	// Best-effort sealing of a synthetic DeviceProfile when owner secrets are present locally.
	// Seal under the workspace's current secret generation (never an older Resource.secret_gen).
	if owner, oErr := LoadOwnerSecrets(dir, pass, nil); oErr == nil {
		defer zeroOwnerSecrets(owner)
		if netID, nErr := w.NetworkID(); nErr == nil && owner.NetworkID == hex.EncodeToString(netID[:]) {
			secGen := w.Config.Rotation.SecretGen
			if extSec, sErr := extsub.Secret(owner.MasterSecret, netID[:], secGen); sErr == nil {
				defer zeroBytes(extSec)
				if hwid, hErr := extsub.DefaultHWID(extSec, resID, sourceGen, *seatIdx, plan.Epoch); hErr == nil {
					prof := &extsub.DeviceProfile{
						Version: 1,
						HWID:    hwid,
					}
					if holderKind == oplog.HolderNode {
						prof.DeviceOS = "Linux"
						prof.DeviceModel = "server-gw"
					}
					if sealedProf, spErr := extsub.SealItem(a.Rand, extsub.ItemContext{
						Secret:     extSec,
						NetworkID:  netID[:],
						ResourceID: resID,
						Gen:        secGen,
						Kind:       extsub.KindProfile,
					}, prof); spErr == nil {
						assignSpec.ProfileSealed = sealedProf
						assignSpec.SecretGen = &secGen
					}
				}
			}
		}
	}

	leaseID, body, err := BuildSeatLeaseAssignBody(assignSpec)
	if err != nil {
		return err
	}

	details := map[string]any{
		"entity":      "seat_lease",
		"resource_id": hex.EncodeToString(resID),
		"seat_idx":    *seatIdx,
		"lease_epoch": plan.Epoch,
		"lease_id":    hex.EncodeToString(leaseID[:]),
		"delivery":    resourceDeliveryName(delivery),
		"holder_kind": holderKindName(holderKind),
		"holder_id":   hex.EncodeToString(holderID),
		"beneficiary": hex.EncodeToString(userID),
		"state":       seatStateName(oplog.SeatActive),
	}
	if slotPtr != nil {
		details["slot"] = *slotPtr
	}

	check := func(ch *chain.Chain, opSet *oplog.Set, rawOp []byte, opHash oplog.Hash, ts hlc.Timestamp) error {
		return VerifySeatAssignment(ch, opSet, rawOp, opHash, resID, *seatIdx, plan.Epoch, ts)
	}
	if err := a.signAndSubmitChecked(ctx, g, body, plan.Deps, details, check); err != nil {
		return err
	}
	if !g.jsonOut {
		_, _ = fmt.Fprintf(a.Stdout, "Assigned seat %d of resource %x (epoch=%d lease=%x delivery=%s holder=%s:%x beneficiary=%x)\n",
			*seatIdx, resID, plan.Epoch, leaseID[:], resourceDeliveryName(delivery), holderKindName(holderKind), holderID, userID)
	}
	return nil
}

func (a *App) cmdResRelease(ctx context.Context, g *globalOpts, args []string) error {
	fs := flag.NewFlagSet("meshctl res release", flag.ContinueOnError)
	g.register(fs)
	resRef := fs.String("res", "", "resource_id (32 hex) or unique resource label (required)")
	seatIdx := fs.Uint64("seat", 0, "seat index 0..65534 (required)")
	cooldownSec := fs.Uint64("cooldown-sec", 0, "optional cooldown override in seconds (uses max of resource cooldown_sec and this value)")
	fs.Usage = func() {
		_, _ = fmt.Fprintln(a.Stderr, "Usage: meshctl res release --res <id|label> --seat <n> [--cooldown-sec <sec>]")
		_, _ = fmt.Fprintln(a.Stderr, "Releases the current seat lease (entering cooldown when cooldown_sec > 0).")
		fs.PrintDefaults()
	}
	if help, err := parseSubFlags(fs, a.Stderr, args); err != nil || help {
		return err
	}
	visited := visitedFlags(fs)
	if strings.TrimSpace(*resRef) == "" {
		return &exitCodeError{code: 2, msg: "--res is required"}
	}
	if !visited["seat"] {
		return &exitCodeError{code: 2, msg: "--seat is required"}
	}

	dir, err := g.resolvedStateDir()
	if err != nil {
		return err
	}
	unlock, err := lockStateDirContext(ctx, dir, true)
	if err != nil {
		return err
	}
	defer unlock()

	w, err := OpenWorkspace(dir, a.Now, a.Rand)
	if err != nil {
		return err
	}
	_, set, ev, st, err := w.EvalAtNow()
	if err != nil {
		return err
	}

	resID, _, err := resolveResource(st, *resRef)
	if err != nil {
		return err
	}
	plan, err := PlanSeatRelease(ev, st, set, resID, *seatIdx, a.Now(), *cooldownSec)
	if err != nil {
		return err
	}
	leaseID, body, err := BuildSeatLeaseReleaseBody(SeatLeaseReleaseSpec{
		LeaseID:       bytes.Clone(plan.LeaseID[:]),
		State:         plan.State,
		CooldownUntil: plan.CooldownUntil,
	})
	if err != nil {
		return err
	}

	details := map[string]any{
		"entity":      "seat_lease",
		"action":      "release",
		"resource_id": hex.EncodeToString(resID),
		"seat_idx":    *seatIdx,
		"lease_epoch": plan.Epoch,
		"lease_id":    hex.EncodeToString(leaseID[:]),
		"state":       seatStateName(plan.State),
	}
	if plan.CooldownUntil > 0 {
		details["cooldown_until"] = plan.CooldownUntil
	}
	if err := a.signAndSubmit(ctx, g, body, plan.Deps, details); err != nil {
		return err
	}
	if !g.jsonOut {
		extra := ""
		if plan.CooldownUntil > 0 {
			until := time.UnixMilli(hlc.FromUint64(plan.CooldownUntil).Physical()).UTC().Format(time.RFC3339)
			extra = fmt.Sprintf(" cooldown_until=%s", until)
		}
		_, _ = fmt.Fprintf(a.Stdout, "Released seat %d of resource %x (epoch=%d lease=%x state=%s%s)\n",
			*seatIdx, resID, plan.Epoch, leaseID[:], seatStateName(plan.State), extra)
	}
	return nil
}

func (a *App) cmdResStatus(ctx context.Context, g *globalOpts, args []string) error {
	fs := flag.NewFlagSet("meshctl res status", flag.ContinueOnError)
	g.register(fs)
	resRef := fs.String("res", "", "optional resource_id (32 hex) or unique label to filter")
	if help, err := parseSubFlags(fs, a.Stderr, args); err != nil || help {
		return err
	}

	dir, err := g.resolvedStateDir()
	if err != nil {
		return err
	}
	unlock, err := lockStateDirContext(ctx, dir, false)
	if err != nil {
		return err
	}
	defer unlock()

	w, err := OpenWorkspace(dir, a.Now, a.Rand)
	if err != nil {
		return err
	}
	_, set, ev, st, err := w.EvalAtNow()
	if err != nil {
		return err
	}
	proj := ev.Seats()
	nowMs := a.Now()
	if lastMs := w.HLC.Last().Physical(); lastMs > nowMs {
		nowMs = lastMs
	}

	var resIDs [][]byte
	if strings.TrimSpace(*resRef) != "" {
		id, _, err := resolveResource(st, *resRef)
		if err != nil {
			return err
		}
		resIDs = [][]byte{id}
	} else {
		resIDs = sortedResourceIDs(st)
	}

	type seatStatusView struct {
		SeatIdx              uint64  `json:"seat_idx"`
		Epoch                uint64  `json:"epoch"`
		LeaseID              string  `json:"lease_id"`
		State                string  `json:"state"`
		Compiled             bool    `json:"compiled"`
		HolderKind           string  `json:"holder_kind"`
		HolderID             string  `json:"holder_id"`
		Slot                 *uint64 `json:"slot,omitempty"`
		Beneficiary          string  `json:"beneficiary,omitempty"`
		BeneficiaryName      string  `json:"beneficiary_name,omitempty"`
		CooldownUntil        uint64  `json:"cooldown_until,omitempty"`
		CooldownRemainingSec uint64  `json:"cooldown_remaining_sec,omitempty"`
		SourcesUsed          uint64  `json:"sources_used"`
		MaxSourcesPerPeriod  uint64  `json:"max_sources_per_period"`
		NotAfter             uint64  `json:"not_after,omitempty"`
	}
	type alarmView struct {
		SeatIdx uint64 `json:"seat_idx"`
		Code    string `json:"code"`
		OpHash  string `json:"op_hash"`
	}
	type resStatusView struct {
		ResourceID          string           `json:"resource_id"`
		Label               string           `json:"label"`
		Provider            string           `json:"provider,omitempty"`
		Delivery            string           `json:"delivery"`
		Status              string           `json:"status"`
		CapacityMode        string           `json:"capacity_mode"`
		Capacity            uint64           `json:"capacity,omitempty"`
		RebindPolicy        string           `json:"rebind_policy"`
		CooldownSec         uint64           `json:"cooldown_sec"`
		MinDwellSec         uint64           `json:"min_dwell_sec"`
		MaxSourcesPerPeriod uint64           `json:"max_sources_per_period"`
		SourcePeriodSec     uint64           `json:"source_period_sec"`
		Seats               []seatStatusView `json:"seats"`
		Alarms              []alarmView      `json:"alarms,omitempty"`
	}

	out := make([]resStatusView, 0, len(resIDs))
	for _, rid := range resIDs {
		rf := st.Entities[oplog.EntityKey{Type: oplog.EntityResource, ID: string(rid)}]
		delivery := fieldUintOr(rf, oplog.ResourceDelivery, ResourceDeliveryGateway)
		capMode := fieldUintOr(rf, oplog.ResourceCapacityMode, ResourceCapacityUnknown)
		capDef := uint64(0)
		if capMode == ResourceCapacityUnknown {
			capDef = 4
		}
		capVal := uint64(0)
		if capMode != ResourceCapacityUnlimited {
			capVal = fieldUintOr(rf, oplog.ResourceCapacity, capDef)
		}
		dwellDef := uint64(0)
		if delivery == ResourceDeliveryDirect {
			dwellDef = 604800
		}
		cooldownSec := fieldUintOr(rf, oplog.ResourceCooldownSec, 0)
		maxSources := fieldUintOr(rf, oplog.ResourceMaxSourcesPerPeriod, 2)
		rv := resStatusView{
			ResourceID:          hex.EncodeToString(rid),
			Label:               fieldStringOr(rf, oplog.ResourceLabel, ""),
			Provider:            fieldStringOr(rf, oplog.ResourceProvider, ""),
			Delivery:            resourceDeliveryName(delivery),
			Status:              resourceStatusName(fieldUintOr(rf, oplog.ResourceStatus, ResourceStatusActive)),
			CapacityMode:        resourceCapModeName(capMode),
			Capacity:            capVal,
			RebindPolicy:        resourceRebindName(fieldUintOr(rf, oplog.ResourceRebindPolicy, ResourceRebindAfterCooldown)),
			CooldownSec:         cooldownSec,
			MinDwellSec:         fieldUintOr(rf, oplog.ResourceMinDwellSec, dwellDef),
			MaxSourcesPerPeriod: maxSources,
			SourcePeriodSec:     fieldUintOr(rf, oplog.ResourceSourcePeriodSec, 2592000),
			Seats:               []seatStatusView{},
		}

		for _, sv := range proj.Seats {
			if !bytes.Equal(sv.Resource, rid) {
				continue
			}
			lf := st.Entities[oplog.EntityKey{Type: oplog.EntitySeatLease, ID: string(sv.LeaseID)}]
			benef := fieldBytesOr(lf, oplog.SeatBeneficiary)
			benefHex := ""
			benefName := ""
			if len(benef) > 0 {
				benefHex = hex.EncodeToString(benef)
				if uf, ok := st.Entities[oplog.EntityKey{Type: oplog.EntityUser, ID: string(benef)}]; ok {
					benefName = fieldStringOr(uf, oplog.UserDisplayName, "")
				}
			}
			cdUntil := fieldUintOr(lf, oplog.SeatCooldownUntil, 0)
			var remSec uint64
			if sv.State == oplog.SeatCooldown || sv.State == oplog.SeatReleased {
				var blockMs uint64
				if cdUntil > 0 {
					blockMs = cdUntil >> 16
				}
				if cooldownSec > 0 {
					if _, relTime, rErr := findReleaseOp(ev, st, set, sv.LeaseID); rErr == nil {
						if rm := satAddSec(relTime>>16, cooldownSec); rm > blockMs {
							blockMs = rm
						}
					}
				}
				if nowMs >= 0 && blockMs > uint64(nowMs) { //nolint:gosec // G115: non-negative checked
					remSec = (blockMs - uint64(nowMs) + 999) / 1000 //nolint:gosec // G115: non-negative checked
				}
			}
			var slotPtr *uint64
			if sv.Holder.HasSlot {
				s := sv.Holder.Slot
				slotPtr = &s
			}
			rv.Seats = append(rv.Seats, seatStatusView{
				SeatIdx:              sv.SeatIdx,
				Epoch:                sv.Epoch,
				LeaseID:              hex.EncodeToString(sv.LeaseID),
				State:                seatStateName(sv.State),
				Compiled:             sv.Compiled,
				HolderKind:           holderKindName(sv.Holder.Kind),
				HolderID:             hex.EncodeToString(sv.Holder.ID),
				Slot:                 slotPtr,
				Beneficiary:          benefHex,
				BeneficiaryName:      benefName,
				CooldownUntil:        cdUntil,
				CooldownRemainingSec: remSec,
				SourcesUsed:          sv.Sources,
				MaxSourcesPerPeriod:  maxSources,
				NotAfter:             fieldUintOr(lf, oplog.SeatNotAfter, 0),
			})
		}
		for _, al := range proj.Alarms {
			if !bytes.Equal(al.Resource, rid) {
				continue
			}
			rv.Alarms = append(rv.Alarms, alarmView{
				SeatIdx: al.SeatIdx,
				Code:    al.Code,
				OpHash:  hex.EncodeToString(al.Op[:]),
			})
		}
		out = append(out, rv)
	}

	if g.jsonOut {
		return a.writeJSON(map[string]any{"resources": out})
	}
	if len(out) == 0 {
		_, _ = fmt.Fprintln(a.Stdout, "No resources.")
		return nil
	}
	for _, r := range out {
		_, _ = fmt.Fprintf(a.Stdout, "Resource %q (%s)  delivery=%s status=%s rebind=%s cooldown=%ds budget=%d/%ds\n",
			r.Label, r.ResourceID, r.Delivery, r.Status, r.RebindPolicy, r.CooldownSec, r.MaxSourcesPerPeriod, r.SourcePeriodSec)
		if len(r.Seats) == 0 {
			_, _ = fmt.Fprintln(a.Stdout, "  (no seats assigned)")
		}
		for _, s := range r.Seats {
			holder := fmt.Sprintf("%s:%s", s.HolderKind, s.HolderID)
			if s.Slot != nil {
				holder = fmt.Sprintf("%s:%s(slot=%d)", s.HolderKind, s.HolderID, *s.Slot)
			}
			benef := "-"
			if s.Beneficiary != "" {
				benef = s.Beneficiary
				if s.BeneficiaryName != "" {
					benef = fmt.Sprintf("%s(%s)", s.Beneficiary, s.BeneficiaryName)
				}
			}
			cdStr := ""
			if s.CooldownRemainingSec > 0 {
				cdStr = fmt.Sprintf(" cooldown=%ds", s.CooldownRemainingSec)
			} else if s.CooldownUntil > 0 {
				cdStr = " cooldown=elapsed"
			}
			_, _ = fmt.Fprintf(a.Stdout, "  seat=%d epoch=%d state=%s compiled=%v holder=%s user=%s sources=%d/%d%s\n",
				s.SeatIdx, s.Epoch, s.State, s.Compiled, holder, benef, s.SourcesUsed, s.MaxSourcesPerPeriod, cdStr)
		}
		for _, al := range r.Alarms {
			_, _ = fmt.Fprintf(a.Stdout, "  ALARM seat=%d code=%s op=%s\n", al.SeatIdx, al.Code, al.OpHash)
		}
	}
	return nil
}

func readSubscriptionFile(path string) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // G304: user-specified subscription file path
	if err != nil {
		return nil, fmt.Errorf("open subscription file: %w", err)
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, int64(parse.DefaultMaxBodyBytes)+1))
	if err != nil {
		return nil, fmt.Errorf("read subscription file: %w", err)
	}
	return raw, nil
}

func sortedResourceIDs(st *oplog.State) [][]byte {
	var ids [][]byte
	for ek := range st.Entities {
		if ek.Type == oplog.EntityResource {
			ids = append(ids, []byte(ek.ID))
		}
	}
	slices.SortFunc(ids, bytes.Compare)
	return ids
}

func resolveResource(st *oplog.State, ref string) ([]byte, map[uint64]cbor.RawMessage, error) {
	ref = strings.TrimSpace(ref)
	if id, err := decodeHexLen(ref, extsub.ResourceIDSize); err == nil {
		if f, ok := st.Entities[oplog.EntityKey{Type: oplog.EntityResource, ID: string(id)}]; ok {
			return id, f, nil
		}
	}
	var matches [][]byte
	for _, id := range sortedResourceIDs(st) {
		f := st.Entities[oplog.EntityKey{Type: oplog.EntityResource, ID: string(id)}]
		if fieldStringOr(f, oplog.ResourceLabel, "") == ref {
			matches = append(matches, id)
		}
	}
	switch len(matches) {
	case 1:
		return matches[0], st.Entities[oplog.EntityKey{Type: oplog.EntityResource, ID: string(matches[0])}], nil
	case 0:
		return nil, nil, fmt.Errorf("resource %q not found", ref)
	default:
		return nil, nil, fmt.Errorf("resource label %q is ambiguous (%d matches); pass 32-hex resource_id", ref, len(matches))
	}
}

func resolveActiveUser(st *oplog.State, ref string) ([]byte, error) {
	ref = strings.TrimSpace(ref)
	checkUser := func(id []byte, fields map[uint64]cbor.RawMessage) ([]byte, error) {
		if len(id) != extsub.ResourceIDSize {
			return nil, fmt.Errorf("user %x has id length %d (must be 16 bytes for seat beneficiary)", id, len(id))
		}
		if fieldUintOr(fields, oplog.UserStatus, UserStatusActive) == UserStatusSuspended {
			return nil, fmt.Errorf("user %x is suspended", id)
		}
		return bytes.Clone(id), nil
	}
	if id, err := decodeHexLen(ref, extsub.ResourceIDSize); err == nil {
		if f, ok := st.Entities[oplog.EntityKey{Type: oplog.EntityUser, ID: string(id)}]; ok {
			return checkUser(id, f)
		}
	}
	var matchedIDs [][]byte
	for ek, f := range st.Entities {
		if ek.Type != oplog.EntityUser {
			continue
		}
		if fieldStringOr(f, oplog.UserDisplayName, "") == ref {
			matchedIDs = append(matchedIDs, []byte(ek.ID))
		}
	}
	slices.SortFunc(matchedIDs, bytes.Compare)
	switch len(matchedIDs) {
	case 1:
		return checkUser(matchedIDs[0], st.Entities[oplog.EntityKey{Type: oplog.EntityUser, ID: string(matchedIDs[0])}])
	case 0:
		return nil, fmt.Errorf("user %q not found", ref)
	default:
		return nil, fmt.Errorf("user %q is ambiguous (%d matches); pass 32-hex user_id", ref, len(matchedIDs))
	}
}

func resolveGatewayNode(st *oplog.State, gatewayHex string) ([]byte, error) {
	if strings.TrimSpace(gatewayHex) != "" {
		id, err := decodeHexLen(gatewayHex, crypto.HashSize)
		if err != nil {
			return nil, fmt.Errorf("gateway: %w", err)
		}
		if _, ok := st.Entities[oplog.EntityKey{Type: oplog.EntityNode, ID: string(id)}]; !ok {
			return nil, fmt.Errorf("gateway node %x not found in state", id)
		}
		return id, nil
	}
	// Deterministically select a gateway node: prefer role "exit", then
	// "entry"/"relay", then any active node with a 32-byte node_id; tie-break
	// by smallest node_id.
	var exits, relays, others [][]byte
	for ek, f := range st.Entities {
		if ek.Type != oplog.EntityNode || len(ek.ID) != crypto.HashSize {
			continue
		}
		roles := fieldStringsOr(f, oplog.NodeRoles)
		id := []byte(ek.ID)
		switch {
		case slices.Contains(roles, "exit"):
			exits = append(exits, id)
		case slices.Contains(roles, "entry") || slices.Contains(roles, "relay"):
			relays = append(relays, id)
		default:
			others = append(others, id)
		}
	}
	for _, group := range [][][]byte{exits, relays, others} {
		if len(group) > 0 {
			slices.SortFunc(group, bytes.Compare)
			return group[0], nil
		}
	}
	return nil, errors.New("no active gateway node found in state (add a node with 'meshctl node add' or pass --gateway)")
}

func resolveUserDevice(st *oplog.State, userID []byte, deviceHex string) ([]byte, uint64, error) {
	if strings.TrimSpace(deviceHex) != "" {
		devID, err := decodeHexRange(deviceHex, 1, 32)
		if err != nil {
			return nil, 0, fmt.Errorf("device: %w", err)
		}
		f, ok := st.Entities[oplog.EntityKey{Type: oplog.EntityDevice, ID: string(devID)}]
		if !ok {
			return nil, 0, fmt.Errorf("device %x not found in state", devID)
		}
		owner := fieldBytesOr(f, oplog.DeviceUser)
		if !bytes.Equal(owner, userID) {
			return nil, 0, fmt.Errorf("device %x does not belong to user %x", devID, userID)
		}
		slotRaw, ok := f[oplog.DeviceSlot]
		if !ok {
			return nil, 0, fmt.Errorf("device %x has no slot", devID)
		}
		var slot uint64
		if err := unmarshalCBOR(slotRaw, &slot); err != nil {
			return nil, 0, fmt.Errorf("device %x invalid slot: %w", devID, err)
		}
		return devID, slot, nil
	}
	type devEntry struct {
		id   []byte
		slot uint64
	}
	var devs []devEntry
	for ek, f := range st.Entities {
		if ek.Type != oplog.EntityDevice {
			continue
		}
		if !bytes.Equal(fieldBytesOr(f, oplog.DeviceUser), userID) {
			continue
		}
		slotRaw, ok := f[oplog.DeviceSlot]
		if !ok {
			continue
		}
		var slot uint64
		if err := unmarshalCBOR(slotRaw, &slot); err != nil {
			continue
		}
		devs = append(devs, devEntry{id: []byte(ek.ID), slot: slot})
	}
	switch len(devs) {
	case 1:
		return devs[0].id, devs[0].slot, nil
	case 0:
		return nil, 0, fmt.Errorf("user %x has no active devices for direct delivery (add a device with 'meshctl device add')", userID)
	default:
		return nil, 0, fmt.Errorf("user %x has %d devices; pass --device to choose one", userID, len(devs))
	}
}

func visitedFlags(fs *flag.FlagSet) map[string]bool {
	m := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { m[f.Name] = true })
	return m
}

func parseDelivery(s string) (uint64, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "gateway", "1":
		return ResourceDeliveryGateway, nil
	case "direct", "2":
		return ResourceDeliveryDirect, nil
	default:
		return 0, fmt.Errorf("invalid delivery %q (expected gateway or direct)", s)
	}
}

func parseCapacityMode(s string) (uint64, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "fixed", "1":
		return ResourceCapacityFixed, nil
	case "unknown", "2":
		return ResourceCapacityUnknown, nil
	case "unlimited", "3":
		return ResourceCapacityUnlimited, nil
	default:
		return 0, fmt.Errorf("invalid capacity-mode %q (expected fixed, unknown, or unlimited)", s)
	}
}

func parseRebindPolicy(s string) (uint64, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "never", "1":
		return ResourceRebindNever, nil
	case "manual_only", "manual", "2":
		return ResourceRebindManualOnly, nil
	case "after_cooldown", "3":
		return ResourceRebindAfterCooldown, nil
	default:
		return 0, fmt.Errorf("invalid rebind-policy %q (expected never, manual_only, or after_cooldown)", s)
	}
}
