package meshctl

import (
	"context"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"math"

	"meshvpn.local/core/cbor"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/creds"
	"meshvpn.local/core/extsub"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
)

// SecretRotation is local issuer configuration. The v0 oplog has no Secret
// entity (spec/oplog §5), so sync cannot distribute this state.
type SecretRotation struct {
	SecretGen  uint64 `json:"secret_gen"`
	GRotatedAt uint64 `json:"g_rotated_at_unix"`
	GGrace     uint64 `json:"g_grace_sec"`
}

func (r SecretRotation) validate() error {
	if r.SecretGen > math.MaxInt64 || r.GRotatedAt > math.MaxInt64 || r.GGrace > math.MaxInt64 ||
		(r.SecretGen == 0 && (r.GRotatedAt != 0 || r.GGrace != 0)) {
		return errors.New("invalid secret generation or grace window")
	}
	return nil
}

func (r SecretRotation) inGrace(now int64) bool {
	return r.SecretGen > 0 && r.GGrace > 0 && now >= 0 &&
		(uint64(now) < r.GRotatedAt || uint64(now)-r.GRotatedAt < r.GGrace)
}

func (a *App) cmdRotateSecrets(ctx context.Context, g *globalOpts, args []string) error {
	fs := flag.NewFlagSet("meshctl authority secrets rotate", flag.ContinueOnError)
	g.register(fs)
	grace := fs.Uint64("grace-sec", 0, "seconds to accept the previous generation (default immediate cutover; use 0 to remove a compromised or decommissioned device)")
	secretGen := fs.Uint64("secret-gen", 0, "target generation, greater than the current one (default current+1)")
	force := fs.Bool("force", false, "rotate while the previous generation is still in its grace window (it is then not exported)")
	if help, err := parseSubFlags(fs, a.Stderr, args); err != nil || help {
		return err
	}
	if fs.NArg() != 0 || *grace > math.MaxInt64 || *secretGen > math.MaxInt64 {
		return &exitCodeError{code: 2, msg: "usage: meshctl authority secrets rotate [--grace-sec 0..9223372036854775807] [--secret-gen N] [--force]"}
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
	now := w.Now()
	if now < 0 || now > hlc.MaxPhysical || uint64(now/1000) < w.Config.Rotation.GRotatedAt {
		return errors.New("invalid clock or time before last rotation")
	}
	cur := w.Config.Rotation
	if cur.SecretGen == math.MaxInt64 {
		return errors.New("secret generation exhausted")
	}
	if cur.inGrace(now/1000) && !*force {
		return fmt.Errorf("generation %d is still in its grace window (until unix time %d); rotating now would drop it before it is exported. Export and install the current generation first, or pass --force",
			cur.SecretGen, cur.GRotatedAt+cur.GGrace)
	}
	next := SecretRotation{SecretGen: cur.SecretGen + 1, GRotatedAt: uint64(now / 1000), GGrace: *grace}
	if visitedFlags(fs)["secret-gen"] {
		// After restoring an old backup, or when a generation was exported by other means,
		// the local counter can lag behind what was deployed. Reusing a generation reuses keys.
		if *secretGen <= cur.SecretGen {
			return fmt.Errorf("--secret-gen %d must be greater than the current generation %d", *secretGen, cur.SecretGen)
		}
		next.SecretGen = *secretGen
	}
	admin, err := w.ResolveAdminKey(g.adminKey, pass, a.Stderr)
	if err != nil {
		return err
	}
	defer zeroBytes(admin.Seed)
	priv, err := admin.PrivateKey()
	if err != nil {
		return err
	}
	pub := priv.Public()
	ch, _, _, st, err := w.EvalAtNow()
	if err != nil {
		return err
	}
	head, _ := ch.Head()
	state, _ := ch.State(head)
	key, ok := state.Key(chain.KeyIDOf(chain.KeyTypeEd25519, pub[:]))
	if !ok || !key.HasScope("users:secrets") || (key.NotAfter != 0 && hlc.New(now, 0).Uint64() > key.NotAfter) {
		return errors.New("rotation requires an active key with users:secrets")
	}
	owner, err := LoadOwnerSecrets(dir, pass, a.Stderr)
	if err != nil {
		return err
	}
	defer zeroOwnerSecrets(owner)
	netID, _ := ch.NetworkID()
	if owner.NetworkID != hex.EncodeToString(netID[:]) || owner.NetworkID != w.Config.NetworkID {
		return errors.New("owner, config and chain network IDs must match")
	}

	_, stale := externalGenerations(st, next.SecretGen)
	w.Config.Rotation = next
	if err := w.SaveConfig(); err != nil {
		return err
	}
	if stale {
		_, _ = fmt.Fprintln(a.Stderr, "WARNING: some external subscription data predates the previous generation. Replace affected sources and profiles before deployment.")
	}
	if g.jsonOut {
		return a.writeJSON(next)
	}
	_, _ = fmt.Fprintf(a.Stdout, "Local secret generation %d, grace %d seconds. Run 'meshctl authority secrets export --out FILE' and install on each remaining authority.\n", next.SecretGen, next.GGrace)
	return nil
}

// Source and profile ciphertext may still need the old key after grace.
// meshd can read only the current and previous generations.
func externalGenerations(st *oplog.State, gen uint64) (previous, stale bool) {
	if st == nil {
		return false, false
	}
	for k, fields := range st.Entities {
		if st.Revoked[k] {
			continue
		}
		g, ok := sealedExtsubSecretGen(st, k.Type, fields)
		if !ok {
			continue
		}
		if g < gen {
			previous = previous || gen-g == 1
			stale = stale || gen-g > 1
		}
	}
	return previous, stale
}

func sealedExtsubSecretGen(st *oplog.State, typ uint8, fields map[uint64]cbor.RawMessage) (uint64, bool) {
	switch typ {
	case oplog.EntityResource:
		if kind, hasKind, err := fieldUintOptional(fields, oplog.ResourceKind); err != nil || (hasKind && kind != ResourceKindExtSub) {
			return 0, false
		}
		if srcKind, hasSrcKind, err := fieldUintOptional(fields, oplog.ResourceSourceKind); err != nil ||
			(hasSrcKind && srcKind != ResourceSourceHTTPURL && srcKind != ResourceSourceInline) {
			return 0, false
		}
		if len(fieldBytesOr(fields, oplog.ResourceSourceSealed)) < extsub.MinWireSize {
			return 0, false
		}
		g, _, err := fieldUintOptional(fields, oplog.ResourceSecretGen)
		if err != nil {
			return 0, false
		}
		return g, true
	case oplog.EntitySeatLease:
		state, hasState, err := fieldUintOptional(fields, oplog.SeatState)
		if err != nil || !hasState || (state != uint64(oplog.SeatActive) && state != uint64(oplog.SeatDraining)) {
			return 0, false
		}
		if len(fieldBytesOr(fields, oplog.SeatProfileSealed)) < extsub.MinWireSize {
			return 0, false
		}
		if resID := fieldBytesOr(fields, oplog.SeatResource); len(resID) > 0 {
			resKey := oplog.EntityKey{Type: oplog.EntityResource, ID: string(resID)}
			if st.Revoked[resKey] {
				return 0, false
			}
			if rf, ok := st.Entities[resKey]; ok {
				if kind, hasKind, kErr := fieldUintOptional(rf, oplog.ResourceKind); kErr != nil || (hasKind && kind != ResourceKindExtSub) {
					return 0, false
				}
			}
		}
		g, _, err := fieldUintOptional(fields, oplog.SeatSecretGen)
		if err != nil {
			return 0, false
		}
		return g, true
	default:
		return 0, false
	}
}

func fieldUintOptional(fields map[uint64]cbor.RawMessage, id uint64) (uint64, bool, error) {
	raw, ok := fields[id]
	if !ok {
		return 0, false, nil
	}
	var v uint64
	if err := unmarshalCBOR(raw, &v); err != nil {
		return 0, true, err
	}
	return v, true, nil
}

func (d *exportedAuthoritySecrets) addRotation(w *Workspace, master, networkID []byte) error {
	r := w.Config.Rotation
	if d.SecretGen == 0 || d.SecretGen != r.SecretGen {
		return nil
	}
	d.GRotatedAt, d.GGrace = r.GRotatedAt, r.GGrace
	prev := r.SecretGen - 1
	if r.inGrace(w.Now() / 1000) {
		cred, err := creds.CredSecret(master, networkID, prev)
		if err != nil {
			return err
		}
		defer zeroBytes(cred)
		sub, err := creds.SubSecret(master, networkID, prev)
		if err != nil {
			return err
		}
		defer zeroBytes(sub)
		d.PrevCredSecretHex = hex.EncodeToString(cred)
		d.PrevSubSecretHex = hex.EncodeToString(sub)
	}
	_, _, _, st, err := w.EvalAtNow()
	if err != nil {
		return err
	}
	needed, _ := externalGenerations(st, r.SecretGen)
	if needed {
		ext, err := extsub.Secret(master, networkID, prev)
		if err != nil {
			return err
		}
		defer zeroBytes(ext)
		d.PrevExtsubSecretHex = hex.EncodeToString(ext)
	}
	return nil
}
