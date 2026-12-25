package meshctl

import (
	"context"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"math"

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
	ch, _, ev, st, err := w.evalAt(hlc.New(now, 0))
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

	_, stale := externalGenerations(st, ev.Seats(), next.SecretGen)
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
func externalGenerations(st *oplog.State, projection *oplog.SeatProjection, gen uint64) (previous, stale bool) {
	record := func(g uint64) {
		if g < gen {
			previous = previous || gen-g == 1
			stale = stale || gen-g > 1
		}
	}

	// Match server/extsub/authfetch.ResourcesFromState, including its
	// generation-zero default for sources without an explicit generation.
	for k, fields := range st.Entities {
		if k.Type != oplog.EntityResource || st.Revoked[k] || len(k.ID) != extsub.ResourceIDSize ||
			fieldUintOr(fields, oplog.ResourceKind, 0) != ResourceKindExtSub {
			continue
		}
		kind := fieldUintOr(fields, oplog.ResourceSourceKind, 0)
		if (kind == ResourceSourceHTTPURL || kind == ResourceSourceInline) &&
			len(fieldBytesOr(fields, oplog.ResourceSourceSealed)) >= extsub.MinWireSize {
			record(fieldUintOr(fields, oplog.ResourceSecretGen, 0))
		}
	}

	// Like the authority, use the winning epoch compiled at the wall clock.
	// This accounts for SeatNotAfter, holder revocation and capacity limits.
	for _, seat := range projection.Seats {
		if !seat.Compiled {
			continue
		}
		key := oplog.EntityKey{Type: oplog.EntitySeatLease, ID: string(seat.LeaseID)}
		fields := st.Entities[key]
		if !st.Revoked[key] && len(fieldBytesOr(fields, oplog.SeatProfileSealed)) >= extsub.MinWireSize {
			record(fieldUintOr(fields, oplog.SeatSecretGen, 0))
		}
	}
	return previous, stale
}

func (d *exportedAuthoritySecrets) addRotation(w *Workspace, master, networkID []byte, dropPrevExtsub bool) error {
	if d.SecretGen == 0 {
		return nil
	}
	prev := d.SecretGen - 1
	// Another admin may have sealed sources or profiles that only the
	// authority has seen. Local state cannot prove the previous key is unused.
	if !dropPrevExtsub {
		ext, err := extsub.Secret(master, networkID, prev)
		if err != nil {
			return err
		}
		defer zeroBytes(ext)
		d.PrevExtsubSecretHex = hex.EncodeToString(ext)
	}

	r := w.Config.Rotation
	if d.SecretGen != r.SecretGen {
		return nil
	}
	d.GRotatedAt, d.GGrace = r.GRotatedAt, r.GGrace
	now := w.Now()
	if now < 0 || now > hlc.MaxPhysical {
		return errors.New("invalid clock for secret export")
	}
	if r.inGrace(now / 1000) {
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
	return nil
}
