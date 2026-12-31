package meshctl

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"meshvpn.local/core/authurl"
	"meshvpn.local/core/bundle"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/creds"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/extsub"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/internal/version"
	"meshvpn.local/core/oplog"
	"meshvpn.local/core/sync"
)

// App holds injectable dependencies for meshctl CLI execution and testing.
type App struct {
	Stdin    io.Reader
	Stdout   io.Writer
	Stderr   io.Writer
	Now      func() int64
	Rand     io.Reader
	Exporter Exporter
	RootCAs  *x509.CertPool
}

// Run executes meshctl with args and default OS dependencies, returning an exit code.
func Run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	app := &App{
		Stdin:    stdin,
		Stdout:   stdout,
		Stderr:   stderr,
		Now:      func() int64 { return time.Now().UnixMilli() },
		Rand:     rand.Reader,
		Exporter: CompileExporter{Rand: rand.Reader},
	}
	if err := app.Execute(context.Background(), args); err != nil {
		var exitErr *exitCodeError
		if errors.As(err, &exitErr) {
			if exitErr.msg != "" {
				_, _ = fmt.Fprintln(stderr, "meshctl:", exitErr.msg)
			}
			return exitErr.code
		}
		_, _ = fmt.Fprintln(stderr, "meshctl:", err)
		return 1
	}
	return 0
}

type exitCodeError struct {
	code int
	msg  string
}

func (e *exitCodeError) Error() string { return e.msg }

type stringSliceFlag []string

func (s *stringSliceFlag) String() string { return strings.Join(*s, ",") }
func (s *stringSliceFlag) Set(v string) error {
	*s = append(*s, v)
	return nil
}

type globalOpts struct {
	stateDir       string
	passphraseFile string
	noPassphrase   bool
	adminKey       string
	authorities    stringSliceFlag
	offline        bool
	jsonOut        bool
}

func (g *globalOpts) register(fs *flag.FlagSet) {
	fs.StringVar(&g.stateDir, "state-dir", g.stateDir, "path to meshctl state directory (default $XDG_CONFIG_HOME/meshctl)")
	fs.StringVar(&g.passphraseFile, "passphrase-file", g.passphraseFile, "path to file containing key encryption passphrase")
	fs.BoolVar(&g.noPassphrase, "no-passphrase", g.noPassphrase, "do not use a passphrase (init stores keys unencrypted, mode 0600; other commands ignore MESHCTL_PASSPHRASE)")
	fs.StringVar(&g.adminKey, "admin-key", g.adminKey, "admin key_id hex to sign ops with (defaults to active_admin)")
	fs.Var(&g.authorities, "authority", "authority endpoint URL (optionally url|signkey=<hex> or url|nodeid=<hex>; repeatable)")
	fs.BoolVar(&g.offline, "offline", g.offline, "do not contact authorities; start a new incarnation for signed ops")
	fs.BoolVar(&g.jsonOut, "json", g.jsonOut, "output machine-readable JSON")
}

func (g *globalOpts) resolvePassphrase() ([]byte, error) {
	if g.noPassphrase && g.passphraseFile != "" {
		return nil, &exitCodeError{code: 2, msg: "--no-passphrase cannot be combined with --passphrase-file"}
	}
	if g.noPassphrase {
		return nil, nil
	}
	return ResolvePassphrase(g.passphraseFile)
}

func (g *globalOpts) resolvedStateDir() (string, error) {
	if g.stateDir != "" {
		return g.stateDir, nil
	}
	return DefaultStateDir()
}

func (g *globalOpts) resolvedAuthorities(cfg *Config) ([]AuthorityEndpoint, error) {
	if len(g.authorities) > 0 {
		out := make([]AuthorityEndpoint, 0, len(g.authorities))
		for _, raw := range g.authorities {
			ep, err := parseAuthorityEndpoint(raw)
			if err != nil {
				return nil, err
			}
			out = append(out, ep)
		}
		return out, nil
	}
	if cfg != nil {
		return cfg.Authorities, nil
	}
	return nil, nil
}

func parseAuthorityEndpoint(raw string) (AuthorityEndpoint, error) {
	parts := strings.Split(raw, "|")
	ep := AuthorityEndpoint{URL: strings.TrimSpace(parts[0])}
	if !strings.HasPrefix(ep.URL, "https://") {
		return AuthorityEndpoint{}, fmt.Errorf("invalid authority URL %q: must start with https://", authurl.Redact(ep.URL))
	}
	if !authurl.Valid(ep.URL) {
		return AuthorityEndpoint{}, fmt.Errorf("invalid authority URL %q: must be https://host[:port][/path] without trailing slash, userinfo, query, fragment, or percent-encoding (<= %d bytes)", authurl.Redact(ep.URL), authurl.MaxURLLen)
	}
	for _, p := range parts[1:] {
		kv := strings.SplitN(strings.TrimSpace(p), "=", 2)
		if len(kv) != 2 {
			return AuthorityEndpoint{}, fmt.Errorf("invalid authority pin %q: expected signkey=<hex>, nodeid=<hex>, or webpki=<true|false>", p)
		}
		k, v := strings.ToLower(strings.TrimSpace(kv[0])), strings.ToLower(strings.TrimSpace(kv[1]))
		switch k {
		case "signkey", "sign-key", "sign_key":
			if _, err := decodeHexLen(v, 32); err != nil {
				return AuthorityEndpoint{}, fmt.Errorf("invalid authority sign_key pin: %w", err)
			}
			ep.SignKey = v
		case "nodeid", "node-id", "node_id":
			if _, err := decodeHexLen(v, 32); err != nil {
				return AuthorityEndpoint{}, fmt.Errorf("invalid authority node_id pin: %w", err)
			}
			ep.NodeID = v
		case "webpki":
			b, err := strconv.ParseBool(v)
			if err != nil {
				return AuthorityEndpoint{}, fmt.Errorf("invalid authority webpki value %q", v)
			}
			ep.WebPKI = b
		default:
			return AuthorityEndpoint{}, fmt.Errorf("unknown authority attribute %q", k)
		}
	}
	return ep, nil
}

// Execute parses args and runs the selected meshctl subcommand.
func (a *App) Execute(ctx context.Context, args []string) error {
	if a.Now == nil {
		a.Now = func() int64 { return time.Now().UnixMilli() }
	}
	if a.Rand == nil {
		a.Rand = rand.Reader
	}
	if a.Exporter == nil {
		a.Exporter = CompileExporter{Rand: a.Rand}
	}

	var g globalOpts
	rootFS := flag.NewFlagSet("meshctl", flag.ContinueOnError)
	rootFS.SetOutput(a.Stderr)
	showVersion := rootFS.Bool("version", false, "print version and exit")
	g.register(rootFS)
	rootFS.Usage = func() {
		a.printRootHelp()
	}
	if err := rootFS.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return &exitCodeError{code: 2, msg: err.Error()}
	}
	if *showVersion {
		_, _ = fmt.Fprintln(a.Stdout, version.String("meshctl"))
		return nil
	}

	rem := rootFS.Args()
	if len(rem) == 0 {
		a.printRootHelp()
		return &exitCodeError{code: 2}
	}

	cmd, rest := rem[0], rem[1:]
	switch cmd {
	case "version":
		_, _ = fmt.Fprintln(a.Stdout, version.String("meshctl"))
		return nil
	case "help":
		a.printRootHelp()
		return nil
	case "init":
		return a.cmdInit(ctx, &g, rest)
	case "pin":
		return a.cmdPin(ctx, &g, rest)
	case "backup":
		return a.cmdBackup(ctx, &g, rest)
	case "restore":
		return a.cmdRestore(&g, rest)
	case "key":
		return a.cmdKey(ctx, &g, rest)
	case "authority":
		return a.cmdAuthority(ctx, &g, rest)
	case "profile":
		return a.cmdProfile(ctx, &g, rest)
	case "node":
		return a.cmdNode(ctx, &g, rest)
	case "user":
		return a.cmdUser(ctx, &g, rest)
	case "device":
		return a.cmdDevice(ctx, &g, rest)
	case "res":
		return a.cmdRes(ctx, &g, rest)
	case "bundle":
		return a.cmdBundle(ctx, &g, rest)
	case "sub":
		return a.cmdSub(ctx, &g, rest)
	case "sync":
		return a.cmdSync(ctx, &g, rest)
	case "status":
		return a.cmdStatus(ctx, &g, rest)
	case "doctor":
		return a.cmdDoctor(ctx, &g, rest)
	default:
		a.printRootHelp()
		return &exitCodeError{code: 2, msg: fmt.Sprintf("unknown command %q", cmd)}
	}
}

func (a *App) printRootHelp() {
	_, _ = fmt.Fprint(a.Stderr, `meshctl - MeshVPN control-plane admin CLI

Usage:
  meshctl [global flags] <command> [subcommand] [flags]

Commands:
  init              Initialize a new network root, keys, and chain
  pin               Pin the current trust chain locally and print the file to deploy to authorities
  backup            Create an encrypted backup of the operator state directory
  restore           Verify and restore an encrypted operator state backup
  key               Manage trust-chain and local signing keys (list, add, revoke, grant-res)
  authority         Manage endpoints, publish the list, or export and rotate authority secrets
  profile           Manage transport profiles (add)
  node              Manage network nodes (add)
  user              Manage users (add)
  device            Manage user devices (add, revoke, invite)
  res               Manage external subscription resources and seats (import, list, assign, release, status)
  bundle            Export offline NetworkBundle (export)
  sub               Export third-party subscription (export)
  sync              Synchronize local ops and chain AUMs with authorities (push)
  status            Show local state and query authority health
  doctor            Check local authority list, config, and secret base paths
  version           Print version information

Global flags:
  --state-dir <dir>         State directory (default $XDG_CONFIG_HOME/meshctl or $MESHCTL_STATE_DIR)
  --passphrase-file <path>  File containing keyring encryption passphrase (or $MESHCTL_PASSPHRASE)
  --no-passphrase           Do not use a passphrase (init stores keys unencrypted, mode 0600)
  --admin-key <key-id>      Admin key_id hex to sign operations with
  --authority <url>         Authority HTTPS URL (repeatable; optional |signkey=<hex> or |nodeid=<hex>)
  --offline                 Operate offline without contacting authorities
  --json                    Emit JSON output
`)
}

func (a *App) writeJSON(v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(a.Stdout, string(b))
	return err
}

func parseSubFlags(fs *flag.FlagSet, stderr io.Writer, args []string) (handledHelp bool, err error) {
	fs.SetOutput(stderr)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return true, nil
		}
		return false, &exitCodeError{code: 2, msg: err.Error()}
	}
	return false, nil
}

func (a *App) cmdInit(ctx context.Context, g *globalOpts, args []string) error {
	fs := flag.NewFlagSet("meshctl init", flag.ContinueOnError)
	g.register(fs)
	name := fs.String("name", "meshvpn", "network name")
	overlayPrefix := fs.String("overlay-prefix", "100.64.0.0/10", "overlay network CIDR prefix")
	adminLabel := fs.String("admin-label", "admin", "label for initial admin key")
	recoveryCount := fs.Int("recovery", 0, "number of recovery keys to generate (0..10)")
	if help, err := parseSubFlags(fs, a.Stderr, args); err != nil || help {
		return err
	}

	dir, err := g.resolvedStateDir()
	if err != nil {
		return err
	}
	pass, err := g.resolvePassphrase()
	if err != nil {
		return err
	}

	ts := hlc.New(a.Now(), 0)
	res, err := InitNetwork(a.Rand, ts, *name, *overlayPrefix, *adminLabel, *recoveryCount)
	if err != nil {
		return err
	}
	defer zeroBytes(pass)
	defer zeroOwnerSecrets(res.Owner)
	defer zeroBytes(res.AdminKey.Seed)
	auths, err := g.resolvedAuthorities(nil)
	if err != nil {
		return err
	}
	for _, ep := range auths {
		warnUnpinnedAuthority(a.Stderr, ep)
	}

	// Use the lock's canonical spelling for rollback as well (e.g. state/.).
	dir = filepath.Clean(dir)
	unlock, createdDir, err := lockInitDirContext(ctx, dir)
	if err != nil {
		return err
	}
	defer unlock()

	ownerCheckPath := filepath.Join(dir, "owner.key")
	if _, err := os.Lstat(ownerCheckPath); err == nil {
		return fmt.Errorf("refusing to overwrite existing owner key %s: %w", ownerCheckPath, os.ErrExist)
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("check owner key: %w", err)
	}
	_, storeStatErr := os.Stat(filepath.Join(dir, "store"))
	storeExisted := storeStatErr == nil

	var (
		createdConfig bool
		createdStore  bool
		ownerPath     string
		adminPath     string
		localInitDone bool
	)
	defer func() {
		if localInitDone {
			return
		}
		if adminPath != "" {
			_ = os.Remove(adminPath)
			_ = os.Remove(filepath.Dir(adminPath))
		}
		if ownerPath != "" {
			_ = os.Remove(ownerPath)
		}
		if createdStore {
			_ = os.RemoveAll(filepath.Join(dir, "store"))
		}
		if createdConfig {
			_ = os.Remove(filepath.Join(dir, "config.json"))
		}
		if createdDir {
			entries, err := os.ReadDir(dir)
			if err != nil || len(entries) != 1 || entries[0].Name() != stateLockName {
				return
			}
			// Unlink under lock. Unix waiters must see the directory gone
			// before they wake up and check the inode. On Windows deletion
			// completes only after closing the delete-sharing init handle.
			if err := os.Remove(filepath.Join(dir, stateLockName)); err == nil {
				if runtime.GOOS == "windows" {
					unlock()
				}
				_ = os.Remove(dir)
			}
		}
	}()

	cfg := &Config{
		Version:       1,
		NetworkID:     hex.EncodeToString(res.NetworkID[:]),
		NetworkName:   *name,
		OverlayPrefix: *overlayPrefix,
		ActiveAdmin:   res.AdminKey.KeyID,
		Authorities:   auths,
		Authors: map[string]AuthorState{
			res.AdminKey.KeyID: {
				Incarnation: res.NetworkOp.Author.Incarnation,
				Seq:         res.NetworkOp.Seq,
				LastOpHash:  hex.EncodeToString(res.NetworkOpID[:]),
			},
		},
		LastHLC: ts.Uint64(),
	}
	w, err := CreateWorkspace(dir, cfg, a.Now, a.Rand)
	if err != nil {
		return err
	}
	createdConfig = true
	if !storeExisted {
		createdStore = true
	}

	if _, _, err := w.Store.AddAUM(res.GenesisAUM); err != nil {
		return err
	}
	if _, _, err := w.Store.AddAUM(res.AdminAUM); err != nil {
		return err
	}
	for _, raw := range res.ExtraAUMs {
		if _, _, err := w.Store.AddAUM(raw); err != nil {
			return err
		}
	}
	if _, _, err := w.Store.PutOp(res.NetworkOpRaw); err != nil {
		return err
	}

	ownerPath, err = SaveOwnerSecrets(dir, a.Rand, res.Owner, pass, a.Stderr)
	if err != nil {
		return err
	}
	adminPath, err = SaveAdminKey(dir, a.Rand, res.AdminKey, pass)
	if err != nil {
		return err
	}
	warnPlainAdminKey(a.Stderr, adminPath, pass)
	localInitDone = true
	unlock()

	var submittedTo string
	if !g.offline && len(auths) > 0 {
		adminPriv, err := res.AdminKey.PrivateKey()
		if err != nil {
			return err
		}
		client, err := NewAuthorityClient(ClientConfig{
			ClientKey:          &adminPriv,
			KnownAuthorityKeys: w.KnownAuthoritySignKeys(),
			RootCAs:            a.RootCAs,
		})
		if err != nil {
			return err
		}
		head, _ := w.Store.ChainHead()
		outcome, err := client.SubmitWithFailover(ctx, w, auths, res.NetworkID, head, res.NetworkOpRaw)
		if err != nil {
			return err
		}
		submittedTo = outcome.AuthorityURL
	}

	if g.jsonOut {
		return a.writeJSON(map[string]any{
			"network_id":     hex.EncodeToString(res.NetworkID[:]),
			"network_name":   *name,
			"overlay_prefix": *overlayPrefix,
			"root_key_id":    hex.EncodeToString(res.RootKeyID[:]),
			"admin_key_id":   res.AdminKey.KeyID,
			"owner_key_file": ownerPath,
			"admin_key_file": adminPath,
			"network_op":     hex.EncodeToString(res.NetworkOpID[:]),
			"submitted_to":   submittedTo,
		})
	}
	_, _ = fmt.Fprintf(a.Stdout, "Initialized network %q\n", *name)
	_, _ = fmt.Fprintf(a.Stdout, "  network_id:     %x\n", res.NetworkID[:])
	_, _ = fmt.Fprintf(a.Stdout, "  root_key_id:    %x\n", res.RootKeyID[:])
	_, _ = fmt.Fprintf(a.Stdout, "  admin_key_id:   %s\n", res.AdminKey.KeyID)
	_, _ = fmt.Fprintf(a.Stdout, "  owner_key_file: %s\n", ownerPath)
	_, _ = fmt.Fprintf(a.Stdout, "  admin_key_file: %s\n", adminPath)
	_, _ = fmt.Fprintf(a.Stdout, "  network_op:     %x\n", res.NetworkOpID[:])
	if submittedTo != "" {
		_, _ = fmt.Fprintf(a.Stdout, "  submitted_to:   %s\n", submittedTo)
	}
	return nil
}

func (a *App) cmdKey(ctx context.Context, g *globalOpts, args []string) error {
	if len(args) == 0 {
		return &exitCodeError{code: 2, msg: "usage: meshctl key <list|add|revoke|grant-res> [flags]"}
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "list":
		return a.cmdKeyList(ctx, g, rest)
	case "add":
		return a.cmdKeyAdd(ctx, g, rest)
	case "revoke":
		return a.cmdKeyRevoke(ctx, g, rest)
	case "grant-res":
		return a.cmdKeyGrantRes(ctx, g, rest)
	case "-h", "--help", "help":
		_, _ = fmt.Fprint(a.Stderr, `Usage: meshctl key <list|add|revoke|grant-res> [flags]

Existing networks initialized before resource scopes (res:write, res:lease, res:policy)
can grant them using the root key in either of two ways, followed by 'meshctl sync push':
  1. Update an existing admin key in place:  meshctl key grant-res [--id <key-id>]
  2. Add a new admin key with full scopes:   meshctl key add --set-active
`)
		return nil
	default:
		return &exitCodeError{code: 2, msg: fmt.Sprintf("unknown key subcommand %q", sub)}
	}
}

func (a *App) cmdKeyList(ctx context.Context, g *globalOpts, args []string) error {
	fs := flag.NewFlagSet("meshctl key list", flag.ContinueOnError)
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
	ch, err := w.Chain()
	if err != nil {
		return err
	}
	head, ok := ch.Head()
	if !ok {
		return errors.New("chain has no head")
	}
	st, ok := ch.State(head)
	if !ok {
		return errors.New("missing chain state")
	}
	localIDs, err := ListAdminKeys(dir)
	if err != nil {
		return err
	}
	localSet := map[string]bool{}
	for _, id := range localIDs {
		localSet[id] = true
	}

	type keyView struct {
		KeyID        string   `json:"key_id"`
		Role         uint8    `json:"role"`
		Weight       uint16   `json:"weight"`
		Scopes       []string `json:"scopes"`
		Label        string   `json:"label,omitempty"`
		LocalPrivate bool     `json:"local_private"`
		ActiveAdmin  bool     `json:"active_admin"`
	}
	cs := st.ChainState()
	views := make([]keyView, 0, len(cs.Keys))
	for _, k := range cs.Keys {
		kid := k.ID()
		kidHex := hex.EncodeToString(kid[:])
		views = append(views, keyView{
			KeyID:        kidHex,
			Role:         k.Role,
			Weight:       k.Weight,
			Scopes:       k.Scopes,
			Label:        k.Label,
			LocalPrivate: localSet[kidHex],
			ActiveAdmin:  kidHex == w.Config.ActiveAdmin,
		})
	}
	if g.jsonOut {
		return a.writeJSON(views)
	}
	for _, v := range views {
		mark := ""
		if v.ActiveAdmin {
			mark = " (active)"
		}
		_, _ = fmt.Fprintf(a.Stdout, "%s  role=%d weight=%d local=%v scopes=%s label=%q%s\n",
			v.KeyID, v.Role, v.Weight, v.LocalPrivate, strings.Join(v.Scopes, ","), v.Label, mark)
	}
	return nil
}

func (a *App) cmdKeyAdd(ctx context.Context, g *globalOpts, args []string) error {
	fs := flag.NewFlagSet("meshctl key add", flag.ContinueOnError)
	g.register(fs)
	roleStr := fs.String("role", "admin", "key role: admin, service, or root")
	label := fs.String("label", "", "human label for the key")
	weight := fs.Uint("weight", 10, "key weight")
	scopesStr := fs.String("scopes", strings.Join(DefaultAdminScopes, ","), "comma-separated scopes")
	pubHex := fs.String("public-key", "", "existing 64-hex Ed25519 public key (omit to generate local key)")
	authIssuer := fs.Bool("authority-issuer", false, "shortcut for authority issuer key (role=service, weight=0, scopes=awg:lease,bundle:issue)")
	rootShortcut := fs.Bool("root", false, "shortcut for a new root key (role=root, weight=100, scopes=bundle:issue,chain:*); "+
		"rotate the root key by adding one of these and then running 'meshctl key revoke' on the old root once the new one is distributed "+
		"(CONTROL_PLANE.md §3: public keys rotate via AddKey + RemoveKey, never UpdateKey). "+
		"WARNING: chain-mutating commands (key add/revoke, grant-res) always sign with this workspace's owner.key; "+
		"once the old root is revoked there is no CLI path yet to sign with the new root's own saved key material instead, "+
		"so this workspace cannot make any further chain mutation until that tooling exists (CONTROL_PLANE.md §7)")
	setActive := fs.Bool("set-active", false, "set newly generated admin key as active_admin")
	if help, err := parseSubFlags(fs, a.Stderr, args); err != nil || help {
		return err
	}
	if *weight > 65535 {
		return errors.New("weight exceeds uint16")
	}
	if *pubHex != "" && *setActive {
		return &exitCodeError{code: 2, msg: "key add: --set-active cannot be used with --public-key (no local private key file)"}
	}
	if *authIssuer && *rootShortcut {
		return &exitCodeError{code: 2, msg: "key add: --authority-issuer and --root are mutually exclusive"}
	}

	var role uint8
	var scopes []string
	wVal := uint16(*weight)
	switch {
	case *authIssuer:
		role = chain.RoleService
		wVal = 0
		scopes = slices.Clone(AuthorityIssuerScopes)
	case *rootShortcut:
		role = chain.RoleRoot
		wVal = 100
		scopes = slices.Clone(DefaultRootScopes)
	default:
		switch strings.ToLower(*roleStr) {
		case "admin":
			role = chain.RoleAdmin
		case "service":
			role = chain.RoleService
		case "root":
			role = chain.RoleRoot
		default:
			return fmt.Errorf("unsupported role %q (expected admin, service, or root)", *roleStr)
		}
		if *scopesStr != "" {
			for _, s := range strings.Split(*scopesStr, ",") {
				s = strings.TrimSpace(s)
				if s != "" {
					scopes = append(scopes, s)
				}
			}
		}
		if role == chain.RoleRoot && !*rootShortcut && !slices.Contains(scopes, "chain:*") {
			return &exitCodeError{code: 2, msg: "key add: --role root without the chain:* scope cannot act as root " +
				"(pass --scopes including chain:*, or use --root for the standard root shortcut)"}
		}
	}
	if role == chain.RoleRoot && *setActive {
		return &exitCodeError{code: 2, msg: "key add: --set-active cannot be used with a root key (active_admin selects the op-level admin signer, not root)"}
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
	owner, err := LoadOwnerSecrets(dir, pass, a.Stderr)
	if err != nil {
		return err
	}
	defer zeroOwnerSecrets(owner)
	rootPriv, err := owner.RootKey()
	if err != nil {
		return err
	}
	ch, err := w.Chain()
	if err != nil {
		return err
	}

	var pubBytes []byte
	var generatedRec *AdminKeyRecord
	if *pubHex != "" {
		pubBytes, err = decodeHexLen(*pubHex, crypto.PublicKeySize)
		if err != nil {
			return fmt.Errorf("public-key: %w", err)
		}
		if err := crypto.ValidatePublicKey(pubBytes); err != nil {
			return fmt.Errorf("public-key not admissible: %w", err)
		}
	} else {
		priv, kid, err := GenerateEd25519Key(a.Rand)
		if err != nil {
			return err
		}
		pk := priv.Public()
		pubBytes = bytes.Clone(pk[:])
		sortedScopes := normalizeStringSet(scopes)
		if sortedScopes == nil {
			sortedScopes = []string{}
		}
		generatedRec = &AdminKeyRecord{
			Version: 1,
			KeyID:   hex.EncodeToString(kid[:]),
			Role:    role,
			Weight:  wVal,
			Scopes:  sortedScopes,
			Label:   *label,
			Public:  pubBytes,
			Seed:    priv.Seed(),
		}
	}

	ts := w.HLC.Now()
	aumRaw, aumHash, err := BuildAddKeyAUM(ch, rootPriv, &chain.KeyDef{
		Type:   chain.KeyTypeEd25519,
		Public: pubBytes,
		Role:   role,
		Weight: wVal,
		Scopes: scopes,
		Label:  *label,
	}, ts)
	if err != nil {
		return err
	}

	var keyFile string
	if generatedRec != nil {
		defer zeroBytes(generatedRec.Seed)
		keyFile, err = SaveAdminKey(dir, a.Rand, generatedRec, pass)
		if err != nil {
			return err
		}
		warnPlainAdminKey(a.Stderr, keyFile, pass)
	}
	if _, _, err := w.Store.AddAUM(aumRaw); err != nil {
		if keyFile != "" {
			_ = os.Remove(keyFile)
		}
		return err
	}
	w.Config.LastHLC = ts.Uint64()
	if generatedRec != nil && *setActive {
		w.Config.ActiveAdmin = generatedRec.KeyID
	}
	if err := w.SaveConfig(); err != nil {
		return err
	}

	kid := chain.KeyIDOf(chain.KeyTypeEd25519, pubBytes)
	if g.jsonOut {
		return a.writeJSON(map[string]any{
			"key_id":   hex.EncodeToString(kid[:]),
			"aum_hash": hex.EncodeToString(aumHash[:]),
			"key_file": keyFile,
		})
	}
	_, _ = fmt.Fprintf(a.Stdout, "Added key %x (aum %x)\n", kid[:], aumHash[:])
	if keyFile != "" {
		_, _ = fmt.Fprintf(a.Stdout, "  key_file: %s\n", keyFile)
	}
	return nil
}

func (a *App) cmdKeyRevoke(ctx context.Context, g *globalOpts, args []string) error {
	fs := flag.NewFlagSet("meshctl key revoke", flag.ContinueOnError)
	g.register(fs)
	idHex := fs.String("id", "", "64-hex key_id to revoke")
	modeStr := fs.String("mode", "forward", "revocation mode: forward or full")
	if help, err := parseSubFlags(fs, a.Stderr, args); err != nil || help {
		return err
	}
	targetIDHex, err := singleIDFlagOrArg("key revoke", "--id", *idHex, fs.Args())
	if err != nil {
		return err
	}
	kidBytes, err := decodeHexLen(targetIDHex, 32)
	if err != nil {
		return &exitCodeError{code: 2, msg: fmt.Sprintf("key revoke: id: %v", err)}
	}
	var mode chain.RevokeMode
	switch strings.ToLower(*modeStr) {
	case "forward":
		mode = chain.RevokeForward
	case "full":
		mode = chain.RevokeFull
	default:
		return fmt.Errorf("invalid mode %q (expected forward or full)", *modeStr)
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
	owner, err := LoadOwnerSecrets(dir, pass, a.Stderr)
	if err != nil {
		return err
	}
	defer zeroOwnerSecrets(owner)
	rootPriv, err := owner.RootKey()
	if err != nil {
		return err
	}
	ch, err := w.Chain()
	if err != nil {
		return err
	}
	ts := w.HLC.Now()
	aumRaw, aumHash, err := BuildRemoveKeyAUM(ch, rootPriv, chain.KeyID(kidBytes), mode, ts)
	if err != nil {
		return err
	}
	if _, _, err := w.Store.AddAUM(aumRaw); err != nil {
		return err
	}
	w.Config.LastHLC = ts.Uint64()
	if err := w.SaveConfig(); err != nil {
		return err
	}
	kidHex := hex.EncodeToString(kidBytes)
	if strings.EqualFold(kidHex, w.Config.ActiveAdmin) {
		_, _ = fmt.Fprintf(a.Stderr, "WARNING: revoked key %s is configured as active_admin; run 'meshctl key add --set-active' or pass --admin-key for future ops\n", kidHex)
	}
	if g.jsonOut {
		return a.writeJSON(map[string]any{
			"key_id":   kidHex,
			"mode":     *modeStr,
			"aum_hash": hex.EncodeToString(aumHash[:]),
		})
	}
	_, _ = fmt.Fprintf(a.Stdout, "Revoked key %s (mode=%s, aum %x)\n", kidHex, *modeStr, aumHash[:])
	return nil
}

func (a *App) cmdKeyGrantRes(ctx context.Context, g *globalOpts, args []string) error {
	fs := flag.NewFlagSet("meshctl key grant-res", flag.ContinueOnError)
	g.register(fs)
	idHex := fs.String("id", "", "64-hex key_id to grant res:write, res:lease, res:policy (defaults to active_admin)")
	fs.Usage = func() {
		_, _ = fmt.Fprintln(a.Stderr, "Usage: meshctl key grant-res [--id <64-hex>]")
		_, _ = fmt.Fprintln(a.Stderr, "Signs an UpdateKey AUM with the root key to grant res:write, res:lease, and res:policy to an active key.")
		_, _ = fmt.Fprintln(a.Stderr, "Run 'meshctl sync push' afterward to distribute the updated chain to authorities.")
		fs.PrintDefaults()
	}
	if help, err := parseSubFlags(fs, a.Stderr, args); err != nil || help {
		return err
	}
	if *idHex != "" && fs.NArg() > 0 {
		return &exitCodeError{code: 2, msg: "key grant-res: unexpected positional argument(s) with --id"}
	}
	if fs.NArg() > 1 {
		return &exitCodeError{code: 2, msg: "key grant-res: expected at most one key_id"}
	}
	if *idHex == "" && fs.NArg() == 1 {
		*idHex = fs.Arg(0)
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
	targetHex := *idHex
	if targetHex == "" {
		targetHex = w.Config.ActiveAdmin
	}
	kidBytes, err := decodeHexLen(targetHex, 32)
	if err != nil {
		return fmt.Errorf("id: %w", err)
	}
	targetID := chain.KeyID(kidBytes)

	owner, err := LoadOwnerSecrets(dir, pass, a.Stderr)
	if err != nil {
		return err
	}
	defer zeroOwnerSecrets(owner)
	rootPriv, err := owner.RootKey()
	if err != nil {
		return err
	}
	ch, err := w.Chain()
	if err != nil {
		return err
	}
	head, ok := ch.Head()
	if !ok {
		return errors.New("chain has no Genesis")
	}
	st, ok := ch.State(head)
	if !ok {
		return errors.New("missing chain state")
	}
	kd, ok := st.Key(targetID)
	if !ok {
		return fmt.Errorf("key %x is not active at chain head", targetID[:])
	}

	newScopes := normalizeStringSet(append(slices.Clone(kd.Scopes), ResourceAdminScopes...))
	ts := w.HLC.Now()
	aumRaw, aumHash, err := BuildUpdateKeyAUM(ch, rootPriv, targetID, kd.Weight, newScopes, ts)
	if err != nil {
		return err
	}
	if _, _, err := w.Store.AddAUM(aumRaw); err != nil {
		return err
	}
	w.Config.LastHLC = ts.Uint64()
	if err := w.SaveConfig(); err != nil {
		return err
	}

	// Best-effort update of the local key record's cached scope list.
	kidHex := hex.EncodeToString(targetID[:])
	if rec, err := LoadAdminKey(dir, kidHex, pass, a.Stderr); err == nil {
		defer zeroBytes(rec.Seed)
		rec.Scopes = newScopes
		if _, saveErr := saveAdminKeyOverwrite(dir, a.Rand, rec, pass); saveErr != nil {
			_, _ = fmt.Fprintf(a.Stderr, "WARNING: chain AUM applied, but failed to update local key record %s: %v\n", kidHex, saveErr)
		}
	}

	if g.jsonOut {
		return a.writeJSON(map[string]any{
			"key_id":   kidHex,
			"aum_hash": hex.EncodeToString(aumHash[:]),
			"scopes":   newScopes,
		})
	}
	_, _ = fmt.Fprintf(a.Stdout, "Granted resource scopes to key %s (aum %x)\n", kidHex, aumHash[:])
	_, _ = fmt.Fprintf(a.Stdout, "  scopes: %s\n", strings.Join(newScopes, ","))
	return nil
}

func (a *App) cmdAuthority(ctx context.Context, g *globalOpts, args []string) error {
	if len(args) == 0 {
		return &exitCodeError{code: 2, msg: "usage: meshctl authority <list|add|remove|publish|secrets> [flags]"}
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "-h", "--help", "help":
		_, _ = fmt.Fprintln(a.Stderr, "Usage: meshctl authority <list|add|remove|publish|secrets> [flags]")
		return nil
	case "publish":
		return a.cmdAuthorityPublish(ctx, g, rest)
	case "secrets":
		return a.cmdAuthoritySecrets(ctx, g, rest)
	case "list":
		fs := flag.NewFlagSet("meshctl authority list", flag.ContinueOnError)
		g.register(fs)
		if help, err := parseSubFlags(fs, a.Stderr, rest); err != nil || help {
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
		redacted := make([]AuthorityEndpoint, len(w.Config.Authorities))
		for i, ep := range w.Config.Authorities {
			redacted[i] = ep.Redacted()
		}
		if g.jsonOut {
			return a.writeJSON(redacted)
		}
		for _, ep := range redacted {
			_, _ = fmt.Fprintf(a.Stdout, "%s  sign_key=%s node_id=%s\n", ep.URL, ep.SignKey, ep.NodeID)
		}
		return nil
	case "add":
		fs := flag.NewFlagSet("meshctl authority add", flag.ContinueOnError)
		g.register(fs)
		urlStr := fs.String("url", "", "authority HTTPS URL (e.g. https://192.0.2.1:8443 or https://192.0.2.1:8443/<secret-path>)")
		signKeyHex := fs.String("sign-key", "", "pinned 64-hex Ed25519 Node.sign_key")
		nodeIDHex := fs.String("node-id", "", "pinned 64-hex node_id")
		webPKI := fs.Bool("webpki", false, "mark URL as CA-verified WebPKI TLS (used in invites and AuthorityList)")
		if help, err := parseSubFlags(fs, a.Stderr, rest); err != nil || help {
			return err
		}
		// The flag package stops at the first positional, so any flag written
		// after the URL would be silently ignored. Refuse it instead.
		if fs.NArg() > 1 || (fs.NArg() == 1 && *urlStr != "") {
			return &exitCodeError{code: 2, msg: "authority add: unexpected argument(s); put flags before the URL"}
		}
		if *urlStr == "" && fs.NArg() > 0 {
			*urlStr = fs.Arg(0)
		}
		if strings.TrimSpace(*urlStr) == "" {
			return &exitCodeError{code: 2, msg: "authority add: --url <https://host[:port][/path]> is required"}
		}
		ep, err := parseAuthorityEndpoint(*urlStr)
		if err != nil {
			return err
		}
		if *signKeyHex != "" {
			if _, err := decodeHexLen(*signKeyHex, 32); err != nil {
				return fmt.Errorf("sign-key: %w", err)
			}
			ep.SignKey = strings.ToLower(*signKeyHex)
		}
		if *nodeIDHex != "" {
			if _, err := decodeHexLen(*nodeIDHex, 32); err != nil {
				return fmt.Errorf("node-id: %w", err)
			}
			ep.NodeID = strings.ToLower(*nodeIDHex)
		}
		if *webPKI {
			ep.WebPKI = true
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
		replaced := false
		for i, existing := range w.Config.Authorities {
			if existing.URL == ep.URL {
				w.Config.Authorities[i] = ep
				replaced = true
				break
			}
		}
		if !replaced {
			w.Config.Authorities = append(w.Config.Authorities, ep)
		}
		if err := w.SaveConfig(); err != nil {
			return err
		}
		warnUnpinnedAuthority(a.Stderr, ep)
		if g.jsonOut {
			return a.writeJSON(ep.Redacted())
		}
		_, _ = fmt.Fprintf(a.Stdout, "Configured authority %s\n", authurl.Redact(ep.URL))
		return nil
	case "remove":
		fs := flag.NewFlagSet("meshctl authority remove", flag.ContinueOnError)
		g.register(fs)
		urlStr := fs.String("url", "", "authority HTTPS URL to remove")
		if help, err := parseSubFlags(fs, a.Stderr, rest); err != nil || help {
			return err
		}
		if fs.NArg() > 1 || (fs.NArg() == 1 && *urlStr != "") {
			return &exitCodeError{code: 2, msg: "authority remove: unexpected argument(s); put flags before the URL"}
		}
		if *urlStr == "" && fs.NArg() > 0 {
			*urlStr = fs.Arg(0)
		}
		if *urlStr == "" {
			return errors.New("url is required")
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
		var kept []AuthorityEndpoint
		for _, ep := range w.Config.Authorities {
			if ep.URL != *urlStr {
				kept = append(kept, ep)
			}
		}
		if len(kept) == len(w.Config.Authorities) {
			return fmt.Errorf("no configured authority with URL %s", authurl.Redact(*urlStr))
		}
		w.Config.Authorities = kept
		if err := w.SaveConfig(); err != nil {
			return err
		}
		_, _ = fmt.Fprintf(a.Stdout, "Removed authority %s\n", authurl.Redact(*urlStr))
		return nil
	default:
		return &exitCodeError{code: 2, msg: fmt.Sprintf("unknown authority subcommand %q", sub)}
	}
}

func (a *App) cmdAuthorityPublish(ctx context.Context, g *globalOpts, args []string) error {
	fs := flag.NewFlagSet("meshctl authority publish", flag.ContinueOnError)
	g.register(fs)
	fs.Usage = func() {
		_, _ = fmt.Fprintln(a.Stderr, "Usage: meshctl authority publish [flags]")
		_, _ = fmt.Fprintln(a.Stderr, "Builds, signs, and publishes an AuthorityList op (entity 12, ADR-0042) from configured authorities.")
		fs.PrintDefaults()
	}
	if help, err := parseSubFlags(fs, a.Stderr, args); err != nil || help {
		return err
	}
	if fs.NArg() > 0 {
		return &exitCodeError{code: 2, msg: "authority publish: unexpected positional argument(s)"}
	}

	dir, err := g.resolvedStateDir()
	if err != nil {
		return err
	}
	pass, release, err := g.lockForSigning(ctx, dir)
	if err != nil {
		return err
	}
	defer release()

	w, err := OpenWorkspace(dir, a.Now, a.Rand)
	if err != nil {
		return err
	}
	netID, err := w.NetworkID()
	if err != nil {
		return err
	}
	_, _, _, st, err := w.EvalAtNow()
	if err != nil {
		return err
	}
	auths, err := g.resolvedAuthorities(w.Config)
	if err != nil {
		return err
	}
	entries, err := BuildAuthorityListEntries(auths, st)
	if err != nil {
		return err
	}
	body, err := BuildAuthorityListBody(netID, entries)
	if err != nil {
		return err
	}
	warnAuthorityURLPaths(a.Stderr, entries)

	if err := a.signAndSubmit(ctx, g, pass, body, nil, map[string]any{
		"entity":  "authority_list",
		"entries": redactedEntrySummaries(entries),
	}); err != nil {
		return err
	}
	if !g.jsonOut {
		_, _ = fmt.Fprintf(a.Stdout, "  entries: %d (%d URLs)\n", len(entries), countEntryURLs(entries))
	}
	return nil
}

type exportedAuthoritySecrets struct {
	GRotatedAt          uint64 `json:"g_rotated_at_unix,omitempty"`
	GGrace              uint64 `json:"g_grace_sec,omitempty"`
	PrevCredSecretHex   string `json:"prev_cred_secret_hex,omitempty"`
	PrevSubSecretHex    string `json:"prev_sub_secret_hex,omitempty"`
	PrevExtsubSecretHex string `json:"prev_extsub_secret_hex,omitempty"`
	Version             uint8  `json:"version"`
	NetworkID           string `json:"network_id"`
	SecretGen           uint64 `json:"secret_gen"`
	CredSecretHex       string `json:"cred_secret_hex"`
	PseudoSecretHex     string `json:"pseudo_secret_hex"`
	SubSecretHex        string `json:"sub_secret_hex"`
	ExtsubSecretHex     string `json:"extsub_secret_hex"`
}

// String redacts all secret fields.
func (s exportedAuthoritySecrets) String() string {
	return fmt.Sprintf("exportedAuthoritySecrets{network=%s gen=%d [REDACTED]}", s.NetworkID, s.SecretGen)
}

// GoString redacts all secret fields.
func (s exportedAuthoritySecrets) GoString() string { return s.String() }

func (a *App) cmdAuthoritySecrets(ctx context.Context, g *globalOpts, args []string) error {
	if len(args) > 0 && args[0] == "rotate" {
		return a.cmdRotateSecrets(ctx, g, args[1:])
	}
	const usage = "meshctl authority secrets export --out FILE [--secret-gen G] [--drop-prev-extsub]\n       meshctl authority secrets rotate [--grace-sec SECONDS] [--secret-gen N] [--force]"
	if len(args) == 0 || args[0] != "export" {
		if len(args) > 0 && (args[0] == "-h" || args[0] == "--help" || args[0] == "help") {
			_, _ = fmt.Fprintln(a.Stderr, "Usage: "+usage)
			return nil
		}
		return &exitCodeError{code: 2, msg: "usage: " + usage}
	}
	fs := flag.NewFlagSet("meshctl authority secrets export", flag.ContinueOnError)
	g.register(fs)
	outPath := fs.String("out", "", "output file path (required; written with mode 0600)")
	secretGen := fs.Uint64("secret-gen", 0, "override the local secret generation for this file")
	dropPrevExtsub := fs.Bool("drop-prev-extsub", false, "omit the previous external subscription key only after sync confirms no sources or seat profiles need it")
	if help, err := parseSubFlags(fs, a.Stderr, args[1:]); err != nil || help {
		return err
	}
	if fs.NArg() > 0 {
		return &exitCodeError{code: 2, msg: "authority secrets export: unexpected positional argument(s)"}
	}
	if strings.TrimSpace(*outPath) == "" {
		return errors.New("--out FILE is required (authority secrets are never printed to stdout)")
	}
	if *secretGen > math.MaxInt64 {
		return errors.New("secret-gen exceeds 2^63-1")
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

	unlock, err := lockStateDirContext(ctx, dir, false)
	if err != nil {
		return err
	}
	defer unlock()

	w, err := OpenWorkspace(dir, a.Now, a.Rand)
	if err != nil {
		return err
	}
	netID, err := w.NetworkID()
	if err != nil {
		return err
	}
	owner, err := LoadOwnerSecrets(dir, pass, a.Stderr)
	if err != nil {
		return err
	}
	defer zeroOwnerSecrets(owner)
	if owner.NetworkID != hex.EncodeToString(netID[:]) {
		return errors.New("owner key belongs to a different network")
	}

	if !visitedFlags(fs)["secret-gen"] {
		*secretGen = w.Config.Rotation.SecretGen
	}
	credSec, err := creds.CredSecret(owner.MasterSecret, netID[:], *secretGen)
	if err != nil {
		return fmt.Errorf("derive cred_secret: %w", err)
	}
	defer zeroBytes(credSec)

	pseudoSec, err := creds.PseudoSecret(owner.MasterSecret, netID[:])
	if err != nil {
		return fmt.Errorf("derive pseudo_secret: %w", err)
	}
	defer zeroBytes(pseudoSec)

	subSec, err := creds.SubSecret(owner.MasterSecret, netID[:], *secretGen)
	if err != nil {
		return fmt.Errorf("derive sub_secret: %w", err)
	}
	defer zeroBytes(subSec)

	extsubSec, err := extsub.Secret(owner.MasterSecret, netID[:], *secretGen)
	if err != nil {
		return fmt.Errorf("derive extsub_secret: %w", err)
	}
	defer zeroBytes(extsubSec)

	doc := exportedAuthoritySecrets{
		Version:         1,
		NetworkID:       hex.EncodeToString(netID[:]),
		SecretGen:       *secretGen,
		CredSecretHex:   hex.EncodeToString(credSec),
		PseudoSecretHex: hex.EncodeToString(pseudoSec),
		SubSecretHex:    hex.EncodeToString(subSec),
		ExtsubSecretHex: hex.EncodeToString(extsubSec),
	}
	if err := doc.addRotation(w, owner.MasterSecret, netID[:], *dropPrevExtsub); err != nil {
		return err
	}
	payload, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	payload = append(payload, '\n')
	defer zeroBytes(payload)
	if err := writeFile0600Exclusive(*outPath, payload); err != nil {
		return err
	}

	if *dropPrevExtsub && doc.SecretGen > 0 {
		_, _ = fmt.Fprintf(a.Stderr, "WARNING: --drop-prev-extsub omitted the generation %d external subscription key. Sync and verify no sources or seat profiles still need it before installing this file.\n", doc.SecretGen-1)
	}
	if g.jsonOut {
		return a.writeJSON(map[string]any{
			"network_id": doc.NetworkID,
			"secret_gen": doc.SecretGen,
			"file":       *outPath,
		})
	}
	_, _ = fmt.Fprintf(a.Stdout, "Exported authority secrets (gen=%d) to %s (mode 0600)\n", doc.SecretGen, *outPath)
	return nil
}

func (a *App) cmdSync(ctx context.Context, g *globalOpts, args []string) error {
	if len(args) == 0 || args[0] != "push" {
		if len(args) > 0 && (args[0] == "-h" || args[0] == "--help" || args[0] == "help") {
			_, _ = fmt.Fprintln(a.Stderr, "Usage: meshctl sync push [flags]")
			return nil
		}
		return &exitCodeError{code: 2, msg: "usage: meshctl sync push [flags]"}
	}
	fs := flag.NewFlagSet("meshctl sync push", flag.ContinueOnError)
	g.register(fs)
	if help, err := parseSubFlags(fs, a.Stderr, args[1:]); err != nil || help {
		return err
	}
	if g.offline {
		return errors.New("sync push cannot run with --offline")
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

	unlock, err := lockStateDirContext(ctx, dir, false)
	if err != nil {
		return err
	}
	defer unlock()

	w, err := OpenWorkspace(dir, a.Now, a.Rand)
	if err != nil {
		return err
	}
	auths, err := g.resolvedAuthorities(w.Config)
	if err != nil {
		return err
	}
	if len(auths) == 0 {
		return errors.New("no authorities configured (run 'meshctl authority add' first)")
	}
	adminRec, err := w.ResolveAdminKey(g.adminKey, pass, a.Stderr)
	if err != nil {
		return err
	}
	defer zeroBytes(adminRec.Seed)
	adminPriv, err := adminRec.PrivateKey()
	if err != nil {
		return err
	}
	client, err := NewAuthorityClient(ClientConfig{
		ClientKey:          &adminPriv,
		KnownAuthorityKeys: w.KnownAuthoritySignKeys(),
		RootCAs:            a.RootCAs,
	})
	if err != nil {
		return err
	}

	netID, _ := w.NetworkID()
	unlock()
	results, pushErr := client.PushToAuthorities(ctx, w, auths)
	if g.jsonOut {
		if err := a.writeJSON(map[string]any{
			"network_id":  hex.EncodeToString(netID[:]),
			"authorities": results,
			"ok":          pushErr == nil,
		}); err != nil {
			return err
		}
	} else {
		for _, r := range results {
			switch {
			case r.Error != "":
				_, _ = fmt.Fprintf(a.Stdout, "  %s  status=ERROR err=%s\n", r.URL, r.Error)
			case r.UpToDate:
				_, _ = fmt.Fprintf(a.Stdout, "  %s  status=up_to_date\n", r.URL)
			default:
				_, _ = fmt.Fprintf(a.Stdout, "  %s  status=OK aums=%d accepted=%d stored=%d duplicate=%d\n",
					r.URL, r.AUMsSent, r.Accepted, r.Stored, r.Duplicate)
			}
		}
	}
	if pushErr != nil {
		return &exitCodeError{code: 1, msg: pushErr.Error()}
	}
	return nil
}

func (a *App) cmdProfile(ctx context.Context, g *globalOpts, args []string) error {
	if len(args) == 0 || args[0] != "add" {
		if len(args) > 0 && (args[0] == "-h" || args[0] == "--help" || args[0] == "help") {
			_, _ = fmt.Fprintln(a.Stderr, "Usage: meshctl profile add --id <name> --protocol <proto> [--param k=v ...] [--params-json <json>]")
			return nil
		}
		return &exitCodeError{code: 2, msg: "usage: meshctl profile add [flags]"}
	}
	fs := flag.NewFlagSet("meshctl profile add", flag.ContinueOnError)
	g.register(fs)
	idStr := fs.String("id", "", "profile identifier (1..32 bytes)")
	proto := fs.String("protocol", "", "transport protocol: vless, hysteria2, awg or trojan")
	var paramFlags stringSliceFlag
	fs.Var(&paramFlags, "param", "parameter key=value (repeatable; uint -> uint64, hex:... -> bytes, str:... or anything else -> text); keys per spec/bundle/README.md §4.2.2")
	paramsJSON := fs.String("params-json", "", "JSON object of transport parameters")
	if help, err := parseSubFlags(fs, a.Stderr, args[1:]); err != nil || help {
		return err
	}

	var params map[string]any
	if *paramsJSON != "" {
		var err error
		params, err = parseParamsJSON(*paramsJSON)
		if err != nil {
			return err
		}
	}
	if len(paramFlags) > 0 {
		if params == nil {
			params = map[string]any{}
		}
		for _, kv := range paramFlags {
			k, v, err := parseParamKV(kv)
			if err != nil {
				return err
			}
			params[k] = v
		}
	}

	if err := ValidateProfileParams(*proto, params); err != nil {
		return &exitCodeError{code: 2, msg: "profile add: " + err.Error()}
	}
	body, err := BuildProfilePutBody([]byte(*idStr), *proto, params)
	if err != nil {
		return err
	}
	dir, err := g.resolvedStateDir()
	if err != nil {
		return err
	}
	pass, release, err := g.lockForSigning(ctx, dir)
	if err != nil {
		return err
	}
	defer release()

	return a.signAndSubmit(ctx, g, pass, body, nil, map[string]any{
		"entity":     "profile",
		"profile_id": *idStr,
		"protocol":   *proto,
	})
}

func (a *App) cmdNode(ctx context.Context, g *globalOpts, args []string) error {
	if len(args) == 0 {
		return &exitCodeError{code: 2, msg: "usage: meshctl node <add|revoke> [flags]"}
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "add":
		return a.cmdNodeAdd(ctx, g, rest)
	case "revoke":
		return a.cmdNodeRevoke(ctx, g, rest)
	case "-h", "--help", "help":
		_, _ = fmt.Fprintln(a.Stderr, "Usage: meshctl node <add|revoke> [flags]")
		return nil
	default:
		return &exitCodeError{code: 2, msg: fmt.Sprintf("unknown node subcommand %q", sub)}
	}
}

func (a *App) cmdNodeAdd(ctx context.Context, g *globalOpts, args []string) error {
	if len(args) > 0 && (args[0] == "-h" || args[0] == "--help" || args[0] == "help") {
		_, _ = fmt.Fprintln(a.Stderr, "Usage: meshctl node add --sign-key <hex> --box-key <hex> [flags]")
		return nil
	}
	fs := flag.NewFlagSet("meshctl node add", flag.ContinueOnError)
	g.register(fs)
	idHex := fs.String("id", "", "optional node_id hex (derived from sign-key via ADR-0019 if omitted)")
	signKeyHex := fs.String("sign-key", "", "node Ed25519 sign_key (64 hex chars)")
	boxKeyHex := fs.String("box-key", "", "node X25519 box_key (64 hex chars)")
	var rolesFlag, tagsFlag, endpointsFlag, shortIDsFlag, awgObfsFlag, depsFlag stringSliceFlag
	fs.Var(&rolesFlag, "role", "node role: entry, exit, relay, authority (repeatable or comma-separated)")
	overlayStr := fs.String("overlay", "", "node overlay IPv4 or IPv6 address")
	fs.Var(&endpointsFlag, "endpoint", "endpoint ref=...,addr=...,port=...,profile=...[,bucket=...] (repeatable)")
	region := fs.String("region", "", "coarse region hint (e.g. EU)")
	fs.Var(&tagsFlag, "tag", "node tag (repeatable or comma-separated)")
	realityKeyHex := fs.String("reality-key", "", "Reality X25519 public key (64 hex chars)")
	fs.Var(&shortIDsFlag, "reality-short-id", "Reality short id (2..16 hex chars, repeatable)")
	hy2CertHex := fs.String("hy2-cert-sha256", "", "Hysteria2 certificate SHA-256 (64 hex chars)")
	hy2PubHex := fs.String("hy2-pubkey", "", "Hysteria2 SPKI DER public key (hex)")
	awgKeyHex := fs.String("awg-key", "", "AmneziaWG X25519 public key (64 hex chars)")
	awgPool4 := fs.String("awg-ipv4-pool", "", "AmneziaWG IPv4 /16 pool CIDR")
	awgPool6 := fs.String("awg-ipv6-pool", "", "AmneziaWG IPv6 /64 pool CIDR")
	fs.Var(&awgObfsFlag, "awg-obfs", "AmneziaWG obfs key=value (repeatable); omitted: random valid set is generated")
	awgNoObfs := fs.Bool("awg-no-obfs", false, "AmneziaWG node without obfuscation (plain WireGuard framing); no random set is generated")
	fs.Var(&depsFlag, "dep", "causal dependency op_hash hex (repeatable)")
	if help, err := parseSubFlags(fs, a.Stderr, args); err != nil || help {
		return err
	}

	if strings.TrimSpace(*signKeyHex) == "" {
		return &exitCodeError{code: 2, msg: "node add: --sign-key <64-hex> is required (from 'meshd init-keys')"}
	}
	signKey, err := decodeHexLen(*signKeyHex, 32)
	if err != nil {
		return &exitCodeError{code: 2, msg: fmt.Sprintf("node add: --sign-key: %v", err)}
	}
	if strings.TrimSpace(*boxKeyHex) == "" {
		return &exitCodeError{code: 2, msg: "node add: --box-key <64-hex> is required (from 'meshd init-keys')"}
	}
	boxKey, err := decodeHexLen(*boxKeyHex, 32)
	if err != nil {
		return &exitCodeError{code: 2, msg: fmt.Sprintf("node add: --box-key: %v", err)}
	}
	spec := NodeSpec{
		SignKey: signKey,
		BoxKey:  boxKey,
		Roles:   splitCommaFlags(rolesFlag),
		Region:  *region,
		Tags:    splitCommaFlags(tagsFlag),
	}
	if *idHex != "" {
		spec.ID, err = decodeHexRange(*idHex, 1, 32)
		if err != nil {
			return fmt.Errorf("id: %w", err)
		}
	}
	if *overlayStr != "" {
		ip, err := netip.ParseAddr(*overlayStr)
		if err != nil {
			return fmt.Errorf("overlay: %w", err)
		}
		spec.Overlay = ip.AsSlice()
	}
	for _, rawEP := range endpointsFlag {
		ep, err := parseEndpointFlag(rawEP)
		if err != nil {
			return err
		}
		spec.Endpoints = append(spec.Endpoints, ep)
	}
	if *realityKeyHex != "" {
		rk, err := decodeHexLen(*realityKeyHex, 32)
		if err != nil {
			return fmt.Errorf("reality-key: %w", err)
		}
		rp := &RealityPubSpec{PublicKey: rk}
		for _, s := range shortIDsFlag {
			b, err := decodeHexRange(s, 1, 8)
			if err != nil {
				return fmt.Errorf("reality-short-id %q: %w", s, err)
			}
			rp.ShortIDs = append(rp.ShortIDs, b)
		}
		spec.Reality = rp
	}
	if *hy2CertHex != "" {
		cert, err := decodeHexLen(*hy2CertHex, 32)
		if err != nil {
			return fmt.Errorf("hy2-cert-sha256: %w", err)
		}
		hp := &Hysteria2PubSpec{CertSHA256: cert}
		if *hy2PubHex != "" {
			hp.PublicKey, err = decodeHexRange(*hy2PubHex, 1, 256)
			if err != nil {
				return fmt.Errorf("hy2-pubkey: %w", err)
			}
		}
		spec.Hysteria2 = hp
	} else if *hy2PubHex != "" {
		return errors.New("hy2-pubkey requires --hy2-cert-sha256")
	}
	if *awgKeyHex != "" {
		ak, err := decodeHexLen(*awgKeyHex, 32)
		if err != nil {
			return fmt.Errorf("awg-key: %w", err)
		}
		ap := &AWGPubSpec{
			PublicKey: ak,
			IPv4Pool:  *awgPool4,
			IPv6Pool:  *awgPool6,
		}
		obfs, err := awgObfsForNodeAdd(awgObfsFlag, *awgNoObfs, nil)
		if err != nil {
			return err
		}
		ap.Obfs = obfs
		spec.AWG = ap
	}

	deps, err := parseDeps(depsFlag)
	if err != nil {
		return err
	}
	nodeID, body, err := BuildNodePutBody(spec)
	if err != nil {
		return err
	}
	dir, err := g.resolvedStateDir()
	if err != nil {
		return err
	}
	pass, release, err := g.lockForSigning(ctx, dir)
	if err != nil {
		return err
	}
	defer release()

	if err := a.signAndSubmit(ctx, g, pass, body, deps, map[string]any{
		"entity":  "node",
		"node_id": hex.EncodeToString(nodeID),
	}); err != nil {
		return err
	}
	if !g.jsonOut {
		_, _ = fmt.Fprintf(a.Stdout, "  node_id: %s\n", hex.EncodeToString(nodeID))
	}
	return nil
}

// cmdNodeRevoke retires a node: operators cut a censored/blocked node loose so
// that clients already routing through it fail over to a remaining node
// (docs/CONTROL_PLANE.md §7 Revoke(node)). Mirrors cmdDeviceRevoke's
// idempotency and existence checks.
func (a *App) cmdNodeRevoke(ctx context.Context, g *globalOpts, args []string) error {
	fs := flag.NewFlagSet("meshctl node revoke", flag.ContinueOnError)
	g.register(fs)
	idHex := fs.String("id", "", "node_id hex to revoke")
	var depsFlag stringSliceFlag
	fs.Var(&depsFlag, "dep", "causal dependency op_hash hex (repeatable)")
	if help, err := parseSubFlags(fs, a.Stderr, args); err != nil || help {
		return err
	}
	targetNodeHex, err := singleIDFlagOrArg("node revoke", "--id", *idHex, fs.Args())
	if err != nil {
		return err
	}
	nodeID, err := decodeHexRange(targetNodeHex, 1, 32)
	if err != nil {
		return &exitCodeError{code: 2, msg: fmt.Sprintf("node revoke: id: %v", err)}
	}
	deps, err := parseDeps(depsFlag)
	if err != nil {
		return err
	}
	dir, err := g.resolvedStateDir()
	if err != nil {
		return err
	}
	pass, release, err := g.lockForSigning(ctx, dir)
	if err != nil {
		return err
	}
	defer release()

	w, err := OpenWorkspace(dir, a.Now, a.Rand)
	if err != nil {
		return err
	}
	_, _, st, err := w.EvalState()
	if err != nil {
		return err
	}
	ek := oplog.EntityKey{Type: oplog.EntityNode, ID: string(nodeID)}
	if st.Revoked[ek] {
		return fmt.Errorf("node %x is already revoked", nodeID)
	}
	if _, ok := st.Entities[ek]; !ok {
		return fmt.Errorf("node %x not found in local state", nodeID)
	}
	body, err := BuildNodeRevokeBody(nodeID)
	if err != nil {
		return err
	}
	return a.signAndSubmit(ctx, g, pass, body, deps, map[string]any{
		"entity":  "node",
		"action":  "revoke",
		"node_id": hex.EncodeToString(nodeID),
	})
}

func (a *App) cmdUser(ctx context.Context, g *globalOpts, args []string) error {
	if len(args) == 0 || args[0] != "add" {
		if len(args) > 0 && (args[0] == "-h" || args[0] == "--help" || args[0] == "help") {
			_, _ = fmt.Fprintln(a.Stderr, "Usage: meshctl user add --name <display-name> [--id <32-hex>] [--status active|suspended]")
			return nil
		}
		return &exitCodeError{code: 2, msg: "usage: meshctl user add [flags]"}
	}
	fs := flag.NewFlagSet("meshctl user add", flag.ContinueOnError)
	g.register(fs)
	idHex := fs.String("id", "", "optional user_id hex (16 random bytes generated if omitted)")
	name := fs.String("name", "", "display name")
	statusStr := fs.String("status", "active", "user status: active or suspended")
	credGen := fs.Uint64("cred-gen", 0, "credential generation c")
	credGrace := fs.Uint64("cred-grace", 0, "credential grace window in seconds")
	if help, err := parseSubFlags(fs, a.Stderr, args[1:]); err != nil || help {
		return err
	}
	if *name == "" {
		return &exitCodeError{code: 2, msg: "user add: --name <display-name> is required"}
	}

	var userID []byte
	var err error
	if *idHex != "" {
		userID, err = decodeHexRange(*idHex, 1, 32)
		if err != nil {
			return fmt.Errorf("id: %w", err)
		}
	} else {
		userID = make([]byte, 16)
		if _, err := io.ReadFull(a.Rand, userID); err != nil {
			return fmt.Errorf("generate user_id: %w", err)
		}
	}
	var status uint64
	switch strings.ToLower(*statusStr) {
	case "active", "1":
		status = UserStatusActive
	case "suspended", "2":
		status = UserStatusSuspended
	default:
		return fmt.Errorf("invalid status %q (expected active or suspended)", *statusStr)
	}

	body, err := BuildUserPutBody(userID, *name, status, *credGen, *credGrace)
	if err != nil {
		return err
	}
	dir, err := g.resolvedStateDir()
	if err != nil {
		return err
	}
	pass, release, err := g.lockForSigning(ctx, dir)
	if err != nil {
		return err
	}
	defer release()

	if *idHex != "" {
		w, err := OpenWorkspace(dir, a.Now, a.Rand)
		if err != nil {
			return err
		}
		_, _, st, err := w.EvalState()
		if err != nil {
			return err
		}
		if current := st.Entities[oplog.EntityKey{Type: oplog.EntityUser, ID: string(userID)}]; current != nil {
			flags := visitedFlags(fs)
			if !flags["status"] {
				delete(body.Fields, oplog.UserStatus)
			}
			if err := guardGenerationEdit(body, current, oplog.UserCredGen, "cred-gen", flags["cred-gen"], *credGrace); err != nil {
				return err
			}
		}
	}

	if err := a.signAndSubmit(ctx, g, pass, body, nil, map[string]any{
		"entity":  "user",
		"user_id": hex.EncodeToString(userID),
		"name":    *name,
	}); err != nil {
		return err
	}
	if !g.jsonOut {
		_, _ = fmt.Fprintf(a.Stdout, "  user_id: %s\n", hex.EncodeToString(userID))
	}
	return nil
}

func (a *App) cmdDevice(ctx context.Context, g *globalOpts, args []string) error {
	if len(args) == 0 {
		return &exitCodeError{code: 2, msg: "usage: meshctl device <add|revoke|invite> [flags]"}
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "add":
		return a.cmdDeviceAdd(ctx, g, rest)
	case "invite":
		return a.cmdDeviceInvite(ctx, g, rest)
	case "revoke":
		return a.cmdDeviceRevoke(ctx, g, rest)
	case "-h", "--help", "help":
		_, _ = fmt.Fprintln(a.Stderr, "Usage: meshctl device <add|revoke|invite> [flags]")
		return nil
	default:
		return &exitCodeError{code: 2, msg: fmt.Sprintf("unknown device subcommand %q", sub)}
	}
}

func (a *App) cmdDeviceAdd(ctx context.Context, g *globalOpts, args []string) error {
	fs := flag.NewFlagSet("meshctl device add", flag.ContinueOnError)
	g.register(fs)
	idHex := fs.String("id", "", "optional device_id hex (16 random bytes generated if omitted)")
	userHex := fs.String("user", "", "user_id hex from 'meshctl user add' (required)")
	boxKeyHex := fs.String("box-key", "", "device X25519 box_key (64 hex chars from 'meshvpn keygen'; omitted with --manual)")
	kindStr := fs.String("kind", "linux", "device kind: android, windows, linux, openwrt")
	label := fs.String("label", "", "device label")
	slotFlag := fs.String("slot", "", "device slot index d (kept for the same recipient, otherwise auto-allocated)")
	slotGen := fs.Uint64("slot-gen", 0, "per-slot generation c_d")
	slotGrace := fs.Uint64("slot-grace", 0, "per-slot grace window in seconds")
	manual := fs.Bool("manual", false, "manual third-party/router slot without box_key")
	var depsFlag stringSliceFlag
	fs.Var(&depsFlag, "dep", "causal dependency op_hash hex (repeatable)")
	if help, err := parseSubFlags(fs, a.Stderr, args); err != nil || help {
		return err
	}

	if strings.TrimSpace(*userHex) == "" {
		return &exitCodeError{code: 2, msg: "device add: --user <user_id> is required (run 'meshctl user add --name <name>' first to get a user_id)"}
	}
	userID, err := decodeHexRange(*userHex, 1, 32)
	if err != nil {
		return &exitCodeError{code: 2, msg: fmt.Sprintf("device add: --user: %v (expected user_id hex from 'meshctl user add')", err)}
	}
	var deviceID []byte
	if *idHex != "" {
		deviceID, err = decodeHexRange(*idHex, 1, 32)
		if err != nil {
			return fmt.Errorf("id: %w", err)
		}
	} else {
		deviceID = make([]byte, 16)
		if _, err := io.ReadFull(a.Rand, deviceID); err != nil {
			return fmt.Errorf("generate device_id: %w", err)
		}
	}
	var boxKey []byte
	if *boxKeyHex != "" {
		boxKey, err = decodeHexLen(*boxKeyHex, 32)
		if err != nil {
			return &exitCodeError{code: 2, msg: fmt.Sprintf("device add: --box-key: %v", err)}
		}
	} else if !*manual {
		return &exitCodeError{code: 2, msg: "device add: --box-key <64-hex> is required (run 'meshvpn keygen' on the device, or pass --manual for a router/third-party slot)"}
	}
	kind, err := parseDeviceKind(*kindStr)
	if err != nil {
		return err
	}

	var slot uint64
	if *slotFlag != "" {
		slot, err = strconv.ParseUint(*slotFlag, 10, 64)
		if err != nil {
			return fmt.Errorf("slot: %w", err)
		}
	}
	deps, err := parseDeps(depsFlag)
	if err != nil {
		return err
	}

	dir, err := g.resolvedStateDir()
	if err != nil {
		return err
	}
	pass, release, err := g.lockForSigning(ctx, dir)
	if err != nil {
		return err
	}
	defer release()

	w, err := OpenWorkspace(dir, a.Now, a.Rand)
	if err != nil {
		return err
	}
	_, _, st, err := w.EvalState()
	if err != nil {
		return err
	}
	current := st.Entities[oplog.EntityKey{Type: oplog.EntityDevice, ID: string(deviceID)}]
	sameUser := bytes.Equal(fieldBytesOr(current, oplog.DeviceUser), userID)
	var wasManual bool
	if raw := current[oplog.DeviceManual]; raw != nil {
		if err := unmarshalCBOR(raw, &wasManual); err != nil {
			return err
		}
	}
	sameRecipient := wasManual == *manual && (*manual || bytes.Equal(fieldBytesOr(current, oplog.DeviceBoxKey), boxKey))
	if *slotFlag == "" {
		if sameUser && sameRecipient && current[oplog.DeviceSlot] != nil {
			slot = fieldUintOr(current, oplog.DeviceSlot, 0)
		} else {
			slot = NextUserDeviceSlot(st, userID)
		}
	}

	body, err := BuildDevicePutBody(DeviceSpec{
		ID:        deviceID,
		UserID:    userID,
		BoxKey:    boxKey,
		Kind:      kind,
		Label:     *label,
		Slot:      slot,
		SlotGen:   *slotGen,
		Manual:    *manual,
		SlotGrace: *slotGrace,
	})
	if err != nil {
		return err
	}
	effectiveGen := *slotGen
	if sameUser && fieldUintOr(current, oplog.DeviceSlot, 0) == slot {
		if err := guardGenerationEdit(body, current, oplog.DeviceSlotGen, "slot-gen", visitedFlags(fs)["slot-gen"], *slotGrace); err != nil {
			return err
		}
		oldGen := fieldUintOr(current, oplog.DeviceSlotGen, 0)
		if body.Fields[oplog.DeviceSlotGen] == nil {
			effectiveGen = oldGen
		}
		// The recipient key and manual flag are absent from credential
		// derivation. A replacement must not keep the previous window.
		if !sameRecipient && (effectiveGen <= oldGen || (effectiveGen == oldGen+1 && *slotGrace != 0)) {
			return errors.New("device add: changing the slot recipient requires a higher --slot-gen without grace for the previous generation")
		}
	}
	if err := CheckUserDeviceSlot(st, userID, deviceID, slot, effectiveGen, *slotGrace); err != nil {
		return &exitCodeError{code: 2, msg: "device add: " + err.Error()}
	}
	if err := a.signAndSubmit(ctx, g, pass, body, deps, map[string]any{
		"entity":    "device",
		"device_id": hex.EncodeToString(deviceID),
		"user_id":   hex.EncodeToString(userID),
		"slot":      slot,
	}); err != nil {
		return err
	}
	if !g.jsonOut {
		_, _ = fmt.Fprintf(a.Stdout, "  device_id: %s (slot=%d)\n", hex.EncodeToString(deviceID), slot)
	}
	return nil
}

// cmdDeviceInvite prints the enrollment invite of a device
// (spec/proto/authority/README.md §5.6): its bundle_token derived from
// sub_secret[g] and the pinned authorities of the meshctl config.
func (a *App) cmdDeviceInvite(ctx context.Context, g *globalOpts, args []string) error {
	fs := flag.NewFlagSet("meshctl device invite", flag.ContinueOnError)
	g.register(fs)
	devHex := fs.String("device", "", "device_id hex from 'meshctl device add' (required)")
	outPath := fs.String("out", "", "also write the invite JSON to this file (mode 0600)")
	secretGen := fs.Uint64("secret-gen", 0, "override the local secret generation for this invite")
	webPKI := fs.Bool("webpki", false, "mark authorities without a pinned key as CA-verified (webpki) instead of failing")
	fs.Usage = func() {
		_, _ = fmt.Fprintln(a.Stderr, "Usage: meshctl device invite --device <hex> [--out FILE] [--secret-gen G] [--webpki]")
		_, _ = fmt.Fprintln(a.Stderr, "Prints the meshvpn-invite: URI for 'meshvpn enroll'. The invite carries the device's bundle_token: treat it as a secret.")
		fs.PrintDefaults()
	}
	if help, err := parseSubFlags(fs, a.Stderr, args); err != nil || help {
		return err
	}
	targetDevHex, err := singleIDFlagOrArg("device invite", "--device", *devHex, fs.Args())
	if err != nil {
		return err
	}
	deviceID, err := decodeHexRange(targetDevHex, 1, 32)
	if err != nil {
		return &exitCodeError{code: 2, msg: fmt.Sprintf("device: %v", err)}
	}
	if *secretGen > math.MaxInt64 {
		return errors.New("secret-gen exceeds 2^63-1")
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

	unlock, err := lockStateDirContext(ctx, dir, false)
	if err != nil {
		return err
	}
	defer unlock()

	w, err := OpenWorkspace(dir, a.Now, a.Rand)
	if err != nil {
		return err
	}
	ch, _, ev, st, err := w.EvalAtNow()
	if err != nil {
		return err
	}
	var auths []InviteAuthority
	if len(g.authorities) == 0 {
		if list, ok := ev.AuthorityList(); ok {
			auths = InviteAuthoritiesFromList(oplog.UsableAuthorityEntries(ch, list.Entries))
		}
	}
	if len(auths) == 0 {
		eps, err := g.resolvedAuthorities(w.Config)
		if err != nil {
			return err
		}
		auths, err = InviteAuthorities(eps, *webPKI)
		if err != nil {
			return err
		}
	}
	netID, err := w.NetworkID()
	if err != nil {
		return err
	}
	owner, err := LoadOwnerSecrets(dir, pass, a.Stderr)
	if err != nil {
		return err
	}
	defer zeroOwnerSecrets(owner)
	if !visitedFlags(fs)["secret-gen"] {
		*secretGen = w.Config.Rotation.SecretGen
	}
	subSec, err := creds.SubSecret(owner.MasterSecret, netID[:], *secretGen)
	if err != nil {
		return fmt.Errorf("derive sub_secret: %w", err)
	}
	defer zeroBytes(subSec)

	inv, userID, err := BuildDeviceInvite(DeviceInviteInput{
		NetworkID:   netID[:],
		DeviceID:    deviceID,
		State:       st,
		SubSecret:   subSec,
		Authorities: auths,
	})
	if err != nil {
		return err
	}
	raw, err := EncodeInviteJSON(inv)
	if err != nil {
		return err
	}
	uri, err := EncodeInviteURI(inv)
	if err != nil {
		return err
	}
	if *outPath != "" {
		if err := writeFile0600Exclusive(*outPath, append(raw, '\n')); err != nil {
			return err
		}
	}
	if g.jsonOut {
		return a.writeJSON(map[string]any{
			"device_id":  inv.DeviceID,
			"user_id":    hex.EncodeToString(userID),
			"network_id": inv.NetworkID,
			"secret_gen": *secretGen,
			"file":       *outPath,
			"uri":        uri,
		})
	}
	_, err = fmt.Fprintln(a.Stdout, uri)
	return err
}

func (a *App) cmdDeviceRevoke(ctx context.Context, g *globalOpts, args []string) error {
	fs := flag.NewFlagSet("meshctl device revoke", flag.ContinueOnError)
	g.register(fs)
	idHex := fs.String("id", "", "device_id hex to revoke")
	var depsFlag stringSliceFlag
	fs.Var(&depsFlag, "dep", "causal dependency op_hash hex (repeatable)")
	if help, err := parseSubFlags(fs, a.Stderr, args); err != nil || help {
		return err
	}
	targetDevHex, err := singleIDFlagOrArg("device revoke", "--id", *idHex, fs.Args())
	if err != nil {
		return err
	}
	deviceID, err := decodeHexRange(targetDevHex, 1, 32)
	if err != nil {
		return &exitCodeError{code: 2, msg: fmt.Sprintf("device revoke: id: %v", err)}
	}
	deps, err := parseDeps(depsFlag)
	if err != nil {
		return err
	}
	dir, err := g.resolvedStateDir()
	if err != nil {
		return err
	}
	pass, release, err := g.lockForSigning(ctx, dir)
	if err != nil {
		return err
	}
	defer release()

	w, err := OpenWorkspace(dir, a.Now, a.Rand)
	if err != nil {
		return err
	}
	_, _, st, err := w.EvalState()
	if err != nil {
		return err
	}
	ek := oplog.EntityKey{Type: oplog.EntityDevice, ID: string(deviceID)}
	if st.Revoked[ek] {
		return fmt.Errorf("device %x is already revoked", deviceID)
	}
	if _, ok := st.Entities[ek]; !ok {
		return fmt.Errorf("device %x not found in local state", deviceID)
	}
	body, err := BuildDeviceRevokeBody(deviceID)
	if err != nil {
		return err
	}
	return a.signAndSubmit(ctx, g, pass, body, deps, map[string]any{
		"entity":    "device",
		"action":    "revoke",
		"device_id": hex.EncodeToString(deviceID),
	})
}

func (a *App) cmdBundle(ctx context.Context, g *globalOpts, args []string) error {
	if len(args) == 0 || args[0] != "export" {
		if len(args) > 0 && (args[0] == "-h" || args[0] == "--help" || args[0] == "help") {
			_, _ = fmt.Fprintln(a.Stderr, "Usage: meshctl bundle export --audience <device|node> --id <hex> [--bucket default] [--ttl 24h] [--out <file>]")
			_, _ = fmt.Fprintln(a.Stderr, "Exports an offline NetworkBundle from the local workspace. AWG IPv4 entries require an authority-allocated AwgLease op (ADR-0018, ADR-0030) and are omitted when absent locally.")
			return nil
		}
		return &exitCodeError{code: 2, msg: "usage: meshctl bundle export [flags]"}
	}
	fs := flag.NewFlagSet("meshctl bundle export", flag.ContinueOnError)
	g.register(fs)
	audStr := fs.String("audience", "device", "target audience: device or node")
	idHex := fs.String("id", "", "device_id or node_id hex")
	bucketStr := fs.String("bucket", "default", "device entry bucket")
	ttl := fs.Duration("ttl", 24*time.Hour, "bundle NotAfter validity window")
	outPath := fs.String("out", "", "output file path (default stdout)")
	fs.Usage = func() {
		_, _ = fmt.Fprintln(a.Stderr, "Usage: meshctl bundle export --audience <device|node> --id <hex> [--bucket default] [--ttl 24h] [--out <file>]")
		_, _ = fmt.Fprintln(a.Stderr, "Exports an offline NetworkBundle from the local workspace. AWG IPv4 entries require an authority-allocated AwgLease op (ADR-0018, ADR-0030) and are omitted when absent locally; enroll online or run 'meshvpn bundle update' for AWG.")
		fs.PrintDefaults()
	}
	if help, err := parseSubFlags(fs, a.Stderr, args[1:]); err != nil || help {
		return err
	}

	var audKind uint8
	switch strings.ToLower(*audStr) {
	case "device":
		audKind = bundle.AudienceDevice
	case "node":
		audKind = bundle.AudienceNode
	default:
		return fmt.Errorf("invalid audience %q (expected device or node)", *audStr)
	}
	if strings.TrimSpace(*idHex) == "" {
		return &exitCodeError{code: 2, msg: "bundle export: id: --id <hex> is required (device_id from 'meshctl device add' or node_id from 'meshctl node add')"}
	}
	audID, err := decodeHexRange(*idHex, 1, 64)
	if err != nil {
		return &exitCodeError{code: 2, msg: fmt.Sprintf("bundle export: --id: %v", err)}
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
	ch, set, st, err := w.EvalState()
	if err != nil {
		return err
	}
	netID, err := w.NetworkID()
	if err != nil {
		return err
	}
	head, ok := ch.Head()
	if !ok {
		return errors.New("chain has no head")
	}
	aums, _, err := w.ChainPath(head)
	if err != nil {
		return err
	}
	adminRec, err := w.ResolveAdminKey(g.adminKey, pass, a.Stderr)
	if err != nil {
		return err
	}
	defer zeroBytes(adminRec.Seed)
	signerPriv, err := adminRec.PrivateKey()
	if err != nil {
		return err
	}

	audKey := fmt.Sprintf("%d:%s", audKind, hex.EncodeToString(audID))
	nextSeq := w.Config.BundleSeq[audKey] + 1
	nowMs := a.Now()
	created := hlc.New(nowMs, 0).Uint64()
	notAfter := hlc.New(nowMs+ttl.Milliseconds(), 0).Uint64()

	var masterKey []byte
	if owner, oErr := LoadOwnerSecrets(dir, pass, a.Stderr); oErr == nil {
		masterKey = owner.MasterSecret
		defer zeroOwnerSecrets(owner)
	}

	raw, err := a.Exporter.ExportBundle(ctx, BundleExportRequest{
		Rotation:    w.Config.Rotation,
		NetworkID:   netID,
		Audience:    bundle.Audience{Kind: audKind, ID: audID},
		ChainAUMs:   aums,
		ChainHead:   head,
		OpSet:       set,
		State:       st,
		MasterKey:   masterKey,
		Signer:      signerPriv,
		Seq:         nextSeq,
		CreatedHLC:  created,
		NotAfterHLC: notAfter,
		Bucket:      []byte(*bucketStr),
		Warn:        a.Stderr,
	})
	if err != nil {
		return err
	}
	if *outPath != "" {
		if err := writeFile0600Exclusive(*outPath, raw); err != nil {
			return err
		}
	} else {
		if _, err := a.Stdout.Write(raw); err != nil {
			return err
		}
	}
	w.Config.BundleSeq[audKey] = nextSeq
	return w.SaveConfig()
}

func (a *App) cmdSub(ctx context.Context, g *globalOpts, args []string) error {
	if len(args) == 0 || args[0] != "export" {
		if len(args) > 0 && (args[0] == "-h" || args[0] == "--help" || args[0] == "help") {
			_, _ = fmt.Fprintln(a.Stderr, "Usage: meshctl sub export --user <32-hex> [--device <hex>] [--format "+strings.Join(SupportedSubscriptionFormats, "|")+"] [--awg-index <n>] [--out <file>]")
			return nil
		}
		return &exitCodeError{code: 2, msg: "usage: meshctl sub export [flags]"}
	}
	fs := flag.NewFlagSet("meshctl sub export", flag.ContinueOnError)
	g.register(fs)
	userHex := fs.String("user", "", "user_id (32 hex chars / 16 bytes)")
	deviceHex := fs.String("device", "", "optional device_id hex (1..32 bytes)")
	format := fs.String("format", "links", "subscription format: "+strings.Join(SupportedSubscriptionFormats, ", "))
	awgIndex := fs.Int("awg-index", 0, "0-based AmneziaWG entry index for --format awg")
	outPath := fs.String("out", "", "output file path (default stdout)")
	if help, err := parseSubFlags(fs, a.Stderr, args[1:]); err != nil || help {
		return err
	}
	if err := checkSubFormat(*format); err != nil {
		return &exitCodeError{code: 2, msg: err.Error()}
	}
	if err := checkSubAWGIndex(*format, *awgIndex); err != nil {
		return &exitCodeError{code: 2, msg: err.Error()}
	}

	if strings.TrimSpace(*userHex) == "" {
		return &exitCodeError{code: 2, msg: "sub export: --user <32-hex> is required (user_id from 'meshctl user add')"}
	}
	userID, err := decodeHexLen(*userHex, 16)
	if err != nil {
		return &exitCodeError{code: 2, msg: fmt.Sprintf("sub export: --user: %v", err)}
	}
	var deviceID []byte
	if *deviceHex != "" {
		deviceID, err = decodeHexRange(*deviceHex, 1, 32)
		if err != nil {
			return fmt.Errorf("device: %w", err)
		}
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

	unlock, err := lockStateDirContext(ctx, dir, false)
	if err != nil {
		return err
	}
	defer unlock()

	w, err := OpenWorkspace(dir, a.Now, a.Rand)
	if err != nil {
		return err
	}
	_, _, st, err := w.EvalState()
	if err != nil {
		return err
	}
	netID, err := w.NetworkID()
	if err != nil {
		return err
	}
	var masterKey []byte
	if owner, oErr := LoadOwnerSecrets(dir, pass, a.Stderr); oErr == nil {
		masterKey = owner.MasterSecret
		defer zeroOwnerSecrets(owner)
	}

	nowSec := uint64(0)
	if now := a.Now(); now > 0 {
		nowSec = uint64(now / 1000)
	}
	raw, err := a.Exporter.ExportSubscription(ctx, SubExportRequest{
		SecretGen:  w.Config.Rotation.SecretGen,
		NetworkID:  netID,
		UserID:     userID,
		DeviceID:   deviceID,
		Format:     *format,
		AWGIndex:   *awgIndex,
		State:      st,
		MasterKey:  masterKey,
		NowUnixSec: nowSec,
	})
	if err != nil {
		return err
	}
	if *outPath != "" {
		return writeFile0600Exclusive(*outPath, raw)
	}
	_, err = a.Stdout.Write(raw)
	return err
}

func (a *App) cmdStatus(ctx context.Context, g *globalOpts, args []string) error {
	fs := flag.NewFlagSet("meshctl status", flag.ContinueOnError)
	g.register(fs)
	if help, err := parseSubFlags(fs, a.Stderr, args); err != nil || help {
		return err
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

	unlock, err := lockStateDirContext(ctx, dir, false)
	if err != nil {
		return err
	}
	defer unlock()

	w, err := OpenWorkspace(dir, a.Now, a.Rand)
	if err != nil {
		return err
	}
	netID, err := w.NetworkID()
	if err != nil {
		return err
	}
	head, _ := w.Store.ChainHead()
	opsDig, _ := w.Store.OpsDigest()
	opCount := w.Store.OpCount()

	auths, err := g.resolvedAuthorities(w.Config)
	if err != nil {
		return err
	}

	var client *AuthorityClient
	if !g.offline && len(auths) > 0 {
		var clientKey *crypto.PrivateKey
		if rec, rErr := w.ResolveAdminKey(g.adminKey, pass, a.Stderr); rErr == nil {
			if pk, pErr := rec.PrivateKey(); pErr == nil {
				clientKey = &pk
			}
		}
		client, err = NewAuthorityClient(ClientConfig{
			ClientKey:          clientKey,
			KnownAuthorityKeys: w.KnownAuthoritySignKeys(),
			RootCAs:            a.RootCAs,
		})
		if err != nil {
			return err
		}
	}
	unlock()

	var statuses []AuthorityStatus
	allHealthy := true
	diverged := false
	if client != nil {
		statuses = client.QueryHealthAll(ctx, auths, a.Now())
		var firstHead, firstOps string
		hasDigest := false
		for _, st := range statuses {
			if !st.OK || st.Error != "" {
				allHealthy = false
				continue
			}
			if st.ChainHead == "" && st.OpsDigest == "" {
				continue
			}
			if !hasDigest {
				firstHead = st.ChainHead
				firstOps = st.OpsDigest
				hasDigest = true
			} else if st.ChainHead != firstHead || st.OpsDigest != firstOps {
				diverged = true
			}
		}
	}

	summary := map[string]any{
		"network_id":   hex.EncodeToString(netID[:]),
		"network_name": w.Config.NetworkName,
		"local_head":   hex.EncodeToString(head[:]),
		"rotation":     w.Config.Rotation,
		"local_ops":    hex.EncodeToString(opsDig[:]),
		"op_count":     opCount,
		"active_admin": w.Config.ActiveAdmin,
		"authorities":  statuses,
		"diverged":     diverged,
	}
	if g.jsonOut {
		if err := a.writeJSON(summary); err != nil {
			return err
		}
	} else {
		_, _ = fmt.Fprintf(a.Stdout, "Network: %s (%x)\n", w.Config.NetworkName, netID[:])
		_, _ = fmt.Fprintf(a.Stdout, "Local:   chain_head=%x ops_digest=%x ops=%d\n", head[:], opsDig[:], opCount)
		r := w.Config.Rotation
		_, _ = fmt.Fprintf(a.Stdout, "Local secret generation %d (rotated at %d, grace %d seconds)\n", r.SecretGen, r.GRotatedAt, r.GGrace)
		if len(statuses) > 0 {
			_, _ = fmt.Fprintln(a.Stdout, "Authorities:")
			for _, st := range statuses {
				if !st.OK || st.Error != "" {
					_, _ = fmt.Fprintf(a.Stdout, "  %s  status=ERROR err=%s\n", st.URL, st.Error)
					continue
				}
				_, _ = fmt.Fprintf(a.Stdout, "  %s  status=OK authority_id=%s chain_head=%s ops_digest=%s skew=%dms proto=%d..%d\n",
					st.URL, st.AuthorityID, st.ChainHead, st.OpsDigest, st.SkewMs, st.ProtoMin, st.ProtoMax)
			}
			if diverged {
				_, _ = fmt.Fprintln(a.Stderr, "WARNING: live authorities report differing chain_head or ops_digest")
			}
		}
	}
	if !allHealthy {
		return &exitCodeError{code: 1, msg: "one or more authorities are unreachable or unhealthy"}
	}
	return nil
}

// lockForSigning reads the passphrase once, before taking the workspace lock.
// A passphrase file may be a FIFO with a single writer.
func (g *globalOpts) lockForSigning(ctx context.Context, dir string) ([]byte, func(), error) {
	pass, err := g.resolvePassphrase()
	if err != nil {
		return nil, nil, err
	}
	unlock, err := lockStateDirContext(ctx, dir, true)
	if err != nil {
		zeroBytes(pass)
		return nil, nil, err
	}
	return pass, func() {
		unlock()
		zeroBytes(pass)
	}, nil
}

func (a *App) signAndSubmit(ctx context.Context, g *globalOpts, pass []byte, body oplog.OpBody, deps [][]byte, details map[string]any) error {
	return a.signAndSubmitChecked(ctx, g, pass, body, deps, details, nil)
}

func (a *App) signAndSubmitChecked(
	ctx context.Context,
	g *globalOpts,
	pass []byte,
	body oplog.OpBody,
	deps [][]byte,
	details map[string]any,
	extraCheck func(ch *chain.Chain, set *oplog.Set, rawOp []byte, opHash oplog.Hash, ts hlc.Timestamp) error,
) error {
	dir, err := g.resolvedStateDir()
	if err != nil {
		return err
	}
	w, err := OpenWorkspace(dir, a.Now, a.Rand)
	if err != nil {
		return err
	}
	adminRec, err := w.ResolveAdminKey(g.adminKey, pass, a.Stderr)
	if err != nil {
		return err
	}
	defer zeroBytes(adminRec.Seed)
	adminPriv, err := adminRec.PrivateKey()
	if err != nil {
		return err
	}
	pub := adminPriv.Public()
	kid := chain.KeyIDOf(chain.KeyTypeEd25519, pub[:])

	netID, err := w.NetworkID()
	if err != nil {
		return err
	}
	ch, err := w.Chain()
	if err != nil {
		return err
	}
	head, ok := ch.Head()
	if !ok {
		return errors.New("local chain has no Genesis")
	}
	set, err := w.OpSet()
	if err != nil {
		return err
	}

	auths, err := g.resolvedAuthorities(w.Config)
	if err != nil {
		return err
	}

	var client *AuthorityClient
	forceNewInc := g.offline
	inc, seq, prev, err := w.NextAuthorSeq(kid, forceNewInc)
	if err != nil {
		return err
	}

	if !g.offline && len(auths) > 0 {
		client, err = NewAuthorityClient(ClientConfig{
			ClientKey:          &adminPriv,
			KnownAuthorityKeys: w.KnownAuthoritySignKeys(),
			RootCAs:            a.RootCAs,
		})
		if err != nil {
			return err
		}
		ahead, err := client.PreflightAuthor(ctx, auths, netID, kid, inc, seq-1, a.Now())
		if err != nil {
			return err
		}
		if ahead {
			inc, seq, prev, err = w.NextAuthorSeq(kid, true)
			if err != nil {
				return err
			}
		}
	}

	// Ensure op.Time strictly exceeds the Time of every op in Deps (HLC lower bound
	// for anchored AwgLease/SeatLease ops per spec/oplog/README.md §5.1, §5.4).
	for _, d := range deps {
		if len(d) != crypto.HashSize {
			continue
		}
		if copies, ok := set.Copies(oplog.Hash(d)); ok && len(copies) > 0 {
			if dop, decErr := oplog.Decode(copies[0]); decErr == nil {
				_, _ = w.HLC.Observe(hlc.FromUint64(dop.Time))
			}
		}
	}

	ts := w.HLC.Now()
	_, rawOp, opHash, err := SignAndValidateOp(ch, set, netID, adminRec, inc, seq, prev, head, ts, body, deps)
	if err != nil {
		return err
	}
	if extraCheck != nil {
		if err := extraCheck(ch, set, rawOp, opHash, ts); err != nil {
			return err
		}
	}

	var outcome *SubmitOutcome
	if client != nil && !g.offline && len(auths) > 0 {
		outcome, err = client.SubmitWithFailover(ctx, w, auths, netID, head, rawOp)
		if err != nil {
			return err
		}
	}

	if _, _, err := w.Store.PutOp(rawOp); err != nil {
		return fmt.Errorf("persist op: %w", err)
	}
	if err := w.RecordAuthorOp(kid, inc, seq, opHash, ts.Uint64()); err != nil {
		return fmt.Errorf("persist author state: %w", err)
	}

	out := map[string]any{
		"op_hash":     hex.EncodeToString(opHash[:]),
		"seq":         seq,
		"incarnation": inc,
	}
	for k, v := range details {
		out[k] = v
	}
	if outcome != nil {
		out["authority"] = outcome.AuthorityURL
		out["status"] = submitStatusLabel(outcome.Response.Status)
		if outcome.Response.Reason != "" {
			out["reason"] = outcome.Response.Reason
		}
	} else {
		out["status"] = "local_only"
	}

	if g.jsonOut {
		return a.writeJSON(out)
	}
	if outcome != nil {
		msg := fmt.Sprintf("op %x: %s via %s", opHash[:], submitStatusLabel(outcome.Response.Status), outcome.AuthorityURL)
		if outcome.Response.Reason != "" {
			msg += fmt.Sprintf(" (%s)", outcome.Response.Reason)
		}
		_, _ = fmt.Fprintln(a.Stdout, msg)
	} else {
		_, _ = fmt.Fprintf(a.Stdout, "op %x: stored locally (offline)\n", opHash[:])
	}
	return nil
}

func submitStatusLabel(s uint8) string {
	switch s {
	case sync.SubmitAccepted:
		return "accepted"
	case sync.SubmitDuplicate:
		return "duplicate"
	case sync.SubmitRejected:
		return "rejected"
	case sync.SubmitStored:
		return "stored (not applied)"
	default:
		return fmt.Sprintf("status(%d)", s)
	}
}

func singleIDFlagOrArg(cmd, flagName, flagVal string, args []string) (string, error) {
	if flagVal != "" && len(args) > 0 {
		return "", &exitCodeError{code: 2, msg: fmt.Sprintf("%s: unexpected positional argument(s) with %s", cmd, flagName)}
	}
	if len(args) > 1 {
		return "", &exitCodeError{code: 2, msg: fmt.Sprintf("%s: expected a single %s value", cmd, flagName)}
	}
	val := flagVal
	if val == "" && len(args) == 1 {
		val = args[0]
	}
	if strings.TrimSpace(val) == "" {
		return "", &exitCodeError{code: 2, msg: fmt.Sprintf("%s: %s is required", cmd, flagName)}
	}
	return val, nil
}

func decodeHexLen(s string, exact int) ([]byte, error) {
	if s == "" {
		return nil, errors.New("empty hex string")
	}
	b, err := hex.DecodeString(strings.TrimSpace(s))
	if err != nil {
		return nil, err
	}
	if len(b) != exact {
		return nil, fmt.Errorf("expected %d bytes (%d hex chars), got %d bytes", exact, exact*2, len(b))
	}
	return b, nil
}

func decodeHexRange(s string, minLen, maxLen int) ([]byte, error) {
	if s == "" {
		return nil, errors.New("empty hex string")
	}
	b, err := hex.DecodeString(strings.TrimSpace(s))
	if err != nil {
		return nil, err
	}
	if len(b) < minLen || len(b) > maxLen {
		return nil, fmt.Errorf("expected %d..%d bytes, got %d bytes", minLen, maxLen, len(b))
	}
	return b, nil
}

func splitCommaFlags(flags []string) []string {
	var out []string
	for _, f := range flags {
		for _, p := range strings.Split(f, ",") {
			p = strings.TrimSpace(p)
			if p != "" {
				out = append(out, p)
			}
		}
	}
	return out
}

func parseParamKV(kv string) (string, any, error) {
	parts := strings.SplitN(kv, "=", 2)
	if len(parts) != 2 || parts[0] == "" {
		return "", nil, fmt.Errorf("invalid param %q: expected key=value", kv)
	}
	k, v := parts[0], parts[1]
	if strings.HasPrefix(v, "str:") {
		return k, strings.TrimPrefix(v, "str:"), nil
	}
	if strings.HasPrefix(v, "hex:") {
		b, err := hex.DecodeString(strings.TrimPrefix(v, "hex:"))
		if err != nil {
			return "", nil, fmt.Errorf("param %q invalid hex: %w", k, err)
		}
		return k, b, nil
	}
	if v == "true" {
		return k, true, nil
	}
	if v == "false" {
		return k, false, nil
	}
	if u, err := strconv.ParseUint(v, 10, 64); err == nil {
		return k, u, nil
	}
	return k, v, nil
}

func parseParamsJSON(raw string) (map[string]any, error) {
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("params-json: %w", err)
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		switch x := v.(type) {
		case string:
			if strings.HasPrefix(x, "hex:") {
				b, err := hex.DecodeString(strings.TrimPrefix(x, "hex:"))
				if err != nil {
					return nil, fmt.Errorf("params-json %q hex: %w", k, err)
				}
				out[k] = b
			} else {
				out[k] = x
			}
		case bool:
			out[k] = x
		case json.Number:
			u, err := strconv.ParseUint(x.String(), 10, 64)
			if err != nil {
				return nil, fmt.Errorf("params-json %q: numbers must be unsigned integers: %w", k, err)
			}
			out[k] = u
		default:
			return nil, fmt.Errorf("params-json %q: unsupported type %T", k, v)
		}
	}
	return out, nil
}

func parseEndpointFlag(raw string) (EndpointSpec, error) {
	ep := EndpointSpec{Bucket: []byte("default")}
	var addrStr string
	for _, part := range strings.Split(raw, ",") {
		kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if len(kv) != 2 {
			return EndpointSpec{}, fmt.Errorf("invalid endpoint segment %q (expected key=value,...)", part)
		}
		k, v := strings.ToLower(strings.TrimSpace(kv[0])), strings.TrimSpace(kv[1])
		switch k {
		case "ref":
			ep.Ref = []byte(v)
		case "addr", "address", "ip":
			addrStr = v
		case "port":
			p, err := strconv.ParseUint(v, 10, 16)
			if err != nil || p == 0 {
				return EndpointSpec{}, fmt.Errorf("invalid endpoint port %q", v)
			}
			ep.Port = uint16(p)
		case "profile":
			ep.Profile = []byte(v)
		case "bucket":
			if v == "" || v == "-" {
				ep.Bucket = nil
			} else {
				ep.Bucket = []byte(v)
			}
		default:
			return EndpointSpec{}, fmt.Errorf("unknown endpoint field %q", k)
		}
	}
	if len(ep.Ref) == 0 || addrStr == "" || ep.Port == 0 || len(ep.Profile) == 0 {
		return EndpointSpec{}, fmt.Errorf("endpoint %q must specify ref, addr, port, and profile", raw)
	}
	ip, err := netip.ParseAddr(addrStr)
	if err != nil {
		return EndpointSpec{}, fmt.Errorf("endpoint %q invalid addr %q: %w", raw, addrStr, err)
	}
	ep.Address = ip.AsSlice()
	return ep, nil
}

func parseDeviceKind(s string) (uint64, error) {
	switch strings.ToLower(s) {
	case "android", "1":
		return DeviceKindAndroid, nil
	case "windows", "2":
		return DeviceKindWindows, nil
	case "linux", "3":
		return DeviceKindLinux, nil
	case "openwrt", "4":
		return DeviceKindOpenWrt, nil
	default:
		return 0, fmt.Errorf("invalid device kind %q (expected android, windows, linux, or openwrt)", s)
	}
}

func warnUnpinnedAuthority(w io.Writer, ep AuthorityEndpoint) {
	if ep.SignKey == "" && ep.NodeID == "" && !ep.WebPKI {
		_, _ = fmt.Fprintf(w, "WARNING: authority %s has no pinned sign_key or node_id; 'meshctl device invite' will require pinning (--sign-key/--node-id) or --webpki\n", authurl.Redact(ep.URL))
	}
}

func parseDeps(flags []string) ([][]byte, error) {
	if len(flags) == 0 {
		return nil, nil
	}
	out := make([][]byte, 0, len(flags))
	for _, f := range flags {
		b, err := decodeHexLen(f, 32)
		if err != nil {
			return nil, fmt.Errorf("dep %q: %w", f, err)
		}
		out = append(out, b)
	}
	return out, nil
}
