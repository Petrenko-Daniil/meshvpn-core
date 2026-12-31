package meshctl

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"meshvpn.local/core/authurl"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/env"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
	"meshvpn.local/core/sync"
)

// AuthorityEndpoint configures a control-plane authority connection.
type AuthorityEndpoint struct {
	URL     string `json:"url"`
	SignKey string `json:"sign_key,omitempty"` // 64-hex Ed25519 Node.sign_key pin
	NodeID  string `json:"node_id,omitempty"`  // 64-hex node_id pin
	WebPKI  bool   `json:"webpki,omitempty"`
}

// Redacted returns a copy of ep with its URL path redacted.
func (ep AuthorityEndpoint) Redacted() AuthorityEndpoint {
	ep.URL = authurl.Redact(ep.URL)
	return ep
}

// AuthorState tracks the local signing sequence for an author key.
type AuthorState struct {
	Incarnation uint64 `json:"incarnation"`
	Seq         uint64 `json:"seq"`
	LastOpHash  string `json:"last_op_hash,omitempty"`
}

// Config is persisted at <stateDir>/config.json (mode 0600).
type Config struct {
	Rotation      SecretRotation         `json:"rotation,omitzero"`
	Version       uint8                  `json:"version"`
	NetworkID     string                 `json:"network_id"`
	NetworkName   string                 `json:"network_name"`
	OverlayPrefix string                 `json:"overlay_prefix"`
	ActiveAdmin   string                 `json:"active_admin"`
	Authorities   []AuthorityEndpoint    `json:"authorities,omitempty"`
	Authors       map[string]AuthorState `json:"authors,omitempty"`
	LastHLC       uint64                 `json:"last_hlc,omitempty"`
	BundleSeq     map[string]uint64      `json:"bundle_seq,omitempty"`
}

// Workspace holds the opened meshctl state directory, config, local replica
// store, and injected clock/randomness sources.
type Workspace struct {
	Dir    string
	Config *Config
	FS     *fileStorage
	Store  *sync.MemStore
	HLC    *hlc.Clock
	Now    func() int64
	Rand   io.Reader
}

// DefaultStateDir returns $XDG_CONFIG_HOME/meshctl or ~/.config/meshctl.
func DefaultStateDir() (string, error) {
	if v := os.Getenv("MESHCTL_STATE_DIR"); v != "" {
		return v, nil
	}
	base, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("resolve user config dir: %w", err)
	}
	return filepath.Join(base, "meshctl"), nil
}

// OpenWorkspace loads an existing meshctl workspace from dir.
func OpenWorkspace(dir string, nowFn func() int64, rnd io.Reader) (*Workspace, error) {
	if nowFn == nil {
		nowFn = func() int64 { return time.Now().UnixMilli() }
	}
	if rnd == nil {
		rnd = rand.Reader
	}
	cfgPath := filepath.Join(dir, "config.json")
	raw, err := os.ReadFile(cfgPath) //nolint:gosec // G304: state dir config
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("workspace not initialized at %s (run 'meshctl init' first)", dir)
		}
		return nil, fmt.Errorf("read config: %w", err)
	}
	cfg, err := decodeConfig(raw)
	if err != nil {
		return nil, err
	}
	fst := newFileStorage(filepath.Join(dir, "store"))
	st, err := sync.OpenStorageStore(fst)
	if err != nil {
		return nil, fmt.Errorf("open replica store: %w", err)
	}
	if err := verifyReplica(st, cfg); err != nil {
		return nil, fmt.Errorf("open replica store: %w", err)
	}
	var clockOpts []hlc.Option
	if cfg.LastHLC != 0 {
		clockOpts = append(clockOpts, hlc.WithStart(hlc.FromUint64(cfg.LastHLC)))
	}
	return &Workspace{
		Dir:    dir,
		Config: cfg,
		FS:     fst,
		Store:  st,
		HLC:    hlc.NewClock(nowFn, clockOpts...),
		Now:    nowFn,
		Rand:   rnd,
	}, nil
}

// A lost author tip can be a revocation. Check the same local evidence
// on normal startup and when validating an archived replica.
func verifyReplica(replica *sync.MemStore, cfg *Config) error {
	id, ok := replica.NetworkID()
	if !ok || !strings.EqualFold(cfg.NetworkID, id.String()) {
		return errors.New("missing Genesis or inconsistent network ID")
	}
	for key, author := range cfg.Authors {
		if author.Seq == 0 {
			continue
		}
		h, err := hex.DecodeString(author.LastOpHash)
		if err != nil || len(h) != len(oplog.Hash{}) {
			return errors.New("invalid recorded author operation hash")
		}
		copies, ok := replica.GetOps(oplog.Hash(h))
		if !ok {
			return errors.New("replica is missing a recorded author operation")
		}
		op, err := oplog.Decode(copies[0])
		if err != nil || !bytes.Equal(op.Network, id[:]) || !strings.EqualFold(hex.EncodeToString(op.Author.Key), key) ||
			op.Author.Incarnation != author.Incarnation || op.Seq != author.Seq {
			return errors.New("inconsistent recorded author operation")
		}
	}
	return nil
}

func decodeConfig(raw []byte) (*Config, error) {
	var cfg Config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, fmt.Errorf("decode config: %w", err)
	}
	if cfg.Version != 1 {
		return nil, fmt.Errorf("unsupported config version %d", cfg.Version)
	}
	if err := cfg.Rotation.validate(); err != nil {
		return nil, err
	}
	if cfg.Authors == nil {
		cfg.Authors = map[string]AuthorState{}
	}
	if cfg.BundleSeq == nil {
		cfg.BundleSeq = map[string]uint64{}
	}
	return &cfg, nil
}

// CreateWorkspace initializes a brand-new workspace at dir. It fails if config.json already exists.
func CreateWorkspace(dir string, cfg *Config, nowFn func() int64, rnd io.Reader) (*Workspace, error) {
	if nowFn == nil {
		nowFn = func() int64 { return time.Now().UnixMilli() }
	}
	if rnd == nil {
		rnd = rand.Reader
	}
	cfgPath := filepath.Join(dir, "config.json")
	if _, err := os.Stat(cfgPath); err == nil {
		return nil, fmt.Errorf("workspace already initialized at %s", dir)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("check workspace: %w", err)
	}
	if err := os.MkdirAll(dir, dirMode); err != nil {
		return nil, fmt.Errorf("create state dir: %w", err)
	}
	if cfg.Authors == nil {
		cfg.Authors = map[string]AuthorState{}
	}
	if cfg.BundleSeq == nil {
		cfg.BundleSeq = map[string]uint64{}
	}
	fst := newFileStorage(filepath.Join(dir, "store"))
	st, err := sync.OpenStorageStore(fst)
	if err != nil {
		return nil, fmt.Errorf("create replica store: %w", err)
	}
	var clockOpts []hlc.Option
	if cfg.LastHLC != 0 {
		clockOpts = append(clockOpts, hlc.WithStart(hlc.FromUint64(cfg.LastHLC)))
	}
	w := &Workspace{
		Dir:    dir,
		Config: cfg,
		FS:     fst,
		Store:  st,
		HLC:    hlc.NewClock(nowFn, clockOpts...),
		Now:    nowFn,
		Rand:   rnd,
	}
	if err := w.saveConfigExclusive(); err != nil {
		return nil, err
	}
	return w, nil
}

// SaveConfig atomically writes config.json with mode 0600.
func (w *Workspace) SaveConfig() error {
	b, err := json.MarshalIndent(w.Config, "", "  ")
	if err != nil {
		return err
	}
	return writeFile0600(filepath.Join(w.Dir, "config.json"), b)
}

func (w *Workspace) saveConfigExclusive() error {
	b, err := json.MarshalIndent(w.Config, "", "  ")
	if err != nil {
		return err
	}
	return writeFile0600Exclusive(filepath.Join(w.Dir, "config.json"), b)
}

// NetworkID returns the 32-byte network ID.
func (w *Workspace) NetworkID() (chain.Hash, error) {
	if h, ok := w.Store.NetworkID(); ok {
		return h, nil
	}
	b, err := hex.DecodeString(w.Config.NetworkID)
	if err != nil || len(b) != crypto.HashSize {
		return chain.Hash{}, errors.New("invalid network_id in config")
	}
	return chain.Hash(b), nil
}

// Chain builds a chain.Chain from all AUMs in the local store.
func (w *Workspace) Chain() (*chain.Chain, error) {
	entries, err := w.Store.ChainEntries()
	if err != nil {
		return nil, err
	}
	type item struct {
		hash    chain.Hash
		raw     []byte
		prev    chain.Hash
		hasPrev bool
	}
	items := make(map[chain.Hash]item, len(entries))
	order := make([]chain.Hash, 0, len(entries))
	for _, e := range entries {
		h := chain.Hash(e.AUMHash)
		raw, prev, hasPrev, ok := w.Store.GetAUM(h)
		if !ok {
			continue
		}
		items[h] = item{hash: h, raw: raw, prev: prev, hasPrev: hasPrev}
		order = append(order, h)
	}
	c := chain.New()
	applied := make(map[chain.Hash]bool, len(items))
	for len(applied) < len(items) {
		progressed := false
		for _, h := range order {
			if applied[h] {
				continue
			}
			it := items[h]
			if it.hasPrev && !applied[it.prev] {
				continue
			}
			if _, err := c.Add(it.raw); err != nil {
				return nil, fmt.Errorf("replay aum %x: %w", h[:8], err)
			}
			applied[h] = true
			progressed = true
		}
		if !progressed {
			return nil, errors.New("unresolvable AUM parent in local store")
		}
	}
	if head, ok := w.Store.PinnedHead(); ok {
		netID, _ := w.Store.NetworkID()
		if err := c.Pin(chain.TrustedCheckpoint{NetworkID: netID, Head: head}); err != nil {
			return nil, err
		}
	}
	return c, nil
}

// OpSet builds an oplog.Set from all ops in the local store.
func (w *Workspace) OpSet() (*oplog.Set, error) {
	s := oplog.NewSet()
	for _, h := range w.Store.OpHashes() {
		copies, ok := w.Store.GetOps(h)
		if !ok {
			continue
		}
		for _, raw := range copies {
			if _, err := s.Add(raw); err != nil {
				return nil, fmt.Errorf("replay op %x: %w", h[:8], err)
			}
		}
	}
	return s, nil
}

// EvalState evaluates local and replicated operations at the later of
// the last local HLC and the injected wall clock, without ticking the HLC.
func (w *Workspace) EvalState() (*chain.Chain, *oplog.Set, *oplog.State, error) {
	ch, set, _, st, err := w.EvalAtNow()
	return ch, set, st, err
}

// EvalAtNow evaluates the log at max(HLC.Last(), Now()), returning the
// evaluator and its materialized state so callers can also query Evaluator.Seats().
func (w *Workspace) EvalAtNow() (*chain.Chain, *oplog.Set, *oplog.Evaluator, *oplog.State, error) {
	return w.evalAt(max(w.HLC.Last(), hlc.New(w.Now(), 0)))
}

func (w *Workspace) evalAt(nowHLC hlc.Timestamp) (*chain.Chain, *oplog.Set, *oplog.Evaluator, *oplog.State, error) {
	ch, err := w.Chain()
	if err != nil {
		return nil, nil, nil, nil, err
	}
	set, err := w.OpSet()
	if err != nil {
		return nil, nil, nil, nil, err
	}
	if _, ok := ch.Head(); !ok {
		return ch, set, nil, nil, errors.New("local chain has no Genesis")
	}
	ev := oplog.NewEvaluator(ch, set, nowHLC)
	return ch, set, ev, ev.State(), nil
}

// ChainPath returns the linear AUM path from Genesis to targetHead in topological order.
func (w *Workspace) ChainPath(targetHead chain.Hash) (raws [][]byte, hashes []chain.Hash, err error) {
	cur := targetHead
	for {
		raw, prev, hasPrev, ok := w.Store.GetAUM(cur)
		if !ok {
			return nil, nil, fmt.Errorf("missing AUM %x in local store", cur[:8])
		}
		raws = append(raws, raw)
		hashes = append(hashes, cur)
		if !hasPrev {
			break
		}
		cur = prev
	}
	slices.Reverse(raws)
	slices.Reverse(hashes)
	return raws, hashes, nil
}

// MissingAUMsForHead returns AUMs along Genesis..localHead that are after remoteHead.
func (w *Workspace) MissingAUMsForHead(localHead, remoteHead chain.Hash) ([][]byte, error) {
	if localHead == remoteHead {
		return nil, nil
	}
	raws, hashes, err := w.ChainPath(localHead)
	if err != nil {
		return nil, err
	}
	var zero chain.Hash
	if remoteHead == zero {
		return raws, nil
	}
	for i, h := range hashes {
		if h == remoteHead {
			if i+1 >= len(raws) {
				return nil, nil
			}
			return raws[i+1:], nil
		}
	}
	// Remote head is not on local winning path (or is unknown): send full path.
	return raws, nil
}

// KnownAuthoritySignKeys returns active non-revoked Node.sign_keys that hold
// the "authority" role in the local oplog state.
func (w *Workspace) KnownAuthoritySignKeys() map[[32]byte]bool {
	out := map[[32]byte]bool{}
	_, _, st, err := w.EvalState()
	if err != nil || st == nil {
		return out
	}
	for ek, fields := range st.Entities {
		if ek.Type != oplog.EntityNode {
			continue
		}
		rolesRaw, ok := fields[oplog.NodeRoles]
		if !ok {
			continue
		}
		var roles []string
		if err := unmarshalCBOR(rolesRaw, &roles); err != nil {
			continue
		}
		if !slices.Contains(roles, "authority") {
			continue
		}
		skRaw, ok := fields[oplog.NodeSignKey]
		if !ok {
			continue
		}
		var sk []byte
		if err := unmarshalCBOR(skRaw, &sk); err != nil || len(sk) != 32 {
			continue
		}
		out[[32]byte(sk)] = true
	}
	return out
}

// NextAuthorSeq returns (incarnation, seq, prevByAuthor) for signing the next Op.
// If forceNewIncarnation is true or no prior state exists, a fresh 63-bit
// random incarnation is started with seq=1.
func (w *Workspace) NextAuthorSeq(kid chain.KeyID, forceNewIncarnation bool) (inc uint64, seq uint64, prev []byte, err error) {
	kidHex := hex.EncodeToString(kid[:])
	st, ok := w.Config.Authors[kidHex]
	if !ok || forceNewIncarnation || st.Seq == 0 {
		inc, err = randomUint63(w.Rand)
		if err != nil {
			return 0, 0, nil, err
		}
		return inc, 1, nil, nil
	}
	prevBytes, err := hex.DecodeString(st.LastOpHash)
	if err != nil || len(prevBytes) != crypto.HashSize {
		// Corrupted local tracking: start a fresh incarnation safely.
		inc, err = randomUint63(w.Rand)
		if err != nil {
			return 0, 0, nil, err
		}
		return inc, 1, nil, nil
	}
	return st.Incarnation, st.Seq + 1, prevBytes, nil
}

// RecordAuthorOp updates local author tracking and persisted LastHLC after an op is stored.
func (w *Workspace) RecordAuthorOp(kid chain.KeyID, inc, seq uint64, opHash oplog.Hash, opTime uint64) error {
	kidHex := hex.EncodeToString(kid[:])
	w.Config.Authors[kidHex] = AuthorState{
		Incarnation: inc,
		Seq:         seq,
		LastOpHash:  hex.EncodeToString(opHash[:]),
	}
	if opTime > w.Config.LastHLC {
		w.Config.LastHLC = opTime
	}
	return w.SaveConfig()
}

// ResolveAdminKey loads either the specified keyIDHex or the workspace's active admin key.
func (w *Workspace) ResolveAdminKey(keyIDHex string, passphrase []byte, warn io.Writer) (*AdminKeyRecord, error) {
	if keyIDHex == "" {
		keyIDHex = w.Config.ActiveAdmin
	}
	if keyIDHex == "" {
		return nil, errors.New("no active admin key configured")
	}
	return LoadAdminKey(w.Dir, keyIDHex, passphrase, warn)
}

func randomUint63(rnd io.Reader) (uint64, error) {
	var b [8]byte
	if _, err := io.ReadFull(rnd, b[:]); err != nil {
		return 0, fmt.Errorf("read random bytes: %w", err)
	}
	v := binary.BigEndian.Uint64(b[:]) & math.MaxInt64
	if v == 0 {
		v = 1
	}
	return v, nil
}

// fileStorage implements env.Storage in a directory with 0600 files and 0700 dirs.
type fileStorage struct {
	root    string
	pending []env.Op
}

func newFileStorage(root string) *fileStorage {
	return &fileStorage{root: root}
}

func (s *fileStorage) pathFor(key string) (string, bool) {
	if key == "" || strings.Contains(key, "..") || strings.HasPrefix(key, "/") || strings.HasPrefix(key, "\\") {
		return "", false
	}
	clean := filepath.Clean(filepath.FromSlash(key))
	if clean == "." || strings.HasPrefix(clean, "..") {
		return "", false
	}
	return filepath.Join(s.root, clean), true
}

func (s *fileStorage) Get(key string) ([]byte, bool) {
	p, ok := s.pathFor(key)
	if !ok {
		return nil, false
	}
	for i := len(s.pending) - 1; i >= 0; i-- {
		if s.pending[i].Key == key {
			if s.pending[i].Delete {
				return nil, false
			}
			return bytes.Clone(s.pending[i].Val), true
		}
	}
	b, err := os.ReadFile(p) //nolint:gosec // G304: path validated inside s.root
	if err != nil {
		// Treat unreadable local policy as corrupt, never as absent.
		if strings.HasPrefix(key, "local/") && !errors.Is(err, os.ErrNotExist) {
			return nil, true
		}
		return nil, false
	}
	return b, true
}

func (s *fileStorage) Put(key string, val []byte) {
	s.pending = append(s.pending, env.Op{Key: key, Val: bytes.Clone(val)})
}

func (s *fileStorage) Delete(key string) {
	s.pending = append(s.pending, env.Op{Key: key, Delete: true})
}

func (s *fileStorage) Keys(prefix string) []string {
	keys, _ := s.listKeys(prefix)
	return keys
}

// ScanPrefix lets the replica loader distinguish an incomplete directory
// walk from a complete log with no matching operations.
func (s *fileStorage) ScanPrefix(prefix string, fn func(string, []byte) error) error {
	keys, err := s.listKeys(prefix)
	if err != nil {
		return err
	}
	for _, k := range keys {
		raw, ok := s.Get(k)
		if !ok {
			return fmt.Errorf("cannot load listed record %s", k)
		}
		if err := fn(k, raw); err != nil {
			return err
		}
	}
	return nil
}

func (s *fileStorage) listKeys(prefix string) ([]string, error) {
	set := map[string]struct{}{}
	if _, err := os.Lstat(s.root); err == nil {
		err = filepath.WalkDir(s.root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				return nil
			}
			if strings.HasPrefix(d.Name(), ".tmp-") {
				return nil
			}
			if !d.Type().IsRegular() || p == s.root {
				return fmt.Errorf("unexpected replica entry %s", p)
			}
			rel, relErr := filepath.Rel(s.root, p)
			if relErr != nil {
				return relErr
			}
			k := filepath.ToSlash(rel)
			if strings.HasPrefix(k, prefix) {
				set[k] = struct{}{}
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	for _, op := range s.pending {
		if !strings.HasPrefix(op.Key, prefix) {
			continue
		}
		if op.Delete {
			delete(set, op.Key)
		} else {
			set[op.Key] = struct{}{}
		}
	}
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	slices.Sort(out)
	return out, nil
}

func (s *fileStorage) Apply(b *env.Batch) error {
	if b == nil {
		return nil
	}
	for _, op := range b.Ops {
		if _, ok := s.pathFor(op.Key); !ok {
			return fmt.Errorf("invalid storage key %q", op.Key)
		}
	}
	s.pending = append(s.pending, b.Ops...)
	return nil
}

func (s *fileStorage) Sync() error {
	if len(s.pending) == 0 {
		return nil
	}
	for _, op := range s.pending {
		if _, ok := s.pathFor(op.Key); !ok {
			return fmt.Errorf("invalid storage key %q", op.Key)
		}
	}
	if err := os.MkdirAll(s.root, dirMode); err != nil {
		return err
	}
	for _, op := range s.pending {
		p, _ := s.pathFor(op.Key)
		if op.Delete {
			if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			continue
		}
		if err := writeFile0600(p, op.Val); err != nil {
			return err
		}
	}
	s.pending = nil
	return nil
}
