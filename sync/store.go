package sync

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"maps"
	"math"
	"slices"
	gosync "sync"

	"meshvpn.local/core/cbor"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/env"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
)

// StoredOp describes one distinct stored operation and all of its stored
// normalized copies (up to MaxCopiesPerOp, sorted bytewise by author signature).
type StoredOp struct {
	Hash        oplog.Hash
	AuthorKey   [32]byte
	Incarnation uint64
	Seq         uint64
	Time        uint64
	Copies      [][]byte
}

// SubmitResult describes the outcome of Store.SubmitAndCommitOp.
type SubmitResult struct {
	Status      uint8
	OpHash      oplog.Hash
	Reason      string
	TriggerSync bool
}

// IngestResult describes the outcome of Store.IngestOp under the storage rule.
type IngestResult struct {
	OpHash       oplog.Hash
	CopiesHash   crypto.Hash
	HasCopiesSig bool
	Added        bool
	RejectReason string
	DecodeErr    error
}

// Store is the authority-local storage interface over the trust chain and
// operation log set (spec/proto/authority/README.md §4–5, §7).
type Store interface {
	NetworkID() (chain.Hash, bool)
	ChainHead() (chain.Hash, bool)
	ChainState(h chain.Hash) (*chain.State, bool)
	SignerStatus(trustHead chain.Hash, kid chain.KeyID) chain.SignerStatus
	ChainTreeDigest() (crypto.Hash, error)
	ChainEntries() ([]ChainDigestEntry, error)
	GetAUM(h chain.Hash) (raw []byte, prev chain.Hash, hasPrev bool, ok bool)
	ChainPath(head chain.Hash) ([][]byte, error)
	AddAUM(raw []byte) (chain.Outcome, chain.Hash, error)
	AddAUMsAtomic(raws [][]byte) ([]chain.Hash, error)

	HasOp(h oplog.Hash) bool
	HasExactOp(h oplog.Hash, raw []byte) bool
	PutOp(raw []byte) (h oplog.Hash, added bool, err error)
	GetOps(h oplog.Hash) ([][]byte, bool)
	CopiesHash(h oplog.Hash) (crypto.Hash, bool)
	OpHashes() []oplog.Hash
	OpDigestEntries() ([]OpDigestEntry, error)
	OpDigestEntriesWithPrefix(prefix []byte) ([]OpDigestEntry, error)
	OpCount() uint64
	OpsDigest() (crypto.Hash, error)
	AuthorFrontiers() ([]AuthorFrontier, error)
	OpsByAuthorAfter(key [32]byte, inc uint64, afterSeq uint64, afterHash *oplog.Hash) []StoredOp

	// SubmitAndCommitOp stages optional AUMs, applies the time-independent
	// storage rule (§4.1), commits AUMs and normalized op atomically, and
	// evaluates the op at now.
	SubmitAndCommitOp(expectedNet chain.Hash, aums [][]byte, rawOp []byte, now hlc.Timestamp) (SubmitResult, error)

	// IngestOp checks rawOp against the time-independent storage rule (§4.1)
	// and stores the normalized copy if valid.
	IngestOp(expectedNet chain.Hash, rawOp []byte) (IngestResult, error)

	// OplogState returns a defensive mutable clone of the materialized oplog
	// State at now.
	OplogState(now hlc.Timestamp) (*oplog.State, error)
	// OplogStateSnapshot returns an immutable cached snapshot of the
	// materialized oplog State at now without cloning. Callers MUST NOT mutate
	// the returned State or any map or slice reachable from it.
	OplogStateSnapshot(now hlc.Timestamp) (*oplog.State, error)
	StateDigest(now hlc.Timestamp) (crypto.Hash, error)
}

// BatchIngester is optionally implemented by Store implementations to validate
// and commit a batch of incoming ops under a single lock and storage sync.
type BatchIngester interface {
	IngestOps(expectedNet chain.Hash, rawOps [][]byte) ([]IngestResult, error)
}

// FrontierPrefixHasher is optionally implemented by Store implementations to
// compute an author's FrontierHash and op count over ops with seq <= maxSeq.
type FrontierPrefixHasher interface {
	AuthorPrefixFrontier(key [32]byte, inc uint64, maxSeq uint64) (af AuthorFrontier, opCount uint64, ok bool)
}

// AuthorPrefixLimit identifies an author incarnation and maximum inclusive
// sequence number for subset digest calculations.
type AuthorPrefixLimit struct {
	Key         [32]byte
	Incarnation uint64
	MaxSeq      uint64
}

// PrefixOpsDigester is optionally implemented by Store implementations to
// compute ops_digest over the subset of stored ops matching one of the given
// (Key, Incarnation) pairs with seq <= MaxSeq.
type PrefixOpsDigester interface {
	PrefixOpsDigest(limits []AuthorPrefixLimit) (digest crypto.Hash, opCount uint64, ok bool)
}

type aumMeta struct {
	prev        chain.Hash
	hasPrev     bool
	keyNotAfter uint64
}

type authorInc struct {
	key [32]byte
	inc uint64
}

func compareAuthorInc(a, b authorInc) int {
	if c := bytes.Compare(a.key[:], b.key[:]); c != 0 {
		return c
	}
	if a.inc < b.inc {
		return -1
	}
	if a.inc > b.inc {
		return 1
	}
	return 0
}

type opCopyEntry struct {
	sig [crypto.SignatureSize]byte
	raw string
}

type opEntry struct {
	hash        oplog.Hash
	authorKey   [32]byte
	incarnation uint64
	seq         uint64
	time        uint64
	copies      []opCopyEntry // sorted ascending by sig, len in 1..MaxCopiesPerOp
	copiesHash  crypto.Hash
}

func (e *opEntry) planAddCopy(sig [crypto.SignatureSize]byte) (added bool, evicted string) {
	for _, c := range e.copies {
		if c.sig == sig {
			return false, ""
		}
	}
	if len(e.copies) < MaxCopiesPerOp {
		return true, ""
	}
	last := e.copies[MaxCopiesPerOp-1]
	if bytes.Compare(sig[:], last.sig[:]) >= 0 {
		return false, ""
	}
	return true, last.raw
}

func (e *opEntry) applyAddCopy(sig [crypto.SignatureSize]byte, normRaw string) (added bool, evicted string) {
	added, evicted = e.planAddCopy(sig)
	if !added {
		return false, ""
	}
	if evicted != "" {
		e.copies[MaxCopiesPerOp-1] = opCopyEntry{sig: sig, raw: normRaw}
	} else {
		e.copies = append(e.copies, opCopyEntry{sig: sig, raw: normRaw})
	}
	slices.SortFunc(e.copies, func(a, b opCopyEntry) int {
		return bytes.Compare(a.sig[:], b.sig[:])
	})
	e.recomputeCopiesHash()
	return true, evicted
}

func (e *opEntry) recomputeCopiesHash() {
	sigs := make([][]byte, len(e.copies))
	for i := range e.copies {
		sigs[i] = e.copies[i].sig[:]
	}
	e.copiesHash = hashNormCopies(sigs)
}

type authorState struct {
	sortedOps  []*opEntry // distinct ops sorted ascending by (seq, hash)
	pendingOps []*opEntry // newly added ops not yet merged into sortedOps
	dirtySort  bool
}

func compareOpBySeqHash(a, b *opEntry) int {
	if a.seq != b.seq {
		if a.seq < b.seq {
			return -1
		}
		return 1
	}
	return bytes.Compare(a.hash[:], b.hash[:])
}

func (as *authorState) add(e *opEntry) {
	if !as.dirtySort && (len(as.sortedOps) == 0 || compareOpBySeqHash(as.sortedOps[len(as.sortedOps)-1], e) < 0) {
		as.sortedOps = append(as.sortedOps, e)
		return
	}
	as.pendingOps = append(as.pendingOps, e)
	as.dirtySort = true
}

func (as *authorState) ensureSorted() {
	if !as.dirtySort {
		return
	}
	as.sortedOps = mergeSortedOpEntries(as.sortedOps, as.pendingOps, compareOpBySeqHash)
	as.pendingOps = as.pendingOps[:0]
	as.dirtySort = false
}

func mergeSortedOpEntries(sorted, pending []*opEntry, cmp func(a, b *opEntry) int) []*opEntry {
	if len(pending) == 0 {
		return sorted
	}
	if len(sorted) == 0 {
		slices.SortFunc(pending, cmp)
		out := make([]*opEntry, len(pending))
		copy(out, pending)
		return out
	}
	if len(pending) == 1 {
		e := pending[0]
		idx, _ := slices.BinarySearchFunc(sorted, e, cmp)
		sorted = append(sorted, nil)
		copy(sorted[idx+1:], sorted[idx:])
		sorted[idx] = e
		return sorted
	}
	slices.SortFunc(pending, cmp)
	merged := make([]*opEntry, 0, len(sorted)+len(pending))
	i, j := 0, 0
	for i < len(sorted) && j < len(pending) {
		if cmp(sorted[i], pending[j]) <= 0 {
			merged = append(merged, sorted[i])
			i++
		} else {
			merged = append(merged, pending[j])
			j++
		}
	}
	merged = append(merged, sorted[i:]...)
	merged = append(merged, pending[j:]...)
	return merged
}

func compareOpByHash(a, b *opEntry) int {
	return bytes.Compare(a.hash[:], b.hash[:])
}

// MemStore is a deterministic in-memory implementation of Store, optionally
// backed by an env.Storage for crash-recovery simulation and durability.
type MemStore struct {
	mu      gosync.RWMutex
	storage env.Storage

	chain        *chain.Chain
	aumOrder     []chain.Hash
	aumMeta      map[chain.Hash]aumMeta
	knownKeys    map[chain.KeyID]chain.KeyDef
	dirtyChain   bool
	cachedTree   crypto.Hash
	cachedAUMs   []ChainDigestEntry
	chainVersion uint64

	opSet            *oplog.Set
	ops              map[oplog.Hash]*opEntry
	sortedOps        []*opEntry // all ops sorted ascending by hash
	pendingNewOps    []*opEntry // new ops not yet merged into sortedOps
	dirtyOpsDigest   bool
	cachedOpsDig     crypto.Hash
	byAuthor         map[authorInc]*authorState
	sortedAuthors    []authorInc
	dirtyAuthorsList bool
	dirtyAuthors     map[authorInc]struct{}
	frontierCache    map[authorInc]AuthorFrontier
	cachedFrontiers  []AuthorFrontier
	dirtyFrontiers   bool

	stateVersion        uint64
	cachedStateOK       bool
	cachedStateVer      uint64
	cachedStateHead     chain.Hash
	cachedStateChainVer uint64
	cachedStateMin      hlc.Timestamp
	cachedStateMax      hlc.Timestamp
	cachedState         *oplog.State
	cachedStateDigestOK bool
	cachedStateDigest   crypto.Hash
	// replay continues the last evaluation when ops are only added. It is
	// nil until the first evaluation and after any other mutation.
	replay         *oplog.Replay
	stateEvalCount uint64
}

// NewMemStore creates an empty in-memory Store.
func NewMemStore() *MemStore {
	return &MemStore{
		chain:          chain.New(),
		aumMeta:        map[chain.Hash]aumMeta{},
		knownKeys:      map[chain.KeyID]chain.KeyDef{},
		dirtyChain:     true,
		opSet:          oplog.NewSet(),
		ops:            map[oplog.Hash]*opEntry{},
		dirtyOpsDigest: true,
		byAuthor:       map[authorInc]*authorState{},
		dirtyAuthors:   map[authorInc]struct{}{},
		frontierCache:  map[authorInc]AuthorFrontier{},
		dirtyFrontiers: true,
	}
}

func scanStoragePrefix(s env.Storage, prefix string, fn func(key string, val []byte) error) error {
	if ps, ok := s.(env.PrefixScanner); ok {
		return ps.ScanPrefix(prefix, fn)
	}
	for _, k := range s.Keys(prefix) {
		raw, ok := s.Get(k)
		if !ok {
			return fmt.Errorf("sync: cannot load listed record %s", k)
		}
		if err := fn(k, raw); err != nil {
			return err
		}
	}
	return nil
}

// OpenStorageStore creates a MemStore backed by s, loading any previously
// persisted AUMs and ops in deterministic topological/sorted order.
// A configured ChainPinKey must verify before the store becomes usable.
func OpenStorageStore(s env.Storage) (*MemStore, error) {
	ms := NewMemStore()
	ms.storage = s
	if s == nil {
		return ms, nil
	}

	// Load all AUMs and apply in topological order (parents before children).
	type loadedAUM struct {
		raw     []byte
		hash    chain.Hash
		prev    chain.Hash
		hasPrev bool
	}
	byHash := make(map[chain.Hash]loadedAUM)
	var hashes []chain.Hash
	err := scanStoragePrefix(s, "aum/", func(k string, raw []byte) error {
		rawCopy := bytes.Clone(raw)
		a, err := chain.Decode(rawCopy)
		if err != nil {
			return fmt.Errorf("sync: load %s: %w", k, err)
		}
		h, err := a.Hash()
		if err != nil {
			return fmt.Errorf("sync: hash %s: %w", k, err)
		}
		la := loadedAUM{raw: rawCopy, hash: h}
		if len(a.Prev) == crypto.HashSize {
			la.prev = chain.Hash(a.Prev)
			la.hasPrev = true
		}
		byHash[h] = la
		hashes = append(hashes, h)
		return nil
	})
	if err != nil {
		return nil, err
	}
	slices.SortFunc(hashes, func(a, b chain.Hash) int { return bytes.Compare(a[:], b[:]) })
	applied := map[chain.Hash]bool{}
	for len(applied) < len(hashes) {
		progressed := false
		for _, h := range hashes {
			if applied[h] {
				continue
			}
			la := byHash[h]
			if la.hasPrev && !applied[la.prev] {
				continue
			}
			if _, _, err := ms.addAUMMemoryOnly(la.raw); err != nil {
				return nil, fmt.Errorf("sync: replay aum %x: %w", h[:8], err)
			}
			applied[h] = true
			progressed = true
		}
		if !progressed {
			return nil, fmt.Errorf("sync: unresolvable AUM parent cycle in storage")
		}
	}

	// Load all ops in key order (using PrefixScanner when available).
	err = scanStoragePrefix(s, "op/", func(k string, raw []byte) error {
		if _, _, _, err := ms.putOpMemoryOnly(raw); err != nil {
			return fmt.Errorf("sync: load %s: %w", k, err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if err := ms.loadPin(); err != nil {
		return nil, err
	}
	return ms, nil
}

// NetworkID returns the Genesis aum_hash, or false if Genesis has not been added.
func (s *MemStore) NetworkID() (chain.Hash, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.chain.NetworkID()
}

// ChainHead returns the winning chain head aum_hash.
func (s *MemStore) ChainHead() (chain.Hash, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.chain.Head()
}

// ChainState returns the chain state at h.
func (s *MemStore) ChainState(h chain.Hash) (*chain.State, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.chain.State(h)
}

// SignerStatus delegates to chain.Chain.SignerStatus.
func (s *MemStore) SignerStatus(trustHead chain.Hash, kid chain.KeyID) chain.SignerStatus {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.chain.SignerStatus(trustHead, kid)
}

func (s *MemStore) refreshChainCacheLocked() error {
	if !s.dirtyChain {
		return nil
	}
	entries := make([]ChainDigestEntry, 0, len(s.aumOrder))
	for _, h := range s.aumOrder {
		sigs, ok := s.chain.Signatures(h)
		if !ok {
			continue
		}
		sh, err := SigsHash(sigs)
		if err != nil {
			return err
		}
		hCopy := h
		shCopy := sh
		entries = append(entries, ChainDigestEntry{
			AUMHash:  bytes.Clone(hCopy[:]),
			SigsHash: bytes.Clone(shCopy[:]),
		})
	}
	slices.SortFunc(entries, func(a, b ChainDigestEntry) int {
		return bytes.Compare(a.AUMHash, b.AUMHash)
	})
	dig, err := ChainTreeDigest(entries)
	if err != nil {
		return err
	}
	s.cachedAUMs = entries
	s.cachedTree = dig
	s.dirtyChain = false
	return nil
}

// ChainTreeDigest returns the chain_tree_digest over all accepted AUMs.
func (s *MemStore) ChainTreeDigest() (crypto.Hash, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.refreshChainCacheLocked(); err != nil {
		return crypto.Hash{}, err
	}
	return s.cachedTree, nil
}

// ChainEntries returns all accepted AUM entries sorted by AUMHash.
func (s *MemStore) ChainEntries() ([]ChainDigestEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.refreshChainCacheLocked(); err != nil {
		return nil, err
	}
	out := make([]ChainDigestEntry, len(s.cachedAUMs))
	for i, e := range s.cachedAUMs {
		out[i] = ChainDigestEntry{
			AUMHash:  bytes.Clone(e.AUMHash),
			SigsHash: bytes.Clone(e.SigsHash),
		}
	}
	return out, nil
}

// GetAUM returns the canonical CBOR of AUM h (with merged signatures) and its parent info.
func (s *MemStore) GetAUM(h chain.Hash) (raw []byte, prev chain.Hash, hasPrev bool, ok bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	raw, ok = s.chain.Encoded(h)
	if !ok {
		return nil, chain.Hash{}, false, false
	}
	m := s.aumMeta[h]
	return raw, m.prev, m.hasPrev, true
}

// ChainPath returns the linear AUM path from Genesis to head in topological order.
func (s *MemStore) ChainPath(head chain.Hash) ([][]byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var rev [][]byte
	cur := head
	for {
		raw, ok := s.chain.Encoded(cur)
		if !ok {
			return nil, fmt.Errorf("sync: missing AUM %x", cur[:8])
		}
		rev = append(rev, raw)
		m := s.aumMeta[cur]
		if !m.hasPrev {
			break
		}
		cur = m.prev
	}
	slices.Reverse(rev)
	return rev, nil
}

func (s *MemStore) addAUMMemoryOnly(raw []byte) (chain.Outcome, chain.Hash, error) {
	a, err := chain.Decode(raw)
	if err != nil {
		return 0, chain.Hash{}, err
	}
	h, err := a.Hash()
	if err != nil {
		return 0, chain.Hash{}, err
	}
	out, err := s.chain.Add(raw)
	if err != nil {
		return 0, chain.Hash{}, err
	}
	if out == chain.Accepted {
		s.aumOrder = append(s.aumOrder, h)
		var m aumMeta
		if len(a.Prev) == crypto.HashSize {
			m.prev = chain.Hash(a.Prev)
			m.hasPrev = true
		}
		if a.Key != nil {
			s.knownKeys[a.Key.ID()] = *a.Key
			m.keyNotAfter = a.Key.NotAfter
		}
		s.aumMeta[h] = m
		s.chainVersion++
	}
	s.dirtyChain = true
	s.invalidateStateCacheLocked()
	return out, h, nil
}

// AddAUM validates and adds one AUM to the store.
func (s *MemStore) AddAUM(raw []byte) (chain.Outcome, chain.Hash, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.storage == nil {
		return s.addAUMMemoryOnly(raw)
	}
	before := len(s.aumOrder)
	hashes, err := s.addAUMsAtomicLocked([][]byte{raw})
	if err != nil {
		return 0, chain.Hash{}, err
	}
	if len(s.aumOrder) == before {
		return chain.Merged, hashes[0], nil
	}
	return chain.Accepted, hashes[0], nil
}

// AddAUMsAtomic validates all raws in order against a staging chain and only
// commits them to the store if every AUM succeeds.
func (s *MemStore) AddAUMsAtomic(raws [][]byte) ([]chain.Hash, error) {
	if len(raws) == 0 {
		return nil, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.addAUMsAtomicLocked(raws)
}

func (s *MemStore) addAUMsAtomicLocked(raws [][]byte) ([]chain.Hash, error) {
	staging, _, err := s.cloneChainForStagingLocked()
	if err != nil {
		return nil, err
	}
	hashes := make([]chain.Hash, len(raws))
	for i, raw := range raws {
		a, err := chain.Decode(raw)
		if err != nil {
			return nil, err
		}
		h, err := a.Hash()
		if err != nil {
			return nil, err
		}
		if _, err := staging.Add(raw); err != nil {
			return nil, err
		}
		hashes[i] = h
	}

	// Publish grants and changes to fork choice only after durable storage
	// acknowledges the normalized records. Keep the live chain's local pin.
	if s.storage != nil {
		var b env.Batch
		for _, h := range hashes {
			enc, _ := staging.Encoded(h)
			b.Put("aum/"+hex.EncodeToString(h[:]), enc)
		}
		if err := s.storage.Apply(&b); err != nil {
			return nil, err
		}
		if err := s.storage.Sync(); err != nil {
			return nil, err
		}
	}
	for _, raw := range raws {
		if _, _, err := s.addAUMMemoryOnly(raw); err != nil {
			return nil, err
		}
	}
	return hashes, nil
}

func (s *MemStore) cloneChainForStagingLocked() (*chain.Chain, map[chain.KeyID]chain.KeyDef, error) {
	c := chain.New()
	for _, h := range s.aumOrder {
		raw, ok := s.chain.Encoded(h)
		if !ok {
			continue
		}
		if _, err := c.Add(raw); err != nil {
			return nil, nil, err
		}
	}
	keys := make(map[chain.KeyID]chain.KeyDef, len(s.knownKeys))
	for k, v := range s.knownKeys {
		keys[k] = v
	}
	return c, keys, nil
}

// HasOp reports whether op_hash h is present in the store.
func (s *MemStore) HasOp(h oplog.Hash) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, ok := s.ops[h]
	return ok
}

// HasExactOp reports whether the exact raw bytes for op_hash h are stored.
func (s *MemStore) HasExactOp(h oplog.Hash, raw []byte) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	e, ok := s.ops[h]
	if !ok {
		return false
	}
	target := string(raw)
	for _, c := range e.copies {
		if c.raw == target {
			return true
		}
	}
	return false
}

// CopiesHash returns the copies_hash of the stored copies of h.
func (s *MemStore) CopiesHash(h oplog.Hash) (crypto.Hash, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	e, ok := s.ops[h]
	if !ok {
		return crypto.Hash{}, false
	}
	return e.copiesHash, true
}

func extractAuthorSig(op *oplog.Op) (chain.KeyID, [crypto.SignatureSize]byte, bool) {
	var kid chain.KeyID
	var sig [crypto.SignatureSize]byte
	if len(op.Author.Key) != len(kid) {
		return kid, sig, false
	}
	copy(kid[:], op.Author.Key)
	for _, p := range op.Signatures {
		if bytes.Equal(p.KeyID, kid[:]) && len(p.Sig) == crypto.SignatureSize {
			copy(sig[:], p.Sig)
			return kid, sig, true
		}
	}
	return kid, sig, false
}

func normalizeOpForAuthor(op *oplog.Op, kid chain.KeyID, sig [crypto.SignatureSize]byte, raw []byte) (*oplog.Op, []byte, error) {
	if len(raw) > 0 && len(op.Signatures) == 1 && bytes.Equal(op.Signatures[0].KeyID, kid[:]) && len(op.Signatures[0].Sig) == crypto.SignatureSize {
		return op, raw, nil
	}
	norm := *op
	norm.Signatures = []chain.Signature{{
		KeyID: bytes.Clone(kid[:]),
		Sig:   bytes.Clone(sig[:]),
	}}
	enc, err := norm.Encode()
	if err != nil {
		return nil, nil, err
	}
	return &norm, enc, nil
}

func opStorageKey(h oplog.Hash, raw []byte) string {
	copyHash := crypto.Sum(raw)
	return "op/" + hex.EncodeToString(h[:]) + "/" + hex.EncodeToString(copyHash[:8])
}

func (s *MemStore) applyNormalizedOpLocked(op *oplog.Op, h oplog.Hash, sig [crypto.SignatureSize]byte, normRaw []byte) (added bool, evicted string, isNewOp bool) {
	normStr := string(normRaw)
	if e, ok := s.ops[h]; ok {
		added, _ = e.planAddCopy(sig)
		if !added {
			return false, "", false
		}
		s.opSet.AddDecoded(op, h, normRaw)
		added, evicted = e.applyAddCopy(sig, normStr)
		s.dirtyOpsDigest = true
		return added, evicted, false
	}

	s.opSet.AddDecoded(op, h, normRaw)
	var ak [32]byte
	copy(ak[:], op.Author.Key)
	e := &opEntry{
		hash:        h,
		authorKey:   ak,
		incarnation: op.Author.Incarnation,
		seq:         op.Seq,
		time:        op.Time,
		copies:      []opCopyEntry{{sig: sig, raw: normStr}},
	}
	e.recomputeCopiesHash()
	s.ops[h] = e
	if len(s.pendingNewOps) == 0 && (len(s.sortedOps) == 0 || compareOpByHash(s.sortedOps[len(s.sortedOps)-1], e) < 0) {
		s.sortedOps = append(s.sortedOps, e)
	} else {
		s.pendingNewOps = append(s.pendingNewOps, e)
	}
	s.dirtyOpsDigest = true

	ai := authorInc{key: ak, inc: op.Author.Incarnation}
	as, ok := s.byAuthor[ai]
	if !ok {
		as = &authorState{}
		s.byAuthor[ai] = as
		s.dirtyAuthorsList = true
	}
	as.add(e)
	s.dirtyAuthors[ai] = struct{}{}
	s.dirtyFrontiers = true
	return true, "", true
}

func (s *MemStore) putNormalizedOpMemoryOnly(op *oplog.Op, h oplog.Hash, sig [crypto.SignatureSize]byte, normRaw []byte) (added bool, evicted string, err error) {
	added, evicted, isNewOp := s.applyNormalizedOpLocked(op, h, sig, normRaw)
	if !added {
		return false, "", nil
	}
	if isNewOp {
		s.invalidateStateCacheForNewOpLocked()
	} else {
		s.invalidateStateCacheLocked()
	}
	return true, evicted, nil
}

func (s *MemStore) putOpMemoryOnly(raw []byte) (oplog.Hash, bool, string, error) {
	op, err := oplog.Decode(raw)
	if err != nil {
		return oplog.Hash{}, false, "", err
	}
	if op.Seq > math.MaxInt64 || op.Author.Incarnation > math.MaxInt64 || op.Time > math.MaxInt64 {
		return oplog.Hash{}, false, "", ErrBadInteger
	}
	h, err := op.Hash()
	if err != nil {
		return oplog.Hash{}, false, "", err
	}
	kid, sig, ok := extractAuthorSig(op)
	if !ok {
		return oplog.Hash{}, false, "", ErrBadSignature
	}
	normOp, normRaw, err := normalizeOpForAuthor(op, kid, sig, raw)
	if err != nil {
		return oplog.Hash{}, false, "", err
	}
	added, evicted, err := s.putNormalizedOpMemoryOnly(normOp, h, sig, normRaw)
	return h, added, evicted, err
}

// PutOp decodes, normalizes to the author signature pair, and stores an op copy
// (keeping at most MaxCopiesPerOp bytewise smallest signatures per op_hash).
func (s *MemStore) PutOp(raw []byte) (oplog.Hash, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	op, err := oplog.Decode(raw)
	if err != nil {
		return oplog.Hash{}, false, err
	}
	if op.Seq > math.MaxInt64 || op.Author.Incarnation > math.MaxInt64 || op.Time > math.MaxInt64 {
		return oplog.Hash{}, false, ErrBadInteger
	}
	h, err := op.Hash()
	if err != nil {
		return oplog.Hash{}, false, err
	}
	kid, sig, ok := extractAuthorSig(op)
	if !ok {
		return oplog.Hash{}, false, ErrBadSignature
	}
	normOp, normRaw, err := normalizeOpForAuthor(op, kid, sig, raw)
	if err != nil {
		return oplog.Hash{}, false, err
	}
	added, evicted := s.planAddOpLocked(h, sig)
	if !added {
		return h, false, nil
	}
	if s.storage != nil {
		var b env.Batch
		b.Put(opStorageKey(h, normRaw), normRaw)
		if evicted != "" {
			b.Delete(opStorageKey(h, []byte(evicted)))
		}
		if err := s.storage.Apply(&b); err != nil {
			return oplog.Hash{}, false, err
		}
		if err := s.storage.Sync(); err != nil {
			return oplog.Hash{}, false, err
		}
	}
	if _, _, err := s.putNormalizedOpMemoryOnly(normOp, h, sig, normRaw); err != nil {
		return oplog.Hash{}, false, err
	}
	return h, true, nil
}

func (s *MemStore) planAddOpLocked(h oplog.Hash, sig [crypto.SignatureSize]byte) (added bool, evicted string) {
	if e, ok := s.ops[h]; ok {
		return e.planAddCopy(sig)
	}
	return true, ""
}

// GetOps returns all stored raw copies of op_hash h in deterministic sorted order.
func (s *MemStore) GetOps(h oplog.Hash) ([][]byte, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	e, ok := s.ops[h]
	if !ok || len(e.copies) == 0 {
		return nil, false
	}
	out := make([][]byte, len(e.copies))
	for i, c := range e.copies {
		out[i] = []byte(c.raw)
	}
	return out, true
}

func (s *MemStore) refreshSortedOpsLocked() {
	if len(s.pendingNewOps) == 0 {
		return
	}
	s.sortedOps = mergeSortedOpEntries(s.sortedOps, s.pendingNewOps, compareOpByHash)
	s.pendingNewOps = s.pendingNewOps[:0]
}

func (s *MemStore) refreshOpsDigestLocked() {
	s.refreshSortedOpsLocked()
	if !s.dirtyOpsDigest {
		return
	}
	h := crypto.NewHasher()
	h.Write(labelOpsSet)
	var lenBuf [8]byte
	binary.BigEndian.PutUint64(lenBuf[:], uint64(len(s.sortedOps)))
	h.Write(lenBuf[:])
	for _, e := range s.sortedOps {
		h.Write(e.hash[:])
		h.Write(e.copiesHash[:])
	}
	h.Sum(s.cachedOpsDig[:0])
	s.dirtyOpsDigest = false
}

func (s *MemStore) refreshFrontiersLocked() error {
	if !s.dirtyFrontiers {
		return nil
	}
	for ai := range s.dirtyAuthors {
		as := s.byAuthor[ai]
		if as == nil {
			continue
		}
		as.ensureSorted()
		af, err := frontierFromSortedOps(ai.key, ai.inc, as.sortedOps)
		if err != nil {
			return err
		}
		s.frontierCache[ai] = af
	}
	clear(s.dirtyAuthors)
	if s.dirtyAuthorsList {
		authors := make([]authorInc, 0, len(s.byAuthor))
		for ai := range s.byAuthor {
			authors = append(authors, ai)
		}
		slices.SortFunc(authors, compareAuthorInc)
		s.sortedAuthors = authors
		s.dirtyAuthorsList = false
	}
	frontiers := make([]AuthorFrontier, len(s.sortedAuthors))
	for i, ai := range s.sortedAuthors {
		frontiers[i] = s.frontierCache[ai]
	}
	s.cachedFrontiers = frontiers
	s.dirtyFrontiers = false
	return nil
}

// OpHashes returns all stored op_hashes in strictly ascending order.
func (s *MemStore) OpHashes() []oplog.Hash {
	s.mu.RLock()
	if len(s.pendingNewOps) == 0 {
		out := make([]oplog.Hash, len(s.sortedOps))
		for i, e := range s.sortedOps {
			out[i] = e.hash
		}
		s.mu.RUnlock()
		return out
	}
	s.mu.RUnlock()

	s.mu.Lock()
	defer s.mu.Unlock()
	s.refreshSortedOpsLocked()
	out := make([]oplog.Hash, len(s.sortedOps))
	for i, e := range s.sortedOps {
		out[i] = e.hash
	}
	return out
}

func entriesFromSortedOps(ops []*opEntry) []OpDigestEntry {
	if len(ops) == 0 {
		return nil
	}
	out := make([]OpDigestEntry, len(ops))
	for i, e := range ops {
		hc := e.hash
		cc := e.copiesHash
		out[i] = OpDigestEntry{
			OpHash:     bytes.Clone(hc[:]),
			CopiesHash: bytes.Clone(cc[:]),
		}
	}
	return out
}

func (s *MemStore) entriesWithPrefixLocked(prefix []byte) []OpDigestEntry {
	if len(prefix) == 0 {
		return entriesFromSortedOps(s.sortedOps)
	}
	if len(prefix) > crypto.HashSize {
		return nil
	}
	n := len(prefix)
	lo, _ := slices.BinarySearchFunc(s.sortedOps, prefix, func(e *opEntry, p []byte) int {
		if c := bytes.Compare(e.hash[:n], p); c != 0 {
			return c
		}
		return 1
	})
	hi := lo
	for hi < len(s.sortedOps) && bytes.HasPrefix(s.sortedOps[hi].hash[:], prefix) {
		hi++
	}
	return entriesFromSortedOps(s.sortedOps[lo:hi])
}

// OpDigestEntries returns all (OpHash, CopiesHash) entries in strictly ascending OpHash order.
func (s *MemStore) OpDigestEntries() ([]OpDigestEntry, error) {
	s.mu.RLock()
	if len(s.pendingNewOps) == 0 {
		out := entriesFromSortedOps(s.sortedOps)
		s.mu.RUnlock()
		return out, nil
	}
	s.mu.RUnlock()

	s.mu.Lock()
	defer s.mu.Unlock()
	s.refreshSortedOpsLocked()
	return entriesFromSortedOps(s.sortedOps), nil
}

// OpDigestEntriesWithPrefix returns all (OpHash, CopiesHash) entries starting with prefix.
func (s *MemStore) OpDigestEntriesWithPrefix(prefix []byte) ([]OpDigestEntry, error) {
	if len(prefix) > crypto.HashSize {
		return nil, nil
	}
	s.mu.RLock()
	if len(s.pendingNewOps) == 0 {
		out := s.entriesWithPrefixLocked(prefix)
		s.mu.RUnlock()
		return out, nil
	}
	s.mu.RUnlock()

	s.mu.Lock()
	defer s.mu.Unlock()
	s.refreshSortedOpsLocked()
	return s.entriesWithPrefixLocked(prefix), nil
}

func cloneDigestEntries(src []OpDigestEntry) []OpDigestEntry {
	if len(src) == 0 {
		return nil
	}
	out := make([]OpDigestEntry, len(src))
	for i, e := range src {
		out[i] = OpDigestEntry{
			OpHash:     bytes.Clone(e.OpHash),
			CopiesHash: bytes.Clone(e.CopiesHash),
		}
	}
	return out
}

// OpCount returns the number of distinct op_hashes in the store.
func (s *MemStore) OpCount() uint64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return uint64(len(s.ops))
}

// OpsDigest returns ops_digest over all stored (op_hash, copies_hash) entries.
func (s *MemStore) OpsDigest() (crypto.Hash, error) {
	s.mu.RLock()
	if !s.dirtyOpsDigest {
		dig := s.cachedOpsDig
		s.mu.RUnlock()
		return dig, nil
	}
	s.mu.RUnlock()

	s.mu.Lock()
	defer s.mu.Unlock()
	s.refreshOpsDigestLocked()
	return s.cachedOpsDig, nil
}

func cloneAuthorFrontier(f AuthorFrontier) AuthorFrontier {
	return AuthorFrontier{
		Key:           bytes.Clone(f.Key),
		Incarnation:   f.Incarnation,
		ContiguousSeq: f.ContiguousSeq,
		MaxSeq:        f.MaxSeq,
		MaxHLC:        f.MaxHLC,
		FrontierHash:  bytes.Clone(f.FrontierHash),
	}
}

// AuthorFrontiers returns all AuthorFrontiers sorted by (Key, Incarnation).
func (s *MemStore) AuthorFrontiers() ([]AuthorFrontier, error) {
	s.mu.RLock()
	if !s.dirtyFrontiers {
		out := make([]AuthorFrontier, len(s.cachedFrontiers))
		for i, f := range s.cachedFrontiers {
			out[i] = cloneAuthorFrontier(f)
		}
		s.mu.RUnlock()
		return out, nil
	}
	s.mu.RUnlock()

	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.refreshFrontiersLocked(); err != nil {
		return nil, err
	}
	out := make([]AuthorFrontier, len(s.cachedFrontiers))
	for i, f := range s.cachedFrontiers {
		out[i] = cloneAuthorFrontier(f)
	}
	return out, nil
}

// AuthorPrefixFrontier computes the AuthorFrontier and distinct op count for
// (key, inc) restricted to ops with seq <= maxSeq. When maxSeq covers all
// local ops of that author, the cached AuthorFrontier is reused directly.
func (s *MemStore) AuthorPrefixFrontier(key [32]byte, inc uint64, maxSeq uint64) (AuthorFrontier, uint64, bool) {
	if maxSeq == 0 {
		return AuthorFrontier{}, 0, false
	}
	ai := authorInc{key: key, inc: inc}
	s.mu.Lock()
	defer s.mu.Unlock()
	as := s.byAuthor[ai]
	if as == nil {
		return AuthorFrontier{}, 0, false
	}
	as.ensureSorted()
	if len(as.sortedOps) == 0 {
		return AuthorFrontier{}, 0, false
	}
	if as.sortedOps[len(as.sortedOps)-1].seq <= maxSeq {
		if _, dirty := s.dirtyAuthors[ai]; dirty {
			af, err := frontierFromSortedOps(key, inc, as.sortedOps)
			if err != nil {
				return AuthorFrontier{}, 0, false
			}
			s.frontierCache[ai] = af
			delete(s.dirtyAuthors, ai)
		}
		af, ok := s.frontierCache[ai]
		if !ok {
			var err error
			af, err = frontierFromSortedOps(key, inc, as.sortedOps)
			if err != nil {
				return AuthorFrontier{}, 0, false
			}
			s.frontierCache[ai] = af
		}
		return cloneAuthorFrontier(af), uint64(len(as.sortedOps)), true
	}
	endIdx, _ := slices.BinarySearchFunc(as.sortedOps, maxSeq, func(e *opEntry, ms uint64) int {
		if e.seq <= ms {
			return -1
		}
		return 1
	})
	if endIdx == 0 {
		return AuthorFrontier{}, 0, false
	}
	af, err := frontierFromSortedOps(key, inc, as.sortedOps[:endIdx])
	if err != nil {
		return AuthorFrontier{}, 0, false
	}
	return af, uint64(endIdx), true //nolint:gosec // G115: endIdx is a non-negative slice index
}

// PrefixOpsDigest computes ops_digest over the subset of stored ops whose
// (author_key, incarnation) appears in limits with seq <= MaxSeq. Returns
// ok=false if limits contains a zero MaxSeq or duplicate (Key, Incarnation).
func (s *MemStore) PrefixOpsDigest(limits []AuthorPrefixLimit) (crypto.Hash, uint64, bool) {
	var limitMap map[authorInc]uint64
	if len(limits) > 8 {
		limitMap = make(map[authorInc]uint64, len(limits))
	}
	for i, lim := range limits {
		if lim.MaxSeq == 0 {
			return crypto.Hash{}, 0, false
		}
		if limitMap != nil {
			ai := authorInc{key: lim.Key, inc: lim.Incarnation}
			if _, dup := limitMap[ai]; dup {
				return crypto.Hash{}, 0, false
			}
			limitMap[ai] = lim.MaxSeq
		} else {
			for j := range i {
				if limits[j].Key == lim.Key && limits[j].Incarnation == lim.Incarnation {
					return crypto.Hash{}, 0, false
				}
			}
		}
	}

	s.mu.RLock()
	dig, cnt, ok, needWrite := s.prefixOpsDigestLocked(limits, limitMap, true)
	s.mu.RUnlock()
	if !needWrite {
		return dig, cnt, ok
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	dig, cnt, ok, _ = s.prefixOpsDigestLocked(limits, limitMap, false)
	return dig, cnt, ok
}

func (s *MemStore) prefixOpsDigestLocked(limits []AuthorPrefixLimit, limitMap map[authorInc]uint64, readOnly bool) (crypto.Hash, uint64, bool, bool) {
	if len(s.pendingNewOps) > 0 {
		if readOnly {
			return crypto.Hash{}, 0, false, true
		}
		s.refreshSortedOpsLocked()
	}

	var totalCount uint64
	for _, lim := range limits {
		as := s.byAuthor[authorInc{key: lim.Key, inc: lim.Incarnation}]
		if as == nil {
			continue
		}
		if as.dirtySort {
			if readOnly {
				return crypto.Hash{}, 0, false, true
			}
			as.ensureSorted()
		}
		n := len(as.sortedOps)
		if n == 0 {
			continue
		}
		if as.sortedOps[n-1].seq <= lim.MaxSeq {
			totalCount += uint64(n)
			continue
		}
		endIdx, _ := slices.BinarySearchFunc(as.sortedOps, lim.MaxSeq, func(e *opEntry, ms uint64) int {
			if e.seq <= ms {
				return -1
			}
			return 1
		})
		totalCount += uint64(endIdx) //nolint:gosec // G115: endIdx is a non-negative slice index
	}

	if totalCount == uint64(len(s.sortedOps)) && !s.dirtyOpsDigest {
		return s.cachedOpsDig, totalCount, true, false
	}

	h := crypto.NewHasher()
	h.Write(labelOpsSet)
	var lenBuf [8]byte
	binary.BigEndian.PutUint64(lenBuf[:], totalCount)
	h.Write(lenBuf[:])
	if totalCount == 0 {
		var out crypto.Hash
		h.Sum(out[:0])
		return out, 0, true, false
	}

	var matched uint64
	if limitMap != nil {
		for _, e := range s.sortedOps {
			if maxSeq, ok := limitMap[authorInc{key: e.authorKey, inc: e.incarnation}]; ok && e.seq <= maxSeq {
				h.Write(e.hash[:])
				h.Write(e.copiesHash[:])
				matched++
			}
		}
	} else {
		for _, e := range s.sortedOps {
			for i := range limits {
				if e.authorKey == limits[i].Key && e.incarnation == limits[i].Incarnation {
					if e.seq <= limits[i].MaxSeq {
						h.Write(e.hash[:])
						h.Write(e.copiesHash[:])
						matched++
					}
					break
				}
			}
		}
	}
	if matched != totalCount {
		return crypto.Hash{}, 0, false, false
	}
	var out crypto.Hash
	h.Sum(out[:0])
	return out, totalCount, true, false
}

func opsByAuthorAfterSlice(sorted []*opEntry, afterSeq uint64, afterHash *oplog.Hash) []StoredOp {
	lo, _ := slices.BinarySearchFunc(sorted, afterSeq, func(e *opEntry, seq uint64) int {
		if e.seq != seq {
			if e.seq < seq {
				return -1
			}
			return 1
		}
		if afterHash == nil || bytes.Compare(e.hash[:], afterHash[:]) <= 0 {
			return -1
		}
		return 1
	})
	matched := sorted[lo:]
	if len(matched) == 0 {
		return nil
	}
	out := make([]StoredOp, len(matched))
	for i, e := range matched {
		copies := make([][]byte, len(e.copies))
		for j, c := range e.copies {
			copies[j] = []byte(c.raw)
		}
		out[i] = StoredOp{
			Hash:        e.hash,
			AuthorKey:   e.authorKey,
			Incarnation: e.incarnation,
			Seq:         e.seq,
			Time:        e.time,
			Copies:      copies,
		}
	}
	return out
}

// OpsByAuthorAfter returns all ops for (key, inc) with Seq > afterSeq (or,
// if afterHash != nil, also ops with Seq == afterSeq && Hash > *afterHash),
// ordered strictly by (Seq, Hash). Each StoredOp carries all stored copies of that op.
func (s *MemStore) OpsByAuthorAfter(key [32]byte, inc uint64, afterSeq uint64, afterHash *oplog.Hash) []StoredOp {
	ai := authorInc{key: key, inc: inc}
	s.mu.RLock()
	as := s.byAuthor[ai]
	if as == nil {
		s.mu.RUnlock()
		return nil
	}
	if !as.dirtySort {
		out := opsByAuthorAfterSlice(as.sortedOps, afterSeq, afterHash)
		s.mu.RUnlock()
		return out
	}
	s.mu.RUnlock()

	s.mu.Lock()
	defer s.mu.Unlock()
	as = s.byAuthor[ai]
	if as == nil {
		return nil
	}
	as.ensureSorted()
	return opsByAuthorAfterSlice(as.sortedOps, afterSeq, afterHash)
}

func opHashOrZeros(rawOp []byte) oplog.Hash {
	op, err := oplog.Decode(rawOp)
	if err != nil {
		return oplog.Hash{}
	}
	h, err := op.Hash()
	if err != nil {
		return oplog.Hash{}
	}
	return h
}

type storageCheckOutcome struct {
	normOp       *oplog.Op
	opHash       oplog.Hash
	authorSig    [crypto.SignatureSize]byte
	hasAuthorSig bool
	normRaw      []byte
	rejectReason string
	decodeErr    error
}

// checkStorageRule evaluates the single time-independent storage rule of
// spec/proto/authority/README.md §4.1 without mutating state.
func checkStorageRule(expectedNet chain.Hash, keys map[chain.KeyID]chain.KeyDef, rawOp []byte) storageCheckOutcome {
	op, err := oplog.Decode(rawOp)
	if err != nil {
		return storageCheckOutcome{decodeErr: err}
	}
	opHash, err := op.Hash()
	if err != nil {
		return storageCheckOutcome{decodeErr: err}
	}
	kid, authorSig, hasSig := extractAuthorSig(op)
	if op.Seq > math.MaxInt64 || op.Author.Incarnation > math.MaxInt64 || op.Time > math.MaxInt64 {
		return storageCheckOutcome{opHash: opHash, authorSig: authorSig, hasAuthorSig: hasSig, rejectReason: CodeBadInteger}
	}
	if !bytes.Equal(op.Network, expectedNet[:]) {
		return storageCheckOutcome{opHash: opHash, authorSig: authorSig, hasAuthorSig: hasSig, rejectReason: CodeWrongNetwork}
	}
	kd, ok := keys[kid]
	if !ok {
		return storageCheckOutcome{opHash: opHash, authorSig: authorSig, hasAuthorSig: hasSig, rejectReason: CodeUnknownAuthor}
	}
	if !hasSig || kd.Type != chain.KeyTypeEd25519 {
		return storageCheckOutcome{opHash: opHash, authorSig: authorSig, hasAuthorSig: hasSig, rejectReason: CodeBadSignature}
	}
	pk, err := crypto.PublicKeyFromBytes(kd.Public)
	if err != nil || !crypto.Verify(pk, oplog.SigMsg(opHash), crypto.Signature(authorSig)) {
		return storageCheckOutcome{opHash: opHash, authorSig: authorSig, hasAuthorSig: hasSig, rejectReason: CodeBadSignature}
	}
	normOp, normRaw, err := normalizeOpForAuthor(op, kid, authorSig, rawOp)
	if err != nil {
		return storageCheckOutcome{decodeErr: err}
	}
	return storageCheckOutcome{
		normOp:       normOp,
		opHash:       opHash,
		authorSig:    authorSig,
		hasAuthorSig: true,
		normRaw:      normRaw,
	}
}

// SubmitAndCommitOp stages optional AUMs, applies the time-independent storage
// rule (§4.1), commits AUMs and normalized op atomically, and evaluates the op
// at now. If any AUM or storage check fails, staged AUMs are rolled back.
func (s *MemStore) SubmitAndCommitOp(expectedNet chain.Hash, aums [][]byte, rawOp []byte, now hlc.Timestamp) (SubmitResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	stagingChain := s.chain
	stagingKeys := s.knownKeys
	var aumHashes []chain.Hash

	if len(aums) > 0 {
		var err error
		stagingChain, stagingKeys, err = s.cloneChainForStagingLocked()
		if err != nil {
			return SubmitResult{}, err
		}
		aumHashes = make([]chain.Hash, len(aums))
		for i, rawAUM := range aums {
			a, err := chain.Decode(rawAUM)
			if err != nil {
				if cbor.ErrorCode(err) != "" {
					return SubmitResult{}, err
				}
				code := chain.Code(err)
				return SubmitResult{}, fail(code, HTTPStatusBadRequest, code)
			}
			ah, err := a.Hash()
			if err != nil {
				return SubmitResult{}, fail(CodeBadCBOR, HTTPStatusBadRequest, err.Error())
			}
			if a.Kind == chain.KindGenesis && ah != expectedNet {
				return SubmitResult{
					Status: SubmitRejected,
					OpHash: opHashOrZeros(rawOp),
					Reason: CodeWrongNetwork,
				}, nil
			}
			out, err := stagingChain.Add(rawAUM)
			if err != nil {
				return SubmitResult{
					Status: SubmitRejected,
					OpHash: opHashOrZeros(rawOp),
					Reason: chain.Code(err),
				}, nil
			}
			if out == chain.Accepted && a.Key != nil {
				stagingKeys[a.Key.ID()] = *a.Key
			}
			aumHashes[i] = ah
		}
	}

	chk := checkStorageRule(expectedNet, stagingKeys, rawOp)
	if chk.decodeErr != nil {
		return SubmitResult{}, &Error{
			Code:       CodeBadOp,
			HTTPStatus: HTTPStatusBadRequest,
			Detail:     oplog.Code(chk.decodeErr),
		}
	}
	if chk.rejectReason != "" {
		return SubmitResult{
			Status: SubmitRejected,
			OpHash: chk.opHash,
			Reason: chk.rejectReason,
		}, nil
	}

	_, existed := s.ops[chk.opHash]
	added, evicted := s.planAddOpLocked(chk.opHash, chk.authorSig)

	if s.storage != nil {
		var b env.Batch
		for _, ah := range aumHashes {
			if enc, ok := stagingChain.Encoded(ah); ok {
				b.Put("aum/"+hex.EncodeToString(ah[:]), enc)
			}
		}
		if added {
			b.Put(opStorageKey(chk.opHash, chk.normRaw), chk.normRaw)
			if evicted != "" {
				b.Delete(opStorageKey(chk.opHash, []byte(evicted)))
			}
		}
		if b.Len() > 0 {
			if err := s.storage.Apply(&b); err != nil {
				return SubmitResult{}, err
			}
			if err := s.storage.Sync(); err != nil {
				return SubmitResult{}, err
			}
		}
	}

	for _, rawAUM := range aums {
		if _, _, err := s.addAUMMemoryOnly(rawAUM); err != nil {
			return SubmitResult{}, err
		}
	}
	if added {
		if _, _, err := s.putNormalizedOpMemoryOnly(chk.normOp, chk.opHash, chk.authorSig, chk.normRaw); err != nil {
			return SubmitResult{}, err
		}
	}

	if existed {
		return SubmitResult{
			Status:      SubmitDuplicate,
			OpHash:      chk.opHash,
			TriggerSync: added,
		}, nil
	}

	evalStatus := oplog.NewEvaluator(s.chain, s.opSet, now).Status(chk.normOp)
	if evalStatus == oplog.StatusOK {
		return SubmitResult{
			Status:      SubmitAccepted,
			OpHash:      chk.opHash,
			TriggerSync: true,
		}, nil
	}
	return SubmitResult{
		Status:      SubmitStored,
		OpHash:      chk.opHash,
		Reason:      evalStatus,
		TriggerSync: true,
	}, nil
}

// IngestOp enforces the same per-op size limit as SubmitOp before decoding
// and stores the normalized copy if it passes the storage rule (§4.1).
func (s *MemStore) IngestOp(expectedNet chain.Hash, rawOp []byte) (IngestResult, error) {
	if len(rawOp) > MaxSingleOpBytes {
		// No op hash is available for peer reconciliation before decoding.
		return IngestResult{RejectReason: CodePayloadTooLarge, DecodeErr: ErrPayloadTooLarge}, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	chk := checkStorageRule(expectedNet, s.knownKeys, rawOp)
	if chk.decodeErr != nil {
		return IngestResult{RejectReason: CodeBadOp, DecodeErr: chk.decodeErr}, nil
	}
	var ch crypto.Hash
	if chk.hasAuthorSig {
		ch = hashNormCopies([][]byte{chk.authorSig[:]})
	}
	if chk.rejectReason != "" {
		return IngestResult{
			OpHash:       chk.opHash,
			CopiesHash:   ch,
			HasCopiesSig: chk.hasAuthorSig,
			RejectReason: chk.rejectReason,
		}, nil
	}

	added, evicted := s.planAddOpLocked(chk.opHash, chk.authorSig)
	if !added {
		return IngestResult{
			OpHash:       chk.opHash,
			CopiesHash:   ch,
			HasCopiesSig: true,
			Added:        false,
		}, nil
	}
	if s.storage != nil {
		var b env.Batch
		b.Put(opStorageKey(chk.opHash, chk.normRaw), chk.normRaw)
		if evicted != "" {
			b.Delete(opStorageKey(chk.opHash, []byte(evicted)))
		}
		if err := s.storage.Apply(&b); err != nil {
			return IngestResult{}, err
		}
		if err := s.storage.Sync(); err != nil {
			return IngestResult{}, err
		}
	}
	if _, _, err := s.putNormalizedOpMemoryOnly(chk.normOp, chk.opHash, chk.authorSig, chk.normRaw); err != nil {
		return IngestResult{}, err
	}
	return IngestResult{
		OpHash:       chk.opHash,
		CopiesHash:   ch,
		HasCopiesSig: true,
		Added:        true,
	}, nil
}

// IngestOps validates a batch of incoming ops under the time-independent storage
// rule (§4.1) without holding s.mu during decoding and signature verification,
// then commits all accepted ops under a single write lock and storage Sync.
func (s *MemStore) IngestOps(expectedNet chain.Hash, rawOps [][]byte) ([]IngestResult, error) {
	if len(rawOps) == 0 {
		return nil, nil
	}
	if len(rawOps) == 1 {
		r, err := s.IngestOp(expectedNet, rawOps[0])
		if err != nil {
			return nil, err
		}
		return []IngestResult{r}, nil
	}

	// Phase 1: snapshot knownKeys under RLock and verify signatures without s.mu.
	s.mu.RLock()
	keysSnap := make(map[chain.KeyID]chain.KeyDef, len(s.knownKeys))
	maps.Copy(keysSnap, s.knownKeys)
	s.mu.RUnlock()

	checks := make([]storageCheckOutcome, len(rawOps))
	results := make([]IngestResult, len(rawOps))
	for i, raw := range rawOps {
		if len(raw) > MaxSingleOpBytes {
			results[i] = IngestResult{RejectReason: CodePayloadTooLarge, DecodeErr: ErrPayloadTooLarge}
			continue
		}
		checks[i] = checkStorageRule(expectedNet, keysSnap, raw)
	}

	// Phase 2: commit all accepted ops under one write lock and one storage Sync.
	s.mu.Lock()
	defer s.mu.Unlock()

	keysGrew := len(s.knownKeys) != len(keysSnap)
	type acceptedItem struct {
		chk storageCheckOutcome
	}
	var accepted []acceptedItem
	origCopies := make(map[oplog.Hash][]opCopyEntry)
	stagedCopies := make(map[oplog.Hash][]opCopyEntry)

	for i, raw := range rawOps {
		if results[i].RejectReason != "" {
			continue
		}
		chk := checks[i]
		if chk.rejectReason == CodeUnknownAuthor && keysGrew {
			chk = checkStorageRule(expectedNet, s.knownKeys, raw)
		}
		if chk.decodeErr != nil {
			results[i] = IngestResult{RejectReason: CodeBadOp, DecodeErr: chk.decodeErr}
			continue
		}
		var ch crypto.Hash
		if chk.hasAuthorSig {
			ch = hashNormCopies([][]byte{chk.authorSig[:]})
		}
		if chk.rejectReason != "" {
			results[i] = IngestResult{
				OpHash:       chk.opHash,
				CopiesHash:   ch,
				HasCopiesSig: chk.hasAuthorSig,
				RejectReason: chk.rejectReason,
			}
			continue
		}

		// Stage copy additions/evictions to handle intra-batch duplicates and
		// compute the minimal deterministic storage batch.
		cur, seen := stagedCopies[chk.opHash]
		if !seen {
			if e, ok := s.ops[chk.opHash]; ok {
				orig := slices.Clone(e.copies)
				origCopies[chk.opHash] = orig
				cur = slices.Clone(orig)
			} else {
				origCopies[chk.opHash] = nil
			}
		}
		tmp := &opEntry{copies: cur}
		added, _ := tmp.planAddCopy(chk.authorSig)
		if !added {
			results[i] = IngestResult{
				OpHash:       chk.opHash,
				CopiesHash:   ch,
				HasCopiesSig: true,
				Added:        false,
			}
			continue
		}
		normStr := string(chk.normRaw)
		if len(tmp.copies) < MaxCopiesPerOp {
			tmp.copies = append(tmp.copies, opCopyEntry{sig: chk.authorSig, raw: normStr})
		} else {
			tmp.copies[MaxCopiesPerOp-1] = opCopyEntry{sig: chk.authorSig, raw: normStr}
		}
		slices.SortFunc(tmp.copies, func(a, b opCopyEntry) int {
			return bytes.Compare(a.sig[:], b.sig[:])
		})
		stagedCopies[chk.opHash] = tmp.copies
		accepted = append(accepted, acceptedItem{chk: chk})
		results[i] = IngestResult{
			OpHash:       chk.opHash,
			CopiesHash:   ch,
			HasCopiesSig: true,
			Added:        true,
		}
	}

	if len(accepted) == 0 {
		return results, nil
	}

	if s.storage != nil && len(stagedCopies) > 0 {
		touched := make([]oplog.Hash, 0, len(stagedCopies))
		for h := range stagedCopies {
			touched = append(touched, h)
		}
		slices.SortFunc(touched, func(a, b oplog.Hash) int {
			return bytes.Compare(a[:], b[:])
		})
		var b env.Batch
		for _, h := range touched {
			orig := origCopies[h]
			cur := stagedCopies[h]
			for _, c := range cur {
				found := false
				for _, o := range orig {
					if o.raw == c.raw {
						found = true
						break
					}
				}
				if !found {
					b.Put(opStorageKey(h, []byte(c.raw)), []byte(c.raw))
				}
			}
			for _, o := range orig {
				found := false
				for _, c := range cur {
					if c.raw == o.raw {
						found = true
						break
					}
				}
				if !found {
					b.Delete(opStorageKey(h, []byte(o.raw)))
				}
			}
		}
		if b.Len() > 0 {
			if err := s.storage.Apply(&b); err != nil {
				return nil, err
			}
			if err := s.storage.Sync(); err != nil {
				return nil, err
			}
		}
	}

	anyUpdatedExisting := false
	for _, it := range accepted {
		added, _, isNew := s.applyNormalizedOpLocked(it.chk.normOp, it.chk.opHash, it.chk.authorSig, it.chk.normRaw)
		if added && !isNew {
			anyUpdatedExisting = true
		}
	}
	if anyUpdatedExisting {
		s.invalidateStateCacheLocked()
	} else {
		s.invalidateStateCacheForNewOpLocked()
	}
	return results, nil
}

func (s *MemStore) invalidateStateCacheLocked() {
	s.invalidateStateCacheForNewOpLocked()
	s.cachedState = nil
	s.replay = nil
}

// invalidateStateCacheForNewOpLocked marks the cached state stale but keeps
// the replay, which picks up newly added ops by itself.
func (s *MemStore) invalidateStateCacheForNewOpLocked() {
	s.stateVersion++
	s.cachedStateOK = false
	s.cachedStateDigestOK = false
	s.cachedStateDigest = crypto.Hash{}
}

func (s *MemStore) stateCacheHitLocked(now hlc.Timestamp) bool {
	return s.cachedStateOK &&
		s.cachedStateVer == s.stateVersion &&
		now >= s.cachedStateMin &&
		now <= s.cachedStateMax
}

// computeStateValidityBoundsLocked returns the inclusive [minValid, maxValid]
// HLC interval around now over which oplog evaluation cannot cross any
// future-op window boundary (op.Time - oplog.MaxFutureMs) or KeyDef.NotAfter
// boundary.
//
// The bounds are conservative over-invalidation: the evaluator compares
// op.Time and KeyDef.NotAfter with now only through the physical part, so an
// interval that is narrower than necessary can only cause extra recomputation,
// never a stale result. Seat expiry is outside this cache: State() does not
// call Seats(), so seat expiry never feeds into the cached OplogState.
func tightenOpTimeBound(opTime uint64, nowPhys int64, minValid, maxValid *hlc.Timestamp) {
	threshold := hlc.FromUint64(opTime).Physical() - oplog.MaxFutureMs
	if threshold <= 0 {
		// The op is inside the future window at every non-negative
		// physical time: there is no lower bound to add.
		return
	}
	if threshold <= nowPhys {
		// Here threshold >= 1, so hlc.New never sees a negative value.
		lo := hlc.New(threshold, 0)
		if lo > *minValid {
			*minValid = lo
		}
	} else {
		// threshold > nowPhys >= 0, so threshold-1 >= 0 and hlc.New
		// is safe; the bound is the last timestamp before the window opens.
		hi := hlc.New(threshold-1, hlc.MaxLogical)
		if hi < *maxValid {
			*maxValid = hi
		}
	}
}

func (s *MemStore) computeStateValidityBoundsLocked(now hlc.Timestamp) (hlc.Timestamp, hlc.Timestamp) {
	minValid := hlc.Timestamp(0)
	maxValid := hlc.Timestamp(math.MaxUint64)
	nowPhys := now.Physical() // always >= 0: the physical part is 48 unsigned bits

	for _, e := range s.ops {
		tightenOpTimeBound(e.time, nowPhys, &minValid, &maxValid)
	}

	// KeyDef.NotAfter: the evaluator compares op.Time to NotAfter, not now; only
	// the future-timestamp window above depends on now. The bounds derived here
	// are therefore conservative over-invalidation, never stale results.
	for _, h := range s.aumOrder {
		naRaw := s.aumMeta[h].keyNotAfter
		if naRaw == 0 {
			continue
		}
		na := hlc.FromUint64(naRaw)
		if now <= na {
			if na < maxValid {
				maxValid = na
			}
		} else {
			lo := na + 1
			if lo > minValid {
				minValid = lo
			}
		}
	}

	return minValid, maxValid
}

// ensureOplogStateLocked brings cachedState up to date for head and now. It
// evaluates only the newly added ops when oplog.Replay can prove that the
// result equals a full replay, and replays everything otherwise (chain
// change, new copy of a known op, an added op that an evaluated op refers to,
// or now leaving the future-op window).
func (s *MemStore) ensureOplogStateLocked(now hlc.Timestamp) error {
	head, ok := s.chain.Head()
	if !ok {
		return ErrUnavailable
	}
	if s.stateCacheHitLocked(now) && s.cachedStateHead == head {
		return nil
	}
	var st *oplog.State
	ok = false
	if s.replay != nil && s.cachedStateChainVer == s.chainVersion {
		st, ok = s.replay.Update(now)
	}
	if !ok {
		s.replay, st = oplog.NewReplay(s.chain, s.opSet, now)
	}
	if st != s.cachedState {
		s.cachedStateDigestOK = false
		s.cachedStateDigest = crypto.Hash{}
	}
	s.cachedStateMin, s.cachedStateMax = s.computeStateValidityBoundsLocked(now)
	s.cachedState = st
	s.cachedStateVer = s.stateVersion
	s.cachedStateHead = head
	s.cachedStateChainVer = s.chainVersion
	s.cachedStateOK = true
	s.stateEvalCount++
	return nil
}

func cloneRawFields(src map[uint64]cbor.RawMessage) map[uint64]cbor.RawMessage {
	if src == nil {
		return nil
	}
	dst := make(map[uint64]cbor.RawMessage, len(src))
	for k, v := range src {
		dst[k] = bytes.Clone(v)
	}
	return dst
}

func cloneOplogState(src *oplog.State) *oplog.State {
	if src == nil {
		return nil
	}
	entities := make(map[oplog.EntityKey]map[uint64]cbor.RawMessage, len(src.Entities))
	for ek, fields := range src.Entities {
		entities[ek] = cloneRawFields(fields)
	}
	revoked := make(map[oplog.EntityKey]bool, len(src.Revoked))
	for ek, v := range src.Revoked {
		revoked[ek] = v
	}
	winners := make(map[oplog.EntityKey]map[uint64]oplog.FieldWinner, len(src.Winners))
	for ek, wm := range src.Winners {
		wCopy := make(map[uint64]oplog.FieldWinner, len(wm))
		for f, w := range wm {
			wCopy[f] = oplog.FieldWinner{
				Time:       w.Time,
				Author:     bytes.Clone(w.Author),
				OpHash:     w.OpHash,
				Fields:     cloneRawFields(w.Fields),
				Deps:       slices.Clone(w.Deps),
				MaxDepTime: w.MaxDepTime,
			}
		}
		winners[ek] = wCopy
	}
	retired := make(map[string][]oplog.RetiredSlot, len(src.RetiredSlots))
	for id, slots := range src.RetiredSlots {
		retired[id] = slices.Clone(slots)
	}
	revokedDevices := make(map[string]map[uint64]cbor.RawMessage, len(src.RevokedDevices))
	for id, fields := range src.RevokedDevices {
		revokedDevices[id] = cloneRawFields(fields)
	}
	return &oplog.State{
		RetiredSlots: retired,

		RevokedDevices: revokedDevices,
		Network:        bytes.Clone(src.Network),
		Entities:       entities,
		Revoked:        revoked,
		Winners:        winners,
	}
}

// OplogState materializes the oplog State at now, reusing the cached state
// when the chain, op set, and temporal validity window around now are unchanged.
// The returned State is a defensive mutable clone; callers that only read the
// state should prefer OplogStateSnapshot to avoid cloning allocations.
func (s *MemStore) OplogState(now hlc.Timestamp) (*oplog.State, error) {
	s.mu.RLock()
	if s.stateCacheHitLocked(now) {
		out := cloneOplogState(s.cachedState)
		s.mu.RUnlock()
		return out, nil
	}
	s.mu.RUnlock()

	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.ensureOplogStateLocked(now); err != nil {
		return nil, err
	}
	return cloneOplogState(s.cachedState), nil
}

// OplogStateSnapshot returns an immutable cached snapshot of the materialized
// oplog State at now without cloning. The returned *oplog.State is published
// copy-on-write and never mutated by MemStore after publication. Callers MUST
// NOT mutate the returned State or any map or slice reachable from it.
func (s *MemStore) OplogStateSnapshot(now hlc.Timestamp) (*oplog.State, error) {
	s.mu.RLock()
	if s.stateCacheHitLocked(now) {
		out := s.cachedState
		s.mu.RUnlock()
		return out, nil
	}
	s.mu.RUnlock()

	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.ensureOplogStateLocked(now); err != nil {
		return nil, err
	}
	return s.cachedState, nil
}

// StateDigest computes the materialized oplog State digest at now, reusing the
// cached state and digest when valid. When the digest must be recomputed, the
// CBOR encoding and hashing run outside s.mu on the immutable *oplog.State so
// concurrent readers are not blocked.
func (s *MemStore) StateDigest(now hlc.Timestamp) (crypto.Hash, error) {
	var st *oplog.State
	s.mu.RLock()
	if s.stateCacheHitLocked(now) {
		if s.cachedStateDigestOK {
			dig := s.cachedStateDigest
			s.mu.RUnlock()
			return dig, nil
		}
		st = s.cachedState
		s.mu.RUnlock()
	} else {
		_, hasHead := s.chain.Head()
		s.mu.RUnlock()
		if !hasHead {
			return crypto.Hash{}, nil
		}
	}

	if st == nil {
		s.mu.Lock()
		if _, ok := s.chain.Head(); !ok {
			s.mu.Unlock()
			return crypto.Hash{}, nil
		}
		if err := s.ensureOplogStateLocked(now); err != nil {
			s.mu.Unlock()
			return crypto.Hash{}, err
		}
		if s.cachedStateDigestOK {
			dig := s.cachedStateDigest
			s.mu.Unlock()
			return dig, nil
		}
		st = s.cachedState
		s.mu.Unlock()
	}

	dig, err := st.Digest()
	if err != nil {
		return crypto.Hash{}, err
	}

	s.mu.Lock()
	if s.cachedStateOK && s.cachedState == st && !s.cachedStateDigestOK {
		s.cachedStateDigest = dig
		s.cachedStateDigestOK = true
	}
	s.mu.Unlock()
	return dig, nil
}
