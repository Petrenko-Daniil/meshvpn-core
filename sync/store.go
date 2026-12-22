package sync

import (
	"bytes"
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

	opSet           *oplog.Set
	ops             map[oplog.Hash]*opEntry
	byAuthor        map[authorInc]map[oplog.Hash]struct{}
	refHashes       map[oplog.Hash]struct{}
	dirtyOps        bool
	cachedOpsDig    crypto.Hash
	cachedHashes    []oplog.Hash
	cachedOpEntries []OpDigestEntry
	cachedFrontiers []AuthorFrontier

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
	pendingStateOps     []oplog.Hash
	pendingFullEval     bool
	stateEvalCount      uint64
}

// NewMemStore creates an empty in-memory Store.
func NewMemStore() *MemStore {
	return &MemStore{
		chain:      chain.New(),
		aumMeta:    map[chain.Hash]aumMeta{},
		knownKeys:  map[chain.KeyID]chain.KeyDef{},
		dirtyChain: true,
		opSet:      oplog.NewSet(),
		ops:        map[oplog.Hash]*opEntry{},
		byAuthor:   map[authorInc]map[oplog.Hash]struct{}{},
		refHashes:  map[oplog.Hash]struct{}{},
		dirtyOps:   true,
	}
}

// OpenStorageStore creates a MemStore backed by s, loading any previously
// persisted AUMs and ops in deterministic topological/sorted order.
func OpenStorageStore(s env.Storage) (*MemStore, error) {
	ms := NewMemStore()
	ms.storage = s
	if s == nil {
		return ms, nil
	}

	// Load all AUMs and apply in topological order (parents before children).
	aumKeys := s.Keys("aum/")
	type loadedAUM struct {
		raw     []byte
		hash    chain.Hash
		prev    chain.Hash
		hasPrev bool
	}
	byHash := make(map[chain.Hash]loadedAUM, len(aumKeys))
	var hashes []chain.Hash
	for _, k := range aumKeys {
		raw, ok := s.Get(k)
		if !ok {
			continue
		}
		a, err := chain.Decode(raw)
		if err != nil {
			return nil, fmt.Errorf("sync: load %s: %w", k, err)
		}
		h, err := a.Hash()
		if err != nil {
			return nil, fmt.Errorf("sync: hash %s: %w", k, err)
		}
		la := loadedAUM{raw: raw, hash: h}
		if len(a.Prev) == crypto.HashSize {
			la.prev = chain.Hash(a.Prev)
			la.hasPrev = true
		}
		byHash[h] = la
		hashes = append(hashes, h)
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

	// Load all ops in key order.
	for _, k := range s.Keys("op/") {
		raw, ok := s.Get(k)
		if !ok {
			continue
		}
		if _, _, _, err := ms.putOpMemoryOnly(raw); err != nil {
			return nil, fmt.Errorf("sync: load %s: %w", k, err)
		}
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
	out, h, err := s.addAUMMemoryOnly(raw)
	if err != nil {
		return 0, chain.Hash{}, err
	}
	if s.storage != nil {
		enc, ok := s.chain.Encoded(h)
		if ok {
			s.storage.Put("aum/"+hex.EncodeToString(h[:]), enc)
			if err := s.storage.Sync(); err != nil {
				return 0, chain.Hash{}, err
			}
		}
	}
	return out, h, nil
}

// AddAUMsAtomic validates all raws in order against a staging chain and only
// commits them to the store if every AUM succeeds.
func (s *MemStore) AddAUMsAtomic(raws [][]byte) ([]chain.Hash, error) {
	if len(raws) == 0 {
		return nil, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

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

	var b env.Batch
	for i, raw := range raws {
		if _, _, err := s.addAUMMemoryOnly(raw); err != nil {
			return nil, err
		}
		if s.storage != nil {
			if enc, ok := s.chain.Encoded(hashes[i]); ok {
				b.Put("aum/"+hex.EncodeToString(hashes[i][:]), enc)
			}
		}
	}
	if s.storage != nil && b.Len() > 0 {
		if err := s.storage.Apply(&b); err != nil {
			return nil, err
		}
		if err := s.storage.Sync(); err != nil {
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

func normalizeOpForAuthor(op *oplog.Op, kid chain.KeyID, sig [crypto.SignatureSize]byte) (*oplog.Op, []byte, error) {
	norm := *op
	norm.Signatures = []chain.Signature{{
		KeyID: bytes.Clone(kid[:]),
		Sig:   bytes.Clone(sig[:]),
	}}
	raw, err := norm.Encode()
	if err != nil {
		return nil, nil, err
	}
	return &norm, raw, nil
}

func opStorageKey(h oplog.Hash, raw []byte) string {
	copyHash := crypto.Sum(raw)
	return "op/" + hex.EncodeToString(h[:]) + "/" + hex.EncodeToString(copyHash[:8])
}

func (s *MemStore) putNormalizedOpMemoryOnly(op *oplog.Op, h oplog.Hash, sig [crypto.SignatureSize]byte, normRaw []byte) (added bool, evicted string, err error) {
	normStr := string(normRaw)
	if e, ok := s.ops[h]; ok {
		added, _ = e.planAddCopy(sig)
		if !added {
			return false, "", nil
		}
		if _, err := s.opSet.Add(normRaw); err != nil {
			return false, "", err
		}
		added, evicted = e.applyAddCopy(sig, normStr)
		s.dirtyOps = true
		s.invalidateStateCacheLocked()
		return added, evicted, nil
	}

	if _, err := s.opSet.Add(normRaw); err != nil {
		return false, "", err
	}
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
	ai := authorInc{key: ak, inc: op.Author.Incarnation}
	set, ok := s.byAuthor[ai]
	if !ok {
		set = map[oplog.Hash]struct{}{}
		s.byAuthor[ai] = set
	}
	set[h] = struct{}{}
	s.recordOpRefsLocked(op)
	s.dirtyOps = true
	s.invalidateStateCacheForNewOpLocked(h)
	return true, "", nil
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
	normOp, normRaw, err := normalizeOpForAuthor(op, kid, sig)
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
	normOp, normRaw, err := normalizeOpForAuthor(op, kid, sig)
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

func (s *MemStore) refreshOpsCacheLocked() error {
	if !s.dirtyOps {
		return nil
	}
	hashes := make([]oplog.Hash, 0, len(s.ops))
	for h := range s.ops {
		hashes = append(hashes, h)
	}
	slices.SortFunc(hashes, func(a, b oplog.Hash) int {
		return bytes.Compare(a[:], b[:])
	})

	entries := make([]OpDigestEntry, len(hashes))
	for i, h := range hashes {
		e := s.ops[h]
		hc := h
		cc := e.copiesHash
		entries[i] = OpDigestEntry{
			OpHash:     bytes.Clone(hc[:]),
			CopiesHash: bytes.Clone(cc[:]),
		}
	}
	dig, err := OpsDigest(entries)
	if err != nil {
		return err
	}

	authors := make([]authorInc, 0, len(s.byAuthor))
	for ai := range s.byAuthor {
		authors = append(authors, ai)
	}
	slices.SortFunc(authors, compareAuthorInc)

	frontiers := make([]AuthorFrontier, 0, len(authors))
	for _, ai := range authors {
		opSet := s.byAuthor[ai]
		fOps := make([]FrontierOp, 0, len(opSet))
		for h := range opSet {
			e := s.ops[h]
			fOps = append(fOps, FrontierOp{
				Seq:    e.seq,
				OpHash: e.hash,
				HLC:    e.time,
			})
		}
		af, err := FrontierHash(ai.key[:], ai.inc, fOps)
		if err != nil {
			return err
		}
		frontiers = append(frontiers, af)
	}

	s.cachedHashes = hashes
	s.cachedOpEntries = entries
	s.cachedOpsDig = dig
	s.cachedFrontiers = frontiers
	s.dirtyOps = false
	return nil
}

// OpHashes returns all stored op_hashes in strictly ascending order.
func (s *MemStore) OpHashes() []oplog.Hash {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.refreshOpsCacheLocked(); err != nil {
		return nil
	}
	return slices.Clone(s.cachedHashes)
}

// OpDigestEntries returns all (OpHash, CopiesHash) entries in strictly ascending OpHash order.
func (s *MemStore) OpDigestEntries() ([]OpDigestEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.refreshOpsCacheLocked(); err != nil {
		return nil, err
	}
	return cloneDigestEntries(s.cachedOpEntries), nil
}

// OpDigestEntriesWithPrefix returns all (OpHash, CopiesHash) entries starting with prefix.
func (s *MemStore) OpDigestEntriesWithPrefix(prefix []byte) ([]OpDigestEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.refreshOpsCacheLocked(); err != nil {
		return nil, err
	}
	if len(prefix) == 0 {
		return cloneDigestEntries(s.cachedOpEntries), nil
	}
	var out []OpDigestEntry
	for _, e := range s.cachedOpEntries {
		if bytes.HasPrefix(e.OpHash, prefix) {
			out = append(out, OpDigestEntry{
				OpHash:     bytes.Clone(e.OpHash),
				CopiesHash: bytes.Clone(e.CopiesHash),
			})
		}
	}
	return out, nil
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
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.refreshOpsCacheLocked(); err != nil {
		return crypto.Hash{}, err
	}
	return s.cachedOpsDig, nil
}

// AuthorFrontiers returns all AuthorFrontiers sorted by (Key, Incarnation).
func (s *MemStore) AuthorFrontiers() ([]AuthorFrontier, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.refreshOpsCacheLocked(); err != nil {
		return nil, err
	}
	out := make([]AuthorFrontier, len(s.cachedFrontiers))
	for i, f := range s.cachedFrontiers {
		out[i] = AuthorFrontier{
			Key:           bytes.Clone(f.Key),
			Incarnation:   f.Incarnation,
			ContiguousSeq: f.ContiguousSeq,
			MaxSeq:        f.MaxSeq,
			MaxHLC:        f.MaxHLC,
			FrontierHash:  bytes.Clone(f.FrontierHash),
		}
	}
	return out, nil
}

// OpsByAuthorAfter returns all ops for (key, inc) with Seq > afterSeq (or,
// if afterHash != nil, also ops with Seq == afterSeq && Hash > *afterHash),
// ordered strictly by (Seq, Hash). Each StoredOp carries all stored copies of that op.
func (s *MemStore) OpsByAuthorAfter(key [32]byte, inc uint64, afterSeq uint64, afterHash *oplog.Hash) []StoredOp {
	s.mu.RLock()
	defer s.mu.RUnlock()
	set, ok := s.byAuthor[authorInc{key: key, inc: inc}]
	if !ok {
		return nil
	}
	var entries []*opEntry
	for h := range set {
		e := s.ops[h]
		if e.seq > afterSeq || (afterHash != nil && e.seq == afterSeq && bytes.Compare(e.hash[:], afterHash[:]) > 0) {
			entries = append(entries, e)
		}
	}
	slices.SortFunc(entries, func(a, b *opEntry) int {
		if a.seq != b.seq {
			if a.seq < b.seq {
				return -1
			}
			return 1
		}
		return bytes.Compare(a.hash[:], b.hash[:])
	})
	out := make([]StoredOp, 0, len(entries))
	for _, e := range entries {
		copies := make([][]byte, len(e.copies))
		for i, c := range e.copies {
			copies[i] = []byte(c.raw)
		}
		out = append(out, StoredOp{
			Hash:        e.hash,
			AuthorKey:   e.authorKey,
			Incarnation: e.incarnation,
			Seq:         e.seq,
			Time:        e.time,
			Copies:      copies,
		})
	}
	return out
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
	normOp, normRaw, err := normalizeOpForAuthor(op, kid, authorSig)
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

// IngestOp checks rawOp against the single time-independent storage rule (§4.1)
// and stores the normalized copy if valid.
func (s *MemStore) IngestOp(expectedNet chain.Hash, rawOp []byte) (IngestResult, error) {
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

// maxPendingStateOps bounds the queue of new op hashes eligible for
// incremental state evaluation before falling back to a full replay.
const maxPendingStateOps = 256

func (s *MemStore) recordOpRefsLocked(op *oplog.Op) {
	if len(op.PrevByAuthor) == crypto.HashSize {
		s.refHashes[oplog.Hash(op.PrevByAuthor)] = struct{}{}
	}
	for _, d := range op.Deps {
		if len(d) == crypto.HashSize {
			s.refHashes[oplog.Hash(d)] = struct{}{}
		}
	}
}

func (s *MemStore) invalidateStateCacheLocked() {
	s.stateVersion++
	s.cachedStateOK = false
	s.cachedState = nil
	s.cachedStateDigestOK = false
	s.cachedStateDigest = crypto.Hash{}
	s.pendingStateOps = nil
	s.pendingFullEval = true
}

func (s *MemStore) invalidateStateCacheForNewOpLocked(h oplog.Hash) {
	s.stateVersion++
	s.cachedStateOK = false
	s.cachedStateDigestOK = false
	s.cachedStateDigest = crypto.Hash{}
	if s.pendingFullEval || s.cachedState == nil || len(s.pendingStateOps) >= maxPendingStateOps {
		s.pendingFullEval = true
		s.pendingStateOps = nil
		s.cachedState = nil
		return
	}
	s.pendingStateOps = append(s.pendingStateOps, h)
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

// tryIncrementalStateLocked applies pending newly inserted ops onto the
// previous immutable cachedState when doing so is provably equivalent to a
// full oplog.Evaluator.State() replay:
//   - the chain is unchanged (cachedStateHead and cachedStateChainVer match),
//   - no existing op gained/evicted a copy (pendingFullEval is false),
//   - now remains within the previous [cachedStateMin, cachedStateMax] bounds,
//   - no pending op hash is referenced by any op's PrevByAuthor or Deps
//     (checked against refHashes, so previously evaluated ops cannot flip
//     validity via bad_prev or missing_deps, and self-cycles are excluded), and
//   - every pending op is either invalid at now (no effect on State) or a
//     valid ActionRevoke (monotone and absorbs Put/Tombstone for its entity).
//
// Updates are published copy-on-write so previously handed-out snapshots are
// never mutated. Any other mutation (ActionPut, ActionTombstone, chain change,
// duplicate-hash copy, referenced hash, or time-boundary crossing) returns
// false and falls back to full replay.
func (s *MemStore) tryIncrementalStateLocked(head chain.Hash, now hlc.Timestamp) bool {
	if s.pendingFullEval || s.cachedState == nil || len(s.pendingStateOps) == 0 {
		return false
	}
	if s.cachedStateHead != head || s.cachedStateChainVer != s.chainVersion {
		return false
	}
	if now < s.cachedStateMin || now > s.cachedStateMax {
		return false
	}
	for _, h := range s.pendingStateOps {
		if _, referenced := s.refHashes[h]; referenced {
			return false
		}
	}

	ev := oplog.NewEvaluator(s.chain, s.opSet, now)
	var revokedKeys []oplog.EntityKey
	for _, h := range s.pendingStateOps {
		e, ok := s.ops[h]
		if !ok || len(e.copies) == 0 {
			return false
		}
		if !ev.Valid(h) {
			continue
		}
		op, err := oplog.Decode([]byte(e.copies[0].raw))
		if err != nil || op.Body.Action != oplog.ActionRevoke {
			return false
		}
		revokedKeys = append(revokedKeys, oplog.EntityKey{
			Type: op.Body.Entity.Type,
			ID:   string(op.Body.Entity.ID),
		})
	}

	minValid := s.cachedStateMin
	maxValid := s.cachedStateMax
	nowPhys := now.Physical()
	for _, h := range s.pendingStateOps {
		tightenOpTimeBound(s.ops[h].time, nowPhys, &minValid, &maxValid)
	}

	prev := s.cachedState
	var toRevoke []oplog.EntityKey
	for _, k := range revokedKeys {
		_, inEnt := prev.Entities[k]
		_, inWin := prev.Winners[k]
		if !prev.Revoked[k] || inEnt || inWin {
			toRevoke = append(toRevoke, k)
		}
	}

	next := prev
	if len(toRevoke) > 0 {
		entities := maps.Clone(prev.Entities)
		revoked := maps.Clone(prev.Revoked)
		if revoked == nil {
			revoked = make(map[oplog.EntityKey]bool, len(toRevoke))
		}
		winners := maps.Clone(prev.Winners)
		for _, k := range toRevoke {
			delete(entities, k)
			delete(winners, k)
			revoked[k] = true
		}
		next = &oplog.State{
			Network:  prev.Network,
			Entities: entities,
			Revoked:  revoked,
			Winners:  winners,
		}
		s.cachedStateDigestOK = false
		s.cachedStateDigest = crypto.Hash{}
	}

	s.cachedState = next
	s.cachedStateVer = s.stateVersion
	s.cachedStateHead = head
	s.cachedStateChainVer = s.chainVersion
	s.cachedStateMin = minValid
	s.cachedStateMax = maxValid
	s.cachedStateOK = true
	s.pendingStateOps = nil
	s.pendingFullEval = false
	s.stateEvalCount++
	return true
}

func (s *MemStore) ensureOplogStateLocked(now hlc.Timestamp) error {
	head, ok := s.chain.Head()
	if !ok {
		return ErrUnavailable
	}
	if s.stateCacheHitLocked(now) && s.cachedStateHead == head {
		return nil
	}
	if s.tryIncrementalStateLocked(head, now) {
		return nil
	}
	st := oplog.NewEvaluator(s.chain, s.opSet, now).State()
	minValid, maxValid := s.computeStateValidityBoundsLocked(now)
	s.cachedState = st
	s.cachedStateVer = s.stateVersion
	s.cachedStateHead = head
	s.cachedStateChainVer = s.chainVersion
	s.cachedStateMin = minValid
	s.cachedStateMax = maxValid
	s.cachedStateOK = true
	s.cachedStateDigestOK = false
	s.cachedStateDigest = crypto.Hash{}
	s.pendingStateOps = nil
	s.pendingFullEval = false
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
	return &oplog.State{
		Network:  bytes.Clone(src.Network),
		Entities: entities,
		Revoked:  revoked,
		Winners:  winners,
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
// cached state and digest when valid.
func (s *MemStore) StateDigest(now hlc.Timestamp) (crypto.Hash, error) {
	s.mu.RLock()
	if s.stateCacheHitLocked(now) && s.cachedStateDigestOK {
		dig := s.cachedStateDigest
		s.mu.RUnlock()
		return dig, nil
	}
	s.mu.RUnlock()

	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.chain.Head(); !ok {
		return crypto.Hash{}, nil
	}
	if err := s.ensureOplogStateLocked(now); err != nil {
		return crypto.Hash{}, err
	}
	if !s.cachedStateDigestOK {
		dig, err := s.cachedState.Digest()
		if err != nil {
			return crypto.Hash{}, err
		}
		s.cachedStateDigest = dig
		s.cachedStateDigestOK = true
	}
	return s.cachedStateDigest, nil
}
