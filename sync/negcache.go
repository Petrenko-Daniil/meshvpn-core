package sync

import (
	"container/list"
	gosync "sync"

	"meshvpn.local/core/crypto"
	"meshvpn.local/core/env"
	"meshvpn.local/core/oplog"
)

// DefaultNegativeCacheCap is the minimum bounded LRU size required by
// spec/proto/authority/README.md §7.1.
const DefaultNegativeCacheCap = 65536

// NegKind classifies why an op copy failed the storage rule (§7.1).
type NegKind uint8

const (
	// NegPermanent covers decode, bad_integer, and wrong_network failures;
	// entries remain until LRU eviction.
	NegPermanent NegKind = iota + 1
	// NegChain covers unknown_author and bad_signature failures; entries are
	// dropped whenever the local chain store changes.
	NegChain
)

type negKey struct {
	// peer is set for entries keyed by a copies_hash that a peer only
	// advertised; they suppress requests to that peer alone. It is empty for
	// entries computed from received copies, which apply to every source.
	peer       env.NodeID
	opHash     oplog.Hash
	copiesHash crypto.Hash
}

type negEntry struct {
	key  negKey
	kind NegKind
}

// NegativeCache is a bounded deterministic LRU cache of (op_hash, copies_hash)
// pairs that failed the storage rule (spec/proto/authority/README.md §7.1).
// Safe for concurrent use.
type NegativeCache struct {
	mu          gosync.Mutex
	cap         int
	lru         *list.List
	items       map[negKey]*list.Element
	hasChainDig bool
	chainDig    crypto.Hash
}

// NewNegativeCache creates a bounded NegativeCache with at least
// DefaultNegativeCacheCap entries when capacity <= 0.
func NewNegativeCache(capacity int) *NegativeCache {
	if capacity <= 0 {
		capacity = DefaultNegativeCacheCap
	}
	return &NegativeCache{
		cap:   capacity,
		lru:   list.New(),
		items: make(map[negKey]*list.Element),
	}
}

func (nc *NegativeCache) syncChainLocked(chainTreeDigest crypto.Hash) {
	if !nc.hasChainDig {
		nc.chainDig = chainTreeDigest
		nc.hasChainDig = true
		return
	}
	if nc.chainDig == chainTreeDigest {
		return
	}
	nc.chainDig = chainTreeDigest
	for k, el := range nc.items {
		if el.Value.(*negEntry).kind == NegChain {
			nc.lru.Remove(el)
			delete(nc.items, k)
		}
	}
}

// SyncChain drops chain-dependent entries if chainTreeDigest changed since the
// last observation.
func (nc *NegativeCache) SyncChain(chainTreeDigest crypto.Hash) {
	if nc == nil {
		return
	}
	nc.mu.Lock()
	defer nc.mu.Unlock()
	nc.syncChainLocked(chainTreeDigest)
}

// Contains reports whether (opHash, copiesHash) is cached as failing the
// storage rule under chainTreeDigest.
func (nc *NegativeCache) Contains(opHash oplog.Hash, copiesHash crypto.Hash, chainTreeDigest crypto.Hash) bool {
	return nc.contains("", opHash, copiesHash, chainTreeDigest)
}

// contains reports whether the entry exists in the scope of peer.
func (nc *NegativeCache) contains(peer env.NodeID, opHash oplog.Hash, copiesHash, chainTreeDigest crypto.Hash) bool {
	if nc == nil {
		return false
	}
	nc.mu.Lock()
	defer nc.mu.Unlock()
	nc.syncChainLocked(chainTreeDigest)
	el, ok := nc.items[negKey{peer: peer, opHash: opHash, copiesHash: copiesHash}]
	if !ok {
		return false
	}
	nc.lru.MoveToFront(el)
	return true
}

// Add inserts or refreshes (opHash, copiesHash) in the negative cache.
func (nc *NegativeCache) Add(opHash oplog.Hash, copiesHash crypto.Hash, kind NegKind, chainTreeDigest crypto.Hash) {
	nc.add("", opHash, copiesHash, kind, chainTreeDigest)
}

// add inserts or refreshes the entry in the scope of peer.
func (nc *NegativeCache) add(peer env.NodeID, opHash oplog.Hash, copiesHash crypto.Hash, kind NegKind, chainTreeDigest crypto.Hash) {
	if nc == nil {
		return
	}
	nc.mu.Lock()
	defer nc.mu.Unlock()
	nc.syncChainLocked(chainTreeDigest)
	k := negKey{peer: peer, opHash: opHash, copiesHash: copiesHash}
	if el, ok := nc.items[k]; ok {
		ent := el.Value.(*negEntry)
		if kind == NegPermanent {
			ent.kind = NegPermanent
		}
		nc.lru.MoveToFront(el)
		return
	}
	if nc.lru.Len() >= nc.cap {
		if tail := nc.lru.Back(); tail != nil {
			ent := tail.Value.(*negEntry)
			nc.lru.Remove(tail)
			delete(nc.items, ent.key)
		}
	}
	el := nc.lru.PushFront(&negEntry{key: k, kind: kind})
	nc.items[k] = el
}

// Len returns the current number of cached entries.
func (nc *NegativeCache) Len() int {
	if nc == nil {
		return 0
	}
	nc.mu.Lock()
	defer nc.mu.Unlock()
	return nc.lru.Len()
}
