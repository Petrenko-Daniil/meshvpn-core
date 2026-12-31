package sync

import (
	"bytes"
	"errors"
	"slices"

	"meshvpn.local/core/chain"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/env"
	"meshvpn.local/core/env/rpc"
	"meshvpn.local/core/oplog"
)

// Transport is the client-side RPC abstraction used by PeerSession to
// reconcile with a remote authority. Implementations must invoke cb at most
// once on the caller's logical thread.
type Transport interface {
	SyncDigest(peer env.NodeID, req *SyncDigestRequest, cb func(*SyncDigestResponse, error))
	SyncOps(peer env.NodeID, req *SyncOpsRequest, cb func(*SyncOpsResponse, error))
}

// SessionState identifies the current step of a PeerSession state machine.
type SessionState uint8

// PeerSession states.
const (
	SessionIdle SessionState = iota
	SessionSummary
	SessionChainDigest
	SessionChainPull
	SessionOpRanges
	SessionOpBuckets
	SessionOpHashes
	SessionOpPull
	SessionDone
	SessionFailed
)

// Bounds on what one round accepts from a peer. They are far above the needs
// of an honest peer; ops already ingested are kept, so the next round resumes.
const (
	maxSessionPages     = 1 << 16
	maxSessionEntries   = 1 << 20
	maxRateLimitWaitSec = 15
	maxRateLimitRetries = 2
)

// Result summarizes one completed PeerSession round.
type Result struct {
	Peer        env.NodeID
	Converged   bool
	AUMsAdded   int
	OpsAdded    int
	DeferredOps int
	WithheldIDs [][]byte
	PeerHead    chain.Hash
	PeerOpsDig  crypto.Hash
	PeerOpCount uint64
	Err         error
}

// PeerSession runs one chain-first anti-entropy reconciliation round against a
// single peer authority (spec/proto/authority/README.md §7.1).
type PeerSession struct {
	netID        chain.Hash
	peer         env.NodeID
	store        Store
	transport    Transport
	clock        env.Clock
	splitAt      uint64
	directHashes uint64
	maxRetries   int
	maxPages     int
	maxEntries   int
	pages        int

	state       SessionState
	onDone      func(Result)
	result      Result
	peerHead    chain.Hash
	peerTreeDig crypto.Hash
	peerOpsDig  crypto.Hash
	peerOpCount uint64

	peerAuthors []AuthorFrontier
	peerChain   []ChainDigestEntry
	missingAUMs [][]byte
	triedRanges bool

	bucketQueue [][]byte
	hashesQueue [][]byte
	peerHashes  map[oplog.Hash]crypto.Hash
	missingOps  [][]byte
	negCache    *NegativeCache

	// Active batch state for paginated SyncOps calls.
	pendingOpReqIDs [][]byte
}

// NewPeerSession creates a reconciliation session targeting peer.
func NewPeerSession(netID chain.Hash, peer env.NodeID, store Store, transport Transport) *PeerSession {
	return &PeerSession{
		netID:        netID,
		peer:         peer,
		store:        store,
		transport:    transport,
		splitAt:      DefaultBucketSplitThresh,
		directHashes: MaxSyncDigestHashesLimit,
		maxRetries:   2,
		maxPages:     maxSessionPages,
		maxEntries:   maxSessionEntries,
		state:        SessionIdle,
		peerHashes:   map[oplog.Hash]crypto.Hash{},
		result:       Result{Peer: peer},
	}
}

// WithNegativeCache attaches a shared negative cache to skip re-fetching op
// copies that previously failed the storage rule.
func (ps *PeerSession) WithNegativeCache(nc *NegativeCache) *PeerSession {
	ps.negCache = nc
	return ps
}

// WithClock attaches an injected env.Clock so PeerSession can honor bounded
// Retry-After hints on HTTP 429 responses deterministically.
func (ps *PeerSession) WithClock(clock env.Clock) *PeerSession {
	ps.clock = clock
	return ps
}

// overLimit fails the session when the peer exceeded the page budget or made it
// accumulate too many entries.
func (ps *PeerSession) overLimit(entries int) bool {
	if ps.pages <= ps.maxPages && entries <= ps.maxEntries {
		return false
	}
	ps.finish(fail(CodePayloadTooLarge, HTTPStatusPayloadTooLarge, "peer exceeded session pagination limit"))
	return true
}

func (ps *PeerSession) retryRateLimited(err error, rlRem int, retry func()) bool {
	if ps.clock == nil || rlRem <= 0 {
		return false
	}
	var se *Error
	if !errors.As(err, &se) || se.Code != CodeRateLimited {
		return false
	}
	if se.RetryAfter <= 0 || se.RetryAfter > maxRateLimitWaitSec {
		return false
	}
	ps.clock.AfterFunc(int64(se.RetryAfter)*1000, retry)
	return true
}

func (ps *PeerSession) callDigest(req *SyncDigestRequest, cb func(*SyncDigestResponse, error)) {
	var attempt func(rem, rlRem int)
	attempt = func(rem, rlRem int) {
		ps.transport.SyncDigest(ps.peer, req, func(resp *SyncDigestResponse, err error) {
			if err != nil {
				if rem > 0 && errors.Is(err, rpc.ErrTimeout) {
					attempt(rem-1, rlRem)
					return
				}
				if ps.retryRateLimited(err, rlRem, func() { attempt(rem, rlRem-1) }) {
					return
				}
			}
			cb(resp, err)
		})
	}
	ps.pages++
	attempt(ps.maxRetries, maxRateLimitRetries)
}

func (ps *PeerSession) callOps(req *SyncOpsRequest, cb func(*SyncOpsResponse, error)) {
	var attempt func(rem, rlRem int)
	attempt = func(rem, rlRem int) {
		ps.transport.SyncOps(ps.peer, req, func(resp *SyncOpsResponse, err error) {
			if err != nil {
				if rem > 0 && errors.Is(err, rpc.ErrTimeout) {
					attempt(rem-1, rlRem)
					return
				}
				if ps.retryRateLimited(err, rlRem, func() { attempt(rem, rlRem-1) }) {
					return
				}
			}
			cb(resp, err)
		})
	}
	ps.pages++
	attempt(ps.maxRetries, maxRateLimitRetries)
}

// State returns the session's current state.
func (ps *PeerSession) State() SessionState { return ps.state }

// Start begins reconciliation and calls onDone once when finished or failed.
func (ps *PeerSession) Start(onDone func(Result)) {
	if ps.state != SessionIdle {
		return
	}
	ps.onDone = onDone
	ps.state = SessionSummary
	ps.fetchSummary(nil)
}

func (ps *PeerSession) finish(err error) {
	if ps.state == SessionDone || ps.state == SessionFailed {
		return
	}
	if err != nil {
		ps.state = SessionFailed
		ps.result.Err = err
	} else {
		ps.state = SessionDone
		treeDig, _ := ps.store.ChainTreeDigest()
		opsDig, _ := ps.store.OpsDigest()
		// A local pin can change fork choice without changing either digest.
		head, ok := ps.store.ChainHead()
		ps.result.Converged = ok && head == ps.peerHead && treeDig == ps.peerTreeDig && opsDig == ps.peerOpsDig
	}
	if ps.onDone != nil {
		ps.onDone(ps.result)
	}
}

func (ps *PeerSession) fetchSummary(cursor []byte) {
	req := &SyncDigestRequest{
		Version:   ProtocolVersion,
		NetworkID: bytes.Clone(ps.netID[:]),
		Mode:      DigestSummary,
		Cursor:    cursor,
		Limit:     MaxSyncDigestAuthorsLimit,
	}
	ps.callDigest(req, func(resp *SyncDigestResponse, err error) {
		if err != nil {
			ps.finish(err)
			return
		}
		if err := ps.checkDigestResponse(resp); err != nil {
			ps.finish(err)
			return
		}
		ps.peerHead = chain.Hash(resp.ChainHead)
		ps.peerTreeDig = crypto.Hash(resp.ChainTreeDigest)
		ps.peerOpsDig = crypto.Hash(resp.OpsDigest)
		ps.peerOpCount = resp.OpCount
		ps.result.PeerHead = ps.peerHead
		ps.result.PeerOpsDig = ps.peerOpsDig
		ps.result.PeerOpCount = ps.peerOpCount
		ps.peerAuthors = append(ps.peerAuthors, resp.Authors...)
		if ps.overLimit(len(ps.peerAuthors)) {
			return
		}

		if len(resp.NextCursor) > 0 {
			if len(resp.Authors) == 0 || bytes.Equal(resp.NextCursor, cursor) {
				ps.finish(fail(CodeBadValue, HTTPStatusBadRequest, "non-progressing summary cursor"))
				return
			}
			ps.fetchSummary(resp.NextCursor)
			return
		}

		localTree, err := ps.store.ChainTreeDigest()
		if err != nil {
			ps.finish(err)
			return
		}
		localOps, err := ps.store.OpsDigest()
		if err != nil {
			ps.finish(err)
			return
		}
		if ps.peerTreeDig == localTree && ps.peerOpsDig == localOps {
			ps.finish(nil)
			return
		}
		if ps.peerTreeDig != localTree {
			ps.state = SessionChainDigest
			ps.fetchChainDigest(nil)
			return
		}
		ps.startOpSync()
	})
}

func (ps *PeerSession) checkDigestResponse(resp *SyncDigestResponse) error {
	if resp == nil {
		return fail(CodeUnavailable, HTTPStatusServiceUnavailable, "nil digest response")
	}
	if !bytes.Equal(resp.NetworkID, ps.netID[:]) {
		return ErrWrongNetwork
	}
	return nil
}

func (ps *PeerSession) fetchChainDigest(cursor []byte) {
	req := &SyncDigestRequest{
		Version:   ProtocolVersion,
		NetworkID: bytes.Clone(ps.netID[:]),
		Mode:      DigestChain,
		Cursor:    cursor,
		Limit:     MaxSyncDigestChainLimit,
	}
	ps.callDigest(req, func(resp *SyncDigestResponse, err error) {
		if err != nil {
			ps.finish(err)
			return
		}
		if err := ps.checkDigestResponse(resp); err != nil {
			ps.finish(err)
			return
		}
		ps.peerChain = append(ps.peerChain, resp.ChainEntries...)
		if ps.overLimit(len(ps.peerChain)) {
			return
		}
		if len(resp.NextCursor) > 0 {
			if len(resp.ChainEntries) == 0 || bytes.Equal(resp.NextCursor, cursor) {
				ps.finish(fail(CodeBadValue, HTTPStatusBadRequest, "non-progressing chain cursor"))
				return
			}
			ps.fetchChainDigest(resp.NextCursor)
			return
		}

		localEntries, err := ps.store.ChainEntries()
		if err != nil {
			ps.finish(err)
			return
		}
		localSigs := make(map[chain.Hash][]byte, len(localEntries))
		for _, e := range localEntries {
			localSigs[chain.Hash(e.AUMHash)] = e.SigsHash
		}
		for _, pe := range ps.peerChain {
			ah := chain.Hash(pe.AUMHash)
			if lsh, ok := localSigs[ah]; !ok || !bytes.Equal(lsh, pe.SigsHash) {
				ps.missingAUMs = append(ps.missingAUMs, bytes.Clone(pe.AUMHash))
			}
		}
		slices.SortFunc(ps.missingAUMs, bytes.Compare)
		ps.missingAUMs = slices.CompactFunc(ps.missingAUMs, bytes.Equal)

		if len(ps.missingAUMs) == 0 {
			ps.afterChainSync()
			return
		}
		ps.state = SessionChainPull
		ps.pullNextAUMBatch(nil)
	})
}

func (ps *PeerSession) pullNextAUMBatch(cursor []byte) {
	var req *SyncOpsRequest
	if len(cursor) > 0 {
		req = &SyncOpsRequest{
			Version:   ProtocolVersion,
			NetworkID: bytes.Clone(ps.netID[:]),
			Cursor:    cursor,
			MaxOps:    MaxSyncOpsMaxOps,
			MaxBytes:  DefaultSyncOpsMaxBytes,
		}
	} else {
		if len(ps.missingAUMs) == 0 {
			ps.afterChainSync()
			return
		}
		n := min(len(ps.missingAUMs), MaxSyncOpsAUMIDs)
		batch := ps.missingAUMs[:n]
		ps.missingAUMs = ps.missingAUMs[n:]
		req = &SyncOpsRequest{
			Version:   ProtocolVersion,
			NetworkID: bytes.Clone(ps.netID[:]),
			AUMIDs:    batch,
			MaxOps:    MaxSyncOpsMaxOps,
			MaxBytes:  DefaultSyncOpsMaxBytes,
		}
	}
	ps.callOps(req, func(resp *SyncOpsResponse, err error) {
		if err != nil {
			ps.finish(err)
			return
		}
		if resp == nil || !bytes.Equal(resp.NetworkID, ps.netID[:]) {
			ps.finish(ErrWrongNetwork)
			return
		}
		if err := ps.ingestAUMs(resp.AUMs); err != nil {
			ps.finish(err)
			return
		}
		for _, mid := range resp.MissingIDs {
			ps.result.WithheldIDs = append(ps.result.WithheldIDs, bytes.Clone(mid))
		}
		if ps.overLimit(len(ps.result.WithheldIDs)) {
			return
		}
		if len(resp.NextCursor) > 0 {
			if (len(resp.AUMs) == 0 && len(resp.MissingIDs) == 0) || bytes.Equal(resp.NextCursor, cursor) {
				ps.finish(fail(CodeBadValue, HTTPStatusBadRequest, "non-progressing aum cursor"))
				return
			}
			ps.pullNextAUMBatch(resp.NextCursor)
			return
		}
		ps.pullNextAUMBatch(nil)
	})
}

func (ps *PeerSession) ingestAUMs(raws [][]byte) error {
	// An empty replica must bootstrap from the configured Genesis. The
	// response envelope alone does not bind the records to this network.
	if _, ok := ps.store.NetworkID(); !ok {
		for _, raw := range raws {
			a, err := chain.Decode(raw)
			if err == nil && a.Kind == chain.KindGenesis {
				h, err := a.Hash()
				if err != nil || h != ps.netID {
					return ErrWrongNetwork
				}
			}
		}
	}
	if _, err := ps.store.AddAUMsAtomic(raws); err == nil {
		ps.result.AUMsAdded += len(raws)
		return nil
	} else if chain.Code(err) == "" {
		return err
	}
	// IDs are batched by hash. A parent can arrive in a later batch.
	// Keep valid records on this page and retry missing parents next round.
	for _, raw := range raws {
		if _, _, err := ps.store.AddAUM(raw); err == nil {
			ps.result.AUMsAdded++
		} else if chain.Code(err) == "" {
			return err
		}
	}
	return nil
}

func (ps *PeerSession) afterChainSync() {
	localOps, err := ps.store.OpsDigest()
	if err != nil {
		ps.finish(err)
		return
	}
	if localOps == ps.peerOpsDig {
		ps.finish(nil)
		return
	}
	ps.startOpSync()
}

func (ps *PeerSession) startOpSync() {
	localOps, err := ps.store.OpsDigest()
	if err != nil {
		ps.finish(err)
		return
	}
	if localOps == ps.peerOpsDig {
		ps.finish(nil)
		return
	}

	if !ps.triedRanges {
		ps.triedRanges = true
		ranges, err := ps.computeFastPathRanges()
		if err != nil {
			ps.finish(err)
			return
		}
		if len(ranges) > 0 {
			ps.state = SessionOpRanges
			ps.pullRanges(ranges, nil)
			return
		}
	}
	if ps.canSkipBucketSync() {
		ps.finish(nil)
		return
	}
	ps.startBucketSync()
}

// canSkipBucketSync reports whether the local store is a strict superset of
// the peer's exact op set (including copies_hash for every peer op), verified
// against every contiguous AuthorFrontier and OpsDigest advertised by the peer.
// It avoids a 256-bucket scan storm in multi-master sync when local holds extra
// ops the peer has not pulled yet.
//
// When the peer fits in a single DigestHashes page (<= directHashes), has
// equal/greater op count, or differs in any op_hash or copies_hash within the
// advertised author prefixes, exact bucket/hash sync still runs.
func (ps *PeerSession) canSkipBucketSync() bool {
	if ps.peerOpCount <= ps.directHashes {
		return false
	}
	if ps.store.OpCount() <= ps.peerOpCount {
		return false
	}
	if len(ps.peerAuthors) == 0 {
		return false
	}
	prefixHasher, hasPrefixHasher := ps.store.(FrontierPrefixHasher)
	prefixDigester, hasPrefixDigester := ps.store.(PrefixOpsDigester)
	if !hasPrefixHasher || !hasPrefixDigester {
		return false
	}
	type keyInc struct {
		key [32]byte
		inc uint64
	}
	seen := make(map[keyInc]bool, len(ps.peerAuthors))
	limits := make([]AuthorPrefixLimit, 0, len(ps.peerAuthors))
	var coveredOps uint64
	for _, pf := range ps.peerAuthors {
		if pf.ContiguousSeq != pf.MaxSeq || pf.MaxSeq == 0 || len(pf.Key) != crypto.HashSize {
			return false
		}
		ki := keyInc{key: [32]byte(pf.Key), inc: pf.Incarnation}
		if seen[ki] {
			return false
		}
		seen[ki] = true
		paf, cnt, ok := prefixHasher.AuthorPrefixFrontier(ki.key, ki.inc, pf.MaxSeq)
		if !ok || paf.ContiguousSeq != pf.MaxSeq || !bytes.Equal(paf.FrontierHash, pf.FrontierHash) {
			return false
		}
		coveredOps += cnt
		limits = append(limits, AuthorPrefixLimit{
			Key:         ki.key,
			Incarnation: ki.inc,
			MaxSeq:      pf.MaxSeq,
		})
	}
	if coveredOps != ps.peerOpCount {
		return false
	}
	subDig, subCount, ok := prefixDigester.PrefixOpsDigest(limits)
	return ok && subCount == ps.peerOpCount && subDig == ps.peerOpsDig
}

func (ps *PeerSession) computeFastPathRanges() ([]AuthorRange, error) {
	localFrontiers, err := ps.store.AuthorFrontiers()
	if err != nil {
		return nil, err
	}
	type keyInc struct {
		key [32]byte
		inc uint64
	}
	localMap := make(map[keyInc]AuthorFrontier, len(localFrontiers))
	for _, lf := range localFrontiers {
		localMap[keyInc{key: [32]byte(lf.Key), inc: lf.Incarnation}] = lf
	}
	var ranges []AuthorRange
	for _, pf := range ps.peerAuthors {
		if pf.ContiguousSeq != pf.MaxSeq {
			continue
		}
		lf, ok := localMap[keyInc{key: [32]byte(pf.Key), inc: pf.Incarnation}]
		if !ok {
			ranges = append(ranges, AuthorRange{
				Key:         bytes.Clone(pf.Key),
				Incarnation: pf.Incarnation,
				AfterSeq:    0,
			})
			continue
		}
		if !bytes.Equal(pf.FrontierHash, lf.FrontierHash) && lf.ContiguousSeq == lf.MaxSeq && pf.MaxSeq > lf.MaxSeq {
			ranges = append(ranges, AuthorRange{
				Key:         bytes.Clone(pf.Key),
				Incarnation: pf.Incarnation,
				AfterSeq:    lf.MaxSeq,
			})
		}
	}
	slices.SortFunc(ranges, func(a, b AuthorRange) int {
		return compareKeyInc(a.Key, a.Incarnation, b.Key, b.Incarnation)
	})
	return ranges, nil
}

func (ps *PeerSession) pullRanges(remaining []AuthorRange, cursor []byte) {
	var req *SyncOpsRequest
	if len(cursor) > 0 {
		req = &SyncOpsRequest{
			Version:   ProtocolVersion,
			NetworkID: bytes.Clone(ps.netID[:]),
			Cursor:    cursor,
			MaxOps:    MaxSyncOpsMaxOps,
			MaxBytes:  DefaultSyncOpsMaxBytes,
		}
	} else {
		if len(remaining) == 0 {
			localOps, err := ps.store.OpsDigest()
			if err != nil {
				ps.finish(err)
				return
			}
			if localOps == ps.peerOpsDig {
				ps.finish(nil)
				return
			}
			if ps.canSkipBucketSync() {
				ps.finish(nil)
				return
			}
			ps.startBucketSync()
			return
		}
		n := min(len(remaining), MaxSyncOpsRanges)
		batch := remaining[:n]
		remaining = remaining[n:]
		req = &SyncOpsRequest{
			Version:   ProtocolVersion,
			NetworkID: bytes.Clone(ps.netID[:]),
			Ranges:    batch,
			MaxOps:    MaxSyncOpsMaxOps,
			MaxBytes:  DefaultSyncOpsMaxBytes,
		}
	}
	ps.callOps(req, func(resp *SyncOpsResponse, err error) {
		if err != nil {
			ps.finish(err)
			return
		}
		if resp == nil || !bytes.Equal(resp.NetworkID, ps.netID[:]) {
			ps.finish(ErrWrongNetwork)
			return
		}
		if _, err := ps.ingestOps(resp.Ops); err != nil {
			ps.finish(err)
			return
		}
		if ps.overLimit(0) {
			return
		}
		if len(resp.NextCursor) > 0 {
			if len(resp.Ops) == 0 || bytes.Equal(resp.NextCursor, cursor) {
				ps.finish(fail(CodeBadValue, HTTPStatusBadRequest, "non-progressing range cursor"))
				return
			}
			ps.pullRanges(remaining, resp.NextCursor)
			return
		}
		ps.pullRanges(remaining, nil)
	})
}

func (ps *PeerSession) startBucketSync() {
	ps.peerHashes = map[oplog.Hash]crypto.Hash{}
	// When the peer's total op count fits in a single hashes page, query
	// ModeHashes directly (1 RTT) instead of scanning 256 buckets first.
	if ps.peerOpCount > 0 && ps.peerOpCount <= ps.directHashes {
		ps.hashesQueue = [][]byte{nil}
		ps.startHashesScan()
		return
	}
	ps.state = SessionOpBuckets
	ps.bucketQueue = [][]byte{nil}
	ps.hashesQueue = nil
	ps.nextBucketPrefix(nil)
}

func (ps *PeerSession) nextBucketPrefix(cursor []byte) {
	if len(cursor) == 0 {
		if len(ps.bucketQueue) == 0 {
			ps.startHashesScan()
			return
		}
	}
	prefix := ps.bucketQueue[0]
	req := &SyncDigestRequest{
		Version:   ProtocolVersion,
		NetworkID: bytes.Clone(ps.netID[:]),
		Mode:      DigestBuckets,
		Prefix:    prefix,
		Cursor:    cursor,
	}
	ps.callDigest(req, func(resp *SyncDigestResponse, err error) {
		if err != nil {
			ps.finish(err)
			return
		}
		if err := ps.checkDigestResponse(resp); err != nil {
			ps.finish(err)
			return
		}
		localEntries, err := ps.store.OpDigestEntries()
		if err != nil {
			ps.finish(err)
			return
		}
		if !isStrictlySortedEntries(localEntries) {
			localEntries, err = dedupSortDigestEntries(localEntries)
			if err != nil {
				ps.finish(err)
				return
			}
		}
		for _, pb := range resp.Buckets {
			if len(prefix) < 4 {
				if len(pb.Prefix) != len(prefix)+1 || !bytes.HasPrefix(pb.Prefix, prefix) {
					ps.finish(fail(CodeBadValue, HTTPStatusBadRequest, "bucket prefix does not extend query prefix"))
					return
				}
			} else if !bytes.Equal(pb.Prefix, prefix) {
				ps.finish(fail(CodeBadValue, HTTPStatusBadRequest, "bucket prefix does not match query prefix"))
				return
			}
			lo, _ := slices.BinarySearchFunc(localEntries, pb.Prefix, func(e OpDigestEntry, p []byte) int {
				if c := bytes.Compare(e.OpHash[:len(p)], p); c != 0 {
					return c
				}
				return 1
			})
			hi := lo
			for hi < len(localEntries) && bytes.HasPrefix(localEntries[hi].OpHash, pb.Prefix) {
				hi++
			}
			cnt, dig, bErr := bucketHashSorted(pb.Prefix, localEntries[lo:hi])
			if bErr != nil || cnt != pb.Count || !bytes.Equal(dig[:], pb.Hash) {
				if pb.Count > ps.splitAt && len(pb.Prefix) < 4 {
					ps.bucketQueue = append(ps.bucketQueue, bytes.Clone(pb.Prefix))
				} else {
					ps.hashesQueue = append(ps.hashesQueue, bytes.Clone(pb.Prefix))
				}
			}
		}
		if ps.overLimit(len(ps.bucketQueue) + len(ps.hashesQueue)) {
			return
		}
		if len(resp.NextCursor) > 0 {
			if len(resp.Buckets) == 0 || bytes.Equal(resp.NextCursor, cursor) {
				ps.finish(fail(CodeBadValue, HTTPStatusBadRequest, "non-progressing bucket cursor"))
				return
			}
			ps.nextBucketPrefix(resp.NextCursor)
			return
		}
		ps.bucketQueue = ps.bucketQueue[1:]
		ps.nextBucketPrefix(nil)
	})
}

func (ps *PeerSession) startHashesScan() {
	if len(ps.hashesQueue) == 0 {
		ps.finish(nil)
		return
	}
	ps.state = SessionOpHashes
	ps.nextHashPrefix(nil)
}

func (ps *PeerSession) nextHashPrefix(cursor []byte) {
	if len(cursor) == 0 && len(ps.hashesQueue) == 0 {
		ps.collectMissingOps()
		return
	}
	prefix := ps.hashesQueue[0]
	req := &SyncDigestRequest{
		Version:   ProtocolVersion,
		NetworkID: bytes.Clone(ps.netID[:]),
		Mode:      DigestHashes,
		Prefix:    prefix,
		Cursor:    cursor,
		Limit:     MaxSyncDigestHashesLimit,
	}
	ps.callDigest(req, func(resp *SyncDigestResponse, err error) {
		if err != nil {
			ps.finish(err)
			return
		}
		if err := ps.checkDigestResponse(resp); err != nil {
			ps.finish(err)
			return
		}
		for _, entry := range resp.Hashes {
			if len(entry.OpHash) == crypto.HashSize && len(entry.CopiesHash) == crypto.HashSize {
				ps.peerHashes[oplog.Hash(entry.OpHash)] = crypto.Hash(entry.CopiesHash)
			}
		}
		if ps.overLimit(len(ps.peerHashes)) {
			return
		}
		if len(resp.NextCursor) > 0 {
			if len(resp.Hashes) == 0 || bytes.Equal(resp.NextCursor, cursor) {
				ps.finish(fail(CodeBadValue, HTTPStatusBadRequest, "non-progressing hashes cursor"))
				return
			}
			ps.nextHashPrefix(resp.NextCursor)
			return
		}
		ps.hashesQueue = ps.hashesQueue[1:]
		ps.nextHashPrefix(nil)
	})
}

func (ps *PeerSession) collectMissingOps() {
	treeDig, _ := ps.store.ChainTreeDigest()
	var missing [][]byte
	for h, peerCH := range ps.peerHashes {
		if localCH, ok := ps.store.CopiesHash(h); ok && localCH == peerCH {
			continue
		}
		if ps.negCache.Contains(h, peerCH, treeDig) || ps.negCache.contains(ps.peer, h, peerCH, treeDig) {
			continue
		}
		hc := h
		missing = append(missing, bytes.Clone(hc[:]))
	}
	slices.SortFunc(missing, bytes.Compare)
	ps.missingOps = missing
	if len(ps.missingOps) == 0 {
		ps.finish(nil)
		return
	}
	ps.state = SessionOpPull
	ps.pullNextOpBatch(nil)
}

func (ps *PeerSession) pullNextOpBatch(cursor []byte) {
	var req *SyncOpsRequest
	if len(cursor) > 0 {
		req = &SyncOpsRequest{
			Version:   ProtocolVersion,
			NetworkID: bytes.Clone(ps.netID[:]),
			Cursor:    cursor,
			MaxOps:    MaxSyncOpsMaxOps,
			MaxBytes:  DefaultSyncOpsMaxBytes,
		}
	} else {
		if len(ps.missingOps) == 0 {
			ps.finish(nil)
			return
		}
		n := min(len(ps.missingOps), MaxSyncOpsOpIDs)
		batch := ps.missingOps[:n]
		ps.missingOps = ps.missingOps[n:]
		ps.pendingOpReqIDs = batch
		req = &SyncOpsRequest{
			Version:   ProtocolVersion,
			NetworkID: bytes.Clone(ps.netID[:]),
			OpIDs:     batch,
			MaxOps:    MaxSyncOpsMaxOps,
			MaxBytes:  DefaultSyncOpsMaxBytes,
		}
	}
	ps.callOps(req, func(resp *SyncOpsResponse, err error) {
		if err != nil {
			ps.finish(err)
			return
		}
		if resp == nil || !bytes.Equal(resp.NetworkID, ps.netID[:]) {
			ps.finish(ErrWrongNetwork)
			return
		}
		gotHashes, err := ps.ingestOps(resp.Ops)
		if err != nil {
			ps.finish(err)
			return
		}
		for _, mid := range resp.MissingIDs {
			ps.result.WithheldIDs = append(ps.result.WithheldIDs, bytes.Clone(mid))
		}
		if ps.overLimit(len(ps.result.WithheldIDs)) {
			return
		}
		if len(resp.NextCursor) > 0 {
			if (len(resp.Ops) == 0 && len(resp.MissingIDs) == 0) || bytes.Equal(resp.NextCursor, cursor) {
				ps.finish(fail(CodeBadValue, HTTPStatusBadRequest, "non-progressing op cursor"))
				return
			}
			// Remove satisfied IDs from pendingOpReqIDs; remaining may arrive on next page.
			ps.removeSatisfiedPending(gotHashes, resp.MissingIDs)
			ps.pullNextOpBatch(resp.NextCursor)
			return
		}
		// Any ID in pendingOpReqIDs neither returned in Ops nor listed in MissingIDs
		// was silently withheld by the peer.
		ps.removeSatisfiedPending(gotHashes, resp.MissingIDs)
		for _, id := range ps.pendingOpReqIDs {
			ps.result.WithheldIDs = append(ps.result.WithheldIDs, bytes.Clone(id))
		}
		ps.pendingOpReqIDs = nil
		ps.pullNextOpBatch(nil)
	})
}

func (ps *PeerSession) removeSatisfiedPending(gotHashes map[oplog.Hash]bool, missingIDs [][]byte) {
	if len(ps.pendingOpReqIDs) == 0 {
		return
	}
	miss := make(map[oplog.Hash]bool, len(missingIDs))
	for _, m := range missingIDs {
		if len(m) == crypto.HashSize {
			miss[oplog.Hash(m)] = true
		}
	}
	var rem [][]byte
	for _, id := range ps.pendingOpReqIDs {
		h := oplog.Hash(id)
		if !gotHashes[h] && !miss[h] {
			rem = append(rem, id)
		}
	}
	ps.pendingOpReqIDs = rem
}

func (ps *PeerSession) ingestOps(rawOps [][]byte) (map[oplog.Hash]bool, error) {
	got := make(map[oplog.Hash]bool, len(rawOps))
	treeDig, _ := ps.store.ChainTreeDigest()
	failedPeerKind := make(map[oplog.Hash]NegKind)
	decodeFailures := 0
	var results []IngestResult
	if bi, ok := ps.store.(BatchIngester); ok {
		var err error
		results, err = bi.IngestOps(ps.netID, rawOps)
		if err != nil {
			return nil, err
		}
		if len(results) != len(rawOps) {
			return nil, errors.New("sync: wrong number of batch ingest results")
		}
	}
	for i, raw := range rawOps {
		var res IngestResult
		if results != nil {
			res = results[i]
		} else {
			var err error
			res, err = ps.store.IngestOp(ps.netID, raw)
			if err != nil {
				return nil, err
			}
		}
		if res.DecodeErr != nil {
			decodeFailures++
			ps.result.DeferredOps++
			continue
		}
		got[res.OpHash] = true
		if res.RejectReason != "" {
			ps.result.DeferredOps++
			kind := NegPermanent
			if res.RejectReason == CodeUnknownAuthor || res.RejectReason == CodeBadSignature {
				kind = NegChain
			}
			if prev, ok := failedPeerKind[res.OpHash]; !ok || (prev == NegPermanent && kind == NegChain) {
				failedPeerKind[res.OpHash] = kind
			}
			if ps.negCache != nil && res.HasCopiesSig {
				ps.negCache.Add(res.OpHash, res.CopiesHash, kind, treeDig)
			}
			continue
		}
		if res.Added {
			ps.result.OpsAdded++
		}
	}
	if ps.negCache != nil {
		for h, kind := range failedPeerKind {
			if peerCH, ok := ps.peerHashes[h]; ok {
				// The peer may have sent something else than it advertised.
				ps.negCache.add(ps.peer, h, peerCH, kind, treeDig)
			}
		}
		if decodeFailures > 0 && len(got) == 0 && len(ps.pendingOpReqIDs) == 1 {
			onlyID := oplog.Hash(ps.pendingOpReqIDs[0])
			if peerCH, ok := ps.peerHashes[onlyID]; ok {
				ps.negCache.add(ps.peer, onlyID, peerCH, NegPermanent, treeDig)
			}
		}
	}
	return got, nil
}

// AuthorityDigest is a point-in-time digest snapshot from one authority,
// collected via Health or SyncDigest for cross-authority auditing (§8.3).
type AuthorityDigest struct {
	AuthorityID env.NodeID
	ChainHead   chain.Hash
	OpsDigest   crypto.Hash
	OpCount     uint64
	ObservedAt  int64
}

// DigestDiscrepancy identifies an authority whose digests disagree with peers.
type DigestDiscrepancy struct {
	AuthorityID env.NodeID
	GotHead     chain.Hash
	GotOps      crypto.Hash
	GotOpCount  uint64
	WantHead    chain.Hash
	WantOps     crypto.Hash
	WantOpCount uint64
	Reason      string
}

// AuditResult summarizes cross-authority digest comparison across live authorities.
type AuditResult struct {
	Converged     bool
	ConsensusHead chain.Hash
	ConsensusOps  crypto.Hash
	Outliers      []DigestDiscrepancy
}

// AuditDigests compares (ChainHead, OpsDigest) across a set of authorities to
// detect lagging, split, or withholding replicas (spec/proto/authority/README.md §8.3).
func AuditDigests(snapshots []AuthorityDigest) AuditResult {
	if len(snapshots) <= 1 {
		var res AuditResult
		res.Converged = true
		if len(snapshots) == 1 {
			res.ConsensusHead = snapshots[0].ChainHead
			res.ConsensusOps = snapshots[0].OpsDigest
		}
		return res
	}

	sorted := slices.Clone(snapshots)
	slices.SortFunc(sorted, func(a, b AuthorityDigest) int {
		if a.AuthorityID < b.AuthorityID {
			return -1
		}
		if a.AuthorityID > b.AuthorityID {
			return 1
		}
		return 0
	})

	type digestPair struct {
		head chain.Hash
		ops  crypto.Hash
	}
	type vote struct {
		pair     digestPair
		count    int
		maxOpsCt uint64
	}
	counts := map[digestPair]*vote{}
	var order []digestPair
	for _, s := range sorted {
		p := digestPair{head: s.ChainHead, ops: s.OpsDigest}
		v, ok := counts[p]
		if !ok {
			v = &vote{pair: p}
			counts[p] = v
			order = append(order, p)
		}
		v.count++
		if s.OpCount > v.maxOpsCt {
			v.maxOpsCt = s.OpCount
		}
	}

	if len(order) == 1 {
		return AuditResult{
			Converged:     true,
			ConsensusHead: order[0].head,
			ConsensusOps:  order[0].ops,
		}
	}

	// Pick consensus/reference pair: highest vote count, then highest OpCount,
	// then deterministic lexicographic digest order.
	slices.SortFunc(order, func(a, b digestPair) int {
		va, vb := counts[a], counts[b]
		if va.count != vb.count {
			if va.count > vb.count {
				return -1
			}
			return 1
		}
		if va.maxOpsCt != vb.maxOpsCt {
			if va.maxOpsCt > vb.maxOpsCt {
				return -1
			}
			return 1
		}
		if c := bytes.Compare(a.head[:], b.head[:]); c != 0 {
			return c
		}
		return bytes.Compare(a.ops[:], b.ops[:])
	})

	want := order[0]
	wantVote := counts[want]
	var outliers []DigestDiscrepancy
	for _, s := range sorted {
		if s.ChainHead == want.head && s.OpsDigest == want.ops {
			continue
		}
		reason := "divergent_digest"
		if s.ChainHead != want.head {
			reason = "lagging_chain"
		} else if s.OpCount < wantVote.maxOpsCt || s.OpsDigest != want.ops {
			reason = "lagging_ops"
		}
		outliers = append(outliers, DigestDiscrepancy{
			AuthorityID: s.AuthorityID,
			GotHead:     s.ChainHead,
			GotOps:      s.OpsDigest,
			GotOpCount:  s.OpCount,
			WantHead:    want.head,
			WantOps:     want.ops,
			WantOpCount: wantVote.maxOpsCt,
			Reason:      reason,
		})
	}
	return AuditResult{
		Converged:     false,
		ConsensusHead: want.head,
		ConsensusOps:  want.ops,
		Outliers:      outliers,
	}
}
