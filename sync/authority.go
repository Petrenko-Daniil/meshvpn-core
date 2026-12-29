package sync

import (
	"bytes"
	"encoding/binary"
	"errors"
	"slices"

	"meshvpn.local/core/cbor"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/env"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
)

// AuthorityConfig configures an Authority protocol handler.
type AuthorityConfig struct {
	NetworkID          chain.Hash
	AuthorityID        [32]byte
	Store              Store
	Clock              env.Clock
	HLC                *hlc.Clock
	RateLimiter        *RateLimiter
	NegCache           *NegativeCache
	OnAccepted         func(opHash oplog.Hash)
	IncludeStateDigest bool
}

// Authority implements the server-side v1 authority control-plane handlers
// (SubmitOp, SyncDigest, SyncOps, Health) over an injected Store and Clock.
type Authority struct {
	cfg AuthorityConfig
	hlc *hlc.Clock
}

// NewAuthority creates an Authority with the given configuration.
func NewAuthority(cfg AuthorityConfig) *Authority {
	hc := cfg.HLC
	if hc == nil && cfg.Clock != nil {
		hc = hlc.NewClock(cfg.Clock.Now)
	}
	return &Authority{cfg: cfg, hlc: hc}
}

// Store returns the underlying Store.
func (a *Authority) Store() Store { return a.cfg.Store }

// NetworkID returns the configured network ID.
func (a *Authority) NetworkID() chain.Hash { return a.cfg.NetworkID }

// AuthorityID returns this authority's node_id.
func (a *Authority) AuthorityID() [32]byte { return a.cfg.AuthorityID }

func (a *Authority) nowHLC() hlc.Timestamp {
	if a.hlc != nil {
		return a.hlc.Now()
	}
	if a.cfg.Clock != nil {
		return hlc.New(a.cfg.Clock.Now(), 0)
	}
	return 0
}

func (a *Authority) checkAuth(caller Caller, ep Endpoint) error {
	switch ep {
	case EndpointSubmitOp, EndpointSyncDigest, EndpointSyncOps:
		switch caller.Role {
		case CallerAdmin, CallerPeerAuthority:
		case CallerAnonymous:
			return ErrUnauthorized
		default:
			return ErrForbidden
		}
	case EndpointHealth:
		// Public endpoint.
	default:
		return ErrForbidden
	}
	if a.cfg.RateLimiter != nil {
		if ok, retry := a.cfg.RateLimiter.Allow(ep, caller.Role, caller.ID); !ok {
			return &Error{
				Code:       CodeRateLimited,
				HTTPStatus: HTTPStatusTooManyRequests,
				RetryAfter: retry,
				Detail:     "rate limit exceeded",
			}
		}
	}
	return nil
}

// SubmitOp validates and idempotently ingests one signed Op (and optional
// accompanying AUMs) per spec/proto/authority/README.md §4.1.
func (a *Authority) SubmitOp(caller Caller, req *SubmitOpRequest) (*SubmitOpResponse, error) {
	if err := a.checkAuth(caller, EndpointSubmitOp); err != nil {
		return nil, err
	}
	if req == nil {
		return nil, fail(CodeBadCBOR, HTTPStatusBadRequest, "nil request")
	}
	if err := req.validateSemantic(); err != nil {
		return nil, err
	}
	if len(req.Op) > MaxSingleOpBytes {
		return nil, fail(CodePayloadTooLarge, HTTPStatusPayloadTooLarge, "op exceeds 64 KiB limit")
	}
	if len(req.AUMs) > MaxSubmitOpAUMs {
		return nil, fail(CodePayloadTooLarge, HTTPStatusPayloadTooLarge, "aums exceeds 16-item limit")
	}
	if !bytes.Equal(req.NetworkID, a.cfg.NetworkID[:]) {
		return nil, ErrWrongNetwork
	}

	now := a.nowHLC()
	res, err := a.cfg.Store.SubmitAndCommitOp(a.cfg.NetworkID, req.AUMs, req.Op, now)
	if err != nil {
		return nil, err
	}
	if res.Status == SubmitRejected {
		// With AUMs attached the rejection may concern an AUM rather than the
		// op, and caching the op would keep it from ever being synced.
		if a.cfg.NegCache != nil && len(req.AUMs) == 0 && !res.OpHash.IsZero() {
			if op, dErr := oplog.Decode(req.Op); dErr == nil {
				if _, sig, ok := extractAuthorSig(op); ok {
					if ch, cErr := CopiesHash([][]byte{sig[:]}); cErr == nil {
						kind := NegPermanent
						if res.Reason == CodeUnknownAuthor || res.Reason == CodeBadSignature {
							kind = NegChain
						}
						treeDig, _ := a.cfg.Store.ChainTreeDigest()
						a.cfg.NegCache.Add(res.OpHash, ch, kind, treeDig)
					}
				}
			}
		}
		return &SubmitOpResponse{
			Version: ProtocolVersion,
			Status:  SubmitRejected,
			OpHash:  bytes.Clone(res.OpHash[:]),
			Reason:  res.Reason,
		}, nil
	}
	if res.TriggerSync && a.cfg.OnAccepted != nil {
		a.cfg.OnAccepted(res.OpHash)
	}
	return &SubmitOpResponse{
		Version: ProtocolVersion,
		Status:  res.Status,
		OpHash:  bytes.Clone(res.OpHash[:]),
		Reason:  res.Reason,
	}, nil
}

// SyncDigest returns the authority's compact state digest and mode-specific
// pagination slice per spec/proto/authority/README.md §4.2.
func (a *Authority) SyncDigest(caller Caller, req *SyncDigestRequest) (*SyncDigestResponse, error) {
	if err := a.checkAuth(caller, EndpointSyncDigest); err != nil {
		return nil, err
	}
	if req == nil {
		return nil, fail(CodeBadCBOR, HTTPStatusBadRequest, "nil request")
	}
	if err := req.validateSemantic(); err != nil {
		return nil, err
	}
	if !bytes.Equal(req.NetworkID, a.cfg.NetworkID[:]) {
		return nil, ErrWrongNetwork
	}

	head, _ := a.cfg.Store.ChainHead()
	treeDig, err := a.cfg.Store.ChainTreeDigest()
	if err != nil {
		return nil, err
	}
	opsDig, err := a.cfg.Store.OpsDigest()
	if err != nil {
		return nil, err
	}
	opCount := a.cfg.Store.OpCount()

	resp := &SyncDigestResponse{
		Version:         ProtocolVersion,
		NetworkID:       bytes.Clone(a.cfg.NetworkID[:]),
		ChainHead:       bytes.Clone(head[:]),
		ChainTreeDigest: bytes.Clone(treeDig[:]),
		OpsDigest:       bytes.Clone(opsDig[:]),
		OpCount:         opCount,
	}

	switch req.Mode {
	case DigestSummary:
		if a.cfg.IncludeStateDigest {
			sd, err := a.cfg.Store.StateDigest(a.nowHLC())
			if err != nil {
				return nil, err
			}
			resp.StateDigest = bytes.Clone(sd[:])
		}
		if err := a.fillSummary(req, resp); err != nil {
			return nil, err
		}
	case DigestBuckets:
		if err := a.fillBuckets(req, resp); err != nil {
			return nil, err
		}
	case DigestHashes:
		if err := a.fillHashes(req, resp); err != nil {
			return nil, err
		}
	case DigestChain:
		if err := a.fillChain(req, resp); err != nil {
			return nil, err
		}
	}
	return resp, nil
}

func clampLimit(req uint32, defVal, maxVal int) int {
	if req == 0 {
		return defVal
	}
	if int(req) > maxVal {
		return maxVal
	}
	return int(req)
}

func (a *Authority) fillSummary(req *SyncDigestRequest, resp *SyncDigestResponse) error {
	all, err := a.cfg.Store.AuthorFrontiers()
	if err != nil {
		return err
	}
	start := 0
	if len(req.Cursor) > 0 {
		if len(req.Cursor) != 40 {
			return ErrBadLength
		}
		curKey := req.Cursor[:32]
		curInc := binary.BigEndian.Uint64(req.Cursor[32:40])
		for start < len(all) && compareKeyInc(all[start].Key, all[start].Incarnation, curKey, curInc) <= 0 {
			start++
		}
	}
	limit := clampLimit(req.Limit, MaxSyncDigestAuthorsLimit, MaxSyncDigestAuthorsLimit)
	rem := all[start:]
	if len(rem) > limit {
		page := rem[:limit]
		resp.Authors = page
		last := page[len(page)-1]
		cur := make([]byte, 40)
		copy(cur[:32], last.Key)
		binary.BigEndian.PutUint64(cur[32:], last.Incarnation)
		resp.NextCursor = cur
	} else if len(rem) > 0 {
		resp.Authors = rem
	}
	return nil
}

func isStrictlySortedEntries(entries []OpDigestEntry) bool {
	if len(entries) > 0 && (len(entries[0].OpHash) != crypto.HashSize || len(entries[0].CopiesHash) != crypto.HashSize) {
		return false
	}
	for i := 1; i < len(entries); i++ {
		if len(entries[i].OpHash) != crypto.HashSize || len(entries[i].CopiesHash) != crypto.HashSize {
			return false
		}
		if bytes.Compare(entries[i-1].OpHash, entries[i].OpHash) >= 0 {
			return false
		}
	}
	return true
}

func (a *Authority) fillBuckets(req *SyncDigestRequest, resp *SyncDigestResponse) error {
	prefix := req.Prefix
	entries, err := a.cfg.Store.OpDigestEntriesWithPrefix(prefix)
	if err != nil {
		return err
	}
	sortedUnique := isStrictlySortedEntries(entries)
	hashBucket := func(p []byte, group []OpDigestEntry) (uint64, crypto.Hash, error) {
		if sortedUnique {
			return bucketHashSorted(p, group)
		}
		return BucketHash(p, group)
	}
	var buckets []BucketDigest
	if len(prefix) == 4 {
		if len(entries) > 0 {
			cnt, dig, err := hashBucket(prefix, entries)
			if err != nil {
				return err
			}
			buckets = []BucketDigest{{
				Prefix: bytes.Clone(prefix),
				Count:  cnt,
				Hash:   bytes.Clone(dig[:]),
			}}
		}
	} else {
		depth := len(prefix)
		var groups [256][]OpDigestEntry
		for _, e := range entries {
			b := e.OpHash[depth]
			groups[b] = append(groups[b], e)
		}
		for b := range 256 {
			if len(groups[b]) == 0 {
				continue
			}
			cp := make([]byte, depth+1)
			copy(cp, prefix)
			cp[depth] = byte(b)
			cnt, dig, err := hashBucket(cp, groups[b])
			if err != nil {
				return err
			}
			buckets = append(buckets, BucketDigest{
				Prefix: cp,
				Count:  cnt,
				Hash:   bytes.Clone(dig[:]),
			})
		}
	}

	start := 0
	if len(req.Cursor) > 0 {
		for start < len(buckets) && bytes.Compare(buckets[start].Prefix, req.Cursor) <= 0 {
			start++
		}
	}
	limit := clampLimit(req.Limit, 256, 256)
	rem := buckets[start:]
	if len(rem) > limit {
		page := rem[:limit]
		resp.Buckets = page
		resp.NextCursor = bytes.Clone(page[len(page)-1].Prefix)
	} else if len(rem) > 0 {
		resp.Buckets = rem
	}
	return nil
}

func (a *Authority) fillHashes(req *SyncDigestRequest, resp *SyncDigestResponse) error {
	all, err := a.cfg.Store.OpDigestEntriesWithPrefix(req.Prefix)
	if err != nil {
		return err
	}
	start := 0
	if len(req.Cursor) > 0 {
		if len(req.Cursor) != crypto.HashSize {
			return ErrBadLength
		}
		for start < len(all) && bytes.Compare(all[start].OpHash, req.Cursor) <= 0 {
			start++
		}
	}
	limit := clampLimit(req.Limit, MaxSyncDigestHashesLimit, MaxSyncDigestHashesLimit)
	rem := all[start:]
	var page []OpDigestEntry
	hasMore := false
	if len(rem) > limit {
		page = rem[:limit]
		hasMore = true
	} else {
		page = rem
	}
	if len(page) > 0 {
		resp.Hashes = cloneDigestEntries(page)
		if hasMore {
			resp.NextCursor = bytes.Clone(page[len(page)-1].OpHash)
		}
	}
	return nil
}

func (a *Authority) fillChain(req *SyncDigestRequest, resp *SyncDigestResponse) error {
	all, err := a.cfg.Store.ChainEntries()
	if err != nil {
		return err
	}
	start := 0
	if len(req.Cursor) > 0 {
		if len(req.Cursor) != crypto.HashSize {
			return ErrBadLength
		}
		for start < len(all) && bytes.Compare(all[start].AUMHash, req.Cursor) <= 0 {
			start++
		}
	}
	limit := clampLimit(req.Limit, MaxSyncDigestChainLimit, MaxSyncDigestChainLimit)
	rem := all[start:]
	if len(rem) > limit {
		page := rem[:limit]
		resp.ChainEntries = page
		resp.NextCursor = bytes.Clone(page[len(page)-1].AUMHash)
	} else if len(rem) > 0 {
		resp.ChainEntries = rem
	}
	return nil
}

type syncOpsCursor struct {
	AUMIDs        [][]byte      `cbor:"1,keyasint,omitempty"`
	OpIDs         [][]byte      `cbor:"2,keyasint,omitempty"`
	Ranges        []AuthorRange `cbor:"3,keyasint,omitempty"`
	RangeSkipHash []byte        `cbor:"4,keyasint,omitempty"`
}

// SyncOps returns missing AUMs (in topological order) and ops requested by
// AUMIDs, OpIDs, or Ranges, bounded by MaxOps and MaxBytes with cursor pagination.
func (a *Authority) SyncOps(caller Caller, req *SyncOpsRequest) (*SyncOpsResponse, error) {
	if err := a.checkAuth(caller, EndpointSyncOps); err != nil {
		return nil, err
	}
	if req == nil {
		return nil, fail(CodeBadCBOR, HTTPStatusBadRequest, "nil request")
	}
	if err := req.validateSemantic(); err != nil {
		return nil, err
	}
	if !bytes.Equal(req.NetworkID, a.cfg.NetworkID[:]) {
		return nil, ErrWrongNetwork
	}
	if len(req.AUMIDs) > MaxSyncOpsAUMIDs || len(req.OpIDs) > MaxSyncOpsOpIDs || len(req.Ranges) > MaxSyncOpsRanges {
		return nil, fail(CodePayloadTooLarge, HTTPStatusPayloadTooLarge, "request id/range list exceeds limit")
	}

	var cur syncOpsCursor
	if len(req.Cursor) > 0 {
		if err := cbor.Unmarshal(req.Cursor, &cur); err != nil {
			return nil, fail(CodeBadValue, HTTPStatusBadRequest, "invalid cursor")
		}
		if len(cur.AUMIDs) > MaxSyncOpsAUMIDs || len(cur.OpIDs) > MaxSyncOpsOpIDs || len(cur.Ranges) > MaxSyncOpsRanges {
			return nil, fail(CodePayloadTooLarge, HTTPStatusPayloadTooLarge, "cursor id/range list exceeds limit")
		}
		if len(cur.RangeSkipHash) != 0 && len(cur.RangeSkipHash) != crypto.HashSize {
			return nil, ErrBadLength
		}
	} else {
		cur = syncOpsCursor{
			AUMIDs: a.sortAUMIDsTopological(req.AUMIDs),
			OpIDs:  slices.Clone(req.OpIDs),
			Ranges: slices.Clone(req.Ranges),
		}
	}

	maxOps := clampLimit(req.MaxOps, DefaultSyncOpsMaxOps, MaxSyncOpsMaxOps)
	maxBytes := clampLimit(req.MaxBytes, DefaultSyncOpsMaxBytes, MaxSyncOpsMaxBytes)

	resp := &SyncOpsResponse{
		Version:   ProtocolVersion,
		NetworkID: bytes.Clone(a.cfg.NetworkID[:]),
	}
	count := 0
	estBytes := 64 // header + NetworkID + room for NextCursor
	missingBytes := 0

	var missing [][]byte

	// 1. Drain AUMIDs in topological order.
	aumConsumed := 0
	for i, rawID := range cur.AUMIDs {
		if len(rawID) != crypto.HashSize {
			return nil, ErrBadLength
		}
		h := chain.Hash(rawID)
		raw, _, _, ok := a.cfg.Store.GetAUM(h)
		if !ok {
			missing = append(missing, bytes.Clone(rawID))
			missingBytes += 2 + crypto.HashSize
			aumConsumed = i + 1
			continue
		}
		recBytes := 4 + len(raw)
		if count > 0 && (count >= maxOps || estBytes+recBytes > maxBytes || estBytes+missingBytes+recBytes > MaxSyncOpsResponseBytes) {
			break
		}
		if count == 0 && estBytes+missingBytes+recBytes > MaxSyncOpsResponseBytes {
			break
		}
		resp.AUMs = append(resp.AUMs, raw)
		count++
		estBytes += recBytes
		aumConsumed = i + 1
		if count >= maxOps || estBytes >= maxBytes {
			break
		}
	}
	cur.AUMIDs = cur.AUMIDs[aumConsumed:]

	// 2. Drain OpIDs if budget remains (or no record included yet) and all AUMIDs were processed.
	if len(cur.AUMIDs) == 0 && (count == 0 || (count < maxOps && estBytes < maxBytes)) {
		opConsumed := 0
		for i, rawID := range cur.OpIDs {
			if len(rawID) != crypto.HashSize {
				return nil, ErrBadLength
			}
			h := oplog.Hash(rawID)
			copies, ok := a.cfg.Store.GetOps(h)
			if !ok {
				missing = append(missing, bytes.Clone(rawID))
				missingBytes += 2 + crypto.HashSize
				opConsumed = i + 1
				continue
			}
			totalSize := 0
			for _, cp := range copies {
				totalSize += 4 + len(cp)
			}
			if count > 0 && (count+len(copies) > maxOps || estBytes+totalSize > maxBytes || estBytes+missingBytes+totalSize > MaxSyncOpsResponseBytes) {
				break
			}
			if count == 0 && estBytes+missingBytes+totalSize > MaxSyncOpsResponseBytes {
				break
			}
			resp.Ops = append(resp.Ops, copies...)
			count += len(copies)
			estBytes += totalSize
			opConsumed = i + 1
			if count >= maxOps || estBytes >= maxBytes {
				break
			}
		}
		cur.OpIDs = cur.OpIDs[opConsumed:]
	}

	// 3. Drain Ranges if budget remains (or no record included yet) and AUMIDs/OpIDs are done.
	// All copies of one op are kept on the same page and never split.
	if len(cur.AUMIDs) == 0 && len(cur.OpIDs) == 0 && (count == 0 || (count < maxOps && estBytes < maxBytes)) {
		rangeIdx := 0
		for rangeIdx < len(cur.Ranges) {
			ar := cur.Ranges[rangeIdx]
			if len(ar.Key) != crypto.HashSize {
				return nil, ErrBadLength
			}
			var skipHash *oplog.Hash
			if rangeIdx == 0 && len(cur.RangeSkipHash) == crypto.HashSize {
				sh := oplog.Hash(cur.RangeSkipHash)
				skipHash = &sh
			}
			ops := a.cfg.Store.OpsByAuthorAfter([32]byte(ar.Key), ar.Incarnation, ar.AfterSeq, skipHash)
			if len(ops) == 0 {
				cur.RangeSkipHash = nil
				rangeIdx++
				continue
			}
			truncated := false
			for i, sop := range ops {
				copies := sop.Copies
				totalSize := 0
				for _, cp := range copies {
					totalSize += 4 + len(cp)
				}
				if count > 0 && (count+len(copies) > maxOps || estBytes+totalSize > maxBytes || estBytes+missingBytes+totalSize > MaxSyncOpsResponseBytes) {
					truncated = true
					break
				}
				if count == 0 && estBytes+missingBytes+totalSize > MaxSyncOpsResponseBytes {
					truncated = true
					break
				}
				resp.Ops = append(resp.Ops, copies...)
				count += len(copies)
				estBytes += totalSize
				cur.Ranges[rangeIdx].AfterSeq = sop.Seq
				cur.RangeSkipHash = bytes.Clone(sop.Hash[:])
				if count >= maxOps || estBytes >= maxBytes {
					if i+1 < len(ops) {
						truncated = true
					} else {
						cur.RangeSkipHash = nil
						rangeIdx++
						truncated = true
					}
					break
				}
			}
			if truncated {
				break
			}
			if count < maxOps && estBytes < maxBytes {
				cur.RangeSkipHash = nil
				rangeIdx++
			}
		}
		cur.Ranges = cur.Ranges[rangeIdx:]
	}

	if len(missing) > 0 {
		slices.SortFunc(missing, bytes.Compare)
		missing = slices.CompactFunc(missing, bytes.Equal)
		resp.MissingIDs = missing
	}

	if len(cur.AUMIDs) > 0 || len(cur.OpIDs) > 0 || len(cur.Ranges) > 0 {
		cb, err := cbor.Marshal(cur)
		if err != nil {
			return nil, err
		}
		resp.NextCursor = cb
	}
	return resp, nil
}

// sortAUMIDsTopological orders requested AUMIDs so that any parent present in
// the requested set precedes its children (missing IDs keep their relative order).
func (a *Authority) sortAUMIDsTopological(ids [][]byte) [][]byte {
	if len(ids) <= 1 {
		return slices.Clone(ids)
	}
	depthMemo := map[chain.Hash]int{}
	var depthOf func(h chain.Hash, seen map[chain.Hash]bool) int
	depthOf = func(h chain.Hash, seen map[chain.Hash]bool) int {
		if d, ok := depthMemo[h]; ok {
			return d
		}
		if seen[h] {
			return 0
		}
		_, prev, hasPrev, ok := a.cfg.Store.GetAUM(h)
		if !ok || !hasPrev {
			depthMemo[h] = 0
			return 0
		}
		seen[h] = true
		d := 1 + depthOf(prev, seen)
		delete(seen, h)
		depthMemo[h] = d
		return d
	}

	type item struct {
		raw   []byte
		depth int
		found bool
	}
	items := make([]item, len(ids))
	for i, id := range ids {
		it := item{raw: bytes.Clone(id)}
		if len(id) == crypto.HashSize {
			h := chain.Hash(id)
			if _, _, _, ok := a.cfg.Store.GetAUM(h); ok {
				it.found = true
				it.depth = depthOf(h, map[chain.Hash]bool{})
			}
		}
		items[i] = it
	}
	slices.SortFunc(items, func(x, y item) int {
		if x.found != y.found {
			if x.found {
				return -1
			}
			return 1
		}
		if x.depth != y.depth {
			if x.depth < y.depth {
				return -1
			}
			return 1
		}
		return bytes.Compare(x.raw, y.raw)
	})
	out := make([][]byte, len(items))
	for i, it := range items {
		out[i] = it.raw
	}
	return out
}

// Health returns a non-PII liveness summary for anonymous callers and full
// digest metadata for mTLS-authenticated callers (§2.3, §4.6).
func (a *Authority) Health(caller Caller) *HealthResponse {
	switch caller.Role {
	case CallerAdmin, CallerPeerAuthority, CallerNode:
		head, _ := a.cfg.Store.ChainHead()
		opsDig, _ := a.cfg.Store.OpsDigest()
		ts := a.nowHLC().Uint64()
		if ts == 0 {
			ts = 1
		}
		return &HealthResponse{
			Version:     ProtocolVersion,
			OK:          true,
			NetworkID:   bytes.Clone(a.cfg.NetworkID[:]),
			AuthorityID: bytes.Clone(a.cfg.AuthorityID[:]),
			TimeHLC:     ts,
			ChainHead:   bytes.Clone(head[:]),
			OpsDigest:   bytes.Clone(opsDig[:]),
			ProtoMin:    1,
			ProtoMax:    1,
		}
	default:
		return &HealthResponse{
			Version: ProtocolVersion,
			OK:      true,
		}
	}
}

// Raw CBOR dispatchers for HTTP / RPC transport adapters.

// RawResult is the HTTP-level result of a raw CBOR authority handler,
// surfacing RetryAfter seconds when Status == HTTPStatusTooManyRequests.
type RawResult struct {
	Status     int
	Body       []byte
	RetryAfter int
}

// HandleSubmitOpRawResult processes a raw CBOR SubmitOpRequest and returns RawResult.
func (a *Authority) HandleSubmitOpRawResult(caller Caller, raw []byte) RawResult {
	if len(raw) > MaxSubmitOpRequestBytes {
		return encodeErrRespResult(ErrPayloadTooLarge)
	}
	req, err := DecodeSubmitOpRequest(raw)
	if err != nil {
		return encodeErrRespResult(err)
	}
	resp, err := a.SubmitOp(caller, req)
	if err != nil {
		return encodeErrRespResult(err)
	}
	b, err := resp.Encode()
	if err != nil {
		return encodeErrRespResult(err)
	}
	if resp.Status == SubmitRejected {
		return RawResult{Status: HTTPStatusUnprocessableEntity, Body: b}
	}
	return RawResult{Status: HTTPStatusOK, Body: b}
}

// HandleSubmitOpRaw processes a raw CBOR SubmitOpRequest and returns (HTTPStatus, CBORBody).
func (a *Authority) HandleSubmitOpRaw(caller Caller, raw []byte) (int, []byte) {
	r := a.HandleSubmitOpRawResult(caller, raw)
	return r.Status, r.Body
}

// HandleSyncDigestRawResult processes a raw CBOR SyncDigestRequest and returns RawResult.
func (a *Authority) HandleSyncDigestRawResult(caller Caller, raw []byte) RawResult {
	if len(raw) > MaxSyncDigestRequestBytes {
		return encodeErrRespResult(ErrPayloadTooLarge)
	}
	req, err := DecodeSyncDigestRequest(raw)
	if err != nil {
		return encodeErrRespResult(err)
	}
	resp, err := a.SyncDigest(caller, req)
	if err != nil {
		return encodeErrRespResult(err)
	}
	b, err := resp.Encode()
	if err != nil {
		return encodeErrRespResult(err)
	}
	if len(b) > MaxSyncDigestResponseBytes {
		return encodeErrRespResult(fail(CodePayloadTooLarge, HTTPStatusPayloadTooLarge, "digest response exceeds 1 MiB"))
	}
	return RawResult{Status: HTTPStatusOK, Body: b}
}

// HandleSyncDigestRaw processes a raw CBOR SyncDigestRequest and returns (HTTPStatus, CBORBody).
func (a *Authority) HandleSyncDigestRaw(caller Caller, raw []byte) (int, []byte) {
	r := a.HandleSyncDigestRawResult(caller, raw)
	return r.Status, r.Body
}

// HandleSyncOpsRawResult processes a raw CBOR SyncOpsRequest and returns RawResult.
func (a *Authority) HandleSyncOpsRawResult(caller Caller, raw []byte) RawResult {
	if len(raw) > MaxSyncOpsRequestBytes {
		return encodeErrRespResult(ErrPayloadTooLarge)
	}
	req, err := DecodeSyncOpsRequest(raw)
	if err != nil {
		return encodeErrRespResult(err)
	}
	resp, err := a.SyncOps(caller, req)
	if err != nil {
		return encodeErrRespResult(err)
	}
	b, err := resp.Encode()
	if err != nil {
		return encodeErrRespResult(err)
	}
	if len(b) > MaxSyncOpsResponseBytes {
		return encodeErrRespResult(fail(CodePayloadTooLarge, HTTPStatusPayloadTooLarge, "ops response exceeds 4 MiB"))
	}
	return RawResult{Status: HTTPStatusOK, Body: b}
}

// HandleSyncOpsRaw processes a raw CBOR SyncOpsRequest and returns (HTTPStatus, CBORBody).
func (a *Authority) HandleSyncOpsRaw(caller Caller, raw []byte) (int, []byte) {
	r := a.HandleSyncOpsRawResult(caller, raw)
	return r.Status, r.Body
}

// HandleHealthRawResult returns RawResult for GET /v1/health.
func (a *Authority) HandleHealthRawResult(caller Caller) RawResult {
	if err := a.checkAuth(caller, EndpointHealth); err != nil {
		return encodeErrRespResult(err)
	}
	b, err := a.Health(caller).Encode()
	if err != nil {
		return encodeErrRespResult(err)
	}
	return RawResult{Status: HTTPStatusOK, Body: b}
}

// HandleHealthRaw returns (HTTPStatus, CBORBody) for GET /v1/health.
func (a *Authority) HandleHealthRaw(caller Caller) (int, []byte) {
	r := a.HandleHealthRawResult(caller)
	return r.Status, r.Body
}

func encodeErrResp(err error) (int, []byte) {
	r := encodeErrRespResult(err)
	return r.Status, r.Body
}

func encodeErrRespResult(err error) RawResult {
	status := HTTPStatusOf(err)
	code := Code(err)
	var detail string
	var retryAfter int
	if c := cbor.ErrorCode(err); c != "" && code == c {
		code = CodeBadCBOR
		detail = c
	} else {
		var se *Error
		if errors.As(err, &se) {
			detail = se.Detail
			retryAfter = se.RetryAfter
		}
	}
	if code == "" {
		code = CodeUnavailable
	}
	er := &ErrorResponse{
		Version: ProtocolVersion,
		Code:    code,
		Detail:  detail,
	}
	b, encErr := er.Encode()
	if encErr != nil {
		return RawResult{Status: HTTPStatusServiceUnavailable}
	}
	return RawResult{Status: status, Body: b, RetryAfter: retryAfter}
}
