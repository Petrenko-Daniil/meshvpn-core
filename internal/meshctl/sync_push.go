package meshctl

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"

	"meshvpn.local/core/authurl"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/oplog"
	"meshvpn.local/core/sync"
)

// AuthorityPushResult summarizes the outcome of pushing local AUMs and ops
// to one configured authority.
type AuthorityPushResult struct {
	URL       string `json:"url"`
	UpToDate  bool   `json:"up_to_date"`
	AUMsSent  int    `json:"aums_sent"`
	Accepted  int    `json:"accepted"`
	Stored    int    `json:"stored"`
	Duplicate int    `json:"duplicate"`
	Error     string `json:"error,omitempty"`
}

type localOpItem struct {
	hash       oplog.Hash
	copiesHash crypto.Hash
	copies     [][]byte
	time       uint64
	seq        uint64
	deps       []oplog.Hash
}

// PushToAuthorities pushes any local chain AUMs and signed ops not yet
// acknowledged by each authority in endpoints.
func (c *AuthorityClient) PushToAuthorities(
	ctx context.Context,
	w *Workspace,
	endpoints []AuthorityEndpoint,
) ([]AuthorityPushResult, error) {
	if len(endpoints) == 0 {
		return nil, errors.New("no authorities configured (run 'meshctl authority add' first)")
	}
	netID, err := w.NetworkID()
	if err != nil {
		return nil, err
	}
	localHead, hasHead := w.Store.ChainHead()
	if !hasHead {
		return nil, errors.New("local chain has no Genesis")
	}
	localOpsDig, err := w.Store.OpsDigest()
	if err != nil {
		return nil, err
	}
	localOps, err := topoSortLocalOps(w.Store)
	if err != nil {
		return nil, err
	}

	results := make([]AuthorityPushResult, 0, len(endpoints))
	var failed []string
	for _, ep := range endpoints {
		res := c.pushToOneAuthority(ctx, w, ep, netID, localHead, localOpsDig, localOps)
		if res.Error != "" {
			failed = append(failed, fmt.Sprintf("%s: %s", authurl.Redact(ep.URL), res.Error))
		}
		results = append(results, res)
	}
	if len(failed) > 0 {
		return results, fmt.Errorf("sync push failed for %d/%d authorities (%s)", len(failed), len(endpoints), failed[0])
	}
	return results, nil
}

func (c *AuthorityClient) pushToOneAuthority(
	ctx context.Context,
	w *Workspace,
	ep AuthorityEndpoint,
	netID chain.Hash,
	localHead chain.Hash,
	localOpsDig crypto.Hash,
	localOps []localOpItem,
) AuthorityPushResult {
	res := AuthorityPushResult{URL: authurl.Redact(ep.URL)}

	h, err := c.Health(ctx, ep)
	if err != nil {
		res.Error = redactURLError(err).Error()
		return res
	}

	var remoteHead chain.Hash
	remoteOps := map[oplog.Hash]crypto.Hash{}
	if len(h.ChainHead) == crypto.HashSize {
		remoteHead = chain.Hash(h.ChainHead)
		if remoteHead == localHead && len(h.OpsDigest) == crypto.HashSize && bytes.Equal(h.OpsDigest, localOpsDig[:]) {
			res.UpToDate = true
			return res
		}
		if err := c.fetchRemoteOpDigests(ctx, ep, netID, remoteOps); err != nil {
			res.Error = err.Error()
			return res
		}
	}

	missingAUMs, err := w.MissingAUMsForHead(localHead, remoteHead)
	if err != nil {
		res.Error = err.Error()
		return res
	}

	var opsToPush []localOpItem
	for _, item := range localOps {
		if remoteCH, ok := remoteOps[item.hash]; !ok || remoteCH != item.copiesHash {
			opsToPush = append(opsToPush, item)
		}
	}

	if len(missingAUMs) == 0 && len(opsToPush) == 0 {
		res.UpToDate = true
		return res
	}
	if len(missingAUMs) > 0 && len(opsToPush) == 0 {
		if len(localOps) == 0 {
			res.Error = "no local ops available to carry missing AUMs"
			return res
		}
		opsToPush = []localOpItem{localOps[0]}
	}

	aumChunks := chunkAUMs(missingAUMs, sync.MaxSubmitOpAUMs)
	for i, item := range opsToPush {
		var attached [][]byte
		if i < len(aumChunks) {
			attached = aumChunks[i]
		}
		if err := c.submitOpItem(ctx, ep, netID, item, attached, &res); err != nil {
			res.Error = err.Error()
			return res
		}
	}
	// If there were more AUM chunks than ops to push, send remaining chunks using the first op.
	for i := len(opsToPush); i < len(aumChunks); i++ {
		if err := c.submitOpItem(ctx, ep, netID, opsToPush[0], aumChunks[i], &res); err != nil {
			res.Error = err.Error()
			return res
		}
	}
	return res
}

func (c *AuthorityClient) fetchRemoteOpDigests(
	ctx context.Context,
	ep AuthorityEndpoint,
	netID chain.Hash,
	out map[oplog.Hash]crypto.Hash,
) error {
	var cursor []byte
	for {
		dig, err := c.SyncDigest(ctx, ep, &sync.SyncDigestRequest{
			Version:   sync.ProtocolVersion,
			NetworkID: bytes.Clone(netID[:]),
			Mode:      sync.DigestHashes,
			Cursor:    cursor,
			Limit:     sync.MaxSyncDigestHashesLimit,
		})
		if err != nil {
			return err
		}
		for _, e := range dig.Hashes {
			if len(e.OpHash) == crypto.HashSize && len(e.CopiesHash) == crypto.HashSize {
				out[oplog.Hash(e.OpHash)] = crypto.Hash(e.CopiesHash)
			}
		}
		if len(dig.NextCursor) == 0 {
			return nil
		}
		cursor = dig.NextCursor
	}
}

func (c *AuthorityClient) submitOpItem(
	ctx context.Context,
	ep AuthorityEndpoint,
	netID chain.Hash,
	item localOpItem,
	aums [][]byte,
	res *AuthorityPushResult,
) error {
	for ci, rawCopy := range item.copies {
		var batch [][]byte
		if ci == 0 {
			batch = aums
		}
		resp, err := c.SubmitOp(ctx, ep, &sync.SubmitOpRequest{
			Version:   sync.ProtocolVersion,
			NetworkID: bytes.Clone(netID[:]),
			Op:        rawCopy,
			AUMs:      batch,
		})
		if err != nil {
			return err
		}
		res.AUMsSent += len(batch)
		switch resp.Status {
		case sync.SubmitAccepted:
			res.Accepted++
		case sync.SubmitDuplicate:
			res.Duplicate++
		case sync.SubmitStored:
			res.Stored++
		case sync.SubmitRejected:
			return fmt.Errorf("rejected op %x: %s", item.hash[:8], resp.Reason)
		default:
			return fmt.Errorf("unexpected SubmitOp status %d for op %x", resp.Status, item.hash[:8])
		}
	}
	return nil
}

func chunkAUMs(aums [][]byte, maxBatch int) [][][]byte {
	if len(aums) == 0 {
		return nil
	}
	if maxBatch <= 0 {
		maxBatch = 16
	}
	var chunks [][][]byte
	for i := 0; i < len(aums); i += maxBatch {
		end := min(i+maxBatch, len(aums))
		chunks = append(chunks, aums[i:end])
	}
	return chunks
}

func topoSortLocalOps(st *sync.MemStore) ([]localOpItem, error) {
	hashes := st.OpHashes()
	items := make([]localOpItem, 0, len(hashes))
	indexByHash := make(map[oplog.Hash]int, len(hashes))
	for _, h := range hashes {
		copies, ok := st.GetOps(h)
		if !ok || len(copies) == 0 {
			continue
		}
		op, err := oplog.Decode(copies[0])
		if err != nil {
			return nil, fmt.Errorf("decode local op %x: %w", h[:8], err)
		}
		ch, _ := st.CopiesHash(h)
		var deps []oplog.Hash
		for _, d := range op.Deps {
			if len(d) == crypto.HashSize {
				deps = append(deps, oplog.Hash(d))
			}
		}
		if len(op.PrevByAuthor) == crypto.HashSize {
			deps = append(deps, oplog.Hash(op.PrevByAuthor))
		}
		indexByHash[h] = len(items)
		items = append(items, localOpItem{
			hash:       h,
			copiesHash: ch,
			copies:     copies,
			time:       op.Time,
			seq:        op.Seq,
			deps:       deps,
		})
	}

	children := make([][]int, len(items))
	inDeg := make([]int, len(items))
	for i, it := range items {
		seenDep := map[int]bool{}
		for _, dh := range it.deps {
			depIdx, exists := indexByHash[dh]
			if !exists || depIdx == i || seenDep[depIdx] {
				continue
			}
			seenDep[depIdx] = true
			children[depIdx] = append(children[depIdx], i)
			inDeg[i]++
		}
	}

	cmpIdx := func(a, b int) int {
		ia, ib := items[a], items[b]
		return cmp.Or(
			cmp.Compare(ia.time, ib.time),
			cmp.Compare(ia.seq, ib.seq),
			bytes.Compare(ia.hash[:], ib.hash[:]),
		)
	}

	var ready []int
	for i, d := range inDeg {
		if d == 0 {
			ready = append(ready, i)
		}
	}
	slices.SortFunc(ready, cmpIdx)

	sorted := make([]localOpItem, 0, len(items))
	done := make([]bool, len(items))
	for len(ready) > 0 {
		cur := ready[0]
		ready = ready[1:]
		done[cur] = true
		sorted = append(sorted, items[cur])
		added := false
		for _, ch := range children[cur] {
			inDeg[ch]--
			if inDeg[ch] == 0 {
				ready = append(ready, ch)
				added = true
			}
		}
		if added {
			slices.SortFunc(ready, cmpIdx)
		}
	}
	if len(sorted) < len(items) {
		var rem []int
		for i := range items {
			if !done[i] {
				rem = append(rem, i)
			}
		}
		slices.SortFunc(rem, cmpIdx)
		for _, i := range rem {
			sorted = append(sorted, items[i])
		}
	}
	return sorted, nil
}
