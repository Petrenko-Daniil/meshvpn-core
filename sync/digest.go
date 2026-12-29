package sync

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"math"
	"slices"

	"meshvpn.local/core/cbor"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/oplog"
)

// MaxCopiesPerOp is the maximum number of distinct author signature copies
// stored and digested per op_hash (spec/proto/authority/README.md §4.1, §5.2).
const MaxCopiesPerOp = 4

// OpCopies pairs an op_hash with the 64-byte author signatures of its stored copies.
type OpCopies struct {
	OpHash oplog.Hash
	Sigs   [][]byte
}

// FrontierOp describes one distinct operation of an author incarnation for
// FrontierHash calculation.
type FrontierOp struct {
	Seq    uint64
	OpHash oplog.Hash
	HLC    uint64
}

func lp(dst, b []byte) []byte {
	dst = binary.BigEndian.AppendUint16(dst, uint16(len(b))) //nolint:gosec // G115: callers pass bounded <=64B labels/IDs
	return append(dst, b...)
}

func label(name string) []byte {
	return lp(nil, []byte("meshvpn/v1/"+name))
}

var (
	labelOpsSet = label("sync/ops-set")
	labelBucket = label("sync/bucket")
	labelAuthor = label("sync/author")
)

func appendU64(dst []byte, n uint64) []byte {
	return binary.BigEndian.AppendUint64(dst, n)
}

// SigsHash computes BLAKE2b-256(canonical CBOR of normalized field 23).
func SigsHash(sigs []chain.Signature) (crypto.Hash, error) {
	if sigs == nil {
		sigs = []chain.Signature{}
	}
	b, err := cbor.Marshal(sigs)
	if err != nil {
		return crypto.Hash{}, err
	}
	return crypto.Sum(b), nil
}

// ChainTreeDigest computes chain_tree_digest per spec/proto/authority/README.md §5.1.
func ChainTreeDigest(entries []ChainDigestEntry) (crypto.Hash, error) {
	items := make([]ChainDigestEntry, len(entries))
	for i, e := range entries {
		if len(e.AUMHash) != crypto.HashSize || len(e.SigsHash) != crypto.HashSize {
			return crypto.Hash{}, ErrBadLength
		}
		items[i] = e
	}
	slices.SortFunc(items, func(a, b ChainDigestEntry) int {
		return bytes.Compare(a.AUMHash, b.AUMHash)
	})
	buf := make([]byte, 0, 32+8+len(items)*64)
	buf = append(buf, label("sync/chain-tree")...)
	buf = appendU64(buf, uint64(len(items)))
	for _, it := range items {
		buf = append(buf, it.AUMHash...)
		buf = append(buf, it.SigsHash...)
	}
	return crypto.Sum(buf), nil
}

// CopiesHash computes copies_hash for one op's author signature copies per
// spec/proto/authority/README.md §5.2. Signatures are deduplicated, sorted
// bytewise, and capped at the MaxCopiesPerOp (4) smallest.
func CopiesHash(sigs [][]byte) (crypto.Hash, error) {
	norm, err := normalizeSigCopies(sigs)
	if err != nil {
		return crypto.Hash{}, err
	}
	return hashNormCopies(norm), nil
}

func normalizeSigCopies(sigs [][]byte) ([][]byte, error) {
	if len(sigs) == 0 {
		return nil, ErrNoCopies
	}
	out := make([][]byte, 0, len(sigs))
	for _, s := range sigs {
		if len(s) != crypto.SignatureSize {
			return nil, ErrBadLength
		}
		out = append(out, s)
	}
	slices.SortFunc(out, bytes.Compare)
	out = slices.CompactFunc(out, bytes.Equal)
	if len(out) > MaxCopiesPerOp {
		out = out[:MaxCopiesPerOp]
	}
	return out, nil
}

func hashNormCopies(sigs [][]byte) crypto.Hash {
	buf := make([]byte, 0, 32+8+len(sigs)*crypto.SignatureSize)
	buf = append(buf, label("sync/op-copies")...)
	buf = appendU64(buf, uint64(len(sigs)))
	for _, s := range sigs {
		buf = append(buf, s...)
	}
	return crypto.Sum(buf)
}

// MergeOpCopies merges signature copies per op_hash, caps at MaxCopiesPerOp
// bytewise smallest signatures, computes each copies_hash, and returns
// OpDigestEntries sorted strictly ascending by OpHash.
func MergeOpCopies(ops []OpCopies) ([]OpDigestEntry, error) {
	if len(ops) == 0 {
		return nil, nil
	}
	byOp := make(map[oplog.Hash][][]byte, len(ops))
	for _, o := range ops {
		for _, s := range o.Sigs {
			if len(s) != crypto.SignatureSize {
				return nil, ErrBadLength
			}
		}
		byOp[o.OpHash] = append(byOp[o.OpHash], o.Sigs...)
	}
	hashes := make([]oplog.Hash, 0, len(byOp))
	for h := range byOp {
		hashes = append(hashes, h)
	}
	slices.SortFunc(hashes, func(a, b oplog.Hash) int { return bytes.Compare(a[:], b[:]) })
	entries := make([]OpDigestEntry, 0, len(hashes))
	for _, h := range hashes {
		norm, err := normalizeSigCopies(byOp[h])
		if err != nil {
			return nil, err
		}
		ch := hashNormCopies(norm)
		hc := h
		entries = append(entries, OpDigestEntry{
			OpHash:     bytes.Clone(hc[:]),
			CopiesHash: bytes.Clone(ch[:]),
		})
	}
	return entries, nil
}

// OpsDigest computes ops_digest per spec/proto/authority/README.md §5.2 over
// (op_hash, copies_hash) entries.
func OpsDigest(entries []OpDigestEntry) (crypto.Hash, error) {
	sorted, err := dedupSortDigestEntries(entries)
	if err != nil {
		return crypto.Hash{}, err
	}
	buf := make([]byte, 0, 32+8+len(sorted)*2*crypto.HashSize)
	buf = append(buf, label("sync/ops-set")...)
	buf = appendU64(buf, uint64(len(sorted)))
	for _, e := range sorted {
		buf = append(buf, e.OpHash...)
		buf = append(buf, e.CopiesHash...)
	}
	return crypto.Sum(buf), nil
}

// BucketHash computes bucket_hash(prefix) per spec/proto/authority/README.md §5.2.
// Prefix must be 1..4 bytes. Returns ErrEmptyBucket if no entry matches prefix.
func BucketHash(prefix []byte, entries []OpDigestEntry) (count uint64, digest crypto.Hash, err error) {
	if len(prefix) < 1 || len(prefix) > 4 {
		return 0, crypto.Hash{}, ErrBadLength
	}
	sorted, err := dedupSortDigestEntries(entries)
	if err != nil {
		return 0, crypto.Hash{}, err
	}
	var matched []OpDigestEntry
	for _, e := range sorted {
		if bytes.HasPrefix(e.OpHash, prefix) {
			matched = append(matched, e)
		}
	}
	if len(matched) == 0 {
		return 0, crypto.Hash{}, ErrEmptyBucket
	}
	buf := make([]byte, 0, 32+2+len(prefix)+8+len(matched)*2*crypto.HashSize)
	buf = append(buf, label("sync/bucket")...)
	buf = lp(buf, prefix)
	buf = appendU64(buf, uint64(len(matched)))
	for _, e := range matched {
		buf = append(buf, e.OpHash...)
		buf = append(buf, e.CopiesHash...)
	}
	return uint64(len(matched)), crypto.Sum(buf), nil
}

// bucketHashSorted hashes entries that are already strictly sorted ascending
// by unique OpHash and all share prefix.
func bucketHashSorted(prefix []byte, entries []OpDigestEntry) (uint64, crypto.Hash, error) {
	if len(prefix) < 1 || len(prefix) > 4 {
		return 0, crypto.Hash{}, ErrBadLength
	}
	if len(entries) == 0 {
		return 0, crypto.Hash{}, ErrEmptyBucket
	}
	h := crypto.NewHasher()
	h.Write(labelBucket)
	var tmp [8]byte
	binary.BigEndian.PutUint16(tmp[:2], uint16(len(prefix))) //nolint:gosec // G115: len(prefix) in 1..4
	h.Write(tmp[:2])
	h.Write(prefix)
	binary.BigEndian.PutUint64(tmp[:], uint64(len(entries)))
	h.Write(tmp[:])
	for _, e := range entries {
		h.Write(e.OpHash)
		h.Write(e.CopiesHash)
	}
	var out crypto.Hash
	h.Sum(out[:0])
	return uint64(len(entries)), out, nil
}

// frontierFromSortedOps computes AuthorFrontier for ops that have distinct
// hashes and are already sorted ascending by (Seq, Hash).
func frontierFromSortedOps(key [32]byte, incarnation uint64, ops []*opEntry) (AuthorFrontier, error) {
	if incarnation > math.MaxInt64 {
		return AuthorFrontier{}, ErrBadInteger
	}
	if len(ops) == 0 {
		return AuthorFrontier{}, ErrEmptyFrontier
	}
	var contig, maxSeq, maxHLC uint64
	h := crypto.NewHasher()
	h.Write(labelAuthor)
	var tmp [8]byte
	binary.BigEndian.PutUint16(tmp[:2], uint16(len(key))) //nolint:gosec // G115: len(key) == 32
	h.Write(tmp[:2])
	h.Write(key[:])
	binary.BigEndian.PutUint64(tmp[:], incarnation)
	h.Write(tmp[:])
	binary.BigEndian.PutUint64(tmp[:], uint64(len(ops)))
	h.Write(tmp[:])
	for _, o := range ops {
		if o.seq < 1 || o.seq > math.MaxInt64 || o.time > math.MaxInt64 {
			return AuthorFrontier{}, ErrBadInteger
		}
		if o.seq == contig+1 {
			contig++
		}
		if o.seq > maxSeq {
			maxSeq = o.seq
		}
		if o.time > maxHLC {
			maxHLC = o.time
		}
		binary.BigEndian.PutUint64(tmp[:], o.seq)
		h.Write(tmp[:])
		h.Write(o.hash[:])
	}
	var sum crypto.Hash
	h.Sum(sum[:0])
	return AuthorFrontier{
		Key:           bytes.Clone(key[:]),
		Incarnation:   incarnation,
		ContiguousSeq: contig,
		MaxSeq:        maxSeq,
		MaxHLC:        maxHLC,
		FrontierHash:  sum[:],
	}, nil
}

// FrontierHash computes AuthorFrontier (contiguous_seq, max_seq, max_hlc, frontier_hash)
// for one (key, incarnation) per spec/proto/authority/README.md §5.3.
func FrontierHash(key []byte, incarnation uint64, ops []FrontierOp) (AuthorFrontier, error) {
	if len(key) != crypto.HashSize {
		return AuthorFrontier{}, ErrBadLength
	}
	if incarnation > math.MaxInt64 {
		return AuthorFrontier{}, ErrBadInteger
	}
	if len(ops) == 0 {
		return AuthorFrontier{}, ErrEmptyFrontier
	}
	type opKey struct {
		seq  uint64
		hash oplog.Hash
		hlc  uint64
	}
	seen := make(map[opKey]struct{}, len(ops))
	ordered := make([]opKey, 0, len(ops))
	for _, o := range ops {
		if o.Seq < 1 || o.Seq > math.MaxInt64 || o.HLC > math.MaxInt64 {
			return AuthorFrontier{}, ErrBadInteger
		}
		k := opKey{seq: o.Seq, hash: o.OpHash, hlc: o.HLC}
		if _, dup := seen[k]; !dup {
			seen[k] = struct{}{}
			ordered = append(ordered, k)
		}
	}
	slices.SortFunc(ordered, func(a, b opKey) int {
		if a.seq != b.seq {
			if a.seq < b.seq {
				return -1
			}
			return 1
		}
		return bytes.Compare(a.hash[:], b.hash[:])
	})

	seqs := make(map[uint64]struct{}, len(ordered))
	var maxSeq, maxHLC uint64
	for _, o := range ordered {
		seqs[o.seq] = struct{}{}
		if o.seq > maxSeq {
			maxSeq = o.seq
		}
		if o.hlc > maxHLC {
			maxHLC = o.hlc
		}
	}
	var contig uint64
	for {
		if _, ok := seqs[contig+1]; !ok {
			break
		}
		contig++
	}

	buf := make([]byte, 0, 32+2+len(key)+16+len(ordered)*(8+crypto.HashSize))
	buf = append(buf, label("sync/author")...)
	buf = lp(buf, key)
	buf = appendU64(buf, incarnation)
	buf = appendU64(buf, uint64(len(ordered)))
	for _, o := range ordered {
		buf = appendU64(buf, o.seq)
		buf = append(buf, o.hash[:]...)
	}
	sum := crypto.Sum(buf)
	return AuthorFrontier{
		Key:           bytes.Clone(key),
		Incarnation:   incarnation,
		ContiguousSeq: contig,
		MaxSeq:        maxSeq,
		MaxHLC:        maxHLC,
		FrontierHash:  sum[:],
	}, nil
}

// BundleToken derives a device's GetBundle bearer token per §5.4.
func BundleToken(subSecret, userID, deviceID []byte) (raw []byte, token string, err error) {
	if len(subSecret) != 32 || len(userID) != 16 || len(deviceID) < 1 || len(deviceID) > 32 {
		return nil, "", ErrBadLength
	}
	return deriveToken(subSecret, "bundle-token", userID, deviceID)
}

// SubToken derives a subscription token per §5.5 (deviceID may be empty for
// user-scoped subscriptions).
func SubToken(subSecret, userID, deviceID []byte) (raw []byte, token string, err error) {
	if len(subSecret) != 32 || len(userID) != 16 || len(deviceID) > 32 {
		return nil, "", ErrBadLength
	}
	return deriveToken(subSecret, "sub-token", userID, deviceID)
}

func deriveToken(subSecret []byte, purpose string, userID, deviceID []byte) ([]byte, string, error) {
	msg := make([]byte, 0, 32+2+len(userID)+2+len(deviceID))
	msg = append(msg, label(purpose)...)
	msg = lp(msg, userID)
	msg = lp(msg, deviceID)
	mac := hmac.New(sha256.New, subSecret)
	mac.Write(msg)
	raw := mac.Sum(nil)[:24]
	return raw, base64.RawURLEncoding.EncodeToString(raw), nil
}

func dedupSortDigestEntries(entries []OpDigestEntry) ([]OpDigestEntry, error) {
	if len(entries) == 0 {
		return nil, nil
	}
	out := make([]OpDigestEntry, len(entries))
	for i, e := range entries {
		if len(e.OpHash) != crypto.HashSize || len(e.CopiesHash) != crypto.HashSize {
			return nil, ErrBadLength
		}
		out[i] = e
	}
	slices.SortFunc(out, func(a, b OpDigestEntry) int {
		if c := bytes.Compare(a.OpHash, b.OpHash); c != 0 {
			return c
		}
		return bytes.Compare(a.CopiesHash, b.CopiesHash)
	})
	return slices.CompactFunc(out, func(a, b OpDigestEntry) bool {
		return bytes.Equal(a.OpHash, b.OpHash) && bytes.Equal(a.CopiesHash, b.CopiesHash)
	}), nil
}
