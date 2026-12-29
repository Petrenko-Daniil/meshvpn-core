package oplog

import (
	"bytes"
	"fmt"
	"log/slog"
	"slices"

	"meshvpn.local/core/authurl"
	"meshvpn.local/core/cbor"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/hlc"
)

// The signed authority list (README §5.5, ADR-0042): acceptance by a recipient
// that does not hold the log, the entries to dial and the winning op an
// authority attaches to bundles (spec/proto/authority/README.md §4.8).

// Results of a successful AcceptAuthorityList.
const (
	// ListAccepted: the list replaces the stored one.
	ListAccepted = "accepted"
	// ListUnchanged: the list is the stored one.
	ListUnchanged = "unchanged"
)

// scopeBundleIssue marks the issuer key of a listed authority.
const scopeBundleIssue = "bundle:issue"

// AuthorityURL is one URL of an authority. Its path is secret, so formatting
// and logging show only scheme://host:port.
type AuthorityURL struct {
	URL     string       `cbor:"1,keyasint"`
	WebPKI  bool         `cbor:"2,keyasint,omitempty"`
	Unknown cbor.Unknown `cbor:"-"`
}

// String redacts the path of u.
func (u AuthorityURL) String() string {
	return fmt.Sprintf("AuthorityURL{url=%s webpki=%t}", authurl.Redact(u.URL), u.WebPKI)
}

// GoString redacts like String.
func (u AuthorityURL) GoString() string { return u.String() }

// LogValue implements slog.LogValuer with the path redacted.
func (u AuthorityURL) LogValue() slog.Value {
	return slog.GroupValue(slog.String("url", authurl.Redact(u.URL)), slog.Bool("webpki", u.WebPKI))
}

// AuthorityEntry is one authority of the list.
type AuthorityEntry struct {
	NodeID  []byte         `cbor:"1,keyasint"`
	SignKey []byte         `cbor:"2,keyasint"`
	URLs    []AuthorityURL `cbor:"3,keyasint"`
	Unknown cbor.Unknown   `cbor:"-"`
}

// AuthorityList is a decoded AuthorityList op.
type AuthorityList struct {
	// Raw is the signed op as received; this is what a recipient stores and
	// an authority relays.
	Raw     []byte
	Hash    Hash
	Entries []AuthorityEntry
}

// ParseAuthorityList decodes an AuthorityList op without checking its signer
// or time. Use it only for an op that AcceptAuthorityList accepted before,
// such as a stored one.
func ParseAuthorityList(raw []byte) (*AuthorityList, error) {
	op, h, err := decodeListOp(raw)
	if err != nil {
		return nil, err
	}
	if op.Body.Entity.Type != EntityAuthorityList {
		return nil, fail("not_authority_list")
	}
	if op.Body.Action != ActionPut || !bodyOK(op) {
		return nil, fail("bad_body")
	}
	return newAuthorityList(raw, op, h)
}

func decodeListOp(raw []byte) (*Op, Hash, error) {
	op, err := Decode(raw)
	if err != nil {
		return nil, Hash{}, err
	}
	h, err := op.Hash()
	if err != nil {
		return nil, Hash{}, err
	}
	return op, h, nil
}

func newAuthorityList(raw []byte, op *Op, h Hash) (*AuthorityList, error) {
	l := &AuthorityList{Raw: bytes.Clone(raw), Hash: h}
	if err := cbor.Unmarshal(op.Body.Fields[AuthorityListEntries], &l.Entries); err != nil {
		return nil, err
	}
	return l, nil
}

// AcceptAuthorityList applies the recipient rules to the list op raw, received
// in a bundle whose verified chain is c, when stored is the op of the list the
// recipient holds (nil if none). It returns the decoded list with ListAccepted
// or ListUnchanged, or an error whose Code names the first failing check. A
// rejected list leaves the stored one in place and does not affect the bundle.
//
// The stored list sets a version floor unless its author is revoked in full
// mode or, on a pinned chain, no longer passes the signer checks. It stays
// usable either way until a valid list arrives.
func AcceptAuthorityList(c *chain.Chain, raw, stored []byte, now hlc.Timestamp) (*AuthorityList, string, error) {
	op, h, err := decodeListOp(raw)
	if err != nil {
		return nil, "", err
	}
	netID, ok := c.NetworkID()
	if !ok || !bytes.Equal(op.Network, netID[:]) {
		return nil, "", fail("wrong_network")
	}
	if op.Body.Entity.Type != EntityAuthorityList {
		return nil, "", fail("not_authority_list")
	}
	e := NewEvaluator(c, NewSet(), now)
	if _, _, _, code := e.checkSigner(op, h); code != StatusOK {
		return nil, "", fail(code)
	}
	if code := e.checkTimeBody(op); code != StatusOK {
		return nil, "", fail(code)
	}
	l, err := newAuthorityList(raw, op, h)
	if err != nil {
		return nil, "", err
	}
	if stored == nil {
		return l, ListAccepted, nil
	}
	// A stored value that does not decode or belongs to another network
	// cannot set a floor.
	old, oldHash, err := decodeListOp(stored)
	if err != nil || !bytes.Equal(old.Network, netID[:]) {
		return l, ListAccepted, nil
	}
	if oldHash == h {
		return l, ListUnchanged, nil
	}
	if op.orderKey(h).compare(old.orderKey(oldHash)) <= 0 && e.setsListFloor(old, oldHash) {
		return nil, "", fail("stale_list")
	}
	return l, ListAccepted, nil
}

func (e *Evaluator) setsListFloor(old *Op, h Hash) bool {
	if e.pinned {
		_, _, _, code := e.checkSigner(old, h)
		return code == StatusOK
	}
	st, ok := e.chain.State(e.head)
	if !ok {
		return true
	}
	mode, revoked := st.Revoked(chain.KeyID(old.Author.Key))
	return !revoked || mode != chain.RevokeFull
}

// UsableAuthorityEntries drops the entries whose node has no active issuer key
// at the head of c. If that would drop every entry, it drops none.
func UsableAuthorityEntries(c *chain.Chain, entries []AuthorityEntry) []AuthorityEntry {
	head, _ := c.Head()
	st, ok := c.State(head)
	if !ok {
		return slices.Clone(entries)
	}
	var issuers [][]byte
	for _, kd := range st.ChainState().Keys {
		if node, ok := AuthorityNode(kd); ok && kd.HasScope(scopeBundleIssue) {
			issuers = append(issuers, node)
		}
	}
	var out []AuthorityEntry
	for _, en := range entries {
		if slices.ContainsFunc(issuers, func(n []byte) bool { return bytes.Equal(n, en.NodeID) }) {
			out = append(out, en)
		}
	}
	if len(out) == 0 {
		return slices.Clone(entries)
	}
	return out
}

// AuthorityList returns the list an authority attaches to bundles: the valid
// AuthorityList op with the greatest order key, as the first valid stored copy
// of it. ok is false without one. The op belongs in ClientView field 11 or, for
// GetBundle over mTLS only, NetworkBundle field 18, and never in Ops.
func (e *Evaluator) AuthorityList() (list *AuthorityList, ok bool) {
	var best orderKey
	for _, h := range e.set.Hashes() {
		for _, c := range e.set.ops[h] {
			if c.op.Body.Entity.Type != EntityAuthorityList || e.check(c.op, h, map[Hash]bool{h: true}) != StatusOK {
				continue
			}
			k := c.op.orderKey(h)
			if list != nil && k.compare(best) <= 0 {
				break
			}
			l, err := newAuthorityList([]byte(c.raw), c.op, h)
			if err != nil {
				continue
			}
			list, best = l, k
			break
		}
	}
	return list, list != nil
}
