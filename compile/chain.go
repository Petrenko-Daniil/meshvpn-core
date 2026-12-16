package compile

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"slices"

	"meshvpn.local/core/bundle"
)

// chainIDDomain separates chain path ids from other hashes.
const chainIDDomain = "meshvpn/chain-path/v0"

// ChainPathID returns the candidate path id of the chain entry→exit: the
// first 16 bytes of SHA-256(chainIDDomain || entry || exit). It is stable
// for as long as the chain exists, so the client keeps its path history
// across bundle updates.
func ChainPathID(entry, exit []byte) []byte {
	h := sha256.New()
	h.Write([]byte(chainIDDomain))
	h.Write(entry)
	h.Write(exit)
	return h.Sum(nil)[:16]
}

// ChainPaths returns the issued two-hop candidate paths (spec/bundle §4.2
// CandidatePath, variant B) of the chains in ov, for ViewInput.Paths. A
// chain sends all egress of its entry's inbounds through its exit over the
// overlay (DesiredNode), so every endpoint of the entry is a path
// entry→exit: the client dials the entry and probes the exit's probe sink
// end to end. Chains whose nodes have no overlay address in st, or whose
// exit lacks the exit role, are left out; the result is sorted by id.
//
// v0 gap: the log has no chain entity (issue #7, docs/CONTROL_PLANE.md), so
// chains come from operator configuration through Overlay.
func ChainPaths(st *State, ov *Overlay) ([]bundle.ModelPath, error) {
	if ov == nil {
		return nil, nil
	}
	x := newIndex(st)
	var out []bundle.ModelPath
	seen := map[string]bool{}
	for _, c := range ov.Chains {
		if bytes.Equal(c.Entry, c.Exit) {
			return nil, fmt.Errorf("%w: chain from node %x to itself", ErrBadOverlay, c.Entry)
		}
		if seen[string(c.Entry)] {
			return nil, fmt.Errorf("%w: entry %x has more than one chain", ErrBadOverlay, c.Entry)
		}
		seen[string(c.Entry)] = true
		en, xn := x.nodes[string(c.Entry)], x.nodes[string(c.Exit)]
		if en == nil || xn == nil || !en.Overlay.IsValid() || !xn.Overlay.IsValid() || !xn.HasRole(RoleExit) {
			continue
		}
		out = append(out, bundle.ModelPath{
			ID: ChainPathID(c.Entry, c.Exit), Entry: bytes.Clone(c.Entry), Exit: bytes.Clone(c.Exit),
			Hops: [][]byte{bytes.Clone(c.Exit)},
		})
	}
	slices.SortFunc(out, func(a, b bundle.ModelPath) int { return bytes.Compare(a.ID, b.ID) })
	return out, nil
}
