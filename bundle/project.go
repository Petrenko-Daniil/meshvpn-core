package bundle

import (
	"bytes"
	"fmt"
	"net/netip"
	"slices"
)

// Model is the issuer's network model that a device's ClientView is projected
// from (README §9). It is compiled from the oplog Node / TransportProfile
// entities (core/compile) and from raw edge snapshots and issued paths.
type Model struct {
	Nodes       []ModelNode
	Edges       []ModelEdge
	Paths       []ModelPath
	ExitClasses []ExitClass
	Tactics     Tactics
	ProbeSink   *ProbeSink
}

// ModelNode is a node with its public endpoints and overlay identity.
type ModelNode struct {
	Ref      []byte
	Overlay  []byte
	Public   []ModelEndpoint
	Inbounds []OverlayInbound
	Region   string
	Caps     uint64
	Tags     []string
	// Provider and ExitTrust are copied to LogicalNode fields 7 and 9.
	Provider  []byte
	ExitTrust uint8
	// Via, when set, is the only entry node through which this node is
	// reached (a gateway logical exit, README §4.2.3): the node is kept only
	// in views where Via is an entry node.
	Via []byte
	// NoIdentity, when true, marks a node without a valid overlay address that
	// stays in the model only so its public endpoints participate in
	// bucket-boundary checks (ProbeSink foreign-address rejection and
	// other-bucket edge isolation); it is never projected into LogicalNode or
	// EntryPoint.
	NoIdentity bool
}

// ModelEndpoint is a public endpoint; it is issued only to devices of its
// Bucket, and to nobody when Bucket is empty.
type ModelEndpoint struct {
	Ref       []byte
	Bucket    []byte
	Address   []byte
	Port      uint16
	Transport Transport
	// Filtered, when true, marks an endpoint excluded from client output (for
	// example an unserved protocol or invalid client parameters) while keeping
	// its address and bucket in the full model for bucket-boundary checks.
	Filtered bool
}

// ModelEdge is a raw measured edge; Link is the node-only link transport and
// never reaches a view.
type ModelEdge struct {
	From, To []byte
	Estimate Estimate
	Link     string
}

// ModelPath is a path issued by a planner, with both variant encodings.
type ModelPath struct {
	ID, Entry, Exit []byte
	Hops            [][]byte // variant B: node refs after the entry
	Token           []byte   // opaque-path variant
	Estimate        *Estimate
	NotAfter        uint64
}

// Variant selects the projection variant.
type Variant int

// Projection variants (README §9 p. 3, 4).
const (
	VariantLogical Variant = iota + 1 // variant B: logical graph
	VariantPaths                      // opaque path tokens
)

// Project computes the ClientView of a device in bucket (README §9). The
// result passes §6 step 1 and §6.1, or Project returns an error. Project is a
// pure function of its arguments and does not modify m.
func Project(m *Model, variant Variant, deviceID, bucket []byte) (*ClientView, error) {
	if variant != VariantLogical && variant != VariantPaths {
		return nil, fmt.Errorf("bundle: unknown projection variant %d", variant)
	}
	if len(bucket) == 0 {
		return nil, fmt.Errorf("bundle: empty bucket")
	}
	// 1-2. entries of this bucket and the entry nodes; bucket-boundary sets
	// (foreign addresses and other-bucket entry nodes) include filtered
	// endpoints and no-identity nodes from the full model.
	entries := []EntryPoint{}
	entryNodes := map[string]bool{}
	otherEntries := map[string]bool{}
	var foreign [][]byte // public addresses of endpoints outside this bucket
	for _, n := range m.Nodes {
		for _, p := range n.Public {
			if len(p.Bucket) > 0 && bytes.Equal(p.Bucket, bucket) {
				if !n.NoIdentity && !p.Filtered {
					entries = append(entries, EntryPoint{
						Ref: clone(p.Ref), Node: clone(n.Ref), Bucket: clone(p.Bucket),
						Address: clone(p.Address), Port: p.Port, Transport: cloneTransport(p.Transport),
					})
					entryNodes[string(n.Ref)] = true
				}
			} else if len(p.Address) > 0 {
				foreign = append(foreign, p.Address)
			}
		}
	}
	for _, n := range m.Nodes {
		if entryNodes[string(n.Ref)] {
			continue
		}
		for _, p := range n.Public {
			if len(p.Bucket) > 0 && !bytes.Equal(p.Bucket, bucket) {
				otherEntries[string(n.Ref)] = true
				break
			}
		}
	}
	// Issued paths with Entry in E.
	var paths []CandidatePath
	for _, mp := range m.Paths {
		if !entryNodes[string(mp.Entry)] {
			continue
		}
		p := CandidatePath{ID: clone(mp.ID), Entry: clone(mp.Entry), Exit: clone(mp.Exit), NotAfter: mp.NotAfter}
		if variant == VariantLogical && len(mp.Hops) > 0 {
			p.Hops = cloneAll(mp.Hops)
		}
		if variant == VariantPaths && len(mp.Token) > 0 {
			p.Token = clone(mp.Token)
		}
		if mp.Estimate != nil {
			e := *mp.Estimate
			p.Estimate = &e
		}
		paths = append(paths, p)
	}
	// 3-4. nodes to keep.
	keep := map[string]bool{}
	if variant == VariantLogical {
		for _, n := range m.Nodes {
			if n.NoIdentity {
				continue
			}
			keep[string(n.Ref)] = n.Via == nil || entryNodes[string(n.Via)]
		}
	} else {
		for _, n := range m.Nodes {
			if !n.NoIdentity && entryNodes[string(n.Ref)] {
				keep[string(n.Ref)] = true
			}
		}
		for _, p := range paths {
			keep[string(p.Exit)] = true
		}
	}
	nodes := []LogicalNode{}
	for _, n := range m.Nodes {
		if n.NoIdentity || !keep[string(n.Ref)] {
			continue
		}
		ln := LogicalNode{Ref: clone(n.Ref), Overlay: clone(n.Overlay), Region: n.Region, Caps: n.Caps,
			Provider: clone(n.Provider), ExitTrust: n.ExitTrust}
		for _, i := range n.Inbounds {
			ln.Inbounds = append(ln.Inbounds, OverlayInbound{Ref: clone(i.Ref), Port: i.Port, Transport: cloneTransport(i.Transport)})
		}
		slices.SortFunc(ln.Inbounds, func(a, b OverlayInbound) int { return bytes.Compare(a.Ref, b.Ref) })
		if len(n.Tags) > 0 {
			ln.Tags = slices.Sorted(slices.Values(n.Tags))
		}
		nodes = append(nodes, ln)
	}
	var edges []EdgeEstimate
	if variant == VariantLogical {
		for _, e := range m.Edges {
			if !otherEntries[string(e.From)] && keep[string(e.From)] && keep[string(e.To)] {
				edges = append(edges, EdgeEstimate{From: clone(e.From), To: clone(e.To), Estimate: e.Estimate})
			}
		}
	}
	// 5. exit classes restricted to kept nodes.
	var classes []ExitClass
	for _, c := range m.ExitClasses {
		var ex [][]byte
		for _, x := range c.Exits {
			if keep[string(x)] {
				ex = append(ex, clone(x))
			}
		}
		if len(ex) > 0 {
			slices.SortFunc(ex, bytes.Compare)
			classes = append(classes, ExitClass{Name: c.Name, Exits: ex, Unknown: c.Unknown})
		}
	}
	slices.SortFunc(classes, func(a, b ExitClass) int { return bytes.Compare([]byte(a.Name), []byte(b.Name)) })

	slices.SortFunc(entries, func(a, b EntryPoint) int { return bytes.Compare(a.Ref, b.Ref) })
	slices.SortFunc(nodes, func(a, b LogicalNode) int { return bytes.Compare(a.Ref, b.Ref) })
	slices.SortFunc(paths, func(a, b CandidatePath) int { return bytes.Compare(a.ID, b.ID) })
	slices.SortFunc(edges, func(a, b EdgeEstimate) int {
		if c := bytes.Compare(a.From, b.From); c != 0 {
			return c
		}
		return bytes.Compare(a.To, b.To)
	})
	v := &ClientView{
		Version: 1, DeviceID: clone(deviceID), Bucket: clone(bucket),
		Entries: entries, Nodes: nodes, Paths: paths, Edges: edges, ExitClasses: classes,
		Tactics: m.Tactics,
	}
	// 6. probe sink, copied verbatim; its address must not be a foreign public address.
	if m.ProbeSink != nil {
		ps := *m.ProbeSink
		ps.Address = clone(ps.Address)
		ps.Paths = slices.Clone(ps.Paths)
		if len(ps.Address) > 0 {
			for _, a := range foreign {
				if sameAddrBytes(a, ps.Address) {
					return nil, fmt.Errorf("bundle: probe sink address %x is a public address outside bucket %q", a, bucket)
				}
			}
		}
		v.ProbeSink = &ps
	}
	// The result must be a valid view.
	if err := checkStatic(v); err != nil {
		return nil, fmt.Errorf("bundle: projected view: %w", err)
	}
	if err := CheckView(v); err != nil {
		return nil, fmt.Errorf("bundle: projected view: %w", err)
	}
	return v, nil
}

func sameAddrBytes(a, b []byte) bool {
	if bytes.Equal(a, b) {
		return true
	}
	aa, okA := netip.AddrFromSlice(a)
	bb, okB := netip.AddrFromSlice(b)
	return okA && okB && aa.Unmap() == bb.Unmap()
}

func clone(b []byte) []byte {
	if b == nil {
		return nil
	}
	return append([]byte{}, b...)
}

func cloneAll(bs [][]byte) [][]byte {
	out := make([][]byte, len(bs))
	for i, b := range bs {
		out[i] = clone(b)
	}
	return out
}

func cloneTransport(t Transport) Transport {
	if t.Params != nil {
		p := make(map[string]Scalar, len(t.Params))
		for k, v := range t.Params {
			if b, ok := v.v.([]byte); ok {
				v = Bytes(b)
			}
			p[k] = v
		}
		t.Params = p
	}
	return t
}
