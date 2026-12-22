package bundle

import (
	"bytes"
	"slices"
)

// strictlyUp reports whether keys are strictly ascending bytewise.
func strictlyUp(keys [][]byte) bool {
	for i := 1; i < len(keys); i++ {
		if bytes.Compare(keys[i-1], keys[i]) >= 0 {
			return false
		}
	}
	return true
}

func textKeys(s []string) [][]byte {
	out := make([][]byte, len(s))
	for i, x := range s {
		out[i] = []byte(x)
	}
	return out
}

// CheckView runs the view checks of README §6.1 on a view that passed step 1.
func CheckView(v *ClientView) error {
	// 1. sorted lists.
	var orders [][][]byte
	add := func(n int, key func(i int) []byte) {
		ks := make([][]byte, n)
		for i := range n {
			ks[i] = key(i)
		}
		orders = append(orders, ks)
	}
	add(len(v.Entries), func(i int) []byte { return v.Entries[i].Ref })
	add(len(v.Nodes), func(i int) []byte { return v.Nodes[i].Ref })
	add(len(v.Paths), func(i int) []byte { return v.Paths[i].ID })
	add(len(v.ExitClasses), func(i int) []byte { return []byte(v.ExitClasses[i].Name) })
	add(len(v.Tactics.Classes), func(i int) []byte { return []byte(v.Tactics.Classes[i].Name) })
	orders = append(orders, textKeys(v.Tactics.FirstHop))
	for _, n := range v.Nodes {
		add(len(n.Inbounds), func(i int) []byte { return n.Inbounds[i].Ref })
		orders = append(orders, textKeys(n.Tags))
	}
	for _, c := range v.ExitClasses {
		orders = append(orders, c.Exits)
	}
	if v.ProbeSink != nil {
		orders = append(orders, textKeys(v.ProbeSink.Paths))
	}
	for _, o := range orders {
		if !strictlyUp(o) {
			return fail(CodeBadOrder)
		}
	}
	for i := 1; i < len(v.Edges); i++ {
		a, b := v.Edges[i-1], v.Edges[i]
		c := bytes.Compare(a.From, b.From)
		if c > 0 || c == 0 && bytes.Compare(a.To, b.To) >= 0 {
			return fail(CodeBadOrder)
		}
	}
	// 2. one ref namespace.
	seen := map[string]bool{}
	unique := func(r []byte) bool {
		if seen[string(r)] {
			return false
		}
		seen[string(r)] = true
		return true
	}
	for _, e := range v.Entries {
		if !unique(e.Ref) {
			return fail(CodeDuplicateRef)
		}
	}
	for _, n := range v.Nodes {
		if !unique(n.Ref) {
			return fail(CodeDuplicateRef)
		}
	}
	for _, p := range v.Paths {
		if !unique(p.ID) {
			return fail(CodeDuplicateRef)
		}
	}
	for _, n := range v.Nodes {
		for _, i := range n.Inbounds {
			if !unique(i.Ref) {
				return fail(CodeDuplicateRef)
			}
		}
	}
	// 3. bucket.
	for _, e := range v.Entries {
		if !bytes.Equal(e.Bucket, v.Bucket) {
			return fail(CodeEntryNotInBucket)
		}
	}
	// 4. refs name logical nodes.
	known := map[string]bool{}
	for _, n := range v.Nodes {
		known[string(n.Ref)] = true
	}
	isKnown := func(rs ...[]byte) bool {
		for _, r := range rs {
			if !known[string(r)] {
				return false
			}
		}
		return true
	}
	for _, e := range v.Entries {
		if !isKnown(e.Node) {
			return fail(CodeUnknownRef)
		}
	}
	for _, p := range v.Paths {
		if !isKnown(p.Entry, p.Exit) || !isKnown(p.Hops...) {
			return fail(CodeUnknownRef)
		}
	}
	for _, e := range v.Edges {
		if !isKnown(e.From, e.To) {
			return fail(CodeUnknownRef)
		}
	}
	for _, c := range v.ExitClasses {
		if !isKnown(c.Exits...) {
			return fail(CodeUnknownRef)
		}
	}
	// 5. paths.
	withEntries := map[string]bool{}
	for _, e := range v.Entries {
		withEntries[string(e.Node)] = true
	}
	maxHops := int(v.Tactics.Switching.MaxHops)
	for _, p := range v.Paths {
		hasHops, hasToken := p.Hops != nil, p.Token != nil
		if hasHops && hasToken || !withEntries[string(p.Entry)] {
			return fail(CodeBadPath)
		}
		switch {
		case hasHops:
			if len(p.Hops) == 0 {
				return fail(CodeBadPath)
			}
			hops := map[string]bool{}
			for _, h := range p.Hops {
				if hops[string(h)] {
					return fail(CodeBadPath)
				}
				hops[string(h)] = true
			}
			if hops[string(p.Entry)] || !bytes.Equal(p.Hops[len(p.Hops)-1], p.Exit) || 1+len(p.Hops) > maxHops {
				return fail(CodeBadPath)
			}
		case !hasToken:
			if !bytes.Equal(p.Exit, p.Entry) {
				return fail(CodeBadPath)
			}
		}
	}
	return nil
}

// CheckCreds runs the credential checks of README §6.2 steps 3-4 on creds
// that passed step 1, against the view they belong to.
func CheckCreds(c *DeviceCreds, v *ClientView, deviceID []byte) error {
	if !bytes.Equal(c.DeviceID, deviceID) {
		return fail(CodeWrongAudience)
	}
	targets := make([][]byte, len(c.Creds))
	for i, x := range c.Creds {
		targets[i] = x.Target
	}
	if !strictlyUp(targets) {
		return fail(CodeBadOrder)
	}
	allowed := map[string]bool{}
	for _, e := range v.Entries {
		allowed[string(e.Ref)] = true
	}
	for _, n := range v.Nodes {
		for _, i := range n.Inbounds {
			allowed[string(i.Ref)] = true
		}
	}
	for _, t := range targets {
		if !allowed[string(t)] {
			return fail(CodeUnknownRef)
		}
	}
	return nil
}

// CheckFixture decodes and checks a ViewFixture for deviceID (README §4.5):
// step 1, the view's DeviceID, §6.1 and §6.2 steps 3-4. A fixture is a local
// debugging source and must never be accepted from a network channel.
func CheckFixture(raw, deviceID []byte) (*ViewFixture, error) {
	f, err := DecodeViewFixture(raw)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(f.View.DeviceID, deviceID) {
		return nil, fail(CodeWrongAudience)
	}
	if err := CheckView(&f.View); err != nil {
		return nil, err
	}
	if err := CheckCreds(&f.Creds, &f.View, deviceID); err != nil {
		return nil, err
	}
	return f, nil
}

// live reports whether an optional NotAfter (0 = absent) has not passed.
func live(notAfter, now uint64) bool { return notAfter == 0 || now <= notAfter }

// Effective returns the effective view at now (README §7): expired entry
// points, paths, path estimates and edge estimates are removed, and paths
// whose entry node has no remaining entry point are dropped. v is not
// modified; the result shares unmodified sub-records with it.
func Effective(v *ClientView, now uint64) *ClientView {
	out := *v
	out.Entries = nil
	entryNodes := map[string]bool{}
	for _, e := range v.Entries {
		if live(e.NotAfter, now) {
			out.Entries = append(out.Entries, e)
			entryNodes[string(e.Node)] = true
		}
	}
	if out.Entries == nil {
		out.Entries = []EntryPoint{}
	}
	out.Paths = nil
	for _, p := range v.Paths {
		if !live(p.NotAfter, now) || !entryNodes[string(p.Entry)] {
			continue
		}
		if p.Estimate != nil && now > p.Estimate.NotAfter {
			p.Estimate = nil
		}
		out.Paths = append(out.Paths, p)
	}
	out.Edges = slices.DeleteFunc(slices.Clone(v.Edges), func(e EdgeEstimate) bool {
		return now > e.Estimate.NotAfter
	})
	if len(out.Edges) == 0 {
		out.Edges = nil
	}
	return &out
}

// EffectiveCreds returns c without the credentials expired at now (README §7).
func EffectiveCreds(c *DeviceCreds, now uint64) *DeviceCreds {
	out := *c
	out.Creds = slices.DeleteFunc(slices.Clone(c.Creds), func(x NodeCred) bool { return !live(x.NotAfter, now) })
	if out.Creds == nil {
		out.Creds = []NodeCred{}
	}
	return &out
}
