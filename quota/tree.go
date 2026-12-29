package quota

// poolNode is a node of the pool tree; the root has pool == nil.
type poolNode struct {
	pool     *Pool
	children []*poolNode // by pool id
	members  []int       // direct consumer indices, by consumer id
	used     uint64      // Σ Used of the subtree
	demand   uint64      // Σ demand of the subtree
}

type tree struct {
	root      *poolNode
	nodes     map[string]*poolNode
	poolOf    []string // resolved pool id per consumer
	memberCap []uint64 // member cap per consumer (0 = none)
}

// buildTree arranges pools (sorted by id) and consumers (sorted by id) into
// the tree resource → pools → consumers. Pools with an unknown parent, a
// parent of the other side, or on a parent cycle hang at the root;
// consumers with an unknown pool or a pool of the other side join the
// root's implicit pool.
func buildTree(pools []Pool, cons []Consumer) *tree {
	t := &tree{root: &poolNode{}, nodes: make(map[string]*poolNode, len(pools)),
		poolOf: make([]string, len(cons)), memberCap: make([]uint64, len(cons))}
	for i := range pools {
		t.nodes[pools[i].ID] = &poolNode{pool: &pools[i]}
	}
	for i := range pools {
		n := t.nodes[pools[i].ID]
		parent := t.root
		if p, ok := t.nodes[pools[i].Parent]; ok && p.pool.Side.norm() == n.pool.Side.norm() && !t.cycle(n) {
			parent = p
		}
		parent.children = append(parent.children, n)
	}
	for i := range cons {
		n, ok := t.nodes[cons[i].Pool]
		if !ok || n.pool.Side.norm() != cons[i].Side.norm() {
			t.root.members = append(t.root.members, i)
			continue
		}
		n.members = append(n.members, i)
		t.poolOf[i] = n.pool.ID
		t.memberCap[i] = n.pool.MemberCapBytes
	}
	return t
}

// cycle reports whether following parents from n returns to n.
func (t *tree) cycle(n *poolNode) bool {
	seen := map[*poolNode]bool{}
	for cur := n; cur != nil; {
		if seen[cur] {
			return false // a cycle that does not contain n
		}
		seen[cur] = true
		next, ok := t.nodes[cur.pool.Parent]
		if !ok {
			return false
		}
		if next == n {
			return true
		}
		cur = next
	}
	return false
}

// computeSubtree fills used and demand of every node.
func (t *tree) computeSubtree(pc *pacer) {
	var walk func(n *poolNode)
	walk = func(n *poolNode) {
		n.used, n.demand = 0, 0
		for _, i := range n.members {
			n.used = addSat(n.used, pc.cons[i].Used)
			n.demand = addSat(n.demand, pc.want(t, i))
		}
		for _, c := range n.children {
			walk(c)
			n.used = addSat(n.used, c.used)
			n.demand = addSat(n.demand, c.demand)
		}
	}
	walk(t.root)
}
