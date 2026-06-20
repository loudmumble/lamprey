package scanner

// Aho-Corasick multi-pattern automaton. Built once from a set of byte patterns,
// it finds every pattern occurrence in an input in a single linear pass — far
// faster than an independent search per signature when many signatures exist.

type acNode struct {
	children map[byte]int
	fail     int
	outputs  []int // indices into the automaton's pattern list ending at this node
}

type automaton struct {
	nodes    []acNode
	patLens  []int // length of each registered pattern
	patOwner []int // maps registered-pattern index -> caller-supplied id
}

// acMatch is one pattern occurrence: the caller id and the start offset.
type acMatch struct {
	ID    int
	Start int
}

func newAutomaton() *automaton {
	return &automaton{nodes: []acNode{{children: map[byte]int{}}}} // root = node 0
}

// add registers a pattern under the given caller id.
func (a *automaton) add(pattern []byte, id int) {
	if len(pattern) == 0 {
		return
	}
	cur := 0
	for _, b := range pattern {
		next, ok := a.nodes[cur].children[b]
		if !ok {
			next = len(a.nodes)
			a.nodes = append(a.nodes, acNode{children: map[byte]int{}})
			a.nodes[cur].children[b] = next
		}
		cur = next
	}
	pidx := len(a.patLens)
	a.patLens = append(a.patLens, len(pattern))
	a.patOwner = append(a.patOwner, id)
	a.nodes[cur].outputs = append(a.nodes[cur].outputs, pidx)
}

// build computes failure links via BFS. Must be called after all adds.
func (a *automaton) build() {
	queue := make([]int, 0, len(a.nodes))
	for _, child := range a.nodes[0].children {
		a.nodes[child].fail = 0
		queue = append(queue, child)
	}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for b, child := range a.nodes[cur].children {
			queue = append(queue, child)
			f := a.nodes[cur].fail
			for f != 0 {
				if _, ok := a.nodes[f].children[b]; ok {
					break
				}
				f = a.nodes[f].fail
			}
			if nf, ok := a.nodes[f].children[b]; ok && nf != child {
				a.nodes[child].fail = nf
			} else {
				a.nodes[child].fail = 0
			}
			// Merge fail-node outputs so all suffix matches are reported.
			a.nodes[child].outputs = append(a.nodes[child].outputs, a.nodes[a.nodes[child].fail].outputs...)
		}
	}
}

// scan returns every match in data.
func (a *automaton) scan(data []byte) []acMatch {
	var matches []acMatch
	cur := 0
	for i := 0; i < len(data); i++ {
		b := data[i]
		for cur != 0 {
			if _, ok := a.nodes[cur].children[b]; ok {
				break
			}
			cur = a.nodes[cur].fail
		}
		if nxt, ok := a.nodes[cur].children[b]; ok {
			cur = nxt
		}
		for _, pidx := range a.nodes[cur].outputs {
			start := i - a.patLens[pidx] + 1
			matches = append(matches, acMatch{ID: a.patOwner[pidx], Start: start})
		}
	}
	return matches
}
